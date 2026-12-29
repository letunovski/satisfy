# chaos 3: WAIT barrier semantics.
#  3a: replica connected - WAIT 1 2000 after writes: success? how long blocked?
#  3b: replica STOPPED - WAIT 1 500 after a fresh write: what happens?
#  3c: primary that NEVER had a replica - does WAIT trivially pass?
#  3d: WAIT 0 with unacked writes - numreplicas honored or ignored?
#  3e: does a blocked WAIT pin the worker thread? (ping latency on other conns)
import os
import shutil
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(__file__))
from chaos_common import (Client, Err, start, stop, wait_up, info,
                          setup_tmp, read_stderr, kill_strays)

PPORT, RPORT = 7931, 7932


def main():
    kill_strays()
    tmp = setup_tmp("wait")
    pdir, rdir = os.path.join(tmp, "p"), os.path.join(tmp, "r")
    primary = replica = None
    rc = 0
    fails = []
    try:
        primary = start(PPORT, pdir, tmp, "primary")
        wait_up(PPORT)
        replica = start(RPORT, rdir, tmp, "replica")
        wait_up(RPORT)
        p = Client(PPORT)
        r = Client(RPORT)
        r.cmd("REPLICAOF", "127.0.0.1", str(PPORT))
        time.sleep(1.5)

        # ---- 3a: replica connected, WAIT after writes
        for i in range(50):
            p.cmd("SET", f"w:k{i}", f"v{i}")
        t0 = time.time()
        res = p.cmd("WAIT", 1, 2000)
        el = (time.time() - t0) * 1000
        print(f"3a: WAIT 1 2000 with live replica -> {res} after {el:.0f}ms")
        if res != 1:
            fails.append(f"3a: WAIT returned {res}, expected 1 with caught-up replica")
        # does it actually block until ack? acks ride the 100ms idle tick,
        # so a fresh write should take measurably >0ms to ack
        p.cmd("SET", "w:fresh", "x")
        t0 = time.time()
        res = p.cmd("WAIT", 1, 2000)
        el = (time.time() - t0) * 1000
        print(f"3a2: WAIT after 1 fresh write -> {res} after {el:.0f}ms "
              f"({'blocks until ack tick' if el > 5 else 'returned instantly - suspicious'})")

        # ---- 3b: replica stopped, WAIT after a new write
        r.cmd("REPLICAOF", "no", "one")
        time.sleep(0.5)  # session teardown
        p.cmd("SET", "w:afterstop", "x")
        t0 = time.time()
        res = p.cmd("WAIT", 1, 500)
        el = (time.time() - t0) * 1000
        print(f"3b: WAIT 1 500 with replica stopped -> {res} after {el:.0f}ms")
        if res == 1:
            fails.append("3b: WAIT reports success although replica is stopped and can never ack the new write")
        if el < 450:
            fails.append(f"3b: WAIT returned after {el:.0f}ms without waiting for the ack window")

        # ---- 3c: primary that never had a replica
        # (fresh primary process on another port, never replicated)
        p2dir = os.path.join(tmp, "p2")
        solo = start(7933, p2dir, tmp, "solo")
        wait_up(7933)
        s = Client(7933)
        for i in range(20):
            s.cmd("SET", f"sk{i}", "v")
        t0 = time.time()
        res = s.cmd("WAIT", 1, 300)
        el = (time.time() - t0) * 1000
        print(f"3c: WAIT 1 300 on primary that NEVER had a replica -> {res} after {el:.0f}ms")
        if res == 1:
            fails.append("3c: WAIT trivially passes with zero replicas ever connected "
                         "(repl_offset never advances because broadcast() is inactive)")
        s.close()
        stop(solo)

        # ---- 3d: WAIT 0 with definitely-unacked writes
        t0 = time.time()
        res = p.cmd("WAIT", 0, 400)
        el = (time.time() - t0) * 1000
        print(f"3d: WAIT 0 400 with unacked writes -> {res} after {el:.0f}ms")
        if el > 50:
            fails.append(f"3d: WAIT 0 blocked {el:.0f}ms - numreplicas argument is ignored entirely")

        # ---- 3e: does a long blocked WAIT pin the worker?
        # replicas are stopped, so WAIT 1 3000 will block its full timeout.
        # measure ping latency from parallel connections meanwhile.
        lat = []
        errors = []

        def waitor():
            try:
                c = Client(PPORT)
                c.cmd("SET", "w:trigger", "1")  # push target past acked
                c.cmd("WAIT", 1, 3000)
                c.close()
            except (OSError, Err) as e:
                errors.append(str(e))

        def pinger(idx, out):
            try:
                c = Client(PPORT)
                time.sleep(0.3)  # let WAIT get going
                for _ in range(12):
                    t0 = time.time()
                    c.cmd("PING")
                    out[idx].append((time.time() - t0) * 1000)
                    time.sleep(0.2)
                c.close()
            except (OSError, Err, ConnectionError) as e:
                errors.append(f"pinger{idx}: {e}")

        time.sleep(0.3)  # let 3d's WAIT fully expire first
        out = [[] for _ in range(6)]
        wt = threading.Thread(target=waitor, daemon=True)
        wt.start()
        time.sleep(0.2)
        ts = [threading.Thread(target=pinger, args=(i, out), daemon=True) for i in range(6)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(timeout=8)
        wt.join(timeout=8)
        allat = [(i, max(l) if l else -1, sum(l) / len(l) if l else -1) for i, l in enumerate(out)]
        worst = max((m for _, m, _ in allat), default=-1)
        print(f"3e: ping latencies during WAIT 1 3000 (6 conns, max per conn ms): "
              f"{[(i, round(m, 1)) for i, m, _ in allat]}")
        print(f"3e: worst single ping latency {worst:.0f}ms (baseline <5ms)")
        if worst > 500:
            fails.append(f"3e: a blocked WAIT stalls other clients on the same worker up to {worst:.0f}ms "
                         f"- WAIT busy-blocks the worker event loop")
        if errors:
            print(f"3e errors: {errors}")

        errp = read_stderr(primary)
        if errp.strip():
            print(f"--- primary stderr tail ---\n{errp[-600:]}")

        if fails:
            print("TEST3 WAIT: FAIL")
            for f in fails:
                print(f"  ISSUE: {f}")
            rc = 1
        else:
            print("TEST3 WAIT: PASS")
        p.close()
        r.close()
    finally:
        stop(replica)
        stop(primary)
        kill_strays()
        shutil.rmtree(tmp, ignore_errors=True)
    sys.exit(rc)


if __name__ == "__main__":
    main()
