# chaos 2: RAPID RECONNECTS.
# replica toggles REPLICAOF off/on 10x quickly (100-300ms) while writes flow.
# canaries: INCR counter (materialized PUT - ordering/staleness detector)
#           RPUSH list  (non-idempotent op  - double-application detector)
# final state must converge exactly.
import os
import random
import shutil
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(__file__))
from chaos_common import (Client, Err, start, stop, wait_up, info, digest,
                          wait_converge, setup_tmp, read_stderr, kill_strays)

PPORT, RPORT = 7921, 7922
stop_flag = threading.Event()
stats = {"incrs": 0, "pushes": 0, "errs": 0}


def writer():
    try:
        c = Client(PPORT, 3)
    except OSError:
        stats["errs"] += 1
        return
    i = 0
    while not stop_flag.is_set():
        batch = []
        for _ in range(20):
            i += 1
            batch.append(("INCR", "c2:counter"))
            batch.append(("RPUSH", "c2:list", f"e{i}"))
            batch.append(("SET", f"c2:k{i % 200}", f"v{i}"))
        try:
            c.pipeline(batch)
            stats["incrs"] += 20
            stats["pushes"] += 20
        except (OSError, ConnectionError, Err):
            stats["errs"] += 1
            time.sleep(0.05)
            try:
                c.close()
                c = Client(PPORT, 3)
            except OSError:
                pass
    c.close()


def main():
    kill_strays()
    tmp = setup_tmp("reconn")
    pdir, rdir = os.path.join(tmp, "p"), os.path.join(tmp, "r")
    primary = replica = None
    rc = 1
    try:
        primary = start(PPORT, pdir, tmp, "primary")
        wait_up(PPORT)
        replica = start(RPORT, rdir, tmp, "replica")
        wait_up(RPORT)
        p = Client(PPORT)
        r = Client(RPORT)
        r.cmd("REPLICAOF", "127.0.0.1", str(PPORT))
        time.sleep(1.5)

        w = threading.Thread(target=writer, daemon=True)
        w.start()
        time.sleep(0.8)

        random.seed(7)
        gaps = []
        for cycle in range(10):
            r.cmd("REPLICAOF", "no", "one")
            g1 = random.uniform(0.1, 0.3)
            time.sleep(g1)
            r.cmd("REPLICAOF", "127.0.0.1", str(PPORT))
            g2 = random.uniform(0.1, 0.3)
            time.sleep(g2)
            gaps.append((round(g1, 3), round(g2, 3)))
        print(f"10 toggle cycles done, gaps(off,on)={gaps}")

        stop_flag.set()
        w.join(timeout=5)
        print(f"writes done: {stats}; settling 4s")
        time.sleep(4.0)

        pi = info(p)
        pc_val = p.cmd("GET", "c2:counter")
        rc_val = r.cmd("GET", "c2:counter")
        plen = p.cmd("LLEN", "c2:list")
        rlen = r.cmd("LLEN", "c2:list")
        print(f"INCR canary:   primary={pc_val}  replica={rc_val}  (incrs issued={stats['incrs']})")
        print(f"LIST canary:   primary LLEN={plen}  replica LLEN={rlen}  (pushes issued={stats['pushes']})")
        print(f"primary repl_fullsyncs={pi['repl_fullsyncs']} repl_partials={pi['repl_partials']} "
              f"repl_offset={pi['repl_offset']} backlog_bytes={pi['repl_backlog_bytes']}")

        ok, pd, rd = wait_converge(p, r, timeout=8)
        print(f"digest converged={ok}")
        if not ok:
            print(f"primary digest={pd}")
            print(f"replica digest={rd}")

        fails = []
        if pc_val != rc_val:
            fails.append(f"counter mismatch primary={pc_val} replica={rc_val}")
        if plen != rlen:
            fails.append(f"list length mismatch primary={plen} replica={rlen} "
                         f"(replica applied {rlen - plen} extra elements)")
        if not ok:
            fails.append("DIGEST mismatch (persistent divergence)")
        # sanity: the INCR counter must also equal the number of INCRs issued
        if pc_val is not None and int(pc_val) != stats["incrs"]:
            fails.append(f"primary counter {pc_val} != incrs issued {stats['incrs']} (primary itself wrong!)")
        if plen != stats["pushes"]:
            fails.append(f"primary llen {plen} != pushes issued {stats['pushes']} (primary itself wrong!)")

        err = read_stderr(replica)
        if err.strip():
            print(f"--- replica stderr ---\n{err[-2500:]}")
        errp = read_stderr(primary)
        if errp.strip():
            print(f"--- primary stderr tail ---\n{errp[-800:]}")

        if fails:
            print("TEST2 RAPID-RECONNECTS: FAIL")
            for f in fails:
                print(f"  CRITICAL: {f}")
            rc = 1
        else:
            print("TEST2 RAPID-RECONNECTS: PASS")
            rc = 0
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
