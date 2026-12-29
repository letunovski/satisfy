# chaos 2b: OVERLAPPING SESSIONS probe.
# replica_session() only checks REPLICA_STOP, never REPL_CMD_GEN - so:
#   A) REPLICAOF issued while ALREADY replicating spawns a second session
#      that never kills the first -> duplicate application of non-idempotent ops
#   B) off/on toggle inside one 100ms read-timeout tick (idle stream) can
#      strand the old session the same way
# canary: RPUSH list (non-idempotent) - duplicate application = longer replica list
import os
import shutil
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(__file__))
from chaos_common import (Client, Err, start, stop, wait_up, info,
                          wait_converge, setup_tmp, read_stderr, kill_strays)

PPORT, RPORT = 7925, 7926


def pump(c, n, tag):
    for i in range(n):
        c.pipeline([("INCR", "ov:counter"), ("RPUSH", "ov:list", f"{tag}{i}")])


def main():
    kill_strays()
    tmp = setup_tmp("overlap")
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

        pump(p, 100, "a")
        deadline = time.time() + 5
        while time.time() < deadline and r.cmd("LLEN", "ov:list") != 100:
            time.sleep(0.1)
        print(f"baseline: primary llen={p.cmd('LLEN', 'ov:list')} replica llen={r.cmd('LLEN', 'ov:list')}")

        # --- probe A: re-issue REPLICAOF while already replicating, no NO ONE
        print("probe A: REPLICAOF re-issued on already-replicating replica (no NO ONE)")
        partials_before = int(info(p)["repl_partials"])
        r.cmd("REPLICAOF", "127.0.0.1", str(PPORT))
        time.sleep(1.0)
        partials_after = int(info(p)["repl_partials"])
        print(f"  partials before={partials_before} after={partials_after} "
              f"-> {'second session started' if partials_after > partials_before else 'no new session'}")
        pump(p, 200, "b")
        time.sleep(2.5)
        plen = p.cmd("LLEN", "ov:list")
        rlen = r.cmd("LLEN", "ov:list")
        pcnt = p.cmd("GET", "ov:counter")
        rcnt = r.cmd("GET", "ov:counter")
        print(f"  after 200 more pushes: primary llen={plen} replica llen={rlen}")
        print(f"  counter: primary={pcnt} replica={rcnt}")
        dup_a = rlen - plen

        # --- probe B: quick off/on inside one idle read-tick
        print("probe B: rapid off/on toggle (30ms gap) x5 while stream idle")
        r.cmd("REPLICAOF", "no", "one")
        time.sleep(0.5)  # let any live session die first, clean slate
        r.cmd("REPLICAOF", "127.0.0.1", str(PPORT))
        time.sleep(1.0)
        # now toggle fast: off then on within well under the 100ms tick
        for _ in range(5):
            r.cmd("REPLICAOF", "no", "one")
            time.sleep(0.03)
            r.cmd("REPLICAOF", "127.0.0.1", str(PPORT))
            time.sleep(0.05)
        time.sleep(1.0)
        pump(p, 200, "c")
        time.sleep(2.5)
        plen2 = p.cmd("LLEN", "ov:list")
        rlen2 = r.cmd("LLEN", "ov:list")
        print(f"  after 200 more pushes: primary llen={plen2} replica llen={rlen2}")
        dup_b = rlen2 - plen2

        pi = info(p)
        print(f"  primary repl_fullsyncs={pi['repl_fullsyncs']} repl_partials={pi['repl_partials']}")
        ok, pd, rd = wait_converge(p, r, timeout=5)
        print(f"  digest converged={ok}")
        if not ok:
            print(f"  primary digest={pd}")
            print(f"  replica digest={rd}")

        err = read_stderr(replica)
        print(f"--- replica stderr ---\n{err[-2500:]}")

        if dup_a > 0 or dup_b > 0 or not ok:
            print("TEST2b OVERLAP-SESSION: FAIL (corruption detected)")
            if dup_a > 0:
                print(f"  CRITICAL: probe A double-application: replica has {dup_a} extra list elements")
            if dup_b > 0:
                print(f"  CRITICAL: probe B double-application: replica has {dup_b} extra list elements")
            if not ok:
                print("  CRITICAL: permanent digest divergence")
            rc = 1
        else:
            print("TEST2b OVERLAP-SESSION: PASS (no duplication)")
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
