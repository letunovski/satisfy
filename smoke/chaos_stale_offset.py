# chaos 6: STALE-OFFSET sanity over repeated partial cycles.
# 8 cycles of: writes flowing -> stop replica -> more writes -> resume ->
# converge. primary repl_offset must be monotonic non-decreasing, replica
# must converge every cycle, partials should dominate fullsyncs.
import os
import shutil
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(__file__))
from chaos_common import (Client, Err, start, stop, wait_up, info,
                          wait_converge, setup_tmp, read_stderr, kill_strays)

PPORT, RPORT = 7961, 7962


def main():
    kill_strays()
    tmp = setup_tmp("stale")
    pdir, rdir = os.path.join(tmp, "p"), os.path.join(tmp, "r")
    primary = replica = None
    rc = 1
    fails = []
    offsets = []
    try:
        primary = start(PPORT, pdir, tmp, "primary")
        wait_up(PPORT)
        replica = start(RPORT, rdir, tmp, "replica")
        wait_up(RPORT)
        p = Client(PPORT)
        r = Client(RPORT)
        r.cmd("REPLICAOF", "127.0.0.1", str(PPORT))
        time.sleep(1.5)

        k = 0
        for cycle in range(8):
            # writes while replicating
            for _ in range(30):
                k += 1
                p.cmd("SET", f"s6:k{k}", f"v{k}")
            r.cmd("REPLICAOF", "no", "one")
            time.sleep(0.4)
            # writes while stopped (these must come from the backlog on resume)
            for _ in range(30):
                k += 1
                p.cmd("SET", f"s6:k{k}", f"v{k}")
            r.cmd("REPLICAOF", "127.0.0.1", str(PPORT))

            ok, pd, rd = wait_converge(p, r, timeout=8)
            pi = info(p)
            off = int(pi["repl_offset"])
            offsets.append(off)
            print(f"cycle {cycle}: repl_offset={off} converged={ok} "
                  f"partials={pi['repl_partials']} fullsyncs={pi['repl_fullsyncs']}")
            if not ok:
                fails.append(f"cycle {cycle}: no convergence; pd={pd} rd={rd}")
                # check what the replica can see of recent keys
                got = r.cmd("GET", f"s6:k{k}")
                want = f"v{k}".encode()
                print(f"  last key s6:k{k}: primary={want!r} replica={got!r}")

        # monotonicity
        for a, b in zip(offsets, offsets[1:]):
            if b < a:
                fails.append(f"primary repl_offset went BACKWARDS: {a} -> {b}")
        print(f"offset series: {offsets}")
        pi = info(p)
        if int(pi["repl_partials"]) < 6:
            fails.append(f"expected mostly partial syncs across 8 cycles, got partials={pi['repl_partials']} "
                         f"fullsyncs={pi['repl_fullsyncs']}")

        # final full verification of every key written
        bad = 0
        for i in range(1, k + 1):
            if r.cmd("GET", f"s6:k{i}") != f"v{i}".encode():
                bad += 1
        print(f"final full keyscan: {bad}/{k} wrong on replica")
        if bad:
            fails.append(f"{bad}/{k} keys wrong on replica at end")

        err = read_stderr(replica)
        if err.strip():
            print(f"--- replica stderr tail ---\n{err[-1200:]}")

        if fails:
            print("TEST6 STALE-OFFSET: FAIL")
            for f in fails:
                print(f"  ISSUE: {f}")
        else:
            print("TEST6 STALE-OFFSET: PASS")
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
