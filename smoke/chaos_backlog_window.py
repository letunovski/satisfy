# chaos 4: BACKLOG WINDOW accuracy.
# stop replica, write a measured amount of replication-stream bytes,
# reconnect, observe partial vs full. ladder ascending sizes to find the
# boundary. spec says the cap is 8mb (1<<23) of stream bytes.
import os
import shutil
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
from chaos_common import (Client, Err, start, stop, wait_up, info,
                          setup_tmp, read_stderr, kill_strays, wait_key)

PPORT, RPORT = 7941, 7942
VAL = "x" * 4096  # 4kb values -> ~4.1kb per stream record


def stream_bytes(c):
    return int(info(c)["repl_offset"])


def write_bytes(p, want_bytes, tag):
    """write SETs until repl_offset advances by about want_bytes; returns actual delta"""
    start_off = stream_bytes(p)
    i = 0
    while stream_bytes(p) - start_off < want_bytes:
        batch = [("SET", f"bw:{tag}:{i + j}", VAL) for j in range(50)]
        p.pipeline(batch)
        i += 50
    return stream_bytes(p) - start_off


def main():
    kill_strays()
    tmp = setup_tmp("backlog")
    pdir, rdir = os.path.join(tmp, "p"), os.path.join(tmp, "r")
    primary = replica = None
    rc = 0
    results = []
    try:
        primary = start(PPORT, pdir, tmp, "primary")
        wait_up(PPORT)
        replica = start(RPORT, rdir, tmp, "replica")
        wait_up(RPORT)
        p = Client(PPORT)
        r = Client(RPORT)
        r.cmd("REPLICAOF", "127.0.0.1", str(PPORT))
        time.sleep(1.5)
        # seed so replication is active and replica has state
        p.cmd("SET", "bw:seed", "1")
        time.sleep(1.0)

        ladder_mib = [2, 4, 6, 7, 7.5, 8, 8.5, 10]
        for mib in ladder_mib:
            want = int(mib * 1024 * 1024)
            # stop replica cleanly, wait for session teardown
            r.cmd("REPLICAOF", "no", "one")
            time.sleep(0.6)
            fulls0 = int(info(p)["repl_fullsyncs"])
            parts0 = int(info(p)["repl_partials"])
            actual = write_bytes(p, want, f"{mib}")
            r.cmd("REPLICAOF", "127.0.0.1", str(PPORT))
            # wait for the session to come up and either partial or full sync
            deadline = time.time() + 20
            outcome = "?"
            while time.time() < deadline:
                pi = info(p)
                if int(pi["repl_partials"]) > parts0:
                    outcome = "PARTIAL"
                    break
                if int(pi["repl_fullsyncs"]) > fulls0:
                    outcome = "FULL"
                    break
                time.sleep(0.15)
            # confirm convergence before next round: write a marker, wait for it
            marker = f"bw:mark:{mib}"
            p.cmd("SET", marker, "1")
            conv = wait_key(r, marker, b"1", timeout=15)
            backlog = info(p)["repl_backlog_bytes"]
            print(f"ladder {mib:>4}MiB: wrote {actual/1048576:.2f}MiB stream bytes -> {outcome} "
                  f"(converged={conv}, ring_bytes={backlog})")
            results.append((mib, actual, outcome, conv))
            if not conv:
                print("  WARNING: replica did not converge after this round; aborting ladder")
                break

        # analysis: boundary between largest partial and smallest full
        partials = [a for _, a, o, _ in results if o == "PARTIAL"]
        fulls = [a for _, a, o, _ in results if o == "FULL"]
        if partials and fulls:
            lo = max(partials) / 1048576
            hi = min(fulls) / 1048576
            print(f"boundary: largest partial={lo:.2f}MiB smallest full={hi:.2f}MiB "
                  f"(spec: 8MiB ring cap)")
            if lo <= 8.6 and hi >= 7.4:
                print("TEST4 BACKLOG-WINDOW: PASS (boundary near 8mb)")
            else:
                print("TEST4 BACKLOG-WINDOW: FAIL (boundary far from 8mb)")
                rc = 1
        elif fulls and not partials:
            print("TEST4 BACKLOG-WINDOW: FAIL (even small catchup windows fullsync)")
            rc = 1
        else:
            print(f"TEST4 BACKLOG-WINDOW: results incomplete partials={partials} fulls={fulls}")
            rc = 1

        errp = read_stderr(primary)
        if errp.strip():
            print(f"--- primary stderr tail ---\n{errp[-400:]}")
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
