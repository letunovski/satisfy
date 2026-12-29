# chaos 5: TORN MID-FRAME reconnect.
# heavy write load with fat values (maximizes partial frames in flight),
# then the replica process is KILLED abruptly mid-stream. restart + converge.
# variant B: in-process REPLICAOF NO ONE mid-stream (session torn down with
# a frame possibly half-read) -> resume -> partial sync -> converge.
import os
import shutil
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(__file__))
from chaos_common import (Client, Err, start, stop, wait_up, info,
                          wait_converge, setup_tmp, read_stderr, kill_strays)

PPORT, RPORT = 7951, 7952
stop_flag = threading.Event()
stats = {"sets": 0, "errs": 0}


def writer():
    try:
        c = Client(PPORT, 3)
    except OSError:
        stats["errs"] += 1
        return
    i = 0
    # 3-8kb values: multi-packet frames when batched, high torn-frame probability
    while not stop_flag.is_set():
        batch = []
        for j in range(6):
            i += 1
            fat = "y" * (3000 + (i % 31) * 160)
            batch.append(("SET", f"t5:k{i % 300}", fat))
        try:
            c.pipeline(batch)
            stats["sets"] += 6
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
    tmp = setup_tmp("torn")
    pdir, rdir = os.path.join(tmp, "p"), os.path.join(tmp, "r")
    primary = replica = None
    rc = 1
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

        w = threading.Thread(target=writer, daemon=True)
        w.start()
        time.sleep(1.2)  # stream is hot now

        # --- variant A: kill the replica process mid-stream, no warning
        print("variant A: killing replica process mid-stream")
        stop(replica)
        time.sleep(0.5)
        replica = start(RPORT, rdir, tmp, "replica")
        wait_up(RPORT)
        r2 = Client(RPORT)
        r2.cmd("REPLICAOF", "127.0.0.1", str(PPORT))
        time.sleep(2.5)

        # --- variant B: in-process tear mid-stream, resume quickly
        print("variant B: in-process REPLICAOF off/on mid-stream")
        r2.cmd("REPLICAOF", "no", "one")
        time.sleep(0.15)  # torn down fast, mid-frame if one was in flight
        r2.cmd("REPLICAOF", "127.0.0.1", str(PPORT))
        time.sleep(1.5)

        stop_flag.set()
        w.join(timeout=5)
        print(f"writes done: {stats}; settling 4s")
        time.sleep(4.0)

        p.settimeout(15)
        r2.settimeout(15)
        ok, pd, rd = wait_converge(p, r2, timeout=15)
        pi = info(p)
        print(f"digest converged={ok}  fullsyncs={pi['repl_fullsyncs']} partials={pi['repl_partials']}")
        if not ok:
            print(f"primary digest={pd}")
            print(f"replica digest={rd}")
            fails.append("digest divergence after torn-frame reconnects")

        # spot-check fat keys
        import random
        random.seed(1)
        mism = 0
        for _ in range(120):
            k = f"t5:k{random.randrange(300)}"
            if p.cmd("GET", k) != r2.cmd("GET", k):
                mism += 1
        print(f"fat-key spot check: {mism} mismatches / 120")
        if mism:
            fails.append(f"{mism}/120 fat keys diverged")

        err = read_stderr(replica)
        if err.strip():
            print(f"--- replica stderr ---\n{err[-1800:]}")
        errp = read_stderr(primary)
        if errp.strip():
            print(f"--- primary stderr tail ---\n{errp[-600:]}")

        if fails:
            print("TEST5 TORN-MID-FRAME: FAIL")
            for f in fails:
                print(f"  CRITICAL: {f}")
        else:
            print("TEST5 TORN-MID-FRAME: PASS")
            rc = 0
        p.close()
        r2.close()
    finally:
        stop(replica)
        stop(primary)
        kill_strays()
        shutil.rmtree(tmp, ignore_errors=True)
    sys.exit(rc)


if __name__ == "__main__":
    main()
