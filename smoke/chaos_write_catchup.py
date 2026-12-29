# chaos 1: WRITE-DURING-CATCHUP race.
# continuous write load on the primary while the replica is mid-fullsync
# (fresh process restart) and mid-partial-sync (in-process resume).
# after writes stop + settle, DIGESTs must match exactly.
import os
import shutil
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(__file__))
from chaos_common import (Client, Err, start, stop, wait_up, info, digest,
                          wait_converge, setup_tmp, read_stderr, kill_strays)

PPORT, RPORT = 7911, 7912
stop_flag = threading.Event()
write_stats = {"sets": 0, "pushes": 0, "dels": 0, "errs": 0}


def writer():
    try:
        c = Client(PPORT, 3)
    except OSError:
        write_stats["errs"] += 1
        return
    i = 0
    while not stop_flag.is_set():
        batch = []
        for _ in range(40):
            i += 1
            batch.append(("SET", f"c1:k{i % 500}", f"v{i}"))
            if i % 3 == 0:
                batch.append(("RPUSH", "c1:list", f"e{i}"))
            if i % 7 == 0:
                batch.append(("DEL", f"c1:k{(i - 250) % 500}"))
        try:
            c.pipeline(batch)
            write_stats["sets"] += sum(1 for b in batch if b[0] == "SET")
            write_stats["pushes"] += sum(1 for b in batch if b[0] == "RPUSH")
            write_stats["dels"] += sum(1 for b in batch if b[0] == "DEL")
        except (OSError, ConnectionError, Err):
            write_stats["errs"] += 1
            time.sleep(0.05)
            try:
                c.close()
                c = Client(PPORT, 3)
            except OSError:
                pass
    c.close()


def main():
    kill_strays()
    tmp = setup_tmp("catchup")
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

        # seed some data so the fullsync has substance
        for i in range(300):
            p.cmd("SET", f"c1:k{i}", f"seed{i}")
        print(f"seeded 300 keys, repl_fullsyncs={info(p)['repl_fullsyncs']}")

        w = threading.Thread(target=writer, daemon=True)
        w.start()
        time.sleep(1.0)

        # --- race A: kill replica mid-load, restart -> fullsync under writes
        print("race A: killing replica mid-load, restarting (fullsync under writes)")
        stop(replica)
        time.sleep(0.4)  # writes keep flowing with no replica at all
        replica = start(RPORT, rdir, tmp, "replica")
        wait_up(RPORT)
        r2 = Client(RPORT)
        r2.cmd("REPLICAOF", "127.0.0.1", str(PPORT))
        time.sleep(2.0)  # fullsync+dump happens while writes flow

        # --- race B: in-process stop/resume -> partial sync under writes
        print("race B: in-process REPLICAOF off/on (partial sync under writes)")
        r2.cmd("REPLICAOF", "no", "one")
        time.sleep(0.35)  # session teardown tick
        r2.cmd("REPLICAOF", "127.0.0.1", str(PPORT))
        time.sleep(1.5)

        stop_flag.set()
        w.join(timeout=5)
        print(f"writes done: {write_stats}, settling 3s")
        time.sleep(3.0)

        ok, pd, rd = wait_converge(p, r2, timeout=8)
        pi = info(p)
        print(f"primary repl_offset={pi['repl_offset']} fullsyncs={pi['repl_fullsyncs']} "
              f"partials={pi['repl_partials']} backlog_bytes={pi['repl_backlog_bytes']}")
        print(f"primary digest={pd}")
        print(f"replica digest={rd}")

        # spot-check 300 random keys + list length
        import random
        random.seed(42)
        mismatches = []
        for _ in range(300):
            k = f"c1:k{random.randrange(500)}"
            pv, rv = p.cmd("GET", k), r2.cmd("GET", k)
            if pv != rv:
                mismatches.append((k, pv, rv))
        plen, rlen = p.cmd("LLEN", "c1:list"), r2.cmd("LLEN", "c1:list")
        print(f"key spot-check mismatches: {len(mismatches)}; "
              f"list len primary={plen} replica={rlen}")
        for k, pv, rv in mismatches[:5]:
            print(f"  mismatch {k}: primary={pv!r} replica={rv!r}")

        if ok and not mismatches and plen == rlen:
            print("TEST1 WRITE-DURING-CATCHUP: PASS")
            rc = 0
        else:
            print(f"TEST1 WRITE-DURING-CATCHUP: FAIL "
                  f"(digest_match={ok} key_mismatches={len(mismatches)} "
                  f"llen {plen} vs {rlen})")
            rc = 1

        err = read_stderr(replica)
        if err.strip():
            print(f"--- replica stderr tail ---\n{err[-1500:]}")
        errp = read_stderr(primary)
        if errp.strip():
            print(f"--- primary stderr tail ---\n{errp[-1500:]}")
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
