# chaos 7 (bonus): STUCK-CONSUMER memory blowback.
# a fake replica connects, PSYNCs, then reads almost nothing while writes
# flow. replication fanout on the primary uses an unbounded channel + an
# unbounded per-connection output buffer -> memory should balloon, and the
# worker event loop may degrade for everyone.
# measures primary RSS (via powershell) and client-visible latency.
import os
import shutil
import socket
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(__file__))
from chaos_common import (Client, Err, start, stop, wait_up, info,
                          setup_tmp, read_stderr, kill_strays)

PPORT = 7971


def rss_bytes(pid):
    out = subprocess.run(
        ["powershell", "-NoProfile", "-Command",
         f"(Get-Process -Id {pid}).WorkingSet64"],
        capture_output=True, text=True, timeout=15)
    try:
        return int(out.stdout.strip())
    except ValueError:
        return -1


def fake_replica(port, ready, stop_ev):
    """connect, PSYNC, read just enough to get the stream going, then stall."""
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    psync = b"*3\r\n$5\r\nPSYNC\r\n$1\r\n0\r\n$1\r\n0\r\n"
    s.sendall(psync)
    # read only the first response line (+FULLSYNC ...) then go silent
    buf = b""
    while b"\r\n" not in buf:
        buf += s.recv(4096)
    ready.set()
    # trickle: read 1 byte every 300ms so the socket technically stays open
    while not stop_ev.is_set():
        try:
            s.settimeout(0.5)
            s.recv(1)
        except socket.timeout:
            pass
        except OSError:
            break
        time.sleep(0.3)
    s.close()


def main():
    kill_strays()
    tmp = setup_tmp("slowcon")
    pdir = os.path.join(tmp, "p")
    primary = None
    rc = 0
    try:
        primary = start(PPORT, pdir, tmp, "primary")
        wait_up(PPORT)
        p = Client(PPORT)
        rss0 = rss_bytes(primary.pid)
        print(f"primary rss at boot: {rss0/1048576:.1f}MiB")

        # overwrite the SAME 100 keys: the live dataset never grows, only
        # the replication stream does. any memory growth is pure fanout.
        ready = threading.Event()
        stop_ev = threading.Event()
        fr = threading.Thread(target=fake_replica, args=(PPORT, ready, stop_ev), daemon=True)
        fr.start()
        if not ready.wait(5):
            print("fake replica never got FULLSYNC; aborting")
            sys.exit(1)
        time.sleep(1.0)
        rss1 = rss_bytes(primary.pid)
        print(f"primary rss after fullsync registration: {rss1/1048576:.1f}MiB")

        # ~40MiB of stream volume through a constant 100-key dataset
        n = 0
        t0 = time.time()
        lats = []
        rss_series = []
        while n < 40000:
            p.pipeline([("SET", f"sc:k{(n + j) % 100}", "v" * 1000) for j in range(50)])
            n += 50
            if n % 10000 == 0:
                rss_series.append((n, rss_bytes(primary.pid)))
                t1 = time.time()
                p.cmd("PING")
                lats.append((time.time() - t1) * 1000)
                print(f"  {n} writes in, rss={rss_series[-1][1]/1048576:.1f}MiB")
        el = time.time() - t0
        rss2 = rss_bytes(primary.pid)
        print(f"{n} overwrites ({n * 1050 / 1048576:.0f}MiB stream, constant dataset) in {el:.1f}s")
        print(f"fanout growth while stuck: {(rss2 - rss1)/1048576:+.1f}MiB")
        print(f"ping latencies during writes: {[round(x, 1) for x in lats]}ms")

        t1 = time.time()
        for _ in range(20):
            p.cmd("PING")
        ping_ms = (time.time() - t1) / 20 * 1000
        print(f"avg ping after burst: {ping_ms:.1f}ms")

        stop_ev.set()
        fr.join(timeout=3)
        time.sleep(3.0)
        rss3 = rss_bytes(primary.pid)
        print(f"primary rss 3s after consumer died: {rss3/1048576:.1f}MiB")
        t1 = time.time()
        for _ in range(20):
            p.cmd("PING")
        ping_ms2 = (time.time() - t1) / 20 * 1000
        print(f"avg ping after consumer death: {ping_ms2:.1f}ms")

        findings = []
        # dataset is constant, so every MiB of growth is replication fanout.
        # bounded = capped conn buffer plus slack; unbounded would track the
        # 40MiB stream volume. also check the series flattened: growth in the
        # last three quarters must be a small fraction of the first.
        if rss2 - rss1 > 15 * 1048576:
            findings.append(f"unbounded fanout buffering: {(rss2-rss1)/1048576:.0f}MiB "
                            f"of growth on a constant dataset")
        if len(rss_series) == 4:
            late = rss_series[3][1] - rss_series[1][1]
            if late > 8 * 1048576:
                findings.append(f"memory still climbing late in the burst: "
                                f"+{late/1048576:.0f}MiB between 10k and 40k writes")
        if ping_ms > 50:
            findings.append(f"client-visible latency degradation while stuck: avg ping {ping_ms:.0f}ms")

        errp = read_stderr(primary)
        if errp.strip():
            print(f"--- primary stderr tail ---\n{errp[-400:]}")
        if findings:
            print("TEST7 STUCK-CONSUMER: FAIL")
            for f in findings:
                print(f"  ISSUE: {f}")
            rc = 1
        else:
            print("TEST7 STUCK-CONSUMER: PASS (no significant blowback)")
        p.close()
    finally:
        stop(primary)
        kill_strays()
        shutil.rmtree(tmp, ignore_errors=True)
    sys.exit(rc)


if __name__ == "__main__":
    main()
