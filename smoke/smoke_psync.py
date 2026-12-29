# live check: replica reconnect within backlog budget -> partial sync,
# past the budget -> full sync. usage: python smoke_psync.py [path-to-satisfy-server]
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

BIN = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
    os.path.dirname(__file__), "..", "target", "debug", "satisfy-server.exe")


def conn(port, timeout=5):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    return s


def cmd(s, *args):
    parts = [f"*{len(args)}\r\n".encode()]
    for a in args:
        a = str(a).encode()
        parts.append(f"${len(a)}\r\n".encode() + a + b"\r\n")
    s.sendall(b"".join(parts))
    return read_reply(s)


def read_reply(s, timeout=5):
    s.settimeout(timeout)
    buf = b""
    while b"\r\n" not in buf:
        chunk = s.recv(4096)
        if not chunk:
            raise ConnectionError("eof")
        buf += chunk
    line, rest = buf.split(b"\r\n", 1)
    if line.startswith(b"$"):
        n = int(line[1:])
        if n < 0:
            return None
        body = rest
        while len(body) < n + 2:
            body += s.recv(4096)
        return body[:n]
    return line


def info(s, key):
    body = cmd(s, "INFO").decode()
    for ln in body.split("\r\n"):
        if ln.startswith(key + ":"):
            return ln.split(":", 1)[1]
    raise KeyError(key)


def start(port, d):
    return subprocess.Popen(
        [BIN, "--port", str(port), "--dir", d, "--workers", "2", "--shards", "4"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def wait_up(port, tries=100):
    for _ in range(tries):
        try:
            c = conn(port, 1)
            cmd(c, "PING")
            c.close()
            return True
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"port {port} never came up")


def main():
    tmp = tempfile.mkdtemp(prefix="satisfy-psync-")
    pdir, rdir = os.path.join(tmp, "p"), os.path.join(tmp, "r")
    primary = replica = None
    try:
        primary = start(7901, pdir)
        wait_up(7901)
        replica = start(7902, rdir)
        wait_up(7902)

        p = conn(7901)
        r = conn(7902)
        cmd(r, "REPLICAOF", "127.0.0.1", "7901")
        time.sleep(1.5)

        for i in range(200):
            cmd(p, "SET", f"k{i}", f"v{i}")
        deadline = time.time() + 5
        while time.time() < deadline:
            if cmd(r, "GET", "k199") == b"v199":
                break
            time.sleep(0.1)
        assert cmd(r, "GET", "k199") == b"v199", "initial replication never converged"
        assert info(p, "repl_fullsyncs") == "1", f"expected 1 fullsync, got {info(p, 'repl_fullsyncs')}"
        print("ok: initial fullsync + convergence")

        # drop the replica, write a little (well within the 8mb backlog), reconnect
        replica.kill()
        replica.wait()
        for i in range(200, 260):
            cmd(p, "SET", f"k{i}", f"v{i}")
        replica = start(7902, rdir)
        wait_up(7902)
        r2 = conn(7902)
        cmd(r2, "REPLICAOF", "127.0.0.1", "7901")
        deadline = time.time() + 5
        while time.time() < deadline:
            if cmd(r2, "GET", "k259") == b"v259":
                break
            time.sleep(0.1)
        assert cmd(r2, "GET", "k259") == b"v259", "partial-sync replication never converged"
        assert info(p, "repl_partials") == "0", "NOTE: replica process restart must fullsync (in-memory offset lost)"
        # process restart loses the in-memory offset, so this one is a fullsync by design
        assert info(p, "repl_fullsyncs") == "2", f"expected 2 fullsyncs, got {info(p, 'repl_fullsyncs')}"
        print("ok: replica restart -> fullsync (in-memory offset lost, by design)")

        # the real partial case: replication stops, primary keeps accepting
        # writes, the replica process lives and resumes in-process — the
        # backlog must deliver exactly the missed window, no fullsync.
        cmd(r2, "REPLICAOF", "no", "one")
        time.sleep(1.0)  # session thread notices REPLICA_STOP within its 100ms tick
        for i in range(260, 300):
            cmd(p, "SET", f"k{i}", f"v{i}")
        cmd(r2, "REPLICAOF", "127.0.0.1", "7901")  # resume in the same process
        deadline = time.time() + 5
        while time.time() < deadline:
            try:
                if cmd(r2, "GET", "k299") == b"v299":
                    break
            except OSError:
                pass
            time.sleep(0.1)
        assert cmd(r2, "GET", "k299") == b"v299", "same-process resync never converged"
        partials = int(info(p, "repl_partials"))
        fulls = int(info(p, "repl_fullsyncs"))
        print(f"repl_partials={partials} repl_fullsyncs={fulls}")
        assert partials >= 1, f"expected a partial sync, got partials={partials} fullsyncs={fulls}"
        print("ok: same-process reconnect -> PARTIAL sync, backlog used")

        # overflow the 8mb backlog while stopped -> resume must fullsync
        cmd(r2, "REPLICAOF", "no", "one")
        time.sleep(1.0)
        big = "x" * 100_000
        for i in range(100):  # ~10mb of records, past the 8mb cap
            cmd(p, "SET", f"big{i}", big)
        fulls_before = int(info(p, "repl_fullsyncs"))
        cmd(r2, "REPLICAOF", "127.0.0.1", "7901")
        deadline = time.time() + 15
        while time.time() < deadline:
            try:
                if cmd(r2, "GET", "big99") == big.encode():
                    break
            except OSError:
                pass
            time.sleep(0.2)
        assert cmd(r2, "GET", "big99") == big.encode(), "overflow resync never converged"
        fulls_after = int(info(p, "repl_fullsyncs"))
        assert fulls_after > fulls_before, "expected fallback to fullsync after backlog overflow"
        print("ok: backlog overflow -> fallback to fullsync")

        print("PSYNC SMOKE: all passed")
    finally:
        for proc in (replica, primary):
            if proc and proc.poll() is None:
                proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
