# shared chaos-test harness: full RESP client (arrays included),
# server process management with stderr capture, convergence helpers.
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

BIN = os.path.join(os.path.dirname(__file__), "..", "target", "debug", "satisfy-server.exe")


class Err(Exception):
    pass


class Client:
    """minimal RESP2 client with proper buffering; supports + - : $ * replies."""

    def __init__(self, port, timeout=5):
        self.s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        self.buf = b""

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass

    def settimeout(self, t):
        self.s.settimeout(t)

    def _fill(self):
        chunk = self.s.recv(65536)
        if not chunk:
            raise ConnectionError("eof")
        self.buf += chunk

    def _line(self):
        while b"\r\n" not in self.buf:
            self._fill()
        line, self.buf = self.buf.split(b"\r\n", 1)
        return line

    def _read_n(self, n):
        while len(self.buf) < n:
            self._fill()
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def send(self, *args):
        parts = [f"*{len(args)}\r\n".encode()]
        for a in args:
            if isinstance(a, str):
                a = a.encode()
            elif isinstance(a, int):
                a = str(a).encode()
            parts.append(f"${len(a)}\r\n".encode() + a + b"\r\n")
        self.s.sendall(b"".join(parts))

    def reply(self):
        line = self._line()
        t, rest = line[:1], line[1:]
        if t == b"+":
            return rest
        if t == b"-":
            raise Err(rest.decode(errors="replace"))
        if t == b":":
            return int(rest)
        if t == b"$":
            n = int(rest)
            if n < 0:
                return None
            body = self._read_n(n + 2)
            return body[:n]
        if t == b"*":
            n = int(rest)
            if n < 0:
                return None
            return [self.reply() for _ in range(n)]
        raise Err(f"bad reply type byte: {line!r}")

    def cmd(self, *args):
        self.send(*args)
        return self.reply()

    def pipeline(self, cmds):
        """cmds: list of tuples. send all, then read all replies.
        errors are returned as Err instances rather than raised."""
        for c in cmds:
            self.send(*c)
        out = []
        for _ in cmds:
            try:
                out.append(self.reply())
            except Err as e:
                out.append(e)
        return out


def start(port, d, logdir, tag):
    errf = open(os.path.join(logdir, f"{tag}.stderr.log"), "wb")
    outf = open(os.path.join(logdir, f"{tag}.stdout.log"), "wb")
    p = subprocess.Popen(
        [BIN, "--port", str(port), "--dir", d, "--workers", "2", "--shards", "4"],
        stdout=outf, stderr=errf)
    p._logfiles = (outf, errf)
    p._errpath = errf.name
    return p


def stop(p):
    if p and p.poll() is None:
        p.kill()
        p.wait()
    if p and hasattr(p, "_logfiles"):
        for f in p._logfiles:
            try:
                f.close()
            except OSError:
                pass


def wait_up(port, tries=100):
    for _ in range(tries):
        try:
            c = Client(port, 1)
            c.cmd("PING")
            c.close()
            return True
        except (OSError, Err, ConnectionError):
            time.sleep(0.1)
    raise RuntimeError(f"port {port} never came up")


def info(c):
    body = c.cmd("INFO")
    if isinstance(body, Err):
        raise body
    out = {}
    for ln in body.decode().split("\r\n"):
        if ":" in ln and not ln.startswith("#"):
            k, v = ln.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def digest(c):
    body = c.cmd("DIGEST")
    rows = []
    for ln in body.decode().strip().split("\r\n"):
        if not ln:
            continue
        i, n, h = ln.split(":")
        rows.append((int(n), int(h)))
    return rows


def wait_converge(pc, rc, timeout=8):
    """wait until primary and replica DIGESTs match; returns (ok, pdig, rdig)"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            pd = digest(pc)
            rd = digest(rc)
            if pd == rd:
                return True, pd, rd
        except (OSError, ConnectionError, Err):
            pass
        time.sleep(0.15)
    try:
        return False, digest(pc), digest(rc)
    except (OSError, ConnectionError, Err) as e:
        return False, str(e), str(e)


def wait_key(rc, key, want, timeout=6):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if rc.cmd("GET", key) == want:
                return True
        except (OSError, ConnectionError, Err):
            pass
        time.sleep(0.1)
    return False


def setup_tmp(tag):
    tmp = tempfile.mkdtemp(prefix=f"satisfy-chaos-{tag}-")
    return tmp


def read_stderr(p, since=0):
    """read the captured stderr of a server process (best effort)."""
    try:
        for f in p._logfiles:
            f.flush()
        with open(p._errpath, "rb") as fh:
            fh.seek(since)
            return fh.read().decode(errors="replace")
    except OSError as e:
        return f"<unreadable: {e}>"


def stderr_size(p):
    try:
        for f in p._logfiles:
            f.flush()
        return os.path.getsize(p._errpath)
    except OSError:
        return 0


def kill_strays():
    """taskkill any satisfy-server.exe left over from crashed runs."""
    subprocess.run(["taskkill", "/F", "/IM", "satisfy-server.exe"],
                   capture_output=True)
