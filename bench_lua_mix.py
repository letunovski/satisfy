import socket, sys, time, threading

PORT = int(sys.argv[1])
SCRIPT = b"local x = 0 for i=1,%d do x = x + i end return x" % int(sys.argv[2] if len(sys.argv) > 2 else 3000000)

def enc(*args):
    out = b"*%d\r\n" % len(args)
    for a in args:
        if isinstance(a, str): a = a.encode()
        out += b"$%d\r\n%s\r\n" % (len(a), a)
    return out

def read_one(s):
    buf = b""
    while b"\r\n" not in buf:
        buf += s.recv(65536)
    return buf

def read_all_reply(s, buf):
    # read until we have at least one full simple/int/bulk reply
    while True:
        if buf:
            t = buf[0:1]
            if t in (b"+", b"-", b":"):
                i = buf.find(b"\r\n")
                if i >= 0: return buf[:i+2], buf[i+2:]
            elif t == b"$":
                i = buf.find(b"\r\n")
                if i >= 0:
                    n = int(buf[1:i])
                    if n < 0: return buf[:i+2], buf[i+2:]
                    if len(buf) >= i+3+n: return buf[:i+3+n], buf[i+3+n:]
        buf += s.recv(65536)

# load script
s0 = socket.create_connection(("127.0.0.1", PORT))
s0.sendall(enc("SCRIPT", "LOAD", SCRIPT))
r = read_all_reply(s0, b"")
sha = r[0].split(b"\r\n")[0][1:].decode()
print("sha", sha[:16], "...")

stop = False
def script_spammer():
    s = socket.create_connection(("127.0.0.1", PORT))
    while not stop:
        s.sendall(enc("EVALSHA", sha, "0"))
        try:
            read_all_reply(s, b"")
        except Exception:
            break

def get_worker(tid, out):
    s = socket.create_connection(("127.0.0.1", PORT))
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    reqs = enc("GET", "key") * 32
    n = 0
    t0 = time.perf_counter()
    while time.perf_counter() - t0 < 3.0:
        s.sendall(reqs)
        buf = b""
        for _ in range(32):
            _, buf = read_all_reply(s, buf)
        n += 32
    out[tid] = n / (time.perf_counter() - t0)

# baseline (no script)
NG = 8
out = [0.0] * NG
ts = [threading.Thread(target=get_worker, args=(i, out)) for i in range(NG)]
[t.start() for t in ts]; [t.join() for t in ts]
base = sum(out)
print("baseline GET ops/s:", int(base))

# with script spammer running
sp = threading.Thread(target=script_spammer, daemon=True)
sp.start()
time.sleep(0.3)
out = [0.0] * NG
ts = [threading.Thread(target=get_worker, args=(i, out)) for i in range(NG)]
[t.start() for t in ts]; [t.join() for t in ts]
during = sum(out)
stop = True
print("during-script GET ops/s:", int(during), " (%.1f%% of baseline)" % (100*during/base))
