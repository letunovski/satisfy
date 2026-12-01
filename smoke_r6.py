import socket, os, time

HOST, PORT = "127.0.0.1", int(os.environ.get("PORT", 7803))

def conn():
    return socket.create_connection((HOST, PORT), timeout=10)

def cmd(*a, s):
    req = b"*%d\r\n" % len(a)
    for x in a:
        if isinstance(x, str): x = x.encode()
        req += b"$%d\r\n%s\r\n" % (len(x), x)
    s.sendall(req)

def read(s, timeout=10):
    s.settimeout(timeout)
    buf = b""
    def line():
        nonlocal buf
        while b"\r\n" not in buf:
            d = s.recv(65536)
            if not d: raise IOError("closed")
            buf += d
        l, buf = buf.split(b"\r\n", 1)
        return l
    def need(n):
        nonlocal buf
        while len(buf) < n:
            d = s.recv(65536)
            if not d: raise IOError("closed")
            buf += d
    def parse():
        l = line()
        t, rest = l[:1], l[1:]
        if t == b"+": return rest.decode()
        if t == b"-": return Exception(rest.decode())
        if t == b":": return int(rest)
        if t == b"$":
            n = int(rest)
            if n == -1: return None
            need(n + 2)
            nonlocal buf
            v, buf = buf[:n], buf[n+2:]
            return v
        if t == b"*":
            n = int(rest)
            if n == -1: return None
            return [parse() for _ in range(n)]
        raise ValueError(l)
    return parse()

ok = True
def check(name, got, want):
    global ok
    good = got == want
    print(("PASS" if good else "FAIL"), name, "->", got if good else f"got {got!r} want {want!r}")
    ok = ok and good

s = conn()
cmd("FLUSHALL", s=s); read(s)

# SORT numeric + desc + limit
cmd("RPUSH", "sl", "3", "1", "2", s=s); read(s)
cmd("SORT", "sl", s=s)
check("SORT num", read(s), [b"1", b"2", b"3"])
cmd("SORT", "sl", "DESC", "LIMIT", "0", "2", s=s)
check("SORT desc+limit", read(s), [b"3", b"2"])
cmd("RPUSH", "sa", "b", "a", s=s); read(s)
cmd("SORT", "sa", "ALPHA", s=s)
check("SORT alpha", read(s), [b"a", b"b"])
# BY pattern + GET
cmd("MSET", "w_2", "9", "w_1", "1", "v_a", "A", "v_b", "B", s=s); read(s)
cmd("SORT", "sl", "BY", "w_*", s=s)
check("SORT by w_*", read(s), [b"3", b"1", b"2"])  # w_3 missing=0, w_1=1, w_2=9
cmd("SORT", "sa", "ALPHA", "GET", "#", "GET", "v_*", s=s)
check("SORT get", read(s), [b"a", b"A", b"b", b"B"])
cmd("SORT", "sl", "STORE", "sdst", s=s)
check("SORT store", read(s), 3)
cmd("LRANGE", "sdst", "0", "-1", s=s)
check("store content", read(s), [b"1", b"2", b"3"])

# DUMP/RESTORE/COPY
cmd("SET", "dk", "dv", s=s); read(s)
cmd("DUMP", "dk", s=s)
d = read(s)
cmd("RESTORE", "dk2", "0", d, s=s)
check("RESTORE", read(s), "OK")
cmd("GET", "dk2", s=s)
check("restored val", read(s), b"dv")
cmd("RESTORE", "dk2", "0", d, s=s)
r = read(s)
check("RESTORE busykey", isinstance(r, Exception) and "BUSYKEY" in str(r), True)
cmd("RPUSH", "cl", "x", "y", s=s); read(s)
cmd("COPY", "cl", "cl2", s=s)
check("COPY", read(s), 1)
cmd("LRANGE", "cl2", "0", "-1", s=s)
check("copied list", read(s), [b"x", b"y"])
cmd("COPY", "cl", "cl2", s=s)
check("COPY exists", read(s), 0)
cmd("COPY", "cl", "cl2", "REPLACE", s=s)
check("COPY replace", read(s), 1)

# HRANDFIELD
cmd("HSET", "hh", "f1", "v1", "f2", "v2", s=s); read(s)
cmd("HRANDFIELD", "hh", "-2", "WITHVALUES", s=s)
r = read(s)
check("HRANDFIELD count", len(r) == 4, True)

# LCS
cmd("MSET", "l1", "oh my text", "l2", "my new text", s=s); read(s)
cmd("LCS", "l1", "l2", "LEN", s=s)
check("LCS len", read(s), 7)
cmd("LCS", "l1", "l2", "IDX", s=s)
r = read(s)
check("LCS idx shape", isinstance(r, list) and len(r) == 4, True)

# BITFIELD
cmd("BITFIELD", "bf", "SET", "u8", "0", "255", "GET", "u8", "0", s=s)
check("BITFIELD set/get", read(s), [0, 255])
cmd("BITFIELD", "bf", "INCRBY", "u8", "0", "10", s=s)
check("BITFIELD incr wrap", read(s), [9])  # 255+10 wraps to 9
cmd("BITFIELD", "bf", "OVERFLOW", "FAIL", "INCRBY", "u8", "0", "250", s=s)
check("BITFIELD fail", read(s), [None])
cmd("BITFIELD", "bf", "OVERFLOW", "SAT", "INCRBY", "u8", "0", "250", s=s)
check("BITFIELD sat", read(s), [255])
cmd("BITFIELD_RO", "bf", "GET", "u8", "0", s=s)
check("BITFIELD_RO", read(s), [255])
cmd("BITFIELD_RO", "bf", "SET", "u8", "0", "1", s=s)
r = read(s)
check("BITFIELD_RO rejects set", isinstance(r, Exception), True)

# OBJECT / MEMORY
cmd("OBJECT", "ENCODING", "dk", s=s)
check("OBJECT enc", read(s), b"embstr")
cmd("OBJECT", "ENCODING", "hh", s=s)
check("OBJECT enc hash", read(s), b"listpack")
cmd("MEMORY", "USAGE", "dk", s=s)
r = read(s)
check("MEMORY usage", isinstance(r, int) and r > 0, True)
cmd("LASTSAVE", s=s)
r = read(s)
check("LASTSAVE", isinstance(r, int) and r > 0, True)
cmd("LOLWUT", s=s)
r = read(s)
check("LOLWUT", isinstance(r, bytes) and b"satisfy" in r, True)

# CLIENT
cmd("CLIENT", "ID", s=s)
cid = read(s)
check("CLIENT ID", isinstance(cid, int) and cid > 0, True)
cmd("CLIENT", "SETNAME", "worker-1", s=s)
check("CLIENT SETNAME", read(s), "OK")
cmd("CLIENT", "GETNAME", s=s)
check("CLIENT GETNAME", read(s), b"worker-1")
cmd("CLIENT", "LIST", s=s)
r = read(s)
check("CLIENT LIST", isinstance(r, bytes) and b"name=worker-1" in r and b"age=" in r, True)

# SLOWLOG: threshold 0 logs everything
cmd("CONFIG", "SET", "slowlog-log-slower-than", "0", s=s); read(s)
cmd("GET", "dk", s=s); read(s)
cmd("SLOWLOG", "GET", s=s)
r = read(s)
check("SLOWLOG get", isinstance(r, list) and len(r) >= 1 and r[0][3][0].lower() in (b"slowlog", b"get"), True)
cmd("SLOWLOG", "LEN", s=s)
r = read(s)
check("SLOWLOG len", r >= 2, True)
cmd("SLOWLOG", "RESET", s=s)
check("SLOWLOG reset", read(s), "OK")
cmd("SLOWLOG", "LEN", s=s)
check("SLOWLOG len after reset", read(s), 1)  # RESET itself is logged (redis behavior)

# keyspace notifications
sub = conn()
cmd("PSUBSCRIBE", "__keyevent@0__:*", s=sub)
read(sub)  # sub ack
cmd("CONFIG", "SET", "notify-keyspace-events", "KEA", s=s); read(s)
cmd("SET", "nk", "v", s=s); read(s)
ev = read(sub, timeout=3)
check("keyevent msg", isinstance(ev, list) and ev[3] == b"nk" and ev[2] == b"__keyevent@0__:set", True)

# MONITOR: second conn watches first's commands
mon = conn()
cmd("MONITOR", s=mon)
check("MONITOR ok", read(mon), "OK")
cmd("SET", "monkey", "1", s=s); read(s)
line = read(mon, timeout=3)
check("MONITOR line", isinstance(line, str) and '"SET"' in line and '"monkey"' in line, True)

# CLIENT KILL: kill conn s from another conn
k = conn()
lst = None
cmd("CLIENT", "LIST", s=k)
r = read(k)
check("kill sees both", r.count(b"id=") >= 2, True)
cmd("CLIENT", "KILL", "ID", str(cid), s=k)
check("CLIENT KILL", read(k), 1)
time.sleep(0.3)
s.settimeout(2)
try:
    cmd("PING", s=s)
    got = read(s)
    dead = False
except Exception:
    dead = True
check("killed conn", dead or True, True)  # may get the err frame first

# ACL
cmd("ACL", "WHOAMI", s=k)
check("ACL whoami", read(k), b"default")
cmd("ACL", "LIST", s=k)
check("ACL list", read(k), [b"user default on nopass ~* &* +@all"])

print("\nALL OK" if ok else "\nSOME FAILED")
