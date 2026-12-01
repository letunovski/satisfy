import socket, time, threading

HOST, PORT = "127.0.0.1", 7803

def conn():
    s = socket.create_connection((HOST, PORT), timeout=10)
    return s

def cmd(s, *a):
    req = b"*%d\r\n" % len(a)
    for x in a:
        if isinstance(x, str): x = x.encode()
        req += b"$%d\r\n%s\r\n" % (len(x), x)
    s.sendall(req)

def read_reply(s, timeout=10):
    s.settimeout(timeout)
    buf = b""
    def need(n):
        nonlocal buf
        while len(buf) < n:
            d = s.recv(65536)
            if not d: raise IOError("closed")
            buf += d
    def line():
        nonlocal buf
        while b"\r\n" not in buf:
            d = s.recv(65536)
            if not d: raise IOError("closed")
            buf += d
        l, buf = buf.split(b"\r\n", 1)
        return l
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

def check(name, got, want):
    ok = got == want
    print(("PASS" if ok else "FAIL"), name, "->", got if ok else f"got {got!r} want {want!r}")
    return ok

ok = True

# 1) BLPOP immediate
c1 = conn()
cmd(c1, "LPUSH", "q", "hello")
ok &= check("LPUSH", read_reply(c1), 1)
cmd(c1, "BLPOP", "q", "1")
ok &= check("BLPOP immediate", read_reply(c1), [b"q", b"hello"])

# 2) BLPOP timeout -> nil
t0 = time.time()
cmd(c1, "BLPOP", "q2", "0.3")
r = read_reply(c1, 5)
dt = time.time() - t0
ok &= check("BLPOP timeout nil", r, None)
print("   (blocked %.2fs)" % dt)

# 3) BLPOP parked, another conn LPUSHes -> wakes
c2 = conn()
res = {}
def waiter():
    cmd(c1, "BLPOP", "q3", "5")
    res["r"] = read_reply(c1, 10)
th = threading.Thread(target=waiter); th.start()
time.sleep(0.3)
cmd(c2, "LPUSH", "q3", "woken")
read_reply(c2)
th.join(6)
ok &= check("BLPOP woke on LPUSH", res.get("r"), [b"q3", b"woken"])

# 4) XREAD BLOCK timeout
t0 = time.time()
cmd(c1, "XREAD", "BLOCK", "300", "STREAMS", "mystream", "0")
r = read_reply(c1, 5)
dt = time.time() - t0
ok &= check("XREAD BLOCK timeout", r, None)
print("   (blocked %.2fs)" % dt)

# 5) XREAD BLOCK wakes on XADD
def xwaiter():
    cmd(c1, "XREAD", "BLOCK", "5000", "STREAMS", "sx", "0")
    res["x"] = read_reply(c1, 10)
th = threading.Thread(target=xwaiter); th.start()
time.sleep(0.3)
cmd(c2, "XADD", "sx", "1-1", "f", "v")
r2 = read_reply(c2)
th.join(6)
rx = res.get("x")
ok &= check("XREAD BLOCK woke", rx is not None and rx[0][0] == b"sx" and len(rx[0][1]) == 1, True)
print("   got:", rx)

# 6) BLMOVE parked
def mwaiter():
    cmd(c1, "BLMOVE", "src", "dst", "LEFT", "RIGHT", "5")
    res["m"] = read_reply(c1, 10)
th = threading.Thread(target=mwaiter); th.start()
time.sleep(0.3)
cmd(c2, "LPUSH", "src", "mv")
read_reply(c2)
th.join(6)
ok &= check("BLMOVE woke", res.get("m"), b"mv")
cmd(c2, "LRANGE", "dst", "0", "-1")
ok &= check("BLMOVE landed in dst", read_reply(c2), [b"mv"])

# 7) parked conn disconnect doesn't crash (waiter purge)
c3 = conn()
cmd(c3, "BLPOP", "dead", "0")
time.sleep(0.2)
c3.close()
cmd(c2, "LPUSH", "dead", "x")  # should not crash, no panic
ok &= check("LPUSH to dead-waiter key", read_reply(c2), 1)
cmd(c2, "PING")
ok &= check("server alive after waiter purge", read_reply(c2), "PONG")

# 8) WATCH: clean path executes
cmd(c1, "SET", "w", "1")
read_reply(c1)
cmd(c1, "WATCH", "w")
ok &= check("WATCH", read_reply(c1), "OK")
cmd(c1, "MULTI")
ok &= check("MULTI", read_reply(c1), "OK")
cmd(c1, "SET", "w", "2")
ok &= check("queued", read_reply(c1), "QUEUED")
cmd(c1, "EXEC")
ok &= check("EXEC clean", read_reply(c1), ["OK"])
cmd(c1, "GET", "w")
ok &= check("txn applied", read_reply(c1), b"2")

# 9) WATCH: touched key aborts EXEC
cmd(c1, "WATCH", "w")
read_reply(c1)
cmd(c1, "MULTI")
read_reply(c1)
cmd(c1, "INCR", "w")
read_reply(c1)
cmd(c2, "SET", "w", "999")  # another conn dirties it
read_reply(c2)
cmd(c1, "EXEC")
ok &= check("EXEC aborts on dirty watch", read_reply(c1), None)
cmd(c1, "GET", "w")
ok &= check("txn not applied", read_reply(c1), b"999")

# 10) WATCH on missing key, created by other conn -> abort
cmd(c1, "DEL", "wk")
read_reply(c1)
cmd(c1, "WATCH", "wk")
read_reply(c1)
cmd(c1, "MULTI")
read_reply(c1)
cmd(c1, "SET", "x", "1")
read_reply(c1)
cmd(c2, "SET", "wk", "now")
read_reply(c2)
cmd(c1, "EXEC")
ok &= check("watch missing-key create aborts", read_reply(c1), None)

# 11) WATCH inside MULTI -> error
cmd(c1, "MULTI")
read_reply(c1)
cmd(c1, "WATCH", "w")
ok &= check("WATCH in MULTI", isinstance(read_reply(c1), Exception), True)
cmd(c1, "DISCARD")
ok &= check("DISCARD", read_reply(c1), "OK")

# 12) UNWATCH clears: modify then EXEC proceeds
cmd(c1, "WATCH", "w")
read_reply(c1)
cmd(c1, "UNWATCH")
read_reply(c1)
cmd(c2, "SET", "w", "5")
read_reply(c2)
cmd(c1, "MULTI")
read_reply(c1)
cmd(c1, "GET", "w")
read_reply(c1)
cmd(c1, "EXEC")
ok &= check("EXEC after UNWATCH", read_reply(c1), [b"5"])

# 13) GEO
cmd(c1, "GEOADD", "geo", "13.361389", "38.115556", "Palermo")
ok &= check("GEOADD", read_reply(c1), 1)
cmd(c1, "GEOADD", "geo", "15.087269", "37.502669", "Catania")
read_reply(c1)
cmd(c1, "GEODIST", "geo", "Palermo", "Catania", "km")
d = read_reply(c1)
dd = float(d) if d else -1
ok &= check("GEODIST ~166km", 160 < dd < 175, True)
cmd(c1, "GEOPOS", "geo", "Palermo", "Nope")
gp = read_reply(c1)
ok &= check("GEOPOS", gp[0] is not None and abs(float(gp[0][0]) - 13.3613) < 0.01 and gp[1] is None, True)
cmd(c1, "GEOHASH", "geo", "Palermo")
gh = read_reply(c1)
ok &= check("GEOHASH starts sqc8b49rny", gh is not None and gh[0].startswith(b"sqc8b49rny"), True)
cmd(c1, "GEOSEARCH", "geo", "FROMMEMBER", "Palermo", "BYRADIUS", "200", "km", "ASC")
gr = read_reply(c1)
ok &= check("GEOSEARCH radius", gr, [b"Palermo", b"Catania"])
cmd(c1, "GEOSEARCH", "geo", "FROMMEMBER", "Palermo", "BYRADIUS", "100", "km")
ok &= check("GEOSEARCH 100km", read_reply(c1), [b"Palermo"])
cmd(c1, "GEORADIUS", "geo", "15", "37", "200", "km", "WITHDIST", "COUNT", "1", "ASC")
grr = read_reply(c1)
ok &= check("GEORADIUS WITHDIST COUNT ASC", grr is not None and grr[0][0] == b"Catania", True)
cmd(c1, "GEOSEARCHSTORE", "gd", "geo", "FROMLONLAT", "13", "38", "BYRADIUS", "500", "km")
ok &= check("GEOSEARCHSTORE", read_reply(c1), 2)
cmd(c1, "ZRANGE", "gd", "0", "-1")
ok &= check("stored members", read_reply(c1), [b"Palermo", b"Catania"])

# 14) consumer groups
cmd(c1, "DEL", "cg", "cg2")
read_reply(c1)
# create on missing key without MKSTREAM -> err
cmd(c1, "XGROUP", "CREATE", "cg", "g1", "0")
r = read_reply(c1)
ok &= check("XGROUP CREATE missing key errs", isinstance(r, Exception), True)
cmd(c1, "XADD", "cg", "1-1", "f", "a")
read_reply(c1)
cmd(c1, "XADD", "cg", "1-2", "f", "b")
read_reply(c1)
cmd(c1, "XGROUP", "CREATE", "cg", "g1", "0")
ok &= check("XGROUP CREATE", read_reply(c1), "OK")
# dup group -> BUSYGROUP
cmd(c1, "XGROUP", "CREATE", "cg", "g1", "0")
r = read_reply(c1)
ok &= check("dup group BUSYGROUP", isinstance(r, Exception) and b"BUSYGROUP" in str(r).encode(), True)
# read new entries
cmd(c1, "XREADGROUP", "GROUP", "g1", "alice", "COUNT", "10", "STREAMS", "cg", ">")
r = read_reply(c1)
ok &= check("XREADGROUP > delivers", r is not None and len(r[0][1]) == 2, True)
# again -> nothing new -> nil
cmd(c1, "XREADGROUP", "GROUP", "g1", "alice", "STREAMS", "cg", ">")
ok &= check("XREADGROUP > empty nil", read_reply(c1), None)
# pending summary
cmd(c1, "XPENDING", "cg", "g1")
r = read_reply(c1)
ok &= check("XPENDING summary", r is not None and r[0] == 2 and r[1] == b"1-1" and r[2] == b"1-2" and r[3][0][0] == b"alice", True)
# explicit id re-read of own PEL
cmd(c1, "XREADGROUP", "GROUP", "g1", "alice", "STREAMS", "cg", "0")
r = read_reply(c1)
ok &= check("XREADGROUP 0 re-delivers pel", r is not None and len(r[0][1]) == 2, True)
# ack one
cmd(c1, "XACK", "cg", "g1", "1-1")
ok &= check("XACK", read_reply(c1), 1)
cmd(c1, "XPENDING", "cg", "g1")
ok &= check("XPENDING after ack", read_reply(c1)[0], 1)
# claim by bob
cmd(c1, "XCLAIM", "cg", "g1", "bob", "0", "1-2")
r = read_reply(c1)
ok &= check("XCLAIM returns entry", r is not None and r[0][0] == b"1-2", True)
cmd(c1, "XPENDING", "cg", "g1", "0", "+", "10", "bob")
r = read_reply(c1)
ok &= check("XPENDING range consumer", r is not None and len(r) == 1 and r[0][1] == b"bob", True)
# new entry, blocked XREADGROUP woken by XADD
def cgwaiter():
    s2 = conn()
    cmd(s2, "XREADGROUP", "GROUP", "g1", "alice", "BLOCK", "5000", "STREAMS", "cg", ">")
    try:
        got.append(("blocked_xrg", read_reply(s2, timeout=8)))
    except Exception as ex:
        got.append(("blocked_xrg", ex))
    s2.close()
got = []
t = threading.Thread(target=cgwaiter); t.start()
time.sleep(0.3)
cmd(c1, "XADD", "cg", "1-3", "f", "c")
read_reply(c1)
t.join(8)
ok &= check("blocked XREADGROUP woke", got and got[0][1] is not None and got[0][1][0][1][0][0] == b"1-3", True)
# NOACK
cmd(c1, "XADD", "cg", "1-4", "f", "d")
read_reply(c1)
cmd(c1, "XREADGROUP", "GROUP", "g1", "alice", "NOACK", "STREAMS", "cg", ">")
r = read_reply(c1)
ok &= check("XREADGROUP NOACK delivers", r is not None and len(r[0][1]) == 1, True)
cmd(c1, "XPENDING", "cg", "g1")
ok &= check("NOACK leaves no pel", read_reply(c1)[0], 2)
# MKSTREAM on missing key
cmd(c1, "XGROUP", "CREATE", "cg2", "g9", "$", "MKSTREAM")
ok &= check("MKSTREAM create", read_reply(c1), "OK")
cmd(c1, "XLEN", "cg2")
ok &= check("mkstream empty stream", read_reply(c1), 0)
# XINFO GROUPS
cmd(c1, "XINFO", "GROUPS", "cg")
r = read_reply(c1)
ok &= check("XINFO GROUPS", r is not None and r[0][1] == b"g1", True)
# DESTROY
cmd(c1, "XGROUP", "DESTROY", "cg", "g1")
ok &= check("XGROUP DESTROY", read_reply(c1), 1)
cmd(c1, "XREADGROUP", "GROUP", "g1", "alice", "STREAMS", "cg", ">")
r = read_reply(c1)
ok &= check("destroyed group NOGROUP", isinstance(r, Exception) and b"NOGROUP" in str(r).encode(), True)

print("\nALL OK" if ok else "\nSOME FAILED")
