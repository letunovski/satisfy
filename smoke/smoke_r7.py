import socket, sys, time

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 7830
passed = failed = 0

def conn():
    s = socket.create_connection(("127.0.0.1", PORT))
    s.settimeout(10)
    return s

def enc(*args):
    out = b"*%d\r\n" % len(args)
    for a in args:
        if isinstance(a, int):
            a = str(a)
        if isinstance(a, str):
            a = a.encode()
        out += b"$%d\r\n%s\r\n" % (len(a), a)
    return out

def rd(s, buf):
    while True:
        if buf:
            first = buf[0:1]
            if first == b"+":
                i = buf.index(b"\r\n")
                return buf[1:i].decode(), buf[i+2:]
            if first == b"-":
                i = buf.index(b"\r\n")
                return {"err": buf[1:i].decode()}, buf[i+2:]
            if first == b":":
                i = buf.index(b"\r\n")
                return int(buf[1:i]), buf[i+2:]
            if first == b"$":
                i = buf.index(b"\r\n")
                n = int(buf[1:i])
                if n < 0:
                    return None, buf[i+2:]
                return buf[i+2:i+2+n], buf[i+2+n+2:]
            if first == b"~":
                i = buf.index(b"\r\n")
                n = int(buf[1:i])
                buf = buf[i+2:]
                items = []
                for _ in range(n):
                    v, buf = rd_data(s, buf)
                    items.append(v)
                return set(items), buf
            if first in (b"*", b"%"):
                i = buf.index(b"\r\n")
                n = int(buf[1:i])
                buf = buf[i+2:]
                if n < 0:
                    return None, buf
                items = []
                for _ in range(n * (2 if first == b"%" else 1)):
                    v, buf = rd_data(s, buf)
                    items.append(v)
                return items, buf
            if first == b"_":
                return None, buf[3:]
            if first == b",":
                i = buf.index(b"\r\n")
                return float(buf[1:i]), buf[i+2:]
            raise RuntimeError("bad proto %r" % buf[:20])
        buf += s.recv(65536)
        if not buf:
            raise RuntimeError("closed")

def rd_data(s, buf):
    while True:
        try:
            return rd(s, buf)
        except IndexError:
            buf += s.recv(65536)
        except ValueError:
            buf += s.recv(65536)

def cmd(s, buf, *args):
    s.sendall(enc(*args))
    v, buf = rd_data(s, buf)
    return v, buf

def check(name, got, want):
    global passed, failed
    if isinstance(want, set):
        ok = got == want
    else:
        ok = got == want
    if ok:
        passed += 1
        print("PASS", name)
    else:
        failed += 1
        print("FAIL", name, "got", repr(got), "want", repr(want))

s = conn()
buf = b""

# ---- HyperLogLog ----
v, buf = cmd(s, buf, "PFADD", "h1", "a", "b", "c")
check("pfadd new", v, 1)
v, buf = cmd(s, buf, "PFADD", "h1", "a", "b")
check("pfadd same", v, 0)
v, buf = cmd(s, buf, "PFADD", "h1", "d")
check("pfadd one", v, 1)
v, buf = cmd(s, buf, "PFCOUNT", "h1")
check("pfcount ~4", 3 <= v <= 5, True)
v, buf = cmd(s, buf, "PFADD", "h2", "c", "d", "e")
v, buf = cmd(s, buf, "PFCOUNT", "h1", "h2")
check("pfcount union", 4 <= v <= 6, True)
v, buf = cmd(s, buf, "PFMERGE", "h3", "h1", "h2")
check("pfmerge", v, "OK")
v, buf = cmd(s, buf, "PFCOUNT", "h3")
check("pfcount merged", 4 <= v <= 6, True)
v, buf = cmd(s, buf, "PFCOUNT", "nosuch")
check("pfcount missing", v, 0)
v, buf = cmd(s, buf, "PFADD", "hstr", "x")
v, buf = cmd(s, buf, "TYPE", "hstr")
check("hll type", v, "string")
# big-ish cardinality sanity
elems = ["u%d" % i for i in range(2000)]
v, buf = cmd(s, buf, "PFADD", "hbig", *elems)
v, buf = cmd(s, buf, "PFCOUNT", "hbig")
check("pfcount 2000 within 5%", 1900 <= v <= 2100, True)
v, buf = cmd(s, buf, "SET", "plain", "v")
v, buf = cmd(s, buf, "PFCOUNT", "plain")
check("pfcount non-hll errs", isinstance(v, dict) and "err" in v, True)

# ---- SSCAN/HSCAN/ZSCAN ----
s.sendall(enc("SADD", "sc", *[b"m%d" % i for i in range(50)]))
buf += b""
_, buf = rd_data(s, buf)
seen = set()
cur = "0"
for _ in range(100):
    v, buf = cmd(s, buf, "SSCAN", "sc", cur)
    cur = v[0].decode()
    seen.update(x.decode() for x in v[1])
    if cur == "0":
        break
check("sscan walks all", len(seen), 50)
v, buf = cmd(s, buf, "SSCAN", "sc", "0", "MATCH", "m4*")
check("sscan match", set(x.decode() for x in v[1]) <= {"m%d" % i for i in range(4, 50)}, True)

for i in range(30):
    _, buf = cmd(s, buf, "HSET", "hc", "f%d" % i, "v%d" % i)
seenf = set()
cur = "0"
for _ in range(100):
    v, buf = cmd(s, buf, "HSCAN", "hc", cur)
    cur = v[0].decode()
    it = v[1]
    for i in range(0, len(it), 2):
        seenf.add((it[i].decode(), it[i+1].decode()))
    if cur == "0":
        break
check("hscan walks all", len(seenf), 30)

_, buf = cmd(s, buf, "ZADD", "zc", *sum(([str(i), "z%d" % i] for i in range(30)), []))
seenm = set()
cur = "0"
for _ in range(100):
    v, buf = cmd(s, buf, "ZSCAN", "zc", cur)
    cur = v[0].decode()
    it = v[1]
    for i in range(0, len(it), 2):
        seenm.add(it[i].decode())
    if cur == "0":
        break
check("zscan walks all", len(seenm), 30)
v, buf = cmd(s, buf, "ZSCAN", "zc", "0", "COUNT", 5)
check("zscan scores paired", all(isinstance(v[1][i+1], bytes) for i in range(0, len(v[1]), 2)), True)

# ---- LMPOP / ZMPOP ----
_, buf = cmd(s, buf, "RPUSH", "lk", "a", "b", "c")
_, buf = cmd(s, buf, "RPUSH", "lk2", "x", "y")
v, buf = cmd(s, buf, "LMPOP", "2", "nokey", "lk", "LEFT")
check("lmpop skips empty", v, [b"lk", [b"a"]])
v, buf = cmd(s, buf, "LMPOP", "1", "lk", "RIGHT", "COUNT", "2")
check("lmpop right count", v, [b"lk", [b"c", b"b"]])
v, buf = cmd(s, buf, "LMPOP", "1", "nokey", "LEFT")
check("lmpop nil", v, None)
v, buf = cmd(s, buf, "ZMPOP", "1", "zc", "MIN", "COUNT", "2")
check("zmpop min", v[0] == b"zc" and len(v[1]) == 4, True)
v, buf = cmd(s, buf, "ZMPOP", "1", "zc", "MAX")
check("zmpop max", v[0] == b"zc" and len(v[1]) == 2, True)
v, buf = cmd(s, buf, "ZMPOP", "1", "zc", "MIN", "COUNT", "100")
check("zmpop drains", isinstance(v, list), True)
v, buf = cmd(s, buf, "ZMPOP", "1", "zc", "MIN")
check("zmpop nil", v, None)

# ---- XSETID ----
_, buf = cmd(s, buf, "XADD", "xs", "100-1", "f", "1")
v, buf = cmd(s, buf, "XSETID", "xs", "50-0")
check("xsetid", v, "OK")
v, buf = cmd(s, buf, "XADD", "xs", "50-1", "f", "2")
check("xadd after setid", v == b"50-1", True)
v, buf = cmd(s, buf, "XADD", "xs", "49-9", "f", "3")
check("xadd below setid errs", isinstance(v, dict) and "err" in v, True)
v, buf = cmd(s, buf, "XSETID", "nokey", "1-1")
check("xsetid missing errs", isinstance(v, dict) and "err" in v, True)

# ---- EXPIRE flags ----
_, buf = cmd(s, buf, "SET", "exk", "v")
v, buf = cmd(s, buf, "EXPIRE", "exk", "100", "NX")
check("expire nx no-ttl", v, 1)
v, buf = cmd(s, buf, "EXPIRE", "exk", "200", "NX")
check("expire nx has-ttl", v, 0)
v, buf = cmd(s, buf, "EXPIRE", "exk", "200", "XX")
check("expire xx", v, 1)
v, buf = cmd(s, buf, "EXPIRE", "exk", "50", "GT")
check("expire gt smaller", v, 0)
v, buf = cmd(s, buf, "EXPIRE", "exk", "300", "GT")
check("expire gt bigger", v, 1)
v, buf = cmd(s, buf, "EXPIRE", "exk", "10", "LT")
check("expire lt", v, 1)
v, buf = cmd(s, buf, "EXPIRE", "nokey", "10", "XX")
check("expire xx missing", v, 0)
v, buf = cmd(s, buf, "EXPIRE", "exk", "10", "NX", "XX")
check("expire nx+xx errs", isinstance(v, dict) and "err" in v, True)

# ---- OBJECT IDLETIME/FREQ ----
_, buf = cmd(s, buf, "SET", "ok1", "v")
for _ in range(5):
    _, buf = cmd(s, buf, "GET", "ok1")
v, buf = cmd(s, buf, "OBJECT", "FREQ", "ok1")
check("object freq grew", isinstance(v, int) and v > 0, True)
v, buf = cmd(s, buf, "OBJECT", "IDLETIME", "ok1")
check("object idletime int", isinstance(v, int) and v >= 0, True)
v, buf = cmd(s, buf, "OBJECT", "FREQ", "nokey")
check("object freq missing", v, None)

# ---- DEBUG / CLUSTER / BGSAVE ----
v, buf = cmd(s, buf, "DEBUG", "SLEEP", "0")
check("debug sleep", v, "OK")
v, buf = cmd(s, buf, "DEBUG", "OBJECT", "ok1")
check("debug object", isinstance(v, str) and "encoding:" in v, True)
v, buf = cmd(s, buf, "CLUSTER", "INFO")
check("cluster info", isinstance(v, bytes) and b"cluster_enabled:0" in v, True)
v, buf = cmd(s, buf, "CLUSTER", "MYID")
check("cluster myid", isinstance(v, bytes) and len(v) == 64, True)
v, buf = cmd(s, buf, "CLUSTER", "SLOTS")
check("cluster slots", v, [])
v, buf = cmd(s, buf, "BGSAVE")
check("bgsave", v == "Background saving started", True)
time.sleep(0.3)

# ---- BZPOPMIN / BLMPOP / BZMPOP ----
v, buf = cmd(s, buf, "BZPOPMIN", "nozkey", "0.2")
check("bzpopmin timeout", v, None)
_, buf = cmd(s, buf, "ZADD", "zp", "1", "a", "2", "b")
v, buf = cmd(s, buf, "BZPOPMIN", "zp", "1")
check("bzpopmin immediate", v, [b"zp", b"a", b"1"])
v, buf = cmd(s, buf, "BZPOPMAX", "zp", "1")
check("bzpopmax immediate", v, [b"zp", b"b", b"2"])

def delayed(fn, ms):
    import threading
    def go():
        time.sleep(ms / 1000)
        fn()
    threading.Thread(target=go, daemon=True).start()

s2 = conn()
buf2 = b""
delayed(lambda: cmd(s2, bytearray(), "ZADD", "zw", "5", "late"), 300)
v, buf = cmd(s, buf, "BZPOPMIN", "zw", "5")
check("bzpopmin woke", v, [b"zw", b"late", b"5"])

delayed(lambda: cmd(s2, bytearray(), "RPUSH", "bl", "x1", "x2"), 300)
v, buf = cmd(s, buf, "BLMPOP", "5", "1", "bl", "LEFT", "COUNT", "2")
check("blmpop woke", v, [b"bl", [b"x1", b"x2"]])

delayed(lambda: cmd(s2, bytearray(), "ZADD", "bm", "3", "m1"), 300)
v, buf = cmd(s, buf, "BZMPOP", "5", "1", "bm", "MIN", "COUNT", "2")
check("bzmpop woke", v[0] == b"bm" and v[1][0] == b"m1", True)
v, buf = cmd(s, buf, "BZMPOP", "0.3", "1", "bm", "MIN")
check("bzmpop timeout", v, None)

# ---- ZRANGESTORE / ZINTERCARD / SUBSTR / modern ZRANGE ----
_, buf = cmd(s, buf, "ZADD", "zs", "1", "a", "2", "b", "3", "c", "4", "d")
v, buf = cmd(s, buf, "ZRANGESTORE", "zd", "zs", "1", "3")
check("zrangestore rank", v, 3)
v, buf = cmd(s, buf, "ZRANGE", "zd", "0", "-1")
check("zrangestore contents", v, [b"b", b"c", b"d"])
v, buf = cmd(s, buf, "ZRANGE", "zs", "2", "3", "BYSCORE")
check("zrange byscore", v, [b"b", b"c"])
v, buf = cmd(s, buf, "ZRANGE", "zs", "3", "2", "BYSCORE", "REV")
check("zrange byscore rev", v, [b"c", b"b"])
v, buf = cmd(s, buf, "ZRANGE", "zs", "0", "-1", "REV")
check("zrange rev rank", v, [b"d", b"c", b"b", b"a"])
v, buf = cmd(s, buf, "ZRANGE", "zs", "(1", "4", "BYSCORE")
check("zrange excl", v, [b"b", b"c", b"d"])
v, buf = cmd(s, buf, "ZRANGE", "zs", "-inf", "+inf", "BYSCORE", "LIMIT", "1", "2")
check("zrange limit", v, [b"b", b"c"])
_, buf = cmd(s, buf, "ZADD", "za", "0", "a", "0", "b", "0", "c", "0", "d")
v, buf = cmd(s, buf, "ZRANGE", "za", "[b", "[c", "BYLEX")
check("zrange bylex", v, [b"b", b"c"])
_, buf = cmd(s, buf, "ZADD", "zi", "1", "a", "2", "b")
v, buf = cmd(s, buf, "ZINTERCARD", "2", "zs", "zi")
check("zintercard", v, 2)
v, buf = cmd(s, buf, "ZINTERCARD", "2", "zs", "zi", "LIMIT", "1")
check("zintercard limit", v, 1)
_, buf = cmd(s, buf, "SET", "substrk", "hello world")
v, buf = cmd(s, buf, "SUBSTR", "substrk", "0", "4")
check("substr", v, b"hello")

# ---- XINFO STREAM/CONSUMERS ----
_, buf = cmd(s, buf, "XADD", "xs2", "100-1", "f", "1")
_, buf = cmd(s, buf, "XADD", "xs2", "200-1", "f", "2")
_, buf = cmd(s, buf, "XGROUP", "CREATE", "xs2", "g1", "0")
v, buf = cmd(s, buf, "XINFO", "STREAM", "xs2")
check("xinfo stream", isinstance(v, list) and b"length" in v, True)
v, buf = cmd(s, buf, "XINFO", "CONSUMERS", "xs2", "g1")
check("xinfo consumers", isinstance(v, list), True)
v, buf = cmd(s, buf, "XINFO", "STREAM", "nox")
check("xinfo missing", v, None)

# ---- COMMAND ----
v, buf = cmd(s, buf, "COMMAND", "COUNT")
check("command count", isinstance(v, int) and v > 200, True)
v, buf = cmd(s, buf, "COMMAND", "INFO", "GET", "SET", "nosuchcmd")
check("command info", isinstance(v, list) and len(v) == 3 and v[2] is None, True)
v, buf = cmd(s, buf, "COMMAND", "DOCS")
check("command docs", v, [])

print("=" * 20, passed, "passed,", failed, "failed")
sys.exit(1 if failed else 0)
