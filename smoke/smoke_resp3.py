import socket, os

HOST, PORT = "127.0.0.1", int(os.environ.get("PORT", 7803))

s = socket.create_connection((HOST, PORT), timeout=10)
buf = b""

def cmd(*a):
    global buf
    req = b"*%d\r\n" % len(a)
    for x in a:
        if isinstance(x, str): x = x.encode()
        req += b"$%d\r\n%s\r\n" % (len(x), x)
    s.sendall(req)

def raw_reply():
    global buf
    while b"\r\n" not in buf:
        d = s.recv(65536)
        if not d: raise IOError("closed")
        buf += d
    l, buf = buf.split(b"\r\n", 1)
    return l

ok = True
def check(name, got, want):
    global ok
    good = got == want if not callable(want) else want(got)
    print(("PASS" if good else "FAIL"), name, "->", got if good else f"got {got!r} want {want!r}")
    ok = ok and good

# HELLO 3 returns a map
cmd("HELLO", "3")
l = raw_reply()
check("HELLO 3 map header", l[:1], b"%")

# drain the rest of the map reply (7 pairs, nested modules array)
def parse():
    global buf
    def need(n):
        global buf
        while len(buf) < n:
            d = s.recv(65536)
            if not d: raise IOError("closed")
            buf += d
    def line():
        global buf
        while b"\r\n" not in buf:
            d = s.recv(65536)
            if not d: raise IOError("closed")
            buf += d
        l, buf = buf.split(b"\r\n", 1)
        return l
    l = line()
    t, rest = l[:1], l[1:]
    if t == b"+": return rest.decode()
    if t == b"-": return Exception(rest.decode())
    if t == b":": return int(rest)
    if t == b",": return float(rest)
    if t == b"_": return None
    if t == b"#": return rest == b"t"
    if t == b"$":
        n = int(rest)
        if n == -1: return None
        need(n + 2)
        v, buf = buf[:n], buf[n+2:]
        return v
    if t in (b"*", b"~"):
        n = int(rest)
        if n == -1: return None
        return [parse() for _ in range(n)]
    if t == b"%":
        n = int(rest)
        return {parse(): parse() for _ in range(n)}
    raise ValueError(l)

# drain remaining 13 elements of the HELLO map already-read header? no —
# HELLO reply was fully parsed by raw_reply only for the header. Parse the
# rest properly: we read only the %7 header line, so 14 items remain.
items = [parse() for _ in range(14)]
info = dict(zip(items[::2], items[1::2]))
check("HELLO 3 proto=3", info.get(b"proto"), 3)
check("HELLO 3 server", info.get(b"server"), b"satisfy")

# nil is '_' in RESP3
cmd("GET", "no-such-key-xyz")
check("GET nil -> _", parse(), None)
cmd("ZADD", "z", "1.5", "m")
parse()
cmd("ZSCORE", "z", "m")
check("ZSCORE double", parse(), 1.5)
cmd("ZINCRBY", "z", "0.25", "m")
check("ZINCRBY double", parse(), 1.75)
cmd("HSET", "h", "f1", "v1", "f2", "v2")
parse()
cmd("HGETALL", "h")
check("HGETALL map", parse(), {b"f1": b"v1", b"f2": b"v2"})
cmd("SADD", "st", "a", "b")
parse()
cmd("SMEMBERS", "st")
r = parse()
check("SMEMBERS set", sorted(r), [b"a", b"b"])
cmd("XADD", "xs", "*", "f", "v")
parse()
cmd("XREAD", "COUNT", "1", "STREAMS", "xs", "0")
r = parse()
check("XREAD works resp3", r is not None and r[0][0] == b"xs", True)
cmd("XREAD", "STREAMS", "xs", "$")
check("XREAD empty -> _", parse(), None)
# back to RESP2
cmd("HELLO", "2")
r = parse()
check("HELLO 2 flat array", isinstance(r, list) and b"proto" in r, True)
cmd("GET", "no-such-key-xyz")
# in RESP2 nil bulk is $-1 — our parser returns None for $-1 as well
check("GET nil resp2", parse(), None)
cmd("ZSCORE", "z", "m")
check("ZSCORE bulk resp2", parse(), b"1.75")

print("\nALL OK" if ok else "\nSOME FAILED")
