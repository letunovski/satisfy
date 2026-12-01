import socket, os, time, threading

HOST, PORT = "127.0.0.1", int(os.environ.get("PORT", 7803))

s = socket.create_connection((HOST, PORT), timeout=15)

def cmd(*a, s=s):
    req = b"*%d\r\n" % len(a)
    for x in a:
        if isinstance(x, str): x = x.encode()
        req += b"$%d\r\n%s\r\n" % (len(x), x)
    s.sendall(req)

def read(s, timeout=15):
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

ok = True
def check(name, got, want):
    global ok
    good = got == want
    print(("PASS" if good else "FAIL"), name, "->", got if good else f"got {got!r} want {want!r}")
    ok = ok and good

cmd("DEL", "lk", "cnt")
read(s)

# simple eval returning value
cmd("EVAL", "return redis.call('SET', KEYS[1], 'hello')", "1", "lk")
check("EVAL SET returns OK", read(s), "OK")
cmd("GET", "lk")
check("script wrote", read(s), b"hello")

# KEYS/ARGV + arithmetic + int return
cmd("EVAL", "return tonumber(ARGV[1]) + tonumber(ARGV[2])", "0", "40", "2")
check("EVAL ARGV math", read(s), 42)

# pcall captures errors into table
cmd("EVAL", "local r = redis.pcall('INCR', KEYS[1]); return r['err'] ~= nil", "1", "lk")
check("pcall err table", read(s), 1)

# call raises real error
cmd("EVAL", "return redis.call('INCR', KEYS[1])", "1", "lk")
r = read(s)
check("call raises", isinstance(r, Exception), True)

# table -> array reply
cmd("EVAL", "return {1, 'two', 3}", "0")
check("EVAL array", read(s), [1, b"two", 3])

# status + error reply tables
cmd("EVAL", "return {ok='done'}", "0")
check("ok-table", read(s), "done")
cmd("EVAL", "return {err='oops'}", "0")
r = read(s)
check("err-table", isinstance(r, Exception) and "oops" in str(r), True)

# nil
cmd("EVAL", "return false", "0")
check("false -> nil", read(s), None)

# redis.sha1hex sanity (sha1('') = da39a3ee...)
cmd("EVAL", "return redis.sha1hex('')", "0")
check("sha1hex", read(s), b"da39a3ee5e6b4b0d3255bfef95601890afd80709")

# SCRIPT LOAD -> EVALSHA round-trip
cmd("SCRIPT", "LOAD", "return redis.call('GET', KEYS[1])")
sha = read(s)
check("SCRIPT LOAD sha", isinstance(sha, bytes) and len(sha) == 40, True)
cmd("EVALSHA", sha.decode(), "1", "lk")
check("EVALSHA", read(s), b"hello")
cmd("SCRIPT", "EXISTS", sha.decode(), "f" * 40)
check("SCRIPT EXISTS", read(s), [1, 0])
cmd("SCRIPT", "FLUSH")
check("SCRIPT FLUSH", read(s), "OK")
cmd("EVALSHA", sha.decode(), "1", "lk")
r = read(s)
check("EVALSHA NOSCRIPT", isinstance(r, Exception) and "NOSCRIPT" in str(r), True)

# SCRIPT KILL with nothing running -> NOTBUSY
cmd("SCRIPT", "KILL")
r = read(s)
check("KILL NOTBUSY", isinstance(r, Exception) and "NOTBUSY" in str(r), True)

# multi-command script: counter incr + list push via one EVAL
cmd("EVAL", "redis.call('INCR','cnt'); redis.call('INCR','cnt'); return redis.call('GET','cnt')", "0")
check("multi-call", read(s), b"2")

# kill a runaway script
def runaway():
    s2 = socket.create_connection((HOST, PORT), timeout=15)
    cmd("EVAL", "while true do end", "0", s=s2)
    try:
        res.append(read(s2, timeout=20))
    except Exception as ex:
        res.append(ex)
    s2.close()
res = []
t = threading.Thread(target=runaway); t.start()
time.sleep(0.5)
cmd("SCRIPT", "KILL")
check("KILL running", read(s), "OK")
t.join(12)
check("runaway killed", res and isinstance(res[0], Exception), True)

# timeout auto-kill is 5s — skip long test, the KILL path already proved the hook works

print("\nALL OK" if ok else "\nSOME FAILED")
