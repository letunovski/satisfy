import socket, sys, time, threading, random

PORT = int(sys.argv[1])
CMD = sys.argv[2] if len(sys.argv) > 2 else "ZADD"
CLIENTS = int(sys.argv[3]) if len(sys.argv) > 3 else 16
PIPE = int(sys.argv[4]) if len(sys.argv) > 4 else 32
TOTAL = int(sys.argv[5]) if len(sys.argv) > 5 else 300000

def enc(args):
    out = b"*%d\r\n" % len(args)
    for a in args:
        if isinstance(a, str): a = a.encode()
        out += b"$%d\r\n%s\r\n" % (len(a), a)
    return out

def read_n(s, buf, n):
    need = n
    done = 0
    while done < need:
        i = buf.find(b"\r\n")
        if i >= 0:
            buf = buf[i+2:]
            done += 1
            continue
        chunk = s.recv(1 << 18)
        if not chunk: raise RuntimeError("closed")
        buf += chunk
    return buf

def worker(tid, out):
    s = socket.create_connection(("127.0.0.1", PORT))
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    rng = random.Random(tid)
    per = TOTAL // CLIENTS
    reqs = []
    for i in range(per):
        k = "k%d" % rng.randrange(100000)
        if CMD == "ZADD":
            reqs.append(enc(["ZADD", k, str(rng.random()*1000), "m%d" % rng.randrange(100000)]))
        elif CMD == "INCR":
            reqs.append(enc(["INCR", k]))
        elif CMD == "LPUSH":
            reqs.append(enc(["LPUSH", k, "v%d" % i]))
        elif CMD == "HSET":
            reqs.append(enc(["HSET", k, "f%d" % rng.randrange(1000), "v"]))
        elif CMD == "SADD":
            reqs.append(enc(["SADD", k, "m%d" % rng.randrange(100000)]))
        elif CMD == "LRANGE":
            reqs.append(enc(["LRANGE", k, "0", "9"]))
        elif CMD == "EVAL":
            reqs.append(enc(["EVALSHA", "x"]))
    blob = b"".join(reqs[:PIPE])
    n_batches = per // PIPE
    buf = b""
    t0 = time.perf_counter()
    sent = 0
    i = 0
    while sent < n_batches:
        # rebuild blob each batch so keys differ per op within batch
        batch = b"".join(reqs[i % per:(i % per) + PIPE])
        s.sendall(batch)
        buf = read_n(s, buf, PIPE)
        sent += 1
        i += PIPE
    out[tid] = time.perf_counter() - t0

out = [0.0] * CLIENTS
ts = [threading.Thread(target=worker, args=(i, out)) for i in range(CLIENTS)]
t0 = time.perf_counter()
[t.start() for t in ts]; [t.join() for t in ts]
wall = time.perf_counter() - t0
print(f"{CMD}: {(TOTAL // PIPE) * PIPE / wall:,.0f} ops/s")
