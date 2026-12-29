# validates the two correctness fixes that chaos couldn't hit by accident:
#  A. non-idempotent list ops racing a fullsync dump must not double-apply
#     (per-shard watermark cut)
#  B. maxmemory evictions must propagate to replicas
import os
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from chaos_common import Client, start, stop, wait_up  # noqa

def info(cli, key):
    body = cli.cmd("INFO").decode()
    for ln in body.split("\r\n"):
        if ln.startswith(key + ":"):
            return ln.split(":", 1)[1]
    raise KeyError(key)


def test_fullsync_overlap():
    print("== A: list ops racing fullsync must apply exactly once")
    tmp = tempfile.mkdtemp(prefix="satisfy-wm-")
    primary = replica = None
    try:
        primary = start(7911, os.path.join(tmp, "p"), tmp, "p")
        wait_up(7911)
        p = Client(7911)
        # big preload so the fullsync dump takes real time
        for batch in range(40):
            p.pipeline([("SET", f"pre{batch * 500 + i}", "x" * 200) for i in range(500)])
        # the victim list lives in the dataset before the sync
        p.pipeline([("RPUSH", "victim", f"seed{i}") for i in range(100)])

        replica = start(7912, os.path.join(tmp, "r"), tmp, "r")
        wait_up(7912)
        r = Client(7912)

        # hammer the victim list with pushes+pops while the replica syncs
        stop_flag = threading.Event()

        def hammer():
            h = Client(7911)
            n = 0
            while not stop_flag.is_set():
                h.pipeline([("RPUSH", "victim", f"h{n}"), ("LPOP", "victim")])
                n += 1
            h.close()

        t = threading.Thread(target=hammer, daemon=True)
        t.start()
        r.cmd("REPLICAOF", "127.0.0.1", "7911")
        time.sleep(4)
        stop_flag.set()
        t.join()

        # let the stream drain, then compare exact lengths
        time.sleep(2)
        pl = p.cmd("LLEN", "victim")
        deadline = time.time() + 10
        rl = -1
        while time.time() < deadline:
            rl = r.cmd("LLEN", "victim")
            if rl == pl:
                break
            time.sleep(0.3)
        print(f"   primary LLEN={pl} replica LLEN={rl}")
        assert rl == pl, f"DOUBLE-APPLY or loss: primary {pl} vs replica {rl}"
        # and the contents must match exactly, not just the length
        pv = p.cmd("LRANGE", "victim", 0, -1)
        rv = r.cmd("LRANGE", "victim", 0, -1)
        assert pv == rv, "list contents diverged"
        print("   ok: exact same list, no double-apply under fullsync overlap")
    finally:
        stop(primary)
        stop(replica)


def test_eviction_replication():
    print("== B: maxmemory evictions must reach the replica")
    tmp = tempfile.mkdtemp(prefix="satisfy-evict-")
    primary = replica = None
    try:
        import subprocess, os as o
        # primary capped at 16mb
        errf = open(o.path.join(tmp, "p.stderr.log"), "wb")
        primary = subprocess.Popen(
            [os.path.join(os.path.dirname(__file__), "..", "target", "debug", "satisfy-server.exe"),
             "--port", "7921", "--dir", o.path.join(tmp, "p"),
             "--workers", "2", "--shards", "4", "--maxmemory", "16000000"],
            stdout=subprocess.DEVNULL, stderr=errf)
        wait_up(7921)
        replica = start(7922, o.path.join(tmp, "r"), tmp, "r")
        wait_up(7922)
        p = Client(7921)
        r = Client(7922)
        r.cmd("REPLICAOF", "127.0.0.1", "7921")
        time.sleep(1.5)

        # phase 1 keys: written early, evicted later under pressure
        for i in range(200):
            p.cmd("SET", f"early{i}", "e" * 1000)
        time.sleep(1)
        # confirm replication baseline
        assert r.cmd("GET", "early0") == b"e" * 1000, "baseline replication broken"

        # pressure: ~60mb of 4kb values through a 16mb cap
        for batch in range(150):
            p.pipeline([("SET", f"press{batch * 100 + i}", "y" * 4000) for i in range(100)])
        time.sleep(2)

        # proof eviction actually happened: 15k+ 4kb writes through a 16mb cap
        # means the live set must be a small fraction of what was written
        live = sum(1 for i in range(0, 15000, 150) if p.cmd("GET", f"press{i}") is not None)
        print(f"   pressure keys still live on primary: {live}/100 sampled")
        assert live < 60, f"eviction barely happened: {live}/100 sampled pressure keys still live"
        early_gone_primary = sum(1 for i in range(200) if p.cmd("GET", f"early{i}") is None)
        early_gone_replica = sum(1 for i in range(200) if r.cmd("GET", f"early{i}") is None)
        print(f"   early keys gone: primary {early_gone_primary}/200, replica {early_gone_replica}/200")
        assert early_gone_primary == early_gone_replica, (
            f"eviction sets diverge: primary {early_gone_primary} vs replica {early_gone_replica}")
        # eviction replication is exact DELs: any key gone on primary must be gone on replica
        stale = sum(1 for i in range(200)
                    if p.cmd("GET", f"early{i}") is None and r.cmd("GET", f"early{i}") is not None)
        assert stale == 0, f"{stale} keys evicted on primary but still live on replica"
        print("   ok: evictions propagated, zero stale keys on replica")
    finally:
        stop(primary)
        stop(replica)


test_fullsync_overlap()
test_eviction_replication()
print("FIX VALIDATION: all passed")
