<img alt="satisfy" src="assets/wordmark-aurora.svg" width="340">

redis-compatible in-memory kv store in rust, built around one idea:
a database should know when it's hurt, say what it lost, and prove it.

every wal record and every snapshot entry carries a crc32. an unclean
shutdown is detected on boot, the torn tail is measured in bytes and in
key names. redis starts silently in this situation. satisfy names the keys.

## run

    cargo build --release
    ./target/release/satisfy-server --port 7777 --dir data --sync group

any redis client works. ~230 commands: strings, hashes, lists, sets,
zsets, streams with consumer groups, geo, hyperloglog, bit ops, lua
(EVAL/SCRIPT, redis.call re-enters the whole command surface, runaway
scripts get killed), blocking pops, WATCH/MULTI/EXEC, pub/sub,
resp2 + resp3. replication: REPLICAOF, psync with an 8mb ring
backlog (short disconnects catch up from the ring, long ones fall
back to fullsync), WAIT barrier, digest-based divergence detection.

## forensics

    satisfy-server --analyze data

    crashed_previous_boot : true
    wal_bytes_lost        : 30
    lost_keys             : 1
      - victim99

the datadir is copied into an in-memory disk first — the files are never
touched. on a live server: VERIFY crc-scans every wal, SIMULATE boots
seeded crash-worlds on copies of the dataset and reports what a power
loss right now would cost, in bytes and key names.

flags: --port --bind --requirepass --dir --shards --workers
--sync {always,group,none} --maxmemory --on-fail {readonly,exit}
--alert-cmd --analyze

## testing

the whole storage layer runs against a simulated disk with injected
power losses, torn writes, bit rot and sync failures. one seed
reproduces a whole universe:

    cargo test --release -p satisfy-core --test sim

the simulator caught real bugs on day one: the crash-marker file itself
wasn't fsynced, so a power loss could erase the evidence of the crash,
and a corrupted marker read as "not dirty" — now crashed = file exists
AND content != "clean".

## numbers

16-core windows box, 32-byte values. engine-only means no network in the
path; windows loopback (wepoll) is the bottleneck, not the store.

| workload | ops/sec |
|---|---|
| engine get, 10k keys cache-hot | 42.8M |
| engine set, 100k keys | 15.7M |
| engine get, 1m keys | 22.7M |
| tcp loopback get, pipeline 32 | ~7.3M |
| tcp loopback set, wal + fsync group-commit | ~3.5M |

vs redis 8.8 on the same wsl2 box (6 cores, loopback, redis io-threads=1,
satisfy io_uring + sqpoll), same redis-benchmark runs:

| workload | redis | satisfy |
|---|---|---|
| SET, c50 P16 | 1.21M | 2.53M |
| GET, c50 P64 | 2.17M | 5.71M |
| GET, no pipeline | 185k | 215k |
| GET during a heavy lua script | ~290 | ~1.2M |
| RSS after 1m string keys | 93MB | 205MB |

the lua row is the structural difference: one slow command stops redis
cold, on satisfy it only serializes with other scripts. memory is the
honest loss — redis has specialized encodings, satisfy stores uniform
typed values.

    ./target/release/satisfy-bench --local --clients 24 --requests 40000000
    ./target/release/satisfy-bench --port 7777 --clients 128 --pipeline 32

## layout

64 shards x rwlock, wal per shard, group-commit with fsync outside the
lock. one record format for wal append, replica stream and replay — the
same bytes. insertion-ordered shard maps (indexmap), scan is o(count)
per step. zset = hashmap + btree over (score, member), ranges cost
o(log n + k). smallstring optimization inline in the map slot. zero-alloc
resp writer on the hot path. blocking reads park in a key->conn map,
no locks held while parked. io_uring with one shared sqpoll kthread on
linux, mio elsewhere. expiry uses a coarse atomic clock, free to read.
~15k lines.

## status

everything above works. memory diet (real encodings) and cluster are
the roadmap. not production-hardened — but nothing here lies about
what it guarantees.

## license

AGPL-3.0
