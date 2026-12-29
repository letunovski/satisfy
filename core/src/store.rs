use crate::small::SmallBytes;
use crate::storage::{FsStorage, Storage};
use crate::wal::{
    self, Op, SyncMode, Wal, OP_DEL, OP_EXPIRE, OP_FLUSH, OP_HDEL, OP_HSET, OP_LPOP, OP_LPUSH,
    OP_LREM, OP_LSET, OP_LTRIM, OP_PUT, OP_RESTORE, OP_RPOP, OP_RPUSH, OP_SADD, OP_SREM, OP_XADD,
    OP_XDEL, OP_XGROUP, OP_XSETID, OP_XTRIM, OP_ZADD, OP_ZINCR, OP_ZREM,
};
use ahash::AHashMap;
use indexmap::IndexMap;
use parking_lot::RwLock;
use std::collections::VecDeque;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

type Key = SmallBytes;
/// Shard table: insertion-ordered map — SCAN/RANDOMKEY walk indices,
/// no parallel order vector (saves a key clone per entry).
type KeyMap = IndexMap<Key, Entry, ahash::RandomState>;

/// Typed value. Snapshot encoding tags: 1 str, 2 hash, 3 list, 4 set, 5 zset, 6 stream.
// Collections are boxed so a small Str entry doesn't pay for the biggest
// variant — keeps Entry ~48B instead of ~110B.
pub enum Val {
    Str(SmallBytes),
    Hash(Box<AHashMap<Box<[u8]>, Box<[u8]>>>),
    List(Box<std::collections::VecDeque<Box<[u8]>>>),
    Set(Box<ahash::AHashSet<Box<[u8]>>>),
    ZSet(Box<ZSet>),
    Stream(Box<Stream>),
}

#[derive(Default, Clone)]
pub struct Stream {
    pub entries: std::collections::BTreeMap<(u64, u64), Vec<(Box<[u8]>, Box<[u8]>)>>,
    pub groups: AHashMap<Box<[u8]>, Group>,
    /// XSETID override: once set it IS last_id (XADD may then insert ids
    /// below existing entries, matching Redis)
    pub top: Option<(u64, u64)>,
}

#[derive(Default, Clone)]
pub struct Group {
    pub last_id: (u64, u64),
    /// pending entries: id -> (consumer, deliveries, last_delivery_ms)
    pub pel: std::collections::BTreeMap<(u64, u64), (Box<[u8]>, u32, u64)>,
    pub consumers: AHashMap<Box<[u8]>, u64>,
}

impl Stream {
    fn last_id(&self) -> (u64, u64) {
        match self.top {
            Some(t) => t,
            None => self.entries.keys().next_back().copied().unwrap_or((0, 0)),
        }
    }
}

/// member->score map plus a score-ordered index: inserts/removes O(log n),
/// ranges O(log n + k), no per-query sort.
pub struct ZSet {
    pub scores: AHashMap<Box<[u8]>, f64>,
    /// (score_key, member) — ascending iteration = score, then member bytes
    pub sorted: std::collections::BTreeMap<(u64, Box<[u8]>), ()>,
}

/// f64 -> u64 preserving total order (NaN never reaches storage).
#[inline]
fn score_key(f: f64) -> u64 {
    let b = f.to_bits();
    if b & (1 << 63) != 0 { !b } else { b | (1 << 63) }
}

impl ZSet {
    fn new() -> ZSet {
        ZSet { scores: AHashMap::new(), sorted: Default::default() }
    }
    fn insert(&mut self, m: &[u8], sc: f64) -> bool {
        let new = match self.scores.get(m) {
            Some(&old) => {
                self.sorted.remove(&(score_key(old), m.into()));
                self.scores.insert(m.into(), sc);
                false
            }
            None => {
                self.scores.insert(m.into(), sc);
                true
            }
        };
        self.sorted.insert((score_key(sc), m.into()), ());
        new
    }
    fn remove(&mut self, m: &[u8]) -> bool {
        match self.scores.remove(m) {
            Some(old) => {
                self.sorted.remove(&(score_key(old), m.into()));
                true
            }
            None => false,
        }
    }
    fn len(&self) -> usize {
        self.scores.len()
    }
    fn iter(&self) -> impl Iterator<Item = (&Box<[u8]>, f64)> {
        self.sorted.iter().map(|((k, m), _)| (m, f64::from_bits(rev_score_key(*k))))
    }
}

#[inline]
fn rev_score_key(k: u64) -> u64 {
    if k & (1 << 63) != 0 { k & !(1 << 63) } else { !k }
}

pub struct Entry {
    pub val: Val,
    /// unix ms, 0 = no ttl
    pub expire_at: u64,
    /// unix secs, coarse lru clock; atomic so reads touch it lock-free
    pub accessed_at: AtomicU32,
    pub lfu: AtomicU8,
}

fn val_mem(v: &Val) -> usize {
    match v {
        Val::Str(b) => b.len(),
        Val::Hash(m) => m.iter().map(|(f, v)| f.len() + v.len() + 32).sum(),
        Val::List(l) => l.iter().map(|i| i.len() + 32).sum(),
        Val::Set(s) => s.iter().map(|i| i.len() + 32).sum(),
        Val::ZSet(z) => z.scores.iter().map(|(i, _)| i.len() + 88).sum(),
        Val::Stream(s) => s
            .entries
            .values()
            .map(|pairs| pairs.iter().map(|(f, v)| f.len() + v.len() + 16).sum::<usize>() + 48)
            .sum(),
    }
}

pub fn glob_match(pat: &[u8], s: &[u8]) -> bool {
    fn inner(mut p: &[u8], mut s: &[u8]) -> bool {
        while !p.is_empty() {
            match p[0] {
                b'*' => {
                    p = &p[1..];
                    while p.first() == Some(&b'*') {
                        p = &p[1..];
                    }
                    if p.is_empty() {
                        return true;
                    }
                    for i in 0..=s.len() {
                        if inner(p, &s[i..]) {
                            return true;
                        }
                    }
                    return false;
                }
                b'?' => {
                    if s.is_empty() {
                        return false;
                    }
                    p = &p[1..];
                    s = &s[1..];
                }
                b'[' => {
                    if s.is_empty() {
                        return false;
                    }
                    let mut i = 1;
                    let neg = matches!(p.get(i), Some(b'^') | Some(b'!'));
                    if neg {
                        i += 1;
                    }
                    let mut hit = false;
                    let mut first = true;
                    loop {
                        match p.get(i) {
                            Some(&b']') if !first => {
                                i += 1;
                                break;
                            }
                            Some(&b'\\') => {
                                i += 1;
                                if p.get(i) == Some(&s[0]) {
                                    hit = true;
                                }
                                i += 1;
                            }
                            Some(&b'-') if !first && p.get(i + 1).is_some_and(|&c| c != b']') => {
                                i += 1;
                                if let Some(&hi) = p.get(i) {
                                    if s[0] >= prev(p, i) && s[0] <= hi {
                                        hit = true;
                                    }
                                    i += 1;
                                }
                            }
                            Some(&c) => {
                                if c == s[0] {
                                    hit = true;
                                }
                                i += 1;
                            }
                            None => return false,
                        }
                        first = false;
                    }
                    if hit == neg {
                        return false;
                    }
                    p = &p[i..];
                    s = &s[1..];
                }
                b'\\' => {
                    if p.get(1) != s.first().copied().as_ref() {
                        return false;
                    }
                    p = &p[2.min(p.len())..];
                    s = &s[1..];
                }
                c => {
                    if s.first() != Some(&c) {
                        return false;
                    }
                    p = &p[1..];
                    s = &s[1..];
                }
            }
        }
        s.is_empty()
    }
    fn prev(p: &[u8], i: usize) -> u8 {
        if i >= 2 && p[i - 2] == b'\\' {
            p[i - 1]
        } else {
            p[i - 2]
        }
    }
    inner(pat, s)
}

fn wrongtype() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "WRONGTYPE Operation against a key holding the wrong kind of value",
    )
}

#[derive(Clone, Copy)]
pub struct Config {
    pub shards: usize,
    pub sync: SyncMode,
    /// 0 = unbounded
    pub maxmemory: u64,
    pub evict_samples: usize,
    /// replication backlog budget in bytes
    pub repl_backlog: usize,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            shards: 64,
            sync: SyncMode::Group,
            maxmemory: 0,
            evict_samples: 5,
            repl_backlog: 1 << 23,
        }
    }
}

static NOW_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static CLOCK_INIT: std::sync::Once = std::sync::Once::new();
static CLOCK_MANUAL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn real_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn start_clock() {
    CLOCK_INIT.call_once(|| {
        std::thread::spawn(|| loop {
            if !CLOCK_MANUAL.load(std::sync::atomic::Ordering::Relaxed) {
                NOW_MS.store(real_now_ms(), std::sync::atomic::Ordering::Relaxed);
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        });
    });
}

/// hand the clock to the caller (simulation); the background ticker stops.
pub fn set_now_ms(v: u64) {
    CLOCK_MANUAL.store(true, std::sync::atomic::Ordering::Relaxed);
    NOW_MS.store(v, std::sync::atomic::Ordering::Relaxed);
}

/// Coarse clock, refreshed every ~1ms. Free to call on the hot path.
#[inline]
pub fn now_ms() -> u64 {
    NOW_MS.load(std::sync::atomic::Ordering::Relaxed)
}

#[inline]
fn now_secs() -> u32 {
    (now_ms() / 1000) as u32
}

const ENTRY_OVERHEAD: usize = 96; // map slot + key/val boxes + entry fields

/// Per-shard op counters on their own cache line — a single global atomic
/// would ping-pong between all worker cores on every command.
#[repr(align(64))]
#[derive(Default)]
struct ShardOps {
    get: AtomicU64,
    put: AtomicU64,
    del: AtomicU64,
}

struct Shard {
    inner: RwLock<ShardInner>,
    /// set when wal has unflushed records; lets the flusher skip clean shards
    /// without taking the lock
    wal_dirty: std::sync::atomic::AtomicBool,
    ops: ShardOps,
}

struct ShardInner {
    map: KeyMap,
    wal: Option<Wal>,
    mem_used: u64,
    /// per-key write versions for WATCH; None = nobody watching, zero cost
    vers: Option<AHashMap<Key, u64>>,
    /// bumped by FLUSH*: folds into key_version so a flush dirties
    /// every watched key, including ones that don't exist
    epoch: u64,
}

impl ShardInner {
    fn put_e(&mut self, k: &[u8], e: Entry) -> Option<Entry> {
        bump_ver(&mut self.vers, k);
        self.map.insert(k.into(), e)
    }
    fn del_e(&mut self, k: &[u8]) -> Option<Entry> {
        bump_ver(&mut self.vers, k);
        self.map.swap_remove_entry(k).map(|(_, e)| e)
    }
    fn clear_e(&mut self) {
        self.map.clear();
        self.map.shrink_to_fit();
        self.mem_used = 0;
        self.epoch = self.epoch.wrapping_add(1);
    }
}

#[derive(Clone)]
pub struct BootReport {
    pub crashed: bool,
    pub wal_lost_bytes: u64,
    pub lost_keys: Vec<Vec<u8>>,
}

pub struct Engine {
    shards: Vec<Shard>,
    mask: usize,
    hasher: ahash::RandomState,
    maxmemory: u64,
    evict_samples: usize,
    dir: Option<std::path::PathBuf>,
    storage: Arc<dyn Storage>,
    boot: BootReport,
    repl: std::sync::Mutex<ReplState>,
    replid: u64,
    repl_active: std::sync::atomic::AtomicBool,
    repl_backlog: usize,
    pub repl_offset: std::sync::atomic::AtomicU64,
    pub replica_acked: std::sync::atomic::AtomicU64,
    pub repl_fullsyncs: std::sync::atomic::AtomicU64,
    pub repl_partials: std::sync::atomic::AtomicU64,
    pub started_ms: u64,
    pub last_save_ms: std::sync::atomic::AtomicU64,
}

#[derive(Default)]
struct ReplState {
    txs: Vec<std::sync::mpsc::Sender<Vec<u8>>>,
    /// recent stream records: (offset of first byte, record). contiguous —
    /// every append happens under the repl lock, so no holes are possible
    ring: std::collections::VecDeque<(u64, Box<[u8]>)>,
    ring_bytes: usize,
    /// stream offset of the next record emitted
    next: u64,
}

pub enum ReplSync {
    /// need a full sync; receiver already registered, offset = stream
    /// position of the first record it will deliver
    Full {
        rx: std::sync::mpsc::Receiver<Vec<u8>>,
        replid: u64,
        offset: u64,
    },
    /// backlog covers the requested offset: replay these, then live
    Partial {
        rx: std::sync::mpsc::Receiver<Vec<u8>>,
        catchup: Vec<Box<[u8]>>,
    },
}

impl Engine {
    /// `dir == None` = pure in-memory.
    pub fn open(dir: Option<&Path>, cfg: Config) -> io::Result<Engine> {
        Self::open_with(dir, cfg, Arc::new(FsStorage::new()))
    }

    pub fn open_with(
        dir: Option<&Path>,
        cfg: Config,
        storage: Arc<dyn Storage>,
    ) -> io::Result<Engine> {
        assert!(cfg.shards.is_power_of_two());
        start_clock();
        if !CLOCK_MANUAL.load(std::sync::atomic::Ordering::Relaxed) {
            NOW_MS.store(real_now_ms(), std::sync::atomic::Ordering::Relaxed);
        }

        // crash marker: "dirty" until shutdown() writes "clean".
        // any non-clean content (incl. corrupted) means we died last time
        let mut crashed = false;
        if let Some(d) = dir {
            let state = d.join("satisfy.state");
            crashed = storage
                .read(&state)
                .map(|s| !s.is_empty() && s.trim_ascii() != b"clean")
                .unwrap_or(false);
            // best-effort: a failing disk shouldn't block boot,
            // the watchdog will catch real sync failures anyway
            let _ = storage.write(&state, b"dirty\n");
            let _ = storage.sync(&state);
        }

        let mut wal_lost_bytes = 0u64;
        let mut lost_keys = Vec::new();
        let mut v = Vec::with_capacity(cfg.shards);
        for i in 0..cfg.shards {
            let mut si = ShardInner {
                map: IndexMap::default(),
                wal: None,
                mem_used: 0,
                vers: None,
                epoch: 0,
            };
            if let Some(d) = dir {
                let snap = d.join(format!("snap-{i:04}.bin"));
                load_snapshot(&*storage, &snap, &mut si)?;
                let p = d.join(format!("wal-{i:04}.log"));
                let total = storage.len(&p)?;
                let (good, lost) = wal::replay(&*storage, &p, |op, meta, k, val| {
                    apply(&mut si, op, meta, k, val);
                })?;
                wal_lost_bytes += total.saturating_sub(good);
                lost_keys.extend(lost);
                si.wal = Some(Wal::open(storage.clone(), &p, cfg.sync)?);
            }
            v.push(Shard {
                inner: RwLock::new(si),
                wal_dirty: std::sync::atomic::AtomicBool::new(false),
                ops: ShardOps::default(),
            });
        }
        let e = Engine {
            shards: v,
            mask: cfg.shards - 1,
            hasher: ahash::RandomState::with_seeds(0, 0, 0, 0),
            maxmemory: cfg.maxmemory,
            evict_samples: cfg.evict_samples.max(1),
            dir: dir.map(|d| d.to_path_buf()),
            storage,
            boot: BootReport {
                crashed,
                wal_lost_bytes,
                lost_keys,
            },
            repl: std::sync::Mutex::new(ReplState::default()),
            replid: real_now_ms() ^ (std::process::id() as u64) << 32,
            repl_active: std::sync::atomic::AtomicBool::new(false),
            repl_backlog: cfg.repl_backlog,
            repl_offset: std::sync::atomic::AtomicU64::new(0),
            replica_acked: std::sync::atomic::AtomicU64::new(0),
            repl_fullsyncs: std::sync::atomic::AtomicU64::new(0),
            repl_partials: std::sync::atomic::AtomicU64::new(0),
            started_ms: real_now_ms(),
            last_save_ms: std::sync::atomic::AtomicU64::new(real_now_ms()),
        };
        e.self_test()?;
        Ok(e)
    }

    fn self_test(&self) -> io::Result<()> {
        let probe = b"__satisfy_selftest__";
        for (i, s) in self.shards.iter().enumerate() {
            {
                let mut g = s.inner.write();
                g.put_e(
                    probe,
                    Entry {
                        val: Val::Str(i.to_string().into_bytes().into()),
                        expire_at: 0,
                        accessed_at: AtomicU32::new(now_secs()),
                lfu: AtomicU8::new(5),
                    },
                );
            }
            let ok = s
                .inner
                .read()
                .map
                .get(&probe[..])
                .map(|e| matches!(&e.val, Val::Str(b) if &**b == i.to_string().as_bytes()))
                .unwrap_or(false);
            let mut g = s.inner.write();
            g.del_e(&probe[..]);
            if !ok {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("selftest failed on shard {i}"),
                ));
            }
        }
        Ok(())
    }

    pub fn num_shards(&self) -> usize {
        self.shards.len()
    }

    /// subscribe a replica to the stream. replid+offset come from the
    /// replica's previous session against this primary; replid mismatch or
    /// an offset the backlog no longer covers means full sync. receiver
    /// registration and the catch-up read happen in the same critical
    /// section, so live records continue exactly where the backlog ends.
    pub fn replica_sync(&self, replid: u64, offset: u64) -> ReplSync {
        self.repl_active
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let mut st = self.repl.lock().unwrap();
        let catchup: Option<Vec<Box<[u8]>>> = if replid == self.replid && offset <= st.next {
            if offset == st.next {
                Some(Vec::new())
            } else {
                let mut recs = Vec::new();
                let mut aligned = false;
                for (off, rec) in &st.ring {
                    if *off == offset {
                        aligned = true;
                    }
                    if aligned {
                        recs.push(rec.clone());
                    }
                }
                // contiguous only when a record starts at exactly the requested offset
                if aligned && recs.first().is_some() { Some(recs) } else { None }
            }
        } else {
            None
        };
        let (tx, rx) = std::sync::mpsc::channel();
        match catchup {
            Some(recs) => {
                st.txs.push(tx);
                self.repl_partials
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                ReplSync::Partial { rx, catchup: recs }
            }
            None => {
                let at = st.next;
                st.txs.push(tx);
                self.repl_fullsyncs
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                ReplSync::Full {
                    rx,
                    replid: self.replid,
                    offset: at,
                }
            }
        }
    }

    pub fn repl_backlog_bytes(&self) -> usize {
        self.repl.lock().unwrap().ring_bytes
    }

    fn broadcast(&self, rec: &[u8]) {
        if !self.repl_active.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        let mut st = self.repl.lock().unwrap();
        let at = st.next;
        st.ring.push_back((at, rec.into()));
        st.ring_bytes += rec.len();
        st.next += rec.len() as u64;
        self.repl_offset
            .store(st.next, std::sync::atomic::Ordering::Relaxed);
        while st.ring_bytes > self.repl_backlog && st.ring.len() > 1 {
            let (_, r) = st.ring.pop_front().unwrap();
            st.ring_bytes -= r.len();
        }
        st.txs.retain(|tx| tx.send(rec.to_vec()).is_ok());
    }

    /// apply one replicated record; re-broadcasts so replicas can chain.
    pub fn apply_record(&self, rec: &[u8]) {
        if rec.len() < 21 || crc32fast::hash(&rec[4..]) != u32::from_le_bytes(rec[0..4].try_into().unwrap()) {
            return;
        }
        let op = rec[4];
        let meta = u64::from_le_bytes(rec[5..13].try_into().unwrap());
        let klen = u32::from_le_bytes(rec[13..17].try_into().unwrap()) as usize;
        let vlen = u32::from_le_bytes(rec[17..21].try_into().unwrap()) as usize;
        if rec.len() < 21 + klen + vlen {
            return;
        }
        let k = &rec[21..21 + klen];
        let v = &rec[21 + klen..21 + klen + vlen];
        let s = self.shard(k);
        let mut g = s.inner.write();
        if let Some(w) = &mut g.wal {
            let _ = w.append_encoded(rec);
            s.wal_dirty.store(true, Ordering::Relaxed);
        }
        apply(&mut g, op, meta, k, v);
        self.broadcast(rec);
        drop(g);
    }

    pub fn note_replica_ack(&self, applied: u64) {
        self.replica_acked
            .fetch_max(applied, std::sync::atomic::Ordering::Relaxed);
    }

    /// rmw under one lock; the wal records the resulting PUT, so replay
    /// and replicas stay idempotent. ttl preserved — redis semantics.
    fn incr_generic(&self, key: &[u8], delta: &str, float: bool) -> io::Result<Box<[u8]>> {
        let s = self.shard(key);
        s.ops.put.fetch_add(1, Ordering::Relaxed);
        let mut g = s.inner.write();
        let now = now_ms();
        let (cur, expire_at) = match g.map.get(key) {
            Some(e) if e.expire_at != 0 && e.expire_at <= now => {
                let m = (key.len() + val_mem(&e.val) + ENTRY_OVERHEAD) as u64;
                g.del_e(key);
                g.mem_used -= m;
                (Vec::new(), 0)
            }
            Some(e) => match &e.val {
                Val::Str(b) => (b.to_vec(), e.expire_at),
                _ => return Err(wrongtype()),
            },
            None => (Vec::new(), 0),
        };
        let vb: Vec<u8> = if float {
            let d: f64 = delta.parse().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "ERR value is not a valid float")
            })?;
            if d.is_nan() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "ERR increment would produce NaN",
                ));
            }
            let cur: f64 = if cur.is_empty() {
                0.0
            } else {
                std::str::from_utf8(&cur)
                    .ok()
                    .and_then(|t| t.parse().ok())
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "ERR value is not a valid float",
                        )
                    })?
            };
            let new = cur + d;
            if new.is_nan() || new.is_infinite() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "ERR increment would produce NaN or Infinity",
                ));
            }
            new.to_string().into_bytes()
        } else {
            let d: i64 = delta.parse().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "ERR value is not an integer or out of range")
            })?;
            let cur: i64 = if cur.is_empty() {
                0
            } else {
                std::str::from_utf8(&cur)
                    .ok()
                    .and_then(|t| t.parse().ok())
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "ERR value is not an integer or out of range",
                        )
                    })?
            };
            cur.checked_add(d)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "ERR increment or decrement would overflow",
                    )
                })?
                .to_string()
                .into_bytes()
        };
        self.evict_if_needed(s, &mut g, key.len() + vb.len() + ENTRY_OVERHEAD);
        let rec = if g.wal.is_some() || self.repl_active.load(Ordering::Relaxed) {
            let r = Wal::encode(Op::Put(key, &vb, expire_at));
            if let Some(w) = &mut g.wal {
                w.append_encoded(&r)?;
                s.wal_dirty.store(true, Ordering::Relaxed);
            }
            Some(r)
        } else {
            None
        };
        apply(&mut g, OP_PUT, expire_at, key, &vb);
        if let Some(r) = rec {
            self.broadcast(&r);
        }
        drop(g);
        Ok(vb.into())
    }

    pub fn incr(&self, key: &[u8], delta: i64) -> io::Result<i64> {
        let vb = self.incr_generic(key, &delta.to_string(), false)?;
        Ok(std::str::from_utf8(&vb)
            .ok()
            .and_then(|t| t.parse().ok())
            .unwrap_or(0))
    }

    pub fn incr_float(&self, key: &[u8], delta: &str) -> io::Result<Box<[u8]>> {
        self.incr_generic(key, delta, true)
    }

    pub fn verify_wals(&self) -> io::Result<(u64, u64, u64, u64)> {
        let (mut n, mut good, mut total, mut bad) = (0u64, 0u64, 0u64, 0u64);
        if let Some(d) = &self.dir {
            for i in 0..self.shards.len() {
                let (rn, rg, rt) =
                wal::verify(&*self.storage, &d.join(format!("wal-{i:04}.log")))?;
                n += rn;
                good += rg;
                total += rt;
                if rg < rt {
                    bad += 1;
                }
            }
        }
        Ok((n, good, total, bad))
    }

    /// sna1-body snapshot of one shard (no magic header).
    pub fn dump_shard(&self, i: usize) -> io::Result<Vec<u8>> {
        let g = self.shards[i].inner.read();
        Ok(dump_map(&g.map))
    }

    /// dump plus the replication stream offset observed inside the same
    /// read window. emission happens under the shard write lock, so any
    /// record for this shard with ring offset below the watermark is
    /// guaranteed reflected in the dump — anything at or above is not.
    pub fn dump_shard_sync(&self, i: usize) -> io::Result<(Vec<u8>, u64)> {
        let g = self.shards[i].inner.read();
        let body = dump_map(&g.map);
        let wm = self.repl_offset.load(Ordering::Relaxed);
        Ok((body, wm))
    }

    pub fn shard_index(&self, key: &[u8]) -> usize {
        self.shard_idx(key)
    }

    pub fn load_shard(&self, i: usize, bytes: &[u8]) -> io::Result<()> {
        let mut g = self.shards[i].inner.write();
        g.clear_e();
        let g = &mut *g;
        parse_snapshot_body(bytes, &mut g.map, &mut g.mem_used, true)
    }

    pub fn boot_report(&self) -> BootReport {
        self.boot.clone()
    }

    /// write the clean marker; dying without it means crashed=true next boot.
    pub fn shutdown(&self) {
        let _ = self.sync();
        if let Some(d) = &self.dir {
            let state = d.join("satisfy.state");
            let _ = self.storage.write(&state, b"clean\n");
            let _ = self.storage.sync(&state);
        }
    }

    #[inline]
    fn shard(&self, key: &[u8]) -> &Shard {
        &self.shards[self.shard_idx(key)]
    }

    #[inline]
    fn shard_idx(&self, key: &[u8]) -> usize {
        (self.hasher.hash_one(key) as usize) & self.mask
    }

    fn evict_if_needed(&self, _shard: &Shard, g: &mut ShardInner, incoming: usize) {
        if self.maxmemory == 0 {
            return;
        }
        while g.mem_used + incoming as u64 > self.maxmemory / self.shards.len() as u64
            && !g.map.is_empty()
        {
            // approximate lru: sample entries, evict coldest
            let victim = g
                .map
                .iter()
                .take(self.evict_samples)
                .min_by_key(|(_, e)| e.accessed_at.load(Ordering::Relaxed))
                .map(|(k, _)| k.clone());
            let Some(victim) = victim else { break };
            // evictions must reach replicas or they never expire memory-wise
            let r = Wal::encode(Op::Del(&victim));
            if let Some(w) = &mut g.wal {
                let _ = w.append_encoded(&r);
            }
            if let Some(e) = g.del_e(&victim) {
                g.mem_used -= (victim.len() + val_mem(&e.val) + ENTRY_OVERHEAD) as u64;
            }
            self.broadcast(&r);
        }
    }

    /// vec doubling leaves up to 2x slack that neither clear() nor the
    /// allocator returns; caller gates this to idle periods.
    pub fn shrink_maps(&self) {
        for s in &self.shards {
            let mut g = s.inner.write();
            if g.map.capacity() > g.map.len() + g.map.len() / 2 + 64 {
                g.map.shrink_to_fit();
            }
        }
    }

    pub fn ops_get(&self) -> u64 {
        self.shards.iter().map(|s| s.ops.get.load(Ordering::Relaxed)).sum()
    }
    pub fn ops_put(&self) -> u64 {
        self.shards.iter().map(|s| s.ops.put.load(Ordering::Relaxed)).sum()
    }
    pub fn ops_del(&self) -> u64 {
        self.shards.iter().map(|s| s.ops.del.load(Ordering::Relaxed)).sum()
    }

    /// nx/xx/keepttl resolved against the live entry in the same lock.
    /// ok(false) = a condition vetoed the write.
    pub fn set(
        &self,
        key: &[u8],
        val: &[u8],
        expire_at: u64,
        nx: bool,
        xx: bool,
        keep_ttl: bool,
    ) -> io::Result<bool> {
        let s = self.shard(key);
        s.ops.put.fetch_add(1, Ordering::Relaxed);
        let mut g = s.inner.write();
        let mut expire_at = expire_at;
        if nx || xx || keep_ttl {
            let now = now_ms();
            let cur = g.map.get(key).filter(|e| e.expire_at == 0 || e.expire_at > now);
            if (nx && cur.is_some()) || (xx && cur.is_none()) {
                return Ok(false);
            }
            if keep_ttl && expire_at == 0 {
                if let Some(e) = cur {
                    expire_at = e.expire_at;
                }
            }
        }
        self.evict_if_needed(s, &mut g, key.len() + val.len() + ENTRY_OVERHEAD);
        let rec = if g.wal.is_some() || self.repl_active.load(Ordering::Relaxed) {
            let r = Wal::encode(Op::Put(key, val, expire_at));
            if let Some(w) = &mut g.wal {
                w.append_encoded(&r)?;
                s.wal_dirty.store(true, Ordering::Relaxed);
            }
            Some(r)
        } else {
            None
        };
        let old = g.put_e(
            key,
            Entry {
                val: Val::Str(val.into()),
                expire_at,
                accessed_at: AtomicU32::new(now_secs()),
                lfu: AtomicU8::new(5),
            },
        );
        g.mem_used += (key.len() + val.len() + ENTRY_OVERHEAD) as u64;
        if let Some(e) = old {
            g.mem_used -= (key.len() + val_mem(&e.val) + ENTRY_OVERHEAD) as u64;
        }
        if let Some(r) = rec {
            self.broadcast(&r);
        }
        drop(g);
        Ok(true)
    }

    pub fn put(&self, key: &[u8], val: &[u8], expire_at: u64) -> io::Result<()> {
        self.set(key, val, expire_at, false, false, false)?;
        Ok(())
    }

    pub fn get(&self, key: &[u8]) -> Option<Box<[u8]>> {
        self.get_with(key, |v| v.into()).ok().flatten()
    }

    pub fn exists(&self, key: &[u8]) -> bool {
        let s = self.shard(key);
        let g = s.inner.read();
        match g.map.get(key) {
            Some(e) => !(e.expire_at != 0 && e.expire_at <= now_ms()),
            None => false,
        }
    }

    pub fn set_watch(&self, on: bool) {
        for s in &self.shards {
            let mut g = s.inner.write();
            g.vers = if on { Some(AHashMap::new()) } else { None };
        }
    }

    pub fn key_version(&self, key: &[u8]) -> u64 {
        let s = self.shard(key);
        let g = s.inner.read();
        g.epoch
            .wrapping_add(g.vers.as_ref().and_then(|vs| vs.get(key)).copied().unwrap_or(0))
    }

    /// f runs while the shard lock is held. err(wrongtype) for collections.
    pub fn get_with<R>(&self, key: &[u8], f: impl FnOnce(&[u8]) -> R) -> io::Result<Option<R>> {
        let s = self.shard(key);
        s.ops.get.fetch_add(1, Ordering::Relaxed);
        let now = now_ms();
        let g = s.inner.read();
        let Some(e) = g.map.get(key) else {
            return Ok(None);
        };
        if e.expire_at != 0 && e.expire_at <= now {
            drop(g);
            // opportunistic delete; fine if another writer beats us
            let mut w = s.inner.write();
            if let Some(e) = w.del_e(key) {
                w.mem_used -= (key.len() + val_mem(&e.val) + ENTRY_OVERHEAD) as u64;
            }
            return Ok(None);
        }
        // lru clock: atomic store, no lock upgrade on the read path
        e.accessed_at.store(now_secs(), Ordering::Relaxed);
        match &e.val {
            Val::Str(b) => Ok(Some(f(b))),
            _ => Err(wrongtype()),
        }
    }

    pub fn touch(&self, key: &[u8]) {
        let s = self.shard(key);
        if let Some(e) = s.inner.read().map.get(key) {
            e.accessed_at.store(now_secs(), Ordering::Relaxed);
        }
    }

    pub fn getdel(&self, key: &[u8]) -> io::Result<Option<Box<[u8]>>> {
        let s = self.shard(key);
        s.ops.del.fetch_add(1, Ordering::Relaxed);
        let now = now_ms();
        let mut g = s.inner.write();
        let Some(e) = g.map.get(key) else {
            return Ok(None);
        };
        if e.expire_at != 0 && e.expire_at <= now {
            return Ok(None);
        }
        let vlen = val_mem(&e.val);
        let Val::Str(_) = &e.val else {
            return Err(wrongtype());
        };
        let rec = if g.wal.is_some() || self.repl_active.load(Ordering::Relaxed) {
            let r = Wal::encode(Op::Del(key));
            if let Some(w) = &mut g.wal {
                w.append_encoded(&r)?;
                s.wal_dirty.store(true, Ordering::Relaxed);
            }
            Some(r)
        } else {
            None
        };
        let e = g.del_e(key).unwrap();
        let out: Box<[u8]> = match e.val {
            Val::Str(b) => b.as_slice().into(),
            _ => unreachable!(),
        };
        g.mem_used -= (key.len() + vlen + ENTRY_OVERHEAD) as u64;
        if let Some(r) = rec {
            self.broadcast(&r);
        }
        drop(g);
        Ok(Some(out))
    }

    pub fn getex(&self, key: &[u8], expire_at: Option<u64>) -> io::Result<Option<Box<[u8]>>> {
        let s = self.shard(key);
        s.ops.get.fetch_add(1, Ordering::Relaxed);
        let now = now_ms();
        match expire_at {
            None => {
                let g = s.inner.read();
                match g.map.get(key) {
                    Some(e) if !(e.expire_at != 0 && e.expire_at <= now) => match &e.val {
                        Val::Str(b) => Ok(Some(b.as_slice().into())),
                        _ => Err(wrongtype()),
                    },
                    _ => Ok(None),
                }
            }
            Some(at) => {
                let mut g = s.inner.write();
                let Some(e) = g.map.get(key) else {
                    return Ok(None);
                };
                if e.expire_at != 0 && e.expire_at <= now {
                    return Ok(None);
                }
                let Val::Str(b) = &e.val else {
                    return Err(wrongtype());
                };
                let out: Box<[u8]> = b.as_slice().into();
                let rec = if g.wal.is_some() || self.repl_active.load(Ordering::Relaxed) {
                    let r = Wal::encode(Op::Expire(key, at));
                    if let Some(w) = &mut g.wal {
                        w.append_encoded(&r)?;
                        s.wal_dirty.store(true, Ordering::Relaxed);
                    }
                    Some(r)
                } else {
                    None
                };
                bump_ver(&mut g.vers, key);
                if let Some(e) = g.map.get_mut(key) {
                    e.expire_at = at;
                }
                if let Some(r) = rec {
                    self.broadcast(&r);
                }
                drop(g);
                Ok(Some(out))
            }
        }
    }

    pub fn append(&self, key: &[u8], suffix: &[u8]) -> io::Result<usize> {
        let s = self.shard(key);
        s.ops.put.fetch_add(1, Ordering::Relaxed);
        let now = now_ms();
        let mut g = s.inner.write();
        let (mut v, expire_at) = match g.map.get(key) {
            Some(e) if e.expire_at != 0 && e.expire_at <= now => (Vec::new(), 0),
            Some(e) => match &e.val {
                Val::Str(b) => (b.to_vec(), e.expire_at),
                _ => return Err(wrongtype()),
            },
            None => (Vec::new(), 0),
        };
        v.extend_from_slice(suffix);
        let n = v.len();
        self.evict_if_needed(s, &mut g, key.len() + n + ENTRY_OVERHEAD);
        let rec = if g.wal.is_some() || self.repl_active.load(Ordering::Relaxed) {
            let r = Wal::encode(Op::Put(key, &v, expire_at));
            if let Some(w) = &mut g.wal {
                w.append_encoded(&r)?;
                s.wal_dirty.store(true, Ordering::Relaxed);
            }
            Some(r)
        } else {
            None
        };
        apply(&mut g, OP_PUT, expire_at, key, &v);
        if let Some(r) = rec {
            self.broadcast(&r);
        }
        drop(g);
        Ok(n)
    }

    pub fn strlen(&self, key: &[u8]) -> io::Result<i64> {
        let s = self.shard(key);
        s.ops.get.fetch_add(1, Ordering::Relaxed);
        let now = now_ms();
        let g = s.inner.read();
        match g.map.get(key) {
            Some(e) if !(e.expire_at != 0 && e.expire_at <= now) => match &e.val {
                Val::Str(b) => Ok(b.len() as i64),
                _ => Err(wrongtype()),
            },
            _ => Ok(0),
        }
    }

    pub fn getrange(&self, key: &[u8], start: i64, end: i64) -> io::Result<Box<[u8]>> {
        let s = self.shard(key);
        s.ops.get.fetch_add(1, Ordering::Relaxed);
        let now = now_ms();
        let g = s.inner.read();
        let Some(e) = g.map.get(key) else {
            return Ok(Box::from(&b""[..]));
        };
        if e.expire_at != 0 && e.expire_at <= now {
            return Ok(Box::from(&b""[..]));
        }
        let Val::Str(b) = &e.val else {
            return Err(wrongtype());
        };
        let n = b.len() as i64;
        // redis: end inclusive
        let lo = if start < 0 { (n + start).max(0) } else { start.min(n) };
        let hi = if end < 0 { n + end } else { end.min(n - 1) };
        if lo > hi || hi < 0 {
            return Ok(Box::from(&b""[..]));
        }
        Ok(Box::from(&b[lo as usize..=hi as usize]))
    }

    pub fn setrange(&self, key: &[u8], off: usize, val: &[u8]) -> io::Result<usize> {
        let s = self.shard(key);
        s.ops.put.fetch_add(1, Ordering::Relaxed);
        let now = now_ms();
        let mut g = s.inner.write();
        let (mut v, expire_at) = match g.map.get(key) {
            Some(e) if e.expire_at != 0 && e.expire_at <= now => (Vec::new(), 0),
            Some(e) => match &e.val {
                Val::Str(b) => (b.to_vec(), e.expire_at),
                _ => return Err(wrongtype()),
            },
            None => (Vec::new(), 0),
        };
        if val.is_empty() {
            return Ok(v.len());
        }
        let end = off + val.len();
        if v.len() < off {
            v.resize(off, 0);
        }
        if v.len() < end {
            v.resize(end, 0);
        }
        v[off..end].copy_from_slice(val);
        let n = v.len();
        self.evict_if_needed(s, &mut g, key.len() + n + ENTRY_OVERHEAD);
        let rec = if g.wal.is_some() || self.repl_active.load(Ordering::Relaxed) {
            let r = Wal::encode(Op::Put(key, &v, expire_at));
            if let Some(w) = &mut g.wal {
                w.append_encoded(&r)?;
                s.wal_dirty.store(true, Ordering::Relaxed);
            }
            Some(r)
        } else {
            None
        };
        apply(&mut g, OP_PUT, expire_at, key, &v);
        if let Some(r) = rec {
            self.broadcast(&r);
        }
        drop(g);
        Ok(n)
    }

    /// ordered records — dst copy first, src delete last: a mid-rename
    /// crash can only duplicate, never lose.
    pub fn rename(&self, src: &[u8], dst: &[u8]) -> io::Result<bool> {
        if src == dst {
            return Ok(self.exists(src));
        }
        let (val, expire_at) = {
            let ss = self.shard(src);
            let g = ss.inner.read();
            match g.map.get(src) {
                Some(e) if !(e.expire_at != 0 && e.expire_at <= now_ms()) => {
                    (clone_val(&e.val), e.expire_at)
                }
                _ => return Ok(false),
            }
        };
        // rebuild dst via canonical records: wal/replica replay yields the same end state
        let mut recs: Vec<Vec<u8>> = Vec::with_capacity(4);
        recs.push(Wal::encode(Op::Del(dst)));
        match &val {
            Val::Str(b) => recs.push(Wal::encode(Op::Put(dst, b, 0))),
            Val::Hash(m) => {
                let pairs: Vec<(&[u8], &[u8])> =
                    m.iter().map(|(f, v)| (&f[..], &v[..])).collect();
                recs.push(Wal::encode(Op::Coll(OP_HSET, dst, &pack_pairs(&pairs))));
            }
            Val::List(l) => {
                let items: Vec<&[u8]> = l.iter().map(|i| &i[..]).collect();
                recs.push(Wal::encode(Op::Coll(OP_RPUSH, dst, &pack_items(&items))));
            }
            Val::Set(st) => {
                let items: Vec<&[u8]> = st.iter().map(|i| &i[..]).collect();
                recs.push(Wal::encode(Op::Coll(OP_SADD, dst, &pack_items(&items))));
            }
            Val::ZSet(z) => {
                let pairs: Vec<(f64, &[u8])> =
                    z.scores.iter().map(|(m, sc)| (*sc, &m[..])).collect();
                recs.push(Wal::encode(Op::Coll(OP_ZADD, dst, &pack_zpairs(&pairs))));
            }
            Val::Stream(st) => {
                for ((ms, seq), pairs) in &st.entries {
                    let mut p = Vec::with_capacity(64);
                    p.extend_from_slice(&ms.to_le_bytes());
                    p.extend_from_slice(&seq.to_le_bytes());
                    p.extend_from_slice(&pack_pairs(
                        &pairs.iter().map(|(f, v)| (&f[..], &v[..])).collect::<Vec<_>>(),
                    ));
                    recs.push(Wal::encode(Op::Coll(OP_XADD, dst, &p)));
                }
            }
        }
        if expire_at != 0 {
            recs.push(Wal::encode(Op::Expire(dst, expire_at)));
        }
        recs.push(Wal::encode(Op::Del(src)));
        let sd = self.shard(dst);
        let ss = self.shard(src);
        {
            let mut gd = sd.inner.write();
            self.evict_if_needed(sd, &mut gd, dst.len() + val_mem(&val) + ENTRY_OVERHEAD);
            for r in &recs[..recs.len() - 1] {
                if let Some(w) = &mut gd.wal {
                    w.append_encoded(r)?;
                }
                apply_rec(&mut gd, r);
            }
            sd.wal_dirty.store(true, Ordering::Relaxed);
            for r in &recs[..recs.len() - 1] {
                self.broadcast(r);
            }
        }
        {
            let mut gs = ss.inner.write();
            if let Some(w) = &mut gs.wal {
                w.append_encoded(&recs[recs.len() - 1])?;
            }
            apply_rec(&mut gs, &recs[recs.len() - 1]);
            ss.wal_dirty.store(true, Ordering::Relaxed);
            self.broadcast(&recs[recs.len() - 1]);
        }
        Ok(true)
    }

    pub fn flush_all(&self) -> io::Result<()> {
        let rec = Wal::encode(Op::Coll(OP_FLUSH, b"", &[]));
        // every shard locked at once, ascending order: no write can slip
        // into a half-flushed state, so the single FLUSH record is a clean cut
        let mut guards: Vec<_> = self.shards.iter().map(|s| s.inner.write()).collect();
        for (s, g) in self.shards.iter().zip(guards.iter_mut()) {
            if let Some(w) = &mut g.wal {
                w.append_encoded(&rec)?;
            }
            s.wal_dirty.store(true, Ordering::Relaxed);
            g.clear_e();
        }
        self.broadcast(&rec);
        Ok(())
    }

    pub fn del(&self, key: &[u8]) -> io::Result<bool> {
        let s = self.shard(key);
        s.ops.del.fetch_add(1, Ordering::Relaxed);
        let mut g = s.inner.write();
        let (expired, vlen) = match g.map.get(key) {
            Some(e) => (e.expire_at != 0 && e.expire_at <= now_ms(), val_mem(&e.val)),
            None => return Ok(false),
        };
        let mut rec = None;
        if !expired {
            if g.wal.is_some() || self.repl_active.load(Ordering::Relaxed) {
                let r = Wal::encode(Op::Del(key));
                if let Some(w) = &mut g.wal {
                    w.append_encoded(&r)?;
                    s.wal_dirty.store(true, Ordering::Relaxed);
                }
                rec = Some(r);
            }
        }
        g.del_e(key);
        g.mem_used -= (key.len() + vlen + ENTRY_OVERHEAD) as u64;
        if let Some(r) = rec {
            self.broadcast(&r);
        }
        drop(g);
        Ok(!expired)
    }

    pub fn expire(&self, key: &[u8], expire_at: u64) -> io::Result<bool> {
        let s = self.shard(key);
        let mut g = s.inner.write();
        match g.map.get(key) {
            Some(e) if !(e.expire_at != 0 && e.expire_at <= now_ms()) => {}
            _ => return Ok(false),
        }
        let rec = if g.wal.is_some() || self.repl_active.load(Ordering::Relaxed) {
            let r = Wal::encode(Op::Expire(key, expire_at));
            if let Some(w) = &mut g.wal {
                w.append_encoded(&r)?;
                s.wal_dirty.store(true, Ordering::Relaxed);
            }
            Some(r)
        } else {
            None
        };
        bump_ver(&mut g.vers, key);
        if let Some(e) = g.map.get_mut(key) {
            e.expire_at = expire_at;
        }
        if let Some(r) = rec {
            self.broadcast(&r);
        }
        drop(g);
        Ok(true)
    }

    pub fn ttl(&self, key: &[u8]) -> i64 {
        let s = self.shard(key);
        let g = s.inner.read();
        let Some(e) = g.map.get(key) else {
            return -2;
        };
        if e.expire_at == 0 {
            -1
        } else {
            e.expire_at as i64 - now_ms() as i64
        }
    }

    pub fn persist(&self, key: &[u8]) -> io::Result<bool> {
        let s = self.shard(key);
        let mut g = s.inner.write();
        match g.map.get(key) {
            Some(e) if e.expire_at != 0 => {}
            _ => return Ok(false),
        }
        let rec = if g.wal.is_some() || self.repl_active.load(Ordering::Relaxed) {
            let r = Wal::encode(Op::Expire(key, 0));
            if let Some(w) = &mut g.wal {
                w.append_encoded(&r)?;
                s.wal_dirty.store(true, Ordering::Relaxed);
            }
            Some(r)
        } else {
            None
        };
        bump_ver(&mut g.vers, key);
        if let Some(e) = g.map.get_mut(key) {
            e.expire_at = 0;
        }
        if let Some(r) = rec {
            self.broadcast(&r);
        }
        drop(g);
        Ok(true)
    }

    /// shared write path for collection ops. xx = only when the key exists;
    /// a missing key emits no record, so replicas stay consistent.
    fn coll_write(
        &self,
        key: &[u8],
        opb: u8,
        meta: u64,
        payload: &[u8],
        want: u8,
        xx: bool,
    ) -> io::Result<i64> {
        let s = self.shard(key);
        s.ops.put.fetch_add(1, Ordering::Relaxed);
        let mut g = s.inner.write();
        let mut missing = true;
        if let Some(e) = g.map.get(key) {
            if e.expire_at != 0 && e.expire_at <= now_ms() {
                let m = (key.len() + val_mem(&e.val) + ENTRY_OVERHEAD) as u64;
                g.del_e(key);
                g.mem_used -= m;
            } else if val_tag(&e.val) != want {
                return Err(wrongtype());
            } else {
                missing = false;
            }
        }
        if xx && missing {
            return Ok(0);
        }
        self.evict_if_needed(s, &mut g, key.len() + payload.len() + ENTRY_OVERHEAD);
        let rec = if g.wal.is_some() || self.repl_active.load(Ordering::Relaxed) {
            let r = Wal::encode(if meta != 0 {
                Op::CollMeta(opb, key, meta)
            } else {
                Op::Coll(opb, key, payload)
            });
            if let Some(w) = &mut g.wal {
                w.append_encoded(&r)?;
                s.wal_dirty.store(true, Ordering::Relaxed);
            }
            Some(r)
        } else {
            None
        };
        let r = apply(&mut g, opb, meta, key, payload);
        if let Some(r) = rec {
            self.broadcast(&r);
        }
        drop(g);
        Ok(r)
    }

    fn coll_read<R>(
        &self,
        key: &[u8],
        want: u8,
        f: impl FnOnce(&Val) -> R,
    ) -> io::Result<Option<R>> {
        let s = self.shard(key);
        s.ops.get.fetch_add(1, Ordering::Relaxed);
        let g = s.inner.read();
        let Some(e) = g.map.get(key) else {
            return Ok(None);
        };
        if e.expire_at != 0 && e.expire_at <= now_ms() {
            return Ok(None);
        }
        if val_tag(&e.val) != want {
            return Err(wrongtype());
        }
        e.accessed_at.store(now_secs(), Ordering::Relaxed);
        bump_lfu(&e.lfu);
        Ok(Some(f(&e.val)))
    }

    // ---- hash

    pub fn hset(&self, key: &[u8], pairs: &[(&[u8], &[u8])]) -> io::Result<usize> {
        self.coll_write(key, OP_HSET, 0, &pack_pairs(pairs), 2, false)
            .map(|n| n as usize)
    }

    pub fn hdel(&self, key: &[u8], fields: &[&[u8]]) -> io::Result<usize> {
        self.coll_write(key, OP_HDEL, 0, &pack_items(fields), 2, false)
            .map(|n| n as usize)
    }

    pub fn hget<R>(&self, key: &[u8], field: &[u8], f: impl FnOnce(&[u8]) -> R) -> io::Result<Option<R>> {
        self.coll_read(key, 2, |v| {
            let Val::Hash(m) = v else { return None };
            m.get(field).map(|val| f(val))
        })
        .map(|o| o.flatten())
    }

    pub fn hgetall(&self, key: &[u8]) -> io::Result<Vec<(Box<[u8]>, Box<[u8]>)>> {
        Ok(self
            .coll_read(key, 2, |v| {
                let Val::Hash(m) = v else { return Vec::new() };
                m.iter().map(|(f, v)| (f.clone(), v.clone())).collect()
            })?
            .unwrap_or_default())
    }

    pub fn hkeys(&self, key: &[u8]) -> io::Result<Vec<Box<[u8]>>> {
        Ok(self
            .coll_read(key, 2, |v| {
                let Val::Hash(m) = v else { return Vec::new() };
                m.keys().cloned().collect()
            })?
            .unwrap_or_default())
    }

    pub fn hvals(&self, key: &[u8]) -> io::Result<Vec<Box<[u8]>>> {
        Ok(self
            .coll_read(key, 2, |v| {
                let Val::Hash(m) = v else { return Vec::new() };
                m.values().cloned().collect()
            })?
            .unwrap_or_default())
    }

    pub fn hlen(&self, key: &[u8]) -> io::Result<i64> {
        Ok(self
            .coll_read(key, 2, |v| coll_len(v) as i64)?
            .unwrap_or(0))
    }

    // ---- list

    pub fn lpush(&self, key: &[u8], vals: &[&[u8]], left: bool) -> io::Result<usize> {
        self.coll_write(
            key,
            if left { OP_LPUSH } else { OP_RPUSH },
            0,
            &pack_items(vals),
            3,
            false,
        )
        .map(|n| n as usize)
    }

    pub fn lpop(&self, key: &[u8], count: usize, left: bool) -> io::Result<Vec<Box<[u8]>>> {
        let s = self.shard(key);
        s.ops.put.fetch_add(1, Ordering::Relaxed);
        let mut g = s.inner.write();
        match g.map.get(key) {
            Some(e) if e.expire_at != 0 && e.expire_at <= now_ms() => {
                let m = (key.len() + val_mem(&e.val) + ENTRY_OVERHEAD) as u64;
                g.del_e(key);
                g.mem_used -= m;
            }
            Some(e) if val_tag(&e.val) != 3 => return Err(wrongtype()),
            Some(_) => {}
            None => return Ok(Vec::new()),
        }
        let opb = if left { OP_LPOP } else { OP_RPOP };
        let rec = if g.wal.is_some() || self.repl_active.load(Ordering::Relaxed) {
            let r = Wal::encode(Op::CollMeta(opb, key, count as u64));
            if let Some(w) = &mut g.wal {
                w.append_encoded(&r)?;
                s.wal_dirty.store(true, Ordering::Relaxed);
            }
            Some(r)
        } else {
            None
        };
        let ShardInner {
            map,
            mem_used,
            vers,
            ..
        } = &mut *g;
        let popped = list_pop(map, mem_used, key, count, left);
        if !popped.is_empty() {
            bump_ver(vers, key);
        }
        if let Some(r) = rec {
            self.broadcast(&r);
        }
        drop(g);
        Ok(popped)
    }

    pub fn lindex(&self, key: &[u8], idx: i64) -> io::Result<Option<Box<[u8]>>> {
        self.coll_read(key, 3, |v| {
            let Val::List(l) = v else { return None };
            let n = l.len() as i64;
            let i = if idx < 0 { n + idx } else { idx };
            if i < 0 || i >= n {
                return None;
            }
            l.get(i as usize).cloned()
        })
        .map(|o| o.flatten())
    }

    pub fn lset(&self, key: &[u8], idx: i64, val: &[u8]) -> io::Result<bool> {
        let s = self.shard(key);
        s.ops.put.fetch_add(1, Ordering::Relaxed);
        let mut g = s.inner.write();
        match g.map.get(key) {
            Some(e) if e.expire_at != 0 && e.expire_at <= now_ms() => return Ok(false),
            Some(e) if val_tag(&e.val) != 3 => return Err(wrongtype()),
            Some(_) => {}
            None => return Ok(false),
        }
        let n = g.map.get(key).map(|e| coll_len(&e.val)).unwrap_or(0) as i64;
        let i = if idx < 0 { n + idx } else { idx };
        if i < 0 || i >= n {
            return Ok(false);
        }
        let rec = if g.wal.is_some() || self.repl_active.load(Ordering::Relaxed) {
            let mut p = Vec::with_capacity(8 + val.len());
            p.extend_from_slice(&i.to_le_bytes());
            p.extend_from_slice(val);
            let r = Wal::encode(Op::Coll(OP_LSET, key, &p));
            if let Some(w) = &mut g.wal {
                w.append_encoded(&r)?;
                s.wal_dirty.store(true, Ordering::Relaxed);
            }
            Some(r)
        } else {
            None
        };
        let ShardInner {
            map,
            mem_used,
            vers,
            ..
        } = &mut *g;
        bump_ver(vers, key);
        if let Some(e) = map.get_mut(key) {
            if let Val::List(l) = &mut e.val {
                if let Some(slot) = l.get_mut(i as usize) {
                    *mem_used = mem_used.saturating_add_signed(val.len() as i64 - slot.len() as i64);
                    *slot = val.into();
                }
            }
        }
        if let Some(r) = rec {
            self.broadcast(&r);
        }
        drop(g);
        Ok(true)
    }

    pub fn lrange(&self, key: &[u8], start: i64, stop: i64) -> io::Result<Vec<Box<[u8]>>> {
        Ok(self
            .coll_read(key, 3, |v| {
                let Val::List(l) = v else { return Vec::new() };
                let n = l.len() as i64;
                let norm = |i: i64| if i < 0 { (n + i).max(0) } else { i };
                let (lo, hi) = (norm(start), norm(stop).min(n - 1));
                if lo > hi || n == 0 {
                    return Vec::new();
                }
                l.iter()
                    .skip(lo as usize)
                    .take((hi - lo + 1) as usize)
                    .cloned()
                    .collect()
            })?
            .unwrap_or_default())
    }

    pub fn llen(&self, key: &[u8]) -> io::Result<i64> {
        Ok(self
            .coll_read(key, 3, |v| coll_len(v) as i64)?
            .unwrap_or(0))
    }

    pub fn ltrim(&self, key: &[u8], start: i64, stop: i64) -> io::Result<()> {
        let mut p = Vec::with_capacity(16);
        p.extend_from_slice(&start.to_le_bytes());
        p.extend_from_slice(&stop.to_le_bytes());
        self.coll_write(key, OP_LTRIM, 0, &p, 3, false)?;
        Ok(())
    }

    pub fn lrem(&self, key: &[u8], count: i64, val: &[u8]) -> io::Result<i64> {
        let mut p = Vec::with_capacity(8 + val.len());
        p.extend_from_slice(&count.to_le_bytes());
        p.extend_from_slice(val);
        self.coll_write(key, OP_LREM, 0, &p, 3, false)
    }

    pub fn lpushx(&self, key: &[u8], vals: &[&[u8]], left: bool) -> io::Result<usize> {
        self.coll_write(
            key,
            if left { OP_LPUSH } else { OP_RPUSH },
            0,
            &pack_items(vals),
            3,
            true,
        )
        .map(|n| n as usize)
    }

    /// pop src, push dst, atomic across shards. push is recorded first,
    /// so a crash can only duplicate the element, never lose it.
    pub fn lmove(
        &self,
        src: &[u8],
        dst: &[u8],
        left_src: bool,
        left_dst: bool,
    ) -> io::Result<Option<Box<[u8]>>> {
        let si = self.shard_idx(src);
        let di = self.shard_idx(dst);
        if si == di {
            let mut g = self.shards[si].inner.write();
            return self.lmove_locked(&mut g, None, si, di, src, dst, left_src, left_dst);
        }
        // ascending lock order — deadlock-free vs every other two-shard op
        let mut a = self.shards[si.min(di)].inner.write();
        let mut b = self.shards[si.max(di)].inner.write();
        let (gs, gd) = if si < di { (&mut *a, &mut *b) } else { (&mut *b, &mut *a) };
        self.lmove_locked(gs, Some(gd), si, di, src, dst, left_src, left_dst)
    }

    fn lmove_locked(
        &self,
        gs: &mut ShardInner,
        gd: Option<&mut ShardInner>,
        si: usize,
        di: usize,
        src: &[u8],
        dst: &[u8],
        left_src: bool,
        left_dst: bool,
    ) -> io::Result<Option<Box<[u8]>>> {
        let now = now_ms();
        let val: Box<[u8]> = match gs.map.get(src) {
            Some(e) if e.expire_at != 0 && e.expire_at <= now => return Ok(None),
            Some(e) => match &e.val {
                Val::List(l) => {
                    let it = if left_src { l.front() } else { l.back() };
                    match it {
                        Some(v) => v.clone(),
                        None => return Ok(None),
                    }
                }
                _ => return Err(wrongtype()),
            },
            None => return Ok(None),
        };
        let gd = if let Some(g) = gd { g } else { &mut *gs };
        match gd.map.get(dst) {
            Some(e) if e.expire_at == 0 || e.expire_at > now => {
                if val_tag(&e.val) != 3 {
                    return Err(wrongtype());
                }
            }
            _ => {}
        }
        self.evict_if_needed(&self.shards[di], gd, dst.len() + val.len() + ENTRY_OVERHEAD);
        let r_push = Wal::encode(Op::Coll(
            if left_dst { OP_LPUSH } else { OP_RPUSH },
            dst,
            &pack_items(&[&val]),
        ));
        let r_pop = Wal::encode(Op::CollMeta(
            if left_src { OP_LPOP } else { OP_RPOP },
            src,
            1,
        ));
        if let Some(w) = &mut gd.wal {
            w.append_encoded(&r_push)?;
        }
        apply_rec(gd, &r_push);
        self.shards[di].wal_dirty.store(true, Ordering::Relaxed);
        if let Some(w) = &mut gs.wal {
            w.append_encoded(&r_pop)?;
        }
        apply_rec(gs, &r_pop);
        self.shards[si].wal_dirty.store(true, Ordering::Relaxed);
        self.broadcast(&r_push);
        self.broadcast(&r_pop);
        Ok(Some(val))
    }

    pub fn lpos(
        &self,
        key: &[u8],
        val: &[u8],
        rank: i64,
        count: usize,
        max: usize,
    ) -> io::Result<Vec<i64>> {
        Ok(self
            .coll_read(key, 3, |v| {
                let Val::List(l) = v else { return Vec::new() };
                let mut out = Vec::new();
                let want = if count == 0 { usize::MAX } else { count };
                let comparisons = if max == 0 { usize::MAX } else { max };
                if rank >= 0 {
                    let mut hits = 0i64;
                    for (i, it) in l.iter().enumerate().take(comparisons) {
                        if &**it == val {
                            hits += 1;
                            if hits >= rank.max(1) {
                                out.push(i as i64);
                                if out.len() >= want {
                                    break;
                                }
                            }
                        }
                    }
                } else {
                    let mut hits = 0i64;
                    for (i, it) in l.iter().enumerate().rev().take(comparisons) {
                        if &**it == val {
                            hits += 1;
                            if hits >= -rank {
                                out.push(i as i64);
                                if out.len() >= want {
                                    break;
                                }
                            }
                        }
                    }
                    out.reverse();
                }
                out
            })?
            .unwrap_or_default())
    }

    // ---- set

    pub fn sadd(&self, key: &[u8], members: &[&[u8]]) -> io::Result<usize> {
        self.coll_write(key, OP_SADD, 0, &pack_items(members), 4, false)
            .map(|n| n as usize)
    }

    pub fn srem(&self, key: &[u8], members: &[&[u8]]) -> io::Result<usize> {
        self.coll_write(key, OP_SREM, 0, &pack_items(members), 4, false)
            .map(|n| n as usize)
    }

    pub fn sismember(&self, key: &[u8], member: &[u8]) -> io::Result<bool> {
        Ok(self
            .coll_read(key, 4, |v| {
                let Val::Set(s) = v else { return false };
                s.contains(member)
            })?
            .unwrap_or(false))
    }

    pub fn smembers(&self, key: &[u8]) -> io::Result<Vec<Box<[u8]>>> {
        Ok(self
            .coll_read(key, 4, |v| {
                let Val::Set(s) = v else { return Vec::new() };
                s.iter().cloned().collect()
            })?
            .unwrap_or_default())
    }

    pub fn scard(&self, key: &[u8]) -> io::Result<i64> {
        Ok(self
            .coll_read(key, 4, |v| coll_len(v) as i64)?
            .unwrap_or(0))
    }

    // ---- sorted set

    pub fn zadd(&self, key: &[u8], pairs: &[(f64, &[u8])]) -> io::Result<usize> {
        self.coll_write(key, OP_ZADD, 0, &pack_zpairs(pairs), 5, false)
            .map(|n| n as usize)
    }

    pub fn zrem(&self, key: &[u8], members: &[&[u8]]) -> io::Result<usize> {
        self.coll_write(key, OP_ZREM, 0, &pack_items(members), 5, false)
            .map(|n| n as usize)
    }

    pub fn zscore(&self, key: &[u8], member: &[u8]) -> io::Result<Option<f64>> {
        self.coll_read(key, 5, |v| {
            let Val::ZSet(z) = v else { return None };
            z.scores.get(member).copied()
        })
        .map(|o| o.flatten())
    }

    pub fn zincr(&self, key: &[u8], delta: f64, member: &[u8]) -> io::Result<f64> {
        let payload = pack_zpairs(&[(delta, member)]);
        self.coll_write(key, OP_ZINCR, 0, &payload, 5, false)?;
        self.zscore(key, member).map(|s| s.unwrap_or(0.0))
    }

    pub fn zcard(&self, key: &[u8]) -> io::Result<i64> {
        Ok(self
            .coll_read(key, 5, |v| coll_len(v) as i64)?
            .unwrap_or(0))
    }

    pub fn zrange(&self, key: &[u8], start: i64, stop: i64) -> io::Result<Vec<(Box<[u8]>, f64)>> {
        Ok(self
            .coll_read(key, 5, |v| {
                let Val::ZSet(z) = v else { return Vec::new() };
                let n = z.len() as i64;
                let norm = |i: i64| if i < 0 { (n + i).max(0) } else { i };
                let (lo, hi) = (norm(start), norm(stop).min(n - 1));
                if lo > hi || n == 0 {
                    return Vec::new();
                }
                z.iter()
                    .skip(lo as usize)
                    .take((hi - lo + 1) as usize)
                    .map(|(m, sc)| (m.clone(), sc))
                    .collect()
            })?
            .unwrap_or_default())
    }

    pub fn zrangebyscore(
        &self,
        key: &[u8],
        min: f64,
        max: f64,
    ) -> io::Result<Vec<(Box<[u8]>, f64)>> {
        Ok(self
            .coll_read(key, 5, |v| {
                let Val::ZSet(z) = v else { return Vec::new() };
                let (lo, hi) = (score_key(min), score_key(max));
                z.sorted
                    .range((lo, Box::from(&b""[..]))..)
                    .take_while(|((k, _), _)| *k <= hi)
                    .map(|((k, m), _)| (m.clone(), f64::from_bits(rev_score_key(*k))))
                    .collect()
            })?
            .unwrap_or_default())
    }

    pub fn zrank(&self, key: &[u8], member: &[u8], rev: bool) -> io::Result<Option<i64>> {
        self.coll_read(key, 5, |v| {
            let Val::ZSet(z) = v else { return None };
            let sc = *z.scores.get(member)?;
            let k = (score_key(sc), member.into());
            let rank = if rev {
                z.sorted.range(k..).count() - 1
            } else {
                z.sorted.range(..k).count()
            };
            Some(rank as i64)
        })
        .map(|o| o.flatten())
    }

    pub fn zcount(&self, key: &[u8], min: f64, max: f64) -> io::Result<i64> {
        Ok(self
            .coll_read(key, 5, |v| {
                let Val::ZSet(z) = v else { return 0 };
                let (lo, hi) = (score_key(min), score_key(max));
                z.sorted
                    .range((lo, Box::from(&b""[..]))..)
                    .take_while(|((k, _), _)| *k <= hi)
                    .count() as i64
            })?
            .unwrap_or(0))
    }

    pub fn vtype(&self, key: &[u8]) -> &'static str {
        let s = self.shard(key);
        let g = s.inner.read();
        match g.map.get(key) {
            Some(e) if !(e.expire_at != 0 && e.expire_at <= now_ms()) => match &e.val {
                Val::Str(_) => "string",
                Val::Hash(_) => "hash",
                Val::List(_) => "list",
                Val::Set(_) => "set",
                Val::ZSet(_) => "zset",
                Val::Stream(_) => "stream",
            },
            _ => "none",
        }
    }

    pub fn len(&self) -> usize {
        self.shards.iter().map(|s| s.inner.read().map.len()).sum()
    }

    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    /// redis scan semantics; cursor packs (shard << 32 | position). weakly
    /// consistent: keys mutated mid-scan may be seen or missed.
    pub fn scan(&self, cursor: u64, count: usize, pattern: Option<&[u8]>) -> (u64, Vec<Key>) {
        let mut shard_idx = (cursor >> 32) as usize;
        let mut pos = (cursor & 0xffff_ffff) as usize;
        let mut out = Vec::with_capacity(count);
        let now = now_ms();
        while shard_idx < self.shards.len() {
            let g = self.shards[shard_idx].inner.read();
            while pos < g.map.len() {
                let Some((k, e)) = g.map.get_index(pos) else {
                    break;
                };
                pos += 1;
                if e.expire_at != 0 && e.expire_at <= now {
                    continue;
                }
                if let Some(p) = pattern {
                    if !glob_match(p, k) {
                        continue;
                    }
                }
                out.push(k.clone());
                if out.len() >= count {
                    return (((shard_idx as u64) << 32) | pos as u64, out);
                }
            }
            drop(g);
            shard_idx += 1;
            pos = 0;
        }
        (0, out)
    }

    pub fn export_snapshots(&self) -> Vec<Vec<u8>> {
        self.shards
            .iter()
            .map(|s| {
                let g = s.inner.read();
                let mut out = Vec::with_capacity(4);
                out.extend_from_slice(b"SNA2");
                out.extend_from_slice(&dump_map(&g.map));
                out
            })
            .collect()
    }

    /// order-independent digest per shard: same data = same digest,
    /// regardless of map order.
    pub fn digest(&self) -> Vec<(u64, u64)> {
        self.shards
            .iter()
            .map(|s| {
                let g = s.inner.read();
                let now = now_ms();
                let mut n = 0u64;
                let mut h = 0u64;
                for (k, e) in g.map.iter() {
                    if e.expire_at != 0 && e.expire_at <= now {
                        continue;
                    }
                    n += 1;
                    let mut c = crc32fast::Hasher::new();
                    c.update(k);
                    digest_val(&e.val, &mut c);
                    c.update(&e.expire_at.to_le_bytes());
                    h = h.wrapping_add(c.finalize() as u64);
                }
                (n, h)
            })
            .collect()
    }

    pub fn mem_used(&self) -> u64 {
        self.shards.iter().map(|s| s.inner.read().mem_used).sum()
    }

    /// flush + fsync everything; fsync runs outside shard locks.
    pub fn sync(&self) -> io::Result<()> {
        let mut files = Vec::with_capacity(self.shards.len());
        for s in &self.shards {
            if !s.wal_dirty.load(std::sync::atomic::Ordering::Relaxed) {
                continue;
            }
            let mut g = s.inner.write();
            if let Some(w) = &mut g.wal {
                let durable = w.durable();
                if let Some(h) = w.flush_buf()? {
                    if durable {
                        files.push(h);
                    }
                }
            }
            s.wal_dirty.store(false, std::sync::atomic::Ordering::Relaxed);
        }
        for h in files {
            h.fsync()?;
        }
        Ok(())
    }

    pub fn sweep_expired(&self, budget_per_shard: usize) {
        let now = now_ms();
        for s in &self.shards {
            let mut g = s.inner.write();
            // bounded sample; lazy expiry on get() covers the rest
            let dead: Vec<Key> = g
                .map
                .iter()
                .take(budget_per_shard)
                .filter(|(_, e)| e.expire_at != 0 && e.expire_at <= now)
                .map(|(k, _)| k.clone())
                .collect();
            for k in dead {
                if let Some(e) = g.del_e(&k) {
                    g.mem_used -= (k.len() + val_mem(&e.val) + ENTRY_OVERHEAD) as u64;
                }
            }
        }
    }

    pub fn snapshot(&self, dir: &Path) -> io::Result<()> {
        std::fs::create_dir_all(dir)?;
        for (i, s) in self.shards.iter().enumerate() {
            let tmp = dir.join(format!("snap-{i:04}.tmp"));
            let dst = dir.join(format!("snap-{i:04}.bin"));
            {
                let g = s.inner.read();
                let body = dump_map(&g.map);
                let mut out = Vec::with_capacity(body.len() + 4);
                out.extend_from_slice(b"SNA2");
                out.extend_from_slice(&body);
                drop(g);
                self.storage.write(&tmp, &out)?;
            }
            self.storage.rename(&tmp, &dst)?;
            // snapshot is now the durable baseline; wal restarts empty
            let mut g = s.inner.write();
            if let Some(w) = &mut g.wal {
                w.truncate()?;
            }
        }
        self.last_save_ms
            .store(now_ms(), std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }
}

/// xorshift for sampling picks; the wal record carries the choice,
/// so replicas converge.
fn xs64(s: &mut u64) -> u64 {
    let mut x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    x
}

#[derive(Clone)]
pub enum LexBound {
    NegInf,
    PosInf,
    Incl(Box<[u8]>),
    Excl(Box<[u8]>),
}

impl LexBound {
    pub fn parse(b: &[u8]) -> Option<LexBound> {
        match b.first()? {
            b'-' => Some(LexBound::NegInf),
            b'+' => Some(LexBound::PosInf),
            b'[' => Some(LexBound::Incl(b[1..].into())),
            b'(' => Some(LexBound::Excl(b[1..].into())),
            _ => None,
        }
    }
    fn lo_ok(&self, m: &[u8]) -> bool {
        match self {
            LexBound::NegInf => true,
            LexBound::PosInf => false,
            LexBound::Incl(x) => m >= &**x,
            LexBound::Excl(x) => m > &**x,
        }
    }
    fn hi_ok(&self, m: &[u8]) -> bool {
        match self {
            LexBound::NegInf => false,
            LexBound::PosInf => true,
            LexBound::Incl(x) => m <= &**x,
            LexBound::Excl(x) => m < &**x,
        }
    }
}

#[derive(Clone, Copy)]
pub enum XId {
    Auto,
    Ms(u64),
    Seq(u64, u64),
}

#[derive(Clone, Copy, PartialEq)]
pub enum ZAgg {
    Sum,
    Min,
    Max,
}

impl Engine {
    // ---- hash extras

    pub fn hmget(&self, key: &[u8], fields: &[&[u8]]) -> io::Result<Vec<Option<Box<[u8]>>>> {
        self.coll_read(key, 2, |v| {
            let Val::Hash(m) = v else { return Vec::new() };
            fields.iter().map(|f| m.get(*f).cloned()).collect()
        })
        .map(|o| o.unwrap_or_else(|| fields.iter().map(|_| None).collect()))
    }

    pub fn hsetnx(&self, key: &[u8], field: &[u8], val: &[u8]) -> io::Result<bool> {
        let s = self.shard(key);
        s.ops.put.fetch_add(1, Ordering::Relaxed);
        let mut g = s.inner.write();
        let now = now_ms();
        match g.map.get(key) {
            Some(e) if e.expire_at != 0 && e.expire_at <= now => {}
            Some(e) => match &e.val {
                Val::Hash(m) if m.contains_key(field) => return Ok(false),
                Val::Hash(_) => {}
                _ => return Err(wrongtype()),
            },
            None => {}
        }
        let rec = if g.wal.is_some() || self.repl_active.load(Ordering::Relaxed) {
            let r = Wal::encode(Op::Coll(OP_HSET, key, &pack_pairs(&[(field, val)])));
            if let Some(w) = &mut g.wal {
                w.append_encoded(&r)?;
                s.wal_dirty.store(true, Ordering::Relaxed);
            }
            Some(r)
        } else {
            None
        };
        self.evict_if_needed(s, &mut g, key.len() + field.len() + val.len() + ENTRY_OVERHEAD);
        apply(&mut g, OP_HSET, 0, key, &pack_pairs(&[(field, val)]));
        if let Some(r) = rec {
            self.broadcast(&r);
        }
        drop(g);
        Ok(true)
    }

    pub fn hincr(&self, key: &[u8], field: &[u8], delta: &str, float: bool) -> io::Result<Box<[u8]>> {
        let s = self.shard(key);
        s.ops.put.fetch_add(1, Ordering::Relaxed);
        let now = now_ms();
        let mut g = s.inner.write();
        let cur: Box<[u8]> = match g.map.get(key) {
            Some(e) if e.expire_at != 0 && e.expire_at <= now => Box::from(&b"0"[..]),
            Some(e) => match &e.val {
                Val::Hash(m) => m.get(field).cloned().unwrap_or_else(|| Box::from(&b"0"[..])),
                _ => return Err(wrongtype()),
            },
            None => Box::from(&b"0"[..]),
        };
        let t = std::str::from_utf8(&cur)
            .ok()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "ERR hash value is not a number"))?;
        let nb: Vec<u8> = if float {
            let d: f64 = delta.parse().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "ERR value is not a valid float")
            })?;
            let c: f64 = t.parse().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "ERR hash value is not a float")
            })?;
            let n = c + d;
            if n.is_nan() || n.is_infinite() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "ERR increment would produce NaN or Infinity",
                ));
            }
            n.to_string().into_bytes()
        } else {
            let d: i64 = delta.parse().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "ERR value is not an integer or out of range")
            })?;
            let c: i64 = t.parse().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "ERR hash value is not an integer")
            })?;
            c.checked_add(d)
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "ERR increment would overflow")
                })?
                .to_string()
                .into_bytes()
        };
        let payload = pack_pairs(&[(field, &nb)]);
        let rec = if g.wal.is_some() || self.repl_active.load(Ordering::Relaxed) {
            let r = Wal::encode(Op::Coll(OP_HSET, key, &payload));
            if let Some(w) = &mut g.wal {
                w.append_encoded(&r)?;
                s.wal_dirty.store(true, Ordering::Relaxed);
            }
            Some(r)
        } else {
            None
        };
        apply(&mut g, OP_HSET, 0, key, &payload);
        if let Some(r) = rec {
            self.broadcast(&r);
        }
        drop(g);
        Ok(nb.into())
    }

    // ---- set extras

    pub fn spop(&self, key: &[u8], count: usize) -> io::Result<Vec<Box<[u8]>>> {
        let s = self.shard(key);
        s.ops.put.fetch_add(1, Ordering::Relaxed);
        let mut g = s.inner.write();
        let now = now_ms();
        let picked: Vec<Box<[u8]>> = {
            let e = match g.map.get(key) {
                Some(e) if e.expire_at != 0 && e.expire_at <= now => return Ok(Vec::new()),
                Some(e) => e,
                None => return Ok(Vec::new()),
            };
            let Val::Set(m) = &e.val else {
                return Err(wrongtype());
            };
            // deterministic pick: every node replays the SREM identically
            let mut st = (m.len() as u64).wrapping_add(real_now_ms());
            let members: Vec<&Box<[u8]>> = m.iter().collect();
            let mut idxs: Vec<usize> = Vec::new();
            for _ in 0..count.min(m.len()) {
                let mut i = (xs64(&mut st) as usize) % members.len();
                while idxs.contains(&i) {
                    i = (i + 1) % members.len();
                }
                idxs.push(i);
            }
            idxs.into_iter().map(|i| members[i].clone()).collect()
        };
        if picked.is_empty() {
            return Ok(picked);
        }
        let refs: Vec<&[u8]> = picked.iter().map(|b| &**b).collect();
        let payload = pack_items(&refs);
        let rec = if g.wal.is_some() || self.repl_active.load(Ordering::Relaxed) {
            let r = Wal::encode(Op::Coll(OP_SREM, key, &payload));
            if let Some(w) = &mut g.wal {
                w.append_encoded(&r)?;
                s.wal_dirty.store(true, Ordering::Relaxed);
            }
            Some(r)
        } else {
            None
        };
        apply(&mut g, OP_SREM, 0, key, &payload);
        if let Some(r) = rec {
            self.broadcast(&r);
        }
        drop(g);
        Ok(picked)
    }

    pub fn srandmember(&self, key: &[u8], count: i64) -> io::Result<Vec<Box<[u8]>>> {
        Ok(self
            .coll_read(key, 4, |v| {
                let Val::Set(m) = v else { return Vec::new() };
                let members: Vec<&Box<[u8]>> = m.iter().collect();
                let mut st = (m.len() as u64).wrapping_add(real_now_ms());
                let mut out = Vec::new();
                if count >= 0 {
                    let mut idxs: Vec<usize> = Vec::new();
                    for _ in 0..(count as usize).min(m.len()) {
                        let mut i = (xs64(&mut st) as usize) % members.len();
                        while idxs.contains(&i) {
                            i = (i + 1) % members.len();
                        }
                        idxs.push(i);
                    }
                    for i in idxs {
                        out.push(members[i].clone());
                    }
                } else {
                    for _ in 0..(-count) as usize {
                        if members.is_empty() {
                            break;
                        }
                        out.push(members[(xs64(&mut st) as usize) % members.len()].clone());
                    }
                }
                out
            })?
            .unwrap_or_default())
    }

    /// records ordered sadd-then-srem: a crash can only duplicate.
    pub fn smove(&self, src: &[u8], dst: &[u8], member: &[u8]) -> io::Result<bool> {
        let si = self.shard_idx(src);
        let di = self.shard_idx(dst);
        if si == di {
            let mut g = self.shards[si].inner.write();
            return self.smove_locked(&mut g, None, si, di, src, dst, member);
        }
        let mut a = self.shards[si.min(di)].inner.write();
        let mut b = self.shards[si.max(di)].inner.write();
        let (gs, gd) = if si < di { (&mut *a, &mut *b) } else { (&mut *b, &mut *a) };
        self.smove_locked(gs, Some(gd), si, di, src, dst, member)
    }

    fn smove_locked(
        &self,
        gs: &mut ShardInner,
        gd: Option<&mut ShardInner>,
        si: usize,
        di: usize,
        src: &[u8],
        dst: &[u8],
        member: &[u8],
    ) -> io::Result<bool> {
        let now = now_ms();
        match gs.map.get(src) {
            Some(e) if e.expire_at != 0 && e.expire_at <= now => return Ok(false),
            Some(e) => match &e.val {
                Val::Set(m) if m.contains(member) => {}
                Val::Set(_) => return Ok(false),
                _ => return Err(wrongtype()),
            },
            None => return Ok(false),
        }
        let gd = if let Some(g) = gd { g } else { &mut *gs };
        match gd.map.get(dst) {
            Some(e) if e.expire_at == 0 || e.expire_at > now => {
                if val_tag(&e.val) != 4 {
                    return Err(wrongtype());
                }
            }
            _ => {}
        }
        self.evict_if_needed(&self.shards[di], gd, dst.len() + member.len() + ENTRY_OVERHEAD);
        let r_add = Wal::encode(Op::Coll(OP_SADD, dst, &pack_items(&[member])));
        let r_rem = Wal::encode(Op::Coll(OP_SREM, src, &pack_items(&[member])));
        if let Some(w) = &mut gd.wal {
            w.append_encoded(&r_add)?;
        }
        apply_rec(gd, &r_add);
        self.shards[di].wal_dirty.store(true, Ordering::Relaxed);
        if let Some(w) = &mut gs.wal {
            w.append_encoded(&r_rem)?;
        }
        apply_rec(gs, &r_rem);
        self.shards[si].wal_dirty.store(true, Ordering::Relaxed);
        self.broadcast(&r_add);
        self.broadcast(&r_rem);
        Ok(true)
    }

    pub fn smismember(&self, key: &[u8], members: &[&[u8]]) -> io::Result<Vec<bool>> {
        self.coll_read(key, 4, |v| {
            let Val::Set(s) = v else { return Vec::new() };
            members.iter().map(|m| s.contains(*m)).collect()
        })
        .map(|o| o.unwrap_or_else(|| members.iter().map(|_| false).collect()))
    }

    fn set_clone(&self, key: &[u8]) -> io::Result<Option<Vec<Box<[u8]>>>> {
        self.coll_read(key, 4, |v| {
            let Val::Set(s) = v else { return Vec::new() };
            s.iter().cloned().collect()
        })
        .map(|o| o.map(|v| v))
    }

    pub fn salgebra(&self, kind: u8, keys: &[&[u8]]) -> io::Result<Vec<Box<[u8]>>> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let mut sets: Vec<Vec<Box<[u8]>>> = Vec::with_capacity(keys.len());
        for k in keys {
            sets.push(self.set_clone(k)?.unwrap_or_default());
        }
        let mut acc: std::collections::HashSet<Box<[u8]>> =
            sets[0].iter().cloned().collect();
        match kind {
            0 => {
                for s in &sets[1..] {
                    let hs: std::collections::HashSet<&[u8]> =
                        s.iter().map(|b| &**b).collect();
                    acc.retain(|m| hs.contains(&**m));
                }
            }
            1 => {
                for s in &sets[1..] {
                    acc.extend(s.iter().cloned());
                }
            }
            _ => {
                for s in &sets[1..] {
                    for m in s {
                        acc.remove(m);
                    }
                }
            }
        }
        Ok(acc.into_iter().collect())
    }

    pub fn salgebra_store(&self, kind: u8, dst: &[u8], keys: &[&[u8]]) -> io::Result<usize> {
        let members = self.salgebra(kind, keys)?;
        let di = self.shard_idx(dst);
        let s = &self.shards[di];
        s.ops.put.fetch_add(1, Ordering::Relaxed);
        let mut g = s.inner.write();
        self.evict_if_needed(s, &mut g, dst.len() + members.iter().map(|m| m.len() + 32).sum::<usize>() + ENTRY_OVERHEAD);
        let refs: Vec<&[u8]> = members.iter().map(|b| &**b).collect();
        let recs = [
            Wal::encode(Op::Del(dst)),
            Wal::encode(Op::Coll(OP_SADD, dst, &pack_items(&refs))),
        ];
        for r in &recs {
            if let Some(w) = &mut g.wal {
                w.append_encoded(r)?;
            }
            apply_rec(&mut g, r);
        }
        s.wal_dirty.store(true, Ordering::Relaxed);
        for r in &recs {
            self.broadcast(r);
        }
        drop(g);
        Ok(members.len())
    }

    pub fn sintercard(&self, keys: &[&[u8]], limit: usize) -> io::Result<usize> {
        let v = self.salgebra(0, keys)?;
        Ok(if limit == 0 { v.len() } else { v.len().min(limit) })
    }

    // ---- zset extras

    pub fn zadd_opts(
        &self,
        key: &[u8],
        pairs: &[(f64, &[u8])],
        nx: bool,
        xx: bool,
        gt: bool,
        lt: bool,
        incr: bool,
    ) -> io::Result<Option<(i64, i64, Option<f64>)>> {
        let s = self.shard(key);
        s.ops.put.fetch_add(1, Ordering::Relaxed);
        let now = now_ms();
        let mut g = s.inner.write();
        let mut finals: Vec<(f64, Box<[u8]>)> = Vec::with_capacity(pairs.len());
        let (mut added, mut modified) = (0i64, 0i64);
        {
            let existing: Option<&ZSet> = match g.map.get(key) {
                Some(e) if e.expire_at != 0 && e.expire_at <= now => {
                    let m = (key.len() + val_mem(&e.val) + ENTRY_OVERHEAD) as u64;
                    g.del_e(key);
                    g.mem_used -= m;
                    None
                }
                Some(e) => match &e.val {
                    Val::ZSet(z) => Some(z),
                    _ => return Err(wrongtype()),
                },
                None => None,
            };
            if xx && existing.is_none() {
                return Ok(None);
            }
            for (sc, m) in pairs {
                let cur = existing.and_then(|z| z.scores.get(*m).copied());
                match cur {
                    Some(c) => {
                        let fs = if incr { c + *sc } else { *sc };
                        if nx || (gt && fs <= c) || (lt && fs >= c) {
                            if incr {
                                return Ok(None);
                            }
                            continue;
                        }
                        if fs != c {
                            modified += 1;
                        }
                        finals.push((fs, (*m).into()));
                    }
                    None => {
                        if xx {
                            if incr {
                                return Ok(None);
                            }
                            continue;
                        }
                        added += 1;
                        finals.push((*sc, (*m).into()));
                    }
                }
            }
        }
        if finals.is_empty() {
            return Ok(Some((added, modified, None)));
        }
        let prefs: Vec<(f64, &[u8])> = finals.iter().map(|(s, m)| (*s, &m[..])).collect();
        let payload = pack_zpairs(&prefs);
        self.evict_if_needed(s, &mut g, key.len() + payload.len() + ENTRY_OVERHEAD);
        let rec = if g.wal.is_some() || self.repl_active.load(Ordering::Relaxed) {
            let r = Wal::encode(Op::Coll(OP_ZADD, key, &payload));
            if let Some(w) = &mut g.wal {
                w.append_encoded(&r)?;
                s.wal_dirty.store(true, Ordering::Relaxed);
            }
            Some(r)
        } else {
            None
        };
        apply(&mut g, OP_ZADD, 0, key, &payload);
        if let Some(r) = rec {
            self.broadcast(&r);
        }
        drop(g);
        let inc = incr.then(|| finals.first().map(|f| f.0)).flatten();
        Ok(Some((added, modified, inc)))
    }

    pub fn zrevrangebyscore(
        &self,
        key: &[u8],
        min: f64,
        min_incl: bool,
        max: f64,
        max_incl: bool,
    ) -> io::Result<Vec<(Box<[u8]>, f64)>> {
        Ok(self
            .coll_read(key, 5, |v| {
                let Val::ZSet(z) = v else { return Vec::new() };
                let (lo, hi) = (score_key(min), score_key(max));
                z.sorted
                    .range((lo, Box::from(&b""[..]))..)
                    .take_while(|((k, _), _)| *k <= hi)
                    .filter(|((k, _), _)| {
                        (min_incl || *k != lo) && (max_incl || *k != hi)
                    })
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .map(|((k, m), _)| (m.clone(), f64::from_bits(rev_score_key(*k))))
                    .collect()
            })?
            .unwrap_or_default())
    }

    fn zlex_members(&self, key: &[u8]) -> io::Result<Vec<(Box<[u8]>, f64)>> {
        Ok(self
            .coll_read(key, 5, |v| {
                let Val::ZSet(z) = v else { return Vec::new() };
                let mut ms: Vec<(Box<[u8]>, f64)> =
                    z.scores.iter().map(|(m, s)| (m.clone(), *s)).collect();
                ms.sort_by(|a, b| a.0.cmp(&b.0));
                ms
            })?
            .unwrap_or_default())
    }

    pub fn zrangebylex(
        &self,
        key: &[u8],
        lo: &LexBound,
        hi: &LexBound,
        rev: bool,
        offset: i64,
        count: i64,
    ) -> io::Result<Vec<Box<[u8]>>> {
        let mut ms = self.zlex_members(key)?;
        let mut out: Vec<Box<[u8]>> = ms
            .drain(..)
            .filter(|(m, _)| lo.lo_ok(m) && hi.hi_ok(m))
            .map(|(m, _)| m)
            .collect();
        if rev {
            out.reverse();
        }
        let lo_i = offset.max(0) as usize;
        if lo_i >= out.len() {
            return Ok(Vec::new());
        }
        let n = if count < 0 { usize::MAX } else { count as usize };
        Ok(out.into_iter().skip(lo_i).take(n).collect())
    }

    pub fn zlexcount(&self, key: &[u8], lo: &LexBound, hi: &LexBound) -> io::Result<i64> {
        let ms = self.zlex_members(key)?;
        Ok(ms.iter().filter(|(m, _)| lo.lo_ok(m) && hi.hi_ok(m)).count() as i64)
    }

    pub fn zremrangebyrank(&self, key: &[u8], lo: i64, hi: i64) -> io::Result<usize> {
        let members: Vec<Box<[u8]>> = self
            .coll_read(key, 5, |v| {
                let Val::ZSet(z) = v else { return Vec::new() };
                let n = z.len() as i64;
                let a = if lo < 0 { (n + lo).max(0) } else { lo.min(n) };
                let b = if hi < 0 { n + hi } else { hi.min(n - 1) };
                if a > b || b < 0 {
                    return Vec::new();
                }
                z.iter()
                    .skip(a as usize)
                    .take((b - a + 1) as usize)
                    .map(|(m, _)| m.clone())
                    .collect()
            })?
            .unwrap_or_default();
        if members.is_empty() {
            return Ok(0);
        }
        let refs: Vec<&[u8]> = members.iter().map(|b| &**b).collect();
        self.coll_write(key, OP_ZREM, 0, &pack_items(&refs), 5, false)
            .map(|n| n as usize)
    }

    pub fn zremrangebyscore(
        &self,
        key: &[u8],
        lo: f64,
        lo_incl: bool,
        hi: f64,
        hi_incl: bool,
    ) -> io::Result<usize> {
        let members: Vec<Box<[u8]>> = self
            .coll_read(key, 5, |v| {
                let Val::ZSet(z) = v else { return Vec::new() };
                let (l, h) = (score_key(lo), score_key(hi));
                z.sorted
                    .range((l, Box::from(&b""[..]))..)
                    .take_while(|((k, _), _)| *k <= h)
                    .filter(|((k, _), _)| (lo_incl || *k != l) && (hi_incl || *k != h))
                    .map(|((_, m), _)| m.clone())
                    .collect()
            })?
            .unwrap_or_default();
        if members.is_empty() {
            return Ok(0);
        }
        let refs: Vec<&[u8]> = members.iter().map(|b| &**b).collect();
        self.coll_write(key, OP_ZREM, 0, &pack_items(&refs), 5, false)
            .map(|n| n as usize)
    }

    pub fn zremrangebylex(&self, key: &[u8], lo: &LexBound, hi: &LexBound) -> io::Result<usize> {
        let ms = self.zlex_members(key)?;
        let kill: Vec<Box<[u8]>> = ms
            .into_iter()
            .filter(|(m, _)| lo.lo_ok(m) && hi.hi_ok(m))
            .map(|(m, _)| m)
            .collect();
        if kill.is_empty() {
            return Ok(0);
        }
        let refs: Vec<&[u8]> = kill.iter().map(|b| &**b).collect();
        self.coll_write(key, OP_ZREM, 0, &pack_items(&refs), 5, false)
            .map(|n| n as usize)
    }

    pub fn zmscore(&self, key: &[u8], members: &[&[u8]]) -> io::Result<Vec<Option<f64>>> {
        self.coll_read(key, 5, |v| {
            let Val::ZSet(z) = v else { return Vec::new() };
            members.iter().map(|m| z.scores.get(*m).copied()).collect()
        })
        .map(|o| o.unwrap_or_else(|| members.iter().map(|_| None).collect()))
    }

    pub fn zrandmember(&self, key: &[u8], count: i64) -> io::Result<Vec<(Box<[u8]>, f64)>> {
        Ok(self
            .coll_read(key, 5, |v| {
                let Val::ZSet(z) = v else { return Vec::new() };
                let members: Vec<(&Box<[u8]>, f64)> =
                    z.scores.iter().map(|(m, s)| (m, *s)).collect();
                let mut st = (members.len() as u64).wrapping_add(real_now_ms());
                let mut out = Vec::new();
                if count >= 0 {
                    let mut idxs: Vec<usize> = Vec::new();
                    for _ in 0..(count as usize).min(members.len()) {
                        let mut i = (xs64(&mut st) as usize) % members.len();
                        while idxs.contains(&i) {
                            i = (i + 1) % members.len();
                        }
                        idxs.push(i);
                    }
                    for i in idxs {
                        out.push((members[i].0.clone(), members[i].1));
                    }
                } else {
                    for _ in 0..(-count) as usize {
                        if members.is_empty() {
                            break;
                        }
                        let i = (xs64(&mut st) as usize) % members.len();
                        out.push((members[i].0.clone(), members[i].1));
                    }
                }
                out
            })?
            .unwrap_or_default())
    }

    pub fn zalgebra(
        &self,
        kind: u8,
        keys: &[&[u8]],
        weights: &[f64],
        agg: ZAgg,
    ) -> io::Result<Vec<(Box<[u8]>, f64)>> {
        let mut sets: Vec<Vec<(Box<[u8]>, f64)>> = Vec::with_capacity(keys.len());
        for k in keys {
            let ms = self
                .coll_read(k, 5, |v| {
                    let Val::ZSet(z) = v else { return Vec::new() };
                    z.scores.iter().map(|(m, s)| (m.clone(), *s)).collect()
                })?
                .unwrap_or_default();
            sets.push(ms);
        }
        let mut acc: AHashMap<Box<[u8]>, f64> = AHashMap::new();
        for (i, ms) in sets.iter().enumerate() {
            let w = weights.get(i).copied().unwrap_or(1.0);
            match kind {
                1 => {
                    let mut seen: std::collections::HashSet<&[u8]> =
                        std::collections::HashSet::with_capacity(ms.len());
                    for (m, s) in ms {
                        seen.insert(&**m);
                        if i == 0 {
                            acc.insert(m.clone(), s * w);
                        } else if let Some(a) = acc.get_mut(m) {
                            *a = match agg {
                                ZAgg::Sum => *a + s * w,
                                ZAgg::Min => a.min(s * w),
                                ZAgg::Max => a.max(s * w),
                            }
                        }
                    }
                    if i > 0 {
                        acc.retain(|m, _| seen.contains(&**m));
                    }
                }
                2 => {
                    if i == 0 {
                        for (m, s) in ms {
                            acc.insert(m.clone(), s * w);
                        }
                    } else {
                        for (m, _) in ms {
                            acc.remove(m);
                        }
                    }
                }
                _ => {
                    for (m, s) in ms {
                        let sc = s * w;
                        match acc.get_mut(m) {
                            Some(a) => {
                                *a = match agg {
                                    ZAgg::Sum => *a + sc,
                                    ZAgg::Min => a.min(sc),
                                    ZAgg::Max => a.max(sc),
                                }
                            }
                            None => {
                                acc.insert(m.clone(), sc);
                            }
                        }
                    }
                }
            }
        }
        let mut out: Vec<(Box<[u8]>, f64)> = acc.into_iter().collect();
        out.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal).then(a.0.cmp(&b.0)));
        Ok(out)
    }

    pub fn zalgebra_store(
        &self,
        kind: u8,
        dst: &[u8],
        keys: &[&[u8]],
        weights: &[f64],
        agg: ZAgg,
    ) -> io::Result<usize> {
        let members = self.zalgebra(kind, keys, weights, agg)?;
        let di = self.shard_idx(dst);
        let s = &self.shards[di];
        s.ops.put.fetch_add(1, Ordering::Relaxed);
        let mut g = s.inner.write();
        self.evict_if_needed(
            s,
            &mut g,
            dst.len() + members.iter().map(|(m, _)| m.len() + 88).sum::<usize>() + ENTRY_OVERHEAD,
        );
        let prefs: Vec<(f64, &[u8])> = members.iter().map(|(m, s)| (*s, &m[..])).collect();
        let recs = [
            Wal::encode(Op::Del(dst)),
            Wal::encode(Op::Coll(OP_ZADD, dst, &pack_zpairs(&prefs))),
        ];
        for r in &recs {
            if let Some(w) = &mut g.wal {
                w.append_encoded(r)?;
            }
            apply_rec(&mut g, r);
        }
        s.wal_dirty.store(true, Ordering::Relaxed);
        for r in &recs {
            self.broadcast(r);
        }
        drop(g);
        Ok(members.len())
    }

    pub fn zintercard(&self, keys: &[&[u8]], limit: usize) -> io::Result<usize> {
        let n = self.zalgebra(1, keys, &[], ZAgg::Sum)?.len();
        Ok(if limit == 0 { n } else { n.min(limit) })
    }

    pub fn zstore(&self, dst: &[u8], items: &[(Box<[u8]>, f64)]) -> io::Result<usize> {
        let di = self.shard_idx(dst);
        let s = &self.shards[di];
        s.ops.put.fetch_add(1, Ordering::Relaxed);
        let mut g = s.inner.write();
        self.evict_if_needed(
            s,
            &mut g,
            dst.len() + items.iter().map(|(m, _)| m.len() + 88).sum::<usize>() + ENTRY_OVERHEAD,
        );
        let prefs: Vec<(f64, &[u8])> = items.iter().map(|(m, sc)| (*sc, &m[..])).collect();
        let recs = [
            Wal::encode(Op::Del(dst)),
            Wal::encode(Op::Coll(OP_ZADD, dst, &pack_zpairs(&prefs))),
        ];
        for r in &recs {
            if let Some(w) = &mut g.wal {
                w.append_encoded(r)?;
            }
            apply_rec(&mut g, r);
        }
        s.wal_dirty.store(true, Ordering::Relaxed);
        for r in &recs {
            self.broadcast(r);
        }
        drop(g);
        Ok(items.len())
    }

    pub fn xinfo_stream(
        &self,
        key: &[u8],
    ) -> io::Result<Option<(usize, (u64, u64), (u64, u64), usize)>> {
        self.coll_read(key, 6, |v| {
            let Val::Stream(s) = v else { return (0, (0, 0), (0, 0), 0) };
            let first = s.entries.keys().next().copied().unwrap_or((0, 0));
            (
                s.entries.len(),
                first,
                s.last_id(),
                s.groups.len(),
            )
        })
    }

    pub fn xinfo_consumers(
        &self,
        key: &[u8],
        group: &[u8],
    ) -> io::Result<Vec<(Box<[u8]>, u64)>> {
        Ok(self
            .coll_read(key, 6, |v| {
                let Val::Stream(s) = v else { return Vec::new() };
                match s.groups.get(group) {
                    Some(g) => g.consumers.iter().map(|(n, p)| (n.clone(), *p)).collect(),
                    None => Vec::new(),
                }
            })?
            .unwrap_or_default())
    }

    // ---- bit ops on strings

    pub fn getbit(&self, key: &[u8], off: u64) -> io::Result<u8> {
        Ok(self
            .coll_read(key, 1, |v| {
                let Val::Str(b) = v else { return 0 };
                let (byte, bit) = (off / 8, (off % 8) as u8);
                if byte >= b.len() as u64 {
                    0
                } else {
                    (b[byte as usize] >> (7 - bit)) & 1
                }
            })?
            .unwrap_or(0))
    }

    pub fn setbit(&self, key: &[u8], off: u64, bit: u8) -> io::Result<u8> {
        let s = self.shard(key);
        s.ops.put.fetch_add(1, Ordering::Relaxed);
        let now = now_ms();
        let mut g = s.inner.write();
        let (mut v, expire_at) = match g.map.get(key) {
            Some(e) if e.expire_at != 0 && e.expire_at <= now => (Vec::new(), 0),
            Some(e) => match &e.val {
                Val::Str(b) => (b.to_vec(), e.expire_at),
                _ => return Err(wrongtype()),
            },
            None => (Vec::new(), 0),
        };
        let byte = (off / 8) as usize;
        if v.len() <= byte {
            v.resize(byte + 1, 0);
        }
        let old = (v[byte] >> (7 - (off % 8) as u8)) & 1;
        if bit != 0 {
            v[byte] |= 1 << (7 - (off % 8) as u8);
        } else {
            v[byte] &= !(1 << (7 - (off % 8) as u8));
        }
        self.evict_if_needed(s, &mut g, key.len() + v.len() + ENTRY_OVERHEAD);
        let rec = if g.wal.is_some() || self.repl_active.load(Ordering::Relaxed) {
            let r = Wal::encode(Op::Put(key, &v, expire_at));
            if let Some(w) = &mut g.wal {
                w.append_encoded(&r)?;
                s.wal_dirty.store(true, Ordering::Relaxed);
            }
            Some(r)
        } else {
            None
        };
        apply(&mut g, OP_PUT, expire_at, key, &v);
        if let Some(r) = rec {
            self.broadcast(&r);
        }
        drop(g);
        Ok(old)
    }

    pub fn bitcount(&self, key: &[u8], range: Option<(i64, i64, bool)>) -> io::Result<i64> {
        Ok(self
            .coll_read(key, 1, |v| {
                let Val::Str(b) = v else { return 0 };
                match range {
                    None => b.iter().map(|x| x.count_ones() as i64).sum(),
                    Some((start, end, bit_units)) => {
                        let n_bits = (b.len() * 8) as i64;
                        let n = if bit_units { n_bits } else { b.len() as i64 };
                        let lo = if start < 0 { (n + start).max(0) } else { start.min(n) };
                        let hi = if end < 0 { n + end } else { end.min(n - 1) };
                        if lo > hi || hi < 0 {
                            return 0;
                        }
                        if bit_units {
                            let mut c = 0i64;
                            for i in lo..=hi {
                                let byte = b[(i / 8) as usize];
                                c += ((byte >> (7 - (i % 8) as u8)) & 1) as i64;
                            }
                            c
                        } else {
                            b[lo as usize..=hi as usize]
                                .iter()
                                .map(|x| x.count_ones() as i64)
                                .sum()
                        }
                    }
                }
            })?
            .unwrap_or(0))
    }

    pub fn bitpos(&self, key: &[u8], bit: u8, range: Option<(i64, i64, bool)>) -> io::Result<i64> {
        Ok(self
            .coll_read(key, 1, |v| {
                let Val::Str(b) = v else { return -1 };
                let want = bit & 1;
                let nbits = b.len() * 8;
                let (lo, hi): (i64, i64) = match range {
                    None => (0, nbits as i64 - 1),
                    Some((s, e, false)) => {
                        let nb = b.len() as i64;
                        let lo_b = if s < 0 { (nb + s).max(0) } else { s.min(nb) };
                        let hi_b = if e < 0 { nb + e } else { e.min(nb - 1) };
                        (lo_b * 8, hi_b * 8 + 7)
                    }
                    Some((s, e, true)) => {
                        let nb = nbits as i64;
                        (
                            if s < 0 { (nb + s).max(0) } else { s.min(nb) },
                            if e < 0 { nb + e } else { e.min(nb - 1) },
                        )
                    }
                };
                if lo > hi || hi < 0 {
                    return -1;
                }
                for i in lo..=hi {
                    let set = b
                        .get((i / 8) as usize)
                        .map(|x| (x >> (7 - (i % 8) as u8)) & 1)
                        .unwrap_or(0);
                    if set == want {
                        return i;
                    }
                }
                // all-ones range to the end: the first 0 sits past the string
                if want == 0 && hi >= nbits as i64 - 1 {
                    return nbits as i64;
                }
                -1
            })?
            .unwrap_or(-1))
    }

    /// bitfield spec: series of [u8 kind][u8 enc][u64 off][i64 arg].
    /// kind: 0=GET 1=SET 2=INCRBY 3=OVERFLOW(arg 0=wrap 1=sat 2=fail).
    /// enc: bit7 = unsigned, low7 = width (1..64).
    pub fn bitfield(&self, key: &[u8], spec: &[u8], readonly: bool) -> io::Result<Vec<Option<i64>>> {
        if readonly {
            let r = self.coll_read(key, 1, |v| {
                let Val::Str(b) = v else { return Vec::new() };
                let mut out = Vec::new();
                let mut ovf = 0u8;
                let mut dummy = b.to_vec();
                bf_run(&mut dummy, spec, &mut out, &mut ovf);
                out
            })?;
            return Ok(match r {
                Some(out) => out,
                None => {
                    // missing key reads zeros
                    let mut out = Vec::new();
                    let mut ovf = 0u8;
                    let mut empty = Vec::new();
                    bf_run(&mut empty, spec, &mut out, &mut ovf);
                    out
                }
            });
        }
        let s = self.shard(key);
        s.ops.put.fetch_add(1, Ordering::Relaxed);
        let now = now_ms();
        let mut g = s.inner.write();
        let (mut v, expire_at) = match g.map.get(key) {
            Some(e) if e.expire_at != 0 && e.expire_at <= now => (Vec::new(), 0),
            Some(e) => match &e.val {
                Val::Str(b) => (b.to_vec(), e.expire_at),
                _ => return Err(wrongtype()),
            },
            None => (Vec::new(), 0),
        };
        let mut out = Vec::new();
        let mut ovf = 0u8;
        let orig = v.clone();
        bf_run(&mut v, spec, &mut out, &mut ovf);
        if v != orig {
            self.evict_if_needed(s, &mut g, key.len() + v.len() + ENTRY_OVERHEAD);
            let rec = if g.wal.is_some() || self.repl_active.load(Ordering::Relaxed) {
                let r = Wal::encode(Op::Put(key, &v, expire_at));
                if let Some(w) = &mut g.wal {
                    w.append_encoded(&r)?;
                    s.wal_dirty.store(true, Ordering::Relaxed);
                }
                Some(r)
            } else {
                None
            };
            apply(&mut g, OP_PUT, expire_at, key, &v);
            if let Some(r) = rec {
                self.broadcast(&r);
            }
            drop(g);
        }
        Ok(out)
    }

    /// missing bytes read as 0; result length = longest source.
    pub fn bitop(&self, op: u8, dst: &[u8], keys: &[&[u8]]) -> io::Result<usize> {
        let mut srcs: Vec<Box<[u8]>> = Vec::with_capacity(keys.len());
        for k in keys {
            let s = self
                .coll_read(k, 1, |v| {
                    let Val::Str(b) = v else { return Box::<[u8]>::from(&[][..]) };
                    b.as_slice().into()
                })?
                .unwrap_or_default();
            srcs.push(s);
        }
        let n = srcs.iter().map(|s| s.len()).max().unwrap_or(0);
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            let mut acc: u8 = match op {
                0 => 0xff,
                3 => !srcs[0].get(i).copied().unwrap_or(0),
                _ => 0,
            };
            if op == 3 {
                out.push(acc);
                continue;
            }
            for s in &srcs {
                let b = s.get(i).copied().unwrap_or(0);
                match op {
                    0 => acc &= b,
                    1 => acc |= b,
                    _ => acc ^= b,
                }
            }
            out.push(acc);
        }
        self.put(dst, &out, 0)?;
        Ok(n)
    }

    // ---- misc

    pub fn randomkey(&self) -> Option<Key> {
        let mut st = real_now_ms();
        for _ in 0..self.shards.len() * 2 {
            let s = &self.shards[(xs64(&mut st) as usize) & self.mask];
            let g = s.inner.read();
            if g.map.is_empty() {
                continue;
            }
            let (k, e) = g.map.get_index((xs64(&mut st) as usize) % g.map.len()).unwrap();
            if e.expire_at == 0 || e.expire_at > now_ms() {
                return Some(k.clone());
            }
        }
        for s in &self.shards {
            let g = s.inner.read();
            for (k, e) in g.map.iter() {
                if e.expire_at == 0 || e.expire_at > now_ms() {
                    return Some(k.clone());
                }
            }
        }
        None
    }

    pub fn touch_keys(&self, keys: &[&[u8]]) -> i64 {
        let mut n = 0i64;
        for k in keys {
            if self.exists(k) {
                self.touch(k);
                n += 1;
            }
        }
        n
    }

    pub fn expire_time(&self, key: &[u8]) -> i64 {
        let s = self.shard(key);
        let g = s.inner.read();
        match g.map.get(key) {
            Some(e) if e.expire_at != 0 && e.expire_at <= now_ms() => -2,
            Some(e) if e.expire_at == 0 => -1,
            Some(e) => e.expire_at as i64,
            None => -2,
        }
    }

    // ---- streams

    pub fn xadd(
        &self,
        key: &[u8],
        id: XId,
        pairs: &[(Box<[u8]>, Box<[u8]>)],
        nomk: bool,
        maxlen: Option<usize>,
    ) -> io::Result<Result<(u64, u64), Option<&'static str>>> {
        let s = self.shard(key);
        s.ops.put.fetch_add(1, Ordering::Relaxed);
        let mut g = s.inner.write();
        let now = now_ms();
        let mut last = (0u64, 0u64);
        match g.map.get(key) {
            Some(e) if e.expire_at != 0 && e.expire_at <= now => {
                let m = (key.len() + val_mem(&e.val) + ENTRY_OVERHEAD) as u64;
                g.del_e(key);
                g.mem_used -= m;
            }
            Some(e) => match &e.val {
                Val::Stream(st) => last = st.last_id(),
                _ => return Err(wrongtype()),
            },
            None => {
                if nomk {
                    return Ok(Err(None));
                }
            }
        }
        let mid = match id {
            XId::Seq(ms, seq) => {
                if ms == 0 && seq == 0 {
                    return Ok(Err(Some("ERR The ID specified in XADD must be greater than 0-0")));
                }
                if (ms, seq) <= last {
                    return Ok(Err(Some(
                        "ERR The ID specified in XADD is equal or smaller than the target stream top item",
                    )));
                }
                (ms, seq)
            }
            XId::Ms(ms) => {
                let seq = if ms == last.0 { last.1 + 1 } else { 0 };
                if (ms, seq) <= last {
                    return Ok(Err(Some(
                        "ERR The ID specified in XADD is equal or smaller than the target stream top item",
                    )));
                }
                (ms, seq)
            }
            XId::Auto => {
                let ms = now.max(last.0);
                let seq = if ms == last.0 { last.1 + 1 } else { 0 };
                (ms, seq)
            }
        };
        let mut payload = Vec::with_capacity(64);
        payload.extend_from_slice(&mid.0.to_le_bytes());
        payload.extend_from_slice(&mid.1.to_le_bytes());
        payload.extend_from_slice(&pack_pairs(
            &pairs.iter().map(|(f, v)| (&f[..], &v[..])).collect::<Vec<_>>(),
        ));
        self.evict_if_needed(s, &mut g, key.len() + payload.len() + ENTRY_OVERHEAD);
        let live = g.wal.is_some() || self.repl_active.load(Ordering::Relaxed);
        let rec = if live {
            let r = Wal::encode(Op::Coll(OP_XADD, key, &payload));
            if let Some(w) = &mut g.wal {
                w.append_encoded(&r)?;
                s.wal_dirty.store(true, Ordering::Relaxed);
            }
            Some(r)
        } else {
            None
        };
        apply(&mut g, OP_XADD, 0, key, &payload);
        // deterministic trim as its own record: replicas converge
        let rec2 = if let Some(max) = maxlen {
            let over = match g.map.get(key) {
                Some(e) => match &e.val {
                    Val::Stream(st) => st.entries.len() > max,
                    _ => false,
                },
                None => false,
            };
            if over {
                let r2 = Wal::encode(Op::CollMeta(OP_XTRIM, key, max as u64));
                if let Some(w) = &mut g.wal {
                    w.append_encoded(&r2)?;
                    s.wal_dirty.store(true, Ordering::Relaxed);
                }
                apply(&mut g, OP_XTRIM, max as u64, key, &[]);
                Some(r2)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(r) = rec {
            self.broadcast(&r);
        }
        if let Some(r) = rec2 {
            self.broadcast(&r);
        }
        drop(g);
        Ok(Ok(mid))
    }

    pub fn xlen(&self, key: &[u8]) -> io::Result<usize> {
        Ok(self
            .coll_read(key, 6, |v| {
                let Val::Stream(s) = v else { return 0 };
                s.entries.len()
            })?
            .unwrap_or(0))
    }

    pub fn xdel(&self, key: &[u8], ids: &[(u64, u64)]) -> io::Result<i64> {
        let mut p = Vec::with_capacity(4 + ids.len() * 16);
        p.extend_from_slice(&(ids.len() as u32).to_le_bytes());
        for (ms, seq) in ids {
            p.extend_from_slice(&ms.to_le_bytes());
            p.extend_from_slice(&seq.to_le_bytes());
        }
        self.coll_write(key, OP_XDEL, 0, &p, 6, true)
    }

    pub fn xtrim(&self, key: &[u8], max: usize) -> io::Result<i64> {
        self.coll_write(key, OP_XTRIM, max as u64, &[], 6, true)
    }

    pub fn xrange(
        &self,
        key: &[u8],
        lo: (u64, u64),
        hi: (u64, u64),
        count: usize,
        rev: bool,
    ) -> io::Result<Vec<(u64, u64, Vec<(Box<[u8]>, Box<[u8]>)>)>> {
        Ok(self
            .coll_read(key, 6, |v| {
                let Val::Stream(s) = v else { return Vec::new() };
                let it: Vec<_> = if rev {
                    s.entries.range(lo..=hi).rev().take(if count == 0 { usize::MAX } else { count }).collect()
                } else {
                    s.entries.range(lo..=hi).take(if count == 0 { usize::MAX } else { count }).collect()
                };
                it.into_iter()
                    .map(|((ms, seq), pairs)| (*ms, *seq, pairs.clone()))
                    .collect()
            })?
            .unwrap_or_default())
    }

    pub fn xread(
        &self,
        specs: &[(&[u8], (u64, u64))],
        count: usize,
    ) -> io::Result<Vec<(Key, Vec<(u64, u64, Vec<(Box<[u8]>, Box<[u8]>)>)>)>> {
        let mut out = Vec::new();
        for (key, id) in specs {
            let entries = self
                .coll_read(key, 6, |v| {
                    let Val::Stream(s) = v else { return Vec::new() };
                    s.entries
                        .range((std::ops::Bound::Excluded(*id), std::ops::Bound::Unbounded))
                        .take(if count == 0 { usize::MAX } else { count })
                        .map(|((ms, seq), pairs)| (*ms, *seq, pairs.clone()))
                        .collect()
                })?
                .unwrap_or_default();
            if !entries.is_empty() {
                out.push(((*key).into(), entries));
            }
        }
        Ok(out)
    }

    pub fn xlast_id(&self, key: &[u8]) -> io::Result<(u64, u64)> {
        Ok(self
            .coll_read(key, 6, |v| {
                let Val::Stream(s) = v else { return (0, 0) };
                s.last_id()
            })?
            .unwrap_or((0, 0)))
    }

    fn xgroup_write(&self, key: &[u8], payload: &[u8]) -> io::Result<i64> {
        let s = self.shard(key);
        s.ops.put.fetch_add(1, Ordering::Relaxed);
        let mut g = s.inner.write();
        let rec = if g.wal.is_some() || self.repl_active.load(Ordering::Relaxed) {
            let r = Wal::encode(Op::Coll(OP_XGROUP, key, payload));
            if let Some(w) = &mut g.wal {
                w.append_encoded(&r)?;
                s.wal_dirty.store(true, Ordering::Relaxed);
            }
            Some(r)
        } else {
            None
        };
        let n = apply(&mut g, OP_XGROUP, 0, key, payload);
        if let Some(r) = rec {
            self.broadcast(&r);
        }
        drop(g);
        Ok(n)
    }

    fn xgroup_payload(action: u8, group: &[u8]) -> Vec<u8> {
        let mut p = Vec::with_capacity(5 + group.len() + 32);
        p.push(action);
        p.extend_from_slice(&(group.len() as u32).to_le_bytes());
        p.extend_from_slice(group);
        p
    }

    pub fn xgroup_create(
        &self,
        key: &[u8],
        group: &[u8],
        start: (u64, u64),
        mkstream: bool,
    ) -> io::Result<Result<(), &'static str>> {
        let s = self.shard(key);
        s.ops.put.fetch_add(1, Ordering::Relaxed);
        let mut g = s.inner.write();
        let now = now_ms();
        match g.map.get(key) {
            Some(e) if e.expire_at != 0 && e.expire_at <= now => {
                let m = (key.len() + val_mem(&e.val) + ENTRY_OVERHEAD) as u64;
                g.del_e(key);
                g.mem_used -= m;
                if !mkstream {
                    return Ok(Err(
                        "ERR The XGROUP subcommand requires the key to exist",
                    ));
                }
            }
            Some(e) => match &e.val {
                Val::Stream(st) => {
                    if st.groups.contains_key(group) {
                        return Ok(Err("BUSYGROUP Consumer Group name already exists"));
                    }
                }
                _ => return Err(wrongtype()),
            },
            None => {
                if !mkstream {
                    return Ok(Err(
                        "ERR The XGROUP subcommand requires the key to exist",
                    ));
                }
            }
        }
        let mut p = Self::xgroup_payload(0, group);
        p.push(mkstream as u8);
        p.extend_from_slice(&start.0.to_le_bytes());
        p.extend_from_slice(&start.1.to_le_bytes());
        let rec = if g.wal.is_some() || self.repl_active.load(Ordering::Relaxed) {
            let r = Wal::encode(Op::Coll(OP_XGROUP, key, &p));
            if let Some(w) = &mut g.wal {
                w.append_encoded(&r)?;
                s.wal_dirty.store(true, Ordering::Relaxed);
            }
            Some(r)
        } else {
            None
        };
        apply(&mut g, OP_XGROUP, 0, key, &p);
        if let Some(r) = rec {
            self.broadcast(&r);
        }
        drop(g);
        Ok(Ok(()))
    }

    pub fn xgroup_destroy(&self, key: &[u8], group: &[u8]) -> io::Result<i64> {
        let p = Self::xgroup_payload(1, group);
        self.xgroup_write(key, &p)
    }

    pub fn xgroup_consumer(&self, key: &[u8], group: &[u8], consumer: &[u8], del: bool) -> io::Result<i64> {
        let mut p = Self::xgroup_payload(if del { 6 } else { 5 }, group);
        p.extend_from_slice(&(consumer.len() as u32).to_le_bytes());
        p.extend_from_slice(consumer);
        self.xgroup_write(key, &p)
    }

    pub fn xgroup_setid(&self, key: &[u8], group: &[u8], id: (u64, u64)) -> io::Result<i64> {
        let mut p = Self::xgroup_payload(7, group);
        p.extend_from_slice(&id.0.to_le_bytes());
        p.extend_from_slice(&id.1.to_le_bytes());
        self.xgroup_write(key, &p)
    }

    pub fn xgroup_exists(&self, key: &[u8], group: &[u8]) -> io::Result<bool> {
        Ok(self
            .coll_read(key, 6, |v| {
                let Val::Stream(s) = v else { return false };
                s.groups.contains_key(group)
            })?
            .unwrap_or(false))
    }

    /// ">" delivers new + pel; an explicit id re-reads this consumer's pending.
    pub fn xreadgroup(
        &self,
        key: &[u8],
        group: &[u8],
        consumer: &[u8],
        after: Option<(u64, u64)>,
        count: usize,
        noack: bool,
    ) -> io::Result<Result<Vec<(u64, u64, Vec<(Box<[u8]>, Box<[u8]>)>)>, &'static str>> {
        let s = self.shard(key);
        s.ops.put.fetch_add(1, Ordering::Relaxed);
        let mut g = s.inner.write();
        let now = now_ms();
        let (deliver_ids, entries): (Vec<(u64, u64)>, Vec<(u64, u64, Vec<(Box<[u8]>, Box<[u8]>)>)>) =
            match g.map.get(key) {
                Some(e) if e.expire_at != 0 && e.expire_at <= now => {
                    return Ok(Err("NOGROUP No such key or consumer group"));
                }
                Some(e) => match &e.val {
                    Val::Stream(st) => match st.groups.get(group) {
                        None => return Ok(Err("NOGROUP No such key or consumer group")),
                        Some(gr) => match after {
                            None => {
                                let it: Vec<_> = st
                                    .entries
                                    .range((std::ops::Bound::Excluded(gr.last_id), std::ops::Bound::Unbounded))
                                    .take(if count == 0 { usize::MAX } else { count })
                                    .collect();
                                (
                                    it.iter().map(|(id, _)| **id).collect(),
                                    it.into_iter().map(|(id, p)| (id.0, id.1, p.clone())).collect(),
                                )
                            }
                            Some(min) => {
                                let ids: Vec<(u64, u64)> = gr
                                    .pel
                                    .range((std::ops::Bound::Excluded(min), std::ops::Bound::Unbounded))
                                    .filter(|(_, (c, _, _))| &c[..] == consumer)
                                    .take(if count == 0 { usize::MAX } else { count })
                                    .map(|(id, _)| *id)
                                    .collect();
                                let ents = ids
                                    .iter()
                                    .map(|id| {
                                        let pairs =
                                            st.entries.get(id).cloned().unwrap_or_default();
                                        (id.0, id.1, pairs)
                                    })
                                    .collect();
                                (ids, ents)
                            }
                        },
                    },
                    _ => return Err(wrongtype()),
                },
                None => return Ok(Err("NOGROUP No such key or consumer group")),
            };
        if deliver_ids.is_empty() {
            return Ok(Ok(Vec::new()));
        }
        let mut p = Self::xgroup_payload(2, group);
        p.extend_from_slice(&now.to_le_bytes());
        p.push(noack as u8);
        p.extend_from_slice(&(consumer.len() as u32).to_le_bytes());
        p.extend_from_slice(consumer);
        p.extend_from_slice(&(deliver_ids.len() as u32).to_le_bytes());
        for (ms, seq) in &deliver_ids {
            p.extend_from_slice(&ms.to_le_bytes());
            p.extend_from_slice(&seq.to_le_bytes());
        }
        let rec = if g.wal.is_some() || self.repl_active.load(Ordering::Relaxed) {
            let r = Wal::encode(Op::Coll(OP_XGROUP, key, &p));
            if let Some(w) = &mut g.wal {
                w.append_encoded(&r)?;
                s.wal_dirty.store(true, Ordering::Relaxed);
            }
            Some(r)
        } else {
            None
        };
        apply(&mut g, OP_XGROUP, 0, key, &p);
        if let Some(r) = rec {
            self.broadcast(&r);
        }
        drop(g);
        Ok(Ok(entries))
    }

    pub fn xack(&self, key: &[u8], group: &[u8], ids: &[(u64, u64)]) -> io::Result<i64> {
        let mut p = Self::xgroup_payload(3, group);
        p.extend_from_slice(&(ids.len() as u32).to_le_bytes());
        for (ms, seq) in ids {
            p.extend_from_slice(&ms.to_le_bytes());
            p.extend_from_slice(&seq.to_le_bytes());
        }
        self.xgroup_write(key, &p)
    }

    pub fn xpending(
        &self,
        key: &[u8],
        group: &[u8],
    ) -> io::Result<Option<(usize, (u64, u64), (u64, u64), Vec<(Box<[u8]>, u64)>)>> {
        Ok(self
            .coll_read(key, 6, |v| {
                let Val::Stream(s) = v else { return None };
                let g = s.groups.get(group)?;
                let min = g.pel.keys().next().copied().unwrap_or((0, 0));
                let max = g.pel.keys().next_back().copied().unwrap_or((0, 0));
                let cons: Vec<(Box<[u8]>, u64)> = g
                    .consumers
                    .iter()
                    .filter(|(_, c)| **c > 0)
                    .map(|(n, c)| (n.clone(), *c))
                    .collect();
                Some((g.pel.len(), min, max, cons))
            })?
            .flatten())
    }

    pub fn xpending_range(
        &self,
        key: &[u8],
        group: &[u8],
        lo: (u64, u64),
        hi: (u64, u64),
        count: usize,
        consumer: Option<&[u8]>,
    ) -> io::Result<Vec<(u64, u64, Box<[u8]>, u64, u32)>> {
        let now = now_ms();
        Ok(self
            .coll_read(key, 6, |v| {
                let Val::Stream(s) = v else { return Vec::new() };
                let Some(g) = s.groups.get(group) else { return Vec::new() };
                g.pel
                    .range(lo..=hi)
                    .filter(|(_, (c, _, _))| consumer.is_none() || &c[..] == consumer.unwrap())
                    .take(if count == 0 { usize::MAX } else { count })
                    .map(|(id, (c, d, ms))| (id.0, id.1, c.clone(), now.saturating_sub(*ms), *d))
                    .collect()
            })?
            .unwrap_or_default())
    }

    pub fn xclaim(
        &self,
        key: &[u8],
        group: &[u8],
        consumer: &[u8],
        min_idle_ms: u64,
        ids: &[(u64, u64)],
        force: bool,
    ) -> io::Result<Result<Vec<(u64, u64, Vec<(Box<[u8]>, Box<[u8]>)>)>, &'static str>> {
        let s = self.shard(key);
        s.ops.put.fetch_add(1, Ordering::Relaxed);
        let mut g = s.inner.write();
        let now = now_ms();
        let claimable: Vec<(u64, u64)> = match g.map.get(key) {
            Some(e) if e.expire_at != 0 && e.expire_at <= now => {
                return Ok(Err("NOGROUP No such key or consumer group"))
            }
            Some(e) => match &e.val {
                Val::Stream(st) => match st.groups.get(group) {
                    None => return Ok(Err("NOGROUP No such key or consumer group")),
                    Some(gr) => ids
                        .iter()
                        .filter(|id| match gr.pel.get(id) {
                            Some((_, _, ms)) => force || now.saturating_sub(*ms) >= min_idle_ms,
                            None => false,
                        })
                        .copied()
                        .collect(),
                },
                _ => return Err(wrongtype()),
            },
            None => return Ok(Err("NOGROUP No such key or consumer group")),
        };
        if claimable.is_empty() {
            return Ok(Ok(Vec::new()));
        }
        let mut p = Self::xgroup_payload(4, group);
        p.extend_from_slice(&now.to_le_bytes());
        p.extend_from_slice(&(consumer.len() as u32).to_le_bytes());
        p.extend_from_slice(consumer);
        p.extend_from_slice(&(claimable.len() as u32).to_le_bytes());
        for (ms, seq) in &claimable {
            p.extend_from_slice(&ms.to_le_bytes());
            p.extend_from_slice(&seq.to_le_bytes());
        }
        let rec = if g.wal.is_some() || self.repl_active.load(Ordering::Relaxed) {
            let r = Wal::encode(Op::Coll(OP_XGROUP, key, &p));
            if let Some(w) = &mut g.wal {
                w.append_encoded(&r)?;
                s.wal_dirty.store(true, Ordering::Relaxed);
            }
            Some(r)
        } else {
            None
        };
        apply(&mut g, OP_XGROUP, 0, key, &p);
        let mut entries = Vec::with_capacity(claimable.len());
        if let Some(e) = g.map.get(key) {
            if let Val::Stream(st) = &e.val {
                for id in &claimable {
                    if let Some(pairs) = st.entries.get(id) {
                        entries.push((id.0, id.1, pairs.clone()));
                    }
                }
            }
        }
        if let Some(r) = rec {
            self.broadcast(&r);
        }
        drop(g);
        Ok(Ok(entries))
    }

    pub fn xinfo_groups(
        &self,
        key: &[u8],
    ) -> io::Result<Vec<(Box<[u8]>, usize, usize, (u64, u64))>> {
        Ok(self
            .coll_read(key, 6, |v| {
                let Val::Stream(s) = v else { return Vec::new() };
                s.groups
                    .iter()
                    .map(|(n, g)| (n.clone(), g.consumers.len(), g.pel.len(), g.last_id))
                    .collect()
            })?
            .unwrap_or_default())
    }

    pub fn dump(&self, key: &[u8]) -> io::Result<Option<Vec<u8>>> {
        let s = self.shard(key);
        let g = s.inner.read();
        let now = now_ms();
        Ok(match g.map.get(key) {
            Some(e) if e.expire_at == 0 || e.expire_at > now => {
                let mut b = Vec::new();
                encode_val(&e.val, &mut b);
                // trailer: expire_at u64 + crc32 for restore integrity
                b.extend_from_slice(&e.expire_at.to_le_bytes());
                let crc = crc32fast::hash(&b);
                b.extend_from_slice(&crc.to_le_bytes());
                Some(b)
            }
            _ => None,
        })
    }

    pub fn restore(&self, key: &[u8], ttl_ms: u64, data: &[u8], replace: bool) -> io::Result<Result<bool, ()>> {
        if data.len() < 12 {
            return Ok(Err(()));
        }
        let crc = u32::from_le_bytes(data[data.len() - 4..].try_into().unwrap());
        if crc32fast::hash(&data[..data.len() - 4]) != crc {
            return Ok(Err(()));
        }
        if decode_val(&data[..data.len() - 12]).is_none() {
            return Ok(Err(()));
        }
        let s = self.shard(key);
        s.ops.put.fetch_add(1, Ordering::Relaxed);
        let mut g = s.inner.write();
        if !replace && g.map.get(key).is_some() {
            return Ok(Ok(false));
        }
        let mut p = Vec::with_capacity(data.len() + 9);
        p.push(replace as u8);
        p.extend_from_slice(&ttl_ms.to_le_bytes());
        p.extend_from_slice(data);
        let rec = if g.wal.is_some() || self.repl_active.load(Ordering::Relaxed) {
            let r = Wal::encode(Op::Coll(OP_RESTORE, key, &p));
            if let Some(w) = &mut g.wal {
                w.append_encoded(&r)?;
                s.wal_dirty.store(true, Ordering::Relaxed);
            }
            Some(r)
        } else {
            None
        };
        apply(&mut g, OP_RESTORE, 0, key, &p);
        if let Some(r) = rec {
            self.broadcast(&r);
        }
        drop(g);
        Ok(Ok(true))
    }

    pub fn copy(&self, src: &[u8], dst: &[u8], replace: bool) -> io::Result<bool> {
        let (sv, sexp) = {
            let s = self.shard(src);
            let g = s.inner.read();
            let now = now_ms();
            match g.map.get(src) {
                Some(e) if e.expire_at == 0 || e.expire_at > now => {
                    (clone_val(&e.val), e.expire_at)
                }
                _ => return Ok(false),
            }
        };
        // replay as OP_RESTORE: replicas and wal see exactly one record
        let mut body = Vec::new();
        encode_val(&sv, &mut body);
        body.extend_from_slice(&sexp.to_le_bytes());
        let crc = crc32fast::hash(&body);
        body.extend_from_slice(&crc.to_le_bytes());
        let mut p = Vec::with_capacity(body.len() + 9);
        p.push(replace as u8);
        p.extend_from_slice(&0u64.to_le_bytes());
        p.extend_from_slice(&body);
        let d = self.shard(dst);
        d.ops.put.fetch_add(1, Ordering::Relaxed);
        let mut g = d.inner.write();
        if !replace && g.map.get(dst).is_some() {
            return Ok(false);
        }
        let rec = if g.wal.is_some() || self.repl_active.load(Ordering::Relaxed) {
            let r = Wal::encode(Op::Coll(OP_RESTORE, dst, &p));
            if let Some(w) = &mut g.wal {
                w.append_encoded(&r)?;
                d.wal_dirty.store(true, Ordering::Relaxed);
            }
            Some(r)
        } else {
            None
        };
        apply(&mut g, OP_RESTORE, 0, dst, &p);
        if let Some(r) = rec {
            self.broadcast(&r);
        }
        drop(g);
        Ok(true)
    }

    pub fn hrandfield(&self, key: &[u8], count: i64, withvals: bool) -> io::Result<Vec<(Box<[u8]>, Box<[u8]>)>> {
        Ok(self
            .coll_read(key, 2, |v| {
                let Val::Hash(m) = v else { return Vec::new() };
                let keys: Vec<&Box<[u8]>> = m.keys().collect();
                let mut out = Vec::new();
                if count >= 0 {
                    let take = (count as usize).min(keys.len());
                    let mut idx: Vec<usize> = (0..keys.len()).collect();
                    for i in 0..take {
                        let j = i + (rand_u64() as usize % (keys.len() - i));
                        idx.swap(i, j);
                        let k = keys[idx[i]];
                        out.push((k.clone(), if withvals { m[k].clone() } else { Box::from(&[][..]) }));
                    }
                } else {
                    for _ in 0..(-count) {
                        let k = keys[rand_u64() as usize % keys.len()];
                        out.push((k.clone(), if withvals { m[k].clone() } else { Box::from(&[][..]) }));
                    }
                }
                out
            })?
            .unwrap_or_default())
    }

    pub fn object_encoding(&self, key: &[u8]) -> Option<&'static str> {
        let s = self.shard(key);
        let g = s.inner.read();
        let now = now_ms();
        match g.map.get(key) {
            Some(e) if e.expire_at == 0 || e.expire_at > now => Some(match &e.val {
                Val::Str(v) => {
                    if std::str::from_utf8(v).ok().and_then(|x| x.parse::<i64>().ok()).is_some() {
                        "int"
                    } else if v.len() <= 44 {
                        "embstr"
                    } else {
                        "raw"
                    }
                }
                Val::Hash(m) => {
                    if m.len() <= 128 { "listpack" } else { "hashtable" }
                }
                Val::List(l) => {
                    if l.len() <= 128 { "listpack" } else { "quicklist" }
                }
                Val::Set(s) => {
                    if s.len() <= 128 { "intset" } else { "hashtable" }
                }
                Val::ZSet(z) => {
                    if z.scores.len() <= 128 { "listpack" } else { "skiplist" }
                }
                Val::Stream(_) => "stream",
            }),
            _ => None,
        }
    }

    pub fn memory_usage(&self, key: &[u8]) -> Option<u64> {
        let s = self.shard(key);
        let g = s.inner.read();
        let now = now_ms();
        match g.map.get(key) {
            Some(e) if e.expire_at == 0 || e.expire_at > now => {
                Some((key.len() + val_mem(&e.val) + ENTRY_OVERHEAD) as u64)
            }
            _ => None,
        }
    }

    /// flags evaluated against the current ttl here on the primary —
    /// replicas never re-evaluate, they just apply the record.
    pub fn expire_flags(
        &self,
        key: &[u8],
        expire_at: u64,
        nx: bool,
        xx: bool,
        gt: bool,
        lt: bool,
    ) -> io::Result<bool> {
        let s = self.shard(key);
        let mut g = s.inner.write();
        let cur = match g.map.get(key) {
            Some(e) if !(e.expire_at != 0 && e.expire_at <= now_ms()) => e.expire_at,
            _ => return Ok(false),
        };
        let has_ttl = cur != 0;
        if (nx && has_ttl)
            || (xx && !has_ttl)
            || (gt && (!has_ttl || expire_at <= cur))
            || (lt && has_ttl && expire_at >= cur)
        {
            return Ok(false);
        }
        let rec = if g.wal.is_some() || self.repl_active.load(Ordering::Relaxed) {
            let r = Wal::encode(Op::Expire(key, expire_at));
            if let Some(w) = &mut g.wal {
                w.append_encoded(&r)?;
                s.wal_dirty.store(true, Ordering::Relaxed);
            }
            Some(r)
        } else {
            None
        };
        bump_ver(&mut g.vers, key);
        if let Some(e) = g.map.get_mut(key) {
            e.expire_at = expire_at;
        }
        if let Some(r) = rec {
            self.broadcast(&r);
        }
        drop(g);
        Ok(true)
    }

    pub fn xset_id(&self, key: &[u8], ms: u64, seq: u64) -> io::Result<bool> {
        let s = self.shard(key);
        s.ops.put.fetch_add(1, Ordering::Relaxed);
        let mut g = s.inner.write();
        let now = now_ms();
        match g.map.get(key) {
            Some(e)
                if (e.expire_at == 0 || e.expire_at > now)
                    && matches!(e.val, Val::Stream(_)) => {}
            Some(e) if e.expire_at == 0 || e.expire_at > now => return Err(wrongtype()),
            _ => return Ok(false),
        }
        let mut p = Vec::with_capacity(16);
        p.extend_from_slice(&ms.to_le_bytes());
        p.extend_from_slice(&seq.to_le_bytes());
        let rec = if g.wal.is_some() || self.repl_active.load(Ordering::Relaxed) {
            let r = Wal::encode(Op::Coll(OP_XSETID, key, &p));
            if let Some(w) = &mut g.wal {
                w.append_encoded(&r)?;
                s.wal_dirty.store(true, Ordering::Relaxed);
            }
            Some(r)
        } else {
            None
        };
        apply(&mut g, OP_XSETID, 0, key, &p);
        if let Some(r) = rec {
            self.broadcast(&r);
        }
        drop(g);
        Ok(true)
    }

    /// hyperloglog register array in a plain string ("HYLL" + 16384 regs);
    /// rmw replayed through OP_PUT, so replicas store identical bytes.
    pub fn pfadd(&self, key: &[u8], members: &[&[u8]]) -> io::Result<bool> {
        let s = self.shard(key);
        s.ops.put.fetch_add(1, Ordering::Relaxed);
        let now = now_ms();
        let mut g = s.inner.write();
        let (mut b, expire_at) = match g.map.get(key) {
            Some(e) if e.expire_at == 0 || e.expire_at > now => match &e.val {
                Val::Str(b) if hll_valid(b) => (b.to_vec(), e.expire_at),
                _ => return Err(wrongtype_hll()),
            },
            Some(_) => (hll_new(), 0),
            None => (hll_new(), 0),
        };
        let mut changed = false;
        for m in members {
            if hll_add(&mut b[4..], m) {
                changed = true;
            }
        }
        if !changed {
            return Ok(false);
        }
        self.evict_if_needed(s, &mut g, key.len() + b.len() + ENTRY_OVERHEAD);
        let rec = if g.wal.is_some() || self.repl_active.load(Ordering::Relaxed) {
            let r = Wal::encode(Op::Put(key, &b, expire_at));
            if let Some(w) = &mut g.wal {
                w.append_encoded(&r)?;
                s.wal_dirty.store(true, Ordering::Relaxed);
            }
            Some(r)
        } else {
            None
        };
        apply(&mut g, OP_PUT, expire_at, key, &b);
        if let Some(r) = rec {
            self.broadcast(&r);
        }
        drop(g);
        Ok(true)
    }

    pub fn pfcount(&self, keys: &[&[u8]]) -> io::Result<u64> {
        let mut merged = [0u8; 16384];
        for k in keys {
            let s = self.shard(k);
            s.ops.get.fetch_add(1, Ordering::Relaxed);
            let g = s.inner.read();
            let now = now_ms();
            if let Some(e) = g.map.get(*k) {
                if e.expire_at == 0 || e.expire_at > now {
                    match &e.val {
                        Val::Str(b) if hll_valid(b) => {
                            for (i, &r) in b[4..].iter().enumerate() {
                                if r > merged[i] {
                                    merged[i] = r;
                                }
                            }
                        }
                        _ => return Err(wrongtype_hll()),
                    }
                }
            }
        }
        Ok(hll_estimate(&merged))
    }

    pub fn pfmerge(&self, dst: &[u8], srcs: &[&[u8]]) -> io::Result<()> {
        let mut merged = vec![0u8; 16384];
        for k in std::iter::once(&dst).chain(srcs.iter()) {
            let s = self.shard(k);
            let g = s.inner.read();
            let now = now_ms();
            if let Some(e) = g.map.get(*k) {
                if e.expire_at == 0 || e.expire_at > now {
                    match &e.val {
                        Val::Str(b) if hll_valid(b) => {
                            for (i, &r) in b[4..].iter().enumerate() {
                                if r > merged[i] {
                                    merged[i] = r;
                                }
                            }
                        }
                        _ => return Err(wrongtype_hll()),
                    }
                }
            }
        }
        let mut body = Vec::with_capacity(16388);
        body.extend_from_slice(b"HYLL");
        body.extend_from_slice(&merged);
        self.set(dst, &body, 0, false, false, false)?;
        Ok(())
    }

    /// cursor = offset into the member snapshot, recomputed per call.
    pub fn coll_scan(
        &self,
        key: &[u8],
        want: u8,
        cursor: u64,
        count: usize,
        pattern: Option<&[u8]>,
    ) -> io::Result<(u64, Vec<Box<[u8]>>)> {
        let items = self.coll_read(key, want, |v| {
            let mut items: Vec<Box<[u8]>> = match v {
                Val::Hash(m) => m.keys().cloned().collect(),
                Val::Set(s) => s.iter().cloned().collect(),
                Val::ZSet(z) => z.scores.keys().cloned().collect(),
                _ => Vec::new(),
            };
            items.sort();
            items
        })?;
        let Some(items) = items else {
            return Ok((0, Vec::new()));
        };
        let from = (cursor as usize).min(items.len());
        let slice = &items[from..];
        let matches: Vec<&Box<[u8]>> = slice
            .iter()
            .filter(|m| pattern.map(|p| crate::glob_match(p, m)).unwrap_or(true))
            .take(count)
            .collect();
        // cursor walks the whole scanned slice, count is approximate — redis semantics
        let next = from + count.min(slice.len());
        Ok((
            if next >= items.len() { 0 } else { next as u64 },
            matches.into_iter().cloned().collect(),
        ))
    }

    pub fn hscan(
        &self,
        key: &[u8],
        cursor: u64,
        count: usize,
        pattern: Option<&[u8]>,
    ) -> io::Result<(u64, Vec<(Box<[u8]>, Box<[u8]>)>)> {
        let items = self.coll_read(key, 2, |v| {
            let Val::Hash(m) = v else { return Vec::new() };
            let mut items: Vec<(&Box<[u8]>, &Box<[u8]>)> = m.iter().collect();
            items.sort();
            items
                .into_iter()
                .map(|(f, v)| (f.clone(), v.clone()))
                .collect::<Vec<_>>()
        })?;
        let Some(items) = items else {
            return Ok((0, Vec::new()));
        };
        let from = (cursor as usize).min(items.len());
        let slice = &items[from..];
        let matches: Vec<(Box<[u8]>, Box<[u8]>)> = slice
            .iter()
            .filter(|(f, _)| pattern.map(|p| crate::glob_match(p, f)).unwrap_or(true))
            .take(count)
            .cloned()
            .collect();
        let next = from + count.min(slice.len());
        Ok((if next >= items.len() { 0 } else { next as u64 }, matches))
    }

    pub fn zscan(
        &self,
        key: &[u8],
        cursor: u64,
        count: usize,
        pattern: Option<&[u8]>,
    ) -> io::Result<(u64, Vec<(Box<[u8]>, f64)>)> {
        let items = self.coll_read(key, 5, |v| {
            let Val::ZSet(z) = v else { return Vec::new() };
            let mut items: Vec<(&Box<[u8]>, &f64)> = z.scores.iter().collect();
            items.sort_by(|a, b| a.0.cmp(b.0));
            items
                .into_iter()
                .map(|(m, s)| (m.clone(), *s))
                .collect::<Vec<_>>()
        })?;
        let Some(items) = items else {
            return Ok((0, Vec::new()));
        };
        let from = (cursor as usize).min(items.len());
        let slice = &items[from..];
        let matches: Vec<(Box<[u8]>, f64)> = slice
            .iter()
            .filter(|(m, _)| pattern.map(|p| crate::glob_match(p, m)).unwrap_or(true))
            .take(count)
            .cloned()
            .collect();
        let next = from + count.min(slice.len());
        Ok((if next >= items.len() { 0 } else { next as u64 }, matches))
    }

    pub fn object_idletime(&self, key: &[u8]) -> Option<u64> {
        let s = self.shard(key);
        let g = s.inner.read();
        let now = now_ms();
        match g.map.get(key) {
            Some(e) if e.expire_at == 0 || e.expire_at > now => {
                Some(now_secs().saturating_sub(e.accessed_at.load(Ordering::Relaxed)) as u64)
            }
            _ => None,
        }
    }

    pub fn object_freq(&self, key: &[u8]) -> Option<u8> {
        let s = self.shard(key);
        let g = s.inner.read();
        let now = now_ms();
        match g.map.get(key) {
            Some(e) if e.expire_at == 0 || e.expire_at > now => {
                Some(e.lfu.load(Ordering::Relaxed))
            }
            _ => None,
        }
    }
}

// ---- HyperLogLog (dense registers: "HYLL" + 16384 bytes)

fn hll_valid(b: &[u8]) -> bool {
    b.len() == 4 + 16384 && &b[..4] == b"HYLL"
}

fn hll_new() -> Vec<u8> {
    let mut v = Vec::with_capacity(16388);
    v.extend_from_slice(b"HYLL");
    v.resize(16388, 0);
    v
}

/// LFU bump: log-growth — each next point is exponentially harder
/// (probability ~1/(1 << min(counter,7))), saturates at 255.
fn bump_lfu(lfu: &AtomicU8) {
    let cur = lfu.load(Ordering::Relaxed);
    if cur < 255 && (rand_u64() & ((1u64 << cur.min(7)) - 1)) == 0 {
        lfu.store(cur + 1, Ordering::Relaxed);
    }
}

fn wrongtype_hll() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "WRONGTYPE Key is not a valid HyperLogLog string value.",
    )
}

/// deterministic hash for registers — must not depend on per-process seeds
fn hll_hash(b: &[u8]) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for &x in b {
        h ^= x as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51afd7ed558ccd);
    h ^= h >> 33;
    h
}

fn hll_add(regs: &mut [u8], member: &[u8]) -> bool {
    let h = hll_hash(member);
    let idx = (h & 16383) as usize;
    let w = h >> 14;
    let rank = (w << 14).leading_zeros() + 1;
    let rank = rank.min(51) as u8;
    if rank > regs[idx] {
        regs[idx] = rank;
        true
    } else {
        false
    }
}

fn hll_estimate(regs: &[u8; 16384]) -> u64 {
    let m = 16384.0f64;
    let alpha = 0.7213 / (1.0 + 1.079 / m);
    let mut sum = 0.0f64;
    let mut zeros = 0u64;
    for &r in regs.iter() {
        sum += 2f64.powi(-(r as i32));
        if r == 0 {
            zeros += 1;
        }
    }
    let mut est = alpha * m * m / sum;
    if est <= 2.5 * m && zeros > 0 {
        est = m * (m / zeros as f64).ln();
    } else if est > (1u64 << 32) as f64 / 30.0 {
        est = -((1u64 << 32) as f64) * (1.0 - est / (1u64 << 32) as f64).ln();
    }
    est.round() as u64
}

/// BITFIELD executor: spec items are [kind u8][enc u8][off u64][arg i64].
/// Bits are MSB-first (GETBIT ordering). Overflow modes: 0 wrap, 1 sat, 2 fail.
fn bf_run(b: &mut Vec<u8>, spec: &[u8], out: &mut Vec<Option<i64>>, ovf: &mut u8) {
    let mut i = 0;
    while i + 18 <= spec.len() {
        let kind = spec[i];
        let enc = spec[i + 1];
        let off = u64::from_le_bytes(spec[i + 2..i + 10].try_into().unwrap());
        let arg = i64::from_le_bytes(spec[i + 10..i + 18].try_into().unwrap());
        i += 18;
        let unsigned = enc & 0x80 != 0;
        let width = (enc & 0x7f).clamp(1, 64);
        match kind {
            3 => *ovf = arg as u8,
            0 => out.push(Some(bf_read(b, off, width, unsigned))),
            1 => {
                let old = bf_read(b, off, width, unsigned);
                bf_write(b, off, width, bf_wrap(arg as i128, width, unsigned));
                out.push(Some(old));
            }
            2 => {
                let cur = bf_read(b, off, width, unsigned);
                let next = cur as i128 + arg as i128;
                let (lo, hi) = bf_bounds(width, unsigned);
                if next < lo || next > hi {
                    match *ovf {
                        1 => {
                            let v = next.clamp(lo, hi);
                            bf_write(b, off, width, bf_wrap(v, width, unsigned));
                            out.push(Some(v as i64));
                        }
                        2 => out.push(None),
                        _ => {
                            let v = bf_wrap(next, width, unsigned);
                            bf_write(b, off, width, v);
                            out.push(Some(bf_signed(v, width, unsigned)));
                        }
                    }
                } else {
                    bf_write(b, off, width, bf_wrap(next, width, unsigned));
                    out.push(Some(next as i64));
                }
            }
            _ => {}
        }
    }
}

fn bf_bounds(width: u8, unsigned: bool) -> (i128, i128) {
    if unsigned {
        (0, if width == 64 { u64::MAX as i128 } else { (1i128 << width) - 1 })
    } else {
        (
            -(1i128 << (width - 1)),
            (1i128 << (width - 1)) - 1,
        )
    }
}

fn bf_wrap(v: i128, width: u8, unsigned: bool) -> u64 {
    if width == 64 {
        v as i64 as u64
    } else if unsigned {
        (v as u128 & ((1u128 << width) - 1)) as u64
    } else {
        (v as i128 & ((1i128 << width) - 1)) as u64
    }
}

fn bf_signed(v: u64, width: u8, unsigned: bool) -> i64 {
    if unsigned || width == 64 {
        v as i64
    } else if v & (1u64 << (width - 1)) != 0 {
        (v as i64) - (1i64 << width)
    } else {
        v as i64
    }
}

fn bf_read(b: &[u8], off: u64, width: u8, unsigned: bool) -> i64 {
    let mut v = 0u64;
    for i in 0..width as u64 {
        let p = off + i;
        let bit = b
            .get((p / 8) as usize)
            .map(|x| (x >> (7 - (p % 8) as u8)) & 1)
            .unwrap_or(0);
        v = (v << 1) | bit as u64;
    }
    bf_signed(v, width, unsigned)
}

fn bf_write(b: &mut Vec<u8>, off: u64, width: u8, v: u64) {
    for i in 0..width as u64 {
        let p = off + i;
        let byte = (p / 8) as usize;
        if b.len() <= byte {
            b.resize(byte + 1, 0);
        }
        let mask = 1u8 << (7 - (p % 8) as u8);
        if (v >> (width as u64 - 1 - i)) & 1 == 1 {
            b[byte] |= mask;
        } else {
            b[byte] &= !mask;
        }
    }
}

fn rand_u64() -> u64 {
    use std::sync::atomic::AtomicU64;
    static SEED: AtomicU64 = AtomicU64::new(0x9E3779B97F4A7C15);
    let mut z = SEED.fetch_add(0x9E3779B97F4A7C15, Ordering::Relaxed).wrapping_add(0x9E3779B97F4A7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
    z ^ (z >> 31)
}

/// unordered collections sorted first: equal data hashes equal on any replica.
fn digest_val(v: &Val, c: &mut crc32fast::Hasher) {
    match v {
        Val::Str(b) => c.update(b),
        Val::Hash(m) => {
            c.update(&[2]);
            let mut fs: Vec<_> = m.iter().collect();
            fs.sort_by(|a, b| a.0.cmp(b.0));
            for (f, val) in fs {
                c.update(f);
                c.update(val);
            }
        }
        Val::List(l) => {
            c.update(&[3]);
            for i in l.iter() {
                c.update(i);
            }
        }
        Val::Set(s) => {
            c.update(&[4]);
            let mut ms: Vec<_> = s.iter().collect();
            ms.sort();
            for m in ms {
                c.update(m);
            }
        }
        Val::ZSet(z) => {
            c.update(&[5]);
            let mut ms: Vec<_> = z.scores.iter().collect();
            ms.sort_by(|a, b| a.0.cmp(b.0));
            for (m, sc) in ms {
                c.update(m);
                c.update(&sc.to_le_bytes());
            }
        }
        Val::Stream(s) => {
            c.update(&[6]);
            for ((ms, seq), pairs) in &s.entries {
                c.update(&ms.to_le_bytes());
                c.update(&seq.to_le_bytes());
                for (f, val) in pairs {
                    c.update(f);
                    c.update(val);
                }
            }
        }
    }
}

fn clone_val(v: &Val) -> Val {
    match v {
        Val::Str(b) => Val::Str(b.clone()),
        Val::Hash(m) => Val::Hash(m.clone()),
        Val::List(l) => Val::List(l.clone()),
        Val::Set(s) => Val::Set(Box::new((**s).clone())),
        Val::ZSet(z) => {
            let mut nz = ZSet::new();
            for (m, sc) in &z.scores {
                nz.insert(m, *sc);
            }
            Val::ZSet(Box::new(nz))
        }
        Val::Stream(s) => Val::Stream(Box::new((**s).clone())),
    }
}

fn apply_rec(g: &mut ShardInner, rec: &[u8]) {
    if rec.len() < 21 {
        return;
    }
    let op = rec[4];
    let meta = u64::from_le_bytes(rec[5..13].try_into().unwrap());
    let klen = u32::from_le_bytes(rec[13..17].try_into().unwrap()) as usize;
    let vlen = u32::from_le_bytes(rec[17..21].try_into().unwrap()) as usize;
    if rec.len() < 21 + klen + vlen {
        return;
    }
    let k = &rec[21..21 + klen];
    let v = &rec[21 + klen..21 + klen + vlen];
    apply(g, op, meta, k, v);
}

fn val_tag(v: &Val) -> u8 {
    match v {
        Val::Str(_) => 1,
        Val::Hash(_) => 2,
        Val::List(_) => 3,
        Val::Set(_) => 4,
        Val::ZSet(_) => 5,
        Val::Stream(_) => 6,
    }
}

fn new_coll(tag: u8) -> Val {
    match tag {
        2 => Val::Hash(Box::new(AHashMap::new())),
        3 => Val::List(Box::new(std::collections::VecDeque::new())),
        4 => Val::Set(Box::new(ahash::AHashSet::new())),
        5 => Val::ZSet(Box::new(ZSet::new())),
        _ => Val::Stream(Box::new(Stream::default())),
    }
}

fn coll_len(v: &Val) -> usize {
    match v {
        Val::Str(_) => 1,
        Val::Hash(m) => m.len(),
        Val::List(l) => l.len(),
        Val::Set(s) => s.len(),
        Val::ZSet(z) => z.len(),
        Val::Stream(s) => s.entries.len(),
    }
}

/// a wrong-typed entry is replaced — primaries never emit wrong-typed records.
fn coll_or_create<'a>(
    map: &'a mut KeyMap,
    mem_used: &mut u64,
    k: &[u8],
    tag: u8,
) -> &'a mut Entry {
    match map.entry(k.into()) {
        indexmap::map::Entry::Occupied(mut o) => {
            let e = o.get_mut();
            if val_tag(&e.val) != tag {
                *mem_used -= val_mem(&e.val) as u64;
                e.val = new_coll(tag);
            }
            e.accessed_at.store(now_secs(), Ordering::Relaxed);
            o.into_mut()
        }
        indexmap::map::Entry::Vacant(vac) => {
            *mem_used += (k.len() + ENTRY_OVERHEAD) as u64;
            vac.insert(Entry {
                val: new_coll(tag),
                expire_at: 0,
                accessed_at: AtomicU32::new(now_secs()),
                lfu: AtomicU8::new(5),
            })
        }
    }
}

/// Redis semantics: an emptied collection's key disappears.
fn maybe_drop_empty(map: &mut KeyMap, mem_used: &mut u64, k: &[u8]) {
    let drop_it = matches!(map.get(k), Some(e) if val_tag(&e.val) != 1 && coll_len(&e.val) == 0);
    if drop_it {
        if let Some((_, e)) = map.swap_remove_entry(k) {
            *mem_used -= (k.len() + val_mem(&e.val) + ENTRY_OVERHEAD) as u64;
        }
    }
}

// collection payloads in wal records / packed args:
//   items: u32 count + [u32 len + bytes]*
//   pairs: u32 count + [u32 flen + field + u32 vlen + value]*
fn pack_items(items: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + items.iter().map(|i| i.len() + 4).sum::<usize>());
    out.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for i in items {
        out.extend_from_slice(&(i.len() as u32).to_le_bytes());
        out.extend_from_slice(i);
    }
    out
}

fn unpack_items(b: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    if b.len() < 4 {
        return out;
    }
    let n = u32::from_le_bytes(b[0..4].try_into().unwrap()) as usize;
    let mut p = 4;
    for _ in 0..n {
        if p + 4 > b.len() {
            break;
        }
        let l = u32::from_le_bytes(b[p..p + 4].try_into().unwrap()) as usize;
        p += 4;
        if p + l > b.len() {
            break;
        }
        out.push(&b[p..p + l]);
        p += l;
    }
    out
}

fn pack_pairs(pairs: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + pairs.iter().map(|(f, v)| f.len() + v.len() + 8).sum::<usize>());
    out.extend_from_slice(&(pairs.len() as u32).to_le_bytes());
    for (f, v) in pairs {
        out.extend_from_slice(&(f.len() as u32).to_le_bytes());
        out.extend_from_slice(f);
        out.extend_from_slice(&(v.len() as u32).to_le_bytes());
        out.extend_from_slice(v);
    }
    out
}

fn unpack_pairs(b: &[u8]) -> Vec<(&[u8], &[u8])> {
    let mut out = Vec::new();
    if b.len() < 4 {
        return out;
    }
    let n = u32::from_le_bytes(b[0..4].try_into().unwrap()) as usize;
    let mut p = 4;
    for _ in 0..n {
        let take = |p: &mut usize| -> Option<&[u8]> {
            if *p + 4 > b.len() {
                return None;
            }
            let l = u32::from_le_bytes(b[*p..*p + 4].try_into().unwrap()) as usize;
            *p += 4;
            if *p + l > b.len() {
                return None;
            }
            let r = &b[*p..*p + l];
            *p += l;
            Some(r)
        };
        let (Some(f), Some(v)) = (take(&mut p), take(&mut p)) else {
            break;
        };
        out.push((f, v));
    }
    out
}

// zset payloads: u32 count + [f64 score + u32 mlen + member]*
fn pack_zpairs(pairs: &[(f64, &[u8])]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + pairs.iter().map(|(_, m)| m.len() + 12).sum::<usize>());
    out.extend_from_slice(&(pairs.len() as u32).to_le_bytes());
    for (sc, m) in pairs {
        out.extend_from_slice(&sc.to_le_bytes());
        out.extend_from_slice(&(m.len() as u32).to_le_bytes());
        out.extend_from_slice(m);
    }
    out
}

fn unpack_zpairs(b: &[u8]) -> Vec<(f64, &[u8])> {
    let mut out = Vec::new();
    if b.len() < 4 {
        return out;
    }
    let n = u32::from_le_bytes(b[0..4].try_into().unwrap()) as usize;
    let mut p = 4;
    for _ in 0..n {
        if p + 12 > b.len() {
            break;
        }
        let sc = f64::from_le_bytes(b[p..p + 8].try_into().unwrap());
        p += 8;
        let l = u32::from_le_bytes(b[p..p + 4].try_into().unwrap()) as usize;
        p += 4;
        if p + l > b.len() {
            break;
        }
        out.push((sc, &b[p..p + l]));
        p += l;
    }
    out
}

fn list_pop(
    map: &mut KeyMap,
    mem_used: &mut u64,
    k: &[u8],
    count: usize,
    left: bool,
) -> Vec<Box<[u8]>> {
    let mut out = Vec::new();
    if let Some(e) = map.get_mut(k) {
        if let Val::List(l) = &mut e.val {
            for _ in 0..count {
                let it = if left { l.pop_front() } else { l.pop_back() };
                match it {
                    Some(v) => {
                        *mem_used -= (v.len() + 32) as u64;
                        out.push(v);
                    }
                    None => break,
                }
            }
        }
    }
    maybe_drop_empty(map, mem_used, k);
    out
}

/// apply a wal record to a shard. OP_XGROUP payload: [u8 action][u32 glen][group][data].
/// actions: 0 create(ms,seq) 1 destroy 2 deliver(ms,noack,consumer,ids) 3 ack(ids)
/// 4 claim(ms,consumer,ids) 5 add-consumer 6 del-consumer 7 setid(ms,seq).
/// everything deterministic — replicas converge byte-exact.
fn apply_xgroup(map: &mut KeyMap, mem_used: &mut u64, k: &[u8], v: &[u8]) -> i64 {
    if v.len() < 5 {
        return 0;
    }
    let action = v[0];
    let glen = u32::from_le_bytes(v[1..5].try_into().unwrap()) as usize;
    if v.len() < 5 + glen {
        return 0;
    }
    let group = &v[5..5 + glen];
    let mut p = 5 + glen;
    let take_id = |v: &[u8], p: &mut usize| -> (u64, u64) {
        let id = (
            u64::from_le_bytes(v[*p..*p + 8].try_into().unwrap()),
            u64::from_le_bytes(v[*p + 8..*p + 16].try_into().unwrap()),
        );
        *p += 16;
        id
    };
    let take_str = |v: &[u8], p: &mut usize| -> Box<[u8]> {
        let n = u32::from_le_bytes(v[*p..*p + 4].try_into().unwrap()) as usize;
        *p += 4;
        let s: Box<[u8]> = v[*p..*p + n].into();
        *p += n;
        s
    };
    if action == 0 {
        if v.len() < p + 17 {
            return 0;
        }
        let mkstream = v[p];
        p += 1;
        let start = take_id(v, &mut p);
        let missing = match map.get(k) {
            None => true,
            Some(e) => !matches!(e.val, Val::Stream(_)),
        };
        if missing {
            if mkstream == 0 {
                return 0;
            }
            map.insert(
                k.into(),
                Entry {
                    val: Val::Stream(Box::new(Stream::default())),
                    expire_at: 0,
                    accessed_at: AtomicU32::new(now_secs()),
                lfu: AtomicU8::new(5),
                },
            );
            *mem_used += (k.len() + ENTRY_OVERHEAD) as u64;
        }
        let Val::Stream(st) = &mut map.get_mut(k).unwrap().val else {
            return 0;
        };
        if st.groups.contains_key(group) {
            return 0;
        }
        st.groups.insert(group.into(), Group { last_id: start, ..Default::default() });
        return 0;
    }
    let stream = match map.get_mut(k) {
        Some(e) => match &mut e.val {
            Val::Stream(s) => s,
            _ => return 0,
        },
        None => return 0,
    };
    match action {
        1 => {
            match stream.groups.remove(group) {
                Some(g) => (g.consumers.len() + g.pel.len()) as i64,
                None => 0,
            }
        }
        2 => {
            if v.len() < p + 9 {
                return 0;
            }
            let ms = u64::from_le_bytes(v[p..p + 8].try_into().unwrap());
            p += 8;
            let noack = v[p];
            p += 1;
            let consumer = take_str(v, &mut p);
            if v.len() < p + 4 {
                return 0;
            }
            let nids = u32::from_le_bytes(v[p..p + 4].try_into().unwrap()) as usize;
            p += 4;
            let Some(g) = stream.groups.get_mut(group) else { return 0 };
            let mut delivered = 0i64;
            for _ in 0..nids {
                if v.len() < p + 16 {
                    break;
                }
                let id = take_id(v, &mut p);
                if noack == 0 {
                    match g.pel.get_mut(&id) {
                        Some((_, d, m)) => {
                            *d += 1;
                            *m = ms;
                        }
                        None => {
                            g.pel.insert(id, (consumer.clone(), 1, ms));
                            *g.consumers.entry(consumer.clone()).or_insert(0) += 1;
                        }
                    }
                }
                g.last_id = g.last_id.max(id);
                delivered += 1;
            }
            delivered
        }
        3 => {
            if v.len() < p + 4 {
                return 0;
            }
            let nids = u32::from_le_bytes(v[p..p + 4].try_into().unwrap()) as usize;
            p += 4;
            let Some(g) = stream.groups.get_mut(group) else { return 0 };
            let mut n = 0i64;
            for _ in 0..nids {
                if v.len() < p + 16 {
                    break;
                }
                let id = take_id(v, &mut p);
                if let Some((cons, _, _)) = g.pel.remove(&id) {
                    if let Some(c) = g.consumers.get_mut(&cons) {
                        *c = c.saturating_sub(1);
                    }
                    n += 1;
                }
            }
            n
        }
        4 => {
            if v.len() < p + 8 {
                return 0;
            }
            let ms = u64::from_le_bytes(v[p..p + 8].try_into().unwrap());
            p += 8;
            let consumer = take_str(v, &mut p);
            if v.len() < p + 4 {
                return 0;
            }
            let nids = u32::from_le_bytes(v[p..p + 4].try_into().unwrap()) as usize;
            p += 4;
            let Some(g) = stream.groups.get_mut(group) else { return 0 };
            let mut n = 0i64;
            for _ in 0..nids {
                if v.len() < p + 16 {
                    break;
                }
                let id = take_id(v, &mut p);
                if let Some((cons, d, m)) = g.pel.get_mut(&id) {
                    if *cons != consumer {
                        if let Some(c) = g.consumers.get_mut(cons) {
                            *c = c.saturating_sub(1);
                        }
                        *g.consumers.entry(consumer.clone()).or_insert(0) += 1;
                        *cons = consumer.clone();
                    }
                    *d += 1;
                    *m = ms;
                    n += 1;
                }
            }
            n
        }
        5 => {
            let consumer = take_str(v, &mut p);
            let Some(g) = stream.groups.get_mut(group) else { return 0 };
            match g.consumers.entry(consumer) {
                std::collections::hash_map::Entry::Occupied(_) => 0,
                std::collections::hash_map::Entry::Vacant(vc) => {
                    vc.insert(0);
                    1
                }
            }
        }
        6 => {
            let consumer = take_str(v, &mut p);
            let Some(g) = stream.groups.get_mut(group) else { return 0 };
            let pending = g.consumers.remove(&consumer).unwrap_or(0);
            g.pel.retain(|_, (c, _, _)| *c != consumer);
            pending as i64
        }
        7 => {
            if v.len() < p + 16 {
                return 0;
            }
            let id = take_id(v, &mut p);
            let Some(g) = stream.groups.get_mut(group) else { return 0 };
            g.last_id = id;
            0
        }
        _ => 0,
    }
}

#[inline]
fn bump_ver(vs: &mut Option<AHashMap<Key, u64>>, k: &[u8]) {
    if let Some(m) = vs {
        *m.entry(k.into()).or_insert(0) += 1;
    }
}

fn apply(g: &mut ShardInner, op: u8, meta: u64, k: &[u8], v: &[u8]) -> i64 {
    bump_ver(&mut g.vers, k);
    let ShardInner { map, mem_used, .. } = g;
    match op {
        OP_PUT => {
            let old = map.insert(
                k.into(),
                Entry {
                    val: Val::Str(v.into()),
                    expire_at: meta,
                    accessed_at: AtomicU32::new(now_secs()),
                lfu: AtomicU8::new(5),
                },
            );
            *mem_used += (k.len() + v.len() + ENTRY_OVERHEAD) as u64;
            if let Some(e) = old {
                *mem_used -= (k.len() + val_mem(&e.val) + ENTRY_OVERHEAD) as u64;
            }
            0
        }
        OP_DEL => {
            if let Some((_, e)) = map.swap_remove_entry(k) {
                *mem_used -= (k.len() + val_mem(&e.val) + ENTRY_OVERHEAD) as u64;
            }
            0
        }
        OP_EXPIRE => {
            if let Some(e) = map.get_mut(k) {
                e.expire_at = meta;
            }
            0
        }
        OP_HSET => {
            let e = coll_or_create(map, mem_used, k, 2);
            let Val::Hash(m) = &mut e.val else { return 0 };
            let mut new = 0i64;
            for (f, val) in unpack_pairs(v) {
                match m.insert(f.into(), val.into()) {
                    Some(old) => *mem_used += val.len().saturating_sub(old.len()) as u64,
                    None => {
                        *mem_used += (f.len() + val.len() + 32) as u64;
                        new += 1;
                    }
                }
            }
            new
        }
        OP_HDEL => {
            let mut removed = 0i64;
            if let Some(e) = map.get_mut(k) {
                if let Val::Hash(m) = &mut e.val {
                    for f in unpack_items(v) {
                        if let Some(old) = m.remove(f) {
                            *mem_used -= (f.len() + old.len() + 32) as u64;
                            removed += 1;
                        }
                    }
                }
            }
            maybe_drop_empty(map, mem_used, k);
            removed
        }
        OP_LPUSH | OP_RPUSH => {
            let left = op == OP_LPUSH;
            let e = coll_or_create(map, mem_used, k, 3);
            let Val::List(l) = &mut e.val else { return 0 };
            for it in unpack_items(v) {
                *mem_used += (it.len() + 32) as u64;
                let b: Box<[u8]> = it.into();
                if left {
                    l.push_front(b);
                } else {
                    l.push_back(b);
                }
            }
            l.len() as i64
        }
        OP_LPOP | OP_RPOP => {
            list_pop(map, mem_used, k, meta as usize, op == OP_LPOP);
            0
        }
        OP_SADD => {
            let e = coll_or_create(map, mem_used, k, 4);
            let Val::Set(s) = &mut e.val else { return 0 };
            let mut added = 0i64;
            for it in unpack_items(v) {
                if s.insert(it.into()) {
                    *mem_used += (it.len() + 32) as u64;
                    added += 1;
                }
            }
            added
        }
        OP_SREM => {
            let mut removed = 0i64;
            if let Some(e) = map.get_mut(k) {
                if let Val::Set(s) = &mut e.val {
                    for it in unpack_items(v) {
                        if s.remove(it) {
                            *mem_used -= (it.len() + 32) as u64;
                            removed += 1;
                        }
                    }
                }
            }
            maybe_drop_empty(map, mem_used, k);
            removed
        }
        OP_ZADD => {
            let e = coll_or_create(map, mem_used, k, 5);
            let Val::ZSet(z) = &mut e.val else { return 0 };
            let mut new = 0i64;
            for (sc, m) in unpack_zpairs(v) {
                if z.insert(m, sc) {
                    *mem_used += (m.len() + 88) as u64;
                    new += 1;
                }
            }
            new
        }
        OP_ZINCR => {
            let e = coll_or_create(map, mem_used, k, 5);
            let Val::ZSet(z) = &mut e.val else { return 0 };
            for (d, m) in unpack_zpairs(v) {
                let new = z.scores.get(m).copied().unwrap_or(0.0) + d;
                if z.insert(m, new) {
                    *mem_used += (m.len() + 88) as u64;
                }
            }
            0
        }
        OP_ZREM => {
            let mut removed = 0i64;
            if let Some(e) = map.get_mut(k) {
                if let Val::ZSet(z) = &mut e.val {
                    for m in unpack_items(v) {
                        if z.remove(m) {
                            *mem_used -= (m.len() + 88) as u64;
                            removed += 1;
                        }
                    }
                }
            }
            maybe_drop_empty(map, mem_used, k);
            removed
        }
        OP_LSET => {
            if v.len() < 8 {
                return 0;
            }
            let i = i64::from_le_bytes(v[0..8].try_into().unwrap());
            let bytes = &v[8..];
            if let Some(e) = map.get_mut(k) {
                if let Val::List(l) = &mut e.val {
                    let n = l.len() as i64;
                    let idx = if i < 0 { n + i } else { i };
                    if idx >= 0 && idx < n {
                        if let Some(slot) = l.get_mut(idx as usize) {
                            *mem_used = mem_used
                                .saturating_add_signed(bytes.len() as i64 - slot.len() as i64);
                            *slot = bytes.into();
                        }
                    }
                }
            }
            0
        }
        OP_LTRIM => {
            if v.len() < 16 {
                return 0;
            }
            let start = i64::from_le_bytes(v[0..8].try_into().unwrap());
            let stop = i64::from_le_bytes(v[8..16].try_into().unwrap());
            if let Some(e) = map.get_mut(k) {
                if let Val::List(l) = &mut e.val {
                    let n = l.len() as i64;
                    let lo = if start < 0 { (n + start).max(0) } else { start.min(n) };
                    let hi = if stop < 0 { n + stop } else { stop.min(n - 1) };
                    let mut freed = 0usize;
                    if lo > hi || hi < 0 {
                        freed = l.iter().map(|i| i.len() + 32).sum();
                        l.clear();
                    } else {
                        for _ in 0..lo {
                            if let Some(i) = l.pop_front() {
                                freed += i.len() + 32;
                            }
                        }
                        let keep = (hi - lo + 1) as usize;
                        while l.len() > keep {
                            if let Some(i) = l.pop_back() {
                                freed += i.len() + 32;
                            }
                        }
                    }
                    *mem_used -= freed as u64;
                }
            }
            maybe_drop_empty(map, mem_used, k);
            0
        }
        OP_LREM => {
            if v.len() < 8 {
                return 0;
            }
            let count = i64::from_le_bytes(v[0..8].try_into().unwrap());
            let val = &v[8..];
            let mut removed = 0i64;
            if let Some(e) = map.get_mut(k) {
                if let Val::List(l) = &mut e.val {
                    if count >= 0 {
                        let limit = if count == 0 { usize::MAX } else { count as usize };
                        let mut kept = VecDeque::with_capacity(l.len());
                        for it in l.drain(..) {
                            if removed < limit as i64 && &*it == val {
                                *mem_used -= (it.len() + 32) as u64;
                                removed += 1;
                            } else {
                                kept.push_back(it);
                            }
                        }
                        **l = kept;
                    } else {
                        let limit = (-count) as usize;
                        let mut kept = VecDeque::with_capacity(l.len());
                        for it in l.drain(..).rev() {
                            if removed < limit as i64 && &*it == val {
                                *mem_used -= (it.len() + 32) as u64;
                                removed += 1;
                            } else {
                                kept.push_front(it);
                            }
                        }
                        **l = kept;
                    }
                }
            }
            maybe_drop_empty(map, mem_used, k);
            removed
        }
        OP_XADD => {
            if v.len() < 20 {
                return 0;
            }
            let ms = u64::from_le_bytes(v[0..8].try_into().unwrap());
            let seq = u64::from_le_bytes(v[8..16].try_into().unwrap());
            let pairs: Vec<(Box<[u8]>, Box<[u8]>)> = unpack_pairs(&v[16..])
                .into_iter()
                .map(|(f, val)| (f.into(), val.into()))
                .collect();
            let e = coll_or_create(map, mem_used, k, 6);
            let Val::Stream(s) = &mut e.val else { return 0 };
            *mem_used += (pairs.iter().map(|(f, val)| f.len() + val.len() + 16).sum::<usize>() + 48) as u64;
            s.entries.insert((ms, seq), pairs);
            s.top = Some((ms, seq));
            0
        }
        OP_XDEL => {
            let mut removed = 0i64;
            if let Some(e) = map.get_mut(k) {
                if let Val::Stream(s) = &mut e.val {
                    if v.len() >= 4 {
                        let n = u32::from_le_bytes(v[0..4].try_into().unwrap()) as usize;
                        for i in 0..n {
                            let p = 4 + i * 16;
                            if p + 16 > v.len() {
                                break;
                            }
                            let ms = u64::from_le_bytes(v[p..p + 8].try_into().unwrap());
                            let seq = u64::from_le_bytes(v[p + 8..p + 16].try_into().unwrap());
                            if let Some(pairs) = s.entries.remove(&(ms, seq)) {
                                *mem_used -= (pairs.iter().map(|(f, val)| f.len() + val.len() + 16).sum::<usize>() + 48) as u64;
                                removed += 1;
                            }
                        }
                    }
                }
            }
            maybe_drop_empty(map, mem_used, k);
            removed
        }
        OP_XTRIM => {
            let max = meta as usize;
            let mut trimmed = 0i64;
            if let Some(e) = map.get_mut(k) {
                if let Val::Stream(s) = &mut e.val {
                    while s.entries.len() > max {
                        if let Some((_, pairs)) = s.entries.pop_first() {
                            *mem_used -= (pairs.iter().map(|(f, val)| f.len() + val.len() + 16).sum::<usize>() + 48) as u64;
                            trimmed += 1;
                        }
                    }
                }
            }
            trimmed
        }
        OP_XGROUP => {
            apply_xgroup(map, mem_used, k, v)
        }
        OP_XSETID => {
            if v.len() < 16 {
                return 0;
            }
            let ms = u64::from_le_bytes(v[0..8].try_into().unwrap());
            let seq = u64::from_le_bytes(v[8..16].try_into().unwrap());
            if let Some(e) = map.get_mut(k) {
                if let Val::Stream(s) = &mut e.val {
                    s.top = Some((ms, seq));
                }
            }
            0
        }
        OP_RESTORE => {
            if v.len() < 9 + 12 {
                return 0;
            }
            let replace = v[0] != 0;
            let ttl_ms = u64::from_le_bytes(v[1..9].try_into().unwrap());
            let data = &v[9..];
            let crc = u32::from_le_bytes(data[data.len() - 4..].try_into().unwrap());
            if crc32fast::hash(&data[..data.len() - 4]) != crc {
                return 0;
            }
            let mut exp = u64::from_le_bytes(data[data.len() - 12..data.len() - 4].try_into().unwrap());
            let Some(val) = decode_val(&data[..data.len() - 12]) else {
                return 0;
            };
            let now = now_ms();
            if ttl_ms > 0 {
                exp = now + ttl_ms;
            } else if exp != 0 && exp <= now {
                exp = 0;
            }
            if !replace && map.get(k).is_some() {
                return 0;
            }
            let m = (k.len() + val_mem(&val) + ENTRY_OVERHEAD) as u64;
            let old = map.insert(
                k.into(),
                Entry {
                    val,
                    expire_at: exp,
                    accessed_at: AtomicU32::new(now_secs()),
                lfu: AtomicU8::new(5),
                },
            );
            *mem_used += m;
            if let Some(e) = old {
                *mem_used -= (k.len() + val_mem(&e.val) + ENTRY_OVERHEAD) as u64;
            }
            0
        }
        OP_FLUSH => {
            map.clear();
            map.shrink_to_fit();
            *mem_used = 0;
            0
        }
        _ => 0,
    }
}

/// Canonical encoding of a value for snapshots: 1 str, 2 hash,
/// 3 list, 4 set, then packed elements.
fn encode_val(v: &Val, out: &mut Vec<u8>) {
    match v {
        Val::Str(b) => {
            out.push(1);
            out.extend_from_slice(b);
        }
        Val::Hash(m) => {
            out.push(2);
            out.extend_from_slice(&(m.len() as u32).to_le_bytes());
            for (f, val) in m.iter() {
                out.extend_from_slice(&(f.len() as u32).to_le_bytes());
                out.extend_from_slice(f);
                out.extend_from_slice(&(val.len() as u32).to_le_bytes());
                out.extend_from_slice(val);
            }
        }
        Val::List(l) => {
            out.push(3);
            out.extend_from_slice(&(l.len() as u32).to_le_bytes());
            for i in l.iter() {
                out.extend_from_slice(&(i.len() as u32).to_le_bytes());
                out.extend_from_slice(i);
            }
        }
        Val::Set(s) => {
            out.push(4);
            out.extend_from_slice(&(s.len() as u32).to_le_bytes());
            for i in s.iter() {
                out.extend_from_slice(&(i.len() as u32).to_le_bytes());
                out.extend_from_slice(i);
            }
        }
        Val::ZSet(z) => {
            out.push(5);
            out.extend_from_slice(&(z.len() as u32).to_le_bytes());
            for (m, sc) in &z.scores {
                out.extend_from_slice(&sc.to_le_bytes());
                out.extend_from_slice(&(m.len() as u32).to_le_bytes());
                out.extend_from_slice(m);
            }
        }
        Val::Stream(s) => {
            out.push(6);
            out.extend_from_slice(&(s.entries.len() as u32).to_le_bytes());
            for ((ms, seq), pairs) in &s.entries {
                out.extend_from_slice(&ms.to_le_bytes());
                out.extend_from_slice(&seq.to_le_bytes());
                out.extend_from_slice(&(pairs.len() as u32).to_le_bytes());
                for (f, val) in pairs {
                    out.extend_from_slice(&(f.len() as u32).to_le_bytes());
                    out.extend_from_slice(f);
                    out.extend_from_slice(&(val.len() as u32).to_le_bytes());
                    out.extend_from_slice(val);
                }
            }
            out.extend_from_slice(&(s.groups.len() as u32).to_le_bytes());
            for (name, g) in &s.groups {
                out.extend_from_slice(&(name.len() as u32).to_le_bytes());
                out.extend_from_slice(name);
                out.extend_from_slice(&g.last_id.0.to_le_bytes());
                out.extend_from_slice(&g.last_id.1.to_le_bytes());
                out.extend_from_slice(&(g.consumers.len() as u32).to_le_bytes());
                for (cname, cnt) in &g.consumers {
                    out.extend_from_slice(&(cname.len() as u32).to_le_bytes());
                    out.extend_from_slice(cname);
                    out.extend_from_slice(&cnt.to_le_bytes());
                }
                out.extend_from_slice(&(g.pel.len() as u32).to_le_bytes());
                for (id, (cons, deliv, ms)) in &g.pel {
                    out.extend_from_slice(&id.0.to_le_bytes());
                    out.extend_from_slice(&id.1.to_le_bytes());
                    out.extend_from_slice(&(cons.len() as u32).to_le_bytes());
                    out.extend_from_slice(cons);
                    out.extend_from_slice(&deliv.to_le_bytes());
                    out.extend_from_slice(&ms.to_le_bytes());
                }
            }
            // trailing top-override section (XSETID) — absent in older snaps
            match s.top {
                Some((ms, seq)) => {
                    out.push(1);
                    out.extend_from_slice(&ms.to_le_bytes());
                    out.extend_from_slice(&seq.to_le_bytes());
                }
                None => out.push(0),
            }
        }
    }
}

fn decode_val(b: &[u8]) -> Option<Val> {
    match b.first()? {
        1 => Some(Val::Str(b[1..].into())),
        2 => {
            let mut m = AHashMap::new();
            for (f, v) in unpack_pairs(&b[1..]) {
                m.insert(f.into(), v.into());
            }
            Some(Val::Hash(Box::new(m)))
        }
        3 => Some(Val::List(Box::new(unpack_items(&b[1..]).into_iter().map(|i| i.into()).collect()))),
        4 => Some(Val::Set(Box::new(unpack_items(&b[1..]).into_iter().map(|i| i.into()).collect()))),
        5 => {
            let mut z = ZSet::new();
            for (sc, m) in unpack_zpairs(&b[1..]) {
                z.insert(m, sc);
            }
            Some(Val::ZSet(Box::new(z)))
        }
        6 => {
            let mut pos = 1usize;
            let n = u32::from_le_bytes(b.get(pos..pos + 4)?.try_into().unwrap()) as usize;
            pos += 4;
            let mut s = Stream::default();
            for _ in 0..n {
                let ms = u64::from_le_bytes(b.get(pos..pos + 8)?.try_into().unwrap());
                let seq = u64::from_le_bytes(b.get(pos + 8..pos + 16)?.try_into().unwrap());
                pos += 16;
                let rest = b.get(pos..)?;
                let pairs: Vec<(Box<[u8]>, Box<[u8]>)> = unpack_pairs(rest)
                    .into_iter()
                    .map(|(f, v)| (f.into(), v.into()))
                    .collect();
                pos += 4 + pairs
                    .iter()
                    .map(|(f, v)| 8 + f.len() + v.len())
                    .sum::<usize>();
                s.entries.insert((ms, seq), pairs);
            }
            // trailing groups section — absent in pre-groups snapshots
            if pos + 4 <= b.len() {
                let ng = u32::from_le_bytes(b[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                for _ in 0..ng {
                    let glen = u32::from_le_bytes(b.get(pos..pos + 4)?.try_into().unwrap()) as usize;
                    pos += 4;
                    let name: Box<[u8]> = b.get(pos..pos + glen)?.into();
                    pos += glen;
                    let mut g = Group::default();
                    g.last_id = (
                        u64::from_le_bytes(b.get(pos..pos + 8)?.try_into().unwrap()),
                        u64::from_le_bytes(b.get(pos + 8..pos + 16)?.try_into().unwrap()),
                    );
                    pos += 16;
                    let nc = u32::from_le_bytes(b.get(pos..pos + 4)?.try_into().unwrap()) as usize;
                    pos += 4;
                    for _ in 0..nc {
                        let cl = u32::from_le_bytes(b.get(pos..pos + 4)?.try_into().unwrap()) as usize;
                        pos += 4;
                        let cn: Box<[u8]> = b.get(pos..pos + cl)?.into();
                        pos += cl;
                        let cnt = u64::from_le_bytes(b.get(pos..pos + 8)?.try_into().unwrap());
                        pos += 8;
                        g.consumers.insert(cn, cnt);
                    }
                    let np = u32::from_le_bytes(b.get(pos..pos + 4)?.try_into().unwrap()) as usize;
                    pos += 4;
                    for _ in 0..np {
                        let id = (
                            u64::from_le_bytes(b.get(pos..pos + 8)?.try_into().unwrap()),
                            u64::from_le_bytes(b.get(pos + 8..pos + 16)?.try_into().unwrap()),
                        );
                        pos += 16;
                        let cl = u32::from_le_bytes(b.get(pos..pos + 4)?.try_into().unwrap()) as usize;
                        pos += 4;
                        let cn: Box<[u8]> = b.get(pos..pos + cl)?.into();
                        pos += cl;
                        let deliv = u32::from_le_bytes(b.get(pos..pos + 4)?.try_into().unwrap());
                        pos += 4;
                        let ms = u64::from_le_bytes(b.get(pos..pos + 8)?.try_into().unwrap());
                        pos += 8;
                        g.pel.insert(id, (cn, deliv, ms));
                    }
                    s.groups.insert(name, g);
                }
            }
            // trailing top-override (XSETID) — absent in older snapshots
            if pos < b.len() && b[pos] == 1 && pos + 17 <= b.len() {
                s.top = Some((
                    u64::from_le_bytes(b[pos + 1..pos + 9].try_into().unwrap()),
                    u64::from_le_bytes(b[pos + 9..pos + 17].try_into().unwrap()),
                ));
            }
            Some(Val::Stream(Box::new(s)))
        }
        _ => None,
    }
}

/// Snapshot body: repeated [klen u32 | vlen u32 | expire_at u64 | crc u32 | k | encoded_v].
/// encoded_v starts with a type tag for SNA2; SNA1 files carry raw strings.
fn dump_map(map: &KeyMap) -> Vec<u8> {
    let now = now_ms();
    let mut out = Vec::with_capacity(4096);
    let mut scratch = Vec::with_capacity(256);
    for (k, e) in map.iter() {
        if e.expire_at != 0 && e.expire_at <= now {
            continue;
        }
        scratch.clear();
        encode_val(&e.val, &mut scratch);
        let mut h = [0u8; 20];
        h[0..4].copy_from_slice(&(k.len() as u32).to_le_bytes());
        h[4..8].copy_from_slice(&(scratch.len() as u32).to_le_bytes());
        h[8..16].copy_from_slice(&e.expire_at.to_le_bytes());
        let mut crc = crc32fast::Hasher::new();
        crc.update(&h[0..16]);
        crc.update(k);
        crc.update(&scratch);
        h[16..20].copy_from_slice(&crc.finalize().to_le_bytes());
        out.extend_from_slice(&h);
        out.extend_from_slice(k);
        out.extend_from_slice(&scratch);
    }
    out
}

fn parse_snapshot_body(
    buf: &[u8],
    map: &mut KeyMap,
    mem_used: &mut u64,
    typed: bool,
) -> io::Result<()> {
    let now = now_ms();
    let mut pos = 0usize;
    while pos + 20 <= buf.len() {
        let klen = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize;
        let vlen = u32::from_le_bytes(buf[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let expire_at = u64::from_le_bytes(buf[pos + 8..pos + 16].try_into().unwrap());
        let crc = u32::from_le_bytes(buf[pos + 16..pos + 20].try_into().unwrap());
        let end = pos + 20 + klen + vlen;
        if end > buf.len() {
            break;
        }
        let mut h = crc32fast::Hasher::new();
        h.update(&buf[pos..pos + 16]);
        h.update(&buf[pos + 20..end]);
        if h.finalize() != crc {
            break;
        }
        let k = &buf[pos + 20..pos + 20 + klen];
        let v = &buf[pos + 20 + klen..end];
        if expire_at == 0 || expire_at > now {
            let val = if typed { decode_val(v) } else { Some(Val::Str(v.into())) };
            if let Some(val) = val {
                *mem_used += (klen + val_mem(&val) + ENTRY_OVERHEAD) as u64;
                map.insert(
                    k.into(),
                    Entry {
                        val,
                        expire_at,
                        accessed_at: AtomicU32::new(now_secs()),
                lfu: AtomicU8::new(5),
                    },
                );
            }
        }
        pos = end;
    }
    Ok(())
}

fn load_snapshot(store: &dyn Storage, path: &Path, si: &mut ShardInner) -> io::Result<()> {
    let buf = store.read(path)?;
    if buf.len() < 4 {
        return Ok(());
    }
    let typed = match &buf[0..4] {
        b"SNA1" => false, // legacy: raw string values
        b"SNA2" => true,
        _ => return Ok(()),
    };
    parse_snapshot_body(&buf[4..], &mut si.map, &mut si.mem_used, typed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        Config {
            shards: 8,
            sync: SyncMode::None,
            ..Config::default()
        }
    }

    #[test]
    fn put_get_del() {
        let e = Engine::open(None, cfg()).unwrap();
        e.put(b"k", b"v", 0).unwrap();
        assert_eq!(&*e.get(b"k").unwrap(), b"v");
        assert!(e.del(b"k").unwrap());
        assert!(e.get(b"k").is_none());
        assert!(!e.del(b"k").unwrap());
    }

    #[test]
    fn hash_ops() {
        let e = Engine::open(None, cfg()).unwrap();
        assert_eq!(
            e.hset(b"h", &[(b"f1", b"v1"), (b"f2", b"v2")]).unwrap(),
            2
        );
        assert_eq!(e.hset(b"h", &[(b"f1", b"v9")]).unwrap(), 0);
        assert_eq!(e.hlen(b"h").unwrap(), 2);
        assert_eq!(&*e.hget(b"h", b"f1", |v| -> Box<[u8]> { v.into() }).unwrap().unwrap(), b"v9");
        assert_eq!(e.hdel(b"h", &[b"f1"]).unwrap(), 1);
        assert_eq!(e.hgetall(b"h").unwrap().len(), 1);
        assert_eq!(e.hdel(b"h", &[b"f2"]).unwrap(), 1);
        assert_eq!(e.vtype(b"h"), "none");
    }

    #[test]
    fn list_ops() {
        let e = Engine::open(None, cfg()).unwrap();
        e.lpush(b"l", &[b"a", b"b"], true).unwrap();
        e.lpush(b"l", &[b"c"], false).unwrap();
        let items = e.lrange(b"l", 0, -1).unwrap();
        assert_eq!(
            items.iter().map(|i| &**i).collect::<Vec<_>>(),
            vec![b"b".as_ref(), b"a", b"c"]
        );
        assert_eq!(e.llen(b"l").unwrap(), 3);
        assert_eq!(&*e.lpop(b"l", 1, true).unwrap()[0], b"b");
        assert_eq!(&*e.lpop(b"l", 1, false).unwrap()[0], b"c");
        assert_eq!(e.llen(b"l").unwrap(), 1);
        e.lpop(b"l", 1, true).unwrap();
        assert_eq!(e.vtype(b"l"), "none");
    }

    #[test]
    fn set_ops() {
        let e = Engine::open(None, cfg()).unwrap();
        assert_eq!(e.sadd(b"s", &[b"a", b"b", b"a"]).unwrap(), 2);
        assert!(e.sismember(b"s", b"a").unwrap());
        assert_eq!(e.scard(b"s").unwrap(), 2);
        assert_eq!(e.srem(b"s", &[b"a", b"nope"]).unwrap(), 1);
        assert_eq!(e.smembers(b"s").unwrap().len(), 1);
    }

    #[test]
    fn zset_ops() {
        let e = Engine::open(None, cfg()).unwrap();
        assert_eq!(e.zadd(b"z", &[(2.0, b"b"), (1.0, b"a"), (3.0, b"c"), (1.5, b"a")]).unwrap(), 3);
        assert_eq!(e.zcard(b"z").unwrap(), 3);
        assert_eq!(e.zscore(b"z", b"a").unwrap(), Some(1.5));
        let all = e.zrange(b"z", 0, -1).unwrap();
        assert_eq!(
            all.iter().map(|(m, _)| &**m).collect::<Vec<_>>(),
            vec![&b"a"[..], &b"b"[..], &b"c"[..]]
        );
        let top = e.zrange(b"z", -1, -1).unwrap();
        assert_eq!(&*top[0].0, b"c");
        let mid = e.zrangebyscore(b"z", 1.5, 2.5).unwrap();
        assert_eq!(mid.len(), 2);
        assert_eq!(e.zrem(b"z", &[b"a", b"nope"]).unwrap(), 1);
        assert_eq!(e.zcard(b"z").unwrap(), 2);
        e.zrem(b"z", &[b"b", b"c"]).unwrap();
        assert_eq!(e.vtype(b"z"), "none");
    }

    #[test]
    fn scan_walks_everything_once() {
        let e = Engine::open(None, cfg()).unwrap();
        for i in 0..250u32 {
            e.put(format!("user:{i}").as_bytes(), b"v", 0).unwrap();
        }
        e.put(b"other", b"v", 0).unwrap();
        let mut seen = std::collections::HashSet::new();
        let mut cursor = 0u64;
        let mut rounds = 0;
        loop {
            let (next, keys) = e.scan(cursor, 20, None);
            seen.extend(keys.iter().map(|k| k.to_vec()));
            cursor = next;
            rounds += 1;
            if cursor == 0 {
                break;
            }
            assert!(rounds < 1000, "scan did not terminate");
        }
        assert_eq!(seen.len(), 251);
        let mut users = std::collections::HashSet::new();
        let mut cursor = 0u64;
        loop {
            let (next, keys) = e.scan(cursor, 7, Some(b"user:1*"));
            users.extend(keys.iter().map(|k| k.to_vec()));
            cursor = next;
            if cursor == 0 {
                break;
            }
        }
        assert_eq!(users.len(), 111);
    }

    #[test]
    fn glob_matcher() {
        assert!(glob_match(b"*", b"anything"));
        assert!(glob_match(b"user:*", b"user:42"));
        assert!(!glob_match(b"user:*", b"usr:42"));
        assert!(glob_match(b"h?llo", b"hello"));
        assert!(glob_match(b"[a-c]x", b"bx"));
        assert!(!glob_match(b"[a-c]x", b"dx"));
        assert!(glob_match(b"[^a]x", b"bx"));
        assert!(glob_match(b"a\\*b", b"a*b"));
        assert!(glob_match(b"", b""));
        assert!(!glob_match(b"", b"x"));
    }

    #[test]
    fn wrongtype_rejected() {
        let e = Engine::open(None, cfg()).unwrap();
        e.put(b"k", b"v", 0).unwrap();
        assert!(e.hset(b"k", &[(b"f", b"v")]).is_err());
        assert!(e.lpush(b"k", &[b"x"], true).is_err());
        assert!(e.get_with(b"k", |_| ()).is_ok());
        e.sadd(b"s2", &[b"a"]).unwrap();
        assert!(e.get_with(b"s2", |_| ()).is_err());
    }

    #[test]
    fn collections_survive_restart_and_replay() {
        let dir = std::env::temp_dir().join("satisfy-test-coll");
        let _ = std::fs::remove_dir_all(&dir);
        {
            let e = Engine::open(Some(&dir), Config { shards: 4, ..cfg() }).unwrap();
            e.hset(b"h", &[(b"f", b"v")]).unwrap();
            e.lpush(b"l", &[b"a", b"b"], true).unwrap();
            e.sadd(b"s", &[b"m"]).unwrap();
            e.zadd(b"z", &[(1.5, b"x"), (2.5, b"y")]).unwrap();
            e.sync().unwrap();
        }
        let e = Engine::open(Some(&dir), Config { shards: 4, ..cfg() }).unwrap();
        assert_eq!(&*e.hget(b"h", b"f", |v| -> Box<[u8]> { v.into() }).unwrap().unwrap(), b"v");
        assert_eq!(e.lrange(b"l", 0, -1).unwrap().len(), 2);
        assert!(e.sismember(b"s", b"m").unwrap());
        assert_eq!(e.zscore(b"z", b"y").unwrap(), Some(2.5));
        e.snapshot(&dir).unwrap();
        let e2 = Engine::open(Some(&dir), Config { shards: 4, ..cfg() }).unwrap();
        assert_eq!(&*e2.hget(b"h", b"f", |v| -> Box<[u8]> { v.into() }).unwrap().unwrap(), b"v");
        assert_eq!(e2.lrange(b"l", 0, -1).unwrap().len(), 2);
        assert!(e2.sismember(b"s", b"m").unwrap());
        assert_eq!(e2.zrange(b"z", 0, -1).unwrap().len(), 2);
        assert_eq!(e2.digest(), e.digest());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ttl_expires() {
        let e = Engine::open(None, cfg()).unwrap();
        e.put(b"k", b"v", now_ms() + 50).unwrap();
        assert!(e.get(b"k").is_some());
        std::thread::sleep(std::time::Duration::from_millis(60));
        assert!(e.get(b"k").is_none());
        assert_eq!(e.ttl(b"k"), -2);
    }

    #[test]
    fn expire_and_persist() {
        let e = Engine::open(None, cfg()).unwrap();
        e.put(b"k", b"v", 0).unwrap();
        assert_eq!(e.ttl(b"k"), -1);
        assert!(e.expire(b"k", now_ms() + 60_000).unwrap());
        let t = e.ttl(b"k");
        assert!(t > 50_000 && t <= 60_000);
        assert!(e.persist(b"k").unwrap());
        assert_eq!(e.ttl(b"k"), -1);
    }

    #[test]
    fn eviction_respects_maxmemory() {
        let e = Engine::open(
            None,
            Config {
                maxmemory: 64 * 1024,
                ..cfg()
            },
        )
        .unwrap();
        let val = vec![b'x'; 1024];
        for i in 0..1000 {
            e.put(format!("k{i}").as_bytes(), &val, 0).unwrap();
        }
        assert!(e.mem_used() <= 64 * 1024);
        assert!(e.len() < 1000);
    }

    #[test]
    fn recovers_after_reopen() {
        let dir = std::env::temp_dir().join("satisfy-test-recover");
        let _ = std::fs::remove_dir_all(&dir);
        {
            let e = Engine::open(Some(&dir), Config { shards: 4, sync: SyncMode::Always, ..cfg() }).unwrap();
            e.put(b"a", b"1", 0).unwrap();
            e.put(b"b", b"2", now_ms() + 3_600_000).unwrap();
            e.del(b"a").unwrap();
        }
        let e = Engine::open(Some(&dir), Config { shards: 4, sync: SyncMode::Always, ..cfg() }).unwrap();
        assert!(e.get(b"a").is_none());
        assert_eq!(&*e.get(b"b").unwrap(), b"2");
        assert!(e.ttl(b"b") > 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_roundtrip() {
        let dir = std::env::temp_dir().join("satisfy-test-snap");
        let _ = std::fs::remove_dir_all(&dir);
        let cfgw = Config { shards: 4, sync: SyncMode::None, ..cfg() };
        {
            let e = Engine::open(Some(&dir), cfgw).unwrap();
            for i in 0..100 {
                e.put(format!("k{i}").as_bytes(), b"v", 0).unwrap();
            }
            e.snapshot(&dir).unwrap();
        }
        let e = Engine::open(Some(&dir), cfgw).unwrap();
        assert_eq!(e.len(), 100);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn torn_tail_is_ignored() {
        let dir = std::env::temp_dir().join("satisfy-test-torn");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        {
            let e = Engine::open(Some(&dir), Config { shards: 1, sync: SyncMode::Always, ..cfg() }).unwrap();
            e.put(b"good", b"data", 0).unwrap();
        }
        let p = dir.join("wal-0000.log");
        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        use std::io::Write;
        f.write_all(&[0xff, 0x01, 0x02]).unwrap();
        drop(f);

        let e = Engine::open(Some(&dir), Config { shards: 1, sync: SyncMode::Always, ..cfg() }).unwrap();
        assert_eq!(&*e.get(b"good").unwrap(), b"data");
        e.put(b"new", b"ok", 0).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod indexmap_stress {
    use super::*;

    #[test]
    fn bench_get_put_speed() {
        let e = Engine::open(None, Config {
            shards: 64,
            sync: SyncMode::None,
            ..Config::default()
        })
        .unwrap();
        let t = std::time::Instant::now();
        for i in 0..1_000_000usize {
            let k = format!("key:{i:012}");
            e.put(k.as_bytes(), b"val:x", 0).unwrap();
        }
        println!("put 1M: {:?} ({:.0} ops/s)", t.elapsed(), 1e6 / t.elapsed().as_secs_f64());
        let t = std::time::Instant::now();
        let mut n = 0usize;
        for i in 0..1_000_000usize {
            let k = format!("key:{i:012}");
            if e.get(k.as_bytes()).is_some() { n += 1; }
        }
        println!("get 1M: {:?} ({:.0} ops/s) hits={n}", t.elapsed(), 1e6 / t.elapsed().as_secs_f64());
    }

    #[test]
    fn fill_1m_strings() {
        let e = Engine::open(None, Config {
            shards: 64,
            sync: SyncMode::None,
            ..Config::default()
        })
        .unwrap();
        for i in 0..1_000_000usize {
            let k = format!("key:{i:012}");
            let v = format!("val:{i}");
            e.put(k.as_bytes(), v.as_bytes(), 0).unwrap();
        }
        assert_eq!(e.len(), 1_000_000);
        let mut seen = 0usize;
        let mut cur = 0u64;
        loop {
            let (next, keys) = e.scan(cur, 1000, None);
            seen += keys.len();
            if next == 0 { break; }
            cur = next;
            assert!(cur != 0);
        }
        assert!(seen >= 999_000, "scan saw {seen}");
    }
}

#[cfg(test)]
mod sizes {
    #[test]
    fn print_sizes() {
        println!("Entry={} Key={} Val={} SmallBytes={}",
            std::mem::size_of::<super::Entry>(),
            std::mem::size_of::<super::Key>(),
            std::mem::size_of::<super::Val>(),
            std::mem::size_of::<crate::small::SmallBytes>());
        println!("slot={}B", std::mem::size_of::<(super::Key, super::Entry)>());
    }
}
