use satisfy_core::storage::{SimStorage, Storage};
use satisfy_core::{now_ms, Config, Engine, ReplSync, SyncMode};

mod lua;
#[cfg(target_os = "linux")]
mod uring;

#[cfg(target_os = "linux")]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[cfg(not(target_os = "linux"))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

static DEGRADED: AtomicBool = AtomicBool::new(false);
static SYNC_FAILS: AtomicU64 = AtomicU64::new(0);
/// 0 = primary, 1 = replica (reject writes)
static IS_REPLICA: AtomicBool = AtomicBool::new(false);
static REPLICA_STOP: AtomicBool = AtomicBool::new(false);
/// stream position applied so far: (replid, offset). survives reconnects
/// inside the process; a restart full-syncs, same as redis
static REPL_ID: AtomicU64 = AtomicU64::new(0);
static REPL_OFF: AtomicU64 = AtomicU64::new(0);
/// bumped per replication session so stale watchdog threads die off
static REPL_GEN: AtomicU64 = AtomicU64::new(0);
/// bumped per REPLICAOF command — stale replica_loop threads die off
static REPL_CMD_GEN: AtomicU64 = AtomicU64::new(0);
/// panics caught inside exec — a bug kills the conn, never the server
static PANICS: AtomicU64 = AtomicU64::new(0);
static PASS: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
/// protected mode: bound to a public addr without a password -> local only
static PROTECTED: AtomicBool = AtomicBool::new(false);
const MAX_AUTH_FAILS: u8 = 16;
static SYNC_MODE: std::sync::OnceLock<SyncMode> = std::sync::OnceLock::new();

/// constant-time compare: AUTH should not leak length or prefix timing
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut acc = (a.len() ^ b.len()) as u8;
    for (x, y) in a.iter().zip(b.iter()) {
        acc |= x ^ y;
    }
    acc == 0
}

fn arg(name: &str, args: &[String]) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if let Some(adir) = arg("--analyze", &args) {
        let shards: usize = arg("--shards", &args)
            .and_then(|s| s.parse().ok())
            .unwrap_or(64);
        return analyze(std::path::Path::new(&adir), shards);
    }
    let port: u16 = arg("--port", &args)
        .and_then(|p| p.parse().ok())
        .unwrap_or(7777);
    let shards: usize = arg("--shards", &args)
        .and_then(|s| s.parse().ok())
        .unwrap_or(64);
    let dir = arg("--dir", &args).map(PathBuf::from);
    let sync = match arg("--sync", &args).as_deref() {
        Some("always") => SyncMode::Always,
        Some("none") => SyncMode::None,
        _ => SyncMode::Group,
    };
    SYNC_MODE.set(sync).ok();
    let maxmemory: u64 = arg("--maxmemory", &args)
        .and_then(|m| m.parse().ok())
        .unwrap_or(0);
    let on_fail = arg("--on-fail", &args).unwrap_or_else(|| "readonly".into());
    let alert_cmd = arg("--alert-cmd", &args);

    let bind = arg("--bind", &args).unwrap_or_else(|| "127.0.0.1".into());
    if let Some(p) = arg("--requirepass", &args) {
        PASS.set(p.into_bytes()).ok();
    }
    let bind_addr: std::net::IpAddr = bind.parse().unwrap_or_else(|_| {
        eprintln!("bad --bind '{bind}', using 127.0.0.1");
        std::net::IpAddr::from([127, 0, 0, 1])
    });
    if !bind_addr.is_loopback() && PASS.get().is_none() {
        PROTECTED.store(true, Ordering::Relaxed);
        eprintln!(
            "satisfy: WARNING bound to {bind_addr} without --requirepass; \
             protected mode: refusing non-local clients"
        );
    }

    let engine = Arc::new(Engine::open(
        dir.as_deref(),
        Config {
            shards,
            sync,
            maxmemory,
            ..Config::default()
        },
    )?);
    eprintln!(
        "satisfy v0.1 | port={port} shards={shards} dir={} sync={} on-fail={on_fail}",
        dir.as_deref().map(|d| d.display().to_string()).unwrap_or_else(|| "memory".into()),
        match sync { SyncMode::Always => "always", SyncMode::Group => "group", SyncMode::None => "none" },
    );

    let boot = engine.boot_report();
    if boot.crashed {
        let mut keys: Vec<String> = boot
            .lost_keys
            .iter()
            .take(16)
            .map(|k| String::from_utf8_lossy(k).into_owned())
            .collect();
        keys.sort();
        keys.dedup();
        alert(
            &alert_cmd,
            &format!(
                "satisfy booted after unclean shutdown; discarded {} bytes \
                 of torn wal tail, {} keys lost ({})",
                boot.wal_lost_bytes,
                boot.lost_keys.len(),
                keys.join(",")
            ),
        );
        eprintln!("satisfy: run `satisfy-server --analyze <dir>` for full forensics");
    }

    {
        let e = Arc::clone(&engine);
        ctrlc::set_handler(move || {
            eprintln!("satisfy: shutting down cleanly");
            e.shutdown();
            std::process::exit(0);
        })
        .ok();
    }

    let flusher = Arc::clone(&engine);
    let wdir = dir.clone();
    let won_fail = on_fail.clone();
    let walert = alert_cmd.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_millis(1));
        match flusher.sync() {
            Ok(()) => SYNC_FAILS.store(0, Ordering::Relaxed),
            Err(e) => {
                let n = SYNC_FAILS.fetch_add(1, Ordering::Relaxed) + 1;
                if n >= 3 && !DEGRADED.swap(true, Ordering::Relaxed) {
                    let msg = format!("satisfy DEGRADED: wal sync failing ({e})");
                    eprintln!("{msg}");
                    if let Some(d) = &wdir {
                        let _ = std::fs::write(
                            d.join("LAST_CRASH.json"),
                            format!(
                                "{{\"reason\":\"wal sync failed\",\"error\":\"{e}\",\"ts\":{}}}",
                                now_ms()
                            ),
                        );
                    }
                    alert(&walert, &msg);
                    if won_fail == "exit" {
                        eprintln!("satisfy: on-fail=exit, dying loudly");
                        std::process::exit(1);
                    }
                }
            }
        }
    });
    let sweeper = Arc::clone(&engine);
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_millis(100));
        sweeper.sweep_expired(20);
    });
    // idle: hand map-capacity slack back; jemalloc decays on its own
    let collector = Arc::clone(&engine);
    std::thread::spawn(move || {
        let mut last = 0u64;
        let mut idle = 0u32;
        loop {
            std::thread::sleep(Duration::from_secs(2));
            let n = OPS_TICK.load(Ordering::Relaxed);
            idle = if n == last { idle + 1 } else { 0 };
            last = n;
            if idle >= 2 {
                collector.shrink_maps();
                #[cfg(target_os = "linux")]
                {
                    use tikv_jemalloc_ctl::raw;
                    let _ = unsafe { raw::write::<()>(b"arena.4096.purge\0", ()) };
                }
                #[cfg(not(target_os = "linux"))]
                unsafe { libmimalloc_sys::mi_collect(idle >= 2) };
            }
        }
    });

    let workers = args
        .windows(2)
        .find(|w| w[0] == "--workers")
        .and_then(|w| w[1].parse::<usize>().ok())
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
        });
    #[allow(unused_variables)]
    let io_mode = arg("--io", &args).unwrap_or_else(|| "auto".into());
    #[allow(unused_mut)]
    let mut use_uring = false;
    #[cfg(target_os = "linux")]
    {
        if io_mode != "epoll" && io_mode != "mio" {
            use_uring = io_uring::IoUring::new(8).is_ok();
        }
    }
    eprintln!("satisfy: io backend = {}", if use_uring { "io_uring" } else { "epoll" });
    // one shared sqpoll thread for all worker rings — per-worker sqpoll
    // threads would busy-spin a core each and stall in bursts
    #[cfg(target_os = "linux")]
    let sqpoll_fd: Option<i32> = if use_uring {
        io_uring::IoUring::builder()
            .setup_sqpoll(2000)
            .build(8)
            .ok()
            .map(|r: io_uring::IoUring| {
                let fd = std::os::unix::io::AsRawFd::as_raw_fd(&r);
                std::mem::forget(r); // ring lives for the process lifetime
                fd
            })
    } else {
        None
    };
    let mut chans: Vec<(std::sync::mpsc::Sender<TcpStream>, std::sync::Arc<Wake>)> =
        Vec::with_capacity(workers);
    let mut mailboxes = Vec::with_capacity(workers);
    for widx in 0..workers {
        let (tx, rx) = std::sync::mpsc::channel::<TcpStream>();
        let e = Arc::clone(&engine);
        let mbx = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(usize, MailMsg)>::new()));
        mailboxes.push(mbx.clone());
        #[cfg(target_os = "linux")]
        if use_uring {
            let (wake_tx, wake_rx) = std::os::unix::net::UnixStream::pair()?;
            std::thread::spawn(move || uring::worker(rx, wake_rx, e, widx, mbx, sqpoll_fd));
            chans.push((tx, std::sync::Arc::new(Wake::Sock(std::sync::Mutex::new(wake_tx)))));
            continue;
        }
        let waker_holder = std::sync::Arc::new(std::sync::Mutex::new(None));
        let wh = waker_holder.clone();
        std::thread::spawn(move || worker(rx, waker_holder, e, widx, mbx));
        loop {
            if wh.lock().unwrap().is_some() {
                break;
            }
            std::thread::yield_now();
        }
        chans.push((tx, std::sync::Arc::new(Wake::Mio(wh))));
    }
    let _ = MAILBOXES.set(mailboxes);
    let _ = PUB_WAKES.set(chans.iter().map(|(_, wk)| std::sync::Arc::clone(wk)).collect());

    let listener = TcpListener::bind((bind_addr, port))?;
    let mut next = 0usize;
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                if PROTECTED.load(Ordering::Relaxed) {
                    match s.peer_addr() {
                        Ok(pa) if !pa.ip().is_loopback() => {
                            let mut s = s;
                            let _ = s.write_all(
                                b"-DENIED protected mode: bound without a password, \
                                  local clients only\r\n",
                            );
                            continue;
                        }
                        _ => {}
                    }
                }
                let (tx, wk) = &chans[next % workers];
                next += 1;
                if tx.send(s).is_err() {
                    continue;
                }
                wk.wake();
            }
            Err(e) => eprintln!("accept error: {e}"),
        }
    }
    Ok(())
}

const WAKE_TOKEN: mio::Token = mio::Token(usize::MAX);

/// acceptor's poke: mio Waker for epoll, a socketpair byte for uring workers.
enum Wake {
    Mio(std::sync::Arc<std::sync::Mutex<Option<mio::Waker>>>),
    #[cfg(unix)]
    Sock(std::sync::Mutex<std::os::unix::net::UnixStream>),
}
impl Wake {
    fn wake(&self) {
        match self {
            Wake::Mio(h) => {
                if let Some(w) = h.lock().unwrap().as_ref() {
                    w.wake().ok();
                }
            }
            #[cfg(unix)]
            Wake::Sock(s) => {
                use std::io::Write;
                let _ = s.lock().unwrap().write_all(b"x");
            }
        }
    }
}

struct ConnCore {
    buf: Vec<u8>,
    /// unparsed region starts here; compacted only when it grows big —
    /// drain(..pos) on every read is an O(n) memmove on hot path
    start: usize,
    out: Vec<u8>,
    out_pos: usize,
    repl_rx: Option<std::sync::mpsc::Receiver<Vec<u8>>>,
    authed: bool,
    auth_fails: u8,
    multi: bool,
    queue: Vec<Vec<Vec<u8>>>,
    watched: Vec<(Vec<u8>, u64)>,
    watching: bool,
    subs: Vec<(Vec<u8>, bool)>,
    proto: u8,
    close_after_flush: bool,
    /// drop the conn without flushing — slow replication sinks
    hard_close: bool,
    /// bookkeeping handle — avoids a global map lock per command
    client: Option<std::sync::Arc<ClientInfo>>,
    /// PSYNC args stashed for start_sync; (0, 0) = force full sync
    psync: (u64, u64),
}

impl ConnCore {
    fn new() -> ConnCore {
        ConnCore {
            buf: Vec::with_capacity(64 * 1024),
            start: 0,
            out: Vec::with_capacity(16 * 1024),
            out_pos: 0,
            repl_rx: None,
            authed: PASS.get().is_none(),
            auth_fails: 0,
            multi: false,
            queue: Vec::new(),
            watched: Vec::new(),
            watching: false,
            subs: Vec::new(),
            proto: 2,
            close_after_flush: false,
            hard_close: false,
            client: None,
            psync: (0, 0),
        }
    }
}

/// engine tracks versions only while this is > 0 — watch is rare, writes are hot.
static WATCH_CONNS: AtomicUsize = AtomicUsize::new(0);

/// release a conn's watches; tracking off when the last watcher goes.
/// field-split so args can keep borrowing c.buf in process_core.
fn unwatch(
    watched: &mut Vec<(Vec<u8>, u64)>,
    watching: &mut bool,
    engine: &Arc<Engine>,
) {
    watched.clear();
    if *watching {
        *watching = false;
        if WATCH_CONNS.fetch_sub(1, Ordering::Relaxed) == 1 {
            engine.set_watch(false);
        }
    }
}

// subscribers never cross threads: publish enqueues ready RESP bytes into
// each target worker's mailbox; the worker writes them out next loop turn.

static SUB_CH: std::sync::OnceLock<
    std::sync::Mutex<ahash::AHashMap<Vec<u8>, Vec<(usize, usize)>>>,
> = std::sync::OnceLock::new();
static SUB_PAT: std::sync::OnceLock<
    std::sync::Mutex<ahash::AHashMap<Vec<u8>, Vec<(usize, usize)>>>,
> = std::sync::OnceLock::new();
pub enum MailMsg {
    Bytes(Vec<u8>),
    Retry(std::sync::Arc<Waiter>),
    Close,
}

pub struct Waiter {
    w: usize,
    token: usize,
    /// unix ms deadline; u64::MAX = wait forever
    deadline_ms: u64,
    timeout_reply: &'static [u8],
    kind: WaitKind,
}

pub enum WaitKind {
    ReplAck { target: u64, numreplicas: usize },
    ListPop { keys: Vec<Vec<u8>>, left: bool },
    LMPop { keys: Vec<Vec<u8>>, left: bool, count: usize },
    LMove { src: Vec<u8>, dst: Vec<u8>, ls: bool, ld: bool },
    ZPop { keys: Vec<Vec<u8>>, min: bool, count: usize, mpop: bool },
    XRead { specs: Vec<(Vec<u8>, (u64, u64))>, count: usize },
    XReadGroup {
        group: Vec<u8>,
        consumer: Vec<u8>,
        keys: Vec<Vec<u8>>,
        count: usize,
        noack: bool,
    },
}

/// acked stream offset per replication conn, keyed (worker, token);
/// inserted when a conn turns into a replica stream, dropped on close
static REPL_ACKS: std::sync::OnceLock<
    std::sync::Mutex<ahash::AHashMap<(usize, usize), u64>>,
> = std::sync::OnceLock::new();

fn repl_acks() -> &'static std::sync::Mutex<ahash::AHashMap<(usize, usize), u64>> {
    REPL_ACKS.get_or_init(|| std::sync::Mutex::new(ahash::AHashMap::new()))
}

/// parked WAITs — unkeyed, woken by every incoming REPLACK
static REPL_WAITERS: std::sync::OnceLock<std::sync::Mutex<Vec<std::sync::Arc<Waiter>>>> =
    std::sync::OnceLock::new();

fn repl_waiters() -> &'static std::sync::Mutex<Vec<std::sync::Arc<Waiter>>> {
    REPL_WAITERS.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

/// conn died: forget its acked offset and any WAITs it was parked on
pub fn repl_conn_purge(w: usize, token: usize) {
    repl_acks().lock().unwrap().remove(&(w, token));
    repl_waiters()
        .lock()
        .unwrap()
        .retain(|x| !(x.w == w && x.token == token));
}

static WAITERS: std::sync::OnceLock<
    std::sync::Mutex<ahash::AHashMap<Vec<u8>, Vec<std::sync::Arc<Waiter>>>>,
> = std::sync::OnceLock::new();

fn waiter_map() -> &'static std::sync::Mutex<ahash::AHashMap<Vec<u8>, Vec<std::sync::Arc<Waiter>>>> {
    WAITERS.get_or_init(|| std::sync::Mutex::new(ahash::AHashMap::new()))
}

/// live key->waiter entries in WAITERS — lets every write early-exit
/// without taking the map lock when nobody is parked
static WAITER_N: AtomicUsize = AtomicUsize::new(0);
/// bumped once per parsed input batch — idle signal for the heap collector
static OPS_TICK: AtomicU64 = AtomicU64::new(0);

fn register_waiter(keys: &[&[u8]], w: std::sync::Arc<Waiter>) {
    let mut m = waiter_map().lock().unwrap();
    for k in keys {
        match m.get_mut(*k) {
            Some(v) => v.push(w.clone()),
            None => {
                m.insert(k.to_vec(), vec![w.clone()]);
                WAITER_N.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

pub fn waiter_purge(w: usize, token: usize) {
    if WAITER_N.load(Ordering::Relaxed) == 0 {
        return;
    }
    let mut m = waiter_map().lock().unwrap();
    let before = m.len();
    m.retain(|_, ws| {
        ws.retain(|x| !(x.w == w && x.token == token));
        !ws.is_empty()
    });
    WAITER_N.fetch_sub(before - m.len(), Ordering::Relaxed);
}

fn wake_waiters(key: &[u8]) {
    if WAITER_N.load(Ordering::Relaxed) == 0 {
        return;
    }
    let ws = match waiter_map().lock().unwrap().remove(key) {
        Some(ws) if !ws.is_empty() => {
            WAITER_N.fetch_sub(1, Ordering::Relaxed);
            ws
        }
        _ => return,
    };
    let Some(mbx) = MAILBOXES.get() else { return };
    let wakes = PUB_WAKES.get();
    for wt in ws {
        let w = wt.w;
        mbx[w].lock().unwrap().push((wt.token, MailMsg::Retry(wt)));
        if let Some(wakes) = wakes {
            if let Some(wk) = wakes.get(w) {
                wk.wake();
            }
        }
    }
}

/// re-evaluate a parked read. true = answered, false = still empty
/// (stays parked unless the deadline passed).
pub fn eval_waiter(e: &Arc<Engine>, wt: &Waiter, out: &mut Vec<u8>) -> bool {
    if let WaitKind::ReplAck { target, numreplicas } = &wt.kind {
        let n = repl_acks()
            .lock()
            .unwrap()
            .values()
            .filter(|a| **a >= *target)
            .count();
        if n >= *numreplicas || satisfy_core::now_ms() >= wt.deadline_ms {
            out.extend_from_slice(format!(":{n}\r\n").as_bytes());
            return true;
        }
        return false;
    }
    if satisfy_core::now_ms() >= wt.deadline_ms {
        out.extend_from_slice(wt.timeout_reply);
        return true;
    }
    match &wt.kind {
        WaitKind::ReplAck { .. } => unreachable!("handled above"),
        WaitKind::ListPop { keys, left } => {
            for k in keys {
                match e.lpop(k, 1, *left) {
                    Ok(v) if !v.is_empty() => {
                        arr(out, 2);
                        bulk(out, k);
                        bulk(out, &v[0]);
                        return true;
                    }
                    Ok(_) => {}
                    Err(_) => return true,
                }
            }
            false
        }
        WaitKind::LMPop { keys, left, count } => {
            for k in keys {
                match e.lpop(k, *count, *left) {
                    Ok(items) if !items.is_empty() => {
                        arr(out, 2);
                        bulk(out, k);
                        arr(out, items.len());
                        for m in items {
                            bulk(out, &m);
                        }
                        return true;
                    }
                    Ok(_) => {}
                    Err(_) => return true,
                }
            }
            false
        }
        WaitKind::ZPop {
            keys,
            min,
            count,
            mpop,
        } => {
            let (start, stop) = if *min {
                (0, *count as i64 - 1)
            } else {
                (-(*count as i64), -1)
            };
            for k in keys {
                match e.zrange(k, start, stop) {
                    Ok(items) if !items.is_empty() => {
                        let members: Vec<&[u8]> = items.iter().map(|(m, _)| &m[..]).collect();
                        let _ = e.zrem(k, &members);
                        if *mpop {
                            arr(out, 2);
                            bulk(out, k);
                            arr(out, items.len() * 2);
                        } else {
                            arr(out, items.len() * 2 + 1);
                            bulk(out, k);
                        }
                        for (m, sc) in items {
                            bulk(out, &m);
                            bulk(out, fmt_score(sc).as_bytes());
                        }
                        return true;
                    }
                    Ok(_) => {}
                    Err(_) => return true,
                }
            }
            false
        }
        WaitKind::LMove { src, dst, ls, ld } => match e.lmove(src, dst, *ls, *ld) {
            Ok(Some(v)) => {
                bulk(out, &v);
                true
            }
            Ok(None) => false,
            Err(_) => true,
        },
        WaitKind::XRead { specs, count } => {
            let refs: Vec<(&[u8], (u64, u64))> =
                specs.iter().map(|(k, id)| (&k[..], *id)).collect();
            match e.xread(&refs, *count) {
                Ok(streams) if !streams.is_empty() => {
                    arr(out, streams.len());
                    for (k, items) in streams {
                        arr(out, 2);
                        bulk(out, &k);
                        write_xentries(out, &items);
                    }
                    true
                }
                Ok(_) => false,
                Err(_) => {
                    out.extend_from_slice(wt.timeout_reply);
                    true
                }
            }
        }
        WaitKind::XReadGroup {
            group,
            consumer,
            keys,
            count,
            noack,
        } => {
            let mut got: Vec<(&Vec<u8>, Vec<(u64, u64, Vec<(Box<[u8]>, Box<[u8]>)>)>)> =
                Vec::new();
            for k in keys {
                match e.xreadgroup(k, group, consumer, None, *count, *noack) {
                    Ok(Ok(items)) if !items.is_empty() => got.push((k, items)),
                    Ok(Ok(_)) => {}
                    Ok(Err(m)) => {
                        out.extend_from_slice(b"-");
                        out.extend_from_slice(m.as_bytes());
                        out.extend_from_slice(b"\r\n");
                        return true;
                    }
                    Err(_) => {
                        out.extend_from_slice(wt.timeout_reply);
                        return true;
                    }
                }
            }
            if got.is_empty() {
                return false;
            }
            arr(out, got.len());
            for (k, items) in got {
                arr(out, 2);
                bulk(out, k);
                write_xentries(out, &items);
            }
            true
        }
    }
}

pub fn unregister_waiter(wt: &Waiter) {
    if let WaitKind::ReplAck { .. } = &wt.kind {
        repl_waiters()
            .lock()
            .unwrap()
            .retain(|x| !(x.w == wt.w && x.token == wt.token));
        return;
    }
    if WAITER_N.load(Ordering::Relaxed) == 0 {
        return;
    }
    let keys: Vec<Vec<u8>> = match &wt.kind {
        WaitKind::ListPop { keys, .. } => keys.clone(),
        WaitKind::LMPop { keys, .. } => keys.clone(),
        WaitKind::ZPop { keys, .. } => keys.clone(),
        WaitKind::LMove { src, .. } => vec![src.clone()],
        WaitKind::XRead { specs, .. } => specs.iter().map(|(k, _)| k.clone()).collect(),
        WaitKind::XReadGroup { keys, .. } => keys.clone(),
        WaitKind::ReplAck { .. } => Vec::new(),
    };
    let mut m = waiter_map().lock().unwrap();
    for k in keys {
        if let Some(ws) = m.get_mut(&k) {
            ws.retain(|x| !(x.w == wt.w && x.token == wt.token));
            if ws.is_empty() {
                m.remove(&k);
                WAITER_N.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }
}

pub fn repark_waiter(wt: std::sync::Arc<Waiter>) {
    if let WaitKind::ReplAck { .. } = &wt.kind {
        repl_waiters().lock().unwrap().push(wt);
        return;
    }
    let keys: Vec<Vec<u8>> = match &wt.kind {
        WaitKind::ListPop { keys, .. } => keys.clone(),
        WaitKind::LMPop { keys, .. } => keys.clone(),
        WaitKind::ZPop { keys, .. } => keys.clone(),
        WaitKind::LMove { src, .. } => vec![src.clone()],
        WaitKind::XRead { specs, .. } => specs.iter().map(|(k, _)| k.clone()).collect(),
        WaitKind::XReadGroup { keys, .. } => keys.clone(),
        WaitKind::ReplAck { .. } => Vec::new(),
    };
    register_waiter(&keys.iter().map(|k| &k[..]).collect::<Vec<_>>(), wt);
}

pub fn sweep_waiters(
    widx: usize,
    mbx: &std::sync::Arc<std::sync::Mutex<Vec<(usize, MailMsg)>>>,
) {
    let now = satisfy_core::now_ms();
    let mut expired: Vec<std::sync::Arc<Waiter>> = Vec::new();
    {
        let mut rw = repl_waiters().lock().unwrap();
        let mut i = 0;
        while i < rw.len() {
            if rw[i].w == widx && rw[i].deadline_ms <= now {
                expired.push(rw.remove(i));
            } else {
                i += 1;
            }
        }
    }
    if WAITER_N.load(Ordering::Relaxed) == 0 {
        if expired.is_empty() {
            return;
        }
        let mut q = mbx.lock().unwrap();
        for wt in expired {
            q.push((wt.token, MailMsg::Retry(wt)));
        }
        return;
    }
    {
        let mut m = waiter_map().lock().unwrap();
        let before = m.len();
        m.retain(|_, ws| {
            let (dead, live): (Vec<_>, Vec<_>) = ws
                .drain(..)
                .partition(|x| x.w == widx && x.deadline_ms <= now);
            expired.extend(dead);
            ws.extend(live);
            !ws.is_empty()
        });
        WAITER_N.fetch_sub(before - m.len(), Ordering::Relaxed);
    }
    if expired.is_empty() {
        return;
    }
    let mut q = mbx.lock().unwrap();
    for wt in expired {
        q.push((wt.token, MailMsg::Retry(wt)));
    }
}

static MAILBOXES: std::sync::OnceLock<
    Vec<std::sync::Arc<std::sync::Mutex<Vec<(usize, MailMsg)>>>>,
> = std::sync::OnceLock::new();
static PUB_WAKES: std::sync::OnceLock<Vec<std::sync::Arc<Wake>>> = std::sync::OnceLock::new();

fn sub_map(pat: bool) -> &'static std::sync::Mutex<ahash::AHashMap<Vec<u8>, Vec<(usize, usize)>>> {
    (if pat { &SUB_PAT } else { &SUB_CH }).get_or_init(|| std::sync::Mutex::new(ahash::AHashMap::new()))
}

pub fn pubsub_purge(w: usize, token: usize, subs: &[(Vec<u8>, bool)]) {
    for (name, pat) in subs {
        if let Some(mut m) = sub_map(*pat).lock().ok() {
            if let Some(v) = m.get_mut(name) {
                v.retain(|s| *s != (w, token));
                if v.is_empty() {
                    m.remove(name);
                }
            }
        }
    }
}

fn publish_frame(targets: &[(usize, usize)], bytes: &[u8]) -> usize {
    let Some(mbx) = MAILBOXES.get() else { return 0 };
    let wakes = PUB_WAKES.get();
    let mut touched: ahash::AHashSet<usize> = ahash::AHashSet::new();
    for (w, t) in targets {
        if *w < mbx.len() {
            mbx[*w].lock().unwrap().push((*t, MailMsg::Bytes(bytes.to_vec())));
            touched.insert(*w);
        }
    }
    if let Some(wakes) = wakes {
        for w in touched {
            if let Some(wk) = wakes.get(w) {
                wk.wake();
            }
        }
    }
    targets.len()
}

fn pubsub_publish(chan: &[u8], payload: &[u8]) -> usize {
    let mut n = 0usize;
    let targets = sub_map(false)
        .lock()
        .unwrap()
        .get(chan)
        .cloned()
        .unwrap_or_default();
    if !targets.is_empty() {
        let mut msg = Vec::with_capacity(chan.len() + payload.len() + 40);
        msg.extend_from_slice(b"*3\r\n$7\r\nmessage\r\n");
        bulk(&mut msg, chan);
        bulk(&mut msg, payload);
        n += publish_frame(&targets, &msg);
    }
    let pats: Vec<(Vec<u8>, Vec<(usize, usize)>)> = sub_map(true)
        .lock()
        .unwrap()
        .iter()
        .filter(|(p, _)| satisfy_core::glob_match(p, chan))
        .map(|(p, v)| (p.clone(), v.clone()))
        .collect();
    for (p, targets) in pats {
        let mut msg = Vec::with_capacity(chan.len() + payload.len() + 60);
        msg.extend_from_slice(b"*4\r\n$8\r\npmessage\r\n");
        bulk(&mut msg, &p);
        bulk(&mut msg, chan);
        bulk(&mut msg, payload);
        n += publish_frame(&targets, &msg);
    }
    n
}

// ---- client registry / MONITOR / SLOWLOG / keyspace notifications

/// unique client id: worker idx in high bits, conn token in low
fn client_id(widx: usize, token: usize) -> u64 {
    ((widx as u64) << 48) | token as u64
}

pub struct ClientInfo {
    pub addr: String,
    pub name: std::sync::Mutex<Vec<u8>>,
    pub con_at_ms: u64,
    pub last_ms: AtomicU64,
    /// last command name, inline — no heap alloc on the per-command path
    pub last_cmd: std::sync::Mutex<CmdBuf>,
    pub monitor: std::sync::atomic::AtomicBool,
}

pub struct CmdBuf {
    pub len: u8,
    pub buf: [u8; 32],
}

impl CmdBuf {
    fn new() -> Self {
        CmdBuf { len: 0, buf: [0; 32] }
    }
    pub fn set(&mut self, v: &[u8]) {
        self.len = v.len().min(32) as u8;
        self.buf[..self.len as usize].copy_from_slice(&v[..self.len as usize]);
    }
    pub fn get(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }
}

static CLIENTS: std::sync::OnceLock<
    std::sync::Mutex<ahash::AHashMap<u64, std::sync::Arc<ClientInfo>>>,
> = std::sync::OnceLock::new();

fn clients() -> &'static std::sync::Mutex<ahash::AHashMap<u64, std::sync::Arc<ClientInfo>>> {
    CLIENTS.get_or_init(|| std::sync::Mutex::new(ahash::AHashMap::new()))
}

/// registered on accept; the conn stashes the handle and never
/// touches the global map again.
pub fn client_register(widx: usize, token: usize, addr: String) -> std::sync::Arc<ClientInfo> {
    let i = std::sync::Arc::new(ClientInfo {
        addr,
        name: std::sync::Mutex::new(Vec::new()),
        con_at_ms: satisfy_core::now_ms(),
        last_ms: AtomicU64::new(satisfy_core::now_ms()),
        last_cmd: std::sync::Mutex::new(CmdBuf::new()),
        monitor: std::sync::atomic::AtomicBool::new(false),
    });
    clients()
        .lock()
        .unwrap()
        .insert(client_id(widx, token), i.clone());
    i
}

pub fn client_unregister(widx: usize, token: usize) {
    if let Some(i) = clients().lock().unwrap().remove(&client_id(widx, token)) {
        if i.monitor.swap(false, Ordering::Relaxed) {
            MONITOR_N.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

static MONITOR_N: AtomicUsize = AtomicUsize::new(0);

fn monitor_broadcast(self_w: usize, self_t: usize, args: &[&[u8]]) {
    if MONITOR_N.load(Ordering::Relaxed) == 0 {
        return;
    }
    let addr = clients()
        .lock()
        .unwrap()
        .get(&client_id(self_w, self_t))
        .map(|i| i.addr.clone())
        .unwrap_or_else(|| "?".into());
    let ts = satisfy_core::now_ms() as f64 / 1000.0;
    let mut line = format!("+{:.6} [0 {}]", ts, addr);
    for a in args {
        line.push_str(" \"");
        for &b in a.iter() {
            if b.is_ascii_graphic() && b != b'"' && b != b'\\' {
                line.push(b as char);
            } else {
                line.push_str(&format!("\\x{:02x}", b));
            }
        }
        line.push('"');
    }
    line.push_str("\r\n");
    let targets: Vec<(usize, usize)> = clients()
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, i)| i.monitor.load(Ordering::Relaxed))
        .map(|(id, _)| ((id >> 48) as usize, (id & 0xffff) as usize))
        .filter(|t| *t != (self_w, self_t))
        .collect();
    publish_frame(&targets, line.as_bytes());
}

struct SlowEntry {
    id: u64,
    ts_us: u64,
    dur_us: u64,
    args: Vec<Vec<u8>>,
}

static SLOWLOG: std::sync::OnceLock<std::sync::Mutex<std::collections::VecDeque<SlowEntry>>> =
    std::sync::OnceLock::new();
static SLOWLOG_ID: AtomicU64 = AtomicU64::new(0);
/// microseconds; -1 = disabled, 0 = log everything
static SLOWLOG_US: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(10_000);
static SLOWLOG_MAX: AtomicU64 = AtomicU64::new(128);

fn slowlog_record(dur_us: u64, args: &[&[u8]]) {
    let thr = SLOWLOG_US.load(Ordering::Relaxed);
    if thr < 0 || (thr > 0 && dur_us < thr as u64) {
        return;
    }
    let mut l = SLOWLOG
        .get_or_init(|| std::sync::Mutex::new(std::collections::VecDeque::new()))
        .lock()
        .unwrap();
    l.push_front(SlowEntry {
        id: SLOWLOG_ID.fetch_add(1, Ordering::Relaxed),
        ts_us: satisfy_core::now_ms() * 1000,
        dur_us,
        args: args.iter().map(|a| a.to_vec()).collect(),
    });
    let max = SLOWLOG_MAX.load(Ordering::Relaxed) as usize;
    while l.len() > max {
        l.pop_back();
    }
}

/// notify-keyspace-events: bit0 K, bit1 E, class bits g/$/x/l/h/s/z/t + A
static NOTIFY: AtomicU32 = AtomicU32::new(0);

fn cmd_event(cmd: &[u8]) -> Option<(u32, &'static str)> {
    Some(match cmd {
        b"SET" | b"SETNX" | b"SETEX" | b"PSETEX" | b"MSET" | b"MSETNX" | b"GETSET" => (0x04, "set"),
        b"APPEND" => (0x04, "append"),
        b"SETRANGE" => (0x04, "setrange"),
        b"INCR" | b"INCRBY" | b"INCRBYFLOAT" => (0x04, "incrby"),
        b"DECR" | b"DECRBY" => (0x04, "decrby"),
        b"GETDEL" => (0x04, "del"),
        b"SETBIT" => (0x04, "setbit"),
        b"DEL" | b"UNLINK" => (0x01, "del"),
        b"EXPIRE" | b"PEXPIRE" | b"EXPIREAT" | b"PEXPIREAT" => (0x02, "expire"),
        b"PERSIST" => (0x02, "persist"),
        b"RESTORE" => (0x01, "restore"),
        b"RENAME" | b"RENAMENX" => (0x01, "rename_to"),
        b"COPY" => (0x01, "copy_to"),
        b"LPUSH" | b"LPUSHX" => (0x08, "lpush"),
        b"RPUSH" | b"RPUSHX" => (0x08, "rpush"),
        b"LPOP" => (0x08, "lpop"),
        b"RPOP" => (0x08, "rpop"),
        b"LSET" => (0x08, "lset"),
        b"LINSERT" => (0x08, "linsert"),
        b"LREM" => (0x08, "lrem"),
        b"LTRIM" => (0x08, "ltrim"),
        b"LMOVE" | b"RPOPLPUSH" | b"BLMOVE" | b"BRPOPLPUSH" => (0x08, "lmove"),
        b"BLPOP" => (0x08, "lpop"),
        b"BRPOP" => (0x08, "rpop"),
        b"HSET" | b"HMSET" | b"HSETNX" => (0x10, "hset"),
        b"HDEL" => (0x10, "hdel"),
        b"HINCRBY" | b"HINCRBYFLOAT" => (0x10, "hincrby"),
        b"SADD" => (0x20, "sadd"),
        b"SREM" => (0x20, "srem"),
        b"SPOP" => (0x20, "spop"),
        b"SINTERSTORE" => (0x20, "sinterstore"),
        b"SUNIONSTORE" => (0x20, "sunionstore"),
        b"SDIFFSTORE" => (0x20, "sdiffstore"),
        b"SMOVE" => (0x20, "smove"),
        b"ZADD" => (0x40, "zadd"),
        b"ZINCRBY" => (0x40, "zincr"),
        b"ZREM" => (0x40, "zrem"),
        b"ZREMRANGEBYSCORE" | b"ZREMRANGEBYRANK" | b"ZREMRANGEBYLEX" => (0x40, "zremrangebyscore"),
        b"ZPOPMIN" | b"ZPOPMAX" => (0x40, "zpopmin"),
        b"ZDIFFSTORE" | b"ZINTERSTORE" | b"ZUNIONSTORE" => (0x40, "zstore"),
        b"GEOADD" => (0x40, "zadd"),
        b"XADD" => (0x80, "xadd"),
        b"XTRIM" => (0x80, "xtrim"),
        b"XDEL" => (0x80, "xdel"),
        b"XSETID" => (0x80, "xsetid"),
        _ => return None,
    })
}
// class bits shifted left 2 so bit0/1 stay K/E
const NOTIFY_A: u32 = 0x100;

/// fires only on actual writes — the caller checks the reply isn't an error.
fn notify_event(cmd: &[u8], key: &[u8]) {
    let f = NOTIFY.load(Ordering::Relaxed);
    if f & 0x3 == 0 {
        return;
    }
    let Some((_, ev)) = args_class_enabled(f, cmd) else {
        return;
    };
    let evb = ev.as_bytes();
    if f & 0x2 != 0 {
        let mut ch = b"__keyevent@0__:".to_vec();
        ch.extend_from_slice(evb);
        pubsub_publish(&ch, key);
    }
    if f & 0x1 != 0 {
        let mut ch = b"__keyspace@0__:".to_vec();
        ch.extend_from_slice(key);
        pubsub_publish(&ch, evb);
    }
}

fn args_class_enabled(f: u32, cmd: &[u8]) -> Option<(u32, &'static str)> {
    let (class, ev) = cmd_event(cmd)?;
    if f & NOTIFY_A != 0 || f & (class << 8) != 0 {
        Some((class, ev))
    } else {
        None
    }
}

fn parse_notify(s: &[u8]) -> u32 {
    let mut f = 0u32;
    for &b in s {
        f |= match b {
            b'K' | b'k' => 0x1,
            b'E' | b'e' => 0x2,
            b'g' => 0x01 << 8,
            b'$' => 0x04 << 8,
            b'x' => 0x02 << 8,
            b'l' => 0x08 << 8,
            b'h' => 0x10 << 8,
            b's' => 0x20 << 8,
            b'z' => 0x40 << 8,
            b't' => 0x80 << 8,
            b'A' => NOTIFY_A,
            _ => 0,
        };
    }
    f
}

fn drain_mailbox(
    mbx: &std::sync::Arc<std::sync::Mutex<Vec<(usize, MailMsg)>>>,
    conns: &mut std::collections::HashMap<mio::Token, Conn>,
    engine: &Arc<Engine>,
) -> Vec<mio::Token> {
    let pending: Vec<(usize, MailMsg)> = std::mem::take(&mut *mbx.lock().unwrap());
    let mut dirty = Vec::new();
    for (t, msg) in pending {
        if let Some(c) = conns.get_mut(&mio::Token(t)) {
            match msg {
                MailMsg::Bytes(bytes) => c.core.out.extend_from_slice(&bytes),
                MailMsg::Retry(wt) => {
                    if eval_waiter(engine, &wt, &mut c.core.out) {
                        unregister_waiter(&wt);
                    } else {
                        repark_waiter(wt);
                    }
                }
                MailMsg::Close => {
                    c.core.out.extend_from_slice(b"-ERR killed by CLIENT KILL\r\n");
                    c.core.close_after_flush = true;
                }
            }
            dirty.push(mio::Token(t));
        }
    }
    dirty
}

struct Conn {
    stream: mio::net::TcpStream,
    core: ConnCore,
    /// persistent recv target — a fresh [u8;256K] memset per read was
    /// the biggest per-request cost on this path
    rxbuf: Vec<u8>,
    write_interest: bool,
}

fn worker(
    rx: std::sync::mpsc::Receiver<TcpStream>,
    waker_holder: std::sync::Arc<std::sync::Mutex<Option<mio::Waker>>>,
    engine: Arc<Engine>,
    widx: usize,
    mbx: std::sync::Arc<std::sync::Mutex<Vec<(usize, MailMsg)>>>,
) {
    let mut poll = mio::Poll::new().unwrap();
    let mut events = mio::Events::with_capacity(1024);
    let waker = mio::Waker::new(poll.registry(), WAKE_TOKEN).unwrap();
    *waker_holder.lock().unwrap() = Some(waker);

    let mut conns: std::collections::HashMap<mio::Token, Conn> = std::collections::HashMap::new();
    let mut next_token = 1usize;

    loop {
        match poll.poll(&mut events, Some(Duration::from_millis(100))) {
            Ok(()) => {}
            // EINTR (profilers, strace, SIGSTOP/CONT) — retry, never die
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => panic!("poll: {e}"),
        }
        for ev in events.iter() {
            let token = ev.token();
            if token == WAKE_TOKEN {
                while let Ok(s) = rx.try_recv() {
                    let addr = s
                        .peer_addr()
                        .map(|a| a.to_string())
                        .unwrap_or_else(|_| "?".into());
                    s.set_nonblocking(true).ok();
                    s.set_nodelay(true).ok();
                    let mut ms = mio::net::TcpStream::from_std(s);
                    let t = mio::Token(next_token);
                    next_token += 1;
                    poll.registry()
                        .register(&mut ms, t, mio::Interest::READABLE)
                        .ok();
                    let info = client_register(widx, t.0, addr);
                    let mut core = ConnCore::new();
                    core.client = Some(info);
                    conns.insert(
                        t,
                        Conn {
                            stream: ms,
                            core,
                            rxbuf: vec![0u8; 64 * 1024],
                            write_interest: false,
                        },
                    );
                }
                continue;
            }
            let dead = if let Some(c) = conns.get_mut(&token) {
                let mut dead = if ev.is_readable() {
                    conn_read(c, &engine, widx, token.0)
                } else {
                    false
                };
                if !dead {
                    drain_replica(&mut c.core);
                    conn_flush(c);
                    if c.core.close_after_flush && c.core.out_pos >= c.core.out.len() {
                        dead = true;
                    }
                    let want = !dead && !c.core.out.is_empty();
                    if want != c.write_interest {
                        c.write_interest = want;
                        let mut i = mio::Interest::READABLE;
                        if want {
                            i = i.add(mio::Interest::WRITABLE);
                        }
                        poll.registry().reregister(&mut c.stream, token, i).ok();
                    }
                }
                dead
            } else {
                false
            };
            if dead {
                if let Some(mut c) = conns.remove(&token) {
                    pubsub_purge(widx, token.0, &c.core.subs);
                    waiter_purge(widx, token.0);
                    repl_conn_purge(widx, token.0);
                    unwatch(&mut c.core.watched, &mut c.core.watching, &engine);
                    client_unregister(widx, token.0);
                    poll.registry().deregister(&mut c.stream).ok();
                }
            }
        }
        sweep_waiters(widx, &mbx);
        let dirty = drain_mailbox(&mbx, &mut conns, &engine);
        for token in dirty {
            if let Some(c) = conns.get_mut(&token) {
                conn_flush(c);
                let want = !c.core.out.is_empty();
                if want != c.write_interest {
                    c.write_interest = want;
                    let mut i = mio::Interest::READABLE;
                    if want {
                        i = i.add(mio::Interest::WRITABLE);
                    }
                    poll.registry().reregister(&mut c.stream, token, i).ok();
                }
            }
        }
        let mut repl_dead = Vec::new();
        for (token, c) in conns.iter_mut() {
            if c.core.repl_rx.is_none() && !c.core.hard_close {
                continue;
            }
            drain_replica(&mut c.core);
            conn_flush(c);
            if c.core.hard_close {
                repl_dead.push(*token);
                continue;
            }
            let want = !c.core.out.is_empty();
            if want != c.write_interest {
                c.write_interest = want;
                let mut i = mio::Interest::READABLE;
                if want {
                    i = i.add(mio::Interest::WRITABLE);
                }
                poll.registry().reregister(&mut c.stream, *token, i).ok();
            }
        }
        for token in repl_dead {
            if let Some(mut c) = conns.remove(&token) {
                pubsub_purge(widx, token.0, &c.core.subs);
                waiter_purge(widx, token.0);
                repl_conn_purge(widx, token.0);
                unwatch(&mut c.core.watched, &mut c.core.watching, &engine);
                client_unregister(widx, token.0);
                poll.registry().deregister(&mut c.stream).ok();
            }
        }
    }
}

/// a replication conn that stops reading would otherwise buffer the whole
/// write stream forever; past the cap it gets dropped — the replica's
/// next connect partial-resyncs from the backlog anyway
const REPL_OUT_CAP: usize = 8 << 20;

fn drain_replica(c: &mut ConnCore) {
    if let Some(rx) = &c.repl_rx {
        while let Ok(rec) = rx.try_recv() {
            bulk(&mut c.out, &rec);
        }
    }
    if c.repl_rx.is_some() && c.out.len() - c.out_pos > REPL_OUT_CAP {
        c.repl_rx = None;
        c.hard_close = true;
    }
}

/// registering the receiver BEFORE dumping means mid-sync records are
/// queued and replayed after — nothing is missed.
fn start_sync(c: &mut ConnCore, engine: &Engine, widx: usize, token: usize) {
    repl_acks().lock().unwrap().insert((widx, token), 0);
    match engine.replica_sync(c.psync.0, c.psync.1) {
        ReplSync::Full { rx, replid, offset } => {
            // per-shard watermarks: records below the shard's watermark are
            // inside the dump already — the replica must skip them in the
            // stream or non-idempotent ops apply twice
            let nshards = engine.num_shards();
            let mut dumps = Vec::with_capacity(nshards);
            let mut wms = String::new();
            for i in 0..nshards {
                match engine.dump_shard_sync(i) {
                    Ok((body, wm)) => {
                        dumps.push(body);
                        wms.push_str(&format!(" {wm}"));
                    }
                    Err(_) => {
                        err(&mut c.out, "sync failed");
                        return;
                    }
                }
            }
            c.out.extend_from_slice(
                format!("+FULLSYNC {nshards} {replid} {offset}{wms}\r\n").as_bytes(),
            );
            for body in &dumps {
                bulk(&mut c.out, body);
            }
            while let Ok(rec) = rx.try_recv() {
                bulk(&mut c.out, &rec);
            }
            c.repl_rx = Some(rx);
        }
        ReplSync::Partial { rx, catchup } => {
            c.out.extend_from_slice(b"+CONTINUE\r\n");
            for rec in &catchup {
                bulk(&mut c.out, rec);
            }
            while let Ok(rec) = rx.try_recv() {
                bulk(&mut c.out, &rec);
            }
            c.repl_rx = Some(rx);
        }
    }
    c.psync = (0, 0);
}

fn conn_read(c: &mut Conn, engine: &Arc<Engine>, widx: usize, token: usize) -> bool {
    loop {
        match c.stream.read(&mut c.rxbuf) {
            Ok(0) => return true,
            Ok(n) => {
                // zero-copy fast path: no leftover tail — parse the read
                // buffer directly, stash only the un-consumed remainder
                let (dead, want_sync) = if c.core.buf.is_empty() {
                    let (d, ws, used) =
                        process_core_in(&mut c.core, engine, widx, token, &c.rxbuf[..n]);
                    if used < n {
                        c.core.buf.extend_from_slice(&c.rxbuf[used..n]);
                    }
                    (d, ws)
                } else {
                    c.core.buf.extend_from_slice(&c.rxbuf[..n]);
                    process_core(&mut c.core, engine, widx, token)
                };
                if want_sync {
                    start_sync(&mut c.core, engine, widx, token);
                }
                if dead {
                    return true;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(_) => return true,
        }
    }
    false
}

fn process_core(c: &mut ConnCore, engine: &Arc<Engine>, widx: usize, token: usize) -> (bool, bool) {
    let mut input = std::mem::take(&mut c.buf);
    let base = c.start;
    c.start = 0;
    let (dead, want_sync, used) = process_core_in(c, engine, widx, token, &input[base..]);
    input.drain(..base + used);
    c.buf = input;
    (dead, want_sync)
}

fn process_core_in(
    c: &mut ConnCore,
    engine: &Arc<Engine>,
    widx: usize,
    token: usize,
    input: &[u8],
) -> (bool, bool, usize) {
    OPS_TICK.fetch_add(1, Ordering::Relaxed);
    let mut pos = 0;
    let mut want_sync = false;
    let mut dead = false;
    {
        let mut args: Vec<&[u8]> = Vec::with_capacity(8);
        loop {
            match parse_frame(&input[pos..], &mut args) {
                Frame::Bad => {
                    c.out.extend_from_slice(b"-ERR Protocol error\r\n");
                    dead = true;
                    break;
                }
                Frame::More => break,
                Frame::Ok(used) => {
                    pos += used;
                    if args.is_empty() {
                        continue;
                    }
                    if args[0].eq_ignore_ascii_case(b"SYNC") && args.len() == 1
                        || args[0].eq_ignore_ascii_case(b"PSYNC") && args.len() == 3
                    {
                        if !c.authed {
                            c.out.extend_from_slice(b"-NOAUTH Authentication required.\r\n");
                            continue;
                        }
                        if args.len() == 3 {
                            c.psync = (
                                atoi(args[1]).unwrap_or(0) as u64,
                                atoi(args[2]).unwrap_or(0) as u64,
                            );
                        }
                        want_sync = true;
                        break;
                    }
                    if !c.authed {
                        if args[0].eq_ignore_ascii_case(b"AUTH") {
                            let given = if args.len() == 2 { args[1] } else { args.get(2).copied().unwrap_or(b"") };
                            let want = PASS.get().map(|p| &p[..]).unwrap_or(b"");
                            if args.len() >= 2 && ct_eq(given, want) {
                                c.authed = true;
                                c.out.extend_from_slice(b"+OK\r\n");
                            } else {
                                c.auth_fails += 1;
                                c.out.extend_from_slice(b"-WRONGPASS invalid password\r\n");
                                if c.auth_fails >= MAX_AUTH_FAILS {
                                    return (true, false, pos);
                                }
                            }
                        } else if args[0].eq_ignore_ascii_case(b"QUIT") {
                            c.out.extend_from_slice(b"+OK\r\n");
                        } else {
                            c.out.extend_from_slice(b"-NOAUTH Authentication required.\r\n");
                        }
                        continue;
                    }
                    if args[0].eq_ignore_ascii_case(b"MULTI") {
                        c.multi = true;
                        c.out.extend_from_slice(b"+OK\r\n");
                        continue;
                    }
                    if args[0].eq_ignore_ascii_case(b"WATCH") {
                        if c.multi {
                            c.out
                                .extend_from_slice(b"-ERR WATCH inside MULTI is not allowed\r\n");
                            continue;
                        }
                        if args.len() < 2 {
                            c.out.extend_from_slice(
                                b"-ERR wrong number of arguments for 'watch' command\r\n",
                            );
                            continue;
                        }
                        if !c.watching {
                            c.watching = true;
                            if WATCH_CONNS.fetch_add(1, Ordering::Relaxed) == 0 {
                                engine.set_watch(true);
                            }
                        }
                        for k in &args[1..] {
                            c.watched.push((k.to_vec(), engine.key_version(k)));
                        }
                        c.out.extend_from_slice(b"+OK\r\n");
                        continue;
                    }
                    if args[0].eq_ignore_ascii_case(b"UNWATCH") {
                        unwatch(&mut c.watched, &mut c.watching, engine);
                        c.out.extend_from_slice(b"+OK\r\n");
                        continue;
                    }
                    if args[0].eq_ignore_ascii_case(b"DISCARD") {
                        c.multi = false;
                        c.queue.clear();
                        unwatch(&mut c.watched, &mut c.watching, engine);
                        c.out.extend_from_slice(b"+OK\r\n");
                        continue;
                    }
                    if args[0].eq_ignore_ascii_case(b"EXEC") {
                        if !c.multi {
                            c.out.extend_from_slice(b"-ERR EXEC without MULTI\r\n");
                            continue;
                        }
                        let queue = std::mem::take(&mut c.queue);
                        c.multi = false;
                        let dirty = c
                            .watched
                            .iter()
                            .any(|(k, v)| engine.key_version(k) != *v);
                        unwatch(&mut c.watched, &mut c.watching, engine);
                        if dirty {
                            if c.proto == 3 {
                                c.out.extend_from_slice(b"_\r\n");
                            } else {
                                c.out.extend_from_slice(b"*-1\r\n");
                            }
                            continue;
                        }
                        arr(&mut c.out, queue.len());
                        for q in &queue {
                            let refs: Vec<&[u8]> = q.iter().map(|a| &a[..]).collect();
                            exec(
                                engine, &refs, &mut c.out, widx, token, &mut c.subs,
                                &mut c.proto,
                            );
                        }
                        continue;
                    }
                    if c.multi {
                        c.queue.push(args.iter().map(|a| a.to_vec()).collect());
                        c.out.extend_from_slice(b"+QUEUED\r\n");
                        continue;
                    }
                    if !c.subs.is_empty() {
                        let ok = matches!(
                            args[0].iter().map(|b| b.to_ascii_uppercase()).collect::<Vec<u8>>().as_slice(),
                            b"SUBSCRIBE" | b"PSUBSCRIBE" | b"UNSUBSCRIBE" | b"PUNSUBSCRIBE"
                            | b"PING" | b"QUIT" | b"RESET" | b"SHUTDOWN"
                        );
                        if !ok {
                            c.out.extend_from_slice(
                                b"-ERR Can't execute this command while subscribed\r\n",
                            );
                            continue;
                        }
                    }
                    let t0 = if SLOWLOG_US.load(Ordering::Relaxed) >= 0 {
                        Some(std::time::Instant::now())
                    } else {
                        None
                    };
                    let out_start = c.out.len();
                    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        exec(
                            engine, &args, &mut c.out, widx, token, &mut c.subs,
                            &mut c.proto,
                        )
                    }));
                    if let Some(t0) = t0 {
                        slowlog_record(t0.elapsed().as_micros() as u64, &args);
                    }
                    monitor_broadcast(widx, token, &args);
                    if NOTIFY.load(Ordering::Relaxed) & 3 != 0
                        && c.out.get(out_start) != Some(&b'-')
                    {
                        if let Some(k) = args.get(1) {
                            let mut up = [0u8; 16];
                            let nn = args[0].len().min(16);
                            up[..nn].copy_from_slice(&args[0][..nn]);
                            up[..nn].make_ascii_uppercase();
                            notify_event(&up[..nn], k);
                        }
                    }
                    if let Some(info) = &c.client {
                        info.last_ms.store(satisfy_core::now_ms(), Ordering::Relaxed);
                        info.last_cmd.lock().unwrap().set(args[0]);
                    }
                    if r.is_err() {
                        PANICS.fetch_add(1, Ordering::Relaxed);
                        c.out
                            .extend_from_slice(b"-ERR internal error (isolated)\r\n");
                    }
                }
            }
        }
    }
    (dead, want_sync, pos)
}

fn conn_flush(c: &mut Conn) {
    while c.core.out_pos < c.core.out.len() {
        match c.stream.write(&c.core.out[c.core.out_pos..]) {
            Ok(0) => break,
            Ok(n) => {
                c.core.out_pos += n;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(_) => {
                c.core.out.clear();
                break;
            }
        }
    }
    if c.core.out_pos >= c.core.out.len() {
        c.core.out.clear();
        c.core.out_pos = 0;
    }
}

enum Frame {
    Ok(usize),
    More,
    Bad,
}

fn parse_frame<'a>(buf: &'a [u8], args: &mut Vec<&'a [u8]>) -> Frame {
    if buf.is_empty() {
        return Frame::More;
    }
    args.clear();
    if buf[0] != b'*' {
        let Some(nl) = buf.iter().position(|&b| b == b'\n') else {
            return Frame::More;
        };
        args.extend(
            buf[..nl]
                .split(|&b| b == b' ' || b == b'\r')
                .filter(|s| !s.is_empty()),
        );
        return Frame::Ok(nl + 1);
    }
    let Some(nl) = find_lf(&buf[1..]) else {
        return Frame::More;
    };
    let nl = nl + 1;
    let Some(count) = atoi(&buf[1..nl]) else {
        return Frame::Bad;
    };
    if count > 1_000_000 {
        return Frame::Bad;
    }
    let mut pos = nl + 1;
    for _ in 0..count {
        if pos >= buf.len() {
            return Frame::More;
        }
        if buf[pos] != b'$' {
            return Frame::Bad;
        }
        let Some(nl) = find_lf(&buf[pos + 1..]) else {
            return Frame::More;
        };
        let nl = nl + pos + 1;
        let Some(len) = atoi(&buf[pos + 1..nl]) else {
            return Frame::Bad;
        };
        if len > (1 << 29) {
            return Frame::Bad;
        }
        let start = nl + 1;
        if buf.len() < start + len + 2 {
            return Frame::More;
        }
        args.push(&buf[start..start + len]);
        pos = start + len + 2;
    }
    Frame::Ok(pos)
}

#[inline]
fn find_lf(b: &[u8]) -> Option<usize> {
    b.iter().position(|&x| x == b'\n')
}

#[inline]
fn atoi(b: &[u8]) -> Option<usize> {
    let mut n = 0usize;
    for &c in b {
        if c == b'\r' {
            break;
        }
        if !c.is_ascii_digit() {
            return None;
        }
        n = n * 10 + (c - b'0') as usize;
    }
    Some(n)
}

fn exec(
    e: &Arc<Engine>,
    args: &[&[u8]],
    out: &mut Vec<u8>,
    widx: usize,
    token: usize,
    subs: &mut Vec<(Vec<u8>, bool)>,
    proto: &mut u8,
) {
    let p3 = *proto == 3;
    let cmd = match args.first() {
        Some(c) => *c,
        None => {
            out.extend_from_slice(b"-ERR empty command\r\n");
            return;
        }
    };
    let mut upper = [0u8; 16];
    let n = cmd.len().min(16);
    upper[..n].copy_from_slice(&cmd[..n]);
    upper[..n].make_ascii_uppercase();
    let c = &upper[..n];

    match c {
        b"PING" => {
            if let Some(m) = args.get(1) {
                bulk(out, m);
            } else {
                out.extend_from_slice(b"+PONG\r\n");
            }
        }
        b"ECHO" => bulk(out, args.get(1).map(|a| &a[..]).unwrap_or(b"")),
        b"SET" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            let mut expire_at = 0u64;
            let mut keep_ttl = false;
            let mut nx = false;
            let mut xx = false;
            let mut i = 3;
            while i < args.len() {
                let o = args[i];
                let eqi = |a: &[u8], b: &[u8]| a.eq_ignore_ascii_case(b);
                if eqi(o, b"EX") && i + 1 < args.len() {
                    expire_at = now_ms() + atoi(args[i + 1]).unwrap_or(0) as u64 * 1000;
                    i += 2;
                } else if eqi(o, b"PX") && i + 1 < args.len() {
                    expire_at = now_ms() + atoi(args[i + 1]).unwrap_or(0) as u64;
                    i += 2;
                } else if eqi(o, b"EXAT") && i + 1 < args.len() {
                    expire_at = atoi(args[i + 1]).unwrap_or(0) as u64 * 1000;
                    i += 2;
                } else if eqi(o, b"PXAT") && i + 1 < args.len() {
                    expire_at = atoi(args[i + 1]).unwrap_or(0) as u64;
                    i += 2;
                } else if eqi(o, b"NX") {
                    nx = true;
                    i += 1;
                } else if eqi(o, b"XX") {
                    xx = true;
                    i += 1;
                } else if eqi(o, b"KEEPTTL") {
                    keep_ttl = true;
                    i += 1;
                } else if eqi(o, b"GET") {
                    return err(out, "ERR SET GET not supported, use GETSET");
                } else {
                    return err(out, "syntax error");
                }
            }
            match e.set(args[1], args[2], expire_at, nx, xx, keep_ttl) {
                Ok(true) => out.extend_from_slice(b"+OK\r\n"),
                Ok(false) => nilx(out, p3),
                Err(_) => err(out, "io error"),
            }
        }
        b"SETNX" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            match e.set(args[1], args[2], 0, true, false, false) {
                Ok(ok) => int(out, ok as i64),
                Err(er) => io_err(out, &er),
            }
        }
        b"SETEX" | b"PSETEX" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 4 {
                return err(out, "wrong number of arguments");
            }
            let t = atoi(args[2]).unwrap_or(0) as u64;
            let at = now_ms() + if c == b"SETEX" { t * 1000 } else { t };
            match e.set(args[1], args[3], at, false, false, false) {
                Ok(_) => out.extend_from_slice(b"+OK\r\n"),
                Err(er) => io_err(out, &er),
            }
        }
        b"GETSET" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            match e.getdel(args[1]) {
                Ok(old) => {
                    match e.set(args[1], args[2], 0, false, false, false) {
                        Ok(_) => {}
                        Err(er) => return io_err(out, &er),
                    }
                    match old {
                        Some(v) => bulk(out, &v),
                        None => nilx(out, p3),
                    }
                }
                Err(er) => io_err(out, &er),
            }
        }
        b"GETDEL" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            match e.getdel(args[1]) {
                Ok(Some(v)) => bulk(out, &v),
                Ok(None) => nilx(out, p3),
                Err(er) => io_err(out, &er),
            }
        }
        b"GETEX" => {
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            let mut expire_at: Option<Option<u64>> = None; // None = untouched
            let mut i = 2;
            while i < args.len() {
                let o = args[i];
                let eqi = |a: &[u8], b: &[u8]| a.eq_ignore_ascii_case(b);
                if eqi(o, b"EX") && i + 1 < args.len() {
                    expire_at = Some(Some(now_ms() + atoi(args[i + 1]).unwrap_or(0) as u64 * 1000));
                    i += 2;
                } else if eqi(o, b"PX") && i + 1 < args.len() {
                    expire_at = Some(Some(now_ms() + atoi(args[i + 1]).unwrap_or(0) as u64));
                    i += 2;
                } else if eqi(o, b"EXAT") && i + 1 < args.len() {
                    expire_at = Some(Some(atoi(args[i + 1]).unwrap_or(0) as u64 * 1000));
                    i += 2;
                } else if eqi(o, b"PXAT") && i + 1 < args.len() {
                    expire_at = Some(Some(atoi(args[i + 1]).unwrap_or(0) as u64));
                    i += 2;
                } else if eqi(o, b"PERSIST") {
                    expire_at = Some(Some(0));
                    i += 1;
                } else {
                    return err(out, "syntax error");
                }
            }
            match e.getex(args[1], expire_at.unwrap_or(None)) {
                Ok(Some(v)) => bulk(out, &v),
                Ok(None) => nilx(out, p3),
                Err(er) => io_err(out, &er),
            }
        }
        b"MSET" | b"MSETNX" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 3 || args.len() % 2 != 1 {
                return err(out, "wrong number of arguments");
            }
            let nx = c == b"MSETNX";
            if nx {
                for k in args[1..].iter().step_by(2) {
                    if e.exists(k) {
                        return int(out, 0);
                    }
                }
            }
            for kv in args[1..].chunks(2) {
                if let Err(er) = e.put(kv[0], kv[1], 0) {
                    return io_err(out, &er);
                }
            }
            if nx {
                int(out, 1);
            } else {
                out.extend_from_slice(b"+OK\r\n");
            }
        }
        b"APPEND" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            match e.append(args[1], args[2]) {
                Ok(n) => int(out, n as i64),
                Err(er) => io_err(out, &er),
            }
        }
        b"STRLEN" => {
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            match e.strlen(args[1]) {
                Ok(n) => int(out, n),
                Err(er) => io_err(out, &er),
            }
        }
        b"GETRANGE" => {
            if args.len() < 4 {
                return err(out, "wrong number of arguments");
            }
            match e.getrange(args[1], atoi_signed(args[2]), atoi_signed(args[3])) {
                Ok(v) => bulk(out, &v),
                Err(er) => io_err(out, &er),
            }
        }
        b"SETRANGE" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 4 {
                return err(out, "wrong number of arguments");
            }
            match e.setrange(args[1], atoi(args[2]).unwrap_or(0), args[3]) {
                Ok(n) => int(out, n as i64),
                Err(er) => io_err(out, &er),
            }
        }
        b"EXPIRE" | b"PEXPIRE" | b"EXPIREAT" | b"PEXPIREAT" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            let t = atoi(args[2]).unwrap_or(0) as u64;
            let at = match c {
                b"EXPIRE" => now_ms() + t * 1000,
                b"PEXPIRE" => now_ms() + t,
                b"EXPIREAT" => t * 1000,
                _ => t,
            };
            let mut nx = false;
            let mut xx = false;
            let mut gt = false;
            let mut lt = false;
            for a in &args[3..] {
                if a.eq_ignore_ascii_case(b"NX") {
                    nx = true;
                } else if a.eq_ignore_ascii_case(b"XX") {
                    xx = true;
                } else if a.eq_ignore_ascii_case(b"GT") {
                    gt = true;
                } else if a.eq_ignore_ascii_case(b"LT") {
                    lt = true;
                } else {
                    return err(out, "syntax error");
                }
            }
            if (nx && (xx || gt || lt)) || (xx && (gt || lt)) || (gt && lt) {
                return err(out, "NX and XX, GT or LT options at the same time are not compatible");
            }
            match e.expire_flags(args[1], at, nx, xx, gt, lt) {
                Ok(b) => int(out, b as i64),
                Err(er) => io_err(out, &er),
            }
        }
        b"TTL" | b"PTTL" => {
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            let t = e.ttl(args[1]);
            int(out, if c == b"TTL" && t > 0 { t / 1000 } else { t });
        }
        b"INCR" | b"DECR" | b"INCRBY" | b"DECRBY" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            let delta = match c {
                b"INCR" => Some(1i64),
                b"DECR" => Some(-1i64),
                _ => args
                    .get(2)
                    .and_then(|a| std::str::from_utf8(a).ok())
                    .and_then(|s| s.parse::<i64>().ok())
                    .map(|d| if c == b"DECRBY" { -d } else { d }),
            };
            let Some(d) = delta else {
                return err(out, "ERR value is not an integer or out of range");
            };
            match e.incr(args[1], d) {
                Ok(n) => int(out, n),
                Err(er) => io_err(out, &er),
            }
        }
        b"PERSIST" => {
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            int(out, e.persist(args[1]).unwrap_or(false) as i64);
        }
        b"INCRBYFLOAT" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            let Ok(d) = std::str::from_utf8(args[2]) else {
                return err(out, "ERR value is not a valid float");
            };
            match e.incr_float(args[1], d) {
                Ok(v) => dblb(out, &v, p3),
                Err(er) => io_err(out, &er),
            }
        }
        b"RENAME" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            match e.rename(args[1], args[2]) {
                Ok(true) => out.extend_from_slice(b"+OK\r\n"),
                Ok(false) => err(out, "ERR no such key"),
                Err(er) => io_err(out, &er),
            }
        }
        b"FLUSHDB" | b"FLUSHALL" => {
            if write_blocked(out) {
                return;
            }
            match e.flush_all() {
                Ok(()) => out.extend_from_slice(b"+OK\r\n"),
                Err(er) => io_err(out, &er),
            }
        }
        b"KEYS" => {
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            let mut keys = Vec::new();
            let mut cursor = 0u64;
            loop {
                let (next, batch) = e.scan(cursor, 1000, Some(args[1]));
                keys.extend(batch);
                if next == 0 {
                    break;
                }
                cursor = next;
            }
            arr(out, keys.len());
            for k in keys {
                bulk(out, &k);
            }
        }
        b"TIME" => {
            let ms = now_ms();
            arr(out, 2);
            bulk(out, (ms / 1000).to_string().as_bytes());
            bulk(out, ((ms % 1000) * 1000).to_string().as_bytes());
        }
        b"SAVE" => {
            let d = std::env::var("SATISFY_DIR").unwrap_or_else(|_| "data".into());
            match e.snapshot(std::path::Path::new(&d)) {
                Ok(()) => out.extend_from_slice(b"+OK\r\n"),
                Err(_) => err(out, "snapshot failed"),
            }
        }
        b"GET" => {
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            match e.get_with(args[1], |v| bulk(out, v)) {
                Ok(Some(())) => {}
                Ok(None) => out.extend_from_slice(b"$-1\r\n"),
                Err(er) => io_err(out, &er),
            }
        }
        b"DEL" | b"UNLINK" => {
            if write_blocked(out) {
                return;
            }
            let mut n = 0i64;
            for k in &args[1..] {
                if e.del(k).unwrap_or(false) {
                    n += 1;
                }
            }
            int(out, n);
        }
        b"EXISTS" => {
            let n: usize = args[1..].iter().filter(|k| e.exists(k)).count();
            int(out, n as i64);
        }
        b"MGET" => {
            arr(out, args.len() - 1);
            for k in &args[1..] {
                match e.get_with(k, |v| bulk(out, v)) {
                    Ok(Some(())) => {}
                    _ => nilx(out, p3),
                }
            }
        }
        // ---- collections
        b"HSET" | b"HMSET" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 4 || args.len() % 2 != 0 {
                return err(out, "wrong number of arguments");
            }
            let mut pairs = Vec::with_capacity(args.len() / 2 - 1);
            for c2 in args[2..].chunks(2) {
                pairs.push((c2[0], c2[1]));
            }
            match e.hset(args[1], &pairs) {
                Ok(_) if c == b"HMSET" => out.extend_from_slice(b"+OK\r\n"),
                Ok(n) => int(out, n as i64),
                Err(er) => io_err(out, &er),
            }
        }
        b"HGET" => {
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            match e.hget(args[1], args[2], |v| bulk(out, v)) {
                Ok(Some(())) => {}
                Ok(None) => out.extend_from_slice(b"$-1\r\n"),
                Err(er) => io_err(out, &er),
            }
        }
        b"HDEL" => {
            if write_blocked(out) {
                return;
            }
            match e.hdel(args[1], &args[2..]) {
                Ok(n) => int(out, n as i64),
                Err(er) => io_err(out, &er),
            }
        }
        b"HGETALL" => {
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            match e.hgetall(args[1]) {
                Ok(pairs) => {
                    map_hdr(out, pairs.len(), p3);
                    for (f, v) in pairs {
                        bulk(out, &f);
                        bulk(out, &v);
                    }
                }
                Err(er) => io_err(out, &er),
            }
        }
        b"HKEYS" | b"HVALS" => {
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            let r = if c == b"HKEYS" {
                e.hkeys(args[1])
            } else {
                e.hvals(args[1])
            };
            match r {
                Ok(items) => {
                    arr(out, items.len());
                    for i in items {
                        bulk(out, &i);
                    }
                }
                Err(er) => io_err(out, &er),
            }
        }
        b"HLEN" => {
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            match e.hlen(args[1]) {
                Ok(n) => int(out, n),
                Err(er) => io_err(out, &er),
            }
        }
        b"HEXISTS" => {
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            match e.hget(args[1], args[2], |_| ()) {
                Ok(Some(())) => int(out, 1),
                Ok(None) => int(out, 0),
                Err(er) => io_err(out, &er),
            }
        }
        b"LPUSH" | b"RPUSH" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            match e.lpush(args[1], &args[2..], c == b"LPUSH") {
                Ok(n) => {
                    int(out, n as i64);
                    wake_waiters(args[1]);
                }
                Err(er) => io_err(out, &er),
            }
        }
        b"BLPOP" | b"BRPOP" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            let Some(timeout) = parse_f64(args[args.len() - 1]) else {
                return err(out, "ERR timeout is not a float or out of range");
            };
            if timeout < 0.0 {
                return err(out, "ERR timeout is negative");
            }
            let left = c == b"BLPOP";
            let keys = &args[1..args.len() - 1];
            for k in keys {
                match e.lpop(k, 1, left) {
                    Ok(v) if !v.is_empty() => {
                        arr(out, 2);
                        bulk(out, k);
                        bulk(out, &v[0]);
                        return;
                    }
                    Ok(_) => {}
                    Err(er) => return io_err(out, &er),
                }
            }
            let deadline_ms = if timeout == 0.0 {
                u64::MAX
            } else {
                satisfy_core::now_ms() + (timeout * 1000.0) as u64
            };
            register_waiter(
                &keys.iter().map(|k| &k[..]).collect::<Vec<_>>(),
                Arc::new(Waiter {
                    w: widx,
                    token,
                    deadline_ms,
                    timeout_reply: if p3 { b"_\r\n" } else { b"*-1\r\n" },
                    kind: WaitKind::ListPop {
                        keys: keys.iter().map(|k| k.to_vec()).collect(),
                        left,
                    },
                }),
            );
        }
        b"LPOP" | b"RPOP" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            if args.len() < 3 {
                // redis: without count a single bulk (or nil)
                match e.lpop(args[1], 1, c == b"LPOP") {
                    Ok(mut items) => match items.pop() {
                        Some(v) => bulk(out, &v),
                        None => nilx(out, p3),
                    },
                    Err(er) => io_err(out, &er),
                }
                return;
            }
            let count = atoi(args[2]).unwrap_or(0);
            match e.lpop(args[1], count, c == b"LPOP") {
                Ok(items) => {
                    arr(out, items.len());
                    for v in items {
                        bulk(out, &v);
                    }
                }
                Err(er) => io_err(out, &er),
            }
        }
        b"LINDEX" => {
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            match e.lindex(args[1], atoi_signed(args[2])) {
                Ok(Some(v)) => bulk(out, &v),
                Ok(None) => nilx(out, p3),
                Err(er) => io_err(out, &er),
            }
        }
        b"LSET" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 4 {
                return err(out, "wrong number of arguments");
            }
            match e.lset(args[1], atoi_signed(args[2]), args[3]) {
                Ok(true) => out.extend_from_slice(b"+OK\r\n"),
                Ok(false) => err(out, "ERR index out of range"),
                Err(er) => io_err(out, &er),
            }
        }
        b"LLEN" => {
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            match e.llen(args[1]) {
                Ok(n) => int(out, n),
                Err(er) => io_err(out, &er),
            }
        }
        b"LRANGE" => {
            if args.len() < 4 {
                return err(out, "wrong number of arguments");
            }
            let start = atoi_signed(args[2]);
            let stop = atoi_signed(args[3]);
            match e.lrange(args[1], start, stop) {
                Ok(items) => {
                    arr(out, items.len());
                    for v in items {
                        bulk(out, &v);
                    }
                }
                Err(er) => io_err(out, &er),
            }
        }
        b"SADD" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            match e.sadd(args[1], &args[2..]) {
                Ok(n) => int(out, n as i64),
                Err(er) => io_err(out, &er),
            }
        }
        b"SREM" => {
            if write_blocked(out) {
                return;
            }
            match e.srem(args[1], &args[2..]) {
                Ok(n) => int(out, n as i64),
                Err(er) => io_err(out, &er),
            }
        }
        b"SMEMBERS" => {
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            match e.smembers(args[1]) {
                Ok(items) => {
                    set_hdr(out, items.len(), p3);
                    for v in items {
                        bulk(out, &v);
                    }
                }
                Err(er) => io_err(out, &er),
            }
        }
        b"SPOP" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            let count = args.get(2).and_then(|a| atoi(a)).unwrap_or(1);
            match e.spop(args[1], count) {
                Ok(mut picked) => {
                    if args.len() < 3 {
                        if let Some(v) = picked.pop() {
                            bulk(out, &v);
                        } else {
                            nilx(out, p3);
                        }
                    } else {
                        arr(out, picked.len());
                        for v in picked {
                            bulk(out, &v);
                        }
                    }
                }
                Err(er) => io_err(out, &er),
            }
        }
        b"SRANDMEMBER" => {
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            let count = args.get(2).map(|a| atoi_signed(a));
            match e.srandmember(args[1], count.unwrap_or(1)) {
                Ok(vs) => {
                    if args.len() < 3 {
                        if let Some(v) = vs.into_iter().next() {
                            bulk(out, &v);
                        } else {
                            nilx(out, p3);
                        }
                    } else {
                        arr(out, vs.len());
                        for v in vs {
                            bulk(out, &v);
                        }
                    }
                }
                Err(er) => io_err(out, &er),
            }
        }
        b"SMOVE" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 4 {
                return err(out, "wrong number of arguments");
            }
            match e.smove(args[1], args[2], args[3]) {
                Ok(b) => int(out, b as i64),
                Err(er) => io_err(out, &er),
            }
        }
        b"SINTER" | b"SUNION" | b"SDIFF" => {
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            let kind = match c {
                b"SINTER" => 0,
                b"SUNION" => 1,
                _ => 2,
            };
            match e.salgebra(kind, &args[1..]) {
                Ok(ms) => {
                    set_hdr(out, ms.len(), p3);
                    for m in ms {
                        bulk(out, &m);
                    }
                }
                Err(er) => io_err(out, &er),
            }
        }
        b"SINTERCARD" => {
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            let nk = atoi(args[1]).unwrap_or(0);
            if nk == 0 || args.len() < 2 + nk {
                return err(out, "Number of keys can't be greater than number of args");
            }
            let keys = &args[2..2 + nk];
            let limit = args
                .windows(2)
                .find(|w| w[0].eq_ignore_ascii_case(b"LIMIT"))
                .and_then(|w| atoi(&w[1]))
                .unwrap_or(0);
            match e.sintercard(keys, limit) {
                Ok(v) => int(out, v as i64),
                Err(er) => io_err(out, &er),
            }
        }
        b"SINTERSTORE" | b"SUNIONSTORE" | b"SDIFFSTORE" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            let kind = match c {
                b"SINTERSTORE" => 0,
                b"SUNIONSTORE" => 1,
                _ => 2,
            };
            match e.salgebra_store(kind, args[1], &args[2..]) {
                Ok(n) => int(out, n as i64),
                Err(er) => io_err(out, &er),
            }
        }
        b"SMISMEMBER" => {
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            match e.smismember(args[1], &args[2..]) {
                Ok(bs) => {
                    arr(out, bs.len());
                    for b in bs {
                        int(out, b as i64);
                    }
                }
                Err(er) => io_err(out, &er),
            }
        }
        b"SISMEMBER" => {
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            match e.sismember(args[1], args[2]) {
                Ok(b) => int(out, b as i64),
                Err(er) => io_err(out, &er),
            }
        }
        b"SCARD" => {
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            match e.scard(args[1]) {
                Ok(n) => int(out, n),
                Err(er) => io_err(out, &er),
            }
        }
        b"ZADD" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 4 {
                return err(out, "wrong number of arguments");
            }
            let (mut nx, mut xx, mut gt, mut lt, mut ch, mut incr) =
                (false, false, false, false, false, false);
            let mut i = 2;
            while i < args.len() {
                match args[i] {
                    b"NX" | b"nx" => nx = true,
                    b"XX" | b"xx" => xx = true,
                    b"GT" | b"gt" => gt = true,
                    b"LT" | b"lt" => lt = true,
                    b"CH" | b"ch" => ch = true,
                    b"INCR" | b"incr" => incr = true,
                    _ => break,
                }
                i += 1;
            }
            if nx && xx {
                return err(out, "ERR XX and NX options are mutually exclusive");
            }
            if (args.len() - i) % 2 != 0 || args.len() - i < 2 {
                return err(out, "wrong number of arguments");
            }
            if incr && args.len() - i != 2 {
                return err(out, "ERR INCR option supports a single increment-element pair");
            }
            let mut pairs = Vec::with_capacity((args.len() - i) / 2);
            for c in args[i..].chunks(2) {
                let Some(sc) = score(c[0]) else {
                    return err(out, "ERR value is not a valid float");
                };
                pairs.push((sc, c[1]));
            }
            match e.zadd_opts(args[1], &pairs, nx, xx, gt, lt, incr) {
                Ok(Some((added, modified, inc))) => {
                    if added > 0 {
                        wake_waiters(args[1]);
                    }
                    if incr {
                        match inc {
                            Some(sc) => bulk(out, fmt_score(sc).as_bytes()),
                            None => nilx(out, p3),
                        }
                    } else {
                        int(out, if ch { added + modified } else { added });
                    }
                }
                Ok(None) => nilx(out, p3),
                Err(er) => io_err(out, &er),
            }
        }
        b"ZREM" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            match e.zrem(args[1], &args[2..]) {
                Ok(n) => int(out, n as i64),
                Err(er) => io_err(out, &er),
            }
        }
        b"ZINCRBY" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 4 {
                return err(out, "wrong number of arguments");
            }
            let Some(d) = score(args[2]) else {
                return err(out, "ERR value is not a valid float");
            };
            match e.zincr(args[1], d, args[3]) {
                Ok(sc) => {
                    wake_waiters(args[1]);
                    dbl(out, sc, p3)
                }
                Err(er) => io_err(out, &er),
            }
        }
        b"ZRANK" | b"ZREVRANK" => {
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            match e.zrank(args[1], args[2], c == b"ZREVRANK") {
                Ok(Some(r)) => int(out, r),
                Ok(None) => nilx(out, p3),
                Err(er) => io_err(out, &er),
            }
        }
        b"ZCOUNT" => {
            if args.len() < 4 {
                return err(out, "wrong number of arguments");
            }
            let Some((min, _)) = score_bound(args[2]) else {
                return err(out, "ERR min or max is not a float");
            };
            let Some((max, _)) = score_bound(args[3]) else {
                return err(out, "ERR min or max is not a float");
            };
            match e.zcount(args[1], min, max) {
                Ok(n) => int(out, n),
                Err(er) => io_err(out, &er),
            }
        }
        b"ZPOPMIN" | b"ZPOPMAX" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            let count = args.get(2).and_then(|a| atoi(a)).unwrap_or(1);
            // read the edge ranks, then ZREM the chosen members — replicas
            // apply the same ZREM record, so pops agree
            let (start, stop) = if c == b"ZPOPMIN" {
                (0, count as i64 - 1)
            } else {
                (-(count as i64), -1)
            };
            match e.zrange(args[1], start, stop) {
                Ok(items) => {
                    if items.is_empty() {
                        arr(out, 0);
                        return;
                    }
                    let members: Vec<&[u8]> = items.iter().map(|(m, _)| &m[..]).collect();
                    let _ = e.zrem(args[1], &members);
                    arr(out, items.len() * 2);
                    for (m, sc) in items {
                        bulk(out, &m);
                        bulk(out, fmt_score(sc).as_bytes());
                    }
                }
                Err(er) => io_err(out, &er),
            }
        }
        b"ZSCORE" => {
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            match e.zscore(args[1], args[2]) {
                Ok(Some(sc)) => dbl(out, sc, p3),
                Ok(None) => nilx(out, p3),
                Err(er) => io_err(out, &er),
            }
        }
        b"ZCARD" => {
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            match e.zcard(args[1]) {
                Ok(n) => int(out, n),
                Err(er) => io_err(out, &er),
            }
        }
        b"ZRANGE" => {
            if args.len() < 4 {
                return err(out, "wrong number of arguments");
            }
            match zrange_query(e, args[1], args[2], args[3], &args[4..]) {
                Ok((items, withscores)) => write_zitems(out, items, withscores),
                Err(msg) => err(out, msg),
            }
        }
        b"ZREVRANGE" => {
            if args.len() < 4 {
                return err(out, "wrong number of arguments");
            }
            let withscores = args.get(4).map(|a| a.eq_ignore_ascii_case(b"WITHSCORES")).unwrap_or(false);
            match e.zrange(args[1], 0, -1) {
                Ok(mut items) => {
                    items.reverse();
                    let n = items.len() as i64;
                    let norm = |i: i64| if i < 0 { (n + i).max(0) } else { i };
                    let (lo, hi) = (norm(atoi_signed(args[2])), norm(atoi_signed(args[3])).min(n - 1));
                    let items = if lo > hi || n == 0 { Vec::new() } else { items[lo as usize..=(hi as usize)].to_vec() };
                    write_zitems(out, items, withscores)
                }
                Err(er) => io_err(out, &er),
            }
        }
        b"ZRANGEBYSCORE" => {
            if args.len() < 4 {
                return err(out, "wrong number of arguments");
            }
            let Some((min, min_ex)) = score_bound(args[2]) else {
                return err(out, "ERR min or max is not a float");
            };
            let Some((max, max_ex)) = score_bound(args[3]) else {
                return err(out, "ERR min or max is not a float");
            };
            let withscores = args.get(4).map(|a| a.eq_ignore_ascii_case(b"WITHSCORES")).unwrap_or(false);
            match e.zrangebyscore(args[1], min, max) {
                Ok(items) => {
                    let items: Vec<_> = items
                        .into_iter()
                        .filter(|(_, sc)| !(min_ex && *sc == min) && !(max_ex && *sc == max))
                        .collect();
                    write_zitems(out, items, withscores)
                }
                Err(er) => io_err(out, &er),
            }
        }
        b"ZREVRANGEBYSCORE" => {
            if args.len() < 4 {
                return err(out, "wrong number of arguments");
            }
            let Some((max, max_ex)) = score_bound(args[2]) else {
                return err(out, "ERR min or max is not a float");
            };
            let Some((min, min_ex)) = score_bound(args[3]) else {
                return err(out, "ERR min or max is not a float");
            };
            let withscores = args
                .iter()
                .any(|a| a.eq_ignore_ascii_case(b"WITHSCORES"));
            match e.zrevrangebyscore(args[1], min, !min_ex, max, !max_ex) {
                Ok(items) => write_zitems(out, items, withscores),
                Err(er) => io_err(out, &er),
            }
        }
        b"ZRANGEBYLEX" | b"ZREVRANGEBYLEX" => {
            if args.len() < 4 {
                return err(out, "wrong number of arguments");
            }
            let rev = c == b"ZREVRANGEBYLEX";
            let (Some(lo), Some(hi)) = (
                satisfy_core::LexBound::parse(args[if rev { 3 } else { 2 }]),
                satisfy_core::LexBound::parse(args[if rev { 2 } else { 3 }]),
            ) else {
                return err(out, "ERR min or max not valid string range item");
            };
            let (mut off, mut cnt) = (0i64, -1i64);
            if let Some(p) = args.iter().position(|a| a.eq_ignore_ascii_case(b"LIMIT")) {
                if args.len() < p + 3 {
                    return err(out, "syntax error");
                }
                off = atoi_signed(args[p + 1]);
                cnt = atoi_signed(args[p + 2]);
            }
            match e.zrangebylex(args[1], &lo, &hi, rev, off, cnt) {
                Ok(ms) => {
                    arr(out, ms.len());
                    for m in ms {
                        bulk(out, &m);
                    }
                }
                Err(er) => io_err(out, &er),
            }
        }
        b"ZLEXCOUNT" => {
            if args.len() < 4 {
                return err(out, "wrong number of arguments");
            }
            let (Some(lo), Some(hi)) = (
                satisfy_core::LexBound::parse(args[2]),
                satisfy_core::LexBound::parse(args[3]),
            ) else {
                return err(out, "ERR min or max not valid string range item");
            };
            match e.zlexcount(args[1], &lo, &hi) {
                Ok(n) => int(out, n),
                Err(er) => io_err(out, &er),
            }
        }
        b"ZREMRANGEBYRANK" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 4 {
                return err(out, "wrong number of arguments");
            }
            match e.zremrangebyrank(args[1], atoi_signed(args[2]), atoi_signed(args[3])) {
                Ok(n) => int(out, n as i64),
                Err(er) => io_err(out, &er),
            }
        }
        b"ZREMRANGEBYSCORE" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 4 {
                return err(out, "wrong number of arguments");
            }
            let Some((min, min_ex)) = score_bound(args[2]) else {
                return err(out, "ERR min or max is not a float");
            };
            let Some((max, max_ex)) = score_bound(args[3]) else {
                return err(out, "ERR min or max is not a float");
            };
            match e.zremrangebyscore(args[1], min, !min_ex, max, !max_ex) {
                Ok(n) => int(out, n as i64),
                Err(er) => io_err(out, &er),
            }
        }
        b"ZREMRANGEBYLEX" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 4 {
                return err(out, "wrong number of arguments");
            }
            let (Some(lo), Some(hi)) = (
                satisfy_core::LexBound::parse(args[2]),
                satisfy_core::LexBound::parse(args[3]),
            ) else {
                return err(out, "ERR min or max not valid string range item");
            };
            match e.zremrangebylex(args[1], &lo, &hi) {
                Ok(n) => int(out, n as i64),
                Err(er) => io_err(out, &er),
            }
        }
        b"ZMSCORE" => {
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            match e.zmscore(args[1], &args[2..]) {
                Ok(vs) => {
                    arr(out, vs.len());
                    for v in vs {
                        match v {
                            Some(sc) => dbl(out, sc, p3),
                            None => nilx(out, p3),
                        }
                    }
                }
                Err(er) => io_err(out, &er),
            }
        }
        b"ZRANDMEMBER" => {
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            let count = args.get(2).map(|a| atoi_signed(a));
            let withscores = args
                .iter()
                .any(|a| a.eq_ignore_ascii_case(b"WITHSCORES"));
            match e.zrandmember(args[1], count.unwrap_or(1)) {
                Ok(items) => {
                    if args.len() < 3 && !withscores {
                        if let Some((m, _)) = items.into_iter().next() {
                            bulk(out, &m);
                        } else {
                            nilx(out, p3);
                        }
                    } else {
                        write_zitems(out, items, withscores)
                    }
                }
                Err(er) => io_err(out, &er),
            }
        }
        b"ZUNION" | b"ZINTER" | b"ZDIFF" => {
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            let nk = atoi(args[1]).unwrap_or(0);
            if args.len() < 2 + nk || nk == 0 {
                return err(out, "wrong number of arguments");
            }
            let keys = &args[2..2 + nk];
            let rest = &args[2 + nk..];
            let (mut weights, mut agg, mut withscores) = (Vec::new(), satisfy_core::ZAgg::Sum, false);
            let mut i = 0;
            while i < rest.len() {
                if rest[i].eq_ignore_ascii_case(b"WEIGHTS") && i + 1 + nk <= rest.len() {
                    weights = rest[i + 1..i + 1 + nk]
                        .iter()
                        .map(|a| score(a).unwrap_or(1.0))
                        .collect();
                    i += 1 + nk;
                } else if rest[i].eq_ignore_ascii_case(b"AGGREGATE") && i + 1 < rest.len() {
                    agg = match rest[i + 1] {
                        b"MIN" | b"min" => satisfy_core::ZAgg::Min,
                        b"MAX" | b"max" => satisfy_core::ZAgg::Max,
                        _ => satisfy_core::ZAgg::Sum,
                    };
                    i += 2;
                } else if rest[i].eq_ignore_ascii_case(b"WITHSCORES") {
                    withscores = true;
                    i += 1;
                } else {
                    return err(out, "syntax error");
                }
            }
            let kind = match c {
                b"ZINTER" => 1,
                b"ZDIFF" => 2,
                _ => 0,
            };
            match e.zalgebra(kind, keys, &weights, agg) {
                Ok(items) => write_zitems(out, items, withscores),
                Err(er) => io_err(out, &er),
            }
        }
        b"ZUNIONSTORE" | b"ZINTERSTORE" | b"ZDIFFSTORE" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 4 {
                return err(out, "wrong number of arguments");
            }
            let nk = atoi(args[2]).unwrap_or(0);
            if args.len() < 3 + nk || nk == 0 {
                return err(out, "wrong number of arguments");
            }
            let keys = &args[3..3 + nk];
            let rest = &args[3 + nk..];
            let (mut weights, mut agg) = (Vec::new(), satisfy_core::ZAgg::Sum);
            let mut i = 0;
            while i < rest.len() {
                if rest[i].eq_ignore_ascii_case(b"WEIGHTS") && i + 1 + nk <= rest.len() {
                    weights = rest[i + 1..i + 1 + nk]
                        .iter()
                        .map(|a| score(a).unwrap_or(1.0))
                        .collect();
                    i += 1 + nk;
                } else if rest[i].eq_ignore_ascii_case(b"AGGREGATE") && i + 1 < rest.len() {
                    agg = match rest[i + 1] {
                        b"MIN" | b"min" => satisfy_core::ZAgg::Min,
                        b"MAX" | b"max" => satisfy_core::ZAgg::Max,
                        _ => satisfy_core::ZAgg::Sum,
                    };
                    i += 2;
                } else {
                    return err(out, "syntax error");
                }
            }
            let kind = match c {
                b"ZINTERSTORE" => 1,
                b"ZDIFFSTORE" => 2,
                _ => 0,
            };
            match e.zalgebra_store(kind, args[1], keys, &weights, agg) {
                Ok(n) => int(out, n as i64),
                Err(er) => io_err(out, &er),
            }
        }
        b"LTRIM" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 4 {
                return err(out, "wrong number of arguments");
            }
            match e.ltrim(args[1], atoi_signed(args[2]), atoi_signed(args[3])) {
                Ok(()) => out.extend_from_slice(b"+OK\r\n"),
                Err(er) => io_err(out, &er),
            }
        }
        b"LREM" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 4 {
                return err(out, "wrong number of arguments");
            }
            match e.lrem(args[1], atoi_signed(args[2]), args[3]) {
                Ok(n) => int(out, n),
                Err(er) => io_err(out, &er),
            }
        }
        b"LPOS" => {
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            let (mut rank, mut count, mut max) = (1i64, 1usize, 0usize);
            let mut i = 3;
            while i + 1 < args.len() {
                if args[i].eq_ignore_ascii_case(b"RANK") {
                    rank = atoi_signed(args[i + 1]);
                } else if args[i].eq_ignore_ascii_case(b"COUNT") {
                    count = atoi(args[i + 1]).unwrap_or(0);
                } else if args[i].eq_ignore_ascii_case(b"MAXLEN") {
                    max = atoi(args[i + 1]).unwrap_or(0);
                } else {
                    return err(out, "syntax error");
                }
                i += 2;
            }
            match e.lpos(args[1], args[2], rank, count, max) {
                Ok(vs) => {
                    if count <= 1 && args.len() == 3 {
                        if let Some(v) = vs.into_iter().next() {
                            int(out, v)
                        } else {
                            nilx(out, p3)
                        }
                    } else {
                        arr(out, vs.len());
                        for v in vs {
                            int(out, v);
                        }
                    }
                }
                Err(er) => io_err(out, &er),
            }
        }
        b"LPUSHX" | b"RPUSHX" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            match e.lpushx(args[1], &args[2..], c == b"LPUSHX") {
                Ok(n) => {
                    int(out, n as i64);
                    wake_waiters(args[1]);
                }
                Err(er) => io_err(out, &er),
            }
        }
        b"LMOVE" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 5 {
                return err(out, "wrong number of arguments");
            }
            let (Some(ls), Some(ld)) = (
                dir_flag(args[3]),
                dir_flag(args[4]),
            ) else {
                return err(out, "syntax error");
            };
            match e.lmove(args[1], args[2], ls, ld) {
                Ok(Some(v)) => {
                    bulk(out, &v);
                    wake_waiters(args[2]);
                }
                Ok(None) => nilx(out, p3),
                Err(er) => io_err(out, &er),
            }
        }
        b"BLMOVE" => {
            if write_blocked(out) {
                return;
            }
            if args.len() != 6 {
                return err(out, "wrong number of arguments");
            }
            let (Some(ls), Some(ld)) = (dir_flag(args[3]), dir_flag(args[4])) else {
                return err(out, "syntax error");
            };
            let Some(timeout) = parse_f64(args[5]) else {
                return err(out, "ERR timeout is not a float or out of range");
            };
            if timeout < 0.0 {
                return err(out, "ERR timeout is negative");
            }
            match e.lmove(args[1], args[2], ls, ld) {
                Ok(Some(v)) => {
                    bulk(out, &v);
                    wake_waiters(args[2]);
                    return;
                }
                Ok(None) => {}
                Err(er) => return io_err(out, &er),
            }
            let deadline_ms = if timeout == 0.0 {
                u64::MAX
            } else {
                satisfy_core::now_ms() + (timeout * 1000.0) as u64
            };
            register_waiter(
                &[args[1]],
                Arc::new(Waiter {
                    w: widx,
                    token,
                    deadline_ms,
                    timeout_reply: if p3 { b"_\r\n" } else { b"$-1\r\n" },
                    kind: WaitKind::LMove {
                        src: args[1].to_vec(),
                        dst: args[2].to_vec(),
                        ls,
                        ld,
                    },
                }),
            );
        }
        b"RPOPLPUSH" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            match e.lmove(args[1], args[2], false, true) {
                Ok(Some(v)) => {
                    bulk(out, &v);
                    wake_waiters(args[2]);
                }
                Ok(None) => nilx(out, p3),
                Err(er) => io_err(out, &er),
            }
        }
        b"HMGET" => {
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            match e.hmget(args[1], &args[2..]) {
                Ok(vs) => {
                    arr(out, vs.len());
                    for v in vs {
                        match v {
                            Some(b) => bulk(out, &b),
                            None => nilx(out, p3),
                        }
                    }
                }
                Err(er) => io_err(out, &er),
            }
        }
        b"HSETNX" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 4 {
                return err(out, "wrong number of arguments");
            }
            match e.hsetnx(args[1], args[2], args[3]) {
                Ok(b) => int(out, b as i64),
                Err(er) => io_err(out, &er),
            }
        }
        b"HINCRBY" | b"HINCRBYFLOAT" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 4 {
                return err(out, "wrong number of arguments");
            }
            let float = c == b"HINCRBYFLOAT";
            let delta = std::str::from_utf8(args[3]).unwrap_or("0");
            match e.hincr(args[1], args[2], delta, float) {
                Ok(v) => {
                    if float {
                        dblb(out, &v, p3)
                    } else {
                        int(out, atoi_signed(&v))
                    }
                }
                Err(er) => io_err(out, &er),
            }
        }
        b"GETBIT" => {
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            let off = atoi(args[2]).unwrap_or(0) as u64;
            match e.getbit(args[1], off) {
                Ok(b) => int(out, b as i64),
                Err(er) => io_err(out, &er),
            }
        }
        b"SETBIT" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 4 {
                return err(out, "wrong number of arguments");
            }
            let off = atoi(args[2]).unwrap_or(0) as u64;
            let bit = atoi(args[3]).unwrap_or(0) as u8;
            match e.setbit(args[1], off, bit) {
                Ok(b) => int(out, b as i64),
                Err(er) => io_err(out, &er),
            }
        }
        b"BITCOUNT" => {
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            let range = if args.len() >= 4 {
                let bit = args.get(4).map(|a| a.eq_ignore_ascii_case(b"BIT")).unwrap_or(false);
                Some((atoi_signed(args[2]), atoi_signed(args[3]), bit))
            } else {
                None
            };
            match e.bitcount(args[1], range) {
                Ok(n) => int(out, n),
                Err(er) => io_err(out, &er),
            }
        }
        b"BITPOS" => {
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            let bit = atoi(args[2]).unwrap_or(0) as u8;
            let range = if args.len() >= 4 {
                let e_ = args.get(4).and_then(|a| atoi_signed_opt(a)).unwrap_or(-1);
                let bu = args.get(5).map(|a| a.eq_ignore_ascii_case(b"BIT")).unwrap_or(false);
                Some((atoi_signed(args[3]), e_, bu))
            } else {
                None
            };
            match e.bitpos(args[1], bit, range) {
                Ok(n) => int(out, n),
                Err(er) => io_err(out, &er),
            }
        }
        b"RANDOMKEY" => match e.randomkey() {
            Some(k) => bulk(out, &k),
            None => nilx(out, p3),
        },
        b"TOUCH" => {
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            int(out, e.touch_keys(&args[1..]));
        }
        b"EXPIRETIME" | b"PEXPIRETIME" => {
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            let t = e.expire_time(args[1]);
            if c == b"EXPIRETIME" && t > 0 {
                int(out, t / 1000)
            } else {
                int(out, t)
            }
        }
        b"MOVE" | b"SWAPDB" => err(out, "ERR satisfy is single-db (no MOVE/SWAPDB)"),
        // ---- pub/sub
        b"SUBSCRIBE" | b"PSUBSCRIBE" => {
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            let pat = c == b"PSUBSCRIBE";
            for name in &args[1..] {
                let already = subs.iter().any(|(n, p)| *p == pat && n == *name);
                if !already {
                    subs.push((name.to_vec(), pat));
                    sub_map(pat)
                        .lock()
                        .unwrap()
                        .entry(name.to_vec())
                        .or_default()
                        .push((widx, token));
                }
                arr(out, 3);
                bulk(out, if pat { b"psubscribe" } else { b"subscribe" });
                bulk(out, name);
                int(out, subs.len() as i64);
            }
        }
        b"UNSUBSCRIBE" | b"PUNSUBSCRIBE" => {
            let pat = c == b"PUNSUBSCRIBE";
            let names: Vec<Vec<u8>> = if args.len() > 1 {
                args[1..].iter().map(|a| a.to_vec()).collect()
            } else {
                subs.iter()
                    .filter(|(_, p)| *p == pat)
                    .map(|(n, _)| n.clone())
                    .collect()
            };
            if names.is_empty() {
                arr(out, 3);
                bulk(out, if pat { b"punsubscribe" } else { b"unsubscribe" });
                nilx(out, p3);
                int(out, subs.len() as i64);
            }
            for name in names {
                subs.retain(|(n, p)| !(*p == pat && *n == name));
                if let Some(v) = sub_map(pat).lock().unwrap().get_mut(&name) {
                    v.retain(|s| *s != (widx, token));
                }
                arr(out, 3);
                bulk(out, if pat { b"punsubscribe" } else { b"unsubscribe" });
                bulk(out, &name);
                int(out, subs.len() as i64);
            }
        }
        b"PUBLISH" => {
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            let n = pubsub_publish(args[1], args[2]);
            int(out, n as i64);
        }
        b"PUBSUB" => {
            let sub = args.get(1).map(|a| &a[..]).unwrap_or(b"");
            if sub.eq_ignore_ascii_case(b"CHANNELS") {
                let pat = args.get(2).map(|a| &a[..]);
                let m = sub_map(false).lock().unwrap();
                let chans: Vec<&Vec<u8>> = m
                    .iter()
                    .filter(|(_, v)| !v.is_empty())
                    .map(|(k, _)| k)
                    .filter(|k| pat.map(|p| satisfy_core::glob_match(p, k)).unwrap_or(true))
                    .collect();
                arr(out, chans.len());
                for ch in chans {
                    bulk(out, ch);
                }
            } else if sub.eq_ignore_ascii_case(b"NUMSUB") {
                let m = sub_map(false).lock().unwrap();
                arr(out, (args.len() - 2) * 2);
                for name in &args[2..] {
                    bulk(out, name);
                    int(out, m.get(*name).map(|v| v.len()).unwrap_or(0) as i64);
                }
            } else if sub.eq_ignore_ascii_case(b"NUMPAT") {
                int(out, sub_map(true).lock().unwrap().len() as i64);
            } else {
                err(out, "ERR Unknown PUBSUB subcommand");
            }
        }
        // ---- streams
        b"XADD" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 5 {
                return err(out, "wrong number of arguments");
            }
            let (mut nomk, mut maxlen) = (false, None);
            let mut i = 2;
            while i < args.len() {
                if args[i].eq_ignore_ascii_case(b"NOMKSTREAM") {
                    nomk = true;
                    i += 1;
                } else if args[i].eq_ignore_ascii_case(b"MAXLEN") {
                    i += 1;
                    if i < args.len() && (args[i] == b"=" || args[i] == b"~") {
                        i += 1;
                    }
                    if i >= args.len() {
                        return err(out, "syntax error");
                    }
                    maxlen = atoi(args[i]);
                    i += 1;
                } else {
                    break;
                }
            }
            let Some(id) = parse_stream_id(args.get(i).copied().unwrap_or(b""), true) else {
                return err(out, "ERR Invalid stream ID specified as stream command argument");
            };
            i += 1;
            if i >= args.len() || (args.len() - i) % 2 != 0 {
                return err(out, "wrong number of arguments");
            }
            let pairs: Vec<(Box<[u8]>, Box<[u8]>)> = args[i..]
                .chunks(2)
                .map(|p| (p[0].into(), p[1].into()))
                .collect();
            match e.xadd(args[1], id, &pairs, nomk, maxlen) {
                Ok(Ok((ms, seq))) => {
                    bulk(out, fmt_id(ms, seq).as_bytes());
                    wake_waiters(args[1]);
                }
                Ok(Err(None)) => nilx(out, p3),
                Ok(Err(Some(m))) => err(out, m),
                Err(er) => io_err(out, &er),
            }
        }
        b"XLEN" => {
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            match e.xlen(args[1]) {
                Ok(n) => int(out, n as i64),
                Err(er) => io_err(out, &er),
            }
        }
        b"XDEL" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            let mut ids = Vec::with_capacity(args.len() - 2);
            for a in &args[2..] {
                match parse_stream_id(a, true) {
                    Some(satisfy_core::XId::Seq(ms, seq)) => ids.push((ms, seq)),
                    _ => {
                        return err(
                            out,
                            "ERR Invalid stream ID specified as stream command argument",
                        )
                    }
                }
            }
            match e.xdel(args[1], &ids) {
                Ok(n) => int(out, n),
                Err(er) => io_err(out, &er),
            }
        }
        b"XTRIM" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 4 || !args[2].eq_ignore_ascii_case(b"MAXLEN") {
                return err(out, "syntax error");
            }
            let mut i = 3;
            if args[i] == b"=" || args[i] == b"~" {
                i += 1;
            }
            let Some(max) = args.get(i).and_then(|a| atoi(a)) else {
                return err(out, "syntax error");
            };
            match e.xtrim(args[1], max) {
                Ok(n) => int(out, n),
                Err(er) => io_err(out, &er),
            }
        }
        b"XRANGE" | b"XREVRANGE" => {
            if args.len() < 4 {
                return err(out, "wrong number of arguments");
            }
            let rev = c == b"XREVRANGE";
            let (a, b2) = if rev { (args[3], args[2]) } else { (args[2], args[3]) };
            let Some(lo) = parse_range_id(a, false) else {
                return err(out, "ERR Invalid stream ID specified as stream command argument");
            };
            let Some(hi) = parse_range_id(b2, true) else {
                return err(out, "ERR Invalid stream ID specified as stream command argument");
            };
            let mut count = 0usize;
            if let Some(p) = args.iter().position(|x| x.eq_ignore_ascii_case(b"COUNT")) {
                count = args.get(p + 1).and_then(|a| atoi(a)).unwrap_or(0);
            }
            match e.xrange(args[1], lo, hi, count, rev) {
                Ok(items) => write_xentries(out, &items),
                Err(er) => io_err(out, &er),
            }
        }
        b"XREAD" => {
            let mut count = 0usize;
            let mut block_ms: Option<u64> = None;
            let mut i = 1;
            while i < args.len() {
                if args[i].eq_ignore_ascii_case(b"COUNT") && i + 1 < args.len() {
                    count = atoi(args[i + 1]).unwrap_or(0);
                    i += 2;
                } else if args[i].eq_ignore_ascii_case(b"BLOCK") && i + 1 < args.len() {
                    let Some(ms) = atoi_u64(args[i + 1]) else {
                        return err(out, "ERR timeout is not an integer or out of range");
                    };
                    block_ms = Some(ms);
                    i += 2;
                } else {
                    break;
                }
            }
            if i >= args.len() || !args[i].eq_ignore_ascii_case(b"STREAMS") {
                return err(out, "syntax error");
            }
            let rest = &args[i + 1..];
            if rest.is_empty() || rest.len() % 2 != 0 {
                return err(out, "wrong number of arguments");
            }
            let n = rest.len() / 2;
            let mut specs = Vec::with_capacity(n);
            for j in 0..n {
                let (key, idb) = (rest[j], rest[n + j]);
                let id = if idb == b"$" {
                    match e.xlast_id(key) {
                        Ok(id) => id,
                        Err(er) => return io_err(out, &er),
                    }
                } else {
                    match parse_stream_id(idb, true) {
                        Some(satisfy_core::XId::Seq(ms, seq)) => (ms, seq),
                        _ => {
                            return err(
                                out,
                                "ERR Invalid stream ID specified as stream command argument",
                            )
                        }
                    }
                };
                specs.push((key, id));
            }
            match e.xread(&specs, count) {
                Ok(streams) => {
                    if streams.is_empty() {
                        if let Some(ms) = block_ms {
                            let deadline_ms = if ms == 0 {
                                u64::MAX
                            } else {
                                satisfy_core::now_ms() + ms
                            };
                            register_waiter(
                                &specs.iter().map(|(k, _)| &k[..]).collect::<Vec<_>>(),
                                Arc::new(Waiter {
                                    w: widx,
                                    token,
                                    deadline_ms,
                                    timeout_reply: if p3 { b"_\r\n" } else { b"*-1\r\n" },
                                    kind: WaitKind::XRead {
                                        specs: specs
                                            .iter()
                                            .map(|(k, id)| (k.to_vec(), *id))
                                            .collect(),
                                        count,
                                    },
                                }),
                            );
                        } else {
                            out.extend_from_slice(if p3 {
                                b"_\r\n" as &[u8]
                            } else {
                                b"*-1\r\n"
                            });
                        }
                        return;
                    }
                    arr(out, streams.len());
                    for (k, items) in streams {
                        arr(out, 2);
                        bulk(out, &k);
                        write_xentries(out, &items);
                    }
                }
                Err(er) => io_err(out, &er),
            }
        }
        b"XGROUP" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            let sub = args[1];
            if sub.eq_ignore_ascii_case(b"CREATE") {
                if args.len() < 5 {
                    return err(out, "syntax error");
                }
                let start = if args[4] == b"$" {
                    match e.xlast_id(args[2]) {
                        Ok(id) => id,
                        Err(er) => return io_err(out, &er),
                    }
                } else {
                    match parse_stream_id(args[4], true) {
                        Some(satisfy_core::XId::Seq(ms, seq)) => (ms, seq),
                        _ => {
                            return err(
                                out,
                                "ERR Invalid stream ID specified as stream command argument",
                            )
                        }
                    }
                };
                let mkstream = args[5..]
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(b"MKSTREAM"));
                match e.xgroup_create(args[2], args[3], start, mkstream) {
                    Ok(Ok(())) => out.extend_from_slice(b"+OK\r\n"),
                    Ok(Err(m)) => err(out, m),
                    Err(er) => io_err(out, &er),
                }
            } else if sub.eq_ignore_ascii_case(b"DESTROY") {
                if args.len() < 4 {
                    return err(out, "syntax error");
                }
                match e.xgroup_destroy(args[2], args[3]) {
                    Ok(n) => int(out, if n > 0 { 1 } else { 0 }),
                    Err(er) => io_err(out, &er),
                }
            } else if sub.eq_ignore_ascii_case(b"CREATECONSUMER")
                || sub.eq_ignore_ascii_case(b"DELCONSUMER")
            {
                if args.len() < 5 {
                    return err(out, "syntax error");
                }
                let del = sub.eq_ignore_ascii_case(b"DELCONSUMER");
                match e.xgroup_consumer(args[2], args[3], args[4], del) {
                    Ok(n) => int(out, n),
                    Err(er) => io_err(out, &er),
                }
            } else if sub.eq_ignore_ascii_case(b"SETID") {
                if args.len() < 5 {
                    return err(out, "syntax error");
                }
                let id = if args[4] == b"$" {
                    match e.xlast_id(args[2]) {
                        Ok(id) => id,
                        Err(er) => return io_err(out, &er),
                    }
                } else {
                    match parse_stream_id(args[4], true) {
                        Some(satisfy_core::XId::Seq(ms, seq)) => (ms, seq),
                        _ => {
                            return err(
                                out,
                                "ERR Invalid stream ID specified as stream command argument",
                            )
                        }
                    }
                };
                match e.xgroup_setid(args[2], args[3], id) {
                    Ok(_) => out.extend_from_slice(b"+OK\r\n"),
                    Err(er) => io_err(out, &er),
                }
            } else {
                err(
                    out,
                    "ERR Unknown XGROUP subcommand or wrong number of arguments",
                );
            }
        }
        b"XREADGROUP" => {
            if args.len() < 4 || !args[1].eq_ignore_ascii_case(b"GROUP") {
                return err(out, "syntax error");
            }
            let (group, consumer) = (args[2], args[3]);
            let (mut count, mut block_ms, mut noack) = (0usize, None, false);
            let mut i = 4;
            while i < args.len() {
                if args[i].eq_ignore_ascii_case(b"COUNT") && i + 1 < args.len() {
                    count = atoi(args[i + 1]).unwrap_or(0);
                    i += 2;
                } else if args[i].eq_ignore_ascii_case(b"BLOCK") && i + 1 < args.len() {
                    let Some(ms) = atoi_u64(args[i + 1]) else {
                        return err(out, "ERR timeout is not an integer or out of range");
                    };
                    block_ms = Some(ms);
                    i += 2;
                } else if args[i].eq_ignore_ascii_case(b"NOACK") {
                    noack = true;
                    i += 1;
                } else {
                    break;
                }
            }
            if i >= args.len() || !args[i].eq_ignore_ascii_case(b"STREAMS") {
                return err(out, "syntax error");
            }
            let rest = &args[i + 1..];
            if rest.is_empty() || rest.len() % 2 != 0 {
                return err(out, "wrong number of arguments");
            }
            let n = rest.len() / 2;
            let mut specs: Vec<(&[u8], Option<(u64, u64)>)> = Vec::with_capacity(n);
            let mut any_new = false;
            for j in 0..n {
                let (key, idb) = (rest[j], rest[n + j]);
                if idb == b">" {
                    any_new = true;
                    specs.push((key, None));
                } else {
                    match parse_stream_id(idb, true) {
                        Some(satisfy_core::XId::Seq(ms, seq)) => {
                            specs.push((key, Some((ms, seq))))
                        }
                        _ => {
                            return err(
                                out,
                                "ERR Invalid stream ID specified as stream command argument",
                            )
                        }
                    }
                }
            }
            if write_blocked(out) {
                return;
            }
            let mut got: Vec<(&[u8], Vec<(u64, u64, Vec<(Box<[u8]>, Box<[u8]>)>)>)> =
                Vec::new();
            for (key, after) in &specs {
                match e.xreadgroup(key, group, consumer, *after, count, noack) {
                    Ok(Ok(items)) if !items.is_empty() => got.push((key, items)),
                    Ok(Ok(_)) => {}
                    Ok(Err(m)) => return err(out, m),
                    Err(er) => return io_err(out, &er),
                }
            }
            if got.is_empty() {
                if block_ms.is_some() && any_new {
                    let keys: Vec<Vec<u8>> = specs
                        .iter()
                        .filter(|(_, a)| a.is_none())
                        .map(|(k, _)| k.to_vec())
                        .collect();
                    let deadline_ms = if block_ms == Some(0) {
                        u64::MAX
                    } else {
                        satisfy_core::now_ms() + block_ms.unwrap()
                    };
                    let refs: Vec<&[u8]> = keys.iter().map(|k| &k[..]).collect();
                    register_waiter(
                        &refs,
                        Arc::new(Waiter {
                            w: widx,
                            token,
                            deadline_ms,
                            timeout_reply: if p3 { b"_\r\n" } else { b"*-1\r\n" },
                            kind: WaitKind::XReadGroup {
                                group: group.to_vec(),
                                consumer: consumer.to_vec(),
                                keys: keys.clone(),
                                count,
                                noack,
                            },
                        }),
                    );
                } else {
                    out.extend_from_slice(if p3 {
                        b"_\r\n" as &[u8]
                    } else {
                        b"*-1\r\n"
                    });
                }
                return;
            }
            arr(out, got.len());
            for (k, items) in got {
                arr(out, 2);
                bulk(out, k);
                write_xentries(out, &items);
            }
        }
        b"XACK" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 4 {
                return err(out, "wrong number of arguments");
            }
            let mut ids = Vec::with_capacity(args.len() - 3);
            for a in &args[3..] {
                match parse_stream_id(a, true) {
                    Some(satisfy_core::XId::Seq(ms, seq)) => ids.push((ms, seq)),
                    _ => {
                        return err(
                            out,
                            "ERR Invalid stream ID specified as stream command argument",
                        )
                    }
                }
            }
            match e.xack(args[1], args[2], &ids) {
                Ok(n) => int(out, n),
                Err(er) => io_err(out, &er),
            }
        }
        b"XPENDING" => {
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            if args.len() == 3 {
                match e.xpending(args[1], args[2]) {
                    Ok(Some((total, lo, hi, cons))) => {
                        if total == 0 {
                            arr(out, 4);
                            int(out, 0);
                            nilx(out, p3);
                            nilx(out, p3);
                            nilx(out, p3);
                            return;
                        }
                        arr(out, 4);
                        int(out, total as i64);
                        bulk(out, fmt_id(lo.0, lo.1).as_bytes());
                        bulk(out, fmt_id(hi.0, hi.1).as_bytes());
                        arr(out, cons.len());
                        for (n, c) in cons {
                            arr(out, 2);
                            bulk(out, &n);
                            bulk(out, c.to_string().as_bytes());
                        }
                    }
                    Ok(None) => err(out, "NOGROUP No such key or consumer group"),
                    Err(er) => io_err(out, &er),
                }
            } else {
                let mut i = 3;
                let mut idle = 0u64;
                if i < args.len() && args[i].eq_ignore_ascii_case(b"IDLE") {
                    i += 1;
                    idle = args.get(i).and_then(|a| atoi_u64(a)).unwrap_or(0);
                    i += 1;
                }
                if i + 3 > args.len() {
                    return err(out, "syntax error");
                }
                let Some(lo) = args.get(i).and_then(|a| parse_range_id(a, false)) else {
                    return err(out, "ERR Invalid stream ID specified as stream command argument");
                };
                let Some(hi) = args.get(i + 1).and_then(|a| parse_range_id(a, true)) else {
                    return err(out, "ERR Invalid stream ID specified as stream command argument");
                };
                let cnt = args.get(i + 2).and_then(|a| atoi(a)).unwrap_or(0);
                let consumer = args.get(i + 3).copied();
                match e.xpending_range(args[1], args[2], lo, hi, cnt, consumer) {
                    Ok(rows) => {
                        let rows: Vec<_> = rows
                            .into_iter()
                            .filter(|(_, _, _, idle_ms, _)| *idle_ms >= idle)
                            .collect();
                        arr(out, rows.len());
                        for (ms, seq, cname, idle_ms, deliv) in rows {
                            arr(out, 4);
                            bulk(out, fmt_id(ms, seq).as_bytes());
                            bulk(out, &cname);
                            int(out, idle_ms as i64);
                            int(out, deliv as i64);
                        }
                    }
                    Err(er) => io_err(out, &er),
                }
            }
        }
        b"XCLAIM" | b"XAUTOCLAIM" => {
            if write_blocked(out) {
                return;
            }
            let auto = c == b"XAUTOCLAIM";
            if args.len() < 5 {
                return err(out, "wrong number of arguments");
            }
            let Some(min_idle) = atoi_u64(args[4]) else {
                return err(out, "ERR Invalid min-idle-time argument");
            };
            let (ids, force, justid): (Vec<(u64, u64)>, bool, bool) = if auto {
                let Some(start) = args.get(5).and_then(|a| parse_range_id(a, false)) else {
                    return err(
                        out,
                        "ERR Invalid stream ID specified as stream command argument",
                    )
                };
                let mut cnt = 0usize;
                let mut justid = false;
                let mut j = 6;
                while j < args.len() {
                    if args[j].eq_ignore_ascii_case(b"COUNT") && j + 1 < args.len() {
                        cnt = atoi(args[j + 1]).unwrap_or(0);
                        j += 2;
                    } else if args[j].eq_ignore_ascii_case(b"JUSTID") {
                        justid = true;
                        j += 1;
                    } else {
                        j += 1;
                    }
                }
                match e.xpending_range(args[1], args[2], start, (u64::MAX, u64::MAX), cnt, None)
                {
                    Ok(rows) => (
                        rows.iter()
                            .filter(|(_, _, _, idle, _)| *idle >= min_idle)
                            .map(|(ms, seq, _, _, _)| (*ms, *seq))
                            .collect(),
                        true,
                        justid,
                    ),
                    Err(er) => return io_err(out, &er),
                }
            } else {
                let mut ids = Vec::new();
                let mut force = false;
                let mut justid = false;
                let mut j = 5;
                while j < args.len() {
                    let a = args[j];
                    if a.eq_ignore_ascii_case(b"FORCE") {
                        force = true;
                    } else if a.eq_ignore_ascii_case(b"JUSTID") {
                        justid = true;
                    } else if a.eq_ignore_ascii_case(b"IDLE")
                        || a.eq_ignore_ascii_case(b"TIME")
                        || a.eq_ignore_ascii_case(b"RETRYCOUNT")
                    {
                        j += 1;
                    } else {
                        match parse_stream_id(a, true) {
                            Some(satisfy_core::XId::Seq(ms, seq)) => ids.push((ms, seq)),
                            _ => {
                                return err(
                                    out,
                                    "ERR Invalid stream ID specified as stream command argument",
                                )
                            }
                        }
                    }
                    j += 1;
                }
                (ids, force, justid)
            };
            match e.xclaim(args[1], args[2], args[3], min_idle, &ids, force) {
                Ok(Ok(items)) => {
                    if auto {
                        arr(out, 3);
                        bulk(out, b"0-0");
                    }
                    if justid {
                        arr(out, items.len());
                        for (ms, seq, _) in &items {
                            bulk(out, fmt_id(*ms, *seq).as_bytes());
                        }
                    } else {
                        write_xentries(out, &items);
                    }
                    if auto {
                        arr(out, 0);
                    }
                }
                Ok(Err(m)) => err(out, m),
                Err(er) => io_err(out, &er),
            }
        }
        b"XINFO" => {
            if args.len() >= 3 && args[1].eq_ignore_ascii_case(b"STREAM") {
                match e.xinfo_stream(args[2]) {
                    Ok(Some((len, first, last, ngroups))) => {
                        arr(out, 14);
                        bulk(out, b"length");
                        int(out, len as i64);
                        bulk(out, b"radix-tree-keys");
                        int(out, 1);
                        bulk(out, b"radix-tree-nodes");
                        int(out, 2);
                        bulk(out, b"last-generated-id");
                        bulk(out, fmt_id(last.0, last.1).as_bytes());
                        bulk(out, b"first-entry");
                        if len == 0 {
                            nilx(out, p3);
                        } else {
                            let items = match e.xrange(args[2], first, first, 1, false) {
                                Ok(v) => v,
                                Err(er) => return io_err(out, &er),
                            };
                            write_xentries(out, &items);
                        }
                        bulk(out, b"last-entry");
                        if len == 0 {
                            nilx(out, p3);
                        } else {
                            let items = match e.xrange(args[2], (0, 0), (u64::MAX, u64::MAX), 1, true) {
                                Ok(v) => v,
                                Err(er) => return io_err(out, &er),
                            };
                            write_xentries(out, &items);
                        }
                        bulk(out, b"groups");
                        int(out, ngroups as i64);
                    }
                    Ok(None) => nilx(out, p3),
                    Err(er) => io_err(out, &er),
                }
                return;
            }
            if args.len() >= 4 && args[1].eq_ignore_ascii_case(b"CONSUMERS") {
                match e.xinfo_consumers(args[2], args[3]) {
                    Ok(cons) => {
                        arr(out, cons.len());
                        for (name, pel) in cons {
                            arr(out, 10);
                            bulk(out, b"name");
                            bulk(out, &name);
                            bulk(out, b"pending");
                            int(out, pel as i64);
                            bulk(out, b"idle");
                            int(out, 0);
                            bulk(out, b"inactive");
                            int(out, 0);
                        }
                    }
                    Err(er) => io_err(out, &er),
                }
                return;
            }
            if args.len() < 3 || !args[1].eq_ignore_ascii_case(b"GROUPS") {
                return err(out, "ERR Unknown XINFO subcommand or wrong number of arguments");
            }
            match e.xinfo_groups(args[2]) {
                Ok(groups) => {
                    arr(out, groups.len());
                    for (name, ncons, npel, last) in groups {
                        arr(out, 10);
                        bulk(out, b"name");
                        bulk(out, &name);
                        bulk(out, b"consumers");
                        int(out, ncons as i64);
                        bulk(out, b"pending");
                        int(out, npel as i64);
                        bulk(out, b"last-delivered-id");
                        bulk(out, fmt_id(last.0, last.1).as_bytes());
                        bulk(out, b"entries-read");
                        int(out, 0);
                    }
                }
                Err(er) => io_err(out, &er),
            }
        }
        b"BITOP" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 4 {
                return err(out, "wrong number of arguments");
            }
            let (op, not) = if args[1].eq_ignore_ascii_case(b"AND") {
                (0u8, false)
            } else if args[1].eq_ignore_ascii_case(b"OR") {
                (1, false)
            } else if args[1].eq_ignore_ascii_case(b"XOR") {
                (2, false)
            } else if args[1].eq_ignore_ascii_case(b"NOT") {
                (3, true)
            } else {
                return err(out, "syntax error");
            };
            if not && args.len() != 4 {
                return err(out, "ERR BITOP NOT must be called with a single source key.");
            }
            match e.bitop(op, args[2], &args[3..]) {
                Ok(n) => int(out, n as i64),
                Err(er) => io_err(out, &er),
            }
        }
        b"GEOADD" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 5 {
                return err(out, "wrong number of arguments");
            }
            let (mut nx, mut xx, mut gt, mut lt, mut ch) = (false, false, false, false, false);
            let mut i = 2;
            while i < args.len() {
                if args[i].eq_ignore_ascii_case(b"NX") {
                    nx = true;
                } else if args[i].eq_ignore_ascii_case(b"XX") {
                    xx = true;
                } else if args[i].eq_ignore_ascii_case(b"GT") {
                    gt = true;
                } else if args[i].eq_ignore_ascii_case(b"LT") {
                    lt = true;
                } else if args[i].eq_ignore_ascii_case(b"CH") {
                    ch = true;
                } else {
                    break;
                }
                i += 1;
            }
            if (args.len() - i) % 3 != 0 {
                return err(out, "syntax error");
            }
            if nx && xx {
                return err(out, "ERR XX and NX options at the same time are not compatible");
            }
            if (gt && lt) || (gt && nx) || (lt && nx) {
                return err(out, "ERR GT, LT, and/or NX options at the same time are not compatible");
            }
            let mut pairs: Vec<(f64, &[u8])> = Vec::with_capacity((args.len() - i) / 3);
            for t in args[i..].chunks(3) {
                let (Some(lon), Some(lat)) = (parse_f64(t[0]), parse_f64(t[1])) else {
                    return err(out, "ERR value is not a valid float");
                };
                let Some(score) = geo_encode(lon, lat) else {
                    return err(out, "ERR invalid longitude,latitude pair");
                };
                pairs.push((score as f64, t[2]));
            }
            match e.zadd_opts(args[1], &pairs, nx, xx, gt, lt, false) {
                Ok(Some((added, modified, _))) => {
                    int(out, if ch { added + modified } else { added })
                }
                Ok(None) => nilx(out, p3),
                Err(er) => io_err(out, &er),
            }
        }
        b"GEOPOS" => {
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            arr(out, args.len() - 2);
            for m in &args[2..] {
                match e.zscore(args[1], m) {
                    Ok(Some(sc)) => {
                        let (lon, lat) = geo_decode(sc as u64);
                        arr(out, 2);
                        bulk(out, fmt_f64(lon).as_bytes());
                        bulk(out, fmt_f64(lat).as_bytes());
                    }
                    Ok(None) => out.extend_from_slice(if p3 {
                        b"_\r\n" as &[u8]
                    } else {
                        b"*-1\r\n"
                    }),
                    Err(er) => return io_err(out, &er),
                }
            }
        }
        b"GEODIST" => {
            if args.len() < 4 || args.len() > 5 {
                return err(out, "wrong number of arguments");
            }
            let unit = if args.len() == 5 {
                match unit_scale(args[4]) {
                    Some(u) => u,
                    None => return err(out, "ERR unsupported unit provided. please use M, KM, FT, MI"),
                }
            } else {
                1.0
            };
            let s1 = match e.zscore(args[1], args[2]) {
                Ok(v) => v,
                Err(er) => return io_err(out, &er),
            };
            let s2 = match e.zscore(args[1], args[3]) {
                Ok(v) => v,
                Err(er) => return io_err(out, &er),
            };
            match (s1, s2) {
                (Some(a), Some(b)) => {
                    let (la, oa) = geo_decode(a as u64);
                    let (lb, ob) = geo_decode(b as u64);
                    dbl(out, geo_dist(la, oa, lb, ob) / unit, p3)
                }
                _ => nilx(out, p3),
            }
        }
        b"GEOHASH" => {
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            arr(out, args.len() - 2);
            for m in &args[2..] {
                match e.zscore(args[1], m) {
                    Ok(Some(sc)) => bulk(out, &geohash_str(sc as u64)),
                    Ok(None) => nilx(out, p3),
                    Err(er) => return io_err(out, &er),
                }
            }
        }
        b"GEOSEARCH" | b"GEOSEARCHSTORE" | b"GEORADIUS" | b"GEORADIUSBYMEMBER" => {
            if write_blocked(out) {
                return;
            }
            match geo_parse(e, c, args) {
                Ok(q) => {
                    let res = geo_run(e, &q);
                    match res {
                        Err(er) => io_err(out, &er),
                        Ok(hits) => {
                            if let Some(dst) = q.store_dst {
                                let _ = e.del(&dst);
                                let pairs: Vec<(f64, &[u8])> = hits
                                    .iter()
                                    .map(|h| {
                                        (
                                            if q.store_dist { h.dist / q.unit } else { h.score },
                                            &h.member[..],
                                        )
                                    })
                                    .collect();
                                match e.zadd(&dst, &pairs) {
                                    Ok(_) => int(out, hits.len() as i64),
                                    Err(er) => io_err(out, &er),
                                }
                            } else {
                                geo_reply(out, &q, &hits);
                            }
                        }
                    }
                }
                Err(msg) => err(out, msg),
            }
        }
        b"TYPE" => {
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            let t = e.vtype(args[1]);
            out.push(b'+');
            out.extend_from_slice(t.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        b"DBSIZE" => int(out, e.len() as i64),
        b"SCAN" => {
            let cursor = args
                .get(1)
                .and_then(|a| std::str::from_utf8(a).ok())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let (mut count, mut pattern) = (10usize, None);
            let mut i = 2;
            while i + 1 < args.len() {
                if args[i].eq_ignore_ascii_case(b"MATCH") {
                    pattern = Some(args[i + 1]);
                } else if args[i].eq_ignore_ascii_case(b"COUNT") {
                    count = atoi(args[i + 1]).unwrap_or(10);
                }
                i += 2;
            }
            let (next, keys) = e.scan(cursor, count.max(1), pattern);
            arr(out, 2);
            bulk(out, next.to_string().as_bytes());
            arr(out, keys.len());
            for k in keys {
                bulk(out, &k);
            }
        }
        b"HELLO" => {
            let want = args.get(1).copied();
            if let Some(v) = want {
                if v != b"2" && v != b"3" {
                    return err(out, "NOPROTO unsupported protocol version");
                }
                *proto = v[0] - b'0';
            }
            let p3now = *proto == 3;
            let role: &[u8] = if IS_REPLICA.load(Ordering::Relaxed) {
                b"replica"
            } else {
                b"master"
            };
            if p3now {
                map_hdr(out, 7, true);
            } else {
                arr(out, 14);
            }
            bulk(out, b"server");
            bulk(out, b"satisfy");
            bulk(out, b"version");
            bulk(out, b"0.2.0");
            bulk(out, b"proto");
            int(out, *proto as i64);
            bulk(out, b"id");
            int(out, 1);
            bulk(out, b"mode");
            bulk(out, b"standalone");
            bulk(out, b"role");
            bulk(out, role);
            bulk(out, b"modules");
            arr(out, 0);
        }
        b"EVAL" | b"EVALSHA" => {
            lua::eval_cmd(e, args, out, widx, token, p3, c == b"EVALSHA");
        }
        b"SCRIPT" => lua::script_cmd(args, out, p3),
        b"CONFIG" => {
            let sub = args.get(1).map(|a| &a[..]).unwrap_or(b"");
            if sub.eq_ignore_ascii_case(b"SET") {
                let name = args.get(2).map(|a| &a[..]).unwrap_or(b"");
                let val = args.get(3).map(|a| &a[..]).unwrap_or(b"");
                if name.eq_ignore_ascii_case(b"notify-keyspace-events") {
                    NOTIFY.store(parse_notify(val), Ordering::Relaxed);
                } else if name.eq_ignore_ascii_case(b"slowlog-log-slower-than") {
                    SLOWLOG_US.store(atoi_signed_opt(val).unwrap_or(-1), Ordering::Relaxed);
                } else if name.eq_ignore_ascii_case(b"slowlog-max-len") {
                    SLOWLOG_MAX.store(atoi_u64(val).unwrap_or(128), Ordering::Relaxed);
                }
                out.extend_from_slice(b"+OK\r\n");
            } else if sub.eq_ignore_ascii_case(b"GET") {
                let pat = args.get(2).map(|a| &a[..]).unwrap_or(b"*");
                let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
                if satisfy_core::glob_match(pat, b"notify-keyspace-events") {
                    let f = NOTIFY.load(Ordering::Relaxed);
                    let mut s = String::new();
                    if f & 0x1 != 0 { s.push('K'); }
                    if f & 0x2 != 0 { s.push('E'); }
                    if f & NOTIFY_A != 0 { s.push('A'); }
                    pairs.push((b"notify-keyspace-events".to_vec(), s.into_bytes()));
                }
                if satisfy_core::glob_match(pat, b"slowlog-log-slower-than") {
                    pairs.push((
                        b"slowlog-log-slower-than".to_vec(),
                        SLOWLOG_US.load(Ordering::Relaxed).to_string().into_bytes(),
                    ));
                }
                if satisfy_core::glob_match(pat, b"slowlog-max-len") {
                    pairs.push((
                        b"slowlog-max-len".to_vec(),
                        SLOWLOG_MAX.load(Ordering::Relaxed).to_string().into_bytes(),
                    ));
                }
                arr(out, pairs.len() * 2);
                for (k, v) in pairs {
                    bulk(out, &k);
                    bulk(out, &v);
                }
            } else {
                err(out, "unknown CONFIG subcommand");
            }
        }
        b"COMMAND" => {
            let sub = args.get(1).map(|a| &a[..]).unwrap_or(b"");
            if sub.eq_ignore_ascii_case(b"COUNT") {
                int(out, COMMAND_NAMES.len() as i64);
            } else if sub.eq_ignore_ascii_case(b"DOCS") {
                arr(out, 0);
            } else if sub.eq_ignore_ascii_case(b"LIST") {
                arr(out, COMMAND_NAMES.len());
                for n in COMMAND_NAMES {
                    bulk(out, n.as_bytes());
                }
            } else if sub.eq_ignore_ascii_case(b"INFO") {
                let names: Vec<&[u8]> = if args.len() > 2 {
                    args[2..].iter().map(|a| &a[..]).collect()
                } else {
                    COMMAND_NAMES.iter().map(|n| n.as_bytes()).collect()
                };
                arr(out, names.len());
                for n in names {
                    let up = n.to_ascii_uppercase();
                    if COMMAND_NAMES.iter().any(|x| x.as_bytes() == up) {
                        arr(out, 6);
                        bulk(out, &up);
                        int(out, -3); // arity: variable
                        arr(out, 1);
                        bulk(out, b"fast");
                        int(out, 1);
                        int(out, 1);
                        int(out, 1);
                    } else {
                        nilx(out, p3);
                    }
                }
            } else if args.len() == 1 {
                arr(out, COMMAND_NAMES.len());
                for n in COMMAND_NAMES {
                    arr(out, 6);
                    bulk(out, n.as_bytes());
                    int(out, -3);
                    arr(out, 1);
                    bulk(out, b"fast");
                    int(out, 1);
                    int(out, 1);
                    int(out, 1);
                }
            } else {
                err(out, "unknown COMMAND subcommand");
            }
        }
        b"SELECT" | b"RESET" | b"AUTH" => {
            out.extend_from_slice(b"+OK\r\n")
        }
        b"CLIENT" => {
            let sub = args.get(1).map(|a| &a[..]).unwrap_or(b"");
            let id = client_id(widx, token);
            if sub.eq_ignore_ascii_case(b"ID") {
                int(out, id as i64);
            } else if sub.eq_ignore_ascii_case(b"GETNAME") {
                let n = clients()
                    .lock()
                    .unwrap()
                    .get(&id)
                    .map(|i| i.name.lock().unwrap().clone())
                    .unwrap_or_default();
                if n.is_empty() {
                    nilx(out, p3);
                } else {
                    bulk(out, &n);
                }
            } else if sub.eq_ignore_ascii_case(b"SETNAME") {
                let n = args.get(2).map(|a| &a[..]).unwrap_or(b"");
                if let Some(i) = clients().lock().unwrap().get(&id) {
                    *i.name.lock().unwrap() = n.to_vec();
                }
                out.extend_from_slice(b"+OK\r\n");
            } else if sub.eq_ignore_ascii_case(b"LIST") {
                let lines: Vec<String> = {
                    let m = clients().lock().unwrap();
                    let now = satisfy_core::now_ms();
                    m.iter()
                        .map(|(cid, i)| {
                            let name = i.name.lock().unwrap().clone();
                            let cmd = i.last_cmd.lock().unwrap().get().to_vec();
                            format!(
                                "id={} addr={} laddr= fd=-1 name={} age={} idle={} flags={} db=0 sub=0 psub=0 multi=0 qbuf=0 qbuf-free=0 obl=0 oll=0 omem=0 events=r cmd={} user=default resp=2",
                                cid,
                                i.addr,
                                String::from_utf8_lossy(&name),
                                (now - i.con_at_ms) / 1000,
                                (now - i.last_ms.load(Ordering::Relaxed)) / 1000,
                                if i.monitor.load(Ordering::Relaxed) { "O" } else { "N" },
                                String::from_utf8_lossy(&cmd).to_lowercase(),
                            )
                        })
                        .collect()
                };
                let mut s = lines.join("\n");
                s.push('\n');
                bulk(out, s.as_bytes());
            } else if sub.eq_ignore_ascii_case(b"INFO") {
                let m = clients().lock().unwrap();
                if let Some(i) = m.get(&id) {
                    let now = satisfy_core::now_ms();
                    let name = i.name.lock().unwrap().clone();
                    let cmd = i.last_cmd.lock().unwrap().get().to_vec();
                    let s = format!(
                        "id={} addr={} name={} age={} idle={} flags=N db=0 cmd={}",
                        id,
                        i.addr,
                        String::from_utf8_lossy(&name),
                        (now - i.con_at_ms) / 1000,
                        (now - i.last_ms.load(Ordering::Relaxed)) / 1000,
                        String::from_utf8_lossy(&cmd).to_lowercase(),
                    );
                    bulk(out, s.as_bytes());
                } else {
                    bulk(out, b"");
                }
            } else if sub.eq_ignore_ascii_case(b"KILL") {
                let mut kill_ids: Vec<u64> = Vec::new();
                if args.len() >= 4 && args[2].eq_ignore_ascii_case(b"ID") {
                    if let Some(n) = atoi(args[3]) {
                        kill_ids.push(n as u64);
                    }
                } else if args.len() >= 4 && args[2].eq_ignore_ascii_case(b"ADDR") {
                    let want = String::from_utf8_lossy(args[3]).to_string();
                    let m = clients().lock().unwrap();
                    for (cid, i) in m.iter() {
                        if i.addr == want {
                            kill_ids.push(*cid);
                        }
                    }
                } else {
                    return err(out, "syntax error (use KILL ID|ADDR)");
                }
                let mut killed = 0i64;
                if let Some(mbx) = MAILBOXES.get() {
                    for cid in &kill_ids {
                        if *cid == id {
                            continue; // don't kill the caller
                        }
                        let w = (cid >> 48) as usize;
                        let t = (cid & 0xffff) as usize;
                        if w < mbx.len() && clients().lock().unwrap().contains_key(cid) {
                            mbx[w].lock().unwrap().push((t, MailMsg::Close));
                            killed += 1;
                        }
                    }
                }
                if args[2].eq_ignore_ascii_case(b"ID") {
                    int(out, killed);
                } else {
                    out.extend_from_slice(b"+OK\r\n");
                }
            } else if sub.eq_ignore_ascii_case(b"NO-EVICT")
                || sub.eq_ignore_ascii_case(b"NO-TOUCH")
                || sub.eq_ignore_ascii_case(b"UNPAUSE")
            {
                out.extend_from_slice(b"+OK\r\n");
            } else if sub.eq_ignore_ascii_case(b"SETINFO") {
                // clients report lib-name/lib-ver; accept and ignore
                out.extend_from_slice(b"+OK\r\n");
            } else {
                err(out, "unknown CLIENT subcommand");
            }
        }
        b"MONITOR" => {
            let id = client_id(widx, token);
            let already = {
                let m = clients().lock().unwrap();
                m.get(&id).map(|i| i.monitor.load(Ordering::Relaxed)).unwrap_or(false)
            };
            if !already {
                if let Some(i) = clients().lock().unwrap().get(&id) {
                    i.monitor.store(true, Ordering::Relaxed);
                    MONITOR_N.fetch_add(1, Ordering::Relaxed);
                }
            }
            out.extend_from_slice(b"+OK\r\n");
        }
        b"SLOWLOG" => {
            let sub = args.get(1).map(|a| &a[..]).unwrap_or(b"");
            if sub.eq_ignore_ascii_case(b"GET") {
                let n = args
                    .get(2)
                    .and_then(|a| atoi_signed_opt(a))
                    .unwrap_or(-1);
                let l = SLOWLOG
                    .get_or_init(|| std::sync::Mutex::new(std::collections::VecDeque::new()))
                    .lock()
                    .unwrap();
                let take = if n < 0 { l.len() } else { (n as usize).min(l.len()) };
                arr(out, take);
                for e in l.iter().take(take) {
                    arr(out, 6);
                    int(out, e.id as i64);
                    int(out, (e.ts_us / 1_000_000) as i64);
                    int(out, e.dur_us as i64);
                    arr(out, e.args.len());
                    for a in &e.args {
                        bulk(out, a);
                    }
                    bulk(out, b"");
                    bulk(out, b"");
                }
            } else if sub.eq_ignore_ascii_case(b"LEN") {
                let l = SLOWLOG
                    .get_or_init(|| std::sync::Mutex::new(std::collections::VecDeque::new()))
                    .lock()
                    .unwrap();
                int(out, l.len() as i64);
            } else if sub.eq_ignore_ascii_case(b"RESET") {
                SLOWLOG
                    .get_or_init(|| std::sync::Mutex::new(std::collections::VecDeque::new()))
                    .lock()
                    .unwrap()
                    .clear();
                out.extend_from_slice(b"+OK\r\n");
            } else {
                err(out, "unknown SLOWLOG subcommand");
            }
        }
        b"LOLWUT" => {
            let s = format!("satisfy-server {}\r\n", env!("CARGO_PKG_VERSION"));
            bulk(out, s.as_bytes());
        }
        b"LASTSAVE" => int(out, (e.last_save_ms.load(Ordering::Relaxed) / 1000) as i64),
        b"DUMP" => {
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            match e.dump(args[1]) {
                Ok(Some(b)) => bulk(out, &b),
                Ok(None) => nilx(out, p3),
                Err(er) => io_err(out, &er),
            }
        }
        b"RESTORE" => {
            if args.len() < 4 {
                return err(out, "wrong number of arguments");
            }
            let ttl = atoi(args[2]).unwrap_or(0) as u64;
            let mut replace = false;
            let mut absttl = false;
            for a in &args[4..] {
                if a.eq_ignore_ascii_case(b"REPLACE") {
                    replace = true;
                } else if a.eq_ignore_ascii_case(b"ABSTTL") {
                    absttl = true;
                } else {
                    return err(out, "syntax error");
                }
            }
            let ttl_ms = if absttl && ttl > now_ms() { ttl - now_ms() } else if absttl { 0 } else { ttl };
            match e.restore(args[1], ttl_ms, args[3], replace) {
                Ok(Ok(true)) => out.extend_from_slice(b"+OK\r\n"),
                Ok(Ok(false)) => err(out, "BUSYKEY Target key name already exists."),
                Ok(Err(())) => err(out, "Bad data format"),
                Err(er) => io_err(out, &er),
            }
        }
        b"COPY" => {
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            let mut replace = false;
            for a in &args[3..] {
                if a.eq_ignore_ascii_case(b"REPLACE") {
                    replace = true;
                } else if a.eq_ignore_ascii_case(b"DB") {
                    return err(out, "ERR DB index is out of range");
                } else {
                    return err(out, "syntax error");
                }
            }
            match e.copy(args[1], args[2], replace) {
                Ok(d) => int(out, d as i64),
                Err(er) => io_err(out, &er),
            }
        }
        b"HRANDFIELD" => {
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            let mut count = 1i64;
            let mut withvals = false;
            let mut i = 2;
            while i < args.len() {
                if args[i].eq_ignore_ascii_case(b"WITHVALUES") {
                    withvals = true;
                    i += 1;
                } else if i == 2 {
                    match atoi_signed_opt(args[i]) {
                        Some(n) => {
                            count = n;
                            i += 1;
                        }
                        None => return err(out, "value is not an integer"),
                    }
                } else {
                    return err(out, "syntax error");
                }
            }
            match e.hrandfield(args[1], count, withvals) {
                Ok(pairs) => {
                    arr(out, pairs.len() * if withvals { 2 } else { 1 });
                    for (f, v) in pairs {
                        bulk(out, &f);
                        if withvals {
                            bulk(out, &v);
                        }
                    }
                }
                Err(er) => io_err(out, &er),
            }
        }
        b"OBJECT" => {
            let sub = args.get(1).map(|a| &a[..]).unwrap_or(b"");
            let key = match args.get(2) {
                Some(k) => *k,
                None => return err(out, "wrong number of arguments"),
            };
            if sub.eq_ignore_ascii_case(b"ENCODING") {
                match e.object_encoding(key) {
                    Some(enc) => bulk(out, enc.as_bytes()),
                    None => nilx(out, p3),
                }
            } else if sub.eq_ignore_ascii_case(b"REFCOUNT") {
                int(out, if e.exists(key) { 1 } else { -1 });
            } else if sub.eq_ignore_ascii_case(b"IDLETIME") {
                match e.object_idletime(key) {
                    Some(s) => int(out, s as i64),
                    None => nilx(out, p3),
                }
            } else if sub.eq_ignore_ascii_case(b"FREQ") {
                match e.object_freq(key) {
                    Some(f) => int(out, f as i64),
                    None => nilx(out, p3),
                }
            } else if sub.eq_ignore_ascii_case(b"HELP") {
                out.extend_from_slice(b"+OBJECT <subcommand> [<arg>]\r\n");
            } else {
                err(out, "unknown OBJECT subcommand");
            }
        }
        b"MEMORY" => {
            let sub = args.get(1).map(|a| &a[..]).unwrap_or(b"");
            if sub.eq_ignore_ascii_case(b"USAGE") {
                match args.get(2) {
                    Some(k) => int(out, e.memory_usage(k).map(|v| v as i64).unwrap_or(-1)),
                    None => err(out, "wrong number of arguments"),
                }
            } else {
                err(out, "unknown MEMORY subcommand");
            }
        }
        b"PFADD" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            match e.pfadd(args[1], &args[2..]) {
                Ok(ch) => int(out, ch as i64),
                Err(er) => io_err(out, &er),
            }
        }
        b"PFCOUNT" => {
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            match e.pfcount(&args[1..]) {
                Ok(n) => int(out, n as i64),
                Err(er) => io_err(out, &er),
            }
        }
        b"PFMERGE" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            match e.pfmerge(args[1], &args[2..]) {
                Ok(()) => out.extend_from_slice(b"+OK\r\n"),
                Err(er) => io_err(out, &er),
            }
        }
        b"SSCAN" | b"HSCAN" | b"ZSCAN" => {
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            let Some(cur) = atoi_u64(args[2]) else {
                return err(out, "invalid cursor");
            };
            let mut count = 10usize;
            let mut pat: Option<&[u8]> = None;
            let mut i = 3;
            while i < args.len() {
                if args[i].eq_ignore_ascii_case(b"COUNT") && i + 1 < args.len() {
                    count = atoi(args[i + 1]).unwrap_or(10);
                    i += 2;
                } else if args[i].eq_ignore_ascii_case(b"MATCH") && i + 1 < args.len() {
                    pat = Some(args[i + 1]);
                    i += 2;
                } else {
                    return err(out, "syntax error");
                }
            }
            arr(out, 2);
            if c == b"SSCAN" {
                match e.coll_scan(args[1], 4, cur, count, pat) {
                    Ok((nc, items)) => {
                        bulk(out, nc.to_string().as_bytes());
                        arr(out, items.len());
                        for m in items {
                            bulk(out, &m);
                        }
                    }
                    Err(er) => return io_err(out, &er),
                }
            } else if c == b"HSCAN" {
                match e.hscan(args[1], cur, count, pat) {
                    Ok((nc, items)) => {
                        bulk(out, nc.to_string().as_bytes());
                        arr(out, items.len() * 2);
                        for (f, v) in items {
                            bulk(out, &f);
                            bulk(out, &v);
                        }
                    }
                    Err(er) => return io_err(out, &er),
                }
            } else {
                match e.zscan(args[1], cur, count, pat) {
                    Ok((nc, items)) => {
                        bulk(out, nc.to_string().as_bytes());
                        arr(out, items.len() * 2);
                        for (m, sc) in items {
                            bulk(out, &m);
                            bulk(out, fmt_f64(sc).as_bytes());
                        }
                    }
                    Err(er) => return io_err(out, &er),
                }
            }
        }
        b"LMPOP" | b"ZMPOP" => {
            if write_blocked(out) {
                return;
            }
            let Some(nk) = args.get(1).and_then(|a| atoi(a)) else {
                return err(out, "wrong number of arguments");
            };
            if args.len() < 2 + nk + 1 {
                return err(out, "wrong number of arguments");
            }
            let keys = &args[2..2 + nk];
            let mut i = 2 + nk;
            let mut left = true;
            let mut count = 1usize;
            while i < args.len() {
                if args[i].eq_ignore_ascii_case(b"LEFT")
                    || args[i].eq_ignore_ascii_case(b"MIN")
                {
                    left = true;
                    i += 1;
                } else if args[i].eq_ignore_ascii_case(b"RIGHT")
                    || args[i].eq_ignore_ascii_case(b"MAX")
                {
                    left = false;
                    i += 1;
                } else if args[i].eq_ignore_ascii_case(b"COUNT") && i + 1 < args.len() {
                    count = atoi(args[i + 1]).unwrap_or(1).max(1);
                    i += 2;
                } else {
                    return err(out, "syntax error");
                }
            }
            for k in keys {
                if c == b"LMPOP" {
                    match e.lpop(k, count, left) {
                        Ok(items) if !items.is_empty() => {
                            arr(out, 2);
                            bulk(out, k);
                            arr(out, items.len());
                            for m in items {
                                bulk(out, &m);
                            }
                            return;
                        }
                        Ok(_) => {}
                        Err(er) => return io_err(out, &er),
                    }
                } else {
                    let (start, stop) = if left {
                        (0, count as i64 - 1)
                    } else {
                        (-(count as i64), -1)
                    };
                    match e.zrange(k, start, stop) {
                        Ok(items) if !items.is_empty() => {
                            let members: Vec<&[u8]> =
                                items.iter().map(|(m, _)| &m[..]).collect();
                            let _ = e.zrem(k, &members);
                            arr(out, 2);
                            bulk(out, k);
                            arr(out, items.len() * 2);
                            for (m, sc) in items {
                                bulk(out, &m);
                                bulk(out, fmt_f64(sc).as_bytes());
                            }
                            return;
                        }
                        Ok(_) => {}
                        Err(er) => return io_err(out, &er),
                    }
                }
            }
            nilx(out, p3);
        }
        b"BZPOPMIN" | b"BZPOPMAX" | b"BLMPOP" | b"BZMPOP" => {
            if write_blocked(out) {
                return;
            }
            let (keys, left, count, timeout): (Vec<Vec<u8>>, bool, usize, f64);
            if c == b"BZPOPMIN" || c == b"BZPOPMAX" {
                if args.len() < 3 {
                    return err(out, "wrong number of arguments");
                }
                let Some(t) = parse_f64(args[args.len() - 1]) else {
                    return err(out, "ERR timeout is not a float or out of range");
                };
                keys = args[1..args.len() - 1].iter().map(|a| a.to_vec()).collect();
                left = c == b"BZPOPMIN";
                count = 1;
                timeout = t;
            } else {
                if args.len() < 4 {
                    return err(out, "wrong number of arguments");
                }
                let Some(t) = parse_f64(args[1]) else {
                    return err(out, "ERR timeout is not a float or out of range");
                };
                let Some(nk) = atoi(args[2]) else {
                    return err(out, "wrong number of arguments");
                };
                if args.len() < 3 + nk + 1 {
                    return err(out, "wrong number of arguments");
                }
                keys = args[3..3 + nk].iter().map(|a| a.to_vec()).collect();
                let mut l = true;
                let mut cnt = 1usize;
                let mut i = 3 + nk;
                while i < args.len() {
                    if args[i].eq_ignore_ascii_case(b"LEFT")
                        || args[i].eq_ignore_ascii_case(b"MIN")
                    {
                        l = true;
                        i += 1;
                    } else if args[i].eq_ignore_ascii_case(b"RIGHT")
                        || args[i].eq_ignore_ascii_case(b"MAX")
                    {
                        l = false;
                        i += 1;
                    } else if args[i].eq_ignore_ascii_case(b"COUNT") && i + 1 < args.len() {
                        cnt = atoi(args[i + 1]).unwrap_or(1).max(1);
                        i += 2;
                    } else {
                        return err(out, "syntax error");
                    }
                }
                left = l;
                count = cnt;
                timeout = t;
            }
            if timeout < 0.0 {
                return err(out, "ERR timeout is negative");
            }
            let zset = c == b"BZPOPMIN" || c == b"BZPOPMAX" || c == b"BZMPOP";
            let mpop = c == b"BLMPOP" || c == b"BZMPOP";
            if zset {
                let (start, stop) = if left {
                    (0, count as i64 - 1)
                } else {
                    (-(count as i64), -1)
                };
                for k in &keys {
                    match e.zrange(k, start, stop) {
                        Ok(items) if !items.is_empty() => {
                            let members: Vec<&[u8]> =
                                items.iter().map(|(m, _)| &m[..]).collect();
                            let _ = e.zrem(k, &members);
                            if mpop {
                                arr(out, 2);
                                bulk(out, k);
                                arr(out, items.len() * 2);
                            } else {
                                arr(out, items.len() * 2 + 1);
                                bulk(out, k);
                            }
                            for (m, sc) in items {
                                bulk(out, &m);
                                bulk(out, fmt_score(sc).as_bytes());
                            }
                            return;
                        }
                        Ok(_) => {}
                        Err(er) => return io_err(out, &er),
                    }
                }
            } else {
                for k in &keys {
                    match e.lpop(k, count, left) {
                        Ok(items) if !items.is_empty() => {
                            arr(out, 2);
                            bulk(out, k);
                            arr(out, items.len());
                            for m in items {
                                bulk(out, &m);
                            }
                            return;
                        }
                        Ok(_) => {}
                        Err(er) => return io_err(out, &er),
                    }
                }
            }
            let deadline_ms = if timeout == 0.0 {
                u64::MAX
            } else {
                satisfy_core::now_ms() + (timeout * 1000.0) as u64
            };
            let kind = if zset {
                WaitKind::ZPop {
                    keys: keys.clone(),
                    min: left,
                    count,
                    mpop,
                }
            } else {
                WaitKind::LMPop {
                    keys: keys.clone(),
                    left,
                    count,
                }
            };
            register_waiter(
                &keys.iter().map(|k| &k[..]).collect::<Vec<_>>(),
                Arc::new(Waiter {
                    w: widx,
                    token,
                    deadline_ms,
                    timeout_reply: if p3 { b"_\r\n" } else { b"*-1\r\n" },
                    kind,
                }),
            );
        }
        b"ZRANGESTORE" => {
            if write_blocked(out) {
                return;
            }
            if args.len() < 5 {
                return err(out, "wrong number of arguments");
            }
            match zrange_query(e, args[2], args[3], args[4], &args[5..]) {
                Ok((items, _)) => match e.zstore(args[1], &items) {
                    Ok(n) => int(out, n as i64),
                    Err(er) => io_err(out, &er),
                },
                Err(msg) => err(out, msg),
            }
        }
        b"ZINTERCARD" => {
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            let Some(nk) = atoi(args[1]) else {
                return err(out, "wrong number of arguments");
            };
            if args.len() < 2 + nk {
                return err(out, "wrong number of arguments");
            }
            let keys = &args[2..2 + nk];
            let mut limit = 0usize;
            let mut i = 2 + nk;
            while i < args.len() {
                if args[i].eq_ignore_ascii_case(b"LIMIT") && i + 1 < args.len() {
                    limit = atoi(args[i + 1]).unwrap_or(0);
                    i += 2;
                } else {
                    return err(out, "syntax error");
                }
            }
            match e.zintercard(keys, limit) {
                Ok(n) => int(out, n as i64),
                Err(er) => io_err(out, &er),
            }
        }
        b"SUBSTR" => {
            if args.len() < 4 {
                return err(out, "wrong number of arguments");
            }
            match e.getrange(args[1], atoi_signed(args[2]), atoi_signed(args[3])) {
                Ok(v) => bulk(out, &v),
                Err(er) => io_err(out, &er),
            }
        }
        b"XSETID" => {
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            let (ms, seq) = match parse_stream_id(args[2], true) {
                Some(satisfy_core::XId::Seq(m, s)) => (m, s),
                Some(satisfy_core::XId::Ms(m)) => (m, 0),
                _ => return err(out, "Invalid stream ID specified as stream command argument"),
            };
            match e.xset_id(args[1], ms, seq) {
                Ok(true) => out.extend_from_slice(b"+OK\r\n"),
                Ok(false) => err(out, "stream key does not exist"),
                Err(er) => io_err(out, &er),
            }
        }
        b"BGSAVE" => {
            let eng = e.clone();
            std::thread::spawn(move || {
                let d = std::env::var("SATISFY_DIR").unwrap_or_else(|_| "data".into());
                let _ = eng.snapshot(std::path::Path::new(&d));
            });
            out.extend_from_slice(b"+Background saving started\r\n");
        }
        b"DEBUG" => {
            let sub = args.get(1).map(|a| &a[..]).unwrap_or(b"");
            if sub.eq_ignore_ascii_case(b"SLEEP") {
                let ms = args.get(2).and_then(|a| atoi_signed_opt(a)).unwrap_or(0).max(0) as u64;
                std::thread::sleep(Duration::from_millis(ms));
                out.extend_from_slice(b"+OK\r\n");
            } else if sub.eq_ignore_ascii_case(b"OBJECT") {
                match args.get(2) {
                    Some(k) => {
                        let enc = e.object_encoding(k).unwrap_or("missing");
                        let s = format!(
                            "Value at:0 encoding:{} serializedlength:{} lru:{} lfu:{}",
                            enc,
                            e.memory_usage(k).unwrap_or(0),
                            e.object_idletime(k).unwrap_or(0),
                            e.object_freq(k).unwrap_or(0),
                        );
                        out.extend_from_slice(b"+");
                        out.extend_from_slice(s.as_bytes());
                        out.extend_from_slice(b"\r\n");
                    }
                    None => err(out, "wrong number of arguments"),
                }
            } else if sub.eq_ignore_ascii_case(b"SET-ACTIVE-EXPIRE")
                || sub.eq_ignore_ascii_case(b"QUICKLIST-PACKED-THRESHOLD")
                || sub.eq_ignore_ascii_case(b"STRINGMATCH-LEN")
            {
                out.extend_from_slice(b"+OK\r\n");
            } else if sub.eq_ignore_ascii_case(b"JMAP") || sub.eq_ignore_ascii_case(b"SEGFAULT") {
                err(out, "DEBUG: operation not available");
            } else {
                err(out, "unknown DEBUG subcommand");
            }
        }
        b"CLUSTER" => {
            let sub = args.get(1).map(|a| &a[..]).unwrap_or(b"");
            if sub.eq_ignore_ascii_case(b"INFO") {
                bulk(out, b"cluster_enabled:0\r\ncluster_state:ok\r\ncluster_slots_assigned:0\r\ncluster_known_nodes:1");
            } else if sub.eq_ignore_ascii_case(b"NODES") || sub.eq_ignore_ascii_case(b"SHARDS") {
                let s = format!(
                    "{:016x}{:016x}{:016x}{:016x} :0@0 myself,master - 0 0 0 connected\n",
                    widx as u64, token as u64, widx as u64, token as u64,
                );
                if sub.eq_ignore_ascii_case(b"NODES") {
                    bulk(out, s.as_bytes());
                } else {
                    arr(out, 0);
                }
            } else if sub.eq_ignore_ascii_case(b"MYID") {
                let s = format!("{:016x}{:016x}{:016x}{:016x}", widx as u64, token as u64, widx as u64, token as u64);
                bulk(out, s.as_bytes());
            } else if sub.eq_ignore_ascii_case(b"SLOTS") || sub.eq_ignore_ascii_case(b"COUNTKEYSINSLOT") {
                arr(out, 0);
            } else {
                err(out, "cluster is disabled (single-node satisfy)");
            }
        }
        b"FAILOVER" | b"WAITAOF" => {
            err(out, "ERR satisfy is single-node; use REPLICAOF to re-point a replica")
        }
        b"BITFIELD" | b"BITFIELD_RO" => {
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            let ro = c == b"BITFIELD_RO";
            let mut spec = Vec::with_capacity((args.len() - 2) * 18);
            let mut i = 2;
            let mut bad = false;
            while i < args.len() {
                let kind = args[i];
                if kind.eq_ignore_ascii_case(b"GET")
                    || kind.eq_ignore_ascii_case(b"SET")
                    || kind.eq_ignore_ascii_case(b"INCRBY")
                {
                    let enc = match args.get(i + 1) {
                        Some(x) => *x,
                        None => {
                            bad = true;
                            break;
                        }
                    };
                    let unsigned = enc.first() == Some(&b'u') || enc.first() == Some(&b'U');
                    let width: u8 = match std::str::from_utf8(&enc[1..])
                        .ok()
                        .and_then(|s| s.parse().ok())
                    {
                        Some(w) if (1..=64).contains(&w) && (unsigned || w <= 63) => w,
                        _ => {
                            bad = true;
                            break;
                        }
                    };
                    let off = match args.get(i + 2) {
                        Some(x) => *x,
                        None => {
                            bad = true;
                            break;
                        }
                    };
                    let mut a = 0i64;
                    let need;
                    if kind.eq_ignore_ascii_case(b"GET") {
                        need = i + 3;
                    } else {
                        need = i + 4;
                        match args.get(i + 3).and_then(|x| atoi_signed_opt(x)) {
                            Some(v) => a = v,
                            None => {
                                return err(out, "value is not an integer or out of range")
                            }
                        }
                    }
                    if args.len() < need {
                        bad = true;
                        break;
                    }
                    let bitoff: u64 = if off.first() == Some(&b'#') {
                        match atoi(&off[1..]) {
                            Some(n) => (n as u64).saturating_mul(width as u64),
                            _ => {
                                bad = true;
                                break;
                            }
                        }
                    } else {
                        match atoi(off) {
                            Some(n) => n as u64,
                            _ => {
                                bad = true;
                                break;
                            }
                        }
                    };
                    let k = if kind.eq_ignore_ascii_case(b"GET") {
                        0u8
                    } else if kind.eq_ignore_ascii_case(b"SET") {
                        1u8
                    } else {
                        2u8
                    };
                    spec.push(k);
                    spec.push(width | if unsigned { 0x80 } else { 0 });
                    spec.extend_from_slice(&bitoff.to_le_bytes());
                    spec.extend_from_slice(&a.to_le_bytes());
                    i = need;
                } else if kind.eq_ignore_ascii_case(b"OVERFLOW") && !ro {
                    let mode = match args.get(i + 1) {
                        Some(x) if x.eq_ignore_ascii_case(b"WRAP") => 0u8,
                        Some(x) if x.eq_ignore_ascii_case(b"SAT") => 1,
                        Some(x) if x.eq_ignore_ascii_case(b"FAIL") => 2,
                        _ => {
                            bad = true;
                            break;
                        }
                    };
                    spec.push(3);
                    spec.push(0);
                    spec.extend_from_slice(&0u64.to_le_bytes());
                    spec.extend_from_slice(&(mode as i64).to_le_bytes());
                    i += 2;
                } else {
                    bad = true;
                    break;
                }
            }
            if bad || spec.is_empty() {
                return err(out, "syntax error");
            }
            if ro && spec.iter().step_by(18).any(|&k| k != 0) {
                return err(out, "BITFIELD_RO only supports the GET subcommand");
            }
            match e.bitfield(args[1], &spec, ro) {
                Ok(res) => {
                    arr(out, res.len());
                    for v in res {
                        match v {
                            Some(x) => int(out, x),
                            None => nilx(out, p3),
                        }
                    }
                }
                Err(er) => io_err(out, &er),
            }
        }
        b"SORT" | b"SORT_RO" => {
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            let ro = c == b"SORT_RO";
            let mut items: Vec<Box<[u8]>> = match e.vtype(args[1]) {
                "list" => match e.lrange(args[1], 0, -1) {
                    Ok(v) => v,
                    Err(er) => return io_err(out, &er),
                },
                "set" => match e.smembers(args[1]) {
                    Ok(v) => v,
                    Err(er) => return io_err(out, &er),
                },
                "zset" => match e.zrange(args[1], 0, -1) {
                    Ok(z) => z.into_iter().map(|(m, _)| m).collect(),
                    Err(er) => return io_err(out, &er),
                },
                "none" => Vec::new(),
                _ => return err(out, "WRONGTYPE Operation against a key holding the wrong kind of value"),
            };
            let mut desc = false;
            let mut alpha = false;
            let mut limit: Option<(i64, i64)> = None;
            let mut by_pat: Option<Vec<u8>> = None;
            let mut by_nosort = false;
            let mut get_pats: Vec<Vec<u8>> = Vec::new();
            let mut store: Option<Vec<u8>> = None;
            let mut i = 2;
            while i < args.len() {
                let a = args[i];
                if a.eq_ignore_ascii_case(b"ASC") {
                    desc = false;
                    i += 1;
                } else if a.eq_ignore_ascii_case(b"DESC") {
                    desc = true;
                    i += 1;
                } else if a.eq_ignore_ascii_case(b"ALPHA") {
                    alpha = true;
                    i += 1;
                } else if a.eq_ignore_ascii_case(b"LIMIT") && i + 2 < args.len() {
                    limit = Some((
                        atoi_signed_opt(args[i + 1]).unwrap_or(0),
                        atoi_signed_opt(args[i + 2]).unwrap_or(0),
                    ));
                    i += 3;
                } else if a.eq_ignore_ascii_case(b"BY") && i + 1 < args.len() {
                    let p = args[i + 1];
                    if p.eq_ignore_ascii_case(b"nosort") {
                        by_nosort = true;
                    } else {
                        by_pat = Some(p.to_vec());
                    }
                    i += 2;
                } else if a.eq_ignore_ascii_case(b"GET") && i + 1 < args.len() {
                    get_pats.push(args[i + 1].to_vec());
                    i += 2;
                } else if a.eq_ignore_ascii_case(b"STORE") && i + 1 < args.len() {
                    if ro {
                        return err(out, "STORE is not allowed in SORT_RO");
                    }
                    store = Some(args[i + 1].to_vec());
                    i += 2;
                } else {
                    return err(out, "syntax error");
                }
            }
            // BY pattern: sort by GET(pattern with * -> item); '#' means self
            let weight = |item: &[u8], pat: &Option<Vec<u8>>| -> Vec<u8> {
                match pat {
                    None => item.to_vec(),
                    Some(p) => {
                        if p.as_slice() == b"#" {
                            return item.to_vec();
                        }
                        let mut k = Vec::with_capacity(p.len() + item.len());
                        for &b in p.iter() {
                            if b == b'*' {
                                k.extend_from_slice(item);
                            } else {
                                k.push(b);
                            }
                        }
                        e.get(&k).map(|v| v.to_vec()).unwrap_or_default()
                    }
                }
            };
            let key_of = |it: &[u8]| -> Vec<u8> { weight(it, &by_pat) };
            if !by_nosort {
                let keys: Vec<Vec<u8>> = items.iter().map(|it| key_of(it)).collect();
                let mut order: Vec<usize> = (0..items.len()).collect();
                order.sort_by(|&x, &y| {
                    if alpha {
                        keys[x].cmp(&keys[y])
                    } else {
                        let px = |k: &[u8]| std::str::from_utf8(k).ok().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
                        px(&keys[x]).partial_cmp(&px(&keys[y])).unwrap_or(std::cmp::Ordering::Equal)
                    }
                });
                if desc {
                    order.reverse();
                }
                let mut ni = Vec::with_capacity(items.len());
                for ix in order {
                    ni.push(items[ix].clone());
                }
                items = ni;
            } else if desc {
                items.reverse();
            }
            if let Some((off, cnt)) = limit {
                let off = off.max(0) as usize;
                items = items.into_iter().skip(off).take(cnt.max(0) as usize).collect();
            }
            let mut result: Vec<Option<Box<[u8]>>> = Vec::new();
            if get_pats.is_empty() {
                for it in &items {
                    result.push(Some(it.clone()));
                }
            } else {
                for it in &items {
                    for p in &get_pats {
                        if p.as_slice() == b"#" {
                            result.push(Some(it.clone()));
                        } else {
                            let mut k = Vec::with_capacity(p.len() + it.len());
                            for &b in p.iter() {
                                if b == b'*' {
                                    k.extend_from_slice(&it[..]);
                                } else {
                                    k.push(b);
                                }
                            }
                            result.push(e.get(&k));
                        }
                    }
                }
            }
            if let Some(dst) = store {
                let vals: Vec<&[u8]> = result
                    .iter()
                    .filter_map(|r| r.as_ref().map(|b| &b[..]))
                    .collect();
                match e.lpush(&dst, &vals, false) {
                    Ok(n) => int(out, n as i64),
                    Err(er) => io_err(out, &er),
                }
            } else {
                arr(out, result.len());
                for r in result {
                    match r {
                        Some(b) => bulk(out, &b),
                        None => nilx(out, p3),
                    }
                }
            }
        }
        b"LCS" => {
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            for k in &args[1..3] {
                match e.vtype(k) {
                    "string" | "none" => {}
                    _ => return err(out, "WRONGTYPE Operation against a key holding the wrong kind of value"),
                }
            }
            let a = match e.get(args[1]) {
                Some(v) => v,
                None => Box::from(&[][..]),
            };
            let b2 = match e.get(args[2]) {
                Some(v) => v,
                None => Box::from(&[][..]),
            };
            let mut want_len = false;
            let mut want_idx = false;
            let mut minmatch = 0usize;
            let mut withmatchlen = false;
            let mut i = 3;
            while i < args.len() {
                if args[i].eq_ignore_ascii_case(b"LEN") {
                    want_len = true;
                } else if args[i].eq_ignore_ascii_case(b"IDX") {
                    want_idx = true;
                } else if args[i].eq_ignore_ascii_case(b"MINMATCHLEN") && i + 1 < args.len() {
                    minmatch = atoi(args[i + 1]).unwrap_or(0).max(0) as usize;
                    i += 1;
                } else if args[i].eq_ignore_ascii_case(b"WITHMATCHLEN") {
                    withmatchlen = true;
                } else {
                    return err(out, "syntax error");
                }
                i += 1;
            }
            if want_len && !want_idx {
                let (a, b) = (&a[..], &b2[..]);
                if a.len() * b.len() > 16_000_000 {
                    return err(out, "strings too long for LCS");
                }
                let mut prev = vec![0u32; b.len() + 1];
                let mut cur = vec![0u32; b.len() + 1];
                for (i, &ca) in a.iter().enumerate() {
                    cur[0] = 0;
                    for (j, &cb) in b.iter().enumerate() {
                        cur[j + 1] = if ca == cb {
                            prev[j] + 1
                        } else {
                            prev[j + 1].max(cur[j])
                        };
                    }
                    std::mem::swap(&mut prev, &mut cur);
                    let _ = i;
                }
                int(out, prev[b.len()] as i64);
            } else {
                let (a, b) = (&a[..], &b2[..]);
                if a.len() * b.len() > 16_000_000 {
                    return err(out, "strings too long for LCS");
                }
                let mut dp = vec![0u32; (a.len() + 1) * (b.len() + 1)];
                let w = b.len() + 1;
                for (i, &ca) in a.iter().enumerate() {
                    for (j, &cb) in b.iter().enumerate() {
                        dp[(i + 1) * w + j + 1] = if ca == cb {
                            dp[i * w + j] + 1
                        } else {
                            dp[i * w + j + 1].max(dp[(i + 1) * w + j])
                        };
                    }
                }
                if !want_idx {
                    int(out, dp[a.len() * w + b.len()] as i64);
                } else {
                    let mut matches: Vec<(usize, usize, usize)> = Vec::new(); // (a_end, b_end, len)
                    let (mut i, mut j) = (a.len(), b.len());
                    let mut run = 0usize;
                    while i > 0 && j > 0 {
                        if a[i - 1] == b[j - 1] {
                            run += 1;
                            i -= 1;
                            j -= 1;
                        } else {
                            if run >= minmatch.max(1) {
                                matches.push((i + run, j + run, run));
                            }
                            run = 0;
                            if dp[(i - 1) * w + j] >= dp[i * w + j - 1] {
                                i -= 1;
                            } else {
                                j -= 1;
                            }
                        }
                    }
                    if run >= minmatch.max(1) {
                        matches.push((i + run, j + run, run));
                    }
                    let mut body = Vec::new();
                    body.extend_from_slice(b"*4\r\n$7\r\nmatches\r\n");
                    arr(&mut body, matches.len());
                    let mut total = 0i64;
                    for (ae, be, l) in &matches {
                        total += *l as i64;
                        if withmatchlen {
                            arr(&mut body, 3);
                        } else {
                            arr(&mut body, 2);
                        }
                        arr(&mut body, 2);
                        int(&mut body, (*ae - *l) as i64);
                        int(&mut body, (*ae - 1) as i64);
                        arr(&mut body, 2);
                        int(&mut body, (*be - *l) as i64);
                        int(&mut body, (*be - 1) as i64);
                        if withmatchlen {
                            int(&mut body, *l as i64);
                        }
                    }
                    body.extend_from_slice(b"$3\r\nlen\r\n");
                    int(&mut body, total);
                    out.extend_from_slice(&body);
                }
            }
        }
        b"ACL" => {
            let sub = args.get(1).map(|a| &a[..]).unwrap_or(b"");
            if sub.eq_ignore_ascii_case(b"WHOAMI") {
                bulk(out, b"default");
            } else if sub.eq_ignore_ascii_case(b"LIST") {
                arr(out, 1);
                bulk(out, b"user default on nopass ~* &* +@all");
            } else if sub.eq_ignore_ascii_case(b"GETUSER") {
                if args.get(2).map(|u| u.eq_ignore_ascii_case(b"default")) == Some(true) {
                    if p3 {
                        out.extend_from_slice(b"%5\r\n");
                    } else {
                        out.extend_from_slice(b"*10\r\n");
                    }
                    bulk(out, b"flags");
                    arr(out, 3);
                    bulk(out, b"on");
                    bulk(out, b"allkeys");
                    bulk(out, b"allcommands");
                    bulk(out, b"passwords");
                    arr(out, 0);
                    bulk(out, b"commands");
                    bulk(out, b"+@all");
                    bulk(out, b"keys");
                    bulk(out, b"~*");
                    bulk(out, b"channels");
                    bulk(out, b"&*");
                } else {
                    nilx(out, p3);
                }
            } else if sub.eq_ignore_ascii_case(b"CAT") {
                let cats: &[&[u8]] = &[
                    b"keyspace", b"read", b"write", b"set", b"sortedset", b"list",
                    b"hash", b"string", b"bitmap", b"hyperloglog", b"geo", b"stream",
                    b"pubsub", b"admin", b"fast", b"slow", b"blocking", b"dangerous",
                    b"connection", b"transaction", b"scripting",
                ];
                arr(out, cats.len());
                for ct in cats {
                    bulk(out, ct);
                }
            } else {
                err(out, "unknown ACL subcommand");
            }
        }
        b"INFO" => {
            let degraded = DEGRADED.load(Ordering::Relaxed);
            let boot = e.boot_report();
            let uptime = now_ms().saturating_sub(e.started_ms) / 1000;
            // scrapers parse "# Section" headers and redis_* keys
            let s = format!(
                "# Server\r\n\
                 redis_version:7.2-satisfy\r\n\
                 satisfy_version:0.2.0\r\n\
                 role:{}\r\n\
                 \r\n\
                 # Clients\r\n\
                 \r\n\
                 # Stats\r\n\
                 degraded:{}\r\n\
                 crashed_last_boot:{}\r\n\
                 wal_lost_bytes_last_boot:{}\r\n\
                 uptime_sec:{}\r\n\
                 dbsize:{}\r\n\
                 mem_used:{}\r\n\
                 ops_get:{}\r\n\
                 ops_put:{}\r\n\
                 ops_del:{}\r\n\
                 repl_offset:{}\r\n\
                 repl_backlog_bytes:{}\r\n\
                 repl_fullsyncs:{}\r\n\
                 repl_partials:{}\r\n\
                 panics:{}",
                if IS_REPLICA.load(Ordering::Relaxed) { "replica" } else { "master" },
                degraded as u8,
                boot.crashed as u8,
                boot.wal_lost_bytes,
                uptime,
                e.len(),
                e.mem_used(),
                e.ops_get(),
                e.ops_put(),
                e.ops_del(),
                e.repl_offset.load(Ordering::Relaxed),
                e.repl_backlog_bytes(),
                e.repl_fullsyncs.load(Ordering::Relaxed),
                e.repl_partials.load(Ordering::Relaxed),
                PANICS.load(Ordering::Relaxed),
            );
            bulk(out, s.as_bytes());
        }
        b"DIGEST" => {
            let d = e.digest();
            let mut s = String::with_capacity(d.len() * 24);
            for (i, (n, h)) in d.iter().enumerate() {
                s.push_str(&format!("{i}:{n}:{h}\r\n"));
            }
            bulk(out, s.as_bytes());
        }
        b"WAIT" => {
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            let numreplicas = atoi(args[1]).unwrap_or(0).max(0) as usize;
            let ms = atoi(args[2]).unwrap_or(0) as u64;
            let target = e.repl_offset.load(Ordering::Relaxed);
            let have = repl_acks()
                .lock()
                .unwrap()
                .values()
                .filter(|a| **a >= target)
                .count();
            if have >= numreplicas {
                int(out, have as i64);
                return;
            }
            // park: woken by incoming REPLACKs, deadline-reaped by the sweep
            let deadline_ms = if ms == 0 {
                u64::MAX
            } else {
                now_ms() + ms
            };
            repl_waiters().lock().unwrap().push(Arc::new(Waiter {
                w: widx,
                token,
                deadline_ms,
                timeout_reply: b":0\r\n",
                kind: WaitKind::ReplAck { target, numreplicas },
            }));
        }
        b"REPLACK" => {
            if args.len() < 2 {
                return err(out, "wrong number of arguments");
            }
            let n = atoi(args[1]).unwrap_or(0) as u64;
            e.note_replica_ack(n);
            // only conns that actually became replication streams count —
            // a random client can't fabricate WAIT-satisfying acks
            if let Some(a) = repl_acks().lock().unwrap().get_mut(&(widx, token)) {
                *a = (*a).max(n);
            }
            // wake every parked WAIT; they re-eval and re-park if unsatisfied
            let ws: Vec<std::sync::Arc<Waiter>> =
                std::mem::take(&mut *repl_waiters().lock().unwrap());
            if !ws.is_empty() {
                if let Some(mbx) = MAILBOXES.get() {
                    let wakes = PUB_WAKES.get();
                    for wt in ws {
                        let w = wt.w;
                        mbx[w].lock().unwrap().push((wt.token, MailMsg::Retry(wt)));
                        if let Some(wakes) = wakes {
                            if let Some(wk) = wakes.get(w) {
                                wk.wake();
                            }
                        }
                    }
                }
            }
        }
        b"VERIFY" => match e.verify_wals() {
            Ok((n, good, total, bad)) => {
                let s = format!(
                    "wal_records:{n}\r\nwal_valid_bytes:{good}\r\nwal_file_bytes:{total}\r\nwal_corrupt_files:{bad}"
                );
                bulk(out, s.as_bytes());
            }
            Err(_) => err(out, "verify failed"),
        },
        b"SIMULATE" => {
            let worlds = args.get(1).and_then(|a| atoi(a)).unwrap_or(5).clamp(1, 50);
            let ops = args.get(2).and_then(|a| atoi(a)).unwrap_or(200).clamp(1, 5000);
            let seed = now_ms() ^ 0x5eed;
            let snaps = e.export_snapshots();
            let sync = *SYNC_MODE.get().unwrap_or(&SyncMode::Group);
            let t0 = std::time::Instant::now();
            match satisfy_core::simulate::simulate(&snaps, e.shard_count(), seed, worlds, ops, sync) {
                Ok(r) => {
                    let keys = r
                        .lost_keys
                        .iter()
                        .map(|k| String::from_utf8_lossy(k).into_owned())
                        .collect::<Vec<_>>()
                        .join(",");
                    let s = format!(
                        "worlds:{}\r\nseed:{}\r\ncrashes:{}\r\nworlds_with_loss:{}\r\nlost_bytes_total:{}\r\nlost_keys:{}\r\nsurvivors_min:{}\r\nsurvivors_max:{}\r\ntook_ms:{}",
                        r.worlds, seed, r.crashes, r.worlds_with_loss, r.lost_bytes_total,
                        keys, r.survivors_min, r.survivors_max, t0.elapsed().as_millis()
                    );
                    bulk(out, s.as_bytes());
                }
                Err(er) => io_err(out, &er),
            }
        }
        b"SHUTDOWN" => {
            out.extend_from_slice(b"+BYE\r\n");
            let ee = Arc::clone(e);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(200));
                ee.shutdown();
                std::process::exit(0);
            });
        }
        b"REPLICAOF" | b"SLAVEOF" => {
            if args.len() < 3 {
                return err(out, "wrong number of arguments");
            }
            let host = String::from_utf8_lossy(args[1]).into_owned();
            let port = String::from_utf8_lossy(args[2]).into_owned();
            if host.eq_ignore_ascii_case("no") && port.eq_ignore_ascii_case("one") {
                REPLICA_STOP.store(true, Ordering::Relaxed);
                REPL_CMD_GEN.fetch_add(1, Ordering::Relaxed);
                IS_REPLICA.store(false, Ordering::Relaxed);
                out.extend_from_slice(b"+OK\r\n");
                return;
            }
            REPLICA_STOP.store(false, Ordering::Relaxed);
            IS_REPLICA.store(true, Ordering::Relaxed);
            let gen = REPL_CMD_GEN.fetch_add(1, Ordering::Relaxed) + 1;
            let ee = Arc::clone(e);
            std::thread::spawn(move || replica_loop(host, port, ee, gen));
            out.extend_from_slice(b"+OK\r\n");
        }
        b"ROLE" => {
            let role = if IS_REPLICA.load(Ordering::Relaxed) {
                "replica"
            } else {
                "master"
            };
            bulk(out, role.as_bytes());
        }
        b"QUIT" => out.extend_from_slice(b"+OK\r\n"),
        _ => err(out, "unknown command"),
    }
}

fn replica_loop(host: String, port: String, engine: Arc<Engine>, gen: u64) {
    while !REPLICA_STOP.load(Ordering::Relaxed) && REPL_CMD_GEN.load(Ordering::Relaxed) == gen {
        let addr = format!("{host}:{port}");
        match TcpStream::connect(&addr) {
            Ok(mut s) => {
                if let Err(e) = replica_session(&mut s, &engine, &addr, gen) {
                    eprintln!("replica: session ended: {e}");
                }
            }
            Err(e) => eprintln!("replica: connect {addr}: {e}"),
        }
        for _ in 0..50 {
            if REPLICA_STOP.load(Ordering::Relaxed) || REPL_CMD_GEN.load(Ordering::Relaxed) != gen {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

fn replica_session(
    s: &mut TcpStream,
    engine: &Arc<Engine>,
    addr: &str,
    gen: u64,
) -> std::io::Result<()> {
    s.set_nodelay(true).ok();
    let rid = REPL_ID.load(Ordering::Relaxed);
    let roff = REPL_OFF.load(Ordering::Relaxed);
    let (a, b) = (rid.to_string(), roff.to_string());
    let cmd = format!("*3\r\n$5\r\nPSYNC\r\n${}\r\n{}\r\n${}\r\n{}\r\n", a.len(), a, b.len(), b);
    s.write_all(cmd.as_bytes())?;
    let mut buf = Vec::with_capacity(1 << 20);
    let line = read_line(s, &mut buf)?;
    let mut applied: u64;
    // per-shard stream watermarks from a fullsync: stream records below
    // their shard's watermark are already inside the loaded snapshot —
    // replaying them would double-apply non-idempotent ops (pops, pushes)
    let mut watermarks: Vec<u64> = Vec::new();
    if let Some(rest) = line.strip_prefix("+FULLSYNC ") {
        let mut it = rest.split_whitespace();
        let bad = || std::io::Error::new(std::io::ErrorKind::InvalidData, "bad sync reply");
        let nshards: usize = it.next().and_then(|n| n.parse().ok()).ok_or_else(bad)?;
        let replid: u64 = it.next().and_then(|n| n.parse().ok()).ok_or_else(bad)?;
        let off: u64 = it.next().and_then(|n| n.parse().ok()).ok_or_else(bad)?;
        for _ in 0..nshards {
            watermarks.push(it.next().and_then(|n| n.parse().ok()).ok_or_else(bad)?);
        }
        for i in 0..nshards {
            let body = read_bulk(s, &mut buf)?;
            engine.load_shard(i, &body)?;
        }
        REPL_ID.store(replid, Ordering::Relaxed);
        applied = off;
        eprintln!("replica: fullsync done, streaming from {off}");
    } else if line.starts_with("+CONTINUE") {
        applied = roff;
        eprintln!("replica: partial sync from {applied}");
    } else {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "bad sync reply"));
    }
    REPL_OFF.store(applied, Ordering::Relaxed);
    let sgen = REPL_GEN.fetch_add(1, Ordering::Relaxed) + 1;
    {
        let ee = Arc::clone(engine);
        let addr = addr.to_string();
        std::thread::spawn(move || digest_watchdog(&addr, ee, sgen));
    }
    // 100ms read timeout doubles as the ack tick: REPLACK rides the
    // replication conn itself, no side connections
    s.set_read_timeout(Some(Duration::from_millis(100)))?;
    let mut acked = applied;
    loop {
        if REPLICA_STOP.load(Ordering::Relaxed) || REPL_CMD_GEN.load(Ordering::Relaxed) != gen {
            return Ok(());
        }
        match read_bulk_tmo(s, &mut buf)? {
            Some(rec) => {
                let rec_off = applied;
                applied += rec.len() as u64;
                if !watermark_skip(&rec, &watermarks, engine, rec_off) {
                    engine.apply_record(&rec);
                }
                REPL_OFF.store(applied, Ordering::Relaxed);
                if applied - acked >= 1 << 16 {
                    let body = applied.to_string();
                    let msg = format!("*2\r\n$7\r\nREPLACK\r\n${}\r\n{}\r\n", body.len(), body);
                    if s.write_all(msg.as_bytes()).is_err() {
                        return Ok(());
                    }
                    acked = applied;
                }
            }
            None => {
                if acked < applied {
                    let body = applied.to_string();
                    let msg = format!("*2\r\n$7\r\nREPLACK\r\n${}\r\n{}\r\n", body.len(), body);
                    if s.write_all(msg.as_bytes()).is_err() {
                        return Ok(());
                    }
                    acked = applied;
                }
            }
        }
    }
}

/// true when a stream record is already reflected in the loaded
/// snapshot: its offset sits below the watermark of the shard its key
/// belongs to. empty-key records (flush) use the strictest shard cut.
/// self-disabling: live records sit above every watermark by construction
fn watermark_skip(rec: &[u8], wm: &[u64], engine: &Arc<Engine>, rec_off: u64) -> bool {
    if wm.is_empty() || rec.len() < 21 {
        return false;
    }
    let klen = u32::from_le_bytes(rec[13..17].try_into().unwrap()) as usize;
    if rec.len() < 21 + klen {
        return false;
    }
    let cut = if klen == 0 {
        wm.iter().min().copied().unwrap_or(0)
    } else {
        wm.get(engine.shard_index(&rec[21..21 + klen]))
            .copied()
            .unwrap_or(0)
    };
    rec_off < cut
}

/// timeout-tolerant read_bulk: Ok(None) on a read timeout, buffered
/// partial frames survive in buf for the next call
fn read_bulk_tmo(s: &mut TcpStream, buf: &mut Vec<u8>) -> std::io::Result<Option<Vec<u8>>> {
    loop {
        if !buf.is_empty() && buf[0] != b'$' {
            // stream desync (e.g. an error frame mid-stream) — die and
            // reconnect rather than spin on bytes we can never parse
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "replication stream desync",
            ));
        }
        if buf.len() >= 4 && buf[0] == b'$' {
            if let Some(nl) = buf.iter().position(|&b| b == b'\n') {
                let len: usize = String::from_utf8_lossy(&buf[1..nl - 1])
                    .parse()
                    .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad bulk"))?;
                if buf.len() >= nl + 1 + len + 2 {
                    let body = buf[nl + 1..nl + 1 + len].to_vec();
                    buf.drain(..nl + 1 + len + 2);
                    return Ok(Some(body));
                }
            }
        }
        match fill(s, buf) {
            Ok(()) => {}
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Ok(None)
            }
            Err(e) => return Err(e),
        }
    }
}

/// Every 30s: fetch primary DIGEST, compare to local. A persistent
/// mismatch = data divergence — scream.
fn digest_watchdog(primary: &str, engine: Arc<Engine>, gen: u64) {
    loop {
        std::thread::sleep(Duration::from_secs(30));
        if REPLICA_STOP.load(Ordering::Relaxed) || REPL_GEN.load(Ordering::Relaxed) != gen {
            return;
        }
        let remote = fetch_digest(primary);
        let local = engine.digest();
        let same = match &remote {
            Some(r) => *r == local,
            None => continue,
        };
        if !same {
            // could be transient lag: re-check after 2s before screaming
            std::thread::sleep(Duration::from_secs(2));
            if let Some(r2) = fetch_digest(primary) {
                if r2 == engine.digest() {
                    continue;
                }
            }
            eprintln!("ALERT: replica digest diverged from primary");
        }
    }
}

fn fetch_digest(addr: &str) -> Option<Vec<(u64, u64)>> {
    let mut s = TcpStream::connect(addr).ok()?;
    s.write_all(b"*1\r\n$6\r\nDIGEST\r\n").ok()?;
    let mut buf = Vec::new();
    let body = read_bulk(&mut s, &mut buf).ok()?;
    let text = String::from_utf8_lossy(&body);
    let mut v = Vec::new();
    for line in text.lines() {
        let mut it = line.split(':');
        let _idx = it.next()?;
        let n: u64 = it.next()?.parse().ok()?;
        let h: u64 = it.next()?.parse().ok()?;
        v.push((n, h));
    }
    Some(v)
}

fn fill(s: &mut TcpStream, buf: &mut Vec<u8>) -> std::io::Result<()> {
    let mut chunk = [0u8; 64 * 1024];
    let n = s.read(&mut chunk)?;
    if n == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "eof",
        ));
    }
    buf.extend_from_slice(&chunk[..n]);
    Ok(())
}

fn read_line(s: &mut TcpStream, buf: &mut Vec<u8>) -> std::io::Result<String> {
    loop {
        if let Some(p) = buf.iter().position(|&b| b == b'\n') {
            let line = String::from_utf8_lossy(&buf[..p.saturating_sub(1)]).into_owned();
            buf.drain(..p + 1);
            return Ok(line);
        }
        fill(s, buf)?;
    }
}

fn read_bulk(s: &mut TcpStream, buf: &mut Vec<u8>) -> std::io::Result<Vec<u8>> {
    loop {
        if buf.len() >= 4 && buf[0] == b'$' {
            if let Some(nl) = buf.iter().position(|&b| b == b'\n') {
                let len: usize = String::from_utf8_lossy(&buf[1..nl - 1])
                    .parse()
                    .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad bulk"))?;
                if buf.len() >= nl + 1 + len + 2 {
                    let body = buf[nl + 1..nl + 1 + len].to_vec();
                    buf.drain(..nl + 1 + len + 2);
                    return Ok(body);
                }
            }
        }
        fill(s, buf)?;
    }
}

/// offline forensics: the datadir is copied into an in-memory disk — the
/// real files are never touched — and the engine boots on top of it.
fn analyze(dir: &std::path::Path, shards: usize) -> std::io::Result<()> {
    let sim = Arc::new(SimStorage::new(1));
    let vdir = std::path::Path::new("analyze");
    let mut max_idx = 0usize;
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let is_wal = name.starts_with("wal-") && name.ends_with(".log");
            let is_snap = name.starts_with("snap-") && name.ends_with(".bin");
            if !(is_wal || is_snap || name == "satisfy.state") {
                continue;
            }
            let bytes = std::fs::read(e.path())?;
            sim.write(&vdir.join(&name), &bytes)?;
            // wal files are created lazily: a shard with zero writes has
            // no file, so the max index is only a lower bound on shards
            if let Some(i) = name[4..8].parse::<usize>().ok() {
                max_idx = max_idx.max(i + 1);
            }
        }
    }
    let shards = shards.max(max_idx).next_power_of_two();
    let engine = Engine::open_with(
        Some(vdir),
        Config {
            shards,
            sync: SyncMode::None,
            ..Config::default()
        },
        sim,
    )?;
    let boot = engine.boot_report();
    println!("=== satisfy forensic analysis: {} ===", dir.display());
    println!("crashed_previous_boot : {}", boot.crashed);
    println!("wal_bytes_lost        : {}", boot.wal_lost_bytes);
    let mut keys: Vec<String> = boot
        .lost_keys
        .iter()
        .map(|k| String::from_utf8_lossy(k).into_owned())
        .collect();
    keys.sort();
    keys.dedup();
    println!("lost_keys             : {}", keys.len());
    for k in keys.iter().take(64) {
        println!("  - {k}");
    }
    if keys.len() > 64 {
        println!("  ... and {} more", keys.len() - 64);
    }
    println!("keys_recovered        : {}", engine.len());
    let digest = engine.digest();
    let (n, h): (u64, u64) = digest
        .iter()
        .copied()
        .fold((0, 0), |(an, ah), (n, h)| (an + n, ah ^ h.rotate_left(n as u32 & 63)));
    println!("combined_digest       : {n} keys / hash {h:016x}");
    Ok(())
}

fn alert(cmd: &Option<String>, msg: &str) {
    eprintln!("ALERT: {msg}");
    if let Some(c) = cmd {
        let m = msg.to_string();
        let c = c.clone();
        std::thread::spawn(move || {
            let line = format!("{c} \"{m}\"");
            #[cfg(windows)]
            let mut p = std::process::Command::new("cmd");
            #[cfg(windows)]
            let p = p.args(["/C", &line]);
            #[cfg(unix)]
            let mut p = std::process::Command::new("sh");
            #[cfg(unix)]
            let p = p.args(["-c", &line]);
            let _ = p.spawn();
        });
    }
}

fn write_blocked(out: &mut Vec<u8>) -> bool {
    if IS_REPLICA.load(Ordering::Relaxed) {
        err(out, "READONLY replica");
        return true;
    }
    if DEGRADED.load(Ordering::Relaxed) {
        err(out, "DEGRADED durability failure, node is read-only");
        return true;
    }
    false
}

fn io_err(out: &mut Vec<u8>, e: &std::io::Error) {
    if e.kind() == std::io::ErrorKind::InvalidInput {
        out.push(b'-');
        if let Some(m) = e.get_ref() {
            out.extend_from_slice(m.to_string().as_bytes());
        }
        out.extend_from_slice(b"\r\n");
    } else {
        err(out, "io error");
    }
}

fn zrange_query(
    e: &Engine,
    key: &[u8],
    lo: &[u8],
    hi: &[u8],
    rest: &[&[u8]],
) -> Result<(Vec<(Box<[u8]>, f64)>, bool), &'static str> {
    let mut byscore = false;
    let mut bylex = false;
    let mut rev = false;
    let mut withscores = false;
    let mut limit: Option<(i64, i64)> = None;
    let mut i = 0;
    while i < rest.len() {
        if rest[i].eq_ignore_ascii_case(b"BYSCORE") {
            byscore = true;
        } else if rest[i].eq_ignore_ascii_case(b"BYLEX") {
            bylex = true;
        } else if rest[i].eq_ignore_ascii_case(b"REV") {
            rev = true;
        } else if rest[i].eq_ignore_ascii_case(b"WITHSCORES") {
            withscores = true;
        } else if rest[i].eq_ignore_ascii_case(b"LIMIT") && i + 2 < rest.len() {
            limit = Some((atoi_signed(rest[i + 1]), atoi_signed(rest[i + 2])));
            i += 2;
        } else {
            return Err("syntax error");
        }
        i += 1;
    }
    if byscore && bylex {
        return Err("syntax error");
    }
    if limit.is_some() && !(byscore || bylex) {
        return Err("syntax error");
    }
    let items: Vec<(Box<[u8]>, f64)> = if byscore {
        let (a, b) = if rev { (hi, lo) } else { (lo, hi) };
        let Some((min, min_ex)) = score_bound(a) else {
            return Err("ERR min or max is not a float");
        };
        let Some((max, max_ex)) = score_bound(b) else {
            return Err("ERR min or max is not a float");
        };
        let mut it = if rev {
            match e.zrevrangebyscore(key, min, !min_ex, max, !max_ex) {
                Ok(v) => v,
                Err(_) => return Err("WRONGTYPE Operation against a key holding the wrong kind of value"),
            }
        } else {
            match e.zrangebyscore(key, min, max) {
                Ok(v) => v
                    .into_iter()
                    .filter(|(_, sc)| !(min_ex && *sc == min) && !(max_ex && *sc == max))
                    .collect(),
                Err(_) => return Err("WRONGTYPE Operation against a key holding the wrong kind of value"),
            }
        };
        if let Some((off, cnt)) = limit {
            let off = off.max(0) as usize;
            it = if off >= it.len() {
                Vec::new()
            } else if cnt < 0 {
                it[off..].to_vec()
            } else {
                it[off..(off + cnt as usize).min(it.len())].to_vec()
            };
        }
        it
    } else if bylex {
        let (a, b) = if rev { (hi, lo) } else { (lo, hi) };
        let (Some(lb), Some(hb)) = (
            satisfy_core::LexBound::parse(a),
            satisfy_core::LexBound::parse(b),
        ) else {
            return Err("ERR min or max not valid string range item");
        };
        let (off, cnt) = limit.unwrap_or((0, -1));
        let ms = match e.zrangebylex(key, &lb, &hb, rev, off, cnt) {
            Ok(v) => v,
            Err(_) => return Err("WRONGTYPE Operation against a key holding the wrong kind of value"),
        };
        let mut it = Vec::with_capacity(ms.len());
        for m in ms {
            let sc = e.zscore(key, &m).ok().flatten().unwrap_or(0.0);
            it.push((m, sc));
        }
        it
    } else {
        let mut it = match e.zrange(key, 0, -1) {
            Ok(v) => v,
            Err(_) => return Err("WRONGTYPE Operation against a key holding the wrong kind of value"),
        };
        if rev {
            it.reverse();
        }
        let n = it.len() as i64;
        let norm = |x: i64| if x < 0 { (n + x).max(0) } else { x };
        let (l, h) = (norm(atoi_signed(lo)), norm(atoi_signed(hi)).min(n - 1));
        if l > h || n == 0 {
            Vec::new()
        } else {
            it[l as usize..=(h as usize)].to_vec()
        }
    };
    Ok((items, withscores))
}

static COMMAND_NAMES: &[&str] = &[
    "ACL", "APPEND", "AUTH", "BGSAVE", "BITCOUNT", "BITFIELD", "BITFIELD_RO", "BITOP",
    "BITPOS", "BLMOVE", "BLMPOP", "BLPOP", "BRPOP", "BRPOPLPUSH", "BZMPOP", "BZPOPMAX",
    "BZPOPMIN", "CLIENT", "CLUSTER", "COMMAND", "CONFIG", "COPY", "DBSIZE", "DEBUG",
    "DECR", "DECRBY", "DEL", "DIGEST", "DUMP", "ECHO", "EVAL", "EVALSHA",
    "EXISTS", "EXPIRE", "EXPIREAT", "EXPIRETIME", "FAILOVER", "FLUSHALL", "FLUSHDB", "GEOADD",
    "GEODIST", "GEOHASH", "GEOPOS", "GEORADIUS", "GEORADIUSBYMEMBER", "GEOSEARCH", "GEOSEARCHSTORE", "GET",
    "GETBIT", "GETDEL", "GETEX", "GETRANGE", "GETSET", "HDEL", "HELLO", "HEXISTS",
    "HGET", "HGETALL", "HINCRBY", "HINCRBYFLOAT", "HKEYS", "HLEN", "HMGET", "HMSET",
    "HRANDFIELD", "HSCAN", "HSET", "HSETNX", "HVALS", "INCR", "INCRBY", "INCRBYFLOAT",
    "INFO", "KEYS", "LASTSAVE", "LCS", "LINDEX", "LINSERT", "LLEN", "LMOVE",
    "LMPOP", "LOLWUT", "LPOP", "LPOS", "LPUSH", "LPUSHX", "LRANGE", "LREM",
    "LSET", "LTRIM", "MEMORY", "MGET", "MONITOR", "MOVE", "MSET", "MSETNX",
    "OBJECT", "PERSIST", "PEXPIRE", "PEXPIREAT", "PEXPIRETIME", "PFADD", "PFCOUNT", "PFMERGE",
    "PING", "PSETEX", "PSUBSCRIBE", "PTTL", "PUBLISH", "PUBSUB", "PUNSUBSCRIBE", "QUIT",
    "RANDOMKEY", "RENAME", "RENAMENX", "REPLACK", "REPLICAOF", "RESET", "RESTORE", "ROLE",
    "RPOP", "RPOPLPUSH", "RPUSH", "RPUSHX", "SADD", "SAVE", "SCAN", "SCARD",
    "SCRIPT", "SDIFF", "SDIFFSTORE", "SELECT", "SET", "SETBIT", "SETEX", "SETNX",
    "SETRANGE", "SHUTDOWN", "SIMULATE", "SINTER", "SINTERCARD", "SINTERSTORE", "SISMEMBER", "SLAVEOF",
    "SLOWLOG", "SMEMBERS", "SMISMEMBER", "SMOVE", "SORT", "SORT_RO", "SPOP", "SRANDMEMBER",
    "SREM", "SSCAN", "STRLEN", "SUBSCRIBE", "SUBSTR", "SUNION", "SUNIONSTORE", "SWAPDB",
    "TIME", "TOUCH", "TTL", "TYPE", "UNLINK", "UNSUBSCRIBE", "VERIFY", "WAIT",
    "WAITAOF", "XACK", "XADD", "XAUTOCLAIM", "XCLAIM", "XDEL", "XGROUP", "XINFO",
    "XLEN", "XPENDING", "XRANGE", "XREAD", "XREADGROUP", "XREVRANGE", "XSETID", "XTRIM",
    "ZADD", "ZCARD", "ZCOUNT", "ZDIFF", "ZDIFFSTORE", "ZINCRBY", "ZINTER", "ZINTERCARD",
    "ZINTERSTORE", "ZLEXCOUNT", "ZMPOP", "ZMSCORE", "ZPOPMAX", "ZPOPMIN", "ZRANDMEMBER", "ZRANGE",
    "ZRANGEBYLEX", "ZRANGEBYSCORE", "ZRANGESTORE", "ZRANK", "ZREM", "ZREMRANGEBYLEX", "ZREMRANGEBYRANK", "ZREMRANGEBYSCORE",
    "ZREVRANGE", "ZREVRANGEBYLEX", "ZREVRANGEBYSCORE", "ZREVRANK", "ZSCAN", "ZSCORE", "ZUNION", "ZUNIONSTORE",
];

fn score(a: &[u8]) -> Option<f64> {
    let t = std::str::from_utf8(a).ok()?;
    let v: f64 = t.parse().ok()?;
    if v.is_nan() {
        None
    } else {
        Some(v)
    }
}

fn score_bound(a: &[u8]) -> Option<(f64, bool)> {
    if let Some(rest) = a.strip_prefix(b"(") {
        score(rest).map(|v| (v, true))
    } else if a.eq_ignore_ascii_case(b"-inf") {
        Some((f64::NEG_INFINITY, false))
    } else if a.eq_ignore_ascii_case(b"inf") || a.eq_ignore_ascii_case(b"+inf") {
        Some((f64::INFINITY, false))
    } else {
        score(a).map(|v| (v, false))
    }
}

fn fmt_score(sc: f64) -> String {
    if sc == f64::INFINITY {
        "inf".into()
    } else if sc == f64::NEG_INFINITY {
        "-inf".into()
    } else {
        sc.to_string()
    }
}

fn write_zitems(out: &mut Vec<u8>, items: Vec<(Box<[u8]>, f64)>, withscores: bool) {
    let n = if withscores { items.len() * 2 } else { items.len() };
    arr(out, n);
    for (m, sc) in items {
        bulk(out, &m);
        if withscores {
            bulk(out, fmt_score(sc).as_bytes());
        }
    }
}

fn atoi_signed(b: &[u8]) -> i64 {
    let (neg, d) = match b.first() {
        Some(b'-') => (true, &b[1..]),
        _ => (false, b),
    };
    let n = atoi(d).unwrap_or(0) as i64;
    if neg {
        -n
    } else {
        n
    }
}

fn atoi_signed_opt(b: &[u8]) -> Option<i64> {
    let (neg, d) = match b.first() {
        Some(b'-') => (true, &b[1..]),
        _ => (false, b),
    };
    atoi(d).map(|n| if neg { -(n as i64) } else { n as i64 })
}

// ---- stream helpers

fn parse_stream_id(b: &[u8], lax: bool) -> Option<satisfy_core::XId> {
    if b == b"*" {
        return Some(satisfy_core::XId::Auto);
    }
    match b.iter().position(|x| *x == b'-') {
        Some(dash) => {
            let ms = atoi_u64(&b[..dash])?;
            let seqb = &b[dash + 1..];
            if seqb == b"*" {
                return Some(satisfy_core::XId::Ms(ms));
            }
            let seq = atoi_u64(seqb)?;
            Some(satisfy_core::XId::Seq(ms, seq))
        }
        None if lax => Some(satisfy_core::XId::Seq(atoi_u64(b)?, 0)),
        None => None,
    }
}

fn parse_range_id(b: &[u8], hi: bool) -> Option<(u64, u64)> {
    if b == b"-" {
        return Some((0, 0));
    }
    if b == b"+" {
        return Some((u64::MAX, u64::MAX));
    }
    match b.iter().position(|x| *x == b'-') {
        Some(d) => Some((atoi_u64(&b[..d])?, atoi_u64(&b[d + 1..])?)),
        None => Some((atoi_u64(b)?, if hi { u64::MAX } else { 0 })),
    }
}

fn parse_f64(b: &[u8]) -> Option<f64> {
    std::str::from_utf8(b).ok()?.parse().ok()
}

fn atoi_u64(b: &[u8]) -> Option<u64> {
    if b.is_empty() || b.len() > 20 {
        return None;
    }
    let mut n: u64 = 0;
    for &d in b {
        if !d.is_ascii_digit() {
            return None;
        }
        n = n.checked_mul(10)?.checked_add((d - b'0') as u64)?;
    }
    Some(n)
}

fn fmt_id(ms: u64, seq: u64) -> String {
    format!("{}-{}", ms, seq)
}

fn write_xentries(out: &mut Vec<u8>, items: &[(u64, u64, Vec<(Box<[u8]>, Box<[u8]>)>)]) {
    arr(out, items.len());
    for (ms, seq, pairs) in items {
        arr(out, 2);
        bulk(out, fmt_id(*ms, *seq).as_bytes());
        arr(out, pairs.len() * 2);
        for (f, v) in pairs {
            bulk(out, f);
            bulk(out, v);
        }
    }
}

fn dir_flag(b: &[u8]) -> Option<bool> {
    if b.eq_ignore_ascii_case(b"LEFT") {
        Some(true)
    } else if b.eq_ignore_ascii_case(b"RIGHT") {
        Some(false)
    } else {
        None
    }
}

/// Decimal n written straight into out — format!/to_string would heap-
/// allocate on every single reply, which dominates the pipeline path.
#[inline]
fn put_u64(out: &mut Vec<u8>, mut n: u64) {
    let mut tmp = [0u8; 20];
    let mut i = 20;
    loop {
        i -= 1;
        tmp[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(&tmp[i..]);
}

#[inline]
fn put_i64(out: &mut Vec<u8>, n: i64) {
    if n < 0 {
        out.push(b'-');
        put_u64(out, n.unsigned_abs());
    } else {
        put_u64(out, n as u64);
    }
}

#[inline]
pub(crate) fn int(out: &mut Vec<u8>, n: i64) {
    out.push(b':');
    put_i64(out, n);
    out.extend_from_slice(b"\r\n");
}

#[inline]
pub(crate) fn arr(out: &mut Vec<u8>, n: usize) {
    out.push(b'*');
    put_u64(out, n as u64);
    out.extend_from_slice(b"\r\n");
}

#[inline]
pub(crate) fn bulk(out: &mut Vec<u8>, v: &[u8]) {
    out.push(b'$');
    put_u64(out, v.len() as u64);
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(v);
    out.extend_from_slice(b"\r\n");
}

#[inline]
pub(crate) fn nilx(out: &mut Vec<u8>, p3: bool) {
    out.extend_from_slice(if p3 { b"_\r\n" } else { b"$-1\r\n" });
}

#[inline]
fn dbl(out: &mut Vec<u8>, f: f64, p3: bool) {
    dblb(out, fmt_score(f).as_bytes(), p3)
}

#[inline]
fn dblb(out: &mut Vec<u8>, v: &[u8], p3: bool) {
    if p3 {
        out.push(b',');
        out.extend_from_slice(v);
        out.extend_from_slice(b"\r\n");
    } else {
        bulk(out, v);
    }
}

#[inline]
fn map_hdr(out: &mut Vec<u8>, pairs: usize, p3: bool) {
    if p3 {
        out.push(b'%');
        put_u64(out, pairs as u64);
    } else {
        out.push(b'*');
        put_u64(out, pairs as u64 * 2);
    }
    out.extend_from_slice(b"\r\n");
}

#[inline]
fn set_hdr(out: &mut Vec<u8>, n: usize, p3: bool) {
    out.push(if p3 { b'~' } else { b'*' });
    put_u64(out, n as u64);
    out.extend_from_slice(b"\r\n");
}

#[inline]
fn err(out: &mut Vec<u8>, msg: &str) {
    out.extend_from_slice(b"-ERR ");
    out.extend_from_slice(msg.as_bytes());
    out.extend_from_slice(b"\r\n");
}

// ---- geo: redis-compatible 52-bit geohash scores in a plain zset ----
const GEO_LAT_MIN: f64 = -85.05112878;
const GEO_LAT_MAX: f64 = 85.05112878;
const GEO_BITS: u32 = 26;
/// redis uses this exact earth radius for GEODIST
const GEO_R: f64 = 6372797.560856;
const GEO_ALPHA: &[u8] = b"0123456789bcdefghjkmnpqrstuvwxyz";

fn geo_encode(lon: f64, lat: f64) -> Option<u64> {
    if !lon.is_finite()
        || !lat.is_finite()
        || !(-180.0..=180.0).contains(&lon)
        || !(GEO_LAT_MIN..=GEO_LAT_MAX).contains(&lat)
    {
        return None;
    }
    let scale = (1u64 << GEO_BITS) as f64;
    // same op order as redis: (coord - min) * scale / (max - min)
    let li = (((lon + 180.0) * scale) / 360.0) as u64;
    let la = (((lat - GEO_LAT_MIN) * scale) / (GEO_LAT_MAX - GEO_LAT_MIN)) as u64;
    let (li, la) = (li.min((1 << GEO_BITS) - 1), la.min((1 << GEO_BITS) - 1));
    Some(interleave(la as u32, li as u32))
}

/// even bits = lat, odd bits = lon — matches redis interleave64
fn interleave(x: u32, y: u32) -> u64 {
    let mut r = 0u64;
    for i in 0..32 {
        r |= (((x >> i) & 1) as u64) << (2 * i);
        r |= (((y >> i) & 1) as u64) << (2 * i + 1);
    }
    r
}

fn deinterleave(bits: u64) -> (u32, u32) {
    let (mut x, mut y) = (0u32, 0u32);
    for i in 0..32 {
        x |= (((bits >> (2 * i)) & 1) as u32) << i;
        y |= (((bits >> (2 * i + 1)) & 1) as u32) << i;
    }
    (x, y)
}

/// decode score -> (lon, lat) of the cell center; redis op order:
/// min + idx * (max - min) / scale
fn geo_decode(score: u64) -> (f64, f64) {
    let (la, li) = deinterleave(score);
    let scale = (1u64 << GEO_BITS) as f64;
    let lon = -180.0 + (li as f64 + 0.5) * 360.0 / scale;
    let lat = GEO_LAT_MIN + (la as f64 + 0.5) * (GEO_LAT_MAX - GEO_LAT_MIN) / scale;
    (lon, lat)
}

fn geo_dist(lon1: f64, lat1: f64, lon2: f64, lat2: f64) -> f64 {
    let (la1, la2) = (lat1.to_radians(), lat2.to_radians());
    let a = ((la2 - la1) / 2.0).sin().powi(2)
        + la1.cos() * la2.cos() * (((lon2 - lon1).to_radians()) / 2.0).sin().powi(2);
    2.0 * GEO_R * a.sqrt().asin()
}

fn unit_scale(u: &[u8]) -> Option<f64> {
    Some(match u.to_ascii_lowercase().as_slice() {
        b"m" => 1.0,
        b"km" => 1000.0,
        b"mi" => 1609.344,
        b"ft" => 0.3048,
        _ => return None,
    })
}

/// standard 11-char geohash text: the cell center bisected over the
/// *standard* ranges (lon [-180,180], lat [-90,90]) for 52 bits —
/// lat range differs from the stored score's clamp on purpose —
/// then the last char is zero-padded to 55 bits like redis emits.
fn geohash_str(score: u64) -> Vec<u8> {
    let (lon, lat) = geo_decode(score);
    let (mut lo, mut la) = ((-180.0_f64, 180.0_f64), (-90.0_f64, 90.0_f64));
    let mut out = Vec::with_capacity(11);
    let (mut buf, mut nbits) = (0u8, 0u8);
    for i in 0..52 {
        buf <<= 1;
        if i % 2 == 0 {
            let mid = (lo.0 + lo.1) / 2.0;
            if lon >= mid {
                buf |= 1;
                lo.0 = mid;
            } else {
                lo.1 = mid;
            }
        } else {
            let mid = (la.0 + la.1) / 2.0;
            if lat >= mid {
                buf |= 1;
                la.0 = mid;
            } else {
                la.1 = mid;
            }
        }
        nbits += 1;
        if nbits == 5 {
            out.push(GEO_ALPHA[buf as usize]);
            buf = 0;
            nbits = 0;
        }
    }
    out.push(GEO_ALPHA[(buf << (5 - nbits)) as usize]);
    out
}

pub(crate) fn fmt_f64(v: f64) -> String {
    format!("{}", v)
}

enum GeoMode {
    Radius(f64),   // meters
    Box(f64, f64), // half-width, half-height, meters
}

struct GeoQuery {
    src: Vec<u8>,
    center: (f64, f64), // lon, lat
    mode: GeoMode,
    sort: i8, // -1 desc, 0 none, 1 asc
    count: Option<usize>,
    unit: f64,
    with_coord: bool,
    with_dist: bool,
    with_hash: bool,
    store_dst: Option<Vec<u8>>,
    store_dist: bool,
}

struct GeoHit {
    member: Vec<u8>,
    dist: f64, // meters
    score: f64,
    lon: f64,
    lat: f64,
}

fn geo_parse(e: &Arc<Engine>, c: &[u8], args: &[&[u8]]) -> Result<GeoQuery, &'static str> {
    let mut q = GeoQuery {
        src: Vec::new(),
        center: (0.0, 0.0),
        mode: GeoMode::Radius(0.0),
        sort: 0,
        count: None,
        unit: 1.0,
        with_coord: false,
        with_dist: false,
        with_hash: false,
        store_dst: None,
        store_dist: false,
    };
    let mut i;
    match c {
        b"GEOSEARCH" => {
            q.src = args.get(1).ok_or("wrong number of arguments")?.to_vec();
            i = 2;
        }
        b"GEOSEARCHSTORE" => {
            if args.len() < 3 {
                return Err("wrong number of arguments");
            }
            q.store_dst = Some(args[1].to_vec());
            q.src = args[2].to_vec();
            i = 3;
        }
        b"GEORADIUS" | b"GEORADIUSBYMEMBER" => {
            q.src = args.get(1).ok_or("wrong number of arguments")?.to_vec();
            if args.len() < 5 {
                return Err("wrong number of arguments");
            }
            let ri = if c == b"GEORADIUS" { 4 } else { 3 };
            if args.len() <= ri + 1 {
                return Err("wrong number of arguments");
            }
            if c == b"GEORADIUS" {
                let (Some(lon), Some(lat)) = (parse_f64(args[2]), parse_f64(args[3])) else {
                    return Err("ERR value is not a valid float");
                };
                q.center = (lon, lat);
            } else {
                match e.zscore(args[1], args[2]) {
                    Ok(Some(sc)) => q.center = geo_decode(sc as u64),
                    _ => return Err("ERR could not decode requested zset member"),
                }
            }
            let (Some(r), Some(unit)) = (parse_f64(args[ri]), unit_scale(args[ri + 1])) else {
                return Err("ERR unsupported unit provided. please use M, KM, FT, MI");
            };
            q.mode = GeoMode::Radius(r * unit);
            q.unit = unit;
            i = ri + 2;
        }
        _ => unreachable!(),
    }
    if c == b"GEOSEARCH" || c == b"GEOSEARCHSTORE" {
        if i >= args.len() {
            return Err("syntax error");
        }
        if args[i].eq_ignore_ascii_case(b"FROMLONLAT") && i + 2 < args.len() {
            let (Some(lon), Some(lat)) = (parse_f64(args[i + 1]), parse_f64(args[i + 2])) else {
                return Err("ERR value is not a valid float");
            };
            q.center = (lon, lat);
            i += 3;
        } else if args[i].eq_ignore_ascii_case(b"FROMMEMBER") && i + 1 < args.len() {
            match e.zscore(&q.src, args[i + 1]) {
                Ok(Some(sc)) => q.center = geo_decode(sc as u64),
                _ => return Err("ERR could not decode requested zset member"),
            }
            i += 2;
        } else {
            return Err("syntax error");
        }
        if i >= args.len() {
            return Err("syntax error");
        }
        if args[i].eq_ignore_ascii_case(b"BYRADIUS") && i + 2 < args.len() {
            let (Some(r), Some(unit)) = (parse_f64(args[i + 1]), unit_scale(args[i + 2])) else {
                return Err("ERR unsupported unit provided. please use M, KM, FT, MI");
            };
            q.mode = GeoMode::Radius(r * unit);
            q.unit = unit;
            i += 3;
        } else if args[i].eq_ignore_ascii_case(b"BYBOX") && i + 3 < args.len() {
            let (Some(w), Some(h), Some(unit)) = (
                parse_f64(args[i + 1]),
                parse_f64(args[i + 2]),
                unit_scale(args[i + 3]),
            ) else {
                return Err("ERR unsupported unit provided. please use M, KM, FT, MI");
            };
            q.mode = GeoMode::Box(w * unit / 2.0, h * unit / 2.0);
            q.unit = unit;
            i += 4;
        } else {
            return Err("syntax error");
        }
    }
    let legacy = c == b"GEORADIUS" || c == b"GEORADIUSBYMEMBER";
    while i < args.len() {
        let a = args[i];
        if a.eq_ignore_ascii_case(b"ASC") {
            q.sort = 1;
        } else if a.eq_ignore_ascii_case(b"DESC") {
            q.sort = -1;
        } else if a.eq_ignore_ascii_case(b"COUNT") && i + 1 < args.len() {
            q.count = atoi(args[i + 1]);
            i += 1;
        } else if a.eq_ignore_ascii_case(b"ANY") {
            // accepted, ignored: we return deterministic first-N
        } else if a.eq_ignore_ascii_case(b"WITHCOORD") {
            q.with_coord = true;
        } else if a.eq_ignore_ascii_case(b"WITHDIST") {
            q.with_dist = true;
        } else if a.eq_ignore_ascii_case(b"WITHHASH") {
            q.with_hash = true;
        } else if (a.eq_ignore_ascii_case(b"STORE") || a.eq_ignore_ascii_case(b"STOREDIST"))
            && i + 1 < args.len()
            && legacy
        {
            q.store_dst = Some(args[i + 1].to_vec());
            q.store_dist = a.eq_ignore_ascii_case(b"STOREDIST");
            i += 1;
        } else {
            return Err("syntax error");
        }
        i += 1;
    }
    Ok(q)
}

/// full scan + center filter. O(n), and correct: redis measures
/// distances to cell centers.
fn geo_run(e: &Arc<Engine>, q: &GeoQuery) -> std::io::Result<Vec<GeoHit>> {
    let all = e.zrange(&q.src, 0, -1)?;
    let mut hits: Vec<GeoHit> = Vec::new();
    for (m, sc) in all {
        let (lon, lat) = geo_decode(sc as u64);
        let dist = geo_dist(q.center.0, q.center.1, lon, lat);
        let pass = match &q.mode {
            GeoMode::Radius(r) => dist <= *r,
            GeoMode::Box(hw, hh) => {
                let dx =
                    (lon - q.center.0).to_radians() * q.center.1.to_radians().cos() * GEO_R;
                let dy = (lat - q.center.1).to_radians() * GEO_R;
                dx.abs() <= *hw && dy.abs() <= *hh
            }
        };
        if pass {
            hits.push(GeoHit {
                dist,
                member: m.into_vec(),
                score: sc,
                lon,
                lat,
            });
        }
    }
    match q.sort {
        1 => hits.sort_by(|a, b| a.dist.partial_cmp(&b.dist).unwrap()),
        -1 => hits.sort_by(|a, b| b.dist.partial_cmp(&a.dist).unwrap()),
        _ => {}
    }
    if let Some(n) = q.count {
        hits.truncate(n);
    }
    Ok(hits)
}

fn geo_reply(out: &mut Vec<u8>, q: &GeoQuery, hits: &[GeoHit]) {
    arr(out, hits.len());
    let full = q.with_coord || q.with_dist || q.with_hash;
    for h in hits {
        if !full {
            bulk(out, &h.member);
            continue;
        }
        let mut n = 1;
        if q.with_dist {
            n += 1;
        }
        if q.with_hash {
            n += 1;
        }
        if q.with_coord {
            n += 1;
        }
        arr(out, n);
        bulk(out, &h.member);
        if q.with_dist {
            bulk(out, fmt_f64(h.dist / q.unit).as_bytes());
        }
        if q.with_hash {
            int(out, h.score as i64);
        }
        if q.with_coord {
            arr(out, 2);
            bulk(out, fmt_f64(h.lon).as_bytes());
            bulk(out, fmt_f64(h.lat).as_bytes());
        }
    }
}

