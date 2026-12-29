//! io_uring frontend: async recv/send SQEs batched through one submit_and_wait
//! per loop turn. userdata packs (conn_id << 8 | kind); kind: 0 recv, 1 send,
//! 2 wake, 3 tick (periodic replica drain).

use crate::{drain_replica, process_core, process_core_in, start_sync, ConnCore};
use io_uring::{opcode, types, IoUring};
use satisfy_core::Engine;
use std::collections::HashMap;
use std::net::TcpStream;
use std::os::unix::io::{AsRawFd, FromRawFd, IntoRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;

const RXBUF: usize = 64 * 1024;
const TICK_MS: u32 = 10;

const K_RECV: u64 = 0;
const K_SEND: u64 = 1;
const K_WAKE: u64 = 2;
const K_TICK: u64 = 3;

struct UConn {
    fd: RawFd,
    core: ConnCore,
    rxbuf: Vec<u8>,
    rx_armed: bool,
    tx: Vec<u8>,
    tx_pos: usize,
    send_inflight: bool,
    /// marked for removal; freed only once no armed SQE can touch
    /// rxbuf/tx — freeing under an in-flight recv is heap corruption
    dying: bool,
    shut: bool,
}

impl UConn {
    fn new(fd: RawFd) -> UConn {
        UConn {
            fd,
            core: ConnCore::new(),
            rxbuf: vec![0u8; RXBUF],
            rx_armed: false,
            tx: Vec::new(),
            tx_pos: 0,
            send_inflight: false,
            dying: false,
            shut: false,
        }
    }
}

fn pack(id: u64, kind: u64) -> u64 {
    (id << 8) | kind
}

/// submit_and_wait with EINTR retry — a signal (strace, SIGSTOP/CONT,
/// profilers) must never kill the worker.
fn submit_wait(ring: &mut io_uring::IoUring) {
    loop {
        match ring.submit_and_wait(1) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            r => {
                r.expect("submit_and_wait");
                return;
            }
        }
    }
}

/// small replies go out in one plain syscall, skipping the send SQE hop;
/// whatever doesn't fit gets armed normally next turn.
fn try_flush_now(c: &mut UConn) {
    if c.send_inflight || c.tx_pos < c.tx.len() || c.core.out.is_empty() {
        return;
    }
    use std::io::Write;
    let mut s = &*std::mem::ManuallyDrop::new(unsafe { TcpStream::from_raw_fd(c.fd) });
    if let Ok(n) = s.write(&c.core.out) {
        c.core.out.drain(..n);
    }
}

fn arm_recv(sq: &mut io_uring::SubmissionQueue, id: u64, c: &mut UConn) -> bool {
    let e = opcode::Recv::new(types::Fd(c.fd), c.rxbuf.as_mut_ptr(), RXBUF as u32)
        .build()
        .user_data(pack(id, K_RECV));
    match unsafe { sq.push(&e) } {
        Ok(()) => {
            c.rx_armed = true;
            true
        }
        Err(_) => false,
    }
}

fn arm_send(sq: &mut io_uring::SubmissionQueue, id: u64, c: &mut UConn) -> bool {
    std::mem::swap(&mut c.tx, &mut c.core.out);
    c.tx_pos = 0;
    let e = opcode::Send::new(types::Fd(c.fd), c.tx.as_ptr(), c.tx.len() as u32)
        .build()
        .user_data(pack(id, K_SEND));
    match unsafe { sq.push(&e) } {
        Ok(()) => {
            c.send_inflight = true;
            true
        }
        Err(_) => {
            std::mem::swap(&mut c.tx, &mut c.core.out); // give it back
            false
        }
    }
}

fn arm_send_more(sq: &mut io_uring::SubmissionQueue, id: u64, c: &mut UConn) -> bool {
    let e = opcode::Send::new(
        types::Fd(c.fd),
        unsafe { c.tx.as_ptr().add(c.tx_pos) },
        (c.tx.len() - c.tx_pos) as u32,
    )
    .build()
    .user_data(pack(id, K_SEND));
    match unsafe { sq.push(&e) } {
        Ok(()) => {
            c.send_inflight = true;
            true
        }
        Err(_) => false,
    }
}

pub fn worker(
    rx: std::sync::mpsc::Receiver<TcpStream>,
    wake_rx: UnixStream,
    engine: Arc<Engine>,
    widx: usize,
    mbx: std::sync::Arc<std::sync::Mutex<Vec<(usize, crate::MailMsg)>>>,
    sqpoll_fd: Option<i32>,
) -> ! {
    // SQPOLL: a kernel thread drains the submission queue — arming costs a
    // ring push, no io_uring_enter. one shared sqpoll thread for all workers;
    // a busy-polling kthread per worker would oversubscribe the cores.
    let mk = |sqpoll_ms: u32, attach: Option<i32>, fancy: bool| -> Option<IoUring> {
        let mut b = IoUring::builder();
        if fancy {
            b.setup_single_issuer().setup_coop_taskrun();
        }
        if sqpoll_ms > 0 {
            b.setup_sqpoll(sqpoll_ms);
        }
        if let Some(fd) = attach {
            b.setup_attach_wq(fd);
        }
        b.build(4096).ok()
    };
    let no_sqpoll = std::env::var_os("SATISFY_NOSQPOLL").is_some();
    let (mut ring, sqpoll) = if no_sqpoll {
        mk(0, None, true)
            .map(|r| (r, false))
            .unwrap_or_else(|| (IoUring::new(4096).expect("io_uring init failed"), false))
    } else {
        mk(2000, sqpoll_fd, true)
            .map(|r| (r, true))
            .or_else(|| mk(2000, sqpoll_fd, false).map(|r| (r, true)))
            .or_else(|| mk(2000, None, false).map(|r| (r, true)))
            .or_else(|| mk(0, None, true).map(|r| (r, false)))
            .unwrap_or_else(|| (IoUring::new(4096).expect("io_uring init failed"), false))
    };
    eprintln!("worker {widx}: io_uring sqpoll={sqpoll}");
    let wake_fd = wake_rx.as_raw_fd();
    std::mem::forget(wake_rx); // keep fd open for the process lifetime

    let mut conns: HashMap<u64, UConn> = HashMap::new();
    let mut next_id = 1u64;
    let mut wake_armed = false;
    let mut tick_armed = false;
    let mut tick_ts = Box::new(types::Timespec::new().sec(0).nsec(TICK_MS * 1_000_000));
    let mut wake_buf = vec![0u8; 256];

    loop {
        // ---- arm everything pending
        {
            let mut sq = ring.submission();
            if !wake_armed {
                let e = opcode::Recv::new(types::Fd(wake_fd), wake_buf.as_mut_ptr(), 256)
                    .build()
                    .user_data(pack(0, K_WAKE));
                if unsafe { sq.push(&e) }.is_ok() {
                    wake_armed = true;
                }
            }
            if !tick_armed {
                let e = opcode::Timeout::new(&*tick_ts)
                    .build()
                    .user_data(pack(0, K_TICK));
                if unsafe { sq.push(&e) }.is_ok() {
                    tick_armed = true;
                }
            }
            for (id, c) in conns.iter_mut() {
                if !c.rx_armed && !c.dying && !c.core.close_after_flush {
                    arm_recv(&mut sq, *id, c);
                }
                if !c.send_inflight && !c.dying {
                    if c.tx_pos < c.tx.len() {
                        arm_send_more(&mut sq, *id, c);
                    } else if !c.core.out.is_empty() {
                        arm_send(&mut sq, *id, c);
                    }
                }
            }
            // under SQPOLL this is the entire submit — the kernel thread picks them up
            sq.sync();
        }

        // SQEs above are already in the shared ring — when CQEs are already
        // posted we never enter the kernel.
        {
            let mut cq = ring.completion();
            cq.sync();
            if cq.is_empty() {
                drop(cq);
                if sqpoll {
                    // brief spin: under load CQEs land within ns
                    let mut ok = false;
                    for _ in 0..64 {
                        std::hint::spin_loop();
                        let mut cq = ring.completion();
                        cq.sync();
                        if !cq.is_empty() {
                            ok = true;
                            break;
                        }
                    }
                    if !ok {
                        submit_wait(&mut ring);
                    }
                } else {
                    submit_wait(&mut ring);
                }
            }
        }

        // completions first: submissions borrow the ring
        let mut dead: Vec<u64> = Vec::new();
        let mut woke = false;
        for cqe in ring.completion() {
            let ud = cqe.user_data();
            let (id, kind) = (ud >> 8, ud & 0xff);
            let res = cqe.result();
            match kind {
                K_WAKE => {
                    wake_armed = false;
                    woke = true;
                }
                K_TICK => {
                    tick_armed = false;
                    *tick_ts = types::Timespec::new().sec(0).nsec(TICK_MS * 1_000_000);
                }
                K_RECV => {
                    let Some(c) = conns.get_mut(&id) else { continue };
                    c.rx_armed = false;
                    if res <= 0 {
                        c.dying = true;
                        continue;
                    }
                    let n = res as usize;
                    // zero-copy fast path: parse the kernel-owned recv buffer directly,
                    // stash only the un-consumed remainder
                    let (d, want_sync) = if c.core.buf.is_empty() {
                        let (dd, ws, used) = process_core_in(
                            &mut c.core,
                            &engine,
                            widx,
                            id as usize,
                            &c.rxbuf[..n],
                        );
                        if used < n {
                            c.core.buf.extend_from_slice(&c.rxbuf[used..n]);
                        }
                        (dd, ws)
                    } else {
                        c.core.buf.extend_from_slice(&c.rxbuf[..n]);
                        process_core(&mut c.core, &engine, widx, id as usize)
                    };
                    if want_sync {
                        start_sync(&mut c.core, &engine);
                    }
                    try_flush_now(c);
                    if d {
                        c.dying = true;
                    }
                }
                K_SEND => {
                    let Some(c) = conns.get_mut(&id) else { continue };
                    c.send_inflight = false;
                    if res < 0 {
                        c.dying = true;
                        continue;
                    }
                    c.tx_pos += res as usize;
                    if c.tx_pos >= c.tx.len() {
                        c.tx.clear();
                        c.tx_pos = 0;
                    }
                }
                _ => {}
            }
        }

        {
            let _ = woke;
            while let Ok(s) = rx.try_recv() {
                let addr = s
                    .peer_addr()
                    .map(|a| a.to_string())
                    .unwrap_or_else(|_| "?".into());
                s.set_nodelay(true).ok();
                let fd = s.into_raw_fd();
                let id = next_id;
                next_id += 1;
                let info = crate::client_register(widx, id as usize, addr);
                let mut uc = UConn::new(fd);
                uc.core.client = Some(info);
                conns.insert(id, uc);
            }
        }

        {
            let pending: Vec<(usize, crate::MailMsg)> =
                std::mem::take(&mut *mbx.lock().unwrap());
            for (id, msg) in pending {
                if let Some(c) = conns.get_mut(&(id as u64)) {
                    match msg {
                        crate::MailMsg::Bytes(bytes) => {
                            c.core.out.extend_from_slice(&bytes)
                        }
                        crate::MailMsg::Retry(wt) => {
                            if crate::eval_waiter(&engine, &wt, &mut c.core.out) {
                                crate::unregister_waiter(&wt);
                            } else {
                                crate::repark_waiter(wt);
                            }
                        }
                        crate::MailMsg::Close => {
                            c.core.out.extend_from_slice(b"-ERR killed by CLIENT KILL\r\n");
                            c.core.close_after_flush = true;
                        }
                    }
                }
            }
        }
        crate::sweep_waiters(widx, &mbx);
        for c in conns.values_mut() {
            if c.core.repl_rx.is_some() {
                drain_replica(&mut c.core);
                if c.core.hard_close {
                    c.dying = true;
                }
            }
        }
        // Reap dying conns only once no armed SQE can still touch their
        // rxbuf/tx — dropping a UConn under an in-flight recv lets the
        // kernel write into freed heap (that was the GP fault).
        for (id, c) in conns.iter_mut() {
            if c.core.close_after_flush && c.core.out.is_empty() && c.tx_pos >= c.tx.len() {
                c.dying = true;
            }
            if c.dying && c.rx_armed && !c.shut {
                // hang up so the armed recv completes and releases the buf
                let s = unsafe { TcpStream::from_raw_fd(c.fd) };
                let _ = s.shutdown(std::net::Shutdown::Both);
                std::mem::forget(s);
                c.shut = true;
            }
            if c.dying && !c.rx_armed && !c.send_inflight {
                dead.push(*id);
            }
        }
        for id in dead {
            if let Some(c) = conns.remove(&id) {
                crate::pubsub_purge(widx, id as usize, &c.core.subs);
                crate::waiter_purge(widx, id as usize);
                crate::repl_conn_purge(widx, id as usize);
                crate::client_unregister(widx, id as usize);
                drop(unsafe { TcpStream::from_raw_fd(c.fd) });
            }
        }
    }
}
