use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::mpsc;
use std::time::{Duration, Instant};

fn arg(name: &str, args: &[String]) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn build_req(cmd: &[&[u8]]) -> Vec<u8> {
    let mut r = format!("*{}\r\n", cmd.len()).into_bytes();
    for a in cmd {
        r.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
        r.extend_from_slice(a);
        r.extend_from_slice(b"\r\n");
    }
    r
}

fn read_replies(s: &mut TcpStream, buf: &mut Vec<u8>, n: usize) -> usize {
    let mut chunk = [0u8; 256 * 1024];
    let mut done = 0;
    loop {
        let mut pos = 0;
        while done < n {
            match skip_reply(&buf[pos..]) {
                Some(used) => {
                    pos += used;
                    done += 1;
                }
                None => break,
            }
        }
        if done == n {
            break;
        }
        buf.drain(..pos);
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(m) => buf.extend_from_slice(&chunk[..m]),
        }
    }
    done
}

fn skip_reply(b: &[u8]) -> Option<usize> {
    if b.is_empty() {
        return None;
    }
    match b[0] {
        b'+' | b'-' | b':' => b.iter().position(|&x| x == b'\n').map(|i| i + 1),
        b'$' => {
            let nl = b.iter().position(|&x| x == b'\n')?;
            let len: i64 = parse_int(&b[1..nl])?;
            if len < 0 {
                return Some(nl + 1);
            }
            let end = nl + 1 + len as usize + 2;
            if b.len() < end {
                None
            } else {
                Some(end)
            }
        }
        b'*' => {
            let nl = b.iter().position(|&x| x == b'\n')?;
            let n: i64 = parse_int(&b[1..nl])?;
            if n < 0 {
                return Some(nl + 1);
            }
            let mut pos = nl + 1;
            for _ in 0..n {
                pos += skip_reply(&b[pos..])?;
            }
            Some(pos)
        }
        _ => None,
    }
}

fn parse_int(b: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(b).ok()?.trim_end().parse().ok()?;
    Some(s)
}

fn xorshift(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

#[derive(Clone, Copy)]
struct PhaseStats {
    ops: u64,
    secs: f64,
}

/// words separated by spaces; __k__ = random key, __r__ = random u64, __v__ = value.
fn build_tmpl(tmpl: &str, k: &[u8], r: u64, v: &[u8]) -> Vec<u8> {
    let mut parts: Vec<Vec<u8>> = Vec::new();
    for w in tmpl.split(' ') {
        parts.push(match w {
            "__k__" => k.to_vec(),
            "__r__" => r.to_string().into_bytes(),
            "__v__" => v.to_vec(),
            other => other.as_bytes().to_vec(),
        });
    }
    let mut r2 = format!("*{}\r\n", parts.len()).into_bytes();
    for p in &parts {
        r2.extend_from_slice(format!("${}\r\n", p.len()).as_bytes());
        r2.extend_from_slice(p);
        r2.extend_from_slice(b"\r\n");
    }
    r2
}

fn client_run(
    host: &str,
    port: u16,
    seed: u64,
    per_client: usize,
    pipeline: usize,
    keyspace: u64,
    vsize: usize,
    tmpl: Option<&str>,
) -> (PhaseStats, PhaseStats) {
    let zero = PhaseStats { ops: 0, secs: 0.0 };
    let mut s = {
        let mut attempt = None;
        for _ in 0..100 {
            match TcpStream::connect((host, port)) {
                Ok(s) => {
                    attempt = Some(s);
                    break;
                }
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        }
        match attempt {
            Some(s) => s,
            None => return (zero, zero),
        }
    };
    s.set_nodelay(true).ok();
    s.set_read_timeout(Some(Duration::from_secs(60))).ok();
    let mut rng = (seed + 1).wrapping_mul(0x9E3779B97F4A7C15);
    let val = vec![b'x'; vsize];
    let mut batch = Vec::with_capacity(pipeline * 64);
    let mut reply_buf = Vec::with_capacity(64 * 1024);

    let mut run = |writes: bool| -> PhaseStats {
        let mut sent = 0u64;
        let t0 = Instant::now();
        while sent < per_client as u64 {
            batch.clear();
            for _ in 0..pipeline {
                let r = xorshift(&mut rng);
                let k = format!("key:{:016}", r % keyspace);
                let req = match tmpl {
                    Some(t) => build_tmpl(t, k.as_bytes(), r, &val),
                    None if writes => build_req(&[b"SET", k.as_bytes(), &val]),
                    None => build_req(&[b"GET", k.as_bytes()]),
                };
                batch.extend_from_slice(&req);
            }
            if s.write_all(&batch).is_err() {
                break;
            }
            let got = read_replies(&mut s, &mut reply_buf, pipeline);
            if got < pipeline {
                eprintln!("[c{seed}] stuck: sent={sent} got={got}/{pipeline} writes={writes}");
                break;
            }
            sent += pipeline as u64;
        }
        PhaseStats {
            ops: sent,
            secs: t0.elapsed().as_secs_f64(),
        }
    };

    let set = run(true);
    let get = run(false);
    (set, get)
}

fn local_phase(
    engine: &satisfy_core::Engine,
    clients: usize,
    per_client: usize,
    writes: bool,
    keyspace: u64,
    vsize: usize,
) -> (u64, f64) {
    // pre-built keys: measures the engine, not format!/alloc churn
    let keys: Vec<Box<[u8]>> = (0..keyspace.min(1_000_000))
        .map(|i| format!("key:{i:016}").into_bytes().into_boxed_slice())
        .collect();
    let nkeys = keys.len() as u64;
    let t0 = Instant::now();
    let total = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(clients);
        for c in 0..clients {
            let keys = &keys;
            handles.push(s.spawn(move || {
                let mut rng = (c as u64 + 1).wrapping_mul(0x9E3779B97F4A7C15);
                let val = vec![b'x'; vsize];
                let mut n = 0u64;
                for _ in 0..per_client {
                    let k = &keys[(xorshift(&mut rng) % nkeys) as usize];
                    if writes {
                        engine.put(k, &val, 0).ok();
                    } else {
                        engine.get_with(k, |v| v.len()).ok();
                    }
                    n += 1;
                }
                n
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap_or(0)).sum::<u64>()
    });
    (total, t0.elapsed().as_secs_f64())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let host = arg("--host", &args).unwrap_or("127.0.0.1".into());
    let port: u16 = arg("--port", &args)
        .and_then(|p| p.parse().ok())
        .unwrap_or(7777);
    let clients: usize = arg("--clients", &args)
        .and_then(|c| c.parse().ok())
        .unwrap_or(50);
    let requests: usize = arg("--requests", &args)
        .and_then(|r| r.parse().ok())
        .unwrap_or(200_000);
    let pipeline: usize = arg("--pipeline", &args)
        .and_then(|p| p.parse().ok())
        .unwrap_or(16);
    let vsize: usize = arg("--vsize", &args)
        .and_then(|v| v.parse().ok())
        .unwrap_or(32);
    let keyspace: u64 = arg("--keys", &args)
        .and_then(|k| k.parse().ok())
        .unwrap_or(1_000_000);

    if args.iter().any(|a| a == "--local") {
        let engine = satisfy_core::Engine::open(
            None,
            satisfy_core::Config {
                shards: 64,
                sync: satisfy_core::SyncMode::None,
                ..Default::default()
            },
        )
        .unwrap();
        let per_client = requests / clients;
        eprintln!("satisfy-bench | LOCAL engine-only clients={clients} ops/client={per_client}");
        let (n, d) = local_phase(&engine, clients, per_client, true, keyspace, vsize);
        println!("SET: {:>12} ops =>  {:>12.0} ops/sec", n, n as f64 / d);
        let (n, d) = local_phase(&engine, clients, per_client, false, keyspace, vsize);
        println!("GET: {:>12} ops =>  {:>12.0} ops/sec", n, n as f64 / d);
        return;
    }

    eprintln!(
        "satisfy-bench | {host}:{port} clients={clients} pipeline={pipeline} reqs/client={}",
        requests / clients
    );

    let tmpl = arg("--cmd", &args);
    let (tx, rx) = mpsc::channel();
    let per_client = requests / clients;
    for c in 0..clients {
        let tx = tx.clone();
        let host = host.to_string();
        let t2 = tmpl.clone();
        std::thread::spawn(move || {
            let r = client_run(
                &host,
                port,
                c as u64,
                per_client,
                pipeline,
                keyspace,
                vsize,
                t2.as_deref(),
            );
            tx.send(r).ok();
        });
    }

    let mut set_ops = 0u64;
    let mut set_secs = 0f64;
    let mut get_ops = 0u64;
    let mut get_secs = 0f64;
    for _ in 0..clients {
        if let Ok((s, g)) = rx.recv() {
            set_ops += s.ops;
            set_secs = set_secs.max(s.secs);
            get_ops += g.ops;
            get_secs = get_secs.max(g.secs);
        }
    }

    if tmpl.is_some() {
        println!(
            "CMD: {:>12} ops =>  {:>12.0} ops/sec",
            get_ops,
            get_ops as f64 / get_secs.max(1e-9)
        );
        return;
    }
    println!(
        "SET: {:>12} ops =>  {:>12.0} ops/sec",
        set_ops,
        set_ops as f64 / set_secs.max(1e-9)
    );
    println!(
        "GET: {:>12} ops =>  {:>12.0} ops/sec",
        get_ops,
        get_ops as f64 / get_secs.max(1e-9)
    );
}
