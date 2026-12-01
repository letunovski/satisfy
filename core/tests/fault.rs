use satisfy_core::wal::{SyncMode, OP_PUT};
use satisfy_core::{Config, Engine};
use std::path::{Path, PathBuf};

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("satisfy-fault-{name}"));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn cfg() -> Config {
    Config {
        shards: 4,
        sync: SyncMode::Always,
        ..Config::default()
    }
}

fn wal_files(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| {
            let p = e.unwrap().path();
            p.file_name()?
                .to_str()?
                .starts_with("wal-")
                .then_some(p)
        })
        .collect();
    v.sort();
    v
}

fn flip_byte(path: &Path, at: usize) {
    let mut buf = std::fs::read(path).unwrap();
    assert!(at < buf.len());
    buf[at] ^= 0xff;
    std::fs::write(path, buf).unwrap();
}

#[test]
fn corrupt_record_tail_truncated() {
    let dir = tmp("corrupt");
    {
        let e = Engine::open(Some(&dir), cfg()).unwrap();
        for i in 0..50 {
            e.put(format!("k{i:03}").as_bytes(), b"v", 0).unwrap();
        }
    }
    for p in wal_files(&dir) {
        let len = std::fs::metadata(&p).unwrap().len() as usize;
        if len > 40 {
            flip_byte(&p, len - 5);
        }
    }
    let e = Engine::open(Some(&dir), cfg()).unwrap();
    let n = e.len();
    assert!(n >= 40, "lost too much: {n}");
    e.put(b"post-crash", b"ok", 0).unwrap();
    assert_eq!(&*e.get(b"post-crash").unwrap(), b"ok");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn truncated_wal_recovers_prefix() {
    let dir = tmp("trunc");
    {
        let e = Engine::open(Some(&dir), Config { shards: 1, ..cfg() }).unwrap();
        for i in 0..20 {
            e.put(format!("k{i:02}").as_bytes(), b"val", 0).unwrap();
        }
    }
    let p = dir.join("wal-0000.log");
    let len = std::fs::metadata(&p).unwrap().len();
    let f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
    f.set_len(len / 2 + 7).unwrap();
    drop(f);

    let e = Engine::open(Some(&dir), Config { shards: 1, ..cfg() }).unwrap();
    let n = e.len();
    assert!(n > 0 && n < 20, "expected partial recovery, got {n}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unflushed_tail_lost_but_durable_prefix_survives() {
    // kill -9 simulation: synced batch must survive; the unsynced tail may or
    // may not have reached the OS (on windows it usually has), so only the
    // first batch is asserted.
    let dir = tmp("unflushed");
    {
        let e = Engine::open(
            Some(&dir),
            Config {
                shards: 4,
                sync: SyncMode::Group,
                ..Config::default()
            },
        )
        .unwrap();
        for i in 0..30 {
            e.put(format!("durable{i}").as_bytes(), b"1", 0).unwrap();
        }
        e.sync().unwrap();
        for i in 0..30 {
            e.put(format!("maybe{i}").as_bytes(), b"2", 0).unwrap();
        }
    }
    let e = Engine::open(
        Some(&dir),
        Config {
            shards: 4,
            sync: SyncMode::Group,
            ..Config::default()
        },
    )
    .unwrap();
    for i in 0..30 {
        assert_eq!(&*e.get(format!("durable{i}").as_bytes()).unwrap(), b"1");
    }
    for i in 0..30 {
        if let Some(v) = e.get(format!("maybe{i}").as_bytes()) {
            assert_eq!(&*v, b"2");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn corrupt_snapshot_falls_back_to_wal() {
    let dir = tmp("snap");
    {
        let e = Engine::open(Some(&dir), Config { shards: 1, ..cfg() }).unwrap();
        e.put(b"from-snap", b"s", 0).unwrap();
        e.snapshot(&dir).unwrap();
        e.put(b"from-wal", b"w", 0).unwrap();
    }
    let snap = dir.join("snap-0000.bin");
    flip_byte(&snap, 30);
    let e = Engine::open(Some(&dir), Config { shards: 1, ..cfg() }).unwrap();
    assert_eq!(&*e.get(b"from-wal").unwrap(), b"w");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unknown_op_stops_replay() {
    let dir = tmp("op");
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("wal-0000.log");
    {
        let mut w = satisfy_core::wal::Wal::open(
            std::sync::Arc::new(satisfy_core::storage::FsStorage::new()),
            &p,
            SyncMode::Always,
        )
        .unwrap();
        w.append(satisfy_core::wal::Op::Put(b"good", b"1", 0)).unwrap();
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
        let mut h = [0u8; 21];
        h[4] = 99;
        h[13..17].copy_from_slice(&1u32.to_le_bytes());
        f.write_all(&h).unwrap();
        f.write_all(b"x").unwrap();
        drop(w);
        drop(f);
    }
    let e = Engine::open(Some(&dir), Config { shards: 1, ..cfg() }).unwrap();
    assert_eq!(&*e.get(b"good").unwrap(), b"1");
    e.put(b"after", b"2", 0).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn expire_records_survive_restart() {
    let dir = tmp("expire");
    {
        let e = Engine::open(Some(&dir), cfg()).unwrap();
        e.put(b"ttl-key", b"v", satisfy_core::now_ms() + 3_600_000).unwrap();
        e.put(b"soon", b"v", satisfy_core::now_ms() + 1).unwrap();
    }
    std::thread::sleep(std::time::Duration::from_millis(50));
    let e = Engine::open(Some(&dir), cfg()).unwrap();
    assert!(e.ttl(b"ttl-key") > 0);
    assert!(e.get(b"soon").is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn op_constants_are_stable() {
    assert_eq!(OP_PUT, 1);
}
