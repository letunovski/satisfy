//! engine on a simulated disk: power loss, torn writes, bit rot, fsync
//! failures. one seed reproduces a failure exactly.

use satisfy_core::storage::{SimFaults, SimStorage};
use satisfy_core::{set_now_ms, Config, Engine, SyncMode};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self, pct: u64) -> bool {
        self.next() % 100 < pct
    }
}

/// latest applied value + full history per key. ambiguous: last op errored
/// AFTER wal append — the record may resurrect on replay, strict equality
/// can't be asserted for those.
struct Model {
    applied: HashMap<Vec<u8>, Vec<u8>>,
    history: HashMap<Vec<u8>, HashSet<Vec<u8>>>,
    ambiguous: HashSet<Vec<u8>>,
}
impl Model {
    fn put(&mut self, k: &[u8], v: &[u8]) {
        self.applied.insert(k.to_vec(), v.to_vec());
        self.history
            .entry(k.to_vec())
            .or_default()
            .insert(v.to_vec());
        self.ambiguous.remove(k);
    }
    fn del(&mut self, k: &[u8]) {
        self.applied.remove(k);
        self.ambiguous.remove(k);
    }
    /// op errored mid-flight: record may or may not be durable
    fn uncertain(&mut self, k: &[u8], v: Option<&[u8]>) {
        self.ambiguous.insert(k.to_vec());
        if let Some(v) = v {
            self.history
                .entry(k.to_vec())
                .or_default()
                .insert(v.to_vec());
        }
    }
}

fn run(seed: u64, sync: SyncMode, faults: SimFaults, ops: usize) -> usize {
    let dir = std::path::Path::new("simdb");
    let store = Arc::new(SimStorage::new(seed ^ 0x9e3779b97f4a7c15));
    store.set_faults(faults);
    let cfg = Config {
        shards: 4,
        sync,
        ..Config::default()
    };

    let mut rng = Rng(seed.max(1));
    let mut sim_ms = 1_700_000_000_000u64;
    set_now_ms(sim_ms);

    let mut model = Model {
        applied: HashMap::new(),
        history: HashMap::new(),
        ambiguous: HashSet::new(),
    };
    let mut crashes = 0usize;

    let mut e = Engine::open_with(Some(dir), cfg, store.clone()).unwrap();
    for step in 0..ops {
        let k = format!("k{}", rng.below(400)).into_bytes();
        match rng.below(10) {
            0..=5 => {
                let v = format!("v{step}").into_bytes();
                let exp = if rng.chance(20) {
                    sim_ms + 3_600_000
                } else {
                    0
                };
                match e.put(&k, &v, exp) {
                    Ok(()) => model.put(&k, &v),
                    Err(_) => model.uncertain(&k, Some(&v)),
                }
            }
            6 => match e.del(&k) {
                Ok(_) => model.del(&k),
                Err(_) => model.uncertain(&k, None),
            },
            7 => {
                let _ = e.get(&k);
            }
            8 => {
                let _ = e.sync();
            }
            _ => {
                drop(e);
                store.crash();
                crashes += 1;
                sim_ms += 10;
                set_now_ms(sim_ms);
                e = Engine::open_with(Some(dir), cfg, store.clone()).unwrap();
                assert!(
                    e.boot_report().crashed,
                    "seed {seed}: crash marker not detected"
                );
                let strict = matches!(sync, SyncMode::Always) && faults.bit_flip_p == 0.0;
                reconcile(&e, &mut model, strict, seed, crashes);
            }
        }
    }
    e.shutdown();
    drop(e);
    let e = Engine::open_with(Some(dir), cfg, store.clone()).unwrap();
    assert!(
        !e.boot_report().crashed,
        "seed {seed}: clean shutdown reported as crash"
    );
    reconcile(&e, &mut model, true, seed, crashes);
    crashes
}

/// recovered values must come from real history — no phantom or torn data.
/// lost tails are legal unless strict, where any divergence means
/// a committed write was lost.
fn reconcile(e: &Engine, m: &mut Model, strict: bool, seed: u64, crash: usize) {
    let strict = strict && m.ambiguous.is_empty();
    let keys: Vec<Vec<u8>> = m.history.keys().cloned().collect();
    let mut losses = 0usize;
    for k in keys {
        match e.get(&k) {
            Some(v) => {
                assert!(
                    m.history[&k].contains(&*v),
                    "seed {seed} crash {crash}: key {} has phantom value {:?}",
                    String::from_utf8_lossy(&k),
                    v
                );
                if strict {
                    assert_eq!(
                        &*v,
                        m.applied.get(&k).unwrap_or(&Vec::new()),
                        "seed {seed} crash {crash}: committed value rolled back for {}",
                        String::from_utf8_lossy(&k)
                    );
                }
                m.applied.insert(k, v.to_vec());
            }
            None => {
                if strict && m.applied.contains_key(&k) {
                    losses += 1;
                }
                m.applied.remove(&k);
            }
        }
    }
    assert_eq!(
        losses, 0,
        "seed {seed} crash {crash}: {losses} committed keys lost"
    );
    if strict {
        let n: u64 = e.digest().iter().map(|(n, _)| *n).sum();
        assert_eq!(
            n as usize,
            m.applied.len(),
            "seed {seed} crash {crash}: phantom keys present"
        );
    }
}

#[test]
fn sim_always_500_ops_20_seeds() {
    for seed in 1..=20u64 {
        let crashes = run(seed, SyncMode::Always, SimFaults::default(), 500);
        assert!(crashes > 0, "seed {seed}: no crashes injected");
    }
}

#[test]
fn sim_group_500_ops_20_seeds() {
    for seed in 100..=120u64 {
        run(seed, SyncMode::Group, SimFaults::default(), 500);
    }
}

#[test]
fn sim_group_with_bit_rot() {
    for seed in 200..=210u64 {
        run(
            seed,
            SyncMode::Group,
            SimFaults {
                bit_flip_p: 0.3,
                sync_fail_p: 0.0,
            },
            500,
        );
    }
}

#[test]
fn sim_always_with_sync_failures() {
    for seed in 300..=310u64 {
        run(
            seed,
            SyncMode::Always,
            SimFaults {
                bit_flip_p: 0.1,
                sync_fail_p: 0.05,
            },
            300,
        );
    }
}
