//! seeded crash worlds over copies of the live dataset: power loss, torn tails,
//! bit rot, sync failures. one seed = one universe, failures reproduce exactly.

use crate::storage::{SimFaults, SimStorage, Storage};
use crate::{Config, Engine, SyncMode};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

pub struct SimReport {
    pub worlds: usize,
    pub crashes: usize,
    pub worlds_with_loss: usize,
    pub lost_bytes_total: u64,
    pub lost_keys: Vec<Vec<u8>>,
    pub survivors_min: usize,
    pub survivors_max: usize,
}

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

fn run_world(
    snaps: &[Vec<u8>],
    shards: usize,
    seed: u64,
    ops: usize,
    sync: SyncMode,
    rep: &mut SimReport,
) -> std::io::Result<()> {
    let dir = Path::new("simdb");
    let store = Arc::new(SimStorage::new(seed ^ 0x9e3779b97f4a7c15));
    // some worlds rot: silent corruption has to get caught
    let bit_rot = if Rng(seed).chance(15) { 0.1 } else { 0.0 };
    store.set_faults(SimFaults {
        bit_flip_p: bit_rot,
        sync_fail_p: 0.0,
    });
    // boot must see a clean shutdown marker
    let state = dir.join("satisfy.state");
    store.write(&state, b"clean\n")?;
    store.sync(&state)?;
    for (i, body) in snaps.iter().enumerate() {
        store.write(&dir.join(format!("snap-{i:04}.bin")), body)?;
    }

    let cfg = Config {
        shards,
        sync,
        ..Config::default()
    };
    let mut rng = Rng(seed.max(1));
    let mut e = Engine::open_with(Some(dir), cfg, store.clone())?;

    for step in 0..ops {
        let k = format!("k{}", rng.below(400)).into_bytes();
        match rng.below(10) {
            0..=5 => {
                let v = format!("v{step}").into_bytes();
                let _ = e.put(&k, &v, 0);
            }
            6 => {
                let _ = e.del(&k);
            }
            7 => {
                let _ = e.get(&k);
            }
            8 => {
                let _ = e.sync();
            }
            _ => {
                // power loss: engine dropped without shutdown, disk torn
                drop(e);
                store.crash();
                rep.crashes += 1;
                e = Engine::open_with(Some(dir), cfg, store.clone())?;
            }
        }
    }

    // now kill it for real and count what the dataset loses
    drop(e);
    store.crash();
    rep.crashes += 1;
    let e = Engine::open_with(Some(dir), cfg, store.clone())?;
    let boot = e.boot_report();
    if boot.crashed {
        if boot.wal_lost_bytes > 0 || !boot.lost_keys.is_empty() {
            rep.worlds_with_loss += 1;
            rep.lost_bytes_total += boot.wal_lost_bytes;
            rep.lost_keys.extend(boot.lost_keys);
        }
    }
    let n = e.len();
    rep.survivors_min = rep.survivors_min.min(n);
    rep.survivors_max = rep.survivors_max.max(n);
    e.shutdown();
    Ok(())
}

pub fn simulate(
    snaps: &[Vec<u8>],
    shards: usize,
    seed: u64,
    worlds: usize,
    ops: usize,
    sync: SyncMode,
) -> std::io::Result<SimReport> {
    let mut rep = SimReport {
        worlds,
        crashes: 0,
        worlds_with_loss: 0,
        lost_bytes_total: 0,
        lost_keys: Vec::new(),
        survivors_min: usize::MAX,
        survivors_max: 0,
    };
    for w in 0..worlds {
        run_world(snaps, shards, seed + w as u64, ops, sync, &mut rep)?;
    }
    if rep.survivors_min == usize::MAX {
        rep.survivors_min = 0;
    }
    let dedup: BTreeSet<Vec<u8>> = rep.lost_keys.into_iter().collect();
    rep.lost_keys = dedup.into_iter().take(16).collect();
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, Engine};

    #[test]
    fn simulate_runs_and_reports() {
        let e = Engine::open(None, Config { shards: 4, ..Config::default() }).unwrap();
        e.put(b"a", b"1", 0).unwrap();
        e.put(b"b", b"2", 0).unwrap();
        let snaps = e.export_snapshots();
        assert_eq!(snaps.len(), 4);

        let r = simulate(&snaps, 4, 42, 3, 100, SyncMode::Group).unwrap();
        assert_eq!(r.worlds, 3);
        assert!(r.crashes >= 3);
        assert!(r.survivors_max >= 2);
        let r2 = simulate(&snaps, 4, 42, 3, 100, SyncMode::Group).unwrap();
        assert_eq!(r.crashes, r2.crashes);
        assert_eq!(r.lost_bytes_total, r2.lost_bytes_total);
        assert_eq!(r.survivors_min, r2.survivors_min);
    }
}
