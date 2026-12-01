//! everything durable goes through this trait. FsStorage talks to the OS;
//! SimStorage is an in-memory disk with controlled faults.

use std::io;
use std::path::{Path, PathBuf};

pub trait Storage: Send + Sync {
    /// whole file contents; NotFound -> empty
    fn read(&self, path: &Path) -> io::Result<Vec<u8>>;
    fn write(&self, path: &Path, data: &[u8]) -> io::Result<()>;
    fn append(&self, path: &Path, data: &[u8]) -> io::Result<()>;
    fn truncate(&self, path: &Path, len: u64) -> io::Result<()>;
    /// current file length; NotFound -> 0
    fn len(&self, path: &Path) -> io::Result<u64>;
    /// fsync-equivalent: everything appended so far becomes durable
    fn sync(&self, path: &Path) -> io::Result<()>;
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()>;
}


/// Real fs backend. Caches append handles per path — opening a file
/// per flush measurably hurts under a 1ms group-commit loop.
pub struct FsStorage {
    handles: std::sync::Mutex<std::collections::HashMap<PathBuf, std::sync::Arc<std::fs::File>>>,
}

impl FsStorage {
    pub fn new() -> FsStorage {
        FsStorage {
            handles: std::sync::Mutex::new(Default::default()),
        }
    }

    /// Arc<File> clone = refcount bump; try_clone() would be a dup()
    /// syscall on every wal flush.
    fn handle(&self, path: &Path) -> io::Result<std::sync::Arc<std::fs::File>> {
        let mut h = self.handles.lock().unwrap();
        if let Some(f) = h.get(path) {
            return Ok(f.clone());
        }
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p)?;
        }
        let f = std::sync::Arc::new(
            std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .append(true)
                .open(path)?,
        );
        h.insert(path.to_path_buf(), f.clone());
        Ok(f)
    }
}

impl Storage for FsStorage {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        match std::fs::read(path) {
            Ok(b) => Ok(b),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }
    fn write(&self, path: &Path, data: &[u8]) -> io::Result<()> {
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p)?;
        }
        // drop any cached append handle: writes are positional
        self.handles.lock().unwrap().remove(path);
        std::fs::write(path, data)
    }
    fn append(&self, path: &Path, data: &[u8]) -> io::Result<()> {
        use std::io::Write;
        let f = self.handle(path)?;
        (&*f).write_all(data)
    }
    fn truncate(&self, path: &Path, len: u64) -> io::Result<()> {
        // win32: set_len on an append-mode handle fails; reopen without it
        self.handles.lock().unwrap().remove(path);
        let f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .open(path)?;
        f.set_len(len)
    }
    fn len(&self, path: &Path) -> io::Result<u64> {
        match std::fs::metadata(path) {
            Ok(m) => Ok(m.len()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(e),
        }
    }
    fn sync(&self, path: &Path) -> io::Result<()> {
        self.handle(path)?.sync_data()
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        let mut h = self.handles.lock().unwrap();
        h.remove(from);
        h.remove(to);
        drop(h);
        std::fs::rename(from, to)
    }
}


#[derive(Clone, Copy)]
pub struct SimFaults {
    pub bit_flip_p: f64,
    pub sync_fail_p: f64,
}

impl Default for SimFaults {
    fn default() -> Self {
        SimFaults {
            bit_flip_p: 0.0,
            sync_fail_p: 0.0,
        }
    }
}

struct SimFile {
    data: Vec<u8>,
    /// prefix guaranteed durable (synced)
    synced: usize,
}

/// in-memory disk surviving process restarts; crash() = power loss.
pub struct SimStorage {
    files: std::sync::Mutex<std::collections::BTreeMap<PathBuf, SimFile>>,
    rng: std::sync::Mutex<u64>,
    pub faults: std::sync::Mutex<SimFaults>,
}

impl SimStorage {
    pub fn new(seed: u64) -> SimStorage {
        SimStorage {
            files: std::sync::Mutex::new(Default::default()),
            rng: std::sync::Mutex::new(seed.max(1)),
            faults: std::sync::Mutex::new(SimFaults::default()),
        }
    }

    pub fn set_faults(&self, f: SimFaults) {
        *self.faults.lock().unwrap() = f;
    }

    fn next(&self) -> u64 {
        let mut r = self.rng.lock().unwrap();
        *r ^= *r << 13;
        *r ^= *r >> 7;
        *r ^= *r << 17;
        *r
    }

    fn roll(&self, p: f64) -> bool {
        (self.next() % 1_000_000) as f64 / 1_000_000.0 < p
    }

    /// Power loss: every file keeps its synced prefix plus a torn
    /// remainder of the unsynced tail (random cut, possibly mid-record).
    /// Bit rot may flip a byte in committed data.
    pub fn crash(&self) {
        let mut files = self.files.lock().unwrap();
        let flips = self.faults.lock().unwrap().bit_flip_p;
        for (_, f) in files.iter_mut() {
            let unsynced = f.data.len() - f.synced;
            let keep = if unsynced > 0 {
                f.synced + (self.next() as usize % (unsynced + 1))
            } else {
                f.synced
            };
            f.data.truncate(keep);
            f.synced = f.synced.min(keep);
            if flips > 0.0 && !f.data.is_empty() && self.roll(flips) {
                let i = self.next() as usize % f.data.len();
                f.data[i] ^= 0xA5;
            }
        }
    }
}

impl Storage for SimStorage {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        let files = self.files.lock().unwrap();
        Ok(files
            .get(path)
            .map(|f| f.data.clone())
            .unwrap_or_default())
    }
    fn write(&self, path: &Path, data: &[u8]) -> io::Result<()> {
        let mut files = self.files.lock().unwrap();
        let f = files
            .entry(path.to_path_buf())
            .or_insert(SimFile { data: Vec::new(), synced: 0 });
        f.data = data.to_vec();
        Ok(())
    }
    fn append(&self, path: &Path, data: &[u8]) -> io::Result<()> {
        let mut files = self.files.lock().unwrap();
        let f = files
            .entry(path.to_path_buf())
            .or_insert(SimFile { data: Vec::new(), synced: 0 });
        f.data.extend_from_slice(data);
        Ok(())
    }
    fn truncate(&self, path: &Path, len: u64) -> io::Result<()> {
        let mut files = self.files.lock().unwrap();
        if let Some(f) = files.get_mut(path) {
            f.data.truncate(len as usize);
            f.synced = f.synced.min(len as usize);
        }
        Ok(())
    }
    fn len(&self, path: &Path) -> io::Result<u64> {
        let files = self.files.lock().unwrap();
        Ok(files.get(path).map(|f| f.data.len() as u64).unwrap_or(0))
    }
    fn sync(&self, path: &Path) -> io::Result<()> {
        if self.roll(self.faults.lock().unwrap().sync_fail_p) {
            return Err(io::Error::new(io::ErrorKind::Other, "simulated fsync failure"));
        }
        let mut files = self.files.lock().unwrap();
        if let Some(f) = files.get_mut(path) {
            f.synced = f.data.len();
        }
        Ok(())
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        let mut files = self.files.lock().unwrap();
        if let Some(f) = files.remove(from) {
            files.insert(to.to_path_buf(), f);
        }
        Ok(())
    }
}
