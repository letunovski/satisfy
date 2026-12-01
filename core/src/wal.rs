use crate::storage::Storage;
use std::io;
use std::path::Path;
use std::sync::Arc;

pub const OP_PUT: u8 = 1;
pub const OP_DEL: u8 = 2;
pub const OP_EXPIRE: u8 = 3;
// collection ops: value slot carries packed payload
//   HSET/SADD/SREM/HDEL: u32 count + repeated [u32 len + bytes]
//   LPUSH/RPUSH: same; LPOP/RPOP: meta = count
pub const OP_HSET: u8 = 4;
pub const OP_HDEL: u8 = 5;
pub const OP_LPUSH: u8 = 6;
pub const OP_RPUSH: u8 = 7;
pub const OP_LPOP: u8 = 8;
pub const OP_RPOP: u8 = 9;
pub const OP_SADD: u8 = 10;
pub const OP_SREM: u8 = 11;
pub const OP_ZADD: u8 = 12;
pub const OP_ZREM: u8 = 13;
/// ZINCRBY: payload = packed (delta, member) pair, score incremented
pub const OP_ZINCR: u8 = 14;
/// LSET: payload = i64 index + new bytes
pub const OP_LSET: u8 = 15;
/// FLUSHDB/FLUSHALL: keyspace drop (key/val empty)
pub const OP_FLUSH: u8 = 16;
/// LTRIM: payload = i64 start + i64 stop (inclusive, negative ok)
pub const OP_LTRIM: u8 = 17;
/// LREM: payload = i64 count + element bytes (0=all, >0 head, <0 tail)
pub const OP_LREM: u8 = 18;
/// XADD: payload = ms u64 + seq u64 + packed field/value pairs
pub const OP_XADD: u8 = 19;
/// XDEL: payload = u32 count + (ms u64 + seq u64) ids
pub const OP_XDEL: u8 = 20;
/// XTRIM: meta = max length
pub const OP_XTRIM: u8 = 21;
/// consumer-group op; payload: [u8 action][u32 glen][group][action data]
pub const OP_XGROUP: u8 = 22;
/// RESTORE/COPY: payload = [u8 flags(bit0=replace)][u64 ttl_ms][dump bytes]
pub const OP_RESTORE: u8 = 23;
/// XSETID: payload = ms u64 + seq u64
pub const OP_XSETID: u8 = 24;
pub const OP_MAX: u8 = OP_XSETID;
// HSET pairs pack field+value together: [u32 flen + field + u32 vlen + value]

// record: crc u32 | op u8 | meta u64 | klen u32 | vlen u32 | key | value
// meta: PUT -> expire_at_ms (0 = none), EXPIRE -> expire_at_ms, DEL -> 0
const HEADER: usize = 4 + 1 + 8 + 4 + 4;
const MAX_RECORD: usize = 1 << 28;

#[derive(Clone, Copy)]
pub enum SyncMode {
    Always,
    Group,
    None,
}

pub enum Op<'a> {
    Put(&'a [u8], &'a [u8], u64),
    Del(&'a [u8]),
    Expire(&'a [u8], u64),
    Coll(u8, &'a [u8], &'a [u8]),
    CollMeta(u8, &'a [u8], u64),
}

pub struct Wal {
    path: Arc<Path>,
    store: Arc<dyn Storage>,
    pending: Vec<u8>,
    sync: SyncMode,
    dirty: bool,
}

/// fsync outside the shard lock: returned by flush_buf().
pub struct SyncHandle {
    store: Arc<dyn Storage>,
    path: Arc<Path>,
}

impl SyncHandle {
    pub fn fsync(&self) -> io::Result<()> {
        self.store.sync(&self.path)
    }
}

impl Wal {
    pub fn open(store: Arc<dyn Storage>, path: &Path, sync: SyncMode) -> io::Result<Wal> {
        Ok(Wal {
            path: path.into(),
            store,
            pending: Vec::with_capacity(1 << 20),
            sync,
            dirty: false,
        })
    }

    /// one record format — wal, replica stream, replay: same bytes.
    pub fn encode(op: Op<'_>) -> Vec<u8> {
        let (opb, meta, key, val) = match op {
            Op::Put(k, v, m) => (OP_PUT, m, k, v),
            Op::Del(k) => (OP_DEL, 0, k, &[][..]),
            Op::Expire(k, m) => (OP_EXPIRE, m, k, &[][..]),
            Op::Coll(o, k, v) => (o, 0, k, v),
            Op::CollMeta(o, k, m) => (o, m, k, &[][..]),
        };
        let mut rec = Vec::with_capacity(HEADER + key.len() + val.len());
        rec.extend_from_slice(&[0u8; HEADER]);
        rec[4] = opb;
        rec[5..13].copy_from_slice(&meta.to_le_bytes());
        rec[13..17].copy_from_slice(&(key.len() as u32).to_le_bytes());
        rec[17..21].copy_from_slice(&(val.len() as u32).to_le_bytes());
        rec.extend_from_slice(key);
        rec.extend_from_slice(val);
        let crc = crc32fast::hash(&rec[4..]);
        rec[0..4].copy_from_slice(&crc.to_le_bytes());
        rec
    }

    pub fn append_encoded(&mut self, rec: &[u8]) -> io::Result<()> {
        self.pending.extend_from_slice(rec);
        self.dirty = true;
        if matches!(self.sync, SyncMode::Always) {
            self.write_out()?;
            self.store.sync(&self.path)?;
            self.dirty = false;
        }
        Ok(())
    }

    pub fn append(&mut self, op: Op<'_>) -> io::Result<()> {
        let rec = Self::encode(op);
        self.append_encoded(&rec)
    }

    pub fn flush_buf(&mut self) -> io::Result<Option<SyncHandle>> {
        if !self.dirty {
            return Ok(None);
        }
        self.write_out()?;
        self.dirty = false;
        Ok(Some(SyncHandle {
            store: self.store.clone(),
            path: self.path.clone(),
        }))
    }

    fn write_out(&mut self) -> io::Result<()> {
        if !self.pending.is_empty() {
            self.store.append(&self.path, &self.pending)?;
            self.pending.clear();
        }
        Ok(())
    }

    pub fn durable(&self) -> bool {
        !matches!(self.sync, SyncMode::None)
    }

    /// flush + fsync. Call WITHOUT holding the shard lock.
    pub fn flush(&mut self) -> io::Result<()> {
        if let Some(h) = self.flush_buf()? {
            if !matches!(self.sync, SyncMode::None) {
                h.fsync()?;
            }
        }
        Ok(())
    }

    pub fn truncate(&mut self) -> io::Result<()> {
        self.pending.clear();
        self.dirty = false;
        self.store.truncate(&self.path, 0)
    }
}

pub fn verify(store: &dyn Storage, path: &Path) -> io::Result<(u64, u64, u64)> {
    let buf = store.read(path)?;
    let mut pos = 0usize;
    let mut n = 0u64;
    while pos + HEADER <= buf.len() {
        let crc = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap());
        let op = buf[pos + 4];
        let klen = u32::from_le_bytes(buf[pos + 13..pos + 17].try_into().unwrap()) as usize;
        let vlen = u32::from_le_bytes(buf[pos + 17..pos + 21].try_into().unwrap()) as usize;
        let end = pos + HEADER + klen + vlen;
        if klen > MAX_RECORD || vlen > MAX_RECORD || end > buf.len() {
            break;
        }
        if crc32fast::hash(&buf[pos + 4..end]) != crc {
            break;
        }
        if !(OP_PUT..=OP_MAX).contains(&op) {
            break;
        }
        n += 1;
        pos = end;
    }
    Ok((n, pos as u64, buf.len() as u64))
}

/// replay valid records through f, truncate at the first torn/corrupt
/// record. returns (bytes replayed, keys recovered from the torn tail).
pub fn replay(
    store: &dyn Storage,
    path: &Path,
    mut f: impl FnMut(u8, u64, &[u8], &[u8]),
) -> io::Result<(u64, Vec<Vec<u8>>)> {
    let buf = store.read(path)?;

    let mut pos = 0usize;
    let mut good_end = 0usize;
    while pos + HEADER <= buf.len() {
        let crc = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap());
        let op = buf[pos + 4];
        let meta = u64::from_le_bytes(buf[pos + 5..pos + 13].try_into().unwrap());
        let klen = u32::from_le_bytes(buf[pos + 13..pos + 17].try_into().unwrap()) as usize;
        let vlen = u32::from_le_bytes(buf[pos + 17..pos + 21].try_into().unwrap()) as usize;
        let end = pos + HEADER + klen + vlen;
        if klen > MAX_RECORD || vlen > MAX_RECORD || end > buf.len() {
            break;
        }
        let body = &buf[pos + 4..end];
        if crc32fast::hash(body) != crc {
            break;
        }
        if !(OP_PUT..=OP_MAX).contains(&op) {
            break;
        }
        f(op, meta, &buf[pos + HEADER..pos + HEADER + klen], &buf[pos + HEADER + klen..end]);
        pos = end;
        good_end = end;
    }

    if good_end < buf.len() {
        store.truncate(path, good_end as u64)?;
    }
    Ok((good_end as u64, scan_tail_keys(&buf[good_end..])))
}

/// crc already failed; extract keys while headers stay plausible.
fn scan_tail_keys(tail: &[u8]) -> Vec<Vec<u8>> {
    let mut pos = 0usize;
    let mut keys = Vec::new();
    while pos + HEADER <= tail.len() {
        let klen = u32::from_le_bytes(tail[pos + 13..pos + 17].try_into().unwrap()) as usize;
        let vlen = u32::from_le_bytes(tail[pos + 17..pos + 21].try_into().unwrap()) as usize;
        let end = pos + HEADER + klen + vlen;
        if klen == 0 || klen > MAX_RECORD || vlen > MAX_RECORD {
            break;
        }
        if pos + HEADER + klen > tail.len() {
            break;
        }
        keys.push(tail[pos + HEADER..pos + HEADER + klen].to_vec());
        if end > tail.len() {
            break;
        }
        pos = end;
    }
    keys
}
