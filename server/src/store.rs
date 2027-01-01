//! Durable, atomic nullifier store.
//!
//! All checks and inserts happen under one mutex, so two concurrent requests with the same credit
//! nullifier or the same rate nullifier can never both pass. A request is answered only after
//! its record is on disk (`write` plus `sync_data`). Concurrent requests share one sync (group
//! commit): the first waiter writes and syncs everything appended so far, the others find their
//! record already synced.
//!
//! File `nullifiers.log`, append only. Record = `len u32 LE || kind u8 || payload || sum`, where
//! `sum` is the first 8 bytes of `SHA-256(kind || payload)`.
//! * kind 1, spend: credit nullifier (32) || rate nullifier (32) || epoch u64 LE
//! * kind 2, exit: exit nullifier (32) || n u32 LE || n burned credit nullifiers (32 each)
//! * kind 3, settled: n u32 LE || n credit nullifiers published on chain
//!
//! On open the log is replayed. A torn last record (crash during a write) is cut off; a bad
//! record anywhere else stops the open with an error. The file holds nullifiers and epochs only:
//! no address, no request data, no time stamps.

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use credit_stark::provider::Reject;
use sha2::{Digest, Sha256};

pub const FILE_NAME: &str = "nullifiers.log";
const KIND_SPEND: u8 = 1;
const KIND_EXIT: u8 = 2;
const KIND_SETTLED: u8 = 3;
const MAX_RECORD: usize = 64 << 20;

pub type N32 = [u8; 32];

#[derive(Debug)]
pub enum StoreError {
    Io(std::io::Error),
    Corrupt(String),
    Locked,
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::Io(e) => write!(f, "store io: {e}"),
            StoreError::Corrupt(s) => write!(f, "store corrupt: {s}"),
            StoreError::Locked => write!(f, "store is in use by another process"),
        }
    }
}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        StoreError::Io(e)
    }
}

#[derive(Default)]
struct Inner {
    credit: HashSet<N32>,
    /// Rate nullifiers per epoch. Epochs older than `min_epoch` are dropped: the epoch check
    /// rejects them before the store is asked.
    rate: HashMap<u64, HashSet<N32>>,
    min_epoch: u64,
    exits: HashSet<N32>,
    /// Accepted spend nullifiers not yet published with `recordSpends`, in acceptance order.
    unsettled: Vec<N32>,
    unsettled_set: HashSet<N32>,
    /// Encoded records not yet written, and the sequence number of the last one.
    buf: Vec<u8>,
    seq: u64,
    /// Set after a failed write: the store then refuses everything (fail closed).
    failed: bool,
}

struct Disk {
    file: File,
    synced: u64,
}

pub struct Store {
    path: PathBuf,
    inner: Mutex<Inner>,
    disk: Mutex<Disk>,
}

/// What an open found in the log.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Replay {
    pub records: usize,
    pub spends: usize,
    pub exits: usize,
    pub torn_tail_bytes: usize,
}

fn sum(kind: u8, payload: &[u8]) -> [u8; 8] {
    let mut h = Sha256::new();
    h.update([kind]);
    h.update(payload);
    h.finalize()[..8].try_into().unwrap()
}

fn encode(kind: u8, payload: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.push(kind);
    out.extend_from_slice(payload);
    out.extend_from_slice(&sum(kind, payload));
}

fn n32(b: &[u8]) -> N32 {
    b.try_into().unwrap()
}

fn list(payload: &[u8], at: usize) -> Result<Vec<N32>, StoreError> {
    let bad = || StoreError::Corrupt("bad list".into());
    let n = u32::from_le_bytes(payload.get(at..at + 4).ok_or_else(bad)?.try_into().unwrap()) as usize;
    let body = payload.get(at + 4..).ok_or_else(bad)?;
    if body.len() != n * 32 {
        return Err(bad());
    }
    Ok(body.chunks(32).map(n32).collect())
}

fn put_list(v: &[N32], out: &mut Vec<u8>) {
    out.extend_from_slice(&(v.len() as u32).to_le_bytes());
    for x in v {
        out.extend_from_slice(x);
    }
}

impl Inner {
    fn apply(&mut self, kind: u8, p: &[u8], rep: &mut Replay) -> Result<(), StoreError> {
        match kind {
            KIND_SPEND if p.len() == 72 => {
                let c = n32(&p[..32]);
                let epoch = u64::from_le_bytes(p[64..72].try_into().unwrap());
                self.credit.insert(c);
                self.rate.entry(epoch).or_default().insert(n32(&p[32..64]));
                if self.unsettled_set.insert(c) {
                    self.unsettled.push(c);
                }
                rep.spends += 1;
            }
            KIND_EXIT if p.len() >= 36 => {
                self.exits.insert(n32(&p[..32]));
                for c in list(p, 32)? {
                    self.credit.insert(c);
                }
                rep.exits += 1;
            }
            KIND_SETTLED => {
                let done: HashSet<N32> = list(p, 0)?.into_iter().collect();
                self.unsettled.retain(|c| !done.contains(c));
                for c in &done {
                    self.unsettled_set.remove(c);
                }
            }
            _ => return Err(StoreError::Corrupt(format!("unknown record kind {kind}"))),
        }
        rep.records += 1;
        Ok(())
    }

    fn push(&mut self, kind: u8, payload: &[u8]) -> u64 {
        encode(kind, payload, &mut self.buf);
        self.seq += 1;
        self.seq
    }

    fn prune(&mut self, current_epoch: u64) {
        if current_epoch > self.min_epoch {
            self.rate.retain(|e, _| *e >= current_epoch);
            self.min_epoch = current_epoch;
        }
    }
}

impl Store {
    /// Opens or creates the store in `dir` and replays its log. Takes an exclusive lock on the
    /// file, so two servers can never share one store.
    pub fn open(dir: &Path) -> Result<(Store, Replay), StoreError> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join(FILE_NAME);
        let mut file = OpenOptions::new().read(true).append(true).create(true).open(&path)?;
        // SAFETY: flock on a valid open descriptor.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(StoreError::Locked);
        }
        let mut raw = Vec::new();
        file.seek(SeekFrom::Start(0))?;
        file.read_to_end(&mut raw)?;
        let mut inner = Inner::default();
        let mut rep = Replay::default();
        let mut at = 0usize;
        while at < raw.len() {
            let rest = &raw[at..];
            if rest.len() < 5 {
                break;
            }
            let len = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
            if len > MAX_RECORD {
                return Err(StoreError::Corrupt(format!("record at {at} too large")));
            }
            if rest.len() < 5 + len + 8 {
                break;
            }
            let kind = rest[4];
            let payload = &rest[5..5 + len];
            let end = at + 5 + len + 8;
            if rest[5 + len..5 + len + 8] != sum(kind, payload) {
                if end == raw.len() {
                    break;
                }
                return Err(StoreError::Corrupt(format!("checksum of record at {at}")));
            }
            inner.apply(kind, payload, &mut rep)?;
            at = end;
        }
        if at < raw.len() {
            rep.torn_tail_bytes = raw.len() - at;
            file.set_len(at as u64)?;
            file.sync_all()?;
        }
        Ok((
            Store {
                path,
                inner: Mutex::new(inner),
                disk: Mutex::new(Disk { file, synced: 0 }),
            },
            rep,
        ))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Inner>, Reject> {
        let g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if g.failed {
            return Err(Reject::Unavailable("store failed".into()));
        }
        Ok(g)
    }

    /// Cheap pre-check before proof verification (the authoritative check is in `spend`).
    pub fn precheck_spend(&self, credit: &N32, rate: &N32, epoch: u64) -> Result<(), Reject> {
        let g = self.lock()?;
        if g.credit.contains(credit) {
            return Err(Reject::CreditSlotUsed);
        }
        if g.rate.get(&epoch).is_some_and(|s| s.contains(rate)) {
            return Err(Reject::RateSlotUsed);
        }
        Ok(())
    }

    pub fn exit_used(&self, exit: &N32) -> Result<bool, Reject> {
        Ok(self.lock()?.exits.contains(exit))
    }

    /// Atomically claims both nullifiers of a verified spend and makes the claim durable.
    pub fn spend(&self, credit: N32, rate: N32, epoch: u64) -> Result<(), Reject> {
        let seq = {
            let mut g = self.lock()?;
            g.prune(epoch);
            if epoch < g.min_epoch {
                return Err(Reject::WrongEpoch);
            }
            if g.credit.contains(&credit) {
                return Err(Reject::CreditSlotUsed);
            }
            if g.rate.get(&epoch).is_some_and(|s| s.contains(&rate)) {
                return Err(Reject::RateSlotUsed);
            }
            g.credit.insert(credit);
            g.rate.entry(epoch).or_default().insert(rate);
            g.unsettled.push(credit);
            g.unsettled_set.insert(credit);
            let mut p = Vec::with_capacity(72);
            p.extend_from_slice(&credit);
            p.extend_from_slice(&rate);
            p.extend_from_slice(&epoch.to_le_bytes());
            g.push(KIND_SPEND, &p)
        };
        self.durable(seq)
    }

    /// Atomically records an exit: counts which of the note's credit nullifiers were used and
    /// burns the others. Returns the number of used slots.
    pub fn exit(&self, exit: N32, slots: &[N32]) -> Result<u32, Reject> {
        let (used, seq) = {
            let mut g = self.lock()?;
            if g.exits.contains(&exit) {
                return Err(Reject::ExitKeyUsed);
            }
            let mut burned = Vec::new();
            for c in slots {
                if g.credit.insert(*c) {
                    burned.push(*c);
                }
            }
            g.exits.insert(exit);
            let mut p = Vec::with_capacity(36 + 32 * burned.len());
            p.extend_from_slice(&exit);
            put_list(&burned, &mut p);
            let seq = g.push(KIND_EXIT, &p);
            ((slots.len() - burned.len()) as u32, seq)
        };
        self.durable(seq)?;
        Ok(used)
    }

    /// Accepted spend nullifiers that are not yet settled on chain (at most `max`).
    pub fn unsettled(&self, max: usize) -> Vec<N32> {
        let g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        g.unsettled.iter().take(max).copied().collect()
    }

    pub fn mark_settled(&self, done: &[N32]) -> Result<(), Reject> {
        let seq = {
            let mut g = self.lock()?;
            let set: HashSet<N32> = done.iter().copied().collect();
            g.unsettled.retain(|c| !set.contains(c));
            for c in done {
                g.unsettled_set.remove(c);
            }
            let mut p = Vec::new();
            put_list(done, &mut p);
            g.push(KIND_SETTLED, &p)
        };
        self.durable(seq)
    }

    pub fn counts(&self) -> (usize, usize, usize) {
        let g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        (g.credit.len(), g.rate.values().map(|s| s.len()).sum(), g.exits.len())
    }

    /// Group commit: returns once record `seq` is written and synced.
    fn durable(&self, seq: u64) -> Result<(), Reject> {
        let mut d = self.disk.lock().unwrap_or_else(|p| p.into_inner());
        if d.synced >= seq {
            return Ok(());
        }
        let (buf, upto) = {
            let mut g = self.lock()?;
            (std::mem::take(&mut g.buf), g.seq)
        };
        let r = d.file.write_all(&buf).and_then(|_| d.file.sync_data());
        if let Err(e) = r {
            self.inner.lock().unwrap_or_else(|p| p.into_inner()).failed = true;
            return Err(Reject::Unavailable(format!("store write: {e}")));
        }
        d.synced = upto;
        Ok(())
    }
}
