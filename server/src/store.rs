//! Durable, atomic nullifier store.
//!
//! All checks and inserts happen under one mutex, so two concurrent requests with the same credit
//! nullifier or the same rate nullifier can never both pass. A request is answered only after
//! its record is on disk (`write` plus `sync_data`). Concurrent requests share one sync (group
//! commit): the first waiter writes and syncs everything appended so far, the others find their
//! record already synced.
//!
//! File `nullifiers.log`, append only.
//! * Header (44 bytes): `MAGIC (8) || chain id u64 LE || vault address (20) || hsum (8)`, where
//!   `hsum` is the first 8 bytes of `SHA-256(MAGIC || chain id || vault)`. A store only opens for
//!   the chain and vault it was created for, so nullifiers of one vault are never settled on
//!   another.
//! * Record: `len u32 LE || kind u8 || head_sum (4) || payload || sum (8)`. `head_sum` is the
//!   first 4 bytes of `SHA-256("head" || len || kind)`, `sum` the first 8 bytes of
//!   `SHA-256(len || kind || payload)`, so the length is covered by both checks.
//!   * kind 1, spend: credit nullifier (32) || rate nullifier (32) || epoch u64 LE
//!   * kind 2, exit: exit nullifier (32) || n u32 LE || n burned credit nullifiers (32 each)
//!   * kind 3, settled: n u32 LE || n credit nullifiers published on chain
//!
//! On open the log is replayed. Only an incomplete last record is treated as torn (a crash
//! during a write, so never acknowledged) and cut off: fewer than 9 bytes of record head left,
//! or a record head whose `head_sum` is valid but whose body runs past the end of the file.
//! Every other defect stops the open with an error, including a bad `head_sum` (a corrupted
//! length) and a complete record with a bad `sum`, also when it is the last one: such a log
//! needs an operator, it is never shortened silently. The file holds nullifiers, epochs and the
//! vault identity only: no client address, no request data, no time stamps.

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use credit_stark::provider::Reject;
use sha2::{Digest, Sha256};

pub const FILE_NAME: &str = "nullifiers.log";
const MAGIC: &[u8; 8] = b"ZKCNLOG2";
const HEADER_LEN: usize = 44;
const RECORD_HEAD: usize = 9;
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
    /// The store was created for another chain or vault.
    WrongVault,
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::Io(e) => write!(f, "store io: {e}"),
            StoreError::Corrupt(s) => write!(f, "store corrupt: {s}"),
            StoreError::Locked => write!(f, "store is in use by another process"),
            StoreError::WrongVault => write!(f, "store belongs to another chain or vault"),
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
    /// Accepted spend nullifiers not yet published with `recordSpends`, in acceptance order,
    /// with the sequence number of their record (0 for replayed ones).
    unsettled: Vec<(u64, N32)>,
    unsettled_set: HashSet<N32>,
    /// Encoded records not yet written, and the sequence number of the last one.
    buf: Vec<u8>,
    seq: u64,
    /// Highest sequence number written and synced. Settlement only sees spends up to here.
    durable_seq: u64,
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

fn head_sum(len: u32, kind: u8) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(b"head");
    h.update(len.to_le_bytes());
    h.update([kind]);
    h.finalize()[..4].try_into().unwrap()
}

fn sum(len: u32, kind: u8, payload: &[u8]) -> [u8; 8] {
    let mut h = Sha256::new();
    h.update(len.to_le_bytes());
    h.update([kind]);
    h.update(payload);
    h.finalize()[..8].try_into().unwrap()
}

fn encode(kind: u8, payload: &[u8], out: &mut Vec<u8>) {
    let len = payload.len() as u32;
    out.extend_from_slice(&len.to_le_bytes());
    out.push(kind);
    out.extend_from_slice(&head_sum(len, kind));
    out.extend_from_slice(payload);
    out.extend_from_slice(&sum(len, kind, payload));
}

fn header(chain_id: u64, vault: &[u8; 20]) -> Vec<u8> {
    let mut b = Vec::with_capacity(HEADER_LEN);
    b.extend_from_slice(MAGIC);
    b.extend_from_slice(&chain_id.to_le_bytes());
    b.extend_from_slice(vault);
    let h: [u8; 8] = Sha256::digest(&b)[..8].try_into().unwrap();
    b.extend_from_slice(&h);
    b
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
                    self.unsettled.push((0, c));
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
                self.unsettled.retain(|(_, c)| !done.contains(c));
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
    /// Opens or creates the store in `dir` for the vault `vault` on chain `chain_id` and replays
    /// its log. Takes an exclusive lock on the file, so two servers can never share one store.
    pub fn open(dir: &Path, chain_id: u64, vault: &[u8; 20]) -> Result<(Store, Replay), StoreError> {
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
        let want = header(chain_id, vault);
        if raw.len() < HEADER_LEN {
            // New store, or a crash while the header of a new store was written: no record can
            // exist yet. Write the header and make the file itself durable in its directory.
            if !raw.is_empty() && !want.starts_with(&raw) {
                return Err(StoreError::Corrupt("short header".into()));
            }
            file.set_len(0)?;
            file.write_all(&want)?;
            file.sync_all()?;
            File::open(dir)?.sync_all()?;
            raw = want.clone();
        }
        if raw[..8] != MAGIC[..] {
            return Err(StoreError::Corrupt("not a nullifier log (magic)".into()));
        }
        let hs: [u8; 8] = Sha256::digest(&raw[..HEADER_LEN - 8])[..8].try_into().unwrap();
        if raw[HEADER_LEN - 8..HEADER_LEN] != hs {
            return Err(StoreError::Corrupt("header checksum".into()));
        }
        if raw[..HEADER_LEN] != want[..] {
            return Err(StoreError::WrongVault);
        }
        let mut inner = Inner::default();
        let mut rep = Replay::default();
        let mut at = HEADER_LEN;
        while at < raw.len() {
            let rest = &raw[at..];
            if rest.len() < RECORD_HEAD {
                break; // torn record head
            }
            let len32 = u32::from_le_bytes(rest[..4].try_into().unwrap());
            let kind = rest[4];
            if rest[5..9] != head_sum(len32, kind) {
                return Err(StoreError::Corrupt(format!("record head at {at}")));
            }
            let len = len32 as usize;
            if len > MAX_RECORD {
                return Err(StoreError::Corrupt(format!("record at {at} too large")));
            }
            if rest.len() < RECORD_HEAD + len + 8 {
                break; // valid head, body cut short: torn last record
            }
            let payload = &rest[RECORD_HEAD..RECORD_HEAD + len];
            if rest[RECORD_HEAD + len..RECORD_HEAD + len + 8] != sum(len32, kind, payload) {
                return Err(StoreError::Corrupt(format!("checksum of record at {at}")));
            }
            inner.apply(kind, payload, &mut rep)?;
            at += RECORD_HEAD + len + 8;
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
        let seq = self.claim_spend(credit, rate, epoch)?;
        self.durable(seq)
    }

    /// The in-memory half of `spend`: checks and inserts both nullifiers under the lock and
    /// queues the record. Returns its sequence number; not durable yet.
    fn claim_spend(&self, credit: N32, rate: N32, epoch: u64) -> Result<u64, Reject> {
        {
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
            let mut p = Vec::with_capacity(72);
            p.extend_from_slice(&credit);
            p.extend_from_slice(&rate);
            p.extend_from_slice(&epoch.to_le_bytes());
            let seq = g.push(KIND_SPEND, &p);
            // Visible to settlement only once `durable_seq` reaches `seq`.
            g.unsettled.push((seq, credit));
            g.unsettled_set.insert(credit);
            Ok(seq)
        }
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

    /// Accepted spend nullifiers that are durable and not yet settled on chain (at most `max`).
    /// A spend whose record is not yet synced is not returned; after a failed write the store
    /// refuses settlement altogether.
    pub fn unsettled(&self, max: usize) -> Result<Vec<N32>, Reject> {
        let g = self.lock()?;
        Ok(g
            .unsettled
            .iter()
            .filter(|(seq, _)| *seq <= g.durable_seq)
            .take(max)
            .map(|(_, c)| *c)
            .collect())
    }

    pub fn mark_settled(&self, done: &[N32]) -> Result<(), Reject> {
        let seq = {
            let mut g = self.lock()?;
            let set: HashSet<N32> = done.iter().copied().collect();
            g.unsettled.retain(|(_, c)| !set.contains(c));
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
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        g.durable_seq = g.durable_seq.max(upto);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VAULT: [u8; 20] = [7; 20];

    fn dir(label: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("zkcredit-store-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn n(i: u8) -> N32 {
        [i; 32]
    }

    /// A store with three durable spends; returns the log bytes.
    fn three(d: &Path) -> Vec<u8> {
        let (s, _) = Store::open(d, 1, &VAULT).unwrap();
        for i in 1..=3 {
            s.spend(n(i), n(100 + i), 5).unwrap();
        }
        drop(s);
        std::fs::read(d.join(FILE_NAME)).unwrap()
    }

    const REC: usize = RECORD_HEAD + 72 + 8;

    #[test]
    fn replays_and_refuses_reuse() {
        let d = dir("replay");
        three(&d);
        let (s, rep) = Store::open(&d, 1, &VAULT).unwrap();
        assert_eq!((rep.spends, rep.torn_tail_bytes), (3, 0));
        assert_eq!(s.spend(n(2), n(200), 5), Err(Reject::CreditSlotUsed));
        assert_eq!(s.spend(n(9), n(102), 5), Err(Reject::RateSlotUsed));
        assert_eq!(s.unsettled(10).unwrap().len(), 3);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn store_of_another_vault_or_chain_is_refused() {
        let d = dir("identity");
        three(&d);
        assert!(matches!(Store::open(&d, 1, &[8; 20]), Err(StoreError::WrongVault)));
        assert!(matches!(Store::open(&d, 2, &VAULT), Err(StoreError::WrongVault)));
        assert!(Store::open(&d, 1, &VAULT).is_ok());
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn torn_body_with_valid_head_is_cut_off() {
        let d = dir("torn");
        let raw = three(&d);
        // Crash inside the body of the last record: keep its head and half of its payload.
        let cut = HEADER_LEN + 2 * REC + RECORD_HEAD + 36;
        std::fs::write(d.join(FILE_NAME), &raw[..cut]).unwrap();
        let (s, rep) = Store::open(&d, 1, &VAULT).unwrap();
        assert_eq!((rep.spends, rep.torn_tail_bytes), (2, RECORD_HEAD + 36));
        assert_eq!(std::fs::metadata(d.join(FILE_NAME)).unwrap().len() as usize, HEADER_LEN + 2 * REC);
        assert_eq!(s.spend(n(1), n(200), 5), Err(Reject::CreditSlotUsed));
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn corrupted_length_of_an_earlier_record_stops_the_open() {
        let d = dir("len");
        let mut raw = three(&d);
        // Make the first record claim a length past the end of the file. Before the head check
        // this looked like a torn tail and cut off all three acknowledged spends.
        raw[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&10_000u32.to_le_bytes());
        std::fs::write(d.join(FILE_NAME), &raw).unwrap();
        let e = Store::open(&d, 1, &VAULT).err().unwrap();
        assert!(matches!(e, StoreError::Corrupt(_)), "{e}");
        assert_eq!(std::fs::read(d.join(FILE_NAME)).unwrap(), raw, "file left as it was");
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn bad_checksum_of_the_last_complete_record_stops_the_open() {
        let d = dir("lastsum");
        let mut raw = three(&d);
        let last = raw.len() - 1;
        raw[last] ^= 1;
        std::fs::write(d.join(FILE_NAME), &raw).unwrap();
        assert!(matches!(Store::open(&d, 1, &VAULT), Err(StoreError::Corrupt(_))));
        // Same for a payload byte of the last record.
        raw[last] ^= 1;
        raw[HEADER_LEN + 2 * REC + RECORD_HEAD + 3] ^= 1;
        std::fs::write(d.join(FILE_NAME), &raw).unwrap();
        assert!(matches!(Store::open(&d, 1, &VAULT), Err(StoreError::Corrupt(_))));
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn settlement_sees_only_durable_spends_and_nothing_after_a_failure() {
        let d = dir("settle");
        let (s, _) = Store::open(&d, 1, &VAULT).unwrap();
        let seq = s.claim_spend(n(1), n(101), 5).unwrap();
        assert!(s.unsettled(10).unwrap().is_empty(), "claimed but not synced: not settleable");
        s.durable(seq).unwrap();
        assert_eq!(s.unsettled(10).unwrap(), vec![n(1)]);
        s.claim_spend(n(2), n(102), 5).unwrap();
        s.inner.lock().unwrap().failed = true;
        assert!(s.unsettled(10).is_err(), "a failed store refuses settlement");
        assert!(s.spend(n(3), n(103), 5).is_err());
        let _ = std::fs::remove_dir_all(d);
    }
}
