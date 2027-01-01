//! Client state, stored only encrypted.
//!
//! File `state.bin` = `"ZKCS" || 0x01 || nonce(12) || ChaCha20-Poly1305(plaintext)`. The key is
//! `HKDF-SHA256(ikm = keygen seed, salt = "zkapi-credit/state/v1", info = chain id || vault)`, the
//! associated data is the 5-byte header plus the same chain id and vault. The plaintext (JSON)
//! holds one-time stealth keys and slot counters, so it never touches the disk: it is built in a
//! zeroizing buffer, encrypted, written to a temporary file with mode 0600, synced and renamed.
//! The seed itself is never written by this library.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::Error;

pub const MAGIC: &[u8; 5] = b"ZKCS\x01";
pub const FILE_NAME: &str = "state.bin";

/// One credit note of this client.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NoteRecord {
    pub denomination: u8,
    pub credits: u32,
    pub leaf_index: u32,
    pub block: u64,
    /// Packed commitment, hex (public).
    pub commitment: String,
    /// One-time stealth private key, hex. Secret: note secrets derive from it.
    pub stealth_key: String,
    /// Lowest credit slot never handed out.
    pub next_slot: u32,
    /// Slots handed out earlier and given back (their proof was not accepted).
    pub free_slots: Vec<u32>,
    /// Set once an exit of this note was proved: no slot of it is handed out or given back again.
    #[serde(default)]
    pub closed: bool,
}

impl NoteRecord {
    pub fn unused(&self) -> u32 {
        if self.closed {
            return 0;
        }
        self.credits - self.next_slot + self.free_slots.len() as u32
    }
}

/// Rate slots used for one audience in one epoch.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RateRecord {
    /// Audience field element, decimal.
    pub audience: String,
    pub epoch: u64,
    pub next: u32,
    pub free: Vec<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct State {
    pub version: u32,
    pub chain_id: u64,
    pub vault: String,
    pub start_block: u64,
    /// Last block included in `leaves` and `notes`; `None` before the first sync.
    pub scanned_to: Option<u64>,
    /// Credits per denomination, read from the vault.
    pub denominations: BTreeMap<u8, u32>,
    /// All commitments of each denomination tree, in leaf order (public data, cached).
    pub leaves: BTreeMap<u8, Vec<String>>,
    pub notes: Vec<NoteRecord>,
    pub rate: Vec<RateRecord>,
}

impl State {
    pub fn empty(chain_id: u64, vault: &[u8; 20], start_block: u64) -> Self {
        State {
            version: 1,
            chain_id,
            vault: hex::encode(vault),
            start_block,
            scanned_to: None,
            denominations: BTreeMap::new(),
            leaves: BTreeMap::new(),
            notes: Vec::new(),
            rate: Vec::new(),
        }
    }
}

pub struct Store {
    dir: PathBuf,
    key: Zeroizing<[u8; 32]>,
    aad: Vec<u8>,
}

impl Store {
    pub fn new(dir: &Path, seed: &[u8; 128], chain_id: u64, vault: &[u8; 20]) -> Self {
        let mut info = chain_id.to_be_bytes().to_vec();
        info.extend_from_slice(vault);
        let hk = Hkdf::<Sha256>::new(Some(b"zkapi-credit/state/v1"), seed);
        let mut key = Zeroizing::new([0u8; 32]);
        hk.expand(&info, key.as_mut()).expect("32 bytes is a valid HKDF length");
        let mut aad = MAGIC.to_vec();
        aad.extend_from_slice(&info);
        Store {
            dir: dir.to_path_buf(),
            key,
            aad,
        }
    }

    pub fn path(&self) -> PathBuf {
        self.dir.join(FILE_NAME)
    }

    fn cipher(&self) -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new(&Key::from(*self.key))
    }

    /// `Ok(None)` when no state file exists yet.
    pub fn load(&self) -> Result<Option<State>, Error> {
        let raw = match fs::read(self.path()) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if raw.len() < MAGIC.len() + 12 + 16 || &raw[..MAGIC.len()] != MAGIC {
            return Err(Error::Decrypt);
        }
        let nonce_bytes: [u8; 12] = raw[MAGIC.len()..MAGIC.len() + 12].try_into().unwrap();
        let nonce = Nonce::from(nonce_bytes);
        let pt = Zeroizing::new(
            self.cipher()
                .decrypt(
                    &nonce,
                    Payload {
                        msg: &raw[MAGIC.len() + 12..],
                        aad: &self.aad,
                    },
                )
                .map_err(|_| Error::Decrypt)?,
        );
        let st: State = serde_json::from_slice(&pt).map_err(|e| Error::State(e.to_string()))?;
        Ok(Some(st))
    }

    pub fn save(&self, st: &State) -> Result<(), Error> {
        fs::create_dir_all(&self.dir)?;
        let pt = Zeroizing::new(serde_json::to_vec(st).map_err(|e| Error::State(e.to_string()))?);
        let mut nonce = [0u8; 12];
        getrandom::getrandom(&mut nonce).map_err(|e| Error::State(e.to_string()))?;
        let ct = self
            .cipher()
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &pt,
                    aad: &self.aad,
                },
            )
            .map_err(|_| Error::State("encrypt".into()))?;
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        let tmp = self.dir.join(format!("{FILE_NAME}.tmp"));
        {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            f.write_all(&out)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, self.path())?;
        Ok(())
    }
}
