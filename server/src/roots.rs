//! The provider's copy of the vault's commitment trees, rebuilt with Rescue nodes from the
//! vault's `CreditDeposited` events. Every root the tree ever had stays acceptable, so a client
//! may prove against any earlier root (part 1 has no root expiry).

use std::collections::HashSet;
use std::sync::{Mutex, RwLock};
use std::time::Instant;

use credit_client::chain::{self, Vault};
use credit_client::treecache::TreeCache;
use credit_client::Error;
use credit_stark::note::{self, F};

struct DenTree {
    credits: u32,
    tree: TreeCache,
    packed: Vec<[u8; 32]>,
    roots: HashSet<[u8; 32]>,
}

struct Inner {
    scanned_to: Option<u64>,
    dens: Vec<DenTree>,
}

pub struct Roots {
    vault: Vault,
    start_block: u64,
    inner: RwLock<Inner>,
    /// Serialises refreshes; holds the start time of the last one.
    refresh_gate: Mutex<Option<Instant>>,
}

impl Roots {
    pub fn new(vault: Vault, domain: F, start_block: u64) -> Result<Self, Error> {
        let mut dens = Vec::new();
        for d in 0..3u8 {
            dens.push(DenTree {
                credits: vault.credits(d)?,
                tree: TreeCache::new(domain),
                packed: Vec::new(),
                roots: HashSet::new(),
            });
        }
        let r = Roots {
            vault,
            start_block,
            inner: RwLock::new(Inner { scanned_to: None, dens }),
            refresh_gate: Mutex::new(None),
        };
        r.refresh(None)?;
        Ok(r)
    }

    /// Denomination index of a note size.
    pub fn denomination_of(&self, credits: u32) -> Option<u8> {
        let g = self.inner.read().unwrap();
        g.dens.iter().position(|d| d.credits == credits).map(|i| i as u8)
    }

    pub fn known(&self, credits: u32, root: &[u8; 32]) -> bool {
        let g = self.inner.read().unwrap();
        g.dens
            .iter()
            .any(|d| d.credits == credits && d.roots.contains(root))
    }

    pub fn sizes(&self) -> Vec<usize> {
        let g = self.inner.read().unwrap();
        g.dens.iter().map(|d| d.packed.len()).collect()
    }

    /// Reads new deposit events and extends the trees. With `since = Some(t)` it does nothing if
    /// a refresh started at or after `t` (so concurrent requests with an unknown root share one
    /// chain read). Returns the number of new leaves.
    pub fn refresh(&self, since: Option<Instant>) -> Result<usize, Error> {
        let mut gate = self.refresh_gate.lock().unwrap();
        if let (Some(t), Some(last)) = (since, *gate) {
            if last >= t {
                return Ok(0);
            }
        }
        *gate = Some(Instant::now());
        let from = {
            let g = self.inner.read().unwrap();
            g.scanned_to.map(|b| b + 1).unwrap_or(self.start_block)
        };
        let head = self.vault.rpc.block_number()?;
        if from > head {
            return Ok(0);
        }
        let events = self.vault.deposits(from, head)?;
        let mut g = self.inner.write().unwrap();
        let n = events.len();
        for ev in events {
            let d = g
                .dens
                .get_mut(ev.denomination as usize)
                .ok_or_else(|| Error::Chain("unknown denomination".into()))?;
            if ev.leaf_index as usize != d.packed.len() {
                return Err(Error::Chain("deposit events out of order".into()));
            }
            let leaf = note::unpack(&ev.commitment).ok_or_else(|| Error::Chain("bad commitment".into()))?;
            d.tree.push(leaf);
            d.packed.push(ev.commitment);
            d.roots.insert(note::pack(&d.tree.root()));
        }
        // The Rescue trees are built from the same leaves as the vault's keccak trees.
        for (i, d) in g.dens.iter().enumerate() {
            if d.packed.is_empty() {
                continue;
            }
            let size = self.vault.size(i as u8)? as usize;
            if size == d.packed.len() && self.vault.root(i as u8)? != chain::keccak_root(&d.packed) {
                return Err(Error::Chain(format!("tree of denomination {i} differs from the vault")));
            }
        }
        g.scanned_to = Some(head);
        Ok(n)
    }
}
