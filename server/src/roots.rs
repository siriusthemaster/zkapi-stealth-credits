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

/// Private copy of one denomination's tree during a refresh: tree, leaves, roots it adds.
type Staged = (TreeCache, Vec<[u8; 32]>, Vec<[u8; 32]>);

pub struct Roots {
    vault: Vault,
    start_block: u64,
    inner: RwLock<Inner>,
    /// Serialises refreshes; holds the start time and outcome of the last one.
    refresh_gate: Mutex<Gate>,
}

#[derive(Default)]
struct Gate {
    /// Start time of the last refresh.
    started: Option<Instant>,
    /// Error of the last refresh, if it failed. A request that shares that refresh gets the
    /// same error, never a verdict on its root.
    failed: Option<String>,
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
            refresh_gate: Mutex::new(Gate::default()),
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
    /// chain read; if that shared refresh failed, its error is returned too, so a failed chain
    /// read is never mistaken for an unknown root). Returns the number of new leaves.
    ///
    /// The new leaves are added to private copies of the trees first. The copies are checked
    /// against the vault's size and keccak root read at the same block as the logs (`head`), for
    /// every denomination, and only then published. Any failure (RPC error, events out of
    /// order, a size or root that differs) leaves the accepted roots and the scan position as they
    /// were, so the next refresh starts from the same block again.
    pub fn refresh(&self, since: Option<Instant>) -> Result<usize, Error> {
        let mut gate = self.refresh_gate.lock().unwrap_or_else(|p| p.into_inner());
        if let (Some(t), Some(last)) = (since, gate.started) {
            if last >= t {
                return match &gate.failed {
                    Some(e) => Err(Error::Chain(format!("shared refresh failed: {e}"))),
                    None => Ok(0),
                };
            }
        }
        gate.started = Some(Instant::now());
        let r = self.refresh_locked();
        gate.failed = r.as_ref().err().map(|e| e.to_string());
        r
    }

    /// One refresh; the caller holds the gate.
    fn refresh_locked(&self) -> Result<usize, Error> {
        let (from, mut staged) = {
            let g = self.inner.read().unwrap();
            let from = g.scanned_to.map(|b| b + 1).unwrap_or(self.start_block);
            let staged: Vec<Staged> =
                g.dens.iter().map(|d| (d.tree.clone(), d.packed.clone(), Vec::new())).collect();
            (from, staged)
        };
        let head = self.vault.rpc.block_number()?;
        if from > head {
            return Ok(0);
        }
        let events = self.vault.deposits(from, head)?;
        let n = events.len();
        for ev in events {
            let (tree, packed, new_roots) = staged
                .get_mut(ev.denomination as usize)
                .ok_or_else(|| Error::Chain("unknown denomination".into()))?;
            if ev.leaf_index as usize != packed.len() {
                return Err(Error::Chain("deposit events out of order".into()));
            }
            let leaf = note::unpack(&ev.commitment).ok_or_else(|| Error::Chain("bad commitment".into()))?;
            tree.push(leaf);
            packed.push(ev.commitment);
            new_roots.push(note::pack(&tree.root()));
        }
        // The Rescue trees must be built from exactly the vault's leaves at `head`.
        for (i, (_, packed, _)) in staged.iter().enumerate() {
            let size = self.vault.size_at(i as u8, head)? as usize;
            if size != packed.len() {
                return Err(Error::Chain(format!(
                    "tree of denomination {i}: {} leaves from logs, vault size {size} at block {head}",
                    packed.len()
                )));
            }
            if !packed.is_empty() && self.vault.root_at(i as u8, head)? != chain::keccak_root(packed) {
                return Err(Error::Chain(format!("tree of denomination {i} differs from the vault")));
            }
        }
        let mut g = self.inner.write().unwrap();
        for (d, (tree, packed, new_roots)) in g.dens.iter_mut().zip(staged) {
            d.tree = tree;
            d.packed = packed;
            d.roots.extend(new_roots);
        }
        g.scanned_to = Some(head);
        Ok(n)
    }
}
