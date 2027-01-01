//! Fixed-depth Merkle tree of credit commitments, with Rescue nodes.
//!
//! The vault stores the same commitments, in the same order, in a keccak tree per denomination
//! (see `CreditVault.sol`). The provider and the client rebuild this Rescue tree from the
//! `CreditDeposited` events, so the on-chain contract never evaluates Rescue.

use crate::note::{node, Digest2, F};
use winterfell::math::FieldElement;

pub const DEPTH: usize = 20;

#[derive(Clone)]
pub struct CreditTree {
    domain: F,
    zeros: Vec<Digest2>,
    leaves: Vec<Digest2>,
}

impl CreditTree {
    pub fn new(domain: F) -> Self {
        let mut zeros = vec![[F::ZERO, F::ZERO]];
        for l in 0..DEPTH {
            let z = zeros[l];
            zeros.push(node(domain, &z, &z));
        }
        CreditTree {
            domain,
            zeros,
            leaves: Vec::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    pub fn insert(&mut self, leaf: Digest2) -> usize {
        assert!(self.leaves.len() < (1 << DEPTH), "tree full");
        self.leaves.push(leaf);
        self.leaves.len() - 1
    }

    fn levels(&self) -> Vec<Vec<Digest2>> {
        let mut levels = vec![self.leaves.clone()];
        for l in 0..DEPTH {
            let cur = &levels[l];
            let mut next = Vec::with_capacity(cur.len().div_ceil(2));
            for pair in cur.chunks(2) {
                let right = if pair.len() == 2 {
                    pair[1]
                } else {
                    self.zeros[l]
                };
                next.push(node(self.domain, &pair[0], &right));
            }
            levels.push(next);
        }
        levels
    }

    pub fn root(&self) -> Digest2 {
        if self.leaves.is_empty() {
            return self.zeros[DEPTH];
        }
        self.levels()[DEPTH][0]
    }

    /// Sibling nodes from the leaf level up.
    pub fn path(&self, index: usize) -> Vec<Digest2> {
        assert!(index < self.leaves.len());
        let levels = self.levels();
        let mut idx = index;
        let mut out = Vec::with_capacity(DEPTH);
        for (l, level) in levels.iter().enumerate().take(DEPTH) {
            let sib = idx ^ 1;
            out.push(if sib < level.len() {
                level[sib]
            } else {
                self.zeros[l]
            });
            idx >>= 1;
        }
        out
    }
}

/// Recomputes a root from a leaf, its index and a path (native check).
pub fn root_from_path(domain: F, leaf: Digest2, index: usize, path: &[Digest2]) -> Digest2 {
    let mut cur = leaf;
    for (l, sib) in path.iter().enumerate() {
        cur = if (index >> l) & 1 == 0 {
            node(domain, &cur, sib)
        } else {
            node(domain, sib, &cur)
        };
    }
    cur
}
