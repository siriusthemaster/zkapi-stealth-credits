//! Client-side Rescue tree that keeps every level, so a witness costs a lookup instead of a
//! rebuild. Built once level by level (about one hash per leaf), then extended by one leaf at a
//! time (DEPTH hashes per leaf). Same shape and hashes as `credit_stark::tree::CreditTree`.

use credit_stark::note::{node, Digest2, F};
use credit_stark::tree::DEPTH;
use winterfell::math::FieldElement;

#[derive(Clone)]
pub struct TreeCache {
    domain: F,
    zeros: Vec<Digest2>,
    /// `levels[0]` are the leaves; `levels[l][i]` is the node over leaves `i * 2^l ..`.
    levels: Vec<Vec<Digest2>>,
}

impl TreeCache {
    pub fn new(domain: F) -> Self {
        let mut zeros = vec![[F::ZERO, F::ZERO]];
        for l in 0..DEPTH {
            let z = zeros[l];
            zeros.push(node(domain, &z, &z));
        }
        TreeCache {
            domain,
            zeros,
            levels: vec![Vec::new(); DEPTH + 1],
        }
    }

    pub fn from_leaves(domain: F, leaves: Vec<Digest2>) -> Self {
        let mut t = TreeCache::new(domain);
        t.levels[0] = leaves;
        for l in 0..DEPTH {
            let next: Vec<Digest2> = t.levels[l]
                .chunks(2)
                .map(|p| node(domain, &p[0], if p.len() == 2 { &p[1] } else { &t.zeros[l] }))
                .collect();
            t.levels[l + 1] = next;
        }
        t
    }

    pub fn len(&self) -> usize {
        self.levels[0].len()
    }

    pub fn is_empty(&self) -> bool {
        self.levels[0].is_empty()
    }

    pub fn push(&mut self, leaf: Digest2) {
        let i = self.len();
        assert!(i < (1 << DEPTH), "tree full");
        self.levels[0].push(leaf);
        let mut idx = i;
        for l in 0..DEPTH {
            let left = self.levels[l][idx & !1];
            let right = self.levels[l].get(idx | 1).copied().unwrap_or(self.zeros[l]);
            let parent = node(self.domain, &left, &right);
            idx >>= 1;
            if idx < self.levels[l + 1].len() {
                self.levels[l + 1][idx] = parent;
            } else {
                self.levels[l + 1].push(parent);
            }
        }
    }

    pub fn root(&self) -> Digest2 {
        self.levels[DEPTH].first().copied().unwrap_or(self.zeros[DEPTH])
    }

    pub fn path(&self, index: usize) -> Vec<Digest2> {
        assert!(index < self.len());
        (0..DEPTH)
            .map(|l| {
                let sib = (index >> l) ^ 1;
                self.levels[l].get(sib).copied().unwrap_or(self.zeros[l])
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use credit_stark::note::Note;
    use credit_stark::tree::CreditTree;

    #[test]
    fn matches_credit_tree_for_batch_and_incremental_builds() {
        let domain = credit_stark::note::domain_element(31337, &[0x22; 20]);
        let leaves: Vec<Digest2> = (0..37u8)
            .map(|i| Note::from_stealth_key(&[i + 1; 32], 4).commitment(domain))
            .collect();
        let mut reference = CreditTree::new(domain);
        let mut inc = TreeCache::new(domain);
        assert_eq!(inc.root(), reference.root());
        for (n, leaf) in leaves.iter().enumerate() {
            reference.insert(*leaf);
            inc.push(*leaf);
            let batch = TreeCache::from_leaves(domain, leaves[..=n].to_vec());
            assert_eq!(inc.root(), reference.root());
            assert_eq!(batch.root(), reference.root());
            for i in [0, n / 2, n] {
                assert_eq!(inc.path(i), reference.path(i));
                assert_eq!(batch.path(i), reference.path(i));
            }
        }
    }
}
