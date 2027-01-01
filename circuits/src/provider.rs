//! Provider-side (verifier) state for spends and exits. Off-chain, deterministic, in memory.

use std::collections::{HashMap, HashSet};

use winterfell::Proof;

use crate::air::{Mode, PublicInputs};
use crate::note::{self, Digest2, F};
use crate::prover;
use crate::tree::CreditTree;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reject {
    WrongMode,
    WrongDomain,
    WrongAudience,
    WrongRateLimit,
    WrongEpoch,
    UnknownRoot,
    RequestMismatch,
    CreditSlotUsed,
    RateSlotUsed,
    ExitKeyUsed,
    BadProof(String),
    /// Not a verdict on the proof: the provider could not be reached or failed internally.
    Unavailable(String),
}

/// Digest of a request body, as two field elements.
pub fn request_digest(body: &[u8]) -> Digest2 {
    [
        note::field_from_bytes(b"zkapi-credit/request/0", body),
        note::field_from_bytes(b"zkapi-credit/request/1", body),
    ]
}

pub fn audience_element(name: &str) -> F {
    note::field_from_bytes(b"zkapi-credit/audience/v1", name.as_bytes())
}

pub struct Provider {
    pub domain: F,
    pub audience: F,
    pub rate_limit: u32,
    pub epoch: u64,
    trees: HashMap<u32, CreditTree>,
    roots: HashMap<u32, HashSet<[u8; 32]>>,
    seen_credit: HashSet<[u8; 32]>,
    seen_rate: HashSet<[u8; 32]>,
    seen_exit: HashSet<[u8; 32]>,
    /// Credit nullifiers accepted since the last on-chain settlement.
    pub unsettled: Vec<[u8; 32]>,
}

/// Result of an accepted exit request: what the provider signs for the vault.
#[derive(Debug, PartialEq, Eq)]
pub struct ExitVoucher {
    pub exit_nullifier: [u8; 32],
    pub refund_credits: u32,
    pub used_credits: u32,
}

impl Provider {
    pub fn new(domain: F, audience: F, rate_limit: u32, epoch: u64) -> Self {
        Provider {
            domain,
            audience,
            rate_limit,
            epoch,
            trees: HashMap::new(),
            roots: HashMap::new(),
            seen_credit: HashSet::new(),
            seen_rate: HashSet::new(),
            seen_exit: HashSet::new(),
            unsettled: Vec::new(),
        }
    }

    /// Mirrors a `CreditDeposited` event. Every root ever seen stays valid (no root expiry in part 1).
    pub fn on_deposit(&mut self, credits: u32, commitment: Digest2) -> usize {
        let tree = self
            .trees
            .entry(credits)
            .or_insert_with(|| CreditTree::new(self.domain));
        let idx = tree.insert(commitment);
        let root = note::pack(&tree.root());
        self.roots.entry(credits).or_default().insert(root);
        idx
    }

    pub fn tree(&self, credits: u32) -> Option<&CreditTree> {
        self.trees.get(&credits)
    }

    fn common(&self, pi: &PublicInputs, mode: Mode) -> Result<(), Reject> {
        if pi.mode != mode {
            return Err(Reject::WrongMode);
        }
        if pi.domain != self.domain {
            return Err(Reject::WrongDomain);
        }
        if pi.rate_limit != self.rate_limit {
            return Err(Reject::WrongRateLimit);
        }
        let known = self
            .roots
            .get(&pi.credits)
            .map(|s| s.contains(&note::pack(&pi.root)))
            .unwrap_or(false);
        if !known {
            return Err(Reject::UnknownRoot);
        }
        Ok(())
    }

    /// Accepts one API request paid with one credit.
    pub fn accept(&mut self, body: &[u8], pi: &PublicInputs, proof: &Proof) -> Result<(), Reject> {
        self.common(pi, Mode::Spend)?;
        if pi.audience != self.audience {
            return Err(Reject::WrongAudience);
        }
        if pi.epoch != self.epoch {
            return Err(Reject::WrongEpoch);
        }
        if pi.request != request_digest(body) {
            return Err(Reject::RequestMismatch);
        }
        let nc = note::pack(&pi.credit_nullifier);
        let nr = note::pack(&pi.rate_nullifier);
        if self.seen_credit.contains(&nc) {
            return Err(Reject::CreditSlotUsed);
        }
        if self.seen_rate.contains(&nr) {
            return Err(Reject::RateSlotUsed);
        }
        prover::verify(proof, pi).map_err(Reject::BadProof)?;
        self.seen_credit.insert(nc);
        self.seen_rate.insert(nr);
        self.unsettled.push(nc);
        Ok(())
    }

    /// Exit: the client reveals K for one note. The provider counts used slots, burns the rest
    /// (so they can no longer be spent) and returns the refund it will sign.
    pub fn exit(
        &mut self,
        body: &[u8],
        pi: &PublicInputs,
        proof: &Proof,
    ) -> Result<ExitVoucher, Reject> {
        self.common(pi, Mode::Exit)?;
        if pi.request != request_digest(body) {
            return Err(Reject::RequestMismatch);
        }
        let exit_nullifier = note::exit_nullifier(&pi.credit_key);
        if self.seen_exit.contains(&exit_nullifier) {
            return Err(Reject::ExitKeyUsed);
        }
        prover::verify(proof, pi).map_err(Reject::BadProof)?;
        let mut used = 0u32;
        for slot in 0..pi.credits {
            let nc = note::pack(&note::credit_nullifier(self.domain, &pi.credit_key, slot));
            if !self.seen_credit.insert(nc) {
                used += 1;
            }
        }
        self.seen_exit.insert(exit_nullifier);
        Ok(ExitVoucher {
            exit_nullifier,
            refund_credits: pi.credits - used,
            used_credits: used,
        })
    }
}
