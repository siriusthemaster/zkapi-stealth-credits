#![allow(dead_code)]
use credit_stark::air::PublicInputs;
use credit_stark::note::{Note, F};
use credit_stark::prover::{self, Witness};
use credit_stark::provider::{audience_element, request_digest, Provider};
use winterfell::Proof;

pub const CHAIN_ID: u64 = 31337;
pub const VAULT: [u8; 20] = [0x11; 20];
pub const RATE_LIMIT: u32 = 4;
pub const EPOCH: u64 = 1000;

pub fn domain() -> F {
    credit_stark::note::domain_element(CHAIN_ID, &VAULT)
}

pub fn note(i: u8, credits: u32) -> Note {
    Note::from_stealth_key(&[i.wrapping_add(1); 32], credits)
}

/// Provider with `n` deposits of `credits`, returns provider and the notes.
pub fn setup(n: u8, credits: u32) -> (Provider, Vec<Note>) {
    let mut p = Provider::new(
        domain(),
        audience_element("api.example/v1/chat"),
        RATE_LIMIT,
        EPOCH,
    );
    let notes: Vec<Note> = (0..n).map(|i| note(i, credits)).collect();
    for nt in &notes {
        p.on_deposit(credits, nt.commitment(domain()));
    }
    (p, notes)
}

pub fn witness(p: &Provider, notes: &[Note], idx: usize, slot: u32, rate_slot: u32) -> Witness {
    let tree = p.tree(notes[idx].credits).unwrap();
    Witness {
        note: notes[idx],
        leaf_index: idx,
        path: tree.path(idx),
        slot,
        rate_slot,
    }
}

pub fn spend(p: &Provider, w: &Witness, body: &[u8]) -> (PublicInputs, Proof) {
    let root = p.tree(w.note.credits).unwrap().root();
    let pi = prover::spend_inputs(
        w,
        root,
        p.domain,
        p.rate_limit,
        p.audience,
        p.epoch,
        request_digest(body),
    );
    let proof = prover::prove(w, &pi).expect("valid witness proves");
    (pi, proof)
}
