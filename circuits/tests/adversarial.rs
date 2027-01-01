//! Hand-built malicious traces. Each one satisfies every constraint except the one under test,
//! so these tests fail if that constraint is removed from the AIR.
mod common;
use common::*;
use credit_stark::air::*;
use credit_stark::note::{self, F, TAG_CREDIT_NULLIFIER};
use credit_stark::provider::request_digest;
use credit_stark::{prover, rescue};
use winterfell::math::FieldElement;
use winterfell::TraceTable;

fn rejected(trace: TraceTable<F>, pi: &PublicInputs) -> bool {
    let pi = pi.clone();
    std::panic::catch_unwind(move || match prover::prove_trace(trace, &pi) {
        Ok(proof) => prover::verify(&proof, &pi).is_err(),
        Err(_) => true,
    })
    .unwrap_or(true)
}

/// Slot `p - 1` (a negative slot) would be a credit beyond the denomination. Its range check
/// against `credits - 1 - slot` passes (the value is `credits`), so only the link between the
/// hashed slot and the slot decomposition stops it.
#[test]
fn negative_credit_slot_is_rejected() {
    let (p, notes) = setup(2, 100);
    let w = witness(&p, &notes, 0, 0, 0);
    let root = p.tree(100).unwrap().root();
    let mut pi = prover::spend_inputs(
        &w,
        root,
        p.domain,
        p.rate_limit,
        p.audience,
        p.epoch,
        request_digest(b"x"),
    );
    let mut trace = prover::build_trace(&w, &pi);
    let minus_one = F::ZERO - F::ONE;
    // lane B at row 8 hashes (K, -1) instead of (K, 0)
    let mut lb = [F::ZERO; 6];
    for (i, v) in lb.iter_mut().enumerate() {
        *v = trace.get(LANE_B + i, 8);
    }
    lb[2] = minus_one;
    for r in 8..16 {
        for i in 0..6 {
            trace.set(LANE_B + i, r, lb[i]);
        }
        if r < 15 {
            rescue::apply_round(&mut lb, r);
        }
    }
    // credits - 1 - (-1) = credits = 100, a valid 16-bit value
    let mut acc = 100u128;
    for t in 0..RANGE_BITS {
        trace.set(ACC_R, 8 + t, F::new(acc));
        trace.set(BIT_R, 8 + t, F::new(acc & 1));
        acc >>= 1;
    }
    trace.set(ACC_R, 8 + RANGE_BITS, F::ZERO);
    let key = note::credit_key(p.domain, w.note.nk);
    pi.credit_nullifier = rescue::compress(
        [key[0], key[1], minus_one, F::ZERO],
        [p.domain, F::new(TAG_CREDIT_NULLIFIER)],
    );
    assert_eq!(
        pi.credit_nullifier,
        [trace.get(LANE_B, 15), trace.get(LANE_B + 1, 15)]
    );
    assert!(rejected(trace, &pi));
}

/// A prover that uses a different nk in the nullifier lanes than in the commitment would get
/// unlimited fresh nullifiers from one note.
#[test]
fn nullifier_key_not_bound_to_commitment_is_rejected() {
    let (p, notes) = setup(2, 100);
    let w = witness(&p, &notes, 0, 0, 0);
    let root = p.tree(100).unwrap().root();
    let other = note(99, 100);
    let mut w_other = w.clone();
    w_other.note = other;
    let pi_other = prover::spend_inputs(
        &w_other,
        root,
        p.domain,
        p.rate_limit,
        p.audience,
        p.epoch,
        request_digest(b"x"),
    );
    let pi = prover::spend_inputs(
        &w,
        root,
        p.domain,
        p.rate_limit,
        p.audience,
        p.epoch,
        request_digest(b"x"),
    );
    let honest = prover::build_trace(&w, &pi);
    let foreign = prover::build_trace(&w_other, &pi_other);
    // lanes B and C from the foreign nk, lane A (membership) from the real note
    let mut cols: Vec<Vec<F>> = (0..TRACE_WIDTH)
        .map(|c| (0..TRACE_LENGTH).map(|r| honest.get(c, r)).collect())
        .collect();
    for c in LANE_B..LANE_C + 6 {
        for r in 0..TRACE_LENGTH {
            cols[c][r] = foreign.get(c, r);
        }
    }
    let mut pi_mixed = pi.clone();
    pi_mixed.credit_nullifier = pi_other.credit_nullifier;
    pi_mixed.rate_nullifier = pi_other.rate_nullifier;
    assert!(rejected(TraceTable::init(cols), &pi_mixed));
}

/// Control: the unmodified honest trace is accepted through the same path.
#[test]
fn honest_trace_through_same_path_is_accepted() {
    let (p, notes) = setup(2, 100);
    let w = witness(&p, &notes, 1, 3, 2);
    let root = p.tree(100).unwrap().root();
    let pi = prover::spend_inputs(
        &w,
        root,
        p.domain,
        p.rate_limit,
        p.audience,
        p.epoch,
        request_digest(b"x"),
    );
    assert!(!rejected(prover::build_trace(&w, &pi), &pi));
}
