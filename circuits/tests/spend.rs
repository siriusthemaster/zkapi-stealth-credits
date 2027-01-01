//! Spend and exit proofs: real winterfell STARK proofs, verified by the provider state.
mod common;
use common::*;
use credit_stark::air::{Mode, PublicInputs};
use credit_stark::note::{self, F};
use credit_stark::prover;
use credit_stark::provider::{request_digest, Reject};
use winterfell::math::FieldElement;

#[test]
fn valid_membership_spend_is_accepted() {
    let (mut p, notes) = setup(5, 100);
    let w = witness(&p, &notes, 3, 0, 0);
    let (pi, proof) = spend(&p, &w, b"req-0");
    assert!(prover::verify(&proof, &pi).is_ok());
    assert_eq!(p.accept(b"req-0", &pi, &proof), Ok(()));
    assert_eq!(p.unsettled.len(), 1);
}

#[test]
fn replayed_request_is_rejected() {
    let (mut p, notes) = setup(2, 100);
    let w = witness(&p, &notes, 0, 7, 1);
    let (pi, proof) = spend(&p, &w, b"req");
    p.accept(b"req", &pi, &proof).unwrap();
    assert_eq!(p.accept(b"req", &pi, &proof), Err(Reject::CreditSlotUsed));
}

#[test]
fn same_credit_slot_in_new_request_is_rejected() {
    let (mut p, notes) = setup(2, 100);
    let (pi, proof) = spend(&p, &witness(&p, &notes, 0, 5, 0), b"a");
    p.accept(b"a", &pi, &proof).unwrap();
    let (pi2, proof2) = spend(&p, &witness(&p, &notes, 0, 5, 1), b"b");
    assert_eq!(p.accept(b"b", &pi2, &proof2), Err(Reject::CreditSlotUsed));
}

#[test]
fn rate_limit_per_epoch_and_audience() {
    let (mut p, notes) = setup(2, 100);
    // same rate slot in the same epoch: second request rejected even with a fresh credit slot
    let (pi, proof) = spend(&p, &witness(&p, &notes, 1, 0, 2), b"a");
    p.accept(b"a", &pi, &proof).unwrap();
    let (pi2, proof2) = spend(&p, &witness(&p, &notes, 1, 1, 2), b"b");
    assert_eq!(p.accept(b"b", &pi2, &proof2), Err(Reject::RateSlotUsed));
    // next epoch: the same rate slot is fresh again
    p.epoch += 1;
    let (pi3, proof3) = spend(&p, &witness(&p, &notes, 1, 1, 2), b"b");
    assert_eq!(p.accept(b"b", &pi3, &proof3), Ok(()));
    // nullifiers of different requests are unrelated values
    assert_ne!(pi.rate_nullifier, pi3.rate_nullifier);
    assert_ne!(pi.credit_nullifier, pi3.credit_nullifier);
}

#[test]
fn rate_slot_at_limit_cannot_be_proven() {
    let (p, notes) = setup(1, 100);
    let w = witness(&p, &notes, 0, 0, RATE_LIMIT);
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
    assert!(prover::prove(&w, &pi).is_err());
    assert_air_rejects(&w, &pi);
}

#[test]
fn credit_slot_at_denomination_cannot_be_proven() {
    let (p, notes) = setup(1, 100);
    let w = witness(&p, &notes, 0, 100, 0);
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
    assert!(prover::prove(&w, &pi).is_err());
    assert_air_rejects(&w, &pi);
}

#[test]
fn non_member_cannot_be_proven() {
    let (p, notes) = setup(3, 100);
    let outsider = note(77, 100);
    let mut w = witness(&p, &notes, 1, 0, 0);
    w.note = outsider;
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
    assert!(prover::prove(&w, &pi).is_err());
    assert_air_rejects(&w, &pi);
}

/// Changing any public input of a valid proof makes verification fail.
#[test]
fn changed_public_inputs_fail_verification() {
    let (p, notes) = setup(4, 1000);
    let w = witness(&p, &notes, 2, 999, 3);
    let (pi, proof) = spend(&p, &w, b"body");
    let one = F::ONE;
    let cases: Vec<(&str, Box<dyn Fn(&mut PublicInputs)>)> = vec![
        ("changed amount (credits)", Box::new(|x| x.credits = 10_000)),
        ("changed amount (smaller)", Box::new(|x| x.credits = 100)),
        ("root", Box::new(move |x| x.root[0] += one)),
        (
            "domain (other vault or chain)",
            Box::new(|x| x.domain = note::domain_element(1, &VAULT)),
        ),
        ("audience", Box::new(move |x| x.audience += one)),
        ("epoch", Box::new(|x| x.epoch += 1)),
        ("request", Box::new(move |x| x.request[1] += one)),
        (
            "credit nullifier",
            Box::new(move |x| x.credit_nullifier[0] += one),
        ),
        (
            "rate nullifier",
            Box::new(move |x| x.rate_nullifier[1] += one),
        ),
        ("rate limit", Box::new(|x| x.rate_limit = 5)),
        ("mode", Box::new(|x| x.mode = Mode::Exit)),
    ];
    for (name, f) in cases {
        let mut bad = pi.clone();
        f(&mut bad);
        assert!(
            prover::verify(&proof, &bad).is_err(),
            "verification should fail: {name}"
        );
    }
}

#[test]
fn provider_checks_context_before_proof() {
    let (mut p, notes) = setup(2, 100);
    let w = witness(&p, &notes, 0, 0, 0);
    let (pi, proof) = spend(&p, &w, b"body");
    assert_eq!(
        p.accept(b"other body", &pi, &proof),
        Err(Reject::RequestMismatch)
    );
    p.epoch += 1;
    assert_eq!(p.accept(b"body", &pi, &proof), Err(Reject::WrongEpoch));
    p.epoch -= 1;
    let mut other = credit_stark::provider::Provider::new(
        p.domain,
        credit_stark::provider::audience_element("other.example"),
        RATE_LIMIT,
        EPOCH,
    );
    for n in &notes {
        other.on_deposit(100, n.commitment(p.domain));
    }
    assert_eq!(
        other.accept(b"body", &pi, &proof),
        Err(Reject::WrongAudience)
    );
    let mut wrong_domain = credit_stark::provider::Provider::new(
        note::domain_element(CHAIN_ID, &[0x22; 20]),
        p.audience,
        RATE_LIMIT,
        EPOCH,
    );
    assert_eq!(
        wrong_domain.accept(b"body", &pi, &proof),
        Err(Reject::WrongDomain)
    );
    assert_eq!(p.accept(b"body", &pi, &proof), Ok(()));
}

#[test]
fn exit_refunds_unused_credit_and_burns_the_rest() {
    let (mut p, notes) = setup(3, 100);
    for slot in 0..3 {
        let body = format!("req-{slot}");
        let (pi, proof) = spend(&p, &witness(&p, &notes, 1, slot, slot), body.as_bytes());
        p.accept(body.as_bytes(), &pi, &proof).unwrap();
    }
    let w = witness(&p, &notes, 1, 0, 0);
    let root = p.tree(100).unwrap().root();
    let exit_body = b"exit to 0x00000000000000000000000000000000000000aa";
    let pi = prover::exit_inputs(&w, root, p.domain, p.rate_limit, request_digest(exit_body));
    let proof = prover::prove(&w, &pi).unwrap();
    let v = p.exit(exit_body, &pi, &proof).unwrap();
    assert_eq!((v.used_credits, v.refund_credits), (3, 97));
    assert_eq!(
        v.exit_nullifier,
        note::exit_nullifier(&note::credit_key(p.domain, notes[1].nk))
    );
    // second exit of the same note
    assert_eq!(p.exit(exit_body, &pi, &proof), Err(Reject::ExitKeyUsed));
    // after exit every slot of that note is burned
    let (pi2, proof2) = spend(&p, &witness(&p, &notes, 1, 50, 0), b"late");
    assert_eq!(
        p.accept(b"late", &pi2, &proof2),
        Err(Reject::CreditSlotUsed)
    );
    // other notes are unaffected
    let (pi3, proof3) = spend(&p, &witness(&p, &notes, 2, 50, 0), b"other");
    assert_eq!(p.accept(b"other", &pi3, &proof3), Ok(()));
}

#[test]
fn exit_proof_is_not_a_spend_proof() {
    let (mut p, notes) = setup(2, 100);
    let w = witness(&p, &notes, 0, 0, 0);
    let root = p.tree(100).unwrap().root();
    let pi = prover::exit_inputs(&w, root, p.domain, p.rate_limit, request_digest(b"e"));
    let proof = prover::prove(&w, &pi).unwrap();
    assert_eq!(p.accept(b"e", &pi, &proof), Err(Reject::WrongMode));
    // a forged exit for a key of another note does not verify
    let mut forged = pi.clone();
    forged.credit_key = note::credit_key(p.domain, notes[1].nk);
    assert!(matches!(
        p.exit(b"e", &forged, &proof),
        Err(Reject::BadProof(_))
    ));
}

#[test]
fn proof_metrics() {
    let (p, notes) = setup(8, 100);
    let w = witness(&p, &notes, 5, 1, 1);
    let t = std::time::Instant::now();
    let (pi, proof) = spend(&p, &w, b"m");
    let prove_ms = t.elapsed().as_secs_f64() * 1e3;
    let t = std::time::Instant::now();
    prover::verify(&proof, &pi).unwrap();
    let verify_ms = t.elapsed().as_secs_f64() * 1e3;
    let bytes = proof.to_bytes().len();
    let sec = proof.conjectured_security::<prover::Hasher>();
    println!("METRIC proof_bytes={bytes} prove_ms={prove_ms:.1} verify_ms={verify_ms:.1} conjectured_security_bits={}", sec.bits());
    assert!(sec.bits() >= prover::MIN_CONJECTURED_SECURITY);
}

/// Bypasses the native pre-check: the AIR alone must reject the bad witness, either by the
/// prover refusing (debug trace validation) or by the verifier.
fn assert_air_rejects(w: &prover::Witness, pi: &PublicInputs) {
    let (w, pi) = (w.clone(), pi.clone());
    let outcome = std::panic::catch_unwind(move || match prover::prove_unchecked(&w, &pi) {
        Ok(proof) => prover::verify(&proof, &pi).is_err(),
        Err(_) => true,
    });
    assert!(outcome.unwrap_or(true), "AIR accepted an invalid witness");
}
