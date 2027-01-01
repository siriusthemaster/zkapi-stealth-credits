//! Per-request proofs on a local anvil vault: generation and local verification, exhaustion,
//! concurrent requests, replay, epoch expiry, rate limits and cross-provider reuse.
mod common;

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use common::*;
use credit_client::{Client, Envelope, Error};
use credit_stark::prover;
use credit_stark::provider::{Provider, Reject};

fn submit(prov: &mut Provider, body: &[u8], e: &Envelope) -> Result<(), Reject> {
    prov.accept(body, &e.public_inputs().unwrap(), &e.proof().unwrap())
}

fn funded(label: &str, denomination: u8) -> (Anvil, credit_client::chain::Vault, Client, std::path::PathBuf) {
    let a = Anvil::start();
    let v = deploy_vault(&a);
    let dir = tmpdir(label);
    let c = open(&v, label, &dir);
    c.deposit(&a.accounts()[0], denomination).unwrap();
    (a, v, c, dir)
}

#[test]
fn proof_generation_and_local_verification() {
    let (_a, v, c, dir) = funded("prove", 0);
    let p = params("api.example/v1/chat", 4, 1);
    let r = c.reserve(&p).unwrap();
    let env = c.prove(&r, b"{\"prompt\":\"hello\"}").unwrap();
    // Local verification with the STARK verifier only.
    let pi = env.public_inputs().unwrap();
    prover::verify(&env.proof().unwrap(), &pi).unwrap();
    // JSON round trip keeps the envelope.
    let back = Envelope::from_json(&env.to_json()).unwrap();
    assert_eq!(back, env);
    // The provider, fed only from chain logs, accepts it.
    let mut prov = provider(&v, &p);
    let mut tampered = env.clone();
    let mut pb = hex::decode(&tampered.proof).unwrap();
    let mid = pb.len() / 2;
    pb[mid] ^= 0x01;
    tampered.proof = hex::encode(pb);
    let bad = tampered
        .proof()
        .map(|pf| prov.accept(b"{\"prompt\":\"hello\"}", &pi, &pf));
    assert!(matches!(bad, Err(_) | Ok(Err(Reject::BadProof(_)))));
    assert_eq!(submit(&mut prov, b"{\"prompt\":\"other\"}", &env), Err(Reject::RequestMismatch));
    assert_eq!(submit(&mut prov, b"{\"prompt\":\"hello\"}", &env), Ok(()));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn exhaustion_of_credits() {
    let (_a, v, c, dir) = funded("exhaust", 0);
    let p = params("api.example/v1/chat", 16, 1);
    let mut prov = provider(&v, &p);
    for i in 0..4 {
        let body = format!("req {i}");
        c.request(&p, body.as_bytes(), |e| submit(&mut prov, body.as_bytes(), e)).unwrap();
    }
    assert_eq!(c.balance().unused_credits, 0);
    let before = c.snapshot();
    assert!(matches!(c.request(&p, b"one more", |_| Ok(())), Err(Error::Exhausted)));
    assert_eq!(c.snapshot(), before, "a refused reservation changes nothing");
    // Forcing the fifth slot does not prove: the range check needs slot < credits.
    let mut r = c.reserve(&params("api.example/v1/chat", 16, 2)).err();
    assert!(matches!(r.take(), Some(Error::Exhausted)));
    let fake = credit_client::Reservation {
        commitment: before.notes[0].commitment.clone(),
        slot: 4,
        rate_slot: 0,
        audience: p.audience_element(),
        epoch: 1,
        rate_limit: 16,
    };
    assert!(matches!(c.prove(&fake, b"x"), Err(Error::Proof(_))));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn concurrent_requests_get_distinct_nullifiers() {
    let (_a, v, c, dir) = funded("concurrent", 1);
    let p = params("api.example/v1/chat", 8, 3);
    let c = Arc::new(c);
    let handles: Vec<_> = (0..8)
        .map(|i| {
            let c = Arc::clone(&c);
            let p = p.clone();
            std::thread::spawn(move || {
                let body = format!("parallel {i}");
                let r = c.reserve(&p).unwrap();
                (body.clone(), c.prove(&r, body.as_bytes()).unwrap())
            })
        })
        .collect();
    let envs: Vec<(String, Envelope)> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let cn: HashSet<_> = envs.iter().map(|(_, e)| e.credit_nullifier.clone()).collect();
    let rn: HashSet<_> = envs.iter().map(|(_, e)| e.rate_nullifier.clone()).collect();
    assert_eq!((cn.len(), rn.len()), (8, 8));
    let prov = Mutex::new(provider(&v, &p));
    for (body, e) in &envs {
        assert_eq!(submit(&mut prov.lock().unwrap(), body.as_bytes(), e), Ok(()));
    }
    assert!(matches!(c.reserve(&p), Err(Error::Exhausted)));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn replay_is_rejected() {
    let (_a, v, c, dir) = funded("replay", 0);
    let p = params("api.example/v1/chat", 4, 5);
    let mut prov = provider(&v, &p);
    let env = c.request(&p, b"once", |e| submit(&mut prov, b"once", e)).unwrap();
    assert_eq!(submit(&mut prov, b"once", &env), Err(Reject::CreditSlotUsed));
    // Same proof, fresh provider state for the next epoch: expired.
    prov.epoch = 6;
    assert_eq!(submit(&mut prov, b"once", &env), Err(Reject::WrongEpoch));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn expired_epoch_is_rejected_and_the_credit_is_kept() {
    let (_a, v, c, dir) = funded("expiry", 0);
    let old = params("api.example/v1/chat", 4, 10);
    let mut prov = provider(&v, &old);
    // Prepared in epoch 10, sent after the provider moved to epoch 11.
    let r = c.reserve(&old).unwrap();
    let stale = c.prove(&r, b"late").unwrap();
    prov.epoch = 11;
    assert_eq!(submit(&mut prov, b"late", &stale), Err(Reject::WrongEpoch));
    c.release(&r, true, true).unwrap();
    assert_eq!(c.balance().unused_credits, 4);
    // Through `request` the client gives the slots back itself.
    let err = c.request(&old, b"late", |e| submit(&mut prov, b"late", e)).unwrap_err();
    assert!(matches!(err, Error::Rejected(Reject::WrongEpoch)));
    assert_eq!(c.balance().unused_credits, 4);
    let new = params("api.example/v1/chat", 4, 11);
    c.request(&new, b"late", |e| submit(&mut prov, b"late", e)).unwrap();
    assert_eq!(c.balance().unused_credits, 3);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn rate_limit_per_epoch() {
    let (_a, v, c, dir) = funded("rate", 1);
    let p = params("api.example/v1/chat", 2, 20);
    let mut prov = provider(&v, &p);
    for i in 0..2 {
        let body = format!("r{i}");
        c.request(&p, body.as_bytes(), |e| submit(&mut prov, body.as_bytes(), e)).unwrap();
    }
    assert!(matches!(c.request(&p, b"r2", |_| Ok(())), Err(Error::RateLimited { epoch: 20 })));
    assert_eq!(c.balance().unused_credits, 6, "a rate-limited request costs no credit");
    let next = params("api.example/v1/chat", 2, 21);
    prov.epoch = 21;
    c.request(&next, b"r2", |e| submit(&mut prov, b"r2", e)).unwrap();
    // A second client on the same seed (local state lost) in the same epoch: the provider
    // reports the used credit slots 0, 1, 2 and the used rate slot 0; the client walks past them,
    // is accepted with credit slot 3 and rate slot 1, and then hits the limit of 2 per epoch.
    let twin_dir = tmpdir("rate-twin");
    let twin = open(&v, "rate", &twin_dir);
    twin.sync().unwrap();
    let mut answers = Vec::new();
    twin.request(&next, b"r3", |e| {
        let r = submit(&mut prov, b"r3", e);
        answers.push(r.clone());
        r
    })
    .unwrap();
    assert_eq!(
        answers,
        vec![
            Err(Reject::CreditSlotUsed),
            Err(Reject::CreditSlotUsed),
            Err(Reject::CreditSlotUsed),
            Err(Reject::RateSlotUsed),
            Ok(())
        ]
    );
    assert!(matches!(twin.request(&next, b"r4", |_| Ok(())), Err(Error::RateLimited { epoch: 21 })));
    let _ = std::fs::remove_dir_all(twin_dir);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn cross_provider_reuse_is_rejected() {
    let (a, v, c, dir) = funded("cross", 0);
    let pa = params("provider-a.example/v1", 4, 1);
    let pb = params("provider-b.example/v1", 4, 1);
    let mut prov_a = provider(&v, &pa);
    let mut prov_b = provider(&v, &pb);
    let env = c.request(&pa, b"q", |e| submit(&mut prov_a, b"q", e)).unwrap();
    // The same envelope at provider B: wrong audience.
    assert_eq!(submit(&mut prov_b, b"q", &env), Err(Reject::WrongAudience));
    // Rewriting the audience to B's breaks the proof (audience is a public input).
    let mut moved = env.clone();
    moved.audience = pb.audience_element().to_string();
    assert!(matches!(submit(&mut prov_b, b"q", &moved), Err(Reject::BadProof(_))));
    // A provider of another vault (other domain) refuses it too, even with the audience matching.
    let v2 = deploy_vault(&a);
    let mut prov_other = provider(&v2, &pa);
    assert_eq!(submit(&mut prov_other, b"q", &env), Err(Reject::WrongDomain));
    let mut swapped = env.clone();
    swapped.domain = prov_other.domain.to_string();
    assert!(matches!(
        submit(&mut prov_other, b"q", &swapped),
        Err(Reject::UnknownRoot) | Err(Reject::BadProof(_))
    ));
    // The credit spent at A is still spent at A.
    assert_eq!(submit(&mut prov_a, b"q", &env), Err(Reject::CreditSlotUsed));
    let _ = std::fs::remove_dir_all(dir);
}
