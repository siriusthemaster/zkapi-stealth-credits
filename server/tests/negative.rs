//! Negative tests against the HTTP verifier: tampered proofs and public inputs, replay under
//! concurrency, rate limit under concurrency, expired epoch, wrong audience, wrong vault and
//! wrong rate limit. Rejections must not consume a nullifier.
mod harness;

use std::sync::{Arc, Barrier};

use credit_client::http::Endpoint;
use credit_client::{Client, Envelope, Error, Reservation};
use credit_stark::provider::Reject;
use harness::*;

struct World {
    _a: Anvil,
    srv: Srv,
    c: Client,
    dirs: Vec<std::path::PathBuf>,
}

impl Drop for World {
    fn drop(&mut self) {
        self.srv.stop();
        for d in &self.dirs {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

/// One agent with one note of 100 credits and a server with the given rate limit.
fn world(label: &str, rate_limit: u32) -> World {
    let a = Anvil::start();
    let pk = provider_key();
    let v = deploy_vault_for(&a, &pk.address, CREDITS);
    let dc = tmpdir(&format!("{label}-c"));
    let c = open(&v, label, &dc);
    c.deposit(&a.accounts()[0], 2).unwrap();
    let ds = tmpdir(&format!("{label}-s"));
    let srv = start_server(&a, &v, ds.clone(), Opts { rate_limit, threads: 16, ..Default::default() });
    World { _a: a, srv, c, dirs: vec![dc, ds] }
}

fn reservation(c: &Client, p: &credit_client::ProviderParams, slot: u32, rate_slot: u32) -> Reservation {
    Reservation {
        commitment: c.open_notes()[0].clone(),
        slot,
        rate_slot,
        audience: p.audience_element(),
        epoch: p.epoch,
        rate_limit: p.rate_limit,
    }
}

/// Sends `bodies[i]` with `envs[i]` from one thread each, all released at once.
fn concurrent(ep: &Endpoint, envs: Vec<(Envelope, String)>) -> Vec<Result<(), Reject>> {
    let gate = Arc::new(Barrier::new(envs.len()));
    let hs: Vec<_> = envs
        .into_iter()
        .map(|(e, b)| {
            let ep = ep.clone();
            let gate = gate.clone();
            std::thread::spawn(move || {
                gate.wait();
                spend(&ep, &e, &b)
            })
        })
        .collect();
    hs.into_iter().map(|h| h.join().unwrap()).collect()
}

#[test]
fn tampered_proofs_and_inputs() {
    let w = world("tamper", 8);
    let p = w.srv.params();
    let r = w.c.reserve(&p).unwrap();
    let body = "{\"q\":\"tamper\"}";
    let env = w.c.prove(&r, body.as_bytes()).unwrap();
    let proof = hex::decode(&env.proof).unwrap();

    // Flipped bits across the proof: refused as a bad proof or as undecodable, never accepted.
    for pos in [0usize, 7, 100, proof.len() / 3, proof.len() / 2, proof.len() - 40, proof.len() - 1] {
        let mut t = env.clone();
        let mut b = proof.clone();
        b[pos] ^= 0x04;
        t.proof = hex::encode(b);
        let res = spend(&w.srv.ep, &t, body);
        assert!(
            matches!(res, Err(Reject::BadProof(_)) | Err(Reject::Unavailable(_))),
            "flip at {pos}: {res:?}"
        );
    }
    // Truncated proof.
    let mut t = env.clone();
    t.proof = hex::encode(&proof[..proof.len() / 2]);
    assert!(spend(&w.srv.ep, &t, body).is_err());
    // Changed public inputs with the original proof.
    let mut t = env.clone();
    t.credit_nullifier[0] = "12345".into();
    assert!(matches!(spend(&w.srv.ep, &t, body), Err(Reject::BadProof(_))));
    let mut t = env.clone();
    t.rate_nullifier[1] = "777".into();
    assert!(matches!(spend(&w.srv.ep, &t, body), Err(Reject::BadProof(_))));
    let mut t = env.clone();
    t.credits = 8;
    assert_eq!(spend(&w.srv.ep, &t, body), Err(Reject::UnknownRoot));
    let mut t = env.clone();
    t.mode = 1;
    assert_eq!(spend(&w.srv.ep, &t, body), Err(Reject::WrongMode));
    // Non-canonical field element (p + x) is malformed, not a second spelling of x.
    let mut t = env.clone();
    t.credit_nullifier[0] = (<winterfell::math::fields::f128::BaseElement as winterfell::math::StarkField>::MODULUS + 1).to_string();
    assert!(matches!(spend(&w.srv.ep, &t, body), Err(Reject::Unavailable(m)) if m.starts_with("Malformed")));
    // Other request body with a valid proof.
    assert_eq!(spend(&w.srv.ep, &env, "{\"q\":\"other\"}"), Err(Reject::RequestMismatch));
    // Garbage and oversized bodies.
    let a = w.srv.ep.exchange("/v1/spend", Some(b"not json")).unwrap();
    assert_eq!((a.status, a.body["error"].as_str()), (400, Some("Malformed")));
    let a = w.srv.ep.exchange("/v1/nothing", Some(b"{}")).unwrap();
    assert_eq!(a.status, 404);
    // None of this consumed anything: the original is still accepted, once.
    assert_eq!(w.srv.h().counts().0, 0);
    assert_eq!(spend(&w.srv.ep, &env, body), Ok(()));
    assert_eq!(spend(&w.srv.ep, &env, body), Err(Reject::CreditSlotUsed));
}

#[test]
fn replay_under_concurrency() {
    let w = world("replay", 8);
    let p = w.srv.params();
    for round in 0..3 {
        let r = w.c.reserve(&p).unwrap();
        let body = format!("replay {round}");
        let env = w.c.prove(&r, body.as_bytes()).unwrap();
        let res = concurrent(&w.srv.ep, vec![(env, body); 32]);
        let ok = res.iter().filter(|r| r.is_ok()).count();
        assert_eq!(ok, 1, "exactly one of 32 identical concurrent requests is accepted: {res:?}");
        assert!(res.iter().all(|r| r.is_ok() || *r == Err(Reject::CreditSlotUsed)));
    }
    assert_eq!(w.srv.h().counts().0, 3);
    assert_eq!(w.srv.h().stats().accepted, 3);
}

#[test]
fn rate_limit_under_concurrency() {
    // Rate limit 2: twelve distinct credit slots but only rate slots 0 and 1, six copies each,
    // all sent at once. Exactly two are accepted, one per rate slot.
    let w = world("ratelimit", 2);
    let p = w.srv.params();
    let mut envs = Vec::new();
    for i in 0..12u32 {
        let body = format!("rl {i}");
        let r = reservation(&w.c, &p, 10 + i, i % 2);
        envs.push((w.c.prove(&r, body.as_bytes()).unwrap(), body));
    }
    let res = concurrent(&w.srv.ep, envs);
    assert_eq!(res.iter().filter(|r| r.is_ok()).count(), 2, "{res:?}");
    assert_eq!(res.iter().filter(|r| **r == Err(Reject::RateSlotUsed)).count(), 10);
    // A rate slot beyond the limit does not even prove.
    let r = reservation(&w.c, &p, 40, 2);
    assert!(matches!(w.c.prove(&r, b"x"), Err(Error::Proof(_))));
    // Next epoch: both rate slots are free again.
    w.srv.set_time(t0() + EPOCH_SECONDS);
    let p2 = w.srv.params();
    let mut envs = Vec::new();
    for i in 0..6u32 {
        let body = format!("rl2 {i}");
        let r = reservation(&w.c, &p2, 30 + i, i % 2);
        envs.push((w.c.prove(&r, body.as_bytes()).unwrap(), body));
    }
    let res = concurrent(&w.srv.ep, envs);
    assert_eq!(res.iter().filter(|r| r.is_ok()).count(), 2, "{res:?}");
}

#[test]
fn expired_epoch() {
    let w = world("expiry", 4);
    let p = w.srv.params();
    let r = w.c.reserve(&p).unwrap();
    let env = w.c.prove(&r, b"late").unwrap();
    w.srv.set_time(t0() + EPOCH_SECONDS);
    assert_eq!(spend(&w.srv.ep, &env, "late"), Err(Reject::WrongEpoch));
    // A proof for a future epoch is refused as well.
    let future = Reservation { epoch: p.epoch + 5, ..reservation(&w.c, &p, 20, 0) };
    let env_f = w.c.prove(&future, b"early").unwrap();
    assert_eq!(spend(&w.srv.ep, &env_f, "early"), Err(Reject::WrongEpoch));
    // Through the client: the old params fail and give the slots back, fresh params work.
    w.c.release(&r, true, true).unwrap();
    let err = request(&w.c, &w.srv.ep, &p, "retry").unwrap_err();
    assert!(matches!(err, Error::Rejected(Reject::WrongEpoch)));
    let used_before = w.c.balance().unused_credits;
    request(&w.c, &w.srv.ep, &w.srv.params(), "retry").unwrap();
    assert_eq!(w.c.balance().unused_credits, used_before - 1);
    assert_eq!(w.srv.h().counts().0, 1);
}

#[test]
fn wrong_audience_vault_and_rate_limit() {
    let w = world("audience", 4);
    let p = w.srv.params();
    // Proof for another provider's audience.
    let other = credit_client::ProviderParams { audience: "api.other/v1".into(), ..p.clone() };
    let r = w.c.reserve(&other).unwrap();
    let env = w.c.prove(&r, b"aud").unwrap();
    assert_eq!(spend(&w.srv.ep, &env, "aud"), Err(Reject::WrongAudience));
    // Rewriting the audience to this server's breaks the proof.
    let mut t = env.clone();
    t.audience = {
        use winterfell::math::StarkField;
        p.audience_element().as_int().to_string()
    };
    assert!(matches!(spend(&w.srv.ep, &t, "aud"), Err(Reject::BadProof(_))));
    // Other rate limit.
    let rl = credit_client::ProviderParams { rate_limit: 8, ..p.clone() };
    let r = w.c.reserve(&rl).unwrap();
    let env = w.c.prove(&r, b"rl").unwrap();
    assert_eq!(spend(&w.srv.ep, &env, "rl"), Err(Reject::WrongRateLimit));
    // Proof from a note of another vault on the same chain.
    let pk = provider_key();
    let v2 = deploy_vault_for(&w._a, &pk.address, CREDITS);
    let d2 = tmpdir("audience-v2");
    let c2 = open(&v2, "audience other vault", &d2);
    c2.deposit(&w._a.accounts()[0], 2).unwrap();
    let r = c2.reserve(&p).unwrap();
    let env = c2.prove(&r, b"v2").unwrap();
    assert_eq!(spend(&w.srv.ep, &env, "v2"), Err(Reject::WrongDomain));
    let _ = std::fs::remove_dir_all(d2);
    assert_eq!(w.srv.h().counts().0, 0);
}
