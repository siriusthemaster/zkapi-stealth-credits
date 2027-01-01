//! End to end on a local anvil vault: two agents deposit through ERC-8441 stealth payments,
//! spend over HTTP against the verifier server, the server settles on chain, one agent exits
//! (withdraws its unused credit) with a provider-signed voucher.
mod harness;

use credit_client::chain;
use credit_client::Reservation;
use credit_server::voucher::{self, Voucher};
use credit_stark::provider::Reject;
use harness::*;
use serde_json::json;

#[test]
fn two_agents_deposit_spend_settle_exit() {
    let a = Anvil::start();
    let acc = a.accounts();
    let pk = provider_key();
    let v = deploy_vault_for(&a, &pk.address, CREDITS);
    let dir = tmpdir("e2e-server");
    // The server starts before any deposit: it learns new roots from the chain on demand.
    let srv = start_server(&a, &v, dir.clone(), Opts { key: Some(pk.secret.clone()), ..Default::default() });

    let (da, db) = (tmpdir("e2e-a"), tmpdir("e2e-b"));
    let ca = open(&v, "e2e agent a", &da);
    let cb = open(&v, "e2e agent b", &db);
    let ra = ca.deposit(&acc[0], 1).unwrap();
    let rb = cb.deposit(&acc[0], 1).unwrap();
    assert_eq!((ra.credits, rb.credits), (8, 8));
    assert_ne!(ra.stealth_address, rb.stealth_address);
    ca.sync().unwrap();
    cb.sync().unwrap();

    // Six interleaved requests, all accepted, each answered by the stand-in API.
    let p = srv.params();
    assert_eq!((p.audience.as_str(), p.rate_limit, p.epoch), ("api.example/v1/chat", 4, t0() / EPOCH_SECONDS));
    let mut envs = Vec::new();
    for i in 0..3 {
        for (name, c) in [("a", &ca), ("b", &cb)] {
            let body = format!("{{\"agent_prompt\":\"{name} {i}\"}}");
            let mut answer = None;
            let e = c
                .request(&p, body.as_bytes(), |e| srv.ep.spend(e, body.as_bytes()).map(|r| answer = Some(r)))
                .unwrap();
            assert_eq!(answer.unwrap()["bytes"], json!(body.len()));
            envs.push(e);
        }
    }
    assert_eq!(ca.balance().unused_credits, 5);
    assert_eq!(cb.balance().unused_credits, 5);
    assert_eq!(srv.h().counts(), (6, 6, 0));
    assert_eq!(srv.h().stats().accepted, 6);

    // Settlement: the provider publishes the six credit nullifiers and is paid per credit.
    let before = v.balance(&v.address).unwrap();
    let (n, gas) = srv.h().settle(100).unwrap();
    assert_eq!(n, 6);
    assert!(gas > 0);
    for e in &envs {
        let pi = e.public_inputs().unwrap();
        assert!(v.credit_nullifier_used(&credit_stark::note::pack(&pi.credit_nullifier)).unwrap());
    }
    let after = v.balance(&v.address).unwrap();
    assert_eq!(before - after, 6 * PRICE, "vault paid the provider 6 credits");
    assert_eq!(srv.h().settle(100).unwrap(), (0, 0), "nothing left to settle");

    // Agent A exits its note: 3 credits used, 5 refunded to a fresh recipient.
    let recipient = [0x5a; 20];
    let deadline = t0() + 3600;
    let exit_body = json!({"recipient": format!("0x{}", hex::encode(recipient)), "deadline": deadline}).to_string();
    let note_a = ca.open_notes().pop().unwrap();
    let env = ca.prove_exit(&note_a, p.rate_limit, exit_body.as_bytes()).unwrap();
    assert_eq!(ca.balance().unused_credits, 0, "note closed locally before the exit is sent");
    let vj = srv.ep.exit(&env, exit_body.as_bytes()).unwrap();
    let vo = Voucher::from_json(&vj).unwrap();
    assert_eq!((vo.refund_credits, vo.used_credits, vo.denomination), (5, 3, 1));
    // The locally computed EIP-712 digest equals the vault's.
    let mut call = credit_client::abi::selector("exitDigest(uint8,bytes32,uint32,address,uint256)").to_vec();
    for w in [
        credit_client::abi::word_u64(1),
        vo.exit_nullifier,
        credit_client::abi::word_u64(5),
        credit_client::abi::word_addr(&recipient),
        credit_client::abi::word_u64(deadline),
    ] {
        call.extend_from_slice(&w);
    }
    let on_chain = v.rpc.eth_call(&v.address, &call).unwrap();
    assert_eq!(
        on_chain,
        voucher::exit_digest(v.chain_id, &v.address, 1, &vo.exit_nullifier, 5, &recipient, deadline).to_vec()
    );
    // Anyone can submit the voucher; here the funding account does.
    let rc = chain::send_unlocked(&v.rpc, &acc[0], Some(&v.address), 0, &vo.exit_call()).unwrap();
    assert_eq!(v.balance(&recipient).unwrap(), 5 * PRICE);
    assert!(credit_client::rpc::parse_u64(&rc["gasUsed"]).unwrap() > 0);
    // The same exit again is refused by the server, and the vault refuses the voucher twice.
    assert_eq!(srv.ep.exit(&env, exit_body.as_bytes()), Err(Reject::ExitKeyUsed));
    assert!(chain::send_unlocked(&v.rpc, &acc[0], Some(&v.address), 0, &vo.exit_call()).is_err());

    // A's burned slots can no longer be spent, even with a hand-made reservation.
    let forced = Reservation {
        commitment: note_a.clone(),
        slot: 5,
        rate_slot: 3,
        audience: p.audience_element(),
        epoch: p.epoch,
        rate_limit: p.rate_limit,
    };
    let e = ca.prove(&forced, b"after exit").unwrap();
    assert_eq!(spend(&srv.ep, &e, "after exit"), Err(Reject::CreditSlotUsed));

    // B keeps spending; in the next epoch its rate slots start again.
    request(&cb, &srv.ep, &p, "b 3").unwrap();
    assert!(matches!(request(&cb, &srv.ep, &p, "b 4"), Err(credit_client::Error::RateLimited { .. })));
    srv.set_time(t0() + EPOCH_SECONDS);
    let p2 = srv.params();
    assert_eq!(p2.epoch, p.epoch + 1);
    request(&cb, &srv.ep, &p2, "b 4").unwrap();
    assert_eq!(cb.balance().unused_credits, 3);
    let (n, _) = srv.h().settle(100).unwrap();
    assert_eq!(n, 2);

    // Server log: one line per request, no rejected spend except the two expected ones.
    let logs = srv.logs.lock().unwrap().clone();
    assert!(logs.iter().filter(|l| l.contains("route=spend status=200")).count() == 8);
    for d in [dir, da, db] {
        let _ = std::fs::remove_dir_all(d);
    }
}
