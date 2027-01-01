//! Restore from the seed alone on empty local state after more than 2,000 blocks on a local
//! anvil chain, foreign-seed negatives, and the encrypted state file.
mod common;

use common::*;
use credit_client::abi;
use credit_client::chain;
use credit_client::{Client, Error};
use credit_stark::note::{self, Note};
use credit_stark::provider::Reject;
use winterfell::math::StarkField;

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn restore_from_seed_after_2000_blocks_and_foreign_seed() {
    let a = Anvil::start();
    let acc = a.accounts();
    let v = deploy_vault(&a);
    let start = a.head();

    // Agent A and a foreign agent B deposit, with long stretches of empty blocks between.
    let dir_a = tmpdir("a");
    let agent_a = open(&v, "agent-a", &dir_a);
    let dir_b = tmpdir("b");
    let agent_b = open(&v, "agent-b", &dir_b);
    let d1 = agent_a.deposit(&acc[0], 0).unwrap();
    a.mine(1000);
    agent_b.deposit(&acc[2], 0).unwrap();
    a.mine(700);
    let d2 = agent_a.deposit(&acc[0], 1).unwrap();
    agent_b.deposit(&acc[2], 1).unwrap();
    a.mine(400);
    assert_eq!((d1.leaf_index, d2.leaf_index), (0, 0));
    assert_ne!(d1.stealth_address, d2.stealth_address);
    // Deposits are sent by the one-time stealth address, not by the funding account.
    assert_ne!(d1.stealth_address, acc[0]);

    // A spends 3 credits; the provider settles 2 of them on chain.
    let p = params("api.example/v1/chat", 10, 7);
    let mut prov = provider(&v, &p);
    for i in 0..3 {
        agent_a
            .request(&p, format!("request {i}").as_bytes(), |e| {
                prov.accept(format!("request {i}").as_bytes(), &e.public_inputs().unwrap(), &e.proof().unwrap())
            })
            .unwrap();
    }
    let settle: Vec<[u8; 32]> = prov.unsettled.drain(..2).collect();
    chain::send_unlocked(&a.rpc, &acc[1], Some(&v.address), 0, &abi::record_spends_call(&settle)).unwrap();
    a.mine(10);
    assert_eq!(agent_a.balance().unused_credits, 4 + 8 - 3);
    agent_a.sync().unwrap();
    let before = agent_a.snapshot();
    let head = a.head();
    assert!(head - d1.block >= 2000, "only {} blocks between first deposit and restore", head - d1.block);
    println!("first deposit at block {}, restore at head block {head}", d1.block);
    drop(agent_a);

    // Empty local state: restore from the seed alone.
    std::fs::remove_dir_all(&dir_a).unwrap();
    let dir_r = tmpdir("restored");
    let restored = Client::open(&seed("agent-a"), &dir_r, v.clone(), start).unwrap();
    assert_eq!(restored.balance().notes, 0);
    let rep = restored.sync().unwrap();
    assert_eq!(rep.deposits_seen, 4);
    assert_eq!(rep.notes_found, 2);
    assert_eq!(rep.to_block, head);
    let after = restored.snapshot();
    let mut old: Vec<_> = before.notes.iter().map(|n| (&n.commitment, n.leaf_index, n.denomination, &n.stealth_key)).collect();
    let mut new: Vec<_> = after.notes.iter().map(|n| (&n.commitment, n.leaf_index, n.denomination, &n.stealth_key)).collect();
    old.sort();
    new.sort();
    assert_eq!(old, new, "restored notes equal the original notes");
    assert_eq!(after.leaves, before.leaves);
    // Settled slots 0 and 1 are skipped; slot 2 was spent but not settled, so the client cannot
    // know it yet and counts one credit too many until the provider reports it.
    let n0 = after.notes.iter().find(|n| n.denomination == 0).unwrap();
    assert_eq!((n0.next_slot, n0.free_slots.len()), (2, 0));
    assert_eq!(restored.balance().unused_credits, 2 + 8);

    // The restored client spends in the same epoch. Credit slot 2 is refused as used (spent, not
    // settled), then rate slots 0, 1 and 2 of this epoch are refused as used (the rate state was
    // lost with the local state); the client moves on to credit slot 3 and rate slot 3.
    let mut seen = Vec::new();
    restored
        .request(&p, b"after restore", |e| {
            let r = prov.accept(b"after restore", &e.public_inputs().unwrap(), &e.proof().unwrap());
            seen.push(r.clone());
            r
        })
        .unwrap();
    assert_eq!(
        seen,
        vec![
            Err(Reject::CreditSlotUsed),
            Err(Reject::RateSlotUsed),
            Err(Reject::RateSlotUsed),
            Err(Reject::RateSlotUsed),
            Ok(())
        ]
    );
    assert_eq!(restored.balance().unused_credits, 8);

    // Foreign seed: sees every deposit, owns none, cannot spend.
    let dir_c = tmpdir("c");
    let foreign = open(&v, "agent-c-never-deposited", &dir_c);
    let rc = foreign.sync().unwrap();
    assert_eq!((rc.deposits_seen, rc.notes_found), (4, 0));
    assert_eq!(foreign.balance().total_credits, 0);
    assert!(matches!(foreign.reserve(&p), Err(Error::Exhausted)));

    // B restores only its own two notes, none of A's.
    std::fs::remove_dir_all(&dir_b).unwrap();
    let b2 = open(&v, "agent-b", &tmpdir("b2"));
    assert_eq!(b2.sync().unwrap().notes_found, 2);
    let a_commits: Vec<_> = after.notes.iter().map(|n| n.commitment.clone()).collect();
    assert!(b2.snapshot().notes.iter().all(|n| !a_commits.contains(&n.commitment)));

    // A's state file: a foreign seed cannot open it, a flipped byte is detected.
    drop(restored);
    assert!(matches!(Client::open(&seed("agent-c-never-deposited"), &dir_r, v.clone(), 0), Err(Error::Decrypt)));
    assert!(matches!(Client::open(&seed("agent-b"), &dir_r, v.clone(), 0), Err(Error::Decrypt)));
    let path = dir_r.join("state.bin");
    let raw = std::fs::read(&path).unwrap();

    // No plaintext secret on disk: seed, stealth keys, note secrets, field names.
    let s = seed("agent-a");
    assert!(!contains(&raw, &s[..32]) && !contains(&raw, hex::encode(&s[..32]).as_bytes()));
    for n in &after.notes {
        let sk: [u8; 32] = hex::decode(&n.stealth_key).unwrap().try_into().unwrap();
        let nt = Note::from_stealth_key(&sk, n.credits);
        assert!(!contains(&raw, &sk));
        assert!(!contains(&raw, n.stealth_key.as_bytes()));
        assert!(!contains(&raw, nt.nk.as_int().to_string().as_bytes()));
        assert!(!contains(&raw, &nt.nk.as_int().to_be_bytes()));
        assert!(!contains(&raw, n.commitment.as_bytes()));
    }
    for word in ["stealth_key", "commitment", "next_slot", "notes"] {
        assert!(!contains(&raw, word.as_bytes()), "{word} found in state file");
    }
    let mut bad = raw.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    std::fs::write(&path, &bad).unwrap();
    assert!(matches!(Client::open(&seed("agent-a"), &dir_r, v.clone(), 0), Err(Error::Decrypt)));
    std::fs::write(&path, &raw).unwrap();
    let reopened = Client::open(&seed("agent-a"), &dir_r, v.clone(), 0).unwrap();
    assert_eq!(reopened.balance().unused_credits, 8);

    // A note rebuilt from the seed has the same commitment the vault stored.
    for n in &after.notes {
        let sk: [u8; 32] = hex::decode(&n.stealth_key).unwrap().try_into().unwrap();
        let c = note::pack(&Note::from_stealth_key(&sk, n.credits).commitment(reopened.domain()));
        assert_eq!(hex::encode(c), n.commitment);
    }
    for d in [dir_r, dir_c] {
        let _ = std::fs::remove_dir_all(d);
    }
}

#[test]
fn state_of_one_vault_is_not_accepted_for_another() {
    let a = Anvil::start();
    let v1 = deploy_vault(&a);
    let v2 = deploy_vault(&a);
    let dir = tmpdir("two-vaults");
    let c = open(&v1, "agent-a", &dir);
    c.sync().unwrap();
    drop(c);
    // Key and associated data are bound to chain id and vault address.
    assert!(matches!(Client::open(&seed("agent-a"), &dir, v2, 0), Err(Error::Decrypt)));
    let _ = std::fs::remove_dir_all(dir);
}
