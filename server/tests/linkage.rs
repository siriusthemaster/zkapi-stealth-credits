//! Linkage test. Two agents with notes of the same denomination spend over HTTP. Everything the
//! server sees or keeps is collected: the raw request heads (request line and every header), the
//! raw bodies and every JSON field in them, the server log, and the nullifier store file. Checks:
//!
//! 1. none of it contains a deposit address (the stealth address that sent the deposit, the
//!    funding account), the agent's meta-address, the seed, the
//!    one-time stealth key, the note secrets nk and s, the commitment or the credit key K, in hex
//!    or decimal form;
//! 2. no header or field value repeats across two requests of one agent unless it is the same
//!    for both agents (public parameters), so nothing in a request is a stable per-client value;
//! 3. the log contains no peer address or port and no value from any request.
mod harness;

use std::collections::{BTreeMap, BTreeSet};

use credit_client::http::PAD_BUCKET;
use credit_client::Client;
use credit_stark::note::{self, Note};
use harness::*;
use serde_json::Value;
use winterfell::math::StarkField;

/// Every secret or deposit-side value of one agent, as strings to search for.
fn needles(c: &Client, seed: &[u8; 128], deposit: &credit_client::client::DepositReceipt) -> Vec<(String, String)> {
    let mut n = vec![
        ("seed".to_string(), hex::encode(seed)),
        ("seed prefix".into(), hex::encode(&seed[..16])),
        ("meta-address".into(), hex::encode(c.meta_address())),
        ("meta-address prefix".into(), hex::encode(&c.meta_address()[..16])),
        ("stealth address".into(), hex::encode(deposit.stealth_address)),
    ];
    let st = c.snapshot();
    for rec in &st.notes {
        n.push(("stealth key".into(), rec.stealth_key.clone()));
        n.push(("commitment".into(), rec.commitment.clone()));
        let sk: [u8; 32] = hex::decode(&rec.stealth_key).unwrap().try_into().unwrap();
        let nt = Note::from_stealth_key(&sk, rec.credits);
        n.push(("nk".into(), nt.nk.as_int().to_string()));
        n.push(("s".into(), nt.s.as_int().to_string()));
        let cm = nt.commitment(c.domain());
        n.push(("commitment element".into(), cm[0].as_int().to_string()));
        n.push(("commitment element".into(), cm[1].as_int().to_string()));
        let k = note::credit_key(c.domain(), nt.nk);
        n.push(("credit key".into(), k[0].as_int().to_string()));
        n.push(("credit key".into(), k[1].as_int().to_string()));
        n.push(("credit key packed".into(), hex::encode(note::pack(&k))));
    }
    n
}

fn flatten(prefix: &str, v: &Value, out: &mut Vec<(String, String)>) {
    match v {
        Value::Object(m) => m.iter().for_each(|(k, x)| flatten(&format!("{prefix}.{k}"), x, out)),
        Value::Array(a) => a.iter().enumerate().for_each(|(i, x)| flatten(&format!("{prefix}[{i}]"), x, out)),
        Value::String(s) => out.push((prefix.to_string(), s.clone())),
        other => out.push((prefix.to_string(), other.to_string())),
    }
}

/// All (field, value) pairs of one request: request line, headers, JSON leaves.
fn fields(head: &[u8], body: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let text = String::from_utf8(head.to_vec()).unwrap();
    let mut lines = text.split("\r\n");
    out.push(("request-line".into(), lines.next().unwrap().to_string()));
    for l in lines {
        let (k, v) = l.split_once(':').unwrap();
        out.push((format!("header {}", k.trim().to_ascii_lowercase()), v.trim().to_string()));
    }
    let j: Value = serde_json::from_slice(body).unwrap();
    flatten("body", &j, &mut out);
    out
}

#[test]
fn server_sees_no_deposit_link_and_no_stable_identifier() {
    let a = Anvil::start();
    let acc = a.accounts();
    let pk = provider_key();
    let v = deploy_vault_for(&a, &pk.address, CREDITS);
    let ds = tmpdir("link-s");
    let srv = start_server(&a, &v, ds.clone(), Opts { key: Some(pk.secret.clone()), ..Default::default() });
    let (da, db) = (tmpdir("link-a"), tmpdir("link-b"));
    let (sa, sb) = (seed("linkage agent a"), seed("linkage agent b"));
    let ca = Client::open(&sa, &da, v.clone(), 0).unwrap();
    let cb = Client::open(&sb, &db, v.clone(), 0).unwrap();
    let ra = ca.deposit(&acc[0], 1).unwrap();
    let rb = cb.deposit(&acc[0], 1).unwrap();
    ca.sync().unwrap();
    cb.sync().unwrap();
    let p = srv.params();
    srv.seen.lock().unwrap().clear();

    // Four requests each, interleaved; identical API bodies per round, so only the credit
    // machinery can differ between the agents.
    let mut owner = Vec::new();
    for i in 0..4 {
        for (who, c) in [("a", &ca), ("b", &cb)] {
            let body = format!("{{\"prompt\":\"round {i}\"}}");
            request(c, &srv.ep, &p, &body).unwrap();
            owner.push(who);
        }
    }
    let seen = srv.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 8, "one server-visible request per spend, nothing else");
    let logs = srv.logs.lock().unwrap().clone();
    let store = std::fs::read(srv.h().store_path()).unwrap();

    // 1. No deposit-side value or secret anywhere the server can look.
    let mut hay = Vec::new();
    for s in &seen {
        hay.push(String::from_utf8_lossy(&s.head).to_ascii_lowercase());
        hay.push(String::from_utf8_lossy(&s.body).to_ascii_lowercase());
    }
    hay.extend(logs.iter().map(|l| l.to_ascii_lowercase()));
    hay.push(hex::encode(&store));
    let mut all_needles = needles(&ca, &sa, &ra);
    all_needles.extend(needles(&cb, &sb, &rb));
    all_needles.push(("funding account".into(), hex::encode(acc[0])));
    let mut checked = 0;
    for (what, n) in &all_needles {
        let n = n.to_ascii_lowercase();
        assert!(n.len() >= 12, "needle {what} too short to be meaningful");
        for h in &hay {
            assert!(!h.contains(&n), "server-visible data contains {what}");
            checked += 1;
        }
    }
    assert!(checked > 100);

    // 2. No per-client stable value: a value seen in two requests of one agent must also occur in
    //    the other agent's requests.
    let mut per_agent: BTreeMap<&str, Vec<BTreeSet<String>>> = BTreeMap::new();
    let mut names = BTreeSet::new();
    for (s, who) in seen.iter().zip(&owner) {
        let f = fields(&s.head, &s.body);
        names.extend(f.iter().map(|(k, _)| k.clone()));
        per_agent
            .entry(who)
            .or_default()
            .push(f.into_iter().map(|(k, v)| format!("{k}={v}")).collect());
    }
    let union = |w: &str| -> BTreeSet<String> { per_agent[w].iter().flatten().cloned().collect() };
    for (me, other) in [("a", "b"), ("b", "a")] {
        let theirs = union(other);
        let reqs = &per_agent[me];
        for i in 0..reqs.len() {
            for j in i + 1..reqs.len() {
                for kv in reqs[i].intersection(&reqs[j]) {
                    assert!(theirs.contains(kv), "agent {me} repeats {kv} and agent {other} never sends it");
                }
            }
        }
    }
    // What is shared is only public parameters (and the API bodies this test chose to repeat).
    let shared: BTreeSet<String> = union("a")
        .intersection(&union("b"))
        .map(|kv| kv.split('=').next().unwrap().to_string())
        .collect();
    for k in &shared {
        assert!(
            [
                "request-line", "header host", "header content-type", "header content-length", "header connection",
                "body.request", "body.envelope.v", "body.envelope.mode", "body.envelope.root[0]",
                "body.envelope.root[1]", "body.envelope.domain", "body.envelope.credits",
                "body.envelope.rate_limit", "body.envelope.audience", "body.envelope.epoch",
                "body.envelope.request[0]", "body.envelope.request[1]", "body.envelope.credit_key[0]",
                "body.envelope.credit_key[1]", "body.pad",
            ]
            .contains(&k.as_str()),
            "unexpected shared field {k}"
        );
    }
    // Headers are exactly the four fixed ones; the spend key is all zero; bodies are padded.
    let headers: BTreeSet<&String> = names.iter().filter(|k| k.starts_with("header ")).collect();
    assert_eq!(headers.len(), 4, "{headers:?}");
    for s in &seen {
        assert_eq!(s.body.len() % PAD_BUCKET, 0);
        let j: Value = serde_json::from_slice(&s.body).unwrap();
        assert_eq!(j["envelope"]["credit_key"], serde_json::json!(["0", "0"]));
    }

    // 3. The log has one line per request and no peer address, port or request value.
    let spend_lines: Vec<&String> = logs.iter().filter(|l| l.contains("route=spend")).collect();
    assert_eq!(spend_lines.len(), 8);
    for s in &seen {
        let port = s.peer.rsplit_once(':').unwrap().1;
        for l in &logs {
            assert!(!l.contains(&s.peer) && !l.contains("127.0.0.1") && !l.contains(&format!(":{port}")));
        }
        let f = fields(&s.head, &s.body);
        for (k, val) in f {
            if val.len() >= 12 && !k.starts_with("header") && k != "body.pad" {
                assert!(logs.iter().all(|l| !l.contains(&val)), "log contains the value of {k}");
            }
        }
    }
    for d in [ds, da, db] {
        let _ = std::fs::remove_dir_all(d);
    }
}
