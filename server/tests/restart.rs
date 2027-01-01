//! Durability: used nullifiers survive a clean restart, a SIGKILL of the server process and a
//! torn last record; a corrupted record stops the start; two servers cannot share one store.
mod harness;

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use credit_client::http::Endpoint;
use credit_server::{Config, Handle};
use credit_stark::provider::Reject;
use harness::*;

#[test]
fn nullifiers_survive_restart_and_torn_tail() {
    let a = Anvil::start();
    let pk = provider_key();
    let v = deploy_vault_for(&a, &pk.address, CREDITS);
    let dc = tmpdir("restart-c");
    let c = open(&v, "restart", &dc);
    c.deposit(&a.accounts()[0], 1).unwrap();
    let ds = tmpdir("restart-s");
    let mut srv = start_server(&a, &v, ds.clone(), Opts::default());
    let p = srv.params();
    let mut envs = Vec::new();
    for i in 0..3 {
        let b = format!("r {i}");
        envs.push((request(&c, &srv.ep, &p, &b).unwrap(), b));
    }
    // A second server on the same store is refused while the first runs.
    let cfg = Config::new(&a.url, v.address, "api.example/v1/chat", ds.clone());
    assert!(Handle::start(cfg).err().unwrap().contains("in use"));
    srv.stop();

    // Clean restart: every accepted request is a replay now.
    let mut srv = start_server(&a, &v, ds.clone(), Opts::default());
    assert_eq!(srv.h().replay.spends, 3);
    assert_eq!(srv.h().unsettled().len(), 3);
    for (e, b) in &envs {
        assert_eq!(spend(&srv.ep, e, b), Err(Reject::CreditSlotUsed));
    }
    // The rate slots are remembered too: a fresh credit slot on a used rate slot is refused.
    let r = credit_client::Reservation {
        commitment: c.open_notes()[0].clone(),
        slot: 6,
        rate_slot: 0,
        audience: p.audience_element(),
        epoch: p.epoch,
        rate_limit: p.rate_limit,
    };
    let e = c.prove(&r, b"fresh").unwrap();
    assert_eq!(spend(&srv.ep, &e, "fresh"), Err(Reject::RateSlotUsed));
    srv.stop();

    // Torn tail: a crash in the middle of a write leaves a partial record. It is cut off and
    // the complete records before it stay.
    let log = ds.join(credit_server::store::FILE_NAME);
    let good_len = std::fs::metadata(&log).unwrap().len();
    std::fs::OpenOptions::new().append(true).open(&log).unwrap().write_all(&[72, 0, 0, 0, 1, 9, 9, 9]).unwrap();
    let mut srv = start_server(&a, &v, ds.clone(), Opts::default());
    assert_eq!(srv.h().replay.torn_tail_bytes, 8);
    assert_eq!(std::fs::metadata(&log).unwrap().len(), good_len);
    for (e, b) in &envs {
        assert_eq!(spend(&srv.ep, e, b), Err(Reject::CreditSlotUsed));
    }
    request(&c, &srv.ep, &p, "after torn tail").unwrap();
    srv.stop();

    // A corrupted complete record that is not the last one stops the start (44-byte header,
    // then the first record: 9-byte head, payload).
    let mut bytes = std::fs::read(&log).unwrap();
    bytes[44 + 9 + 20] ^= 0xff;
    std::fs::write(&log, &bytes).unwrap();
    let cfg = Config::new(&a.url, v.address, "api.example/v1/chat", ds.clone());
    assert!(Handle::start(cfg).err().unwrap().contains("corrupt"));
    for d in [dc, ds] {
        let _ = std::fs::remove_dir_all(d);
    }
}

fn spawn_server(url: &str, vault: &[u8; 20], store: &std::path::Path) -> (std::process::Child, Endpoint) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_zkcredit-server"))
        .args([
            "--rpc", url,
            "--vault", &format!("0x{}", hex::encode(vault)),
            "--audience", "api.example/v1/chat",
            "--store", store.to_str().unwrap(),
            "--listen", "127.0.0.1:0",
            "--rate-limit", "4",
            "--epoch-seconds", "86400",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let url = line.trim().strip_prefix("listening on ").unwrap().to_string();
    (child, Endpoint::new(&url).unwrap())
}

#[test]
fn nullifiers_survive_sigkill_of_server_process() {
    let a = Anvil::start();
    let pk = provider_key();
    let v = deploy_vault_for(&a, &pk.address, CREDITS);
    let dc = tmpdir("kill-c");
    let c = open(&v, "kill", &dc);
    c.deposit(&a.accounts()[0], 1).unwrap();
    let ds = tmpdir("kill-s");
    let (mut child, ep) = spawn_server(&a.url, &v.address, &ds);
    let p = ep.params().unwrap();
    let mut envs = Vec::new();
    for i in 0..3 {
        let b = format!("k {i}");
        envs.push((request(&c, &ep, &p, &b).unwrap(), b));
    }
    // SIGKILL: no shutdown code runs. Each answer was sent only after its record was synced.
    child.kill().unwrap();
    child.wait().unwrap();
    let (mut child, ep) = spawn_server(&a.url, &v.address, &ds);
    for (e, b) in &envs {
        assert_eq!(spend(&ep, e, b), Err(Reject::CreditSlotUsed));
    }
    request(&c, &ep, &ep.params().unwrap(), "after kill").unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    for d in [dc, ds] {
        let _ = std::fs::remove_dir_all(d);
    }
}
