//! Configuration and failure paths: a provider key the vault does not accept, a store reused for
//! another vault, a chain read that fails during a root refresh, an exit that races an
//! outstanding reservation, and an API request body that is not UTF-8.
mod harness;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use credit_client::http::Endpoint;
use credit_server::{Clock, Config, Handle, LogSink};
use credit_stark::provider::Reject;
use harness::*;

#[test]
fn provider_key_that_the_vault_does_not_accept_is_refused_at_start() {
    let a = Anvil::start();
    let real = provider_key();
    let v = deploy_vault_for(&a, &real.address, CREDITS);
    let ds = tmpdir("wrongkey-s");
    let other = provider_key();
    let mut cfg = Config::new(&a.url, v.address, "api.example/v1/chat", ds.clone());
    cfg.provider_key = Some(other.secret.clone());
    cfg.log = LogSink::Off;
    let err = Handle::start(cfg).err().unwrap();
    assert!(err.contains("does not match the vault's provider"), "{err}");
    // The right key starts.
    let mut cfg = Config::new(&a.url, v.address, "api.example/v1/chat", ds.clone());
    cfg.provider_key = Some(real.secret.clone());
    cfg.log = LogSink::Off;
    Handle::start(cfg).unwrap().shutdown();
    let _ = std::fs::remove_dir_all(ds);
}

#[test]
fn store_of_another_vault_is_refused() {
    let a = Anvil::start();
    let pk = provider_key();
    let v1 = deploy_vault_for(&a, &pk.address, CREDITS);
    let v2 = deploy_vault_for(&a, &pk.address, CREDITS);
    let dc = tmpdir("reuse-c");
    let c = open(&v1, "store reuse", &dc);
    c.deposit(&a.accounts()[0], 1).unwrap();
    let ds = tmpdir("reuse-s");
    let mut srv = start_server(&a, &v1, ds.clone(), Opts { key: Some(pk.secret.clone()), ..Default::default() });
    request(&c, &srv.ep, &srv.params(), "v1 spend").unwrap();
    srv.stop();
    // Same provider, same directory, other vault: the unsettled spend of v1 must never be settled
    // on v2, so the server does not start.
    let mut cfg = Config::new(&a.url, v2.address, "api.example/v1/chat", ds.clone());
    cfg.provider_key = Some(pk.secret.clone());
    cfg.log = LogSink::Off;
    let err = Handle::start(cfg).err().unwrap();
    assert!(err.contains("another chain or vault"), "{err}");
    // The original vault still opens it, with the spend.
    let srv = start_server(&a, &v1, ds.clone(), Opts::default());
    assert_eq!(srv.h().unsettled().len(), 1);
    for d in [dc, ds] {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// JSON-RPC proxy in front of anvil that answers every `eth_call` with an error while `fail` is
/// set (log reads and the block number still work).
fn rpc_proxy(upstream: &str, fail: Arc<AtomicBool>) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let up = upstream.strip_prefix("http://").unwrap().to_string();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { break };
            let up = up.clone();
            let fail = fail.clone();
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 8192];
                let (head_end, len) = loop {
                    let n = s.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap()))
                            .unwrap_or(0);
                        break (i + 4, len);
                    }
                };
                while buf.len() < head_end + len {
                    let n = s.read(&mut chunk).unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let body = &buf[head_end..head_end + len];
                if fail.load(Ordering::SeqCst) && String::from_utf8_lossy(body).contains("\"eth_call\"") {
                    let b = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"injected"}}"#;
                    let _ = write!(
                        s,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                        b.len()
                    );
                    return;
                }
                let mut u = TcpStream::connect(&up).unwrap();
                u.write_all(&buf).unwrap();
                let mut out = Vec::new();
                let _ = u.read_to_end(&mut out);
                let _ = s.write_all(&out);
            });
        }
    });
    url
}

#[test]
fn failed_root_refresh_publishes_nothing_and_recovers() {
    let a = Anvil::start();
    let pk = provider_key();
    let v = deploy_vault_for(&a, &pk.address, CREDITS);
    let fail = Arc::new(AtomicBool::new(false));
    let proxy = rpc_proxy(&a.url, fail.clone());
    let ds = tmpdir("refresh-s");
    let mut cfg = Config::new(&proxy, v.address, "api.example/v1/chat", ds.clone());
    cfg.epoch_seconds = EPOCH_SECONDS;
    cfg.clock = Clock::Manual(Arc::new(std::sync::atomic::AtomicU64::new(t0())));
    cfg.log = LogSink::Off;
    cfg.threads = 4;
    let h = Handle::start(cfg).unwrap();
    let ep = Endpoint::new(&h.url()).unwrap();

    // A deposit after the start: its root is unknown to the server.
    let dc = tmpdir("refresh-c");
    let c = open(&v, "refresh fault", &dc);
    c.deposit(&a.accounts()[0], 1).unwrap();
    c.sync().unwrap();
    let p = ep.params().unwrap();
    let r = c.reserve(&p).unwrap();
    let env = c.prove(&r, b"new root").unwrap();

    // The vault views at the log block fail: the refresh must not publish the new root.
    fail.store(true, Ordering::SeqCst);
    for _ in 0..2 {
        let res = spend(&ep, &env, "new root");
        assert!(matches!(res, Err(Reject::Unavailable(_))), "{res:?}");
        assert!(h.refresh().is_err());
    }
    assert_eq!(h.counts().0, 0, "nothing consumed");
    // Once the node answers again, the next refresh starts from the same block and succeeds.
    fail.store(false, Ordering::SeqCst);
    assert_eq!(spend(&ep, &env, "new root"), Ok(()));
    assert_eq!(h.counts().0, 1);
    h.shutdown();
    for d in [dc, ds] {
        let _ = std::fs::remove_dir_all(d);
    }
}

#[test]
fn exit_is_not_reopened_by_an_outstanding_reservation() {
    let a = Anvil::start();
    let pk = provider_key();
    let v = deploy_vault_for(&a, &pk.address, CREDITS);
    let dc = tmpdir("close-c");
    let c = open(&v, "exit closure", &dc);
    c.deposit(&a.accounts()[0], 1).unwrap();
    let ds = tmpdir("close-s");
    let srv = start_server(&a, &v, ds.clone(), Opts { key: Some(pk.secret.clone()), ..Default::default() });
    let p = srv.params();
    let note = c.open_notes()[0].clone();
    // A spend is reserved (and proved) but not yet answered when the exit starts.
    let pending = c.reserve(&p).unwrap();
    let env = c.prove(&pending, b"in flight").unwrap();
    let body = serde_json::json!({"recipient": format!("0x{}", hex::encode([0x77u8; 20])), "deadline": t0() + 3600}).to_string();
    let exit = c.prove_exit(&note, p.rate_limit, body.as_bytes()).unwrap();
    assert_eq!(c.balance().unused_credits, 0);
    // Giving the pending slots back must not reopen the note.
    c.release(&pending, true, true).unwrap();
    assert_eq!(c.balance().unused_credits, 0);
    assert!(c.open_notes().is_empty());
    assert!(matches!(c.reserve(&p), Err(credit_client::Error::Exhausted)));
    // Closed state is persisted: a reopened client agrees.
    drop(c);
    let c = open(&v, "exit closure", &dc);
    assert_eq!(c.balance().unused_credits, 0);
    assert!(c.prove_exit(&note, p.rate_limit, body.as_bytes()).is_err(), "second exit refused locally");
    // The server burns the rest; the late spend is then refused.
    let vo = srv.ep.exit(&exit, body.as_bytes()).unwrap();
    assert_eq!(vo["refund_credits"], serde_json::json!(8));
    assert_eq!(spend(&srv.ep, &env, "in flight"), Err(Reject::CreditSlotUsed));
    for d in [dc, ds] {
        let _ = std::fs::remove_dir_all(d);
    }
}

#[test]
fn non_utf8_request_body_is_refused_before_sending() {
    let a = Anvil::start();
    let pk = provider_key();
    let v = deploy_vault_for(&a, &pk.address, CREDITS);
    let dc = tmpdir("utf8-c");
    let c = open(&v, "utf8", &dc);
    c.deposit(&a.accounts()[0], 1).unwrap();
    let ds = tmpdir("utf8-s");
    let srv = start_server(&a, &v, ds.clone(), Opts::default());
    let p = srv.params();
    srv.seen.lock().unwrap().clear();
    let raw = [b'{', 0xff, 0xfe, b'}'];
    let r = c.reserve(&p).unwrap();
    let env = c.prove(&r, &raw).unwrap();
    assert!(credit_client::http::request_body(&env, &raw).is_err());
    let res = srv.ep.spend(&env, &raw);
    assert!(matches!(res, Err(Reject::Unavailable(ref d)) if d.contains("UTF-8")), "{res:?}");
    assert!(srv.seen.lock().unwrap().is_empty(), "nothing reached the server");
    assert_eq!(srv.h().counts().0, 0);
    for d in [dc, ds] {
        let _ = std::fs::remove_dir_all(d);
    }
}

#[test]
fn concurrent_requests_sharing_a_failed_refresh_all_get_unavailable() {
    let a = Anvil::start();
    let pk = provider_key();
    let v = deploy_vault_for(&a, &pk.address, CREDITS);
    let fail = Arc::new(AtomicBool::new(false));
    let proxy = rpc_proxy(&a.url, fail.clone());
    let ds = tmpdir("shared-refresh-s");
    let mut cfg = Config::new(&proxy, v.address, "api.example/v1/chat", ds.clone());
    cfg.epoch_seconds = EPOCH_SECONDS;
    cfg.clock = Clock::Manual(Arc::new(std::sync::atomic::AtomicU64::new(t0())));
    cfg.log = LogSink::Off;
    cfg.threads = 16;
    let h = Handle::start(cfg).unwrap();
    let ep = Endpoint::new(&h.url()).unwrap();
    let dc = tmpdir("shared-refresh-c");
    let c = open(&v, "shared refresh fault", &dc);
    c.deposit(&a.accounts()[0], 1).unwrap();
    c.sync().unwrap();
    let p = ep.params().unwrap();
    let envs: Vec<_> = (0..4)
        .map(|i| {
            let body = format!("shared {i}");
            let r = c.reserve(&p).unwrap();
            (c.prove(&r, body.as_bytes()).unwrap(), body)
        })
        .collect();
    fail.store(true, Ordering::SeqCst);
    for round in 0..3 {
        // Every envelope twice, released together: they share refreshes that fail.
        let barrier = std::sync::Barrier::new(2 * envs.len());
        let res: Vec<_> = std::thread::scope(|s| {
            let hs: Vec<_> = envs
                .iter()
                .chain(envs.iter())
                .map(|(e, b)| {
                    let (ep, barrier) = (&ep, &barrier);
                    s.spawn(move || {
                        barrier.wait();
                        spend(ep, e, b)
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        for r in &res {
            assert!(matches!(r, Err(Reject::Unavailable(_))), "round {round}: {r:?}");
        }
    }
    assert_eq!(h.counts().0, 0, "nothing consumed");
    fail.store(false, Ordering::SeqCst);
    for (e, b) in &envs {
        assert_eq!(spend(&ep, e, b), Ok(()));
    }
    h.shutdown();
    for d in [dc, ds] {
        let _ = std::fs::remove_dir_all(d);
    }
}

fn exit_body(deadline: u64) -> String {
    serde_json::json!({"recipient": format!("0x{}", hex::encode([0x66u8; 20])), "deadline": deadline}).to_string()
}

#[test]
fn exit_deadline_too_close_is_refused_before_anything_is_burned() {
    let a = Anvil::start();
    let pk = provider_key();
    let v = deploy_vault_for(&a, &pk.address, CREDITS);
    let ds = tmpdir("deadline-s");
    let srv = start_server(&a, &v, ds.clone(), Opts { key: Some(pk.secret.clone()), ..Default::default() });
    let dc = tmpdir("deadline-c0");
    let c = open(&v, "exit deadline", &dc);
    c.deposit(&a.accounts()[0], 1).unwrap();
    let rate_limit = srv.params().rate_limit;
    let chain_now = || {
        let b = a.rpc.call("eth_getBlockByNumber", serde_json::json!(["latest", false])).unwrap();
        credit_client::rpc::parse_u64(&b["timestamp"]).unwrap()
    };
    let mut dirs = vec![dc, ds];
    // Each attempt is proved by a fresh client on the same seed (an exit closes the note locally).
    let mut attempt = |deadline: u64| {
        let d = tmpdir("deadline-c");
        let c = open(&v, "exit deadline", &d);
        c.sync().unwrap();
        let note = c.open_notes()[0].clone();
        let body = exit_body(deadline);
        let env = c.prove_exit(&note, rate_limit, body.as_bytes()).unwrap();
        dirs.push(d);
        srv.ep.exit(&env, body.as_bytes())
    };
    let refused = |r: Result<serde_json::Value, Reject>| {
        assert!(matches!(r, Err(Reject::Unavailable(ref d)) if d.contains("deadline")), "{r:?}");
    };
    let now = t0().max(chain_now());
    // One second ahead, and just under the margin: refused, nothing burned.
    refused(attempt(now + 1));
    refused(attempt(now + credit_server::server::MIN_EXIT_MARGIN - 10));
    refused(attempt(now + credit_server::server::MAX_EXIT_DEADLINE + 1000));
    // The server clock far behind the chain: the block timestamp still decides.
    srv.set_time(t0() - 100_000);
    refused(attempt(t0() - 100_000 + 3600));
    srv.set_time(t0());
    assert_eq!(srv.h().counts(), (0, 0, 0), "no exit recorded, no slot burned");
    // A deadline with enough margin is accepted, and the voucher pays on chain.
    let deadline = chain_now().max(t0()) + 3600;
    let vo = credit_server::voucher::Voucher::from_json(&attempt(deadline).unwrap()).unwrap();
    assert_eq!(vo.refund_credits, 8);
    credit_client::chain::send_unlocked(&a.rpc, &a.accounts()[0], Some(&v.address), 0, &vo.exit_call()).unwrap();
    assert_eq!(v.balance(&[0x66; 20]).unwrap(), 8 * PRICE);
    for d in dirs {
        let _ = std::fs::remove_dir_all(d);
    }
}

#[test]
fn failed_save_of_the_exit_state_leaves_the_note_open() {
    use std::os::unix::fs::PermissionsExt;
    let a = Anvil::start();
    let pk = provider_key();
    let v = deploy_vault_for(&a, &pk.address, CREDITS);
    let dc = tmpdir("exit-save-c");
    let c = open(&v, "exit save fault", &dc);
    c.deposit(&a.accounts()[0], 1).unwrap();
    let note = c.open_notes()[0].clone();
    let body = exit_body(t0() + 3600);
    // The state directory cannot be written: the close cannot be persisted.
    std::fs::set_permissions(&dc, std::fs::Permissions::from_mode(0o500)).unwrap();
    let res = c.prove_exit(&note, 4, body.as_bytes());
    std::fs::set_permissions(&dc, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(res.is_err(), "save must fail in a read-only directory");
    // Nothing was proved, the note is still open in memory and can be used and exited.
    assert_eq!(c.balance().unused_credits, 8);
    assert_eq!(c.open_notes(), vec![note.clone()]);
    c.prove_exit(&note, 4, body.as_bytes()).unwrap();
    assert_eq!(c.balance().unused_credits, 0);
    // A reopened client sees the later, successful close.
    drop(c);
    let c = open(&v, "exit save fault", &dc);
    assert_eq!(c.balance().unused_credits, 0);
    let _ = std::fs::remove_dir_all(dc);
}

#[test]
fn rate_limit_outside_the_proof_range_is_refused_at_start() {
    let a = Anvil::start();
    let pk = provider_key();
    let v = deploy_vault_for(&a, &pk.address, CREDITS);
    for (limit, ok) in [(0u32, false), (65_537, false), (u32::MAX, false), (1, true), (65_536, true)] {
        let ds = tmpdir("ratelimit-s");
        let mut cfg = Config::new(&a.url, v.address, "api.example/v1/chat", ds.clone());
        cfg.rate_limit = limit;
        cfg.log = LogSink::Off;
        match Handle::start(cfg) {
            Ok(h) => {
                assert!(ok, "rate limit {limit} must be refused");
                h.shutdown();
            }
            Err(e) => {
                assert!(!ok, "rate limit {limit} must start: {e}");
                assert!(e.contains("rate limit"), "{e}");
            }
        }
        let _ = std::fs::remove_dir_all(ds);
    }
}
