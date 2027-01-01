//! zkcredit-e2e-bench: reproducible end-to-end benchmark on a throwaway local anvil node.
//!
//! ```text
//! zkcredit-e2e-bench [POOL=256] [PROVE_SAMPLES=50]
//! ```
//!
//! Reports: gas of deposits (sent from the stealth address), settlement and exit (withdrawal);
//! client proving latency; server STARK verification latency and whole-request latency (median
//! and p95); throughput and latency at concurrency 1, 2, 4, 8, 16 and 32 over HTTP; a replay
//! storm. Each concurrency level replays the same pool of valid envelopes against a fresh
//! server store on the same chain. Keys are fresh random test keys; nothing leaves the machine.

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use credit_client::chain::{self, Vault};
use credit_client::client::new_seed;
use credit_client::http::Endpoint;
use credit_client::rpc::{self, Rpc};
use credit_client::{abi, Client, Envelope};
use credit_server::voucher::{self, Voucher};
use credit_server::{Clock, Config, Handle, LogSink};
use k256::ecdsa::SigningKey;
use serde_json::json;
use zeroize::Zeroizing;

const PRICE: u128 = 1_000_000_000_000;
const CREDITS: [u32; 3] = [100, 1000, 10000];
const EPOCH_SECONDS: u64 = 86_400;
const RATE_LIMIT: u32 = 4096;
const LEVELS: [usize; 6] = [1, 2, 4, 8, 16, 32];

struct Anvil(Child);
impl Drop for Anvil {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

fn bytecode() -> Vec<u8> {
    let art = repo_root().join("contracts/out/CreditVault.sol/CreditVault.json");
    if !art.exists() {
        assert!(Command::new("forge").arg("build").current_dir(repo_root()).status().unwrap().success());
    }
    let j: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(art).unwrap()).unwrap();
    rpc::unhex(j["bytecode"]["object"].as_str().unwrap()).unwrap()
}

fn pct(v: &mut [f64], p: f64) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    if v.is_empty() {
        return f64::NAN;
    }
    let i = ((v.len() as f64 - 1.0) * p).round() as usize;
    v[i]
}

fn ms(us: &[u32]) -> Vec<f64> {
    us.iter().map(|&u| u as f64 / 1000.0).collect()
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn tmp(label: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("zkcredit-bench-{label}-{}-{}", std::process::id(), free_port()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

struct Env {
    url: String,
    vault: Vault,
    key: Zeroizing<[u8; 32]>,
    clock: Arc<AtomicU64>,
}

fn server(e: &Env, dir: PathBuf) -> Handle {
    let mut cfg = Config::new(&e.url, e.vault.address, "api.bench/v1/chat", dir);
    cfg.rate_limit = RATE_LIMIT;
    cfg.epoch_seconds = EPOCH_SECONDS;
    cfg.clock = Clock::Manual(e.clock.clone());
    cfg.provider_key = Some(e.key.clone());
    cfg.log = LogSink::Off;
    cfg.threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(8).max(8);
    Handle::start(cfg).unwrap()
}

/// Sends every (envelope, body) once with `c` client threads. Returns (wall seconds, client
/// latencies in ms, accepted count).
fn drive(ep: &Endpoint, pool: &[(Envelope, String)], c: usize) -> (f64, Vec<f64>, usize) {
    let next = AtomicUsize::new(0);
    let lat = Mutex::new(Vec::with_capacity(pool.len()));
    let ok = AtomicUsize::new(0);
    let t = Instant::now();
    std::thread::scope(|s| {
        for _ in 0..c {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                if i >= pool.len() {
                    break;
                }
                let (e, b) = &pool[i];
                let t1 = Instant::now();
                let r = ep.spend(e, b.as_bytes());
                lat.lock().unwrap().push(t1.elapsed().as_secs_f64() * 1000.0);
                if r.is_ok() {
                    ok.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });
    (t.elapsed().as_secs_f64(), lat.into_inner().unwrap(), ok.load(Ordering::SeqCst))
}

fn main() {
    let args: Vec<usize> = std::env::args().skip(1).map(|a| a.parse().expect("numbers")).collect();
    let pool_n = *args.first().unwrap_or(&256);
    let samples = (*args.get(1).unwrap_or(&50)).min(pool_n);

    let port = free_port();
    let _anvil = Anvil(
        Command::new("anvil")
            .args(["--port", &port.to_string(), "--chain-id", "31337", "--silent"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("anvil (Foundry) must be installed"),
    );
    let url = format!("http://127.0.0.1:{port}");
    let rpc = Rpc::new(&url).unwrap();
    for _ in 0..200 {
        if rpc.chain_id().is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    let acc: Vec<[u8; 20]> = rpc
        .call("eth_accounts", json!([]))
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|a| rpc::addr(a.as_str().unwrap()).unwrap())
        .collect();
    let key = loop {
        let mut s = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(s.as_mut()).unwrap();
        if SigningKey::from_slice(&s[..]).is_ok() {
            break s;
        }
    };
    let provider = voucher::address_of(&SigningKey::from_slice(&key[..]).unwrap());
    let mut code = bytecode();
    code.extend(abi::vault_constructor(&[0; 20], &provider, PRICE, CREDITS));
    let vaddr = chain::deploy_unlocked(&rpc, &acc[0], &code).unwrap();
    chain::send_unlocked(&rpc, &acc[0], Some(&provider), 10u128.pow(18), &[]).unwrap();
    let vault = Vault::new(rpc.clone(), vaddr).unwrap();
    println!("setup: local anvil chain 31337, ETH vault, denominations {CREDITS:?}, price {PRICE} wei per credit");
    println!("setup: pool {pool_n} envelopes, {samples} proving samples, server threads {}", std::thread::available_parallelism().map(|n| n.get()).unwrap_or(8).max(8));

    // Two agents, deposits through stealth payments.
    let (da, db) = (tmp("agent-a"), tmp("agent-b"));
    let ca = Client::open(&new_seed().unwrap(), &da, vault.clone(), 0).unwrap();
    let cb = Client::open(&new_seed().unwrap(), &db, vault.clone(), 0).unwrap();
    println!("\n== gas (receipt gasUsed, full transaction, local anvil) ==");
    let plan: [(&Client, u8, &str); 5] = [
        (&ca, 1, "deposit 1000 credits, leaf 0 (agent A)"),
        (&cb, 1, "deposit 1000 credits, leaf 1 (agent B)"),
        (&ca, 1, "deposit 1000 credits, leaf 2 (agent A)"),
        (&cb, 1, "deposit 1000 credits, leaf 3 (agent B)"),
        (&cb, 0, "deposit 100 credits, leaf 0 (agent B)"),
    ];
    for (c, den, what) in plan {
        let r = c.deposit(&acc[0], den).unwrap();
        println!("gas {what}: {}", r.gas_used);
    }
    ca.sync().unwrap();
    cb.sync().unwrap();

    let clock = Arc::new(AtomicU64::new(now()));
    let env = Env { url: url.clone(), vault: vault.clone(), key, clock };
    let probe_dir = tmp("probe");
    let probe = server(&env, probe_dir.clone());
    let ep = Endpoint::new(&probe.url()).unwrap();
    let p = ep.params().unwrap();

    // Client proving latency, one proof at a time.
    println!("\n== client proving (reserve + witness + STARK prove, one thread) ==");
    let mut pool: Vec<(Envelope, String)> = Vec::new();
    let mut prove_ms = Vec::new();
    for i in 0..samples {
        let body = format!("{{\"prompt\":\"bench {i}\"}}");
        let t = Instant::now();
        let r = ca.reserve(&p).unwrap();
        let e = ca.prove(&r, body.as_bytes()).unwrap();
        prove_ms.push(t.elapsed().as_secs_f64() * 1000.0);
        pool.push((e, body));
    }
    let sizes: Vec<usize> = pool.iter().map(|(e, _)| e.proof_len()).collect();
    println!(
        "proving ms: n={} median {:.1} p95 {:.1} min {:.1} max {:.1}",
        prove_ms.len(),
        pct(&mut prove_ms.clone(), 0.5),
        pct(&mut prove_ms.clone(), 0.95),
        pct(&mut prove_ms.clone(), 0.0),
        pct(&mut prove_ms, 1.0)
    );
    println!(
        "proof bytes: min {} max {}; padded HTTP body bytes: {}",
        sizes.iter().min().unwrap(),
        sizes.iter().max().unwrap(),
        credit_client::http::request_body(&pool[0].0, pool[0].1.as_bytes()).unwrap().len()
    );
    // The rest of the pool, proved on 8 threads by both agents.
    let t = Instant::now();
    let rest: Vec<(Envelope, String)> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..8)
            .map(|w| {
                let c = if w % 2 == 0 { &ca } else { &cb };
                let p = &p;
                let n = (pool_n - samples).div_ceil(8);
                s.spawn(move || {
                    (0..n)
                        .map(|i| {
                            let body = format!("{{\"prompt\":\"bench w{w} {i}\"}}");
                            let r = c.reserve(p).unwrap();
                            (c.prove(&r, body.as_bytes()).unwrap(), body)
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
    });
    let wall = t.elapsed().as_secs_f64();
    println!("parallel proving: {} proofs on 8 threads in {:.2} s ({:.1} proofs/s)", rest.len(), wall, rest.len() as f64 / wall);
    pool.extend(rest);
    pool.truncate(pool_n);
    probe.shutdown();
    let _ = std::fs::remove_dir_all(&probe_dir);

    // Throughput and latency per concurrency level, fresh store each time.
    println!("\n== server over HTTP, {} valid spends per level, fresh store per level ==", pool.len());
    println!("| concurrency | accepted | wall s | req/s | client ms p50 | client ms p95 | verify ms p50 | verify ms p95 | claim ms p50 | claim ms p95 | handler ms p50 | handler ms p95 |");
    println!("|---|---|---|---|---|---|---|---|---|---|---|---|");
    let mut last: Option<(Handle, PathBuf)> = None;
    for c in LEVELS {
        if let Some((h, d)) = last.take() {
            h.shutdown();
            let _ = std::fs::remove_dir_all(d);
        }
        let dir = tmp(&format!("level-{c}"));
        let h = server(&env, dir.clone());
        let ep = Endpoint::new(&h.url()).unwrap();
        let (wall, mut lat, ok) = drive(&ep, &pool, c);
        assert_eq!(ok, pool.len(), "every valid spend accepted at concurrency {c}");
        let (mut vu, mut cu, mut hu) = {
            let st = h.stats();
            (ms(&st.verify_us), ms(&st.claim_us), ms(&st.handle_us))
        };
        println!(
            "| {c} | {ok} | {wall:.2} | {:.0} | {:.2} | {:.2} | {:.2} | {:.2} | {:.2} | {:.2} | {:.2} | {:.2} |",
            ok as f64 / wall,
            pct(&mut lat.clone(), 0.5),
            pct(&mut lat, 0.95),
            pct(&mut vu.clone(), 0.5),
            pct(&mut vu, 0.95),
            pct(&mut cu.clone(), 0.5),
            pct(&mut cu, 0.95),
            pct(&mut hu.clone(), 0.5),
            pct(&mut hu, 0.95)
        );
        last = Some((h, dir));
    }

    // Replay storm: every envelope twice, 16 client threads, fresh store.
    let (h, d) = last.take().unwrap();
    let dir = tmp("replay");
    let hr = server(&env, dir.clone());
    let epr = Endpoint::new(&hr.url()).unwrap();
    let doubled: Vec<(Envelope, String)> = pool.iter().flat_map(|x| [x.clone(), x.clone()]).collect();
    let (wall, _, ok) = drive(&epr, &doubled, 16);
    let rejected = hr.stats().rejected;
    println!("\nreplay storm: {} requests (each valid spend twice), 16 threads, {wall:.2} s: accepted {ok}, rejected {rejected}", doubled.len());
    assert_eq!(ok, pool.len());
    hr.shutdown();
    let _ = std::fs::remove_dir_all(dir);

    // Settlement and exit on the server of the last level.
    println!("\n== settlement and exit gas (receipt gasUsed) ==");
    let (n1, g1) = h.settle(1).unwrap();
    println!("gas recordSpends with {n1} nullifier: {g1}");
    let (n2, g2) = h.settle(100).unwrap();
    println!("gas recordSpends with {n2} nullifiers: {g2} ({:.0} per nullifier)", g2 as f64 / n2 as f64);
    let ep = Endpoint::new(&h.url()).unwrap();
    for (label, c, recipient) in [("agent A, recipient is a new account", &ca, [0xa1u8; 20]), ("agent B, recipient already funded", &cb, acc[2])] {
        let deadline = now() + 3600;
        let body = json!({"recipient": format!("0x{}", hex::encode(recipient)), "deadline": deadline}).to_string();
        let note = c.open_notes().remove(0);
        let t = Instant::now();
        let e = c.prove_exit(&note, RATE_LIMIT, body.as_bytes()).unwrap();
        let prove = t.elapsed().as_secs_f64() * 1000.0;
        let t = Instant::now();
        let vo = Voucher::from_json(&ep.exit(&e, body.as_bytes()).unwrap()).unwrap();
        let srv_ms = t.elapsed().as_secs_f64() * 1000.0;
        let before = vault.balance(&recipient).unwrap();
        let rc = chain::send_unlocked(&rpc, &acc[0], Some(&vault.address), 0, &vo.exit_call()).unwrap();
        assert_eq!(vault.balance(&recipient).unwrap() - before, vo.refund_credits as u128 * PRICE);
        println!(
            "gas exit ({label}): {} (refund {} of {} credits; exit proof {:.1} ms, server exit request {:.1} ms)",
            rpc::parse_u64(&rc["gasUsed"]).unwrap(),
            vo.refund_credits,
            vo.refund_credits + vo.used_credits,
            prove,
            srv_ms
        );
    }
    h.shutdown();
    let _ = std::fs::remove_dir_all(d);
    for d in [da, db] {
        let _ = std::fs::remove_dir_all(d);
    }
}
