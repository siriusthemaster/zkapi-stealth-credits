//! HTTP verifier service. Plain HTTP/1.1 on std threads, one request per connection.
//!
//! Per spend request: parse the envelope, check mode, domain, rate limit, audience, current
//! epoch, request binding and tree root, reject used nullifiers early, verify the STARK, then
//! claim both nullifiers atomically and durably (see `store`), and only then run the API call and
//! answer. Rejections never consume anything.
//!
//! Logging: one line per request with route, status, rejection code, denomination size and
//! timings. It never contains the peer address, a header value, a nullifier, a root, a request
//! body or any other value that could repeat across requests of one client.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use credit_client::chain::Vault;
use credit_client::http::reject_code;
use credit_client::rpc::Rpc;
use credit_client::{abi, Envelope, Error};
use credit_stark::air::{Mode, PublicInputs};
use credit_stark::note::{self, F};
use credit_stark::prover;
use credit_stark::provider::{audience_element, request_digest, Reject};
use k256::ecdsa::SigningKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use winterfell::math::StarkField;
use winterfell::Proof;
use zeroize::Zeroizing;

use crate::roots::Roots;
use crate::store::{Replay, Store};
use crate::voucher::{self, Voucher};

pub const MAX_HEAD: usize = 16 << 10;
pub const MAX_BODY: usize = 1 << 20;
/// Longest exit voucher validity the provider signs.
pub const MAX_EXIT_DEADLINE: u64 = 7 * 24 * 3600;
/// Shortest exit voucher validity the provider signs, counted from the later of the server clock
/// and the latest block timestamp. The exit is burned before the voucher is returned, so a
/// voucher that expires before it can be submitted would lose the refund for good.
pub const MIN_EXIT_MARGIN: u64 = 600;
/// Largest rate limit the proof can enforce (`rate_slot` is range checked in `RANGE_BITS` bits).
pub const MAX_RATE_LIMIT: u32 = 1 << credit_stark::air::RANGE_BITS;

/// Source of unix time in seconds. `Manual` lets tests move the epoch.
#[derive(Clone)]
pub enum Clock {
    System,
    Manual(Arc<AtomicU64>),
}

impl Clock {
    pub fn now(&self) -> u64 {
        match self {
            Clock::System => SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
            Clock::Manual(t) => t.load(Ordering::SeqCst),
        }
    }
}

#[derive(Clone)]
pub enum LogSink {
    Stderr,
    Memory(Arc<Mutex<Vec<String>>>),
    Off,
}

/// Everything the server saw of one request (tests use it to check for linkable fields).
#[derive(Clone, Debug)]
pub struct Seen {
    pub peer: String,
    pub head: Vec<u8>,
    pub body: Vec<u8>,
}

pub struct Config {
    pub rpc_url: String,
    pub vault: [u8; 20],
    pub start_block: u64,
    pub audience: String,
    pub rate_limit: u32,
    pub epoch_seconds: u64,
    pub clock: Clock,
    pub store_dir: PathBuf,
    pub listen: String,
    pub threads: usize,
    /// Signs exit vouchers and settlement transactions. Without it, exits are refused.
    pub provider_key: Option<Zeroizing<[u8; 32]>>,
    pub log: LogSink,
    /// Test hook: records every request exactly as received.
    pub capture: Option<Arc<Mutex<Vec<Seen>>>>,
    /// Background chain poll interval; 0 polls only on demand (unknown root).
    pub poll_ms: u64,
}

impl Config {
    pub fn new(rpc_url: &str, vault: [u8; 20], audience: &str, store_dir: PathBuf) -> Self {
        Config {
            rpc_url: rpc_url.to_string(),
            vault,
            start_block: 0,
            audience: audience.to_string(),
            rate_limit: 4,
            epoch_seconds: 3600,
            clock: Clock::System,
            store_dir,
            listen: "127.0.0.1:0".into(),
            threads: std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4),
            provider_key: None,
            log: LogSink::Stderr,
            capture: None,
            poll_ms: 0,
        }
    }
}

/// Timings of accepted and rejected requests, in microseconds.
#[derive(Default)]
pub struct Stats {
    /// STARK verification only.
    pub verify_us: Vec<u32>,
    /// Atomic nullifier claim including the synced write (group commit).
    pub claim_us: Vec<u32>,
    /// Whole handler: parse, checks, verification, durable claim, API call.
    pub handle_us: Vec<u32>,
    pub accepted: u64,
    pub rejected: u64,
}

struct Shared {
    vault: Vault,
    domain: F,
    audience_name: String,
    audience: F,
    rate_limit: u32,
    epoch_seconds: u64,
    clock: Clock,
    store: Store,
    roots: Roots,
    key: Option<SigningKey>,
    log: LogSink,
    capture: Option<Arc<Mutex<Vec<Seen>>>>,
    stats: Mutex<Stats>,
    stop: AtomicBool,
}

pub struct Handle {
    shared: Arc<Shared>,
    addr: SocketAddr,
    workers: Vec<JoinHandle<()>>,
    pub replay: Replay,
}

#[derive(Debug)]
pub enum Refusal {
    Malformed(String),
    Reject(Reject),
}

impl From<Reject> for Refusal {
    fn from(r: Reject) -> Self {
        Refusal::Reject(r)
    }
}

fn malformed<E: std::fmt::Display>(e: E) -> Refusal {
    Refusal::Malformed(e.to_string())
}

fn status_of(r: &Refusal) -> (u16, &'static str) {
    match r {
        Refusal::Malformed(_) => (400, "Malformed"),
        Refusal::Reject(x) => (
            match x {
                Reject::RequestMismatch | Reject::WrongMode => 400,
                Reject::BadProof(_) => 401,
                Reject::WrongAudience | Reject::WrongDomain | Reject::WrongRateLimit => 403,
                Reject::CreditSlotUsed | Reject::ExitKeyUsed | Reject::UnknownRoot | Reject::WrongEpoch => 409,
                Reject::RateSlotUsed => 429,
                Reject::Unavailable(_) => 503,
            },
            reject_code(x),
        ),
    }
}

fn reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        429 => "Too Many Requests",
        _ => "Service Unavailable",
    }
}

impl Handle {
    /// Opens the store, rebuilds the trees from the chain and starts the workers.
    pub fn start(cfg: Config) -> Result<Handle, String> {
        if cfg.rate_limit == 0 || cfg.rate_limit > MAX_RATE_LIMIT {
            return Err(format!("rate limit {} outside 1..={MAX_RATE_LIMIT}", cfg.rate_limit));
        }
        let rpc = Rpc::new(&cfg.rpc_url).map_err(|e| e.to_string())?;
        let vault = Vault::new(rpc, cfg.vault).map_err(|e| e.to_string())?;
        let domain = note::domain_element(vault.chain_id, &vault.address);
        if vault.domain_element().map_err(|e| e.to_string())? != domain.as_int() {
            return Err("vault domain element differs from the local computation".into());
        }
        let key = match &cfg.provider_key {
            Some(k) => {
                let key = SigningKey::from_slice(&k[..]).map_err(|e| e.to_string())?;
                // A key the vault does not accept would burn exits for vouchers that never pay.
                let provider = vault.provider().map_err(|e| e.to_string())?;
                if voucher::address_of(&key) != provider {
                    return Err("provider key does not match the vault's provider address".into());
                }
                Some(key)
            }
            None => None,
        };
        let (store, replay) =
            Store::open(&cfg.store_dir, vault.chain_id, &vault.address).map_err(|e| e.to_string())?;
        let roots = Roots::new(vault.clone(), domain, cfg.start_block).map_err(|e| e.to_string())?;
        let listener = TcpListener::bind(&cfg.listen).map_err(|e| e.to_string())?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let shared = Arc::new(Shared {
            vault,
            domain,
            audience_name: cfg.audience.clone(),
            audience: audience_element(&cfg.audience),
            rate_limit: cfg.rate_limit,
            epoch_seconds: cfg.epoch_seconds.max(1),
            clock: cfg.clock.clone(),
            store,
            roots,
            key,
            log: cfg.log.clone(),
            capture: cfg.capture.clone(),
            stats: Mutex::new(Stats::default()),
            stop: AtomicBool::new(false),
        });
        let mut workers = Vec::new();
        for _ in 0..cfg.threads.max(1) {
            let l = listener.try_clone().map_err(|e| e.to_string())?;
            let s = shared.clone();
            workers.push(std::thread::spawn(move || {
                while let Ok((stream, peer)) = l.accept() {
                    if s.stop.load(Ordering::SeqCst) {
                        break;
                    }
                    s.serve(stream, peer);
                }
            }));
        }
        if cfg.poll_ms > 0 {
            let s = shared.clone();
            let every = Duration::from_millis(cfg.poll_ms);
            workers.push(std::thread::spawn(move || {
                while !s.stop.load(Ordering::SeqCst) {
                    if s.roots.refresh(None).is_err() {
                        s.log_line("refresh failed");
                    }
                    std::thread::sleep(every);
                }
            }));
        }
        shared.log_line(&format!(
            "start records={} spends={} exits={} torn_tail_bytes={}",
            replay.records, replay.spends, replay.exits, replay.torn_tail_bytes
        ));
        Ok(Handle {
            shared,
            addr,
            workers,
            replay,
        })
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn store_path(&self) -> PathBuf {
        self.shared.store.path().to_path_buf()
    }

    pub fn stats(&self) -> std::sync::MutexGuard<'_, Stats> {
        self.shared.stats.lock().unwrap()
    }

    pub fn reset_stats(&self) {
        *self.shared.stats.lock().unwrap() = Stats::default();
    }

    /// (credit nullifiers, rate nullifiers of live epochs, exits) in the store.
    pub fn counts(&self) -> (usize, usize, usize) {
        self.shared.store.counts()
    }

    pub fn refresh(&self) -> Result<usize, Error> {
        self.shared.roots.refresh(None)
    }

    /// Durable spends not yet settled (empty after a store failure).
    pub fn unsettled(&self) -> Vec<[u8; 32]> {
        self.shared.store.unsettled(usize::MAX).unwrap_or_default()
    }

    /// Publishes up to `max` unsettled credit nullifiers with `recordSpends` (signed by the
    /// provider key) and records them as settled. Returns (count, gasUsed).
    pub fn settle(&self, max: usize) -> Result<(usize, u64), String> {
        let s = &self.shared;
        let key = s.key.as_ref().ok_or("no provider key")?;
        let mut batch = s.store.unsettled(max).map_err(|e| format!("{e:?}"))?;
        // After a crash between the transaction and its settled record, skip what is on chain.
        let mut done = Vec::new();
        let mut rest = Vec::with_capacity(batch.len());
        for n in batch {
            if s.vault.credit_nullifier_used(&n).map_err(|e| e.to_string())? {
                done.push(n);
            } else {
                rest.push(n);
            }
        }
        batch = rest;
        if !done.is_empty() {
            s.store.mark_settled(&done).map_err(|e| format!("{e:?}"))?;
        }
        if batch.is_empty() {
            return Ok((0, 0));
        }
        let receipt =
            voucher::send_signed(&s.vault, key, abi::record_spends_call(&batch)).map_err(|e| e.to_string())?;
        let gas = credit_client::rpc::parse_u64(&receipt["gasUsed"]).map_err(|e| e.to_string())?;
        s.store.mark_settled(&batch).map_err(|e| format!("{e:?}"))?;
        s.log_line(&format!("settle count={} gas={gas}", batch.len()));
        Ok((batch.len(), gas))
    }

    /// Stops the workers and closes the store (its file lock is released).
    pub fn shutdown(mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        for _ in 0..self.workers.len() {
            let _ = TcpStream::connect(self.addr);
        }
        for w in self.workers.drain(..) {
            let _ = w.join();
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.workers.is_empty() {
            self.shared.stop.store(true, Ordering::SeqCst);
            for _ in 0..self.workers.len() {
                let _ = TcpStream::connect(self.addr);
            }
            for w in self.workers.drain(..) {
                let _ = w.join();
            }
        }
    }
}

struct Timing {
    credits: u32,
    verify_us: u32,
    claim_us: u32,
}

struct Request {
    method: String,
    path: String,
    body: Vec<u8>,
}

fn read_request(stream: &mut TcpStream) -> Result<(Request, Vec<u8>), String> {
    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            // The limit holds for the header itself, also when one read crossed it.
            if i + 4 > MAX_HEAD {
                return Err("header too large".into());
            }
            break i;
        }
        if buf.len() > MAX_HEAD {
            return Err("header too large".into());
        }
        let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("connection closed".into());
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = buf[..head_end].to_vec();
    let text = std::str::from_utf8(&head).map_err(|_| "header not utf-8")?;
    let mut lines = text.split("\r\n");
    let mut first = lines.next().unwrap_or("").split(' ');
    let method = first.next().unwrap_or("").to_string();
    let path = first.next().unwrap_or("").to_string();
    let mut len = 0usize;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                len = v.trim().parse().map_err(|_| "bad content-length")?;
            }
            if k.trim().eq_ignore_ascii_case("transfer-encoding") {
                return Err("transfer-encoding not supported".into());
            }
        }
    }
    if len > MAX_BODY {
        return Err("body too large".into());
    }
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < len {
        let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("short body".into());
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(len);
    Ok((Request { method, path, body }, head))
}

fn respond(stream: &mut TcpStream, code: u16, v: &Value) {
    let b = v.to_string();
    let msg = format!(
        "HTTP/1.1 {code} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
        reason(code),
        b.len()
    );
    let _ = stream.write_all(msg.as_bytes());
    let _ = stream.flush();
}

fn parse_body(body: &[u8]) -> Result<(Envelope, String), Refusal> {
    let v: Value = serde_json::from_slice(body).map_err(malformed)?;
    let env: Envelope = serde_json::from_value(v["envelope"].clone()).map_err(malformed)?;
    let req = v["request"].as_str().ok_or_else(|| malformed("missing request"))?.to_string();
    Ok((env, req))
}

fn decode(env: &Envelope) -> Result<(PublicInputs, Proof), Refusal> {
    let pi = env.public_inputs().map_err(malformed)?;
    let proof = env.proof().map_err(malformed)?;
    Ok((pi, proof))
}

impl Shared {
    fn log_line(&self, line: &str) {
        let t = self.clock.now();
        let l = format!("zkcredit-server t={t} {line}");
        match &self.log {
            LogSink::Stderr => eprintln!("{l}"),
            LogSink::Memory(m) => m.lock().unwrap().push(l),
            LogSink::Off => {}
        }
    }

    fn epoch(&self) -> u64 {
        self.clock.now() / self.epoch_seconds
    }

    fn serve(&self, mut stream: TcpStream, peer: SocketAddr) {
        let t0 = Instant::now();
        stream.set_read_timeout(Some(Duration::from_secs(10))).ok();
        stream.set_nodelay(true).ok();
        let (req, head) = match read_request(&mut stream) {
            Ok(r) => r,
            Err(e) => {
                respond(&mut stream, 400, &json!({"error": "Malformed", "detail": e}));
                self.log_line("route=? status=400 code=Malformed");
                return;
            }
        };
        if let Some(c) = &self.capture {
            c.lock().unwrap().push(Seen {
                peer: peer.to_string(),
                head,
                body: req.body.clone(),
            });
        }
        let (route, out) = match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/v1/params") => ("params", Ok((self.params(), None))),
            ("POST", "/v1/spend") => ("spend", self.spend(&req.body, t0)),
            ("POST", "/v1/exit") => ("exit", self.exit(&req.body, t0)),
            _ => {
                respond(&mut stream, 404, &json!({"error": "NotFound"}));
                self.log_line("route=? status=404 code=NotFound");
                return;
            }
        };
        let total = t0.elapsed().as_micros() as u32;
        match out {
            Ok((v, tm)) => {
                respond(&mut stream, 200, &v);
                if let Some(Timing { credits: c, verify_us: vu, claim_us }) = tm {
                    let mut st = self.stats.lock().unwrap();
                    st.accepted += 1;
                    if st.verify_us.len() < 1_000_000 {
                        st.verify_us.push(vu);
                        st.claim_us.push(claim_us);
                        st.handle_us.push(total);
                    }
                    drop(st);
                    self.log_line(&format!(
                        "route={route} status=200 code=ok credits={c} verify_us={vu} total_us={total}"
                    ));
                } else {
                    self.log_line(&format!("route={route} status=200 code=ok"));
                }
            }
            Err(r) => {
                let (code, name) = status_of(&r);
                let detail = match &r {
                    Refusal::Malformed(d) => d.clone(),
                    Refusal::Reject(Reject::BadProof(d)) | Refusal::Reject(Reject::Unavailable(d)) => d.clone(),
                    _ => String::new(),
                };
                respond(&mut stream, code, &json!({"error": name, "detail": detail}));
                self.stats.lock().unwrap().rejected += 1;
                self.log_line(&format!("route={route} status={code} code={name} total_us={total}"));
            }
        }
    }

    fn params(&self) -> Value {
        json!({
            "audience": self.audience_name,
            "rate_limit": self.rate_limit,
            "epoch": self.epoch(),
            "epoch_seconds": self.epoch_seconds,
            "chain_id": self.vault.chain_id,
            "vault": format!("0x{}", hex::encode(self.vault.address)),
        })
    }

    /// Checks shared by spend and exit.
    fn common(&self, pi: &PublicInputs, mode: Mode, request: &str, arrived: Instant) -> Result<(), Refusal> {
        if pi.mode != mode {
            return Err(Reject::WrongMode.into());
        }
        if pi.domain != self.domain {
            return Err(Reject::WrongDomain.into());
        }
        if pi.rate_limit != self.rate_limit {
            return Err(Reject::WrongRateLimit.into());
        }
        if pi.request != request_digest(request.as_bytes()) {
            return Err(Reject::RequestMismatch.into());
        }
        let root = note::pack(&pi.root);
        if !self.roots.known(pi.credits, &root) {
            // A deposit newer than our last scan: read the chain once, then decide.
            // A failed read is not a verdict on the root: answer Unavailable, consume nothing.
            self.roots
                .refresh(Some(arrived))
                .map_err(|e| Reject::Unavailable(format!("chain read: {e}")))?;
            if !self.roots.known(pi.credits, &root) {
                return Err(Reject::UnknownRoot.into());
            }
        }
        Ok(())
    }

    /// Timestamp of the latest block. A failed read is not a verdict on the exit.
    fn chain_time(&self) -> Result<u64, Refusal> {
        let b = self
            .vault
            .rpc
            .call("eth_getBlockByNumber", json!(["latest", false]))
            .map_err(|e| Reject::Unavailable(format!("chain read: {e}")))?;
        credit_client::rpc::parse_u64(&b["timestamp"])
            .map_err(|e| Reject::Unavailable(format!("chain read: {e}")).into())
    }

    fn verify(&self, proof: &Proof, pi: &PublicInputs) -> Result<u32, Refusal> {
        let t = Instant::now();
        prover::verify(proof, pi).map_err(Reject::BadProof)?;
        Ok(t.elapsed().as_micros() as u32)
    }

    fn spend(&self, body: &[u8], arrived: Instant) -> Result<(Value, Option<Timing>), Refusal> {
        let (env, request) = parse_body(body)?;
        let (pi, proof) = decode(&env)?;
        self.common(&pi, Mode::Spend, &request, arrived)?;
        if pi.audience != self.audience {
            return Err(Reject::WrongAudience.into());
        }
        let epoch = self.epoch();
        if pi.epoch != epoch {
            return Err(Reject::WrongEpoch.into());
        }
        let nc = note::pack(&pi.credit_nullifier);
        let nr = note::pack(&pi.rate_nullifier);
        self.store.precheck_spend(&nc, &nr, epoch)?;
        let vu = self.verify(&proof, &pi)?;
        let t = Instant::now();
        self.store.spend(nc, nr, epoch)?;
        let claim_us = t.elapsed().as_micros() as u32;
        Ok((
            json!({"ok": true, "result": api_call(&request)}),
            Some(Timing { credits: pi.credits, verify_us: vu, claim_us }),
        ))
    }

    fn exit(&self, body: &[u8], arrived: Instant) -> Result<(Value, Option<Timing>), Refusal> {
        let key = self
            .key
            .as_ref()
            .ok_or(Reject::Unavailable("exits are disabled (no provider key)".into()))?;
        let (env, request) = parse_body(body)?;
        let (pi, proof) = decode(&env)?;
        self.common(&pi, Mode::Exit, &request, arrived)?;
        let r: Value = serde_json::from_str(&request).map_err(malformed)?;
        let recipient: [u8; 20] = r["recipient"]
            .as_str()
            .and_then(|s| hex::decode(s.trim_start_matches("0x")).ok())
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| malformed("bad recipient"))?;
        let deadline = r["deadline"].as_u64().ok_or_else(|| malformed("bad deadline"))?;
        if recipient == [0u8; 20] {
            return Err(malformed("recipient out of range"));
        }
        // The vault checks the deadline against the block timestamp; take the later clock.
        let now = self.clock.now().max(self.chain_time()?);
        if deadline < now + MIN_EXIT_MARGIN || deadline > now + MAX_EXIT_DEADLINE {
            return Err(malformed(format!(
                "deadline must be between {MIN_EXIT_MARGIN} s and {MAX_EXIT_DEADLINE} s from now"
            )));
        }
        let den = self
            .roots
            .denomination_of(pi.credits)
            .ok_or_else(|| malformed("unknown denomination"))?;
        let en = note::exit_nullifier(&pi.credit_key);
        if self.store.exit_used(&en)? {
            return Err(Reject::ExitKeyUsed.into());
        }
        let vu = self.verify(&proof, &pi)?;
        let slots: Vec<[u8; 32]> = (0..pi.credits)
            .map(|s| note::pack(&note::credit_nullifier(self.domain, &pi.credit_key, s)))
            .collect();
        let t = Instant::now();
        let used = self.store.exit(en, &slots)?;
        let claim_us = t.elapsed().as_micros() as u32;
        let v = Voucher::sign(
            key,
            self.vault.chain_id,
            &self.vault.address,
            den,
            en,
            pi.credits - used,
            used,
            recipient,
            deadline,
        )
        .map_err(Reject::Unavailable)?;
        Ok((
            json!({"ok": true, "voucher": v.to_json()}),
            Some(Timing { credits: pi.credits, verify_us: vu, claim_us }),
        ))
    }
}

/// Stand-in for the paid API: a deterministic answer derived from the request body only.
fn api_call(request: &str) -> Value {
    json!({
        "bytes": request.len(),
        "sha256": hex::encode(Sha256::digest(request.as_bytes())),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sends `raw` in one write and parses it on the server side.
    fn parse(raw: Vec<u8>) -> Result<(Request, Vec<u8>), String> {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let mut s = TcpStream::connect(addr).unwrap();
            let _ = s.write_all(&raw);
            s
        });
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let r = read_request(&mut s);
        drop(t.join().unwrap());
        r
    }

    /// A GET whose header (terminator included) is exactly `n` bytes long.
    fn head_of(n: usize) -> Vec<u8> {
        let fixed = "GET /v1/params HTTP/1.1\r\nX-Pad: \r\n\r\n".len();
        format!("GET /v1/params HTTP/1.1\r\nX-Pad: {}\r\n\r\n", "a".repeat(n - fixed)).into_bytes()
    }

    #[test]
    fn header_limit_holds_when_one_read_crosses_it() {
        assert_eq!(head_of(MAX_HEAD).len(), MAX_HEAD);
        let (req, _) = parse(head_of(MAX_HEAD)).unwrap();
        assert_eq!((req.method.as_str(), req.path.as_str()), ("GET", "/v1/params"));
        // One byte over, delivered together with the terminator (and a body after it).
        assert_eq!(parse(head_of(MAX_HEAD + 1)).err().unwrap(), "header too large");
        let mut raw = head_of(MAX_HEAD + 100);
        raw.extend_from_slice(&[b'x'; 4000]);
        assert_eq!(parse(raw).err().unwrap(), "header too large");
        // Far over without a terminator: refused too.
        assert_eq!(parse(vec![b'a'; 3 * MAX_HEAD]).err().unwrap(), "header too large");
    }
}
