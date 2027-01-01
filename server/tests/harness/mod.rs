#![allow(dead_code)]
//! Server test harness: local anvil (from the client tests), a vault whose provider key is a
//! fresh random key, and an in-process server with an in-memory log, a request capture and a
//! manual clock. Every key is a disposable test key on a throwaway local chain.

#[path = "../../../client/tests/common/mod.rs"]
pub mod common;

use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};

pub use common::*;
use credit_client::chain::{self, Vault};
use credit_client::http::Endpoint;
use credit_client::{abi, Client, Envelope, Error, ProviderParams};
use credit_server::{voucher, Clock, Config, Handle, LogSink, Seen};
use credit_stark::provider::Reject;
use k256::ecdsa::SigningKey;
use zeroize::Zeroizing;

pub const EPOCH_SECONDS: u64 = 600;
/// Start of the test clock: the current epoch start, so exit deadlines derived from it are in
/// the future for the local chain too.
pub fn t0() -> u64 {
    static T: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *T.get_or_init(|| {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        now / EPOCH_SECONDS * EPOCH_SECONDS
    })
}

pub struct ProviderKey {
    pub secret: Zeroizing<[u8; 32]>,
    pub address: [u8; 20],
}

pub fn provider_key() -> ProviderKey {
    loop {
        let mut s = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(s.as_mut()).unwrap();
        if let Ok(k) = SigningKey::from_slice(&s[..]) {
            return ProviderKey { address: voucher::address_of(&k), secret: s };
        }
    }
}

/// Deploys an ETH vault for `provider` with the given denominations and funds the provider
/// account for settlement gas.
pub fn deploy_vault_for(a: &Anvil, provider: &[u8; 20], credits: [u32; 3]) -> Vault {
    let acc = a.accounts();
    let mut code = vault_bytecode();
    code.extend(abi::vault_constructor(&[0; 20], provider, PRICE, credits));
    let addr = chain::deploy_unlocked(&a.rpc, &acc[0], &code).unwrap();
    chain::send_unlocked(&a.rpc, &acc[0], Some(provider), 10u128.pow(18), &[]).unwrap();
    Vault::new(a.rpc.clone(), addr).unwrap()
}

pub struct Srv {
    pub handle: Option<Handle>,
    pub ep: Endpoint,
    pub logs: Arc<Mutex<Vec<String>>>,
    pub seen: Arc<Mutex<Vec<Seen>>>,
    pub clock: Arc<AtomicU64>,
    pub dir: PathBuf,
}

impl Srv {
    pub fn h(&self) -> &Handle {
        self.handle.as_ref().unwrap()
    }
    pub fn set_time(&self, t: u64) {
        self.clock.store(t, std::sync::atomic::Ordering::SeqCst);
    }
    pub fn params(&self) -> ProviderParams {
        self.ep.params().unwrap()
    }
    pub fn stop(&mut self) {
        if let Some(h) = self.handle.take() {
            h.shutdown();
        }
    }
}

pub struct Opts {
    pub audience: &'static str,
    pub rate_limit: u32,
    pub threads: usize,
    pub key: Option<Zeroizing<[u8; 32]>>,
}

impl Default for Opts {
    fn default() -> Self {
        Opts { audience: "api.example/v1/chat", rate_limit: 4, threads: 8, key: None }
    }
}

pub fn start_server(a: &Anvil, v: &Vault, dir: PathBuf, o: Opts) -> Srv {
    let logs = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let clock = Arc::new(AtomicU64::new(t0()));
    let mut cfg = Config::new(&a.url, v.address, o.audience, dir.clone());
    cfg.rate_limit = o.rate_limit;
    cfg.epoch_seconds = EPOCH_SECONDS;
    cfg.clock = Clock::Manual(clock.clone());
    cfg.threads = o.threads;
    cfg.provider_key = o.key;
    cfg.log = LogSink::Memory(logs.clone());
    cfg.capture = Some(seen.clone());
    let handle = Handle::start(cfg).unwrap();
    let ep = Endpoint::new(&handle.url()).unwrap();
    Srv { handle: Some(handle), ep, logs, seen, clock, dir }
}

/// One paid request over HTTP with the client's retry rules.
pub fn request(c: &Client, ep: &Endpoint, p: &ProviderParams, body: &str) -> Result<Envelope, Error> {
    c.request(p, body.as_bytes(), |e| ep.spend(e, body.as_bytes()).map(|_| ()))
}

pub fn spend(ep: &Endpoint, e: &Envelope, body: &str) -> Result<(), Reject> {
    ep.spend(e, body.as_bytes()).map(|_| ())
}
