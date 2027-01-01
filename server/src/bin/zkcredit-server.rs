//! zkcredit-server: run the provider verifier against a vault on a local node.
//!
//! ```text
//! zkcredit-server --rpc http://127.0.0.1:8545 --vault 0x... --audience api.example/v1/chat \
//!     --store ./provider-store [--listen 127.0.0.1:8080] [--rate-limit 4] [--epoch-seconds 3600] \
//!     [--threads N] [--poll-ms 1000] [--start-block 0] [--settle-every-s 0]
//! ```
//!
//! The provider key (for exit vouchers and settlement) is read from the environment variable
//! `ZKCREDIT_PROVIDER_KEY` (hex, 32 bytes) and never printed or written. Without it the server
//! still verifies spends and refuses exits.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use credit_server::{Config, Handle};
use zeroize::Zeroizing;

fn usage() -> ! {
    eprintln!("usage: zkcredit-server --rpc URL --vault ADDR --audience NAME --store DIR [--listen HOST:PORT] [--rate-limit N] [--epoch-seconds S] [--threads N] [--poll-ms MS] [--start-block B] [--settle-every-s S]");
    std::process::exit(2)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if !args.len().is_multiple_of(2) {
        usage();
    }
    let mut m = HashMap::new();
    for p in args.chunks(2) {
        let k = p[0].strip_prefix("--").unwrap_or_else(|| usage());
        m.insert(k.to_string(), p[1].clone());
    }
    let get = |k: &str| m.get(k).cloned().unwrap_or_else(|| usage());
    let num = |k: &str, d: u64| m.get(k).map(|v| v.parse().unwrap_or_else(|_| usage())).unwrap_or(d);
    let vault: [u8; 20] = hex::decode(get("vault").trim_start_matches("0x"))
        .ok()
        .and_then(|b| b.try_into().ok())
        .unwrap_or_else(|| usage());
    let mut cfg = Config::new(&get("rpc"), vault, &get("audience"), PathBuf::from(get("store")));
    if let Some(l) = m.get("listen") {
        cfg.listen = l.clone();
    }
    cfg.rate_limit = u32::try_from(num("rate-limit", 4)).unwrap_or_else(|_| usage());
    cfg.epoch_seconds = num("epoch-seconds", 3600);
    cfg.poll_ms = num("poll-ms", 1000);
    cfg.start_block = num("start-block", 0);
    if let Some(t) = m.get("threads") {
        cfg.threads = t.parse().unwrap_or_else(|_| usage());
    }
    if let Ok(k) = std::env::var("ZKCREDIT_PROVIDER_KEY") {
        let b = Zeroizing::new(hex::decode(k.trim().trim_start_matches("0x")).unwrap_or_default());
        if b.len() != 32 {
            eprintln!("ZKCREDIT_PROVIDER_KEY must be 32 bytes hex");
            std::process::exit(2);
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&b);
        cfg.provider_key = Some(key);
    }
    let settle = num("settle-every-s", 0);
    let h = match Handle::start(cfg) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("start failed: {e}");
            std::process::exit(1);
        }
    };
    println!("listening on {}", h.url());
    loop {
        std::thread::sleep(Duration::from_secs(settle.max(1)));
        if settle > 0 {
            if let Err(e) = h.settle(200) {
                eprintln!("settle failed: {e}");
            }
        }
    }
}
