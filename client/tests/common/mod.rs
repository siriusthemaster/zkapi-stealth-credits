#![allow(dead_code)]
//! Local anvil node, vault deployment and a provider fed from chain logs. Every key here is a
//! disposable test key on a throwaway local chain.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;

use credit_client::abi;
use credit_client::chain::{self, Vault};
use credit_client::rpc::{self, Rpc};
use credit_client::{Client, ProviderParams};
use credit_stark::note;
use credit_stark::provider::Provider;
use credit_stark::stealth;
use serde_json::json;
use sha2::{Digest, Sha256};

pub const CHAIN_ID: u64 = 31337;
/// Small denominations so that exhaustion tests stay fast; the constructor only requires them to
/// increase and to fit the 16-bit range check.
pub const CREDITS: [u32; 3] = [4, 8, 100];
pub const PRICE: u128 = 1_000_000_000_000;

pub struct Anvil {
    child: Child,
    pub rpc: Rpc,
    pub url: String,
}

impl Drop for Anvil {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

impl Anvil {
    pub fn start() -> Self {
        let port = free_port();
        let child = Command::new("anvil")
            .args(["--port", &port.to_string(), "--chain-id", &CHAIN_ID.to_string(), "--silent"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("anvil must be installed (Foundry)");
        let url = format!("http://127.0.0.1:{port}");
        let rpc = Rpc::new(&url).unwrap();
        for _ in 0..200 {
            if rpc.chain_id().is_ok() {
                return Anvil { child, rpc, url };
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        panic!("anvil did not start");
    }

    pub fn accounts(&self) -> Vec<[u8; 20]> {
        self.rpc
            .call("eth_accounts", json!([]))
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|a| rpc::addr(a.as_str().unwrap()).unwrap())
            .collect()
    }

    pub fn mine(&self, n: u64) {
        self.rpc.call("anvil_mine", json!([format!("0x{n:x}")])).unwrap();
    }

    pub fn head(&self) -> u64 {
        self.rpc.block_number().unwrap()
    }
}

pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

static BUILD: Mutex<()> = Mutex::new(());

pub fn vault_bytecode() -> Vec<u8> {
    let _g = BUILD.lock().unwrap();
    let art = repo_root().join("contracts/out/CreditVault.sol/CreditVault.json");
    if !art.exists() {
        let ok = Command::new("forge")
            .arg("build")
            .current_dir(repo_root())
            .status()
            .expect("forge must be installed")
            .success();
        assert!(ok, "forge build failed");
    }
    let j: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(art).unwrap()).unwrap();
    rpc::unhex(j["bytecode"]["object"].as_str().unwrap()).unwrap()
}

/// Deploys an ETH vault whose provider key is anvil dev account 1.
pub fn deploy_vault(a: &Anvil) -> Vault {
    let acc = a.accounts();
    let mut code = vault_bytecode();
    code.extend(abi::vault_constructor(&[0; 20], &acc[1], PRICE, CREDITS));
    let addr = chain::deploy_unlocked(&a.rpc, &acc[0], &code).unwrap();
    Vault::new(a.rpc.clone(), addr).unwrap()
}

/// Deterministic disposable test seed for `label`.
pub fn seed(label: &str) -> [u8; 128] {
    for ctr in 0u32.. {
        let mut s = [0u8; 128];
        for (i, chunk) in s.chunks_mut(32).enumerate() {
            let mut h = Sha256::new();
            h.update(b"zkapi-credit test seed");
            h.update(label.as_bytes());
            h.update(ctr.to_be_bytes());
            h.update([i as u8]);
            chunk.copy_from_slice(&h.finalize());
        }
        if stealth::generate_keys(&s).is_ok() {
            return s;
        }
    }
    unreachable!()
}

pub fn tmpdir(label: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "zkcredit-test-{label}-{}-{}",
        std::process::id(),
        free_port()
    ));
    let _ = std::fs::remove_dir_all(&d);
    d
}

pub fn params(audience: &str, rate_limit: u32, epoch: u64) -> ProviderParams {
    ProviderParams {
        audience: audience.to_string(),
        rate_limit,
        epoch,
    }
}

/// A provider that rebuilds the trees from the vault's `CreditDeposited` events.
pub fn provider(v: &Vault, p: &ProviderParams) -> Provider {
    let mut prov = Provider::new(
        note::domain_element(v.chain_id, &v.address),
        p.audience_element(),
        p.rate_limit,
        p.epoch,
    );
    feed(&mut prov, v, 0);
    prov
}

/// Feeds deposits from `from` to head into `prov`.
pub fn feed(prov: &mut Provider, v: &Vault, from: u64) {
    let head = v.rpc.block_number().unwrap();
    for ev in v.deposits(from, head).unwrap() {
        let credits = CREDITS[ev.denomination as usize];
        let idx = prov.on_deposit(credits, note::unpack(&ev.commitment).unwrap());
        assert_eq!(idx as u32, ev.leaf_index);
    }
}

pub fn open(v: &Vault, label: &str, dir: &Path) -> Client {
    Client::open(&seed(label), dir, v.clone(), 0).unwrap()
}
