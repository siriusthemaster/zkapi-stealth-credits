//! zkcredit: command line client for anonymous prepaid API credits.
//!
//! The keygen seed is read from the environment variable named by `--seed-env` (default
//! `ZKCREDIT_SEED`, 256 hex characters). This program never writes the seed anywhere; all state
//! it keeps is encrypted (see `state.rs`).
//!
//! Author: Sirius (@siriusthemaster)

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::ExitCode;

use credit_client::chain::{self, Vault};
use credit_client::client::new_seed;
use credit_client::rpc::{self, Rpc};
use credit_client::{Client, Envelope, ProviderParams};
use credit_stark::note;
use credit_stark::provider::Provider;
use zeroize::Zeroizing;

const USAGE: &str = "usage: zkcredit <command> [--option value ...]

commands:
  keygen                                  print a fresh random seed (hex) on stdout
  meta                                    print the ERC-8441 scheme 3 meta-address
  deposit  --denomination N --funder ADDR pay one denomination through a stealth payment
  sync                                    scan the vault and update the encrypted state
  balance                                 notes and unused credits
  prove    --audience S --epoch N --rate-limit N --body FILE [--out FILE]
                                          reserve slots and write a request envelope (JSON)
  verify   --envelope FILE --body FILE --audience S --epoch N --rate-limit N
                                          verify an envelope locally against the chain's trees
  deploy-local --provider ADDR --from ADDR --bytecode FILE [--price WEI] [--credits a,b,c]
                                          deploy a vault on a local development node

common options:
  --rpc URL (default http://127.0.0.1:8545)  --vault ADDR  --state DIR (default ./zkcredit-state)
  --from-block N (default 0)  --seed-env NAME (default ZKCREDIT_SEED)";

fn opts(args: &[String]) -> Result<HashMap<String, String>, String> {
    let mut m = HashMap::new();
    let mut i = 0;
    while i < args.len() {
        let k = args[i]
            .strip_prefix("--")
            .ok_or_else(|| format!("unexpected argument {}", args[i]))?;
        let v = args.get(i + 1).ok_or_else(|| format!("--{k} needs a value"))?;
        m.insert(k.to_string(), v.clone());
        i += 2;
    }
    Ok(m)
}

fn get<'a>(o: &'a HashMap<String, String>, k: &str) -> Result<&'a str, String> {
    o.get(k).map(|s| s.as_str()).ok_or_else(|| format!("missing --{k}"))
}

fn num<T: std::str::FromStr>(o: &HashMap<String, String>, k: &str) -> Result<T, String> {
    get(o, k)?.parse().map_err(|_| format!("--{k} is not a number"))
}

fn seed(o: &HashMap<String, String>) -> Result<Zeroizing<[u8; 128]>, String> {
    let name = o.get("seed-env").map(|s| s.as_str()).unwrap_or("ZKCREDIT_SEED");
    let hexs = Zeroizing::new(std::env::var(name).map_err(|_| format!("set {name} to the 256-hex-character seed"))?);
    let bytes = Zeroizing::new(hex::decode(hexs.trim().trim_start_matches("0x")).map_err(|_| "seed is not hex".to_string())?);
    let mut s = Zeroizing::new([0u8; 128]);
    if bytes.len() != 128 {
        return Err("seed must be 128 bytes".into());
    }
    s.copy_from_slice(&bytes);
    Ok(s)
}

fn rpc_of(o: &HashMap<String, String>) -> Result<Rpc, String> {
    Rpc::new(o.get("rpc").map(|s| s.as_str()).unwrap_or("http://127.0.0.1:8545")).map_err(|e| e.to_string())
}

fn vault_of(o: &HashMap<String, String>) -> Result<Vault, String> {
    let addr = rpc::addr(get(o, "vault")?).map_err(|e| e.to_string())?;
    Vault::new(rpc_of(o)?, addr).map_err(|e| e.to_string())
}

fn client(o: &HashMap<String, String>) -> Result<Client, String> {
    let s = seed(o)?;
    let dir = PathBuf::from(o.get("state").map(|s| s.as_str()).unwrap_or("zkcredit-state"));
    let from: u64 = o.get("from-block").map(|s| s.parse().unwrap_or(0)).unwrap_or(0);
    Client::open(&s, &dir, vault_of(o)?, from).map_err(|e| e.to_string())
}

fn params(o: &HashMap<String, String>) -> Result<ProviderParams, String> {
    Ok(ProviderParams {
        audience: get(o, "audience")?.to_string(),
        rate_limit: num(o, "rate-limit")?,
        epoch: num(o, "epoch")?,
    })
}

fn run(cmd: &str, o: &HashMap<String, String>) -> Result<(), String> {
    match cmd {
        "keygen" => {
            let s = new_seed().map_err(|e| e.to_string())?;
            println!("{}", hex::encode(&s[..]));
            eprintln!("store this seed offline; it is the only thing needed to restore all credits");
        }
        "meta" => {
            let s = seed(o)?;
            let k = credit_stark::stealth::generate_keys(&s).map_err(|e| format!("{e:?}"))?;
            println!("0x{}", hex::encode(&k.meta_address));
        }
        "deposit" => {
            let c = client(o)?;
            let funder = rpc::addr(get(o, "funder")?).map_err(|e| e.to_string())?;
            let r = c.deposit(&funder, num(o, "denomination")?).map_err(|e| e.to_string())?;
            println!(
                "deposited {} credits (denomination {}), leaf {}, block {}",
                r.credits, r.denomination, r.leaf_index, r.block
            );
        }
        "sync" => {
            let c = client(o)?;
            let r = c.sync().map_err(|e| e.to_string())?;
            println!(
                "scanned blocks {} to {}: {} deposits, {} new notes of this seed",
                r.from_block, r.to_block, r.deposits_seen, r.notes_found
            );
        }
        "balance" => {
            let c = client(o)?;
            let b = c.balance();
            println!("notes {} total {} unused {}", b.notes, b.total_credits, b.unused_credits);
        }
        "prove" => {
            let c = client(o)?;
            let p = params(o)?;
            let body = std::fs::read(get(o, "body")?).map_err(|e| e.to_string())?;
            let r = c.reserve(&p).map_err(|e| e.to_string())?;
            let env = match c.prove(&r, &body) {
                Ok(e) => e,
                Err(e) => {
                    let _ = c.release(&r, true, true);
                    return Err(e.to_string());
                }
            };
            match o.get("out") {
                Some(path) => std::fs::write(path, env.to_json()).map_err(|e| e.to_string())?,
                None => println!("{}", env.to_json()),
            }
            eprintln!("proof {} bytes", env.proof_len());
        }
        "verify" => {
            let v = vault_of(o)?;
            let p = params(o)?;
            let env = Envelope::from_json(&std::fs::read_to_string(get(o, "envelope")?).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
            let body = std::fs::read(get(o, "body")?).map_err(|e| e.to_string())?;
            let mut prov = Provider::new(
                note::domain_element(v.chain_id, &v.address),
                p.audience_element(),
                p.rate_limit,
                p.epoch,
            );
            let head = v.rpc.block_number().map_err(|e| e.to_string())?;
            let mut credits = HashMap::new();
            for ev in v.deposits(0, head).map_err(|e| e.to_string())? {
                let c = match credits.get(&ev.denomination) {
                    Some(c) => *c,
                    None => {
                        let c = v.credits(ev.denomination).map_err(|e| e.to_string())?;
                        credits.insert(ev.denomination, c);
                        c
                    }
                };
                prov.on_deposit(c, note::unpack(&ev.commitment).ok_or("bad commitment")?);
            }
            let pi = env.public_inputs().map_err(|e| e.to_string())?;
            let proof = env.proof().map_err(|e| e.to_string())?;
            prov.accept(&body, &pi, &proof).map_err(|e| format!("rejected: {e:?}"))?;
            println!("valid");
        }
        "deploy-local" => {
            let r = rpc_of(o)?;
            let from = rpc::addr(get(o, "from")?).map_err(|e| e.to_string())?;
            let provider = rpc::addr(get(o, "provider")?).map_err(|e| e.to_string())?;
            let price: u128 = o.get("price").map(|s| s.parse().unwrap_or(0)).unwrap_or(1_000_000_000_000);
            let credits: Vec<u32> = o
                .get("credits")
                .map(|s| s.as_str())
                .unwrap_or("100,1000,10000")
                .split(',')
                .map(|x| x.parse().map_err(|_| "bad --credits".to_string()))
                .collect::<Result<_, _>>()?;
            let credits: [u32; 3] = credits.try_into().map_err(|_| "--credits needs three values")?;
            let art: serde_json::Value = serde_json::from_str(
                &std::fs::read_to_string(get(o, "bytecode")?).map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
            let mut code = rpc::unhex(art["bytecode"]["object"].as_str().ok_or("no bytecode.object")?)
                .map_err(|e| e.to_string())?;
            code.extend(credit_client::abi::vault_constructor(&[0; 20], &provider, price, credits));
            let addr = chain::deploy_unlocked(&r, &from, &code).map_err(|e| e.to_string())?;
            println!("0x{}", hex::encode(addr));
        }
        _ => return Err(USAGE.to_string()),
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let o = match opts(&args[1..]) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(cmd, &o) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
