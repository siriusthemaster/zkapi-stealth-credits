//! Vault access over JSON-RPC: views, deposit and announcement logs, transactions.

use std::time::Duration;

use serde_json::{json, Value};

use crate::abi::{self, keccak};
use crate::error::Error;
use crate::rpc::{self, hx, parse_u64, unhex, Rpc};

pub const DEPTH: usize = 20;
/// Blocks per `eth_getLogs` request.
pub const LOG_CHUNK: u64 = 1000;

pub fn topic_credit_deposited() -> [u8; 32] {
    keccak(b"CreditDeposited(uint8,uint32,bytes32,bytes32)")
}

pub fn topic_announcement() -> [u8; 32] {
    keccak(b"Announcement(uint256,address,address,bytes,bytes)")
}

/// One vault deposit: the `CreditDeposited` event and the `Announcement` emitted right after it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepositEvent {
    pub block: u64,
    pub denomination: u8,
    pub leaf_index: u32,
    pub commitment: [u8; 32],
    pub keccak_root: [u8; 32],
    pub stealth_address: [u8; 20],
    pub announced_key: Vec<u8>,
    pub metadata: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Vault {
    pub rpc: Rpc,
    pub address: [u8; 20],
    pub chain_id: u64,
}

fn w32(v: &Value) -> Result<[u8; 32], Error> {
    unhex(v.as_str().unwrap_or(""))?
        .try_into()
        .map_err(|_| Error::Chain("expected 32 bytes".into()))
}

impl Vault {
    pub fn new(rpc: Rpc, address: [u8; 20]) -> Result<Self, Error> {
        let chain_id = rpc.chain_id()?;
        Ok(Vault { rpc, address, chain_id })
    }

    fn view(&self, data: Vec<u8>) -> Result<[u8; 32], Error> {
        let r = self.rpc.eth_call(&self.address, &data)?;
        abi::read_word(&r, 0).ok_or_else(|| Error::Chain("short return data".into()))
    }

    fn view_at(&self, data: Vec<u8>, block: u64) -> Result<[u8; 32], Error> {
        let r = self.rpc.eth_call_at(&self.address, &data, block)?;
        abi::read_word(&r, 0).ok_or_else(|| Error::Chain("short return data".into()))
    }

    /// The vault's immutable provider address (signer of exit vouchers and of `recordSpends`).
    pub fn provider(&self) -> Result<[u8; 20], Error> {
        let w = self.view(abi::call0("provider()"))?;
        Ok(w[12..].try_into().unwrap())
    }

    /// Tree size of `denomination` at block `block`.
    pub fn size_at(&self, denomination: u8, block: u64) -> Result<u32, Error> {
        let w = self.view_at(abi::call1("size(uint8)", abi::word_u64(denomination as u64)), block)?;
        Ok(abi::word_to_u64(&w).unwrap_or(0) as u32)
    }

    /// Keccak root of `denomination` at block `block`.
    pub fn root_at(&self, denomination: u8, block: u64) -> Result<[u8; 32], Error> {
        self.view_at(abi::call1("root(uint8)", abi::word_u64(denomination as u64)), block)
    }

    pub fn domain_element(&self) -> Result<u128, Error> {
        let w = self.view(abi::call0("domainElement()"))?;
        Ok(u128::from_be_bytes(w[16..].try_into().unwrap()))
    }

    pub fn credits(&self, denomination: u8) -> Result<u32, Error> {
        let w = self.view(abi::call1("credits(uint8)", abi::word_u64(denomination as u64)))?;
        Ok(abi::word_to_u64(&w).unwrap_or(0) as u32)
    }

    pub fn amount_of(&self, denomination: u8) -> Result<u128, Error> {
        let w = self.view(abi::call1("amountOf(uint8)", abi::word_u64(denomination as u64)))?;
        Ok(u128::from_be_bytes(w[16..].try_into().unwrap()))
    }

    pub fn size(&self, denomination: u8) -> Result<u32, Error> {
        let w = self.view(abi::call1("size(uint8)", abi::word_u64(denomination as u64)))?;
        Ok(abi::word_to_u64(&w).unwrap_or(0) as u32)
    }

    pub fn root(&self, denomination: u8) -> Result<[u8; 32], Error> {
        self.view(abi::call1("root(uint8)", abi::word_u64(denomination as u64)))
    }

    pub fn credit_nullifier_used(&self, n: &[u8; 32]) -> Result<bool, Error> {
        let w = self.view(abi::call1("creditNullifierUsed(bytes32)", *n))?;
        Ok(w[31] == 1)
    }

    /// Deposits in `[from, to]`, in chain order. Reads `CreditDeposited` and `Announcement` logs of
    /// this vault in chunks of `LOG_CHUNK` blocks and pairs them per transaction.
    pub fn deposits(&self, from: u64, to: u64) -> Result<Vec<DepositEvent>, Error> {
        let mut out = Vec::new();
        let mut start = from;
        while start <= to {
            let end = (start + LOG_CHUNK - 1).min(to);
            let logs = self.rpc.call(
                "eth_getLogs",
                json!([{
                    "address": hx(&self.address),
                    "fromBlock": format!("0x{start:x}"),
                    "toBlock": format!("0x{end:x}"),
                    "topics": [[hx(&topic_credit_deposited()), hx(&topic_announcement())]],
                }]),
            )?;
            let logs = logs.as_array().cloned().unwrap_or_default();
            let mut pending: Option<(String, u64, DepositEvent)> = None;
            for l in &logs {
                let topics = l["topics"].as_array().cloned().unwrap_or_default();
                let t0 = w32(&topics[0])?;
                let tx = l["transactionHash"].as_str().unwrap_or("").to_string();
                let idx = parse_u64(&l["logIndex"])?;
                let data = unhex(l["data"].as_str().unwrap_or(""))?;
                if t0 == topic_credit_deposited() {
                    let den = w32(&topics[1])?[31];
                    let word = |i| abi::read_word(&data, i).ok_or_else(|| Error::Chain("short log".into()));
                    pending = Some((
                        tx,
                        idx,
                        DepositEvent {
                            block: parse_u64(&l["blockNumber"])?,
                            denomination: den,
                            leaf_index: abi::word_to_u64(&word(0)?).unwrap_or(u64::MAX) as u32,
                            commitment: word(1)?,
                            keccak_root: word(2)?,
                            stealth_address: [0; 20],
                            announced_key: Vec::new(),
                            metadata: Vec::new(),
                        },
                    ));
                } else if t0 == topic_announcement() {
                    let Some((ptx, pidx, mut ev)) = pending.take() else {
                        return Err(Error::Chain("announcement without deposit".into()));
                    };
                    if ptx != tx || pidx + 1 != idx {
                        return Err(Error::Chain("deposit and announcement not adjacent".into()));
                    }
                    ev.stealth_address = w32(&topics[2])?[12..].try_into().unwrap();
                    ev.announced_key = abi::read_bytes(&data, 0)
                        .ok_or_else(|| Error::Chain("bad announcement data".into()))?;
                    ev.metadata = abi::read_bytes(&data, 1)
                        .ok_or_else(|| Error::Chain("bad announcement data".into()))?;
                    out.push(ev);
                }
            }
            if pending.is_some() {
                return Err(Error::Chain("deposit without announcement".into()));
            }
            start = end + 1;
        }
        Ok(out)
    }

    pub fn nonce(&self, who: &[u8; 20]) -> Result<u64, Error> {
        parse_u64(&self.rpc.call("eth_getTransactionCount", json!([hx(who), "pending"]))?)
    }

    pub fn gas_price(&self) -> Result<u128, Error> {
        rpc::parse_u128(&self.rpc.call("eth_gasPrice", json!([]))?)
    }

    pub fn balance(&self, who: &[u8; 20]) -> Result<u128, Error> {
        rpc::parse_u128(&self.rpc.call("eth_getBalance", json!([hx(who), "latest"]))?)
    }
}

/// Waits for a receipt and fails unless the transaction succeeded.
pub fn wait_receipt(rpc: &Rpc, tx_hash: &str) -> Result<Value, Error> {
    for _ in 0..600 {
        let r = rpc.call("eth_getTransactionReceipt", json!([tx_hash]))?;
        if !r.is_null() {
            if r["status"].as_str() != Some("0x1") {
                return Err(Error::Chain(format!("transaction {tx_hash} reverted")));
            }
            return Ok(r);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Err(Error::Chain(format!("no receipt for {tx_hash}")))
}

/// Sends a transaction from an account the local node holds unlocked (anvil dev accounts only).
pub fn send_unlocked(
    rpc: &Rpc,
    from: &[u8; 20],
    to: Option<&[u8; 20]>,
    value: u128,
    data: &[u8],
) -> Result<Value, Error> {
    let mut tx = json!({"from": hx(from), "value": format!("0x{value:x}"), "data": hx(data)});
    if let Some(to) = to {
        tx["to"] = json!(hx(to));
    }
    let h = rpc.call("eth_sendTransaction", json!([tx]))?;
    wait_receipt(rpc, h.as_str().unwrap_or(""))
}

pub fn send_raw(rpc: &Rpc, raw: &[u8]) -> Result<Value, Error> {
    let h = rpc.call("eth_sendRawTransaction", json!([hx(raw)]))?;
    wait_receipt(rpc, h.as_str().unwrap_or(""))
}

/// Deploys a contract from an unlocked dev account of a local node. Returns its address.
pub fn deploy_unlocked(rpc: &Rpc, from: &[u8; 20], bytecode_and_args: &[u8]) -> Result<[u8; 20], Error> {
    let r = send_unlocked(rpc, from, None, 0, bytecode_and_args)?;
    rpc::addr(r["contractAddress"].as_str().unwrap_or(""))
}

fn keccak_pair(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(a);
    buf[32..].copy_from_slice(b);
    keccak(&buf)
}

/// Root of the vault's keccak tree over `leaves` (same shape as `CreditVault._insert`).
pub fn keccak_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    let mut zeros = vec![[0u8; 32]];
    for i in 0..DEPTH {
        zeros.push(keccak_pair(&zeros[i], &zeros[i]));
    }
    if leaves.is_empty() {
        return zeros[DEPTH];
    }
    let mut level = leaves.to_vec();
    for z in zeros.iter().take(DEPTH) {
        level = level
            .chunks(2)
            .map(|p| keccak_pair(&p[0], if p.len() == 2 { &p[1] } else { z }))
            .collect();
    }
    level[0]
}
