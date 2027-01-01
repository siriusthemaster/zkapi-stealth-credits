//! Provider key use: EIP-712 exit vouchers and `recordSpends` settlement transactions.
//!
//! The exit digest is computed locally (same encoding as `CreditVault.exitDigest`), never taken
//! from the RPC node, so a wrong node cannot make the provider sign something else.

use credit_client::abi::{self, keccak, word_addr, word_u64};
use credit_client::chain::{self, Vault};
use credit_client::tx::Tx1559;
use credit_client::Error;
use k256::ecdsa::SigningKey;
use serde_json::{json, Value};

pub fn address_of(key: &SigningKey) -> [u8; 20] {
    let p = key.verifying_key().to_encoded_point(false);
    keccak(&p.as_bytes()[1..])[12..].try_into().unwrap()
}

pub fn domain_separator(chain_id: u64, vault: &[u8; 20]) -> [u8; 32] {
    let mut b = Vec::new();
    b.extend_from_slice(&keccak(
        b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
    ));
    b.extend_from_slice(&keccak(b"zkapi CreditVault"));
    b.extend_from_slice(&keccak(b"1"));
    b.extend_from_slice(&word_u64(chain_id));
    b.extend_from_slice(&word_addr(vault));
    keccak(&b)
}

pub fn exit_digest(
    chain_id: u64,
    vault: &[u8; 20],
    denomination: u8,
    exit_nullifier: &[u8; 32],
    refund: u32,
    recipient: &[u8; 20],
    deadline: u64,
) -> [u8; 32] {
    let mut s = Vec::new();
    s.extend_from_slice(&keccak(
        b"Exit(uint8 denomination,bytes32 exitNullifier,uint32 refundCredits,address recipient,uint256 deadline)",
    ));
    s.extend_from_slice(&word_u64(denomination as u64));
    s.extend_from_slice(exit_nullifier);
    s.extend_from_slice(&word_u64(refund as u64));
    s.extend_from_slice(&word_addr(recipient));
    s.extend_from_slice(&word_u64(deadline));
    let mut m = vec![0x19, 0x01];
    m.extend_from_slice(&domain_separator(chain_id, vault));
    m.extend_from_slice(&keccak(&s));
    keccak(&m)
}

/// Signed exit voucher, as returned by `POST /v1/exit`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Voucher {
    pub denomination: u8,
    pub exit_nullifier: [u8; 32],
    pub refund_credits: u32,
    pub used_credits: u32,
    pub recipient: [u8; 20],
    pub deadline: u64,
    pub v: u8,
    pub r: [u8; 32],
    pub s: [u8; 32],
}

impl Voucher {
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        key: &SigningKey,
        chain_id: u64,
        vault: &[u8; 20],
        denomination: u8,
        exit_nullifier: [u8; 32],
        refund_credits: u32,
        used_credits: u32,
        recipient: [u8; 20],
        deadline: u64,
    ) -> Result<Self, String> {
        let digest = exit_digest(chain_id, vault, denomination, &exit_nullifier, refund_credits, &recipient, deadline);
        let (sig, rec) = key.sign_prehash_recoverable(&digest).map_err(|e| e.to_string())?;
        // Low-s form (the vault rejects high s); flipping s flips the recovery parity.
        let (sig, flipped) = match sig.normalize_s() {
            Some(low) => (low, true),
            None => (sig, false),
        };
        let parity = (rec.is_y_odd() ^ flipped) as u8;
        let b = sig.to_bytes();
        Ok(Voucher {
            denomination,
            exit_nullifier,
            refund_credits,
            used_credits,
            recipient,
            deadline,
            v: 27 + parity,
            r: b[..32].try_into().unwrap(),
            s: b[32..].try_into().unwrap(),
        })
    }

    pub fn to_json(&self) -> Value {
        json!({
            "denomination": self.denomination,
            "exit_nullifier": format!("0x{}", hex::encode(self.exit_nullifier)),
            "refund_credits": self.refund_credits,
            "used_credits": self.used_credits,
            "recipient": format!("0x{}", hex::encode(self.recipient)),
            "deadline": self.deadline,
            "v": self.v,
            "r": format!("0x{}", hex::encode(self.r)),
            "s": format!("0x{}", hex::encode(self.s)),
        })
    }

    pub fn from_json(v: &Value) -> Option<Self> {
        let h = |k: &str| -> Option<Vec<u8>> { hex::decode(v[k].as_str()?.trim_start_matches("0x")).ok() };
        Some(Voucher {
            denomination: v["denomination"].as_u64()? as u8,
            exit_nullifier: h("exit_nullifier")?.try_into().ok()?,
            refund_credits: v["refund_credits"].as_u64()? as u32,
            used_credits: v["used_credits"].as_u64()? as u32,
            recipient: h("recipient")?.try_into().ok()?,
            deadline: v["deadline"].as_u64()?,
            v: v["v"].as_u64()? as u8,
            r: h("r")?.try_into().ok()?,
            s: h("s")?.try_into().ok()?,
        })
    }

    /// Calldata of `CreditVault.exit`.
    pub fn exit_call(&self) -> Vec<u8> {
        let mut out = abi::selector("exit(uint8,bytes32,uint32,address,uint256,uint8,bytes32,bytes32)").to_vec();
        out.extend_from_slice(&word_u64(self.denomination as u64));
        out.extend_from_slice(&self.exit_nullifier);
        out.extend_from_slice(&word_u64(self.refund_credits as u64));
        out.extend_from_slice(&word_addr(&self.recipient));
        out.extend_from_slice(&word_u64(self.deadline));
        out.extend_from_slice(&word_u64(self.v as u64));
        out.extend_from_slice(&self.r);
        out.extend_from_slice(&self.s);
        out
    }
}

/// Sends a transaction signed by `key` (the provider key) and returns the receipt.
pub fn send_signed(vault: &Vault, key: &SigningKey, data: Vec<u8>) -> Result<Value, Error> {
    let from = address_of(key);
    let gas_hex = vault.rpc.call(
        "eth_estimateGas",
        json!([{"from": credit_client::rpc::hx(&from), "to": credit_client::rpc::hx(&vault.address), "data": credit_client::rpc::hx(&data)}]),
    )?;
    let gas = credit_client::rpc::parse_u64(&gas_hex)? * 6 / 5 + 10_000;
    let gas_price = vault.gas_price()?;
    let max_fee = gas_price * 2 + 1;
    let tx = Tx1559 {
        chain_id: vault.chain_id,
        nonce: vault.nonce(&from)?,
        max_priority_fee: max_fee.min(1_000_000_000),
        max_fee,
        gas,
        to: vault.address,
        value: 0,
        data,
    };
    let raw = tx.sign(key).map_err(Error::Chain)?;
    chain::send_raw(&vault.rpc, &raw)
}
