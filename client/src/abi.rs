//! The few ABI encodings the client needs, written by hand.

use sha3::{Digest, Keccak256};

pub fn keccak(data: &[u8]) -> [u8; 32] {
    Keccak256::digest(data).into()
}

pub fn selector(sig: &str) -> [u8; 4] {
    keccak(sig.as_bytes())[..4].try_into().unwrap()
}

pub fn word_u64(v: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

pub fn word_u128(v: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[16..].copy_from_slice(&v.to_be_bytes());
    w
}

pub fn word_addr(a: &[u8; 20]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}

fn bytes_tail(b: &[u8]) -> Vec<u8> {
    let mut out = word_u64(b.len() as u64).to_vec();
    out.extend_from_slice(b);
    out.resize(32 + b.len().div_ceil(32) * 32, 0);
    out
}

/// `deposit(uint8,bytes32,address,bytes,bytes)` calldata.
pub fn deposit_call(
    denomination: u8,
    commitment: &[u8; 32],
    stealth: &[u8; 20],
    announced_key: &[u8],
    metadata: &[u8],
) -> Vec<u8> {
    let a = bytes_tail(announced_key);
    let m = bytes_tail(metadata);
    let mut out = selector("deposit(uint8,bytes32,address,bytes,bytes)").to_vec();
    out.extend_from_slice(&word_u64(denomination as u64));
    out.extend_from_slice(commitment);
    out.extend_from_slice(&word_addr(stealth));
    out.extend_from_slice(&word_u64(5 * 32));
    out.extend_from_slice(&word_u64((5 * 32 + a.len()) as u64));
    out.extend_from_slice(&a);
    out.extend_from_slice(&m);
    out
}

/// Calldata for a view with one static argument word.
pub fn call1(sig: &str, arg: [u8; 32]) -> Vec<u8> {
    let mut out = selector(sig).to_vec();
    out.extend_from_slice(&arg);
    out
}

pub fn call0(sig: &str) -> Vec<u8> {
    selector(sig).to_vec()
}

/// Constructor arguments of `CreditVault(address,address,uint256,uint32[3])`.
pub fn vault_constructor(asset: &[u8; 20], provider: &[u8; 20], price: u128, credits: [u32; 3]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&word_addr(asset));
    out.extend_from_slice(&word_addr(provider));
    out.extend_from_slice(&word_u128(price));
    for c in credits {
        out.extend_from_slice(&word_u64(c as u64));
    }
    out
}

/// `recordSpends(bytes32[])` calldata.
pub fn record_spends_call(nullifiers: &[[u8; 32]]) -> Vec<u8> {
    let mut out = selector("recordSpends(bytes32[])").to_vec();
    out.extend_from_slice(&word_u64(32));
    out.extend_from_slice(&word_u64(nullifiers.len() as u64));
    for n in nullifiers {
        out.extend_from_slice(n);
    }
    out
}

pub fn read_word(data: &[u8], i: usize) -> Option<[u8; 32]> {
    data.get(i * 32..i * 32 + 32).map(|s| s.try_into().unwrap())
}

pub fn word_to_u64(w: &[u8; 32]) -> Option<u64> {
    if w[..24].iter().any(|&b| b != 0) {
        return None;
    }
    Some(u64::from_be_bytes(w[24..].try_into().unwrap()))
}

/// Reads a dynamic `bytes` whose offset sits in head word `i`.
pub fn read_bytes(data: &[u8], i: usize) -> Option<Vec<u8>> {
    let off = word_to_u64(&read_word(data, i)?)? as usize;
    let len = word_to_u64(&data.get(off..off + 32)?.try_into().ok()?)? as usize;
    data.get(off + 32..off + 32 + len).map(|s| s.to_vec())
}
