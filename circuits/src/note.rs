//! Credit notes, domain separation and the hashes used both natively and inside the AIR.
//!
//! Every hash is one Rescue permutation of `rate(4) || capacity(2)` with the capacity set to
//! `(domain, tag)`. `domain` binds the chain id and the vault address; `tag` separates uses.
//!
//! | value              | rate input                    | tag |
//! |--------------------|-------------------------------|-----|
//! | commitment C       | nk, s, credits, 0             | 1   |
//! | Merkle node        | left(2), right(2)             | 2   |
//! | credit nullifier   | K(2), slot, 0                 | 3   |
//! | rate nullifier     | nk, audience, epoch, rate slot| 4   |
//! | credit key K       | nk, 0, 0, 0                   | 5   |

use sha3::{Digest as _, Keccak256};
use winterfell::math::{fields::f128::BaseElement, FieldElement, StarkField};

use crate::rescue;

pub type F = BaseElement;
pub type Digest2 = [F; 2];

pub const TAG_COMMITMENT: u128 = 1;
pub const TAG_NODE: u128 = 2;
pub const TAG_CREDIT_NULLIFIER: u128 = 3;
pub const TAG_RATE_NULLIFIER: u128 = 4;
pub const TAG_CREDIT_KEY: u128 = 5;

/// Field modulus `2^128 - 45 * 2^40 + 1`.
pub const MODULUS: u128 = F::MODULUS;

/// Label hashed with the chain id and vault address. Must match `CreditVault.DOMAIN_LABEL`.
pub const DOMAIN_LABEL: &[u8] = b"zkapi-credit-vault/domain/v1";

fn u256_be(v: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..].copy_from_slice(&v.to_be_bytes());
    out
}

/// `uint256(keccak256(abi.encode(keccak256(DOMAIN_LABEL), chainId, vault))) % p`, as in the vault.
pub fn domain_element(chain_id: u64, vault: &[u8; 20]) -> F {
    let mut h = Keccak256::new();
    h.update(Keccak256::digest(DOMAIN_LABEL));
    h.update(u256_be(chain_id));
    let mut addr = [0u8; 32];
    addr[12..].copy_from_slice(vault);
    h.update(addr);
    let digest: [u8; 32] = h.finalize().into();
    F::new(reduce_u256_be(&digest))
}

/// Big-endian 256-bit integer mod p (matches Solidity `uint256(x) % P`).
pub fn reduce_u256_be(bytes: &[u8; 32]) -> u128 {
    // x = hi * 2^128 + lo; 2^128 mod p = 45 * 2^40 - 1.
    let hi = u128::from_be_bytes(bytes[..16].try_into().unwrap());
    let lo = u128::from_be_bytes(bytes[16..].try_into().unwrap());
    let r = F::new(2u128.pow(40) * 45 - 1);
    let v = F::new(hi % MODULUS) * r + F::new(lo % MODULUS);
    v.as_int()
}

/// Packs a digest into the bytes32 the vault stores: `uint256(d0) << 128 | uint256(d1)`.
pub fn pack(d: &Digest2) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&d[0].as_int().to_be_bytes());
    out[16..].copy_from_slice(&d[1].as_int().to_be_bytes());
    out
}

pub fn unpack(b: &[u8; 32]) -> Option<Digest2> {
    let hi = u128::from_be_bytes(b[..16].try_into().unwrap());
    let lo = u128::from_be_bytes(b[16..].try_into().unwrap());
    if hi >= MODULUS || lo >= MODULUS {
        return None;
    }
    Some([F::new(hi), F::new(lo)])
}

fn t(tag: u128) -> F {
    F::new(tag)
}

pub fn commitment(domain: F, nk: F, s: F, credits: u32) -> Digest2 {
    rescue::compress(
        [nk, s, F::new(credits as u128), F::ZERO],
        [domain, t(TAG_COMMITMENT)],
    )
}

pub fn node(domain: F, left: &Digest2, right: &Digest2) -> Digest2 {
    rescue::compress(
        [left[0], left[1], right[0], right[1]],
        [domain, t(TAG_NODE)],
    )
}

pub fn credit_key(domain: F, nk: F) -> Digest2 {
    rescue::compress([nk, F::ZERO, F::ZERO, F::ZERO], [domain, t(TAG_CREDIT_KEY)])
}

pub fn credit_nullifier(domain: F, key: &Digest2, slot: u32) -> Digest2 {
    rescue::compress(
        [key[0], key[1], F::new(slot as u128), F::ZERO],
        [domain, t(TAG_CREDIT_NULLIFIER)],
    )
}

pub fn rate_nullifier(domain: F, nk: F, audience: F, epoch: u64, rate_slot: u32) -> Digest2 {
    rescue::compress(
        [
            nk,
            audience,
            F::new(epoch as u128),
            F::new(rate_slot as u128),
        ],
        [domain, t(TAG_RATE_NULLIFIER)],
    )
}

/// `keccak256(pack(K))`, the exit nullifier the vault records. Computed by the provider.
pub fn exit_nullifier(key: &Digest2) -> [u8; 32] {
    Keccak256::digest(pack(key)).into()
}

/// Secrets of one credit note.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Note {
    pub nk: F,
    pub s: F,
    pub credits: u32,
}

fn field_from_label(label: &[u8], key: &[u8; 32]) -> F {
    let mut h = Keccak256::new();
    h.update(label);
    h.update(key);
    let d: [u8; 32] = h.finalize().into();
    F::new(reduce_u256_be(&d))
}

impl Note {
    /// Note secrets derived from the one-time stealth private key of the deposit, so that a client
    /// that can scan its announcements can rebuild its notes from the keygen seed alone.
    pub fn from_stealth_key(stealth_key: &[u8; 32], credits: u32) -> Self {
        Note {
            nk: field_from_label(b"zkapi-credit/nk/v1", stealth_key),
            s: field_from_label(b"zkapi-credit/blind/v1", stealth_key),
            credits,
        }
    }

    pub fn commitment(&self, domain: F) -> Digest2 {
        commitment(domain, self.nk, self.s, self.credits)
    }
}

/// Maps arbitrary bytes (an audience name, a request body) to a field element.
pub fn field_from_bytes(label: &[u8], data: &[u8]) -> F {
    let mut h = Keccak256::new();
    h.update(label);
    h.update(data);
    let d: [u8; 32] = h.finalize().into();
    F::new(reduce_u256_be(&d))
}
