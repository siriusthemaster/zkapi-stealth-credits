//! ERC-8441 scheme 3 (schemeId 3): secp256k1 ECDH combined with ML-KEM-768.
//!
//! This is an independent Rust implementation written for this repository. It follows the
//! sections of ERC-8441 as implemented by erc8441-ts (commit
//! e71f3cad4ee93c942022737ea3a4868c0957efa6) and is checked against that project's 12
//! known-answer vectors in `fixtures/erc8441-scheme3-known-answers.json`.
//!
//! The credit vault uses it for one thing: the client pays a deposit to a one-time stealth
//! address of its own meta-address, and the note secrets of the credit are derived from the
//! one-time private key. A client that holds only its keygen seed can find its notes again by
//! scanning announcements (view tag first, then the full address check).

use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{AffinePoint, ProjectivePoint, PublicKey, Scalar, SecretKey, U256};
use kem::Decapsulate;
use ml_kem::{EncapsulateDeterministic, EncodedSizeUser, KemCore, MlKem768, B32};
use sha2::{Digest as _, Sha256};
use sha3::{Keccak256, Sha3_256};

pub const SCHEME_ID: u8 = 3;
pub const DS_COMBINER: &[u8] = b"pq-stealth/hybrid-payment/v1";
pub const DS_OFFSET: &[u8] = b"pq-stealth/offset/v1";
pub const DS_VIEW_TAG: &[u8] = b"pq-stealth/view-tag/v1";
pub const EK_LENGTH: usize = 1184;
pub const CT_LENGTH: usize = 1088;
pub const POINT_LENGTH: usize = 33;
pub const META_ADDRESS_LENGTH: usize = 2 * POINT_LENGTH + EK_LENGTH;
/// `epk(33) || ct(1088)`, the bytes that go into the announcement.
pub const ANNOUNCED_KEY_LENGTH: usize = POINT_LENGTH + CT_LENGTH;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StealthError {
    InvalidScalar,
    InvalidPoint,
    BadLength,
    NoValidOffset,
}

/// Keys produced from a 128-byte keygen seed `spending(32) || viewing(32) || d(32) || z(32)`.
#[derive(Clone)]
pub struct Keys {
    pub spending_key: [u8; 32],
    pub viewing_key: [u8; 32],
    pub kem_d: [u8; 32],
    pub kem_z: [u8; 32],
    pub meta_address: Vec<u8>,
}

/// What the sender gets for one payment.
#[derive(Clone, Debug)]
pub struct Payment {
    pub stealth_address: [u8; 20],
    pub announced_key: Vec<u8>,
    pub view_tag: u8,
    pub shared_secret: [u8; 32],
}

fn scalar_from_bytes(bytes: &[u8; 32]) -> Result<Scalar, StealthError> {
    let sk = SecretKey::from_slice(bytes).map_err(|_| StealthError::InvalidScalar)?;
    Ok(*sk.to_nonzero_scalar())
}

fn compressed(point: &ProjectivePoint) -> [u8; 33] {
    let enc = point.to_affine().to_encoded_point(true);
    let mut out = [0u8; 33];
    out.copy_from_slice(enc.as_bytes());
    out
}

fn parse_point(bytes: &[u8]) -> Result<ProjectivePoint, StealthError> {
    if bytes.len() != POINT_LENGTH {
        return Err(StealthError::BadLength);
    }
    let pk = PublicKey::from_sec1_bytes(bytes).map_err(|_| StealthError::InvalidPoint)?;
    Ok(pk.to_projective())
}

/// `keccak256(uncompressed(P)[1..65])[12..32]`.
pub fn address_of(point: &ProjectivePoint) -> [u8; 20] {
    let affine: AffinePoint = point.to_affine();
    let enc = affine.to_encoded_point(false);
    let digest = Keccak256::digest(&enc.as_bytes()[1..]);
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest[12..]);
    out
}

fn ecdh_x(secret: &Scalar, public: &ProjectivePoint) -> [u8; 32] {
    let shared = (*public * secret).to_affine().to_encoded_point(true);
    let mut out = [0u8; 32];
    out.copy_from_slice(&shared.as_bytes()[1..]);
    out
}

/// `SHA3-256(DS || ss_ec || ss_pq || epk || ct || viewing_pk || ek)`.
fn combine(
    ss_ec: &[u8],
    ss_pq: &[u8],
    epk: &[u8],
    ct: &[u8],
    viewing_pk: &[u8],
    ek: &[u8],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    for part in [DS_COMBINER, ss_ec, ss_pq, epk, ct, viewing_pk, ek] {
        h.update(part);
    }
    h.finalize().into()
}

/// `view_tag(ss) = SHA256("pq-stealth/view-tag/v1" || ss)[0]`.
pub fn view_tag(shared_secret: &[u8; 32]) -> u8 {
    let mut h = Sha256::new();
    h.update(DS_VIEW_TAG);
    h.update(shared_secret);
    h.finalize()[0]
}

/// `H(ss)`: `SHA256("pq-stealth/offset/v1" || ss)` read as an integer, or an error when it is not in `1..n-1`.
pub fn offset(shared_secret: &[u8; 32]) -> Result<Scalar, StealthError> {
    let mut h = Sha256::new();
    h.update(DS_OFFSET);
    h.update(shared_secret);
    let base: [u8; 32] = h.finalize().into();
    SecretKey::from_slice(&base)
        .map(|sk| *sk.to_nonzero_scalar())
        .map_err(|_| StealthError::NoValidOffset)
}

pub fn generate_keys(seed: &[u8; 128]) -> Result<Keys, StealthError> {
    let mut spending_key = [0u8; 32];
    let mut viewing_key = [0u8; 32];
    let mut kem_d = [0u8; 32];
    let mut kem_z = [0u8; 32];
    spending_key.copy_from_slice(&seed[0..32]);
    viewing_key.copy_from_slice(&seed[32..64]);
    kem_d.copy_from_slice(&seed[64..96]);
    kem_z.copy_from_slice(&seed[96..128]);
    let s = scalar_from_bytes(&spending_key)?;
    let v = scalar_from_bytes(&viewing_key)?;
    let (_, ek) = MlKem768::generate_deterministic(&B32::from(kem_d), &B32::from(kem_z));
    let mut meta_address = Vec::with_capacity(META_ADDRESS_LENGTH);
    meta_address.extend_from_slice(&compressed(&(ProjectivePoint::GENERATOR * s)));
    meta_address.extend_from_slice(&compressed(&(ProjectivePoint::GENERATOR * v)));
    meta_address.extend_from_slice(ek.as_bytes().as_slice());
    Ok(Keys {
        spending_key,
        viewing_key,
        kem_d,
        kem_z,
        meta_address,
    })
}

/// Sender side with fixed randomness (`esk`, `m`). Callers draw both from a CSPRNG.
pub fn pay(meta_address: &[u8], esk: &[u8; 32], m: &[u8; 32]) -> Result<Payment, StealthError> {
    if meta_address.len() != META_ADDRESS_LENGTH {
        return Err(StealthError::BadLength);
    }
    let spending_pk = parse_point(&meta_address[0..33])?;
    let viewing_pk_bytes = &meta_address[33..66];
    let viewing_pk = parse_point(viewing_pk_bytes)?;
    let ek_bytes = &meta_address[66..];
    let ek_arr = ml_kem::Encoded::<<MlKem768 as KemCore>::EncapsulationKey>::try_from(ek_bytes)
        .map_err(|_| StealthError::BadLength)?;
    let ek = <MlKem768 as KemCore>::EncapsulationKey::from_bytes(&ek_arr);
    let (ct, ss_pq) = ek
        .encapsulate_deterministic(&B32::from(*m))
        .map_err(|_| StealthError::BadLength)?;
    let e = scalar_from_bytes(esk)?;
    let epk = compressed(&(ProjectivePoint::GENERATOR * e));
    let ss_ec = ecdh_x(&e, &viewing_pk);
    let ss = combine(
        &ss_ec,
        ss_pq.as_slice(),
        &epk,
        ct.as_slice(),
        viewing_pk_bytes,
        ek_bytes,
    );
    let h = offset(&ss)?;
    let stealth_point = spending_pk + ProjectivePoint::GENERATOR * h;
    let mut announced_key = Vec::with_capacity(ANNOUNCED_KEY_LENGTH);
    announced_key.extend_from_slice(&epk);
    announced_key.extend_from_slice(ct.as_slice());
    Ok(Payment {
        stealth_address: address_of(&stealth_point),
        announced_key,
        view_tag: view_tag(&ss),
        shared_secret: ss,
    })
}

/// Recipient side. Returns the one-time private key when the announcement is for `keys`, and
/// `None` when the view tag or the derived address does not match (the usual case for
/// announcements that belong to somebody else).
pub fn scan(
    keys: &Keys,
    stealth_address: &[u8; 20],
    announced_key: &[u8],
    metadata: &[u8],
) -> Option<[u8; 32]> {
    if announced_key.len() != ANNOUNCED_KEY_LENGTH || metadata.is_empty() {
        return None;
    }
    let epk_bytes = &announced_key[..POINT_LENGTH];
    let ct_bytes = &announced_key[POINT_LENGTH..];
    let epk = parse_point(epk_bytes).ok()?;
    let v = scalar_from_bytes(&keys.viewing_key).ok()?;
    let (dk, ek) = MlKem768::generate_deterministic(&B32::from(keys.kem_d), &B32::from(keys.kem_z));
    let ct = ml_kem::Ciphertext::<MlKem768>::try_from(ct_bytes).ok()?;
    let ss_pq = dk.decapsulate(&ct).ok()?;
    let viewing_pk = compressed(&(ProjectivePoint::GENERATOR * v));
    let ss_ec = ecdh_x(&v, &epk);
    let ss = combine(
        &ss_ec,
        ss_pq.as_slice(),
        epk_bytes,
        ct_bytes,
        &viewing_pk,
        ek.as_bytes().as_slice(),
    );
    if view_tag(&ss) != metadata[0] {
        return None;
    }
    let h = offset(&ss).ok()?;
    let s = scalar_from_bytes(&keys.spending_key).ok()?;
    let sk = s + h;
    if bool::from(sk.is_zero()) {
        return None;
    }
    if &address_of(&(ProjectivePoint::GENERATOR * sk)) != stealth_address {
        return None;
    }
    Some(sk.to_bytes().into())
}

/// Reads a 32-byte big-endian value as a scalar mod n (test helper for key checks).
pub fn scalar_mod_n(bytes: &[u8; 32]) -> Scalar {
    <Scalar as Reduce<U256>>::reduce_bytes(&(*bytes).into())
}
