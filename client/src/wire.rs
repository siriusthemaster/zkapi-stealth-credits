//! Request envelope: the public inputs and the proof an agent attaches to one API request.
//! It carries no address, no commitment and no other value that repeats across requests of the
//! same note, except the denomination size, the shared tree root and the epoch.

use credit_stark::air::{Mode, PublicInputs};
use credit_stark::note::{Digest2, F};
use serde::{Deserialize, Serialize};
use winterfell::math::StarkField;
use winterfell::Proof;

use crate::error::Error;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Envelope {
    pub v: u32,
    pub mode: u8,
    pub root: [String; 2],
    pub domain: String,
    pub credits: u32,
    pub rate_limit: u32,
    pub audience: String,
    pub epoch: u64,
    pub request: [String; 2],
    pub credit_nullifier: [String; 2],
    pub rate_nullifier: [String; 2],
    pub credit_key: [String; 2],
    /// winterfell proof bytes, hex.
    pub proof: String,
}

fn fe(x: F) -> String {
    x.as_int().to_string()
}

fn d2(d: &Digest2) -> [String; 2] {
    [fe(d[0]), fe(d[1])]
}

fn pf(s: &str) -> Result<F, Error> {
    let v: u128 = s.parse().map_err(|_| Error::Proof(format!("bad field element {s}")))?;
    if v >= F::MODULUS {
        return Err(Error::Proof("field element not canonical".into()));
    }
    Ok(F::new(v))
}

fn pd(a: &[String; 2]) -> Result<Digest2, Error> {
    Ok([pf(&a[0])?, pf(&a[1])?])
}

impl Envelope {
    pub fn new(pi: &PublicInputs, proof: &Proof) -> Self {
        Envelope {
            v: 1,
            mode: pi.mode as u8,
            root: d2(&pi.root),
            domain: fe(pi.domain),
            credits: pi.credits,
            rate_limit: pi.rate_limit,
            audience: fe(pi.audience),
            epoch: pi.epoch,
            request: d2(&pi.request),
            credit_nullifier: d2(&pi.credit_nullifier),
            rate_nullifier: d2(&pi.rate_nullifier),
            credit_key: d2(&pi.credit_key),
            proof: hex::encode(proof.to_bytes()),
        }
    }

    pub fn public_inputs(&self) -> Result<PublicInputs, Error> {
        if self.v != 1 {
            return Err(Error::Proof("unknown envelope version".into()));
        }
        Ok(PublicInputs {
            mode: match self.mode {
                0 => Mode::Spend,
                1 => Mode::Exit,
                _ => return Err(Error::Proof("bad mode".into())),
            },
            root: pd(&self.root)?,
            domain: pf(&self.domain)?,
            credits: self.credits,
            rate_limit: self.rate_limit,
            audience: pf(&self.audience)?,
            epoch: self.epoch,
            request: pd(&self.request)?,
            credit_nullifier: pd(&self.credit_nullifier)?,
            rate_nullifier: pd(&self.rate_nullifier)?,
            credit_key: pd(&self.credit_key)?,
        })
    }

    pub fn proof(&self) -> Result<Proof, Error> {
        let b = hex::decode(&self.proof).map_err(|e| Error::Proof(e.to_string()))?;
        Proof::from_bytes(&b).map_err(|e| Error::Proof(e.to_string()))
    }

    pub fn proof_len(&self) -> usize {
        self.proof.len() / 2
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("envelope serializes")
    }

    pub fn from_json(s: &str) -> Result<Self, Error> {
        serde_json::from_str(s).map_err(|e| Error::Proof(e.to_string()))
    }
}
