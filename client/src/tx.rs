//! EIP-1559 transaction signing for the one-time stealth address, so that a deposit is sent by the
//! stealth address itself and not by the account that funded it.

use k256::ecdsa::SigningKey;

use crate::abi::keccak;

fn rlp_bytes(b: &[u8], out: &mut Vec<u8>) {
    if b.len() == 1 && b[0] < 0x80 {
        out.push(b[0]);
    } else {
        rlp_len(b.len(), 0x80, out);
        out.extend_from_slice(b);
    }
}

fn rlp_len(len: usize, base: u8, out: &mut Vec<u8>) {
    if len < 56 {
        out.push(base + len as u8);
    } else {
        let be = (len as u64).to_be_bytes();
        let skip = be.iter().take_while(|&&x| x == 0).count();
        out.push(base + 55 + (8 - skip) as u8);
        out.extend_from_slice(&be[skip..]);
    }
}

fn rlp_uint(v: u128, out: &mut Vec<u8>) {
    let be = v.to_be_bytes();
    let skip = be.iter().take_while(|&&x| x == 0).count();
    rlp_bytes(&be[skip..], out);
}

fn rlp_list(items: &[u8], out: &mut Vec<u8>) {
    rlp_len(items.len(), 0xc0, out);
    out.extend_from_slice(items);
}

pub struct Tx1559 {
    pub chain_id: u64,
    pub nonce: u64,
    pub max_priority_fee: u128,
    pub max_fee: u128,
    pub gas: u64,
    pub to: [u8; 20],
    pub value: u128,
    pub data: Vec<u8>,
}

impl Tx1559 {
    fn fields(&self) -> Vec<u8> {
        let mut f = Vec::new();
        rlp_uint(self.chain_id as u128, &mut f);
        rlp_uint(self.nonce as u128, &mut f);
        rlp_uint(self.max_priority_fee, &mut f);
        rlp_uint(self.max_fee, &mut f);
        rlp_uint(self.gas as u128, &mut f);
        rlp_bytes(&self.to, &mut f);
        rlp_uint(self.value, &mut f);
        rlp_bytes(&self.data, &mut f);
        rlp_list(&[], &mut f);
        f
    }

    /// Returns the raw signed transaction `0x02 || rlp([..., yParity, r, s])`.
    pub fn sign(&self, key: &SigningKey) -> Result<Vec<u8>, String> {
        let mut unsigned = vec![0x02];
        rlp_list(&self.fields(), &mut unsigned);
        let digest = keccak(&unsigned);
        let (sig, rec) = key
            .sign_prehash_recoverable(&digest)
            .map_err(|e| e.to_string())?;
        // Low-s form; flipping s flips the recovery parity.
        let (sig, flipped) = match sig.normalize_s() {
            Some(low) => (low, true),
            None => (sig, false),
        };
        let parity = rec.is_y_odd() ^ flipped;
        let bytes = sig.to_bytes();
        let mut f = self.fields();
        rlp_uint(parity as u128, &mut f);
        let r = &bytes[..32];
        let s = &bytes[32..];
        rlp_bytes(strip(r), &mut f);
        rlp_bytes(strip(s), &mut f);
        let mut out = vec![0x02];
        rlp_list(&f, &mut out);
        Ok(out)
    }
}

fn strip(b: &[u8]) -> &[u8] {
    let skip = b.iter().take_while(|&&x| x == 0).count();
    &b[skip..]
}
