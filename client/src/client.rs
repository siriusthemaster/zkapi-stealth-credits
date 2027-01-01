//! The agent client: deposit through an ERC-8441 stealth payment, scan, build credit witnesses,
//! reserve slots, prove each request, and keep all of it in encrypted state that can be rebuilt
//! from the keygen seed alone.

use std::path::Path;
use std::sync::Mutex;

use credit_stark::note::{self, Note, F};
use credit_stark::prover::{self, Witness};
use credit_stark::provider::{audience_element, request_digest, Reject};
use credit_stark::stealth::{self, Keys};
use std::collections::HashMap;

use credit_stark::tree::root_from_path;
use k256::ecdsa::SigningKey;
use winterfell::math::StarkField;
use zeroize::Zeroizing;

use crate::abi;
use crate::chain::{self, Vault};
use crate::error::Error;
use crate::state::{NoteRecord, RateRecord, State, Store};
use crate::treecache::TreeCache;
use crate::tx::Tx1559;
use crate::wire::Envelope;

/// After a restore, slots are probed against the vault's settled nullifiers until this many
/// consecutive slots are unsettled.
pub const RESTORE_GAP: u32 = 8;
/// Gas limit of a deposit sent from the stealth address (measured use is below 200,000).
pub const DEPOSIT_GAS: u64 = 400_000;

/// What the agent needs to know about one provider endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderParams {
    pub audience: String,
    pub rate_limit: u32,
    pub epoch: u64,
}

impl ProviderParams {
    pub fn audience_element(&self) -> F {
        audience_element(&self.audience)
    }
}

/// Slots handed out for one request. Persisted before proving, so a crash never reuses them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reservation {
    pub commitment: String,
    pub slot: u32,
    pub rate_slot: u32,
    pub audience: F,
    pub epoch: u64,
    pub rate_limit: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    pub from_block: u64,
    pub to_block: u64,
    pub deposits_seen: usize,
    pub notes_found: usize,
    /// Announcements addressed to this seed whose commitment is not derived from the one-time key.
    pub foreign_commitments: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepositReceipt {
    pub denomination: u8,
    pub credits: u32,
    pub leaf_index: u32,
    pub block: u64,
    pub stealth_address: [u8; 20],
    /// `gasUsed` of the deposit transaction sent from the stealth address.
    pub gas_used: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Balance {
    pub notes: usize,
    pub total_credits: u64,
    pub unused_credits: u64,
}

pub struct Client {
    keys: Keys,
    store: Store,
    vault: Vault,
    domain: F,
    state: Mutex<State>,
    /// Rescue trees per denomination, rebuilt from `State::leaves` on demand (public data).
    trees: Mutex<HashMap<u8, TreeCache>>,
}

fn random32() -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut b = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(b.as_mut()).map_err(|e| Error::Stealth(e.to_string()))?;
    Ok(b)
}

fn key32(hex_key: &str) -> Result<Zeroizing<[u8; 32]>, Error> {
    let v = Zeroizing::new(hex::decode(hex_key).map_err(|_| Error::State("bad key".into()))?);
    let mut out = Zeroizing::new([0u8; 32]);
    if v.len() != 32 {
        return Err(Error::State("bad key length".into()));
    }
    out.copy_from_slice(&v);
    Ok(out)
}

fn commit_bytes(hex_c: &str) -> Result<[u8; 32], Error> {
    hex::decode(hex_c)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| Error::State("bad commitment".into()))
}

/// A fresh random 128-byte keygen seed whose two secp256k1 keys are valid.
pub fn new_seed() -> Result<Zeroizing<[u8; 128]>, Error> {
    loop {
        let mut s = Zeroizing::new([0u8; 128]);
        getrandom::getrandom(s.as_mut()).map_err(|e| Error::Stealth(e.to_string()))?;
        if stealth::generate_keys(&s).is_ok() {
            return Ok(s);
        }
    }
}

impl Client {
    /// Opens (or creates) the encrypted state in `dir`. With an empty `dir` this is a restore:
    /// the next `sync` rebuilds every note from the seed and the chain, starting at `start_block`.
    pub fn open(seed: &[u8; 128], dir: &Path, vault: Vault, start_block: u64) -> Result<Self, Error> {
        let keys = stealth::generate_keys(seed).map_err(|e| Error::Stealth(format!("{e:?}")))?;
        let store = Store::new(dir, seed, vault.chain_id, &vault.address);
        let state = match store.load()? {
            Some(st) => {
                if st.chain_id != vault.chain_id || st.vault != hex::encode(vault.address) {
                    return Err(Error::State("state belongs to another vault".into()));
                }
                st
            }
            None => State::empty(vault.chain_id, &vault.address, start_block),
        };
        let on_chain = vault.domain_element()?;
        let domain = note::domain_element(vault.chain_id, &vault.address);
        if on_chain != domain.as_int() {
            return Err(Error::Chain("vault domain element differs from the local computation".into()));
        }
        Ok(Client {
            keys,
            store,
            vault,
            domain,
            state: Mutex::new(state),
            trees: Mutex::new(HashMap::new()),
        })
    }

    pub fn meta_address(&self) -> &[u8] {
        &self.keys.meta_address
    }

    pub fn domain(&self) -> F {
        self.domain
    }

    pub fn vault(&self) -> &Vault {
        &self.vault
    }

    pub fn state_path(&self) -> std::path::PathBuf {
        self.store.path()
    }

    /// Copy of the decrypted state (for inspection and tests; do not persist it).
    pub fn snapshot(&self) -> State {
        self.state.lock().unwrap().clone()
    }

    fn save(&self, st: &State) -> Result<(), Error> {
        self.store.save(st)
    }

    fn denomination_credits(&self, st: &mut State, den: u8) -> Result<u32, Error> {
        if let Some(c) = st.denominations.get(&den) {
            return Ok(*c);
        }
        let c = self.vault.credits(den)?;
        st.denominations.insert(den, c);
        Ok(c)
    }

    /// Scans new blocks: appends every deposit to the local copy of its tree, detects the ones
    /// addressed to this seed (view tag, then full stealth address check), rebuilds their notes
    /// and checks that the local trees match the vault's keccak roots.
    pub fn sync(&self) -> Result<SyncReport, Error> {
        let mut st = self.state.lock().unwrap();
        let head = self.vault.rpc.block_number()?;
        let from = st.scanned_to.map(|b| b + 1).unwrap_or(st.start_block);
        let mut rep = SyncReport {
            from_block: from,
            to_block: head,
            ..Default::default()
        };
        if from > head {
            return Ok(rep);
        }
        let events = self.vault.deposits(from, head)?;
        let mut new_notes = Vec::new();
        for ev in &events {
            let leaves = st.leaves.entry(ev.denomination).or_default();
            if ev.leaf_index as usize != leaves.len() {
                return Err(Error::Chain(format!(
                    "leaf {} of denomination {} out of order (have {})",
                    ev.leaf_index,
                    ev.denomination,
                    leaves.len()
                )));
            }
            leaves.push(hex::encode(ev.commitment));
            rep.deposits_seen += 1;
            let Some(sk) = stealth::scan(&self.keys, &ev.stealth_address, &ev.announced_key, &ev.metadata)
            else {
                continue;
            };
            let sk = Zeroizing::new(sk);
            let credits = self.denomination_credits(&mut st, ev.denomination)?;
            let nt = Note::from_stealth_key(&sk, credits);
            if note::pack(&nt.commitment(self.domain)) != ev.commitment {
                rep.foreign_commitments += 1;
                continue;
            }
            let c = hex::encode(ev.commitment);
            if st.notes.iter().any(|n| n.commitment == c) {
                continue;
            }
            st.notes.push(NoteRecord {
                denomination: ev.denomination,
                credits,
                leaf_index: ev.leaf_index,
                block: ev.block,
                commitment: c,
                stealth_key: hex::encode(&sk[..]),
                next_slot: 0,
                free_slots: Vec::new(),
                closed: false,
            });
            new_notes.push(st.notes.len() - 1);
            rep.notes_found += 1;
        }
        // The local trees must equal the vault's trees at `head`.
        for (den, leaves) in st.leaves.iter() {
            let packed: Vec<[u8; 32]> = leaves.iter().map(|h| commit_bytes(h)).collect::<Result<_, _>>()?;
            let expect = self.vault.root(*den)?;
            if chain::keccak_root(&packed) != expect || self.vault.size(*den)? as usize != packed.len() {
                return Err(Error::Chain(format!("local tree of denomination {den} differs from the vault")));
            }
        }
        // A restored note may already have settled spends: skip past them.
        for i in new_notes {
            self.skip_settled(&mut st.notes[i])?;
        }
        st.scanned_to = Some(head);
        self.save(&st)?;
        Ok(rep)
    }

    fn skip_settled(&self, n: &mut NoteRecord) -> Result<(), Error> {
        let sk = key32(&n.stealth_key)?;
        let nt = Note::from_stealth_key(&sk, n.credits);
        let key = note::credit_key(self.domain, nt.nk);
        let mut last_used: Option<u32> = None;
        let mut gap = 0;
        let mut slot = 0;
        while slot < n.credits && gap < RESTORE_GAP {
            let nc = note::pack(&note::credit_nullifier(self.domain, &key, slot));
            if self.vault.credit_nullifier_used(&nc)? {
                last_used = Some(slot);
                gap = 0;
            } else {
                gap += 1;
            }
            slot += 1;
        }
        if let Some(l) = last_used {
            let mut free = Vec::new();
            for s in 0..l {
                let nc = note::pack(&note::credit_nullifier(self.domain, &key, s));
                if !self.vault.credit_nullifier_used(&nc)? {
                    free.push(s);
                }
            }
            n.next_slot = l + 1;
            free.reverse();
            n.free_slots = free;
        }
        Ok(())
    }

    /// Deposits one denomination. `funder` (an unlocked account of the local node) pays the
    /// amount plus gas to a fresh one-time stealth address of this client's own meta-address; the
    /// stealth address then sends `CreditVault.deposit` itself, signed with its one-time key.
    pub fn deposit(&self, funder: &[u8; 20], denomination: u8) -> Result<DepositReceipt, Error> {
        let credits = {
            let mut st = self.state.lock().unwrap();
            self.denomination_credits(&mut st, denomination)?
        };
        let amount = self.vault.amount_of(denomination)?;
        let (pay, sk) = loop {
            let esk = random32()?;
            let m = random32()?;
            let Ok(pay) = stealth::pay(&self.keys.meta_address, &esk, &m) else { continue };
            let mut md = vec![pay.view_tag];
            md.push(0);
            if let Some(sk) = stealth::scan(&self.keys, &pay.stealth_address, &pay.announced_key, &md) {
                break (pay, Zeroizing::new(sk));
            }
        };
        let nt = Note::from_stealth_key(&sk, credits);
        let commitment = note::pack(&nt.commitment(self.domain));
        let data = abi::deposit_call(
            denomination,
            &commitment,
            &pay.stealth_address,
            &pay.announced_key,
            &[pay.view_tag, 0],
        );
        let gas_price = self.vault.gas_price()?;
        let max_fee = gas_price * 2 + 1;
        chain::send_unlocked(
            &self.vault.rpc,
            funder,
            Some(&pay.stealth_address),
            amount + DEPOSIT_GAS as u128 * max_fee,
            &[],
        )?;
        let tx = Tx1559 {
            chain_id: self.vault.chain_id,
            nonce: self.vault.nonce(&pay.stealth_address)?,
            max_priority_fee: max_fee.min(1_000_000_000),
            max_fee,
            gas: DEPOSIT_GAS,
            to: self.vault.address,
            value: amount,
            data,
        };
        let signing = SigningKey::from_slice(&sk[..]).map_err(|e| Error::Stealth(e.to_string()))?;
        let raw = tx.sign(&signing).map_err(Error::Stealth)?;
        let receipt = chain::send_raw(&self.vault.rpc, &raw)?;
        let block = crate::rpc::parse_u64(&receipt["blockNumber"])?;
        let gas_used = crate::rpc::parse_u64(&receipt["gasUsed"])?;
        let from = crate::rpc::addr(receipt["from"].as_str().unwrap_or(""))?;
        if from != pay.stealth_address {
            return Err(Error::Chain("deposit not sent by the stealth address".into()));
        }
        // Pick the note up through the normal scan path, so deposit and restore share one code path.
        self.sync()?;
        let st = self.state.lock().unwrap();
        let rec = st
            .notes
            .iter()
            .find(|n| n.commitment == hex::encode(commitment))
            .ok_or_else(|| Error::Chain("deposit not found by scan".into()))?;
        Ok(DepositReceipt {
            denomination,
            credits,
            leaf_index: rec.leaf_index,
            block,
            stealth_address: pay.stealth_address,
            gas_used,
        })
    }

    pub fn balance(&self) -> Balance {
        let st = self.state.lock().unwrap();
        Balance {
            notes: st.notes.len(),
            total_credits: st.notes.iter().map(|n| n.credits as u64).sum(),
            unused_credits: st.notes.iter().map(|n| n.unused() as u64).sum(),
        }
    }

    /// Reserves one credit slot and one rate slot for a request and persists the reservation.
    /// Errors: `Exhausted` when no note has credit left, `RateLimited` when every rate slot of
    /// this audience and epoch is taken.
    pub fn reserve(&self, p: &ProviderParams) -> Result<Reservation, Error> {
        let audience = p.audience_element();
        let aud = audience.as_int().to_string();
        let mut st = self.state.lock().unwrap();
        // Older epochs of this audience can never be used again.
        st.rate.retain(|r| r.audience != aud || r.epoch >= p.epoch);
        let ni = st
            .notes
            .iter()
            .position(|n| n.unused() > 0)
            .ok_or(Error::Exhausted)?;
        let ri = match st.rate.iter().position(|r| r.audience == aud && r.epoch == p.epoch) {
            Some(i) => i,
            None => {
                st.rate.push(RateRecord {
                    audience: aud.clone(),
                    epoch: p.epoch,
                    next: 0,
                    free: Vec::new(),
                });
                st.rate.len() - 1
            }
        };
        let r = &mut st.rate[ri];
        let rate_slot = if let Some(s) = r.free.pop() {
            s
        } else if r.next < p.rate_limit {
            r.next += 1;
            r.next - 1
        } else {
            return Err(Error::RateLimited { epoch: p.epoch });
        };
        let n = &mut st.notes[ni];
        let slot = if let Some(s) = n.free_slots.pop() {
            s
        } else {
            n.next_slot += 1;
            n.next_slot - 1
        };
        let res = Reservation {
            commitment: n.commitment.clone(),
            slot,
            rate_slot,
            audience,
            epoch: p.epoch,
            rate_limit: p.rate_limit,
        };
        self.save(&st)?;
        Ok(res)
    }

    /// Gives slots of a reservation back, for a request the provider did not accept.
    pub fn release(&self, r: &Reservation, credit_slot: bool, rate_slot: bool) -> Result<(), Error> {
        let aud = r.audience.as_int().to_string();
        let mut st = self.state.lock().unwrap();
        if credit_slot {
            if let Some(n) = st.notes.iter_mut().find(|n| n.commitment == r.commitment) {
                // A closed note (exit proved) never gets a slot back.
                if !n.closed && !n.free_slots.contains(&r.slot) && r.slot < n.next_slot {
                    n.free_slots.push(r.slot);
                }
            }
        }
        if rate_slot {
            if let Some(x) = st.rate.iter_mut().find(|x| x.audience == aud && x.epoch == r.epoch) {
                if !x.free.contains(&r.rate_slot) && r.rate_slot < x.next {
                    x.free.push(r.rate_slot);
                }
            }
        }
        self.save(&st)
    }

    /// Builds the credit witness of a reservation from the local tree copy.
    pub fn witness(&self, r: &Reservation) -> Result<(Witness, note::Digest2), Error> {
        let st = self.state.lock().unwrap();
        let rec = st
            .notes
            .iter()
            .find(|n| n.commitment == r.commitment)
            .ok_or_else(|| Error::State("unknown note".into()))?;
        let sk = key32(&rec.stealth_key)?;
        let nt = Note::from_stealth_key(&sk, rec.credits);
        let leaves = st.leaves.get(&rec.denomination).map(|v| v.as_slice()).unwrap_or(&[]);
        let mut trees = self.trees.lock().unwrap();
        let unpack = |h: &String| -> Result<note::Digest2, Error> {
            note::unpack(&commit_bytes(h)?).ok_or_else(|| Error::State("bad leaf".into()))
        };
        let tree = match trees.get_mut(&rec.denomination) {
            Some(t) if t.len() <= leaves.len() => t,
            _ => {
                let all = leaves.iter().map(unpack).collect::<Result<Vec<_>, _>>()?;
                trees.insert(rec.denomination, TreeCache::from_leaves(self.domain, all));
                trees.get_mut(&rec.denomination).unwrap()
            }
        };
        for h in &leaves[tree.len()..] {
            tree.push(unpack(h)?);
        }
        let path = tree.path(rec.leaf_index as usize);
        let root = root_from_path(self.domain, nt.commitment(self.domain), rec.leaf_index as usize, &path);
        if root != tree.root() {
            return Err(Error::State("note is not at its leaf index in the local tree".into()));
        }
        Ok((
            Witness {
                note: nt,
                leaf_index: rec.leaf_index as usize,
                path,
                slot: r.slot,
                rate_slot: r.rate_slot,
            },
            root,
        ))
    }

    /// Proves one reserved request for `body`. Safe to call from several threads at once.
    pub fn prove(&self, r: &Reservation, body: &[u8]) -> Result<Envelope, Error> {
        let (w, root) = self.witness(r)?;
        let pi = prover::spend_inputs(
            &w,
            root,
            self.domain,
            r.rate_limit,
            r.audience,
            r.epoch,
            request_digest(body),
        );
        let proof = prover::prove(&w, &pi).map_err(Error::Proof)?;
        Ok(Envelope::new(&pi, &proof))
    }

    /// Reserves, proves and submits one request, and handles the provider's answer:
    /// * accepted: done;
    /// * credit slot already used (spent before a restore): keep it burned, retry with the next;
    /// * rate slot already used: retry with the next rate slot (or fail with `RateLimited`);
    /// * any other rejection (expired epoch, unknown root, wrong audience...): give both slots back
    ///   and return the rejection.
    pub fn request<S>(&self, p: &ProviderParams, body: &[u8], mut submit: S) -> Result<Envelope, Error>
    where
        S: FnMut(&Envelope) -> Result<(), Reject>,
    {
        loop {
            let r = self.reserve(p)?;
            let env = match self.prove(&r, body) {
                Ok(e) => e,
                Err(e) => {
                    self.release(&r, true, true)?;
                    return Err(e);
                }
            };
            match submit(&env) {
                Ok(()) => return Ok(env),
                Err(Reject::CreditSlotUsed) => self.release(&r, false, true)?,
                Err(Reject::RateSlotUsed) => self.release(&r, true, false)?,
                Err(other) => {
                    self.release(&r, true, true)?;
                    return Err(Error::Rejected(other));
                }
            }
        }
    }

    /// Commitments (hex) of the notes that still have unused credit, in state order.
    pub fn open_notes(&self) -> Vec<String> {
        let st = self.state.lock().unwrap();
        st.notes.iter().filter(|n| n.unused() > 0).map(|n| n.commitment.clone()).collect()
    }

    /// Proves an exit (withdrawal of the unused credit) of the note with `commitment` for
    /// `body`, which should name the recipient and deadline the provider signs. The note is
    /// closed in the persisted local state first (`closed`), so no spend of it can start
    /// afterwards and an outstanding reservation released later cannot reopen it. If the witness
    /// or the proof cannot be built, nothing was sent and the note is reopened as it was.
    /// The exit reveals the note's credit key K: the provider can then link every earlier spend
    /// of this note to each other and to this exit (not to the deposit).
    pub fn prove_exit(&self, commitment: &str, rate_limit: u32, body: &[u8]) -> Result<Envelope, Error> {
        let (r, before) = {
            let mut st = self.state.lock().unwrap();
            let n = st
                .notes
                .iter_mut()
                .find(|n| n.commitment == commitment)
                .ok_or_else(|| Error::State("unknown note".into()))?;
            if n.closed {
                return Err(Error::State("note already closed by an exit".into()));
            }
            let before = (n.next_slot, n.free_slots.clone());
            n.closed = true;
            n.next_slot = n.credits;
            n.free_slots.clear();
            let r = Reservation {
                commitment: n.commitment.clone(),
                slot: 0,
                rate_slot: 0,
                audience: F::new(0),
                epoch: 0,
                rate_limit,
            };
            if let Err(e) = self.save(&st) {
                // Not persisted, nothing proved: the note stays open in memory too.
                let n = st.notes.iter_mut().find(|n| n.commitment == commitment).expect("found above");
                n.closed = false;
                (n.next_slot, n.free_slots) = before;
                return Err(e);
            }
            (r, before)
        };
        let proved = self.witness(&r).and_then(|(w, root)| {
            let pi = prover::exit_inputs(&w, root, self.domain, rate_limit, request_digest(body));
            let proof = prover::prove(&w, &pi).map_err(Error::Proof)?;
            Ok(Envelope::new(&pi, &proof))
        });
        if proved.is_err() {
            let mut st = self.state.lock().unwrap();
            if let Some(n) = st.notes.iter_mut().find(|n| n.commitment == commitment) {
                n.closed = false;
                (n.next_slot, n.free_slots) = before;
            }
            self.save(&st)?;
        }
        proved
    }
}
