//! Trace builder, prover and verifier for `CreditAir`.

use sha3::{Digest as _, Keccak256};
use winterfell::crypto::hashers::Blake3_256;
use winterfell::crypto::{DefaultRandomCoin, MerkleTree};
use winterfell::math::{fields::f128::BaseElement, FieldElement, StarkField};
use winterfell::matrix::ColMatrix;
use winterfell::{
    AcceptableOptions, AuxRandElements, BatchingMethod, CompositionPoly, CompositionPolyTrace,
    ConstraintCompositionCoefficients, DefaultConstraintCommitment, DefaultConstraintEvaluator,
    DefaultTraceLde, FieldExtension, PartitionOptions, Proof, ProofOptions, Prover, StarkDomain,
    TraceInfo, TracePolyTable, TraceTable,
};

use crate::air::*;
use crate::note::{
    self, Digest2, Note, F, TAG_COMMITMENT, TAG_CREDIT_KEY, TAG_CREDIT_NULLIFIER, TAG_NODE,
    TAG_RATE_NULLIFIER,
};
use crate::rescue;
use crate::tree::DEPTH;

pub type Hasher = Blake3_256<BaseElement>;
pub type Coin = DefaultRandomCoin<Hasher>;
pub type Commit = MerkleTree<Hasher>;

/// Proof parameters: 28 queries, blowup 16, 16 grinding bits, no field extension.
pub fn proof_options() -> ProofOptions {
    ProofOptions::new(
        28,
        16,
        16,
        FieldExtension::None,
        8,
        31,
        BatchingMethod::Linear,
        BatchingMethod::Linear,
    )
}

/// Verifier floor on conjectured security, in bits.
pub const MIN_CONJECTURED_SECURITY: u32 = 100;

/// Private inputs of one proof.
#[derive(Clone, Debug)]
pub struct Witness {
    pub note: Note,
    pub leaf_index: usize,
    pub path: Vec<Digest2>,
    pub slot: u32,
    pub rate_slot: u32,
}

/// Fills unconstrained cells. Seeded from the witness and the request, so two proofs for
/// different requests get different padding. This is a heuristic only: winterfell 0.13.1 has no
/// zero-knowledge mode, see docs/PROOF-SYSTEM.md.
struct Pad {
    seed: [u8; 32],
    ctr: u64,
}

impl Pad {
    fn new(w: &Witness, pi: &PublicInputs) -> Self {
        let mut h = Keccak256::new();
        h.update(b"zkapi-credit/pad/v1");
        for x in [
            w.note.nk,
            w.note.s,
            pi.request[0],
            pi.request[1],
            pi.audience,
        ] {
            h.update(x.as_int().to_be_bytes());
        }
        h.update(pi.epoch.to_be_bytes());
        h.update(w.slot.to_be_bytes());
        h.update(w.rate_slot.to_be_bytes());
        Pad {
            seed: h.finalize().into(),
            ctr: 0,
        }
    }
    fn next_bytes(&mut self) -> [u8; 32] {
        self.ctr += 1;
        let mut h = Keccak256::new();
        h.update(self.seed);
        h.update(self.ctr.to_be_bytes());
        h.finalize().into()
    }
    fn elem(&mut self) -> F {
        F::new(note::reduce_u256_be(&self.next_bytes()))
    }
    fn bit(&mut self) -> F {
        F::new((self.next_bytes()[0] & 1) as u128)
    }
}

fn decompose(value: u32, start: usize, bits_col: &mut [F], acc_col: &mut [F]) {
    let mut acc = value as u128;
    for t in 0..RANGE_BITS {
        acc_col[start + t] = F::new(acc);
        let bit = acc & 1;
        bits_col[start + t] = F::new(bit);
        acc >>= 1;
    }
    acc_col[start + RANGE_BITS] = F::new(acc);
}

/// Builds the execution trace. The trace only satisfies the AIR when the witness is valid for
/// `pi`; with a bad witness the prover fails (debug builds) or the verifier rejects.
pub fn build_trace(w: &Witness, pi: &PublicInputs) -> TraceTable<F> {
    let n = TRACE_LENGTH;
    let mut pad = Pad::new(w, pi);
    let mut cols: Vec<Vec<F>> = (0..TRACE_WIDTH).map(|_| vec![F::ZERO; n]).collect();

    // Free cells first; constrained cells overwrite them below.
    for r in 0..n {
        for col in [PATH_BIT, BIT_J, BIT_L, BIT_I, BIT_R] {
            cols[col][r] = pad.bit();
        }
        for col in [ACC_J, ACC_L, ACC_I, ACC_R] {
            cols[col][r] = pad.elem();
        }
    }
    let limit_rest = (pi.rate_limit as i64 - 1 - w.rate_slot as i64).max(0) as u32;
    let credit_rest = (pi.credits as i64 - 1 - w.slot as i64).max(0) as u32;
    {
        let (left, right) = cols.split_at_mut(ACC_J);
        decompose(w.rate_slot, 0, &mut left[BIT_J], &mut right[0]);
    }
    {
        let (left, right) = cols.split_at_mut(ACC_L);
        decompose(limit_rest, 0, &mut left[BIT_L], &mut right[0]);
    }
    {
        let (left, right) = cols.split_at_mut(ACC_I);
        decompose(w.slot, 8, &mut left[BIT_I], &mut right[0]);
    }
    {
        let (left, right) = cols.split_at_mut(ACC_R);
        decompose(credit_rest, 8, &mut left[BIT_R], &mut right[0]);
    }
    for k in 0..DEPTH {
        cols[PATH_BIT][8 * k + 7] = F::new(((w.leaf_index >> k) & 1) as u128);
    }

    let d = pi.domain;
    let mut la = [
        w.note.nk,
        w.note.s,
        F::new(w.note.credits as u128),
        F::ZERO,
        d,
        F::new(TAG_COMMITMENT),
    ];
    let mut lb = [
        w.note.nk,
        F::ZERO,
        F::ZERO,
        F::ZERO,
        d,
        F::new(TAG_CREDIT_KEY),
    ];
    let mut lc = [
        w.note.nk,
        pi.audience,
        F::new(pi.epoch as u128),
        F::new(w.rate_slot as u128),
        d,
        F::new(TAG_RATE_NULLIFIER),
    ];

    for r in 0..n {
        for i in 0..6 {
            cols[LANE_A + i][r] = la[i];
            cols[LANE_B + i][r] = lb[i];
            cols[LANE_C + i][r] = lc[i];
        }
        if r == n - 1 {
            break;
        }
        let pos = r % rescue::CYCLE_LENGTH;
        let cyc = r / rescue::CYCLE_LENGTH;
        if pos < rescue::NUM_ROUNDS {
            rescue::apply_round(&mut la, r);
            rescue::apply_round(&mut lb, r);
            rescue::apply_round(&mut lc, r);
        } else {
            if cyc < DEPTH {
                let sib = w.path.get(cyc).copied().unwrap_or([F::ZERO, F::ZERO]);
                let cur = [la[0], la[1]];
                la = if (w.leaf_index >> cyc) & 1 == 0 {
                    [cur[0], cur[1], sib[0], sib[1], d, F::new(TAG_NODE)]
                } else {
                    [sib[0], sib[1], cur[0], cur[1], d, F::new(TAG_NODE)]
                };
            } else {
                la = [
                    pad.elem(),
                    pad.elem(),
                    pad.elem(),
                    pad.elem(),
                    pad.elem(),
                    pad.elem(),
                ];
            }
            lb = if cyc == 0 {
                [
                    lb[0],
                    lb[1],
                    F::new(w.slot as u128),
                    F::ZERO,
                    d,
                    F::new(TAG_CREDIT_NULLIFIER),
                ]
            } else {
                [
                    pad.elem(),
                    pad.elem(),
                    pad.elem(),
                    pad.elem(),
                    pad.elem(),
                    pad.elem(),
                ]
            };
            lc = [
                pad.elem(),
                pad.elem(),
                pad.elem(),
                pad.elem(),
                pad.elem(),
                pad.elem(),
            ];
        }
    }
    TraceTable::init(cols)
}

pub struct CreditProver {
    options: ProofOptions,
    pi: PublicInputs,
}

impl CreditProver {
    pub fn new(pi: PublicInputs) -> Self {
        CreditProver {
            options: proof_options(),
            pi,
        }
    }
}

impl Prover for CreditProver {
    type BaseField = BaseElement;
    type Air = CreditAir;
    type Trace = TraceTable<BaseElement>;
    type HashFn = Hasher;
    type VC = Commit;
    type RandomCoin = Coin;
    type TraceLde<E: FieldElement<BaseField = Self::BaseField>> =
        DefaultTraceLde<E, Self::HashFn, Self::VC>;
    type ConstraintCommitment<E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintCommitment<E, Self::HashFn, Self::VC>;
    type ConstraintEvaluator<'a, E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintEvaluator<'a, Self::Air, E>;

    fn get_pub_inputs(&self, _trace: &Self::Trace) -> PublicInputs {
        self.pi.clone()
    }

    fn options(&self) -> &ProofOptions {
        &self.options
    }

    fn new_trace_lde<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        trace_info: &TraceInfo,
        main_trace: &ColMatrix<Self::BaseField>,
        domain: &StarkDomain<Self::BaseField>,
        partition_option: PartitionOptions,
    ) -> (Self::TraceLde<E>, TracePolyTable<E>) {
        DefaultTraceLde::new(trace_info, main_trace, domain, partition_option)
    }

    fn new_evaluator<'a, E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        air: &'a Self::Air,
        aux_rand_elements: Option<AuxRandElements<E>>,
        composition_coefficients: ConstraintCompositionCoefficients<E>,
    ) -> Self::ConstraintEvaluator<'a, E> {
        DefaultConstraintEvaluator::new(air, aux_rand_elements, composition_coefficients)
    }

    fn build_constraint_commitment<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        composition_poly_trace: CompositionPolyTrace<E>,
        num_constraint_composition_columns: usize,
        domain: &StarkDomain<Self::BaseField>,
        partition_options: PartitionOptions,
    ) -> (Self::ConstraintCommitment<E>, CompositionPoly<E>) {
        DefaultConstraintCommitment::new(
            composition_poly_trace,
            num_constraint_composition_columns,
            domain,
            partition_options,
        )
    }
}

/// Native check of a witness against public inputs, before proving. Returns a reason on failure.
pub fn check_witness(w: &Witness, pi: &PublicInputs) -> Result<(), &'static str> {
    if w.note.credits != pi.credits {
        return Err("credits differ");
    }
    if w.slot >= pi.credits || pi.credits as usize > (1 << RANGE_BITS) {
        return Err("slot out of range");
    }
    if w.rate_slot >= pi.rate_limit || pi.rate_limit as usize > (1 << RANGE_BITS) {
        return Err("rate slot out of range");
    }
    let leaf = w.note.commitment(pi.domain);
    if crate::tree::root_from_path(pi.domain, leaf, w.leaf_index, &w.path) != pi.root {
        return Err("not a member");
    }
    let key = note::credit_key(pi.domain, w.note.nk);
    match pi.mode {
        Mode::Spend => {
            if note::credit_nullifier(pi.domain, &key, w.slot) != pi.credit_nullifier {
                return Err("credit nullifier differs");
            }
            if note::rate_nullifier(pi.domain, w.note.nk, pi.audience, pi.epoch, w.rate_slot)
                != pi.rate_nullifier
            {
                return Err("rate nullifier differs");
            }
        }
        Mode::Exit => {
            if key != pi.credit_key {
                return Err("credit key differs");
            }
        }
    }
    Ok(())
}

/// Proves without the native pre-check (used by negative tests to show the AIR itself rejects).
pub fn prove_unchecked(w: &Witness, pi: &PublicInputs) -> Result<Proof, String> {
    let trace = build_trace(w, pi);
    CreditProver::new(pi.clone())
        .prove(trace)
        .map_err(|e| e.to_string())
}

pub fn prove(w: &Witness, pi: &PublicInputs) -> Result<Proof, String> {
    check_witness(w, pi).map_err(|e| e.to_string())?;
    prove_unchecked(w, pi)
}

pub fn verify(proof: &Proof, pi: &PublicInputs) -> Result<(), String> {
    winterfell::verify::<CreditAir, Hasher, Coin, Commit>(
        proof.clone(),
        pi.clone(),
        &AcceptableOptions::MinConjecturedSecurity(MIN_CONJECTURED_SECURITY),
    )
    .map_err(|e| e.to_string())
}

/// Public inputs for a spend.
#[allow(clippy::too_many_arguments)]
pub fn spend_inputs(
    w: &Witness,
    root: Digest2,
    domain: F,
    rate_limit: u32,
    audience: F,
    epoch: u64,
    request: Digest2,
) -> PublicInputs {
    let key = note::credit_key(domain, w.note.nk);
    PublicInputs {
        mode: Mode::Spend,
        root,
        domain,
        credits: w.note.credits,
        rate_limit,
        audience,
        epoch,
        request,
        credit_nullifier: note::credit_nullifier(domain, &key, w.slot),
        rate_nullifier: note::rate_nullifier(domain, w.note.nk, audience, epoch, w.rate_slot),
        credit_key: [F::ZERO, F::ZERO],
    }
}

/// Public inputs for an exit (withdrawal of unused credit).
pub fn exit_inputs(
    w: &Witness,
    root: Digest2,
    domain: F,
    rate_limit: u32,
    request: Digest2,
) -> PublicInputs {
    PublicInputs {
        mode: Mode::Exit,
        root,
        domain,
        credits: w.note.credits,
        rate_limit,
        audience: F::ZERO,
        epoch: 0,
        request,
        credit_nullifier: [F::ZERO, F::ZERO],
        rate_nullifier: [F::ZERO, F::ZERO],
        credit_key: note::credit_key(domain, w.note.nk),
    }
}

/// Proves an arbitrary trace (negative tests build adversarial traces with it).
pub fn prove_trace(trace: TraceTable<F>, pi: &PublicInputs) -> Result<Proof, String> {
    CreditProver::new(pi.clone())
        .prove(trace)
        .map_err(|e| e.to_string())
}
