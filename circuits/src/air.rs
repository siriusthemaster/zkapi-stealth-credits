//! AIR for one credit spend (or one exit) of a prepaid credit note.
//!
//! Statement (spend mode), for public `root, domain, credits, rate_limit, audience, epoch,
//! request, N_credit, N_rate`: the prover knows `nk, s, slot, rate_slot` and a Merkle path such that
//!
//! * `C = commitment(domain, nk, s, credits)` is a leaf of the tree with root `root`;
//! * `K = credit_key(domain, nk)` and `N_credit = credit_nullifier(domain, K, slot)`;
//! * `N_rate = rate_nullifier(domain, nk, audience, epoch, rate_slot)`;
//! * `0 <= slot < credits` and `0 <= rate_slot < rate_limit` (16-bit range checks).
//!
//! Exit mode proves membership and publishes `K` instead of the two nullifiers. `request` is a
//! public input with no constraint: it is bound to the proof through the Fiat-Shamir transcript.
//!
//! Trace: 27 columns, 256 rows. Three Rescue lanes of width 6 (A: commitment then path, B: credit
//! key then credit nullifier, C: rate nullifier), one path bit column and four 16-bit
//! decompositions (bit column and accumulator column each).

use winterfell::math::{fields::f128::BaseElement, FieldElement, ToElements};
use winterfell::{
    Air, AirContext, Assertion, EvaluationFrame, ProofOptions, TraceInfo,
    TransitionConstraintDegree,
};

use crate::note::{
    Digest2, F, TAG_COMMITMENT, TAG_CREDIT_KEY, TAG_CREDIT_NULLIFIER, TAG_NODE, TAG_RATE_NULLIFIER,
};
use crate::rescue;
use crate::tree::DEPTH;

pub const TRACE_LENGTH: usize = 256;
pub const TRACE_WIDTH: usize = 27;
pub const LANE_A: usize = 0;
pub const LANE_B: usize = 6;
pub const LANE_C: usize = 12;
pub const PATH_BIT: usize = 18;
pub const BIT_J: usize = 19;
pub const ACC_J: usize = 20;
pub const BIT_L: usize = 21;
pub const ACC_L: usize = 22;
pub const BIT_I: usize = 23;
pub const ACC_I: usize = 24;
pub const BIT_R: usize = 25;
pub const ACC_R: usize = 26;
pub const RANGE_BITS: usize = 16;
/// Row where lane A holds the root: end of cycle DEPTH.
pub const ROOT_ROW: usize = 8 * DEPTH + 7;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Spend = 0,
    Exit = 1,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicInputs {
    pub mode: Mode,
    pub root: Digest2,
    pub domain: F,
    pub credits: u32,
    pub rate_limit: u32,
    pub audience: F,
    pub epoch: u64,
    /// Digest of the request (spend) or of the exit request (exit). Transcript-bound only.
    pub request: Digest2,
    /// Spend mode only, zero in exit mode.
    pub credit_nullifier: Digest2,
    /// Spend mode only, zero in exit mode.
    pub rate_nullifier: Digest2,
    /// Exit mode only, zero in spend mode.
    pub credit_key: Digest2,
}

impl ToElements<BaseElement> for PublicInputs {
    fn to_elements(&self) -> Vec<BaseElement> {
        vec![
            F::new(self.mode as u128),
            self.root[0],
            self.root[1],
            self.domain,
            F::new(self.credits as u128),
            F::new(self.rate_limit as u128),
            self.audience,
            F::new(self.epoch as u128),
            self.request[0],
            self.request[1],
            self.credit_nullifier[0],
            self.credit_nullifier[1],
            self.rate_nullifier[0],
            self.rate_nullifier[1],
            self.credit_key[0],
            self.credit_key[1],
        ]
    }
}

pub struct CreditAir {
    context: AirContext<BaseElement>,
    pi: PublicInputs,
}

fn not<E: FieldElement>(a: E) -> E {
    E::ONE - a
}

impl Air for CreditAir {
    type BaseField = BaseElement;
    type PublicInputs = PublicInputs;

    fn new(trace_info: TraceInfo, pi: PublicInputs, options: ProofOptions) -> Self {
        assert_eq!(TRACE_WIDTH, trace_info.width());
        assert_eq!(TRACE_LENGTH, trace_info.length());
        let n = TRACE_LENGTH;
        let mut degrees = Vec::new();
        for _ in 0..18 {
            degrees.push(TransitionConstraintDegree::with_cycles(
                5,
                vec![rescue::CYCLE_LENGTH],
            ));
        }
        for _ in 0..4 {
            degrees.push(TransitionConstraintDegree::with_cycles(2, vec![n]));
        }
        for _ in 22..39 {
            degrees.push(TransitionConstraintDegree::with_cycles(1, vec![n]));
        }
        for _ in 39..44 {
            degrees.push(TransitionConstraintDegree::new(2));
        }
        let num_assertions = Self::assertions_for(&pi).len();
        CreditAir {
            context: AirContext::new(trace_info, degrees, num_assertions, options),
            pi,
        }
    }

    fn context(&self) -> &AirContext<Self::BaseField> {
        &self.context
    }

    fn evaluate_transition<E: FieldElement + From<Self::BaseField>>(
        &self,
        frame: &EvaluationFrame<E>,
        periodic: &[E],
        result: &mut [E],
    ) {
        let c = frame.current();
        let n = frame.next();
        let hash_flag = periodic[0];
        let ark = &periodic[1..13];
        let merkle_flag = periodic[13];
        let first_row = periodic[14];
        let key_flag = periodic[15];
        let range1 = periodic[16];
        let range2 = periodic[17];

        for (k, lane) in [LANE_A, LANE_B, LANE_C].into_iter().enumerate() {
            rescue::enforce_round(
                &mut result[6 * k..6 * k + 6],
                &c[lane..lane + 6],
                &n[lane..lane + 6],
                ark,
                hash_flag,
            );
        }

        let domain = E::from(self.pi.domain);
        let two = E::from(BaseElement::new(2));
        let a = LANE_A;
        let b = LANE_B;
        let cc = LANE_C;

        // Merkle wiring at the end of cycles 0..DEPTH-1 of lane A.
        let bit = c[PATH_BIT];
        result[18] = merkle_flag * not(bit) * (n[a] - c[a]);
        result[19] = merkle_flag * not(bit) * (n[a + 1] - c[a + 1]);
        result[20] = merkle_flag * bit * (n[a + 2] - c[a]);
        result[21] = merkle_flag * bit * (n[a + 3] - c[a + 1]);
        result[22] = merkle_flag * (n[a + 4] - domain);
        result[23] = merkle_flag * (n[a + 5] - E::from(BaseElement::new(TAG_NODE)));

        // Lane B: K at row 7 feeds the credit nullifier hash, slot comes from the range lane.
        result[24] = key_flag * (n[b] - c[b]);
        result[25] = key_flag * (n[b + 1] - c[b + 1]);
        result[26] = key_flag * (n[b + 2] - n[ACC_I]);
        result[27] = key_flag * n[b + 3];
        result[28] = key_flag * (n[b + 4] - domain);
        result[29] = key_flag * (n[b + 5] - E::from(BaseElement::new(TAG_CREDIT_NULLIFIER)));
        let credits_minus_one = E::from(BaseElement::new(self.pi.credits as u128)) - E::ONE;
        result[30] = key_flag * (n[ACC_R] - credits_minus_one + n[b + 2]);

        // Row 0: the three lanes share nk; the rate slot enters the rate range checks.
        let limit_minus_one = E::from(BaseElement::new(self.pi.rate_limit as u128)) - E::ONE;
        result[31] = first_row * (c[a] - c[b]);
        result[32] = first_row * (c[a] - c[cc]);
        result[33] = first_row * (c[ACC_J] - c[cc + 3]);
        result[34] = first_row * (c[ACC_L] - limit_minus_one + c[cc + 3]);

        // 16-bit decompositions: acc = 2 * acc_next + bit.
        result[35] = range1 * (c[ACC_J] - two * n[ACC_J] - c[BIT_J]);
        result[36] = range1 * (c[ACC_L] - two * n[ACC_L] - c[BIT_L]);
        result[37] = range2 * (c[ACC_I] - two * n[ACC_I] - c[BIT_I]);
        result[38] = range2 * (c[ACC_R] - two * n[ACC_R] - c[BIT_R]);

        for (k, col) in [PATH_BIT, BIT_J, BIT_L, BIT_I, BIT_R]
            .into_iter()
            .enumerate()
        {
            result[39 + k] = c[col] * c[col] - c[col];
        }
    }

    fn get_assertions(&self) -> Vec<Assertion<Self::BaseField>> {
        Self::assertions_for(&self.pi)
    }

    fn get_periodic_column_values(&self) -> Vec<Vec<Self::BaseField>> {
        let n = TRACE_LENGTH;
        let one = BaseElement::ONE;
        let zero = BaseElement::ZERO;
        let mut cols = vec![vec![one, one, one, one, one, one, one, zero]];
        cols.append(&mut rescue::get_round_constants());
        let mut merkle = vec![zero; n];
        for k in 0..DEPTH {
            merkle[8 * k + 7] = one;
        }
        let mut first = vec![zero; n];
        first[0] = one;
        let mut key = vec![zero; n];
        key[7] = one;
        let mut r1 = vec![zero; n];
        let mut r2 = vec![zero; n];
        for i in 0..RANGE_BITS {
            r1[i] = one;
            r2[8 + i] = one;
        }
        cols.push(merkle);
        cols.push(first);
        cols.push(key);
        cols.push(r1);
        cols.push(r2);
        cols
    }
}

impl CreditAir {
    fn assertions_for(pi: &PublicInputs) -> Vec<Assertion<BaseElement>> {
        let f = |v: u128| BaseElement::new(v);
        let z = BaseElement::ZERO;
        let mut v = vec![
            // lane A input: nk (shared), s (free), credits, 0 | domain, tag
            Assertion::single(LANE_A + 2, 0, f(pi.credits as u128)),
            Assertion::single(LANE_A + 3, 0, z),
            Assertion::single(LANE_A + 4, 0, pi.domain),
            Assertion::single(LANE_A + 5, 0, f(TAG_COMMITMENT)),
            // lane B input: nk, 0, 0, 0 | domain, tag
            Assertion::single(LANE_B + 1, 0, z),
            Assertion::single(LANE_B + 2, 0, z),
            Assertion::single(LANE_B + 3, 0, z),
            Assertion::single(LANE_B + 4, 0, pi.domain),
            Assertion::single(LANE_B + 5, 0, f(TAG_CREDIT_KEY)),
            // lane C input: nk, audience, epoch, rate slot | domain, tag
            Assertion::single(LANE_C + 1, 0, pi.audience),
            Assertion::single(LANE_C + 2, 0, f(pi.epoch as u128)),
            Assertion::single(LANE_C + 4, 0, pi.domain),
            Assertion::single(LANE_C + 5, 0, f(TAG_RATE_NULLIFIER)),
            // root
            Assertion::single(LANE_A, ROOT_ROW, pi.root[0]),
            Assertion::single(LANE_A + 1, ROOT_ROW, pi.root[1]),
            // range decompositions end at zero
            Assertion::single(ACC_J, RANGE_BITS, z),
            Assertion::single(ACC_L, RANGE_BITS, z),
            Assertion::single(ACC_I, 8 + RANGE_BITS, z),
            Assertion::single(ACC_R, 8 + RANGE_BITS, z),
        ];
        match pi.mode {
            Mode::Spend => {
                v.push(Assertion::single(LANE_B, 15, pi.credit_nullifier[0]));
                v.push(Assertion::single(LANE_B + 1, 15, pi.credit_nullifier[1]));
                v.push(Assertion::single(LANE_C, 7, pi.rate_nullifier[0]));
                v.push(Assertion::single(LANE_C + 1, 7, pi.rate_nullifier[1]));
            }
            Mode::Exit => {
                v.push(Assertion::single(LANE_B, 7, pi.credit_key[0]));
                v.push(Assertion::single(LANE_B + 1, 7, pi.credit_key[1]));
            }
        }
        v
    }
}
