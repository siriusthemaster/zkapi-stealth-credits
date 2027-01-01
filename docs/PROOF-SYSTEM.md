# Proof system

Author: Sirius (@siriusthemaster)

## Real or mock

Nothing in this repository is a mock proof. Every spend and exit proof in `circuits/` is a real
STARK. The prover builds it from an execution trace and the verifier checks it with winterfell.
The negative tests produce real proofs, or real proof attempts, for bad statements and check
that they are rejected.

The Solidity vault does **not** verify STARK proofs. This is not a mock verifier: there is no
on-chain verifier in this part at all. The vault trusts the provider key for two things:
publishing spent credit nullifiers (`recordSpends`) and signing exit vouchers (`exit`). Both are
bounded on chain by credit conservation. See "What this does not cover" in the README.

## Choice

| item | value |
|---|---|
| prover and verifier | winterfell 0.13.1 (crates.io), `std` only, single thread |
| arithmetization | AIR, 27 columns, 256 rows |
| field | 128-bit prime field `p = 2^128 - 45 * 2^40 + 1`, no extension field |
| hash in the statement | Rescue-XLIX, width 6 (rate 4, capacity 2), alpha 5, 7 rounds, constants from the winterfell examples |
| commitment hash of the proof | Blake3-256 Merkle trees |
| low degree test | FRI, folding factor 8, remainder degree 31 |
| proof options | 28 queries, blowup 16, 16 grinding bits, linear batching |
| trusted setup | none (transparent) |
| security reported by winterfell | 127 bits conjectured (measured with `Proof::conjectured_security`, see README) |
| verifier floor | proofs below 100 bits conjectured security are rejected |

The system is hash based. It uses no pairing, no elliptic curve and no BN254 Groth16, and it
needs no trusted setup ceremony. Its soundness rests on the collision resistance of Blake3 and on
the FRI conjecture that winterfell's conjectured security figure assumes. The proven security
figure was not computed for this part.

The Rescue constants and the round count are copied from the winterfell examples. That source says
7 rounds give 128-bit security with a 40 percent margin and declares a 64-bit collision resistance
for its hasher. Neither claim was checked here (unverified, NEOVERENÉ).

## Not zero knowledge (important)

winterfell 0.13.1 has no zero-knowledge mode. A proof opens trace polynomials at 28 query points
of the low degree extension and at one out-of-domain point with its neighbour. Those openings
are linear functions of the witness. The trace builder fills every unconstrained cell with
pseudorandom values seeded from the witness and the request, which adds entropy but **is not a
proof of zero knowledge**. Until a hiding prover is used, a spend proof must be treated as
possibly leaking information about `nk`, `s`, the slot and the Merkle path to the provider.
Closing this gap is required before any claim of unlinkability. Candidates to evaluate in a later
part: trace masking with extra random rows plus a randomized composition polynomial inside this
AIR, or a STARK prover with a built-in zero-knowledge option.

## Statement

All hashes are one Rescue permutation of `rate(4) || capacity(2)`, output `state[0..2]`, with the
capacity set to `(domain, tag)`:

| value | rate input | tag |
|---|---|---|
| commitment `C` | `nk, s, credits, 0` | 1 |
| Merkle node | `left(2), right(2)` | 2 |
| credit nullifier `N_credit` | `K(2), slot, 0` | 3 |
| rate nullifier `N_rate` | `nk, audience, epoch, rate_slot` | 4 |
| credit key `K` | `nk, 0, 0, 0` | 5 |

`domain = uint256(keccak256(abi.encode(keccak256("zkapi-credit-vault/domain/v1"), chainId, vault))) mod p`,
computed the same way by `CreditVault.domainOf` and `note::domain_element` (parity test in both
test suites).

**Spend.** Public: `root, domain, credits, rate_limit, audience, epoch, request, N_credit, N_rate`.
The prover shows it knows `nk, s, slot, rate_slot` and a depth 20 path such that `C` is a leaf
under `root`, `N_credit = H(K, slot)` with `K = H(nk)`, `N_rate = H(nk, audience, epoch, rate_slot)`,
`0 <= slot < credits` and `0 <= rate_slot < rate_limit`.

* `N_credit` is the same for a slot whatever the audience or epoch, so each of the `credits`
  slots of a note pays for one request at most (credit conservation).
* `N_rate` changes with audience and epoch, so a note sends at most `rate_limit` requests per
  epoch per audience, and two requests are not linkable through it.
* `request` has no constraint. It is bound to the proof through the Fiat-Shamir transcript, so a
  proof cannot be moved to another request body.

**Exit.** Public: `root, domain, credits, rate_limit, request, K`. Same membership proof, and it
publishes `K` instead of the two nullifiers. The provider computes `N_credit` for every slot of
that note, counts the ones it has seen, burns the rest and signs a refund of the unused slots.
The vault records `keccak256(pack(K))` as the exit nullifier. Revealing `K` lets the provider link
the credit nullifiers of that one note at exit time; spends of other notes stay unaffected.

## Trace layout

| columns | use |
|---|---|
| 0 to 5 | lane A: commitment (cycle 0), then 20 Merkle levels (cycles 1 to 20); root at row 167 |
| 6 to 11 | lane B: `K` (cycle 0), then `N_credit` (cycle 1, row 15) |
| 12 to 17 | lane C: `N_rate` (cycle 0, row 7) |
| 18 | path bit, read at the end of each Merkle cycle |
| 19 to 26 | four 16-bit decompositions: `rate_slot`, `rate_limit - 1 - rate_slot`, `slot`, `credits - 1 - slot` |

44 transition constraints (18 Rescue round constraints of degree 5, Merkle and lane wiring, row 0
links of the shared `nk`, range accumulators, binary checks) and 23 (spend) or 21 (exit) boundary assertions.

## Tests that target the AIR itself

`circuits/tests/adversarial.rs` builds malicious traces by hand and proves them directly:

* a negative slot (`p - 1`), whose `credits - 1 - slot` range check passes, is rejected only by the
  link between the hashed slot and its decomposition;
* nullifier lanes that use an `nk` other than the one inside the committed leaf are rejected by
  the row 0 links.

Each of these tests was checked against a mutant of `air.rs` with the constraint removed: the
test fails on the mutant and passes on the real AIR (see the task report).
