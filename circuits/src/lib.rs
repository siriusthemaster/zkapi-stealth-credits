//! credit-stark: a hash-based STARK (winterfell 0.13.1, Rescue-XLIX over the 128-bit field,
//! Blake3 commitments, FRI) for spending prepaid API credits with rate-limit nullifiers, plus an
//! ERC-8441 scheme 3 implementation used to discover credit notes.
//!
//! Author: Sirius (@siriusthemaster). MIT license.

pub mod air;
pub mod note;
pub mod prover;
pub mod provider;
pub mod rescue;
pub mod stealth;
pub mod tree;
