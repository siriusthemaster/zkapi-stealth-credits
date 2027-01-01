//! credit-server: the provider side of anonymous prepaid API credits. An HTTP service that
//! verifies per-request STARK proofs, claims credit and rate nullifiers atomically and durably,
//! enforces the per-epoch rate limit across concurrent requests, signs exit vouchers and settles
//! spent credits on the vault.
//!
//! Author: Sirius (@siriusthemaster). MIT license.

pub mod roots;
pub mod server;
pub mod store;
pub mod voucher;

pub use server::{Clock, Config, Handle, LogSink, Seen, Stats};
