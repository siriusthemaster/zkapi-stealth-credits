//! credit-client: the library an AI agent uses to buy and spend anonymous prepaid API credits.
//!
//! Author: Sirius (@siriusthemaster). MIT license.

pub mod abi;
pub mod chain;
pub mod client;
pub mod error;
pub mod http;
pub mod rpc;
pub mod state;
pub mod treecache;
pub mod tx;
pub mod wire;

pub use client::{Client, ProviderParams, Reservation};
pub use error::Error;
pub use wire::Envelope;
