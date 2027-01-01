use std::fmt;

use credit_stark::provider::Reject;

#[derive(Debug)]
pub enum Error {
    Rpc(String),
    Chain(String),
    State(String),
    /// The state file does not decrypt with this seed (foreign seed or tampered file).
    Decrypt,
    Stealth(String),
    /// No note has an unused credit slot left.
    Exhausted,
    /// All rate slots of this audience and epoch are used; retry in a later epoch.
    RateLimited { epoch: u64 },
    Proof(String),
    Rejected(Reject),
    Io(std::io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Rpc(s) => write!(f, "rpc: {s}"),
            Error::Chain(s) => write!(f, "chain: {s}"),
            Error::State(s) => write!(f, "state: {s}"),
            Error::Decrypt => write!(f, "state: cannot decrypt (wrong seed or tampered file)"),
            Error::Stealth(s) => write!(f, "stealth: {s}"),
            Error::Exhausted => write!(f, "no unused credit left"),
            Error::RateLimited { epoch } => write!(f, "rate limit reached for epoch {epoch}"),
            Error::Proof(s) => write!(f, "proof: {s}"),
            Error::Rejected(r) => write!(f, "rejected by provider: {r:?}"),
            Error::Io(e) => write!(f, "io: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}
