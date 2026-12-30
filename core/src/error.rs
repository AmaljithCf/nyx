//! Nyx error type shared across the core.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum NyxError {
    #[error("random source failed: {0}")]
    Rng(String),
    #[error("cryptographic operation failed: {0}")]
    Crypto(&'static str),
    #[error("malformed encoding: {0}")]
    Decode(&'static str),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("signature verification failed")]
    BadSignature,
    #[error("message authentication failed")]
    BadMac,
    #[error("replay detected")]
    Replay,
    #[error("unknown or unexpected peer")]
    UnknownPeer,
    #[error("reassembly impossible: {got} of {have} shards, need {need}")]
    ReassemblyFailed { got: usize, have: usize, need: usize },
    #[error("storage error: {0}")]
    Storage(String),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("not implemented: {0}")]
    Unimplemented(&'static str),
    #[error("key derivation failed")]
    Kdf,
}

pub type Result<T> = core::result::Result<T, NyxError>;
