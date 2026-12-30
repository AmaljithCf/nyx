//! Nyx core: post-quantum, metadata-resistant, fully decentralized messenger.

pub mod crypto;
pub mod engine;
pub mod error;
pub mod fragment;
pub mod identity;
pub mod message;
pub mod ratchet;
pub mod sphinx;
pub mod util;

#[cfg(feature = "net")]
pub mod net;

#[cfg(feature = "jni")]
pub mod jni_bridge;

pub use error::{NyxError, Result};
