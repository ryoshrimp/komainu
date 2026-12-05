#![doc = include_str!("../README.md")]
#![deny(missing_docs)]

pub mod cbor;

mod algorithm;
mod error;
mod header;
mod key;
mod sign1;

pub use algorithm::Algorithm;
pub use error::CoseError;
pub use header::{HeaderMap, Label, label};
pub use key::CoseKey;
pub use sign1::{CoseSign1, Sign1Builder, UnsignedSign1};

/// The CBOR tag of a tagged COSE_Sign1 (RFC 9052 §2).
pub const COSE_SIGN1_TAG: u64 = 18;
