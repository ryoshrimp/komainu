//! The Credential endpoint (OID4VCI 1.0 section 8). Only the signer is here so far.

mod signer;

pub use signer::{CredentialSigner, KeySigner, SignerError};
