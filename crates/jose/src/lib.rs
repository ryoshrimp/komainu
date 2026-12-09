#![doc = include_str!("../README.md")]
#![deny(missing_docs)]

pub mod dpop;
pub mod jwe;
pub mod jws;
pub mod jwt;
pub mod x509;

mod algorithm;
mod b64;
mod confirmation;
mod error;
mod json;
mod jwk;
mod key;
mod kid;
mod thumbprint;
mod x5c;

pub use algorithm::Algorithm;
pub use confirmation::Confirmation;
pub use ddd_toolkit::secret::Secret;
pub use error::JoseError;
pub use jwe::{
    CompressionAlgorithm, ContentEncryptionAlgorithm, DecryptionKey, EncryptionKey,
    EncryptionKeySet, KeyManagementAlgorithm,
};
pub use jwk::JwkSet;
pub use key::{RsaKeySize, SigningKey, VerifyingKey};
pub use kid::Kid;
pub use thumbprint::{CertificateThumbprint, JwkThumbprint, JwkThumbprintUri};
pub use x5c::CertificateChain;
