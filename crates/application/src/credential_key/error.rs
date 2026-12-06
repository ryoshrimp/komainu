use komainu_domain::{CredentialKeyUsage, DomainError};
use komainu_jose::x509::X509Error;

use crate::port::{SealError, StoreError};

/// Errors of [`CredentialKeyService`](super::CredentialKeyService).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CredentialKeyError {
    /// No trust anchors are configured for the usage.
    #[error("no trust anchors are configured for {0}")]
    TrustAnchorsNotConfigured(CredentialKeyUsage),
    /// The subject is not a valid distinguished name.
    #[error("invalid subject name: {0}")]
    InvalidSubject(String),
    /// No key has that kid.
    #[error("credential signing key not found")]
    NotFound,
    /// The public key of the leaf certificate is not the key with that kid.
    #[error("the certificate does not match the key")]
    CertificateKeyMismatch,
    /// The certificate chain is malformed or fails validation.
    #[error("certificate rejected: {0}")]
    CertificateRejected(X509Error),
    /// No key of the usage has a valid certificate.
    #[error("no active credential signing key for {0}")]
    NoActiveKey(CredentialKeyUsage),
    /// The operation does not support the usage.
    #[error("{0} is not supported by this operation")]
    UnsupportedUsage(CredentialKeyUsage),
    /// The key's usage has no certificate.
    #[error("this key does not use a certificate")]
    CertificateNotUsed,
    /// A sealing, key or certificate operation failed. Holds only the source error's `Display`.
    #[error("key operation failed: {0}")]
    Crypto(String),
    /// The store failed.
    #[error("store error: {0}")]
    Store(#[from] StoreError),
}

impl From<SealError> for CredentialKeyError {
    fn from(e: SealError) -> Self {
        Self::Crypto(e.to_string())
    }
}

impl From<komainu_jose::JoseError> for CredentialKeyError {
    fn from(e: komainu_jose::JoseError) -> Self {
        Self::Crypto(e.to_string())
    }
}

impl From<DomainError> for CredentialKeyError {
    fn from(e: DomainError) -> Self {
        Self::Crypto(e.to_string())
    }
}
