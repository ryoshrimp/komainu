//! Errors from COSE.

use crate::cbor::CborError;

/// Errors from COSE.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CoseError {
    /// The CBOR is not well-formed, not supported, or cannot be encoded.
    #[error(transparent)]
    Cbor(#[from] CborError),
    /// A COSE structure does not have the required shape.
    #[error("malformed COSE structure: {0}")]
    Malformed(&'static str),
    /// A header has invalid content.
    #[error("invalid header: {0}")]
    InvalidHeader(&'static str),
    /// There is no `alg` in the protected header.
    #[error("no alg in the protected header")]
    MissingAlgorithm,
    /// `alg` is in the unprotected header only.
    #[error("alg is not in the protected header")]
    AlgorithmNotProtected,
    /// `alg` is not a supported algorithm (only ES256 is).
    #[error("unsupported algorithm")]
    UnsupportedAlgorithm,
    /// The key is not a supported key (only P-256 keys are).
    #[error("unsupported key: {0}")]
    UnsupportedKey(&'static str),
    /// A COSE_Key is malformed or holds a private key or a point not on the curve.
    #[error("invalid COSE_Key: {0}")]
    InvalidKey(&'static str),
    /// The payload is detached but `verify` was used, or it is present but `verify_detached`
    /// was used.
    #[error("the payload is detached, or it is not")]
    PayloadMismatch,
    /// The signature has the wrong length or does not verify.
    #[error("invalid signature")]
    InvalidSignature,
    /// The first certificate in `x5chain` does not hold the signing key.
    #[error("the first certificate in x5chain does not hold the signing key")]
    CertificateKeyMismatch,
    /// An error from `komainu-jose`: a signing failure, or an unreadable `x5chain` certificate.
    #[error(transparent)]
    Jose(#[from] komainu_jose::JoseError),
}
