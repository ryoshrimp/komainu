//! X.509: certificate signing requests and certificate chain validation.
//!
//! [`certificate_signing_request`] builds a PKCS#10 request (RFC 2986) for an ES256 key.
//! [`validate_chain`] checks a [`CertificateChain`](crate::CertificateChain) against
//! [`TrustAnchors`]: signatures, names, validity at a given time, CA constraints and critical
//! extensions (the main points of RFC 5280 §6), and for [`CertificateProfile::MdocDocumentSigner`]
//! the Document Signer profile of ISO/IEC 18013-5 Annex B.1.4. [`CertificateProfile::TlsClient`]
//! adds that an `extKeyUsage`, when present, allows `clientAuth`.
//!
//! Revocation (CRL, OCSP) is not checked and nothing here does I/O.
//!
//! Signatures are accepted as ECDSA with SHA-256, SHA-384 or SHA-512 by a P-256, P-384 or
//! P-521 issuer key, and RSASSA-PKCS1-v1_5 with SHA-256, SHA-384 or SHA-512 by an RSA issuer
//! key of 2048 to 4096 bits. Anything else is `X509Error::UnsupportedAlgorithm`.

use time::OffsetDateTime;
use x509_cert::der::Encode;
use x509_cert::der::pem::LineEnding;
use x509_cert::time::Time;
use x509_cert::{Certificate, certificate::CertificateInner};

mod csr;
mod identity;
mod profile;
mod signature;
mod validate;

#[cfg(feature = "test-util")]
pub mod test_util;

pub use csr::{Csr, certificate_signing_request};
pub use identity::{CertificateIdentity, DistinguishedName};
pub use validate::{ValidatedChain, validate_chain};

/// An error from this module.
///
/// No variant holds key material.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum X509Error {
    /// A certificate or a PEM block could not be read.
    #[error("invalid certificate: {0}")]
    Malformed(String),
    /// A subject name is not a valid RFC 4514 string.
    #[error("invalid subject name: {0}")]
    InvalidName(String),
    /// The key is not supported.
    #[error("unsupported key: {0}")]
    UnsupportedKey(&'static str),
    /// The signature algorithm of a certificate is not supported.
    #[error("unsupported signature algorithm: {0}")]
    UnsupportedAlgorithm(String),
    /// No trust anchor issued the chain.
    #[error("no trust anchor for the chain")]
    UntrustedChain,
    /// The signature of the certificate at this depth (0 is the leaf) does not verify.
    #[error("certificate signature is invalid at depth {0}")]
    InvalidSignature(usize),
    /// The certificate at this depth is not valid at the given time.
    #[error("certificate at depth {0} is not valid at the given time")]
    NotValidAtTime(usize),
    /// The certificate at this depth violates the profile.
    #[error("certificate at depth {0} violates the profile: {1}")]
    Profile(usize, &'static str),
}

/// A set of trust anchors: CA certificates the chain may end in.
///
/// An anchor need not be self-signed.
#[derive(Debug, Clone)]
pub struct TrustAnchors {
    certificates: Vec<Certificate>,
    ders: Vec<Vec<u8>>,
}

impl TrustAnchors {
    /// Reads one or more `CERTIFICATE` PEM blocks. No block is an error.
    pub fn from_pem(pem: &str) -> Result<Self, X509Error> {
        let certificates = Certificate::load_pem_chain(pem.as_bytes())
            .map_err(|_| X509Error::Malformed("pem".to_owned()))?;
        let ders = certificates
            .iter()
            .map(|c| {
                c.to_der()
                    .map_err(|_| X509Error::Malformed("der".to_owned()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Self::from_parts(certificates, ders)
    }

    /// Reads DER-encoded certificates. No certificate is an error.
    pub fn from_der(certificates: &[Vec<u8>]) -> Result<Self, X509Error> {
        use x509_cert::der::Decode;
        let parsed = certificates
            .iter()
            .map(|der| {
                Certificate::from_der(der).map_err(|_| X509Error::Malformed("der".to_owned()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Self::from_parts(parsed, certificates.to_vec())
    }

    fn from_parts(certificates: Vec<Certificate>, ders: Vec<Vec<u8>>) -> Result<Self, X509Error> {
        if certificates.is_empty() {
            return Err(X509Error::Malformed("no trust anchor".to_owned()));
        }
        Ok(Self { certificates, ders })
    }

    /// The number of trust anchors.
    pub fn len(&self) -> usize {
        self.certificates.len()
    }

    /// Whether there is no trust anchor. Always `false`, as an empty set cannot be built.
    pub fn is_empty(&self) -> bool {
        self.certificates.is_empty()
    }

    pub(crate) fn certificates(&self) -> &[Certificate] {
        &self.certificates
    }

    pub(crate) fn contains_der(&self, der: &[u8]) -> bool {
        self.ders.iter().any(|d| d == der)
    }
}

/// The checks to run besides the RFC 5280 ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CertificateProfile {
    /// The checks of RFC 5280 only.
    Basic,
    /// A Document Signer certificate of ISO/IEC 18013-5 Annex B.1.4, issued by the IACA.
    MdocDocumentSigner,
    /// RFC 5280 checks, and an `extKeyUsage`, when present, must contain `id-kp-clientAuth`
    /// (1.3.6.1.5.5.7.3.2) or `anyExtendedKeyUsage` (2.5.29.37.0).
    TlsClient,
}

pub(crate) fn pem_encode(label: &str, der: &[u8]) -> String {
    x509_cert::der::pem::encode_string(label, LineEnding::LF, der).unwrap_or_default()
}

/// The time as an `OffsetDateTime`. `None` for a time outside the range of `OffsetDateTime`.
pub(crate) fn to_datetime(time: &Time) -> Option<OffsetDateTime> {
    let seconds = i64::try_from(time.to_unix_duration().as_secs()).ok()?;
    OffsetDateTime::from_unix_timestamp(seconds).ok()
}

pub(crate) fn validity_of<P: x509_cert::certificate::Profile>(
    cert: &CertificateInner<P>,
) -> Option<(OffsetDateTime, OffsetDateTime)> {
    let validity = cert.tbs_certificate().validity();
    Some((
        to_datetime(&validity.not_before)?,
        to_datetime(&validity.not_after)?,
    ))
}
