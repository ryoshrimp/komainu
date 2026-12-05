//! X.509 certificate chains for the `x5c` header (RFC 7515 §4.1.6).

use std::fmt;

use time::OffsetDateTime;
use x509_cert::Certificate;
use x509_cert::der::{Decode, Encode};

use crate::error::JoseError;
use crate::key::VerifyingKey;

/// An X.509 certificate chain for the `x5c` header (RFC 7515 §4.1.6): the certificate with
/// the signing key first, each next one certifying the one before. Only parsed, not validated.
///
/// The first certificate must hold a key usable with RS256 or ES256 (RSA 2048 to 4096 bits, or
/// P-256). Signatures, validity periods, names and extensions are not checked.
#[derive(Clone, PartialEq, Eq)]
pub struct CertificateChain {
    certificates: Vec<Vec<u8>>,
    leaf_key: VerifyingKey,
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
    subject: String,
    issuer: String,
}

impl CertificateChain {
    /// Reads DER-encoded certificates, the one with the signing key first.
    ///
    /// The bytes are kept as given.
    pub fn from_der<I, B>(certificates: I) -> Result<Self, JoseError>
    where
        I: IntoIterator<Item = B>,
        B: Into<Vec<u8>>,
    {
        let certificates: Vec<Vec<u8>> = certificates.into_iter().map(Into::into).collect();
        let Some(first) = certificates.first() else {
            return Err(JoseError::InvalidCertificate("empty chain"));
        };
        let leaf =
            Certificate::from_der(first).map_err(|_| JoseError::InvalidCertificate("der"))?;
        for other in &certificates[1..] {
            Certificate::from_der(other).map_err(|_| JoseError::InvalidCertificate("der"))?;
        }
        let spki = leaf
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .map_err(|_| JoseError::InvalidCertificate("der"))?;
        let leaf_key = VerifyingKey::from_spki_der(&spki)?;
        let (not_before, not_after) =
            crate::x509::validity_of(&leaf).ok_or(JoseError::InvalidCertificate("validity"))?;
        let subject = leaf.tbs_certificate().subject().to_string();
        let issuer = leaf.tbs_certificate().issuer().to_string();
        Ok(Self {
            certificates,
            leaf_key,
            not_before,
            not_after,
            subject,
            issuer,
        })
    }

    /// Reads the `CERTIFICATE` PEM blocks of `pem` in order.
    ///
    /// Any other block, or text before or between blocks, is an error. Surrounding whitespace is ignored. The certificates are re-encoded to
    /// DER.
    pub fn from_pem(pem: &str) -> Result<Self, JoseError> {
        let trimmed = pem.trim();
        if trimmed.is_empty() {
            return Err(JoseError::InvalidCertificate("empty chain"));
        }
        // `load_pem_chain` skips text before and between blocks; the design rejects it. Only
        // whitespace may follow an END line before the next BEGIN line or the end of input.
        const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
        const END: &str = "-----END CERTIFICATE-----";
        if !trimmed.starts_with(BEGIN) {
            return Err(JoseError::InvalidCertificate("pem"));
        }
        let mut rest = trimmed;
        while let Some(i) = rest.find(END) {
            rest = rest[i + END.len()..].trim_start();
            if !rest.is_empty() && !rest.starts_with(BEGIN) {
                return Err(JoseError::InvalidCertificate("pem"));
            }
        }
        let certificates = Certificate::load_pem_chain(trimmed.as_bytes())
            .map_err(|_| JoseError::InvalidCertificate("pem"))?;
        let ders = certificates
            .iter()
            .map(|c| c.to_der().map_err(|_| JoseError::InvalidCertificate("der")))
            .collect::<Result<Vec<_>, _>>()?;
        Self::from_der(ders)
    }

    /// The DER of each certificate, in order.
    pub fn certificates(&self) -> &[Vec<u8>] {
        &self.certificates
    }

    /// The public key of the first certificate.
    pub fn leaf_key(&self) -> &VerifyingKey {
        &self.leaf_key
    }

    /// The `notBefore` of the first certificate.
    pub fn not_before(&self) -> OffsetDateTime {
        self.not_before
    }

    /// The `notAfter` of the first certificate.
    pub fn not_after(&self) -> OffsetDateTime {
        self.not_after
    }

    /// The subject of the first certificate, as an RFC 4514 string.
    pub fn leaf_subject(&self) -> &str {
        &self.subject
    }

    /// The issuer of the first certificate, as an RFC 4514 string.
    pub fn leaf_issuer(&self) -> &str {
        &self.issuer
    }
}

impl fmt::Debug for CertificateChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CertificateChain {{ certificates: {} }}",
            self.certificates.len()
        )
    }
}
