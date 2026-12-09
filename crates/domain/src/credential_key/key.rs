use std::fmt;
use std::str::FromStr;

use time::OffsetDateTime;

use crate::error::DomainError;
use crate::signing_key::{PublicJwk, SealedPrivateKey, SigningAlgorithm, SigningKeyId};

/// What a credential signing key issues.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum CredentialKeyUsage {
    /// mdoc (ISO/IEC 18013-5) Document Signer key.
    Mdoc,
    /// SD-JWT VC signed with an `x5c` header.
    SdJwtVc,
    /// P-256 key that decrypts VCI Credential Requests (JWE, `ECDH-ES`). It has no certificate.
    RequestEncryption,
    /// Signs Status List Tokens (Token Status List). It carries a certificate.
    StatusList,
}

impl CredentialKeyUsage {
    /// "mdoc" / "sd-jwt-vc" / "request-encryption" / "status-list"
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Mdoc => "mdoc",
            Self::SdJwtVc => "sd-jwt-vc",
            Self::RequestEncryption => "request-encryption",
            Self::StatusList => "status-list",
        }
    }

    /// Whether keys of this usage carry a certificate (all but `RequestEncryption`).
    pub fn has_certificate(&self) -> bool {
        !matches!(self, Self::RequestEncryption)
    }
}

impl fmt::Display for CredentialKeyUsage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CredentialKeyUsage {
    type Err = DomainError;
    fn from_str(s: &str) -> Result<Self, DomainError> {
        match s {
            "mdoc" => Ok(Self::Mdoc),
            "sd-jwt-vc" => Ok(Self::SdJwtVc),
            "request-encryption" => Ok(Self::RequestEncryption),
            "status-list" => Ok(Self::StatusList),
            _ => Err(DomainError::invalid(
                "credential_key_usage",
                "unknown value",
            )),
        }
    }
}

/// Where a credential signing key is in its life, judged at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialKeyStatus {
    /// No certificate is attached yet.
    PendingCertificate,
    /// The certificate is not valid yet.
    NotYetValid,
    /// The certificate is valid.
    Active,
    /// The certificate has expired.
    Expired,
}

impl CredentialKeyStatus {
    /// "pending_certificate" / "not_yet_valid" / "active" / "expired"
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PendingCertificate => "pending_certificate",
            Self::NotYetValid => "not_yet_valid",
            Self::Active => "active",
            Self::Expired => "expired",
        }
    }
}

/// The certificate chain of a key and the validity of its leaf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialCertificate {
    /// DER certificates, leaf first, 1 to 10 of them.
    pub chain: Vec<Vec<u8>>,
    /// `notBefore` of the leaf.
    pub not_before: OffsetDateTime,
    /// `notAfter` of the leaf.
    pub not_after: OffsetDateTime,
}

impl CredentialCertificate {
    fn check(&self) -> Result<(), DomainError> {
        if self.chain.is_empty() || self.chain.len() > 10 || self.chain.iter().any(Vec::is_empty) {
            return Err(DomainError::invalid(
                "credential_certificate",
                "the chain must have 1 to 10 certificates",
            ));
        }
        if self.not_before >= self.not_after {
            return Err(DomainError::invalid(
                "credential_certificate",
                "not_before must be earlier than not_after",
            ));
        }
        Ok(())
    }
}

/// Persistence form of [`CredentialSigningKey`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialSigningKeyRecord {
    pub kid: SigningKeyId,
    pub usage: CredentialKeyUsage,
    pub algorithm: SigningAlgorithm,
    pub sealed_private_key: SealedPrivateKey,
    pub public_jwk: PublicJwk,
    pub certificate: Option<CredentialCertificate>,
    pub created_at: OffsetDateTime,
}

/// An issuer key whose certificate is attached after the key is made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialSigningKey {
    record: CredentialSigningKeyRecord,
}

impl CredentialSigningKey {
    /// Fails for an algorithm other than ES256, a chain of 0 or more than 10 certificates,
    /// `not_before >= not_after`, or a certificate on a `RequestEncryption` key.
    pub fn new(record: CredentialSigningKeyRecord) -> Result<Self, DomainError> {
        if record.algorithm != SigningAlgorithm::Es256 {
            return Err(DomainError::invalid(
                "credential_signing_key",
                "only ES256 is supported",
            ));
        }
        if !record.usage.has_certificate() && record.certificate.is_some() {
            return Err(DomainError::invalid(
                "credential_signing_key",
                "a request-encryption key has no certificate",
            ));
        }
        if let Some(certificate) = &record.certificate {
            certificate.check()?;
        }
        Ok(Self { record })
    }

    /// Restores from persistence without validation.
    pub fn from_record(record: CredentialSigningKeyRecord) -> Self {
        Self { record }
    }

    pub fn to_record(&self) -> CredentialSigningKeyRecord {
        self.record.clone()
    }

    pub fn kid(&self) -> &SigningKeyId {
        &self.record.kid
    }

    pub fn usage(&self) -> CredentialKeyUsage {
        self.record.usage
    }

    pub fn algorithm(&self) -> SigningAlgorithm {
        self.record.algorithm
    }

    pub fn sealed_private_key(&self) -> &SealedPrivateKey {
        &self.record.sealed_private_key
    }

    pub fn public_jwk(&self) -> &PublicJwk {
        &self.record.public_jwk
    }

    pub fn certificate(&self) -> Option<&CredentialCertificate> {
        self.record.certificate.as_ref()
    }

    pub fn created_at(&self) -> OffsetDateTime {
        self.record.created_at
    }

    /// Status at `now`: always `Active` for `RequestEncryption`. Otherwise `PendingCertificate`
    /// without a certificate; `NotYetValid` if `now < not_before`; `Active` if
    /// `not_before <= now < not_after`; else `Expired`.
    pub fn status(&self, now: OffsetDateTime) -> CredentialKeyStatus {
        if !self.record.usage.has_certificate() {
            return CredentialKeyStatus::Active;
        }
        match &self.record.certificate {
            None => CredentialKeyStatus::PendingCertificate,
            Some(c) if now < c.not_before => CredentialKeyStatus::NotYetValid,
            Some(c) if now < c.not_after => CredentialKeyStatus::Active,
            Some(_) => CredentialKeyStatus::Expired,
        }
    }

    /// The key to sign with: among the active keys of `usage`, the one with the latest
    /// `not_before` (the greater `kid` on a tie).
    pub fn select_current(
        keys: &[CredentialSigningKey],
        usage: CredentialKeyUsage,
        now: OffsetDateTime,
    ) -> Option<&CredentialSigningKey> {
        keys.iter()
            .filter(|k| k.usage() == usage && k.status(now) == CredentialKeyStatus::Active)
            .max_by(|a, b| {
                let not_before = |k: &CredentialSigningKey| k.certificate().map(|c| c.not_before);
                not_before(a)
                    .cmp(&not_before(b))
                    .then_with(|| a.kid().cmp(b.kid()))
            })
    }
}

#[cfg(test)]
mod tests {
    use time::Duration;

    use super::*;

    fn t(secs: i64) -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH + Duration::seconds(secs)
    }

    fn record(
        kid: &str,
        usage: CredentialKeyUsage,
        validity: Option<(i64, i64)>,
    ) -> CredentialSigningKeyRecord {
        CredentialSigningKeyRecord {
            kid: SigningKeyId::try_new(kid.to_owned()).unwrap(),
            usage,
            algorithm: SigningAlgorithm::Es256,
            sealed_private_key: SealedPrivateKey::new(vec![1]).unwrap(),
            public_jwk: PublicJwk::try_new("{}".to_owned()).unwrap(),
            certificate: validity.map(|(from, to)| CredentialCertificate {
                chain: vec![vec![1]],
                not_before: t(from),
                not_after: t(to),
            }),
            created_at: t(0),
        }
    }

    fn key(kid: &str, validity: Option<(i64, i64)>) -> CredentialSigningKey {
        CredentialSigningKey::new(record(kid, CredentialKeyUsage::Mdoc, validity)).unwrap()
    }

    #[test]
    fn usage_roundtrips_through_its_name() {
        for usage in [
            CredentialKeyUsage::Mdoc,
            CredentialKeyUsage::SdJwtVc,
            CredentialKeyUsage::RequestEncryption,
        ] {
            assert_eq!(usage.as_str().parse::<CredentialKeyUsage>().unwrap(), usage);
            assert_eq!(usage.to_string(), usage.as_str());
        }
        assert!("other".parse::<CredentialKeyUsage>().is_err());
    }

    #[test]
    fn new_rejects_invalid_records() {
        let mut rs = record("a", CredentialKeyUsage::Mdoc, None);
        rs.algorithm = SigningAlgorithm::Rs256;
        assert!(CredentialSigningKey::new(rs).is_err());

        assert!(
            CredentialSigningKey::new(record("a", CredentialKeyUsage::Mdoc, Some((5, 5)))).is_err()
        );

        let mut empty = record("a", CredentialKeyUsage::Mdoc, Some((1, 2)));
        empty.certificate.as_mut().unwrap().chain.clear();
        assert!(CredentialSigningKey::new(empty).is_err());

        let mut long = record("a", CredentialKeyUsage::Mdoc, Some((1, 2)));
        long.certificate.as_mut().unwrap().chain = vec![vec![1]; 11];
        assert!(CredentialSigningKey::new(long).is_err());
    }

    #[test]
    fn status_follows_the_certificate_validity() {
        assert_eq!(
            key("a", None).status(t(10)),
            CredentialKeyStatus::PendingCertificate
        );
        let k = key("a", Some((10, 20)));
        assert_eq!(k.status(t(9)), CredentialKeyStatus::NotYetValid);
        assert_eq!(k.status(t(10)), CredentialKeyStatus::Active);
        assert_eq!(k.status(t(19)), CredentialKeyStatus::Active);
        assert_eq!(k.status(t(20)), CredentialKeyStatus::Expired);
    }

    #[test]
    fn the_newest_active_key_is_selected() {
        let keys = vec![
            key("a", Some((10, 100))),
            key("b", Some((20, 100))),
            key("c", Some((5, 15))),
            key("d", None),
        ];
        let kid = |now| {
            CredentialSigningKey::select_current(&keys, CredentialKeyUsage::Mdoc, t(now))
                .map(|k| k.kid().as_inner().clone())
        };
        assert_eq!(kid(30).as_deref(), Some("b"));
        assert_eq!(kid(12).as_deref(), Some("a"), "a is newer than c");
        assert_eq!(kid(15).as_deref(), Some("a"), "c has expired");
        assert_eq!(kid(7).as_deref(), Some("c"), "a has not started yet");
        assert_eq!(kid(2), None);
        assert_eq!(kid(100), None);
        assert!(
            CredentialSigningKey::select_current(&keys, CredentialKeyUsage::SdJwtVc, t(30))
                .is_none()
        );
    }

    #[test]
    fn a_tie_goes_to_the_greater_kid() {
        let keys = vec![key("a", Some((10, 100))), key("b", Some((10, 100)))];
        let current = CredentialSigningKey::select_current(&keys, CredentialKeyUsage::Mdoc, t(30));
        assert_eq!(current.unwrap().kid().as_inner(), "b");
    }

    #[test]
    fn a_request_encryption_key_has_no_certificate_and_is_always_active() {
        assert!(CredentialKeyUsage::Mdoc.has_certificate());
        assert!(CredentialKeyUsage::SdJwtVc.has_certificate());
        assert!(!CredentialKeyUsage::RequestEncryption.has_certificate());

        let key =
            CredentialSigningKey::new(record("a", CredentialKeyUsage::RequestEncryption, None))
                .unwrap();
        assert_eq!(key.status(t(0)), CredentialKeyStatus::Active);
        assert_eq!(key.status(t(1_000_000)), CredentialKeyStatus::Active);

        assert!(
            CredentialSigningKey::new(record(
                "a",
                CredentialKeyUsage::RequestEncryption,
                Some((1, 2))
            ))
            .is_err()
        );
    }
}
