//! Issuer keys with X.509 certificates: creation of a key and its CSR, attaching and
//! validating the certificate, listing, revocation and selection of the key to sign with.

mod config;
mod error;

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use komainu_domain::{
    CredentialCertificate, CredentialKeyStatus, CredentialKeyUsage, CredentialSigningKey,
    CredentialSigningKeyRecord, PublicJwk, SigningAlgorithm, SigningKeyId,
};
use komainu_jose::x509::{
    CertificateProfile, X509Error, certificate_signing_request, validate_chain,
};
use komainu_jose::{CertificateChain, DecryptionKey, KeyManagementAlgorithm, Kid, SigningKey};
use serde::Serialize;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

pub use self::config::CredentialKeyConfig;
pub use self::error::CredentialKeyError;
use crate::audit::{AuditActor, AuditEvent, AuditKind, AuditOutcome};
use crate::ids::new_uuid_v7;
use crate::port::{Clock, KeySealer, SecureRandom, UnitOfWorkFactory};
use crate::support::{AuditEventExt, append_all};

const AAD_PREFIX: &[u8] = b"komainu:credential-key:";

/// How long a loaded key is used before the store is read again.
const CACHE_TTL: Duration = Duration::seconds(60);

/// A certificate that expires within this time is reported with a warning.
const EXPIRY_WARNING: Duration = Duration::days(30);

/// A new key and the request to send to the CA.
#[derive(Debug, Clone)]
pub struct CreatedCredentialKey {
    /// The JWK thumbprint of the key.
    pub kid: String,
    /// A PEM `CERTIFICATE REQUEST` for the key.
    pub csr_pem: String,
}

/// A key as shown to operators.
#[derive(Debug, Clone, Serialize)]
pub struct CredentialKeySummary {
    pub kid: String,
    pub usage: CredentialKeyUsage,
    /// Judged at the time of the call.
    pub status: CredentialKeyStatus,
    #[serde(serialize_with = "serialize_time")]
    pub created_at: OffsetDateTime,
    #[serde(serialize_with = "serialize_optional_time")]
    pub not_before: Option<OffsetDateTime>,
    #[serde(serialize_with = "serialize_optional_time")]
    pub not_after: Option<OffsetDateTime>,
    /// The subject of the leaf certificate (RFC 4514).
    pub subject: Option<String>,
    /// The issuer of the leaf certificate (RFC 4514).
    pub issuer: Option<String>,
}

/// The key to sign with and its certificate chain.
#[derive(Clone)]
pub struct CurrentCredentialKey {
    /// The private key, with its `kid` set.
    pub key: SigningKey,
    /// The certificate chain, leaf first.
    pub chain: CertificateChain,
}

#[derive(Default)]
struct Slot {
    keys: HashMap<CredentialKeyUsage, Loaded>,
    /// The `request-encryption` keys.
    decryption: Option<LoadedDecryption>,
    /// Bumped by a clear, so a load that started before it does not store what it read.
    generation: u64,
}

#[derive(Clone)]
struct Loaded {
    loaded_at: OffsetDateTime,
    not_after: OffsetDateTime,
    current: CurrentCredentialKey,
}

#[derive(Clone)]
struct LoadedDecryption {
    loaded_at: OffsetDateTime,
    keys: Vec<DecryptionKey>,
}

/// Issuer keys: no automatic creation or rotation, an operator creates, attaches and revokes.
///
/// Cloning is cheap: the clones share the store and the cache.
#[derive(Clone)]
pub struct CredentialKeyService {
    store: Arc<dyn UnitOfWorkFactory>,
    sealer: Arc<dyn KeySealer>,
    clock: Arc<dyn Clock>,
    random: Arc<dyn SecureRandom>,
    config: CredentialKeyConfig,
    /// The lock is never held across an await.
    cache: Arc<Mutex<Slot>>,
}

fn aad(kid: &str) -> Vec<u8> {
    [AAD_PREFIX, kid.as_bytes()].concat()
}

fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_default()
}

/// Times are serialized as RFC 3339 strings.
fn serialize_time<S: serde::Serializer>(t: &OffsetDateTime, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&rfc3339(*t))
}

fn serialize_optional_time<S: serde::Serializer>(
    t: &Option<OffsetDateTime>,
    s: S,
) -> Result<S::Ok, S::Error> {
    match t {
        Some(t) => serialize_time(t, s),
        None => s.serialize_none(),
    }
}

impl CredentialKeyService {
    pub fn new(
        store: Arc<dyn UnitOfWorkFactory>,
        sealer: Arc<dyn KeySealer>,
        clock: Arc<dyn Clock>,
        random: Arc<dyn SecureRandom>,
        config: CredentialKeyConfig,
    ) -> Self {
        Self {
            store,
            sealer,
            clock,
            random,
            config,
            cache: Arc::default(),
        }
    }

    /// Makes an ES256 key, stores it sealed and returns the CSR for `subject` (an RFC 4514
    /// string). Trust anchors are not needed yet.
    pub async fn create(
        &self,
        usage: CredentialKeyUsage,
        subject: &str,
        actor: AuditActor,
    ) -> Result<CreatedCredentialKey, CredentialKeyError> {
        if !usage.has_certificate() {
            return Err(CredentialKeyError::UnsupportedUsage(usage));
        }
        let generated = SigningKey::generate_es256()?.with_thumbprint_kid();
        let csr = certificate_signing_request(&generated, subject).map_err(|e| match e {
            X509Error::InvalidName(m) => CredentialKeyError::InvalidSubject(m),
            other => CredentialKeyError::Crypto(other.to_string()),
        })?;
        let kid = generated
            .kid()
            .map(|k| k.as_inner().to_owned())
            .ok_or_else(|| CredentialKeyError::Crypto("generated key has no kid".to_owned()))?;
        let sealed = self.sealer.seal(&generated.to_pkcs8_der()?, &aad(&kid))?;
        let now = self.clock.now();
        let key = CredentialSigningKey::new(CredentialSigningKeyRecord {
            kid: SigningKeyId::try_new(kid.clone())?,
            usage,
            algorithm: SigningAlgorithm::Es256,
            sealed_private_key: sealed,
            public_jwk: PublicJwk::try_new(generated.verifying_key().to_jwk())?,
            certificate: None,
            created_at: now,
        })?;

        let mut uow = self.store.begin().await?;
        uow.credential_signing_keys().insert(&key).await?;
        let event = self
            .event(AuditKind::CredentialKeyCreated, actor)
            .detail("kid", kid.clone())
            .detail("usage", usage.as_str());
        append_all(uow.as_mut(), vec![event]).await?;
        uow.commit().await?;
        Ok(CreatedCredentialKey {
            kid,
            csr_pem: csr.to_pem(),
        })
    }

    /// Makes a P-256 key that decrypts Credential Requests (`request-encryption`), stores it
    /// sealed and returns its `kid` (the JWK thumbprint). It needs no certificate and is used at
    /// once.
    pub async fn create_request_encryption_key(
        &self,
        actor: AuditActor,
    ) -> Result<String, CredentialKeyError> {
        let usage = CredentialKeyUsage::RequestEncryption;
        let generated =
            DecryptionKey::generate_p256(KeyManagementAlgorithm::EcdhEs)?.with_thumbprint_kid();
        let kid = generated
            .kid()
            .map(|k| k.as_inner().to_owned())
            .ok_or_else(|| CredentialKeyError::Crypto("generated key has no kid".to_owned()))?;
        let sealed = self.sealer.seal(&generated.to_pkcs8_der()?, &aad(&kid))?;
        let key = CredentialSigningKey::new(CredentialSigningKeyRecord {
            kid: SigningKeyId::try_new(kid.clone())?,
            usage,
            algorithm: SigningAlgorithm::Es256,
            sealed_private_key: sealed,
            public_jwk: PublicJwk::try_new(generated.public_jwk().to_string())?,
            certificate: None,
            created_at: self.clock.now(),
        })?;

        let mut uow = self.store.begin().await?;
        uow.credential_signing_keys().insert(&key).await?;
        let event = self
            .event(AuditKind::CredentialKeyCreated, actor)
            .detail("kid", kid.clone())
            .detail("usage", usage.as_str());
        append_all(uow.as_mut(), vec![event]).await?;
        uow.commit().await?;
        self.clear_cache();
        Ok(kid)
    }

    /// Every `request-encryption` key, newest first, as `ECDH-ES` decryption keys with their
    /// `kid` set. Cached for 60 seconds.
    pub async fn decryption_keys(&self) -> Result<Vec<DecryptionKey>, CredentialKeyError> {
        let now = self.clock.now();
        let generation = {
            let slot = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(loaded) = &slot.decryption {
                let age = now - loaded.loaded_at;
                if !age.is_negative() && age < CACHE_TTL {
                    return Ok(loaded.keys.clone());
                }
            }
            slot.generation
        };

        let rows = {
            let mut uow = self.store.begin().await?;
            uow.credential_signing_keys().list().await?
        };
        // `list` is oldest first.
        let mut keys = Vec::new();
        for row in rows
            .iter()
            .rev()
            .filter(|k| k.usage() == CredentialKeyUsage::RequestEncryption)
        {
            let kid = row.kid().as_inner();
            let der = self.sealer.open(row.sealed_private_key(), &aad(kid))?;
            keys.push(
                DecryptionKey::from_pkcs8_der(&der, KeyManagementAlgorithm::EcdhEs)?
                    .with_kid(Kid::try_new(kid.clone())?),
            );
        }
        let mut slot = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if slot.generation == generation {
            slot.decryption = Some(LoadedDecryption {
                loaded_at: now,
                keys: keys.clone(),
            });
        }
        Ok(keys)
    }

    /// Validates the PEM chain issued for key `kid` against the trust anchors of its usage
    /// and stores it. The leaf may become valid in the future.
    pub async fn attach_certificate(
        &self,
        kid: &str,
        chain_pem: &str,
        actor: AuditActor,
    ) -> Result<CredentialKeySummary, CredentialKeyError> {
        let chain = CertificateChain::from_pem(chain_pem).map_err(|e| {
            CredentialKeyError::CertificateRejected(X509Error::Malformed(e.to_string()))
        })?;
        let Ok(kid_id) = SigningKeyId::try_new(kid.to_owned()) else {
            return Err(CredentialKeyError::NotFound);
        };
        let mut uow = self.store.begin().await?;
        let key = uow
            .credential_signing_keys()
            .get(&kid_id)
            .await?
            .ok_or(CredentialKeyError::NotFound)?;
        if !key.usage().has_certificate() {
            return Err(CredentialKeyError::CertificateNotUsed);
        }
        if chain.leaf_key().thumbprint() != kid {
            return Err(CredentialKeyError::CertificateKeyMismatch);
        }
        let usage = key.usage();
        let anchors = self
            .config
            .anchors(usage)
            .ok_or(CredentialKeyError::TrustAnchorsNotConfigured(usage))?;
        let profile = match usage {
            CredentialKeyUsage::Mdoc => CertificateProfile::MdocDocumentSigner,
            CredentialKeyUsage::SdJwtVc | CredentialKeyUsage::StatusList => {
                CertificateProfile::Basic
            }
            // `RequestEncryption` is not reached (`has_certificate()` was checked above); a usage
            // added later has to choose its profile here.
            _ => return Err(CredentialKeyError::CertificateNotUsed),
        };
        // A certificate that is not valid yet is checked as of its `notBefore`, so it can be
        // attached in advance (the whole chain must be valid then).
        let at = self.clock.now().max(chain.not_before());
        let validated = validate_chain(&chain, anchors, profile, at)
            .map_err(CredentialKeyError::CertificateRejected)?;
        let certificate = CredentialCertificate {
            chain: validated.chain().certificates().to_vec(),
            not_before: validated.not_before(),
            not_after: validated.not_after(),
        };
        if !uow
            .credential_signing_keys()
            .set_certificate(&kid_id, &certificate)
            .await?
        {
            return Err(CredentialKeyError::NotFound);
        }
        let event = self
            .event(AuditKind::CredentialKeyCertificateAttached, actor)
            .detail("kid", kid)
            .detail("usage", usage.as_str())
            .detail("not_after", rfc3339(certificate.not_after));
        append_all(uow.as_mut(), vec![event]).await?;
        uow.commit().await?;
        self.clear_cache();

        let mut record = key.to_record();
        record.certificate = Some(certificate);
        let summary = self.summary(&CredentialSigningKey::from_record(record));
        Ok(summary)
    }

    /// Every key, oldest first.
    pub async fn list(&self) -> Result<Vec<CredentialKeySummary>, CredentialKeyError> {
        let keys = {
            let mut uow = self.store.begin().await?;
            uow.credential_signing_keys().list().await?
        };
        Ok(keys.iter().map(|k| self.summary(k)).collect())
    }

    /// Deletes the key.
    pub async fn revoke(&self, kid: &str, actor: AuditActor) -> Result<(), CredentialKeyError> {
        let Ok(kid_id) = SigningKeyId::try_new(kid.to_owned()) else {
            return Err(CredentialKeyError::NotFound);
        };
        let mut uow = self.store.begin().await?;
        let usage = uow
            .credential_signing_keys()
            .get(&kid_id)
            .await?
            .ok_or(CredentialKeyError::NotFound)?
            .usage();
        if !uow.credential_signing_keys().delete(&kid_id).await? {
            return Err(CredentialKeyError::NotFound);
        }
        let event = self
            .event(AuditKind::CredentialKeyRevoked, actor)
            .detail("kid", kid)
            .detail("usage", usage.as_str());
        append_all(uow.as_mut(), vec![event]).await?;
        uow.commit().await?;
        self.clear_cache();
        Ok(())
    }

    /// The key to sign with: among the keys of `usage` whose certificate is valid now, the one
    /// whose certificate became valid last. Cached for 60 seconds.
    pub async fn current(
        &self,
        usage: CredentialKeyUsage,
    ) -> Result<CurrentCredentialKey, CredentialKeyError> {
        if !usage.has_certificate() {
            return Err(CredentialKeyError::UnsupportedUsage(usage));
        }
        let now = self.clock.now();
        let generation = {
            let slot = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(loaded) = slot.keys.get(&usage) {
                let age = now - loaded.loaded_at;
                if !age.is_negative() && age < CACHE_TTL && now < loaded.not_after {
                    self.warn_if_expiring(loaded, usage, now);
                    return Ok(loaded.current.clone());
                }
            }
            slot.generation
        };

        let keys = {
            let mut uow = self.store.begin().await?;
            uow.credential_signing_keys().list().await?
        };
        let selected = CredentialSigningKey::select_current(&keys, usage, now)
            .ok_or(CredentialKeyError::NoActiveKey(usage))?;
        let certificate = selected
            .certificate()
            .ok_or(CredentialKeyError::NoActiveKey(usage))?;
        let kid = selected.kid().as_inner();
        let der = self.sealer.open(selected.sealed_private_key(), &aad(kid))?;
        let key = SigningKey::from_pkcs8_der(&der)?.with_thumbprint_kid();
        let chain = CertificateChain::from_der(certificate.chain.iter().cloned())?;
        let loaded = Loaded {
            loaded_at: now,
            not_after: certificate.not_after,
            current: CurrentCredentialKey { key, chain },
        };
        self.warn_if_expiring(&loaded, usage, now);
        let mut slot = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if slot.generation == generation {
            slot.keys.insert(usage, loaded.clone());
        }
        Ok(loaded.current)
    }

    fn warn_if_expiring(&self, loaded: &Loaded, usage: CredentialKeyUsage, now: OffsetDateTime) {
        if loaded.not_after - now < EXPIRY_WARNING {
            tracing::warn!(
                kid = loaded.current.key.kid().map(|k| k.as_inner().as_str()),
                usage = usage.as_str(),
                not_after = %rfc3339(loaded.not_after),
                "credential signing key certificate expires soon"
            );
        }
    }

    fn clear_cache(&self) {
        let mut slot = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        slot.keys.clear();
        slot.decryption = None;
        slot.generation += 1;
    }

    fn summary(&self, key: &CredentialSigningKey) -> CredentialKeySummary {
        let certificate = key.certificate();
        let chain =
            certificate.and_then(|c| CertificateChain::from_der(c.chain.iter().cloned()).ok());
        CredentialKeySummary {
            kid: key.kid().as_inner().clone(),
            usage: key.usage(),
            status: key.status(self.clock.now()),
            created_at: key.created_at(),
            not_before: certificate.map(|c| c.not_before),
            not_after: certificate.map(|c| c.not_after),
            subject: chain.as_ref().map(|c| c.leaf_subject().to_owned()),
            issuer: chain.as_ref().map(|c| c.leaf_issuer().to_owned()),
        }
    }

    fn event(&self, kind: AuditKind, actor: AuditActor) -> AuditEvent {
        let id = new_uuid_v7(self.clock.as_ref(), self.random.as_ref());
        AuditEvent {
            id,
            occurred_at: self.clock.now(),
            kind,
            outcome: AuditOutcome::Success,
            actor,
            // Operator actions run outside a request: the event id doubles as the request id.
            request_id: id.to_string(),
            client_ip: None,
            client_id: None,
            subject: None,
            details: BTreeMap::new(),
        }
    }
}
