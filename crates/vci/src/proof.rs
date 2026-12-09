//! Verification of the `jwt` proof type (OID4VCI Appendix F.1).

use std::collections::HashMap;
use std::time::Duration;

use komainu_jose::jws::{self, DEFAULT_MAX_TOKEN_LEN, VerifyOptions};
use komainu_jose::x509::TrustAnchors;
use komainu_jose::{Algorithm, JoseError, Kid, VerifyingKey};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use time::OffsetDateTime;

use crate::configuration::KeyAttestationRequirement;
use crate::error::ProofError;
use crate::key_attestation::{
    KeyAttestation, MAX_PROOF_WITH_ATTESTATION_LEN, Use, Verification, header_json,
    verify_key_attestation,
};
use crate::metadata::CredentialIssuerMetadata;
use crate::nonce::NonceIssuer;

const PROOF_TYP: &str = "openid4vci-proof+jwt";
const MAX_LEEWAY_SECS: u64 = 300;
/// How much of a jwt proof is read to find out whether it carries a `key_attestation`.
const MAX_PROOF_HEADER_PEEK_LEN: usize = 64 * 1024;

/// Who presents the proof: the client the access token was issued to.
///
/// The `iss` claim of a proof is the `client_id` of the wallet (Appendix F.1), so it is compared
/// with the client of the access token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofContext {
    client_id: Option<String>,
}

impl ProofContext {
    /// The access token was issued to the client `client_id`. A proof may leave out `iss`, or
    /// set it to this value.
    pub fn client(client_id: impl Into<String>) -> Self {
        Self {
            client_id: Some(client_id.into()),
        }
    }

    /// The access token was issued without client identification (for example a pre-authorized
    /// code flow with an anonymous wallet). A proof must not have `iss`.
    pub fn anonymous() -> Self {
        Self { client_id: None }
    }
}

/// A proof that passed [`ProofVerifier::verify`].
#[derive(Debug, Clone)]
pub struct VerifiedProof {
    keys: Vec<VerifyingKey>,
    signing_key: VerifyingKey,
    issued_at: OffsetDateTime,
    issuer: Option<String>,
    key_attestation: Option<KeyAttestation>,
}

impl VerifiedProof {
    /// The key that signed the jwt proof, or the first attested key of an `attestation` proof.
    pub fn key(&self) -> &VerifyingKey {
        &self.signing_key
    }

    /// The keys to bind the credential to: all `attested_keys` with a Key Attestation, otherwise
    /// only [`key`](Self::key).
    pub fn keys(&self) -> &[VerifyingKey] {
        &self.keys
    }

    /// The verified Key Attestation, when the proof had one.
    pub fn key_attestation(&self) -> Option<&KeyAttestation> {
        self.key_attestation.as_ref()
    }

    /// The `iat` of the proof (of the Key Attestation for an `attestation` proof).
    pub fn issued_at(&self) -> OffsetDateTime {
        self.issued_at
    }

    /// The `iss` of the proof, when it has one. Always `None` for an `attestation` proof.
    pub fn issuer(&self) -> Option<&str> {
        self.issuer.as_deref()
    }
}

/// Verifies the `jwt` proofs of a Credential Request (OID4VCI Appendix F.1) and returns the key
/// to bind the credential to.
///
/// It checks the `typ`, the algorithm allowed by the configuration's `key_binding`, the
/// signature with the `jwk` of the header, `aud` (the exact `credential_issuer`), `iss`, `iat`
/// and the `c_nonce` of a [`NonceIssuer`]. A proof without a `nonce` is rejected. It does not
/// parse the `proofs` object of the request, and does not check who owns the key.
///
/// ```
/// use komainu_jose::{SigningKey, jws::{self, SignOptions}};
/// use komainu_vci::{
///     CredentialConfiguration, CredentialIssuerMetadata, NonceIssuer, NonceKey, ProofContext,
///     ProofVerifier,
/// };
/// use time::OffsetDateTime;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let metadata = CredentialIssuerMetadata::builder("https://issuer.example")
///     .credential_configuration(
///         "id",
///         CredentialConfiguration::sd_jwt_vc("https://issuer.example/id").key_binding(["ES256"]),
///     )
///     .build()?;
/// let nonces = NonceIssuer::new(NonceKey::generate()?);
/// let verifier = ProofVerifier::new(&metadata, nonces.clone());
///
/// let now = OffsetDateTime::now_utc();
/// let key = SigningKey::generate_es256()?;
/// let claims = serde_json::json!({
///     "aud": "https://issuer.example",
///     "iat": now.unix_timestamp(),
///     "nonce": nonces.issue(now)?,
/// });
/// let proof = jws::sign(
///     &serde_json::to_vec(&claims)?,
///     &key,
///     &SignOptions::new().typ("openid4vci-proof+jwt").embed_jwk(),
/// )?;
/// let verified = verifier.verify("id", &proof, &ProofContext::anonymous(), now)?;
/// assert_eq!(verified.key().jwk_thumbprint(), key.verifying_key().jwk_thumbprint());
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct ProofVerifier {
    credential_issuer: String,
    configurations: HashMap<String, ProofConfig>,
    nonces: NonceIssuer,
    leeway: Duration,
    key_attestation_anchors: Option<TrustAnchors>,
}

/// What `ProofVerifier` needs to know about a credential configuration.
#[derive(Clone)]
struct ProofConfig {
    /// The allowed algorithms, `None` without `key_binding`.
    algs: Option<Vec<Algorithm>>,
    key_attestations: Option<KeyAttestationRequirement>,
}

impl ProofVerifier {
    /// The default tolerance of `iat` and of the nonce's issue time: 60 seconds.
    pub const DEFAULT_IAT_LEEWAY: Duration = Duration::from_secs(60);

    /// Copies what it needs from `metadata`. `nonces` must be the issuer of the Nonce Endpoint
    /// (or share its key).
    pub fn new(metadata: &CredentialIssuerMetadata, nonces: NonceIssuer) -> Self {
        let configurations = metadata
            .configurations()
            .map(|(id, c)| {
                let algs = c.proof_signing_algs().map(|algs| {
                    // `build` accepts only ES256 and RS256 (F-9), so every name parses.
                    algs.iter()
                        .filter_map(|a| a.parse::<Algorithm>().ok())
                        .collect()
                });
                let config = ProofConfig {
                    algs,
                    key_attestations: c.key_attestation_requirement().cloned(),
                };
                (id.to_owned(), config)
            })
            .collect();
        Self {
            credential_issuer: metadata.credential_issuer().to_owned(),
            configurations,
            nonces,
            leeway: Self::DEFAULT_IAT_LEEWAY,
            key_attestation_anchors: None,
        }
    }

    /// Sets the trust anchors of the signers of Key Attestations, replacing earlier ones. They
    /// are shared by all configurations. Without them every Key Attestation is rejected.
    #[must_use]
    pub fn key_attestation_trust(mut self, anchors: TrustAnchors) -> Self {
        self.key_attestation_anchors = Some(anchors);
        self
    }

    /// The trust anchors of Key Attestations, if set.
    #[cfg(feature = "status-list")]
    pub(crate) fn key_attestation_anchors(&self) -> Option<&TrustAnchors> {
        self.key_attestation_anchors.as_ref()
    }

    /// Sets the tolerance. It is cut to whole seconds and kept within 0 to 300 seconds.
    #[must_use]
    pub fn iat_leeway(mut self, leeway: Duration) -> Self {
        self.leeway = Duration::from_secs(leeway.as_secs().min(MAX_LEEWAY_SECS));
        self
    }

    /// Verifies the `jwt` proof `proof_jwt` for the configuration `credential_configuration_id`
    /// at `now`. The first failing check is returned.
    ///
    /// # Errors
    ///
    /// - [`ProofError::UnknownCredentialConfiguration`] when the id is not in the metadata.
    /// - [`ProofError::KeyBindingNotSupported`] when the configuration has no `key_binding`.
    /// - [`ProofError::InvalidNonce`] when the `nonce` is not a valid, unexpired `c_nonce`.
    /// - [`ProofError::InvalidProof`] for any other fault.
    pub fn verify(
        &self,
        credential_configuration_id: &str,
        proof_jwt: &str,
        context: &ProofContext,
        now: OffsetDateTime,
    ) -> Result<VerifiedProof, ProofError> {
        let config = self
            .configurations
            .get(credential_configuration_id)
            .ok_or(ProofError::UnknownCredentialConfiguration)?;
        let allowed = config
            .algs
            .as_ref()
            .ok_or(ProofError::KeyBindingNotSupported)?;

        // Only a configuration with Key Attestation looks at the `key_attestation` header.
        let mut raw_header = None;
        let mut max_len = DEFAULT_MAX_TOKEN_LEN;
        if config.key_attestations.is_some() {
            if proof_jwt.len() > MAX_PROOF_HEADER_PEEK_LEN {
                return Err(invalid("malformed"));
            }
            let raw = header_json(proof_jwt).ok_or_else(|| invalid("malformed"))?;
            if raw.contains_key("key_attestation") {
                max_len = MAX_PROOF_WITH_ATTESTATION_LEN;
            }
            raw_header = Some(raw);
        }

        let header = jws::peek_header(proof_jwt, max_len).map_err(|e| invalid(peek_reason(&e)))?;
        if !allowed.contains(&header.algorithm()) {
            return Err(invalid("alg"));
        }
        let options = VerifyOptions::new()
            .require_typ(PROOF_TYP)
            .max_token_len(max_len);

        let attestation_jwt = match raw_header.as_ref().and_then(|h| h.get("key_attestation")) {
            None => {
                if matches!(
                    config.key_attestations,
                    Some(KeyAttestationRequirement::Required(_))
                ) {
                    return Err(invalid("key_attestation_required"));
                }
                None
            }
            Some(Value::String(jwt)) => Some(jwt),
            Some(_) => return Err(invalid("key_attestation_header")),
        };

        let (payload, signing_key, key_attestation) = match (attestation_jwt, &raw_header) {
            (Some(attestation_jwt), Some(raw)) => {
                let attestation = self.verify_attestation_jwt(
                    attestation_jwt,
                    allowed,
                    config,
                    Use::JwtProof,
                    now,
                )?;
                if raw.contains_key("x5c") || raw.contains_key("jwk") == header.kid().is_some() {
                    return Err(invalid("proof_key"));
                }
                let (payload, key) = if raw.contains_key("jwk") {
                    let verified = jws::verify_embedded_jwk(proof_jwt, &options)
                        .map_err(|e| invalid(verify_reason(&e)))?;
                    let thumbprint = verified.key.jwk_thumbprint();
                    if !attestation
                        .attested_keys()
                        .iter()
                        .any(|k| k.jwk_thumbprint() == thumbprint)
                    {
                        return Err(invalid("proof_key_not_attested"));
                    }
                    (verified.payload, verified.key)
                } else {
                    let kid = header.kid().expect("checked above");
                    verify_with_attested_keys(proof_jwt, kid, &attestation, &options)?
                };
                (payload, key, Some(attestation))
            }
            _ => {
                if header.kid().is_some() {
                    return Err(invalid("kid"));
                }
                let verified = jws::verify_embedded_jwk(proof_jwt, &options)
                    .map_err(|e| invalid(verify_reason(&e)))?;
                (verified.payload, verified.key, None)
            }
        };

        if !is_object(&payload) {
            return Err(invalid("claims"));
        }
        let claims: Claims = serde_json::from_slice(&payload).map_err(|_| invalid("claims"))?;

        match &claims.aud {
            Some(Value::String(aud)) if *aud == self.credential_issuer => {}
            _ => return Err(invalid("aud")),
        }
        let iat = claims
            .iat
            .as_ref()
            .and_then(Value::as_i64)
            .ok_or_else(|| invalid("iat"))?;
        let issued_at = OffsetDateTime::from_unix_timestamp(iat).map_err(|_| invalid("iat"))?;
        let issuer = match claims.iss {
            None => None,
            Some(Value::String(iss)) => Some(iss),
            Some(_) => return Err(invalid("iss")),
        };
        match (&context.client_id, &issuer) {
            (Some(client), Some(iss)) if client != iss => return Err(invalid("iss")),
            (None, Some(_)) => return Err(invalid("iss")),
            _ => {}
        }
        let nonce = claims.nonce.ok_or_else(|| invalid("nonce missing"))?;
        let Value::String(nonce) = nonce else {
            return Err(ProofError::InvalidNonce {
                reason: "malformed",
            });
        };
        let leeway = self.leeway;
        let nonce_issued = self
            .nonces
            .check(&nonce, now, leeway)
            .map_err(|r| ProofError::InvalidNonce { reason: r.reason() })?;

        let leeway = i64::try_from(leeway.as_secs()).unwrap_or(i64::MAX);
        if iat < nonce_issued.saturating_sub(leeway)
            || iat > now.unix_timestamp().saturating_add(leeway)
        {
            return Err(invalid("iat"));
        }
        let keys = match &key_attestation {
            Some(attestation) => attestation.attested_keys().to_vec(),
            None => vec![signing_key.clone()],
        };
        Ok(VerifiedProof {
            keys,
            signing_key,
            issued_at,
            issuer,
            key_attestation,
        })
    }

    /// Verifies one JWT of the `attestation` proof type for the configuration
    /// `credential_configuration_id` at `now`. The first failing check is returned.
    ///
    /// The result binds the credential to all `attested_keys`; [`VerifiedProof::key`] is the first
    /// of them and [`VerifiedProof::issuer`] is `None`.
    ///
    /// # Errors
    ///
    /// - [`ProofError::UnknownCredentialConfiguration`] when the id is not in the metadata.
    /// - [`ProofError::KeyBindingNotSupported`] when the configuration has no `key_binding`.
    /// - [`ProofError::InvalidNonce`] when the `nonce` is not a valid, unexpired `c_nonce`.
    /// - [`ProofError::InvalidProof`] for any other fault, also when the configuration does not
    ///   use Key Attestation.
    pub fn verify_attestation(
        &self,
        credential_configuration_id: &str,
        attestation_jwt: &str,
        now: OffsetDateTime,
    ) -> Result<VerifiedProof, ProofError> {
        let config = self
            .configurations
            .get(credential_configuration_id)
            .ok_or(ProofError::UnknownCredentialConfiguration)?;
        let algs = config
            .algs
            .as_ref()
            .ok_or(ProofError::KeyBindingNotSupported)?;
        if config.key_attestations.is_none() {
            return Err(invalid("attestation_not_supported"));
        }
        let attestation =
            self.verify_attestation_jwt(attestation_jwt, algs, config, Use::ProofType, now)?;
        Ok(VerifiedProof {
            keys: attestation.attested_keys().to_vec(),
            signing_key: attestation.attested_keys()[0].clone(),
            issued_at: attestation.issued_at(),
            issuer: None,
            key_attestation: Some(attestation),
        })
    }

    fn verify_attestation_jwt(
        &self,
        jwt: &str,
        algs: &[Algorithm],
        config: &ProofConfig,
        usage: Use,
        now: OffsetDateTime,
    ) -> Result<KeyAttestation, ProofError> {
        verify_key_attestation(
            jwt,
            &Verification {
                algs,
                requirement: config.key_attestations.as_ref(),
                anchors: self.key_attestation_anchors.as_ref(),
                nonces: &self.nonces,
                leeway: self.leeway,
                now,
                usage,
            },
        )
    }
}

/// Verifies `token` with each attested key in turn, giving the key the `kid` of the header.
/// One call per key: with many keys `jws::verify` would try only the first one with that `kid`.
fn verify_with_attested_keys(
    token: &str,
    kid: &Kid,
    attestation: &KeyAttestation,
    options: &VerifyOptions,
) -> Result<(Vec<u8>, VerifyingKey), ProofError> {
    for key in attestation.attested_keys() {
        let candidate = key.clone().with_kid(kid.clone());
        match jws::verify(token, std::slice::from_ref(&candidate), options) {
            Ok(verified) => return Ok((verified.payload, key.clone())),
            Err(
                JoseError::AlgorithmMismatch | JoseError::InvalidSignature | JoseError::KeyNotFound,
            ) => {}
            Err(e) => return Err(invalid(verify_reason(&e))),
        }
    }
    Err(invalid("signature"))
}

fn invalid(reason: &'static str) -> ProofError {
    ProofError::InvalidProof { reason }
}

/// `serde` would also read a JSON array as a struct, so look at the first byte.
fn is_object(payload: &[u8]) -> bool {
    payload.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{')
}

fn peek_reason(e: &JoseError) -> &'static str {
    match e {
        JoseError::UnsupportedAlgorithm => "alg",
        _ => "malformed",
    }
}

fn verify_reason(e: &JoseError) -> &'static str {
    match e {
        JoseError::UnsupportedAlgorithm
        | JoseError::KeyNotFound
        | JoseError::InvalidKey(_)
        | JoseError::Malformed("header.jwk")
        | JoseError::UnsupportedHeader(_) => "jwk",
        JoseError::InvalidSignature | JoseError::AlgorithmMismatch => "signature",
        JoseError::InvalidTyp => "typ",
        _ => "malformed",
    }
}

/// The claims read from the payload. A key that is absent is `None`; `null` is `Some(Null)`.
#[derive(Deserialize)]
struct Claims {
    #[serde(default, deserialize_with = "present")]
    aud: Option<Value>,
    #[serde(default, deserialize_with = "present")]
    iat: Option<Value>,
    #[serde(default, deserialize_with = "present")]
    iss: Option<Value>,
    #[serde(default, deserialize_with = "present")]
    nonce: Option<Value>,
}

fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}
