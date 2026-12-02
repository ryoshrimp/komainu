//! Verification of the `jwt` proof type (OID4VCI Appendix F.1).

use std::collections::HashMap;
use std::time::Duration;

use komainu_jose::jws::{self, DEFAULT_MAX_TOKEN_LEN, VerifyOptions};
use komainu_jose::{Algorithm, JoseError, VerifyingKey};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use time::OffsetDateTime;

use crate::error::ProofError;
use crate::metadata::CredentialIssuerMetadata;
use crate::nonce::NonceIssuer;

const PROOF_TYP: &str = "openid4vci-proof+jwt";
const MAX_LEEWAY_SECS: u64 = 300;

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
    key: VerifyingKey,
    issued_at: OffsetDateTime,
    issuer: Option<String>,
}

impl VerifiedProof {
    /// The public key of the `jwk` header: the key to bind the credential to.
    pub fn key(&self) -> &VerifyingKey {
        &self.key
    }

    /// The `iat` of the proof.
    pub fn issued_at(&self) -> OffsetDateTime {
        self.issued_at
    }

    /// The `iss` of the proof, when it has one.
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
    /// The allowed algorithms of each configuration, `None` without `key_binding`.
    configurations: HashMap<String, Option<Vec<Algorithm>>>,
    nonces: NonceIssuer,
    leeway: Duration,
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
                (id.to_owned(), algs)
            })
            .collect();
        Self {
            credential_issuer: metadata.credential_issuer().to_owned(),
            configurations,
            nonces,
            leeway: Self::DEFAULT_IAT_LEEWAY,
        }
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
        let allowed = self
            .configurations
            .get(credential_configuration_id)
            .ok_or(ProofError::UnknownCredentialConfiguration)?
            .as_ref()
            .ok_or(ProofError::KeyBindingNotSupported)?;

        let header = jws::peek_header(proof_jwt, DEFAULT_MAX_TOKEN_LEN)
            .map_err(|e| invalid(peek_reason(&e)))?;
        if !allowed.contains(&header.algorithm()) {
            return Err(invalid("alg"));
        }
        if header.kid().is_some() {
            return Err(invalid("kid"));
        }
        let options = VerifyOptions::new().require_typ(PROOF_TYP);
        let verified = jws::verify_embedded_jwk(proof_jwt, &options)
            .map_err(|e| invalid(verify_reason(&e)))?;

        if !is_object(&verified.payload) {
            return Err(invalid("claims"));
        }
        let claims: Claims =
            serde_json::from_slice(&verified.payload).map_err(|_| invalid("claims"))?;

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
        Ok(VerifiedProof {
            key: verified.key,
            issued_at,
            issuer,
        })
    }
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
