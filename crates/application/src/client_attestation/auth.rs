//! `ExtensionClientAuth` for `attest_jwt_client_auth` and `attest_jwt_client_auth_dpop`.

use std::sync::Arc;

use komainu_domain::Jkt;
use komainu_jose::jws::{self, VerifyOptions};
use komainu_jose::x509::{CertificateProfile, validate_chain};
use komainu_jose::{Algorithm, VerifyingKey};
use serde_json::{Map, Value, json};
use time::{Duration as TimeDuration, OffsetDateTime};

use super::jwt::{read_x5c, unverified_sub};
use super::{AttestationChallenges, WalletAttestationConfig, WalletAttestationConfigError};
use crate::port::{
    AttestationStatusCheck, AttestationStatusError, AttestationStatusOutcome, BoxFuture, Clock,
    StatusListReference,
};
use crate::token::{
    ClientAuthRejection, ClientAuthRequest, ClientAuthVerified, CredentialNames,
    ExtensionClientAuth, PresentedClientCredentials,
};

/// `token_endpoint_auth_method`: the attestation and a PoP JWT.
pub const ATTEST_JWT_CLIENT_AUTH: &str = "attest_jwt_client_auth";
/// `token_endpoint_auth_method`: the attestation and either a PoP JWT or the DPoP proof.
pub const ATTEST_JWT_CLIENT_AUTH_DPOP: &str = "attest_jwt_client_auth_dpop";
/// The header that carries the Client Attestation JWT.
pub const CLIENT_ATTESTATION_HEADER: &str = "OAuth-Client-Attestation";
/// The header that carries the Client Attestation PoP JWT.
pub const CLIENT_ATTESTATION_POP_HEADER: &str = "OAuth-Client-Attestation-PoP";
/// The response header that carries a new challenge.
pub const CLIENT_ATTESTATION_CHALLENGE_HEADER: &str = "OAuth-Client-Attestation-Challenge";

const ATTESTATION_TYP: &str = "oauth-client-attestation+jwt";
const POP_TYP: &str = "oauth-client-attestation-pop+jwt";
const MAX_TOKEN_LEN: usize = 16 * 1024;
/// The clock skew accepted for `iat` and `nbf` of an attestation.
const SKEW: TimeDuration = TimeDuration::seconds(60);

/// Client authentication with a Client Attestation (draft-ietf-oauth-attestation-based-client-auth-12).
/// Register it with `KomainuBuilder::client_auth_method`.
pub struct WalletAttestationAuth {
    config: WalletAttestationConfig,
    challenges: Option<AttestationChallenges>,
    clock: Arc<dyn Clock>,
    status: Option<Arc<dyn AttestationStatusCheck>>,
}

impl std::fmt::Debug for WalletAttestationAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalletAttestationAuth")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl WalletAttestationAuth {
    /// Checks `config` and makes the challenges with `clock`.
    ///
    /// # Errors
    ///
    /// [`WalletAttestationConfigError`] when a value is out of range or no client is trusted.
    pub fn new(
        config: WalletAttestationConfig,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, WalletAttestationConfigError> {
        config.validate()?;
        let challenges = config
            .challenges
            .clone()
            .map(|c| AttestationChallenges::new(c, clock.clone()));
        Ok(Self {
            config,
            challenges,
            clock,
            status: None,
        })
    }

    /// The status check. Without it while status checking is on, an attestation with `status`
    /// fails with `Unavailable { reason: "status_unchecked" }`. Has no effect when status
    /// checking is off.
    #[must_use]
    pub fn with_status_check(mut self, check: Arc<dyn AttestationStatusCheck>) -> Self {
        self.status = self.config.status_max_cache.map(|_| check);
        self
    }

    /// The challenges to serve at `POST /challenge`, when turned on.
    pub fn challenges(&self) -> Option<AttestationChallenges> {
        self.challenges.clone()
    }

    /// Whether status checking is on.
    pub fn status_checking_enabled(&self) -> bool {
        self.config.status_max_cache.is_some()
    }
}

fn invalid(reason: &'static str) -> ClientAuthRejection {
    ClientAuthRejection::Invalid { reason }
}

/// `jws::verify` only uses the key whose `kid` equals the header's. The `kid` is not
/// meaningful here (the key comes from `x5c` or `cnf`), so give the key the header's.
pub(super) fn with_header_kid(
    key: VerifyingKey,
    token: &str,
    max_token_len: usize,
) -> VerifyingKey {
    match jws::peek_header(token, max_token_len) {
        Ok(header) => match header.kid() {
            Some(kid) => key.with_kid(kid.clone()),
            None => key,
        },
        Err(_) => key,
    }
}

fn number(claims: &Map<String, Value>, name: &str) -> Option<f64> {
    claims.get(name)?.as_f64()
}

/// A timestamp claim, as a time. `None` when missing, not a number or out of range.
pub(super) fn time_claim(claims: &Map<String, Value>, name: &str) -> Option<OffsetDateTime> {
    let seconds = number(claims, name)?.floor();
    if !seconds.is_finite() || seconds.abs() > 1e12 {
        return None;
    }
    #[expect(clippy::cast_possible_truncation, reason = "bounded just above")]
    OffsetDateTime::from_unix_timestamp(seconds as i64).ok()
}

/// What `verify` takes from a valid attestation.
struct Attestation {
    key: VerifyingKey,
    status: Option<Value>,
}

impl WalletAttestationAuth {
    /// Steps 1 to 5 of the design: the chain, the signature, the claims.
    fn check_attestation(
        &self,
        request: &ClientAuthRequest<'_>,
        token: &str,
    ) -> Result<Attestation, ClientAuthRejection> {
        let client_id = request.client.id().as_inner().to_string();
        let now = request.now;
        let anchors = self
            .config
            .trusted
            .get(&client_id)
            .ok_or_else(|| invalid("untrusted_client"))?;
        let chain = read_x5c(token).ok_or_else(|| invalid("attestation_chain"))?;
        validate_chain(&chain, anchors, CertificateProfile::Basic, now)
            .map_err(|_| invalid("attestation_chain"))?;
        let verified = jws::verify(
            token,
            &[with_header_kid(
                chain.leaf_key().clone(),
                token,
                MAX_TOKEN_LEN,
            )],
            &VerifyOptions::new()
                .require_typ(ATTESTATION_TYP)
                .max_token_len(MAX_TOKEN_LEN),
        )
        .map_err(|_| invalid("attestation_signature"))?;
        let claims = match serde_json::from_slice(&verified.payload) {
            Ok(Value::Object(claims)) => claims,
            _ => return Err(invalid("attestation_claims")),
        };
        match claims.get("sub").and_then(Value::as_str) {
            Some(sub) if sub == client_id => {}
            Some(_) => return Err(invalid("attestation_sub")),
            None => return Err(invalid("attestation_claims")),
        }
        let exp = time_claim(&claims, "exp").ok_or_else(|| invalid("attestation_claims"))?;
        let iat = time_claim(&claims, "iat").ok_or_else(|| invalid("attestation_claims"))?;
        if now >= exp || iat > now + SKEW {
            return Err(invalid("attestation_claims"));
        }
        if claims.contains_key("nbf") {
            let nbf = time_claim(&claims, "nbf").ok_or_else(|| invalid("attestation_claims"))?;
            if now + SKEW < nbf {
                return Err(invalid("attestation_claims"));
            }
        }
        let key = claims
            .get("cnf")
            .and_then(|cnf| cnf.get("jwk"))
            .filter(|jwk| jwk.is_object())
            .and_then(|jwk| VerifyingKey::from_jwk(&jwk.to_string()).ok())
            .filter(|key| matches!(key.algorithm(), Algorithm::Es256 | Algorithm::Rs256))
            .ok_or_else(|| invalid("attestation_claims"))?;
        if let Some(max_age) = self.config.max_attestation_age
            && let Ok(max_age) = TimeDuration::try_from(max_age)
            && now - iat > max_age
        {
            return Err(ClientAuthRejection::UseFreshAttestation);
        }
        // Step 5: the core does not compare the form's `client_id`.
        if request
            .presented
            .client_id
            .as_deref()
            .is_some_and(|id| id != client_id)
        {
            return Err(invalid("client_id_mismatch"));
        }
        Ok(Attestation {
            key,
            status: claims.get("status").cloned(),
        })
    }

    /// Step 6: the PoP JWT. Returns the `jti` and the end of its replay protection.
    fn check_pop(
        &self,
        request: &ClientAuthRequest<'_>,
        attestation: &Attestation,
        pop: &str,
    ) -> Result<(String, OffsetDateTime), ClientAuthRejection> {
        let verified = jws::verify(
            pop,
            &[with_header_kid(attestation.key.clone(), pop, MAX_TOKEN_LEN)],
            &VerifyOptions::new()
                .require_typ(POP_TYP)
                .max_token_len(MAX_TOKEN_LEN),
        )
        .map_err(|_| invalid("pop_signature"))?;
        let claims = match serde_json::from_slice(&verified.payload) {
            Ok(Value::Object(claims)) => claims,
            _ => return Err(invalid("pop_claims")),
        };
        let aud_ok = match claims.get("aud") {
            Some(Value::String(aud)) => aud == request.issuer,
            Some(Value::Array(list)) => list.iter().any(|a| a.as_str() == Some(request.issuer)),
            _ => false,
        };
        let jti = claims
            .get("jti")
            .and_then(Value::as_str)
            .filter(|jti| (1..=255).contains(&jti.len()))
            .ok_or_else(|| invalid("pop_claims"))?;
        let iat = time_claim(&claims, "iat").ok_or_else(|| invalid("pop_claims"))?;
        let window = TimeDuration::try_from(self.config.pop_iat_window)
            .map_err(|_| invalid("pop_claims"))?;
        if !aud_ok || (request.now - iat).abs() > window {
            return Err(invalid("pop_claims"));
        }
        // 3. A challenge: ignored when none is configured.
        if let Some(challenges) = &self.challenges {
            let valid = match claims.get("challenge") {
                Some(Value::String(c)) => Some(challenges.verify(c)),
                Some(_) => Some(false),
                None => challenges.is_required().then_some(false),
            };
            if valid == Some(false) {
                return Err(ClientAuthRejection::UseChallenge {
                    challenge: challenges.issue(),
                });
            }
        }
        // `jti` is kept (replay) until the PoP can no longer pass the `iat` check.
        Ok((jti.to_owned(), iat + window))
    }

    async fn verify_now(
        &self,
        request: &ClientAuthRequest<'_>,
    ) -> Result<ClientAuthVerified, ClientAuthRejection> {
        let attestation_token = request
            .presented
            .header(CLIENT_ATTESTATION_HEADER)
            .ok_or_else(|| invalid("missing"))?;
        let pop_token = request.presented.header(CLIENT_ATTESTATION_POP_HEADER);
        // The mode comes from the request; the registration says which modes are allowed.
        let combined = match (pop_token, request.dpop_jkt) {
            (Some(_), _) => false,
            (None, Some(_)) => true,
            (None, None) => return Err(invalid("missing_pop")),
        };
        if combined {
            if request.method != ATTEST_JWT_CLIENT_AUTH_DPOP {
                return Err(invalid("missing_pop"));
            }
            if !self.config.combined_mode {
                return Err(invalid("method_disabled"));
            }
        }
        let attestation = self.check_attestation(request, attestation_token)?;
        let thumbprint = attestation.key.thumbprint();
        let verified = match (pop_token, request.dpop_jkt) {
            (Some(pop), _) => {
                let (jti, expires_at) = self.check_pop(request, &attestation, pop)?;
                let jkt = Jkt::parse(&thumbprint)
                    .map_err(|e| ClientAuthRejection::Failed(Box::new(e)))?;
                ClientAuthVerified::new()
                    .with_used_jti(jti, expires_at)
                    .with_instance_key(jkt)
            }
            (None, Some(dpop_jkt)) => {
                if thumbprint != dpop_jkt.as_str() {
                    return Err(invalid("dpop_key_mismatch"));
                }
                ClientAuthVerified::new().with_instance_key(dpop_jkt.clone())
            }
            (None, None) => return Err(invalid("missing_pop")),
        };
        // Step 8: status.
        if let Some(status) = &attestation.status {
            let reference = StatusListReference::from_claim(status)
                .ok_or_else(|| invalid("attestation_status"))?;
            let client_id = request.client.id().as_inner();
            let anchors = self.config.trusted.get(client_id.as_str());
            let (Some(check), Some(anchors)) = (&self.status, anchors) else {
                return Err(ClientAuthRejection::Unavailable {
                    reason: "status_unchecked",
                });
            };
            match check
                .check(client_id, &reference, anchors, self.clock.now())
                .await
            {
                Ok(AttestationStatusOutcome::Valid) => {}
                Ok(AttestationStatusOutcome::NotValid) => {
                    return Err(invalid("attestation_revoked"));
                }
                Err(AttestationStatusError::IndexOutOfRange) => {
                    return Err(invalid("attestation_status"));
                }
                // Fail closed: any failure to get a verified list is `status_list_unavailable`.
                Err(AttestationStatusError::Unavailable) => {
                    return Err(ClientAuthRejection::Unavailable {
                        reason: "status_list_unavailable",
                    });
                }
            }
        }
        Ok(verified)
    }
}

impl ExtensionClientAuth for WalletAttestationAuth {
    fn method(&self) -> &str {
        ATTEST_JWT_CLIENT_AUTH
    }

    fn additional_methods(&self) -> Vec<String> {
        vec![ATTEST_JWT_CLIENT_AUTH_DPOP.to_owned()]
    }

    fn advertised_methods(&self) -> Vec<String> {
        let mut methods = vec![ATTEST_JWT_CLIENT_AUTH.to_owned()];
        if self.config.combined_mode {
            methods.push(ATTEST_JWT_CLIENT_AUTH_DPOP.to_owned());
        }
        methods
    }

    fn credential_names(&self) -> CredentialNames {
        CredentialNames::new(
            vec![
                CLIENT_ATTESTATION_HEADER.to_owned(),
                CLIENT_ATTESTATION_POP_HEADER.to_owned(),
            ],
            Vec::new(),
        )
    }

    fn metadata(&self, issuer: &str) -> Map<String, Value> {
        let mut map = Map::new();
        map.insert(
            "client_attestation_signing_alg_values_supported".to_owned(),
            json!(["ES256", "RS256"]),
        );
        map.insert(
            "client_attestation_pop_signing_alg_values_supported".to_owned(),
            json!(["ES256", "RS256"]),
        );
        if self.config.advertise_pop_methods {
            let methods = if self.config.combined_mode {
                json!(["attestation_pop_jwt", "dpop_combined"])
            } else {
                json!(["attestation_pop_jwt"])
            };
            map.insert(
                "client_attestation_pop_methods_supported".to_owned(),
                methods,
            );
        }
        if self.challenges.is_some() {
            map.insert(
                "challenge_endpoint".to_owned(),
                Value::String(format!("{issuer}/challenge")),
            );
        }
        map
    }

    fn identify(&self, presented: &PresentedClientCredentials) -> Option<String> {
        let token = presented.header(CLIENT_ATTESTATION_HEADER)?;
        unverified_sub(token, MAX_TOKEN_LEN)
    }

    fn verify<'a>(
        &'a self,
        request: ClientAuthRequest<'a>,
    ) -> BoxFuture<'a, Result<ClientAuthVerified, ClientAuthRejection>> {
        Box::pin(async move { self.verify_now(&request).await })
    }
}
