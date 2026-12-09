//! Key Attestation (OID4VCI Appendix D.1): the JWT a key storage signs about the keys of a wallet.

use std::fmt;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use komainu_jose::jws::{self, VerifyOptions};
use komainu_jose::x509::{CertificateProfile, TrustAnchors, validate_chain};
use komainu_jose::{Algorithm, CertificateChain, JoseError, VerifyingKey};
use serde_json::{Map, Value};
use time::OffsetDateTime;
use url::Url;

use crate::configuration::{KeyAttestationRequirement, KeyAttestationsRequired};
use crate::error::ProofError;
use crate::nonce::NonceIssuer;

/// The longest Key Attestation JWT, in bytes. Embedded in a jwt proof and then encrypted, it
/// still fits the 64 KiB limit of a request body.
pub(crate) const MAX_ATTESTATION_LEN: usize = 24 * 1024;
/// The longest jwt proof that carries a Key Attestation: the attestation as base64url in a header
/// plus room for the rest of the proof.
pub(crate) const MAX_PROOF_WITH_ATTESTATION_LEN: usize = MAX_ATTESTATION_LEN * 4 / 3 + 8192;
const MAX_ATTESTED_KEYS: usize = 64;
const MAX_X5C: usize = 10;
const KEY_ATTESTATION_TYP: &str = "key-attestation+jwt";

/// The reference to the Token Status List entry of a Key Attestation (`status.status_list`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationStatus {
    idx: u32,
    uri: String,
}

impl AttestationStatus {
    /// The index of the entry in the list.
    pub fn idx(&self) -> u32 {
        self.idx
    }

    /// The `https` URI of the Status List Token.
    pub fn uri(&self) -> &str {
        &self.uri
    }
}

/// A Key Attestation (OID4VCI Appendix D.1) that passed verification.
///
/// The signer was checked against the trust anchors with its `x5c` chain, so the claims are those
/// of a trusted key storage. `iss` and the other claims are not interpreted; see
/// [`claims`](Self::claims).
#[derive(Clone)]
pub struct KeyAttestation {
    attested_keys: Vec<VerifyingKey>,
    key_storage: Vec<String>,
    user_authentication: Vec<String>,
    certification: Option<String>,
    issued_at: OffsetDateTime,
    expires_at: Option<OffsetDateTime>,
    status: Option<AttestationStatus>,
    chain: CertificateChain,
    claims: Map<String, Value>,
}

impl KeyAttestation {
    /// The keys the attestation vouches for, in the order of `attested_keys`.
    pub fn attested_keys(&self) -> &[VerifyingKey] {
        &self.attested_keys
    }

    /// The `key_storage` values (Appendix D.2). Empty without the claim.
    pub fn key_storage(&self) -> &[String] {
        &self.key_storage
    }

    /// The `user_authentication` values (Appendix D.2). Empty without the claim.
    pub fn user_authentication(&self) -> &[String] {
        &self.user_authentication
    }

    /// The `certification` claim.
    pub fn certification(&self) -> Option<&str> {
        self.certification.as_deref()
    }

    /// The `iat` claim.
    pub fn issued_at(&self) -> OffsetDateTime {
        self.issued_at
    }

    /// The `exp` claim.
    pub fn expires_at(&self) -> Option<OffsetDateTime> {
        self.expires_at
    }

    /// The `status` claim. It is not checked here.
    pub fn status(&self) -> Option<&AttestationStatus> {
        self.status.as_ref()
    }

    /// The `x5c` chain of the signer.
    pub fn certificate_chain(&self) -> &CertificateChain {
        &self.chain
    }

    /// All claims of the payload.
    pub fn claims(&self) -> &Map<String, Value> {
        &self.claims
    }
}

impl fmt::Debug for KeyAttestation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyAttestation")
            .field("attested_keys", &self.attested_keys.len())
            .field("key_storage", &self.key_storage)
            .field("user_authentication", &self.user_authentication)
            .field("status", &self.status.is_some())
            .finish_non_exhaustive()
    }
}

/// How a Key Attestation reaches the issuer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Use {
    /// In the `key_attestation` header of a jwt proof: `exp` is required.
    JwtProof,
    /// As the `attestation` proof type.
    ProofType,
}

/// What `verify_key_attestation` needs besides the JWT.
pub(crate) struct Verification<'a> {
    /// The algorithms of the configuration's `key_binding`.
    pub algs: &'a [Algorithm],
    pub requirement: Option<&'a KeyAttestationRequirement>,
    pub anchors: Option<&'a TrustAnchors>,
    pub nonces: &'a NonceIssuer,
    pub leeway: Duration,
    pub now: OffsetDateTime,
    pub usage: Use,
}

fn invalid(reason: &'static str) -> ProofError {
    ProofError::InvalidProof { reason }
}

/// The decoded header of a JWS Compact string as a JSON object. No signature is checked.
pub(crate) fn header_json(token: &str) -> Option<Map<String, Value>> {
    let part = token.split('.').next()?;
    let bytes = URL_SAFE_NO_PAD.decode(part).ok()?;
    match serde_json::from_slice(&bytes).ok()? {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

/// The `x5c` header (RFC 7515 §4.1.6): 1 to 10 strings of standard base64 with padding.
fn read_x5c(header: &Map<String, Value>) -> Option<CertificateChain> {
    let list = header.get("x5c")?.as_array()?;
    if list.is_empty() || list.len() > MAX_X5C {
        return None;
    }
    let ders = list
        .iter()
        .map(|item| STANDARD.decode(item.as_str()?).ok())
        .collect::<Option<Vec<_>>>()?;
    CertificateChain::from_der(ders).ok()
}

/// Verifies the Key Attestation `jwt`. The first failing check is returned, in the order of the
/// design (`docs/design/credential-issuer/key-attestation.md`, the section "Key Attestation の検証").
pub(crate) fn verify_key_attestation(
    jwt: &str,
    v: &Verification<'_>,
) -> Result<KeyAttestation, ProofError> {
    // 1
    let anchors = v.anchors.ok_or(invalid("key_attestation_untrusted"))?;
    // 2
    let header_err = invalid("key_attestation_header");
    if jwt.len() > MAX_ATTESTATION_LEN {
        return Err(header_err);
    }
    let header = jws::peek_header(jwt, MAX_ATTESTATION_LEN).map_err(|e| match e {
        JoseError::UnsupportedAlgorithm => invalid("key_attestation_alg"),
        _ => invalid("key_attestation_header"),
    })?;
    let raw = header_json(jwt).ok_or(header_err.clone())?;
    if ["kid", "trust_chain", "jwk"]
        .iter()
        .any(|name| raw.contains_key(*name))
    {
        return Err(header_err);
    }
    let chain = read_x5c(&raw).ok_or(header_err)?;
    // 3
    if !v.algs.contains(&header.algorithm()) {
        return Err(invalid("key_attestation_alg"));
    }
    // 4
    let chain_err = invalid("key_attestation_chain");
    validate_chain(&chain, anchors, CertificateProfile::Basic, v.now)
        .map_err(|_| chain_err.clone())?;
    if chain.leaf_key().algorithm() != header.algorithm() {
        return Err(chain_err);
    }
    // 5
    let options = VerifyOptions::new()
        .require_typ(KEY_ATTESTATION_TYP)
        .max_token_len(MAX_ATTESTATION_LEN);
    let verified = jws::verify(jwt, std::slice::from_ref(chain.leaf_key()), &options)
        .map_err(|_| invalid("key_attestation_signature"))?;
    // 6
    let claims_err = invalid("key_attestation_claims");
    let claims: Map<String, Value> =
        serde_json::from_slice(&verified.payload).map_err(|_| claims_err.clone())?;
    // 7
    let leeway = i64::try_from(v.leeway.as_secs()).unwrap_or(i64::MAX);
    let iat = claims
        .get("iat")
        .and_then(Value::as_i64)
        .ok_or(invalid("key_attestation_iat"))?;
    if iat > v.now.unix_timestamp().saturating_add(leeway) {
        return Err(invalid("key_attestation_iat"));
    }
    let issued_at =
        OffsetDateTime::from_unix_timestamp(iat).map_err(|_| invalid("key_attestation_iat"))?;
    // 8
    let exp_err = invalid("key_attestation_exp");
    let expires_at = match claims.get("exp") {
        None if v.usage == Use::JwtProof => return Err(exp_err),
        None => None,
        Some(exp) => {
            let exp = exp.as_i64().ok_or(exp_err.clone())?;
            if v.now.unix_timestamp() >= exp {
                return Err(exp_err);
            }
            Some(OffsetDateTime::from_unix_timestamp(exp).map_err(|_| exp_err)?)
        }
    };
    // 9
    let attested_keys = read_attested_keys(&claims, v.algs)?;
    // 10
    let key_storage = string_list(&claims, "key_storage")?;
    let user_authentication = string_list(&claims, "user_authentication")?;
    let certification = match claims.get("certification") {
        None => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(claims_err),
    };
    // 11
    if let Some(KeyAttestationRequirement::Required(required)) = v.requirement {
        check_required(required, &key_storage, &user_authentication)?;
    }
    // 12
    let status = match claims.get("status") {
        None => None,
        Some(status) => Some(read_status(status).ok_or(invalid("key_attestation_status"))?),
    };
    // 13
    let nonce = claims
        .get("nonce")
        .ok_or(invalid("key_attestation_nonce"))?;
    let Value::String(nonce) = nonce else {
        return Err(ProofError::InvalidNonce {
            reason: "malformed",
        });
    };
    let nonce_issued = v
        .nonces
        .check(nonce, v.now, v.leeway)
        .map_err(|r| ProofError::InvalidNonce { reason: r.reason() })?;
    // 14
    if iat < nonce_issued.saturating_sub(leeway) {
        return Err(invalid("key_attestation_iat"));
    }

    Ok(KeyAttestation {
        attested_keys,
        key_storage,
        user_authentication,
        certification,
        issued_at,
        expires_at,
        status,
        chain,
        claims,
    })
}

fn read_attested_keys(
    claims: &Map<String, Value>,
    algs: &[Algorithm],
) -> Result<Vec<VerifyingKey>, ProofError> {
    let err = invalid("key_attestation_keys");
    let list = claims
        .get("attested_keys")
        .and_then(Value::as_array)
        .ok_or(err.clone())?;
    if list.is_empty() || list.len() > MAX_ATTESTED_KEYS {
        return Err(err);
    }
    let mut keys: Vec<VerifyingKey> = Vec::with_capacity(list.len());
    let mut thumbprints = Vec::with_capacity(list.len());
    for jwk in list {
        if !jwk.is_object() {
            return Err(err);
        }
        let key = VerifyingKey::from_jwk(&jwk.to_string()).map_err(|_| err.clone())?;
        let thumbprint = key.jwk_thumbprint();
        if !algs.contains(&key.algorithm()) || thumbprints.contains(&thumbprint) {
            return Err(err);
        }
        thumbprints.push(thumbprint);
        keys.push(key);
    }
    Ok(keys)
}

/// An optional claim that is a non-empty array of strings. Absent is an empty list.
fn string_list(claims: &Map<String, Value>, name: &str) -> Result<Vec<String>, ProofError> {
    let Some(value) = claims.get(name) else {
        return Ok(Vec::new());
    };
    let list = value
        .as_array()
        .filter(|l| !l.is_empty())
        .and_then(|l| {
            l.iter()
                .map(|v| v.as_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>()
        })
        .ok_or(invalid("key_attestation_claims"))?;
    Ok(list)
}

fn check_required(
    required: &KeyAttestationsRequired,
    key_storage: &[String],
    user_authentication: &[String],
) -> Result<(), ProofError> {
    let any_of = |wanted: Option<&[String]>, have: &[String]| {
        wanted.is_none_or(|wanted| wanted.iter().any(|w| have.contains(w)))
    };
    if !any_of(required.required_key_storage(), key_storage) {
        return Err(invalid("key_attestation_key_storage"));
    }
    if !any_of(required.required_user_authentication(), user_authentication) {
        return Err(invalid("key_attestation_user_authentication"));
    }
    Ok(())
}

/// `status.status_list.idx` (u32) and `uri` (https).
fn read_status(status: &Value) -> Option<AttestationStatus> {
    let list = status.get("status_list")?.as_object()?;
    let idx = u32::try_from(list.get("idx")?.as_u64()?).ok()?;
    let uri = list.get("uri")?.as_str()?;
    let url = Url::parse(uri).ok()?;
    if url.scheme() != "https" || url.host_str().is_none() {
        return None;
    }
    Some(AttestationStatus {
        idx,
        uri: uri.to_owned(),
    })
}
