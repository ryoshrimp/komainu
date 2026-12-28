//! Signed JWT introspection responses (RFC 9701): the setting and the checks.

use std::sync::Arc;

use komainu_jose::jws::{self, VerifyOptions};
use komainu_jose::jwt;
use komainu_jose::{Algorithm, JwkSet, VerifyingKey};
use serde_json::Value;
use time::OffsetDateTime;

use super::error::{BuildError, IntrospectionError};
use super::response::{Parsed, classify};
use super::verifier::IntrospectionEndpoint;
use crate::VerifiedToken;
use crate::keys::{
    self, KeyFetchError, KeySource, KeyStore, KeysOutcome, SourceError, StoreSettings,
};

const NOT_A_JWT: &str = "not a signed JWT";
const NO_KEY: &str = "no key for the signature";
const TYP: &str = "token-introspection+jwt";

/// Asks for signed introspection responses ([RFC 9701](https://www.rfc-editor.org/rfc/rfc9701))
/// and says how to verify them. Pass it to
/// [`IntrospectionVerifierBuilder::signed_response`](super::IntrospectionVerifierBuilder::signed_response).
///
/// The verifier then sends `Accept: application/token-introspection+jwt` and accepts only a JWT
/// answer. It checks the signature, `typ`, `iss`, `aud` and `iat`, and reads the
/// `token_introspection` claim like the JSON answer. This is what FAPI 2.0 Message Signing
/// §5.5.2 asks of a resource server.
///
/// ```no_run
/// use komainu_resource_server::introspection::{
///     Algorithm, ClientCredentials, IntrospectionEndpoint, IntrospectionVerifier, KeySource,
///     SignedResponse,
/// };
///
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// let issuer = "https://auth.example";
/// let verifier = IntrospectionVerifier::builder(
///     IntrospectionEndpoint::Discover { issuer: issuer.to_owned() },
///     ClientCredentials::new("my-resource-server", "the-client-secret"),
/// )
/// .signed_response(SignedResponse::new(issuer, KeySource::Discover, [Algorithm::Es256]))
/// .build()?;
/// // Optional: fail at start-up if the metadata or the keys cannot be fetched.
/// verifier.warm_up().await?;
/// # Ok(())
/// # }
/// ```
///
/// Register the resource server so that the authorization server signs its answers with an
/// algorithm you allow here (for komainu, `introspection_signed_response_alg` of the client).
///
/// # What is checked
///
/// In this order: the body is a JWS (an encrypted JWE is **not** decrypted and is an error. A
/// JSON body is an error too; there is no fallback to JSON); `typ` is `token-introspection+jwt`
/// and there is no `cty`; `alg` is allowed; a key for `kid` exists; the signature is valid;
/// `iss` equals the issuer; `aud` contains the `client_id` of the resource server; `iat` is
/// present and lies between the start of the request minus `leeway` and the time the answer
/// arrived plus `leeway` (the answer has no `exp`, so this is what stops an old answer from
/// being used again); `exp` and `nbf`, if present, are in range; and `token_introspection` is a
/// JSON object with a boolean `active`. Then the token is judged exactly as with a JSON answer.
/// A violation is an [`InvalidResponse`](super::IntrospectionError::InvalidResponse) error, so
/// `BearerLayer` answers **500**, not 401: the token itself was not judged. Any `alg` outside
/// the list you give is rejected before a key is used, including `none` and `HS256`.
///
/// # Things to know
///
/// - **TLS is still required.** The answer does not name the token it is about. Within the
///   range of `iat`, another answer for the same resource server could be swapped in. Use
///   `https` for the introspection endpoint.
/// - `cache_ttl`, `min_refetch_interval`, `http_timeout`, `max_body_bytes` and `clock` of the
///   builder also apply to fetching the JWKS and the metadata. `max_body_bytes` is also the
///   longest accepted JWT. `leeway` also applies to `iat`, `exp` and `nbf`.
/// - Keys are fetched when a request needs them, and the JWKS is fetched again once when the
///   answer names an unknown `kid`. Right after the authorization server's key changed without
///   being published first (for example `komainu key rotate`), requests that arrive while one
///   request is fetching the keys may be answered with 500. The keys are cached, so this lasts
///   a moment.
/// - `KeySource::Discover` and `IntrospectionEndpoint::Discover` each fetch the metadata
///   once.
#[derive(Debug, Clone)]
pub struct SignedResponse {
    issuer: String,
    source: KeySource,
    algorithms: Vec<Algorithm>,
}

impl SignedResponse {
    /// `issuer` is compared byte for byte with `iss` (and with the metadata's `issuer` for
    /// [`KeySource::Discover`]). `algorithms` are the accepted `alg` values; duplicates are
    /// ignored. [`build`](super::IntrospectionVerifierBuilder::build) fails if there are none.
    pub fn new(
        issuer: impl Into<String>,
        source: KeySource,
        algorithms: impl IntoIterator<Item = Algorithm>,
    ) -> Self {
        let mut unique = Vec::new();
        for alg in algorithms {
            if !unique.contains(&alg) {
                unique.push(alg);
            }
        }
        Self {
            issuer: issuer.into(),
            source,
            algorithms: unique,
        }
    }

    /// Checks the setting (§5.1, in this order).
    pub(crate) fn check(&self, endpoint: &IntrospectionEndpoint) -> Result<(), BuildError> {
        if self.issuer.is_empty() {
            return Err(BuildError::EmptyIssuer);
        }
        if self.algorithms.is_empty() {
            return Err(BuildError::NoAlgorithms);
        }
        if let IntrospectionEndpoint::Discover { issuer } = endpoint
            && *issuer != self.issuer
        {
            return Err(BuildError::IssuerMismatch);
        }
        keys::check_source(&self.source, &self.issuer, &self.algorithms).map_err(source_error)
    }

    /// Builds the verifier. Fetches nothing.
    pub(crate) fn build(
        self,
        settings: StoreSettings,
        client: &reqwest::Client,
    ) -> Result<Signed, BuildError> {
        let keys = keys::build_store(
            &self.source,
            &self.issuer,
            &self.algorithms,
            settings,
            || Ok(client.clone()),
        )
        .map_err(source_error)?;
        Ok(Signed {
            issuer: self.issuer,
            algorithms: self.algorithms,
            keys,
        })
    }
}

fn source_error(e: SourceError) -> BuildError {
    match e {
        SourceError::InvalidUrl { field, reason } => BuildError::InvalidUrl { field, reason },
        SourceError::NoUsableStaticKey => BuildError::NoUsableStaticKey,
        SourceError::HttpClient(message) => BuildError::HttpClient(message),
    }
}

/// What `Signed::verify` needs to know about one request.
pub(crate) struct Request<'a> {
    pub(crate) url: &'a str,
    pub(crate) client_id: &'a str,
    /// The clock just before the request was sent.
    pub(crate) started: OffsetDateTime,
    /// The clock just after the body was read.
    pub(crate) received: OffsetDateTime,
    pub(crate) leeway: time::Duration,
    pub(crate) max_body_bytes: usize,
}

pub(crate) struct Signed {
    issuer: String,
    algorithms: Vec<Algorithm>,
    keys: KeyStore,
}

/// RFC 7515 §4.1.9: ignore a leading `application/` and the case.
fn typ_matches(typ: &str) -> bool {
    const PREFIX: &str = "application/";
    let bare = match typ.get(..PREFIX.len()) {
        Some(head) if head.eq_ignore_ascii_case(PREFIX) => &typ[PREFIX.len()..],
        _ => typ,
    };
    bare.eq_ignore_ascii_case(TYP)
}

fn has_key(usable: &[VerifyingKey], header: &jws::Header) -> bool {
    match header.kid() {
        Some(kid) => usable.iter().any(|k| k.kid() == Some(kid)),
        None => usable.iter().any(|k| k.algorithm() == header.algorithm()),
    }
}

impl Signed {
    /// Makes sure that keys are cached.
    pub(crate) async fn warm_up(&self) -> Result<(), KeyFetchError> {
        self.keys.cached().await.map(|_| ())
    }

    fn usable(&self, set: &JwkSet) -> Vec<VerifyingKey> {
        set.keys()
            .iter()
            .filter(|k| self.algorithms.contains(&k.algorithm()))
            .cloned()
            .collect()
    }

    /// The keys to verify with: the cached ones, or after one refetch (§5.3).
    async fn keys_for(
        &self,
        header: &jws::Header,
    ) -> Result<Option<Vec<VerifyingKey>>, KeyFetchError> {
        let cached = self.keys.cached().await?;
        let usable = self.usable(&cached);
        if has_key(&usable, header) {
            return Ok(Some(usable));
        }
        if self.keys.is_static() {
            return Ok(None);
        }
        let next = match self.keys.refresh().await? {
            KeysOutcome::Keys(keys) => keys,
            KeysOutcome::RefetchTooSoon => {
                let again = self.keys.cached().await?;
                if Arc::ptr_eq(&again, &cached) {
                    return Ok(None);
                }
                again
            }
        };
        let usable = self.usable(&next);
        Ok(has_key(&usable, header).then_some(usable))
    }

    /// Checks the body (§5.2) and judges the token like a JSON answer.
    pub(crate) async fn verify(
        &self,
        body: &[u8],
        req: &Request<'_>,
    ) -> Result<Option<VerifiedToken>, IntrospectionError> {
        let invalid = |reason| IntrospectionError::InvalidResponse {
            url: req.url.to_owned(),
            reason,
        };
        let max = req.max_body_bytes;
        let text = std::str::from_utf8(body).map_err(|_| invalid(NOT_A_JWT))?;
        let header = jws::peek_header(text, max).map_err(|_| invalid(NOT_A_JWT))?;
        if !header.typ().is_some_and(typ_matches) {
            return Err(invalid("unexpected typ"));
        }
        if header.cty().is_some() {
            return Err(invalid("unexpected cty"));
        }
        if !self.algorithms.contains(&header.algorithm()) {
            return Err(invalid("alg is not allowed"));
        }
        let usable = self
            .keys_for(&header)
            .await?
            .ok_or_else(|| invalid(NO_KEY))?;
        let options = VerifyOptions::new().require_typ(TYP).max_token_len(max);
        let verified =
            jws::verify(text, &usable, &options).map_err(|_| invalid("invalid signature"))?;
        // The signature is valid, so the claims can be trusted from here on.
        let registered = jwt::peek_unverified(text, max).map_err(|_| invalid("invalid claims"))?;
        let Ok(Value::Object(mut claims)) = serde_json::from_slice::<Value>(&verified.payload)
        else {
            return Err(invalid("invalid claims"));
        };
        if registered.iss.as_deref() != Some(self.issuer.as_str()) {
            return Err(invalid("iss does not match"));
        }
        if !registered
            .aud
            .as_ref()
            .is_some_and(|aud| aud.contains(req.client_id))
        {
            return Err(invalid("aud does not match"));
        }
        let leeway = req.leeway.whole_seconds();
        let received = req.received.unix_timestamp();
        let in_range = registered.iat.is_some_and(|iat| {
            let iat = iat.unix_timestamp();
            req.started.unix_timestamp().saturating_sub(leeway) <= iat
                && iat <= received.saturating_add(leeway)
        });
        if !in_range {
            return Err(invalid("iat is missing or out of range"));
        }
        let fresh = registered
            .exp
            .is_none_or(|exp| received < exp.unix_timestamp().saturating_add(leeway))
            && registered
                .nbf
                .is_none_or(|nbf| nbf.unix_timestamp().saturating_sub(leeway) <= received);
        if !fresh {
            return Err(invalid("expired or not yet valid"));
        }
        let Some(Value::Object(introspection)) = claims.remove("token_introspection") else {
            return Err(invalid("token_introspection is not a JSON object"));
        };
        match classify(introspection, req.url)? {
            Parsed::Inactive => Ok(None),
            Parsed::Active(members) => Ok(super::response::to_verified(
                &members,
                req.received,
                req.leeway,
            )),
        }
    }
}
