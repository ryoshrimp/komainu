//! Checking a status reference against a remote Status List Token (the Status Referencer and
//! Relying Party side of draft-ietf-oauth-status-list).
//!
//! [`StatusListChecker`] fetches the token through a [`StatusListFetcher`], verifies it against
//! trust anchors, caches the list and reads one index. It does not log: the caller decides what
//! to do with a [`CheckError`].

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use komainu_jose::jws::{self, VerifyOptions};
use komainu_jose::x509::{CertificateProfile, TrustAnchors, validate_chain};
use komainu_jose::{Algorithm, CertificateChain, VerifyingKey};
use serde_json::{Map, Value};
use time::{Duration as TimeDuration, OffsetDateTime};

use crate::encoding::{Bits, StatusList};
use crate::signer::BoxFuture;
use crate::status::Status;

const STATUS_LIST_TYP: &str = "statuslist+jwt";
/// The longest Status List Token accepted (a fetcher's own limit is at most this).
const MAX_TOKEN_LEN: usize = 16 * 1024 * 1024;
/// The most lists kept.
const MAX_ENTRIES: usize = 1024;
/// The most certificates an `x5c` header may carry.
const MAX_X5C: usize = 10;

/// Why a Status List Token could not be fetched.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StatusListFetchError {
    /// Not https, a non-global destination, or a redirect (SSRF guard).
    #[error("destination not allowed")]
    Forbidden,
    /// The request took too long.
    #[error("timed out")]
    Timeout,
    /// The server answered with a status other than 200.
    #[error("unexpected status {0}")]
    Status(u16),
    /// The body was larger than the limit.
    #[error("response too large")]
    TooLarge,
    /// Any other failure of the exchange.
    #[error("transport error: {0}")]
    Transport(String),
}

/// Fetches a Status List Token over HTTP.
pub trait StatusListFetcher: Send + Sync + 'static {
    /// GETs `uri` with `Accept: application/statuslist+jwt` and returns the body.
    /// Does not parse or validate the body.
    fn fetch<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Result<String, StatusListFetchError>>;
}

/// Where to look a status up: an index in the list at an https URI (the `status.status_list` of
/// a token). Not to be confused with the issuer-side [`StatusReference`](crate::StatusReference).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusListRef {
    idx: u32,
    uri: String,
}

impl StatusListRef {
    /// `None` unless `uri` starts with `https://`.
    pub fn new(idx: u32, uri: impl Into<String>) -> Option<Self> {
        let uri = uri.into();
        uri.starts_with("https://").then_some(Self { idx, uri })
    }

    /// Reads `status.status_list.{idx, uri}` of a JWT's `status` claim. `None` when malformed.
    pub fn from_claim(status: &Value) -> Option<Self> {
        let list = status.get("status_list")?;
        let idx = u32::try_from(list.get("idx")?.as_u64()?).ok()?;
        Self::new(idx, list.get("uri")?.as_str()?)
    }

    /// The index in the list.
    pub fn idx(&self) -> u32 {
        self.idx
    }

    /// The URI of the list.
    pub fn uri(&self) -> &str {
        &self.uri
    }
}

/// Why [`StatusListChecker::check`] gave no status.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CheckError {
    /// The Status List Token could not be fetched.
    #[error("status list fetch failed: {0}")]
    Fetch(#[source] StatusListFetchError),
    /// The Status List Token was rejected. The reason is a fixed word, never the token.
    #[error("status list token rejected: {0}")]
    Token(&'static str),
    /// The index is outside the list.
    #[error("status index out of range")]
    IndexOutOfRange,
}

struct Entry {
    list: StatusList,
    expires_at: OffsetDateTime,
}

/// Fetches, verifies and caches Status List Tokens.
pub struct StatusListChecker {
    fetcher: Arc<dyn StatusListFetcher>,
    max_cache: Duration,
    /// Keyed by `(scope, uri)`: a list is verified against one set of trust anchors.
    cache: Mutex<HashMap<(String, String), Entry>>,
}

impl std::fmt::Debug for StatusListChecker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let cached = self
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("StatusListChecker")
            .field("cached", &cached)
            .finish_non_exhaustive()
    }
}

impl StatusListChecker {
    /// A checker that keeps a list for at most `max_cache` (less if the token says so).
    pub fn new(fetcher: Arc<dyn StatusListFetcher>, max_cache: Duration) -> Self {
        Self {
            fetcher,
            max_cache,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// The status at `reference`. A cached list is used until it expires; otherwise the token is
    /// fetched and verified against `anchors` (chain, signature, `sub`, times).
    ///
    /// `scope` separates cache entries: the same URI is verified again for another scope, since
    /// the trust anchors may differ.
    ///
    /// # Errors
    ///
    /// [`CheckError`] when the token cannot be fetched or is rejected, or the index is outside
    /// the list.
    pub async fn check(
        &self,
        scope: &str,
        reference: &StatusListRef,
        anchors: &TrustAnchors,
        now: OffsetDateTime,
    ) -> Result<Status, CheckError> {
        let key = (scope.to_owned(), reference.uri.clone());
        let cached = {
            let cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            cache
                .get(&key)
                .filter(|entry| now < entry.expires_at)
                .map(|entry| entry.list.get(reference.idx))
        };
        let status = match cached {
            Some(status) => status,
            None => {
                let token = self
                    .fetcher
                    .fetch(&reference.uri)
                    .await
                    .map_err(CheckError::Fetch)?;
                let entry = verify_token(&token, &reference.uri, anchors, now, self.max_cache)
                    .map_err(CheckError::Token)?;
                let status = entry.list.get(reference.idx);
                self.store(key, entry);
                status
            }
        };
        status.ok_or(CheckError::IndexOutOfRange)
    }

    fn store(&self, key: (String, String), entry: Entry) {
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if cache.len() >= MAX_ENTRIES
            && !cache.contains_key(&key)
            && let Some(oldest) = cache
                .iter()
                .min_by_key(|(_, e)| e.expires_at)
                .map(|(k, _)| k.clone())
        {
            cache.remove(&oldest);
        }
        cache.insert(key, entry);
    }
}

/// The certificate chain of the `x5c` header (RFC 7515 §4.1.6): 1 to 10 strings of standard
/// base64 with padding. `None` when it is missing or malformed. No signature is checked.
fn read_x5c(token: &str) -> Option<CertificateChain> {
    let part = token.split('.').next()?;
    let bytes = URL_SAFE_NO_PAD.decode(part).ok()?;
    let Value::Object(header) = serde_json::from_slice(&bytes).ok()? else {
        return None;
    };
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

/// A timestamp claim, as a time. `None` when missing, not a number or out of range.
fn time_claim(claims: &Map<String, Value>, name: &str) -> Option<OffsetDateTime> {
    let seconds = claims.get(name)?.as_f64()?.floor();
    if !seconds.is_finite() || seconds.abs() > 1e12 {
        return None;
    }
    #[expect(clippy::cast_possible_truncation, reason = "bounded just above")]
    OffsetDateTime::from_unix_timestamp(seconds as i64).ok()
}

/// Carries the `kid` of the token header over to `key`, if there is one.
fn with_header_kid(key: VerifyingKey, token: &str) -> VerifyingKey {
    match jws::peek_header(token, MAX_TOKEN_LEN) {
        Ok(header) => match header.kid() {
            Some(kid) => key.with_kid(kid.clone()),
            None => key,
        },
        Err(_) => key,
    }
}

/// The checks on a Status List Token. `Err` is a fixed word (never the token itself).
fn verify_token(
    token: &str,
    uri: &str,
    anchors: &TrustAnchors,
    now: OffsetDateTime,
    max_cache: Duration,
) -> Result<Entry, &'static str> {
    let chain = read_x5c(token).ok_or("x5c")?;
    validate_chain(&chain, anchors, CertificateProfile::Basic, now).map_err(|_| "chain")?;
    let leaf = chain.leaf_key().clone();
    if !matches!(leaf.algorithm(), Algorithm::Es256 | Algorithm::Rs256) {
        return Err("algorithm");
    }
    let verified = jws::verify(
        token,
        &[with_header_kid(leaf, token)],
        &VerifyOptions::new()
            .require_typ(STATUS_LIST_TYP)
            .max_token_len(MAX_TOKEN_LEN),
    )
    .map_err(|_| "signature")?;
    let Ok(Value::Object(claims)) = serde_json::from_slice(&verified.payload) else {
        return Err("payload");
    };
    if claims.get("sub").and_then(Value::as_str) != Some(uri) {
        return Err("sub");
    }
    time_claim(&claims, "iat").ok_or("iat")?;
    let max_cache = i64::try_from(max_cache.as_secs()).map_err(|_| "max_cache")?;
    let mut expires_at = now + TimeDuration::seconds(max_cache);
    if claims.contains_key("exp") {
        let exp = time_claim(&claims, "exp").ok_or("exp")?;
        if now >= exp {
            return Err("exp");
        }
        expires_at = expires_at.min(exp);
    }
    if let Some(ttl) = claims.get("ttl") {
        let ttl = ttl
            .as_u64()
            .filter(|ttl| *ttl > 0)
            .ok_or("ttl")?
            .min(max_cache.unsigned_abs());
        expires_at =
            expires_at.min(now + TimeDuration::seconds(i64::try_from(ttl).map_err(|_| "ttl")?));
    }
    let status_list = claims.get("status_list").ok_or("status_list")?;
    let bits = status_list
        .get("bits")
        .and_then(Value::as_u64)
        .and_then(|b| u8::try_from(b).ok())
        .and_then(Bits::new)
        .ok_or("bits")?;
    let lst = status_list
        .get("lst")
        .and_then(Value::as_str)
        .ok_or("lst")?;
    let list = StatusList::from_lst(bits, lst).map_err(|_| "lst")?;
    Ok(Entry { list, expires_at })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn from_claim_reads_https_references_only() {
        let ok = StatusListRef::from_claim(
            &json!({"status_list": {"idx": 3, "uri": "https://a.example/1"}}),
        );
        assert_eq!(ok, StatusListRef::new(3, "https://a.example/1"));
        assert_eq!(ok.as_ref().map(StatusListRef::idx), Some(3));
        assert_eq!(
            ok.as_ref().map(StatusListRef::uri),
            Some("https://a.example/1")
        );
        for bad in [
            json!({}),
            json!({"status_list": {"uri": "https://a.example/1"}}),
            json!({"status_list": {"idx": -1, "uri": "https://a.example/1"}}),
            json!({"status_list": {"idx": 4294967296u64, "uri": "https://a.example/1"}}),
            json!({"status_list": {"idx": 1}}),
            json!({"status_list": {"idx": 1, "uri": 5}}),
            json!({"status_list": {"idx": 1, "uri": "http://a.example/1"}}),
        ] {
            assert_eq!(StatusListRef::from_claim(&bad), None, "{bad}");
        }
        assert_eq!(StatusListRef::new(0, "ftp://a.example"), None);
    }

    #[test]
    fn read_x5c_rejects_missing_empty_and_malformed() {
        let token = |h: &str| format!("{}.e30.c2ln", URL_SAFE_NO_PAD.encode(h));
        assert!(read_x5c(&token(r#"{"alg":"ES256"}"#)).is_none());
        assert!(read_x5c(&token(r#"{"x5c":[]}"#)).is_none());
        assert!(read_x5c(&token(r#"{"x5c":"abc"}"#)).is_none());
        assert!(read_x5c(&token(r#"{"x5c":[1]}"#)).is_none());
        assert!(read_x5c(&token(r#"{"x5c":["!!"]}"#)).is_none());
        assert!(read_x5c(&token(r#"{"x5c":["AAA"]}"#)).is_none());
        assert!(read_x5c(&token("[]")).is_none());
        assert!(read_x5c("not-a-jws").is_none());
    }
}
