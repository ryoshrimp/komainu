//! Checking the `status` claim of an attestation against a Token Status List
//! (draft-ietf-oauth-status-list). See `docs/design/changes/wallet-attestation/status-check.md`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use komainu_jose::Algorithm;
use komainu_jose::jws::{self, VerifyOptions};
use komainu_jose::x509::{CertificateProfile, TrustAnchors, validate_chain};
use komainu_status_list::{Bits, Status, StatusList};
use serde_json::Value;
use time::{Duration as TimeDuration, OffsetDateTime};

use super::auth::{time_claim, with_header_kid};
use super::jwt::read_x5c;
use crate::port::{Clock, StatusListFetcher};
use crate::token::ClientAuthRejection;

const STATUS_LIST_TYP: &str = "statuslist+jwt";
/// The longest Status List Token accepted (the adapter's own limit is at most this).
const MAX_TOKEN_LEN: usize = 16 * 1024 * 1024;
/// The most lists kept.
const MAX_ENTRIES: usize = 1024;

/// What the list says about an index.
pub(crate) enum CheckOutcome {
    Valid,
    NotValid,
}

struct Entry {
    list: StatusList,
    expires_at: OffsetDateTime,
}

/// Fetches, verifies and caches Status List Tokens.
pub(crate) struct StatusListChecker {
    fetcher: Arc<dyn StatusListFetcher>,
    clock: Arc<dyn Clock>,
    max_cache: Duration,
    /// Keyed by `(client_id, uri)`: a list is verified against one client's trust anchors.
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

fn invalid(reason: &'static str) -> ClientAuthRejection {
    ClientAuthRejection::Invalid { reason }
}

/// `status.status_list.{idx, uri}` of an attestation. `None` when malformed.
pub(crate) fn parse_status(status: &Value) -> Option<(u32, String)> {
    let list = status.get("status_list")?;
    let idx = u32::try_from(list.get("idx")?.as_u64()?).ok()?;
    let uri = list.get("uri")?.as_str()?;
    uri.starts_with("https://").then(|| (idx, uri.to_owned()))
}

impl StatusListChecker {
    pub(crate) fn new(
        fetcher: Arc<dyn StatusListFetcher>,
        clock: Arc<dyn Clock>,
        max_cache: Duration,
    ) -> Self {
        Self {
            fetcher,
            clock,
            max_cache,
            cache: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) async fn check(
        &self,
        client_id: &str,
        uri: &str,
        idx: u32,
        anchors: &TrustAnchors,
    ) -> Result<CheckOutcome, ClientAuthRejection> {
        let key = (client_id.to_owned(), uri.to_owned());
        let now = self.clock.now();
        let cached = {
            let cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            cache
                .get(&key)
                .filter(|entry| now < entry.expires_at)
                .map(|entry| entry.list.get(idx))
        };
        let status = match cached {
            Some(status) => status,
            None => {
                let entry = self.load(uri, anchors, now).await?;
                let status = entry.list.get(idx);
                self.store(key, entry);
                status
            }
        };
        match status {
            Some(Status::VALID) => Ok(CheckOutcome::Valid),
            Some(_) => Ok(CheckOutcome::NotValid),
            None => Err(invalid("attestation_status")),
        }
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

    /// Fetches and verifies the token. Any failure is `status_list_unavailable` (fail closed).
    async fn load(
        &self,
        uri: &str,
        anchors: &TrustAnchors,
        now: OffsetDateTime,
    ) -> Result<Entry, ClientAuthRejection> {
        let unavailable = || ClientAuthRejection::Unavailable {
            reason: "status_list_unavailable",
        };
        let token = self.fetcher.fetch(uri).await.map_err(|e| {
            tracing::warn!(uri, error = %e, "status list fetch failed");
            unavailable()
        })?;
        verify_token(&token, uri, anchors, now, self.max_cache).map_err(|why| {
            tracing::warn!(uri, why, "status list token rejected");
            unavailable()
        })
    }
}

/// Table "Status List Token" of status-check.md. `Err` is a fixed word for the log
/// (never the token itself).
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
        &[with_header_kid(leaf, token, MAX_TOKEN_LEN)],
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
