//! DPoP (RFC 9449) at the resource server: the mode, the settings and the replay cache.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use time::OffsetDateTime;
use url::Url;

use crate::BoxFuture;
use crate::challenge::is_https_or_loopback_http;

const DEFAULT_IAT_LEEWAY: Duration = Duration::from_secs(60);
const DEFAULT_CACHE_LIMIT: usize = 100_000;

/// How a [`BearerLayer`](crate::BearerLayer) treats DPoP-bound access tokens (RFC 9449).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum DpopMode {
    /// The `DPoP` scheme is not recognized. A token with a `cnf` claim is refused as a Bearer
    /// token.
    #[default]
    Disabled,
    /// `Authorization: DPoP` is verified; Bearer tokens are accepted as before.
    Allowed,
    /// Only `Authorization: DPoP` is accepted. A Bearer credential is answered with 401 without
    /// asking the verifier.
    Required,
}

/// The DPoP settings of a [`BearerConfig`](crate::BearerConfig); see
/// [`BearerConfig::with_dpop`](crate::BearerConfig::with_dpop).
#[derive(Clone)]
pub struct DpopConfig {
    mode: DpopMode,
    origin: Url,
    replay: Arc<dyn DpopReplayCache>,
    iat_leeway: Duration,
    nonces: Option<Arc<dyn DpopNonces>>,
}

/// Server-provided DPoP nonces (RFC 9449 §9) for a resource server; see
/// [`DpopConfig::with_nonces`].
pub trait DpopNonces: Send + Sync {
    /// A fresh nonce valid at `now`.
    fn issue(&self, now: OffsetDateTime) -> String;

    /// Whether `value` is a nonce this server issued that is still valid at `now`.
    fn verify(&self, value: &str, now: OffsetDateTime) -> bool;
}

impl fmt::Debug for DpopConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpopConfig")
            .field("mode", &self.mode)
            .field("origin", &self.origin.as_str())
            .field("iat_leeway", &self.iat_leeway)
            .field("nonces", &self.nonces.is_some())
            .finish_non_exhaustive()
    }
}

/// An invalid [`DpopConfig`] value.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum DpopConfigError {
    /// The origin is not acceptable; the text says why.
    #[error("invalid origin: {0}")]
    InvalidOrigin(&'static str),
    /// The `iat` leeway is outside 1 to 600 seconds.
    #[error("iat leeway must be between 1 and 600 seconds")]
    IatLeewayOutOfRange,
}

impl DpopConfig {
    /// `origin` is the origin clients see (for example `https://api.example`); the `htu` of a
    /// proof is `origin` followed by the path of the request. `replay` remembers the proofs that
    /// were used.
    ///
    /// The `iat` leeway is 60 seconds by default.
    ///
    /// # Errors
    ///
    /// Returns [`DpopConfigError::InvalidOrigin`] unless `origin` is `https` (`http` only for
    /// `localhost`, `127.0.0.1` and `[::1]`) with an empty path or `/`, and no query, fragment or
    /// user information.
    pub fn new(
        mode: DpopMode,
        origin: Url,
        replay: Arc<dyn DpopReplayCache>,
    ) -> Result<Self, DpopConfigError> {
        let reason = if !is_https_or_loopback_http(&origin) {
            Some("must be https (http only for loopback)")
        } else if origin.path() != "/" {
            Some("must not have a path")
        } else if origin.query().is_some() || origin.fragment().is_some() {
            Some("must not have a query or a fragment")
        } else if !origin.username().is_empty() || origin.password().is_some() {
            Some("must not have user information")
        } else {
            None
        };
        if let Some(reason) = reason {
            return Err(DpopConfigError::InvalidOrigin(reason));
        }
        Ok(Self {
            mode,
            origin,
            replay,
            iat_leeway: DEFAULT_IAT_LEEWAY,
            nonces: None,
        })
    }

    /// Sets how far a proof's `iat` may be from the current time. The default is 60 seconds.
    ///
    /// # Errors
    ///
    /// Returns [`DpopConfigError::IatLeewayOutOfRange`] unless `leeway` is 1 to 600 seconds.
    pub fn with_iat_leeway(mut self, leeway: Duration) -> Result<Self, DpopConfigError> {
        if leeway < Duration::from_secs(1) || leeway > Duration::from_secs(600) {
            return Err(DpopConfigError::IatLeewayOutOfRange);
        }
        self.iat_leeway = leeway;
        Ok(self)
    }

    /// Requires every proof to carry a nonce that `nonces` accepts. A proof without one, or with
    /// one that does not verify, is answered with 401 `use_dpop_nonce` and a `DPoP-Nonce` header
    /// (the token verifier is not asked).
    #[must_use]
    pub fn with_nonces(mut self, nonces: Arc<dyn DpopNonces>) -> Self {
        self.nonces = Some(nonces);
        self
    }

    pub(crate) fn nonces(&self) -> Option<&dyn DpopNonces> {
        self.nonces.as_deref()
    }

    /// The mode.
    pub fn mode(&self) -> DpopMode {
        self.mode
    }

    /// The origin, as given to [`new`](Self::new).
    pub fn origin(&self) -> &Url {
        &self.origin
    }

    /// The `iat` leeway.
    pub fn iat_leeway(&self) -> Duration {
        self.iat_leeway
    }

    pub(crate) fn replay(&self) -> &dyn DpopReplayCache {
        self.replay.as_ref()
    }

    /// `origin` followed by `path`, the URI a proof must name (before normalization).
    pub(crate) fn htu(&self, path: &str) -> String {
        let path = if path.is_empty() { "/" } else { path };
        format!("{}{path}", self.origin.as_str().trim_end_matches('/'))
    }
}

/// Remembers the `jti` of the DPoP proofs that were accepted, to refuse a replay.
///
/// [`BearerLayer`](crate::BearerLayer) calls it only for a request whose token is valid. Use a
/// shared store when several instances serve the same resource.
pub trait DpopReplayCache: Send + Sync + 'static {
    /// Records `(jkt, jti)` until `expires_at` and returns `Ok(true)` when it was not recorded
    /// yet, `Ok(false)` when it was (a replay). An `Err` (for example a full cache) makes the
    /// layer answer 503.
    ///
    /// An `expires_at` that is not in the future is not recorded and gives `Ok(false)`: the
    /// entry would be dropped at once, so a replay of the proof could not be told apart.
    fn check_and_record<'a>(
        &'a self,
        jkt: &'a str,
        jti: &'a str,
        expires_at: OffsetDateTime,
    ) -> BoxFuture<'a, Result<bool, Box<dyn std::error::Error + Send + Sync>>>;
}

/// A [`DpopReplayCache`] in the memory of this process.
///
/// Every call first drops the entries that expired. When the limit is reached and nothing
/// expired, the call fails and the layer answers 503: dropping a live entry would let its proof
/// be replayed.
#[derive(Debug)]
pub struct InMemoryDpopReplayCache {
    entries: Mutex<HashMap<(String, String), OffsetDateTime>>,
    limit: usize,
}

/// The cache is full of entries that have not expired.
#[derive(Debug, thiserror::Error)]
#[error("DPoP replay cache is full")]
struct CacheFull;

impl InMemoryDpopReplayCache {
    /// A cache of up to 100 000 entries.
    pub fn new() -> Self {
        Self::with_capacity_limit(DEFAULT_CACHE_LIMIT)
    }

    /// A cache of up to `limit` entries.
    pub fn with_capacity_limit(limit: usize) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            limit,
        }
    }

    fn record(
        &self,
        now: OffsetDateTime,
        jkt: &str,
        jti: &str,
        expires_at: OffsetDateTime,
    ) -> Result<bool, CacheFull> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|_, expiry| *expiry > now);
        if expires_at <= now {
            // The proof can no longer pass the `iat` check, so it cannot be replayed, but it was
            // used: answer as for a replay (see `DpopReplayCache`).
            return Ok(false);
        }
        let key = (jkt.to_owned(), jti.to_owned());
        if entries.contains_key(&key) {
            return Ok(false);
        }
        if entries.len() >= self.limit {
            return Err(CacheFull);
        }
        entries.insert(key, expires_at);
        Ok(true)
    }
}

impl Default for InMemoryDpopReplayCache {
    fn default() -> Self {
        Self::new()
    }
}

impl DpopReplayCache for InMemoryDpopReplayCache {
    fn check_and_record<'a>(
        &'a self,
        jkt: &'a str,
        jti: &'a str,
        expires_at: OffsetDateTime,
    ) -> BoxFuture<'a, Result<bool, Box<dyn std::error::Error + Send + Sync>>> {
        Box::pin(async move {
            self.record(OffsetDateTime::now_utc(), jkt, jti, expires_at)
                .map_err(Into::into)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000 + secs).unwrap()
    }

    fn cache() -> Arc<InMemoryDpopReplayCache> {
        Arc::new(InMemoryDpopReplayCache::new())
    }

    fn config(origin: &str) -> Result<DpopConfig, DpopConfigError> {
        DpopConfig::new(DpopMode::Allowed, Url::parse(origin).unwrap(), cache())
    }

    #[test]
    fn origin_validation() {
        for ok in [
            "https://api.example",
            "https://api.example/",
            "https://api.example:8443",
            "http://localhost:3000",
            "http://127.0.0.1",
            "http://[::1]:8080/",
        ] {
            assert!(config(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://api.example",
            "https://api.example/mcp",
            "https://api.example/?a=b",
            "https://api.example/#f",
            "https://user@api.example",
            "https://user:pw@api.example",
            "ftp://localhost",
        ] {
            assert!(
                matches!(config(bad), Err(DpopConfigError::InvalidOrigin(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn leeway_range() {
        let c = config("https://api.example").unwrap();
        assert_eq!(c.iat_leeway(), Duration::from_secs(60));
        for secs in [1, 60, 600] {
            let c = c
                .clone()
                .with_iat_leeway(Duration::from_secs(secs))
                .unwrap();
            assert_eq!(c.iat_leeway(), Duration::from_secs(secs));
        }
        for bad in [
            Duration::ZERO,
            Duration::from_millis(999),
            Duration::from_secs(601),
        ] {
            assert_eq!(
                c.clone().with_iat_leeway(bad).unwrap_err(),
                DpopConfigError::IatLeewayOutOfRange
            );
        }
    }

    #[test]
    fn htu_is_origin_and_path() {
        let c = config("https://api.example/").unwrap();
        assert_eq!(c.htu("/items"), "https://api.example/items");
        assert_eq!(c.htu("/"), "https://api.example/");
        assert_eq!(c.htu(""), "https://api.example/");
        let c = config("http://localhost:3000").unwrap();
        assert_eq!(c.htu("/a/b"), "http://localhost:3000/a/b");
    }

    #[test]
    fn debug_hides_the_cache() {
        let text = format!("{:?}", config("https://api.example").unwrap());
        assert!(text.contains("Allowed") && text.contains("https://api.example/"));
    }

    #[test]
    fn records_once_per_jkt_and_jti() {
        let c = InMemoryDpopReplayCache::new();
        assert!(c.record(at(0), "k1", "j1", at(60)).unwrap());
        assert!(!c.record(at(1), "k1", "j1", at(61)).unwrap());
        assert!(c.record(at(1), "k1", "j2", at(61)).unwrap());
        assert!(c.record(at(1), "k2", "j1", at(61)).unwrap());
    }

    #[test]
    fn expired_entries_are_swept() {
        let c = InMemoryDpopReplayCache::with_capacity_limit(2);
        assert!(c.record(at(0), "k", "a", at(10)).unwrap());
        assert!(c.record(at(0), "k", "b", at(20)).unwrap());
        assert!(c.record(at(5), "k", "c", at(30)).is_err());
        // "a" expired at 10, which frees one slot; "b" is still there.
        assert!(c.record(at(10), "k", "c", at(40)).unwrap());
        assert!(!c.record(at(10), "k", "b", at(40)).unwrap());
        // After its expiry an entry can be recorded again.
        assert!(c.record(at(20), "k", "b", at(50)).unwrap());
        assert_eq!(c.entries.lock().unwrap().len(), 2);
    }

    #[test]
    fn an_expired_expires_at_is_not_recorded() {
        let c = InMemoryDpopReplayCache::with_capacity_limit(1);
        assert!(!c.record(at(10), "k", "a", at(10)).unwrap());
        assert!(!c.record(at(10), "k", "a", at(5)).unwrap());
        assert!(c.entries.lock().unwrap().is_empty());
    }

    #[test]
    fn full_cache_refuses_and_keeps_the_entries() {
        let c = InMemoryDpopReplayCache::with_capacity_limit(1);
        assert!(c.record(at(0), "k", "a", at(60)).unwrap());
        assert!(c.record(at(1), "k", "b", at(61)).is_err());
        // The live entry was not evicted, so its replay is still refused.
        assert!(!c.record(at(1), "k", "a", at(61)).unwrap());
    }

    #[tokio::test]
    async fn trait_uses_the_current_time() {
        let c = cache();
        let now = OffsetDateTime::now_utc();
        let live = now + time::Duration::seconds(60);
        assert!(c.check_and_record("k", "j", live).await.unwrap());
        assert!(!c.check_and_record("k", "j", live).await.unwrap());
        // An `expires_at` that has passed is not recorded and counts as a replay.
        let past = OffsetDateTime::now_utc() - time::Duration::seconds(1);
        assert!(!c.check_and_record("k", "late", past).await.unwrap());
        assert!(c.check_and_record("k", "late", live).await.unwrap());
    }
}
