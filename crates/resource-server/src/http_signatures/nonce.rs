//! Remembering the `nonce` of accepted signatures.

use time::OffsetDateTime;

use crate::BoxFuture;
use crate::replay::{DEFAULT_CACHE_LIMIT, ReplayStore};

/// Remembers the `nonce` of accepted request signatures.
pub trait SignatureNonceCache: Send + Sync + 'static {
    /// Records `(client_id, nonce)` until `expires_at`; `Ok(true)` when it was not recorded
    /// yet, `Ok(false)` when it was (a replay) or when `expires_at` is not in the future.
    /// `Err` makes the verification `SignatureError::Unavailable`.
    fn check_and_record<'a>(
        &'a self,
        client_id: &'a str,
        nonce: &'a str,
        expires_at: OffsetDateTime,
    ) -> BoxFuture<'a, Result<bool, Box<dyn std::error::Error + Send + Sync>>>;
}

/// A [`SignatureNonceCache`] in the memory of this process, with the behavior of
/// `InMemoryDpopReplayCache` (expired entries are dropped first; a full cache fails).
#[derive(Debug)]
pub struct InMemorySignatureNonceCache {
    store: ReplayStore,
}

impl InMemorySignatureNonceCache {
    /// A cache of up to 100 000 entries.
    pub fn new() -> Self {
        Self::with_capacity_limit(DEFAULT_CACHE_LIMIT)
    }

    /// A cache of up to `limit` entries.
    pub fn with_capacity_limit(limit: usize) -> Self {
        Self {
            store: ReplayStore::new(limit, "signature nonce cache is full"),
        }
    }
}

impl Default for InMemorySignatureNonceCache {
    fn default() -> Self {
        Self::new()
    }
}

impl SignatureNonceCache for InMemorySignatureNonceCache {
    fn check_and_record<'a>(
        &'a self,
        client_id: &'a str,
        nonce: &'a str,
        expires_at: OffsetDateTime,
    ) -> BoxFuture<'a, Result<bool, Box<dyn std::error::Error + Send + Sync>>> {
        Box::pin(async move {
            self.store
                .record(OffsetDateTime::now_utc(), client_id, nonce, expires_at)
                .map_err(Into::into)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn trait_use() {
        let c = InMemorySignatureNonceCache::default();
        let exp = OffsetDateTime::now_utc() + time::Duration::minutes(1);
        assert!(c.check_and_record("a", "n", exp).await.unwrap());
        assert!(!c.check_and_record("a", "n", exp).await.unwrap());
    }

    #[tokio::test]
    async fn trait_reports_a_full_cache() {
        let c = InMemorySignatureNonceCache::with_capacity_limit(0);
        let exp = OffsetDateTime::now_utc() + time::Duration::minutes(1);
        let err = c.check_and_record("a", "n", exp).await.unwrap_err();
        assert_eq!(err.to_string(), "signature nonce cache is full");
    }
}
