//! Remembering the `nonce` of accepted signatures.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use time::OffsetDateTime;

use crate::BoxFuture;

const DEFAULT_CACHE_LIMIT: usize = 100_000;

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
    entries: Mutex<HashMap<(String, String), OffsetDateTime>>,
    limit: usize,
}

/// The cache is full of entries that have not expired.
#[derive(Debug, thiserror::Error)]
#[error("signature nonce cache is full")]
struct CacheFull;

impl InMemorySignatureNonceCache {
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
        client_id: &str,
        nonce: &str,
        expires_at: OffsetDateTime,
    ) -> Result<bool, CacheFull> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|_, expiry| *expiry > now);
        if expires_at <= now {
            // It can no longer pass the `created` check, but it was used: answer as for a replay.
            return Ok(false);
        }
        let key = (client_id.to_owned(), nonce.to_owned());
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
            self.record(OffsetDateTime::now_utc(), client_id, nonce, expires_at)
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

    #[test]
    fn records_once_per_client_and_nonce() {
        let c = InMemorySignatureNonceCache::new();
        assert!(c.record(at(0), "a", "n", at(10)).unwrap());
        assert!(!c.record(at(1), "a", "n", at(10)).unwrap());
        assert!(c.record(at(1), "b", "n", at(10)).unwrap());
        assert!(c.record(at(1), "a", "m", at(10)).unwrap());
    }

    #[test]
    fn the_end_of_the_created_window_is_recorded() {
        // `created` = now - 60 s gives `expires_at` = now + 1 s.
        let c = InMemorySignatureNonceCache::new();
        assert!(c.record(at(60), "a", "n", at(61)).unwrap());
        assert!(!c.record(at(60), "a", "n", at(61)).unwrap());
    }

    #[test]
    fn expired_entries_are_dropped_and_past_expiry_is_a_replay() {
        let c = InMemorySignatureNonceCache::with_capacity_limit(1);
        assert!(c.record(at(0), "a", "n", at(10)).unwrap());
        assert!(c.record(at(0), "a", "m", at(10)).is_err());
        assert!(c.record(at(10), "a", "m", at(20)).unwrap());
        assert!(!c.record(at(10), "a", "x", at(10)).unwrap());
    }

    #[tokio::test]
    async fn trait_use() {
        let c = InMemorySignatureNonceCache::default();
        let exp = OffsetDateTime::now_utc() + time::Duration::minutes(1);
        assert!(c.check_and_record("a", "n", exp).await.unwrap());
        assert!(!c.check_and_record("a", "n", exp).await.unwrap());
    }
}
