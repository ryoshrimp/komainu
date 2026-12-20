//! What `InMemoryDpopReplayCache` and `InMemorySignatureNonceCache` share: remembering a pair
//! of strings until a deadline.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use time::OffsetDateTime;

/// The default limit of both caches.
pub(crate) const DEFAULT_CACHE_LIMIT: usize = 100_000;

/// The cache is full of entries that have not expired. Holds the message.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct CacheFull(&'static str);

/// Pairs remembered until their expiry. Every call first drops the entries that expired; when
/// the limit is reached and nothing expired, the call fails rather than drop a live entry.
#[derive(Debug)]
pub(crate) struct ReplayStore {
    entries: Mutex<HashMap<(String, String), OffsetDateTime>>,
    limit: usize,
    /// The message of [`CacheFull`].
    full: &'static str,
}

impl ReplayStore {
    pub(crate) fn new(limit: usize, full: &'static str) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            limit,
            full,
        }
    }

    /// Records `(first, second)` until `expires_at`. `Ok(true)` when it was not recorded yet;
    /// `Ok(false)` when it was (a replay) or when `expires_at` is not after `now`: it can no
    /// longer pass the freshness check, but it was used, so it is answered as a replay.
    pub(crate) fn record(
        &self,
        now: OffsetDateTime,
        first: &str,
        second: &str,
        expires_at: OffsetDateTime,
    ) -> Result<bool, CacheFull> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|_, expiry| *expiry > now);
        if expires_at <= now {
            return Ok(false);
        }
        let key = (first.to_owned(), second.to_owned());
        if entries.contains_key(&key) {
            return Ok(false);
        }
        if entries.len() >= self.limit {
            return Err(CacheFull(self.full));
        }
        entries.insert(key, expires_at);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000 + secs).unwrap()
    }

    fn store(limit: usize) -> ReplayStore {
        ReplayStore::new(limit, "store is full")
    }

    #[test]
    fn records_once_per_pair() {
        let c = store(10);
        assert!(c.record(at(0), "k1", "j1", at(60)).unwrap());
        assert!(!c.record(at(1), "k1", "j1", at(61)).unwrap());
        assert!(c.record(at(1), "k1", "j2", at(61)).unwrap());
        assert!(c.record(at(1), "k2", "j1", at(61)).unwrap());
    }

    #[test]
    fn the_end_of_the_created_window_is_recorded() {
        // `created` = now - 60 s gives `expires_at` = now + 1 s.
        let c = store(10);
        assert!(c.record(at(60), "a", "n", at(61)).unwrap());
        assert!(!c.record(at(60), "a", "n", at(61)).unwrap());
    }

    #[test]
    fn expired_entries_are_swept() {
        let c = store(2);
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
        let c = store(1);
        assert!(!c.record(at(10), "k", "a", at(10)).unwrap());
        assert!(!c.record(at(10), "k", "a", at(5)).unwrap());
        assert!(c.entries.lock().unwrap().is_empty());
    }

    #[test]
    fn a_past_expiry_is_a_replay_even_when_the_store_is_full_of_live_entries() {
        let c = store(1);
        assert!(c.record(at(0), "k", "a", at(10)).unwrap());
        // `a` expired at 10, which frees the slot for `m`, and the store is full again.
        assert!(c.record(at(10), "k", "m", at(20)).unwrap());
        // A past `expires_at` is `Ok(false)`, not `CacheFull`.
        assert!(!c.record(at(10), "k", "x", at(10)).unwrap());
    }

    #[test]
    fn a_full_store_refuses_with_its_message_and_keeps_the_entries() {
        let c = store(1);
        assert!(c.record(at(0), "k", "a", at(60)).unwrap());
        let err = c.record(at(1), "k", "b", at(61)).unwrap_err();
        assert_eq!(err.to_string(), "store is full");
        // The live entry was not evicted, so its replay is still refused.
        assert!(!c.record(at(1), "k", "a", at(61)).unwrap());
    }
}
