//! The port that keeps deferred transactions and notification records, and its in-memory
//! implementation.

use std::collections::HashMap;
use std::sync::Mutex;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use komainu_resource_server::BoxFuture;
use rand::{TryRng, rngs::SysRng};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

const MAX_STORED: usize = 10_000;
const ID_BYTES: usize = 32;

/// SHA-256 of a `transaction_id` or `notification_id`. The ids themselves are never stored.
///
/// `Debug` does not show the bytes.
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct IdHash([u8; 32]);

impl IdHash {
    /// The 32 bytes of the hash.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Takes the 32 bytes of a hash, for a store that reads one back.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The hash of the ASCII string of an id.
    #[allow(dead_code)] // used by the endpoints (T2)
    pub(crate) fn of(id: &str) -> Self {
        Self(Sha256::digest(id.as_bytes()).into())
    }

    /// A new id of 256 random bits (43 characters of base64url) and its hash. `None` when the
    /// OS gives no random bytes.
    #[allow(dead_code)] // used by the endpoints (T2)
    pub(crate) fn new_id() -> Option<(String, Self)> {
        let mut bytes = [0u8; ID_BYTES];
        SysRng.try_fill_bytes(&mut bytes).ok()?;
        let id = URL_SAFE_NO_PAD.encode(bytes);
        let hash = Self::of(&id);
        Some((id, hash))
    }
}

impl std::fmt::Debug for IdHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IdHash(..)")
    }
}

/// A deferred issuance waiting for the data source.
///
/// `Debug` does not show the `reference`.
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PendingIssuance {
    /// The configuration being issued.
    pub credential_configuration_id: String,
    /// `credential_identifier` of the first request, when it used one.
    pub credential_identifier: Option<String>,
    /// The `client_id` of the first request's token.
    pub client_id: String,
    /// The subject of the first request's token.
    pub subject: Option<String>,
    /// The holder keys of the proofs, as JWK JSON, in the order of the proofs (empty without
    /// key binding).
    pub holder_keys: Vec<String>,
    /// The `reference` of the `Pending`.
    pub reference: Option<String>,
    /// When the transaction stops being valid.
    pub expires_at: OffsetDateTime,
}

impl PendingIssuance {
    /// Makes a record, for example from the values a store read back.
    pub fn new(
        credential_configuration_id: String,
        credential_identifier: Option<String>,
        client_id: String,
        subject: Option<String>,
        holder_keys: Vec<String>,
        reference: Option<String>,
        expires_at: OffsetDateTime,
    ) -> Self {
        Self {
            credential_configuration_id,
            credential_identifier,
            client_id,
            subject,
            holder_keys,
            reference,
            expires_at,
        }
    }
}

impl std::fmt::Debug for PendingIssuance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingIssuance")
            .field(
                "credential_configuration_id",
                &self.credential_configuration_id,
            )
            .field("credential_identifier", &self.credential_identifier)
            .field("client_id", &self.client_id)
            .field("holder_keys", &self.holder_keys.len())
            .field("reference", &self.reference.as_ref().map(|_| "<redacted>"))
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// What was issued in one 200 response, kept for the Notification Endpoint.
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IssuedCredentials {
    /// The configuration that was issued.
    pub credential_configuration_id: String,
    /// `credential_identifier` of the request, when it used one.
    pub credential_identifier: Option<String>,
    /// The `client_id` of the token.
    pub client_id: String,
    /// The subject of the token.
    pub subject: Option<String>,
    /// The issue time of the Credentials.
    pub issued_at: OffsetDateTime,
    /// The `status` claim of every Credential of the response, in order (`None` without one).
    pub statuses: Vec<Option<Map<String, Value>>>,
    /// When the `notification_id` stops being valid.
    pub expires_at: OffsetDateTime,
}

impl IssuedCredentials {
    /// Makes a record, for example from the values a store read back.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        credential_configuration_id: String,
        credential_identifier: Option<String>,
        client_id: String,
        subject: Option<String>,
        issued_at: OffsetDateTime,
        statuses: Vec<Option<Map<String, Value>>>,
        expires_at: OffsetDateTime,
    ) -> Self {
        Self {
            credential_configuration_id,
            credential_identifier,
            client_id,
            subject,
            issued_at,
            statuses,
            expires_at,
        }
    }
}

/// A failure of the store (answered with 500).
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
#[derive(Debug, thiserror::Error)]
#[error("issuance store failed: {0}")]
pub struct IssuanceStoreError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// Storage of transactions and notification records. Every method ignores and never returns a
/// record with `expires_at <= now`.
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
pub trait IssuanceStore: Send + Sync + 'static {
    /// Saves a new transaction. Ids are random, so a duplicate `id` may overwrite.
    fn put_transaction<'a>(
        &'a self,
        id: &'a IdHash,
        record: &'a PendingIssuance,
        now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<(), IssuanceStoreError>>;

    /// Reads a transaction without removing it.
    fn get_transaction<'a>(
        &'a self,
        id: &'a IdHash,
        now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<Option<PendingIssuance>, IssuanceStoreError>>;

    /// Removes and returns a transaction, atomically: of concurrent calls for one `id`, at most
    /// one gets `Some`.
    fn take_transaction<'a>(
        &'a self,
        id: &'a IdHash,
        now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<Option<PendingIssuance>, IssuanceStoreError>>;

    /// Saves a notification record.
    fn put_notification<'a>(
        &'a self,
        id: &'a IdHash,
        record: &'a IssuedCredentials,
        now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<(), IssuanceStoreError>>;

    /// Reads a notification record (it stays: notifications are idempotent).
    fn get_notification<'a>(
        &'a self,
        id: &'a IdHash,
        now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<Option<IssuedCredentials>, IssuanceStoreError>>;
}

/// An in-memory [`IssuanceStore`] for tests and single-process deployments. Records are lost on
/// restart. It keeps at most 10,000 transactions and 10,000 notification records.
///
/// Every `put_*` drops the expired records of its kind. At the limit a `put_*` first drops the
/// record that expires first.
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
#[derive(Debug, Default)]
pub struct InMemoryIssuanceStore {
    transactions: Mutex<HashMap<IdHash, PendingIssuance>>,
    notifications: Mutex<HashMap<IdHash, IssuedCredentials>>,
}

impl InMemoryIssuanceStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }
}

fn put<T: Clone>(
    map: &Mutex<HashMap<IdHash, T>>,
    id: &IdHash,
    record: &T,
    expires_at: impl Fn(&T) -> OffsetDateTime,
    now: OffsetDateTime,
) {
    let mut map = map.lock().unwrap_or_else(|e| e.into_inner());
    map.retain(|_, r| expires_at(r) > now);
    if map.len() >= MAX_STORED
        && !map.contains_key(id)
        && let Some(oldest) = map
            .iter()
            .min_by_key(|(_, r)| expires_at(r))
            .map(|(id, _)| *id)
    {
        map.remove(&oldest);
    }
    map.insert(*id, record.clone());
}

impl IssuanceStore for InMemoryIssuanceStore {
    fn put_transaction<'a>(
        &'a self,
        id: &'a IdHash,
        record: &'a PendingIssuance,
        now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<(), IssuanceStoreError>> {
        Box::pin(async move {
            put(&self.transactions, id, record, |r| r.expires_at, now);
            Ok(())
        })
    }

    fn get_transaction<'a>(
        &'a self,
        id: &'a IdHash,
        now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<Option<PendingIssuance>, IssuanceStoreError>> {
        Box::pin(async move {
            let map = self.transactions.lock().unwrap_or_else(|e| e.into_inner());
            Ok(map.get(id).filter(|r| r.expires_at > now).cloned())
        })
    }

    fn take_transaction<'a>(
        &'a self,
        id: &'a IdHash,
        now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<Option<PendingIssuance>, IssuanceStoreError>> {
        Box::pin(async move {
            let mut map = self.transactions.lock().unwrap_or_else(|e| e.into_inner());
            Ok(map.remove(id).filter(|r| r.expires_at > now))
        })
    }

    fn put_notification<'a>(
        &'a self,
        id: &'a IdHash,
        record: &'a IssuedCredentials,
        now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<(), IssuanceStoreError>> {
        Box::pin(async move {
            put(&self.notifications, id, record, |r| r.expires_at, now);
            Ok(())
        })
    }

    fn get_notification<'a>(
        &'a self,
        id: &'a IdHash,
        now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<Option<IssuedCredentials>, IssuanceStoreError>> {
        Box::pin(async move {
            let map = self.notifications.lock().unwrap_or_else(|e| e.into_inner());
            Ok(map.get(id).filter(|r| r.expires_at > now).cloned())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::Duration;

    fn pending(expires_at: OffsetDateTime) -> PendingIssuance {
        PendingIssuance::new(
            "identity".into(),
            None,
            "client".into(),
            None,
            vec![],
            None,
            expires_at,
        )
    }

    #[test]
    fn ids_are_43_chars_and_hash_their_text() {
        let (id, hash) = IdHash::new_id().unwrap();
        assert_eq!(id.len(), 43);
        assert!(!id.contains(['=', '+', '/']));
        assert_eq!(IdHash::of(&id), hash);
        assert_ne!(IdHash::new_id().unwrap().0, id);
    }

    #[test]
    fn debug_hides_secrets() {
        let (_, hash) = IdHash::new_id().unwrap();
        assert_eq!(format!("{hash:?}"), "IdHash(..)");
        let mut record = pending(OffsetDateTime::UNIX_EPOCH);
        record.reference = Some("secret-job".into());
        assert!(!format!("{record:?}").contains("secret-job"));
    }

    #[tokio::test]
    async fn put_drops_expired_records() {
        let store = InMemoryIssuanceStore::new();
        let now = OffsetDateTime::now_utc();
        let old = IdHash::from_bytes([1; 32]);
        let new = IdHash::from_bytes([2; 32]);
        store
            .put_transaction(&old, &pending(now - Duration::seconds(5)), now)
            .await
            .unwrap();
        store
            .put_transaction(&new, &pending(now + Duration::minutes(5)), now)
            .await
            .unwrap();
        {
            let map = store.transactions.lock().unwrap();
            assert!(!map.contains_key(&old));
            assert!(map.contains_key(&new));
        }
        let issued = |expires_at| {
            IssuedCredentials::new(
                "identity".into(),
                None,
                "client".into(),
                None,
                now,
                vec![],
                expires_at,
            )
        };
        store
            .put_notification(&old, &issued(now - Duration::seconds(5)), now)
            .await
            .unwrap();
        store
            .put_notification(&new, &issued(now + Duration::minutes(5)), now)
            .await
            .unwrap();
        let map = store.notifications.lock().unwrap();
        assert!(!map.contains_key(&old));
        assert!(map.contains_key(&new));
    }
}
