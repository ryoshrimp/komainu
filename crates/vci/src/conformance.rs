//! Checks every [`IssuanceStore`] must pass, for store implementations.
//!
//! Run [`run_issuance_store_conformance`] against your store in a test. Not for production use.

use std::sync::Arc;

use crate::{IdHash, IssuanceStore, IssuedCredentials, PendingIssuance};
use serde_json::{Map, Value, json};
use time::{Duration, OffsetDateTime};

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

fn id(n: u8) -> IdHash {
    IdHash::from_bytes([n; 32])
}

fn pending(expires_at: OffsetDateTime) -> PendingIssuance {
    PendingIssuance::new(
        "identity".to_owned(),
        Some("id-1".to_owned()),
        "client-1".to_owned(),
        Some("sub-1".to_owned()),
        vec![
            r#"{"kty":"EC","crv":"P-256","x":"a","y":"b"}"#.to_owned(),
            r#"{"kty":"EC","crv":"P-256","x":"c","y":"d"}"#.to_owned(),
        ],
        Some("job-7".to_owned()),
        expires_at,
    )
}

fn bare_pending(expires_at: OffsetDateTime) -> PendingIssuance {
    PendingIssuance::new(
        "identity".to_owned(),
        None,
        "client-1".to_owned(),
        None,
        vec![],
        None,
        expires_at,
    )
}

fn status() -> Map<String, Value> {
    json!({ "status_list": { "idx": 3, "uri": "https://issuer.example/status/1" } })
        .as_object()
        .unwrap()
        .clone()
}

fn issued(expires_at: OffsetDateTime) -> IssuedCredentials {
    IssuedCredentials::new(
        "identity".to_owned(),
        Some("id-1".to_owned()),
        "client-1".to_owned(),
        Some("sub-1".to_owned()),
        now(),
        vec![Some(status()), None],
        expires_at,
    )
}

fn bare_issued(expires_at: OffsetDateTime) -> IssuedCredentials {
    IssuedCredentials::new(
        "identity".to_owned(),
        None,
        "client-1".to_owned(),
        None,
        now(),
        vec![],
        expires_at,
    )
}

/// Runs the cases in order against `store` and panics at the first one that fails.
///
/// Give a fresh, empty store that is not shared. Must run inside a Tokio runtime (cases spawn
/// tasks).
///
/// # Panics
///
/// When a case fails.
pub async fn run_issuance_store_conformance(store: Arc<dyn IssuanceStore>) {
    records_read_back_as_put(&*store).await;
    expired_records_are_absent(&*store).await;
    take_removes(&*store).await;
    notifications_stay(&*store).await;
    concurrent_takes_yield_one(store).await;
}

async fn records_read_back_as_put(store: &dyn IssuanceStore) {
    let expires_at = now() + Duration::hours(1);
    let full = pending(expires_at);
    let bare = bare_pending(expires_at);
    store.put_transaction(&id(1), &full, now()).await.unwrap();
    store.put_transaction(&id(2), &bare, now()).await.unwrap();
    assert_eq!(
        store.get_transaction(&id(1), now()).await.unwrap(),
        Some(full)
    );
    assert_eq!(
        store.get_transaction(&id(2), now()).await.unwrap(),
        Some(bare)
    );
    assert_eq!(store.get_transaction(&id(3), now()).await.unwrap(), None);

    let full = issued(expires_at);
    let bare = bare_issued(expires_at);
    store.put_notification(&id(1), &full, now()).await.unwrap();
    store.put_notification(&id(2), &bare, now()).await.unwrap();
    assert_eq!(
        store.get_notification(&id(1), now()).await.unwrap(),
        Some(full)
    );
    assert_eq!(
        store.get_notification(&id(2), now()).await.unwrap(),
        Some(bare)
    );
    assert_eq!(store.get_notification(&id(3), now()).await.unwrap(), None);
    // Transactions and notifications are separate.
    store
        .put_transaction(&id(4), &bare_pending(expires_at), now())
        .await
        .unwrap();
    store
        .put_notification(&id(5), &bare_issued(expires_at), now())
        .await
        .unwrap();
    assert_eq!(store.get_notification(&id(4), now()).await.unwrap(), None);
    assert_eq!(store.get_transaction(&id(5), now()).await.unwrap(), None);
    store.take_transaction(&id(4), now()).await.unwrap();
    store.take_transaction(&id(1), now()).await.unwrap();
    store.take_transaction(&id(2), now()).await.unwrap();
}

async fn expired_records_are_absent(store: &dyn IssuanceStore) {
    let at = now() + Duration::seconds(100);
    for (n, expires_at) in [(10, at), (11, at - Duration::seconds(1))] {
        store
            .put_transaction(&id(n), &pending(at + Duration::days(1)), now())
            .await
            .unwrap();
        store
            .put_transaction(&id(n), &pending(expires_at), now())
            .await
            .unwrap();
        store
            .put_notification(&id(n), &issued(expires_at), now())
            .await
            .unwrap();
    }
    // `expires_at == now` and `expires_at < now` are both gone.
    assert_eq!(store.get_transaction(&id(10), at).await.unwrap(), None);
    assert_eq!(store.get_transaction(&id(11), at).await.unwrap(), None);
    assert_eq!(store.get_notification(&id(10), at).await.unwrap(), None);
    assert_eq!(store.get_notification(&id(11), at).await.unwrap(), None);
    assert_eq!(store.take_transaction(&id(10), at).await.unwrap(), None);
    assert_eq!(store.take_transaction(&id(11), at).await.unwrap(), None);
    // One second earlier it was still there.
    let before = at - Duration::seconds(1);
    store
        .put_transaction(&id(12), &pending(at), now())
        .await
        .unwrap();
    assert!(
        store
            .get_transaction(&id(12), before)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .take_transaction(&id(12), before)
            .await
            .unwrap()
            .is_some()
    );
}

async fn take_removes(store: &dyn IssuanceStore) {
    let record = pending(now() + Duration::hours(1));
    store
        .put_transaction(&id(20), &record, now())
        .await
        .unwrap();
    assert_eq!(
        store.take_transaction(&id(20), now()).await.unwrap(),
        Some(record)
    );
    assert_eq!(store.get_transaction(&id(20), now()).await.unwrap(), None);
    assert_eq!(store.take_transaction(&id(20), now()).await.unwrap(), None);
}

async fn notifications_stay(store: &dyn IssuanceStore) {
    let record = issued(now() + Duration::hours(1));
    store
        .put_notification(&id(30), &record, now())
        .await
        .unwrap();
    for _ in 0..2 {
        assert_eq!(
            store.get_notification(&id(30), now()).await.unwrap(),
            Some(record.clone())
        );
    }
}

async fn concurrent_takes_yield_one(store: Arc<dyn IssuanceStore>) {
    let record = pending(now() + Duration::hours(1));
    store
        .put_transaction(&id(40), &record, now())
        .await
        .unwrap();
    let tasks: Vec<_> = (0..16)
        .map(|_| {
            let store = store.clone();
            tokio::spawn(async move { store.take_transaction(&id(40), now()).await.unwrap() })
        })
        .collect();
    let mut some = 0;
    for task in tasks {
        if let Some(taken) = task.await.unwrap() {
            assert_eq!(taken, record);
            some += 1;
        }
    }
    assert_eq!(some, 1);
}
