use std::sync::Arc;

use komainu_vci::conformance::run_issuance_store_conformance;
use komainu_vci::{
    IdHash, InMemoryIssuanceStore, IssuanceStore, IssuedCredentials, PendingIssuance,
};
use time::{Duration, OffsetDateTime};

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

fn id(n: u8) -> IdHash {
    IdHash::from_bytes([n; 32])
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

#[tokio::test(flavor = "multi_thread")]
async fn in_memory_store_conforms() {
    run_issuance_store_conformance(Arc::new(InMemoryIssuanceStore::new())).await;
}

fn numbered(n: u32) -> IdHash {
    let mut bytes = [0u8; 32];
    bytes[..4].copy_from_slice(&n.to_be_bytes());
    IdHash::from_bytes(bytes)
}

#[tokio::test]
async fn the_10_001st_transaction_drops_the_one_that_expires_first() {
    let store = InMemoryIssuanceStore::new();
    for i in 0..10_000u32 {
        let expires_at = now() + Duration::seconds(60 + i64::from(i));
        store
            .put_transaction(&numbered(i), &bare_pending(expires_at), now())
            .await
            .unwrap();
    }
    store
        .put_transaction(&id(255), &bare_pending(now() + Duration::hours(10)), now())
        .await
        .unwrap();
    assert_eq!(
        store.get_transaction(&numbered(0), now()).await.unwrap(),
        None
    );
    assert!(
        store
            .get_transaction(&numbered(1), now())
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .get_transaction(&id(255), now())
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn the_10_001st_notification_drops_the_one_that_expires_first() {
    let store = InMemoryIssuanceStore::new();
    for i in 0..10_000u32 {
        let expires_at = now() + Duration::seconds(60 + i64::from(i));
        store
            .put_notification(&numbered(i), &bare_issued(expires_at), now())
            .await
            .unwrap();
    }
    store
        .put_notification(&id(255), &bare_issued(now() + Duration::hours(10)), now())
        .await
        .unwrap();
    assert_eq!(
        store.get_notification(&numbered(0), now()).await.unwrap(),
        None
    );
    assert!(
        store
            .get_notification(&numbered(1), now())
            .await
            .unwrap()
            .is_some()
    );
}
