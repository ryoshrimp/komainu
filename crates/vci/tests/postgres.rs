mod common;

use std::sync::Arc;

use common::store::{id, issued, now, pending, store_conformance};
use komainu_vci::{IssuanceStore, PostgresIssuanceStore};
use time::Duration;

async fn migrated() -> (common::postgres::TestDb, PostgresIssuanceStore) {
    let db = common::postgres::start().await;
    let store = PostgresIssuanceStore::new(db.pool.clone());
    store.migrate().await.expect("migrate");
    (db, store)
}

#[tokio::test(flavor = "multi_thread")]
async fn postgres_store_conforms() {
    let (_db, store) = migrated().await;
    store_conformance(Arc::new(store)).await;
}

#[tokio::test]
async fn migrate_twice_succeeds() {
    let (_db, store) = migrated().await;
    store.migrate().await.expect("second");
}

#[tokio::test]
async fn delete_expired_removes_only_expired_rows() {
    let (_db, store) = migrated().await;
    let live = now() + Duration::minutes(5);
    let dead = now() - Duration::seconds(5);
    // `put_*` does not purge, so expired rows stay until `delete_expired`.
    store
        .put_transaction(&id(1), &pending(dead), now())
        .await
        .unwrap();
    store
        .put_transaction(&id(2), &pending(now()), now())
        .await
        .unwrap();
    store
        .put_transaction(&id(3), &pending(live), now())
        .await
        .unwrap();
    store
        .put_notification(&id(1), &issued(dead), now())
        .await
        .unwrap();
    store
        .put_notification(&id(3), &issued(live), now())
        .await
        .unwrap();

    assert_eq!(store.delete_expired(now()).await.unwrap(), 3);
    assert_eq!(store.delete_expired(now()).await.unwrap(), 0);
    assert!(
        store
            .get_transaction(&id(3), now())
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .get_notification(&id(3), now())
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn a_malformed_row_is_a_store_error() {
    let (db, store) = migrated().await;
    sqlx::query(
        "INSERT INTO komainu_vci_transactions \
         (id_hash, credential_configuration_id, client_id, holder_keys, expires_at) \
         VALUES ($1, 'c', 'c', '[1]'::jsonb, now() + interval '1 hour')",
    )
    .bind(id(9).as_bytes().as_slice())
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO komainu_vci_notifications \
         (id_hash, credential_configuration_id, client_id, issued_at, statuses, expires_at) \
         VALUES ($1, 'c', 'c', now(), '[1]'::jsonb, now() + interval '1 hour')",
    )
    .bind(id(9).as_bytes().as_slice())
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO komainu_vci_transactions \
         (id_hash, credential_configuration_id, client_id, holder_keys, expires_at) \
         VALUES ($1, 'c', 'c', '{}'::jsonb, now() + interval '1 hour')",
    )
    .bind(id(8).as_bytes().as_slice())
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO komainu_vci_notifications \
         (id_hash, credential_configuration_id, client_id, issued_at, statuses, expires_at) \
         VALUES ($1, 'c', 'c', now(), '{}'::jsonb, now() + interval '1 hour')",
    )
    .bind(id(8).as_bytes().as_slice())
    .execute(&db.pool)
    .await
    .unwrap();
    let at = time::OffsetDateTime::now_utc();
    assert!(store.get_transaction(&id(8), at).await.is_err());
    assert!(store.get_notification(&id(8), at).await.is_err());
    assert!(store.get_transaction(&id(9), at).await.is_err());
    assert!(store.get_notification(&id(9), at).await.is_err());
}
