mod common;

use std::sync::Arc;

use komainu_status_list::conformance::run_store_conformance;
use komainu_vc_postgres::PostgresStatusListStore;

#[tokio::test(flavor = "multi_thread")]
async fn postgres_store_conforms() {
    let db = common::postgres::start().await;
    let store = PostgresStatusListStore::new(db.pool.clone());
    store.migrate().await.expect("migrate");
    run_store_conformance(Arc::new(store)).await;
}

#[tokio::test]
async fn migrate_twice_succeeds() {
    let db = common::postgres::start().await;
    let store = PostgresStatusListStore::new(db.pool.clone());
    store.migrate().await.expect("first");
    store.migrate().await.expect("second");
}

#[tokio::test]
async fn migrate_leaves_sqlx_migrations_alone() {
    let db = common::postgres::start().await;
    sqlx::query("CREATE TABLE _sqlx_migrations (version BIGINT PRIMARY KEY)")
        .execute(&db.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO _sqlx_migrations (version) VALUES (42)")
        .execute(&db.pool)
        .await
        .unwrap();

    PostgresStatusListStore::new(db.pool.clone())
        .migrate()
        .await
        .expect("migrate");

    let rows: Vec<(i64,)> = sqlx::query_as("SELECT version FROM _sqlx_migrations")
        .fetch_all(&db.pool)
        .await
        .unwrap();
    assert_eq!(rows, vec![(42,)]);
}

/// SHA-384 of the SQL file as it was before it moved to this crate. sqlx compares it with the
/// checksum recorded in the history table, so a changed byte would fail every database migrated
/// by an earlier release.
const V1_CHECKSUM: &str = "a812114b3972d9742dc59a2962d0ddf4e7c01013a77b2084b9501aee220234e14a790b57de18a6bc20a041aab87ddda9";

#[tokio::test]
async fn migrate_accepts_a_history_applied_before_the_move() {
    let db = common::postgres::start().await;
    sqlx::query(
        "CREATE TABLE _komainu_status_list_migrations (\
         version BIGINT PRIMARY KEY, description TEXT NOT NULL, \
         installed_on TIMESTAMPTZ NOT NULL DEFAULT now(), success BOOLEAN NOT NULL, \
         checksum BYTEA NOT NULL, execution_time BIGINT NOT NULL)",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO _komainu_status_list_migrations \
         (version, description, success, checksum, execution_time) \
         VALUES (1, 'status_list', true, decode($1, 'hex'), 0)",
    )
    .bind(V1_CHECKSUM)
    .execute(&db.pool)
    .await
    .unwrap();

    PostgresStatusListStore::new(db.pool.clone())
        .migrate()
        .await
        .expect("migrate");

    let (rows,): (i64,) = sqlx::query_as("SELECT count(*) FROM _komainu_status_list_migrations")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(rows, 1);
}
