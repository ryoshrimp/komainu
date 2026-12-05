mod common;

use std::sync::Arc;

use komainu_status_list::PostgresStore;

#[tokio::test(flavor = "multi_thread")]
async fn postgres_store_conforms() {
    let db = common::postgres::start().await;
    let store = PostgresStore::new(db.pool.clone());
    store.migrate().await.expect("migrate");
    common::conformance::store_conformance(Arc::new(store)).await;
}

#[tokio::test]
async fn migrate_twice_succeeds() {
    let db = common::postgres::start().await;
    let store = PostgresStore::new(db.pool.clone());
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

    PostgresStore::new(db.pool.clone())
        .migrate()
        .await
        .expect("migrate");

    let rows: Vec<(i64,)> = sqlx::query_as("SELECT version FROM _sqlx_migrations")
        .fetch_all(&db.pool)
        .await
        .unwrap();
    assert_eq!(rows, vec![(42,)]);
}
