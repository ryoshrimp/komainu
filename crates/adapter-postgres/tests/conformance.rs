#![cfg(feature = "pg-tests")]

mod common;

use std::sync::{Arc, Mutex};

use komainu_adapter_postgres::{PgStoreConfig, PgUnitOfWorkFactory, connect, migrate};
use komainu_application::UnitOfWorkFactory;
use komainu_domain::Secret;
use komainu_testkit::conformance::run_store_conformance;

/// Every case gets its own empty database on the shared container. The databases are kept
/// until the end of the test, then dropped.
#[tokio::test]
async fn pg_store_passes_conformance() {
    let databases = Arc::new(Mutex::new(Vec::new()));
    run_store_conformance(|| {
        let databases = Arc::clone(&databases);
        async move {
            let database = komainu_test_support::database().await;
            let url = database.url().to_owned();
            databases.lock().unwrap().push(database);
            let pool = connect(&PgStoreConfig::new(Secret::new(url)))
                .await
                .expect("connect");
            migrate(&pool).await.expect("migrate");
            Arc::new(PgUnitOfWorkFactory::new(pool)) as Arc<dyn UnitOfWorkFactory>
        }
    })
    .await;
    drop(databases);
}
