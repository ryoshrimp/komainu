//! An empty database on the shared PostgreSQL.

use komainu_test_support::TestDatabase;
use sqlx::PgPool;

pub struct TestDb {
    pub pool: PgPool,
    _database: TestDatabase,
}

/// Creates an empty database without running migrations.
pub async fn start() -> TestDb {
    let database = komainu_test_support::database().await;
    let pool = PgPool::connect(database.url()).await.expect("connect");
    TestDb {
        pool,
        _database: database,
    }
}
