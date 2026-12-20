//! A PostgreSQL container shared by every database test, and an empty database per test.
//!
//! The container is reused across tests, test binaries and runs, and is never stopped.
//! Remove it with `docker rm -f -v komainu-test-postgres-16-v1`.

use std::fs::File;
use std::time::Duration;

use sqlx::{Connection, PgConnection};
use testcontainers::core::WaitFor;
use testcontainers::runners::AsyncRunner;
use testcontainers::{GenericImage, ImageExt, ReuseDirective};

/// Bump the `v1` in both when the image or the arguments change: `testcontainers` finds the
/// container by name and label only.
const CONTAINER_NAME: &str = "komainu-test-postgres-16-v1";
const LABEL: (&str, &str) = ("id.komainu.test-postgres", "16-v1");
const READY_TIMEOUT: Duration = Duration::from_secs(60);
const DROP_TIMEOUT: Duration = Duration::from_secs(30);

/// An empty database on the shared PostgreSQL. Dropping the value drops the database.
pub struct TestDatabase {
    name: String,
    admin_url: String,
    url: String,
}

impl TestDatabase {
    /// `postgres://postgres:postgres@127.0.0.1:<port>/<name>`
    pub fn url(&self) -> &str {
        &self.url
    }
}

impl Drop for TestDatabase {
    fn drop(&mut self) {
        let name = self.name.clone();
        let admin_url = self.admin_url.clone();
        // A separate thread, so that this works inside and outside of a runtime.
        let result = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            runtime.block_on(async {
                tokio::time::timeout(DROP_TIMEOUT, async {
                    let mut conn = PgConnection::connect(&admin_url)
                        .await
                        .map_err(|e| e.to_string())?;
                    let sql = format!("DROP DATABASE {name} WITH (FORCE)");
                    sqlx::query(sqlx::AssertSqlSafe(sql))
                        .execute(&mut conn)
                        .await
                        .map_err(|e| e.to_string())?;
                    Ok::<(), String>(())
                })
                .await
                .unwrap_or_else(|_| Err("timed out".to_owned()))
            })
        })
        .join();
        match result {
            Ok(Ok(())) => {}
            Ok(Err(e)) => eprintln!("komainu-test-support: failed to drop {}: {e}", self.name),
            Err(_) => eprintln!(
                "komainu-test-support: drop thread of {} panicked",
                self.name
            ),
        }
    }
}

/// Starts the shared container if it is not there, and creates an empty database.
/// Panics on failure.
pub async fn database() -> TestDatabase {
    let base = shared_postgres_url().await;
    let name = format!("komainu_test_{}", uuid::Uuid::new_v4().simple());
    let admin_url = format!("{base}/postgres");
    let mut conn = PgConnection::connect(&admin_url)
        .await
        .expect("connect to the shared postgres");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&mut conn)
        .await
        .expect("create database");
    let _ = conn.close().await;
    TestDatabase {
        url: format!("{base}/{name}"),
        name,
        admin_url,
    }
}

/// Returns `postgres://postgres:postgres@127.0.0.1:<port>` once the server accepts connections.
async fn shared_postgres_url() -> String {
    let lock_path = std::env::temp_dir().join(format!("{CONTAINER_NAME}.lock"));
    let lock = tokio::task::spawn_blocking(move || {
        let file = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(lock_path)
            .expect("open lock file");
        file.lock().expect("lock");
        file
    })
    .await
    .expect("lock task");

    let container = GenericImage::new("postgres", "16-alpine")
        .with_wait_for(WaitFor::message_on_stderr(
            "database system is ready to accept connections",
        ))
        .with_env_var("POSTGRES_PASSWORD", "postgres")
        .with_cmd(["-c", "fsync=off", "-c", "max_connections=1000"])
        .with_container_name(CONTAINER_NAME)
        .with_label(LABEL.0, LABEL.1)
        .with_reuse(ReuseDirective::Always)
        .start()
        .await
        .expect("start the shared postgres container");
    // The port changes when the container is started again, so it is read under the lock.
    let port = container.get_host_port_ipv4(5432).await.expect("port");
    let base = format!("postgres://postgres:postgres@127.0.0.1:{port}");

    // A reused container is not waited for, so wait until it accepts connections.
    let admin_url = format!("{base}/postgres");
    let mut last_error = String::new();
    let wait = async {
        loop {
            match PgConnection::connect(&admin_url).await {
                Ok(conn) => {
                    let _ = conn.close().await;
                    break;
                }
                Err(e) => last_error = e.to_string(),
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    if tokio::time::timeout(READY_TIMEOUT, wait).await.is_err() {
        panic!("the shared postgres did not accept connections in 60 s: {last_error}");
    }
    drop(lock);
    base
}
