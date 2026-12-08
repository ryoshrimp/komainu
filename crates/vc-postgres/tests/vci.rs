mod common;

use std::sync::Arc;

use komainu_vc_postgres::PostgresIssuanceStore;
use komainu_vci::conformance::run_issuance_store_conformance;
use komainu_vci::{IdHash, IssuanceStore, IssuedCredentials, PendingIssuance};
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

fn issued(expires_at: OffsetDateTime) -> IssuedCredentials {
    let status: Map<String, Value> =
        json!({ "status_list": { "idx": 3, "uri": "https://issuer.example/status/1" } })
            .as_object()
            .unwrap()
            .clone();
    IssuedCredentials::new(
        "identity".to_owned(),
        Some("id-1".to_owned()),
        "client-1".to_owned(),
        Some("sub-1".to_owned()),
        now(),
        vec![Some(status), None],
        expires_at,
    )
}

async fn migrated() -> (common::postgres::TestDb, PostgresIssuanceStore) {
    let db = common::postgres::start().await;
    let store = PostgresIssuanceStore::new(db.pool.clone());
    store.migrate().await.expect("migrate");
    (db, store)
}

#[tokio::test(flavor = "multi_thread")]
async fn postgres_store_conforms() {
    let (_db, store) = migrated().await;
    run_issuance_store_conformance(Arc::new(store)).await;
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

mod offers {
    use std::sync::Arc;

    use komainu_vc_postgres::{PostgresCredentialOfferStore, PostgresIssuanceStore};
    use komainu_vci::{
        AuthorizationCodeGrant, CredentialOffer, CredentialOfferEndpoint, CredentialOfferStore,
        StoredOffer,
    };
    use time::{Duration, OffsetDateTime};

    use super::{common, id, now, pending};

    fn offer(state: &str) -> CredentialOffer {
        CredentialOffer::builder("https://issuer.example")
            .credential_configuration_id("identity")
            .authorization_code(AuthorizationCodeGrant::new().issuer_state(state))
            .build()
            .unwrap()
    }

    fn stored(id: &str, state: &str, expires_at: OffsetDateTime) -> StoredOffer {
        StoredOffer::new(id.to_owned(), offer(state), expires_at)
    }

    async fn migrated() -> (common::postgres::TestDb, PostgresCredentialOfferStore) {
        let db = common::postgres::start().await;
        let store = PostgresCredentialOfferStore::new(db.pool.clone());
        store.migrate().await.expect("migrate");
        (db, store)
    }

    #[tokio::test]
    async fn put_and_get_round_trip_until_the_offer_expires() {
        let (_db, store) = migrated().await;
        let live = now() + Duration::minutes(5);
        store.put(stored("a", "state-a", live)).await.unwrap();
        let got = store.get("a", now()).await.unwrap().expect("found");
        assert_eq!(got.to_json(), offer("state-a").to_json());
        assert!(store.get("missing", now()).await.unwrap().is_none());
        // At or after `expires_at` the offer is gone.
        assert!(store.get("a", live).await.unwrap().is_none());
        assert!(
            store
                .get("a", live + Duration::seconds(1))
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn put_with_a_taken_id_fails_and_keeps_the_first_offer() {
        let (_db, store) = migrated().await;
        let live = now() + Duration::minutes(5);
        store.put(stored("a", "first", live)).await.unwrap();
        assert!(store.put(stored("a", "second", live)).await.is_err());
        let got = store.get("a", now()).await.unwrap().expect("found");
        assert_eq!(got.to_json(), offer("first").to_json());
    }

    #[tokio::test]
    async fn a_malformed_offer_row_is_a_store_error() {
        let (db, store) = migrated().await;
        sqlx::query(
            "INSERT INTO komainu_vci_credential_offers (id, offer, expires_at) \
             VALUES ('bad', '[1]'::jsonb, now() + interval '10 years')",
        )
        .execute(&db.pool)
        .await
        .unwrap();
        assert!(store.get("bad", now()).await.is_err());
    }

    #[tokio::test]
    async fn delete_expired_removes_only_expired_offers() {
        let (_db, store) = migrated().await;
        store
            .put(stored("dead", "s", now() - Duration::seconds(5)))
            .await
            .unwrap();
        store.put(stored("edge", "s", now())).await.unwrap();
        store
            .put(stored("live", "s", now() + Duration::minutes(5)))
            .await
            .unwrap();
        assert_eq!(store.delete_expired(now()).await.unwrap(), 2);
        assert_eq!(store.delete_expired(now()).await.unwrap(), 0);
        assert!(store.get("live", now()).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn the_endpoint_publishes_into_postgres() {
        let (_db, store) = migrated().await;
        let metadata = komainu_vci::CredentialIssuerMetadata::builder("https://issuer.example")
            .credential_configuration(
                "identity",
                komainu_vci::CredentialConfiguration::sd_jwt_vc("https://c.example/id"),
            )
            .build()
            .unwrap();
        let endpoint = CredentialOfferEndpoint::new(&metadata, Arc::new(store.clone()));
        let uri = endpoint
            .publish(&offer("s"), now() + Duration::minutes(5))
            .await
            .unwrap();
        assert!(uri.as_str().contains("credential_offer_uri="));
    }

    #[tokio::test]
    async fn both_stores_migrate_in_either_order_and_twice() {
        for issuance_first in [true, false] {
            let db = common::postgres::start().await;
            let issuance = PostgresIssuanceStore::new(db.pool.clone());
            let offers = PostgresCredentialOfferStore::new(db.pool.clone());
            if issuance_first {
                issuance.migrate().await.expect("issuance");
                offers.migrate().await.expect("offers");
            } else {
                offers.migrate().await.expect("offers");
                issuance.migrate().await.expect("issuance");
            }
            issuance.migrate().await.expect("issuance again");
            offers.migrate().await.expect("offers again");
            // Both tables work.
            offers
                .put(stored("a", "s", now() + Duration::minutes(5)))
                .await
                .unwrap();
            komainu_vci::IssuanceStore::put_transaction(
                &issuance,
                &id(1),
                &pending(now() + Duration::minutes(5)),
                now(),
            )
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn a_database_with_only_version_1_is_upgraded() {
        use sqlx::SqlSafeStr;
        use sqlx::migrate::{Migration, MigrationType, Migrator};
        let db = common::postgres::start().await;
        // What the previous release applied: version 1 alone.
        let mut v1 = Migrator::with_migrations(vec![Migration::new(
            1,
            std::borrow::Cow::Borrowed("issuance"),
            MigrationType::Simple,
            include_str!("../migrations/vci/0001_issuance.sql").into_sql_str(),
            false,
        )]);
        v1.dangerous_set_table_name("_komainu_vci_migrations");
        v1.run(&db.pool).await.expect("version 1");
        let offers = PostgresCredentialOfferStore::new(db.pool.clone());
        offers.migrate().await.expect("upgrade");
        offers.migrate().await.expect("again");
        PostgresIssuanceStore::new(db.pool.clone())
            .migrate()
            .await
            .expect("issuance");
        offers
            .put(stored("a", "s", now() + Duration::minutes(5)))
            .await
            .unwrap();
    }
}

/// SHA-384 of the SQL files as they were before they moved to this crate. sqlx compares them
/// with the checksums recorded in the history table, so a changed byte would fail every
/// database migrated by an earlier release.
const V1_CHECKSUM: &str = "c3b38b44e1392684cdbe8ce1ea9336111ad67419f61c26fe693364c7ee34f32582f8d4f6115e2fbd0527b41b92834df7";
const V2_CHECKSUM: &str = "19e0e383d8a5ae0a61a21939b863819b2915e701bb1ed0db23a6f05bb67cb50a4854f67a0bb168322d580ce5ee158eb2";

#[tokio::test]
async fn migrate_accepts_a_history_applied_before_the_move() {
    let db = common::postgres::start().await;
    sqlx::query(
        "CREATE TABLE _komainu_vci_migrations (\
         version BIGINT PRIMARY KEY, description TEXT NOT NULL, \
         installed_on TIMESTAMPTZ NOT NULL DEFAULT now(), success BOOLEAN NOT NULL, \
         checksum BYTEA NOT NULL, execution_time BIGINT NOT NULL)",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    for (version, description, checksum) in [
        (1_i64, "issuance", V1_CHECKSUM),
        (2, "credential_offers", V2_CHECKSUM),
    ] {
        sqlx::query(
            "INSERT INTO _komainu_vci_migrations \
             (version, description, success, checksum, execution_time) \
             VALUES ($1, $2, true, decode($3, 'hex'), 0)",
        )
        .bind(version)
        .bind(description)
        .bind(checksum)
        .execute(&db.pool)
        .await
        .unwrap();
    }

    PostgresIssuanceStore::new(db.pool.clone())
        .migrate()
        .await
        .expect("migrate");

    let (rows,): (i64,) = sqlx::query_as("SELECT count(*) FROM _komainu_vci_migrations")
        .fetch_one(&db.pool)
        .await
        .unwrap();
    assert_eq!(rows, 2);
}
