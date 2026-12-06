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

#[cfg(feature = "credential-offer")]
mod offers {
    use std::sync::Arc;

    use komainu_vci::{
        AuthorizationCodeGrant, CredentialOffer, CredentialOfferEndpoint, CredentialOfferStore,
        PostgresCredentialOfferStore, PostgresIssuanceStore, StoredOffer,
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
            include_str!("../migrations/0001_issuance.sql").into_sql_str(),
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
