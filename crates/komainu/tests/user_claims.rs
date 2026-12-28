//! `UserClaims` wired through the builder (user claims design, F-8).

use std::sync::Arc;

use komainu::Komainu;
use komainu::application::port::{UnitOfWorkFactory, UserClaimsRecord, UserClaimsRequest};
use komainu::domain::{ClientId, Subject};
use komainu::http::HttpConfig;
use komainu_testkit::{InMemoryUnitOfWorkFactory, StaticUserClaims};
use serde_json::{Map, Value, json};

const ISSUER: &str = "http://127.0.0.1:3000";

fn map(value: Value) -> Map<String, Value> {
    value.as_object().cloned().unwrap()
}

fn subject(value: &str) -> Subject {
    Subject::try_new(value.to_owned()).unwrap()
}

fn record() -> UserClaimsRecord {
    UserClaimsRecord {
        subject: subject("alice"),
        claims: map(json!({"name": "Alice", "email": "a@example.com"})),
        updated_at: time::OffsetDateTime::UNIX_EPOCH,
    }
}

/// A store that holds [`record`].
async fn store() -> InMemoryUnitOfWorkFactory {
    let store = InMemoryUnitOfWorkFactory::new();
    let mut uow = store.begin().await.unwrap();
    uow.user_claims().upsert(&record()).await.unwrap();
    uow.commit().await.unwrap();
    store
}

fn builder(store: &InMemoryUnitOfWorkFactory) -> komainu::KomainuBuilder {
    Komainu::builder()
        .store(store.clone())
        .http_config(HttpConfig::new_insecure(ISSUER).unwrap())
}

async fn claims(
    komainu: &Komainu,
    store: &InMemoryUnitOfWorkFactory,
    who: &str,
    names: &[&str],
) -> Map<String, Value> {
    let subject = subject(who);
    let client_id = ClientId::try_new("c1".to_owned()).unwrap();
    let mut uow = store.begin().await.unwrap();
    komainu
        .user_claims()
        .claims(
            uow.as_mut(),
            UserClaimsRequest::new(&subject, &client_id, names),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn the_default_reads_the_table_and_returns_only_the_requested_names() {
    let store = store().await;
    let komainu = builder(&store).build().unwrap();
    assert_eq!(
        claims(&komainu, &store, "alice", &["name", "nickname"]).await,
        map(json!({"name": "Alice"}))
    );
    assert_eq!(claims(&komainu, &store, "alice", &[]).await, Map::new());
    assert_eq!(claims(&komainu, &store, "bob", &["name"]).await, Map::new());
}

#[tokio::test]
async fn a_given_implementation_replaces_the_table() {
    let store = store().await;
    let own = map(json!({"nickname": "Al"}));
    let komainu = builder(&store)
        .user_claims(Arc::new(StaticUserClaims::new(own.clone())))
        .build()
        .unwrap();
    assert_eq!(claims(&komainu, &store, "alice", &["name"]).await, own);
}

#[test]
fn debug_of_a_record_shows_neither_names_nor_values() {
    let debug = format!("{:?}", record());
    assert!(debug.contains("<redacted>"), "{debug}");
    for secret in ["name", "Alice", "email", "a@example.com"] {
        assert!(!debug.contains(secret), "{debug}");
    }
}
