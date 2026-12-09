#![cfg(feature = "status-list")]

use komainu_resource_server::VerifiedToken;
use komainu_vc_http::BearerLayer;
use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, Response, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use http_body_util::BodyExt;
use komainu_jose::jws::{self, SignOptions};
use komainu_jose::{Secret, SigningKey};
use komainu_resource_server::{BearerConfig, BearerToken, TokenVerifier, VerifyError};
use komainu_status_list::{
    Allocation, Bits, Entry, EntryContext, EntryQuery, ListId, ListInfo, MemoryStore, NewList,
    SetOutcome, Snapshot, Status, StatusList, StatusListConfig, StatusListManager, StatusListStore,
    StoreError, TokenFormat,
};
use komainu_vci::{
    BoxFuture, Clock, CredentialConfiguration, CredentialData, CredentialDataError,
    CredentialDataRequest, CredentialDataSource, CredentialEndpoint, CredentialIssuance,
    CredentialIssuerMetadata, CredentialSigner, InMemoryIssuanceStore, KeySigner, NonceIssuer,
    NonceKey, Notification, NotificationError, NotificationHandler, Pending,
};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tower::ServiceExt;
use url::Url;

const ISSUER: &str = "https://issuer.example";
const NOW: i64 = 1_800_000_000;
const KEY: &str = include_str!("fixtures/es256.pem");

fn at(secs: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(secs).unwrap()
}

struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> OffsetDateTime {
        at(NOW)
    }
}

fn nonces() -> NonceIssuer {
    NonceIssuer::new(NonceKey::from_bytes(&[9u8; 32]).unwrap())
}

fn key() -> SigningKey {
    SigningKey::from_pkcs8_pem(&Secret::new(KEY.to_owned())).unwrap()
}

struct Tokens;

impl TokenVerifier for Tokens {
    fn verify<'a>(
        &'a self,
        token: &'a BearerToken,
    ) -> BoxFuture<'a, Result<Option<VerifiedToken>, VerifyError>> {
        Box::pin(async move {
            let new = || {
                VerifiedToken::new(
                    "wallet",
                    BTreeSet::from(["pid".to_owned()]),
                    vec![format!("{ISSUER}/credential")],
                    at(NOW + 600),
                )
                .with_subject("user-1")
            };
            Ok(match token.as_str() {
                "scope" => Some(new()),
                "details" => Some(
                    VerifiedToken::new(
                        "wallet",
                        BTreeSet::new(),
                        vec![format!("{ISSUER}/credential")],
                        at(NOW + 600),
                    )
                    .with_subject("user-1")
                    .with_authorization_details(vec![
                        json!({
                            "type": "openid_credential",
                            "credential_configuration_id": "pid",
                            "credential_identifiers": ["id-1"],
                        })
                        .as_object()
                        .unwrap()
                        .clone(),
                    ]),
                ),
                _ => None,
            })
        })
    }
}

/// Returns `status` when `with_status` is set.
struct Data {
    with_status: bool,
}

impl CredentialDataSource for Data {
    fn credential_data<'a>(
        &'a self,
        _request: &'a CredentialDataRequest<'a>,
    ) -> BoxFuture<'a, Result<CredentialIssuance, CredentialDataError>> {
        Box::pin(async move {
            let claims = json!({ "family_name": "Doe" }).as_object().unwrap().clone();
            let data = CredentialData::new(claims);
            Ok(CredentialIssuance::from(if self.with_status {
                data.status(
                    json!({ "status_list": { "idx": 0, "uri": "x" } })
                        .as_object()
                        .unwrap()
                        .clone(),
                )
            } else {
                data
            }))
        })
    }
}

/// A store whose `lists` always fails, so `allocate` fails.
struct FailingStore(MemoryStore);

impl StatusListStore for FailingStore {
    fn create_list<'a>(&'a self, l: &'a NewList) -> BoxFuture<'a, Result<(), StoreError>> {
        self.0.create_list(l)
    }
    fn lists(&self) -> BoxFuture<'_, Result<Vec<ListInfo>, StoreError>> {
        Box::pin(async { Err(StoreError::new("down")) })
    }
    fn close_list<'a>(&'a self, id: &'a ListId) -> BoxFuture<'a, Result<(), StoreError>> {
        self.0.close_list(id)
    }
    fn try_allocate<'a>(
        &'a self,
        id: &'a ListId,
        idx: u32,
        c: &'a EntryContext,
    ) -> BoxFuture<'a, Result<Allocation, StoreError>> {
        self.0.try_allocate(id, idx, c)
    }
    fn set_status<'a>(
        &'a self,
        id: &'a ListId,
        idx: u32,
        s: Status,
    ) -> BoxFuture<'a, Result<SetOutcome, StoreError>> {
        self.0.set_status(id, idx, s)
    }
    fn entry<'a>(
        &'a self,
        id: &'a ListId,
        idx: u32,
    ) -> BoxFuture<'a, Result<Option<Entry>, StoreError>> {
        self.0.entry(id, idx)
    }
    fn find<'a>(
        &'a self,
        q: &'a EntryQuery,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<Entry>, StoreError>> {
        self.0.find(q, limit)
    }
    fn snapshot<'a>(
        &'a self,
        id: &'a ListId,
    ) -> BoxFuture<'a, Result<Option<Snapshot>, StoreError>> {
        self.0.snapshot(id)
    }
}

/// A store whose `try_allocate` fails from the second call on.
struct FailingSecondStore(MemoryStore, AtomicUsize);

impl StatusListStore for FailingSecondStore {
    fn create_list<'a>(&'a self, l: &'a NewList) -> BoxFuture<'a, Result<(), StoreError>> {
        self.0.create_list(l)
    }
    fn lists(&self) -> BoxFuture<'_, Result<Vec<ListInfo>, StoreError>> {
        self.0.lists()
    }
    fn close_list<'a>(&'a self, id: &'a ListId) -> BoxFuture<'a, Result<(), StoreError>> {
        self.0.close_list(id)
    }
    fn try_allocate<'a>(
        &'a self,
        id: &'a ListId,
        idx: u32,
        c: &'a EntryContext,
    ) -> BoxFuture<'a, Result<Allocation, StoreError>> {
        if self.1.fetch_add(1, Ordering::SeqCst) >= 1 {
            return Box::pin(async { Err(StoreError::new("down")) });
        }
        self.0.try_allocate(id, idx, c)
    }
    fn set_status<'a>(
        &'a self,
        id: &'a ListId,
        idx: u32,
        s: Status,
    ) -> BoxFuture<'a, Result<SetOutcome, StoreError>> {
        self.0.set_status(id, idx, s)
    }
    fn entry<'a>(
        &'a self,
        id: &'a ListId,
        idx: u32,
    ) -> BoxFuture<'a, Result<Option<Entry>, StoreError>> {
        self.0.entry(id, idx)
    }
    fn find<'a>(
        &'a self,
        q: &'a EntryQuery,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<Entry>, StoreError>> {
        self.0.find(q, limit)
    }
    fn snapshot<'a>(
        &'a self,
        id: &'a ListId,
    ) -> BoxFuture<'a, Result<Option<Snapshot>, StoreError>> {
        self.0.snapshot(id)
    }
}

struct Harness {
    app: Router,
    manager: StatusListManager,
}

fn manager(store: Arc<dyn StatusListStore>) -> StatusListManager {
    StatusListManager::builder(
        StatusListConfig::new(Url::parse(ISSUER).unwrap()),
        store,
        Arc::new(komainu_status_list::KeySigner::new(key())),
    )
    .build()
    .unwrap()
}

fn harness(store: Arc<dyn StatusListStore>, with_status: bool) -> Harness {
    let metadata = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration(
            "pid",
            CredentialConfiguration::sd_jwt_vc("https://issuer.example/pid")
                .scope("pid")
                .key_binding(["ES256"]),
        )
        .batch_size(3)
        .build()
        .unwrap();
    let manager = manager(store);
    let signer: Arc<dyn CredentialSigner> = Arc::new(KeySigner::new(key()));
    let endpoint =
        CredentialEndpoint::builder(&metadata, nonces(), signer, Arc::new(Data { with_status }))
            .clock(Arc::new(FixedClock))
            .status_list(manager.clone())
            .build()
            .unwrap();
    let bearer = BearerLayer::new(
        BearerConfig::new(format!("{ISSUER}/credential")).unwrap(),
        Arc::new(Tokens),
    );
    Harness {
        app: komainu_vc_http::credential_router(&endpoint, bearer),
        manager,
    }
}

fn memory_harness() -> Harness {
    harness(Arc::new(MemoryStore::new()), false)
}

fn proof() -> String {
    let holder = SigningKey::generate_es256().unwrap();
    let claims = json!({
        "aud": ISSUER, "iat": NOW, "iss": "wallet", "nonce": nonces().issue(at(NOW)).unwrap(),
    });
    let options = SignOptions::new().typ("openid4vci-proof+jwt").embed_jwk();
    jws::sign(&serde_json::to_vec(&claims).unwrap(), &holder, &options).unwrap()
}

async fn send(h: &Harness, token: &str, body: &Value) -> Response<Body> {
    let request = Request::builder()
        .method(Method::POST)
        .uri("/credential")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap();
    h.app.clone().oneshot(request).await.unwrap()
}

async fn body_bytes(res: Response<Body>) -> Vec<u8> {
    res.into_body().collect().await.unwrap().to_bytes().to_vec()
}

fn request(n: usize) -> Value {
    let jwt: Vec<_> = (0..n).map(|_| proof()).collect();
    json!({ "credential_configuration_id": "pid", "proofs": { "jwt": jwt } })
}

fn payload_of(jwt: &str) -> Value {
    serde_json::from_slice(&B64.decode(jwt.split('.').nth(1).unwrap()).unwrap()).unwrap()
}

/// The `(list id, idx)` of every Credential.
async fn references(res: Response<Body>) -> Vec<(ListId, u32)> {
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(&body_bytes(res).await).unwrap();
    body["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            let credential = c["credential"].as_str().unwrap();
            let payload = payload_of(credential.split('~').next().unwrap());
            // The default `IssuanceTime` moves `iat` back by up to a day, while the entry
            // context keeps the time of the request.
            let iat = payload["iat"].as_i64().unwrap();
            assert!((NOW - 86_400..=NOW).contains(&iat));
            let list = &payload["status"]["status_list"];
            let uri = list["uri"].as_str().unwrap();
            let id = uri
                .strip_prefix(&format!("{ISSUER}/status-lists/"))
                .unwrap();
            (
                ListId::parse(id).unwrap(),
                list["idx"].as_u64().unwrap() as u32,
            )
        })
        .collect()
}

/// The status of `idx` in the Status List Token JWT of the list.
async fn status_in_token(manager: &StatusListManager, id: &ListId, idx: u32) -> Status {
    let token = manager.token(id, TokenFormat::Jwt).await.unwrap().unwrap();
    let jwt = String::from_utf8(token.body.to_vec()).unwrap();
    let list = &payload_of(&jwt)["status_list"];
    let bits = Bits::new(list["bits"].as_u64().unwrap() as u8).unwrap();
    StatusList::from_lst(bits, list["lst"].as_str().unwrap())
        .unwrap()
        .get(idx)
        .unwrap()
}

#[tokio::test]
async fn issues_a_status_reference_and_records_the_context() {
    let h = memory_harness();
    let refs = references(send(&h, "scope", &request(1)).await).await;
    assert_eq!(refs.len(), 1);
    let (id, idx) = &refs[0];
    let entry = h.manager.entry(id, *idx).await.unwrap().unwrap();
    assert_eq!(entry.context.client_id, "wallet");
    assert_eq!(entry.context.subject.as_deref(), Some("user-1"));
    assert_eq!(entry.context.credential_configuration_id, "pid");
    assert_eq!(entry.context.credential_identifier, None);
    assert_eq!(entry.context.issued_at, at(NOW));
    assert_eq!(status_in_token(&h.manager, id, *idx).await, Status::VALID);
}

#[tokio::test]
async fn revoking_the_entry_shows_in_the_token() {
    let h = memory_harness();
    let refs = references(send(&h, "scope", &request(1)).await).await;
    let (id, idx) = &refs[0];
    h.manager
        .set_status(id, *idx, Status::INVALID)
        .await
        .unwrap();
    assert_eq!(status_in_token(&h.manager, id, *idx).await, Status::INVALID);
}

#[tokio::test]
async fn a_batch_gets_one_entry_per_credential() {
    let h = memory_harness();
    let refs = references(send(&h, "scope", &request(3)).await).await;
    assert_eq!(refs.len(), 3);
    assert_eq!(refs.iter().collect::<HashSet<_>>().len(), 3);
    for (id, idx) in &refs {
        assert!(h.manager.entry(id, *idx).await.unwrap().is_some());
    }
    let found = h
        .manager
        .find(&EntryQuery::new().subject("user-1"))
        .await
        .unwrap();
    assert_eq!(found.len(), 3);
}

#[tokio::test]
async fn the_credential_identifier_is_recorded() {
    let h = memory_harness();
    let body = json!({ "credential_identifier": "id-1", "proofs": { "jwt": [proof()] } });
    let refs = references(send(&h, "details", &body).await).await;
    let (id, idx) = &refs[0];
    let entry = h.manager.entry(id, *idx).await.unwrap().unwrap();
    assert_eq!(entry.context.credential_identifier.as_deref(), Some("id-1"));
    assert_eq!(entry.context.credential_configuration_id, "pid");
}

async fn assert_empty_500(res: Response<Body>) {
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(body_bytes(res).await.is_empty());
}

#[tokio::test]
async fn data_with_its_own_status_is_a_500_and_allocates_nothing() {
    let store = Arc::new(MemoryStore::new());
    let h = harness(store.clone(), true);
    assert_empty_500(send(&h, "scope", &request(3)).await).await;
    assert!(
        h.manager
            .find(&EntryQuery::new().client_id("wallet"))
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn a_failing_store_is_a_500_without_a_body() {
    let h = harness(Arc::new(FailingStore(MemoryStore::new())), false);
    assert_empty_500(send(&h, "scope", &request(1)).await).await;
}

#[tokio::test]
async fn a_failure_in_a_batch_is_a_500_and_keeps_the_first_entry_valid() {
    let store = Arc::new(FailingSecondStore(MemoryStore::new(), AtomicUsize::new(0)));
    let h = harness(store, false);
    assert_empty_500(send(&h, "scope", &request(3)).await).await;
    let found = h
        .manager
        .find(&EntryQuery::new().client_id("wallet"))
        .await
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].status, Status::VALID);
}

/// Answers `Pending` to the Credential Request and the claims (with `status` when
/// `with_status`) afterwards.
struct DeferData {
    with_status: bool,
    first: AtomicBool,
}

impl CredentialDataSource for DeferData {
    fn credential_data<'a>(
        &'a self,
        request: &'a CredentialDataRequest<'a>,
    ) -> BoxFuture<'a, Result<CredentialIssuance, CredentialDataError>> {
        Box::pin(async move {
            if !request.deferred && self.first.swap(false, Ordering::SeqCst) {
                return Ok(Pending::new(std::time::Duration::from_secs(1)).into());
            }
            Data {
                with_status: self.with_status,
            }
            .credential_data(request)
            .await
        })
    }
}

fn deferred_harness(with_status: bool) -> Harness {
    let metadata = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration(
            "pid",
            CredentialConfiguration::sd_jwt_vc("https://issuer.example/pid")
                .scope("pid")
                .key_binding(["ES256"]),
        )
        .batch_size(3)
        .deferred_credential_endpoint()
        .build()
        .unwrap();
    let manager = manager(Arc::new(MemoryStore::new()));
    let signer: Arc<dyn CredentialSigner> = Arc::new(KeySigner::new(key()));
    let data = DeferData {
        with_status,
        first: AtomicBool::new(true),
    };
    let endpoint = CredentialEndpoint::builder(&metadata, nonces(), signer, Arc::new(data))
        .clock(Arc::new(FixedClock))
        .status_list(manager.clone())
        .issuance_store(Arc::new(InMemoryIssuanceStore::new()))
        .build()
        .unwrap();
    let bearer = BearerLayer::new(
        BearerConfig::new(format!("{ISSUER}/credential")).unwrap(),
        Arc::new(Tokens),
    );
    Harness {
        app: komainu_vc_http::credential_router(&endpoint, bearer),
        manager,
    }
}

async fn start(h: &Harness) -> String {
    let res = send(h, "scope", &request(2)).await;
    assert_eq!(res.status(), StatusCode::ACCEPTED);
    let body: Value = serde_json::from_slice(&body_bytes(res).await).unwrap();
    body["transaction_id"].as_str().unwrap().to_owned()
}

async fn deferred(h: &Harness, id: &str) -> Response<Body> {
    let request = Request::builder()
        .method(Method::POST)
        .uri("/deferred_credential")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, "Bearer scope")
        .body(Body::from(json!({ "transaction_id": id }).to_string()))
        .unwrap();
    h.app.clone().oneshot(request).await.unwrap()
}

#[tokio::test]
async fn a_deferred_credential_gets_status_references_and_pending_none() {
    let h = deferred_harness(false);
    let id = start(&h).await;
    // Pending allocates nothing.
    assert!(
        h.manager
            .find(&EntryQuery::new().client_id("wallet"))
            .await
            .unwrap()
            .is_empty()
    );
    let refs = references(deferred(&h, &id).await).await;
    assert_eq!(refs.len(), 2);
    for (list, idx) in &refs {
        let entry = h.manager.entry(list, *idx).await.unwrap().unwrap();
        assert_eq!(entry.context.client_id, "wallet");
        assert_eq!(entry.context.subject.as_deref(), Some("user-1"));
        assert_eq!(entry.context.credential_configuration_id, "pid");
        assert_eq!(entry.context.issued_at, at(NOW));
    }
}

#[tokio::test]
async fn deferred_data_with_its_own_status_is_a_500_and_allocates_nothing() {
    let h = deferred_harness(true);
    let id = start(&h).await;
    assert_empty_500(deferred(&h, &id).await).await;
    assert!(
        h.manager
            .find(&EntryQuery::new().client_id("wallet"))
            .await
            .unwrap()
            .is_empty()
    );
}

/// Keeps the notifications.
#[derive(Default)]
struct Recorder(std::sync::Mutex<Vec<Notification>>);

impl NotificationHandler for Recorder {
    fn notify<'a>(
        &'a self,
        notification: &'a Notification,
    ) -> BoxFuture<'a, Result<(), NotificationError>> {
        Box::pin(async move {
            self.0.lock().unwrap().push(notification.clone());
            Ok(())
        })
    }
}

#[tokio::test]
async fn a_notification_carries_the_status_references_of_the_credentials() {
    let metadata = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration(
            "pid",
            CredentialConfiguration::sd_jwt_vc("https://issuer.example/pid")
                .scope("pid")
                .key_binding(["ES256"]),
        )
        .batch_size(3)
        .notification_endpoint()
        .build()
        .unwrap();
    let recorder = Arc::new(Recorder::default());
    let signer: Arc<dyn CredentialSigner> = Arc::new(KeySigner::new(key()));
    let endpoint = CredentialEndpoint::builder(
        &metadata,
        nonces(),
        signer,
        Arc::new(Data { with_status: false }),
    )
    .clock(Arc::new(FixedClock))
    .status_list(manager(Arc::new(MemoryStore::new())))
    .issuance_store(Arc::new(InMemoryIssuanceStore::new()))
    .notification_handler(recorder.clone())
    .build()
    .unwrap();
    let bearer = BearerLayer::new(
        BearerConfig::new(format!("{ISSUER}/credential")).unwrap(),
        Arc::new(Tokens),
    );
    let app = komainu_vc_http::credential_router(&endpoint, bearer);
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/credential")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer scope")
                .body(Body::from(serde_json::to_vec(&request(2)).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&body_bytes(res).await).unwrap();
    let id = body["notification_id"].as_str().unwrap();
    let in_credentials: Vec<Value> = body["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            let jwt = c["credential"].as_str().unwrap().split('~').next().unwrap();
            payload_of(jwt)["status"].clone()
        })
        .collect();
    let res = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/notification")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer scope")
                .body(Body::from(
                    json!({ "notification_id": id, "event": "credential_deleted" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    let seen = recorder.0.lock().unwrap();
    let statuses: Vec<Value> = seen[0]
        .issued
        .statuses
        .iter()
        .map(|s| Value::Object(s.clone().unwrap()))
        .collect();
    assert_eq!(statuses.len(), 2);
    assert_eq!(statuses, in_credentials);
}
