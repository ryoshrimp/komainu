#![cfg(feature = "credential-endpoint")]
//! The `notification_id` and the Notification Endpoint (design notification.md section 5).

use std::collections::{BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, Response, StatusCode, header};
use http_body_util::BodyExt;
use komainu_jose::{Secret, SigningKey};
use komainu_resource_server::{BearerConfig, BearerToken, TokenVerifier, VerifyError};
use komainu_vci::{
    BearerLayer, BoxFuture, Clock, CredentialConfiguration, CredentialData, CredentialDataError,
    CredentialDataRequest, CredentialDataSource, CredentialEndpoint, CredentialEndpointError,
    CredentialIssuance, CredentialIssuerMetadata, IdHash, InMemoryIssuanceStore, IssuanceStore,
    IssuanceStoreError, IssuedCredentials, KeySigner, NonceIssuer, NonceKey, Notification,
    NotificationError, NotificationEvent, NotificationHandler, Pending, VerifiedToken,
};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tower::ServiceExt;

const ISSUER: &str = "https://issuer.example";
const NOW: i64 = 1_800_000_000;
const KEY: &str = include_str!("fixtures/es256.pem");

fn at(secs: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(secs).unwrap()
}

struct TestClock(Arc<AtomicI64>);

impl Clock for TestClock {
    fn now(&self) -> OffsetDateTime {
        at(self.0.load(Ordering::SeqCst))
    }
}

struct Tokens;

impl TokenVerifier for Tokens {
    fn verify<'a>(
        &'a self,
        token: &'a BearerToken,
    ) -> BoxFuture<'a, Result<Option<VerifiedToken>, VerifyError>> {
        Box::pin(async move {
            let new = |client: &str, sub: &str| {
                VerifiedToken::new(
                    client,
                    BTreeSet::from(["plain".to_owned()]),
                    vec![format!("{ISSUER}/credential")],
                    at(NOW + 100_000),
                )
                .with_subject(sub)
            };
            Ok(match token.as_str() {
                "scope" => Some(new("wallet", "user-1")),
                "client2" => Some(new("wallet2", "user-1")),
                "sub2" => Some(new("wallet", "user-2")),
                _ => None,
            })
        })
    }
}

/// Answers the queued `Pending`s (their count), then `Ready` with a `status` claim.
struct Port(Mutex<VecDeque<()>>);

impl CredentialDataSource for Port {
    fn credential_data<'a>(
        &'a self,
        _request: &'a CredentialDataRequest<'a>,
    ) -> BoxFuture<'a, Result<CredentialIssuance, CredentialDataError>> {
        Box::pin(async move {
            if self.0.lock().unwrap().pop_front().is_some() {
                return Ok(Pending::new(Duration::from_secs(5)).into());
            }
            let data = CredentialData::new(json!({ "a": 1 }).as_object().unwrap().clone())
                .status(json!({ "x": 1 }).as_object().unwrap().clone());
            Ok(data.into())
        })
    }
}

#[derive(Default)]
struct Handler {
    seen: Mutex<Vec<Notification>>,
    fail: AtomicBool,
}

impl NotificationHandler for Handler {
    fn notify<'a>(
        &'a self,
        notification: &'a Notification,
    ) -> BoxFuture<'a, Result<(), NotificationError>> {
        Box::pin(async move {
            self.seen.lock().unwrap().push(notification.clone());
            if self.fail.load(Ordering::SeqCst) {
                return Err(NotificationError("boom".into()));
            }
            Ok(())
        })
    }
}

fn metadata(issuer: &str, notification: bool) -> CredentialIssuerMetadata {
    let mut builder = CredentialIssuerMetadata::builder(issuer)
        .credential_configuration(
            "plain",
            CredentialConfiguration::sd_jwt_vc("https://issuer.example/plain").scope("plain"),
        )
        .deferred_credential_endpoint();
    if notification {
        builder = builder.notification_endpoint();
    }
    builder.build().unwrap()
}

fn signer() -> Arc<KeySigner> {
    Arc::new(KeySigner::new(
        SigningKey::from_pkcs8_pem(&Secret::new(KEY.to_owned())).unwrap(),
    ))
}

fn nonces() -> NonceIssuer {
    NonceIssuer::new(NonceKey::from_bytes(&[9u8; 32]).unwrap())
}

struct Harness {
    app: Router,
    handler: Arc<Handler>,
    now: Arc<AtomicI64>,
}

fn harness_with(pendings: usize, notification: bool, ttl: Option<Duration>) -> Harness {
    let handler = Arc::new(Handler::default());
    let now = Arc::new(AtomicI64::new(NOW));
    let port = Arc::new(Port(Mutex::new(vec![(); pendings].into())));
    let mut builder =
        CredentialEndpoint::builder(&metadata(ISSUER, notification), nonces(), signer(), port)
            .clock(Arc::new(TestClock(now.clone())))
            .issuance_store(Arc::new(InMemoryIssuanceStore::new()));
    if notification {
        builder = builder.notification_handler(handler.clone());
    }
    if let Some(ttl) = ttl {
        builder = builder.notification_ttl(ttl);
    }
    let endpoint = builder.build().unwrap();
    let bearer = BearerLayer::new(
        BearerConfig::new(format!("{ISSUER}/credential")).unwrap(),
        Arc::new(Tokens),
    );
    Harness {
        app: endpoint.router(bearer),
        handler,
        now,
    }
}

fn harness() -> Harness {
    harness_with(0, true, None)
}

async fn post(
    h: &Harness,
    uri: &str,
    token: &str,
    content_type: &str,
    body: Vec<u8>,
) -> Response<Body> {
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, content_type);
    if !token.is_empty() {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    h.app
        .clone()
        .oneshot(request.body(Body::from(body)).unwrap())
        .await
        .unwrap()
}

async fn post_json(h: &Harness, uri: &str, token: &str, body: &Value) -> Response<Body> {
    post(
        h,
        uri,
        token,
        "application/json",
        serde_json::to_vec(body).unwrap(),
    )
    .await
}

async fn json_body(res: Response<Body>) -> Value {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

/// A 200 of the Credential Endpoint; returns its `notification_id`.
async fn issue(h: &Harness, token: &str) -> Value {
    let res = post_json(
        h,
        "/credential",
        token,
        &json!({ "credential_configuration_id": "plain" }),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    json_body(res).await
}

async fn notify(h: &Harness, token: &str, body: &Value) -> Response<Body> {
    post_json(h, "/notification", token, body).await
}

/// The payload of an SD-JWT VC (the signature is not checked).
fn payload_of(credential: &Value) -> Value {
    use base64::Engine;
    let part = credential.as_str().unwrap().split('~').next().unwrap();
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(part.split('.').nth(1).unwrap())
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn id_of(body: &Value) -> String {
    body["notification_id"].as_str().unwrap().to_owned()
}

async fn assert_error(res: Response<Body>, error: &str) {
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(json_body(res).await, json!({ "error": error }));
}

async fn assert_204(res: Response<Body>) {
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
    assert!(
        res.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );
}

#[test]
fn f2_build_checks_the_handler() {
    let handler = || Arc::new(Handler::default());
    let build = |notification: bool, with_handler: bool| {
        let mut b = CredentialEndpoint::builder(
            &metadata(ISSUER, notification),
            nonces(),
            signer(),
            Arc::new(Port(Mutex::new(VecDeque::new()))),
        )
        .issuance_store(Arc::new(InMemoryIssuanceStore::new()));
        if with_handler {
            b = b.notification_handler(handler());
        }
        b.build().err()
    };
    assert!(matches!(
        build(true, false),
        Some(CredentialEndpointError::MissingNotificationHandler)
    ));
    assert!(matches!(
        build(false, true),
        Some(CredentialEndpointError::UnusedNotificationHandler)
    ));
    assert!(build(true, true).is_none());
    assert!(build(false, false).is_none());
}

#[tokio::test]
async fn f8_both_200s_carry_a_fresh_notification_id() {
    let h = harness_with(1, true, None);
    let first = post_json(
        &h,
        "/credential",
        "scope",
        &json!({ "credential_configuration_id": "plain" }),
    )
    .await;
    assert_eq!(first.status(), StatusCode::ACCEPTED);
    let pending = json_body(first).await;
    assert!(pending.get("notification_id").is_none());
    let res = post_json(
        &h,
        "/deferred_credential",
        "scope",
        &json!({ "transaction_id": pending["transaction_id"] }),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let deferred = json_body(res).await;
    let immediate = issue(&h, "scope").await;
    for body in [&deferred, &immediate] {
        assert_eq!(id_of(body).len(), 43);
        assert_eq!(body["credentials"].as_array().unwrap().len(), 1);
    }
    assert_ne!(id_of(&deferred), id_of(&immediate));
}

#[tokio::test]
async fn f8_no_notification_id_without_the_endpoint() {
    let h = harness_with(0, false, None);
    let body = issue(&h, "scope").await;
    assert!(body.get("notification_id").is_none());
    let res = notify(&h, "scope", &json!({})).await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn f9_every_event_reaches_the_handler_with_the_context() {
    let h = harness();
    let issued = issue(&h, "scope").await;
    // The default `IssuanceTime` moves `iat` back, while `issued_at` below stays the request time.
    let iat = payload_of(&issued["credentials"][0]["credential"])["iat"]
        .as_i64()
        .unwrap();
    assert!((NOW - 86_400..=NOW).contains(&iat));
    let id = id_of(&issued);
    for (wire, event) in [
        ("credential_accepted", NotificationEvent::CredentialAccepted),
        ("credential_failure", NotificationEvent::CredentialFailure),
        ("credential_deleted", NotificationEvent::CredentialDeleted),
    ] {
        let body = json!({
            "notification_id": id, "event": wire, "event_description": "Out of storage.",
            "unknown": 1,
        });
        assert_204(notify(&h, "scope", &body).await).await;
        let seen = h.handler.seen.lock().unwrap();
        let n = seen.last().unwrap();
        assert_eq!(n.event, event);
        assert_eq!(event.as_str(), wire);
        assert_eq!(n.event_description.as_deref(), Some("Out of storage."));
        assert_eq!(n.issued.credential_configuration_id, "plain");
        assert_eq!(n.issued.credential_identifier, None);
        assert_eq!(n.issued.client_id, "wallet");
        assert_eq!(n.issued.subject.as_deref(), Some("user-1"));
        assert_eq!(n.issued.issued_at, at(NOW));
        assert_eq!(n.issued.statuses.len(), 1);
        assert_eq!(n.issued.statuses[0], json!({ "x": 1 }).as_object().cloned());
    }
    assert!(format!("{:?}", h.handler.seen.lock().unwrap()[0]).contains("<redacted>"));
}

#[tokio::test]
async fn f9_the_same_notification_twice_and_no_description() {
    let h = harness();
    let id = id_of(&issue(&h, "scope").await);
    let body = json!({ "notification_id": id, "event": "credential_accepted" });
    assert_204(notify(&h, "scope", &body).await).await;
    assert_204(notify(&h, "scope", &body).await).await;
    let seen = h.handler.seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].event_description, None);
}

#[tokio::test]
async fn f9_a_deferred_issuance_reports_the_transaction_and_the_deferred_time() {
    let h = harness_with(1, true, None);
    let pending = json_body(
        post_json(
            &h,
            "/credential",
            "scope",
            &json!({ "credential_configuration_id": "plain" }),
        )
        .await,
    )
    .await;
    h.now.store(NOW + 60, Ordering::SeqCst);
    let res = post_json(
        &h,
        "/deferred_credential",
        "scope",
        &json!({ "transaction_id": pending["transaction_id"] }),
    )
    .await;
    let id = id_of(&json_body(res).await);
    let body = json!({ "notification_id": id, "event": "credential_deleted" });
    assert_204(notify(&h, "scope", &body).await).await;
    let seen = h.handler.seen.lock().unwrap();
    let issued = &seen[0].issued;
    assert_eq!(issued.credential_configuration_id, "plain");
    assert_eq!(issued.credential_identifier, None);
    assert_eq!(issued.client_id, "wallet");
    assert_eq!(issued.subject.as_deref(), Some("user-1"));
    assert_eq!(issued.issued_at, at(NOW + 60));
}

#[tokio::test]
async fn f10_request_errors() {
    let h = harness();
    let id = id_of(&issue(&h, "scope").await);
    let ok = |event: Value| json!({ "notification_id": id, "event": event });
    let bad = [
        ok(json!("Credential_accepted")),
        ok(json!("other")),
        ok(json!(1)),
        json!({ "notification_id": id }),
        json!({ "event": "credential_accepted" }),
        json!({ "notification_id": 1, "event": "credential_accepted" }),
        json!([]),
        json!("x"),
        json!({ "notification_id": id, "event": "credential_accepted", "event_description": "a\"b" }),
        json!({ "notification_id": id, "event": "credential_accepted", "event_description": "a\\b" }),
        json!({ "notification_id": id, "event": "credential_accepted", "event_description": "caf\u{e9}" }),
        json!({ "notification_id": id, "event": "credential_accepted", "event_description": "a\nb" }),
        json!({ "notification_id": id, "event": "credential_accepted", "event_description": 1 }),
    ];
    for body in bad {
        assert_error(
            notify(&h, "scope", &body).await,
            "invalid_notification_request",
        )
        .await;
    }
    let res = post(&h, "/notification", "scope", "text/plain", b"{}".to_vec()).await;
    assert_error(res, "invalid_notification_request").await;
    let res = post(
        &h,
        "/notification",
        "scope",
        "application/json",
        b"{".to_vec(),
    )
    .await;
    assert_error(res, "invalid_notification_request").await;
    assert!(h.handler.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn f10_id_errors() {
    let h = harness();
    let id = id_of(&issue(&h, "scope").await);
    let body = |id: &str| json!({ "notification_id": id, "event": "credential_accepted" });
    // Short, a bad character, and unknown.
    for bad in [&id[..42], &format!("{}!", &id[..42]), &"A".repeat(43)] {
        assert_error(
            notify(&h, "scope", &body(bad)).await,
            "invalid_notification_id",
        )
        .await;
    }
    // Another client or another subject.
    for token in ["client2", "sub2"] {
        assert_error(
            notify(&h, token, &body(&id)).await,
            "invalid_notification_id",
        )
        .await;
    }
    // Expired (the default is 24 hours).
    h.now.store(NOW + 24 * 3600, Ordering::SeqCst);
    assert_error(
        notify(&h, "scope", &body(&id)).await,
        "invalid_notification_id",
    )
    .await;
    assert!(h.handler.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn f10_notification_ttl_and_missing_token() {
    let h = harness_with(0, true, Some(Duration::from_secs(600)));
    let id = id_of(&issue(&h, "scope").await);
    let body = json!({ "notification_id": id, "event": "credential_accepted" });
    let res = notify(&h, "", &body).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    h.now.store(NOW + 599, Ordering::SeqCst);
    assert_204(notify(&h, "scope", &body).await).await;
    h.now.store(NOW + 600, Ordering::SeqCst);
    assert_error(notify(&h, "scope", &body).await, "invalid_notification_id").await;
}

#[tokio::test]
async fn f10_a_failing_handler_is_a_500() {
    let h = harness();
    let id = id_of(&issue(&h, "scope").await);
    h.handler.fail.store(true, Ordering::SeqCst);
    let res = notify(
        &h,
        "scope",
        &json!({ "notification_id": id, "event": "credential_accepted" }),
    )
    .await;
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
    assert!(
        res.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );
}

#[tokio::test]
async fn n3_large_body() {
    let h = harness();
    let id = id_of(&issue(&h, "scope").await);
    let mut body =
        serde_json::to_vec(&json!({ "notification_id": id, "event": "credential_accepted" }))
            .unwrap();
    body.resize(65537, b' ');
    let res = post(&h, "/notification", "scope", "application/json", body).await;
    assert_error(res, "invalid_notification_request").await;
}

/// Wraps the in-memory store; the notification methods fail when told to.
struct FlakyStore {
    inner: InMemoryIssuanceStore,
    fail_put: AtomicBool,
    fail_get: AtomicBool,
}

fn store_error() -> IssuanceStoreError {
    IssuanceStoreError("down".into())
}

impl IssuanceStore for FlakyStore {
    fn put_transaction<'a>(
        &'a self,
        id: &'a IdHash,
        record: &'a komainu_vci::PendingIssuance,
        now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<(), IssuanceStoreError>> {
        self.inner.put_transaction(id, record, now)
    }

    fn get_transaction<'a>(
        &'a self,
        id: &'a IdHash,
        now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<Option<komainu_vci::PendingIssuance>, IssuanceStoreError>> {
        self.inner.get_transaction(id, now)
    }

    fn take_transaction<'a>(
        &'a self,
        id: &'a IdHash,
        now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<Option<komainu_vci::PendingIssuance>, IssuanceStoreError>> {
        self.inner.take_transaction(id, now)
    }

    fn put_notification<'a>(
        &'a self,
        id: &'a IdHash,
        record: &'a IssuedCredentials,
        now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<(), IssuanceStoreError>> {
        if self.fail_put.load(Ordering::SeqCst) {
            return Box::pin(async { Err(store_error()) });
        }
        self.inner.put_notification(id, record, now)
    }

    fn get_notification<'a>(
        &'a self,
        id: &'a IdHash,
        now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<Option<IssuedCredentials>, IssuanceStoreError>> {
        if self.fail_get.load(Ordering::SeqCst) {
            return Box::pin(async { Err(store_error()) });
        }
        self.inner.get_notification(id, now)
    }
}

#[tokio::test]
async fn a_failing_store_is_a_500() {
    let store = Arc::new(FlakyStore {
        inner: InMemoryIssuanceStore::new(),
        fail_put: AtomicBool::new(false),
        fail_get: AtomicBool::new(false),
    });
    let handler = Arc::new(Handler::default());
    let endpoint = CredentialEndpoint::builder(
        &metadata(ISSUER, true),
        nonces(),
        signer(),
        Arc::new(Port(Mutex::new(VecDeque::new()))),
    )
    .clock(Arc::new(TestClock(Arc::new(AtomicI64::new(NOW)))))
    .issuance_store(store.clone())
    .notification_handler(handler.clone())
    .build()
    .unwrap();
    let bearer = BearerLayer::new(
        BearerConfig::new(format!("{ISSUER}/credential")).unwrap(),
        Arc::new(Tokens),
    );
    let h = Harness {
        app: endpoint.router(bearer),
        handler,
        now: Arc::new(AtomicI64::new(NOW)),
    };
    let id = id_of(&issue(&h, "scope").await);

    // (a) The read of the record fails.
    store.fail_get.store(true, Ordering::SeqCst);
    let res = notify(
        &h,
        "scope",
        &json!({ "notification_id": id, "event": "credential_accepted" }),
    )
    .await;
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
    assert!(
        res.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );
    assert!(h.handler.seen.lock().unwrap().is_empty());

    // (b) The save of the record fails before the 200: no Credential is returned.
    store.fail_put.store(true, Ordering::SeqCst);
    let res = post_json(
        &h,
        "/credential",
        "scope",
        &json!({ "credential_configuration_id": "plain" }),
    )
    .await;
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
    assert!(
        res.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );
}
