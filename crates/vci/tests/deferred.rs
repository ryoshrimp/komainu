#![cfg(feature = "credential-endpoint")]
//! The 202 of the Credential Endpoint and the Deferred Credential Endpoint
//! (design deferred-credential.md section 7).

use std::collections::{BTreeSet, VecDeque};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, Response, StatusCode, header};
use http_body_util::BodyExt;
use komainu_jose::jws::{self, SignOptions};
use komainu_jose::{Secret, SigningKey, VerifyingKey};
use komainu_resource_server::{BearerConfig, BearerToken, TokenVerifier, VerifyError};
use komainu_vci::{
    BearerLayer, BoxFuture, Clock, CredentialConfiguration, CredentialData, CredentialDataError,
    CredentialDataRequest, CredentialDataSource, CredentialEndpoint, CredentialEndpointError,
    CredentialIssuance, CredentialIssuerMetadata, CredentialSigningAlg, IdHash,
    InMemoryIssuanceStore, IssuanceStore, IssuanceStoreError, IssuedCredentials, KeySigner,
    NonceIssuer, NonceKey, Pending, PendingIssuance, VerifiedToken,
};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tower::ServiceExt;

const ISSUER: &str = "https://issuer.example";
const NOW: i64 = 1_800_000_000;
const KEY: &str = include_str!("fixtures/es256.pem");

fn hash_of(id: &str) -> IdHash {
    IdHash::from_bytes(<sha2::Sha256 as sha2::Digest>::digest(id.as_bytes()).into())
}

fn at(secs: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(secs).unwrap()
}

#[derive(Clone)]
struct TestClock(Arc<AtomicI64>);

impl Clock for TestClock {
    fn now(&self) -> OffsetDateTime {
        at(self.0.load(Ordering::SeqCst))
    }
}

fn nonces() -> NonceIssuer {
    NonceIssuer::new(NonceKey::from_bytes(&[9u8; 32]).unwrap())
}

fn details(identifiers: &[&str]) -> Vec<serde_json::Map<String, Value>> {
    vec![
        json!({
            "type": "openid_credential",
            "credential_configuration_id": "pid",
            "credential_identifiers": identifiers,
        })
        .as_object()
        .unwrap()
        .clone(),
    ]
}

struct Tokens;

impl TokenVerifier for Tokens {
    fn verify<'a>(
        &'a self,
        token: &'a BearerToken,
    ) -> BoxFuture<'a, Result<Option<VerifiedToken>, VerifyError>> {
        Box::pin(async move {
            let new = |client: &str, sub: &str, s: &[&str]| {
                VerifiedToken::new(
                    client,
                    s.iter().map(|s| (*s).to_owned()).collect::<BTreeSet<_>>(),
                    vec![format!("{ISSUER}/credential")],
                    at(NOW + 100_000),
                )
                .with_subject(sub)
            };
            Ok(match token.as_str() {
                "scope" => Some(new("wallet", "user-1", &["pid", "plain"])),
                "client2" => Some(new("wallet2", "user-1", &["pid", "plain"])),
                "sub2" => Some(new("wallet", "user-2", &["pid", "plain"])),
                "noscope" => Some(new("wallet", "user-1", &["other"])),
                "details" => Some(
                    new("wallet", "user-1", &[]).with_authorization_details(details(&["id-1"])),
                ),
                "details9" => Some(
                    new("wallet", "user-1", &[]).with_authorization_details(details(&["id-9"])),
                ),
                _ => None,
            })
        })
    }
}

#[derive(Clone)]
enum Step {
    Ready,
    Pending(Duration, Option<&'static str>),
    Denied,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Call {
    configuration: String,
    identifier: Option<String>,
    deferred: bool,
    reference: Option<String>,
    client_id: String,
}

/// Answers the queued steps in order, then `Ready`.
struct Port {
    script: Mutex<VecDeque<Step>>,
    calls: Mutex<Vec<Call>>,
    barrier: Option<Arc<tokio::sync::Barrier>>,
    status: bool,
}

impl Port {
    fn new(steps: Vec<Step>) -> Arc<Self> {
        Arc::new(Self {
            script: Mutex::new(steps.into()),
            calls: Mutex::new(Vec::new()),
            barrier: None,
            status: false,
        })
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }
}

impl CredentialDataSource for Port {
    fn credential_data<'a>(
        &'a self,
        request: &'a CredentialDataRequest<'a>,
    ) -> BoxFuture<'a, Result<CredentialIssuance, CredentialDataError>> {
        Box::pin(async move {
            self.calls.lock().unwrap().push(Call {
                configuration: request.credential_configuration_id.to_owned(),
                identifier: request.credential_identifier.map(str::to_owned),
                deferred: request.deferred,
                reference: request.reference.map(str::to_owned),
                client_id: request.token.client_id.clone(),
            });
            if let Some(barrier) = &self.barrier {
                barrier.wait().await;
            }
            let step = self
                .script
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Step::Ready);
            match step {
                Step::Ready => {
                    let mut data = CredentialData::new(
                        json!({ "given_name": "Alice" })
                            .as_object()
                            .unwrap()
                            .clone(),
                    );
                    if self.status {
                        data = data.status(json!({ "x": 1 }).as_object().unwrap().clone());
                    }
                    Ok(data.into())
                }
                Step::Pending(interval, reference) => {
                    let mut pending = Pending::new(interval);
                    if let Some(r) = reference {
                        pending = pending.reference(r);
                    }
                    Ok(pending.into())
                }
                Step::Denied => Err(CredentialDataError::Denied),
                Step::Unavailable => Err(CredentialDataError::Unavailable("down".into())),
            }
        })
    }
}

/// Wraps `InMemoryIssuanceStore` and counts the calls of each method.
#[derive(Default)]
struct CountingStore {
    inner: InMemoryIssuanceStore,
    put: AtomicUsize,
    get: AtomicUsize,
    take: AtomicUsize,
}

impl CountingStore {
    fn counts(&self) -> (usize, usize, usize) {
        (
            self.put.load(Ordering::SeqCst),
            self.get.load(Ordering::SeqCst),
            self.take.load(Ordering::SeqCst),
        )
    }
}

impl IssuanceStore for CountingStore {
    fn put_transaction<'a>(
        &'a self,
        id: &'a IdHash,
        record: &'a PendingIssuance,
        now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<(), IssuanceStoreError>> {
        self.put.fetch_add(1, Ordering::SeqCst);
        self.inner.put_transaction(id, record, now)
    }

    fn get_transaction<'a>(
        &'a self,
        id: &'a IdHash,
        now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<Option<PendingIssuance>, IssuanceStoreError>> {
        self.get.fetch_add(1, Ordering::SeqCst);
        self.inner.get_transaction(id, now)
    }

    fn take_transaction<'a>(
        &'a self,
        id: &'a IdHash,
        now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<Option<PendingIssuance>, IssuanceStoreError>> {
        self.take.fetch_add(1, Ordering::SeqCst);
        self.inner.take_transaction(id, now)
    }

    fn put_notification<'a>(
        &'a self,
        id: &'a IdHash,
        record: &'a IssuedCredentials,
        now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<(), IssuanceStoreError>> {
        self.inner.put_notification(id, record, now)
    }

    fn get_notification<'a>(
        &'a self,
        id: &'a IdHash,
        now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<Option<IssuedCredentials>, IssuanceStoreError>> {
        self.inner.get_notification(id, now)
    }
}

fn metadata(issuer: &str, deferred: bool) -> CredentialIssuerMetadata {
    let mut builder = CredentialIssuerMetadata::builder(issuer)
        .credential_configuration(
            "pid",
            CredentialConfiguration::sd_jwt_vc("https://issuer.example/pid")
                .scope("pid")
                .credential_signing_algs([CredentialSigningAlg::jose("ES256")])
                .key_binding(["ES256"]),
        )
        .credential_configuration(
            "plain",
            CredentialConfiguration::sd_jwt_vc("https://issuer.example/plain").scope("plain"),
        )
        .batch_size(3);
    if deferred {
        builder = builder.deferred_credential_endpoint();
    }
    builder.build().unwrap()
}

struct Harness {
    app: Router,
    port: Arc<Port>,
    store: Arc<CountingStore>,
    now: Arc<AtomicI64>,
}

fn harness_with(port: Arc<Port>, deferred: bool) -> Harness {
    let store = Arc::new(CountingStore::default());
    let now = Arc::new(AtomicI64::new(NOW));
    let meta = metadata(ISSUER, deferred);
    let mut builder = CredentialEndpoint::builder(
        &meta,
        nonces(),
        Arc::new(KeySigner::new(
            SigningKey::from_pkcs8_pem(&Secret::new(KEY.to_owned())).unwrap(),
        )),
        port.clone(),
    )
    .clock(Arc::new(TestClock(now.clone())))
    .transaction_ttl(Duration::from_secs(600));
    if deferred {
        builder = builder.issuance_store(store.clone());
    }
    let endpoint = builder.build().unwrap();
    let bearer = BearerLayer::new(
        BearerConfig::new(format!("{ISSUER}/credential")).unwrap(),
        Arc::new(Tokens),
    );
    Harness {
        app: endpoint.router(bearer),
        port,
        store,
        now,
    }
}

fn harness(steps: Vec<Step>) -> Harness {
    harness_with(Port::new(steps), true)
}

fn holder() -> SigningKey {
    SigningKey::generate_es256().unwrap()
}

fn proof(key: &SigningKey) -> String {
    let claims = json!({ "aud": ISSUER, "iat": NOW, "iss": "wallet", "nonce": nonces().issue(at(NOW)).unwrap() });
    let options = SignOptions::new().typ("openid4vci-proof+jwt").embed_jwk();
    jws::sign(&serde_json::to_vec(&claims).unwrap(), key, &options).unwrap()
}

async fn post(
    h: &Harness,
    uri: &str,
    token: &str,
    content_type: &str,
    body: Vec<u8>,
) -> Response<Body> {
    let request = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(body))
        .unwrap();
    h.app.clone().oneshot(request).await.unwrap()
}

async fn issue(h: &Harness, token: &str, body: &Value) -> Response<Body> {
    post(
        h,
        "/credential",
        token,
        "application/json",
        serde_json::to_vec(body).unwrap(),
    )
    .await
}

async fn defer(h: &Harness, token: &str, id: &str) -> Response<Body> {
    post(
        h,
        "/deferred_credential",
        token,
        "application/json",
        serde_json::to_vec(&json!({ "transaction_id": id })).unwrap(),
    )
    .await
}

async fn json_body(res: Response<Body>) -> Value {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

async fn assert_error(res: Response<Body>, error: &str) {
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(json_body(res).await, json!({ "error": error }));
}

async fn assert_500(res: Response<Body>) {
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

fn pid_body(keys: &[&SigningKey]) -> Value {
    let proofs: Vec<String> = keys.iter().map(|k| proof(k)).collect();
    json!({ "credential_configuration_id": "pid", "proofs": { "jwt": proofs } })
}

/// Starts a transaction and returns its id.
async fn start(h: &Harness, token: &str, body: &Value) -> String {
    let res = issue(h, token, body).await;
    assert_eq!(res.status(), StatusCode::ACCEPTED);
    json_body(res).await["transaction_id"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn thumbprints_of(res: &Value) -> Vec<String> {
    res["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            let jwt = c["credential"].as_str().unwrap().split('~').next().unwrap();
            let payload = jwt.split('.').nth(1).unwrap();
            use base64::Engine;
            let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(payload)
                .unwrap();
            let payload: Value = serde_json::from_slice(&bytes).unwrap();
            let key = VerifyingKey::from_jwk(&payload["cnf"]["jwk"].to_string()).unwrap();
            key.jwk_thumbprint().to_string()
        })
        .collect()
}

#[tokio::test]
async fn f3_pending_answers_202() {
    let h = harness(vec![
        Step::Pending(Duration::from_millis(1500), None),
        Step::Pending(Duration::ZERO, None),
    ]);
    let res = issue(&h, "scope", &pid_body(&[&holder()])).await;
    assert_eq!(res.status(), StatusCode::ACCEPTED);
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        res.headers()[header::CONTENT_TYPE],
        "application/json;charset=UTF-8"
    );
    let body = json_body(res).await;
    assert_eq!(body["transaction_id"].as_str().unwrap().len(), 43);
    assert_eq!(body["interval"], 2);
    assert!(body.get("credentials").is_none());
    assert_eq!(h.store.counts(), (1, 0, 0));

    let body = json_body(issue(&h, "scope", &pid_body(&[&holder()])).await).await;
    assert_eq!(body["interval"], 1);
}

#[tokio::test]
async fn f3_pending_without_deferred_or_with_long_reference_is_500() {
    let h = harness_with(
        Port::new(vec![Step::Pending(Duration::from_secs(1), None)]),
        false,
    );
    assert_500(issue(&h, "scope", &pid_body(&[&holder()])).await).await;

    let long: &'static str = Box::leak("r".repeat(1025).into_boxed_str());
    let h = harness(vec![Step::Pending(Duration::from_secs(1), Some(long))]);
    assert_500(issue(&h, "scope", &pid_body(&[&holder()])).await).await;
    assert_eq!(h.store.counts(), (0, 0, 0));

    let ok: &'static str = Box::leak("r".repeat(1024).into_boxed_str());
    let h = harness(vec![Step::Pending(Duration::from_secs(1), Some(ok))]);
    assert_eq!(
        issue(&h, "scope", &pid_body(&[&holder()])).await.status(),
        StatusCode::ACCEPTED
    );
}

#[tokio::test]
async fn f4_batch_pending_then_ready_keeps_the_keys() {
    let h = harness(vec![Step::Pending(Duration::from_secs(1), Some("job-7"))]);
    let keys = [holder(), holder()];
    let id = start(&h, "scope", &pid_body(&[&keys[0], &keys[1]])).await;
    let res = defer(&h, "scope", &id).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
    let body = json_body(res).await;
    let expected: Vec<String> = keys
        .iter()
        .map(|k| k.verifying_key().jwk_thumbprint().to_string())
        .collect();
    assert_eq!(thumbprints_of(&body), expected);
    let calls = h.port.calls();
    assert_eq!(calls.len(), 2);
    assert!(!calls[0].deferred && calls[0].reference.is_none());
    assert!(calls[1].deferred);
    assert_eq!(calls[1].reference.as_deref(), Some("job-7"));
    assert_eq!(h.store.counts(), (1, 1, 1));
}

#[tokio::test]
async fn f4_without_key_binding() {
    let h = harness(vec![Step::Pending(Duration::from_secs(1), None)]);
    let id = start(
        &h,
        "scope",
        &json!({ "credential_configuration_id": "plain" }),
    )
    .await;
    let res = defer(&h, "scope", &id).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        json_body(res).await["credentials"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn f5_still_pending_keeps_the_transaction() {
    let h = harness(vec![
        Step::Pending(Duration::from_secs(1), None),
        Step::Pending(Duration::from_secs(5), None),
    ]);
    let id = start(&h, "scope", &pid_body(&[&holder()])).await;
    let res = defer(&h, "scope", &id).await;
    assert_eq!(res.status(), StatusCode::ACCEPTED);
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        json_body(res).await,
        json!({ "transaction_id": id, "interval": 5 })
    );
    assert_eq!(defer(&h, "scope", &id).await.status(), StatusCode::OK);
}

#[tokio::test]
async fn f6_a_transaction_is_used_once() {
    let h = harness(vec![Step::Pending(Duration::from_secs(1), None)]);
    let id = start(&h, "scope", &pid_body(&[&holder()])).await;
    assert_eq!(defer(&h, "scope", &id).await.status(), StatusCode::OK);
    assert_error(defer(&h, "scope", &id).await, "invalid_transaction_id").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn f6_concurrent_requests_issue_once() {
    // Both requests reach the port before either takes the transaction.
    let port = Arc::new(Port {
        script: Mutex::new(VecDeque::new()),
        calls: Mutex::new(Vec::new()),
        barrier: Some(Arc::new(tokio::sync::Barrier::new(2))),
        status: false,
    });
    let h = harness_with(port, true);
    let id = "A".repeat(43);
    h.store
        .put_transaction(
            &hash_of(&id),
            &PendingIssuance::new(
                "pid".to_owned(),
                None,
                "wallet".to_owned(),
                Some("user-1".to_owned()),
                vec![holder().verifying_key().to_jwk()],
                None,
                at(NOW + 600),
            ),
            at(NOW),
        )
        .await
        .unwrap();
    let (a, b) = tokio::join!(defer(&h, "scope", &id), defer(&h, "scope", &id));
    let (win, lose) = if a.status() == StatusCode::OK {
        (a, b)
    } else {
        (b, a)
    };
    assert_eq!(win.status(), StatusCode::OK);
    assert_error(lose, "invalid_transaction_id").await;
}

#[tokio::test]
async fn f7_other_client_subject_or_expired_transaction() {
    let pending = || Step::Pending(Duration::from_secs(1), None);
    let h = harness(vec![pending(), pending()]);
    let id = start(&h, "scope", &pid_body(&[&holder()])).await;
    assert_error(defer(&h, "client2", &id).await, "invalid_transaction_id").await;
    assert_error(defer(&h, "sub2", &id).await, "invalid_transaction_id").await;
    // Still there for its owner (still pending), until it expires.
    assert_eq!(defer(&h, "scope", &id).await.status(), StatusCode::ACCEPTED);
    h.now.store(NOW + 600, Ordering::SeqCst);
    assert_error(defer(&h, "scope", &id).await, "invalid_transaction_id").await;
}

#[tokio::test]
async fn f7_authorization_is_checked_again() {
    let h = harness(vec![Step::Pending(Duration::from_secs(1), None)]);
    let id = start(&h, "scope", &pid_body(&[&holder()])).await;
    let res = defer(&h, "noscope", &id).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(
        res.headers()[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .contains("insufficient_scope")
    );
    // The same client and subject, with the scope back.
    assert_eq!(defer(&h, "scope", &id).await.status(), StatusCode::OK);

    let h = harness(vec![Step::Pending(Duration::from_secs(1), None)]);
    let body = json!({
        "credential_identifier": "id-1",
        "proofs": { "jwt": [proof(&holder())] },
    });
    let id = start(&h, "details", &body).await;
    assert_eq!(
        defer(&h, "details9", &id).await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(defer(&h, "details", &id).await.status(), StatusCode::OK);
    assert_eq!(h.port.calls()[1].identifier.as_deref(), Some("id-1"));
}

#[tokio::test]
async fn f7_denied_removes_the_transaction() {
    let h = harness(vec![
        Step::Pending(Duration::from_secs(1), None),
        Step::Denied,
    ]);
    let id = start(&h, "scope", &pid_body(&[&holder()])).await;
    assert_error(defer(&h, "scope", &id).await, "credential_request_denied").await;
    assert_error(defer(&h, "scope", &id).await, "invalid_transaction_id").await;
}

#[tokio::test]
async fn f7_unavailable_keeps_the_transaction() {
    let h = harness(vec![
        Step::Pending(Duration::from_secs(1), None),
        Step::Unavailable,
    ]);
    let id = start(&h, "scope", &pid_body(&[&holder()])).await;
    assert_500(defer(&h, "scope", &id).await).await;
    assert_eq!(defer(&h, "scope", &id).await.status(), StatusCode::OK);
}

#[tokio::test]
async fn f7_malformed_requests() {
    let h = harness(vec![]);
    let json_ct = "application/json";
    let bodies: [(&str, Vec<u8>, &str); 6] = [
        (
            "text/plain",
            br#"{"transaction_id":"x"}"#.to_vec(),
            "invalid_credential_request",
        ),
        (json_ct, b"[]".to_vec(), "invalid_credential_request"),
        (json_ct, b"{}".to_vec(), "invalid_credential_request"),
        (
            json_ct,
            br#"{"transaction_id":1}"#.to_vec(),
            "invalid_credential_request",
        ),
        (
            json_ct,
            br#"{"transaction_id":"x","credential_response_encryption":{}}"#.to_vec(),
            "invalid_encryption_parameters",
        ),
        (
            json_ct,
            br#"{"transaction_id":"short"}"#.to_vec(),
            "invalid_transaction_id",
        ),
    ];
    for (ct, body, error) in bodies {
        assert_error(
            post(&h, "/deferred_credential", "scope", ct, body).await,
            error,
        )
        .await;
    }
    // 42 characters: neither the port nor the store is called.
    assert_error(
        defer(&h, "scope", &"A".repeat(42)).await,
        "invalid_transaction_id",
    )
    .await;
    assert_error(
        defer(&h, "scope", &"A".repeat(44)).await,
        "invalid_transaction_id",
    )
    .await;
    assert_error(
        defer(&h, "scope", &format!("{}!", "A".repeat(42))).await,
        "invalid_transaction_id",
    )
    .await;
    assert!(h.port.calls().is_empty());
    assert_eq!(h.store.counts(), (0, 0, 0));
    // Unknown members are ignored.
    let res = post(
        &h,
        "/deferred_credential",
        "scope",
        json_ct,
        serde_json::to_vec(&json!({ "transaction_id": "A".repeat(43), "extra": 1 })).unwrap(),
    )
    .await;
    assert_error(res, "invalid_transaction_id").await;
    // No token.
    let request = Request::builder()
        .method(Method::POST)
        .uri("/deferred_credential")
        .header(header::CONTENT_TYPE, json_ct)
        .body(Body::from("{}"))
        .unwrap();
    let res = h.app.clone().oneshot(request).await.unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn n3_large_body() {
    let h = harness(vec![]);
    let mut body = br#"{"transaction_id":"x","pad":""#.to_vec();
    body.resize(65_537, b'a');
    assert_error(
        post(
            &h,
            "/deferred_credential",
            "scope",
            "application/json",
            body,
        )
        .await,
        "invalid_credential_request",
    )
    .await;
}

#[tokio::test]
async fn f7_binding_change_is_denied_without_removing() {
    let h = harness(vec![]);
    let id = "B".repeat(43);
    let put = |config: &str, keys: Vec<String>| {
        PendingIssuance::new(
            config.to_owned(),
            None,
            "wallet".to_owned(),
            Some("user-1".to_owned()),
            keys,
            None,
            at(NOW + 600),
        )
    };
    // "plain" has no key binding but the record has keys.
    let record = put("plain", vec![holder().verifying_key().to_jwk()]);
    h.store
        .put_transaction(&hash_of(&id), &record, at(NOW))
        .await
        .unwrap();
    assert_error(defer(&h, "scope", &id).await, "credential_request_denied").await;
    assert!(
        h.store
            .get_transaction(&hash_of(&id), at(NOW))
            .await
            .unwrap()
            .is_some()
    );
    // "pid" needs keys but the record has none.
    let id = "C".repeat(43);
    h.store
        .put_transaction(&hash_of(&id), &put("pid", vec![]), at(NOW))
        .await
        .unwrap();
    assert_error(defer(&h, "scope", &id).await, "credential_request_denied").await;
    assert!(
        h.store
            .get_transaction(&hash_of(&id), at(NOW))
            .await
            .unwrap()
            .is_some()
    );
    // A configuration the endpoint no longer has.
    let id = "D".repeat(43);
    h.store
        .put_transaction(&hash_of(&id), &put("gone", vec![]), at(NOW))
        .await
        .unwrap();
    assert_error(defer(&h, "scope", &id).await, "credential_request_denied").await;
    assert!(
        h.store
            .get_transaction(&hash_of(&id), at(NOW))
            .await
            .unwrap()
            .is_some()
    );
    assert!(h.port.calls().is_empty());
}

#[tokio::test]
async fn deferred_with_a_path_in_the_issuer() {
    let issuer = "https://issuer.example/tenant";
    let meta = metadata(issuer, true);
    let store = Arc::new(InMemoryIssuanceStore::new());
    let endpoint = CredentialEndpoint::builder(
        &meta,
        nonces(),
        Arc::new(KeySigner::new(
            SigningKey::from_pkcs8_pem(&Secret::new(KEY.to_owned())).unwrap(),
        )),
        Port::new(vec![]),
    )
    .issuance_store(store)
    .build()
    .unwrap();
    let bearer = BearerLayer::new(
        BearerConfig::new(format!("{ISSUER}/credential")).unwrap(),
        Arc::new(Tokens),
    );
    let app = endpoint.router(bearer);
    let request = Request::builder()
        .method(Method::POST)
        .uri("/tenant/deferred_credential")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, "Bearer scope")
        .body(Body::from(r#"{"transaction_id":"short"}"#))
        .unwrap();
    let res = app.oneshot(request).await.unwrap();
    assert_error(res, "invalid_transaction_id").await;
}

#[tokio::test]
async fn n2_all_answers_are_no_store() {
    let h = harness(vec![
        Step::Pending(Duration::from_secs(1), None),
        Step::Unavailable,
    ]);
    let res = issue(&h, "scope", &pid_body(&[&holder()])).await;
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
    let id = json_body(res).await["transaction_id"]
        .as_str()
        .unwrap()
        .to_owned();
    for token in ["noscope", "client2", "scope"] {
        let res = defer(&h, token, &id).await;
        assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store", "{token}");
    }
}

#[tokio::test]
async fn build_checks_the_store() {
    let port = Port::new(vec![]);
    let signer = || {
        Arc::new(KeySigner::new(
            SigningKey::from_pkcs8_pem(&Secret::new(KEY.to_owned())).unwrap(),
        ))
    };
    let store = || Arc::new(InMemoryIssuanceStore::new());
    let build = |meta: &CredentialIssuerMetadata, with_store: bool| {
        let mut b = CredentialEndpoint::builder(meta, nonces(), signer(), port.clone());
        if with_store {
            b = b.issuance_store(store());
        }
        b.build().err()
    };
    assert!(matches!(
        build(&metadata(ISSUER, true), false),
        Some(CredentialEndpointError::MissingIssuanceStore)
    ));
    assert!(matches!(
        build(&metadata(ISSUER, false), true),
        Some(CredentialEndpointError::UnusedIssuanceStore)
    ));
    assert!(build(&metadata(ISSUER, true), true).is_none());
    assert!(build(&metadata(ISSUER, false), false).is_none());
    // The Notification Endpoint alone also needs a store.
    let meta = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration(
            "plain",
            CredentialConfiguration::sd_jwt_vc("https://issuer.example/plain").scope("plain"),
        )
        .notification_endpoint()
        .build()
        .unwrap();
    assert!(matches!(
        build(&meta, false),
        Some(CredentialEndpointError::MissingIssuanceStore)
    ));
    // With the store it still needs the handler (checked in tests/notification.rs).
    assert!(matches!(
        build(&meta, true),
        Some(CredentialEndpointError::MissingNotificationHandler)
    ));
}

#[tokio::test]
async fn issuance_time_f9_deferred_times_follow_the_deferred_request() {
    let h = harness(vec![Step::Pending(Duration::from_secs(1), None)]);
    let keys = [holder(), holder(), holder()];
    let id = start(&h, "scope", &pid_body(&[&keys[0], &keys[1], &keys[2]])).await;
    h.now.store(NOW + 60, Ordering::SeqCst);
    let res = defer(&h, "scope", &id).await;
    assert_eq!(res.status(), StatusCode::OK);
    let body = json_body(res).await;
    let iats: Vec<i64> = body["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            use base64::Engine;
            let jwt = c["credential"].as_str().unwrap().split('~').next().unwrap();
            let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(jwt.split('.').nth(1).unwrap())
                .unwrap();
            let payload: Value = serde_json::from_slice(&bytes).unwrap();
            payload["iat"].as_i64().unwrap()
        })
        .collect();
    assert_eq!(iats.len(), 3);
    assert!(
        iats.iter()
            .all(|iat| (NOW + 60 - 86_400..=NOW + 60).contains(iat))
    );
}
