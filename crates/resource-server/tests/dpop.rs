//! Tests of the DPoP mode of `BearerLayer` (RFC 9449 §7).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, Response, StatusCode, header};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use http_body_util::BodyExt;
use komainu_jose::SigningKey;
use komainu_resource_server::{
    AuthScheme, Authenticated, BearerConfig, BearerLayer, BearerRejection, BearerToken, BoxFuture,
    Challenge, Confirmation, DpopConfig, DpopConfigError, DpopMode, DpopReplayCache,
    InMemoryDpopReplayCache, ProtectedResourceMetadata, TokenVerifier, VerifiedToken, VerifyError,
};
use p256::ecdsa::signature::Signer;
use serde_json::{Value, json};
use time::OffsetDateTime;
use tower::ServiceExt;
use url::Url;

const RESOURCE: &str = "https://api.example";
const WK: &str = "https://api.example/.well-known/oauth-protected-resource";
const OTHER_JKT: &str = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";

// ---- a proof key ----

struct Key {
    key: p256::ecdsa::SigningKey,
    jwk: Value,
    jkt: String,
}

impl Key {
    fn new() -> Self {
        use p256::pkcs8::DecodePrivateKey;
        let jose_key = SigningKey::generate_es256().unwrap();
        let pem = jose_key.to_pkcs8_pem().unwrap();
        Self {
            key: p256::ecdsa::SigningKey::from_pkcs8_pem(pem.expose_secret_ref()).unwrap(),
            jwk: serde_json::from_str(&jose_key.verifying_key().to_jwk()).unwrap(),
            jkt: jose_key.verifying_key().jwk_thumbprint().to_string(),
        }
    }

    fn sign(&self, claims: &Value) -> String {
        let header = json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": self.jwk});
        let input = format!(
            "{}.{}",
            B64.encode(header.to_string()),
            B64.encode(claims.to_string())
        );
        let sig: p256::ecdsa::Signature = self.key.sign(input.as_bytes());
        format!("{input}.{}", B64.encode(sig.to_bytes()))
    }

    fn proof_at(&self, htm: &str, htu: &str, token: &str, jti: &str, iat: i64) -> String {
        self.sign(&json!({
            "jti": jti, "htm": htm, "htu": htu, "iat": iat, "ath": ath(token),
        }))
    }

    fn proof(&self, htm: &str, htu: &str, token: &str, jti: &str) -> String {
        self.proof_at(htm, htu, token, jti, now())
    }

    fn get_with_nonce(&self, token: &str, jti: &str, nonce: &str) -> String {
        self.sign(&json!({
            "jti": jti, "htm": "GET", "htu": format!("{RESOURCE}/items"), "iat": now(),
            "ath": ath(token), "nonce": nonce,
        }))
    }

    /// A proof for `GET /items` with the token `token`.
    fn get(&self, token: &str, jti: &str) -> String {
        self.proof("GET", &format!("{RESOURCE}/items"), token, jti)
    }
}

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

fn ath(token: &str) -> String {
    komainu_jose::dpop::access_token_hash(token)
}

// ---- a verifier ----

/// `dpop`: bound to `jkt`. `nocnf`: no `cnf`. `other`: bound to another key. `x5t`: a certificate
/// binding. `bearer`: no `cnf` (same as `nocnf`). `aud`: bound to `jkt`, wrong audience.
/// `boom`: fails.
struct Fake {
    jkt: String,
    calls: AtomicUsize,
    /// Milliseconds to wait before answering.
    delay_ms: AtomicUsize,
}

impl Fake {
    fn new(jkt: &str) -> Arc<Self> {
        Arc::new(Self {
            jkt: jkt.to_owned(),
            calls: AtomicUsize::new(0),
            delay_ms: AtomicUsize::new(0),
        })
    }
}

impl TokenVerifier for Fake {
    fn verify<'a>(
        &'a self,
        token: &'a BearerToken,
    ) -> BoxFuture<'a, Result<Option<VerifiedToken>, VerifyError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            let delay = self.delay_ms.load(Ordering::SeqCst) as u64;
            if delay > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
            }
            let name = token.as_str();
            let audience = if name == "aud" {
                "https://other.example"
            } else {
                RESOURCE
            };
            let token = VerifiedToken::new(
                "client",
                BTreeSet::from(["read".to_owned()]),
                vec![audience.to_owned()],
                OffsetDateTime::now_utc(),
            );
            match name {
                "dpop" | "aud" => Ok(Some(
                    token.with_confirmation(Confirmation::Jkt(self.jkt.clone())),
                )),
                "other" => Ok(Some(
                    token.with_confirmation(Confirmation::Jkt(OTHER_JKT.to_owned())),
                )),
                "x5t" => Ok(Some(
                    token.with_confirmation(Confirmation::X5tS256(OTHER_JKT.to_owned())),
                )),
                "unsupported" => Ok(Some(token.with_confirmation(Confirmation::Unsupported))),
                "nocnf" | "bearer" => Ok(Some(token)),
                "boom" => Err(VerifyError::new("store down")),
                _ => Ok(None),
            }
        })
    }
}

/// Counts the calls and answers `Ok(true)` (or fails).
struct Recorder {
    inner: InMemoryDpopReplayCache,
    calls: AtomicUsize,
    last_expiry: std::sync::Mutex<Option<OffsetDateTime>>,
}

impl Recorder {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: InMemoryDpopReplayCache::new(),
            calls: AtomicUsize::new(0),
            last_expiry: std::sync::Mutex::new(None),
        })
    }

    fn last_expiry(&self) -> Option<OffsetDateTime> {
        *self.last_expiry.lock().unwrap()
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl DpopReplayCache for Recorder {
    fn check_and_record<'a>(
        &'a self,
        jkt: &'a str,
        jti: &'a str,
        expires_at: OffsetDateTime,
    ) -> BoxFuture<'a, Result<bool, Box<dyn std::error::Error + Send + Sync>>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        *self.last_expiry.lock().unwrap() = Some(expires_at);
        self.inner.check_and_record(jkt, jti, expires_at)
    }
}

struct Broken;

impl DpopReplayCache for Broken {
    fn check_and_record<'a>(
        &'a self,
        _jkt: &'a str,
        _jti: &'a str,
        _expires_at: OffsetDateTime,
    ) -> BoxFuture<'a, Result<bool, Box<dyn std::error::Error + Send + Sync>>> {
        Box::pin(async { Err("down".into()) })
    }
}

// ---- helpers ----

fn dpop_config(mode: DpopMode, cache: Arc<dyn DpopReplayCache>) -> DpopConfig {
    DpopConfig::new(mode, Url::parse(RESOURCE).unwrap(), cache).unwrap()
}

fn config(mode: DpopMode, cache: Arc<dyn DpopReplayCache>) -> BearerConfig {
    BearerConfig::new(RESOURCE)
        .unwrap()
        .with_dpop(dpop_config(mode, cache))
}

fn router(config: BearerConfig, verifier: Arc<Fake>) -> Router {
    Router::new()
        .route("/items", get(items).post(items))
        .route("/admin", get(admin))
        .route("/form", post(items))
        .route_layer(BearerLayer::new(config, verifier))
}

async fn items(auth: Authenticated) -> Result<String, BearerRejection> {
    auth.require_scopes(&["read"])?;
    Ok(format!("{:?}", auth.scheme()))
}

async fn admin(auth: Authenticated) -> Result<String, BearerRejection> {
    auth.require_scopes(&["admin"])?;
    Ok("ok".to_owned())
}

struct Setup {
    key: Key,
    verifier: Arc<Fake>,
    cache: Arc<Recorder>,
    app: Router,
}

fn setup(mode: DpopMode) -> Setup {
    let key = Key::new();
    let verifier = Fake::new(&key.jkt);
    let cache = Recorder::new();
    let app = router(config(mode, cache.clone()), verifier.clone());
    Setup {
        key,
        verifier,
        cache,
        app,
    }
}

fn request(uri: &str, authorization: Option<&str>, proofs: &[&str]) -> Request<Body> {
    let mut b = Request::builder().uri(uri);
    if let Some(a) = authorization {
        b = b.header(header::AUTHORIZATION, a);
    }
    for proof in proofs {
        b = b.header("DPoP", *proof);
    }
    b.body(Body::empty()).unwrap()
}

async fn send(app: &Router, req: Request<Body>) -> Response<Body> {
    app.clone().oneshot(req).await.unwrap()
}

fn www_all(res: &Response<Body>) -> Vec<String> {
    res.headers()
        .get_all(header::WWW_AUTHENTICATE)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect()
}

async fn body(res: Response<Body>) -> String {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// Sends `GET /items` with `Authorization: DPoP <token>` and one proof made by `key`.
async fn dpop_get(s: &Setup, token: &str, jti: &str) -> Response<Body> {
    let proof = s.key.get(token, jti);
    send(
        &s.app,
        request("/items", Some(&format!("DPoP {token}")), &[&proof]),
    )
    .await
}

const DPOP_ALGS: &str = "DPoP algs=\"ES256 RS256\"";

// ---- the table of the modes ----

#[tokio::test]
async fn acceptance_table() {
    // (mode, credential, expected status)
    // credentials: Bearer of a plain token, Bearer of a bound token, DPoP with a proof.
    let cases = [
        (DpopMode::Disabled, "bearer", 200u16),
        (DpopMode::Disabled, "bound", 401),
        (DpopMode::Disabled, "dpop", 401),
        (DpopMode::Allowed, "bearer", 200),
        (DpopMode::Allowed, "bound", 401),
        (DpopMode::Allowed, "dpop", 200),
        (DpopMode::Required, "bearer", 401),
        (DpopMode::Required, "bound", 401),
        (DpopMode::Required, "dpop", 200),
    ];
    for (mode, credential, status) in cases {
        let s = setup(mode);
        let res = match credential {
            "bearer" => send(&s.app, request("/items", Some("Bearer bearer"), &[])).await,
            "bound" => send(&s.app, request("/items", Some("Bearer dpop"), &[])).await,
            _ => dpop_get(&s, "dpop", "j1").await,
        };
        assert_eq!(res.status().as_u16(), status, "{mode:?} {credential}");
        if status == 200 {
            let want = if credential == "dpop" {
                "Dpop"
            } else {
                "Bearer"
            };
            assert_eq!(body(res).await, want, "{mode:?} {credential}");
        }
    }
}

#[tokio::test]
async fn disabled_does_not_know_the_dpop_scheme() {
    let s = setup(DpopMode::Disabled);
    let res = dpop_get(&s, "dpop", "j1").await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(www_all(&res), ["Bearer"]);
    assert_eq!(s.verifier.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn required_refuses_bearer_without_asking_the_verifier() {
    let s = setup(DpopMode::Required);
    for token in ["bearer", "dpop", "nope"] {
        let res = send(
            &s.app,
            request("/items", Some(&format!("Bearer {token}")), &[]),
        )
        .await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "{token}");
        assert_eq!(
            www_all(&res),
            [format!(
                "DPoP error=\"invalid_token\", error_description=\"{INVALID_TOKEN}\", algs=\"ES256 RS256\""
            )],
            "{token}"
        );
    }
    assert_eq!(s.verifier.calls.load(Ordering::SeqCst), 0);
    // The form body is a Bearer credential too.
    let req = Request::builder()
        .method(Method::POST)
        .uri("/form")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from("access_token=bearer"))
        .unwrap();
    let app = router(
        config(DpopMode::Required, Recorder::new()).allow_form_body(true),
        s.verifier.clone(),
    );
    assert_eq!(send(&app, req).await.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(s.verifier.calls.load(Ordering::SeqCst), 0);
}

const INVALID_TOKEN: &str =
    "The access token is invalid, expired, revoked, or not for this resource.";

#[tokio::test]
async fn required_without_credentials_has_a_bare_dpop_challenge() {
    let s = setup(DpopMode::Required);
    let res = send(&s.app, request("/items", None, &[])).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(www_all(&res), [DPOP_ALGS]);
}

// ---- failures of the proof ----

fn invalid_proof(res: &Response<Body>) {
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let values = www_all(res);
    assert_eq!(values.len(), 2, "{values:?}");
    assert_eq!(values[0], "Bearer");
    assert!(
        values[1].starts_with("DPoP error=\"invalid_dpop_proof\", error_description=\""),
        "{values:?}"
    );
    assert!(values[1].ends_with(", algs=\"ES256 RS256\""), "{values:?}");
}

#[tokio::test]
async fn proof_failures_are_invalid_dpop_proof() {
    let s = setup(DpopMode::Allowed);
    let url = format!("{RESOURCE}/items");
    let good = s.key.get("dpop", "ok");
    let other_key = Key::new();
    let mut cases: Vec<(&str, Vec<String>)> = vec![
        ("no proof", vec![]),
        ("two proofs", vec![good.clone(), s.key.get("dpop", "ok2")]),
        ("garbage", vec!["not.a.jwt".to_owned()]),
        ("empty", vec![String::new()]),
        ("wrong method", vec![s.key.proof("POST", &url, "dpop", "m")]),
        (
            "wrong path",
            vec![
                s.key
                    .proof("GET", &format!("{RESOURCE}/other"), "dpop", "p"),
            ],
        ),
        (
            "wrong origin",
            vec![
                s.key
                    .proof("GET", "https://evil.example/items", "dpop", "o"),
            ],
        ),
        ("wrong ath", vec![s.key.get("other-token", "a")]),
        (
            "no ath",
            vec![s.key.sign(&json!({
                "jti": "n", "htm": "GET", "htu": url, "iat": now(),
            }))],
        ),
        (
            "old iat",
            vec![s.key.proof_at("GET", &url, "dpop", "i", now() - 3600)],
        ),
        (
            "future iat",
            vec![s.key.proof_at("GET", &url, "dpop", "f", now() + 3600)],
        ),
        // A proof made with another key does not match the token's `cnf.jkt` (see below too).
        ("signed by another key", vec![other_key.get("dpop", "k")]),
    ];
    for (name, proofs) in cases.drain(..) {
        let proofs: Vec<&str> = proofs.iter().map(String::as_str).collect();
        let res = send(&s.app, request("/items", Some("DPoP dpop"), &proofs)).await;
        if name == "signed by another key" {
            // The proof is valid; the token is bound to a different key.
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "{name}");
            let values = www_all(&res);
            assert!(values[1].contains("error=\"invalid_token\""), "{values:?}");
            continue;
        }
        invalid_proof(&res);
        assert!(!www_all(&res)[0].contains("error"), "{name}");
        // The proof is checked before the token.
        assert_eq!(s.verifier.calls.load(Ordering::SeqCst), 0, "{name}");
    }
    assert_eq!(s.cache.calls(), 0);
}

#[tokio::test]
async fn proof_for_a_query_string_and_default_port_matches() {
    let s = setup(DpopMode::Allowed);
    // `htu` has no query; the default port and the case of the host are normalized.
    let proof = s
        .key
        .proof("GET", "https://API.example:443/items?a=1#f", "dpop", "q");
    let res = send(&s.app, request("/items?a=1", Some("DPoP dpop"), &[&proof])).await;
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn replay_is_refused() {
    let s = setup(DpopMode::Allowed);
    let proof = s.key.get("dpop", "same");
    let req = || request("/items", Some("DPoP dpop"), &[&proof]);
    assert_eq!(send(&s.app, req()).await.status(), StatusCode::OK);
    invalid_proof(&send(&s.app, req()).await);
    // Another jti is fine.
    assert_eq!(dpop_get(&s, "dpop", "other").await.status(), StatusCode::OK);
}

#[tokio::test]
async fn token_failures_are_invalid_token() {
    let s = setup(DpopMode::Allowed);
    for token in [
        "nope",
        "nocnf",
        "bearer",
        "other",
        "x5t",
        "unsupported",
        "aud",
    ] {
        let res = dpop_get(&s, token, &format!("j-{token}")).await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "{token}");
        let values = www_all(&res);
        assert_eq!(values[0], "Bearer", "{token}");
        assert!(
            values[1].starts_with("DPoP error=\"invalid_token\""),
            "{token}: {values:?}"
        );
    }
    // Nothing was recorded for a token that failed.
    assert_eq!(s.cache.calls(), 0);
}

#[tokio::test]
async fn verifier_failure_is_500() {
    let s = setup(DpopMode::Allowed);
    let res = dpop_get(&s, "boom", "b").await;
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(res.headers().get(header::WWW_AUTHENTICATE).is_none());
    assert_eq!(s.cache.calls(), 0);
}

#[tokio::test]
async fn a_valid_token_records_the_proof_once() {
    let s = setup(DpopMode::Allowed);
    let proof = s.key.get("dpop", "j");
    let iat = now();
    let res = send(&s.app, request("/items", Some("DPoP dpop"), &[&proof])).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(s.cache.calls(), 1);
    // The entry lives until iat + the default leeway of 60 seconds.
    let expiry = s.cache.last_expiry().unwrap().unix_timestamp();
    assert!((iat..=iat + 1).contains(&(expiry - 60)), "{expiry} {iat}");
}

#[tokio::test]
async fn a_proof_that_expires_while_the_token_is_verified_is_refused() {
    let key = Key::new();
    let verifier = Fake::new(&key.jkt);
    verifier.delay_ms.store(1300, Ordering::SeqCst);
    let cache = Recorder::new();
    let dpop = dpop_config(DpopMode::Allowed, cache.clone())
        .with_iat_leeway(std::time::Duration::from_secs(1))
        .unwrap();
    let app = router(
        BearerConfig::new(RESOURCE).unwrap().with_dpop(dpop),
        verifier.clone(),
    );
    let proof = key.get("dpop", "late");
    let res = send(&app, request("/items", Some("DPoP dpop"), &[&proof])).await;
    invalid_proof(&res);
    assert_eq!(cache.calls(), 0);
    // The token was verified before the proof was refused.
    assert_eq!(verifier.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_failing_cache_is_503() {
    let key = Key::new();
    let app = router(
        config(DpopMode::Allowed, Arc::new(Broken)),
        Fake::new(&key.jkt),
    );
    let proof = key.get("dpop", "j");
    let res = send(&app, request("/items", Some("DPoP dpop"), &[&proof])).await;
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(res.headers().get(header::WWW_AUTHENTICATE).is_none());
    assert!(body(res).await.is_empty());
}

#[tokio::test]
async fn a_full_in_memory_cache_is_503_and_keeps_its_entries() {
    let key = Key::new();
    let cache = Arc::new(InMemoryDpopReplayCache::with_capacity_limit(1));
    let app = router(config(DpopMode::Allowed, cache), Fake::new(&key.jkt));
    let get = |jti: &str| {
        let proof = key.get("dpop", jti);
        request("/items", Some("DPoP dpop"), &[&proof])
    };
    assert_eq!(send(&app, get("a")).await.status(), StatusCode::OK);
    assert_eq!(
        send(&app, get("b")).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    // An invalid token does not need a slot, so it is a 401, not a 503.
    let proof = key.get("nope", "c");
    let res = send(&app, request("/items", Some("DPoP nope"), &[&proof])).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

// ---- the request ----

#[tokio::test]
async fn authorization_header_problems_are_invalid_request() {
    let s = setup(DpopMode::Allowed);
    let proof = s.key.get("dpop", "x");
    // Two Authorization headers.
    let req = Request::builder()
        .uri("/items")
        .header(header::AUTHORIZATION, "DPoP dpop")
        .header(header::AUTHORIZATION, "DPoP dpop")
        .header("DPoP", &proof)
        .body(Body::empty())
        .unwrap();
    let res = send(&s.app, req).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    // A malformed credential.
    let res = send(&s.app, request("/items", Some("DPoP a b"), &[&proof])).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let values = www_all(&res);
    assert!(
        values[1].starts_with("DPoP error=\"invalid_request\""),
        "{values:?}"
    );
    assert_eq!(values[0], "Bearer");
    // The scheme is case-insensitive.
    let res = send(&s.app, request("/items", Some("dPoP dpop"), &[&proof])).await;
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn a_token_in_the_form_too_is_a_second_method() {
    let s = setup(DpopMode::Allowed);
    let app = router(
        config(DpopMode::Allowed, Recorder::new()).allow_form_body(true),
        s.verifier.clone(),
    );
    let proof = s
        .key
        .proof("POST", &format!("{RESOURCE}/form"), "dpop", "f");
    let post = |auth: &str, form: &str| {
        Request::builder()
            .method(Method::POST)
            .uri("/form")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::AUTHORIZATION, auth)
            .header("DPoP", &proof)
            .body(Body::from(form.to_owned()))
            .unwrap()
    };
    let res = send(&app, post("DPoP dpop", "access_token=dpop")).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert!(www_all(&res)[1].contains("error=\"invalid_request\""));
    // Other fields are fine, and the handler still sees the body.
    let res = send(&app, post("DPoP dpop", "a=b")).await;
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn nested_routers_use_the_original_path() {
    let key = Key::new();
    let inner = router(
        config(DpopMode::Allowed, Recorder::new()),
        Fake::new(&key.jkt),
    );
    let app = Router::new().nest("/api", inner);
    let good = key.proof("GET", &format!("{RESOURCE}/api/items"), "dpop", "n1");
    let res = send(&app, request("/api/items", Some("DPoP dpop"), &[&good])).await;
    assert_eq!(res.status(), StatusCode::OK);
    let bad = key.get("dpop", "n2");
    let res = send(&app, request("/api/items", Some("DPoP dpop"), &[&bad])).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_percent_encoded_path_is_matched_as_sent() {
    let key = Key::new();
    let app = Router::new()
        .route("/{name}", get(items))
        .route_layer(BearerLayer::new(
            config(DpopMode::Allowed, Recorder::new()),
            Fake::new(&key.jkt),
        ));
    let good = key.proof("GET", &format!("{RESOURCE}/a%2Fb"), "dpop", "e1");
    let res = send(&app, request("/a%2Fb", Some("DPoP dpop"), &[&good])).await;
    assert_eq!(res.status(), StatusCode::OK);
    // The decoded form is another URI.
    let decoded = key.proof("GET", &format!("{RESOURCE}/a/b"), "dpop", "e2");
    let res = send(&app, request("/a%2Fb", Some("DPoP dpop"), &[&decoded])).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

// ---- require_scopes ----

#[tokio::test]
async fn insufficient_scope_names_the_scheme_of_the_request() {
    let s = setup(DpopMode::Allowed);
    let proof = s
        .key
        .proof("GET", &format!("{RESOURCE}/admin"), "dpop", "s1");
    let res = send(&s.app, request("/admin", Some("DPoP dpop"), &[&proof])).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let values = www_all(&res);
    assert_eq!(values[0], "Bearer");
    assert!(
        values[1].starts_with("DPoP error=\"insufficient_scope\""),
        "{values:?}"
    );
    assert!(values[1].contains("scope=\"admin\""), "{values:?}");
    assert!(values[1].ends_with("algs=\"ES256 RS256\""), "{values:?}");

    let res = send(&s.app, request("/admin", Some("Bearer bearer"), &[])).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let values = www_all(&res);
    assert!(
        values[0].starts_with("Bearer error=\"insufficient_scope\""),
        "{values:?}"
    );
    assert_eq!(values[1], DPOP_ALGS);
}

#[tokio::test]
async fn authenticated_scheme() {
    let s = setup(DpopMode::Allowed);
    let res = send(&s.app, request("/items", Some("Bearer bearer"), &[])).await;
    assert_eq!(body(res).await, format!("{:?}", AuthScheme::Bearer));
    let res = dpop_get(&s, "dpop", "sc").await;
    assert_eq!(body(res).await, format!("{:?}", AuthScheme::Dpop));
}

// ---- challenges ----

#[tokio::test]
async fn allowed_challenges_without_credentials() {
    let s = setup(DpopMode::Allowed);
    let res = send(&s.app, request("/items", None, &[])).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(www_all(&res), ["Bearer", DPOP_ALGS]);
}

#[tokio::test]
async fn bearer_errors_go_on_the_bearer_challenge() {
    let s = setup(DpopMode::Allowed);
    let res = send(&s.app, request("/items", Some("Bearer nope"), &[])).await;
    let values = www_all(&res);
    assert!(
        values[0].starts_with("Bearer error=\"invalid_token\""),
        "{values:?}"
    );
    assert_eq!(values[1], DPOP_ALGS);
}

fn full_challenge() -> Challenge {
    Challenge::new()
        .with_realm("api")
        .unwrap()
        .with_scope(["read", "write"])
        .unwrap()
}

fn metadata() -> ProtectedResourceMetadata {
    ProtectedResourceMetadata::new(RESOURCE).unwrap()
}

/// Builds the same configuration in every order of the three calls.
fn orders(mode: DpopMode) -> Vec<BearerConfig> {
    let dpop = || dpop_config(mode, Arc::new(InMemoryDpopReplayCache::new()));
    let base = || BearerConfig::new(RESOURCE).unwrap();
    vec![
        base()
            .with_dpop(dpop())
            .with_challenge(full_challenge())
            .with_metadata(metadata())
            .unwrap(),
        base()
            .with_dpop(dpop())
            .with_metadata(metadata())
            .unwrap()
            .with_challenge(full_challenge()),
        base()
            .with_challenge(full_challenge())
            .with_dpop(dpop())
            .with_metadata(metadata())
            .unwrap(),
        base()
            .with_challenge(full_challenge())
            .with_metadata(metadata())
            .unwrap()
            .with_dpop(dpop()),
        base()
            .with_metadata(metadata())
            .unwrap()
            .with_dpop(dpop())
            .with_challenge(full_challenge()),
        base()
            .with_metadata(metadata())
            .unwrap()
            .with_challenge(full_challenge())
            .with_dpop(dpop()),
    ]
}

#[tokio::test]
async fn challenge_and_metadata_do_not_depend_on_the_call_order() {
    for mode in [DpopMode::Allowed, DpopMode::Required] {
        let mut seen: Option<(Vec<String>, Value)> = None;
        for c in orders(mode) {
            let metadata = serde_json::to_value(c.metadata().unwrap()).unwrap();
            let verifier = Fake::new(OTHER_JKT);
            let res = send(&router(c, verifier), request("/items", None, &[])).await;
            let got = (www_all(&res), metadata);
            match &seen {
                None => seen = Some(got),
                Some(first) => assert_eq!(&got, first, "{mode:?}"),
            }
        }
        let (values, metadata) = seen.unwrap();
        let bearer =
            format!("Bearer realm=\"api\", scope=\"read write\", resource_metadata=\"{WK}\"");
        let dpop = format!(
            "DPoP realm=\"api\", scope=\"read write\", resource_metadata=\"{WK}\", algs=\"ES256 RS256\""
        );
        if mode == DpopMode::Allowed {
            assert_eq!(values, [bearer, dpop]);
            assert!(metadata.get("dpop_bound_access_tokens_required").is_none());
        } else {
            assert_eq!(values, [dpop]);
            assert_eq!(metadata["dpop_bound_access_tokens_required"], json!(true));
        }
        assert_eq!(
            metadata["dpop_signing_alg_values_supported"],
            json!(["ES256", "RS256"])
        );
    }
}

#[tokio::test]
async fn challenge_header_values_follow_the_mode() {
    let bearer_error = komainu_resource_server::BearerError::InvalidToken;
    for (mode, want) in [(DpopMode::Allowed, 2), (DpopMode::Required, 1)] {
        let c = config(mode, Recorder::new());
        let values = c.challenge().header_values(&bearer_error, AuthScheme::Dpop);
        assert_eq!(values.len(), want, "{mode:?}");
        // `header_value` and `response` are the Bearer challenge alone.
        assert_eq!(
            c.challenge()
                .header_value(&bearer_error)
                .to_str()
                .unwrap()
                .split(' ')
                .next(),
            Some("Bearer")
        );
        assert_eq!(
            c.challenge()
                .response(&bearer_error)
                .headers()
                .get_all(header::WWW_AUTHENTICATE)
                .iter()
                .count(),
            1
        );
    }
    // Without `with_dpop`, `header_values` is `header_value`.
    let c = BearerConfig::new(RESOURCE).unwrap();
    assert_eq!(
        c.challenge().header_values(&bearer_error, AuthScheme::Dpop),
        [c.challenge().header_value(&bearer_error)]
    );
}

#[tokio::test]
async fn the_metadata_document_has_the_dpop_members() {
    let c = config(DpopMode::Required, Recorder::new())
        .with_metadata(metadata())
        .unwrap();
    let router = c.metadata().unwrap().router();
    let app = router.clone();
    let res = app
        .oneshot(
            Request::get("/.well-known/oauth-protected-resource")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let doc: Value = serde_json::from_str(&body(res).await).unwrap();
    assert_eq!(
        doc["dpop_signing_alg_values_supported"],
        json!(["ES256", "RS256"])
    );
    assert_eq!(doc["dpop_bound_access_tokens_required"], json!(true));

    // Not enabled: no members.
    let plain = BearerConfig::new(RESOURCE)
        .unwrap()
        .with_metadata(metadata())
        .unwrap();
    let doc = serde_json::to_value(plain.metadata().unwrap()).unwrap();
    assert!(doc.get("dpop_signing_alg_values_supported").is_none());
    assert!(doc.get("dpop_bound_access_tokens_required").is_none());
    assert!(
        plain
            .metadata()
            .unwrap()
            .dpop_signing_alg_values_supported()
            .is_empty()
    );
}

// ---- settings ----

#[test]
fn dpop_config_validation() {
    let cache = || -> Arc<dyn DpopReplayCache> { Arc::new(InMemoryDpopReplayCache::new()) };
    assert!(matches!(
        DpopConfig::new(
            DpopMode::Allowed,
            Url::parse("https://api.example/mcp").unwrap(),
            cache()
        ),
        Err(DpopConfigError::InvalidOrigin(_))
    ));
    let c = DpopConfig::new(
        DpopMode::Required,
        Url::parse("http://localhost:3000").unwrap(),
        cache(),
    )
    .unwrap();
    assert_eq!(c.mode(), DpopMode::Required);
    assert_eq!(
        c.with_iat_leeway(std::time::Duration::from_secs(601))
            .unwrap_err(),
        DpopConfigError::IatLeewayOutOfRange
    );
    assert_eq!(DpopMode::default(), DpopMode::Disabled);
}

struct FixedNonces;

impl komainu_resource_server::DpopNonces for FixedNonces {
    fn issue(&self, _now: OffsetDateTime) -> String {
        "server-nonce".to_owned()
    }

    fn verify(&self, value: &str, _now: OffsetDateTime) -> bool {
        value == "server-nonce"
    }
}

fn nonce_setup() -> Setup {
    let key = Key::new();
    let verifier = Fake::new(&key.jkt);
    let cache = Recorder::new();
    let dpop = dpop_config(DpopMode::Required, cache.clone()).with_nonces(Arc::new(FixedNonces));
    let app = router(
        BearerConfig::new(RESOURCE).unwrap().with_dpop(dpop),
        verifier.clone(),
    );
    Setup {
        key,
        verifier,
        cache,
        app,
    }
}

#[tokio::test]
async fn a_missing_or_wrong_nonce_is_use_dpop_nonce() {
    let s = nonce_setup();
    for (jti, proof) in [
        ("j1", s.key.get("dpop", "j1")),
        ("j2", s.key.get_with_nonce("dpop", "j2", "other")),
    ] {
        let res = send(&s.app, request("/items", Some("DPoP dpop"), &[&proof])).await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "{jti}");
        assert_eq!(res.headers()["dpop-nonce"], "server-nonce");
        let challenge = res.headers()[header::WWW_AUTHENTICATE].to_str().unwrap();
        assert!(
            challenge.contains("error=\"use_dpop_nonce\""),
            "{challenge}"
        );
    }
}

#[tokio::test]
async fn the_right_nonce_passes_and_without_nonces_nothing_changes() {
    let s = nonce_setup();
    let proof = s.key.get_with_nonce("dpop", "j1", "server-nonce");
    let res = send(&s.app, request("/items", Some("DPoP dpop"), &[&proof])).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res.headers().get("dpop-nonce").is_none());

    // Without `with_nonces`, a proof without a nonce is fine.
    let s = setup(DpopMode::Required);
    assert_eq!(dpop_get(&s, "dpop", "j1").await.status(), StatusCode::OK);
}
