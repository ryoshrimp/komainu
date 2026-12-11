//! Tests of `HttpSignatureLayer` inside `BearerLayer`.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Extension, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http_body_util::BodyExt;
use komainu_resource_server::http_signatures::{
    ClientKeyResolver, HttpSignatureConfig, HttpSignatureLayer, JwkSet, KeyLookup, Kid,
    RequestPolicy, RequestSigner, RequestVerifier, ResponseSigner, SigningKey, StaticClientKeys,
    VerifiedSignature, content_digest,
};
use komainu_resource_server::{
    BearerConfig, BearerLayer, BearerToken, BoxFuture, Clock, TokenVerifier, VerifiedToken,
    VerifyError,
};
use time::OffsetDateTime;
use tower::ServiceExt;

const ORIGIN: &str = "https://api.example";
const NOW: i64 = 1_800_000_000;

struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(NOW).unwrap()
    }
}

/// Accepts every token as the client `client`.
struct Fake;

impl TokenVerifier for Fake {
    fn verify<'a>(
        &'a self,
        _token: &'a BearerToken,
    ) -> BoxFuture<'a, Result<Option<VerifiedToken>, VerifyError>> {
        Box::pin(async {
            Ok(Some(VerifiedToken::new(
                "client",
                BTreeSet::new(),
                vec![ORIGIN.to_owned()],
                OffsetDateTime::now_utc(),
            )))
        })
    }
}

struct Failing;

impl ClientKeyResolver for Failing {
    fn keys<'a>(
        &'a self,
        _client_id: &'a str,
        _lookup: KeyLookup,
    ) -> BoxFuture<'a, Result<Option<Arc<JwkSet>>, Box<dyn std::error::Error + Send + Sync>>> {
        Box::pin(async { Err("store down".into()) })
    }
}

fn key(kid: &str) -> SigningKey {
    SigningKey::generate_es256()
        .unwrap()
        .with_kid(Kid::try_new(kid.to_owned()).unwrap())
}

struct Fixture {
    client: RequestSigner,
    server: ResponseSigner,
    verifier: RequestVerifier,
    calls: Arc<AtomicUsize>,
}

fn fixture() -> Fixture {
    let client_key = key("c1");
    let keys = JwkSet::new(vec![client_key.verifying_key()]).unwrap();
    let resolver = StaticClientKeys::new().with_client("client", keys);
    Fixture {
        client: RequestSigner::fapi2(client_key)
            .unwrap()
            .with_clock(Arc::new(FixedClock)),
        server: ResponseSigner::fapi2(key("rs1"))
            .unwrap()
            .with_clock(Arc::new(FixedClock)),
        verifier: RequestVerifier::new(RequestPolicy::fapi2(), Arc::new(resolver))
            .with_clock(Arc::new(FixedClock)),
        calls: Arc::new(AtomicUsize::new(0)),
    }
}

fn config() -> HttpSignatureConfig {
    HttpSignatureConfig::new(ORIGIN.parse().unwrap()).unwrap()
}

/// `/orders` (POST) answers with the label; `/items` (GET) with `ok`; `/big` with 100 bytes.
fn router(calls: &Arc<AtomicUsize>) -> Router {
    let c1 = Arc::clone(calls);
    let c2 = Arc::clone(calls);
    Router::new()
        .route(
            "/orders",
            post(
                move |sig: Option<Extension<VerifiedSignature>>, body: Bytes| async move {
                    c1.fetch_add(1, Ordering::SeqCst);
                    let label = sig.map_or_else(|| "none".to_owned(), |Extension(s)| s.label);
                    format!("{label}:{}", body.len())
                },
            ),
        )
        .route(
            "/items",
            get(move || async move {
                c2.fetch_add(1, Ordering::SeqCst);
                "ok"
            }),
        )
        .route("/big", get(|| async { "x".repeat(100) }))
}

fn with_bearer(router: Router) -> Router {
    router.layer(BearerLayer::new(
        BearerConfig::new(ORIGIN).unwrap(),
        Arc::new(Fake),
    ))
}

fn app(f: &Fixture, config: HttpSignatureConfig) -> Router {
    with_bearer(router(&f.calls).layer(HttpSignatureLayer::new(config)))
}

fn signed_post(f: &Fixture, body: &[u8]) -> Request<Body> {
    let mut headers = HeaderMap::new();
    headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer t"));
    f.client
        .sign(
            &Method::POST,
            "https://api.example/orders",
            &mut headers,
            body,
            None,
        )
        .unwrap();
    let mut req = Request::builder().method(Method::POST).uri("/orders");
    *req.headers_mut().unwrap() = headers;
    req.body(Body::from(body.to_vec())).unwrap()
}

fn unsigned_post() -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri("/orders")
        .header(header::AUTHORIZATION, "Bearer t")
        .body(Body::from("hi"))
        .unwrap()
}

async fn body_of(res: Response) -> Vec<u8> {
    res.into_body().collect().await.unwrap().to_bytes().to_vec()
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers[name].to_str().unwrap()
}

#[tokio::test]
async fn fapi_end_to_end_signs_the_response() {
    let f = fixture();
    let config = config()
        .with_request_verifier(f.verifier.clone())
        .with_response_signer(f.server.clone());
    let req = signed_post(&f, b"payload");
    let req_headers = req.headers().clone();
    let res = app(&f, config).oneshot(req).await.unwrap();

    assert_eq!(res.status(), StatusCode::OK);
    let headers = res.headers().clone();
    assert_eq!(body_of(res).await, b"sig1:7");

    let digest = content_digest(b"sig1:7");
    assert_eq!(headers["content-digest"], digest);
    assert_eq!(
        header_str(&headers, "signature-input"),
        format!(
            "sig1=(\"@status\" \"content-digest\" \"@method\";req \"@target-uri\";req \
             \"content-digest\";req \"authorization\";req \"signature-input\";req;key=\"sig1\" \
             \"signature\";req;key=\"sig1\");created={NOW};keyid=\"rs1\";tag=\"fapi-2-response\""
        )
    );
    // The signature base of RFC 9421 §2.5, built by hand.
    let member = |headers: &HeaderMap, name: &str| {
        header_str(headers, name)
            .strip_prefix("sig1=")
            .unwrap()
            .to_owned()
    };
    let params = member(&headers, "signature-input");
    let base = format!(
        "\"@status\": 200\n\
         \"content-digest\": {}\n\
         \"@method\";req: POST\n\
         \"@target-uri\";req: https://api.example/orders\n\
         \"content-digest\";req: {}\n\
         \"authorization\";req: Bearer t\n\
         \"signature-input\";req;key=\"sig1\": {}\n\
         \"signature\";req;key=\"sig1\": {}\n\
         \"@signature-params\": {params}",
        digest.to_str().unwrap(),
        header_str(&req_headers, "content-digest"),
        member(&req_headers, "signature-input"),
        member(&req_headers, "signature"),
    );
    let signature = member(&headers, "signature");
    let bytes = STANDARD.decode(signature.trim_matches(':')).unwrap();
    f.server
        .verifying_key()
        .verify_message(base.as_bytes(), &bytes)
        .unwrap();
}

#[tokio::test]
async fn unsigned_request_is_401_and_the_handler_is_not_called() {
    let f = fixture();
    let config = config().with_request_verifier(f.verifier.clone());
    let res = app(&f, config).oneshot(unsigned_post()).await.unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(res.headers()[header::WWW_AUTHENTICATE], "Bearer");
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
    assert!(res.headers().get("signature").is_none());
    assert!(body_of(res).await.is_empty());
    assert_eq!(f.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn tampered_body_is_401() {
    // The Content-Digest no longer matches (DigestMismatch).
    let f = fixture();
    let config = config().with_request_verifier(f.verifier.clone());
    let (parts, _) = signed_post(&f, b"payload").into_parts();
    let req = Request::from_parts(parts, Body::from("payloae"));
    let res = app(&f, config).oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(f.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn content_length_over_the_limit_is_413() {
    let f = fixture();
    let config = config()
        .with_request_verifier(f.verifier.clone())
        .with_max_body_bytes(8)
        .unwrap();
    let mut req = signed_post(&f, b"payload");
    req.headers_mut()
        .insert(header::CONTENT_LENGTH, HeaderValue::from_static("9"));
    let res = app(&f, config.clone()).oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(res.headers().get(header::WWW_AUTHENTICATE).is_none());
    assert!(body_of(res).await.is_empty());

    // Without a Content-Length header, the body read is limited too.
    let mut req = unsigned_post();
    *req.body_mut() = Body::from("123456789");
    let res = app(&f, config).oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(f.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn layer_without_bearer_layer_is_500() {
    let f = fixture();
    let config = config().with_request_verifier(f.verifier.clone());
    let app = router(&f.calls).layer(HttpSignatureLayer::new(config));
    let res = app.oneshot(unsigned_post()).await.unwrap();
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
    assert!(body_of(res).await.is_empty());
    assert_eq!(f.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn resolver_error_is_503() {
    let f = fixture();
    let verifier = RequestVerifier::new(RequestPolicy::fapi2(), Arc::new(Failing))
        .with_clock(Arc::new(FixedClock));
    let config = config().with_request_verifier(verifier);
    let res = app(&f, config)
        .oneshot(signed_post(&f, b"x"))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(body_of(res).await.is_empty());
    assert_eq!(f.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn response_over_the_limit_is_500() {
    let f = fixture();
    let config = config()
        .with_response_signer(f.server.clone())
        .with_max_body_bytes(99)
        .unwrap();
    let req = Request::builder()
        .uri("/big")
        .header(header::AUTHORIZATION, "Bearer t")
        .body(Body::empty())
        .unwrap();
    let res = app(&f, config).oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(res.headers().get("signature").is_none());
    assert!(body_of(res).await.is_empty());
}

#[tokio::test]
async fn verifier_only_does_not_sign_the_response() {
    let f = fixture();
    let config = config().with_request_verifier(f.verifier.clone());
    let res = app(&f, config)
        .oneshot(signed_post(&f, b"x"))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res.headers().get("signature").is_none());
    assert!(res.headers().get("signature-input").is_none());
}

#[tokio::test]
async fn signer_only_passes_unsigned_requests_without_req_components() {
    let f = fixture();
    let config = config().with_response_signer(f.server.clone());
    let res = app(&f, config).oneshot(unsigned_post()).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let input = header_str(res.headers(), "signature-input");
    assert!(input.contains("\"@status\""));
    assert!(!input.contains("\"signature\";req"));
    assert!(!input.contains("\"signature-input\";req"));
    assert_eq!(body_of(res).await, b"none:2");
}

#[tokio::test]
async fn target_uri_comes_from_the_origin_not_the_host_header() {
    let f = fixture();
    let config = config().with_request_verifier(f.verifier.clone());
    let mut headers = HeaderMap::new();
    headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer t"));
    f.client
        .sign(
            &Method::GET,
            "https://api.example/items?x=1",
            &mut headers,
            b"",
            None,
        )
        .unwrap();
    let mut req = Request::builder().uri("/items?x=1");
    *req.headers_mut().unwrap() = headers;
    let req = req
        .header(header::HOST, "evil.example")
        .body(Body::empty())
        .unwrap();
    let res = app(&f, config).oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}
