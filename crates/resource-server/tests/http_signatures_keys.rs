//! Tests of `JwksUriClientKeys` against a fake JWKS server.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU16, AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::routing::get;
use komainu_resource_server::Clock;
use komainu_resource_server::http_signatures::{
    ClientKeyResolver, ConfigError, JwkSet, JwksUriClientKeys, JwksUriClientKeysBuilder, KeyLookup,
    Kid, RequestPolicy, RequestSigner, RequestVerifier, RequestView, SignatureError, SigningKey,
};
use time::OffsetDateTime;
use url::Url;

const NOW: i64 = 1_800_000_000;

struct TestClock(AtomicI64);

impl TestClock {
    fn new() -> Arc<Self> {
        Arc::new(Self(AtomicI64::new(NOW)))
    }

    fn advance(&self, secs: i64) {
        self.0.fetch_add(secs, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(self.0.load(Ordering::SeqCst)).unwrap()
    }
}

fn key(kid: &str) -> SigningKey {
    SigningKey::generate_es256()
        .unwrap()
        .with_kid(Kid::try_new(kid.to_owned()).unwrap())
}

/// Serves `(status, body)` at `/jwks` and counts the requests.
struct Server {
    url: Url,
    hits: Arc<AtomicUsize>,
    status: Arc<AtomicU16>,
}

impl Server {
    async fn start(status: u16, body: String) -> Self {
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        let status = Arc::new(AtomicU16::new(status));
        let current = Arc::clone(&status);
        let app = Router::new().route(
            "/jwks",
            get(move || {
                let counter = Arc::clone(&counter);
                let body = body.clone();
                let status = current.load(Ordering::SeqCst);
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::from_u16(status).unwrap(), body)
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("http://{}/jwks", listener.local_addr().unwrap())).unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { url, hits, status }
    }

    async fn with_key(kid: &str) -> Self {
        let set = JwkSet::new(vec![key(kid).verifying_key()]).unwrap();
        Self::start(200, serde_json::to_string(&set).unwrap()).await
    }

    fn set_status(&self, status: u16) {
        self.status.store(status, Ordering::SeqCst);
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    fn builder(&self) -> JwksUriClientKeysBuilder {
        let url = self.url.clone();
        JwksUriClientKeys::builder(move |id| (id == "c").then(|| url.clone()))
    }
}

async fn count(r: &JwksUriClientKeys, lookup: KeyLookup) -> usize {
    r.keys("c", lookup)
        .await
        .unwrap()
        .expect("a known client")
        .keys()
        .len()
}

#[tokio::test]
async fn cached_lookup_fetches_once_within_the_ttl() {
    let server = Server::with_key("a").await;
    let clock = TestClock::new();
    let r = server.builder().clock(clock.clone()).build().unwrap();

    assert_eq!(server.hits(), 0, "building fetches nothing");
    assert_eq!(count(&r, KeyLookup::Cached).await, 1);
    assert_eq!(count(&r, KeyLookup::Cached).await, 1);
    assert_eq!(server.hits(), 1);

    clock.advance(3599);
    assert_eq!(count(&r, KeyLookup::Cached).await, 1);
    assert_eq!(server.hits(), 1);
    clock.advance(1);
    assert_eq!(count(&r, KeyLookup::Cached).await, 1);
    assert_eq!(server.hits(), 2);
}

#[tokio::test]
async fn refresh_fetches_only_after_the_min_refetch_interval() {
    let server = Server::with_key("a").await;
    let clock = TestClock::new();
    let r = server.builder().clock(clock.clone()).build().unwrap();

    count(&r, KeyLookup::Cached).await;
    clock.advance(59);
    assert_eq!(count(&r, KeyLookup::Refresh).await, 1);
    assert_eq!(server.hits(), 1);
    clock.advance(1);
    assert_eq!(count(&r, KeyLookup::Refresh).await, 1);
    assert_eq!(server.hits(), 2);
}

#[tokio::test]
async fn failures_are_errors_with_the_url() {
    let too_large = "x".repeat(100);
    for (status, body, limit) in [
        (404, String::new(), 65536),
        (200, "not json".to_owned(), 65536),
        (200, too_large, 10),
    ] {
        let server = Server::start(status, body).await;
        let r = server.builder().max_body_bytes(limit).build().unwrap();
        let error = r.keys("c", KeyLookup::Cached).await.unwrap_err();
        assert!(error.to_string().contains(server.url.as_str()), "{error}");
        assert_eq!(server.hits(), 1);
    }
}

#[tokio::test]
async fn an_insecure_url_is_an_error_without_fetching() {
    let r = JwksUriClientKeys::builder(|_| Some(Url::parse("http://example.com/jwks").unwrap()))
        .build()
        .unwrap();
    let error = r.keys("c", KeyLookup::Cached).await.unwrap_err();
    assert!(error.to_string().contains("http://example.com/jwks"));
    assert!(error.to_string().contains("https"));
}

#[tokio::test]
async fn an_unknown_client_is_none() {
    let server = Server::with_key("a").await;
    let r = server.builder().build().unwrap();
    assert!(r.keys("other", KeyLookup::Cached).await.unwrap().is_none());
    assert_eq!(server.hits(), 0);
}

#[tokio::test]
async fn a_changed_jwks_uri_drops_the_cache() {
    let a = Server::with_key("a").await;
    let b = Server::with_key("b").await;
    let urls = Arc::new(std::sync::Mutex::new(a.url.clone()));
    let shared = Arc::clone(&urls);
    let r = JwksUriClientKeys::builder(move |_| Some(shared.lock().unwrap().clone()))
        .build()
        .unwrap();

    r.keys("c", KeyLookup::Cached).await.unwrap();
    *urls.lock().unwrap() = b.url.clone();
    // Within the min refetch interval, but the URL differs, so it is fetched.
    let set = r.keys("c", KeyLookup::Cached).await.unwrap().unwrap();
    assert_eq!((a.hits(), b.hits()), (1, 1));
    assert_eq!(set.keys()[0].kid().unwrap().to_string(), "b");
}

#[tokio::test]
async fn expired_keys_are_not_used_when_fetching_fails() {
    let server = Server::with_key("a").await;
    let clock = TestClock::new();
    let r = server.builder().clock(clock.clone()).build().unwrap();
    count(&r, KeyLookup::Cached).await;

    server.set_status(500);
    clock.advance(3600);
    assert!(r.keys("c", KeyLookup::Cached).await.is_err());
    assert_eq!(server.hits(), 2);
    // The failed attempt is recorded, and the expired keys are not given back.
    let set = r.keys("c", KeyLookup::Cached).await.unwrap().unwrap();
    assert!(set.keys().is_empty());
    assert_eq!(server.hits(), 2);
}

#[tokio::test]
async fn the_cache_is_bounded_by_max_clients() {
    let server = Server::with_key("a").await;
    let url = server.url.clone();
    let r = JwksUriClientKeys::builder(move |_| Some(url.clone()))
        .max_clients(2)
        .build()
        .unwrap();
    for id in ["1", "2", "3"] {
        r.keys(id, KeyLookup::Cached).await.unwrap();
    }
    assert_eq!(server.hits(), 3);
    // "1" was the oldest and is gone; "3" is cached.
    r.keys("3", KeyLookup::Cached).await.unwrap();
    assert_eq!(server.hits(), 3);
    r.keys("1", KeyLookup::Cached).await.unwrap();
    assert_eq!(server.hits(), 4);
}

#[tokio::test]
async fn eviction_drops_an_expired_entry_before_an_older_valid_one() {
    let good = Server::with_key("a").await;
    let bad = Server::start(500, String::new()).await;
    let (good_url, bad_url) = (good.url.clone(), bad.url.clone());
    let clock = TestClock::new();
    let r = JwksUriClientKeys::builder(move |id| {
        Some(if id == "x" {
            bad_url.clone()
        } else {
            good_url.clone()
        })
    })
    .max_clients(2)
    .clock(clock.clone())
    .build()
    .unwrap();

    r.keys("old", KeyLookup::Cached).await.unwrap();
    clock.advance(1);
    assert!(r.keys("x", KeyLookup::Cached).await.is_err());
    // "x" has no keys and its interval has passed; "old" is older but still valid.
    clock.advance(60);
    r.keys("new", KeyLookup::Cached).await.unwrap();
    assert_eq!((good.hits(), bad.hits()), (2, 1));

    r.keys("old", KeyLookup::Cached).await.unwrap();
    assert_eq!(good.hits(), 2, "the valid entry was kept");
    assert!(r.keys("x", KeyLookup::Cached).await.is_err());
    assert_eq!(bad.hits(), 2, "the expired entry was dropped");
}

#[tokio::test]
async fn a_failing_server_is_not_asked_again_within_the_interval() {
    let server = Server::start(500, String::new()).await;
    let r = Arc::new(server.builder().build().unwrap());

    assert!(r.keys("c", KeyLookup::Cached).await.is_err());
    let set = r.keys("c", KeyLookup::Cached).await.unwrap().unwrap();
    assert!(set.keys().is_empty());
    assert_eq!(server.hits(), 1);

    let signer = key("k");
    let verifier = RequestVerifier::new(RequestPolicy::new(), r.clone());
    let signing = RequestSigner::new(signer).unwrap();
    let mut headers = HeaderMap::new();
    headers.insert("authorization", HeaderValue::from_static("DPoP at"));
    let uri = "https://rs.example.com/resource";
    signing
        .sign(&Method::GET, uri, &mut headers, b"", None)
        .unwrap();
    let view = RequestView::new(&Method::GET, uri, &headers).unwrap();
    let error = verifier.verify("c", &view, b"").await.unwrap_err();
    assert_eq!(error, SignatureError::UnknownKey);
    assert_eq!(server.hits(), 1);
}

#[test]
fn builder_ranges() {
    let b = || JwksUriClientKeys::builder(|_| None);
    let s = Duration::from_secs;
    let name = |b: JwksUriClientKeysBuilder| match b.build() {
        Err(ConfigError::OutOfRange(name)) => name,
        other => panic!("{:?}", other.map(|_| ())),
    };
    assert_eq!(name(b().cache_ttl(Duration::from_millis(999))), "cache ttl");
    assert_eq!(
        name(b().min_refetch_interval(Duration::from_millis(999))),
        "min refetch interval"
    );
    assert_eq!(
        name(b().cache_ttl(s(10)).min_refetch_interval(s(11))),
        "min refetch interval"
    );
    assert_eq!(name(b().http_timeout(Duration::ZERO)), "http timeout");
    assert_eq!(name(b().max_body_bytes(0)), "max body bytes");
    assert_eq!(name(b().max_clients(0)), "max clients");
    assert!(
        b().cache_ttl(s(1))
            .min_refetch_interval(s(1))
            .build()
            .is_ok()
    );
}

#[test]
fn debug_does_not_dump_keys() {
    let r = JwksUriClientKeys::builder(|_| None).build().unwrap();
    assert!(format!("{r:?}").starts_with("JwksUriClientKeys"));
}
