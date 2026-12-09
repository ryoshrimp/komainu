use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use komainu_domain::{JwksDocument, JwksUri};
use komainu_jose::jwe::DecryptionKey;
use time::{Duration, OffsetDateTime};

use super::*;
use crate::port::{BoxFuture, JwksFetchError};

fn block_on<F: Future>(future: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match pin!(future).as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("future suspended"),
    }
}

struct TestClock(Mutex<OffsetDateTime>);

impl Clock for TestClock {
    fn now(&self) -> OffsetDateTime {
        *self.0.lock().unwrap()
    }
}

struct Fetcher {
    calls: AtomicUsize,
    fail: Mutex<bool>,
    body: Mutex<String>,
}

impl JwksFetcher for Fetcher {
    fn fetch<'a>(&'a self, _uri: &'a JwksUri) -> BoxFuture<'a, Result<String, JwksFetchError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let out = if *self.fail.lock().unwrap() {
            Err(JwksFetchError::Timeout)
        } else {
            Ok(self.body.lock().unwrap().clone())
        };
        Box::pin(std::future::ready(out))
    }
}

fn jwks_of(alg: KeyManagementAlgorithm) -> String {
    let key = DecryptionKey::generate_p256(alg).unwrap();
    serde_json::json!({ "keys": [key.public_jwk()] }).to_string()
}

struct Fixture {
    clock: Arc<TestClock>,
    fetcher: Arc<Fetcher>,
    resolver: EncryptionKeyResolver,
    keys: ClientKeys,
}

impl Fixture {
    fn new(body: String) -> Self {
        let clock = Arc::new(TestClock(Mutex::new(
            OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
        )));
        let fetcher = Arc::new(Fetcher {
            calls: AtomicUsize::new(0),
            fail: Mutex::new(false),
            body: Mutex::new(body),
        });
        Self {
            resolver: EncryptionKeyResolver::new(Some(fetcher.clone()), clock.clone()),
            keys: ClientKeys::JwksUri(
                JwksUri::try_new("https://rs.example.com/jwks".to_owned()).unwrap(),
            ),
            clock,
            fetcher,
        }
    }

    fn advance(&self, secs: i64) {
        *self.clock.0.lock().unwrap() += Duration::seconds(secs);
    }

    fn calls(&self) -> usize {
        self.fetcher.calls.load(Ordering::SeqCst)
    }

    fn key(&self, alg: JweAlgorithm) -> Result<EncryptionKey, EncryptionKeyError> {
        block_on(self.resolver.key_for(&self.keys, alg))
    }
}

#[test]
fn jose_alg_and_enc_cover_every_variant() {
    for (domain, jose) in [
        (JweAlgorithm::EcdhEs, KeyManagementAlgorithm::EcdhEs),
        (
            JweAlgorithm::EcdhEsA128Kw,
            KeyManagementAlgorithm::EcdhEsA128Kw,
        ),
        (
            JweAlgorithm::EcdhEsA256Kw,
            KeyManagementAlgorithm::EcdhEsA256Kw,
        ),
        (JweAlgorithm::RsaOaep256, KeyManagementAlgorithm::RsaOaep256),
    ] {
        assert_eq!(jose_alg(domain), jose);
        assert_eq!(domain.as_str(), jose.as_str());
    }
    for (domain, jose) in [
        (JweEncryption::A128Gcm, ContentEncryptionAlgorithm::A128Gcm),
        (JweEncryption::A256Gcm, ContentEncryptionAlgorithm::A256Gcm),
    ] {
        assert_eq!(jose_enc(domain), jose);
        assert_eq!(domain.as_str(), jose.as_str());
    }
}

#[test]
fn inline_jwks_selects_without_a_fetcher() {
    let resolver = EncryptionKeyResolver::new(
        None,
        Arc::new(TestClock(Mutex::new(OffsetDateTime::UNIX_EPOCH))),
    );
    let keys =
        ClientKeys::Jwks(JwksDocument::try_new(jwks_of(KeyManagementAlgorithm::EcdhEs)).unwrap());
    let key = block_on(resolver.key_for(&keys, JweAlgorithm::EcdhEs)).unwrap();
    assert_eq!(key.algorithm(), KeyManagementAlgorithm::EcdhEs);
    assert!(matches!(
        block_on(resolver.key_for(&keys, JweAlgorithm::EcdhEsA128Kw)),
        Err(EncryptionKeyError::NoKey("ECDH-ES+A128KW"))
    ));
    let bad = ClientKeys::Jwks(JwksDocument::try_new("not json".to_owned()).unwrap());
    assert!(matches!(
        block_on(resolver.key_for(&bad, JweAlgorithm::EcdhEs)),
        Err(EncryptionKeyError::InvalidJwks)
    ));
}

#[test]
fn jwks_uri_without_a_fetcher_is_no_fetcher() {
    let resolver = EncryptionKeyResolver::new(
        None,
        Arc::new(TestClock(Mutex::new(OffsetDateTime::UNIX_EPOCH))),
    );
    let keys =
        ClientKeys::JwksUri(JwksUri::try_new("https://rs.example.com/jwks".to_owned()).unwrap());
    assert!(matches!(
        block_on(resolver.key_for(&keys, JweAlgorithm::EcdhEs)),
        Err(EncryptionKeyError::NoFetcher)
    ));
}

#[test]
fn jwks_uri_is_cached_until_the_ttl() {
    let f = Fixture::new(jwks_of(KeyManagementAlgorithm::EcdhEs));
    f.key(JweAlgorithm::EcdhEs).unwrap();
    f.advance(3599);
    f.key(JweAlgorithm::EcdhEs).unwrap();
    assert_eq!(f.calls(), 1);
    f.advance(1);
    f.key(JweAlgorithm::EcdhEs).unwrap();
    assert_eq!(f.calls(), 2);
}

#[test]
fn missing_key_refetches_but_not_within_the_min_interval() {
    let f = Fixture::new(jwks_of(KeyManagementAlgorithm::EcdhEs));
    f.key(JweAlgorithm::EcdhEs).unwrap();
    // The RS rotated to a new alg: a refetch finds it, once the interval has passed.
    *f.fetcher.body.lock().unwrap() = jwks_of(KeyManagementAlgorithm::EcdhEsA128Kw);
    f.advance(59);
    assert!(matches!(
        f.key(JweAlgorithm::EcdhEsA128Kw),
        Err(EncryptionKeyError::NoKey(_))
    ));
    assert_eq!(f.calls(), 1);
    f.advance(1);
    f.key(JweAlgorithm::EcdhEsA128Kw).unwrap();
    assert_eq!(f.calls(), 2);
}

#[test]
fn failed_fetch_keeps_the_valid_cache_and_is_throttled() {
    let f = Fixture::new(jwks_of(KeyManagementAlgorithm::EcdhEs));
    f.key(JweAlgorithm::EcdhEs).unwrap();
    f.advance(60);
    *f.fetcher.fail.lock().unwrap() = true;
    assert!(matches!(
        f.key(JweAlgorithm::EcdhEsA256Kw),
        Err(EncryptionKeyError::Fetch(_))
    ));
    assert_eq!(f.calls(), 2);
    // The cache survived the failure.
    f.key(JweAlgorithm::EcdhEs).unwrap();
    assert_eq!(f.calls(), 2);
    // Another miss right after is throttled, not fetched.
    assert!(f.key(JweAlgorithm::EcdhEsA256Kw).is_err());
    assert_eq!(f.calls(), 2);
}

#[test]
fn invalid_body_is_not_cached() {
    let f = Fixture::new("{\"keys\":[]}".to_owned());
    assert!(matches!(
        f.key(JweAlgorithm::EcdhEs),
        Err(EncryptionKeyError::InvalidJwks)
    ));
    *f.fetcher.body.lock().unwrap() = jwks_of(KeyManagementAlgorithm::EcdhEs);
    f.advance(60);
    f.key(JweAlgorithm::EcdhEs).unwrap();
    assert_eq!(f.calls(), 2);
}

/// Stays pending until `open` is set.
struct GatedFetcher {
    open: std::sync::atomic::AtomicBool,
    calls: AtomicUsize,
    body: String,
}

impl JwksFetcher for GatedFetcher {
    fn fetch<'a>(&'a self, _uri: &'a JwksUri) -> BoxFuture<'a, Result<String, JwksFetchError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(std::future::poll_fn(move |cx| {
            if self.open.load(Ordering::SeqCst) {
                Poll::Ready(Ok(self.body.clone()))
            } else {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }))
    }
}

#[test]
fn concurrent_requests_without_valid_keys_both_fetch() {
    let clock = Arc::new(TestClock(Mutex::new(
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
    )));
    let fetcher = Arc::new(GatedFetcher {
        open: false.into(),
        calls: AtomicUsize::new(0),
        body: jwks_of(KeyManagementAlgorithm::EcdhEs),
    });
    let resolver = EncryptionKeyResolver::new(Some(fetcher.clone()), clock);
    let keys =
        ClientKeys::JwksUri(JwksUri::try_new("https://rs.example.com/jwks".to_owned()).unwrap());
    let mut cx = Context::from_waker(Waker::noop());
    let mut first = pin!(resolver.key_for(&keys, JweAlgorithm::EcdhEs));
    let mut second = pin!(resolver.key_for(&keys, JweAlgorithm::EcdhEs));
    assert!(first.as_mut().poll(&mut cx).is_pending());
    assert!(second.as_mut().poll(&mut cx).is_pending());
    assert_eq!(fetcher.calls.load(Ordering::SeqCst), 2);
    fetcher.open.store(true, Ordering::SeqCst);
    assert!(matches!(first.as_mut().poll(&mut cx), Poll::Ready(Ok(_))));
    assert!(matches!(second.as_mut().poll(&mut cx), Poll::Ready(Ok(_))));
}

#[test]
fn a_dropped_fetch_is_not_left_running() {
    let clock = Arc::new(TestClock(Mutex::new(
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
    )));
    let fetcher = Arc::new(GatedFetcher {
        open: false.into(),
        calls: AtomicUsize::new(0),
        body: jwks_of(KeyManagementAlgorithm::EcdhEs),
    });
    let resolver = EncryptionKeyResolver::new(Some(fetcher), clock);
    let keys =
        ClientKeys::JwksUri(JwksUri::try_new("https://rs.example.com/jwks".to_owned()).unwrap());
    let mut cx = Context::from_waker(Waker::noop());
    {
        let mut fut = pin!(resolver.key_for(&keys, JweAlgorithm::EcdhEs));
        assert!(fut.as_mut().poll(&mut cx).is_pending());
    }
    let cache = resolver.cache.lock().unwrap();
    let entry = cache.values().next().unwrap();
    assert_eq!(entry.fetching, 0);
    assert!(entry.last_attempt.is_some());
}
