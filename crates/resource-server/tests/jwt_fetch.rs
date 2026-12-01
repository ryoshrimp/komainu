//! Tests that fetch keys from a fake authorization server.

#[path = "common/jwt.rs"]
mod common;

use std::error::Error;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use komainu_resource_server::TokenVerifier;
use komainu_resource_server::jwt::{
    Algorithm, JwtVerifier, JwtVerifierBuilder, KeyFetchError, KeySource,
};
use serde_json::{Value, json};
use tokio::task::JoinSet;

const META_PATH: &str = "/.well-known/oauth-authorization-server";

fn builder(source: KeySource, issuer: &str, clock: &Arc<TestClock>) -> JwtVerifierBuilder {
    JwtVerifier::builder(issuer, RESOURCE, source)
        .algorithms([Algorithm::Es256])
        .clock(clock.clone())
}

fn direct(a: &FakeAs, clock: &Arc<TestClock>) -> JwtVerifierBuilder {
    builder(KeySource::JwksUri(a.jwks_url()), ISSUER, clock)
}

fn discover(a: &FakeAs, clock: &Arc<TestClock>) -> JwtVerifierBuilder {
    builder(KeySource::Discover, &a.base, clock)
}

fn claims_for(issuer: &str) -> Value {
    let mut c = claims();
    c["iss"] = json!(issuer);
    c
}

async fn accepted(v: &JwtVerifier, token: &str) -> bool {
    v.verify(&bearer(token)).await.unwrap().is_some()
}

/// The `KeyFetchError` behind a failed verification.
async fn fetch_error(v: &JwtVerifier, token: &str) -> KeyFetchError {
    let err = v.verify(&bearer(token)).await.unwrap_err();
    err.source()
        .and_then(|s| s.downcast_ref::<KeyFetchError>())
        .expect("source is a KeyFetchError")
        .clone()
}

#[tokio::test]
async fn requests_send_the_user_agent_of_this_crate() {
    let key = es_key("a");
    let a = FakeAs::start(&[&key]).await;
    let v = discover(&a, &TestClock::new(NOW)).build().unwrap();
    assert!(accepted(&v, &sign(&claims_for(&a.base), &key)).await);

    let agents = a.user_agents();
    assert_eq!(agents.len(), 2, "the metadata and the JWKS");
    for agent in agents {
        assert_eq!(
            agent.as_deref(),
            Some(concat!(
                "komainu-resource-server/",
                env!("CARGO_PKG_VERSION")
            ))
        );
    }
}

// ---- F-4 ----

#[tokio::test]
async fn jwks_uri_is_fetched_once_within_the_ttl() {
    let key = es_key("a");
    let a = FakeAs::start(&[&key]).await;
    let clock = TestClock::new(NOW);
    let v = direct(&a, &clock).build().unwrap();
    let token = sign(&claims(), &key);

    assert_eq!(a.jwks_hits(), 0, "building fetches nothing");
    assert!(accepted(&v, &token).await);
    assert!(accepted(&v, &token).await);
    assert_eq!(a.jwks_hits(), 1);
    assert_eq!(a.requests()[0].1.as_deref(), Some("application/json"));

    clock.advance(3599);
    assert!(accepted(&v, &sign(&claims_at(clock.as_ref()), &key)).await);
    assert_eq!(a.jwks_hits(), 1);
    clock.advance(1);
    assert!(accepted(&v, &sign(&claims_at(clock.as_ref()), &key)).await);
    assert_eq!(a.jwks_hits(), 2);
}

/// Claims that are valid at the clock's current time.
fn claims_at(clock: &TestClock) -> Value {
    use komainu_resource_server::Clock;
    let mut c = claims();
    let now = clock.now().unix_timestamp();
    c["exp"] = json!(now + 600);
    c["iat"] = json!(now - 10);
    c
}

// ---- F-5 ----

#[tokio::test]
async fn discovery_fetches_the_metadata_once_within_the_ttl() {
    let key = es_key("a");
    let a = FakeAs::start(&[&key]).await;
    let clock = TestClock::new(NOW);
    let v = discover(&a, &clock).build().unwrap();
    let token = sign(&claims_for(&a.base), &key);

    assert!(accepted(&v, &token).await);
    assert!(accepted(&v, &token).await);
    assert_eq!((a.meta_hits(), a.jwks_hits()), (1, 1));

    clock.advance(3600);
    assert!(accepted(&v, &sign(&claims_at_for(&clock, &a.base), &key)).await);
    assert_eq!((a.meta_hits(), a.jwks_hits()), (2, 2));
}

fn claims_at_for(clock: &TestClock, issuer: &str) -> Value {
    let mut c = claims_at(clock);
    c["iss"] = json!(issuer);
    c
}

#[tokio::test]
async fn discovery_builds_the_metadata_url_of_an_issuer_with_a_path() {
    let key = es_key("a");
    let a = FakeAs::start(&[&key]).await;
    let issuer = format!("{}/tenant/a/", a.base);
    a.set_meta(Reply::Json(a.meta(&issuer, "/jwks")));
    let clock = TestClock::new(NOW);
    let v = builder(KeySource::Discover, &issuer, &clock)
        .build()
        .unwrap();
    assert!(accepted(&v, &sign(&claims_for(&issuer), &key)).await);
    assert_eq!(a.requests()[0].0, format!("{META_PATH}/tenant/a"));
}

#[tokio::test]
async fn discovery_rejects_bad_metadata() {
    let key = es_key("a");
    let a = FakeAs::start(&[&key]).await;
    let token = sign(&claims_for(&a.base), &key);
    let cases = [
        (
            a.meta("https://other.example", "/jwks"),
            "issuer does not match",
        ),
        (json!({"issuer": a.base}).to_string(), "missing jwks_uri"),
        (
            json!({"issuer": a.base, "jwks_uri": "http://api.example/jwks"}).to_string(),
            "jwks_uri is not allowed",
        ),
        ("[1]".to_owned(), "not a JSON object"),
        ("not json".to_owned(), "not a JSON object"),
    ];
    for (body, reason) in cases {
        a.set_meta(Reply::Json(body));
        let v = discover(&a, &TestClock::new(NOW)).build().unwrap();
        match fetch_error(&v, &token).await {
            KeyFetchError::InvalidMetadata { reason: r, .. } => assert_eq!(r, reason),
            e => panic!("{e:?}"),
        }
    }
    // A body that is not UTF-8.
    a.set_meta(Reply::Raw(vec![0xff, 0xfe]));
    let v = discover(&a, &TestClock::new(NOW)).build().unwrap();
    assert!(matches!(
        fetch_error(&v, &token).await,
        KeyFetchError::InvalidMetadata {
            reason: "not a JSON object",
            ..
        }
    ));
}

#[tokio::test]
async fn a_changed_jwks_uri_drops_the_cached_keys() {
    let (old, new) = (es_key("old"), es_key("new"));
    let a = FakeAs::start(&[&old]).await;
    let clock = TestClock::new(NOW);
    let v = discover(&a, &clock).build().unwrap();
    assert!(accepted(&v, &sign(&claims_for(&a.base), &old)).await);

    a.set_meta(Reply::Json(a.meta(&a.base, "/jwks2")));
    a.set_keys(&[&new]);
    clock.advance(3600);
    assert!(accepted(&v, &sign(&claims_at_for(&clock, &a.base), &new)).await);
    assert!(a.requests().iter().any(|(p, _)| p == "/jwks2"));
    assert!(!accepted(&v, &sign(&claims_at_for(&clock, &a.base), &old)).await);
}

// ---- F-7, N-3 ----

#[tokio::test]
async fn unknown_kid_refetches_once_per_interval() {
    let old = es_key("old");
    let a = FakeAs::start(&[&old]).await;
    let clock = TestClock::new(NOW);
    let v = direct(&a, &clock).build().unwrap();
    assert!(accepted(&v, &sign(&claims(), &old)).await);
    assert_eq!(a.jwks_hits(), 1);

    // Too soon: nothing is fetched, even for a key the AS now has.
    let new = es_key("new");
    a.set_keys(&[&old, &new]);
    assert!(!accepted(&v, &sign(&claims(), &new)).await);
    assert_eq!(a.jwks_hits(), 1);

    clock.advance(60);
    assert!(accepted(&v, &sign(&claims_at(&clock), &new)).await);
    assert_eq!(a.jwks_hits(), 2);

    // Right after the refetch, another unknown kid does not fetch.
    let unknown = es_key("unknown");
    assert!(!accepted(&v, &sign(&claims_at(&clock), &unknown)).await);
    assert_eq!(a.jwks_hits(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_unknown_kids_fetch_once() {
    let key = es_key("a");
    let a = FakeAs::start(&[&key]).await;
    let clock = TestClock::new(NOW);
    let v = direct(&a, &clock).build().unwrap();
    v.warm_up().await.unwrap();
    clock.advance(60);
    assert_eq!(a.jwks_hits(), 1);

    let token = sign(&claims_at(&clock), &es_key("unknown"));
    let mut set = JoinSet::new();
    for _ in 0..10 {
        let (v, token) = (v.clone(), token.clone());
        set.spawn(async move { v.verify(&bearer(token)).await.unwrap().is_none() });
    }
    while let Some(done) = set.join_next().await {
        assert!(done.unwrap());
    }
    assert_eq!(a.jwks_hits(), 2);
}

#[tokio::test]
async fn discovery_refetches_the_jwks_without_the_metadata() {
    let key = es_key("a");
    let a = FakeAs::start(&[&key]).await;
    let clock = TestClock::new(NOW);
    let v = discover(&a, &clock)
        .min_refetch_interval(Duration::from_secs(60))
        .build()
        .unwrap();
    assert!(accepted(&v, &sign(&claims_for(&a.base), &key)).await);
    // The metadata is valid, so the JWKS is fetched again when the interval has passed.
    let new = es_key("new");
    a.set_keys(&[&key, &new]);
    clock.advance(60);
    assert!(accepted(&v, &sign(&claims_at_for(&clock, &a.base), &new)).await);
    assert_eq!(a.meta_hits(), 1);
}

// ---- F-8 ----

#[tokio::test]
async fn fetch_failures_are_errors() {
    let key = es_key("a");
    let a = FakeAs::start(&[&key]).await;
    let token = sign(&claims(), &key);
    let verifier = |b: JwtVerifierBuilder| b.build().unwrap();
    let clock = || TestClock::new(NOW);

    a.set_jwks(Reply::Status(500));
    let v = verifier(direct(&a, &clock()));
    assert!(matches!(
        fetch_error(&v, &token).await,
        KeyFetchError::Status { status: 500, .. }
    ));

    // A redirect is not followed.
    a.set_jwks(Reply::Redirect);
    let v = verifier(direct(&a, &clock()));
    assert!(matches!(
        fetch_error(&v, &token).await,
        KeyFetchError::Status { status: 302, .. }
    ));
    assert_eq!(a.requests().iter().filter(|(p, _)| p == "/jwks").count(), 2);

    // The body limit: 100 bytes pass the check, 101 do not.
    a.set_jwks(Reply::Raw(vec![b' '; 101]));
    let v = verifier(direct(&a, &clock()).max_body_bytes(100));
    assert!(matches!(
        fetch_error(&v, &token).await,
        KeyFetchError::TooLarge { limit: 100, .. }
    ));
    a.set_jwks(Reply::Raw(vec![b' '; 100]));
    let v = verifier(direct(&a, &clock()).max_body_bytes(100));
    assert!(matches!(
        fetch_error(&v, &token).await,
        KeyFetchError::InvalidJwks { .. }
    ));

    for body in [
        b"not json".to_vec(),
        b"{\"keys\":[]}".to_vec(),
        vec![0xff, 0xfe],
    ] {
        a.set_jwks(Reply::Raw(body));
        let v = verifier(direct(&a, &clock()));
        assert!(matches!(
            fetch_error(&v, &token).await,
            KeyFetchError::InvalidJwks { .. }
        ));
    }

    // Only keys of a disallowed algorithm.
    a.set_keys(&[&key]);
    let v = verifier(direct(&a, &clock()).algorithms([Algorithm::Rs256]));
    let rs_token = sign(&claims(), &rsa_key("r"));
    assert!(matches!(
        fetch_error(&v, &rs_token).await,
        KeyFetchError::InvalidJwks { .. }
    ));

    a.set_jwks(Reply::Hang);
    let v = verifier(direct(&a, &clock()).http_timeout(Duration::from_millis(100)));
    assert!(matches!(
        fetch_error(&v, &token).await,
        KeyFetchError::Timeout { .. }
    ));

    // Nothing listens on a port that was just released.
    let closed = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let v = verifier(builder(
        KeySource::JwksUri(format!("http://{closed}/jwks")),
        ISSUER,
        &clock(),
    ));
    assert!(matches!(
        fetch_error(&v, &token).await,
        KeyFetchError::Transport { .. }
    ));
}

// ---- F-9 ----

#[tokio::test]
async fn failures_are_not_repeated_within_the_interval() {
    let key = es_key("a");
    let a = FakeAs::start(&[&key]).await;
    a.set_jwks(Reply::Status(500));
    let clock = TestClock::new(NOW);
    let v = direct(&a, &clock).build().unwrap();
    let token = sign(&claims(), &key);

    assert!(matches!(
        fetch_error(&v, &token).await,
        KeyFetchError::Status { .. }
    ));
    assert_eq!(fetch_error(&v, &token).await, KeyFetchError::Unavailable);
    assert_eq!(a.jwks_hits(), 1);

    a.set_keys(&[&key]);
    clock.advance(60);
    assert!(accepted(&v, &token).await);
    assert_eq!(a.jwks_hits(), 2);
}

#[tokio::test]
async fn metadata_failures_are_not_repeated_within_the_interval() {
    let key = es_key("a");
    let a = FakeAs::start(&[&key]).await;
    a.set_meta(Reply::Status(500));
    let v = discover(&a, &TestClock::new(NOW)).build().unwrap();
    let token = sign(&claims_for(&a.base), &key);
    assert!(matches!(
        fetch_error(&v, &token).await,
        KeyFetchError::Status { .. }
    ));
    assert_eq!(fetch_error(&v, &token).await, KeyFetchError::Unavailable);
    assert_eq!(a.meta_hits(), 1);
}

// ---- F-13 ----

#[tokio::test]
async fn warm_up_fetches_once() {
    let key = es_key("a");
    let a = FakeAs::start(&[&key]).await;
    let clock = TestClock::new(NOW);
    let v = direct(&a, &clock).build().unwrap();
    v.warm_up().await.unwrap();
    v.warm_up().await.unwrap();
    assert!(accepted(&v, &sign(&claims(), &key)).await);
    assert_eq!(a.jwks_hits(), 1);

    a.set_jwks(Reply::Status(500));
    let v = direct(&a, &clock).build().unwrap();
    assert!(matches!(
        v.warm_up().await,
        Err(KeyFetchError::Status { .. })
    ));
}

// ---- N-2 ----

#[tokio::test]
async fn fetch_errors_do_not_contain_tokens() {
    let key = es_key("a");
    let a = FakeAs::start(&[&key]).await;
    a.set_jwks(Reply::Status(500));
    let v = direct(&a, &TestClock::new(NOW)).build().unwrap();
    let token = sign(&claims(), &key);
    let err = v.verify(&bearer(token.clone())).await.unwrap_err();
    assert!(!err.to_string().contains(&token));
    assert!(!format!("{err:?}").contains(&token));
}

// ---- F-7 (Discover, metadata too soon) ----

#[tokio::test]
async fn discovery_too_soon_for_the_metadata_is_none() {
    let key = es_key("a");
    let a = FakeAs::start(&[&key]).await;
    a.set_jwks(Reply::Status(500));
    let clock = TestClock::new(NOW);
    let v = discover(&a, &clock).build().unwrap();
    let valid = |clock: &TestClock| sign(&claims_at_for(clock, &a.base), &key);
    let unknown = |clock: &TestClock| sign(&claims_at_for(clock, &a.base), &es_key("unknown"));

    assert!(matches!(
        fetch_error(&v, &valid(&clock)).await,
        KeyFetchError::Status { .. }
    ));
    // Keys are fetched at 60 s; the metadata (fetched at 0 s) expires at 3600 s.
    clock.advance(60);
    a.set_keys(&[&key]);
    assert!(accepted(&v, &valid(&clock)).await);
    clock.advance(3540);
    a.set_meta(Reply::Status(500));
    assert!(matches!(
        fetch_error(&v, &unknown(&clock)).await,
        KeyFetchError::Status { status: 500, .. }
    ));
    assert_eq!(a.meta_hits(), 2);
    // The metadata fetch was just now, so the JWKS cannot be fetched: `Ok(None)`.
    assert!(!accepted(&v, &unknown(&clock)).await);
    assert_eq!(a.meta_hits(), 2);
}

// ---- the guard of a fetch that is dropped ----

#[tokio::test]
async fn a_dropped_fetch_does_not_block_later_fetches() {
    let key = es_key("a");
    let a = FakeAs::start(&[&key]).await;
    a.set_jwks(Reply::Hang);
    let clock = TestClock::new(NOW);
    let v = direct(&a, &clock).build().unwrap();
    let token = sign(&claims(), &key);

    let timed_out =
        tokio::time::timeout(Duration::from_millis(200), v.verify(&bearer(token.clone()))).await;
    assert!(timed_out.is_err());
    assert_eq!(a.jwks_hits(), 1);

    // The attempt counts as the last one, and `fetching` went back to 0.
    assert_eq!(fetch_error(&v, &token).await, KeyFetchError::Unavailable);
    clock.advance(60);
    a.set_keys(&[&key]);
    assert!(accepted(&v, &sign(&claims_at(&clock), &key)).await);
    assert_eq!(a.jwks_hits(), 2);

    // A dropped refresh does not leave `fetching` above 0 either.
    clock.advance(60);
    a.set_jwks(Reply::Hang);
    let unknown = sign(&claims_at(&clock), &es_key("unknown"));
    let timed_out = tokio::time::timeout(
        Duration::from_millis(200),
        v.verify(&bearer(unknown.clone())),
    )
    .await;
    assert!(timed_out.is_err());
    clock.advance(60);
    a.set_keys(&[&key]);
    let new = es_key("new");
    a.set_keys(&[&key, &new]);
    assert!(accepted(&v, &sign(&claims_at(&clock), &new)).await);
}
