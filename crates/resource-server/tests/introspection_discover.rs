//! Tests of the discovery of the introspection endpoint from the metadata.

#[path = "common/introspection.rs"]
mod common;

use std::error::Error;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use komainu_resource_server::TokenVerifier;
use komainu_resource_server::introspection::{
    ClientCredentials, IntrospectionEndpoint, IntrospectionError, IntrospectionVerifier,
};
use serde_json::json;

const TTL: i64 = 3600;
const MIN: i64 = 60;

fn build(issuer: &str, clock: &Arc<TestClock>) -> IntrospectionVerifier {
    IntrospectionVerifier::builder(
        IntrospectionEndpoint::Discover {
            issuer: issuer.to_owned(),
        },
        ClientCredentials::new("rs", "secret"),
    )
    .cache_ttl(Duration::from_secs(TTL as u64))
    .min_refetch_interval(Duration::from_secs(MIN as u64))
    .clock(clock.clone())
    .build()
    .unwrap()
}

/// A fake AS that serves valid metadata for its own base URL as the issuer.
async fn setup() -> (FakeAs, IntrospectionVerifier, Arc<TestClock>) {
    let a = FakeAs::start(Reply::json(&active())).await;
    a.serve_metadata(&a.base);
    let clock = TestClock::new(NOW);
    let v = build(&a.base, &clock);
    (a, v, clock)
}

async fn verify(v: &IntrospectionVerifier) -> Result<(), IntrospectionError> {
    match v.verify(&bearer("tok")).await {
        // The answer's `exp` may be in the past after the clock moved; only errors matter here.
        Ok(_) => Ok(()),
        Err(e) => Err(e
            .source()
            .and_then(|s| s.downcast_ref::<IntrospectionError>())
            .expect("source is an IntrospectionError")
            .clone()),
    }
}

fn meta_url(a: &FakeAs) -> String {
    format!("{}/.well-known/oauth-authorization-server", a.base)
}

// ---- F-9 ----

#[tokio::test]
async fn issuer_with_a_path_uses_the_path_in_the_metadata_url() {
    let a = FakeAs::start(Reply::json(&active())).await;
    let issuer = format!("{}/tenant/a/", a.base);
    a.serve_metadata(&issuer);
    let v = build(&issuer, &TestClock::new(NOW));
    verify(&v).await.unwrap();
    assert_eq!(
        a.meta_paths(),
        ["/.well-known/oauth-authorization-server/tenant/a"]
    );
}

#[tokio::test]
async fn metadata_is_cached_and_introspection_is_not() {
    let (a, v, clock) = setup().await;
    verify(&v).await.unwrap();
    verify(&v).await.unwrap();
    assert_eq!(a.meta_hits(), 1);
    assert_eq!(a.hits(), 2);

    clock.advance(TTL - 1);
    verify(&v).await.unwrap();
    assert_eq!(a.meta_hits(), 1);
    clock.advance(1);
    verify(&v).await.unwrap();
    assert_eq!(a.meta_hits(), 2);
}

// ---- F-10 ----

#[tokio::test]
async fn invalid_metadata_is_rejected_with_a_reason() {
    let cases = [
        (Reply::Raw(b"not json".to_vec()), "not a JSON object"),
        (Reply::Raw(b"[]".to_vec()), "not a JSON object"),
        (
            Reply::json(
                &json!({"issuer": "https://other.example", "introspection_endpoint": "http://127.0.0.1:1/i"}),
            ),
            "issuer does not match",
        ),
        (Reply::json(&json!({"issuer": 1})), "issuer does not match"),
        (
            Reply::json(&json!({"issuer": "ISSUER"})),
            "missing introspection_endpoint",
        ),
        (
            Reply::json(&json!({"issuer": "ISSUER", "introspection_endpoint": 1})),
            "missing introspection_endpoint",
        ),
        (
            Reply::json(
                &json!({"issuer": "ISSUER", "introspection_endpoint": "http://api.example/introspect"}),
            ),
            "introspection_endpoint is not allowed",
        ),
    ];
    for (reply, reason) in cases {
        let a = FakeAs::start(Reply::json(&active())).await;
        let reply = match reply {
            Reply::Json(s) => Reply::Json(s.replace("ISSUER", &a.base)),
            other => other,
        };
        a.set_meta(reply);
        let v = build(&a.base, &TestClock::new(NOW));
        assert_eq!(
            verify(&v).await.unwrap_err(),
            IntrospectionError::InvalidMetadata {
                url: meta_url(&a),
                reason
            }
        );
        assert_eq!(a.hits(), 0);
    }
}

#[tokio::test]
async fn issuer_must_match_byte_for_byte() {
    // The metadata drops the trailing slash that the setting has.
    let a = FakeAs::start(Reply::json(&active())).await;
    let issuer = format!("{}/tenant/a/", a.base);
    a.serve_metadata(issuer.trim_end_matches('/'));
    let v = build(&issuer, &TestClock::new(NOW));
    assert!(matches!(
        verify(&v).await,
        Err(IntrospectionError::InvalidMetadata {
            reason: "issuer does not match",
            ..
        })
    ));
}

#[tokio::test]
async fn failed_fetch_is_not_retried_before_min_refetch_interval() {
    let (a, v, clock) = setup().await;
    a.set_meta(Reply::Status(500));
    assert!(matches!(
        verify(&v).await,
        Err(IntrospectionError::Status { status: 500, .. })
    ));
    assert_eq!(a.meta_hits(), 1);

    assert_eq!(
        verify(&v).await.unwrap_err(),
        IntrospectionError::Unavailable { url: meta_url(&a) }
    );
    assert_eq!(a.meta_hits(), 1);

    a.serve_metadata(&a.base);
    clock.advance(MIN - 1);
    assert!(matches!(
        verify(&v).await,
        Err(IntrospectionError::Unavailable { .. })
    ));
    clock.advance(1);
    verify(&v).await.unwrap();
    assert_eq!(a.meta_hits(), 2);
}

// ---- F-13 ----

#[tokio::test]
async fn warm_up_fetches_once_and_verification_reuses_it() {
    let (a, v, _) = setup().await;
    v.warm_up().await.unwrap();
    assert_eq!(a.meta_hits(), 1);
    v.warm_up().await.unwrap();
    verify(&v).await.unwrap();
    assert_eq!(a.meta_hits(), 1);
    assert_eq!(a.hits(), 1);
}

#[tokio::test]
async fn failed_warm_up_is_followed_by_unavailable() {
    let (a, v, _) = setup().await;
    a.set_meta(Reply::Status(503));
    assert!(matches!(
        v.warm_up().await,
        Err(IntrospectionError::Status { status: 503, .. })
    ));
    assert_eq!(
        v.warm_up().await.unwrap_err(),
        IntrospectionError::Unavailable { url: meta_url(&a) }
    );
    assert_eq!(a.meta_hits(), 1);
}

#[tokio::test]
async fn warm_up_does_nothing_for_a_fixed_url() {
    let a = FakeAs::start(Reply::json(&active())).await;
    let v = IntrospectionVerifier::builder(
        IntrospectionEndpoint::Url(a.url()),
        ClientCredentials::new("rs", "secret"),
    )
    .build()
    .unwrap();
    v.warm_up().await.unwrap();
    assert_eq!(a.meta_hits(), 0);
    assert_eq!(a.hits(), 0);
}
