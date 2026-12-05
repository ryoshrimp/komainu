//! Acceptance tests of `POST /challenge`.

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::{Harness, get, nonce_harness};
use komainu_application::{AttestationChallengeConfig, AttestationChallenges, ChallengeSecret};
use serde_json::Value;

fn challenges(h: &Harness) -> AttestationChallenges {
    let secret = ChallengeSecret::new(vec![9; 32]).unwrap();
    let config = AttestationChallengeConfig::new(secret, Duration::from_secs(300)).unwrap();
    AttestationChallenges::new(config, Arc::new(h.env.clock.clone()))
}

fn with_challenges(h: Harness) -> (Harness, AttestationChallenges) {
    let challenges = challenges(&h);
    let state = h
        .state
        .clone()
        .with_attestation_challenges(challenges.clone());
    let harness = Harness {
        router: komainu_http::router(state.clone()),
        state,
        ..h
    };
    (harness, challenges)
}

fn post(uri: &str) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri(uri)
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
async fn returns_a_challenge_without_caching() {
    let (h, challenges) = with_challenges(Harness::new());
    let reply = h.send(post("/challenge")).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(
        reply
            .header("content-type")
            .unwrap()
            .starts_with("application/json")
    );
    assert!(reply.header("cache-control").unwrap().contains("no-store"));
    // DPoP nonces are off.
    assert_eq!(reply.header("dpop-nonce"), None);
    let body: Value = serde_json::from_str(&reply.body).unwrap();
    assert!(challenges.verify(body["attestation_challenge"].as_str().unwrap()));
}

#[tokio::test]
async fn carries_a_dpop_nonce_when_nonces_are_on() {
    let (h, _) = with_challenges(nonce_harness());
    let reply = h.send(post("/challenge")).await;
    assert_eq!(reply.status, StatusCode::OK);
    let nonce = reply.header("dpop-nonce").expect("DPoP-Nonce");
    assert_eq!(URL_SAFE_NO_PAD.decode(nonce).unwrap().len(), 24);
}

#[tokio::test]
async fn other_methods_are_not_allowed() {
    let (h, _) = with_challenges(Harness::new());
    let reply = h.send(get("/challenge", "")).await;
    assert_eq!(reply.status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn is_not_routed_without_challenges() {
    let h = Harness::new();
    let reply = h.send(post("/challenge")).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
}
