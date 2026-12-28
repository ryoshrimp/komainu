//! JARM over HTTP: a signed authorization response from `/authorize/decision`, and the error
//! page when it cannot be signed.

mod common;

use axum::http::StatusCode;
use common::*;
use komainu_application::{AuthorizationService, Clock, SigningConfig, TokenService};
use komainu_domain::{GrantType, SigningAlgorithm, SigningPolicy};
use komainu_http::{AppState, HttpConfig};
use komainu_jose::JwkSet;
use komainu_jose::jwt::{self, Validation};
use komainu_testkit::TestEnv;
use serde_json::Value;
use tower::ServiceExt;

fn http_config(env: &TestEnv) -> HttpConfig {
    HttpConfig::new(BASE)
        .unwrap()
        .with_cookie_secure(false)
        .with_csrf_cookie_ttl(env.deps.config.authorization_request_ttl)
}

/// A harness whose signing key (ES256) already exists.
async fn signing_harness() -> Harness {
    let signing =
        SigningConfig::new(vec![SigningAlgorithm::Es256], SigningPolicy::default()).unwrap();
    let env = TestEnv::new(app_config()).with_signing(signing);
    let service = env.deps.signing_keys.clone().unwrap();
    service.rotate_due(&ctx()).await.unwrap();
    let config = http_config(&env);
    let harness = Harness::from_config(env, config);
    let state = harness.state.clone().with_signing_keys(service);
    Harness {
        router: komainu_http::router(state.clone()),
        state,
        ..harness
    }
}

/// Starts `/authorize?...&response_mode=jwt`, signs `alice` in and returns the consent form's
/// request id, CSRF token and the cookies.
async fn consent_form(h: &Harness, client: &Registered) -> (String, String, String) {
    let reply = h
        .send(get(&authorize_uri(&client.id(), "&response_mode=jwt"), ""))
        .await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    let request_id = query_param(reply.location(), "request_id").unwrap();
    let csrf = reply.cookie_value("komainu_csrf").unwrap();
    let csrf_cookie = format!("komainu_csrf={csrf}");
    let body =
        format!("request_id={request_id}&csrf_token={csrf}&username=alice&password=correct+horse");
    let login = h.send(post_form("/login", &csrf_cookie, &body)).await;
    assert_eq!(login.status, StatusCode::SEE_OTHER);
    let cookies = format!(
        "{csrf_cookie}; komainu_session={}",
        login.cookie_value("komainu_session").unwrap()
    );
    let consent = h
        .send(get(
            &format!("/authorize/resume?request_id={request_id}"),
            &cookies,
        ))
        .await;
    assert_eq!(consent.status, StatusCode::OK);
    (request_id, csrf, cookies)
}

fn approve(request_id: &str, csrf: &str) -> String {
    format!("request_id={request_id}&csrf_token={csrf}&decision=approve")
}

#[tokio::test]
async fn the_decision_redirects_with_a_signed_response() {
    let h = signing_harness().await;
    h.create_user("alice").await;
    let client = h
        .register(confidential(&[GrantType::AuthorizationCode]))
        .await;
    let (request_id, csrf, cookies) = consent_form(&h, &client).await;

    let decision = h
        .send(post_form(
            "/authorize/decision",
            &cookies,
            &approve(&request_id, &csrf),
        ))
        .await;
    assert_eq!(decision.status, StatusCode::SEE_OTHER);
    let location = decision.location();
    let token = location
        .strip_prefix("https://app.example/cb?response=")
        .unwrap_or_else(|| panic!("{location}"));
    assert!(!token.contains('&'), "{location}");

    let jwks = h.send(get("/jwks", "")).await;
    let jwks = JwkSet::from_json(&jwks.body).unwrap();
    let validation = Validation::new(BASE, client.id());
    let decoded: jwt::Decoded<Value> =
        jwt::decode(token, jwks.keys(), &validation, h.env.clock.now()).unwrap();
    assert_eq!(decoded.header.algorithm().as_str(), "ES256");
    let payload = &decoded.claims.custom;
    assert_eq!(payload["state"], "xyz");
    assert_eq!(payload["code"].as_str().unwrap().len(), 43);
}

#[tokio::test]
async fn a_response_that_cannot_be_signed_is_an_error_page() {
    let h = signing_harness().await;
    h.create_user("alice").await;
    let client = h
        .register(confidential(&[GrantType::AuthorizationCode]))
        .await;
    let (request_id, csrf, cookies) = consent_form(&h, &client).await;

    // The same store, but the service has no signing keys.
    let mut deps = h.env.deps.clone();
    deps.signing_keys = None;
    let state = AppState::new(
        AuthorizationService::new(deps.clone()),
        TokenService::new(deps),
        http_config(&h.env),
    )
    .unwrap();
    let decision = komainu_http::router(state)
        .oneshot(post_form(
            "/authorize/decision",
            &cookies,
            &approve(&request_id, &csrf),
        ))
        .await
        .unwrap();
    assert_eq!(decision.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(decision.headers().get("location").is_none());
}
