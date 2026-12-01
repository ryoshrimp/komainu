//! A komainu-issued JWT access token, verified by `komainu-resource-server` (feature `jwt`) through `/jwks`.

mod common;

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::routing::get as route_get;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::*;
use http_body_util::BodyExt;
use komainu_application::{
    RegistrationMode, RegistrationPolicy, RegistrationService, SigningConfig, TokenService,
};
use komainu_domain::{AccessTokenFormat, GrantType, ResourceUri, SigningAlgorithm, SigningPolicy};
use komainu_http::HttpConfig;
use komainu_resource_server::jwt::{Algorithm, JwtVerifier, KeySource};
use komainu_resource_server::{Authenticated, BearerConfig, BearerLayer, Clock};
use komainu_testkit::{FixedClock, TestEnv};
use serde_json::Value;
use time::OffsetDateTime;
use tower::ServiceExt;

const RESOURCE: &str = "https://api.example";

/// Lends the test environment's fixed clock to the verifier.
struct EnvClock(FixedClock);

impl Clock for EnvClock {
    fn now(&self) -> OffsetDateTime {
        komainu_application::Clock::now(&self.0)
    }
}

fn form(uri: &str, auth: &str, body: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::AUTHORIZATION, auth)
        .body(Body::from(body.to_owned()))
        .unwrap()
}

/// A resource server that accepts JWTs of `algorithm` signed by `h`, verified through its `/jwks`
/// served from a real socket.
async fn api_for(h: &Harness, algorithm: Algorithm) -> Router {
    // Serve the authorization server's `/jwks` body from a real socket.
    let jwks = h.send(get("/jwks", "")).await;
    assert_eq!(jwks.status, StatusCode::OK);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let jwks_body = jwks.body;
    let app = Router::new().route(
        "/jwks",
        route_get(move || {
            let body = jwks_body.clone();
            async move { ([(header::CONTENT_TYPE, "application/json")], body) }
        }),
    );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let verifier = JwtVerifier::builder(
        BASE,
        RESOURCE,
        KeySource::JwksUri(format!("http://{addr}/jwks")),
    )
    .algorithms([algorithm])
    .clock(Arc::new(EnvClock(h.env.clock.clone())))
    .build()
    .unwrap();
    Router::new()
        .route(
            "/items",
            route_get(|auth: Authenticated| async move {
                let t = auth.token();
                format!("{}|{}", t.client_id, t.subject.is_none())
            }),
        )
        .route_layer(BearerLayer::new(
            BearerConfig::new(RESOURCE).unwrap(),
            Arc::new(verifier),
        ))
}

#[tokio::test]
async fn komainu_jwt_is_accepted_and_revocation_does_not_reach_it() {
    let config =
        SigningConfig::new(vec![SigningAlgorithm::Rs256], SigningPolicy::default()).unwrap();
    let env = TestEnv::new(app_config()).with_signing(config);
    let service = env.deps.signing_keys.clone().unwrap();
    let harness = Harness::from_config(env, HttpConfig::new(BASE).unwrap());
    let state = harness.state.clone().with_signing_keys(service.clone());
    let h = Harness {
        router: komainu_http::router(state.clone()),
        state,
        ..harness
    };
    service.rotate_due(&ctx()).await.unwrap();

    let mut input = confidential(&[GrantType::ClientCredentials]);
    input.redirect_uris.clear();
    input.access_token_format = AccessTokenFormat::Jwt;
    input.access_token_audiences = vec![ResourceUri::try_new(RESOURCE).unwrap()];
    input.access_token_signing_alg = SigningAlgorithm::Rs256;
    let client = h.register(input).await;
    let auth = format!(
        "Basic {}",
        STANDARD.encode(format!("{}:{}", client.id(), client.secret()))
    );

    let reply = h
        .send(form("/token", &auth, "grant_type=client_credentials"))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let json: Value = serde_json::from_str(&reply.body).unwrap();
    let token = json["access_token"].as_str().unwrap().to_owned();

    let api = api_for(&h, Algorithm::Rs256).await;

    let call_items = || async {
        let request = Request::builder()
            .uri("/items")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let response = api.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&body).into_owned())
    };
    let expected = format!("{}|true", client.id());
    let tokens = TokenService::new(h.env.deps.clone());

    assert_eq!(call_items().await, (StatusCode::OK, expected.clone()));
    assert!(tokens.verify_access_token(&token).await.unwrap().is_some());

    let reply = h
        .send(form("/revoke", &auth, &format!("token={token}")))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);

    // Revoked at the authorization server, but a local check cannot know.
    assert!(tokens.verify_access_token(&token).await.unwrap().is_none());
    assert_eq!(call_items().await, (StatusCode::OK, expected));
}

#[tokio::test]
async fn a_dcr_client_gets_a_jwt_the_verifier_accepts() {
    let policy = RegistrationPolicy::new(RegistrationMode::Open)
        .with_access_token_audiences(vec![ResourceUri::try_new(RESOURCE).unwrap()])
        .with_access_token_format(AccessTokenFormat::Jwt)
        .with_access_token_signing_alg(SigningAlgorithm::Es256);
    let signing = SigningConfig::new(
        vec![SigningAlgorithm::Es256, SigningAlgorithm::Rs256],
        SigningPolicy::default(),
    )
    .unwrap();
    let env = TestEnv::new(app_config().with_registration(policy)).with_signing(signing);
    let service = env.deps.signing_keys.clone().unwrap();
    let registration = RegistrationService::new(env.deps.clone());
    let harness = Harness::from_config(env, HttpConfig::new(BASE).unwrap());
    let state = harness
        .state
        .clone()
        .with_signing_keys(service.clone())
        .with_registration(registration);
    let h = Harness {
        router: komainu_http::router(state.clone()),
        state,
        ..harness
    };
    service.rotate_due(&ctx()).await.unwrap();

    let metadata = serde_json::json!({
        "grant_types": ["client_credentials"],
    });
    let request = Request::builder()
        .method("POST")
        .uri("/register")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(metadata.to_string()))
        .unwrap();
    let reply = h.send(request).await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    let registered: Value = serde_json::from_str(&reply.body).unwrap();
    let auth = format!(
        "Basic {}",
        STANDARD.encode(format!(
            "{}:{}",
            registered["client_id"].as_str().unwrap(),
            registered["client_secret"].as_str().unwrap()
        ))
    );
    let reply = h
        .send(form("/token", &auth, "grant_type=client_credentials"))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let json: Value = serde_json::from_str(&reply.body).unwrap();
    let token = json["access_token"].as_str().unwrap();

    let api = api_for(&h, Algorithm::Es256).await;
    let request = Request::builder()
        .uri("/items")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let response = api.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let expected = format!("{}|true", registered["client_id"].as_str().unwrap());
    assert_eq!(String::from_utf8_lossy(&body), expected);
}
