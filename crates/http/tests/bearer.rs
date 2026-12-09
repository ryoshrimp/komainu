//! A `BearerLayer` route next to the authorization server, verified in process.

mod common;

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::*;
use http_body_util::BodyExt;
use komainu_application::{SigningConfig, TokenService};
use komainu_domain::{AccessTokenFormat, GrantType, ResourceUri, SigningAlgorithm, SigningPolicy};
use komainu_http::{HttpConfig, TokenServiceVerifier};
use komainu_resource_server::{BearerConfig, BearerLayer};
use komainu_testkit::TestEnv;
use serde_json::Value;
use tower::ServiceExt;

const RESOURCE: &str = "https://api.example";
const OTHER: &str = "https://other.example";

/// The authorization server's router with `/items` protected for `RESOURCE`.
fn with_api(h: &Harness) -> Router {
    let layer = BearerLayer::new(
        BearerConfig::new(RESOURCE).unwrap(),
        Arc::new(TokenServiceVerifier::new(TokenService::new(
            h.env.deps.clone(),
        ))),
    );
    h.router.clone().merge(
        Router::new()
            .route("/items", get(|| async { "ok" }))
            .route_layer(layer),
    )
}

fn basic(client: &Registered) -> String {
    format!(
        "Basic {}",
        STANDARD.encode(format!("{}:{}", client.id(), client.secret()))
    )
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

async fn call(router: &Router, request: Request<Body>) -> (StatusCode, Option<String>, String) {
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let challenge = response
        .headers()
        .get(header::WWW_AUTHENTICATE)
        .map(|v| v.to_str().unwrap().to_owned());
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        challenge,
        String::from_utf8_lossy(&body).into_owned(),
    )
}

async fn issue(router: &Router, client: &Registered) -> String {
    let (status, _, body) = call(
        router,
        form("/token", &basic(client), "grant_type=client_credentials"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let json: Value = serde_json::from_str(&body).unwrap();
    json["access_token"].as_str().unwrap().to_owned()
}

fn items(token: &str) -> Request<Body> {
    Request::builder()
        .uri("/items")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap()
}

fn client_for(audience: &str, format: AccessTokenFormat) -> komainu_application::RegisterClient {
    let mut input = confidential(&[GrantType::ClientCredentials]);
    input.redirect_uris.clear();
    input.access_token_format = format;
    input.access_token_audiences = vec![ResourceUri::try_new(audience.to_owned()).unwrap()];
    input
}

/// Opaque or JWT: 200 with the token, 401 `invalid_token` after `/revoke`.
async fn accepted_then_revoked(h: &Harness, format: AccessTokenFormat) {
    let router = with_api(h);
    let client = h.register(client_for(RESOURCE, format)).await;
    let token = issue(&router, &client).await;

    let (status, _, body) = call(&router, items(&token)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "ok");

    let (status, _, body) = call(
        &router,
        form("/revoke", &basic(&client), &format!("token={token}")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, challenge, _) = call(&router, items(&token)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(challenge.unwrap().contains("error=\"invalid_token\""));
}

#[tokio::test]
async fn opaque_token_is_accepted_then_revoked() {
    accepted_then_revoked(&Harness::new(), AccessTokenFormat::Opaque).await;
}

#[tokio::test]
async fn jwt_token_is_accepted_then_revoked() {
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
    accepted_then_revoked(&h, AccessTokenFormat::Jwt).await;
}

#[tokio::test]
async fn token_for_another_resource_is_rejected() {
    let h = Harness::new();
    let router = with_api(&h);
    let client = h
        .register(client_for(OTHER, AccessTokenFormat::Opaque))
        .await;
    let token = issue(&router, &client).await;

    let (status, challenge, _) = call(&router, items(&token)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(challenge.unwrap().contains("error=\"invalid_token\""));
}

/// The verifier hands the token's `authorization_details` to the resource server (credential
/// endpoint design 3.5); a token without them gives an empty list.
#[tokio::test]
async fn verifier_carries_the_authorization_details() {
    use komainu_application::AuthorizationDetailTypeDefinition;
    use komainu_domain::{AuthorizationDetailType, ClientId, ClientUpdate};
    use komainu_resource_server::{BearerToken, TokenVerifier};

    let kind = AuthorizationDetailType::try_new("payment").unwrap();
    let env = TestEnv::new(app_config().with_authorization_details_types(vec![
        AuthorizationDetailTypeDefinition {
            detail_type: kind.clone(),
            description: "Make a payment".to_owned(),
        },
    ]));
    let h = Harness::from_config(env, HttpConfig::new(BASE).unwrap());
    let client = h
        .register(client_for(RESOURCE, AccessTokenFormat::Opaque))
        .await;
    h.admin
        .update_client(
            &ctx(),
            &ClientId::try_new(client.id()).unwrap(),
            ClientUpdate {
                authorization_details_types: Some(vec![kind]),
                ..ClientUpdate::default()
            },
        )
        .await
        .unwrap();
    let router = with_api(&h);
    let details = r#"[{"type":"payment","amount":"10"}]"#;
    let encoded: String = details
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect();
    let (status, _, body) = call(
        &router,
        form(
            "/token",
            &basic(&client),
            &format!("grant_type=client_credentials&authorization_details={encoded}"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let json: Value = serde_json::from_str(&body).unwrap();
    let token = json["access_token"].as_str().unwrap();
    let verifier = TokenServiceVerifier::new(TokenService::new(h.env.deps.clone()));
    let verified = verifier
        .verify(&BearerToken::new(token).unwrap())
        .await
        .unwrap()
        .expect("active");
    assert_eq!(verified.authorization_details.len(), 1);
    assert_eq!(verified.authorization_details[0]["type"], "payment");
    assert_eq!(verified.authorization_details[0]["amount"], "10");

    let plain = issue(&router, &client).await;
    let verified = verifier
        .verify(&BearerToken::new(plain).unwrap())
        .await
        .unwrap()
        .expect("active");
    assert!(verified.authorization_details.is_empty());
}
