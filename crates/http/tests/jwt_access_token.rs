//! JWT access tokens over HTTP: issue at `/token`, verify with `/jwks`, revoke at `/revoke`.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::*;
use komainu_application::{Clock, SigningConfig, TokenService};
use komainu_domain::{AccessTokenFormat, GrantType, ResourceUri, SigningAlgorithm, SigningPolicy};
use komainu_http::HttpConfig;
use komainu_jose::JwkSet;
use komainu_jose::jwt::{self, Validation};
use komainu_testkit::TestEnv;
use serde_json::Value;

const AUD: &str = "https://api.example";

fn form(uri: &str, auth: &str, body: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::AUTHORIZATION, auth)
        .body(Body::from(body.to_owned()))
        .unwrap()
}

#[tokio::test]
async fn issue_verify_with_jwks_and_revoke() {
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
    input.access_token_audiences = vec![ResourceUri::try_new(AUD).unwrap()];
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
    assert_eq!(token.matches('.').count(), 2);

    let jwks = h.send(get("/jwks", "")).await;
    assert_eq!(jwks.status, StatusCode::OK);
    let jwks = JwkSet::from_json(&jwks.body).unwrap();
    let validation = Validation::new(BASE, AUD).require_typ("at+jwt");
    let decoded: jwt::Decoded<Value> =
        jwt::decode(&token, jwks.keys(), &validation, h.env.clock.now()).unwrap();
    assert_eq!(decoded.header.algorithm().as_str(), "RS256");
    assert_eq!(
        decoded.claims.registered.sub.as_deref(),
        Some(client.id().as_str())
    );

    let tokens = TokenService::new(h.env.deps.clone());
    assert!(tokens.verify_access_token(&token).await.unwrap().is_some());

    let body = format!("token={token}");
    let reply = h.send(form("/revoke", &auth, &body)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert!(tokens.verify_access_token(&token).await.unwrap().is_none());
}
