//! The `device_code` grant over HTTP (RFC 8628 §3.4 and §3.5): the errors of `POST /token`.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use komainu_application::{
    AuthorizationService, ClientAuthentication, DeviceAuthorizationConfig,
    DeviceAuthorizationRequest, DeviceAuthorizationResponse, DeviceAuthorizationService,
    LoginCredentials, TokenService,
};
use komainu_domain::{GrantType, Secret};
use komainu_http::HttpConfig;
use komainu_testkit::TestEnv;
use serde_json::Value;
use time::Duration;

const URN: &str = "urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code";

async fn issue(service: &DeviceAuthorizationService, client: &str) -> DeviceAuthorizationResponse {
    let auth = ClientAuthentication::PublicId {
        client_id: client.to_owned(),
    };
    service
        .authorize(&ctx(), auth, DeviceAuthorizationRequest::default())
        .await
        .unwrap()
}

async fn assert_error(h: &Harness, client: &str, code: &str, error: &str, description: &str) {
    let request = Request::builder()
        .method("POST")
        .uri("/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type={URN}&client_id={client}&device_code={code}"
        )))
        .unwrap();
    let reply = h.send(request).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.body);
    assert_eq!(reply.header("cache-control"), Some("no-store"));
    let json: Value = serde_json::from_str(&reply.body).unwrap();
    assert_eq!(json["error"], error);
    assert_eq!(json["error_description"], description);
}

#[tokio::test]
async fn polling_errors_have_their_descriptions() {
    let mut config = app_config().with_allow_public_clients(true);
    config.device_authorization = Some(DeviceAuthorizationConfig::new());
    let env = TestEnv::new(config);
    let h = Harness::from_config(env, HttpConfig::new(BASE).unwrap());
    let mut input = public(&[GrantType::DeviceCode], REDIRECT);
    input.redirect_uris.clear();
    let client = h.register(input).await.id();
    h.create_user("alice").await;
    let service = DeviceAuthorizationService::new(
        AuthorizationService::new(h.env.deps.clone()),
        TokenService::new(h.env.deps.clone()),
    );

    let pending = issue(&service, &client).await;
    let code = pending.device_code.expose();
    assert_error(
        &h,
        &client,
        code,
        "authorization_pending",
        "The user has not decided yet.",
    )
    .await;
    assert_error(
        &h,
        &client,
        code,
        "slow_down",
        "Polling too fast; wait 5 seconds longer between requests.",
    )
    .await;

    let denied = issue(&service, &client).await;
    let session = service
        .login(
            &ctx(),
            LoginCredentials {
                username: "alice".to_owned(),
                password: Secret::new(PASSWORD.to_owned()),
            },
        )
        .await
        .unwrap()
        .session_token;
    service
        .verify(&ctx(), Some(&session), &denied.user_code)
        .await
        .unwrap();
    service
        .decide(&ctx(), Some(&session), &denied.user_code, false)
        .await
        .unwrap();
    assert_error(
        &h,
        &client,
        denied.device_code.expose(),
        "access_denied",
        "The user denied the request.",
    )
    .await;

    h.env.clock.advance(Duration::seconds(600));
    assert_error(
        &h,
        &client,
        code,
        "expired_token",
        "The device code has expired.",
    )
    .await;
}
