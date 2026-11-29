//! Acceptance tests for `POST /introspect` (token-introspection design F-3, F-4, F-7, F-9, F-10, F-15, N-1; F-8 is covered by the application tests).

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::*;
use komainu_application::SigningConfig;
use komainu_domain::{AccessTokenFormat, GrantType, ResourceUri, SigningAlgorithm, SigningPolicy};
use komainu_http::HttpConfig;
use komainu_testkit::TestEnv;
use serde_json::Value;

const AUD: &str = "https://api.example";

fn basic(c: &Registered) -> String {
    format!(
        "Basic {}",
        STANDARD.encode(format!("{}:{}", c.id(), c.secret()))
    )
}

fn post(
    uri: &str,
    content_type: &str,
    auth: Option<&str>,
    accept: Option<&str>,
    body: &str,
) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, content_type);
    if let Some(auth) = auth {
        builder = builder.header(header::AUTHORIZATION, auth);
    }
    if let Some(accept) = accept {
        builder = builder.header(header::ACCEPT, accept);
    }
    builder.body(Body::from(body.to_owned())).unwrap()
}

fn form(uri: &str, auth: Option<&str>, body: &str) -> Request<Body> {
    post(uri, "application/x-www-form-urlencoded", auth, None, body)
}

fn cc(allowed: bool) -> komainu_application::RegisterClient {
    let mut input = confidential(&[GrantType::ClientCredentials]);
    input.redirect_uris.clear();
    input.introspection_allowed = allowed;
    if allowed {
        input.introspection_resources = vec![ResourceUri::try_new(AUD).unwrap()];
    } else {
        input.access_token_audiences = vec![ResourceUri::try_new(AUD).unwrap()];
    }
    input
}

async fn issue(h: &Harness, c: &Registered) -> String {
    let reply = h
        .send(form(
            "/token",
            Some(&basic(c)),
            "grant_type=client_credentials",
        ))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let json: Value = serde_json::from_str(&reply.body).unwrap();
    json["access_token"].as_str().unwrap().to_owned()
}

fn assert_token_headers(reply: &Reply) {
    assert_eq!(
        reply.header("content-type"),
        Some("application/json;charset=UTF-8")
    );
    assert_eq!(reply.header("cache-control"), Some("no-store"));
    assert_eq!(reply.header("pragma"), Some("no-cache"));
    assert!(reply.header("access-control-allow-origin").is_none());
}

fn assert_error(reply: &Reply, status: StatusCode, code: &str) {
    assert_eq!(reply.status, status);
    assert!(
        reply.body.contains(&format!("\"error\":\"{code}\"")),
        "{}",
        reply.body
    );
    assert_token_headers(reply);
}

#[tokio::test]
async fn active_token_of_another_client_with_basic() {
    let h = Harness::new();
    let rs = h.register(cc(true)).await;
    let owner = h.register(cc(false)).await;
    let token = issue(&h, &owner).await;
    let reply = h
        .send(form(
            "/introspect",
            Some(&basic(&rs)),
            &format!("token={token}&token_type_hint=refresh_token"),
        ))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_token_headers(&reply);
    let body: Value = serde_json::from_str(&reply.body).unwrap();
    let mut keys: Vec<_> = body.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "active",
            "aud",
            "client_id",
            "exp",
            "iat",
            "iss",
            "scope",
            "sub",
            "token_type"
        ]
    );
    assert_eq!(body["active"], true);
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(body["aud"], AUD);
    assert_eq!(body["client_id"], owner.id());
    assert_eq!(body["sub"], owner.id());
    assert_eq!(body["iss"], BASE);
    assert!(body["exp"].is_i64() && body["iat"].is_i64());
    assert!(!reply.body.contains(&token));
}

#[tokio::test]
async fn jwt_token_has_string_aud_and_jti() {
    let h = signing_harness().await;
    let rs = h.register(cc(true)).await;
    let mut input = cc(false);
    input.access_token_format = AccessTokenFormat::Jwt;
    input.access_token_audiences = vec![ResourceUri::try_new(AUD).unwrap()];
    let owner = h.register(input).await;
    let token = issue(&h, &owner).await;
    let reply = h
        .send(form(
            "/introspect",
            Some(&basic(&rs)),
            &format!("token={token}"),
        ))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let body: Value = serde_json::from_str(&reply.body).unwrap();
    assert_eq!(body["active"], true);
    assert_eq!(body["aud"], AUD);
    assert!(body["jti"].as_str().is_some_and(|j| !j.is_empty()));

    // Revoking is reflected at once (F-7).
    let revoked = h
        .send(form(
            "/revoke",
            Some(&basic(&owner)),
            &format!("token={token}"),
        ))
        .await;
    assert_eq!(revoked.status, StatusCode::OK);
    let reply = h
        .send(form(
            "/introspect",
            Some(&basic(&rs)),
            &format!("token={token}"),
        ))
        .await;
    assert_eq!(reply.body, r#"{"active":false}"#);
}

#[tokio::test]
async fn unknown_and_revoked_tokens_are_inactive() {
    let h = Harness::new();
    let rs = h.register(cc(true)).await;
    let owner = h.register(cc(false)).await;
    let unknown = h
        .send(form(
            "/introspect",
            Some(&basic(&rs)),
            "token=no-such-token",
        ))
        .await;
    assert_eq!(unknown.status, StatusCode::OK);
    assert_eq!(unknown.body, r#"{"active":false}"#);
    assert_token_headers(&unknown);

    let token = issue(&h, &owner).await;
    h.send(form(
        "/revoke",
        Some(&basic(&owner)),
        &format!("token={token}"),
    ))
    .await;
    let reply = h
        .send(form(
            "/introspect",
            Some(&basic(&rs)),
            &format!("token={token}"),
        ))
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body, r#"{"active":false}"#);
}

#[tokio::test]
async fn caller_without_permission_gets_401() {
    let h = Harness::new();
    let denied = h.register(cc(false)).await;
    let basic_reply = h
        .send(form("/introspect", Some(&basic(&denied)), "token=x"))
        .await;
    assert_error(&basic_reply, StatusCode::UNAUTHORIZED, "invalid_client");
    assert_eq!(
        basic_reply.header("www-authenticate"),
        Some(r#"Basic realm="komainu""#)
    );

    let mut input = cc(false);
    input.auth_method = komainu_domain::TokenEndpointAuthMethod::ClientSecretPost;
    let post_client = h.register(input).await;
    let reply = h
        .send(form(
            "/introspect",
            None,
            &format!(
                "token=x&client_id={}&client_secret={}",
                post_client.id(),
                post_client.secret()
            ),
        ))
        .await;
    assert_error(&reply, StatusCode::UNAUTHORIZED, "invalid_client");
    assert!(reply.header("www-authenticate").is_none());
}

#[tokio::test]
async fn malformed_requests_are_400() {
    let h = Harness::new();
    let rs = h.register(cc(true)).await;
    let auth = basic(&rs);
    let json_type = h
        .send(post(
            "/introspect",
            "application/json",
            Some(&auth),
            None,
            r#"{"token":"x"}"#,
        ))
        .await;
    assert_error(&json_type, StatusCode::BAD_REQUEST, "invalid_request");
    let no_token = h.send(form("/introspect", Some(&auth), "")).await;
    assert_error(&no_token, StatusCode::BAD_REQUEST, "invalid_request");
    let duplicated = h
        .send(form("/introspect", Some(&auth), "token=a&token=b"))
        .await;
    assert_error(&duplicated, StatusCode::BAD_REQUEST, "invalid_request");
}

const JWT_TYPE: &str = "application/token-introspection+jwt";

fn introspect_request(auth: Option<&str>, accept: Option<&str>, body: &str) -> Request<Body> {
    post(
        "/introspect",
        "application/x-www-form-urlencoded",
        auth,
        accept,
        body,
    )
}

async fn signing_harness() -> Harness {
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
    h
}

fn decode_part(part: &str) -> Value {
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(part)
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn jwt_accept_header_gets_a_jwt() {
    let h = signing_harness().await;
    let rs = h.register(cc(true)).await;
    let owner = h.register(cc(false)).await;
    let token = issue(&h, &owner).await;
    let reply = h
        .send(introspect_request(
            Some(&basic(&rs)),
            Some(JWT_TYPE),
            &format!("token={token}"),
        ))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.header("content-type"), Some(JWT_TYPE));
    assert_eq!(reply.header("cache-control"), Some("no-store"));
    assert_eq!(reply.header("pragma"), Some("no-cache"));
    assert!(reply.header("vary").is_none());
    let parts: Vec<&str> = reply.body.split('.').collect();
    assert_eq!(parts.len(), 3, "{}", reply.body);
    assert_eq!(decode_part(parts[0])["typ"], "token-introspection+jwt");
    let payload = decode_part(parts[1]);
    assert_eq!(payload["aud"], rs.id());
    assert_eq!(payload["token_introspection"]["active"], true);
    assert!(!reply.body.contains(&token));

    // An unknown token is still a 200 JWT (F-7).
    let reply = h
        .send(introspect_request(
            Some(&basic(&rs)),
            Some(JWT_TYPE),
            "token=x",
        ))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.header("content-type"), Some(JWT_TYPE));
    let parts: Vec<&str> = reply.body.split('.').collect();
    assert_eq!(
        decode_part(parts[1])["token_introspection"],
        serde_json::json!({"active": false})
    );
}

#[tokio::test]
async fn other_accept_values_get_json() {
    let h = signing_harness().await;
    let rs = h.register(cc(true)).await;
    for accept in [None, Some("*/*"), Some("application/json")] {
        let reply = h
            .send(introspect_request(Some(&basic(&rs)), accept, "token=x"))
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{accept:?}");
        assert_token_headers(&reply);
        assert_eq!(reply.body, r#"{"active":false}"#);
    }
}

#[tokio::test]
async fn jwt_without_signing_is_a_500() {
    let h = Harness::new();
    let rs = h.register(cc(true)).await;
    let reply = h
        .send(introspect_request(
            Some(&basic(&rs)),
            Some(JWT_TYPE),
            "token=x",
        ))
        .await;
    assert_error(&reply, StatusCode::INTERNAL_SERVER_ERROR, "server_error");
}

#[tokio::test]
async fn jwt_by_a_caller_without_permission_is_401_json() {
    let h = signing_harness().await;
    let denied = h.register(cc(false)).await;
    let reply = h
        .send(introspect_request(
            Some(&basic(&denied)),
            Some(JWT_TYPE),
            "token=x",
        ))
        .await;
    assert_error(&reply, StatusCode::UNAUTHORIZED, "invalid_client");
}

#[tokio::test]
async fn requests_without_credentials_are_400() {
    let h = signing_harness().await;
    let rs = h.register(cc(true)).await;
    for accept in [None, Some(JWT_TYPE)] {
        for (auth, body) in [
            (None, "token=x"),
            (Some("Bearer xxx"), "token=x"),
            (None, "token=x&client_id=&client_secret="),
        ] {
            let reply = h.send(introspect_request(auth, accept, body)).await;
            assert_error(&reply, StatusCode::BAD_REQUEST, "invalid_request");
            assert!(reply.header("www-authenticate").is_none());
        }
    }
    // A failed attempt is still a 401.
    let wrong = format!("Basic {}", STANDARD.encode(format!("{}:wrong", rs.id())));
    let reply = h
        .send(introspect_request(Some(&wrong), None, "token=x"))
        .await;
    assert_error(&reply, StatusCode::UNAUTHORIZED, "invalid_client");
}

#[tokio::test]
async fn options_is_not_allowed() {
    let h = Harness::new();
    let reply = h
        .send(
            Request::builder()
                .method("OPTIONS")
                .uri("/introspect")
                .header(header::ORIGIN, "https://app.example")
                .header("access-control-request-method", "POST")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(reply.status, StatusCode::METHOD_NOT_ALLOWED);
    assert!(reply.header("access-control-allow-origin").is_none());
}
