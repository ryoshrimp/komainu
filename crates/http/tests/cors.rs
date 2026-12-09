//! CORS on `/token` and `/revoke` (browser-based-apps design F-5 to F-7, N-1, N-2).

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::*;
use komainu_domain::{GrantType, Origin};

const APP: &str = "https://app.example";
const EVIL: &str = "https://evil.example";

fn form(uri: &str, origin: Option<&str>, auth: Option<&str>, body: &str) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(origin) = origin {
        builder = builder.header(header::ORIGIN, origin);
    }
    if let Some(auth) = auth {
        builder = builder.header(header::AUTHORIZATION, auth);
    }
    builder.body(Body::from(body.to_owned())).unwrap()
}

fn options(uri: &str, origin: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder().method("OPTIONS").uri(uri);
    if let Some(origin) = origin {
        builder = builder
            .header(header::ORIGIN, origin)
            .header("access-control-request-method", "POST");
    }
    builder.body(Body::empty()).unwrap()
}

async fn spa(h: &Harness) -> String {
    let mut input = public(&[GrantType::AuthorizationCode], REDIRECT);
    input.allowed_origins = vec![Origin::try_new(APP.to_owned()).unwrap()];
    h.register(input).await.id()
}

fn bad_code(client_id: &str) -> String {
    format!(
        "grant_type=authorization_code&client_id={client_id}&code=nope&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&code_verifier=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    )
}

fn vary_has_origin(reply: &Reply) -> bool {
    reply
        .headers
        .get_all(header::VARY)
        .iter()
        .any(|v| v.to_str().unwrap().contains("Origin"))
}

#[tokio::test]
async fn preflight_answers_any_origin() {
    let h = Harness::with_public_clients();
    for uri in ["/token", "/revoke", "/par"] {
        let reply = h.send(options(uri, Some(EVIL))).await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{uri}");
        assert_eq!(reply.header("access-control-allow-origin"), Some(EVIL));
        assert_eq!(reply.header("access-control-allow-methods"), Some("POST"));
        assert_eq!(
            reply.header("access-control-allow-headers"),
            Some("Content-Type, DPoP")
        );
        assert_eq!(reply.header("access-control-max-age"), Some("600"));
        assert!(vary_has_origin(&reply));

        let reply = h.send(options(uri, None)).await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{uri}");
        assert_eq!(reply.header("access-control-allow-origin"), None);
        assert!(!vary_has_origin(&reply));
    }
}

#[tokio::test]
async fn allowed_origin_gets_cors_on_error_response() {
    let h = Harness::with_public_clients();
    let id = spa(&h).await;
    let reply = h
        .send(form("/token", Some(APP), None, &bad_code(&id)))
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert!(reply.body.contains("\"error\":\"invalid_grant\""));
    assert_eq!(reply.header("access-control-allow-origin"), Some(APP));
    assert!(vary_has_origin(&reply));
    assert_eq!(reply.header("access-control-allow-credentials"), None);
}

#[tokio::test]
async fn disallowed_origin_is_processed_without_cors() {
    let h = Harness::with_public_clients();
    let id = spa(&h).await;
    let reply = h
        .send(form("/token", Some(EVIL), None, &bad_code(&id)))
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert!(reply.body.contains("\"error\":\"invalid_grant\""));
    assert_eq!(reply.header("access-control-allow-origin"), None);
    assert!(vary_has_origin(&reply));
}

#[tokio::test]
async fn early_return_error_still_varies_on_origin() {
    let h = Harness::with_public_clients();
    let reply = h
        .send(form(
            "/token",
            Some(APP),
            None,
            "grant_type=authorization_code",
        ))
        .await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply.header("access-control-allow-origin"), None);
    assert!(vary_has_origin(&reply));
}

#[tokio::test]
async fn confidential_client_gets_no_cors() {
    let h = Harness::with_public_clients();
    let mut input = confidential(&[GrantType::ClientCredentials]);
    input.redirect_uris.clear();
    let c = h.register(input).await;
    let auth = format!(
        "Basic {}",
        STANDARD.encode(format!("{}:{}", c.id(), c.secret()))
    );
    let reply = h
        .send(form(
            "/token",
            Some(APP),
            Some(&auth),
            "grant_type=client_credentials",
        ))
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.header("access-control-allow-origin"), None);
}

#[tokio::test]
async fn without_origin_nothing_is_added() {
    let h = Harness::with_public_clients();
    let id = spa(&h).await;
    let reply = h.send(form("/token", None, None, &bad_code(&id))).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(reply.header("access-control-allow-origin"), None);
    assert!(!vary_has_origin(&reply));
}

#[tokio::test]
async fn revoke_allowed_origin_gets_cors() {
    let h = Harness::with_public_clients();
    let id = spa(&h).await;
    let reply = h
        .send(form(
            "/revoke",
            Some(APP),
            None,
            &format!("client_id={id}&token=whatever"),
        ))
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.header("access-control-allow-origin"), Some(APP));
    assert!(vary_has_origin(&reply));
}

#[tokio::test]
async fn authorization_code_flow_returns_cors_on_success() {
    let h = Harness::with_public_clients();
    let id = spa(&h).await;
    h.create_user("alice").await;
    let started = h.send(get(&authorize_uri(&id, ""), "")).await;
    let rid = query_param(started.location(), "request_id").unwrap();
    let csrf = started.cookie_value("komainu_csrf").unwrap();
    let csrf_cookie = format!("komainu_csrf={csrf}");
    let login = h
        .send(post_form(
            "/login",
            &csrf_cookie,
            &format!("request_id={rid}&csrf_token={csrf}&username=alice&password=correct+horse"),
        ))
        .await;
    let session = login.cookie_value("komainu_session").unwrap();
    let decision = h
        .send(post_form(
            "/authorize/decision",
            &format!("{csrf_cookie}; komainu_session={session}"),
            &format!("request_id={rid}&csrf_token={csrf}&decision=approve"),
        ))
        .await;
    let code = query_param(decision.location(), "code").unwrap();
    let reply = h
        .send(form(
            "/token",
            Some(APP),
            None,
            &bad_code(&id).replace("code=nope", &format!("code={code}")),
        ))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(reply.header("access-control-allow-origin"), Some(APP));
    assert!(vary_has_origin(&reply));
}

#[tokio::test]
async fn unparseable_origin_is_processed_without_cors_or_vary() {
    let h = Harness::with_public_clients();
    let id = spa(&h).await;
    let reply = h
        .send(form("/token", Some("null"), None, &bad_code(&id)))
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert!(reply.body.contains("\"error\":\"invalid_grant\""));
    assert_eq!(reply.header("access-control-allow-origin"), None);
    assert!(!vary_has_origin(&reply));
}
