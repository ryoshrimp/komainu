//! The configured Content-Security-Policy reaches HTML responses only (design F-6), and
//! login and consent screens of a client with `frame_ancestors` may be framed
//! (framing-and-pkce-reuse design F-4 to F-7).

mod common;

use axum::http::StatusCode;
use common::*;
use komainu_domain::{GrantType, Origin};
use komainu_http::{ContentSecurityPolicy, HttpConfig};
use komainu_testkit::TestEnv;

fn harness(policy: ContentSecurityPolicy) -> Harness {
    let config = HttpConfig::new(BASE)
        .unwrap()
        .with_content_security_policy(policy);
    Harness::from_config(TestEnv::new(app_config()), config)
}

#[tokio::test]
async fn custom_policy_is_sent_with_html_and_frame_ancestors_none() {
    let policy =
        ContentSecurityPolicy::custom("default-src 'none'; img-src https://cdn.example").unwrap();
    let h = harness(policy);
    let reply = h.send(get("/login?request_id=x", "")).await;
    assert_eq!(
        reply.header("content-security-policy"),
        Some("default-src 'none'; img-src https://cdn.example; frame-ancestors 'none'")
    );
    assert_eq!(reply.header("x-frame-options"), Some("DENY"));
}

#[tokio::test]
async fn default_policy_is_strict() {
    let h = harness(ContentSecurityPolicy::strict());
    let reply = h.send(get("/login?request_id=x", "")).await;
    assert_eq!(
        reply.header("content-security-policy"),
        Some("default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
    );
}

#[tokio::test]
async fn json_responses_carry_no_policy() {
    let h = harness(ContentSecurityPolicy::strict());
    let reply = h
        .send(post_form("/token", "", "grant_type=authorization_code"))
        .await;
    assert_eq!(reply.header("content-security-policy"), None);
}

const FRAMED_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors https://app.example https://b.example";

async fn framed_client(h: &Harness, frame_ancestors: &[&str]) -> Registered {
    h.create_user("alice").await;
    let mut input = confidential(&[GrantType::AuthorizationCode]);
    input.frame_ancestors = frame_ancestors
        .iter()
        .map(|o| Origin::try_new(*o).unwrap())
        .collect();
    h.register(input).await
}

fn assert_framed(reply: &Reply, csp: &str) {
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.header("x-frame-options"), None);
    assert_eq!(reply.header("content-security-policy"), Some(csp));
    assert_eq!(reply.header("cache-control"), Some("no-store"));
}

fn assert_denied(reply: &Reply) {
    assert_eq!(reply.header("x-frame-options"), Some("DENY"));
    assert_eq!(
        reply.header("content-security-policy"),
        Some("default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
    );
}

/// Starts a request; returns the request ID and the CSRF cookie header.
async fn start(h: &Harness, client: &Registered) -> (String, String) {
    let (_, challenge) = komainu_testkit::pkce::fresh_pair();
    let uri = authorize_uri(&client.id(), "").replace(CODE_CHALLENGE, &challenge);
    let reply = h.send(get(&uri, "")).await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    let request_id = query_param(reply.location(), "request_id").unwrap();
    let csrf = reply.cookie_value("komainu_csrf").unwrap();
    (request_id, csrf)
}

fn login_body(request_id: &str, csrf: &str, password: &str) -> String {
    format!(
        "request_id={request_id}&csrf_token={csrf}&username=alice&password={}",
        password.replace(' ', "+")
    )
}

#[tokio::test]
async fn login_and_consent_screens_are_framable_for_the_client() {
    let h = Harness::new();
    let client = framed_client(&h, &["https://app.example", "https://b.example"]).await;
    let (request_id, csrf) = start(&h, &client).await;
    let csrf_cookie = format!("komainu_csrf={csrf}");

    let login = h
        .send(get(
            &format!("/login?request_id={request_id}"),
            &csrf_cookie,
        ))
        .await;
    assert_framed(&login, FRAMED_CSP);

    let failed = h
        .send(post_form(
            "/login",
            &csrf_cookie,
            &login_body(&request_id, &csrf, "wrong password"),
        ))
        .await;
    assert_framed(&failed, FRAMED_CSP);

    let ok = h
        .send(post_form(
            "/login",
            &csrf_cookie,
            &login_body(&request_id, &csrf, PASSWORD),
        ))
        .await;
    let cookies = format!(
        "{csrf_cookie}; komainu_session={}",
        ok.cookie_value("komainu_session").unwrap()
    );
    let consent = h
        .send(get(
            &format!("/authorize/resume?request_id={request_id}"),
            &cookies,
        ))
        .await;
    assert!(consent.body.contains("Read your data"));
    assert_framed(&consent, FRAMED_CSP);

    // A new request while signed in shows the consent screen from `/authorize` itself.
    let (_, challenge) = komainu_testkit::pkce::fresh_pair();
    let uri = authorize_uri(&client.id(), "").replace(CODE_CHALLENGE, &challenge);
    let direct = h.send(get(&uri, &cookies)).await;
    assert!(direct.body.contains("Read your data"));
    assert_framed(&direct, FRAMED_CSP);
}

#[tokio::test]
async fn framed_screens_use_the_custom_policy() {
    let config = HttpConfig::new(BASE)
        .unwrap()
        .with_content_security_policy(ContentSecurityPolicy::custom("default-src 'self'").unwrap());
    let h = Harness::from_config(TestEnv::new(app_config()), config);
    let client = framed_client(&h, &["https://app.example", "https://b.example"]).await;
    let (request_id, csrf) = start(&h, &client).await;
    let login = h
        .send(get(
            &format!("/login?request_id={request_id}"),
            &format!("komainu_csrf={csrf}"),
        ))
        .await;
    assert_framed(
        &login,
        "default-src 'self'; frame-ancestors https://app.example https://b.example",
    );
}

#[tokio::test]
async fn other_screens_stay_denied() {
    let h = Harness::new();
    let client = framed_client(&h, &[]).await;
    let (request_id, csrf) = start(&h, &client).await;
    let login = h
        .send(get(
            &format!("/login?request_id={request_id}"),
            &format!("komainu_csrf={csrf}"),
        ))
        .await;
    assert_eq!(login.status, StatusCode::OK);
    assert_denied(&login);

    let error = h.send(get("/login?request_id=nope", "")).await;
    assert_eq!(error.status, StatusCode::BAD_REQUEST);
    assert_denied(&error);

    let logged_out = h.send(post_form("/logout", "", "")).await;
    assert_denied(&logged_out);

    // The consent screen of a client without `frame_ancestors`.
    let ok = h
        .send(post_form(
            "/login",
            &format!("komainu_csrf={csrf}"),
            &login_body(&request_id, &csrf, PASSWORD),
        ))
        .await;
    let cookies = format!(
        "komainu_csrf={csrf}; komainu_session={}",
        ok.cookie_value("komainu_session").unwrap()
    );
    let consent = h
        .send(get(
            &format!("/authorize/resume?request_id={request_id}"),
            &cookies,
        ))
        .await;
    assert!(consent.body.contains("Read your data"));
    assert_eq!(consent.status, StatusCode::OK);
    assert_denied(&consent);

    // An unknown client_id at `/authorize` is a non-redirectable error screen.
    let unknown = h.send(get(&authorize_uri("no-such-client", ""), "")).await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST);
    assert_denied(&unknown);
}
