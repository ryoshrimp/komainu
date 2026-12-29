//! The responses of requests that the login session no longer satisfies: the CSRF cookie of
//! `/authorize/decision`, and the answers of `prompt=none`.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use komainu_application::{RegistrationMode, RegistrationPolicy, RegistrationService};
use komainu_domain::GrantType;
use komainu_http::HttpConfig;
use komainu_testkit::TestEnv;
use serde_json::{Value, json};
use time::Duration;

fn harness() -> Harness {
    let env = TestEnv::new(
        app_config()
            .with_allow_public_clients(true)
            .with_registration(RegistrationPolicy::new(RegistrationMode::Open)),
    );
    let service = RegistrationService::new(env.deps.clone());
    let config = HttpConfig::new(BASE).unwrap().with_cookie_secure(false);
    let harness = Harness::from_config(env, config);
    let state = harness.state.clone().with_registration(service);
    Harness {
        router: komainu_http::router(state.clone()),
        state,
        ..harness
    }
}

/// The `client_id` of a dynamically registered public client.
async fn dynamic_client(h: &Harness) -> String {
    let metadata = json!({
        "redirect_uris": [REDIRECT],
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code"],
        "response_types": ["code"],
        "client_name": "App",
    });
    let request = Request::builder()
        .method("POST")
        .uri("/register")
        .header("content-type", "application/json")
        .body(Body::from(metadata.to_string()))
        .unwrap();
    let reply = h.send(request).await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    let body: Value = serde_json::from_str(&reply.body).unwrap();
    body["client_id"].as_str().unwrap().to_owned()
}

async fn admin_client(h: &Harness) -> String {
    h.register(confidential(&[GrantType::AuthorizationCode]))
        .await
        .id()
}

struct Started {
    request_id: String,
    csrf: String,
}

async fn start(h: &Harness, client_id: &str, extra: &str, session: &str) -> (Reply, Started) {
    let reply = h.send(get(&authorize_uri(client_id, extra), session)).await;
    let request_id = match reply.header("location") {
        Some(location) => query_param(location, "request_id").unwrap(),
        None => {
            let (_, rest) = reply
                .body
                .split_once("name=\"request_id\" value=\"")
                .expect("a form with the request id");
            rest.split('"').next().unwrap().to_owned()
        }
    };
    let csrf = reply.cookie_value("komainu_csrf").expect("csrf cookie");
    (reply, Started { request_id, csrf })
}

/// Signs `alice` in for the request and returns the session cookie.
async fn sign_in(h: &Harness, s: &Started) -> String {
    let body = format!(
        "request_id={}&csrf_token={}&username=alice&password=correct+horse",
        s.request_id, s.csrf
    );
    let login = h
        .send(post_form(
            "/login",
            &format!("komainu_csrf={}", s.csrf),
            &body,
        ))
        .await;
    assert_eq!(login.status, StatusCode::SEE_OTHER);
    format!(
        "komainu_session={}",
        login.cookie_value("komainu_session").unwrap()
    )
}

async fn decide(h: &Harness, s: &Started, session: &str) -> Reply {
    h.send(post_form(
        "/authorize/decision",
        &format!("komainu_csrf={}; {session}", s.csrf),
        &format!(
            "request_id={}&csrf_token={}&decision=approve",
            s.request_id, s.csrf
        ),
    ))
    .await
}

/// A request with `max_age=200` shown to a 70 second old session, approved 140 seconds later:
/// `/authorize/decision` sends the user to the login screen. Returns the request and the now
/// stale session.
async fn outlived_consent(h: &Harness, client_id: &str) -> (Started, String) {
    h.create_user("alice").await;
    let (_, first) = start(h, client_id, "", "").await;
    let session = sign_in(h, &first).await;
    h.env.clock.advance(Duration::seconds(70));
    let (consent, s) = start(h, client_id, "&max_age=200", &session).await;
    assert_eq!(consent.status, StatusCode::OK);
    h.env.clock.advance(Duration::seconds(140));

    let reply = decide(h, &s, &session).await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert_eq!(
        reply.location(),
        format!("{BASE}/login?request_id={}", s.request_id)
    );
    assert_eq!(reply.set_cookie("komainu_csrf"), None);
    (s, session)
}

#[tokio::test]
async fn a_decision_that_ends_at_the_client_deletes_the_csrf_cookie() {
    let h = harness();
    let client = admin_client(&h).await;
    let (s, stale) = outlived_consent(&h, &client).await;
    // The user signs in for this request, but the old session is presented.
    sign_in(&h, &s).await;

    let reply = decide(&h, &s, &stale).await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert_eq!(
        query_param(reply.location(), "error").as_deref(),
        Some("login_required")
    );
    let cookie = reply.set_cookie("komainu_csrf").unwrap();
    assert!(cookie.contains("Max-Age=0"), "{cookie}");
}

#[tokio::test]
async fn a_decision_that_ends_at_the_confirmation_keeps_the_csrf_cookie() {
    let h = harness();
    let client = dynamic_client(&h).await;
    let (s, stale) = outlived_consent(&h, &client).await;
    sign_in(&h, &s).await;

    let reply = decide(&h, &s, &stale).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(reply.body.contains("/authorize/error-redirect"));
    assert_eq!(reply.set_cookie("komainu_csrf"), None);

    let confirmed = h
        .send(post_form(
            "/authorize/error-redirect",
            &format!("komainu_csrf={}; {stale}", s.csrf),
            &format!("request_id={}&csrf_token={}", s.request_id, s.csrf),
        ))
        .await;
    assert_eq!(confirmed.status, StatusCode::SEE_OTHER);
    assert_eq!(
        query_param(confirmed.location(), "error").as_deref(),
        Some("login_required")
    );
}

#[tokio::test]
async fn prompt_none_without_a_session_redirects_only_admin_clients() {
    let h = harness();
    let client = admin_client(&h).await;
    let reply = h
        .send(get(&authorize_uri(&client, "&prompt=none"), ""))
        .await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert_eq!(
        query_param(reply.location(), "error").as_deref(),
        Some("login_required")
    );

    let client = dynamic_client(&h).await;
    let reply = h
        .send(get(&authorize_uri(&client, "&prompt=none"), ""))
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(reply.header("location"), None);
    assert!(reply.body.contains("Sign-in could not be completed."));
}
