//! The Device Authorization Grant (RFC 8628) over HTTP: `POST /device_authorization` and the
//! screens of `/device`.

mod common;

use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use common::*;
use komainu_application::{AuthorizationDetailTypeDefinition, DeviceAuthorizationConfig};
use komainu_domain::{AuthorizationDetailType, GrantType, UserCode};
use komainu_http::HttpConfig;
use komainu_testkit::TestEnv;
use serde_json::Value;
use time::Duration;

const URN: &str = "urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code";
const SESSION: &str = "komainu_session";
const LOGIN_CSRF: &str = "komainu_device_csrf";

fn harness(complete: bool) -> Harness {
    let mut config = app_config()
        .with_allow_public_clients(true)
        .with_authorization_details_types(vec![AuthorizationDetailTypeDefinition {
            detail_type: AuthorizationDetailType::try_new("payment").unwrap(),
            description: "Make a payment".to_owned(),
        }]);
    config.device_authorization =
        Some(DeviceAuthorizationConfig::new().with_verification_uri_complete(complete));
    Harness::from_config(TestEnv::new(config), HttpConfig::new(BASE).unwrap())
}

/// A public client that may only use `device_code`.
async fn device_client(h: &Harness) -> String {
    let mut input = public(&[GrantType::DeviceCode], REDIRECT);
    input.redirect_uris.clear();
    h.register(input).await.id()
}

async fn setup(complete: bool) -> (Harness, String) {
    let h = harness(complete);
    let client = device_client(&h).await;
    h.create_user("alice").await;
    (h, client)
}

struct Issued {
    device_code: String,
    user_code: String,
}

async fn issue(h: &Harness, client: &str) -> Issued {
    let reply = h
        .send(post_form(
            "/device_authorization",
            "",
            &format!("client_id={client}"),
        ))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let json: Value = serde_json::from_str(&reply.body).unwrap();
    Issued {
        device_code: json["device_code"].as_str().unwrap().to_owned(),
        user_code: json["user_code"].as_str().unwrap().to_owned(),
    }
}

/// The `error` of a poll, or "" for a token response.
async fn poll(h: &Harness, client: &str, issued: &Issued) -> String {
    h.env.clock.advance(Duration::seconds(30));
    let body = format!(
        "grant_type={URN}&client_id={client}&device_code={}",
        issued.device_code
    );
    let reply = h.send(post_form("/token", "", &body)).await;
    let json: Value = serde_json::from_str(&reply.body).unwrap();
    json["error"].as_str().unwrap_or_default().to_owned()
}

fn hidden(body: &str, name: &str) -> String {
    let marker = format!("name=\"{name}\" value=\"");
    let start = body.find(&marker).expect(name) + marker.len();
    let end = start + body[start..].find('"').unwrap();
    body[start..end].to_owned()
}

struct Browser {
    /// The `Cookie` header of the session.
    cookie: String,
    csrf: String,
}

async fn sign_in(h: &Harness) -> Browser {
    let page = h.send(get("/device", "")).await;
    let csrf = page.cookie_value(LOGIN_CSRF).unwrap();
    let reply = h
        .send(post_form(
            "/device/login",
            &format!("{LOGIN_CSRF}={csrf}"),
            &format!("csrf_token={csrf}&username=alice&password=correct+horse"),
        ))
        .await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER, "{}", reply.body);
    let cookie = format!("{SESSION}={}", reply.cookie_value(SESSION).unwrap());
    let page = h.send(get("/device", &cookie)).await;
    Browser {
        csrf: hidden(&page.body, "csrf_token"),
        cookie,
    }
}

async fn enter(h: &Harness, b: &Browser, user_code: &str) -> Reply {
    let body = format!("csrf_token={}&user_code={user_code}", b.csrf);
    h.send(post_form("/device", &b.cookie, &body)).await
}

async fn decide(h: &Harness, b: &Browser, user_code: &str, decision: &str) -> Reply {
    let body = format!(
        "csrf_token={}&user_code={user_code}&decision={decision}",
        b.csrf
    );
    h.send(post_form("/device/decision", &b.cookie, &body))
        .await
}

fn assert_screen(reply: &Reply, status: StatusCode, text: &str) {
    assert_eq!(reply.status, status, "{}", reply.body);
    assert!(reply.body.contains(text), "{text}: {}", reply.body);
    assert_eq!(reply.header("cache-control"), Some("no-store"));
    assert_eq!(reply.header("x-frame-options"), Some("DENY"));
    assert!(
        reply
            .header("content-security-policy")
            .unwrap()
            .contains("frame-ancestors 'none'")
    );
}

#[tokio::test]
async fn routes_do_not_exist_while_the_flow_is_off() {
    let h = Harness::new();
    for request in [
        post_form("/device_authorization", "", "client_id=x"),
        get("/device", ""),
        post_form("/device", "", ""),
        post_form("/device/login", "", ""),
        post_form("/device/decision", "", ""),
    ] {
        assert_eq!(h.send(request).await.status, StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
async fn issues_codes_with_the_headers_of_a_token_response() {
    for complete in [false, true] {
        let (h, client) = setup(complete).await;
        let reply = h
            .send(post_form(
                "/device_authorization",
                "",
                &format!("client_id={client}&scope=read&resource=&unknown=1"),
            ))
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        assert_eq!(
            reply.header("content-type"),
            Some("application/json;charset=UTF-8")
        );
        assert_eq!(reply.header("cache-control"), Some("no-store"));
        assert_eq!(reply.header("pragma"), Some("no-cache"));
        let json: Value = serde_json::from_str(&reply.body).unwrap();
        assert_eq!(json["device_code"].as_str().unwrap().len(), 43);
        let user_code = json["user_code"].as_str().unwrap();
        assert_eq!(user_code.len(), 9);
        assert_eq!(json["verification_uri"], format!("{BASE}/device"));
        assert_eq!(json["expires_in"], 600);
        assert_eq!(json["interval"], 5);
        let link = json.get("verification_uri_complete");
        if complete {
            assert_eq!(
                link.unwrap(),
                &format!("{BASE}/device?user_code={user_code}")
            );
        } else {
            assert!(link.is_none());
        }
    }
}

#[tokio::test]
async fn device_authorization_errors() {
    let (h, client) = setup(false).await;
    let other = h
        .register(public(&[GrantType::AuthorizationCode], REDIRECT))
        .await
        .id();
    let id = format!("client_id={client}");
    let cases = [
        (format!("{id}&scope=read&scope=read"), "invalid_request"),
        (format!("{id}&{id}"), "invalid_request"),
        (format!("{id}&client_assertion=x"), "invalid_request"),
        (format!("client_id={other}"), "unauthorized_client"),
        (format!("{id}&scope=admin"), "invalid_scope"),
        (format!("{id}&resource=nope"), "invalid_target"),
        (
            format!("{id}&resource=https%3A%2F%2Fapi.example"),
            "invalid_target",
        ),
        (
            format!("{id}&authorization_details=%7B"),
            "invalid_authorization_details",
        ),
    ];
    for (body, error) in cases {
        let reply = h.send(post_form("/device_authorization", "", &body)).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(reply.header("cache-control"), Some("no-store"));
        let json: Value = serde_json::from_str(&reply.body).unwrap();
        assert_eq!(json["error"], error, "{body}");
        assert!(json["error_description"].is_string());
    }

    let not_a_form = Request::builder()
        .method("POST")
        .uri("/device_authorization")
        .body(Body::from(id.clone()))
        .unwrap();
    let reply = h.send(not_a_form).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert!(reply.body.contains("invalid_request"));

    let mut basic = post_form("/device_authorization", "", "");
    basic
        .headers_mut()
        .insert("authorization", "Basic eDp5".parse().unwrap());
    let reply = h.send(basic).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        reply.header("www-authenticate"),
        Some(r#"Basic realm="komainu""#)
    );
    assert!(reply.body.contains("invalid_client"));

    h.env.store.fail_next();
    let reply = h.send(post_form("/device_authorization", "", &id)).await;
    assert_eq!(reply.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(reply.body.contains("server_error"));
}

#[tokio::test]
async fn signs_in_enters_the_code_and_allows_the_device() {
    let (h, client) = setup(false).await;
    let issued = issue(&h, &client).await;

    let page = h.send(get("/device", "")).await;
    assert_screen(&page, StatusCode::OK, "Sign in to connect a device");
    let line = page.set_cookie(LOGIN_CSRF).unwrap();
    for attribute in [
        "HttpOnly",
        "SameSite=Lax",
        "Path=/",
        "Max-Age=600",
        "Secure",
    ] {
        assert!(line.contains(attribute), "{line}");
    }
    let csrf = page.cookie_value(LOGIN_CSRF).unwrap();
    assert_eq!(csrf.len(), 43);
    assert_eq!(hidden(&page.body, "csrf_token"), csrf);
    let cookie = format!("{LOGIN_CSRF}={csrf}");
    // Another tab gets the same value.
    let again = h.send(get("/device", &cookie)).await;
    assert_eq!(again.cookie_value(LOGIN_CSRF).unwrap(), csrf);

    let wrong = h
        .send(post_form(
            "/device/login",
            &cookie,
            &format!("csrf_token={csrf}&username=alice&password=nope"),
        ))
        .await;
    assert_screen(&wrong, StatusCode::OK, "Invalid username or password.");
    assert!(wrong.set_cookie(SESSION).is_none());

    let reply = h
        .send(post_form(
            "/device/login",
            &cookie,
            &format!("csrf_token={csrf}&username=alice&password=correct+horse"),
        ))
        .await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert_eq!(reply.location(), format!("{BASE}/device"));
    assert!(reply.set_cookie(LOGIN_CSRF).unwrap().contains("Max-Age=0"));

    let browser = sign_in(&h).await;
    let page = h.send(get("/device", &browser.cookie)).await;
    assert_screen(
        &page,
        StatusCode::OK,
        "Enter the code shown on your device.",
    );

    let confirm = enter(&h, &browser, &issued.user_code).await;
    assert_screen(&confirm, StatusCode::OK, "Example App wants to access");
    assert!(confirm.body.contains(&issued.user_code));
    // A reload shows the same screen.
    let reload = enter(&h, &browser, &issued.user_code).await;
    assert_eq!(reload.body, confirm.body);

    let done = decide(&h, &browser, &issued.user_code, "approve").await;
    assert_screen(&done, StatusCode::OK, "Device connected");
    assert_eq!(poll(&h, &client, &issued).await, "");

    let decided = decide(&h, &browser, &issued.user_code, "deny").await;
    assert_screen(
        &decided,
        StatusCode::BAD_REQUEST,
        "This code has expired or was already used.",
    );
}

#[tokio::test]
async fn denies_the_device() {
    let (h, client) = setup(false).await;
    let issued = issue(&h, &client).await;
    let browser = sign_in(&h).await;
    enter(&h, &browser, &issued.user_code).await;
    let done = decide(&h, &browser, &issued.user_code, "deny").await;
    assert_screen(&done, StatusCode::OK, "Request denied");
    assert_eq!(poll(&h, &client, &issued).await, "access_denied");
}

#[tokio::test]
async fn a_code_the_user_did_not_enter_cannot_be_decided() {
    let (h, client) = setup(false).await;
    let issued = issue(&h, &client).await;
    let browser = sign_in(&h).await;
    let reply = decide(&h, &browser, &issued.user_code, "approve").await;
    assert_screen(
        &reply,
        StatusCode::BAD_REQUEST,
        "This code has expired or was already used.",
    );
    assert_eq!(poll(&h, &client, &issued).await, "authorization_pending");
}

#[tokio::test]
async fn an_expired_code_cannot_be_decided() {
    let (h, client) = setup(false).await;
    let issued = issue(&h, &client).await;
    let browser = sign_in(&h).await;
    enter(&h, &browser, &issued.user_code).await;
    h.env.clock.advance(Duration::seconds(600));
    let reply = decide(&h, &browser, &issued.user_code, "approve").await;
    assert_screen(
        &reply,
        StatusCode::BAD_REQUEST,
        "This code has expired or was already used.",
    );
}

#[tokio::test]
async fn wrong_codes_are_shown_again_and_then_limited() {
    let (h, client) = setup(false).await;
    let issued = issue(&h, &client).await;
    let browser = sign_in(&h).await;

    let long = "%22%3E".repeat(40);
    let reply = enter(&h, &browser, &long).await;
    assert_screen(
        &reply,
        StatusCode::OK,
        "This code is not valid or has expired.",
    );
    assert!(!reply.body.contains("\">\">"));
    assert_eq!(reply.body.matches("&#34;&#62;").count(), 32);
    // An empty code is a mistake too.
    for code in ["", "BBBB", "BBBB", "BBBB"] {
        let reply = enter(&h, &browser, code).await;
        assert_screen(
            &reply,
            StatusCode::OK,
            "This code is not valid or has expired.",
        );
    }
    h.env.clock.advance(Duration::milliseconds(500));
    let blocked = enter(&h, &browser, &issued.user_code).await;
    assert_screen(
        &blocked,
        StatusCode::TOO_MANY_REQUESTS,
        "Too many wrong codes. Try again in 15 minutes.",
    );
    assert_eq!(blocked.header("retry-after"), Some("900"));
    assert_eq!(hidden(&blocked.body, "csrf_token"), browser.csrf);
    assert!(blocked.body.contains("name=\"user_code\" value=\"\""));
}

#[tokio::test]
async fn forms_without_the_session_csrf_token_change_nothing() {
    let (h, client) = setup(false).await;
    let issued = issue(&h, &client).await;
    let browser = sign_in(&h).await;
    let other = sign_in(&h).await;
    assert_ne!(browser.csrf, other.csrf);
    let login_value = "A".repeat(43);
    let code = &issued.user_code;
    let cookies = format!("{}; {LOGIN_CSRF}={login_value}", browser.cookie);

    let tokens = [
        format!("csrf_token={}&", other.csrf),
        format!("csrf_token={login_value}&"),
        String::new(),
        format!("csrf_token={0}&csrf_token={0}&", browser.csrf),
    ];
    let reject = async |path: &str, user_code: &str| {
        for token in &tokens {
            let body = format!("{token}user_code={user_code}&decision=approve");
            let reply = h.send(post_form(path, &cookies, &body)).await;
            assert_screen(&reply, StatusCode::BAD_REQUEST, "The form has expired.");
        }
    };

    // Before the code is entered: a rejected form neither binds it to the user nor counts a
    // mistake.
    reject("/device", code).await;
    reject("/device", "BBBB").await;
    {
        let mut uow = h.env.deps.store.begin().await.unwrap();
        let row = uow
            .device_authorizations()
            .find_by_user_code_for_update(&UserCode::parse(code).unwrap().hash())
            .await
            .unwrap()
            .unwrap();
        assert!(row.subject().is_none());
    }

    enter(&h, &browser, code).await;
    reject("/device/decision", code).await;
    assert_eq!(poll(&h, &client, &issued).await, "authorization_pending");

    // All five mistakes are still left.
    for _ in 0..5 {
        let reply = enter(&h, &browser, "BBBB").await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    }
    let blocked = enter(&h, &browser, "BBBB").await;
    assert_eq!(blocked.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn malformed_forms_and_missing_sessions() {
    let (h, _) = setup(false).await;
    let browser = sign_in(&h).await;
    let csrf = &browser.csrf;
    let not_found = "This code has expired or was already used.";
    for (path, body) in [
        ("/device", format!("csrf_token={csrf}")),
        (
            "/device",
            format!("csrf_token={csrf}&user_code=a&user_code=b"),
        ),
        ("/device/decision", format!("csrf_token={csrf}&user_code=a")),
        (
            "/device/decision",
            format!("csrf_token={csrf}&user_code=a&decision=maybe"),
        ),
        (
            "/device/decision",
            format!("csrf_token={csrf}&decision=deny"),
        ),
    ] {
        let reply = h.send(post_form(path, &browser.cookie, &body)).await;
        assert_screen(&reply, StatusCode::BAD_REQUEST, not_found);
    }
    for path in ["/device", "/device/login", "/device/decision"] {
        let request = Request::builder()
            .method("POST")
            .uri(path)
            .body(Body::empty())
            .unwrap();
        assert_screen(&h.send(request).await, StatusCode::BAD_REQUEST, not_found);
    }
    // The session is checked before the CSRF token.
    for path in ["/device", "/device/decision"] {
        let reply = h.send(post_form(path, "", "csrf_token=x")).await;
        assert_eq!(reply.status, StatusCode::SEE_OTHER);
        assert_eq!(reply.location(), format!("{BASE}/device"));
    }
}

#[tokio::test]
async fn login_needs_its_own_csrf_cookie() {
    let (h, _) = setup(false).await;
    let value = "A".repeat(43);
    let form = format!("csrf_token={value}&username=alice&password=correct+horse");
    for cookie in [
        String::new(),
        format!("{LOGIN_CSRF}={}", "B".repeat(43)),
        format!("komainu_csrf={value}"),
    ] {
        let reply = h.send(post_form("/device/login", &cookie, &form)).await;
        assert_screen(&reply, StatusCode::BAD_REQUEST, "The form has expired.");
        assert!(reply.set_cookie(SESSION).is_none());
    }
    // A value the server would not make is replaced.
    for bad in ["short", &"!".repeat(43)] {
        let cookie = format!("{LOGIN_CSRF}={bad}");
        let page = h.send(get("/device", &cookie)).await;
        let fresh = page.cookie_value(LOGIN_CSRF).unwrap();
        assert_ne!(fresh, bad);
        assert_eq!(fresh.len(), 43);
        let form = format!("csrf_token={bad}&username=alice&password=correct+horse");
        let reply = h.send(post_form("/device/login", &cookie, &form)).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn an_authorize_flow_in_another_tab_goes_on() {
    let h = harness(false);
    h.create_user("alice").await;
    let client = h
        .register(public(&[GrantType::AuthorizationCode], REDIRECT))
        .await
        .id();
    let start = h.send(get(&authorize_uri(&client, ""), "")).await;
    let csrf = start.cookie_value("komainu_csrf").unwrap();
    let request_id = query_param(start.location(), "request_id").unwrap();

    let device = h
        .send(get("/device", &format!("komainu_csrf={csrf}")))
        .await;
    assert!(device.set_cookie("komainu_csrf").is_none());

    let login = h
        .send(post_form(
            "/login",
            &format!("komainu_csrf={csrf}"),
            &format!(
                "request_id={request_id}&csrf_token={csrf}&username=alice&password=correct+horse"
            ),
        ))
        .await;
    assert_eq!(login.status, StatusCode::SEE_OTHER, "{}", login.body);
}

#[tokio::test]
async fn a_linked_code_is_carried_only_when_enabled() {
    for complete in [false, true] {
        let (h, client) = setup(complete).await;
        let issued = issue(&h, &client).await;
        let typed = issued.user_code.replace('-', "").to_lowercase();
        let uri = format!("/device?user_code={typed}");

        let page = h.send(get(&uri, "")).await;
        let csrf = page.cookie_value(LOGIN_CSRF).unwrap();
        assert_eq!(page.body.contains(&issued.user_code), complete);
        let form =
            format!("csrf_token={csrf}&username=alice&password=correct+horse&user_code={typed}");
        let cookie = format!("{LOGIN_CSRF}={csrf}");
        let reply = h.send(post_form("/device/login", &cookie, &form)).await;
        let expected = if complete {
            format!("{BASE}/device?user_code={}", issued.user_code)
        } else {
            format!("{BASE}/device")
        };
        assert_eq!(reply.location(), expected);

        let browser = sign_in(&h).await;
        let page = h.send(get(&uri, &browser.cookie)).await;
        assert_eq!(page.body.contains(&issued.user_code), complete);
        assert_eq!(page.body.contains("Check that this is the code"), complete);
        // Opening the link neither confirms nor decides anything.
        assert!(!page.body.contains("wants to access"));
        // Anything that is not a code is dropped.
        let page = h
            .send(get("/device?user_code=%3Cscript%3E", &browser.cookie))
            .await;
        assert!(page.body.contains("name=\"user_code\" value=\"\""));
        assert!(!page.body.contains("<script>"));
    }
}

#[tokio::test]
async fn the_confirmation_escapes_and_compares_the_networks() {
    let h = harness(false);
    let mut input = public(&[GrantType::DeviceCode], REDIRECT);
    input.redirect_uris.clear();
    let client = h.register_named("<b>App</b>", input).await.id();
    h.create_user("alice").await;

    let mut request = post_form("/device_authorization", "", &format!("client_id={client}"));
    let peer: SocketAddr = "203.0.113.5:1000".parse().unwrap();
    request.extensions_mut().insert(ConnectInfo(peer));
    let reply = h.send(request).await;
    let json: Value = serde_json::from_str(&reply.body).unwrap();
    let user_code = json["user_code"].as_str().unwrap();

    let browser = sign_in(&h).await;
    let body = format!("csrf_token={}&user_code={user_code}", browser.csrf);
    for (peer, warned) in [("203.0.113.5:2000", false), ("198.51.100.7:2000", true)] {
        let mut request = post_form("/device", &browser.cookie, &body);
        let peer: SocketAddr = peer.parse().unwrap();
        request.extensions_mut().insert(ConnectInfo(peer));
        let confirm = h.send(request).await;
        assert!(
            confirm.body.contains("from 203.0.113.5"),
            "{}",
            confirm.body
        );
        assert_eq!(confirm.body.contains("a different network"), warned);
        assert!(!confirm.body.contains("<b>App"));
        assert!(confirm.body.contains("&#60;b&#62;App"));
        let deny = confirm.body.find(">Deny</button>").unwrap();
        assert!(deny < confirm.body.find(">Allow</button>").unwrap());
    }
}
