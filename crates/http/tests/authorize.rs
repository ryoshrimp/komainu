//! Acceptance tests for the authorization endpoints, login, consent, logout and the common
//! headers (http.md acceptance criteria; design F-1, F-2, N-6, N-7).

mod common;

use axum::http::StatusCode;
use common::*;
use komainu_domain::GrantType;

const SECURITY_HEADERS: [(&str, &str); 5] = [
    ("x-frame-options", "DENY"),
    (
        "content-security-policy",
        "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
    ),
    ("cache-control", "no-store"),
    ("referrer-policy", "no-referrer"),
    ("x-content-type-options", "nosniff"),
];

const CSRF_MESSAGE: &str = "The form has expired. Please start again from the application.";

fn assert_security_headers(reply: &Reply) {
    for (name, value) in SECURITY_HEADERS {
        assert_eq!(reply.header(name), Some(value), "header {name}");
    }
}

struct Started {
    request_id: String,
    csrf: String,
}

async fn setup(h: &Harness) -> Registered {
    h.create_user("alice").await;
    h.register(confidential(&[GrantType::AuthorizationCode]))
        .await
}

async fn start(h: &Harness, client: &Registered) -> (Reply, Started) {
    let reply = h.send(get(&authorize_uri(&client.id(), ""), "")).await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    let request_id = query_param(reply.location(), "request_id").expect("request_id");
    let csrf = reply.cookie_value("komainu_csrf").expect("csrf cookie");
    (reply, Started { request_id, csrf })
}

/// Signs `alice` in and returns the `Cookie` header that carries the login session.
async fn session_cookies(h: &Harness, client: &Registered) -> String {
    let (_, s) = start(h, client).await;
    let csrf_cookie = format!("komainu_csrf={}", s.csrf);
    let login = h
        .send(post_form("/login", &csrf_cookie, &login_body(&s, PASSWORD)))
        .await;
    assert_eq!(login.status, StatusCode::SEE_OTHER);
    format!(
        "{csrf_cookie}; komainu_session={}",
        login.cookie_value("komainu_session").unwrap()
    )
}

fn login_body(s: &Started, password: &str) -> String {
    format!(
        "request_id={}&csrf_token={}&username=alice&password={}",
        s.request_id,
        s.csrf,
        password.replace(' ', "+")
    )
}

#[tokio::test]
async fn full_authorization_code_flow() {
    let h = Harness::new();
    let client = setup(&h).await;
    let (reply, s) = start(&h, &client).await;
    assert_eq!(
        reply.location(),
        format!("{BASE}/login?request_id={}", s.request_id)
    );
    let csrf_cookie = reply.set_cookie("komainu_csrf").unwrap();
    assert!(csrf_cookie.contains("HttpOnly"));
    assert!(csrf_cookie.contains("SameSite=Lax"));
    assert!(csrf_cookie.contains("Path=/"));
    assert!(csrf_cookie.contains("Max-Age=600"));
    assert!(!csrf_cookie.contains("Secure"));
    let csrf_cookie_header = format!("komainu_csrf={}", s.csrf);

    let form = h
        .send(get(
            &format!("/login?request_id={}", s.request_id),
            &csrf_cookie_header,
        ))
        .await;
    assert_eq!(form.status, StatusCode::OK);
    assert!(form.body.contains("Example App"));
    assert!(form.body.contains(&format!("value=\"{}\"", s.csrf)));
    assert!(form.body.contains(&format!("action=\"{BASE}/login\"")));

    let login = h
        .send(post_form(
            "/login",
            &csrf_cookie_header,
            &login_body(&s, PASSWORD),
        ))
        .await;
    assert_eq!(login.status, StatusCode::SEE_OTHER);
    assert_eq!(
        login.location(),
        format!("{BASE}/authorize/resume?request_id={}", s.request_id)
    );
    let session_cookie = login.set_cookie("komainu_session").unwrap();
    assert!(session_cookie.contains("HttpOnly"));
    assert!(session_cookie.contains("Max-Age=28800"));
    let session = login.cookie_value("komainu_session").unwrap();
    let cookies = format!("komainu_csrf={}; komainu_session={session}", s.csrf);

    let consent = h
        .send(get(
            &format!("/authorize/resume?request_id={}", s.request_id),
            &cookies,
        ))
        .await;
    assert_eq!(consent.status, StatusCode::OK);
    assert!(consent.body.contains("Read your data"));

    let decision = h
        .send(post_form(
            "/authorize/decision",
            &cookies,
            &format!(
                "request_id={}&csrf_token={}&decision=approve",
                s.request_id, s.csrf
            ),
        ))
        .await;
    assert_eq!(decision.status, StatusCode::SEE_OTHER);
    let location = decision.location();
    assert!(location.starts_with("https://app.example/cb?"));
    assert_eq!(query_param(location, "code").unwrap().len(), 43);
    assert_eq!(query_param(location, "state").as_deref(), Some("xyz"));
    assert!(location.ends_with("&iss=https%3A%2F%2Fauth.example.com"));
    assert_eq!(
        query_param(location, "iss").as_deref(),
        Some(h.state.metadata().issuer.as_str())
    );
    assert_eq!(query_param(location, "iss").as_deref(), Some(BASE));
}

#[tokio::test]
async fn deny_redirects_with_access_denied() {
    let h = Harness::new();
    let client = setup(&h).await;
    let (_, s) = start(&h, &client).await;
    let csrf_cookie = format!("komainu_csrf={}", s.csrf);
    let login = h
        .send(post_form("/login", &csrf_cookie, &login_body(&s, PASSWORD)))
        .await;
    let session = login.cookie_value("komainu_session").unwrap();
    let cookies = format!("{csrf_cookie}; komainu_session={session}");
    let decision = h
        .send(post_form(
            "/authorize/decision",
            &cookies,
            &format!(
                "request_id={}&csrf_token={}&decision=deny",
                s.request_id, s.csrf
            ),
        ))
        .await;
    assert_eq!(decision.status, StatusCode::SEE_OTHER);
    assert_eq!(
        query_param(decision.location(), "error").as_deref(),
        Some("access_denied")
    );
    assert!(
        decision
            .location()
            .ends_with("&iss=https%3A%2F%2Fauth.example.com")
    );
    assert_eq!(
        query_param(decision.location(), "iss").as_deref(),
        Some(BASE)
    );
}

#[tokio::test]
async fn unknown_client_is_a_400_page_without_redirect() {
    let h = Harness::new();
    let reply = h
        .send(get(
            &authorize_uri("00000000-0000-0000-0000-000000000000", ""),
            "",
        ))
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert!(reply.header("location").is_none());
    assert_security_headers(&reply);
}

#[tokio::test]
async fn unknown_scope_redirects_with_invalid_scope() {
    let h = Harness::new();
    let client = setup(&h).await;
    let cookies = session_cookies(&h, &client).await;
    let reply = h
        .send(get(
            &authorize_uri_with_scope(&client.id(), "unknown", ""),
            &cookies,
        ))
        .await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    let location = reply.location();
    assert!(location.starts_with("https://app.example/cb?"));
    assert_eq!(
        query_param(location, "error").as_deref(),
        Some("invalid_scope")
    );
    assert!(query_param(location, "error_description").is_some());
    assert_eq!(query_param(location, "state").as_deref(), Some("xyz"));
    assert_eq!(query_param(location, "iss").as_deref(), Some(BASE));
}

#[tokio::test]
async fn login_with_wrong_csrf_or_no_cookie_is_rejected() {
    let h = Harness::new();
    let client = setup(&h).await;
    let (_, s) = start(&h, &client).await;
    let body = login_body(&s, PASSWORD);

    let mismatch = h
        .send(post_form(
            "/login",
            "komainu_csrf=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            &body,
        ))
        .await;
    assert_eq!(mismatch.status, StatusCode::BAD_REQUEST);
    assert!(mismatch.set_cookie("komainu_session").is_none());
    assert!(mismatch.header("location").is_none());
    assert!(mismatch.body.contains(CSRF_MESSAGE));
    assert_security_headers(&mismatch);

    let no_cookie = h.send(post_form("/login", "", &body)).await;
    assert_eq!(no_cookie.status, StatusCode::BAD_REQUEST);
    assert!(no_cookie.set_cookie("komainu_session").is_none());
    assert!(no_cookie.body.contains(CSRF_MESSAGE));
    assert_security_headers(&no_cookie);
}

#[tokio::test]
async fn decision_with_wrong_csrf_or_no_cookie_is_rejected() {
    let h = Harness::new();
    let client = setup(&h).await;
    let (_, s) = start(&h, &client).await;
    let login = h
        .send(post_form(
            "/login",
            &format!("komainu_csrf={}", s.csrf),
            &login_body(&s, PASSWORD),
        ))
        .await;
    let session = login.cookie_value("komainu_session").unwrap();
    let body = format!(
        "request_id={}&csrf_token={}&decision=approve",
        s.request_id, s.csrf
    );

    let wrong_cookie = format!(
        "komainu_csrf=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA; komainu_session={session}"
    );
    let mismatch = h
        .send(post_form("/authorize/decision", &wrong_cookie, &body))
        .await;
    assert_eq!(mismatch.status, StatusCode::BAD_REQUEST);
    assert!(mismatch.header("location").is_none());
    assert!(mismatch.body.contains(CSRF_MESSAGE));
    assert_security_headers(&mismatch);

    let no_cookie = h
        .send(post_form(
            "/authorize/decision",
            &format!("komainu_session={session}"),
            &body,
        ))
        .await;
    assert_eq!(no_cookie.status, StatusCode::BAD_REQUEST);
    assert!(no_cookie.header("location").is_none());
    assert!(no_cookie.body.contains(CSRF_MESSAGE));

    // The rejected attempts did not consume the request: the right cookie still works.
    let ok = h
        .send(post_form(
            "/authorize/decision",
            &format!("komainu_csrf={}; komainu_session={session}", s.csrf),
            &body,
        ))
        .await;
    assert_eq!(ok.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn decision_without_a_session_redirects_to_login() {
    let h = Harness::new();
    let client = setup(&h).await;
    let (_, s) = start(&h, &client).await;
    let reply = h
        .send(post_form(
            "/authorize/decision",
            &format!("komainu_csrf={}", s.csrf),
            &format!(
                "request_id={}&csrf_token={}&decision=approve",
                s.request_id, s.csrf
            ),
        ))
        .await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert_eq!(
        reply.location(),
        format!("{BASE}/login?request_id={}", s.request_id)
    );
}

#[tokio::test]
async fn wrong_password_renders_the_form_again() {
    let h = Harness::new();
    let client = setup(&h).await;
    let (_, s) = start(&h, &client).await;
    let reply = h
        .send(post_form(
            "/login",
            &format!("komainu_csrf={}", s.csrf),
            &login_body(&s, "wrong"),
        ))
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(reply.body.contains("Invalid username or password."));
    assert!(reply.body.contains("value=\"alice\""));
    assert!(reply.set_cookie("komainu_session").is_none());
    assert_security_headers(&reply);
}

#[tokio::test]
async fn cookies_get_secure_when_configured() {
    let h = Harness::with(true, 16 * 1024);
    let client = setup(&h).await;
    let (reply, s) = start(&h, &client).await;
    assert!(
        reply
            .set_cookie("komainu_csrf")
            .unwrap()
            .contains("; Secure")
    );
    let login = h
        .send(post_form(
            "/login",
            &format!("komainu_csrf={}", s.csrf),
            &login_body(&s, PASSWORD),
        ))
        .await;
    assert!(
        login
            .set_cookie("komainu_session")
            .unwrap()
            .contains("; Secure")
    );
}

#[tokio::test]
async fn html_screens_carry_security_headers() {
    let h = Harness::new();
    let client = setup(&h).await;
    let (_, s) = start(&h, &client).await;
    let csrf_cookie = format!("komainu_csrf={}", s.csrf);
    let login_page = h
        .send(get(
            &format!("/login?request_id={}", s.request_id),
            &csrf_cookie,
        ))
        .await;
    assert_security_headers(&login_page);

    let login = h
        .send(post_form("/login", &csrf_cookie, &login_body(&s, PASSWORD)))
        .await;
    let session = login.cookie_value("komainu_session").unwrap();
    let consent = h
        .send(get(
            &format!("/authorize/resume?request_id={}", s.request_id),
            &format!("{csrf_cookie}; komainu_session={session}"),
        ))
        .await;
    assert_eq!(consent.status, StatusCode::OK);
    assert_security_headers(&consent);

    let error = h.send(get("/login?request_id=nope", "")).await;
    assert_eq!(error.status, StatusCode::BAD_REQUEST);
    assert_security_headers(&error);
}

#[tokio::test]
async fn consent_screen_escapes_the_client_name() {
    let h = Harness::new();
    h.create_user("alice").await;
    let client = h
        .register_named(
            "<script>alert(1)</script>",
            confidential(&[GrantType::AuthorizationCode]),
        )
        .await;
    let (_, s) = start(&h, &client).await;
    let csrf_cookie = format!("komainu_csrf={}", s.csrf);
    let login = h
        .send(post_form("/login", &csrf_cookie, &login_body(&s, PASSWORD)))
        .await;
    let session = login.cookie_value("komainu_session").unwrap();
    let consent = h
        .send(get(
            &format!("/authorize/resume?request_id={}", s.request_id),
            &format!("{csrf_cookie}; komainu_session={session}"),
        ))
        .await;
    // askama 0.16 writes numeric references (&#60;) instead of &lt;; both are equivalent HTML.
    assert!(consent.body.contains("&#60;script&#62;"));
    assert!(!consent.body.contains("<script>"));
}

#[tokio::test]
async fn logout_deletes_the_session_cookie() {
    let h = Harness::new();
    let client = setup(&h).await;
    let (_, s) = start(&h, &client).await;
    let csrf_cookie = format!("komainu_csrf={}", s.csrf);
    let login = h
        .send(post_form("/login", &csrf_cookie, &login_body(&s, PASSWORD)))
        .await;
    let session = login.cookie_value("komainu_session").unwrap();
    let reply = h
        .send(post_form(
            "/logout",
            &format!("komainu_session={session}"),
            "",
        ))
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(reply.body.contains("Signed out."));
    assert!(
        reply
            .set_cookie("komainu_session")
            .unwrap()
            .contains("Max-Age=0")
    );
    assert_security_headers(&reply);
}

#[tokio::test]
async fn omitted_scope_uses_the_client_default_scopes() {
    let h = Harness::new();
    h.create_user("alice").await;
    let mut input = confidential(&[GrantType::AuthorizationCode]);
    input.default_scopes = komainu_domain::ScopeSet::parse("write").unwrap();
    let client = h.register(input).await;

    let uri = format!(
        "/authorize?response_type=code&client_id={}&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&state=xyz&code_challenge={CODE_CHALLENGE}&code_challenge_method=S256",
        client.id()
    );
    let reply = h.send(get(&uri, "")).await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    let s = Started {
        request_id: query_param(reply.location(), "request_id").unwrap(),
        csrf: reply.cookie_value("komainu_csrf").unwrap(),
    };
    let csrf_cookie = format!("komainu_csrf={}", s.csrf);
    let login = h
        .send(post_form("/login", &csrf_cookie, &login_body(&s, PASSWORD)))
        .await;
    let session = login.cookie_value("komainu_session").unwrap();
    let consent = h
        .send(get(
            &format!("/authorize/resume?request_id={}", s.request_id),
            &format!("{csrf_cookie}; komainu_session={session}"),
        ))
        .await;
    assert_eq!(consent.status, StatusCode::OK);
    assert!(consent.body.contains("Write your data"));
    assert!(!consent.body.contains("Read your data"));
}

/// A loopback redirect URI registered without a port accepts any port (RFC 8252 §7.3; native
/// apps design F-1, F-3, F-5).
#[tokio::test]
async fn loopback_redirect_uri_ignores_the_port_for_public_clients() {
    let h = Harness::with_public_clients();
    h.create_user("alice").await;
    let client = h
        .register(public(
            &[GrantType::AuthorizationCode],
            "http://127.0.0.1/cb",
        ))
        .await;
    let id = client.id();
    let uri = |port: &str| format!("http%3A%2F%2F{port}%2Fcb");
    let authorize = |host: &str| {
        format!(
            "/authorize?response_type=code&client_id={id}&redirect_uri={}&scope=read&state=xyz&code_challenge={CODE_CHALLENGE}&code_challenge_method=S256",
            uri(host)
        )
    };

    let started = h.send(get(&authorize("127.0.0.1%3A51234"), "")).await;
    assert_eq!(started.status, StatusCode::SEE_OTHER);
    let request_id = query_param(started.location(), "request_id").expect("request_id");
    let csrf = started.cookie_value("komainu_csrf").unwrap();
    let csrf_cookie = format!("komainu_csrf={csrf}");
    let login = h
        .send(post_form(
            "/login",
            &csrf_cookie,
            &format!(
                "request_id={request_id}&csrf_token={csrf}&username=alice&password=correct+horse"
            ),
        ))
        .await;
    let session = login.cookie_value("komainu_session").unwrap();
    let cookies = format!("{csrf_cookie}; komainu_session={session}");
    let consent = h
        .send(get(
            &format!("/authorize/resume?request_id={request_id}"),
            &cookies,
        ))
        .await;
    assert_eq!(consent.status, StatusCode::OK);
    let decision = h
        .send(post_form(
            "/authorize/decision",
            &cookies,
            &format!("request_id={request_id}&csrf_token={csrf}&decision=approve"),
        ))
        .await;
    assert_eq!(decision.status, StatusCode::SEE_OTHER);
    assert!(
        decision
            .location()
            .starts_with("http://127.0.0.1:51234/cb?code=")
    );
    let code = query_param(decision.location(), "code").unwrap();

    let exchange = |redirect: &str| {
        let body = format!(
            "grant_type=authorization_code&code={code}&client_id={id}&redirect_uri={redirect}&code_verifier=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        post_form("/token", "", &body)
    };
    let wrong = h.send(exchange(&uri("127.0.0.1%3A51235"))).await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST);
    assert!(wrong.body.contains("\"error\":\"invalid_grant\""));
    let ok = h.send(exchange(&uri("127.0.0.1%3A51234"))).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);

    // A different host is not the registered URI.
    let mismatch = h.send(get(&authorize("localhost%3A51234"), "")).await;
    assert_eq!(mismatch.status, StatusCode::BAD_REQUEST);
    assert!(mismatch.header("location").is_none());
}

/// `GET /authorize` answers `303` when it sends the user to the login screen
/// (FAPI 2.0 Security Profile section 5.3.2.2-11).
#[tokio::test]
async fn get_authorize_redirects_with_303() {
    let h = Harness::new();
    let client = setup(&h).await;
    let reply = h.send(get(&authorize_uri(&client.id(), ""), "")).await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert!(
        reply
            .location()
            .starts_with(&format!("{BASE}/login?request_id="))
    );
    assert!(reply.cookie_value("komainu_csrf").is_some());
}

/// F-2: every redirect `POST /authorize` returns is `303` (RFC 9700 section 4.12): to the
/// login screen, to the client with a code, and to the client with an error.
#[tokio::test]
async fn post_authorize_redirects_with_303() {
    let h = Harness::new();
    let client = setup(&h).await;
    let form = |scope: &str| {
        authorize_uri_with_scope(&client.id(), scope, "")
            .trim_start_matches("/authorize?")
            .to_owned()
    };

    // To the login screen.
    let reply = h.send(post_form("/authorize", "", &form("read"))).await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert!(
        reply
            .location()
            .starts_with(&format!("{BASE}/login?request_id="))
    );
    assert!(reply.cookie_value("komainu_csrf").is_some());

    // A redirectable error to the client (with a session; without one it goes to login).
    let cookies = session_cookies(&h, &client).await;
    let reply = h
        .send(post_form("/authorize", &cookies, &form("unknown")))
        .await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert_eq!(
        query_param(reply.location(), "error").as_deref(),
        Some("invalid_scope")
    );

    // To the client with a code: signed in, and the client skips the consent screen.
    let mut input = confidential(&[GrantType::AuthorizationCode]);
    input.skip_consent = true;
    let trusted = h.register(input).await;
    let (_, s) = start(&h, &client).await;
    let csrf_cookie = format!("komainu_csrf={}", s.csrf);
    let login = h
        .send(post_form("/login", &csrf_cookie, &login_body(&s, PASSWORD)))
        .await;
    let session = login.cookie_value("komainu_session").unwrap();
    let body = authorize_uri_with_scope(&trusted.id(), "read", "")
        .trim_start_matches("/authorize?")
        .to_owned();
    let reply = h
        .send(post_form(
            "/authorize",
            &format!("komainu_session={session}"),
            &body,
        ))
        .await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert!(query_param(reply.location(), "code").is_some());
}

/// `GET /authorize/resume` answers `303` when it sends the user to the login screen
/// (FAPI 2.0 Security Profile section 5.3.2.2-11).
#[tokio::test]
async fn get_resume_redirects_to_login_with_303() {
    let h = Harness::new();
    let client = setup(&h).await;
    let (_, s) = start(&h, &client).await;
    let reply = h
        .send(get(
            &format!("/authorize/resume?request_id={}", s.request_id),
            &format!("komainu_csrf={}", s.csrf),
        ))
        .await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert_eq!(
        reply.location(),
        format!("{BASE}/login?request_id={}", s.request_id)
    );
}

/// F-3, F-4: `resource` can be repeated on `GET` and `POST /authorize`; a value outside the
/// allow list redirects to the client with `invalid_target`.
#[tokio::test]
async fn authorize_accepts_repeated_resources() {
    let h = Harness::new();
    h.create_user("alice").await;
    let mut input = confidential(&[GrantType::AuthorizationCode]);
    input.access_token_audiences = vec![
        komainu_domain::ResourceUri::try_new("https://a.example").unwrap(),
        komainu_domain::ResourceUri::try_new("https://b.example").unwrap(),
    ];
    let client = h.register(input).await;
    // Reversed, so that it differs from the default (the whole allow list in order).
    let both = "&resource=https%3A%2F%2Fb.example&resource=https%3A%2F%2Fa.example";
    let stored = || -> Vec<Vec<String>> {
        h.env
            .store
            .state()
            .authorization_requests
            .values()
            .map(|r| r.resources.iter().map(|u| u.as_str().to_owned()).collect())
            .collect()
    };
    let expected = vec![
        "https://b.example".to_owned(),
        "https://a.example".to_owned(),
    ];

    let reply = h.send(get(&authorize_uri(&client.id(), both), "")).await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert!(
        reply
            .location()
            .starts_with(&format!("{BASE}/login?request_id="))
    );
    assert_eq!(stored(), vec![expected.clone()]);

    let body = authorize_uri(&client.id(), both)
        .trim_start_matches("/authorize?")
        .to_owned();
    let reply = h.send(post_form("/authorize", "", &body)).await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert!(
        reply
            .location()
            .starts_with(&format!("{BASE}/login?request_id="))
    );
    assert_eq!(stored(), vec![expected.clone(), expected]);

    let cookies = session_cookies(&h, &client).await;
    let reply = h
        .send(get(
            &authorize_uri(&client.id(), "&resource=https%3A%2F%2Fc.example"),
            &cookies,
        ))
        .await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    let location = reply.location();
    assert!(location.starts_with("https://app.example/cb?"));
    assert_eq!(
        query_param(location, "error").as_deref(),
        Some("invalid_target")
    );
    assert_eq!(query_param(location, "state").as_deref(), Some("xyz"));
    assert_eq!(query_param(location, "iss").as_deref(), Some(BASE));
}

/// RFC 9700 section 4.11.2: without a session, a redirectable error goes to the login screen
/// first and reaches the client only after a successful login.
#[tokio::test]
async fn error_without_session_is_deferred_until_login() {
    let h = Harness::new();
    let client = setup(&h).await;
    let reply = h
        .send(get(
            &authorize_uri_with_scope(&client.id(), "unknown", ""),
            "",
        ))
        .await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert!(
        reply
            .location()
            .starts_with(&format!("{BASE}/login?request_id=")),
        "{}",
        reply.location()
    );
    let s = Started {
        request_id: query_param(reply.location(), "request_id").unwrap(),
        csrf: reply.cookie_value("komainu_csrf").unwrap(),
    };
    let csrf_cookie = format!("komainu_csrf={}", s.csrf);
    let form = h
        .send(get(
            &format!("/login?request_id={}", s.request_id),
            &csrf_cookie,
        ))
        .await;
    assert_eq!(form.status, StatusCode::OK);

    let login = h
        .send(post_form("/login", &csrf_cookie, &login_body(&s, PASSWORD)))
        .await;
    assert_eq!(login.status, StatusCode::SEE_OTHER);
    let cookies = format!(
        "{csrf_cookie}; komainu_session={}",
        login.cookie_value("komainu_session").unwrap()
    );

    // The deferred error is not an authorization request: the decision endpoint refuses it.
    let decision = h
        .send(post_form(
            "/authorize/decision",
            &cookies,
            &format!(
                "request_id={}&csrf_token={}&decision=approve",
                s.request_id, s.csrf
            ),
        ))
        .await;
    assert_eq!(decision.status, StatusCode::BAD_REQUEST);

    let resume = h
        .send(get(
            &format!("/authorize/resume?request_id={}", s.request_id),
            &cookies,
        ))
        .await;
    assert_eq!(resume.status, StatusCode::SEE_OTHER);
    let location = resume.location();
    assert!(location.starts_with("https://app.example/cb?"));
    assert_eq!(
        query_param(location, "error").as_deref(),
        Some("invalid_scope")
    );
    assert_eq!(query_param(location, "state").as_deref(), Some("xyz"));
    assert_eq!(query_param(location, "iss").as_deref(), Some(BASE));
}

/// A challenge that already has an issued code is rejected (RFC 9700 §2.1.1; PKCE reuse R-1).
#[tokio::test]
async fn reused_code_challenge_redirects_with_invalid_request() {
    let h = Harness::new();
    let client = setup(&h).await;
    let (_, s) = start(&h, &client).await;
    let csrf_cookie = format!("komainu_csrf={}", s.csrf);
    let login = h
        .send(post_form("/login", &csrf_cookie, &login_body(&s, PASSWORD)))
        .await;
    let cookies = format!(
        "{csrf_cookie}; komainu_session={}",
        login.cookie_value("komainu_session").unwrap()
    );
    let decision = h
        .send(post_form(
            "/authorize/decision",
            &cookies,
            &format!(
                "request_id={}&csrf_token={}&decision=approve",
                s.request_id, s.csrf
            ),
        ))
        .await;
    assert!(query_param(decision.location(), "code").is_some());

    // The same client and challenge again, with the login session.
    let reply = h
        .send(get(&authorize_uri(&client.id(), ""), &cookies))
        .await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    let location = reply.location();
    assert!(location.starts_with("https://app.example/cb?"));
    assert_eq!(
        query_param(location, "error").as_deref(),
        Some("invalid_request")
    );
    assert_eq!(
        query_param(location, "error_description").as_deref(),
        Some("code_challenge was already used")
    );
    assert_eq!(query_param(location, "state").as_deref(), Some("xyz"));
    assert_eq!(query_param(location, "iss").as_deref(), Some(BASE));
}

/// A harness whose server supports the `payment` type, and a client that may use it.
async fn details_setup() -> (Harness, Registered) {
    use komainu_application::AuthorizationDetailTypeDefinition;
    use komainu_domain::{AuthorizationDetailType, ClientUpdate};

    let env = komainu_testkit::TestEnv::new(app_config().with_authorization_details_types(vec![
        AuthorizationDetailTypeDefinition {
            detail_type: AuthorizationDetailType::try_new("payment").unwrap(),
            description: "Make a payment".to_owned(),
        },
    ]));
    let config = komainu_http::HttpConfig::new(BASE)
        .unwrap()
        .with_cookie_secure(false)
        .with_csrf_cookie_ttl(env.deps.config.authorization_request_ttl);
    let h = Harness::from_config(env, config);
    let client = setup(&h).await;
    h.admin
        .update_client(
            &ctx(),
            &komainu_domain::ClientId::try_new(client.id()).unwrap(),
            ClientUpdate {
                authorization_details_types: Some(vec![
                    AuthorizationDetailType::try_new("payment").unwrap(),
                ]),
                ..ClientUpdate::default()
            },
        )
        .await
        .unwrap();
    (h, client)
}

fn details_param(json: &str) -> String {
    format!(
        "&authorization_details={}",
        form_urlencoded::byte_serialize(json.as_bytes()).collect::<String>()
    )
}

async fn consent_page(h: &Harness, client: &Registered, extra: &str) -> Reply {
    let reply = h.send(get(&authorize_uri(&client.id(), extra), "")).await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    let request_id = query_param(reply.location(), "request_id").expect("request_id");
    let csrf = reply.cookie_value("komainu_csrf").expect("csrf cookie");
    let s = Started { request_id, csrf };
    let csrf_cookie = format!("komainu_csrf={}", s.csrf);
    let login = h
        .send(post_form("/login", &csrf_cookie, &login_body(&s, PASSWORD)))
        .await;
    let session = login.cookie_value("komainu_session").unwrap();
    h.send(get(
        &format!("/authorize/resume?request_id={}", s.request_id),
        &format!("{csrf_cookie}; komainu_session={session}"),
    ))
    .await
}

#[tokio::test]
async fn consent_screen_shows_the_authorization_details() {
    let (h, client) = details_setup().await;
    let json = r#"[{"type":"payment","actions":["initiate"]}]"#;
    let consent = consent_page(&h, &client, &details_param(json)).await;
    assert_eq!(consent.status, StatusCode::OK);
    assert!(consent.body.contains("Make a payment"), "{}", consent.body);
    assert!(consent.body.contains("<pre>"));
    assert!(consent.body.contains("initiate"));
}

#[tokio::test]
async fn consent_screen_escapes_the_authorization_details() {
    let (h, client) = details_setup().await;
    let json = r#"[{"type":"payment","note":"<script>alert(1)</script>"}]"#;
    let consent = consent_page(&h, &client, &details_param(json)).await;
    assert_eq!(consent.status, StatusCode::OK);
    assert!(
        consent.body.contains("&#60;script&#62;"),
        "{}",
        consent.body
    );
    assert!(!consent.body.contains("<script>"));
}

#[tokio::test]
async fn invalid_authorization_details_redirects_with_the_error() {
    let (h, client) = details_setup().await;
    let (_, s) = start(&h, &client).await;
    let csrf_cookie = format!("komainu_csrf={}", s.csrf);
    let login = h
        .send(post_form("/login", &csrf_cookie, &login_body(&s, PASSWORD)))
        .await;
    let cookies = format!(
        "{csrf_cookie}; komainu_session={}",
        login.cookie_value("komainu_session").unwrap()
    );
    let reply = h
        .send(get(
            &authorize_uri(&client.id(), &details_param("[]")),
            &cookies,
        ))
        .await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert_eq!(
        query_param(reply.location(), "error").as_deref(),
        Some("invalid_authorization_details")
    );
    assert_eq!(
        query_param(reply.location(), "error_description").as_deref(),
        Some("authorization_details must not be empty")
    );
}

#[tokio::test]
async fn malformed_dpop_jkt_redirects_with_invalid_request() {
    let h = Harness::new();
    let client = setup(&h).await;
    let cookies = session_cookies(&h, &client).await;
    for extra in ["&dpop_jkt=short", "&dpop_jkt=a&dpop_jkt=b"] {
        let reply = h
            .send(get(&authorize_uri(&client.id(), extra), &cookies))
            .await;
        let location = reply.location();
        assert!(
            location.starts_with("https://app.example/cb?"),
            "{location}"
        );
        assert_eq!(
            query_param(location, "error").as_deref(),
            Some("invalid_request")
        );
    }
}

/// Datasets that accept `issuer_state` `good` only (OID4VCI 1.0 section 5.1.3).
struct IssuerStateDatasets;

impl komainu_application::CredentialDatasets for IssuerStateDatasets {
    fn credential_configuration_ids(&self) -> Vec<String> {
        vec!["identity_sd_jwt".to_owned()]
    }

    fn credential_identifiers<'a>(
        &'a self,
        _request: komainu_application::CredentialDatasetRequest<'a>,
    ) -> komainu_application::BoxFuture<
        'a,
        Result<Vec<String>, komainu_application::CredentialDatasetError>,
    > {
        Box::pin(async { Ok(vec!["ds-1".to_owned()]) })
    }

    fn accept_issuer_state<'a>(
        &'a self,
        request: komainu_application::IssuerStateRequest<'a>,
    ) -> komainu_application::BoxFuture<'a, Result<bool, komainu_application::CredentialDatasetError>>
    {
        let accepted = request.issuer_state == "good";
        Box::pin(async move { Ok(accepted) })
    }
}

/// F-9 / F-10: `/authorize` passes `issuer_state` to the port; a rejected value is an
/// `invalid_request` redirect (deferred until login), an accepted one reaches consent.
#[tokio::test]
async fn issuer_state_is_checked_by_the_port() {
    let env = komainu_testkit::TestEnv::new(app_config())
        .with_credential_datasets(std::sync::Arc::new(IssuerStateDatasets));
    let config = komainu_http::HttpConfig::new(BASE)
        .unwrap()
        .with_cookie_secure(false)
        .with_csrf_cookie_ttl(env.deps.config.authorization_request_ttl);
    let h = Harness::from_config(env, config);
    let client = setup(&h).await;

    for (value, expect_error) in [("good", false), ("bad", true)] {
        let reply = h
            .send(get(
                &authorize_uri(&client.id(), &format!("&issuer_state={value}")),
                "",
            ))
            .await;
        assert_eq!(reply.status, StatusCode::SEE_OTHER, "{value}");
        let s = Started {
            request_id: query_param(reply.location(), "request_id").unwrap(),
            csrf: reply.cookie_value("komainu_csrf").unwrap(),
        };
        let csrf_cookie = format!("komainu_csrf={}", s.csrf);
        let login = h
            .send(post_form("/login", &csrf_cookie, &login_body(&s, PASSWORD)))
            .await;
        let cookies = format!(
            "{csrf_cookie}; komainu_session={}",
            login.cookie_value("komainu_session").unwrap()
        );
        let resume = h
            .send(get(
                &format!("/authorize/resume?request_id={}", s.request_id),
                &cookies,
            ))
            .await;
        if expect_error {
            assert_eq!(resume.status, StatusCode::SEE_OTHER);
            let location = resume.location();
            assert!(
                location.starts_with("https://app.example/cb?"),
                "{location}"
            );
            assert_eq!(
                query_param(location, "error").as_deref(),
                Some("invalid_request")
            );
        } else {
            assert_eq!(resume.status, StatusCode::OK, "consent screen");
        }
    }
}
