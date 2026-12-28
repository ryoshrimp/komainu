//! `LoginMode::External`, `AppState::complete_login` and `login_hint` on the built-in screen.

mod common;

use std::sync::{Arc, Mutex};

use axum::body::to_bytes;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use common::*;
use komainu_application::{
    AuthenticatedUser, AuthenticationOutcome, BoxFuture, LoginCredentials, LoginMode,
    ResourceOwnerAuthenticator, StoreError, UnitOfWork,
};
use komainu_domain::{Amr, AuthorizationRequestId, GrantType, Subject};
use komainu_http::HttpConfig;
use komainu_testkit::TestEnv;
use metrics::{Counter, Gauge, Histogram, Key, KeyName, Metadata, Recorder, SharedString, Unit};
use time::Duration;

const LOGIN_URL: &str = "https://auth.example.com/signin?theme=dark";

/// An authenticator of the library user: every user has the given state.
struct Users {
    active: bool,
    report: AuthenticatedUser,
}

impl ResourceOwnerAuthenticator for Users {
    fn authenticate<'a>(
        &'a self,
        _uow: &'a mut dyn UnitOfWork,
        _credentials: &'a LoginCredentials,
    ) -> BoxFuture<'a, Result<AuthenticationOutcome, StoreError>> {
        Box::pin(async { Ok(AuthenticationOutcome::Authenticated(self.report.clone())) })
    }

    fn is_active<'a>(
        &'a self,
        _uow: &'a mut dyn UnitOfWork,
        _subject: &'a Subject,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async { Ok(self.active) })
    }
}

fn user() -> AuthenticatedUser {
    AuthenticatedUser::new(Subject::try_new("ext-user".to_owned()).unwrap())
}

fn harness(login: LoginMode, active: bool, report: AuthenticatedUser) -> Harness {
    let mut env = TestEnv::new(app_config().with_login(login));
    env.deps.authenticator = Arc::new(Users { active, report });
    let config = HttpConfig::new(BASE).unwrap().with_cookie_secure(false);
    Harness::from_config(env, config)
}

fn external_mode() -> LoginMode {
    LoginMode::External {
        login_url: LOGIN_URL.to_owned(),
    }
}

fn external() -> Harness {
    harness(external_mode(), true, user())
}

struct Started {
    request_id: String,
    csrf: String,
}

impl Started {
    fn id(&self) -> AuthorizationRequestId {
        AuthorizationRequestId::new(self.request_id.parse().unwrap())
    }

    fn cookie(&self) -> String {
        format!("komainu_csrf={}", self.csrf)
    }

    fn headers(&self) -> HeaderMap {
        let mut headers = HeaderMap::new();
        let cookie = HeaderValue::from_str(&self.cookie()).unwrap();
        headers.insert(header::COOKIE, cookie);
        headers
    }
}

async fn start(h: &Harness, extra: &str) -> Started {
    let client = h
        .register(confidential(&[GrantType::AuthorizationCode]))
        .await;
    let reply = h.send(get(&authorize_uri(&client.id(), extra), "")).await;
    Started {
        request_id: query_param(reply.location(), "request_id").unwrap(),
        csrf: reply.cookie_value("komainu_csrf").unwrap(),
    }
}

/// The status and headers of `complete_login`, whose response does not pass through the router.
async fn complete(
    h: &Harness,
    s: &Started,
    headers: &HeaderMap,
    user: AuthenticatedUser,
) -> (StatusCode, HeaderMap) {
    let response = h.state.complete_login(&ctx(), headers, s.id(), user).await;
    let (parts, body) = response.into_parts();
    to_bytes(body, usize::MAX).await.unwrap();
    (parts.status, parts.headers)
}

fn assert_protected(headers: &HeaderMap) {
    assert_eq!(headers["x-frame-options"], "DENY");
    assert!(headers.contains_key("content-security-policy"));
}

#[tokio::test]
async fn get_login_redirects_to_the_login_url_keeping_its_query() {
    let h = external();
    let s = start(&h, "").await;
    let uri = format!("/login?request_id={}", s.request_id);
    let reply = h.send(get(&uri, &s.cookie())).await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert_eq!(
        reply.location(),
        format!("{LOGIN_URL}&request_id={}", s.request_id)
    );

    // Without the cookie, or for an unknown request, nothing leaves.
    let unknown = "/login?request_id=00000000-0000-0000-0000-000000000000";
    for (uri, cookie) in [(uri.as_str(), String::new()), (unknown, s.cookie())] {
        let reply = h.send(get(uri, &cookie)).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{uri}");
        assert_eq!(reply.header("location"), None);
    }
}

#[tokio::test]
async fn post_login_is_rejected_with_external_login() {
    let h = external();
    let s = start(&h, "").await;
    let body = format!(
        "request_id={}&csrf_token={}&username=alice&password=x",
        s.request_id, s.csrf
    );
    let reply = h.send(post_form("/login", &s.cookie(), &body)).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(reply.set_cookie("komainu_session"), None);
}

#[tokio::test]
async fn an_old_auth_time_ends_a_prompt_login_request() {
    let h = external();
    let s = start(&h, "&prompt=login").await;
    let ten_minutes_ago = h.env.deps.clock.now() - Duration::seconds(600);
    let user = user().with_auth_time(ten_minutes_ago);
    let (status, headers) = complete(&h, &s, &s.headers(), user).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let resume = headers[header::LOCATION].to_str().unwrap();
    assert_eq!(
        resume,
        format!("{BASE}/authorize/resume?request_id={}", s.request_id)
    );
    let cookie = headers[header::SET_COOKIE].to_str().unwrap();
    let max_age = h.env.deps.config.login_session_ttl.whole_seconds();
    let max_age = format!("Max-Age={max_age}");
    for attribute in ["HttpOnly", "SameSite=Lax", max_age.as_str()] {
        assert!(cookie.split("; ").any(|part| part == attribute), "{cookie}");
    }
    let session = cookie.split(';').next().unwrap();
    let reply = h
        .send(get(
            resume.strip_prefix(BASE).unwrap(),
            &format!("{}; {session}", s.cookie()),
        ))
        .await;
    assert_eq!(
        query_param(reply.location(), "error").as_deref(),
        Some("login_required")
    );
}

#[tokio::test]
async fn complete_login_errors_are_protected_error_screens() {
    let h = external();
    let s = start(&h, "&max_age=60").await;

    let (status, headers) = complete(&h, &s, &HeaderMap::new(), user()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_protected(&headers);

    // No auth_time for a reauthentication.
    let (status, headers) = complete(&h, &s, &s.headers(), user()).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_protected(&headers);
    assert!(!headers.contains_key(header::SET_COOKIE));

    let h = harness(external_mode(), false, user());
    let s = start(&h, "").await;
    let (status, headers) = complete(&h, &s, &s.headers(), user()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_protected(&headers);

    let h = harness(LoginMode::default(), true, user());
    let s = start(&h, "").await;
    let (status, headers) = complete(&h, &s, &s.headers(), user()).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_protected(&headers);
}

/// Keeps the `result` label of every `komainu_login_attempts_total` increment.
#[derive(Default)]
struct LoginResults(Mutex<Vec<String>>);

impl Recorder for LoginResults {
    fn describe_counter(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
    fn describe_gauge(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}
    fn describe_histogram(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

    fn register_counter(&self, key: &Key, _: &Metadata<'_>) -> Counter {
        if key.name() == "komainu_login_attempts_total" {
            let mut results = self.0.lock().unwrap();
            results.extend(key.labels().map(|label| label.value().to_owned()));
        }
        Counter::noop()
    }

    fn register_gauge(&self, _: &Key, _: &Metadata<'_>) -> Gauge {
        Gauge::noop()
    }

    fn register_histogram(&self, _: &Key, _: &Metadata<'_>) -> Histogram {
        Histogram::noop()
    }
}

#[test]
fn complete_login_counts_an_inactive_user_apart_from_errors() {
    let results = LoginResults::default();
    // The local recorder is per thread, so the runtime must stay on this one.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    metrics::with_local_recorder(&results, || {
        runtime.block_on(async {
            let h = harness(external_mode(), false, user());
            let s = start(&h, "").await;
            complete(&h, &s, &s.headers(), user()).await;
            complete(&h, &s, &HeaderMap::new(), user()).await;
        });
    });
    assert_eq!(*results.0.lock().unwrap(), ["inactive", "error"]);
}

#[tokio::test]
async fn an_invalid_report_of_the_authenticator_is_a_server_error_on_post_login() {
    let pwd = Amr::try_new("pwd".to_owned()).unwrap();
    let report = user().with_amr(vec![pwd.clone(), pwd]);
    let h = harness(LoginMode::default(), true, report);
    let s = start(&h, "").await;
    let body = format!(
        "request_id={}&csrf_token={}&username=alice&password=x",
        s.request_id, s.csrf
    );
    let reply = h.send(post_form("/login", &s.cookie(), &body)).await;
    assert_eq!(reply.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(reply.set_cookie("komainu_session"), None);
}

#[tokio::test]
async fn login_hint_reaches_only_the_browser_of_the_request() {
    let h = external();
    let s = start(&h, "&login_hint=alice%40example.com").await;
    let view = h.state.login_form(&ctx(), &s.headers(), s.id()).await;
    assert_eq!(
        view.unwrap().login_hint.unwrap().as_str(),
        "alice@example.com"
    );
    let view = h.state.login_form(&ctx(), &HeaderMap::new(), s.id()).await;
    assert!(view.unwrap().login_hint.is_none());
}

#[tokio::test]
async fn the_built_in_screen_pre_fills_the_escaped_login_hint() {
    let h = harness(LoginMode::default(), true, user());
    let s = start(&h, "&login_hint=%22%3E%3Cb%3E").await;
    let uri = format!("/login?request_id={}", s.request_id);
    let page = h.send(get(&uri, &s.cookie())).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(!page.body.contains("\"><b>"), "{}", page.body);
    assert!(
        page.body
            .contains("name=\"username\" value=\"&#34;&#62;&#60;b&#62;\""),
        "{}",
        page.body
    );

    // Another CSRF cookie gets the screen without the hint.
    let other = format!("komainu_csrf={}", "a".repeat(43));
    let page = h.send(get(&uri, &other)).await;
    assert!(
        page.body.contains("name=\"username\" value=\"\""),
        "{}",
        page.body
    );
}
