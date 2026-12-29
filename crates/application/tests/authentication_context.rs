//! The authentication context (`auth_time`, `acr`, `amr`) from the login to the grant
//! (authentication.md).
mod common;

use std::sync::Arc;

use common::*;
use komainu_application::{
    AuthenticatedUser, AuthenticationOutcome, AuthorizeError, AuthorizeOutcome, BoxFuture,
    LoggedIn, LoginCredentials, LoginError, LoginMode, NonRedirectableError,
    ResourceOwnerAuthenticator, StartResult, StoreError, UnitOfWork,
};
use komainu_domain::{
    Amr, AuthenticationContext, AuthorizationRequestId, OpaqueToken, Prompt, Secret, Subject,
};
use komainu_testkit::TestEnv;
use time::{Duration, OffsetDateTime};

/// Reports a fixed user for any credentials.
struct Reports {
    user: AuthenticatedUser,
    active: bool,
}

impl ResourceOwnerAuthenticator for Reports {
    fn authenticate<'a>(
        &'a self,
        _uow: &'a mut dyn UnitOfWork,
        _credentials: &'a LoginCredentials,
    ) -> BoxFuture<'a, Result<AuthenticationOutcome, StoreError>> {
        Box::pin(async { Ok(AuthenticationOutcome::Authenticated(self.user.clone())) })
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

fn amr(values: &[&str]) -> Vec<Amr> {
    values
        .iter()
        .map(|v| Amr::try_new((*v).to_owned()).unwrap())
        .collect()
}

/// One pending request and a login with what `report` returns for the current time.
fn login_reporting(
    active: bool,
    report: impl FnOnce(OffsetDateTime) -> AuthenticatedUser,
) -> (
    Fixture,
    AuthorizationRequestId,
    Result<LoggedIn, LoginError>,
) {
    let mut env = TestEnv::new(config());
    let now = env.deps.clock.now();
    env.deps.authenticator = Arc::new(Reports {
        user: report(now),
        active,
    });
    let fx = Fixture::with_env(env);
    let client = register(&fx, confidential(&ALL_GRANTS));
    let started = block_on(fx.authz.start(&ctx(), params(&client.id, &[]), None)).unwrap();
    let rid = request_id(&started.outcome);
    let result = block_on(fx.authz.login(
        &ctx(),
        rid,
        &started.csrf_token.unwrap(),
        credentials("alice", PASSWORD),
    ));
    (fx, rid, result)
}

fn session_context(fx: &Fixture) -> AuthenticationContext {
    let state = fx.env.store.state();
    let session = state.login_sessions.values().next().expect("a session");
    session.authentication.clone()
}

fn detail(fx: &Fixture, kind: &str, key: &str) -> Vec<String> {
    fx.env
        .store
        .audit_events()
        .iter()
        .filter(|e| e.kind.as_str() == kind)
        .map(|e| e.details.get(key).cloned().unwrap_or_default())
        .collect()
}

#[test]
fn password_login_context_reaches_the_grant_and_survives_refresh() {
    let fx = Fixture::new();
    let client = register(&fx, confidential(&ALL_GRANTS));
    create_user(&fx, "alice");
    let fixed_challenge = params(&client.id, &[("code_challenge", CODE_CHALLENGE)]);
    let started = block_on(fx.authz.start(&ctx(), fixed_challenge, None)).unwrap();
    let rid = request_id(&started.outcome);
    let csrf = started.csrf_token.unwrap();
    let signed_in_at = fx.env.deps.clock.now();
    let logged = block_on(
        fx.authz
            .login(&ctx(), rid, &csrf, credentials("alice", PASSWORD)),
    )
    .unwrap();
    assert_eq!(
        fx.env.store.state().authorization_requests[&rid].login_completed_at,
        Some(signed_in_at)
    );
    assert_eq!(detail(&fx, "login.succeeded", "method"), ["password"]);

    fx.env.clock.advance(Duration::seconds(30));
    let session = Some(&logged.session_token);
    let outcome = block_on(fx.authz.resume(&ctx(), rid, session)).unwrap();
    assert!(matches!(outcome, AuthorizeOutcome::ConsentRequired { .. }));
    let location =
        location_of(block_on(fx.authz.decide(&ctx(), rid, &csrf, session, true)).unwrap());
    let code = query_param(&location, "code").unwrap();
    let response = block_on(fx.token.exchange(
        &ctx(),
        client.basic(),
        unissued_code_request(&code),
    ))
    .unwrap();

    let expected = AuthenticationContext::try_new(signed_in_at, None, amr(&["pwd"])).unwrap();
    assert_eq!(session_context(&fx), expected);
    let state = fx.env.store.state();
    assert_eq!(
        state.authorization_requests[&rid].authentication.as_ref(),
        Some(&expected)
    );
    let code = state.authorization_codes.values().next().unwrap();
    assert_eq!(code.authentication.as_ref(), Some(&expected));
    let grant = state.grants.values().next().unwrap();
    assert_eq!(grant.authentication.as_ref(), Some(&expected));

    fx.env.clock.advance(Duration::seconds(30));
    block_on(fx.token.exchange(
        &ctx(),
        client.basic(),
        refresh_request(response.refresh_token.unwrap().expose(), None),
    ))
    .unwrap();
    let state = fx.env.store.state();
    assert_eq!(state.grants.len(), 1);
    let grant = state.grants.values().next().unwrap();
    assert_eq!(grant.authentication.as_ref(), Some(&expected));
}

#[test]
fn auth_time_within_the_leeway_is_rounded_to_now() {
    let (fx, _, result) = login_reporting(true, |now| {
        user().with_auth_time(now + Duration::seconds(60))
    });
    result.unwrap();
    assert_eq!(session_context(&fx).auth_time(), fx.env.deps.clock.now());

    let (fx, _, result) = login_reporting(true, |now| {
        user().with_auth_time(now - Duration::seconds(600))
    });
    result.unwrap();
    assert_eq!(
        session_context(&fx).auth_time(),
        fx.env.deps.clock.now() - Duration::seconds(600)
    );
    assert_eq!(detail(&fx, "login.succeeded", "method"), ["password"]);
}

#[test]
fn invalid_reports_leave_no_session_and_one_failure_audit() {
    type Report = Box<dyn FnOnce(OffsetDateTime) -> AuthenticatedUser>;
    let cases: [(&str, Report); 3] = [
        (
            "auth_time is in the future",
            Box::new(|now| user().with_auth_time(now + Duration::seconds(61))),
        ),
        (
            "amr is invalid",
            Box::new(|_| {
                let eleven = (0..11).map(|i| Amr::try_new(format!("m{i}")).unwrap());
                user().with_amr(eleven.collect())
            }),
        ),
        (
            "amr is invalid",
            Box::new(|_| user().with_amr(amr(&["pwd", "pwd"]))),
        ),
    ];
    for (message, report) in cases {
        let (fx, rid, result) = login_reporting(true, report);
        assert!(
            matches!(result, Err(LoginError::InvalidAuthentication(m)) if m == message),
            "{message}: {result:?}"
        );
        let state = fx.env.store.state();
        assert!(state.login_sessions.is_empty());
        assert_eq!(state.authorization_requests[&rid].login_completed_at, None);
        assert_eq!(
            detail(&fx, "login.failed", "reason"),
            ["invalid_authentication"]
        );
        assert_eq!(detail(&fx, "login.failed", "username"), ["alice"]);
    }
}

#[test]
fn an_inactive_user_looks_like_wrong_credentials() {
    let (fx, rid, result) = login_reporting(false, |_| user());
    assert!(matches!(result, Err(LoginError::InvalidCredentials)));
    let state = fx.env.store.state();
    assert!(state.login_sessions.is_empty());
    assert_eq!(state.authorization_requests[&rid].login_completed_at, None);
    assert_eq!(detail(&fx, "login.failed", "reason"), ["disabled"]);
    assert_eq!(detail(&fx, "login.failed", "username"), ["alice"]);
}

#[test]
fn authorize_saves_the_authentication_parameters_and_reports_their_errors() {
    let fx = Fixture::new();
    let client = register(&fx, confidential(&ALL_GRANTS));

    let extra = [("max_age", "60"), ("prompt", "login")];
    let started = block_on(fx.authz.start(&ctx(), params(&client.id, &extra), None)).unwrap();
    let rid = request_id(&started.outcome);
    let state = fx.env.store.state();
    let saved = &state.authorization_requests[&rid].authentication_requirements;
    assert_eq!(saved.max_age.map(|m| m.as_seconds()), Some(60));
    assert_eq!(saved.prompt, vec![Prompt::Login]);

    // Without a session the error is held until the user signs in.
    let extra = [("max_age", "-1")];
    let started = block_on(fx.authz.start(&ctx(), params(&client.id, &extra), None)).unwrap();
    let rid = request_id(&started.outcome);
    let state = fx.env.store.state();
    let held = &state.deferred_authorization_errors[&rid];
    assert_eq!(held.error, "invalid_request");
    assert_eq!(held.error_description, "max_age is invalid");
}

/// A fixture with `LoginMode::External` and one started request of an admin client.
fn external(extra: &[(&str, &str)]) -> (Fixture, StartResult) {
    let mut env = TestEnv::new(config().with_login(LoginMode::External {
        login_url: "https://as.example.com/signin".to_owned(),
    }));
    env.deps.authenticator = Arc::new(Reports {
        user: user(),
        active: true,
    });
    let fx = Fixture::with_env(env);
    let client = register(&fx, confidential(&ALL_GRANTS));
    let started = block_on(fx.authz.start(&ctx(), params(&client.id, extra), None)).unwrap();
    (fx, started)
}

fn complete(
    fx: &Fixture,
    started: &StartResult,
    user: AuthenticatedUser,
) -> Result<LoggedIn, LoginError> {
    let csrf = started.csrf_token.as_ref().unwrap();
    block_on(
        fx.authz
            .complete_login(&ctx(), request_id(&started.outcome), csrf, user),
    )
}

#[test]
fn complete_login_records_the_external_method() {
    let (fx, started) = external(&[]);
    let now = fx.env.deps.clock.now();
    complete(&fx, &started, user().with_auth_time(now)).unwrap();
    assert_eq!(detail(&fx, "login.succeeded", "method"), ["external"]);
    assert_eq!(session_context(&fx).auth_time(), now);
}

#[test]
fn an_external_login_needs_an_auth_time() {
    // The request parameters and the number of errors held until the user signs in.
    let cases: [(&[(&str, &str)], usize); 4] = [
        (&[], 0),
        (&[("prompt", "login")], 0),
        (&[("max_age", "60")], 0),
        (&[("scope", "no-such-scope")], 1),
    ];
    for (extra, held) in cases {
        let (fx, started) = external(extra);
        assert_eq!(
            fx.env.store.state().deferred_authorization_errors.len(),
            held,
            "{extra:?}"
        );
        let result = complete(&fx, &started, user());
        assert!(
            matches!(
                result,
                Err(LoginError::InvalidAuthentication("auth_time is required"))
            ),
            "{extra:?}: {result:?}"
        );
        assert!(fx.env.store.state().login_sessions.is_empty());
        assert_eq!(
            detail(&fx, "login.failed", "reason"),
            ["invalid_authentication"]
        );
        let now = fx.env.deps.clock.now();
        complete(&fx, &started, user().with_auth_time(now)).unwrap();
        assert_eq!(fx.env.store.state().login_sessions.len(), 1, "{extra:?}");
    }
}

#[test]
fn complete_login_is_only_for_external_login() {
    let (fx, started) = {
        let fx = Fixture::new();
        let client = register(&fx, confidential(&ALL_GRANTS));
        let started = block_on(fx.authz.start(&ctx(), params(&client.id, &[]), None)).unwrap();
        (fx, started)
    };
    let events = fx.env.store.audit_events().len();
    let result = complete(&fx, &started, user());
    assert!(matches!(
        result,
        Err(LoginError::InvalidAuthentication(
            "external login is not enabled"
        ))
    ));
    assert_eq!(fx.env.store.audit_events().len(), events);
}

#[test]
fn password_login_needs_a_screen_with_a_password() {
    let (fx, started) = external(&[]);
    let csrf = started.csrf_token.as_ref().unwrap();
    let result = block_on(fx.authz.login(
        &ctx(),
        request_id(&started.outcome),
        csrf,
        credentials("alice", PASSWORD),
    ));
    assert!(matches!(
        result,
        Err(LoginError::Authorize(AuthorizeError::NonRedirectable(
            NonRedirectableError::RequestNotFound
        )))
    ));
    assert!(fx.env.store.state().login_sessions.is_empty());
}

#[test]
fn login_form_returns_the_hint_only_with_the_csrf_token_of_the_request() {
    let extra = [
        ("login_hint", "alice@example.com"),
        ("max_age", "60"),
        ("acr_values", "a b"),
    ];
    let (fx, started) = external(&extra);
    let rid = request_id(&started.outcome);
    let form = |csrf| block_on(fx.authz.login_form(&ctx(), rid, csrf)).unwrap();
    let other = OpaqueToken::try_new(Secret::new("a".repeat(43))).unwrap();
    for view in [form(None), form(Some(&other))] {
        assert!(view.login_hint.is_none());
        assert!(view.reauthenticate);
        assert_eq!(view.max_age.map(|m| m.as_seconds()), Some(60));
        assert_eq!(view.acr_values.len(), 2);
    }
    let view = form(started.csrf_token.as_ref());
    assert_eq!(view.login_hint.unwrap().as_str(), "alice@example.com");
}
