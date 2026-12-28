//! The session decision and the common error ending (authentication.md, "セッションで足りるかの
//! 判定" and "エラーで終える").
mod common;

use std::sync::Arc;

use common::*;
use komainu_application::{
    ApplicationConfig, AuditKind, AuthenticatedUser, AuthenticationOutcome, AuthorizationService,
    AuthorizeError, AuthorizeOutcome, BoxFuture, LoginCredentials, NonRedirectableError,
    ResourceOwnerAuthenticator, ScopeDefinition, StartResult, StoreError, UnitOfWork,
};
use komainu_domain::{
    Acr, AuthorizationRequestId, AuthorizationRequestStatus, ClientId, OpaqueToken, ScopeToken,
    Subject,
};
use komainu_jose::JwkSet;
use komainu_jose::jwt::{self, Validation};
use komainu_testkit::TestEnv;
use serde_json::{Map, Value};
use time::Duration;

/// Signs "ext-user" in for any credentials, as of `age` ago.
struct Aged {
    env_clock: komainu_testkit::FixedClock,
    age: Duration,
}

impl ResourceOwnerAuthenticator for Aged {
    fn authenticate<'a>(
        &'a self,
        _uow: &'a mut dyn UnitOfWork,
        _credentials: &'a LoginCredentials,
    ) -> BoxFuture<'a, Result<AuthenticationOutcome, StoreError>> {
        let now = komainu_application::Clock::now(&self.env_clock);
        let user = AuthenticatedUser::new(Subject::try_new("ext-user".to_owned()).unwrap())
            .with_auth_time(now - self.age);
        Box::pin(async { Ok(AuthenticationOutcome::Authenticated(user)) })
    }

    fn is_active<'a>(
        &'a self,
        _uow: &'a mut dyn UnitOfWork,
        _subject: &'a Subject,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async { Ok(true) })
    }
}

/// `config()` that also knows `openid`.
fn openid_config() -> ApplicationConfig {
    let mut config = config();
    config.scopes.push(ScopeDefinition {
        name: ScopeToken::try_new("openid".to_owned()).unwrap(),
        description: "Sign you in".to_owned(),
    });
    config
}

/// A fixture whose logins report an authentication `age` old.
fn fixture(age: Duration) -> Fixture {
    let mut env = TestEnv::new(openid_config());
    env.deps.authenticator = Arc::new(Aged {
        env_clock: env.clock.clone(),
        age,
    });
    Fixture::with_env(env)
}

fn admin_client(fx: &Fixture) -> ClientId {
    register(fx, confidential(&ALL_GRANTS)).id
}

fn skipping_client(fx: &Fixture) -> ClientId {
    let mut input = confidential(&ALL_GRANTS);
    input.skip_consent = true;
    register(fx, input).id
}

fn dynamic_client(fx: &Fixture) -> ClientId {
    insert_dynamic_client(fx, "dcr-client", REDIRECT)
}

fn start(
    fx: &Fixture,
    client: &ClientId,
    extra: &[(&str, &str)],
    session: Option<&OpaqueToken>,
) -> Result<StartResult, AuthorizeError> {
    block_on(fx.authz.start(&ctx(), params(client, extra), session))
}

/// Signs in through a request of its own and returns the session.
fn session(fx: &Fixture, client: &ClientId) -> OpaqueToken {
    let started = start(fx, client, &[], None).unwrap();
    sign_in(
        fx,
        request_id(&started.outcome),
        &started.csrf_token.unwrap(),
    )
}

fn sign_in(fx: &Fixture, rid: AuthorizationRequestId, csrf: &OpaqueToken) -> OpaqueToken {
    block_on(
        fx.authz
            .login(&ctx(), rid, csrf, credentials("alice", PASSWORD)),
    )
    .unwrap()
    .session_token
}

fn resume(
    fx: &Fixture,
    rid: AuthorizationRequestId,
    session: &OpaqueToken,
) -> Result<AuthorizeOutcome, AuthorizeError> {
    block_on(fx.authz.resume(&ctx(), rid, Some(session)))
}

fn decide(
    fx: &Fixture,
    rid: AuthorizationRequestId,
    csrf: &OpaqueToken,
    session: &OpaqueToken,
    approve: bool,
) -> Result<AuthorizeOutcome, AuthorizeError> {
    block_on(fx.authz.decide(&ctx(), rid, csrf, Some(session), approve))
}

/// Asserts a redirect to the client with `error` and returns its `Location`.
fn assert_redirected_error<T: std::fmt::Debug>(
    result: Result<T, AuthorizeError>,
    code: &str,
    description: &str,
) -> String {
    match result {
        Err(AuthorizeError::Redirect { location, error }) => {
            assert_eq!(error.as_str(), code);
            assert_eq!(query_param(&location, "error").as_deref(), Some(code));
            assert_eq!(
                query_param(&location, "error_description").as_deref(),
                Some(description.replace(' ', "+").as_str())
            );
            assert_eq!(query_param(&location, "state").as_deref(), Some("xyz"));
            assert!(query_param(&location, "iss").is_some());
            location
        }
        other => panic!("expected {code}, got {other:?}"),
    }
}

const SIGN_IN_AGAIN: &str = "the user must sign in again";
const UNMET: &str = "the requested authentication requirements cannot be met";

/// `(subject, error)` of every `authorization.denied` event.
fn denials(fx: &Fixture) -> Vec<(Option<String>, Option<String>)> {
    fx.env
        .store
        .audit_events()
        .into_iter()
        .filter(|e| e.kind == AuditKind::AuthorizationDenied)
        .map(|e| {
            assert!(e.details.contains_key("scope"));
            (
                e.subject.map(|s| s.as_inner().to_owned()),
                e.details.get("error").cloned(),
            )
        })
        .collect()
}

fn status(fx: &Fixture, rid: AuthorizationRequestId) -> AuthorizationRequestStatus {
    fx.env.store.state().authorization_requests[&rid].status
}

#[test]
fn max_age_accepts_60_seconds_and_asks_again_at_61() {
    for (age, proceeds) in [(60, true), (61, false)] {
        let fx = fixture(Duration::seconds(age));
        let client = skipping_client(&fx);
        let session = session(&fx, &client);
        let outcome = start(&fx, &client, &[("max_age", "60")], Some(&session))
            .unwrap()
            .outcome;
        assert_eq!(
            matches!(outcome, AuthorizeOutcome::Redirect { .. }),
            proceeds,
            "{age}: {outcome:?}"
        );
        assert_eq!(
            matches!(outcome, AuthorizeOutcome::LoginRequired { .. }),
            !proceeds,
            "{age}: {outcome:?}"
        );
    }
}

#[test]
fn a_login_for_the_request_is_not_asked_again_at_consent() {
    let fx = fixture(Duration::ZERO);
    let client = admin_client(&fx);
    let started = start(&fx, &client, &[("max_age", "0")], None).unwrap();
    let rid = request_id(&started.outcome);
    let csrf = started.csrf_token.unwrap();
    let session = sign_in(&fx, rid, &csrf);
    fx.env.clock.advance(Duration::seconds(30));
    let outcome = resume(&fx, rid, &session).unwrap();
    assert!(matches!(outcome, AuthorizeOutcome::ConsentRequired { .. }));
    let location = location_of(decide(&fx, rid, &csrf, &session, true).unwrap());
    assert!(query_param(&location, "code").is_some());
}

#[test]
fn prompt_login_ignores_the_session_of_another_request() {
    let fx = fixture(Duration::ZERO);
    let client = skipping_client(&fx);
    let session = session(&fx, &client);
    fx.env.clock.advance(Duration::seconds(30));
    let outcome = start(&fx, &client, &[("prompt", "login")], Some(&session))
        .unwrap()
        .outcome;
    assert!(matches!(outcome, AuthorizeOutcome::LoginRequired { .. }));
}

#[test]
fn a_login_that_is_too_old_ends_the_request_for_good() {
    // The authenticator reports a 10 minute old authentication even after a login.
    let fx = fixture(Duration::seconds(600));
    let client = admin_client(&fx);
    let started = start(&fx, &client, &[("prompt", "login")], None).unwrap();
    let rid = request_id(&started.outcome);
    let session = sign_in(&fx, rid, &started.csrf_token.unwrap());
    assert_redirected_error(resume(&fx, rid, &session), "login_required", SIGN_IN_AGAIN);
    assert_eq!(status(&fx, rid), AuthorizationRequestStatus::Denied);
    assert_eq!(
        denials(&fx),
        [(
            Some("ext-user".to_owned()),
            Some("login_required".to_owned())
        )]
    );
    assert!(matches!(
        resume(&fx, rid, &session),
        Err(AuthorizeError::NonRedirectable(
            NonRedirectableError::RequestNotFound
        ))
    ));
}

#[test]
fn acr_values_fail_only_without_openid() {
    let fx = fixture(Duration::ZERO);
    let mut input = confidential(&ALL_GRANTS);
    input.skip_consent = true;
    input.allowed_scopes = scopes("openid read");
    let client = register(&fx, input).id;
    let session = session(&fx, &client);
    let openid = [("scope", "openid read"), ("acr_values", "1 2")];
    let outcome = start(&fx, &client, &openid, Some(&session))
        .unwrap()
        .outcome;
    assert!(matches!(outcome, AuthorizeOutcome::Redirect { .. }));
    let plain = [("scope", "read"), ("acr_values", "1 2")];
    assert_redirected_error(
        start(&fx, &client, &plain, Some(&session)),
        "unmet_authentication_requirements",
        UNMET,
    );
    // Not stored: `start` ends the request before saving it.
    let state = fx.env.store.state();
    assert!(
        state
            .authorization_requests
            .values()
            .all(|r| r.status != AuthorizationRequestStatus::Denied)
    );
}

#[test]
fn openid_from_the_default_scopes_counts() {
    let fx = fixture(Duration::ZERO);
    let mut input = confidential(&ALL_GRANTS);
    input.skip_consent = true;
    input.allowed_scopes = scopes("openid");
    input.default_scopes = scopes("openid");
    let client = register(&fx, input).id;
    let session = session(&fx, &client);
    let mut request = params(&client, &[("acr_values", "1")]);
    request.scope = None;
    let outcome = block_on(fx.authz.start(&ctx(), request, Some(&session)))
        .unwrap()
        .outcome;
    assert!(matches!(outcome, AuthorizeOutcome::Redirect { .. }));
}

#[test]
fn a_supported_acr_value_asks_for_a_login() {
    let acr = Acr::try_new("1".to_owned()).unwrap();
    let fx = Fixture::with_config(config().with_acr_values_supported(vec![acr]));
    let client = skipping_client(&fx);
    create_user(&fx, "alice");
    let session = session(&fx, &client);
    let outcome = start(&fx, &client, &[("acr_values", "1")], Some(&session))
        .unwrap()
        .outcome;
    assert!(matches!(outcome, AuthorizeOutcome::LoginRequired { .. }));
}

#[test]
fn a_consent_that_outlives_max_age_goes_back_to_the_login() {
    let fx = fixture(Duration::ZERO);
    let client = admin_client(&fx);
    let session = session(&fx, &client);
    fx.env.clock.advance(Duration::seconds(50));
    let started = start(&fx, &client, &[("max_age", "60")], Some(&session)).unwrap();
    let rid = request_id(&started.outcome);
    let csrf = started.csrf_token.unwrap();
    fx.env.clock.advance(Duration::seconds(20));
    assert!(matches!(
        decide(&fx, rid, &csrf, &session, true),
        Err(AuthorizeError::NonRedirectable(
            NonRedirectableError::LoginRequired
        ))
    ));
    assert_eq!(status(&fx, rid), AuthorizationRequestStatus::Pending);
    let session = sign_in(&fx, rid, &csrf);
    let location = location_of(decide(&fx, rid, &csrf, &session, true).unwrap());
    assert!(query_param(&location, "code").is_some());
}

#[test]
fn a_denial_is_not_checked_against_max_age() {
    for dynamic in [false, true] {
        let fx = fixture(Duration::ZERO);
        let client = if dynamic {
            dynamic_client(&fx)
        } else {
            admin_client(&fx)
        };
        let session = session(&fx, &client);
        let started = start(&fx, &client, &[("max_age", "60")], Some(&session)).unwrap();
        let rid = request_id(&started.outcome);
        fx.env.clock.advance(Duration::seconds(120));
        let location =
            location_of(decide(&fx, rid, &started.csrf_token.unwrap(), &session, false).unwrap());
        assert_eq!(
            query_param(&location, "error").as_deref(),
            Some("access_denied")
        );
        assert_eq!(denials(&fx), [(Some("ext-user".to_owned()), None)]);
    }
}

#[test]
fn prompt_none_answers_an_admin_client_without_any_screen() {
    let fx = fixture(Duration::ZERO);
    let client = admin_client(&fx);
    let silent = [("prompt", "none")];
    assert_redirected_error(
        start(&fx, &client, &silent, None),
        "login_required",
        SIGN_IN_AGAIN,
    );
    assert_eq!(denials(&fx), [(None, Some("login_required".to_owned()))]);
    assert!(fx.env.store.state().authorization_requests.is_empty());

    let session = session(&fx, &client);
    assert_redirected_error(
        start(&fx, &client, &silent, Some(&session)),
        "consent_required",
        "the user must consent",
    );
    let skipping = skipping_client(&fx);
    let outcome = start(&fx, &skipping, &silent, Some(&session))
        .unwrap()
        .outcome;
    let location = location_of(outcome);
    assert!(query_param(&location, "code").is_some());
}

#[test]
fn prompt_none_never_redirects_a_dynamic_client_without_a_session() {
    let fx = Fixture::new();
    let client = dynamic_client(&fx);
    assert!(matches!(
        start(&fx, &client, &[("prompt", "none")], None),
        Err(AuthorizeError::LoginRejected)
    ));
    assert_eq!(denials(&fx), [(None, Some("login_required".to_owned()))]);
    assert!(
        fx.env
            .store
            .state()
            .deferred_authorization_errors
            .is_empty()
    );
}

#[test]
fn a_dynamic_client_error_is_confirmed_by_the_signed_in_user() {
    // From `start`.
    let fx = fixture(Duration::ZERO);
    let client = dynamic_client(&fx);
    let session = session(&fx, &client);
    let started = start(&fx, &client, &[("prompt", "none")], Some(&session)).unwrap();
    let AuthorizeOutcome::ErrorRedirectConfirmation { request_id, prompt } = started.outcome else {
        panic!("expected a confirmation, got {:?}", started.outcome);
    };
    assert_eq!(prompt.error, "consent_required");
    confirm(
        &fx,
        request_id,
        &started.csrf_token.unwrap(),
        &session,
        "consent_required",
    );

    // From `resume`.
    let fx = fixture(Duration::seconds(600));
    let client = dynamic_client(&fx);
    let started = start(&fx, &client, &[("prompt", "login")], None).unwrap();
    let rid = request_id_of(&started);
    let csrf = started.csrf_token.unwrap();
    let session = sign_in(&fx, rid, &csrf);
    let outcome = resume(&fx, rid, &session).unwrap();
    assert!(matches!(
        &outcome,
        AuthorizeOutcome::ErrorRedirectConfirmation { request_id, prompt }
            if *request_id == rid && prompt.error == "login_required"
    ));
    assert_eq!(status(&fx, rid), AuthorizationRequestStatus::Denied);
    confirm(&fx, rid, &csrf, &session, "login_required");
}

fn request_id_of(started: &StartResult) -> AuthorizationRequestId {
    request_id(&started.outcome)
}

fn confirm(
    fx: &Fixture,
    rid: AuthorizationRequestId,
    csrf: &OpaqueToken,
    session: &OpaqueToken,
    error: &str,
) {
    let outcome = block_on(
        fx.authz
            .confirm_error_redirect(&ctx(), rid, csrf, Some(session)),
    )
    .unwrap();
    let location = location_of(outcome);
    assert_eq!(query_param(&location, "error").as_deref(), Some(error));
}

#[test]
fn a_request_uri_is_used_up_by_login_required() {
    let fx = Fixture::new();
    let client = register(&fx, confidential(&ALL_GRANTS));
    let service =
        komainu_application::PushedAuthorizationService::new(fx.authz.clone(), fx.token.clone());
    let mut body = params(&client.id, &[("prompt", "none")]);
    body.client_id = Some(client.id.as_inner().to_owned());
    let pushed = block_on(service.push(&ctx(), client.basic(), body, None)).unwrap();
    let by_uri = || {
        komainu_application::AuthorizeParams::from_pairs(vec![
            ("client_id".to_owned(), client.id.as_inner().to_owned()),
            ("request_uri".to_owned(), pushed.request_uri.clone()),
        ])
    };
    let first = block_on(fx.authz.start(&ctx(), by_uri(), None));
    assert_redirected_error(first, "login_required", SIGN_IN_AGAIN);
    assert!(matches!(
        block_on(fx.authz.start(&ctx(), by_uri(), None)),
        Err(AuthorizeError::NonRedirectable(
            NonRedirectableError::InvalidRequestUri
        ))
    ));
}

#[test]
fn a_failed_signing_leaves_the_request_and_its_request_uri_as_they_were() {
    let mut env = signing_env(config(), &[komainu_domain::SigningAlgorithm::Es256]);
    env.deps.authenticator = Arc::new(Aged {
        env_clock: env.clock.clone(),
        age: Duration::seconds(600),
    });
    let fx = Fixture::with_env(env);
    let client = register(&fx, confidential(&ALL_GRANTS));
    let service =
        komainu_application::PushedAuthorizationService::new(fx.authz.clone(), fx.token.clone());
    let extra = [("prompt", "login"), ("response_mode", "jwt")];
    let mut body = params(&client.id, &extra);
    body.client_id = Some(client.id.as_inner().to_owned());
    let pushed = block_on(service.push(&ctx(), client.basic(), body, None)).unwrap();
    let by_uri = komainu_application::AuthorizeParams::from_pairs(vec![
        ("client_id".to_owned(), client.id.as_inner().to_owned()),
        ("request_uri".to_owned(), pushed.request_uri),
    ]);
    let started = block_on(fx.authz.start(&ctx(), by_uri, None)).unwrap();
    let rid = request_id(&started.outcome);
    let session = sign_in(&fx, rid, &started.csrf_token.unwrap());

    let mut deps = fx.env.deps.clone();
    deps.signing_keys = None;
    let without_signing = AuthorizationService::new(deps);
    assert!(matches!(
        block_on(without_signing.resume(&ctx(), rid, Some(&session))),
        Err(AuthorizeError::ResponseSigning(_))
    ));
    assert_eq!(status(&fx, rid), AuthorizationRequestStatus::Pending);
    assert!(denials(&fx).is_empty());
    let used: Vec<_> = fx
        .env
        .store
        .state()
        .pushed_authorization_requests
        .values()
        .map(|row| row.used_at)
        .collect();
    assert_eq!(used, [None]);

    match resume(&fx, rid, &session) {
        Err(AuthorizeError::Redirect { location, .. }) => {
            assert!(query_param(&location, "error").is_none(), "{location}");
            let claims = claims_of(&fx, &location, &client.id);
            assert_eq!(claims["error"], "login_required");
            assert_eq!(claims["iss"], ISSUER);
        }
        other => panic!("expected a signed error, got {other:?}"),
    }
}

/// Verifies the JWT of a signed response with the JWKS of the server and returns its payload.
fn claims_of(fx: &Fixture, location: &str, client: &ClientId) -> Map<String, Value> {
    let token = query_param(location, "response").unwrap_or_else(|| panic!("{location}"));
    let service = fx.env.deps.signing_keys.clone().unwrap();
    let jwks = JwkSet::from_json(&block_on(service.jwks_json()).unwrap()).unwrap();
    let validation = Validation::new(ISSUER, client.as_inner());
    jwt::decode::<Value>(&token, jwks.keys(), &validation, fx.env.deps.clock.now()).unwrap();
    jws_part(&token, 1)
}

#[test]
fn a_failed_signing_on_confirmation_keeps_the_error_for_another_try() {
    let fx = Fixture::with_env(signing_env(
        config(),
        &[komainu_domain::SigningAlgorithm::Es256],
    ));
    create_user(&fx, "alice");
    let client = dynamic_client(&fx);
    let session = session(&fx, &client);
    let extra = [("prompt", "none"), ("response_mode", "jwt")];
    let started = start(&fx, &client, &extra, Some(&session)).unwrap();
    let rid = request_id(&started.outcome);
    let csrf = started.csrf_token.unwrap();

    let mut deps = fx.env.deps.clone();
    deps.signing_keys = None;
    let without_signing = AuthorizationService::new(deps);
    assert!(matches!(
        block_on(without_signing.confirm_error_redirect(&ctx(), rid, &csrf, Some(&session))),
        Err(AuthorizeError::ResponseSigning(_))
    ));
    assert!(
        fx.env
            .store
            .state()
            .deferred_authorization_errors
            .contains_key(&rid)
    );

    let outcome = block_on(
        fx.authz
            .confirm_error_redirect(&ctx(), rid, &csrf, Some(&session)),
    )
    .unwrap();
    let claims = claims_of(&fx, &location_of(outcome), &client);
    assert_eq!(claims["error"], "consent_required");
}
