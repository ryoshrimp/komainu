//! Acceptance tests of `AuthorizationService` (application.md).
mod common;

use common::*;
use komainu_application::{
    AuthorizeError, AuthorizeOutcome, AuthorizeParams, LoginError, NonRedirectableError,
};
use komainu_domain::{ClientId, GrantType, OpaqueToken, RedirectUri, ResourceUri, Username};

/// `ISSUER` as it appears percent-encoded in a query string.
const ISS: &str = "https%3A%2F%2Fas.example.com";

fn setup(skip_consent: bool) -> (Fixture, Registered) {
    let fx = Fixture::new();
    let mut input = confidential(&ALL_GRANTS);
    input.skip_consent = skip_consent;
    let client = register(&fx, input);
    create_user(&fx, "alice");
    (fx, client)
}

fn count_events(fx: &Fixture, kind: &str) -> usize {
    fx.env
        .store
        .audit_events()
        .iter()
        .filter(|e| e.kind.as_str() == kind)
        .count()
}

fn start(
    fx: &Fixture,
    p: AuthorizeParams,
) -> Result<komainu_application::StartResult, AuthorizeError> {
    block_on(fx.authz.start(&ctx(), p, None))
}

/// Signs `alice` in through a deferred error (so no authorization request is stored).
fn live_session(fx: &Fixture, client: &ClientId) -> OpaqueToken {
    let s = start(fx, params(client, &[("scope", "no-such-scope")])).unwrap();
    block_on(fx.authz.login(
        &ctx(),
        request_id(&s.outcome),
        &s.csrf_token.unwrap(),
        credentials("alice", PASSWORD),
    ))
    .unwrap()
    .session_token
}

/// `start` with a valid login session: redirectable errors are redirected at once.
fn start_signed_in(
    fx: &Fixture,
    p: AuthorizeParams,
) -> Result<komainu_application::StartResult, AuthorizeError> {
    let client = ClientId::try_new(p.client_id.clone().unwrap()).unwrap();
    let session = live_session(fx, &client);
    block_on(fx.authz.start(&ctx(), p, Some(&session)))
}

fn non_redirectable(
    r: Result<komainu_application::StartResult, AuthorizeError>,
) -> NonRedirectableError {
    match r {
        Err(AuthorizeError::NonRedirectable(e)) => e,
        other => panic!("expected non-redirectable error, got {other:?}"),
    }
}

fn redirect_location(r: Result<komainu_application::StartResult, AuthorizeError>) -> String {
    match r {
        Err(AuthorizeError::Redirect { location, .. }) => location,
        other => panic!("expected redirect error, got {other:?}"),
    }
}

#[test]
fn start_without_session_requires_login_and_stores_request() {
    let (fx, client) = setup(false);
    let result = start(&fx, params(&client.id, &[])).unwrap();
    assert!(matches!(
        result.outcome,
        AuthorizeOutcome::LoginRequired { .. }
    ));
    assert!(result.csrf_token.is_some());
    assert_eq!(fx.env.store.state().authorization_requests.len(), 1);
}

#[test]
fn unknown_client_is_non_redirectable_and_stores_nothing() {
    let (fx, _) = setup(false);
    let unknown = komainu_domain::ClientId::try_new("nobody".to_owned()).unwrap();
    let e = non_redirectable(start(&fx, params(&unknown, &[])));
    assert!(matches!(e, NonRedirectableError::UnknownClient));
    assert!(fx.env.store.state().authorization_requests.is_empty());
}

#[test]
fn redirect_uri_must_match_exactly() {
    let (fx, client) = setup(false);
    let e = non_redirectable(start(
        &fx,
        params(&client.id, &[("redirect_uri", "https://app.example/cb2")]),
    ));
    assert!(
        matches!(e, NonRedirectableError::RedirectUriMismatch),
        "{e:?}"
    );
}

#[test]
fn unsupported_response_type_redirects_with_error() {
    let (fx, client) = setup(false);
    let location = redirect_location(start_signed_in(
        &fx,
        params(&client.id, &[("response_type", "token")]),
    ));
    assert!(
        location.starts_with(&format!(
            "{REDIRECT}?error=unsupported_response_type&error_description="
        )),
        "{location}"
    );
    assert!(location.starts_with(&format!(
        "{REDIRECT}?error=unsupported_response_type&error_description="
    )));
    assert_eq!(query_param(&location, "state").as_deref(), Some("xyz"));
    assert!(
        location.ends_with(&format!("&state=xyz&iss={ISS}")),
        "{location}"
    );
}

#[test]
fn scope_not_allowed_redirects_with_invalid_scope() {
    let (fx, client) = setup(false);
    let location = redirect_location(start_signed_in(
        &fx,
        params(&client.id, &[("scope", "admin")]),
    ));
    assert_eq!(
        query_param(&location, "error").as_deref(),
        Some("invalid_scope")
    );
    assert_eq!(query_param(&location, "state").as_deref(), Some("xyz"));
}

#[test]
fn missing_state_is_invalid_request_when_required() {
    let fx = Fixture::with_config(config().with_require_state(true));
    let client = register(&fx, confidential(&ALL_GRANTS));
    create_user(&fx, "alice");
    let p = AuthorizeParams::from_pairs([
        ("response_type".to_owned(), "code".to_owned()),
        ("client_id".to_owned(), client.id.as_inner().to_string()),
        ("redirect_uri".to_owned(), REDIRECT.to_owned()),
    ]);
    let location = redirect_location(start_signed_in(&fx, p));
    assert_eq!(
        query_param(&location, "error").as_deref(),
        Some("invalid_request")
    );
}

#[test]
fn duplicate_parameters_are_rejected() {
    let (fx, client) = setup(false);
    let dup_client = AuthorizeParams::from_pairs([
        ("response_type".to_owned(), "code".to_owned()),
        ("client_id".to_owned(), client.id.as_inner().to_string()),
        ("client_id".to_owned(), client.id.as_inner().to_string()),
        ("redirect_uri".to_owned(), REDIRECT.to_owned()),
    ]);
    assert!(matches!(
        non_redirectable(start(&fx, dup_client)),
        NonRedirectableError::DuplicateParameter
    ));
    let mut dup_scope = params(&client.id, &[("scope", "read")]);
    dup_scope.duplicated.push("scope");
    let location = redirect_location(start_signed_in(&fx, dup_scope));
    assert_eq!(
        query_param(&location, "error").as_deref(),
        Some("invalid_request")
    );
    // from_pairs tracks duplicates among the seven known names only.
    let p = AuthorizeParams::from_pairs([
        ("scope".to_owned(), "read".to_owned()),
        ("scope".to_owned(), "write".to_owned()),
        ("other".to_owned(), "1".to_owned()),
        ("other".to_owned(), "2".to_owned()),
        ("state".to_owned(), String::new()),
    ]);
    assert_eq!(p.duplicated, vec!["scope"]);
    assert_eq!(p.state, None);
    let p = AuthorizeParams::from_pairs([
        ("code_challenge".to_owned(), "a".to_owned()),
        ("code_challenge".to_owned(), "b".to_owned()),
        ("code_challenge_method".to_owned(), "S256".to_owned()),
        ("code_challenge_method".to_owned(), "S256".to_owned()),
    ]);
    assert_eq!(
        p.duplicated,
        vec!["code_challenge", "code_challenge_method"]
    );
}

/// The `error_description` of the redirect an invalid PKCE request produces (P-1 to P-4).
fn pkce_error(fx: &Fixture, p: AuthorizeParams) -> String {
    let location = redirect_location(start_signed_in(fx, p));
    assert_eq!(
        query_param(&location, "error").as_deref(),
        Some("invalid_request")
    );
    assert_eq!(query_param(&location, "state").as_deref(), Some("xyz"));
    assert!(location.starts_with(REDIRECT));
    assert!(fx.env.store.state().authorization_requests.is_empty());
    query_param(&location, "error_description").unwrap()
}

#[test]
fn missing_code_challenge_is_rejected() {
    let (fx, client) = setup(false);
    let p = params(&client.id, &[("code_challenge", "")]);
    assert_eq!(pkce_error(&fx, p), "code_challenge+is+required");
}

#[test]
fn missing_code_challenge_is_rejected_for_public_clients() {
    let mut cfg = config();
    cfg.allow_public_clients = true;
    let fx = Fixture::with_config(cfg);
    let mut input = confidential(&[komainu_domain::GrantType::AuthorizationCode]);
    input.client_type = komainu_domain::ClientType::Public;
    input.auth_method = komainu_domain::TokenEndpointAuthMethod::None;
    let public = block_on(fx.admin.register_client(&ctx(), input)).unwrap();
    create_user(&fx, "alice");
    let p = params(&public.client.id, &[("code_challenge", "")]);
    assert_eq!(pkce_error(&fx, p), "code_challenge+is+required");
}

#[test]
fn code_challenge_method_must_be_s256() {
    let (fx, client) = setup(false);
    for method in ["", "plain", "s256"] {
        let p = params(&client.id, &[("code_challenge_method", method)]);
        assert_eq!(
            pkce_error(&fx, p),
            "code_challenge_method+must+be+S256",
            "{method:?}"
        );
    }
}

#[test]
fn malformed_code_challenge_is_rejected() {
    let (fx, client) = setup(false);
    let ok = CODE_CHALLENGE;
    for bad in [
        &ok[..42],
        &format!("{ok}A"),
        &format!("{}=", &ok[..42]),
        &format!("+{}", &ok[1..]),
        &format!("/{}", &ok[1..]),
        "ZtNPunH49FD35FWYhT5Tv8I7vRKQJ8uxMaL0_9eHjNB",
    ] {
        let p = params(&client.id, &[("code_challenge", bad)]);
        assert_eq!(pkce_error(&fx, p), "code_challenge+is+malformed", "{bad}");
    }
}

#[test]
fn duplicate_pkce_parameters_are_rejected() {
    let (fx, client) = setup(false);
    for name in ["code_challenge", "code_challenge_method"] {
        let mut p = params(&client.id, &[]);
        p.duplicated.push(name);
        assert_eq!(pkce_error(&fx, p), "a+parameter+appears+more+than+once");
    }
}

fn started(
    fx: &Fixture,
    client: &Registered,
) -> (
    komainu_domain::AuthorizationRequestId,
    komainu_domain::OpaqueToken,
) {
    let s = start(fx, params(&client.id, &[("scope", "read")])).unwrap();
    (request_id(&s.outcome), s.csrf_token.unwrap())
}

#[test]
fn wrong_password_fails_and_commits_login_failed_audit() {
    let (fx, client) = setup(false);
    let (rid, csrf) = started(&fx, &client);
    let r = block_on(
        fx.authz
            .login(&ctx(), rid, &csrf, credentials("alice", "wrong")),
    );
    assert!(matches!(r, Err(LoginError::InvalidCredentials)));
    assert_eq!(count_events(&fx, "login.failed"), 1);
}

#[test]
fn wrong_csrf_is_rejected() {
    let (fx, client) = setup(false);
    let (rid, _) = started(&fx, &client);
    let other = start(&fx, params(&client.id, &[]))
        .unwrap()
        .csrf_token
        .unwrap();
    let r = block_on(
        fx.authz
            .login(&ctx(), rid, &other, credentials("alice", PASSWORD)),
    );
    assert!(matches!(
        r,
        Err(LoginError::Authorize(AuthorizeError::NonRedirectable(
            NonRedirectableError::CsrfMismatch
        )))
    ));
    // The password is not checked, so a wrong one changes neither the error nor the audit.
    let r = block_on(
        fx.authz
            .login(&ctx(), rid, &other, credentials("alice", "wrong")),
    );
    assert!(matches!(
        r,
        Err(LoginError::Authorize(AuthorizeError::NonRedirectable(
            NonRedirectableError::CsrfMismatch
        )))
    ));
    assert_eq!(count_events(&fx, "login.failed"), 0);
}

#[test]
fn consent_flow_issues_code_and_stores_consent() {
    let (fx, client) = setup(false);
    let (rid, csrf) = started(&fx, &client);
    let logged = block_on(
        fx.authz
            .login(&ctx(), rid, &csrf, credentials("alice", PASSWORD)),
    )
    .unwrap();
    let outcome = block_on(fx.authz.resume(&ctx(), rid, Some(&logged.session_token))).unwrap();
    assert!(matches!(outcome, AuthorizeOutcome::ConsentRequired { .. }));
    let location = location_of(
        block_on(
            fx.authz
                .decide(&ctx(), rid, &csrf, Some(&logged.session_token), true),
        )
        .unwrap(),
    );
    assert!(location.starts_with(REDIRECT));
    assert_eq!(query_param(&location, "code").unwrap().len(), 43);
    assert_eq!(query_param(&location, "state").as_deref(), Some("xyz"));
    let code = query_param(&location, "code").unwrap();
    assert_eq!(
        location,
        format!("{REDIRECT}?code={code}&state=xyz&iss={ISS}")
    );
    assert_eq!(fx.env.store.state().consents.len(), 1);
}

/// Logs in on a `skip_consent` client and returns the redirect location.
fn skip_consent_location(fx: &Fixture, p: AuthorizeParams) -> String {
    let s = start(fx, p).unwrap();
    let rid = request_id(&s.outcome);
    let csrf = s.csrf_token.unwrap();
    let logged = block_on(
        fx.authz
            .login(&ctx(), rid, &csrf, credentials("alice", PASSWORD)),
    )
    .unwrap();
    match block_on(fx.authz.resume(&ctx(), rid, Some(&logged.session_token))).unwrap() {
        AuthorizeOutcome::Redirect { location } => location,
        other => panic!("expected redirect, got {other:?}"),
    }
}

#[test]
fn success_redirect_without_state_ends_with_iss() {
    let (fx, client) = setup(true);
    let p = params(&client.id, &[("scope", "read"), ("state", "")]);
    let location = skip_consent_location(&fx, p);
    let code = query_param(&location, "code").unwrap();
    assert_eq!(location, format!("{REDIRECT}?code={code}&iss={ISS}"));
}

#[test]
fn success_redirect_keeps_existing_query_before_iss() {
    let fx = Fixture::new();
    let uri = "https://client.example.com/cb?x=1";
    let mut input = confidential(&ALL_GRANTS);
    input.skip_consent = true;
    input.redirect_uris = vec![RedirectUri::try_new(uri.to_owned()).unwrap()];
    let client = register(&fx, input);
    create_user(&fx, "alice");
    let p = params(&client.id, &[("scope", "read"), ("redirect_uri", uri)]);
    let location = skip_consent_location(&fx, p);
    let code = query_param(&location, "code").unwrap();
    assert_eq!(
        location,
        format!("https://client.example.com/cb?x=1&code={code}&state=xyz&iss={ISS}")
    );
}

#[test]
fn stored_consent_skips_prompt_unless_scope_grows() {
    let (fx, client) = setup(false);
    obtain_code(&fx, &client.id, "alice", &[("scope", "read")]);
    // Same scope: the session is needed, so log in again and resume.
    let s = start(&fx, params(&client.id, &[("scope", "read")])).unwrap();
    let rid = request_id(&s.outcome);
    let logged = block_on(fx.authz.login(
        &ctx(),
        rid,
        s.csrf_token.as_ref().unwrap(),
        credentials("alice", PASSWORD),
    ))
    .unwrap();
    let again = block_on(fx.authz.start(
        &ctx(),
        params(&client.id, &[("scope", "read")]),
        Some(&logged.session_token),
    ))
    .unwrap();
    match again.outcome {
        AuthorizeOutcome::Redirect { location } => {
            assert!(query_param(&location, "code").is_some())
        }
        other => panic!("expected redirect, got {other:?}"),
    }
    let more = block_on(fx.authz.start(
        &ctx(),
        params(&client.id, &[("scope", "read write")]),
        Some(&logged.session_token),
    ))
    .unwrap();
    assert!(matches!(
        more.outcome,
        AuthorizeOutcome::ConsentRequired { .. }
    ));
}

#[test]
fn skip_consent_client_redirects_after_login() {
    let (fx, client) = setup(true);
    let (rid, csrf) = started(&fx, &client);
    let logged = block_on(
        fx.authz
            .login(&ctx(), rid, &csrf, credentials("alice", PASSWORD)),
    )
    .unwrap();
    let outcome = block_on(fx.authz.resume(&ctx(), rid, Some(&logged.session_token))).unwrap();
    assert!(matches!(outcome, AuthorizeOutcome::Redirect { .. }));
}

#[test]
fn denial_redirects_with_access_denied_and_request_is_consumed() {
    let (fx, client) = setup(false);
    let (rid, csrf) = started(&fx, &client);
    let logged = block_on(
        fx.authz
            .login(&ctx(), rid, &csrf, credentials("alice", PASSWORD)),
    )
    .unwrap();
    let location = location_of(
        block_on(
            fx.authz
                .decide(&ctx(), rid, &csrf, Some(&logged.session_token), false),
        )
        .unwrap(),
    );
    assert_eq!(
        location,
        format!(
            "{REDIRECT}?error=access_denied&error_description={}&state=xyz&iss={ISS}",
            query_param(&location, "error_description").unwrap()
        )
    );
    let again = block_on(
        fx.authz
            .decide(&ctx(), rid, &csrf, Some(&logged.session_token), false),
    );
    assert!(matches!(
        again,
        Err(AuthorizeError::NonRedirectable(
            NonRedirectableError::RequestNotFound
        ))
    ));
}

#[test]
fn expired_request_cannot_be_logged_into() {
    let (fx, client) = setup(false);
    let (rid, csrf) = started(&fx, &client);
    fx.env.clock.advance(time::Duration::seconds(600));
    let r = block_on(
        fx.authz
            .login(&ctx(), rid, &csrf, credentials("alice", PASSWORD)),
    );
    assert!(matches!(
        r,
        Err(LoginError::Authorize(AuthorizeError::NonRedirectable(
            NonRedirectableError::RequestNotFound
        )))
    ));
}

#[test]
fn empty_and_overlong_passwords_are_invalid_credentials() {
    let (fx, client) = setup(false);
    let (rid, csrf) = started(&fx, &client);
    for pw in [String::new(), "a".repeat(129)] {
        let r = block_on(
            fx.authz
                .login(&ctx(), rid, &csrf, credentials("alice", &pw)),
        );
        assert!(matches!(r, Err(LoginError::InvalidCredentials)));
    }
    let failed: Vec<_> = fx
        .env
        .store
        .audit_events()
        .into_iter()
        .filter(|e| e.kind.as_str() == "login.failed")
        .collect();
    assert_eq!(failed.len(), 2);
    assert!(
        failed
            .iter()
            .all(|e| e.details.get("reason").map(String::as_str) == Some("invalid_credentials"))
    );
}

#[test]
fn disabled_user_session_requires_login_again() {
    let (fx, client) = setup(false);
    let (rid, csrf) = started(&fx, &client);
    let logged = block_on(
        fx.authz
            .login(&ctx(), rid, &csrf, credentials("alice", PASSWORD)),
    )
    .unwrap();
    block_on(
        fx.admin
            .disable_user(&ctx(), &Username::try_new("alice".to_owned()).unwrap()),
    )
    .unwrap();
    let outcome = block_on(fx.authz.resume(&ctx(), rid, Some(&logged.session_token))).unwrap();
    assert!(matches!(outcome, AuthorizeOutcome::LoginRequired { .. }));
}

#[test]
fn logout_deletes_the_session_and_login_form_names_the_client() {
    let (fx, client) = setup(false);
    let (rid, csrf) = started(&fx, &client);
    assert_eq!(
        block_on(fx.authz.login_form(&ctx(), rid, None))
            .unwrap()
            .client_name,
        "Example App"
    );
    let logged = block_on(
        fx.authz
            .login(&ctx(), rid, &csrf, credentials("alice", PASSWORD)),
    )
    .unwrap();
    assert_eq!(fx.env.store.state().login_sessions.len(), 1);
    block_on(fx.authz.logout(&ctx(), &logged.session_token)).unwrap();
    assert!(fx.env.store.state().login_sessions.is_empty());
}

#[test]
fn authorization_futures_are_send() {
    let (fx, client) = setup(false);
    let (rid, csrf) = started(&fx, &client);
    let c = ctx();
    assert_send(&fx.authz.start(&c, params(&client.id, &[]), None));
    assert_send(&fx.authz.login_form(&c, rid, None));
    assert_send(
        &fx.authz
            .login(&c, rid, &csrf, credentials("alice", PASSWORD)),
    );
    assert_send(&fx.authz.resume(&c, rid, None));
    assert_send(&fx.authz.decide(&c, rid, &csrf, None, true));
    assert_send(&fx.authz.logout(&c, &csrf));
}

fn public_client(skip_consent: bool) -> (Fixture, ClientId) {
    let fx = Fixture::with_config(config().with_allow_public_clients(true));
    let mut input = public(&[GrantType::AuthorizationCode]);
    input.skip_consent = skip_consent;
    let id = register_public(&fx, input);
    create_user(&fx, "alice");
    (fx, id)
}

/// Logs in, approves once (so a `Consent` is stored) and returns a live session token.
fn consented_session(fx: &Fixture, client: &ClientId) -> OpaqueToken {
    let s = start(fx, params(client, &[("scope", "read")])).unwrap();
    let rid = request_id(&s.outcome);
    let csrf = s.csrf_token.unwrap();
    let logged = block_on(
        fx.authz
            .login(&ctx(), rid, &csrf, credentials("alice", PASSWORD)),
    )
    .unwrap();
    block_on(
        fx.authz
            .decide(&ctx(), rid, &csrf, Some(&logged.session_token), true),
    )
    .unwrap();
    logged.session_token
}

#[test]
fn public_client_ignores_stored_consent_on_start() {
    let (fx, client) = public_client(false);
    let session = consented_session(&fx, &client);
    // F-11: the consent is still recorded.
    let state = fx.env.store.state();
    assert_eq!(state.consents.len(), 1);
    let (id, record) = state.consents.iter().next().unwrap();
    assert_eq!(id.client_id, client);
    assert!(record.scope.is_subset(&scopes("read")) && scopes("read").is_subset(&record.scope));
    let again = block_on(fx.authz.start(
        &ctx(),
        params(&client, &[("scope", "read")]),
        Some(&session),
    ))
    .unwrap();
    assert!(matches!(
        again.outcome,
        AuthorizeOutcome::ConsentRequired { .. }
    ));
}

#[test]
fn public_client_ignores_stored_consent_on_resume() {
    let (fx, client) = public_client(false);
    consented_session(&fx, &client);
    let s = start(&fx, params(&client, &[("scope", "read")])).unwrap();
    assert!(matches!(s.outcome, AuthorizeOutcome::LoginRequired { .. }));
    let rid = request_id(&s.outcome);
    let logged = block_on(fx.authz.login(
        &ctx(),
        rid,
        s.csrf_token.as_ref().unwrap(),
        credentials("alice", PASSWORD),
    ))
    .unwrap();
    let outcome = block_on(fx.authz.resume(&ctx(), rid, Some(&logged.session_token))).unwrap();
    assert!(matches!(outcome, AuthorizeOutcome::ConsentRequired { .. }));
}

#[test]
fn confidential_client_still_uses_stored_consent_on_resume() {
    let (fx, client) = setup(false);
    obtain_code(&fx, &client.id, "alice", &[("scope", "read")]);
    let s = start(&fx, params(&client.id, &[("scope", "read")])).unwrap();
    let rid = request_id(&s.outcome);
    let logged = block_on(fx.authz.login(
        &ctx(),
        rid,
        s.csrf_token.as_ref().unwrap(),
        credentials("alice", PASSWORD),
    ))
    .unwrap();
    let outcome = block_on(fx.authz.resume(&ctx(), rid, Some(&logged.session_token))).unwrap();
    assert!(matches!(outcome, AuthorizeOutcome::Redirect { .. }));
}

#[test]
fn skip_consent_applies_to_public_clients() {
    let (fx, client) = public_client(true);
    let s = start(&fx, params(&client, &[("scope", "read")])).unwrap();
    let rid = request_id(&s.outcome);
    let logged = block_on(fx.authz.login(
        &ctx(),
        rid,
        s.csrf_token.as_ref().unwrap(),
        credentials("alice", PASSWORD),
    ))
    .unwrap();
    let again = block_on(fx.authz.start(
        &ctx(),
        params(&client, &[("scope", "read")]),
        Some(&logged.session_token),
    ))
    .unwrap();
    match again.outcome {
        AuthorizeOutcome::Redirect { location } => {
            assert!(query_param(&location, "code").is_some())
        }
        other => panic!("expected redirect, got {other:?}"),
    }
}

const RES_A: &str = "https://a.example";
const RES_B: &str = "https://b.example";

/// A confidential client whose allow list is `[A, B]`.
fn resource_setup() -> (Fixture, Registered) {
    let fx = Fixture::new();
    let mut input = confidential(&ALL_GRANTS);
    input.access_token.audiences = vec![
        ResourceUri::try_new(RES_A).unwrap(),
        ResourceUri::try_new(RES_B).unwrap(),
    ];
    let client = register(&fx, input);
    create_user(&fx, "alice");
    (fx, client)
}

fn with_resources(client: &ClientId, resources: &[&str]) -> AuthorizeParams {
    let mut p = params(client, &[("scope", "read")]);
    p.resources = resources.iter().map(|r| (*r).to_owned()).collect();
    p
}

/// The target resources of the only stored authorization request.
fn stored_request_resources(fx: &Fixture) -> Vec<String> {
    let state = fx.env.store.state();
    assert_eq!(state.authorization_requests.len(), 1);
    state
        .authorization_requests
        .values()
        .next()
        .unwrap()
        .resources
        .iter()
        .map(|r| r.as_str().to_owned())
        .collect()
}

#[test]
fn from_pairs_collects_every_resource_without_reporting_duplicates() {
    let p = AuthorizeParams::from_pairs([
        ("resource".to_owned(), RES_A.to_owned()),
        ("resource".to_owned(), String::new()),
        ("resource".to_owned(), RES_B.to_owned()),
    ]);
    assert_eq!(p.resources, vec![RES_A, "", RES_B]);
    assert!(p.duplicated.is_empty());
}

#[test]
fn target_resources_follow_the_request_order_without_repeats() {
    let (fx, client) = resource_setup();
    let r = start(&fx, with_resources(&client.id, &[RES_B, RES_A, RES_B])).unwrap();
    assert!(matches!(r.outcome, AuthorizeOutcome::LoginRequired { .. }));
    assert_eq!(stored_request_resources(&fx), vec![RES_B, RES_A]);
}

#[test]
fn omitted_resource_targets_the_whole_allow_list() {
    let (fx, client) = resource_setup();
    start(&fx, with_resources(&client.id, &[])).unwrap();
    assert_eq!(stored_request_resources(&fx), vec![RES_A, RES_B]);

    let fx = Fixture::new();
    let client = register(&fx, confidential(&ALL_GRANTS));
    start(&fx, with_resources(&client.id, &[])).unwrap();
    assert!(stored_request_resources(&fx).is_empty());
}

#[test]
fn invalid_or_disallowed_resource_redirects_with_invalid_target() {
    let cases: [(&[&str], &str); 6] = [
        (
            &["https://c.example", ""],
            "resource is not a valid resource uri",
        ),
        (&[""], "resource is not a valid resource uri"),
        (
            &["https://a.example/?q=1"],
            "resource is not a valid resource uri",
        ),
        (
            &["https://a.example/"],
            "resource is not allowed for this client",
        ),
        (
            &["https://c.example"],
            "resource is not allowed for this client",
        ),
        (
            &[RES_A, "https://c.example"],
            "resource is not allowed for this client",
        ),
    ];
    for (resources, description) in cases {
        let (fx, client) = resource_setup();
        let location =
            redirect_location(start_signed_in(&fx, with_resources(&client.id, resources)));
        assert_eq!(
            query_param(&location, "error").as_deref(),
            Some("invalid_target"),
            "{resources:?}"
        );
        assert_eq!(
            query_param(&location, "error_description").as_deref(),
            Some(description.replace(' ', "+").as_str()),
            "{resources:?}"
        );
        assert_eq!(query_param(&location, "state").as_deref(), Some("xyz"));
        assert!(location.ends_with(&format!("&iss={ISS}")), "{location}");
        assert!(fx.env.store.state().authorization_requests.is_empty());
    }
}

#[test]
fn stored_consent_skips_the_prompt_only_when_it_covers_the_resources() {
    let (fx, client) = resource_setup();
    // Approve once for resource A only.
    let s = start(&fx, with_resources(&client.id, &[RES_A])).unwrap();
    let rid = request_id(&s.outcome);
    let csrf = s.csrf_token.unwrap();
    let logged = block_on(
        fx.authz
            .login(&ctx(), rid, &csrf, credentials("alice", PASSWORD)),
    )
    .unwrap();
    block_on(
        fx.authz
            .decide(&ctx(), rid, &csrf, Some(&logged.session_token), true),
    )
    .unwrap();
    let granted: Vec<_> = fx
        .env
        .store
        .audit_events()
        .into_iter()
        .filter(|e| e.kind.as_str() == "consent.granted")
        .collect();
    assert_eq!(granted.len(), 1);
    assert_eq!(granted[0].details["resources"], RES_A);

    let again = |resources: &[&str]| {
        block_on(fx.authz.start(
            &ctx(),
            with_resources(&client.id, resources),
            Some(&logged.session_token),
        ))
        .unwrap()
        .outcome
    };
    assert!(matches!(again(&[RES_A]), AuthorizeOutcome::Redirect { .. }));
    match again(&[RES_B]) {
        AuthorizeOutcome::ConsentRequired { prompt, .. } => {
            assert_eq!(prompt.resources, vec![RES_B]);
        }
        other => panic!("expected consent, got {other:?}"),
    }
    // Omitted: the whole allow list, which A alone does not cover.
    assert!(matches!(
        again(&[]),
        AuthorizeOutcome::ConsentRequired { .. }
    ));

    // Approving the wider request extends the consent and audits the union.
    let s = block_on(fx.authz.start(
        &ctx(),
        with_resources(&client.id, &[RES_B]),
        Some(&logged.session_token),
    ))
    .unwrap();
    let AuthorizeOutcome::ConsentRequired {
        request_id: rid, ..
    } = s.outcome
    else {
        panic!("consent expected");
    };
    block_on(fx.authz.decide(
        &ctx(),
        rid,
        &s.csrf_token.unwrap(),
        Some(&logged.session_token),
        true,
    ))
    .unwrap();
    let last = fx
        .env
        .store
        .audit_events()
        .into_iter()
        .rfind(|e| e.kind.as_str() == "consent.granted")
        .unwrap();
    assert_eq!(last.details["resources"], format!("{RES_A} {RES_B}"));
    assert!(matches!(
        again(&[RES_A, RES_B]),
        AuthorizeOutcome::Redirect { .. }
    ));
}

fn deferred_count(fx: &Fixture) -> usize {
    fx.env.store.state().deferred_authorization_errors.len()
}

#[test]
fn error_without_session_is_deferred_to_the_login_screen() {
    let (fx, client) = setup(false);
    let result = start(&fx, params(&client.id, &[("scope", "admin")])).unwrap();
    assert!(matches!(
        result.outcome,
        AuthorizeOutcome::LoginRequired { .. }
    ));
    assert!(result.csrf_token.is_some());
    assert_eq!(deferred_count(&fx), 1);
    assert!(fx.env.store.state().authorization_requests.is_empty());
    let view = block_on(
        fx.authz
            .login_form(&ctx(), request_id(&result.outcome), None),
    )
    .unwrap();
    assert_eq!(view.client_name, "Example App");
}

#[test]
fn deferred_error_is_redirected_after_login_and_consumed() {
    let (fx, client) = setup(false);
    let s = start(&fx, params(&client.id, &[("scope", "admin")])).unwrap();
    let rid = request_id(&s.outcome);
    // Not signed in yet: resume goes back to the login screen and keeps the row.
    let outcome = block_on(fx.authz.resume(&ctx(), rid, None)).unwrap();
    assert!(matches!(outcome, AuthorizeOutcome::LoginRequired { .. }));
    assert_eq!(deferred_count(&fx), 1);

    let logged = block_on(fx.authz.login(
        &ctx(),
        rid,
        &s.csrf_token.unwrap(),
        credentials("alice", PASSWORD),
    ))
    .unwrap();
    assert_eq!(count_events(&fx, "login.succeeded"), 1);
    let outcome = block_on(fx.authz.resume(&ctx(), rid, Some(&logged.session_token))).unwrap();
    let AuthorizeOutcome::Redirect { location } = outcome else {
        panic!("expected redirect, got {outcome:?}");
    };
    assert!(location.starts_with(REDIRECT), "{location}");
    assert_eq!(
        query_param(&location, "error").as_deref(),
        Some("invalid_scope")
    );
    assert_eq!(query_param(&location, "state").as_deref(), Some("xyz"));
    assert!(location.ends_with(&format!("&iss={ISS}")), "{location}");
    assert_eq!(deferred_count(&fx), 0);
    assert!(fx.env.store.state().authorization_requests.is_empty());
}

#[test]
fn deferred_error_login_checks_csrf_and_audits_failures() {
    let (fx, client) = setup(false);
    let s = start(&fx, params(&client.id, &[("scope", "admin")])).unwrap();
    let rid = request_id(&s.outcome);
    let other = start(&fx, params(&client.id, &[]))
        .unwrap()
        .csrf_token
        .unwrap();
    let r = block_on(
        fx.authz
            .login(&ctx(), rid, &other, credentials("alice", PASSWORD)),
    );
    assert!(matches!(
        r,
        Err(LoginError::Authorize(AuthorizeError::NonRedirectable(
            NonRedirectableError::CsrfMismatch
        )))
    ));
    let r = block_on(fx.authz.login(
        &ctx(),
        rid,
        &s.csrf_token.unwrap(),
        credentials("alice", "wrong"),
    ));
    assert!(matches!(r, Err(LoginError::InvalidCredentials)));
    assert_eq!(count_events(&fx, "login.failed"), 1);
    assert_eq!(deferred_count(&fx), 1);
}

#[test]
fn error_with_a_valid_session_is_redirected_immediately() {
    let (fx, client) = setup(false);
    let session = live_session(&fx, &client.id);
    let before = deferred_count(&fx);
    let r = block_on(fx.authz.start(
        &ctx(),
        params(&client.id, &[("scope", "admin")]),
        Some(&session),
    ));
    let location = redirect_location(r);
    assert_eq!(
        query_param(&location, "error").as_deref(),
        Some("invalid_scope")
    );
    assert_eq!(deferred_count(&fx), before);
}

#[test]
fn decide_rejects_a_deferred_error_id() {
    let (fx, client) = setup(false);
    let session = live_session(&fx, &client.id);
    let s = start(&fx, params(&client.id, &[("scope", "admin")])).unwrap();
    let r = block_on(fx.authz.decide(
        &ctx(),
        request_id(&s.outcome),
        &s.csrf_token.unwrap(),
        Some(&session),
        true,
    ));
    assert!(matches!(
        r,
        Err(AuthorizeError::NonRedirectable(
            NonRedirectableError::RequestNotFound
        ))
    ));
}

#[test]
fn expired_deferred_error_is_not_found() {
    let (fx, client) = setup(false);
    let s = start(&fx, params(&client.id, &[("scope", "admin")])).unwrap();
    let rid = request_id(&s.outcome);
    fx.env.clock.advance(time::Duration::seconds(600));
    let r = block_on(fx.authz.login_form(&ctx(), rid, None));
    assert!(matches!(
        r,
        Err(AuthorizeError::NonRedirectable(
            NonRedirectableError::RequestNotFound
        ))
    ));
    let r = block_on(fx.authz.resume(&ctx(), rid, None));
    assert!(matches!(
        r,
        Err(AuthorizeError::NonRedirectable(
            NonRedirectableError::RequestNotFound
        ))
    ));
}

/// A dynamic client whose redirect URI is `redirect_uri`, with the admin client's user signed in.
fn dynamic_setup(redirect_uri: &str) -> (Fixture, ClientId, OpaqueToken) {
    let fx = Fixture::with_config(
        config()
            .with_allow_public_clients(true)
            .with_allow_private_use_redirect_schemes(true),
    );
    let admin_client = register(&fx, confidential(&ALL_GRANTS));
    create_user(&fx, "alice");
    let session = live_session(&fx, &admin_client.id);
    let id = insert_dynamic_client(&fx, "dyn", redirect_uri);
    (fx, id, session)
}

fn new_token() -> OpaqueToken {
    OpaqueToken::try_new(komainu_domain::Secret::new("b".repeat(43))).unwrap()
}

fn dynamic_params(
    client: &ClientId,
    redirect_uri: &str,
    extra: &[(&str, &str)],
) -> AuthorizeParams {
    let mut extra = extra.to_vec();
    extra.push(("redirect_uri", redirect_uri));
    params(client, &extra)
}

#[test]
fn dynamic_client_error_with_a_session_asks_for_confirmation() {
    let (fx, client, session) = dynamic_setup(REDIRECT);
    let before = deferred_count(&fx);
    let result = block_on(fx.authz.start(
        &ctx(),
        params(&client, &[("scope", "admin")]),
        Some(&session),
    ))
    .unwrap();
    let AuthorizeOutcome::ErrorRedirectConfirmation { request_id, prompt } = result.outcome else {
        panic!("expected a confirmation, got {:?}", result.outcome);
    };
    assert_eq!(prompt.client_name, "Dynamic App");
    assert_eq!(prompt.redirect_host, "app.example");
    assert_eq!(prompt.error, "invalid_scope");
    let csrf = result.csrf_token.expect("the HTTP layer sets the cookie");
    assert_eq!(deferred_count(&fx), before + 1);

    // A wrong token cannot continue and keeps the row.
    let other = new_token();
    let r = block_on(
        fx.authz
            .confirm_error_redirect(&ctx(), request_id, &other, Some(&session)),
    );
    assert!(matches!(
        r,
        Err(AuthorizeError::NonRedirectable(
            NonRedirectableError::CsrfMismatch
        ))
    ));
    // Without a session it cannot continue either.
    let r = block_on(
        fx.authz
            .confirm_error_redirect(&ctx(), request_id, &csrf, None),
    );
    assert!(matches!(
        r,
        Err(AuthorizeError::NonRedirectable(
            NonRedirectableError::LoginRequired
        ))
    ));
    assert_eq!(deferred_count(&fx), before + 1);

    let outcome =
        block_on(
            fx.authz
                .confirm_error_redirect(&ctx(), request_id, &csrf, Some(&session)),
        )
        .unwrap();
    let AuthorizeOutcome::Redirect { location } = outcome else {
        panic!("expected redirect, got {outcome:?}");
    };
    assert!(location.starts_with(REDIRECT), "{location}");
    assert_eq!(
        query_param(&location, "error").as_deref(),
        Some("invalid_scope")
    );
    assert_eq!(query_param(&location, "state").as_deref(), Some("xyz"));
    assert!(location.ends_with(&format!("&iss={ISS}")), "{location}");
    assert_eq!(deferred_count(&fx), before);
    // Usable once.
    let r = block_on(
        fx.authz
            .confirm_error_redirect(&ctx(), request_id, &csrf, Some(&session)),
    );
    assert!(matches!(
        r,
        Err(AuthorizeError::NonRedirectable(
            NonRedirectableError::RequestNotFound
        ))
    ));
}

#[test]
fn dynamic_client_error_without_session_asks_for_confirmation_after_login() {
    let (fx, client, _) = dynamic_setup(REDIRECT);
    let s = start(&fx, params(&client, &[("scope", "admin")])).unwrap();
    let rid = request_id(&s.outcome);
    assert!(matches!(s.outcome, AuthorizeOutcome::LoginRequired { .. }));
    let view = block_on(fx.authz.login_form(&ctx(), rid, None)).unwrap();
    assert!(view.unverified);
    assert_eq!(view.redirect_host, "app.example");
    let csrf = s.csrf_token.unwrap();
    let logged = block_on(
        fx.authz
            .login(&ctx(), rid, &csrf, credentials("alice", PASSWORD)),
    )
    .unwrap();
    let before = deferred_count(&fx);
    let outcome = block_on(fx.authz.resume(&ctx(), rid, Some(&logged.session_token))).unwrap();
    let AuthorizeOutcome::ErrorRedirectConfirmation { request_id, prompt } = outcome else {
        panic!("expected a confirmation, got {outcome:?}");
    };
    assert_eq!(request_id, rid);
    assert_eq!(prompt.error, "invalid_scope");
    // The row is kept, and the login screen's token continues.
    assert_eq!(deferred_count(&fx), before);
    let outcome =
        block_on(
            fx.authz
                .confirm_error_redirect(&ctx(), rid, &csrf, Some(&logged.session_token)),
        )
        .unwrap();
    assert!(matches!(outcome, AuthorizeOutcome::Redirect { .. }));
    assert_eq!(deferred_count(&fx), before - 1);
}

#[test]
fn admin_client_never_asks_for_confirmation() {
    let (fx, client) = setup(false);
    let session = live_session(&fx, &client.id);
    let r = block_on(fx.authz.start(
        &ctx(),
        params(&client.id, &[("scope", "admin")]),
        Some(&session),
    ));
    redirect_location(r);
    let s = start(&fx, params(&client.id, &[("scope", "admin")])).unwrap();
    let view = block_on(fx.authz.login_form(&ctx(), request_id(&s.outcome), None)).unwrap();
    assert!(!view.unverified);
}

#[test]
fn unverified_prompts_show_the_redirect_host() {
    for (uri, host) in [
        ("https://app.example:8443/cb", "app.example:8443"),
        ("https://app.example:443/cb", "app.example"),
        ("com.example.app:/cb", "com.example.app"),
        ("com.example.app://host:99/cb", "com.example.app"),
        ("com.example.app://host/cb", "com.example.app"),
        ("https://b\u{fc}cher.example/cb", "xn--bcher-kva.example"),
        ("http://[::1]:3000/cb", "[::1]:3000"),
    ] {
        let (fx, client, session) = dynamic_setup(uri);
        let p = dynamic_params(&client, uri, &[("scope", "read")]);
        let outcome = block_on(fx.authz.start(&ctx(), p, Some(&session)))
            .unwrap()
            .outcome;
        let AuthorizeOutcome::ConsentRequired { prompt, .. } = outcome else {
            panic!("expected consent for {uri}, got {outcome:?}");
        };
        assert!(prompt.unverified, "{uri}");
        assert_eq!(prompt.redirect_host, host, "{uri}");
    }
}

#[test]
fn admin_client_consent_is_not_unverified() {
    let (fx, client) = setup(false);
    let session = live_session(&fx, &client.id);
    let outcome = block_on(fx.authz.start(
        &ctx(),
        params(&client.id, &[("scope", "read")]),
        Some(&session),
    ))
    .unwrap()
    .outcome;
    let AuthorizeOutcome::ConsentRequired { prompt, .. } = outcome else {
        panic!("expected consent, got {outcome:?}");
    };
    assert!(!prompt.unverified);
    assert_eq!(prompt.redirect_host, "app.example");
}

#[test]
fn login_session_ttl_that_overflows_does_not_panic() {
    // Not validated: `Fixture` does not call `ApplicationConfig::validate`.
    let fx = Fixture::with_config(config().with_login_session_ttl(time::Duration::MAX));
    let client = register(&fx, confidential(&ALL_GRANTS));
    create_user(&fx, "alice");
    live_session(&fx, &client.id);
}

// ---- PKCE challenge reuse (RFC 9700 §2.1.1) ----

const REUSED: &str = "pkce_challenge_reused";
const REUSED_KIND: &str = "authorization.pkce_challenge_reused";

fn reused_events(fx: &Fixture) -> Vec<komainu_application::AuditEvent> {
    fx.env
        .store
        .audit_events()
        .into_iter()
        .filter(|e| e.kind.as_str() == REUSED_KIND)
        .collect()
}

fn assert_reused_redirect(location: &str) {
    assert!(location.starts_with(REDIRECT), "{location}");
    assert_eq!(
        query_param(location, "error").as_deref(),
        Some("invalid_request")
    );
    assert_eq!(
        query_param(location, "error_description").as_deref(),
        Some("code_challenge+was+already+used")
    );
    assert_eq!(query_param(location, "state").as_deref(), Some("xyz"));
    assert!(location.ends_with(&format!("&iss={ISS}")), "{location}");
}

fn assert_reused_event(fx: &Fixture, client: &ClientId) {
    let events = reused_events(fx);
    assert_eq!(events.len(), 1, "{REUSED}");
    let event = &events[0];
    assert_eq!(event.outcome, komainu_application::AuditOutcome::Failure);
    assert_eq!(event.actor, komainu_application::AuditActor::Client);
    assert_eq!(event.client_id.as_ref(), Some(client));
    assert!(event.details.is_empty());
}

/// Issues a code for `client` with `challenge`.
fn issue_with(fx: &Fixture, client: &ClientId, challenge: &str) {
    obtain_code(fx, client, "alice", &[("code_challenge", challenge)]);
}

#[test]
fn r1_a_reused_challenge_is_redirected_as_invalid_request() {
    let (fx, client) = setup(false);
    let (_, challenge) = komainu_testkit::pkce::fresh_pair();
    issue_with(&fx, &client.id, &challenge);
    let requests = fx.env.store.state().authorization_requests.len();
    let location = redirect_location(start_signed_in(
        &fx,
        params(&client.id, &[("code_challenge", &challenge)]),
    ));
    assert_reused_redirect(&location);
    assert_eq!(fx.env.store.state().authorization_requests.len(), requests);
    // R-5: the audit event survives the immediate redirect, and has no challenge.
    assert_reused_event(&fx, &client.id);
    assert!(!format!("{:?}", reused_events(&fx)).contains(&challenge));
}

#[test]
fn r2_without_a_session_the_error_follows_the_login() {
    let (fx, client) = setup(false);
    let (_, challenge) = komainu_testkit::pkce::fresh_pair();
    issue_with(&fx, &client.id, &challenge);
    let s = start(&fx, params(&client.id, &[("code_challenge", &challenge)])).unwrap();
    let rid = request_id(&s.outcome);
    assert!(matches!(s.outcome, AuthorizeOutcome::LoginRequired { .. }));
    // Recorded when `/authorize` is received, not again after the login.
    assert_reused_event(&fx, &client.id);
    let logged = block_on(fx.authz.login(
        &ctx(),
        rid,
        &s.csrf_token.unwrap(),
        credentials("alice", PASSWORD),
    ))
    .unwrap();
    let outcome = block_on(fx.authz.resume(&ctx(), rid, Some(&logged.session_token))).unwrap();
    let AuthorizeOutcome::Redirect { location } = outcome else {
        panic!("expected redirect, got {outcome:?}");
    };
    assert_reused_redirect(&location);
    assert_reused_event(&fx, &client.id);
}

#[test]
fn r2b_a_dynamic_client_gets_the_confirmation_screen_first() {
    let (fx, client, session) = dynamic_setup(REDIRECT);
    let (_, challenge) = komainu_testkit::pkce::fresh_pair();
    issue_with(&fx, &client, &challenge);
    let result = block_on(fx.authz.start(
        &ctx(),
        params(&client, &[("code_challenge", &challenge)]),
        Some(&session),
    ))
    .unwrap();
    let AuthorizeOutcome::ErrorRedirectConfirmation { request_id, prompt } = result.outcome else {
        panic!("expected a confirmation, got {:?}", result.outcome);
    };
    assert_eq!(prompt.error, "invalid_request");
    assert_reused_event(&fx, &client);
    let outcome = block_on(fx.authz.confirm_error_redirect(
        &ctx(),
        request_id,
        &result.csrf_token.unwrap(),
        Some(&session),
    ))
    .unwrap();
    let AuthorizeOutcome::Redirect { location } = outcome else {
        panic!("expected redirect, got {outcome:?}");
    };
    assert_reused_redirect(&location);
    assert_reused_event(&fx, &client);
}

#[test]
fn r3_resending_before_a_code_is_issued_is_accepted() {
    let (fx, client) = setup(true);
    let (_, challenge) = komainu_testkit::pkce::fresh_pair();
    let p = || params(&client.id, &[("code_challenge", &challenge)]);
    let first = start(&fx, p()).unwrap();
    let second = start(&fx, p()).unwrap();
    for s in [first, second] {
        assert!(matches!(s.outcome, AuthorizeOutcome::LoginRequired { .. }));
        let rid = request_id(&s.outcome);
        let logged = block_on(fx.authz.login(
            &ctx(),
            rid,
            &s.csrf_token.unwrap(),
            credentials("alice", PASSWORD),
        ))
        .unwrap();
        match block_on(fx.authz.resume(&ctx(), rid, Some(&logged.session_token))).unwrap() {
            AuthorizeOutcome::Redirect { location } => {
                assert!(query_param(&location, "code").is_some(), "{location}");
            }
            other => panic!("expected a code, got {other:?}"),
        }
    }
    assert!(reused_events(&fx).is_empty());
}

#[test]
fn r4_the_check_is_per_client() {
    let (fx, client) = setup(false);
    let other = register(&fx, confidential(&ALL_GRANTS));
    let (_, challenge) = komainu_testkit::pkce::fresh_pair();
    issue_with(&fx, &client.id, &challenge);
    let s = start(&fx, params(&other.id, &[("code_challenge", &challenge)])).unwrap();
    assert!(matches!(s.outcome, AuthorizeOutcome::LoginRequired { .. }));
    assert!(reused_events(&fx).is_empty());
}

#[test]
fn r6_other_errors_come_first_and_leave_no_audit_event() {
    let (fx, client) = setup(false);
    let (_, challenge) = komainu_testkit::pkce::fresh_pair();
    issue_with(&fx, &client.id, &challenge);
    let location = redirect_location(start_signed_in(
        &fx,
        params(
            &client.id,
            &[("code_challenge", &challenge), ("scope", "admin")],
        ),
    ));
    assert_eq!(
        query_param(&location, "error").as_deref(),
        Some("invalid_scope")
    );
    assert!(reused_events(&fx).is_empty());
}

#[test]
fn r7_a_purged_code_no_longer_counts() {
    let (fx, client) = setup(false);
    let (_, challenge) = komainu_testkit::pkce::fresh_pair();
    issue_with(&fx, &client.id, &challenge);
    let session = live_session(&fx, &client.id);
    let reused = || {
        block_on(fx.authz.start(
            &ctx(),
            params(&client.id, &[("code_challenge", &challenge)]),
            Some(&session),
        ))
    };
    assert_reused_redirect(&redirect_location(reused()));
    // Past the code's lifetime and the purge grace period.
    fx.env.clock.advance(time::Duration::days(3));
    block_on(fx.maintenance.purge_expired(&ctx())).unwrap();
    assert!(fx.env.store.state().authorization_codes.is_empty());
    let session = live_session(&fx, &client.id);
    let outcome = block_on(fx.authz.start(
        &ctx(),
        params(&client.id, &[("code_challenge", &challenge)]),
        Some(&session),
    ))
    .unwrap()
    .outcome;
    // Accepted: the stored consent covers the request, so a new code is issued.
    let AuthorizeOutcome::Redirect { location } = outcome else {
        panic!("expected redirect, got {outcome:?}");
    };
    assert!(query_param(&location, "code").is_some(), "{location}");
}

fn consent_and_login_flags(
    fx: &Fixture,
    client: &ClientId,
    session: &OpaqueToken,
    uri: &str,
) -> (bool, bool) {
    let outcome = block_on(fx.authz.start(
        &ctx(),
        dynamic_params(client, uri, &[("scope", "read")]),
        Some(session),
    ))
    .unwrap()
    .outcome;
    let AuthorizeOutcome::ConsentRequired { prompt, .. } = outcome else {
        panic!("expected consent for {uri}, got {outcome:?}");
    };
    let started = block_on(fx.authz.start(
        &ctx(),
        dynamic_params(client, uri, &[("scope", "read")]),
        None,
    ))
    .unwrap();
    let view = block_on(
        fx.authz
            .login_form(&ctx(), request_id(&started.outcome), None),
    )
    .unwrap();
    (prompt.loopback_redirect, view.loopback_redirect)
}

#[test]
fn loopback_redirect_is_flagged_for_dynamic_clients() {
    for uri in [
        "http://127.0.0.1:3000/cb",
        "http://localhost:3000/cb",
        "http://[::1]:3000/cb",
    ] {
        let (fx, client, session) = dynamic_setup(uri);
        assert_eq!(
            consent_and_login_flags(&fx, &client, &session, uri),
            (true, true),
            "{uri}"
        );
    }
}

#[test]
fn non_loopback_redirect_is_not_flagged() {
    for uri in ["https://app.example/cb", "com.example.app:/cb"] {
        let (fx, client, session) = dynamic_setup(uri);
        assert_eq!(
            consent_and_login_flags(&fx, &client, &session, uri),
            (false, false),
            "{uri}"
        );
    }
}

#[test]
fn loopback_redirect_is_judged_per_request() {
    let (fx, _, session) = dynamic_setup(REDIRECT);
    let client = insert_dynamic_public_client(
        &fx,
        "multi",
        &["https://app.example/cb", "http://127.0.0.1:3000/cb"],
    );
    for (uri, expected) in [
        ("https://app.example/cb", false),
        ("http://127.0.0.1:3000/cb", true),
    ] {
        assert_eq!(
            consent_and_login_flags(&fx, &client, &session, uri),
            (expected, expected),
            "{uri}"
        );
    }
}

#[test]
fn admin_public_client_has_no_loopback_warning() {
    let uri = "http://127.0.0.1:3000/cb";
    let fx = Fixture::with_config(config().with_allow_public_clients(true));
    let admin_client = register(&fx, confidential(&ALL_GRANTS));
    create_user(&fx, "alice");
    let session = live_session(&fx, &admin_client.id);
    let mut template = public(&[GrantType::AuthorizationCode]);
    template.redirect_uris = vec![RedirectUri::try_new(uri.into()).unwrap()];
    let client = register_public(&fx, template);
    let outcome = block_on(fx.authz.start(
        &ctx(),
        dynamic_params(&client, uri, &[("scope", "read")]),
        Some(&session),
    ))
    .unwrap()
    .outcome;
    let AuthorizeOutcome::ConsentRequired { prompt, .. } = outcome else {
        panic!("expected consent, got {outcome:?}");
    };
    assert!(!prompt.unverified);
    assert!(!prompt.loopback_redirect);
    let started = block_on(fx.authz.start(
        &ctx(),
        dynamic_params(&client, uri, &[("scope", "read")]),
        None,
    ))
    .unwrap();
    let view = block_on(
        fx.authz
            .login_form(&ctx(), request_id(&started.outcome), None),
    )
    .unwrap();
    assert!(!view.unverified);
    assert!(!view.loopback_redirect);
}

#[test]
fn deferred_error_login_has_no_loopback_warning() {
    let uri = "http://127.0.0.1:3000/cb";
    let (fx, client, _) = dynamic_setup(uri);
    let started = block_on(fx.authz.start(
        &ctx(),
        dynamic_params(&client, uri, &[("scope", "admin")]),
        None,
    ))
    .unwrap();
    assert!(matches!(
        started.outcome,
        AuthorizeOutcome::LoginRequired { .. }
    ));
    let view = block_on(
        fx.authz
            .login_form(&ctx(), request_id(&started.outcome), None),
    )
    .unwrap();
    assert!(view.unverified);
    assert!(!view.loopback_redirect);
}

#[test]
fn private_use_redirect_uri_is_refused_at_authorize_by_default() {
    let fx = Fixture::with_config(config().with_allow_public_clients(true));
    let client = insert_dynamic_client(&fx, "dyn", "com.example.app:/cb");
    let result = block_on(fx.authz.start(
        &ctx(),
        dynamic_params(&client, "com.example.app:/cb", &[("scope", "read")]),
        None,
    ));
    assert!(matches!(
        non_redirectable(result),
        NonRedirectableError::RedirectUriSchemeNotAllowed
    ));
    let control = insert_dynamic_public_client(&fx, "pub", &["https://app.example/cb"]);
    let started = block_on(fx.authz.start(
        &ctx(),
        dynamic_params(&control, "https://app.example/cb", &[("scope", "read")]),
        None,
    ))
    .unwrap();
    assert!(matches!(
        started.outcome,
        AuthorizeOutcome::LoginRequired { .. }
    ));
}

#[test]
fn private_use_redirect_uri_is_accepted_at_authorize_when_allowed() {
    let uri = "com.example.app:/cb";
    let (fx, client, session) = dynamic_setup(uri);
    let started = block_on(fx.authz.start(
        &ctx(),
        dynamic_params(&client, uri, &[("scope", "read")]),
        Some(&session),
    ))
    .unwrap();
    assert!(matches!(
        started.outcome,
        AuthorizeOutcome::ConsentRequired { .. }
    ));
}

// ---- authorization code lifetime of a FAPI client (fapi2-mode design 5.5) ----

mod code_ttl {
    use super::*;
    use komainu_application::{Clock, PushedAuthorizationService, TokenError};
    use komainu_jose::SigningKey;

    fn fixture() -> Fixture {
        let fx = Fixture::with_config(
            config().with_authorization_code_ttl(time::Duration::seconds(300)),
        );
        create_user(&fx, "alice");
        fx
    }

    /// A code for a FAPI client, got through `/par`.
    fn fapi2_code(fx: &Fixture, key: &SigningKey, id: &ClientId) -> String {
        let mut input = params(id, &[("code_challenge", CODE_CHALLENGE)]);
        input.client_id = None;
        let auth = assertion_auth(Some(id), assertion(fx, key, id, "par"));
        let pushed = block_on(
            PushedAuthorizationService::new(fx.authz.clone(), fx.token.clone()).push(
                &ctx(),
                auth,
                input,
                None,
            ),
        )
        .unwrap();
        let by_uri = AuthorizeParams::from_pairs(vec![
            ("client_id".to_owned(), id.as_inner().to_string()),
            ("request_uri".to_owned(), pushed.request_uri),
        ]);
        let started = block_on(fx.authz.start(&ctx(), by_uri, None)).unwrap();
        let rid = request_id(&started.outcome);
        let csrf = started.csrf_token.unwrap();
        let session = block_on(
            fx.authz
                .login(&ctx(), rid, &csrf, credentials("alice", PASSWORD)),
        )
        .unwrap()
        .session_token;
        let location = location_of(
            block_on(fx.authz.decide(&ctx(), rid, &csrf, Some(&session), true)).unwrap(),
        );
        query_param(&location, "code").unwrap()
    }

    fn redeem_fapi2(
        fx: &Fixture,
        key: &SigningKey,
        id: &ClientId,
        code: &str,
        jti: &str,
    ) -> Result<(), TokenError> {
        let dpop = DpopKey::new();
        let now = fx.env.clock.now().unix_timestamp();
        let request = with_dpop(unissued_code_request(code), dpop.proof(jti, now, None));
        exchange(
            fx,
            assertion_auth(Some(id), assertion(fx, key, id, jti)),
            request,
        )
        .map(|_| ())
    }

    #[test]
    fn a_fapi_code_lives_60_seconds_at_most() {
        let key = SigningKey::generate_es256().unwrap();
        // Usable after 59 seconds.
        let fx = fixture();
        let id = register_fapi2(&fx, &key);
        let code = fapi2_code(&fx, &key, &id);
        fx.env.clock.advance(time::Duration::seconds(59));
        redeem_fapi2(&fx, &key, &id, &code, "t1").unwrap();
        // Expired after 60.
        let fx = fixture();
        let id = register_fapi2(&fx, &key);
        let code = fapi2_code(&fx, &key, &id);
        fx.env.clock.advance(time::Duration::seconds(60));
        assert!(matches!(
            redeem_fapi2(&fx, &key, &id, &code, "t2"),
            Err(TokenError::InvalidGrant)
        ));
    }

    #[test]
    fn a_plain_code_keeps_the_configured_lifetime() {
        for (secs, usable) in [(299, true), (300, false)] {
            let fx = fixture();
            let client = register(&fx, confidential(&ALL_GRANTS));
            let code = obtain_code(&fx, &client.id, "alice", &[]);
            fx.env.clock.advance(time::Duration::seconds(secs));
            let result = exchange(&fx, client.basic(), code_request(&code));
            assert_eq!(result.is_ok(), usable, "{secs}: {result:?}");
            if !usable {
                assert!(matches!(result, Err(TokenError::InvalidGrant)));
            }
        }
    }
}
