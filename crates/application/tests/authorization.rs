//! Acceptance tests of `AuthorizationService` (application.md).
mod common;

use common::*;
use komainu_application::{
    AuthorizeError, AuthorizeOutcome, AuthorizeParams, LoginError, NonRedirectableError,
};
use komainu_domain::{ClientId, GrantType, OpaqueToken, RedirectUri, Username};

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
    let location = redirect_location(start(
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
    let location = redirect_location(start(&fx, params(&client.id, &[("scope", "admin")])));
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
    let p = AuthorizeParams::from_pairs([
        ("response_type".to_owned(), "code".to_owned()),
        ("client_id".to_owned(), client.id.as_inner().to_string()),
        ("redirect_uri".to_owned(), REDIRECT.to_owned()),
    ]);
    let location = redirect_location(start(&fx, p));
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
    let location = redirect_location(start(&fx, dup_scope));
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
    let location = redirect_location(start(fx, p));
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
    let location = block_on(
        fx.authz
            .decide(&ctx(), rid, &csrf, Some(&logged.session_token), true),
    )
    .unwrap();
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
    let location =
        block_on(
            fx.authz
                .decide(&ctx(), rid, &csrf, Some(&logged.session_token), false),
        )
        .unwrap();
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
        block_on(fx.authz.login_form(&ctx(), rid))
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
    assert_send(&fx.authz.login_form(&c, rid));
    assert_send(
        &fx.authz
            .login(&c, rid, &csrf, credentials("alice", PASSWORD)),
    );
    assert_send(&fx.authz.resume(&c, rid, None));
    assert_send(&fx.authz.decide(&c, rid, &csrf, None, true));
    assert_send(&fx.authz.logout(&c, &csrf));
}

fn public_setup(skip_consent: bool) -> (Fixture, ClientId) {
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
    let (fx, client) = public_setup(false);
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
    let (fx, client) = public_setup(false);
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
    let (fx, client) = public_setup(true);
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
