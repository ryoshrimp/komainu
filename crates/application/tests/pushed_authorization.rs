//! `/authorize` with `request_uri` (RFC 9126), the PAR requirement and `/par` itself. The
//! `/authorize` tests insert the pushed requests directly; the `/par` tests are at the end.
mod common;

use common::*;
use komainu_application::{
    AuthorizeError, AuthorizeOutcome, AuthorizeParams, ClientAuthentication, Clock,
    NonRedirectableError, UnitOfWorkFactory,
};
use komainu_domain::{
    Acr, AuthenticationRequirements, AuthorizationSettings, Client, ClientId, ClientRecord,
    LoginHint, MaxAge, NewPushedAuthorizationRequest, OpaqueToken, Prompt,
    PushedAuthorizationRequest, ResourceUri, Secret,
};
use time::Duration;

const PREFIX: &str = "urn:ietf:params:oauth:request_uri:";
const URI_TOKEN: &str = "pushedpushedpushedpushedpushedpushedpushed1";

fn stored(client: &ClientId, extra: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut input = params(client, extra);
    input.client_id = None;
    // `params` makes a fresh challenge; the stored one is the fixed S256 challenge.
    input.code_challenge = Some(CODE_CHALLENGE.to_owned());
    input.to_pairs()
}

/// Inserts a pushed request for `client` and returns its `request_uri`.
fn push_with(
    fx: &Fixture,
    token: &str,
    client: &ClientId,
    pairs: Vec<(String, String)>,
    ttl: Duration,
) -> String {
    let token = OpaqueToken::try_new(Secret::new(token.to_owned())).unwrap();
    let request = PushedAuthorizationRequest::create(
        NewPushedAuthorizationRequest {
            request_uri_hash: token.hash(),
            client_id: client.clone(),
            parameters: pairs,
            issuer_state: None,
        },
        fx.env.clock.now(),
        ttl,
        config().authorization_request_ttl,
    );
    block_on(async {
        let mut uow = fx.env.store.begin().await.unwrap();
        uow.pushed_authorization_requests()
            .insert(&request)
            .await
            .unwrap();
        uow.commit().await.unwrap();
    });
    format!("{PREFIX}{}", token.expose())
}

fn push(fx: &Fixture, client: &ClientId, extra: &[(&str, &str)]) -> String {
    push_with(
        fx,
        URI_TOKEN,
        client,
        stored(client, extra),
        Duration::seconds(60),
    )
}

fn by_uri(client: &ClientId, request_uri: &str, extra: &[(&str, &str)]) -> AuthorizeParams {
    let mut pairs = vec![
        ("client_id".to_owned(), client.as_inner().to_string()),
        ("request_uri".to_owned(), request_uri.to_owned()),
    ];
    pairs.extend(
        extra
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned())),
    );
    AuthorizeParams::from_pairs(pairs)
}

fn setup() -> (Fixture, Registered) {
    let fx = Fixture::new();
    let client = register(&fx, confidential(&ALL_GRANTS));
    create_user(&fx, "alice");
    (fx, client)
}

fn start(
    fx: &Fixture,
    params: AuthorizeParams,
) -> Result<komainu_application::StartResult, AuthorizeError> {
    block_on(fx.authz.start(&ctx(), params, None))
}

fn assert_invalid_request_uri<T: std::fmt::Debug>(result: Result<T, AuthorizeError>) {
    assert!(
        matches!(
            result,
            Err(AuthorizeError::NonRedirectable(
                NonRedirectableError::InvalidRequestUri
            ))
        ),
        "{result:?}"
    );
}

#[test]
fn stored_values_make_the_consent_screen_and_the_code() {
    let fx = Fixture::new();
    let mut input = confidential(&ALL_GRANTS);
    input.access_token.audiences = vec![
        ResourceUri::try_new("https://a.example").unwrap(),
        ResourceUri::try_new("https://b.example").unwrap(),
    ];
    let client = register(&fx, input);
    create_user(&fx, "alice");
    let mut pairs = stored(&client.id, &[("scope", "write")]);
    pairs.push(("resource".to_owned(), "https://b.example".to_owned()));
    let uri = push_with(&fx, URI_TOKEN, &client.id, pairs, Duration::seconds(60));
    // The other query values are ignored.
    let query = by_uri(
        &client.id,
        &uri,
        &[
            ("scope", "read"),
            ("state", "other"),
            ("redirect_uri", "https://evil.example/cb"),
            ("code_challenge", "ignored"),
            ("resource", "https://a.example"),
        ],
    );
    let started = start(&fx, query).unwrap();
    let AuthorizeOutcome::LoginRequired { request_id: rid } = started.outcome else {
        panic!("expected login, got {:?}", started.outcome);
    };
    let csrf = started.csrf_token.unwrap();
    let logged = block_on(
        fx.authz
            .login(&ctx(), rid, &csrf, credentials("alice", PASSWORD)),
    )
    .unwrap();
    let outcome = block_on(fx.authz.resume(&ctx(), rid, Some(&logged.session_token))).unwrap();
    let AuthorizeOutcome::ConsentRequired { prompt, .. } = outcome else {
        panic!("expected consent");
    };
    let names: Vec<_> = prompt.scopes.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["write"]);
    assert_eq!(prompt.resources, ["https://b.example"]);
    let location = location_of(
        block_on(
            fx.authz
                .decide(&ctx(), rid, &csrf, Some(&logged.session_token), true),
        )
        .unwrap(),
    );
    assert!(location.starts_with(REDIRECT), "{location}");
    assert_eq!(query_param(&location, "state").as_deref(), Some("xyz"));
    let code = query_param(&location, "code").unwrap();
    // PKCE uses the stored challenge.
    let response = exchange(
        &fx,
        ClientAuthentication::Basic {
            client_id: client.id.as_inner().to_string(),
            secret: Secret::new(client.secret.expose().to_owned()),
        },
        unissued_code_request(&code),
    )
    .unwrap();
    assert_eq!(response.scope, scopes("write"));
    assert_eq!(
        response.audiences,
        [ResourceUri::try_new("https://b.example").unwrap()]
    );
}

/// Starts from `uri` without a session and returns the request and its CSRF token.
fn start_pending(
    fx: &Fixture,
    client: &ClientId,
    uri: &str,
) -> (komainu_domain::AuthorizationRequestId, OpaqueToken) {
    let started = start(fx, by_uri(client, uri, &[])).unwrap();
    assert!(
        matches!(started.outcome, AuthorizeOutcome::LoginRequired { .. }),
        "{:?}",
        started.outcome
    );
    (request_id(&started.outcome), started.csrf_token.unwrap())
}

fn log_in(
    fx: &Fixture,
    rid: komainu_domain::AuthorizationRequestId,
    csrf: &OpaqueToken,
) -> OpaqueToken {
    block_on(
        fx.authz
            .login(&ctx(), rid, csrf, credentials("alice", PASSWORD)),
    )
    .unwrap()
    .session_token
}

fn resume(
    fx: &Fixture,
    rid: komainu_domain::AuthorizationRequestId,
    session: &OpaqueToken,
) -> Result<AuthorizeOutcome, AuthorizeError> {
    block_on(fx.authz.resume(&ctx(), rid, Some(session)))
}

fn decide(
    fx: &Fixture,
    rid: komainu_domain::AuthorizationRequestId,
    csrf: &OpaqueToken,
    session: &OpaqueToken,
    approve: bool,
) -> Result<String, AuthorizeError> {
    block_on(fx.authz.decide(&ctx(), rid, csrf, Some(session), approve)).map(location_of)
}

fn used_at_of_pushed_rows(fx: &Fixture) -> Vec<Option<time::OffsetDateTime>> {
    fx.env
        .store
        .state()
        .pushed_authorization_requests
        .values()
        .map(|row| row.used_at)
        .collect()
}

fn code_count(fx: &Fixture) -> usize {
    fx.env.store.state().authorization_codes.len()
}

fn pending_count(fx: &Fixture) -> usize {
    fx.env
        .store
        .state()
        .authorization_requests
        .values()
        .filter(|r| r.status == komainu_domain::AuthorizationRequestStatus::Pending)
        .count()
}

#[test]
fn request_uri_can_be_loaded_again_before_the_authorization_completes() {
    // F-1
    let (fx, client) = setup();
    let uri = push(&fx, &client.id, &[]);
    let (first, _) = start_pending(&fx, &client.id, &uri);
    let (second, csrf) = start_pending(&fx, &client.id, &uri);
    assert_ne!(first, second);
    assert_eq!(used_at_of_pushed_rows(&fx), [None]);
    let session = log_in(&fx, second, &csrf);
    assert!(matches!(
        resume(&fx, second, &session).unwrap(),
        AuthorizeOutcome::ConsentRequired { .. }
    ));
    let location = decide(&fx, second, &csrf, &session, true).unwrap();
    assert!(query_param(&location, "code").is_some(), "{location}");
}

#[test]
fn request_uri_is_single_use() {
    // F-2, issuing a code without a prompt
    let (fx, _) = setup();
    let mut input = confidential(&ALL_GRANTS);
    input.skip_consent = true;
    let trusted = register(&fx, input);
    let session = session_for(&fx, &trusted.id);
    let uri = push(&fx, &trusted.id, &[]);
    let result = start_with(&fx, by_uri(&trusted.id, &uri, &[]), Some(&session)).unwrap();
    assert!(matches!(result.outcome, AuthorizeOutcome::Redirect { .. }));
    assert_eq!(code_count(&fx), 1);
    assert_invalid_request_uri(start_with(
        &fx,
        by_uri(&trusted.id, &uri, &[]),
        Some(&session),
    ));
    assert_eq!(code_count(&fx), 1);
}

#[test]
fn request_uri_is_used_up_by_an_approval_and_by_a_denial() {
    // F-2
    for approve in [true, false] {
        let (fx, client) = setup();
        let uri = push(&fx, &client.id, &[]);
        let (rid, csrf) = start_pending(&fx, &client.id, &uri);
        let session = log_in(&fx, rid, &csrf);
        decide(&fx, rid, &csrf, &session, approve).unwrap();
        assert_eq!(used_at_of_pushed_rows(&fx), [Some(fx.env.clock.now())]);
        assert_invalid_request_uri(start(&fx, by_uri(&client.id, &uri, &[])));
    }
}

#[test]
fn a_request_made_from_a_used_request_uri_cannot_be_decided() {
    // F-3
    for (first_approves, second_approves) in
        [(true, true), (true, false), (false, true), (false, false)]
    {
        let (fx, client) = setup();
        let uri = push(&fx, &client.id, &[]);
        let (a, csrf_a) = start_pending(&fx, &client.id, &uri);
        let (b, csrf_b) = start_pending(&fx, &client.id, &uri);
        let session = log_in(&fx, b, &csrf_b);
        decide(&fx, b, &csrf_b, &session, first_approves).unwrap();
        let codes = code_count(&fx);
        let audits = fx.env.store.audit_events().len();
        let consents = fx.env.store.state().consents.len();
        assert_invalid_request_uri(decide(&fx, a, &csrf_a, &session, second_approves));
        assert_eq!(code_count(&fx), codes);
        assert_eq!(fx.env.store.audit_events().len(), audits);
        assert_eq!(fx.env.store.state().consents.len(), consents);
        assert_eq!(pending_count(&fx), 1, "A stays pending");
    }
}

#[test]
fn resume_of_a_request_from_a_used_request_uri() {
    // F-3: a consent that covers the request makes `resume` complete it, which fails.
    let (fx, client) = setup();
    let uri = push(&fx, &client.id, &[]);
    let (a, _) = start_pending(&fx, &client.id, &uri);
    let (b, csrf_b) = start_pending(&fx, &client.id, &uri);
    let session = log_in(&fx, b, &csrf_b);
    decide(&fx, b, &csrf_b, &session, true).unwrap();
    let codes = code_count(&fx);
    assert_invalid_request_uri(resume(&fx, a, &session));
    assert_eq!(code_count(&fx), codes);
    assert_eq!(pending_count(&fx), 1);

    // Without a covering consent `resume` shows the prompt; the decision fails.
    let (fx, client) = setup();
    let uri = push(&fx, &client.id, &[]);
    let (a, csrf_a) = start_pending(&fx, &client.id, &uri);
    let (b, csrf_b) = start_pending(&fx, &client.id, &uri);
    let session = log_in(&fx, b, &csrf_b);
    decide(&fx, b, &csrf_b, &session, false).unwrap();
    assert!(matches!(
        resume(&fx, a, &session).unwrap(),
        AuthorizeOutcome::ConsentRequired { .. }
    ));
    assert_invalid_request_uri(decide(&fx, a, &csrf_a, &session, true));
    assert_eq!(code_count(&fx), 0);
}

#[test]
fn a_pushed_request_that_expired_after_loading_can_still_be_completed() {
    // F-5
    let (fx, client) = setup();
    let uri = push(&fx, &client.id, &[]);
    let (rid, csrf) = start_pending(&fx, &client.id, &uri);
    fx.env.clock.advance(Duration::seconds(61));
    let session = log_in(&fx, rid, &csrf);
    assert!(matches!(
        resume(&fx, rid, &session).unwrap(),
        AuthorizeOutcome::ConsentRequired { .. }
    ));
    let location = decide(&fx, rid, &csrf, &session, true).unwrap();
    assert!(query_param(&location, "code").is_some(), "{location}");
    // A new load of the expired request_uri is refused.
    assert_invalid_request_uri(start(&fx, by_uri(&client.id, &uri, &[])));
}

#[test]
fn request_uri_is_not_used_up_when_the_request_fails_validation() {
    // F-6, deferred until login
    let (fx, client) = setup();
    let uri = push(&fx, &client.id, &[("scope", "no-such-scope")]);
    for _ in 0..2 {
        let started = start(&fx, by_uri(&client.id, &uri, &[])).unwrap();
        assert!(
            matches!(started.outcome, AuthorizeOutcome::LoginRequired { .. }),
            "{:?}",
            started.outcome
        );
    }
    assert_eq!(used_at_of_pushed_rows(&fx), [None]);

    // F-6, redirected at once for a signed-in user of an admin client
    let session = session_for(&fx, &client.id);
    let uri = push_with(
        &fx,
        "failfailfailfailfailfailfailfailfailfail12",
        &client.id,
        stored(&client.id, &[("scope", "no-such-scope")]),
        Duration::seconds(60),
    );
    let first = redirected(&fx, by_uri(&client.id, &uri, &[]), &session);
    let second = redirected(&fx, by_uri(&client.id, &uri, &[]), &session);
    assert_eq!(first, second);
    assert_eq!(
        query_param(&first, "error").as_deref(),
        Some("invalid_scope")
    );
}

#[test]
fn request_uri_is_not_used_up_when_the_client_is_unusable() {
    // F-6, a failure before validation
    let (fx, client) = setup();
    let uri = push(&fx, &client.id, &[]);
    block_on(fx.admin.disable_client(&ctx(), &client.id)).unwrap();
    assert!(matches!(
        start(&fx, by_uri(&client.id, &uri, &[])),
        Err(AuthorizeError::NonRedirectable(
            NonRedirectableError::UnknownClient
        ))
    ));
    assert_eq!(used_at_of_pushed_rows(&fx), [None]);
    block_on(fx.admin.enable_client(&ctx(), &client.id)).unwrap();
    start_pending(&fx, &client.id, &uri);
}

#[test]
fn unusable_request_uris_are_not_redirected() {
    let (fx, client) = setup();
    for bad in [
        "https://app.example/request".to_owned(),
        PREFIX.to_owned(),
        format!("{PREFIX}not a token"),
        format!("{PREFIX}unknownunknownunknownunknownunknownunknown1"),
    ] {
        assert_invalid_request_uri(start(&fx, by_uri(&client.id, &bad, &[])));
    }
}

#[test]
fn expired_request_uri() {
    let (fx, client) = setup();
    let uri = push(&fx, &client.id, &[]);
    fx.env.clock.advance(Duration::seconds(60));
    assert_invalid_request_uri(start(&fx, by_uri(&client.id, &uri, &[])));
}

#[test]
fn request_uri_of_another_client() {
    let (fx, client) = setup();
    let other = register(&fx, confidential(&ALL_GRANTS));
    let uri = push(&fx, &client.id, &[]);
    assert_invalid_request_uri(start(&fx, by_uri(&other.id, &uri, &[])));
    // The row is left alone: the owner can still use it.
    assert_eq!(used_at_of_pushed_rows(&fx), [None]);
    start_pending(&fx, &client.id, &uri);
}

#[test]
fn request_uri_needs_a_single_client_id() {
    let (fx, client) = setup();
    let uri = push(&fx, &client.id, &[]);
    let no_client = AuthorizeParams::from_pairs([("request_uri".to_owned(), uri.clone())]);
    assert!(matches!(
        start(&fx, no_client),
        Err(AuthorizeError::NonRedirectable(
            NonRedirectableError::MissingClientId
        ))
    ));
    let twice = by_uri(&client.id, &uri, &[("request_uri", &uri)]);
    assert!(matches!(
        start(&fx, twice),
        Err(AuthorizeError::NonRedirectable(
            NonRedirectableError::DuplicateParameter
        ))
    ));
}

fn require_flag(fx: &Fixture, client: &ClientId) {
    set_flags(fx, client, |record| {
        record.authorization.require_pushed_requests = true;
    });
}

/// Gives a dynamic client keys and the attribute, as a client that may have the attribute
/// would have them.
fn make_signed_required(fx: &Fixture, client: &ClientId) {
    let key = key_with_kid("k1");
    set_flags(fx, client, |record| {
        record.auth_method = komainu_domain::TokenEndpointAuthMethod::PrivateKeyJwt;
        record.secret_hash = None;
        record.keys = Some(jwks_keys(&[&key]));
        record.authorization.require_signed_request_object = true;
    });
}

/// A private_key_jwt client with the attribute (and `require_pushed_authorization_requests`
/// when `par` is set), and a user `alice`.
fn signed_required_setup(par: bool) -> (Fixture, ClientId) {
    let (fx, _fetcher) = assertion_fixture();
    let key = key_with_kid("k1");
    let input = komainu_application::RegisterClient {
        authorization: AuthorizationSettings {
            require_signed_request_object: true,
            response_modes: None,
            signed_response_alg: komainu_domain::SigningAlgorithm::Es256,
            require_pushed_requests: par,
        },
        ..private_key_jwt(jwks_keys(&[&key]))
    };
    let id = block_on(fx.admin.register_client(&ctx(), input))
        .unwrap()
        .client
        .id;
    create_user(&fx, "alice");
    (fx, id)
}

fn set_flags(fx: &Fixture, client: &ClientId, change: impl FnOnce(&mut ClientRecord)) {
    block_on(async {
        let mut uow = fx.env.store.begin().await.unwrap();
        let mut record = uow
            .clients()
            .find(client)
            .await
            .unwrap()
            .unwrap()
            .to_record();
        change(&mut record);
        uow.clients()
            .update(&Client::from_record(record))
            .await
            .unwrap();
        uow.commit().await.unwrap();
    });
}

fn assert_par_required(location: &str) {
    assert_eq!(
        query_param(location, "error").as_deref(),
        Some("invalid_request")
    );
    assert_eq!(
        query_param(location, "error_description").as_deref(),
        Some("pushed+authorization+request+is+required")
    );
}

fn redirected(fx: &Fixture, params: AuthorizeParams, session: &OpaqueToken) -> String {
    match start_with(fx, params, Some(session)) {
        Err(AuthorizeError::Redirect { location, .. }) => location,
        other => panic!("expected a redirect, got {other:?}"),
    }
}

fn start_with(
    fx: &Fixture,
    params: AuthorizeParams,
    session: Option<&OpaqueToken>,
) -> Result<komainu_application::StartResult, AuthorizeError> {
    block_on(fx.authz.start(&ctx(), params, session))
}

/// A login session, made through a pushed request so that the PAR requirement does not
/// get in the way.
fn session_for(fx: &Fixture, client: &ClientId) -> OpaqueToken {
    let uri = push_with(
        fx,
        "sessionsessionsessionsessionsessionsession1",
        client,
        stored(client, &[]),
        Duration::seconds(60),
    );
    let s = start(fx, by_uri(client, &uri, &[])).unwrap();
    block_on(fx.authz.login(
        &ctx(),
        request_id(&s.outcome),
        &s.csrf_token.unwrap(),
        credentials("alice", PASSWORD),
    ))
    .unwrap()
    .session_token
}

#[test]
fn client_flag_requires_a_request_uri() {
    let (fx, client) = setup();
    let session = session_for(&fx, &client.id);
    require_flag(&fx, &client.id);
    assert_par_required(&redirected(&fx, params(&client.id, &[]), &session));
    // A pushed request still works.
    let uri = push(&fx, &client.id, &[]);
    let result = start_with(&fx, by_uri(&client.id, &uri, &[]), Some(&session)).unwrap();
    assert!(matches!(
        result.outcome,
        AuthorizeOutcome::ConsentRequired { .. }
    ));
}

#[test]
fn server_setting_requires_a_request_uri() {
    let fx = Fixture::with_config(config().with_require_pushed_authorization_requests(true));
    let client = register(&fx, confidential(&ALL_GRANTS));
    create_user(&fx, "alice");
    let session = session_for(&fx, &client.id);
    assert_par_required(&redirected(&fx, params(&client.id, &[]), &session));
    let uri = push(&fx, &client.id, &[]);
    assert!(matches!(
        start_with(&fx, by_uri(&client.id, &uri, &[]), Some(&session))
            .unwrap()
            .outcome,
        AuthorizeOutcome::ConsentRequired { .. }
    ));
}

/// Any `request` value: `/authorize` refuses it before reading it.
const REQUEST_JWT: &str = "eyJhbGciOiJFUzI1NiJ9.e30.c2ln";
const SIGNED_REQUIRED: &str = "signed+request+object+is+required";
const REQUEST_REFUSED: &str =
    "request+objects+are+only+accepted+at+the+pushed+authorization+request+endpoint";

fn assert_error(location: &str, error: &str, description: &str) {
    assert_eq!(query_param(location, "error").as_deref(), Some(error));
    assert_eq!(
        query_param(location, "error_description").as_deref(),
        Some(description)
    );
}

#[test]
fn request_at_authorize_is_not_supported() {
    let (fx, client) = setup();
    let session = session_for(&fx, &client.id);
    let location = redirected(
        &fx,
        params(&client.id, &[("request", REQUEST_JWT)]),
        &session,
    );
    assert_error(&location, "request_not_supported", REQUEST_REFUSED);
    // The same request without `request` goes on.
    let result = start_with(&fx, params(&client.id, &[]), Some(&session)).unwrap();
    assert!(matches!(
        result.outcome,
        AuthorizeOutcome::ConsentRequired { .. }
    ));
}

#[test]
fn request_beside_a_request_uri_is_ignored() {
    let (fx, client) = setup();
    let session = session_for(&fx, &client.id);
    let uri = push(&fx, &client.id, &[]);
    let result = start_with(
        &fx,
        by_uri(&client.id, &uri, &[("request", REQUEST_JWT)]),
        Some(&session),
    )
    .unwrap();
    assert!(matches!(
        result.outcome,
        AuthorizeOutcome::ConsentRequired { .. }
    ));
}

#[test]
fn client_attribute_requires_a_signed_request_object() {
    let (fx, id) = signed_required_setup(false);
    let session = session_for(&fx, &id);
    let location = redirected(&fx, params(&id, &[]), &session);
    assert_error(&location, "invalid_request", SIGNED_REQUIRED);
    // `request` is refused first.
    let location = redirected(&fx, params(&id, &[("request", REQUEST_JWT)]), &session);
    assert_error(&location, "request_not_supported", REQUEST_REFUSED);
}

#[test]
fn server_setting_requires_a_signed_request_object() {
    let fx = Fixture::with_config(config().with_require_signed_request_object(true));
    let client = register(&fx, confidential(&ALL_GRANTS));
    create_user(&fx, "alice");
    let session = session_for(&fx, &client.id);
    let location = redirected(&fx, params(&client.id, &[]), &session);
    assert_error(&location, "invalid_request", SIGNED_REQUIRED);
}

#[test]
fn par_required_comes_before_signed_required() {
    let (fx, id) = signed_required_setup(true);
    let session = session_for(&fx, &id);
    assert_par_required(&redirected(&fx, params(&id, &[]), &session));
}

#[test]
fn dynamic_client_is_held_for_the_signed_request_errors() {
    let fx = Fixture::with_config(config().with_allow_public_clients(true));
    let admin_client = register(&fx, confidential(&ALL_GRANTS));
    create_user(&fx, "alice");
    let session = session_for(&fx, &admin_client.id);
    let dynamic = insert_dynamic_client(&fx, "dyn", REDIRECT);
    make_signed_required(&fx, &dynamic);
    let location = held_location_of(&fx, params(&dynamic, &[]), &session, "invalid_request");
    assert_error(&location, "invalid_request", SIGNED_REQUIRED);
    let with_request = params(&dynamic, &[("request", REQUEST_JWT)]);
    let location = held_location_of(&fx, with_request, &session, "request_not_supported");
    assert_error(&location, "request_not_supported", REQUEST_REFUSED);
}

/// The confirmation a dynamic client's error waits for, then the redirect it ends in.
fn held_location_of(
    fx: &Fixture,
    params: AuthorizeParams,
    session: &OpaqueToken,
    error: &str,
) -> String {
    let result = start_with(fx, params, Some(session)).unwrap();
    let AuthorizeOutcome::ErrorRedirectConfirmation { request_id, prompt } = result.outcome else {
        panic!("expected a confirmation, got {:?}", result.outcome);
    };
    assert_eq!(prompt.error, error);
    let csrf = result.csrf_token.unwrap();
    match block_on(
        fx.authz
            .confirm_error_redirect(&ctx(), request_id, &csrf, Some(session)),
    )
    .unwrap()
    {
        AuthorizeOutcome::Redirect { location } => location,
        other => panic!("expected a redirect, got {other:?}"),
    }
}

/// Starts without `request_uri` as a dynamic client; returns the redirect the user confirms.
fn held_location(fx: &Fixture, dynamic: &ClientId, session: &OpaqueToken) -> String {
    let result = start_with(fx, params(dynamic, &[]), Some(session)).unwrap();
    let AuthorizeOutcome::ErrorRedirectConfirmation { request_id, prompt } = result.outcome else {
        panic!("expected a confirmation, got {:?}", result.outcome);
    };
    assert_eq!(prompt.error, "invalid_request");
    let csrf = result.csrf_token.unwrap();
    match block_on(
        fx.authz
            .confirm_error_redirect(&ctx(), request_id, &csrf, Some(session)),
    )
    .unwrap()
    {
        AuthorizeOutcome::Redirect { location } => location,
        other => panic!("expected a redirect, got {other:?}"),
    }
}

#[test]
fn dynamic_client_is_held_when_the_server_requires_par() {
    let fx = Fixture::with_config(
        config()
            .with_allow_public_clients(true)
            .with_require_pushed_authorization_requests(true),
    );
    let admin_client = register(&fx, confidential(&ALL_GRANTS));
    create_user(&fx, "alice");
    let session = session_for(&fx, &admin_client.id);
    let dynamic = insert_dynamic_client(&fx, "dyn", REDIRECT);
    assert_par_required(&held_location(&fx, &dynamic, &session));
}

#[test]
fn dynamic_client_is_held_when_its_own_flag_requires_par() {
    let fx = Fixture::with_config(config().with_allow_public_clients(true));
    let admin_client = register(&fx, confidential(&ALL_GRANTS));
    create_user(&fx, "alice");
    let session = session_for(&fx, &admin_client.id);
    let dynamic = insert_dynamic_client(&fx, "dyn", REDIRECT);
    require_flag(&fx, &dynamic);
    assert_par_required(&held_location(&fx, &dynamic, &session));
}

// ---- POST /par ------------------------------------------------------------------------------

mod par {
    use std::sync::Arc;

    use super::*;
    use komainu_application::{
        AuditKind, AuthorizeErrorCode, ClientMetadataDocumentPolicy, FetchedMetadataDocument,
        PushedAuthorizationError, PushedAuthorizationResponse, PushedAuthorizationService,
    };
    use komainu_testkit::{StaticMetadataDocumentFetcher, TestEnv};
    use serde_json::json;

    fn service(fx: &Fixture) -> PushedAuthorizationService {
        PushedAuthorizationService::new(fx.authz.clone(), fx.token.clone())
    }

    /// `params` without `client_id`, as the HTTP layer hands them over.
    fn body(client: &ClientId, extra: &[(&str, &str)]) -> AuthorizeParams {
        let mut input = params(client, extra);
        input.client_id = None;
        input
    }

    fn push_with_auth(
        fx: &Fixture,
        auth: ClientAuthentication,
        params: AuthorizeParams,
    ) -> Result<PushedAuthorizationResponse, PushedAuthorizationError> {
        block_on(service(fx).push(&ctx(), auth, params, None))
    }

    fn pushed_rows(fx: &Fixture) -> usize {
        fx.env.store.state().pushed_authorization_requests.len()
    }

    fn pushed_audits(fx: &Fixture) -> usize {
        fx.env
            .store
            .audit_events()
            .iter()
            .filter(|e| e.kind == AuditKind::AuthorizationRequestPushed)
            .count()
    }

    fn rejected(
        result: Result<PushedAuthorizationResponse, PushedAuthorizationError>,
    ) -> (AuthorizeErrorCode, String) {
        match result {
            Err(PushedAuthorizationError::Rejected { code, description }) => (code, description),
            other => panic!("expected a rejection, got {other:?}"),
        }
    }

    fn rejected_code(
        result: Result<PushedAuthorizationResponse, PushedAuthorizationError>,
        extra: &[(&str, &str)],
    ) -> AuthorizeErrorCode {
        match result {
            Err(PushedAuthorizationError::Rejected { code, .. }) => code,
            other => panic!("{extra:?}: expected a rejection, got {other:?}"),
        }
    }

    #[test]
    fn a_valid_request_is_stored_and_audited() {
        let (fx, client) = setup();
        let response = push_with_auth(&fx, client.basic(), body(&client.id, &[])).unwrap();
        let token = response.request_uri.strip_prefix(PREFIX).unwrap();
        assert_eq!(token.len(), 43);
        assert_eq!(response.expires_in, 60);
        assert_eq!(pushed_rows(&fx), 1);
        let events = fx.env.store.audit_events();
        let event = events
            .iter()
            .find(|e| e.kind == AuditKind::AuthorizationRequestPushed)
            .unwrap();
        assert_eq!(event.actor, komainu_application::AuditActor::Client);
        assert_eq!(event.outcome, komainu_application::AuditOutcome::Success);
        assert_eq!(
            event.client_id.as_ref().map(|id| id.as_inner().to_string()),
            Some(client.id.as_inner().to_string())
        );
        assert!(!format!("{event:?}").contains(token));

        // The stored request is what `/authorize` uses.
        let started = start(&fx, by_uri(&client.id, &response.request_uri, &[])).unwrap();
        assert!(matches!(
            started.outcome,
            AuthorizeOutcome::LoginRequired { .. }
        ));
        // `/authorize` only reads the row; it is used up when the authorization completes.
        assert_eq!(pushed_rows(&fx), 1);
        assert!(
            fx.env
                .store
                .state()
                .pushed_authorization_requests
                .values()
                .all(|row| row.used_at.is_none())
        );
    }

    #[test]
    fn retain_until_follows_the_configuration() {
        let fx = Fixture::with_config(
            config()
                .with_pushed_authorization_request_ttl(Duration::seconds(90))
                .with_authorization_request_ttl(Duration::seconds(777)),
        );
        let client = register(&fx, confidential(&ALL_GRANTS));
        push_with_auth(&fx, client.basic(), body(&client.id, &[])).unwrap();
        let rows = fx.env.store.state().pushed_authorization_requests;
        let row = rows.values().next().unwrap();
        assert_eq!(
            row.retain_until,
            fx.env.clock.now() + Duration::seconds(90 + 777)
        );
        assert_eq!(row.used_at, None);
    }

    #[test]
    fn expires_in_follows_the_configuration() {
        let fx = Fixture::with_config(
            config().with_pushed_authorization_request_ttl(Duration::seconds(90)),
        );
        let client = register(&fx, confidential(&ALL_GRANTS));
        let response = push_with_auth(&fx, client.basic(), body(&client.id, &[])).unwrap();
        assert_eq!(response.expires_in, 90);
        let rows = fx.env.store.state().pushed_authorization_requests;
        let row = rows.values().next().unwrap();
        assert_eq!(
            row.expires_at - row.created_at,
            Duration::seconds(90),
            "the row's expiry is the TTL"
        );
    }

    #[test]
    fn each_client_secret_method_and_a_public_client_authenticate() {
        let fx = Fixture::with_config(config().with_allow_public_clients(true));
        let client = register(&fx, confidential(&ALL_GRANTS));
        push_with_auth(&fx, client.basic(), body(&client.id, &[])).unwrap();
        let mut input = confidential(&ALL_GRANTS);
        input.auth_method = komainu_domain::TokenEndpointAuthMethod::ClientSecretPost;
        let posting = register(&fx, input);
        push_with_auth(&fx, posting.post(), body(&posting.id, &[])).unwrap();
        let public_id =
            register_public(&fx, public(&[komainu_domain::GrantType::AuthorizationCode]));
        push_with_auth(
            &fx,
            ClientAuthentication::PublicId {
                client_id: public_id.as_inner().to_string(),
            },
            body(&public_id, &[]),
        )
        .unwrap();
        assert_eq!(pushed_rows(&fx), 3);
    }

    #[test]
    fn a_wrong_secret_is_invalid_client() {
        let (fx, client) = setup();
        let auth = ClientAuthentication::Basic {
            client_id: client.id.as_inner().to_string(),
            secret: Secret::new("wrong".to_owned()),
        };
        let result = push_with_auth(&fx, auth, body(&client.id, &[]));
        assert!(matches!(
            result,
            Err(PushedAuthorizationError::InvalidClient {
                basic_attempted: true
            })
        ));
        assert_eq!(pushed_rows(&fx), 0);
        assert_eq!(pushed_audits(&fx), 0);
    }

    #[test]
    fn private_key_jwt_accepts_the_par_endpoint_as_aud() {
        let (fx, _fetcher) = assertion_fixture();
        let key = key_with_kid("k1");
        let id = register_private_key_jwt(&fx, jwks_keys(&[&key]));
        let par = format!("{ISSUER}/par");
        for (jti, aud, ok) in [
            ("j1", par.as_str(), true),
            ("j2", ISSUER, true),
            ("j3", &format!("{ISSUER}/token"), true),
            ("j4", &format!("{ISSUER}/revoke"), false),
        ] {
            let assertion = assertion_with(&fx, &key, id.as_inner(), id.as_inner(), jti, aud, 60);
            let result = push_with_auth(&fx, assertion_auth(Some(&id), assertion), body(&id, &[]));
            assert_eq!(result.is_ok(), ok, "{aud}: {result:?}");
        }
        // A body `client_id` that differs from the assertion's `iss` is a 400 and stores nothing.
        let rows = pushed_rows(&fx);
        let other = register(&fx, confidential(&ALL_GRANTS));
        let assertion = assertion_with(&fx, &key, id.as_inner(), id.as_inner(), "j6", &par, 60);
        let result = push_with_auth(
            &fx,
            assertion_auth(Some(&other.id), assertion),
            body(&id, &[]),
        );
        let (code, _) = rejected(result);
        assert_eq!(code, AuthorizeErrorCode::InvalidRequest);
        assert_eq!(pushed_rows(&fx), rows);
        // `/token` does not take the `/par` URL.
        let assertion = assertion_with(&fx, &key, id.as_inner(), id.as_inner(), "j5", &par, 60);
        let result = block_on(fx.token.exchange(
            &ctx(),
            assertion_auth(Some(&id), assertion),
            grant_request("client_credentials", None),
        ));
        assert!(result.is_err());
    }

    #[test]
    fn a_fapi_client_assertion_for_par_needs_the_issuer_as_aud() {
        let (fx, _fetcher) = assertion_fixture();
        let key = komainu_jose::SigningKey::generate_es256().unwrap();
        let id = register_fapi2(&fx, &key);
        let cid = id.as_inner();
        for (jti, aud) in [
            ("p1", format!("{ISSUER}/par")),
            ("p2", format!("{ISSUER}/token")),
        ] {
            let jwt = assertion_with(&fx, &key, cid, cid, jti, &aud, 60);
            let result = push_with_auth(&fx, assertion_auth(Some(&id), jwt), body(&id, &[]));
            assert!(
                matches!(result, Err(PushedAuthorizationError::InvalidClient { .. })),
                "{aud}: {result:?}"
            );
        }
        let jwt = assertion_with(&fx, &key, cid, cid, "p3", ISSUER, 60);
        let result = push_with_auth(&fx, assertion_auth(Some(&id), jwt), body(&id, &[]));
        assert!(
            !matches!(result, Err(PushedAuthorizationError::InvalidClient { .. })),
            "{result:?}"
        );
    }

    #[test]
    fn a_confirmation_pending_dynamic_client_can_push_and_gets_an_immediate_error() {
        let fx = Fixture::with_config(
            config()
                .with_allow_public_clients(true)
                .with_allow_private_use_redirect_schemes(true),
        );
        let id = insert_dynamic_public_client(&fx, "dyn", &[REDIRECT]);
        let auth = || ClientAuthentication::PublicId {
            client_id: id.as_inner().to_string(),
        };
        push_with_auth(&fx, auth(), body(&id, &[("scope", "read")])).unwrap();
        // An invalid scope is a plain 400, not a held error.
        let before = fx.env.store.state().deferred_authorization_errors.len();
        let (code, _) = rejected(push_with_auth(
            &fx,
            auth(),
            body(&id, &[("scope", "admin")]),
        ));
        assert_eq!(code, AuthorizeErrorCode::InvalidScope);
        assert_eq!(
            fx.env.store.state().deferred_authorization_errors.len(),
            before
        );
        assert_eq!(pushed_rows(&fx), 1);
    }

    #[test]
    fn invalid_requests_return_the_authorize_error_and_store_nothing() {
        let (fx, client) = setup();
        let cases: Vec<(Vec<(&str, &str)>, AuthorizeErrorCode)> = vec![
            (
                vec![("response_type", "token")],
                AuthorizeErrorCode::UnsupportedResponseType,
            ),
            (vec![("scope", "admin")], AuthorizeErrorCode::InvalidScope),
            (
                vec![("resource", "not a uri")],
                AuthorizeErrorCode::InvalidTarget,
            ),
            (
                vec![("authorization_details", "[{\"type\":\"nope\"}]")],
                AuthorizeErrorCode::InvalidAuthorizationDetails,
            ),
            (
                vec![("code_challenge_method", "plain")],
                AuthorizeErrorCode::InvalidRequest,
            ),
        ];
        for (extra, expected) in cases {
            let result = push_with_auth(&fx, client.basic(), body(&client.id, &extra));
            assert_eq!(rejected_code(result, &extra), expected, "{extra:?}");
        }
        assert_eq!(pushed_rows(&fx), 0);
        assert_eq!(pushed_audits(&fx), 0);
    }

    #[test]
    fn a_client_without_the_authorization_code_grant_is_unauthorized_client() {
        let (fx, client) = setup();
        block_on(async {
            let mut uow = fx.env.store.begin().await.unwrap();
            let mut record = uow
                .clients()
                .find(&client.id)
                .await
                .unwrap()
                .unwrap()
                .to_record();
            record
                .grant_types
                .remove(&komainu_domain::GrantType::AuthorizationCode);
            uow.clients()
                .update(&Client::from_record(record))
                .await
                .unwrap();
            uow.commit().await.unwrap();
        });
        let (code, _) = rejected(push_with_auth(&fx, client.basic(), body(&client.id, &[])));
        assert_eq!(code, AuthorizeErrorCode::UnauthorizedClient);
        assert_eq!(pushed_rows(&fx), 0);
    }

    #[test]
    fn a_reused_challenge_is_rejected_and_audited() {
        let (fx, client) = setup();
        // A code issued with CODE_CHALLENGE makes the challenge used up.
        let first = push(&fx, &client.id, &[]);
        create_user(&fx, "bob");
        let session = session_for(&fx, &client.id);
        let outcome = start_with(&fx, by_uri(&client.id, &first, &[]), Some(&session)).unwrap();
        let rid = request_id(&outcome.outcome);
        block_on(fx.authz.decide(
            &ctx(),
            rid,
            &outcome.csrf_token.unwrap(),
            Some(&session),
            true,
        ))
        .unwrap();
        let reused = body(&client.id, &[("code_challenge", CODE_CHALLENGE)]);
        let (code, _) = rejected(push_with_auth(&fx, client.basic(), reused));
        assert_eq!(code, AuthorizeErrorCode::InvalidRequest);
        assert!(
            fx.env
                .store
                .audit_events()
                .iter()
                .any(|e| e.kind == AuditKind::AuthorizationPkceChallengeReused)
        );
        assert_eq!(pushed_audits(&fx), 0);
    }

    #[test]
    fn request_uri_and_request_in_the_body_are_rejected() {
        let (fx, client) = setup();
        let (code, _) = rejected(push_with_auth(
            &fx,
            client.basic(),
            body(&client.id, &[("request_uri", "urn:x")]),
        ));
        assert_eq!(code, AuthorizeErrorCode::InvalidRequest);
        // `request` is verified as a request object: `eyJ` is not one.
        let (code, description) = rejected(push_with_auth(
            &fx,
            client.basic(),
            body(&client.id, &[("request", "eyJ")]),
        ));
        assert_eq!(code, AuthorizeErrorCode::InvalidRequestObject);
        assert_eq!(description, "request object is malformed");
        assert_eq!(pushed_rows(&fx), 0);
    }

    #[test]
    fn redirect_uri_problems_are_invalid_request() {
        let (fx, client) = setup();
        let (code, description) = rejected(push_with_auth(
            &fx,
            client.basic(),
            body(&client.id, &[("redirect_uri", "https://evil.example/cb")]),
        ));
        assert_eq!(code, AuthorizeErrorCode::InvalidRequest);
        assert_eq!(
            description,
            "redirect_uri is not registered for this client"
        );
        let (_, description) = rejected(push_with_auth(
            &fx,
            client.basic(),
            body(&client.id, &[("redirect_uri", "not a uri")]),
        ));
        assert_eq!(description, "redirect_uri is malformed");
    }

    #[test]
    fn a_metadata_document_client_is_fetched_by_its_first_push() {
        const URL: &str = "https://app.example.com/client.json";
        const CB: &str = "https://app.example.com/cb";
        let fetcher = StaticMetadataDocumentFetcher::new();
        let env = TestEnv::new(
            config()
                .with_allow_public_clients(true)
                .with_client_metadata_document(ClientMetadataDocumentPolicy::new(true)),
        )
        .with_metadata_document_fetcher(Arc::new(fetcher.clone()));
        let fx = Fixture::with_env(env);
        let id = ClientId::try_new(URL.to_owned()).unwrap();
        fetcher.set(
            &id,
            Ok(FetchedMetadataDocument {
                body: json!({
                    "client_id": URL,
                    "client_name": "Example App",
                    "redirect_uris": [CB],
                    "grant_types": ["authorization_code"],
                })
                .to_string(),
                max_age: None,
            }),
        );
        let auth = ClientAuthentication::PublicId {
            client_id: URL.to_owned(),
        };
        let response = push_with_auth(&fx, auth, body(&id, &[("redirect_uri", CB)])).unwrap();
        assert!(response.request_uri.starts_with(PREFIX));
        assert_eq!(fetcher.calls(&id), 1);
        assert_eq!(pushed_rows(&fx), 1);
    }

    // ---- DPoP proof at /par (RFC 9449 section 10.1) ----

    fn now(fx: &Fixture) -> i64 {
        fx.env.deps.clock.now().unix_timestamp()
    }

    fn par_proof(fx: &Fixture, key: &DpopKey, jti: &str, nonce: Option<&str>) -> String {
        key.proof_for("POST", &format!("{ISSUER}/par"), jti, now(fx), nonce)
    }

    fn push_dpop(
        fx: &Fixture,
        auth: ClientAuthentication,
        params: AuthorizeParams,
        proof: &str,
    ) -> Result<PushedAuthorizationResponse, PushedAuthorizationError> {
        block_on(service(fx).push(&ctx(), auth, params, Some(proof)))
    }

    fn stored_dpop_jkt(fx: &Fixture) -> Option<String> {
        let state = fx.env.store.state();
        let record = state.pushed_authorization_requests.values().next().unwrap();
        record
            .parameters
            .iter()
            .find(|(k, _)| k == "dpop_jkt")
            .map(|(_, v)| v.clone())
    }

    fn audited_jkt(fx: &Fixture) -> Option<String> {
        fx.env
            .store
            .audit_events()
            .iter()
            .find(|e| e.kind == AuditKind::AuthorizationRequestPushed)
            .unwrap()
            .details
            .get("dpop_jkt")
            .cloned()
    }

    #[test]
    fn a_valid_proof_binds_the_request_to_its_key() {
        let (fx, client) = setup();
        let key = DpopKey::new();
        let proof = par_proof(&fx, &key, "j1", None);
        push_dpop(&fx, client.basic(), body(&client.id, &[]), &proof).unwrap();
        assert_eq!(pushed_rows(&fx), 1);
        assert_eq!(stored_dpop_jkt(&fx).as_deref(), Some(key.jkt.as_str()));
        assert_eq!(audited_jkt(&fx).as_deref(), Some(key.jkt.as_str()));
    }

    #[test]
    fn without_a_proof_nothing_changes() {
        let (fx, client) = setup();
        push_with_auth(&fx, client.basic(), body(&client.id, &[])).unwrap();
        assert_eq!(stored_dpop_jkt(&fx), None);
        assert_eq!(audited_jkt(&fx), None);
    }

    #[test]
    fn a_proof_for_the_mtls_alias_of_par_is_accepted_only_when_aliases_are_on() {
        const MTLS: &str = "https://mtls.as.example.com";
        let alias = |fx: &Fixture, key: &DpopKey, path: &str, jti: &str| {
            key.proof_for("POST", &format!("{MTLS}/{path}"), jti, now(fx), None)
        };
        let key = DpopKey::new();
        // Aliases on: `/par` at `/par`; the alias of `/token` is not accepted.
        let fx = Fixture::with_config(
            config()
                .with_client_certificates(true)
                .with_mtls_base_url(Some(MTLS.to_owned())),
        );
        let client = register(&fx, confidential(&ALL_GRANTS));
        let wrong = alias(&fx, &key, "token", "j0");
        assert!(matches!(
            push_dpop(&fx, client.basic(), body(&client.id, &[]), &wrong),
            Err(PushedAuthorizationError::InvalidDpopProof)
        ));
        let proof = alias(&fx, &key, "par", "j1");
        push_dpop(&fx, client.basic(), body(&client.id, &[]), &proof).unwrap();
        assert_eq!(stored_dpop_jkt(&fx).as_deref(), Some(key.jkt.as_str()));
        // The `jti` is recorded once: a replay is refused.
        assert!(matches!(
            push_dpop(&fx, client.basic(), body(&client.id, &[]), &proof),
            Err(PushedAuthorizationError::InvalidDpopProof)
        ));
        // Aliases off (no URL, or certificates off): refused.
        for config in [config(), config().with_mtls_base_url(Some(MTLS.to_owned()))] {
            let fx = Fixture::with_config(config);
            let client = register(&fx, confidential(&ALL_GRANTS));
            let proof = alias(&fx, &key, "par", "j1");
            assert!(matches!(
                push_dpop(&fx, client.basic(), body(&client.id, &[]), &proof),
                Err(PushedAuthorizationError::InvalidDpopProof)
            ));
        }
    }

    #[test]
    fn a_body_dpop_jkt_without_a_proof_is_stored_and_audited() {
        let (fx, client) = setup();
        let key = DpopKey::new();
        let extra = [("dpop_jkt", key.jkt.as_str())];
        push_with_auth(&fx, client.basic(), body(&client.id, &extra)).unwrap();
        assert_eq!(stored_dpop_jkt(&fx).as_deref(), Some(key.jkt.as_str()));
        assert_eq!(audited_jkt(&fx).as_deref(), Some(key.jkt.as_str()));
    }

    #[test]
    fn a_bad_proof_is_invalid_dpop_proof() {
        let (fx, client) = setup();
        let key = DpopKey::new();
        let now = now(&fx);
        // Flip a character in the middle of the signature segment.
        let mut broken = par_proof(&fx, &key, "j", None);
        let at = broken.rfind('.').unwrap() + 10;
        let flipped = if &broken[at..=at] == "A" { "B" } else { "A" };
        broken.replace_range(at..=at, flipped);
        for proof in [
            key.proof("j", now, None),
            key.proof_for("GET", &format!("{ISSUER}/par"), "j", now, None),
            key.proof_for("POST", &format!("{ISSUER}/par"), "j", now - 3600, None),
            broken,
        ] {
            let result = push_dpop(&fx, client.basic(), body(&client.id, &[]), &proof);
            assert!(
                matches!(result, Err(PushedAuthorizationError::InvalidDpopProof)),
                "{result:?}"
            );
        }
        assert_eq!(pushed_rows(&fx), 0);
    }

    #[test]
    fn a_replayed_proof_is_rejected() {
        let (fx, client) = setup();
        let key = DpopKey::new();
        let proof = par_proof(&fx, &key, "same", None);
        push_dpop(&fx, client.basic(), body(&client.id, &[]), &proof).unwrap();
        let result = push_dpop(&fx, client.basic(), body(&client.id, &[]), &proof);
        assert!(matches!(
            result,
            Err(PushedAuthorizationError::InvalidDpopProof)
        ));
        assert_eq!(pushed_rows(&fx), 1);
    }

    #[test]
    fn a_proof_is_consumed_even_when_client_authentication_fails() {
        let (fx, client) = setup();
        let key = DpopKey::new();
        let proof = par_proof(&fx, &key, "j", None);
        let wrong = ClientAuthentication::Basic {
            client_id: client.id.as_inner().to_string(),
            secret: Secret::new("wrong".to_owned()),
        };
        let first = push_dpop(&fx, wrong, body(&client.id, &[]), &proof);
        assert!(matches!(
            first,
            Err(PushedAuthorizationError::InvalidClient { .. })
        ));
        let second = push_dpop(&fx, client.basic(), body(&client.id, &[]), &proof);
        assert!(matches!(
            second,
            Err(PushedAuthorizationError::InvalidDpopProof)
        ));
    }

    #[test]
    fn a_jti_of_256_bytes_is_rejected() {
        let (fx, client) = setup();
        let key = DpopKey::new();
        let proof = par_proof(&fx, &key, &"j".repeat(256), None);
        let result = push_dpop(&fx, client.basic(), body(&client.id, &[]), &proof);
        assert!(matches!(
            result,
            Err(PushedAuthorizationError::InvalidDpopProof)
        ));
        let proof = par_proof(&fx, &key, &"j".repeat(255), None);
        push_dpop(&fx, client.basic(), body(&client.id, &[]), &proof).unwrap();
    }

    #[test]
    fn a_proof_for_par_is_not_valid_at_token() {
        let (fx, client) = setup();
        let key = DpopKey::new();
        let proof = par_proof(&fx, &key, "j", None);
        let request = with_dpop(grant_request("client_credentials", None), proof);
        assert!(matches!(
            exchange(&fx, client.basic(), request),
            Err(komainu_application::TokenError::InvalidDpopProof)
        ));
    }

    #[test]
    fn nonce_is_required_when_configured() {
        use komainu_application::{DpopNonceSecret, DpopPolicy};
        let policy = DpopPolicy::new()
            .with_nonce(
                DpopNonceSecret::new(vec![7; 32]).unwrap(),
                std::time::Duration::from_secs(300),
            )
            .unwrap();
        let fx = Fixture::with_config(config().with_dpop(policy));
        let client = register(&fx, confidential(&ALL_GRANTS));
        let key = DpopKey::new();
        let nonce = fx.token.dpop_nonce().unwrap();
        for (jti, proof_nonce) in [("a", None), ("b", Some("forged"))] {
            let proof = par_proof(&fx, &key, jti, proof_nonce);
            let result = push_dpop(&fx, client.basic(), body(&client.id, &[]), &proof);
            assert!(
                matches!(result, Err(PushedAuthorizationError::UseDpopNonce)),
                "{result:?}"
            );
        }
        let proof = par_proof(&fx, &key, "c", Some(&nonce));
        push_dpop(&fx, client.basic(), body(&client.id, &[]), &proof).unwrap();
        // Without a configuration, a proof without a nonce is fine.
        let (plain, client) = setup();
        let proof = par_proof(&plain, &key, "d", None);
        push_dpop(&plain, client.basic(), body(&client.id, &[]), &proof).unwrap();
    }

    #[test]
    fn the_body_dpop_jkt_is_checked_against_the_proof() {
        let (fx, client) = setup();
        let key = DpopKey::new();
        let other = DpopKey::new();
        // The same key is accepted.
        let extra = [("dpop_jkt", key.jkt.as_str())];
        let proof = par_proof(&fx, &key, "j1", None);
        push_dpop(&fx, client.basic(), body(&client.id, &extra), &proof).unwrap();
        assert_eq!(audited_jkt(&fx).as_deref(), Some(key.jkt.as_str()));
        let rows = pushed_rows(&fx);
        let audits = pushed_audits(&fx);
        // Another key: nothing is stored, even if the request has other errors.
        let extra = [("dpop_jkt", other.jkt.as_str()), ("scope", "no-such-scope")];
        let proof = par_proof(&fx, &key, "j2", None);
        let result = push_dpop(&fx, client.basic(), body(&client.id, &extra), &proof);
        assert!(matches!(
            result,
            Err(PushedAuthorizationError::InvalidDpopProof)
        ));
        assert_eq!(pushed_rows(&fx), rows);
        assert_eq!(pushed_audits(&fx), audits);
        // A malformed value is invalid_request, with or without a proof.
        let proof = par_proof(&fx, &key, "j3", None);
        let result = push_dpop(
            &fx,
            client.basic(),
            body(&client.id, &[("dpop_jkt", "not a thumbprint")]),
            &proof,
        );
        let (code, description) = rejected(result);
        assert_eq!(code, AuthorizeErrorCode::InvalidRequest);
        assert_eq!(description, "dpop_jkt is malformed");
        let (code, _) = rejected(push_with_auth(
            &fx,
            client.basic(),
            body(&client.id, &[("dpop_jkt", "not a thumbprint")]),
        ));
        assert_eq!(code, AuthorizeErrorCode::InvalidRequest);
    }

    #[test]
    fn the_code_of_a_proof_pushed_request_is_bound_to_the_key() {
        let (fx, client) = setup();
        let key = DpopKey::new();
        let other = DpopKey::new();
        let extra = [("code_challenge", CODE_CHALLENGE)];
        let proof = par_proof(&fx, &key, "j", None);
        let pushed = push_dpop(&fx, client.basic(), body(&client.id, &extra), &proof).unwrap();
        let code = obtain_code_with(&fx, "alice", by_uri(&client.id, &pushed.request_uri, &[]));
        let wrong = with_dpop(
            unissued_code_request(&code),
            other.proof("t1", now(&fx), None),
        );
        assert!(matches!(
            exchange(&fx, client.basic(), wrong),
            Err(komainu_application::TokenError::InvalidGrant)
        ));
        let right = with_dpop(
            unissued_code_request(&code),
            key.proof("t2", now(&fx), None),
        );
        let response = exchange(&fx, client.basic(), right).unwrap();
        assert_eq!(response.token_type, "DPoP");
    }
    // ---- FAPI clients (fapi2-mode design 5.5, 5.6) ----

    fn push_fapi2(
        fx: &Fixture,
        key: &komainu_jose::SigningKey,
        id: &ClientId,
        jti: &str,
        proof: Option<&str>,
    ) -> Result<PushedAuthorizationResponse, PushedAuthorizationError> {
        let auth = assertion_auth(Some(id), assertion(fx, key, id, jti));
        block_on(service(fx).push(&ctx(), auth, body(id, &[]), proof))
    }

    #[test]
    fn expires_in_of_a_fapi_client_is_at_most_599() {
        let key = komainu_jose::SigningKey::generate_es256().unwrap();
        let fx = Fixture::with_config(
            config().with_pushed_authorization_request_ttl(Duration::seconds(600)),
        );
        let fapi = register_fapi2(&fx, &key);
        let plain = register(&fx, confidential(&ALL_GRANTS));
        let response = push_fapi2(&fx, &key, &fapi, "a1", None).unwrap();
        assert_eq!(response.expires_in, 599);
        let response = push_with_auth(&fx, plain.basic(), body(&plain.id, &[])).unwrap();
        assert_eq!(response.expires_in, 600);
        // The stored request lives as long as `expires_in` says.
        let state = fx.env.store.state();
        let mut retain: Vec<_> = state
            .pushed_authorization_requests
            .values()
            .map(|r| r.retain_until)
            .collect();
        retain.sort();
        let base = fx.env.clock.now() + config().authorization_request_ttl;
        assert_eq!(
            retain,
            vec![base + Duration::seconds(599), base + Duration::seconds(600)]
        );
    }

    #[test]
    fn a_short_ttl_is_kept_for_a_fapi_client() {
        let key = komainu_jose::SigningKey::generate_es256().unwrap();
        let fx = Fixture::new();
        let fapi = register_fapi2(&fx, &key);
        let response = push_fapi2(&fx, &key, &fapi, "a1", None).unwrap();
        assert_eq!(response.expires_in, 60);
    }

    #[test]
    fn the_proof_iat_of_a_fapi_client_is_held_to_60_seconds() {
        let key = komainu_jose::SigningKey::generate_es256().unwrap();
        let policy = komainu_application::DpopPolicy::new()
            .with_iat_leeway(std::time::Duration::from_secs(120))
            .unwrap();
        let fx = Fixture::with_config(config().with_dpop(policy));
        let fapi = register_fapi2(&fx, &key);
        let plain = register(&fx, confidential(&ALL_GRANTS));
        let dpop = DpopKey::new();
        let proof = |jti: &str, offset: i64| {
            dpop.proof_for(
                "POST",
                &format!("{ISSUER}/par"),
                jti,
                now(&fx) + offset,
                None,
            )
        };
        let result = push_fapi2(&fx, &key, &fapi, "a1", Some(&proof("p1", 90)));
        assert!(
            matches!(result, Err(PushedAuthorizationError::InvalidDpopProof)),
            "{result:?}"
        );
        push_fapi2(&fx, &key, &fapi, "a2", Some(&proof("p2", 60))).unwrap();
        push_dpop(&fx, plain.basic(), body(&plain.id, &[]), &proof("p3", 90)).unwrap();
    }

    #[test]
    fn an_rs256_proof_is_refused_at_par_for_a_fapi_client_only() {
        let key = komainu_jose::SigningKey::generate_es256().unwrap();
        let fx = Fixture::new();
        let fapi = register_fapi2(&fx, &key);
        let plain = register(&fx, confidential(&ALL_GRANTS));
        let rsa = rsa_key();
        let proof =
            |jti: &str| rs256_dpop_proof(&rsa, "POST", &format!("{ISSUER}/par"), jti, now(&fx));
        let result = push_fapi2(&fx, &key, &fapi, "a1", Some(&proof("p1")));
        assert!(
            matches!(result, Err(PushedAuthorizationError::InvalidDpopProof)),
            "{result:?}"
        );
        assert!(failure_reasons(&fx).is_empty());
        push_dpop(&fx, plain.basic(), body(&plain.id, &[]), &proof("p2")).unwrap();
    }

    #[test]
    fn a_fapi_client_must_send_redirect_uri_to_par() {
        let key = komainu_jose::SigningKey::generate_es256().unwrap();
        let fx = Fixture::new();
        let fapi = register_fapi2(&fx, &key);
        let auth = assertion_auth(Some(&fapi), assertion(&fx, &key, &fapi, "a1"));
        let mut without = body(&fapi, &[]);
        without.redirect_uri = None;
        let (code, description) =
            rejected(block_on(service(&fx).push(&ctx(), auth, without, None)));
        assert_eq!(code, AuthorizeErrorCode::InvalidRequest);
        assert_eq!(description, "redirect_uri is required for this client");
        assert_eq!(pushed_rows(&fx), 0);
    }

    #[test]
    fn a_client_without_attributes_may_omit_redirect_uri_with_one_registration() {
        let fx = Fixture::new();
        let plain = register(&fx, confidential(&ALL_GRANTS));
        let mut without = body(&plain.id, &[]);
        without.redirect_uri = None;
        push_with_auth(&fx, plain.basic(), without).unwrap();
    }

    #[test]
    fn a_private_key_jwt_client_without_attributes_may_omit_redirect_uri() {
        let key = komainu_jose::SigningKey::generate_es256().unwrap();
        let fx = Fixture::new();
        let id = register_private_key_jwt(&fx, jwks_keys(&[&key]));
        let auth = assertion_auth(Some(&id), assertion(&fx, &key, &id, "a1"));
        let mut without = body(&id, &[]);
        without.redirect_uri = None;
        push_with_auth(&fx, auth, without).unwrap();
    }

    // ---- authentication parameters (authentication.md) ----

    /// The requirements saved by `/authorize` with the `request_uri` of a pushed request.
    fn saved_requirements(
        fx: &Fixture,
        id: &ClientId,
        request_uri: &str,
    ) -> AuthenticationRequirements {
        let started = start(fx, by_uri(id, request_uri, &[])).unwrap();
        let rid = request_id(&started.outcome);
        let state = fx.env.store.state();
        state.authorization_requests[&rid]
            .authentication_requirements
            .clone()
    }

    fn pushed_requirements(extra: &[(&str, &str)]) -> AuthenticationRequirements {
        let (fx, client) = setup();
        let response = push_with_auth(&fx, client.basic(), body(&client.id, extra)).unwrap();
        saved_requirements(&fx, &client.id, &response.request_uri)
    }

    fn acrs(values: &[&str]) -> Vec<Acr> {
        values
            .iter()
            .map(|v| Acr::try_new((*v).to_owned()).unwrap())
            .collect()
    }

    #[test]
    fn authentication_parameters_are_parsed_into_the_request() {
        assert_eq!(
            pushed_requirements(&[]),
            AuthenticationRequirements::default()
        );

        for (raw, seconds) in [("0", 0), ("2147483647", 2_147_483_647), ("007", 7)] {
            let saved = pushed_requirements(&[("max_age", raw)]);
            assert_eq!(
                saved.max_age.map(|m| m.as_seconds()),
                Some(seconds),
                "{raw}"
            );
        }

        let ten = "a b c d e f g h i j";
        assert_eq!(
            pushed_requirements(&[("acr_values", ten)]).acr_values.len(),
            10
        );
        assert_eq!(
            pushed_requirements(&[("acr_values", "b a b")]).acr_values,
            acrs(&["b", "a"])
        );

        // `prompt=none` without a session stores no request; ending with `login_required`
        // shows that it was read.
        for raw in ["none", "none none"] {
            let (fx, client) = setup();
            let response =
                push_with_auth(&fx, client.basic(), body(&client.id, &[("prompt", raw)])).unwrap();
            let params = by_uri(&client.id, &response.request_uri, &[]);
            let error = start(&fx, params).unwrap_err();
            assert!(
                matches!(
                    error,
                    AuthorizeError::Redirect {
                        error: AuthorizeErrorCode::LoginRequired,
                        ..
                    }
                ),
                "{raw}: {error:?}"
            );
        }

        for (raw, expected) in [
            ("consent", vec![]),
            ("login", vec![Prompt::Login]),
            ("consent login login", vec![Prompt::Login]),
        ] {
            assert_eq!(
                pushed_requirements(&[("prompt", raw)]).prompt,
                expected,
                "{raw}"
            );
        }

        let longest = "é".repeat(255);
        let saved = pushed_requirements(&[("login_hint", &longest)]);
        assert_eq!(saved.login_hint.unwrap().as_str(), longest);
        for ignored in ["a".repeat(256), "a\nb".to_owned()] {
            let saved = pushed_requirements(&[("login_hint", &ignored)]);
            assert_eq!(saved.login_hint, None);
        }
    }

    #[test]
    fn malformed_authentication_parameters_are_invalid_request() {
        let (fx, client) = setup();
        let eleven = "a b c d e f g h i j k";
        let repeated_eleven = "a a a a a a a a a a a";
        for (name, raw) in [
            ("max_age", "2147483648"),
            ("max_age", "4294967296"),
            ("max_age", "+1"),
            ("max_age", "-1"),
            ("max_age", "1.5"),
            ("max_age", " 1"),
            ("acr_values", eleven),
            ("acr_values", repeated_eleven),
            ("acr_values", "a  b"),
            ("acr_values", " a"),
            ("acr_values", "a "),
            ("acr_values", "a\"b"),
            ("prompt", "none login"),
            ("prompt", "none consent"),
            ("prompt", "login  consent"),
            ("prompt", " login"),
            ("prompt", "login "),
        ] {
            let result = push_with_auth(&fx, client.basic(), body(&client.id, &[(name, raw)]));
            assert_eq!(
                rejected(result),
                (
                    AuthorizeErrorCode::InvalidRequest,
                    format!("{name} is invalid")
                ),
                "{name}={raw:?}"
            );
        }
        for name in ["nonce", "max_age", "acr_values", "prompt", "login_hint"] {
            let mut pairs = body(&client.id, &[]).to_pairs();
            pairs.extend([
                (name.to_owned(), "1".to_owned()),
                (name.to_owned(), "1".to_owned()),
            ]);
            let result = push_with_auth(&fx, client.basic(), AuthorizeParams::from_pairs(pairs));
            assert_eq!(
                rejected(result),
                (
                    AuthorizeErrorCode::InvalidRequest,
                    "a parameter appears more than once".to_owned()
                ),
                "{name}"
            );
        }
        assert_eq!(pushed_rows(&fx), 0);
    }

    #[test]
    fn authentication_parameters_of_a_body_and_of_a_request_object_are_kept() {
        let (fx, _fetcher) = assertion_fixture();
        let key = key_with_kid("k1");
        let id = jwks_client(&fx, &key);
        let mut claims = object(&fx, &id);
        for (name, value) in [
            ("nonce", json!("n-1")),
            ("max_age", json!(60)),
            ("acr_values", json!("a b")),
            ("prompt", json!("login")),
            ("login_hint", json!("alice")),
        ] {
            claims.custom.insert(name.to_owned(), value);
        }
        let jar = push_object(&fx, &id, &key, "a1", &sign_object(&claims, &key), &[]).unwrap();
        let auth = assertion_auth(Some(&id), assertion(&fx, &key, &id, "a2"));
        let plain = push_with_auth(
            &fx,
            auth,
            body(
                &id,
                &[
                    ("nonce", "n-1"),
                    ("max_age", "60"),
                    ("acr_values", "a b"),
                    ("prompt", "login"),
                    ("login_hint", "alice"),
                ],
            ),
        )
        .unwrap();

        // `nonce` stays in the pushed request only; the authorization request has no field yet.
        let rows = fx.env.store.state().pushed_authorization_requests;
        assert_eq!(rows.len(), 2);
        for row in rows.values() {
            assert!(
                row.parameters
                    .contains(&("nonce".to_owned(), "n-1".to_owned()))
            );
        }
        let expected = AuthenticationRequirements {
            max_age: Some(MaxAge::try_new(60).unwrap()),
            acr_values: acrs(&["a", "b"]),
            prompt: vec![Prompt::Login],
            login_hint: Some(LoginHint::try_new("alice".to_owned()).unwrap()),
        };
        for response in [jar, plain] {
            assert_eq!(
                saved_requirements(&fx, &id, &response.request_uri),
                expected
            );
        }
    }

    #[test]
    fn pushed_prompt_login_and_max_age_0_ask_a_signed_in_user_to_sign_in() {
        let (fx, _fetcher) = assertion_fixture();
        let key = key_with_kid("k1");
        let id = jwks_client(&fx, &key);
        create_user(&fx, "alice");
        // The client authenticates to push, so the session comes from another client.
        let other = register(&fx, confidential(&ALL_GRANTS));
        let session = session_for(&fx, &other.id);
        fx.env.clock.advance(Duration::seconds(1));

        let mut claims = object(&fx, &id);
        claims.custom.insert("max_age".to_owned(), json!(0));
        let jar = push_object(&fx, &id, &key, "a1", &sign_object(&claims, &key), &[]).unwrap();
        let auth = assertion_auth(Some(&id), assertion(&fx, &key, &id, "a2"));
        let plain = push_with_auth(&fx, auth, body(&id, &[("prompt", "login")])).unwrap();
        for response in [jar, plain] {
            let params = by_uri(&id, &response.request_uri, &[]);
            let started = start_with(&fx, params, Some(&session)).unwrap();
            assert!(
                matches!(started.outcome, AuthorizeOutcome::LoginRequired { .. }),
                "{:?}",
                started.outcome
            );
        }
    }

    #[test]
    fn prompt_login_survives_an_ignored_value_with_nul() {
        let (fx, _fetcher) = assertion_fixture();
        let key = key_with_kid("k1");
        let id = jwks_client(&fx, &key);
        let mut claims = object(&fx, &id);
        claims
            .custom
            .insert("prompt".to_owned(), json!("login x\0"));
        let jar = push_object(&fx, &id, &key, "a1", &sign_object(&claims, &key), &[]).unwrap();
        let auth = assertion_auth(Some(&id), assertion(&fx, &key, &id, "a2"));
        let plain = push_with_auth(&fx, auth, body(&id, &[("prompt", "login x\0")])).unwrap();
        for response in [jar, plain] {
            let saved = saved_requirements(&fx, &id, &response.request_uri);
            assert_eq!(saved.prompt, vec![Prompt::Login]);
        }
    }

    #[test]
    fn a_numeric_max_age_out_of_range_in_a_request_object_is_invalid_request() {
        let (fx, _fetcher) = assertion_fixture();
        let key = key_with_kid("k1");
        let id = jwks_client(&fx, &key);
        for (jti, value) in [("a1", json!(-1)), ("a2", json!(1.5))] {
            let mut claims = object(&fx, &id);
            claims.custom.insert("max_age".to_owned(), value);
            let result = push_object(&fx, &id, &key, jti, &sign_object(&claims, &key), &[]);
            assert_eq!(
                rejected(result),
                (
                    AuthorizeErrorCode::InvalidRequest,
                    "max_age is invalid".to_owned()
                )
            );
        }
    }

    #[test]
    fn authentication_parameters_are_checked_after_scope_and_before_resource() {
        let (fx, client) = setup();
        let check = |extra: &[(&str, &str)]| {
            rejected(push_with_auth(&fx, client.basic(), body(&client.id, extra)))
        };
        assert_eq!(
            check(&[("scope", "no-such-scope"), ("max_age", "-1")]).0,
            AuthorizeErrorCode::InvalidScope
        );
        assert_eq!(
            check(&[("max_age", "-1"), ("resource", "not a uri")]),
            (
                AuthorizeErrorCode::InvalidRequest,
                "max_age is invalid".to_owned()
            )
        );
    }

    // ---- request objects (RFC 9101) ----

    use komainu_domain::ClientKeys;
    use komainu_jose::jws::SignOptions;
    use komainu_jose::jwt::{self, Audience, Claims, RegisteredClaims};
    use komainu_jose::{Kid, SigningKey};
    use serde_json::{Map, Value};

    const OBJECT_TYP: &str = "oauth-authz-req+jwt";

    /// A request object under construction: every field satisfies the rules until a test
    /// changes one.
    struct Object {
        registered: RegisteredClaims,
        custom: Map<String, Value>,
        typ: Option<&'static str>,
    }

    fn object(fx: &Fixture, id: &ClientId) -> Object {
        let now = fx.env.clock.now();
        let Value::Object(custom) = json!({
            "client_id": id.as_inner(),
            "response_type": "code",
            "redirect_uri": REDIRECT,
            "scope": "write",
            "state": "xyz",
            "code_challenge": CODE_CHALLENGE,
            "code_challenge_method": "S256",
        }) else {
            unreachable!()
        };
        Object {
            registered: RegisteredClaims {
                iss: Some(id.as_inner().to_owned()),
                aud: Some(Audience::One(ISSUER.to_owned())),
                nbf: Some(now),
                exp: Some(now + Duration::seconds(300)),
                ..RegisteredClaims::default()
            },
            custom,
            typ: Some(OBJECT_TYP),
        }
    }

    fn sign_object(object: &Object, key: &SigningKey) -> String {
        let mut options = SignOptions::new();
        if let Some(typ) = object.typ {
            options = options.typ(typ);
        }
        jwt::encode(
            &Claims {
                registered: object.registered.clone(),
                custom: object.custom.clone(),
            },
            key,
            &options,
        )
        .unwrap()
    }

    fn jwks_client(fx: &Fixture, key: &SigningKey) -> ClientId {
        let input = {
            let mut v = private_key_jwt(jwks_keys(&[key]));
            v.access_token.audiences = vec![
                ResourceUri::try_new("https://a.example").unwrap(),
                ResourceUri::try_new("https://b.example").unwrap(),
            ];
            v
        };
        block_on(fx.admin.register_client(&ctx(), input))
            .unwrap()
            .client
            .id
    }

    /// Pushes `request` with a fresh client assertion (`jti` must be unique per client).
    fn push_object(
        fx: &Fixture,
        id: &ClientId,
        auth_key: &SigningKey,
        jti: &str,
        request: &str,
        extra: &[(&str, &str)],
    ) -> Result<PushedAuthorizationResponse, PushedAuthorizationError> {
        let auth = assertion_auth(Some(id), assertion(fx, auth_key, id, jti));
        let mut pairs = vec![("request", request)];
        pairs.extend_from_slice(extra);
        let mut input = AuthorizeParams::from_pairs(
            pairs.into_iter().map(|(k, v)| (k.to_owned(), v.to_owned())),
        );
        input.client_id = None;
        block_on(service(fx).push(&ctx(), auth, input, None))
    }

    fn stored_parameters(fx: &Fixture) -> Vec<(String, String)> {
        let state = fx.env.store.state();
        state
            .pushed_authorization_requests
            .values()
            .next()
            .unwrap()
            .parameters
            .clone()
    }

    #[test]
    fn a_signed_request_object_alone_is_pushed_and_used_by_authorize() {
        let (fx, _fetcher) = assertion_fixture();
        let key = key_with_kid("k1");
        let id = jwks_client(&fx, &key);
        create_user(&fx, "alice");
        let mut object = object(&fx, &id);
        object
            .custom
            .insert("resource".into(), json!(["https://b.example"]));
        let response = push_object(&fx, &id, &key, "a1", &sign_object(&object, &key), &[]).unwrap();
        assert_eq!(pushed_rows(&fx), 1);
        let events = fx.env.store.audit_events();
        let event = events
            .iter()
            .find(|e| e.kind == AuditKind::AuthorizationRequestPushed)
            .unwrap();
        assert_eq!(
            event.details.get("request_object").map(String::as_str),
            Some("signed")
        );

        // `/authorize` runs on the claims: the session, the consent and the code.
        let started = start(&fx, by_uri(&id, &response.request_uri, &[])).unwrap();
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
        assert!(location.starts_with(REDIRECT), "{location}");
        let code = query_param(&location, "code").unwrap();
        let token = exchange(
            &fx,
            assertion_auth(Some(&id), assertion(&fx, &key, &id, "a2")),
            unissued_code_request(&code),
        )
        .unwrap();
        assert_eq!(token.scope, scopes("write"));
        assert_eq!(
            token.audiences,
            [ResourceUri::try_new("https://b.example").unwrap()]
        );
    }

    #[test]
    fn a_request_uri_pushed_with_request_passes_when_the_attribute_is_set() {
        let (fx, _fetcher) = assertion_fixture();
        let key = key_with_kid("k1");
        let input = {
            let mut v = private_key_jwt(jwks_keys(&[&key]));
            v.authorization.require_signed_request_object = true;
            v.authorization.response_modes = None;
            v.authorization.signed_response_alg = komainu_domain::SigningAlgorithm::Es256;
            v
        };
        let id = block_on(fx.admin.register_client(&ctx(), input))
            .unwrap()
            .client
            .id;
        create_user(&fx, "alice");
        let response = push_object(
            &fx,
            &id,
            &key,
            "a1",
            &sign_object(&object(&fx, &id), &key),
            &[],
        )
        .unwrap();
        let started = start(&fx, by_uri(&id, &response.request_uri, &[])).unwrap();
        assert!(matches!(
            started.outcome,
            AuthorizeOutcome::LoginRequired { .. }
        ));
    }

    #[test]
    fn the_dpop_jkt_claim_binds_the_issued_code() {
        let (fx, _fetcher) = assertion_fixture();
        let key = key_with_kid("k1");
        let id = jwks_client(&fx, &key);
        create_user(&fx, "alice");
        let dpop = DpopKey::new();
        let mut object = object(&fx, &id);
        object.custom.insert("dpop_jkt".into(), json!(dpop.jkt));
        object
            .custom
            .insert("resource".into(), json!("https://b.example"));
        let response = push_object(&fx, &id, &key, "a1", &sign_object(&object, &key), &[]).unwrap();
        let started = start(&fx, by_uri(&id, &response.request_uri, &[])).unwrap();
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
        let code = query_param(&location, "code").unwrap();
        let at = now(&fx);
        let other = DpopKey::new();
        // No proof, and a proof of another key, are refused.
        let no_proof = exchange(
            &fx,
            assertion_auth(Some(&id), assertion(&fx, &key, &id, "x1")),
            unissued_code_request(&code),
        );
        assert!(
            matches!(no_proof, Err(komainu_application::TokenError::InvalidGrant)),
            "{no_proof:?}"
        );
        let wrong = exchange(
            &fx,
            assertion_auth(Some(&id), assertion(&fx, &key, &id, "x2")),
            with_dpop(unissued_code_request(&code), other.proof("d1", at, None)),
        );
        assert!(
            matches!(wrong, Err(komainu_application::TokenError::InvalidGrant)),
            "{wrong:?}"
        );
        // The key of the claim is accepted.
        let issued = exchange(
            &fx,
            assertion_auth(Some(&id), assertion(&fx, &key, &id, "x3")),
            with_dpop(unissued_code_request(&code), dpop.proof("d2", at, None)),
        )
        .unwrap();
        assert_eq!(issued.scope, scopes("write"));
    }

    #[test]
    fn the_claims_replace_every_body_parameter() {
        let (fx, _fetcher) = assertion_fixture();
        let key = key_with_kid("k1");
        let id = jwks_client(&fx, &key);
        let mut object = object(&fx, &id);
        let dpop = DpopKey::new();
        object.custom.insert("dpop_jkt".into(), json!(dpop.jkt));
        let other = DpopKey::new();
        let proof = dpop.proof_for("POST", &format!("{ISSUER}/par"), "p1", now(&fx), None);
        let auth = assertion_auth(Some(&id), assertion(&fx, &key, &id, "a1"));
        let mut input = AuthorizeParams::from_pairs(
            [
                ("request", sign_object(&object, &key)),
                ("scope", "read".to_owned()),
                ("dpop_jkt", other.jkt.clone()),
            ]
            .map(|(k, v)| (k.to_owned(), v)),
        );
        input.client_id = None;
        block_on(service(&fx).push(&ctx(), auth, input, Some(&proof))).unwrap();
        let stored = stored_parameters(&fx);
        let get = |name: &str| {
            stored
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(get("scope"), Some("write"));
        // The key of the proof, not the body's `dpop_jkt`, and no `invalid_dpop_proof`.
        assert_eq!(get("dpop_jkt"), Some(dpop.jkt.as_str()));
    }

    #[test]
    fn typ_and_audience_forms_are_accepted() {
        let (fx, _fetcher) = assertion_fixture();
        let key = key_with_kid("k1");
        let id = jwks_client(&fx, &key);
        for (i, typ) in [
            None,
            Some("oauth-authz-req+jwt"),
            Some("application/oauth-authz-req+jwt"),
        ]
        .into_iter()
        .enumerate()
        {
            let mut object = object(&fx, &id);
            object.typ = typ;
            let jti = format!("t{i}");
            push_object(&fx, &id, &key, &jti, &sign_object(&object, &key), &[]).unwrap();
        }
        let mut object = object(&fx, &id);
        object.registered.aud = Some(Audience::Many(vec![
            ISSUER.to_owned(),
            "https://other.example".to_owned(),
        ]));
        push_object(&fx, &id, &key, "aud", &sign_object(&object, &key), &[]).unwrap();
        assert_eq!(pushed_rows(&fx), 4);
    }

    #[test]
    fn each_failed_row_is_invalid_request_object_and_stores_nothing() {
        use base64::Engine;
        let (fx, _fetcher) = assertion_fixture();
        let key = key_with_kid("k1");
        let id = jwks_client(&fx, &key);
        let now = fx.env.clock.now();
        let secs = Duration::seconds;
        type Change = Box<dyn Fn(&mut Object)>;
        let cases: Vec<(&str, Change, &str)> = vec![
            (
                "typ",
                Box::new(|o| o.typ = Some("JWT")),
                "request object typ is not allowed",
            ),
            (
                "iss missing",
                Box::new(|o| o.registered.iss = None),
                "request object iss must be the client_id",
            ),
            (
                "iss other",
                Box::new(|o| o.registered.iss = Some("other".into())),
                "request object iss must be the client_id",
            ),
            (
                "aud missing",
                Box::new(|o| o.registered.aud = None),
                "request object aud must be the issuer",
            ),
            (
                "aud other",
                Box::new(|o| o.registered.aud = Some(Audience::One("https://x".into()))),
                "request object aud must be the issuer",
            ),
            (
                "exp missing",
                Box::new(|o| o.registered.exp = None),
                "request object is expired",
            ),
            (
                "expired",
                Box::new(move |o| o.registered.exp = Some(now - secs(60))),
                "request object is expired",
            ),
            (
                "nbf in the future",
                Box::new(move |o| o.registered.nbf = Some(now + secs(61))),
                "request object is not yet valid",
            ),
            (
                "iat in the future",
                Box::new(move |o| o.registered.iat = Some(now + secs(61))),
                "request object is not yet valid",
            ),
            (
                "nbf missing",
                Box::new(|o| o.registered.nbf = None),
                "request object nbf is missing",
            ),
            (
                "nbf too old",
                Box::new(move |o| {
                    o.registered.nbf = Some(now - secs(3601));
                    o.registered.exp = Some(now);
                }),
                "request object nbf is too old",
            ),
            (
                "lifetime",
                Box::new(move |o| o.registered.exp = Some(now + secs(3601))),
                "request object lifetime is too long",
            ),
            (
                "client_id missing",
                Box::new(|o| {
                    o.custom.remove("client_id");
                }),
                "request object client_id does not match the client",
            ),
            (
                "client_id other",
                Box::new(|o| {
                    o.custom.insert("client_id".into(), json!("other"));
                }),
                "request object client_id does not match the client",
            ),
            (
                "request claim",
                Box::new(|o| {
                    o.custom.insert("request".into(), json!("x"));
                }),
                "request object must not contain request or request_uri",
            ),
            (
                "request_uri claim",
                Box::new(|o| {
                    o.custom.insert("request_uri".into(), json!("x"));
                }),
                "request object must not contain request or request_uri",
            ),
            (
                "claim type",
                Box::new(|o| {
                    o.custom.insert("scope".into(), json!(["a"]));
                }),
                "request object claim has the wrong type",
            ),
            (
                "response_mode type",
                Box::new(|o| {
                    o.custom.insert("response_mode".into(), json!(1));
                }),
                "request object claim has the wrong type",
            ),
        ];
        for (i, (name, change, description)) in cases.iter().enumerate() {
            let mut object = object(&fx, &id);
            change(&mut object);
            let jti = format!("r{i}");
            let result = push_object(&fx, &id, &key, &jti, &sign_object(&object, &key), &[]);
            let (code, got) = rejected(result);
            assert_eq!(code, AuthorizeErrorCode::InvalidRequestObject, "{name}");
            assert_eq!(&got, description, "{name}");
        }
        // The shape, the signature and `alg`.
        let enc = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
        let none = format!("{}.{}.c2ln", enc(r#"{"alg":"none"}"#), enc("{}"));
        let other = key_with_kid("k1");
        let wrong_signature = sign_object(&object(&fx, &id), &other);
        let unknown_kid = sign_object(&object(&fx, &id), &key_with_kid("k2"));
        let shapes = [
            (
                "jwe",
                "a.b.c.d.e".to_owned(),
                "encrypted request objects are not supported",
            ),
            (
                "garbage",
                "garbage".to_owned(),
                "request object is malformed",
            ),
            ("none", none, "request object alg is not allowed"),
            (
                "signature",
                wrong_signature,
                "request object signature is invalid",
            ),
            ("kid", unknown_kid, "request object signature is invalid"),
        ];
        for (i, (name, token, description)) in shapes.iter().enumerate() {
            let jti = format!("s{i}");
            let (code, got) = rejected(push_object(&fx, &id, &key, &jti, token, &[]));
            assert_eq!(code, AuthorizeErrorCode::InvalidRequestObject, "{name}");
            assert_eq!(&got, description, "{name}");
        }
        assert_eq!(pushed_rows(&fx), 0);
        assert_eq!(pushed_audits(&fx), 0);
    }

    #[test]
    fn response_mode_is_pushed_and_used_by_authorize() {
        let fx = Fixture::with_env(signing_env(
            config(),
            &[komainu_domain::SigningAlgorithm::Es256],
        ));
        let mut input = confidential(&ALL_GRANTS);
        input.skip_consent = true;
        let client = register(&fx, input);
        create_user(&fx, "alice");
        let response = push_with_auth(
            &fx,
            client.basic(),
            body(&client.id, &[("response_mode", "jwt")]),
        )
        .unwrap();
        let started = start(&fx, by_uri(&client.id, &response.request_uri, &[])).unwrap();
        let rid = request_id(&started.outcome);
        let session = block_on(fx.authz.login(
            &ctx(),
            rid,
            &started.csrf_token.unwrap(),
            credentials("alice", PASSWORD),
        ))
        .unwrap()
        .session_token;
        let outcome = block_on(fx.authz.resume(&ctx(), rid, Some(&session))).unwrap();
        let AuthorizeOutcome::Redirect { location } = outcome else {
            panic!("{outcome:?}");
        };
        assert!(
            location.starts_with(&format!("{REDIRECT}?response=")) && !location.contains('&'),
            "{location}"
        );
    }

    #[test]
    fn an_unsupported_response_mode_is_refused_at_par() {
        let (fx, client) = setup();
        let (code, description) = rejected(push_with_auth(
            &fx,
            client.basic(),
            body(&client.id, &[("response_mode", "fragment")]),
        ));
        assert_eq!(code, AuthorizeErrorCode::InvalidRequest);
        assert_eq!(description, "response_mode is not supported");
        assert_eq!(pushed_rows(&fx), 0);
    }

    #[test]
    fn the_response_mode_claim_of_a_request_object_is_checked() {
        let (fx, _fetcher) = assertion_fixture();
        let key = key_with_kid("k1");
        let id = jwks_client(&fx, &key);
        for (i, (mode, description)) in [
            ("fragment", "response_mode is not supported"),
            ("jwt", "response_mode jwt is not available"),
        ]
        .into_iter()
        .enumerate()
        {
            let mut object = object(&fx, &id);
            object.custom.insert("response_mode".into(), json!(mode));
            let jti = format!("m{i}");
            let result = push_object(&fx, &id, &key, &jti, &sign_object(&object, &key), &[]);
            let (code, got) = rejected(result);
            assert_eq!(code, AuthorizeErrorCode::InvalidRequest, "{mode}");
            assert_eq!(got, description, "{mode}");
        }
    }

    #[test]
    fn the_time_boundaries_are_inclusive() {
        let (fx, _fetcher) = assertion_fixture();
        let key = key_with_kid("k1");
        let id = jwks_client(&fx, &key);
        let now = fx.env.clock.now();
        let cases: [(i64, i64); 3] = [(-3600, 0), (60, 360), (0, 3600)];
        for (i, (nbf, exp)) in cases.into_iter().enumerate() {
            let mut object = object(&fx, &id);
            object.registered.nbf = Some(now + Duration::seconds(nbf));
            object.registered.exp = Some(now + Duration::seconds(exp));
            let jti = format!("b{i}");
            push_object(&fx, &id, &key, &jti, &sign_object(&object, &key), &[]).unwrap();
        }
    }

    #[test]
    fn a_client_without_keys_cannot_use_request_objects() {
        let (fx, _fetcher) = assertion_fixture();
        let client = register(&fx, confidential(&ALL_GRANTS));
        let key = key_with_kid("k1");
        let token = sign_object(&object(&fx, &client.id), &key);
        let (code, description) = rejected(push_with_auth(
            &fx,
            client.basic(),
            body(&client.id, &[("request", &token)]),
        ));
        assert_eq!(code, AuthorizeErrorCode::InvalidRequestObject);
        assert_eq!(
            description,
            "the client has no usable keys for request objects"
        );
        assert_eq!(pushed_rows(&fx), 0);
    }

    #[test]
    fn a_failed_refetch_of_the_jwks_uri_means_no_usable_keys() {
        let (fx, fetcher) = assertion_fixture();
        let old = key_with_kid("old");
        let new = key_with_kid("new");
        let uri = jwks_uri();
        fetcher.set(&uri, Ok(jwks_json(&[&old])));
        let id = block_on(
            fx.admin
                .register_client(&ctx(), private_key_jwt(ClientKeys::JwksUri(uri.clone()))),
        )
        .unwrap()
        .client
        .id;
        // Fills the cache; the unknown `kid` later makes the server refetch, which fails.
        push_object(
            &fx,
            &id,
            &old,
            "a1",
            &sign_object(&object(&fx, &id), &old),
            &[],
        )
        .unwrap();
        fx.env.clock.advance(Duration::seconds(61));
        fetcher.set(&uri, Err(komainu_application::JwksFetchError::Timeout));
        let token = sign_object(&object(&fx, &id), &new);
        let (code, description) = rejected(push_object(&fx, &id, &old, "a2", &token, &[]));
        assert_eq!(code, AuthorizeErrorCode::InvalidRequestObject);
        assert_eq!(
            description,
            "the client has no usable keys for request objects"
        );
        assert_eq!(fetcher.calls(&uri), 2);
        assert_eq!(pushed_rows(&fx), 1);
    }

    #[test]
    fn fapi2_clients_take_es256_only_and_no_key_is_fetched() {
        let (fx, fetcher) = assertion_fixture();
        let rsa = komainu_jose::SigningKey::generate_rsa(komainu_jose::RsaKeySize::Bits2048)
            .unwrap()
            .with_kid(Kid::try_new("rsa".to_owned()).unwrap());
        let es = key_with_kid("es");
        // RS256 is fine for a client without a profile.
        let plain = block_on(
            fx.admin
                .register_client(&ctx(), private_key_jwt(jwks_keys(&[&es, &rsa]))),
        )
        .unwrap()
        .client
        .id;
        let token = sign_object(&object(&fx, &plain), &rsa);
        push_object(&fx, &plain, &es, "p1", &token, &[]).unwrap();

        // A `fapi2` client with a `jwks_uri`: refused by `alg` before any fetch.
        let uri = jwks_uri();
        fetcher.set(&uri, Ok(jwks_json(&[&es])));
        let input = {
            let mut v = private_key_jwt(ClientKeys::JwksUri(uri.clone()));
            v.access_token.dpop_bound = true;
            v.access_token.signing_alg = komainu_domain::SigningAlgorithm::Es256;
            v.introspection.signed_response_alg = komainu_domain::SigningAlgorithm::Es256;
            v.authorization.require_pushed_requests = true;
            v.security_profile = Some(komainu_domain::SecurityProfile::Fapi2);
            v
        };
        let fapi = block_on(fx.admin.register_client(&ctx(), input))
            .unwrap()
            .client
            .id;
        let token = sign_object(&object(&fx, &fapi), &rsa);
        let before = fetcher.calls(&uri);
        let auth = assertion_auth(Some(&fapi), assertion(&fx, &es, &fapi, "f1"));
        let mut input = AuthorizeParams::from_pairs([("request".to_owned(), token)]);
        input.client_id = None;
        // The client assertion itself reads the keys once.
        let result = block_on(service(&fx).push(&ctx(), auth, input, None));
        let (code, description) = rejected(result);
        assert_eq!(code, AuthorizeErrorCode::InvalidRequestObject);
        assert_eq!(description, "request object alg is not allowed");
        assert_eq!(fetcher.calls(&uri), before + 1);
    }

    #[test]
    fn a_repeated_request_parameter_is_invalid_request() {
        let (fx, _fetcher) = assertion_fixture();
        let key = key_with_kid("k1");
        let id = jwks_client(&fx, &key);
        let token = sign_object(&object(&fx, &id), &key);
        let auth = assertion_auth(Some(&id), assertion(&fx, &key, &id, "a1"));
        let mut input = AuthorizeParams::from_pairs([
            ("request".to_owned(), token.clone()),
            ("request".to_owned(), token),
        ]);
        input.client_id = None;
        let (code, description) = rejected(block_on(service(&fx).push(&ctx(), auth, input, None)));
        assert_eq!(code, AuthorizeErrorCode::InvalidRequest);
        assert_eq!(description, "a parameter appears more than once");
    }

    #[test]
    fn a_signed_request_object_can_be_required() {
        let (fx, _fetcher) = assertion_fixture();
        let key = key_with_kid("k1");
        // The client's own attribute.
        let input = {
            let mut v = private_key_jwt(jwks_keys(&[&key]));
            v.authorization.require_signed_request_object = true;
            v.authorization.response_modes = None;
            v.authorization.signed_response_alg = komainu_domain::SigningAlgorithm::Es256;
            v
        };
        let required = block_on(fx.admin.register_client(&ctx(), input))
            .unwrap()
            .client
            .id;
        let auth = assertion_auth(Some(&required), assertion(&fx, &key, &required, "a1"));
        let (code, description) = rejected(push_with_auth(&fx, auth, body(&required, &[])));
        assert_eq!(code, AuthorizeErrorCode::InvalidRequest);
        assert_eq!(description, "signed request object is required");
        // The server setting, for a client without the attribute.
        let mut config = config();
        config.issuer = ISSUER.to_owned();
        let fx = Fixture::with_config(config.with_require_signed_request_object(true));
        let client = register(&fx, confidential(&ALL_GRANTS));
        let (code, description) =
            rejected(push_with_auth(&fx, client.basic(), body(&client.id, &[])));
        assert_eq!(code, AuthorizeErrorCode::InvalidRequest);
        assert_eq!(description, "signed request object is required");
        assert_eq!(pushed_rows(&fx), 0);
    }

    #[test]
    fn an_unknown_kid_of_a_jwks_uri_client_is_refetched_once() {
        let (fx, fetcher) = assertion_fixture();
        let old = key_with_kid("old");
        let new = key_with_kid("new");
        let uri = jwks_uri();
        fetcher.set(&uri, Ok(jwks_json(&[&old])));
        let id = block_on(
            fx.admin
                .register_client(&ctx(), private_key_jwt(ClientKeys::JwksUri(uri.clone()))),
        )
        .unwrap()
        .client
        .id;
        // Fills the cache.
        push_object(
            &fx,
            &id,
            &old,
            "a1",
            &sign_object(&object(&fx, &id), &old),
            &[],
        )
        .unwrap();
        assert_eq!(fetcher.calls(&uri), 1);
        fetcher.set(&uri, Ok(jwks_json(&[&old, &new])));
        let token = sign_object(&object(&fx, &id), &new);
        // Too soon to refetch: the key is unknown.
        let (_, description) = rejected(push_object(&fx, &id, &old, "a2", &token, &[]));
        assert_eq!(description, "request object signature is invalid");
        assert_eq!(fetcher.calls(&uri), 1);
        // After the minimum interval (and inside the cache's lifetime) it is fetched once.
        fx.env.clock.advance(Duration::seconds(61));
        let token = sign_object(&object(&fx, &id), &new);
        push_object(&fx, &id, &old, "a3", &token, &[]).unwrap();
        assert_eq!(fetcher.calls(&uri), 2);
    }
}
