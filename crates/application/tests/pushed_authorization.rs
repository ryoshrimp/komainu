//! `/authorize` with `request_uri` (RFC 9126) and the PAR requirement. The pushed requests are
//! inserted directly: `/par` itself is not part of this change.
mod common;

use common::*;
use komainu_application::{
    AuthorizeError, AuthorizeOutcome, AuthorizeParams, ClientAuthentication, Clock,
    NonRedirectableError, UnitOfWorkFactory,
};
use komainu_domain::{
    Client, ClientId, NewPushedAuthorizationRequest, OpaqueToken, PushedAuthorizationRequest,
    ResourceUri, Secret,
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
        },
        fx.env.clock.now(),
        ttl,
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

fn assert_invalid_request_uri(result: Result<komainu_application::StartResult, AuthorizeError>) {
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
    input.access_token_audiences = vec![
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
    let location = block_on(
        fx.authz
            .decide(&ctx(), rid, &csrf, Some(&logged.session_token), true),
    )
    .unwrap();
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

#[test]
fn request_uri_is_single_use() {
    let (fx, client) = setup();
    let uri = push(&fx, &client.id, &[]);
    assert!(start(&fx, by_uri(&client.id, &uri, &[])).is_ok());
    assert_invalid_request_uri(start(&fx, by_uri(&client.id, &uri, &[])));
}

#[test]
fn request_uri_is_consumed_even_when_the_request_fails() {
    let (fx, client) = setup();
    let uri = push(&fx, &client.id, &[("scope", "no-such-scope")]);
    let first = start(&fx, by_uri(&client.id, &uri, &[])).unwrap();
    // Without a session the scope error is deferred until after login.
    assert!(
        matches!(first.outcome, AuthorizeOutcome::LoginRequired { .. }),
        "{:?}",
        first.outcome
    );
    assert_invalid_request_uri(start(&fx, by_uri(&client.id, &uri, &[])));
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
    // The row is gone: the owner cannot use it either.
    assert_invalid_request_uri(start(&fx, by_uri(&client.id, &uri, &[])));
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
    block_on(async {
        let mut uow = fx.env.store.begin().await.unwrap();
        let mut record = uow
            .clients()
            .find(client)
            .await
            .unwrap()
            .unwrap()
            .to_record();
        record.require_pushed_authorization_requests = true;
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
