//! Acceptance tests of `authorization_details` in the authorization request (RFC 9396;
//! design F-1 to F-4, F-8, F-14, N-2).
mod common;

use std::sync::Arc;

use common::*;
use komainu_application::{
    AuthorizationDetailContext, AuthorizationDetailRejection, AuthorizationDetailTypeDefinition,
    AuthorizationDetailsPolicy, AuthorizationService, AuthorizeError, AuthorizeOutcome,
    StartResult,
};
use komainu_domain::{
    AuthorizationDetail, AuthorizationDetailType, ClientId, ClientUpdate, ResourceUri,
};

const RES_A: &str = "https://a.example";
const RES_B: &str = "https://b.example";
const DETAILS: &str = r#"[{"type":"payment","actions":["initiate"],"locations":["https://a.example"],"amount":{"value":"10","currency":"EUR"}},{"type":"payment","actions":["status"]}]"#;

fn detail_type(t: &str) -> AuthorizationDetailType {
    AuthorizationDetailType::try_new(t).unwrap()
}

fn definition(t: &str, description: &str) -> AuthorizationDetailTypeDefinition {
    AuthorizationDetailTypeDefinition {
        detail_type: detail_type(t),
        description: description.to_owned(),
    }
}

/// A server that supports `payment` and `account`; the client may use `allowed` and the
/// resources `[A, B]`.
fn setup_with(allowed: &[&str], skip_consent: bool) -> (Fixture, ClientId) {
    let config = config().with_authorization_details_types(vec![
        definition("payment", "Make a payment"),
        definition("account", "Read the account"),
    ]);
    let fx = Fixture::with_config(config);
    let mut input = confidential(&ALL_GRANTS);
    input.skip_consent = skip_consent;
    input.access_token_audiences = vec![
        ResourceUri::try_new(RES_A).unwrap(),
        ResourceUri::try_new(RES_B).unwrap(),
    ];
    let client = register(&fx, input).id;
    block_on(fx.admin.update_client(
        &ctx(),
        &client,
        ClientUpdate {
            authorization_details_types: Some(allowed.iter().map(|t| detail_type(t)).collect()),
            ..ClientUpdate::default()
        },
    ))
    .unwrap();
    create_user(&fx, "alice");
    (fx, client)
}

fn setup() -> (Fixture, ClientId) {
    setup_with(&["payment"], false)
}

fn with_details(
    client: &ClientId,
    details: &str,
    extra: &[(&str, &str)],
) -> komainu_application::AuthorizeParams {
    let mut pairs = vec![("scope", "read"), ("authorization_details", details)];
    pairs.extend_from_slice(extra);
    params(client, &pairs)
}

fn session(fx: &Fixture, client: &ClientId) -> StartResult {
    // A login through a deferred error gives a session without storing a request.
    let s = block_on(
        fx.authz
            .start(&ctx(), params(client, &[("scope", "no-such-scope")]), None),
    )
    .unwrap();
    let logged = block_on(fx.authz.login(
        &ctx(),
        request_id(&s.outcome),
        &s.csrf_token.unwrap(),
        credentials("alice", PASSWORD),
    ))
    .unwrap();
    StartResult {
        outcome: AuthorizeOutcome::LoginRequired {
            request_id: request_id(&s.outcome),
        },
        csrf_token: Some(logged.session_token),
    }
}

fn start_signed_in(
    fx: &Fixture,
    client: &ClientId,
    p: komainu_application::AuthorizeParams,
) -> Result<StartResult, AuthorizeError> {
    let token = session(fx, client).csrf_token.unwrap();
    block_on(fx.authz.start(&ctx(), p, Some(&token)))
}

fn redirect_error(r: Result<StartResult, AuthorizeError>) -> (String, String) {
    match r {
        Err(AuthorizeError::Redirect { location, .. }) => (
            query_param(&location, "error").unwrap(),
            query_param(&location, "error_description").unwrap_or_default(),
        ),
        other => panic!("expected redirect error, got {other:?}"),
    }
}

#[test]
fn consent_then_code_keeps_the_elements_in_order() {
    let (fx, client) = setup();
    let code = obtain_code_with(&fx, "alice", with_details(&client, DETAILS, &[]));
    let state = fx.env.store.state();
    assert_eq!(state.authorization_codes.len(), 1);
    let record = state.authorization_codes.values().next().unwrap();
    assert_eq!(
        record.authorization_details.to_json(),
        serde_json::from_str::<serde_json::Value>(DETAILS).unwrap()
    );
    // The `locations` are target resources of the code, after `resource` (here: the allow list).
    assert_eq!(
        record
            .resources
            .iter()
            .map(|r| r.as_str())
            .collect::<Vec<_>>(),
        vec![RES_A, RES_B]
    );
    assert!(!code.is_empty());
}

#[test]
fn locations_are_added_to_the_target_resources() {
    let (fx, client) = setup();
    let s = start_signed_in(
        &fx,
        &client,
        with_details(&client, DETAILS, &[("resource", RES_B)]),
    )
    .unwrap();
    let AuthorizeOutcome::ConsentRequired { prompt, .. } = s.outcome else {
        panic!("consent expected");
    };
    assert_eq!(prompt.resources, vec![RES_B, RES_A]);
    let stored = fx.env.store.state();
    let request = stored.authorization_requests.values().next().unwrap();
    // The stored `resources` are the `resource` parameter only.
    assert_eq!(request.resources.len(), 1);
}

#[test]
fn consent_screen_lists_type_description_and_json() {
    let (fx, client) = setup();
    let s = start_signed_in(&fx, &client, with_details(&client, DETAILS, &[])).unwrap();
    let AuthorizeOutcome::ConsentRequired { prompt, .. } = s.outcome else {
        panic!("consent expected");
    };
    assert_eq!(prompt.authorization_details.len(), 2);
    let first = &prompt.authorization_details[0];
    assert_eq!(first.detail_type, "payment");
    assert_eq!(first.description.as_deref(), Some("Make a payment"));
    let json: serde_json::Value = serde_json::from_str(&first.json).unwrap();
    assert_eq!(json["amount"]["currency"], "EUR");
    assert!(first.json.contains('\n'), "pretty printed");
}

#[test]
fn invalid_values_are_rejected_with_fixed_descriptions() {
    let too_many = format!("[{}]", [r#"{"type":"payment"}"#; 11].join(","));
    let too_large = format!(r#"[{{"type":"payment","x":"{}"}}]"#, "a".repeat(2048));
    let cases: Vec<(String, &str)> = vec![
        (
            "not json".into(),
            "authorization_details must be a JSON array of objects",
        ),
        (
            r#"{"type":"payment"}"#.into(),
            "authorization_details must be a JSON array of objects",
        ),
        (
            "[1]".into(),
            "authorization_details must be a JSON array of objects",
        ),
        ("[]".into(), "authorization_details must not be empty"),
        (too_many, "authorization_details has too many elements"),
        (too_large, "authorization_details is too large"),
        (
            r#"[{"actions":["a"]}]"#.into(),
            "an authorization details object has no type",
        ),
        (
            r#"[{"type":"payment","actions":"read"}]"#.into(),
            "an authorization details object has a malformed common field",
        ),
        (
            r#"[{"type":"nope"}]"#.into(),
            "an authorization details type is not supported",
        ),
        (
            r#"[{"type":"account"}]"#.into(),
            "an authorization details type is not allowed for this client",
        ),
        (
            r#"[{"type":"payment","locations":["https://c.example"]}]"#.into(),
            "a location is not allowed for this client",
        ),
    ];
    for (details, description) in cases {
        let (fx, client) = setup();
        let (error, got) = redirect_error(start_signed_in(
            &fx,
            &client,
            with_details(&client, &details, &[]),
        ));
        assert_eq!(error, "invalid_authorization_details", "{details}");
        assert_eq!(got, description.replace(' ', "+"), "{details}");
    }
}

#[test]
fn a_client_without_types_cannot_use_authorization_details() {
    let (fx, client) = setup_with(&[], false);
    let (error, got) = redirect_error(start_signed_in(
        &fx,
        &client,
        with_details(&client, r#"[{"type":"payment"}]"#, &[]),
    ));
    assert_eq!(error, "invalid_authorization_details");
    assert_eq!(
        got,
        "an+authorization+details+type+is+not+allowed+for+this+client"
    );
}

#[test]
fn repeated_parameter_is_invalid_request() {
    let (fx, client) = setup();
    let mut p = with_details(&client, r#"[{"type":"payment"}]"#, &[]);
    p.duplicated.push("authorization_details");
    let (error, _) = redirect_error(start_signed_in(&fx, &client, p));
    assert_eq!(error, "invalid_request");
}

#[test]
fn an_unverified_client_gets_the_error_after_login() {
    let (fx, _) = setup();
    let id = insert_dynamic_client(&fx, "dyn-client", "https://app.example/cb");
    // Without a session the error is deferred.
    let s = block_on(fx.authz.start(
        &ctx(),
        with_details(&id, r#"[{"type":"payment"}]"#, &[]),
        None,
    ))
    .unwrap();
    assert!(matches!(s.outcome, AuthorizeOutcome::LoginRequired { .. }));
    assert_eq!(fx.env.store.state().deferred_authorization_errors.len(), 1);
    let record = fx
        .env
        .store
        .state()
        .deferred_authorization_errors
        .values()
        .next()
        .unwrap()
        .clone();
    assert_eq!(record.error, "invalid_authorization_details");
}

#[test]
fn remembered_consent_does_not_skip_the_screen_with_details() {
    let (fx, client) = setup();
    obtain_code(&fx, &client, "alice", &[("scope", "read")]);
    let token = session(&fx, &client).csrf_token.unwrap();
    let plain = block_on(fx.authz.start(
        &ctx(),
        params(&client, &[("scope", "read")]),
        Some(&token),
    ))
    .unwrap();
    assert!(matches!(plain.outcome, AuthorizeOutcome::Redirect { .. }));
    let with = block_on(fx.authz.start(
        &ctx(),
        with_details(&client, r#"[{"type":"payment"}]"#, &[]),
        Some(&token),
    ))
    .unwrap();
    assert!(matches!(
        with.outcome,
        AuthorizeOutcome::ConsentRequired { .. }
    ));
}

#[test]
fn skip_consent_client_issues_the_code_with_details() {
    let (fx, client) = setup_with(&["payment"], true);
    let token = session(&fx, &client).csrf_token.unwrap();
    let s = block_on(fx.authz.start(
        &ctx(),
        with_details(&client, r#"[{"type":"payment"}]"#, &[]),
        Some(&token),
    ))
    .unwrap();
    assert!(matches!(s.outcome, AuthorizeOutcome::Redirect { .. }));
    let state = fx.env.store.state();
    let record = state.authorization_codes.values().next().unwrap();
    assert_eq!(record.authorization_details.iter().count(), 1);
    let approved: Vec<_> = fx
        .env
        .store
        .audit_events()
        .into_iter()
        .filter(|e| e.kind.as_str() == "authorization.approved")
        .collect();
    assert_eq!(approved.len(), 1);
    assert_eq!(
        approved[0].details["authorization_details_types"],
        "payment"
    );
}

#[test]
fn locations_are_not_remembered_by_the_consent() {
    let (fx, client) = setup();
    // Approve with `resource=B`, so the consent covers B only (not the location A).
    obtain_code_with(
        &fx,
        "alice",
        with_details(
            &client,
            r#"[{"type":"payment","locations":["https://a.example"]}]"#,
            &[("resource", RES_B)],
        ),
    );
    let consent = fx
        .env
        .store
        .state()
        .consents
        .values()
        .next()
        .unwrap()
        .clone();
    assert_eq!(
        consent
            .resources
            .iter()
            .map(|r| r.as_str())
            .collect::<Vec<_>>(),
        vec![RES_B]
    );
    let token = session(&fx, &client).csrf_token.unwrap();
    let again = block_on(fx.authz.start(
        &ctx(),
        params(&client, &[("scope", "read"), ("resource", RES_A)]),
        Some(&token),
    ))
    .unwrap();
    assert!(matches!(
        again.outcome,
        AuthorizeOutcome::ConsentRequired { .. }
    ));
}

#[test]
fn approval_audit_has_only_the_sorted_unique_types() {
    let (fx, client) = setup_with(&["payment", "account"], false);
    let details =
        r#"[{"type":"payment","secret-marker":"x"},{"type":"account"},{"type":"payment"}]"#;
    obtain_code_with(&fx, "alice", with_details(&client, details, &[]));
    obtain_code(&fx, &client, "alice", &[("scope", "read")]);
    let events = fx.env.store.audit_events();
    let approved: Vec<_> = events
        .iter()
        .filter(|e| e.kind.as_str() == "authorization.approved")
        .collect();
    assert_eq!(approved.len(), 2);
    assert_eq!(
        approved[0].details["authorization_details_types"],
        "account payment"
    );
    assert!(!format!("{events:?}").contains("secret-marker"));
    // No elements, no key.
    assert!(
        !approved[1]
            .details
            .contains_key("authorization_details_types")
    );
    // ConsentGranted is unchanged.
    assert!(
        events
            .iter()
            .filter(|e| e.kind.as_str() == "consent.granted")
            .all(|e| !e.details.contains_key("authorization_details_types"))
    );
}

struct RejectAll;

impl AuthorizationDetailsPolicy for RejectAll {
    fn supported_types(&self) -> Vec<AuthorizationDetailType> {
        vec![detail_type("payment")]
    }
    fn validate(
        &self,
        _detail: &AuthorizationDetail,
        _ctx: &AuthorizationDetailContext<'_>,
    ) -> Result<(), AuthorizationDetailRejection> {
        Err(AuthorizationDetailRejection::new())
    }
    fn contains(&self, _g: &AuthorizationDetail, _r: &AuthorizationDetail) -> bool {
        false
    }
    fn describe(&self, _detail: &AuthorizationDetail) -> Option<String> {
        None
    }
}

#[test]
fn a_policy_rejection_is_invalid_authorization_details() {
    let (fx, client) = setup();
    let mut deps = fx.env.deps.clone();
    deps.authorization_details = Arc::new(RejectAll);
    let authz = AuthorizationService::new(deps);
    let token = session(&fx, &client).csrf_token.unwrap();
    let r = block_on(authz.start(
        &ctx(),
        with_details(&client, r#"[{"type":"payment"}]"#, &[]),
        Some(&token),
    ));
    let (error, got) = redirect_error(r);
    assert_eq!(error, "invalid_authorization_details");
    assert_eq!(got, "an+authorization+details+object+was+rejected");
}

#[test]
fn invalid_resource_wins_over_invalid_details() {
    let (fx, client) = setup();
    let (error, _) = redirect_error(start_signed_in(
        &fx,
        &client,
        with_details(&client, "[]", &[("resource", "https://c.example")]),
    ));
    assert_eq!(error, "invalid_target");
}

#[test]
fn invalid_details_win_over_missing_pkce() {
    let (fx, client) = setup();
    let mut p = with_details(&client, "[]", &[]);
    p.code_challenge = None;
    p.code_challenge_method = None;
    let (error, _) = redirect_error(start_signed_in(&fx, &client, p));
    assert_eq!(error, "invalid_authorization_details");
}
