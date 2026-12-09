//! `issuer_state` (OID4VCI 1.0 section 5.1.3): acceptance tests of F-9 and F-10.
mod common;

use std::sync::{Arc, Mutex};

use common::*;
use komainu_application::{
    AuthorizeError, AuthorizeErrorCode, AuthorizeOutcome, AuthorizeParams, BoxFuture,
    CredentialDatasetError, CredentialDatasetRequest, CredentialDatasets, IssuerStateRequest,
    PushedAuthorizationError, PushedAuthorizationService,
};
use komainu_domain::{AuthorizationDetailType, ClientId, GrantType};
use komainu_testkit::TestEnv;

const DETAILS: &str =
    r#"[{"type":"openid_credential","credential_configuration_id":"identity_sd_jwt"}]"#;

#[derive(Clone, Copy, PartialEq)]
enum Verdict {
    Accept,
    Reject,
    Fail,
}

/// What `credential_identifiers` was asked.
#[derive(Debug, PartialEq)]
struct Lookup {
    issuer_state: Option<String>,
    grant_type: GrantType,
}

struct Datasets {
    verdict: Verdict,
    accepted: Mutex<Vec<(String, String)>>,
    lookups: Mutex<Vec<Lookup>>,
}

impl Datasets {
    fn new(verdict: Verdict) -> Arc<Self> {
        Arc::new(Self {
            verdict,
            accepted: Mutex::default(),
            lookups: Mutex::default(),
        })
    }

    fn asked(&self) -> Vec<(String, String)> {
        self.accepted.lock().unwrap().clone()
    }
}

impl CredentialDatasets for Datasets {
    fn credential_configuration_ids(&self) -> Vec<String> {
        vec!["identity_sd_jwt".to_owned()]
    }

    fn credential_identifiers<'a>(
        &'a self,
        request: CredentialDatasetRequest<'a>,
    ) -> BoxFuture<'a, Result<Vec<String>, CredentialDatasetError>> {
        self.lookups.lock().unwrap().push(Lookup {
            issuer_state: request.issuer_state.map(str::to_owned),
            grant_type: request.grant_type.clone(),
        });
        Box::pin(async { Ok(vec!["ds-1".to_owned()]) })
    }

    fn accept_issuer_state<'a>(
        &'a self,
        request: IssuerStateRequest<'a>,
    ) -> BoxFuture<'a, Result<bool, CredentialDatasetError>> {
        self.accepted.lock().unwrap().push((
            request.client_id.as_inner().to_string(),
            request.issuer_state.to_owned(),
        ));
        let verdict = self.verdict;
        Box::pin(async move {
            match verdict {
                Verdict::Accept => Ok(true),
                Verdict::Reject => Ok(false),
                Verdict::Fail => Err(CredentialDatasetError::Unavailable("down".into())),
            }
        })
    }
}

fn setup(datasets: Option<Arc<Datasets>>) -> (Fixture, Registered) {
    let has_datasets = datasets.is_some();
    let mut env = TestEnv::new(config());
    if let Some(datasets) = datasets {
        env = env.with_credential_datasets(datasets);
    }
    let fx = Fixture::with_env(env);
    let mut input = confidential(&ALL_GRANTS);
    input.skip_consent = true;
    if has_datasets {
        input.authorization_details_types =
            vec![AuthorizationDetailType::try_new("openid_credential").unwrap()];
    }
    let client = register(&fx, input);
    create_user(&fx, "alice");
    (fx, client)
}

fn start(fx: &Fixture, params: AuthorizeParams) -> Result<AuthorizeOutcome, AuthorizeError> {
    block_on(fx.authz.start(&ctx(), params, None)).map(|s| s.outcome)
}

/// The code and the verifier of a full flow carrying `extra`.
fn flow(fx: &Fixture, client: &ClientId, extra: &[(&str, &str)]) -> String {
    obtain_code(fx, client, "alice", extra)
}

fn exchange(fx: &Fixture, client: &Registered, code: &str) -> komainu_application::TokenResponse {
    block_on(
        fx.token
            .exchange(&ctx(), client.basic(), code_request(code)),
    )
    .unwrap()
}

/// The error `start` reports for an invalid request. Nobody is signed in, so it is held
/// until the login (RFC 9700 section 4.11.2).
fn redirect_error(
    fx: &Fixture,
    result: Result<AuthorizeOutcome, AuthorizeError>,
) -> (String, String) {
    assert!(
        matches!(result, Ok(AuthorizeOutcome::LoginRequired { .. })),
        "{result:?}"
    );
    let state = fx.env.store.state();
    let held = state
        .deferred_authorization_errors
        .values()
        .next()
        .expect("a held error");
    (held.error.clone(), held.error_description.clone())
}

fn code_issuer_state(fx: &Fixture) -> Option<String> {
    let state = fx.env.store.state();
    let record = state.authorization_codes.values().next().unwrap();
    record.issuer_state.as_ref().map(|s| s.as_str().to_owned())
}

fn grant_issuer_state(fx: &Fixture) -> Option<String> {
    let state = fx.env.store.state();
    let record = state.grants.values().next().unwrap();
    record.issuer_state.as_ref().map(|s| s.as_str().to_owned())
}

// ---- F-9 ----

#[test]
fn an_accepted_issuer_state_reaches_the_code_the_grant_and_the_lookup() {
    let datasets = Datasets::new(Verdict::Accept);
    let (fx, client) = setup(Some(datasets.clone()));
    let code = flow(
        &fx,
        &client.id,
        &[
            ("scope", "read"),
            ("issuer_state", "offer-1"),
            ("authorization_details", DETAILS),
        ],
    );
    assert_eq!(code_issuer_state(&fx).as_deref(), Some("offer-1"));
    assert_eq!(
        datasets.asked(),
        vec![(client.id.as_inner().to_string(), "offer-1".to_owned())]
    );
    let response = exchange(&fx, &client, &code);
    assert_eq!(
        response.authorization_details.to_json()[0]["credential_identifiers"][0],
        "ds-1"
    );
    assert_eq!(grant_issuer_state(&fx).as_deref(), Some("offer-1"));
    assert_eq!(
        *datasets.lookups.lock().unwrap(),
        vec![Lookup {
            issuer_state: Some("offer-1".to_owned()),
            grant_type: GrantType::AuthorizationCode,
        }]
    );
    // A refresh asks again with the grant's value and its original grant type.
    let refresh = response.refresh_token.as_ref().expect("refresh token");
    block_on(fx.token.exchange(
        &ctx(),
        client.basic(),
        refresh_request(refresh.expose(), None),
    ))
    .unwrap();
    let lookups = datasets.lookups.lock().unwrap();
    assert_eq!(lookups.len(), 2);
    assert_eq!(lookups[1].issuer_state.as_deref(), Some("offer-1"));
    assert_eq!(lookups[1].grant_type, GrantType::AuthorizationCode);
}

#[test]
fn without_an_issuer_state_the_port_is_not_asked() {
    let datasets = Datasets::new(Verdict::Accept);
    let (fx, client) = setup(Some(datasets.clone()));
    let code = flow(
        &fx,
        &client.id,
        &[("scope", "read"), ("authorization_details", DETAILS)],
    );
    assert!(datasets.asked().is_empty());
    assert_eq!(code_issuer_state(&fx), None);
    exchange(&fx, &client, &code);
    assert_eq!(grant_issuer_state(&fx), None);
    assert_eq!(datasets.lookups.lock().unwrap()[0].issuer_state, None);
}

#[test]
fn an_empty_issuer_state_is_none() {
    let datasets = Datasets::new(Verdict::Reject);
    let (fx, client) = setup(Some(datasets.clone()));
    flow(&fx, &client.id, &[("scope", "read"), ("issuer_state", "")]);
    assert!(datasets.asked().is_empty());
    assert_eq!(code_issuer_state(&fx), None);
}

#[test]
fn a_pushed_issuer_state_is_checked_once_and_kept_for_the_code() {
    let datasets = Datasets::new(Verdict::Accept);
    let (fx, client) = setup(Some(datasets.clone()));
    let service = PushedAuthorizationService::new(fx.authz.clone(), fx.token.clone());
    let mut body = params(
        &client.id,
        &[("scope", "read"), ("issuer_state", "offer-2")],
    );
    body.client_id = None;
    let pushed = block_on(service.push(&ctx(), client.basic(), body, None)).unwrap();
    assert_eq!(datasets.asked().len(), 1);
    {
        let state = fx.env.store.state();
        let row = state.pushed_authorization_requests.values().next().unwrap();
        assert_eq!(
            row.issuer_state.as_ref().map(|s| s.as_str()),
            Some("offer-2")
        );
        // The value is in its own column, not in the stored parameters.
        assert!(!format!("{:?}", row.parameters).contains("offer-2"));
    }
    // The port would now say no, but `/authorize` does not ask again.
    let query = AuthorizeParams::from_pairs([
        ("client_id".to_owned(), client.id.as_inner().to_string()),
        ("request_uri".to_owned(), pushed.request_uri),
        // Ignored: only the pushed value counts.
        ("issuer_state".to_owned(), "other".to_owned()),
    ]);
    let started = block_on(fx.authz.start(&ctx(), query, None)).unwrap();
    let rid = request_id(&started.outcome);
    let csrf = started.csrf_token.unwrap();
    let logged = block_on(
        fx.authz
            .login(&ctx(), rid, &csrf, credentials("alice", PASSWORD)),
    )
    .unwrap();
    let outcome = block_on(fx.authz.resume(&ctx(), rid, Some(&logged.session_token))).unwrap();
    assert!(
        matches!(outcome, AuthorizeOutcome::Redirect { .. }),
        "{outcome:?}"
    );
    assert_eq!(datasets.asked().len(), 1);
    assert_eq!(code_issuer_state(&fx).as_deref(), Some("offer-2"));
}

// ---- F-10 ----

#[test]
fn a_rejected_issuer_state_is_an_invalid_request_redirect() {
    let datasets = Datasets::new(Verdict::Reject);
    let (fx, client) = setup(Some(datasets));
    let result = start(
        &fx,
        params(&client.id, &[("scope", "read"), ("issuer_state", "nope")]),
    );
    let (error, description) = redirect_error(&fx, result);
    assert_eq!(error, "invalid_request");
    assert!(description.contains("issuer_state"), "{description}");
    assert!(fx.env.store.state().authorization_requests.is_empty());
}

#[test]
fn a_malformed_issuer_state_is_rejected_before_the_port() {
    for bad in ["a".repeat(513), "a\nb".to_owned(), "a\u{7f}".to_owned()] {
        let datasets = Datasets::new(Verdict::Accept);
        let (fx, client) = setup(Some(datasets.clone()));
        let result = start(
            &fx,
            params(&client.id, &[("scope", "read"), ("issuer_state", &bad)]),
        );
        assert_eq!(redirect_error(&fx, result).0, "invalid_request");
        assert!(datasets.asked().is_empty());
    }
    // 512 bytes is the longest accepted.
    let datasets = Datasets::new(Verdict::Accept);
    let (fx, client) = setup(Some(datasets.clone()));
    let ok = "a".repeat(512);
    let result = start(
        &fx,
        params(&client.id, &[("scope", "read"), ("issuer_state", &ok)]),
    );
    assert!(
        matches!(result, Ok(AuthorizeOutcome::LoginRequired { .. })),
        "{result:?}"
    );
    assert_eq!(datasets.asked().len(), 1);
    assert!(
        fx.env
            .store
            .state()
            .deferred_authorization_errors
            .is_empty()
    );
}

#[test]
fn a_repeated_issuer_state_is_an_invalid_request() {
    let datasets = Datasets::new(Verdict::Accept);
    let (fx, client) = setup(Some(datasets.clone()));
    let mut input = params(&client.id, &[("scope", "read")]);
    input.issuer_state = Some("a".to_owned());
    let mut pairs = input.to_pairs();
    pairs.push(("client_id".to_owned(), client.id.as_inner().to_string()));
    pairs.push(("issuer_state".to_owned(), "a".to_owned()));
    pairs.push(("issuer_state".to_owned(), "b".to_owned()));
    let result = start(&fx, AuthorizeParams::from_pairs(pairs));
    assert_eq!(redirect_error(&fx, result).0, "invalid_request");
    assert!(datasets.asked().is_empty());
}

#[test]
fn a_failing_port_is_a_server_error_redirect() {
    let datasets = Datasets::new(Verdict::Fail);
    let (fx, client) = setup(Some(datasets));
    let result = start(
        &fx,
        params(&client.id, &[("scope", "read"), ("issuer_state", "x")]),
    );
    assert_eq!(redirect_error(&fx, result).0, "server_error");
}

#[test]
fn par_rejects_and_stores_nothing() {
    for (verdict, bad) in [
        (Verdict::Reject, "nope".to_owned()),
        (Verdict::Accept, "a".repeat(513)),
    ] {
        let (fx, client) = setup(Some(Datasets::new(verdict)));
        let service = PushedAuthorizationService::new(fx.authz.clone(), fx.token.clone());
        let mut body = params(&client.id, &[("scope", "read"), ("issuer_state", &bad)]);
        body.client_id = None;
        match block_on(service.push(&ctx(), client.basic(), body, None)) {
            Err(PushedAuthorizationError::Rejected { code, .. }) => {
                assert_eq!(code, AuthorizeErrorCode::InvalidRequest);
            }
            other => panic!("expected a rejection, got {other:?}"),
        }
        assert!(
            fx.env
                .store
                .state()
                .pushed_authorization_requests
                .is_empty()
        );
    }
    let (fx, client) = setup(Some(Datasets::new(Verdict::Fail)));
    let service = PushedAuthorizationService::new(fx.authz.clone(), fx.token.clone());
    let mut body = params(&client.id, &[("scope", "read"), ("issuer_state", "x")]);
    body.client_id = None;
    let result = block_on(service.push(&ctx(), client.basic(), body, None));
    assert!(
        matches!(result, Err(PushedAuthorizationError::Server(_))),
        "{result:?}"
    );
}

#[test]
fn without_credential_datasets_the_parameter_is_ignored() {
    let (fx, client) = setup(None);
    let long = "a".repeat(600);
    // Neither a malformed value nor a repeated one matters.
    let mut pairs = params(&client.id, &[("scope", "read"), ("issuer_state", &long)]).to_pairs();
    pairs.push(("client_id".to_owned(), client.id.as_inner().to_string()));
    pairs.push(("issuer_state".to_owned(), "b".to_owned()));
    let result = start(&fx, AuthorizeParams::from_pairs(pairs));
    assert!(
        matches!(result, Ok(AuthorizeOutcome::LoginRequired { .. })),
        "{result:?}"
    );
    let code = flow(
        &fx,
        &client.id,
        &[("scope", "read"), ("issuer_state", "offer")],
    );
    assert_eq!(code_issuer_state(&fx), None);
    exchange(&fx, &client, &code);
    assert_eq!(grant_issuer_state(&fx), None);
}
