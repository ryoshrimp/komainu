//! JARM (JWT Secured Authorization Response Mode): `response_mode` and the signed responses of
//! `AuthorizationService`.
mod common;

use common::*;
use komainu_application::{
    AuthorizationService, AuthorizeError, AuthorizeOutcome, AuthorizeParams, Clock, RegisterClient,
    SigningConfig, StartResult,
};
use komainu_domain::{
    AuthorizationRequestId, AuthorizationRequestStatus, ClientId, OpaqueToken, ResponseMode,
    SigningAlgorithm, SigningPolicy,
};
use komainu_jose::JwkSet;
use komainu_jose::jwt::{self, Validation};
use komainu_testkit::TestEnv;
use serde_json::{Map, Value};

const ES: [SigningAlgorithm; 1] = [SigningAlgorithm::Es256];

fn fixture(algorithms: &[SigningAlgorithm]) -> Fixture {
    let fx = Fixture::with_env(signing_env(config(), algorithms));
    create_user(&fx, "alice");
    fx
}

/// A client that skips consent, with `edit` applied.
fn client(fx: &Fixture, edit: impl FnOnce(&mut RegisterClient)) -> Registered {
    let mut input = confidential(&ALL_GRANTS);
    input.skip_consent = true;
    edit(&mut input);
    register(fx, input)
}

fn start(
    fx: &Fixture,
    p: AuthorizeParams,
    session: Option<&OpaqueToken>,
) -> Result<StartResult, AuthorizeError> {
    block_on(fx.authz.start(&ctx(), p, session))
}

/// Signs `alice` in through a deferred error of `client`.
fn live_session(fx: &Fixture, client: &ClientId) -> OpaqueToken {
    let s = start(fx, params(client, &[("scope", "no-such-scope")]), None).unwrap();
    block_on(fx.authz.login(
        &ctx(),
        request_id(&s.outcome),
        &s.csrf_token.unwrap(),
        credentials("alice", PASSWORD),
    ))
    .unwrap()
    .session_token
}

/// `start` with a login session; the `Location` whether it is a code or an error.
fn signed_in_location(fx: &Fixture, p: AuthorizeParams) -> String {
    let client = ClientId::try_new(p.client_id.clone().unwrap()).unwrap();
    let session = live_session(fx, &client);
    match start(fx, p, Some(&session)) {
        Ok(StartResult {
            outcome: AuthorizeOutcome::Redirect { location },
            ..
        })
        | Err(AuthorizeError::Redirect { location, .. }) => location,
        other => panic!("expected a redirect, got {other:?}"),
    }
}

/// The JWT of a signed response: the only query parameter is `response`.
fn response_of(location: &str) -> String {
    let query = location
        .strip_prefix(&format!("{REDIRECT}?"))
        .unwrap_or_else(|| panic!("{location}"));
    let jwt = query
        .strip_prefix("response=")
        .unwrap_or_else(|| panic!("not only `response`: {location}"));
    assert!(!jwt.contains('&'), "{location}");
    jwt.to_owned()
}

/// Verifies the JWT of `location` with the JWKS of the server and returns its payload.
fn claims_of(fx: &Fixture, location: &str, client: &ClientId) -> Map<String, Value> {
    let token = response_of(location);
    let service = fx.env.deps.signing_keys.clone().unwrap();
    let jwks = JwkSet::from_json(&block_on(service.jwks_json()).unwrap()).unwrap();
    let validation = Validation::new(ISSUER, client.as_inner());
    let decoded =
        jwt::decode::<Value>(&token, jwks.keys(), &validation, fx.env.clock.now()).unwrap();
    assert!(decoded.header.kid().is_some());
    jws_part(&token, 1)
}

fn alg_of(location: &str) -> String {
    jws_part(&response_of(location), 0)["alg"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn keys(map: &Map<String, Value>) -> Vec<&str> {
    let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
    keys.sort_unstable();
    keys
}

fn description_of(location: &str) -> String {
    query_param(location, "error_description")
        .unwrap()
        .replace('+', " ")
}

/// `p` with every `(name, value)` of `extra` added as a separate pair (so a name can repeat).
fn with_pairs(p: AuthorizeParams, extra: &[(&str, &str)]) -> AuthorizeParams {
    let mut pairs = p.to_pairs();
    pairs.push(("client_id".to_owned(), p.client_id.clone().unwrap()));
    pairs.extend(
        extra
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned())),
    );
    AuthorizeParams::from_pairs(pairs)
}

#[test]
fn the_code_response_is_a_signed_jwt() {
    let fx = fixture(&ES);
    let client = client(&fx, |_| {});
    let p = params(
        &client.id,
        &[
            ("scope", "read"),
            ("response_mode", "jwt"),
            ("code_challenge", CODE_CHALLENGE),
        ],
    );
    let location = signed_in_location(&fx, p);
    assert_eq!(alg_of(&location), "ES256");
    let claims = claims_of(&fx, &location, &client.id);
    assert_eq!(keys(&claims), ["aud", "code", "exp", "iss", "state"]);
    assert_eq!(claims["iss"], ISSUER);
    assert_eq!(claims["aud"], client.id.as_inner().as_str());
    assert_eq!(claims["state"], "xyz");
    assert_eq!(
        claims["exp"].as_i64().unwrap(),
        fx.env.clock.now().unix_timestamp() + 300
    );
    let code = claims["code"].as_str().unwrap();
    let tokens = exchange(&fx, client.basic(), unissued_code_request(code)).unwrap();
    assert_eq!(tokens.scope, scopes("read"));
}

#[test]
fn an_rs256_client_gets_an_rs256_response() {
    let fx = fixture(&[SigningAlgorithm::Es256, SigningAlgorithm::Rs256]);
    let client = client(&fx, |c| {
        c.authorization.signed_response_alg = SigningAlgorithm::Rs256;
    });
    let location = signed_in_location(&fx, params(&client.id, &[("response_mode", "jwt")]));
    assert_eq!(alg_of(&location), "RS256");
    claims_of(&fx, &location, &client.id);
}

#[test]
fn query_jwt_is_the_same_as_jwt() {
    let fx = fixture(&ES);
    let client = client(&fx, |_| {});
    let location = signed_in_location(&fx, params(&client.id, &[("response_mode", "query.jwt")]));
    let claims = claims_of(&fx, &location, &client.id);
    assert!(claims.contains_key("code"));
}

#[test]
fn a_response_without_state_has_no_state_and_no_iss_in_the_query() {
    let fx = fixture(&ES);
    let client = client(&fx, |_| {});
    let location = signed_in_location(
        &fx,
        params(&client.id, &[("response_mode", "jwt"), ("state", "")]),
    );
    let claims = claims_of(&fx, &location, &client.id);
    assert_eq!(keys(&claims), ["aud", "code", "exp", "iss"]);
    assert!(!location.contains("iss="), "{location}");
}

#[test]
fn query_and_a_missing_response_mode_keep_the_plain_response() {
    let fx = fixture(&ES);
    let client = client(&fx, |_| {});
    for extra in [&[("response_mode", "query")][..], &[]] {
        let location = signed_in_location(&fx, params(&client.id, extra));
        let code = query_param(&location, "code").unwrap();
        assert_eq!(
            location,
            format!("{REDIRECT}?code={code}&state=xyz&iss=https%3A%2F%2Fas.example.com")
        );
    }
}

#[test]
fn unsupported_response_modes_are_invalid_request() {
    let fx = fixture(&ES);
    let client = client(&fx, |_| {});
    for mode in [
        "fragment",
        "form_post",
        "fragment.jwt",
        "form_post.jwt",
        "abc",
    ] {
        let location = signed_in_location(&fx, params(&client.id, &[("response_mode", mode)]));
        assert_eq!(
            query_param(&location, "error").as_deref(),
            Some("invalid_request"),
            "{mode}"
        );
        assert_eq!(description_of(&location), "response_mode is not supported");
        assert!(location.contains("iss="), "{location}");
    }
    let twice = with_pairs(
        params(&client.id, &[("response_mode", "jwt")]),
        &[("response_mode", "query")],
    );
    let location = signed_in_location(&fx, twice);
    assert_eq!(
        description_of(&location),
        "a parameter appears more than once"
    );
    assert!(!location.contains("response="), "{location}");
}

#[test]
fn jwt_is_not_available_without_signing_or_the_clients_algorithm() {
    let plain = Fixture::new();
    create_user(&plain, "alice");
    let c = client(&plain, |_| {});
    let unavailable = [(plain, c), {
        let fx = fixture(&ES);
        let c = client(&fx, |c| {
            c.authorization.signed_response_alg = SigningAlgorithm::Rs256;
        });
        (fx, c)
    }];
    for (fx, client) in unavailable {
        let location = signed_in_location(&fx, params(&client.id, &[("response_mode", "jwt")]));
        assert_eq!(
            query_param(&location, "error").as_deref(),
            Some("invalid_request")
        );
        assert_eq!(
            description_of(&location),
            "response_mode jwt is not available"
        );
        assert!(location.contains("iss="), "{location}");
        assert!(!location.contains("response="), "{location}");
    }
}

#[test]
fn a_client_that_requires_jwt_gets_every_error_as_a_jwt() {
    let fx = fixture(&ES);
    let client = client(&fx, |c| {
        c.authorization.response_modes = Some(vec![ResponseMode::Jwt])
    });
    for extra in [&[][..], &[("response_mode", "fragment")]] {
        let location = signed_in_location(&fx, params(&client.id, extra));
        let claims = claims_of(&fx, &location, &client.id);
        assert_eq!(claims["error"], "invalid_request");
        let expected = if extra.is_empty() {
            "response_mode is not allowed for this client"
        } else {
            "response_mode is not supported"
        };
        assert_eq!(claims["error_description"], expected);
    }
}

#[test]
fn a_client_without_jwt_gets_a_plain_error_for_jwt() {
    let fx = fixture(&ES);
    let client = client(&fx, |c| {
        c.authorization.response_modes = Some(vec![ResponseMode::Query])
    });
    let location = signed_in_location(&fx, params(&client.id, &[("response_mode", "jwt")]));
    assert_eq!(
        description_of(&location),
        "response_mode is not allowed for this client"
    );
    assert!(location.contains("iss="), "{location}");
    assert!(!location.contains("response="), "{location}");
}

#[test]
fn a_malformed_state_is_not_echoed_in_the_jwt() {
    let fx = fixture(&ES);
    let client = client(&fx, |_| {});
    let location = signed_in_location(
        &fx,
        params(
            &client.id,
            &[("response_mode", "jwt"), ("state", "caf\u{e9}")],
        ),
    );
    let claims = claims_of(&fx, &location, &client.id);
    assert_eq!(claims["error"], "invalid_request");
    assert_eq!(claims["error_description"], "state is malformed");
    assert!(!claims.contains_key("state"));
}

#[test]
fn an_immediate_error_is_a_jwt() {
    let fx = fixture(&ES);
    let client = client(&fx, |_| {});
    let location = signed_in_location(
        &fx,
        params(&client.id, &[("response_mode", "jwt"), ("scope", "admin")]),
    );
    let claims = claims_of(&fx, &location, &client.id);
    assert_eq!(
        keys(&claims),
        ["aud", "error", "error_description", "exp", "iss", "state"]
    );
    assert_eq!(claims["error"], "invalid_scope");
}

/// Starts a request that needs consent and returns what `decide` needs.
fn awaiting_consent(
    fx: &Fixture,
    client: &ClientId,
    extra: &[(&str, &str)],
) -> (AuthorizationRequestId, OpaqueToken, OpaqueToken) {
    let started = start(fx, params(client, extra), None).unwrap();
    let rid = request_id(&started.outcome);
    let csrf = started.csrf_token.unwrap();
    let session = block_on(
        fx.authz
            .login(&ctx(), rid, &csrf, credentials("alice", PASSWORD)),
    )
    .unwrap()
    .session_token;
    let outcome = block_on(fx.authz.resume(&ctx(), rid, Some(&session))).unwrap();
    assert!(matches!(outcome, AuthorizeOutcome::ConsentRequired { .. }));
    (rid, csrf, session)
}

#[test]
fn consent_and_denial_give_jwts() {
    let fx = fixture(&ES);
    let client = client(&fx, |c| c.skip_consent = false);
    let decide = |approve| {
        let (rid, csrf, session) = awaiting_consent(&fx, &client.id, &[("response_mode", "jwt")]);
        let location = location_of(
            block_on(fx.authz.decide(&ctx(), rid, &csrf, Some(&session), approve)).unwrap(),
        );
        claims_of(&fx, &location, &client.id)
    };
    // The denial first: an approval is remembered and would skip the next prompt.
    let claims = decide(false);
    assert_eq!(claims["error"], "access_denied");
    assert_eq!(
        keys(&claims),
        ["aud", "error", "error_description", "exp", "iss", "state"]
    );
    assert_eq!(claims["state"], "xyz");
    assert!(decide(true).contains_key("code"));
}

#[test]
fn a_deferred_error_is_a_jwt_after_login() {
    let fx = fixture(&ES);
    let client = client(&fx, |_| {});
    let started = start(
        &fx,
        params(&client.id, &[("response_mode", "jwt"), ("scope", "admin")]),
        None,
    )
    .unwrap();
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
    let claims = claims_of(&fx, &location, &client.id);
    assert_eq!(claims["error"], "invalid_scope");
    assert_eq!(
        keys(&claims),
        ["aud", "error", "error_description", "exp", "iss", "state"]
    );
}

#[test]
fn a_confirmed_error_of_an_unverified_client_is_a_jwt() {
    let fx = fixture(&ES);
    let id = insert_dynamic_client(&fx, "dyn", REDIRECT);
    let session = live_session(&fx, &id);
    let started = start(
        &fx,
        params(&id, &[("response_mode", "jwt"), ("scope", "admin")]),
        Some(&session),
    )
    .unwrap();
    let rid = request_id(&started.outcome);
    assert!(matches!(
        started.outcome,
        AuthorizeOutcome::ErrorRedirectConfirmation { .. }
    ));
    let outcome = block_on(fx.authz.confirm_error_redirect(
        &ctx(),
        rid,
        &started.csrf_token.unwrap(),
        Some(&session),
    ))
    .unwrap();
    let AuthorizeOutcome::Redirect { location } = outcome else {
        panic!("{outcome:?}");
    };
    let claims = claims_of(&fx, &location, &id);
    assert_eq!(claims["error"], "invalid_scope");
    assert_eq!(
        keys(&claims),
        ["aud", "error", "error_description", "exp", "iss", "state"]
    );
}

/// The services of `fx` with signing turned off (same store).
fn without_signing(fx: &Fixture) -> AuthorizationService {
    let mut deps = fx.env.deps.clone();
    deps.signing_keys = None;
    AuthorizationService::new(deps)
}

#[test]
fn a_failed_signing_commits_nothing_on_decide() {
    let fx = fixture(&ES);
    let client = client(&fx, |c| c.skip_consent = false);
    let (rid, csrf, session) = awaiting_consent(&fx, &client.id, &[("response_mode", "jwt")]);
    let result = block_on(without_signing(&fx).decide(&ctx(), rid, &csrf, Some(&session), true));
    match result {
        Err(AuthorizeError::ResponseSigning(message)) => {
            assert_eq!(message, "authorization response signing is not configured");
        }
        other => panic!("{other:?}"),
    }
    let state = fx.env.store.state();
    assert_eq!(
        state.authorization_requests[&rid].status,
        AuthorizationRequestStatus::Pending
    );
    assert!(state.authorization_codes.is_empty());
    assert!(state.consents.is_empty());
}

#[test]
fn a_failed_signing_keeps_the_deferred_error() {
    let fx = fixture(&ES);
    let client = client(&fx, |_| {});
    let started = start(
        &fx,
        params(&client.id, &[("response_mode", "jwt"), ("scope", "admin")]),
        None,
    )
    .unwrap();
    let rid = request_id(&started.outcome);
    let session = block_on(fx.authz.login(
        &ctx(),
        rid,
        &started.csrf_token.unwrap(),
        credentials("alice", PASSWORD),
    ))
    .unwrap()
    .session_token;
    let result = block_on(without_signing(&fx).resume(&ctx(), rid, Some(&session)));
    assert!(
        matches!(result, Err(AuthorizeError::ResponseSigning(_))),
        "{result:?}"
    );
    assert!(
        fx.env
            .store
            .state()
            .deferred_authorization_errors
            .contains_key(&rid)
    );
    // Signing works again: the same error can still be taken.
    let outcome = block_on(fx.authz.resume(&ctx(), rid, Some(&session))).unwrap();
    assert!(matches!(outcome, AuthorizeOutcome::Redirect { .. }));
}

#[test]
fn the_audit_event_of_an_immediate_error_survives_a_signing_failure() {
    // Signing is on but no key was created.
    let signing = SigningConfig::new(ES.to_vec(), SigningPolicy::default()).unwrap();
    let fx = Fixture::with_env(TestEnv::new(config()).with_signing(signing));
    create_user(&fx, "alice");
    let client = client(&fx, |_| {});
    let challenge = [("code_challenge", CODE_CHALLENGE)];
    obtain_code(&fx, &client.id, "alice", &challenge);
    let p = params(
        &client.id,
        &[("response_mode", "jwt"), ("code_challenge", CODE_CHALLENGE)],
    );
    let session = live_session(&fx, &client.id);
    match start(&fx, p, Some(&session)) {
        Err(AuthorizeError::ResponseSigning(message)) => {
            assert_eq!(message, "no active signing key for ES256");
        }
        other => panic!("{other:?}"),
    }
    let reused = fx
        .env
        .store
        .audit_events()
        .iter()
        .filter(|e| e.kind.as_str() == "authorization.pkce_challenge_reused")
        .count();
    assert_eq!(reused, 1);
}
