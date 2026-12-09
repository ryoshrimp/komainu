//! Pre-Authorized Code grant (OID4VCI 1.0 section 3.5): acceptance tests of F-1 to F-8, F-14
//! and N-1 to N-5.
mod common;

use std::sync::Arc;

use common::*;
use komainu_application::{
    AuditKind, BoxFuture, CredentialDatasetError, CredentialDatasetRequest, CredentialDatasets,
    IssuerStateRequest, PreAuthorizationError, PreAuthorizationService, PreAuthorizedCodeIssued,
    PreAuthorizedCodeRequest, TokenError, TokenRequest, TxCodeSpec,
};
use komainu_domain::{
    AuthorizationDetailType, ClientId, GrantStatus, GrantType, PreAuthorizedCodeStatus,
    RevocationReason, Subject,
};
use komainu_testkit::TestEnv;

const URN: &str = "urn:ietf:params:oauth:grant-type:pre-authorized_code";

struct Datasets;

impl CredentialDatasets for Datasets {
    fn credential_configuration_ids(&self) -> Vec<String> {
        vec!["identity_sd_jwt".to_owned(), "mdl".to_owned()]
    }

    fn credential_identifiers<'a>(
        &'a self,
        _request: CredentialDatasetRequest<'a>,
    ) -> BoxFuture<'a, Result<Vec<String>, CredentialDatasetError>> {
        Box::pin(async { Ok(vec!["ds-1".to_owned()]) })
    }

    fn accept_issuer_state<'a>(
        &'a self,
        _request: IssuerStateRequest<'a>,
    ) -> BoxFuture<'a, Result<bool, CredentialDatasetError>> {
        Box::pin(async { Ok(true) })
    }
}

struct World {
    fx: Fixture,
    client: Registered,
    pre: PreAuthorizationService,
}

/// A client that may redeem offers; without `authorization_code` it has no redirect URIs.
fn credential_client(grant_types: &[GrantType]) -> komainu_application::RegisterClient {
    let mut input = confidential(grant_types);
    if !grant_types.contains(&GrantType::AuthorizationCode) {
        input.redirect_uris.clear();
    }
    input.authorization_details_types =
        vec![AuthorizationDetailType::try_new("openid_credential").unwrap()];
    input
}

fn world_with(grant_types: &[GrantType], config: komainu_application::ApplicationConfig) -> World {
    let env = TestEnv::new(config).with_credential_datasets(Arc::new(Datasets));
    let fx = Fixture::with_env(env);
    let client = register(&fx, credential_client(grant_types));
    let pre = PreAuthorizationService::new(fx.env.deps.clone());
    World { fx, client, pre }
}

fn world() -> World {
    world_with(
        &[
            GrantType::PreAuthorizedCode,
            GrantType::RefreshToken,
            GrantType::AuthorizationCode,
        ],
        config(),
    )
}

fn subject() -> Subject {
    Subject::try_new("alice".to_owned()).unwrap()
}

fn request() -> PreAuthorizedCodeRequest {
    PreAuthorizedCodeRequest::new(subject(), vec!["identity_sd_jwt".to_owned()])
}

fn issue(w: &World, request: PreAuthorizedCodeRequest) -> PreAuthorizedCodeIssued {
    block_on(w.pre.issue(&ctx(), request)).unwrap()
}

fn token_request(code: &str, tx_code: Option<&str>) -> TokenRequest {
    TokenRequest {
        grant_type: Some(URN.to_owned()),
        pre_authorized_code: Some(code.to_owned()),
        tx_code: tx_code.map(str::to_owned),
        ..TokenRequest::default()
    }
}

fn redeem(
    w: &World,
    code: &str,
    tx_code: Option<&str>,
) -> Result<komainu_application::TokenResponse, TokenError> {
    exchange(&w.fx, w.client.basic(), token_request(code, tx_code))
}

fn code_of(issued: &PreAuthorizedCodeIssued) -> &str {
    issued.code.expose_secret_ref()
}

fn kinds(w: &World) -> Vec<AuditKind> {
    w.fx.env
        .store
        .audit_events()
        .into_iter()
        .map(|e| e.kind)
        .collect()
}

// ---- F-1, F-2: issue ----

#[test]
fn issue_returns_a_random_code_and_records_it() {
    let w = world();
    let a = issue(&w, request());
    let b = issue(&w, request());
    assert_eq!(code_of(&a).len(), 43);
    assert_ne!(code_of(&a), code_of(&b));
    assert!(a.tx_code.is_none() && a.tx_code_spec.is_none());
    assert_eq!(
        a.expires_at - w.fx.env.deps.clock.now(),
        time::Duration::seconds(300)
    );
    let state = w.fx.env.store.state();
    assert_eq!(state.pre_authorized_codes.len(), 2);
    // Only the hash is stored.
    assert!(
        state
            .pre_authorized_codes
            .keys()
            .all(|k| k.as_bytes() != code_of(&a).as_bytes())
    );
    assert!(kinds(&w).contains(&AuditKind::PreAuthorizedCodeIssued));
}

#[test]
fn issue_with_tx_code_returns_the_user_code_and_its_spec() {
    let w = world();
    let issued = issue(
        &w,
        request().with_tx_code(TxCodeSpec::numeric(6).with_description("SMS")),
    );
    let tx = issued.tx_code.as_ref().unwrap().expose_secret_ref();
    assert_eq!(tx.len(), 6);
    assert!(tx.chars().all(|c| c.is_ascii_digit()));
    assert_eq!(issued.tx_code_spec.as_ref().unwrap().length, 6);
    let text = issue(&w, request().with_tx_code(TxCodeSpec::text(8)));
    let tx = text.tx_code.as_ref().unwrap().expose_secret_ref();
    assert_eq!(tx.len(), 8);
    assert!(
        tx.chars()
            .all(|c| c.is_ascii_uppercase() || ('2'..='9').contains(&c))
    );
    assert!(!tx.contains(['I', 'O']));
}

#[test]
fn issue_rejects_invalid_input() {
    let w = world();
    let bad = |request: PreAuthorizedCodeRequest| {
        assert!(
            matches!(
                block_on(w.pre.issue(&ctx(), request)),
                Err(PreAuthorizationError::InvalidInput(_))
            ),
            "expected InvalidInput"
        );
    };
    bad(PreAuthorizedCodeRequest::new(subject(), vec![]));
    bad(PreAuthorizedCodeRequest::new(
        subject(),
        vec!["unknown".to_owned()],
    ));
    bad(PreAuthorizedCodeRequest::new(
        subject(),
        vec!["mdl".to_owned(), "mdl".to_owned()],
    ));
    bad(request().with_ttl(time::Duration::seconds(59)));
    bad(request().with_ttl(time::Duration::seconds(86_401)));
    bad(request().with_tx_code(TxCodeSpec::numeric(3)));
    bad(request().with_tx_code(TxCodeSpec::numeric(9)));
    assert!(w.fx.env.store.state().pre_authorized_codes.is_empty());
}

#[test]
fn issue_checks_the_bound_client() {
    let w = world();
    let issued = issue(&w, request().with_client(w.client.id.clone()));
    assert!(code_of(&issued).len() == 43);
    let unknown = ClientId::try_new("nobody".to_owned()).unwrap();
    assert!(matches!(
        block_on(w.pre.issue(&ctx(), request().with_client(unknown))),
        Err(PreAuthorizationError::UnknownClient)
    ));
    // A client without the grant type.
    let other = register(&w.fx, {
        let mut input = confidential(&ALL_GRANTS);
        input.authorization_details_types =
            vec![AuthorizationDetailType::try_new("openid_credential").unwrap()];
        input
    });
    assert!(matches!(
        block_on(w.pre.issue(&ctx(), request().with_client(other.id.clone()))),
        Err(PreAuthorizationError::UnknownClient)
    ));
}

#[test]
fn issue_without_datasets_is_not_enabled() {
    let fx = Fixture::new();
    let pre = PreAuthorizationService::new(fx.env.deps.clone());
    assert!(matches!(
        block_on(pre.issue(&ctx(), request())),
        Err(PreAuthorizationError::NotEnabled)
    ));
}

#[test]
fn issue_is_not_enabled_when_the_grant_is_disabled() {
    let config = config().with_disabled_grant_types(grants(&[GrantType::PreAuthorizedCode]));
    let w = world_with(&[GrantType::ClientCredentials], config);
    assert!(matches!(
        block_on(w.pre.issue(&ctx(), request())),
        Err(PreAuthorizationError::NotEnabled)
    ));
}

// ---- F-3: enabling ----

#[test]
fn the_grant_is_unsupported_without_datasets_or_when_disabled() {
    let fx = Fixture::new();
    let client = register(&fx, confidential(&ALL_GRANTS));
    let err = exchange(&fx, client.basic(), token_request("x", None)).unwrap_err();
    assert!(matches!(err, TokenError::UnsupportedGrantType));

    let config = config().with_disabled_grant_types(grants(&[GrantType::PreAuthorizedCode]));
    let w = world_with(&[GrantType::ClientCredentials], config);
    let err = redeem(&w, "x", None).unwrap_err();
    assert!(matches!(err, TokenError::UnsupportedGrantType));
}

// ---- F-4 to F-6: redemption ----

#[test]
fn redeeming_issues_tokens_for_the_subject_and_the_offered_credentials() {
    let w = world();
    let issued = issue(&w, request());
    let response = redeem(&w, code_of(&issued), None).unwrap();
    assert_eq!(response.token_type, "Bearer");
    assert!(response.scope.is_empty());
    let details = response.authorization_details.to_json().to_string();
    assert!(details.contains("identity_sd_jwt"), "{details}");
    // The client allows refresh_token.
    assert!(response.refresh_token.is_some());
    let state = w.fx.env.store.state();
    let grant = state.grants.values().next().unwrap();
    assert_eq!(grant.subject.as_ref().unwrap(), &subject());
    assert!(matches!(
        grant.origin,
        komainu_domain::GrantOrigin::PreAuthorizedCode { .. }
    ));
    let code = state.pre_authorized_codes.values().next().unwrap();
    assert!(matches!(
        code.status,
        PreAuthorizedCodeStatus::Redeemed { .. }
    ));
    assert!(kinds(&w).contains(&AuditKind::TokenIssued));
}

#[test]
fn no_refresh_token_when_the_client_does_not_allow_it() {
    let w = world_with(&[GrantType::PreAuthorizedCode], config());
    let issued = issue(&w, request());
    let response = redeem(&w, code_of(&issued), None).unwrap();
    assert!(response.refresh_token.is_none());
}

#[test]
fn the_refresh_token_works() {
    let w = world();
    let issued = issue(&w, request());
    let response = redeem(&w, code_of(&issued), None).unwrap();
    let refresh = response.refresh_token.unwrap();
    let refreshed = exchange(
        &w.fx,
        w.client.basic(),
        refresh_request(refresh.expose(), None),
    )
    .unwrap();
    assert!(
        !refreshed
            .authorization_details
            .to_json()
            .to_string()
            .is_empty()
    );
}

#[test]
fn a_code_bound_to_a_client_is_redeemable_only_by_it() {
    let w = world();
    let issued = issue(&w, request().with_client(w.client.id.clone()));
    let other = register(&w.fx, credential_client(&[GrantType::PreAuthorizedCode]));
    let err = exchange(&w.fx, other.basic(), token_request(code_of(&issued), None)).unwrap_err();
    assert!(matches!(err, TokenError::InvalidGrant));
    // The foreign attempt did not burn the code.
    redeem(&w, code_of(&issued), None).unwrap();
}

#[test]
fn malformed_requests_are_rejected() {
    let w = world();
    let issued = issue(&w, request());
    let code = code_of(&issued).to_owned();
    let err = |request: TokenRequest| exchange(&w.fx, w.client.basic(), request).unwrap_err();
    let mut missing = token_request(&code, None);
    missing.pre_authorized_code = None;
    assert!(matches!(err(missing), TokenError::InvalidRequest));
    let mut scoped = token_request(&code, None);
    scoped.scope = Some("read".to_owned());
    assert!(matches!(err(scoped), TokenError::InvalidRequest));
    let mut with_code = token_request(&code, None);
    with_code.code = Some("c".to_owned());
    assert!(matches!(err(with_code), TokenError::InvalidRequest));
    assert!(matches!(
        err(token_request("unknown", None)),
        TokenError::InvalidGrant
    ));
    // The code is still usable.
    redeem(&w, &code, None).unwrap();
}

#[test]
fn a_client_without_openid_credential_is_unauthorized() {
    let env = TestEnv::new(config()).with_credential_datasets(Arc::new(Datasets));
    let fx = Fixture::with_env(env);
    let mut input = confidential(&[GrantType::PreAuthorizedCode]);
    input.redirect_uris.clear();
    let client = register(&fx, input);
    let err = exchange(&fx, client.basic(), token_request("x", None)).unwrap_err();
    assert!(matches!(err, TokenError::UnauthorizedClient));
}

#[test]
fn an_expired_code_is_invalid_grant() {
    let w = world();
    let issued = issue(&w, request());
    w.fx.env.clock.advance(time::Duration::seconds(301));
    assert!(matches!(
        redeem(&w, code_of(&issued), None),
        Err(TokenError::InvalidGrant)
    ));
}

// ---- F-7: tx_code ----

#[test]
fn tx_code_is_required_and_checked() {
    let w = world();
    let issued = issue(&w, request().with_tx_code(TxCodeSpec::numeric(6)));
    let tx = issued
        .tx_code
        .as_ref()
        .unwrap()
        .expose_secret_ref()
        .to_owned();
    // Missing: invalid_request and not counted.
    assert!(matches!(
        redeem(&w, code_of(&issued), None),
        Err(TokenError::InvalidRequest)
    ));
    let state = w.fx.env.store.state();
    assert_eq!(
        state
            .pre_authorized_codes
            .values()
            .next()
            .unwrap()
            .tx_code_failures,
        0
    );
    // A tx_code for a code without one is invalid_request too.
    let plain = issue(&w, request());
    assert!(matches!(
        redeem(&w, code_of(&plain), Some("123456")),
        Err(TokenError::InvalidRequest)
    ));
    redeem(&w, code_of(&issued), Some(&tx)).unwrap();
}

#[test]
fn wrong_tx_codes_are_counted_and_the_code_locks() {
    let w = world();
    let issued = issue(&w, request().with_tx_code(TxCodeSpec::numeric(6)));
    let tx = issued
        .tx_code
        .as_ref()
        .unwrap()
        .expose_secret_ref()
        .to_owned();
    let wrong = if tx == "000000" { "000001" } else { "000000" };
    for expected in 1..=5u8 {
        assert!(matches!(
            redeem(&w, code_of(&issued), Some(wrong)),
            Err(TokenError::InvalidGrant)
        ));
        // The failure count is committed although the request failed.
        let state = w.fx.env.store.state();
        let record = state.pre_authorized_codes.values().next().unwrap();
        assert_eq!(record.tx_code_failures, expected);
    }
    let state = w.fx.env.store.state();
    assert!(matches!(
        state.pre_authorized_codes.values().next().unwrap().status,
        PreAuthorizedCodeStatus::Locked
    ));
    // Locked: even the right tx_code is refused.
    assert!(matches!(
        redeem(&w, code_of(&issued), Some(&tx)),
        Err(TokenError::InvalidGrant)
    ));
    assert!(w.fx.env.store.state().grants.is_empty());
    let kinds = kinds(&w);
    assert_eq!(
        kinds
            .iter()
            .filter(|k| **k == AuditKind::PreAuthorizedCodeTxCodeFailed)
            .count(),
        5
    );
    assert!(kinds.contains(&AuditKind::TokenRejected));
}

// ---- F-8: replay ----

#[test]
fn replaying_a_redeemed_code_revokes_the_grant() {
    let w = world();
    let issued = issue(&w, request());
    redeem(&w, code_of(&issued), None).unwrap();
    assert!(matches!(
        redeem(&w, code_of(&issued), None),
        Err(TokenError::InvalidGrant)
    ));
    let state = w.fx.env.store.state();
    let grant = state.grants.values().next().unwrap();
    assert!(matches!(
        grant.status,
        GrantStatus::Revoked {
            reason: RevocationReason::CodeReplay,
            ..
        }
    ));
    assert!(kinds(&w).contains(&AuditKind::PreAuthorizedCodeReplayed));
}

#[test]
fn replay_with_a_wrong_tx_code_does_not_revoke() {
    let w = world();
    let issued = issue(&w, request().with_tx_code(TxCodeSpec::numeric(6)));
    let tx = issued
        .tx_code
        .as_ref()
        .unwrap()
        .expose_secret_ref()
        .to_owned();
    redeem(&w, code_of(&issued), Some(&tx)).unwrap();
    let wrong = if tx == "000000" { "000001" } else { "000000" };
    assert!(matches!(
        redeem(&w, code_of(&issued), Some(wrong)),
        Err(TokenError::InvalidGrant)
    ));
    let state = w.fx.env.store.state();
    assert!(matches!(
        state.grants.values().next().unwrap().status,
        GrantStatus::Active
    ));
}

// ---- F-14: purge ----

#[test]
fn purge_removes_expired_codes() {
    let w = world();
    let issued = issue(&w, request());
    redeem(&w, code_of(&issued), None).unwrap();
    issue(&w, request());
    w.fx.env.clock.advance(time::Duration::days(400));
    let report = block_on(w.fx.maintenance.purge_expired(&ctx())).unwrap();
    assert_eq!(report.counts.pre_authorized_codes, 2);
    assert!(w.fx.env.store.state().pre_authorized_codes.is_empty());
}

// ---- audience (`resource`, RFC 8707) ----

fn world_with_audiences(audiences: &[&str]) -> World {
    let mut input = credential_client(&[GrantType::PreAuthorizedCode]);
    input.access_token_audiences = audiences
        .iter()
        .map(|a| komainu_domain::ResourceUri::try_new(*a).unwrap())
        .collect();
    let env = TestEnv::new(config()).with_credential_datasets(Arc::new(Datasets));
    let fx = Fixture::with_env(env);
    let client = register(&fx, input);
    let pre = PreAuthorizationService::new(fx.env.deps.clone());
    World { fx, client, pre }
}

#[test]
fn the_only_allowed_audience_is_implied() {
    let w = world_with_audiences(&["https://issuer.example/credential"]);
    let issued = issue(&w, request());
    let response = redeem(&w, code_of(&issued), None).unwrap();
    let got: Vec<&str> = response.audiences.iter().map(|a| a.as_str()).collect();
    assert_eq!(got, ["https://issuer.example/credential"]);
}

#[test]
fn an_allowed_resource_is_accepted() {
    let w = world_with_audiences(&[
        "https://issuer.example/credential",
        "https://other.example/api",
    ]);
    let issued = issue(&w, request());
    let mut req = token_request(code_of(&issued), None);
    req.resources = vec!["https://other.example/api".to_owned()];
    let response = exchange(&w.fx, w.client.basic(), req).unwrap();
    let got: Vec<&str> = response.audiences.iter().map(|a| a.as_str()).collect();
    assert_eq!(got, ["https://other.example/api"]);
}

// ---- access token encryption (T6) ----

/// A world whose client gets JWT access tokens for the encrypting resource server.
fn encrypting_world(keys: komainu_domain::ClientKeys) -> World {
    let signing = komainu_application::SigningConfig::new(
        vec![komainu_domain::SigningAlgorithm::Rs256],
        komainu_domain::SigningPolicy::default(),
    )
    .unwrap();
    let env = TestEnv::new(config())
        .with_credential_datasets(Arc::new(Datasets))
        .with_jwks_fetcher(Arc::new(komainu_testkit::StaticJwksFetcher::new()))
        .with_signing(signing);
    let fx = Fixture::with_env(env);
    let service = fx.env.deps.signing_keys.clone().unwrap();
    block_on(service.rotate_due(&ctx())).unwrap();
    register_encrypting_rs(&fx, keys);
    let mut input = credential_client(&[GrantType::PreAuthorizedCode]);
    input.access_token_format = komainu_domain::AccessTokenFormat::Jwt;
    input.access_token_audiences =
        vec![komainu_domain::ResourceUri::try_new(ENCRYPTING_RS).unwrap()];
    input.access_token_signing_alg = komainu_domain::SigningAlgorithm::Rs256;
    let client = register(&fx, input);
    let pre = PreAuthorizationService::new(fx.env.deps.clone());
    World { fx, client, pre }
}

#[test]
fn the_pre_authorized_code_grant_issues_an_encrypted_access_token() {
    let (key, keys) = ecdh_rs_keys();
    let w = encrypting_world(keys);
    let issued = issue(&w, request());
    let tokens = redeem(&w, code_of(&issued), None).unwrap();
    assert_encrypted_for(tokens.access_token.expose(), &key);
}

#[test]
fn a_failed_encryption_refuses_the_pre_authorized_code_grant() {
    let w = encrypting_world(unreachable_rs_keys());
    let issued = issue(&w, request());
    let err = redeem(&w, code_of(&issued), None).unwrap_err();
    assert!(matches!(err, TokenError::Server(_)), "{err:?}");
    assert_encryption_refused(&w.fx, URN);
}
