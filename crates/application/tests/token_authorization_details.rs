//! Acceptance tests of `authorization_details` in the token request, the token, and
//! introspection (RFC 9396; design F-5 to F-10, F-14, N-2).
mod common;

use std::sync::Arc;

use common::*;
use komainu_application::{
    AuthorizationDetailContext, AuthorizationDetailRejection, AuthorizationDetailTypeDefinition,
    AuthorizationDetailsPolicy, Introspection, IntrospectionRequest, InvalidDetailsReason,
    InvalidTargetReason, RegisterClient, RegisterIssuer, SigningConfig, TokenError, TokenRequest,
    TokenResponse, TokenService,
};
use komainu_domain::{
    AccessTokenFormat, AccessTokenUpdate, AuthorizationDetail, AuthorizationDetailType, ClientId,
    ClientUpdate, ExternalSubject, GrantType, IntrospectionSettings, InvalidAuthorizationDetails,
    IssuerId, ResourceUri, SigningAlgorithm, SigningPolicy, Username,
};
use komainu_jose::JwkSet;
use komainu_jose::jwt::{self, Validation};
use komainu_testkit::{StaticJwksFetcher, TestEnv};
use serde_json::Value;

const A: &str = "https://a.example";
const B: &str = "https://b.example";
const DETAILS: &str = r#"[{"type":"payment","actions":["initiate"],"locations":["https://a.example"],"amount":{"value":"10","currency":"EUR"}},{"type":"payment","actions":["status"]}]"#;
const STATUS: &str = r#"[{"type":"payment","actions":["status"]}]"#;

fn detail_type(t: &str) -> AuthorizationDetailType {
    AuthorizationDetailType::try_new(t).unwrap()
}

fn definition(t: &str) -> AuthorizationDetailTypeDefinition {
    AuthorizationDetailTypeDefinition {
        detail_type: detail_type(t),
        description: t.to_owned(),
    }
}

fn uris(list: &[&str]) -> Vec<ResourceUri> {
    list.iter()
        .map(|r| ResourceUri::try_new(*r).unwrap())
        .collect()
}

fn json_of(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}

fn client_input(format: AccessTokenFormat) -> RegisterClient {
    let mut v = confidential(&ALL_GRANTS);
    v.access_token.format = format;
    v.access_token.signing_alg = SigningAlgorithm::Rs256;
    v.access_token.audiences = uris(&[A, B]);
    v.client_id = None;
    v.authorization_details_types = Vec::new();
    v.skip_consent = true;
    v
}

fn set_types(fx: &Fixture, client: &ClientId, types: &[&str]) {
    block_on(fx.admin.update_client(
        &ctx(),
        client,
        ClientUpdate {
            authorization_details_types: Some(types.iter().map(|t| detail_type(t)).collect()),
            ..ClientUpdate::default()
        },
    ))
    .unwrap();
}

/// A signing server that supports `payment` and `account`, and a client allowed `payment`.
fn setup_format(format: AccessTokenFormat) -> (Fixture, Registered) {
    let signing =
        SigningConfig::new(vec![SigningAlgorithm::Rs256], SigningPolicy::default()).unwrap();
    let env = TestEnv::new(
        config()
            .with_authorization_details_types(vec![definition("payment"), definition("account")]),
    )
    .with_jwks_fetcher(Arc::new(StaticJwksFetcher::new()))
    .with_signing(signing);
    let fx = Fixture::with_env(env);
    let service = fx.env.deps.signing_keys.clone().unwrap();
    block_on(service.rotate_due(&ctx())).unwrap();
    let client = register(&fx, client_input(format));
    set_types(&fx, &client.id, &["payment"]);
    create_user(&fx, "alice");
    (fx, client)
}

fn setup() -> (Fixture, Registered) {
    setup_format(AccessTokenFormat::Opaque)
}

fn code_with_details(
    fx: &Fixture,
    client: &Registered,
    details: &str,
    extra: &[(&str, &str)],
) -> String {
    let mut pairs = vec![("scope", "read"), ("authorization_details", details)];
    pairs.extend_from_slice(extra);
    obtain_code_with(fx, "alice", params(&client.id, &pairs))
}

fn with_details(request: TokenRequest, details: &str) -> TokenRequest {
    TokenRequest {
        authorization_details: Some(details.to_owned()),
        ..request
    }
}

fn reason(result: Result<TokenResponse, TokenError>) -> InvalidDetailsReason {
    match result {
        Err(TokenError::InvalidAuthorizationDetails(reason)) => reason,
        other => panic!("expected invalid_authorization_details, got {other:?}"),
    }
}

fn issued(fx: &Fixture) -> Vec<komainu_application::AuditEvent> {
    fx.env
        .store
        .audit_events()
        .into_iter()
        .filter(|e| e.kind.as_str() == "token.issued")
        .collect()
}

fn grant_details(fx: &Fixture) -> Value {
    fx.env
        .store
        .state()
        .grants
        .values()
        .next()
        .unwrap()
        .authorization_details
        .to_json()
}

fn token_details(fx: &Fixture, response: &TokenResponse) -> Value {
    fx.env.store.state().access_tokens[&response.access_token.hash()]
        .authorization_details
        .to_json()
}

// ---- Authorization code ----

#[test]
fn code_exchange_without_the_parameter_issues_the_granted_elements() {
    let (fx, client) = setup();
    let code = code_with_details(&fx, &client, DETAILS, &[]);
    let r = exchange(&fx, client.basic(), code_request(&code)).unwrap();
    assert_eq!(r.authorization_details.to_json(), json_of(DETAILS));
    assert_eq!(token_details(&fx, &r), json_of(DETAILS));
    assert_eq!(grant_details(&fx), json_of(DETAILS));
    // The locations are the audience (design §4.6).
    assert_eq!(r.audiences, uris(&[A]));
    // F-14: the audit has the types only.
    let events = issued(&fx);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].details["authorization_details_types"], "payment");
    assert!(!format!("{events:?}").contains("EUR"));
}

#[test]
fn a_token_without_elements_has_no_audit_key_and_no_member() {
    let (fx, client) = setup();
    let code = obtain_code(&fx, &client.id, "alice", &[("scope", "read")]);
    let r = exchange(
        &fx,
        client.basic(),
        with_resources(code_request(&code), &[A]),
    )
    .unwrap();
    assert!(r.authorization_details.is_empty());
    assert!(
        !issued(&fx)[0]
            .details
            .contains_key("authorization_details_types")
    );
}

#[test]
fn code_exchange_narrows_the_elements_and_keeps_the_grant() {
    let (fx, client) = setup();
    let code = code_with_details(&fx, &client, DETAILS, &[]);
    let r = exchange(
        &fx,
        client.basic(),
        with_details(with_resources(code_request(&code), &[A]), STATUS),
    )
    .unwrap();
    assert_eq!(r.authorization_details.to_json(), json_of(STATUS));
    assert_eq!(token_details(&fx, &r), json_of(STATUS));
    // The grant keeps everything the code had.
    assert_eq!(grant_details(&fx), json_of(DETAILS));
}

#[test]
fn code_exchange_beyond_the_granted_elements_is_rejected() {
    let (fx, client) = setup();
    let code = code_with_details(&fx, &client, DETAILS, &[]);
    for beyond in [
        r#"[{"type":"payment","actions":["transfer"]}]"#,
        r#"[{"type":"account"}]"#,
        r#"[{"type":"payment","actions":["status"]},{"type":"payment","actions":["close"]}]"#,
    ] {
        let r = exchange(
            &fx,
            client.basic(),
            with_details(code_request(&code), beyond),
        );
        assert_eq!(reason(r), InvalidDetailsReason::NotGranted);
    }
    assert!(fx.env.store.state().access_tokens.is_empty());
}

#[test]
fn a_request_for_elements_when_none_were_granted_is_not_granted() {
    let (fx, client) = setup();
    let code = obtain_code(&fx, &client.id, "alice", &[("scope", "read")]);
    let r = exchange(
        &fx,
        client.basic(),
        with_details(code_request(&code), STATUS),
    );
    assert_eq!(reason(r), InvalidDetailsReason::NotGranted);
}

#[test]
fn a_malformed_token_request_value_is_rejected() {
    let (fx, client) = setup();
    let code = code_with_details(&fx, &client, DETAILS, &[]);
    let r = exchange(
        &fx,
        client.basic(),
        with_details(code_request(&code), "not json"),
    );
    assert!(matches!(reason(r), InvalidDetailsReason::Malformed(_)));
}

#[test]
fn removing_the_type_from_the_client_rejects_the_code_exchange() {
    let (fx, client) = setup();
    let code = code_with_details(&fx, &client, DETAILS, &[]);
    set_types(&fx, &client.id, &["account"]);
    // Omitted and narrowed requests are both checked.
    let r = exchange(&fx, client.basic(), code_request(&code));
    assert_eq!(reason(r), InvalidDetailsReason::TypeNotAllowedForClient);
    let r = exchange(
        &fx,
        client.basic(),
        with_details(code_request(&code), STATUS),
    );
    assert_eq!(reason(r), InvalidDetailsReason::TypeNotAllowedForClient);
}

/// A policy that no longer supports `payment`.
struct AccountOnly;

impl AuthorizationDetailsPolicy for AccountOnly {
    fn supported_types(&self) -> Vec<AuthorizationDetailType> {
        vec![detail_type("account")]
    }
    fn validate(
        &self,
        _detail: &AuthorizationDetail,
        _ctx: &AuthorizationDetailContext<'_>,
    ) -> Result<(), AuthorizationDetailRejection> {
        Ok(())
    }
    fn contains(&self, g: &AuthorizationDetail, r: &AuthorizationDetail) -> bool {
        g == r
    }
    fn describe(&self, _detail: &AuthorizationDetail) -> Option<String> {
        None
    }
}

#[test]
fn a_policy_that_stopped_supporting_the_type_rejects_the_exchange() {
    let (fx, client) = setup();
    let code = code_with_details(&fx, &client, DETAILS, &[]);
    let mut deps = fx.env.deps.clone();
    deps.authorization_details = Arc::new(AccountOnly);
    let service = TokenService::new(deps);
    let r = block_on(service.exchange(&ctx(), client.basic(), code_request(&code)));
    assert_eq!(reason(r), InvalidDetailsReason::UnsupportedType);
}

// ---- Refresh token ----

#[test]
fn refresh_narrows_without_changing_the_grant() {
    let (fx, client) = setup();
    let code = code_with_details(&fx, &client, DETAILS, &[]);
    let first = exchange(&fx, client.basic(), code_request(&code)).unwrap();
    let rt = first.refresh_token.unwrap().expose().to_string();

    let narrowed = exchange(
        &fx,
        client.basic(),
        with_details(with_resources(refresh_request(&rt, None), &[A]), STATUS),
    )
    .unwrap();
    assert_eq!(narrowed.authorization_details.to_json(), json_of(STATUS));
    assert_eq!(token_details(&fx, &narrowed), json_of(STATUS));
    assert_eq!(grant_details(&fx), json_of(DETAILS));

    // Narrowing did not shrink the grant: the next refresh without the parameter gets all.
    assert!(narrowed.refresh_token.is_none());
    let full = exchange(&fx, client.basic(), refresh_request(&rt, None)).unwrap();
    assert_eq!(full.authorization_details.to_json(), json_of(DETAILS));
    assert_eq!(grant_details(&fx), json_of(DETAILS));

    // Beyond the grant.
    let r = exchange(
        &fx,
        client.basic(),
        with_details(
            refresh_request(&rt, None),
            r#"[{"type":"payment","actions":["transfer"]}]"#,
        ),
    );
    assert_eq!(reason(r), InvalidDetailsReason::NotGranted);
}

#[test]
fn removing_the_type_from_the_client_rejects_refresh() {
    let (fx, client) = setup();
    let code = code_with_details(&fx, &client, DETAILS, &[]);
    let first = exchange(&fx, client.basic(), code_request(&code)).unwrap();
    let rt = first.refresh_token.unwrap().expose().to_string();
    set_types(&fx, &client.id, &["account"]);
    let r = exchange(&fx, client.basic(), refresh_request(&rt, None));
    assert_eq!(reason(r), InvalidDetailsReason::TypeNotAllowedForClient);
    let r = exchange(
        &fx,
        client.basic(),
        with_details(with_resources(refresh_request(&rt, None), &[A]), STATUS),
    );
    assert_eq!(reason(r), InvalidDetailsReason::TypeNotAllowedForClient);
}

// ---- client_credentials and jwt-bearer ----

#[test]
fn client_credentials_accepts_elements_and_records_them_in_the_grant() {
    let (fx, client) = setup();
    let details = r#"[{"type":"payment","locations":["https://b.example"]}]"#;
    let r = exchange(
        &fx,
        client.basic(),
        with_details(grant_request("client_credentials", Some("read")), details),
    )
    .unwrap();
    assert_eq!(r.authorization_details.to_json(), json_of(details));
    assert_eq!(token_details(&fx, &r), json_of(details));
    assert_eq!(grant_details(&fx), json_of(details));
    assert_eq!(r.audiences, uris(&[B]));
    assert_eq!(
        issued(&fx)[0].details["authorization_details_types"],
        "payment"
    );
}

#[test]
fn client_credentials_applies_the_same_checks_as_the_authorization_request() {
    let (fx, client) = setup();
    let go = |details: &str| {
        exchange(
            &fx,
            client.basic(),
            with_details(grant_request("client_credentials", Some("read")), details),
        )
    };
    assert_eq!(
        reason(go(r#"[{"type":"unknown"}]"#)),
        InvalidDetailsReason::UnsupportedType
    );
    assert_eq!(
        reason(go(r#"[{"type":"account"}]"#)),
        InvalidDetailsReason::TypeNotAllowedForClient
    );
    assert_eq!(
        reason(go(
            r#"[{"type":"payment","locations":["https://c.example"]}]"#
        )),
        InvalidDetailsReason::LocationNotAllowed
    );
    assert!(matches!(
        reason(go("[]")),
        InvalidDetailsReason::Malformed(_)
    ));
    assert!(fx.env.store.state().access_tokens.is_empty());
}

#[test]
fn jwt_bearer_accepts_elements() {
    const IDP: &str = "https://idp.example.com";
    const GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
    let (fx, _) = setup();
    let client = register(&fx, {
        let mut v = confidential(&[GrantType::JwtBearer]);
        v.access_token.audiences = uris(&[A, B]);
        v.client_id = None;
        v.authorization_details_types = Vec::new();
        v.redirect_uris = vec![];
        v
    });
    set_types(&fx, &client.id, &["payment"]);
    let key = key_with_kid("idp-1");
    block_on(fx.admin.register_issuer(
        &ctx(),
        RegisterIssuer {
            id: IssuerId::try_new(IDP.to_owned()).unwrap(),
            keys: komainu_domain::ClientKeys::Jwks(
                komainu_domain::JwksDocument::try_new(jwks_json(&[&key])).unwrap(),
            ),
            allowed_clients: [client.id.clone()].into(),
            software_statements_allowed: false,
        },
    ))
    .unwrap();
    block_on(fx.admin.map_subject(
        &ctx(),
        &IssuerId::try_new(IDP.to_owned()).unwrap(),
        ExternalSubject::try_new("u-1".to_owned()).unwrap(),
        &Username::try_new("alice".to_owned()).unwrap(),
    ))
    .unwrap();
    let details = r#"[{"type":"payment","locations":["https://a.example"]}]"#;
    let request = |jti: &str, details: &str| TokenRequest {
        assertion: Some(assertion_with(&fx, &key, IDP, "u-1", jti, ISSUER, 60)),
        authorization_details: Some(details.to_owned()),
        ..grant_request(GRANT, None)
    };
    let r = exchange(
        &fx,
        client.basic(),
        request("j-0", r#"[{"type":"account"}]"#),
    );
    assert_eq!(reason(r), InvalidDetailsReason::TypeNotAllowedForClient);
    let ok = exchange(&fx, client.basic(), request("j-1", details)).unwrap();
    assert_eq!(ok.authorization_details.to_json(), json_of(details));
    assert_eq!(ok.audiences, uris(&[A]));
    let state = fx.env.store.state();
    let grant = state
        .grants
        .values()
        .find(|g| g.client_id == client.id)
        .unwrap();
    assert_eq!(grant.authorization_details.to_json(), json_of(details));
}

// ---- audience (design §4.6) ----

#[test]
fn the_audience_follows_the_resource_and_the_locations() {
    let (fx, client) = setup();
    let cc = |request: TokenRequest| exchange(&fx, client.basic(), request);
    let base = || grant_request("client_credentials", Some("read"));
    let located = r#"[{"type":"payment","locations":["https://a.example"]}]"#;

    // Row 1: `resource` given. Its value wins and the locations are not added.
    let r = cc(with_details(with_resources(base(), &[B]), located)).unwrap();
    assert_eq!(r.audiences, uris(&[B]));
    assert_eq!(r.authorization_details.to_json(), json_of(located));

    // Row 2: no `resource`, locations given. The audience is the locations.
    let r = cc(with_details(base(), located)).unwrap();
    assert_eq!(r.audiences, uris(&[A]));

    // Row 3: neither. Two candidates is still `invalid_target`.
    let r = cc(with_details(base(), r#"[{"type":"payment"}]"#));
    match r {
        Err(TokenError::InvalidTarget(InvalidTargetReason::Required)) => {}
        other => panic!("expected invalid_target, got {other:?}"),
    }
}

#[test]
fn the_locations_are_the_audience_when_the_code_had_another_resource() {
    let (fx, client) = setup();
    let code = code_with_details(&fx, &client, DETAILS, &[("resource", B)]);
    let r = exchange(&fx, client.basic(), code_request(&code)).unwrap();
    assert_eq!(r.audiences, uris(&[A]));
}

#[test]
fn a_token_request_value_over_2048_bytes_is_too_large() {
    let (fx, client) = setup();
    let code = code_with_details(&fx, &client, DETAILS, &[]);
    let big = format!(r#"[{{"type":"payment","x":"{}"}}]"#, "x".repeat(2048));
    let r = exchange(&fx, client.basic(), with_details(code_request(&code), &big));
    assert_eq!(
        reason(r),
        InvalidDetailsReason::Malformed(InvalidAuthorizationDetails::TooLarge)
    );
}

#[test]
fn removing_a_location_from_the_allow_list_rejects_the_exchange() {
    let (fx, client) = setup();
    let code = code_with_details(&fx, &client, DETAILS, &[]);
    block_on(fx.admin.update_client(
        &ctx(),
        &client.id,
        ClientUpdate {
            access_token: AccessTokenUpdate {
                audiences: Some(uris(&[B])),
                ..Default::default()
            },
            ..ClientUpdate::default()
        },
    ))
    .unwrap();
    let r = exchange(&fx, client.basic(), code_request(&code));
    assert_eq!(reason(r), InvalidDetailsReason::LocationNotAllowed);
}

// ---- JWT access token ----

#[test]
fn a_jwt_access_token_carries_the_claim() {
    let (fx, _) = setup();
    let client = register(&fx, client_input(AccessTokenFormat::Jwt));
    set_types(&fx, &client.id, &["payment"]);
    let code = code_with_details(&fx, &client, DETAILS, &[]);
    let r = exchange(&fx, client.basic(), code_request(&code)).unwrap();
    let claims = decode(&fx, r.access_token.expose(), A);
    assert_eq!(claims["authorization_details"], json_of(DETAILS));

    // Without elements the claim is absent.
    let code = obtain_code(
        &fx,
        &client.id,
        "alice",
        &[("scope", "read"), ("resource", A)],
    );
    let r = exchange(&fx, client.basic(), code_request(&code)).unwrap();
    let claims = decode(&fx, r.access_token.expose(), A);
    assert!(claims.get("authorization_details").is_none());
}

fn decode(fx: &Fixture, token: &str, audience: &str) -> Value {
    let service = fx.env.deps.signing_keys.clone().unwrap();
    let jwks = JwkSet::from_json(&block_on(service.jwks_json()).unwrap()).unwrap();
    let validation = Validation::new(ISSUER, audience).require_typ("at+jwt");
    jwt::decode::<Value>(token, jwks.keys(), &validation, fx.env.clock.now())
        .unwrap()
        .claims
        .custom
}

use komainu_application::Clock;

// ---- Introspection ----

fn introspector() -> RegisterClient {
    RegisterClient {
        client_id: None,
        authorization_details_types: Vec::new(),
        introspection: IntrospectionSettings {
            allowed: true,
            resources: uris(&[A]),
            signed_response_alg: SigningAlgorithm::Rs256,
            encryption: None,
        },
        ..confidential(&ALL_GRANTS)
    }
}

fn request(token: &str) -> IntrospectionRequest {
    IntrospectionRequest {
        token: Some(token.to_owned()),
        ..IntrospectionRequest::default()
    }
}

#[test]
fn introspection_returns_the_elements_in_json_and_jwt() {
    for format in [AccessTokenFormat::Opaque, AccessTokenFormat::Jwt] {
        let (fx, _) = setup_format(format);
        let client = register(&fx, client_input(format));
        set_types(&fx, &client.id, &["payment"]);
        let rs = register(&fx, introspector());
        let code = code_with_details(&fx, &client, DETAILS, &[]);
        let r = exchange(
            &fx,
            client.basic(),
            with_details(with_resources(code_request(&code), &[A]), STATUS),
        )
        .unwrap();
        let access = r.access_token.expose().to_string();

        let got = match block_on(fx.token.introspect(&ctx(), rs.basic(), request(&access))).unwrap()
        {
            Introspection::Active(token) => token,
            Introspection::Inactive => panic!("expected active"),
        };
        assert_eq!(got.authorization_details.to_json(), json_of(STATUS));
        let plain = block_on(fx.token.introspect(&ctx(), rs.basic(), request(&access))).unwrap();
        let body = serde_json::to_value(&plain).unwrap();
        assert_eq!(body["authorization_details"], json_of(STATUS));
        // It is the last member.
        let text = serde_json::to_string(&plain).unwrap();
        assert!(text.ends_with(&format!(
            r#""authorization_details":{}}}"#,
            serde_json::to_string(&json_of(STATUS)).unwrap()
        )));

        let signed = block_on(
            fx.token
                .introspect_jwt(&ctx(), rs.basic(), request(&access)),
        )
        .unwrap();
        let service = fx.env.deps.signing_keys.clone().unwrap();
        let jwks = JwkSet::from_json(&block_on(service.jwks_json()).unwrap()).unwrap();
        let options = komainu_jose::jws::VerifyOptions::new()
            .require_typ(komainu_application::TOKEN_INTROSPECTION_JWT_TYP);
        let verified = komainu_jose::jws::verify(&signed.jwt, jwks.keys(), &options).unwrap();
        let payload: Value = serde_json::from_slice(&verified.payload).unwrap();
        assert_eq!(
            payload["token_introspection"]["authorization_details"],
            json_of(STATUS)
        );
    }
}

#[test]
fn introspection_without_elements_has_no_member() {
    let (fx, client) = setup();
    let rs = register(&fx, introspector());
    let code = obtain_code(
        &fx,
        &client.id,
        "alice",
        &[("scope", "read"), ("resource", A)],
    );
    let r = exchange(&fx, client.basic(), code_request(&code)).unwrap();
    let plain = block_on(
        fx.token
            .introspect(&ctx(), rs.basic(), request(r.access_token.expose())),
    )
    .unwrap();
    assert!(
        serde_json::to_value(&plain)
            .unwrap()
            .get("authorization_details")
            .is_none()
    );
}

// ---- Debug (N-2) ----

#[test]
fn the_debug_of_a_token_request_hides_the_elements() {
    let request = TokenRequest {
        authorization_details: Some(r#"[{"type":"payment","secret-marker":"x"}]"#.to_owned()),
        ..TokenRequest::default()
    };
    let debug = format!("{request:?}");
    assert!(
        debug.contains("authorization_details: Some([REDACTED])"),
        "{debug}"
    );
    assert!(!debug.contains("secret-marker"));
}
