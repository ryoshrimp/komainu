//! TokenService::introspect acceptance tests (token-introspection design §4.4, T3).

mod common;

use std::sync::Arc;

use common::*;
use komainu_application::{
    AuditActor, AuditEvent, AuditKind, AuditOutcome, ClientAuthentication, Introspection,
    IntrospectionError, IntrospectionRequest, RegisterClient, RevocationRequest,
    SignedIntrospection, SigningConfig, TOKEN_INTROSPECTION_JWT_TYP, TokenResponse,
    UnitOfWorkFactory,
};
use komainu_domain::{
    AccessTokenFormat, Client, ClientUpdate, GrantType, JweAlgorithm, JweEncryption, JweSettings,
    ResourceUri, SigningAlgorithm, SigningPolicy,
};
use komainu_jose::jwt::{self, Audience};
use komainu_testkit::{StaticJwksFetcher, TestEnv};

const API: &str = "https://api.example";
const API2: &str = "https://api2.example";

fn request(token: &str, hint: Option<&str>) -> IntrospectionRequest {
    IntrospectionRequest {
        token: Some(token.to_owned()),
        token_type_hint: hint.map(str::to_owned),
        ..IntrospectionRequest::default()
    }
}

fn introspect(
    fx: &Fixture,
    auth: ClientAuthentication,
    request: IntrospectionRequest,
) -> Result<Introspection, IntrospectionError> {
    block_on(fx.token.introspect(&ctx(), auth, request))
}

fn audit_of(fx: &Fixture, kind: AuditKind) -> Vec<AuditEvent> {
    fx.env
        .store
        .audit_events()
        .into_iter()
        .filter(|e| e.kind == kind)
        .collect()
}

fn audit_count(fx: &Fixture) -> usize {
    fx.env.store.audit_events().len()
}

fn access_of(tokens: &TokenResponse) -> String {
    tokens.access_token.expose().to_string()
}

fn introspector() -> RegisterClient {
    RegisterClient {
        client_id: None,
        authorization_details_types: Vec::new(),
        introspection_allowed: true,
        introspection_resources: vec![ResourceUri::try_new(API).unwrap()],
        ..confidential(&ALL_GRANTS)
    }
}

/// A target client whose tokens are meant for `API`.
fn target() -> RegisterClient {
    RegisterClient {
        client_id: None,
        authorization_details_types: Vec::new(),
        access_token_audiences: vec![ResourceUri::try_new(API).unwrap()],
        ..confidential(&ALL_GRANTS)
    }
}

/// An introspecting client, a target client with a user, and the target's tokens of one
/// authorization code exchange.
fn setup() -> (Fixture, Registered, Registered, TokenResponse) {
    let fx = Fixture::new();
    let rs = register(&fx, introspector());
    let client = register(&fx, target());
    create_user(&fx, "alice");
    let code = obtain_code(&fx, &client.id, "alice", &[("scope", "read")]);
    let tokens = exchange(&fx, client.basic(), code_request(&code)).unwrap();
    (fx, rs, client, tokens)
}

fn active(
    result: Result<Introspection, IntrospectionError>,
) -> komainu_application::IntrospectedToken {
    match result.unwrap() {
        Introspection::Active(token) => token,
        Introspection::Inactive => panic!("expected active"),
    }
}

fn assert_inactive(result: Result<Introspection, IntrospectionError>) {
    assert_eq!(result.unwrap(), Introspection::Inactive);
}

#[test]
fn opaque_access_token_is_active() {
    let (fx, rs, client, tokens) = setup();
    let access = access_of(&tokens);
    let info = block_on(fx.token.verify_access_token(&access))
        .unwrap()
        .unwrap();
    let got = active(introspect(&fx, rs.basic(), request(&access, None)));
    assert_eq!(got.scope, scopes("read"));
    assert_eq!(got.client_id, client.id);
    assert_eq!(got.subject, info.subject.unwrap().as_inner().to_string());
    assert_eq!(got.issued_at, info.issued_at);
    assert_eq!(got.expires_at, info.expires_at);
    assert_eq!(got.issuer, ISSUER);
    assert_eq!(got.audiences, [API]);
    assert_eq!(got.jti, None);
}

#[test]
fn only_a_token_for_the_callers_resources_is_active() {
    let fx = Fixture::new();
    let both = |resources: &[&str]| RegisterClient {
        client_id: None,
        introspection_resources: resources
            .iter()
            .map(|r| ResourceUri::try_new(*r).unwrap())
            .collect(),
        ..introspector()
    };
    let rs_a = register(&fx, both(&[API]));
    let rs_b = register(&fx, both(&[API2]));
    let client = register(
        &fx,
        RegisterClient {
            client_id: None,
            authorization_details_types: Vec::new(),
            access_token_audiences: vec![
                ResourceUri::try_new(API).unwrap(),
                ResourceUri::try_new(API2).unwrap(),
            ],
            ..confidential(&ALL_GRANTS)
        },
    );
    let issue = |resources: &[&str]| {
        let tokens = exchange(
            &fx,
            client.basic(),
            with_resources(grant_request("client_credentials", Some("read")), resources),
        )
        .unwrap();
        access_of(&tokens)
    };
    let both_token = issue(&[API, API2]);
    let b_only = issue(&[API2]);
    let got = active(introspect(&fx, rs_a.basic(), request(&both_token, None)));
    assert_eq!(got.audiences, [API, API2]);
    assert_inactive(introspect(&fx, rs_a.basic(), request(&b_only, None)));
    active(introspect(&fx, rs_b.basic(), request(&b_only, None)));
}

#[test]
fn a_token_without_audience_is_inactive() {
    let fx = Fixture::new();
    let rs = register(&fx, introspector());
    let client = register(&fx, confidential(&ALL_GRANTS));
    let tokens = exchange(
        &fx,
        client.basic(),
        grant_request("client_credentials", Some("read")),
    )
    .unwrap();
    assert_inactive(introspect(
        &fx,
        rs.basic(),
        request(&access_of(&tokens), None),
    ));
}

#[test]
fn a_caller_without_resources_sees_every_token_inactive() {
    let (fx, _, _, tokens) = setup();
    let rs = register(&fx, introspector());
    // A pre-feature client: introspection_allowed without resources, stored as is.
    let mut record = fx.env.store.state().clients[&rs.id].clone();
    record.introspection_resources = Vec::new();
    block_on(async {
        let mut uow = fx.env.store.begin().await.unwrap();
        uow.clients()
            .update(&Client::from_record(record))
            .await
            .unwrap();
        uow.commit().await.unwrap();
    });
    assert_inactive(introspect(
        &fx,
        rs.basic(),
        request(&access_of(&tokens), None),
    ));
}

#[test]
fn client_credentials_subject_is_the_client_id() {
    let (fx, rs, client, _) = setup();
    let tokens = exchange(
        &fx,
        client.basic(),
        grant_request("client_credentials", Some("read")),
    )
    .unwrap();
    let got = active(introspect(
        &fx,
        rs.basic(),
        request(&access_of(&tokens), None),
    ));
    assert_eq!(got.subject, client.id.as_inner().to_string());
}

#[test]
fn unknown_hint_is_ignored() {
    let (fx, rs, _, tokens) = setup();
    let access = access_of(&tokens);
    active(introspect(&fx, rs.basic(), request(&access, Some("bogus"))));
    active(introspect(
        &fx,
        rs.basic(),
        request(&access, Some("refresh_token")),
    ));
}

#[test]
fn inactive_tokens() {
    let (fx, rs, _, tokens) = setup();
    let refresh = tokens.refresh_token.as_ref().unwrap().expose().to_string();
    let unissued = "u".repeat(43);
    for token in [
        unissued.as_str(),
        "has a space",
        &"a".repeat(8193),
        &refresh,
    ] {
        assert_inactive(introspect(&fx, rs.basic(), request(token, None)));
    }
    assert_inactive(introspect(
        &fx,
        rs.basic(),
        request(&refresh, Some("refresh_token")),
    ));
}

#[test]
fn expired_token_is_inactive() {
    let (fx, rs, _, tokens) = setup();
    let access = access_of(&tokens);
    active(introspect(&fx, rs.basic(), request(&access, None)));
    fx.env.clock.advance(fx.env.deps.config.access_token_ttl);
    assert_inactive(introspect(&fx, rs.basic(), request(&access, None)));
}

#[test]
fn revoked_token_is_inactive() {
    let (fx, rs, client, tokens) = setup();
    let access = access_of(&tokens);
    block_on(fx.token.revoke(
        &ctx(),
        client.basic(),
        RevocationRequest {
            token: Some(access.clone()),
            ..RevocationRequest::default()
        },
    ))
    .unwrap();
    assert_inactive(introspect(&fx, rs.basic(), request(&access, None)));
}

#[test]
fn disabled_client_token_is_inactive() {
    let (fx, rs, client, tokens) = setup();
    block_on(fx.admin.disable_client(&ctx(), &client.id)).unwrap();
    assert_inactive(introspect(
        &fx,
        rs.basic(),
        request(&access_of(&tokens), None),
    ));
}

/// Asserts that exactly one more `not_allowed` event of `client` was appended.
fn assert_not_allowed_audited(fx: &Fixture, before: usize, client: &komainu_domain::ClientId) {
    let events = audit_of(fx, AuditKind::TokenIntrospectionNotAllowed);
    assert_eq!(events.len(), before + 1);
    let event = events.last().unwrap();
    assert_eq!(event.client_id.as_ref(), Some(client));
    assert_eq!(event.outcome, AuditOutcome::Failure);
    assert_eq!(event.actor, AuditActor::Client);
}

#[test]
fn not_allowed_client_is_invalid_client_and_audited() {
    let (fx, _, _, tokens) = setup();
    let access = access_of(&tokens);

    let basic = register(&fx, confidential(&ALL_GRANTS));
    let err = introspect(&fx, basic.basic(), request(&access, None)).unwrap_err();
    assert!(matches!(
        err,
        IntrospectionError::InvalidClient {
            basic_attempted: true
        }
    ));
    assert_not_allowed_audited(&fx, 0, &basic.id);

    let post = register(
        &fx,
        RegisterClient {
            client_id: None,
            authorization_details_types: Vec::new(),
            auth_method: komainu_domain::TokenEndpointAuthMethod::ClientSecretPost,
            ..confidential(&ALL_GRANTS)
        },
    );
    let err = introspect(&fx, post.post(), request(&access, None)).unwrap_err();
    assert!(matches!(
        err,
        IntrospectionError::InvalidClient {
            basic_attempted: false
        }
    ));
    assert_not_allowed_audited(&fx, 1, &post.id);
}

#[test]
fn public_client_is_invalid_client() {
    let fx = Fixture::with_config(config().with_allow_public_clients(true));
    let id = register_public(
        &fx,
        public(&[GrantType::AuthorizationCode, GrantType::RefreshToken]),
    );
    let err = introspect(
        &fx,
        ClientAuthentication::PublicId {
            client_id: id.as_inner().to_string(),
        },
        request(&"a".repeat(43), None),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        IntrospectionError::InvalidClient {
            basic_attempted: false
        }
    ));
    assert_not_allowed_audited(&fx, 0, &id);
    assert!(audit_of(&fx, AuditKind::ClientAuthenticationFailed).is_empty());
}

#[test]
fn wrong_secret_is_invalid_client_and_audited() {
    let (fx, rs, _, tokens) = setup();
    let bad = ClientAuthentication::Basic {
        client_id: rs.id.as_inner().to_string(),
        secret: komainu_domain::Secret::new("wrong".to_owned()),
    };
    let err = introspect(&fx, bad, request(&access_of(&tokens), None)).unwrap_err();
    assert!(matches!(err, IntrospectionError::InvalidClient { .. }));
    assert_eq!(
        audit_of(&fx, AuditKind::ClientAuthenticationFailed).len(),
        1
    );
}

#[test]
fn missing_or_duplicated_token_is_invalid_request() {
    let (fx, rs, _, tokens) = setup();
    let err = introspect(&fx, rs.basic(), IntrospectionRequest::default()).unwrap_err();
    assert!(matches!(err, IntrospectionError::InvalidRequest));
    let mut dup = request(&access_of(&tokens), None);
    dup.duplicated = vec!["token"];
    let err = introspect(&fx, rs.basic(), dup).unwrap_err();
    assert!(matches!(err, IntrospectionError::InvalidRequest));
}

#[test]
fn introspection_writes_no_audit() {
    let (fx, rs, _, tokens) = setup();
    let before = audit_count(&fx);
    active(introspect(
        &fx,
        rs.basic(),
        request(&access_of(&tokens), None),
    ));
    assert_inactive(introspect(&fx, rs.basic(), request(&"u".repeat(43), None)));
    assert_eq!(audit_count(&fx), before);
}

// ---- JWT access tokens ----

fn jwt_fixture() -> Fixture {
    let signing =
        SigningConfig::new(vec![SigningAlgorithm::Rs256], SigningPolicy::default()).unwrap();
    let env = TestEnv::new(config())
        .with_jwks_fetcher(Arc::new(StaticJwksFetcher::new()))
        .with_signing(signing);
    let fx = Fixture::with_env(env);
    let service = fx.env.deps.signing_keys.clone().unwrap();
    block_on(service.rotate_due(&ctx())).unwrap();
    fx
}

fn jwt_client(audiences: &[&str]) -> RegisterClient {
    RegisterClient {
        client_id: None,
        authorization_details_types: Vec::new(),
        access_token_format: AccessTokenFormat::Jwt,
        access_token_audiences: audiences
            .iter()
            .map(|a| ResourceUri::try_new(*a).unwrap())
            .collect(),
        access_token_signing_alg: SigningAlgorithm::Rs256,
        ..confidential(&ALL_GRANTS)
    }
}

fn jwt_token(fx: &Fixture, audiences: &[&str]) -> (Registered, String) {
    let client = register(fx, jwt_client(audiences));
    let tokens = exchange(
        fx,
        client.basic(),
        with_resources(grant_request("client_credentials", Some("read")), audiences),
    )
    .unwrap();
    let token = access_of(&tokens);
    (client, token)
}

#[test]
fn jwt_audiences_and_jti() {
    let fx = jwt_fixture();
    let rs = register(&fx, introspector());
    for audiences in [&[API, API2][..], &[API][..]] {
        let (_, token) = jwt_token(&fx, audiences);
        let peeked = jwt::peek_unverified(&token, 8192).unwrap();
        let expected = match peeked.aud.unwrap() {
            Audience::One(a) => vec![a],
            Audience::Many(v) => v,
        };
        assert_eq!(expected.len(), audiences.len());
        let got = active(introspect(&fx, rs.basic(), request(&token, None)));
        assert_eq!(got.audiences, expected);
        assert_eq!(got.jti, peeked.jti);
        assert!(got.jti.is_some());
    }
}

#[test]
fn jwt_for_another_resource_is_inactive() {
    let fx = jwt_fixture();
    let rs = register(&fx, introspector());
    let (_, token) = jwt_token(&fx, &[API2]);
    assert_inactive(introspect(&fx, rs.basic(), request(&token, None)));
}

#[test]
fn revoked_jwt_is_inactive() {
    let fx = jwt_fixture();
    let rs = register(&fx, introspector());
    let (client, token) = jwt_token(&fx, &[API]);
    active(introspect(&fx, rs.basic(), request(&token, None)));
    block_on(fx.token.revoke(
        &ctx(),
        client.basic(),
        RevocationRequest {
            token: Some(token.clone()),
            ..RevocationRequest::default()
        },
    ))
    .unwrap();
    assert_inactive(introspect(&fx, rs.basic(), request(&token, None)));
}

// ---- private_key_jwt ----

#[test]
fn assertion_aud_must_include_the_introspection_endpoint() {
    let (fx, _) = assertion_fixture();
    let key = key_with_kid("k1");
    let id = block_on(fx.admin.register_client(
        &ctx(),
        RegisterClient {
            client_id: None,
            authorization_details_types: Vec::new(),
            introspection_allowed: true,
            introspection_resources: vec![ResourceUri::try_new(API).unwrap()],
            ..private_key_jwt(jwks_keys(&[&key]))
        },
    ))
    .unwrap()
    .client
    .id;
    let target = register(&fx, target());
    let tokens = exchange(
        &fx,
        target.basic(),
        grant_request("client_credentials", Some("read")),
    )
    .unwrap();
    let access = access_of(&tokens);
    let make = |jti: &str, aud: &str| {
        let jwt = assertion_with(&fx, &key, id.as_inner(), id.as_inner(), jti, aud, 60);
        assertion_auth(None, jwt)
    };
    active(introspect(
        &fx,
        make("a1", &format!("{ISSUER}/introspect")),
        request(&access, None),
    ));
    let err = introspect(
        &fx,
        make("a2", &format!("{ISSUER}/revoke")),
        request(&access, None),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        IntrospectionError::InvalidClient {
            basic_attempted: false
        }
    ));
}

#[test]
fn a_fapi_client_assertion_for_introspect_needs_the_issuer_as_aud() {
    let (fx, _) = assertion_fixture();
    let key = komainu_jose::SigningKey::generate_es256().unwrap();
    let id = register_fapi2(&fx, &key);
    let cid = id.as_inner();
    for (jti, aud) in [
        ("i1", format!("{ISSUER}/introspect")),
        ("i2", format!("{ISSUER}/token")),
    ] {
        let jwt = assertion_with(&fx, &key, cid, cid, jti, &aud, 60);
        let err = introspect(&fx, assertion_auth(None, jwt), request("t", None)).unwrap_err();
        assert!(
            matches!(err, IntrospectionError::InvalidClient { .. }),
            "{aud}"
        );
    }
    assert_eq!(failure_reasons(&fx), ["audience", "audience"]);
    // The issuer passes the assertion check. The client may not introspect, so the request
    // still fails as `invalid_client`, but with no new `audience` failure in the audit log.
    let jwt = assertion_with(&fx, &key, cid, cid, "i3", ISSUER, 60);
    let result = introspect(&fx, assertion_auth(None, jwt), request("t", None));
    assert!(matches!(
        result,
        Err(IntrospectionError::InvalidClient { .. })
    ));
    assert_eq!(failure_reasons(&fx), ["audience", "audience"]);
}

// ---- JWT responses (RFC 9701) ----

fn introspect_jwt(
    fx: &Fixture,
    auth: ClientAuthentication,
    request: IntrospectionRequest,
) -> Result<SignedIntrospection, IntrospectionError> {
    block_on(fx.token.introspect_jwt(&ctx(), auth, request))
}

/// An environment signing with `algorithms`, with their keys created.
fn response_env(algorithms: &[SigningAlgorithm]) -> Fixture {
    let signing = SigningConfig::new(algorithms.to_vec(), SigningPolicy::default()).unwrap();
    let env = TestEnv::new(config())
        .with_jwks_fetcher(Arc::new(StaticJwksFetcher::new()))
        .with_signing(signing);
    let fx = Fixture::with_env(env);
    let service = fx.env.deps.signing_keys.clone().unwrap();
    block_on(service.rotate_due(&ctx())).unwrap();
    fx
}

fn introspector_with(alg: SigningAlgorithm) -> RegisterClient {
    RegisterClient {
        client_id: None,
        authorization_details_types: Vec::new(),
        introspection_signed_response_alg: alg,
        ..introspector()
    }
}

fn json_part(token: &str, index: usize) -> serde_json::Map<String, serde_json::Value> {
    use base64::Engine;
    let raw = token.split('.').nth(index).unwrap();
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(raw)
        .unwrap();
    match serde_json::from_slice(&bytes).unwrap() {
        serde_json::Value::Object(map) => map,
        other => panic!("not an object: {other}"),
    }
}

/// Verifies the signature and `typ`, and returns the header and payload.
fn verify_response(
    fx: &Fixture,
    jwt: &str,
) -> (
    serde_json::Map<String, serde_json::Value>,
    serde_json::Map<String, serde_json::Value>,
) {
    let service = fx.env.deps.signing_keys.clone().unwrap();
    let jwks = komainu_jose::JwkSet::from_json(&block_on(service.jwks_json()).unwrap()).unwrap();
    let options = komainu_jose::jws::VerifyOptions::new().require_typ(TOKEN_INTROSPECTION_JWT_TYP);
    komainu_jose::jws::verify(jwt, jwks.keys(), &options).unwrap();
    (json_part(jwt, 0), json_part(jwt, 1))
}

/// An introspector with `alg` and a token to look up, in an environment signing with both.
fn response_setup(alg: SigningAlgorithm) -> (Fixture, Registered, Registered, String) {
    let fx = response_env(&[SigningAlgorithm::Es256, SigningAlgorithm::Rs256]);
    let rs = register(&fx, introspector_with(alg));
    let client = register(&fx, target());
    create_user(&fx, "alice");
    let code = obtain_code(&fx, &client.id, "alice", &[("scope", "read")]);
    let tokens = exchange(&fx, client.basic(), code_request(&code)).unwrap();
    let access = access_of(&tokens);
    (fx, rs, client, access)
}

#[test]
fn jwt_response_for_an_active_token() {
    let (fx, rs, _, access) = response_setup(SigningAlgorithm::Rs256);
    let signed = introspect_jwt(&fx, rs.basic(), request(&access, None)).unwrap();
    let plain = introspect(&fx, rs.basic(), request(&access, None)).unwrap();
    assert_eq!(signed.introspection, plain);
    let (header, payload) = verify_response(&fx, &signed.jwt);
    assert_eq!(header["alg"], "RS256");
    assert_eq!(header["typ"], "token-introspection+jwt");
    assert!(header.contains_key("kid"));
    assert_eq!(header.len(), 3, "{header:?}");
    let mut keys: Vec<_> = payload.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["aud", "iat", "iss", "token_introspection"]);
    assert_eq!(payload["aud"], rs.id.as_inner().as_str());
    assert_eq!(payload["iss"], ISSUER);
    assert!(payload["iat"].is_i64());
    assert_eq!(
        payload["token_introspection"],
        serde_json::to_value(&plain).unwrap()
    );
    let payload_json = serde_json::to_string(&payload).unwrap();
    assert!(!payload_json.contains(&access), "{payload_json}");
}

#[test]
fn jwt_response_for_a_token_of_another_resource_is_inactive() {
    let (fx, _, _, access) = response_setup(SigningAlgorithm::Rs256);
    let other = register(
        &fx,
        RegisterClient {
            client_id: None,
            authorization_details_types: Vec::new(),
            introspection_resources: vec![ResourceUri::try_new(API2).unwrap()],
            ..introspector_with(SigningAlgorithm::Rs256)
        },
    );
    let signed = introspect_jwt(&fx, other.basic(), request(&access, None)).unwrap();
    assert_eq!(signed.introspection, Introspection::Inactive);
}

#[test]
fn jwt_response_uses_the_clients_algorithm() {
    let (fx, rs, _, access) = response_setup(SigningAlgorithm::Es256);
    let signed = introspect_jwt(&fx, rs.basic(), request(&access, None)).unwrap();
    let (header, _) = verify_response(&fx, &signed.jwt);
    assert_eq!(header["alg"], "ES256");
}

#[test]
fn jwt_response_for_an_unissued_token_is_inactive() {
    let (fx, rs, _, _) = response_setup(SigningAlgorithm::Rs256);
    let signed = introspect_jwt(&fx, rs.basic(), request(&"u".repeat(43), None)).unwrap();
    assert_eq!(signed.introspection, Introspection::Inactive);
    let (_, payload) = verify_response(&fx, &signed.jwt);
    assert_eq!(
        payload["token_introspection"],
        serde_json::json!({ "active": false })
    );
}

#[test]
fn jwt_response_with_a_disabled_algorithm_is_a_server_error() {
    let fx = response_env(&[SigningAlgorithm::Es256]);
    let rs = register(&fx, introspector_with(SigningAlgorithm::Es256));
    // A stored mismatch, as left by a signing config that later dropped the algorithm.
    let mut record = fx.env.store.state().clients[&rs.id].clone();
    record.introspection_signed_response_alg = SigningAlgorithm::Rs256;
    block_on(async {
        let mut uow = fx.env.store.begin().await.unwrap();
        uow.clients()
            .update(&Client::from_record(record))
            .await
            .unwrap();
        uow.commit().await.unwrap();
    });
    let client = register(&fx, target());
    create_user(&fx, "alice");
    let code = obtain_code(&fx, &client.id, "alice", &[("scope", "read")]);
    let issued = access_of(&exchange(&fx, client.basic(), code_request(&code)).unwrap());
    for token in ["u".repeat(43), "has a space".to_owned(), issued] {
        let err = introspect_jwt(&fx, rs.basic(), request(&token, None)).unwrap_err();
        match err {
            IntrospectionError::Server(e) => {
                let message = e.to_string();
                assert!(message.contains("not enabled"), "{message}");
                assert!(message.contains("RS256"), "{message}");
            }
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn jwt_response_without_signing_is_a_server_error() {
    let (fx, rs, _, tokens) = setup();
    let err = introspect_jwt(&fx, rs.basic(), request(&access_of(&tokens), None)).unwrap_err();
    match err {
        IntrospectionError::Server(e) => {
            let message = e.to_string();
            assert!(message.contains("not configured"), "{message}");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn jwt_response_for_a_client_not_allowed_to_introspect_is_invalid_client() {
    let fx = Fixture::new();
    let client = register(&fx, confidential(&ALL_GRANTS));
    let err = introspect_jwt(&fx, client.basic(), request(&"a".repeat(43), None)).unwrap_err();
    assert!(
        matches!(err, IntrospectionError::InvalidClient { .. }),
        "{err:?}"
    );
}

#[test]
fn no_credentials_is_invalid_request_without_audit() {
    let (fx, _, _, tokens) = setup();
    let before = audit_count(&fx);
    let access = access_of(&tokens);
    let err = introspect(&fx, ClientAuthentication::None, request(&access, None)).unwrap_err();
    assert!(matches!(err, IntrospectionError::InvalidRequest), "{err:?}");
    let err = introspect_jwt(&fx, ClientAuthentication::None, request(&access, None)).unwrap_err();
    assert!(matches!(err, IntrospectionError::InvalidRequest), "{err:?}");
    assert_eq!(audit_count(&fx), before);
}

#[test]
fn jwt_response_for_a_dpop_bound_token_has_token_type_and_cnf() {
    let (fx, rs, client, _) = response_setup(SigningAlgorithm::Rs256);
    let key = DpopKey::new();
    let proof = key.proof("j1", fx.env.deps.clock.now().unix_timestamp(), None);
    let tokens = exchange(
        &fx,
        client.basic(),
        with_dpop(grant_request("client_credentials", Some("read")), proof),
    )
    .unwrap();
    let access = access_of(&tokens);
    let signed = introspect_jwt(&fx, rs.basic(), request(&access, None)).unwrap();
    let (_, payload) = verify_response(&fx, &signed.jwt);
    let inner = &payload["token_introspection"];
    assert_eq!(inner["active"], true);
    assert_eq!(inner["token_type"], "DPoP");
    assert_eq!(inner["cnf"]["jkt"], key.jkt);
}

// ---- encrypted responses (jwe design, T7) ----

fn encrypting_introspector(keys: komainu_domain::ClientKeys) -> RegisterClient {
    RegisterClient {
        keys: Some(keys),
        introspection_encryption: Some(JweSettings {
            alg: JweAlgorithm::EcdhEs,
            enc: JweEncryption::A256Gcm,
        }),
        ..introspector_with(SigningAlgorithm::Rs256)
    }
}

fn issue_for(fx: &Fixture) -> String {
    let client = register(fx, target());
    create_user(fx, "alice");
    let code = obtain_code(fx, &client.id, "alice", &[("scope", "read")]);
    access_of(&exchange(fx, client.basic(), code_request(&code)).unwrap())
}

#[test]
fn jwt_response_is_encrypted_to_the_clients_key() {
    let fx = response_env(&[SigningAlgorithm::Es256, SigningAlgorithm::Rs256]);
    let key = komainu_jose::jwe::DecryptionKey::generate_p256(
        komainu_jose::jwe::KeyManagementAlgorithm::EcdhEs,
    )
    .unwrap()
    .with_kid(komainu_jose::Kid::try_new("rs-1".to_owned()).unwrap());
    let set = serde_json::json!({ "keys": [key.public_jwk()] });
    let keys = komainu_domain::ClientKeys::Jwks(
        komainu_domain::JwksDocument::try_new(set.to_string()).unwrap(),
    );
    let rs = register(&fx, encrypting_introspector(keys));
    let access = issue_for(&fx);
    let signed = introspect_jwt(&fx, rs.basic(), request(&access, None)).unwrap();
    let plain = introspect(&fx, rs.basic(), request(&access, None)).unwrap();
    assert_eq!(signed.introspection, plain);
    assert_eq!(signed.jwt.matches('.').count(), 4, "not a JWE");
    let opened = komainu_jose::jwe::decrypt(
        &signed.jwt,
        &key,
        &[komainu_jose::jwe::ContentEncryptionAlgorithm::A256Gcm],
    )
    .unwrap();
    assert_eq!(opened.header.cty.as_deref(), Some("JWT"));
    assert_eq!(opened.header.typ, None);
    assert_eq!(
        opened.header.alg,
        komainu_jose::jwe::KeyManagementAlgorithm::EcdhEs
    );
    assert_eq!(
        opened.header.kid,
        Some(komainu_jose::Kid::try_new("rs-1".to_owned()).unwrap())
    );
    let inner = String::from_utf8(opened.plaintext.to_vec()).unwrap();
    let (header, payload) = verify_response(&fx, &inner);
    assert_eq!(header["typ"], "token-introspection+jwt");
    assert_eq!(
        payload["token_introspection"],
        serde_json::to_value(&plain).unwrap()
    );
    assert!(!signed.jwt.contains(&access));
}

#[test]
fn plain_clients_keep_the_signed_response() {
    let (fx, rs, _, access) = response_setup(SigningAlgorithm::Rs256);
    let signed = introspect_jwt(&fx, rs.basic(), request(&access, None)).unwrap();
    assert_eq!(signed.jwt.matches('.').count(), 2);
}

#[test]
fn unresolvable_encryption_key_is_a_server_error_without_audit() {
    let fx = response_env(&[SigningAlgorithm::Es256, SigningAlgorithm::Rs256]);
    let rs = register(&fx, encrypting_introspector(unreachable_rs_keys()));
    let access = issue_for(&fx);
    let before = audit_count(&fx);
    let err = introspect_jwt(&fx, rs.basic(), request(&access, None)).unwrap_err();
    assert!(matches!(err, IntrospectionError::Server(_)), "{err:?}");
    assert_eq!(audit_count(&fx), before);
}

#[test]
fn encryption_needs_keys_and_can_be_removed() {
    let fx = response_env(&[SigningAlgorithm::Es256, SigningAlgorithm::Rs256]);
    let settings = JweSettings {
        alg: JweAlgorithm::EcdhEs,
        enc: JweEncryption::A256Gcm,
    };
    let no_keys = RegisterClient {
        introspection_encryption: Some(settings),
        ..introspector()
    };
    let err = block_on(fx.admin.register_client(&ctx(), no_keys)).unwrap_err();
    assert!(
        matches!(err, komainu_application::AdminError::Invalid(_)),
        "{err:?}"
    );
    let (_, keys) = ecdh_rs_keys();
    let rs = register(&fx, encrypting_introspector(keys));
    let off = ClientUpdate {
        introspection_encryption: Some(None),
        ..ClientUpdate::default()
    };
    let view = block_on(fx.admin.update_client(&ctx(), &rs.id, off)).unwrap();
    assert_eq!(view.introspection_encryption, None);
}
