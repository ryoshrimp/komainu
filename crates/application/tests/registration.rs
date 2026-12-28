//! Dynamic client registration (RFC 7591) and client configuration (RFC 7592).

mod common;

use common::*;
use komainu_application::{
    AuditActor, AuditKind, ClientAuthentication, ClientInformation, IssueInitialAccessToken,
    RegistrationError, RegistrationErrorCode, RegistrationMode, RegistrationPolicy,
    RegistrationRequest, RegistrationService, TokenResponse,
};
use komainu_domain::{
    AccessTokenFormat, AuthorizationDetailType, ClientId, ClientKeys, ClientOrigin, ClientStatus,
    GrantStatus, IntrospectionUpdate, OpaqueToken, ResourceUri, Secret, SecurityProfile,
    SigningAlgorithm, TokenEndpointAuthMethod,
};
use serde_json::{Value, json};

const BASE: &str = "https://as.example.com/register";

fn open_fixture() -> (Fixture, RegistrationService) {
    fixture_with(RegistrationPolicy::new(RegistrationMode::Open), config())
}

fn fixture_with(
    policy: RegistrationPolicy,
    config: komainu_application::ApplicationConfig,
) -> (Fixture, RegistrationService) {
    let fx = Fixture::with_config(config.with_registration(policy));
    let service = RegistrationService::new(fx.env.deps.clone());
    (fx, service)
}

fn request(value: Value) -> RegistrationRequest {
    RegistrationRequest {
        members: value.as_object().cloned().unwrap(),
    }
}

fn minimal() -> Value {
    json!({ "redirect_uris": [REDIRECT] })
}

fn register(
    service: &RegistrationService,
    value: Value,
) -> Result<ClientInformation, RegistrationError> {
    block_on(service.register(&ctx(), request(value), None, BASE))
}

fn string(info: &ClientInformation, name: &str) -> String {
    info.body[name].as_str().unwrap().to_owned()
}

fn token(info: &ClientInformation) -> OpaqueToken {
    OpaqueToken::try_new(Secret::new(string(info, "registration_access_token"))).unwrap()
}

fn client_id(info: &ClientInformation) -> String {
    string(info, "client_id")
}

fn read(
    service: &RegistrationService,
    id: &str,
    token: &OpaqueToken,
) -> Result<ClientInformation, RegistrationError> {
    block_on(service.read(&ctx(), id, token, BASE))
}

fn update(
    service: &RegistrationService,
    id: &str,
    token: &OpaqueToken,
    value: Value,
) -> Result<ClientInformation, RegistrationError> {
    block_on(service.update(&ctx(), id, token, request(value), BASE))
}

fn code_of(error: RegistrationError) -> RegistrationErrorCode {
    match error {
        RegistrationError::Invalid { code, .. } => code,
        other => panic!("not an Invalid error: {other:?}"),
    }
}

fn assert_metadata_error(result: Result<ClientInformation, RegistrationError>) {
    assert_eq!(
        code_of(result.unwrap_err()),
        RegistrationErrorCode::InvalidClientMetadata
    );
}

fn rejection_reasons(fx: &Fixture) -> Vec<String> {
    fx.env
        .store
        .audit_events()
        .into_iter()
        .filter(|e| e.kind == AuditKind::RegistrationRejected)
        .map(|e| e.details["reason"].clone())
        .collect()
}

fn issue(fx: &Fixture, max_uses: Option<u32>) -> OpaqueToken {
    block_on(fx.admin.issue_initial_access_token(
        &ctx(),
        IssueInitialAccessToken {
            label: "ci".to_owned(),
            expires_at: None,
            max_uses,
        },
    ))
    .unwrap()
    .token
}

fn initial_fixture() -> (Fixture, RegistrationService) {
    fixture_with(
        RegistrationPolicy::new(RegistrationMode::InitialAccessToken),
        config(),
    )
}

#[test]
fn disabled_mode_refuses_every_operation() {
    let fx = Fixture::new();
    let service = RegistrationService::new(fx.env.deps.clone());
    assert!(matches!(
        register(&service, minimal()),
        Err(RegistrationError::Disabled)
    ));
    let token = OpaqueToken::try_new(Secret::new("a".repeat(43))).unwrap();
    assert!(matches!(
        read(&service, "x", &token),
        Err(RegistrationError::Disabled)
    ));
    assert!(matches!(
        update(&service, "x", &token, minimal()),
        Err(RegistrationError::Disabled)
    ));
    assert!(matches!(
        block_on(service.delete(&ctx(), "x", &token)),
        Err(RegistrationError::Disabled)
    ));
}

#[test]
fn initial_access_token_is_required_and_counted() {
    let (fx, service) = initial_fixture();
    assert!(matches!(
        register(&service, minimal()),
        Err(RegistrationError::InvalidToken)
    ));
    let unknown = OpaqueToken::try_new(Secret::new("b".repeat(43))).unwrap();
    let with =
        |t: &OpaqueToken| block_on(service.register(&ctx(), request(minimal()), Some(t), BASE));
    assert!(matches!(
        with(&unknown),
        Err(RegistrationError::InvalidToken)
    ));

    let valid = issue(&fx, Some(1));
    with(&valid).unwrap();
    let uses: Vec<u32> = fx
        .env
        .store
        .state()
        .initial_access_tokens
        .values()
        .map(|t| t.uses)
        .collect();
    assert_eq!(uses, vec![1]);
    // Exhausted.
    assert!(matches!(with(&valid), Err(RegistrationError::InvalidToken)));

    let revoked = issue(&fx, None);
    let id = *fx
        .env
        .store
        .state()
        .initial_access_tokens
        .iter()
        .find(|(_, t)| t.token_hash == revoked.hash())
        .unwrap()
        .0;
    block_on(fx.admin.revoke_initial_access_token(&ctx(), id)).unwrap();
    assert!(matches!(
        with(&revoked),
        Err(RegistrationError::InvalidToken)
    ));

    assert_eq!(
        rejection_reasons(&fx),
        vec!["missing", "not_found", "exhausted", "revoked"]
    );
    let event = fx
        .env
        .store
        .audit_events()
        .into_iter()
        .find(|e| e.kind == AuditKind::RegistrationRejected)
        .unwrap();
    assert_eq!(event.actor, AuditActor::Client);
}

#[test]
fn open_mode_ignores_the_initial_access_token() {
    let (_fx, service) = open_fixture();
    let bogus = OpaqueToken::try_new(Secret::new("c".repeat(43))).unwrap();
    block_on(service.register(&ctx(), request(minimal()), Some(&bogus), BASE)).unwrap();
}

#[test]
fn defaults_are_applied() {
    let (fx, service) = open_fixture();
    let info = register(&service, minimal()).unwrap();
    let id = client_id(&info);
    assert_eq!(info.body["grant_types"], json!(["authorization_code"]));
    assert_eq!(info.body["response_types"], json!(["code"]));
    assert_eq!(
        info.body["token_endpoint_auth_method"],
        json!("client_secret_basic")
    );
    assert_eq!(info.body["scope"], json!("read write"));
    assert_eq!(info.body["client_name"], json!(id));
    assert_eq!(info.body["client_secret_expires_at"], json!(0));
    assert_eq!(
        string(&info, "registration_client_uri"),
        format!("{BASE}/{id}")
    );
    assert!(info.body.contains_key("client_secret"));
    assert!(info.body.contains_key("client_id_issued_at"));

    let record = fx.env.store.state().clients[&ClientId::try_new(id).unwrap()].clone();
    assert_eq!(record.origin, ClientOrigin::Dynamic);
    assert!(!record.skip_consent);
    let events = fx.env.store.audit_events();
    assert_eq!(events.last().unwrap().kind, AuditKind::ClientRegistered);
    assert_eq!(events.last().unwrap().actor, AuditActor::Client);
}

#[test]
fn public_client_is_refused_unless_allowed() {
    let body = json!({ "redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none" });
    let (_fx, service) = open_fixture();
    assert_metadata_error(register(&service, body.clone()));

    let (_fx, service) = fixture_with(
        RegistrationPolicy::new(RegistrationMode::Open),
        config().with_allow_public_clients(true),
    );
    let info = register(&service, body).unwrap();
    assert!(!info.body.contains_key("client_secret"));
    assert!(!info.body.contains_key("client_secret_expires_at"));
}

#[test]
fn redirect_uri_errors() {
    let (_fx, service) = open_fixture();
    let err = register(
        &service,
        json!({ "redirect_uris": ["http://app.example/cb"] }),
    )
    .unwrap_err();
    assert_eq!(code_of(err), RegistrationErrorCode::InvalidRedirectUri);
    let err = register(&service, json!({})).unwrap_err();
    assert_eq!(code_of(err), RegistrationErrorCode::InvalidRedirectUri);
    let err = register(&service, json!({ "redirect_uris": "x" })).unwrap_err();
    assert_eq!(code_of(err), RegistrationErrorCode::InvalidRedirectUri);
    // Loopback http is for native (public) clients.
    let (_fx, service) = fixture_with(
        RegistrationPolicy::new(RegistrationMode::Open),
        config().with_allow_public_clients(true),
    );
    register(
        &service,
        json!({
            "redirect_uris": ["http://127.0.0.1:8080/cb"],
            "token_endpoint_auth_method": "none"
        }),
    )
    .unwrap();
}

#[test]
fn unsupported_values_are_invalid_client_metadata() {
    let (_fx, service) = open_fixture();
    let with = |extra: Value| {
        let mut body = minimal();
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().cloned().unwrap());
        body
    };
    // jwt-bearer is not available to dynamic clients.
    assert_metadata_error(register(
        &service,
        with(
            json!({ "grant_types": ["authorization_code", "urn:ietf:params:oauth:grant-type:jwt-bearer"] }),
        ),
    ));
    // Neither is device_code.
    let error = register(
        &service,
        with(json!({
            "grant_types": ["authorization_code", "urn:ietf:params:oauth:grant-type:device_code"]
        })),
    )
    .unwrap_err();
    assert!(
        format!("{error:?}")
            .contains("grant type is not supported: urn:ietf:params:oauth:grant-type:device_code"),
        "{error:?}"
    );
    assert_metadata_error(Err(error));
    // Extension names are not registered (pre-authorized_code: see its own test).
    for extra in [
        json!({ "grant_types": ["authorization_code", "urn:example:grant"] }),
        json!({ "token_endpoint_auth_method": "attest_jwt_client_auth" }),
    ] {
        assert_metadata_error(register(&service, with(extra)));
    }
    // jwks and jwks_uri together.
    assert_metadata_error(register(
        &service,
        with(json!({
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks": { "keys": [] },
            "jwks_uri": "https://client.example.com/jwks"
        })),
    ));
    assert_metadata_error(register(
        &service,
        with(json!({ "token_endpoint_auth_method": "private_key_jwt" })),
    ));
    assert_metadata_error(register(&service, with(json!({ "scope": "admin" }))));
    assert_metadata_error(register(&service, with(json!({ "grant_types": "x" }))));
    assert_metadata_error(register(
        &service,
        with(json!({ "response_types": ["token"] })),
    ));
    assert_metadata_error(register(&service, with(json!({ "client_name": 1 }))));
    assert_metadata_error(register(
        &service,
        with(json!({ "tos_uri": "http://x.example" })),
    ));
}

#[test]
fn private_key_jwt_with_jwks_and_ignored_members() {
    let (fx, service) = open_fixture();
    let key = key_with_kid("k1");
    let jwks: Value = serde_json::from_str(&jwks_json(&[&key])).unwrap();
    let info = register(
        &service,
        json!({
            "grant_types": ["client_credentials"],
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks": jwks,
            "skip_consent": true,
            "client_id": "chosen",
            "client_secret": "x",
            "unknown_member": 1
        }),
    )
    .unwrap();
    assert!(!info.body.contains_key("client_secret"));
    assert!(!info.body.contains_key("unknown_member"));
    assert_ne!(client_id(&info), "chosen");
    assert_eq!(info.body["jwks"], jwks);
    let id = ClientId::try_new(client_id(&info)).unwrap();
    let record = fx.env.store.state().clients[&id].clone();
    assert!(!record.skip_consent);
    assert!(matches!(record.keys, Some(ClientKeys::Jwks(_))));
    assert_eq!(record.auth_method, TokenEndpointAuthMethod::PrivateKeyJwt);
}

#[test]
fn language_tagged_members_round_trip() {
    let (_fx, service) = open_fixture();
    let info = register(
        &service,
        json!({
            "redirect_uris": [REDIRECT],
            "client_name": "App",
            "client_name#ja": "アプリ",
            "client_name#JA-jp": "アプリJP",
            "client_uri#en": "https://app.example/en",
            "contacts": ["ops@example.com"]
        }),
    )
    .unwrap();
    assert_eq!(info.body["client_name"], json!("App"));
    assert_eq!(info.body["client_name#ja"], json!("アプリ"));
    assert_eq!(info.body["client_name#ja-jp"], json!("アプリJP"));
    assert_eq!(info.body["client_uri#en"], json!("https://app.example/en"));
    assert_eq!(info.body["contacts"], json!(["ops@example.com"]));

    assert_metadata_error(register(
        &service,
        json!({
            "redirect_uris": [REDIRECT],
            "client_name#ja": "a",
            "client_name#JA": "b"
        }),
    ));
}

#[test]
fn read_returns_the_same_registration_access_token() {
    let (_fx, service) = open_fixture();
    let info = register(&service, minimal()).unwrap();
    let id = client_id(&info);
    let rat = token(&info);
    let again = read(&service, &id, &rat).unwrap();
    assert_eq!(
        again.body["registration_access_token"],
        info.body["registration_access_token"]
    );
    assert!(!again.body.contains_key("client_secret"));
}

#[test]
fn read_refuses_other_tokens_and_unusable_clients() {
    let (fx, service) = open_fixture();
    let a = register(&service, minimal()).unwrap();
    let b = register(&service, minimal()).unwrap();
    // Another client's token.
    assert!(matches!(
        read(&service, &client_id(&a), &token(&b)),
        Err(RegistrationError::InvalidToken)
    ));
    // Not a client id at all.
    assert!(matches!(
        read(&service, "bad id", &token(&a)),
        Err(RegistrationError::InvalidToken)
    ));

    // An administrator-registered client has no registration access token.
    let admin_client = register_client(&fx);
    assert!(matches!(
        read(&service, admin_client.id.as_inner(), &token(&a)),
        Err(RegistrationError::InvalidToken)
    ));

    // Disabled.
    let id_a = ClientId::try_new(client_id(&a)).unwrap();
    block_on(fx.admin.disable_client(&ctx(), &id_a)).unwrap();
    assert!(matches!(
        read(&service, id_a.as_inner(), &token(&a)),
        Err(RegistrationError::InvalidToken)
    ));

    // Deleted.
    let id_b = client_id(&b);
    block_on(service.delete(&ctx(), &id_b, &token(&b))).unwrap();
    assert!(matches!(
        read(&service, &id_b, &token(&b)),
        Err(RegistrationError::InvalidToken)
    ));
}

fn register_client(fx: &Fixture) -> Registered {
    common::register(fx, confidential(&ALL_GRANTS))
}

#[test]
fn update_rotates_the_registration_access_token() {
    let (_fx, service) = open_fixture();
    let info = register(&service, minimal()).unwrap();
    let id = client_id(&info);
    let old = token(&info);

    // Echoing the read response back succeeds.
    let echoed = read(&service, &id, &old).unwrap();
    let updated = update(&service, &id, &old, Value::Object(echoed.body)).unwrap();
    let new = token(&updated);
    assert_ne!(new.expose(), old.expose());
    assert!(matches!(
        read(&service, &id, &old),
        Err(RegistrationError::InvalidToken)
    ));
    read(&service, &id, &new).unwrap();

    // Replaces the whole metadata.
    let renamed = update(
        &service,
        &id,
        &new,
        json!({
            "client_id": id,
            "redirect_uris": [REDIRECT],
            "client_name": "Renamed",
            "scope": "read"
        }),
    )
    .unwrap();
    assert_eq!(renamed.body["client_name"], json!("Renamed"));
    assert_eq!(renamed.body["scope"], json!("read"));
}

#[test]
fn update_validates_client_id_secret_and_family() {
    let (_fx, service) = open_fixture();
    let info = register(&service, minimal()).unwrap();
    let id = client_id(&info);
    let rat = token(&info);
    let secret = string(&info, "client_secret");

    assert_metadata_error(update(&service, &id, &rat, minimal()));
    assert_metadata_error(update(
        &service,
        &id,
        &rat,
        json!({ "client_id": "other", "redirect_uris": [REDIRECT] }),
    ));
    assert_metadata_error(update(
        &service,
        &id,
        &rat,
        json!({ "client_id": id, "client_secret": "wrong", "redirect_uris": [REDIRECT] }),
    ));
    update(
        &service,
        &id,
        &rat,
        json!({ "client_id": id, "client_secret": secret, "redirect_uris": [REDIRECT] }),
    )
    .unwrap();
    // Only the successful call rotated the token.
    assert!(matches!(
        read(&service, &id, &rat),
        Err(RegistrationError::InvalidToken)
    ));
}

#[test]
fn update_cannot_change_the_client_family() {
    let (_fx, service) = fixture_with(
        RegistrationPolicy::new(RegistrationMode::Open),
        config().with_allow_public_clients(true),
    );
    let info = register(&service, minimal()).unwrap();
    let id = client_id(&info);
    let rat = token(&info);
    assert_metadata_error(update(
        &service,
        &id,
        &rat,
        json!({
            "client_id": id,
            "redirect_uris": [REDIRECT],
            "token_endpoint_auth_method": "none"
        }),
    ));
    let key = key_with_kid("k1");
    let jwks: Value = serde_json::from_str(&jwks_json(&[&key])).unwrap();
    assert_metadata_error(update(
        &service,
        &id,
        &rat,
        json!({
            "client_id": id,
            "redirect_uris": [REDIRECT],
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks": jwks
        }),
    ));
    // The failed updates did not rotate the token.
    read(&service, &id, &rat).unwrap();
}

#[test]
fn delete_revokes_grants_and_the_token() {
    let (fx, service) = open_fixture();
    let info = register(&service, json!({ "grant_types": ["client_credentials"] })).unwrap();
    let id = client_id(&info);
    let rat = token(&info);
    let auth = komainu_application::ClientAuthentication::Basic {
        client_id: id.clone(),
        secret: Secret::new(string(&info, "client_secret")),
    };
    exchange(&fx, auth, grant_request("client_credentials", None)).unwrap();
    assert!(!fx.env.store.state().grants.is_empty());

    block_on(service.delete(&ctx(), &id, &rat)).unwrap();
    let state = fx.env.store.state();
    let key = ClientId::try_new(id.clone()).unwrap();
    assert_eq!(state.clients[&key].status, ClientStatus::Deleted);
    assert!(
        state
            .grants
            .values()
            .all(|g| g.status != GrantStatus::Active)
    );
    let kinds: Vec<_> = fx
        .env
        .store
        .audit_events()
        .into_iter()
        .map(|e| e.kind)
        .collect();
    assert!(kinds.contains(&AuditKind::ClientDeleted));
    assert!(matches!(
        read(&service, &id, &rat),
        Err(RegistrationError::InvalidToken)
    ));
}

// ---- security_profile (FAPI mode; fapi2-mode design §5.3) -------------------------------

fn fapi2_jwks() -> Value {
    serde_json::from_str(&jwks_json(&[&key_with_kid("k1")])).unwrap()
}

fn fapi2_request(extra: Value) -> Value {
    let mut v = json!({
        "redirect_uris": [REDIRECT],
        "security_profile": "fapi2",
        "jwks": fapi2_jwks(),
    });
    v.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    v
}

#[test]
fn fapi2_defaults_are_applied() {
    let (fx, service) = open_fixture();
    let info = register(&service, fapi2_request(json!({}))).unwrap();
    assert_eq!(info.body["security_profile"], "fapi2");
    assert_eq!(info.body["token_endpoint_auth_method"], "private_key_jwt");
    assert_eq!(info.body["dpop_bound_access_tokens"], true);
    assert_eq!(info.body["require_pushed_authorization_requests"], true);
    let id = ClientId::try_new(client_id(&info)).unwrap();
    let record = fx.env.store.state().clients[&id].clone();
    assert_eq!(record.auth_method, TokenEndpointAuthMethod::PrivateKeyJwt);
    assert!(record.access_token.dpop_bound);
    assert!(record.authorization.require_pushed_requests);
    assert_eq!(record.access_token.signing_alg, SigningAlgorithm::Es256);
    assert_eq!(
        record.introspection.signed_response_alg,
        SigningAlgorithm::Es256
    );
    assert_eq!(record.security_profile, Some(SecurityProfile::Fapi2));
    let rat = token(&info);
    let read = read(&service, &client_id(&info), &rat).unwrap();
    assert_eq!(read.body["security_profile"], "fapi2");
    // Without the member the response does not carry it.
    let plain = register(&service, minimal()).unwrap();
    assert!(!plain.body.contains_key("security_profile"));
}

#[test]
fn fapi2_violations_are_invalid_client_metadata() {
    let (_fx, service) = open_fixture();
    for extra in [
        json!({ "token_endpoint_auth_method": "client_secret_basic", "jwks": null }),
        json!({ "dpop_bound_access_tokens": false }),
        json!({ "require_pushed_authorization_requests": false }),
        // private_key_jwt without keys.
        json!({ "jwks": null }),
    ] {
        let mut v = fapi2_request(json!({}));
        for (k, val) in extra.as_object().unwrap() {
            if val.is_null() {
                v.as_object_mut().unwrap().remove(k);
            } else {
                v[k] = val.clone();
            }
        }
        assert_metadata_error(register(&service, v));
    }
    for profile in [json!("fapi3"), json!("FAPI2"), json!(1)] {
        assert_metadata_error(register(
            &service,
            fapi2_request(json!({ "security_profile": profile })),
        ));
    }
}

#[test]
fn fapi2_cannot_be_removed_by_update() {
    let (_fx, service) = open_fixture();
    let info = register(&service, fapi2_request(json!({}))).unwrap();
    let id = client_id(&info);
    let rat = token(&info);
    let err = update(
        &service,
        &id,
        &rat,
        json!({ "client_id": id, "redirect_uris": [REDIRECT] }),
    )
    .unwrap_err();
    match err {
        RegistrationError::Invalid { code, description } => {
            assert_eq!(code, RegistrationErrorCode::InvalidClientMetadata);
            assert_eq!(description, "invalid security_profile: cannot be removed");
        }
        other => panic!("unexpected {other:?}"),
    }
    let mut body = fapi2_request(json!({ "client_id": id }));
    body["client_name"] = json!("Renamed");
    let info = update(&service, &id, &rat, body).unwrap();
    assert_eq!(info.body["security_profile"], "fapi2");
}

#[test]
fn fapi2_needs_es256_signing_for_jwt_access_tokens() {
    let policy = RegistrationPolicy::new(RegistrationMode::Open)
        .with_access_token_audiences(vec![ResourceUri::try_new("https://api.example").unwrap()])
        .with_access_token_format(AccessTokenFormat::Jwt)
        .with_access_token_signing_alg(SigningAlgorithm::Rs256);
    let signing = |algs: Vec<SigningAlgorithm>| {
        komainu_application::SigningConfig::new(algs, komainu_domain::SigningPolicy::default())
            .unwrap()
    };
    let build = |algs| {
        let env = komainu_testkit::TestEnv::new(config().with_registration(policy.clone()))
            .with_signing(signing(algs));
        let fx = Fixture::with_env(env);
        let service = RegistrationService::new(fx.env.deps.clone());
        (fx, service)
    };
    let (_fx, service) = build(vec![SigningAlgorithm::Rs256]);
    assert_metadata_error(register(&service, fapi2_request(json!({}))));
    // A client without a profile is not affected.
    register(&service, minimal()).unwrap();
    let (_fx, service) = build(vec![SigningAlgorithm::Rs256, SigningAlgorithm::Es256]);
    register(&service, fapi2_request(json!({}))).unwrap();
}

mod software_statement {
    use std::collections::BTreeSet;

    use komainu_application::{Clock, RegisterClient, RegisterIssuer};
    use komainu_domain::GrantType;
    use komainu_domain::{IssuerId, JwksDocument};
    use komainu_jose::SigningKey;
    use komainu_jose::jws::{self, SignOptions};

    use super::*;

    const IDP: &str = "https://idp.example.com";

    struct Env {
        fx: Fixture,
        service: RegistrationService,
        key: SigningKey,
    }

    fn setup_with(allowed: bool) -> Env {
        let (fx, service) = open_fixture();
        let key = key_with_kid("ssa-1");
        // Without software statements, an issuer needs at least one allowed client.
        let allowed_clients = if allowed {
            BTreeSet::new()
        } else {
            BTreeSet::from([common::register(
                &fx,
                RegisterClient {
                    client_id: None,
                    authorization_details_types: Vec::new(),
                    redirect_uris: vec![],
                    ..confidential(&[GrantType::JwtBearer])
                },
            )
            .id])
        };
        block_on(fx.admin.register_issuer(
            &ctx(),
            RegisterIssuer {
                id: IssuerId::try_new(IDP.to_owned()).unwrap(),
                keys: komainu_domain::ClientKeys::Jwks(
                    JwksDocument::try_new(jwks_json(&[&key])).unwrap(),
                ),
                allowed_clients,
                software_statements_allowed: allowed,
            },
        ))
        .unwrap();
        Env { fx, service, key }
    }

    fn setup() -> Env {
        setup_with(true)
    }

    /// Signs `claims` (an object) with `iss` added unless it is already there.
    fn sign_with(key: &SigningKey, mut claims: Value) -> String {
        let map = claims.as_object_mut().unwrap();
        map.entry("iss").or_insert(json!(IDP));
        map.entry("software_id").or_insert(json!("app-1"));
        jws::sign(claims.to_string().as_bytes(), key, &SignOptions::new()).unwrap()
    }

    fn sign_typ(key: &SigningKey, typ: &str) -> String {
        let claims = json!({ "iss": IDP, "software_id": "app-1" });
        jws::sign(
            claims.to_string().as_bytes(),
            key,
            &SignOptions::new().typ(typ),
        )
        .unwrap()
    }

    fn now(env: &Env) -> i64 {
        env.fx.env.clock.now().unix_timestamp()
    }

    fn with_statement(statement: &str) -> Value {
        json!({ "redirect_uris": [REDIRECT], "client_name": "From request", "software_statement": statement })
    }

    fn assert_code(
        result: Result<ClientInformation, RegistrationError>,
        want: RegistrationErrorCode,
        reason: &str,
        env: &Env,
    ) {
        assert_eq!(code_of(result.unwrap_err()), want);
        assert_eq!(rejection_reasons(&env.fx), vec![reason]);
    }

    fn assert_invalid(env: &Env, statement: &str) {
        assert_code(
            register(&env.service, with_statement(statement)),
            RegistrationErrorCode::InvalidSoftwareStatement,
            "software_statement_invalid",
            env,
        );
    }

    #[test]
    fn claims_override_request_members_and_the_statement_is_returned() {
        let env = setup();
        let statement = sign_with(
            &env.key,
            json!({
                "client_name": "From SSA",
                "redirect_uris": ["https://ssa.example/cb"],
                "exp": now(&env) + 600,
                "nbf": now(&env) - 10,
                "jti": "x",
            }),
        );
        let info = register(&env.service, with_statement(&statement)).unwrap();
        assert_eq!(string(&info, "client_name"), "From SSA");
        assert_eq!(
            info.body["redirect_uris"],
            json!(["https://ssa.example/cb"])
        );
        assert_eq!(string(&info, "software_statement"), statement);
        assert!(rejection_reasons(&env.fx).is_empty());
    }

    #[test]
    fn base_name_claim_drops_request_language_variants() {
        let env = setup();
        let statement = sign_with(&env.key, json!({ "client_name": "From SSA" }));
        let info = register(
            &env.service,
            json!({
                "redirect_uris": [REDIRECT],
                "client_name#ja": "request",
                "software_statement": statement,
            }),
        )
        .unwrap();
        assert_eq!(string(&info, "client_name"), "From SSA");
        assert!(info.body.get("client_name#ja").is_none());
    }

    #[test]
    fn unknown_disabled_or_not_allowed_issuer_is_unapproved() {
        let unapproved = |env: &Env, statement: &str| {
            assert_code(
                register(&env.service, with_statement(statement)),
                RegistrationErrorCode::UnapprovedSoftwareStatement,
                "software_statement_unapproved",
                env,
            );
        };
        let env = setup();
        let other = key_with_kid("other");
        unapproved(
            &env,
            &sign_with(&other, json!({ "iss": "https://unknown.example" })),
        );

        let env = setup_with(false);
        unapproved(&env, &sign_with(&env.key, json!({})));

        let env = setup();
        block_on(
            env.fx
                .admin
                .disable_issuer(&ctx(), &IssuerId::try_new(IDP.to_owned()).unwrap()),
        )
        .unwrap();
        unapproved(&env, &sign_with(&env.key, json!({})));
    }

    #[test]
    fn bad_signature_is_refused() {
        let env = setup();
        assert_invalid(&env, &sign_with(&key_with_kid("ssa-1"), json!({})));
    }

    #[test]
    fn alg_none_is_refused() {
        use base64::Engine;
        let env = setup();
        let b64 = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
        let statement = format!(
            "{}.{}.{}",
            b64(r#"{"alg":"none"}"#),
            b64(&json!({ "iss": IDP, "client_name": "x" }).to_string()),
            b64("sig")
        );
        assert_invalid(&env, &statement);
    }

    #[test]
    fn time_claims_are_checked() {
        for claim in [
            json!({ "exp": 1 }),
            json!({ "nbf": i64::from(i32::MAX) * 100 }),
            json!({ "iat": i64::from(i32::MAX) * 100 }),
            json!({ "exp": "soon" }),
        ] {
            let env = setup();
            let t = now(&env);
            let mut claim = claim;
            // Relative to the fixture clock.
            if let Some(v) = claim.get_mut("exp").filter(|v| v.is_i64()) {
                *v = json!(t - 1);
            }
            for name in ["nbf", "iat"] {
                if let Some(v) = claim.get_mut(name) {
                    *v = json!(t + 3600);
                }
            }
            assert_invalid(&env, &sign_with(&env.key, claim));
        }
    }

    #[test]
    fn statements_must_look_like_software_statements() {
        for claims in [
            json!({ "software_id": "" }),
            json!({ "software_id": 1 }),
            json!({ "sub": "alice" }),
            json!({ "aud": "https://as.example.com" }),
        ] {
            let env = setup();
            assert_invalid(&env, &sign_with(&env.key, claims));
        }
        // No `software_id` at all.
        let env = setup();
        let statement = jws::sign(
            json!({ "iss": IDP }).to_string().as_bytes(),
            &env.key,
            &SignOptions::new(),
        )
        .unwrap();
        assert_invalid(&env, &statement);
        // Another `typ`.
        let env = setup();
        assert_invalid(&env, &sign_typ(&env.key, "at+jwt"));
    }

    #[test]
    fn typ_jwt_and_software_statement_are_accepted() {
        for typ in [
            "JWT",
            "jwt",
            "software-statement+jwt",
            "Software-Statement+JWT",
        ] {
            let env = setup();
            let statement = sign_typ(&env.key, typ);
            register(&env.service, with_statement(&statement)).unwrap();
        }
    }

    #[test]
    fn time_boundaries() {
        let env = setup();
        let t = now(&env);
        let ok =
            |claims: Value| register(&env.service, with_statement(&sign_with(&env.key, claims)));
        // `nbf` and `iat` up to now + 60 s are accepted; `exp` must be after now.
        ok(json!({ "nbf": t + 60, "iat": t + 60, "exp": t + 1 })).unwrap();
        assert_eq!(
            code_of(ok(json!({ "exp": t })).unwrap_err()),
            RegistrationErrorCode::InvalidSoftwareStatement
        );
        assert_eq!(
            code_of(ok(json!({ "nbf": t + 61 })).unwrap_err()),
            RegistrationErrorCode::InvalidSoftwareStatement
        );
        assert_eq!(
            code_of(ok(json!({ "iat": t + 61 })).unwrap_err()),
            RegistrationErrorCode::InvalidSoftwareStatement
        );
    }

    #[test]
    fn fractional_times_are_rounded_down() {
        let env = setup();
        let t = now(&env);
        #[expect(clippy::cast_precision_loss, reason = "a Unix time is small")]
        let half = |secs: i64| secs as f64 + 0.5;
        let ok =
            |claims: Value| register(&env.service, with_statement(&sign_with(&env.key, claims)));
        ok(json!({ "nbf": half(t + 60), "iat": half(t + 60), "exp": half(t + 1) })).unwrap();
        // `exp` is rounded down to now.
        assert_eq!(
            code_of(ok(json!({ "exp": half(t) })).unwrap_err()),
            RegistrationErrorCode::InvalidSoftwareStatement
        );
    }

    #[test]
    fn the_largest_statement_within_16_kib_is_accepted() {
        let env = setup();
        let build = |pad: usize| sign_with(&env.key, json!({ "x": "a".repeat(pad) }));
        // Grow until the next step would exceed the limit (a length of exactly 16384 may not
        // be reachable with unpadded base64).
        let mut pad = 16 * 1024 * 3 / 4 - 200;
        while build(pad + 1).len() <= 16 * 1024 {
            pad += 1;
        }
        let statement = build(pad);
        assert!((16 * 1024 - 2..=16 * 1024).contains(&statement.len()));
        register(&env.service, with_statement(&statement)).unwrap();
        assert_invalid(&env, &build(pad + 3));
    }

    #[test]
    fn oversized_statement_is_refused() {
        let env = setup();
        let statement = sign_with(&env.key, json!({ "client_name": "x".repeat(17 * 1024) }));
        assert!(statement.len() > 16 * 1024);
        assert_invalid(&env, &statement);
    }

    #[test]
    fn server_decided_claims_are_refused() {
        for name in [
            "client_id",
            "registration_access_token",
            "software_statement",
        ] {
            let env = setup();
            assert_invalid(&env, &sign_with(&env.key, json!({ name: "x" })));
        }
    }

    #[test]
    fn non_jws_members_are_refused() {
        let env = setup();
        assert_invalid(&env, "a.b.c");
        let result = register(
            &env.service,
            json!({ "redirect_uris": [REDIRECT], "software_statement": 1 }),
        );
        assert_eq!(
            code_of(result.unwrap_err()),
            RegistrationErrorCode::InvalidSoftwareStatement
        );
        assert_eq!(rejection_reasons(&env.fx).len(), 2);
    }

    #[test]
    fn update_verifies_again_and_drops_a_missing_statement() {
        let env = setup();
        let statement = sign_with(&env.key, json!({ "client_name": "From SSA" }));
        let info = register(&env.service, with_statement(&statement)).unwrap();
        let id = client_id(&info);
        let rat = token(&info);
        let body = |extra: Value| {
            let mut v = json!({ "client_id": id, "redirect_uris": [REDIRECT] });
            v.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            v
        };
        let info = update(
            &env.service,
            &id,
            &rat,
            body(json!({ "software_statement": statement })),
        )
        .unwrap();
        assert_eq!(string(&info, "software_statement"), statement);
        // The registration access token is rotated on every update.
        let rat = token(&info);
        let bad = sign_with(&key_with_kid("x"), json!({}));
        let err = update(
            &env.service,
            &id,
            &rat,
            body(json!({ "software_statement": bad })),
        )
        .unwrap_err();
        assert_eq!(
            code_of(err),
            RegistrationErrorCode::InvalidSoftwareStatement
        );
        // A rejected update leaves the token usable.
        let info = update(&env.service, &id, &rat, body(json!({}))).unwrap();
        assert!(info.body.get("software_statement").is_none());
    }

    /// An RS256 key trusted by the issuer (added next to the ES256 one).
    fn rs256_env() -> (Env, SigningKey) {
        let env = setup();
        let rsa = SigningKey::generate_rsa(komainu_jose::RsaKeySize::Bits2048)
            .unwrap()
            .with_kid(komainu_jose::Kid::try_new("ssa-rs".to_owned()).unwrap());
        block_on(env.fx.admin.update_issuer(
            &ctx(),
            &IssuerId::try_new(IDP.to_owned()).unwrap(),
            komainu_domain::TrustedIssuerUpdate {
                keys: Some(komainu_domain::ClientKeys::Jwks(
                    JwksDocument::try_new(jwks_json(&[&env.key, &rsa])).unwrap(),
                )),
                ..Default::default()
            },
        ))
        .unwrap();
        (env, rsa)
    }

    #[test]
    fn fapi2_accepts_only_es256_statements() {
        let (env, rsa) = rs256_env();
        let claims = json!({ "security_profile": "fapi2", "jwks": super::fapi2_jwks() });
        let rs = sign_with(&rsa, claims.clone());
        assert_invalid(&env, &rs);
        // An ES256 statement can carry the profile.
        let es = sign_with(&env.key, claims);
        let info = register(&env.service, with_statement(&es)).unwrap();
        assert_eq!(info.body["security_profile"], "fapi2");
        // Without the profile an RS256 statement still passes.
        let plain = sign_with(&rsa, json!({}));
        register(&env.service, with_statement(&plain)).unwrap();
    }

    #[test]
    fn fapi2_update_refuses_an_rs256_statement() {
        let (env, rsa) = rs256_env();
        let es = sign_with(
            &env.key,
            json!({ "security_profile": "fapi2", "jwks": super::fapi2_jwks() }),
        );
        let info = register(&env.service, with_statement(&es)).unwrap();
        let id = client_id(&info);
        let rat = token(&info);
        let rs = sign_with(
            &rsa,
            json!({ "security_profile": "fapi2", "jwks": super::fapi2_jwks() }),
        );
        let mut body = with_statement(&rs);
        body["client_id"] = json!(id);
        let err = update(&env.service, &id, &rat, body).unwrap_err();
        assert_eq!(
            code_of(err),
            RegistrationErrorCode::InvalidSoftwareStatement
        );
        assert_eq!(
            rejection_reasons(&env.fx),
            vec!["software_statement_invalid"]
        );
    }

    #[test]
    fn missing_statement_is_refused_when_required() {
        let (fx, service) = fixture_with(
            RegistrationPolicy::new(RegistrationMode::Open).with_require_software_statement(true),
            config(),
        );
        let err = register(&service, minimal()).unwrap_err();
        assert_eq!(
            code_of(err),
            RegistrationErrorCode::InvalidSoftwareStatement
        );
        assert_eq!(rejection_reasons(&fx), vec!["software_statement_invalid"]);
    }
}

#[test]
fn pre_authorized_code_needs_credential_datasets() {
    use komainu_application::{
        BoxFuture, CredentialDatasetError, CredentialDatasetRequest, CredentialDatasets,
    };
    use std::sync::Arc;

    struct Datasets;
    impl CredentialDatasets for Datasets {
        fn credential_configuration_ids(&self) -> Vec<String> {
            vec!["identity_sd_jwt".to_owned()]
        }

        fn credential_identifiers<'a>(
            &'a self,
            _request: CredentialDatasetRequest<'a>,
        ) -> BoxFuture<'a, Result<Vec<String>, CredentialDatasetError>> {
            Box::pin(async { Ok(vec!["ds-1".to_owned()]) })
        }
    }

    let body = json!({
        "grant_types": ["urn:ietf:params:oauth:grant-type:pre-authorized_code"],
        "response_types": []
    });
    let (_fx, service) = open_fixture();
    assert_metadata_error(register(&service, body.clone()));

    let config = config().with_registration(RegistrationPolicy::new(RegistrationMode::Open));
    let fx = Fixture::with_env(
        komainu_testkit::TestEnv::new(config).with_credential_datasets(Arc::new(Datasets)),
    );
    let service = RegistrationService::new(fx.env.deps.clone());
    let info = register(&service, body).unwrap();
    assert_eq!(
        info.body["grant_types"],
        json!(["urn:ietf:params:oauth:grant-type:pre-authorized_code"])
    );
    // `response_types` follows the grant types: `["code"]` needs `authorization_code`.
    assert_metadata_error(register(
        &service,
        json!({
            "grant_types": ["urn:ietf:params:oauth:grant-type:pre-authorized_code"],
            "response_types": ["code"]
        }),
    ));
}

#[test]
fn grants_are_deduplicated() {
    let (_fx, service) = open_fixture();
    let info = register(
        &service,
        json!({
            "redirect_uris": [REDIRECT],
            "grant_types": ["authorization_code", "refresh_token", "refresh_token"]
        }),
    )
    .unwrap();
    assert_eq!(
        info.body["grant_types"],
        json!(["authorization_code", "refresh_token"])
    );
}

#[test]
fn invalid_metadata_does_not_consume_the_initial_access_token() {
    let (fx, service) = initial_fixture();
    let valid = issue(&fx, Some(1));
    let err = block_on(service.register(
        &ctx(),
        request(json!({ "redirect_uris": [REDIRECT], "scope": "admin" })),
        Some(&valid),
        BASE,
    ))
    .unwrap_err();
    assert_eq!(code_of(err), RegistrationErrorCode::InvalidClientMetadata);
    let uses: Vec<u32> = fx
        .env
        .store
        .state()
        .initial_access_tokens
        .values()
        .map(|t| t.uses)
        .collect();
    assert_eq!(uses, vec![0]);
}

#[test]
fn update_requires_a_software_statement_when_configured() {
    let (fx, service) = fixture_with(RegistrationPolicy::new(RegistrationMode::Open), config());
    let info = register(&service, minimal()).unwrap();
    let id = client_id(&info);
    let rat = token(&info);
    // Switch the policy on for the same store.
    let strict = RegistrationService::new({
        let mut deps = fx.env.deps.clone();
        deps.config = std::sync::Arc::new((*deps.config).clone().with_registration(
            RegistrationPolicy::new(RegistrationMode::Open).with_require_software_statement(true),
        ));
        deps
    });
    let err = update(
        &strict,
        &id,
        &rat,
        json!({ "client_id": id, "redirect_uris": [REDIRECT] }),
    )
    .unwrap_err();
    assert_eq!(
        code_of(err),
        RegistrationErrorCode::InvalidSoftwareStatement
    );
    let event = fx
        .env
        .store
        .audit_events()
        .into_iter()
        .find(|e| e.kind == AuditKind::RegistrationRejected)
        .unwrap();
    assert_eq!(event.client_id.unwrap().as_inner(), id.as_str());
}

#[test]
fn update_and_delete_refuse_other_tokens_and_unusable_clients() {
    let (fx, service) = open_fixture();
    let a = register(&service, minimal()).unwrap();
    let b = register(&service, minimal()).unwrap();
    let (id_a, id_b) = (client_id(&a), client_id(&b));
    let body = |id: &str| json!({ "client_id": id, "redirect_uris": [REDIRECT] });

    // Another client's token.
    assert!(matches!(
        update(&service, &id_a, &token(&b), body(&id_a)),
        Err(RegistrationError::InvalidToken)
    ));
    assert!(matches!(
        block_on(service.delete(&ctx(), &id_a, &token(&b))),
        Err(RegistrationError::InvalidToken)
    ));

    // Disabled.
    block_on(
        fx.admin
            .disable_client(&ctx(), &ClientId::try_new(id_a.clone()).unwrap()),
    )
    .unwrap();
    assert!(matches!(
        update(&service, &id_a, &token(&a), body(&id_a)),
        Err(RegistrationError::InvalidToken)
    ));
    assert!(matches!(
        block_on(service.delete(&ctx(), &id_a, &token(&a))),
        Err(RegistrationError::InvalidToken)
    ));

    // Deleted.
    block_on(service.delete(&ctx(), &id_b, &token(&b))).unwrap();
    assert!(matches!(
        update(&service, &id_b, &token(&b), body(&id_b)),
        Err(RegistrationError::InvalidToken)
    ));
    assert!(matches!(
        block_on(service.delete(&ctx(), &id_b, &token(&b))),
        Err(RegistrationError::InvalidToken)
    ));
}

// ---- JWT access tokens (jwt-access-token-for-dcr-cimd F-1, F-3, F-4, F-5) ----

fn jwt_policy(alg: SigningAlgorithm) -> RegistrationPolicy {
    RegistrationPolicy::new(RegistrationMode::Open)
        .with_access_token_audiences(vec![ResourceUri::try_new("https://api.example").unwrap()])
        .with_access_token_format(AccessTokenFormat::Jwt)
        .with_access_token_signing_alg(alg)
}

fn signing_fixture(policy: RegistrationPolicy) -> (Fixture, RegistrationService) {
    let fx = Fixture::with_env(rotated_signing_env(config().with_registration(policy)));
    let service = RegistrationService::new(fx.env.deps.clone());
    (fx, service)
}

fn with_refresh() -> Value {
    json!({
        "redirect_uris": [REDIRECT],
        "grant_types": ["authorization_code", "refresh_token"],
    })
}

fn row_format(fx: &Fixture, info: &ClientInformation) -> (AccessTokenFormat, SigningAlgorithm) {
    let id = ClientId::try_new(client_id(info)).unwrap();
    let record = fx.env.store.state().clients[&id].clone();
    (record.access_token.format, record.access_token.signing_alg)
}

fn authentication(info: &ClientInformation) -> ClientAuthentication {
    ClientAuthentication::Basic {
        client_id: client_id(info),
        secret: Secret::new(string(info, "client_secret")),
    }
}

fn first_tokens(fx: &Fixture, info: &ClientInformation) -> TokenResponse {
    create_user(fx, "alice");
    let id = ClientId::try_new(client_id(info)).unwrap();
    let code = obtain_code(fx, &id, "alice", &[]);
    exchange(fx, authentication(info), code_request(&code)).unwrap()
}

#[test]
fn a_jwt_policy_issues_jwt_access_tokens_to_dynamic_clients() {
    let (fx, service) = signing_fixture(jwt_policy(SigningAlgorithm::Es256));
    let info = register(&service, with_refresh()).unwrap();
    assert_eq!(
        row_format(&fx, &info),
        (AccessTokenFormat::Jwt, SigningAlgorithm::Es256)
    );
    let tokens = first_tokens(&fx, &info);
    let token = tokens.access_token.expose().to_string();
    let header = jws_part(&token, 0);
    assert_eq!(header["typ"], "at+jwt");
    assert_eq!(header["alg"], "ES256");
    assert_eq!(jws_part(&token, 1)["aud"], "https://api.example");
}

#[test]
fn the_jwt_algorithm_follows_the_policy() {
    let (fx, service) = signing_fixture(jwt_policy(SigningAlgorithm::Rs256));
    let info = register(&service, with_refresh()).unwrap();
    let tokens = first_tokens(&fx, &info);
    let token = tokens.access_token.expose().to_string();
    assert_eq!(jws_part(&token, 0)["alg"], "RS256");
}

#[test]
fn the_default_policy_registers_opaque_rs256_clients() {
    let (fx, service) = open_fixture();
    let info = register(&service, minimal()).unwrap();
    assert_eq!(
        row_format(&fx, &info),
        (AccessTokenFormat::Opaque, SigningAlgorithm::Rs256)
    );
    let policy = RegistrationPolicy::new(RegistrationMode::Open);
    assert_eq!(policy.access_token_format, AccessTokenFormat::Opaque);
    assert_eq!(policy.access_token_signing_alg, SigningAlgorithm::Es256);
}

#[test]
fn an_opaque_policy_fixes_the_algorithm_to_rs256() {
    let policy =
        jwt_policy(SigningAlgorithm::Es256).with_access_token_format(AccessTokenFormat::Opaque);
    let (fx, service) = fixture_with(policy, config());
    let info = register(&service, minimal()).unwrap();
    assert_eq!(
        row_format(&fx, &info),
        (AccessTokenFormat::Opaque, SigningAlgorithm::Rs256)
    );
}

#[test]
fn put_switches_the_format_and_keeps_the_grant() {
    // Opaque first.
    let opaque = RegistrationPolicy::new(RegistrationMode::Open)
        .with_access_token_audiences(vec![ResourceUri::try_new("https://api.example").unwrap()]);
    let (fx, service) = signing_fixture(opaque);
    let info = register(&service, with_refresh()).unwrap();
    let first = first_tokens(&fx, &info);
    assert_eq!(first.access_token.expose().matches('.').count(), 0);
    let refresh = first.refresh_token.as_ref().unwrap().expose().to_string();

    // The policy changes; the store stays.
    let new_config = (*fx.env.deps.config)
        .clone()
        .with_registration(jwt_policy(SigningAlgorithm::Es256));
    let service = RegistrationService::new(reconfigured(&fx, new_config));
    let id = client_id(&info);
    let echoed = read(&service, &id, &token(&info)).unwrap();
    let updated = update(&service, &id, &token(&info), Value::Object(echoed.body)).unwrap();
    assert_eq!(
        row_format(&fx, &updated),
        (AccessTokenFormat::Jwt, SigningAlgorithm::Es256)
    );

    // The old refresh token still works and now yields a JWT.
    let next = exchange(&fx, authentication(&info), refresh_request(&refresh, None)).unwrap();
    let header = jws_part(next.access_token.expose(), 0);
    assert_eq!(header["typ"], "at+jwt");
}

#[test]
fn private_use_redirect_uri_is_rejected_by_default() {
    const MESSAGE: &str =
        "client invariant violated: private-use redirect_uri schemes are not allowed";
    let description = |error: RegistrationError| match error {
        RegistrationError::Invalid {
            code, description, ..
        } => {
            assert_eq!(code, RegistrationErrorCode::InvalidRedirectUri);
            description
        }
        other => panic!("not an Invalid error: {other:?}"),
    };
    let (_fx, service) = fixture_with(
        RegistrationPolicy::new(RegistrationMode::Open),
        config().with_allow_public_clients(true),
    );
    let err = register(
        &service,
        json!({ "redirect_uris": ["com.example.app:/cb"], "token_endpoint_auth_method": "none" }),
    )
    .unwrap_err();
    assert_eq!(description(err), MESSAGE);

    let info = register(
        &service,
        json!({ "redirect_uris": ["https://app.example/cb"], "token_endpoint_auth_method": "none" }),
    )
    .unwrap();
    let err = update(
        &service,
        &client_id(&info),
        &token(&info),
        json!({
            "client_id": client_id(&info),
            "redirect_uris": ["com.example.app:/cb"],
            "token_endpoint_auth_method": "none"
        }),
    )
    .unwrap_err();
    assert_eq!(description(err), MESSAGE);
}

#[test]
fn private_use_redirect_uri_is_accepted_when_allowed() {
    let (_fx, service) = fixture_with(
        RegistrationPolicy::new(RegistrationMode::Open),
        config()
            .with_allow_public_clients(true)
            .with_allow_private_use_redirect_schemes(true),
    );
    register(
        &service,
        json!({ "redirect_uris": ["com.example.app:/cb"], "token_endpoint_auth_method": "none" }),
    )
    .unwrap();
}

fn payment_config() -> komainu_application::ApplicationConfig {
    let definition = |t: &str| komainu_application::AuthorizationDetailTypeDefinition {
        detail_type: AuthorizationDetailType::try_new(t).unwrap(),
        description: t.to_owned(),
    };
    config().with_authorization_details_types(vec![definition("payment"), definition("account")])
}

fn kind(t: &str) -> AuthorizationDetailType {
    AuthorizationDetailType::try_new(t).unwrap()
}

#[test]
fn authorization_details_types_are_registered_updated_and_returned() {
    let (fx, service) = fixture_with(
        RegistrationPolicy::new(RegistrationMode::Open),
        payment_config(),
    );

    // Omitted: empty.
    let plain = register(&service, minimal()).unwrap();
    assert_eq!(plain.body["authorization_details_types"], json!([]));

    let mut body = minimal();
    body["authorization_details_types"] = json!(["payment", "account", "payment"]);
    let info = register(&service, body).unwrap();
    assert_eq!(
        info.body["authorization_details_types"],
        json!(["payment", "account"])
    );
    let id = client_id(&info);
    let stored = fx.env.store.state().clients[&ClientId::try_new(id.clone()).unwrap()].clone();
    assert_eq!(
        stored.authorization_details_types,
        [kind("payment"), kind("account")]
    );
    let read = read(&service, &id, &token(&info)).unwrap();
    assert_eq!(
        read.body["authorization_details_types"],
        json!(["payment", "account"])
    );

    // The update replaces the whole metadata, so omitting the member clears it.
    let updated = update(
        &service,
        &id,
        &token(&info),
        json!({
            "client_id": id,
            "redirect_uris": [REDIRECT],
            "authorization_details_types": ["account"]
        }),
    )
    .unwrap();
    assert_eq!(
        updated.body["authorization_details_types"],
        json!(["account"])
    );
    let cleared = update(
        &service,
        &id,
        &token(&updated),
        json!({ "client_id": id, "redirect_uris": [REDIRECT] }),
    )
    .unwrap();
    assert_eq!(cleared.body["authorization_details_types"], json!([]));
}

#[test]
fn invalid_authorization_details_types_are_invalid_client_metadata() {
    let (_fx, service) = fixture_with(
        RegistrationPolicy::new(RegistrationMode::Open)
            .with_allowed_authorization_details_types(vec![kind("payment")]),
        payment_config(),
    );
    let with = |value: Value| {
        let mut body = minimal();
        body["authorization_details_types"] = value;
        body
    };
    // Not supported by the server.
    assert_metadata_error(register(&service, with(json!(["other"]))));
    // Supported, but not allowed by the policy.
    assert_metadata_error(register(&service, with(json!(["payment", "account"]))));
    // Not an array of strings.
    assert_metadata_error(register(&service, with(json!("payment"))));
    assert_metadata_error(register(&service, with(json!([1]))));
    assert_metadata_error(register(&service, with(json!([""]))));
    register(&service, with(json!(["payment"]))).unwrap();

    // More than 20 entries.
    let (_fx, service) = open_fixture();
    let many: Vec<String> = (0..21).map(|i| format!("t{i}")).collect();
    assert_metadata_error(register(&service, with(json!(many))));

    // The update validates the same way.
    let (_fx, service) = fixture_with(
        RegistrationPolicy::new(RegistrationMode::Open)
            .with_allowed_authorization_details_types(vec![kind("payment")]),
        payment_config(),
    );
    let info = register(&service, minimal()).unwrap();
    let id = client_id(&info);
    for value in [json!(["account"]), json!(["other"]), json!("payment")] {
        let mut body = with(value);
        body["client_id"] = json!(id);
        assert_metadata_error(update(&service, &id, &token(&info), body));
    }
}

#[test]
fn require_signed_request_object_needs_keys_and_is_a_boolean() {
    let (fx, service) = open_fixture();
    let jwks: Value = serde_json::from_str(&jwks_json(&[&key_with_kid("k1")])).unwrap();
    let keyed = |value: Value| {
        json!({
            "grant_types": ["client_credentials"],
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks": jwks,
            "require_signed_request_object": value,
        })
    };
    let info = register(&service, keyed(json!(true))).unwrap();
    assert_eq!(info.body["require_signed_request_object"], json!(true));
    let id = ClientId::try_new(client_id(&info)).unwrap();
    assert!(
        fx.env.store.state().clients[&id]
            .authorization
            .require_signed_request_object
    );

    // Always returned; an RFC 7592 update that omits it resets it.
    let plain = register(&service, minimal()).unwrap();
    assert_eq!(plain.body["require_signed_request_object"], json!(false));
    let mut replacement = keyed(json!(true));
    replacement["client_id"] = json!(client_id(&info));
    replacement
        .as_object_mut()
        .unwrap()
        .remove("require_signed_request_object");
    let updated = update(&service, &client_id(&info), &token(&info), replacement).unwrap();
    assert_eq!(updated.body["require_signed_request_object"], json!(false));

    // No keys: invalid_client_metadata. Not a boolean: the same.
    let mut no_keys = minimal();
    no_keys["require_signed_request_object"] = json!(true);
    assert_metadata_error(register(&service, no_keys));
    assert_metadata_error(register(&service, keyed(json!("yes"))));
}

#[test]
fn require_pushed_authorization_requests_is_a_boolean_and_always_returned() {
    let (fx, service) = open_fixture();
    let with = |value: Value| {
        let mut body = minimal();
        body["require_pushed_authorization_requests"] = value;
        body
    };
    let flag = |info: &ClientInformation| {
        let id = ClientId::try_new(client_id(info)).unwrap();
        fx.env.store.state().clients[&id]
            .authorization
            .require_pushed_requests
    };

    // Omitted: false, and the response says so.
    let omitted = register(&service, minimal()).unwrap();
    assert_eq!(
        omitted.body["require_pushed_authorization_requests"],
        json!(false)
    );
    assert!(!flag(&omitted));

    let off = register(&service, with(json!(false))).unwrap();
    assert_eq!(
        off.body["require_pushed_authorization_requests"],
        json!(false)
    );
    assert!(!flag(&off));

    let on = register(&service, with(json!(true))).unwrap();
    assert_eq!(
        on.body["require_pushed_authorization_requests"],
        json!(true)
    );
    assert!(flag(&on));

    // Read returns it; RFC 7592 update replaces it (an omitted member resets it to false).
    let id = client_id(&on);
    let read_back = read(&service, &id, &token(&on)).unwrap();
    assert_eq!(
        read_back.body["require_pushed_authorization_requests"],
        json!(true)
    );
    let mut replacement = minimal();
    replacement["client_id"] = json!(id);
    let updated = update(&service, &id, &token(&on), replacement).unwrap();
    assert_eq!(
        updated.body["require_pushed_authorization_requests"],
        json!(false)
    );
    assert!(!flag(&updated));
    let mut replacement = with(json!(true));
    replacement["client_id"] = json!(id);
    let updated = update(&service, &id, &token(&updated), replacement).unwrap();
    assert_eq!(
        updated.body["require_pushed_authorization_requests"],
        json!(true)
    );
    assert!(flag(&updated));

    // Anything but a boolean is invalid_client_metadata, on register and on update.
    for bad in [json!("true"), json!(1), json!(null), json!([true])] {
        let result = register(&service, with(bad.clone()));
        match result.unwrap_err() {
            RegistrationError::Invalid { code, description } => {
                assert_eq!(code, RegistrationErrorCode::InvalidClientMetadata);
                assert!(
                    description.contains("require_pushed_authorization_requests must be a boolean"),
                    "{description}"
                );
            }
            other => panic!("{other:?}"),
        }
        let mut replacement = with(bad);
        replacement["client_id"] = json!(id);
        assert_metadata_error(update(&service, &id, &token(&updated), replacement));
    }
}

#[test]
fn encrypted_introspection_members_are_ignored() {
    use komainu_application::{IntrospectionRequest, SigningConfig};
    use komainu_domain::{ClientUpdate, SigningPolicy};
    let signing =
        SigningConfig::new(vec![SigningAlgorithm::Rs256], SigningPolicy::default()).unwrap();
    let env = komainu_testkit::TestEnv::new(
        config().with_registration(RegistrationPolicy::new(RegistrationMode::Open)),
    )
    .with_jwks_fetcher(std::sync::Arc::new(
        komainu_testkit::StaticJwksFetcher::new(),
    ))
    .with_signing(signing);
    let fx = Fixture::with_env(env);
    block_on(fx.env.deps.signing_keys.clone().unwrap().rotate_due(&ctx())).unwrap();
    let service = RegistrationService::new(fx.env.deps.clone());
    let info = register(
        &service,
        json!({
            "redirect_uris": [REDIRECT],
            "introspection_encrypted_response_alg": "ECDH-ES",
            "introspection_encrypted_response_enc": "A256GCM",
        }),
    )
    .unwrap();
    assert!(
        !info
            .body
            .contains_key("introspection_encrypted_response_alg")
    );
    let id = ClientId::try_new(client_id(&info)).unwrap();
    let view = block_on(fx.admin.get_client(&ctx(), &id)).unwrap();
    assert_eq!(view.introspection.encryption, None);
    // Allow introspection afterwards: the JWT response is a plain JWS.
    let update = ClientUpdate {
        introspection: IntrospectionUpdate {
            allowed: Some(true),
            resources: Some(vec![ResourceUri::try_new("https://api.example").unwrap()]),
            ..Default::default()
        },
        ..ClientUpdate::default()
    };
    block_on(fx.admin.update_client(&ctx(), &id, update)).unwrap();
    let auth = ClientAuthentication::Basic {
        client_id: client_id(&info),
        secret: Secret::new(string(&info, "client_secret")),
    };
    let request = IntrospectionRequest {
        token: Some("a".repeat(43)),
        token_type_hint: None,
        ..Default::default()
    };
    let signed = block_on(fx.token.introspect_jwt(&ctx(), auth, request)).unwrap();
    assert_eq!(signed.jwt.matches('.').count(), 2, "{}", signed.jwt);
}

#[test]
fn response_modes_and_authorization_signed_response_alg_are_registered_and_returned() {
    let signing = komainu_application::SigningConfig::new(
        vec![SigningAlgorithm::Es256],
        komainu_domain::SigningPolicy::default(),
    )
    .unwrap();
    let env = komainu_testkit::TestEnv::new(
        config().with_registration(RegistrationPolicy::new(RegistrationMode::Open)),
    )
    .with_signing(signing);
    let fx = Fixture::with_env(env);
    let service = RegistrationService::new(fx.env.deps.clone());
    let with = |extra: Value| {
        let mut v = minimal();
        v.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        v
    };

    let info = register(
        &service,
        with(json!({
            "response_modes": ["jwt"],
            "authorization_signed_response_alg": "ES256",
        })),
    )
    .unwrap();
    assert_eq!(info.body["response_modes"], json!(["jwt"]));
    assert_eq!(
        info.body["authorization_signed_response_alg"],
        json!("ES256")
    );
    let id = ClientId::try_new(client_id(&info)).unwrap();
    assert_eq!(
        fx.env.store.state().clients[&id]
            .authorization
            .response_modes,
        Some(vec![komainu_domain::ResponseMode::Jwt])
    );

    // Omitted: no response_modes, and the JARM default RS256 (ES256 for fapi2).
    let plain = register(&service, minimal()).unwrap();
    assert!(plain.body.get("response_modes").is_none());
    assert_eq!(
        plain.body["authorization_signed_response_alg"],
        json!("RS256")
    );
    let fapi2 = register(&service, fapi2_request(json!({}))).unwrap();
    assert_eq!(
        fapi2.body["authorization_signed_response_alg"],
        json!("ES256")
    );

    // Refused.
    for extra in [
        json!({ "response_modes": [], "authorization_signed_response_alg": "ES256" }),
        json!({ "response_modes": ["fragment"] }),
        json!({ "response_modes": "jwt" }),
        json!({ "authorization_signed_response_alg": "none" }),
        // RS256 is the default and is not enabled.
        json!({ "response_modes": ["jwt"] }),
    ] {
        assert_metadata_error(register(&service, with(extra)));
    }
    // fapi2 with RS256 names the violated rule.
    let err = register(
        &service,
        with(json!({ "security_profile": "fapi2", "jwks": fapi2_jwks(),
                "authorization_signed_response_alg": "RS256" })),
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("fapi2 client must use ES256 for authorization_signed_response_alg"),
        "{err}"
    );
    assert_eq!(code_of(err), RegistrationErrorCode::InvalidClientMetadata);

    // Signing off: jwt is refused.
    let (_fx, service) = open_fixture();
    assert_metadata_error(register(
        &service,
        with(json!({ "response_modes": ["jwt"], "authorization_signed_response_alg": "ES256" })),
    ));
    register(&service, with(json!({ "response_modes": ["query"] }))).unwrap();
}

mod mtls {
    use super::*;

    fn mtls_fixture() -> (Fixture, RegistrationService) {
        fixture_with(
            RegistrationPolicy::new(RegistrationMode::Open),
            mtls_config(),
        )
    }

    fn x5c_jwks() -> Value {
        serde_json::from_str(&jwks_with_x5c()).unwrap()
    }

    #[test]
    fn tls_client_auth_registers_with_its_attribute() {
        let (fx, service) = mtls_fixture();
        let info = register(
            &service,
            json!({
                "redirect_uris": [REDIRECT],
                "token_endpoint_auth_method": "tls_client_auth",
                "tls_client_auth_san_dns": "client.example.com"
            }),
        )
        .unwrap();
        assert_eq!(info.body["token_endpoint_auth_method"], "tls_client_auth");
        assert_eq!(info.body["tls_client_auth_san_dns"], "client.example.com");
        let id = ClientId::try_new(client_id(&info)).unwrap();
        assert!(
            fx.env.store.state().clients[&id]
                .tls_client_auth_subject
                .is_some()
        );
        let read = read(&service, &client_id(&info), &token(&info)).unwrap();
        assert_eq!(read.body["tls_client_auth_san_dns"], "client.example.com");
    }

    #[test]
    fn bad_attributes_and_keys_are_invalid_client_metadata() {
        let (_fx, service) = mtls_fixture();
        let tls = |extra: Value| {
            let mut v = json!({
                "redirect_uris": [REDIRECT],
                "token_endpoint_auth_method": "tls_client_auth",
            });
            v.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            v
        };
        for body in [
            // Two attributes.
            tls(
                json!({"tls_client_auth_san_dns": "a.example", "tls_client_auth_san_uri": "https://a.example"}),
            ),
            // No attribute.
            tls(json!({})),
            // An attribute that does not match the method.
            json!({
                "redirect_uris": [REDIRECT],
                "token_endpoint_auth_method": "private_key_jwt",
                "jwks": x5c_jwks(),
                "tls_client_auth_san_dns": "a.example"
            }),
            tls(json!({"tls_client_auth_san_ip": "x"})),
            tls(json!({"tls_client_auth_subject_dn": "CN"})),
            // No keys.
            json!({"redirect_uris": [REDIRECT], "token_endpoint_auth_method": "self_signed_tls_client_auth"}),
        ] {
            assert_metadata_error(register(&service, body));
        }
    }

    #[test]
    fn fapi2_with_tls_client_auth_binds_the_certificate_by_default() {
        let (fx, service) = mtls_fixture();
        let info = register(
            &service,
            json!({
                "redirect_uris": [REDIRECT],
                "security_profile": "fapi2",
                "token_endpoint_auth_method": "tls_client_auth",
                "tls_client_auth_san_dns": "client.example.com"
            }),
        )
        .unwrap();
        assert_eq!(info.body["dpop_bound_access_tokens"], false);
        assert_eq!(
            info.body["tls_client_certificate_bound_access_tokens"],
            true
        );
        let id = ClientId::try_new(client_id(&info)).unwrap();
        assert!(
            fx.env.store.state().clients[&id]
                .access_token
                .tls_client_certificate_bound
        );
        // Both false is refused.
        assert_metadata_error(register(
            &service,
            json!({
                "redirect_uris": [REDIRECT],
                "security_profile": "fapi2",
                "token_endpoint_auth_method": "tls_client_auth",
                "tls_client_auth_san_dns": "client.example.com",
                "tls_client_certificate_bound_access_tokens": false
            }),
        ));
    }

    #[test]
    fn the_flag_needs_client_certificates_and_is_a_boolean() {
        let bound = |value: Value| {
            json!({
                "redirect_uris": [REDIRECT],
                "token_endpoint_auth_method": "private_key_jwt",
                "jwks": fapi2_jwks(),
                "tls_client_certificate_bound_access_tokens": value
            })
        };
        let (_fx, service) = mtls_fixture();
        let info = register(&service, bound(json!(true))).unwrap();
        assert_eq!(
            info.body["tls_client_certificate_bound_access_tokens"],
            true
        );
        let rat = token(&info);
        let id = client_id(&info);
        assert_metadata_error(register(&service, bound(json!("true"))));
        // An update that turns it off, and one that turns it on again.
        let mut off = bound(json!(false));
        off["client_id"] = json!(id);
        let info = update(&service, &id, &rat, off).unwrap();
        assert_eq!(
            info.body["tls_client_certificate_bound_access_tokens"],
            false
        );

        let (_fx, service) = open_fixture();
        assert_metadata_error(register(&service, bound(json!(true))));
        let info = register(&service, bound(json!(false))).unwrap();
        assert_eq!(
            info.body["tls_client_certificate_bound_access_tokens"],
            false
        );
        let mut on = bound(json!(true));
        on["client_id"] = json!(client_id(&info));
        assert_metadata_error(update(&service, &client_id(&info), &token(&info), on));

        // Turning it back on succeeds where client certificates are on.
        let (_fx, service) = mtls_fixture();
        let info = register(&service, bound(json!(false))).unwrap();
        let mut on = bound(json!(true));
        on["client_id"] = json!(client_id(&info));
        let info = update(&service, &client_id(&info), &token(&info), on).unwrap();
        assert_eq!(
            info.body["tls_client_certificate_bound_access_tokens"],
            true
        );
    }

    #[test]
    fn fapi2_accepts_self_signed_tls_client_auth() {
        let (fx, service) = mtls_fixture();
        let info = register(
            &service,
            fapi2_request(json!({
                "token_endpoint_auth_method": "self_signed_tls_client_auth",
                "jwks": x5c_jwks(),
            })),
        )
        .unwrap();
        let id = ClientId::try_new(client_id(&info)).unwrap();
        assert_eq!(
            fx.env.store.state().clients[&id].auth_method,
            TokenEndpointAuthMethod::SelfSignedTlsClientAuth
        );
    }
}
