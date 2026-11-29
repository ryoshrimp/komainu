//! Dynamic client registration (RFC 7591) and client configuration (RFC 7592).

mod common;

use common::*;
use komainu_application::{
    AuditActor, AuditKind, ClientInformation, IssueInitialAccessToken, RegistrationError,
    RegistrationErrorCode, RegistrationMode, RegistrationPolicy, RegistrationRequest,
    RegistrationService,
};
use komainu_domain::{
    ClientId, ClientKeys, ClientOrigin, ClientStatus, GrantStatus, OpaqueToken, Secret,
    TokenEndpointAuthMethod,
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

#[test]
fn software_statement_is_refused_until_verified() {
    let (fx, service) = open_fixture();
    let err = register(
        &service,
        json!({ "redirect_uris": [REDIRECT], "software_statement": "a.b.c" }),
    )
    .unwrap_err();
    assert_eq!(
        code_of(err),
        RegistrationErrorCode::InvalidSoftwareStatement
    );
    assert_eq!(rejection_reasons(&fx), vec!["software_statement_invalid"]);

    let (_fx, service) = fixture_with(
        RegistrationPolicy::new(RegistrationMode::Open).with_require_software_statement(true),
        config(),
    );
    let err = register(&service, minimal()).unwrap_err();
    assert_eq!(
        code_of(err),
        RegistrationErrorCode::InvalidSoftwareStatement
    );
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
