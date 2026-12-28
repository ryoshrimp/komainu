//! JWT access token issuance acceptance tests (jwt-access-tokens design §4.4, T3).

mod common;

use std::sync::Arc;

use common::*;
use komainu_application::{
    ApplicationConfig, RegisterClient, RegisterIssuer, RevocationRequest, ScopeDefinition,
    SigningConfig, TokenError, TokenRequest, TokenResponse, UnitOfWorkFactory,
};
use komainu_domain::{
    AccessTokenFormat, Client, ExternalSubject, GrantType, IssuerId, ResourceUri, ScopeToken,
    SigningAlgorithm, SigningPolicy, Username,
};
use komainu_jose::JwkSet;
use komainu_jose::jwt::{self, Audience, Decoded, Validation};
use komainu_testkit::{StaticJwksFetcher, TestEnv};
use serde_json::Value;
use time::Duration;

const API: &str = "https://api.example";

fn signing_env(config: ApplicationConfig, algorithms: &[SigningAlgorithm]) -> Fixture {
    let signing = SigningConfig::new(algorithms.to_vec(), SigningPolicy::default()).unwrap();
    let env = TestEnv::new(config)
        .with_jwks_fetcher(Arc::new(StaticJwksFetcher::new()))
        .with_signing(signing);
    Fixture::with_env(env)
}

/// RS256 enabled, with its key created.
fn rs_fixture() -> Fixture {
    let fx = signing_env(config(), &[SigningAlgorithm::Rs256]);
    rotate(&fx);
    fx
}

fn rotate(fx: &Fixture) {
    let service = fx.env.deps.signing_keys.clone().unwrap();
    block_on(service.rotate_due(&ctx())).unwrap();
}

fn resource(value: &str) -> ResourceUri {
    ResourceUri::try_new(value).unwrap()
}

fn jwt_client(audiences: &[&str], alg: SigningAlgorithm) -> RegisterClient {
    let mut v = confidential(&ALL_GRANTS);
    v.access_token.format = AccessTokenFormat::Jwt;
    v.access_token.audiences = audiences.iter().map(|a| resource(a)).collect();
    v.access_token.signing_alg = alg;
    v.client_id = None;
    v.authorization_details_types = Vec::new();
    v
}

fn access_of(tokens: &TokenResponse) -> String {
    tokens.access_token.expose().to_string()
}

fn refresh_of(tokens: &TokenResponse) -> String {
    tokens.refresh_token.as_ref().unwrap().expose().to_string()
}

fn verify(fx: &Fixture, token: &str, audience: &str) -> Decoded<Value> {
    let service = fx.env.deps.signing_keys.clone().unwrap();
    let jwks = JwkSet::from_json(&block_on(service.jwks_json()).unwrap()).unwrap();
    let validation = Validation::new(ISSUER, audience).require_typ("at+jwt");
    jwt::decode::<Value>(token, jwks.keys(), &validation, fx.env.clock.now()).unwrap()
}

use komainu_application::Clock;

fn keys(map: &serde_json::Map<String, Value>) -> Vec<&str> {
    let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
    keys.sort_unstable();
    keys
}

fn alive(fx: &Fixture, token: &str) -> bool {
    block_on(fx.token.verify_access_token(token))
        .unwrap()
        .is_some()
}

fn flow(fx: &Fixture, client: &Registered, scope: &str) -> TokenResponse {
    let code = obtain_code(fx, &client.id, "alice", &[("scope", scope)]);
    exchange(fx, client.basic(), code_request(&code)).unwrap()
}

#[test]
fn authorization_code_issues_a_verifiable_jwt() {
    let fx = rs_fixture();
    let client = register(&fx, jwt_client(&[API], SigningAlgorithm::Rs256));
    create_user(&fx, "alice");
    let tokens = flow(&fx, &client, "read");
    let token = access_of(&tokens);

    let decoded = verify(&fx, &token, API);
    let registered = &decoded.claims.registered;
    let user_id = fx
        .env
        .store
        .state()
        .users
        .values()
        .find(|u| u.username.as_str() == "alice")
        .unwrap()
        .id;
    assert_eq!(
        registered.sub.as_deref(),
        Some(komainu_domain::Subject::from(user_id).as_inner().as_str())
    );
    assert_eq!(registered.iss.as_deref(), Some(ISSUER));
    assert_eq!(registered.aud, Some(Audience::One(API.to_owned())));
    let jti_text = registered.jti.as_deref().unwrap();
    let jti = uuid::Uuid::parse_str(jti_text).unwrap();
    assert_eq!(jti.get_version_num(), 4);
    assert_eq!(jti_text, jti.hyphenated().to_string());
    assert_eq!(
        registered.exp.unwrap() - registered.iat.unwrap(),
        fx.env.deps.config.access_token_ttl
    );
    assert_eq!(
        decoded.claims.custom["client_id"],
        Value::from(client.id.as_inner().as_str())
    );
    assert_eq!(decoded.claims.custom["scope"], Value::from("read"));
    assert_eq!(tokens.token_type, "Bearer");

    let header = jws_part(&token, 0);
    assert_eq!(keys(&header), ["alg", "kid", "typ"]);
    assert_eq!(header["alg"], "RS256");
    assert_eq!(header["typ"], "at+jwt");
    assert_eq!(
        keys(&jws_part(&token, 1)),
        [
            "aud",
            "client_id",
            "exp",
            "iat",
            "iss",
            "jti",
            "scope",
            "sub"
        ]
    );
}

#[test]
fn refresh_token_issues_a_new_jwt() {
    let fx = rs_fixture();
    let client = register(&fx, jwt_client(&[API], SigningAlgorithm::Rs256));
    create_user(&fx, "alice");
    let first = flow(&fx, &client, "read");
    let second = exchange(
        &fx,
        client.basic(),
        refresh_request(&refresh_of(&first), None),
    )
    .unwrap();
    let (a, b) = (access_of(&first), access_of(&second));
    let jti = |t: &str| verify(&fx, t, API).claims.registered.jti.unwrap();
    assert_ne!(jti(&a), jti(&b));
}

#[test]
fn client_credentials_subject_is_the_client_id() {
    let fx = rs_fixture();
    let client = register(&fx, jwt_client(&[API], SigningAlgorithm::Rs256));
    let tokens = exchange(
        &fx,
        client.basic(),
        grant_request("client_credentials", None),
    )
    .unwrap();
    let decoded = verify(&fx, &access_of(&tokens), API);
    assert_eq!(
        decoded.claims.registered.sub.as_deref(),
        Some(client.id.as_inner().as_str())
    );
    // The client's default scope.
    assert_eq!(decoded.claims.custom["scope"], "read");

    let tokens = exchange(
        &fx,
        client.basic(),
        grant_request("client_credentials", Some("read write")),
    )
    .unwrap();
    assert_eq!(jws_part(&access_of(&tokens), 1)["scope"], "read write");
}

#[test]
fn empty_scope_cannot_be_requested_so_no_jwt_without_scope_is_issued() {
    // A client without default scopes: the scopeless request is `invalid_scope`
    // (`Client::resolve_scope` rejects an empty scope), so a JWT with no `scope` claim cannot
    // be issued; omitting the claim is covered by the unit test in `access_jwt.rs`.
    let fx = rs_fixture();
    let mut input = jwt_client(&[API], SigningAlgorithm::Rs256);
    input.default_scopes = komainu_domain::ScopeSet::empty();
    let client = register(&fx, input);
    let err = exchange(
        &fx,
        client.basic(),
        grant_request("client_credentials", None),
    )
    .unwrap_err();
    assert_eq!(err.code(), "invalid_scope");
    let state = fx.env.store.state();
    assert!(state.access_tokens.is_empty());
    assert!(state.grants.is_empty());
    assert!(state.refresh_tokens.is_empty());
}

#[test]
fn jwt_bearer_subject_is_the_mapped_user() {
    const IDP: &str = "https://idp.example.com";
    const GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
    let fx = rs_fixture();
    let client = register(
        &fx,
        RegisterClient {
            client_id: None,
            authorization_details_types: Vec::new(),
            redirect_uris: vec![],
            ..jwt_client(&[API], SigningAlgorithm::Rs256)
        }
        .with_grants(&[GrantType::JwtBearer]),
    );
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
    create_user(&fx, "alice");
    let user_id = block_on(fx.admin.map_subject(
        &ctx(),
        &IssuerId::try_new(IDP.to_owned()).unwrap(),
        ExternalSubject::try_new("u-1".to_owned()).unwrap(),
        &Username::try_new("alice".to_owned()).unwrap(),
    ))
    .unwrap()
    .user_id;
    let request = TokenRequest {
        assertion: Some(assertion_with(&fx, &key, IDP, "u-1", "j-1", ISSUER, 60)),
        ..grant_request(GRANT, None)
    };
    let tokens = exchange(&fx, client.basic(), request).unwrap();
    let decoded = verify(&fx, &access_of(&tokens), API);
    assert_eq!(
        decoded.claims.registered.sub,
        Some(user_id.as_inner().to_string())
    );
}

trait WithGrants {
    fn with_grants(self, grant_types: &[GrantType]) -> Self;
}

impl WithGrants for RegisterClient {
    fn with_grants(mut self, grant_types: &[GrantType]) -> Self {
        self.grant_types = grants(grant_types);
        self
    }
}

#[test]
fn several_audiences_are_an_array_in_request_order() {
    let fx = rs_fixture();
    let client = register(
        &fx,
        jwt_client(
            &["https://b.example", API, "https://a.example"],
            SigningAlgorithm::Rs256,
        ),
    );
    let tokens = exchange(
        &fx,
        client.basic(),
        with_resources(
            grant_request("client_credentials", None),
            &["https://b.example", API, "https://a.example"],
        ),
    )
    .unwrap();
    let claims = jws_part(&access_of(&tokens), 1);
    assert_eq!(
        claims["aud"],
        serde_json::json!(["https://b.example", API, "https://a.example"])
    );
    verify(&fx, &access_of(&tokens), API);
}

#[test]
fn the_aud_follows_the_requested_resources() {
    let fx = rs_fixture();
    let client = register(
        &fx,
        jwt_client(
            &["https://b.example", API, "https://a.example"],
            SigningAlgorithm::Rs256,
        ),
    );
    let get = |resources: &[&str]| {
        let tokens = exchange(
            &fx,
            client.basic(),
            with_resources(grant_request("client_credentials", None), resources),
        )
        .unwrap();
        jws_part(&access_of(&tokens), 1)["aud"].clone()
    };
    // One value is a string, several are an array in request order.
    assert_eq!(get(&[API]), serde_json::json!(API));
    assert_eq!(
        get(&["https://a.example", "https://b.example"]),
        serde_json::json!(["https://a.example", "https://b.example"])
    );
}

#[test]
fn es256_clients_get_es256_tokens() {
    let fx = signing_env(
        config(),
        &[SigningAlgorithm::Es256, SigningAlgorithm::Rs256],
    );
    rotate(&fx);
    let es = register(&fx, jwt_client(&[API], SigningAlgorithm::Es256));
    let rs = register(&fx, jwt_client(&[API], SigningAlgorithm::Rs256));
    for (client, alg) in [(&es, "ES256"), (&rs, "RS256")] {
        let tokens = exchange(
            &fx,
            client.basic(),
            grant_request("client_credentials", None),
        )
        .unwrap();
        let token = access_of(&tokens);
        assert_eq!(jws_part(&token, 0)["alg"], alg);
        verify(&fx, &token, API);
    }
}

#[test]
fn opaque_clients_still_get_opaque_tokens() {
    let fx = rs_fixture();
    let client = register(&fx, confidential(&ALL_GRANTS));
    let tokens = exchange(
        &fx,
        client.basic(),
        grant_request("client_credentials", None),
    )
    .unwrap();
    let token = access_of(&tokens);
    assert_eq!(token.len(), 43);
    assert!(!token.contains('.'));
}

fn revoke(fx: &Fixture, client: &Registered, token: &str) {
    block_on(fx.token.revoke(
        &ctx(),
        client.basic(),
        RevocationRequest {
            token: Some(token.to_owned()),
            ..RevocationRequest::default()
        },
    ))
    .unwrap();
}

#[test]
fn a_jwt_can_be_verified_and_revoked() {
    let fx = rs_fixture();
    let client = register(&fx, jwt_client(&[API], SigningAlgorithm::Rs256));
    create_user(&fx, "alice");
    let token = access_of(&flow(&fx, &client, "read"));
    assert!(alive(&fx, &token));
    revoke(&fx, &client, &token);
    assert!(!alive(&fx, &token));
}

#[test]
fn code_reuse_revokes_the_jwt_of_the_first_use() {
    let fx = rs_fixture();
    let client = register(&fx, jwt_client(&[API], SigningAlgorithm::Rs256));
    create_user(&fx, "alice");
    let code = obtain_code(&fx, &client.id, "alice", &[("scope", "read")]);
    let tokens = exchange(&fx, client.basic(), code_request(&code)).unwrap();
    let token = access_of(&tokens);
    assert!(alive(&fx, &token));
    let err = exchange(&fx, client.basic(), code_request(&code)).unwrap_err();
    assert_eq!(err.code(), "invalid_grant");
    assert!(!alive(&fx, &token));
}

#[test]
fn keys_reloaded_after_the_cache_expires_still_sign() {
    let fx = rs_fixture();
    let client = register(&fx, jwt_client(&[API], SigningAlgorithm::Rs256));
    let issue = || {
        exchange(
            &fx,
            client.basic(),
            grant_request("client_credentials", None),
        )
        .unwrap()
    };
    let first = access_of(&issue());
    fx.env.clock.advance(Duration::seconds(61));
    let second = access_of(&issue());
    assert_ne!(first, second);
    verify(&fx, &second, API);
}

/// Registers an opaque client in an environment without signing and turns it into a JWT client
/// directly in the store.
fn jwt_client_without_signing(fx: &Fixture) -> Registered {
    let client = register(fx, confidential(&ALL_GRANTS));
    block_on(async {
        let mut uow = fx.env.store.begin().await.unwrap();
        let mut record = fx.env.store.state().clients[&client.id].clone();
        record.access_token.format = AccessTokenFormat::Jwt;
        record.access_token.audiences = vec![resource(API)];
        uow.clients()
            .update(&Client::from_record(record))
            .await
            .unwrap();
        uow.commit().await.unwrap();
    });
    client
}

fn assert_nothing_issued_and_code_unused(fx: &Fixture, client: &Registered, code: &str) {
    let state = fx.env.store.state();
    assert!(state.access_tokens.is_empty());
    assert!(state.refresh_tokens.is_empty());
    assert!(state.grants.is_empty());
    // Still unused: the code does not fail as `invalid_grant`.
    let err = exchange(fx, client.basic(), code_request(code)).unwrap_err();
    assert!(matches!(err, TokenError::Server(_)), "{err:?}");
}

#[test]
fn without_signing_a_jwt_client_gets_a_server_error_and_nothing_is_stored() {
    let fx = Fixture::new();
    let client = jwt_client_without_signing(&fx);
    create_user(&fx, "alice");
    let code = obtain_code(&fx, &client.id, "alice", &[("scope", "read")]);
    let err = exchange(&fx, client.basic(), code_request(&code)).unwrap_err();
    assert!(matches!(err, TokenError::Server(_)), "{err:?}");
    assert_nothing_issued_and_code_unused(&fx, &client, &code);

    // An opaque client is not affected.
    let opaque = register(&fx, confidential(&ALL_GRANTS));
    assert!(
        exchange(
            &fx,
            opaque.basic(),
            grant_request("client_credentials", None)
        )
        .is_ok()
    );
}

#[test]
fn without_an_active_key_a_jwt_client_gets_a_server_error_and_nothing_is_stored() {
    let fx = signing_env(config(), &[SigningAlgorithm::Rs256]);
    let client = register(&fx, jwt_client(&[API], SigningAlgorithm::Rs256));
    create_user(&fx, "alice");
    let code = obtain_code(&fx, &client.id, "alice", &[("scope", "read")]);
    let err = exchange(&fx, client.basic(), code_request(&code)).unwrap_err();
    assert!(matches!(err, TokenError::Server(_)), "{err:?}");
    assert_nothing_issued_and_code_unused(&fx, &client, &code);

    let opaque = register(&fx, confidential(&ALL_GRANTS));
    assert!(
        exchange(
            &fx,
            opaque.basic(),
            grant_request("client_credentials", None)
        )
        .is_ok()
    );

    // Once a key exists, the same code works.
    rotate(&fx);
    assert!(exchange(&fx, client.basic(), code_request(&code)).is_ok());
}

#[test]
fn the_documented_maximal_configuration_fits_in_15360_bytes() {
    let fx = rs_fixture();
    let audiences: Vec<String> = (0..10)
        .map(|i| {
            let prefix = format!("https://api.example/{i}/");
            format!("{prefix}{}", "a".repeat(255 - prefix.len()))
        })
        .collect();
    assert!(audiences.iter().all(|a| a.len() == 255));
    let refs: Vec<&str> = audiences.iter().map(String::as_str).collect();
    let client = register(&fx, jwt_client(&refs, SigningAlgorithm::Rs256));
    let tokens = exchange(
        &fx,
        client.basic(),
        with_resources(grant_request("client_credentials", Some("read")), &refs),
    )
    .unwrap();
    let len = access_of(&tokens).len();
    assert!(len <= 15360, "{len}");
    assert!(alive(&fx, &access_of(&tokens)));
}

/// N-4: 10 audiences of 255 bytes and a 2048-byte `authorization_details` still fit.
#[test]
fn the_maximal_configuration_with_authorization_details_fits_in_15360_bytes() {
    let fx = signing_env(
        config().with_authorization_details_types(vec![
            komainu_application::AuthorizationDetailTypeDefinition {
                detail_type: komainu_domain::AuthorizationDetailType::try_new("payment").unwrap(),
                description: "Make a payment".to_owned(),
            },
        ]),
        &[SigningAlgorithm::Rs256],
    );
    rotate(&fx);
    let audiences: Vec<String> = (0..10)
        .map(|i| {
            let prefix = format!("https://api.example/{i}/");
            format!("{prefix}{}", "a".repeat(255 - prefix.len()))
        })
        .collect();
    let refs: Vec<&str> = audiences.iter().map(String::as_str).collect();
    let client = register(&fx, jwt_client(&refs, SigningAlgorithm::Rs256));
    block_on(fx.admin.update_client(
        &ctx(),
        &client.id,
        komainu_domain::ClientUpdate {
            authorization_details_types: Some(vec![
                komainu_domain::AuthorizationDetailType::try_new("payment").unwrap(),
            ]),
            ..komainu_domain::ClientUpdate::default()
        },
    ))
    .unwrap();
    let head = r#"[{"type":"payment","x":""#;
    let tail = r#""}]"#;
    let details = format!("{head}{}{tail}", "x".repeat(2048 - head.len() - tail.len()));
    assert_eq!(details.len(), 2048);
    let tokens = exchange(
        &fx,
        client.basic(),
        TokenRequest {
            authorization_details: Some(details),
            ..with_resources(grant_request("client_credentials", Some("read")), &refs)
        },
    )
    .unwrap();
    let token = access_of(&tokens);
    let len = token.len();
    assert!(len <= 15360, "{len}");
    assert!(alive(&fx, &token));
    let decoded = verify(&fx, &token, refs[0]);
    assert!(decoded.claims.custom["authorization_details"].is_array());
}

#[test]
fn a_jwt_over_15360_bytes_is_a_server_error_and_nothing_is_stored() {
    let names: Vec<String> = (0..420)
        .map(|i| format!("s{i:03}{}", "x".repeat(32)))
        .collect();
    let definitions = names
        .iter()
        .map(|n| ScopeDefinition {
            name: ScopeToken::try_new(n.clone()).unwrap(),
            description: String::new(),
        })
        .collect();
    let fx = signing_env(
        ApplicationConfig::new(ISSUER).with_scopes(definitions),
        &[SigningAlgorithm::Rs256],
    );
    rotate(&fx);
    let all = names.join(" ");
    let mut input = jwt_client(&[API], SigningAlgorithm::Rs256);
    input.allowed_scopes = scopes(&all);
    input.default_scopes = scopes(&all);
    let client = register(&fx, input);
    let err = exchange(
        &fx,
        client.basic(),
        grant_request("client_credentials", None),
    )
    .unwrap_err();
    assert!(matches!(err, TokenError::Server(_)), "{err:?}");
    assert!(
        format!("{err:?}").contains("access token exceeds 15360 bytes"),
        "{err:?}"
    );
    let state = fx.env.store.state();
    assert!(state.access_tokens.is_empty());
    assert!(state.refresh_tokens.is_empty());
    assert!(state.grants.is_empty());
}

#[test]
fn access_token_ttl_that_overflows_does_not_panic_for_jwt() {
    // Not validated: `Fixture` does not call `ApplicationConfig::validate`.
    let fx = signing_env(
        config().with_access_token_ttl(Duration::MAX),
        &[SigningAlgorithm::Rs256],
    );
    rotate(&fx);
    let client = register(&fx, jwt_client(&[API], SigningAlgorithm::Rs256));
    exchange(
        &fx,
        client.basic(),
        grant_request("client_credentials", None),
    )
    .unwrap();
}

#[test]
fn a_dpop_bound_jwt_has_cnf_jkt() {
    let fx = rs_fixture();
    let client = register(&fx, jwt_client(&[API], SigningAlgorithm::Rs256));
    let key = DpopKey::new();
    let proof = key.proof("j1", fx.env.clock.now().unix_timestamp(), None);
    let tokens = exchange(
        &fx,
        client.basic(),
        with_dpop(grant_request("client_credentials", Some("read")), proof),
    )
    .unwrap();
    assert_eq!(tokens.token_type, "DPoP");
    let decoded = verify(&fx, &access_of(&tokens), API);
    assert_eq!(decoded.claims.custom["cnf"]["jkt"], key.jkt);
    // A Bearer token has no cnf.
    let tokens = exchange(
        &fx,
        client.basic(),
        grant_request("client_credentials", Some("read")),
    )
    .unwrap();
    let decoded = verify(&fx, &access_of(&tokens), API);
    assert!(decoded.claims.custom.get("cnf").is_none());
}

// ---- access token encryption (T6) ----

/// A JWT-bearer client for the encrypting resource server, and the assertion it redeems.
fn jwt_bearer_for_encrypting_rs(
    keys: komainu_domain::ClientKeys,
) -> (Fixture, Registered, TokenRequest) {
    const IDP: &str = "https://idp.example.com";
    const GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
    let fx = rs_fixture();
    register_encrypting_rs(&fx, keys);
    let client = register(
        &fx,
        RegisterClient {
            authorization_details_types: Vec::new(),
            redirect_uris: vec![],
            ..jwt_client(&[ENCRYPTING_RS], SigningAlgorithm::Rs256)
        }
        .with_grants(&[GrantType::JwtBearer]),
    );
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
    create_user(&fx, "alice");
    block_on(fx.admin.map_subject(
        &ctx(),
        &IssuerId::try_new(IDP.to_owned()).unwrap(),
        ExternalSubject::try_new("u-1".to_owned()).unwrap(),
        &Username::try_new("alice".to_owned()).unwrap(),
    ))
    .unwrap();
    let request = TokenRequest {
        assertion: Some(assertion_with(&fx, &key, IDP, "u-1", "j-1", ISSUER, 60)),
        ..grant_request(GRANT, None)
    };
    (fx, client, request)
}

#[test]
fn jwt_bearer_issues_an_encrypted_access_token() {
    let (key, keys) = ecdh_rs_keys();
    let (fx, client, request) = jwt_bearer_for_encrypting_rs(keys);
    let tokens = exchange(&fx, client.basic(), request).unwrap();
    assert_encrypted_for(tokens.access_token.expose(), &key);
}

#[test]
fn a_failed_encryption_refuses_jwt_bearer() {
    let (fx, client, request) = jwt_bearer_for_encrypting_rs(unreachable_rs_keys());
    let err = exchange(&fx, client.basic(), request).unwrap_err();
    assert!(matches!(err, TokenError::Server(_)), "{err:?}");
    assert_encryption_refused(&fx, "urn:ietf:params:oauth:grant-type:jwt-bearer");
}
