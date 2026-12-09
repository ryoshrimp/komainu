//! Encrypted JWT access tokens (jwe design, as-encryption.md, T6).

mod common;

use std::sync::Arc;

use common::*;
use komainu_application::{
    ApplicationConfig, AuditKind, Introspection, IntrospectionRequest, RegisterClient,
    RegisterResourceServer, RevocationRequest, ScopeDefinition, SigningConfig, TokenError,
    TokenResponse,
};
use komainu_domain::{
    AccessTokenFormat, ClientKeys, JweAlgorithm, JweEncryption, JwksDocument, JwksUri, ResourceUri,
    ScopeToken, SigningAlgorithm, SigningPolicy,
};
use komainu_jose::jwe::{self, ContentEncryptionAlgorithm, DecryptionKey, KeyManagementAlgorithm};
use komainu_jose::{Kid, RsaKeySize, Secret, SigningKey};
use komainu_testkit::{StaticJwksFetcher, TestEnv};

const RS: &str = "https://rs.example";
const OTHER: &str = "https://other.example";

struct World {
    fx: Fixture,
    fetcher: StaticJwksFetcher,
}

fn world_with(config: ApplicationConfig) -> World {
    let fetcher = StaticJwksFetcher::new();
    let signing =
        SigningConfig::new(vec![SigningAlgorithm::Rs256], SigningPolicy::default()).unwrap();
    let env = TestEnv::new(config)
        .with_jwks_fetcher(Arc::new(fetcher.clone()))
        .with_signing(signing);
    let fx = Fixture::with_env(env);
    let service = fx.env.deps.signing_keys.clone().unwrap();
    block_on(service.rotate_due(&ctx())).unwrap();
    World { fx, fetcher }
}

fn world() -> World {
    world_with(config())
}

fn resource(value: &str) -> ResourceUri {
    ResourceUri::try_new(value).unwrap()
}

fn client(audiences: &[&str]) -> RegisterClient {
    RegisterClient {
        authorization_details_types: Vec::new(),
        access_token_format: AccessTokenFormat::Jwt,
        access_token_audiences: audiences.iter().map(|a| resource(a)).collect(),
        access_token_signing_alg: SigningAlgorithm::Rs256,
        introspection_allowed: true,
        introspection_resources: audiences.iter().map(|a| resource(a)).collect(),
        ..confidential(&ALL_GRANTS)
    }
}

fn ecdh_key() -> DecryptionKey {
    DecryptionKey::generate_p256(KeyManagementAlgorithm::EcdhEs)
        .unwrap()
        .with_kid(Kid::try_new("rs-1".to_owned()).unwrap())
}

fn rsa_key() -> DecryptionKey {
    let der = SigningKey::generate_rsa(RsaKeySize::Bits2048)
        .unwrap()
        .to_pkcs8_der()
        .unwrap();
    DecryptionKey::from_pkcs8_der(&der, KeyManagementAlgorithm::RsaOaep256).unwrap()
}

fn jwks_of(key: &DecryptionKey) -> ClientKeys {
    let set = serde_json::json!({ "keys": [key.public_jwk()] });
    ClientKeys::Jwks(JwksDocument::try_new(set.to_string()).unwrap())
}

fn register_rs(w: &World, uri: &str, keys: ClientKeys, alg: JweAlgorithm, enc: JweEncryption) {
    block_on(w.fx.admin.register_resource_server(
        &ctx(),
        RegisterResourceServer {
            uri: uri.to_owned(),
            keys,
            alg,
            enc,
        },
    ))
    .unwrap();
}

fn access_of(tokens: &TokenResponse) -> String {
    tokens.access_token.expose().to_string()
}

fn client_credentials(
    w: &World,
    c: &Registered,
    resources: &[&str],
) -> Result<TokenResponse, TokenError> {
    exchange(
        &w.fx,
        c.basic(),
        with_resources(grant_request("client_credentials", Some("read")), resources),
    )
}

fn decrypt(token: &str, key: &DecryptionKey, enc: ContentEncryptionAlgorithm) -> jwe::Decrypted {
    jwe::decrypt(token, key, &[enc]).unwrap()
}

fn audits(w: &World, kind: AuditKind) -> Vec<komainu_application::AuditEvent> {
    w.fx.env
        .store
        .audit_events()
        .into_iter()
        .filter(|e| e.kind == kind)
        .collect()
}

fn introspect(w: &World, c: &Registered, token: &str) -> Introspection {
    block_on(w.fx.token.introspect(
        &ctx(),
        c.basic(),
        IntrospectionRequest {
            token: Some(token.to_owned()),
            ..IntrospectionRequest::default()
        },
    ))
    .unwrap()
}

fn jwt_payload_typ(jws: &str) -> String {
    use base64::Engine;
    let header = jws.split('.').next().unwrap();
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(header)
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    v["typ"].as_str().unwrap().to_owned()
}

#[test]
fn without_a_registered_resource_server_the_token_is_a_jws() {
    let w = world();
    let c = register(&w.fx, client(&[RS]));
    let token = access_of(&client_credentials(&w, &c, &[RS]).unwrap());
    assert_eq!(token.matches('.').count(), 2);
    assert!(audits(&w, AuditKind::TokenEncryptionFailed).is_empty());
}

#[test]
fn ecdh_es_a128gcm_issues_a_jwe_that_holds_the_jws() {
    let w = world();
    let key = ecdh_key();
    register_rs(
        &w,
        RS,
        jwks_of(&key),
        JweAlgorithm::EcdhEs,
        JweEncryption::A128Gcm,
    );
    let c = register(&w.fx, client(&[RS]));
    let token = access_of(&client_credentials(&w, &c, &[RS]).unwrap());
    assert_eq!(token.matches('.').count(), 4);
    let header = jwe::peek_header(&token).unwrap();
    assert_eq!(header.alg, KeyManagementAlgorithm::EcdhEs);
    assert_eq!(header.enc, ContentEncryptionAlgorithm::A128Gcm);
    assert_eq!(header.cty.as_deref(), Some("JWT"));
    assert_eq!(
        header.kid.as_ref().map(ToString::to_string).as_deref(),
        Some("rs-1")
    );
    let inner = decrypt(&token, &key, ContentEncryptionAlgorithm::A128Gcm);
    let jws = String::from_utf8(inner.plaintext.to_vec()).unwrap();
    assert_eq!(jws.matches('.').count(), 2);
    assert_eq!(jwt_payload_typ(&jws), "at+jwt");

    // Introspection and revocation work with the JWE string.
    let active = match introspect(&w, &c, &token) {
        Introspection::Active(t) => t,
        Introspection::Inactive => panic!("expected active"),
    };
    assert!(active.jti.is_some());
    assert!(
        w.fx.env
            .store
            .state()
            .access_tokens
            .values()
            .any(|r| r.jti.as_deref() == active.jti.as_deref())
    );
    block_on(w.fx.token.revoke(
        &ctx(),
        c.basic(),
        RevocationRequest {
            token: Some(token.clone()),
            ..RevocationRequest::default()
        },
    ))
    .unwrap();
    assert!(matches!(
        introspect(&w, &c, &token),
        Introspection::Inactive
    ));
}

#[test]
fn rsa_oaep_256_a256gcm_works() {
    let w = world();
    let key = rsa_key();
    register_rs(
        &w,
        RS,
        jwks_of(&key),
        JweAlgorithm::RsaOaep256,
        JweEncryption::A256Gcm,
    );
    let c = register(&w.fx, client(&[RS]));
    let token = access_of(&client_credentials(&w, &c, &[RS]).unwrap());
    let inner = decrypt(&token, &key, ContentEncryptionAlgorithm::A256Gcm);
    assert_eq!(inner.header.cty.as_deref(), Some("JWT"));
    let jws = String::from_utf8(inner.plaintext.to_vec()).unwrap();
    assert_eq!(jwt_payload_typ(&jws), "at+jwt");
}

#[test]
fn an_encrypting_resource_server_must_be_the_only_audience() {
    let w = world();
    register_rs(
        &w,
        RS,
        jwks_of(&ecdh_key()),
        JweAlgorithm::EcdhEs,
        JweEncryption::A128Gcm,
    );
    let c = register(&w.fx, client(&[RS, OTHER]));
    let err = client_credentials(&w, &c, &[RS, OTHER]).unwrap_err();
    assert!(
        matches!(
            err,
            TokenError::InvalidTarget(
                komainu_application::InvalidTargetReason::EncryptionRequiresSingleAudience
            )
        ),
        "{err:?}"
    );
    assert!(audits(&w, AuditKind::TokenEncryptionFailed).is_empty());
    let plain = access_of(&client_credentials(&w, &c, &[OTHER]).unwrap());
    assert_eq!(plain.matches('.').count(), 2);
}

#[test]
fn every_grant_encrypts() {
    let w = world();
    let key = ecdh_key();
    register_rs(
        &w,
        RS,
        jwks_of(&key),
        JweAlgorithm::EcdhEs,
        JweEncryption::A128Gcm,
    );
    let c = register(&w.fx, client(&[RS]));
    create_user(&w.fx, "alice");
    let code = obtain_code(&w.fx, &c.id, "alice", &[("scope", "read")]);
    let first = exchange(&w.fx, c.basic(), code_request(&code)).unwrap();
    assert_eq!(access_of(&first).matches('.').count(), 4);
    let refresh = first.refresh_token.as_ref().unwrap().expose().to_string();
    let second = exchange(&w.fx, c.basic(), refresh_request(&refresh, None)).unwrap();
    assert_eq!(access_of(&second).matches('.').count(), 4);
}

#[test]
fn a_failed_encryption_is_a_server_error_and_rolls_back() {
    let w = world();
    let uri = JwksUri::try_new("https://rs.example/jwks".to_owned()).unwrap();
    register_rs(
        &w,
        RS,
        ClientKeys::JwksUri(uri.clone()),
        JweAlgorithm::EcdhEs,
        JweEncryption::A128Gcm,
    );
    let c = register(&w.fx, client(&[RS]));
    create_user(&w.fx, "alice");
    let code = obtain_code(&w.fx, &c.id, "alice", &[("scope", "read")]);
    // The fetcher answers 404 by default.
    let err = exchange(&w.fx, c.basic(), code_request(&code)).unwrap_err();
    assert!(matches!(err, TokenError::Server(_)), "{err:?}");
    let failed = audits(&w, AuditKind::TokenEncryptionFailed);
    assert_eq!(failed.len(), 1);
    assert_eq!(
        failed[0].details.get("reason").map(String::as_str),
        Some("fetch_failed")
    );
    assert_eq!(
        failed[0].details.get("resource_server").map(String::as_str),
        Some(RS)
    );
    assert_eq!(
        failed[0].details.get("grant_type").map(String::as_str),
        Some("authorization_code")
    );
    assert!(audits(&w, AuditKind::TokenIssued).is_empty());
    assert!(w.fx.env.store.state().access_tokens.is_empty());

    // The code was not consumed: without the RS the same code issues a JWS.
    block_on(w.fx.admin.remove_resource_server(&ctx(), &resource(RS))).unwrap();
    let tokens = exchange(&w.fx, c.basic(), code_request(&code)).unwrap();
    assert_eq!(access_of(&tokens).matches('.').count(), 2);

    // The refresh token is not rotated by a failed issue.
    let refresh = tokens.refresh_token.as_ref().unwrap().expose().to_string();
    register_rs(
        &w,
        RS,
        ClientKeys::JwksUri(uri),
        JweAlgorithm::EcdhEs,
        JweEncryption::A128Gcm,
    );
    let err = exchange(&w.fx, c.basic(), refresh_request(&refresh, None)).unwrap_err();
    assert!(matches!(err, TokenError::Server(_)), "{err:?}");
    // The audit records the grant type of the request, as `token.issued` does.
    let failed = audits(&w, AuditKind::TokenEncryptionFailed);
    assert_eq!(failed.len(), 2);
    assert_eq!(
        failed[1].details.get("grant_type").map(String::as_str),
        Some("refresh_token")
    );
    block_on(w.fx.admin.remove_resource_server(&ctx(), &resource(RS))).unwrap();
    exchange(&w.fx, c.basic(), refresh_request(&refresh, None)).unwrap();
}

#[test]
fn a_jwks_uri_is_cached_between_issues() {
    let w = world();
    let key = ecdh_key();
    let uri = JwksUri::try_new("https://rs.example/jwks".to_owned()).unwrap();
    w.fetcher.set(
        &uri,
        Ok(serde_json::json!({ "keys": [key.public_jwk()] }).to_string()),
    );
    register_rs(
        &w,
        RS,
        ClientKeys::JwksUri(uri.clone()),
        JweAlgorithm::EcdhEs,
        JweEncryption::A128Gcm,
    );
    let c = register(&w.fx, client(&[RS]));
    for _ in 0..2 {
        let token = access_of(&client_credentials(&w, &c, &[RS]).unwrap());
        assert_eq!(token.matches('.').count(), 4);
    }
    assert_eq!(w.fetcher.calls(&uri), 1);
}

// ---- length limits ----

const LIMIT: usize = 15360;

/// A world whose scopes are 36-byte names (`s000...`) and tuning names `t0`, `t01`, ...
fn long_world() -> (World, Vec<String>, Vec<String>) {
    let base: Vec<String> = (0..420)
        .map(|i| format!("s{i:03}{}", "x".repeat(32)))
        .collect();
    let tune: Vec<String> = (0..60).map(|j| format!("t{}", "y".repeat(j))).collect();
    let definitions = base
        .iter()
        .chain(&tune)
        .map(|n| ScopeDefinition {
            name: ScopeToken::try_new(n.clone()).unwrap(),
            description: String::new(),
        })
        .collect();
    let w = world_with(ApplicationConfig::new(ISSUER).with_scopes(definitions));
    (w, base, tune)
}

fn issue_scopes(
    w: &World,
    c: &Registered,
    scopes: &[&str],
    resource: &str,
) -> Result<usize, TokenError> {
    let request = with_resources(
        grant_request("client_credentials", Some(&scopes.join(" "))),
        &[resource],
    );
    exchange(&w.fx, c.basic(), request).map(|t| access_of(&t).len())
}

fn long_client(w: &World, base: &[String], tune: &[String], audience: &str) -> Registered {
    let all = base
        .iter()
        .chain(tune)
        .cloned()
        .collect::<Vec<_>>()
        .join(" ");
    let mut input = client(&[audience]);
    input.allowed_scopes = scopes(&all);
    input.default_scopes = scopes(&all);
    register(&w.fx, input)
}

/// Finds the boundary: the longest token that is issued is at most 3 bytes below `LIMIT`, and
/// the next step fails (so the shortest token that fails is over `LIMIT`; see the unit test of
/// `within_issue_limit`). Returns the error of the first failure and the number of failed calls.
fn boundary(
    w: &World,
    c: &Registered,
    base: &[String],
    tune: &[String],
    resource: &str,
) -> (TokenError, usize) {
    let mut failures = 0;
    let mut issue = |scopes: &[&str]| {
        let result = issue_scopes(w, c, scopes, resource);
        failures += usize::from(result.is_err());
        result
    };
    let (mut lo, mut hi) = (1, base.len());
    let names = |n: usize| base[..n].iter().map(String::as_str).collect::<Vec<_>>();
    assert!(issue(&names(lo)).unwrap() <= LIMIT);
    assert!(issue(&names(hi)).is_err());
    while hi - lo > 1 {
        let mid = (lo + hi) / 2;
        if issue(&names(mid)).is_ok() {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    let mut last_ok = issue(&names(lo)).unwrap();
    assert!(last_ok <= LIMIT);
    for t in tune {
        // One tuning scope at a time: each step is one character longer than the previous one.
        let mut scopes = names(lo);
        scopes.push(t);
        match issue(&scopes) {
            Ok(len) => {
                assert!(len <= LIMIT, "{len}");
                last_ok = len;
            }
            Err(error) => {
                assert!(LIMIT - last_ok <= 3, "last ok {last_ok}");
                return (error, failures);
            }
        }
    }
    panic!("no failure found");
}

#[test]
fn an_unencrypted_token_over_15360_bytes_is_a_server_error_without_audit() {
    let (w, base, tune) = long_world();
    let c = long_client(&w, &base, &tune, OTHER);
    let (error, _) = boundary(&w, &c, &base, &tune, OTHER);
    assert!(
        format!("{error:?}").contains("access token exceeds 15360 bytes"),
        "{error:?}"
    );
    assert!(audits(&w, AuditKind::TokenEncryptionFailed).is_empty());
}

#[test]
fn an_encrypted_token_over_15360_bytes_is_audited_as_too_long() {
    let (w, base, tune) = long_world();
    register_rs(
        &w,
        RS,
        jwks_of(&ecdh_key()),
        JweAlgorithm::EcdhEs,
        JweEncryption::A128Gcm,
    );
    let c = long_client(&w, &base, &tune, RS);
    let (error, failures) = boundary(&w, &c, &base, &tune, RS);
    assert!(matches!(error, TokenError::Server(_)), "{error:?}");
    let failed = audits(&w, AuditKind::TokenEncryptionFailed);
    // Exactly one audit per failed issue.
    assert_eq!(failed.len(), failures);
    assert!(
        failed
            .iter()
            .all(|e| e.details.get("reason").map(String::as_str) == Some("too_long"))
    );
}

#[test]
fn the_largest_token_can_be_introspected_and_revoked() {
    let (w, base, _) = long_world();
    let c = long_client(&w, &base, &[], OTHER);
    let mut n = base.len();
    let token = loop {
        let names = base[..n].iter().map(String::as_str).collect::<Vec<_>>();
        let request = with_resources(
            grant_request("client_credentials", Some(&names.join(" "))),
            &[OTHER],
        );
        match exchange(&w.fx, c.basic(), request) {
            Ok(t) if access_of(&t).len() > LIMIT - 100 => break access_of(&t),
            Ok(_) => panic!("too small"),
            Err(_) => n -= 2,
        }
    };
    assert!(token.len() <= LIMIT);
    assert!(matches!(
        introspect(&w, &c, &token),
        Introspection::Active(_)
    ));
    block_on(w.fx.token.revoke(
        &ctx(),
        c.basic(),
        RevocationRequest {
            token: Some(token.clone()),
            ..RevocationRequest::default()
        },
    ))
    .unwrap();
    assert!(matches!(
        introspect(&w, &c, &token),
        Introspection::Inactive
    ));
}

#[test]
fn an_opaque_token_accepts_16384_bytes_and_rejects_16385() {
    assert!(komainu_domain::OpaqueToken::try_new(Secret::new("a".repeat(16384))).is_ok());
    assert!(komainu_domain::OpaqueToken::try_new(Secret::new("a".repeat(16385))).is_err());
}

#[test]
fn introspection_jti_comes_from_the_stored_value() {
    let w = world();
    let c = register(&w.fx, client(&[RS]));
    let token = access_of(&client_credentials(&w, &c, &[RS]).unwrap());
    let active = match introspect(&w, &c, &token) {
        Introspection::Active(t) => t,
        Introspection::Inactive => panic!("expected active"),
    };
    assert!(active.jti.is_some());

    // A row stored before the migration has no jti.
    w.fx.env.store.modify_state(|state| {
        for record in state.access_tokens.values_mut() {
            record.jti = None;
        }
    });
    match introspect(&w, &c, &token) {
        Introspection::Active(t) => assert!(t.jti.is_none()),
        Introspection::Inactive => panic!("expected active"),
    }

    let opaque = register(
        &w.fx,
        RegisterClient {
            access_token_audiences: vec![resource(RS)],
            ..confidential(&ALL_GRANTS)
        },
    );
    let opaque_token = access_of(
        &exchange(
            &w.fx,
            opaque.basic(),
            with_resources(grant_request("client_credentials", Some("read")), &[RS]),
        )
        .unwrap(),
    );
    let introspector = register(
        &w.fx,
        RegisterClient {
            authorization_details_types: Vec::new(),
            introspection_allowed: true,
            introspection_resources: vec![resource(RS)],
            ..confidential(&ALL_GRANTS)
        },
    );
    match introspect(&w, &introspector, &opaque_token) {
        Introspection::Active(t) => assert!(t.jti.is_none()),
        Introspection::Inactive => panic!("expected active"),
    }
}
