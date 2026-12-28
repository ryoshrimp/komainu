//! Acceptance tests of `ServerCapabilities`.

mod common;

use common::{Fixture, caps_of, config, mtls_config};
use komainu_application::{ApplicationConfig, ResponseMode, ResponseType, ServerCapabilities};
use komainu_domain::{CodeChallengeMethod, GrantType, TokenEndpointAuthMethod};

#[test]
fn private_clients_only_by_default() {
    let caps = caps_of(&config());
    let expected = vec![
        TokenEndpointAuthMethod::ClientSecretBasic,
        TokenEndpointAuthMethod::ClientSecretPost,
        TokenEndpointAuthMethod::PrivateKeyJwt,
    ];
    assert_eq!(caps.token_endpoint_auth_methods, expected);
    assert_eq!(caps.revocation_endpoint_auth_methods, expected);
}

#[test]
fn public_clients_add_none_last() {
    let caps = caps_of(&config().with_allow_public_clients(true));
    let expected = vec![
        TokenEndpointAuthMethod::ClientSecretBasic,
        TokenEndpointAuthMethod::ClientSecretPost,
        TokenEndpointAuthMethod::PrivateKeyJwt,
        TokenEndpointAuthMethod::None,
    ];
    assert_eq!(caps.token_endpoint_auth_methods, expected);
    assert_eq!(caps.revocation_endpoint_auth_methods, expected);
}

#[test]
fn scopes_follow_configuration_order() {
    let caps = caps_of(&config());
    let names: Vec<&str> = caps.scopes.iter().map(|s| s.as_str()).collect();
    assert_eq!(names, ["read", "write"]);
    assert!(
        caps_of(&ApplicationConfig::new("https://as.example.com"))
            .scopes
            .is_empty()
    );
}

#[test]
fn fixed_lists() {
    use komainu_jose::Algorithm;
    let caps = caps_of(&config());
    assert_eq!(caps.response_types, [ResponseType::Code]);
    assert_eq!(caps.response_modes, [ResponseMode::Query]);
    assert_eq!(
        caps.grant_types,
        [
            GrantType::AuthorizationCode,
            GrantType::ClientCredentials,
            GrantType::RefreshToken,
            GrantType::JwtBearer
        ]
    );
    assert_eq!(caps.code_challenge_methods, [CodeChallengeMethod::S256]);
    assert_eq!(
        caps.request_object_signing_algs,
        [Algorithm::Rs256, Algorithm::Es256]
    );
    assert_eq!(ResponseType::Code.as_str(), "code");
    assert_eq!(ResponseMode::Query.as_str(), "query");
}

#[test]
fn require_signed_request_object_follows_the_configuration() {
    assert!(!caps_of(&config()).require_signed_request_object);
    assert!(
        caps_of(&config().with_require_signed_request_object(true)).require_signed_request_object
    );
}

#[test]
fn token_service_reports_the_same_capabilities() {
    let cfg = config().with_allow_public_clients(true);
    let fx = Fixture::with_config(cfg.clone());
    assert_eq!(fx.token.server_capabilities(), caps_of(&cfg));
}

#[test]
fn private_key_jwt_and_algs_are_advertised_unless_disabled() {
    use komainu_jose::Algorithm;
    let caps = caps_of(&config());
    let expected = vec![
        TokenEndpointAuthMethod::ClientSecretBasic,
        TokenEndpointAuthMethod::ClientSecretPost,
        TokenEndpointAuthMethod::PrivateKeyJwt,
    ];
    assert_eq!(caps.token_endpoint_auth_methods, expected);
    assert_eq!(caps.revocation_endpoint_auth_methods, expected);
    assert_eq!(
        caps.token_endpoint_auth_signing_algs,
        [Algorithm::Rs256, Algorithm::Es256]
    );
    assert_eq!(
        caps.revocation_endpoint_auth_signing_algs,
        [Algorithm::Rs256, Algorithm::Es256]
    );
    assert_eq!(
        caps.grant_types,
        [
            GrantType::AuthorizationCode,
            GrantType::ClientCredentials,
            GrantType::RefreshToken,
            GrantType::JwtBearer
        ]
    );
    let with_public = caps_of(&config().with_allow_public_clients(true));
    assert_eq!(
        with_public.token_endpoint_auth_methods.last(),
        Some(&TokenEndpointAuthMethod::None)
    );
    // Disabled, nothing about assertions is advertised.
    let plain = caps_of(
        &config()
            .with_disabled_auth_methods([TokenEndpointAuthMethod::PrivateKeyJwt].into())
            .with_disabled_grant_types([GrantType::JwtBearer].into()),
    );
    assert!(plain.token_endpoint_auth_signing_algs.is_empty());
    assert_eq!(
        plain.request_object_signing_algs,
        [Algorithm::Rs256, Algorithm::Es256]
    );
    assert!(!plain.grant_types.contains(&GrantType::JwtBearer));
}

#[test]
fn introspection_lists_follow_revocation_without_none() {
    let caps = caps_of(&config().with_allow_public_clients(true));
    assert_eq!(
        caps.introspection_endpoint_auth_methods,
        [
            TokenEndpointAuthMethod::ClientSecretBasic,
            TokenEndpointAuthMethod::ClientSecretPost,
            TokenEndpointAuthMethod::PrivateKeyJwt,
        ]
    );
    assert!(
        caps.revocation_endpoint_auth_methods
            .contains(&TokenEndpointAuthMethod::None)
    );
    assert_eq!(
        caps.introspection_endpoint_auth_signing_algs,
        caps.revocation_endpoint_auth_signing_algs
    );
    assert!(!caps.introspection_endpoint_auth_signing_algs.is_empty());
}

#[test]
fn authorization_details_types_are_the_ones_of_the_policy() {
    use komainu_application::{
        AuthorizationDetailTypeDefinition, ConfiguredAuthorizationDetailsPolicy,
    };
    use komainu_domain::AuthorizationDetailType;

    assert!(caps_of(&config()).authorization_details_types.is_empty());
    let definition = |value: &str| AuthorizationDetailTypeDefinition {
        detail_type: AuthorizationDetailType::try_new(value).unwrap(),
        description: "described".to_owned(),
    };
    let cfg = config().with_authorization_details_types(vec![definition("b"), definition("a")]);
    assert_eq!(caps_of(&cfg).authorization_details_types, ["b", "a"]);
    // A custom policy decides, not the configuration.
    let policy = ConfiguredAuthorizationDetailsPolicy::new(vec![definition("c")]);
    let caps = ServerCapabilities::new(&cfg, &policy);
    assert_eq!(caps.authorization_details_types, ["c"]);
}

#[test]
fn mutual_tls_methods_follow_certificates_and_anchors() {
    use TokenEndpointAuthMethod::*;
    let base = [ClientSecretBasic, ClientSecretPost, PrivateKeyJwt];
    let with = |methods: &[TokenEndpointAuthMethod]| {
        let mut all = base.to_vec();
        all.extend_from_slice(methods);
        all
    };
    // No client certificates: neither.
    assert_eq!(caps_of(&config()).token_endpoint_auth_methods, with(&[]));
    // Certificates without anchors: only self-signed.
    let certs = config().with_client_certificates(true);
    assert_eq!(
        caps_of(&certs).token_endpoint_auth_methods,
        with(&[SelfSignedTlsClientAuth])
    );
    // Certificates and anchors: both, before none.
    let both = caps_of(&mtls_config().with_allow_public_clients(true));
    assert_eq!(
        both.token_endpoint_auth_methods,
        with(&[TlsClientAuth, SelfSignedTlsClientAuth, None])
    );
    assert_eq!(
        both.introspection_endpoint_auth_methods,
        with(&[TlsClientAuth, SelfSignedTlsClientAuth])
    );
    // No algorithm is advertised for them.
    assert_eq!(
        both.token_endpoint_auth_signing_algs,
        caps_of(&config()).token_endpoint_auth_signing_algs
    );
    // Disabling wins over the anchors.
    let disabled_config = mtls_config().with_disabled_auth_methods([TlsClientAuth].into());
    assert!(disabled_config.validate().is_ok());
    let disabled = caps_of(&disabled_config);
    assert_eq!(
        disabled.token_endpoint_auth_methods,
        with(&[SelfSignedTlsClientAuth])
    );
}
