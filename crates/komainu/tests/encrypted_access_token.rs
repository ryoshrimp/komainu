//! An access token the authorization server encrypts for a registered resource server is
//! accepted by `JwtVerifier` with the matching decryption key.

use std::sync::Arc;

use komainu::application::{
    ApplicationConfig, RegisterClient, RegisterResourceServer, RequestContext, ScopeDefinition,
    TokenRequest,
};
use komainu::domain::{
    AccessTokenFormat, AccessTokenSettings, AuthorizationSettings, ClientKeys, ClientName,
    ClientType, GrantType, IntrospectionSettings, JweAlgorithm, JweEncryption, JwksDocument,
    ResourceUri, ScopeSet, ScopeToken, SigningAlgorithm, TokenEndpointAuthMethod,
};
use komainu::http::HttpConfig;
use komainu::{Komainu, SigningConfig, SigningPolicy};
use komainu_resource_server::jwt::{Algorithm, JwkSet, JwtVerifier, KeySource};
use komainu_resource_server::{BearerToken, DecryptionKey, KeyManagementAlgorithm, TokenVerifier};
use komainu_testkit::{InMemoryUnitOfWorkFactory, TestKeySealer};

const ISSUER: &str = "https://auth.example.com";
const RESOURCE: &str = "https://rs.example.com";

fn ctx() -> RequestContext {
    RequestContext {
        request_id: "test".to_owned(),
        client_ip: None,
        client_certificate: None,
    }
}

#[tokio::test]
async fn the_resource_server_accepts_the_encrypted_token_it_was_issued() {
    let komainu = Komainu::builder()
        .store(InMemoryUnitOfWorkFactory::new())
        .application_config(
            ApplicationConfig::new(ISSUER)
                .with_scopes(vec![ScopeDefinition {
                    name: ScopeToken::try_new("read".to_owned()).unwrap(),
                    description: "Read".to_owned(),
                }])
                .with_signing(
                    SigningConfig::new(vec![SigningAlgorithm::Es256], SigningPolicy::default())
                        .unwrap(),
                ),
        )
        .key_sealer(Arc::new(TestKeySealer))
        .http_config(HttpConfig::new(ISSUER).unwrap())
        .build()
        .unwrap();
    let signing = komainu.signing_keys().unwrap();
    signing.rotate_due(&ctx()).await.unwrap();

    let key = DecryptionKey::generate_p256(KeyManagementAlgorithm::EcdhEs).unwrap();
    let jwks = serde_json::json!({ "keys": [key.public_jwk()] }).to_string();
    komainu
        .admin()
        .register_resource_server(
            &ctx(),
            RegisterResourceServer {
                uri: RESOURCE.to_owned(),
                keys: ClientKeys::Jwks(JwksDocument::try_new(jwks).unwrap()),
                alg: JweAlgorithm::EcdhEs,
                enc: JweEncryption::A128Gcm,
            },
        )
        .await
        .unwrap();
    let registered = komainu
        .admin()
        .register_client(
            &ctx(),
            RegisterClient {
                client_id: None,
                authorization_details_types: Vec::new(),
                name: ClientName::try_new("Example".to_owned()).unwrap(),
                client_type: ClientType::Confidential,
                auth_method: TokenEndpointAuthMethod::ClientSecretPost,
                redirect_uris: Vec::new(),
                grant_types: [GrantType::ClientCredentials].into_iter().collect(),
                allowed_scopes: ScopeSet::parse("read").unwrap(),
                default_scopes: ScopeSet::parse("read").unwrap(),
                skip_consent: false,
                keys: None,
                allowed_origins: Vec::new(),
                frame_ancestors: Vec::new(),
                tls_client_auth_subject: None,
                security_profile: None,
                access_token: AccessTokenSettings {
                    tls_client_certificate_bound: false,
                    format: AccessTokenFormat::Jwt,
                    audiences: vec![ResourceUri::try_new(RESOURCE.to_owned()).unwrap()],
                    signing_alg: SigningAlgorithm::Es256,
                    dpop_bound: false,
                },
                introspection: IntrospectionSettings {
                    allowed: false,
                    signed_response_alg: SigningAlgorithm::Rs256,
                    encryption: None,
                    resources: Vec::new(),
                },
                authorization: AuthorizationSettings {
                    require_pushed_requests: false,
                    require_signed_request_object: false,
                    response_modes: None,
                    signed_response_alg: SigningAlgorithm::Es256,
                },
            },
        )
        .await
        .unwrap();
    let response = komainu
        .token()
        .exchange(
            &ctx(),
            komainu::application::ClientAuthentication::Post {
                client_id: registered.client.id.as_inner().to_string(),
                secret: komainu::domain::Secret::new(
                    registered.secret.unwrap().expose().to_owned(),
                ),
            },
            TokenRequest {
                grant_type: Some("client_credentials".to_owned()),
                resources: vec![RESOURCE.to_owned()],
                ..TokenRequest::default()
            },
        )
        .await
        .unwrap();
    let token = response.access_token.expose().to_string();
    assert_eq!(token.matches('.').count(), 4, "a JWE has five parts");

    let set = JwkSet::from_json(&signing.jwks_json().await.unwrap()).unwrap();
    let builder = || {
        JwtVerifier::builder(ISSUER, RESOURCE, KeySource::Static(set.clone()))
            .algorithms([Algorithm::Es256])
    };
    let verifier = builder()
        .decryption_keys(vec![key.clone()])
        .build()
        .unwrap();
    let verified = verifier
        .verify(&BearerToken::new(token.clone()).unwrap())
        .await
        .unwrap()
        .expect("the encrypted token is accepted");
    assert_eq!(
        verified.client_id,
        registered.client.id.as_inner().to_string()
    );

    // The same token, decrypted by hand and verified as a plain JWS without keys, gives the
    // same `VerifiedToken`.
    let opened = komainu::jose::jwe::decrypt(
        &token,
        &key,
        &[komainu::jose::jwe::ContentEncryptionAlgorithm::A128Gcm],
    )
    .unwrap();
    let jws = String::from_utf8(opened.plaintext.to_vec()).unwrap();
    assert_eq!(jws.matches('.').count(), 2, "the plaintext is a JWS");
    let from_jws = builder()
        .build()
        .unwrap()
        .verify(&BearerToken::new(jws).unwrap())
        .await
        .unwrap()
        .expect("the inner JWS is accepted");
    assert_eq!(verified, from_jws);

    let without_keys = builder().build().unwrap();
    assert!(
        without_keys
            .verify(&BearerToken::new(token).unwrap())
            .await
            .unwrap()
            .is_none()
    );
}
