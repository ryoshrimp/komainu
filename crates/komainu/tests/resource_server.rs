//! A resource server protected by `BearerLayer` next to the authorization server, as in the
//! `resource_server` example.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::routing::get;
use http_body_util::BodyExt;
use komainu::Komainu;
use komainu::application::{ApplicationConfig, RegisterClient, RequestContext, ScopeDefinition};
use komainu::domain::{
    AccessTokenFormat, AccessTokenSettings, AuthorizationSettings, ClientName, ClientType,
    GrantType, IntrospectionSettings, ResourceUri, ScopeSet, ScopeToken, SigningAlgorithm,
    TokenEndpointAuthMethod,
};
use komainu::http::{HttpConfig, TokenServiceVerifier};
use komainu::resource_server::{
    Authenticated, BearerConfig, BearerLayer, BearerRejection, ProtectedResourceMetadata,
    ProtectedResourceMetadataError,
};
use komainu_testkit::InMemoryUnitOfWorkFactory;
use serde_json::Value;
use tower::ServiceExt;

const ISSUER: &str = "http://127.0.0.1:3000";
const RESOURCE: &str = "http://127.0.0.1:3000/api";

async fn list_items(auth: Authenticated) -> Result<String, BearerRejection> {
    auth.require_scopes(&["read"])?;
    Ok(format!("items for client {}", auth.token().client_id))
}

fn build(issuer: &str, http: HttpConfig) -> Komainu {
    Komainu::builder()
        .store(InMemoryUnitOfWorkFactory::new())
        .application_config(ApplicationConfig::new(issuer))
        .http_config(http)
        .build()
        .unwrap()
}

async fn app() -> (Router, String, String) {
    let application = ApplicationConfig::new(ISSUER).with_scopes(vec![ScopeDefinition {
        name: ScopeToken::try_new("read".to_owned()).unwrap(),
        description: "Read items".to_owned(),
    }]);
    let komainu = Komainu::builder()
        .store(InMemoryUnitOfWorkFactory::new())
        .application_config(application)
        .http_config(HttpConfig::new_insecure(ISSUER).unwrap())
        .build()
        .unwrap();
    let ctx = RequestContext {
        request_id: "test".to_owned(),
        client_ip: None,
        client_certificate: None,
    };
    let registered = komainu
        .admin()
        .register_client(
            &ctx,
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
                    format: AccessTokenFormat::Opaque,
                    audiences: vec![ResourceUri::try_new(RESOURCE.to_owned()).unwrap()],
                    signing_alg: SigningAlgorithm::Rs256,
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
    let metadata = komainu
        .protected_resource_metadata(RESOURCE)
        .unwrap()
        .with_scopes_supported(["read"])
        .unwrap();
    let config = BearerConfig::new(RESOURCE)
        .unwrap()
        .with_metadata(metadata)
        .unwrap();
    let metadata_router = config.metadata().expect("set above").router();
    let layer = BearerLayer::new(
        config,
        Arc::new(TokenServiceVerifier::new(komainu.token().clone())),
    );
    let api = Router::new()
        .route("/api/items", get(list_items))
        .route_layer(layer);
    (
        komainu.router().merge(api).merge(metadata_router),
        registered.client.id.as_inner().to_string(),
        registered.secret.unwrap().expose().to_owned(),
    )
}

#[tokio::test]
async fn client_credentials_token_opens_the_api() {
    let (router, client_id, secret) = app().await;
    let request = Request::builder()
        .method("POST")
        .uri("/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "grant_type=client_credentials&client_id={client_id}&client_secret={secret}"
        )))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&body).unwrap();
    let token = json["access_token"].as_str().unwrap();

    let request = Request::builder()
        .uri("/api/items")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn request_without_a_token_is_401() {
    let (router, _, _) = app().await;
    let request = Request::builder()
        .uri("/api/items")
        .body(Body::empty())
        .unwrap();
    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response.headers()[header::WWW_AUTHENTICATE],
        "Bearer resource_metadata=\"http://127.0.0.1:3000/.well-known/oauth-protected-resource/api\""
    );
}

#[tokio::test]
async fn metadata_is_served_without_a_token() {
    let (router, _, _) = app().await;
    let request = Request::builder()
        .uri("/.well-known/oauth-protected-resource/api")
        .body(Body::empty())
        .unwrap();
    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["resource"], RESOURCE);
    assert_eq!(json["authorization_servers"], serde_json::json!([ISSUER]));
    assert_eq!(json["scopes_supported"], serde_json::json!(["read"]));
    assert_eq!(
        json["bearer_methods_supported"],
        serde_json::json!(["header"])
    );
}

#[test]
fn facade_matches_the_manual_construction() {
    let komainu = build(ISSUER, HttpConfig::new_insecure(ISSUER).unwrap());
    let manual = ProtectedResourceMetadata::new(RESOURCE)
        .unwrap()
        .with_authorization_server(ISSUER)
        .unwrap();
    assert_eq!(
        komainu.protected_resource_metadata(RESOURCE).unwrap(),
        manual
    );
}

#[test]
fn facade_rejects_an_issuer_that_is_not_a_valid_identifier() {
    let insecure = build(
        "http://auth.internal",
        HttpConfig::new_insecure("http://auth.internal").unwrap(),
    );
    let not_normalized = build(
        "https://Auth.example",
        HttpConfig::new("https://Auth.example").unwrap(),
    );
    for komainu in [insecure, not_normalized] {
        assert_eq!(
            komainu.protected_resource_metadata(RESOURCE),
            Err(ProtectedResourceMetadataError::InvalidAuthorizationServer)
        );
    }
}
