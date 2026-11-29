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
use komainu::bearer::{Authenticated, BearerConfig, BearerLayer, BearerRejection};
use komainu::domain::{
    AccessTokenFormat, ClientName, ClientType, GrantType, ResourceUri, ScopeSet, ScopeToken,
    SigningAlgorithm, TokenEndpointAuthMethod,
};
use komainu::http::{HttpConfig, TokenServiceVerifier};
use komainu_testkit::InMemoryUnitOfWorkFactory;
use serde_json::Value;
use tower::ServiceExt;

const ISSUER: &str = "http://127.0.0.1:3000";
const RESOURCE: &str = "http://127.0.0.1:3000/api";

async fn list_items(auth: Authenticated) -> Result<String, BearerRejection> {
    auth.require_scopes(&["read"])?;
    Ok(format!("items for client {}", auth.token().client_id))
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
    };
    let registered = komainu
        .admin()
        .register_client(
            &ctx,
            RegisterClient {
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
                access_token_format: AccessTokenFormat::Opaque,
                access_token_audiences: vec![ResourceUri::try_new(RESOURCE.to_owned()).unwrap()],
                access_token_signing_alg: SigningAlgorithm::Rs256,
                introspection_allowed: false,
                introspection_signed_response_alg: SigningAlgorithm::Rs256,
                introspection_resources: Vec::new(),
            },
        )
        .await
        .unwrap();
    let layer = BearerLayer::new(
        BearerConfig::new(RESOURCE).unwrap(),
        Arc::new(TokenServiceVerifier::new(komainu.token().clone())),
    );
    let api = Router::new()
        .route("/api/items", get(list_items))
        .route_layer(layer);
    (
        komainu.router().merge(api),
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
    assert_eq!(response.headers()[header::WWW_AUTHENTICATE], "Bearer");
}
