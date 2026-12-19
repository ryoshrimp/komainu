//! A resource server in the same process as the authorization server: `/api/items` accepts
//! only access tokens issued for `http://127.0.0.1:3000/api` that carry the `read` scope.
//! No database is needed: the store lives in memory.
//!
//! The resource also publishes its protected resource metadata (RFC 9728).
//!
//! ```text
//! cargo run -p komainu --example resource_server
//! curl -s http://127.0.0.1:3000/.well-known/oauth-protected-resource/api
//! ```

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::routing::get;
use komainu::Komainu;
use komainu::adapter_std::{OsSecureRandom, SystemClock};
use komainu::application::{
    ApplicationConfig, RegisterClient, RequestContext, ScopeDefinition, new_uuid_v7,
};
use komainu::domain::{
    AccessTokenFormat, ClientName, ClientType, GrantType, ResourceUri, ScopeSet, ScopeToken,
    SigningAlgorithm, TokenEndpointAuthMethod,
};
use komainu::http::{HttpConfig, TokenServiceVerifier};
use komainu::resource_server::{Authenticated, BearerConfig, BearerLayer, BearerRejection};
use komainu_testkit::InMemoryUnitOfWorkFactory;

const ISSUER: &str = "http://127.0.0.1:3000";
const RESOURCE: &str = "http://127.0.0.1:3000/api";

async fn list_items(auth: Authenticated) -> Result<String, BearerRejection> {
    auth.require_scopes(&["read"])?;
    Ok(format!("items for client {}\n", auth.token().client_id))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let application = ApplicationConfig::new(ISSUER).with_scopes(vec![ScopeDefinition {
        name: ScopeToken::try_new("read".to_owned())?,
        description: "Read items".to_owned(),
    }]);
    let komainu = Komainu::builder()
        .store(InMemoryUnitOfWorkFactory::new())
        .application_config(application)
        .http_config(HttpConfig::new_insecure(ISSUER)?)
        .build()?;

    let ctx = RequestContext {
        request_id: new_uuid_v7(&SystemClock, &OsSecureRandom).to_string(),
        client_ip: None,
        client_certificate: None,
    };
    let registered = komainu
        .admin()
        .register_client(
            &ctx,
            RegisterClient {
                tls_client_certificate_bound_access_tokens: false,
                client_id: None,
                authorization_details_types: Vec::new(),
                name: ClientName::try_new("Example".to_owned())?,
                client_type: ClientType::Confidential,
                auth_method: TokenEndpointAuthMethod::ClientSecretBasic,
                redirect_uris: Vec::new(),
                grant_types: [GrantType::ClientCredentials].into_iter().collect(),
                allowed_scopes: ScopeSet::parse("read")?,
                default_scopes: ScopeSet::parse("read")?,
                skip_consent: false,
                keys: None,
                allowed_origins: Vec::new(),
                frame_ancestors: Vec::new(),
                access_token_format: AccessTokenFormat::Opaque,
                access_token_audiences: vec![ResourceUri::try_new(RESOURCE.to_owned())?],
                access_token_signing_alg: SigningAlgorithm::Rs256,
                introspection_allowed: false,
                introspection_signed_response_alg: SigningAlgorithm::Rs256,
                introspection_encryption: None,
                introspection_resources: Vec::new(),
                dpop_bound_access_tokens: false,
                require_pushed_authorization_requests: false,
                require_signed_request_object: false,
                response_modes: None,
                authorization_signed_response_alg: SigningAlgorithm::Es256,
                tls_client_auth_subject: None,
                security_profile: None,
            },
        )
        .await?;
    let client_id = registered.client.id.as_inner().to_string();
    let secret = registered.secret.ok_or("no client secret was generated")?;

    let metadata = komainu
        .protected_resource_metadata(RESOURCE)?
        .with_scopes_supported(["read"])?;
    let config = BearerConfig::new(RESOURCE)?.with_metadata(metadata)?;
    let metadata_router = config.metadata().expect("set above").router();
    let layer = BearerLayer::new(
        config,
        Arc::new(TokenServiceVerifier::new(komainu.token().clone())),
    );
    let api = Router::new()
        .route("/api/items", get(list_items))
        .route_layer(layer);
    let app = komainu.router().merge(api).merge(metadata_router);

    println!("get a token:");
    println!(
        "  curl -s -u '{client_id}:{}' -d grant_type=client_credentials {ISSUER}/token",
        secret.expose()
    );
    println!("call the API with its access_token:");
    println!("  curl -i -H 'Authorization: Bearer <access_token>' {ISSUER}/api/items");
    println!("the protected resource metadata:");
    println!("  curl -s {ISSUER}/.well-known/oauth-protected-resource/api");
    println!("without a token the API answers 401:");
    println!("  curl -i {ISSUER}/api/items");

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}
