use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::routing::get;
use komainu_resource_server::{
    BearerConfig, BearerLayer, BearerToken, BoxFuture, ProtectedResourceMetadata, TokenVerifier,
    VerifiedToken, VerifyError,
};
use tower::ServiceExt;

struct RejectAll;

impl TokenVerifier for RejectAll {
    fn verify<'a>(
        &'a self,
        _token: &'a BearerToken,
    ) -> BoxFuture<'a, Result<Option<VerifiedToken>, VerifyError>> {
        Box::pin(async { Ok(None) })
    }
}

fn app() -> Router {
    let config = BearerConfig::new("https://api.example/mcp")
        .unwrap()
        .with_metadata(ProtectedResourceMetadata::new("https://api.example/mcp").unwrap())
        .unwrap();
    let metadata_router = config.metadata().unwrap().router();
    Router::new()
        .route("/mcp", get(|| async { "ok" }))
        .route_layer(BearerLayer::new(config, Arc::new(RejectAll)))
        .merge(metadata_router)
}

async fn send_get(uri: &str) -> axum::response::Response {
    app()
        .oneshot(Request::get(uri).body(Body::empty()).unwrap())
        .await
        .unwrap()
}

#[tokio::test]
async fn metadata_is_public() {
    let res = send_get("/.well-known/oauth-protected-resource/mcp").await;
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn api_challenge_points_to_metadata() {
    let res = send_get("/mcp").await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        res.headers()[header::WWW_AUTHENTICATE],
        "Bearer resource_metadata=\"https://api.example/.well-known/oauth-protected-resource/mcp\""
    );
}

#[test]
fn jwks_uri_is_serialized_after_authorization_servers() {
    let m = ProtectedResourceMetadata::new("https://api.example/mcp").unwrap();
    assert!(m.jwks_uri().is_none());
    assert!(!serde_json::to_string(&m).unwrap().contains("jwks_uri"));
    let m = m
        .with_authorization_server("https://auth.example")
        .unwrap()
        .with_jwks_uri("https://api.example/jwks.json")
        .unwrap()
        .with_scopes_supported(["read"])
        .unwrap();
    assert_eq!(
        m.jwks_uri().map(url::Url::as_str),
        Some("https://api.example/jwks.json")
    );
    assert_eq!(
        serde_json::to_string(&m).unwrap(),
        r#"{"resource":"https://api.example/mcp","authorization_servers":["https://auth.example"],"jwks_uri":"https://api.example/jwks.json","scopes_supported":["read"],"bearer_methods_supported":["header"]}"#
    );
}

#[test]
fn jwks_uri_validation() {
    let m = ProtectedResourceMetadata::new("https://api.example/mcp").unwrap();
    for ok in [
        "https://api.example/jwks.json?v=1",
        "http://localhost:3000/jwks.json",
    ] {
        assert!(m.clone().with_jwks_uri(ok).is_ok(), "{ok}");
    }
    for bad in [
        "ftp://api.example/jwks.json",
        "http://api.example/jwks.json",
        "https://user@api.example/jwks.json",
        "https://user:pw@api.example/jwks.json",
        "https://api.example/jwks.json#k",
        "not a url",
    ] {
        assert_eq!(
            m.clone().with_jwks_uri(bad).unwrap_err(),
            komainu_resource_server::ProtectedResourceMetadataError::InvalidJwksUri,
            "{bad}"
        );
    }
}
