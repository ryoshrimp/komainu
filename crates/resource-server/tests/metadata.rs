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
