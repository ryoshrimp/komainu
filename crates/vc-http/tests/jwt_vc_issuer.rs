use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use komainu_vci::{JwtVcIssuerMetadata, Url};
use serde_json::Value;
use tower::ServiceExt;

fn jwks_uri() -> Url {
    Url::parse("https://issuer.example/jwks").unwrap()
}

async fn call(m: &JwtVcIssuerMetadata, method: Method, uri: &str) -> axum::response::Response {
    komainu_vc_http::jwt_vc_issuer_router::<()>(m)
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn f14_router_get_head_and_others() {
    let m =
        JwtVcIssuerMetadata::with_jwks_uri("https://issuer.example/tenant", jwks_uri()).unwrap();
    let path = "/.well-known/jwt-vc-issuer/tenant";

    let r = call(&m, Method::GET, path).await;
    assert_eq!(r.status(), StatusCode::OK);
    let h = r.headers().clone();
    assert_eq!(h[header::CONTENT_TYPE], "application/json;charset=UTF-8");
    assert_eq!(h[header::CACHE_CONTROL], "public, max-age=3600");
    assert_eq!(h[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
    let body = r.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        serde_json::to_value(&m).unwrap()
    );

    let r = call(&m, Method::HEAD, path).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        r.headers()[header::CONTENT_TYPE],
        "application/json;charset=UTF-8"
    );

    assert_eq!(
        call(&m, Method::GET, "/.well-known/jwt-vc-issuer")
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&m, Method::GET, "/other").await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(
            &m,
            Method::GET,
            "/.well-known/openid-credential-issuer/tenant"
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&m, Method::POST, path).await.status(),
        StatusCode::METHOD_NOT_ALLOWED
    );
}
