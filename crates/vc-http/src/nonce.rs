//! The Nonce Endpoint (OID4VCI §7).

use axum::{
    Router,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use komainu_vci::{CredentialIssuerMetadata, NonceError, NonceIssuer};
use time::OffsetDateTime;

use crate::metadata::JSON_CONTENT_TYPE;

/// A router that answers `POST` at the path of the metadata's `nonce_endpoint`. The request
/// body is not read. A router with no route is returned when the metadata has no
/// `nonce_endpoint` (no configuration has `key_binding`).
///
/// The answer is 200 with `{"c_nonce":"..."}`, `Content-Type: application/json;charset=UTF-8`,
/// `Cache-Control: no-store` and `Access-Control-Allow-Origin: *`. When the OS gives no
/// random bytes it is 500 with no body. Other methods get 405.
///
/// If any configuration uses `key_binding`, always `merge` this router together with
/// [`metadata_router`](crate::metadata_router). Without it the metadata advertises a
/// `nonce_endpoint` that nothing answers.
pub fn nonce_router<S>(nonces: &NonceIssuer, metadata: &CredentialIssuerMetadata) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let Some(endpoint) = metadata.nonce_endpoint() else {
        return Router::new();
    };
    let issuer = nonces.clone();
    Router::new().route(
        endpoint.path(),
        post(move || {
            let issuer = issuer.clone();
            async move { nonce_response(issuer.issue(OffsetDateTime::now_utc())) }
        }),
    )
}

fn nonce_response(result: Result<String, NonceError>) -> Response {
    let mut response = match result {
        Ok(c_nonce) => {
            let body = serde_json::json!({ "c_nonce": c_nonce }).to_string();
            let mut response = Response::new(axum::body::Body::from(body));
            let headers = response.headers_mut();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static(JSON_CONTENT_TYPE),
            );
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_ORIGIN,
                HeaderValue::from_static("*"),
            );
            response
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    #[tokio::test]
    async fn random_failure_is_500_without_body() {
        let response = nonce_response(Err(NonceError::Random));
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert!(body.is_empty());
    }

    #[tokio::test]
    async fn success_response() {
        let response = nonce_response(Ok("abc".to_owned()));
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()[header::CONTENT_TYPE], JSON_CONTENT_TYPE);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], br#"{"c_nonce":"abc"}"#);
    }
}
