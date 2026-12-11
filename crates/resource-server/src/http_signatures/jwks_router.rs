//! Publishing the response signing key as a JWK Set.

use axum::{
    Router,
    http::{HeaderValue, header},
    response::Response,
    routing::get,
};
use komainu_jose::JwkSet;

/// A router that answers `GET path` with `keys` as a JWK Set: `Content-Type:
/// application/jwk-set+json`, `Cache-Control: public, max-age=300` and
/// `Access-Control-Allow-Origin: *`. Merge it at the root of the app, outside `BearerLayer`.
///
/// Keeping `path` in step with the `jwks_uri` of the
/// [`ProtectedResourceMetadata`](crate::ProtectedResourceMetadata) is up to the caller.
///
/// # Panics
///
/// When `path` does not start with `/` (as `Router::route`).
///
/// # Example
///
/// ```
/// use axum::Router;
/// use komainu_resource_server::ProtectedResourceMetadata;
/// use komainu_resource_server::http_signatures::{
///     JwkSet, Kid, ResponseSigner, SigningKey, jwks_router,
/// };
///
/// const JWKS_PATH: &str = "/jwks.json";
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let signer = ResponseSigner::new(SigningKey::generate_es256()?.with_kid(Kid::try_new("k1".to_owned())?))?;
/// let metadata = ProtectedResourceMetadata::new("https://api.example")?
///     .with_jwks_uri(&format!("https://api.example{JWKS_PATH}"))?;
/// let keys = JwkSet::new(vec![signer.verifying_key()])?;
/// let app: Router = Router::new()
///     .merge(metadata.router())
///     .merge(jwks_router(JWKS_PATH, keys));
/// # let _ = app;
/// # Ok(())
/// # }
/// ```
pub fn jwks_router<S>(path: &str, keys: JwkSet) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let body = axum::body::Bytes::from(keys.to_json());
    Router::new().route(
        path,
        get(move || {
            let body = body.clone();
            async move {
                let mut response = Response::new(axum::body::Body::from(body));
                let headers = response.headers_mut();
                headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/jwk-set+json"),
                );
                headers.insert(
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("public, max-age=300"),
                );
                headers.insert(
                    header::ACCESS_CONTROL_ALLOW_ORIGIN,
                    HeaderValue::from_static("*"),
                );
                response
            }
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_signatures::{Kid, ResponseSigner, SigningKey};
    use axum::{
        body::Body,
        http::{Method, Request, StatusCode},
    };
    use tower::ServiceExt;

    async fn call(router: &Router, method: Method) -> Response {
        router
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri("/jwks.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn serves_the_signer_key() {
        let signer = ResponseSigner::new(
            SigningKey::generate_es256()
                .unwrap()
                .with_kid(Kid::try_new("k1".to_owned()).unwrap()),
        )
        .unwrap();
        let keys = JwkSet::new(vec![signer.verifying_key()]).unwrap();
        let router: Router = jwks_router("/jwks.json", keys);

        let r = call(&router, Method::GET).await;
        assert_eq!(r.status(), StatusCode::OK);
        let h = r.headers();
        assert_eq!(h[header::CONTENT_TYPE], "application/jwk-set+json");
        assert_eq!(h[header::CACHE_CONTROL], "public, max-age=300");
        assert_eq!(h[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
        let body = axum::body::to_bytes(r.into_body(), 65536).await.unwrap();
        let got = JwkSet::from_json(std::str::from_utf8(&body).unwrap()).unwrap();
        assert_eq!(got.keys(), [signer.verifying_key()]);
        assert_eq!(got.keys()[0].kid().unwrap().as_inner(), "k1");

        let r = call(&router, Method::POST).await;
        assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);
    }
}
