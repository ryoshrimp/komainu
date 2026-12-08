//! The Credential Issuer metadata document (OID4VCI §12.2.2).

use std::sync::Arc;

use axum::{
    Router,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use komainu_vci::CredentialIssuerMetadata;

pub(crate) const JSON_CONTENT_TYPE: &str = "application/json;charset=UTF-8";

/// A router that answers `GET` (and `HEAD`) at
/// [`well_known_path`](CredentialIssuerMetadata::well_known_path) only.
///
/// The answer is 200 with `Content-Type: application/json;charset=UTF-8`,
/// `Cache-Control: public, max-age=3600` and `Access-Control-Allow-Origin: *`. Every locale of
/// every display object is returned; `Accept-Language` is not used. When the document cannot be
/// built (the decryption key source fails) the answer is 500 with `Cache-Control: no-store`, and
/// the cause is logged.
///
/// If any configuration uses `key_binding`, always `merge` [`nonce_router`](crate::nonce_router)
/// together with this router. Without it the metadata advertises a `nonce_endpoint` that nothing
/// answers.
///
/// ```
/// use axum::Router;
/// use komainu_vci::{CredentialConfiguration, CredentialIssuerMetadata};
///
/// # fn main() -> Result<(), komainu_vci::MetadataError> {
/// let metadata = CredentialIssuerMetadata::builder("https://issuer.example")
///     .credential_configuration(
///         "identity_sd_jwt",
///         CredentialConfiguration::sd_jwt_vc("https://credentials.example/identity"),
///     )
///     .build()?;
///
/// let app: Router = Router::new().merge(komainu_vc_http::metadata_router(&metadata));
/// # let _ = app;
/// # Ok(())
/// # }
/// ```
pub fn metadata_router<S>(metadata: &CredentialIssuerMetadata) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let shared = Arc::new(metadata.clone());
    Router::new().route(
        &metadata.well_known_path(),
        get(move || {
            let metadata = Arc::clone(&shared);
            async move { response(&metadata).await }
        }),
    )
}

async fn response(metadata: &CredentialIssuerMetadata) -> Response {
    match metadata.document_bytes().await {
        Ok(document) => json_response(document),
        Err(error) => {
            tracing::error!(%error, "the Credential Issuer metadata could not be built");
            let mut response = StatusCode::INTERNAL_SERVER_ERROR.into_response();
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
    }
}

/// A 200 response with the JSON `body`, `Content-Type`, `Cache-Control` and
/// `Access-Control-Allow-Origin` of a well-known metadata document.
pub(crate) fn json_response(body: Vec<u8>) -> Response {
    let mut response = Response::new(axum::body::Body::from(body));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(JSON_CONTENT_TYPE),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    response
}
