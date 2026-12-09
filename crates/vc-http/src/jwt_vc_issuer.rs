//! JWT VC Issuer Metadata (draft-ietf-oauth-sd-jwt-vc-28 §4).

use std::sync::Arc;

use axum::{Router, routing::get};
use komainu_vci::JwtVcIssuerMetadata;

use crate::metadata::json_response;

/// A router that answers `GET` (and `HEAD`) at
/// [`well_known_path`](JwtVcIssuerMetadata::well_known_path) only.
///
/// The answer is 200 with `Content-Type: application/json;charset=UTF-8`,
/// `Cache-Control: public, max-age=3600` and `Access-Control-Allow-Origin: *`.
///
/// ```
/// use axum::Router;
/// use komainu_vci::{JwtVcIssuerMetadata, Url};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let metadata = JwtVcIssuerMetadata::with_jwks_uri(
///     "https://issuer.example/tenant",
///     Url::parse("https://issuer.example/jwks")?,
/// )?;
///
/// let app: Router = Router::new().merge(komainu_vc_http::jwt_vc_issuer_router(&metadata));
/// # let _ = app;
/// # Ok(())
/// # }
/// ```
pub fn jwt_vc_issuer_router<S>(metadata: &JwtVcIssuerMetadata) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let shared = Arc::new(metadata.clone());
    Router::new().route(
        &metadata.well_known_path(),
        get(move || {
            let metadata = Arc::clone(&shared);
            async move {
                json_response(
                    serde_json::to_vec(&*metadata).expect("the metadata serializes to JSON"),
                )
            }
        }),
    )
}
