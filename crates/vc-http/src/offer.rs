//! The Credential Offer endpoint (OID4VCI §4.1).

use axum::{
    Router,
    extract::{Path, State},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use komainu_vci::CredentialOfferEndpoint;

/// A router that answers `GET` at `{path of credential_issuer}/credential-offer/{id}`.
///
/// The answer is 200 with the JSON of the offer, `Content-Type: application/json`,
/// `Cache-Control: no-store` and `Access-Control-Allow-Origin: *`. An unknown or expired id,
/// or one that is not 22 characters of base64url, gets 404 with no body; a failing store gets
/// 500 with no body. Other methods get 405.
pub fn credential_offer_router<S>(offers: &CredentialOfferEndpoint) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route(&format!("{}/{{id}}", offers.path()), get(serve))
        .with_state(offers.clone())
}

async fn serve(
    State(endpoint): State<CredentialOfferEndpoint>,
    Path(id): Path<String>,
) -> Response {
    match endpoint.offer_json(&id).await {
        Ok(Some(json)) => {
            let mut response = Response::new(axum::body::Body::from(json));
            let headers = response.headers_mut();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_ORIGIN,
                HeaderValue::from_static("*"),
            );
            response
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
