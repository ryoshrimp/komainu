//! CORS for the token and revocation endpoints (RFC 10017 §6.3.3.4): decided per client,
//! so `tower-http`'s `CorsLayer` does not fit.

use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use komainu_application::{ClientAuthentication, TokenService};
use komainu_domain::Origin;

/// Parses the `Origin` request header; `None` when absent, not UTF-8, or not a valid `Origin`.
pub(crate) fn request_origin(headers: &HeaderMap) -> Option<Origin> {
    let value = headers.get(header::ORIGIN)?.to_str().ok()?;
    Origin::try_new(value).ok()
}

/// Adds `Vary: Origin` (appends; keeps existing `Vary` values).
pub(crate) fn add_vary_origin(response: &mut Response) {
    response
        .headers_mut()
        .append(header::VARY, HeaderValue::from_static("Origin"));
}

/// Adds `Access-Control-Allow-Origin: <origin>`.
pub(crate) fn allow_origin(response: &mut Response, origin: &Origin) {
    // A normalized `Origin` is ASCII without control characters, so this cannot fail.
    if let Ok(value) = HeaderValue::from_str(origin.as_str()) {
        response
            .headers_mut()
            .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, value);
    }
}

/// The client id a request names without authenticating: only a public client's `client_id`.
pub(crate) fn public_client_id(authentication: &ClientAuthentication) -> Option<String> {
    match authentication {
        ClientAuthentication::PublicId { client_id } => Some(client_id.clone()),
        _ => None,
    }
}

/// Adds the CORS headers to a `POST /token`, `POST /revoke` or `POST /par` response.
pub(crate) async fn apply(
    token: &TokenService,
    origin: Option<Origin>,
    client_id: Option<String>,
    response: &mut Response,
) {
    let Some(origin) = origin else {
        return;
    };
    add_vary_origin(response);
    let Some(client_id) = client_id else {
        return;
    };
    match token.cors_allowed(&client_id, &origin).await {
        Ok(true) => allow_origin(response, &origin),
        Ok(false) => {}
        Err(error) => tracing::warn!(error = %error, "CORS lookup failed"),
    }
}

/// `OPTIONS /token`, `OPTIONS /revoke` and `OPTIONS /par`.
pub(crate) async fn preflight(headers: HeaderMap) -> Response {
    let mut response = StatusCode::NO_CONTENT.into_response();
    if let Some(origin) = request_origin(&headers) {
        allow_origin(&mut response, &origin);
        add_vary_origin(&mut response);
        let out = response.headers_mut();
        for (name, value) in [
            (header::ACCESS_CONTROL_ALLOW_METHODS, "POST"),
            (header::ACCESS_CONTROL_ALLOW_HEADERS, "Content-Type, DPoP"),
            (header::ACCESS_CONTROL_MAX_AGE, "600"),
        ] {
            out.insert(name, HeaderValue::from_static(value));
        }
    }
    response
}
