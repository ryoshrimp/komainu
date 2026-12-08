//! The Credential, Deferred Credential and Notification Endpoints (OID4VCI §8, §9, §11).

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use komainu_resource_server::{Authenticated, BearerLayer, VerifiedToken};
use komainu_vci::{
    AccessToken, CredentialEndpoint, EndpointRequest, EndpointResponse, MAX_REQUEST_BYTES,
    ResponseBody,
};

use crate::metadata::JSON_CONTENT_TYPE;

const JWT_CONTENT_TYPE: &str = "application/jwt";

/// A router answering `POST` at the path of `metadata.credential_endpoint()`, and at the paths
/// of `metadata.deferred_credential_endpoint()` and `metadata.notification_endpoint()` when
/// the metadata declares them, behind `bearer` (which checks the access token). Other methods
/// get 405.
///
/// The request is handled by [`CredentialEndpoint::credential`],
/// [`deferred_credential`](CredentialEndpoint::deferred_credential) and
/// [`notification`](CredentialEndpoint::notification), which check it in the order described on
/// [`CredentialEndpoint`]. Every answer except 401 has `Cache-Control: no-store`.
///
/// Build the `bearer` layer with a `TokenVerifier` of `komainu-resource-server` (the verifiers
/// for JWT access tokens or Token Introspection, which you enable in your own dependencies). The
/// token's audience must be the resource of the `BearerConfig`, here the Credential Endpoint
/// itself.
pub fn credential_router<S>(endpoint: &CredentialEndpoint, bearer: BearerLayer) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let paths = endpoint.paths();
    let route = |which: Which| {
        let endpoint = endpoint.clone();
        post(move |auth: Authenticated, headers: HeaderMap, body: Body| {
            let endpoint = endpoint.clone();
            async move { http(&endpoint, which, auth, headers, body).await }
        })
    };
    let mut router = Router::new().route(&paths.credential, route(Which::Credential));
    if let Some(path) = &paths.deferred {
        router = router.route(path, route(Which::Deferred));
    }
    if let Some(path) = &paths.notification {
        router = router.route(path, route(Which::Notification));
    }
    router.route_layer(bearer)
}

/// Which endpoint of the router a request is for.
#[derive(Clone, Copy)]
enum Which {
    Credential,
    Deferred,
    Notification,
}

/// Reads the HTTP request, calls the endpoint and writes the answer.
async fn http(
    endpoint: &CredentialEndpoint,
    which: Which,
    auth: Authenticated,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let token = access_token(auth.token());
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    let bytes = axum::body::to_bytes(body, MAX_REQUEST_BYTES).await.ok();
    let request = EndpointRequest {
        content_type,
        body: bytes.as_deref(),
    };
    let response = match which {
        Which::Credential => endpoint.credential(&token, request).await,
        Which::Deferred => endpoint.deferred_credential(&token, request).await,
        Which::Notification => endpoint.notification(&token, request).await,
    };
    http_response(response, &auth)
}

/// The token as the issuer needs it.
fn access_token(token: &VerifiedToken) -> AccessToken {
    let access = AccessToken::new(token.client_id.as_str())
        .with_scopes(token.scopes.iter().cloned())
        .with_authorization_details(token.authorization_details.clone());
    match &token.subject {
        Some(subject) => access.with_subject(subject.as_str()),
        None => access,
    }
}

/// The HTTP answer, with `Cache-Control: no-store` (also on the 403).
fn http_response(response: EndpointResponse, auth: &Authenticated) -> Response {
    let mut response = match response {
        EndpointResponse::Success { status, body } => {
            let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            match body {
                ResponseBody::Empty => {
                    let mut response = Response::new(Body::empty());
                    *response.status_mut() = status;
                    response
                }
                ResponseBody::Json(body) => json(status, body),
                ResponseBody::Jwt(jwe) => {
                    let mut response = Response::new(Body::from(jwe));
                    *response.status_mut() = status;
                    response.headers_mut().insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static(JWT_CONTENT_TYPE),
                    );
                    response
                }
            }
        }
        EndpointResponse::BadRequest { error } => json(
            StatusCode::BAD_REQUEST,
            serde_json::json!({ "error": error }).to_string(),
        ),
        EndpointResponse::InsufficientScope { scopes } => {
            let scopes: Vec<&str> = scopes.iter().map(String::as_str).collect();
            auth.insufficient_scope(&scopes).into_response()
        }
        EndpointResponse::ServiceUnavailable => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        EndpointResponse::Internal => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// A JSON answer.
fn json(status: StatusCode, body: String) -> Response {
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(JSON_CONTENT_TYPE),
    );
    response
}
