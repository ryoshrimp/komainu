//! `POST /register` and `/register/{client_id}`: dynamic client registration (RFC 7591) and
//! its management protocol (RFC 7592).

use axum::Json;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use komainu_application::{
    ClientInformation, RegistrationError, RegistrationMode, RegistrationRequest, RequestContext,
};
use komainu_domain::{OpaqueToken, Secret};
use komainu_resource_server::{BearerError, Challenge, InvalidRequestReason, bearer_from_headers};
use serde::Serialize;

use crate::middleware::Ctx;
use crate::oauth_error::{apply_headers, no_store_headers, token_headers};
use crate::state::AppState;

/// Largest accepted request body (N-8).
const MAX_BODY_BYTES: usize = 64 * 1024;

#[derive(Serialize)]
struct ErrorBody<'a> {
    error: &'a str,
    error_description: &'a str,
}

fn json_error(status: StatusCode, error: &str, description: &str) -> Response {
    let body = ErrorBody {
        error,
        error_description: description,
    };
    let mut response = (status, Json(body)).into_response();
    apply_headers(&mut response, token_headers());
    response
}

/// 400 with an RFC 7591 §3.2.2 body.
fn invalid_metadata(description: &str) -> Response {
    json_error(
        StatusCode::BAD_REQUEST,
        "invalid_client_metadata",
        description,
    )
}

/// 401 or 400 with a `WWW-Authenticate: Bearer` challenge built by `komainu-resource-server`.
fn bearer_failure(error: &BearerError) -> Response {
    let (status, code, description) = match error {
        BearerError::Missing => (
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "No access token.",
        ),
        BearerError::InvalidRequest(_) => (
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "The Authorization header is not a valid Bearer credential.",
        ),
        _ => (
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "The access token is invalid.",
        ),
    };
    let mut response = if matches!(error, BearerError::Missing) {
        // RFC 6750 §3.1: no error code when the request lacks authentication.
        let mut response = StatusCode::UNAUTHORIZED.into_response();
        apply_headers(&mut response, no_store_headers());
        response
    } else {
        json_error(status, code, description)
    };
    response
        .headers_mut()
        .insert(WWW_AUTHENTICATE, Challenge::new().header_value(error));
    response
}

fn failure(error: &RegistrationError) -> Response {
    match error {
        RegistrationError::Disabled => not_found(),
        RegistrationError::InvalidToken => bearer_failure(&BearerError::InvalidToken),
        RegistrationError::Invalid { code, description } => {
            json_error(StatusCode::BAD_REQUEST, code.as_str(), description)
        }
        RegistrationError::Store(source) => {
            tracing::error!(error = %source, "registration endpoint store error");
            json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Temporarily unavailable.",
            )
        }
    }
}

fn not_found() -> Response {
    let mut response = StatusCode::NOT_FOUND.into_response();
    apply_headers(&mut response, no_store_headers());
    response
}

fn information(status: StatusCode, information: ClientInformation) -> Response {
    let mut response = (status, Json(information.body)).into_response();
    apply_headers(&mut response, token_headers());
    response
}

/// Whether the request may reach the service at all: the routes exist even when registration
/// is off, but then they answer 404 like any unknown path.
fn enabled(state: &AppState) -> Option<&komainu_application::RegistrationService> {
    state
        .registration
        .as_ref()
        .filter(|service| service.mode() != RegistrationMode::Disabled)
}

fn base(state: &AppState) -> String {
    format!("{}/register", state.config.public_base_url())
}

/// The `Authorization` header as a registration token.
///
/// `Ok(None)` means no header. A scheme other than `Bearer`, several headers or a malformed
/// credential is a 400 `invalid_request` (RFC 6750 §3.1). A token that is not a valid
/// `OpaqueToken` is treated as an unknown one.
#[allow(clippy::result_large_err)]
fn token_from(headers: &HeaderMap) -> Result<Option<Option<OpaqueToken>>, Response> {
    match bearer_from_headers(headers) {
        Ok(Some(token)) => Ok(Some(
            OpaqueToken::try_new(Secret::new(token.as_str().to_owned())).ok(),
        )),
        Ok(None) if headers.contains_key(AUTHORIZATION) => Err(bearer_failure(
            &BearerError::InvalidRequest(InvalidRequestReason::MalformedHeader),
        )),
        Ok(None) => Ok(None),
        Err(error) => Err(bearer_failure(&error)),
    }
}

/// A required registration access token: the outer `Err` is the response to send.
#[allow(clippy::result_large_err)]
fn required_token(headers: &HeaderMap) -> Result<OpaqueToken, Response> {
    match token_from(headers)? {
        None => Err(bearer_failure(&BearerError::Missing)),
        Some(None) => Err(bearer_failure(&BearerError::InvalidToken)),
        Some(Some(token)) => Ok(token),
    }
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
}

/// Reads the JSON object of a registration request.
#[allow(clippy::result_large_err)]
async fn read_request(headers: &HeaderMap, body: Body) -> Result<RegistrationRequest, Response> {
    if !is_json_content_type(headers) {
        return Err(invalid_metadata("Content-Type must be application/json"));
    }
    let bytes = axum::body::to_bytes(body, MAX_BODY_BYTES)
        .await
        .map_err(|_| {
            // axum's `to_bytes` error does not expose the limit error without
            // `http_body_util`, which is only a dev-dependency here.
            json_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "invalid_client_metadata",
                "request body too large",
            )
        })?;
    match serde_json::from_slice::<serde_json::Value>(&bytes) {
        Ok(serde_json::Value::Object(members)) => Ok(RegistrationRequest { members }),
        Ok(_) => Err(invalid_metadata("the request body must be a JSON object")),
        Err(_) => Err(invalid_metadata("the request body is not valid JSON")),
    }
}

async fn register_inner(
    state: &AppState,
    ctx: &RequestContext,
    headers: &HeaderMap,
    body: Body,
) -> Response {
    let Some(service) = enabled(state) else {
        return not_found();
    };
    // Open registration never looks at the Authorization header.
    let token = if service.mode() == RegistrationMode::InitialAccessToken {
        match token_from(headers) {
            Ok(token) => token,
            Err(response) => return response,
        }
    } else {
        None
    };
    let request = match read_request(headers, body).await {
        Ok(request) => request,
        Err(response) => return response,
    };
    let initial = token.as_ref().and_then(Option::as_ref);
    match service.register(ctx, request, initial, &base(state)).await {
        Ok(info) => information(StatusCode::CREATED, info),
        // A missing token gets the bare challenge; the service said `InvalidToken` for both.
        Err(RegistrationError::InvalidToken) if token.is_none() => {
            bearer_failure(&BearerError::Missing)
        }
        Err(error) => failure(&error),
    }
}

/// `POST /register` (RFC 7591 §3.1).
pub(crate) async fn register(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    headers: HeaderMap,
    body: Body,
) -> Response {
    register_inner(&state, &ctx, &headers, body).await
}

/// `GET /register/{client_id}` (RFC 7592 §2.1).
pub(crate) async fn read(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    Path(client_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(service) = enabled(&state) else {
        return not_found();
    };
    let token = match required_token(&headers) {
        Ok(token) => token,
        Err(response) => return response,
    };
    match service.read(&ctx, &client_id, &token, &base(&state)).await {
        Ok(info) => information(StatusCode::OK, info),
        Err(error) => failure(&error),
    }
}

/// `PUT /register/{client_id}` (RFC 7592 §2.2).
pub(crate) async fn update(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    Path(client_id): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let Some(service) = enabled(&state) else {
        return not_found();
    };
    let token = match required_token(&headers) {
        Ok(token) => token,
        Err(response) => return response,
    };
    let request = match read_request(&headers, body).await {
        Ok(request) => request,
        Err(response) => return response,
    };
    match service
        .update(&ctx, &client_id, &token, request, &base(&state))
        .await
    {
        Ok(info) => information(StatusCode::OK, info),
        Err(error) => failure(&error),
    }
}

/// `DELETE /register/{client_id}` (RFC 7592 §2.3).
pub(crate) async fn delete(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    Path(client_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(service) = enabled(&state) else {
        return not_found();
    };
    let token = match required_token(&headers) {
        Ok(token) => token,
        Err(response) => return response,
    };
    match service.delete(&ctx, &client_id, &token).await {
        Ok(()) => {
            let mut response = StatusCode::NO_CONTENT.into_response();
            apply_headers(&mut response, no_store_headers());
            response
        }
        Err(error) => failure(&error),
    }
}
