use axum::Json;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, PRAGMA, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use komainu_application::{
    IntrospectionError, InvalidTargetReason, PushedAuthorizationError, RevocationError, TokenError,
};
use serde::Serialize;

pub(crate) const JSON_CONTENT_TYPE: &str = "application/json;charset=UTF-8";

#[derive(Serialize)]
struct ErrorBody {
    error: &'static str,
    error_description: &'static str,
}

/// Headers common to every `/token` response.
pub(crate) fn token_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(JSON_CONTENT_TYPE));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    headers
}

/// Headers of an RFC 9701 JWT introspection response.
pub(crate) fn token_introspection_jwt_headers() -> HeaderMap {
    let mut headers = token_headers();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/token-introspection+jwt"),
    );
    headers
}

fn description(error: &TokenError) -> &'static str {
    match error {
        TokenError::InvalidRequest => "The request is malformed.",
        TokenError::InvalidClient { .. } => "Client authentication failed.",
        TokenError::InvalidGrant => "The grant is invalid, expired or already used.",
        TokenError::UnauthorizedClient => "The client may not use this grant type.",
        TokenError::UnsupportedGrantType => "The grant type is not supported.",
        TokenError::InvalidScope => "The requested scope is invalid.",
        TokenError::InvalidTarget(reason) => match reason {
            InvalidTargetReason::InvalidUri => "resource is not a valid resource uri",
            InvalidTargetReason::NotAllowedForGrant => "resource is not allowed for this grant",
            InvalidTargetReason::Required => "resource is required for this client",
            InvalidTargetReason::NoLongerAllowed => "resource is no longer allowed for this client",
            InvalidTargetReason::JwtRequiresResource => "a jwt access token requires a resource",
        },
        TokenError::InvalidAuthorizationDetails(reason) => reason.description(),
        TokenError::TemporarilyUnavailable => "The client metadata is temporarily unavailable.",
        TokenError::InvalidDpopProof => "The DPoP proof is invalid.",
        TokenError::UseDpopNonce => "The DPoP proof must contain the server-provided nonce.",
        TokenError::Server(_) => "Temporarily unavailable.",
    }
}

/// RFC 6749 section 5.2 error response.
pub(crate) fn token_error_response(error: &TokenError) -> Response {
    let (status, headers) = match error {
        TokenError::InvalidClient { basic_attempted } => {
            let mut headers = token_headers();
            if *basic_attempted {
                headers.insert(
                    WWW_AUTHENTICATE,
                    HeaderValue::from_static(r#"Basic realm="komainu""#),
                );
            }
            (StatusCode::UNAUTHORIZED, headers)
        }
        TokenError::TemporarilyUnavailable => (StatusCode::SERVICE_UNAVAILABLE, token_headers()),
        TokenError::Server(_) => (StatusCode::INTERNAL_SERVER_ERROR, token_headers()),
        _ => (StatusCode::BAD_REQUEST, token_headers()),
    };
    let body = ErrorBody {
        error: error.code(),
        error_description: description(error),
    };
    let mut response = (status, Json(body)).into_response();
    apply_headers(&mut response, headers);
    response
}

/// `Cache-Control: no-store` and `Pragma: no-cache` only.
pub(crate) fn no_store_headers() -> HeaderMap {
    let mut headers = token_headers();
    headers.remove(CONTENT_TYPE);
    headers
}

/// RFC 7009 section 2.2.1 error response (same shape as the token endpoint's).
pub(crate) fn revocation_error_response(error: &RevocationError) -> Response {
    let (status, description) = match error {
        RevocationError::InvalidRequest => (StatusCode::BAD_REQUEST, "The request is malformed."),
        RevocationError::InvalidClient { .. } => {
            (StatusCode::UNAUTHORIZED, "Client authentication failed.")
        }
        RevocationError::InvalidGrant => (
            StatusCode::BAD_REQUEST,
            "The token was issued to another client.",
        ),
        RevocationError::TemporarilyUnavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "The client metadata is temporarily unavailable.",
        ),
        RevocationError::Server(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Temporarily unavailable.",
        ),
    };
    let mut headers = token_headers();
    if matches!(
        error,
        RevocationError::InvalidClient {
            basic_attempted: true
        }
    ) {
        headers.insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static(r#"Basic realm="komainu""#),
        );
    }
    let body = ErrorBody {
        error: error.code(),
        error_description: description,
    };
    let mut response = (status, Json(body)).into_response();
    apply_headers(&mut response, headers);
    response
}

#[derive(Serialize)]
struct DescribedErrorBody<'a> {
    error: &'static str,
    error_description: &'a str,
}

/// RFC 9126 section 2.3 error response (same shape as the token endpoint's).
pub(crate) fn pushed_authorization_error_response(error: &PushedAuthorizationError) -> Response {
    let (status, description) = match error {
        PushedAuthorizationError::Rejected { description, .. } => {
            (StatusCode::BAD_REQUEST, description.as_str())
        }
        PushedAuthorizationError::InvalidClient { .. } => {
            (StatusCode::UNAUTHORIZED, "Client authentication failed.")
        }
        PushedAuthorizationError::TemporarilyUnavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "The client metadata is temporarily unavailable.",
        ),
        PushedAuthorizationError::Server(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Temporarily unavailable.",
        ),
    };
    let mut headers = token_headers();
    if matches!(
        error,
        PushedAuthorizationError::InvalidClient {
            basic_attempted: true
        }
    ) {
        headers.insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static(r#"Basic realm="komainu""#),
        );
    }
    let body = DescribedErrorBody {
        error: error.code(),
        error_description: description,
    };
    let mut response = (status, Json(body)).into_response();
    apply_headers(&mut response, headers);
    response
}

/// RFC 7662 section 2.3 error response (same shape as the token endpoint's).
pub(crate) fn introspection_error_response(error: &IntrospectionError) -> Response {
    let (status, description) = match error {
        IntrospectionError::InvalidRequest => {
            (StatusCode::BAD_REQUEST, "The request is malformed.")
        }
        IntrospectionError::InvalidClient { .. } => {
            (StatusCode::UNAUTHORIZED, "Client authentication failed.")
        }
        IntrospectionError::TemporarilyUnavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "The client metadata is temporarily unavailable.",
        ),
        IntrospectionError::Server(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Temporarily unavailable.",
        ),
    };
    let mut headers = token_headers();
    if matches!(
        error,
        IntrospectionError::InvalidClient {
            basic_attempted: true
        }
    ) {
        headers.insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static(r#"Basic realm="komainu""#),
        );
    }
    let body = ErrorBody {
        error: error.code(),
        error_description: description,
    };
    let mut response = (status, Json(body)).into_response();
    apply_headers(&mut response, headers);
    response
}

/// Sets `headers` on `response`, replacing what `Json` put there (the spec requires the
/// explicit charset form of the content type).
pub(crate) fn apply_headers(response: &mut Response, headers: HeaderMap) {
    for (name, value) in &headers {
        response.headers_mut().insert(name, value.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_invalid_target_reason_has_its_own_description() {
        let text = |reason| description(&TokenError::InvalidTarget(reason));
        assert_eq!(
            text(InvalidTargetReason::InvalidUri),
            "resource is not a valid resource uri"
        );
        assert_eq!(
            text(InvalidTargetReason::NotAllowedForGrant),
            "resource is not allowed for this grant"
        );
        assert_eq!(
            text(InvalidTargetReason::Required),
            "resource is required for this client"
        );
        assert_eq!(
            text(InvalidTargetReason::NoLongerAllowed),
            "resource is no longer allowed for this client"
        );
        assert_eq!(
            text(InvalidTargetReason::JwtRequiresResource),
            "a jwt access token requires a resource"
        );
    }
}
