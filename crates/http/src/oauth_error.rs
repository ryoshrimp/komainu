use axum::Json;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, PRAGMA, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use komainu_application::{
    IntrospectionError, InvalidTargetReason, PushedAuthorizationError, RevocationError, TokenError,
};
use serde::Serialize;

const CHALLENGE_HEADER: &str = "oauth-client-attestation-challenge";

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
            InvalidTargetReason::EncryptionRequiresSingleAudience => {
                "a resource that requires encrypted access tokens must be the only resource"
            }
        },
        TokenError::InvalidAuthorizationDetails(reason) => reason.description(),
        TokenError::TemporarilyUnavailable => {
            "The server is temporarily unable to authenticate the client."
        }
        TokenError::AuthorizationPending => "The user has not decided yet.",
        TokenError::SlowDown => "Polling too fast; wait 5 seconds longer between requests.",
        TokenError::AccessDenied => "The user denied the request.",
        TokenError::ExpiredToken => "The device code has expired.",
        TokenError::InvalidDpopProof => "The DPoP proof is invalid.",
        TokenError::UseDpopNonce => "The DPoP proof must contain the server-provided nonce.",
        TokenError::UseAttestationChallenge { .. } => {
            "The client attestation must be bound to the server-provided challenge."
        }
        TokenError::UseFreshAttestation => "The client attestation is no longer acceptable.",
        TokenError::Server(_) => "Temporarily unavailable.",
        _ => "The request failed.",
    }
}

/// Adds the challenge header of `use_attestation_challenge`; a challenge that is not a valid
/// header value is left out (the error code still tells the client to ask for one).
fn challenge_headers(headers: &mut HeaderMap, challenge: &str) {
    if let Ok(value) = HeaderValue::from_str(challenge) {
        headers.insert(CHALLENGE_HEADER, value);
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
        TokenError::UseAttestationChallenge { challenge } => {
            let mut headers = token_headers();
            challenge_headers(&mut headers, challenge);
            (StatusCode::BAD_REQUEST, headers)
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
        RevocationError::UseAttestationChallenge { .. } => (
            StatusCode::BAD_REQUEST,
            "The client attestation must be bound to the server-provided challenge.",
        ),
        RevocationError::UseFreshAttestation => (
            StatusCode::BAD_REQUEST,
            "The client attestation is no longer acceptable.",
        ),
        RevocationError::TemporarilyUnavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "The server is temporarily unable to authenticate the client.",
        ),
        RevocationError::Server(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Temporarily unavailable.",
        ),
        _ => (StatusCode::BAD_REQUEST, "The request failed."),
    };
    let mut headers = token_headers();
    if let RevocationError::UseAttestationChallenge { challenge } = error {
        challenge_headers(&mut headers, challenge);
    }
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
        PushedAuthorizationError::UseAttestationChallenge { .. } => (
            StatusCode::BAD_REQUEST,
            "The client attestation must be bound to the server-provided challenge.",
        ),
        PushedAuthorizationError::UseFreshAttestation => (
            StatusCode::BAD_REQUEST,
            "The client attestation is no longer acceptable.",
        ),
        PushedAuthorizationError::TemporarilyUnavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "The server is temporarily unable to authenticate the client.",
        ),
        PushedAuthorizationError::Server(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Temporarily unavailable.",
        ),
        PushedAuthorizationError::InvalidDpopProof => {
            (StatusCode::BAD_REQUEST, "The DPoP proof is invalid.")
        }
        PushedAuthorizationError::UseDpopNonce => (
            StatusCode::BAD_REQUEST,
            "The DPoP proof must contain the server-provided nonce.",
        ),
        _ => (StatusCode::BAD_REQUEST, "The request failed."),
    };
    let mut headers = token_headers();
    if let PushedAuthorizationError::UseAttestationChallenge { challenge } = error {
        challenge_headers(&mut headers, challenge);
    }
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
        IntrospectionError::UseAttestationChallenge { .. } => (
            StatusCode::BAD_REQUEST,
            "The client attestation must be bound to the server-provided challenge.",
        ),
        IntrospectionError::UseFreshAttestation => (
            StatusCode::BAD_REQUEST,
            "The client attestation is no longer acceptable.",
        ),
        IntrospectionError::TemporarilyUnavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "The server is temporarily unable to authenticate the client.",
        ),
        IntrospectionError::Server(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Temporarily unavailable.",
        ),
        _ => (StatusCode::BAD_REQUEST, "The request failed."),
    };
    let mut headers = token_headers();
    if let IntrospectionError::UseAttestationChallenge { challenge } = error {
        challenge_headers(&mut headers, challenge);
    }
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
        assert_eq!(
            text(InvalidTargetReason::EncryptionRequiresSingleAudience),
            "a resource that requires encrypted access tokens must be the only resource"
        );
    }
}
