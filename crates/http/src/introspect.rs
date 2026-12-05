//! `POST /introspect` (RFC 7662, and RFC 9701 JWT responses).

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::header::ACCEPT;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use komainu_application::{
    Introspection, IntrospectionError, IntrospectionRequest, RequestContext, SignedIntrospection,
    TokenError,
};

use crate::client_auth::client_authentication_with_extensions;
use crate::form::{is_form_content_type, split_client_credentials};
use crate::metrics::count_introspection_request;
use crate::middleware::Ctx;
use crate::oauth_error::{
    apply_headers, introspection_error_response, token_headers, token_introspection_jwt_headers,
};
use crate::state::AppState;

fn failure(error: &IntrospectionError) -> Response {
    if let IntrospectionError::Server(source) = error {
        tracing::error!(error = %source, "introspection endpoint store error");
    }
    count_introspection_request(error.code());
    introspection_error_response(error)
}

fn count(introspection: &Introspection) {
    count_introspection_request(match introspection {
        Introspection::Inactive => "inactive",
        Introspection::Active(_) => "active",
    });
}

fn success(introspection: Introspection) -> Response {
    count(&introspection);
    let mut response = (StatusCode::OK, Json(&introspection)).into_response();
    apply_headers(&mut response, token_headers());
    response
}

fn success_jwt(signed: SignedIntrospection) -> Response {
    count(&signed.introspection);
    let mut response = (StatusCode::OK, signed.jwt).into_response();
    apply_headers(&mut response, token_introspection_jwt_headers());
    response
}

/// Whether `Accept` asks for `application/token-introspection+jwt` (RFC 9701): the media range
/// is listed (any case) and its `q` is not 0. Other q values are not compared.
fn wants_jwt(headers: &HeaderMap) -> bool {
    headers
        .get_all(ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|element| {
            let mut parts = element.trim().split(';');
            let range = parts.next().unwrap_or("").trim();
            range.eq_ignore_ascii_case("application/token-introspection+jwt")
                && !parts.any(|parameter| {
                    parameter.split_once('=').is_some_and(|(name, value)| {
                        name.trim().eq_ignore_ascii_case("q")
                            && matches!(value.trim(), "0" | "0.0" | "0.00" | "0.000")
                    })
                })
        })
}

/// `POST /introspect`. No CORS headers: only resource servers call it.
pub(crate) async fn introspect(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    introspect_inner(&state, &ctx, &headers, &body).await
}

async fn introspect_inner(
    state: &AppState,
    ctx: &RequestContext,
    headers: &HeaderMap,
    body: &Bytes,
) -> Response {
    if !is_form_content_type(headers) {
        return failure(&IntrospectionError::InvalidRequest);
    }
    let (credentials, rest) = split_client_credentials(body);
    let Some(credentials) = credentials else {
        return failure(&IntrospectionError::InvalidRequest);
    };
    let request = IntrospectionRequest::from_pairs(rest.clone());
    let authentication = match client_authentication_with_extensions(
        headers,
        credentials,
        &rest,
        &state.extension_credential_names,
    ) {
        Ok(authentication) => authentication,
        Err(TokenError::InvalidClient { basic_attempted }) => {
            return failure(&IntrospectionError::InvalidClient { basic_attempted });
        }
        Err(TokenError::TemporarilyUnavailable) => {
            return failure(&IntrospectionError::TemporarilyUnavailable);
        }
        Err(TokenError::Server(source)) => return failure(&IntrospectionError::Server(source)),
        // client_authentication only returns the variants above; anything else is a malformed request.
        Err(
            TokenError::InvalidRequest
            | TokenError::InvalidGrant
            | TokenError::UnauthorizedClient
            | TokenError::UnsupportedGrantType
            | TokenError::InvalidScope
            | TokenError::InvalidTarget(_)
            | TokenError::InvalidAuthorizationDetails(_)
            | TokenError::InvalidDpopProof
            | TokenError::UseDpopNonce,
        ) => return failure(&IntrospectionError::InvalidRequest),
    };
    if wants_jwt(headers) {
        return match state
            .token
            .introspect_jwt(ctx, authentication, request)
            .await
        {
            Ok(signed) => success_jwt(signed),
            Err(error) => failure(&error),
        };
    }
    match state.token.introspect(ctx, authentication, request).await {
        Ok(introspection) => success(introspection),
        Err(error) => failure(&error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn accepts(values: &[&str]) -> bool {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(ACCEPT, HeaderValue::from_str(value).unwrap());
        }
        wants_jwt(&headers)
    }

    #[test]
    fn wants_jwt_follows_the_rules() {
        for (accept, expected) in [
            ("application/token-introspection+jwt", true),
            ("Application/Token-Introspection+JWT; charset=utf-8", true),
            (
                "application/json, application/token-introspection+jwt;q=0.5",
                true,
            ),
            ("application/token-introspection+jwt;q=0", false),
            ("application/token-introspection+jwt ; q = 0", false),
            ("application/token-introspection+jwt;Q=0.000", false),
            ("application/token-introspection+jwt;q=abc", true),
            ("application/token-introspection+jwt;q=0.0000", true),
            ("application/token-introspection+jwt;q=\"0\"", true),
            ("*/*", false),
            ("application/*", false),
            ("application/json", false),
        ] {
            assert_eq!(accepts(&[accept]), expected, "{accept}");
        }
        assert!(!wants_jwt(&HeaderMap::new()));
        assert!(accepts(&[
            "application/json",
            "application/token-introspection+jwt"
        ]));
    }
}
