//! `POST /introspect` (RFC 7662).

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use komainu_application::{
    Introspection, IntrospectionError, IntrospectionRequest, RequestContext, TokenError,
};

use crate::client_auth::client_authentication;
use crate::form::{is_form_content_type, split_client_credentials};
use crate::metrics::count_introspection_request;
use crate::middleware::Ctx;
use crate::oauth_error::{apply_headers, introspection_error_response, token_headers};
use crate::state::AppState;

fn failure(error: &IntrospectionError) -> Response {
    if let IntrospectionError::Server(source) = error {
        tracing::error!(error = %source, "introspection endpoint store error");
    }
    count_introspection_request(error.code());
    introspection_error_response(error)
}

fn success(introspection: Introspection) -> Response {
    count_introspection_request(match introspection {
        Introspection::Inactive => "inactive",
        Introspection::Active(_) => "active",
    });
    let mut response = (StatusCode::OK, Json(&introspection)).into_response();
    apply_headers(&mut response, token_headers());
    response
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
    let request = IntrospectionRequest::from_pairs(rest);
    let authentication = match client_authentication(headers, credentials) {
        Ok(authentication) => authentication,
        Err(TokenError::InvalidClient { basic_attempted }) => {
            return failure(&IntrospectionError::InvalidClient { basic_attempted });
        }
        Err(TokenError::Server(source)) => return failure(&IntrospectionError::Server(source)),
        // client_authentication only returns the variants above; anything else is a malformed request.
        Err(
            TokenError::InvalidRequest
            | TokenError::InvalidGrant
            | TokenError::UnauthorizedClient
            | TokenError::UnsupportedGrantType
            | TokenError::InvalidScope,
        ) => return failure(&IntrospectionError::InvalidRequest),
    };
    match state.token.introspect(ctx, authentication, request).await {
        Ok(introspection) => success(introspection),
        Err(error) => failure(&error),
    }
}
