//! `POST /introspect` (RFC 7662).

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use komainu_application::{
    Introspection, IntrospectionError, IntrospectionRequest, RequestContext, TokenError,
};
use serde::Serialize;

use crate::client_auth::client_authentication;
use crate::form::{is_form_content_type, split_client_credentials};
use crate::metrics::count_introspection_request;
use crate::middleware::Ctx;
use crate::oauth_error::{apply_headers, introspection_error_response, token_headers};
use crate::state::AppState;

/// `aud` is a string for one audience and an array for more.
#[derive(Serialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

/// Keys are serialized in declaration order; `None` values are left out.
#[derive(Serialize)]
struct ActiveBody {
    active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    client_id: String,
    token_type: &'static str,
    exp: i64,
    iat: i64,
    sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    aud: Option<Audience>,
    iss: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    jti: Option<String>,
}

fn failure(error: &IntrospectionError) -> Response {
    if let IntrospectionError::Server(source) = error {
        tracing::error!(error = %source, "introspection endpoint store error");
    }
    count_introspection_request(error.code());
    introspection_error_response(error)
}

fn json_response(body: impl Serialize) -> Response {
    let mut response = (StatusCode::OK, Json(body)).into_response();
    apply_headers(&mut response, token_headers());
    response
}

fn success(introspection: Introspection) -> Response {
    match introspection {
        Introspection::Inactive => {
            count_introspection_request("inactive");
            json_response(serde_json::json!({ "active": false }))
        }
        Introspection::Active(token) => {
            count_introspection_request("active");
            let scope = token.scope.to_string();
            let aud = match token.audiences.len() {
                0 => None,
                1 => token.audiences.into_iter().next().map(Audience::One),
                _ => Some(Audience::Many(token.audiences)),
            };
            json_response(ActiveBody {
                active: true,
                scope: (!scope.is_empty()).then_some(scope),
                client_id: token.client_id.as_inner().to_string(),
                token_type: "Bearer",
                exp: token.expires_at.unix_timestamp(),
                iat: token.issued_at.unix_timestamp(),
                sub: token.subject,
                aud,
                iss: token.issuer,
                jti: token.jti,
            })
        }
    }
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
