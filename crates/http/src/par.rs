use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use komainu_application::{
    AuthorizeErrorCode, AuthorizeParams, PushedAuthorizationError, PushedAuthorizationResponse,
    RequestContext, TokenError,
};
use serde::Serialize;

use crate::client_auth::client_authentication_with_extensions;
use crate::cors;
use crate::dpop::{add_nonce_headers, proof_header};
use crate::form::{is_form_content_type, split_client_credentials};
use crate::metrics::count_pushed_authorization_request;
use crate::middleware::Ctx;
use crate::oauth_error::{apply_headers, pushed_authorization_error_response, token_headers};
use crate::state::AppState;

#[derive(Serialize)]
struct Body {
    request_uri: String,
    expires_in: u64,
}

fn failure(error: &PushedAuthorizationError) -> Response {
    if let PushedAuthorizationError::Server(source) = error {
        tracing::error!(error = %source, "pushed authorization request store error");
    }
    count_pushed_authorization_request(error.code());
    pushed_authorization_error_response(error)
}

fn success(pushed: PushedAuthorizationResponse) -> Response {
    count_pushed_authorization_request("success");
    let body = Body {
        request_uri: pushed.request_uri,
        expires_in: pushed.expires_in,
    };
    let mut response = (StatusCode::CREATED, Json(body)).into_response();
    apply_headers(&mut response, token_headers());
    response
}

fn malformed() -> Response {
    failure(&PushedAuthorizationError::Rejected {
        code: AuthorizeErrorCode::InvalidRequest,
        description: "The request is malformed.".to_owned(),
    })
}

/// The failures of `client_authentication`, as `/revoke` maps them.
fn authentication_failure(error: TokenError) -> PushedAuthorizationError {
    match error {
        TokenError::InvalidClient { basic_attempted } => {
            PushedAuthorizationError::InvalidClient { basic_attempted }
        }
        TokenError::TemporarilyUnavailable => PushedAuthorizationError::TemporarilyUnavailable,
        TokenError::UseAttestationChallenge { challenge } => {
            PushedAuthorizationError::UseAttestationChallenge { challenge }
        }
        TokenError::UseFreshAttestation => PushedAuthorizationError::UseFreshAttestation,
        TokenError::Server(source) => PushedAuthorizationError::Server(source),
        // `client_authentication` returns nothing else; anything else is a malformed request.
        _ => PushedAuthorizationError::Rejected {
            code: AuthorizeErrorCode::InvalidRequest,
            description: "The request is malformed.".to_owned(),
        },
    }
}

/// `POST /par` (RFC 9126).
pub(crate) async fn par(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let origin = cors::request_origin(&headers);
    let (mut response, client_id) = par_inner(&state, &ctx, &headers, &body).await;
    add_nonce_headers(&state.token, &mut response);
    cors::apply(&state.token, origin, client_id, &mut response).await;
    response
}

/// The response and the client id the request named as a public client, if any.
async fn par_inner(
    state: &AppState,
    ctx: &RequestContext,
    headers: &HeaderMap,
    body: &Bytes,
) -> (Response, Option<String>) {
    if !is_form_content_type(headers) {
        return (malformed(), None);
    }
    let (credentials, rest) = split_client_credentials(body);
    let Some(credentials) = credentials else {
        return (malformed(), None);
    };
    let authentication = match client_authentication_with_extensions(
        headers,
        credentials,
        &rest,
        &state.extension_credential_names,
    ) {
        Ok(authentication) => authentication,
        Err(error) => return (failure(&authentication_failure(error)), None),
    };
    let client_id = cors::public_client_id(&authentication);
    let Ok(proof) = proof_header(headers) else {
        return (
            failure(&PushedAuthorizationError::InvalidDpopProof),
            client_id,
        );
    };
    let params = AuthorizeParams::from_pairs(rest);
    let response = match state
        .pushed_authorization
        .push(ctx, authentication, params, proof)
        .await
    {
        Ok(pushed) => success(pushed),
        Err(error) => failure(&error),
    };
    (response, client_id)
}
