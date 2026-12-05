use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use axum::response::{IntoResponse, Response};
use komainu_application::{GRANT_TYPE_JWT_BEARER, RequestContext, TokenError, TokenRequest};

use serde::Serialize;

use crate::client_auth::client_authentication_with_extensions;
use crate::cors;
use crate::form::{is_form_content_type, split_client_credentials};
use crate::metrics::count_token_request;
use crate::middleware::Ctx;
use crate::oauth_error::{apply_headers, token_error_response, token_headers};
use crate::state::AppState;

const GRANT_TYPE_PRE_AUTHORIZED_CODE: &str = "urn:ietf:params:oauth:grant-type:pre-authorized_code";

#[derive(Serialize)]
struct TokenBody {
    access_token: String,
    token_type: &'static str,
    expires_in: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_token: Option<String>,
    scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    authorization_details: Option<serde_json::Value>,
}

fn grant_type_label(grant_type: Option<&str>) -> &'static str {
    match grant_type {
        Some("authorization_code") => "authorization_code",
        Some("client_credentials") => "client_credentials",
        Some("refresh_token") => "refresh_token",
        Some(GRANT_TYPE_JWT_BEARER) => "jwt_bearer",
        Some(GRANT_TYPE_PRE_AUTHORIZED_CODE) => "pre_authorized_code",
        _ => "other",
    }
}

fn failure(grant_type: &'static str, error: &TokenError) -> Response {
    if let TokenError::Server(source) = error {
        tracing::error!(error = %source, "token endpoint store error");
    }
    count_token_request(grant_type, error.code());
    token_error_response(error)
}

/// `POST /token`.
pub(crate) async fn token(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let origin = cors::request_origin(&headers);
    let (mut response, client_id) = token_inner(&state, &ctx, &headers, &body).await;
    // Browser clients must be able to read the nonce to retry with it (RFC 9449 section 8).
    let map = response.headers_mut();
    map.insert(
        HeaderName::from_static("access-control-expose-headers"),
        HeaderValue::from_static("DPoP-Nonce"),
    );
    if let Some(nonce) = state.token.dpop_nonce()
        && let Ok(value) = HeaderValue::from_str(&nonce)
    {
        map.insert(HeaderName::from_static("dpop-nonce"), value);
    }
    cors::apply(&state.token, origin, client_id, &mut response).await;
    response
}

/// The response and the client id the request named as a public client, if any.
async fn token_inner(
    state: &AppState,
    ctx: &RequestContext,
    headers: &HeaderMap,
    body: &Bytes,
) -> (Response, Option<String>) {
    if !is_form_content_type(headers) {
        return (failure("other", &TokenError::InvalidRequest), None);
    }
    let (credentials, rest) = split_client_credentials(body);
    let mut request = TokenRequest::from_pairs(rest.clone())
        .without_extension_parameters(&state.extension_credential_names.parameters);
    let label = grant_type_label(request.grant_type.as_deref());
    let Some(credentials) = credentials else {
        return (failure(label, &TokenError::InvalidRequest), None);
    };
    let authentication = match client_authentication_with_extensions(
        headers,
        credentials,
        &rest,
        &state.extension_credential_names,
    ) {
        Ok(authentication) => authentication,
        Err(error) => return (failure(label, &error), None),
    };
    let client_id = cors::public_client_id(&authentication);
    // At most one `DPoP` header, and it must be text (RFC 9449 section 4.3).
    let mut proofs = headers.get_all("dpop").iter();
    if let Some(first) = proofs.next() {
        match first.to_str() {
            Ok(proof) if proofs.next().is_none() => {
                request = request.with_dpop_proof(proof.to_owned());
            }
            _ => return (failure(label, &TokenError::InvalidDpopProof), client_id),
        }
    }
    let response = match state.token.exchange(ctx, authentication, request).await {
        Ok(response) => {
            count_token_request(label, "success");
            let body = TokenBody {
                access_token: response.access_token.expose().to_owned(),
                token_type: response.token_type,
                expires_in: response.expires_in,
                refresh_token: response
                    .refresh_token
                    .map(|token| token.expose().to_owned()),
                scope: response.scope.to_string(),
                authorization_details: (!response.authorization_details.is_empty())
                    .then(|| response.authorization_details.to_json()),
            };
            let mut http = Json(body).into_response();
            apply_headers(&mut http, token_headers());
            http
        }
        Err(error) => failure(label, &error),
    };
    (response, client_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grant_type_labels_include_jwt_bearer() {
        assert_eq!(
            grant_type_label(Some("urn:ietf:params:oauth:grant-type:jwt-bearer")),
            "jwt_bearer"
        );
        assert_eq!(grant_type_label(Some("password")), "other");
        assert_eq!(grant_type_label(None), "other");
    }
}
