use axum::Json;
use axum::extract::State;
use axum::http::HeaderValue;
use axum::response::{IntoResponse, Response};
use serde::Serialize;

use crate::oauth_error::{apply_headers, no_store_headers};
use crate::state::AppState;

#[derive(Serialize)]
struct Body {
    attestation_challenge: String,
}

/// `POST /challenge` (draft-ietf-oauth-attestation-based-client-auth-12 §6). Only routed when
/// the state has challenges, so a missing service is a 404 like an unknown path.
pub(crate) async fn challenge(State(state): State<AppState>) -> Response {
    // The route is only added when challenges exist, so this branch is not reached.
    let Some(challenges) = &state.attestation_challenges else {
        return axum::http::StatusCode::NOT_FOUND.into_response();
    };
    let mut headers = no_store_headers();
    if let Some(value) = state
        .token
        .dpop_nonce()
        .and_then(|nonce| HeaderValue::from_str(&nonce).ok())
    {
        headers.insert("DPoP-Nonce", value);
    }
    let mut response = Json(Body {
        attestation_challenge: challenges.issue(),
    })
    .into_response();
    apply_headers(&mut response, headers);
    response
}
