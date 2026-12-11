use std::sync::Arc;

use axum::extract::FromRequestParts;
use axum::http::{HeaderValue, StatusCode, header, request::Parts};
use axum::response::{IntoResponse, Response};

use crate::challenge::is_scope_token;
use crate::{BearerError, Challenge, VerifiedToken};

/// The authentication scheme a request was authenticated with.
///
/// Without the `dpop` feature a request is always [`Bearer`](Self::Bearer).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthScheme {
    /// `Authorization: Bearer`, or the `access_token` form field (RFC 6750).
    Bearer,
    /// `Authorization: DPoP` with a valid proof (RFC 9449).
    Dpop,
}

/// The verified token of the request. Put there by [`BearerLayer`](crate::BearerLayer).
#[derive(Debug, Clone)]
pub struct Authenticated {
    token: VerifiedToken,
    challenge: Arc<Challenge>,
    scheme: AuthScheme,
}

impl Authenticated {
    pub(crate) fn new(token: VerifiedToken, challenge: Arc<Challenge>, scheme: AuthScheme) -> Self {
        Self {
            token,
            challenge,
            scheme,
        }
    }

    /// The scheme the request was authenticated with. The 403 of
    /// [`require_scopes`](Self::require_scopes) puts `error="insufficient_scope"` on the
    /// challenge of this scheme.
    pub fn scheme(&self) -> AuthScheme {
        self.scheme
    }

    /// The challenge of the resource, for responses built outside the handler.
    #[cfg(feature = "http-signatures")]
    pub(crate) fn challenge(&self) -> &Challenge {
        &self.challenge
    }

    /// The verified token.
    pub fn token(&self) -> &VerifiedToken {
        &self.token
    }

    /// `Err` (403 `insufficient_scope`) unless the token has every scope in `required`.
    /// The error lists all of `required` in the `scope` attribute.
    pub fn require_scopes(&self, required: &[&str]) -> Result<(), BearerRejection> {
        if required
            .iter()
            .all(|s| is_scope_token(s) && self.token.scopes.contains(*s))
        {
            return Ok(());
        }
        Err(self.insufficient_scope(required))
    }

    /// A 403 `insufficient_scope` for this request's scheme, listing `required` in the `scope`
    /// attribute (omitted when empty). For checks that
    /// [`require_scopes`](Self::require_scopes) cannot express.
    pub fn insufficient_scope(&self, required: &[&str]) -> BearerRejection {
        BearerRejection {
            error: BearerError::InsufficientScope {
                required: required.iter().map(|s| (*s).to_owned()).collect(),
            },
            challenge: self.challenge.clone(),
            scheme: self.scheme,
        }
    }
}

/// An empty 500 response without a challenge.
pub(crate) fn internal_error() -> Response {
    plain(StatusCode::INTERNAL_SERVER_ERROR)
}

/// An empty response with `Cache-Control: no-store` and no challenge.
pub(crate) fn plain(status: StatusCode) -> Response {
    let mut response = Response::new(axum::body::Body::empty());
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

impl<S: Send + Sync> FromRequestParts<S> for Authenticated {
    /// 500 with an empty body when the layer is missing.
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        match parts.extensions.get::<Authenticated>() {
            Some(a) => Ok(a.clone()),
            None => {
                tracing::error!("Authenticated used without BearerLayer");
                Err(internal_error())
            }
        }
    }
}

/// An error response with the resource's challenge. Return it from a handler.
#[derive(Debug, Clone)]
pub struct BearerRejection {
    error: BearerError,
    challenge: Arc<Challenge>,
    scheme: AuthScheme,
}

impl BearerRejection {
    /// The error that is sent.
    pub fn error(&self) -> &BearerError {
        &self.error
    }
}

impl IntoResponse for BearerRejection {
    fn into_response(self) -> Response {
        self.challenge.response_for(&self.error, self.scheme)
    }
}
