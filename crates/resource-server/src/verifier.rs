use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

use serde_json::{Map, Value};
use time::OffsetDateTime;

use crate::{BearerToken, Confirmation};

/// A boxed, sendable future, the return type of [`TokenVerifier::verify`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// How a resource server checks a bearer token. Implement it for introspection (RFC 7662) or
/// local JWT validation (RFC 9068); `komainu_http::TokenServiceVerifier` is the in-process one.
pub trait TokenVerifier: Send + Sync + 'static {
    /// `Ok(Some(_))` for a token that is valid now (known, not expired, not revoked).
    /// `Ok(None)` for any other token. `Err` only when the check itself failed (store down,
    /// network error), never for a bad token.
    ///
    /// The `Display` of the returned [`VerifyError`] is logged, so it must not contain the
    /// token value.
    fn verify<'a>(
        &'a self,
        token: &'a BearerToken,
    ) -> BoxFuture<'a, Result<Option<VerifiedToken>, VerifyError>>;
}

/// What a valid token stands for. Build it with [`VerifiedToken::new`],
/// [`VerifiedToken::with_subject`], [`VerifiedToken::with_confirmation`] and
/// [`VerifiedToken::with_authorization_details`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifiedToken {
    /// The client the token was issued to.
    pub client_id: String,
    /// `None` for a token without a resource owner (`client_credentials`).
    pub subject: Option<String>,
    /// The scopes of the token.
    pub scopes: BTreeSet<String>,
    /// Resource URIs, in the order the authorization server gave them.
    pub audiences: Vec<String>,
    /// When the token expires. The layer does not check it; the verifier must return `None`
    /// for an expired token.
    pub expires_at: OffsetDateTime,
    /// The sender constraint (the `cnf` claim). `None` for a Bearer token.
    /// [`BearerLayer`](crate::BearerLayer) answers `401 invalid_token` to a token that has one,
    /// unless `BearerConfig::with_mtls` (feature `mtls`) is set and this is
    /// [`Confirmation::X5tS256`] of the certificate that the trusted proxy forwarded.
    pub confirmation: Option<Confirmation>,
    /// The `authorization_details` of the token (RFC 9396), in the order the authorization
    /// server gave them. Empty when the token has none.
    pub authorization_details: Vec<Map<String, Value>>,
}

impl VerifiedToken {
    /// Creates a token without a subject.
    pub fn new(
        client_id: impl Into<String>,
        scopes: BTreeSet<String>,
        audiences: Vec<String>,
        expires_at: OffsetDateTime,
    ) -> Self {
        Self {
            client_id: client_id.into(),
            subject: None,
            scopes,
            audiences,
            expires_at,
            confirmation: None,
            authorization_details: Vec::new(),
        }
    }

    /// Sets the subject (the resource owner).
    pub fn with_subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = Some(subject.into());
        self
    }

    /// Sets the sender constraint. Put 43 characters of base64url in `Jkt` and `X5tS256`;
    /// they are not checked here.
    pub fn with_confirmation(mut self, confirmation: Confirmation) -> Self {
        self.confirmation = Some(confirmation);
        self
    }

    /// Sets the authorization details.
    pub fn with_authorization_details(mut self, details: Vec<Map<String, Value>>) -> Self {
        self.authorization_details = details;
        self
    }
}

/// Reads the `authorization_details` member. Absent is empty; anything but an array of objects
/// is `None` (the token is then rejected). The contents of the objects are not checked.
#[cfg(any(feature = "jwt", feature = "introspection"))]
pub(crate) fn parse_authorization_details(
    value: Option<&Value>,
) -> Option<Vec<Map<String, Value>>> {
    match value {
        None => Some(Vec::new()),
        Some(Value::Array(items)) => items.iter().map(|item| item.as_object().cloned()).collect(),
        Some(_) => None,
    }
}

/// The check could not be done. The layer answers 500 and logs `Display` of this value, so
/// implementers must not put the token value in it.
#[derive(Debug, thiserror::Error)]
#[error("token verification failed: {0}")]
pub struct VerifyError(#[source] Box<dyn std::error::Error + Send + Sync>);

impl VerifyError {
    /// Wraps the cause. Its `Display` must not contain the token value.
    pub fn new(source: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self(source.into())
    }
}
