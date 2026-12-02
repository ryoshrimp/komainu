use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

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
/// [`VerifiedToken::with_subject`] and [`VerifiedToken::with_confirmation`].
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
    /// [`BearerLayer`](crate::BearerLayer) answers `401 invalid_token` to a token that has one.
    pub confirmation: Option<Confirmation>,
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
