use komainu_domain::{ClientId, Subject};
use serde_json::{Map, Value};

use super::{BoxFuture, StoreError, UnitOfWork};

/// Looks up the claims about a resource owner, such as the name and the email address. Which
/// claims to return to whom is decided by the caller.
pub trait UserClaims: Send + Sync + 'static {
    /// The claims named in `request.names` that are held. An empty map if the resource owner is
    /// unknown.
    fn claims<'a>(
        &'a self,
        uow: &'a mut dyn UnitOfWork,
        request: UserClaimsRequest<'a>,
    ) -> BoxFuture<'a, Result<Map<String, Value>, UserClaimsError>>;
}

/// The input of [`UserClaims::claims`].
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct UserClaimsRequest<'a> {
    /// The resource owner.
    pub subject: &'a Subject,
    /// The client the claims are for.
    pub client_id: &'a ClientId,
    /// The names of the claims that may be returned, without duplicates.
    pub names: &'a [&'a str],
}

impl<'a> UserClaimsRequest<'a> {
    /// Creates a request.
    pub fn new(subject: &'a Subject, client_id: &'a ClientId, names: &'a [&'a str]) -> Self {
        Self {
            subject,
            client_id,
            names,
        }
    }
}

/// The default implementation: the claims of the `uow.user_claims()` row that are in `names`.
#[derive(Debug, Default, Clone, Copy)]
pub struct StoredUserClaims;

impl UserClaims for StoredUserClaims {
    fn claims<'a>(
        &'a self,
        uow: &'a mut dyn UnitOfWork,
        request: UserClaimsRequest<'a>,
    ) -> BoxFuture<'a, Result<Map<String, Value>, UserClaimsError>> {
        Box::pin(async move {
            let Some(record) = uow.user_claims().find(request.subject).await? else {
                return Ok(Map::new());
            };
            let mut claims = record.claims;
            claims.retain(|name, _| request.names.contains(&name.as_str()));
            Ok(claims)
        })
    }
}

/// Why [`UserClaims::claims`] failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum UserClaimsError {
    /// The lookup failed. `Display` is logged; it must not contain claim values.
    #[error("user claims lookup failed: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// The store failed.
    #[error("store error: {0}")]
    Store(#[from] StoreError),
}
