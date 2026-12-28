use komainu_application::{BoxFuture, UnitOfWork, UserClaims, UserClaimsError, UserClaimsRequest};
use serde_json::{Map, Value};

/// A [`UserClaims`] that returns the same claims for every resource owner.
///
/// It does **not** narrow the claims to [`UserClaimsRequest::names`]: everything given to
/// [`new`](Self::new) is returned, so that tests can check that the caller drops what it did not
/// ask for.
pub struct StaticUserClaims {
    claims: Map<String, Value>,
}

impl StaticUserClaims {
    pub fn new(claims: Map<String, Value>) -> Self {
        Self { claims }
    }
}

impl UserClaims for StaticUserClaims {
    fn claims<'a>(
        &'a self,
        _uow: &'a mut dyn UnitOfWork,
        _request: UserClaimsRequest<'a>,
    ) -> BoxFuture<'a, Result<Map<String, Value>, UserClaimsError>> {
        Box::pin(std::future::ready(Ok(self.claims.clone())))
    }
}
