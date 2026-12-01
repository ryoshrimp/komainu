//! A JWT signed with the active key and reused while that key stays active.

use std::sync::{Arc, Mutex};

use komainu_domain::SigningAlgorithm;
use komainu_jose::jwt::{Claims, RegisteredClaims};
use serde::Serialize;

use super::{SigningKeyError, SigningKeyService};

/// Signs a JWT with the active key of one algorithm and reuses the result while that key
/// stays active. Cheap to share behind an `Arc`.
pub struct CachedJwtSigner {
    service: Arc<SigningKeyService>,
    algorithm: SigningAlgorithm,
    // (kid of the key that signed, the compact JWT). Never held across an await.
    cached: Mutex<Option<(String, Arc<str>)>>,
}

impl CachedJwtSigner {
    /// `algorithm` should be one of `service.config().algorithms()`; otherwise every call of
    /// `get_or_sign` fails with `SigningKeyError::AlgorithmNotEnabled`.
    pub fn new(service: Arc<SigningKeyService>, algorithm: SigningAlgorithm) -> Self {
        Self {
            service,
            algorithm,
            cached: Mutex::new(None),
        }
    }

    /// The algorithm given to `new`.
    pub fn algorithm(&self) -> SigningAlgorithm {
        self.algorithm
    }

    /// Returns the cached JWT when the active key of the algorithm has the kid it was signed
    /// with. Otherwise signs `Claims { registered: { iss: issuer, iat: now }, custom: members }`
    /// (now: the service's clock) with that key (no `typ` header), caches it and returns it.
    /// When looking up the active key fails with `SigningKeyError::Store` and a JWT is
    /// cached, returns the cached JWT instead of the error.
    ///
    /// `members` must serialize to a JSON object without the registered claim names
    /// (`iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`). It is ignored on a cache hit.
    ///
    /// # Errors
    ///
    /// Whatever `SigningKeyService` returns when it looks up the active key
    /// (`AlgorithmNotEnabled`, `NoActiveKey`, `Store` with nothing cached, `Crypto`) or
    /// signs (`Crypto`, including the encoding errors of `komainu_jose::jwt::encode`).
    /// Nothing is cached on error.
    pub async fn get_or_sign<T: Serialize + ?Sized>(
        &self,
        issuer: &str,
        members: &T,
    ) -> Result<Arc<str>, SigningKeyError> {
        let key = match self.service.signer(self.algorithm).await {
            Ok(key) => key,
            Err(SigningKeyError::Store(e)) => {
                return match self.lock().as_ref() {
                    Some((_, jwt)) => Ok(jwt.clone()),
                    None => Err(SigningKeyError::Store(e)),
                };
            }
            Err(e) => return Err(e),
        };
        let kid = key.kid().map(|k| k.as_inner().to_owned());
        if let (Some(kid), Some((cached_kid, jwt))) = (&kid, self.lock().as_ref())
            && kid == cached_kid
        {
            return Ok(jwt.clone());
        }
        let claims = Claims {
            registered: RegisteredClaims {
                iss: Some(issuer.to_owned()),
                iat: Some(self.service.now()),
                ..RegisteredClaims::default()
            },
            custom: members,
        };
        let jwt: Arc<str> = SigningKeyService::encode_jwt(&key, &claims, None)?.into();
        if let Some(kid) = kid {
            *self.lock() = Some((kid, jwt.clone()));
        }
        Ok(jwt)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<(String, Arc<str>)>> {
        self.cached.lock().unwrap_or_else(|e| e.into_inner())
    }
}
