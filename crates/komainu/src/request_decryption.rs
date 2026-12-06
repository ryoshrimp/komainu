//! [`StoreRequestDecryptionKeys`]: decrypts Credential Requests with the `request-encryption`
//! keys of the issuer key store.

use komainu_application::CredentialKeyService;
use komainu_jose::jwe::DecryptionKey;
use komainu_vci::{BoxFuture, DecryptionKeyError, DecryptionKeySource};

/// The `request-encryption` keys of a [`CredentialKeyService`] as the
/// [`DecryptionKeySource`] of the Credential Endpoint and the `jwks` of the metadata
/// (feature `vci`).
///
/// Pass it to `RequestEncryption::new` in an `Arc`. Every key made with
/// `CredentialKeyService::create_request_encryption_key` (or `komainu credential-key create
/// --usage request-encryption`) is listed, newest first, and a revoked key is dropped. The
/// service caches the keys for 60 seconds. When the store fails, the source answers
/// [`DecryptionKeyError::Unavailable`].
#[derive(Clone)]
pub struct StoreRequestDecryptionKeys {
    service: CredentialKeyService,
}

impl std::fmt::Debug for StoreRequestDecryptionKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreRequestDecryptionKeys")
            .finish_non_exhaustive()
    }
}

impl StoreRequestDecryptionKeys {
    /// Reads the keys from `service`.
    pub fn new(service: CredentialKeyService) -> Self {
        Self { service }
    }
}

impl DecryptionKeySource for StoreRequestDecryptionKeys {
    fn keys(&self) -> BoxFuture<'_, Result<Vec<DecryptionKey>, DecryptionKeyError>> {
        Box::pin(async move {
            self.service
                .decryption_keys()
                .await
                .map_err(|e| DecryptionKeyError::Unavailable(e.to_string()))
        })
    }
}
