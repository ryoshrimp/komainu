//! [`StoreCredentialSigner`]: signs with the current key of the issuer key store.
//! [`StoreStatusListSigner`]: signs Status List Tokens with the current `status-list` key.

use komainu_application::{CredentialKeyError, CredentialKeyService};
use komainu_domain::CredentialKeyUsage;
use komainu_vci::{BoxFuture, CredentialSigner, SignerError};

/// Signs Credentials with the current key and certificate chain of a [`CredentialKeyService`]
/// (feature `vci`).
///
/// Every signature looks up the current key of the usage, so a new certificate takes effect
/// within the service's cache time (60 seconds) and a revoked key stops being used without a
/// restart. A signer made with [`mdoc`](Self::mdoc) is an `MdocSigner` (feature `mso-mdoc`) and
/// one made with [`sd_jwt_vc`](Self::sd_jwt_vc) is a [`CredentialSigner`]. Using it as the other
/// one fails when signing, with a [`SignerError`] saying
/// `credential signing key usage mismatch`.
#[derive(Clone)]
pub struct StoreCredentialSigner {
    service: CredentialKeyService,
    usage: CredentialKeyUsage,
}

impl std::fmt::Debug for StoreCredentialSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreCredentialSigner")
            .field("usage", &self.usage)
            .finish_non_exhaustive()
    }
}

impl StoreCredentialSigner {
    /// Signs the `issuerAuth` of mdocs with the current `mdoc` key (feature `mso-mdoc`).
    pub fn mdoc(service: CredentialKeyService) -> Self {
        Self {
            service,
            usage: CredentialKeyUsage::Mdoc,
        }
    }

    /// Signs SD-JWT VCs with the current `sd-jwt-vc` key. The header has `x5c` and the key's
    /// `kid`. The `alg` is `ES256`.
    pub fn sd_jwt_vc(service: CredentialKeyService) -> Self {
        Self {
            service,
            usage: CredentialKeyUsage::SdJwtVc,
        }
    }

    fn expect(&self, usage: CredentialKeyUsage) -> Result<(), SignerError> {
        if self.usage == usage {
            Ok(())
        } else {
            Err(SignerError::new("credential signing key usage mismatch"))
        }
    }

    async fn current(
        &self,
    ) -> Result<komainu_application::CurrentCredentialKey, CredentialKeyError> {
        self.service.current(self.usage).await
    }
}

impl CredentialSigner for StoreCredentialSigner {
    fn algorithm(&self) -> &str {
        "ES256"
    }

    fn sign<'a>(&'a self, payload: &'a [u8]) -> BoxFuture<'a, Result<String, SignerError>> {
        Box::pin(async move {
            self.expect(CredentialKeyUsage::SdJwtVc)?;
            let current = self.current().await.map_err(SignerError::new)?;
            komainu_vci::KeySigner::new(current.key)
                .with_x5c(current.chain)
                .sign(payload)
                .await
        })
    }

    /// The `notBefore` of the chain of the current key. A key that changes between this and
    /// `sign` can make the bound slightly off; the `notBefore` of a new certificate is normally
    /// in the past, so that is accepted.
    fn not_before<'a>(
        &'a self,
    ) -> BoxFuture<'a, Result<Option<time::OffsetDateTime>, SignerError>> {
        Box::pin(async move {
            self.expect(CredentialKeyUsage::SdJwtVc)?;
            let current = self.current().await.map_err(SignerError::new)?;
            Ok(Some(current.chain.not_before()))
        })
    }
}

#[cfg(feature = "mso-mdoc")]
impl komainu_vci::MdocSigner for StoreCredentialSigner {
    fn begin<'a>(
        &'a self,
    ) -> BoxFuture<'a, Result<Box<dyn komainu_vci::MdocSigning>, SignerError>> {
        Box::pin(async move {
            self.expect(CredentialKeyUsage::Mdoc)?;
            let current = self.current().await.map_err(SignerError::new)?;
            komainu_vci::KeySigner::new(current.key)
                .with_x5c(current.chain)
                .begin()
                .await
        })
    }
}

/// Signs Status List Tokens with the current `status-list` key and its certificate chain of a
/// [`CredentialKeyService`] (feature `status-list`).
///
/// Every token fetches the current key through
/// [`StatusListSigner::for_token`](komainu_status_list::StatusListSigner::for_token), so a new
/// certificate takes effect within the service's cache time (60 seconds) and a revoked key stops
/// being used without a restart. The `alg` is `ES256`. Used without `for_token` (as a plain
/// [`StatusListSigner`](komainu_status_list::StatusListSigner)) it has no `kid` or `x5c` and
/// every signature fails.
#[cfg(feature = "status-list")]
#[derive(Clone)]
pub struct StoreStatusListSigner {
    service: CredentialKeyService,
}

#[cfg(feature = "status-list")]
impl std::fmt::Debug for StoreStatusListSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreStatusListSigner")
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "status-list")]
impl StoreStatusListSigner {
    /// Signs with the current `status-list` key of `service`.
    pub fn new(service: CredentialKeyService) -> Self {
        Self { service }
    }
}

#[cfg(feature = "status-list")]
impl komainu_status_list::StatusListSigner for StoreStatusListSigner {
    fn algorithm(&self) -> komainu_jose::Algorithm {
        komainu_jose::Algorithm::Es256
    }

    fn sign<'a>(
        &'a self,
        _message: &'a [u8],
    ) -> komainu_status_list::BoxFuture<'a, Result<Vec<u8>, komainu_status_list::SignerError>> {
        Box::pin(async {
            Err(komainu_status_list::SignerError::new(
                "the status-list key is fetched per token (for_token)",
            ))
        })
    }

    fn for_token<'a>(
        &'a self,
    ) -> komainu_status_list::BoxFuture<
        'a,
        Result<
            Option<Box<dyn komainu_status_list::StatusListSigner>>,
            komainu_status_list::SignerError,
        >,
    > {
        Box::pin(async move {
            let current = self
                .service
                .current(CredentialKeyUsage::StatusList)
                .await
                .map_err(komainu_status_list::SignerError::new)?;
            let signer =
                komainu_status_list::KeySigner::new(current.key).with_x5c(current.chain)?;
            Ok(Some(
                Box::new(signer) as Box<dyn komainu_status_list::StatusListSigner>
            ))
        })
    }
}
