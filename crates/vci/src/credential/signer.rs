//! Signing of SD-JWT VC issuer-signed JWTs.

use komainu_jose::jws::{self, SignOptions};
use komainu_jose::{CertificateChain, SigningKey};
use komainu_resource_server::BoxFuture;

/// Signs SD-JWT VC issuer-signed JWTs.
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
pub trait CredentialSigner: Send + Sync + 'static {
    /// The JWS `alg` (for example `ES256`). Checked against the configurations at build time.
    fn algorithm(&self) -> &str;

    /// Signs `payload` (the JWT claims as JSON) and returns a compact JWS whose header has
    /// `typ: dc+sd-jwt` and this signer's `alg`.
    ///
    /// # Errors
    ///
    /// [`SignerError`] when signing failed. Its `Display` is logged.
    fn sign<'a>(&'a self, payload: &'a [u8]) -> BoxFuture<'a, Result<String, SignerError>>;
}

/// Signs with a key in memory.
///
/// The header has `typ: dc+sd-jwt`, the key's `kid` when it has one, and `x5c` after
/// [`with_x5c`](Self::with_x5c).
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
#[derive(Debug)]
pub struct KeySigner {
    key: SigningKey,
    x5c: Option<CertificateChain>,
}

impl KeySigner {
    /// Signs with `key`.
    pub fn new(key: SigningKey) -> Self {
        Self { key, x5c: None }
    }

    /// Puts `x5c` in the header. Signing fails unless the first certificate holds the key's
    /// public key.
    pub fn with_x5c(mut self, chain: CertificateChain) -> Self {
        self.x5c = Some(chain);
        self
    }
}

impl CredentialSigner for KeySigner {
    fn algorithm(&self) -> &str {
        self.key.algorithm().as_str()
    }

    fn sign<'a>(&'a self, payload: &'a [u8]) -> BoxFuture<'a, Result<String, SignerError>> {
        Box::pin(async move {
            let mut options = SignOptions::new().typ("dc+sd-jwt");
            if let Some(chain) = &self.x5c {
                options = options.x5c(chain.clone());
            }
            jws::sign(payload, &self.key, &options).map_err(SignerError::new)
        })
    }
}

/// A signing failure.
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
#[derive(Debug, thiserror::Error)]
#[error("credential signing failed: {0}")]
pub struct SignerError(#[source] Box<dyn std::error::Error + Send + Sync>);

impl SignerError {
    /// Wraps the cause. Its `Display` is logged, so it must not contain personal data.
    pub fn new(source: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self(source.into())
    }
}
