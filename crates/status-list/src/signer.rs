//! Signing of Status List Tokens.

use std::future::Future;
use std::pin::Pin;

use komainu_jose::{Algorithm, CertificateChain, SigningKey};

/// A boxed future, as returned by [`StatusListSigner::sign`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Signs Status List Tokens. The same signer makes JWTs and CWTs.
pub trait StatusListSigner: Send + Sync + 'static {
    /// RS256 or ES256. A CWT needs ES256.
    fn algorithm(&self) -> Algorithm;

    /// Written as the JWT `kid` and the COSE `kid` (label 4, the UTF-8 bytes).
    fn kid(&self) -> Option<&str> {
        None
    }

    /// Written as the JWT `x5c` and the COSE `x5chain` (label 33).
    fn x5c(&self) -> Option<&CertificateChain> {
        None
    }

    /// Signs `message` (hashing it): RSASSA-PKCS1-v1_5 for RS256, the 64-byte `r || s` for ES256.
    ///
    /// # Errors
    ///
    /// [`SignerError`] when signing failed. Its `Display` is logged.
    fn sign<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, SignerError>>;

    /// A signer for one token, fetched just before the token is built: its algorithm, kid and
    /// x5c are written into the header and it signs the token. `None` (the default) uses `self`.
    ///
    /// This lets a signer whose key changes over time (a key in a database, for example) fix the
    /// key and its certificate for one token, as [`StatusListSigner::x5c`] is not asynchronous.
    ///
    /// # Errors
    ///
    /// [`SignerError`] when no signer could be fetched. Its `Display` is logged.
    fn for_token<'a>(
        &'a self,
    ) -> BoxFuture<'a, Result<Option<Box<dyn StatusListSigner>>, SignerError>> {
        Box::pin(async { Ok(None) })
    }
}

/// Signs with a key in memory. `kid` is the key's `kid`.
#[derive(Debug)]
pub struct KeySigner {
    key: SigningKey,
    x5c: Option<CertificateChain>,
}

impl KeySigner {
    /// Signs with `key`.
    pub fn new(key: SigningKey) -> KeySigner {
        KeySigner { key, x5c: None }
    }

    /// Puts `chain` in the token headers.
    ///
    /// # Errors
    ///
    /// [`SignerError`] unless the first certificate holds the key's public key (compared as
    /// SPKI DER).
    pub fn with_x5c(mut self, chain: CertificateChain) -> Result<KeySigner, SignerError> {
        let leaf = chain.leaf_key().to_spki_der().map_err(SignerError::new)?;
        let own = self
            .key
            .verifying_key()
            .to_spki_der()
            .map_err(SignerError::new)?;
        if leaf != own {
            return Err(SignerError::new(
                "the first certificate does not hold the signing key",
            ));
        }
        self.x5c = Some(chain);
        Ok(self)
    }
}

impl StatusListSigner for KeySigner {
    fn algorithm(&self) -> Algorithm {
        self.key.algorithm()
    }

    fn kid(&self) -> Option<&str> {
        self.key.kid().map(|k| k.as_inner().as_str())
    }

    fn x5c(&self) -> Option<&CertificateChain> {
        self.x5c.as_ref()
    }

    fn sign<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, SignerError>> {
        Box::pin(async move { self.key.sign_message(message).map_err(SignerError::new) })
    }
}

/// A signing failure. It shows its cause.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct SignerError(Box<dyn std::error::Error + Send + Sync>);

impl SignerError {
    /// Wraps the cause. Its `Display` is logged, so it must not contain secrets.
    pub fn new(source: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> SignerError {
        SignerError(source.into())
    }
}
