//! Signing of SD-JWT VC issuer-signed JWTs.

use komainu_jose::jws::{self, SignOptions};
use komainu_jose::{CertificateChain, SigningKey};
use komainu_resource_server::BoxFuture;
use time::OffsetDateTime;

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

    /// The `notBefore` of the certificate the next signature will carry in `x5c`, if any. The
    /// endpoint does not move `iat` before it. Default: `None`.
    ///
    /// # Errors
    ///
    /// [`SignerError`] when it cannot be read. The request is then a 500 and nothing is signed.
    fn not_before<'a>(&'a self) -> BoxFuture<'a, Result<Option<OffsetDateTime>, SignerError>> {
        Box::pin(async { Ok(None) })
    }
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

    /// The `notBefore` of the first certificate of the chain given to
    /// [`with_x5c`](KeySigner::with_x5c), or `None` without one.
    fn not_before<'a>(&'a self) -> BoxFuture<'a, Result<Option<OffsetDateTime>, SignerError>> {
        Box::pin(async move { Ok(self.x5c.as_ref().map(CertificateChain::not_before)) })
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

/// Signs the `issuerAuth` of an mdoc (ISO/IEC 18013-5 section 9.1.2.4). ES256 only.
#[cfg(feature = "mso-mdoc")]
#[cfg_attr(docsrs, doc(cfg(feature = "mso-mdoc")))]
pub trait MdocSigner: Send + Sync + 'static {
    /// Starts the signing of one Credential, fixing a certificate chain and its key as a pair.
    ///
    /// # Errors
    ///
    /// [`SignerError`] when no key is available. Its `Display` is logged.
    fn begin<'a>(&'a self) -> BoxFuture<'a, Result<Box<dyn MdocSigning>, SignerError>>;
}

/// The signing of one mdoc: a certificate chain and the key of its first certificate.
#[cfg(feature = "mso-mdoc")]
#[cfg_attr(docsrs, doc(cfg(feature = "mso-mdoc")))]
pub trait MdocSigning: Send + Sync {
    /// The certificate chain, the leaf first. The key of the leaf is the signing key.
    fn certificate_chain(&self) -> &CertificateChain;

    /// Signs the COSE `Sig_structure` with ES256 and returns the 64 bytes `r || s`.
    ///
    /// # Errors
    ///
    /// [`SignerError`] when signing failed. Its `Display` is logged.
    fn sign<'a>(&'a self, to_be_signed: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, SignerError>>;
}

#[cfg(feature = "mso-mdoc")]
struct KeySigning {
    key: SigningKey,
    chain: CertificateChain,
}

#[cfg(feature = "mso-mdoc")]
impl MdocSigning for KeySigning {
    fn certificate_chain(&self) -> &CertificateChain {
        &self.chain
    }

    fn sign<'a>(&'a self, to_be_signed: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, SignerError>> {
        Box::pin(async move {
            self.key
                .sign_message(to_be_signed)
                .map_err(SignerError::new)
        })
    }
}

/// Signs with the ES256 key and the chain given to [`KeySigner::with_x5c`]. `begin` fails
/// without either.
#[cfg(feature = "mso-mdoc")]
#[cfg_attr(docsrs, doc(cfg(feature = "mso-mdoc")))]
impl MdocSigner for KeySigner {
    fn begin<'a>(&'a self) -> BoxFuture<'a, Result<Box<dyn MdocSigning>, SignerError>> {
        Box::pin(async move {
            match &self.x5c {
                Some(chain) if self.key.algorithm() == komainu_jose::Algorithm::Es256 => {
                    Ok(Box::new(KeySigning {
                        key: self.key.clone(),
                        chain: chain.clone(),
                    }) as Box<dyn MdocSigning>)
                }
                _ => Err(SignerError::new(
                    "KeySigner needs an ES256 key and an x5c chain for mdoc",
                )),
            }
        })
    }
}
