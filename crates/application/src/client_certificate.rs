//! The TLS client certificate a trusted proxy forwarded (RFC 8705, RFC 9440).

use komainu_jose::CertificateChain;
use komainu_jose::JoseError;

/// A TLS client certificate that a trusted proxy forwarded (RFC 9440).
#[derive(Debug, Clone)]
pub struct ClientCertificate {
    chain: CertificateChain,
}

impl ClientCertificate {
    /// The leaf and the intermediates, nearest first.
    ///
    /// # Errors
    ///
    /// A `JoseError` from `CertificateChain::from_der` (the leaf key must be RSA 2048 to 4096
    /// bits or P-256).
    pub fn from_der(leaf: Vec<u8>, intermediates: Vec<Vec<u8>>) -> Result<Self, JoseError> {
        Ok(Self {
            chain: CertificateChain::from_der(std::iter::once(leaf).chain(intermediates))?,
        })
    }

    /// The leaf, DER.
    #[must_use]
    pub fn leaf_der(&self) -> &[u8] {
        &self.chain.certificates()[0]
    }

    /// The leaf first, then the intermediates.
    #[must_use]
    pub fn chain(&self) -> &CertificateChain {
        &self.chain
    }
}
