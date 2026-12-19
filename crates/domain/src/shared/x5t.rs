use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

use super::jkt::is_canonical_sha256;

/// The SHA-256 thumbprint of a certificate (`x5t#S256`, RFC 8705 §3.1): 43 characters of
/// unpadded base64url.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct X5tS256(String);

/// The value is not a canonical SHA-256 thumbprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid x5t#S256: not a canonical 43-character base64url SHA-256 thumbprint")]
pub struct InvalidX5tS256;

impl X5tS256 {
    /// Accepts the same canonical form as [`Jkt::parse`](crate::Jkt::parse).
    pub fn parse(value: &str) -> Result<Self, InvalidX5tS256> {
        if is_canonical_sha256(value) {
            Ok(Self(value.to_owned()))
        } else {
            Err(InvalidX5tS256)
        }
    }

    /// The thumbprint of a certificate in DER.
    pub fn of_der(der: &[u8]) -> Self {
        Self(URL_SAFE_NO_PAD.encode(Sha256::digest(der)))
    }

    /// The thumbprint as a base64url string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn of_der_is_the_unpadded_base64url_sha256() {
        // SHA-256 of the empty input.
        let x5t = X5tS256::of_der(b"");
        assert_eq!(x5t.as_str(), "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU");
        assert_eq!(X5tS256::parse(x5t.as_str()).unwrap(), x5t);
    }

    #[test]
    fn parse_rejects_non_canonical_forms() {
        assert!(X5tS256::parse("").is_err());
        assert!(X5tS256::parse("47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU=").is_err());
        // Non-zero unused trailing bits.
        assert!(X5tS256::parse("47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFV").is_err());
    }
}
