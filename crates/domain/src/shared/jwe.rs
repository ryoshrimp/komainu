use std::fmt;
use std::str::FromStr;

use crate::error::DomainError;

/// A JWE key management algorithm (the `alg` header, RFC 7518 §4).
///
/// `komainu-domain` does not depend on `komainu-jose`; the application layer converts to the
/// JOSE type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JweAlgorithm {
    EcdhEs,
    EcdhEsA128Kw,
    EcdhEsA256Kw,
    RsaOaep256,
}

impl JweAlgorithm {
    /// The RFC spelling, such as `"ECDH-ES+A128KW"`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::EcdhEs => "ECDH-ES",
            Self::EcdhEsA128Kw => "ECDH-ES+A128KW",
            Self::EcdhEsA256Kw => "ECDH-ES+A256KW",
            Self::RsaOaep256 => "RSA-OAEP-256",
        }
    }
}

impl fmt::Display for JweAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for JweAlgorithm {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, DomainError> {
        match s {
            "ECDH-ES" => Ok(Self::EcdhEs),
            "ECDH-ES+A128KW" => Ok(Self::EcdhEsA128Kw),
            "ECDH-ES+A256KW" => Ok(Self::EcdhEsA256Kw),
            "RSA-OAEP-256" => Ok(Self::RsaOaep256),
            _ => Err(DomainError::invalid("encryption_alg", "unknown value")),
        }
    }
}

/// A JWE content encryption algorithm (the `enc` header, RFC 7518 §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JweEncryption {
    A128Gcm,
    A256Gcm,
}

impl JweEncryption {
    /// The RFC spelling, such as `"A128GCM"`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::A128Gcm => "A128GCM",
            Self::A256Gcm => "A256GCM",
        }
    }
}

impl fmt::Display for JweEncryption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for JweEncryption {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, DomainError> {
        match s {
            "A128GCM" => Ok(Self::A128Gcm),
            "A256GCM" => Ok(Self::A256Gcm),
            _ => Err(DomainError::invalid("encryption_enc", "unknown value")),
        }
    }
}

/// An `alg` and `enc` pair (one cannot be held without the other).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JweSettings {
    pub alg: JweAlgorithm,
    pub enc: JweEncryption,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip() {
        for alg in [
            JweAlgorithm::EcdhEs,
            JweAlgorithm::EcdhEsA128Kw,
            JweAlgorithm::EcdhEsA256Kw,
            JweAlgorithm::RsaOaep256,
        ] {
            assert_eq!(alg.as_str().parse::<JweAlgorithm>().unwrap(), alg);
            assert_eq!(alg.to_string(), alg.as_str());
        }
        for enc in [JweEncryption::A128Gcm, JweEncryption::A256Gcm] {
            assert_eq!(enc.as_str().parse::<JweEncryption>().unwrap(), enc);
        }
        assert!("ecdh-es".parse::<JweAlgorithm>().is_err());
        assert!("A192GCM".parse::<JweEncryption>().is_err());
    }
}
