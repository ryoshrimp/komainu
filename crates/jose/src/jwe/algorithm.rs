//! JWE algorithms: the key management `alg`, the content encryption `enc` and the compression
//! `zip`.

use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::JoseError;

/// A supported JWE key management algorithm (the `alg` header).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyManagementAlgorithm {
    /// `ECDH-ES` on P-256: the derived key is the content encryption key.
    EcdhEs,
    /// `ECDH-ES+A128KW` on P-256.
    EcdhEsA128Kw,
    /// `ECDH-ES+A256KW` on P-256.
    EcdhEsA256Kw,
    /// `RSA-OAEP-256`: RSAES-OAEP with SHA-256 and MGF1 with SHA-256.
    RsaOaep256,
}

impl KeyManagementAlgorithm {
    /// Every supported algorithm.
    pub const ALL: [Self; 4] = [
        Self::EcdhEs,
        Self::EcdhEsA128Kw,
        Self::EcdhEsA256Kw,
        Self::RsaOaep256,
    ];

    /// The JOSE name, such as `"ECDH-ES+A128KW"`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::EcdhEs => "ECDH-ES",
            Self::EcdhEsA128Kw => "ECDH-ES+A128KW",
            Self::EcdhEsA256Kw => "ECDH-ES+A256KW",
            Self::RsaOaep256 => "RSA-OAEP-256",
        }
    }

    /// Whether the algorithm uses ECDH on P-256 (every one except `RSA-OAEP-256`).
    pub(crate) fn is_ecdh(&self) -> bool {
        !matches!(self, Self::RsaOaep256)
    }
}

impl FromStr for KeyManagementAlgorithm {
    type Err = JoseError;

    /// Parses a JOSE name. The match is case-sensitive; every other value is
    /// [`JoseError::UnsupportedAlgorithm`].
    fn from_str(s: &str) -> Result<Self, JoseError> {
        Self::ALL
            .into_iter()
            .find(|alg| alg.as_str() == s)
            .ok_or(JoseError::UnsupportedAlgorithm)
    }
}

/// A supported JWE content encryption algorithm (the `enc` header).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ContentEncryptionAlgorithm {
    /// AES-GCM with a 128-bit key.
    A128Gcm,
    /// AES-GCM with a 256-bit key.
    A256Gcm,
}

impl ContentEncryptionAlgorithm {
    /// Every supported algorithm.
    pub const ALL: [Self; 2] = [Self::A128Gcm, Self::A256Gcm];

    /// The JOSE name, `"A128GCM"` or `"A256GCM"`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::A128Gcm => "A128GCM",
            Self::A256Gcm => "A256GCM",
        }
    }

    /// The length of the content encryption key in bytes.
    pub(crate) fn key_len(&self) -> usize {
        match self {
            Self::A128Gcm => 16,
            Self::A256Gcm => 32,
        }
    }
}

impl FromStr for ContentEncryptionAlgorithm {
    type Err = JoseError;

    /// Parses a JOSE name. The match is case-sensitive; every other value is
    /// [`JoseError::UnsupportedAlgorithm`].
    fn from_str(s: &str) -> Result<Self, JoseError> {
        Self::ALL
            .into_iter()
            .find(|enc| enc.as_str() == s)
            .ok_or(JoseError::UnsupportedAlgorithm)
    }
}

/// A supported JWE compression algorithm (the `zip` header, RFC 7516 §4.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CompressionAlgorithm {
    /// `DEF`: raw DEFLATE (RFC 1951), RFC 7518 §7.3.
    Deflate,
}

impl CompressionAlgorithm {
    /// Every supported algorithm.
    pub const ALL: [Self; 1] = [Self::Deflate];

    /// The JOSE name, `"DEF"`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Deflate => "DEF",
        }
    }
}

impl FromStr for CompressionAlgorithm {
    type Err = JoseError;

    /// Parses a JOSE name. The match is case-sensitive; every other value is
    /// [`JoseError::UnsupportedAlgorithm`].
    fn from_str(s: &str) -> Result<Self, JoseError> {
        Self::ALL
            .into_iter()
            .find(|zip| zip.as_str() == s)
            .ok_or(JoseError::UnsupportedAlgorithm)
    }
}

macro_rules! string_traits {
    ($($ty:ty),*) => {$(
        impl fmt::Display for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl Serialize for $ty {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let s = String::deserialize(deserializer)?;
                s.parse().map_err(serde::de::Error::custom)
            }
        }
    )*};
}

string_traits!(
    KeyManagementAlgorithm,
    ContentEncryptionAlgorithm,
    CompressionAlgorithm
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        for alg in KeyManagementAlgorithm::ALL {
            assert_eq!(alg.as_str().parse(), Ok(alg));
            assert_eq!(alg.to_string(), alg.as_str());
            let json = serde_json::to_string(&alg).unwrap();
            assert_eq!(
                serde_json::from_str::<KeyManagementAlgorithm>(&json).unwrap(),
                alg
            );
        }
        for enc in ContentEncryptionAlgorithm::ALL {
            assert_eq!(enc.as_str().parse(), Ok(enc));
            assert_eq!(enc.to_string(), enc.as_str());
            let json = serde_json::to_string(&enc).unwrap();
            assert_eq!(
                serde_json::from_str::<ContentEncryptionAlgorithm>(&json).unwrap(),
                enc
            );
        }
    }

    #[test]
    fn rejects_everything_else() {
        for s in ["RSA1_5", "dir", "ecdh-es", "A128KW", "", "RSA-OAEP"] {
            assert_eq!(
                s.parse::<KeyManagementAlgorithm>(),
                Err(JoseError::UnsupportedAlgorithm)
            );
        }
        for s in ["A128CBC-HS256", "a128gcm", "A192GCM", ""] {
            assert_eq!(
                s.parse::<ContentEncryptionAlgorithm>(),
                Err(JoseError::UnsupportedAlgorithm)
            );
        }
        assert!(serde_json::from_str::<KeyManagementAlgorithm>("\"none\"").is_err());
        for s in ["def", "GZ", "ZIP", ""] {
            assert_eq!(
                s.parse::<CompressionAlgorithm>(),
                Err(JoseError::UnsupportedAlgorithm)
            );
        }
        let zip = CompressionAlgorithm::Deflate;
        assert_eq!(zip.to_string(), "DEF");
        assert_eq!(serde_json::to_string(&zip).unwrap(), "\"DEF\"");
        assert_eq!(
            serde_json::from_str::<CompressionAlgorithm>("\"DEF\"").unwrap(),
            zip
        );
    }
}
