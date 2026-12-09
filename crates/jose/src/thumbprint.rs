//! JWK thumbprints (RFC 7638) and JWK Thumbprint URIs (RFC 9278).

use core::fmt;
use core::str::FromStr;

use ddd_toolkit::ValueObject;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::b64;
use crate::error::JoseError;
use crate::key::VerifyingKey;

/// An RFC 7638 JWK thumbprint: SHA-256 of the key, as 43 characters of unpadded base64url.
#[derive(ValueObject)]
#[value_object(validate = validate_jwk_thumbprint, error = JoseError)]
pub struct JwkThumbprint(String);

/// The SHA-256 thumbprint of a certificate (`x5t#S256` of RFC 8705): 43 characters of unpadded
/// base64url.
#[derive(ValueObject)]
#[value_object(validate = validate_certificate_thumbprint, error = JoseError)]
pub struct CertificateThumbprint(String);

fn validate_jwk_thumbprint(value: &JwkThumbprint) -> Result<(), JoseError> {
    check(&value.0, "jwk_thumbprint")
}

fn validate_certificate_thumbprint(value: &CertificateThumbprint) -> Result<(), JoseError> {
    check(&value.0, "x5t#S256")
}

/// 43 bytes that decode (canonically) to 32 bytes.
fn check(s: &str, field: &'static str) -> Result<(), JoseError> {
    if s.len() != 43 {
        return Err(JoseError::InvalidValue {
            field,
            reason: "length must be 43",
        });
    }
    if b64::decode(s).is_none_or(|bytes| bytes.len() != 32) {
        return Err(JoseError::InvalidValue {
            field,
            reason: "not base64url of 32 bytes",
        });
    }
    Ok(())
}

macro_rules! string_value {
    ($ty:ident) => {
        impl fmt::Display for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl Serialize for $ty {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let s = String::deserialize(deserializer)?;
                Self::try_new(s).map_err(serde::de::Error::custom)
            }
        }
    };
}

string_value!(JwkThumbprint);
string_value!(CertificateThumbprint);

impl JwkThumbprint {
    /// The JWK Thumbprint URI of this thumbprint.
    pub fn to_uri(&self) -> JwkThumbprintUri {
        JwkThumbprintUri::new(self.clone())
    }
}

/// An RFC 9278 JWK Thumbprint URI. Only SHA-256 is supported.
///
/// Parsing is strict: the prefix and the hash name are matched case-sensitively, because RFC 9278
/// defines no comparison rules and only lower-case forms are in use.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct JwkThumbprintUri(JwkThumbprint);

impl JwkThumbprintUri {
    /// The URI up to and including the colon before the thumbprint.
    pub const PREFIX: &'static str = "urn:ietf:params:oauth:jwk-thumbprint:sha-256:";

    /// `PREFIX` without the hash name: the URN prefix shared by every hash algorithm.
    const URN_PREFIX: &'static str = "urn:ietf:params:oauth:jwk-thumbprint:";

    /// Wraps a thumbprint.
    pub fn new(thumbprint: JwkThumbprint) -> Self {
        Self(thumbprint)
    }

    /// Parses a JWK Thumbprint URI.
    ///
    /// # Errors
    ///
    /// [`JoseError::InvalidValue`] with field `jwk_thumbprint_uri` when the string is not such a
    /// URI, names a hash other than `sha-256`, or carries an invalid thumbprint.
    pub fn parse(uri: &str) -> Result<Self, JoseError> {
        const FIELD: &str = "jwk_thumbprint_uri";
        let err = |reason| JoseError::InvalidValue {
            field: FIELD,
            reason,
        };
        let rest = uri
            .strip_prefix(Self::URN_PREFIX)
            .ok_or(err("not a JWK thumbprint URI"))?;
        let (hash, value) = rest
            .split_once(':')
            .ok_or(err("not a JWK thumbprint URI"))?;
        if hash != "sha-256" {
            return Err(err("unsupported hash algorithm"));
        }
        JwkThumbprint::try_new(value.to_owned())
            .map(Self)
            .map_err(|_| err("invalid thumbprint"))
    }

    /// The thumbprint in the URI.
    pub fn thumbprint(&self) -> &JwkThumbprint {
        &self.0
    }

    /// Whether the thumbprint of `key` equals the one in this URI.
    pub fn matches(&self, key: &VerifyingKey) -> bool {
        key.jwk_thumbprint() == self.0
    }
}

impl fmt::Display for JwkThumbprintUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", Self::PREFIX, self.0)
    }
}

impl FromStr for JwkThumbprintUri {
    type Err = JoseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for JwkThumbprintUri {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for JwkThumbprintUri {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

impl VerifyingKey {
    /// The RFC 7638 thumbprint of this key as a [`JwkThumbprint`].
    pub fn jwk_thumbprint(&self) -> JwkThumbprint {
        // `thumbprint()` always returns 43 base64url characters of a SHA-256 digest, so the
        // value is built directly instead of going through validation (which would need an
        // `expect` or `unwrap` here).
        JwkThumbprint(self.thumbprint())
    }

    /// The RFC 9278 JWK Thumbprint URI of this key.
    pub fn jwk_thumbprint_uri(&self) -> JwkThumbprintUri {
        self.jwk_thumbprint().to_uri()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: &str = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";

    fn invalid(field: &'static str, reason: &'static str) -> JoseError {
        JoseError::InvalidValue { field, reason }
    }

    fn thumbprint(s: &str) -> Result<JwkThumbprint, JoseError> {
        JwkThumbprint::try_new(s.to_owned())
    }

    #[test]
    fn thumbprint_length_and_encoding() {
        let len = invalid("jwk_thumbprint", "length must be 43");
        assert_eq!(thumbprint(&T[..42]), Err(len.clone()));
        assert_eq!(thumbprint(&format!("{T}A")), Err(len));
        let enc = invalid("jwk_thumbprint", "not base64url of 32 bytes");
        let mut plus = T.to_owned();
        plus.replace_range(0..1, "+");
        let mut eq = T.to_owned();
        eq.replace_range(42..43, "=");
        let mut tail = T.to_owned();
        tail.replace_range(42..43, "B");
        let non_ascii = format!("{}é", "A".repeat(41));
        assert_eq!(non_ascii.len(), 43);
        for s in [plus, eq, tail, non_ascii] {
            assert_eq!(thumbprint(&s), Err(enc.clone()), "{s:?}");
        }
        assert!(thumbprint(T).is_ok());
    }

    #[test]
    fn certificate_thumbprint_field() {
        assert_eq!(
            CertificateThumbprint::try_new("x".to_owned()),
            Err(invalid("x5t#S256", "length must be 43"))
        );
        assert_eq!(
            CertificateThumbprint::try_new(T.to_owned())
                .unwrap()
                .to_string(),
            T
        );
    }

    #[test]
    fn uri_round_trip() {
        let uri = format!("{}{T}", JwkThumbprintUri::PREFIX);
        let parsed: JwkThumbprintUri = uri.parse().unwrap();
        assert_eq!(parsed.to_string(), uri);
        assert_eq!(parsed.thumbprint().as_inner(), T);
        assert_eq!(thumbprint(T).unwrap().to_uri(), parsed);
    }

    #[test]
    fn uri_errors() {
        let shape = invalid("jwk_thumbprint_uri", "not a JWK thumbprint URI");
        let hash = invalid("jwk_thumbprint_uri", "unsupported hash algorithm");
        let value = invalid("jwk_thumbprint_uri", "invalid thumbprint");
        let p = "urn:ietf:params:oauth:jwk-thumbprint";
        let cases = [
            (
                format!("URN:IETF:params:oauth:jwk-thumbprint:sha-256:{T}"),
                &shape,
            ),
            (p.to_owned(), &shape),
            (format!("{p}:sha-384:{T}"), &hash),
            (format!("{p}:SHA-256:{T}"), &hash),
            (format!("{p}::{T}"), &hash),
            (format!("{p}:sha-256:"), &value),
            (format!("{p}:sha-256:short"), &value),
            (format!("{p}:sha-256:{T}:x"), &value),
        ];
        for (s, expected) in cases {
            assert_eq!(JwkThumbprintUri::parse(&s), Err(expected.clone()), "{s:?}");
        }
    }

    #[test]
    fn serde_round_trip() {
        let t = thumbprint(T).unwrap();
        let json = serde_json::to_string(&t).unwrap();
        assert_eq!(json, format!("\"{T}\""));
        assert_eq!(serde_json::from_str::<JwkThumbprint>(&json).unwrap(), t);
        let c = CertificateThumbprint::try_new(T.to_owned()).unwrap();
        let json = serde_json::to_string(&c).unwrap();
        assert_eq!(
            serde_json::from_str::<CertificateThumbprint>(&json).unwrap(),
            c
        );
        let u = t.to_uri();
        let json = serde_json::to_string(&u).unwrap();
        assert_eq!(json, format!("\"{u}\""));
        assert_eq!(serde_json::from_str::<JwkThumbprintUri>(&json).unwrap(), u);
        assert!(serde_json::from_str::<JwkThumbprint>("\"short\"").is_err());
        assert!(serde_json::from_str::<CertificateThumbprint>("\"short\"").is_err());
        assert!(serde_json::from_str::<JwkThumbprintUri>("\"short\"").is_err());
        assert!(serde_json::from_str::<JwkThumbprint>("1").is_err());
    }
}
