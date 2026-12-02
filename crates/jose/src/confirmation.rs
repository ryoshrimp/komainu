//! The `cnf` (confirmation) claim of RFC 7800.

use serde::de::{self, Deserializer};
use serde::ser::{SerializeMap, Serializer};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::JoseError;
use crate::key::VerifyingKey;
use crate::thumbprint::{CertificateThumbprint, JwkThumbprint};

/// The members that name a key in `cnf`. Names are case-sensitive (RFC 7800 section 1.1).
const KEY_MEMBERS: [&str; 5] = ["jwk", "jkt", "x5t#S256", "jwe", "jku"];

/// The `cnf` claim of RFC 7800: exactly one key member.
///
/// Members other than the key members (such as `kid`) are ignored when reading and never written.
/// `jwe` and `jku` are recognized but not supported, so a `cnf` that has only them is an error.
///
/// Use it as `Option<Confirmation>` in the custom claims of [`jwt::encode`] and [`jwt::decode`].
/// A malformed `cnf` makes `decode` fail with `InvalidClaim("custom claims")`.
///
/// ```
/// use komainu_jose::jws::SignOptions;
/// use komainu_jose::jwt::{self, Audience, Claims, RegisteredClaims, Validation};
/// use komainu_jose::{Confirmation, SigningKey};
/// use serde::{Deserialize, Serialize};
/// use time::{Duration, OffsetDateTime};
///
/// #[derive(Debug, PartialEq, Serialize, Deserialize)]
/// struct MyClaims {
///     #[serde(default, skip_serializing_if = "Option::is_none")]
///     cnf: Option<Confirmation>,
/// }
///
/// # fn main() -> Result<(), komainu_jose::JoseError> {
/// let key = SigningKey::generate_es256()?;
/// let now = OffsetDateTime::now_utc();
/// let thumbprint = key.verifying_key().jwk_thumbprint();
/// let claims = Claims {
///     registered: RegisteredClaims {
///         iss: Some("https://as.example".into()),
///         aud: Some(Audience::One("api".into())),
///         exp: Some(now + Duration::hours(1)),
///         ..Default::default()
///     },
///     custom: MyClaims {
///         cnf: Some(Confirmation::Jkt(thumbprint)),
///     },
/// };
/// let token = jwt::encode(&claims, &key, &SignOptions::new())?;
///
/// let validation = Validation::new("https://as.example", "api");
/// let decoded: jwt::Decoded<MyClaims> =
///     jwt::decode(&token, &[key.verifying_key()], &validation, now)?;
/// assert_eq!(decoded.claims.custom, claims.custom);
/// # Ok(())
/// # }
/// ```
///
/// [`jwt::encode`]: crate::jwt::encode
/// [`jwt::decode`]: crate::jwt::decode
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Confirmation {
    /// `jwk`: the public key itself (RFC 7800 section 3.2).
    Jwk(VerifyingKey),
    /// `jkt`: a JWK thumbprint (RFC 9449 section 6.1).
    Jkt(JwkThumbprint),
    /// `x5t#S256`: a certificate thumbprint (RFC 8705 section 3.1).
    X5tS256(CertificateThumbprint),
}

impl Confirmation {
    /// Reads the value of a `cnf` claim (a JSON object).
    ///
    /// # Errors
    ///
    /// [`JoseError::InvalidClaim`] with `cnf` for anything that is not a valid `cnf`.
    pub fn from_json(json: &str) -> Result<Self, JoseError> {
        serde_json::from_str(json).map_err(|_| JoseError::InvalidClaim("cnf"))
    }

    /// The JWK thumbprint of the key: computed for `Jwk`, the value itself for `Jkt`, and `None`
    /// for `X5tS256`.
    pub fn jwk_thumbprint(&self) -> Option<JwkThumbprint> {
        match self {
            Self::Jwk(key) => Some(key.jwk_thumbprint()),
            Self::Jkt(thumbprint) => Some(thumbprint.clone()),
            Self::X5tS256(_) => None,
        }
    }

    /// Whether `key` is the key this confirmation names. Always false for `X5tS256`.
    pub fn matches_key(&self, key: &VerifyingKey) -> bool {
        self.jwk_thumbprint()
            .is_some_and(|thumbprint| thumbprint == key.jwk_thumbprint())
    }
}

impl Serialize for Confirmation {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(1))?;
        match self {
            Self::Jwk(key) => map.serialize_entry("jwk", key)?,
            Self::Jkt(thumbprint) => map.serialize_entry("jkt", thumbprint)?,
            Self::X5tS256(thumbprint) => map.serialize_entry("x5t#S256", thumbprint)?,
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for Confirmation {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let map = Map::<String, Value>::deserialize(deserializer)?;
        let mut present = KEY_MEMBERS.iter().filter(|name| map.contains_key(**name));
        let (Some(&name), None) = (present.next(), present.next()) else {
            return Err(de::Error::custom("cnf must have exactly one key member"));
        };
        let invalid = || de::Error::custom("invalid cnf member");
        let value = &map[name];
        match name {
            "jwk" => {
                if !value.is_object() {
                    return Err(invalid());
                }
                VerifyingKey::from_jwk(&value.to_string())
                    .map(Self::Jwk)
                    .map_err(|_| invalid())
            }
            "jkt" => thumbprint(value).map(Self::Jkt).ok_or_else(invalid),
            "x5t#S256" => thumbprint(value).map(Self::X5tS256).ok_or_else(invalid),
            _ => Err(de::Error::custom("unsupported cnf member")),
        }
    }
}

/// A thumbprint value from a JSON string.
fn thumbprint<'a, T: Deserialize<'a>>(value: &'a Value) -> Option<T> {
    T::deserialize(value).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jws::SignOptions;
    use crate::jwt::{self, Audience, Claims, RegisteredClaims, Validation};
    use crate::{JoseError as E, SigningKey};
    use time::OffsetDateTime;

    const T: &str = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";
    /// RFC 7638 section 3.1.
    const RFC_JWK: &str = r#"{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB","alg":"RS256","kid":"2011-04-29"}"#;

    fn rfc_key() -> VerifyingKey {
        VerifyingKey::from_jwk(RFC_JWK).unwrap()
    }

    fn jkt(s: &str) -> JwkThumbprint {
        JwkThumbprint::try_new(s.to_owned()).unwrap()
    }

    #[test]
    fn reads_and_writes_jkt() {
        let c = Confirmation::from_json(&format!(r#"{{"jkt":"{T}","kid":"x"}}"#)).unwrap();
        assert_eq!(c, Confirmation::Jkt(jkt(T)));
        assert_eq!(
            serde_json::to_string(&c).unwrap(),
            format!(r#"{{"jkt":"{T}"}}"#)
        );
    }

    #[test]
    fn reads_and_writes_x5t() {
        let c = Confirmation::from_json(&format!(r#"{{"x5t#S256":"{T}"}}"#)).unwrap();
        assert!(matches!(c, Confirmation::X5tS256(_)));
        assert_eq!(
            serde_json::to_string(&c).unwrap(),
            format!(r#"{{"x5t#S256":"{T}"}}"#)
        );
    }

    #[test]
    fn reads_and_writes_jwk() {
        let c = Confirmation::from_json(&format!(r#"{{"jwk":{RFC_JWK}}}"#)).unwrap();
        assert_eq!(c, Confirmation::Jwk(rfc_key()));
        assert_eq!(c.jwk_thumbprint(), Some(jkt(T)));
        let json = serde_json::to_string(&c).unwrap();
        assert!(json.starts_with(r#"{"jwk":{"kty":"RSA""#));
        assert_eq!(Confirmation::from_json(&json).unwrap(), c);
    }

    #[test]
    fn rejects_malformed() {
        let jwk = RFC_JWK;
        let private = RFC_JWK.replacen('{', r#"{"d":"AQAB","#, 1);
        let cases = [
            format!(r#"{{"jwk":{jwk},"jkt":"{T}"}}"#),
            format!(r#"{{"jkt":"{T}","x5t#S256":"{T}"}}"#),
            format!(r#"{{"jwk":{jwk},"jku":"https://as.example/jwks"}}"#),
            "{}".to_owned(),
            r#"{"kid":"x"}"#.to_owned(),
            r#"{"jku":"https://as.example/jwks"}"#.to_owned(),
            r#"{"jwe":"a.b.c.d.e"}"#.to_owned(),
            r#""str""#.to_owned(),
            "null".to_owned(),
            r#"{"jkt":123}"#.to_owned(),
            r#"{"jkt":"short"}"#.to_owned(),
            r#"{"x5t#S256":"short"}"#.to_owned(),
            format!(r#"{{"jwk":{private}}}"#),
            r#"{"jwk":"str"}"#.to_owned(),
            format!(r#"{{"JKT":"{T}"}}"#),
        ];
        for json in cases {
            assert_eq!(
                Confirmation::from_json(&json),
                Err(E::InvalidClaim("cnf")),
                "{json}"
            );
        }
    }

    #[test]
    fn matches_key() {
        let key = rfc_key();
        let other = VerifyingKey::from_jwk(
            r#"{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#,
        )
        .unwrap();
        for c in [Confirmation::Jwk(key.clone()), Confirmation::Jkt(jkt(T))] {
            assert!(c.matches_key(&key));
            assert!(!c.matches_key(&other));
        }
        let x5t = Confirmation::X5tS256(CertificateThumbprint::try_new(T.to_owned()).unwrap());
        assert!(!x5t.matches_key(&key));
        assert_eq!(x5t.jwk_thumbprint(), None);
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct MyClaims {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cnf: Option<Confirmation>,
    }

    fn validation() -> Validation {
        Validation::new("https://as.example", "api")
    }

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap()
    }

    fn claims(cnf: Option<Confirmation>) -> Claims<MyClaims> {
        Claims {
            registered: RegisteredClaims {
                iss: Some("https://as.example".into()),
                aud: Some(Audience::One("api".into())),
                exp: Some(now() + time::Duration::hours(1)),
                ..Default::default()
            },
            custom: MyClaims { cnf },
        }
    }

    #[test]
    fn jwt_round_trip() {
        let key = SigningKey::generate_es256().unwrap();
        let cnfs = [
            Confirmation::Jwk(rfc_key()),
            Confirmation::Jkt(jkt(T)),
            Confirmation::X5tS256(CertificateThumbprint::try_new(T.to_owned()).unwrap()),
        ];
        for cnf in cnfs {
            let claims = claims(Some(cnf));
            let token = jwt::encode(&claims, &key, &SignOptions::new()).unwrap();
            let decoded: jwt::Decoded<MyClaims> =
                jwt::decode(&token, &[key.verifying_key()], &validation(), now()).unwrap();
            assert_eq!(decoded.claims, claims);
        }
    }

    #[test]
    fn jwt_with_unsupported_cnf_is_rejected() {
        let key = SigningKey::generate_es256().unwrap();
        let custom = serde_json::json!({"cnf": {"jku": "https://as.example/jwks"}});
        let token = jwt::encode(
            &Claims {
                registered: claims(None).registered,
                custom,
            },
            &key,
            &SignOptions::new(),
        )
        .unwrap();
        let err = jwt::decode::<MyClaims>(&token, &[key.verifying_key()], &validation(), now())
            .unwrap_err();
        assert_eq!(err, E::InvalidClaim("custom claims"));
    }
}
