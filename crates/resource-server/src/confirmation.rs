//! The `cnf` claim (RFC 7800) as the resource server reads it.

/// The `cnf` claim of a token (RFC 7800): the key or certificate the token is bound to.
///
/// A token with a confirmation is sender-constrained. [`BearerLayer`](crate::BearerLayer) does
/// not accept it as a Bearer token, except a [`X5tS256`](Self::X5tS256) token when
/// `BearerConfig::with_mtls` (feature `mtls`) is set and the certificate matches. A
/// [`TokenVerifier`](crate::TokenVerifier) of your own can set it with [`VerifiedToken::with_confirmation`](crate::VerifiedToken::with_confirmation).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Confirmation {
    /// The SHA-256 JWK Thumbprint of the key (43 characters of base64url): `cnf.jkt`, or the
    /// value that `JwtVerifier` computed from `cnf.jwk`.
    Jkt(String),
    /// The SHA-256 thumbprint of the certificate (`cnf.x5t#S256`, 43 characters of base64url).
    X5tS256(String),
    /// A way of confirmation that this crate cannot read.
    Unsupported,
}

#[cfg(any(feature = "jwt", feature = "introspection"))]
use serde_json::Value;

/// Computes the thumbprint of the value of `cnf.jwk`. `None` makes the token invalid.
#[cfg(any(feature = "jwt", feature = "introspection"))]
pub(crate) type JwkThumbprinter = fn(&Value) -> Option<String>;

/// The members of `cnf` that stand for a key (RFC 7800 §3, RFC 9449 §6.1, RFC 8705 §3.1).
#[cfg(any(feature = "jwt", feature = "introspection"))]
const KEY_MEMBERS: [&str; 5] = ["jwk", "jkt", "x5t#S256", "jwe", "jku"];

/// Reads the value of `cnf`. `Err(())` makes the token invalid.
///
/// With `jwk` as `None`, a `jwk` member is `Confirmation::Unsupported`.
#[cfg(any(feature = "jwt", feature = "introspection"))]
pub(crate) fn parse_cnf(value: &Value, jwk: Option<JwkThumbprinter>) -> Result<Confirmation, ()> {
    let Value::Object(members) = value else {
        return Err(());
    };
    let present: Vec<&str> = KEY_MEMBERS
        .into_iter()
        .filter(|name| members.contains_key(*name))
        .collect();
    let [name] = present[..] else {
        // Two or more key members are an error, none is a method this crate cannot read.
        return if present.is_empty() {
            Ok(Confirmation::Unsupported)
        } else {
            Err(())
        };
    };
    let member = &members[name];
    match name {
        "jkt" | "x5t#S256" => match member {
            Value::String(s) if is_thumbprint(s) => Ok(if name == "jkt" {
                Confirmation::Jkt(s.clone())
            } else {
                Confirmation::X5tS256(s.clone())
            }),
            _ => Err(()),
        },
        "jwk" => match jwk {
            None => Ok(Confirmation::Unsupported),
            Some(f) => f(member).map(Confirmation::Jkt).ok_or(()),
        },
        _ => Ok(Confirmation::Unsupported),
    }
}

/// Whether `s` is a thumbprint string: 43 characters of base64url that encode 32 bytes.
#[cfg(any(feature = "jwt", feature = "introspection"))]
pub(crate) fn is_thumbprint(s: &str) -> bool {
    s.len() == 43
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        // The last character carries 4 bits of data and 2 bits that must be zero.
        && s.ends_with(|c| "AEIMQUYcgkosw048".contains(c))
}

#[cfg(all(test, any(feature = "jwt", feature = "introspection")))]
mod tests {
    use super::*;
    use serde_json::json;

    const T: &str = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";

    fn fixed(_: &Value) -> Option<String> {
        Some(T.to_owned())
    }

    fn refuse(_: &Value) -> Option<String> {
        None
    }

    #[test]
    fn jkt_and_x5t() {
        assert_eq!(
            parse_cnf(&json!({"jkt": T}), None),
            Ok(Confirmation::Jkt(T.into()))
        );
        assert_eq!(
            parse_cnf(&json!({"x5t#S256": T, "kid": "k"}), None),
            Ok(Confirmation::X5tS256(T.into()))
        );
        for bad in [
            json!("short"),
            json!(1),
            json!(null),
            json!(format!("{}B", &T[..42])),
        ] {
            assert_eq!(parse_cnf(&json!({"jkt": bad}), None), Err(()), "{bad}");
            assert_eq!(parse_cnf(&json!({"x5t#S256": bad}), None), Err(()), "{bad}");
        }
    }

    #[test]
    fn not_an_object() {
        for v in [json!(null), json!("x"), json!(1), json!([]), json!(true)] {
            assert_eq!(parse_cnf(&v, Some(fixed)), Err(()), "{v}");
        }
    }

    #[test]
    fn two_key_members() {
        for v in [
            json!({"jkt": T, "x5t#S256": T}),
            json!({"jwk": {}, "jku": "https://k.example"}),
            json!({"jwe": "x", "jku": null}),
            json!({"jkt": T, "jwk": {}}),
        ] {
            assert_eq!(parse_cnf(&v, Some(fixed)), Err(()), "{v}");
        }
    }

    #[test]
    fn jwk() {
        let v = json!({"jwk": {"kty": "RSA"}});
        assert_eq!(parse_cnf(&v, None), Ok(Confirmation::Unsupported));
        assert_eq!(parse_cnf(&v, Some(fixed)), Ok(Confirmation::Jkt(T.into())));
        assert_eq!(parse_cnf(&v, Some(refuse)), Err(()));
        // Not an object: with a function it is left to the function, without one it is unsupported.
        let v = json!({"jwk": "x"});
        assert_eq!(parse_cnf(&v, None), Ok(Confirmation::Unsupported));
        assert_eq!(parse_cnf(&v, Some(refuse)), Err(()));
    }

    #[test]
    fn unsupported() {
        for v in [
            json!({"jwe": "x"}),
            json!({"jku": "https://k.example"}),
            json!({}),
            json!({"kid": "x"}),
            json!({"unknown": 1, "JKT": T}),
        ] {
            assert_eq!(
                parse_cnf(&v, Some(fixed)),
                Ok(Confirmation::Unsupported),
                "{v}"
            );
            assert_eq!(parse_cnf(&v, None), Ok(Confirmation::Unsupported), "{v}");
        }
    }

    #[test]
    fn thumbprint_strings() {
        assert!(is_thumbprint(T));
        // Every allowed last character.
        for c in "AEIMQUYcgkosw048".chars() {
            assert!(is_thumbprint(&format!("{}{c}", &T[..42])), "{c}");
        }
        for bad in [
            String::new(),
            T[..42].to_owned(),
            format!("{T}A"),
            format!("{}B", &T[..42]),
            format!("{}=", &T[..42]),
            format!("{}+", &T[..42]),
            format!("{}é", &T[..41]),
            format!("{}/{}", &T[..20], &T[21..]),
            format!("{T} "),
        ] {
            assert!(!is_thumbprint(&bad), "{bad:?}");
        }
    }
}
