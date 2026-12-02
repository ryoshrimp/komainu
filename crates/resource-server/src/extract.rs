use axum::http::{HeaderMap, header::AUTHORIZATION};

use crate::error::{BearerError, InvalidRequestReason};

/// A bearer token taken from a request. `Debug` prints `BearerToken(..)`.
#[derive(Clone, PartialEq, Eq)]
pub struct BearerToken(String);

impl std::fmt::Debug for BearerToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BearerToken(..)")
    }
}

impl BearerToken {
    /// Wraps `token`.
    ///
    /// # Errors
    ///
    /// Returns `InvalidRequest(MalformedHeader)` unless `token` is a `b64token`
    /// (RFC 6750 §2.1).
    pub fn new(token: impl Into<String>) -> Result<Self, BearerError> {
        let token = token.into();
        if is_b64token(token.as_bytes()) {
            Ok(Self(token))
        } else {
            Err(malformed_header())
        }
    }

    /// The token as sent (the `b64token` of RFC 6750 §2.1).
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn malformed_header() -> BearerError {
    BearerError::InvalidRequest(InvalidRequestReason::MalformedHeader)
}

/// `1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"="`
fn is_b64token(s: &[u8]) -> bool {
    let body_len = s.iter().rposition(|&b| b != b'=').map_or(0, |i| i + 1);
    let (body, padding) = s.split_at(body_len);
    !body.is_empty()
        && body
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b))
        && padding.iter().all(|&b| b == b'=')
}

/// Extracts the bearer token from the `Authorization` header (RFC 6750 §2.1).
///
/// Returns `Ok(None)` when there is no `Authorization` header or its scheme is not `Bearer`.
///
/// # Errors
///
/// Returns `BearerError::InvalidRequest(_)` for several `Authorization` headers or a malformed
/// `Bearer` credential.
pub fn bearer_from_headers(headers: &HeaderMap) -> Result<Option<BearerToken>, BearerError> {
    credential_from_headers(headers, b"bearer")
}

/// Extracts the token of an `Authorization: DPoP <token>` header (RFC 9449 §7.1), which has the
/// same syntax as a Bearer credential.
#[cfg(feature = "dpop")]
pub(crate) fn dpop_from_headers(headers: &HeaderMap) -> Result<Option<BearerToken>, BearerError> {
    credential_from_headers(headers, b"dpop")
}

/// The token of the `Authorization` header when its scheme is `scheme` (lower case ASCII).
fn credential_from_headers(
    headers: &HeaderMap,
    scheme: &[u8],
) -> Result<Option<BearerToken>, BearerError> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(BearerError::InvalidRequest(
            InvalidRequestReason::MultipleAuthorizationHeaders,
        ));
    }
    let bytes = value.as_bytes();
    let is_sep = |b: &u8| *b == b' ' || *b == b'\t';
    let scheme_end = bytes.iter().position(is_sep).unwrap_or(bytes.len());
    if !bytes[..scheme_end].eq_ignore_ascii_case(scheme) {
        return Ok(None);
    }
    let rest = &bytes[scheme_end..];
    let sep_len = rest.iter().take_while(|b| is_sep(b)).count();
    if rest[..sep_len].contains(&b'\t') {
        return Err(malformed_header());
    }
    let token_end = rest.iter().rposition(|b| !is_sep(b)).map_or(0, |i| i + 1);
    let token = &rest[sep_len.min(token_end)..token_end];
    if !is_b64token(token) {
        return Err(malformed_header());
    }
    // b64token is ASCII, so this cannot fail.
    String::from_utf8(token.to_vec())
        .map(|t| Some(BearerToken(t)))
        .map_err(|_| malformed_header())
}

/// Extracts the bearer token from an `application/x-www-form-urlencoded` body (RFC 6750 §2.2).
///
/// The caller checks the method and the content type. Returns `Ok(None)` when there is no
/// `access_token` field; other fields are ignored.
///
/// # Errors
///
/// Returns `InvalidRequest(MalformedForm)` when `access_token` is repeated, empty or not a
/// `b64token`.
pub fn bearer_from_form(body: &[u8]) -> Result<Option<BearerToken>, BearerError> {
    let mut found = form_urlencoded::parse(body)
        .filter(|(name, _)| name == "access_token")
        .map(|(_, value)| value);
    let Some(value) = found.next() else {
        return Ok(None);
    };
    let malformed = || BearerError::InvalidRequest(InvalidRequestReason::MalformedForm);
    if found.next().is_some() || !is_b64token(value.as_bytes()) {
        return Err(malformed());
    }
    Ok(Some(BearerToken(value.into_owned())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn headers(values: &[&[u8]]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in values {
            h.append(AUTHORIZATION, HeaderValue::from_bytes(v).unwrap());
        }
        h
    }

    fn extract(value: &[u8]) -> Result<Option<String>, InvalidRequestReason> {
        match bearer_from_headers(&headers(&[value])) {
            Ok(t) => Ok(t.map(|t| t.as_str().to_owned())),
            Err(BearerError::InvalidRequest(r)) => Err(r),
            Err(e) => panic!("unexpected {e:?}"),
        }
    }

    #[test]
    fn accepted_values() {
        for (input, want) in [
            (&b"Bearer abc"[..], "abc"),
            (b"bearer abc", "abc"),
            (b"BEARER abc", "abc"),
            (b"Bearer  abc", "abc"),
            (b"Bearer abc ", "abc"),
            (b"Bearer abc\t", "abc"),
            (b"Bearer abc==", "abc=="),
            (b"Bearer a-._~+/9", "a-._~+/9"),
        ] {
            assert_eq!(extract(input), Ok(Some(want.to_owned())), "{input:?}");
        }
    }

    #[test]
    fn malformed_values() {
        for input in [
            &b"Bearer"[..],
            b"Bearer ",
            b"Bearer\tabc",
            b"Bearer \tabc",
            b"Bearer a b",
            b"Bearer =abc",
            b"Bearer a%b",
            b"Bearer \xc3\xa9",
            b"Bearer a\xc3\xa9",
        ] {
            assert_eq!(
                extract(input),
                Err(InvalidRequestReason::MalformedHeader),
                "{input:?}"
            );
        }
    }

    #[test]
    fn other_schemes_and_no_header_are_no_token() {
        assert_eq!(extract(b"Basic Zm9vOmJhcg=="), Ok(None));
        assert_eq!(extract(b"Basic \xc3\xa9"), Ok(None));
        assert_eq!(extract(b"Bearerx abc"), Ok(None));
        assert!(matches!(bearer_from_headers(&HeaderMap::new()), Ok(None)));
    }

    #[test]
    fn two_headers_are_rejected() {
        assert_eq!(
            bearer_from_headers(&headers(&[b"Bearer a", b"Bearer b"])),
            Err(BearerError::InvalidRequest(
                InvalidRequestReason::MultipleAuthorizationHeaders
            ))
        );
    }

    #[test]
    fn new_validates_b64token() {
        assert_eq!(BearerToken::new("abc").unwrap().as_str(), "abc");
        assert!(BearerToken::new("a b").is_err());
        assert!(BearerToken::new("").is_err());
    }

    #[test]
    fn debug_hides_the_value() {
        let token = BearerToken::new("secret-value").unwrap();
        let shown = format!("{token:?}");
        assert_eq!(shown, "BearerToken(..)");
        assert!(!shown.contains("secret"));
    }

    #[test]
    fn form_extraction() {
        let ok = |body: &[u8]| bearer_from_form(body).map(|t| t.map(|t| t.as_str().to_owned()));
        let bad = Err(BearerError::InvalidRequest(
            InvalidRequestReason::MalformedForm,
        ));
        assert_eq!(ok(b"access_token=abc&x=y"), Ok(Some("abc".into())));
        assert_eq!(ok(b"x=y"), Ok(None));
        assert_eq!(ok(b""), Ok(None));
        assert_eq!(ok(b"access_token=a&access_token=b"), bad);
        assert_eq!(ok(b"access_token="), bad);
        assert_eq!(ok(b"access_token=a%20b"), bad);
    }
}
