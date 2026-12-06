//! Reading the parts of a JWS Compact string that `komainu_jose::jws` does not expose.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use komainu_jose::CertificateChain;
use serde_json::Value;

/// The most certificates an `x5c` header may carry.
const MAX_X5C: usize = 10;

/// The decoded header of a JWS Compact string as a JSON object. No signature is checked.
fn header_json(token: &str) -> Option<serde_json::Map<String, Value>> {
    let part = token.split('.').next()?;
    let bytes = URL_SAFE_NO_PAD.decode(part).ok()?;
    match serde_json::from_slice(&bytes).ok()? {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

/// The `sub` of the payload of a JWS Compact string, read without checking anything else (the
/// times may be fractional). `None` when the token is longer than `max_len` or has no string
/// `sub`. No signature is checked.
pub(crate) fn unverified_sub(token: &str, max_len: usize) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct Payload {
        sub: Option<String>,
    }
    if token.len() > max_len {
        return None;
    }
    let part = token.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(part).ok()?;
    serde_json::from_slice::<Payload>(&bytes).ok()?.sub
}

/// The certificate chain of the `x5c` header (RFC 7515 §4.1.6): 1 to 10 strings of standard
/// base64 with padding. `None` when it is missing or malformed. No signature is checked.
pub(crate) fn read_x5c(token: &str) -> Option<CertificateChain> {
    let header = header_json(token)?;
    let list = header.get("x5c")?.as_array()?;
    if list.is_empty() || list.len() > MAX_X5C {
        return None;
    }
    let ders = list
        .iter()
        .map(|item| STANDARD.decode(item.as_str()?).ok())
        .collect::<Option<Vec<_>>>()?;
    CertificateChain::from_der(ders).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(header: &str) -> String {
        format!("{}.e30.c2ln", URL_SAFE_NO_PAD.encode(header))
    }

    #[test]
    fn rejects_missing_empty_and_malformed_x5c() {
        assert!(read_x5c(&token(r#"{"alg":"ES256"}"#)).is_none());
        assert!(read_x5c(&token(r#"{"x5c":[]}"#)).is_none());
        assert!(read_x5c(&token(r#"{"x5c":"abc"}"#)).is_none());
        assert!(read_x5c(&token(r#"{"x5c":[1]}"#)).is_none());
        assert!(read_x5c(&token(r#"{"x5c":["!!"]}"#)).is_none());
        // Standard base64 without the padding.
        assert!(read_x5c(&token(r#"{"x5c":["AAA"]}"#)).is_none());
        assert!(read_x5c("not-a-jws").is_none());
    }

    #[test]
    fn header_needs_an_object() {
        assert!(header_json(&token("[]")).is_none());
        assert!(header_json(&token("{}")).is_some());
    }
}
