//! `Content-Digest` (RFC 9530 §2), `sha-256` only.

use axum::http::{HeaderMap, HeaderValue, header::HeaderName};
use sfv::{BareItem, Dictionary, ListEntry, Parser};
use sha2::{Digest, Sha256};

use super::error::SignatureError;

/// `sha-256=:<base64 of SHA-256(body)>:`, the value of a `Content-Digest` header (RFC 9530).
pub fn content_digest(body: &[u8]) -> HeaderValue {
    let digest = Sha256::digest(body);
    let mut serializer = sfv::DictSerializer::new();
    let _ = serializer.bare_item(sfv::key_ref("sha-256"), digest.as_slice());
    let value = serializer
        .finish()
        .expect("a dictionary with one member serializes");
    HeaderValue::from_str(&value).expect("a serialized byte sequence is visible ASCII")
}

/// Checks every `Content-Digest` header of `headers` against `body`.
///
/// # Errors
/// `SignatureError::Malformed("content-digest")` when it is not a Dictionary of Byte
/// Sequences, `UnsupportedDigest` when no member is `sha-256`, `DigestMismatch` when the
/// `sha-256` member differs from SHA-256 of `body`. No header is `Ok(())`.
pub fn verify_content_digest(headers: &HeaderMap, body: &[u8]) -> Result<(), SignatureError> {
    verify(headers, body)
}

/// The check of [`verify_content_digest`]; the verifier relaxes `UnsupportedDigest` for a header
/// that the signature does not cover.
pub(crate) fn verify(headers: &HeaderMap, body: &[u8]) -> Result<(), SignatureError> {
    const MALFORMED: SignatureError = SignatureError::Malformed("content-digest");
    let name = HeaderName::from_static("content-digest");
    let mut values = Vec::new();
    for value in headers.get_all(&name) {
        values.push(value.to_str().map_err(|_| MALFORMED)?);
    }
    if values.is_empty() {
        return Ok(());
    }
    let dictionary = Parser::new(&values.join(", "))
        .parse::<Dictionary>()
        .map_err(|_| MALFORMED)?;
    let mut expected = None;
    for (key, entry) in &dictionary {
        let ListEntry::Item(item) = entry else {
            return Err(MALFORMED);
        };
        let BareItem::ByteSequence(bytes) = &item.bare_item else {
            return Err(MALFORMED);
        };
        if key.as_str() == "sha-256" {
            expected = Some(bytes);
        }
    }
    let expected = expected.ok_or(SignatureError::UnsupportedDigest)?;
    if expected.as_slice() == Sha256::digest(body).as_slice() {
        Ok(())
    } else {
        Err(SignatureError::DigestMismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(values: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append("content-digest", HeaderValue::from_str(value).unwrap());
        }
        headers
    }

    #[test]
    fn rfc9530_example() {
        assert_eq!(
            content_digest(b"{\"hello\": \"world\"}"),
            "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:"
        );
    }

    #[test]
    fn verify_cases() {
        let body = b"{\"hello\": \"world\"}";
        let good = "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:";
        assert_eq!(verify_content_digest(&headers(&[good]), body), Ok(()));
        assert_eq!(
            verify_content_digest(&headers(&[good]), b"other"),
            Err(SignatureError::DigestMismatch)
        );
        // `sha-512` next to `sha-256` is fine; only `sha-256` is checked.
        let both = "sha-512=:AQ==:, sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:";
        assert_eq!(verify_content_digest(&headers(&[both]), body), Ok(()));
        assert_eq!(
            verify_content_digest(&headers(&["sha-512=:AQ==:"]), body),
            Err(SignatureError::UnsupportedDigest)
        );
        assert_eq!(
            verify_content_digest(&headers(&["not a dictionary!"]), body),
            Err(SignatureError::Malformed("content-digest"))
        );
        assert_eq!(
            verify_content_digest(&headers(&["sha-256=\"text\""]), body),
            Err(SignatureError::Malformed("content-digest"))
        );
        assert_eq!(verify_content_digest(&HeaderMap::new(), body), Ok(()));
    }

    #[test]
    fn verify_joins_multiple_headers() {
        let body = b"{\"hello\": \"world\"}";
        let h = headers(&[
            "sha-512=:AQ==:",
            "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:",
        ]);
        assert_eq!(verify_content_digest(&h, body), Ok(()));
    }
}
