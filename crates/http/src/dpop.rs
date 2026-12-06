//! The `DPoP` request header and the `DPoP-Nonce` response header (RFC 9449), shared by
//! `POST /token` and `POST /par`.

use axum::http::{HeaderMap, HeaderName, HeaderValue};
use axum::response::Response;
use komainu_application::TokenService;

/// The single `DPoP` header (RFC 9449 section 4.3). `Ok(None)` when absent; `Err(())` when
/// repeated or not visible ASCII (`HeaderValue::to_str` fails).
pub(crate) fn proof_header(headers: &HeaderMap) -> Result<Option<&str>, ()> {
    let mut proofs = headers.get_all("dpop").iter();
    let Some(first) = proofs.next() else {
        return Ok(None);
    };
    match first.to_str() {
        Ok(proof) if proofs.next().is_none() => Ok(Some(proof)),
        _ => Err(()),
    }
}

/// Adds `Access-Control-Expose-Headers: DPoP-Nonce` (always) and `DPoP-Nonce` (when
/// `token.dpop_nonce()` is `Some`) to a `/token` or `/par` response.
pub(crate) fn add_nonce_headers(token: &TokenService, response: &mut Response) {
    // Browser clients must be able to read the nonce to retry with it (RFC 9449 section 8).
    let map = response.headers_mut();
    map.insert(
        HeaderName::from_static("access-control-expose-headers"),
        HeaderValue::from_static("DPoP-Nonce"),
    );
    if let Some(nonce) = token.dpop_nonce()
        && let Ok(value) = HeaderValue::from_str(&nonce)
    {
        map.insert(HeaderName::from_static("dpop-nonce"), value);
    }
}
