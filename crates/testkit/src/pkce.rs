//! PKCE pairs for tests.
//!
//! The authorization endpoint rejects a `code_challenge` that already has an issued code for
//! the same client (RFC 9700 §2.1.1), so tests that issue several codes need a fresh pair for
//! each authorization request.

use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

static COUNTER: AtomicU64 = AtomicU64::new(1);

/// Returns a new `(code_verifier, S256 code_challenge)` pair that differs on every call.
pub fn fresh_pair() -> (String, String) {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let verifier = format!("{n:0>43}");
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

#[cfg(test)]
mod tests {
    use super::fresh_pair;

    #[test]
    fn pairs_are_distinct_and_well_formed() {
        let (v1, c1) = fresh_pair();
        let (v2, c2) = fresh_pair();
        assert_eq!(v1.len(), 43);
        assert_eq!(c1.len(), 43);
        assert_ne!(v1, v2);
        assert_ne!(c1, c2);
    }
}
