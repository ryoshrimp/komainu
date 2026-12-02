//! DPoP (RFC 9449) support of the token endpoint: the stateless server-provided nonce.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use time::OffsetDateTime;

use crate::config::DpopNonceConfig;

const CONTEXT: &[u8] = b"komainu-dpop-nonce\0";
const TAG_LEN: usize = 16;
/// How far in the future a nonce's timestamp may be (clock skew between instances).
const FUTURE_SKEW_SECS: i64 = 5;

fn mac(config: &DpopNonceConfig, ts: &[u8; 8]) -> Hmac<Sha256> {
    // HMAC accepts keys of any length, so `new_from_slice` cannot fail.
    let mut mac = config
        .secret()
        .expose(Hmac::<Sha256>::new_from_slice)
        .expect("HMAC accepts any key length");
    mac.update(CONTEXT);
    mac.update(ts);
    mac
}

/// Issues `base64url(ts || tag)`, where `tag` is the first 16 bytes of
/// `HMAC-SHA256(secret, "komainu-dpop-nonce\0" || ts)`.
pub(crate) fn issue_nonce(config: &DpopNonceConfig, now: OffsetDateTime) -> String {
    let ts = u64::try_from(now.unix_timestamp())
        .unwrap_or(0)
        .to_be_bytes();
    let tag = mac(config, &ts).finalize().into_bytes();
    let mut raw = Vec::with_capacity(8 + TAG_LEN);
    raw.extend_from_slice(&ts);
    raw.extend_from_slice(&tag[..TAG_LEN]);
    URL_SAFE_NO_PAD.encode(raw)
}

/// Accepts a nonce whose tag matches (constant-time) and whose timestamp is within
/// `[now - lifetime, now + 5s]`.
pub(crate) fn verify_nonce(config: &DpopNonceConfig, value: &str, now: OffsetDateTime) -> bool {
    let Ok(raw) = URL_SAFE_NO_PAD.decode(value) else {
        return false;
    };
    if raw.len() != 8 + TAG_LEN {
        return false;
    }
    let (ts_bytes, tag) = raw.split_at(8);
    let Ok(ts_bytes) = <[u8; 8]>::try_from(ts_bytes) else {
        return false;
    };
    if mac(config, &ts_bytes).verify_truncated_left(tag).is_err() {
        return false;
    }
    let Ok(ts) = i64::try_from(u64::from_be_bytes(ts_bytes)) else {
        return false;
    };
    let now = now.unix_timestamp();
    let lifetime = i64::try_from(config.lifetime().as_secs()).unwrap_or(i64::MAX);
    now.saturating_sub(lifetime) <= ts && ts <= now.saturating_add(FUTURE_SKEW_SECS)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::config::{DpopNonceSecret, DpopPolicy};

    fn config(byte: u8) -> DpopNonceConfig {
        let secret = DpopNonceSecret::new(vec![byte; 32]).unwrap();
        DpopPolicy::new()
            .with_nonce(secret, Duration::from_secs(300))
            .unwrap()
            .nonce()
            .unwrap()
            .clone()
    }

    fn at(secs: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(secs).unwrap()
    }

    #[test]
    fn issued_nonce_verifies() {
        let c = config(1);
        let n = issue_nonce(&c, at(1_000_000));
        assert!(verify_nonce(&c, &n, at(1_000_000)));
        assert!(verify_nonce(&c, &n, at(1_000_300)));
    }

    #[test]
    fn expired_nonce_is_rejected() {
        let c = config(1);
        let n = issue_nonce(&c, at(1_000_000));
        assert!(!verify_nonce(&c, &n, at(1_000_301)));
    }

    #[test]
    fn nonce_too_far_in_the_future_is_rejected() {
        let c = config(1);
        let n = issue_nonce(&c, at(1_000_005));
        assert!(verify_nonce(&c, &n, at(1_000_000)));
        let n = issue_nonce(&c, at(1_000_006));
        assert!(!verify_nonce(&c, &n, at(1_000_000)));
    }

    #[test]
    fn tampered_nonce_is_rejected() {
        let c = config(1);
        let n = issue_nonce(&c, at(1_000_000));
        let mut raw = URL_SAFE_NO_PAD.decode(&n).unwrap();
        raw[7] ^= 1; // shift the timestamp, keep the tag
        assert!(!verify_nonce(
            &c,
            &URL_SAFE_NO_PAD.encode(&raw),
            at(1_000_000)
        ));
        let mut raw = URL_SAFE_NO_PAD.decode(&n).unwrap();
        raw[20] ^= 1;
        assert!(!verify_nonce(
            &c,
            &URL_SAFE_NO_PAD.encode(&raw),
            at(1_000_000)
        ));
    }

    #[test]
    fn malformed_nonce_is_rejected() {
        let c = config(1);
        for v in ["", "!!!", "AAAA", &URL_SAFE_NO_PAD.encode([0u8; 25])] {
            assert!(!verify_nonce(&c, v, at(1_000_000)));
        }
    }

    #[test]
    fn nonce_of_another_secret_is_rejected() {
        let n = issue_nonce(&config(1), at(1_000_000));
        assert!(!verify_nonce(&config(2), &n, at(1_000_000)));
    }

    #[test]
    fn secret_rules_and_debug() {
        assert!(DpopNonceSecret::new(vec![0; 31]).is_err());
        let s = DpopNonceSecret::new(vec![0x41; 32]).unwrap();
        let shown = format!("{s:?} {:?}", config(0x41));
        assert!(shown.contains("[REDACTED]"));
        assert!(!shown.contains("65") && !shown.contains("AAAA") && !shown.contains("0x41"));
    }

    #[test]
    fn policy_ranges() {
        let p = DpopPolicy::new();
        assert!(p.clone().with_iat_leeway(Duration::from_secs(0)).is_err());
        assert!(p.clone().with_iat_leeway(Duration::from_secs(601)).is_err());
        assert!(p.clone().with_iat_leeway(Duration::from_secs(600)).is_ok());
        let s = DpopNonceSecret::new(vec![0; 32]).unwrap();
        assert!(
            p.clone()
                .with_nonce(s.clone(), Duration::from_secs(9))
                .is_err()
        );
        assert!(p.with_nonce(s, Duration::from_secs(3601)).is_err());
    }
}
