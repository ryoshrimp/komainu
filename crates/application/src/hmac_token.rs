//! Stateless HMAC values shared by the DPoP nonce and the attestation challenge:
//! `base64url(ts || tag)`, where `ts` is the Unix seconds as 8 big-endian bytes and `tag` is the
//! first 16 bytes of `HMAC-SHA256(secret, context || ts)`.

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use time::OffsetDateTime;

const TAG_LEN: usize = 16;
/// How far in the future a timestamp may be (clock skew between instances).
const FUTURE_SKEW_SECS: i64 = 5;

fn mac(secret: &[u8], context: &[u8], ts: &[u8; 8]) -> Hmac<Sha256> {
    // HMAC accepts keys of any length, so `new_from_slice` cannot fail.
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(context);
    mac.update(ts);
    mac
}

/// Issues a value for `now`.
pub(crate) fn issue(secret: &[u8], context: &[u8], now: OffsetDateTime) -> String {
    let ts = u64::try_from(now.unix_timestamp())
        .unwrap_or(0)
        .to_be_bytes();
    let tag = mac(secret, context, &ts).finalize().into_bytes();
    let mut raw = Vec::with_capacity(8 + TAG_LEN);
    raw.extend_from_slice(&ts);
    raw.extend_from_slice(&tag[..TAG_LEN]);
    URL_SAFE_NO_PAD.encode(raw)
}

/// Accepts a value whose tag matches (constant-time) and whose timestamp is within
/// `[now - lifetime, now + 5s]`.
pub(crate) fn verify(
    secret: &[u8],
    context: &[u8],
    value: &str,
    now: OffsetDateTime,
    lifetime: Duration,
) -> bool {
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
    if mac(secret, context, &ts_bytes)
        .verify_truncated_left(tag)
        .is_err()
    {
        return false;
    }
    let Ok(ts) = i64::try_from(u64::from_be_bytes(ts_bytes)) else {
        return false;
    };
    let now = now.unix_timestamp();
    let lifetime = i64::try_from(lifetime.as_secs()).unwrap_or(i64::MAX);
    now.saturating_sub(lifetime) <= ts && ts <= now.saturating_add(FUTURE_SKEW_SECS)
}
