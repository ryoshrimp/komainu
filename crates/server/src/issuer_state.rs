//! The `issuer_state` of a Credential Offer: `v1.<expires>.<ids>.<nonce>.<mac>`, signed with
//! HMAC-SHA256 so that any instance with the secret can check it without a store.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use rand::{TryRng, rngs::SysRng};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use time::OffsetDateTime;

/// The longest `issuer_state` the library accepts.
const MAX_BYTES: usize = 512;
const MIN_SECRET_BYTES: usize = 32;
const NONCE_BYTES: usize = 16;
const MAC_BYTES: usize = 32;

/// Why an `issuer_state` was not made.
#[derive(Debug)]
pub(crate) enum IssuerStateError {
    /// The secret is shorter than 32 bytes.
    SecretTooShort,
    /// No configuration ID, or one that has a comma or is empty.
    InvalidIds,
    /// The value would be longer than 512 bytes.
    TooLong,
    /// The system has no randomness.
    Random,
}

impl std::fmt::Display for IssuerStateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::SecretTooShort => "the issuer_state secret is shorter than 32 bytes",
            Self::InvalidIds => "the configuration IDs are empty or contain a comma",
            Self::TooLong => "the issuer_state would be longer than 512 bytes",
            Self::Random => "the system has no randomness",
        })
    }
}

impl std::error::Error for IssuerStateError {}

/// The key that signs and checks `issuer_state` values.
pub(crate) struct IssuerStateKey {
    secret: Vec<u8>,
}

impl std::fmt::Debug for IssuerStateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IssuerStateKey(<redacted>)")
    }
}

impl IssuerStateKey {
    /// A key from `secret`, which must be 32 bytes or more.
    pub(crate) fn new(secret: Vec<u8>) -> Result<Self, IssuerStateError> {
        if secret.len() < MIN_SECRET_BYTES {
            return Err(IssuerStateError::SecretTooShort);
        }
        Ok(Self { secret })
    }

    /// A key from fresh randomness (valid on this instance only).
    pub(crate) fn generate() -> Result<Self, IssuerStateError> {
        let mut secret = vec![0u8; MIN_SECRET_BYTES];
        SysRng
            .try_fill_bytes(&mut secret)
            .map_err(|_| IssuerStateError::Random)?;
        Self::new(secret)
    }

    fn mac(&self, signed: &str) -> Hmac<Sha256> {
        // HMAC accepts keys of any length, so `new_from_slice` cannot fail.
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&self.secret).expect("HMAC accepts any key length");
        mac.update(signed.as_bytes());
        mac
    }

    /// An `issuer_state` for the configuration `ids` that is valid until `expires_at`.
    pub(crate) fn issue(
        &self,
        ids: &[String],
        expires_at: OffsetDateTime,
    ) -> Result<String, IssuerStateError> {
        if ids.is_empty() || ids.iter().any(|id| id.is_empty() || id.contains(',')) {
            return Err(IssuerStateError::InvalidIds);
        }
        let ids = URL_SAFE_NO_PAD.encode(ids.join(","));
        let mut nonce = [0u8; NONCE_BYTES];
        SysRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| IssuerStateError::Random)?;
        let signed = format!(
            "v1.{}.{ids}.{}",
            expires_at.unix_timestamp(),
            URL_SAFE_NO_PAD.encode(nonce)
        );
        let tag = self.mac(&signed).finalize().into_bytes();
        let value = format!("{signed}.{}", URL_SAFE_NO_PAD.encode(tag));
        if value.len() > MAX_BYTES {
            return Err(IssuerStateError::TooLong);
        }
        Ok(value)
    }

    /// Whether `value` has the right form, a matching MAC and an expiry after `now`.
    pub(crate) fn verify(&self, value: &str, now: OffsetDateTime) -> bool {
        if value.len() > MAX_BYTES {
            return false;
        }
        let parts: Vec<&str> = value.split('.').collect();
        let [version, expires, _ids, _nonce, tag] = parts.as_slice() else {
            return false;
        };
        if *version != "v1" {
            return false;
        }
        let Ok(tag) = URL_SAFE_NO_PAD.decode(tag) else {
            return false;
        };
        if tag.len() != MAC_BYTES {
            return false;
        }
        let Some((signed, _)) = value.rsplit_once('.') else {
            return false;
        };
        let expected = self.mac(signed).finalize().into_bytes();
        if !bool::from(expected.as_slice().ct_eq(&tag)) {
            return false;
        }
        expires
            .parse::<i64>()
            .is_ok_and(|expires| expires > now.unix_timestamp())
    }
}

#[cfg(test)]
mod tests {
    use time::Duration;

    use super::*;

    fn key(byte: u8) -> IssuerStateKey {
        IssuerStateKey::new(vec![byte; 32]).unwrap()
    }

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }

    fn ids() -> Vec<String> {
        vec!["pid".to_owned(), "mdl".to_owned()]
    }

    #[test]
    fn an_issued_value_verifies_until_it_expires() {
        let key = key(1);
        let value = key.issue(&ids(), now() + Duration::hours(1)).unwrap();
        assert!(value.starts_with("v1."));
        assert!(value.len() <= MAX_BYTES);
        assert!(key.verify(&value, now()));
        assert!(key.verify(&value, now() + Duration::minutes(59)));
        assert!(!key.verify(&value, now() + Duration::hours(1)));
        assert!(!key.verify(&value, now() + Duration::hours(2)));
    }

    #[test]
    fn a_value_made_for_the_past_does_not_verify() {
        let key = key(1);
        let value = key.issue(&ids(), now() - Duration::seconds(1)).unwrap();
        assert!(!key.verify(&value, now()));
    }

    #[test]
    fn another_secret_does_not_verify() {
        let value = key(1).issue(&ids(), now() + Duration::hours(1)).unwrap();
        assert!(!key(2).verify(&value, now()));
    }

    #[test]
    fn changing_any_one_byte_does_not_verify() {
        let key = key(1);
        let value = key.issue(&ids(), now() + Duration::hours(1)).unwrap();
        for i in 0..value.len() {
            let mut bytes = value.clone().into_bytes();
            bytes[i] = if bytes[i] == b'A' { b'B' } else { b'A' };
            let changed = String::from_utf8(bytes).unwrap();
            assert!(!key.verify(&changed, now()), "byte {i}: {changed}");
        }
    }

    #[test]
    fn malformed_values_do_not_verify() {
        let key = key(1);
        let value = key.issue(&ids(), now() + Duration::hours(1)).unwrap();
        for bad in [
            "",
            "v1",
            "v1....",
            "v2.1.a.b.c",
            &value.replacen("v1", "v2", 1),
            &format!("{value}.x"),
            &value[..value.len() - 1],
            &"a".repeat(MAX_BYTES + 1),
        ] {
            assert!(!key.verify(bad, now()), "{bad}");
        }
    }

    #[test]
    fn two_values_for_the_same_input_differ() {
        let key = key(1);
        let expires = now() + Duration::hours(1);
        assert_ne!(
            key.issue(&ids(), expires).unwrap(),
            key.issue(&ids(), expires).unwrap()
        );
    }

    #[test]
    fn too_long_or_empty_ids_and_short_secrets_are_errors() {
        let key = key(1);
        let many: Vec<String> = (0..40).map(|i| format!("configuration-{i:04}")).collect();
        assert!(matches!(
            key.issue(&many, now()),
            Err(IssuerStateError::TooLong)
        ));
        assert!(matches!(
            key.issue(&[], now()),
            Err(IssuerStateError::InvalidIds)
        ));
        assert!(matches!(
            key.issue(&["a,b".to_owned()], now()),
            Err(IssuerStateError::InvalidIds)
        ));
        assert!(matches!(
            IssuerStateKey::new(vec![0; 31]),
            Err(IssuerStateError::SecretTooShort)
        ));
    }

    #[test]
    fn debug_hides_the_secret() {
        assert_eq!(format!("{:?}", key(7)), "IssuerStateKey(<redacted>)");
    }
}
