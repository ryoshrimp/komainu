//! The stateless attestation challenge (draft-ietf-oauth-attestation-based-client-auth-12 §6).

use std::sync::Arc;
use std::time::Duration;

use komainu_domain::Secret;

use crate::hmac_token;
use crate::port::Clock;

const CONTEXT: &[u8] = b"komainu-attestation-challenge\0";

/// A secret of at least 32 bytes that signs attestation challenges. `Debug` does not print
/// the value.
pub struct ChallengeSecret(Secret<Vec<u8>>);

impl ChallengeSecret {
    /// Wraps `bytes`.
    ///
    /// # Errors
    ///
    /// [`InvalidChallengeSecret`] if `bytes` is shorter than 32 bytes.
    pub fn new(bytes: Vec<u8>) -> Result<Self, InvalidChallengeSecret> {
        if bytes.len() < 32 {
            return Err(InvalidChallengeSecret);
        }
        Ok(Self(Secret::new(bytes)))
    }

    fn expose<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        f(self.0.expose_secret_ref())
    }
}

impl std::fmt::Debug for ChallengeSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChallengeSecret(..)")
    }
}

impl Clone for ChallengeSecret {
    fn clone(&self) -> Self {
        Self(self.0.clone_secret())
    }
}

/// The challenge secret is shorter than 32 bytes.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("challenge secret must be at least 32 bytes")]
pub struct InvalidChallengeSecret;

/// An invalid [`AttestationChallengeConfig`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChallengeConfigError {
    /// The lifetime is outside 10 to 3600 seconds.
    #[error("challenge lifetime must be 10 to 3600 seconds")]
    LifetimeOutOfRange,
}

/// Settings of the attestation challenge.
#[derive(Debug, Clone)]
pub struct AttestationChallengeConfig {
    secret: ChallengeSecret,
    lifetime: Duration,
    required: bool,
}

impl AttestationChallengeConfig {
    /// Creates the settings. A challenge is optional unless [`Self::required`] says otherwise.
    ///
    /// # Errors
    ///
    /// [`ChallengeConfigError::LifetimeOutOfRange`] unless `lifetime` is 10 to 3600 seconds.
    pub fn new(secret: ChallengeSecret, lifetime: Duration) -> Result<Self, ChallengeConfigError> {
        if !(Duration::from_secs(10)..=Duration::from_secs(3600)).contains(&lifetime) {
            return Err(ChallengeConfigError::LifetimeOutOfRange);
        }
        Ok(Self {
            secret,
            lifetime,
            required: false,
        })
    }

    /// `true`: every PoP must carry a valid challenge. Default `false`.
    #[must_use]
    pub fn required(mut self, required: bool) -> Self {
        self.required = required;
        self
    }

    /// How long a challenge stays valid.
    pub fn lifetime(&self) -> Duration {
        self.lifetime
    }

    /// Whether every PoP must carry a valid challenge.
    pub fn is_required(&self) -> bool {
        self.required
    }
}

/// Issues and checks challenges. Cheap to clone.
#[derive(Clone)]
pub struct AttestationChallenges {
    config: Arc<AttestationChallengeConfig>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for AttestationChallenges {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttestationChallenges")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl AttestationChallenges {
    /// Creates the issuer and checker.
    pub fn new(config: AttestationChallengeConfig, clock: Arc<dyn Clock>) -> Self {
        Self {
            config: Arc::new(config),
            clock,
        }
    }

    /// A new challenge valid for the configured lifetime.
    pub fn issue(&self) -> String {
        self.config
            .secret
            .expose(|secret| hmac_token::issue(secret, CONTEXT, self.clock.now()))
    }

    /// `true` when `value` was issued by this secret within `[now - lifetime, now + 5s]`.
    pub fn verify(&self, value: &str) -> bool {
        self.config.secret.expose(|secret| {
            hmac_token::verify(
                secret,
                CONTEXT,
                value,
                self.clock.now(),
                self.config.lifetime,
            )
        })
    }

    /// Whether every PoP must carry a valid challenge.
    pub fn is_required(&self) -> bool {
        self.config.required
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use time::OffsetDateTime;

    use super::*;
    use crate::config::{DpopNonceSecret, DpopPolicy};

    struct TestClock(Mutex<i64>);

    impl Clock for TestClock {
        fn now(&self) -> OffsetDateTime {
            OffsetDateTime::from_unix_timestamp(*self.0.lock().unwrap()).unwrap()
        }
    }

    fn challenges(byte: u8, clock: Arc<TestClock>) -> AttestationChallenges {
        let secret = ChallengeSecret::new(vec![byte; 32]).unwrap();
        let config = AttestationChallengeConfig::new(secret, Duration::from_secs(300)).unwrap();
        AttestationChallenges::new(config, clock)
    }

    fn clock(secs: i64) -> Arc<TestClock> {
        Arc::new(TestClock(Mutex::new(secs)))
    }

    #[test]
    fn issued_value_verifies_for_the_lifetime_only() {
        let c = clock(1_000_000);
        let ch = challenges(1, c.clone());
        let v = ch.issue();
        assert!(ch.verify(&v));
        *c.0.lock().unwrap() = 1_000_300;
        assert!(ch.verify(&v));
        *c.0.lock().unwrap() = 1_000_301;
        assert!(!ch.verify(&v));
    }

    #[test]
    fn value_from_the_future_is_rejected_beyond_five_seconds() {
        let c = clock(1_000_005);
        let ch = challenges(1, c.clone());
        let v = ch.issue();
        *c.0.lock().unwrap() = 1_000_000;
        assert!(ch.verify(&v));
        *c.0.lock().unwrap() = 999_999;
        assert!(!ch.verify(&v));
    }

    #[test]
    fn altered_value_is_rejected() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let ch = challenges(1, clock(1_000_000));
        let v = ch.issue();
        let raw = URL_SAFE_NO_PAD.decode(&v).unwrap();
        for i in 0..raw.len() {
            let mut bad = raw.clone();
            bad[i] ^= 1;
            assert!(!ch.verify(&URL_SAFE_NO_PAD.encode(&bad)), "byte {i}");
        }
        for bad in ["", "!!!", "AAAA", &v[..v.len() - 2]] {
            assert!(!ch.verify(bad));
        }
    }

    #[test]
    fn value_of_another_secret_is_rejected() {
        let c = clock(1_000_000);
        let v = challenges(1, c.clone()).issue();
        assert!(!challenges(2, c).verify(&v));
    }

    #[test]
    fn dpop_nonce_is_not_a_challenge_and_vice_versa() {
        let c = clock(1_000_000);
        let ch = challenges(1, c.clone());
        let policy = DpopPolicy::new()
            .with_nonce(
                DpopNonceSecret::new(vec![1; 32]).unwrap(),
                Duration::from_secs(300),
            )
            .unwrap();
        let cfg = policy.nonce().unwrap();
        let now = c.now();
        let nonce = crate::dpop::issue_nonce(cfg, now);
        assert!(!ch.verify(&nonce));
        assert!(!crate::dpop::verify_nonce(cfg, &ch.issue(), now));
    }

    #[test]
    fn config_rules_and_debug() {
        assert!(ChallengeSecret::new(vec![0; 31]).is_err());
        let secret = ChallengeSecret::new(vec![0x41; 32]).unwrap();
        for lifetime in [9, 3601] {
            assert_eq!(
                AttestationChallengeConfig::new(secret.clone(), Duration::from_secs(lifetime))
                    .unwrap_err(),
                ChallengeConfigError::LifetimeOutOfRange
            );
        }
        let config = AttestationChallengeConfig::new(secret.clone(), Duration::from_secs(10))
            .unwrap()
            .required(true);
        assert!(config.is_required());
        assert_eq!(config.lifetime(), Duration::from_secs(10));
        let shown = format!("{secret:?} {config:?}");
        assert!(shown.contains("ChallengeSecret(..)"));
        assert!(!shown.contains("65") && !shown.contains("AAAA") && !shown.contains("0x41"));
    }
}
