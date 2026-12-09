//! Settings of [`WalletAttestationAuth`](super::WalletAttestationAuth).

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use komainu_jose::x509::TrustAnchors;

use super::AttestationChallengeConfig;

/// A [`WalletAttestationConfig`] that cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum WalletAttestationConfigError {
    #[error("no client is trusted")]
    NoTrustedClient,
    #[error("pop_iat_window must be 1 to 600 seconds")]
    PopIatWindow,
    #[error("max_attestation_age must be positive")]
    MaxAttestationAge,
    #[error("status max_cache must be 1 to 3600 seconds")]
    StatusMaxCache,
}

/// Settings of Attestation-Based Client Authentication.
#[derive(Clone)]
pub struct WalletAttestationConfig {
    pub(crate) trusted: BTreeMap<String, TrustAnchors>,
    pub(crate) pop_iat_window: Duration,
    pub(crate) max_attestation_age: Option<Duration>,
    pub(crate) combined_mode: bool,
    pub(crate) advertise_pop_methods: bool,
    pub(crate) challenges: Option<AttestationChallengeConfig>,
    pub(crate) status_max_cache: Option<Duration>,
}

impl Default for WalletAttestationConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl WalletAttestationConfig {
    /// No trusted client, a PoP `iat` window of 60 seconds, no limit on the age of an
    /// attestation, combined mode on, no challenge.
    pub fn new() -> Self {
        Self {
            trusted: BTreeMap::new(),
            pop_iat_window: Duration::from_secs(60),
            max_attestation_age: None,
            combined_mode: true,
            advertise_pop_methods: false,
            challenges: None,
            status_max_cache: None,
        }
    }

    /// Trusts the attestations of `client_id` that chain to `anchors`. Calling it again for
    /// the same client replaces the anchors.
    #[must_use]
    pub fn trust(mut self, client_id: impl Into<String>, anchors: TrustAnchors) -> Self {
        self.trusted.insert(client_id.into(), anchors);
        self
    }

    /// How far the `iat` of a PoP may be from now, either way. 1 to 600 seconds, else
    /// `WalletAttestationAuth::new` fails. Default 60 seconds.
    #[must_use]
    pub fn pop_iat_window(mut self, window: Duration) -> Self {
        self.pop_iat_window = window;
        self
    }

    /// An attestation issued longer ago than this is answered with `use_fresh_attestation`.
    /// Must be positive, else `WalletAttestationAuth::new` fails. Default: no limit.
    #[must_use]
    pub fn max_attestation_age(mut self, max_age: Duration) -> Self {
        self.max_attestation_age = Some(max_age);
        self
    }

    /// `false` turns off combined mode: clients registered with `attest_jwt_client_auth_dpop`
    /// must then use the PoP JWT, and the metadata no longer lists `dpop_combined`. Default
    /// `true`.
    #[must_use]
    pub fn combined_mode(mut self, enabled: bool) -> Self {
        self.combined_mode = enabled;
        self
    }

    /// Whether to publish `client_attestation_pop_methods_supported`. draft-12 reads its
    /// presence as "an attestation is required", which is wrong for a server that also has
    /// other clients, so the default is `false`.
    #[must_use]
    pub fn advertise_pop_methods(mut self, advertise: bool) -> Self {
        self.advertise_pop_methods = advertise;
        self
    }

    /// Turns on attestation challenges (`challenge_endpoint`).
    #[must_use]
    pub fn challenges(mut self, config: AttestationChallengeConfig) -> Self {
        self.challenges = Some(config);
        self
    }

    /// Checks the `status` claim, reusing a fetched Status List for at most `max_cache`
    /// (1 to 3600 seconds, else `WalletAttestationAuth::new` fails). Needs
    /// `WalletAttestationAuth::with_status_check`. Without it, an attestation with `status`
    /// is rejected (fail closed).
    ///
    /// `max_cache` is used when the facade's builder makes the default check
    /// (`StatusListAttestationCheck`). With a check of your own, passed to
    /// `WalletAttestationAuth::with_status_check` or `KomainuBuilder::attestation_status_check`,
    /// it only turns status checking on.
    #[must_use]
    pub fn status_checking(mut self, max_cache: Duration) -> Self {
        self.status_max_cache = Some(max_cache);
        self
    }

    /// How long a Status List may be cached; `None` when status checking is off.
    pub fn status_max_cache(&self) -> Option<Duration> {
        self.status_max_cache
    }

    pub(crate) fn validate(&self) -> Result<(), WalletAttestationConfigError> {
        if self.trusted.is_empty() {
            return Err(WalletAttestationConfigError::NoTrustedClient);
        }
        if !(Duration::from_secs(1)..=Duration::from_secs(600)).contains(&self.pop_iat_window) {
            return Err(WalletAttestationConfigError::PopIatWindow);
        }
        if self.max_attestation_age == Some(Duration::ZERO) {
            return Err(WalletAttestationConfigError::MaxAttestationAge);
        }
        if let Some(max_cache) = self.status_max_cache
            && !(Duration::from_secs(1)..=Duration::from_secs(3600)).contains(&max_cache)
        {
            return Err(WalletAttestationConfigError::StatusMaxCache);
        }
        Ok(())
    }
}

/// Prints the client ids and the settings, not the trust anchors.
impl fmt::Debug for WalletAttestationConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalletAttestationConfig")
            .field("trusted_clients", &self.trusted.keys().collect::<Vec<_>>())
            .field("pop_iat_window", &self.pop_iat_window)
            .field("max_attestation_age", &self.max_attestation_age)
            .field("combined_mode", &self.combined_mode)
            .field("advertise_pop_methods", &self.advertise_pop_methods)
            .field("challenges", &self.challenges)
            .field("status_max_cache", &self.status_max_cache)
            .finish()
    }
}
