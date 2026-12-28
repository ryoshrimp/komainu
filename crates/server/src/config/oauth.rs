//! `[oauth]`, `[device_authorization]`, `[signing]`, `[credential_keys]`, `[dpop]` and `[wallet_attestation]`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use komainu::AesGcmKeySealer;
use komainu::adapter_std::OsSecureRandom;
use komainu::application::{
    AttestationChallengeConfig, ChallengeSecret, DpopNonceSecret, DpopPolicy,
    WalletAttestationConfig,
};
use komainu::domain::{
    AccessTokenFormat, AuthorizationDetailType, GrantType, Secret, SigningAlgorithm,
    TokenEndpointAuthMethod,
};
use komainu::jose::x509::TrustAnchors;
use komainu::{CredentialKeyConfig, CredentialKeyUsage};
use serde::Deserialize;

use super::{ConfigError, invalid};

#[derive(Debug, Deserialize)]
pub struct OauthConfig {
    pub authorization_code_ttl_secs: u64,
    pub access_token_ttl_secs: u64,
    pub refresh_token_ttl_secs: u64,
    /// Upper bound on a refresh token's life from the grant's creation. Omitted: no bound.
    #[serde(default)]
    pub refresh_token_max_lifetime_secs: Option<u64>,
    pub authorization_request_ttl_secs: u64,
    /// Lifetime of a `request_uri` issued by `/par`. 1 to 600.
    pub pushed_authorization_request_ttl_secs: u64,
    /// Require every client to use `/par`.
    pub require_pushed_authorization_requests: bool,
    /// Require every client to push a signed request object (RFC 9101 §10.5).
    pub require_signed_request_object: bool,
    pub require_state: bool,
    pub disabled_grant_types: Vec<String>,
    pub disabled_auth_methods: Vec<String>,
    /// PEM file of the CAs of `tls_client_auth` client certificates. Empty: not set.
    pub tls_client_auth_trust_anchors: String,
}

/// `[device_authorization]`: the Device Authorization Grant (RFC 8628).
#[derive(Debug, Deserialize)]
pub struct DeviceAuthorizationSection {
    pub enabled: bool,
    /// Lifetime of the `device_code` and the `user_code`. 60 to 1800.
    pub ttl_secs: u64,
    /// Also return `verification_uri_complete`, a link that carries the code.
    pub verification_uri_complete: bool,
}

/// Checked while the flow is off too, so that turning it on cannot fail on an old value.
pub(super) fn validate_device_authorization(
    section: &DeviceAuthorizationSection,
) -> Result<(), ConfigError> {
    if !(60..=1800).contains(&section.ttl_secs) {
        return Err(invalid(
            "device_authorization.ttl_secs must be between 60 and 1800",
        ));
    }
    Ok(())
}

/// The trust anchors of `tls_client_auth`. `None` when `oauth.tls_client_auth_trust_anchors` is empty.
///
/// # Errors
///
/// A [`ConfigError`] naming the item when the file cannot be read or is not PEM.
pub fn tls_client_auth_trust_anchors(
    oauth: &OauthConfig,
) -> Result<Option<TrustAnchors>, ConfigError> {
    let path = oauth.tls_client_auth_trust_anchors.trim();
    if path.is_empty() {
        return Ok(None);
    }
    let name = "oauth.tls_client_auth_trust_anchors";
    let pem = std::fs::read_to_string(path).map_err(|e| invalid(format!("{name}: {e}")))?;
    TrustAnchors::from_pem(&pem)
        .map(Some)
        .map_err(|e| invalid(format!("{name}: {e}")))
}

/// `[signing]`. An empty `encryption_key` leaves signing disabled.
#[derive(Debug, Deserialize)]
pub struct SigningSection {
    pub encryption_key: Secret<String>,
    pub algorithms: Vec<String>,
    pub active_days: u64,
    pub prepublish_days: u64,
    pub retire_overlap_days: u64,
    pub rotation_interval_secs: u64,
}

impl SigningSection {
    /// Whether signing is turned on.
    pub fn enabled(&self) -> bool {
        !self.encryption_key.expose_secret_ref().trim().is_empty()
    }
}

/// `[credential_keys]`: paths of PEM files with the trust anchors of the issuer keys. The keys
/// are sealed with `signing.encryption_key`.
#[derive(Debug, Deserialize)]
pub struct CredentialKeysSection {
    /// IACA certificates for `mdoc` keys. Empty: not set.
    pub mdoc_trust_anchors: String,
    /// CA certificates for `sd-jwt-vc` keys. Empty: not set.
    pub sd_jwt_vc_trust_anchors: String,
    /// CA certificates for `status-list` keys. Empty: not set.
    pub status_list_trust_anchors: String,
}

impl CredentialKeysSection {
    /// Reads the trust anchor files into a [`CredentialKeyConfig`].
    ///
    /// # Errors
    ///
    /// A [`ConfigError`] naming the item when a file cannot be read or is not PEM.
    pub fn load(&self) -> Result<CredentialKeyConfig, ConfigError> {
        let mut config = CredentialKeyConfig::default();
        for (name, path, usage) in [
            (
                "credential_keys.mdoc_trust_anchors",
                &self.mdoc_trust_anchors,
                CredentialKeyUsage::Mdoc,
            ),
            (
                "credential_keys.sd_jwt_vc_trust_anchors",
                &self.sd_jwt_vc_trust_anchors,
                CredentialKeyUsage::SdJwtVc,
            ),
            (
                "credential_keys.status_list_trust_anchors",
                &self.status_list_trust_anchors,
                CredentialKeyUsage::StatusList,
            ),
        ] {
            if path.trim().is_empty() {
                continue;
            }
            let pem = std::fs::read_to_string(path.trim())
                .map_err(|e| invalid(format!("{name}: {e}")))?;
            let anchors =
                TrustAnchors::from_pem(&pem).map_err(|e| invalid(format!("{name}: {e}")))?;
            config = config.trust_anchors(usage, anchors);
        }
        Ok(config)
    }
}

/// `[dpop]` (RFC 9449). An empty `nonce_secret` turns server-provided nonces off.
#[derive(Debug, Deserialize)]
pub struct DpopSection {
    pub iat_leeway_secs: u64,
    pub nonce_secret: Secret<String>,
    pub nonce_lifetime_secs: u64,
}

impl DpopSection {
    /// Whether server-provided nonces are turned on.
    pub fn nonce_enabled(&self) -> bool {
        !self.nonce_secret.expose_secret_ref().trim().is_empty()
    }
}

/// `[wallet_attestation]` (Attestation-Based Client Authentication). Off unless `clients` has
/// entries. The defaults differ from the library's in one place: `status_check` is on.
#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct WalletAttestationSection {
    pub pop_iat_window_secs: u64,
    /// 0: only `exp` limits the attestation.
    pub max_attestation_age_secs: u64,
    pub combined_mode: bool,
    pub advertise_pop_methods: bool,
    pub status_check: bool,
    pub status_max_cache_secs: u64,
    /// Standard base64, 32 bytes or more. Empty: no challenge endpoint.
    pub challenge_secret: Secret<String>,
    pub challenge_lifetime_secs: u64,
    pub challenge_required: bool,
    /// `client_id` to the path of a PEM file of trust anchors.
    pub clients: BTreeMap<String, PathBuf>,
}

impl Default for WalletAttestationSection {
    fn default() -> Self {
        Self {
            pop_iat_window_secs: 60,
            max_attestation_age_secs: 0,
            combined_mode: true,
            advertise_pop_methods: false,
            status_check: true,
            status_max_cache_secs: 300,
            challenge_secret: Secret::new(String::new()),
            challenge_lifetime_secs: 300,
            challenge_required: false,
            clients: BTreeMap::new(),
        }
    }
}

/// Parses `{section}.access_token_format` and `{section}.access_token_signing_alg`.
pub(in crate::config) fn access_token_parts(
    section: &str,
    format: &str,
    alg: &str,
) -> Result<(AccessTokenFormat, SigningAlgorithm), ConfigError> {
    let format = format.parse().map_err(|_| {
        invalid(format!(
            "{section}.access_token_format: unknown format: {format}"
        ))
    })?;
    let alg = alg.parse().map_err(|_| {
        invalid(format!(
            "{section}.access_token_signing_alg: unknown algorithm: {alg}"
        ))
    })?;
    Ok((format, alg))
}

/// Parses an optional list of `authorization_details` types. `key` is the setting's name.
pub(super) fn detail_types(
    key: &str,
    values: Option<&[String]>,
) -> Result<Option<Vec<AuthorizationDetailType>>, ConfigError> {
    values
        .map(|values| {
            values
                .iter()
                .map(|value| {
                    AuthorizationDetailType::try_new(value.clone())
                        .map_err(|e| invalid(format!("{key}: {e}")))
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()
}

pub(super) fn validate_extension_points(oauth: &OauthConfig) -> Result<(), ConfigError> {
    for value in &oauth.disabled_grant_types {
        match value.parse::<GrantType>() {
            Ok(GrantType::AuthorizationCode) => {
                return Err(invalid(
                    "oauth.disabled_grant_types: authorization_code cannot be disabled",
                ));
            }
            // Extension names are not registered at config time; they stay unknown here.
            Ok(GrantType::Extension(_)) | Err(_) => {
                return Err(invalid(format!(
                    "oauth.disabled_grant_types: unknown grant type: {value}"
                )));
            }
            Ok(_) => {}
        }
    }
    for value in &oauth.disabled_auth_methods {
        if matches!(
            value.parse::<TokenEndpointAuthMethod>(),
            Ok(TokenEndpointAuthMethod::Extension(_)) | Err(_)
        ) {
            return Err(invalid(format!(
                "oauth.disabled_auth_methods: unknown authentication method: {value}"
            )));
        }
    }
    Ok(())
}

/// Largest `oauth.pushed_authorization_request_ttl_secs` (RFC 9126 keeps a `request_uri` short-lived).
const MAX_PUSHED_AUTHORIZATION_REQUEST_TTL_SECS: u64 = 600;
/// Largest value of a `*_days` duration setting: 100 years, as `ApplicationConfig::MAX_DURATION`.
pub(in crate::config) const MAX_DURATION_DAYS: u64 = 36_500;
/// Largest value of a `*_secs` duration setting: 100 years, as `ApplicationConfig::MAX_DURATION`.
pub(in crate::config) const MAX_DURATION_SECS: u64 = MAX_DURATION_DAYS * 86_400; // 3_153_600_000

/// Builds the `DpopPolicy` of `[dpop]`. Never puts `dpop.nonce_secret` into a message.
pub fn dpop_policy(dpop: &DpopSection) -> Result<DpopPolicy, ConfigError> {
    let policy = DpopPolicy::new()
        .with_iat_leeway(std::time::Duration::from_secs(dpop.iat_leeway_secs))
        .map_err(|_| invalid("dpop.iat_leeway_secs must be between 1 and 600"))?;
    if !(10..=3600).contains(&dpop.nonce_lifetime_secs) {
        return Err(invalid(
            "dpop.nonce_lifetime_secs must be between 10 and 3600",
        ));
    }
    if !dpop.nonce_enabled() {
        return Ok(policy);
    }
    let bytes = Secret::new(
        STANDARD
            .decode(dpop.nonce_secret.expose_secret_ref().trim())
            .map_err(|_| {
                invalid(
                    "dpop.nonce_secret must be in standard base64 (see `komainu key generate-encryption-key`)",
                )
            })?,
    );
    let secret = DpopNonceSecret::new(bytes.expose_secret_ref().clone())
        .map_err(|_| invalid("dpop.nonce_secret must be at least 32 bytes"))?;
    policy
        .with_nonce(
            secret,
            std::time::Duration::from_secs(dpop.nonce_lifetime_secs),
        )
        .map_err(|_| invalid("dpop.nonce_lifetime_secs must be between 10 and 3600"))
}

/// Builds the `WalletAttestationConfig` of `[wallet_attestation]`, reading the trust anchor
/// files. `None` when `clients` is empty. Never puts `challenge_secret` into a message.
pub fn wallet_attestation_config(
    section: &WalletAttestationSection,
    dpop: &DpopSection,
) -> Result<Option<WalletAttestationConfig>, ConfigError> {
    use std::time::Duration;
    let range = |name: &str, value: u64, min: u64, max: u64| {
        if (min..=max).contains(&value) {
            Ok(Duration::from_secs(value))
        } else {
            Err(invalid(format!(
                "wallet_attestation.{name} must be between {min} and {max}"
            )))
        }
    };
    let mut config = WalletAttestationConfig::new()
        .pop_iat_window(range(
            "pop_iat_window_secs",
            section.pop_iat_window_secs,
            1,
            600,
        )?)
        .combined_mode(section.combined_mode)
        .advertise_pop_methods(section.advertise_pop_methods);
    if section.max_attestation_age_secs > 0 {
        config = config.max_attestation_age(Duration::from_secs(section.max_attestation_age_secs));
    }
    if section.status_check {
        config = config.status_checking(range(
            "status_max_cache_secs",
            section.status_max_cache_secs,
            1,
            3600,
        )?);
    }
    let lifetime = range(
        "challenge_lifetime_secs",
        section.challenge_lifetime_secs,
        10,
        3600,
    )?;
    let secret = section.challenge_secret.expose_secret_ref().trim();
    if secret.is_empty() {
        if section.challenge_required {
            return Err(invalid(
                "wallet_attestation.challenge_required needs wallet_attestation.challenge_secret",
            ));
        }
    } else {
        let bytes = STANDARD.decode(secret).map_err(|_| {
            invalid(
                "wallet_attestation.challenge_secret must be in standard base64 (see `komainu key generate-encryption-key`)",
            )
        })?;
        let secret = ChallengeSecret::new(bytes).map_err(|_| {
            invalid("wallet_attestation.challenge_secret must be at least 32 bytes")
        })?;
        let challenges = AttestationChallengeConfig::new(secret, lifetime)
            .map_err(|_| invalid("wallet_attestation.challenge_lifetime_secs is out of range"))?
            .required(section.challenge_required);
        config = config.challenges(challenges);
    }
    if section.clients.is_empty() {
        return Ok(None);
    }
    if section.challenge_required && section.combined_mode && !dpop.nonce_enabled() {
        return Err(invalid(
            "wallet_attestation.challenge_required with combined_mode needs dpop.nonce_secret \
             (or set combined_mode = false)",
        ));
    }
    for (client_id, path) in &section.clients {
        komainu::domain::ClientId::try_new(client_id.clone()).map_err(|e| {
            invalid(format!(
                "wallet_attestation.clients \"{client_id}\": not a valid client_id ({e})"
            ))
        })?;
        let pem = std::fs::read_to_string(path).map_err(|e| {
            invalid(format!(
                "wallet_attestation.clients \"{client_id}\": {}: {e}",
                path.display()
            ))
        })?;
        let anchors = TrustAnchors::from_pem(&pem).map_err(|e| {
            invalid(format!(
                "wallet_attestation.clients \"{client_id}\": {}: {e}",
                path.display()
            ))
        })?;
        config = config.trust(client_id.clone(), anchors);
    }
    Ok(Some(config))
}

/// Checks the lifetimes of `[oauth]` that have no counterpart in other sections.
pub(super) fn validate_lifetimes(oauth: &OauthConfig) -> Result<(), ConfigError> {
    if let Some(0) = oauth.refresh_token_max_lifetime_secs {
        return Err(invalid(
            "oauth.refresh_token_max_lifetime_secs must be 1 or greater",
        ));
    }

    if oauth.pushed_authorization_request_ttl_secs > MAX_PUSHED_AUTHORIZATION_REQUEST_TTL_SECS {
        return Err(invalid(format!(
            "oauth.pushed_authorization_request_ttl_secs must be \
             {MAX_PUSHED_AUTHORIZATION_REQUEST_TTL_SECS} or less"
        )));
    }
    Ok(())
}

/// Never puts `signing.encryption_key` into a message.
pub(super) fn validate_signing(signing: &SigningSection) -> Result<(), ConfigError> {
    if signing.enabled()
        && AesGcmKeySealer::from_base64(&signing.encryption_key, Arc::new(OsSecureRandom)).is_err()
    {
        return Err(invalid(
            "signing.encryption_key must be 32 bytes in standard base64 (see `komainu key generate-encryption-key`)",
        ));
    }
    for value in &signing.algorithms {
        if value.parse::<SigningAlgorithm>().is_err() {
            return Err(invalid(format!(
                "signing.algorithms: unknown algorithm: {value}"
            )));
        }
    }
    for (name, value) in [
        ("signing.active_days", signing.active_days),
        ("signing.prepublish_days", signing.prepublish_days),
    ] {
        if value == 0 {
            return Err(invalid(format!("{name} must be 1 or greater")));
        }
    }
    for (name, value) in [
        ("signing.active_days", signing.active_days),
        ("signing.prepublish_days", signing.prepublish_days),
        ("signing.retire_overlap_days", signing.retire_overlap_days),
    ] {
        if value > MAX_DURATION_DAYS {
            return Err(invalid(format!(
                "{name} must be {MAX_DURATION_DAYS} or less"
            )));
        }
    }
    if signing.prepublish_days >= signing.active_days {
        return Err(invalid(
            "signing.prepublish_days must be less than signing.active_days",
        ));
    }
    let prepublish_secs = signing.prepublish_days.saturating_mul(86_400);
    if signing.rotation_interval_secs < 60 || signing.rotation_interval_secs >= prepublish_secs {
        return Err(invalid(
            "signing.rotation_interval_secs must be 60 or greater and less than signing.prepublish_days in seconds",
        ));
    }
    Ok(())
}
