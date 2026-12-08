//! Configuration: defaults, TOML file, `KOMAINU_` environment variables, and validation.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::SocketAddr;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use figment::Figment;
use figment::providers::{Env, Format, Toml};
use komainu::AesGcmKeySealer;
use komainu::adapter_std::OsSecureRandom;
use komainu::application::{
    AttestationChallengeConfig, ChallengeSecret, DpopNonceSecret, DpopPolicy, HostPattern,
    RegistrationMode, WalletAttestationConfig,
};
use komainu::domain::{
    AccessTokenFormat, AuthorizationDetailType, GrantType, ResourceUri, ScopeToken, Secret,
    SigningAlgorithm, TokenEndpointAuthMethod,
};
use komainu::http::{
    ContentSecurityPolicy, HttpConfig, HttpConfigError, MetadataConfig, MetadataConfigError, Url,
};
use komainu::jose::x509::TrustAnchors;
use komainu::{CredentialKeyConfig, CredentialKeyUsage};
use serde::Deserialize;

mod credential_issuer;

pub use credential_issuer::{
    ClaimSection, ConfigurationSection, CredentialIssuerSection, CredentialIssuerSettings,
    EncryptionSection, KeyAttestations, StatusListSection, StatusListSettings,
    credential_issuer_settings,
};

/// Defaults of every item that has one. `server.public_base_url` and `database.url` have
/// none and must come from the file or the environment.
const DEFAULTS: &str = r#"
[server]
listen = "0.0.0.0:8080"
allow_insecure_http = false
shutdown_timeout_secs = 30

[ops]
listen = "127.0.0.1:9090"

[database]
max_connections = 10
acquire_timeout_secs = 5

[session]
cookie_secure = true
ttl_secs = 28800

[oauth]
authorization_code_ttl_secs = 60
access_token_ttl_secs = 3600
refresh_token_ttl_secs = 2592000
authorization_request_ttl_secs = 600
pushed_authorization_request_ttl_secs = 60
require_pushed_authorization_requests = false
require_state = false
disabled_grant_types = []
disabled_auth_methods = []

[signing]
# Empty disables signing. Generate with `komainu key generate-encryption-key`.
encryption_key = ""
algorithms = ["ES256"]
active_days = 90
prepublish_days = 7
retire_overlap_days = 7
rotation_interval_secs = 3600

[credential_keys]
# PEM files of the trust anchors an attached certificate chain must end in. Empty: not set.
mdoc_trust_anchors = ""
sd_jwt_vc_trust_anchors = ""
status_list_trust_anchors = ""

[dpop]
# Empty disables server-provided nonces. Same format as signing.encryption_key (standard base64,
# 32 bytes or more); `komainu key generate-encryption-key` makes one.
nonce_secret = ""
iat_leeway_secs = 60
nonce_lifetime_secs = 300

[clients]
allow_public = false
allow_private_use_redirect_schemes = false

[registration]
mode = "disabled"
access_token_audiences = []
access_token_format = "opaque"
access_token_signing_alg = "ES256"
unused_client_ttl_secs = 86400
require_software_statement = false

[client_metadata_document]
enabled = false
allowed_hosts = []
allowed_scopes = []
access_token_audiences = []
access_token_format = "opaque"
access_token_signing_alg = "ES256"
max_document_bytes = 5120
unused_client_ttl_secs = 86400

[metadata]
ui_locales_supported = []
publish_scopes = true
signed_metadata = false

[cleanup]
enabled = true
interval_secs = 600
grace_secs = 86400
audit_retention_days = 90

[log]
format = "json"
filter = "info"
"#;

/// Name of the file read from the current directory when `--config` is not given.
const DEFAULT_FILE: &str = "komainu.toml";

/// A configuration error. The process exits with code 2.
#[derive(Debug)]
pub struct ConfigError(String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

fn invalid(message: impl Into<String>) -> ConfigError {
    ConfigError(message.into())
}

/// The whole configuration. No `Clone` or `PartialEq`: `database.url` is a `Secret`.
#[derive(Debug, Deserialize)]
pub struct Config {
    pub server: ServerConfig,
    pub ops: OpsConfig,
    pub database: DatabaseConfig,
    pub session: SessionConfig,
    pub oauth: OauthConfig,
    pub signing: SigningSection,
    pub credential_keys: CredentialKeysSection,
    pub dpop: DpopSection,
    #[serde(default)]
    pub wallet_attestation: WalletAttestationSection,
    pub clients: ClientsConfig,
    pub registration: RegistrationConfig,
    pub client_metadata_document: ClientMetadataDocumentConfig,
    pub metadata: MetadataSection,
    #[serde(default)]
    pub scopes: Vec<ScopeConfig>,
    #[serde(default)]
    pub authorization_details_types: Vec<AuthorizationDetailsTypeConfig>,
    /// `[credential_issuer]`: absent, the server is an authorization server only.
    #[serde(default)]
    pub credential_issuer: Option<CredentialIssuerSection>,
    pub cleanup: CleanupConfig,
    pub log: LogConfig,
}

#[derive(Debug, Deserialize)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    pub public_base_url: String,
    pub allow_insecure_http: bool,
    /// Optional `Content-Security-Policy` of the HTML screens; `frame-ancestors` is added.
    #[serde(default)]
    pub content_security_policy: Option<String>,
    pub shutdown_timeout_secs: u64,
}

#[derive(Debug, Deserialize)]
pub struct OpsConfig {
    pub listen: SocketAddr,
}

#[derive(Debug, Deserialize)]
pub struct DatabaseConfig {
    pub url: Secret<String>,
    pub max_connections: u32,
    pub acquire_timeout_secs: u64,
}

#[derive(Debug, Deserialize)]
pub struct SessionConfig {
    pub cookie_secure: bool,
    pub ttl_secs: u64,
}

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
    pub require_state: bool,
    pub disabled_grant_types: Vec<String>,
    pub disabled_auth_methods: Vec<String>,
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

#[derive(Debug, Deserialize)]
pub struct ClientsConfig {
    pub allow_public: bool,
    pub allow_private_use_redirect_schemes: bool,
}

/// Dynamic client registration (`[registration]`).
#[derive(Debug, Deserialize)]
pub struct RegistrationConfig {
    /// `disabled`, `initial_access_token` or `open`.
    pub mode: String,
    /// Scopes a dynamic client may request. Omitted: every defined scope.
    pub allowed_scopes: Option<Vec<String>>,
    /// `authorization_details` types a dynamic client may register. Omitted: every supported
    /// type.
    pub allowed_authorization_details_types: Option<Vec<String>>,
    pub access_token_audiences: Vec<String>,
    /// `opaque` or `jwt`.
    pub access_token_format: String,
    /// `ES256` or `RS256`. Used only when `access_token_format` is `jwt`.
    pub access_token_signing_alg: String,
    /// 0 turns the automatic deletion of unused dynamic clients off.
    pub unused_client_ttl_secs: u64,
    pub require_software_statement: bool,
}

/// Client ID metadata documents (`[client_metadata_document]`).
#[derive(Debug, Deserialize)]
pub struct ClientMetadataDocumentConfig {
    pub enabled: bool,
    /// `app.example.com` (exact) or `*.example.com` (subdomains). Empty: every host.
    pub allowed_hosts: Vec<String>,
    /// Scopes such a client may request. Empty: every defined scope.
    pub allowed_scopes: Vec<String>,
    /// `authorization_details` types such a client may register. Omitted: every supported type.
    pub allowed_authorization_details_types: Option<Vec<String>>,
    pub access_token_audiences: Vec<String>,
    /// `opaque` or `jwt`.
    pub access_token_format: String,
    /// `ES256` or `RS256`. Used only when `access_token_format` is `jwt`.
    pub access_token_signing_alg: String,
    /// Largest document body in bytes, `1..=65536`.
    pub max_document_bytes: usize,
    /// 0 turns the automatic deletion of unused clients off; otherwise 3600 to 3153600000.
    pub unused_client_ttl_secs: u64,
}

/// Optional authorization server metadata members (`[metadata]`).
#[derive(Debug, Deserialize)]
pub struct MetadataSection {
    /// `service_documentation`: an absolute http(s) URL.
    #[serde(default)]
    pub service_documentation: Option<String>,
    #[serde(default)]
    pub op_policy_uri: Option<String>,
    #[serde(default)]
    pub op_tos_uri: Option<String>,
    /// Well-formed language tags, e.g. `["ja", "en-US"]`.
    pub ui_locales_supported: Vec<String>,
    /// `false` omits `scopes_supported`.
    pub publish_scopes: bool,
    /// `true` adds `signed_metadata`; `[signing]` must be enabled.
    pub signed_metadata: bool,
}

#[derive(Debug, Deserialize)]
pub struct ScopeConfig {
    pub name: String,
    pub description: String,
}

/// A `[[authorization_details_types]]` entry.
#[derive(Debug, Deserialize)]
pub struct AuthorizationDetailsTypeConfig {
    /// The `type` value, 1 to 255 bytes.
    #[serde(rename = "type")]
    pub detail_type: String,
    pub description: String,
}

#[derive(Debug, Deserialize)]
pub struct CleanupConfig {
    pub enabled: bool,
    pub interval_secs: u64,
    pub grace_secs: u64,
    pub audit_retention_days: u64,
}

#[derive(Debug, Deserialize)]
pub struct LogConfig {
    pub format: LogFormat,
    pub filter: String,
}

/// Output format of the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    Json,
    Pretty,
}

/// Reads defaults, then the file, then `KOMAINU_*` environment variables.
///
/// With `path` set, the file must exist. Without it, `komainu.toml` in the current directory
/// is read when present. The result is not validated; see [`validate`].
pub fn load(path: Option<&Path>) -> Result<Config, ConfigError> {
    let mut figment = Figment::new().merge(Toml::string(DEFAULTS));
    match path {
        Some(path) => {
            if !path.is_file() {
                return Err(invalid(format!(
                    "config file not found: {}",
                    path.display()
                )));
            }
            figment = figment.merge(Toml::file(path));
        }
        None => figment = figment.merge(Toml::file(DEFAULT_FILE)),
    }
    figment = figment.merge(
        Env::prefixed("KOMAINU_")
            .split("__")
            .ignore(&["scopes", "authorization_details_types"]),
    );
    figment
        .extract()
        .map_err(|e| invalid(format!("invalid configuration: {e}")))
}

/// Checks that `log.filter` is valid `tracing` `EnvFilter` syntax.
pub fn validate_log_filter(log: &LogConfig) -> Result<(), ConfigError> {
    tracing_subscriber::EnvFilter::try_new(&log.filter)
        .map(drop)
        .map_err(|e| invalid(format!("log.filter is not a valid filter: {e}")))
}

/// Checks the rules in server.md and normalizes `server.public_base_url` (no trailing `/`).
/// Returns the first error found.
pub fn validate(config: &mut Config) -> Result<(), ConfigError> {
    let server = &mut config.server;
    let checked = if server.allow_insecure_http {
        HttpConfig::new_insecure(&server.public_base_url)
    } else {
        HttpConfig::new(&server.public_base_url)
    };
    if let Err(error) = checked {
        return Err(match error {
            HttpConfigError::NotAbsolute(e) => invalid(format!(
                "server.public_base_url is not an absolute URL: {e}"
            )),
            HttpConfigError::QueryOrFragment => {
                invalid("server.public_base_url must not have a query or a fragment")
            }
            HttpConfigError::InsecureScheme => invalid(
                "server.public_base_url must use https (set server.allow_insecure_http = true for local development)",
            ),
            HttpConfigError::UnsupportedScheme(other) => invalid(format!(
                "server.public_base_url has an unsupported scheme: {other}"
            )),
            HttpConfigError::MissingHost => invalid("server.public_base_url must have a host"),
            // Unreachable today: `HttpConfigError` is `#[non_exhaustive]`, so the compiler
            // requires a wildcard arm for variants added later.
            other => invalid(format!("server.public_base_url: {other}")),
        });
    }
    let trimmed_len = server.public_base_url.trim_end_matches('/').len();
    server.public_base_url.truncate(trimmed_len);
    if let Some(policy) = &server.content_security_policy
        && let Err(error) = ContentSecurityPolicy::custom(policy)
    {
        return Err(invalid(format!("server.content_security_policy: {error}")));
    }

    let positive = [
        ("server.shutdown_timeout_secs", server.shutdown_timeout_secs),
        (
            "database.max_connections",
            u64::from(config.database.max_connections),
        ),
        (
            "database.acquire_timeout_secs",
            config.database.acquire_timeout_secs,
        ),
        ("session.ttl_secs", config.session.ttl_secs),
        (
            "oauth.authorization_code_ttl_secs",
            config.oauth.authorization_code_ttl_secs,
        ),
        (
            "oauth.access_token_ttl_secs",
            config.oauth.access_token_ttl_secs,
        ),
        (
            "oauth.refresh_token_ttl_secs",
            config.oauth.refresh_token_ttl_secs,
        ),
        (
            "oauth.authorization_request_ttl_secs",
            config.oauth.authorization_request_ttl_secs,
        ),
        (
            "oauth.pushed_authorization_request_ttl_secs",
            config.oauth.pushed_authorization_request_ttl_secs,
        ),
        ("cleanup.interval_secs", config.cleanup.interval_secs),
        ("cleanup.grace_secs", config.cleanup.grace_secs),
        (
            "cleanup.audit_retention_days",
            config.cleanup.audit_retention_days,
        ),
    ];
    for (name, value) in positive {
        if value == 0 {
            return Err(invalid(format!("{name} must be 1 or greater")));
        }
    }

    if let Some(0) = config.oauth.refresh_token_max_lifetime_secs {
        return Err(invalid(
            "oauth.refresh_token_max_lifetime_secs must be 1 or greater",
        ));
    }

    if config.oauth.pushed_authorization_request_ttl_secs
        > MAX_PUSHED_AUTHORIZATION_REQUEST_TTL_SECS
    {
        return Err(invalid(format!(
            "oauth.pushed_authorization_request_ttl_secs must be \
             {MAX_PUSHED_AUTHORIZATION_REQUEST_TTL_SECS} or less"
        )));
    }

    let secs_limited = [
        ("server.shutdown_timeout_secs", server.shutdown_timeout_secs),
        (
            "database.acquire_timeout_secs",
            config.database.acquire_timeout_secs,
        ),
        ("session.ttl_secs", config.session.ttl_secs),
        (
            "oauth.authorization_code_ttl_secs",
            config.oauth.authorization_code_ttl_secs,
        ),
        (
            "oauth.access_token_ttl_secs",
            config.oauth.access_token_ttl_secs,
        ),
        (
            "oauth.refresh_token_ttl_secs",
            config.oauth.refresh_token_ttl_secs,
        ),
        (
            "oauth.refresh_token_max_lifetime_secs",
            config.oauth.refresh_token_max_lifetime_secs.unwrap_or(0),
        ),
        (
            "oauth.authorization_request_ttl_secs",
            config.oauth.authorization_request_ttl_secs,
        ),
        (
            "registration.unused_client_ttl_secs",
            config.registration.unused_client_ttl_secs,
        ),
        ("cleanup.interval_secs", config.cleanup.interval_secs),
        ("cleanup.grace_secs", config.cleanup.grace_secs),
    ];
    for (name, value) in secs_limited {
        if value > MAX_DURATION_SECS {
            return Err(invalid(format!(
                "{name} must be {MAX_DURATION_SECS} or less"
            )));
        }
    }
    if config.cleanup.audit_retention_days > MAX_DURATION_DAYS {
        return Err(invalid(format!(
            "cleanup.audit_retention_days must be {MAX_DURATION_DAYS} or less"
        )));
    }

    let mut seen = BTreeSet::new();
    for scope in &config.scopes {
        ScopeToken::try_new(scope.name.clone()).map_err(|e| invalid(format!("scopes: {e}")))?;
        if !seen.insert(scope.name.as_str()) {
            return Err(invalid(format!("scopes: duplicate name: {}", scope.name)));
        }
        let length = scope.description.chars().count();
        if !(1..=200).contains(&length) {
            return Err(invalid(format!(
                "scopes: description of {} must be 1 to 200 characters",
                scope.name
            )));
        }
    }

    let mut seen_types = BTreeSet::new();
    for definition in &config.authorization_details_types {
        AuthorizationDetailType::try_new(definition.detail_type.clone())
            .map_err(|e| invalid(format!("authorization_details_types: {e}")))?;
        if !seen_types.insert(definition.detail_type.as_str()) {
            return Err(invalid(format!(
                "authorization_details_types: duplicate type: {}",
                definition.detail_type
            )));
        }
        let length = definition.description.chars().count();
        if !(1..=200).contains(&length) {
            return Err(invalid(format!(
                "authorization_details_types: description of {} must be 1 to 200 characters",
                definition.detail_type
            )));
        }
    }

    validate_registration(&config.registration)?;
    client_metadata_document_parts(&config.client_metadata_document)?;

    if config.server.listen == config.ops.listen {
        return Err(invalid("server.listen and ops.listen must differ"));
    }

    validate_extension_points(&config.oauth)?;
    validate_signing(&config.signing)?;
    dpop_policy(&config.dpop)?;
    wallet_attestation_config(&config.wallet_attestation, &config.dpop)?;
    metadata_config(&config.metadata)?;
    credential_issuer_settings(config)?;
    if config.metadata.signed_metadata && !config.signing.enabled() {
        return Err(invalid(
            "metadata.signed_metadata requires signing to be enabled (set signing.encryption_key)",
        ));
    }

    validate_log_filter(&config.log)?;

    if config.server.public_base_url.starts_with("https://") && !config.session.cookie_secure {
        tracing::warn!("session.cookie_secure is false although public_base_url uses https");
    }
    Ok(())
}

fn validate_registration(registration: &RegistrationConfig) -> Result<(), ConfigError> {
    registration_parts(registration).map(|_| ())
}

/// Parses `{section}.access_token_format` and `{section}.access_token_signing_alg`.
fn access_token_parts(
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
fn detail_types(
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

/// The typed values of [`registration_parts`].
pub struct RegistrationParts {
    pub mode: RegistrationMode,
    pub audiences: Vec<ResourceUri>,
    pub scopes: Option<Vec<ScopeToken>>,
    /// `None`: every supported `authorization_details` type.
    pub authorization_details_types: Option<Vec<AuthorizationDetailType>>,
    pub access_token_format: AccessTokenFormat,
    pub access_token_signing_alg: SigningAlgorithm,
}

/// Validates `[registration]` and returns its typed values. `validate` and the wiring both use
/// it, so they cannot disagree.
pub fn registration_parts(
    registration: &RegistrationConfig,
) -> Result<RegistrationParts, ConfigError> {
    let mode = parse_registration_mode(&registration.mode)?;
    let audiences = registration
        .access_token_audiences
        .iter()
        .map(|audience| {
            ResourceUri::try_new(audience.clone()).map_err(|e| {
                invalid(format!(
                    "registration.access_token_audiences: {audience}: {e}"
                ))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let scopes = registration
        .allowed_scopes
        .as_ref()
        .map(|scopes| {
            scopes
                .iter()
                .map(|scope| {
                    ScopeToken::try_new(scope.clone())
                        .map_err(|e| invalid(format!("registration.allowed_scopes: {e}")))
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?;
    let authorization_details_types = detail_types(
        "registration.allowed_authorization_details_types",
        registration.allowed_authorization_details_types.as_deref(),
    )?;
    let (access_token_format, access_token_signing_alg) = access_token_parts(
        "registration",
        &registration.access_token_format,
        &registration.access_token_signing_alg,
    )?;
    Ok(RegistrationParts {
        mode,
        audiences,
        scopes,
        authorization_details_types,
        access_token_format,
        access_token_signing_alg,
    })
}

/// The typed values of [`client_metadata_document_parts`].
pub struct ClientMetadataDocumentParts {
    pub hosts: Vec<HostPattern>,
    pub audiences: Vec<ResourceUri>,
    /// `None`: every defined scope.
    pub scopes: Option<Vec<ScopeToken>>,
    /// `None`: every supported `authorization_details` type.
    pub authorization_details_types: Option<Vec<AuthorizationDetailType>>,
    /// `None`: never delete.
    pub unused_client_ttl_secs: Option<u64>,
    pub access_token_format: AccessTokenFormat,
    pub access_token_signing_alg: SigningAlgorithm,
}

/// Smallest non-zero `client_metadata_document.unused_client_ttl_secs` (one hour).
const MIN_UNUSED_CLIENT_TTL_SECS: u64 = 3600;
/// Largest `client_metadata_document.max_document_bytes`.
const MAX_DOCUMENT_BYTES_LIMIT: usize = 65536;

/// Validates `[client_metadata_document]` and returns its typed values. `validate` and the
/// wiring both use it, so they cannot disagree.
pub fn client_metadata_document_parts(
    config: &ClientMetadataDocumentConfig,
) -> Result<ClientMetadataDocumentParts, ConfigError> {
    let hosts = config
        .allowed_hosts
        .iter()
        .map(|host| {
            HostPattern::parse(host).map_err(|e| {
                invalid(format!(
                    "client_metadata_document.allowed_hosts: {host:?}: {e}"
                ))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let audiences = config
        .access_token_audiences
        .iter()
        .map(|audience| {
            ResourceUri::try_new(audience.clone()).map_err(|e| {
                invalid(format!(
                    "client_metadata_document.access_token_audiences: {audience}: {e}"
                ))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let scopes = if config.allowed_scopes.is_empty() {
        None
    } else {
        Some(
            config
                .allowed_scopes
                .iter()
                .map(|scope| {
                    ScopeToken::try_new(scope.clone()).map_err(|e| {
                        invalid(format!("client_metadata_document.allowed_scopes: {e}"))
                    })
                })
                .collect::<Result<Vec<_>, _>>()?,
        )
    };
    if !(1..=MAX_DOCUMENT_BYTES_LIMIT).contains(&config.max_document_bytes) {
        return Err(invalid(format!(
            "client_metadata_document.max_document_bytes must be 1 to {MAX_DOCUMENT_BYTES_LIMIT}"
        )));
    }
    let unused_client_ttl_secs = match config.unused_client_ttl_secs {
        0 => None,
        value if (MIN_UNUSED_CLIENT_TTL_SECS..=MAX_DURATION_SECS).contains(&value) => Some(value),
        _ => {
            return Err(invalid(format!(
                "client_metadata_document.unused_client_ttl_secs must be 0 or \
                 {MIN_UNUSED_CLIENT_TTL_SECS} to {MAX_DURATION_SECS}"
            )));
        }
    };
    let authorization_details_types = detail_types(
        "client_metadata_document.allowed_authorization_details_types",
        config.allowed_authorization_details_types.as_deref(),
    )?;
    let (access_token_format, access_token_signing_alg) = access_token_parts(
        "client_metadata_document",
        &config.access_token_format,
        &config.access_token_signing_alg,
    )?;
    Ok(ClientMetadataDocumentParts {
        hosts,
        audiences,
        scopes,
        authorization_details_types,
        unused_client_ttl_secs,
        access_token_format,
        access_token_signing_alg,
    })
}

/// Validates `[metadata]` and returns the typed value. `validate` and the wiring both call it.
pub fn metadata_config(section: &MetadataSection) -> Result<MetadataConfig, ConfigError> {
    let url = |key: &str, value: &Option<String>| -> Result<Option<Url>, ConfigError> {
        value
            .as_deref()
            .map(|text| {
                Url::parse(text)
                    .map_err(|e| invalid(format!("metadata.{key}: not an absolute URL: {e}")))
            })
            .transpose()
    };
    let document = |key: &str, error: MetadataConfigError| match error {
        MetadataConfigError::InvalidDocumentUrl => {
            invalid(format!("metadata.{key}: must be http or https"))
        }
        other => invalid(format!("metadata.{key}: {other}")),
    };
    let mut config = MetadataConfig::new();
    if let Some(value) = url("service_documentation", &section.service_documentation)? {
        config = config
            .with_service_documentation(value)
            .map_err(|e| document("service_documentation", e))?;
    }
    if let Some(value) = url("op_policy_uri", &section.op_policy_uri)? {
        config = config
            .with_op_policy_uri(value)
            .map_err(|e| document("op_policy_uri", e))?;
    }
    if let Some(value) = url("op_tos_uri", &section.op_tos_uri)? {
        config = config
            .with_op_tos_uri(value)
            .map_err(|e| document("op_tos_uri", e))?;
    }
    Ok(config
        .with_ui_locales_supported(section.ui_locales_supported.iter().cloned())
        .map_err(|e| invalid(format!("metadata.ui_locales_supported: {e}")))?
        .with_publish_scopes(section.publish_scopes)
        .with_signed_metadata(section.signed_metadata))
}

/// Parses `registration.mode`.
fn parse_registration_mode(value: &str) -> Result<RegistrationMode, ConfigError> {
    match value {
        "disabled" => Ok(RegistrationMode::Disabled),
        "initial_access_token" => Ok(RegistrationMode::InitialAccessToken),
        "open" => Ok(RegistrationMode::Open),
        other => Err(invalid(format!(
            "registration.mode: unknown mode: {other} (expected disabled, initial_access_token or open)"
        ))),
    }
}

fn validate_extension_points(oauth: &OauthConfig) -> Result<(), ConfigError> {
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
const MAX_DURATION_DAYS: u64 = 36_500;
/// Largest value of a `*_secs` duration setting: 100 years, as `ApplicationConfig::MAX_DURATION`.
const MAX_DURATION_SECS: u64 = MAX_DURATION_DAYS * 86_400; // 3_153_600_000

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

/// Never puts `signing.encryption_key` into a message.
fn validate_signing(signing: &SigningSection) -> Result<(), ConfigError> {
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

#[cfg(test)]
#[allow(clippy::result_large_err)]
mod tests {
    use figment::Jail;

    use super::*;

    #[test]
    fn unknown_access_token_values_are_rejected() {
        for section in ["registration", "client_metadata_document"] {
            let message = |format: &str, alg: &str| {
                access_token_parts(section, format, alg)
                    .expect_err("rejected")
                    .to_string()
            };
            assert!(message("JWT", "ES256").contains(&format!(
                "{section}.access_token_format: unknown format: JWT"
            )));
            assert!(message("jwt", "es256").contains(&format!(
                "{section}.access_token_signing_alg: unknown algorithm: es256"
            )));
            assert!(access_token_parts(section, "jwt", "RS256").is_ok());
        }
    }

    const EXAMPLE: &str = include_str!("../../../config/komainu.example.toml");

    fn load_validated(jail: &Jail) -> Result<Config, ConfigError> {
        let _ = jail;
        let mut config = load(None)?;
        validate(&mut config)?;
        Ok(config)
    }

    #[test]
    fn example_file_is_valid() {
        Jail::expect_with(|jail| {
            jail.create_file("komainu.toml", EXAMPLE)?;
            let config = load_validated(jail).expect("example config is valid");
            assert_eq!(config.scopes.len(), 2);
            assert_eq!(config.server.listen.port(), 8080);
            Ok(())
        });
    }

    #[test]
    fn non_string_database_url_is_reported() {
        Jail::expect_with(|jail| {
            jail.create_file(
                "komainu.toml",
                "[server]\npublic_base_url = \"https://a.example\"\n[database]\nurl = 123\n",
            )?;
            let error = load(None).expect_err("url = 123 is rejected").to_string();
            assert!(error.contains("database.url"), "{error}");
            assert!(error.contains("failed to deserialize secret"), "{error}");
            Ok(())
        });
    }

    #[test]
    fn environment_overrides_the_file() {
        Jail::expect_with(|jail| {
            jail.create_file("komainu.toml", EXAMPLE)?;
            jail.set_env("KOMAINU_DATABASE__URL", "postgres://other/db");
            let config = load_validated(jail).expect("valid");
            assert_eq!(
                config.database.url.expose_secret_ref(),
                "postgres://other/db"
            );
            Ok(())
        });
    }

    #[test]
    fn scopes_cannot_come_from_the_environment() {
        Jail::expect_with(|jail| {
            jail.create_file("komainu.toml", EXAMPLE)?;
            jail.set_env("KOMAINU_SCOPES", "[]");
            let config = load_validated(jail).expect("valid");
            assert_eq!(config.scopes.len(), 2);
            Ok(())
        });
    }

    #[test]
    fn missing_required_items_are_rejected() {
        Jail::expect_with(|_| {
            let error = load(None)
                .expect_err("required items are missing")
                .to_string();
            assert!(error.contains("database"), "{error}");
            Ok(())
        });
    }

    #[test]
    fn explicit_config_file_must_exist() {
        let error = load(Some(Path::new("/nonexistent/komainu.toml"))).expect_err("missing");
        assert!(error.to_string().contains("not found"));
    }

    #[test]
    fn http_public_base_url_needs_the_opt_in() {
        Jail::expect_with(|jail| {
            let file = EXAMPLE.replace("https://auth.example.com", "http://auth.example.com");
            jail.create_file("komainu.toml", &file)?;
            let error = load_validated(jail)
                .expect_err("http is rejected")
                .to_string();
            assert!(error.contains("https"), "{error}");

            let file = file.replace("allow_insecure_http = false", "allow_insecure_http = true");
            jail.create_file("komainu.toml", &file)?;
            load_validated(jail).expect("http is allowed with the opt-in");
            Ok(())
        });
    }

    #[test]
    fn content_security_policy_is_validated() {
        Jail::expect_with(|jail| {
            let file = EXAMPLE.replace(
                "allow_insecure_http = false",
                "allow_insecure_http = false\ncontent_security_policy = \"default-src 'none'; frame-ancestors *\"",
            );
            jail.create_file("komainu.toml", &file)?;
            let error = load_validated(jail).expect_err("rejected").to_string();
            assert!(error.contains("server.content_security_policy"), "{error}");

            let file = EXAMPLE.replace(
                "allow_insecure_http = false",
                "allow_insecure_http = false\ncontent_security_policy = \"default-src 'none'\"",
            );
            jail.create_file("komainu.toml", &file)?;
            load_validated(jail).expect("valid");
            Ok(())
        });
    }

    #[test]
    fn trailing_slash_is_removed() {
        Jail::expect_with(|jail| {
            let file = EXAMPLE.replace("https://auth.example.com", "https://auth.example.com/");
            jail.create_file("komainu.toml", &file)?;
            let config = load_validated(jail).expect("valid");
            assert_eq!(config.server.public_base_url, "https://auth.example.com");
            Ok(())
        });
    }

    #[test]
    fn duplicate_scope_names_are_rejected() {
        Jail::expect_with(|jail| {
            let file = format!("{EXAMPLE}\n[[scopes]]\nname = \"read\"\ndescription = \"again\"\n");
            jail.create_file("komainu.toml", &file)?;
            let error = load_validated(jail).expect_err("duplicate").to_string();
            assert!(error.contains("duplicate"), "{error}");
            Ok(())
        });
    }

    fn types_file(entries: &str) -> String {
        format!("{EXAMPLE}\n{entries}")
    }

    #[test]
    fn authorization_details_types_are_loaded() {
        Jail::expect_with(|jail| {
            let file = types_file(
                "[[authorization_details_types]]\ntype = \"payment\"\ndescription = \"Pay\"\n",
            );
            jail.create_file("komainu.toml", &file)?;
            let config = load_validated(jail).expect("valid");
            assert_eq!(config.authorization_details_types.len(), 1);
            assert_eq!(config.authorization_details_types[0].detail_type, "payment");
            Ok(())
        });
    }

    #[test]
    fn invalid_authorization_details_types_are_rejected() {
        let entry = |detail_type: &str, description: &str| {
            format!(
                "[[authorization_details_types]]\ntype = \"{detail_type}\"\n\
                 description = \"{description}\"\n"
            )
        };
        let long = "x".repeat(201);
        let duplicate = format!("{}{}", entry("payment", "a"), entry("payment", "b"));
        let cases = [
            (duplicate, "duplicate"),
            (entry("", "a"), "authorization_details_types"),
            (entry(&"t".repeat(256), "a"), "authorization_details_types"),
            (entry("payment", ""), "1 to 200"),
            (entry("payment", &long), "1 to 200"),
        ];
        for (entries, expected) in cases {
            Jail::expect_with(|jail| {
                jail.create_file("komainu.toml", &types_file(&entries))?;
                let error = load_validated(jail).expect_err("rejected").to_string();
                assert!(error.contains(expected), "{error}");
                Ok(())
            });
        }
    }

    #[test]
    fn authorization_details_types_cannot_come_from_the_environment() {
        Jail::expect_with(|jail| {
            jail.create_file("komainu.toml", EXAMPLE)?;
            jail.set_env("KOMAINU_AUTHORIZATION_DETAILS_TYPES", "x");
            let config = load_validated(jail).expect("ignored");
            assert!(config.authorization_details_types.is_empty());
            Ok(())
        });
    }

    #[test]
    fn invalid_allowed_authorization_details_types_are_rejected() {
        for section in ["[registration]", "[client_metadata_document]"] {
            Jail::expect_with(|jail| {
                jail.create_file(
                    "komainu.toml",
                    &appended(section, "allowed_authorization_details_types = [\"\"]"),
                )?;
                let error = load_validated(jail).expect_err("rejected").to_string();
                assert!(
                    error.contains("allowed_authorization_details_types"),
                    "{error}"
                );
                Ok(())
            });
        }
    }

    #[test]
    fn zero_values_and_equal_listeners_are_rejected() {
        Jail::expect_with(|jail| {
            let file = EXAMPLE.replace("ttl_secs = 28800", "ttl_secs = 0");
            jail.create_file("komainu.toml", &file)?;
            assert!(load_validated(jail).is_err());

            let file = EXAMPLE.replace("127.0.0.1:9090", "0.0.0.0:8080");
            jail.create_file("komainu.toml", &file)?;
            assert!(load_validated(jail).is_err());
            Ok(())
        });
    }

    #[test]
    fn debug_output_hides_the_database_url() {
        Jail::expect_with(|jail| {
            let file = EXAMPLE.replace("komainu:komainu@", "komainu:hunter2-password@");
            jail.create_file("komainu.toml", &file)?;
            let config = load_validated(jail).expect("valid");
            let debug = format!("{config:?}");
            assert!(!debug.contains("hunter2-password"), "{debug}");
            assert!(debug.contains("[REDACTED]"), "{debug}");
            Ok(())
        });
    }

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    /// The example file with `extra` added to `section`. `[signing]` is added by the test itself.
    fn with_section(section: &str, extra: &str) -> String {
        if section == "[signing]" {
            let base = EXAMPLE
                .replace("[signing]\n", "")
                .replace("[credential_keys]\n", "");
            format!("{base}\n[signing]\n{extra}\n")
        } else if section == "[dpop]" || section == "[wallet_attestation]" {
            format!("{EXAMPLE}\n{section}\n{extra}\n")
        } else {
            EXAMPLE.replace(section, &format!("{section}\n{extra}"))
        }
    }

    fn with_extra(jail: &Jail, section: &str, extra: &str) -> Result<Config, ConfigError> {
        let file = with_section(section, extra);
        jail.create_file("komainu.toml", &file).expect("write");
        load_validated(jail)
    }

    #[test]
    fn wallet_attestation_is_off_by_default() {
        Jail::expect_with(|jail| {
            jail.create_file("komainu.toml", EXAMPLE)?;
            let config = load_validated(jail).expect("valid");
            let section = &config.wallet_attestation;
            assert!(section.clients.is_empty());
            assert!(section.status_check);
            assert!(section.combined_mode);
            assert!(
                wallet_attestation_config(section, &config.dpop)
                    .expect("config")
                    .is_none()
            );
            Ok(())
        });
    }

    #[test]
    fn wallet_attestation_settings_are_validated() {
        Jail::expect_with(|jail| {
            let pem = jail.directory().join("anchors.pem");
            let ca = komainu::jose::x509::test_util::TestCa::iaca(
                komainu::jose::x509::test_util::TestCurve::P256,
                time::OffsetDateTime::now_utc(),
            );
            std::fs::write(&pem, ca.certificate_pem()).expect("pem");
            let clients = format!(
                "[wallet_attestation.clients]\n\"https://wallet.example/product\" = \"{}\"",
                pem.display()
            );
            let secret = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU=";
            let ok = with_extra(
                jail,
                "[wallet_attestation]",
                &format!(
                    "pop_iat_window_secs = 600\nchallenge_secret = \"{secret}\"\n\
                     challenge_lifetime_secs = 10\ncombined_mode = false\n\
                     challenge_required = true\n{clients}"
                ),
            )
            .expect("valid");
            let built = wallet_attestation_config(&ok.wallet_attestation, &ok.dpop)
                .expect("config")
                .expect("some");
            assert!(format!("{built:?}").contains("https://wallet.example/product"));
            assert!(!format!("{ok:?}").contains(secret));
            // The default (`status_check = true`) turns the status check on.
            let default = with_extra(jail, "[wallet_attestation]", &clients).expect("valid");
            let built = wallet_attestation_config(&default.wallet_attestation, &default.dpop)
                .expect("config")
                .expect("some");
            let ca_clock = std::sync::Arc::new(komainu_testkit::FixedClock::new(
                time::OffsetDateTime::now_utc(),
            ));
            let auth =
                komainu::application::WalletAttestationAuth::new(built, ca_clock).expect("auth");
            assert!(auth.status_checking_enabled());
            // A section without clients is off even with other settings.
            let off = with_extra(jail, "[wallet_attestation]", "pop_iat_window_secs = 30")
                .expect("valid");
            assert!(
                wallet_attestation_config(&off.wallet_attestation, &off.dpop)
                    .expect("config")
                    .is_none()
            );
            let bad = [
                format!("pop_iat_window_secs = 0\n{clients}"),
                format!("pop_iat_window_secs = 601\n{clients}"),
                format!("status_max_cache_secs = 0\n{clients}"),
                format!("status_max_cache_secs = 3601\n{clients}"),
                format!("challenge_lifetime_secs = 9\n{clients}"),
                format!("challenge_secret = \"AAAA\"\n{clients}"),
                format!("challenge_secret = \"not base64!\"\n{clients}"),
                // required without a secret
                format!("challenge_required = true\n{clients}"),
                // required with combined mode needs DPoP nonces
                format!("challenge_secret = \"{secret}\"\nchallenge_required = true\n{clients}"),
                // an invalid client_id
                format!("[wallet_attestation.clients]\n\"\" = \"{}\"", pem.display()),
                // unreadable and malformed PEM files
                "[wallet_attestation.clients]\n\"a\" = \"/nonexistent/anchors.pem\"".to_owned(),
                format!(
                    "[wallet_attestation.clients]\n\"a\" = \"{}\"",
                    jail.directory().join("komainu.toml").display()
                ),
            ];
            for extra in bad {
                assert!(
                    with_extra(jail, "[wallet_attestation]", &extra).is_err(),
                    "{extra}"
                );
            }
            Ok(())
        });
    }

    #[test]
    fn signing_is_disabled_by_default() {
        Jail::expect_with(|jail| {
            jail.create_file("komainu.toml", EXAMPLE)?;
            let config = load_validated(jail).expect("valid");
            assert!(!config.signing.enabled());
            assert!(config.oauth.disabled_grant_types.is_empty());
            Ok(())
        });
    }

    #[test]
    fn signing_settings_are_validated() {
        Jail::expect_with(|jail| {
            let ok = with_extra(jail, "[signing]", &format!("encryption_key = \"{KEY}\""))
                .expect("valid");
            assert!(ok.signing.enabled());
            let bad = [
                "encryption_key = \"hunter2-not-base64\"",
                "encryption_key = \"AAAA\"",
                "algorithms = [\"HS256\"]",
                "active_days = 0",
                "prepublish_days = 0",
                "prepublish_days = 90",
                "rotation_interval_secs = 59",
                "rotation_interval_secs = 604800",
                "active_days = 36501",
                "retire_overlap_days = 100000000000000000",
            ];
            for line in bad {
                let error = with_extra(jail, "[signing]", line)
                    .expect_err(line)
                    .to_string();
                assert!(error.contains("signing."), "{line}: {error}");
                assert!(!error.contains("hunter2"), "{error}");
            }
            Ok(())
        });
    }

    #[test]
    fn dpop_defaults() {
        Jail::expect_with(|jail| {
            jail.create_file("komainu.toml", EXAMPLE)?;
            let config = load_validated(jail).expect("valid");
            assert_eq!(config.dpop.iat_leeway_secs, 60);
            assert_eq!(config.dpop.nonce_lifetime_secs, 300);
            assert!(!config.dpop.nonce_enabled());
            let policy = dpop_policy(&config.dpop).expect("policy");
            assert_eq!(policy.iat_leeway(), std::time::Duration::from_secs(60));
            assert!(policy.nonce().is_none());
            Ok(())
        });
    }

    #[test]
    fn dpop_settings_are_validated() {
        Jail::expect_with(|jail| {
            let long = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU=";
            let ok = with_extra(
                jail,
                "[dpop]",
                &format!(
                    "nonce_secret = \"{long}\"\niat_leeway_secs = 600\nnonce_lifetime_secs = 10"
                ),
            )
            .expect("valid");
            assert!(ok.dpop.nonce_enabled());
            let policy = dpop_policy(&ok.dpop).expect("policy");
            assert_eq!(policy.iat_leeway(), std::time::Duration::from_secs(600));
            assert_eq!(
                policy.nonce().expect("nonce").lifetime(),
                std::time::Duration::from_secs(10)
            );
            assert!(!format!("{ok:?}").contains(long));
            // 31 bytes are rejected and 32 bytes accepted.
            let b31 = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNA==";
            let b32 = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU=";
            with_extra(jail, "[dpop]", &format!("nonce_secret = \"{b32}\"")).expect("32 bytes");
            let bad: [(String, &str); 9] = [
                (
                    "iat_leeway_secs = 0".into(),
                    "iat_leeway_secs must be between 1 and 600",
                ),
                (
                    "iat_leeway_secs = 601".into(),
                    "iat_leeway_secs must be between 1 and 600",
                ),
                (
                    "nonce_lifetime_secs = 9".into(),
                    "nonce_lifetime_secs must be between 10 and 3600",
                ),
                (
                    "nonce_lifetime_secs = 3601".into(),
                    "nonce_lifetime_secs must be between 10 and 3600",
                ),
                (
                    format!("nonce_secret = \"{long}\"\nnonce_lifetime_secs = 3601"),
                    "nonce_lifetime_secs must be between 10 and 3600",
                ),
                (
                    "nonce_secret = \"hunter2-not-base64\"".into(),
                    "standard base64",
                ),
                ("nonce_secret = \"AAAA\"".into(), "at least 32 bytes"),
                (format!("nonce_secret = \"{b31}\""), "at least 32 bytes"),
                (
                    "nonce_secret = \"AAAA\"\nnonce_lifetime_secs = 0".into(),
                    "nonce_lifetime_secs must be",
                ),
            ];
            for (line, expected) in bad {
                let error = with_extra(jail, "[dpop]", &line)
                    .expect_err(&line)
                    .to_string();
                assert!(error.contains(expected), "{line}: {error}");
                assert!(!error.contains("hunter2"), "{error}");
            }
            Ok(())
        });
    }

    #[test]
    fn refresh_token_max_lifetime_is_optional_and_positive() {
        Jail::expect_with(|jail| {
            jail.create_file("komainu.toml", EXAMPLE)?;
            let config = load_validated(jail).expect("valid");
            assert_eq!(config.oauth.refresh_token_max_lifetime_secs, None);
            let set = with_extra(jail, "[oauth]", "refresh_token_max_lifetime_secs = 3888000")
                .expect("valid");
            assert_eq!(set.oauth.refresh_token_max_lifetime_secs, Some(3_888_000));
            let error = with_extra(jail, "[oauth]", "refresh_token_max_lifetime_secs = 0")
                .expect_err("zero")
                .to_string();
            assert!(
                error.contains("oauth.refresh_token_max_lifetime_secs must be 1 or greater"),
                "{error}"
            );
            Ok(())
        });
    }

    #[test]
    fn pushed_authorization_request_settings_default_and_are_limited() {
        Jail::expect_with(|jail| {
            jail.create_file("komainu.toml", EXAMPLE)?;
            let config = load_validated(jail).expect("valid");
            assert_eq!(config.oauth.pushed_authorization_request_ttl_secs, 60);
            assert!(!config.oauth.require_pushed_authorization_requests);
            let max = with_extra(
                jail,
                "[oauth]",
                "pushed_authorization_request_ttl_secs = 600",
            )
            .expect("600 is the maximum");
            assert_eq!(max.oauth.pushed_authorization_request_ttl_secs, 600);
            for (value, message) in [
                (
                    0,
                    "oauth.pushed_authorization_request_ttl_secs must be 1 or greater",
                ),
                (
                    601,
                    "oauth.pushed_authorization_request_ttl_secs must be 600 or less",
                ),
            ] {
                let error = with_extra(
                    jail,
                    "[oauth]",
                    &format!("pushed_authorization_request_ttl_secs = {value}"),
                )
                .expect_err("out of range")
                .to_string();
                assert!(error.contains(message), "{value}: {error}");
            }
            Ok(())
        });
    }

    #[test]
    fn disabled_lists_are_validated() {
        Jail::expect_with(|jail| {
            with_extra(
                jail,
                "[oauth]",
                "disabled_grant_types = [\"client_credentials\"]\ndisabled_auth_methods = [\"none\"]",
            )
            .expect("valid");
            for line in [
                "disabled_grant_types = [\"authorization_code\"]",
                "disabled_grant_types = [\"bogus\"]",
                "disabled_auth_methods = [\"bogus\"]",
            ] {
                with_extra(jail, "[oauth]", line).expect_err(line);
            }
            Ok(())
        });
    }

    fn client_metadata_document_error(extra: &str) -> String {
        let mut text = None;
        Jail::expect_with(|jail| {
            jail.create_file(
                "komainu.toml",
                &format!("{EXAMPLE}\n[client_metadata_document]\n{extra}\n"),
            )?;
            text = Some(load_validated(jail).expect_err("rejected").to_string());
            Ok(())
        });
        text.expect("ran")
    }

    #[test]
    fn client_metadata_document_is_off_by_default_and_its_example_is_valid() {
        Jail::expect_with(|jail| {
            jail.create_file("komainu.toml", EXAMPLE)?;
            let config = load_validated(jail).expect("valid");
            let section = &config.client_metadata_document;
            assert!(!section.enabled);
            assert_eq!(section.max_document_bytes, 5120);
            assert_eq!(section.unused_client_ttl_secs, 86400);
            Ok(())
        });
    }

    #[test]
    fn client_metadata_document_host_patterns_are_checked() {
        for host in ["*.", "", "*.*.example.com"] {
            let text = client_metadata_document_error(&format!("allowed_hosts = [\"{host}\"]"));
            assert!(
                text.contains("client_metadata_document.allowed_hosts"),
                "{host}: {text}"
            );
        }
    }

    #[test]
    fn client_metadata_document_limits_are_checked() {
        for value in ["0", "65537"] {
            let text = client_metadata_document_error(&format!("max_document_bytes = {value}"));
            assert!(text.contains("max_document_bytes"), "{value}: {text}");
        }
        let text = client_metadata_document_error("unused_client_ttl_secs = 60");
        assert!(text.contains("unused_client_ttl_secs"), "{text}");
    }

    #[test]
    fn max_duration_matches_the_application_limit() {
        assert_eq!(
            MAX_DURATION_SECS,
            komainu::application::ApplicationConfig::MAX_DURATION.whole_seconds() as u64
        );
    }

    /// The example file with `line` in a section appended at the end.
    fn appended(section: &str, line: &str) -> String {
        format!("{EXAMPLE}\n{section}\n{line}\n")
    }

    /// The example file with `key` set to `value` (replacing the line the example has, if any).
    fn set_value(header: &str, key: &str, value: u64) -> String {
        let line = EXAMPLE
            .lines()
            .find(|line| line.starts_with(&format!("{key} = ")));
        match line {
            Some(line) => EXAMPLE.replace(&format!("\n{line}\n"), &format!("\n{key} = {value}\n")),
            None => with_section(header, &format!("{key} = {value}")),
        }
    }

    fn load_text(file: &str) -> Result<Config, ConfigError> {
        let mut result = None;
        Jail::expect_with(|jail| {
            jail.create_file("komainu.toml", file)?;
            result = Some(load_validated(jail));
            Ok(())
        });
        result.expect("ran")
    }

    #[test]
    fn duration_settings_are_limited_to_100_years() {
        let over_secs = MAX_DURATION_SECS + 1;
        let over_days = MAX_DURATION_DAYS + 1;
        let cases: [(&str, &str, u64, u64); 11] = [
            (
                "server",
                "shutdown_timeout_secs",
                over_secs,
                MAX_DURATION_SECS,
            ),
            (
                "database",
                "acquire_timeout_secs",
                over_secs,
                MAX_DURATION_SECS,
            ),
            ("session", "ttl_secs", over_secs, MAX_DURATION_SECS),
            (
                "oauth",
                "authorization_code_ttl_secs",
                over_secs,
                MAX_DURATION_SECS,
            ),
            (
                "oauth",
                "access_token_ttl_secs",
                over_secs,
                MAX_DURATION_SECS,
            ),
            (
                "oauth",
                "refresh_token_ttl_secs",
                over_secs,
                MAX_DURATION_SECS,
            ),
            (
                "oauth",
                "refresh_token_max_lifetime_secs",
                over_secs,
                MAX_DURATION_SECS,
            ),
            (
                "oauth",
                "authorization_request_ttl_secs",
                over_secs,
                MAX_DURATION_SECS,
            ),
            ("cleanup", "interval_secs", over_secs, MAX_DURATION_SECS),
            ("cleanup", "grace_secs", over_secs, MAX_DURATION_SECS),
            (
                "cleanup",
                "audit_retention_days",
                over_days,
                MAX_DURATION_DAYS,
            ),
        ];
        for (section, key, over, limit) in cases {
            let header = format!("[{section}]");
            let header = header.as_str();
            let name = format!("{section}.{key}");
            let bad = set_value(header, key, over);
            let text = load_text(&bad).expect_err(&name).to_string();
            assert!(
                text.contains(&format!("{name} must be {limit} or less")),
                "{text}"
            );
            let ok = set_value(header, key, limit);
            load_text(&ok).unwrap_or_else(|e| panic!("{name}: {e}"));
        }

        let name = "registration.unused_client_ttl_secs";
        let bad = appended(
            "[registration]",
            &format!("unused_client_ttl_secs = {over_secs}"),
        );
        let text = load_text(&bad).expect_err(name).to_string();
        assert!(
            text.contains(&format!("{name} must be {MAX_DURATION_SECS} or less")),
            "{text}"
        );
        for value in [0, MAX_DURATION_SECS] {
            let ok = appended(
                "[registration]",
                &format!("unused_client_ttl_secs = {value}"),
            );
            load_text(&ok).unwrap_or_else(|e| panic!("{name} = {value}: {e}"));
        }
    }

    #[test]
    fn client_metadata_document_unused_client_ttl_has_an_upper_limit() {
        let message =
            "client_metadata_document.unused_client_ttl_secs must be 0 or 3600 to 3153600000";
        for value in ["60", "3153600001"] {
            let text = client_metadata_document_error(&format!("unused_client_ttl_secs = {value}"));
            assert!(text.contains(message), "{value}: {text}");
        }
        for value in [0, 3600, MAX_DURATION_SECS] {
            let ok = appended(
                "[client_metadata_document]",
                &format!("unused_client_ttl_secs = {value}"),
            );
            load_text(&ok).unwrap_or_else(|e| panic!("{value}: {e}"));
        }
    }

    #[test]
    fn client_metadata_document_boundaries_are_accepted() {
        Jail::expect_with(|jail| {
            let file = format!(
                "{EXAMPLE}\n[client_metadata_document]\nmax_document_bytes = 65536\n\
                 unused_client_ttl_secs = 3600\nallowed_hosts = [\"a.example.com\", \"*.example.com\"]\n"
            );
            jail.create_file("komainu.toml", &file)?;
            let config = load_validated(jail).expect("valid");
            let parts =
                client_metadata_document_parts(&config.client_metadata_document).expect("parts");
            assert_eq!(parts.hosts.len(), 2);
            assert_eq!(parts.unused_client_ttl_secs, Some(3600));
            assert!(parts.scopes.is_none());
            Ok(())
        });
    }

    fn metadata_text(extra: &str) -> Result<Config, ConfigError> {
        let mut result = None;
        Jail::expect_with(|jail| {
            jail.create_file("komainu.toml", &format!("{EXAMPLE}\n[metadata]\n{extra}\n"))?;
            result = Some(load_validated(jail));
            Ok(())
        });
        result.expect("ran")
    }

    #[test]
    fn metadata_defaults_publish_scopes_and_do_not_sign() {
        Jail::expect_with(|jail| {
            jail.create_file("komainu.toml", EXAMPLE)?;
            let config = load_validated(jail).expect("valid");
            let parts = metadata_config(&config.metadata).expect("parts");
            assert!(parts.publish_scopes());
            assert!(!parts.signed_metadata());
            assert!(parts.service_documentation().is_none());
            assert!(parts.op_policy_uri().is_none());
            assert!(parts.op_tos_uri().is_none());
            assert!(parts.ui_locales_supported().is_empty());
            Ok(())
        });
    }

    #[test]
    fn metadata_keys_reach_the_config() {
        let config = metadata_text(
            "service_documentation = \"https://docs.example.com/\"\n\
             op_policy_uri = \"https://example.com/policy\"\n\
             op_tos_uri = \"http://example.com/tos\"\n\
             ui_locales_supported = [\"ja\", \"en-US\"]\n\
             publish_scopes = false",
        )
        .expect("valid");
        let parts = metadata_config(&config.metadata).expect("parts");
        assert_eq!(
            parts.service_documentation().map(Url::as_str),
            Some("https://docs.example.com/")
        );
        assert_eq!(
            parts.op_policy_uri().map(Url::as_str),
            Some("https://example.com/policy")
        );
        assert_eq!(
            parts.op_tos_uri().map(Url::as_str),
            Some("http://example.com/tos")
        );
        assert_eq!(parts.ui_locales_supported(), ["ja", "en-US"]);
        assert!(!parts.publish_scopes());
        assert!(!parts.signed_metadata());
        Jail::expect_with(|jail| {
            let file = with_section("[signing]", &format!("encryption_key = \"{KEY}\""))
                + "\n[metadata]\nsigned_metadata = true\n";
            jail.create_file("komainu.toml", &file).expect("write");
            let config = load_validated(jail).expect("valid");
            let parts = metadata_config(&config.metadata).expect("parts");
            assert!(parts.signed_metadata());
            Ok(())
        });
    }

    #[test]
    fn metadata_values_are_checked() {
        for (extra, key) in [
            (
                "service_documentation = \"docs\"",
                "metadata.service_documentation",
            ),
            ("op_tos_uri = \"ftp://x\"", "metadata.op_tos_uri"),
            (
                "op_policy_uri = \"mailto:a@example.com\"",
                "metadata.op_policy_uri",
            ),
            (
                "ui_locales_supported = [\"ja_JP\"]",
                "metadata.ui_locales_supported",
            ),
            (
                "ui_locales_supported = [\"en\", \"EN\"]",
                "metadata.ui_locales_supported",
            ),
        ] {
            let text = metadata_text(extra).expect_err("rejected").to_string();
            assert!(text.starts_with(key), "{extra}: {text}");
        }
    }

    #[test]
    fn signed_metadata_requires_signing() {
        let text = metadata_text("signed_metadata = true")
            .expect_err("rejected")
            .to_string();
        assert_eq!(
            text,
            "metadata.signed_metadata requires signing to be enabled (set signing.encryption_key)"
        );
        Jail::expect_with(|jail| {
            let file = with_section("[signing]", &format!("encryption_key = \"{KEY}\""))
                + "\n[metadata]\nsigned_metadata = true\n";
            jail.create_file("komainu.toml", &file).expect("write");
            let config = load_validated(jail).expect("valid");
            assert!(config.metadata.signed_metadata);
            Ok(())
        });
    }

    #[test]
    fn clients_allow_private_use_redirect_schemes_defaults_to_false() {
        Jail::expect_with(|jail| {
            let minimal = EXAMPLE.replace("allow_private_use_redirect_schemes = false", "");
            assert_ne!(minimal, EXAMPLE);
            jail.create_file("komainu.toml", &minimal)?;
            let config = load_validated(jail).expect("valid");
            assert!(!config.clients.allow_private_use_redirect_schemes);

            let enabled = EXAMPLE.replace(
                "allow_private_use_redirect_schemes = false",
                "allow_private_use_redirect_schemes = true",
            );
            assert_ne!(enabled, EXAMPLE);
            jail.create_file("komainu.toml", &enabled)?;
            let config = load_validated(jail).expect("valid");
            assert!(config.clients.allow_private_use_redirect_schemes);
            Ok(())
        });
    }

    #[test]
    fn clients_allow_private_use_redirect_schemes_reads_the_env() {
        Jail::expect_with(|jail| {
            jail.create_file("komainu.toml", EXAMPLE)?;
            jail.set_env(
                "KOMAINU_CLIENTS__ALLOW_PRIVATE_USE_REDIRECT_SCHEMES",
                "true",
            );
            let config = load_validated(jail).expect("valid");
            assert!(config.clients.allow_private_use_redirect_schemes);
            Ok(())
        });
    }

    fn issuer_config(extra: &str) -> Result<Config, ConfigError> {
        let base = format!(
            "{}\n[signing]\nencryption_key = \"{KEY}\"\n",
            EXAMPLE
                .replace("[signing]\n", "")
                .replace("[credential_keys]\n", "")
        );
        load_text(&format!("{base}\n{extra}\n"))
    }

    const SD_JWT_ISSUER: &str = r#"
[credential_keys]
sd_jwt_vc_trust_anchors = "/dev/null"
[credential_issuer]
[[credential_issuer.configurations]]
id = "pid"
format = "dc+sd-jwt"
vct = "https://issuer.example/pid"
"#;

    #[test]
    fn credential_issuer_is_off_without_the_section() {
        let config = issuer_config("").expect("valid");
        assert!(credential_issuer_settings(&config).expect("ok").is_none());
    }

    #[test]
    fn credential_issuer_requires_the_encryption_key() {
        let file = format!(
            "{}\n{SD_JWT_ISSUER}\n",
            EXAMPLE
                .replace("[signing]\n", "")
                .replace("[credential_keys]\n", "")
        );
        let error = load_text(&file).expect_err("rejected").to_string();
        assert!(error.contains("signing.encryption_key"), "{error}");
    }

    #[test]
    fn credential_issuer_minimal_is_accepted() {
        let config = issuer_config(SD_JWT_ISSUER).expect("valid");
        let settings = credential_issuer_settings(&config)
            .expect("ok")
            .expect("some");
        assert_eq!(settings.configurations.len(), 1);
        assert_eq!(settings.batch_size, None);
    }

    #[test]
    fn credential_issuer_shares_a_scope_between_configurations_of_one_type() {
        let text = format!(
            "{SD_JWT_ISSUER}scope = \"read\"\n[[credential_issuer.configurations]]\nid = \"b\"\nformat = \"dc+sd-jwt\"\nvct = \"https://issuer.example/pid\"\nscope = \"read\"\n"
        );
        let config = issuer_config(&text).expect("valid");
        let settings = credential_issuer_settings(&config)
            .expect("ok")
            .expect("some");
        assert_eq!(settings.configurations.len(), 2);
    }

    #[test]
    fn credential_issuer_issuance_time() {
        use komainu::vci::IssuanceTime;
        use time::Duration;
        let settings = |extra: &str| {
            let text = SD_JWT_ISSUER.replace(
                "[credential_issuer]\n",
                &format!("[credential_issuer]\n{extra}\n"),
            );
            let config = issuer_config(&text).expect("valid");
            credential_issuer_settings(&config)
                .expect("ok")
                .expect("some")
                .issuance_time
        };
        assert_eq!(
            settings(""),
            IssuanceTime::Randomized {
                window: Duration::seconds(86400)
            }
        );
        assert_eq!(
            settings("issuance_time = \"rounded\"\nissuance_time_secs = 3600"),
            IssuanceTime::Rounded {
                unit: Duration::hours(1)
            }
        );
        assert_eq!(settings("issuance_time = \"exact\""), IssuanceTime::Exact);
    }

    #[test]
    fn credential_issuer_rejections() {
        let cases: [(&str, &str); 33] = [
            ("[credential_issuer]\n", "at least one configuration"),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\nbatch_size = 1\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
                "batch_size",
            ),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\nbatch_size = 101\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
                "batch_size",
            ),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\nissuance_time = \"random\"\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
                "issuance_time must be",
            ),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\nissuance_time = \"Exact\"\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
                "issuance_time must be",
            ),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\nissuance_time_secs = 0\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
                "issuance_time_secs",
            ),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\nissuance_time = \"exact\"\nissuance_time_secs = 0\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
                "issuance_time_secs",
            ),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\nissuance_time_secs = 604801\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
                "issuance_time_secs",
            ),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\nnonce_secret = \"AAAA\"\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
                "nonce_secret",
            ),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"w\"\n",
                "duplicate id",
            ),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\n",
                "vct is required",
            ),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\ndoctype=\"d\"\n",
                "doctype must be empty",
            ),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"mso_mdoc\"\ndoctype=\"d\"\n",
                "mdoc_trust_anchors",
            ),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\nscope=\"nope\"\n",
                "not defined in [[scopes]]",
            ),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\nkey_attestations=\"required\"\nproof_signing_algs=[\"ES256\"]\n",
                "key_attestation_trust_anchors",
            ),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\nkey_storage=[\"x\"]\n",
                "key_attestations",
            ),
            (
                "[[authorization_details_types]]\ntype=\"openid_credential\"\ndescription=\"d\"\n[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
                "openid_credential",
            ),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\nissuer_state_secret = \"!!\"\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
                "issuer_state_secret",
            ),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\nissuer_state_secret = \"AAAA\"\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
                "issuer_state_secret",
            ),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\nissuer_state_ttl_secs = 0\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
                "issuer_state_ttl_secs",
            ),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\nissuer_state_ttl_secs = 2592001\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
                "issuer_state_ttl_secs",
            ),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\noffer_ttl_secs = 0\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
                "offer_ttl_secs",
            ),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\noffer_ttl_secs = 86401\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
                "offer_ttl_secs",
            ),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\nstatus_list_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[credential_issuer.status_list]\nbits = 3\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
                "status_list.bits",
            ),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\nstatus_list_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[credential_issuer.status_list]\nbits = 0\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
                "status_list.bits",
            ),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\nstatus_list_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[credential_issuer.status_list]\nlist_size = 4\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
                "status_list.list_size",
            ),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\nstatus_list_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[credential_issuer.status_list]\nlist_size = 16777217\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
                "status_list.list_size",
            ),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\nstatus_list_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[credential_issuer.status_list]\nbits = 2\nlist_size = 9\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
                "status_list.list_size",
            ),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\nstatus_list_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[credential_issuer.status_list]\nttl_secs = 0\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
                "status_list.ttl_secs",
            ),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\nstatus_list_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[credential_issuer.status_list]\nttl_secs = 300\nvalidity_secs = 300\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
                "status_list.validity_secs",
            ),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[credential_issuer.status_list]\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
                "status_list_trust_anchors",
            ),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\nstatus_list_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[credential_issuer.status_list]\nunknown = 1\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\n",
                "unknown",
            ),
            (
                "[credential_keys]\nsd_jwt_vc_trust_anchors = \"/dev/null\"\n[credential_issuer]\n[[credential_issuer.configurations]]\nid=\"a\"\nformat=\"dc+sd-jwt\"\nvct=\"v\"\nscope=\"read\"\n[[credential_issuer.configurations]]\nid=\"b\"\nformat=\"dc+sd-jwt\"\nvct=\"w\"\nscope=\"read\"\n",
                "scope read is already used by \"a\"",
            ),
        ];
        for (extra, expected) in cases {
            let error = issuer_config(extra).expect_err(extra).to_string();
            assert!(error.contains(expected), "{expected}: {error}");
        }
    }
}
