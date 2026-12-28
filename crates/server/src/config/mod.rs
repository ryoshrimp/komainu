//! Configuration: defaults, TOML file, `KOMAINU_` environment variables, and validation.

use std::fmt;
use std::net::SocketAddr;
use std::path::Path;

use figment::Figment;
use figment::providers::{Env, Format, Toml};
use komainu::domain::Secret;
use komainu::http::{
    ClientIpHeader, ContentSecurityPolicy, HttpConfig, HttpConfigError, TrustedProxies,
};
use serde::Deserialize;

mod clients;
mod credential_issuer;
mod metadata;
mod oauth;
#[cfg(test)]
#[allow(clippy::result_large_err)]
mod tests;

use oauth::{MAX_DURATION_DAYS, MAX_DURATION_SECS};

pub use clients::{
    ClientMetadataDocumentConfig, ClientMetadataDocumentParts, ClientsConfig, RegistrationConfig,
    RegistrationParts, client_metadata_document_parts, registration_parts,
};
pub use credential_issuer::{
    ClaimSection, ConfigurationSection, CredentialIssuerSection, CredentialIssuerSettings,
    EncryptionSection, KeyAttestations, StatusListSection, StatusListSettings,
    credential_issuer_settings,
};
pub use metadata::{AuthorizationDetailsTypeConfig, MetadataSection, ScopeConfig, metadata_config};
pub use oauth::{
    CredentialKeysSection, DeviceAuthorizationSection, DpopSection, OauthConfig, SigningSection,
    WalletAttestationSection, dpop_policy, tls_client_auth_trust_anchors,
    wallet_attestation_config,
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

[proxy]
trusted = []
client_ip_header = "x-forwarded-for"
client_cert = false
mtls_base_url = ""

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
require_signed_request_object = false
require_state = false
disabled_grant_types = []
disabled_auth_methods = []
tls_client_auth_trust_anchors = ""

[device_authorization]
enabled = false
ttl_secs = 600
verification_uri_complete = false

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
    pub proxy: ProxyConfig,
    pub database: DatabaseConfig,
    pub session: SessionConfig,
    pub oauth: OauthConfig,
    pub device_authorization: DeviceAuthorizationSection,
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
pub struct ProxyConfig {
    pub trusted: Vec<String>,
    pub client_ip_header: ClientIpHeaderSetting,
    /// Read RFC 9440 `Client-Cert` and `Client-Cert-Chain` from the trusted proxies.
    pub client_cert: bool,
    /// The base URL clients use for mutual TLS (RFC 8705 §5); empty: none.
    pub mtls_base_url: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClientIpHeaderSetting {
    XForwardedFor,
    Forwarded,
}

impl From<ClientIpHeaderSetting> for ClientIpHeader {
    fn from(setting: ClientIpHeaderSetting) -> Self {
        match setting {
            ClientIpHeaderSetting::XForwardedFor => Self::XForwardedFor,
            ClientIpHeaderSetting::Forwarded => Self::Forwarded,
        }
    }
}

/// The `TrustedProxies` of `komainu-http`. Errors are prefixed with `proxy.trusted: `.
pub fn trusted_proxies(proxy: &ProxyConfig) -> Result<TrustedProxies, ConfigError> {
    TrustedProxies::new(&proxy.trusted, proxy.client_ip_header.into())
        .map(|proxies| proxies.with_client_certificates(proxy.client_cert))
        .map_err(|e| invalid(format!("proxy.trusted: {e}")))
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
    if let Err(error) = &checked {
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
    if !config.proxy.mtls_base_url.is_empty() {
        if !config.proxy.client_cert {
            return Err(invalid("proxy.mtls_base_url requires proxy.client_cert"));
        }
        checked
            .expect("checked above")
            .with_mtls_base_url(&config.proxy.mtls_base_url)
            .map_err(|e| invalid(format!("proxy.{e}")))?;
        let trimmed_len = config.proxy.mtls_base_url.trim_end_matches('/').len();
        config.proxy.mtls_base_url.truncate(trimmed_len);
    }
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

    oauth::validate_lifetimes(&config.oauth)?;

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

    metadata::validate_scopes(&config.scopes)?;
    metadata::validate_authorization_details_types(&config.authorization_details_types)?;

    clients::validate_registration(&config.registration)?;
    clients::validate_client_metadata_document(&config.client_metadata_document)?;

    if config.server.listen == config.ops.listen {
        return Err(invalid("server.listen and ops.listen must differ"));
    }

    let proxies = trusted_proxies(&config.proxy)?;
    if config.proxy.client_cert && config.proxy.trusted.is_empty() {
        return Err(invalid("proxy.client_cert requires proxy.trusted"));
    }
    if config.proxy.client_cert && proxies.trusts_every_address() {
        return Err(invalid(
            "proxy.client_cert cannot be used with a /0 range in proxy.trusted",
        ));
    }
    if proxies.trusts_every_address() {
        tracing::warn!(
            "proxy.trusted contains a /0 range; any peer of that address family can set the client address"
        );
    }

    if tls_client_auth_trust_anchors(&config.oauth)?.is_some() && !config.proxy.client_cert {
        tracing::warn!(
            "oauth.tls_client_auth_trust_anchors is set but proxy.client_cert is false; tls_client_auth is unavailable"
        );
    }
    oauth::validate_extension_points(&config.oauth)?;
    oauth::validate_device_authorization(&config.device_authorization)?;
    oauth::validate_signing(&config.signing)?;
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
