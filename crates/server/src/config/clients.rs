//! `[clients]`, `[registration]` and `[client_metadata_document]`.

use komainu::application::{HostPattern, RegistrationMode};
use komainu::domain::{
    AccessTokenFormat, AuthorizationDetailType, ResourceUri, ScopeToken, SigningAlgorithm,
};
use serde::Deserialize;

use super::oauth::{MAX_DURATION_SECS, access_token_parts, detail_types};
use super::{ConfigError, invalid};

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

pub(super) fn validate_registration(registration: &RegistrationConfig) -> Result<(), ConfigError> {
    registration_parts(registration).map(|_| ())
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

/// Checks `[client_metadata_document]`.
pub(super) fn validate_client_metadata_document(
    config: &ClientMetadataDocumentConfig,
) -> Result<(), ConfigError> {
    client_metadata_document_parts(config).map(|_| ())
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
