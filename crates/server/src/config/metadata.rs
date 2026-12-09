//! `[metadata]`, `[[scopes]]` and `[[authorization_details_types]]`.

use std::collections::BTreeSet;

use komainu::domain::{AuthorizationDetailType, ScopeToken};
use komainu::http::{MetadataConfig, MetadataConfigError, Url};
use serde::Deserialize;

use super::{ConfigError, invalid};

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

/// Checks the `[[scopes]]` entries.
pub(super) fn validate_scopes(scopes: &[ScopeConfig]) -> Result<(), ConfigError> {
    let mut seen = BTreeSet::new();
    for scope in scopes {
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
    Ok(())
}

/// Checks the `[[authorization_details_types]]` entries.
pub(super) fn validate_authorization_details_types(
    types: &[AuthorizationDetailsTypeConfig],
) -> Result<(), ConfigError> {
    let mut seen_types = BTreeSet::new();
    for definition in types {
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
    Ok(())
}
