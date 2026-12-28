//! `GET /.well-known/oauth-authorization-server` (RFC 8414).

use axum::extract::State;
use axum::http::header::{ACCESS_CONTROL_ALLOW_ORIGIN, CACHE_CONTROL, CONTENT_TYPE, PRAGMA};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use komainu_application::ServerCapabilities;
use serde::Serialize;
use url::Url;

use crate::oauth_error::JSON_CONTENT_TYPE;
use crate::state::{AppState, HttpConfig};

/// RFC 8705 §5: the endpoints a client reaches with mutual TLS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct MtlsEndpointAliases {
    pub token_endpoint: String,
    pub revocation_endpoint: String,
    pub introspection_endpoint: String,
    pub pushed_authorization_request_endpoint: String,
    /// RFC 8628 §4. Set while the Device Authorization Grant is on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_authorization_endpoint: Option<String>,
}

/// RFC 8414 authorization server metadata, serialized as the response body.
///
/// Field names are the RFC 8414 / RFC 7009 / RFC 7636 / RFC 7662 / RFC 9396 / RFC 9449 / RFC 9701
/// member names. It implements [`IntoResponse`], so an embedder can return it from its own route (for example when
/// the issuer has a path, see `komainu::Komainu::metadata`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct AuthorizationServerMetadata {
    pub issuer: String,
    /// Set when signing keys are enabled (see `AppState::with_signing_keys`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    /// RFC 7591 §3. Set when dynamic client registration is enabled (see
    /// `AppState::with_registration`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registration_endpoint: Option<String>,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub revocation_endpoint: String,
    pub introspection_endpoint: String,
    /// RFC 8628 §4. Set while the Device Authorization Grant is on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_authorization_endpoint: Option<String>,
    /// RFC 9126 §5. Always set.
    pub pushed_authorization_request_endpoint: String,
    /// RFC 9126 §5: `ApplicationConfig::require_pushed_authorization_requests`.
    pub require_pushed_authorization_requests: bool,
    /// RFC 9101 §10.5: `ApplicationConfig::require_signed_request_object`. Always set.
    pub require_signed_request_object: bool,
    pub response_types_supported: Vec<&'static str>,
    pub response_modes_supported: Vec<&'static str>,
    pub grant_types_supported: Vec<String>,
    pub token_endpoint_auth_methods_supported: Vec<String>,
    pub revocation_endpoint_auth_methods_supported: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub token_endpoint_auth_signing_alg_values_supported: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub revocation_endpoint_auth_signing_alg_values_supported: Vec<String>,
    pub introspection_endpoint_auth_methods_supported: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub introspection_endpoint_auth_signing_alg_values_supported: Vec<String>,
    /// RFC 9701 §7. The `[signing]` algorithms; empty (and omitted) when signing is off.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub introspection_signing_alg_values_supported: Vec<&'static str>,
    /// RFC 9701 §7. The `alg` values of an encrypted introspection response; present with the
    /// signing algorithms.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub introspection_encryption_alg_values_supported: Vec<&'static str>,
    /// RFC 9701 §7. The `enc` values of an encrypted introspection response.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub introspection_encryption_enc_values_supported: Vec<&'static str>,
    /// JARM §4. The `[signing]` algorithms; empty (and omitted) when signing is off.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub authorization_signing_alg_values_supported: Vec<&'static str>,
    pub code_challenge_methods_supported: Vec<&'static str>,
    /// Always `true` (RFC 9207). Serialized after `code_challenge_methods_supported`.
    pub authorization_response_iss_parameter_supported: bool,
    /// RFC 9449 §5.1. The algorithms of a DPoP proof; always present.
    pub dpop_signing_alg_values_supported: Vec<&'static str>,
    /// RFC 8705 §3.3: `true` when access tokens can be bound to a client certificate
    /// (`proxy.client_cert`); omitted otherwise.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub tls_client_certificate_bound_access_tokens: bool,
    /// RFC 8705 §5. Set when `ServerCapabilities::mtls_base_url` is set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtls_endpoint_aliases: Option<MtlsEndpointAliases>,
    /// RFC 8414 §2 / RFC 9101 §4: the algorithms of a request object at `/par`. Always set.
    pub request_object_signing_alg_values_supported: Vec<&'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub scopes_supported: Vec<String>,
    /// RFC 9396 §10. The types the `AuthorizationDetailsPolicy` supports; omitted when it
    /// supports none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub authorization_details_types_supported: Vec<String>,
    /// draft-ietf-oauth-client-id-metadata-document-03 §5. `true` when client ID metadata
    /// documents are enabled (see `AppState::with_client_metadata_document`); omitted otherwise.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub client_id_metadata_document_supported: bool,
    /// OID4VCI 1.0 §12.3. `false` when the Pre-Authorized Code grant is in
    /// `grant_types_supported` (anonymous access is never allowed); omitted otherwise.
    #[serde(
        rename = "pre-authorized_grant_anonymous_access_supported",
        skip_serializing_if = "Option::is_none"
    )]
    pub pre_authorized_grant_anonymous_access_supported: Option<bool>,
    /// RFC 8414 §2. From `MetadataConfig::service_documentation`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_documentation: Option<String>,
    /// RFC 8414 §2. From `MetadataConfig::ui_locales_supported`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ui_locales_supported: Vec<String>,
    /// RFC 8414 §2. From `MetadataConfig::op_policy_uri`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op_policy_uri: Option<String>,
    /// RFC 8414 §2. From `MetadataConfig::op_tos_uri`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op_tos_uri: Option<String>,
    /// The members the registered `ExtensionClientAuth`s add (`TokenService::extension_metadata`).
    #[serde(flatten)]
    pub extensions: serde_json::Map<String, serde_json::Value>,
}

impl AuthorizationServerMetadata {
    /// Builds the metadata. The issuer is `config.public_base_url()` and the endpoints are
    /// that URL followed by `/authorize`, `/token`, `/revoke`, `/introspect` and `/par`.
    pub fn new(config: &HttpConfig, capabilities: &ServerCapabilities) -> Self {
        let issuer = config.public_base_url().to_owned();
        Self {
            authorization_endpoint: format!("{issuer}/authorize"),
            token_endpoint: format!("{issuer}/token"),
            revocation_endpoint: format!("{issuer}/revoke"),
            introspection_endpoint: format!("{issuer}/introspect"),
            device_authorization_endpoint: capabilities
                .device_authorization
                .then(|| format!("{issuer}/device_authorization")),
            pushed_authorization_request_endpoint: format!("{issuer}/par"),
            require_pushed_authorization_requests: capabilities
                .require_pushed_authorization_requests,
            require_signed_request_object: capabilities.require_signed_request_object,
            issuer,
            jwks_uri: None,
            registration_endpoint: None,
            response_types_supported: capabilities
                .response_types
                .iter()
                .map(|v| v.as_str())
                .collect(),
            response_modes_supported: capabilities
                .response_modes
                .iter()
                .map(|v| v.as_str())
                .collect(),
            grant_types_supported: capabilities
                .grant_types
                .iter()
                .map(|v| v.as_str().to_owned())
                .collect(),
            token_endpoint_auth_methods_supported: capabilities
                .token_endpoint_auth_methods
                .iter()
                .map(|v| v.as_str().to_owned())
                .collect(),
            revocation_endpoint_auth_methods_supported: capabilities
                .revocation_endpoint_auth_methods
                .iter()
                .map(|v| v.as_str().to_owned())
                .collect(),
            token_endpoint_auth_signing_alg_values_supported: capabilities
                .token_endpoint_auth_signing_algs
                .iter()
                .map(|v| v.as_str().to_owned())
                .chain(capabilities.extension_auth_signing_algs.iter().cloned())
                .collect(),
            revocation_endpoint_auth_signing_alg_values_supported: capabilities
                .revocation_endpoint_auth_signing_algs
                .iter()
                .map(|v| v.as_str().to_owned())
                .chain(capabilities.extension_auth_signing_algs.iter().cloned())
                .collect(),
            introspection_endpoint_auth_methods_supported: capabilities
                .introspection_endpoint_auth_methods
                .iter()
                .map(|v| v.as_str().to_owned())
                .collect(),
            introspection_endpoint_auth_signing_alg_values_supported: capabilities
                .introspection_endpoint_auth_signing_algs
                .iter()
                .map(|v| v.as_str().to_owned())
                .chain(capabilities.extension_auth_signing_algs.iter().cloned())
                .collect(),
            introspection_signing_alg_values_supported: Vec::new(),
            introspection_encryption_alg_values_supported: Vec::new(),
            introspection_encryption_enc_values_supported: Vec::new(),
            authorization_signing_alg_values_supported: Vec::new(),
            code_challenge_methods_supported: capabilities
                .code_challenge_methods
                .iter()
                .map(|v| v.as_str())
                .collect(),
            authorization_response_iss_parameter_supported: true,
            dpop_signing_alg_values_supported: capabilities
                .dpop_signing_algs
                .iter()
                .map(|v| v.as_str())
                .collect(),
            tls_client_certificate_bound_access_tokens: capabilities
                .tls_client_certificate_bound_access_tokens,
            mtls_endpoint_aliases: capabilities.mtls_base_url.as_deref().map(|base| {
                MtlsEndpointAliases {
                    token_endpoint: format!("{base}/token"),
                    revocation_endpoint: format!("{base}/revoke"),
                    introspection_endpoint: format!("{base}/introspect"),
                    pushed_authorization_request_endpoint: format!("{base}/par"),
                    device_authorization_endpoint: capabilities
                        .device_authorization
                        .then(|| format!("{base}/device_authorization")),
                }
            }),
            request_object_signing_alg_values_supported: capabilities
                .request_object_signing_algs
                .iter()
                .map(|v| v.as_str())
                .collect(),
            scopes_supported: capabilities
                .scopes
                .iter()
                .map(|v| v.as_str().to_owned())
                .collect(),
            authorization_details_types_supported: capabilities.authorization_details_types.clone(),
            client_id_metadata_document_supported: false,
            pre_authorized_grant_anonymous_access_supported: capabilities
                .grant_types
                .contains(&komainu_domain::GrantType::PreAuthorizedCode)
                .then_some(false),
            service_documentation: None,
            ui_locales_supported: Vec::new(),
            op_policy_uri: None,
            op_tos_uri: None,
            extensions: serde_json::Map::new(),
        }
    }
}

/// 200 with the JSON body, `Content-Type`, `Cache-Control: public, max-age=3600` and
/// `Access-Control-Allow-Origin: *`.
impl IntoResponse for AuthorizationServerMetadata {
    fn into_response(self) -> Response {
        metadata_response(&self)
    }
}

/// Same response as `IntoResponse`, without cloning. Used by the handler.
pub(crate) fn metadata_response(metadata: &AuthorizationServerMetadata) -> Response {
    // Plain strings and vectors of strings always serialize.
    let body = serde_json::to_vec(metadata).expect("metadata always serializes");
    json_response(body, "public, max-age=3600", false)
}

pub(crate) async fn serve(State(state): State<AppState>) -> Response {
    state.metadata_response().await
}

impl AppState {
    /// The response of `GET /.well-known/oauth-authorization-server`, including
    /// `signed_metadata` when it is enabled. For embedders that serve the metadata from their
    /// own route (for example when the issuer has a path).
    ///
    /// When `signed_metadata` cannot be produced the response is still 200 with the unsigned
    /// body, but with `Cache-Control: no-store` and `Pragma: no-cache`.
    pub async fn metadata_response(&self) -> Response {
        let metadata = &*self.metadata;
        let Some(signer) = &self.metadata_signer else {
            return metadata_response(metadata);
        };
        match signer.get_or_sign(&metadata.issuer, metadata).await {
            Ok(signed) => {
                #[derive(Serialize)]
                struct Signed<'a> {
                    #[serde(flatten)]
                    metadata: &'a AuthorizationServerMetadata,
                    signed_metadata: &'a str,
                }
                let body = serde_json::to_vec(&Signed {
                    metadata,
                    signed_metadata: &signed,
                })
                .expect("metadata always serializes");
                json_response(body, "public, max-age=3600", false)
            }
            Err(error) => {
                tracing::warn!(error = %error, "signed metadata could not be produced");
                let body = serde_json::to_vec(metadata).expect("metadata always serializes");
                json_response(body, "no-store", true)
            }
        }
    }
}

fn json_response(body: Vec<u8>, cache_control: &'static str, pragma: bool) -> Response {
    let mut response = (
        StatusCode::OK,
        [
            (CONTENT_TYPE, HeaderValue::from_static(JSON_CONTENT_TYPE)),
            (CACHE_CONTROL, HeaderValue::from_static(cache_control)),
            (ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*")),
        ],
        body,
    )
        .into_response();
    if pragma {
        response
            .headers_mut()
            .insert(PRAGMA, HeaderValue::from_static("no-cache"));
    }
    response
}

/// Optional members of the authorization server metadata. The default publishes no extra
/// member, publishes `scopes_supported` and does not sign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataConfig {
    service_documentation: Option<Url>,
    op_policy_uri: Option<Url>,
    op_tos_uri: Option<Url>,
    ui_locales_supported: Vec<String>,
    publish_scopes: bool,
    signed_metadata: bool,
}

impl Default for MetadataConfig {
    fn default() -> Self {
        Self::new()
    }
}

fn check_scheme(url: &Url) -> Result<(), MetadataConfigError> {
    if matches!(url.scheme(), "http" | "https") {
        Ok(())
    } else {
        Err(MetadataConfigError::InvalidDocumentUrl)
    }
}

/// Simplified BCP 47 shape: `-` separated subtags of 1 to 8 ASCII alphanumerics, the first
/// one 2 to 8 ASCII letters.
fn is_well_formed_tag(tag: &str) -> bool {
    let mut subtags = tag.split('-');
    let first = subtags.next().unwrap_or("");
    (2..=8).contains(&first.len())
        && first.bytes().all(|b| b.is_ascii_alphabetic())
        && subtags
            .all(|s| (1..=8).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric()))
}

impl MetadataConfig {
    /// No optional member, `publish_scopes = true`, `signed_metadata = false`.
    pub fn new() -> Self {
        Self {
            service_documentation: None,
            op_policy_uri: None,
            op_tos_uri: None,
            ui_locales_supported: Vec::new(),
            publish_scopes: true,
            signed_metadata: false,
        }
    }

    /// Sets `service_documentation`, replacing an earlier value.
    ///
    /// # Errors
    ///
    /// `InvalidDocumentUrl` unless the scheme is `http` or `https`.
    pub fn with_service_documentation(mut self, url: Url) -> Result<Self, MetadataConfigError> {
        check_scheme(&url)?;
        self.service_documentation = Some(url);
        Ok(self)
    }

    /// Sets `op_policy_uri`. Same rules as [`MetadataConfig::with_service_documentation`].
    ///
    /// # Errors
    ///
    /// `InvalidDocumentUrl` unless the scheme is `http` or `https`.
    pub fn with_op_policy_uri(mut self, url: Url) -> Result<Self, MetadataConfigError> {
        check_scheme(&url)?;
        self.op_policy_uri = Some(url);
        Ok(self)
    }

    /// Sets `op_tos_uri`. Same rules as [`MetadataConfig::with_service_documentation`].
    ///
    /// # Errors
    ///
    /// `InvalidDocumentUrl` unless the scheme is `http` or `https`.
    pub fn with_op_tos_uri(mut self, url: Url) -> Result<Self, MetadataConfigError> {
        check_scheme(&url)?;
        self.op_tos_uri = Some(url);
        Ok(self)
    }

    /// Sets `ui_locales_supported` (replacing an earlier value), keeping order and case.
    /// An empty list omits the member.
    ///
    /// # Errors
    ///
    /// `InvalidUiLocale(tag)` for a tag that is not well-formed (`-` separated subtags of 1 to
    /// 8 ASCII alphanumerics, the first one 2 to 8 ASCII letters);
    /// `DuplicateUiLocale(tag)` for the second of two tags that are equal ignoring ASCII case.
    pub fn with_ui_locales_supported<I, S>(mut self, tags: I) -> Result<Self, MetadataConfigError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut accepted: Vec<String> = Vec::new();
        for tag in tags {
            let tag = tag.into();
            if !is_well_formed_tag(&tag) {
                return Err(MetadataConfigError::InvalidUiLocale(tag));
            }
            if accepted.iter().any(|t| t.eq_ignore_ascii_case(&tag)) {
                return Err(MetadataConfigError::DuplicateUiLocale(tag));
            }
            accepted.push(tag);
        }
        self.ui_locales_supported = accepted;
        Ok(self)
    }

    /// `false` omits `scopes_supported`. Default `true`.
    #[must_use]
    pub fn with_publish_scopes(mut self, publish: bool) -> Self {
        self.publish_scopes = publish;
        self
    }

    /// `true` adds `signed_metadata` when signing keys are given
    /// (`AppState::with_signing_keys`). Default `false`.
    #[must_use]
    pub fn with_signed_metadata(mut self, enabled: bool) -> Self {
        self.signed_metadata = enabled;
        self
    }

    /// The `service_documentation` URL.
    pub fn service_documentation(&self) -> Option<&Url> {
        self.service_documentation.as_ref()
    }

    /// The `op_policy_uri` URL.
    pub fn op_policy_uri(&self) -> Option<&Url> {
        self.op_policy_uri.as_ref()
    }

    /// The `op_tos_uri` URL.
    pub fn op_tos_uri(&self) -> Option<&Url> {
        self.op_tos_uri.as_ref()
    }

    /// The `ui_locales_supported` tags.
    pub fn ui_locales_supported(&self) -> &[String] {
        &self.ui_locales_supported
    }

    /// Whether `scopes_supported` is published.
    pub fn publish_scopes(&self) -> bool {
        self.publish_scopes
    }

    /// Whether `signed_metadata` is requested.
    pub fn signed_metadata(&self) -> bool {
        self.signed_metadata
    }
}

/// Why a [`MetadataConfig`] value was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MetadataConfigError {
    /// A documentation, policy or terms of service URL is not `http` or `https`.
    #[error("documentation, policy and terms of service URLs must be http or https")]
    InvalidDocumentUrl,
    /// A `ui_locales_supported` tag is not well-formed.
    #[error("not a well-formed language tag: {0:?}")]
    InvalidUiLocale(String),
    /// A `ui_locales_supported` tag repeats an earlier one (ignoring ASCII case).
    #[error("duplicate language tag: {0:?}")]
    DuplicateUiLocale(String),
}

#[cfg(test)]
mod reserved_members {
    use komainu_application::RESERVED_METADATA_MEMBERS;

    use super::*;

    /// Every member a fully populated `AuthorizationServerMetadata` serializes (other than the
    /// extensions') is reserved against `ExtensionClientAuth::metadata`.
    #[test]
    fn every_serialized_member_is_reserved() {
        let text = || "x".to_owned();
        // No `..`: a new field must be filled here, so that it is checked too.
        let m = AuthorizationServerMetadata {
            issuer: text(),
            jwks_uri: Some(text()),
            registration_endpoint: Some(text()),
            authorization_endpoint: text(),
            token_endpoint: text(),
            revocation_endpoint: text(),
            introspection_endpoint: text(),
            device_authorization_endpoint: Some(text()),
            pushed_authorization_request_endpoint: text(),
            require_pushed_authorization_requests: true,
            require_signed_request_object: true,
            response_types_supported: vec!["x"],
            response_modes_supported: vec!["x"],
            grant_types_supported: vec![text()],
            token_endpoint_auth_methods_supported: vec![text()],
            revocation_endpoint_auth_methods_supported: vec![text()],
            token_endpoint_auth_signing_alg_values_supported: vec![text()],
            revocation_endpoint_auth_signing_alg_values_supported: vec![text()],
            introspection_endpoint_auth_methods_supported: vec![text()],
            introspection_endpoint_auth_signing_alg_values_supported: vec![text()],
            introspection_signing_alg_values_supported: vec!["x"],
            introspection_encryption_alg_values_supported: vec!["x"],
            introspection_encryption_enc_values_supported: vec!["x"],
            authorization_signing_alg_values_supported: vec!["x"],
            code_challenge_methods_supported: vec!["x"],
            authorization_response_iss_parameter_supported: true,
            dpop_signing_alg_values_supported: vec!["x"],
            tls_client_certificate_bound_access_tokens: true,
            mtls_endpoint_aliases: Some(MtlsEndpointAliases {
                token_endpoint: text(),
                revocation_endpoint: text(),
                introspection_endpoint: text(),
                pushed_authorization_request_endpoint: text(),
                device_authorization_endpoint: Some(text()),
            }),
            request_object_signing_alg_values_supported: vec!["x"],
            scopes_supported: vec![text()],
            authorization_details_types_supported: vec![text()],
            client_id_metadata_document_supported: true,
            pre_authorized_grant_anonymous_access_supported: Some(true),
            service_documentation: Some(text()),
            ui_locales_supported: vec![text()],
            op_policy_uri: Some(text()),
            op_tos_uri: Some(text()),
            extensions: serde_json::Map::new(),
        };
        let value = serde_json::to_value(&m).unwrap();
        let members = value.as_object().unwrap();
        // `signed_metadata` is added only when the response is built.
        let mut serialized: std::collections::BTreeSet<&str> =
            members.keys().map(String::as_str).collect();
        serialized.insert("signed_metadata");
        let reserved: std::collections::BTreeSet<&str> =
            RESERVED_METADATA_MEMBERS.iter().copied().collect();
        assert_eq!(serialized, reserved);
    }
}
