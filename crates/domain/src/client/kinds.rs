use std::str::FromStr;
use std::sync::Arc;

use crate::error::DomainError;

/// How the token endpoint issues access tokens to a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AccessTokenFormat {
    /// A random opaque string (43 characters).
    #[default]
    Opaque,
    /// An RFC 9068 JWT.
    Jwt,
}

impl AccessTokenFormat {
    /// "opaque" / "jwt"
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Opaque => "opaque",
            Self::Jwt => "jwt",
        }
    }
}

impl FromStr for AccessTokenFormat {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "opaque" => Ok(Self::Opaque),
            "jwt" => Ok(Self::Jwt),
            _ => Err(DomainError::invalid("access_token_format", "unknown value")),
        }
    }
}

/// A `response_mode` value komainu supports (JARM §2.3; `response_type` is always `code`).
///
/// Not the same type as `komainu_application::ResponseMode`, which lists what the server
/// advertises.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ResponseMode {
    /// `query` (RFC 6749 §4.1.2).
    Query,
    /// `query.jwt` (JARM §2.3.1).
    QueryJwt,
    /// `jwt` (JARM §2.3.4): `query.jwt` for `response_type=code`.
    Jwt,
}

impl ResponseMode {
    /// "query" | "query.jwt" | "jwt"
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::QueryJwt => "query.jwt",
            Self::Jwt => "jwt",
        }
    }

    /// True for `QueryJwt` and `Jwt`.
    pub fn is_jwt(&self) -> bool {
        matches!(self, Self::QueryJwt | Self::Jwt)
    }
}

impl FromStr for ResponseMode {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "query" => Ok(Self::Query),
            "query.jwt" => Ok(Self::QueryJwt),
            "jwt" => Ok(Self::Jwt),
            _ => Err(DomainError::invalid("response_mode", "unknown value")),
        }
    }
}

/// Whether the client can keep a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ClientType {
    Confidential,
    Public,
}

impl ClientType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Confidential => "confidential",
            Self::Public => "public",
        }
    }
}

impl FromStr for ClientType {
    type Err = DomainError;
    fn from_str(s: &str) -> Result<Self, DomainError> {
        match s {
            "confidential" => Ok(Self::Confidential),
            "public" => Ok(Self::Public),
            _ => Err(DomainError::invalid("client_type", "unknown value")),
        }
    }
}

/// The name of an extension (a grant type or a client authentication method added through
/// the public extension traits). 1 to 255 bytes of printable ASCII (U+0021..U+007E).
///
/// Whether the name is a registered extension is not decided here; the application layer
/// checks that.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ExtensionName(Arc<str>);

impl ExtensionName {
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let value = value.into();
        if value.is_empty() || value.len() > 255 {
            return Err(DomainError::invalid(
                "extension_name",
                "must be 1 to 255 bytes",
            ));
        }
        if !value.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err(DomainError::invalid(
                "extension_name",
                "must be printable ASCII without spaces",
            ));
        }
        Ok(Self(Arc::from(value)))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A grant type the client may use.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GrantType {
    AuthorizationCode,
    ClientCredentials,
    RefreshToken,
    /// RFC 7523 §2.1.
    JwtBearer,
    /// OID4VCI 1.0 §3.5. `urn:ietf:params:oauth:grant-type:pre-authorized_code`.
    PreAuthorizedCode,
    /// RFC 8628. `urn:ietf:params:oauth:grant-type:device_code`.
    DeviceCode,
    /// A grant added through `ExtensionGrant`.
    Extension(ExtensionName),
}

impl GrantType {
    pub fn as_str(&self) -> &str {
        match self {
            Self::AuthorizationCode => "authorization_code",
            Self::ClientCredentials => "client_credentials",
            Self::RefreshToken => "refresh_token",
            Self::JwtBearer => "urn:ietf:params:oauth:grant-type:jwt-bearer",
            Self::PreAuthorizedCode => "urn:ietf:params:oauth:grant-type:pre-authorized_code",
            Self::DeviceCode => "urn:ietf:params:oauth:grant-type:device_code",
            Self::Extension(name) => name.as_str(),
        }
    }
}

impl GrantType {
    /// Parses an untrusted name, accepting only the grant types a client can be registered
    /// with today. Extension names and `pre-authorized_code` are rejected as `unknown value`
    /// until the application checks them against a registry.
    pub fn parse_builtin(s: &str) -> Result<Self, DomainError> {
        match s.parse()? {
            Self::Extension(_) | Self::PreAuthorizedCode => {
                Err(DomainError::invalid("grant_type", "unknown value"))
            }
            grant => Ok(grant),
        }
    }
}

impl FromStr for GrantType {
    type Err = DomainError;
    fn from_str(s: &str) -> Result<Self, DomainError> {
        match s {
            "authorization_code" => Ok(Self::AuthorizationCode),
            "client_credentials" => Ok(Self::ClientCredentials),
            "refresh_token" => Ok(Self::RefreshToken),
            "urn:ietf:params:oauth:grant-type:jwt-bearer" => Ok(Self::JwtBearer),
            "urn:ietf:params:oauth:grant-type:pre-authorized_code" => Ok(Self::PreAuthorizedCode),
            "urn:ietf:params:oauth:grant-type:device_code" => Ok(Self::DeviceCode),
            _ => ExtensionName::new(s)
                .map(Self::Extension)
                .map_err(|_| DomainError::invalid("grant_type", "unknown value")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ClientStatus {
    Active,
    Disabled,
    /// Logically deleted (irreversible); purged later.
    Deleted,
}

impl ClientStatus {
    /// The string stored in databases and exchanged in wire formats.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Disabled => "disabled",
            Self::Deleted => "deleted",
        }
    }
}

impl FromStr for ClientStatus {
    type Err = DomainError;
    fn from_str(s: &str) -> Result<Self, DomainError> {
        match s {
            "active" => Ok(Self::Active),
            "disabled" => Ok(Self::Disabled),
            "deleted" => Ok(Self::Deleted),
            _ => Err(DomainError::invalid("client_status", "unknown value")),
        }
    }
}

/// Who created the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub enum ClientOrigin {
    /// Registered by an administrator.
    #[default]
    Admin,
    /// Registered through dynamic client registration (RFC 7591).
    Dynamic,
    /// Resolved from a client ID metadata document
    /// (draft-ietf-oauth-client-id-metadata-document-03).
    MetadataDocument,
}

impl ClientOrigin {
    /// The string stored in databases.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Dynamic => "dynamic",
            Self::MetadataDocument => "metadata_document",
        }
    }
}

impl FromStr for ClientOrigin {
    type Err = DomainError;
    fn from_str(s: &str) -> Result<Self, DomainError> {
        match s {
            "admin" => Ok(Self::Admin),
            "dynamic" => Ok(Self::Dynamic),
            "metadata_document" => Ok(Self::MetadataDocument),
            _ => Err(DomainError::invalid("client_origin", "unknown value")),
        }
    }
}
