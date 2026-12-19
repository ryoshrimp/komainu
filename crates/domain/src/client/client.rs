use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;

use ddd_toolkit::{AggregateRoot, Entity};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use time::OffsetDateTime;

use super::event::ClientEvent;
use crate::error::DomainError;
use crate::{
    AuthorizationDetailType, ClientId, ClientKeys, ClientName, IssuerId, JweSettings, OpaqueToken,
    Origin, RedirectUri, ResourceUri, ScopeSet, SigningAlgorithm, TokenHash,
};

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

/// The security profile of a client (FAPI mode). `None` on a client: no profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SecurityProfile {
    /// FAPI 2.0 Security Profile.
    Fapi2,
}

impl SecurityProfile {
    /// The authentication method of a FAPI client.
    pub const FAPI2_AUTH_METHOD: TokenEndpointAuthMethod = TokenEndpointAuthMethod::PrivateKeyJwt;
    /// The authentication methods a FAPI client may use; `FAPI2_AUTH_METHOD` is the default.
    pub const FAPI2_AUTH_METHODS: [TokenEndpointAuthMethod; 3] = [
        TokenEndpointAuthMethod::PrivateKeyJwt,
        TokenEndpointAuthMethod::TlsClientAuth,
        TokenEndpointAuthMethod::SelfSignedTlsClientAuth,
    ];
    /// `require_pushed_authorization_requests` of a FAPI client.
    pub const FAPI2_REQUIRE_PUSHED_AUTHORIZATION_REQUESTS: bool = true;
    /// The JWS algorithm of the access tokens, introspection responses and authorization
    /// responses of a FAPI client.
    pub const FAPI2_SIGNING_ALG: SigningAlgorithm = SigningAlgorithm::Es256;
    /// The longest lifetime of an authorization code issued to a FAPI client, in seconds.
    pub const FAPI2_MAX_CODE_TTL_SECS: i64 = 60;
    /// The longest `expires_in` of a `request_uri` pushed by a FAPI client, in seconds.
    pub const FAPI2_MAX_REQUEST_URI_TTL_SECS: i64 = 599;
    /// The smallest DPoP proof `iat` leeway applied to a FAPI client, in seconds.
    pub const FAPI2_MIN_DPOP_IAT_LEEWAY_SECS: u64 = 10;
    /// The largest DPoP proof `iat` leeway applied to a FAPI client, in seconds.
    pub const FAPI2_MAX_DPOP_IAT_LEEWAY_SECS: u64 = 60;

    /// `(dpop_bound_access_tokens, tls_client_certificate_bound_access_tokens)` of a FAPI client
    /// that is registered with `method`, filling the omitted values.
    ///
    /// The default is `(false, true)` for a mutual TLS method and `(true, false)` for any other.
    /// Setting one value to `false` while omitting the other keeps the other's default. A result
    /// of `(false, false)` is not rejected here; the client invariants do that.
    pub fn fapi2_sender_constraint(
        method: &TokenEndpointAuthMethod,
        dpop: Option<bool>,
        certificate: Option<bool>,
    ) -> (bool, bool) {
        let mtls = matches!(
            method,
            TokenEndpointAuthMethod::TlsClientAuth
                | TokenEndpointAuthMethod::SelfSignedTlsClientAuth
        );
        let (default_dpop, default_certificate) = (!mtls, mtls);
        match (dpop, certificate) {
            (None, None) => (default_dpop, default_certificate),
            (Some(true), None) => (true, false),
            (None, Some(true)) => (false, true),
            (Some(false), None) => (false, default_certificate),
            (None, Some(false)) => (default_dpop, false),
            (Some(dpop), Some(certificate)) => (dpop, certificate),
        }
    }

    /// "fapi2"
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Fapi2 => "fapi2",
        }
    }
}

impl FromStr for SecurityProfile {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "fapi2" => Ok(Self::Fapi2),
            _ => Err(DomainError::invalid("security_profile", "unknown value")),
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

/// How the client authenticates at the token endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TokenEndpointAuthMethod {
    ClientSecretBasic,
    ClientSecretPost,
    None,
    /// RFC 7523 §2.2.
    PrivateKeyJwt,
    /// RFC 8705 §2.1: PKI mutual TLS.
    TlsClientAuth,
    /// RFC 8705 §2.2: self-signed certificate mutual TLS.
    SelfSignedTlsClientAuth,
    /// A method added through `ExtensionClientAuth`.
    Extension(ExtensionName),
}

impl TokenEndpointAuthMethod {
    pub fn as_str(&self) -> &str {
        match self {
            Self::ClientSecretBasic => "client_secret_basic",
            Self::ClientSecretPost => "client_secret_post",
            Self::None => "none",
            Self::PrivateKeyJwt => "private_key_jwt",
            Self::TlsClientAuth => "tls_client_auth",
            Self::SelfSignedTlsClientAuth => "self_signed_tls_client_auth",
            Self::Extension(name) => name.as_str(),
        }
    }
}

impl TokenEndpointAuthMethod {
    /// Parses an untrusted name, accepting only the built-in methods. Extension names are
    /// rejected as `unknown value` until the application checks them against a registry.
    pub fn parse_builtin(s: &str) -> Result<Self, DomainError> {
        match s.parse()? {
            Self::Extension(_) => Err(DomainError::invalid(
                "token_endpoint_auth_method",
                "unknown value",
            )),
            method => Ok(method),
        }
    }
}

impl FromStr for TokenEndpointAuthMethod {
    type Err = DomainError;
    fn from_str(s: &str) -> Result<Self, DomainError> {
        match s {
            "client_secret_basic" => Ok(Self::ClientSecretBasic),
            "client_secret_post" => Ok(Self::ClientSecretPost),
            "none" => Ok(Self::None),
            "private_key_jwt" => Ok(Self::PrivateKeyJwt),
            "tls_client_auth" => Ok(Self::TlsClientAuth),
            "self_signed_tls_client_auth" => Ok(Self::SelfSignedTlsClientAuth),
            _ => ExtensionName::new(s)
                .map(Self::Extension)
                .map_err(|_| DomainError::invalid("token_endpoint_auth_method", "unknown value")),
        }
    }
}

/// The certificate field a `tls_client_auth` client is identified by (RFC 8705 §2.1.2).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TlsClientAuthSubject {
    /// `tls_client_auth_subject_dn`: the expected subject DN (RFC 4514 string).
    SubjectDn(String),
    /// `tls_client_auth_san_dns`: a dNSName SAN.
    SanDns(String),
    /// `tls_client_auth_san_uri`: a uniformResourceIdentifier SAN.
    SanUri(String),
    /// `tls_client_auth_san_ip`: an iPAddress SAN.
    SanIp(IpAddr),
    /// `tls_client_auth_san_email`: an rfc822Name SAN.
    SanEmail(String),
}

impl TlsClientAuthSubject {
    /// The client metadata member, such as `tls_client_auth_subject_dn`.
    pub const MEMBERS: [&'static str; 5] = [
        "tls_client_auth_subject_dn",
        "tls_client_auth_san_dns",
        "tls_client_auth_san_uri",
        "tls_client_auth_san_ip",
        "tls_client_auth_san_email",
    ];

    /// Builds one from a member name of `MEMBERS` and its value.
    pub fn new(member: &str, value: &str) -> Result<Self, DomainError> {
        let index = Self::MEMBERS
            .iter()
            .position(|m| *m == member)
            .ok_or(DomainError::invalid(
                "tls_client_auth_subject",
                "unknown member",
            ))?;
        Self::build(index, value)
    }

    fn build(index: usize, value: &str) -> Result<Self, DomainError> {
        let member = Self::MEMBERS[index];
        let bad = |reason: &'static str| DomainError::InvalidValue {
            field: member,
            reason,
        };
        let printable = |v: &str| v.bytes().all(|b| (0x21..=0x7e).contains(&b));
        match index {
            0 => {
                if value.is_empty() || value.len() > 1024 {
                    return Err(bad("must be 1 to 1024 bytes"));
                }
                if value.chars().any(|c| c <= '\u{1f}' || c == '\u{7f}') {
                    return Err(bad("must not contain control characters"));
                }
                Ok(Self::SubjectDn(value.to_owned()))
            }
            1 => {
                let label_ok = |l: &str| {
                    (1..=63).contains(&l.len())
                        && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                        && !l.starts_with('-')
                        && !l.ends_with('-')
                };
                if value.is_empty()
                    || value.len() > 253
                    || !value.is_ascii()
                    || !value.split('.').all(label_ok)
                {
                    return Err(bad("must be a DNS name without wildcard"));
                }
                Ok(Self::SanDns(value.to_owned()))
            }
            2 => {
                let scheme_ok = value.split_once(':').is_some_and(|(scheme, _)| {
                    let mut chars = scheme.chars();
                    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
                        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
                });
                if value.len() > 2048 || !printable(value) || !scheme_ok {
                    return Err(bad("must be a URI"));
                }
                Ok(Self::SanUri(value.to_owned()))
            }
            3 => value
                .parse::<IpAddr>()
                .map(Self::SanIp)
                .map_err(|_| bad("must be an IP address")),
            _ => {
                let mut parts = value.split('@');
                let valid = value.len() <= 320
                    && printable(value)
                    && matches!(
                        (parts.next(), parts.next(), parts.next()),
                        (Some(l), Some(d), None) if !l.is_empty() && !d.is_empty()
                    );
                if !valid {
                    return Err(bad("must be an email address"));
                }
                Ok(Self::SanEmail(value.to_owned()))
            }
        }
    }

    fn index(&self) -> usize {
        match self {
            Self::SubjectDn(_) => 0,
            Self::SanDns(_) => 1,
            Self::SanUri(_) => 2,
            Self::SanIp(_) => 3,
            Self::SanEmail(_) => 4,
        }
    }

    /// The member name.
    pub fn member(&self) -> &'static str {
        Self::MEMBERS[self.index()]
    }

    /// The stored kind: "subject_dn", "san_dns", "san_uri", "san_ip", "san_email".
    pub fn kind(&self) -> &'static str {
        match self {
            Self::SubjectDn(_) => "subject_dn",
            Self::SanDns(_) => "san_dns",
            Self::SanUri(_) => "san_uri",
            Self::SanIp(_) => "san_ip",
            Self::SanEmail(_) => "san_email",
        }
    }

    /// Builds one from a stored kind and value.
    pub fn from_stored(kind: &str, value: &str) -> Result<Self, DomainError> {
        let index = ["subject_dn", "san_dns", "san_uri", "san_ip", "san_email"]
            .iter()
            .position(|k| *k == kind)
            .ok_or(DomainError::invalid(
                "tls_client_auth_subject",
                "unknown kind",
            ))?;
        Self::build(index, value)
    }

    /// The value as a string (an IP address in `IpAddr`'s `Display` form).
    pub fn value(&self) -> String {
        match self {
            Self::SubjectDn(v) | Self::SanDns(v) | Self::SanUri(v) | Self::SanEmail(v) => v.clone(),
            Self::SanIp(ip) => ip.to_string(),
        }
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

/// BCP 47 language tag: 1 to 35 ASCII alphanumerics and '-', not starting or ending with '-'.
///
/// Stored lower-cased, so `PartialEq`, `Eq` and `Ord` compare case-insensitively. Serialized as
/// a plain string; deserialization goes through [`LanguageTag::try_new`].
#[derive(Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct LanguageTag(String);

impl LanguageTag {
    pub fn try_new(value: String) -> Result<Self, DomainError> {
        let ok = (1..=35).contains(&value.len())
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !value.starts_with('-')
            && !value.ends_with('-');
        if !ok {
            return Err(DomainError::invalid("language_tag", "not a language tag"));
        }
        Ok(Self(value.to_ascii_lowercase()))
    }

    /// The lower-cased tag.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Serialize for LanguageTag {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for LanguageTag {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::try_new(value).map_err(serde::de::Error::custom)
    }
}

/// Absolute `https` URL of at most 2000 bytes, without a fragment.
#[derive(Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct HttpsUrl(String);

impl HttpsUrl {
    pub fn try_new(value: String) -> Result<Self, DomainError> {
        let err = |reason| DomainError::invalid("https_url", reason);
        if value.len() > 2000 {
            return Err(err("longer than 2000 bytes"));
        }
        if value.contains('#') {
            return Err(err("must not contain a fragment"));
        }
        if value.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(err("whitespace or control character"));
        }
        let url = url::Url::parse(&value).map_err(|_| err("not an absolute URL"))?;
        if url.scheme() != "https" || url.host_str().is_none() {
            return Err(err("must be an https URL"));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Serialize for HttpsUrl {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for HttpsUrl {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::try_new(value).map_err(serde::de::Error::custom)
    }
}

/// Human-readable value with optional language-tagged variants (RFC 7591 §2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Localized<T> {
    /// Value of the member without a language tag.
    pub default: Option<T>,
    /// Values keyed by the lower-cased BCP 47 tag.
    pub tagged: BTreeMap<LanguageTag, T>,
}

impl<T> Default for Localized<T> {
    fn default() -> Self {
        Self {
            default: None,
            tagged: BTreeMap::new(),
        }
    }
}

/// RFC 7591 metadata that has no dedicated column. Stored as JSON.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RegistrationMetadata {
    /// `default` is always `None`; the default name lives in the `name` column only.
    pub client_name: Localized<String>,
    pub client_uri: Localized<HttpsUrl>,
    pub logo_uri: Localized<HttpsUrl>,
    pub tos_uri: Localized<HttpsUrl>,
    pub policy_uri: Localized<HttpsUrl>,
    /// 0 to 10 entries of 1 to 320 characters.
    pub contacts: Vec<String>,
    /// 1 to 255 characters.
    pub software_id: Option<String>,
    /// 1 to 255 characters.
    pub software_version: Option<String>,
    /// The software statement as received, returned unmodified (RFC 7591 §3.2.1).
    pub software_statement: Option<String>,
    /// `iss` of the verified software statement.
    pub software_statement_issuer: Option<IssuerId>,
}

/// What a dynamically registered client carries in addition to a [`NewClient`].
#[derive(Debug, Clone)]
pub struct DynamicRegistration {
    pub metadata: RegistrationMetadata,
    /// Hash of the registration access token (RFC 7592).
    pub registration_token_hash: TokenHash,
}

/// What a metadata document client carries in addition to a [`NewClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataDocumentState {
    /// The display metadata of the document (`software_statement` is always `None`).
    pub metadata: RegistrationMetadata,
    pub fetched_at: OffsetDateTime,
    /// When the cached document must be fetched again.
    pub expires_at: OffsetDateTime,
}

/// Result of [`Client::refresh_metadata_document`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetadataRefresh {
    /// Some field other than `fetched_at` / `expires_at` changed.
    pub changed: bool,
    /// The authentication method moved between `none` and `private_key_jwt`.
    pub auth_family_changed: bool,
}

/// Input of [`Client::register`].
#[derive(Debug, Clone)]
pub struct NewClient {
    pub id: ClientId,
    pub name: ClientName,
    pub client_type: ClientType,
    pub auth_method: TokenEndpointAuthMethod,
    pub redirect_uris: Vec<RedirectUri>,
    pub grant_types: BTreeSet<GrantType>,
    pub allowed_scopes: ScopeSet,
    pub default_scopes: ScopeSet,
    pub skip_consent: bool,
    pub keys: Option<ClientKeys>,
    pub allowed_origins: Vec<Origin>,
    /// Origins that may frame the login and consent screens (RFC 9700 §4.16).
    pub frame_ancestors: Vec<Origin>,
    pub access_token_format: AccessTokenFormat,
    pub access_token_audiences: Vec<ResourceUri>,
    /// RFC 9396 `type`s the client may request; unique, at most 20.
    pub authorization_details_types: Vec<AuthorizationDetailType>,
    pub access_token_signing_alg: SigningAlgorithm,
    pub introspection_allowed: bool,
    pub introspection_signed_response_alg: SigningAlgorithm,
    /// Encrypts JWT introspection responses to the client's `keys` (RFC 9701 §5). `Some` needs `keys`.
    pub introspection_encryption: Option<JweSettings>,
    pub introspection_resources: Vec<ResourceUri>,
    /// RFC 9449 `dpop_bound_access_tokens`.
    pub dpop_bound_access_tokens: bool,
    /// RFC 8705 `tls_client_certificate_bound_access_tokens`.
    pub tls_client_certificate_bound_access_tokens: bool,
    /// Requests to `/authorize` must use a `request_uri` from `/par` (RFC 9126 §6).
    pub require_pushed_authorization_requests: bool,
    /// FAPI mode. `Some` makes `check_invariants` enforce the profile's values.
    pub security_profile: Option<SecurityProfile>,
    /// The client must push a signed request object (RFC 9101 §10.5). Needs `keys`.
    pub require_signed_request_object: bool,
    /// FAPI 2.0 Message Signing §5.3.3 `response_modes`. `None`: any mode the server supports.
    /// `Some` is non-empty and has no duplicates.
    pub response_modes: Option<Vec<ResponseMode>>,
    /// JARM §3 `authorization_signed_response_alg`.
    pub authorization_signed_response_alg: SigningAlgorithm,
    /// How a `tls_client_auth` client is identified (RFC 8705 §2.1.2); `None` for other methods.
    pub tls_client_auth_subject: Option<TlsClientAuthSubject>,
}

/// Input of [`Client::update`]. `None` means "leave unchanged".
#[derive(Debug, Clone, Default)]
pub struct ClientUpdate {
    pub name: Option<ClientName>,
    pub redirect_uris: Option<Vec<RedirectUri>>,
    pub grant_types: Option<BTreeSet<GrantType>>,
    pub allowed_scopes: Option<ScopeSet>,
    pub default_scopes: Option<ScopeSet>,
    pub skip_consent: Option<bool>,
    pub auth_method: Option<TokenEndpointAuthMethod>,
    /// `Some` replaces the keys.
    pub keys: Option<ClientKeys>,
    /// `Some` replaces the allowed origins.
    pub allowed_origins: Option<Vec<Origin>>,
    /// `Some` replaces the origins that may frame the screens.
    pub frame_ancestors: Option<Vec<Origin>>,
    /// `Some` replaces the access token format.
    pub access_token_format: Option<AccessTokenFormat>,
    /// `Some` replaces the access token audiences.
    pub access_token_audiences: Option<Vec<ResourceUri>>,
    /// `Some` replaces the allowed authorization details types.
    pub authorization_details_types: Option<Vec<AuthorizationDetailType>>,
    /// `Some` replaces the access token signing algorithm.
    pub access_token_signing_alg: Option<SigningAlgorithm>,
    /// `Some` replaces the introspection permission.
    pub introspection_allowed: Option<bool>,
    /// `Some` replaces the introspection response signing algorithm.
    pub introspection_signed_response_alg: Option<SigningAlgorithm>,
    /// `Some(Some(..))` replaces the introspection response encryption, `Some(None)` removes it.
    /// Removing it also removes the `keys` of a client whose authentication method has none of
    /// its own (a secret-authenticated client); `private_key_jwt`, mutual TLS and extension clients keep them.
    pub introspection_encryption: Option<Option<JweSettings>>,
    /// `Some` replaces the resources an introspection client may introspect tokens for.
    pub introspection_resources: Option<Vec<ResourceUri>>,
    /// `Some` replaces `dpop_bound_access_tokens`.
    pub dpop_bound_access_tokens: Option<bool>,
    /// `Some` replaces `tls_client_certificate_bound_access_tokens`.
    pub tls_client_certificate_bound_access_tokens: Option<bool>,
    /// `Some` replaces whether PAR is required.
    pub require_pushed_authorization_requests: Option<bool>,
    /// `Some(Some(..))` sets the security profile, `Some(None)` removes it. Setting `fapi2`
    /// fills the omitted FAPI values; the sender constraint is filled by
    /// [`SecurityProfile::fapi2_sender_constraint`] only while the client has neither
    /// `dpop_bound_access_tokens` nor `tls_client_certificate_bound_access_tokens`.
    pub security_profile: Option<Option<SecurityProfile>>,
    /// `Some` replaces whether a signed request object is required.
    pub require_signed_request_object: Option<bool>,
    /// `Some(Some(..))` replaces the response modes, `Some(None)` removes the list (any mode).
    pub response_modes: Option<Option<Vec<ResponseMode>>>,
    /// `Some` replaces the authorization response signing algorithm.
    pub authorization_signed_response_alg: Option<SigningAlgorithm>,
    /// `Some` replaces the `tls_client_auth` subject. `None` keeps it while the method is
    /// `tls_client_auth` and removes it otherwise.
    pub tls_client_auth_subject: Option<TlsClientAuthSubject>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectUriError {
    NotRegistered,
    Missing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeError {
    NotAllowed,
    NoDefault,
}

/// A registered OAuth 2.0 client.
#[derive(Debug, Entity, AggregateRoot)]
pub struct Client {
    #[entity(id)]
    id: ClientId,
    name: ClientName,
    client_type: ClientType,
    auth_method: TokenEndpointAuthMethod,
    secret_hash: Option<TokenHash>,
    redirect_uris: Vec<RedirectUri>,
    grant_types: BTreeSet<GrantType>,
    allowed_scopes: ScopeSet,
    default_scopes: ScopeSet,
    skip_consent: bool,
    keys: Option<ClientKeys>,
    allowed_origins: Vec<Origin>,
    frame_ancestors: Vec<Origin>,
    access_token_format: AccessTokenFormat,
    access_token_audiences: Vec<ResourceUri>,
    authorization_details_types: Vec<AuthorizationDetailType>,
    access_token_signing_alg: SigningAlgorithm,
    introspection_allowed: bool,
    introspection_signed_response_alg: SigningAlgorithm,
    introspection_encryption: Option<JweSettings>,
    introspection_resources: Vec<ResourceUri>,
    dpop_bound_access_tokens: bool,
    tls_client_certificate_bound_access_tokens: bool,
    require_pushed_authorization_requests: bool,
    security_profile: Option<SecurityProfile>,
    require_signed_request_object: bool,
    response_modes: Option<Vec<ResponseMode>>,
    authorization_signed_response_alg: SigningAlgorithm,
    tls_client_auth_subject: Option<TlsClientAuthSubject>,
    status: ClientStatus,
    origin: ClientOrigin,
    registration_metadata: Option<RegistrationMetadata>,
    registration_token_hash: Option<TokenHash>,
    metadata_document: Option<MetadataDocumentState>,
    first_used_at: Option<OffsetDateTime>,
    deleted_at: Option<OffsetDateTime>,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
    #[aggregate(events)]
    events: Vec<ClientEvent>,
}

/// Persistence form of [`Client`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientRecord {
    pub id: ClientId,
    pub name: ClientName,
    pub client_type: ClientType,
    pub auth_method: TokenEndpointAuthMethod,
    pub secret_hash: Option<TokenHash>,
    pub redirect_uris: Vec<RedirectUri>,
    pub grant_types: BTreeSet<GrantType>,
    pub allowed_scopes: ScopeSet,
    pub default_scopes: ScopeSet,
    pub skip_consent: bool,
    pub keys: Option<ClientKeys>,
    pub allowed_origins: Vec<Origin>,
    pub frame_ancestors: Vec<Origin>,
    pub access_token_format: AccessTokenFormat,
    pub access_token_audiences: Vec<ResourceUri>,
    /// RFC 9396 `type`s the client may request; unique, at most 20.
    pub authorization_details_types: Vec<AuthorizationDetailType>,
    pub access_token_signing_alg: SigningAlgorithm,
    pub introspection_allowed: bool,
    pub introspection_signed_response_alg: SigningAlgorithm,
    /// Encrypts JWT introspection responses to the client's `keys` (RFC 9701 §5). `Some` needs `keys`.
    pub introspection_encryption: Option<JweSettings>,
    pub introspection_resources: Vec<ResourceUri>,
    /// RFC 9449 §5.2: every access token issued to the client is DPoP-bound.
    pub dpop_bound_access_tokens: bool,
    /// RFC 8705 §3: every access token issued to the client is bound to its certificate.
    pub tls_client_certificate_bound_access_tokens: bool,
    /// Requests to `/authorize` must use a `request_uri` from `/par` (RFC 9126 §6).
    pub require_pushed_authorization_requests: bool,
    /// FAPI mode; `None`: no profile.
    pub security_profile: Option<SecurityProfile>,
    /// The client must push a signed request object (RFC 9101 §10.5). Needs `keys`.
    pub require_signed_request_object: bool,
    /// FAPI 2.0 Message Signing §5.3.3 `response_modes`. `None`: any mode the server supports.
    pub response_modes: Option<Vec<ResponseMode>>,
    /// JARM §3 `authorization_signed_response_alg`.
    pub authorization_signed_response_alg: SigningAlgorithm,
    /// How a `tls_client_auth` client is identified (RFC 8705 §2.1.2); `None` for other methods.
    pub tls_client_auth_subject: Option<TlsClientAuthSubject>,
    pub status: ClientStatus,
    pub origin: ClientOrigin,
    /// `Some` exactly when `origin` is `Dynamic` (enforced by storage, not by `from_record`).
    /// A metadata document client keeps its display metadata in `metadata_document` instead.
    pub registration_metadata: Option<RegistrationMetadata>,
    /// `Some` exactly when `origin` is `Dynamic`.
    pub registration_token_hash: Option<TokenHash>,
    /// `Some` exactly when `origin` is `MetadataDocument` (enforced by storage, not by
    /// `from_record`).
    pub metadata_document: Option<MetadataDocumentState>,
    pub first_used_at: Option<OffsetDateTime>,
    /// `Some` exactly when `status` is `Deleted`.
    pub deleted_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

/// Drops repeated types, keeping the first of each.
fn dedup_types(types: Vec<AuthorizationDetailType>) -> Vec<AuthorizationDetailType> {
    let mut out: Vec<AuthorizationDetailType> = Vec::with_capacity(types.len());
    for t in types {
        if !out.contains(&t) {
            out.push(t);
        }
    }
    out
}

impl Client {
    /// The largest number of `access_token_audiences` a client can have.
    pub const MAX_ACCESS_TOKEN_AUDIENCES: usize = 10;
    /// The largest number of `authorization_details_types` a client can have.
    pub const MAX_AUTHORIZATION_DETAILS_TYPES: usize = 20;

    pub fn register(
        new: NewClient,
        secret_hash: Option<TokenHash>,
        now: OffsetDateTime,
    ) -> Result<Client, DomainError> {
        Self::register_with(new, secret_hash, None, None, now)
    }

    /// Registers a client through dynamic client registration (RFC 7591).
    pub fn register_dynamic(
        new: NewClient,
        secret_hash: Option<TokenHash>,
        registration: DynamicRegistration,
        now: OffsetDateTime,
    ) -> Result<Client, DomainError> {
        Self::register_with(new, secret_hash, Some(registration), None, now)
    }

    /// Registers a client resolved from a client ID metadata document. The id must be a
    /// metadata document URL and the client has no secret.
    pub fn register_from_metadata_document(
        new: NewClient,
        state: MetadataDocumentState,
        now: OffsetDateTime,
    ) -> Result<Client, DomainError> {
        Self::register_with(new, None, None, Some(state), now)
    }

    fn register_with(
        new: NewClient,
        secret_hash: Option<TokenHash>,
        registration: Option<DynamicRegistration>,
        metadata_document: Option<MetadataDocumentState>,
        now: OffsetDateTime,
    ) -> Result<Client, DomainError> {
        let origin = if registration.is_some() {
            ClientOrigin::Dynamic
        } else if metadata_document.is_some() {
            ClientOrigin::MetadataDocument
        } else {
            ClientOrigin::Admin
        };
        let (registration_metadata, registration_token_hash) = match registration {
            Some(r) => (Some(r.metadata), Some(r.registration_token_hash)),
            None => (None, None),
        };
        let mut client = Client {
            id: new.id,
            name: new.name,
            client_type: new.client_type,
            auth_method: new.auth_method,
            secret_hash,
            redirect_uris: new.redirect_uris,
            grant_types: new.grant_types,
            allowed_scopes: new.allowed_scopes,
            default_scopes: new.default_scopes,
            skip_consent: new.skip_consent,
            keys: new.keys,
            allowed_origins: new.allowed_origins,
            frame_ancestors: new.frame_ancestors,
            access_token_format: new.access_token_format,
            access_token_audiences: new.access_token_audiences,
            authorization_details_types: dedup_types(new.authorization_details_types),
            access_token_signing_alg: new.access_token_signing_alg,
            introspection_allowed: new.introspection_allowed,
            introspection_signed_response_alg: new.introspection_signed_response_alg,
            introspection_encryption: new.introspection_encryption,
            introspection_resources: new.introspection_resources,
            dpop_bound_access_tokens: new.dpop_bound_access_tokens,
            tls_client_certificate_bound_access_tokens: new
                .tls_client_certificate_bound_access_tokens,
            require_pushed_authorization_requests: new.require_pushed_authorization_requests,
            security_profile: new.security_profile,
            require_signed_request_object: new.require_signed_request_object,
            response_modes: new.response_modes,
            authorization_signed_response_alg: new.authorization_signed_response_alg,
            tls_client_auth_subject: new.tls_client_auth_subject,
            status: ClientStatus::Active,
            origin,
            registration_metadata,
            registration_token_hash,
            metadata_document,
            first_used_at: None,
            deleted_at: None,
            created_at: now,
            updated_at: now,
            events: Vec::new(),
        };
        client.check_invariants()?;
        let client_id = client.id.clone();
        client.record_event(ClientEvent::Registered {
            client_id,
            occurred_at: now,
        });
        Ok(client)
    }

    /// RFC 7592 PUT. Replaces every field of `new` except `id` (which must equal the current
    /// one). The secret, origin, status and `created_at` are kept; `keys: None` removes the
    /// keys. Only a live dynamic client can be replaced, and neither the client type nor the
    /// family of the authentication method (secret / `none` / `private_key_jwt`) may change.
    pub fn replace_registration(
        &mut self,
        new: NewClient,
        registration: DynamicRegistration,
        now: OffsetDateTime,
    ) -> Result<(), DomainError> {
        self.ensure_not_deleted()?;
        if self.origin != ClientOrigin::Dynamic {
            return Err(DomainError::InvalidState("client is not dynamic"));
        }
        if new.id != self.id {
            return Err(DomainError::invalid("client_id", "must not change"));
        }
        self.ensure_security_profile_kept(new.security_profile)?;
        if new.client_type != self.client_type {
            return Err(DomainError::invalid("client_type", "must not change"));
        }
        let family = |m: &TokenEndpointAuthMethod| match m {
            TokenEndpointAuthMethod::ClientSecretBasic
            | TokenEndpointAuthMethod::ClientSecretPost => 0,
            TokenEndpointAuthMethod::None => 1,
            TokenEndpointAuthMethod::PrivateKeyJwt
            | TokenEndpointAuthMethod::TlsClientAuth
            | TokenEndpointAuthMethod::SelfSignedTlsClientAuth => 2,
            TokenEndpointAuthMethod::Extension(_) => 3,
        };
        if family(&new.auth_method) != family(&self.auth_method) {
            return Err(DomainError::invalid(
                "token_endpoint_auth_method",
                "cannot change between secret, none, private_key_jwt and extension methods",
            ));
        }
        let mut next = Client {
            id: new.id,
            name: new.name,
            client_type: new.client_type,
            auth_method: new.auth_method,
            secret_hash: self.secret_hash,
            redirect_uris: new.redirect_uris,
            grant_types: new.grant_types,
            allowed_scopes: new.allowed_scopes,
            default_scopes: new.default_scopes,
            skip_consent: new.skip_consent,
            keys: new.keys,
            allowed_origins: new.allowed_origins,
            frame_ancestors: new.frame_ancestors,
            access_token_format: new.access_token_format,
            access_token_audiences: new.access_token_audiences,
            authorization_details_types: dedup_types(new.authorization_details_types),
            access_token_signing_alg: new.access_token_signing_alg,
            introspection_allowed: new.introspection_allowed,
            introspection_signed_response_alg: new.introspection_signed_response_alg,
            introspection_encryption: new.introspection_encryption,
            introspection_resources: new.introspection_resources,
            dpop_bound_access_tokens: new.dpop_bound_access_tokens,
            tls_client_certificate_bound_access_tokens: new
                .tls_client_certificate_bound_access_tokens,
            require_pushed_authorization_requests: new.require_pushed_authorization_requests,
            security_profile: new.security_profile,
            require_signed_request_object: new.require_signed_request_object,
            response_modes: new.response_modes,
            authorization_signed_response_alg: new.authorization_signed_response_alg,
            tls_client_auth_subject: new.tls_client_auth_subject,
            status: self.status,
            origin: self.origin,
            registration_metadata: Some(registration.metadata),
            registration_token_hash: Some(registration.registration_token_hash),
            metadata_document: None,
            first_used_at: self.first_used_at,
            deleted_at: None,
            created_at: self.created_at,
            updated_at: now,
            events: Vec::new(),
        };
        next.check_invariants()?;
        next.events = std::mem::take(&mut self.events);
        *self = next;
        let client_id = self.id.clone();
        self.record_event(ClientEvent::Updated {
            client_id,
            occurred_at: now,
        });
        Ok(())
    }

    /// Replaces every field of `new` (whose `id` must equal the current one) and the state.
    /// Keeps `status` (a disabled client stays disabled), `first_used_at` and `created_at`.
    /// Records `ClientEvent::Updated` only when `changed`. Error when deleted or not a
    /// metadata document client.
    pub fn refresh_metadata_document(
        &mut self,
        new: NewClient,
        state: MetadataDocumentState,
        now: OffsetDateTime,
    ) -> Result<MetadataRefresh, DomainError> {
        self.ensure_not_deleted()?;
        if self.origin != ClientOrigin::MetadataDocument {
            return Err(DomainError::InvalidState(
                "client is not a metadata document client",
            ));
        }
        if new.id != self.id {
            return Err(DomainError::invalid("client_id", "must not change"));
        }
        self.ensure_security_profile_kept(new.security_profile)?;
        let mut next = Client {
            id: new.id,
            name: new.name,
            client_type: new.client_type,
            auth_method: new.auth_method,
            secret_hash: None,
            redirect_uris: new.redirect_uris,
            grant_types: new.grant_types,
            allowed_scopes: new.allowed_scopes,
            default_scopes: new.default_scopes,
            skip_consent: new.skip_consent,
            keys: new.keys,
            allowed_origins: new.allowed_origins,
            frame_ancestors: new.frame_ancestors,
            access_token_format: new.access_token_format,
            access_token_audiences: new.access_token_audiences,
            authorization_details_types: dedup_types(new.authorization_details_types),
            access_token_signing_alg: new.access_token_signing_alg,
            introspection_allowed: new.introspection_allowed,
            introspection_signed_response_alg: new.introspection_signed_response_alg,
            introspection_encryption: new.introspection_encryption,
            introspection_resources: new.introspection_resources,
            dpop_bound_access_tokens: new.dpop_bound_access_tokens,
            tls_client_certificate_bound_access_tokens: new
                .tls_client_certificate_bound_access_tokens,
            require_pushed_authorization_requests: new.require_pushed_authorization_requests,
            security_profile: new.security_profile,
            require_signed_request_object: new.require_signed_request_object,
            response_modes: new.response_modes,
            authorization_signed_response_alg: new.authorization_signed_response_alg,
            tls_client_auth_subject: new.tls_client_auth_subject,
            status: self.status,
            origin: self.origin,
            registration_metadata: None,
            registration_token_hash: None,
            metadata_document: Some(state),
            first_used_at: self.first_used_at,
            deleted_at: None,
            created_at: self.created_at,
            updated_at: self.updated_at,
            events: Vec::new(),
        };
        next.check_invariants()?;
        let changed = {
            let (a, b) = (self.to_record(), next.to_record());
            let strip = |mut r: ClientRecord| {
                r.metadata_document = r.metadata_document.map(|m| MetadataDocumentState {
                    fetched_at: OffsetDateTime::UNIX_EPOCH,
                    expires_at: OffsetDateTime::UNIX_EPOCH,
                    ..m
                });
                r
            };
            strip(a) != strip(b)
        };
        let family = |m: &TokenEndpointAuthMethod| *m == TokenEndpointAuthMethod::PrivateKeyJwt;
        let auth_family_changed = family(&self.auth_method) != family(&next.auth_method);
        if changed {
            next.updated_at = now;
        }
        next.events = std::mem::take(&mut self.events);
        *self = next;
        if changed {
            let client_id = self.id.clone();
            self.record_event(ClientEvent::Updated {
                client_id,
                occurred_at: now,
            });
        }
        Ok(MetadataRefresh {
            changed,
            auth_family_changed,
        })
    }

    /// A FAPI client keeps its profile through a registration replace or a metadata refresh.
    fn ensure_security_profile_kept(
        &self,
        next: Option<SecurityProfile>,
    ) -> Result<(), DomainError> {
        if self.security_profile == Some(SecurityProfile::Fapi2)
            && next != Some(SecurityProfile::Fapi2)
        {
            return Err(DomainError::invalid(
                "security_profile",
                "cannot be removed",
            ));
        }
        Ok(())
    }

    fn ensure_metadata_document_immutable(&self) -> Result<(), DomainError> {
        if self.origin == ClientOrigin::MetadataDocument {
            return Err(DomainError::InvalidState(
                "client is a metadata document client",
            ));
        }
        Ok(())
    }

    fn ensure_not_deleted(&self) -> Result<(), DomainError> {
        if self.status == ClientStatus::Deleted {
            return Err(DomainError::ClientInvariant("client is deleted"));
        }
        Ok(())
    }

    pub fn update(&mut self, update: ClientUpdate, now: OffsetDateTime) -> Result<(), DomainError> {
        self.ensure_not_deleted()?;
        self.ensure_metadata_document_immutable()?;
        if let Some(method) = &update.auth_method {
            use TokenEndpointAuthMethod::{ClientSecretBasic, ClientSecretPost, Extension};
            if matches!(method, Extension(_)) != matches!(self.auth_method, Extension(_)) {
                return Err(DomainError::invalid(
                    "auth_method",
                    "cannot switch between an extension method and a built-in one",
                ));
            }
            let secret_pair = matches!(method, ClientSecretBasic | ClientSecretPost)
                && matches!(self.auth_method, ClientSecretBasic | ClientSecretPost);
            let involves_jwt = *method == TokenEndpointAuthMethod::PrivateKeyJwt
                || self.auth_method == TokenEndpointAuthMethod::PrivateKeyJwt;
            let is_mtls = |m: &TokenEndpointAuthMethod| {
                matches!(
                    m,
                    TokenEndpointAuthMethod::TlsClientAuth
                        | TokenEndpointAuthMethod::SelfSignedTlsClientAuth
                )
            };
            if *method != self.auth_method
                && involves_jwt
                && !secret_pair
                && !is_mtls(method)
                && !is_mtls(&self.auth_method)
            {
                return Err(DomainError::invalid(
                    "auth_method",
                    "cannot switch between secret and private_key_jwt",
                ));
            }
            let is_secret =
                |m: &TokenEndpointAuthMethod| matches!(m, ClientSecretBasic | ClientSecretPost);
            if (is_secret(method) && is_mtls(&self.auth_method))
                || (is_mtls(method) && is_secret(&self.auth_method))
            {
                return Err(DomainError::invalid(
                    "auth_method",
                    "cannot switch between secret and mutual TLS methods",
                ));
            }
        }
        let encryption = update
            .introspection_encryption
            .unwrap_or(self.introspection_encryption);
        if update.keys.is_some()
            && encryption.is_none()
            && !matches!(
                self.auth_method,
                TokenEndpointAuthMethod::PrivateKeyJwt
                    | TokenEndpointAuthMethod::TlsClientAuth
                    | TokenEndpointAuthMethod::SelfSignedTlsClientAuth
                    | TokenEndpointAuthMethod::Extension(_)
            )
        {
            return Err(DomainError::invalid(
                "keys",
                "only private_key_jwt, mutual TLS, extension and introspection-encrypting clients have keys",
            ));
        }
        if encryption.is_some() && update.keys.is_none() && self.keys.is_none() {
            return Err(DomainError::invalid(
                "keys",
                "introspection encryption requires keys",
            ));
        }
        // Keys that were kept only for the introspection encryption go away with it.
        let auth_method_has_keys = matches!(
            update.auth_method.as_ref().unwrap_or(&self.auth_method),
            TokenEndpointAuthMethod::PrivateKeyJwt
                | TokenEndpointAuthMethod::TlsClientAuth
                | TokenEndpointAuthMethod::SelfSignedTlsClientAuth
                | TokenEndpointAuthMethod::Extension(_)
        );
        let keys_after_update = match update.keys {
            Some(keys) => Some(keys),
            None if encryption.is_none() && !auth_method_has_keys => None,
            None => self.keys.clone(),
        };
        let tls_client_auth_subject = match update.tls_client_auth_subject {
            Some(subject) => Some(subject),
            None if *update.auth_method.as_ref().unwrap_or(&self.auth_method)
                == TokenEndpointAuthMethod::TlsClientAuth =>
            {
                self.tls_client_auth_subject.clone()
            }
            None => None,
        };
        let security_profile = update.security_profile.unwrap_or(self.security_profile);
        let fapi2 = security_profile == Some(SecurityProfile::Fapi2);
        // Omitted values stay. A FAPI client with neither constraint (a client that just got the
        // profile) gets the profile's defaults.
        let (dpop_bound_access_tokens, tls_client_certificate_bound_access_tokens) = if fapi2
            && !self.dpop_bound_access_tokens
            && !self.tls_client_certificate_bound_access_tokens
        {
            SecurityProfile::fapi2_sender_constraint(
                update.auth_method.as_ref().unwrap_or(&self.auth_method),
                update.dpop_bound_access_tokens,
                update.tls_client_certificate_bound_access_tokens,
            )
        } else {
            (
                update
                    .dpop_bound_access_tokens
                    .unwrap_or(self.dpop_bound_access_tokens),
                update
                    .tls_client_certificate_bound_access_tokens
                    .unwrap_or(self.tls_client_certificate_bound_access_tokens),
            )
        };
        let mut next = Client {
            id: self.id.clone(),
            name: update.name.unwrap_or_else(|| self.name.clone()),
            client_type: self.client_type,
            auth_method: update
                .auth_method
                .unwrap_or_else(|| self.auth_method.clone()),
            secret_hash: self.secret_hash,
            redirect_uris: update
                .redirect_uris
                .unwrap_or_else(|| self.redirect_uris.clone()),
            grant_types: update
                .grant_types
                .unwrap_or_else(|| self.grant_types.clone()),
            allowed_scopes: update
                .allowed_scopes
                .unwrap_or_else(|| self.allowed_scopes.clone()),
            default_scopes: update
                .default_scopes
                .unwrap_or_else(|| self.default_scopes.clone()),
            skip_consent: update.skip_consent.unwrap_or(self.skip_consent),
            keys: keys_after_update,
            allowed_origins: update
                .allowed_origins
                .unwrap_or_else(|| self.allowed_origins.clone()),
            frame_ancestors: update
                .frame_ancestors
                .unwrap_or_else(|| self.frame_ancestors.clone()),
            access_token_format: update
                .access_token_format
                .unwrap_or(self.access_token_format),
            access_token_audiences: update
                .access_token_audiences
                .unwrap_or_else(|| self.access_token_audiences.clone()),
            authorization_details_types: update
                .authorization_details_types
                .map_or_else(|| self.authorization_details_types.clone(), dedup_types),
            access_token_signing_alg: update.access_token_signing_alg.unwrap_or(if fapi2 {
                SecurityProfile::FAPI2_SIGNING_ALG
            } else {
                self.access_token_signing_alg
            }),
            introspection_allowed: update
                .introspection_allowed
                .unwrap_or(self.introspection_allowed),
            introspection_signed_response_alg: update.introspection_signed_response_alg.unwrap_or(
                if fapi2 {
                    SecurityProfile::FAPI2_SIGNING_ALG
                } else {
                    self.introspection_signed_response_alg
                },
            ),
            introspection_encryption: update
                .introspection_encryption
                .unwrap_or(self.introspection_encryption),
            introspection_resources: update
                .introspection_resources
                .unwrap_or_else(|| self.introspection_resources.clone()),
            dpop_bound_access_tokens,
            tls_client_certificate_bound_access_tokens,
            require_pushed_authorization_requests: update
                .require_pushed_authorization_requests
                .unwrap_or(if fapi2 {
                    SecurityProfile::FAPI2_REQUIRE_PUSHED_AUTHORIZATION_REQUESTS
                } else {
                    self.require_pushed_authorization_requests
                }),
            security_profile,
            require_signed_request_object: update
                .require_signed_request_object
                .unwrap_or(self.require_signed_request_object),
            response_modes: update
                .response_modes
                .unwrap_or_else(|| self.response_modes.clone()),
            authorization_signed_response_alg: update.authorization_signed_response_alg.unwrap_or(
                if fapi2 {
                    SecurityProfile::FAPI2_SIGNING_ALG
                } else {
                    self.authorization_signed_response_alg
                },
            ),
            tls_client_auth_subject,
            status: self.status,
            origin: self.origin,
            registration_metadata: self.registration_metadata.clone(),
            registration_token_hash: self.registration_token_hash,
            metadata_document: self.metadata_document.clone(),
            first_used_at: self.first_used_at,
            deleted_at: self.deleted_at,
            created_at: self.created_at,
            updated_at: now,
            events: Vec::new(),
        };
        next.check_invariants()?;
        // Keep the queued events; only the validated fields replace the current ones.
        next.events = std::mem::take(&mut self.events);
        *self = next;
        let client_id = self.id.clone();
        self.record_event(ClientEvent::Updated {
            client_id,
            occurred_at: now,
        });
        Ok(())
    }

    pub fn rotate_secret(
        &mut self,
        new_hash: TokenHash,
        now: OffsetDateTime,
    ) -> Result<(), DomainError> {
        self.ensure_not_deleted()?;
        self.ensure_metadata_document_immutable()?;
        if self.client_type == ClientType::Public
            || matches!(
                self.auth_method,
                TokenEndpointAuthMethod::PrivateKeyJwt
                    | TokenEndpointAuthMethod::TlsClientAuth
                    | TokenEndpointAuthMethod::SelfSignedTlsClientAuth
                    | TokenEndpointAuthMethod::Extension(_)
            )
        {
            return Err(DomainError::InvalidState("client has no secret"));
        }
        self.secret_hash = Some(new_hash);
        self.updated_at = now;
        let client_id = self.id.clone();
        self.record_event(ClientEvent::SecretRotated {
            client_id,
            occurred_at: now,
        });
        Ok(())
    }

    pub fn disable(&mut self, now: OffsetDateTime) -> Result<(), DomainError> {
        self.ensure_not_deleted()?;
        if self.status == ClientStatus::Disabled {
            return Ok(());
        }
        self.status = ClientStatus::Disabled;
        self.updated_at = now;
        let client_id = self.id.clone();
        self.record_event(ClientEvent::Disabled {
            client_id,
            occurred_at: now,
        });
        Ok(())
    }

    pub fn enable(&mut self, now: OffsetDateTime) -> Result<(), DomainError> {
        self.ensure_not_deleted()?;
        if self.status == ClientStatus::Active {
            return Ok(());
        }
        self.status = ClientStatus::Active;
        self.updated_at = now;
        let client_id = self.id.clone();
        self.record_event(ClientEvent::Enabled {
            client_id,
            occurred_at: now,
        });
        Ok(())
    }

    /// Logical deletion. Irreversible; an error when already deleted.
    pub fn delete(&mut self, now: OffsetDateTime) -> Result<(), DomainError> {
        self.ensure_not_deleted()?;
        self.status = ClientStatus::Deleted;
        self.deleted_at = Some(now);
        self.updated_at = now;
        let client_id = self.id.clone();
        self.record_event(ClientEvent::Deleted {
            client_id,
            occurred_at: now,
        });
        Ok(())
    }

    pub fn origin(&self) -> ClientOrigin {
        self.origin
    }

    /// `Some` for dynamically registered clients.
    pub fn registration_metadata(&self) -> Option<&RegistrationMetadata> {
        self.registration_metadata.as_ref()
    }

    /// `Some` for metadata document clients.
    pub fn metadata_document(&self) -> Option<&MetadataDocumentState> {
        self.metadata_document.as_ref()
    }

    pub fn registration_token_hash(&self) -> Option<&TokenHash> {
        self.registration_token_hash.as_ref()
    }

    pub fn first_used_at(&self) -> Option<OffsetDateTime> {
        self.first_used_at
    }

    pub fn deleted_at(&self) -> Option<OffsetDateTime> {
        self.deleted_at
    }

    pub fn is_deleted(&self) -> bool {
        self.status == ClientStatus::Deleted
    }

    pub fn name(&self) -> &ClientName {
        &self.name
    }

    pub fn client_type(&self) -> ClientType {
        self.client_type
    }

    pub fn auth_method(&self) -> TokenEndpointAuthMethod {
        self.auth_method.clone()
    }

    pub fn keys(&self) -> Option<&ClientKeys> {
        self.keys.as_ref()
    }

    pub fn is_active(&self) -> bool {
        self.status == ClientStatus::Active
    }

    pub fn skip_consent(&self) -> bool {
        self.skip_consent
    }

    pub fn supports_grant(&self, grant: &GrantType) -> bool {
        self.grant_types.contains(grant)
    }

    pub fn redirect_uris(&self) -> &[RedirectUri] {
        &self.redirect_uris
    }

    pub fn allowed_origins(&self) -> &[Origin] {
        &self.allowed_origins
    }

    /// Origins that may frame the login and consent screens. Empty: no framing.
    pub fn frame_ancestors(&self) -> &[Origin] {
        &self.frame_ancestors
    }

    pub fn access_token_format(&self) -> AccessTokenFormat {
        self.access_token_format
    }

    pub fn access_token_audiences(&self) -> &[ResourceUri] {
        &self.access_token_audiences
    }

    /// RFC 9396 `type`s the client may request.
    pub fn authorization_details_types(&self) -> &[AuthorizationDetailType] {
        &self.authorization_details_types
    }

    pub fn access_token_signing_alg(&self) -> SigningAlgorithm {
        self.access_token_signing_alg
    }

    pub fn introspection_allowed(&self) -> bool {
        self.introspection_allowed
    }

    pub fn introspection_signed_response_alg(&self) -> SigningAlgorithm {
        self.introspection_signed_response_alg
    }

    /// The `alg` and `enc` that encrypt JWT introspection responses, if any.
    pub fn introspection_encryption(&self) -> Option<JweSettings> {
        self.introspection_encryption
    }

    pub fn dpop_bound_access_tokens(&self) -> bool {
        self.dpop_bound_access_tokens
    }

    /// RFC 8705 §3: every access token issued to the client is bound to its certificate.
    pub fn tls_client_certificate_bound_access_tokens(&self) -> bool {
        self.tls_client_certificate_bound_access_tokens
    }

    pub fn require_pushed_authorization_requests(&self) -> bool {
        self.require_pushed_authorization_requests
    }

    pub fn require_signed_request_object(&self) -> bool {
        self.require_signed_request_object
    }

    pub fn response_modes(&self) -> Option<&[ResponseMode]> {
        self.response_modes.as_deref()
    }

    pub fn authorization_signed_response_alg(&self) -> SigningAlgorithm {
        self.authorization_signed_response_alg
    }

    /// True when `response_modes` is `None`, or has a mode with the same `is_jwt()` as `mode`
    /// (`jwt` and `query.jwt` are interchangeable).
    pub fn allows_response_mode(&self, mode: ResponseMode) -> bool {
        self.response_modes
            .as_ref()
            .is_none_or(|modes| modes.iter().any(|m| m.is_jwt() == mode.is_jwt()))
    }

    /// True when `response_modes` is `Some` and has no `Query`: every response is signed.
    pub fn requires_signed_response(&self) -> bool {
        self.response_modes
            .as_ref()
            .is_some_and(|modes| !modes.contains(&ResponseMode::Query))
    }

    /// True when `response_modes` is `Some` and has `QueryJwt` or `Jwt`.
    pub fn declares_signed_response(&self) -> bool {
        self.response_modes
            .as_ref()
            .is_some_and(|modes| modes.iter().any(ResponseMode::is_jwt))
    }

    pub fn tls_client_auth_subject(&self) -> Option<&TlsClientAuthSubject> {
        self.tls_client_auth_subject.as_ref()
    }

    pub fn security_profile(&self) -> Option<SecurityProfile> {
        self.security_profile
    }

    pub fn introspection_resources(&self) -> &[ResourceUri] {
        &self.introspection_resources
    }

    /// Whether `origin` may call the token endpoints from a browser: the client must be
    /// active, public and have registered the origin.
    pub fn allows_origin(&self, origin: &Origin) -> bool {
        self.is_active()
            && self.client_type == ClientType::Public
            && self.allowed_origins.contains(origin)
    }

    pub fn grant_types(&self) -> &BTreeSet<GrantType> {
        &self.grant_types
    }

    pub fn allowed_scopes(&self) -> &ScopeSet {
        &self.allowed_scopes
    }

    pub fn default_scopes(&self) -> &ScopeSet {
        &self.default_scopes
    }

    pub fn created_at(&self) -> OffsetDateTime {
        self.created_at
    }

    pub fn updated_at(&self) -> OffsetDateTime {
        self.updated_at
    }

    /// Constant-time. Always false for public clients.
    pub fn verify_secret(&self, presented: &OpaqueToken) -> bool {
        match (self.client_type, &self.secret_hash) {
            (ClientType::Confidential, Some(hash)) => hash.ct_eq(&presented.hash()),
            _ => false,
        }
    }

    /// §3.1.2.3: some registered URI must accept the requested one (exact match, except that
    /// loopback URIs ignore the port, RFC 8252 §7.3); returns the *requested* URI, port included.
    /// When omitted, succeeds only if exactly one URI is registered, and returns it unchanged.
    pub fn resolve_redirect_uri(
        &self,
        requested: Option<&RedirectUri>,
    ) -> Result<RedirectUri, RedirectUriError> {
        match requested {
            Some(uri) => self
                .redirect_uris
                .iter()
                .any(|registered| registered.accepts(uri))
                .then(|| uri.clone())
                .ok_or(RedirectUriError::NotRegistered),
            None => match self.redirect_uris.as_slice() {
                [only] => Ok(only.clone()),
                _ => Err(RedirectUriError::Missing),
            },
        }
    }

    /// §3.3: None -> default_scopes (error if empty); Some -> must be a subset of allowed_scopes.
    pub fn resolve_scope(&self, requested: Option<&ScopeSet>) -> Result<ScopeSet, ScopeError> {
        match requested {
            None if self.default_scopes.is_empty() => Err(ScopeError::NoDefault),
            None => Ok(self.default_scopes.clone()),
            Some(scope) if scope.is_subset(&self.allowed_scopes) => Ok(scope.clone()),
            Some(_) => Err(ScopeError::NotAllowed),
        }
    }

    pub fn to_record(&self) -> ClientRecord {
        ClientRecord {
            id: self.id.clone(),
            name: self.name.clone(),
            client_type: self.client_type,
            auth_method: self.auth_method.clone(),
            secret_hash: self.secret_hash,
            redirect_uris: self.redirect_uris.clone(),
            grant_types: self.grant_types.clone(),
            allowed_scopes: self.allowed_scopes.clone(),
            default_scopes: self.default_scopes.clone(),
            skip_consent: self.skip_consent,
            keys: self.keys.clone(),
            allowed_origins: self.allowed_origins.clone(),
            frame_ancestors: self.frame_ancestors.clone(),
            access_token_format: self.access_token_format,
            access_token_audiences: self.access_token_audiences.clone(),
            authorization_details_types: self.authorization_details_types.clone(),
            access_token_signing_alg: self.access_token_signing_alg,
            introspection_allowed: self.introspection_allowed,
            introspection_signed_response_alg: self.introspection_signed_response_alg,
            introspection_encryption: self.introspection_encryption,
            introspection_resources: self.introspection_resources.clone(),
            dpop_bound_access_tokens: self.dpop_bound_access_tokens,
            tls_client_certificate_bound_access_tokens: self
                .tls_client_certificate_bound_access_tokens,
            require_pushed_authorization_requests: self.require_pushed_authorization_requests,
            security_profile: self.security_profile,
            require_signed_request_object: self.require_signed_request_object,
            response_modes: self.response_modes.clone(),
            authorization_signed_response_alg: self.authorization_signed_response_alg,
            tls_client_auth_subject: self.tls_client_auth_subject.clone(),
            status: self.status,
            origin: self.origin,
            registration_metadata: self.registration_metadata.clone(),
            registration_token_hash: self.registration_token_hash,
            metadata_document: self.metadata_document.clone(),
            first_used_at: self.first_used_at,
            deleted_at: self.deleted_at,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }

    /// Restores a client from storage. Queues no events and does not validate.
    pub fn from_record(record: ClientRecord) -> Self {
        Client {
            id: record.id,
            name: record.name,
            client_type: record.client_type,
            auth_method: record.auth_method,
            secret_hash: record.secret_hash,
            redirect_uris: record.redirect_uris,
            grant_types: record.grant_types,
            allowed_scopes: record.allowed_scopes,
            default_scopes: record.default_scopes,
            skip_consent: record.skip_consent,
            keys: record.keys,
            allowed_origins: record.allowed_origins,
            frame_ancestors: record.frame_ancestors,
            access_token_format: record.access_token_format,
            access_token_audiences: record.access_token_audiences,
            authorization_details_types: record.authorization_details_types,
            access_token_signing_alg: record.access_token_signing_alg,
            introspection_allowed: record.introspection_allowed,
            introspection_signed_response_alg: record.introspection_signed_response_alg,
            introspection_encryption: record.introspection_encryption,
            introspection_resources: record.introspection_resources,
            dpop_bound_access_tokens: record.dpop_bound_access_tokens,
            tls_client_certificate_bound_access_tokens: record
                .tls_client_certificate_bound_access_tokens,
            require_pushed_authorization_requests: record.require_pushed_authorization_requests,
            security_profile: record.security_profile,
            require_signed_request_object: record.require_signed_request_object,
            response_modes: record.response_modes,
            authorization_signed_response_alg: record.authorization_signed_response_alg,
            tls_client_auth_subject: record.tls_client_auth_subject,
            status: record.status,
            origin: record.origin,
            registration_metadata: record.registration_metadata,
            registration_token_hash: record.registration_token_hash,
            metadata_document: record.metadata_document,
            first_used_at: record.first_used_at,
            deleted_at: record.deleted_at,
            created_at: record.created_at,
            updated_at: record.updated_at,
            events: Vec::new(),
        }
    }

    /// The redirect URI rules of the client invariants, callable before a client is built.
    /// Errors from here are the ones to map to `invalid_redirect_uri`.
    /// `allow_private_use` false rejects every private-use URI (`RedirectUri::is_private_use`)
    /// of a public client with
    /// `ClientInvariant("private-use redirect_uri schemes are not allowed")`.
    /// The client invariants call this with `true`, so stored clients stay valid.
    pub fn check_redirect_uris(
        client_type: ClientType,
        grant_types: &[GrantType],
        redirect_uris: &[RedirectUri],
        allow_private_use: bool,
    ) -> Result<(), DomainError> {
        let violation = DomainError::ClientInvariant;
        if grant_types.contains(&GrantType::AuthorizationCode) {
            let n = redirect_uris.len();
            if !(1..=10).contains(&n) {
                return Err(violation("redirect_uris must contain 1 to 10 entries"));
            }
            let unique: BTreeSet<&str> = redirect_uris.iter().map(RedirectUri::match_key).collect();
            if unique.len() != n {
                return Err(violation("redirect_uris must not contain duplicates"));
            }
        } else if !redirect_uris.is_empty() {
            return Err(violation(
                "redirect_uris requires the authorization_code grant",
            ));
        }
        for uri in redirect_uris {
            match uri.scheme() {
                "https" => {}
                // RFC 9700 §2.6: `http` is only for native apps (public clients) on the
                // loopback interface; a confidential client must use `https`.
                "http" if uri.is_loopback() && client_type == ClientType::Public => {}
                "http" => return Err(violation("redirect_uri scheme or host is not allowed")),
                scheme if client_type == ClientType::Public => {
                    if uri.is_private_use() && !allow_private_use {
                        return Err(violation(
                            "private-use redirect_uri schemes are not allowed",
                        ));
                    }
                    // RFC 8252 §7.1: private-use schemes are reverse domain names.
                    if !scheme.contains('.') {
                        return Err(violation(
                            "private-use redirect_uri scheme must contain a period",
                        ));
                    }
                }
                _ => return Err(violation("redirect_uri scheme or host is not allowed")),
            }
        }
        Ok(())
    }

    fn check_invariants(&self) -> Result<(), DomainError> {
        let violation = DomainError::ClientInvariant;
        let url_id = self.id.is_metadata_document_url();
        if (self.origin == ClientOrigin::MetadataDocument) && !url_id {
            return Err(violation(
                "a metadata document client needs a URL client_id",
            ));
        }
        if url_id
            && !matches!(
                self.origin,
                ClientOrigin::MetadataDocument | ClientOrigin::Admin
            )
        {
            return Err(violation(
                "only metadata document and admin clients have a URL client_id",
            ));
        }
        if self.origin == ClientOrigin::MetadataDocument {
            if self.secret_hash.is_some() {
                return Err(violation("metadata document client must not have a secret"));
            }
            if !matches!(
                self.auth_method,
                TokenEndpointAuthMethod::None | TokenEndpointAuthMethod::PrivateKeyJwt
            ) {
                return Err(violation(
                    "metadata document client must use none or private_key_jwt",
                ));
            }
            if self.skip_consent {
                return Err(violation("metadata document client must not skip consent"));
            }
            if self.introspection_allowed {
                return Err(violation(
                    "metadata document client must not introspect tokens",
                ));
            }
            if !self.allowed_origins.is_empty() {
                return Err(violation(
                    "metadata document client must not have allowed_origins",
                ));
            }
            if self.supports_grant(&GrantType::JwtBearer) {
                return Err(violation("metadata document client cannot use jwt-bearer"));
            }
            if self.metadata_document.is_none() {
                return Err(violation("metadata document client requires its state"));
            }
        }
        if self.grant_types.is_empty() {
            return Err(violation("grant_types must not be empty"));
        }
        if self.introspection_encryption.is_some() && self.keys.is_none() {
            return Err(violation("introspection encryption requires keys"));
        }
        if self.require_signed_request_object && self.keys.is_none() {
            return Err(violation("require_signed_request_object requires keys"));
        }
        if let Some(modes) = &self.response_modes {
            if modes.is_empty() {
                return Err(violation("response_modes must not be empty"));
            }
            let unique: BTreeSet<&ResponseMode> = modes.iter().collect();
            if unique.len() != modes.len() {
                return Err(violation("response_modes must not contain duplicates"));
            }
        }
        let is_tls_client_auth = self.auth_method == TokenEndpointAuthMethod::TlsClientAuth;
        if is_tls_client_auth && self.tls_client_auth_subject.is_none() {
            return Err(violation(
                "tls_client_auth client requires a tls_client_auth subject",
            ));
        }
        if !is_tls_client_auth && self.tls_client_auth_subject.is_some() {
            return Err(violation(
                "a tls_client_auth subject is only for tls_client_auth clients",
            ));
        }
        match self.client_type {
            ClientType::Confidential => match &self.auth_method {
                TokenEndpointAuthMethod::ClientSecretBasic
                | TokenEndpointAuthMethod::ClientSecretPost => {
                    if self.secret_hash.is_none() {
                        return Err(violation("confidential client requires a secret"));
                    }
                    if self.keys.is_some() && self.introspection_encryption.is_none() {
                        return Err(violation("secret authentication must not have keys"));
                    }
                }
                TokenEndpointAuthMethod::PrivateKeyJwt => {
                    if self.secret_hash.is_some() {
                        return Err(violation("private_key_jwt client must not have a secret"));
                    }
                    if self.keys.is_none() {
                        return Err(violation("private_key_jwt client requires keys"));
                    }
                }
                TokenEndpointAuthMethod::TlsClientAuth => {
                    if self.secret_hash.is_some() {
                        return Err(violation("tls_client_auth client must not have a secret"));
                    }
                }
                TokenEndpointAuthMethod::SelfSignedTlsClientAuth => {
                    if self.secret_hash.is_some() {
                        return Err(violation(
                            "self_signed_tls_client_auth client must not have a secret",
                        ));
                    }
                    if self.keys.is_none() {
                        return Err(violation(
                            "self_signed_tls_client_auth client requires keys",
                        ));
                    }
                }
                TokenEndpointAuthMethod::Extension(_) => {
                    if self.secret_hash.is_some() {
                        return Err(violation("extension auth client must not have a secret"));
                    }
                }
                TokenEndpointAuthMethod::None => {
                    return Err(violation("confidential client must authenticate"));
                }
            },
            ClientType::Public => {
                if self.secret_hash.is_some() {
                    return Err(violation("public client must not have a secret"));
                }
                if self.keys.is_some() {
                    return Err(violation("public client must not have keys"));
                }
                if self.auth_method != TokenEndpointAuthMethod::None {
                    return Err(violation("public client must use auth method none"));
                }
                if self.supports_grant(&GrantType::ClientCredentials) {
                    return Err(violation("public client cannot use client_credentials"));
                }
                if self.supports_grant(&GrantType::JwtBearer) {
                    return Err(violation("public client cannot use jwt-bearer"));
                }
            }
        }
        if self.supports_grant(&GrantType::RefreshToken)
            && !self.supports_grant(&GrantType::AuthorizationCode)
        {
            return Err(violation(
                "refresh_token requires the authorization_code grant",
            ));
        }
        if !self.default_scopes.is_subset(&self.allowed_scopes) {
            return Err(violation(
                "default_scopes must be a subset of allowed_scopes",
            ));
        }
        let grant_types: Vec<GrantType> = self.grant_types.iter().cloned().collect();
        Self::check_redirect_uris(self.client_type, &grant_types, &self.redirect_uris, true)?;
        if self.client_type == ClientType::Confidential && !self.allowed_origins.is_empty() {
            return Err(violation(
                "allowed_origins are only allowed for public clients",
            ));
        }
        if self.allowed_origins.len() > 10 {
            return Err(violation("allowed_origins must contain at most 10 entries"));
        }
        let unique: BTreeSet<&str> = self.allowed_origins.iter().map(Origin::as_str).collect();
        if unique.len() != self.allowed_origins.len() {
            return Err(violation("allowed_origins must not contain duplicates"));
        }
        if self.origin != ClientOrigin::Admin && !self.frame_ancestors.is_empty() {
            return Err(violation(
                "frame_ancestors are only allowed for clients registered by an administrator",
            ));
        }
        if self.frame_ancestors.len() > 10 {
            return Err(violation("frame_ancestors must contain at most 10 entries"));
        }
        let unique: BTreeSet<&str> = self.frame_ancestors.iter().map(Origin::as_str).collect();
        if unique.len() != self.frame_ancestors.len() {
            return Err(violation("frame_ancestors must not contain duplicates"));
        }
        if self.access_token_audiences.len() > Self::MAX_ACCESS_TOKEN_AUDIENCES {
            return Err(violation(
                "access_token_audiences must contain at most 10 entries",
            ));
        }
        if self.access_token_format == AccessTokenFormat::Jwt
            && self.access_token_audiences.is_empty()
        {
            return Err(violation(
                "access_token_audiences must contain 1 to 10 entries",
            ));
        }
        let unique: BTreeSet<&str> = self
            .access_token_audiences
            .iter()
            .map(ResourceUri::as_str)
            .collect();
        if unique.len() != self.access_token_audiences.len() {
            return Err(violation(
                "access_token_audiences must not contain duplicates",
            ));
        }
        if self.authorization_details_types.len() > Self::MAX_AUTHORIZATION_DETAILS_TYPES {
            return Err(violation(
                "authorization_details_types must contain at most 20 entries",
            ));
        }
        if self.introspection_allowed && self.client_type == ClientType::Public {
            return Err(violation(
                "introspection_allowed requires a confidential client",
            ));
        }
        if self.introspection_allowed && !(1..=10).contains(&self.introspection_resources.len()) {
            return Err(violation(
                "introspection_resources must contain 1 to 10 entries",
            ));
        }
        if !self.introspection_allowed && !self.introspection_resources.is_empty() {
            return Err(violation(
                "introspection_resources require introspection_allowed",
            ));
        }
        let unique: BTreeSet<&str> = self
            .introspection_resources
            .iter()
            .map(ResourceUri::as_str)
            .collect();
        if unique.len() != self.introspection_resources.len() {
            return Err(violation(
                "introspection_resources must not contain duplicates",
            ));
        }
        if self.security_profile == Some(SecurityProfile::Fapi2) {
            if !SecurityProfile::FAPI2_AUTH_METHODS.contains(&self.auth_method) {
                return Err(violation(
                    "fapi2 client must use private_key_jwt, tls_client_auth or self_signed_tls_client_auth",
                ));
            }
            if !self.dpop_bound_access_tokens && !self.tls_client_certificate_bound_access_tokens {
                return Err(violation(
                    "fapi2 client must have dpop_bound_access_tokens or tls_client_certificate_bound_access_tokens",
                ));
            }
            if self.require_pushed_authorization_requests
                != SecurityProfile::FAPI2_REQUIRE_PUSHED_AUTHORIZATION_REQUESTS
            {
                return Err(violation(
                    "fapi2 client must require pushed authorization requests",
                ));
            }
            if self.access_token_signing_alg != SecurityProfile::FAPI2_SIGNING_ALG {
                return Err(violation(
                    "fapi2 client must use ES256 for access_token_signing_alg",
                ));
            }
            if self.introspection_signed_response_alg != SecurityProfile::FAPI2_SIGNING_ALG {
                return Err(violation(
                    "fapi2 client must use ES256 for introspection_signed_response_alg",
                ));
            }
            if self.authorization_signed_response_alg != SecurityProfile::FAPI2_SIGNING_ALG {
                return Err(violation(
                    "fapi2 client must use ES256 for authorization_signed_response_alg",
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH
    }

    fn uri(s: &str) -> RedirectUri {
        RedirectUri::try_new(s.to_owned()).unwrap()
    }

    fn scopes(s: &str) -> ScopeSet {
        if s.is_empty() {
            ScopeSet::empty()
        } else {
            ScopeSet::parse(s).unwrap()
        }
    }

    fn secret(s: &str) -> OpaqueToken {
        OpaqueToken::try_new(crate::Secret::new(s.to_owned())).unwrap()
    }

    fn new_client(client_type: ClientType) -> NewClient {
        let confidential = client_type == ClientType::Confidential;
        NewClient {
            id: ClientId::try_new("c1".to_owned()).unwrap(),
            name: ClientName::try_new("App".to_owned()).unwrap(),
            client_type,
            auth_method: if confidential {
                TokenEndpointAuthMethod::ClientSecretBasic
            } else {
                TokenEndpointAuthMethod::None
            },
            redirect_uris: vec![uri("https://a.example/cb")],
            grant_types: [GrantType::AuthorizationCode, GrantType::RefreshToken].into(),
            allowed_scopes: scopes("read write"),
            default_scopes: scopes("read"),
            skip_consent: false,
            keys: None,
            allowed_origins: Vec::new(),
            frame_ancestors: Vec::new(),
            access_token_format: AccessTokenFormat::Opaque,
            access_token_audiences: Vec::new(),
            authorization_details_types: Vec::new(),
            access_token_signing_alg: SigningAlgorithm::Rs256,
            introspection_allowed: false,
            introspection_signed_response_alg: SigningAlgorithm::Rs256,
            introspection_encryption: None,
            introspection_resources: Vec::new(),
            dpop_bound_access_tokens: false,
            tls_client_certificate_bound_access_tokens: false,
            require_pushed_authorization_requests: false,
            security_profile: None,
            require_signed_request_object: false,
            response_modes: None,
            authorization_signed_response_alg: SigningAlgorithm::Es256,
            tls_client_auth_subject: None,
        }
    }

    fn confidential() -> Client {
        Client::register(
            new_client(ClientType::Confidential),
            Some(secret("s3cret").hash()),
            now(),
        )
        .unwrap()
    }

    #[test]
    fn register_records_event() {
        let mut client = confidential();
        let events = client.pull_events();
        assert!(matches!(
            events.as_slice(),
            [ClientEvent::Registered { .. }]
        ));
        assert!(client.pull_events().is_empty());
    }

    #[test]
    fn confidential_without_secret_is_rejected() {
        let result = Client::register(new_client(ClientType::Confidential), None, now());
        assert!(matches!(result, Err(DomainError::ClientInvariant(_))));
    }

    #[test]
    fn redirect_uri_scheme_rules() {
        let not_allowed =
            DomainError::ClientInvariant("redirect_uri scheme or host is not allowed");
        let hash = Some(secret("x").hash());
        let mut new = new_client(ClientType::Confidential);
        new.redirect_uris = vec![uri("http://example.com/cb")];
        assert_eq!(
            Client::register(new.clone(), hash, now()).unwrap_err(),
            not_allowed
        );
        new.redirect_uris = vec![uri("com.example.app:/cb")];
        assert!(Client::register(new.clone(), hash, now()).is_err());
        // RFC 9700 §2.6: a confidential client cannot use `http`, even on loopback.
        for loopback in [
            "http://127.0.0.1:8080/cb",
            "HTTP://LOCALHOST/cb",
            "http://[::1]:8080/cb",
            "http://user@127.0.0.1/cb",
        ] {
            new.redirect_uris = vec![uri(loopback)];
            assert_eq!(
                Client::register(new.clone(), hash, now()).unwrap_err(),
                not_allowed,
                "{loopback}"
            );
        }
        for https in [
            "https://127.0.0.1:9000/cb",
            "https://localhost:3000/callback",
        ] {
            new.redirect_uris = vec![uri(https)];
            assert!(
                Client::register(new.clone(), hash, now()).is_ok(),
                "{https}"
            );
        }
        for bad in [
            "http://evil.com\\@localhost/cb",
            "http://localhost@evil.com/cb",
            "http://localhost.evil.com/cb",
        ] {
            let mut public = new_client(ClientType::Public);
            public.redirect_uris = vec![uri(bad)];
            assert!(Client::register(public, None, now()).is_err(), "{bad}");
        }
        for ok in [
            "http://127.0.0.1:8080/cb",
            "HTTP://LOCALHOST/cb",
            "http://[::1]:8080/cb",
            "http://user@127.0.0.1/cb",
        ] {
            let mut public = new_client(ClientType::Public);
            public.redirect_uris = vec![uri(ok)];
            assert!(Client::register(public, None, now()).is_ok(), "{ok}");
        }
        let mut public = new_client(ClientType::Public);
        public.redirect_uris = vec![uri("com.example.app:/cb")];
        assert!(Client::register(public, None, now()).is_ok());
    }

    #[test]
    fn public_client_rules() {
        let mut new = new_client(ClientType::Public);
        new.grant_types.insert(GrantType::ClientCredentials);
        assert!(matches!(
            Client::register(new, None, now()),
            Err(DomainError::ClientInvariant(_))
        ));
        let mut public = Client::register(new_client(ClientType::Public), None, now()).unwrap();
        assert!(matches!(
            public.rotate_secret(secret("x").hash(), now()),
            Err(DomainError::InvalidState(_))
        ));
        assert!(!public.verify_secret(&secret("x")));
    }

    #[test]
    fn other_invariants() {
        let hash = Some(secret("x").hash());
        let mut new = new_client(ClientType::Confidential);
        new.grant_types.clear();
        assert!(Client::register(new, hash, now()).is_err());

        let mut new = new_client(ClientType::Confidential);
        new.grant_types = [GrantType::RefreshToken].into();
        assert!(Client::register(new, hash, now()).is_err());

        let mut new = new_client(ClientType::Confidential);
        new.default_scopes = scopes("admin");
        assert!(Client::register(new, hash, now()).is_err());

        let mut new = new_client(ClientType::Confidential);
        new.redirect_uris = vec![uri("https://a.example/cb"), uri("https://a.example/cb")];
        assert!(Client::register(new, hash, now()).is_err());

        let mut new = new_client(ClientType::Confidential);
        new.redirect_uris = (0..11)
            .map(|i| uri(&format!("https://a.example/{i}")))
            .collect();
        assert!(Client::register(new, hash, now()).is_err());

        let mut new = new_client(ClientType::Confidential);
        new.grant_types = [GrantType::ClientCredentials].into();
        assert!(
            Client::register(new, hash, now()).is_err(),
            "redirect_uris without authorization_code"
        );

        let mut new = new_client(ClientType::Confidential);
        new.auth_method = TokenEndpointAuthMethod::None;
        assert!(Client::register(new, hash, now()).is_err());
    }

    #[test]
    fn update_keeps_state_on_violation() {
        let mut client = confidential();
        client.pull_events();
        let before = client.to_record();
        let bad = ClientUpdate {
            grant_types: Some(BTreeSet::new()),
            ..Default::default()
        };
        assert!(matches!(
            client.update(bad, now()),
            Err(DomainError::ClientInvariant(_))
        ));
        assert_eq!(client.to_record(), before);
        assert!(client.pull_events().is_empty());

        let good = ClientUpdate {
            skip_consent: Some(true),
            ..Default::default()
        };
        client.update(good, now()).unwrap();
        assert!(client.skip_consent());
        assert!(matches!(
            client.pull_events().as_slice(),
            [ClientEvent::Updated { .. }]
        ));
    }

    #[test]
    fn verify_secret_is_exact() {
        let client = confidential();
        assert!(client.verify_secret(&secret("s3cret")));
        assert!(!client.verify_secret(&secret("s3cres")));
    }

    #[test]
    fn rotate_secret_replaces_hash() {
        let mut client = confidential();
        client.rotate_secret(secret("new").hash(), now()).unwrap();
        assert!(client.verify_secret(&secret("new")));
        assert!(!client.verify_secret(&secret("s3cret")));
    }

    #[test]
    fn disable_and_enable_are_idempotent() {
        let mut client = confidential();
        client.pull_events();
        client.enable(now()).unwrap();
        assert!(client.pull_events().is_empty());
        client.disable(now()).unwrap();
        client.disable(now()).unwrap();
        assert!(!client.is_active());
        assert_eq!(client.pull_events().len(), 1);
        client.enable(now()).unwrap();
        client.enable(now()).unwrap();
        assert!(client.is_active());
        assert_eq!(client.pull_events().len(), 1);
    }

    #[test]
    fn resolve_redirect_uri_rules() {
        let client = confidential();
        assert_eq!(
            client.resolve_redirect_uri(Some(&uri("https://a.example/cb/"))),
            Err(RedirectUriError::NotRegistered)
        );
        assert_eq!(
            client
                .resolve_redirect_uri(Some(&uri("https://a.example/cb")))
                .unwrap()
                .as_str(),
            "https://a.example/cb"
        );
        assert_eq!(
            client.resolve_redirect_uri(None).unwrap().as_str(),
            "https://a.example/cb"
        );

        let mut new = new_client(ClientType::Confidential);
        new.redirect_uris.push(uri("https://b.example/cb"));
        let two = Client::register(new, Some(secret("x").hash()), now()).unwrap();
        assert_eq!(
            two.resolve_redirect_uri(None),
            Err(RedirectUriError::Missing)
        );
    }

    fn loopback_client() -> Client {
        let mut new = new_client(ClientType::Public);
        new.redirect_uris = vec![uri("http://127.0.0.1/cb")];
        Client::register(new, None, now()).unwrap()
    }

    /// A confidential client with an `http` loopback URI, as stored before RFC 9700 §2.6 was
    /// enforced. `from_record` does not check invariants, so it still loads.
    fn legacy_loopback_confidential() -> Client {
        let mut record = confidential().to_record();
        record.redirect_uris = vec![uri("http://127.0.0.1/cb")];
        Client::from_record(record)
    }

    #[test]
    fn stored_confidential_loopback_client_still_loads_and_resolves() {
        let client = legacy_loopback_confidential();
        assert_eq!(
            client
                .resolve_redirect_uri(Some(&uri("http://127.0.0.1:51234/cb")))
                .unwrap()
                .as_str(),
            "http://127.0.0.1:51234/cb"
        );
    }

    #[test]
    fn stored_confidential_loopback_client_cannot_update_until_uri_is_fixed() {
        let mut client = legacy_loopback_confidential();
        let before = client.to_record();
        let rename = ClientUpdate {
            skip_consent: Some(true),
            ..Default::default()
        };
        assert_eq!(
            client.update(rename, now()).unwrap_err(),
            DomainError::ClientInvariant("redirect_uri scheme or host is not allowed")
        );
        assert_eq!(client.to_record(), before);
        let fix = ClientUpdate {
            redirect_uris: Some(vec![uri("https://127.0.0.1:9000/cb")]),
            ..Default::default()
        };
        client.update(fix, now()).unwrap();
    }

    #[test]
    fn update_to_http_loopback_is_rejected_for_confidential_clients() {
        let mut client = confidential();
        let update = ClientUpdate {
            redirect_uris: Some(vec![uri("http://127.0.0.1/cb")]),
            ..Default::default()
        };
        assert_eq!(
            client.update(update, now()).unwrap_err(),
            DomainError::ClientInvariant("redirect_uri scheme or host is not allowed")
        );
    }

    #[test]
    fn resolve_redirect_uri_ignores_loopback_port() {
        let client = loopback_client();
        assert_eq!(
            client
                .resolve_redirect_uri(Some(&uri("http://127.0.0.1:51234/cb")))
                .unwrap()
                .as_str(),
            "http://127.0.0.1:51234/cb"
        );
        assert_eq!(
            client.resolve_redirect_uri(Some(&uri("http://localhost:51234/cb"))),
            Err(RedirectUriError::NotRegistered)
        );
        assert_eq!(
            client.resolve_redirect_uri(None).unwrap().as_str(),
            "http://127.0.0.1/cb"
        );
    }

    #[test]
    fn loopback_duplicates_differing_only_by_port_are_rejected() {
        let dup = || DomainError::ClientInvariant("redirect_uris must not contain duplicates");
        let mut new = new_client(ClientType::Public);
        new.redirect_uris = vec![
            uri("http://127.0.0.1:3000/cb"),
            uri("http://127.0.0.1:4000/cb"),
        ];
        assert_eq!(Client::register(new, None, now()).unwrap_err(), dup());

        let mut new = new_client(ClientType::Public);
        new.redirect_uris = vec![uri("http://127.0.0.1/cb"), uri("http://localhost/cb")];
        assert!(Client::register(new, None, now()).is_ok());

        let mut client = loopback_client();
        let before = client.to_record();
        let update = ClientUpdate {
            redirect_uris: Some(vec![
                uri("http://127.0.0.1:3000/cb"),
                uri("http://127.0.0.1:4000/cb"),
            ]),
            ..Default::default()
        };
        assert_eq!(client.update(update, now()).unwrap_err(), dup());
        assert_eq!(client.to_record(), before);
    }

    #[test]
    fn private_use_scheme_needs_a_period_for_public_clients() {
        let period =
            DomainError::ClientInvariant("private-use redirect_uri scheme must contain a period");
        let not_allowed =
            DomainError::ClientInvariant("redirect_uri scheme or host is not allowed");
        for bad in [
            "myapp:/cb",
            "javascript:alert(1)",
            "data:text/html,x",
            "file:///tmp/x",
        ] {
            let mut public = new_client(ClientType::Public);
            public.redirect_uris = vec![uri(bad)];
            assert_eq!(
                Client::register(public, None, now()).unwrap_err(),
                period,
                "{bad}"
            );
            let mut conf = new_client(ClientType::Confidential);
            conf.redirect_uris = vec![uri(bad)];
            assert_eq!(
                Client::register(conf, Some(secret("x").hash()), now()).unwrap_err(),
                not_allowed,
                "{bad}"
            );
        }
        let mut public = new_client(ClientType::Public);
        public.redirect_uris = vec![uri("com.example.app:/cb")];
        assert!(Client::register(public, None, now()).is_ok());
        let mut conf = new_client(ClientType::Confidential);
        conf.redirect_uris = vec![uri("com.example.app:/cb")];
        assert_eq!(
            Client::register(conf, Some(secret("x").hash()), now()).unwrap_err(),
            not_allowed
        );
    }

    #[test]
    fn non_loopback_http_spellings_are_rejected() {
        let not_allowed =
            DomainError::ClientInvariant("redirect_uri scheme or host is not allowed");
        for bad in [
            "http://127.1/cb",
            "http://[0:0:0:0:0:0:0:1]/cb",
            "http://local%68ost/cb",
            "http:/localhost/cb",
            "http://127.0.0.1/a\\b",
            "http://localhost/cb?x=\\",
        ] {
            let mut public = new_client(ClientType::Public);
            public.redirect_uris = vec![uri(bad)];
            assert_eq!(
                Client::register(public, None, now()).unwrap_err(),
                not_allowed,
                "public {bad}"
            );
            let mut conf = new_client(ClientType::Confidential);
            conf.redirect_uris = vec![uri(bad)];
            assert_eq!(
                Client::register(conf, Some(secret("x").hash()), now()).unwrap_err(),
                not_allowed,
                "confidential {bad}"
            );
        }
    }

    #[test]
    fn resolve_scope_rules() {
        let mut new = new_client(ClientType::Confidential);
        new.default_scopes = ScopeSet::empty();
        let client = Client::register(new, Some(secret("x").hash()), now()).unwrap();
        assert_eq!(client.resolve_scope(None), Err(ScopeError::NoDefault));
        assert_eq!(
            client.resolve_scope(Some(&scopes("admin"))),
            Err(ScopeError::NotAllowed)
        );
        assert_eq!(
            client.resolve_scope(Some(&scopes("read"))),
            Ok(scopes("read"))
        );
        assert_eq!(confidential().resolve_scope(None), Ok(scopes("read")));
    }

    fn ext_method() -> TokenEndpointAuthMethod {
        TokenEndpointAuthMethod::Extension(ExtensionName::new("attest_jwt").unwrap())
    }

    fn ext_new() -> NewClient {
        let mut new = new_client(ClientType::Confidential);
        new.auth_method = ext_method();
        new
    }

    #[test]
    fn extension_name_rules() {
        assert!(ExtensionName::new("a").is_ok());
        assert!(ExtensionName::new("a".repeat(255)).is_ok());
        assert!(ExtensionName::new("").is_err());
        assert!(ExtensionName::new("a".repeat(256)).is_err());
        assert!(ExtensionName::new("a b").is_err());
        assert!(ExtensionName::new("a\u{7f}").is_err());
        assert!(ExtensionName::new("caf\u{e9}").is_err());
        assert_eq!(ExtensionName::new("x").unwrap().as_str(), "x");
    }

    #[test]
    fn unknown_names_fall_back_to_extension_and_invalid_ones_fail() {
        assert_eq!(
            "foo".parse::<GrantType>(),
            Ok(GrantType::Extension(ExtensionName::new("foo").unwrap()))
        );
        assert!("".parse::<GrantType>().is_err());
        assert!("a b".parse::<GrantType>().is_err());
        assert_eq!(
            "foo".parse::<TokenEndpointAuthMethod>(),
            Ok(TokenEndpointAuthMethod::Extension(
                ExtensionName::new("foo").unwrap()
            ))
        );
        assert!("a b".parse::<TokenEndpointAuthMethod>().is_err());
    }

    #[test]
    fn extension_auth_client_invariants() {
        let hash = Some(secret("x").hash());
        // No secret, keys optional.
        assert!(Client::register(ext_new(), None, now()).is_ok());
        let mut with_keys = ext_new();
        with_keys.keys = Some(jwks());
        assert!(Client::register(with_keys, None, now()).is_ok());
        // A secret is rejected; so is a public client.
        assert!(Client::register(ext_new(), hash, now()).is_err());
        let mut public = new_client(ClientType::Public);
        public.auth_method = ext_method();
        assert!(Client::register(public, None, now()).is_err());
    }

    #[test]
    fn extension_auth_client_updates() {
        let mut client = Client::register(ext_new(), None, now()).unwrap();
        // Extension to another extension keeps keys; keys may be replaced.
        let other = TokenEndpointAuthMethod::Extension(ExtensionName::new("other").unwrap());
        client
            .update(
                ClientUpdate {
                    auth_method: Some(other.clone()),
                    keys: Some(jwks()),
                    ..Default::default()
                },
                now(),
            )
            .unwrap();
        assert_eq!(client.auth_method(), other);
        assert!(client.keys().is_some());
        // Between extension and built-in methods, in both directions: refused.
        for to in [
            TokenEndpointAuthMethod::ClientSecretBasic,
            TokenEndpointAuthMethod::None,
            TokenEndpointAuthMethod::PrivateKeyJwt,
        ] {
            let up = ClientUpdate {
                auth_method: Some(to),
                ..Default::default()
            };
            assert!(client.update(up, now()).is_err());
        }
        let mut basic = confidential();
        let up = ClientUpdate {
            auth_method: Some(ext_method()),
            ..Default::default()
        };
        assert!(basic.update(up, now()).is_err());
        // No secret to rotate.
        assert!(client.rotate_secret(secret("n").hash(), now()).is_err());
    }

    #[test]
    fn parse_builtin_rejects_extension_names() {
        assert_eq!(
            GrantType::parse_builtin("refresh_token"),
            Ok(GrantType::RefreshToken)
        );
        for bad in [
            "urn:example:grant",
            "urn:ietf:params:oauth:grant-type:pre-authorized_code",
            "",
        ] {
            assert!(GrantType::parse_builtin(bad).is_err(), "{bad}");
        }
        assert_eq!(
            TokenEndpointAuthMethod::parse_builtin("private_key_jwt"),
            Ok(TokenEndpointAuthMethod::PrivateKeyJwt)
        );
        assert!(TokenEndpointAuthMethod::parse_builtin("attest_jwt").is_err());
    }

    #[test]
    fn enums_round_trip_and_reject_unknown() {
        for g in [
            GrantType::AuthorizationCode,
            GrantType::ClientCredentials,
            GrantType::RefreshToken,
            GrantType::JwtBearer,
            GrantType::PreAuthorizedCode,
            GrantType::Extension(ExtensionName::new("urn:example:grant").unwrap()),
        ] {
            assert_eq!(g.as_str().parse::<GrantType>(), Ok(g));
        }
        for m in [
            TokenEndpointAuthMethod::ClientSecretBasic,
            TokenEndpointAuthMethod::ClientSecretPost,
            TokenEndpointAuthMethod::None,
            TokenEndpointAuthMethod::PrivateKeyJwt,
            TokenEndpointAuthMethod::Extension(ExtensionName::new("attest_jwt").unwrap()),
        ] {
            assert_eq!(m.as_str().parse::<TokenEndpointAuthMethod>(), Ok(m));
        }
        for t in [ClientType::Confidential, ClientType::Public] {
            assert_eq!(t.as_str().parse::<ClientType>(), Ok(t));
        }
        assert_eq!(
            "x".parse::<ClientType>(),
            Err(DomainError::InvalidValue {
                field: "client_type",
                reason: "unknown value"
            })
        );
    }

    fn jwks() -> ClientKeys {
        ClientKeys::Jwks(crate::JwksDocument::try_new("{\"keys\":[]}".to_owned()).unwrap())
    }

    fn jwt_client_input() -> NewClient {
        let mut new = new_client(ClientType::Confidential);
        new.auth_method = TokenEndpointAuthMethod::PrivateKeyJwt;
        new.grant_types = [GrantType::JwtBearer].into();
        new.redirect_uris = Vec::new();
        new.keys = Some(jwks());
        new
    }

    #[test]
    fn private_key_jwt_requires_keys_and_no_secret() {
        let client = Client::register(jwt_client_input(), None, now()).unwrap();
        assert_eq!(client.keys(), Some(&jwks()));
        let hash = Some(secret("x").hash());
        assert!(Client::register(jwt_client_input(), hash, now()).is_err());
        let mut new = jwt_client_input();
        new.keys = None;
        assert!(Client::register(new, None, now()).is_err());

        let mut new = new_client(ClientType::Confidential);
        new.keys = Some(jwks());
        assert!(Client::register(new, hash, now()).is_err());
        let mut new = new_client(ClientType::Public);
        new.keys = Some(jwks());
        assert!(Client::register(new, None, now()).is_err());
    }

    #[test]
    fn jwt_bearer_grant_rules() {
        let mut new = new_client(ClientType::Public);
        new.grant_types.insert(GrantType::JwtBearer);
        assert!(Client::register(new, None, now()).is_err());

        let mut new = new_client(ClientType::Confidential);
        new.grant_types = [GrantType::JwtBearer].into();
        new.redirect_uris = Vec::new();
        assert!(Client::register(new, Some(secret("x").hash()), now()).is_ok());
    }

    #[test]
    fn update_auth_method_switching() {
        let mut basic = confidential();
        let to_jwt = ClientUpdate {
            auth_method: Some(TokenEndpointAuthMethod::PrivateKeyJwt),
            ..Default::default()
        };
        assert_eq!(
            basic.update(to_jwt, now()),
            Err(DomainError::InvalidValue {
                field: "auth_method",
                reason: "cannot switch between secret and private_key_jwt"
            })
        );
        let to_post = ClientUpdate {
            auth_method: Some(TokenEndpointAuthMethod::ClientSecretPost),
            ..Default::default()
        };
        basic.update(to_post, now()).unwrap();
        assert_eq!(
            basic.auth_method(),
            TokenEndpointAuthMethod::ClientSecretPost
        );

        let mut jwt = Client::register(jwt_client_input(), None, now()).unwrap();
        let to_basic = ClientUpdate {
            auth_method: Some(TokenEndpointAuthMethod::ClientSecretBasic),
            ..Default::default()
        };
        assert!(jwt.update(to_basic, now()).is_err());
    }

    #[test]
    fn update_none_to_secret_is_an_invariant_error_not_a_jwt_switch_error() {
        let mut public = Client::register(new_client(ClientType::Public), None, now()).unwrap();
        let update = ClientUpdate {
            auth_method: Some(TokenEndpointAuthMethod::ClientSecretBasic),
            ..Default::default()
        };
        let err = public.update(update, now()).unwrap_err();
        assert!(matches!(err, DomainError::ClientInvariant(_)), "{err:?}");
    }

    #[test]
    fn update_keys_only_for_private_key_jwt() {
        let mut basic = confidential();
        let set_keys = ClientUpdate {
            keys: Some(jwks()),
            ..Default::default()
        };
        assert!(matches!(
            basic.update(set_keys, now()),
            Err(DomainError::InvalidValue { field: "keys", .. })
        ));

        let mut jwt = Client::register(jwt_client_input(), None, now()).unwrap();
        let uri = ClientKeys::JwksUri(
            crate::JwksUri::try_new("https://c.example/jwks".to_owned()).unwrap(),
        );
        let update = ClientUpdate {
            keys: Some(uri.clone()),
            ..Default::default()
        };
        jwt.update(update, now()).unwrap();
        assert_eq!(jwt.keys(), Some(&uri));
    }

    #[test]
    fn rotate_secret_rejected_for_private_key_jwt() {
        let mut jwt = Client::register(jwt_client_input(), None, now()).unwrap();
        assert!(matches!(
            jwt.rotate_secret(secret("x").hash(), now()),
            Err(DomainError::InvalidState("client has no secret"))
        ));
    }

    #[test]
    fn record_round_trip() {
        let client = confidential();
        let restored = Client::from_record(client.to_record());
        assert_eq!(restored.to_record(), client.to_record());
    }

    #[test]
    fn dpop_bound_access_tokens_defaults_off_and_round_trips() {
        let client = confidential();
        assert!(!client.dpop_bound_access_tokens());
        let mut record = client.to_record();
        record.dpop_bound_access_tokens = true;
        let restored = Client::from_record(record);
        assert!(restored.dpop_bound_access_tokens());
        assert!(restored.to_record().dpop_bound_access_tokens);
    }

    fn origin(s: &str) -> Origin {
        Origin::try_new(s).unwrap()
    }

    fn public_with_origins(origins: &[&str]) -> Result<Client, DomainError> {
        let mut new = new_client(ClientType::Public);
        new.allowed_origins = origins.iter().map(|o| origin(o)).collect();
        Client::register(new, None, now())
    }

    #[test]
    fn allowed_origins_only_for_public_clients() {
        let mut new = new_client(ClientType::Confidential);
        new.allowed_origins = vec![origin("https://app.example")];
        assert!(matches!(
            Client::register(new, Some(secret("s3cret").hash()), now()),
            Err(DomainError::ClientInvariant(_))
        ));

        let mut client = confidential();
        client.pull_events();
        let before = client.to_record();
        let update = ClientUpdate {
            allowed_origins: Some(vec![origin("https://app.example")]),
            ..Default::default()
        };
        assert!(matches!(
            client.update(update, now()),
            Err(DomainError::ClientInvariant(_))
        ));
        assert_eq!(client.to_record(), before);
        assert!(client.pull_events().is_empty());
    }

    #[test]
    fn allowed_origins_count_and_duplicates() {
        let ten: Vec<String> = (0..10).map(|i| format!("https://a{i}.example")).collect();
        let ten: Vec<&str> = ten.iter().map(String::as_str).collect();
        assert!(public_with_origins(&ten).is_ok());
        let eleven: Vec<String> = (0..11).map(|i| format!("https://a{i}.example")).collect();
        let eleven: Vec<&str> = eleven.iter().map(String::as_str).collect();
        assert!(matches!(
            public_with_origins(&eleven),
            Err(DomainError::ClientInvariant(_))
        ));
        assert!(matches!(
            public_with_origins(&["https://A.example", "https://a.example"]),
            Err(DomainError::ClientInvariant(_))
        ));
        assert!(public_with_origins(&[]).is_ok());
    }

    fn admin_with_frame_ancestors(origins: &[&str]) -> Result<Client, DomainError> {
        let mut new = new_client(ClientType::Public);
        new.frame_ancestors = origins.iter().map(|o| origin(o)).collect();
        Client::register(new, None, now())
    }

    fn invariant_message(result: Result<Client, DomainError>) -> String {
        match result {
            Err(DomainError::ClientInvariant(m)) => m.to_string(),
            other => panic!("expected ClientInvariant, got {other:?}"),
        }
    }

    #[test]
    fn frame_ancestors_are_kept_in_order_for_admin_clients() {
        let client =
            admin_with_frame_ancestors(&["https://b.example", "https://a.example"]).unwrap();
        let record = client.to_record();
        assert_eq!(
            record.frame_ancestors,
            vec![origin("https://b.example"), origin("https://a.example")]
        );
        assert_eq!(Client::from_record(record).frame_ancestors().len(), 2);
        let confidential = {
            let mut new = new_client(ClientType::Confidential);
            new.frame_ancestors = vec![origin("https://a.example")];
            Client::register(new, Some(secret("s3cret").hash()), now())
        };
        assert!(confidential.is_ok());
    }

    #[test]
    fn frame_ancestors_count_and_duplicates() {
        let ten: Vec<String> = (0..10).map(|i| format!("https://a{i}.example")).collect();
        let ten: Vec<&str> = ten.iter().map(String::as_str).collect();
        assert!(admin_with_frame_ancestors(&ten).is_ok());
        let eleven: Vec<String> = (0..11).map(|i| format!("https://a{i}.example")).collect();
        let eleven: Vec<&str> = eleven.iter().map(String::as_str).collect();
        assert_eq!(
            invariant_message(admin_with_frame_ancestors(&eleven)),
            "frame_ancestors must contain at most 10 entries"
        );
        assert_eq!(
            invariant_message(admin_with_frame_ancestors(&[
                "https://A.example",
                "https://a.example"
            ])),
            "frame_ancestors must not contain duplicates"
        );
    }

    #[test]
    fn frame_ancestors_are_admin_only() {
        let message = "frame_ancestors are only allowed for clients registered by an administrator";
        let mut new = new_client(ClientType::Confidential);
        new.frame_ancestors = vec![origin("https://a.example")];
        assert_eq!(
            invariant_message(Client::register_dynamic(
                new,
                Some(secret("s3cret").hash()),
                dynamic_registration("アプリ"),
                now()
            )),
            message
        );
        let mut new = md_new();
        new.frame_ancestors = vec![origin("https://a.example")];
        assert_eq!(
            invariant_message(Client::register_from_metadata_document(
                new,
                md_state(0),
                now()
            )),
            message
        );
    }

    #[test]
    fn update_replaces_clears_and_keeps_frame_ancestors() {
        let mut client = admin_with_frame_ancestors(&["https://a.example"]).unwrap();
        client.pull_events();
        let update = |v| ClientUpdate {
            frame_ancestors: v,
            ..Default::default()
        };
        client
            .update(update(Some(vec![origin("https://b.example")])), now())
            .unwrap();
        assert_eq!(client.frame_ancestors(), [origin("https://b.example")]);
        client.update(update(None), now()).unwrap();
        assert_eq!(client.frame_ancestors(), [origin("https://b.example")]);
        let before = client.to_record();
        let dup = vec![origin("https://c.example"), origin("https://c.example")];
        assert!(matches!(
            client.update(update(Some(dup)), now()),
            Err(DomainError::ClientInvariant(_))
        ));
        assert_eq!(client.to_record(), before);
        client.update(update(Some(Vec::new())), now()).unwrap();
        assert!(client.frame_ancestors().is_empty());
    }

    #[test]
    fn update_replaces_allowed_origins_and_keeps_state_on_violation() {
        let mut client = public_with_origins(&["https://a.example"]).unwrap();
        client.pull_events();
        let before = client.to_record();
        let dup = ClientUpdate {
            allowed_origins: Some(vec![
                origin("https://b.example"),
                origin("https://b.example"),
            ]),
            ..Default::default()
        };
        assert!(client.update(dup, now()).is_err());
        assert_eq!(client.to_record(), before);

        let good = ClientUpdate {
            allowed_origins: Some(vec![origin("https://b.example")]),
            ..Default::default()
        };
        client.update(good, now()).unwrap();
        assert_eq!(client.allowed_origins(), [origin("https://b.example")]);
    }

    #[test]
    fn allows_origin_requires_active_public_registered() {
        let mut client = public_with_origins(&["https://a.example"]).unwrap();
        assert!(client.allows_origin(&origin("https://a.example")));
        assert!(!client.allows_origin(&origin("https://b.example")));
        client.disable(now()).unwrap();
        assert!(!client.allows_origin(&origin("https://a.example")));
    }

    fn resource(s: &str) -> ResourceUri {
        ResourceUri::try_new(s).unwrap()
    }

    fn audiences(n: usize) -> Vec<ResourceUri> {
        (0..n)
            .map(|i| resource(&format!("https://api{i}.example")))
            .collect()
    }

    fn jwt_input(audiences: Vec<ResourceUri>) -> NewClient {
        let mut new = new_client(ClientType::Public);
        new.access_token_format = AccessTokenFormat::Jwt;
        new.access_token_audiences = audiences;
        new
    }

    #[test]
    fn introspection_signed_response_alg_registers_updates_and_round_trips() {
        let mut new = new_client(ClientType::Public);
        new.introspection_signed_response_alg = SigningAlgorithm::Es256;
        let mut client = Client::register(new, None, now()).unwrap();
        assert_eq!(
            client.introspection_signed_response_alg(),
            SigningAlgorithm::Es256
        );
        let restored = Client::from_record(client.to_record());
        assert_eq!(
            restored.introspection_signed_response_alg(),
            SigningAlgorithm::Es256
        );

        let to_rs256 = ClientUpdate {
            introspection_signed_response_alg: Some(SigningAlgorithm::Rs256),
            ..Default::default()
        };
        client.update(to_rs256, now()).unwrap();
        assert_eq!(
            client.introspection_signed_response_alg(),
            SigningAlgorithm::Rs256
        );
        client.update(ClientUpdate::default(), now()).unwrap();
        assert_eq!(
            client.introspection_signed_response_alg(),
            SigningAlgorithm::Rs256
        );
    }

    #[test]
    fn introspection_encryption_needs_keys_and_round_trips() {
        let settings = JweSettings {
            alg: crate::JweAlgorithm::EcdhEs,
            enc: crate::JweEncryption::A256Gcm,
        };
        // Without keys it cannot be registered.
        let mut new = new_client(ClientType::Confidential);
        new.introspection_encryption = Some(settings);
        assert!(Client::register(new, Some(secret("s3cret").hash()), now()).is_err());

        // A secret client may hold keys when it encrypts.
        let mut new = new_client(ClientType::Confidential);
        new.keys = Some(jwks());
        new.introspection_encryption = Some(settings);
        let mut client = Client::register(new, Some(secret("s3cret").hash()), now()).unwrap();
        assert_eq!(client.introspection_encryption(), Some(settings));
        let restored = Client::from_record(client.to_record());
        assert_eq!(restored.introspection_encryption(), Some(settings));

        // Unchanged by a plain update; the keys stay while it is set.
        client.update(ClientUpdate::default(), now()).unwrap();
        assert_eq!(client.introspection_encryption(), Some(settings));

        // Some(None) removes it.
        let remove = ClientUpdate {
            introspection_encryption: Some(None),
            ..Default::default()
        };
        client.update(remove, now()).unwrap();
        assert_eq!(client.introspection_encryption(), None);

        // Keys without encryption are rejected for a secret client again.
        let mut new = new_client(ClientType::Confidential);
        new.keys = Some(jwks());
        assert!(Client::register(new, Some(secret("s3cret").hash()), now()).is_err());
    }

    #[test]
    fn introspection_encryption_update_requires_keys() {
        let settings = JweSettings {
            alg: crate::JweAlgorithm::RsaOaep256,
            enc: crate::JweEncryption::A128Gcm,
        };
        let mut client = Client::register(
            new_client(ClientType::Confidential),
            Some(secret("s3cret").hash()),
            now(),
        )
        .unwrap();
        let enable = ClientUpdate {
            introspection_encryption: Some(Some(settings)),
            ..Default::default()
        };
        assert!(matches!(
            client.update(enable, now()),
            Err(DomainError::InvalidValue { field: "keys", .. })
        ));
        let enable_with_keys = ClientUpdate {
            keys: Some(jwks()),
            introspection_encryption: Some(Some(settings)),
            ..Default::default()
        };
        client.update(enable_with_keys, now()).unwrap();
        assert_eq!(client.introspection_encryption(), Some(settings));
    }

    #[test]
    fn require_signed_request_object_needs_keys() {
        let err = DomainError::ClientInvariant("require_signed_request_object requires keys");
        let mut new = new_client(ClientType::Confidential);
        new.require_signed_request_object = true;
        assert_eq!(
            Client::register(new, Some(secret("s3cret").hash()), now()).unwrap_err(),
            err
        );

        let mut new = new_client(ClientType::Confidential);
        new.auth_method = TokenEndpointAuthMethod::PrivateKeyJwt;
        new.keys = Some(jwks());
        new.require_signed_request_object = true;
        let mut client = Client::register(new, None, now()).unwrap();
        assert!(client.require_signed_request_object());
        assert!(Client::from_record(client.to_record()).require_signed_request_object());

        // Unchanged by a plain update, and not tied to the security profile.
        client.update(ClientUpdate::default(), now()).unwrap();
        assert!(client.require_signed_request_object());
        let fapi2 = || ClientUpdate {
            security_profile: Some(Some(SecurityProfile::Fapi2)),
            ..Default::default()
        };
        client.update(fapi2(), now()).unwrap();
        assert!(client.require_signed_request_object());
        let set = |value| ClientUpdate {
            require_signed_request_object: Some(value),
            ..Default::default()
        };
        client.update(set(false), now()).unwrap();
        client.update(fapi2(), now()).unwrap();
        assert!(!client.require_signed_request_object());
        client.update(set(true), now()).unwrap();
        assert!(client.require_signed_request_object());
    }

    #[test]
    fn dropping_introspection_encryption_cannot_drop_the_keys_of_a_signed_request_client() {
        let settings = JweSettings {
            alg: crate::JweAlgorithm::EcdhEs,
            enc: crate::JweEncryption::A256Gcm,
        };
        let mut new = new_client(ClientType::Confidential);
        new.keys = Some(jwks());
        new.introspection_encryption = Some(settings);
        new.require_signed_request_object = true;
        let mut client = Client::register(new, Some(secret("s3cret").hash()), now()).unwrap();

        let remove = || ClientUpdate {
            introspection_encryption: Some(None),
            ..Default::default()
        };
        assert_eq!(
            client.update(remove(), now()),
            Err(DomainError::ClientInvariant(
                "require_signed_request_object requires keys"
            ))
        );
        assert_eq!(client.introspection_encryption(), Some(settings));

        let both = ClientUpdate {
            require_signed_request_object: Some(false),
            ..remove()
        };
        client.update(both, now()).unwrap();
        assert_eq!(client.introspection_encryption(), None);
        assert!(!client.require_signed_request_object());
    }

    #[test]
    fn introspection_allowed_rules() {
        let mut new = new_client(ClientType::Confidential);
        new.introspection_allowed = true;
        new.introspection_resources = audiences(1);
        let mut client = Client::register(new, Some(secret("s3cret").hash()), now()).unwrap();
        assert!(client.introspection_allowed());
        assert!(Client::from_record(client.to_record()).introspection_allowed());

        let set = |v| ClientUpdate {
            introspection_allowed: Some(v),
            introspection_resources: Some(if v { audiences(1) } else { Vec::new() }),
            ..Default::default()
        };
        client.update(set(false), now()).unwrap();
        assert!(!client.introspection_allowed());
        client.update(ClientUpdate::default(), now()).unwrap();
        assert!(!client.introspection_allowed());
        client.update(set(true), now()).unwrap();
        assert!(client.introspection_allowed());
        client.update(ClientUpdate::default(), now()).unwrap();
        assert!(client.introspection_allowed());

        let err =
            DomainError::ClientInvariant("introspection_allowed requires a confidential client");
        let mut public = new_client(ClientType::Public);
        public.introspection_allowed = true;
        public.introspection_resources = audiences(1);
        assert_eq!(Client::register(public, None, now()).unwrap_err(), err);
        let mut public = Client::register(new_client(ClientType::Public), None, now()).unwrap();
        assert_eq!(public.update(set(true), now()), Err(err));
        assert!(!public.introspection_allowed());
    }

    fn introspection_input(allowed: bool, resources: Vec<ResourceUri>) -> NewClient {
        let mut new = new_client(ClientType::Confidential);
        new.introspection_allowed = allowed;
        new.introspection_resources = resources;
        new
    }

    fn register_confidential(new: NewClient) -> Result<Client, DomainError> {
        Client::register(new, Some(secret("s3cret").hash()), now())
    }

    #[test]
    fn introspection_resources_rules_on_register() {
        let count_err =
            DomainError::ClientInvariant("introspection_resources must contain 1 to 10 entries");
        for n in [1, 10] {
            let client = register_confidential(introspection_input(true, audiences(n))).unwrap();
            assert_eq!(client.introspection_resources(), audiences(n));
            let restored = Client::from_record(client.to_record());
            assert_eq!(restored.introspection_resources(), audiences(n));
        }
        for n in [0, 11] {
            assert_eq!(
                register_confidential(introspection_input(true, audiences(n))).unwrap_err(),
                count_err,
                "{n}"
            );
        }
        assert_eq!(
            register_confidential(introspection_input(false, audiences(1))).unwrap_err(),
            DomainError::ClientInvariant("introspection_resources require introspection_allowed")
        );
        let dup = vec![resource("https://a.example"), resource("https://a.example")];
        assert_eq!(
            register_confidential(introspection_input(true, dup)).unwrap_err(),
            DomainError::ClientInvariant("introspection_resources must not contain duplicates")
        );
        let distinct = vec![
            resource("https://a.example"),
            resource("https://a.example/"),
        ];
        assert!(register_confidential(introspection_input(true, distinct)).is_ok());
        // introspection_allowed = false without resources is the default.
        assert!(register_confidential(introspection_input(false, Vec::new())).is_ok());
    }

    #[test]
    fn introspection_resources_check_order() {
        // A public client hits the confidential check before the resources checks.
        let mut public = new_client(ClientType::Public);
        public.introspection_allowed = true;
        assert_eq!(
            Client::register(public, None, now()).unwrap_err(),
            DomainError::ClientInvariant("introspection_allowed requires a confidential client")
        );
        // 11 duplicated entries report the count, not the duplicates.
        let dup11 = vec![resource("https://a.example"); 11];
        assert_eq!(
            register_confidential(introspection_input(true, dup11)).unwrap_err(),
            DomainError::ClientInvariant("introspection_resources must contain 1 to 10 entries")
        );
        // The audiences checks come before the introspection checks.
        let mut both = introspection_input(true, Vec::new());
        both.access_token_audiences = audiences(11);
        assert_eq!(
            register_confidential(both).unwrap_err(),
            DomainError::ClientInvariant("access_token_audiences must contain at most 10 entries")
        );
        // introspection_allowed = false reports the missing permission before duplicates.
        let dup = vec![resource("https://a.example"); 2];
        assert_eq!(
            register_confidential(introspection_input(false, dup.clone())).unwrap_err(),
            DomainError::ClientInvariant("introspection_resources require introspection_allowed")
        );
        // Duplicated audiences are reported before a bad introspection_resources count.
        let mut audiences_dup = introspection_input(true, Vec::new());
        audiences_dup.access_token_audiences = dup;
        assert_eq!(
            register_confidential(audiences_dup).unwrap_err(),
            DomainError::ClientInvariant("access_token_audiences must not contain duplicates")
        );
    }

    #[test]
    fn introspection_resources_updates() {
        let mut client = register_confidential(introspection_input(true, audiences(1))).unwrap();
        let replace = ClientUpdate {
            introspection_resources: Some(audiences(2)),
            ..Default::default()
        };
        client.update(replace, now()).unwrap();
        assert_eq!(client.introspection_resources(), audiences(2));
        client.update(ClientUpdate::default(), now()).unwrap();
        assert_eq!(client.introspection_resources(), audiences(2));

        // Clearing while introspection_allowed stays true is a violation that keeps the state.
        let clear = ClientUpdate {
            introspection_resources: Some(Vec::new()),
            ..Default::default()
        };
        assert_eq!(
            client.update(clear, now()),
            Err(DomainError::ClientInvariant(
                "introspection_resources must contain 1 to 10 entries"
            ))
        );
        assert_eq!(client.introspection_resources(), audiences(2));
        // Turning introspection_allowed off does not clear the resources by itself.
        let off = ClientUpdate {
            introspection_allowed: Some(false),
            ..Default::default()
        };
        assert_eq!(
            client.update(off, now()),
            Err(DomainError::ClientInvariant(
                "introspection_resources require introspection_allowed"
            ))
        );
        assert!(client.introspection_allowed());
        let off_and_clear = ClientUpdate {
            introspection_allowed: Some(false),
            introspection_resources: Some(Vec::new()),
            ..Default::default()
        };
        client.update(off_and_clear, now()).unwrap();
        assert!(client.introspection_resources().is_empty());
        let too_many = ClientUpdate {
            introspection_allowed: Some(true),
            introspection_resources: Some(audiences(11)),
            ..Default::default()
        };
        assert!(client.update(too_many, now()).is_err());
    }

    #[test]
    fn existing_introspection_client_without_resources_cannot_update_alone() {
        // A record restored from storage skips the invariants (a pre-feature client).
        let mut record = register_confidential(introspection_input(true, audiences(1)))
            .unwrap()
            .to_record();
        record.introspection_resources = Vec::new();
        let mut client = Client::from_record(record);
        let rename = ClientUpdate {
            name: Some(ClientName::try_new("renamed".to_owned()).unwrap()),
            ..Default::default()
        };
        assert_eq!(
            client.update(rename.clone(), now()),
            Err(DomainError::ClientInvariant(
                "introspection_resources must contain 1 to 10 entries"
            ))
        );
        let with_resources = ClientUpdate {
            introspection_resources: Some(audiences(1)),
            ..rename
        };
        client.update(with_resources, now()).unwrap();
    }

    fn detail_types(names: &[&str]) -> Vec<AuthorizationDetailType> {
        names
            .iter()
            .map(|n| AuthorizationDetailType::try_new(*n).unwrap())
            .collect()
    }

    #[test]
    fn authorization_details_types_are_deduplicated_and_capped() {
        let mut new = new_client(ClientType::Public);
        new.authorization_details_types = detail_types(&["b", "a", "b"]);
        let mut client = Client::register(new, None, now()).unwrap();
        assert_eq!(
            client.authorization_details_types(),
            detail_types(&["b", "a"])
        );
        let restored = Client::from_record(client.to_record());
        assert_eq!(
            restored.authorization_details_types(),
            detail_types(&["b", "a"])
        );

        let names: Vec<String> = (0..20).map(|i| format!("t{i}")).collect();
        let twenty: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut new = new_client(ClientType::Public);
        new.authorization_details_types = detail_types(&twenty);
        assert!(Client::register(new, None, now()).is_ok());

        let names: Vec<String> = (0..21).map(|i| format!("t{i}")).collect();
        let twenty_one: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut new = new_client(ClientType::Public);
        new.authorization_details_types = detail_types(&twenty_one);
        assert_eq!(
            Client::register(new, None, now()).unwrap_err(),
            DomainError::ClientInvariant(
                "authorization_details_types must contain at most 20 entries"
            )
        );

        let update = ClientUpdate {
            authorization_details_types: Some(detail_types(&["x", "x"])),
            ..Default::default()
        };
        client.update(update, now()).unwrap();
        assert_eq!(client.authorization_details_types(), detail_types(&["x"]));
        client.update(ClientUpdate::default(), now()).unwrap();
        assert_eq!(client.authorization_details_types(), detail_types(&["x"]));
        let update = ClientUpdate {
            authorization_details_types: Some(Vec::new()),
            ..Default::default()
        };
        client.update(update, now()).unwrap();
        assert!(client.authorization_details_types().is_empty());
    }

    #[test]
    fn access_token_format_round_trip() {
        for f in [AccessTokenFormat::Opaque, AccessTokenFormat::Jwt] {
            assert_eq!(f.as_str().parse(), Ok(f));
        }
        assert!("JWT".parse::<AccessTokenFormat>().is_err());
        assert!("".parse::<AccessTokenFormat>().is_err());
    }

    #[test]
    fn access_token_defaults_and_record_round_trip() {
        let client = Client::register(new_client(ClientType::Public), None, now()).unwrap();
        assert_eq!(client.access_token_format(), AccessTokenFormat::Opaque);
        assert!(client.access_token_audiences().is_empty());
        assert_eq!(client.access_token_signing_alg(), SigningAlgorithm::Rs256);

        let mut new = jwt_input(audiences(2));
        new.access_token_signing_alg = SigningAlgorithm::Es256;
        let client = Client::register(new, None, now()).unwrap();
        let restored = Client::from_record(client.to_record());
        assert_eq!(restored.access_token_format(), AccessTokenFormat::Jwt);
        assert_eq!(restored.access_token_audiences(), audiences(2));
        assert_eq!(restored.access_token_signing_alg(), SigningAlgorithm::Es256);
    }

    #[test]
    fn access_token_audience_rules_on_register() {
        let opaque_input_with = |audiences| {
            let mut new = new_client(ClientType::Public);
            new.access_token_audiences = audiences;
            new
        };
        let opaque_input = |n| {
            let mut new = new_client(ClientType::Public);
            new.access_token_audiences = audiences(n);
            new
        };
        for n in [0, 1, 10] {
            assert!(
                Client::register(opaque_input(n), None, now()).is_ok(),
                "{n}"
            );
        }
        assert_eq!(
            Client::register(opaque_input(11), None, now()).unwrap_err(),
            DomainError::ClientInvariant("access_token_audiences must contain at most 10 entries")
        );
        assert_eq!(
            Client::register(jwt_input(audiences(0)), None, now()).unwrap_err(),
            DomainError::ClientInvariant("access_token_audiences must contain 1 to 10 entries")
        );
        // 11 entries hit the first row even for jwt.
        assert_eq!(
            Client::register(jwt_input(audiences(11)), None, now()).unwrap_err(),
            DomainError::ClientInvariant("access_token_audiences must contain at most 10 entries")
        );
        assert!(Client::register(jwt_input(audiences(1)), None, now()).is_ok());
        assert!(Client::register(jwt_input(audiences(10)), None, now()).is_ok());
        // Duplicates are refused for both formats.
        let dup = vec![resource("https://a.example"), resource("https://a.example")];
        for new in [jwt_input(dup.clone()), opaque_input_with(dup)] {
            assert_eq!(
                Client::register(new, None, now()).unwrap_err(),
                DomainError::ClientInvariant("access_token_audiences must not contain duplicates")
            );
        }
        // A trailing slash makes a different value.
        let distinct = vec![
            resource("https://a.example"),
            resource("https://a.example/"),
        ];
        assert!(Client::register(jwt_input(distinct), None, now()).is_ok());
    }

    #[test]
    fn access_token_format_updates() {
        let mut client = Client::register(new_client(ClientType::Public), None, now()).unwrap();
        // Switching to jwt without audiences fails and keeps the state.
        let only_format = ClientUpdate {
            access_token_format: Some(AccessTokenFormat::Jwt),
            ..Default::default()
        };
        assert_eq!(
            client.update(only_format, now()),
            Err(DomainError::ClientInvariant(
                "access_token_audiences must contain 1 to 10 entries"
            ))
        );
        assert_eq!(client.access_token_format(), AccessTokenFormat::Opaque);

        let to_jwt = ClientUpdate {
            access_token_format: Some(AccessTokenFormat::Jwt),
            access_token_audiences: Some(audiences(1)),
            access_token_signing_alg: Some(SigningAlgorithm::Es256),
            ..Default::default()
        };
        client.update(to_jwt, now()).unwrap();
        assert_eq!(client.access_token_format(), AccessTokenFormat::Jwt);
        assert_eq!(client.access_token_audiences(), audiences(1));
        assert_eq!(client.access_token_signing_alg(), SigningAlgorithm::Es256);

        // Too many audiences, audiences left on an opaque target, and duplicates are
        // violations that keep the state.
        let too_many = ClientUpdate {
            access_token_audiences: Some(audiences(11)),
            ..Default::default()
        };
        assert_eq!(
            client.update(too_many, now()),
            Err(DomainError::ClientInvariant(
                "access_token_audiences must contain at most 10 entries"
            ))
        );
        assert_eq!(client.access_token_audiences(), audiences(1));
        // An opaque client may keep its audiences as an allow list.
        let keep_audiences = ClientUpdate {
            access_token_format: Some(AccessTokenFormat::Opaque),
            ..Default::default()
        };
        client.update(keep_audiences, now()).unwrap();
        assert_eq!(client.access_token_format(), AccessTokenFormat::Opaque);
        assert_eq!(client.access_token_audiences(), audiences(1));
        let back_to_jwt = ClientUpdate {
            access_token_format: Some(AccessTokenFormat::Jwt),
            ..Default::default()
        };
        client.update(back_to_jwt, now()).unwrap();

        let dup = ClientUpdate {
            access_token_audiences: Some(vec![
                resource("https://a.example"),
                resource("https://a.example"),
            ]),
            ..Default::default()
        };
        assert_eq!(
            client.update(dup, now()),
            Err(DomainError::ClientInvariant(
                "access_token_audiences must not contain duplicates"
            ))
        );
        assert_eq!(client.access_token_audiences(), audiences(1));

        let to_opaque = ClientUpdate {
            access_token_format: Some(AccessTokenFormat::Opaque),
            access_token_audiences: Some(Vec::new()),
            ..Default::default()
        };
        client.update(to_opaque, now()).unwrap();
        assert_eq!(client.access_token_format(), AccessTokenFormat::Opaque);
        assert!(client.access_token_audiences().is_empty());
    }

    fn dynamic_registration(name_ja: &str) -> DynamicRegistration {
        let mut metadata = RegistrationMetadata::default();
        metadata.client_name.tagged.insert(
            LanguageTag::try_new("ja-JP".to_owned()).unwrap(),
            name_ja.to_owned(),
        );
        metadata.client_uri.default =
            Some(HttpsUrl::try_new("https://app.example/".to_owned()).unwrap());
        metadata.software_statement_issuer =
            Some(IssuerId::try_new("https://idp.example".to_owned()).unwrap());
        DynamicRegistration {
            metadata,
            registration_token_hash: TokenHash::from_bytes([9; 32]),
        }
    }

    fn dynamic() -> Client {
        Client::register_dynamic(
            new_client(ClientType::Confidential),
            Some(secret("s3cret").hash()),
            dynamic_registration("アプリ"),
            now(),
        )
        .unwrap()
    }

    #[test]
    fn language_tag_is_case_insensitive() {
        let lower = LanguageTag::try_new("ja".to_owned()).unwrap();
        assert_eq!(lower, LanguageTag::try_new("JA".to_owned()).unwrap());
        assert_eq!(lower.as_str(), "ja");
        for bad in ["", "-ja", "ja-", "j a", "あ", &"a".repeat(36)] {
            assert!(LanguageTag::try_new(bad.to_owned()).is_err(), "{bad}");
        }
    }

    #[test]
    fn https_url_rules() {
        assert!(HttpsUrl::try_new("https://a.example/x".to_owned()).is_ok());
        for bad in [
            "http://a.example/",
            "https://a.example/#f",
            "a",
            "https://a b/",
        ] {
            assert!(HttpsUrl::try_new(bad.to_owned()).is_err(), "{bad}");
        }
    }

    #[test]
    fn registration_metadata_round_trips_through_json() {
        let metadata = dynamic_registration("アプリ").metadata;
        let json = serde_json::to_string(&metadata).unwrap();
        assert_eq!(
            serde_json::from_str::<RegistrationMetadata>(&json).unwrap(),
            metadata
        );
        // Invalid values do not deserialize.
        assert!(serde_json::from_str::<LanguageTag>("\"-x\"").is_err());
    }

    #[test]
    fn register_dynamic_sets_origin_and_record_round_trips() {
        let client = dynamic();
        assert_eq!(client.origin(), ClientOrigin::Dynamic);
        assert!(client.registration_metadata().is_some());
        assert_eq!(
            client.registration_token_hash(),
            Some(&TokenHash::from_bytes([9; 32]))
        );
        let record = client.to_record();
        assert_eq!(Client::from_record(record.clone()).to_record(), record);
        assert_eq!(confidential().origin(), ClientOrigin::Admin);
        assert!(confidential().registration_metadata().is_none());
    }

    #[test]
    fn deleted_client_rejects_mutations() {
        let mut client = dynamic();
        client.delete(now()).unwrap();
        assert!(client.is_deleted());
        assert_eq!(client.deleted_at(), Some(now()));
        assert!(!client.is_active());
        let deleted = DomainError::ClientInvariant("client is deleted");
        assert_eq!(
            client.update(ClientUpdate::default(), now()),
            Err(deleted.clone())
        );
        assert_eq!(client.enable(now()), Err(deleted.clone()));
        assert_eq!(client.disable(now()), Err(deleted.clone()));
        assert_eq!(
            client.rotate_secret(secret("n3w").hash(), now()),
            Err(deleted.clone())
        );
        assert_eq!(
            client.replace_registration(
                new_client(ClientType::Confidential),
                dynamic_registration("x"),
                now()
            ),
            Err(deleted.clone())
        );
        assert_eq!(client.delete(now()), Err(deleted));
    }

    #[test]
    fn delete_records_event() {
        let mut client = dynamic();
        client.pull_events();
        client.delete(now()).unwrap();
        assert!(matches!(
            client.pull_events().as_slice(),
            [ClientEvent::Deleted { .. }]
        ));
    }

    #[test]
    fn replace_registration_keeps_auth_method_family() {
        let mut client = dynamic();
        let mut new = new_client(ClientType::Confidential);
        new.auth_method = TokenEndpointAuthMethod::PrivateKeyJwt;
        assert!(matches!(
            client.replace_registration(new.clone(), dynamic_registration("x"), now()),
            Err(DomainError::InvalidValue {
                field: "token_endpoint_auth_method",
                ..
            })
        ));
        new.auth_method = TokenEndpointAuthMethod::None;
        assert!(
            client
                .replace_registration(new.clone(), dynamic_registration("x"), now())
                .is_err()
        );
        new.auth_method = TokenEndpointAuthMethod::ClientSecretPost;
        client
            .replace_registration(new, dynamic_registration("新"), now())
            .unwrap();
        assert_eq!(
            client.auth_method(),
            TokenEndpointAuthMethod::ClientSecretPost
        );
        assert_eq!(client.origin(), ClientOrigin::Dynamic);
        assert!(
            client
                .registration_metadata()
                .unwrap()
                .client_name
                .tagged
                .values()
                .any(|v| v == "新")
        );
    }

    #[test]
    fn replace_registration_rejects_admin_clients_and_id_change() {
        let mut admin = confidential();
        assert!(
            admin
                .replace_registration(
                    new_client(ClientType::Confidential),
                    dynamic_registration("x"),
                    now()
                )
                .is_err()
        );
        let mut client = dynamic();
        let mut new = new_client(ClientType::Confidential);
        new.id = ClientId::try_new("other".to_owned()).unwrap();
        assert!(
            client
                .replace_registration(new, dynamic_registration("x"), now())
                .is_err()
        );
    }

    #[test]
    fn disable_and_enable_work_until_deleted() {
        let mut client = confidential();
        client.disable(now()).unwrap();
        assert!(!client.is_active());
        client.enable(now()).unwrap();
        assert!(client.is_active());
    }
    fn md_id() -> ClientId {
        ClientId::try_new("https://app.example/c".to_owned()).unwrap()
    }

    fn md_new() -> NewClient {
        let mut new = new_client(ClientType::Public);
        new.id = md_id();
        new
    }

    fn md_state(at: i64) -> MetadataDocumentState {
        MetadataDocumentState {
            metadata: RegistrationMetadata::default(),
            fetched_at: now() + time::Duration::seconds(at),
            expires_at: now() + time::Duration::seconds(at + 3600),
        }
    }

    fn md_client() -> Client {
        Client::register_from_metadata_document(md_new(), md_state(0), now()).unwrap()
    }

    #[test]
    fn metadata_document_registration_and_round_trip() {
        let client = md_client();
        assert_eq!(client.origin(), ClientOrigin::MetadataDocument);
        assert_eq!(client.metadata_document(), Some(&md_state(0)));
        let record = client.to_record();
        assert_eq!(Client::from_record(record.clone()).to_record(), record);
    }

    #[test]
    fn url_ids_are_for_metadata_document_and_admin_clients() {
        let mut admin = new_client(ClientType::Public);
        admin.id = md_id();
        // An administrator may register a URL client_id (wallet attestation clients).
        assert!(Client::register(admin.clone(), None, now()).is_ok());
        assert!(Client::register_dynamic(admin, None, dynamic_registration("x"), now()).is_err());
        assert!(
            Client::register_from_metadata_document(
                new_client(ClientType::Public),
                md_state(0),
                now()
            )
            .is_err()
        );
    }

    #[test]
    fn metadata_document_registration_invariants() {
        let bad: [fn(&mut NewClient); 5] = [
            |n| {
                n.client_type = ClientType::Confidential;
                n.auth_method = TokenEndpointAuthMethod::ClientSecretBasic;
            },
            |n| n.auth_method = TokenEndpointAuthMethod::ClientSecretPost,
            |n| n.skip_consent = true,
            |n| {
                n.grant_types.insert(GrantType::JwtBearer);
            },
            |n| n.allowed_origins = vec![Origin::try_new("https://a.example".to_owned()).unwrap()],
        ];
        for mutate in bad {
            let mut new = md_new();
            mutate(&mut new);
            assert!(Client::register_from_metadata_document(new, md_state(0), now()).is_err());
        }
        let mut jwt = md_new();
        jwt.client_type = ClientType::Confidential;
        jwt.auth_method = TokenEndpointAuthMethod::PrivateKeyJwt;
        jwt.keys = Some(jwks());
        assert!(Client::register_from_metadata_document(jwt, md_state(0), now()).is_ok());
    }

    #[test]
    fn refresh_metadata_document_reports_changes() {
        let mut client = md_client();
        client.pull_events();
        let later = now() + time::Duration::seconds(10);
        let r = client
            .refresh_metadata_document(md_new(), md_state(10), later)
            .unwrap();
        assert_eq!(
            r,
            MetadataRefresh {
                changed: false,
                auth_family_changed: false
            }
        );
        assert!(client.pull_events().is_empty());
        assert_eq!(client.metadata_document(), Some(&md_state(10)));

        let mut new = md_new();
        new.redirect_uris = vec![uri("https://a.example/other")];
        let r = client
            .refresh_metadata_document(new, md_state(20), later)
            .unwrap();
        assert_eq!(
            r,
            MetadataRefresh {
                changed: true,
                auth_family_changed: false
            }
        );
        assert!(matches!(
            client.pull_events().as_slice(),
            [ClientEvent::Updated { .. }]
        ));

        let mut new = md_new();
        new.client_type = ClientType::Confidential;
        new.auth_method = TokenEndpointAuthMethod::PrivateKeyJwt;
        new.keys = Some(jwks());
        let r = client
            .refresh_metadata_document(new, md_state(30), later)
            .unwrap();
        assert_eq!(
            r,
            MetadataRefresh {
                changed: true,
                auth_family_changed: true
            }
        );
    }

    #[test]
    fn refresh_metadata_document_keeps_disabled_and_rejects_deleted() {
        let mut client = md_client();
        client.disable(now()).unwrap();
        client
            .refresh_metadata_document(md_new(), md_state(5), now())
            .unwrap();
        assert_eq!(client.to_record().status, ClientStatus::Disabled);
        client.delete(now()).unwrap();
        assert!(
            client
                .refresh_metadata_document(md_new(), md_state(6), now())
                .is_err()
        );
        let mut admin = confidential();
        assert!(
            admin
                .refresh_metadata_document(md_new(), md_state(0), now())
                .is_err()
        );
    }

    #[test]
    fn metadata_document_client_is_not_updatable() {
        let mut client = md_client();
        assert!(
            client
                .update(
                    ClientUpdate {
                        skip_consent: Some(false),
                        ..Default::default()
                    },
                    now()
                )
                .is_err()
        );
        assert!(client.rotate_secret(secret("x").hash(), now()).is_err());
        client.disable(now()).unwrap();
        client.enable(now()).unwrap();
        client.delete(now()).unwrap();
    }

    #[test]
    fn private_use_redirect_uris_follow_the_flag() {
        let ac = [GrantType::AuthorizationCode];
        let check = |t, u: &str, allow| Client::check_redirect_uris(t, &ac, &[uri(u)], allow);
        let pu = DomainError::ClientInvariant("private-use redirect_uri schemes are not allowed");
        let period =
            DomainError::ClientInvariant("private-use redirect_uri scheme must contain a period");
        let denied = DomainError::ClientInvariant("redirect_uri scheme or host is not allowed");
        let public = ClientType::Public;
        assert_eq!(check(public, "com.example.app:/cb", true), Ok(()));
        assert_eq!(check(public, "com.example.app:/cb", false), Err(pu.clone()));
        assert_eq!(check(public, "myapp:/cb", false), Err(pu));
        assert_eq!(check(public, "myapp:/cb", true), Err(period));
        for allow in [true, false] {
            assert_eq!(check(public, "https://app.example/cb", allow), Ok(()));
            assert_eq!(check(public, "http://127.0.0.1/cb", allow), Ok(()));
            assert_eq!(
                check(ClientType::Confidential, "com.example.app:/cb", allow),
                Err(denied.clone())
            );
        }
    }

    // ---- FAPI mode (security_profile) ----

    fn fapi2_input() -> NewClient {
        let mut new = new_client(ClientType::Confidential);
        new.auth_method = TokenEndpointAuthMethod::PrivateKeyJwt;
        new.keys = Some(jwks());
        new.dpop_bound_access_tokens = true;
        new.require_pushed_authorization_requests = true;
        new.access_token_signing_alg = SigningAlgorithm::Es256;
        new.introspection_signed_response_alg = SigningAlgorithm::Es256;
        new.security_profile = Some(SecurityProfile::Fapi2);
        new
    }

    fn fapi2_client() -> Client {
        Client::register(fapi2_input(), None, now()).unwrap()
    }

    #[test]
    fn security_profile_round_trips_and_rejects_unknown() {
        assert_eq!(SecurityProfile::Fapi2.as_str(), "fapi2");
        assert_eq!("fapi2".parse(), Ok(SecurityProfile::Fapi2));
        assert!("FAPI2".parse::<SecurityProfile>().is_err());
        assert!("".parse::<SecurityProfile>().is_err());
        let client = fapi2_client();
        assert_eq!(client.security_profile(), Some(SecurityProfile::Fapi2));
        assert_eq!(
            Client::from_record(client.to_record()).security_profile(),
            Some(SecurityProfile::Fapi2)
        );
        assert_eq!(confidential().security_profile(), None);
    }

    #[test]
    fn fapi2_registration_enforces_the_profile() {
        let violation = |f: fn(&mut NewClient), message: &'static str| {
            let mut new = fapi2_input();
            f(&mut new);
            let hash = (new.auth_method == TokenEndpointAuthMethod::ClientSecretBasic)
                .then(|| secret("s3cret").hash());
            assert_eq!(
                Client::register(new, hash, now()).unwrap_err(),
                DomainError::ClientInvariant(message)
            );
        };
        violation(
            |n| {
                n.auth_method = TokenEndpointAuthMethod::ClientSecretBasic;
                n.keys = None;
            },
            "fapi2 client must use private_key_jwt, tls_client_auth or self_signed_tls_client_auth",
        );
        violation(
            |n| {
                n.client_type = ClientType::Public;
                n.auth_method = TokenEndpointAuthMethod::None;
                n.keys = None;
            },
            "fapi2 client must use private_key_jwt, tls_client_auth or self_signed_tls_client_auth",
        );
        violation(
            |n| n.dpop_bound_access_tokens = false,
            "fapi2 client must have dpop_bound_access_tokens or tls_client_certificate_bound_access_tokens",
        );
        violation(
            |n| n.require_pushed_authorization_requests = false,
            "fapi2 client must require pushed authorization requests",
        );
        violation(
            |n| n.access_token_signing_alg = SigningAlgorithm::Rs256,
            "fapi2 client must use ES256 for access_token_signing_alg",
        );
        violation(
            |n| n.introspection_signed_response_alg = SigningAlgorithm::Rs256,
            "fapi2 client must use ES256 for introspection_signed_response_alg",
        );
        violation(
            |n| n.authorization_signed_response_alg = SigningAlgorithm::Rs256,
            "fapi2 client must use ES256 for authorization_signed_response_alg",
        );
    }

    #[test]
    fn response_mode_round_trips_and_rejects_unknown() {
        for (mode, text, jwt) in [
            (ResponseMode::Query, "query", false),
            (ResponseMode::QueryJwt, "query.jwt", true),
            (ResponseMode::Jwt, "jwt", true),
        ] {
            assert_eq!(mode.as_str(), text);
            assert_eq!(text.parse(), Ok(mode));
            assert_eq!(mode.is_jwt(), jwt);
        }
        for bad in [
            "fragment",
            "form_post",
            "fragment.jwt",
            "form_post.jwt",
            "",
            "JWT",
        ] {
            assert!(bad.parse::<ResponseMode>().is_err(), "{bad}");
        }
    }

    fn with_modes(modes: Option<Vec<ResponseMode>>) -> Result<Client, DomainError> {
        let mut new = new_client(ClientType::Confidential);
        new.response_modes = modes;
        Client::register(new, Some(secret("s3cret").hash()), now())
    }

    #[test]
    fn response_modes_predicates() {
        use ResponseMode::{Jwt, Query, QueryJwt};
        let any = with_modes(None).unwrap();
        assert!(any.response_modes().is_none());
        assert!(
            [Query, QueryJwt, Jwt]
                .iter()
                .all(|m| any.allows_response_mode(*m))
        );
        assert!(!any.requires_signed_response());
        assert!(!any.declares_signed_response());

        let jwt = with_modes(Some(vec![Jwt])).unwrap();
        assert!(jwt.allows_response_mode(QueryJwt) && jwt.allows_response_mode(Jwt));
        assert!(!jwt.allows_response_mode(Query));
        assert!(jwt.requires_signed_response());
        assert!(jwt.declares_signed_response());

        let query = with_modes(Some(vec![Query])).unwrap();
        assert!(query.allows_response_mode(Query));
        assert!(!query.allows_response_mode(Jwt) && !query.allows_response_mode(QueryJwt));
        assert!(!query.requires_signed_response());
        assert!(!query.declares_signed_response());

        let both = with_modes(Some(vec![Query, Jwt])).unwrap();
        assert!(!both.requires_signed_response());
        assert!(both.declares_signed_response());
        assert_eq!(both.response_modes(), Some(&[Query, Jwt][..]));
        assert_eq!(
            Client::from_record(both.to_record()).response_modes(),
            Some(&[Query, Jwt][..])
        );
    }

    #[test]
    fn response_modes_must_be_non_empty_and_unique() {
        assert_eq!(
            with_modes(Some(vec![])).unwrap_err(),
            DomainError::ClientInvariant("response_modes must not be empty")
        );
        assert_eq!(
            with_modes(Some(vec![ResponseMode::Jwt, ResponseMode::Jwt])).unwrap_err(),
            DomainError::ClientInvariant("response_modes must not contain duplicates")
        );
    }

    #[test]
    fn response_modes_and_alg_update() {
        let mut client = with_modes(Some(vec![ResponseMode::Jwt])).unwrap();
        client.update(ClientUpdate::default(), now()).unwrap();
        assert_eq!(client.response_modes(), Some(&[ResponseMode::Jwt][..]));
        client
            .update(
                ClientUpdate {
                    response_modes: Some(None),
                    authorization_signed_response_alg: Some(SigningAlgorithm::Rs256),
                    ..Default::default()
                },
                now(),
            )
            .unwrap();
        assert!(client.response_modes().is_none());
        assert_eq!(
            client.authorization_signed_response_alg(),
            SigningAlgorithm::Rs256
        );
    }

    #[test]
    fn fapi2_sender_constraint_fills_the_omitted_values() {
        let cases = [
            (None, None, (true, false), (false, true)),
            (Some(true), None, (true, false), (true, false)),
            (None, Some(true), (false, true), (false, true)),
            (Some(false), None, (false, false), (false, true)),
            (None, Some(false), (true, false), (false, false)),
            (Some(true), Some(true), (true, true), (true, true)),
            (Some(false), Some(false), (false, false), (false, false)),
        ];
        for (dpop, cert, jwt, mtls) in cases {
            assert_eq!(
                SecurityProfile::fapi2_sender_constraint(
                    &TokenEndpointAuthMethod::PrivateKeyJwt,
                    dpop,
                    cert
                ),
                jwt,
                "private_key_jwt {dpop:?} {cert:?}"
            );
            assert_eq!(
                SecurityProfile::fapi2_sender_constraint(
                    &TokenEndpointAuthMethod::TlsClientAuth,
                    dpop,
                    cert
                ),
                mtls,
                "tls_client_auth {dpop:?} {cert:?}"
            );
        }
    }

    #[test]
    fn fapi2_update_handles_the_sender_constraint() {
        let mut client = fapi2_client();
        let off = |dpop, cert| ClientUpdate {
            dpop_bound_access_tokens: dpop,
            tls_client_certificate_bound_access_tokens: cert,
            ..Default::default()
        };
        // Both false violates the invariant and leaves the client as it was.
        let before = client.to_record();
        assert!(matches!(
            client.update(off(Some(false), Some(false)), now()),
            Err(DomainError::ClientInvariant(_))
        ));
        assert_eq!(client.to_record(), before);
        // Omitting both keeps the values.
        client.update(off(None, None), now()).unwrap();
        assert_eq!(client.to_record(), before);
        // A FAPI client may use the certificate alone.
        client.update(off(Some(false), Some(true)), now()).unwrap();
        assert!(!client.dpop_bound_access_tokens());
        assert!(client.tls_client_certificate_bound_access_tokens());

        // Setting the profile fills the sender constraint from the authentication method.
        for (method, expected) in [
            (TokenEndpointAuthMethod::PrivateKeyJwt, (true, false)),
            (TokenEndpointAuthMethod::TlsClientAuth, (false, true)),
        ] {
            let mut new = fapi2_input();
            new.security_profile = None;
            new.tls_client_auth_subject =
                (method == TokenEndpointAuthMethod::TlsClientAuth).then(dn);
            new.auth_method = method;
            new.dpop_bound_access_tokens = false;
            new.tls_client_certificate_bound_access_tokens = false;
            new.require_pushed_authorization_requests = false;
            new.access_token_signing_alg = SigningAlgorithm::Rs256;
            new.introspection_signed_response_alg = SigningAlgorithm::Rs256;
            new.authorization_signed_response_alg = SigningAlgorithm::Rs256;
            let mut plain = Client::register(new, None, now()).unwrap();
            plain
                .update(
                    ClientUpdate {
                        security_profile: Some(Some(SecurityProfile::Fapi2)),
                        ..Default::default()
                    },
                    now(),
                )
                .unwrap();
            assert_eq!(
                (
                    plain.dpop_bound_access_tokens(),
                    plain.tls_client_certificate_bound_access_tokens()
                ),
                expected
            );
        }
    }

    #[test]
    fn fapi2_update_keeps_the_profile_and_fills_omitted_values() {
        let mut client = fapi2_client();
        let before = client.to_record();
        client.update(ClientUpdate::default(), now()).unwrap();
        assert_eq!(client.to_record(), before);
        let off = ClientUpdate {
            dpop_bound_access_tokens: Some(false),
            ..Default::default()
        };
        assert!(matches!(
            client.update(off, now()),
            Err(DomainError::ClientInvariant(_))
        ));
        assert_eq!(client.to_record(), before);

        // Setting the profile on a client without one fills the omitted values.
        let mut plain_new = fapi2_input();
        plain_new.security_profile = None;
        plain_new.dpop_bound_access_tokens = false;
        plain_new.require_pushed_authorization_requests = false;
        plain_new.access_token_signing_alg = SigningAlgorithm::Rs256;
        plain_new.introspection_signed_response_alg = SigningAlgorithm::Rs256;
        plain_new.authorization_signed_response_alg = SigningAlgorithm::Rs256;
        let mut plain = Client::register(plain_new, None, now()).unwrap();
        let set = || ClientUpdate {
            security_profile: Some(Some(SecurityProfile::Fapi2)),
            ..Default::default()
        };
        plain.update(set(), now()).unwrap();
        assert_eq!(plain.security_profile(), Some(SecurityProfile::Fapi2));
        assert!(plain.dpop_bound_access_tokens());
        assert!(plain.require_pushed_authorization_requests());
        assert_eq!(plain.access_token_signing_alg(), SigningAlgorithm::Es256);
        assert_eq!(
            plain.introspection_signed_response_alg(),
            SigningAlgorithm::Es256
        );
        assert_eq!(
            plain.authorization_signed_response_alg(),
            SigningAlgorithm::Es256
        );

        // An explicit value that violates the profile fails.
        let mut plain = Client::register(
            {
                let mut n = fapi2_input();
                n.security_profile = None;
                n
            },
            None,
            now(),
        )
        .unwrap();
        let explicit = ClientUpdate {
            access_token_signing_alg: Some(SigningAlgorithm::Rs256),
            ..set()
        };
        assert!(plain.update(explicit, now()).is_err());

        // A secret-authenticated client cannot get the profile.
        let mut secret_client = confidential();
        assert_eq!(
            secret_client.update(set(), now()),
            Err(DomainError::ClientInvariant(
                "fapi2 client must use private_key_jwt, tls_client_auth or self_signed_tls_client_auth"
            ))
        );
        assert_eq!(secret_client.security_profile(), None);
    }

    #[test]
    fn fapi2_can_be_removed_by_update_and_the_values_stay() {
        let mut client = fapi2_client();
        let remove = ClientUpdate {
            security_profile: Some(None),
            ..Default::default()
        };
        client.update(remove, now()).unwrap();
        assert_eq!(client.security_profile(), None);
        assert!(client.dpop_bound_access_tokens());
        assert!(client.require_pushed_authorization_requests());
        assert_eq!(client.access_token_signing_alg(), SigningAlgorithm::Es256);
        assert_eq!(
            client.introspection_signed_response_alg(),
            SigningAlgorithm::Es256
        );
    }

    #[test]
    fn fapi2_cannot_be_removed_by_replace_or_refresh() {
        let cannot = DomainError::invalid("security_profile", "cannot be removed");
        // The profile-less input also changes the auth family, which must not hide the error.
        let mut dynamic =
            Client::register_dynamic(fapi2_input(), None, dynamic_registration("x"), now())
                .unwrap();
        let before = dynamic.to_record();
        assert_eq!(
            dynamic.replace_registration(
                new_client(ClientType::Confidential),
                dynamic_registration("x"),
                now()
            ),
            Err(cannot.clone())
        );
        assert_eq!(dynamic.to_record(), before);
        let mut kept = fapi2_input();
        kept.redirect_uris = vec![uri("https://a.example/other")];
        dynamic
            .replace_registration(kept, dynamic_registration("x"), now())
            .unwrap();
        assert_eq!(dynamic.security_profile(), Some(SecurityProfile::Fapi2));

        let mut md_input = fapi2_input();
        md_input.id = md_id();
        let mut md = Client::register_from_metadata_document(md_input, md_state(0), now()).unwrap();
        let mut plain = new_client(ClientType::Public);
        plain.id = md_id();
        assert_eq!(
            md.refresh_metadata_document(plain, md_state(10), now()),
            Err(cannot)
        );
        assert_eq!(md.security_profile(), Some(SecurityProfile::Fapi2));
        // A metadata document client cannot be edited, so it cannot drop the profile either.
        let remove = ClientUpdate {
            security_profile: Some(None),
            ..Default::default()
        };
        assert!(matches!(
            md.update(remove, now()),
            Err(DomainError::InvalidState(_))
        ));
    }

    // ---- mutual TLS (RFC 8705) ----

    fn mtls_input(method: TokenEndpointAuthMethod) -> NewClient {
        let mut new = jwt_client_input();
        new.auth_method = method;
        new.tls_client_auth_subject = None;
        new
    }

    fn dn() -> TlsClientAuthSubject {
        TlsClientAuthSubject::new("tls_client_auth_subject_dn", "CN=app,O=Example").unwrap()
    }

    #[test]
    fn tls_client_auth_needs_a_subject_and_others_must_not_have_one() {
        let mut new = mtls_input(TokenEndpointAuthMethod::TlsClientAuth);
        assert_eq!(
            Client::register(new.clone(), None, now()).unwrap_err(),
            DomainError::ClientInvariant(
                "tls_client_auth client requires a tls_client_auth subject"
            )
        );
        new.tls_client_auth_subject = Some(dn());
        let client = Client::register(new.clone(), None, now()).unwrap();
        assert_eq!(client.tls_client_auth_subject(), Some(&dn()));
        assert_eq!(
            Client::from_record(client.to_record()).tls_client_auth_subject(),
            Some(&dn())
        );
        // No keys is fine for tls_client_auth.
        new.keys = None;
        assert!(Client::register(new.clone(), None, now()).is_ok());
        // A secret is not.
        assert_eq!(
            Client::register(new, Some(secret("x").hash()), now()).unwrap_err(),
            DomainError::ClientInvariant("tls_client_auth client must not have a secret")
        );
        let mut pkjwt = jwt_client_input();
        pkjwt.tls_client_auth_subject = Some(dn());
        assert_eq!(
            Client::register(pkjwt, None, now()).unwrap_err(),
            DomainError::ClientInvariant(
                "a tls_client_auth subject is only for tls_client_auth clients"
            )
        );
    }

    #[test]
    fn self_signed_tls_client_auth_needs_keys() {
        let mut new = mtls_input(TokenEndpointAuthMethod::SelfSignedTlsClientAuth);
        assert!(Client::register(new.clone(), None, now()).is_ok());
        new.keys = None;
        assert_eq!(
            Client::register(new, None, now()).unwrap_err(),
            DomainError::ClientInvariant("self_signed_tls_client_auth client requires keys")
        );
    }

    #[test]
    fn fapi2_accepts_the_mutual_tls_methods() {
        for method in [
            TokenEndpointAuthMethod::TlsClientAuth,
            TokenEndpointAuthMethod::SelfSignedTlsClientAuth,
        ] {
            let mut new = fapi2_input();
            new.tls_client_auth_subject =
                (method == TokenEndpointAuthMethod::TlsClientAuth).then(dn);
            new.auth_method = method;
            assert!(Client::register(new, None, now()).is_ok());
        }
    }

    #[test]
    fn update_to_and_from_tls_client_auth() {
        let mut client = Client::register(jwt_client_input(), None, now()).unwrap();
        client
            .update(
                ClientUpdate {
                    auth_method: Some(TokenEndpointAuthMethod::TlsClientAuth),
                    tls_client_auth_subject: Some(dn()),
                    ..Default::default()
                },
                now(),
            )
            .unwrap();
        assert_eq!(client.tls_client_auth_subject(), Some(&dn()));
        // Unrelated updates keep the subject.
        client
            .update(
                ClientUpdate {
                    skip_consent: Some(true),
                    ..Default::default()
                },
                now(),
            )
            .unwrap();
        assert_eq!(client.tls_client_auth_subject(), Some(&dn()));
        client
            .update(
                ClientUpdate {
                    auth_method: Some(TokenEndpointAuthMethod::PrivateKeyJwt),
                    ..Default::default()
                },
                now(),
            )
            .unwrap();
        assert_eq!(client.tls_client_auth_subject(), None);

        let mut basic = confidential();
        let err = basic
            .update(
                ClientUpdate {
                    auth_method: Some(TokenEndpointAuthMethod::TlsClientAuth),
                    tls_client_auth_subject: Some(dn()),
                    ..Default::default()
                },
                now(),
            )
            .unwrap_err();
        assert_eq!(
            err,
            DomainError::invalid(
                "auth_method",
                "cannot switch between secret and mutual TLS methods"
            )
        );
        let mut mtls = Client::register(
            mtls_input(TokenEndpointAuthMethod::SelfSignedTlsClientAuth),
            None,
            now(),
        )
        .unwrap();
        let to = |method| ClientUpdate {
            auth_method: Some(method),
            ..Default::default()
        };
        assert_eq!(
            mtls.update(to(TokenEndpointAuthMethod::ClientSecretBasic), now())
                .unwrap_err(),
            DomainError::invalid(
                "auth_method",
                "cannot switch between secret and mutual TLS methods"
            )
        );
        // none <-> mtls is an invariant violation (public clients use none only).
        assert!(matches!(
            mtls.update(to(TokenEndpointAuthMethod::None), now()),
            Err(DomainError::ClientInvariant(_))
        ));
        let mut public = Client::register(new_client(ClientType::Public), None, now()).unwrap();
        assert!(matches!(
            public.update(to(TokenEndpointAuthMethod::SelfSignedTlsClientAuth), now()),
            Err(DomainError::ClientInvariant(_))
        ));
        // pkjwt <-> self_signed and tls_client_auth <-> self_signed pass.
        mtls.update(to(TokenEndpointAuthMethod::PrivateKeyJwt), now())
            .unwrap();
        mtls.update(to(TokenEndpointAuthMethod::SelfSignedTlsClientAuth), now())
            .unwrap();
        mtls.update(
            ClientUpdate {
                tls_client_auth_subject: Some(dn()),
                ..to(TokenEndpointAuthMethod::TlsClientAuth)
            },
            now(),
        )
        .unwrap();
        mtls.update(to(TokenEndpointAuthMethod::SelfSignedTlsClientAuth), now())
            .unwrap();
        assert_eq!(mtls.tls_client_auth_subject(), None);
    }

    #[test]
    fn tls_client_auth_subject_values() {
        let ok = [
            ("tls_client_auth_subject_dn", "CN=a,O=b"),
            ("tls_client_auth_san_dns", "app.example.com"),
            ("tls_client_auth_san_uri", "spiffe://example.org/app"),
            ("tls_client_auth_san_ip", "2001:db8::1"),
            ("tls_client_auth_san_email", "app@example.com"),
        ];
        for (member, value) in ok {
            let subject = TlsClientAuthSubject::new(member, value).unwrap();
            assert_eq!(subject.member(), member);
            assert_eq!(subject.value(), value);
            assert_eq!(
                TlsClientAuthSubject::from_stored(subject.kind(), &subject.value()),
                Ok(subject)
            );
        }
        let bad = [
            ("tls_client_auth_subject_dn", ""),
            ("tls_client_auth_subject_dn", "CN=a\nb"),
            ("tls_client_auth_san_dns", "*.example.com"),
            ("tls_client_auth_san_dns", "example.com."),
            ("tls_client_auth_san_dns", "-a.example.com"),
            ("tls_client_auth_san_dns", "a_b.example.com"),
            ("tls_client_auth_san_uri", "no-scheme"),
            ("tls_client_auth_san_uri", "1x://a"),
            ("tls_client_auth_san_ip", "999.1.1.1"),
            ("tls_client_auth_san_email", "a@@b"),
            ("tls_client_auth_san_email", "@b"),
            ("tls_client_auth_san_email", "a@"),
            ("unknown", "x"),
        ];
        for (member, value) in bad {
            assert!(
                TlsClientAuthSubject::new(member, value).is_err(),
                "{member} {value}"
            );
        }
        assert!(
            TlsClientAuthSubject::new("tls_client_auth_subject_dn", &"a".repeat(1025)).is_err()
        );
        assert!(TlsClientAuthSubject::from_stored("nope", "x").is_err());
    }

    #[test]
    fn mutual_tls_method_names_parse() {
        assert_eq!(
            "tls_client_auth".parse::<TokenEndpointAuthMethod>(),
            Ok(TokenEndpointAuthMethod::TlsClientAuth)
        );
        assert_eq!(
            TokenEndpointAuthMethod::parse_builtin("self_signed_tls_client_auth"),
            Ok(TokenEndpointAuthMethod::SelfSignedTlsClientAuth)
        );
    }
}
