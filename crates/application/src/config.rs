use std::collections::BTreeSet;

use komainu_domain::{
    AccessTokenFormat, Acr, AuthorizationDetailType, Client, GrantType, ResourceUri, ScopeToken,
    Secret, SigningAlgorithm, SigningPolicy, TokenEndpointAuthMethod,
};
use komainu_jose::x509::TrustAnchors;
use time::Duration;
use url::Url;

use crate::port::AuthorizationDetailTypeDefinition;
use crate::signing::SigningConfig;
use crate::token::AuthMethodRegistry;

/// A scope the server knows, with its consent-screen description.
#[derive(Debug, Clone)]
pub struct ScopeDefinition {
    pub name: ScopeToken,
    /// Shown on the consent screen. 1..=200 chars, validated by komainu-server when loading config
    /// (application does not re-validate).
    pub description: String,
}

/// Who may register clients dynamically (RFC 7591).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RegistrationMode {
    /// The registration endpoint does not exist.
    #[default]
    Disabled,
    /// Registration needs an initial access token.
    InitialAccessToken,
    /// Anyone may register.
    Open,
}

/// Settings of dynamic client registration.
///
/// Start from [`RegistrationPolicy::new`] and adjust with the `with_*` methods; the struct is
/// `#[non_exhaustive]`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RegistrationPolicy {
    pub mode: RegistrationMode,
    /// Scopes a dynamic client may request. `None` means every configured scope.
    pub allowed_scopes: Option<Vec<ScopeToken>>,
    /// `authorization_details` types a dynamic client may register. `None` means every type the
    /// server supports. They must be among the types of the `AuthorizationDetailsPolicy`
    /// (checked by `KomainuBuilder::build`).
    pub allowed_authorization_details_types: Option<Vec<AuthorizationDetailType>>,
    /// `access_token_audiences` given to every dynamic client.
    /// At most [`Client::MAX_ACCESS_TOKEN_AUDIENCES`] values, without duplicates; checked by
    /// [`ApplicationConfig::validate`] when the policy is used.
    pub access_token_audiences: Vec<ResourceUri>,
    /// Format of the access tokens of the clients this policy creates. Defaults to
    /// [`AccessTokenFormat::Opaque`].
    pub access_token_format: AccessTokenFormat,
    /// Signing algorithm of their JWT access tokens. Used only when `access_token_format` is
    /// [`AccessTokenFormat::Jwt`]. Defaults to [`SigningAlgorithm::Es256`].
    pub access_token_signing_alg: SigningAlgorithm,
    /// Unused dynamic clients older than this are deleted by `purge_expired`. `None` turns the
    /// automatic deletion off. Must be at least one hour. Defaults to 24 hours.
    pub unused_client_ttl: Option<Duration>,
    /// Registrations must carry a software statement.
    pub require_software_statement: bool,
}

impl RegistrationPolicy {
    /// Creates a policy with the given mode and the defaults of every other field.
    pub fn new(mode: RegistrationMode) -> Self {
        Self {
            mode,
            allowed_scopes: None,
            allowed_authorization_details_types: None,
            access_token_audiences: Vec::new(),
            access_token_format: AccessTokenFormat::Opaque,
            access_token_signing_alg: SigningAlgorithm::Es256,
            unused_client_ttl: Some(Duration::hours(24)),
            require_software_statement: false,
        }
    }

    /// Sets `allowed_scopes`.
    #[must_use]
    pub fn with_allowed_scopes(mut self, value: Vec<ScopeToken>) -> Self {
        self.allowed_scopes = Some(value);
        self
    }

    /// Sets `allowed_authorization_details_types`.
    #[must_use]
    pub fn with_allowed_authorization_details_types(
        mut self,
        value: Vec<AuthorizationDetailType>,
    ) -> Self {
        self.allowed_authorization_details_types = Some(value);
        self
    }

    /// Sets `access_token_audiences`.
    #[must_use]
    pub fn with_access_token_audiences(mut self, value: Vec<ResourceUri>) -> Self {
        self.access_token_audiences = value;
        self
    }

    /// Sets `access_token_format`.
    #[must_use]
    pub fn with_access_token_format(mut self, value: AccessTokenFormat) -> Self {
        self.access_token_format = value;
        self
    }

    /// Sets `access_token_signing_alg`.
    #[must_use]
    pub fn with_access_token_signing_alg(mut self, value: SigningAlgorithm) -> Self {
        self.access_token_signing_alg = value;
        self
    }

    /// Sets `unused_client_ttl`. `None` turns the automatic deletion off.
    #[must_use]
    pub fn with_unused_client_ttl(mut self, value: Option<Duration>) -> Self {
        self.unused_client_ttl = value;
        self
    }

    /// Sets `require_software_statement`.
    #[must_use]
    pub fn with_require_software_statement(mut self, value: bool) -> Self {
        self.require_software_statement = value;
        self
    }
}

impl Default for RegistrationPolicy {
    fn default() -> Self {
        Self::new(RegistrationMode::Disabled)
    }
}

/// Policy for client ID metadata documents
/// (draft-ietf-oauth-client-id-metadata-document-03).
///
/// Start from [`ClientMetadataDocumentPolicy::new`] and adjust with the `with_*` methods; the
/// struct is `#[non_exhaustive]`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ClientMetadataDocumentPolicy {
    /// `false` (default): URL client ids are unknown clients and nothing is fetched.
    pub enabled: bool,
    /// Empty: every host. `*.example.com` matches subdomains of `example.com` (not itself).
    pub allowed_hosts: Vec<HostPattern>,
    /// `None`: every scope the server defines.
    pub allowed_scopes: Option<Vec<ScopeToken>>,
    /// `None`: every `authorization_details` type the server supports. They must be among the
    /// types of the `AuthorizationDetailsPolicy` (checked by `KomainuBuilder::build`).
    pub allowed_authorization_details_types: Option<Vec<AuthorizationDetailType>>,
    /// `access_token_audiences` given to every metadata document client.
    /// At most [`Client::MAX_ACCESS_TOKEN_AUDIENCES`] values, without duplicates; checked by
    /// [`ApplicationConfig::validate`] when the policy is used.
    pub access_token_audiences: Vec<ResourceUri>,
    /// Format of the access tokens of the clients this policy creates. Defaults to
    /// [`AccessTokenFormat::Opaque`].
    pub access_token_format: AccessTokenFormat,
    /// Signing algorithm of their JWT access tokens. Used only when `access_token_format` is
    /// [`AccessTokenFormat::Jwt`]. Defaults to [`SigningAlgorithm::Es256`].
    pub access_token_signing_alg: SigningAlgorithm,
    /// Never-used metadata document clients older than this are deleted by
    /// `MaintenanceService::purge_expired`. `None`: never. Default 24 hours, at least 1 hour.
    /// Independent of [`RegistrationPolicy::unused_client_ttl`].
    pub unused_client_ttl: Option<Duration>,
}

impl ClientMetadataDocumentPolicy {
    /// Empty `allowed_hosts`, `allowed_scopes: None`, no audiences and
    /// `unused_client_ttl: Some(24 hours)`.
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            allowed_hosts: Vec::new(),
            allowed_scopes: None,
            allowed_authorization_details_types: None,
            access_token_audiences: Vec::new(),
            access_token_format: AccessTokenFormat::Opaque,
            access_token_signing_alg: SigningAlgorithm::Es256,
            unused_client_ttl: Some(Duration::hours(24)),
        }
    }

    /// Sets `allowed_hosts`.
    #[must_use]
    pub fn with_allowed_hosts(mut self, value: Vec<HostPattern>) -> Self {
        self.allowed_hosts = value;
        self
    }

    /// Sets `allowed_scopes`.
    #[must_use]
    pub fn with_allowed_scopes(mut self, value: Vec<ScopeToken>) -> Self {
        self.allowed_scopes = Some(value);
        self
    }

    /// Sets `allowed_authorization_details_types`.
    #[must_use]
    pub fn with_allowed_authorization_details_types(
        mut self,
        value: Vec<AuthorizationDetailType>,
    ) -> Self {
        self.allowed_authorization_details_types = Some(value);
        self
    }

    /// Sets `access_token_audiences`.
    #[must_use]
    pub fn with_access_token_audiences(mut self, value: Vec<ResourceUri>) -> Self {
        self.access_token_audiences = value;
        self
    }

    /// Sets `access_token_format`.
    #[must_use]
    pub fn with_access_token_format(mut self, value: AccessTokenFormat) -> Self {
        self.access_token_format = value;
        self
    }

    /// Sets `access_token_signing_alg`.
    #[must_use]
    pub fn with_access_token_signing_alg(mut self, value: SigningAlgorithm) -> Self {
        self.access_token_signing_alg = value;
        self
    }

    /// Sets `unused_client_ttl`. `None` turns the automatic deletion off.
    #[must_use]
    pub fn with_unused_client_ttl(mut self, value: Option<Duration>) -> Self {
        self.unused_client_ttl = value;
        self
    }
}

impl Default for ClientMetadataDocumentPolicy {
    fn default() -> Self {
        Self::new(false)
    }
}

/// An `allowed_hosts` entry: `example.com` (exact, ASCII case-insensitive) or `*.example.com`
/// (proper subdomains of `example.com`).
///
/// A host with a trailing dot (`example.com.`) is matched literally, so it matches neither form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPattern {
    /// Lower-cased host name without the `*.` prefix.
    host: String,
    wildcard: bool,
}

impl HostPattern {
    /// Parses `example.com` or `*.example.com`. Empty input, a bare `*.`, a `*` anywhere but a
    /// leading `*.`, and values that are not host names (IP literals, ports, a trailing dot, ...)
    /// are [`ApplicationConfigError::ClientMetadataHostPatternInvalid`].
    pub fn parse(value: &str) -> Result<Self, ApplicationConfigError> {
        let invalid = || ApplicationConfigError::ClientMetadataHostPatternInvalid(value.to_owned());
        let (wildcard, host) = match value.strip_prefix("*.") {
            Some(rest) => (true, rest),
            None => (false, value),
        };
        if !is_host_name(host) {
            return Err(invalid());
        }
        Ok(Self {
            host: host.to_ascii_lowercase(),
            wildcard,
        })
    }

    /// Whether `host` (as `url` parses it: lower-case, IDN in punycode) matches.
    pub fn matches(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        if self.wildcard {
            host.strip_suffix(&self.host)
                .and_then(|prefix| prefix.strip_suffix('.'))
                .is_some_and(|label| !label.is_empty())
        } else {
            host == self.host
        }
    }
}

/// Dot-separated labels of 1..=63 ASCII letters, digits and inner hyphens (253 bytes at most).
/// Not an IPv4 literal: the last label must contain a letter.
fn is_host_name(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
        && host
            .rsplit('.')
            .next()
            .is_some_and(|last| last.bytes().any(|b| b.is_ascii_alphabetic()))
}

/// How the resource owner signs in.
///
/// The default is `Screen { password: true }`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginMode {
    /// komainu's own login screen.
    Screen {
        /// Whether the screen takes a username and password. `false` needs an identity
        /// provider, which does not exist yet, so `KomainuBuilder::build` rejects it.
        password: bool,
    },
    /// Your own route: `GET /login` redirects (`303`) to `login_url` with `request_id`
    /// added to its query, and the route calls `complete_login` when it has identified the
    /// user. It must report when the user authenticated (`AuthenticatedUser::auth_time`).
    ///
    /// With the Device Authorization Grant, a `GET /device` without a session redirects to
    /// `login_url` with `device_login` (and `user_code` when the code from the link is carried
    /// over) instead, and the route calls `complete_device_login`. `POST /device/login`
    /// answers `400`.
    ///
    /// `KomainuBuilder` requires a `ResourceOwnerAuthenticator` for this mode, of which only
    /// `is_active` is called. `BuiltinAuthenticator` is not the default: it treats a
    /// `Subject` that is not in komainu's users as inactive.
    External {
        /// An absolute `http` or `https` URL without a fragment and without `request_id`,
        /// `device_login` or `user_code` in its query, on the host of the issuer (the port may
        /// differ), so that your route receives the `komainu_csrf` and `komainu_device_csrf`
        /// cookies. `https` when the issuer is `https`.
        login_url: String,
    },
}

impl Default for LoginMode {
    fn default() -> Self {
        Self::Screen { password: true }
    }
}

/// Settings of the use cases.
///
/// Start from [`ApplicationConfig::new`] and adjust with the `with_*` methods; the struct is
/// `#[non_exhaustive]`, so it cannot be built with a struct expression outside this crate.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ApplicationConfig {
    pub authorization_code_ttl: Duration,
    pub access_token_ttl: Duration,
    pub refresh_token_ttl: Duration,
    /// Upper bound on a refresh token's life, counted from the grant's creation. `None`: no bound.
    /// Defaults to `None`.
    pub refresh_token_max_lifetime: Option<Duration>,
    pub authorization_request_ttl: Duration,
    /// Lifetime of a `request_uri` issued by `/par` (RFC 9126). `validate` accepts 1 to 600
    /// seconds. Defaults to 60 seconds.
    pub pushed_authorization_request_ttl: Duration,
    /// Lifetime of a pre-authorized code when the request gives none (OID4VCI 1.0 §3.5).
    /// `validate` accepts 60 to 86400 seconds. Defaults to 300 seconds.
    pub pre_authorized_code_ttl: Duration,
    /// Every `/authorize` request must carry a `request_uri` from `/par`. Defaults to `false`.
    pub require_pushed_authorization_requests: bool,
    /// RFC 9101 §10.5: every client must push a signed request object. Default `false`.
    pub require_signed_request_object: bool,
    pub login_session_ttl: Duration,
    /// How the resource owner signs in. Defaults to komainu's screen with a password.
    pub login: LoginMode,
    /// The `acr` values the way of signing in can reach. A request that asks for one of them
    /// with `acr_values` sends a session without it to sign in again. Defaults to empty.
    pub acr_values_supported: Vec<Acr>,
    pub require_state: bool,
    pub allow_public_clients: bool,
    /// Accept redirect URIs with a private-use scheme (RFC 8252 §7.1, such as
    /// `com.example.app:/cb`) for public clients. MCP allows only `https` and `localhost`
    /// redirect URIs, so this defaults to `false`: registration (admin, DCR, CIMD) rejects
    /// them, and `/authorize` refuses such a redirect URI of an already registered client
    /// (`NonRedirectableError::RedirectUriSchemeNotAllowed`).
    pub allow_private_use_redirect_schemes: bool,
    /// Scopes the server knows. Client allowed_scopes must be a subset.
    pub scopes: Vec<ScopeDefinition>,
    /// `authorization_details` types the server supports, with their consent-screen
    /// descriptions. Only used to build the default `ConfiguredAuthorizationDetailsPolicy`; a
    /// policy given to `KomainuBuilder::authorization_details_policy` takes precedence.
    /// [`Self::validate`] rejects a repeated `type`.
    pub authorization_details_types: Vec<AuthorizationDetailTypeDefinition>,
    /// Expired rows are deleted this long after expiry (F-13).
    pub purge_grace: Duration,
    pub audit_retention: Duration,
    /// The server's issuer identifier (for example `"https://as.example.com"`, no trailing `/`).
    /// Sent as `iss` in authorization responses (RFC 9207), and assertions must have this
    /// value or `"{issuer}/token"` as `aud`. With `komainu-http` it must equal
    /// `HttpConfig::public_base_url()` (checked by `AppState::new`).
    pub issuer: String,
    /// Signing keys of the AS. `None` means the AS signs nothing. Defaults to `None`.
    pub signing: Option<SigningConfig>,
    /// Grant types turned off. Must not contain `AuthorizationCode` (see [`Self::validate`]).
    /// Defaults to empty.
    pub disabled_grant_types: BTreeSet<GrantType>,
    /// Client authentication methods turned off. Defaults to empty.
    pub disabled_auth_methods: BTreeSet<TokenEndpointAuthMethod>,
    /// Client certificates reach the use cases (RFC 8705). Default `false`: the mutual TLS
    /// methods are unavailable. `KomainuBuilder` overwrites it with
    /// `HttpConfig::trusted_proxies().client_certificates()`.
    pub client_certificates: bool,
    /// The base URL of the endpoints that ask for a client certificate (RFC 8705 §5), without a
    /// trailing `/`. Default `None`. Used only while `client_certificates` is on: it is
    /// advertised as `mtls_endpoint_aliases`, and a DPoP proof `htu` or a client assertion `aud`
    /// may name it. `KomainuBuilder` overwrites it with `HttpConfig::mtls_base_url()`; a caller
    /// that builds `AppState` directly sets it with [`ApplicationConfig::with_mtls_base_url`].
    pub mtls_base_url: Option<String>,
    /// Trust anchors of `tls_client_auth`. Default `None`: `tls_client_auth` is unavailable.
    pub tls_client_auth_trust_anchors: Option<TrustAnchors>,
    /// Dynamic client registration. Defaults to [`RegistrationMode::Disabled`].
    pub registration: RegistrationPolicy,
    /// Client ID metadata documents. Defaults to disabled.
    pub client_metadata_document: ClientMetadataDocumentPolicy,
    /// DPoP (RFC 9449). Defaults to [`DpopPolicy::new`]. Its ranges are checked by the
    /// [`DpopPolicy`] constructors, so [`Self::validate`] does not look at it.
    pub dpop: DpopPolicy,
    /// Device Authorization Grant (RFC 8628). Defaults to `None`: the flow is off.
    pub device_authorization: Option<DeviceAuthorizationConfig>,
    /// Whether `Dependencies::credential_datasets` is set. Each service's `new` sets it from
    /// the dependencies, so a library user cannot.
    pub(crate) credential_datasets_present: bool,
}

impl ApplicationConfig {
    /// Longest duration any setting may have: 100 years (36 500 days).
    pub const MAX_DURATION: Duration = Duration::days(36_500);

    /// Sets `authorization_code_ttl`.
    #[must_use]
    pub fn with_authorization_code_ttl(mut self, value: Duration) -> Self {
        self.authorization_code_ttl = value;
        self
    }

    /// Sets `access_token_ttl`.
    #[must_use]
    pub fn with_access_token_ttl(mut self, value: Duration) -> Self {
        self.access_token_ttl = value;
        self
    }

    /// Sets `refresh_token_ttl`.
    #[must_use]
    pub fn with_refresh_token_ttl(mut self, value: Duration) -> Self {
        self.refresh_token_ttl = value;
        self
    }

    /// Sets `refresh_token_max_lifetime`.
    #[must_use]
    pub fn with_refresh_token_max_lifetime(mut self, value: Duration) -> Self {
        self.refresh_token_max_lifetime = Some(value);
        self
    }

    /// Sets `authorization_request_ttl`.
    #[must_use]
    pub fn with_authorization_request_ttl(mut self, value: Duration) -> Self {
        self.authorization_request_ttl = value;
        self
    }

    /// Sets `pushed_authorization_request_ttl`.
    #[must_use]
    pub fn with_pushed_authorization_request_ttl(mut self, value: Duration) -> Self {
        self.pushed_authorization_request_ttl = value;
        self
    }

    /// Sets `require_pushed_authorization_requests`.
    #[must_use]
    pub fn with_require_pushed_authorization_requests(mut self, value: bool) -> Self {
        self.require_pushed_authorization_requests = value;
        self
    }

    /// Sets `require_signed_request_object`.
    #[must_use]
    pub fn with_require_signed_request_object(mut self, value: bool) -> Self {
        self.require_signed_request_object = value;
        self
    }

    /// Sets `login_session_ttl`.
    #[must_use]
    pub fn with_login_session_ttl(mut self, value: Duration) -> Self {
        self.login_session_ttl = value;
        self
    }

    /// Sets `login`.
    #[must_use]
    pub fn with_login(mut self, value: LoginMode) -> Self {
        self.login = value;
        self
    }

    /// Sets `acr_values_supported`.
    #[must_use]
    pub fn with_acr_values_supported(mut self, value: Vec<Acr>) -> Self {
        self.acr_values_supported = value;
        self
    }

    /// Sets `require_state`.
    #[must_use]
    pub fn with_require_state(mut self, value: bool) -> Self {
        self.require_state = value;
        self
    }

    /// Sets `allow_public_clients`.
    #[must_use]
    pub fn with_allow_public_clients(mut self, value: bool) -> Self {
        self.allow_public_clients = value;
        self
    }

    /// Sets `allow_private_use_redirect_schemes`.
    #[must_use]
    pub fn with_allow_private_use_redirect_schemes(mut self, value: bool) -> Self {
        self.allow_private_use_redirect_schemes = value;
        self
    }

    /// Sets `scopes`.
    #[must_use]
    pub fn with_scopes(mut self, value: Vec<ScopeDefinition>) -> Self {
        self.scopes = value;
        self
    }

    /// Sets `authorization_details_types`.
    #[must_use]
    pub fn with_authorization_details_types(
        mut self,
        value: Vec<AuthorizationDetailTypeDefinition>,
    ) -> Self {
        self.authorization_details_types = value;
        self
    }

    /// Sets `pre_authorized_code_ttl`.
    #[must_use]
    pub fn with_pre_authorized_code_ttl(mut self, value: Duration) -> Self {
        self.pre_authorized_code_ttl = value;
        self
    }

    /// Sets `purge_grace`.
    #[must_use]
    pub fn with_purge_grace(mut self, value: Duration) -> Self {
        self.purge_grace = value;
        self
    }

    /// Sets `audit_retention`.
    #[must_use]
    pub fn with_audit_retention(mut self, value: Duration) -> Self {
        self.audit_retention = value;
        self
    }

    /// Sets `signing`.
    #[must_use]
    pub fn with_signing(mut self, value: SigningConfig) -> Self {
        self.signing = Some(value);
        self
    }

    /// Sets `disabled_grant_types`.
    #[must_use]
    pub fn with_disabled_grant_types(mut self, value: BTreeSet<GrantType>) -> Self {
        self.disabled_grant_types = value;
        self
    }

    /// Sets `client_certificates`.
    #[must_use]
    pub fn with_client_certificates(mut self, value: bool) -> Self {
        self.client_certificates = value;
        self
    }

    /// Sets `mtls_base_url`.
    #[must_use]
    pub fn with_mtls_base_url(mut self, value: Option<String>) -> Self {
        self.mtls_base_url = value;
        self
    }

    /// The `mtls_base_url` that is in force: `None` unless `client_certificates` is on. The
    /// metadata, the DPoP `htu` check and the assertion `aud` check all use this value, so that
    /// the aliases that are advertised and the aliases that are accepted never differ.
    pub(crate) fn effective_mtls_base_url(&self) -> Option<&str> {
        self.mtls_base_url
            .as_deref()
            .filter(|_| self.client_certificates)
    }

    /// Sets `tls_client_auth_trust_anchors`.
    #[must_use]
    pub fn with_tls_client_auth_trust_anchors(mut self, value: Option<TrustAnchors>) -> Self {
        self.tls_client_auth_trust_anchors = value;
        self
    }

    /// Whether `self_signed_tls_client_auth` can be used: client certificates reach the use
    /// cases.
    pub(crate) fn self_signed_tls_client_auth_available(&self) -> bool {
        self.client_certificates
    }

    /// Whether `tls_client_auth` can be used: client certificates reach the use cases and
    /// there are trust anchors.
    pub(crate) fn tls_client_auth_available(&self) -> bool {
        self.client_certificates && self.tls_client_auth_trust_anchors.is_some()
    }

    /// Sets `disabled_auth_methods`.
    #[must_use]
    pub fn with_disabled_auth_methods(mut self, value: BTreeSet<TokenEndpointAuthMethod>) -> Self {
        self.disabled_auth_methods = value;
        self
    }

    /// Sets `registration`.
    #[must_use]
    pub fn with_registration(mut self, value: RegistrationPolicy) -> Self {
        self.registration = value;
        self
    }

    /// Sets `client_metadata_document`.
    #[must_use]
    pub fn with_client_metadata_document(mut self, value: ClientMetadataDocumentPolicy) -> Self {
        self.client_metadata_document = value;
        self
    }

    /// Sets `dpop`.
    #[must_use]
    pub fn with_dpop(mut self, value: DpopPolicy) -> Self {
        self.dpop = value;
        self
    }

    /// Sets `device_authorization`.
    #[must_use]
    pub fn with_device_authorization(mut self, value: DeviceAuthorizationConfig) -> Self {
        self.device_authorization = Some(value);
        self
    }

    /// The settings when the flow is on: configured, and `device_code` is not in
    /// `disabled_grant_types`.
    pub fn active_device_authorization(&self) -> Option<&DeviceAuthorizationConfig> {
        self.device_authorization
            .as_ref()
            .filter(|_| !self.disabled_grant_types.contains(&GrantType::DeviceCode))
    }

    /// Checks combinations of settings that cannot work together, and that no duration setting
    /// is longer than [`Self::MAX_DURATION`]. For a used registration or client metadata document
    /// policy it also checks the count and the duplicates of `access_token_audiences`. Returns the
    /// first violation.
    pub fn validate(&self) -> Result<(), ApplicationConfigError> {
        if self.issuer.is_empty() {
            return Err(ApplicationConfigError::EmptyIssuer);
        }
        if !(Duration::seconds(1)..=Duration::seconds(600))
            .contains(&self.pushed_authorization_request_ttl)
        {
            return Err(ApplicationConfigError::PushedAuthorizationRequestTtlOutOfRange);
        }
        if !(Duration::seconds(60)..=Duration::seconds(86_400))
            .contains(&self.pre_authorized_code_ttl)
        {
            return Err(ApplicationConfigError::PreAuthorizedCodeTtlOutOfRange);
        }
        if self.device_authorization.as_ref().is_some_and(|device| {
            !(Duration::seconds(60)..=Duration::seconds(1800)).contains(&device.ttl)
        }) {
            return Err(ApplicationConfigError::DeviceAuthorizationTtlOutOfRange);
        }
        if self
            .refresh_token_max_lifetime
            .is_some_and(|max| max <= Duration::ZERO)
        {
            return Err(ApplicationConfigError::RefreshTokenMaxLifetime);
        }
        if self
            .disabled_grant_types
            .contains(&GrantType::AuthorizationCode)
        {
            return Err(ApplicationConfigError::AuthorizationCodeDisabled);
        }
        // Extensions are registered through `Dependencies`; a disabled list cannot name one.
        if let Some(GrantType::Extension(name)) = self
            .disabled_grant_types
            .iter()
            .find(|g| matches!(g, GrantType::Extension(_)))
        {
            return Err(ApplicationConfigError::UnknownGrantType(
                name.as_str().to_owned(),
            ));
        }
        if let Some(TokenEndpointAuthMethod::Extension(name)) = self
            .disabled_auth_methods
            .iter()
            .find(|m| matches!(m, TokenEndpointAuthMethod::Extension(_)))
        {
            return Err(ApplicationConfigError::UnknownAuthMethod(
                name.as_str().to_owned(),
            ));
        }
        if AuthMethodRegistry::builtin(self).available(self).is_empty() {
            return Err(ApplicationConfigError::NoAuthMethod);
        }
        if let Some(signing) = &self.signing
            && signing.policy().retire_overlap() < self.access_token_ttl
        {
            return Err(ApplicationConfigError::RetireOverlapTooShort);
        }
        let mut seen_types = BTreeSet::new();
        for definition in &self.authorization_details_types {
            if !seen_types.insert(definition.detail_type.as_str()) {
                return Err(ApplicationConfigError::AuthorizationDetailsTypeDuplicated(
                    definition.detail_type.as_str().to_owned(),
                ));
            }
        }
        let registration = &self.registration;
        if registration
            .allowed_scopes
            .iter()
            .flatten()
            .any(|scope| !self.scopes.iter().any(|d| d.name == *scope))
        {
            return Err(ApplicationConfigError::RegistrationScopeUndefined);
        }
        if registration
            .unused_client_ttl
            .is_some_and(|ttl| ttl < Duration::hours(1))
        {
            return Err(ApplicationConfigError::UnusedClientTtlTooShort);
        }
        let metadata = &self.client_metadata_document;
        if metadata
            .allowed_scopes
            .iter()
            .flatten()
            .any(|scope| !self.scopes.iter().any(|d| d.name == *scope))
        {
            return Err(ApplicationConfigError::ClientMetadataScopeUndefined);
        }
        if metadata
            .unused_client_ttl
            .is_some_and(|ttl| ttl < Duration::hours(1))
        {
            return Err(ApplicationConfigError::ClientMetadataUnusedTtlTooShort);
        }
        if registration.mode != RegistrationMode::Disabled {
            check_access_token_audiences("registration", &registration.access_token_audiences)?;
            self.check_jwt_access_token(
                "registration",
                registration.access_token_format,
                &registration.access_token_audiences,
                registration.access_token_signing_alg,
            )?;
        }
        if metadata.enabled {
            check_access_token_audiences(
                "client_metadata_document",
                &metadata.access_token_audiences,
            )?;
            self.check_jwt_access_token(
                "client_metadata_document",
                metadata.access_token_format,
                &metadata.access_token_audiences,
                metadata.access_token_signing_alg,
            )?;
        }
        let signing = self.signing.as_ref().map(SigningConfig::policy);
        let durations = [
            ("authorization_code_ttl", Some(self.authorization_code_ttl)),
            ("access_token_ttl", Some(self.access_token_ttl)),
            ("refresh_token_ttl", Some(self.refresh_token_ttl)),
            (
                "refresh_token_max_lifetime",
                self.refresh_token_max_lifetime,
            ),
            (
                "authorization_request_ttl",
                Some(self.authorization_request_ttl),
            ),
            ("login_session_ttl", Some(self.login_session_ttl)),
            ("purge_grace", Some(self.purge_grace)),
            ("audit_retention", Some(self.audit_retention)),
            (
                "registration.unused_client_ttl",
                registration.unused_client_ttl,
            ),
            (
                "client_metadata_document.unused_client_ttl",
                metadata.unused_client_ttl,
            ),
            (
                "signing.active_period",
                signing.map(SigningPolicy::active_period),
            ),
            (
                "signing.retire_overlap",
                signing.map(SigningPolicy::retire_overlap),
            ),
        ];
        for (name, value) in durations {
            if value.is_some_and(|value| value > Self::MAX_DURATION) {
                return Err(ApplicationConfigError::DurationTooLong(name));
            }
        }
        if let LoginMode::External { login_url } = &self.login {
            check_login_url(login_url, &self.issuer)?;
        }
        Ok(())
    }

    /// Checks a policy that issues JWT access tokens: it needs an audience, signing, and an
    /// enabled algorithm. Does nothing for `Opaque`.
    fn check_jwt_access_token(
        &self,
        section: &'static str,
        format: AccessTokenFormat,
        audiences: &[ResourceUri],
        alg: SigningAlgorithm,
    ) -> Result<(), ApplicationConfigError> {
        match format {
            AccessTokenFormat::Opaque => Ok(()),
            AccessTokenFormat::Jwt => {
                if audiences.is_empty() {
                    return Err(ApplicationConfigError::JwtAccessTokenWithoutAudience(
                        section,
                    ));
                }
                let Some(signing) = &self.signing else {
                    return Err(ApplicationConfigError::JwtAccessTokenWithoutSigning(
                        section,
                    ));
                };
                if !signing.algorithms().contains(&alg) {
                    return Err(ApplicationConfigError::JwtAccessTokenAlgorithmDisabled {
                        section,
                        alg,
                    });
                }
                Ok(())
            }
        }
    }

    /// Creates the configuration with the given issuer and the defaults of every other field.
    pub fn new(issuer: impl Into<String>) -> Self {
        Self {
            authorization_code_ttl: Duration::seconds(60),
            access_token_ttl: Duration::seconds(3600),
            refresh_token_ttl: Duration::days(30),
            refresh_token_max_lifetime: None,
            authorization_request_ttl: Duration::seconds(600),
            pushed_authorization_request_ttl: Duration::seconds(60),
            pre_authorized_code_ttl: Duration::seconds(300),
            require_pushed_authorization_requests: false,
            require_signed_request_object: false,
            login_session_ttl: Duration::hours(8),
            login: LoginMode::default(),
            acr_values_supported: Vec::new(),
            require_state: false,
            allow_public_clients: false,
            allow_private_use_redirect_schemes: false,
            scopes: Vec::new(),
            authorization_details_types: Vec::new(),
            purge_grace: Duration::hours(24),
            audit_retention: Duration::days(90),
            issuer: issuer.into(),
            signing: None,
            disabled_grant_types: BTreeSet::new(),
            disabled_auth_methods: BTreeSet::new(),
            client_certificates: false,
            mtls_base_url: None,
            tls_client_auth_trust_anchors: None,
            registration: RegistrationPolicy::default(),
            client_metadata_document: ClientMetadataDocumentPolicy::default(),
            dpop: DpopPolicy::new(),
            device_authorization: None,
            credential_datasets_present: false,
        }
    }
}

/// Device Authorization Grant settings (RFC 8628).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeviceAuthorizationConfig {
    /// Lifetime of the `device_code` and the `user_code`: 60 to 1800 seconds. Defaults to 600.
    pub ttl: Duration,
    /// Also return `verification_uri_complete`, a link that carries the `user_code`. Defaults
    /// to `false`.
    pub verification_uri_complete: bool,
}

impl DeviceAuthorizationConfig {
    /// The defaults.
    pub fn new() -> Self {
        Self {
            ttl: Duration::seconds(600),
            verification_uri_complete: false,
        }
    }

    /// Sets `ttl`.
    #[must_use]
    pub fn with_ttl(mut self, value: Duration) -> Self {
        self.ttl = value;
        self
    }

    /// Sets `verification_uri_complete`.
    #[must_use]
    pub fn with_verification_uri_complete(mut self, value: bool) -> Self {
        self.verification_uri_complete = value;
        self
    }
}

impl Default for DeviceAuthorizationConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// DPoP settings (RFC 9449).
#[derive(Debug, Clone)]
pub struct DpopPolicy {
    iat_leeway: std::time::Duration,
    nonce: Option<DpopNonceConfig>,
}

impl DpopPolicy {
    /// Creates a policy with an `iat` leeway of 60 seconds and no server-provided nonce.
    #[must_use]
    pub fn new() -> Self {
        Self {
            iat_leeway: std::time::Duration::from_secs(60),
            nonce: None,
        }
    }

    /// Sets how far a proof's `iat` may differ from the server's clock.
    ///
    /// # Errors
    ///
    /// [`DpopPolicyError::IatLeewayOutOfRange`] unless `leeway` is 1 to 600 seconds.
    pub fn with_iat_leeway(mut self, leeway: std::time::Duration) -> Result<Self, DpopPolicyError> {
        if !(std::time::Duration::from_secs(1)..=std::time::Duration::from_secs(600))
            .contains(&leeway)
        {
            return Err(DpopPolicyError::IatLeewayOutOfRange);
        }
        self.iat_leeway = leeway;
        Ok(self)
    }

    /// Turns on server-provided nonces (`DPoP-Nonce`), signed with `secret` and valid for
    /// `lifetime`.
    ///
    /// # Errors
    ///
    /// [`DpopPolicyError::NonceLifetimeOutOfRange`] unless `lifetime` is 10 to 3600 seconds.
    pub fn with_nonce(
        mut self,
        secret: DpopNonceSecret,
        lifetime: std::time::Duration,
    ) -> Result<Self, DpopPolicyError> {
        if !(std::time::Duration::from_secs(10)..=std::time::Duration::from_secs(3600))
            .contains(&lifetime)
        {
            return Err(DpopPolicyError::NonceLifetimeOutOfRange);
        }
        self.nonce = Some(DpopNonceConfig { secret, lifetime });
        Ok(self)
    }

    /// How far a proof's `iat` may differ from the server's clock.
    #[must_use]
    pub fn iat_leeway(&self) -> std::time::Duration {
        self.iat_leeway
    }

    /// The nonce settings, or `None` when nonces are off.
    #[must_use]
    pub fn nonce(&self) -> Option<&DpopNonceConfig> {
        self.nonce.as_ref()
    }
}

impl Default for DpopPolicy {
    fn default() -> Self {
        Self::new()
    }
}

/// Settings of the server-provided DPoP nonce. The secret is not exposed.
#[derive(Debug, Clone)]
pub struct DpopNonceConfig {
    secret: DpopNonceSecret,
    lifetime: std::time::Duration,
}

impl DpopNonceConfig {
    pub(crate) fn secret(&self) -> &DpopNonceSecret {
        &self.secret
    }

    /// Issues a nonce valid at `now` (the one the token endpoint hands out).
    #[must_use]
    pub fn issue(&self, now: time::OffsetDateTime) -> String {
        crate::dpop::issue_nonce(self, now)
    }

    /// Whether `value` is a nonce of this configuration that is valid at `now`.
    #[must_use]
    pub fn verify(&self, value: &str, now: time::OffsetDateTime) -> bool {
        crate::dpop::verify_nonce(self, value, now)
    }

    /// How long an issued nonce stays valid.
    #[must_use]
    pub fn lifetime(&self) -> std::time::Duration {
        self.lifetime
    }
}

/// An invalid [`DpopPolicy`] setting.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum DpopPolicyError {
    /// The `iat` leeway is outside 1 to 600 seconds.
    #[error("DPoP iat leeway must be between 1 and 600 seconds")]
    IatLeewayOutOfRange,
    /// The nonce lifetime is outside 10 to 3600 seconds.
    #[error("DPoP nonce lifetime must be between 10 and 3600 seconds")]
    NonceLifetimeOutOfRange,
}

/// A secret of at least 32 bytes that signs DPoP nonces. `Debug` does not print the value.
#[derive(Debug)]
pub struct DpopNonceSecret(Secret<Vec<u8>>);

impl DpopNonceSecret {
    /// Wraps `bytes`.
    ///
    /// # Errors
    ///
    /// [`InvalidNonceSecret`] if `bytes` is shorter than 32 bytes.
    pub fn new(bytes: Vec<u8>) -> Result<Self, InvalidNonceSecret> {
        if bytes.len() < 32 {
            return Err(InvalidNonceSecret);
        }
        Ok(Self(Secret::new(bytes)))
    }

    pub(crate) fn expose<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        f(self.0.expose_secret_ref())
    }
}

impl Clone for DpopNonceSecret {
    fn clone(&self) -> Self {
        Self(self.0.clone_secret())
    }
}

/// The DPoP nonce secret is shorter than 32 bytes.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("DPoP nonce secret must be at least 32 bytes")]
pub struct InvalidNonceSecret;

/// An invalid [`ApplicationConfig`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ApplicationConfigError {
    /// `issuer` is empty.
    #[error("issuer must not be empty")]
    EmptyIssuer,
    /// `pushed_authorization_request_ttl` is not between 1 and 600 seconds.
    #[error("pushed_authorization_request_ttl must be between 1 and 600 seconds")]
    PushedAuthorizationRequestTtlOutOfRange,
    /// `pre_authorized_code_ttl` is not between 60 and 86400 seconds.
    #[error("pre_authorized_code_ttl must be between 60 and 86400 seconds")]
    PreAuthorizedCodeTtlOutOfRange,
    /// `device_authorization.ttl` is not between 60 and 1800 seconds.
    #[error("device_authorization ttl must be between 60 and 1800 seconds")]
    DeviceAuthorizationTtlOutOfRange,
    /// `disabled_grant_types` contains `AuthorizationCode`.
    #[error("authorization_code cannot be disabled")]
    AuthorizationCodeDisabled,
    /// `disabled_grant_types` names an extension grant type. Extensions cannot be disabled by
    /// configuration: do not register them.
    #[error("disabled_grant_types names an extension grant type: {0}")]
    UnknownGrantType(String),
    /// `disabled_auth_methods` names an extension authentication method.
    #[error("disabled_auth_methods names an extension authentication method: {0}")]
    UnknownAuthMethod(String),
    /// Every client authentication method is disabled or unavailable.
    #[error("at least one client authentication method must stay enabled")]
    NoAuthMethod,
    /// `signing.retire_overlap` is shorter than `access_token_ttl`.
    #[error("signing retire overlap must be at least the access token lifetime")]
    RetireOverlapTooShort,
    /// `refresh_token_max_lifetime` is zero or negative.
    #[error("refresh token max lifetime must be positive")]
    RefreshTokenMaxLifetime,
    /// `registration.allowed_scopes` names a scope that is not in `scopes`.
    #[error("registration allowed_scopes must be defined in scopes")]
    RegistrationScopeUndefined,
    /// `authorization_details_types` defines the same `type` twice. Holds the `type`.
    #[error("authorization_details_types must not contain duplicates: {0}")]
    AuthorizationDetailsTypeDuplicated(String),
    /// `registration.unused_client_ttl` is shorter than one hour.
    #[error("registration unused_client_ttl must be at least one hour")]
    UnusedClientTtlTooShort,
    /// `client_metadata_document.allowed_scopes` names a scope that is not in `scopes`.
    #[error("client_metadata_document allowed_scopes must be defined in scopes")]
    ClientMetadataScopeUndefined,
    /// `client_metadata_document.unused_client_ttl` is shorter than one hour.
    #[error("client_metadata_document unused_client_ttl must be at least one hour")]
    ClientMetadataUnusedTtlTooShort,
    /// An `allowed_hosts` entry is not `host` or `*.host`.
    #[error("invalid client_metadata_document host pattern: {0:?}")]
    ClientMetadataHostPatternInvalid(String),
    /// A policy with `access_token_format = "jwt"` has no `access_token_audiences`. Holds the
    /// section name.
    #[error("{0}.access_token_format = \"jwt\" requires {0}.access_token_audiences")]
    JwtAccessTokenWithoutAudience(&'static str),
    /// A policy with `access_token_format = "jwt"` while signing is not enabled. Holds the
    /// section name.
    #[error(
        "{0}.access_token_format = \"jwt\" requires signing to be enabled (set signing.encryption_key)"
    )]
    JwtAccessTokenWithoutSigning(&'static str),
    /// `access_token_signing_alg` of a JWT policy is not in `signing.algorithms`.
    #[error("{section}.access_token_signing_alg {} is not in signing.algorithms", .alg.as_str())]
    JwtAccessTokenAlgorithmDisabled {
        section: &'static str,
        alg: SigningAlgorithm,
    },
    /// A used policy has more than [`Client::MAX_ACCESS_TOKEN_AUDIENCES`]
    /// `access_token_audiences`. Holds the section name.
    #[error("{0}.access_token_audiences must contain at most {max} entries", max = Client::MAX_ACCESS_TOKEN_AUDIENCES)]
    AccessTokenAudiencesTooMany(&'static str),
    /// A used policy lists the same `access_token_audiences` value twice. Holds the section name
    /// and the repeated value.
    #[error("{section}.access_token_audiences must not contain duplicates: {audience}")]
    AccessTokenAudienceDuplicated {
        section: &'static str,
        audience: String,
    },
    /// A duration setting is longer than [`ApplicationConfig::MAX_DURATION`]. Holds the
    /// setting's name.
    #[error("{0} must be at most 100 years")]
    DurationTooLong(&'static str),
    /// The `login_url` of `LoginMode::External` is not an absolute `http` or `https` URL, has a
    /// fragment, or has `request_id`, `device_login` or `user_code` in its query.
    #[error(
        "login_url must be an absolute http or https URL without a fragment or a request_id, device_login or user_code query parameter"
    )]
    LoginUrlInvalid,
    /// `login_url` is `http` while the issuer is `https`.
    #[error("login_url must use https when the issuer does")]
    LoginUrlInsecure,
    /// The host of `login_url` differs from the issuer's, or the issuer is not a URL.
    #[error("login_url must be on the host of the issuer")]
    LoginUrlHostMismatch,
    /// `Screen { password: false }` without an identity provider. Returned by
    /// `KomainuBuilder::build`, not by [`ApplicationConfig::validate`].
    #[error("password login cannot be disabled without an identity provider")]
    PasswordLoginDisabledWithoutIdentityProvider,
}

fn check_login_url(login_url: &str, issuer: &str) -> Result<(), ApplicationConfigError> {
    let url = Url::parse(login_url)
        .ok()
        .filter(|url| {
            matches!(url.scheme(), "http" | "https")
                && url.fragment().is_none()
                && url
                    .query_pairs()
                    .all(|(name, _)| !matches!(&*name, "request_id" | "device_login" | "user_code"))
        })
        .ok_or(ApplicationConfigError::LoginUrlInvalid)?;
    let issuer = Url::parse(issuer).ok();
    if url.scheme() == "http" && issuer.as_ref().is_some_and(|i| i.scheme() == "https") {
        return Err(ApplicationConfigError::LoginUrlInsecure);
    }
    if issuer.is_none_or(|issuer| issuer.host_str() != url.host_str()) {
        return Err(ApplicationConfigError::LoginUrlHostMismatch);
    }
    Ok(())
}

/// Checks the count and the duplicates of a used policy's `access_token_audiences`.
fn check_access_token_audiences(
    section: &'static str,
    audiences: &[ResourceUri],
) -> Result<(), ApplicationConfigError> {
    if audiences.len() > Client::MAX_ACCESS_TOKEN_AUDIENCES {
        return Err(ApplicationConfigError::AccessTokenAudiencesTooMany(section));
    }
    let mut seen = BTreeSet::new();
    for audience in audiences {
        if !seen.insert(audience.as_str()) {
            return Err(ApplicationConfigError::AccessTokenAudienceDuplicated {
                section,
                audience: audience.as_str().to_owned(),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pattern(value: &str) -> HostPattern {
        HostPattern::parse(value).unwrap()
    }

    #[test]
    fn exact_pattern_matches_case_insensitively() {
        let p = pattern("Example.COM");
        assert!(p.matches("example.com"));
        assert!(p.matches("EXAMPLE.com"));
        assert!(!p.matches("app.example.com"));
    }

    #[test]
    fn wildcard_matches_proper_subdomains_only() {
        let p = pattern("*.example.com");
        assert!(p.matches("app.example.com"));
        assert!(p.matches("a.b.example.com"));
        assert!(!p.matches("example.com"));
        assert!(!p.matches("badexample.com"));
        assert!(!p.matches(".example.com"));
    }

    #[test]
    fn trailing_dot_host_matches_nothing() {
        assert!(!pattern("example.com").matches("example.com."));
        assert!(!pattern("*.example.com").matches("example.com."));
        assert!(!pattern("*.example.com").matches("app.example.com."));
    }

    #[test]
    fn invalid_patterns_are_rejected() {
        for bad in [
            "",
            "*.",
            "*",
            "*.*.example.com",
            "a.*.example.com",
            "*example.com",
            "example.com.",
            "example..com",
            "-a.example.com",
            "a_b.example.com",
            "example.com:443",
            "127.0.0.1",
            "[::1]",
            "https://example.com",
        ] {
            assert_eq!(
                HostPattern::parse(bad),
                Err(ApplicationConfigError::ClientMetadataHostPatternInvalid(
                    bad.to_owned()
                )),
                "{bad}"
            );
        }
    }

    #[test]
    fn validate_rejects_a_duplicated_authorization_details_type() {
        let definition = |description: &str| AuthorizationDetailTypeDefinition {
            detail_type: AuthorizationDetailType::try_new("payment").unwrap(),
            description: description.to_owned(),
        };
        let config = ApplicationConfig::new("https://as.example.com")
            .with_authorization_details_types(vec![definition("a")]);
        config.validate().unwrap();
        let config =
            config.with_authorization_details_types(vec![definition("a"), definition("b")]);
        assert_eq!(
            config.validate(),
            Err(ApplicationConfigError::AuthorizationDetailsTypeDuplicated(
                "payment".to_owned()
            ))
        );
    }

    #[test]
    fn validate_checks_client_metadata_document_policy() {
        let base = ApplicationConfig::new("https://as.example.com");
        assert_eq!(base.validate(), Ok(()));
        let short = base.clone().with_client_metadata_document(
            ClientMetadataDocumentPolicy::new(true)
                .with_unused_client_ttl(Some(Duration::minutes(59))),
        );
        assert_eq!(
            short.validate(),
            Err(ApplicationConfigError::ClientMetadataUnusedTtlTooShort)
        );
        let undefined = base.with_client_metadata_document(
            ClientMetadataDocumentPolicy::new(true)
                .with_allowed_scopes(vec![ScopeToken::try_new("read".to_owned()).unwrap()]),
        );
        assert_eq!(
            undefined.validate(),
            Err(ApplicationConfigError::ClientMetadataScopeUndefined)
        );
    }

    fn signing(active: Duration, overlap: Duration) -> SigningConfig {
        SigningConfig::new(
            vec![SigningAlgorithm::Es256],
            SigningPolicy::new(active, Duration::days(7), overlap).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn validate_limits_the_pushed_authorization_request_ttl() {
        let with = |secs| {
            ApplicationConfig::new("https://as.example.com")
                .with_pushed_authorization_request_ttl(Duration::seconds(secs))
                .validate()
        };
        assert_eq!(with(1), Ok(()));
        assert_eq!(with(600), Ok(()));
        let out_of_range = Err(ApplicationConfigError::PushedAuthorizationRequestTtlOutOfRange);
        assert_eq!(with(0), out_of_range);
        assert_eq!(with(601), out_of_range);
    }

    #[test]
    fn validate_limits_every_duration() {
        let max = ApplicationConfig::MAX_DURATION;
        let over = max + Duration::seconds(1);
        let base = || ApplicationConfig::new("https://as.example.com");
        type Set = fn(ApplicationConfig, Duration) -> ApplicationConfig;
        let cases: [(&str, Set); 12] = [
            ("authorization_code_ttl", |c, d| {
                c.with_authorization_code_ttl(d)
            }),
            ("access_token_ttl", |c, d| c.with_access_token_ttl(d)),
            ("refresh_token_ttl", |c, d| c.with_refresh_token_ttl(d)),
            ("refresh_token_max_lifetime", |c, d| {
                c.with_refresh_token_max_lifetime(d)
            }),
            ("authorization_request_ttl", |c, d| {
                c.with_authorization_request_ttl(d)
            }),
            ("login_session_ttl", |c, d| c.with_login_session_ttl(d)),
            ("purge_grace", |c, d| c.with_purge_grace(d)),
            ("audit_retention", |c, d| c.with_audit_retention(d)),
            ("registration.unused_client_ttl", |c, d| {
                c.with_registration(RegistrationPolicy::default().with_unused_client_ttl(Some(d)))
            }),
            ("client_metadata_document.unused_client_ttl", |c, d| {
                c.with_client_metadata_document(
                    ClientMetadataDocumentPolicy::new(true).with_unused_client_ttl(Some(d)),
                )
            }),
            ("signing.active_period", |c, d| {
                c.with_signing(signing(d, Duration::days(7)))
            }),
            ("signing.retire_overlap", |c, d| {
                c.with_signing(signing(Duration::days(90), d))
            }),
        ];
        for (name, set) in cases {
            assert_eq!(set(base(), max).validate(), Ok(()), "{name} at max");
            assert_eq!(
                set(base(), over).validate(),
                Err(ApplicationConfigError::DurationTooLong(name)),
                "{name} over max"
            );
        }
    }

    fn jwt_signing(algorithms: Vec<SigningAlgorithm>) -> SigningConfig {
        SigningConfig::new(algorithms, SigningPolicy::default()).unwrap()
    }

    fn audience() -> Vec<ResourceUri> {
        vec![ResourceUri::try_new("https://api.example").unwrap()]
    }

    #[test]
    fn jwt_access_token_defaults_and_builders() {
        let registration = RegistrationPolicy::default();
        assert_eq!(registration.access_token_format, AccessTokenFormat::Opaque);
        assert_eq!(
            registration.access_token_signing_alg,
            SigningAlgorithm::Es256
        );
        let metadata = ClientMetadataDocumentPolicy::default();
        assert_eq!(metadata.access_token_format, AccessTokenFormat::Opaque);
        assert_eq!(metadata.access_token_signing_alg, SigningAlgorithm::Es256);

        let registration = registration
            .with_access_token_format(AccessTokenFormat::Jwt)
            .with_access_token_signing_alg(SigningAlgorithm::Rs256);
        assert_eq!(registration.access_token_format, AccessTokenFormat::Jwt);
        assert_eq!(
            registration.access_token_signing_alg,
            SigningAlgorithm::Rs256
        );
        let metadata = metadata
            .with_access_token_format(AccessTokenFormat::Jwt)
            .with_access_token_signing_alg(SigningAlgorithm::Rs256);
        assert_eq!(metadata.access_token_format, AccessTokenFormat::Jwt);
        assert_eq!(metadata.access_token_signing_alg, SigningAlgorithm::Rs256);
    }

    #[test]
    fn validate_checks_jwt_registration_policy_in_order() {
        let jwt = || {
            RegistrationPolicy::new(RegistrationMode::Open)
                .with_access_token_format(AccessTokenFormat::Jwt)
        };
        let base = ApplicationConfig::new("https://as.example.com");
        let section = "registration";
        assert_eq!(
            base.clone().with_registration(jwt()).validate(),
            Err(ApplicationConfigError::JwtAccessTokenWithoutAudience(
                section
            ))
        );
        let with_audience = jwt().with_access_token_audiences(audience());
        assert_eq!(
            base.clone()
                .with_registration(with_audience.clone())
                .validate(),
            Err(ApplicationConfigError::JwtAccessTokenWithoutSigning(
                section
            ))
        );
        let rs_only = base
            .clone()
            .with_signing(jwt_signing(vec![SigningAlgorithm::Rs256]));
        assert_eq!(
            rs_only
                .clone()
                .with_registration(with_audience.clone())
                .validate(),
            Err(ApplicationConfigError::JwtAccessTokenAlgorithmDisabled {
                section,
                alg: SigningAlgorithm::Es256
            })
        );
        assert_eq!(
            rs_only
                .with_registration(
                    with_audience
                        .clone()
                        .with_access_token_signing_alg(SigningAlgorithm::Rs256)
                )
                .validate(),
            Ok(())
        );
        // Policies that are not used are not checked.
        let disabled = RegistrationPolicy::new(RegistrationMode::Disabled)
            .with_access_token_format(AccessTokenFormat::Jwt);
        assert_eq!(base.clone().with_registration(disabled).validate(), Ok(()));
        let opaque = RegistrationPolicy::new(RegistrationMode::Open);
        assert_eq!(base.clone().with_registration(opaque).validate(), Ok(()));
        let metadata_off = ClientMetadataDocumentPolicy::new(false)
            .with_access_token_format(AccessTokenFormat::Jwt);
        assert_eq!(
            base.with_client_metadata_document(metadata_off).validate(),
            Ok(())
        );
    }

    #[test]
    fn validate_checks_jwt_client_metadata_policy_in_order() {
        let jwt = |policy: ClientMetadataDocumentPolicy| {
            ApplicationConfig::new("https://as.example.com").with_client_metadata_document(
                policy.with_access_token_format(AccessTokenFormat::Jwt),
            )
        };
        let section = "client_metadata_document";
        assert_eq!(
            jwt(ClientMetadataDocumentPolicy::new(true)).validate(),
            Err(ApplicationConfigError::JwtAccessTokenWithoutAudience(
                section
            ))
        );
        let with_audience =
            ClientMetadataDocumentPolicy::new(true).with_access_token_audiences(audience());
        assert_eq!(
            jwt(with_audience.clone()).validate(),
            Err(ApplicationConfigError::JwtAccessTokenWithoutSigning(
                section
            ))
        );
        let rs_only = jwt_signing(vec![SigningAlgorithm::Rs256]);
        assert_eq!(
            jwt(with_audience.clone())
                .with_signing(rs_only.clone())
                .validate(),
            Err(ApplicationConfigError::JwtAccessTokenAlgorithmDisabled {
                section,
                alg: SigningAlgorithm::Es256
            })
        );
        assert_eq!(
            jwt(with_audience.with_access_token_signing_alg(SigningAlgorithm::Rs256))
                .with_signing(rs_only)
                .validate(),
            Ok(())
        );
    }

    #[test]
    fn validate_checks_the_registration_policy_before_the_metadata_one() {
        let config = ApplicationConfig::new("https://as.example.com")
            .with_registration(
                RegistrationPolicy::new(RegistrationMode::Open)
                    .with_access_token_format(AccessTokenFormat::Jwt),
            )
            .with_client_metadata_document(
                ClientMetadataDocumentPolicy::new(true)
                    .with_access_token_format(AccessTokenFormat::Jwt),
            );
        assert_eq!(
            config.validate(),
            Err(ApplicationConfigError::JwtAccessTokenWithoutAudience(
                "registration"
            ))
        );
    }

    #[test]
    fn jwt_access_token_error_messages() {
        assert_eq!(
            ApplicationConfigError::JwtAccessTokenWithoutAudience("registration").to_string(),
            "registration.access_token_format = \"jwt\" requires registration.access_token_audiences"
        );
        assert_eq!(
            ApplicationConfigError::JwtAccessTokenWithoutSigning("client_metadata_document")
                .to_string(),
            "client_metadata_document.access_token_format = \"jwt\" requires signing to be enabled (set signing.encryption_key)"
        );
        assert_eq!(
            ApplicationConfigError::JwtAccessTokenAlgorithmDisabled {
                section: "registration",
                alg: SigningAlgorithm::Es256
            }
            .to_string(),
            "registration.access_token_signing_alg ES256 is not in signing.algorithms"
        );
    }

    fn audiences(n: usize) -> Vec<ResourceUri> {
        (0..n)
            .map(|i| ResourceUri::try_new(format!("https://api{i}.example.com/")).unwrap())
            .collect()
    }

    #[test]
    fn validate_checks_access_token_audiences() {
        let a = ResourceUri::try_new("https://api0.example.com/").unwrap();
        let b = ResourceUri::try_new("https://api1.example.com/").unwrap();
        let dup = vec![a.clone(), b, a.clone()];
        let with_registration = |p: RegistrationPolicy| {
            ApplicationConfig::new("https://as.example.com").with_registration(p)
        };
        let with_metadata = |p: ClientMetadataDocumentPolicy| {
            ApplicationConfig::new("https://as.example.com").with_client_metadata_document(p)
        };
        let open = || RegistrationPolicy::new(RegistrationMode::Open);
        let too_many = |section| Err(ApplicationConfigError::AccessTokenAudiencesTooMany(section));
        let duplicated = |section| {
            Err(ApplicationConfigError::AccessTokenAudienceDuplicated {
                section,
                audience: a.as_str().to_owned(),
            })
        };

        // registration
        assert_eq!(
            with_registration(open().with_access_token_audiences(audiences(11))).validate(),
            too_many("registration")
        );
        assert_eq!(
            with_registration(open().with_access_token_audiences(audiences(10))).validate(),
            Ok(())
        );
        assert_eq!(
            with_registration(open().with_access_token_audiences(dup.clone())).validate(),
            duplicated("registration")
        );
        // client_metadata_document
        let meta = || ClientMetadataDocumentPolicy::new(true);
        assert_eq!(
            with_metadata(meta().with_access_token_audiences(audiences(11))).validate(),
            too_many("client_metadata_document")
        );
        assert_eq!(
            with_metadata(meta().with_access_token_audiences(audiences(10))).validate(),
            Ok(())
        );
        assert_eq!(
            with_metadata(meta().with_access_token_audiences(dup.clone())).validate(),
            duplicated("client_metadata_document")
        );
        // The count comes before the JWT checks (no signing here).
        assert_eq!(
            with_registration(
                open()
                    .with_access_token_format(AccessTokenFormat::Jwt)
                    .with_access_token_audiences(audiences(11))
            )
            .validate(),
            too_many("registration")
        );
        // The count comes before the duplicates.
        let mut many_dup = audiences(10);
        many_dup.push(a.clone());
        assert_eq!(
            with_registration(open().with_access_token_audiences(many_dup)).validate(),
            too_many("registration")
        );
        // The registration policy is checked first.
        let both = ApplicationConfig::new("https://as.example.com")
            .with_registration(open().with_access_token_audiences(dup.clone()))
            .with_client_metadata_document(meta().with_access_token_audiences(dup.clone()));
        assert_eq!(both.validate(), duplicated("registration"));
        // Unused policies are not checked.
        for audiences in [audiences(11), dup] {
            let unused = ApplicationConfig::new("https://as.example.com")
                .with_registration(
                    RegistrationPolicy::new(RegistrationMode::Disabled)
                        .with_access_token_audiences(audiences.clone()),
                )
                .with_client_metadata_document(
                    ClientMetadataDocumentPolicy::new(false).with_access_token_audiences(audiences),
                );
            assert_eq!(unused.validate(), Ok(()));
        }
    }

    #[test]
    fn access_token_audiences_error_messages() {
        assert_eq!(
            ApplicationConfigError::AccessTokenAudiencesTooMany("registration").to_string(),
            "registration.access_token_audiences must contain at most 10 entries"
        );
        assert_eq!(
            ApplicationConfigError::AccessTokenAudienceDuplicated {
                section: "client_metadata_document",
                audience: "https://api.example.com/".to_owned()
            }
            .to_string(),
            "client_metadata_document.access_token_audiences must not contain duplicates: https://api.example.com/"
        );
    }

    #[test]
    fn validate_checks_the_login_url() {
        use ApplicationConfigError::{LoginUrlHostMismatch, LoginUrlInsecure, LoginUrlInvalid};
        let check = |issuer: &str, login_url: &str| {
            ApplicationConfig::new(issuer)
                .with_login(LoginMode::External {
                    login_url: login_url.to_owned(),
                })
                .validate()
        };
        let https = "https://as.example.com";
        for ok in [
            "https://as.example.com/signin",
            "https://AS.example.com:8443/signin?theme=dark",
        ] {
            assert_eq!(check(https, ok), Ok(()), "{ok}");
        }
        assert_eq!(
            check("http://localhost:3000", "http://localhost:4000/"),
            Ok(())
        );
        for invalid in [
            "/signin",
            "ftp://as.example.com/signin",
            "https://as.example.com/signin#top",
            "https://as.example.com/signin?request_id=1",
            "https://as.example.com/signin?device_login=1",
            "https://as.example.com/signin?theme=dark&user_code=1",
            // The URL checks come before the scheme and host checks.
            "http://other.example.com/#",
        ] {
            assert_eq!(check(https, invalid), Err(LoginUrlInvalid), "{invalid}");
        }
        assert_eq!(
            check(https, "http://other.example.com/"),
            Err(LoginUrlInsecure)
        );
        assert_eq!(
            check(https, "https://other.example.com/"),
            Err(LoginUrlHostMismatch)
        );
        assert_eq!(
            check("as.example.com", "https://as.example.com/"),
            Err(LoginUrlHostMismatch)
        );
    }

    #[test]
    fn duration_too_long_message_names_the_setting() {
        assert_eq!(
            ApplicationConfigError::DurationTooLong("access_token_ttl").to_string(),
            "access_token_ttl must be at most 100 years"
        );
    }
}
