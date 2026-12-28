use std::sync::Arc;

use komainu_application::{
    AttestationChallenges, AuthorizationService, CachedJwtSigner, CredentialNames,
    DeviceAuthorizationService, PushedAuthorizationService, RegistrationMode, RegistrationService,
    ResponseMode, SigningKeyService, TokenService,
};

use crate::csp::ContentSecurityPolicy;
use crate::metadata::{AuthorizationServerMetadata, MetadataConfig};
use crate::proxy::TrustedProxies;
use crate::screens::{DefaultScreens, ScreenRenderer};

/// Settings of the HTTP layer.
///
/// Build it with [`HttpConfig::new`] (or [`HttpConfig::new_insecure`] for local development)
/// and adjust with the `with_*` methods.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct HttpConfig {
    // All fields are private so that the validated `public_base_url` cannot be replaced.
    public_base_url: String,
    mtls_base_url: Option<String>,
    cookie_secure: bool,
    max_body_bytes: usize,
    csrf_cookie_ttl: time::Duration,
    content_security_policy: ContentSecurityPolicy,
    trusted_proxies: TrustedProxies,
}

impl HttpConfig {
    /// Requires an absolute `https` URL with a host and no query or fragment, e.g.
    /// `https://auth.example.com` or `https://example.com/oauth`. Trailing '/' characters are
    /// removed. Paths are built by plain concatenation: `format!("{public_base_url}/login")`.
    ///
    /// Defaults: `cookie_secure` is `true`, `max_body_bytes` is 16384, `csrf_cookie_ttl` is
    /// 600 seconds, the policy is [`ContentSecurityPolicy::strict`] and no reverse proxy is
    /// trusted.
    ///
    /// # Errors
    ///
    /// Returns an [`HttpConfigError`] when the URL breaks one of the rules above.
    pub fn new(public_base_url: &str) -> Result<Self, HttpConfigError> {
        Self::build(public_base_url, false)
    }

    /// Same as [`HttpConfig::new`] but also accepts `http` (local development only), and
    /// `cookie_secure` defaults to `false`.
    ///
    /// # Errors
    ///
    /// Returns an [`HttpConfigError`] when the URL breaks one of the rules of `new`
    /// (other than the `https` requirement).
    pub fn new_insecure(public_base_url: &str) -> Result<Self, HttpConfigError> {
        Self::build(public_base_url, true)
    }

    fn build(public_base_url: &str, allow_http: bool) -> Result<Self, HttpConfigError> {
        let url = url::Url::parse(public_base_url)
            .map_err(|e| HttpConfigError::NotAbsolute(e.to_string()))?;
        if url.query().is_some() || url.fragment().is_some() {
            return Err(HttpConfigError::QueryOrFragment);
        }
        match url.scheme() {
            "https" => {}
            "http" if allow_http => {}
            "http" => return Err(HttpConfigError::InsecureScheme),
            other => return Err(HttpConfigError::UnsupportedScheme(other.to_owned())),
        }
        if !url.has_host() {
            return Err(HttpConfigError::MissingHost);
        }
        Ok(Self {
            public_base_url: public_base_url.trim_end_matches('/').to_owned(),
            mtls_base_url: None,
            cookie_secure: !allow_http,
            max_body_bytes: 16 * 1024,
            csrf_cookie_ttl: time::Duration::seconds(600),
            content_security_policy: ContentSecurityPolicy::strict(),
            trusted_proxies: TrustedProxies::default(),
        })
    }

    /// Adds `Secure` to cookies.
    #[must_use]
    pub fn with_cookie_secure(mut self, value: bool) -> Self {
        self.cookie_secure = value;
        self
    }

    /// Sets the maximum request body of the form posts.
    #[must_use]
    pub fn with_max_body_bytes(mut self, value: usize) -> Self {
        self.max_body_bytes = value;
        self
    }

    /// Sets the `Max-Age` of the `komainu_csrf` cookie (and of `komainu_device_csrf`, the one of
    /// the login form of `/device`); it should match
    /// `ApplicationConfig::authorization_request_ttl`.
    ///
    /// `komainu::KomainuBuilder` overrides this value with
    /// `ApplicationConfig::authorization_request_ttl`; it only takes effect when you use this
    /// crate directly.
    #[must_use]
    pub fn with_csrf_cookie_ttl(mut self, value: time::Duration) -> Self {
        self.csrf_cookie_ttl = value;
        self
    }

    /// Sets the `Content-Security-Policy` of HTML responses.
    #[must_use]
    pub fn with_content_security_policy(mut self, value: ContentSecurityPolicy) -> Self {
        self.content_security_policy = value;
        self
    }

    /// Sets the reverse proxies whose forwarding header gives the client address of the audit
    /// log. The default trusts no proxy and uses the peer address.
    #[must_use]
    pub fn with_trusted_proxies(mut self, value: TrustedProxies) -> Self {
        self.trusted_proxies = value;
        self
    }

    /// Sets the base URL that clients use for mutual TLS (RFC 8705 §5), for the
    /// `mtls_endpoint_aliases` of the metadata. The rules are those of `public_base_url`
    /// (see [`HttpConfig::new`]); `http` is accepted only when `public_base_url` is `http`. It
    /// must differ from `public_base_url`. A trailing '/' is removed.
    ///
    /// It takes effect only while client certificates are enabled
    /// (`TrustedProxies::with_client_certificates`).
    ///
    /// # Errors
    ///
    /// Returns [`HttpConfigError::InvalidMtlsBaseUrl`] when the URL breaks one of the rules above.
    pub fn with_mtls_base_url(mut self, url: &str) -> Result<Self, HttpConfigError> {
        let invalid = |reason: String| HttpConfigError::InvalidMtlsBaseUrl(reason);
        let parsed =
            url::Url::parse(url).map_err(|e| invalid(format!("is not an absolute URL: {e}")))?;
        // Parsed by `build`, so it is valid.
        let public = url::Url::parse(&self.public_base_url).expect("public_base_url is valid");
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(invalid("must not have a query or a fragment".to_owned()));
        }
        match parsed.scheme() {
            "https" => {}
            "http" if public.scheme() == "http" => {}
            "http" => return Err(invalid("must use https".to_owned())),
            other => return Err(invalid(format!("has an unsupported scheme: {other}"))),
        }
        if !parsed.has_host() {
            return Err(invalid("must have a host".to_owned()));
        }
        let url = url.trim_end_matches('/');
        if public.as_str().trim_end_matches('/') == parsed.as_str().trim_end_matches('/') {
            return Err(invalid("must differ from public_base_url".to_owned()));
        }
        self.mtls_base_url = Some(url.to_owned());
        Ok(self)
    }

    /// The base URL for mutual TLS without a trailing '/', if one is set.
    pub fn mtls_base_url(&self) -> Option<&str> {
        self.mtls_base_url.as_deref()
    }

    /// The external base URL without a trailing '/'.
    pub fn public_base_url(&self) -> &str {
        &self.public_base_url
    }

    /// Whether cookies get the `Secure` attribute.
    pub fn cookie_secure(&self) -> bool {
        self.cookie_secure
    }

    /// The maximum request body of the form posts.
    pub fn max_body_bytes(&self) -> usize {
        self.max_body_bytes
    }

    /// The `Max-Age` of the `komainu_csrf` cookie.
    pub fn csrf_cookie_ttl(&self) -> time::Duration {
        self.csrf_cookie_ttl
    }

    /// The `Content-Security-Policy` of HTML responses.
    pub fn content_security_policy(&self) -> &ContentSecurityPolicy {
        &self.content_security_policy
    }

    /// The trusted reverse proxies.
    pub fn trusted_proxies(&self) -> &TrustedProxies {
        &self.trusted_proxies
    }
}

/// Why a `public_base_url` was rejected by [`HttpConfig::new`] or [`HttpConfig::new_insecure`],
/// or an `mtls_base_url` by [`HttpConfig::with_mtls_base_url`].
#[non_exhaustive]
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum HttpConfigError {
    /// Not an absolute URL. Holds `url::ParseError::to_string()`.
    #[error("public_base_url is not an absolute URL: {0}")]
    NotAbsolute(String),
    /// The URL has a query or a fragment.
    #[error("public_base_url must not have a query or a fragment")]
    QueryOrFragment,
    /// The URL uses `http` where only `https` is accepted.
    #[error("public_base_url must use https")]
    InsecureScheme,
    /// The scheme is neither `https` nor `http`.
    #[error("public_base_url has an unsupported scheme: {0}")]
    UnsupportedScheme(String),
    /// The URL has no host.
    #[error("public_base_url must have a host")]
    MissingHost,
    /// [`HttpConfig::with_mtls_base_url`]: the reason, such as "must use https".
    #[error("mtls_base_url {0}")]
    InvalidMtlsBaseUrl(String),
}

/// Why [`AppState::new`] failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AppStateError {
    /// `ApplicationConfig::issuer` is not `HttpConfig::public_base_url()`.
    #[error("issuer {issuer} does not match public_base_url {public_base_url}")]
    IssuerMismatch {
        /// The issuer of the application configuration.
        issuer: String,
        /// The public base URL of the HTTP configuration.
        public_base_url: String,
    },
}

/// The shared state of the handlers.
#[derive(Clone)]
pub struct AppState {
    pub(crate) authorization: AuthorizationService,
    pub(crate) token: TokenService,
    pub(crate) pushed_authorization: PushedAuthorizationService,
    pub(crate) device: DeviceAuthorizationService,
    pub(crate) config: Arc<HttpConfig>,
    pub(crate) screens: Arc<dyn ScreenRenderer>,
    pub(crate) metadata: Arc<AuthorizationServerMetadata>,
    pub(crate) signing_keys: Option<Arc<SigningKeyService>>,
    pub(crate) registration: Option<RegistrationService>,
    pub(crate) attestation_challenges: Option<AttestationChallenges>,
    pub(crate) metadata_config: Arc<MetadataConfig>,
    pub(crate) metadata_signer: Option<Arc<CachedJwtSigner>>,
    /// Header and form parameter names of the registered extension client authentications.
    pub(crate) extension_credential_names: CredentialNames,
}

impl AppState {
    /// Creates the state with the built-in screens.
    ///
    /// `authorization` and `token` must be built from the same `Dependencies` (the same
    /// `ApplicationConfig`). The published metadata is derived once, here, from the
    /// `TokenService` configuration, which is the authority.
    ///
    /// # Errors
    ///
    /// Fails when `authorization.issuer()` differs from `config.public_base_url()`, because
    /// the `iss` of authorization responses must equal the metadata `issuer` (RFC 9207).
    pub fn new(
        authorization: AuthorizationService,
        token: TokenService,
        config: HttpConfig,
    ) -> Result<Self, AppStateError> {
        if authorization.issuer() != config.public_base_url() {
            return Err(AppStateError::IssuerMismatch {
                issuer: authorization.issuer().to_owned(),
                public_base_url: config.public_base_url().to_owned(),
            });
        }
        let mut metadata = AuthorizationServerMetadata::new(&config, &token.server_capabilities());
        metadata.extensions = token.extension_metadata(config.public_base_url());
        let extension_credential_names = token.extension_credential_names();
        Ok(Self {
            extension_credential_names,
            pushed_authorization: PushedAuthorizationService::new(
                authorization.clone(),
                token.clone(),
            ),
            device: DeviceAuthorizationService::new(authorization.clone(), token.clone()),
            authorization,
            token,
            config: Arc::new(config),
            screens: Arc::new(DefaultScreens),
            metadata: Arc::new(metadata),
            signing_keys: None,
            registration: None,
            attestation_challenges: None,
            metadata_config: Arc::new(MetadataConfig::new()),
            metadata_signer: None,
        })
    }

    /// The metadata served at `/.well-known/oauth-authorization-server`, without
    /// `signed_metadata` (that member is added only when the response is built, see
    /// [`AppState::metadata_response`]).
    pub fn metadata(&self) -> &AuthorizationServerMetadata {
        &self.metadata
    }

    /// Passes the signing key service. `GET /jwks` then serves its keys and the metadata gets
    /// a `jwks_uri` (`{public_base_url}/jwks`), `introspection_signing_alg_values_supported` and the
    /// two `introspection_encryption_*_values_supported` members, `query.jwt` and `jwt` in
    /// `response_modes_supported` and `authorization_signing_alg_values_supported` (JARM);
    /// the metadata is derived again.
    #[must_use]
    pub fn with_signing_keys(mut self, service: Arc<SigningKeyService>) -> Self {
        let mut metadata = (*self.metadata).clone();
        metadata.jwks_uri = Some(format!("{}/jwks", self.config.public_base_url()));
        metadata.introspection_signing_alg_values_supported = service
            .config()
            .algorithms()
            .iter()
            .map(|algorithm| algorithm.as_str())
            .collect();
        metadata.authorization_signing_alg_values_supported =
            metadata.introspection_signing_alg_values_supported.clone();
        for mode in [ResponseMode::QueryJwt, ResponseMode::Jwt] {
            if !metadata.response_modes_supported.contains(&mode.as_str()) {
                metadata.response_modes_supported.push(mode.as_str());
            }
        }
        metadata.introspection_encryption_alg_values_supported = vec![
            "ECDH-ES",
            "ECDH-ES+A128KW",
            "ECDH-ES+A256KW",
            "RSA-OAEP-256",
        ];
        metadata.introspection_encryption_enc_values_supported = vec!["A128GCM", "A256GCM"];
        self.metadata = Arc::new(metadata);
        self.signing_keys = Some(service);
        self.rebuild_metadata();
        self
    }

    /// Applies `config` to the metadata: the optional members, `publish_scopes` and
    /// `signed_metadata`. Replaces an earlier `MetadataConfig`. The result does not depend on
    /// the order of this and the other `with_*` methods. `signed_metadata` takes effect only
    /// together with [`AppState::with_signing_keys`]; without signing keys the member is never
    /// added.
    #[must_use]
    pub fn with_metadata_config(mut self, config: MetadataConfig) -> Self {
        self.metadata_config = Arc::new(config);
        self.rebuild_metadata();
        self
    }

    /// Applies the `MetadataConfig` to the metadata and (re)creates the signer of
    /// `signed_metadata`. Called by every method that changes one of the inputs.
    fn rebuild_metadata(&mut self) {
        let config = &self.metadata_config;
        let mut metadata = (*self.metadata).clone();
        metadata.service_documentation = config
            .service_documentation()
            .map(|u| u.as_str().to_owned());
        metadata.op_policy_uri = config.op_policy_uri().map(|u| u.as_str().to_owned());
        metadata.op_tos_uri = config.op_tos_uri().map(|u| u.as_str().to_owned());
        metadata.ui_locales_supported = config.ui_locales_supported().to_vec();
        metadata.scopes_supported = if config.publish_scopes() {
            self.token
                .server_capabilities()
                .scopes
                .iter()
                .map(|scope| scope.as_str().to_owned())
                .collect()
        } else {
            Vec::new()
        };
        self.metadata = Arc::new(metadata);
        self.metadata_signer = match (&self.signing_keys, config.signed_metadata()) {
            (Some(service), true) => service
                .config()
                .algorithms()
                // `SigningConfig::new` rejects an empty list, so `first()` is always `Some`.
                .first()
                .map(|algorithm| Arc::new(CachedJwtSigner::new(service.clone(), *algorithm))),
            _ => None,
        };
    }

    /// Serves `POST /challenge` with `challenges`. Without it the route does not exist.
    #[must_use]
    pub fn with_attestation_challenges(mut self, challenges: AttestationChallenges) -> Self {
        self.attestation_challenges = Some(challenges);
        self
    }

    /// Passes the registration service. The registration endpoints then work, and unless the
    /// mode is [`RegistrationMode::Disabled`] the metadata gets a `registration_endpoint`
    /// (`{public_base_url}/register`); the metadata is derived again.
    #[must_use]
    pub fn with_registration(mut self, service: RegistrationService) -> Self {
        if service.mode() != RegistrationMode::Disabled {
            let mut metadata = (*self.metadata).clone();
            metadata.registration_endpoint =
                Some(format!("{}/register", self.config.public_base_url()));
            self.metadata = Arc::new(metadata);
        }
        self.registration = Some(service);
        self
    }

    /// Advertises client ID metadata documents: with `enabled` the metadata gets
    /// `client_id_metadata_document_supported: true`; the metadata is derived again. Pass
    /// `ClientMetadataDocumentPolicy::enabled`. `false` leaves the metadata unchanged.
    #[must_use]
    pub fn with_client_metadata_document(mut self, enabled: bool) -> Self {
        if enabled {
            let mut metadata = (*self.metadata).clone();
            metadata.client_id_metadata_document_supported = true;
            self.metadata = Arc::new(metadata);
        }
        self
    }

    /// Replaces the built-in screens with `screens`.
    #[must_use]
    pub fn with_screens(mut self, screens: Arc<dyn ScreenRenderer>) -> Self {
        self.screens = screens;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_trims_trailing_slashes_and_sets_defaults() {
        let config = HttpConfig::new("https://auth.example.com/").unwrap();
        assert_eq!(config.public_base_url(), "https://auth.example.com");
        assert!(config.cookie_secure());
        assert_eq!(config.max_body_bytes(), 16384);
        assert_eq!(config.csrf_cookie_ttl(), time::Duration::seconds(600));
        assert_eq!(
            config.content_security_policy(),
            &ContentSecurityPolicy::strict()
        );
        assert_eq!(
            HttpConfig::new("https://example.com/oauth//")
                .unwrap()
                .public_base_url(),
            "https://example.com/oauth"
        );
    }

    #[test]
    fn http_needs_new_insecure() {
        assert_eq!(
            HttpConfig::new("http://localhost:8080").unwrap_err(),
            HttpConfigError::InsecureScheme
        );
        let config = HttpConfig::new_insecure("http://localhost:8080").unwrap();
        assert!(!config.cookie_secure());
    }

    #[test]
    fn invalid_urls_are_rejected() {
        assert_eq!(
            HttpConfig::new("https://a.example/?x=1").unwrap_err(),
            HttpConfigError::QueryOrFragment
        );
        assert_eq!(
            HttpConfig::new("https://a.example/#x").unwrap_err(),
            HttpConfigError::QueryOrFragment
        );
        assert!(matches!(
            HttpConfig::new("/relative").unwrap_err(),
            HttpConfigError::NotAbsolute(_)
        ));
        assert_eq!(
            HttpConfig::new("ftp://a.example").unwrap_err(),
            HttpConfigError::UnsupportedScheme("ftp".to_owned())
        );
        // A host-less http(s) URL is already rejected by the URL parser.
        assert!(matches!(
            HttpConfig::new_insecure("https:///").unwrap_err(),
            HttpConfigError::NotAbsolute(_)
        ));
    }
}
