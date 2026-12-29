//! [`KomainuBuilder`] and the [`Komainu`] it builds.

use std::sync::Arc;

use komainu_application::client_metadata::ClientMetadataDocumentResolver;
use komainu_application::port::{CredentialDatasets, CredentialDetailsPolicy};
use komainu_application::{
    AdminService, ApplicationConfig, ApplicationConfigError, AssertionSubjectResolver,
    AttestationStatusCheck, AuthorizationDetailsPolicy, AuthorizationService, BuiltinAuthenticator,
    Clock, ConfiguredAuthorizationDetailsPolicy, CredentialKeyConfig, CredentialKeyService,
    Dependencies, DeviceAuthorizationService, EncryptionKeyResolver, ExtensionClientAuth,
    ExtensionGrant, JwksFetcher, JwksResolver, KeySealer, LoginMode, MaintenanceService,
    MappingTableSubjectResolver, MetadataDocumentFetcher, PasswordHasher, PreAuthorizationService,
    RegistrationService, ResourceOwnerAuthenticator, SecureRandom, SigningKeyService,
    StoredUserClaims, TokenService, UnitOfWorkFactory, UserClaims, WalletAttestationAuth,
    WalletAttestationConfig, WalletAttestationConfigError, validate_extensions,
};
#[cfg(feature = "http")]
use komainu_application::{AuthenticatedUser, AuthorizeError, LoginFormView, RequestContext};
#[cfg(feature = "http")]
use komainu_domain::AuthorizationRequestId;
#[cfg(feature = "http")]
use komainu_http::{AppState, HttpConfig, MetadataConfig, ScreenRenderer};

/// The use case services and, with the `http` feature, the HTTP router.
///
/// Cloning is cheap: the services share their dependencies.
#[derive(Clone)]
pub struct Komainu {
    authorization: AuthorizationService,
    token: TokenService,
    admin: AdminService,
    maintenance: MaintenanceService,
    registration: RegistrationService,
    pre_authorization: PreAuthorizationService,
    device_authorization: DeviceAuthorizationService,
    signing_keys: Option<Arc<SigningKeyService>>,
    credential_keys: Option<CredentialKeyService>,
    user_claims: Arc<dyn UserClaims>,
    #[cfg(feature = "http")]
    dpop_nonces: Option<Arc<dyn komainu_resource_server::DpopNonces>>,
    #[cfg(feature = "http")]
    state: AppState,
}

/// Lets a resource server on the same secret accept the nonces of the token endpoint.
#[cfg(feature = "http")]
struct ApplicationDpopNonces(komainu_application::DpopNonceConfig);

#[cfg(feature = "http")]
impl komainu_resource_server::DpopNonces for ApplicationDpopNonces {
    fn issue(&self, now: time::OffsetDateTime) -> String {
        self.0.issue(now)
    }

    fn verify(&self, value: &str, now: time::OffsetDateTime) -> bool {
        self.0.verify(value, now)
    }
}

impl Komainu {
    /// Starts a builder.
    pub fn builder() -> KomainuBuilder {
        KomainuBuilder::default()
    }

    /// The authorization use cases.
    pub fn authorization(&self) -> &AuthorizationService {
        &self.authorization
    }

    /// The token use cases.
    pub fn token(&self) -> &TokenService {
        &self.token
    }

    /// Client and user administration.
    pub fn admin(&self) -> &AdminService {
        &self.admin
    }

    /// Issues pre-authorized codes (OID4VCI 1.0 §3.5). It fails with `NotEnabled` unless
    /// `credential_datasets` was given and the grant type is not disabled.
    pub fn pre_authorization(&self) -> &PreAuthorizationService {
        &self.pre_authorization
    }

    /// The Device Authorization Grant (RFC 8628). It does nothing unless
    /// `ApplicationConfig::device_authorization` is set and the grant type is not disabled.
    pub fn device_authorization(&self) -> &DeviceAuthorizationService {
        &self.device_authorization
    }

    /// Dynamic client registration (RFC 7591 / 7592). It does nothing unless
    /// `ApplicationConfig::registration` enables a mode.
    pub fn registration(&self) -> &RegistrationService {
        &self.registration
    }

    /// Readiness checks and the purge of expired data.
    pub fn maintenance(&self) -> &MaintenanceService {
        &self.maintenance
    }

    /// The signing key service, when `ApplicationConfig::signing` is set. Call its
    /// `rotate_due` at startup and periodically to create and retire keys.
    pub fn signing_keys(&self) -> Option<&Arc<SigningKeyService>> {
        self.signing_keys.as_ref()
    }

    /// The issuer key store, when `KomainuBuilder::credential_keys` was called. It holds the
    /// keys and X.509 certificates for mdoc and SD-JWT VC issuance; see
    /// [`StoreCredentialSigner`](crate::StoreCredentialSigner).
    pub fn credential_keys(&self) -> Option<&CredentialKeyService> {
        self.credential_keys.as_ref()
    }

    /// The source of user claims: the one given to [`KomainuBuilder::user_claims`], or
    /// `StoredUserClaims`.
    pub fn user_claims(&self) -> &Arc<dyn UserClaims> {
        &self.user_claims
    }

    /// The DPoP nonces of `ApplicationConfig::dpop`, for
    /// `komainu_resource_server::DpopConfig::with_nonces`: a nonce from the token endpoint is
    /// accepted by a resource server too. `None` when the nonce is not enabled.
    #[cfg(feature = "http")]
    pub fn dpop_nonces(&self) -> Option<Arc<dyn komainu_resource_server::DpopNonces>> {
        self.dpop_nonces.clone()
    }

    /// The router with the authorization server endpoints. Every call returns a new router
    /// over the same state, so it can be merged into or nested in your own axum app.
    #[cfg(feature = "http")]
    pub fn router(&self) -> axum::Router {
        komainu_http::router(self.state.clone())
    }

    /// What to show on your own login page (`LoginMode::External`): reads the `komainu_csrf`
    /// cookie from `headers` and calls `AuthorizationService::login_form`. `login_hint` is
    /// `Some` only when the cookie is the request's. See [`Self::complete_login`] for an
    /// example.
    ///
    /// # Errors
    ///
    /// The errors of `AuthorizationService::login_form`, such as an unknown or expired
    /// `request_id`.
    #[cfg(feature = "http")]
    pub async fn login_form(
        &self,
        ctx: &RequestContext,
        headers: &axum::http::HeaderMap,
        request_id: AuthorizationRequestId,
    ) -> Result<LoginFormView, AuthorizeError> {
        self.state.login_form(ctx, headers, request_id).await
    }

    /// Finishes the login of a user that your own route identified
    /// (`LoginMode::External`): reads the `komainu_csrf` cookie from `headers` and, on
    /// success, answers `303` to `/authorize/resume` with the `komainu_session` cookie.
    /// Otherwise it is an error screen: `400` without a matching cookie or for an unknown or
    /// expired request, `403` for an inactive user, `500` for an invalid report (logged) or a
    /// failure. Return the response as it is; it carries the security headers of the router.
    ///
    /// `GET /login` redirects to `login_url` with `request_id` in the query. Verify the user
    /// yourself before calling this.
    ///
    /// Always pass the time the user really authenticated as `auth_time`
    /// (`AuthenticatedUser::with_auth_time`): without it, the login fails. Never pass the
    /// current time for an older session of your app. When the request has `prompt=login` or
    /// `max_age` (`LoginFormView::reauthenticate`), authenticate the user again first.
    ///
    /// Your route does not pass through the middleware of the router, so you build the
    /// `RequestContext` yourself. `client_ip` goes to the audit log: behind a reverse proxy,
    /// use the address that your proxy setup lets you trust, not the peer address (and not a
    /// forwarding header that any client can set).
    ///
    /// ```no_run
    /// use std::net::SocketAddr;
    /// use std::time::SystemTime;
    ///
    /// use axum::http::{HeaderMap, StatusCode};
    /// use axum::response::{IntoResponse, Response};
    /// use komainu::Komainu;
    /// use komainu::application::{AuthenticatedUser, AuthorizeError, RequestContext};
    /// use komainu::domain::{AuthorizationRequestId, Subject};
    ///
    /// /// Asks for the credentials again and returns when the user gave them.
    /// async fn authenticate_again() -> SystemTime {
    ///     todo!()
    /// }
    ///
    /// /// The handler of your login route, after it has checked the user's credentials.
    /// async fn after_sign_in(
    ///     komainu: &Komainu,
    ///     headers: &HeaderMap,
    ///     peer: SocketAddr,
    ///     request_id: &str, // from the query of `login_url`
    ///     subject: Subject,
    ///     authenticated_at: SystemTime, // when the user really authenticated
    /// ) -> Response {
    ///     let Ok(id) = request_id.parse() else {
    ///         return StatusCode::BAD_REQUEST.into_response();
    ///     };
    ///     let request_id = AuthorizationRequestId::new(id);
    ///     let ctx = RequestContext {
    ///         request_id: "your-request-id".to_owned(),
    ///         // Behind a proxy, the address your setup lets you trust instead.
    ///         client_ip: Some(peer.ip()),
    ///         client_certificate: None,
    ///     };
    ///     // Also what your login page shows: the client and `login_hint`.
    ///     let view = match komainu.login_form(&ctx, headers, request_id).await {
    ///         Ok(view) => view,
    ///         Err(AuthorizeError::NonRedirectable(_)) => {
    ///             return StatusCode::BAD_REQUEST.into_response();
    ///         }
    ///         Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    ///     };
    ///     // `prompt=login` or `max_age`: an earlier sign-in is not enough.
    ///     let authenticated_at = if view.reauthenticate {
    ///         authenticate_again().await
    ///     } else {
    ///         authenticated_at
    ///     };
    ///     let user = AuthenticatedUser::new(subject).with_auth_time(authenticated_at.into());
    ///     komainu.complete_login(&ctx, headers, request_id, user).await
    /// }
    /// ```
    #[cfg(feature = "http")]
    pub async fn complete_login(
        &self,
        ctx: &RequestContext,
        headers: &axum::http::HeaderMap,
        request_id: AuthorizationRequestId,
        user: AuthenticatedUser,
    ) -> axum::response::Response {
        self.state
            .complete_login(ctx, headers, request_id, user)
            .await
    }

    /// Finishes the login of `/device` (Device Authorization Grant) for a user that your own
    /// route identified (`LoginMode::External`). When `device_login` matches the
    /// `komainu_device_csrf` cookie of `headers`, answers `303` to `/device` with the
    /// `komainu_session` cookie, where the user enters the code. Otherwise it is an error
    /// screen: `400` without a matching cookie, `403` for an inactive user, `500` for an
    /// invalid report (logged) or a failure. Return the response as it is; it carries the
    /// security headers of the router.
    ///
    /// Without a session, `GET /device` redirects to `login_url` with `device_login` in the
    /// query, and with `user_code` when the code from `verification_uri_complete` is carried
    /// over. Pass both as they are. A query without `device_login` has `request_id` instead:
    /// it is the login of an authorization request, for [`Self::complete_login`]. Verify the
    /// user yourself before calling this, and pass the time they really authenticated as
    /// `auth_time` (`AuthenticatedUser::with_auth_time`): without it, the login fails.
    /// See [`Self::complete_login`] about `RequestContext`.
    ///
    /// The URL of your login page carries `device_login` and `user_code`, so send the page
    /// with `Referrer-Policy: no-referrer` and `Cache-Control: no-store`, and keep its query
    /// out of your logs.
    ///
    /// ```no_run
    /// use std::collections::HashMap;
    /// use std::time::SystemTime;
    ///
    /// use axum::http::{HeaderMap, StatusCode};
    /// use axum::response::{IntoResponse, Response};
    /// use komainu::Komainu;
    /// use komainu::application::{AuthenticatedUser, RequestContext};
    /// use komainu::domain::Subject;
    ///
    /// /// The handler of your login route, after it has checked the user's credentials.
    /// async fn after_sign_in(
    ///     komainu: &Komainu,
    ///     ctx: &RequestContext,
    ///     headers: &HeaderMap,
    ///     query: &HashMap<String, String>, // the query of `login_url`
    ///     subject: Subject,
    ///     authenticated_at: SystemTime, // when the user really authenticated
    /// ) -> Response {
    ///     let Some(device_login) = query.get("device_login") else {
    ///         // `request_id`: call `complete_login` instead.
    ///         return StatusCode::BAD_REQUEST.into_response();
    ///     };
    ///     let user_code = query.get("user_code").map(String::as_str);
    ///     let user = AuthenticatedUser::new(subject).with_auth_time(authenticated_at.into());
    ///     komainu
    ///         .complete_device_login(ctx, headers, device_login, user_code, user)
    ///         .await
    /// }
    /// ```
    #[cfg(feature = "http")]
    pub async fn complete_device_login(
        &self,
        ctx: &RequestContext,
        headers: &axum::http::HeaderMap,
        device_login: &str,
        user_code: Option<&str>,
        user: AuthenticatedUser,
    ) -> axum::response::Response {
        self.state
            .complete_device_login(ctx, headers, device_login, user_code, user)
            .await
    }

    /// The RFC 8414 metadata, without `signed_metadata`. It is the body the router serves at
    /// `/.well-known/oauth-authorization-server`, except that when `signed_metadata` is
    /// enabled the router's body also has that member. It implements
    /// `axum::response::IntoResponse`.
    ///
    /// The router always serves the metadata at that path relative to where it is mounted.
    /// When the issuer has a path and you mount the router with
    /// `Router::nest("/auth", komainu.router())`, RFC 8414 §3.1 expects the metadata at
    /// `/.well-known/oauth-authorization-server/auth` on the host. Route that URL to
    /// `/auth/.well-known/oauth-authorization-server`, or add your own route that returns
    /// [`Self::metadata_response`], which is the router's response including
    /// `signed_metadata`. Returning this value directly omits `signed_metadata`.
    #[cfg(feature = "http")]
    pub fn metadata(&self) -> &komainu_http::AuthorizationServerMetadata {
        self.state.metadata()
    }

    /// Same response as the router's `GET /.well-known/oauth-authorization-server`
    /// (including `signed_metadata` when it is enabled). Use it from your own route when the issuer has a path.
    #[cfg(feature = "http")]
    pub async fn metadata_response(&self) -> axum::response::Response {
        self.state.metadata_response().await
    }

    /// Protected resource metadata (RFC 9728) for a resource server that accepts this
    /// server's tokens, with `authorization_servers` set to the issuer.
    ///
    /// Add more members with the `with_*` methods of the result, then pass it to
    /// [`komainu_resource_server::BearerConfig::with_metadata`].
    ///
    /// # Errors
    ///
    /// Returns the errors of [`komainu_resource_server::ProtectedResourceMetadata::new`] for
    /// `resource`, and `InvalidAuthorizationServer` when the issuer is not an acceptable
    /// identifier, such as a non-loopback `http` URL from [`HttpConfig::new_insecure`] or a value
    /// that is not in normalized form (`https://Auth.example`).
    #[cfg(feature = "http")]
    pub fn protected_resource_metadata(
        &self,
        resource: &str,
    ) -> Result<
        komainu_resource_server::ProtectedResourceMetadata,
        komainu_resource_server::ProtectedResourceMetadataError,
    > {
        komainu_resource_server::ProtectedResourceMetadata::new(resource)?
            .with_authorization_server(&self.metadata().issuer)
    }
}

/// Collects the parts of a [`Komainu`]; see [`KomainuBuilder::build`].
///
/// Setting the same part twice keeps the later value.
#[must_use]
#[derive(Default)]
pub struct KomainuBuilder {
    store: Option<Arc<dyn UnitOfWorkFactory>>,
    application_config: Option<ApplicationConfig>,
    clock: Option<Arc<dyn Clock>>,
    random: Option<Arc<dyn SecureRandom>>,
    password_hasher: Option<Arc<dyn PasswordHasher>>,
    authenticator: Option<Arc<dyn ResourceOwnerAuthenticator>>,
    jwks_fetcher: Option<Arc<dyn JwksFetcher>>,
    metadata_document_fetcher: Option<Arc<dyn MetadataDocumentFetcher>>,
    subject_resolver: Option<Arc<dyn AssertionSubjectResolver>>,
    authorization_details: Option<Arc<dyn AuthorizationDetailsPolicy>>,
    credential_datasets: Option<Arc<dyn CredentialDatasets>>,
    user_claims: Option<Arc<dyn UserClaims>>,
    key_sealer: Option<Arc<dyn KeySealer>>,
    credential_keys: Option<CredentialKeyConfig>,
    extension_grants: Vec<Arc<dyn ExtensionGrant>>,
    extension_client_auths: Vec<Arc<dyn ExtensionClientAuth>>,
    wallet_attestation: Option<WalletAttestationConfig>,
    attestation_status_check: Option<Arc<dyn AttestationStatusCheck>>,
    #[cfg(feature = "http")]
    http_config: Option<HttpConfig>,
    #[cfg(feature = "http")]
    screens: Option<Arc<dyn ScreenRenderer>>,
    #[cfg(feature = "http")]
    metadata_config: Option<MetadataConfig>,
}

impl KomainuBuilder {
    /// The persistence. Required.
    pub fn store(mut self, store: impl UnitOfWorkFactory + 'static) -> Self {
        self.store = Some(Arc::new(store));
        self
    }

    /// The persistence, already shared. Replaces a store set by [`Self::store`].
    pub fn store_arc(mut self, store: Arc<dyn UnitOfWorkFactory>) -> Self {
        self.store = Some(store);
        self
    }

    /// Default with `http`: `ApplicationConfig::new(http_config.public_base_url())`. Required
    /// without `http`.
    ///
    /// With `http`, `client_certificates` is overwritten by the value of the `HttpConfig`
    /// trusted proxies, and `mtls_base_url` by `HttpConfig::mtls_base_url`.
    pub fn application_config(mut self, config: ApplicationConfig) -> Self {
        self.application_config = Some(config);
        self
    }

    /// Default with `std`: `SystemClock`. Required without `std`.
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Default with `std`: `OsSecureRandom`. Required without `std`.
    pub fn random(mut self, random: Arc<dyn SecureRandom>) -> Self {
        self.random = Some(random);
        self
    }

    /// Default with `std`: `Argon2PasswordHasher::new()`. Required without `std`. Also used
    /// by the administration to hash the passwords it sets.
    pub fn password_hasher(mut self, hasher: Arc<dyn PasswordHasher>) -> Self {
        self.password_hasher = Some(hasher);
        self
    }

    /// Default: `BuiltinAuthenticator` over the password hasher.
    ///
    /// Required with `LoginMode::External`, where only `is_active` is called.
    /// `BuiltinAuthenticator` is not the default there: it treats a `Subject` that is not in
    /// komainu's users as inactive.
    pub fn authenticator(mut self, authenticator: Arc<dyn ResourceOwnerAuthenticator>) -> Self {
        self.authenticator = Some(authenticator);
        self
    }

    /// Fetches the JWKS of clients registered with `jwks_uri`. Default with `reqwest`:
    /// `ReqwestJwksFetcher` with its default settings. Without a fetcher, `jwks_uri` clients
    /// cannot authenticate.
    pub fn jwks_fetcher(mut self, fetcher: Arc<dyn JwksFetcher>) -> Self {
        self.jwks_fetcher = Some(fetcher);
        self
    }

    /// Fetches client ID metadata documents. Used only when
    /// `ApplicationConfig::client_metadata_document` is enabled. Default with `reqwest`:
    /// `ReqwestMetadataDocumentFetcher` with its default settings. Without the `reqwest` feature
    /// a fetcher is required when the policy is enabled; otherwise [`KomainuBuilder::build`]
    /// returns [`BuildError::MissingMetadataDocumentFetcher`].
    pub fn with_metadata_document_fetcher(
        mut self,
        fetcher: Arc<dyn MetadataDocumentFetcher>,
    ) -> Self {
        self.metadata_document_fetcher = Some(fetcher);
        self
    }

    /// Adds a grant type (RFC 6749 §4.5). Repeatable. [`Self::build`] fails with
    /// [`BuildError::InvalidExtension`] if its name is not an absolute URI, is a built-in grant
    /// type, or is registered twice.
    pub fn grant_handler(mut self, grant: Arc<dyn ExtensionGrant>) -> Self {
        self.extension_grants.push(grant);
        self
    }

    /// Adds a client authentication method. Repeatable. [`Self::build`] fails with
    /// [`BuildError::InvalidExtension`] if its name is a built-in method or registered twice, or
    /// if its credential names collide with a built-in method or another extension.
    pub fn client_auth_method(mut self, method: Arc<dyn ExtensionClientAuth>) -> Self {
        self.extension_client_auths.push(method);
        self
    }

    /// Turns on Attestation-Based Client Authentication (`attest_jwt_client_auth` and
    /// `attest_jwt_client_auth_dpop`). [`Self::build`] makes a `WalletAttestationAuth` with the
    /// builder's clock and registers it like [`Self::client_auth_method`]. With challenges in
    /// `config`, `POST /challenge` is served. With the `reqwest` feature and no
    /// [`Self::attestation_status_check`], status checks use `StatusListAttestationCheck` over
    /// `ReqwestStatusListFetcher` with its defaults.
    pub fn wallet_attestation(mut self, config: WalletAttestationConfig) -> Self {
        self.wallet_attestation = Some(config);
        self
    }

    /// The status check of Wallet Attestations. Without it, and with the `reqwest` feature,
    /// `build` uses `StatusListAttestationCheck` over `ReqwestStatusListFetcher` with its
    /// default configuration and the `status_max_cache` of the configuration.
    pub fn attestation_status_check(mut self, check: Arc<dyn AttestationStatusCheck>) -> Self {
        self.attestation_status_check = Some(check);
        self
    }

    /// Maps the `sub` of a jwt-bearer assertion to a user. Default:
    /// `MappingTableSubjectResolver`.
    pub fn subject_resolver(mut self, resolver: Arc<dyn AssertionSubjectResolver>) -> Self {
        self.subject_resolver = Some(resolver);
        self
    }

    /// Looks up the claims about resource owners, such as the name and the email address.
    /// Default: `StoredUserClaims`, which reads the store.
    pub fn user_claims(mut self, user_claims: Arc<dyn UserClaims>) -> Self {
        self.user_claims = Some(user_claims);
        self
    }

    /// Validates and describes `authorization_details` elements (RFC 9396) per `type`. Default:
    /// `ConfiguredAuthorizationDetailsPolicy` built from
    /// `ApplicationConfig::authorization_details_types`, which is ignored when this is called.
    ///
    /// Its `supported_types()` must contain every type of the `allowed_authorization_details_types`
    /// of the registration and client metadata document policies (otherwise
    /// [`BuildError::UnsupportedAuthorizationDetailsType`]).
    pub fn authorization_details_policy(
        mut self,
        policy: Arc<dyn AuthorizationDetailsPolicy>,
    ) -> Self {
        self.authorization_details = Some(policy);
        self
    }

    /// Enables the `openid_credential` authorization details type (OID4VCI 1.0 section 5.1.1)
    /// and puts `credential_identifiers` from `datasets` into token responses, JWT access
    /// tokens and introspection responses.
    ///
    /// The policy in use (the one from [`authorization_details_policy`](Self::authorization_details_policy)
    /// or the default) is wrapped, so it must not support `openid_credential` itself
    /// ([`BuildError::AuthorizationDetailsTypeConflict`]). `openid_credential` appears in
    /// `authorization_details_types_supported`. Elements are accepted in authorization requests
    /// only, not in `client_credentials` or jwt-bearer token requests.
    ///
    /// A wallet client must be registered with `openid_credential` among its allowed
    /// authorization details types and, when it sends `locations`, with the Credential Issuer
    /// identifier in `access_token_audiences`.
    ///
    /// `credential_identifiers` make the access token larger: with up to 10 elements of 10
    /// identifiers of 64 bytes each, a JWT access token can reach about 9 KB. The default token
    /// length limit of the `komainu-resource-server` JWT and introspection verifiers is 16384
    /// bytes, and the server refuses to issue an access token longer than 15360 bytes (a
    /// `server_error`), so keep the elements and identifiers within that.
    pub fn credential_datasets(mut self, datasets: Arc<dyn CredentialDatasets>) -> Self {
        self.credential_datasets = Some(datasets);
        self
    }

    /// Encrypts the signing keys at rest. Required when `ApplicationConfig::signing` is set;
    /// ignored otherwise.
    pub fn key_sealer(mut self, sealer: Arc<dyn KeySealer>) -> Self {
        self.key_sealer = Some(sealer);
        self
    }

    /// Enables the issuer key store: keys with X.509 certificates for mdoc and SD-JWT VC
    /// issuance, available from [`Komainu::credential_keys`]. Needs
    /// [`key_sealer`](Self::key_sealer), whether or not `signing` is set
    /// ([`BuildError::MissingKeySealer`]).
    pub fn credential_keys(mut self, config: CredentialKeyConfig) -> Self {
        self.credential_keys = Some(config);
        self
    }

    /// The HTTP settings. Required with `http`.
    ///
    /// The `csrf_cookie_ttl` of `config` is replaced by
    /// `ApplicationConfig::authorization_request_ttl`, because the CSRF cookie must live as
    /// long as the authorization request. `ApplicationConfig::issuer` must equal its public base
    /// URL (otherwise `BuildError::IssuerMismatch`); without an application config, the default
    /// uses that URL as the issuer.
    #[cfg(feature = "http")]
    pub fn http_config(mut self, config: HttpConfig) -> Self {
        self.http_config = Some(config);
        self
    }

    /// The screens. Default: `DefaultScreens`.
    #[cfg(feature = "http")]
    pub fn screens(mut self, screens: Arc<dyn ScreenRenderer>) -> Self {
        self.screens = Some(screens);
        self
    }

    /// Optional metadata members (RFC 8414). Default: `MetadataConfig::new()`.
    /// With `signed_metadata`, `ApplicationConfig::signing` must be set
    /// (otherwise `BuildError::SignedMetadataRequiresSigning`).
    #[cfg(feature = "http")]
    pub fn with_metadata_config(mut self, config: MetadataConfig) -> Self {
        self.metadata_config = Some(config);
        self
    }

    /// Assembles the parts. Does no I/O: connect and migrate the store beforehand.
    ///
    /// # Errors
    ///
    /// Returns a [`BuildError`] when the application configuration is invalid, a required part
    /// (including a part that the configuration requires, such as the key sealer or the metadata
    /// document fetcher) is missing or the password hasher cannot be created.
    pub fn build(self) -> Result<Komainu, BuildError> {
        let store = self.store.ok_or(BuildError::MissingStore)?;

        #[cfg(not(feature = "std"))]
        let (clock, random, password_hasher) = (
            self.clock.ok_or(BuildError::MissingComponent("clock"))?,
            self.random.ok_or(BuildError::MissingComponent("random"))?,
            self.password_hasher
                .ok_or(BuildError::MissingComponent("password_hasher"))?,
        );
        #[cfg(feature = "std")]
        let (clock, random, password_hasher) = {
            let clock = self
                .clock
                .unwrap_or_else(|| Arc::new(komainu_adapter_std::SystemClock));
            let random = self
                .random
                .unwrap_or_else(|| Arc::new(komainu_adapter_std::OsSecureRandom));
            let hasher: Arc<dyn PasswordHasher> = match self.password_hasher {
                Some(hasher) => hasher,
                None => Arc::new(
                    komainu_adapter_std::Argon2PasswordHasher::new()
                        .map_err(|e| BuildError::PasswordHasher(Box::new(e)))?,
                ),
            };
            (clock, random, hasher)
        };

        #[cfg(feature = "http")]
        let http_config = self.http_config.ok_or(BuildError::MissingHttpConfig)?;
        #[cfg(feature = "http")]
        let application_config = self
            .application_config
            .unwrap_or_else(|| ApplicationConfig::new(http_config.public_base_url()))
            // One switch, on the HTTP side, so that the two configurations cannot disagree.
            .with_client_certificates(http_config.trusted_proxies().client_certificates())
            .with_mtls_base_url(http_config.mtls_base_url().map(str::to_owned));
        #[cfg(not(feature = "http"))]
        let application_config = self
            .application_config
            .ok_or(BuildError::MissingApplicationConfig)?;
        application_config
            .validate()
            .map_err(BuildError::InvalidConfig)?;
        // No identity provider exists yet, so nothing else could sign the user in.
        if application_config.login == (LoginMode::Screen { password: false }) {
            return Err(BuildError::InvalidConfig(
                ApplicationConfigError::PasswordLoginDisabledWithoutIdentityProvider,
            ));
        }
        let authenticator: Arc<dyn ResourceOwnerAuthenticator> = match self.authenticator {
            Some(authenticator) => authenticator,
            // `BuiltinAuthenticator` would call every user of your own route inactive.
            None if matches!(application_config.login, LoginMode::External { .. }) => {
                return Err(BuildError::MissingComponent("authenticator"));
            }
            None => Arc::new(BuiltinAuthenticator::new(password_hasher.clone())),
        };
        #[cfg(feature = "http")]
        let http_config =
            http_config.with_csrf_cookie_ttl(application_config.authorization_request_ttl);

        #[cfg(feature = "http")]
        let metadata_config = self.metadata_config.unwrap_or_default();
        #[cfg(feature = "http")]
        if metadata_config.signed_metadata() && application_config.signing.is_none() {
            return Err(BuildError::SignedMetadataRequiresSigning);
        }

        let authorization_details = self.authorization_details.unwrap_or_else(|| {
            Arc::new(ConfiguredAuthorizationDetailsPolicy::new(
                application_config.authorization_details_types.clone(),
            ))
        });
        let authorization_details: Arc<dyn AuthorizationDetailsPolicy> =
            match &self.credential_datasets {
                None => authorization_details,
                Some(datasets) => {
                    let own = CredentialDetailsPolicy::OPENID_CREDENTIAL;
                    if authorization_details
                        .supported_types()
                        .iter()
                        .any(|t| t.as_str() == own)
                    {
                        return Err(BuildError::AuthorizationDetailsTypeConflict(own.to_owned()));
                    }
                    Arc::new(CredentialDetailsPolicy::new(
                        authorization_details,
                        datasets.clone(),
                    ))
                }
            };
        let mut extension_client_auths = self.extension_client_auths;
        #[cfg(feature = "http")]
        let mut attestation_challenges = None;
        if let Some(config) = self.wallet_attestation {
            #[cfg(feature = "reqwest")]
            let status_max_cache = config.status_max_cache();
            let mut auth = WalletAttestationAuth::new(config, clock.clone())
                .map_err(BuildError::WalletAttestation)?;
            if auth.status_checking_enabled() {
                let check = self.attestation_status_check;
                #[cfg(feature = "reqwest")]
                let check = match (check, status_max_cache) {
                    (Some(check), _) => Some(check),
                    (None, Some(max_cache)) => Some(Arc::new(
                        komainu_adapter_reqwest::StatusListAttestationCheck::new(
                            Arc::new(
                                komainu_adapter_reqwest::ReqwestStatusListFetcher::new(
                                    komainu_adapter_reqwest::StatusListFetcherConfig::default(),
                                )
                                .map_err(BuildError::AttestationStatusCheck)?,
                            ),
                            max_cache,
                        ),
                    )
                        as Arc<dyn AttestationStatusCheck>),
                    (None, None) => None,
                };
                auth =
                    auth.with_status_check(check.ok_or(BuildError::MissingAttestationStatusCheck)?);
            }
            if let Some(challenges) = auth.challenges() {
                let combined = auth
                    .advertised_methods()
                    .iter()
                    .any(|m| m == komainu_application::ATTEST_JWT_CLIENT_AUTH_DPOP);
                if challenges.is_required() && combined && application_config.dpop.nonce().is_none()
                {
                    return Err(BuildError::AttestationChallengeWithoutDpopNonce);
                }
                #[cfg(feature = "http")]
                {
                    attestation_challenges = Some(challenges);
                }
            }
            extension_client_auths.push(Arc::new(auth));
        }
        validate_extensions(&self.extension_grants, &extension_client_auths).map_err(|e| {
            BuildError::InvalidExtension {
                name: e.name,
                reason: e.reason,
            }
        })?;
        let supported_types = authorization_details.supported_types();
        let allowed_types = [
            &application_config
                .registration
                .allowed_authorization_details_types,
            &application_config
                .client_metadata_document
                .allowed_authorization_details_types,
        ];
        if let Some(unsupported) = allowed_types
            .into_iter()
            .flatten()
            .flatten()
            .find(|allowed| !supported_types.contains(allowed))
        {
            return Err(BuildError::UnsupportedAuthorizationDetailsType(
                unsupported.as_str().to_owned(),
            ));
        }

        let jwks_fetcher = self.jwks_fetcher;
        #[cfg(feature = "reqwest")]
        let jwks_fetcher = match jwks_fetcher {
            Some(fetcher) => Some(fetcher),
            None => {
                let fetcher = komainu_adapter_reqwest::ReqwestJwksFetcher::new(
                    komainu_adapter_reqwest::JwksFetcherConfig::default(),
                )
                .map_err(BuildError::JwksFetcher)?;
                Some(Arc::new(fetcher) as Arc<dyn JwksFetcher>)
            }
        };

        let metadata_document_fetcher = self.metadata_document_fetcher;
        #[cfg(feature = "reqwest")]
        let metadata_document_fetcher = match metadata_document_fetcher {
            None if application_config.client_metadata_document.enabled => {
                let fetcher = komainu_adapter_reqwest::ReqwestMetadataDocumentFetcher::new(
                    komainu_adapter_reqwest::MetadataDocumentFetcherConfig::default(),
                )
                .map_err(BuildError::MetadataDocumentFetcher)?;
                Some(Arc::new(fetcher) as Arc<dyn MetadataDocumentFetcher>)
            }
            other => other,
        };

        #[cfg(feature = "http")]
        let dpop_nonces = application_config.dpop.nonce().map(|nonce| {
            Arc::new(ApplicationDpopNonces(nonce.clone()))
                as Arc<dyn komainu_resource_server::DpopNonces>
        });

        if application_config.client_metadata_document.enabled
            && metadata_document_fetcher.is_none()
        {
            return Err(BuildError::MissingMetadataDocumentFetcher);
        }

        let credential_keys = match self.credential_keys {
            Some(config) => {
                let sealer = self
                    .key_sealer
                    .clone()
                    .ok_or(BuildError::MissingKeySealer)?;
                Some(CredentialKeyService::new(
                    store.clone(),
                    sealer,
                    clock.clone(),
                    random.clone(),
                    config,
                ))
            }
            None => None,
        };

        let signing_keys = match &application_config.signing {
            Some(signing) => {
                let sealer = self.key_sealer.ok_or(BuildError::MissingKeySealer)?;
                Some(Arc::new(SigningKeyService::new(
                    store.clone(),
                    sealer,
                    clock.clone(),
                    random.clone(),
                    signing.clone(),
                )))
            }
            None => None,
        };

        let user_claims = self
            .user_claims
            .unwrap_or_else(|| Arc::new(StoredUserClaims));
        let deps = Dependencies {
            store,
            encryption_keys: Arc::new(EncryptionKeyResolver::new(
                jwks_fetcher.clone(),
                clock.clone(),
            )),
            jwks: Arc::new(JwksResolver::new(jwks_fetcher, clock.clone())),
            client_metadata_documents: Arc::new(ClientMetadataDocumentResolver::new(
                metadata_document_fetcher,
                clock.clone(),
            )),
            subject_resolver: self
                .subject_resolver
                .unwrap_or_else(|| Arc::new(MappingTableSubjectResolver)),
            authorization_details,
            clock,
            random,
            password_hasher,
            signing_keys: signing_keys.clone(),
            extension_grants: self.extension_grants,
            extension_client_auths,
            credential_datasets: self.credential_datasets,
            user_claims: user_claims.clone(),
            authenticator,
            config: Arc::new(application_config),
        };
        let authorization = AuthorizationService::new(deps.clone());
        let token = TokenService::new(deps.clone());

        let registration = RegistrationService::new(deps.clone());
        let pre_authorization = PreAuthorizationService::new(deps.clone());
        let device_authorization =
            DeviceAuthorizationService::new(authorization.clone(), token.clone());

        #[cfg(feature = "http")]
        let state = {
            let state = AppState::new(authorization.clone(), token.clone(), http_config)
                .map_err(BuildError::IssuerMismatch)?
                .with_registration(registration.clone())
                .with_client_metadata_document(deps.config.client_metadata_document.enabled)
                .with_metadata_config(metadata_config);
            let state = match &signing_keys {
                Some(service) => state.with_signing_keys(service.clone()),
                None => state,
            };
            let state = match attestation_challenges {
                Some(challenges) => state.with_attestation_challenges(challenges),
                None => state,
            };
            match self.screens {
                Some(screens) => state.with_screens(screens),
                None => state,
            }
        };

        Ok(Komainu {
            authorization,
            token,
            admin: AdminService::new(deps.clone()),
            maintenance: MaintenanceService::new(deps),
            registration,
            pre_authorization,
            device_authorization,
            signing_keys,
            credential_keys,
            user_claims,
            #[cfg(feature = "http")]
            dpop_nonces,
            #[cfg(feature = "http")]
            state,
        })
    }
}

/// Why [`KomainuBuilder::build`] failed. All of them are programming or startup errors.
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    /// An extension grant or client authentication method cannot be registered.
    #[error("invalid extension {name}: {reason}")]
    InvalidExtension {
        /// The `grant_type` or `token_endpoint_auth_method` value.
        name: String,
        reason: &'static str,
    },
    /// No store was given.
    #[error("a store is required; call KomainuBuilder::store")]
    MissingStore,
    /// This component has no default in this configuration: `clock`, `random` and
    /// `password_hasher` without the `std` feature, `authenticator` with
    /// `LoginMode::External`.
    #[error("{0} is required and has no default in this configuration")]
    MissingComponent(&'static str),
    /// With the `http` feature, the HTTP settings are required.
    #[error("an HTTP configuration is required; call KomainuBuilder::http_config")]
    MissingHttpConfig,
    /// No application configuration was given. Returned only without the `http` feature;
    /// with it, the default is `ApplicationConfig::new(http_config.public_base_url())`.
    #[error("an application configuration is required; call KomainuBuilder::application_config")]
    MissingApplicationConfig,
    /// `ApplicationConfig::signing` is set or `KomainuBuilder::credential_keys` was called, but
    /// no key sealer was given.
    #[error(
        "a key sealer is required when signing or credential keys are enabled; \
         call KomainuBuilder::key_sealer"
    )]
    MissingKeySealer,
    /// `ApplicationConfig::client_metadata_document` is enabled but there is no fetcher: the
    /// `reqwest` feature is off and [`KomainuBuilder::with_metadata_document_fetcher`] was not
    /// called.
    #[error(
        "a metadata document fetcher is required when client ID metadata documents are enabled; \
         enable the `reqwest` feature or call KomainuBuilder::with_metadata_document_fetcher"
    )]
    MissingMetadataDocumentFetcher,
    /// The configuration of [`KomainuBuilder::wallet_attestation`] is invalid.
    #[error("invalid wallet attestation configuration: {0}")]
    WalletAttestation(#[source] WalletAttestationConfigError),
    /// Status checking of Wallet Attestations is on, the `reqwest` feature is off and
    /// [`KomainuBuilder::attestation_status_check`] was not called.
    #[error(
        "status checking of Wallet Attestations is on but there is no status check: \
         enable the `reqwest` feature or call KomainuBuilder::attestation_status_check"
    )]
    MissingAttestationStatusCheck,
    /// The default fetcher could not be built.
    #[cfg(feature = "reqwest")]
    #[error("the default status list fetcher could not be built")]
    AttestationStatusCheck(#[source] komainu_adapter_reqwest::BuildError),
    /// Attestation challenges are required and combined mode is on, but DPoP nonces are off.
    /// A combined request would then pass without any proof of freshness.
    #[error(
        "required attestation challenges with combined mode need DPoP nonces; \
         enable them with DpopPolicy::with_nonce or turn off combined mode"
    )]
    AttestationChallengeWithoutDpopNonce,
    /// `ApplicationConfig::validate` failed.
    #[error("invalid application configuration: {0}")]
    InvalidConfig(#[source] ApplicationConfigError),
    /// `registration.allowed_authorization_details_types` or
    /// `client_metadata_document.allowed_authorization_details_types` names a `type` that the
    /// `AuthorizationDetailsPolicy` does not support. Holds the `type`.
    #[error("allowed_authorization_details_types names an unsupported type: {0}")]
    UnsupportedAuthorizationDetailsType(String),
    /// `credential_datasets` was given, and the authorization details policy (or
    /// `authorization_details_types` in the configuration) also supports the
    /// `openid_credential` type. Holds the type.
    #[error("authorization details type {0} is defined twice")]
    AuthorizationDetailsTypeConflict(String),
    /// `MetadataConfig::signed_metadata` is on but `ApplicationConfig::signing` is `None`.
    #[cfg(feature = "http")]
    #[error("signed metadata requires signing; set ApplicationConfig::signing")]
    SignedMetadataRequiresSigning,
    /// The Argon2 hasher could not be initialized.
    #[error("failed to initialize the password hasher: {0}")]
    PasswordHasher(#[source] Box<dyn std::error::Error + Send + Sync>),
    /// `ApplicationConfig::issuer` differs from `HttpConfig::public_base_url`.
    #[cfg(feature = "http")]
    #[error("invalid HTTP state: {0}")]
    IssuerMismatch(#[source] komainu_http::AppStateError),
    /// The HTTP client for `jwks_uri` could not be created.
    #[cfg(feature = "reqwest")]
    #[error("failed to build the JWKS fetcher: {0}")]
    JwksFetcher(#[source] komainu_adapter_reqwest::BuildError),
    /// The HTTP client for client ID metadata documents could not be created.
    #[cfg(feature = "reqwest")]
    #[error("failed to build the metadata document fetcher: {0}")]
    MetadataDocumentFetcher(#[source] komainu_adapter_reqwest::BuildError),
}
