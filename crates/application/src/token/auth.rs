//! The client authentication methods of `/token` and `/revoke`, as registered handlers.

use std::sync::Arc;

use komainu_domain::{Client, Jkt, TokenEndpointAuthMethod};
use komainu_jose::Algorithm;

use super::extension::{ExtensionAuth, ExtensionClientAuth};
use super::{ClientAuthentication, Endpoint, TokenError, TokenService};
use crate::config::ApplicationConfig;
use crate::context::RequestContext;
use crate::port::{BoxFuture, UnitOfWork};

/// The request's unit of work and the authenticated client.
pub(crate) type Authenticated = (Box<dyn UnitOfWork>, Client);

/// What `authenticate_client` returns.
pub(crate) struct AuthenticatedClient {
    pub(crate) uow: Box<dyn UnitOfWork>,
    pub(crate) client: Client,
    /// The key an extension client authentication proved for the client instance. `None` for
    /// the built-in methods.
    pub(crate) instance_key: Option<Jkt>,
}

/// How the client presented its credentials. `None` when it presented none.
pub(crate) fn presented_method(auth: &ClientAuthentication) -> Option<TokenEndpointAuthMethod> {
    match auth {
        ClientAuthentication::Basic { .. } => Some(TokenEndpointAuthMethod::ClientSecretBasic),
        ClientAuthentication::Post { .. } => Some(TokenEndpointAuthMethod::ClientSecretPost),
        ClientAuthentication::PublicId { .. } => Some(TokenEndpointAuthMethod::None),
        ClientAuthentication::Assertion { .. } => Some(TokenEndpointAuthMethod::PrivateKeyJwt),
        ClientAuthentication::Extension(_) | ClientAuthentication::None => None,
    }
}

/// One client authentication method of `/token` and `/revoke`.
pub(crate) trait ClientAuthMethod: Send + Sync {
    /// The method this handler serves.
    fn method(&self) -> TokenEndpointAuthMethod;
    /// Whether to list it, from the configuration: `none` follows
    /// `config.allow_public_clients`; the mutual TLS methods follow `config.client_certificates`
    /// (and, for `tls_client_auth`, the trust anchors); `client_secret_basic`,
    /// `client_secret_post` and `private_key_jwt` are always available (the issuer is always set), unless
    /// `config.disabled_auth_methods` removes them from the registry. Whether
    /// authentication succeeds is decided in `authenticate`.
    fn is_available(&self, config: &ApplicationConfig) -> bool;
    /// Values for `*_auth_signing_alg_values_supported`.
    fn signing_algs(&self) -> &'static [Algorithm];
    /// Called only when `presented_method(auth) == Some(self.method())`; the two mutual TLS
    /// methods, only when the client id was presented alone (`PublicId`) and the client is
    /// registered with that method. On success returns the
    /// request's unit of work and the client; failures are audited here.
    fn authenticate<'a>(
        &'a self,
        service: &'a TokenService,
        ctx: &'a RequestContext,
        auth: &'a ClientAuthentication,
        endpoint: Endpoint,
    ) -> BoxFuture<'a, Result<Authenticated, TokenError>>;
}

pub(crate) struct AuthMethodRegistry {
    methods: Vec<Box<dyn ClientAuthMethod>>,
    /// Extension methods are chosen by `identify`, not by `presented_method`.
    extensions: Vec<ExtensionAuth>,
}

impl AuthMethodRegistry {
    /// Registers every built-in method in the order client_secret_basic,
    /// client_secret_post, private_key_jwt, tls_client_auth, self_signed_tls_client_auth, none,
    /// except `config.disabled_auth_methods`.
    pub(crate) fn builtin(config: &ApplicationConfig) -> Self {
        let methods: Vec<Box<dyn ClientAuthMethod>> = vec![
            Box::new(ClientSecretBasic),
            Box::new(ClientSecretPost),
            Box::new(PrivateKeyJwt),
            Box::new(TlsClientAuth),
            Box::new(SelfSignedTlsClientAuth),
            Box::new(PublicNone),
        ];
        Self {
            methods: methods
                .into_iter()
                .filter(|m| !config.disabled_auth_methods.contains(&m.method()))
                .collect(),
            extensions: Vec::new(),
        }
    }

    /// Adds the methods the library user registered.
    pub(crate) fn with_extensions(mut self, methods: &[Arc<dyn ExtensionClientAuth>]) -> Self {
        self.extensions = methods
            .iter()
            .filter_map(|m| ExtensionAuth::new(Arc::clone(m)))
            .collect();
        self
    }

    /// The registered extension methods, in registration order.
    pub(crate) fn extensions(&self) -> &[ExtensionAuth] {
        &self.extensions
    }

    /// Built-in methods only. Extensions are found with `extensions`.
    pub(crate) fn find(&self, method: &TokenEndpointAuthMethod) -> Option<&dyn ClientAuthMethod> {
        self.methods
            .iter()
            .find(|m| m.method() == *method)
            .map(|m| &**m)
    }

    /// Registered and available methods, in registration order.
    pub(crate) fn available(&self, config: &ApplicationConfig) -> Vec<TokenEndpointAuthMethod> {
        // Built-in only: `ServerCapabilities::with_extensions` appends the extensions.
        self.methods
            .iter()
            .filter(|m| m.is_available(config))
            .map(|m| m.method())
            .collect()
    }

    /// The union of the available methods' `signing_algs`, without duplicates.
    pub(crate) fn signing_algs(&self, config: &ApplicationConfig) -> Vec<Algorithm> {
        let mut algs = Vec::new();
        for method in self.methods.iter().filter(|m| m.is_available(config)) {
            for alg in method.signing_algs() {
                if !algs.contains(alg) {
                    algs.push(*alg);
                }
            }
        }
        algs
    }

    /// Whether registered (not disabled). Ignores `is_available`.
    #[allow(
        dead_code,
        reason = "only the tests use it; authentication goes through `find`"
    )]
    pub(crate) fn is_registered(&self, method: TokenEndpointAuthMethod) -> bool {
        self.find(&method).is_some() || self.extensions.iter().any(|e| e.method() == method)
    }
}

struct ClientSecretBasic;
struct ClientSecretPost;
struct PrivateKeyJwt;
struct TlsClientAuth;
struct SelfSignedTlsClientAuth;
struct PublicNone;

impl ClientAuthMethod for ClientSecretBasic {
    fn method(&self) -> TokenEndpointAuthMethod {
        TokenEndpointAuthMethod::ClientSecretBasic
    }
    fn is_available(&self, _config: &ApplicationConfig) -> bool {
        true
    }
    fn signing_algs(&self) -> &'static [Algorithm] {
        &[]
    }
    fn authenticate<'a>(
        &'a self,
        service: &'a TokenService,
        ctx: &'a RequestContext,
        auth: &'a ClientAuthentication,
        endpoint: Endpoint,
    ) -> BoxFuture<'a, Result<Authenticated, TokenError>> {
        Box::pin(service.authenticate_presented(ctx, auth, endpoint))
    }
}

impl ClientAuthMethod for ClientSecretPost {
    fn method(&self) -> TokenEndpointAuthMethod {
        TokenEndpointAuthMethod::ClientSecretPost
    }
    fn is_available(&self, _config: &ApplicationConfig) -> bool {
        true
    }
    fn signing_algs(&self) -> &'static [Algorithm] {
        &[]
    }
    fn authenticate<'a>(
        &'a self,
        service: &'a TokenService,
        ctx: &'a RequestContext,
        auth: &'a ClientAuthentication,
        endpoint: Endpoint,
    ) -> BoxFuture<'a, Result<Authenticated, TokenError>> {
        Box::pin(service.authenticate_presented(ctx, auth, endpoint))
    }
}

impl ClientAuthMethod for PublicNone {
    fn method(&self) -> TokenEndpointAuthMethod {
        TokenEndpointAuthMethod::None
    }
    fn is_available(&self, config: &ApplicationConfig) -> bool {
        config.allow_public_clients
    }
    fn signing_algs(&self) -> &'static [Algorithm] {
        &[]
    }
    fn authenticate<'a>(
        &'a self,
        service: &'a TokenService,
        ctx: &'a RequestContext,
        auth: &'a ClientAuthentication,
        endpoint: Endpoint,
    ) -> BoxFuture<'a, Result<Authenticated, TokenError>> {
        Box::pin(service.authenticate_presented(ctx, auth, endpoint))
    }
}

impl ClientAuthMethod for PrivateKeyJwt {
    fn method(&self) -> TokenEndpointAuthMethod {
        TokenEndpointAuthMethod::PrivateKeyJwt
    }
    fn is_available(&self, _config: &ApplicationConfig) -> bool {
        true
    }
    fn signing_algs(&self) -> &'static [Algorithm] {
        &[Algorithm::Rs256, Algorithm::Es256]
    }
    fn authenticate<'a>(
        &'a self,
        service: &'a TokenService,
        ctx: &'a RequestContext,
        auth: &'a ClientAuthentication,
        endpoint: Endpoint,
    ) -> BoxFuture<'a, Result<Authenticated, TokenError>> {
        Box::pin(async move {
            let ClientAuthentication::Assertion {
                client_id,
                assertion,
            } = auth
            else {
                unreachable!("only called for a presented assertion");
            };
            service
                .authenticate_assertion(ctx, client_id.as_deref(), assertion, endpoint)
                .await
        })
    }
}

impl ClientAuthMethod for TlsClientAuth {
    fn method(&self) -> TokenEndpointAuthMethod {
        TokenEndpointAuthMethod::TlsClientAuth
    }
    fn is_available(&self, config: &ApplicationConfig) -> bool {
        config.tls_client_auth_available()
    }
    fn signing_algs(&self) -> &'static [Algorithm] {
        &[]
    }
    fn authenticate<'a>(
        &'a self,
        service: &'a TokenService,
        ctx: &'a RequestContext,
        auth: &'a ClientAuthentication,
        endpoint: Endpoint,
    ) -> BoxFuture<'a, Result<Authenticated, TokenError>> {
        Box::pin(async move {
            let ClientAuthentication::PublicId { client_id } = auth else {
                unreachable!("only called for a presented client id");
            };
            service
                .authenticate_certificate(
                    ctx,
                    client_id,
                    TokenEndpointAuthMethod::TlsClientAuth,
                    endpoint,
                )
                .await
        })
    }
}

impl ClientAuthMethod for SelfSignedTlsClientAuth {
    fn method(&self) -> TokenEndpointAuthMethod {
        TokenEndpointAuthMethod::SelfSignedTlsClientAuth
    }
    fn is_available(&self, config: &ApplicationConfig) -> bool {
        config.self_signed_tls_client_auth_available()
    }
    fn signing_algs(&self) -> &'static [Algorithm] {
        &[]
    }
    fn authenticate<'a>(
        &'a self,
        service: &'a TokenService,
        ctx: &'a RequestContext,
        auth: &'a ClientAuthentication,
        endpoint: Endpoint,
    ) -> BoxFuture<'a, Result<Authenticated, TokenError>> {
        Box::pin(async move {
            let ClientAuthentication::PublicId { client_id } = auth else {
                unreachable!("only called for a presented client id");
            };
            service
                .authenticate_certificate(
                    ctx,
                    client_id,
                    TokenEndpointAuthMethod::SelfSignedTlsClientAuth,
                    endpoint,
                )
                .await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn available_methods_follow_the_configuration() {
        use TokenEndpointAuthMethod::*;
        let config = ApplicationConfig::new("https://as.example.com");
        let registry = AuthMethodRegistry::builtin(&config);
        assert_eq!(
            registry.available(&config),
            [ClientSecretBasic, ClientSecretPost, PrivateKeyJwt]
        );
        assert_eq!(
            registry.signing_algs(&config),
            [Algorithm::Rs256, Algorithm::Es256]
        );

        let without_jwt = config
            .clone()
            .with_disabled_auth_methods([PrivateKeyJwt].into());
        let registry_without_jwt = AuthMethodRegistry::builtin(&without_jwt);
        assert_eq!(
            registry_without_jwt.available(&without_jwt),
            [ClientSecretBasic, ClientSecretPost]
        );
        assert!(registry_without_jwt.signing_algs(&without_jwt).is_empty());

        let with_public = config.with_allow_public_clients(true);
        assert_eq!(
            registry.available(&with_public),
            [ClientSecretBasic, ClientSecretPost, PrivateKeyJwt, None]
        );
        assert!(registry.is_registered(None));
    }
}
