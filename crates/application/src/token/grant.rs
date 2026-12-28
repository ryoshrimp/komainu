//! The grant types of the token endpoint, as registered handlers.

use std::sync::Arc;

use komainu_domain::{Client, GrantType, Jkt};

use super::access_jwt::SenderBinding;
use super::extension::{ExtensionGrant, ExtensionGrantAdapter};
use super::{ExternalAssertion, Step, TokenError, TokenRequest, TokenService};
use crate::config::ApplicationConfig;
use crate::context::RequestContext;
use crate::port::{BoxFuture, UnitOfWork};
use crate::signing::PreparedSigners;

/// One grant type of the token endpoint.
pub(crate) trait GrantHandler: Send + Sync {
    /// The grant type this handler serves.
    fn grant_type(&self) -> GrantType;
    /// Whether the configuration allows it. When false it is not listed and the request
    /// gets `unsupported_grant_type` (decided before client authentication).
    fn is_available(&self, config: &ApplicationConfig) -> bool;
    /// Called after client authentication and the `client.supports_grant` check. `binding` is what
    /// the tokens are bound to: the key of the verified DPoP proof, the client certificate, or
    /// nothing (decided by `TokenService::exchange`). `instance_key` is the
    /// client instance key an extension client authentication proved, if any. `external` is
    /// the jwt-bearer assertion verified ahead with fetched keys; the other grants ignore it.
    #[expect(
        clippy::too_many_arguments,
        reason = "one argument per input of a grant"
    )]
    fn handle<'a>(
        &'a self,
        service: &'a TokenService,
        ctx: &'a RequestContext,
        uow: &'a mut dyn UnitOfWork,
        client: &'a Client,
        request: &'a TokenRequest,
        signers: &'a PreparedSigners,
        binding: SenderBinding<'a>,
        instance_key: Option<&'a Jkt>,
        external: Option<&'a ExternalAssertion>,
    ) -> BoxFuture<'a, Result<Step, TokenError>>;
}

pub(crate) struct GrantRegistry {
    handlers: Vec<Box<dyn GrantHandler>>,
}

impl GrantRegistry {
    /// Registers every built-in handler in the order authorization_code,
    /// client_credentials, refresh_token, jwt-bearer, pre-authorized_code, device_code, except `config.disabled_grant_types`.
    pub(crate) fn builtin(config: &ApplicationConfig) -> Self {
        let handlers: Vec<Box<dyn GrantHandler>> = vec![
            Box::new(AuthorizationCodeGrant),
            Box::new(ClientCredentialsGrant),
            Box::new(RefreshTokenGrant),
            Box::new(JwtBearerGrant),
            Box::new(PreAuthorizedCodeGrant),
            Box::new(DeviceCodeGrant),
        ];
        Self {
            handlers: handlers
                .into_iter()
                .filter(|h| !config.disabled_grant_types.contains(&h.grant_type()))
                .collect(),
        }
    }

    /// Adds the grants the library user registered, after the built-in ones.
    pub(crate) fn with_extensions(mut self, grants: &[Arc<dyn ExtensionGrant>]) -> Self {
        self.handlers.extend(
            grants
                .iter()
                .filter_map(|g| ExtensionGrantAdapter::new(Arc::clone(g)))
                .map(|a| Box::new(a) as Box<dyn GrantHandler>),
        );
        self
    }

    /// The registered extension grant types, in registration order.
    pub(crate) fn extension_grant_types(&self) -> Vec<GrantType> {
        self.handlers
            .iter()
            .map(|h| h.grant_type())
            .filter(|t| matches!(t, GrantType::Extension(_)))
            .collect()
    }

    /// Looks up by the `grant_type` parameter. `None` when unregistered or unavailable.
    pub(crate) fn find(
        &self,
        grant_type: &str,
        config: &ApplicationConfig,
    ) -> Option<&dyn GrantHandler> {
        self.handlers
            .iter()
            .find(|h| h.grant_type().as_str() == grant_type && h.is_available(config))
            .map(|h| &**h)
    }

    /// Registered and available grant types, in registration order.
    pub(crate) fn available(&self, config: &ApplicationConfig) -> Vec<GrantType> {
        self.handlers
            .iter()
            .filter(|h| h.is_available(config))
            .map(|h| h.grant_type())
            .collect()
    }

    /// Whether registered (not disabled). Ignores `is_available`.
    pub(crate) fn is_registered(&self, grant_type: GrantType) -> bool {
        self.handlers.iter().any(|h| h.grant_type() == grant_type)
    }
}

struct AuthorizationCodeGrant;
struct ClientCredentialsGrant;
struct RefreshTokenGrant;
struct JwtBearerGrant;
struct PreAuthorizedCodeGrant;
struct DeviceCodeGrant;

impl GrantHandler for AuthorizationCodeGrant {
    fn grant_type(&self) -> GrantType {
        GrantType::AuthorizationCode
    }
    fn is_available(&self, _config: &ApplicationConfig) -> bool {
        true
    }
    fn handle<'a>(
        &'a self,
        service: &'a TokenService,
        ctx: &'a RequestContext,
        uow: &'a mut dyn UnitOfWork,
        client: &'a Client,
        request: &'a TokenRequest,
        signers: &'a PreparedSigners,
        binding: SenderBinding<'a>,
        instance_key: Option<&'a Jkt>,
        _external: Option<&'a ExternalAssertion>,
    ) -> BoxFuture<'a, Result<Step, TokenError>> {
        Box::pin(service.authorization_code(
            ctx,
            uow,
            client,
            request,
            signers,
            binding,
            instance_key,
        ))
    }
}

impl GrantHandler for ClientCredentialsGrant {
    fn grant_type(&self) -> GrantType {
        GrantType::ClientCredentials
    }
    fn is_available(&self, _config: &ApplicationConfig) -> bool {
        true
    }
    fn handle<'a>(
        &'a self,
        service: &'a TokenService,
        ctx: &'a RequestContext,
        uow: &'a mut dyn UnitOfWork,
        client: &'a Client,
        request: &'a TokenRequest,
        signers: &'a PreparedSigners,
        binding: SenderBinding<'a>,
        instance_key: Option<&'a Jkt>,
        _external: Option<&'a ExternalAssertion>,
    ) -> BoxFuture<'a, Result<Step, TokenError>> {
        Box::pin(service.client_credentials(
            ctx,
            uow,
            client,
            request,
            signers,
            binding,
            instance_key,
        ))
    }
}

impl GrantHandler for RefreshTokenGrant {
    fn grant_type(&self) -> GrantType {
        GrantType::RefreshToken
    }
    fn is_available(&self, _config: &ApplicationConfig) -> bool {
        true
    }
    fn handle<'a>(
        &'a self,
        service: &'a TokenService,
        ctx: &'a RequestContext,
        uow: &'a mut dyn UnitOfWork,
        client: &'a Client,
        request: &'a TokenRequest,
        signers: &'a PreparedSigners,
        binding: SenderBinding<'a>,
        instance_key: Option<&'a Jkt>,
        _external: Option<&'a ExternalAssertion>,
    ) -> BoxFuture<'a, Result<Step, TokenError>> {
        Box::pin(service.refresh_token(ctx, uow, client, request, signers, binding, instance_key))
    }
}

impl GrantHandler for JwtBearerGrant {
    fn grant_type(&self) -> GrantType {
        GrantType::JwtBearer
    }
    fn is_available(&self, _config: &ApplicationConfig) -> bool {
        true
    }
    fn handle<'a>(
        &'a self,
        service: &'a TokenService,
        ctx: &'a RequestContext,
        uow: &'a mut dyn UnitOfWork,
        client: &'a Client,
        request: &'a TokenRequest,
        signers: &'a PreparedSigners,
        binding: SenderBinding<'a>,
        instance_key: Option<&'a Jkt>,
        external: Option<&'a ExternalAssertion>,
    ) -> BoxFuture<'a, Result<Step, TokenError>> {
        Box::pin(service.jwt_bearer(
            ctx,
            uow,
            client,
            request,
            signers,
            binding,
            instance_key,
            external,
        ))
    }
}

impl GrantHandler for PreAuthorizedCodeGrant {
    fn grant_type(&self) -> GrantType {
        GrantType::PreAuthorizedCode
    }
    /// Only with `CredentialDatasets`: the grant exists to issue `openid_credential`.
    fn is_available(&self, config: &ApplicationConfig) -> bool {
        config.credential_datasets_present
    }
    fn handle<'a>(
        &'a self,
        service: &'a TokenService,
        ctx: &'a RequestContext,
        uow: &'a mut dyn UnitOfWork,
        client: &'a Client,
        request: &'a TokenRequest,
        signers: &'a PreparedSigners,
        binding: SenderBinding<'a>,
        instance_key: Option<&'a Jkt>,
        _external: Option<&'a ExternalAssertion>,
    ) -> BoxFuture<'a, Result<Step, TokenError>> {
        Box::pin(service.pre_authorized_code(
            ctx,
            uow,
            client,
            request,
            signers,
            binding,
            instance_key,
        ))
    }
}

impl GrantHandler for DeviceCodeGrant {
    fn grant_type(&self) -> GrantType {
        GrantType::DeviceCode
    }
    fn is_available(&self, config: &ApplicationConfig) -> bool {
        config.active_device_authorization().is_some()
    }
    fn handle<'a>(
        &'a self,
        service: &'a TokenService,
        ctx: &'a RequestContext,
        uow: &'a mut dyn UnitOfWork,
        client: &'a Client,
        request: &'a TokenRequest,
        signers: &'a PreparedSigners,
        binding: SenderBinding<'a>,
        instance_key: Option<&'a Jkt>,
        _external: Option<&'a ExternalAssertion>,
    ) -> BoxFuture<'a, Result<Step, TokenError>> {
        Box::pin(service.device_code(ctx, uow, client, request, signers, binding, instance_key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> ApplicationConfig {
        ApplicationConfig::new("https://as.example.com")
    }

    #[test]
    fn available_grants_follow_the_configuration() {
        let config = config();
        let registry = GrantRegistry::builtin(&config);
        assert_eq!(
            registry.available(&config),
            [
                GrantType::AuthorizationCode,
                GrantType::ClientCredentials,
                GrantType::RefreshToken,
                GrantType::JwtBearer
            ]
        );
        let config = config.with_disabled_grant_types([GrantType::JwtBearer].into());
        let registry = GrantRegistry::builtin(&config);
        assert_eq!(registry.available(&config).len(), 3);
    }

    #[test]
    fn find_requires_registration_and_availability() {
        let config = config();
        let registry = GrantRegistry::builtin(&config);
        let jwt = GrantType::JwtBearer.as_str();
        assert!(registry.find("refresh_token", &config).is_some());
        assert!(registry.find(jwt, &config).is_some());
        assert!(registry.find("password", &config).is_none());
        assert!(registry.is_registered(GrantType::JwtBearer));
        let config = config.with_disabled_grant_types([GrantType::JwtBearer].into());
        let registry = GrantRegistry::builtin(&config);
        assert!(registry.find(jwt, &config).is_none());
        assert!(!registry.is_registered(GrantType::JwtBearer));
    }
}
