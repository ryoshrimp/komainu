//! What the authorization server supports, independent of URLs.

use komainu_domain::{CodeChallengeMethod, GrantType, ScopeToken, TokenEndpointAuthMethod};
use komainu_jose::Algorithm;

use crate::config::ApplicationConfig;
use crate::port::AuthorizationDetailsPolicy;
use crate::token::{AuthMethodRegistry, GrantRegistry};

/// What this authorization server supports, independent of URLs.
///
/// Every list is in a fixed order and has no duplicates. The grant type and client
/// authentication lists are built from the registered handlers (not from all variants of the
/// domain enums), so that a new variant is only advertised once it is implemented.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServerCapabilities {
    /// Always `[ResponseType::Code]` today.
    pub response_types: Vec<ResponseType>,
    /// Always `[ResponseMode::Query]` today.
    pub response_modes: Vec<ResponseMode>,
    /// `[AuthorizationCode, ClientCredentials, RefreshToken]`, plus `JwtBearer` (unless
    /// disabled).
    pub grant_types: Vec<GrantType>,
    /// `[ClientSecretBasic, ClientSecretPost]`, then `PrivateKeyJwt` (each unless disabled),
    /// plus `None` last when `allow_public_clients` is true (unless disabled).
    pub token_endpoint_auth_methods: Vec<TokenEndpointAuthMethod>,
    /// Same as `token_endpoint_auth_methods`.
    pub revocation_endpoint_auth_methods: Vec<TokenEndpointAuthMethod>,
    /// `revocation_endpoint_auth_methods` without `None` (a public client cannot introspect).
    pub introspection_endpoint_auth_methods: Vec<TokenEndpointAuthMethod>,
    /// `[CodeChallengeMethod::S256]`.
    pub code_challenge_methods: Vec<CodeChallengeMethod>,
    /// `[Rs256, Es256]` while `private_key_jwt` is advertised, else empty.
    pub token_endpoint_auth_signing_algs: Vec<Algorithm>,
    /// Same as `token_endpoint_auth_signing_algs`.
    pub revocation_endpoint_auth_signing_algs: Vec<Algorithm>,
    /// Same as `revocation_endpoint_auth_signing_algs`.
    pub introspection_endpoint_auth_signing_algs: Vec<Algorithm>,
    /// `[Es256, Rs256]`: the algorithms of a DPoP proof (RFC 9449 §5.1). Always present.
    pub dpop_signing_algs: Vec<Algorithm>,
    /// `ApplicationConfig::scopes` names, in configuration order. May be empty.
    pub scopes: Vec<ScopeToken>,
    /// The `supported_types()` of the `AuthorizationDetailsPolicy`, in its order. May be empty.
    pub authorization_details_types: Vec<String>,
    /// `ApplicationConfig::require_pushed_authorization_requests`.
    pub require_pushed_authorization_requests: bool,
}

impl ServerCapabilities {
    /// Derives the capabilities from the configuration and the `authorization_details` policy.
    pub fn new(
        config: &ApplicationConfig,
        authorization_details: &dyn AuthorizationDetailsPolicy,
    ) -> Self {
        let grants = GrantRegistry::builtin(config);
        let auth_methods = AuthMethodRegistry::builtin(config);
        let methods = auth_methods.available(config);
        let algs = auth_methods.signing_algs(config);
        Self {
            response_types: vec![ResponseType::Code],
            response_modes: vec![ResponseMode::Query],
            grant_types: grants.available(config),
            token_endpoint_auth_methods: methods.clone(),
            introspection_endpoint_auth_methods: methods
                .iter()
                .filter(|m| **m != TokenEndpointAuthMethod::None)
                .cloned()
                .collect(),
            revocation_endpoint_auth_methods: methods,
            code_challenge_methods: vec![CodeChallengeMethod::S256],
            token_endpoint_auth_signing_algs: algs.clone(),
            introspection_endpoint_auth_signing_algs: algs.clone(),
            revocation_endpoint_auth_signing_algs: algs,
            dpop_signing_algs: vec![Algorithm::Es256, Algorithm::Rs256],
            scopes: config.scopes.iter().map(|s| s.name.clone()).collect(),
            authorization_details_types: authorization_details
                .supported_types()
                .iter()
                .map(|t| t.as_str().to_owned())
                .collect(),
            require_pushed_authorization_requests: config.require_pushed_authorization_requests,
        }
    }
}

/// `response_type` values. Only `code` is supported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResponseType {
    Code,
}

impl ResponseType {
    /// `"code"`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Code => "code",
        }
    }
}

/// `response_mode` values. Only `query` is supported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResponseMode {
    Query,
}

impl ResponseMode {
    /// `"query"`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Query => "query",
        }
    }
}
