//! What the authorization server supports. Only the mTLS base URL is a URL; the endpoint paths are
//! added by the HTTP layer.

use komainu_domain::{CodeChallengeMethod, GrantType, ScopeToken, TokenEndpointAuthMethod};
use komainu_jose::Algorithm;

use crate::config::ApplicationConfig;
use crate::port::AuthorizationDetailsPolicy;
use crate::token::ExtensionAuth;
use crate::token::{AuthMethodRegistry, GrantRegistry};

/// The member names the authorization server metadata of komainu can contain (RFC 8414 and the
/// other specifications it implements, `signed_metadata` included). The members an
/// `ExtensionClientAuth::metadata` adds must not be among them.
pub const RESERVED_METADATA_MEMBERS: &[&str] = &[
    "issuer",
    "jwks_uri",
    "registration_endpoint",
    "authorization_endpoint",
    "token_endpoint",
    "revocation_endpoint",
    "introspection_endpoint",
    "pushed_authorization_request_endpoint",
    "require_pushed_authorization_requests",
    "device_authorization_endpoint",
    "require_signed_request_object",
    "response_types_supported",
    "response_modes_supported",
    "grant_types_supported",
    "token_endpoint_auth_methods_supported",
    "revocation_endpoint_auth_methods_supported",
    "token_endpoint_auth_signing_alg_values_supported",
    "revocation_endpoint_auth_signing_alg_values_supported",
    "introspection_endpoint_auth_methods_supported",
    "introspection_endpoint_auth_signing_alg_values_supported",
    "introspection_signing_alg_values_supported",
    "introspection_encryption_alg_values_supported",
    "introspection_encryption_enc_values_supported",
    "authorization_signing_alg_values_supported",
    "code_challenge_methods_supported",
    "authorization_response_iss_parameter_supported",
    "dpop_signing_alg_values_supported",
    "tls_client_certificate_bound_access_tokens",
    "mtls_endpoint_aliases",
    "request_object_signing_alg_values_supported",
    "scopes_supported",
    "authorization_details_types_supported",
    "client_id_metadata_document_supported",
    "pre-authorized_grant_anonymous_access_supported",
    "service_documentation",
    "ui_locales_supported",
    "op_policy_uri",
    "op_tos_uri",
    "signed_metadata",
];

/// What this authorization server supports.
///
/// Every list is in a fixed order and has no duplicates. The grant type and client
/// authentication lists are built from the registered handlers (not from all variants of the
/// domain enums), so that a new variant is only advertised once it is implemented.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServerCapabilities {
    /// Always `[ResponseType::Code]` today.
    pub response_types: Vec<ResponseType>,
    /// `[ResponseMode::Query]`. The JWT modes (`QueryJwt`, `Jwt`) are added by the HTTP layer
    /// together with the signing keys.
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
    /// The `signing_alg_values` of the registered `ExtensionClientAuth`s, without duplicates and
    /// without the algorithms already in `token_endpoint_auth_signing_algs`, in registration order.
    /// Advertised after the built-in algorithms in each `*_auth_signing_alg_values_supported`.
    pub extension_auth_signing_algs: Vec<String>,
    /// `ApplicationConfig::scopes` names, in configuration order. May be empty.
    pub scopes: Vec<ScopeToken>,
    /// The `supported_types()` of the `AuthorizationDetailsPolicy`, in its order. May be empty.
    pub authorization_details_types: Vec<String>,
    /// `ApplicationConfig::require_pushed_authorization_requests`.
    pub require_pushed_authorization_requests: bool,
    /// `[Rs256, Es256]`: the algorithms of a request object (RFC 9101). Always present, also
    /// when `private_key_jwt` is disabled.
    pub request_object_signing_algs: Vec<Algorithm>,
    /// `ApplicationConfig::require_signed_request_object`.
    pub require_signed_request_object: bool,
    /// The Device Authorization Grant (RFC 8628) is on: see
    /// `ApplicationConfig::active_device_authorization`.
    pub device_authorization: bool,
    /// `ApplicationConfig::client_certificates`: access tokens can be bound to a client
    /// certificate (RFC 8705 §3).
    pub tls_client_certificate_bound_access_tokens: bool,
    /// `ApplicationConfig::mtls_base_url` while `client_certificates` is on, else `None`. The one
    /// value that the metadata, the DPoP `htu` check and the assertion `aud` check use.
    pub mtls_base_url: Option<String>,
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
            extension_auth_signing_algs: Vec::new(),
            dpop_signing_algs: vec![Algorithm::Es256, Algorithm::Rs256],
            scopes: config.scopes.iter().map(|s| s.name.clone()).collect(),
            authorization_details_types: authorization_details
                .supported_types()
                .iter()
                .map(|t| t.as_str().to_owned())
                .collect(),
            require_pushed_authorization_requests: config.require_pushed_authorization_requests,
            request_object_signing_algs: vec![Algorithm::Rs256, Algorithm::Es256],
            require_signed_request_object: config.require_signed_request_object,
            device_authorization: config.active_device_authorization().is_some(),
            tls_client_certificate_bound_access_tokens: config.client_certificates,
            mtls_base_url: config.effective_mtls_base_url().map(str::to_owned),
        }
    }

    /// Adds the registered extensions after the built-in values: their names to the grant type
    /// and authentication method lists (the token and revocation lists, and the introspection
    /// list), and their algorithms to `extension_auth_signing_algs`.
    #[must_use]
    pub(crate) fn with_extensions(
        mut self,
        grant_types: Vec<GrantType>,
        auths: &[ExtensionAuth],
    ) -> Self {
        self.grant_types.extend(grant_types);
        for auth in auths {
            for method in auth.advertised() {
                self.token_endpoint_auth_methods.push(method.clone());
                self.revocation_endpoint_auth_methods.push(method.clone());
                self.introspection_endpoint_auth_methods.push(method);
            }
            for alg in auth.inner.signing_alg_values() {
                let builtin = self
                    .token_endpoint_auth_signing_algs
                    .iter()
                    .any(|a| a.as_str() == alg);
                if !builtin && !self.extension_auth_signing_algs.contains(&alg) {
                    self.extension_auth_signing_algs.push(alg);
                }
            }
        }
        self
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

/// `response_mode` values the server advertises. A client's own list uses
/// `komainu_domain::ResponseMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResponseMode {
    Query,
    /// `"query.jwt"` (JARM). Advertised when signing keys are enabled.
    QueryJwt,
    /// `"jwt"` (JARM). Advertised when signing keys are enabled.
    Jwt,
}

impl ResponseMode {
    /// `"query"`, `"query.jwt"` or `"jwt"`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::QueryJwt => "query.jwt",
            Self::Jwt => "jwt",
        }
    }
}
