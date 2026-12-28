use komainu_domain::{ClientId, DomainError, GrantType, SigningAlgorithm, TokenEndpointAuthMethod};

use crate::port::{PasswordHashError, StoreError};
use crate::user_claims::InvalidUserClaims;

/// Failure of an [`AdminService`](super::AdminService) operation.
#[derive(Debug, thiserror::Error)]
pub enum AdminError {
    /// Domain validation or client invariant violation.
    #[error("invalid input: {0}")]
    Invalid(DomainError),
    /// Claims that cannot be stored.
    #[error("invalid user claims: {0}")]
    InvalidUserClaims(InvalidUserClaims),
    /// `allowed_scopes` contains a scope not defined in `ApplicationConfig::scopes`.
    #[error("scope is not defined in the configuration: {0}")]
    UnknownScope(String),
    /// `authorization_details_types` contains a type the server does not support.
    #[error("authorization_details type is not supported: {0}")]
    UnsupportedAuthorizationDetailsType(String),
    /// `client_type=public` while `allow_public_clients=false`.
    #[error("public clients are disabled")]
    PublicClientsDisabled,
    /// The client's `auth_method` is in `ApplicationConfig::disabled_auth_methods`, or the
    /// configuration cannot use it (a mutual TLS method).
    #[error("client authentication method is disabled: {}", .0.as_str())]
    AuthMethodDisabled(TokenEndpointAuthMethod),
    /// The client's `grant_types` has one in `ApplicationConfig::disabled_grant_types`.
    #[error("grant type is disabled: {}", .0.as_str())]
    GrantTypeDisabled(GrantType),
    /// `tls_client_certificate_bound_access_tokens` is `true` while
    /// `ApplicationConfig::client_certificates` is off.
    #[error(
        "tls_client_certificate_bound_access_tokens needs client certificates, which are disabled"
    )]
    ClientCertificatesDisabled,
    /// `jwks` is not a usable JWK Set (parse failure, private key, or not 1 to 10 keys).
    #[error("invalid jwks: {0}")]
    InvalidJwks(String),
    /// `allowed_clients` of an issuer names a client that does not exist.
    #[error("unknown client: {}", .0.as_inner())]
    UnknownClient(ClientId),
    /// A jwt-format client names an algorithm that `ApplicationConfig::signing` does not enable
    /// (or signing is not configured).
    #[error("access token signing algorithm is not enabled: {}", .0.as_str())]
    AccessTokenAlgorithmNotEnabled(SigningAlgorithm),
    /// An introspection client (`introspection_allowed`) names an
    /// `introspection_signed_response_alg` that `Dependencies::signing_keys` does not enable.
    /// Not raised when signing is not configured.
    #[error("introspection response signing algorithm is not enabled: {}", .0.as_str())]
    IntrospectionAlgorithmNotEnabled(SigningAlgorithm),
    /// A client whose `response_modes` names `jwt` or `query.jwt` has an
    /// `authorization_signed_response_alg` that `ApplicationConfig::signing` does not enable
    /// (or signing is not configured).
    #[error("authorization response signing algorithm is not enabled: {}", .0.as_str())]
    AuthorizationResponseAlgorithmNotEnabled(SigningAlgorithm),
    #[error("not found")]
    NotFound,
    /// The client is logically deleted and cannot be changed.
    #[error("client is deleted")]
    ClientDeleted,
    /// Duplicate username, or an initial access token that is already revoked.
    #[error("already exists")]
    Conflict,
    #[error("password hashing failed: {0}")]
    PasswordHash(PasswordHashError),
    #[error("store error: {0}")]
    Store(StoreError),
}

impl From<StoreError> for AdminError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Conflict => Self::Conflict,
            other => Self::Store(other),
        }
    }
}

impl From<DomainError> for AdminError {
    fn from(error: DomainError) -> Self {
        Self::Invalid(error)
    }
}
