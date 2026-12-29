//! Use cases and ports of the komainu OAuth 2.0 authorization server.
//!
//! This crate defines the port traits that adapters implement (persistence,
//! clock, randomness, password hashing, resource owner authentication) and the
//! building blocks shared by the use cases: request context, audit events,
//! configuration, dependency wiring, and ID/token generation.

pub mod admin;
pub mod assertion;
pub mod audit;
pub mod authentication;
pub mod authorization;
mod authorization_details;
pub mod capabilities;
pub mod client_attestation;
mod client_certificate;
pub mod client_metadata;
pub mod config;
pub mod context;
pub mod credential_key;
pub mod deps;
pub mod device;
mod dpop;
mod encryption;
mod hmac_token;
pub mod ids;
mod login;
pub mod maintenance;
pub mod port;
pub mod pre_authorization;
pub mod registration;
pub mod signing;
mod support;
pub mod token;
pub mod user_claims;

pub use admin::{
    AdminError, AdminService, ClientView, InitialAccessTokenView, IssueInitialAccessToken,
    IssuedInitialAccessToken, IssuerView, RegisterClient, RegisterIssuer, RegisterResourceServer,
    RegisteredClient, ResourceServerView, SubjectMappingView, UpdateResourceServer,
    UserClaimsOwner, UserView,
};
pub use assertion::{
    ASSERTION_LEEWAY, ASSERTION_MAX_LEN, ASSERTION_MAX_LIFETIME, CLIENT_ASSERTION_TYPE_JWT_BEARER,
    GRANT_TYPE_JWT_BEARER, JWKS_CACHE_TTL, JWKS_MIN_REFETCH_INTERVAL, JwksResolver,
};
pub use audit::{AuditActor, AuditEvent, AuditKind, AuditOutcome};
pub use authentication::BuiltinAuthenticator;
pub use authorization::{
    AuthorizationDetailView, AuthorizationService, AuthorizeError, AuthorizeErrorCode,
    AuthorizeOutcome, AuthorizeParams, ConsentPrompt, ErrorRedirectPrompt, LoggedIn, LoginError,
    LoginFormView, NonRedirectableError, PushedAuthorizationError, PushedAuthorizationResponse,
    PushedAuthorizationService, ScopeView, StartResult,
};
pub use authorization_details::InvalidDetailsReason;
pub use capabilities::{RESERVED_METADATA_MEMBERS, ResponseMode, ResponseType, ServerCapabilities};
pub use client_attestation::{
    ATTEST_JWT_CLIENT_AUTH, ATTEST_JWT_CLIENT_AUTH_DPOP, AttestationChallengeConfig,
    AttestationChallenges, CLIENT_ATTESTATION_CHALLENGE_HEADER, CLIENT_ATTESTATION_HEADER,
    CLIENT_ATTESTATION_POP_HEADER, ChallengeConfigError, ChallengeSecret, InvalidChallengeSecret,
    WalletAttestationAuth, WalletAttestationConfig, WalletAttestationConfigError,
};
pub use client_certificate::ClientCertificate;
pub use config::{
    ApplicationConfig, ApplicationConfigError, ClientMetadataDocumentPolicy,
    DeviceAuthorizationConfig, DpopNonceConfig, DpopNonceSecret, DpopPolicy, DpopPolicyError,
    HostPattern, InvalidNonceSecret, LoginMode, RegistrationMode, RegistrationPolicy,
    ScopeDefinition,
};
pub use context::RequestContext;
pub use credential_key::{
    CreatedCredentialKey, CredentialKeyConfig, CredentialKeyError, CredentialKeyService,
    CredentialKeySummary, CurrentCredentialKey,
};
pub use deps::Dependencies;
pub use device::{
    DeviceAuthorizationRequest, DeviceAuthorizationResponse, DeviceAuthorizationService,
    DeviceNetwork, DevicePrompt, DeviceVerificationError,
};
pub use encryption::EncryptionKeyResolver;
pub use ids::{new_opaque_token, new_uuid_v7};
pub use maintenance::{MaintenanceService, PurgeReport};
pub use port::*;
pub use pre_authorization::{
    PreAuthorizationError, PreAuthorizationService, PreAuthorizedCodeIssued,
    PreAuthorizedCodeRequest, TxCodeSpec,
};
pub use registration::{
    ClientInformation, RegistrationError, RegistrationErrorCode, RegistrationRequest,
    RegistrationService,
};
pub use signing::{
    CachedJwtSigner, RevokeOutcome, RotationReport, SigningConfig, SigningConfigError,
    SigningKeyError, SigningKeyService, SigningKeySummary,
};
pub use token::{
    AccessTokenInfo, ClientAuthEndpoint, ClientAuthRejection, ClientAuthRequest,
    ClientAuthVerified, ClientAuthentication, CredentialNames, ExtensionClientAuth, ExtensionGrant,
    ExtensionGrantRequest, GrantDecision, GrantRejection, IntrospectedToken, Introspection,
    IntrospectionError, IntrospectionRequest, InvalidExtension, InvalidTargetReason,
    PresentedClientCredentials, RevocationError, RevocationRequest, SignedIntrospection,
    TOKEN_INTROSPECTION_JWT_TYP, TokenError, TokenRequest, TokenResponse, TokenService,
    TokenTypeHint, validate_extensions,
};
pub use user_claims::{
    InvalidUserClaims, claim_names_for_scope, find_user_claims, validate_user_claims,
};
