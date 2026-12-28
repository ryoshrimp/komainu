use std::collections::BTreeMap;
use std::net::IpAddr;

use komainu_domain::{ClientId, Subject};
use time::OffsetDateTime;

/// A record of a security-relevant action (F-12).
#[derive(Debug, Clone)]
pub struct AuditEvent {
    /// UUIDv7.
    pub id: uuid::Uuid,
    pub occurred_at: OffsetDateTime,
    pub kind: AuditKind,
    pub outcome: AuditOutcome,
    pub actor: AuditActor,
    pub request_id: String,
    pub client_ip: Option<IpAddr>,
    pub client_id: Option<ClientId>,
    pub subject: Option<Subject>,
    /// Extra fields. Keys are snake_case ASCII; values must never contain secrets (N-3).
    pub details: BTreeMap<&'static str, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditOutcome {
    Success,
    Failure,
}

impl AuditOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditActor {
    Client,
    User,
    Admin,
    System,
}

impl AuditActor {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::User => "user",
            Self::Admin => "admin",
            Self::System => "system",
        }
    }
}

/// What happened. `as_str` gives the stable name stored in the audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditKind {
    ClientRegistered,
    ClientUpdated,
    ClientSecretRotated,
    ClientDisabled,
    ClientEnabled,
    ClientDeleted,
    /// A metadata document client's grants were revoked because its document became invalid,
    /// or its authentication method changed family.
    ClientMetadataInvalidated,
    /// An initial access token was issued.
    InitialAccessTokenIssued,
    /// An initial access token was revoked.
    InitialAccessTokenRevoked,
    /// A dynamic client registration was rejected (initial access token or software statement).
    RegistrationRejected,
    UserCreated,
    UserPasswordChanged,
    UserDisabled,
    UserEnabled,
    /// The stored claims of a resource owner were set.
    UserClaimsUpdated,
    /// The stored claims of a resource owner were deleted.
    UserClaimsDeleted,
    LoginSucceeded,
    LoginFailed,
    Logout,
    ConsentGranted,
    AuthorizationApproved,
    AuthorizationDenied,
    AuthorizationCodeIssued,
    AuthorizationCodeReplayDetected,
    /// An authorization request reused the `code_challenge` of an issued code.
    AuthorizationPkceChallengeReused,
    /// `CredentialDatasets::accept_issuer_state` failed. `error` has the reason.
    AuthorizationIssuerStateCheckFailed,
    /// An authorization request was pushed to `/par` (RFC 9126).
    AuthorizationRequestPushed,
    /// A pre-authorized code was issued.
    PreAuthorizedCodeIssued,
    /// A redeemed pre-authorized code was presented again.
    PreAuthorizedCodeReplayed,
    /// A wrong `tx_code` was presented. `failures` and `locked` are in the details.
    PreAuthorizedCodeTxCodeFailed,
    /// A device authorization was issued (RFC 8628).
    DeviceAuthorizationIssued,
    /// A user allowed a device.
    DeviceAuthorizationApproved,
    /// A user denied a device.
    DeviceAuthorizationDenied,
    /// A redeemed `device_code` was presented again.
    DeviceAuthorizationReplayed,
    /// A wrong `user_code` was entered. `failures` and `locked` are in the details.
    UserCodeFailed,
    RefreshTokenReplayDetected,
    GrantRevoked,
    TokenIssued,
    ClientAuthenticationFailed,
    TokenRevocationClientMismatch,
    /// A client that may not introspect tokens called the introspection endpoint.
    TokenIntrospectionNotAllowed,
    IssuerRegistered,
    IssuerUpdated,
    IssuerDisabled,
    IssuerEnabled,
    SubjectMapped,
    SubjectUnmapped,
    AssertionRejected,
    /// An extension grant refused a token request.
    TokenRejected,
    /// A signing key was created.
    SigningKeyCreated,
    /// A pending signing key became active early.
    SigningKeyActivated,
    /// A signing key was retired.
    SigningKeyRetired,
    /// An expired signing key was deleted.
    SigningKeyDeleted,
    /// A signing key was revoked (deleted on request).
    SigningKeyRevoked,
    /// An issuer (credential) signing key was created.
    CredentialKeyCreated,
    /// A certificate was attached to an issuer signing key.
    CredentialKeyCertificateAttached,
    /// An issuer signing key was revoked (deleted on request).
    CredentialKeyRevoked,
    /// A resource server was registered.
    ResourceServerRegistered,
    /// A resource server's keys or encryption settings were changed.
    ResourceServerUpdated,
    /// A resource server was removed.
    ResourceServerRemoved,
    /// An access token could not be encrypted for its resource server.
    TokenEncryptionFailed,
}

impl AuditKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ClientRegistered => "client.registered",
            Self::ClientUpdated => "client.updated",
            Self::ClientSecretRotated => "client.secret_rotated",
            Self::ClientDisabled => "client.disabled",
            Self::ClientEnabled => "client.enabled",
            Self::ClientDeleted => "client.deleted",
            Self::ClientMetadataInvalidated => "client.metadata_invalidated",
            Self::InitialAccessTokenIssued => "initial_access_token.issued",
            Self::InitialAccessTokenRevoked => "initial_access_token.revoked",
            Self::RegistrationRejected => "client_registration.rejected",
            Self::UserCreated => "user.created",
            Self::UserPasswordChanged => "user.password_changed",
            Self::UserDisabled => "user.disabled",
            Self::UserEnabled => "user.enabled",
            Self::UserClaimsUpdated => "user.claims_updated",
            Self::UserClaimsDeleted => "user.claims_deleted",
            Self::LoginSucceeded => "login.succeeded",
            Self::LoginFailed => "login.failed",
            Self::Logout => "logout",
            Self::ConsentGranted => "consent.granted",
            Self::AuthorizationApproved => "authorization.approved",
            Self::AuthorizationDenied => "authorization.denied",
            Self::AuthorizationCodeIssued => "authorization_code.issued",
            Self::AuthorizationCodeReplayDetected => "authorization_code.replay_detected",
            Self::AuthorizationPkceChallengeReused => "authorization.pkce_challenge_reused",
            Self::AuthorizationIssuerStateCheckFailed => "authorization.issuer_state_check_failed",
            Self::AuthorizationRequestPushed => "authorization_request.pushed",
            Self::PreAuthorizedCodeIssued => "pre_authorized_code.issued",
            Self::PreAuthorizedCodeReplayed => "pre_authorized_code.replayed",
            Self::PreAuthorizedCodeTxCodeFailed => "pre_authorized_code.tx_code_failed",
            Self::DeviceAuthorizationIssued => "device_authorization.issued",
            Self::DeviceAuthorizationApproved => "device_authorization.approved",
            Self::DeviceAuthorizationDenied => "device_authorization.denied",
            Self::DeviceAuthorizationReplayed => "device_authorization.replayed",
            Self::UserCodeFailed => "device_authorization.user_code_failed",
            Self::RefreshTokenReplayDetected => "refresh_token.replay_detected",
            Self::GrantRevoked => "grant.revoked",
            Self::TokenIssued => "token.issued",
            Self::ClientAuthenticationFailed => "client_authentication.failed",
            Self::TokenRevocationClientMismatch => "token_revocation.client_mismatch",
            Self::TokenIntrospectionNotAllowed => "token_introspection.not_allowed",
            Self::IssuerRegistered => "issuer.registered",
            Self::IssuerUpdated => "issuer.updated",
            Self::IssuerDisabled => "issuer.disabled",
            Self::IssuerEnabled => "issuer.enabled",
            Self::SubjectMapped => "issuer.subject_mapped",
            Self::SubjectUnmapped => "issuer.subject_unmapped",
            Self::AssertionRejected => "assertion.rejected",
            Self::TokenRejected => "token.rejected",
            Self::SigningKeyCreated => "signing_key.created",
            Self::SigningKeyActivated => "signing_key.activated",
            Self::SigningKeyRetired => "signing_key.retired",
            Self::SigningKeyDeleted => "signing_key.deleted",
            Self::SigningKeyRevoked => "signing_key.revoked",
            Self::CredentialKeyCreated => "credential_key.created",
            Self::CredentialKeyCertificateAttached => "credential_key.certificate_attached",
            Self::CredentialKeyRevoked => "credential_key.revoked",
            Self::ResourceServerRegistered => "resource_server.registered",
            Self::ResourceServerUpdated => "resource_server.updated",
            Self::ResourceServerRemoved => "resource_server.removed",
            Self::TokenEncryptionFailed => "token.encryption_failed",
        }
    }
}
