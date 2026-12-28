pub use crate::authorization_details::InvalidDetailsReason;
use crate::port::StoreError;

/// Errors of the token endpoint (RFC 6749 §5.2).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TokenError {
    #[error("invalid_request")]
    InvalidRequest,
    /// `basic_attempted`: the client tried HTTP Basic (the endpoint answers 401 with
    /// `WWW-Authenticate`).
    #[error("invalid_client")]
    InvalidClient { basic_attempted: bool },
    #[error("invalid_grant")]
    InvalidGrant,
    #[error("unauthorized_client")]
    UnauthorizedClient,
    #[error("unsupported_grant_type")]
    UnsupportedGrantType,
    #[error("invalid_scope")]
    InvalidScope,
    /// A `resource` (RFC 8707) was invalid, not allowed, missing or no longer allowed.
    #[error("invalid_target")]
    InvalidTarget(InvalidTargetReason),
    /// `authorization_details` (RFC 9396) was invalid or exceeds what was granted.
    #[error("invalid_authorization_details")]
    InvalidAuthorizationDetails(InvalidDetailsReason),
    /// The client's metadata document could not be fetched now (503); retry later.
    #[error("temporarily_unavailable")]
    TemporarilyUnavailable,
    /// The user has not decided on the device code yet (RFC 8628 §3.5).
    #[error("authorization_pending")]
    AuthorizationPending,
    /// The device polled too fast; its interval grew by 5 seconds (RFC 8628 §3.5).
    #[error("slow_down")]
    SlowDown,
    /// The user denied the device's request (RFC 8628 §3.5).
    #[error("access_denied")]
    AccessDenied,
    /// The device code has expired (RFC 8628 §3.5).
    #[error("expired_token")]
    ExpiredToken,
    /// The DPoP proof (RFC 9449) is invalid or was used before, or the client must send one and
    /// did not.
    #[error("invalid_dpop_proof")]
    InvalidDpopProof,
    /// The server wants its `DPoP-Nonce` in the proof (RFC 9449 §8). The HTTP layer adds the
    /// header; see `TokenService::dpop_nonce`.
    #[error("use_dpop_nonce")]
    UseDpopNonce,
    /// The client must put the challenge into its next proof (400). The HTTP layer sends it in
    /// the `OAuth-Client-Attestation-Challenge` header.
    #[error("use_attestation_challenge")]
    UseAttestationChallenge { challenge: String },
    /// The client must get a fresh attestation (400).
    #[error("use_fresh_attestation")]
    UseFreshAttestation,
    #[error("store error: {0}")]
    Server(StoreError),
}

/// Why a token request got `invalid_target`. The HTTP layer maps each to a fixed
/// `error_description`; none of them shows the client's allow list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidTargetReason {
    /// A `resource` is not a valid resource URI (an empty value included).
    InvalidUri,
    /// A `resource` is not one the grant covers.
    NotAllowedForGrant,
    /// `resource` was omitted but the grant covers more than one.
    Required,
    /// The audience has a value that is no longer in the client's allow list.
    NoLongerAllowed,
    /// The client gets JWT access tokens, which need an audience, and there is none.
    JwtRequiresResource,
    /// The audience includes a resource server that wants encrypted tokens, and has more than one value.
    EncryptionRequiresSingleAudience,
}

impl TokenError {
    /// RFC 6749 §5.2 error code. `Server` maps to `server_error`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidClient { .. } => "invalid_client",
            Self::InvalidGrant => "invalid_grant",
            Self::UnauthorizedClient => "unauthorized_client",
            Self::UnsupportedGrantType => "unsupported_grant_type",
            Self::InvalidScope => "invalid_scope",
            Self::InvalidTarget(_) => "invalid_target",
            Self::InvalidAuthorizationDetails(_) => "invalid_authorization_details",
            Self::TemporarilyUnavailable => "temporarily_unavailable",
            Self::AuthorizationPending => "authorization_pending",
            Self::SlowDown => "slow_down",
            Self::AccessDenied => "access_denied",
            Self::ExpiredToken => "expired_token",
            Self::InvalidDpopProof => "invalid_dpop_proof",
            Self::UseDpopNonce => "use_dpop_nonce",
            Self::UseAttestationChallenge { .. } => "use_attestation_challenge",
            Self::UseFreshAttestation => "use_fresh_attestation",
            Self::Server(_) => "server_error",
        }
    }
}

impl From<StoreError> for TokenError {
    fn from(error: StoreError) -> Self {
        Self::Server(error)
    }
}

/// Errors of the revocation endpoint (RFC 7009 §2.2.1, RFC 6749 §5.2).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RevocationError {
    #[error("invalid_request")]
    InvalidRequest,
    /// Same meaning as [`TokenError::InvalidClient`].
    #[error("invalid_client")]
    InvalidClient { basic_attempted: bool },
    /// The token was issued to another client.
    #[error("invalid_grant")]
    InvalidGrant,
    /// Same meaning as [`TokenError::TemporarilyUnavailable`].
    #[error("temporarily_unavailable")]
    TemporarilyUnavailable,
    /// Same meaning as [`TokenError::UseAttestationChallenge`]: the client must put the
    /// challenge into its next proof (400). The HTTP layer sends it in the
    /// `OAuth-Client-Attestation-Challenge` header.
    #[error("use_attestation_challenge")]
    UseAttestationChallenge { challenge: String },
    /// Same meaning as [`TokenError::UseFreshAttestation`].
    #[error("use_fresh_attestation")]
    UseFreshAttestation,
    /// The store failed; the cause is logged by the HTTP layer, not shown to the client.
    #[error("store error: {0}")]
    Server(StoreError),
}

impl RevocationError {
    /// "invalid_request", "invalid_client", "invalid_grant", "temporarily_unavailable" or
    /// "server_error".
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidClient { .. } => "invalid_client",
            Self::InvalidGrant => "invalid_grant",
            Self::TemporarilyUnavailable => "temporarily_unavailable",
            Self::UseAttestationChallenge { .. } => "use_attestation_challenge",
            Self::UseFreshAttestation => "use_fresh_attestation",
            Self::Server(_) => "server_error",
        }
    }
}

impl From<StoreError> for RevocationError {
    fn from(error: StoreError) -> Self {
        Self::Server(error)
    }
}

/// Errors of the introspection endpoint (RFC 7662 §2.3, RFC 6749 §5.2).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum IntrospectionError {
    #[error("invalid_request")]
    InvalidRequest,
    /// Authentication failed, or the client may not introspect. Same meaning of
    /// `basic_attempted` as [`TokenError::InvalidClient`].
    #[error("invalid_client")]
    InvalidClient { basic_attempted: bool },
    /// Same meaning as [`TokenError::TemporarilyUnavailable`].
    #[error("temporarily_unavailable")]
    TemporarilyUnavailable,
    /// Same meaning as [`TokenError::UseAttestationChallenge`]: the client must put the
    /// challenge into its next proof (400). The HTTP layer sends it in the
    /// `OAuth-Client-Attestation-Challenge` header.
    #[error("use_attestation_challenge")]
    UseAttestationChallenge { challenge: String },
    /// Same meaning as [`TokenError::UseFreshAttestation`].
    #[error("use_fresh_attestation")]
    UseFreshAttestation,
    #[error("store error: {0}")]
    Server(StoreError),
}

impl IntrospectionError {
    /// "invalid_request", "invalid_client", "temporarily_unavailable" or "server_error".
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidClient { .. } => "invalid_client",
            Self::TemporarilyUnavailable => "temporarily_unavailable",
            Self::UseAttestationChallenge { .. } => "use_attestation_challenge",
            Self::UseFreshAttestation => "use_fresh_attestation",
            Self::Server(_) => "server_error",
        }
    }
}

impl From<StoreError> for IntrospectionError {
    fn from(error: StoreError) -> Self {
        Self::Server(error)
    }
}
