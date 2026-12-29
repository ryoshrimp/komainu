use crate::port::StoreError;

/// Errors of the authorization endpoint use cases.
#[derive(Debug, thiserror::Error)]
pub enum AuthorizeError {
    /// Must not redirect to the client. Show an error page.
    #[error("non-redirectable authorization error: {0}")]
    NonRedirectable(NonRedirectableError),
    /// Redirect the user agent to `location`, which carries error/error_description/state/iss,
    /// or a single `response` JWT (JARM).
    #[error("authorization error redirected to the client: {}", .error.as_str())]
    Redirect {
        location: String,
        error: AuthorizeErrorCode,
    },
    /// The request cannot be authorized, the client's redirect URI is self-asserted and nobody
    /// is signed in. Show an error page (403); never redirected.
    #[error("sign-in could not be completed")]
    LoginRejected,
    /// The client's metadata document could not be fetched now. Show an error page (503);
    /// never redirected.
    #[error("client metadata document temporarily unavailable")]
    ClientMetadataUnavailable,
    /// The signed authorization response (JARM) could not be produced: signing is off, the
    /// client's algorithm is not enabled, there is no active key, or signing failed. Show an
    /// error page (500); never redirected. Holds the cause for the log.
    #[error("authorization response could not be signed: {0}")]
    ResponseSigning(String),
    /// Store failure at any stage. Never redirected.
    #[error("store error: {0}")]
    Store(StoreError),
}

impl From<StoreError> for AuthorizeError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

/// Errors that must not be reported to the client's redirect URI (RFC 6749 §4.1.2.1).
#[derive(Debug, thiserror::Error)]
pub enum NonRedirectableError {
    #[error("duplicate client_id or redirect_uri")]
    DuplicateParameter,
    #[error("client_id is missing")]
    MissingClientId,
    #[error("unknown client")]
    UnknownClient,
    /// The client's metadata document was rejected (draft-ietf-oauth-client-id-metadata-document-03).
    #[error("client metadata document is invalid")]
    InvalidClientMetadataDocument,
    #[error("redirect_uri is malformed")]
    InvalidRedirectUri,
    #[error("redirect_uri does not match a registered value")]
    RedirectUriMismatch,
    #[error("redirect_uri is missing")]
    MissingRedirectUri,
    /// The redirect URI has a private-use scheme and
    /// `ApplicationConfig::allow_private_use_redirect_schemes` is false.
    #[error("redirect_uri scheme is not allowed")]
    RedirectUriSchemeNotAllowed,
    /// Request id unknown, expired, or already approved/denied.
    #[error("authorization request not found")]
    RequestNotFound,
    #[error("CSRF token mismatch")]
    CsrfMismatch,
    /// `decide` was called without a valid session.
    #[error("login required")]
    LoginRequired,
    /// `request_uri` is malformed, unknown, expired, already used, or was pushed by another
    /// client (RFC 9126 §4). Also returned when an authorization request made from the same
    /// `request_uri` was completed first.
    #[error("request_uri is invalid")]
    InvalidRequestUri,
}

/// Error codes of RFC 6749 §4.1.2.1 used by this server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizeErrorCode {
    InvalidRequest,
    UnauthorizedClient,
    AccessDenied,
    UnsupportedResponseType,
    InvalidScope,
    InvalidTarget,
    /// RFC 9396 section 5.
    InvalidAuthorizationDetails,
    /// RFC 9101 §7: the request object is invalid (only from `/par`).
    InvalidRequestObject,
    /// RFC 9101 §7: `request` at the authorization endpoint.
    RequestNotSupported,
    /// A port failed (RFC 6749 section 4.1.2.1).
    ServerError,
    /// OpenID Connect Core 1.0 §3.1.2.6: the user must sign in, and no screen may be shown.
    LoginRequired,
    /// OpenID Connect Core 1.0 §3.1.2.6: the user must consent, and no screen may be shown.
    ConsentRequired,
    /// RFC 9470 section 5: `acr_values` cannot be met.
    UnmetAuthenticationRequirements,
}

impl AuthorizeErrorCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::UnauthorizedClient => "unauthorized_client",
            Self::AccessDenied => "access_denied",
            Self::UnsupportedResponseType => "unsupported_response_type",
            Self::InvalidScope => "invalid_scope",
            Self::InvalidTarget => "invalid_target",
            Self::InvalidAuthorizationDetails => "invalid_authorization_details",
            Self::InvalidRequestObject => "invalid_request_object",
            Self::RequestNotSupported => "request_not_supported",
            Self::ServerError => "server_error",
            Self::LoginRequired => "login_required",
            Self::ConsentRequired => "consent_required",
            Self::UnmetAuthenticationRequirements => "unmet_authentication_requirements",
        }
    }

    /// The fixed `error_description` of the codes that end a request without asking the user.
    pub(crate) fn description(&self) -> &'static str {
        match self {
            Self::LoginRequired => "the user must sign in again",
            Self::ConsentRequired => "the user must consent",
            Self::UnmetAuthenticationRequirements => {
                "the requested authentication requirements cannot be met"
            }
            // These do not end a request this way: they come with their own description.
            Self::InvalidRequest
            | Self::UnauthorizedClient
            | Self::AccessDenied
            | Self::UnsupportedResponseType
            | Self::InvalidScope
            | Self::InvalidTarget
            | Self::InvalidAuthorizationDetails
            | Self::InvalidRequestObject
            | Self::RequestNotSupported
            | Self::ServerError => self.as_str(),
        }
    }
}

/// Errors of `login`.
#[derive(Debug, thiserror::Error)]
pub enum LoginError {
    /// Wrong credentials or a disabled user (indistinguishable on purpose).
    #[error("invalid credentials")]
    InvalidCredentials,
    /// `ResourceOwnerAuthenticator::is_active` is false for the user. `login` reports
    /// this as `InvalidCredentials`.
    #[error("user is not active")]
    Inactive,
    /// A value reported about the authentication is invalid. Holds a fixed message.
    #[error("invalid authentication: {0}")]
    InvalidAuthentication(&'static str),
    /// Request unknown/expired/handled, or CSRF mismatch.
    #[error(transparent)]
    Authorize(AuthorizeError),
    #[error("store error: {0}")]
    Store(StoreError),
}

impl From<StoreError> for LoginError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<AuthorizeError> for LoginError {
    fn from(error: AuthorizeError) -> Self {
        Self::Authorize(error)
    }
}
