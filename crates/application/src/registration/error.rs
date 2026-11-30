use crate::port::StoreError;

/// The `error` value of a registration error response (RFC 7591 §3.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationErrorCode {
    InvalidRedirectUri,
    InvalidClientMetadata,
    InvalidSoftwareStatement,
    UnapprovedSoftwareStatement,
}

impl RegistrationErrorCode {
    /// The value sent in the `error` member.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::InvalidRedirectUri => "invalid_redirect_uri",
            Self::InvalidClientMetadata => "invalid_client_metadata",
            Self::InvalidSoftwareStatement => "invalid_software_statement",
            Self::UnapprovedSoftwareStatement => "unapproved_software_statement",
        }
    }
}

/// Failure of a [`RegistrationService`](super::RegistrationService) operation.
#[derive(Debug, thiserror::Error)]
pub enum RegistrationError {
    /// 404: registration is disabled.
    #[error("registration is disabled")]
    Disabled,
    /// 401 `invalid_token`: a missing or invalid initial access token or registration access
    /// token, a client mismatch, or a client that is not dynamic or not active.
    #[error("invalid token")]
    InvalidToken,
    /// 400 with the RFC 7591 §3.2.2 body.
    #[error("{code:?}: {description}")]
    Invalid {
        code: RegistrationErrorCode,
        description: String,
    },
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl RegistrationError {
    pub(super) fn metadata(description: impl Into<String>) -> Self {
        Self::Invalid {
            code: RegistrationErrorCode::InvalidClientMetadata,
            description: description.into(),
        }
    }

    pub(super) fn redirect_uri(description: impl Into<String>) -> Self {
        Self::Invalid {
            code: RegistrationErrorCode::InvalidRedirectUri,
            description: description.into(),
        }
    }
}
