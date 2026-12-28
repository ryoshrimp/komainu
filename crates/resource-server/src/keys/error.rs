use crate::remote::{FetchError, InvalidMetadata};

/// Fetching the keys of the authorization server failed. It is the source of the `VerifyError`
/// that the verifier returns, so the layer answers 500. It never holds a token.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum KeyFetchError {
    /// The exchange took longer than `http_timeout`.
    #[error("request to {url} timed out")]
    Timeout {
        /// The requested URL.
        url: String,
    },
    /// Connecting, sending or reading failed.
    #[error("request to {url} failed: {message}")]
    Transport {
        /// The requested URL.
        url: String,
        /// The cause, from reqwest.
        message: String,
    },
    /// The status was not 200 (redirects are not followed).
    #[error("{url} answered with status {status}")]
    Status {
        /// The requested URL.
        url: String,
        /// The status code.
        status: u16,
    },
    /// The body is larger than `max_body_bytes`.
    #[error("response from {url} is larger than {limit} bytes")]
    TooLarge {
        /// The requested URL.
        url: String,
        /// `max_body_bytes`.
        limit: usize,
    },
    /// The metadata is not usable. `reason` is a fixed string.
    #[error("authorization server metadata at {url} is invalid: {reason}")]
    InvalidMetadata {
        /// The requested URL.
        url: String,
        /// Why it was rejected.
        reason: &'static str,
    },
    /// The body is not a JWKS (RFC 7517 §5), or has no key of an allowed algorithm.
    #[error("JWKS at {url} is invalid")]
    InvalidJwks {
        /// The requested URL.
        url: String,
    },
    /// There are no valid keys, and the last fetch started less than `min_refetch_interval`
    /// ago.
    #[error("no valid keys; the last fetch was too recent to try again")]
    Unavailable,
}

/// Maps a failed body reading of `url`.
pub(crate) fn from_fetch(url: &str, e: FetchError) -> KeyFetchError {
    let url = url.to_owned();
    match e {
        FetchError::Timeout => KeyFetchError::Timeout { url },
        FetchError::Transport { message } => KeyFetchError::Transport { url, message },
        FetchError::Status { status } => KeyFetchError::Status { url, status },
        FetchError::TooLarge { limit } => KeyFetchError::TooLarge { url, limit },
    }
}

/// Maps a failed discovery of the metadata at `url`. `TooSoon` is not an error of its own here,
/// so it is the caller's to handle.
pub(crate) fn from_invalid_metadata(url: &str, e: InvalidMetadata) -> KeyFetchError {
    let reason = match e {
        InvalidMetadata::NotObject => "not a JSON object",
        InvalidMetadata::IssuerMismatch => "issuer does not match",
        InvalidMetadata::MissingMember => "missing jwks_uri",
        InvalidMetadata::MemberNotAllowed => "jwks_uri is not allowed",
    };
    KeyFetchError::InvalidMetadata {
        url: url.to_owned(),
        reason,
    }
}
