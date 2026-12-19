use crate::remote::{DiscoveryError, FetchError, InvalidMetadata};

/// An invalid [`IntrospectionVerifierBuilder`](super::IntrospectionVerifierBuilder) setting.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BuildError {
    /// The client id is empty.
    #[error("client_id must not be empty")]
    EmptyClientId,
    /// The client secret is empty.
    #[error("client_secret must not be empty")]
    EmptyClientSecret,
    /// A URL breaks the URL rules (`https`, or `http` on loopback; no userinfo, query or
    /// fragment). `field` is "issuer", "introspection_endpoint" or (with a `SignedResponse`)
    /// "jwks_uri".
    #[error("invalid {field}: {reason}")]
    InvalidUrl {
        /// Which setting.
        field: &'static str,
        /// Why it was rejected.
        reason: &'static str,
    },
    /// A number or duration is out of range. `name` is the setter's name.
    #[error("invalid setting: {name}")]
    InvalidSetting {
        /// The setter's name, e.g. "leeway".
        name: &'static str,
    },
    /// The issuer of the `SignedResponse` is empty.
    #[cfg(feature = "introspection-jwt")]
    #[error("signed response issuer must not be empty")]
    EmptyIssuer,
    /// The `SignedResponse` allows no algorithm.
    #[cfg(feature = "introspection-jwt")]
    #[error("at least one algorithm must be allowed for signed responses")]
    NoAlgorithms,
    /// The issuer of `IntrospectionEndpoint::Discover` and the one of the `SignedResponse`
    /// differ.
    #[cfg(feature = "introspection-jwt")]
    #[error("the issuer of the endpoint and the one of the signed response must be the same")]
    IssuerMismatch,
    /// The static key set of the `SignedResponse` has no key of an allowed algorithm.
    #[cfg(feature = "introspection-jwt")]
    #[error("the static key set has no key of an allowed algorithm")]
    NoUsableStaticKey,
    /// The HTTP client could not be built.
    #[error("failed to build HTTP client: {0}")]
    HttpClient(String),
}

/// Asking the authorization server failed. It is the source of the `VerifyError` that
/// [`IntrospectionVerifier`](super::IntrospectionVerifier) returns, so the layer answers 500. It
/// never holds a token or the client secret.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum IntrospectionError {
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
    /// The status was not 200 (redirects are not followed). A 401 usually means that the
    /// resource server's credentials are wrong, that it may not introspect, or that
    /// [`ClientAuthMethod`](super::ClientAuthMethod) differs from the method registered for the
    /// client.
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
    /// The introspection response is not usable. `reason` is a fixed string.
    #[error("introspection response from {url} is invalid: {reason}")]
    InvalidResponse {
        /// The requested URL.
        url: String,
        /// Why it was rejected.
        reason: &'static str,
    },
    /// The keys that verify signed responses could not be fetched.
    #[cfg(feature = "introspection-jwt")]
    #[error(transparent)]
    KeyFetch(#[from] crate::keys::KeyFetchError),
    /// There is no valid metadata, and the last fetch started less than
    /// `min_refetch_interval` ago.
    #[error(
        "no valid authorization server metadata from {url}; the last fetch was too recent to try again"
    )]
    Unavailable {
        /// The metadata URL.
        url: String,
    },
}

/// Maps a failed body reading of `url`.
pub(crate) fn from_fetch(url: &str, e: FetchError) -> IntrospectionError {
    let url = url.to_owned();
    match e {
        FetchError::Timeout => IntrospectionError::Timeout { url },
        FetchError::Transport { message } => IntrospectionError::Transport { url, message },
        FetchError::Status { status } => IntrospectionError::Status { url, status },
        FetchError::TooLarge { limit } => IntrospectionError::TooLarge { url, limit },
    }
}

/// Maps a failed discovery of the metadata at `metadata_url`.
pub(crate) fn from_discovery(metadata_url: &str, e: DiscoveryError) -> IntrospectionError {
    let url = metadata_url.to_owned();
    match e {
        DiscoveryError::TooSoon => IntrospectionError::Unavailable { url },
        DiscoveryError::Fetch(e) => from_fetch(metadata_url, e),
        DiscoveryError::Invalid(e) => {
            let reason = match e {
                InvalidMetadata::NotObject => "not a JSON object",
                InvalidMetadata::IssuerMismatch => "issuer does not match",
                InvalidMetadata::MissingMember => "missing introspection_endpoint",
                InvalidMetadata::MemberNotAllowed => "introspection_endpoint is not allowed",
            };
            IntrospectionError::InvalidMetadata { url, reason }
        }
    }
}
