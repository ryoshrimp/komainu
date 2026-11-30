/// An invalid [`JwtVerifierBuilder`](crate::JwtVerifierBuilder) setting.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BuildError {
    /// The issuer is empty.
    #[error("issuer must not be empty")]
    EmptyIssuer,
    /// The resource is empty.
    #[error("resource must not be empty")]
    EmptyResource,
    /// No algorithm was given.
    #[error("at least one algorithm must be allowed")]
    NoAlgorithms,
    /// The static key set has no key of an allowed algorithm.
    #[error("the static key set has no key of an allowed algorithm")]
    NoUsableStaticKey,
    /// A URL breaks the rules. `field` is "issuer" or "jwks_uri".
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
    /// The HTTP client could not be built.
    #[error("failed to build HTTP client: {0}")]
    HttpClient(String),
}

/// Fetching the keys failed. It is the source of the `VerifyError` that
/// [`JwtVerifier`](crate::JwtVerifier) returns, so the layer answers 500. It never holds a token.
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
