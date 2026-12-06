use super::BoxFuture;

/// Why a Status List Token could not be fetched.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StatusListFetchError {
    /// Not https, a non-global destination, or a redirect (SSRF guard).
    #[error("destination not allowed")]
    Forbidden,
    #[error("timed out")]
    Timeout,
    #[error("unexpected status {0}")]
    Status(u16),
    #[error("response too large")]
    TooLarge,
    #[error("transport error: {0}")]
    Transport(String),
}

/// Fetches a Status List Token over HTTP.
pub trait StatusListFetcher: Send + Sync + 'static {
    /// GETs `uri` with `Accept: application/statuslist+jwt` and returns the body.
    /// Does not parse or validate the body.
    fn fetch<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Result<String, StatusListFetchError>>;
}
