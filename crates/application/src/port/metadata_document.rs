use std::time::Duration;

use komainu_domain::ClientId;

use super::BoxFuture;

/// A fetched client ID metadata document.
#[derive(Debug, Clone)]
pub struct FetchedMetadataDocument {
    pub body: String,
    /// `max-age` of `Cache-Control`; `Some(ZERO)` for `no-store` / `no-cache`; `None` when absent.
    pub max_age: Option<Duration>,
}

/// Why a client ID metadata document could not be fetched.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MetadataDocumentFetchError {
    /// Not https, IP literal, non-global address, or redirect (SSRF guard).
    #[error("forbidden")]
    Forbidden,
    #[error("timeout")]
    Timeout,
    #[error("status {0}")]
    Status(u16),
    #[error("too large")]
    TooLarge,
    /// `Content-Type` is not `application/json` (parameters allowed).
    #[error("not json")]
    NotJson,
    #[error("transport: {0}")]
    Transport(String),
}

/// Fetches a client ID metadata document
/// (draft-ietf-oauth-client-id-metadata-document-03).
///
/// The URL is the URL-form `client_id` itself.
pub trait MetadataDocumentFetcher: Send + Sync {
    /// GET `url` with `Accept: application/json`; only a 200 response is a success.
    /// Does not parse or validate the body.
    fn fetch<'a>(
        &'a self,
        url: &'a ClientId,
    ) -> BoxFuture<'a, Result<FetchedMetadataDocument, MetadataDocumentFetchError>>;
}
