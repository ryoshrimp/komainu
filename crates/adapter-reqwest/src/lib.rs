//! SSRF-safe `jwks_uri` and client ID metadata document fetchers built on reqwest.

mod ip;
mod metadata_document;
mod safe_client;
mod status_list;

use std::time::Duration;

use komainu_application::{BoxFuture, JwksFetchError, JwksFetcher};
use komainu_domain::JwksUri;

pub use metadata_document::{MetadataDocumentFetcherConfig, ReqwestMetadataDocumentFetcher};
pub use safe_client::BuildError;
use safe_client::{Failure, SafeHttpClient};
pub use status_list::{
    ReqwestStatusListFetcher, StatusListAttestationCheck, StatusListFetcherConfig,
};

/// Settings of [`ReqwestJwksFetcher`].
#[derive(Debug, Clone)]
pub struct JwksFetcherConfig {
    /// Limit for the whole exchange, from connecting to reading the body. Defaults to 5 seconds.
    pub timeout: Duration,
    /// Maximum body size in bytes. Defaults to 65536.
    pub max_body_bytes: usize,
    /// Allows non-global addresses and the http scheme. For tests only. Defaults to `false`.
    pub allow_non_global_for_testing: bool,
}

impl Default for JwksFetcherConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(5),
            max_body_bytes: 65536,
            allow_non_global_for_testing: false,
        }
    }
}

/// [`JwksFetcher`] that refuses non-global destinations, redirects, proxies and oversized bodies.
pub struct ReqwestJwksFetcher {
    client: SafeHttpClient,
}

impl ReqwestJwksFetcher {
    pub fn new(config: JwksFetcherConfig) -> Result<Self, BuildError> {
        let client = SafeHttpClient::new(
            config.timeout,
            config.max_body_bytes,
            config.allow_non_global_for_testing,
        )?;
        Ok(Self { client })
    }

    async fn do_fetch(&self, uri: &JwksUri) -> Result<String, JwksFetchError> {
        let response = self.client.get_json(uri.as_str(), |_| Ok(())).await?;
        String::from_utf8(response.body)
            .map_err(|_| JwksFetchError::Transport("invalid utf-8".to_owned()))
    }
}

impl From<Failure> for JwksFetchError {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Forbidden => Self::Forbidden,
            Failure::Timeout => Self::Timeout,
            Failure::Status(s) => Self::Status(s),
            Failure::TooLarge => Self::TooLarge,
            Failure::NotJson => Self::Transport("unexpected content type".to_owned()),
            Failure::Transport(m) => Self::Transport(m),
        }
    }
}

impl JwksFetcher for ReqwestJwksFetcher {
    fn fetch<'a>(&'a self, uri: &'a JwksUri) -> BoxFuture<'a, Result<String, JwksFetchError>> {
        Box::pin(async move {
            let result = self.do_fetch(uri).await;
            if let Err(e) = &result {
                tracing::warn!(uri = uri.as_str(), error = %e, "jwks fetch failed");
            }
            result
        })
    }
}
