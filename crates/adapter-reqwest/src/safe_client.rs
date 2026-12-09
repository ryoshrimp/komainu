//! The SSRF-hardened HTTP client shared by the fetchers.

use std::error::Error as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::HeaderMap;
use reqwest::redirect::Policy;

use crate::ip::is_global;

/// Failure to build the HTTP client.
#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error("failed to build HTTP client: {0}")]
    Client(String),
}

/// Every resolved address was non-global.
#[derive(Debug, thiserror::Error)]
#[error("destination resolves only to non-global addresses")]
struct ForbiddenAddress;

struct GlobalOnlyResolver {
    allow_non_global: bool,
}

impl Resolve for GlobalOnlyResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let allow_non_global = self.allow_non_global;
        Box::pin(async move {
            let found = tokio::net::lookup_host((name.as_str(), 0)).await?;
            let addrs: Vec<SocketAddr> = found
                .filter(|a| allow_non_global || is_global(a.ip()))
                .collect();
            if addrs.is_empty() {
                return Err(Box::new(ForbiddenAddress) as Box<dyn std::error::Error + Send + Sync>);
            }
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

/// Transport-level failure, mapped by each fetcher to its own error type.
#[derive(Debug)]
pub(crate) enum Failure {
    Forbidden,
    Timeout,
    Status(u16),
    TooLarge,
    NotJson,
    Transport(String),
}

/// Body and headers of a 200 response.
pub(crate) struct Response {
    pub(crate) headers: HeaderMap,
    pub(crate) body: Vec<u8>,
}

/// Refuses non-global destinations, redirects, proxies and oversized bodies.
pub(crate) struct SafeHttpClient {
    client: reqwest::Client,
    max_body_bytes: usize,
    allow_non_global: bool,
}

impl SafeHttpClient {
    pub(crate) fn new(
        timeout: Duration,
        max_body_bytes: usize,
        allow_non_global: bool,
    ) -> Result<Self, BuildError> {
        let client = reqwest::Client::builder()
            .redirect(Policy::none())
            .no_proxy()
            .timeout(timeout)
            .user_agent(concat!("komainu/", env!("CARGO_PKG_VERSION")))
            .https_only(!allow_non_global)
            .dns_resolver(Arc::new(GlobalOnlyResolver { allow_non_global }))
            .build()
            .map_err(|e| BuildError::Client(e.to_string()))?;
        Ok(Self {
            client,
            max_body_bytes,
            allow_non_global,
        })
    }

    /// GETs `url` with `Accept: application/json`. Only a 200 response succeeds.
    /// `check_headers` runs before the body is read.
    pub(crate) async fn get_json(
        &self,
        url: &str,
        check_headers: impl FnOnce(&HeaderMap) -> Result<(), Failure>,
    ) -> Result<Response, Failure> {
        self.get(url, "application/json", check_headers).await
    }

    /// GETs `url` with the given `Accept`. Only a 200 response succeeds.
    /// `check_headers` runs before the body is read.
    pub(crate) async fn get(
        &self,
        url: &str,
        accept: &str,
        check_headers: impl FnOnce(&HeaderMap) -> Result<(), Failure>,
    ) -> Result<Response, Failure> {
        let url = reqwest::Url::parse(url).map_err(|e| Failure::Transport(e.to_string()))?;
        if !self.allow_non_global {
            if url.scheme() != "https" {
                return Err(Failure::Forbidden);
            }
            // IP literals bypass the DNS resolver, so check them here.
            let literal = url
                .host_str()
                .map(|h| h.trim_start_matches('[').trim_end_matches(']'))
                .and_then(|h| h.parse::<IpAddr>().ok());
            if literal.is_some_and(|ip| !is_global(ip)) {
                return Err(Failure::Forbidden);
            }
        }

        let mut response = self
            .client
            .get(url)
            .header(reqwest::header::ACCEPT, accept)
            .send()
            .await
            .map_err(map_error)?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(Failure::Status(response.status().as_u16()));
        }
        check_headers(response.headers())?;
        let max = self.max_body_bytes;
        if response.content_length().is_some_and(|n| n > max as u64) {
            return Err(Failure::TooLarge);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(map_error)? {
            if body.len() + chunk.len() > max {
                return Err(Failure::TooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Response {
            headers: response.headers().clone(),
            body,
        })
    }
}

fn map_error(e: reqwest::Error) -> Failure {
    if e.is_timeout() {
        return Failure::Timeout;
    }
    let mut source = e.source();
    while let Some(s) = source {
        if s.is::<ForbiddenAddress>() {
            return Failure::Forbidden;
        }
        source = s.source();
    }
    Failure::Transport(e.to_string())
}
