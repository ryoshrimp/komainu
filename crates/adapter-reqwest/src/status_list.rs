//! SSRF-safe Status List Token fetcher.

use std::time::Duration;

use komainu_application::{BoxFuture, StatusListFetchError, StatusListFetcher};

use crate::safe_client::{BuildError, Failure, SafeHttpClient};

/// Largest `max_body_bytes` accepted by [`ReqwestStatusListFetcher::new`]: 16 MiB.
const MAX_BODY_BYTES_LIMIT: usize = 16 * 1024 * 1024;

/// Settings of [`ReqwestStatusListFetcher`].
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct StatusListFetcherConfig {
    /// Limit for the whole exchange, from connecting to reading the body. Defaults to 5 seconds.
    pub timeout: Duration,
    /// Maximum body size in bytes, 1 to 16 MiB. Defaults to 1 MiB.
    pub max_body_bytes: usize,
    /// Allows non-global addresses and the http scheme. For tests only. Defaults to `false`.
    pub allow_non_global_for_testing: bool,
}

impl Default for StatusListFetcherConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(5),
            max_body_bytes: 1024 * 1024,
            allow_non_global_for_testing: false,
        }
    }
}

/// [`StatusListFetcher`] that refuses non-global destinations, redirects, proxies and
/// oversized bodies.
pub struct ReqwestStatusListFetcher {
    client: SafeHttpClient,
}

impl ReqwestStatusListFetcher {
    /// # Errors
    ///
    /// [`BuildError::Client`] when `max_body_bytes` is 0 or over 16 MiB, or the client cannot
    /// be built.
    pub fn new(config: StatusListFetcherConfig) -> Result<Self, BuildError> {
        if !(1..=MAX_BODY_BYTES_LIMIT).contains(&config.max_body_bytes) {
            return Err(BuildError::Client(
                "max_body_bytes must be 1 to 16777216".to_owned(),
            ));
        }
        let client = SafeHttpClient::new(
            config.timeout,
            config.max_body_bytes,
            config.allow_non_global_for_testing,
        )?;
        Ok(Self { client })
    }
}

impl From<Failure> for StatusListFetchError {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Forbidden => Self::Forbidden,
            Failure::Timeout => Self::Timeout,
            // A redirect is refused (SSRF guard), not an ordinary status.
            Failure::Status(300..=399) => Self::Forbidden,
            Failure::Status(s) => Self::Status(s),
            Failure::TooLarge => Self::TooLarge,
            Failure::NotJson => Self::Transport("unexpected content type".to_owned()),
            Failure::Transport(m) => Self::Transport(m),
        }
    }
}

impl StatusListFetcher for ReqwestStatusListFetcher {
    fn fetch<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Result<String, StatusListFetchError>> {
        Box::pin(async move {
            // The Content-Type is not checked: servers answer `text/plain` too, and the token
            // is verified by its signature and `typ`.
            let response = self
                .client
                .get(uri, "application/statuslist+jwt", |_| Ok(()))
                .await?;
            String::from_utf8(response.body)
                .map_err(|_| StatusListFetchError::Transport("invalid utf-8".to_owned()))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use axum::Router;
    use axum::http::{HeaderMap, StatusCode, header};
    use axum::routing::get;

    use super::*;

    async fn serve(app: Router) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        addr
    }

    fn fetcher(allow_non_global: bool, max_body_bytes: usize) -> ReqwestStatusListFetcher {
        ReqwestStatusListFetcher::new(StatusListFetcherConfig {
            max_body_bytes,
            allow_non_global_for_testing: allow_non_global,
            ..StatusListFetcherConfig::default()
        })
        .unwrap()
    }

    #[test]
    fn rejects_out_of_range_max_body_bytes() {
        for n in [0, MAX_BODY_BYTES_LIMIT + 1] {
            let config = StatusListFetcherConfig {
                max_body_bytes: n,
                ..StatusListFetcherConfig::default()
            };
            assert!(ReqwestStatusListFetcher::new(config).is_err());
        }
        assert!(
            ReqwestStatusListFetcher::new(StatusListFetcherConfig {
                max_body_bytes: MAX_BODY_BYTES_LIMIT,
                ..StatusListFetcherConfig::default()
            })
            .is_ok()
        );
    }

    #[tokio::test]
    async fn sends_accept_and_returns_the_body() {
        let app = Router::new().route(
            "/sl",
            get(|headers: HeaderMap| async move {
                assert_eq!(headers[header::ACCEPT], "application/statuslist+jwt");
                ([(header::CONTENT_TYPE, "text/plain")], "token")
            }),
        );
        let addr = serve(app).await;
        let body = fetcher(true, 1024)
            .fetch(&format!("http://{addr}/sl"))
            .await
            .unwrap();
        assert_eq!(body, "token");
    }

    #[tokio::test]
    async fn maps_errors() {
        let app = Router::new()
            .route("/big", get(|| async { "a".repeat(17) }))
            .route(
                "/redirect",
                get(|| async { (StatusCode::FOUND, [(header::LOCATION, "/big")]) }),
            );
        let addr = serve(app).await;
        let f = fetcher(true, 16);
        let url = |p: &str| format!("http://{addr}{p}");
        assert!(matches!(
            f.fetch(&url("/big")).await.unwrap_err(),
            StatusListFetchError::TooLarge
        ));
        assert!(matches!(
            f.fetch(&url("/missing")).await.unwrap_err(),
            StatusListFetchError::Status(404)
        ));
        assert!(matches!(
            f.fetch(&url("/redirect")).await.unwrap_err(),
            StatusListFetchError::Forbidden
        ));
    }

    #[tokio::test]
    async fn forbids_unsafe_destinations() {
        let f = fetcher(false, 1024);
        let addr = serve(Router::new().route("/sl", get(|| async { "x" }))).await;
        for url in [
            format!("http://{addr}/sl"),
            format!("https://127.0.0.1:{}/sl", addr.port()),
            "https://[::1]/sl".to_owned(),
            format!("https://localhost:{}/sl", addr.port()),
        ] {
            assert!(
                matches!(
                    f.fetch(&url).await.unwrap_err(),
                    StatusListFetchError::Forbidden
                ),
                "{url}"
            );
        }
    }
}
