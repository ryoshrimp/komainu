//! SSRF-safe client ID metadata document fetcher.

use std::time::Duration;

use komainu_application::{
    BoxFuture, FetchedMetadataDocument, MetadataDocumentFetchError, MetadataDocumentFetcher,
};
use komainu_domain::ClientId;
use reqwest::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderMap};

use crate::safe_client::{BuildError, Failure, SafeHttpClient};

/// Largest `max_body_bytes` accepted by [`ReqwestMetadataDocumentFetcher::new`].
const MAX_BODY_BYTES_LIMIT: usize = 65536;

/// Settings of [`ReqwestMetadataDocumentFetcher`].
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct MetadataDocumentFetcherConfig {
    /// Limit for the whole exchange, from connecting to reading the body. Defaults to 5 seconds.
    pub timeout: Duration,
    /// Maximum body size in bytes, 1 to 65536. Defaults to 5120.
    pub max_body_bytes: usize,
    /// Allows non-global addresses and the http scheme. For tests only. Defaults to `false`.
    pub allow_non_global_for_testing: bool,
}

impl Default for MetadataDocumentFetcherConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(5),
            max_body_bytes: 5120,
            allow_non_global_for_testing: false,
        }
    }
}

/// [`MetadataDocumentFetcher`] that refuses non-global destinations, redirects, proxies and
/// oversized bodies (draft-ietf-oauth-client-id-metadata-document-03).
pub struct ReqwestMetadataDocumentFetcher {
    client: SafeHttpClient,
}

impl ReqwestMetadataDocumentFetcher {
    /// Fails when `max_body_bytes` is not within `1..=65536` or the client cannot be built.
    pub fn new(config: MetadataDocumentFetcherConfig) -> Result<Self, BuildError> {
        if !(1..=MAX_BODY_BYTES_LIMIT).contains(&config.max_body_bytes) {
            return Err(BuildError::Client(format!(
                "max_body_bytes must be 1 to {MAX_BODY_BYTES_LIMIT}"
            )));
        }
        let client = SafeHttpClient::new(
            config.timeout,
            config.max_body_bytes,
            config.allow_non_global_for_testing,
        )?;
        Ok(Self { client })
    }

    async fn fetch_url(
        &self,
        url: &str,
    ) -> Result<FetchedMetadataDocument, MetadataDocumentFetchError> {
        let response = self.client.get_json(url, check_content_type).await?;
        let body = String::from_utf8(response.body)
            .map_err(|_| MetadataDocumentFetchError::Transport("invalid utf-8".to_owned()))?;
        Ok(FetchedMetadataDocument {
            body,
            max_age: parse_max_age(&response.headers),
        })
    }
}

impl From<Failure> for MetadataDocumentFetchError {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Forbidden => Self::Forbidden,
            Failure::Timeout => Self::Timeout,
            // A redirect is refused (SSRF guard), not an ordinary status.
            Failure::Status(300..=399) => Self::Forbidden,
            Failure::Status(s) => Self::Status(s),
            Failure::TooLarge => Self::TooLarge,
            Failure::NotJson => Self::NotJson,
            Failure::Transport(m) => Self::Transport(m),
        }
    }
}

/// The `Content-Type` MIME type (parameters ignored) must be `application/json`.
fn check_content_type(headers: &HeaderMap) -> Result<(), Failure> {
    let is_json = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"));
    if is_json {
        Ok(())
    } else {
        Err(Failure::NotJson)
    }
}

/// `no-store` / `no-cache` give `Some(ZERO)`; otherwise `max-age=N` gives `Some(N s)`.
/// Anything unparsable is ignored (`None`).
fn parse_max_age(headers: &HeaderMap) -> Option<Duration> {
    let mut max_age = None;
    for value in headers.get_all(CACHE_CONTROL) {
        let Ok(value) = value.to_str() else { continue };
        for directive in value.split(',') {
            let directive = directive.trim();
            let (name, arg) = match directive.split_once('=') {
                Some((n, a)) => (n.trim(), Some(a.trim().trim_matches('"'))),
                None => (directive, None),
            };
            if name.eq_ignore_ascii_case("no-store") || name.eq_ignore_ascii_case("no-cache") {
                return Some(Duration::ZERO);
            }
            if name.eq_ignore_ascii_case("max-age") && max_age.is_none() {
                max_age = arg
                    .and_then(|a| a.parse::<u64>().ok())
                    .map(Duration::from_secs);
            }
        }
    }
    max_age
}

impl MetadataDocumentFetcher for ReqwestMetadataDocumentFetcher {
    fn fetch<'a>(
        &'a self,
        url: &'a ClientId,
    ) -> BoxFuture<'a, Result<FetchedMetadataDocument, MetadataDocumentFetchError>> {
        Box::pin(async move {
            if !url.is_metadata_document_url() {
                return Err(MetadataDocumentFetchError::Forbidden);
            }
            let result = self.fetch_url(url.as_inner()).await;
            if let Err(e) = &result {
                tracing::warn!(url = url.as_inner().as_str(), error = %e, "metadata document fetch failed");
            }
            result
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use axum::Router;
    use axum::http::{HeaderMap as AxumHeaders, StatusCode, header};
    use axum::routing::get;
    use reqwest::header::HeaderValue;

    use super::*;

    async fn serve(app: Router) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        addr
    }

    fn fetcher(allow_non_global: bool, max_body_bytes: usize) -> ReqwestMetadataDocumentFetcher {
        ReqwestMetadataDocumentFetcher::new(MetadataDocumentFetcherConfig {
            max_body_bytes,
            allow_non_global_for_testing: allow_non_global,
            ..MetadataDocumentFetcherConfig::default()
        })
        .unwrap()
    }

    fn json(body: String) -> ([(header::HeaderName, &'static str); 1], String) {
        (
            [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
            body,
        )
    }

    fn cache_control(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(CACHE_CONTROL, value.parse().unwrap());
        h
    }

    #[test]
    fn parses_cache_control() {
        let secs = |s| Some(Duration::from_secs(s));
        assert_eq!(parse_max_age(&cache_control("max-age=600")), secs(600));
        assert_eq!(
            parse_max_age(&cache_control("public, Max-Age=60")),
            secs(60)
        );
        assert_eq!(
            parse_max_age(&cache_control("no-store")),
            Some(Duration::ZERO)
        );
        assert_eq!(
            parse_max_age(&cache_control("max-age=600, no-cache")),
            Some(Duration::ZERO)
        );
        assert_eq!(parse_max_age(&HeaderMap::new()), None);
        assert_eq!(parse_max_age(&cache_control("max-age=abc")), None);
        assert_eq!(parse_max_age(&cache_control("public")), None);
        let mut h = HeaderMap::new();
        h.append(
            CACHE_CONTROL,
            HeaderValue::from_bytes(b"max-age=\xff").unwrap(),
        );
        h.append(CACHE_CONTROL, "max-age=60".parse().unwrap());
        assert_eq!(parse_max_age(&h), Some(Duration::from_secs(60)));
    }

    #[test]
    fn rejects_out_of_range_max_body_bytes() {
        for n in [0, 65537] {
            let config = MetadataDocumentFetcherConfig {
                max_body_bytes: n,
                ..MetadataDocumentFetcherConfig::default()
            };
            assert!(ReqwestMetadataDocumentFetcher::new(config).is_err());
        }
    }

    #[tokio::test]
    async fn returns_body_max_age_and_sends_accept() {
        let app = Router::new().route(
            "/doc",
            get(|headers: AxumHeaders| async move {
                assert_eq!(headers[header::ACCEPT], "application/json");
                (
                    [
                        (header::CONTENT_TYPE, "Application/JSON; charset=utf-8"),
                        (header::CACHE_CONTROL, "max-age=600"),
                    ],
                    "{}",
                )
            }),
        );
        let addr = serve(app).await;
        let doc = fetcher(true, 5120)
            .fetch_url(&format!("http://{addr}/doc"))
            .await
            .unwrap();
        assert_eq!(doc.body, "{}");
        assert_eq!(doc.max_age, Some(Duration::from_secs(600)));
    }

    #[tokio::test]
    async fn maps_errors() {
        let app = Router::new()
            .route("/exact", get(|| async { json("a".repeat(16)) }))
            .route("/big", get(|| async { json("a".repeat(17)) }))
            .route(
                "/html",
                get(|| async { ([(header::CONTENT_TYPE, "text/html")], "<p>") }),
            )
            .route("/none", get(|| async { "{}" }))
            .route(
                "/redirect",
                get(|| async { (StatusCode::FOUND, [(header::LOCATION, "/exact")]) }),
            );
        let addr = serve(app).await;
        let f = fetcher(true, 16);
        let fetch = |p: &str| {
            let url = format!("http://{addr}{p}");
            let f = &f;
            async move { f.fetch_url(&url).await }
        };
        assert_eq!(fetch("/exact").await.unwrap().body.len(), 16);
        assert_eq!(
            fetch("/big").await.unwrap_err(),
            MetadataDocumentFetchError::TooLarge
        );
        assert_eq!(
            fetch("/html").await.unwrap_err(),
            MetadataDocumentFetchError::NotJson
        );
        assert_eq!(
            fetch("/none").await.unwrap_err(),
            MetadataDocumentFetchError::NotJson
        );
        assert_eq!(
            fetch("/missing").await.unwrap_err(),
            MetadataDocumentFetchError::Status(404)
        );
        assert_eq!(
            fetch("/redirect").await.unwrap_err(),
            MetadataDocumentFetchError::Forbidden
        );
    }

    #[tokio::test]
    async fn non_url_client_id_is_forbidden() {
        let id = ClientId::try_new("plain-client".to_owned()).unwrap();
        assert_eq!(
            fetcher(true, 5120).fetch(&id).await.unwrap_err(),
            MetadataDocumentFetchError::Forbidden
        );
    }

    #[tokio::test]
    async fn forbids_unsafe_destinations() {
        let f = fetcher(false, 5120);
        let addr = serve(Router::new().route("/doc", get(|| async { "{}" }))).await;
        for url in [
            format!("http://{addr}/doc"),
            format!("https://127.0.0.1:{}/doc", addr.port()),
            "https://[::1]/doc".to_owned(),
            format!("https://localhost:{}/doc", addr.port()),
        ] {
            assert_eq!(
                f.fetch_url(&url).await.unwrap_err(),
                MetadataDocumentFetchError::Forbidden,
                "{url}"
            );
        }
    }
}
