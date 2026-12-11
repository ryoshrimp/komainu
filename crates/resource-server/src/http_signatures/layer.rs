//! The tower layer that verifies request signatures and signs responses.

use std::convert::Infallible;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::{Body, Bytes};
use axum::extract::Request;
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::Response;
use http_body_util::{BodyExt, LengthLimitError, Limited};
use url::Url;

use super::base::RequestView;
use super::error::{ConfigError, SignatureError};
use super::sign::ResponseSigner;
use super::verify::{RequestVerifier, VerifiedSignature};
use crate::authenticated::{Authenticated, internal_error, plain};
use crate::challenge::origin_problem;
use crate::{BearerError, BoxFuture};

const DEFAULT_MAX_BODY_BYTES: usize = 1_048_576;

/// The settings of an [`HttpSignatureLayer`].
#[derive(Debug, Clone)]
pub struct HttpSignatureConfig {
    origin: Url,
    verifier: Option<RequestVerifier>,
    signer: Option<ResponseSigner>,
    max_body_bytes: usize,
}

impl HttpSignatureConfig {
    /// `origin` is the origin clients see (for example `https://api.example`); the target URI
    /// of a request is `origin` followed by the path and query of the request. The `Host`
    /// header is never used.
    ///
    /// # Errors
    ///
    /// `ConfigError::InvalidUrl` with the same rules as `DpopConfig::new`: `https` (`http` only
    /// for `localhost`, `127.0.0.1` and `[::1]`), an empty path or `/`, no query, fragment or
    /// user information.
    pub fn new(origin: Url) -> Result<Self, ConfigError> {
        if let Some(reason) = origin_problem(&origin) {
            return Err(ConfigError::InvalidUrl(reason));
        }
        Ok(Self {
            origin,
            verifier: None,
            signer: None,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        })
    }

    /// Requires every request to carry a signature that `verifier` accepts.
    #[must_use]
    pub fn with_request_verifier(mut self, verifier: RequestVerifier) -> Self {
        self.verifier = Some(verifier);
        self
    }

    /// Signs every response of the inner service with `signer`.
    #[must_use]
    pub fn with_response_signer(mut self, signer: ResponseSigner) -> Self {
        self.signer = Some(signer);
        self
    }

    /// Largest request or response body read, in bytes. The default is 1 MiB (1 048 576).
    ///
    /// # Errors
    ///
    /// `ConfigError::OutOfRange("max body bytes")` for 0.
    pub fn with_max_body_bytes(mut self, bytes: usize) -> Result<Self, ConfigError> {
        if bytes == 0 {
            return Err(ConfigError::OutOfRange("max body bytes"));
        }
        self.max_body_bytes = bytes;
        Ok(self)
    }

    /// `origin` without the trailing `/`, then the path and query of `uri`.
    fn target_uri(&self, uri: &axum::http::Uri) -> String {
        let path = uri.path_and_query().map_or("/", |p| p.as_str());
        format!("{}{path}", self.origin.as_str().trim_end_matches('/'))
    }
}

/// A tower layer that verifies request signatures (RFC 9421) and signs responses. Put it
/// inside [`BearerLayer`](crate::BearerLayer): with axum, add it first, so that it is the
/// inner layer.
///
/// The layer reads the whole request body (and, when it signs, the whole response body) up to
/// `max_body_bytes`. Two constraints follow:
///
/// - Signing a response needs the whole body, so the layer cannot be used on routes that stream
///   (for example SSE) or answer with more than `max_body_bytes`; those answers become 500.
///   Do not put the layer on such routes.
/// - `Content-Digest` is made and checked over the body the layer sees. Do not put a
///   compression or decompression layer (`CompressionLayer`, `RequestDecompressionLayer`)
///   outside this one: the digest would no longer match the body that is sent.
///
/// The 401, 413, 400, 500 and 503 the layer itself returns are not signed.
///
/// ```no_run
/// use std::sync::Arc;
/// use axum::{Extension, Router, routing::post};
/// use komainu_resource_server::{BearerConfig, BearerLayer, TokenVerifier};
/// use komainu_resource_server::http_signatures::{
///     HttpSignatureConfig, HttpSignatureLayer, RequestPolicy, RequestVerifier,
///     StaticClientKeys, VerifiedSignature,
/// };
///
/// # fn app(tokens: impl TokenVerifier) -> Result<Router, Box<dyn std::error::Error>> {
/// let verifier = RequestVerifier::new(RequestPolicy::fapi2(), Arc::new(StaticClientKeys::new()));
/// let signatures = HttpSignatureConfig::new("https://api.example".parse()?)?
///     .with_request_verifier(verifier);
/// let app = Router::new()
///     .route("/orders", post(|Extension(sig): Extension<VerifiedSignature>| async move { sig.label }))
///     .layer(HttpSignatureLayer::new(signatures))
///     .layer(BearerLayer::new(BearerConfig::new("https://api.example")?, Arc::new(tokens)));
/// # Ok(app)
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct HttpSignatureLayer {
    config: Arc<HttpSignatureConfig>,
}

impl HttpSignatureLayer {
    /// Creates the layer.
    pub fn new(config: HttpSignatureConfig) -> Self {
        Self {
            config: Arc::new(config),
        }
    }
}

impl<S> tower::Layer<S> for HttpSignatureLayer {
    type Service = HttpSignatureService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        HttpSignatureService {
            inner,
            config: Arc::clone(&self.config),
        }
    }
}

/// The service of [`HttpSignatureLayer`].
#[derive(Clone)]
pub struct HttpSignatureService<S> {
    inner: S,
    config: Arc<HttpSignatureConfig>,
}

impl<S> tower::Service<Request> for HttpSignatureService<S>
where
    S: tower::Service<Request, Response = Response, Error = Infallible> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = Response;
    type Error = Infallible;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request) -> Self::Future {
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let config = Arc::clone(&self.config);
        Box::pin(async move { Ok(handle(&config, &mut inner, req).await) })
    }
}

/// How a body read failed.
enum ReadError {
    TooLarge,
    Unreadable,
}

async fn read_limited(body: Body, limit: usize) -> Result<Bytes, ReadError> {
    match Limited::new(body, limit).collect().await {
        Ok(collected) => Ok(collected.to_bytes()),
        Err(e) if e.downcast_ref::<LengthLimitError>().is_some() => Err(ReadError::TooLarge),
        Err(_) => Err(ReadError::Unreadable),
    }
}

async fn handle<S>(config: &HttpSignatureConfig, inner: &mut S, req: Request) -> Response
where
    S: tower::Service<Request, Response = Response, Error = Infallible>,
{
    if config.verifier.is_none() && config.signer.is_none() {
        return call_inner(inner, req).await;
    }
    let target = config.target_uri(req.uri());
    let (mut parts, mut body) = req.into_parts();
    let mut verified = None;

    if let Some(verifier) = &config.verifier {
        let Some(authenticated) = parts.extensions.get::<Authenticated>().cloned() else {
            tracing::error!("HttpSignatureLayer used without BearerLayer");
            return internal_error();
        };
        let declared = parts
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        if declared.is_some_and(|n| n > config.max_body_bytes as u64) {
            return bare(StatusCode::PAYLOAD_TOO_LARGE);
        }
        let bytes = match read_limited(body, config.max_body_bytes).await {
            Ok(bytes) => bytes,
            Err(ReadError::TooLarge) => return bare(StatusCode::PAYLOAD_TOO_LARGE),
            Err(ReadError::Unreadable) => return plain(StatusCode::BAD_REQUEST),
        };
        let result = match RequestView::new(&parts.method, &target, &parts.headers) {
            Ok(view) => {
                verifier
                    .verify(&authenticated.token().client_id, &view, &bytes)
                    .await
            }
            Err(e) => Err(e),
        };
        match result {
            Ok(signature) => {
                verified = Some(signature.clone());
                parts.extensions.insert(signature);
            }
            Err(SignatureError::Unavailable(cause)) => {
                tracing::warn!(error = %cause, "request signature check unavailable");
                return plain(StatusCode::SERVICE_UNAVAILABLE);
            }
            Err(e) => {
                tracing::debug!(error = %e, "request signature rejected");
                return authenticated
                    .challenge()
                    .response_for(&BearerError::Missing, authenticated.scheme());
            }
        }
        body = Body::from(bytes);
    }

    let copy: Option<(Method, HeaderMap)> = config
        .signer
        .as_ref()
        .map(|_| (parts.method.clone(), parts.headers.clone()));
    let response = call_inner(inner, Request::from_parts(parts, body)).await;
    let (Some(signer), Some((method, headers))) = (&config.signer, copy) else {
        return response;
    };
    sign_response(
        config, signer, &method, &target, &headers, verified, response,
    )
    .await
}

async fn sign_response(
    config: &HttpSignatureConfig,
    signer: &ResponseSigner,
    method: &Method,
    target: &str,
    headers: &HeaderMap,
    verified: Option<VerifiedSignature>,
    response: Response,
) -> Response {
    let (mut parts, body) = response.into_parts();
    let bytes = match read_limited(body, config.max_body_bytes).await {
        Ok(bytes) => bytes,
        Err(ReadError::TooLarge) => {
            tracing::error!("response body is over max_body_bytes and cannot be signed");
            return internal_error();
        }
        Err(ReadError::Unreadable) => {
            tracing::error!("response body could not be read for signing");
            return internal_error();
        }
    };
    let signed = match RequestView::new(method, target, headers) {
        Ok(view) => signer
            .sign(
                &view,
                verified.as_ref(),
                parts.status,
                &mut parts.headers,
                &bytes,
            )
            .map_err(|e| e.to_string()),
        Err(e) => Err(e.to_string()),
    };
    if let Err(error) = signed {
        tracing::error!(%error, "response could not be signed");
        return internal_error();
    }
    Response::from_parts(parts, Body::from(bytes))
}

/// An empty response without `Cache-Control` and without a challenge.
fn bare(status: StatusCode) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    response
}

async fn call_inner<S>(inner: &mut S, req: Request) -> Response
where
    S: tower::Service<Request, Response = Response, Error = Infallible>,
{
    match inner.call(req).await {
        Ok(response) => response,
        Err(never) => match never {},
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn origin(s: &str) -> Result<HttpSignatureConfig, ConfigError> {
        HttpSignatureConfig::new(s.parse().unwrap())
    }

    #[test]
    fn origin_rules() {
        assert!(origin("https://api.example").is_ok());
        assert!(origin("https://api.example/").is_ok());
        assert!(origin("http://localhost:8080").is_ok());
        assert!(origin("http://127.0.0.1").is_ok());
        assert!(origin("http://[::1]").is_ok());
        for bad in [
            "http://api.example",
            "https://api.example/mcp",
            "https://api.example/?a=1",
            "https://api.example/#f",
            "https://user@api.example",
        ] {
            assert!(
                matches!(origin(bad), Err(ConfigError::InvalidUrl(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn max_body_bytes_rejects_zero() {
        let config = origin("https://api.example").unwrap();
        assert_eq!(
            config.clone().with_max_body_bytes(0).unwrap_err(),
            ConfigError::OutOfRange("max body bytes")
        );
        assert!(config.with_max_body_bytes(1).is_ok());
    }

    #[test]
    fn target_uri_uses_origin_and_path_and_query() {
        let config = origin("https://api.example").unwrap();
        for (uri, want) in [
            ("/items?x=1", "https://api.example/items?x=1"),
            ("/", "https://api.example/"),
            ("http://evil.example/a", "https://api.example/a"),
        ] {
            assert_eq!(config.target_uri(&uri.parse().unwrap()), want);
        }
    }
}
