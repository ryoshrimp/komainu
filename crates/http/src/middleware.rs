use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{ConnectInfo, FromRequestParts, Request, State};
use axum::http::header::HeaderName;
use axum::http::request::Parts;
use axum::http::{HeaderValue, Response};
use axum::middleware::Next;
use komainu_application::{ClientCertificate, RequestContext};
use tracing::Span;

use crate::state::HttpConfig;

const X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

/// The request id of the current request, stored as a request extension.
#[derive(Debug, Clone)]
pub(crate) struct RequestId(pub String);

/// A received `x-request-id` is kept when it is 1 to 128 characters of `%x21-7E`.
fn is_valid_request_id(value: &str) -> bool {
    (1..=128).contains(&value.len()) && value.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Outermost middleware: determines the request id and echoes it in the response.
pub(crate) async fn request_id(mut request: Request, next: Next) -> axum::response::Response {
    let id = request
        .headers()
        .get(&X_REQUEST_ID)
        .and_then(|value| value.to_str().ok())
        .filter(|value| is_valid_request_id(value))
        .map_or_else(|| uuid::Uuid::now_v7().to_string(), str::to_owned);
    request.extensions_mut().insert(RequestId(id.clone()));
    let mut response = next.run(request).await;
    if let Ok(value) = HeaderValue::from_str(&id) {
        response.headers_mut().insert(X_REQUEST_ID, value);
    }
    response
}

/// Span `http_request`. The path never includes the query, so `code` and `state` stay out of
/// the logs.
pub(crate) fn make_span(request: &Request) -> Span {
    let request_id = request
        .extensions()
        .get::<RequestId>()
        .map_or("", |id| id.0.as_str());
    tracing::info_span!(
        "http_request",
        request_id = %request_id,
        method = %request.method(),
        path = %request.uri().path(),
    )
}

pub(crate) fn on_response<B>(response: &Response<B>, latency: Duration, _span: &Span) {
    tracing::info!(
        status = response.status().as_u16(),
        latency_ms = u64::try_from(latency.as_millis()).unwrap_or(u64::MAX),
        "request finished"
    );
}

/// The client address of the current request, stored as a request extension. `None` when the
/// peer address is unknown.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ClientIp(pub Option<IpAddr>);

/// Decides the client address once per request, following the trusted proxies of the config.
/// Without `ConnectInfo` the headers are not read.
pub(crate) async fn client_ip(
    State(config): State<Arc<HttpConfig>>,
    mut request: Request,
    next: Next,
) -> axum::response::Response {
    let ip = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| {
            config
                .trusted_proxies()
                .client_ip(addr.ip(), request.headers())
        });
    request.extensions_mut().insert(ClientIp(ip));
    next.run(request).await
}

/// The TLS client certificate a trusted proxy forwarded, stored as a request extension.
#[derive(Debug, Clone)]
pub(crate) struct ClientCert(pub Option<Arc<ClientCertificate>>);

/// Reads the client certificate headers from a trusted proxy (when the config turns it on),
/// then always removes them, so that nothing downstream sees a forged value.
pub(crate) async fn client_certificate(
    State(config): State<Arc<HttpConfig>>,
    mut request: Request,
    next: Next,
) -> axum::response::Response {
    let proxies = config.trusted_proxies();
    let from_proxy = proxies.client_certificates()
        && request
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .is_some_and(|ConnectInfo(addr)| proxies.trusts(addr.ip().to_canonical()));
    let certificate = if from_proxy {
        match crate::client_cert::read(request.headers()) {
            Ok(certificate) => certificate.map(Arc::new),
            Err(error) => {
                let id = request
                    .extensions()
                    .get::<RequestId>()
                    .map_or("", |id| id.0.as_str());
                tracing::warn!(request_id = %id, error = ?error, "ignored the client certificate headers");
                None
            }
        }
    } else {
        None
    };
    komainu_resource_server::proxy::remove_client_certificate(request.headers_mut());
    request.extensions_mut().insert(ClientCert(certificate));
    next.run(request).await
}

/// The `RequestContext` of the use cases. `client_ip` follows the trusted proxies of the
/// `HttpConfig` (the peer address when none is trusted).
pub(crate) struct Ctx(pub RequestContext);

impl<S: Send + Sync> FromRequestParts<S> for Ctx {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let request_id = parts
            .extensions
            .get::<RequestId>()
            .map_or_else(|| uuid::Uuid::now_v7().to_string(), |id| id.0.clone());
        let client_ip = match parts.extensions.get::<ClientIp>() {
            Some(ClientIp(ip)) => *ip,
            // Not behind `router()`: fall back to the peer address.
            None => parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ConnectInfo(addr)| addr.ip().to_canonical()),
        };
        let client_certificate = parts
            .extensions
            .get::<ClientCert>()
            .and_then(|cert| cert.0.clone());
        Ok(Ctx(RequestContext {
            request_id,
            client_ip,
            client_certificate,
        }))
    }
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::body::Body;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::get;
    use tower::ServiceExt;

    use super::*;
    use crate::{ClientIpHeader, TrustedProxies};

    async fn handler(headers: HeaderMap) -> String {
        format!(
            "{}{}",
            headers.contains_key("client-cert"),
            headers.contains_key("client-cert-chain")
        )
    }

    async fn reached(proxies: TrustedProxies, peer: &str) -> String {
        let config = Arc::new(
            HttpConfig::new("https://auth.example.com")
                .unwrap()
                .with_trusted_proxies(proxies),
        );
        let app =
            Router::new()
                .route("/", get(handler))
                .layer(axum::middleware::from_fn_with_state(
                    config,
                    client_certificate,
                ));
        let mut request = Request::builder()
            .uri("/")
            .header("client-cert", ":AAAA:")
            .header("client-cert-chain", ":AAAA:")
            .body(Body::empty())
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(peer.parse::<SocketAddr>().unwrap()));
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 64)
            .await
            .unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn the_headers_never_reach_the_handler() {
        let proxies = TrustedProxies::new(["10.0.0.0/8"], ClientIpHeader::default()).unwrap();
        for on in [false, true] {
            for peer in ["10.0.0.5:1", "198.51.100.7:1"] {
                let got = reached(proxies.clone().with_client_certificates(on), peer).await;
                assert_eq!(got, "falsefalse", "on={on} peer={peer}");
            }
        }
    }
}
