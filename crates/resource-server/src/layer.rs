use std::error::Error as _;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::Body;
use axum::extract::Request;
use axum::http::{Method, StatusCode, header};
use axum::response::Response;
use http_body_util::LengthLimitError;

use crate::authenticated::{Authenticated, internal_error, plain};
use crate::{
    BearerConfig, BearerError, BoxFuture, Challenge, InvalidRequestReason, TokenVerifier,
    bearer_from_form, bearer_from_headers,
};

/// Checks the bearer token of every request and puts [`Authenticated`] in its extensions.
///
/// Errors become `WWW-Authenticate: Bearer` responses (400, 401), 413 for a form body over
/// the limit, or 500 when the verifier fails.
///
/// ```no_run
/// use std::sync::Arc;
/// use axum::{Router, routing::get};
/// use komainu_resource_server::{
///     Authenticated, BearerConfig, BearerLayer, BearerRejection, Challenge, TokenVerifier,
/// };
///
/// # fn app(verifier: impl TokenVerifier) -> Result<Router, Box<dyn std::error::Error>> {
/// let config = BearerConfig::new("https://api.example")?
///     .with_challenge(Challenge::new().with_realm("api")?);
/// let layer = BearerLayer::new(config, Arc::new(verifier));
/// let app = Router::new()
///     .route("/items", get(list_items))
///     .route_layer(layer);
/// # Ok(app)
/// # }
///
/// async fn list_items(auth: Authenticated) -> Result<String, BearerRejection> {
///     auth.require_scopes(&["read"])?;
///     Ok(format!("hello, {}", auth.token().client_id))
/// }
/// ```
#[derive(Clone)]
pub struct BearerLayer {
    config: Arc<BearerConfig>,
    challenge: Arc<Challenge>,
    verifier: Arc<dyn TokenVerifier>,
}

impl BearerLayer {
    /// Creates the layer. Every verified token must have `config.resource()` in its audiences.
    pub fn new(config: BearerConfig, verifier: Arc<dyn TokenVerifier>) -> Self {
        let challenge = Arc::new(config.challenge().clone());
        Self {
            config: Arc::new(config),
            challenge,
            verifier,
        }
    }
}

impl<S> tower::Layer<S> for BearerLayer {
    type Service = BearerService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        BearerService {
            inner,
            layer: self.clone(),
        }
    }
}

/// The service of [`BearerLayer`].
#[derive(Clone)]
pub struct BearerService<S> {
    inner: S,
    layer: BearerLayer,
}

impl<S> tower::Service<Request> for BearerService<S>
where
    S: tower::Service<Request, Response = Response> + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request) -> Self::Future {
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let layer = self.layer.clone();
        Box::pin(async move {
            match authenticate(&layer, req).await {
                Ok(req) => inner.call(req).await,
                Err(response) => Ok(*response),
            }
        })
    }
}

/// Runs the steps of the design; `Err` is the response to send.
async fn authenticate(layer: &BearerLayer, req: Request) -> Result<Request, Box<Response>> {
    let challenge = &layer.challenge;
    let reject = |e: BearerError| Box::new(challenge.response(&e));

    let from_header = bearer_from_headers(req.headers()).map_err(reject)?;

    let (mut req, from_form) = if layer.config.form_body_allowed() && is_form_request(&req) {
        let (parts, body) = req.into_parts();
        let bytes = match axum::body::to_bytes(body, layer.config.max_form_bytes()).await {
            Ok(bytes) => bytes,
            Err(e) => {
                let too_large = e
                    .source()
                    .and_then(|s| s.downcast_ref::<LengthLimitError>())
                    .is_some();
                return Err(if too_large {
                    Box::new(plain(StatusCode::PAYLOAD_TOO_LARGE))
                } else {
                    reject(BearerError::InvalidRequest(
                        InvalidRequestReason::UnreadableBody,
                    ))
                });
            }
        };
        let token = bearer_from_form(&bytes).map_err(reject)?;
        (Request::from_parts(parts, Body::from(bytes)), token)
    } else {
        (req, None)
    };

    let token = match (from_header, from_form) {
        (Some(_), Some(_)) => {
            return Err(reject(BearerError::InvalidRequest(
                InvalidRequestReason::MultipleMethods,
            )));
        }
        (Some(t), None) | (None, Some(t)) => t,
        (None, None) => return Err(reject(BearerError::Missing)),
    };

    let verified = match layer.verifier.verify(&token).await {
        Err(e) => {
            tracing::error!(error = %e, "bearer token verification failed");
            return Err(Box::new(internal_error()));
        }
        Ok(None) => return Err(reject(BearerError::InvalidToken)),
        Ok(Some(v)) => v,
    };
    if verified.confirmation.is_some() {
        tracing::debug!("sender-constrained token presented as a bearer token");
        return Err(reject(BearerError::InvalidToken));
    }
    if !verified
        .audiences
        .iter()
        .any(|a| a == layer.config.resource())
    {
        return Err(reject(BearerError::InvalidToken));
    }

    req.extensions_mut()
        .insert(Authenticated::new(verified, challenge.clone()));
    Ok(req)
}

fn is_form_request(req: &Request) -> bool {
    if matches!(*req.method(), Method::GET | Method::HEAD) {
        return false;
    }
    req.headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|m| {
            m.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
}
