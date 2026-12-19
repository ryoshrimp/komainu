use std::error::Error as _;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::Body;
use axum::extract::Request;
#[cfg(feature = "dpop")]
use axum::http::HeaderValue;
use axum::http::{Method, StatusCode, header};
use axum::response::Response;
use http_body_util::LengthLimitError;

use crate::authenticated::{Authenticated, internal_error, plain};
use crate::{
    AuthScheme, BearerConfig, BearerError, BoxFuture, Challenge, InvalidRequestReason,
    TokenVerifier, bearer_from_form, bearer_from_headers,
};

/// Checks the bearer token of every request and puts [`Authenticated`] in its extensions.
///
/// Errors become `WWW-Authenticate: Bearer` responses (400, 401), 413 for a form body over
/// the limit, or 500 when the verifier fails.
///
/// With the `dpop` feature and [`BearerConfig::with_dpop`], the layer also accepts
/// `Authorization: DPoP` with a proof (RFC 9449 §7): it checks the proof against the method and
/// the URI of the request and against the access token, and that the token is bound to the
/// proof's key. The challenges then include `DPoP`, and a replayed proof or a replay cache
/// that fails is answered with 401 or 503.
///
/// With the `mtls` feature and `BearerConfig::with_mtls`, a Bearer token with `cnf.x5t#S256`
/// is accepted when the `Client-Cert` header of a trusted proxy holds that certificate (RFC 8705
/// §3). Without it, a token with any `cnf` is refused as a Bearer token. The layer removes
/// `Client-Cert` and `Client-Cert-Chain` from requests of other peers.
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
    let reject = |e: BearerError| Box::new(challenge.response_for(&e, AuthScheme::Bearer));

    #[cfg(feature = "mtls")]
    let (req, peer) = match layer.config.mtls() {
        Some(mtls) => crate::mtls::screen(mtls, req),
        None => (req, crate::mtls::Peer::Unknown),
    };

    let from_header = bearer_from_headers(req.headers()).map_err(reject)?;

    #[cfg(feature = "dpop")]
    if let Some(dpop) = layer
        .config
        .dpop()
        .filter(|d| d.mode() != crate::DpopMode::Disabled)
        && from_header.is_none()
        && let Some(token) = crate::extract::dpop_from_headers(req.headers())
            .map_err(|e| Box::new(challenge.response_for(&e, AuthScheme::Dpop)))?
    {
        return authenticate_dpop(layer, dpop, req, token).await;
    }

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

    #[cfg(feature = "dpop")]
    if layer
        .config
        .dpop()
        .is_some_and(|d| d.mode() == crate::DpopMode::Required)
    {
        tracing::debug!("bearer credential presented to a resource that requires DPoP");
        return Err(reject(BearerError::InvalidToken));
    }

    let verified = match layer.verifier.verify(&token).await {
        Err(e) => {
            tracing::error!(error = %e, "bearer token verification failed");
            return Err(Box::new(internal_error()));
        }
        Ok(None) => return Err(reject(BearerError::InvalidToken)),
        Ok(Some(v)) => v,
    };
    #[cfg(feature = "mtls")]
    let confirmed = match layer.config.mtls() {
        Some(mtls) => {
            crate::mtls::accepts(mtls, verified.confirmation.as_ref(), peer, req.headers())
        }
        None => bearer_without_cnf(&verified),
    };
    #[cfg(not(feature = "mtls"))]
    let confirmed = bearer_without_cnf(&verified);
    if !confirmed {
        return Err(reject(BearerError::InvalidToken));
    }
    if !verified
        .audiences
        .iter()
        .any(|a| a == layer.config.resource())
    {
        return Err(reject(BearerError::InvalidToken));
    }

    req.extensions_mut().insert(Authenticated::new(
        verified,
        challenge.clone(),
        AuthScheme::Bearer,
    ));
    Ok(req)
}

/// A Bearer credential must have no `cnf` unless `with_mtls` says otherwise.
fn bearer_without_cnf(verified: &crate::VerifiedToken) -> bool {
    let ok = verified.confirmation.is_none();
    if !ok {
        tracing::debug!("sender-constrained token presented as a bearer token");
    }
    ok
}

/// The steps of `Authorization: DPoP` (design 5.8); `Err` is the response to send.
#[cfg(feature = "dpop")]
async fn authenticate_dpop(
    layer: &BearerLayer,
    dpop: &crate::DpopConfig,
    mut req: Request,
    token: crate::BearerToken,
) -> Result<Request, Box<Response>> {
    use axum::extract::OriginalUri;
    use komainu_jose::dpop::{DpopValidation, normalize_htu, verify_proof};
    use time::OffsetDateTime;

    use crate::Confirmation;

    let challenge = &layer.challenge;
    let reject = |e: BearerError| Box::new(challenge.response_for(&e, AuthScheme::Dpop));

    // A token in the form body too is a second method.
    if layer.config.form_body_allowed() && is_form_request(&req) {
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
        if bearer_from_form(&bytes).map_err(reject)?.is_some() {
            return Err(reject(BearerError::InvalidRequest(
                InvalidRequestReason::MultipleMethods,
            )));
        }
        req = Request::from_parts(parts, Body::from(bytes));
    }

    let mut proofs = req.headers().get_all("dpop").iter();
    let proof = match (proofs.next(), proofs.next()) {
        (Some(value), None) => value.to_str().ok(),
        _ => None,
    };
    let Some(proof) = proof else {
        return Err(reject(BearerError::InvalidDpopProof));
    };

    let path = req
        .extensions()
        .get::<OriginalUri>()
        .map_or_else(|| req.uri().path(), |u| u.0.path());
    let Some(uri) = normalize_htu(&dpop.htu(path)) else {
        tracing::error!("the DPoP origin and the request path do not make a valid htu");
        return Err(reject(BearerError::InvalidDpopProof));
    };
    let validation = DpopValidation {
        method: req.method().as_str(),
        uri: &uri,
        now: OffsetDateTime::now_utc(),
        iat_leeway: dpop.iat_leeway(),
        access_token: Some(token.as_str()),
    };
    let proof = match verify_proof(proof, &validation) {
        Ok(proof) => proof,
        Err(e) => {
            tracing::debug!(error = %e, "invalid DPoP proof");
            return Err(reject(BearerError::InvalidDpopProof));
        }
    };
    let jkt = proof.jkt().to_string();

    if let Some(nonces) = dpop.nonces() {
        let now = OffsetDateTime::now_utc();
        if !proof.nonce().is_some_and(|n| nonces.verify(n, now)) {
            let mut response = challenge.response_for(&BearerError::UseDpopNonce, AuthScheme::Dpop);
            if let Ok(value) = HeaderValue::from_str(&nonces.issue(now)) {
                response.headers_mut().insert("dpop-nonce", value);
            }
            return Err(Box::new(response));
        }
    }

    let verified = match layer.verifier.verify(&token).await {
        Err(e) => {
            tracing::error!(error = %e, "DPoP token verification failed");
            return Err(Box::new(internal_error()));
        }
        Ok(None) => return Err(reject(BearerError::InvalidToken)),
        Ok(Some(v)) => v,
    };
    match &verified.confirmation {
        Some(Confirmation::Jkt(bound)) if *bound == jkt => {}
        _ => {
            tracing::debug!("DPoP token without a matching cnf.jkt");
            return Err(reject(BearerError::InvalidToken));
        }
    }
    if !verified
        .audiences
        .iter()
        .any(|a| a == layer.config.resource())
    {
        return Err(reject(BearerError::InvalidToken));
    }

    let expires_at = proof.issued_at() + dpop.iat_leeway();
    // Waiting for the verifier may have taken longer than the proof stays valid. An entry that
    // is already expired could not hold off a replay, so refuse the proof.
    if OffsetDateTime::now_utc() >= expires_at {
        tracing::debug!("DPoP proof expired while the token was verified");
        return Err(reject(BearerError::InvalidDpopProof));
    }
    match dpop
        .replay()
        .check_and_record(&jkt, proof.jti(), expires_at)
        .await
    {
        Ok(true) => {}
        Ok(false) => return Err(reject(BearerError::InvalidDpopProof)),
        Err(e) => {
            tracing::error!(error = %e, "DPoP replay cache failed");
            return Err(Box::new(plain(StatusCode::SERVICE_UNAVAILABLE)));
        }
    }

    req.extensions_mut().insert(Authenticated::new(
        verified,
        challenge.clone(),
        AuthScheme::Dpop,
    ));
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
