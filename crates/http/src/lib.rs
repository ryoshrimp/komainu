//! HTTP endpoints and screens of the komainu authorization server.
//!
//! The crate translates HTTP requests into calls of the application use cases and renders
//! their results: OAuth endpoints, login and consent screens, cookies, security headers,
//! request ids and HTTP metrics. It holds no business rules.

mod authorize;
mod bearer;
mod challenge;
mod client_auth;
mod client_cert;
mod consent;
mod cookies;
mod cors;
mod csp;
mod device;
mod dpop;
mod form;
mod introspect;
mod jwks;
mod login;
mod metadata;
mod metrics;
mod middleware;
mod oauth_error;
mod par;
mod proxy;
mod registration;
mod revoke;
mod screens;
mod security_headers;
mod state;
mod token;

use axum::Router;
use axum::routing::{get, post};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;

pub use bearer::TokenServiceVerifier;
pub use client_cert::strip_client_certificate_headers;
pub use csp::{ContentSecurityPolicy, CspError};
pub use metadata::{
    AuthorizationServerMetadata, MetadataConfig, MetadataConfigError, MtlsEndpointAliases,
};
pub use proxy::{ClientIpHeader, TrustedProxies, TrustedProxiesError};
pub use screens::{
    ConsentScreen, DefaultScreens, DeviceCodeErrorKind, DeviceCodeScreen, DeviceConfirmScreen,
    DeviceDoneScreen, DeviceFormTarget, DeviceLoginScreen, ErrorKind, ErrorRedirectScreen,
    ErrorScreen, FormTarget, LoggedOutScreen, LoginErrorKind, LoginScreen, RenderError,
    ScreenRenderer, ScreenRequest, form_fields,
};
pub use state::{AppState, AppStateError, HttpConfig, HttpConfigError};
pub use url::Url;

/// All endpoints plus the middleware stack.
///
/// Mount at "/". The base path is part of `public_base_url` only for `Location` headers;
/// embedders using a prefix should nest this router under the same prefix.
pub fn router(state: AppState) -> Router {
    let max_body_bytes = state.config.max_body_bytes();
    let config = state.config.clone();
    let client_ip_config = config.clone();
    let client_certificate_config = config.clone();
    // The form endpoints share the small body limit. Registration takes JSON of up to 64 KiB
    // and reads its own body, so that it can answer 413 with the RFC 7591 error body.
    let mut forms = Router::new()
        .route(
            "/authorize",
            get(authorize::authorize_get).post(authorize::authorize_post),
        )
        .route("/authorize/resume", get(authorize::resume))
        .route("/authorize/decision", post(consent::decision))
        .route("/authorize/error-redirect", post(consent::error_redirect))
        .route("/login", get(login::login_get).post(login::login_post))
        .route("/logout", post(login::logout))
        .route("/token", post(token::token).options(cors::preflight))
        .route("/revoke", post(revoke::revoke).options(cors::preflight))
        .route("/par", post(par::par).options(cors::preflight))
        .route("/introspect", post(introspect::introspect))
        .route("/jwks", get(jwks::serve))
        .route(
            "/.well-known/oauth-authorization-server",
            get(metadata::serve),
        );
    // The Device Authorization Grant is off by default; then these routes do not exist.
    if state.device.is_enabled() {
        forms = forms
            .route("/device_authorization", post(device::device_authorization))
            .route(
                "/device",
                get(device::device_get).post(device::device_verify),
            )
            .route("/device/login", post(device::device_login))
            .route("/device/decision", post(device::device_decision));
    }
    let forms = forms.layer(RequestBodyLimitLayer::new(max_body_bytes));
    let registration = Router::new()
        .route("/register", post(registration::register))
        .route(
            "/register/{client_id}",
            get(registration::read)
                .put(registration::update)
                .delete(registration::delete),
        );
    let mut app = forms.merge(registration);
    if state.attestation_challenges.is_some() {
        app = app.route("/challenge", post(challenge::challenge));
    }
    app.with_state(state)
        // Layers run from the last one added (outermost) to the first (innermost).
        .layer(axum::middleware::from_fn_with_state(
            config,
            security_headers::add_security_headers,
        ))
        .layer(axum::middleware::from_fn(metrics::record_http_metrics))
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(middleware::make_span)
                .on_response(middleware::on_response),
        )
        .layer(axum::middleware::from_fn_with_state(
            client_certificate_config,
            middleware::client_certificate,
        ))
        .layer(axum::middleware::from_fn_with_state(
            client_ip_config,
            middleware::client_ip,
        ))
        .layer(axum::middleware::from_fn(middleware::request_id))
}
