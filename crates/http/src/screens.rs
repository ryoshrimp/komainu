//! The browser-facing screens: the [`ScreenRenderer`] trait, its contexts and the built-in
//! English [`DefaultScreens`].

use askama::Template;
use axum::http::header::{ACCEPT_LANGUAGE, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use komainu_application::{AuthorizationDetailView, NonRedirectableError, ScopeView};
use komainu_domain::Origin;

use crate::security_headers::FrameAncestors;
use crate::state::AppState;

/// Names of the form fields the screens must send back.
pub mod form_fields {
    /// Hidden field with the authorization request id.
    pub const REQUEST_ID: &str = "request_id";
    /// Hidden field with the CSRF token.
    pub const CSRF_TOKEN: &str = "csrf_token";
    /// Login form: the user name.
    pub const USERNAME: &str = "username";
    /// Login form: the password.
    pub const PASSWORD: &str = "password";
    /// Consent form: the decision.
    pub const DECISION: &str = "decision";
    /// Value of [`DECISION`] to approve.
    pub const DECISION_APPROVE: &str = "approve";
    /// Value of [`DECISION`] to deny.
    pub const DECISION_DENY: &str = "deny";
}

/// Renders the HTML documents of the browser-facing screens.
///
/// komainu decides the status code, headers and cookies; an implementation only returns
/// the body. It must HTML-escape every string it takes from a context; a template engine with
/// automatic escaping, such as askama, is recommended over building strings by hand.
/// Methods are called synchronously inside async handlers, so they must not block or do heavy
/// work.
pub trait ScreenRenderer: Send + Sync + 'static {
    /// The login screen.
    ///
    /// # Errors
    ///
    /// Returns a [`RenderError`] when the document cannot be produced.
    fn login(&self, screen: &LoginScreen<'_>) -> Result<String, RenderError>;
    /// The consent screen. It must show `authorization_details` to the user; otherwise the user
    /// approves without knowing what is granted.
    ///
    /// # Errors
    ///
    /// Returns a [`RenderError`] when the document cannot be produced.
    fn consent(&self, screen: &ConsentScreen<'_>) -> Result<String, RenderError>;
    /// The screen that asks the user before an error is redirected to an unverified
    /// (dynamically registered) client. The default calls [`DefaultScreens`].
    ///
    /// # Errors
    ///
    /// Returns a [`RenderError`] when the document cannot be produced.
    fn error_redirect(&self, screen: &ErrorRedirectScreen<'_>) -> Result<String, RenderError> {
        DefaultScreens.error_redirect(screen)
    }
    /// The error screen (status 400 or 500).
    ///
    /// # Errors
    ///
    /// Returns a [`RenderError`] when the document cannot be produced.
    fn error(&self, screen: &ErrorScreen<'_>) -> Result<String, RenderError>;
    /// The screen shown after logout.
    ///
    /// # Errors
    ///
    /// Returns a [`RenderError`] when the document cannot be produced.
    fn logged_out(&self, screen: &LoggedOutScreen<'_>) -> Result<String, RenderError>;
}

/// Facts about the request that every screen receives.
#[non_exhaustive]
#[derive(Debug, Clone, Copy)]
pub struct ScreenRequest<'a> {
    /// Raw value of the `Accept-Language` header; `None` when absent or when
    /// `HeaderValue::to_str` fails.
    pub accept_language: Option<&'a str>,
    /// `HttpConfig::public_base_url`, without a trailing `/`.
    pub base_url: &'a str,
    /// The request id that komainu logs and returns in `x-request-id` (for support pages).
    pub request_id: &'a str,
}

/// A form the screen must render as-is.
#[non_exhaustive]
#[derive(Debug, Clone, Copy)]
pub struct FormTarget<'a> {
    /// Absolute URL for the `action` attribute. Method is always `post`.
    pub action: &'a str,
    /// Hidden field `request_id` (name: [`form_fields::REQUEST_ID`]).
    pub authorization_request_id: &'a str,
    /// Hidden field `csrf_token` (name: [`form_fields::CSRF_TOKEN`]).
    pub csrf_token: &'a str,
}

/// Context of the login screen.
#[non_exhaustive]
#[derive(Debug, Clone, Copy)]
pub struct LoginScreen<'a> {
    /// Request facts.
    pub request: ScreenRequest<'a>,
    /// The form; `action` is `{base_url}/login`.
    pub form: FormTarget<'a>,
    /// Display name of the client.
    pub client_name: &'a str,
    /// True when the client registered itself (RFC 7591) or is a client ID metadata document
    /// client, so its name is self-asserted.
    pub unverified: bool,
    /// Host of the client ID URL; `Some` only for client ID metadata document clients.
    pub client_id_host: Option<&'a str>,
    /// Host of the redirect URI (`host:port` for a non-default port, the scheme name for a
    /// private-use scheme).
    pub redirect_host: &'a str,
    /// True when `unverified` is true and the redirect URI is a loopback URI (`http` with
    /// `localhost`, `127.0.0.1` or `[::1]`), so any program on the user's device could
    /// receive the response. The default screens then show an extra warning. Always false
    /// when `unverified` is false.
    pub loopback_redirect: bool,
    /// Username to pre-fill; empty on the first display.
    pub username: &'a str,
    /// Set when the previous attempt failed.
    pub error: Option<LoginErrorKind>,
}

/// Context of the consent screen.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct ConsentScreen<'a> {
    /// Request facts.
    pub request: ScreenRequest<'a>,
    /// The form; `action` is `{base_url}/authorize/decision`.
    pub form: FormTarget<'a>,
    /// Display name of the client.
    pub client_name: &'a str,
    /// True when the client registered itself (RFC 7591) or is a client ID metadata document
    /// client, so its name is self-asserted.
    pub unverified: bool,
    /// Host of the client ID URL; `Some` only for client ID metadata document clients.
    pub client_id_host: Option<&'a str>,
    /// Host of the redirect URI (`host:port` for a non-default port, the scheme name for a
    /// private-use scheme).
    pub redirect_host: &'a str,
    /// True when `unverified` is true and the redirect URI is a loopback URI (`http` with
    /// `localhost`, `127.0.0.1` or `[::1]`), so any program on the user's device could
    /// receive the response. The default screens then show an extra warning. Always false
    /// when `unverified` is false.
    pub loopback_redirect: bool,
    /// Requested scopes, sorted by name.
    pub scopes: &'a [ScopeView],
    /// Target resources (RFC 8707): the request order, or the allow list order when omitted.
    /// Empty when there are none. The `locations` of `authorization_details` are appended.
    pub resources: &'a [String],
    /// The requested `authorization_details` elements (RFC 9396), in order. Empty when there
    /// are none. A custom screen must show these to the user: without them the user would
    /// approve without knowing what is granted. `json` is untrusted: escape it when rendering.
    pub authorization_details: &'a [AuthorizationDetailView],
}

/// Context of the screen that asks before an error is redirected to an unverified client.
#[non_exhaustive]
#[derive(Debug, Clone, Copy)]
pub struct ErrorRedirectScreen<'a> {
    /// Request facts.
    pub request: ScreenRequest<'a>,
    /// The form; `action` is `{base_url}/authorize/error-redirect`.
    pub form: FormTarget<'a>,
    /// Display name of the client (self-asserted).
    pub client_name: &'a str,
    /// Host of the redirect URI the error would be sent to.
    pub redirect_host: &'a str,
    /// The `error` code, e.g. `invalid_scope`.
    pub error: &'a str,
}

/// Context of the error screen.
#[non_exhaustive]
#[derive(Debug, Clone, Copy)]
pub struct ErrorScreen<'a> {
    /// Request facts.
    pub request: ScreenRequest<'a>,
    /// What went wrong.
    pub kind: ErrorKind,
    /// Status komainu will send: 400 or 500.
    pub status: u16,
}

/// Context of the screen shown after logout.
#[non_exhaustive]
#[derive(Debug, Clone, Copy)]
pub struct LoggedOutScreen<'a> {
    /// Request facts.
    pub request: ScreenRequest<'a>,
}

/// Why the login screen shows an error.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginErrorKind {
    /// Wrong username or password.
    InvalidCredentials,
}

impl LoginErrorKind {
    /// The English text the default screens show.
    #[must_use]
    pub fn default_message(self) -> &'static str {
        match self {
            Self::InvalidCredentials => "Invalid username or password.",
        }
    }
}

/// Why the error screen is shown.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// `client_id` or `redirect_uri` was sent more than once.
    DuplicateParameter,
    /// `client_id` is missing.
    MissingClientId,
    /// The client is unknown.
    UnknownClient,
    /// `redirect_uri` is malformed.
    InvalidRedirectUri,
    /// `redirect_uri` does not match a registered value.
    RedirectUriMismatch,
    /// `redirect_uri` is required but missing.
    MissingRedirectUri,
    /// `redirect_uri` has a private-use scheme, which this server does not allow.
    RedirectUriSchemeNotAllowed,
    /// The authorization request is unknown, expired or already used.
    RequestNotFound,
    /// `request_uri` is invalid, expired or already used.
    InvalidRequestUri,
    /// The CSRF token does not match.
    CsrfMismatch,
    /// The user has to sign in again.
    LoginRequired,
    /// Store failure or another internal error (status 500).
    TemporarilyUnavailable,
    /// The client's metadata document was rejected.
    InvalidClientMetadataDocument,
    /// The client's metadata document could not be fetched now (status 503).
    ClientMetadataUnavailable,
}

impl ErrorKind {
    /// The English text the default screens show.
    #[must_use]
    pub fn default_message(self) -> &'static str {
        match self {
            Self::DuplicateParameter => "The request contains duplicated parameters.",
            Self::MissingClientId => "client_id is missing.",
            Self::UnknownClient => "Unknown client.",
            Self::InvalidRedirectUri => "redirect_uri is invalid.",
            Self::RedirectUriMismatch => "redirect_uri does not match a registered URI.",
            Self::MissingRedirectUri => "redirect_uri is required for this client.",
            Self::RedirectUriSchemeNotAllowed => {
                "The redirect_uri scheme is not allowed by this server."
            }
            Self::RequestNotFound => {
                "This authorization request has expired or was already used. Please start again from the application."
            }
            Self::InvalidRequestUri => "The request_uri is invalid, expired or already used.",
            Self::CsrfMismatch => "The form has expired. Please start again from the application.",
            Self::LoginRequired => "Please sign in again.",
            Self::TemporarilyUnavailable => "Temporarily unavailable.",
            Self::InvalidClientMetadataDocument => {
                "The application's metadata could not be verified."
            }
            Self::ClientMetadataUnavailable => {
                "The application's metadata is temporarily unavailable. Please try again later."
            }
        }
    }
}

impl From<NonRedirectableError> for ErrorKind {
    fn from(error: NonRedirectableError) -> Self {
        match error {
            NonRedirectableError::DuplicateParameter => Self::DuplicateParameter,
            NonRedirectableError::MissingClientId => Self::MissingClientId,
            NonRedirectableError::UnknownClient => Self::UnknownClient,
            NonRedirectableError::InvalidRedirectUri => Self::InvalidRedirectUri,
            NonRedirectableError::RedirectUriMismatch => Self::RedirectUriMismatch,
            NonRedirectableError::MissingRedirectUri => Self::MissingRedirectUri,
            NonRedirectableError::RedirectUriSchemeNotAllowed => Self::RedirectUriSchemeNotAllowed,
            NonRedirectableError::RequestNotFound => Self::RequestNotFound,
            NonRedirectableError::InvalidRequestUri => Self::InvalidRequestUri,
            NonRedirectableError::CsrfMismatch => Self::CsrfMismatch,
            NonRedirectableError::LoginRequired => Self::LoginRequired,
            NonRedirectableError::InvalidClientMetadataDocument => {
                Self::InvalidClientMetadataDocument
            }
        }
    }
}

/// A failure inside a [`ScreenRenderer`]. Logged by komainu, never shown to the user.
#[derive(Debug)]
pub struct RenderError(Box<dyn std::error::Error + Send + Sync>);

impl RenderError {
    /// Wraps the cause of the failure.
    pub fn new(source: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self(source.into())
    }
}

impl std::fmt::Display for RenderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "failed to render a screen: {}", self.0)
    }
}

impl std::error::Error for RenderError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.0.as_ref())
    }
}

#[derive(Template)]
#[template(path = "login.html")]
struct LoginPage<'a> {
    /// `public_base_url`, used for the form action.
    base_url: &'a str,
    client_name: &'a str,
    unverified: bool,
    client_id_host: Option<&'a str>,
    redirect_host: &'a str,
    loopback_redirect: bool,
    request_id: &'a str,
    csrf_token: &'a str,
    username: &'a str,
    error: Option<&'static str>,
}

#[derive(Template)]
#[template(path = "consent.html")]
struct ConsentPage<'a> {
    base_url: &'a str,
    client_name: &'a str,
    unverified: bool,
    client_id_host: Option<&'a str>,
    redirect_host: &'a str,
    loopback_redirect: bool,
    scopes: &'a [ScopeView],
    resources: &'a [String],
    authorization_details: &'a [AuthorizationDetailView],
    request_id: &'a str,
    csrf_token: &'a str,
}

#[derive(Template)]
#[template(path = "error_redirect.html")]
struct ErrorRedirectPage<'a> {
    base_url: &'a str,
    client_name: &'a str,
    redirect_host: &'a str,
    error: &'a str,
    request_id: &'a str,
    csrf_token: &'a str,
}

#[derive(Template)]
#[template(path = "error.html")]
struct ErrorPage {
    message: &'static str,
}

#[derive(Template)]
#[template(path = "logged_out.html")]
struct LoggedOutPage;

fn render<T: Template>(page: &T) -> Result<String, RenderError> {
    page.render().map_err(RenderError::new)
}

/// The built-in English screens (askama templates under `crates/http/templates`).
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultScreens;

impl ScreenRenderer for DefaultScreens {
    fn login(&self, screen: &LoginScreen<'_>) -> Result<String, RenderError> {
        render(&LoginPage {
            base_url: screen.request.base_url,
            client_name: screen.client_name,
            unverified: screen.unverified,
            client_id_host: screen.client_id_host,
            redirect_host: screen.redirect_host,
            loopback_redirect: screen.loopback_redirect,
            request_id: screen.form.authorization_request_id,
            csrf_token: screen.form.csrf_token,
            username: screen.username,
            error: screen.error.map(LoginErrorKind::default_message),
        })
    }

    fn consent(&self, screen: &ConsentScreen<'_>) -> Result<String, RenderError> {
        render(&ConsentPage {
            base_url: screen.request.base_url,
            client_name: screen.client_name,
            unverified: screen.unverified,
            client_id_host: screen.client_id_host,
            redirect_host: screen.redirect_host,
            loopback_redirect: screen.loopback_redirect,
            scopes: screen.scopes,
            resources: screen.resources,
            authorization_details: screen.authorization_details,
            request_id: screen.form.authorization_request_id,
            csrf_token: screen.form.csrf_token,
        })
    }

    fn error_redirect(&self, screen: &ErrorRedirectScreen<'_>) -> Result<String, RenderError> {
        render(&ErrorRedirectPage {
            base_url: screen.request.base_url,
            client_name: screen.client_name,
            redirect_host: screen.redirect_host,
            error: screen.error,
            request_id: screen.form.authorization_request_id,
            csrf_token: screen.form.csrf_token,
        })
    }

    fn error(&self, screen: &ErrorScreen<'_>) -> Result<String, RenderError> {
        render(&ErrorPage {
            message: screen.kind.default_message(),
        })
    }

    fn logged_out(&self, _screen: &LoggedOutScreen<'_>) -> Result<String, RenderError> {
        render(&LoggedOutPage)
    }
}

/// The 500 sent when a renderer fails (or a `Location` cannot be built).
pub(crate) fn internal_error() -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        [(CONTENT_TYPE, "text/plain; charset=utf-8")],
        "Internal Server Error",
    )
        .into_response()
}

/// What a handler needs to build a [`ScreenRequest`] and call the renderer.
#[derive(Clone, Copy)]
pub(crate) struct ScreenCtx<'a> {
    pub state: &'a AppState,
    pub headers: &'a HeaderMap,
    pub request_id: &'a str,
    /// Status of a redirect this handler returns: `303` after a POST, `302` after a GET.
    pub redirect_status: StatusCode,
}

impl<'a> ScreenCtx<'a> {
    pub(crate) fn request(&self) -> ScreenRequest<'a> {
        ScreenRequest {
            accept_language: self
                .headers
                .get(ACCEPT_LANGUAGE)
                .and_then(|value| value.to_str().ok()),
            base_url: self.state.config.public_base_url(),
            request_id: self.request_id,
        }
    }

    /// Calls the renderer and builds the HTML response with `status`.
    pub(crate) fn render(
        &self,
        status: StatusCode,
        f: impl FnOnce(&dyn ScreenRenderer) -> Result<String, RenderError>,
    ) -> Response {
        match f(self.state.screens.as_ref()) {
            Ok(body) => {
                (status, [(CONTENT_TYPE, "text/html; charset=utf-8")], body).into_response()
            }
            Err(error) => {
                tracing::error!(error = %error, "failed to render a screen");
                internal_error()
            }
        }
    }

    /// Like [`render`](Self::render), and attaches [`FrameAncestors`] to a successful response
    /// when `frame_ancestors` is not empty.
    pub(crate) fn render_framed(
        &self,
        status: StatusCode,
        frame_ancestors: &[Origin],
        f: impl FnOnce(&dyn ScreenRenderer) -> Result<String, RenderError>,
    ) -> Response {
        let mut response = self.render(status, f);
        if !frame_ancestors.is_empty() && response.status() == status {
            response
                .extensions_mut()
                .insert(FrameAncestors(frame_ancestors.to_vec()));
        }
        response
    }

    /// The error screen with `status` (400 or 500).
    pub(crate) fn error(&self, status: StatusCode, kind: ErrorKind) -> Response {
        let screen = ErrorScreen {
            request: self.request(),
            kind,
            status: status.as_u16(),
        };
        self.render(status, |r| r.error(&screen))
    }

    /// The `400` error screen of a non-redirectable error.
    pub(crate) fn bad_request(&self, error: NonRedirectableError) -> Response {
        self.error(StatusCode::BAD_REQUEST, ErrorKind::from(error))
    }

    /// The `503` error screen of a client metadata document that cannot be fetched now.
    pub(crate) fn metadata_unavailable(&self) -> Response {
        self.error(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorKind::ClientMetadataUnavailable,
        )
    }

    /// The `500` error screen of a store failure.
    pub(crate) fn unavailable(&self) -> Response {
        self.error(
            StatusCode::INTERNAL_SERVER_ERROR,
            ErrorKind::TemporarilyUnavailable,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUEST: ScreenRequest<'static> = ScreenRequest {
        accept_language: None,
        base_url: "https://auth.example.com",
        request_id: "http-1",
    };

    fn form(action: &'static str) -> FormTarget<'static> {
        FormTarget {
            action,
            authorization_request_id: "req-1",
            csrf_token: "csrf-1",
        }
    }

    fn login(username: &'static str, error: Option<LoginErrorKind>) -> String {
        DefaultScreens
            .login(&LoginScreen {
                request: REQUEST,
                form: form("https://auth.example.com/login"),
                client_name: "Example <App>",
                unverified: false,
                client_id_host: None,
                redirect_host: "app.example",
                loopback_redirect: false,
                username,
                error,
            })
            .unwrap()
    }

    #[test]
    fn login_matches_snapshot() {
        assert_eq!(login("", None), include_str!("snapshots/login.html"));
    }

    #[test]
    fn login_error_matches_snapshot() {
        assert_eq!(
            login("alice", Some(LoginErrorKind::InvalidCredentials)),
            include_str!("snapshots/login_error.html")
        );
    }

    #[test]
    fn consent_matches_snapshot() {
        let scopes = [
            ScopeView {
                name: "read".into(),
                description: "Read your data".into(),
            },
            ScopeView {
                name: "write".into(),
                description: "Write & delete".into(),
            },
        ];
        let body = DefaultScreens
            .consent(&ConsentScreen {
                request: REQUEST,
                form: form("https://auth.example.com/authorize/decision"),
                client_name: "Example <App>",
                unverified: false,
                client_id_host: None,
                redirect_host: "app.example",
                loopback_redirect: false,
                scopes: &scopes,
                resources: &[],
                authorization_details: &[],
            })
            .unwrap();
        assert_eq!(body, include_str!("snapshots/consent.html"));
    }

    #[test]
    fn consent_with_resources_matches_snapshot() {
        let scopes = [ScopeView {
            name: "read".into(),
            description: "Read your data".into(),
        }];
        let resources = [
            "https://api.example.com/a".to_owned(),
            "https://b.example.com".to_owned(),
        ];
        let body = DefaultScreens
            .consent(&ConsentScreen {
                request: REQUEST,
                form: form("https://auth.example.com/authorize/decision"),
                client_name: "Example <App>",
                unverified: false,
                client_id_host: None,
                redirect_host: "app.example",
                loopback_redirect: false,
                scopes: &scopes,
                resources: &resources,
                authorization_details: &[],
            })
            .unwrap();
        assert_eq!(body, include_str!("snapshots/consent_resources.html"));
    }

    #[test]
    fn consent_with_authorization_details_matches_snapshot() {
        let scopes = [ScopeView {
            name: "read".into(),
            description: "Read your data".into(),
        }];
        let details = [
            AuthorizationDetailView {
                detail_type: "payment".into(),
                description: Some("Make a payment".into()),
                json: "{\n  \"type\": \"payment\",\n  \"note\": \"<b>\"\n}".into(),
            },
            AuthorizationDetailView {
                detail_type: "account".into(),
                description: None,
                json: "{\n  \"type\": \"account\"\n}".into(),
            },
        ];
        let body = DefaultScreens
            .consent(&ConsentScreen {
                request: REQUEST,
                form: form("https://auth.example.com/authorize/decision"),
                client_name: "Example <App>",
                unverified: false,
                client_id_host: None,
                redirect_host: "app.example",
                loopback_redirect: false,
                scopes: &scopes,
                resources: &[],
                authorization_details: &details,
            })
            .unwrap();
        assert_eq!(
            body,
            include_str!("snapshots/consent_authorization_details.html")
        );
    }

    #[test]
    fn error_matches_snapshot() {
        let body = DefaultScreens
            .error(&ErrorScreen {
                request: REQUEST,
                kind: ErrorKind::from(NonRedirectableError::CsrfMismatch),
                status: 400,
            })
            .unwrap();
        assert_eq!(body, include_str!("snapshots/error.html"));
    }

    #[test]
    fn logged_out_matches_snapshot() {
        let body = DefaultScreens
            .logged_out(&LoggedOutScreen { request: REQUEST })
            .unwrap();
        assert_eq!(body, include_str!("snapshots/logged_out.html"));
    }

    #[test]
    fn unverified_login_matches_snapshot() {
        let body = DefaultScreens
            .login(&LoginScreen {
                request: REQUEST,
                form: form("https://auth.example.com/login"),
                client_name: "Example <App>",
                unverified: true,
                client_id_host: None,
                redirect_host: "app.example:8443",
                loopback_redirect: false,
                username: "",
                error: None,
            })
            .unwrap();
        assert_eq!(body, include_str!("snapshots/login_unverified.html"));
    }

    #[test]
    fn unverified_consent_matches_snapshot() {
        let scopes = [ScopeView {
            name: "read".into(),
            description: "Read your data".into(),
        }];
        let body = DefaultScreens
            .consent(&ConsentScreen {
                request: REQUEST,
                form: form("https://auth.example.com/authorize/decision"),
                client_name: "Example <App>",
                unverified: true,
                client_id_host: None,
                redirect_host: "com.example.app",
                loopback_redirect: false,
                scopes: &scopes,
                resources: &[],
                authorization_details: &[],
            })
            .unwrap();
        assert_eq!(body, include_str!("snapshots/consent_unverified.html"));
    }

    #[test]
    fn metadata_document_login_matches_snapshot() {
        let body = DefaultScreens
            .login(&LoginScreen {
                request: REQUEST,
                form: form("https://auth.example.com/login"),
                client_name: "Example <App>",
                unverified: true,
                client_id_host: Some("app.example"),
                redirect_host: "app.example:8443",
                loopback_redirect: false,
                username: "",
                error: None,
            })
            .unwrap();
        assert_eq!(body, include_str!("snapshots/login_metadata_document.html"));
    }

    #[test]
    fn metadata_document_consent_matches_snapshot() {
        let scopes = [ScopeView {
            name: "read".into(),
            description: "Read your data".into(),
        }];
        let body = DefaultScreens
            .consent(&ConsentScreen {
                request: REQUEST,
                form: form("https://auth.example.com/authorize/decision"),
                client_name: "Example <App>",
                unverified: true,
                client_id_host: Some("app.example"),
                redirect_host: "app.example:8443",
                loopback_redirect: false,
                scopes: &scopes,
                resources: &[],
                authorization_details: &[],
            })
            .unwrap();
        assert_eq!(
            body,
            include_str!("snapshots/consent_metadata_document.html")
        );
    }

    #[test]
    fn error_redirect_matches_snapshot() {
        let body = DefaultScreens
            .error_redirect(&ErrorRedirectScreen {
                request: REQUEST,
                form: form("https://auth.example.com/authorize/error-redirect"),
                client_name: "Example <App>",
                redirect_host: "app.example",
                error: "invalid_scope",
            })
            .unwrap();
        assert_eq!(body, include_str!("snapshots/error_redirect.html"));
    }

    #[test]
    fn loopback_login_matches_snapshot() {
        let body = DefaultScreens
            .login(&LoginScreen {
                request: REQUEST,
                form: form("https://auth.example.com/login"),
                client_name: "Example <App>",
                unverified: true,
                client_id_host: Some("app.example"),
                redirect_host: "127.0.0.1:3000",
                loopback_redirect: true,
                username: "",
                error: None,
            })
            .unwrap();
        assert_eq!(body, include_str!("snapshots/login_loopback.html"));
    }

    #[test]
    fn loopback_consent_matches_snapshot() {
        let scopes = [ScopeView {
            name: "read".into(),
            description: "Read your data".into(),
        }];
        let body = DefaultScreens
            .consent(&ConsentScreen {
                request: REQUEST,
                form: form("https://auth.example.com/authorize/decision"),
                client_name: "Example <App>",
                unverified: true,
                client_id_host: Some("app.example"),
                redirect_host: "127.0.0.1:3000",
                loopback_redirect: true,
                scopes: &scopes,
                resources: &[],
                authorization_details: &[],
            })
            .unwrap();
        assert_eq!(body, include_str!("snapshots/consent_loopback.html"));
    }

    #[test]
    fn redirect_uri_scheme_not_allowed_has_its_own_message() {
        let kind = ErrorKind::from(NonRedirectableError::RedirectUriSchemeNotAllowed);
        assert_eq!(kind, ErrorKind::RedirectUriSchemeNotAllowed);
        assert_eq!(
            kind.default_message(),
            "The redirect_uri scheme is not allowed by this server."
        );
    }
}
