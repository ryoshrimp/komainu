//! The browser-facing screens: the [`ScreenRenderer`] trait, its contexts and the built-in
//! English [`DefaultScreens`].

use askama::Template;
use axum::http::header::{ACCEPT_LANGUAGE, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use komainu_application::{
    AuthorizationDetailView, DeviceNetwork, DevicePrompt, NonRedirectableError, ScopeView,
};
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
    /// Device screens: the code shown on the device.
    pub const USER_CODE: &str = "user_code";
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
    /// The error screen (status 400, 403, 500 or 503).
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
    /// The login screen of `/device` (RFC 8628). The default calls [`DefaultScreens`].
    ///
    /// # Errors
    ///
    /// Returns a [`RenderError`] when the document cannot be produced.
    fn device_login(&self, screen: &DeviceLoginScreen<'_>) -> Result<String, RenderError> {
        DefaultScreens.device_login(screen)
    }
    /// The screen where the user enters the code shown on the device. The default calls
    /// [`DefaultScreens`].
    ///
    /// # Errors
    ///
    /// Returns a [`RenderError`] when the document cannot be produced.
    fn device_code(&self, screen: &DeviceCodeScreen<'_>) -> Result<String, RenderError> {
        DefaultScreens.device_code(screen)
    }
    /// The screen where the user allows or denies the device. It must show the client, the
    /// code, what is requested and the warnings; otherwise the user approves without knowing
    /// what is granted, and to whom. Offer "deny" first and do not make "allow" stand out.
    /// The default calls [`DefaultScreens`].
    ///
    /// # Errors
    ///
    /// Returns a [`RenderError`] when the document cannot be produced.
    fn device_confirm(&self, screen: &DeviceConfirmScreen<'_>) -> Result<String, RenderError> {
        DefaultScreens.device_confirm(screen)
    }
    /// The screen shown after the decision. The default calls [`DefaultScreens`].
    ///
    /// # Errors
    ///
    /// Returns a [`RenderError`] when the document cannot be produced.
    fn device_done(&self, screen: &DeviceDoneScreen<'_>) -> Result<String, RenderError> {
        DefaultScreens.device_done(screen)
    }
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
#[derive(Clone, Copy)]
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
    /// Username to pre-fill: the `login_hint` of the request on the first display (empty
    /// without one), then what the user entered. Escape it when rendering. `Debug` does not
    /// show it.
    pub username: &'a str,
    /// Set when the previous attempt failed.
    pub error: Option<LoginErrorKind>,
}

impl std::fmt::Debug for LoginScreen<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginScreen")
            .field("request", &self.request)
            .field("form", &self.form)
            .field("client_name", &self.client_name)
            .field("unverified", &self.unverified)
            .field("client_id_host", &self.client_id_host)
            .field("redirect_host", &self.redirect_host)
            .field("loopback_redirect", &self.loopback_redirect)
            .field("username", &"[REDACTED]")
            .field("error", &self.error)
            .finish()
    }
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
    /// Status komainu will send: 400, 403, 500 or 503.
    pub status: u16,
}

/// Context of the screen shown after logout.
#[non_exhaustive]
#[derive(Debug, Clone, Copy)]
pub struct LoggedOutScreen<'a> {
    /// Request facts.
    pub request: ScreenRequest<'a>,
}

/// A form of the device screens. Method is always `post`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy)]
pub struct DeviceFormTarget<'a> {
    /// Absolute URL for the `action` attribute.
    pub action: &'a str,
    /// Hidden field `csrf_token` (name: [`form_fields::CSRF_TOKEN`]).
    pub csrf_token: &'a str,
}

/// Context of the login screen of `/device`.
#[non_exhaustive]
#[derive(Clone, Copy)]
pub struct DeviceLoginScreen<'a> {
    /// Request facts.
    pub request: ScreenRequest<'a>,
    /// The form; `action` is `{base_url}/device/login`.
    pub form: DeviceFormTarget<'a>,
    /// Username to pre-fill; empty on the first display.
    pub username: &'a str,
    /// Set when the previous attempt failed.
    pub error: Option<LoginErrorKind>,
    /// When `Some`, send it back in the hidden field `user_code`
    /// ([`form_fields::USER_CODE`]).
    pub user_code: Option<&'a str>,
}

/// Does not show `user_code`.
impl std::fmt::Debug for DeviceLoginScreen<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceLoginScreen")
            .field("request", &self.request)
            .field("form", &self.form)
            .field("username", &self.username)
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

/// Context of the screen where the user enters the code.
#[non_exhaustive]
#[derive(Clone, Copy)]
pub struct DeviceCodeScreen<'a> {
    /// Request facts.
    pub request: ScreenRequest<'a>,
    /// The form; `action` is `{base_url}/device`.
    pub form: DeviceFormTarget<'a>,
    /// Value to pre-fill; empty on the first display. It can be any text the user sent.
    pub user_code: &'a str,
    /// True when `user_code` came from a link and not from the user.
    pub prefilled: bool,
    /// Set when the previous code was not accepted.
    pub error: Option<DeviceCodeErrorKind>,
}

/// Does not show `user_code`.
impl std::fmt::Debug for DeviceCodeScreen<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceCodeScreen")
            .field("request", &self.request)
            .field("form", &self.form)
            .field("prefilled", &self.prefilled)
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

/// Why the code screen shows an error.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceCodeErrorKind {
    /// Wrong, expired or already decided code.
    InvalidCode,
    /// The user entered too many wrong codes.
    TooManyAttempts {
        /// Seconds until a code is accepted again.
        retry_after_secs: u64,
    },
}

impl DeviceCodeErrorKind {
    /// The English text the default screens show.
    #[must_use]
    pub fn default_message(self) -> String {
        match self {
            Self::InvalidCode => "This code is not valid or has expired. Check the code on your device and try again.".to_owned(),
            Self::TooManyAttempts { retry_after_secs } => format!(
                "Too many wrong codes. Try again in {}.",
                minutes(retry_after_secs.div_ceil(60))
            ),
        }
    }
}

/// "1 minute" or "N minutes".
fn minutes(count: u64) -> String {
    if count == 1 {
        "1 minute".to_owned()
    } else {
        format!("{count} minutes")
    }
}

/// Context of the confirmation screen of `/device`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy)]
pub struct DeviceConfirmScreen<'a> {
    /// Request facts.
    pub request: ScreenRequest<'a>,
    /// The form; `action` is `{base_url}/device/decision`. Send back the hidden fields
    /// `csrf_token` and `user_code` (`prompt.user_code`) and `decision`.
    pub form: DeviceFormTarget<'a>,
    /// What the device asks for. Its strings are untrusted: escape them when rendering.
    pub prompt: &'a DevicePrompt,
}

/// Context of the screen shown after the decision.
#[non_exhaustive]
#[derive(Debug, Clone, Copy)]
pub struct DeviceDoneScreen<'a> {
    /// Request facts.
    pub request: ScreenRequest<'a>,
    /// Whether the user allowed the device.
    pub approved: bool,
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
    /// The sign-in could not be completed (status 403). The reason is not told apart.
    LoginRejected,
    /// Store failure or another internal error (status 500).
    TemporarilyUnavailable,
    /// The client's metadata document was rejected.
    InvalidClientMetadataDocument,
    /// The client's metadata document could not be fetched now (status 503).
    ClientMetadataUnavailable,
    /// The code of a device is expired, already decided, or not the user's.
    DeviceCodeNotFound,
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
            Self::LoginRejected => "Sign-in could not be completed.",
            Self::TemporarilyUnavailable => "Temporarily unavailable.",
            Self::InvalidClientMetadataDocument => {
                "The application's metadata could not be verified."
            }
            Self::ClientMetadataUnavailable => {
                "The application's metadata is temporarily unavailable. Please try again later."
            }
            Self::DeviceCodeNotFound => {
                "This code has expired or was already used. Please start again on your device."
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

#[derive(Template)]
#[template(path = "device_login.html")]
struct DeviceLoginPage<'a> {
    base_url: &'a str,
    csrf_token: &'a str,
    username: &'a str,
    error: Option<&'static str>,
    user_code: Option<&'a str>,
}

#[derive(Template)]
#[template(path = "device_code.html")]
struct DeviceCodePage<'a> {
    base_url: &'a str,
    csrf_token: &'a str,
    user_code: &'a str,
    prefilled: bool,
    error: Option<String>,
}

#[derive(Template)]
#[template(path = "device_confirm.html")]
struct DeviceConfirmPage<'a> {
    base_url: &'a str,
    csrf_token: &'a str,
    client_name: &'a str,
    user_code: &'a str,
    requested: String,
    different_network: bool,
    scopes: &'a [ScopeView],
    resources: &'a [String],
    authorization_details: &'a [AuthorizationDetailView],
}

#[derive(Template)]
#[template(path = "device_done.html")]
struct DeviceDonePage {
    approved: bool,
}

/// "Requested 2 minutes ago (2026-12-28 13:55 UTC) from 203.0.113.5".
fn requested_line(prompt: &DevicePrompt) -> String {
    let ago = match prompt.requested_minutes_ago {
        0 => "less than a minute".to_owned(),
        count => minutes(count),
    };
    let at = prompt.requested_at.to_offset(time::UtcOffset::UTC);
    let from = prompt
        .requested_ip
        .map_or_else(String::new, |ip| format!(" from {ip}"));
    format!(
        "Requested {ago} ago ({}-{:02}-{:02} {:02}:{:02} UTC){from}",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
    )
}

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

    fn device_login(&self, screen: &DeviceLoginScreen<'_>) -> Result<String, RenderError> {
        render(&DeviceLoginPage {
            base_url: screen.request.base_url,
            csrf_token: screen.form.csrf_token,
            username: screen.username,
            error: screen.error.map(LoginErrorKind::default_message),
            user_code: screen.user_code,
        })
    }

    fn device_code(&self, screen: &DeviceCodeScreen<'_>) -> Result<String, RenderError> {
        render(&DeviceCodePage {
            base_url: screen.request.base_url,
            csrf_token: screen.form.csrf_token,
            user_code: screen.user_code,
            prefilled: screen.prefilled,
            error: screen.error.map(DeviceCodeErrorKind::default_message),
        })
    }

    fn device_confirm(&self, screen: &DeviceConfirmScreen<'_>) -> Result<String, RenderError> {
        let prompt = screen.prompt;
        render(&DeviceConfirmPage {
            base_url: screen.request.base_url,
            csrf_token: screen.form.csrf_token,
            client_name: &prompt.client_name,
            user_code: &prompt.user_code,
            requested: requested_line(prompt),
            different_network: prompt.network == DeviceNetwork::Different,
            scopes: &prompt.scopes,
            resources: &prompt.resources,
            authorization_details: &prompt.authorization_details,
        })
    }

    fn device_done(&self, screen: &DeviceDoneScreen<'_>) -> Result<String, RenderError> {
        render(&DeviceDonePage {
            approved: screen.approved,
        })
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

    /// The error screen with `status`.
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

    /// The `403` error screen of a sign-in that cannot be completed.
    pub(crate) fn login_rejected(&self) -> Response {
        self.error(StatusCode::FORBIDDEN, ErrorKind::LoginRejected)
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
    use komainu_application::{
        AdminService, ApplicationConfig, AuthorizationService, ClientAuthentication,
        DeviceAuthorizationConfig, DeviceAuthorizationRequest, DeviceAuthorizationService,
        LoginCredentials, RegisterClient, RequestContext, ScopeDefinition, TokenService,
    };
    use komainu_domain::{
        AccessTokenFormat, AccessTokenSettings, AuthorizationSettings, ClientName, ClientType,
        GrantType, IntrospectionSettings, NewPassword, ScopeSet, ScopeToken, Secret,
        SigningAlgorithm, TokenEndpointAuthMethod, Username,
    };
    use komainu_testkit::TestEnv;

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

    #[test]
    fn login_screen_debug_hides_the_username() {
        let screen = LoginScreen {
            request: REQUEST,
            form: form("https://auth.example.com/login"),
            client_name: "App",
            unverified: false,
            client_id_host: None,
            redirect_host: "app.example",
            loopback_redirect: false,
            username: "alice@example.com",
            error: None,
        };
        let debug = format!("{screen:?}");
        assert!(!debug.contains("alice"), "{debug}");
        assert!(debug.contains("App"), "{debug}");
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

    fn device_form(action: &'static str) -> DeviceFormTarget<'static> {
        DeviceFormTarget {
            action,
            csrf_token: "csrf-1",
        }
    }

    #[test]
    fn device_login_matches_snapshot() {
        let body = DefaultScreens
            .device_login(&DeviceLoginScreen {
                request: REQUEST,
                form: device_form("https://auth.example.com/device/login"),
                username: "",
                error: None,
                user_code: Some("WDJB-MJHT"),
            })
            .unwrap();
        assert_eq!(body, include_str!("snapshots/device_login.html"));
    }

    fn device_code(user_code: &str, prefilled: bool, error: Option<DeviceCodeErrorKind>) -> String {
        DefaultScreens
            .device_code(&DeviceCodeScreen {
                request: REQUEST,
                form: device_form("https://auth.example.com/device"),
                user_code,
                prefilled,
                error,
            })
            .unwrap()
    }

    #[test]
    fn device_code_matches_snapshots() {
        assert_eq!(
            device_code("", false, None),
            include_str!("snapshots/device_code.html")
        );
        assert_eq!(
            device_code("WDJB-MJHT", true, None),
            include_str!("snapshots/device_code_link.html")
        );
        assert_eq!(
            device_code("<x>", false, Some(DeviceCodeErrorKind::InvalidCode)),
            include_str!("snapshots/device_code_invalid.html")
        );
        assert_eq!(
            device_code(
                "",
                false,
                Some(DeviceCodeErrorKind::TooManyAttempts {
                    retry_after_secs: 61
                })
            ),
            include_str!("snapshots/device_code_locked.html")
        );
        assert_eq!(
            DeviceCodeErrorKind::TooManyAttempts {
                retry_after_secs: 60
            }
            .default_message(),
            "Too many wrong codes. Try again in 1 minute."
        );
    }

    fn device_client() -> RegisterClient {
        RegisterClient {
            client_id: None,
            authorization_details_types: Vec::new(),
            name: ClientName::try_new("Example App".to_owned()).unwrap(),
            client_type: ClientType::Public,
            auth_method: TokenEndpointAuthMethod::None,
            redirect_uris: Vec::new(),
            grant_types: [GrantType::DeviceCode].into(),
            allowed_scopes: ScopeSet::parse("read").unwrap(),
            default_scopes: ScopeSet::parse("read").unwrap(),
            skip_consent: false,
            keys: None,
            allowed_origins: Vec::new(),
            frame_ancestors: Vec::new(),
            tls_client_auth_subject: None,
            security_profile: None,
            access_token: AccessTokenSettings {
                tls_client_certificate_bound: false,
                format: AccessTokenFormat::Opaque,
                audiences: Vec::new(),
                signing_alg: SigningAlgorithm::Rs256,
                dpop_bound: false,
            },
            introspection: IntrospectionSettings {
                allowed: false,
                signed_response_alg: SigningAlgorithm::Rs256,
                encryption: None,
                resources: Vec::new(),
            },
            authorization: AuthorizationSettings {
                require_pushed_requests: false,
                require_signed_request_object: false,
                response_modes: None,
                signed_response_alg: SigningAlgorithm::Es256,
            },
        }
    }

    /// A prompt from the real use case, whose fields the tests then overwrite
    /// (`DevicePrompt` cannot be built outside its crate).
    async fn prompt() -> DevicePrompt {
        let mut config = ApplicationConfig::new("https://auth.example.com")
            .with_scopes(vec![ScopeDefinition {
                name: ScopeToken::try_new("read".to_owned()).unwrap(),
                description: "Read your data".to_owned(),
            }])
            .with_allow_public_clients(true);
        config.device_authorization = Some(DeviceAuthorizationConfig::new());
        let env = TestEnv::new(config);
        let deps = env.deps.clone();
        let ctx = RequestContext {
            request_id: "test".to_owned(),
            client_ip: None,
            client_certificate: None,
        };
        let admin = AdminService::new(deps.clone());
        let client = admin
            .register_client(&ctx, device_client())
            .await
            .unwrap()
            .client
            .id;
        let password = || Secret::new("correct horse".to_owned());
        admin
            .create_user(
                &ctx,
                Username::try_new("alice".to_owned()).unwrap(),
                NewPassword::try_new(password()).unwrap(),
            )
            .await
            .unwrap();
        let service = DeviceAuthorizationService::new(
            AuthorizationService::new(deps.clone()),
            TokenService::new(deps),
        );
        let issued = service
            .authorize(
                &ctx,
                ClientAuthentication::PublicId {
                    client_id: client.as_inner().to_string(),
                },
                DeviceAuthorizationRequest::default(),
            )
            .await
            .unwrap();
        let session = service
            .login(
                &ctx,
                LoginCredentials {
                    username: "alice".to_owned(),
                    password: password(),
                },
            )
            .await
            .unwrap()
            .session_token;
        let mut prompt = service
            .verify(&ctx, Some(&session), &issued.user_code)
            .await
            .unwrap();
        prompt.client_name = "Example <App>".to_owned();
        prompt.user_code = "WDJB-MJHT".to_owned();
        prompt.scopes = vec![ScopeView {
            name: "read".into(),
            description: "Read <your> data".into(),
        }];
        prompt.requested_ip = Some("203.0.113.5".parse().unwrap());
        // 2026-12-28 13:55 UTC.
        prompt.requested_at = time::OffsetDateTime::from_unix_timestamp(1_798_466_100).unwrap();
        prompt.requested_minutes_ago = 2;
        prompt
    }

    fn device_confirm(prompt: &DevicePrompt) -> String {
        DefaultScreens
            .device_confirm(&DeviceConfirmScreen {
                request: REQUEST,
                form: device_form("https://auth.example.com/device/decision"),
                prompt,
            })
            .unwrap()
    }

    #[tokio::test]
    async fn device_confirm_matches_snapshots() {
        let mut prompt = prompt().await;
        prompt.network = DeviceNetwork::Same;
        assert_eq!(
            device_confirm(&prompt),
            include_str!("snapshots/device_confirm.html")
        );
        prompt.network = DeviceNetwork::Different;
        assert_eq!(
            device_confirm(&prompt),
            include_str!("snapshots/device_confirm_different_network.html")
        );
        prompt.network = DeviceNetwork::Unknown;
        prompt.requested_ip = None;
        prompt.requested_minutes_ago = 0;
        assert_eq!(
            device_confirm(&prompt),
            include_str!("snapshots/device_confirm_no_ip.html")
        );
        prompt.requested_minutes_ago = 1;
        prompt.resources = vec!["https://api.example.com/a".to_owned()];
        prompt.authorization_details = vec![AuthorizationDetailView {
            detail_type: "payment".into(),
            description: None,
            json: "{\n  \"type\": \"payment\",\n  \"note\": \"<b>\"\n}".into(),
        }];
        assert_eq!(
            device_confirm(&prompt),
            include_str!("snapshots/device_confirm_details.html")
        );
    }

    fn device_done(approved: bool) -> String {
        DefaultScreens
            .device_done(&DeviceDoneScreen {
                request: REQUEST,
                approved,
            })
            .unwrap()
    }

    #[test]
    fn device_done_matches_snapshots() {
        assert_eq!(
            device_done(true),
            include_str!("snapshots/device_done_approved.html")
        );
        assert_eq!(
            device_done(false),
            include_str!("snapshots/device_done_denied.html")
        );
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
