//! The Device Authorization Grant (RFC 8628): `POST /device_authorization` and the screens of
//! `/device`.

use axum::Json;
use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::header::RETRY_AFTER;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use komainu_application::{
    DeviceAuthorizationRequest, DeviceAuthorizationResponse, DeviceVerificationError,
    LoginCredentials, LoginError, RequestContext, TokenError,
};
use komainu_domain::{OpaqueToken, Secret, UserCode};
use serde::Serialize;

use crate::authorize::{redirect, with_cookie};
use crate::client_auth::client_authentication_with_extensions;
use crate::cookies::{self, DEVICE_CSRF_COOKIE, SESSION_COOKIE};
use crate::form::{Form, is_form_content_type, secrets_match, split_client_credentials};
use crate::metrics::{
    count_device_authorization_request, count_device_verification, count_login_attempt,
};
use crate::middleware::Ctx;
use crate::oauth_error::{apply_headers, token_error_response, token_headers};
use crate::screens::{
    DeviceCodeErrorKind, DeviceCodeScreen, DeviceConfirmScreen, DeviceDoneScreen, DeviceFormTarget,
    DeviceLoginScreen, ErrorKind, LoginErrorKind, ScreenCtx, form_fields,
};
use crate::state::AppState;

/// Characters of a rejected `user_code` that are put back into the input.
const MAX_ECHOED_CODE_CHARS: usize = 64;
/// The length of the value of `komainu_device_csrf`: 32 bytes in base64url.
const LOGIN_CSRF_LENGTH: usize = 43;

#[derive(Serialize)]
struct Body<'a> {
    device_code: &'a str,
    user_code: &'a str,
    verification_uri: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    verification_uri_complete: Option<&'a str>,
    expires_in: u64,
    interval: u32,
}

fn failure(error: &TokenError) -> Response {
    if let TokenError::Server(source) = error {
        tracing::error!(error = %source, "device authorization endpoint store error");
    }
    count_device_authorization_request(error.code());
    token_error_response(error)
}

fn success(issued: &DeviceAuthorizationResponse) -> Response {
    count_device_authorization_request("success");
    let body = Body {
        device_code: issued.device_code.expose(),
        user_code: &issued.user_code,
        verification_uri: &issued.verification_uri,
        verification_uri_complete: issued.verification_uri_complete.as_deref(),
        expires_in: issued.expires_in,
        interval: issued.interval,
    };
    let mut response = Json(body).into_response();
    apply_headers(&mut response, token_headers());
    response
}

/// `POST /device_authorization`.
pub(crate) async fn device_authorization(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !is_form_content_type(&headers) {
        return failure(&TokenError::InvalidRequest);
    }
    let (credentials, rest) = split_client_credentials(&body);
    let Some(credentials) = credentials else {
        return failure(&TokenError::InvalidRequest);
    };
    let authentication = match client_authentication_with_extensions(
        &headers,
        credentials,
        &rest,
        &state.extension_credential_names,
    ) {
        Ok(authentication) => authentication,
        Err(error) => return failure(&error),
    };
    let request = DeviceAuthorizationRequest::from_pairs(rest);
    match state.device.authorize(&ctx, authentication, request).await {
        Ok(issued) => success(&issued),
        Err(error) => failure(&error),
    }
}

/// A `user_code` from a query or a hidden field that may be carried to the code screen, in the
/// form "WDJB-MJHT". Anything else is dropped.
fn carried_code(state: &AppState, raw: Option<&str>) -> Option<String> {
    if !state.device.accepts_prefilled_code() {
        return None;
    }
    UserCode::parse(raw?).ok().map(|code| code.formatted())
}

/// `{base_url}/device`, with the carried code if there is one. A formatted code needs no
/// encoding.
fn device_url(state: &AppState, code: Option<&str>) -> String {
    let base = state.config.public_base_url();
    match code {
        Some(code) => format!("{base}/device?user_code={code}"),
        None => format!("{base}/device"),
    }
}

/// The value of `komainu_device_csrf`, if it has the form of one the server makes.
fn login_csrf_cookie(headers: &HeaderMap) -> Option<OpaqueToken> {
    cookies::token(headers, DEVICE_CSRF_COOKIE).filter(|token| {
        let value = token.expose();
        value.len() == LOGIN_CSRF_LENGTH
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

/// The login screen (status 200), which sets or renews `komainu_device_csrf`.
fn login_screen(
    screens: ScreenCtx<'_>,
    csrf: &OpaqueToken,
    username: &str,
    error: Option<LoginErrorKind>,
    user_code: Option<&str>,
) -> Response {
    let config = &screens.state.config;
    let action = format!("{}/device/login", config.public_base_url());
    let screen = DeviceLoginScreen {
        request: screens.request(),
        form: DeviceFormTarget {
            action: &action,
            csrf_token: csrf.expose(),
        },
        username,
        error,
        user_code,
    };
    let response = screens.render(StatusCode::OK, |r| r.device_login(&screen));
    let cookie = cookies::set(
        DEVICE_CSRF_COOKIE,
        csrf.expose(),
        config.csrf_cookie_ttl().whole_seconds(),
        config.cookie_secure(),
    );
    with_cookie(response, cookie)
}

fn code_screen(
    screens: ScreenCtx<'_>,
    status: StatusCode,
    session: &OpaqueToken,
    user_code: &str,
    prefilled: bool,
    error: Option<DeviceCodeErrorKind>,
) -> Response {
    let action = device_url(screens.state, None);
    let csrf_token = screens.state.device.csrf_token(session);
    let screen = DeviceCodeScreen {
        request: screens.request(),
        form: DeviceFormTarget {
            action: &action,
            csrf_token: &csrf_token,
        },
        user_code,
        prefilled,
        error,
    };
    screens.render(status, |r| r.device_code(&screen))
}

/// `GET /device`. A code in the query only fills the input: it is never looked up here.
pub(crate) async fn device_get(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let screens = ScreenCtx {
        state: &state,
        headers: &headers,
        request_id: &ctx.request_id,
    };
    let query = Form::from_query(query.as_deref().unwrap_or_default());
    let code = carried_code(&state, query.get(form_fields::USER_CODE));
    let session = cookies::token(&headers, SESSION_COOKIE);
    match state.device.is_signed_in(session.as_ref()).await {
        Ok(true) => {}
        Ok(false) => {
            let csrf =
                login_csrf_cookie(&headers).unwrap_or_else(|| state.device.new_login_csrf_token());
            return login_screen(screens, &csrf, "", None, code.as_deref());
        }
        Err(error) => {
            tracing::error!(%error, "store error");
            return screens.unavailable();
        }
    }
    // `is_signed_in` is true only with a session.
    let Some(session) = session else {
        return screens.unavailable();
    };
    code_screen(
        screens,
        StatusCode::OK,
        &session,
        code.as_deref().unwrap_or_default(),
        code.is_some(),
        None,
    )
}

/// `POST /device/login`.
pub(crate) async fn device_login(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let screens = ScreenCtx {
        state: &state,
        headers: &headers,
        request_id: &ctx.request_id,
    };
    let bad_form = || screens.error(StatusCode::BAD_REQUEST, ErrorKind::DeviceCodeNotFound);
    let Some(form) = Form::parse(&headers, &body) else {
        return bad_form();
    };
    let csrf = login_csrf_cookie(&headers).filter(|cookie| {
        form.get(form_fields::CSRF_TOKEN)
            .is_some_and(|value| secrets_match(cookie.expose(), value))
    });
    let Some(csrf) = csrf else {
        return screens.error(StatusCode::BAD_REQUEST, ErrorKind::CsrfMismatch);
    };
    let (Some(username), Some(password)) = (
        form.get(form_fields::USERNAME),
        form.get(form_fields::PASSWORD),
    ) else {
        return bad_form();
    };
    let code = carried_code(&state, form.get(form_fields::USER_CODE));
    let credentials = LoginCredentials {
        username: username.to_owned(),
        password: Secret::new(password.to_owned()),
    };
    match state.device.login(&ctx, credentials).await {
        Ok(logged_in) => {
            count_login_attempt("success");
            let secure = state.config.cookie_secure();
            let session = cookies::set(
                SESSION_COOKIE,
                logged_in.session_token.expose(),
                logged_in.max_age.whole_seconds(),
                secure,
            );
            let response = redirect(&device_url(&state, code.as_deref()));
            with_cookie(
                with_cookie(response, session),
                cookies::delete(DEVICE_CSRF_COOKIE, secure),
            )
        }
        Err(LoginError::InvalidCredentials) => {
            count_login_attempt("invalid_credentials");
            login_screen(
                screens,
                &csrf,
                username,
                Some(LoginErrorKind::InvalidCredentials),
                code.as_deref(),
            )
        }
        Err(error) => {
            count_login_attempt("error");
            tracing::error!(%error, "device login failed");
            screens.unavailable()
        }
    }
}

/// The checks shared by the forms of a signed-in user, in this order: the shape of the body,
/// the session, the CSRF token. `Err` is the response to send (boxed for its size).
async fn signed_in_form(
    screens: ScreenCtx<'_>,
    body: &Bytes,
) -> Result<(Form, OpaqueToken), Box<Response>> {
    let reject = |kind: ErrorKind| {
        count_device_verification("error");
        Box::new(screens.error(StatusCode::BAD_REQUEST, kind))
    };
    let Some(form) = Form::parse(screens.headers, body) else {
        return Err(reject(ErrorKind::DeviceCodeNotFound));
    };
    let device = &screens.state.device;
    let session = cookies::token(screens.headers, SESSION_COOKIE);
    match device.is_signed_in(session.as_ref()).await {
        Ok(true) => {}
        Ok(false) => return Err(Box::new(sign_in_again(screens.state))),
        Err(error) => {
            count_device_verification("error");
            tracing::error!(%error, "store error");
            return Err(Box::new(screens.unavailable()));
        }
    }
    let Some(session) = session else {
        return Err(Box::new(sign_in_again(screens.state)));
    };
    let expected = device.csrf_token(&session);
    if !form
        .get(form_fields::CSRF_TOKEN)
        .is_some_and(|value| secrets_match(&expected, value))
    {
        return Err(reject(ErrorKind::CsrfMismatch));
    }
    Ok((form, session))
}

fn sign_in_again(state: &AppState) -> Response {
    count_device_verification("login_required");
    redirect(&device_url(state, None))
}

/// The responses to the errors that `verify` and `decide` share.
fn verification_failure(screens: ScreenCtx<'_>, error: &DeviceVerificationError) -> Response {
    if matches!(error, DeviceVerificationError::LoginRequired) {
        return sign_in_again(screens.state);
    }
    count_device_verification("error");
    tracing::error!(%error, "device verification failed");
    screens.unavailable()
}

/// `POST /device`: looks up the code and shows the confirmation screen.
pub(crate) async fn device_verify(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let screens = ScreenCtx {
        state: &state,
        headers: &headers,
        request_id: &ctx.request_id,
    };
    let (form, session) = match signed_in_form(screens, &body).await {
        Ok(checked) => checked,
        Err(response) => return *response,
    };
    let Some(user_code) = form.get(form_fields::USER_CODE) else {
        count_device_verification("error");
        return screens.error(StatusCode::BAD_REQUEST, ErrorKind::DeviceCodeNotFound);
    };
    verify(screens, &ctx, &session, user_code).await
}

async fn verify(
    screens: ScreenCtx<'_>,
    ctx: &RequestContext,
    session: &OpaqueToken,
    user_code: &str,
) -> Response {
    let device = &screens.state.device;
    match device.verify(ctx, Some(session), user_code).await {
        Ok(prompt) => {
            count_device_verification("confirm");
            let action = format!("{}/device/decision", screens.state.config.public_base_url());
            let csrf_token = device.csrf_token(session);
            let screen = DeviceConfirmScreen {
                request: screens.request(),
                form: DeviceFormTarget {
                    action: &action,
                    csrf_token: &csrf_token,
                },
                prompt: &prompt,
            };
            screens.render(StatusCode::OK, |r| r.device_confirm(&screen))
        }
        Err(DeviceVerificationError::InvalidCode) => {
            count_device_verification("invalid_code");
            let echoed: String = user_code.chars().take(MAX_ECHOED_CODE_CHARS).collect();
            code_screen(
                screens,
                StatusCode::OK,
                session,
                &echoed,
                false,
                Some(DeviceCodeErrorKind::InvalidCode),
            )
        }
        Err(DeviceVerificationError::TooManyAttempts { retry_after }) => {
            count_device_verification("too_many_attempts");
            // Rounded up, so that a retry after this many seconds is accepted.
            let retry_after_secs = retry_after.whole_seconds().unsigned_abs()
                + u64::from(retry_after.subsec_nanoseconds() > 0);
            let mut response = code_screen(
                screens,
                StatusCode::TOO_MANY_REQUESTS,
                session,
                "",
                false,
                Some(DeviceCodeErrorKind::TooManyAttempts { retry_after_secs }),
            );
            response
                .headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from(retry_after_secs));
            response
        }
        Err(error) => verification_failure(screens, &error),
    }
}

/// `POST /device/decision`.
pub(crate) async fn device_decision(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let screens = ScreenCtx {
        state: &state,
        headers: &headers,
        request_id: &ctx.request_id,
    };
    let (form, session) = match signed_in_form(screens, &body).await {
        Ok(checked) => checked,
        Err(response) => return *response,
    };
    let approve = match form.get(form_fields::DECISION) {
        Some(form_fields::DECISION_APPROVE) => Some(true),
        Some(form_fields::DECISION_DENY) => Some(false),
        _ => None,
    };
    let (Some(user_code), Some(approve)) = (form.get(form_fields::USER_CODE), approve) else {
        count_device_verification("error");
        return screens.error(StatusCode::BAD_REQUEST, ErrorKind::DeviceCodeNotFound);
    };
    match state
        .device
        .decide(&ctx, Some(&session), user_code, approve)
        .await
    {
        Ok(()) => {
            count_device_verification(if approve { "approved" } else { "denied" });
            let screen = DeviceDoneScreen {
                request: screens.request(),
                approved: approve,
            };
            screens.render(StatusCode::OK, |r| r.device_done(&screen))
        }
        Err(DeviceVerificationError::InvalidCode) => {
            count_device_verification("invalid_code");
            screens.error(StatusCode::BAD_REQUEST, ErrorKind::DeviceCodeNotFound)
        }
        Err(error) => verification_failure(screens, &error),
    }
}
