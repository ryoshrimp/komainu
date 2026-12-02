use axum::body::Bytes;
use axum::extract::{Query, RawQuery, State};
use axum::http::header::{LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use komainu_application::{
    AuthorizeError, AuthorizeOutcome, AuthorizeParams, NonRedirectableError, StartResult,
};
use komainu_domain::{AuthorizationRequestId, OpaqueToken};
use serde::Deserialize;

use crate::cookies::{self, CSRF_COOKIE, SESSION_COOKIE};
use crate::form::parse_request_id;
use crate::metrics::count_authorization_request;
use crate::middleware::Ctx;
use crate::screens::{ConsentScreen, ErrorRedirectScreen, FormTarget, ScreenCtx, internal_error};
use crate::state::AppState;

/// `status` (`302` or `303`) to `location`. After a POST it is `303` (RFC 9700 section 4.12),
/// so the user agent follows with a GET and never replays the POST body.
pub(crate) fn redirect(status: StatusCode, location: &str) -> Response {
    debug_assert!(
        matches!(status, StatusCode::FOUND | StatusCode::SEE_OTHER),
        "redirect status must be 302 or 303"
    );
    match HeaderValue::from_str(location) {
        Ok(value) => (status, [(LOCATION, value)]).into_response(),
        Err(_) => internal_error(),
    }
}

pub(crate) fn with_cookie(mut response: Response, cookie: HeaderValue) -> Response {
    response.headers_mut().append(SET_COOKIE, cookie);
    response
}

pub(crate) fn login_url(state: &AppState, request_id: AuthorizationRequestId) -> String {
    format!(
        "{}/login?request_id={}",
        state.config.public_base_url(),
        request_id.as_inner()
    )
}

pub(crate) fn csrf_cookie(state: &AppState, token: &OpaqueToken) -> HeaderValue {
    cookies::set(
        CSRF_COOKIE,
        token.expose(),
        state.config.csrf_cookie_ttl().whole_seconds(),
        state.config.cookie_secure(),
    )
}

/// Converts a use case error to a response and the `komainu_authorization_requests_total`
/// result label. `request_id` turns `LoginRequired` into a redirect to the login screen.
pub(crate) fn authorize_failure(
    screens: ScreenCtx<'_>,
    error: AuthorizeError,
    request_id: Option<AuthorizationRequestId>,
) -> (Response, &'static str) {
    match error {
        AuthorizeError::NonRedirectable(NonRedirectableError::LoginRequired)
            if request_id.is_some() =>
        {
            let id = request_id.expect("checked by the guard");
            (
                redirect(screens.redirect_status, &login_url(screens.state, id)),
                "login_required",
            )
        }
        AuthorizeError::NonRedirectable(error) => (screens.bad_request(error), "error_page"),
        AuthorizeError::Redirect { location, .. } => (
            redirect(screens.redirect_status, &location),
            "redirect_error",
        ),
        AuthorizeError::ClientMetadataUnavailable => (screens.metadata_unavailable(), "error_page"),
        AuthorizeError::Store(error) => {
            tracing::error!(%error, "store error");
            (screens.unavailable(), "error_page")
        }
    }
}

/// Renders the outcome of `start` or `resume`. `csrf` is the token for the consent form;
/// `set_cookie` stores it in `komainu_csrf` (only `start` creates a new request).
fn outcome_response(
    screens: ScreenCtx<'_>,
    outcome: AuthorizeOutcome,
    csrf: Option<OpaqueToken>,
    set_cookie: bool,
) -> (Response, &'static str) {
    let state = screens.state;
    let with_csrf_cookie = |response: Response| match (&csrf, set_cookie) {
        (Some(token), true) => with_cookie(response, csrf_cookie(state, token)),
        _ => response,
    };
    match outcome {
        AuthorizeOutcome::LoginRequired { request_id } => (
            with_csrf_cookie(redirect(
                screens.redirect_status,
                &login_url(state, request_id),
            )),
            "login_required",
        ),
        AuthorizeOutcome::ConsentRequired { request_id, prompt } => {
            let Some(csrf) = csrf.as_ref() else {
                return (
                    screens.bad_request(NonRedirectableError::CsrfMismatch),
                    "error_page",
                );
            };
            let request_id = request_id.as_inner().to_string();
            let action = format!("{}/authorize/decision", state.config.public_base_url());
            let screen = ConsentScreen {
                request: screens.request(),
                form: FormTarget {
                    action: &action,
                    authorization_request_id: &request_id,
                    csrf_token: csrf.expose(),
                },
                client_name: &prompt.client_name,
                unverified: prompt.unverified,
                client_id_host: prompt.client_id_host.as_deref(),
                redirect_host: &prompt.redirect_host,
                loopback_redirect: prompt.loopback_redirect,
                scopes: &prompt.scopes,
                resources: &prompt.resources,
                authorization_details: &prompt.authorization_details,
            };
            (
                with_csrf_cookie(screens.render_framed(
                    StatusCode::OK,
                    &prompt.frame_ancestors,
                    |r| r.consent(&screen),
                )),
                "consent_required",
            )
        }
        AuthorizeOutcome::ErrorRedirectConfirmation { request_id, prompt } => {
            let Some(csrf) = csrf.as_ref() else {
                return (
                    screens.bad_request(NonRedirectableError::CsrfMismatch),
                    "error_page",
                );
            };
            let request_id = request_id.as_inner().to_string();
            let action = format!(
                "{}/authorize/error-redirect",
                state.config.public_base_url()
            );
            let screen = ErrorRedirectScreen {
                request: screens.request(),
                form: FormTarget {
                    action: &action,
                    authorization_request_id: &request_id,
                    csrf_token: csrf.expose(),
                },
                client_name: &prompt.client_name,
                redirect_host: &prompt.redirect_host,
                error: &prompt.error,
            };
            (
                with_csrf_cookie(screens.render(StatusCode::OK, |r| r.error_redirect(&screen))),
                "error_redirect_confirmation",
            )
        }
        AuthorizeOutcome::Redirect { location } => {
            (redirect(screens.redirect_status, &location), "code")
        }
    }
}

async fn start(
    state: &AppState,
    ctx: &komainu_application::RequestContext,
    headers: &HeaderMap,
    pairs: Vec<(String, String)>,
    redirect_status: StatusCode,
) -> Response {
    let screens = ScreenCtx {
        state,
        headers,
        request_id: &ctx.request_id,
        redirect_status,
    };
    let params = AuthorizeParams::from_pairs(pairs);
    let session = cookies::token(headers, SESSION_COOKIE);
    let (response, label) = match state
        .authorization
        .start(ctx, params, session.as_ref())
        .await
    {
        Ok(StartResult {
            outcome,
            csrf_token,
        }) => outcome_response(screens, outcome, csrf_token, true),
        Err(error) => authorize_failure(screens, error, None),
    };
    count_authorization_request(label);
    response
}

pub(crate) async fn authorize_get(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let pairs = form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .into_owned()
        .collect();
    start(&state, &ctx, &headers, pairs, StatusCode::FOUND).await
}

pub(crate) async fn authorize_post(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let pairs = form_urlencoded::parse(&body).into_owned().collect();
    start(&state, &ctx, &headers, pairs, StatusCode::SEE_OTHER).await
}

#[derive(Deserialize)]
pub(crate) struct ResumeQuery {
    request_id: String,
}

pub(crate) async fn resume(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    headers: HeaderMap,
    query: Result<Query<ResumeQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let screens = ScreenCtx {
        state: &state,
        headers: &headers,
        request_id: &ctx.request_id,
        redirect_status: StatusCode::FOUND,
    };
    let Some(request_id) = query
        .ok()
        .and_then(|Query(query)| parse_request_id(&query.request_id))
    else {
        count_authorization_request("error_page");
        return screens.bad_request(NonRedirectableError::RequestNotFound);
    };
    let session = cookies::token(&headers, SESSION_COOKIE);
    let csrf = cookies::token(&headers, CSRF_COOKIE);
    let (response, label) = match state
        .authorization
        .resume(&ctx, request_id, session.as_ref())
        .await
    {
        Ok(outcome) => outcome_response(screens, outcome, csrf, false),
        Err(error) => authorize_failure(screens, error, None),
    };
    count_authorization_request(label);
    response
}
