use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use komainu_application::{
    AuthenticatedUser, AuthorizeError, LoggedIn, LoginCredentials, LoginError, LoginFormView,
    LoginMode, NonRedirectableError, RequestContext,
};
use komainu_domain::{AuthorizationRequestId, LoginHint, OpaqueToken, Secret};
use serde::Deserialize;
use url::Url;

use crate::authorize::{authorize_failure, redirect, with_cookie};
use crate::cookies::{self, CSRF_COOKIE, SESSION_COOKIE};
use crate::form::{Form, parse_request_id, verified_csrf};
use crate::metrics::count_login_attempt;
use crate::middleware::Ctx;
use crate::screens::{
    FormTarget, LoggedOutScreen, LoginErrorKind, LoginScreen, ScreenCtx, form_fields,
    internal_error,
};
use crate::security_headers::apply_security_headers;
use crate::state::AppState;

#[derive(Deserialize)]
pub(crate) struct LoginQuery {
    request_id: String,
}

/// `GET /login?request_id=...`.
pub(crate) async fn login_get(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    headers: HeaderMap,
    query: Result<Query<LoginQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let screens = ScreenCtx {
        state: &state,
        headers: &headers,
        request_id: &ctx.request_id,
    };
    let Some(request_id) = query
        .ok()
        .and_then(|Query(query)| parse_request_id(&query.request_id))
    else {
        return screens.bad_request(NonRedirectableError::RequestNotFound);
    };
    let Some(csrf) = cookies::token(&headers, CSRF_COOKIE) else {
        return screens.bad_request(NonRedirectableError::CsrfMismatch);
    };
    if let LoginMode::External { login_url } = state.authorization.login_mode() {
        return match state
            .authorization
            .login_form(&ctx, request_id, Some(&csrf))
            .await
        {
            Ok(_) => {
                let request_id = request_id.as_inner().to_string();
                redirect_to_login_url(login_url, &[("request_id", &request_id)])
            }
            Err(error) => authorize_failure(screens, error, None).0,
        };
    }
    login_screen(screens, &ctx, request_id, &csrf, None, None).await
}

/// `303` to the `login_url` of `LoginMode::External`, keeping its query.
pub(crate) fn redirect_to_login_url(login_url: &str, params: &[(&str, &str)]) -> Response {
    let Ok(mut url) = Url::parse(login_url) else {
        // `ApplicationConfig::validate` rejects such a value.
        tracing::error!("login_url is not a URL");
        return internal_error();
    };
    url.query_pairs_mut().extend_pairs(params);
    redirect(url.as_str())
}

/// The login screen (status 200), or the error of `login_form`. `username` is `None` on the
/// first display, which pre-fills `login_hint`.
async fn login_screen(
    screens: ScreenCtx<'_>,
    ctx: &RequestContext,
    request_id: AuthorizationRequestId,
    csrf: &OpaqueToken,
    username: Option<&str>,
    error: Option<LoginErrorKind>,
) -> Response {
    match screens
        .state
        .authorization
        .login_form(ctx, request_id, Some(csrf))
        .await
    {
        Ok(view) => {
            let request_id = request_id.as_inner().to_string();
            let action = format!("{}/login", screens.state.config.public_base_url());
            let username = username
                .or_else(|| view.login_hint.as_ref().map(LoginHint::as_str))
                .unwrap_or_default();
            let screen = LoginScreen {
                request: screens.request(),
                form: FormTarget {
                    action: &action,
                    authorization_request_id: &request_id,
                    csrf_token: csrf.expose(),
                },
                client_name: &view.client_name,
                unverified: view.unverified,
                client_id_host: view.client_id_host.as_deref(),
                redirect_host: &view.redirect_host,
                loopback_redirect: view.loopback_redirect,
                username,
                error,
            };
            screens.render_framed(StatusCode::OK, &view.frame_ancestors, |r| r.login(&screen))
        }
        Err(error) => authorize_failure(screens, error, None).0,
    }
}

/// `POST /login`.
pub(crate) async fn login_post(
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
    let not_found = || screens.bad_request(NonRedirectableError::RequestNotFound);
    let Some(form) = Form::parse(&headers, &body) else {
        return not_found();
    };
    let (Some(request_id), Some(csrf_token), Some(username), Some(password)) = (
        form.get(form_fields::REQUEST_ID),
        form.get(form_fields::CSRF_TOKEN),
        form.get(form_fields::USERNAME),
        form.get(form_fields::PASSWORD),
    ) else {
        return not_found();
    };
    let Some(request_id) = parse_request_id(request_id) else {
        return not_found();
    };
    let csrf = match verified_csrf(csrf_token, &headers) {
        Ok(csrf) => csrf,
        Err(error) => return screens.bad_request(error),
    };
    let credentials = LoginCredentials {
        username: username.to_owned(),
        password: Secret::new(password.to_owned()),
    };
    match state
        .authorization
        .login(&ctx, request_id, &csrf, credentials)
        .await
    {
        Ok(logged_in) => signed_in(&state, request_id, &logged_in),
        Err(LoginError::InvalidCredentials) => {
            count_login_attempt("invalid_credentials");
            login_screen(
                screens,
                &ctx,
                request_id,
                &csrf,
                Some(username),
                Some(LoginErrorKind::InvalidCredentials),
            )
            .await
        }
        Err(error) => login_failure(screens, error),
    }
}

/// `303` to `/authorize/resume` with the session cookie.
fn signed_in(
    state: &AppState,
    request_id: AuthorizationRequestId,
    logged_in: &LoggedIn,
) -> Response {
    count_login_attempt("success");
    let location = format!(
        "{}/authorize/resume?request_id={}",
        state.config.public_base_url(),
        request_id.as_inner()
    );
    let cookie = cookies::set(
        SESSION_COOKIE,
        logged_in.session_token.expose(),
        logged_in.max_age.whole_seconds(),
        state.config.cookie_secure(),
    );
    with_cookie(redirect(&location), cookie)
}

/// The error screen of a login that `login` and `complete_login` answer the same way.
pub(crate) fn login_failure(screens: ScreenCtx<'_>, error: LoginError) -> Response {
    count_login_attempt("error");
    match error {
        LoginError::Authorize(error) => authorize_failure(screens, error, None).0,
        LoginError::Store(error) => {
            tracing::error!(%error, "store error");
            screens.unavailable()
        }
        // `login` reports an inactive user as `InvalidCredentials` and `complete_login`'s
        // caller answers `Inactive` itself, so reaching this arm with `Inactive` is a server
        // fault.
        error @ (LoginError::InvalidCredentials
        | LoginError::Inactive
        | LoginError::InvalidAuthentication(_)) => {
            tracing::error!(%error, "login failed");
            screens.unavailable()
        }
    }
}

impl AppState {
    /// Finishes the login of a user that your own route identified
    /// (`LoginMode::External`): reads the `komainu_csrf` cookie from `headers` and, on
    /// success, answers `303` to `/authorize/resume` with the `komainu_session` cookie.
    /// Otherwise it is an error screen (`400`, `403` for an inactive user, `500`), with the
    /// security headers of the router. `user.auth_time` is required (`500` without it).
    /// `Komainu::complete_login` calls this.
    pub async fn complete_login(
        &self,
        ctx: &RequestContext,
        headers: &HeaderMap,
        request_id: AuthorizationRequestId,
        user: AuthenticatedUser,
    ) -> Response {
        let screens = ScreenCtx {
            state: self,
            headers,
            request_id: &ctx.request_id,
        };
        let mut response = match cookies::token(headers, CSRF_COOKIE) {
            None => {
                count_login_attempt("error");
                screens.bad_request(NonRedirectableError::CsrfMismatch)
            }
            Some(csrf) => match self
                .authorization
                .complete_login(ctx, request_id, &csrf, user)
                .await
            {
                Ok(logged_in) => signed_in(self, request_id, &logged_in),
                Err(LoginError::Inactive) => {
                    count_login_attempt("inactive");
                    screens.login_rejected()
                }
                Err(error) => login_failure(screens, error),
            },
        };
        apply_security_headers(&self.config, &mut response);
        response
    }

    /// `AuthorizationService::login_form` with the `komainu_csrf` cookie of `headers`, so that
    /// `login_hint` is returned only to the browser that started the request.
    ///
    /// # Errors
    ///
    /// The errors of `AuthorizationService::login_form`.
    pub async fn login_form(
        &self,
        ctx: &RequestContext,
        headers: &HeaderMap,
        request_id: AuthorizationRequestId,
    ) -> Result<LoginFormView, AuthorizeError> {
        let csrf = cookies::token(headers, CSRF_COOKIE);
        self.authorization
            .login_form(ctx, request_id, csrf.as_ref())
            .await
    }
}

/// `POST /logout`.
pub(crate) async fn logout(
    State(state): State<AppState>,
    Ctx(ctx): Ctx,
    headers: HeaderMap,
) -> Response {
    let screens = ScreenCtx {
        state: &state,
        headers: &headers,
        request_id: &ctx.request_id,
    };
    let screen = LoggedOutScreen {
        request: screens.request(),
    };
    let logged_out = || screens.render(StatusCode::OK, |r| r.logged_out(&screen));
    let delete = cookies::delete(SESSION_COOKIE, state.config.cookie_secure());
    let response = match cookies::token(&headers, SESSION_COOKIE) {
        Some(session) => match state.authorization.logout(&ctx, &session).await {
            Ok(()) => logged_out(),
            Err(error) => {
                tracing::error!(%error, "store error");
                screens.unavailable()
            }
        },
        None => logged_out(),
    };
    with_cookie(response, delete)
}
