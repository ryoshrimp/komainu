//! Logins and login sessions, shared by `/login`, `/device/login` and `complete_login`.

use komainu_domain::{
    AuthenticationContext, AuthorizationRequest, ClientId, LoginSession, OpaqueToken, Subject,
};
use time::{Duration, OffsetDateTime};

use crate::audit::{AuditActor, AuditKind, AuditOutcome};
use crate::authorization::{AuthorizeError, LoggedIn, LoginError, NonRedirectableError};
use crate::config::LoginMode;
use crate::context::RequestContext;
use crate::deps::Dependencies;
use crate::ids::new_opaque_token;
use crate::port::{
    AuthenticatedUser, AuthenticationOutcome, LoginCredentials, StoreError, UnitOfWork,
};
use crate::support::{AuditEventExt, append_all, audit_event, truncate_chars};

/// How far in the future a reported `auth_time` may be and still count as now.
const AUTH_TIME_LEEWAY: Duration = Duration::seconds(60);

/// The user of a valid login session and how they authenticated.
pub(crate) type SignedIn = (Subject, AuthenticationContext);

/// What a login is for.
pub(crate) struct LoginTarget {
    /// The client the login is for, when there is one.
    pub(crate) client_id: Option<ClientId>,
    /// `None` for a deferred error and for a login of `/device`.
    pub(crate) request: Option<AuthorizationRequest>,
    pub(crate) now: OffsetDateTime,
}

/// Checks the password and starts a session, committing `uow`. A failure drops `uow` and
/// leaves one `login.failed` audit event in a new one.
pub(crate) async fn password_login(
    deps: &Dependencies,
    ctx: &RequestContext,
    mut uow: Box<dyn UnitOfWork>,
    target: LoginTarget,
    credentials: LoginCredentials,
) -> Result<LoggedIn, LoginError> {
    let username = Some(credentials.username.as_str());
    let outcome = deps
        .authenticator
        .authenticate(uow.as_mut(), &credentials)
        .await?;
    let reason = match outcome {
        AuthenticationOutcome::Authenticated(user) => {
            return finish_login(deps, ctx, uow, target, user, "password", username)
                .await
                // The screen must not tell an inactive user apart.
                .map_err(|error| match error {
                    LoginError::Inactive => LoginError::InvalidCredentials,
                    other => other,
                });
        }
        AuthenticationOutcome::Disabled => "disabled",
        AuthenticationOutcome::InvalidCredentials => "invalid_credentials",
    };
    drop(uow);
    audit_login_failure(deps, ctx, target.client_id.as_ref(), reason, username).await?;
    Err(LoginError::InvalidCredentials)
}

/// Checks the reported authentication; `Err` holds the message of
/// `LoginError::InvalidAuthentication`. A missing `auth_time` counts as now, except with
/// `external`: a route of your own may hold an old session of its own, so it has to say when
/// the user authenticated.
fn authentication_context(
    user: AuthenticatedUser,
    external: bool,
    now: OffsetDateTime,
) -> Result<AuthenticationContext, &'static str> {
    let auth_time = match user.auth_time {
        Some(auth_time) => auth_time,
        None if external => return Err("auth_time is required"),
        None => now,
    };
    if auth_time > now.saturating_add(AUTH_TIME_LEEWAY) {
        return Err("auth_time is in the future");
    }
    AuthenticationContext::try_new(auth_time.min(now), user.acr, user.amr)
        .map_err(|_| "amr is invalid")
}

/// The rest of a login, for an authenticated user: checks what was reported, starts the
/// session, marks the request and audits. Commits `uow`. A rejected user leaves one
/// `login.failed` audit event, with `username` when given.
pub(crate) async fn finish_login(
    deps: &Dependencies,
    ctx: &RequestContext,
    mut uow: Box<dyn UnitOfWork>,
    target: LoginTarget,
    user: AuthenticatedUser,
    method: &'static str,
    username: Option<&str>,
) -> Result<LoggedIn, LoginError> {
    let LoginTarget {
        client_id,
        request,
        now,
    } = target;
    let client_id = client_id.as_ref();
    let subject = user.subject.clone();
    let external = matches!(deps.config.login, LoginMode::External { .. });
    let authentication = match authentication_context(user, external, now) {
        Ok(authentication) => authentication,
        Err(message) => {
            drop(uow);
            audit_login_failure(deps, ctx, client_id, "invalid_authentication", username).await?;
            return Err(LoginError::InvalidAuthentication(message));
        }
    };
    if !deps.authenticator.is_active(uow.as_mut(), &subject).await? {
        drop(uow);
        audit_login_failure(deps, ctx, client_id, "disabled", username).await?;
        return Err(LoginError::Inactive);
    }
    let token = new_opaque_token(deps.random.as_ref());
    // The session lifetime counts from now, not from `auth_time`.
    let session = LoginSession::start(
        token.hash(),
        subject.clone(),
        authentication,
        now,
        deps.config.login_session_ttl,
    );
    uow.login_sessions().insert(&session).await?;
    if let Some(mut request) = request {
        request
            .complete_login(now)
            .map_err(|_| AuthorizeError::NonRedirectable(NonRedirectableError::RequestNotFound))?;
        uow.authorization_requests().update(&request).await?;
    }
    let mut event = audit_event(
        deps,
        ctx,
        AuditKind::LoginSucceeded,
        AuditOutcome::Success,
        AuditActor::User,
    )
    .subject(&subject)
    .detail("method", method);
    if let Some(client_id) = client_id {
        event = event.client(client_id);
    }
    append_all(uow.as_mut(), vec![event]).await?;
    uow.commit().await?;
    Ok(LoggedIn {
        session_token: token,
        expires_at: now.saturating_add(deps.config.login_session_ttl),
        max_age: deps.config.login_session_ttl,
    })
}

/// Records `login.failed` in its own unit of work.
async fn audit_login_failure(
    deps: &Dependencies,
    ctx: &RequestContext,
    client_id: Option<&ClientId>,
    reason: &'static str,
    username: Option<&str>,
) -> Result<(), StoreError> {
    let mut event = audit_event(
        deps,
        ctx,
        AuditKind::LoginFailed,
        AuditOutcome::Failure,
        AuditActor::User,
    )
    .detail("reason", reason);
    if let Some(username) = username {
        event = event.detail("username", truncate_chars(username, 64));
    }
    if let Some(client_id) = client_id {
        event = event.client(client_id);
    }
    let mut uow = deps.store.begin().await?;
    append_all(uow.as_mut(), vec![event]).await?;
    uow.commit().await
}

/// The user of a valid login session of an active user, and how they authenticated.
pub(crate) async fn signed_in(
    deps: &Dependencies,
    uow: &mut dyn UnitOfWork,
    session: Option<&OpaqueToken>,
    now: OffsetDateTime,
) -> Result<Option<SignedIn>, StoreError> {
    let Some(session) = session else {
        return Ok(None);
    };
    let Some(found) = uow.login_sessions().find(&session.hash()).await? else {
        return Ok(None);
    };
    if !found.is_valid_at(now) {
        return Ok(None);
    }
    let subject = found.subject().clone();
    if !deps.authenticator.is_active(uow, &subject).await? {
        return Ok(None);
    }
    Ok(Some((subject, found.authentication().clone())))
}
