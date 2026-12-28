//! Password login and login sessions, shared by `/login` and `/device/login`.

use komainu_domain::{ClientId, LoginSession, OpaqueToken, Subject};
use time::OffsetDateTime;

use crate::audit::{AuditActor, AuditKind, AuditOutcome};
use crate::authorization::{LoggedIn, LoginError};
use crate::context::RequestContext;
use crate::deps::Dependencies;
use crate::ids::new_opaque_token;
use crate::port::{AuthenticationOutcome, LoginCredentials, StoreError, UnitOfWork};
use crate::support::{AuditEventExt, append_all, audit_event, truncate_chars};

/// Checks the password and starts a session, committing `uow`. A failure drops `uow` and is
/// audited in a new one. `client_id` is the client the login is for, when there is one.
pub(crate) async fn password_login(
    deps: &Dependencies,
    ctx: &RequestContext,
    mut uow: Box<dyn UnitOfWork>,
    client_id: Option<&ClientId>,
    credentials: LoginCredentials,
) -> Result<LoggedIn, LoginError> {
    let now = deps.clock.now();
    let outcome = deps
        .authenticator
        .authenticate(uow.as_mut(), &credentials)
        .await?;
    let subject = match outcome {
        AuthenticationOutcome::Authenticated(subject) => subject,
        failed => {
            drop(uow);
            let reason = match failed {
                AuthenticationOutcome::Disabled => "disabled",
                _ => "invalid_credentials",
            };
            let mut event = audit_event(
                deps,
                ctx,
                AuditKind::LoginFailed,
                AuditOutcome::Failure,
                AuditActor::User,
            )
            .detail("reason", reason)
            .detail("username", truncate_chars(&credentials.username, 64));
            if let Some(client_id) = client_id {
                event = event.client(client_id);
            }
            let mut audit_uow = deps.store.begin().await?;
            append_all(audit_uow.as_mut(), vec![event]).await?;
            audit_uow.commit().await?;
            return Err(LoginError::InvalidCredentials);
        }
    };
    let token = new_opaque_token(deps.random.as_ref());
    let session = LoginSession::start(
        token.hash(),
        subject.clone(),
        now,
        deps.config.login_session_ttl,
    );
    uow.login_sessions().insert(&session).await?;
    let mut event = audit_event(
        deps,
        ctx,
        AuditKind::LoginSucceeded,
        AuditOutcome::Success,
        AuditActor::User,
    )
    .subject(&subject);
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

/// The subject of a valid login session of an active user.
pub(crate) async fn session_subject(
    deps: &Dependencies,
    uow: &mut dyn UnitOfWork,
    session: Option<&OpaqueToken>,
    now: OffsetDateTime,
) -> Result<Option<Subject>, StoreError> {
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
    Ok(Some(subject))
}
