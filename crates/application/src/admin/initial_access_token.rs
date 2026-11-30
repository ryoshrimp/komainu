//! Administration of initial access tokens (RFC 7591 §1.2).

use komainu_domain::{
    InitialAccessToken, InitialAccessTokenId, InitialAccessTokenStatus, NewInitialAccessToken,
    OpaqueToken,
};
use time::OffsetDateTime;

use super::{AdminError, AdminService};
use crate::audit::{AuditActor, AuditKind, AuditOutcome};
use crate::context::RequestContext;
use crate::ids::{new_opaque_token, new_uuid_v7};
use crate::port::ListPage;
use crate::support::{AuditEventExt, append_all, audit_event};

/// Input of [`AdminService::issue_initial_access_token`].
#[derive(Debug, Clone)]
pub struct IssueInitialAccessToken {
    /// 1 to 100 characters.
    pub label: String,
    pub expires_at: Option<OffsetDateTime>,
    /// `Some` must be 1 or more.
    pub max_uses: Option<u32>,
}

/// Read model of an initial access token. Never contains the token or its hash.
#[derive(Debug, Clone)]
pub struct InitialAccessTokenView {
    pub id: InitialAccessTokenId,
    pub label: String,
    pub uses: u32,
    pub max_uses: Option<u32>,
    pub expires_at: Option<OffsetDateTime>,
    pub status: InitialAccessTokenStatus,
    pub created_at: OffsetDateTime,
    pub revoked_at: Option<OffsetDateTime>,
}

impl InitialAccessTokenView {
    fn of(token: &InitialAccessToken) -> Self {
        Self {
            id: token.id(),
            label: token.label().to_owned(),
            uses: token.uses(),
            max_uses: token.max_uses(),
            expires_at: token.expires_at(),
            status: token.status(),
            created_at: token.created_at(),
            revoked_at: token.revoked_at(),
        }
    }
}

/// Result of [`AdminService::issue_initial_access_token`].
#[derive(Debug)]
pub struct IssuedInitialAccessToken {
    pub view: InitialAccessTokenView,
    /// Shown once; only the hash is stored.
    pub token: OpaqueToken,
}

impl AdminService {
    /// Issues an initial access token. The plaintext is returned once.
    pub async fn issue_initial_access_token(
        &self,
        ctx: &RequestContext,
        input: IssueInitialAccessToken,
    ) -> Result<IssuedInitialAccessToken, AdminError> {
        let deps = &self.deps;
        let token = new_opaque_token(deps.random.as_ref());
        let id = InitialAccessTokenId::new(new_uuid_v7(deps.clock.as_ref(), deps.random.as_ref()));
        let record = InitialAccessToken::issue(
            NewInitialAccessToken {
                id,
                token_hash: token.hash(),
                label: input.label,
                expires_at: input.expires_at,
                max_uses: input.max_uses,
            },
            deps.clock.now(),
        )?;
        let mut uow = deps.store.begin().await?;
        uow.initial_access_tokens().insert(&record).await?;
        let event = audit_event(
            deps,
            ctx,
            AuditKind::InitialAccessTokenIssued,
            AuditOutcome::Success,
            AuditActor::Admin,
        )
        .detail("initial_access_token_id", id.to_string());
        append_all(uow.as_mut(), vec![event]).await?;
        uow.commit().await?;
        Ok(IssuedInitialAccessToken {
            view: InitialAccessTokenView::of(&record),
            token,
        })
    }

    /// In ascending ID order.
    pub async fn list_initial_access_tokens(
        &self,
        _ctx: &RequestContext,
        page: ListPage<InitialAccessTokenId>,
    ) -> Result<Vec<InitialAccessTokenView>, AdminError> {
        let page = ListPage {
            limit: page.limit.clamp(1, 1000),
            ..page
        };
        let mut uow = self.deps.store.begin().await?;
        let tokens = uow.initial_access_tokens().list(&page).await?;
        Ok(tokens.iter().map(InitialAccessTokenView::of).collect())
    }

    /// [`AdminError::NotFound`] when absent, [`AdminError::Conflict`] when already revoked.
    pub async fn revoke_initial_access_token(
        &self,
        ctx: &RequestContext,
        id: InitialAccessTokenId,
    ) -> Result<(), AdminError> {
        let deps = &self.deps;
        let mut uow = deps.store.begin().await?;
        let mut token = uow
            .initial_access_tokens()
            .find_for_update(id)
            .await?
            .ok_or(AdminError::NotFound)?;
        if token.status() == InitialAccessTokenStatus::Revoked {
            return Err(AdminError::Conflict);
        }
        token.revoke(deps.clock.now())?;
        uow.initial_access_tokens().update(&token).await?;
        let event = audit_event(
            deps,
            ctx,
            AuditKind::InitialAccessTokenRevoked,
            AuditOutcome::Success,
            AuditActor::Admin,
        )
        .detail("initial_access_token_id", id.to_string());
        append_all(uow.as_mut(), vec![event]).await?;
        uow.commit().await?;
        Ok(())
    }
}
