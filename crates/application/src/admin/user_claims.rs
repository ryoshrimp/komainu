//! Administration of the stored claims of resource owners. Neither claim names nor values are
//! audited.

use komainu_domain::{Subject, Username};
use serde_json::{Map, Value};

use super::{AdminError, AdminService};
use crate::audit::{AuditActor, AuditKind, AuditOutcome};
use crate::context::RequestContext;
use crate::port::{UnitOfWork, UserClaimsRecord};
use crate::support::{AuditEventExt, append_all, audit_event};
use crate::user_claims::validate_user_claims;

/// Whose claims an operation is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserClaimsOwner {
    /// A built-in user, disabled or not. [`AdminError::NotFound`] if there is none.
    User(Username),
    /// Any subject. It need not belong to a user.
    Subject(Subject),
}

impl UserClaimsOwner {
    async fn subject(&self, uow: &mut dyn UnitOfWork) -> Result<Subject, AdminError> {
        match self {
            Self::User(username) => Ok(uow
                .users()
                .find_by_username(username)
                .await?
                .ok_or(AdminError::NotFound)?
                .subject()),
            Self::Subject(subject) => Ok(subject.clone()),
        }
    }
}

impl AdminService {
    /// Replaces the claims as a whole after [`validate_user_claims`].
    pub async fn set_user_claims(
        &self,
        ctx: &RequestContext,
        owner: &UserClaimsOwner,
        claims: Map<String, Value>,
    ) -> Result<(), AdminError> {
        validate_user_claims(&claims).map_err(AdminError::InvalidUserClaims)?;
        let deps = &self.deps;
        let mut uow = deps.store.begin().await?;
        let record = UserClaimsRecord {
            subject: owner.subject(uow.as_mut()).await?,
            claims,
            updated_at: deps.clock.now(),
        };
        uow.user_claims().upsert(&record).await?;
        let audit = audit_event(
            deps,
            ctx,
            AuditKind::UserClaimsUpdated,
            AuditOutcome::Success,
            AuditActor::Admin,
        )
        .subject(&record.subject);
        append_all(uow.as_mut(), vec![audit]).await?;
        uow.commit().await?;
        Ok(())
    }

    /// The stored claims. [`AdminError::NotFound`] if there are none.
    pub async fn get_user_claims(
        &self,
        _ctx: &RequestContext,
        owner: &UserClaimsOwner,
    ) -> Result<Map<String, Value>, AdminError> {
        let mut uow = self.deps.store.begin().await?;
        let subject = owner.subject(uow.as_mut()).await?;
        let record = uow
            .user_claims()
            .find(&subject)
            .await?
            .ok_or(AdminError::NotFound)?;
        Ok(record.claims)
    }

    /// Deletes the stored claims. [`AdminError::NotFound`] if there are none.
    pub async fn delete_user_claims(
        &self,
        ctx: &RequestContext,
        owner: &UserClaimsOwner,
    ) -> Result<(), AdminError> {
        let deps = &self.deps;
        let mut uow = deps.store.begin().await?;
        let subject = owner.subject(uow.as_mut()).await?;
        if !uow.user_claims().delete(&subject).await? {
            return Err(AdminError::NotFound);
        }
        let audit = audit_event(
            deps,
            ctx,
            AuditKind::UserClaimsDeleted,
            AuditOutcome::Success,
            AuditActor::Admin,
        )
        .subject(&subject);
        append_all(uow.as_mut(), vec![audit]).await?;
        uow.commit().await?;
        Ok(())
    }
}
