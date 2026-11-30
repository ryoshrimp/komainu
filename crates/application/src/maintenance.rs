//! Housekeeping: purging expired data and readiness checks.

use crate::audit::{AuditActor, AuditKind, AuditOutcome};
use crate::context::RequestContext;
use crate::deps::Dependencies;
use crate::port::{PurgeCounts, StoreError};
use crate::support::{AuditEventExt, append_all, audit_event};

/// Number of rows removed by [`MaintenanceService::purge_expired`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PurgeReport {
    pub counts: PurgeCounts,
    pub audit_events: u64,
    /// Unused dynamic clients marked as deleted (see `RegistrationPolicy::unused_client_ttl`).
    pub unused_clients_deleted: u64,
    /// Unused metadata document clients physically deleted (see
    /// `ClientMetadataDocumentPolicy::unused_client_ttl`).
    pub unused_metadata_document_clients_deleted: u64,
}

#[derive(Clone)]
pub struct MaintenanceService {
    deps: Dependencies,
}

impl MaintenanceService {
    pub fn new(deps: Dependencies) -> Self {
        Self { deps }
    }

    /// One unit of work. Data older than `purge_grace` and audit events older than
    /// `audit_retention` are deleted.
    ///
    /// When `RegistrationPolicy::unused_client_ttl` is `Some`, dynamic clients that were never
    /// used and are older than the TTL are first marked as deleted. Each one gets a
    /// `client.deleted` audit event with actor `system` and detail `reason = unused`. They hold
    /// no grants, so nothing is revoked.
    ///
    /// When the metadata document policy is enabled and its `unused_client_ttl` is `Some`
    /// (independent of the registration policy), never-used metadata document clients older
    /// than the TTL are physically deleted with the rows that refer to them. Each one gets a
    /// `client.deleted` audit event with actor `system` and details `reason = unused` and
    /// `origin = metadata_document`. Nothing else writes an audit event.
    ///
    /// A cutoff that would overflow the date range skips that deletion (nothing is that old).
    pub async fn purge_expired(&self, ctx: &RequestContext) -> Result<PurgeReport, StoreError> {
        let deps = &self.deps;
        let now = deps.clock.now();
        let mut uow = deps.store.begin().await?;
        let mut unused_clients_deleted = 0;
        if let Some(cutoff) = deps
            .config
            .registration
            .unused_client_ttl
            .and_then(|ttl| now.checked_sub(ttl))
        {
            let ids = uow.clients().delete_unused_dynamic(cutoff, now).await?;
            unused_clients_deleted = ids.len() as u64;
            let events = ids
                .iter()
                .map(|id| {
                    audit_event(
                        deps,
                        ctx,
                        AuditKind::ClientDeleted,
                        AuditOutcome::Success,
                        AuditActor::System,
                    )
                    .client(id)
                    .detail("reason", "unused")
                })
                .collect();
            append_all(uow.as_mut(), events).await?;
        }
        let mut unused_metadata_document_clients_deleted = 0;
        let cimd = &deps.config.client_metadata_document;
        if let (true, Some(cutoff)) = (
            cimd.enabled,
            cimd.unused_client_ttl.and_then(|ttl| now.checked_sub(ttl)),
        ) {
            let ids = uow
                .clients()
                .delete_unused_metadata_document(cutoff)
                .await?;
            unused_metadata_document_clients_deleted = ids.len() as u64;
            let events = ids
                .iter()
                .map(|id| {
                    audit_event(
                        deps,
                        ctx,
                        AuditKind::ClientDeleted,
                        AuditOutcome::Success,
                        AuditActor::System,
                    )
                    .client(id)
                    .detail("reason", "unused")
                    .detail("origin", "metadata_document")
                })
                .collect();
            append_all(uow.as_mut(), events).await?;
        }
        let counts = match now.checked_sub(deps.config.purge_grace) {
            Some(cutoff) => uow.purge().purge_expired(cutoff).await?,
            None => PurgeCounts::default(),
        };
        let audit_events = match now.checked_sub(deps.config.audit_retention) {
            Some(cutoff) => uow.purge().purge_audit_events(cutoff).await?,
            None => 0,
        };
        uow.commit().await?;
        Ok(PurgeReport {
            counts,
            audit_events,
            unused_clients_deleted,
            unused_metadata_document_clients_deleted,
        })
    }

    /// Readiness check (`UnitOfWorkFactory::ping`).
    pub async fn check_ready(&self) -> Result<(), StoreError> {
        self.deps.store.ping().await
    }
}
