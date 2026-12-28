//! Deletion of expired data.

use komainu_application::{BoxFuture, PurgeCounts, PurgeRepository, StoreError};
use time::OffsetDateTime;

use crate::error::map_sqlx;
use crate::uow::PgUnitOfWork;

impl PgUnitOfWork {
    async fn delete_before(
        &mut self,
        sql: &'static str,
        cutoff: OffsetDateTime,
    ) -> Result<u64, StoreError> {
        sqlx::query(sql)
            .bind(cutoff)
            .execute(&mut *self.tx)
            .await
            .map(|done| done.rows_affected())
            .map_err(map_sqlx)
    }
}

impl PurgeRepository for PgUnitOfWork {
    fn purge_expired(
        &mut self,
        cutoff: OffsetDateTime,
    ) -> BoxFuture<'_, Result<PurgeCounts, StoreError>> {
        Box::pin(async move {
            // Children first: grants go last, once nothing references them.
            let authorization_codes = self
                .delete_before(
                    "DELETE FROM authorization_codes WHERE expires_at <= $1",
                    cutoff,
                )
                .await?;
            // Before the grants they point at.
            let pre_authorized_codes = self
                .delete_before(
                    "DELETE FROM pre_authorized_codes WHERE expires_at <= $1",
                    cutoff,
                )
                .await?;
            // Attempts first: verifying a user_code locks them before the device authorization,
            // and the opposite order here could deadlock with it.
            let user_code_attempts = self
                .delete_before(
                    "DELETE FROM user_code_attempts WHERE window_ends_at <= $1",
                    cutoff,
                )
                .await?;
            let device_authorizations = self
                .delete_before(
                    "DELETE FROM device_authorizations WHERE expires_at <= $1",
                    cutoff,
                )
                .await?;
            let access_tokens = self
                .delete_before("DELETE FROM access_tokens WHERE expires_at <= $1", cutoff)
                .await?;
            let refresh_tokens = self
                .delete_before("DELETE FROM refresh_tokens WHERE expires_at <= $1", cutoff)
                .await?;
            let authorization_requests = self
                .delete_before(
                    "DELETE FROM authorization_requests WHERE expires_at <= $1",
                    cutoff,
                )
                .await?;
            let deferred_authorization_errors = self
                .delete_before(
                    "DELETE FROM deferred_authorization_errors WHERE expires_at <= $1",
                    cutoff,
                )
                .await?;
            let pushed_authorization_requests = self
                .delete_before(
                    "DELETE FROM pushed_authorization_requests WHERE retain_until <= $1",
                    cutoff,
                )
                .await?;
            let login_sessions = self
                .delete_before("DELETE FROM login_sessions WHERE expires_at <= $1", cutoff)
                .await?;
            let grants = self
                .delete_before(
                    "DELETE FROM grants g WHERE g.created_at <= $1 \
                     AND NOT EXISTS (SELECT 1 FROM access_tokens t WHERE t.grant_id = g.id) \
                     AND NOT EXISTS (SELECT 1 FROM refresh_tokens t WHERE t.grant_id = g.id) \
                     AND NOT EXISTS (SELECT 1 FROM authorization_codes c WHERE c.grant_id = g.id) \
                     AND NOT EXISTS (SELECT 1 FROM pre_authorized_codes c WHERE c.grant_id = g.id) \
                     AND NOT EXISTS (SELECT 1 FROM device_authorizations d WHERE d.grant_id = g.id)",
                    cutoff,
                )
                .await?;
            let used_assertions = self
                .delete_before("DELETE FROM used_assertions WHERE expires_at < $1", cutoff)
                .await?;
            // Deleted clients go last: remove everything that refers to them first. The
            // audit log keeps its `client_id` text and is left alone.
            macro_rules! delete_of_deleted_clients {
                ($table:literal) => {
                    sqlx::query(concat!(
                        "DELETE FROM ",
                        $table,
                        " WHERE client_id IN \
                         (SELECT id FROM clients WHERE status = 'deleted' AND deleted_at <= $1)"
                    ))
                    .bind(cutoff)
                    .execute(&mut *self.tx)
                    .await
                    .map_err(map_sqlx)?
                };
            }
            delete_of_deleted_clients!("authorization_codes");
            // A code bound to nobody can still point at a grant of a deleted client.
            sqlx::query(
                "DELETE FROM pre_authorized_codes WHERE client_id IN \
                 (SELECT id FROM clients WHERE status = 'deleted' AND deleted_at <= $1) \
                 OR grant_id IN (SELECT g.id FROM grants g JOIN clients c ON c.id = g.client_id \
                 WHERE c.status = 'deleted' AND c.deleted_at <= $1)",
            )
            .bind(cutoff)
            .execute(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            delete_of_deleted_clients!("device_authorizations");
            delete_of_deleted_clients!("access_tokens");
            delete_of_deleted_clients!("refresh_tokens");
            delete_of_deleted_clients!("authorization_requests");
            delete_of_deleted_clients!("deferred_authorization_errors");
            delete_of_deleted_clients!("pushed_authorization_requests");
            delete_of_deleted_clients!("consents");
            sqlx::query(
                "DELETE FROM grants WHERE client_id IN \
                 (SELECT id FROM clients WHERE status = 'deleted' AND deleted_at <= $1)",
            )
            .bind(cutoff)
            .execute(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            let clients = self
                .delete_before(
                    "DELETE FROM clients WHERE status = 'deleted' AND deleted_at <= $1",
                    cutoff,
                )
                .await?;
            Ok(PurgeCounts {
                authorization_requests,
                deferred_authorization_errors,
                pushed_authorization_requests,
                authorization_codes,
                pre_authorized_codes,
                device_authorizations,
                user_code_attempts,
                access_tokens,
                refresh_tokens,
                login_sessions,
                grants,
                used_assertions,
                clients,
            })
        })
    }

    fn purge_audit_events(
        &mut self,
        cutoff: OffsetDateTime,
    ) -> BoxFuture<'_, Result<u64, StoreError>> {
        Box::pin(self.delete_before("DELETE FROM audit_events WHERE occurred_at <= $1", cutoff))
    }
}
