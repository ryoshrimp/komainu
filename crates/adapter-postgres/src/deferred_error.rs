//! `deferred_authorization_errors` table.

use komainu_application::{BoxFuture, DeferredAuthorizationErrorRepository, StoreError};
use komainu_domain::*;
use sqlx::postgres::PgRow;

use crate::codec::{col, hash_from_db, hash_to_db, valid};
use crate::error::map_sqlx;
use crate::uow::PgUnitOfWork;

fn from_row(row: &PgRow) -> Result<DeferredAuthorizationError, StoreError> {
    let state = col::<Option<String>>(row, "state")?
        .map(|s| valid(State::try_new(s), "deferred_authorization_errors.state"))
        .transpose()?;
    Ok(DeferredAuthorizationError::from_record(
        DeferredAuthorizationErrorRecord {
            id: AuthorizationRequestId::new(col(row, "id")?),
            client_id: valid(
                ClientId::try_new(col(row, "client_id")?),
                "deferred_authorization_errors.client_id",
            )?,
            redirect_uri: valid(
                RedirectUri::try_new(col(row, "redirect_uri")?),
                "deferred_authorization_errors.redirect_uri",
            )?,
            state,
            error: col(row, "error")?,
            error_description: col(row, "error_description")?,
            csrf_token_hash: hash_from_db(
                col(row, "csrf_token_hash")?,
                "deferred_authorization_errors.csrf_token_hash",
            )?,
            signed_response: col(row, "signed_response")?,
            created_at: col(row, "created_at")?,
            expires_at: col(row, "expires_at")?,
        },
    ))
}

impl DeferredAuthorizationErrorRepository for PgUnitOfWork {
    fn find(
        &mut self,
        id: AuthorizationRequestId,
    ) -> BoxFuture<'_, Result<Option<DeferredAuthorizationError>, StoreError>> {
        Box::pin(async move {
            let row = sqlx::query(
                "SELECT id, client_id, redirect_uri, state, error, error_description, \
                 csrf_token_hash, signed_response, created_at, expires_at \
                 FROM deferred_authorization_errors WHERE id = $1",
            )
            .bind(id.as_inner())
            .fetch_optional(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            row.as_ref().map(from_row).transpose()
        })
    }

    fn insert(
        &mut self,
        error: &DeferredAuthorizationError,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        let r = error.to_record();
        Box::pin(async move {
            sqlx::query(
                "INSERT INTO deferred_authorization_errors (id, client_id, redirect_uri, state, \
                 error, error_description, csrf_token_hash, signed_response, created_at, expires_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            )
            .bind(r.id.as_inner())
            .bind(r.client_id.as_inner())
            .bind(r.redirect_uri.as_str())
            .bind(r.state.as_ref().map(|s| s.as_inner()))
            .bind(r.error)
            .bind(r.error_description)
            .bind(hash_to_db(&r.csrf_token_hash))
            .bind(r.signed_response)
            .bind(r.created_at)
            .bind(r.expires_at)
            .execute(&mut *self.tx)
            .await
            .map(|_| ())
            .map_err(map_sqlx)
        })
    }

    fn delete(&mut self, id: AuthorizationRequestId) -> BoxFuture<'_, Result<bool, StoreError>> {
        Box::pin(async move {
            sqlx::query("DELETE FROM deferred_authorization_errors WHERE id = $1")
                .bind(id.as_inner())
                .execute(&mut *self.tx)
                .await
                .map(|done| done.rows_affected() > 0)
                .map_err(map_sqlx)
        })
    }
}
