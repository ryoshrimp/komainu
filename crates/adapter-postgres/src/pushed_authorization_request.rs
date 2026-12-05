//! `pushed_authorization_requests` table.

use komainu_application::{BoxFuture, PushedAuthorizationRequestRepository, StoreError};
use komainu_domain::*;
use sqlx::postgres::PgRow;
use sqlx::types::Json;

use crate::codec::{
    col, hash_from_db, hash_to_db, issuer_state_from_db, issuer_state_to_db, valid,
};
use crate::error::map_sqlx;
use crate::uow::PgUnitOfWork;

fn from_row(row: &PgRow) -> Result<PushedAuthorizationRequest, StoreError> {
    // A value that is not an array of `[name, value]` pairs fails to decode here.
    let Json(parameters) = col::<Json<Vec<(String, String)>>>(row, "parameters")?;
    Ok(PushedAuthorizationRequest::from_record(
        PushedAuthorizationRequestRecord {
            request_uri_hash: hash_from_db(
                col(row, "request_uri_hash")?,
                "pushed_authorization_requests.request_uri_hash",
            )?,
            client_id: valid(
                ClientId::try_new(col(row, "client_id")?),
                "pushed_authorization_requests.client_id",
            )?,
            parameters,
            issuer_state: issuer_state_from_db(
                col(row, "issuer_state")?,
                "pushed_authorization_requests.issuer_state",
            )?,
            created_at: col(row, "created_at")?,
            expires_at: col(row, "expires_at")?,
        },
    ))
}

impl PushedAuthorizationRequestRepository for PgUnitOfWork {
    fn insert(
        &mut self,
        request: &PushedAuthorizationRequest,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        let r = request.to_record();
        Box::pin(async move {
            sqlx::query(
                "INSERT INTO pushed_authorization_requests (request_uri_hash, client_id, \
                 parameters, issuer_state, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(hash_to_db(&r.request_uri_hash))
            .bind(r.client_id.as_inner())
            .bind(Json(r.parameters))
            .bind(issuer_state_to_db(&r.issuer_state))
            .bind(r.created_at)
            .bind(r.expires_at)
            .execute(&mut *self.tx)
            .await
            .map(|_| ())
            .map_err(map_sqlx)
        })
    }

    fn take(
        &mut self,
        request_uri_hash: &TokenHash,
    ) -> BoxFuture<'_, Result<Option<PushedAuthorizationRequest>, StoreError>> {
        let hash = *request_uri_hash;
        Box::pin(async move {
            let row = sqlx::query(
                "DELETE FROM pushed_authorization_requests WHERE request_uri_hash = $1 \
                 RETURNING request_uri_hash, client_id, parameters, issuer_state, created_at, expires_at",
            )
            .bind(hash_to_db(&hash))
            .fetch_optional(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            row.as_ref().map(from_row).transpose()
        })
    }
}
