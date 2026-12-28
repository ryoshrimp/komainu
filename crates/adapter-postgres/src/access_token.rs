//! `access_tokens` table.

use komainu_application::{AccessTokenRepository, BoxFuture, StoreError};
use komainu_domain::*;

use crate::codec::{
    col, details_from_db, details_to_db, hash_from_db, hash_to_db, jkt_from_db, jkt_to_db,
    resources_from_db, resources_to_db, scope_from_db, scope_to_db, valid, x5t_from_db, x5t_to_db,
};
use crate::error::map_sqlx;
use crate::uow::PgUnitOfWork;

impl AccessTokenRepository for PgUnitOfWork {
    fn find(&mut self, id: &TokenHash) -> BoxFuture<'_, Result<Option<AccessToken>, StoreError>> {
        let id = *id;
        Box::pin(async move {
            let row = sqlx::query(
                "SELECT id, grant_id, client_id, subject, scope, audiences, \
                 authorization_details, issued_at, expires_at, dpop_jkt, x5t_s256, jti \
                 FROM access_tokens WHERE id = $1",
            )
            .bind(hash_to_db(&id))
            .fetch_optional(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            row.map(|row| {
                let subject = col::<Option<String>>(&row, "subject")?
                    .map(|s| valid(Subject::try_new(s), "access_tokens.subject"))
                    .transpose()?;
                Ok(AccessToken::from_record(AccessTokenRecord {
                    dpop_jkt: jkt_from_db(col(&row, "dpop_jkt")?, "access_tokens.dpop_jkt")?,
                    x5t_s256: x5t_from_db(col(&row, "x5t_s256")?, "access_tokens.x5t_s256")?,
                    id: hash_from_db(col(&row, "id")?, "access_tokens.id")?,
                    grant_id: GrantId::new(col(&row, "grant_id")?),
                    client_id: valid(
                        ClientId::try_new(col(&row, "client_id")?),
                        "access_tokens.client_id",
                    )?,
                    subject,
                    scope: scope_from_db(col(&row, "scope")?, "access_tokens.scope")?,
                    audiences: resources_from_db(
                        col(&row, "audiences")?,
                        "access_tokens.audiences",
                    )?,
                    authorization_details: details_from_db(
                        col(&row, "authorization_details")?,
                        "access_tokens.authorization_details",
                    )?,
                    issued_at: col(&row, "issued_at")?,
                    expires_at: col(&row, "expires_at")?,
                    jti: col(&row, "jti")?,
                }))
            })
            .transpose()
        })
    }

    fn insert(&mut self, token: &AccessToken) -> BoxFuture<'_, Result<(), StoreError>> {
        let r = token.to_record();
        Box::pin(async move {
            sqlx::query(
                "INSERT INTO access_tokens (id, grant_id, client_id, subject, scope, issued_at, \
                 expires_at, audiences, authorization_details, dpop_jkt, x5t_s256, jti) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
            )
            .bind(hash_to_db(&r.id))
            .bind(r.grant_id.as_inner())
            .bind(r.client_id.as_inner())
            .bind(r.subject.as_ref().map(|s| s.as_inner()))
            .bind(scope_to_db(&r.scope))
            .bind(r.issued_at)
            .bind(r.expires_at)
            .bind(resources_to_db(&r.audiences))
            .bind(details_to_db(&r.authorization_details))
            .bind(jkt_to_db(&r.dpop_jkt))
            .bind(x5t_to_db(&r.x5t_s256))
            .bind(r.jti.as_deref())
            .execute(&mut *self.tx)
            .await
            .map(|_| ())
            .map_err(map_sqlx)
        })
    }
}
