//! `user_claims` table.

use komainu_application::{BoxFuture, StoreError, UserClaimsRecord, UserClaimsRepository};
use komainu_domain::Subject;
use serde_json::Value;
use sqlx::postgres::PgRow;

use crate::codec::{col, valid};
use crate::error::{corrupted, map_sqlx};
use crate::uow::PgUnitOfWork;

fn from_row(row: &PgRow) -> Result<UserClaimsRecord, StoreError> {
    let Value::Object(claims) = col(row, "claims")? else {
        return Err(corrupted("user_claims.claims"));
    };
    Ok(UserClaimsRecord {
        subject: valid(
            Subject::try_new(col(row, "subject")?),
            "user_claims.subject",
        )?,
        claims,
        updated_at: col(row, "updated_at")?,
    })
}

impl UserClaimsRepository for PgUnitOfWork {
    fn find(
        &mut self,
        subject: &Subject,
    ) -> BoxFuture<'_, Result<Option<UserClaimsRecord>, StoreError>> {
        let subject = subject.as_inner().clone();
        Box::pin(async move {
            let row = sqlx::query(
                "SELECT subject, claims, updated_at FROM user_claims WHERE subject = $1",
            )
            .bind(subject)
            .fetch_optional(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            row.as_ref().map(from_row).transpose()
        })
    }

    fn upsert(&mut self, record: &UserClaimsRecord) -> BoxFuture<'_, Result<(), StoreError>> {
        let r = record.clone();
        Box::pin(async move {
            sqlx::query(
                "INSERT INTO user_claims (subject, claims, updated_at) VALUES ($1, $2, $3) \
                 ON CONFLICT (subject) \
                 DO UPDATE SET claims = EXCLUDED.claims, updated_at = EXCLUDED.updated_at",
            )
            .bind(r.subject.as_inner())
            .bind(Value::Object(r.claims))
            .bind(r.updated_at)
            .execute(&mut *self.tx)
            .await
            .map(|_| ())
            .map_err(map_sqlx)
        })
    }

    fn delete(&mut self, subject: &Subject) -> BoxFuture<'_, Result<bool, StoreError>> {
        let subject = subject.as_inner().clone();
        Box::pin(async move {
            sqlx::query("DELETE FROM user_claims WHERE subject = $1")
                .bind(subject)
                .execute(&mut *self.tx)
                .await
                .map(|done| done.rows_affected() > 0)
                .map_err(map_sqlx)
        })
    }
}
