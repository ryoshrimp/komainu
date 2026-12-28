//! `user_code_attempts` table.

use komainu_application::{BoxFuture, StoreError, UserCodeAttemptRepository};
use komainu_domain::*;
use time::OffsetDateTime;

use crate::codec::col;
use crate::error::{corrupted, map_sqlx, not_found};
use crate::uow::PgUnitOfWork;

impl UserCodeAttemptRepository for PgUnitOfWork {
    fn lock(
        &mut self,
        subject: &Subject,
        now: OffsetDateTime,
    ) -> BoxFuture<'_, Result<UserCodeAttempts, StoreError>> {
        let fresh = UserCodeAttempts::new(subject.clone(), now);
        Box::pin(async move {
            // The no-op update locks an existing row; the insert makes concurrent callers wait
            // even when there is no row yet.
            let row = sqlx::query(
                "INSERT INTO user_code_attempts (subject, failures, window_ends_at) \
                 VALUES ($1, $2, $3) \
                 ON CONFLICT (subject) DO UPDATE SET subject = EXCLUDED.subject \
                 RETURNING failures, window_ends_at",
            )
            .bind(fresh.subject.as_inner())
            .bind(i16::from(fresh.failures))
            .bind(fresh.window_ends_at)
            .fetch_one(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            Ok(UserCodeAttempts {
                failures: u8::try_from(col::<i16>(&row, "failures")?)
                    .map_err(|_| corrupted("user_code_attempts.failures"))?,
                window_ends_at: col(&row, "window_ends_at")?,
                subject: fresh.subject,
            })
        })
    }

    fn update(&mut self, attempts: &UserCodeAttempts) -> BoxFuture<'_, Result<(), StoreError>> {
        let attempts = attempts.clone();
        Box::pin(async move {
            let done = sqlx::query(
                "UPDATE user_code_attempts SET failures = $2, window_ends_at = $3 \
                 WHERE subject = $1",
            )
            .bind(attempts.subject.as_inner())
            .bind(i16::from(attempts.failures))
            .bind(attempts.window_ends_at)
            .execute(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            if done.rows_affected() == 0 {
                return Err(not_found("user code attempts"));
            }
            Ok(())
        })
    }
}
