//! `initial_access_tokens` table.

use std::str::FromStr;

use komainu_application::{BoxFuture, InitialAccessTokenRepository, ListPage, StoreError};
use komainu_domain::*;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use crate::codec::{col, hash_from_db, hash_to_db, valid};
use crate::error::{corrupted, map_sqlx, not_found};
use crate::uow::PgUnitOfWork;

macro_rules! columns {
    () => {
        "id, token_hash, label, expires_at, max_uses, uses, status, created_at, revoked_at"
    };
}

fn from_row(row: &PgRow) -> Result<InitialAccessToken, StoreError> {
    let count = |name: &str, column: &str| -> Result<u32, StoreError> {
        u32::try_from(col::<i32>(row, name)?).map_err(|_| corrupted(column))
    };
    Ok(InitialAccessToken::from_record(InitialAccessTokenRecord {
        id: InitialAccessTokenId::new(col::<Uuid>(row, "id")?),
        token_hash: hash_from_db(col(row, "token_hash")?, "initial_access_tokens.token_hash")?,
        label: col(row, "label")?,
        expires_at: col(row, "expires_at")?,
        max_uses: col::<Option<i32>>(row, "max_uses")?
            .map(|n| u32::try_from(n).map_err(|_| corrupted("initial_access_tokens.max_uses")))
            .transpose()?,
        uses: count("uses", "initial_access_tokens.uses")?,
        status: valid(
            InitialAccessTokenStatus::from_str(&col::<String>(row, "status")?),
            "initial_access_tokens.status",
        )?,
        created_at: col(row, "created_at")?,
        revoked_at: col(row, "revoked_at")?,
    }))
}

fn to_i32(n: u32) -> Result<i32, StoreError> {
    i32::try_from(n).map_err(|_| StoreError::Other("count out of range".into()))
}

impl InitialAccessTokenRepository for PgUnitOfWork {
    fn find_by_hash_for_update(
        &mut self,
        hash: &TokenHash,
    ) -> BoxFuture<'_, Result<Option<InitialAccessToken>, StoreError>> {
        let hash = hash_to_db(hash).to_vec();
        Box::pin(async move {
            let row = sqlx::query(concat!(
                "SELECT ",
                columns!(),
                " FROM initial_access_tokens WHERE token_hash = $1 FOR UPDATE"
            ))
            .bind(hash)
            .fetch_optional(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            row.as_ref().map(from_row).transpose()
        })
    }

    fn find_for_update(
        &mut self,
        id: InitialAccessTokenId,
    ) -> BoxFuture<'_, Result<Option<InitialAccessToken>, StoreError>> {
        Box::pin(async move {
            let row = sqlx::query(concat!(
                "SELECT ",
                columns!(),
                " FROM initial_access_tokens WHERE id = $1 FOR UPDATE"
            ))
            .bind(id.as_uuid())
            .fetch_optional(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            row.as_ref().map(from_row).transpose()
        })
    }

    fn insert(&mut self, token: &InitialAccessToken) -> BoxFuture<'_, Result<(), StoreError>> {
        let r = token.to_record();
        Box::pin(async move {
            sqlx::query(concat!(
                "INSERT INTO initial_access_tokens (",
                columns!(),
                ") VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)"
            ))
            .bind(r.id.as_uuid())
            .bind(hash_to_db(&r.token_hash))
            .bind(r.label)
            .bind(r.expires_at)
            .bind(r.max_uses.map(to_i32).transpose()?)
            .bind(to_i32(r.uses)?)
            .bind(r.status.as_str())
            .bind(r.created_at)
            .bind(r.revoked_at)
            .execute(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            Ok(())
        })
    }

    fn update(&mut self, token: &InitialAccessToken) -> BoxFuture<'_, Result<(), StoreError>> {
        let r = token.to_record();
        Box::pin(async move {
            let done = sqlx::query(
                "UPDATE initial_access_tokens SET token_hash = $2, label = $3, expires_at = $4, \
                 max_uses = $5, uses = $6, status = $7, created_at = $8, revoked_at = $9 \
                 WHERE id = $1",
            )
            .bind(r.id.as_uuid())
            .bind(hash_to_db(&r.token_hash))
            .bind(r.label)
            .bind(r.expires_at)
            .bind(r.max_uses.map(to_i32).transpose()?)
            .bind(to_i32(r.uses)?)
            .bind(r.status.as_str())
            .bind(r.created_at)
            .bind(r.revoked_at)
            .execute(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            if done.rows_affected() == 0 {
                return Err(not_found("initial access token"));
            }
            Ok(())
        })
    }

    fn list(
        &mut self,
        page: &ListPage<InitialAccessTokenId>,
    ) -> BoxFuture<'_, Result<Vec<InitialAccessToken>, StoreError>> {
        let after = page.after.map(|id| id.as_uuid());
        let limit = i64::from(page.limit);
        Box::pin(async move {
            let rows = sqlx::query(concat!(
                "SELECT ",
                columns!(),
                " FROM initial_access_tokens WHERE ($1::uuid IS NULL OR id > $1::uuid) \
                 ORDER BY id LIMIT $2"
            ))
            .bind(after)
            .bind(limit)
            .fetch_all(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            rows.iter().map(from_row).collect()
        })
    }
}
