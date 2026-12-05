//! The Postgres store.

use std::borrow::Cow;
use std::io;

use sqlx::migrate::{MigrateError, Migration, MigrationType, Migrator};
use sqlx::{PgPool, SqlSafeStr};
use time::OffsetDateTime;

use crate::encoding::Bits;
use crate::signer::BoxFuture;
use crate::status::Status;
use crate::store::{
    Allocation, Entry, EntryContext, EntryQuery, ListId, ListInfo, NewList, SetOutcome, Snapshot,
    StatusListStore, StoreError,
};

/// Keeps lists and entries in Postgres. Call [`PostgresStore::migrate`] once first.
#[derive(Debug, Clone)]
pub struct PostgresStore {
    pool: PgPool,
}

type EntryRow = (
    String,
    i32,
    i16,
    Option<String>,
    String,
    String,
    Option<String>,
    OffsetDateTime,
);

impl PostgresStore {
    /// A store on the pool.
    #[must_use]
    pub fn new(pool: PgPool) -> PostgresStore {
        PostgresStore { pool }
    }

    /// Runs the migrations of this crate, recorded in `_komainu_status_list_migrations`
    /// so that they do not mix with any other migration history in the database.
    ///
    /// # Errors
    ///
    /// Fails if the database rejects a migration.
    pub async fn migrate(&self) -> Result<(), MigrateError> {
        let status_list = Migration::new(
            1,
            Cow::Borrowed("status_list"),
            MigrationType::Simple,
            include_str!("../migrations/0001_status_list.sql").into_sql_str(),
            false,
        );
        let mut migrator = Migrator::with_migrations(vec![status_list]);
        migrator.dangerous_set_table_name("_komainu_status_list_migrations");
        migrator.run(&self.pool).await
    }
}

fn corrupt(what: &str) -> StoreError {
    StoreError::new(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("invalid {what} in the status list tables"),
    ))
}

fn to_i32(v: u32) -> Result<i32, StoreError> {
    i32::try_from(v).map_err(|_| {
        StoreError::new(io::Error::new(
            io::ErrorKind::InvalidInput,
            "value exceeds the range of INTEGER",
        ))
    })
}

fn entry_from_row(row: EntryRow) -> Result<Entry, StoreError> {
    let (list_id, idx, status, subject, client_id, cfg, identifier, issued_at) = row;
    Ok(Entry {
        list_id: ListId::parse(&list_id).ok_or_else(|| corrupt("list id"))?,
        idx: u32::try_from(idx).map_err(|_| corrupt("idx"))?,
        status: Status::new(u8::try_from(status).map_err(|_| corrupt("status"))?),
        context: EntryContext {
            subject,
            client_id,
            credential_configuration_id: cfg,
            credential_identifier: identifier,
            issued_at,
        },
    })
}

impl StatusListStore for PostgresStore {
    fn create_list<'a>(&'a self, list: &'a NewList) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let size = to_i32(list.size)?;
            sqlx::query(
                "INSERT INTO komainu_status_lists (id, bits, size, created_at) \
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(list.id.as_str())
            .bind(i16::from(list.bits.get()))
            .bind(size)
            .bind(list.created_at)
            .execute(&self.pool)
            .await
            .map_err(StoreError::new)?;
            Ok(())
        })
    }

    fn lists(&self) -> BoxFuture<'_, Result<Vec<ListInfo>, StoreError>> {
        Box::pin(async move {
            let rows: Vec<(String, i16, i32, bool, i32, OffsetDateTime)> = sqlx::query_as(
                "SELECT id, bits, size, open, used, created_at \
                 FROM komainu_status_lists ORDER BY seq",
            )
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::new)?;
            rows.into_iter()
                .map(|(id, bits, size, open, used, created_at)| {
                    Ok(ListInfo {
                        id: ListId::parse(&id).ok_or_else(|| corrupt("list id"))?,
                        bits: u8::try_from(bits)
                            .ok()
                            .and_then(Bits::new)
                            .ok_or_else(|| corrupt("bits"))?,
                        size: u32::try_from(size).map_err(|_| corrupt("size"))?,
                        open,
                        used: u32::try_from(used).map_err(|_| corrupt("used"))?,
                        created_at,
                    })
                })
                .collect()
        })
    }

    fn close_list<'a>(&'a self, id: &'a ListId) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            sqlx::query("UPDATE komainu_status_lists SET open = FALSE WHERE id = $1")
                .bind(id.as_str())
                .execute(&self.pool)
                .await
                .map_err(StoreError::new)?;
            Ok(())
        })
    }

    fn try_allocate<'a>(
        &'a self,
        id: &'a ListId,
        idx: u32,
        context: &'a EntryContext,
    ) -> BoxFuture<'a, Result<Allocation, StoreError>> {
        Box::pin(async move {
            let idx = to_i32(idx)?;
            let mut tx = self.pool.begin().await.map_err(StoreError::new)?;
            // The row lock serializes allocations to the same list.
            let used: Option<(i32,)> = sqlx::query_as(
                "UPDATE komainu_status_lists SET used = used + 1 \
                 WHERE id = $1 AND open RETURNING used",
            )
            .bind(id.as_str())
            .fetch_optional(&mut *tx)
            .await
            .map_err(StoreError::new)?;
            let Some((used,)) = used else {
                return Ok(Allocation::Closed);
            };
            let inserted = sqlx::query(
                "INSERT INTO komainu_status_list_entries \
                 (list_id, idx, subject, client_id, credential_configuration_id, \
                  credential_identifier, issued_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
            )
            .bind(id.as_str())
            .bind(idx)
            .bind(context.subject.as_deref())
            .bind(&context.client_id)
            .bind(&context.credential_configuration_id)
            .bind(context.credential_identifier.as_deref())
            .bind(context.issued_at)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::new)?
            .rows_affected();
            if inserted == 0 {
                tx.rollback().await.map_err(StoreError::new)?;
                return Ok(Allocation::Taken);
            }
            tx.commit().await.map_err(StoreError::new)?;
            Ok(Allocation::Allocated {
                used: u32::try_from(used).map_err(|_| corrupt("used"))?,
            })
        })
    }

    fn set_status<'a>(
        &'a self,
        id: &'a ListId,
        idx: u32,
        status: Status,
    ) -> BoxFuture<'a, Result<SetOutcome, StoreError>> {
        Box::pin(async move {
            let idx = to_i32(idx)?;
            let updated = sqlx::query(
                "UPDATE komainu_status_list_entries SET status = $3 \
                 WHERE list_id = $1 AND idx = $2 AND status <> 1",
            )
            .bind(id.as_str())
            .bind(idx)
            .bind(i16::from(status.value()))
            .execute(&self.pool)
            .await
            .map_err(StoreError::new)?
            .rows_affected();
            if updated > 0 {
                return Ok(SetOutcome::Updated);
            }
            let exists: Option<(i16,)> = sqlx::query_as(
                "SELECT status FROM komainu_status_list_entries WHERE list_id = $1 AND idx = $2",
            )
            .bind(id.as_str())
            .bind(idx)
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::new)?;
            Ok(if matches!(exists, Some((1,))) {
                SetOutcome::Final
            } else {
                SetOutcome::NotAllocated
            })
        })
    }

    fn entry<'a>(
        &'a self,
        id: &'a ListId,
        idx: u32,
    ) -> BoxFuture<'a, Result<Option<Entry>, StoreError>> {
        Box::pin(async move {
            let Ok(idx) = i32::try_from(idx) else {
                return Ok(None);
            };
            let row: Option<EntryRow> = sqlx::query_as(
                "SELECT list_id, idx, status, subject, client_id, credential_configuration_id, \
                 credential_identifier, issued_at FROM komainu_status_list_entries \
                 WHERE list_id = $1 AND idx = $2",
            )
            .bind(id.as_str())
            .bind(idx)
            .fetch_optional(&self.pool)
            .await
            .map_err(StoreError::new)?;
            row.map(entry_from_row).transpose()
        })
    }

    fn find<'a>(
        &'a self,
        query: &'a EntryQuery,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<Entry>, StoreError>> {
        Box::pin(async move {
            if query.is_empty() {
                return Ok(Vec::new());
            }
            // A NULL parameter means "do not filter on this field".
            let rows: Vec<EntryRow> = sqlx::query_as(
                "SELECT list_id, idx, status, subject, client_id, credential_configuration_id, \
                 credential_identifier, issued_at FROM komainu_status_list_entries \
                 WHERE ($1::text IS NULL OR subject = $1) \
                 AND ($2::text IS NULL OR client_id = $2) \
                 AND ($3::text IS NULL OR credential_configuration_id = $3) \
                 AND ($4::text IS NULL OR credential_identifier = $4) \
                 ORDER BY issued_at, list_id COLLATE \"C\", idx LIMIT $5",
            )
            .bind(query.subject.as_deref())
            .bind(query.client_id.as_deref())
            .bind(query.credential_configuration_id.as_deref())
            .bind(query.credential_identifier.as_deref())
            .bind(i64::from(limit))
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::new)?;
            rows.into_iter().map(entry_from_row).collect()
        })
    }

    fn snapshot<'a>(
        &'a self,
        id: &'a ListId,
    ) -> BoxFuture<'a, Result<Option<Snapshot>, StoreError>> {
        Box::pin(async move {
            let mut tx = self.pool.begin().await.map_err(StoreError::new)?;
            let list: Option<(i16, i32)> =
                sqlx::query_as("SELECT bits, size FROM komainu_status_lists WHERE id = $1")
                    .bind(id.as_str())
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(StoreError::new)?;
            let Some((bits, size)) = list else {
                return Ok(None);
            };
            let rows: Vec<(i32, i16)> = sqlx::query_as(
                "SELECT idx, status FROM komainu_status_list_entries \
                 WHERE list_id = $1 AND status <> 0 ORDER BY idx",
            )
            .bind(id.as_str())
            .fetch_all(&mut *tx)
            .await
            .map_err(StoreError::new)?;
            let statuses = rows
                .into_iter()
                .map(|(idx, status)| {
                    Ok((
                        u32::try_from(idx).map_err(|_| corrupt("idx"))?,
                        Status::new(u8::try_from(status).map_err(|_| corrupt("status"))?),
                    ))
                })
                .collect::<Result<Vec<_>, StoreError>>()?;
            Ok(Some(Snapshot {
                bits: u8::try_from(bits)
                    .ok()
                    .and_then(Bits::new)
                    .ok_or_else(|| corrupt("bits"))?,
                size: u32::try_from(size).map_err(|_| corrupt("size"))?,
                statuses,
            }))
        })
    }
}
