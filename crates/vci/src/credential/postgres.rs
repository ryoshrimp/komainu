//! The Postgres [`IssuanceStore`].

use std::borrow::Cow;
use std::io;

use komainu_resource_server::BoxFuture;
use serde_json::Value;
use sqlx::migrate::{MigrateError, Migration, MigrationType, Migrator};
use sqlx::{PgPool, SqlSafeStr};
use time::OffsetDateTime;

use super::store::{IdHash, IssuanceStore, IssuanceStoreError, IssuedCredentials, PendingIssuance};

/// Keeps transactions and notification records in Postgres. Call
/// [`PostgresIssuanceStore::migrate`] once first.
#[cfg_attr(docsrs, doc(cfg(feature = "postgres")))]
#[derive(Debug, Clone)]
pub struct PostgresIssuanceStore {
    pool: PgPool,
}

type TransactionRow = (
    Vec<u8>,
    String,
    Option<String>,
    String,
    Option<String>,
    Value,
    Option<String>,
    OffsetDateTime,
);

type NotificationRow = (
    Vec<u8>,
    String,
    Option<String>,
    String,
    Option<String>,
    OffsetDateTime,
    Value,
    OffsetDateTime,
);

impl PostgresIssuanceStore {
    /// A store on the pool.
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Creates or updates the tables, recorded in `_komainu_vci_migrations` so that they do
    /// not mix with any other migration history in the database. Safe to call more than once
    /// and from several processes.
    ///
    /// # Errors
    ///
    /// Fails if the database rejects a migration.
    pub async fn migrate(&self) -> Result<(), MigrateError> {
        let issuance = Migration::new(
            1,
            Cow::Borrowed("issuance"),
            MigrationType::Simple,
            include_str!("../../migrations/0001_issuance.sql").into_sql_str(),
            false,
        );
        let mut migrator = Migrator::with_migrations(vec![issuance]);
        migrator.dangerous_set_table_name("_komainu_vci_migrations");
        migrator.run(&self.pool).await
    }

    /// Deletes expired transactions and notification records. Returns how many rows went.
    ///
    /// # Errors
    ///
    /// Fails if the database does.
    pub async fn delete_expired(&self, now: OffsetDateTime) -> Result<u64, IssuanceStoreError> {
        let transactions =
            sqlx::query("DELETE FROM komainu_vci_transactions WHERE expires_at <= $1")
                .bind(now)
                .execute(&self.pool)
                .await
                .map_err(store_error)?
                .rows_affected();
        let notifications =
            sqlx::query("DELETE FROM komainu_vci_notifications WHERE expires_at <= $1")
                .bind(now)
                .execute(&self.pool)
                .await
                .map_err(store_error)?
                .rows_affected();
        Ok(transactions + notifications)
    }
}

fn store_error(e: sqlx::Error) -> IssuanceStoreError {
    IssuanceStoreError(Box::new(e))
}

fn corrupt(what: &str) -> IssuanceStoreError {
    IssuanceStoreError(Box::new(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("invalid {what} in the issuance tables"),
    )))
}

// Rows are read by `WHERE id_hash = $1` with a 32-byte value, so this normally never fails;
// it is a defensive check on what comes back.
fn check_id(bytes: &[u8]) -> Result<(), IssuanceStoreError> {
    <[u8; 32]>::try_from(bytes)
        .map(|_| ())
        .map_err(|_| corrupt("id_hash"))
}

fn transaction_from_row(row: TransactionRow) -> Result<PendingIssuance, IssuanceStoreError> {
    let (id, configuration, identifier, client_id, subject, keys, reference, expires_at) = row;
    check_id(&id)?;
    let Value::Array(keys) = keys else {
        return Err(corrupt("holder_keys"));
    };
    let holder_keys = keys
        .into_iter()
        .map(|k| match k {
            Value::String(s) => Ok(s),
            _ => Err(corrupt("holder_keys")),
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(PendingIssuance::new(
        configuration,
        identifier,
        client_id,
        subject,
        holder_keys,
        reference,
        expires_at,
    ))
}

fn notification_from_row(row: NotificationRow) -> Result<IssuedCredentials, IssuanceStoreError> {
    let (id, configuration, identifier, client_id, subject, issued_at, statuses, expires_at) = row;
    check_id(&id)?;
    let Value::Array(statuses) = statuses else {
        return Err(corrupt("statuses"));
    };
    let statuses = statuses
        .into_iter()
        .map(|s| match s {
            Value::Object(map) => Ok(Some(map)),
            Value::Null => Ok(None),
            _ => Err(corrupt("statuses")),
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(IssuedCredentials::new(
        configuration,
        identifier,
        client_id,
        subject,
        issued_at,
        statuses,
        expires_at,
    ))
}

impl IssuanceStore for PostgresIssuanceStore {
    fn put_transaction<'a>(
        &'a self,
        id: &'a IdHash,
        record: &'a PendingIssuance,
        _now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<(), IssuanceStoreError>> {
        Box::pin(async move {
            let keys = Value::from(record.holder_keys.clone());
            sqlx::query(
                "INSERT INTO komainu_vci_transactions \
                 (id_hash, credential_configuration_id, credential_identifier, client_id, \
                  subject, holder_keys, reference, expires_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
                 ON CONFLICT (id_hash) DO UPDATE SET \
                  credential_configuration_id = EXCLUDED.credential_configuration_id, \
                  credential_identifier = EXCLUDED.credential_identifier, \
                  client_id = EXCLUDED.client_id, subject = EXCLUDED.subject, \
                  holder_keys = EXCLUDED.holder_keys, reference = EXCLUDED.reference, \
                  expires_at = EXCLUDED.expires_at",
            )
            .bind(id.as_bytes().as_slice())
            .bind(&record.credential_configuration_id)
            .bind(&record.credential_identifier)
            .bind(&record.client_id)
            .bind(&record.subject)
            .bind(keys)
            .bind(&record.reference)
            .bind(record.expires_at)
            .execute(&self.pool)
            .await
            .map_err(store_error)?;
            Ok(())
        })
    }

    fn get_transaction<'a>(
        &'a self,
        id: &'a IdHash,
        now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<Option<PendingIssuance>, IssuanceStoreError>> {
        Box::pin(async move {
            let row: Option<TransactionRow> = sqlx::query_as(
                "SELECT id_hash, credential_configuration_id, credential_identifier, client_id, \
                 subject, holder_keys, reference, expires_at \
                 FROM komainu_vci_transactions WHERE id_hash = $1 AND expires_at > $2",
            )
            .bind(id.as_bytes().as_slice())
            .bind(now)
            .fetch_optional(&self.pool)
            .await
            .map_err(store_error)?;
            row.map(transaction_from_row).transpose()
        })
    }

    fn take_transaction<'a>(
        &'a self,
        id: &'a IdHash,
        now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<Option<PendingIssuance>, IssuanceStoreError>> {
        Box::pin(async move {
            let row: Option<TransactionRow> = sqlx::query_as(
                "DELETE FROM komainu_vci_transactions WHERE id_hash = $1 AND expires_at > $2 \
                 RETURNING id_hash, credential_configuration_id, credential_identifier, \
                 client_id, subject, holder_keys, reference, expires_at",
            )
            .bind(id.as_bytes().as_slice())
            .bind(now)
            .fetch_optional(&self.pool)
            .await
            .map_err(store_error)?;
            row.map(transaction_from_row).transpose()
        })
    }

    fn put_notification<'a>(
        &'a self,
        id: &'a IdHash,
        record: &'a IssuedCredentials,
        _now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<(), IssuanceStoreError>> {
        Box::pin(async move {
            let statuses = Value::Array(
                record
                    .statuses
                    .iter()
                    .map(|s| s.clone().map_or(Value::Null, Value::Object))
                    .collect(),
            );
            sqlx::query(
                "INSERT INTO komainu_vci_notifications \
                 (id_hash, credential_configuration_id, credential_identifier, client_id, \
                  subject, issued_at, statuses, expires_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
                 ON CONFLICT (id_hash) DO UPDATE SET \
                  credential_configuration_id = EXCLUDED.credential_configuration_id, \
                  credential_identifier = EXCLUDED.credential_identifier, \
                  client_id = EXCLUDED.client_id, subject = EXCLUDED.subject, \
                  issued_at = EXCLUDED.issued_at, statuses = EXCLUDED.statuses, \
                  expires_at = EXCLUDED.expires_at",
            )
            .bind(id.as_bytes().as_slice())
            .bind(&record.credential_configuration_id)
            .bind(&record.credential_identifier)
            .bind(&record.client_id)
            .bind(&record.subject)
            .bind(record.issued_at)
            .bind(statuses)
            .bind(record.expires_at)
            .execute(&self.pool)
            .await
            .map_err(store_error)?;
            Ok(())
        })
    }

    fn get_notification<'a>(
        &'a self,
        id: &'a IdHash,
        now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<Option<IssuedCredentials>, IssuanceStoreError>> {
        Box::pin(async move {
            let row: Option<NotificationRow> = sqlx::query_as(
                "SELECT id_hash, credential_configuration_id, credential_identifier, client_id, \
                 subject, issued_at, statuses, expires_at \
                 FROM komainu_vci_notifications WHERE id_hash = $1 AND expires_at > $2",
            )
            .bind(id.as_bytes().as_slice())
            .bind(now)
            .fetch_optional(&self.pool)
            .await
            .map_err(store_error)?;
            row.map(notification_from_row).transpose()
        })
    }
}
