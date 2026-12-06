//! The Postgres [`CredentialOfferStore`].

use serde_json::Value;
use sqlx::PgPool;
use sqlx::migrate::MigrateError;
use time::OffsetDateTime;

use super::{CredentialOffer, CredentialOfferStore, CredentialOfferStoreError, StoredOffer};
use crate::future::BoxFuture;

/// Keeps credential offers in Postgres. Call [`PostgresCredentialOfferStore::migrate`] once
/// first.
#[derive(Clone)]
pub struct PostgresCredentialOfferStore {
    pool: PgPool,
}

impl std::fmt::Debug for PostgresCredentialOfferStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgresCredentialOfferStore")
            .finish_non_exhaustive()
    }
}

impl PostgresCredentialOfferStore {
    /// A store on the pool.
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Creates or updates the tables, recorded in `_komainu_vci_migrations` together with those
    /// of `PostgresIssuanceStore`: either store's `migrate` creates both. Safe to call more than
    /// once and from several processes.
    ///
    /// # Errors
    ///
    /// Fails if the database rejects a migration.
    pub async fn migrate(&self) -> Result<(), MigrateError> {
        crate::migrations::migrator().run(&self.pool).await
    }

    /// Deletes the offers that have expired at `now`. Returns how many rows went.
    ///
    /// # Errors
    ///
    /// Fails if the database does.
    pub async fn delete_expired(
        &self,
        now: OffsetDateTime,
    ) -> Result<u64, CredentialOfferStoreError> {
        sqlx::query("DELETE FROM komainu_vci_credential_offers WHERE expires_at <= $1")
            .bind(now)
            .execute(&self.pool)
            .await
            .map(|done| done.rows_affected())
            .map_err(store_error)
    }
}

fn store_error(e: impl std::error::Error + Send + Sync + 'static) -> CredentialOfferStoreError {
    CredentialOfferStoreError(Box::new(e))
}

impl CredentialOfferStore for PostgresCredentialOfferStore {
    fn put<'a>(
        &'a self,
        offer: StoredOffer,
    ) -> BoxFuture<'a, Result<(), CredentialOfferStoreError>> {
        Box::pin(async move {
            let json: Value = serde_json::from_str(&offer.offer.to_json()).map_err(store_error)?;
            sqlx::query(
                "INSERT INTO komainu_vci_credential_offers (id, offer, expires_at) \
                 VALUES ($1, $2, $3)",
            )
            .bind(&offer.id)
            .bind(json)
            .bind(offer.expires_at)
            .execute(&self.pool)
            .await
            .map_err(store_error)?;
            Ok(())
        })
    }

    fn get<'a>(
        &'a self,
        id: &'a str,
        now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<Option<CredentialOffer>, CredentialOfferStoreError>> {
        Box::pin(async move {
            let row: Option<(Value,)> = sqlx::query_as(
                "SELECT offer FROM komainu_vci_credential_offers \
                 WHERE id = $1 AND expires_at > $2",
            )
            .bind(id)
            .bind(now)
            .fetch_optional(&self.pool)
            .await
            .map_err(store_error)?;
            row.map(|(json,)| CredentialOffer::from_json(&json.to_string()).map_err(store_error))
                .transpose()
        })
    }
}
