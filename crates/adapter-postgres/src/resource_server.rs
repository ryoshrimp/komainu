//! `resource_servers` table.

use std::str::FromStr;

use komainu_application::{BoxFuture, ListPage, ResourceServerRepository, StoreError};
use komainu_domain::*;
use sqlx::postgres::PgRow;

use crate::codec::{col, valid};
use crate::error::{corrupted, map_sqlx, not_found};
use crate::uow::PgUnitOfWork;

macro_rules! columns {
    () => {
        "uri, jwks, jwks_uri, encryption_alg, encryption_enc, created_at, updated_at"
    };
}

fn from_row(row: &PgRow) -> Result<ResourceServer, StoreError> {
    let keys = match (
        col::<Option<String>>(row, "jwks")?,
        col::<Option<String>>(row, "jwks_uri")?,
    ) {
        (Some(jwks), None) => {
            ClientKeys::Jwks(valid(JwksDocument::try_new(jwks), "resource_servers.jwks")?)
        }
        (None, Some(uri)) => {
            ClientKeys::JwksUri(valid(JwksUri::try_new(uri), "resource_servers.jwks_uri")?)
        }
        _ => return Err(corrupted("resource_servers.jwks")),
    };
    Ok(ResourceServer::from_record(ResourceServerRecord {
        uri: valid(
            ResourceUri::try_new(col::<String>(row, "uri")?),
            "resource_servers.uri",
        )?,
        keys,
        encryption: JweSettings {
            alg: JweAlgorithm::from_str(&col::<String>(row, "encryption_alg")?)
                .map_err(|_| corrupted("resource_servers.encryption_alg"))?,
            enc: JweEncryption::from_str(&col::<String>(row, "encryption_enc")?)
                .map_err(|_| corrupted("resource_servers.encryption_enc"))?,
        },
        created_at: col(row, "created_at")?,
        updated_at: col(row, "updated_at")?,
    }))
}

fn jwks_of(r: &ResourceServerRecord) -> Option<&str> {
    match &r.keys {
        ClientKeys::Jwks(jwks) => Some(jwks.as_str()),
        ClientKeys::JwksUri(_) => None,
    }
}

fn jwks_uri_of(r: &ResourceServerRecord) -> Option<&str> {
    match &r.keys {
        ClientKeys::JwksUri(uri) => Some(uri.as_str()),
        ClientKeys::Jwks(_) => None,
    }
}

impl PgUnitOfWork {
    async fn select_resource_server(
        &mut self,
        uri: String,
        for_update: bool,
    ) -> Result<Option<ResourceServer>, StoreError> {
        let sql = if for_update {
            concat!(
                "SELECT ",
                columns!(),
                " FROM resource_servers WHERE uri = $1 FOR UPDATE"
            )
        } else {
            concat!(
                "SELECT ",
                columns!(),
                " FROM resource_servers WHERE uri = $1"
            )
        };
        let rows = sqlx::query(sql)
            .bind(uri)
            .fetch_all(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
        rows.first().map(from_row).transpose()
    }
}

impl ResourceServerRepository for PgUnitOfWork {
    fn find(
        &mut self,
        uri: &ResourceUri,
    ) -> BoxFuture<'_, Result<Option<ResourceServer>, StoreError>> {
        let uri = uri.as_str().to_owned();
        Box::pin(self.select_resource_server(uri, false))
    }

    fn find_for_update(
        &mut self,
        uri: &ResourceUri,
    ) -> BoxFuture<'_, Result<Option<ResourceServer>, StoreError>> {
        let uri = uri.as_str().to_owned();
        Box::pin(self.select_resource_server(uri, true))
    }

    fn find_many(
        &mut self,
        uris: &[ResourceUri],
    ) -> BoxFuture<'_, Result<Vec<ResourceServer>, StoreError>> {
        let uris: Vec<String> = uris.iter().map(|u| u.as_str().to_owned()).collect();
        Box::pin(async move {
            // COLLATE "C" gives byte order, the same as the in-memory store's `Ord`.
            let rows = sqlx::query(concat!(
                "SELECT ",
                columns!(),
                " FROM resource_servers WHERE uri = ANY($1) ORDER BY uri COLLATE \"C\""
            ))
            .bind(uris)
            .fetch_all(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            rows.iter().map(from_row).collect()
        })
    }

    fn insert(&mut self, rs: &ResourceServer) -> BoxFuture<'_, Result<(), StoreError>> {
        let r = rs.to_record();
        Box::pin(async move {
            sqlx::query(
                "INSERT INTO resource_servers (uri, jwks, jwks_uri, encryption_alg, \
                 encryption_enc, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(r.uri.as_str())
            .bind(jwks_of(&r))
            .bind(jwks_uri_of(&r))
            .bind(r.encryption.alg.as_str())
            .bind(r.encryption.enc.as_str())
            .bind(r.created_at)
            .bind(r.updated_at)
            .execute(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            Ok(())
        })
    }

    fn update(&mut self, rs: &ResourceServer) -> BoxFuture<'_, Result<(), StoreError>> {
        let r = rs.to_record();
        Box::pin(async move {
            let done = sqlx::query(
                "UPDATE resource_servers SET jwks = $2, jwks_uri = $3, encryption_alg = $4, \
                 encryption_enc = $5, created_at = $6, updated_at = $7 WHERE uri = $1",
            )
            .bind(r.uri.as_str())
            .bind(jwks_of(&r))
            .bind(jwks_uri_of(&r))
            .bind(r.encryption.alg.as_str())
            .bind(r.encryption.enc.as_str())
            .bind(r.created_at)
            .bind(r.updated_at)
            .execute(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            if done.rows_affected() == 0 {
                return Err(not_found("resource server"));
            }
            Ok(())
        })
    }

    fn delete(&mut self, uri: &ResourceUri) -> BoxFuture<'_, Result<bool, StoreError>> {
        let uri = uri.as_str().to_owned();
        Box::pin(async move {
            let done = sqlx::query("DELETE FROM resource_servers WHERE uri = $1")
                .bind(uri)
                .execute(&mut *self.tx)
                .await
                .map_err(map_sqlx)?;
            Ok(done.rows_affected() > 0)
        })
    }

    fn list(
        &mut self,
        page: &ListPage<ResourceUri>,
    ) -> BoxFuture<'_, Result<Vec<ResourceServer>, StoreError>> {
        let after = page.after.as_ref().map(|u| u.as_str().to_owned());
        let limit = i64::from(page.limit);
        Box::pin(async move {
            let rows = sqlx::query(concat!(
                "SELECT ",
                columns!(),
                " FROM resource_servers WHERE ($1::text IS NULL OR uri COLLATE \"C\" > $1::text COLLATE \"C\") \
                 ORDER BY uri COLLATE \"C\" LIMIT $2"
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
