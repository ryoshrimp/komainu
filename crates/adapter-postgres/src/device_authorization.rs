//! `device_authorizations` table. `DeviceAuthorizationStatus` is split over `status` and
//! `grant_id`.

use std::net::IpAddr;

use komainu_application::{BoxFuture, DeviceAuthorizationRepository, StoreError};
use komainu_domain::*;
use sqlx::postgres::PgRow;

use crate::codec::{
    authentication_from_db, authentication_to_db, col, details_from_db, details_to_db,
    hash_from_db, hash_to_db, resources_from_db, resources_to_db, scope_from_db, scope_to_db,
    valid,
};
use crate::error::{corrupted, map_sqlx, not_found};
use crate::uow::PgUnitOfWork;

// `host()` gives the address as text, because sqlx's `inet` support needs ipnetwork.
macro_rules! select {
    () => {
        "SELECT id, user_code_hash, client_id, scope, resources, authorization_details, \
         host(requested_ip) AS requested_ip, interval_secs, last_polled_at, subject, status, \
         grant_id, issued_at, expires_at, auth_time, acr, amr FROM device_authorizations"
    };
}

fn status_to_db(status: &DeviceAuthorizationStatus) -> (&'static str, Option<uuid::Uuid>) {
    match status {
        DeviceAuthorizationStatus::Pending => ("pending", None),
        DeviceAuthorizationStatus::Approved => ("approved", None),
        DeviceAuthorizationStatus::Denied => ("denied", None),
        DeviceAuthorizationStatus::Redeemed { grant_id } => {
            ("redeemed", Some(*grant_id.as_inner()))
        }
    }
}

fn interval_to_db(interval_secs: u32) -> i32 {
    i32::try_from(interval_secs).unwrap_or(i32::MAX)
}

fn from_row(row: &PgRow) -> Result<DeviceAuthorization, StoreError> {
    let status = match (
        col::<String>(row, "status")?.as_str(),
        col::<Option<uuid::Uuid>>(row, "grant_id")?,
    ) {
        ("pending", None) => DeviceAuthorizationStatus::Pending,
        ("approved", None) => DeviceAuthorizationStatus::Approved,
        ("denied", None) => DeviceAuthorizationStatus::Denied,
        ("redeemed", Some(grant_id)) => DeviceAuthorizationStatus::Redeemed {
            grant_id: GrantId::new(grant_id),
        },
        _ => return Err(corrupted("device_authorizations.status")),
    };
    let requested_ip = col::<Option<String>>(row, "requested_ip")?
        .map(|ip| {
            ip.parse::<IpAddr>()
                .map_err(|_| corrupted("device_authorizations.requested_ip"))
        })
        .transpose()?;
    let subject = col::<Option<String>>(row, "subject")?
        .map(|s| valid(Subject::try_new(s), "device_authorizations.subject"))
        .transpose()?;
    Ok(DeviceAuthorization::from_record(
        DeviceAuthorizationRecord {
            id: hash_from_db(col(row, "id")?, "device_authorizations.id")?,
            user_code_hash: hash_from_db(
                col(row, "user_code_hash")?,
                "device_authorizations.user_code_hash",
            )?,
            client_id: valid(
                ClientId::try_new(col(row, "client_id")?),
                "device_authorizations.client_id",
            )?,
            scope: scope_from_db(col(row, "scope")?, "device_authorizations.scope")?,
            resources: resources_from_db(
                col(row, "resources")?,
                "device_authorizations.resources",
            )?,
            authorization_details: details_from_db(
                col(row, "authorization_details")?,
                "device_authorizations.authorization_details",
            )?,
            requested_ip,
            interval_secs: u32::try_from(col::<i32>(row, "interval_secs")?)
                .map_err(|_| corrupted("device_authorizations.interval_secs"))?,
            last_polled_at: col(row, "last_polled_at")?,
            subject,
            status,
            authentication: authentication_from_db(row, "device_authorizations")?,
            issued_at: col(row, "issued_at")?,
            expires_at: col(row, "expires_at")?,
        },
    ))
}

impl PgUnitOfWork {
    async fn select_device_authorization(
        &mut self,
        sql: &'static str,
        hash: TokenHash,
    ) -> Result<Option<DeviceAuthorization>, StoreError> {
        let row = sqlx::query(sql)
            .bind(hash_to_db(&hash))
            .fetch_optional(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
        row.as_ref().map(from_row).transpose()
    }
}

impl DeviceAuthorizationRepository for PgUnitOfWork {
    fn insert(
        &mut self,
        authorization: &DeviceAuthorization,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let r = authorization.to_record();
        Box::pin(async move {
            let (status, grant_id) = status_to_db(&r.status);
            let (auth_time, acr, amr) = authentication_to_db(r.authentication.as_ref());
            // A taken user_code must not raise an error, which would abort the transaction.
            let done = sqlx::query(
                "INSERT INTO device_authorizations (id, user_code_hash, client_id, scope, \
                 resources, authorization_details, requested_ip, interval_secs, last_polled_at, \
                 subject, status, grant_id, issued_at, expires_at, auth_time, acr, amr) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7::text::inet, $8, $9, $10, $11, $12, $13, $14, \
                 $15, $16, $17) \
                 ON CONFLICT (user_code_hash) DO NOTHING",
            )
            .bind(hash_to_db(&r.id))
            .bind(hash_to_db(&r.user_code_hash))
            .bind(r.client_id.as_inner())
            .bind(scope_to_db(&r.scope))
            .bind(resources_to_db(&r.resources))
            .bind(details_to_db(&r.authorization_details))
            .bind(r.requested_ip.map(|ip| ip.to_string()))
            .bind(interval_to_db(r.interval_secs))
            .bind(r.last_polled_at)
            .bind(r.subject.as_ref().map(|s| s.as_inner().clone()))
            .bind(status)
            .bind(grant_id)
            .bind(r.issued_at)
            .bind(r.expires_at)
            .bind(auth_time)
            .bind(acr)
            .bind(amr)
            .execute(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            Ok(done.rows_affected() == 1)
        })
    }

    fn find_for_update(
        &mut self,
        id: &TokenHash,
    ) -> BoxFuture<'_, Result<Option<DeviceAuthorization>, StoreError>> {
        Box::pin(
            self.select_device_authorization(concat!(select!(), " WHERE id = $1 FOR UPDATE"), *id),
        )
    }

    fn find_by_user_code_for_update(
        &mut self,
        user_code_hash: &TokenHash,
    ) -> BoxFuture<'_, Result<Option<DeviceAuthorization>, StoreError>> {
        Box::pin(self.select_device_authorization(
            concat!(select!(), " WHERE user_code_hash = $1 FOR UPDATE"),
            *user_code_hash,
        ))
    }

    fn update(
        &mut self,
        authorization: &DeviceAuthorization,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        let r = authorization.to_record();
        Box::pin(async move {
            let (status, grant_id) = status_to_db(&r.status);
            let (auth_time, acr, amr) = authentication_to_db(r.authentication.as_ref());
            let done = sqlx::query(
                "UPDATE device_authorizations SET interval_secs = $2, last_polled_at = $3, \
                 subject = $4, status = $5, grant_id = $6, auth_time = $7, acr = $8, amr = $9 \
                 WHERE id = $1",
            )
            .bind(hash_to_db(&r.id))
            .bind(interval_to_db(r.interval_secs))
            .bind(r.last_polled_at)
            .bind(r.subject.as_ref().map(|s| s.as_inner().clone()))
            .bind(status)
            .bind(grant_id)
            .bind(auth_time)
            .bind(acr)
            .bind(amr)
            .execute(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            if done.rows_affected() == 0 {
                return Err(not_found("device authorization"));
            }
            Ok(())
        })
    }
}
