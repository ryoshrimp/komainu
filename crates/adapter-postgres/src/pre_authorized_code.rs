//! `pre_authorized_codes` table. `PreAuthorizedCodeStatus` is split over `status` and `grant_id`;
//! `TxCodeHash` over `tx_code_hash`, `tx_code_input_mode` and `tx_code_length`.

use komainu_application::{BoxFuture, PreAuthorizedCodeRepository, StoreError};
use komainu_domain::*;
use sqlx::postgres::PgRow;

use crate::codec::{col, hash_from_db, hash_to_db, valid};
use crate::error::{corrupted, map_sqlx, not_found};
use crate::uow::PgUnitOfWork;

type TxCodeColumns = (Option<Vec<u8>>, Option<&'static str>, Option<i16>);

fn tx_code_to_db(tx_code: &Option<TxCodeHash>) -> TxCodeColumns {
    match tx_code {
        Some(t) => (
            Some(t.as_bytes().to_vec()),
            Some(t.input_mode().as_str()),
            Some(i16::from(t.length())),
        ),
        None => (None, None, None),
    }
}

fn status_to_db(status: &PreAuthorizedCodeStatus) -> (&'static str, Option<uuid::Uuid>) {
    match status {
        PreAuthorizedCodeStatus::Active => ("active", None),
        PreAuthorizedCodeStatus::Redeemed { grant_id } => ("redeemed", Some(*grant_id.as_inner())),
        PreAuthorizedCodeStatus::Locked => ("locked", None),
    }
}

fn from_row(row: &PgRow) -> Result<PreAuthorizedCode, StoreError> {
    let status = match (
        col::<String>(row, "status")?.as_str(),
        col::<Option<uuid::Uuid>>(row, "grant_id")?,
    ) {
        ("active", None) => PreAuthorizedCodeStatus::Active,
        ("redeemed", Some(grant_id)) => PreAuthorizedCodeStatus::Redeemed {
            grant_id: GrantId::new(grant_id),
        },
        ("locked", None) => PreAuthorizedCodeStatus::Locked,
        _ => return Err(corrupted("pre_authorized_codes.status")),
    };
    let tx_code = match (
        col::<Option<Vec<u8>>>(row, "tx_code_hash")?,
        col::<Option<String>>(row, "tx_code_input_mode")?,
        col::<Option<i16>>(row, "tx_code_length")?,
    ) {
        (None, None, None) => None,
        (Some(hash), Some(mode), Some(length)) => {
            let hash: [u8; 32] = hash
                .try_into()
                .map_err(|_| corrupted("pre_authorized_codes.tx_code_hash"))?;
            let length = u8::try_from(length)
                .map_err(|_| corrupted("pre_authorized_codes.tx_code_length"))?;
            Some(valid(
                TxCodeHash::from_parts(
                    hash,
                    valid(mode.parse(), "pre_authorized_codes.tx_code_input_mode")?,
                    length,
                ),
                "pre_authorized_codes.tx_code_length",
            )?)
        }
        _ => return Err(corrupted("pre_authorized_codes.tx_code_hash")),
    };
    let client_id = col::<Option<String>>(row, "client_id")?
        .map(|id| valid(ClientId::try_new(id), "pre_authorized_codes.client_id"))
        .transpose()?;
    let failures = col::<i16>(row, "tx_code_failures")?;
    Ok(PreAuthorizedCode::from_record(PreAuthorizedCodeRecord {
        id: hash_from_db(col(row, "id")?, "pre_authorized_codes.id")?,
        subject: valid(
            Subject::try_new(col(row, "subject")?),
            "pre_authorized_codes.subject",
        )?,
        client_id,
        credential_configuration_ids: col(row, "credential_configuration_ids")?,
        tx_code,
        tx_code_failures: u8::try_from(failures)
            .map_err(|_| corrupted("pre_authorized_codes.tx_code_failures"))?,
        status,
        issued_at: col(row, "issued_at")?,
        expires_at: col(row, "expires_at")?,
    }))
}

impl PreAuthorizedCodeRepository for PgUnitOfWork {
    fn insert(&mut self, code: &PreAuthorizedCode) -> BoxFuture<'_, Result<(), StoreError>> {
        let r = code.to_record();
        Box::pin(async move {
            let (status, grant_id) = status_to_db(&r.status);
            let (hash, mode, length) = tx_code_to_db(&r.tx_code);
            sqlx::query(
                "INSERT INTO pre_authorized_codes (id, subject, client_id, \
                 credential_configuration_ids, tx_code_hash, tx_code_input_mode, tx_code_length, \
                 tx_code_failures, status, grant_id, issued_at, expires_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
            )
            .bind(hash_to_db(&r.id))
            .bind(r.subject.as_inner())
            .bind(r.client_id.as_ref().map(ClientId::as_inner))
            .bind(&r.credential_configuration_ids)
            .bind(hash)
            .bind(mode)
            .bind(length)
            .bind(i16::from(r.tx_code_failures))
            .bind(status)
            .bind(grant_id)
            .bind(r.issued_at)
            .bind(r.expires_at)
            .execute(&mut *self.tx)
            .await
            .map(|_| ())
            .map_err(map_sqlx)
        })
    }

    fn find_for_update(
        &mut self,
        id: &TokenHash,
    ) -> BoxFuture<'_, Result<Option<PreAuthorizedCode>, StoreError>> {
        let id = *id;
        Box::pin(async move {
            let row = sqlx::query(
                "SELECT id, subject, client_id, credential_configuration_ids, tx_code_hash, \
                 tx_code_input_mode, tx_code_length, tx_code_failures, status, grant_id, \
                 issued_at, expires_at FROM pre_authorized_codes WHERE id = $1 FOR UPDATE",
            )
            .bind(hash_to_db(&id))
            .fetch_optional(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            row.as_ref().map(from_row).transpose()
        })
    }

    fn update(&mut self, code: &PreAuthorizedCode) -> BoxFuture<'_, Result<(), StoreError>> {
        let r = code.to_record();
        Box::pin(async move {
            let (status, grant_id) = status_to_db(&r.status);
            let done = sqlx::query(
                "UPDATE pre_authorized_codes SET tx_code_failures = $2, status = $3, \
                 grant_id = $4 WHERE id = $1",
            )
            .bind(hash_to_db(&r.id))
            .bind(i16::from(r.tx_code_failures))
            .bind(status)
            .bind(grant_id)
            .execute(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            if done.rows_affected() == 0 {
                return Err(not_found("pre-authorized code"));
            }
            Ok(())
        })
    }
}
