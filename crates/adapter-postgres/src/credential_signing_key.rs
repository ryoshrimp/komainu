//! `credential_signing_keys` table.

use std::str::FromStr;

use komainu_application::{BoxFuture, CredentialSigningKeyRepository, StoreError};
use komainu_domain::*;
use sqlx::postgres::PgRow;
use time::OffsetDateTime;

use crate::codec::{col, valid};
use crate::error::{corrupted, map_sqlx};
use crate::uow::PgUnitOfWork;

fn from_row(row: &PgRow) -> Result<CredentialSigningKey, StoreError> {
    let chain: Option<Vec<Vec<u8>>> = col(row, "certificate_chain")?;
    let not_before: Option<OffsetDateTime> = col(row, "not_before")?;
    let not_after: Option<OffsetDateTime> = col(row, "not_after")?;
    let certificate = match (chain, not_before, not_after) {
        (Some(chain), Some(not_before), Some(not_after)) => Some(CredentialCertificate {
            chain,
            not_before,
            not_after,
        }),
        (None, None, None) => None,
        _ => return Err(corrupted("credential_signing_keys.certificate_chain")),
    };
    Ok(CredentialSigningKey::from_record(
        CredentialSigningKeyRecord {
            kid: valid(
                SigningKeyId::try_new(col(row, "kid")?),
                "credential_signing_keys.kid",
            )?,
            usage: CredentialKeyUsage::from_str(&col::<String>(row, "usage")?)
                .map_err(|_| corrupted("credential_signing_keys.usage"))?,
            algorithm: SigningAlgorithm::from_str(&col::<String>(row, "algorithm")?)
                .map_err(|_| corrupted("credential_signing_keys.algorithm"))?,
            sealed_private_key: valid(
                SealedPrivateKey::new(col(row, "sealed_private_key")?),
                "credential_signing_keys.sealed_private_key",
            )?,
            public_jwk: valid(
                PublicJwk::try_new(col(row, "public_jwk")?),
                "credential_signing_keys.public_jwk",
            )?,
            certificate,
            created_at: col(row, "created_at")?,
        },
    ))
}

impl CredentialSigningKeyRepository for PgUnitOfWork {
    fn list(&mut self) -> BoxFuture<'_, Result<Vec<CredentialSigningKey>, StoreError>> {
        Box::pin(async move {
            let rows = sqlx::query(
                "SELECT kid, usage, algorithm, sealed_private_key, public_jwk, certificate_chain, \
                 not_before, not_after, created_at FROM credential_signing_keys \
                 ORDER BY created_at, kid COLLATE \"C\"",
            )
            .fetch_all(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            rows.iter().map(from_row).collect()
        })
    }

    fn get(
        &mut self,
        kid: &SigningKeyId,
    ) -> BoxFuture<'_, Result<Option<CredentialSigningKey>, StoreError>> {
        let kid = kid.as_inner().clone();
        Box::pin(async move {
            let row = sqlx::query(
                "SELECT kid, usage, algorithm, sealed_private_key, public_jwk, certificate_chain, \
                 not_before, not_after, created_at FROM credential_signing_keys WHERE kid = $1",
            )
            .bind(kid)
            .fetch_optional(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            row.as_ref().map(from_row).transpose()
        })
    }

    fn insert(&mut self, key: &CredentialSigningKey) -> BoxFuture<'_, Result<(), StoreError>> {
        let r = key.to_record();
        Box::pin(async move {
            let (chain, not_before, not_after) = match r.certificate {
                Some(c) => (Some(c.chain), Some(c.not_before), Some(c.not_after)),
                None => (None, None, None),
            };
            sqlx::query(
                "INSERT INTO credential_signing_keys (kid, usage, algorithm, sealed_private_key, \
                 public_jwk, certificate_chain, not_before, not_after, created_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            )
            .bind(r.kid.as_inner())
            .bind(r.usage.as_str())
            .bind(r.algorithm.as_str())
            .bind(r.sealed_private_key.as_bytes())
            .bind(r.public_jwk.as_inner())
            .bind(chain)
            .bind(not_before)
            .bind(not_after)
            .bind(r.created_at)
            .execute(&mut *self.tx)
            .await
            .map(|_| ())
            .map_err(map_sqlx)
        })
    }

    fn set_certificate(
        &mut self,
        kid: &SigningKeyId,
        certificate: &CredentialCertificate,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        let kid = kid.as_inner().clone();
        let certificate = certificate.clone();
        Box::pin(async move {
            let done = sqlx::query(
                "UPDATE credential_signing_keys SET certificate_chain = $2, not_before = $3, \
                 not_after = $4 WHERE kid = $1",
            )
            .bind(kid)
            .bind(certificate.chain)
            .bind(certificate.not_before)
            .bind(certificate.not_after)
            .execute(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            Ok(done.rows_affected() > 0)
        })
    }

    fn delete(&mut self, kid: &SigningKeyId) -> BoxFuture<'_, Result<bool, StoreError>> {
        let kid = kid.as_inner().clone();
        Box::pin(async move {
            let done = sqlx::query("DELETE FROM credential_signing_keys WHERE kid = $1")
                .bind(kid)
                .execute(&mut *self.tx)
                .await
                .map_err(map_sqlx)?;
            Ok(done.rows_affected() > 0)
        })
    }
}
