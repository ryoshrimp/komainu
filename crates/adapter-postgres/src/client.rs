//! `clients` table.

use std::str::FromStr;

use komainu_application::{BoxFuture, ClientRepository, ListPage, StoreError};
use komainu_domain::*;
use sqlx::postgres::PgRow;
use sqlx::types::Json;
use time::OffsetDateTime;

use crate::codec::{
    col, detail_types_from_db, detail_types_to_db, hash_from_db, hash_to_db, scope_from_db,
    scope_to_db, valid,
};
use crate::error::{corrupted, map_sqlx, not_found};
use crate::uow::PgUnitOfWork;

macro_rules! columns {
    () => {
        "id, name, client_type, auth_method, secret_hash, redirect_uris, grant_types, \
         allowed_scopes, default_scopes, skip_consent, jwks, jwks_uri, status, created_at, \
         updated_at, allowed_origins, access_token_format, access_token_audiences, \
         access_token_signing_alg, introspection_allowed, introspection_signed_response_alg, \
         introspection_encrypted_response_alg, introspection_encrypted_response_enc, \
         introspection_resources, origin, registration_metadata, registration_token_hash, \
         first_used_at, deleted_at, metadata_fetched_at, metadata_expires_at, frame_ancestors, \
         authorization_details_types, dpop_bound_access_tokens, \
         require_pushed_authorization_requests, security_profile, \
         require_signed_request_object, response_modes, authorization_signed_response_alg, \
         tls_client_auth_subject_kind, tls_client_auth_subject_value, \
         tls_client_certificate_bound_access_tokens"
    };
}

fn from_row(row: &PgRow) -> Result<Client, StoreError> {
    let secret_hash = col::<Option<Vec<u8>>>(row, "secret_hash")?
        .map(|b| hash_from_db(b, "clients.secret_hash"))
        .transpose()?;
    let redirect_uris = col::<Vec<String>>(row, "redirect_uris")?
        .into_iter()
        .map(|u| valid(RedirectUri::try_new(u), "clients.redirect_uris"))
        .collect::<Result<_, _>>()?;
    let allowed_origins = col::<Vec<String>>(row, "allowed_origins")?
        .into_iter()
        .map(|o| valid(Origin::try_new(o), "clients.allowed_origins"))
        .collect::<Result<_, _>>()?;
    let frame_ancestors = col::<Vec<String>>(row, "frame_ancestors")?
        .into_iter()
        .map(|o| valid(Origin::try_new(o), "clients.frame_ancestors"))
        .collect::<Result<_, _>>()?;
    let access_token_audiences = col::<Vec<String>>(row, "access_token_audiences")?
        .into_iter()
        .map(|u| valid(ResourceUri::try_new(u), "clients.access_token_audiences"))
        .collect::<Result<_, _>>()?;
    let introspection_resources = col::<Vec<String>>(row, "introspection_resources")?
        .into_iter()
        .map(|u| valid(ResourceUri::try_new(u), "clients.introspection_resources"))
        .collect::<Result<_, _>>()?;
    let introspection_encryption = match (
        col::<Option<String>>(row, "introspection_encrypted_response_alg")?,
        col::<Option<String>>(row, "introspection_encrypted_response_enc")?,
    ) {
        (None, None) => None,
        (Some(alg), Some(enc)) => Some(JweSettings {
            alg: JweAlgorithm::from_str(&alg)
                .map_err(|_| corrupted("clients.introspection_encrypted_response_alg"))?,
            enc: JweEncryption::from_str(&enc)
                .map_err(|_| corrupted("clients.introspection_encrypted_response_enc"))?,
        }),
        _ => return Err(corrupted("clients.introspection_encrypted_response_alg")),
    };
    let grant_types = col::<Vec<String>>(row, "grant_types")?
        .iter()
        .map(|g| GrantType::from_str(g).map_err(|_| corrupted("clients.grant_types")))
        .collect::<Result<_, _>>()?;
    let keys = match (
        col::<Option<String>>(row, "jwks")?,
        col::<Option<String>>(row, "jwks_uri")?,
    ) {
        (None, None) => None,
        (Some(jwks), None) => Some(ClientKeys::Jwks(valid(
            JwksDocument::try_new(jwks),
            "clients.jwks",
        )?)),
        (None, Some(uri)) => Some(ClientKeys::JwksUri(valid(
            JwksUri::try_new(uri),
            "clients.jwks_uri",
        )?)),
        (Some(_), Some(_)) => return Err(corrupted("clients.jwks")),
    };
    let origin = ClientOrigin::from_str(&col::<String>(row, "origin")?)
        .map_err(|_| corrupted("clients.origin"))?;
    let mut registration_metadata =
        col::<Option<Json<RegistrationMetadata>>>(row, "registration_metadata")?
            .map(|Json(metadata)| metadata);
    // A metadata document client keeps its display metadata in the same column.
    let metadata_document = if origin == ClientOrigin::MetadataDocument {
        Some(MetadataDocumentState {
            metadata: registration_metadata
                .take()
                .ok_or_else(|| corrupted("clients.registration_metadata"))?,
            fetched_at: col::<Option<OffsetDateTime>>(row, "metadata_fetched_at")?
                .ok_or_else(|| corrupted("clients.metadata_fetched_at"))?,
            expires_at: col::<Option<OffsetDateTime>>(row, "metadata_expires_at")?
                .ok_or_else(|| corrupted("clients.metadata_expires_at"))?,
        })
    } else {
        None
    };
    Ok(Client::from_record(ClientRecord {
        id: valid(ClientId::try_new(col(row, "id")?), "clients.id")?,
        name: valid(ClientName::try_new(col(row, "name")?), "clients.name")?,
        client_type: ClientType::from_str(&col::<String>(row, "client_type")?)
            .map_err(|_| corrupted("clients.client_type"))?,
        auth_method: TokenEndpointAuthMethod::from_str(&col::<String>(row, "auth_method")?)
            .map_err(|_| corrupted("clients.auth_method"))?,
        secret_hash,
        redirect_uris,
        grant_types,
        allowed_scopes: scope_from_db(col(row, "allowed_scopes")?, "clients.allowed_scopes")?,
        default_scopes: scope_from_db(col(row, "default_scopes")?, "clients.default_scopes")?,
        skip_consent: col(row, "skip_consent")?,
        keys,
        allowed_origins,
        frame_ancestors,
        authorization_details_types: detail_types_from_db(
            col(row, "authorization_details_types")?,
            "clients.authorization_details_types",
        )?,
        security_profile: col::<Option<String>>(row, "security_profile")?
            .map(|s| SecurityProfile::from_str(&s))
            .transpose()
            .map_err(|_| corrupted("clients.security_profile"))?,
        tls_client_auth_subject: match (
            col::<Option<String>>(row, "tls_client_auth_subject_kind")?,
            col::<Option<String>>(row, "tls_client_auth_subject_value")?,
        ) {
            (Some(kind), Some(value)) => Some(
                TlsClientAuthSubject::from_stored(&kind, &value)
                    .map_err(|_| corrupted("clients.tls_client_auth_subject"))?,
            ),
            (None, None) => None,
            _ => return Err(corrupted("clients.tls_client_auth_subject")),
        },
        status: ClientStatus::from_str(&col::<String>(row, "status")?)
            .map_err(|_| corrupted("clients.status"))?,
        origin,
        registration_metadata,
        registration_token_hash: col::<Option<Vec<u8>>>(row, "registration_token_hash")?
            .map(|b| hash_from_db(b, "clients.registration_token_hash"))
            .transpose()?,
        metadata_document,
        first_used_at: col(row, "first_used_at")?,
        deleted_at: col(row, "deleted_at")?,
        created_at: col(row, "created_at")?,
        updated_at: col(row, "updated_at")?,
        access_token: AccessTokenSettings {
            dpop_bound: col(row, "dpop_bound_access_tokens")?,
            tls_client_certificate_bound: col(row, "tls_client_certificate_bound_access_tokens")?,
            format: AccessTokenFormat::from_str(&col::<String>(row, "access_token_format")?)
                .map_err(|_| corrupted("clients.access_token_format"))?,
            audiences: access_token_audiences,
            signing_alg: SigningAlgorithm::from_str(&col::<String>(
                row,
                "access_token_signing_alg",
            )?)
            .map_err(|_| corrupted("clients.access_token_signing_alg"))?,
        },
        introspection: IntrospectionSettings {
            allowed: col(row, "introspection_allowed")?,
            signed_response_alg: SigningAlgorithm::from_str(&col::<String>(
                row,
                "introspection_signed_response_alg",
            )?)
            .map_err(|_| corrupted("clients.introspection_signed_response_alg"))?,
            encryption: introspection_encryption,
            resources: introspection_resources,
        },
        authorization: AuthorizationSettings {
            require_pushed_requests: col(row, "require_pushed_authorization_requests")?,
            require_signed_request_object: col(row, "require_signed_request_object")?,
            response_modes: col::<Option<Vec<String>>>(row, "response_modes")?
                .map(|modes| {
                    modes
                        .iter()
                        .map(|m| ResponseMode::from_str(m))
                        .collect::<Result<Vec<_>, _>>()
                })
                .transpose()
                .map_err(|_| corrupted("clients.response_modes"))?,
            signed_response_alg: SigningAlgorithm::from_str(&col::<String>(
                row,
                "authorization_signed_response_alg",
            )?)
            .map_err(|_| corrupted("clients.authorization_signed_response_alg"))?,
        },
    }))
}

impl PgUnitOfWork {
    async fn select_client(
        &mut self,
        id: String,
        for_update: bool,
    ) -> Result<Option<Client>, StoreError> {
        let sql = if for_update {
            concat!(
                "SELECT ",
                columns!(),
                " FROM clients WHERE id = $1 FOR UPDATE"
            )
        } else {
            concat!("SELECT ", columns!(), " FROM clients WHERE id = $1")
        };
        let row = sqlx::query(sql)
            .bind(id)
            .fetch_optional(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
        row.as_ref().map(from_row).transpose()
    }
}

impl ClientRepository for PgUnitOfWork {
    fn find(&mut self, id: &ClientId) -> BoxFuture<'_, Result<Option<Client>, StoreError>> {
        let id = id.as_inner().clone();
        Box::pin(self.select_client(id, false))
    }

    fn find_for_update(
        &mut self,
        id: &ClientId,
    ) -> BoxFuture<'_, Result<Option<Client>, StoreError>> {
        let id = id.as_inner().clone();
        Box::pin(self.select_client(id, true))
    }

    fn insert(&mut self, client: &Client) -> BoxFuture<'_, Result<(), StoreError>> {
        let r = client.to_record();
        Box::pin(async move {
            sqlx::query(
                "INSERT INTO clients (id, name, client_type, auth_method, secret_hash, \
                 redirect_uris, grant_types, allowed_scopes, default_scopes, skip_consent, \
                 jwks, jwks_uri, status, created_at, updated_at, allowed_origins, access_token_format, \
                 access_token_audiences, access_token_signing_alg, introspection_allowed, \
                 introspection_signed_response_alg, introspection_encrypted_response_alg, \
                 introspection_encrypted_response_enc, introspection_resources, origin, \
                 registration_metadata, registration_token_hash, first_used_at, deleted_at, \
                 metadata_fetched_at, metadata_expires_at, frame_ancestors, \
                 authorization_details_types, dpop_bound_access_tokens, \
                 require_pushed_authorization_requests, security_profile, \
                 require_signed_request_object, response_modes, \
                 authorization_signed_response_alg, tls_client_auth_subject_kind, \
                 tls_client_auth_subject_value, tls_client_certificate_bound_access_tokens) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, \
                 $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29, $30, $31, $32, \
                 $33, $34, $35, $36, $37, $38, $39, $40, $41, $42)",
            )
            .bind(r.id.as_inner())
            .bind(r.name.as_inner())
            .bind(r.client_type.as_str())
            .bind(r.auth_method.as_str())
            .bind(r.secret_hash.as_ref().map(hash_to_db))
            .bind(redirect_uris_to_db(&r))
            .bind(grant_types_to_db(&r))
            .bind(scope_to_db(&r.allowed_scopes))
            .bind(scope_to_db(&r.default_scopes))
            .bind(r.skip_consent)
            .bind(jwks_to_db(&r))
            .bind(jwks_uri_to_db(&r))
            .bind(r.status.as_str())
            .bind(r.created_at)
            .bind(r.updated_at)
            .bind(origins_to_db(&r.allowed_origins))
            .bind(r.access_token.format.as_str())
            .bind(access_token_audiences_to_db(&r))
            .bind(r.access_token.signing_alg.as_str())
            .bind(r.introspection.allowed)
            .bind(r.introspection.signed_response_alg.as_str())
            .bind(r.introspection.encryption.map(|e| e.alg.as_str()))
            .bind(r.introspection.encryption.map(|e| e.enc.as_str()))
            .bind(introspection_resources_to_db(&r))
            .bind(r.origin.as_str())
            .bind(registration_metadata_to_db(&r).map(Json))
            .bind(r.registration_token_hash.as_ref().map(hash_to_db))
            .bind(r.first_used_at)
            .bind(r.deleted_at)
            .bind(r.metadata_document.as_ref().map(|m| m.fetched_at))
            .bind(r.metadata_document.as_ref().map(|m| m.expires_at))
            .bind(origins_to_db(&r.frame_ancestors))
            .bind(detail_types_to_db(&r.authorization_details_types))
            .bind(r.access_token.dpop_bound)
            .bind(r.authorization.require_pushed_requests)
            .bind(r.security_profile.map(|p| p.as_str()))
            .bind(r.authorization.require_signed_request_object)
            .bind(response_modes_to_db(&r))
            .bind(r.authorization.signed_response_alg.as_str())
            .bind(r.tls_client_auth_subject.as_ref().map(|s| s.kind()))
            .bind(r.tls_client_auth_subject.as_ref().map(|s| s.value()))
            .bind(r.access_token.tls_client_certificate_bound)
            .execute(&mut *self.tx)
            .await
            .map(|_| ())
            .map_err(map_sqlx)
        })
    }

    fn update(&mut self, client: &Client) -> BoxFuture<'_, Result<(), StoreError>> {
        let r = client.to_record();
        Box::pin(async move {
            let done = sqlx::query(
                "UPDATE clients SET name = $2, client_type = $3, auth_method = $4, \
                 secret_hash = $5, redirect_uris = $6, grant_types = $7, allowed_scopes = $8, \
                 default_scopes = $9, skip_consent = $10, jwks = $11, jwks_uri = $12, \
                 status = $13, created_at = $14, updated_at = $15, \
                 allowed_origins = $16, access_token_format = $17, \
                 access_token_audiences = $18, access_token_signing_alg = $19, \
                 introspection_allowed = $20, introspection_signed_response_alg = $21, \
                 introspection_resources = $22, origin = $23, registration_metadata = $24, \
                 registration_token_hash = $25, deleted_at = $26, metadata_fetched_at = $27, \
                 metadata_expires_at = $28, frame_ancestors = $29, \
                 authorization_details_types = $30, dpop_bound_access_tokens = $31, \
                 require_pushed_authorization_requests = $32, \
                 introspection_encrypted_response_alg = $33, \
                 introspection_encrypted_response_enc = $34, \
                 security_profile = $35, \
                 require_signed_request_object = $36, \
                 response_modes = $37, \
                 authorization_signed_response_alg = $38, \
                 tls_client_auth_subject_kind = $39, \
                 tls_client_auth_subject_value = $40, \
                 tls_client_certificate_bound_access_tokens = $41 WHERE id = $1",
            )
            .bind(r.id.as_inner())
            .bind(r.name.as_inner())
            .bind(r.client_type.as_str())
            .bind(r.auth_method.as_str())
            .bind(r.secret_hash.as_ref().map(hash_to_db))
            .bind(redirect_uris_to_db(&r))
            .bind(grant_types_to_db(&r))
            .bind(scope_to_db(&r.allowed_scopes))
            .bind(scope_to_db(&r.default_scopes))
            .bind(r.skip_consent)
            .bind(jwks_to_db(&r))
            .bind(jwks_uri_to_db(&r))
            .bind(r.status.as_str())
            .bind(r.created_at)
            .bind(r.updated_at)
            .bind(origins_to_db(&r.allowed_origins))
            .bind(r.access_token.format.as_str())
            .bind(access_token_audiences_to_db(&r))
            .bind(r.access_token.signing_alg.as_str())
            .bind(r.introspection.allowed)
            .bind(r.introspection.signed_response_alg.as_str())
            .bind(introspection_resources_to_db(&r))
            .bind(r.origin.as_str())
            .bind(registration_metadata_to_db(&r).map(Json))
            .bind(r.registration_token_hash.as_ref().map(hash_to_db))
            .bind(r.deleted_at)
            .bind(r.metadata_document.as_ref().map(|m| m.fetched_at))
            .bind(r.metadata_document.as_ref().map(|m| m.expires_at))
            .bind(origins_to_db(&r.frame_ancestors))
            .bind(detail_types_to_db(&r.authorization_details_types))
            .bind(r.access_token.dpop_bound)
            .bind(r.authorization.require_pushed_requests)
            .bind(r.introspection.encryption.map(|e| e.alg.as_str()))
            .bind(r.introspection.encryption.map(|e| e.enc.as_str()))
            .bind(r.security_profile.map(|p| p.as_str()))
            .bind(r.authorization.require_signed_request_object)
            .bind(response_modes_to_db(&r))
            .bind(r.authorization.signed_response_alg.as_str())
            .bind(r.tls_client_auth_subject.as_ref().map(|s| s.kind()))
            .bind(r.tls_client_auth_subject.as_ref().map(|s| s.value()))
            .bind(r.access_token.tls_client_certificate_bound)
            .execute(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            if done.rows_affected() == 0 {
                return Err(not_found("client"));
            }
            Ok(())
        })
    }

    fn list(
        &mut self,
        page: &ListPage<ClientId>,
    ) -> BoxFuture<'_, Result<Vec<Client>, StoreError>> {
        let after = page.after.as_ref().map(|id| id.as_inner().clone());
        let limit = i64::from(page.limit);
        Box::pin(async move {
            // COLLATE "C" gives byte order, the same as the in-memory store's `Ord`.
            let rows = sqlx::query(concat!(
                "SELECT ",
                columns!(),
                " FROM clients WHERE ($1::text IS NULL OR id COLLATE \"C\" > $1::text COLLATE \"C\") \
                 ORDER BY id COLLATE \"C\" LIMIT $2"
            ))
            .bind(after)
            .bind(limit)
            .fetch_all(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            rows.iter().map(from_row).collect()
        })
    }

    fn find_by_registration_token_for_update(
        &mut self,
        hash: &TokenHash,
    ) -> BoxFuture<'_, Result<Option<Client>, StoreError>> {
        let hash = hash.as_bytes().to_vec();
        Box::pin(async move {
            let row = sqlx::query(concat!(
                "SELECT ",
                columns!(),
                " FROM clients WHERE registration_token_hash = $1 FOR UPDATE"
            ))
            .bind(hash)
            .fetch_optional(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            row.as_ref().map(from_row).transpose()
        })
    }

    fn mark_used(
        &mut self,
        id: &ClientId,
        now: OffsetDateTime,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        let id = id.as_inner().clone();
        Box::pin(async move {
            sqlx::query(
                "UPDATE clients SET first_used_at = $2 WHERE id = $1 AND first_used_at IS NULL",
            )
            .bind(id)
            .bind(now)
            .execute(&mut *self.tx)
            .await
            .map(|_| ())
            .map_err(map_sqlx)
        })
    }

    fn delete_unused_dynamic(
        &mut self,
        created_before: OffsetDateTime,
        now: OffsetDateTime,
    ) -> BoxFuture<'_, Result<Vec<ClientId>, StoreError>> {
        Box::pin(async move {
            let rows = sqlx::query(
                "UPDATE clients SET status = 'deleted', deleted_at = $2, updated_at = $2 \
                 WHERE origin = 'dynamic' AND first_used_at IS NULL AND status <> 'deleted' \
                 AND created_at <= $1 RETURNING id",
            )
            .bind(created_before)
            .bind(now)
            .fetch_all(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            let mut ids = rows
                .iter()
                .map(|row| valid(ClientId::try_new(col(row, "id")?), "clients.id"))
                .collect::<Result<Vec<_>, _>>()?;
            ids.sort();
            Ok(ids)
        })
    }

    fn delete_unused_metadata_document(
        &mut self,
        created_before: OffsetDateTime,
    ) -> BoxFuture<'_, Result<Vec<ClientId>, StoreError>> {
        Box::pin(async move {
            let rows = sqlx::query(
                "SELECT id FROM clients WHERE origin = 'metadata_document' \
                 AND first_used_at IS NULL AND status <> 'deleted' AND created_at <= $1 \
                 ORDER BY id COLLATE \"C\" FOR UPDATE",
            )
            .bind(created_before)
            .fetch_all(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            let ids = rows
                .iter()
                .map(|row| valid(ClientId::try_new(col(row, "id")?), "clients.id"))
                .collect::<Result<Vec<_>, _>>()?;
            let raw: Vec<String> = ids.iter().map(|id| id.as_inner().clone()).collect();
            // Same order as the purge of deleted clients; `trusted_issuer_clients` cascades.
            // The audit log keeps its `client_id` text and is left alone.
            macro_rules! delete_of_clients {
                ($table:literal) => {
                    sqlx::query(concat!(
                        "DELETE FROM ",
                        $table,
                        " WHERE client_id = ANY($1)"
                    ))
                    .bind(&raw)
                    .execute(&mut *self.tx)
                    .await
                    .map_err(map_sqlx)?
                };
            }
            delete_of_clients!("authorization_codes");
            // A code bound to nobody can still point at a grant of these clients.
            sqlx::query(
                "DELETE FROM pre_authorized_codes WHERE client_id = ANY($1) \
                 OR grant_id IN (SELECT id FROM grants WHERE client_id = ANY($1))",
            )
            .bind(&raw)
            .execute(&mut *self.tx)
            .await
            .map_err(map_sqlx)?;
            delete_of_clients!("device_authorizations");
            delete_of_clients!("access_tokens");
            delete_of_clients!("refresh_tokens");
            delete_of_clients!("authorization_requests");
            delete_of_clients!("deferred_authorization_errors");
            delete_of_clients!("pushed_authorization_requests");
            delete_of_clients!("consents");
            delete_of_clients!("grants");
            sqlx::query("DELETE FROM clients WHERE id = ANY($1)")
                .bind(&raw)
                .execute(&mut *self.tx)
                .await
                .map_err(map_sqlx)?;
            Ok(ids)
        })
    }
}

/// The `registration_metadata` column holds the display metadata of dynamic and metadata
/// document clients.
fn registration_metadata_to_db(r: &ClientRecord) -> Option<&RegistrationMetadata> {
    r.registration_metadata
        .as_ref()
        .or_else(|| r.metadata_document.as_ref().map(|m| &m.metadata))
}

fn response_modes_to_db(r: &ClientRecord) -> Option<Vec<&'static str>> {
    r.authorization
        .response_modes
        .as_ref()
        .map(|modes| modes.iter().map(ResponseMode::as_str).collect())
}

fn redirect_uris_to_db(r: &ClientRecord) -> Vec<String> {
    r.redirect_uris
        .iter()
        .map(|u| u.as_str().to_owned())
        .collect()
}

fn origins_to_db(origins: &[Origin]) -> Vec<String> {
    origins.iter().map(|o| o.as_str().to_owned()).collect()
}

fn access_token_audiences_to_db(r: &ClientRecord) -> Vec<String> {
    r.access_token
        .audiences
        .iter()
        .map(|u| u.as_str().to_owned())
        .collect()
}

fn introspection_resources_to_db(r: &ClientRecord) -> Vec<String> {
    r.introspection
        .resources
        .iter()
        .map(|u| u.as_str().to_owned())
        .collect()
}

fn grant_types_to_db(r: &ClientRecord) -> Vec<String> {
    r.grant_types
        .iter()
        .map(|g| g.as_str().to_owned())
        .collect()
}

fn jwks_to_db(r: &ClientRecord) -> Option<&str> {
    match &r.keys {
        Some(ClientKeys::Jwks(jwks)) => Some(jwks.as_str()),
        _ => None,
    }
}

fn jwks_uri_to_db(r: &ClientRecord) -> Option<&str> {
    match &r.keys {
        Some(ClientKeys::JwksUri(uri)) => Some(uri.as_str()),
        _ => None,
    }
}
