//! PostgreSQL adapter for komainu.
//!
//! Implements the application's storage ports (`UnitOfWorkFactory`, `UnitOfWork` and the
//! repositories) on top of sqlx. Token identifiers are stored as SHA-256 hashes only; no
//! plaintext token is ever written.

mod access_token;
mod audit;
mod authorization_code;
mod authorization_request;
mod client;
mod codec;
mod consent;
mod credential_signing_key;
mod deferred_error;
mod device_authorization;
mod error;
mod grant;
mod initial_access_token;
mod pre_authorized_code;
mod purge;
mod pushed_authorization_request;
mod refresh_token;
mod resource_server;
mod session;
mod signing_key;
mod subject_mapping;
mod trusted_issuer;
mod uow;
mod used_assertion;
mod user;
mod user_claims;
mod user_code_attempt;

use std::borrow::Cow;
use std::time::Duration;

use komainu_application::StoreError;
use komainu_domain::Secret;
use sqlx::PgPool;
use sqlx::SqlSafeStr;
use sqlx::migrate::{Migration, MigrationType, Migrator};
use sqlx::postgres::PgPoolOptions;

use crate::error::map_sqlx;

pub use crate::uow::PgUnitOfWorkFactory;

/// Connection settings for [`connect`].
#[derive(Debug)]
pub struct PgStoreConfig {
    /// Connection URL, for example `postgres://user:pass@host/db`.
    pub url: Secret<String>,
    /// Upper bound of pooled connections.
    pub max_connections: u32,
    /// How long to wait for a free connection.
    pub acquire_timeout: Duration,
}

impl PgStoreConfig {
    /// Settings with the default pool size (10) and acquire timeout (5 seconds).
    pub fn new(url: Secret<String>) -> Self {
        Self {
            url,
            max_connections: 10,
            acquire_timeout: Duration::from_secs(5),
        }
    }
}

/// Opens a connection pool. Does not run migrations; see [`migrate`].
pub async fn connect(config: &PgStoreConfig) -> Result<PgPool, StoreError> {
    PgPoolOptions::new()
        .max_connections(config.max_connections)
        .acquire_timeout(config.acquire_timeout)
        .connect(config.url.expose_secret_ref())
        .await
        .map_err(map_sqlx)
}

/// Applies the embedded migrations. Safe to run repeatedly.
pub async fn migrate(pool: &PgPool) -> Result<(), StoreError> {
    let init = Migration::new(
        1,
        Cow::Borrowed("init"),
        MigrationType::Simple,
        include_str!("../migrations/0001_init.sql").into_sql_str(),
        false,
    );
    let client_request = Migration::new(
        2,
        Cow::Borrowed("client_request_revocation"),
        MigrationType::Simple,
        include_str!("../migrations/0002_client_request_revocation.sql").into_sql_str(),
        false,
    );
    let pkce = Migration::new(
        3,
        Cow::Borrowed("pkce"),
        MigrationType::Simple,
        include_str!("../migrations/0003_pkce.sql").into_sql_str(),
        false,
    );
    let assertion = Migration::new(
        4,
        Cow::Borrowed("assertion"),
        MigrationType::Simple,
        include_str!("../migrations/0004_assertion.sql").into_sql_str(),
        false,
    );
    let signing_keys = Migration::new(
        5,
        Cow::Borrowed("signing_keys"),
        MigrationType::Simple,
        include_str!("../migrations/0005_signing_keys.sql").into_sql_str(),
        false,
    );
    let client_allowed_origins = Migration::new(
        6,
        Cow::Borrowed("client_allowed_origins"),
        MigrationType::Simple,
        include_str!("../migrations/0006_client_allowed_origins.sql").into_sql_str(),
        false,
    );
    let client_access_token_format = Migration::new(
        7,
        Cow::Borrowed("client_access_token_format"),
        MigrationType::Simple,
        include_str!("../migrations/0007_client_access_token_format.sql").into_sql_str(),
        false,
    );
    let client_introspection = Migration::new(
        8,
        Cow::Borrowed("client_introspection"),
        MigrationType::Simple,
        include_str!("../migrations/0008_client_introspection.sql").into_sql_str(),
        false,
    );
    let client_introspection_signed_response_alg = Migration::new(
        9,
        Cow::Borrowed("client_introspection_signed_response_alg"),
        MigrationType::Simple,
        include_str!("../migrations/0009_client_introspection_signed_response_alg.sql")
            .into_sql_str(),
        false,
    );
    let resource_indicators = Migration::new(
        10,
        Cow::Borrowed("resource_indicators"),
        MigrationType::Simple,
        include_str!("../migrations/0010_resource_indicators.sql").into_sql_str(),
        false,
    );
    let deferred_authorization_errors = Migration::new(
        11,
        Cow::Borrowed("deferred_authorization_errors"),
        MigrationType::Simple,
        include_str!("../migrations/0011_deferred_authorization_errors.sql").into_sql_str(),
        false,
    );
    let dynamic_client_registration = Migration::new(
        12,
        Cow::Borrowed("dynamic_client_registration"),
        MigrationType::Simple,
        include_str!("../migrations/0012_dynamic_client_registration.sql").into_sql_str(),
        false,
    );
    let client_id_metadata_document = Migration::new(
        13,
        Cow::Borrowed("client_id_metadata_document"),
        MigrationType::Simple,
        include_str!("../migrations/0013_client_id_metadata_document.sql").into_sql_str(),
        false,
    );
    let authorization_codes_challenge_index = Migration::new(
        14,
        Cow::Borrowed("authorization_codes_challenge_index"),
        MigrationType::Simple,
        include_str!("../migrations/0014_authorization_codes_challenge_index.sql").into_sql_str(),
        false,
    );
    let client_frame_ancestors = Migration::new(
        15,
        Cow::Borrowed("client_frame_ancestors"),
        MigrationType::Simple,
        include_str!("../migrations/0015_client_frame_ancestors.sql").into_sql_str(),
        false,
    );
    let rich_authorization_requests = Migration::new(
        16,
        Cow::Borrowed("rich_authorization_requests"),
        MigrationType::Simple,
        include_str!("../migrations/0016_rich_authorization_requests.sql").into_sql_str(),
        false,
    );
    let dpop = Migration::new(
        17,
        Cow::Borrowed("dpop"),
        MigrationType::Simple,
        include_str!("../migrations/0017_dpop.sql").into_sql_str(),
        false,
    );
    let pushed_authorization_requests = Migration::new(
        18,
        Cow::Borrowed("pushed_authorization_requests"),
        MigrationType::Simple,
        include_str!("../migrations/0018_pushed_authorization_requests.sql").into_sql_str(),
        false,
    );
    let pre_authorized_codes = Migration::new(
        19,
        Cow::Borrowed("pre_authorized_codes"),
        MigrationType::Simple,
        include_str!("../migrations/0019_pre_authorized_codes.sql").into_sql_str(),
        false,
    );
    let credential_signing_keys = Migration::new(
        20,
        Cow::Borrowed("credential_signing_keys"),
        MigrationType::Simple,
        include_str!("../migrations/0020_credential_signing_keys.sql").into_sql_str(),
        false,
    );
    let extension_client_authentication = Migration::new(
        21,
        Cow::Borrowed("extension_client_authentication"),
        MigrationType::Simple,
        include_str!("../migrations/0021_extension_client_authentication.sql").into_sql_str(),
        false,
    );
    let credential_key_request_encryption = Migration::new(
        22,
        Cow::Borrowed("credential_key_request_encryption"),
        MigrationType::Simple,
        include_str!("../migrations/0022_credential_key_request_encryption.sql").into_sql_str(),
        false,
    );
    let resource_servers = Migration::new(
        23,
        Cow::Borrowed("resource_servers"),
        MigrationType::Simple,
        include_str!("../migrations/0023_resource_servers.sql").into_sql_str(),
        false,
    );
    let access_token_jti = Migration::new(
        24,
        Cow::Borrowed("access_token_jti"),
        MigrationType::Simple,
        include_str!("../migrations/0024_access_token_jti.sql").into_sql_str(),
        false,
    );
    let client_introspection_encryption = Migration::new(
        25,
        Cow::Borrowed("client_introspection_encryption"),
        MigrationType::Simple,
        include_str!("../migrations/0025_client_introspection_encryption.sql").into_sql_str(),
        false,
    );
    let credential_data = Migration::new(
        26,
        Cow::Borrowed("credential_data"),
        MigrationType::Simple,
        include_str!("../migrations/0026_credential_data.sql").into_sql_str(),
        false,
    );
    let credential_key_status_list = Migration::new(
        27,
        Cow::Borrowed("credential_key_status_list"),
        MigrationType::Simple,
        include_str!("../migrations/0027_credential_key_status_list.sql").into_sql_str(),
        false,
    );
    let pushed_request_completion = Migration::new(
        28,
        Cow::Borrowed("pushed_request_completion"),
        MigrationType::Simple,
        include_str!("../migrations/0028_pushed_request_completion.sql").into_sql_str(),
        false,
    );
    let client_security_profile = Migration::new(
        29,
        Cow::Borrowed("client_security_profile"),
        MigrationType::Simple,
        include_str!("../migrations/0029_client_security_profile.sql").into_sql_str(),
        false,
    );
    let client_require_signed_request_object = Migration::new(
        30,
        Cow::Borrowed("client_require_signed_request_object"),
        MigrationType::Simple,
        include_str!("../migrations/0030_client_require_signed_request_object.sql").into_sql_str(),
        false,
    );
    let client_authorization_response = Migration::new(
        31,
        Cow::Borrowed("client_authorization_response"),
        MigrationType::Simple,
        include_str!("../migrations/0031_client_authorization_response.sql").into_sql_str(),
        false,
    );
    let signed_authorization_response = Migration::new(
        32,
        Cow::Borrowed("signed_authorization_response"),
        MigrationType::Simple,
        include_str!("../migrations/0032_signed_authorization_response.sql").into_sql_str(),
        false,
    );
    let client_tls_client_auth = Migration::new(
        33,
        Cow::Borrowed("client_tls_client_auth"),
        MigrationType::Simple,
        include_str!("../migrations/0033_client_tls_client_auth.sql").into_sql_str(),
        false,
    );
    let certificate_bound_tokens = Migration::new(
        34,
        Cow::Borrowed("certificate_bound_tokens"),
        MigrationType::Simple,
        include_str!("../migrations/0034_certificate_bound_tokens.sql").into_sql_str(),
        false,
    );
    let device_authorizations = Migration::new(
        35,
        Cow::Borrowed("device_authorizations"),
        MigrationType::Simple,
        include_str!("../migrations/0035_device_authorizations.sql").into_sql_str(),
        false,
    );
    let user_claims = Migration::new(
        36,
        Cow::Borrowed("user_claims"),
        MigrationType::Simple,
        include_str!("../migrations/0036_user_claims.sql").into_sql_str(),
        false,
    );
    let trusted_issuer_jwks_uri = Migration::new(
        37,
        Cow::Borrowed("trusted_issuer_jwks_uri"),
        MigrationType::Simple,
        include_str!("../migrations/0037_trusted_issuer_jwks_uri.sql").into_sql_str(),
        false,
    );
    Migrator::with_migrations(vec![
        init,
        client_request,
        pkce,
        assertion,
        signing_keys,
        client_allowed_origins,
        client_access_token_format,
        client_introspection,
        client_introspection_signed_response_alg,
        resource_indicators,
        deferred_authorization_errors,
        dynamic_client_registration,
        client_id_metadata_document,
        authorization_codes_challenge_index,
        client_frame_ancestors,
        rich_authorization_requests,
        dpop,
        pushed_authorization_requests,
        pre_authorized_codes,
        credential_signing_keys,
        extension_client_authentication,
        credential_key_request_encryption,
        resource_servers,
        access_token_jti,
        client_introspection_encryption,
        credential_data,
        credential_key_status_list,
        pushed_request_completion,
        client_security_profile,
        client_require_signed_request_object,
        client_authorization_response,
        signed_authorization_response,
        client_tls_client_auth,
        certificate_bound_tokens,
        device_authorizations,
        user_claims,
        trusted_issuer_jwks_uri,
    ])
    .run(pool)
    .await
    .map_err(|e| StoreError::Other(format!("migration failed: {e}")))
}
