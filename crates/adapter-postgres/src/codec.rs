//! Conversions between domain values and database column values.

use komainu_application::StoreError;
use komainu_domain::{
    AuthorizationDetailType, AuthorizationDetails, ClientKeys, DomainError, IssuerState, Jkt,
    JwksDocument, JwksUri, ResourceUri, ScopeSet, ScopeToken, TokenHash, X5tS256,
};
use sqlx::postgres::PgRow;
use sqlx::{Decode, Row, Type};

use crate::error::{corrupted, map_sqlx};

/// Reads a column, mapping decode failures to a `StoreError`.
pub(crate) fn col<'r, T>(row: &'r PgRow, name: &str) -> Result<T, StoreError>
where
    T: Decode<'r, sqlx::Postgres> + Type<sqlx::Postgres>,
{
    row.try_get(name).map_err(map_sqlx)
}

/// Marks a domain validation failure on `column` as corrupted data.
pub(crate) fn valid<T>(value: Result<T, DomainError>, column: &str) -> Result<T, StoreError> {
    value.map_err(|_| corrupted(column))
}

/// Reads the keys of a row that holds exactly one of the columns `jwks` and `jwks_uri`.
pub(crate) fn keys_from_row(
    row: &PgRow,
    jwks_column: &str,
    uri_column: &str,
) -> Result<ClientKeys, StoreError> {
    match (
        col::<Option<String>>(row, "jwks")?,
        col::<Option<String>>(row, "jwks_uri")?,
    ) {
        (Some(jwks), None) => Ok(ClientKeys::Jwks(valid(
            JwksDocument::try_new(jwks),
            jwks_column,
        )?)),
        (None, Some(uri)) => Ok(ClientKeys::JwksUri(valid(
            JwksUri::try_new(uri),
            uri_column,
        )?)),
        _ => Err(corrupted(jwks_column)),
    }
}

/// The `jwks` column of `keys`.
pub(crate) fn keys_jwks_to_db(keys: &ClientKeys) -> Option<&str> {
    match keys {
        ClientKeys::Jwks(jwks) => Some(jwks.as_str()),
        ClientKeys::JwksUri(_) => None,
    }
}

/// The `jwks_uri` column of `keys`.
pub(crate) fn keys_uri_to_db(keys: &ClientKeys) -> Option<&str> {
    match keys {
        ClientKeys::JwksUri(uri) => Some(uri.as_str()),
        ClientKeys::Jwks(_) => None,
    }
}

pub(crate) fn scope_to_db(scope: &ScopeSet) -> Vec<String> {
    scope.iter().map(|t| t.as_str().to_owned()).collect()
}

pub(crate) fn scope_from_db(values: Vec<String>, column: &str) -> Result<ScopeSet, StoreError> {
    let tokens = values
        .into_iter()
        .map(|v| ScopeToken::try_new(v).map_err(|_| corrupted(column)))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ScopeSet::from_tokens(tokens))
}

pub(crate) fn resources_to_db(resources: &[ResourceUri]) -> Vec<String> {
    resources.iter().map(|u| u.as_str().to_owned()).collect()
}

pub(crate) fn resources_from_db(
    values: Vec<String>,
    column: &str,
) -> Result<Vec<ResourceUri>, StoreError> {
    values
        .into_iter()
        .map(|u| valid(ResourceUri::try_new(u), column))
        .collect()
}

pub(crate) fn details_to_db(details: &AuthorizationDetails) -> serde_json::Value {
    details.to_json()
}

pub(crate) fn details_from_db(
    value: serde_json::Value,
    column: &str,
) -> Result<AuthorizationDetails, StoreError> {
    AuthorizationDetails::from_json(value).map_err(|_| corrupted(column))
}

pub(crate) fn detail_types_to_db(types: &[AuthorizationDetailType]) -> Vec<String> {
    types.iter().map(|t| t.as_str().to_owned()).collect()
}

pub(crate) fn detail_types_from_db(
    values: Vec<String>,
    column: &str,
) -> Result<Vec<AuthorizationDetailType>, StoreError> {
    values
        .into_iter()
        .map(|t| AuthorizationDetailType::try_new(t).map_err(|_| corrupted(column)))
        .collect()
}

pub(crate) fn jkt_to_db(jkt: &Option<Jkt>) -> Option<&str> {
    jkt.as_ref().map(Jkt::as_str)
}

pub(crate) fn jkt_from_db(value: Option<String>, column: &str) -> Result<Option<Jkt>, StoreError> {
    value
        .map(|v| Jkt::parse(&v).map_err(|_| corrupted(column)))
        .transpose()
}

pub(crate) fn x5t_to_db(x5t: &Option<X5tS256>) -> Option<&str> {
    x5t.as_ref().map(X5tS256::as_str)
}

pub(crate) fn x5t_from_db(
    value: Option<String>,
    column: &str,
) -> Result<Option<X5tS256>, StoreError> {
    value
        .map(|v| X5tS256::parse(&v).map_err(|_| corrupted(column)))
        .transpose()
}

pub(crate) fn issuer_state_to_db(value: &Option<IssuerState>) -> Option<&str> {
    value.as_ref().map(IssuerState::as_str)
}

pub(crate) fn issuer_state_from_db(
    value: Option<String>,
    column: &str,
) -> Result<Option<IssuerState>, StoreError> {
    value
        .map(|v| valid(IssuerState::new(v), column))
        .transpose()
}

pub(crate) fn hash_to_db(hash: &TokenHash) -> &[u8] {
    hash.as_bytes().as_slice()
}

pub(crate) fn hash_from_db(bytes: Vec<u8>, column: &str) -> Result<TokenHash, StoreError> {
    let array: [u8; 32] = bytes.try_into().map_err(|_| corrupted(column))?;
    Ok(TokenHash::from_bytes(array))
}
