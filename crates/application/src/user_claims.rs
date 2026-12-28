//! The claims about a resource owner: the check applied to stored values, the claim names of
//! each scope, and the entry point for reading them.

use serde_json::{Map, Value};

use crate::port::{UnitOfWork, UserClaims, UserClaimsError, UserClaimsRequest};

/// The largest claims object, in bytes of compact JSON.
const MAX_BYTES: usize = 16384;

/// Names that the issuer of a token sets itself.
const RESERVED: &[&str] = &[
    "sub",
    "iss",
    "aud",
    "exp",
    "iat",
    "nbf",
    "jti",
    "auth_time",
    "nonce",
    "acr",
    "amr",
    "azp",
    "at_hash",
    "c_hash",
    "s_hash",
    "sid",
    "cnf",
    "_claim_names",
    "_claim_sources",
];

const PROFILE: &[&str] = &[
    "name",
    "family_name",
    "given_name",
    "middle_name",
    "nickname",
    "preferred_username",
    "profile",
    "picture",
    "website",
    "gender",
    "birthdate",
    "zoneinfo",
    "locale",
    "updated_at",
];
const EMAIL: &[&str] = &["email", "email_verified"];
const ADDRESS: &[&str] = &["address"];
const PHONE: &[&str] = &["phone_number", "phone_number_verified"];

/// Why claims cannot be stored. `Display` names the claim but never shows a value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum InvalidUserClaims {
    /// The compact JSON is longer than 16384 bytes.
    #[error("claims must be at most 16384 bytes as JSON")]
    TooLarge,
    /// A name or a value contains U+0000.
    #[error("claims must not contain U+0000")]
    NulCharacter,
    /// The claim is set by the issuer of a token.
    #[error("claim `{0}` cannot be set")]
    Reserved(String),
    /// The value of the claim is `null`.
    #[error("claim `{0}` must not be null")]
    Null(String),
    /// A standard claim (OpenID Connect Core 1.0 §5.1) has a value of the wrong type.
    #[error("claim `{name}` must be {expected}")]
    WrongType {
        name: String,
        expected: &'static str,
    },
}

/// Checks claims that are about to be stored: at most 16384 bytes as compact JSON, no U+0000,
/// no name the issuer sets itself, no top-level `null`, and the types of the standard claims.
/// Claims that are not standard may have any type.
pub fn validate_user_claims(claims: &Map<String, Value>) -> Result<(), InvalidUserClaims> {
    // Serializing a map with string keys cannot fail.
    if serde_json::to_vec(claims).map_or(true, |json| json.len() > MAX_BYTES) {
        return Err(InvalidUserClaims::TooLarge);
    }
    if object_has_nul(claims) {
        return Err(InvalidUserClaims::NulCharacter);
    }
    claims
        .iter()
        .try_for_each(|(name, value)| check_claim(name, value))
}

fn object_has_nul(object: &Map<String, Value>) -> bool {
    object
        .iter()
        .any(|(name, value)| name.contains('\0') || has_nul(value))
}

fn has_nul(value: &Value) -> bool {
    match value {
        Value::String(text) => text.contains('\0'),
        Value::Array(items) => items.iter().any(has_nul),
        Value::Object(object) => object_has_nul(object),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

fn check_claim(name: &str, value: &Value) -> Result<(), InvalidUserClaims> {
    if RESERVED.contains(&name) {
        return Err(InvalidUserClaims::Reserved(name.to_owned()));
    }
    if value.is_null() {
        return Err(InvalidUserClaims::Null(name.to_owned()));
    }
    let (valid, expected) = match name {
        "email_verified" | "phone_number_verified" => (value.is_boolean(), "a boolean"),
        "updated_at" => (value.as_u64().is_some(), "a non-negative integer"),
        "address" => (
            value
                .as_object()
                .is_some_and(|a| a.values().all(Value::is_string)),
            "an object of strings",
        ),
        _ if [PROFILE, EMAIL, PHONE].iter().any(|n| n.contains(&name)) => (
            value.as_str().is_some_and(|s| !s.is_empty()),
            "a non-empty string",
        ),
        _ => return Ok(()),
    };
    if valid {
        Ok(())
    } else {
        Err(InvalidUserClaims::WrongType {
            name: name.to_owned(),
            expected,
        })
    }
}

/// The claim names of a scope (OpenID Connect Core 1.0 §5.4). Empty for a scope without claims.
pub fn claim_names_for_scope(scope: &str) -> &'static [&'static str] {
    match scope {
        "profile" => PROFILE,
        "email" => EMAIL,
        "address" => ADDRESS,
        "phone" => PHONE,
        _ => &[],
    }
}

/// Reads claims from `source`, dropping those that are not in `request.names` and top-level
/// `null`s, so that a faulty implementation cannot release what was not asked for. `sub` is not
/// added.
pub async fn find_user_claims(
    source: &dyn UserClaims,
    uow: &mut dyn UnitOfWork,
    request: UserClaimsRequest<'_>,
) -> Result<Map<String, Value>, UserClaimsError> {
    let mut claims = source.claims(uow, request).await?;
    claims.retain(|name, value| !value.is_null() && request.names.contains(&name.as_str()));
    Ok(claims)
}
