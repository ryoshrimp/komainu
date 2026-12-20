//! Reading the introspection response (RFC 7662 §2.2) and mapping it to a `VerifiedToken`.

use crate::confirmation::parse_cnf;
use crate::scope::parse_scope;
use crate::verifier::parse_authorization_details;
use crate::{Confirmation, VerifiedToken};
use serde_json::{Map, Value};
use time::OffsetDateTime;

use super::error::IntrospectionError;

pub(crate) enum Parsed {
    Inactive,
    Active(Map<String, Value>),
}

/// Checks the body. `url` is only used in the error.
pub(crate) fn parse_response(body: &[u8], url: &str) -> Result<Parsed, IntrospectionError> {
    let invalid = |reason| IntrospectionError::InvalidResponse {
        url: url.to_owned(),
        reason,
    };
    let Ok(Value::Object(members)) = serde_json::from_slice::<Value>(body) else {
        return Err(invalid("not a JSON object"));
    };
    classify(members, url)
}

/// Checks `active` of an object that is already read.
pub(crate) fn classify(
    members: Map<String, Value>,
    url: &str,
) -> Result<Parsed, IntrospectionError> {
    let invalid = |reason| IntrospectionError::InvalidResponse {
        url: url.to_owned(),
        reason,
    };
    match members.get("active") {
        Some(Value::Bool(false)) => Ok(Parsed::Inactive),
        Some(Value::Bool(true)) => Ok(Parsed::Active(members)),
        _ => Err(invalid("active is not a boolean")),
    }
}

/// A non-empty string member. `Err(())` when present but not one; `Ok(None)` when absent.
fn text<'a>(members: &'a Map<String, Value>, name: &str) -> Result<Option<&'a str>, ()> {
    match members.get(name) {
        None => Ok(None),
        Some(Value::String(s)) if !s.is_empty() => Ok(Some(s)),
        Some(_) => Err(()),
    }
}

fn audiences(value: Option<&Value>) -> Option<Vec<String>> {
    match value? {
        Value::String(s) if !s.is_empty() => Some(vec![s.clone()]),
        Value::Array(items) if !items.is_empty() => items
            .iter()
            .map(|v| match v {
                Value::String(s) if !s.is_empty() => Some(s.clone()),
                _ => None,
            })
            .collect(),
        _ => None,
    }
}

/// Maps an active answer. `None` when it cannot be mapped.
pub(crate) fn to_verified(
    members: &Map<String, Value>,
    now: OffsetDateTime,
    leeway: time::Duration,
) -> Option<VerifiedToken> {
    let mut dpop = false;
    if let Some(token_type) = members.get("token_type") {
        match token_type {
            Value::String(t) if t.eq_ignore_ascii_case("Bearer") => {}
            Value::String(t) if t.eq_ignore_ascii_case("DPoP") => dpop = true,
            _ => return None,
        }
    }
    let client_id = text(members, "client_id").ok().flatten()?;
    let subject = text(members, "sub").ok()?.filter(|sub| *sub != client_id);
    let scopes = match members.get("scope") {
        None => parse_scope(None)?,
        Some(Value::String(s)) => parse_scope(Some(s))?,
        Some(_) => return None,
    };
    let audiences = audiences(members.get("aud"))?;
    let exp = members.get("exp")?.as_i64()?;
    let expires_at = OffsetDateTime::from_unix_timestamp(exp).ok()?;
    if now >= expires_at.checked_add(leeway)? {
        return None;
    }
    let confirmation = match members.get("cnf") {
        None => None,
        Some(value) => Some(parse_cnf(value, None).ok()?),
    };
    // A DPoP token is bound to a key, so it must say which one.
    if dpop && !matches!(confirmation, Some(Confirmation::Jkt(_))) {
        return None;
    }
    let authorization_details = parse_authorization_details(members.get("authorization_details"))?;
    let mut token = VerifiedToken::new(client_id, scopes, audiences, expires_at)
        .with_authorization_details(authorization_details);
    if let Some(sub) = subject {
        token = token.with_subject(sub);
    }
    if let Some(confirmation) = confirmation {
        token = token.with_confirmation(confirmation);
    }
    Some(token)
}
