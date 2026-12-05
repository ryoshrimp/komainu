//! The mapping from JWT claims to `VerifiedToken` (§5.3).

use crate::VerifiedToken;
use crate::confirmation::parse_cnf;
use crate::verifier::parse_authorization_details;
use komainu_jose::VerifyingKey;
use komainu_jose::jwt::{Audience, Decoded};
use serde::{Deserialize, Deserializer};
use serde_json::Value;

/// The custom claims of an RFC 9068 access token that this module reads.
#[derive(serde::Deserialize)]
pub(crate) struct AccessTokenClaims {
    client_id: String,
    #[serde(default)]
    scope: Option<String>,
    /// Absent is `None`; `null` is `Some(Value::Null)` (which makes the token invalid).
    #[serde(default, deserialize_with = "present")]
    cnf: Option<Value>,
    /// Absent is `None`; `null` is `Some(Value::Null)` (which makes the token invalid).
    #[serde(default, deserialize_with = "present")]
    authorization_details: Option<Value>,
}

fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}

/// The thumbprint of the key in `cnf.jwk`. `None` when it is not a key this crate supports.
fn jwk_thumbprint(value: &Value) -> Option<String> {
    if !value.is_object() {
        return None;
    }
    VerifyingKey::from_jwk(&value.to_string())
        .ok()
        .map(|key| key.thumbprint())
}

/// `None` when the claims cannot be mapped (the token is then rejected).
pub(crate) fn to_verified(decoded: Decoded<AccessTokenClaims>) -> Option<VerifiedToken> {
    let Decoded { claims, .. } = decoded;
    let registered = claims.registered;
    let custom = claims.custom;

    if custom.client_id.is_empty() {
        return None;
    }
    let sub = registered.sub.filter(|s| !s.is_empty())?;
    let scopes = crate::scope::parse_scope(custom.scope.as_deref())?;
    let audiences = match registered.aud? {
        Audience::One(s) => vec![s],
        Audience::Many(v) => v,
    };
    let exp = registered.exp?;

    let subject = (sub != custom.client_id).then_some(sub);
    let confirmation = match &custom.cnf {
        None => None,
        Some(value) => Some(parse_cnf(value, Some(jwk_thumbprint)).ok()?),
    };
    let authorization_details = parse_authorization_details(custom.authorization_details.as_ref())?;
    let mut token = VerifiedToken::new(custom.client_id, scopes, audiences, exp)
        .with_authorization_details(authorization_details);
    if let Some(confirmation) = confirmation {
        token = token.with_confirmation(confirmation);
    }
    if let Some(subject) = subject {
        token = token.with_subject(subject);
    }
    Some(token)
}
