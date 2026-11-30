//! The mapping from JWT claims to `VerifiedToken` (§5.3).

use komainu_bearer::VerifiedToken;
use komainu_jose::jwt::{Audience, Decoded};

/// The custom claims of an RFC 9068 access token that this crate reads.
#[derive(serde::Deserialize)]
pub(crate) struct AccessTokenClaims {
    client_id: String,
    #[serde(default)]
    scope: Option<String>,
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
    let scopes = komainu_bearer::parse_scope(custom.scope.as_deref())?;
    let audiences = match registered.aud? {
        Audience::One(s) => vec![s],
        Audience::Many(v) => v,
    };
    let exp = registered.exp?;

    let subject = (sub != custom.client_id).then_some(sub);
    let mut token = VerifiedToken::new(custom.client_id, scopes, audiences, exp);
    if let Some(subject) = subject {
        token = token.with_subject(subject);
    }
    Some(token)
}
