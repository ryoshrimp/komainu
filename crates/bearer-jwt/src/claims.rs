//! The mapping from JWT claims to `VerifiedToken` (§5.3).

use std::collections::BTreeSet;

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
    let scopes = parse_scopes(custom.scope.as_deref())?;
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

fn parse_scopes(scope: Option<&str>) -> Option<BTreeSet<String>> {
    let Some(scope) = scope else {
        return Some(BTreeSet::new());
    };
    scope
        .split(' ')
        .map(|s| is_scope_token(s).then(|| s.to_owned()))
        .collect()
}

/// RFC 6749 §3.3: `1*( %x21 / %x23-5B / %x5D-7E )`.
fn is_scope_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| matches!(b, 0x21 | 0x23..=0x5B | 0x5D..=0x7E))
}
