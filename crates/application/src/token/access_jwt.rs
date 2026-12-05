//! JWT access tokens (RFC 9068): the signing keys taken out before the unit of work opens and
//! the claims.

use std::sync::Arc;

use komainu_domain::SigningAlgorithm;
use komainu_jose::SigningKey;
use serde::Serialize;
use time::OffsetDateTime;

use crate::signing::SigningKeyService;

/// RFC 9068 custom claims (the registered ones go in `RegisteredClaims`).
#[derive(Serialize)]
pub(crate) struct AccessTokenClaims {
    pub client_id: String,
    /// Space-separated, in `ScopeSet` order. Omitted when the scope is empty.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// RFC 9396 §9. Omitted when there is no element.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization_details: Option<serde_json::Value>,
    /// RFC 9449 §6.1: `{"jkt": ...}` for a DPoP-bound token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cnf: Option<serde_json::Value>,
}

/// The `typ` header value (RFC 9068 §2.1).
pub(crate) const ACCESS_TOKEN_TYP: &str = "at+jwt";

type SignerEntry = (SigningAlgorithm, Result<Arc<SigningKey>, String>);

/// Signing keys taken out before the unit of work opens (one entry per enabled algorithm).
pub(crate) struct AccessTokenSigners {
    /// `None` when `Dependencies::signing_keys` is `None`.
    entries: Option<Vec<SignerEntry>>,
}

impl AccessTokenSigners {
    /// For each algorithm in `SigningConfig::algorithms()`, calls `SigningKeyService::signer`.
    /// A failure is kept as `Err(error.to_string())` and does not fail the request here.
    pub(crate) async fn prepare(signing_keys: Option<&SigningKeyService>) -> AccessTokenSigners {
        let Some(service) = signing_keys else {
            return AccessTokenSigners { entries: None };
        };
        let mut entries = Vec::new();
        for &algorithm in service.config().algorithms() {
            let key = service.signer(algorithm).await.map_err(|e| e.to_string());
            entries.push((algorithm, key));
        }
        AccessTokenSigners {
            entries: Some(entries),
        }
    }

    /// The message goes into `StoreError::Other`.
    pub(crate) fn get(&self, algorithm: SigningAlgorithm) -> Result<&SigningKey, String> {
        let entries = self
            .entries
            .as_ref()
            .ok_or_else(|| "access token signing is not configured".to_owned())?;
        match entries.iter().find(|(a, _)| *a == algorithm) {
            None => Err(format!(
                "access token signing algorithm is not enabled: {}",
                algorithm.as_str()
            )),
            Some((_, Err(message))) => Err(format!("access token signing failed: {message}")),
            Some((_, Ok(key))) => Ok(key),
        }
    }
}

/// When and with which keys `issue_tokens` issues.
#[derive(Clone, Copy)]
pub(crate) struct IssueAt<'a> {
    pub now: OffsetDateTime,
    pub signers: &'a AccessTokenSigners,
    /// The key the access token is bound to (DPoP).
    pub access_jkt: Option<&'a komainu_domain::Jkt>,
    /// The key the refresh token is bound to (DPoP, public clients only).
    pub refresh_jkt: Option<&'a komainu_domain::Jkt>,
    /// The client instance key the refresh token is bound to (extension client authentication).
    pub instance_jkt: Option<&'a komainu_domain::Jkt>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_scope_is_omitted() {
        let claims = |scope| AccessTokenClaims {
            client_id: "c".to_owned(),
            scope,
            authorization_details: None,
            cnf: None,
        };
        let json = |c: &AccessTokenClaims| serde_json::to_string(c).unwrap();
        assert_eq!(json(&claims(None)), r#"{"client_id":"c"}"#);
        assert_eq!(
            json(&claims(Some("read".to_owned()))),
            r#"{"client_id":"c","scope":"read"}"#
        );
    }
}
