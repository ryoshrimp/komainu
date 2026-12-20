//! JWT access tokens (RFC 9068): the claims and the sender binding.

use serde::Serialize;
use time::OffsetDateTime;

use crate::signing::{PreparedSigners, SignerUnavailable};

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
    /// `{"jkt": ...}` for a DPoP-bound token (RFC 9449 §6.1), `{"x5t#S256": ...}` for a
    /// certificate-bound one (RFC 8705 §3.1).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cnf: Option<serde_json::Value>,
}

/// The longest access token the server issues, in bytes (encrypted or not). 1024 bytes below
/// the longest token `OpaqueToken` accepts, so that the form body `token=<token>&...` of a
/// Revocation or Introspection request fits in the form body limit (16384).
pub(crate) const MAX_ISSUED_ACCESS_TOKEN_LEN: usize = 15360;

/// Whether an access token of `len` bytes may be issued.
pub(crate) fn within_issue_limit(len: usize) -> bool {
    len <= MAX_ISSUED_ACCESS_TOKEN_LEN
}

/// The `typ` header value (RFC 9068 §2.1).
pub(crate) const ACCESS_TOKEN_TYP: &str = "at+jwt";

/// The message of `StoreError::Other` when `PreparedSigners::get` has no key.
pub(crate) fn signer_message(unavailable: SignerUnavailable) -> String {
    match unavailable {
        SignerUnavailable::NotConfigured => "access token signing is not configured".to_owned(),
        SignerUnavailable::NotEnabled(algorithm) => format!(
            "access token signing algorithm is not enabled: {}",
            algorithm.as_str()
        ),
        SignerUnavailable::Failed(message) => format!("access token signing failed: {message}"),
    }
}

/// What the tokens of a request are bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SenderBinding<'a> {
    None,
    /// The key of the DPoP proof (RFC 9449).
    Dpop(&'a komainu_domain::Jkt),
    /// The leaf certificate (RFC 8705 §3).
    Certificate(&'a komainu_domain::X5tS256),
}

impl<'a> SenderBinding<'a> {
    /// The key, for a DPoP binding.
    pub(crate) fn dpop(self) -> Option<&'a komainu_domain::Jkt> {
        match self {
            Self::Dpop(jkt) => Some(jkt),
            Self::None | Self::Certificate(_) => None,
        }
    }

    /// The `cnf` claim or member of a bound token.
    pub(crate) fn confirmation(self) -> Option<serde_json::Value> {
        match self {
            Self::None => None,
            Self::Dpop(jkt) => Some(serde_json::json!({ "jkt": jkt.as_str() })),
            Self::Certificate(x5t) => Some(serde_json::json!({ "x5t#S256": x5t.as_str() })),
        }
    }
}

/// When and with which keys `issue_tokens` issues.
#[derive(Clone, Copy)]
pub(crate) struct IssueAt<'a> {
    /// The grant type of the request (what `token.issued` records).
    pub grant_type: &'a komainu_domain::GrantType,
    pub now: OffsetDateTime,
    pub signers: &'a PreparedSigners,
    /// What the access token is bound to.
    pub access: SenderBinding<'a>,
    /// What the refresh token is bound to (public clients only).
    pub refresh: SenderBinding<'a>,
    /// The client instance key the refresh token is bound to (extension client authentication).
    pub instance_jkt: Option<&'a komainu_domain::Jkt>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_issue_limit_is_15360_bytes() {
        assert!(within_issue_limit(15360));
        assert!(!within_issue_limit(15361));
    }

    #[test]
    fn unavailable_signers_are_worded_for_access_tokens() {
        use komainu_domain::SigningAlgorithm;
        assert_eq!(
            signer_message(SignerUnavailable::NotConfigured),
            "access token signing is not configured"
        );
        assert_eq!(
            signer_message(SignerUnavailable::NotEnabled(SigningAlgorithm::Rs256)),
            "access token signing algorithm is not enabled: RS256"
        );
        assert_eq!(
            signer_message(SignerUnavailable::Failed("no key".to_owned())),
            "access token signing failed: no key"
        );
    }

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
