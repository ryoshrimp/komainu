use std::fmt;

use time::{Duration, OffsetDateTime};

use crate::{ClientId, IssuerState, TokenHash};

/// Input of [`PushedAuthorizationRequest::create`].
#[derive(Debug, Clone)]
pub struct NewPushedAuthorizationRequest {
    /// SHA-256 of the random part of `request_uri` (`OpaqueToken::hash`).
    pub request_uri_hash: TokenHash,
    pub client_id: ClientId,
    /// The authorization request parameters other than `client_id`, in request order
    /// (see `AuthorizeParams::to_pairs`).
    pub parameters: Vec<(String, String)>,
    /// The `issuer_state` accepted at `/par`; `/authorize` copies it as is.
    pub issuer_state: Option<IssuerState>,
}

/// An authorization request pushed to `/par` (RFC 9126), usable once until `expires_at`.
///
/// `Debug` prints parameter names only: the values include `state` and `authorization_details`.
#[derive(Clone)]
pub struct PushedAuthorizationRequest {
    request_uri_hash: TokenHash,
    client_id: ClientId,
    parameters: Vec<(String, String)>,
    issuer_state: Option<IssuerState>,
    created_at: OffsetDateTime,
    expires_at: OffsetDateTime,
}

/// Persistence form of [`PushedAuthorizationRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushedAuthorizationRequestRecord {
    pub request_uri_hash: TokenHash,
    pub client_id: ClientId,
    pub parameters: Vec<(String, String)>,
    pub issuer_state: Option<IssuerState>,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

impl PushedAuthorizationRequest {
    pub fn create(new: NewPushedAuthorizationRequest, now: OffsetDateTime, ttl: Duration) -> Self {
        Self {
            request_uri_hash: new.request_uri_hash,
            client_id: new.client_id,
            parameters: new.parameters,
            issuer_state: new.issuer_state,
            created_at: now,
            expires_at: now.saturating_add(ttl),
        }
    }

    pub fn request_uri_hash(&self) -> &TokenHash {
        &self.request_uri_hash
    }

    pub fn client_id(&self) -> &ClientId {
        &self.client_id
    }

    pub fn parameters(&self) -> &[(String, String)] {
        &self.parameters
    }

    pub fn issuer_state(&self) -> Option<&IssuerState> {
        self.issuer_state.as_ref()
    }

    pub fn expires_at(&self) -> OffsetDateTime {
        self.expires_at
    }

    /// `expires_at <= now`.
    pub fn is_expired(&self, now: OffsetDateTime) -> bool {
        self.expires_at <= now
    }

    pub fn to_record(&self) -> PushedAuthorizationRequestRecord {
        PushedAuthorizationRequestRecord {
            request_uri_hash: self.request_uri_hash,
            client_id: self.client_id.clone(),
            parameters: self.parameters.clone(),
            issuer_state: self.issuer_state.clone(),
            created_at: self.created_at,
            expires_at: self.expires_at,
        }
    }

    /// Does not validate, like the other aggregates (the adapter trusts DB constraints).
    pub fn from_record(record: PushedAuthorizationRequestRecord) -> Self {
        Self {
            request_uri_hash: record.request_uri_hash,
            client_id: record.client_id,
            parameters: record.parameters,
            issuer_state: record.issuer_state,
            created_at: record.created_at,
            expires_at: record.expires_at,
        }
    }
}

impl fmt::Debug for PushedAuthorizationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.parameters.iter().map(|(n, _)| n.as_str()).collect();
        f.debug_struct("PushedAuthorizationRequest")
            .field("client_id", &self.client_id)
            .field("parameters", &names)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{OpaqueToken, Secret};

    fn pushed() -> PushedAuthorizationRequest {
        let token = OpaqueToken::try_new(Secret::new("uri-token".to_owned())).unwrap();
        PushedAuthorizationRequest::create(
            NewPushedAuthorizationRequest {
                request_uri_hash: token.hash(),
                client_id: ClientId::try_new("c1".to_owned()).unwrap(),
                parameters: vec![
                    ("response_type".to_owned(), "code".to_owned()),
                    ("state".to_owned(), "secret-state-value".to_owned()),
                ],
                issuer_state: None,
            },
            OffsetDateTime::UNIX_EPOCH,
            Duration::seconds(60),
        )
    }

    #[test]
    fn expiry_boundary() {
        let p = pushed();
        let expiry = OffsetDateTime::UNIX_EPOCH + Duration::seconds(60);
        assert!(!p.is_expired(expiry - Duration::seconds(1)));
        assert!(p.is_expired(expiry));
        assert_eq!(p.expires_at(), expiry);
    }

    #[test]
    fn debug_hides_values() {
        let debug = format!("{:?}", pushed());
        assert!(debug.contains("state"));
        assert!(!debug.contains("secret-state-value"));
    }

    #[test]
    fn record_round_trip() {
        let record = pushed().to_record();
        assert_eq!(
            PushedAuthorizationRequest::from_record(record.clone()).to_record(),
            record
        );
    }

    #[test]
    fn create_with_max_ttl_saturates() {
        let now = OffsetDateTime::UNIX_EPOCH;
        let base = pushed().to_record();
        let p = PushedAuthorizationRequest::create(
            NewPushedAuthorizationRequest {
                request_uri_hash: base.request_uri_hash,
                client_id: base.client_id,
                parameters: Vec::new(),
                issuer_state: None,
            },
            now,
            Duration::MAX,
        );
        assert_eq!(p.expires_at(), now.saturating_add(Duration::MAX));
    }
}
