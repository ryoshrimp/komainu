use std::fmt;

use time::{Duration, OffsetDateTime};

use crate::{ClientId, IssuerState, TokenHash};

/// Input of [`PushedAuthorizationRequest::create`].
///
/// `Debug` prints parameter names only, like the aggregate.
#[derive(Clone)]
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

/// An authorization request pushed to `/par` (RFC 9126). `/authorize` can load it until
/// `expires_at`, and the completion of an authorization made from it uses it up.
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
    used_at: Option<OffsetDateTime>,
    retain_until: OffsetDateTime,
}

/// Persistence form of [`PushedAuthorizationRequest`].
///
/// `Debug` prints parameter names only, like the aggregate.
#[derive(Clone, PartialEq, Eq)]
pub struct PushedAuthorizationRequestRecord {
    pub request_uri_hash: TokenHash,
    pub client_id: ClientId,
    pub parameters: Vec<(String, String)>,
    pub issuer_state: Option<IssuerState>,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    /// When an authorization request made from this one was completed (code issued or denied).
    pub used_at: Option<OffsetDateTime>,
    /// Until when the row is kept (purge). `expires_at` + `authorization_request_ttl`.
    pub retain_until: OffsetDateTime,
}

impl PushedAuthorizationRequest {
    /// `retention` is how long the row is kept after `expires_at`.
    pub fn create(
        new: NewPushedAuthorizationRequest,
        now: OffsetDateTime,
        ttl: Duration,
        retention: Duration,
    ) -> Self {
        let expires_at = now.saturating_add(ttl);
        Self {
            request_uri_hash: new.request_uri_hash,
            client_id: new.client_id,
            parameters: new.parameters,
            issuer_state: new.issuer_state,
            created_at: now,
            expires_at,
            used_at: None,
            retain_until: expires_at.saturating_add(retention),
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

    pub fn used_at(&self) -> Option<OffsetDateTime> {
        self.used_at
    }

    pub fn retain_until(&self) -> OffsetDateTime {
        self.retain_until
    }

    /// `used_at` is set.
    pub fn is_used(&self) -> bool {
        self.used_at.is_some()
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
            used_at: self.used_at,
            retain_until: self.retain_until,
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
            used_at: record.used_at,
            retain_until: record.retain_until,
        }
    }
}

/// The parameter names, for `Debug`: the values include `state` and `login_hint`.
fn names(parameters: &[(String, String)]) -> Vec<&str> {
    parameters.iter().map(|(n, _)| n.as_str()).collect()
}

impl fmt::Debug for NewPushedAuthorizationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewPushedAuthorizationRequest")
            .field("client_id", &self.client_id)
            .field("parameters", &names(&self.parameters))
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for PushedAuthorizationRequestRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PushedAuthorizationRequestRecord")
            .field("client_id", &self.client_id)
            .field("parameters", &names(&self.parameters))
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("used_at", &self.used_at)
            .field("retain_until", &self.retain_until)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for PushedAuthorizationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PushedAuthorizationRequest")
            .field("client_id", &self.client_id)
            .field("parameters", &names(&self.parameters))
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("used_at", &self.used_at)
            .field("retain_until", &self.retain_until)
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
            Duration::seconds(600),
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
    fn retain_until_is_expiry_plus_retention() {
        let p = pushed();
        assert_eq!(
            p.retain_until(),
            OffsetDateTime::UNIX_EPOCH + Duration::seconds(660)
        );
        assert_eq!(p.used_at(), None);
        assert!(!p.is_used());
    }

    #[test]
    fn is_used_follows_used_at() {
        let mut record = pushed().to_record();
        record.used_at = Some(OffsetDateTime::UNIX_EPOCH);
        let p = PushedAuthorizationRequest::from_record(record);
        assert!(p.is_used());
        assert_eq!(p.used_at(), Some(OffsetDateTime::UNIX_EPOCH));
    }

    #[test]
    fn debug_hides_values() {
        let debug = format!("{:?}", pushed());
        assert!(debug.contains("state"));
        assert!(!debug.contains("secret-state-value"));
    }

    #[test]
    fn debug_of_the_input_and_the_record_hides_values() {
        let record = pushed().to_record();
        let new = NewPushedAuthorizationRequest {
            request_uri_hash: record.request_uri_hash,
            client_id: record.client_id.clone(),
            parameters: record.parameters.clone(),
            issuer_state: None,
        };
        for debug in [format!("{new:?}"), format!("{record:?}")] {
            assert!(debug.contains("state"), "{debug}");
            assert!(!debug.contains("secret-state-value"), "{debug}");
        }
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
            Duration::MAX,
        );
        assert_eq!(p.expires_at(), now.saturating_add(Duration::MAX));
        assert_eq!(
            p.retain_until(),
            p.expires_at().saturating_add(Duration::MAX)
        );
    }
}
