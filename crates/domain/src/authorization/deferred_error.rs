use time::{Duration, OffsetDateTime};

use crate::{AuthorizationRequestId, ClientId, OpaqueToken, RedirectUri, State, TokenHash};

/// Input of [`DeferredAuthorizationError::create`].
#[derive(Debug, Clone)]
pub struct NewDeferredAuthorizationError {
    pub id: AuthorizationRequestId,
    pub client_id: ClientId,
    pub redirect_uri: RedirectUri,
    pub state: Option<State>,
    /// `error` parameter value, e.g. "invalid_scope".
    pub error: String,
    pub error_description: String,
    pub csrf_token_hash: TokenHash,
    /// The response goes back as a signed JWT (JARM).
    pub signed_response: bool,
}

/// A redirectable authorization error held until the user signs in (RFC 9700 §4.11.2).
///
/// It shares the ID space of [`AuthorizationRequest`](super::AuthorizationRequest) so that the
/// login screen URL works unchanged.
#[derive(Debug, Clone)]
pub struct DeferredAuthorizationError {
    id: AuthorizationRequestId,
    client_id: ClientId,
    redirect_uri: RedirectUri,
    state: Option<State>,
    error: String,
    error_description: String,
    csrf_token_hash: TokenHash,
    signed_response: bool,
    created_at: OffsetDateTime,
    expires_at: OffsetDateTime,
}

/// Persistence form of [`DeferredAuthorizationError`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeferredAuthorizationErrorRecord {
    pub id: AuthorizationRequestId,
    pub client_id: ClientId,
    pub redirect_uri: RedirectUri,
    pub state: Option<State>,
    pub error: String,
    pub error_description: String,
    pub csrf_token_hash: TokenHash,
    /// The response goes back as a signed JWT (JARM).
    pub signed_response: bool,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

impl DeferredAuthorizationError {
    pub fn create(new: NewDeferredAuthorizationError, now: OffsetDateTime, ttl: Duration) -> Self {
        Self {
            id: new.id,
            client_id: new.client_id,
            redirect_uri: new.redirect_uri,
            state: new.state,
            error: new.error,
            error_description: new.error_description,
            csrf_token_hash: new.csrf_token_hash,
            signed_response: new.signed_response,
            created_at: now,
            expires_at: now.saturating_add(ttl),
        }
    }

    pub fn id(&self) -> AuthorizationRequestId {
        self.id
    }

    pub fn client_id(&self) -> &ClientId {
        &self.client_id
    }

    pub fn redirect_uri(&self) -> &RedirectUri {
        &self.redirect_uri
    }

    pub fn state(&self) -> Option<&State> {
        self.state.as_ref()
    }

    pub fn error(&self) -> &str {
        &self.error
    }

    pub fn error_description(&self) -> &str {
        &self.error_description
    }

    /// The response goes back as a signed JWT (JARM).
    pub fn signed_response(&self) -> bool {
        self.signed_response
    }

    /// Constant-time.
    pub fn verify_csrf(&self, token: &OpaqueToken) -> bool {
        self.csrf_token_hash.ct_eq(&token.hash())
    }

    /// `now >= expires_at`.
    pub fn is_expired(&self, now: OffsetDateTime) -> bool {
        now >= self.expires_at
    }

    pub fn expires_at(&self) -> OffsetDateTime {
        self.expires_at
    }

    pub fn to_record(&self) -> DeferredAuthorizationErrorRecord {
        DeferredAuthorizationErrorRecord {
            id: self.id,
            client_id: self.client_id.clone(),
            redirect_uri: self.redirect_uri.clone(),
            state: self.state.clone(),
            error: self.error.clone(),
            error_description: self.error_description.clone(),
            csrf_token_hash: self.csrf_token_hash,
            signed_response: self.signed_response,
            created_at: self.created_at,
            expires_at: self.expires_at,
        }
    }

    /// Does not validate, like the other aggregates (the adapter trusts DB constraints).
    pub fn from_record(record: DeferredAuthorizationErrorRecord) -> Self {
        Self {
            id: record.id,
            client_id: record.client_id,
            redirect_uri: record.redirect_uri,
            state: record.state,
            error: record.error,
            error_description: record.error_description,
            csrf_token_hash: record.csrf_token_hash,
            signed_response: record.signed_response,
            created_at: record.created_at,
            expires_at: record.expires_at,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Secret;

    fn token(s: &str) -> OpaqueToken {
        OpaqueToken::try_new(Secret::new(s.to_owned())).unwrap()
    }

    fn deferred() -> DeferredAuthorizationError {
        DeferredAuthorizationError::create(
            NewDeferredAuthorizationError {
                id: AuthorizationRequestId::new(uuid::Uuid::from_u128(1)),
                client_id: ClientId::try_new("c1".to_owned()).unwrap(),
                redirect_uri: RedirectUri::try_new("https://a.example/cb".to_owned()).unwrap(),
                state: Some(State::try_new("xyz".to_owned()).unwrap()),
                error: "invalid_scope".to_owned(),
                error_description: "scope is not allowed".to_owned(),
                csrf_token_hash: token("csrf").hash(),
                signed_response: false,
            },
            OffsetDateTime::UNIX_EPOCH,
            Duration::seconds(600),
        )
    }

    #[test]
    fn expiry_boundary() {
        let e = deferred();
        let expiry = OffsetDateTime::UNIX_EPOCH + Duration::seconds(600);
        assert!(!e.is_expired(expiry - Duration::seconds(1)));
        assert!(e.is_expired(expiry));
        assert_eq!(e.expires_at(), expiry);
    }

    #[test]
    fn csrf_and_record_round_trip() {
        let e = deferred();
        assert!(e.verify_csrf(&token("csrf")));
        assert!(!e.verify_csrf(&token("other")));
        let record = e.to_record();
        assert_eq!(
            DeferredAuthorizationError::from_record(record.clone()).to_record(),
            record
        );
    }

    #[test]
    fn create_with_max_ttl_saturates() {
        let now = OffsetDateTime::UNIX_EPOCH;
        let e = DeferredAuthorizationError::create(
            NewDeferredAuthorizationError {
                id: AuthorizationRequestId::new(uuid::Uuid::from_u128(1)),
                client_id: ClientId::try_new("c1".to_owned()).unwrap(),
                redirect_uri: RedirectUri::try_new("https://a.example/cb".to_owned()).unwrap(),
                state: None,
                error: "invalid_scope".to_owned(),
                error_description: "scope is not allowed".to_owned(),
                csrf_token_hash: token("csrf").hash(),
                signed_response: false,
            },
            now,
            Duration::MAX,
        );
        assert_eq!(e.expires_at(), now.saturating_add(Duration::MAX));
    }
}
