use ddd_toolkit::{AggregateRoot, Entity};
use time::{Duration, OffsetDateTime};

use super::event::AccessTokenEvent;
use crate::error::DomainError;
use crate::{
    AuthorizationDetails, ClientId, Grant, GrantId, Jkt, ResourceUri, ScopeSet, Subject, TokenHash,
    X5tS256,
};

/// An access token. Its id is the SHA-256 of the token.
#[derive(Debug, Entity, AggregateRoot)]
pub struct AccessToken {
    #[entity(id)]
    id: TokenHash,
    grant_id: GrantId,
    client_id: ClientId,
    subject: Option<Subject>,
    scope: ScopeSet,
    audiences: Vec<ResourceUri>,
    authorization_details: AuthorizationDetails,
    dpop_jkt: Option<Jkt>,
    x5t_s256: Option<X5tS256>,
    issued_at: OffsetDateTime,
    expires_at: OffsetDateTime,
    jti: Option<String>,
    #[aggregate(events)]
    events: Vec<AccessTokenEvent>,
}

/// Persistence form of [`AccessToken`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessTokenRecord {
    pub id: TokenHash,
    pub grant_id: GrantId,
    pub client_id: ClientId,
    pub subject: Option<Subject>,
    pub scope: ScopeSet,
    pub audiences: Vec<ResourceUri>,
    pub authorization_details: AuthorizationDetails,
    pub dpop_jkt: Option<Jkt>,
    /// The certificate the token is bound to (RFC 8705). Not set together with `dpop_jkt`.
    pub x5t_s256: Option<X5tS256>,
    pub issued_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    /// The `jti` of a JWT access token. `None` for an opaque token and for a row stored before
    /// the `jti` was kept.
    pub jti: Option<String>,
}

impl AccessToken {
    /// `scope` must be a subset of `grant.scope()`, `audiences` a subset of
    /// `grant.resources()`, and the grant must be active; otherwise `InvalidState`.
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        token_hash: TokenHash,
        grant: &Grant,
        scope: ScopeSet,
        audiences: Vec<ResourceUri>,
        authorization_details: AuthorizationDetails,
        dpop_jkt: Option<Jkt>,
        now: OffsetDateTime,
        ttl: Duration,
    ) -> Result<AccessToken, DomainError> {
        if !grant.is_active() {
            return Err(DomainError::InvalidState("grant is revoked"));
        }
        if !scope.is_subset(grant.scope()) {
            return Err(DomainError::InvalidState("scope exceeds the grant"));
        }
        if !audiences.iter().all(|a| grant.resources().contains(a)) {
            return Err(DomainError::InvalidState("audiences exceed the grant"));
        }
        let mut token = AccessToken {
            id: token_hash,
            grant_id: *grant.id(),
            client_id: grant.client_id().clone(),
            subject: grant.subject().cloned(),
            scope,
            audiences,
            authorization_details,
            dpop_jkt,
            x5t_s256: None,
            issued_at: now,
            expires_at: now.saturating_add(ttl),
            jti: None,
            events: Vec::new(),
        };
        token.record_event(AccessTokenEvent::Issued {
            grant_id: token.grant_id,
            client_id: token.client_id.clone(),
            subject: token.subject.clone(),
            scope: token.scope.clone(),
            expires_at: token.expires_at,
        });
        Ok(token)
    }

    /// Keeps the `jti` of the JWT access token. 1 to 255 bytes.
    pub fn with_jti(mut self, jti: String) -> Result<Self, DomainError> {
        if jti.is_empty() || jti.len() > 255 {
            return Err(DomainError::invalid("jti", "length must be 1 to 255 bytes"));
        }
        self.jti = Some(jti);
        Ok(self)
    }

    /// Binds the token to a certificate (RFC 8705). `InvalidState` when it is bound to a DPoP
    /// key.
    pub fn with_certificate(mut self, x5t: X5tS256) -> Result<Self, DomainError> {
        if self.dpop_jkt.is_some() {
            return Err(DomainError::InvalidState("token is bound to a DPoP key"));
        }
        self.x5t_s256 = Some(x5t);
        Ok(self)
    }

    /// `Some` when this is a certificate-bound token.
    pub fn x5t_s256(&self) -> Option<&X5tS256> {
        self.x5t_s256.as_ref()
    }

    /// The `jti` of a JWT access token; `None` for an opaque token or a token stored before the
    /// `jti` was kept.
    pub fn jti(&self) -> Option<&str> {
        self.jti.as_deref()
    }

    pub fn grant_id(&self) -> GrantId {
        self.grant_id
    }

    pub fn client_id(&self) -> &ClientId {
        &self.client_id
    }

    pub fn subject(&self) -> Option<&Subject> {
        self.subject.as_ref()
    }

    pub fn scope(&self) -> &ScopeSet {
        &self.scope
    }

    pub fn audiences(&self) -> &[ResourceUri] {
        &self.audiences
    }

    pub fn authorization_details(&self) -> &AuthorizationDetails {
        &self.authorization_details
    }

    /// `Some` when this is a DPoP-bound token.
    pub fn dpop_jkt(&self) -> Option<&Jkt> {
        self.dpop_jkt.as_ref()
    }

    pub fn issued_at(&self) -> OffsetDateTime {
        self.issued_at
    }

    pub fn expires_at(&self) -> OffsetDateTime {
        self.expires_at
    }

    /// `now < expires_at`.
    pub fn is_valid_at(&self, now: OffsetDateTime) -> bool {
        now < self.expires_at
    }

    pub fn to_record(&self) -> AccessTokenRecord {
        AccessTokenRecord {
            id: self.id,
            grant_id: self.grant_id,
            client_id: self.client_id.clone(),
            subject: self.subject.clone(),
            scope: self.scope.clone(),
            audiences: self.audiences.clone(),
            authorization_details: self.authorization_details.clone(),
            dpop_jkt: self.dpop_jkt.clone(),
            x5t_s256: self.x5t_s256.clone(),
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            jti: self.jti.clone(),
        }
    }

    /// Restores a token from storage. Queues no events and does not validate.
    pub fn from_record(record: AccessTokenRecord) -> Self {
        AccessToken {
            id: record.id,
            grant_id: record.grant_id,
            client_id: record.client_id,
            subject: record.subject,
            scope: record.scope,
            audiences: record.audiences,
            authorization_details: record.authorization_details,
            dpop_jkt: record.dpop_jkt,
            x5t_s256: record.x5t_s256,
            issued_at: record.issued_at,
            expires_at: record.expires_at,
            jti: record.jti,
            events: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::*;
    use super::*;
    use crate::RevocationReason;

    const HASH: TokenHash = TokenHash::from_bytes([9; 32]);

    #[test]
    fn issue_and_validity_boundary() {
        let grant = code_grant();
        let mut token = AccessToken::issue(
            HASH,
            &grant,
            scopes("read"),
            vec![res("https://b.example")],
            AuthorizationDetails::none(),
            None,
            t0(),
            Duration::seconds(3600),
        )
        .unwrap();
        assert_eq!(token.audiences(), [res("https://b.example")]);
        assert!(token.is_valid_at(t0() + Duration::seconds(3599)));
        assert!(!token.is_valid_at(t0() + Duration::seconds(3600)));
        assert_eq!(token.grant_id(), gid(1));
        assert_eq!(token.subject(), grant.subject());
        assert!(matches!(
            token.pull_events().as_slice(),
            [AccessTokenEvent::Issued { .. }]
        ));
        assert_eq!(
            AccessToken::from_record(token.to_record()).to_record(),
            token.to_record()
        );
    }

    #[test]
    fn with_certificate_binds_unless_dpop_bound() {
        let x5t = crate::X5tS256::of_der(b"cert");
        let issue = |jkt: Option<Jkt>| {
            AccessToken::issue(
                HASH,
                &code_grant(),
                scopes("read"),
                vec![],
                AuthorizationDetails::none(),
                jkt,
                t0(),
                Duration::seconds(3600),
            )
            .unwrap()
        };
        let token = issue(None).with_certificate(x5t.clone()).unwrap();
        assert_eq!(token.x5t_s256(), Some(&x5t));
        let restored = AccessToken::from_record(token.to_record());
        assert_eq!(restored.x5t_s256(), Some(&x5t));
        let jkt = Jkt::parse("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs").unwrap();
        assert!(matches!(
            issue(Some(jkt)).with_certificate(x5t),
            Err(DomainError::InvalidState(_))
        ));
        assert_eq!(issue(None).x5t_s256(), None);
    }

    #[test]
    fn issue_keeps_the_dpop_jkt() {
        let jkt = crate::Jkt::parse("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs").unwrap();
        let token = AccessToken::issue(
            HASH,
            &code_grant(),
            scopes("read"),
            Vec::new(),
            AuthorizationDetails::none(),
            Some(jkt.clone()),
            t0(),
            Duration::seconds(60),
        )
        .unwrap();
        assert_eq!(token.dpop_jkt(), Some(&jkt));
        assert_eq!(token.to_record().dpop_jkt, Some(jkt.clone()));
        assert_eq!(
            AccessToken::from_record(token.to_record()).dpop_jkt(),
            Some(&jkt)
        );
    }

    #[test]
    fn revoked_grant_is_rejected() {
        let mut grant = code_grant();
        grant.revoke(RevocationReason::ClientDisabled, t0());
        let result = AccessToken::issue(
            HASH,
            &grant,
            scopes("read"),
            Vec::new(),
            AuthorizationDetails::none(),
            None,
            t0(),
            Duration::seconds(60),
        );
        assert!(matches!(result, Err(DomainError::InvalidState(_))));
    }

    #[test]
    fn scope_must_be_subset_of_grant() {
        let grant = code_grant();
        let result = AccessToken::issue(
            HASH,
            &grant,
            scopes("admin"),
            Vec::new(),
            AuthorizationDetails::none(),
            None,
            t0(),
            Duration::seconds(60),
        );
        assert!(matches!(result, Err(DomainError::InvalidState(_))));
    }

    #[test]
    fn audiences_must_be_subset_of_grant_resources() {
        let grant = code_grant();
        let result = AccessToken::issue(
            HASH,
            &grant,
            scopes("read"),
            vec![res("https://a.example"), res("https://c.example")],
            AuthorizationDetails::none(),
            None,
            t0(),
            Duration::seconds(60),
        );
        assert!(matches!(
            result,
            Err(DomainError::InvalidState("audiences exceed the grant"))
        ));
        let ok = AccessToken::issue(
            HASH,
            &grant,
            scopes("read"),
            vec![res("https://b.example"), res("https://a.example")],
            AuthorizationDetails::none(),
            None,
            t0(),
            Duration::seconds(60),
        )
        .unwrap();
        assert_eq!(
            ok.audiences(),
            [res("https://b.example"), res("https://a.example")]
        );
    }

    #[test]
    fn issue_with_max_ttl_saturates() {
        let token = AccessToken::issue(
            HASH,
            &code_grant(),
            scopes("read"),
            Vec::new(),
            AuthorizationDetails::none(),
            None,
            t0(),
            Duration::MAX,
        )
        .unwrap();
        assert_eq!(
            token.to_record().expires_at,
            t0().saturating_add(Duration::MAX)
        );
    }
}
