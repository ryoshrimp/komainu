use ddd_toolkit::{AggregateRoot, Entity};
use time::{Duration, OffsetDateTime};

use super::event::AuthorizationCodeEvent;
use super::request::{AuthorizationRequest, AuthorizationRequestStatus};
use crate::error::DomainError;
use crate::{
    AuthenticationContext, AuthorizationDetails, ClientId, CodeVerifier, GrantId, IssuerState, Jkt,
    PkceChallenge, RedirectUri, ResourceUri, ScopeSet, Subject, TokenHash,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationCodeStatus {
    Issued,
    Redeemed {
        grant_id: GrantId,
        redeemed_at: OffsetDateTime,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedeemCodeError {
    /// Already redeemed: the caller must revoke this grant (§4.1.2).
    Replayed {
        grant_id: GrantId,
    },
    ClientMismatch,
    Expired,
    RedirectUriMismatch,
    /// `code_verifier` does not match the stored challenge.
    PkceMismatch,
}

/// An authorization code. Its id is the SHA-256 of the code.
#[derive(Debug, Entity, AggregateRoot)]
pub struct AuthorizationCode {
    #[entity(id)]
    id: TokenHash,
    client_id: ClientId,
    subject: Subject,
    redirect_uri: RedirectUri,
    redirect_uri_provided: bool,
    scope: ScopeSet,
    resources: Vec<ResourceUri>,
    authorization_details: AuthorizationDetails,
    dpop_jkt: Option<Jkt>,
    issuer_state: Option<IssuerState>,
    pkce: PkceChallenge,
    authentication: Option<AuthenticationContext>,
    status: AuthorizationCodeStatus,
    issued_at: OffsetDateTime,
    expires_at: OffsetDateTime,
    #[aggregate(events)]
    events: Vec<AuthorizationCodeEvent>,
}

/// Persistence form of [`AuthorizationCode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationCodeRecord {
    pub id: TokenHash,
    pub client_id: ClientId,
    pub subject: Subject,
    pub redirect_uri: RedirectUri,
    pub redirect_uri_provided: bool,
    pub scope: ScopeSet,
    pub resources: Vec<ResourceUri>,
    pub authorization_details: AuthorizationDetails,
    pub dpop_jkt: Option<Jkt>,
    pub issuer_state: Option<IssuerState>,
    pub pkce: PkceChallenge,
    /// The authentication of the resource owner, copied from the authorization request.
    pub authentication: Option<AuthenticationContext>,
    pub status: AuthorizationCodeStatus,
    pub issued_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

impl AuthorizationCode {
    /// Requires `request.status() == Approved`; otherwise `InvalidState`.
    pub fn issue(
        code_hash: TokenHash,
        request: &AuthorizationRequest,
        now: OffsetDateTime,
        ttl: Duration,
    ) -> Result<AuthorizationCode, DomainError> {
        let (AuthorizationRequestStatus::Approved, Some(subject)) =
            (request.status(), request.subject())
        else {
            return Err(DomainError::InvalidState(
                "authorization request is not approved",
            ));
        };
        let mut code = AuthorizationCode {
            id: code_hash,
            client_id: request.client_id().clone(),
            subject: subject.clone(),
            redirect_uri: request.redirect_uri().clone(),
            redirect_uri_provided: request.redirect_uri_provided(),
            scope: request.scope().clone(),
            resources: request.target_resources(),
            authorization_details: request.authorization_details().clone(),
            dpop_jkt: request.dpop_jkt().cloned(),
            issuer_state: request.issuer_state().cloned(),
            pkce: request.pkce().clone(),
            authentication: request.authentication().cloned(),
            status: AuthorizationCodeStatus::Issued,
            issued_at: now,
            expires_at: now.saturating_add(ttl),
            events: Vec::new(),
        };
        let (client_id, subject) = (code.client_id.clone(), code.subject.clone());
        code.record_event(AuthorizationCodeEvent::Issued {
            client_id,
            subject,
            occurred_at: now,
        });
        Ok(code)
    }

    pub fn client_id(&self) -> &ClientId {
        &self.client_id
    }

    pub fn subject(&self) -> &Subject {
        &self.subject
    }

    pub fn scope(&self) -> &ScopeSet {
        &self.scope
    }

    pub fn resources(&self) -> &[ResourceUri] {
        &self.resources
    }

    pub fn authorization_details(&self) -> &AuthorizationDetails {
        &self.authorization_details
    }

    /// The key the code is bound to, carried over from the authorization request.
    pub fn dpop_jkt(&self) -> Option<&Jkt> {
        self.dpop_jkt.as_ref()
    }

    /// The `issuer_state` carried over from the authorization request.
    pub fn issuer_state(&self) -> Option<&IssuerState> {
        self.issuer_state.as_ref()
    }

    pub fn pkce(&self) -> &PkceChallenge {
        &self.pkce
    }

    /// The authentication of the resource owner.
    pub fn authentication(&self) -> Option<&AuthenticationContext> {
        self.authentication.as_ref()
    }

    pub fn status(&self) -> &AuthorizationCodeStatus {
        &self.status
    }

    /// Checks, in this order: Replayed, ClientMismatch, Expired, RedirectUriMismatch,
    /// PkceMismatch. Only Replayed records an event; the other errors leave the code unchanged.
    pub fn redeem(
        &mut self,
        client_id: &ClientId,
        redirect_uri: Option<&RedirectUri>,
        code_verifier: &CodeVerifier,
        grant_id: GrantId,
        now: OffsetDateTime,
    ) -> Result<(), RedeemCodeError> {
        if let AuthorizationCodeStatus::Redeemed {
            grant_id: first, ..
        } = self.status
        {
            let (client_id, subject) = (self.client_id.clone(), self.subject.clone());
            self.record_event(AuthorizationCodeEvent::ReplayDetected {
                client_id,
                subject,
                grant_id: first,
                occurred_at: now,
            });
            return Err(RedeemCodeError::Replayed { grant_id: first });
        }
        if *client_id != self.client_id {
            return Err(RedeemCodeError::ClientMismatch);
        }
        if now >= self.expires_at {
            return Err(RedeemCodeError::Expired);
        }
        let uri_ok = match (self.redirect_uri_provided, redirect_uri) {
            (true, Some(presented)) | (false, Some(presented)) => *presented == self.redirect_uri,
            (true, None) => false,
            (false, None) => true,
        };
        if !uri_ok {
            return Err(RedeemCodeError::RedirectUriMismatch);
        }
        if !self.pkce.verify(code_verifier) {
            return Err(RedeemCodeError::PkceMismatch);
        }
        self.status = AuthorizationCodeStatus::Redeemed {
            grant_id,
            redeemed_at: now,
        };
        let (client_id, subject) = (self.client_id.clone(), self.subject.clone());
        self.record_event(AuthorizationCodeEvent::Redeemed {
            client_id,
            subject,
            grant_id,
            occurred_at: now,
        });
        Ok(())
    }

    pub fn to_record(&self) -> AuthorizationCodeRecord {
        AuthorizationCodeRecord {
            id: self.id,
            client_id: self.client_id.clone(),
            subject: self.subject.clone(),
            redirect_uri: self.redirect_uri.clone(),
            redirect_uri_provided: self.redirect_uri_provided,
            scope: self.scope.clone(),
            resources: self.resources.clone(),
            authorization_details: self.authorization_details.clone(),
            dpop_jkt: self.dpop_jkt.clone(),
            issuer_state: self.issuer_state.clone(),
            pkce: self.pkce.clone(),
            authentication: self.authentication.clone(),
            status: self.status,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
        }
    }

    /// Restores a code from storage. Queues no events and does not validate.
    pub fn from_record(record: AuthorizationCodeRecord) -> Self {
        AuthorizationCode {
            id: record.id,
            client_id: record.client_id,
            subject: record.subject,
            redirect_uri: record.redirect_uri,
            redirect_uri_provided: record.redirect_uri_provided,
            scope: record.scope,
            resources: record.resources,
            authorization_details: record.authorization_details,
            dpop_jkt: record.dpop_jkt,
            issuer_state: record.issuer_state,
            pkce: record.pkce,
            authentication: record.authentication,
            status: record.status,
            issued_at: record.issued_at,
            expires_at: record.expires_at,
            events: Vec::new(),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::super::request::tests::{authentication, pkce, request, subject, t0};
    use super::*;
    use crate::Secret;

    pub fn verifier(c: char) -> CodeVerifier {
        CodeVerifier::try_new(Secret::new(c.to_string().repeat(43))).unwrap()
    }

    pub fn issued_code(provided: bool) -> AuthorizationCode {
        let mut req = request(provided);
        req.approve(subject(), authentication(), t0()).unwrap();
        AuthorizationCode::issue(
            TokenHash::from_bytes([7; 32]),
            &req,
            t0(),
            Duration::seconds(60),
        )
        .unwrap()
    }

    fn gid(n: u128) -> GrantId {
        GrantId::new(uuid::Uuid::from_u128(n))
    }

    fn cid() -> ClientId {
        ClientId::try_new("c1".to_owned()).unwrap()
    }

    fn cb() -> RedirectUri {
        RedirectUri::try_new("https://a.example/cb".to_owned()).unwrap()
    }

    #[test]
    fn issuer_state_carries_from_request_to_code_and_grant() {
        use crate::{Grant, IssuerState};
        let state = IssuerState::new("st-1").unwrap();
        let mut record = request(true).to_record();
        record.issuer_state = Some(state.clone());
        let mut req = AuthorizationRequest::from_record(record);
        assert_eq!(req.issuer_state(), Some(&state));
        req.approve(subject(), authentication(), t0()).unwrap();
        let code = AuthorizationCode::issue(
            TokenHash::from_bytes([7; 32]),
            &req,
            t0(),
            Duration::seconds(60),
        )
        .unwrap();
        assert_eq!(code.issuer_state(), Some(&state));
        assert_eq!(
            AuthorizationCode::from_record(code.to_record()).issuer_state(),
            Some(&state)
        );
        let grant = Grant::from_authorization_code(gid(1), &code, t0());
        assert_eq!(grant.issuer_state(), Some(&state));
        assert_eq!(issued_code(true).issuer_state(), None);
    }

    #[test]
    fn dpop_jkt_carries_from_request_to_code() {
        let jkt = crate::Jkt::parse("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs").unwrap();
        let mut record = request(true).to_record();
        record.dpop_jkt = Some(jkt.clone());
        let mut req = AuthorizationRequest::from_record(record);
        assert_eq!(req.dpop_jkt(), Some(&jkt));
        req.approve(subject(), authentication(), t0()).unwrap();
        let code = AuthorizationCode::issue(
            TokenHash::from_bytes([7; 32]),
            &req,
            t0(),
            Duration::seconds(60),
        )
        .unwrap();
        assert_eq!(code.dpop_jkt(), Some(&jkt));
        assert_eq!(
            AuthorizationCode::from_record(code.to_record()).dpop_jkt(),
            Some(&jkt)
        );
        assert_eq!(issued_code(true).dpop_jkt(), None);
    }

    #[test]
    fn details_and_target_resources_carry_to_code_grant_and_token() {
        use crate::{AccessToken, Grant};
        let details =
            AuthorizationDetails::parse(r#"[{"type":"a","locations":["https://rs.example"]}]"#)
                .unwrap();
        let mut record = request(true).to_record();
        record.authorization_details = details.clone();
        let mut req = AuthorizationRequest::from_record(record);
        req.approve(subject(), authentication(), t0()).unwrap();
        let code = AuthorizationCode::issue(
            TokenHash::from_bytes([7; 32]),
            &req,
            t0(),
            Duration::seconds(60),
        )
        .unwrap();
        assert_eq!(code.authorization_details(), &details);
        assert_eq!(
            code.resources(),
            [ResourceUri::try_new("https://rs.example").unwrap()]
        );
        let restored = AuthorizationCode::from_record(code.to_record());
        assert_eq!(restored.authorization_details(), &details);

        let grant = Grant::from_authorization_code(gid(1), &code, t0());
        assert_eq!(grant.authorization_details(), &details);
        let grant = Grant::from_record(grant.to_record());
        assert_eq!(grant.authorization_details(), &details);

        let token = AccessToken::issue(
            TokenHash::from_bytes([9; 32]),
            &grant,
            ScopeSet::parse("read").unwrap(),
            code.resources().to_vec(),
            details.clone(),
            None,
            t0(),
            Duration::seconds(60),
        )
        .unwrap();
        assert_eq!(token.authorization_details(), &details);
        assert_eq!(
            AccessToken::from_record(token.to_record()).authorization_details(),
            &details
        );
    }

    #[test]
    fn issue_requires_approved_request() {
        let pending = request(true);
        let result = AuthorizationCode::issue(
            TokenHash::from_bytes([1; 32]),
            &pending,
            t0(),
            Duration::seconds(60),
        );
        assert!(matches!(result, Err(DomainError::InvalidState(_))));
        let mut denied = request(true);
        denied.deny(Some(subject()), t0()).unwrap();
        let result = AuthorizationCode::issue(
            TokenHash::from_bytes([1; 32]),
            &denied,
            t0(),
            Duration::seconds(60),
        );
        assert!(matches!(result, Err(DomainError::InvalidState(_))));
    }

    #[test]
    fn expiry_boundary() {
        let mut ok = issued_code(true);
        assert_eq!(
            ok.redeem(
                &cid(),
                Some(&cb()),
                &verifier('a'),
                gid(1),
                t0() + Duration::seconds(59)
            ),
            Ok(())
        );
        let mut late = issued_code(true);
        assert_eq!(
            late.redeem(
                &cid(),
                Some(&cb()),
                &verifier('a'),
                gid(1),
                t0() + Duration::seconds(60)
            ),
            Err(RedeemCodeError::Expired)
        );
    }

    #[test]
    fn replay_returns_first_grant_id() {
        let mut code = issued_code(true);
        code.pull_events();
        code.redeem(&cid(), Some(&cb()), &verifier('a'), gid(1), t0())
            .unwrap();
        assert!(
            matches!(code.status(), AuthorizationCodeStatus::Redeemed { grant_id, .. } if *grant_id == gid(1))
        );
        assert_eq!(
            code.redeem(&cid(), Some(&cb()), &verifier('a'), gid(2), t0()),
            Err(RedeemCodeError::Replayed { grant_id: gid(1) })
        );
        assert!(matches!(
            code.pull_events().as_slice(),
            [AuthorizationCodeEvent::Redeemed { .. }, AuthorizationCodeEvent::ReplayDetected { grant_id, .. }]
                if *grant_id == gid(1)
        ));
    }

    #[test]
    fn client_and_redirect_uri_checks() {
        let other = ClientId::try_new("c2".to_owned()).unwrap();
        let mut code = issued_code(true);
        assert_eq!(
            code.redeem(&other, Some(&cb()), &verifier('a'), gid(1), t0()),
            Err(RedeemCodeError::ClientMismatch)
        );
        assert_eq!(
            code.redeem(&cid(), None, &verifier('a'), gid(1), t0()),
            Err(RedeemCodeError::RedirectUriMismatch)
        );
        let diff = RedirectUri::try_new("https://a.example/cb2".to_owned()).unwrap();
        assert_eq!(
            code.redeem(&cid(), Some(&diff), &verifier('a'), gid(1), t0()),
            Err(RedeemCodeError::RedirectUriMismatch)
        );
        assert_eq!(code.status(), &AuthorizationCodeStatus::Issued);

        // redirect_uri_provided = false: omitted is fine, a differing one is not.
        let mut code = issued_code(false);
        assert_eq!(
            code.redeem(&cid(), Some(&diff), &verifier('a'), gid(1), t0()),
            Err(RedeemCodeError::RedirectUriMismatch)
        );
        assert_eq!(
            code.redeem(&cid(), None, &verifier('a'), gid(1), t0()),
            Ok(())
        );
        let mut code = issued_code(false);
        assert_eq!(
            code.redeem(&cid(), Some(&cb()), &verifier('a'), gid(1), t0()),
            Ok(())
        );
    }

    #[test]
    fn pkce_mismatch_leaves_code_issued_and_ranks_last() {
        let mut code = issued_code(true);
        assert_eq!(code.pkce(), &pkce());
        code.pull_events();
        assert_eq!(
            code.redeem(&cid(), Some(&cb()), &verifier('b'), gid(1), t0()),
            Err(RedeemCodeError::PkceMismatch)
        );
        assert_eq!(code.status(), &AuthorizationCodeStatus::Issued);
        assert!(code.pull_events().is_empty());
        // Earlier checks win over a PKCE mismatch.
        let other = ClientId::try_new("c2".to_owned()).unwrap();
        assert_eq!(
            code.redeem(&other, Some(&cb()), &verifier('b'), gid(1), t0()),
            Err(RedeemCodeError::ClientMismatch)
        );
        assert_eq!(
            code.redeem(&cid(), None, &verifier('b'), gid(1), t0()),
            Err(RedeemCodeError::RedirectUriMismatch)
        );
        // Replay is detected before the PKCE check.
        code.redeem(&cid(), Some(&cb()), &verifier('a'), gid(1), t0())
            .unwrap();
        assert_eq!(
            code.redeem(&cid(), Some(&cb()), &verifier('b'), gid(2), t0()),
            Err(RedeemCodeError::Replayed { grant_id: gid(1) })
        );
    }

    #[test]
    fn check_order_client_before_expiry() {
        let other = ClientId::try_new("c2".to_owned()).unwrap();
        let mut code = issued_code(true);
        assert_eq!(
            code.redeem(
                &other,
                None,
                &verifier('a'),
                gid(1),
                t0() + Duration::seconds(120)
            ),
            Err(RedeemCodeError::ClientMismatch)
        );
    }

    #[test]
    fn events_do_not_leak_code_hash() {
        let mut code = issued_code(true);
        code.redeem(&cid(), Some(&cb()), &verifier('a'), gid(1), t0())
            .unwrap();
        assert!(matches!(
            code.pull_events().as_slice(),
            [
                AuthorizationCodeEvent::Issued { .. },
                AuthorizationCodeEvent::Redeemed { .. }
            ]
        ));
        let restored = AuthorizationCode::from_record(code.to_record());
        assert_eq!(restored.to_record(), code.to_record());
    }

    #[test]
    fn issue_with_max_ttl_saturates() {
        let mut req = request(true);
        req.approve(subject(), authentication(), t0()).unwrap();
        let code =
            AuthorizationCode::issue(TokenHash::from_bytes([7; 32]), &req, t0(), Duration::MAX)
                .unwrap();
        assert_eq!(
            code.to_record().expires_at,
            t0().saturating_add(Duration::MAX)
        );
    }
}
