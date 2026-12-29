use std::str::FromStr;

use ddd_toolkit::{AggregateRoot, Entity};
use time::{Duration, OffsetDateTime};

use super::event::AuthorizationRequestEvent;
use crate::error::DomainError;
use crate::{
    AuthenticationContext, AuthenticationRequirements, AuthorizationDetails,
    AuthorizationRequestId, ClientId, IssuerState, Jkt, OpaqueToken, PkceChallenge, RedirectUri,
    ResourceUri, ScopeSet, State, Subject, TokenHash,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AuthorizationRequestStatus {
    Pending,
    Approved,
    Denied,
}

impl AuthorizationRequestStatus {
    /// The string stored in databases and exchanged in wire formats.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
        }
    }
}

impl FromStr for AuthorizationRequestStatus {
    type Err = DomainError;
    fn from_str(s: &str) -> Result<Self, DomainError> {
        match s {
            "pending" => Ok(Self::Pending),
            "approved" => Ok(Self::Approved),
            "denied" => Ok(Self::Denied),
            _ => Err(DomainError::invalid(
                "authorization_request_status",
                "unknown value",
            )),
        }
    }
}

/// Input of [`AuthorizationRequest::create`].
#[derive(Debug, Clone)]
pub struct NewAuthorizationRequest {
    pub id: AuthorizationRequestId,
    pub client_id: ClientId,
    /// Resolved by `Client::resolve_redirect_uri`.
    pub redirect_uri: RedirectUri,
    /// Whether redirect_uri was in the request (§4.1.3).
    pub redirect_uri_provided: bool,
    /// Resolved by `Client::resolve_scope`.
    pub scope: ScopeSet,
    /// Target resources (RFC 8707); unique, in order.
    pub resources: Vec<ResourceUri>,
    /// RFC 9396; empty when the request carried none.
    pub authorization_details: AuthorizationDetails,
    /// RFC 9449 `dpop_jkt`: the key the authorization code is bound to.
    pub dpop_jkt: Option<Jkt>,
    /// OID4VCI `issuer_state`, already accepted by the application.
    pub issuer_state: Option<IssuerState>,
    /// SHA-256 of the random part of the `request_uri` this request was made from (RFC 9126).
    /// `None` for a request given in the query.
    pub request_uri_hash: Option<TokenHash>,
    /// The response goes back as a signed JWT (JARM).
    pub signed_response: bool,
    pub state: Option<State>,
    pub csrf_token_hash: TokenHash,
    pub pkce: PkceChallenge,
    /// What the request asks of the authentication (`max_age`, `prompt` and others).
    pub authentication_requirements: AuthenticationRequirements,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationRequestError {
    NotPending,
    Expired,
}

/// A validated authorization request held until login and consent finish.
#[derive(Debug, Entity, AggregateRoot)]
pub struct AuthorizationRequest {
    #[entity(id)]
    id: AuthorizationRequestId,
    client_id: ClientId,
    redirect_uri: RedirectUri,
    redirect_uri_provided: bool,
    scope: ScopeSet,
    resources: Vec<ResourceUri>,
    authorization_details: AuthorizationDetails,
    dpop_jkt: Option<Jkt>,
    issuer_state: Option<IssuerState>,
    request_uri_hash: Option<TokenHash>,
    signed_response: bool,
    state: Option<State>,
    csrf_token_hash: TokenHash,
    pkce: PkceChallenge,
    authentication_requirements: AuthenticationRequirements,
    login_completed_at: Option<OffsetDateTime>,
    authentication: Option<AuthenticationContext>,
    status: AuthorizationRequestStatus,
    subject: Option<Subject>,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
    expires_at: OffsetDateTime,
    #[aggregate(events)]
    events: Vec<AuthorizationRequestEvent>,
}

/// Persistence form of [`AuthorizationRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationRequestRecord {
    pub id: AuthorizationRequestId,
    pub client_id: ClientId,
    pub redirect_uri: RedirectUri,
    pub redirect_uri_provided: bool,
    pub scope: ScopeSet,
    pub resources: Vec<ResourceUri>,
    pub authorization_details: AuthorizationDetails,
    pub dpop_jkt: Option<Jkt>,
    pub issuer_state: Option<IssuerState>,
    /// SHA-256 of the random part of the `request_uri` this request was made from (RFC 9126).
    /// `None` for a request given in the query.
    pub request_uri_hash: Option<TokenHash>,
    /// The response goes back as a signed JWT (JARM).
    pub signed_response: bool,
    pub state: Option<State>,
    pub csrf_token_hash: TokenHash,
    pub pkce: PkceChallenge,
    /// What the request asks of the authentication (`max_age`, `prompt` and others).
    pub authentication_requirements: AuthenticationRequirements,
    /// When a login was last completed for this request.
    pub login_completed_at: Option<OffsetDateTime>,
    /// The authentication of the session that approved the request.
    pub authentication: Option<AuthenticationContext>,
    pub status: AuthorizationRequestStatus,
    pub subject: Option<Subject>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

impl AuthorizationRequest {
    pub fn create(
        new: NewAuthorizationRequest,
        now: OffsetDateTime,
        ttl: Duration,
    ) -> AuthorizationRequest {
        AuthorizationRequest {
            id: new.id,
            client_id: new.client_id,
            redirect_uri: new.redirect_uri,
            redirect_uri_provided: new.redirect_uri_provided,
            scope: new.scope,
            resources: new.resources,
            authorization_details: new.authorization_details,
            dpop_jkt: new.dpop_jkt,
            issuer_state: new.issuer_state,
            request_uri_hash: new.request_uri_hash,
            signed_response: new.signed_response,
            state: new.state,
            csrf_token_hash: new.csrf_token_hash,
            pkce: new.pkce,
            authentication_requirements: new.authentication_requirements,
            login_completed_at: None,
            authentication: None,
            status: AuthorizationRequestStatus::Pending,
            subject: None,
            created_at: now,
            updated_at: now,
            expires_at: now.saturating_add(ttl),
            events: Vec::new(),
        }
    }

    pub fn client_id(&self) -> &ClientId {
        &self.client_id
    }

    pub fn redirect_uri(&self) -> &RedirectUri {
        &self.redirect_uri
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

    /// `resources()` followed by the `locations` of the authorization details, without
    /// duplicates. What the consent screen shows and the authorization code carries.
    pub fn target_resources(&self) -> Vec<ResourceUri> {
        super::with_locations(&self.resources, &self.authorization_details)
    }

    pub fn dpop_jkt(&self) -> Option<&Jkt> {
        self.dpop_jkt.as_ref()
    }

    pub fn issuer_state(&self) -> Option<&IssuerState> {
        self.issuer_state.as_ref()
    }

    /// The response goes back as a signed JWT (JARM).
    pub fn signed_response(&self) -> bool {
        self.signed_response
    }

    pub fn request_uri_hash(&self) -> Option<&TokenHash> {
        self.request_uri_hash.as_ref()
    }

    pub fn state(&self) -> Option<&State> {
        self.state.as_ref()
    }

    pub fn pkce(&self) -> &PkceChallenge {
        &self.pkce
    }

    pub fn status(&self) -> AuthorizationRequestStatus {
        self.status
    }

    pub fn subject(&self) -> Option<&Subject> {
        self.subject.as_ref()
    }

    /// What the request asks of the authentication.
    pub fn authentication_requirements(&self) -> &AuthenticationRequirements {
        &self.authentication_requirements
    }

    /// When a login was last completed for this request.
    pub fn login_completed_at(&self) -> Option<OffsetDateTime> {
        self.login_completed_at
    }

    /// The authentication of the session that approved the request.
    pub fn authentication(&self) -> Option<&AuthenticationContext> {
        self.authentication.as_ref()
    }

    pub fn created_at(&self) -> OffsetDateTime {
        self.created_at
    }

    /// Whether the request carried a redirect_uri (needed by `AuthorizationCode::issue`).
    pub(super) fn redirect_uri_provided(&self) -> bool {
        self.redirect_uri_provided
    }

    /// `now >= expires_at`.
    pub fn is_expired(&self, now: OffsetDateTime) -> bool {
        now >= self.expires_at
    }

    /// Constant-time.
    pub fn verify_csrf(&self, presented: &OpaqueToken) -> bool {
        self.csrf_token_hash.ct_eq(&presented.hash())
    }

    /// Records that a login was completed for this request. Records no event; a second
    /// login overwrites the time.
    pub fn complete_login(&mut self, now: OffsetDateTime) -> Result<(), AuthorizationRequestError> {
        self.ensure_open(now)?;
        self.login_completed_at = Some(now);
        self.updated_at = now;
        Ok(())
    }

    /// Approves the request and records the authentication of the approving session.
    pub fn approve(
        &mut self,
        subject: Subject,
        authentication: AuthenticationContext,
        now: OffsetDateTime,
    ) -> Result<(), AuthorizationRequestError> {
        self.ensure_open(now)?;
        self.status = AuthorizationRequestStatus::Approved;
        self.subject = Some(subject.clone());
        self.authentication = Some(authentication);
        self.updated_at = now;
        self.record_event(AuthorizationRequestEvent::Approved {
            request_id: self.id,
            client_id: self.client_id.clone(),
            subject,
            scope: self.scope.clone(),
            occurred_at: now,
        });
        Ok(())
    }

    /// Denies the request. `subject` is `None` when nobody is signed in.
    pub fn deny(
        &mut self,
        subject: Option<Subject>,
        now: OffsetDateTime,
    ) -> Result<(), AuthorizationRequestError> {
        self.ensure_open(now)?;
        self.status = AuthorizationRequestStatus::Denied;
        self.subject = subject.clone();
        self.updated_at = now;
        self.record_event(AuthorizationRequestEvent::Denied {
            request_id: self.id,
            client_id: self.client_id.clone(),
            subject,
            scope: self.scope.clone(),
            occurred_at: now,
        });
        Ok(())
    }

    /// Pending and not expired.
    fn ensure_open(&self, now: OffsetDateTime) -> Result<(), AuthorizationRequestError> {
        if self.status != AuthorizationRequestStatus::Pending {
            return Err(AuthorizationRequestError::NotPending);
        }
        if self.is_expired(now) {
            return Err(AuthorizationRequestError::Expired);
        }
        Ok(())
    }

    pub fn to_record(&self) -> AuthorizationRequestRecord {
        AuthorizationRequestRecord {
            id: self.id,
            client_id: self.client_id.clone(),
            redirect_uri: self.redirect_uri.clone(),
            redirect_uri_provided: self.redirect_uri_provided,
            scope: self.scope.clone(),
            resources: self.resources.clone(),
            authorization_details: self.authorization_details.clone(),
            dpop_jkt: self.dpop_jkt.clone(),
            issuer_state: self.issuer_state.clone(),
            request_uri_hash: self.request_uri_hash,
            signed_response: self.signed_response,
            state: self.state.clone(),
            csrf_token_hash: self.csrf_token_hash,
            pkce: self.pkce.clone(),
            authentication_requirements: self.authentication_requirements.clone(),
            login_completed_at: self.login_completed_at,
            authentication: self.authentication.clone(),
            status: self.status,
            subject: self.subject.clone(),
            created_at: self.created_at,
            updated_at: self.updated_at,
            expires_at: self.expires_at,
        }
    }

    /// Restores a request from storage. Queues no events and does not validate.
    pub fn from_record(record: AuthorizationRequestRecord) -> Self {
        AuthorizationRequest {
            id: record.id,
            client_id: record.client_id,
            redirect_uri: record.redirect_uri,
            redirect_uri_provided: record.redirect_uri_provided,
            scope: record.scope,
            resources: record.resources,
            authorization_details: record.authorization_details,
            dpop_jkt: record.dpop_jkt,
            issuer_state: record.issuer_state,
            request_uri_hash: record.request_uri_hash,
            signed_response: record.signed_response,
            state: record.state,
            csrf_token_hash: record.csrf_token_hash,
            pkce: record.pkce,
            authentication_requirements: record.authentication_requirements,
            login_completed_at: record.login_completed_at,
            authentication: record.authentication,
            status: record.status,
            subject: record.subject,
            created_at: record.created_at,
            updated_at: record.updated_at,
            expires_at: record.expires_at,
            events: Vec::new(),
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::{CodeChallenge, CodeChallengeMethod, Secret};

    pub fn token(s: &str) -> OpaqueToken {
        OpaqueToken::try_new(Secret::new(s.to_owned())).unwrap()
    }

    pub fn t0() -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH
    }

    pub fn pkce() -> PkceChallenge {
        PkceChallenge::new(
            CodeChallenge::try_new("ZtNPunH49FD35FWYhT5Tv8I7vRKQJ8uxMaL0_9eHjNA".to_owned())
                .unwrap(),
            CodeChallengeMethod::S256,
        )
    }

    pub fn request(provided: bool) -> AuthorizationRequest {
        AuthorizationRequest::create(
            NewAuthorizationRequest {
                id: AuthorizationRequestId::new(uuid::Uuid::from_u128(1)),
                client_id: ClientId::try_new("c1".to_owned()).unwrap(),
                redirect_uri: RedirectUri::try_new("https://a.example/cb".to_owned()).unwrap(),
                redirect_uri_provided: provided,
                scope: ScopeSet::parse("read").unwrap(),
                resources: Vec::new(),
                authorization_details: AuthorizationDetails::none(),
                dpop_jkt: None,
                issuer_state: None,
                request_uri_hash: None,
                signed_response: false,
                state: Some(State::try_new("xyz".to_owned()).unwrap()),
                csrf_token_hash: token("csrf").hash(),
                pkce: pkce(),
                authentication_requirements: AuthenticationRequirements::default(),
            },
            t0(),
            Duration::seconds(600),
        )
    }

    pub fn subject() -> Subject {
        Subject::try_new("u1".to_owned()).unwrap()
    }

    pub fn authentication() -> AuthenticationContext {
        let pwd = crate::Amr::try_new("pwd".to_owned()).unwrap();
        AuthenticationContext::try_new(t0(), None, vec![pwd]).unwrap()
    }

    #[test]
    fn complete_login_only_while_open_and_overwrites() {
        let mut req = request(true);
        let later = t0() + Duration::seconds(5);
        req.complete_login(t0()).unwrap();
        req.complete_login(later).unwrap();
        assert_eq!(req.login_completed_at(), Some(later));
        assert!(req.pull_events().is_empty());
        assert_eq!(
            req.complete_login(t0() + Duration::seconds(600)),
            Err(AuthorizationRequestError::Expired)
        );
        req.deny(None, t0()).unwrap();
        assert_eq!(req.subject(), None);
        assert_eq!(req.authentication(), None);
        assert_eq!(
            req.complete_login(t0()),
            Err(AuthorizationRequestError::NotPending)
        );
    }

    #[test]
    fn approve_and_deny_once() {
        let mut req = request(true);
        assert_eq!(req.status(), AuthorizationRequestStatus::Pending);
        req.approve(subject(), authentication(), t0()).unwrap();
        assert_eq!(req.status(), AuthorizationRequestStatus::Approved);
        assert_eq!(req.subject(), Some(&subject()));
        assert_eq!(
            req.deny(Some(subject()), t0()),
            Err(AuthorizationRequestError::NotPending)
        );
        assert!(matches!(
            req.pull_events().as_slice(),
            [AuthorizationRequestEvent::Approved { .. }]
        ));

        let mut req = request(true);
        req.deny(Some(subject()), t0()).unwrap();
        assert!(matches!(
            req.pull_events().as_slice(),
            [AuthorizationRequestEvent::Denied { .. }]
        ));
    }

    #[test]
    fn expiry_boundary_and_priority() {
        let mut req = request(true);
        let expiry = t0() + Duration::seconds(600);
        assert!(!req.is_expired(expiry - Duration::seconds(1)));
        assert!(req.is_expired(expiry));
        assert_eq!(
            req.approve(subject(), authentication(), expiry),
            Err(AuthorizationRequestError::Expired)
        );
        assert_eq!(req.status(), AuthorizationRequestStatus::Pending);

        req.approve(subject(), authentication(), t0()).unwrap();
        // Both not pending and expired: NotPending wins.
        assert_eq!(
            req.approve(subject(), authentication(), expiry),
            Err(AuthorizationRequestError::NotPending)
        );
    }

    #[test]
    fn record_round_trips_pkce() {
        let req = request(true);
        assert_eq!(req.pkce(), &pkce());
        let record = req.to_record();
        assert_eq!(record.pkce, pkce());
        assert_eq!(AuthorizationRequest::from_record(record).pkce(), &pkce());
    }

    #[test]
    fn csrf_check() {
        let req = request(true);
        assert!(req.verify_csrf(&token("csrf")));
        assert!(!req.verify_csrf(&token("csrg")));
    }

    #[test]
    fn target_resources_appends_locations_without_duplicates() {
        let details = AuthorizationDetails::parse(
            r#"[{"type":"a","locations":["https://b.example","https://c.example"]}]"#,
        )
        .unwrap();
        let mut record = request(true).to_record();
        record.resources = vec![
            ResourceUri::try_new("https://a.example").unwrap(),
            ResourceUri::try_new("https://b.example").unwrap(),
        ];
        record.authorization_details = details.clone();
        let req = AuthorizationRequest::from_record(record);
        assert_eq!(
            req.target_resources()
                .iter()
                .map(|r| r.as_str().to_owned())
                .collect::<Vec<_>>(),
            [
                "https://a.example",
                "https://b.example",
                "https://c.example"
            ]
        );
        assert_eq!(req.resources().len(), 2);
        assert_eq!(req.authorization_details(), &details);
        assert_eq!(request(true).target_resources(), Vec::<ResourceUri>::new());
        assert_eq!(
            AuthorizationRequest::from_record(req.to_record()).authorization_details(),
            &details
        );
    }

    #[test]
    fn create_with_max_ttl_saturates() {
        let req = AuthorizationRequest::create(
            NewAuthorizationRequest {
                id: AuthorizationRequestId::new(uuid::Uuid::from_u128(1)),
                client_id: ClientId::try_new("c1".to_owned()).unwrap(),
                redirect_uri: RedirectUri::try_new("https://a.example/cb".to_owned()).unwrap(),
                redirect_uri_provided: true,
                scope: ScopeSet::parse("read").unwrap(),
                resources: Vec::new(),
                authorization_details: AuthorizationDetails::none(),
                dpop_jkt: None,
                issuer_state: None,
                request_uri_hash: None,
                signed_response: false,
                state: None,
                csrf_token_hash: token("csrf").hash(),
                pkce: pkce(),
                authentication_requirements: AuthenticationRequirements::default(),
            },
            t0(),
            Duration::MAX,
        );
        assert_eq!(
            req.to_record().expires_at,
            t0().saturating_add(Duration::MAX)
        );
    }
}
