use std::str::FromStr;

use ddd_toolkit::{AggregateRoot, Entity};
use time::OffsetDateTime;

use super::event::GrantEvent;
use crate::error::DomainError;
use crate::{
    AuthorizationCode, AuthorizationDetails, ClientId, GrantId, ResourceUri, ScopeSet, Subject,
    TokenHash,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantOrigin {
    AuthorizationCode { code_hash: TokenHash },
    ClientCredentials,
    JwtBearer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RevocationReason {
    CodeReplay,
    RefreshTokenReplay,
    ClientDisabled,
    UserDisabled,
    ClientRequest,
    ClientDeleted,
    /// The client's metadata document became invalid or left the allowed hosts
    /// (draft-ietf-oauth-client-id-metadata-document-03).
    ClientMetadataInvalidated,
}

impl RevocationReason {
    /// The string stored in databases and exchanged in wire formats.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CodeReplay => "code_replay",
            Self::RefreshTokenReplay => "refresh_token_replay",
            Self::ClientDisabled => "client_disabled",
            Self::UserDisabled => "user_disabled",
            Self::ClientRequest => "client_request",
            Self::ClientDeleted => "client_deleted",
            Self::ClientMetadataInvalidated => "client_metadata_invalidated",
        }
    }
}

impl FromStr for RevocationReason {
    type Err = DomainError;
    fn from_str(s: &str) -> Result<Self, DomainError> {
        match s {
            "code_replay" => Ok(Self::CodeReplay),
            "refresh_token_replay" => Ok(Self::RefreshTokenReplay),
            "client_disabled" => Ok(Self::ClientDisabled),
            "user_disabled" => Ok(Self::UserDisabled),
            "client_request" => Ok(Self::ClientRequest),
            "client_deleted" => Ok(Self::ClientDeleted),
            "client_metadata_invalidated" => Ok(Self::ClientMetadataInvalidated),
            _ => Err(DomainError::invalid("revocation_reason", "unknown value")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantStatus {
    Active,
    Revoked {
        revoked_at: OffsetDateTime,
        reason: RevocationReason,
    },
}

/// The authority a client holds; tokens are valid only while their grant is active.
#[derive(Debug, Entity, AggregateRoot)]
pub struct Grant {
    #[entity(id)]
    id: GrantId,
    client_id: ClientId,
    subject: Option<Subject>,
    scope: ScopeSet,
    resources: Vec<ResourceUri>,
    authorization_details: AuthorizationDetails,
    origin: GrantOrigin,
    status: GrantStatus,
    created_at: OffsetDateTime,
    #[aggregate(events)]
    events: Vec<GrantEvent>,
}

/// Persistence form of [`Grant`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantRecord {
    pub id: GrantId,
    pub client_id: ClientId,
    pub subject: Option<Subject>,
    pub scope: ScopeSet,
    pub resources: Vec<ResourceUri>,
    pub authorization_details: AuthorizationDetails,
    pub origin: GrantOrigin,
    pub status: GrantStatus,
    pub created_at: OffsetDateTime,
}

impl Grant {
    pub fn from_authorization_code(
        id: GrantId,
        code: &AuthorizationCode,
        now: OffsetDateTime,
    ) -> Grant {
        Self::create(
            id,
            code.client_id().clone(),
            Some(code.subject().clone()),
            code.scope().clone(),
            code.resources().to_vec(),
            code.authorization_details().clone(),
            GrantOrigin::AuthorizationCode {
                code_hash: *code.id(),
            },
            now,
        )
    }

    pub fn for_client_credentials(
        id: GrantId,
        client_id: ClientId,
        scope: ScopeSet,
        resources: Vec<ResourceUri>,
        authorization_details: AuthorizationDetails,
        now: OffsetDateTime,
    ) -> Grant {
        Self::create(
            id,
            client_id,
            None,
            scope,
            resources,
            authorization_details,
            GrantOrigin::ClientCredentials,
            now,
        )
    }

    pub fn for_jwt_bearer(
        id: GrantId,
        client_id: ClientId,
        subject: Subject,
        scope: ScopeSet,
        resources: Vec<ResourceUri>,
        authorization_details: AuthorizationDetails,
        now: OffsetDateTime,
    ) -> Grant {
        Self::create(
            id,
            client_id,
            Some(subject),
            scope,
            resources,
            authorization_details,
            GrantOrigin::JwtBearer,
            now,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "private constructor shared by the three origins"
    )]
    fn create(
        id: GrantId,
        client_id: ClientId,
        subject: Option<Subject>,
        scope: ScopeSet,
        resources: Vec<ResourceUri>,
        authorization_details: AuthorizationDetails,
        origin: GrantOrigin,
        now: OffsetDateTime,
    ) -> Grant {
        let mut grant = Grant {
            id,
            client_id,
            subject,
            scope,
            resources,
            authorization_details,
            origin,
            status: GrantStatus::Active,
            created_at: now,
            events: Vec::new(),
        };
        grant.record_event(GrantEvent::Created {
            grant_id: id,
            client_id: grant.client_id.clone(),
            subject: grant.subject.clone(),
            scope: grant.scope.clone(),
            origin: match origin {
                GrantOrigin::AuthorizationCode { .. } => "authorization_code",
                GrantOrigin::ClientCredentials => "client_credentials",
                GrantOrigin::JwtBearer => "jwt_bearer",
            },
        });
        grant
    }

    /// Idempotent: no-op (no event) when already revoked.
    pub fn revoke(&mut self, reason: RevocationReason, now: OffsetDateTime) {
        if !self.is_active() {
            return;
        }
        self.status = GrantStatus::Revoked {
            revoked_at: now,
            reason,
        };
        self.record_event(GrantEvent::Revoked {
            grant_id: self.id,
            reason,
        });
    }

    /// When the grant was created.
    pub fn created_at(&self) -> OffsetDateTime {
        self.created_at
    }

    pub fn client_id(&self) -> &ClientId {
        &self.client_id
    }

    /// `None` for client_credentials grants.
    pub fn subject(&self) -> Option<&Subject> {
        self.subject.as_ref()
    }

    pub fn scope(&self) -> &ScopeSet {
        &self.scope
    }

    /// Target resources (RFC 8707); unique, in order.
    pub fn resources(&self) -> &[ResourceUri] {
        &self.resources
    }

    /// RFC 9396 elements the grant holds; empty when none.
    pub fn authorization_details(&self) -> &AuthorizationDetails {
        &self.authorization_details
    }

    pub fn is_active(&self) -> bool {
        self.status == GrantStatus::Active
    }

    pub fn to_record(&self) -> GrantRecord {
        GrantRecord {
            id: self.id,
            client_id: self.client_id.clone(),
            subject: self.subject.clone(),
            scope: self.scope.clone(),
            resources: self.resources.clone(),
            authorization_details: self.authorization_details.clone(),
            origin: self.origin,
            status: self.status,
            created_at: self.created_at,
        }
    }

    /// Restores a grant from storage. Queues no events and does not validate.
    pub fn from_record(record: GrantRecord) -> Self {
        Grant {
            id: record.id,
            client_id: record.client_id,
            subject: record.subject,
            scope: record.scope,
            resources: record.resources,
            authorization_details: record.authorization_details,
            origin: record.origin,
            status: record.status,
            created_at: record.created_at,
            events: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::*;
    use super::*;

    #[test]
    fn created_events_name_the_origin() {
        let mut grant = code_grant();
        assert_eq!(
            grant.resources(),
            [res("https://a.example"), res("https://b.example")]
        );
        assert!(matches!(
            grant.pull_events().as_slice(),
            [GrantEvent::Created {
                origin: "authorization_code",
                subject: Some(_),
                ..
            }]
        ));
        assert!(
            matches!(grant.origin, GrantOrigin::AuthorizationCode { code_hash } if code_hash == TokenHash::from_bytes([2; 32]))
        );

        let mut cc = Grant::for_client_credentials(
            gid(2),
            cid(),
            scopes("read"),
            vec![res("https://a.example")],
            AuthorizationDetails::none(),
            t0(),
        );
        assert_eq!(cc.resources(), [res("https://a.example")]);
        assert!(cc.subject().is_none());
        assert!(matches!(
            cc.pull_events().as_slice(),
            [GrantEvent::Created {
                origin: "client_credentials",
                subject: None,
                ..
            }]
        ));
    }

    #[test]
    fn jwt_bearer_grant_has_subject_and_origin() {
        let mut grant = Grant::for_jwt_bearer(
            gid(3),
            cid(),
            Subject::try_new("u1".to_owned()).unwrap(),
            scopes("read"),
            Vec::new(),
            AuthorizationDetails::none(),
            t0(),
        );
        assert!(grant.subject().is_some());
        assert_eq!(grant.to_record().origin, GrantOrigin::JwtBearer);
        assert!(matches!(
            grant.pull_events().as_slice(),
            [GrantEvent::Created {
                origin: "jwt_bearer",
                subject: Some(_),
                ..
            }]
        ));
    }

    #[test]
    fn client_request_reason_round_trips_as_str() {
        assert_eq!(RevocationReason::ClientRequest.as_str(), "client_request");
        assert_eq!(
            "client_request".parse::<RevocationReason>().unwrap(),
            RevocationReason::ClientRequest
        );
    }

    #[test]
    fn revoke_twice_records_one_event() {
        let mut grant = code_grant();
        grant.pull_events();
        grant.revoke(RevocationReason::CodeReplay, t0());
        grant.revoke(RevocationReason::UserDisabled, t0());
        assert!(!grant.is_active());
        assert_eq!(
            grant.pull_events(),
            vec![GrantEvent::Revoked {
                grant_id: gid(1),
                reason: RevocationReason::CodeReplay
            }]
        );
        assert_eq!(
            Grant::from_record(grant.to_record()).to_record(),
            grant.to_record()
        );
    }
}
