use ddd_toolkit::DomainEvent;
use time::OffsetDateTime;

use crate::{AuthorizationRequestId, ClientId, GrantId, ResourceUri, ScopeSet, Subject};

/// Events recorded by the `AuthorizationRequest` aggregate.
#[derive(Debug, Clone, PartialEq, Eq, DomainEvent)]
pub enum AuthorizationRequestEvent {
    Approved {
        request_id: AuthorizationRequestId,
        client_id: ClientId,
        subject: Subject,
        scope: ScopeSet,
        occurred_at: OffsetDateTime,
    },
    Denied {
        request_id: AuthorizationRequestId,
        client_id: ClientId,
        /// `None` when nobody was signed in.
        subject: Option<Subject>,
        scope: ScopeSet,
        occurred_at: OffsetDateTime,
    },
}

/// Events recorded by the `AuthorizationCode` aggregate. They never carry the
/// code or its hash.
#[derive(Debug, Clone, PartialEq, Eq, DomainEvent)]
pub enum AuthorizationCodeEvent {
    Issued {
        client_id: ClientId,
        subject: Subject,
        occurred_at: OffsetDateTime,
    },
    Redeemed {
        client_id: ClientId,
        subject: Subject,
        grant_id: GrantId,
        occurred_at: OffsetDateTime,
    },
    ReplayDetected {
        client_id: ClientId,
        subject: Subject,
        grant_id: GrantId,
        occurred_at: OffsetDateTime,
    },
}

/// Events recorded by the `Consent` aggregate.
#[derive(Debug, Clone, PartialEq, Eq, DomainEvent)]
pub enum ConsentEvent {
    Granted {
        subject: Subject,
        client_id: ClientId,
        scope: ScopeSet,
        resources: Vec<ResourceUri>,
        occurred_at: OffsetDateTime,
    },
}

/// Events recorded by the `DeviceAuthorization` aggregate. They never carry a code or a
/// hash of one.
#[derive(Debug, Clone, PartialEq, Eq, DomainEvent)]
pub enum DeviceAuthorizationEvent {
    Issued {
        client_id: ClientId,
        scope: ScopeSet,
        occurred_at: OffsetDateTime,
    },
    Approved {
        client_id: ClientId,
        subject: Subject,
        scope: ScopeSet,
        occurred_at: OffsetDateTime,
    },
    Denied {
        client_id: ClientId,
        subject: Subject,
        scope: ScopeSet,
        occurred_at: OffsetDateTime,
    },
    Replayed {
        client_id: ClientId,
        subject: Subject,
        grant_id: GrantId,
        occurred_at: OffsetDateTime,
    },
    Redeemed {
        client_id: ClientId,
        subject: Subject,
        grant_id: GrantId,
        occurred_at: OffsetDateTime,
    },
}

/// Events recorded by the `PreAuthorizedCode` aggregate. They never carry the code, its
/// hash or the `tx_code`.
#[derive(Debug, Clone, PartialEq, Eq, DomainEvent)]
pub enum PreAuthorizedCodeEvent {
    Issued {
        subject: Subject,
        client_id: Option<ClientId>,
        occurred_at: OffsetDateTime,
    },
    Redeemed {
        subject: Subject,
        client_id: ClientId,
        grant_id: GrantId,
        occurred_at: OffsetDateTime,
    },
    Replayed {
        subject: Subject,
        client_id: ClientId,
        grant_id: GrantId,
        occurred_at: OffsetDateTime,
    },
    TxCodeFailed {
        subject: Subject,
        client_id: ClientId,
        failures: u8,
        occurred_at: OffsetDateTime,
    },
    Locked {
        subject: Subject,
        client_id: ClientId,
        occurred_at: OffsetDateTime,
    },
}
