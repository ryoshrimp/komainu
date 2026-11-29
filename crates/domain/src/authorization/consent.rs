use ddd_toolkit::{AggregateRoot, Entity};
use time::OffsetDateTime;

use super::event::ConsentEvent;
use crate::{ClientId, ResourceUri, ScopeSet, Subject};

/// Identifier of a [`Consent`]: one per (subject, client) pair.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConsentId {
    pub subject: Subject,
    pub client_id: ClientId,
}

/// The scopes a resource owner has granted to a client.
#[derive(Debug, Entity, AggregateRoot)]
pub struct Consent {
    #[entity(id)]
    id: ConsentId,
    scope: ScopeSet,
    resources: Vec<ResourceUri>,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
    #[aggregate(events)]
    events: Vec<ConsentEvent>,
}

/// Persistence form of [`Consent`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentRecord {
    pub id: ConsentId,
    pub scope: ScopeSet,
    pub resources: Vec<ResourceUri>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

impl Consent {
    /// Records `ConsentEvent::Granted`.
    pub fn grant(
        subject: Subject,
        client_id: ClientId,
        scope: ScopeSet,
        resources: Vec<ResourceUri>,
        now: OffsetDateTime,
    ) -> Consent {
        let mut consent = Consent {
            id: ConsentId { subject, client_id },
            scope,
            resources,
            created_at: now,
            updated_at: now,
            events: Vec::new(),
        };
        consent.record_granted(now);
        consent
    }

    /// Adds scopes (union) and resources (existing order kept, new values appended).
    /// Records `ConsentEvent::Granted` with the new full sets.
    pub fn extend(&mut self, scope: &ScopeSet, resources: &[ResourceUri], now: OffsetDateTime) {
        self.scope = self.scope.union(scope);
        for resource in resources {
            if !self.resources.contains(resource) {
                self.resources.push(resource.clone());
            }
        }
        self.updated_at = now;
        self.record_granted(now);
    }

    /// `requested_scope` is a subset of the granted scope and every requested resource
    /// is among the granted resources.
    pub fn covers(&self, requested_scope: &ScopeSet, requested_resources: &[ResourceUri]) -> bool {
        requested_scope.is_subset(&self.scope)
            && requested_resources
                .iter()
                .all(|r| self.resources.contains(r))
    }

    pub fn scope(&self) -> &ScopeSet {
        &self.scope
    }

    pub fn resources(&self) -> &[ResourceUri] {
        &self.resources
    }

    fn record_granted(&mut self, now: OffsetDateTime) {
        self.record_event(ConsentEvent::Granted {
            subject: self.id.subject.clone(),
            client_id: self.id.client_id.clone(),
            scope: self.scope.clone(),
            resources: self.resources.clone(),
            occurred_at: now,
        });
    }

    pub fn to_record(&self) -> ConsentRecord {
        ConsentRecord {
            id: self.id.clone(),
            scope: self.scope.clone(),
            resources: self.resources.clone(),
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }

    /// Restores a consent from storage. Queues no events and does not validate.
    pub fn from_record(record: ConsentRecord) -> Self {
        Consent {
            id: record.id,
            scope: record.scope,
            resources: record.resources,
            created_at: record.created_at,
            updated_at: record.updated_at,
            events: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scopes(s: &str) -> ScopeSet {
        ScopeSet::parse(s).unwrap()
    }

    fn res(s: &str) -> ResourceUri {
        ResourceUri::try_new(s).unwrap()
    }

    #[test]
    fn covers_and_extend() {
        let now = OffsetDateTime::UNIX_EPOCH;
        let (a, b, c) = (
            res("https://a.example"),
            res("https://b.example"),
            res("https://c.example"),
        );
        let mut consent = Consent::grant(
            Subject::try_new("u1".to_owned()).unwrap(),
            ClientId::try_new("c1".to_owned()).unwrap(),
            scopes("read"),
            vec![a.clone()],
            now,
        );
        assert!(consent.covers(&scopes("read"), std::slice::from_ref(&a)));
        assert!(consent.covers(&scopes("read"), &[]));
        assert!(!consent.covers(&scopes("read write"), std::slice::from_ref(&a)));
        assert!(!consent.covers(&scopes("read"), &[a.clone(), b.clone()]));
        assert!(!consent.covers(&scopes("write"), std::slice::from_ref(&b)));
        consent.extend(&scopes("write"), &[b.clone(), a.clone()], now);
        assert!(consent.covers(&scopes("read write"), &[b.clone(), a.clone()]));
        assert!(!consent.covers(&scopes("read write"), std::slice::from_ref(&c)));
        // Existing order is kept; new values are appended once.
        assert_eq!(consent.resources(), [a.clone(), b.clone()]);
        consent.extend(&scopes("read"), &[c.clone(), b.clone()], now);
        assert_eq!(consent.resources(), [a.clone(), b.clone(), c.clone()]);
        let events = consent.pull_events();
        assert_eq!(events.len(), 3);
        let ConsentEvent::Granted {
            scope, resources, ..
        } = &events[1];
        assert_eq!(scope.to_string(), "read write");
        assert_eq!(resources, &[a, b]);
        assert_eq!(
            Consent::from_record(consent.to_record()).to_record(),
            consent.to_record()
        );
    }
}
