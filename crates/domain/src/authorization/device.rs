use std::net::IpAddr;

use ddd_toolkit::{AggregateRoot, Entity};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};

use super::event::DeviceAuthorizationEvent;
use crate::error::DomainError;
use crate::{
    AuthenticationContext, AuthorizationDetails, ClientId, GrantId, ResourceUri, ScopeSet, Subject,
    TokenHash,
};

/// A `user_code` in its normalized form: 8 characters of [`UserCode::ALPHABET`].
/// `Debug` does not show it.
#[derive(Clone, PartialEq, Eq)]
pub struct UserCode(String);

impl UserCode {
    /// The characters a code is made of (RFC 8628 §6.1).
    pub const ALPHABET: &'static [u8; 20] = b"BCDFGHJKLMNPQRSTVWXZ";
    /// The number of characters of a code.
    pub const LENGTH: usize = 8;

    /// Uppercases ASCII letters, drops every character outside the alphabet, and
    /// accepts the rest when it is exactly 8 characters.
    pub fn parse(input: &str) -> Result<Self, DomainError> {
        let code: String = input
            .chars()
            .map(|c| c.to_ascii_uppercase())
            .filter(|c| u8::try_from(*c).is_ok_and(|b| Self::ALPHABET.contains(&b)))
            .collect();
        if code.len() != Self::LENGTH {
            return Err(DomainError::invalid(
                "user_code",
                "must be 8 characters of the user code alphabet",
            ));
        }
        Ok(Self(code))
    }

    /// The form shown to users, such as `WDJB-MJHT`.
    pub fn formatted(&self) -> String {
        let (head, tail) = self.0.split_at(Self::LENGTH / 2);
        format!("{head}-{tail}")
    }

    /// SHA-256 of the normalized form.
    pub fn hash(&self) -> TokenHash {
        TokenHash::from_bytes(Sha256::digest(self.0.as_bytes()).into())
    }
}

impl std::fmt::Debug for UserCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserCode").finish_non_exhaustive()
    }
}

/// Where a device authorization is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceAuthorizationStatus {
    Pending,
    Approved,
    Denied,
    Redeemed { grant_id: GrantId },
}

/// Input of [`DeviceAuthorization::issue`]. `Debug` shows neither hash.
#[derive(Clone)]
pub struct NewDeviceAuthorization {
    /// SHA-256 of the `device_code`.
    pub id: TokenHash,
    /// SHA-256 of the `user_code`.
    pub user_code_hash: TokenHash,
    pub client_id: ClientId,
    pub scope: ScopeSet,
    /// Target resources (RFC 8707); unique, in order.
    pub resources: Vec<ResourceUri>,
    /// RFC 9396; empty when the request carried none.
    pub authorization_details: AuthorizationDetails,
    /// Address the device sent the request from.
    pub requested_ip: Option<IpAddr>,
    pub ttl: Duration,
}

impl std::fmt::Debug for NewDeviceAuthorization {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewDeviceAuthorization")
            .field("client_id", &self.client_id)
            .field("scope", &self.scope)
            .field("resources", &self.resources)
            .field("authorization_details", &self.authorization_details)
            .field("requested_ip", &self.requested_ip)
            .field("ttl", &self.ttl)
            .finish_non_exhaustive()
    }
}

/// Persistence form of [`DeviceAuthorization`]. `Debug` shows neither hash: the
/// `user_code` is short enough to be recovered from a part of its hash.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceAuthorizationRecord {
    pub id: TokenHash,
    pub user_code_hash: TokenHash,
    pub client_id: ClientId,
    pub scope: ScopeSet,
    pub resources: Vec<ResourceUri>,
    pub authorization_details: AuthorizationDetails,
    pub requested_ip: Option<IpAddr>,
    pub interval_secs: u32,
    pub last_polled_at: Option<OffsetDateTime>,
    pub subject: Option<Subject>,
    pub status: DeviceAuthorizationStatus,
    /// How the user who allowed the device had signed in.
    pub authentication: Option<AuthenticationContext>,
    pub issued_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

impl std::fmt::Debug for DeviceAuthorizationRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceAuthorizationRecord")
            .field("client_id", &self.client_id)
            .field("scope", &self.scope)
            .field("resources", &self.resources)
            .field("authorization_details", &self.authorization_details)
            .field("requested_ip", &self.requested_ip)
            .field("interval_secs", &self.interval_secs)
            .field("last_polled_at", &self.last_polled_at)
            .field("subject", &self.subject)
            .field("status", &self.status)
            .field("authentication", &self.authentication)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Result of [`DeviceAuthorization::poll`]. The first that applies, in this order, wins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PollOutcome {
    /// Another client's code.
    Rejected,
    /// Already redeemed for the given grant.
    Replayed {
        grant_id: GrantId,
    },
    Expired,
    Denied,
    /// The status is now `Redeemed` with the given grant id.
    Redeemed {
        subject: Subject,
    },
    /// Polled sooner than the interval allows; the interval grew.
    SlowDown,
    /// The user has not decided yet.
    Pending,
}

/// The code is not pending, has expired, or belongs to another user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceAuthorizationUnavailable;

/// A device authorization (RFC 8628). Its id is the SHA-256 of the `device_code`.
/// `Debug` shows neither hash.
#[derive(Entity, AggregateRoot)]
pub struct DeviceAuthorization {
    #[entity(id)]
    id: TokenHash,
    user_code_hash: TokenHash,
    client_id: ClientId,
    scope: ScopeSet,
    resources: Vec<ResourceUri>,
    authorization_details: AuthorizationDetails,
    requested_ip: Option<IpAddr>,
    interval_secs: u32,
    last_polled_at: Option<OffsetDateTime>,
    subject: Option<Subject>,
    status: DeviceAuthorizationStatus,
    authentication: Option<AuthenticationContext>,
    issued_at: OffsetDateTime,
    expires_at: OffsetDateTime,
    #[aggregate(events)]
    events: Vec<DeviceAuthorizationEvent>,
}

impl std::fmt::Debug for DeviceAuthorization {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceAuthorization")
            .field("client_id", &self.client_id)
            .field("scope", &self.scope)
            .field("resources", &self.resources)
            .field("authorization_details", &self.authorization_details)
            .field("requested_ip", &self.requested_ip)
            .field("interval_secs", &self.interval_secs)
            .field("last_polled_at", &self.last_polled_at)
            .field("subject", &self.subject)
            .field("status", &self.status)
            .field("authentication", &self.authentication)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

impl DeviceAuthorization {
    /// The polling interval of a new code, in seconds.
    pub const INITIAL_INTERVAL_SECS: u32 = 5;
    /// How much the interval grows on each `slow_down`, in seconds.
    pub const SLOW_DOWN_INCREMENT_SECS: u32 = 5;
    /// Allowance for network jitter when judging the interval.
    pub const POLL_LEEWAY: Duration = Duration::seconds(1);

    pub fn issue(new: NewDeviceAuthorization, now: OffsetDateTime) -> Self {
        let mut authorization = DeviceAuthorization {
            id: new.id,
            user_code_hash: new.user_code_hash,
            client_id: new.client_id,
            scope: new.scope,
            resources: new.resources,
            authorization_details: new.authorization_details,
            requested_ip: new.requested_ip,
            interval_secs: Self::INITIAL_INTERVAL_SECS,
            last_polled_at: None,
            subject: None,
            status: DeviceAuthorizationStatus::Pending,
            authentication: None,
            issued_at: now,
            expires_at: now.saturating_add(new.ttl),
            events: Vec::new(),
        };
        authorization.record_event(DeviceAuthorizationEvent::Issued {
            client_id: authorization.client_id.clone(),
            scope: authorization.scope.clone(),
            occurred_at: now,
        });
        authorization
    }

    /// Binds a pending code to the first user who enters it; the same user may repeat it.
    pub fn claim(
        &mut self,
        subject: &Subject,
        now: OffsetDateTime,
    ) -> Result<(), DeviceAuthorizationUnavailable> {
        if !self.is_open(now) || self.subject.as_ref().is_some_and(|bound| bound != subject) {
            return Err(DeviceAuthorizationUnavailable);
        }
        self.subject = Some(subject.clone());
        Ok(())
    }

    /// Only the user who claimed the code can decide. `authentication` is how they signed
    /// in; the `device_code` grant takes it over.
    pub fn approve(
        &mut self,
        subject: &Subject,
        authentication: AuthenticationContext,
        now: OffsetDateTime,
    ) -> Result<(), DeviceAuthorizationUnavailable> {
        self.check_decidable(subject, now)?;
        self.status = DeviceAuthorizationStatus::Approved;
        self.authentication = Some(authentication);
        self.record_event(DeviceAuthorizationEvent::Approved {
            client_id: self.client_id.clone(),
            subject: subject.clone(),
            scope: self.scope.clone(),
            occurred_at: now,
        });
        Ok(())
    }

    /// Only the user who claimed the code can decide.
    pub fn deny(
        &mut self,
        subject: &Subject,
        now: OffsetDateTime,
    ) -> Result<(), DeviceAuthorizationUnavailable> {
        self.check_decidable(subject, now)?;
        self.status = DeviceAuthorizationStatus::Denied;
        self.record_event(DeviceAuthorizationEvent::Denied {
            client_id: self.client_id.clone(),
            subject: subject.clone(),
            scope: self.scope.clone(),
            occurred_at: now,
        });
        Ok(())
    }

    /// Judges a token request. The first rule that applies wins:
    /// 1. another client's code -> `Rejected` (nothing changes)
    /// 2. redeemed -> `Replayed`
    /// 3. expired -> `Expired`
    /// 4. denied -> `Denied`
    /// 5. approved -> `Redeemed` with `grant_id`
    /// 6. sooner than the interval (less [`Self::POLL_LEEWAY`]) -> `SlowDown`
    /// 7. otherwise -> `Pending`
    pub fn poll(
        &mut self,
        client_id: &ClientId,
        grant_id: GrantId,
        now: OffsetDateTime,
    ) -> PollOutcome {
        if self.client_id != *client_id {
            return PollOutcome::Rejected;
        }
        // A redeemed code is a replay even after it expired.
        let redeemed = matches!(self.status, DeviceAuthorizationStatus::Redeemed { .. });
        if !redeemed && self.is_expired(now) {
            return PollOutcome::Expired;
        }
        match self.status {
            DeviceAuthorizationStatus::Redeemed { grant_id } => {
                if let Some(subject) = self.subject.clone() {
                    self.record_event(DeviceAuthorizationEvent::Replayed {
                        client_id: client_id.clone(),
                        subject,
                        grant_id,
                        occurred_at: now,
                    });
                }
                PollOutcome::Replayed { grant_id }
            }
            DeviceAuthorizationStatus::Denied => PollOutcome::Denied,
            DeviceAuthorizationStatus::Approved => {
                // Only a stored record that `approve` did not produce has no subject.
                let Some(subject) = self.subject.clone() else {
                    return PollOutcome::Rejected;
                };
                self.status = DeviceAuthorizationStatus::Redeemed { grant_id };
                self.record_event(DeviceAuthorizationEvent::Redeemed {
                    client_id: client_id.clone(),
                    subject: subject.clone(),
                    grant_id,
                    occurred_at: now,
                });
                PollOutcome::Redeemed { subject }
            }
            DeviceAuthorizationStatus::Pending => {
                let interval = Duration::seconds(i64::from(self.interval_secs));
                let too_soon = self.last_polled_at.is_some_and(|last| {
                    now.saturating_add(Self::POLL_LEEWAY) < last.saturating_add(interval)
                });
                self.last_polled_at = Some(now);
                if too_soon {
                    self.interval_secs = self
                        .interval_secs
                        .saturating_add(Self::SLOW_DOWN_INCREMENT_SECS);
                    PollOutcome::SlowDown
                } else {
                    PollOutcome::Pending
                }
            }
        }
    }

    /// The persistence form.
    pub fn to_record(&self) -> DeviceAuthorizationRecord {
        DeviceAuthorizationRecord {
            id: self.id,
            user_code_hash: self.user_code_hash,
            client_id: self.client_id.clone(),
            scope: self.scope.clone(),
            resources: self.resources.clone(),
            authorization_details: self.authorization_details.clone(),
            requested_ip: self.requested_ip,
            interval_secs: self.interval_secs,
            last_polled_at: self.last_polled_at,
            subject: self.subject.clone(),
            status: self.status,
            authentication: self.authentication.clone(),
            issued_at: self.issued_at,
            expires_at: self.expires_at,
        }
    }

    /// Restores an authorization from storage. Queues no events and does not validate.
    pub fn from_record(record: DeviceAuthorizationRecord) -> Self {
        DeviceAuthorization {
            id: record.id,
            user_code_hash: record.user_code_hash,
            client_id: record.client_id,
            scope: record.scope,
            resources: record.resources,
            authorization_details: record.authorization_details,
            requested_ip: record.requested_ip,
            interval_secs: record.interval_secs,
            last_polled_at: record.last_polled_at,
            subject: record.subject,
            status: record.status,
            authentication: record.authentication,
            issued_at: record.issued_at,
            expires_at: record.expires_at,
            events: Vec::new(),
        }
    }

    /// `None` until the device is allowed.
    pub fn authentication(&self) -> Option<&AuthenticationContext> {
        self.authentication.as_ref()
    }

    pub fn client_id(&self) -> &ClientId {
        &self.client_id
    }

    pub fn scope(&self) -> &ScopeSet {
        &self.scope
    }

    /// The requested resources followed by the `locations` of the authorization details,
    /// without duplicates (as [`AuthorizationRequest::target_resources`]).
    ///
    /// [`AuthorizationRequest::target_resources`]: crate::AuthorizationRequest::target_resources
    pub fn target_resources(&self) -> Vec<ResourceUri> {
        super::with_locations(&self.resources, &self.authorization_details)
    }

    pub fn authorization_details(&self) -> &AuthorizationDetails {
        &self.authorization_details
    }

    /// Address the device sent the request from.
    pub fn requested_ip(&self) -> Option<IpAddr> {
        self.requested_ip
    }

    /// The current polling interval, in seconds.
    pub fn interval_secs(&self) -> u32 {
        self.interval_secs
    }

    /// The user who claimed the code.
    pub fn subject(&self) -> Option<&Subject> {
        self.subject.as_ref()
    }

    pub fn status(&self) -> DeviceAuthorizationStatus {
        self.status
    }

    pub fn issued_at(&self) -> OffsetDateTime {
        self.issued_at
    }

    pub fn expires_at(&self) -> OffsetDateTime {
        self.expires_at
    }

    /// `now >= expires_at`.
    pub fn is_expired(&self, now: OffsetDateTime) -> bool {
        now >= self.expires_at
    }

    /// Pending and not expired.
    fn is_open(&self, now: OffsetDateTime) -> bool {
        self.status == DeviceAuthorizationStatus::Pending && !self.is_expired(now)
    }

    fn check_decidable(
        &self,
        subject: &Subject,
        now: OffsetDateTime,
    ) -> Result<(), DeviceAuthorizationUnavailable> {
        if !self.is_open(now) || self.subject.as_ref() != Some(subject) {
            return Err(DeviceAuthorizationUnavailable);
        }
        Ok(())
    }
}

/// Wrong `user_code` entries of one user. Not an aggregate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserCodeAttempts {
    pub subject: Subject,
    pub failures: u8,
    /// When the count starts over. Meaningful only when `failures > 0`.
    pub window_ends_at: OffsetDateTime,
}

impl UserCodeAttempts {
    /// The wrong entries allowed within one window.
    pub const MAX_FAILURES: u8 = 5;
    /// How long a count lasts, from its first failure.
    pub const WINDOW: Duration = Duration::minutes(15);

    /// No failures yet; `window_ends_at` is `now + WINDOW`.
    pub fn new(subject: Subject, now: OffsetDateTime) -> Self {
        Self {
            subject,
            failures: 0,
            window_ends_at: now.saturating_add(Self::WINDOW),
        }
    }

    /// The end of the window when 5 failures were made and the window has not ended.
    pub fn blocked_until(&self, now: OffsetDateTime) -> Option<OffsetDateTime> {
        (self.failures >= Self::MAX_FAILURES && now < self.window_ends_at)
            .then_some(self.window_ends_at)
    }

    /// Counts a failure. The first one, or one after the window ended, starts a new window.
    pub fn record_failure(&mut self, now: OffsetDateTime) {
        if self.failures == 0 || now >= self.window_ends_at {
            self.failures = 1;
            self.window_ends_at = now.saturating_add(Self::WINDOW);
        } else {
            self.failures = self.failures.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: i64) -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH + Duration::seconds(secs)
    }

    fn cid(s: &str) -> ClientId {
        ClientId::try_new(s.to_owned()).unwrap()
    }

    fn user(s: &str) -> Subject {
        Subject::try_new(s.to_owned()).unwrap()
    }

    fn gid(n: u128) -> GrantId {
        GrantId::new(uuid::Uuid::from_u128(n))
    }

    fn authentication() -> AuthenticationContext {
        AuthenticationContext::try_new(at(0), None, Vec::new()).unwrap()
    }

    fn input() -> NewDeviceAuthorization {
        NewDeviceAuthorization {
            id: TokenHash::from_bytes([0xaa; 32]),
            user_code_hash: UserCode::parse("WDJB-MJHT").unwrap().hash(),
            client_id: cid("tv"),
            scope: ScopeSet::parse("read").unwrap(),
            resources: vec![ResourceUri::try_new("https://a.example".to_owned()).unwrap()],
            authorization_details: AuthorizationDetails::none(),
            requested_ip: Some("192.0.2.1".parse().unwrap()),
            ttl: Duration::seconds(600),
        }
    }

    fn issued() -> DeviceAuthorization {
        let mut authorization = DeviceAuthorization::issue(input(), at(0));
        authorization.pull_events();
        authorization
    }

    fn claimed() -> DeviceAuthorization {
        let mut authorization = issued();
        authorization.claim(&user("alice"), at(1)).unwrap();
        authorization
    }

    #[test]
    fn user_code_is_normalized() {
        let code = UserCode::parse("WDJBMJHT").unwrap();
        for input in ["wdjb mjht", "WDJB-MJHT", "W.D.J.B.M.J.H.T"] {
            assert!(UserCode::parse(input).unwrap() == code, "{input}");
        }
        assert_eq!(code.formatted(), "WDJB-MJHT");
        assert_eq!(
            code.hash(),
            TokenHash::from_bytes(Sha256::digest(b"WDJBMJHT").into())
        );
        for bad in ["WDJBMJH", "WDJBMJHTB", "", "AEIOUAEI"] {
            assert!(UserCode::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn debug_shows_neither_codes_nor_hashes() {
        let code = UserCode::parse("WDJB-MJHT").unwrap();
        assert_eq!(format!("{code:?}"), "UserCode { .. }");
        let authorization = issued();
        for text in [
            format!("{:?}", input()),
            format!("{:?}", authorization.to_record()),
            format!("{authorization:?}"),
        ] {
            assert!(!text.contains("TokenHash"), "{text}");
            assert!(!text.contains("user_code"), "{text}");
            assert!(!text.contains("WDJB"), "{text}");
        }
    }

    #[test]
    fn issue_records_event_and_expiry() {
        let mut authorization = DeviceAuthorization::issue(input(), at(0));
        assert_eq!(authorization.status(), DeviceAuthorizationStatus::Pending);
        assert_eq!(authorization.interval_secs(), 5);
        assert_eq!(authorization.expires_at(), at(600));
        assert!(!authorization.is_expired(at(599)));
        assert!(authorization.is_expired(at(600)));
        assert!(matches!(
            authorization.pull_events().as_slice(),
            [DeviceAuthorizationEvent::Issued { .. }]
        ));
    }

    #[test]
    fn claim_binds_the_first_user() {
        let mut authorization = claimed();
        assert_eq!(authorization.claim(&user("alice"), at(2)), Ok(()));
        assert_eq!(
            authorization.claim(&user("bob"), at(2)),
            Err(DeviceAuthorizationUnavailable)
        );
        assert_eq!(authorization.subject(), Some(&user("alice")));
        assert!(issued().claim(&user("alice"), at(600)).is_err());
    }

    #[test]
    fn only_the_claimer_decides_once_before_expiry() {
        let mut unclaimed = issued();
        assert!(
            unclaimed
                .approve(&user("alice"), authentication(), at(1))
                .is_err()
        );
        assert!(unclaimed.deny(&user("alice"), at(1)).is_err());
        assert!(
            claimed()
                .approve(&user("bob"), authentication(), at(2))
                .is_err()
        );
        assert!(claimed().deny(&user("bob"), at(2)).is_err());
        assert!(
            claimed()
                .approve(&user("alice"), authentication(), at(600))
                .is_err()
        );
        assert!(claimed().deny(&user("alice"), at(600)).is_err());

        let mut approved = claimed();
        approved
            .approve(&user("alice"), authentication(), at(2))
            .unwrap();
        assert!(
            approved
                .approve(&user("alice"), authentication(), at(3))
                .is_err()
        );
        assert!(approved.deny(&user("alice"), at(3)).is_err());
        assert!(approved.claim(&user("alice"), at(3)).is_err());
        assert!(matches!(
            approved.pull_events().as_slice(),
            [DeviceAuthorizationEvent::Approved { .. }]
        ));

        let mut denied = claimed();
        denied.deny(&user("alice"), at(2)).unwrap();
        assert!(
            denied
                .approve(&user("alice"), authentication(), at(3))
                .is_err()
        );
        assert!(matches!(
            denied.pull_events().as_slice(),
            [DeviceAuthorizationEvent::Denied { .. }]
        ));
    }

    #[test]
    fn polling_too_soon_slows_down() {
        let mut authorization = issued();
        let mut poll = |secs| authorization.poll(&cid("tv"), gid(1), at(secs));
        assert_eq!(poll(0), PollOutcome::Pending);
        assert_eq!(poll(3), PollOutcome::SlowDown);
        // 10 seconds now, less the leeway of 1.
        assert_eq!(poll(12), PollOutcome::Pending);
        assert_eq!(poll(20), PollOutcome::SlowDown);
        assert_eq!(authorization.interval_secs(), 15);
        assert_eq!(authorization.to_record().last_polled_at, Some(at(20)));
    }

    #[test]
    fn another_clients_poll_changes_nothing() {
        let mut authorization = issued();
        let before = authorization.to_record();
        assert_eq!(
            authorization.poll(&cid("other"), gid(1), at(1)),
            PollOutcome::Rejected
        );
        assert!(authorization.to_record() == before);
        assert!(authorization.pull_events().is_empty());
    }

    #[test]
    fn approved_code_is_redeemed_once() {
        let mut authorization = claimed();
        authorization.poll(&cid("tv"), gid(1), at(2));
        authorization
            .approve(&user("alice"), authentication(), at(3))
            .unwrap();
        authorization.pull_events();
        // The interval does not apply to an approved code.
        assert_eq!(
            authorization.poll(&cid("tv"), gid(1), at(3)),
            PollOutcome::Redeemed {
                subject: user("alice")
            }
        );
        assert_eq!(
            authorization.status(),
            DeviceAuthorizationStatus::Redeemed { grant_id: gid(1) }
        );
        // Replayed wins over Expired.
        assert_eq!(
            authorization.poll(&cid("tv"), gid(2), at(601)),
            PollOutcome::Replayed { grant_id: gid(1) }
        );
        assert!(matches!(
            authorization.pull_events().as_slice(),
            [
                DeviceAuthorizationEvent::Redeemed { .. },
                DeviceAuthorizationEvent::Replayed { .. }
            ]
        ));
    }

    #[test]
    fn denied_and_expired_codes() {
        let mut denied = claimed();
        denied.deny(&user("alice"), at(2)).unwrap();
        assert_eq!(denied.poll(&cid("tv"), gid(1), at(3)), PollOutcome::Denied);
        assert_eq!(
            denied.poll(&cid("tv"), gid(1), at(600)),
            PollOutcome::Expired
        );
        let mut approved = claimed();
        approved
            .approve(&user("alice"), authentication(), at(2))
            .unwrap();
        assert_eq!(
            approved.poll(&cid("tv"), gid(1), at(600)),
            PollOutcome::Expired
        );
    }

    #[test]
    fn target_resources_appends_locations_without_duplicates() {
        let mut new = input();
        new.authorization_details = AuthorizationDetails::parse(
            r#"[{"type":"a","locations":["https://a.example","https://b.example"]}]"#,
        )
        .unwrap();
        let resources: Vec<_> = DeviceAuthorization::issue(new, at(0))
            .target_resources()
            .iter()
            .map(|r| r.as_str().to_owned())
            .collect();
        assert_eq!(resources, ["https://a.example", "https://b.example"]);
    }

    #[test]
    fn fifth_failure_blocks_until_the_window_ends() {
        let mut attempts = UserCodeAttempts::new(user("alice"), at(0));
        assert_eq!(attempts.window_ends_at, at(900));
        for secs in [10, 20, 30, 40] {
            attempts.record_failure(at(secs));
        }
        assert_eq!(attempts.blocked_until(at(40)), None);
        attempts.record_failure(at(50));
        assert_eq!(attempts.blocked_until(at(50)), Some(at(910)));
        assert_eq!(attempts.blocked_until(at(909)), Some(at(910)));
        assert_eq!(attempts.blocked_until(at(910)), None);
        attempts.record_failure(at(910));
        assert_eq!(attempts.failures, 1);
        assert_eq!(attempts.window_ends_at, at(1810));
    }
}
