use std::collections::BTreeSet;

use ddd_toolkit::{AggregateRoot, Entity};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};

use super::event::PreAuthorizedCodeEvent;
use crate::error::DomainError;
use crate::{ClientId, GrantId, Subject, TokenHash};

/// How the wallet shows the `tx_code` input (OID4VCI 1.0 §4.1.1 `input_mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxCodeInputMode {
    Numeric,
    Text,
}

impl TxCodeInputMode {
    /// The string stored in databases and exchanged in wire formats.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Numeric => "numeric",
            Self::Text => "text",
        }
    }
}

impl std::str::FromStr for TxCodeInputMode {
    type Err = DomainError;
    fn from_str(s: &str) -> Result<Self, DomainError> {
        match s {
            "numeric" => Ok(Self::Numeric),
            "text" => Ok(Self::Text),
            _ => Err(DomainError::invalid("tx_code_input_mode", "unknown value")),
        }
    }
}

/// SHA-256 of a `tx_code` with the hints shown to the wallet. Never holds the code itself.
#[derive(Clone, PartialEq, Eq)]
pub struct TxCodeHash {
    hash: [u8; 32],
    input_mode: TxCodeInputMode,
    length: u8,
}

impl TxCodeHash {
    /// Hashes `tx_code`. `length` is the length announced to the wallet (4 to 8).
    pub fn new(
        tx_code: &str,
        input_mode: TxCodeInputMode,
        length: u8,
    ) -> Result<Self, DomainError> {
        if tx_code.is_empty() {
            return Err(DomainError::invalid("tx_code", "must not be empty"));
        }
        Self::from_parts(
            Sha256::digest(tx_code.as_bytes()).into(),
            input_mode,
            length,
        )
    }

    /// Restores a hash from storage.
    pub fn from_parts(
        hash: [u8; 32],
        input_mode: TxCodeInputMode,
        length: u8,
    ) -> Result<Self, DomainError> {
        if !(4..=8).contains(&length) {
            return Err(DomainError::invalid("tx_code_length", "must be 4 to 8"));
        }
        Ok(Self {
            hash,
            input_mode,
            length,
        })
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.hash
    }

    pub fn input_mode(&self) -> TxCodeInputMode {
        self.input_mode
    }

    pub fn length(&self) -> u8 {
        self.length
    }

    /// Constant-time comparison of `tx_code` with the stored hash.
    pub fn matches(&self, tx_code: &str) -> bool {
        let given = TokenHash::from_bytes(Sha256::digest(tx_code.as_bytes()).into());
        TokenHash::from_bytes(self.hash).ct_eq(&given)
    }
}

impl std::fmt::Debug for TxCodeHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TxCodeHash")
            .field("input_mode", &self.input_mode)
            .field("length", &self.length)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreAuthorizedCodeStatus {
    Active,
    Redeemed { grant_id: GrantId },
    Locked,
}

/// Result of [`PreAuthorizedCode::redeem`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedeemOutcome {
    /// The code may be redeemed; the status is now `Redeemed` (the caller creates the grant
    /// with the given id first).
    Redeemed,
    /// Already redeemed: the caller revokes the grant (`RevocationReason::CodeReplay`).
    Replayed { grant_id: GrantId },
    /// Wrong `tx_code`. `locked` is true when this failure reached the limit.
    TxCodeMismatch { locked: bool },
    /// `tx_code` was sent or omitted against the code's setting (`invalid_request`).
    TxCodePresence,
    /// Expired, locked, bound to another client, or already redeemed with a wrong `tx_code`
    /// (`invalid_grant`).
    Rejected,
}

/// Input of [`PreAuthorizedCode::issue`].
#[derive(Debug, Clone)]
pub struct PreAuthorizedCodeIssue {
    /// SHA-256 of the code.
    pub id: TokenHash,
    pub subject: Subject,
    /// The client the code is bound to; `None` for any registered client.
    pub client_id: Option<ClientId>,
    /// 1 to 10 distinct names, each 1 to 255 bytes.
    pub credential_configuration_ids: Vec<String>,
    pub tx_code: Option<TxCodeHash>,
    pub ttl: Duration,
}

/// Persistence form of [`PreAuthorizedCode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreAuthorizedCodeRecord {
    pub id: TokenHash,
    pub subject: Subject,
    pub client_id: Option<ClientId>,
    pub credential_configuration_ids: Vec<String>,
    pub tx_code: Option<TxCodeHash>,
    pub tx_code_failures: u8,
    pub status: PreAuthorizedCodeStatus,
    pub issued_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

/// A pre-authorized code (OID4VCI 1.0 §3.5). Its id is the SHA-256 of the code.
#[derive(Debug, Entity, AggregateRoot)]
pub struct PreAuthorizedCode {
    #[entity(id)]
    id: TokenHash,
    subject: Subject,
    client_id: Option<ClientId>,
    credential_configuration_ids: Vec<String>,
    tx_code: Option<TxCodeHash>,
    tx_code_failures: u8,
    status: PreAuthorizedCodeStatus,
    issued_at: OffsetDateTime,
    expires_at: OffsetDateTime,
    #[aggregate(events)]
    events: Vec<PreAuthorizedCodeEvent>,
}

impl PreAuthorizedCode {
    pub const MAX_TX_CODE_FAILURES: u8 = 5;
    pub const MAX_CREDENTIAL_CONFIGURATION_IDS: usize = 10;

    pub fn issue(input: PreAuthorizedCodeIssue, now: OffsetDateTime) -> Result<Self, DomainError> {
        let ids = &input.credential_configuration_ids;
        if !(1..=Self::MAX_CREDENTIAL_CONFIGURATION_IDS).contains(&ids.len()) {
            return Err(DomainError::invalid(
                "credential_configuration_ids",
                "must contain 1 to 10 entries",
            ));
        }
        if ids.iter().any(|id| id.is_empty() || id.len() > 255) {
            return Err(DomainError::invalid(
                "credential_configuration_ids",
                "each entry must be 1 to 255 bytes",
            ));
        }
        if ids.iter().collect::<BTreeSet<_>>().len() != ids.len() {
            return Err(DomainError::invalid(
                "credential_configuration_ids",
                "must not contain duplicates",
            ));
        }
        let mut code = PreAuthorizedCode {
            id: input.id,
            subject: input.subject,
            client_id: input.client_id,
            credential_configuration_ids: input.credential_configuration_ids,
            tx_code: input.tx_code,
            tx_code_failures: 0,
            status: PreAuthorizedCodeStatus::Active,
            issued_at: now,
            expires_at: now.saturating_add(input.ttl),
            events: Vec::new(),
        };
        code.record_event(PreAuthorizedCodeEvent::Issued {
            subject: code.subject.clone(),
            client_id: code.client_id.clone(),
            occurred_at: now,
        });
        Ok(code)
    }

    /// Judges a redemption. The first rule that applies wins:
    /// 1. expired -> `Rejected`
    /// 2. locked -> `Rejected`
    /// 3. bound to another client -> `Rejected`
    /// 4. `tx_code` presence differs from the code's setting -> `TxCodePresence`
    /// 5. wrong `tx_code` -> `TxCodeMismatch` and a failure is counted (locked at 5) when
    ///    active; `Rejected` without counting when already redeemed
    /// 6. redeemed -> `Replayed`
    /// 7. active -> `Redeemed`
    ///
    /// Binding and `tx_code` come before the replay check so that a third party who only
    /// knows the code cannot get the legitimate grant revoked.
    pub fn redeem(
        &mut self,
        client_id: &ClientId,
        tx_code: Option<&str>,
        grant_id: GrantId,
        now: OffsetDateTime,
    ) -> RedeemOutcome {
        if self.is_expired(now) || self.status == PreAuthorizedCodeStatus::Locked {
            return RedeemOutcome::Rejected;
        }
        if self
            .client_id
            .as_ref()
            .is_some_and(|bound| bound != client_id)
        {
            return RedeemOutcome::Rejected;
        }
        if let Some(expected) = &self.tx_code {
            let Some(given) = tx_code else {
                return RedeemOutcome::TxCodePresence;
            };
            if !expected.matches(given) {
                let PreAuthorizedCodeStatus::Active = self.status else {
                    return RedeemOutcome::Rejected;
                };
                self.tx_code_failures += 1;
                let locked = self.tx_code_failures >= Self::MAX_TX_CODE_FAILURES;
                if locked {
                    self.status = PreAuthorizedCodeStatus::Locked;
                }
                self.record_event(PreAuthorizedCodeEvent::TxCodeFailed {
                    subject: self.subject.clone(),
                    client_id: client_id.clone(),
                    failures: self.tx_code_failures,
                    occurred_at: now,
                });
                if locked {
                    self.record_event(PreAuthorizedCodeEvent::Locked {
                        subject: self.subject.clone(),
                        client_id: client_id.clone(),
                        occurred_at: now,
                    });
                }
                return RedeemOutcome::TxCodeMismatch { locked };
            }
        } else if tx_code.is_some() {
            return RedeemOutcome::TxCodePresence;
        }
        match self.status {
            PreAuthorizedCodeStatus::Redeemed { grant_id } => {
                self.record_event(PreAuthorizedCodeEvent::Replayed {
                    subject: self.subject.clone(),
                    client_id: client_id.clone(),
                    grant_id,
                    occurred_at: now,
                });
                RedeemOutcome::Replayed { grant_id }
            }
            PreAuthorizedCodeStatus::Active => {
                self.status = PreAuthorizedCodeStatus::Redeemed { grant_id };
                self.record_event(PreAuthorizedCodeEvent::Redeemed {
                    subject: self.subject.clone(),
                    client_id: client_id.clone(),
                    grant_id,
                    occurred_at: now,
                });
                RedeemOutcome::Redeemed
            }
            PreAuthorizedCodeStatus::Locked => RedeemOutcome::Rejected,
        }
    }

    pub fn subject(&self) -> &Subject {
        &self.subject
    }

    pub fn client_id(&self) -> Option<&ClientId> {
        self.client_id.as_ref()
    }

    pub fn credential_configuration_ids(&self) -> &[String] {
        &self.credential_configuration_ids
    }

    pub fn tx_code(&self) -> Option<&TxCodeHash> {
        self.tx_code.as_ref()
    }

    pub fn tx_code_failures(&self) -> u8 {
        self.tx_code_failures
    }

    pub fn status(&self) -> PreAuthorizedCodeStatus {
        self.status
    }

    pub fn issued_at(&self) -> OffsetDateTime {
        self.issued_at
    }

    pub fn expires_at(&self) -> OffsetDateTime {
        self.expires_at
    }

    /// `expires_at <= now`.
    pub fn is_expired(&self, now: OffsetDateTime) -> bool {
        now >= self.expires_at
    }

    pub fn to_record(&self) -> PreAuthorizedCodeRecord {
        PreAuthorizedCodeRecord {
            id: self.id,
            subject: self.subject.clone(),
            client_id: self.client_id.clone(),
            credential_configuration_ids: self.credential_configuration_ids.clone(),
            tx_code: self.tx_code.clone(),
            tx_code_failures: self.tx_code_failures,
            status: self.status,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
        }
    }

    /// Restores a code from storage. Queues no events and does not validate.
    pub fn from_record(record: PreAuthorizedCodeRecord) -> Self {
        PreAuthorizedCode {
            id: record.id,
            subject: record.subject,
            client_id: record.client_id,
            credential_configuration_ids: record.credential_configuration_ids,
            tx_code: record.tx_code,
            tx_code_failures: record.tx_code_failures,
            status: record.status,
            issued_at: record.issued_at,
            expires_at: record.expires_at,
            events: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t0() -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH
    }

    fn cid(s: &str) -> ClientId {
        ClientId::try_new(s.to_owned()).unwrap()
    }

    fn gid(n: u128) -> GrantId {
        GrantId::new(uuid::Uuid::from_u128(n))
    }

    fn input(client: Option<&str>, tx: Option<&str>) -> PreAuthorizedCodeIssue {
        PreAuthorizedCodeIssue {
            id: TokenHash::from_bytes([1; 32]),
            subject: Subject::try_new("alice".to_owned()).unwrap(),
            client_id: client.map(cid),
            credential_configuration_ids: vec!["pid".to_owned()],
            tx_code: tx.map(|t| TxCodeHash::new(t, TxCodeInputMode::Numeric, 4).unwrap()),
            ttl: Duration::seconds(60),
        }
    }

    fn code(client: Option<&str>, tx: Option<&str>) -> PreAuthorizedCode {
        let mut c = PreAuthorizedCode::issue(input(client, tx), t0()).unwrap();
        c.pull_events();
        c
    }

    #[test]
    fn issue_validates_configuration_ids() {
        let with = |ids: Vec<String>| {
            let mut i = input(None, None);
            i.credential_configuration_ids = ids;
            PreAuthorizedCode::issue(i, t0())
        };
        assert!(with(vec![]).is_err());
        assert!(with(vec!["".to_owned()]).is_err());
        assert!(with(vec!["a".repeat(256)]).is_err());
        assert!(with(vec!["a".to_owned(), "a".to_owned()]).is_err());
        assert!(with((0..11).map(|n| n.to_string()).collect()).is_err());
        assert!(with((0..10).map(|n| n.to_string()).collect()).is_ok());
    }

    #[test]
    fn issue_records_event_and_expiry() {
        let mut c = PreAuthorizedCode::issue(input(None, None), t0()).unwrap();
        assert_eq!(c.expires_at(), t0() + Duration::seconds(60));
        assert!(matches!(
            c.pull_events().as_slice(),
            [PreAuthorizedCodeEvent::Issued { .. }]
        ));
    }

    #[test]
    fn redeem_then_replay() {
        let mut c = code(None, None);
        assert_eq!(
            c.redeem(&cid("w"), None, gid(1), t0()),
            RedeemOutcome::Redeemed
        );
        assert_eq!(
            c.status(),
            PreAuthorizedCodeStatus::Redeemed { grant_id: gid(1) }
        );
        assert_eq!(
            c.redeem(&cid("w"), None, gid(2), t0()),
            RedeemOutcome::Replayed { grant_id: gid(1) }
        );
        assert!(matches!(
            c.pull_events().as_slice(),
            [
                PreAuthorizedCodeEvent::Redeemed { .. },
                PreAuthorizedCodeEvent::Replayed { .. }
            ]
        ));
    }

    #[test]
    fn expiry_boundary_beats_replay() {
        let mut c = code(None, None);
        let edge = t0() + Duration::seconds(60);
        assert_eq!(
            c.redeem(&cid("w"), None, gid(1), edge - Duration::seconds(1)),
            RedeemOutcome::Redeemed
        );
        assert_eq!(
            c.redeem(&cid("w"), None, gid(2), edge),
            RedeemOutcome::Rejected
        );
    }

    #[test]
    fn binding_is_checked_before_replay_and_tx_code() {
        let mut c = code(Some("w"), Some("1234"));
        assert_eq!(
            c.redeem(&cid("w"), Some("1234"), gid(1), t0()),
            RedeemOutcome::Redeemed
        );
        // Another client, even with the right tx_code or none: rejected, no replay.
        assert_eq!(
            c.redeem(&cid("x"), Some("1234"), gid(2), t0()),
            RedeemOutcome::Rejected
        );
        assert_eq!(
            c.redeem(&cid("x"), None, gid(2), t0()),
            RedeemOutcome::Rejected
        );
        assert_eq!(c.tx_code_failures(), 0);
    }

    #[test]
    fn tx_code_presence_is_checked_before_replay() {
        let mut c = code(None, Some("1234"));
        assert_eq!(
            c.redeem(&cid("w"), None, gid(1), t0()),
            RedeemOutcome::TxCodePresence
        );
        assert_eq!(c.tx_code_failures(), 0);
        let mut c = code(None, None);
        assert_eq!(
            c.redeem(&cid("w"), Some("1234"), gid(1), t0()),
            RedeemOutcome::TxCodePresence
        );
        assert_eq!(c.status(), PreAuthorizedCodeStatus::Active);
    }

    #[test]
    fn wrong_tx_code_on_redeemed_is_rejected_without_counting() {
        let mut c = code(None, Some("1234"));
        c.redeem(&cid("w"), Some("1234"), gid(1), t0());
        assert_eq!(
            c.redeem(&cid("w"), Some("9999"), gid(2), t0()),
            RedeemOutcome::Rejected
        );
        assert_eq!(c.tx_code_failures(), 0);
        assert_eq!(
            c.redeem(&cid("w"), Some("1234"), gid(2), t0()),
            RedeemOutcome::Replayed { grant_id: gid(1) }
        );
    }

    #[test]
    fn five_failures_lock_the_code() {
        let mut c = code(None, Some("1234"));
        for n in 1..=4 {
            assert_eq!(
                c.redeem(&cid("w"), Some("0000"), gid(1), t0()),
                RedeemOutcome::TxCodeMismatch { locked: false }
            );
            assert_eq!(c.tx_code_failures(), n);
        }
        assert_eq!(
            c.redeem(&cid("w"), Some("0000"), gid(1), t0()),
            RedeemOutcome::TxCodeMismatch { locked: true }
        );
        assert_eq!(c.status(), PreAuthorizedCodeStatus::Locked);
        // Even the right code is rejected now.
        assert_eq!(
            c.redeem(&cid("w"), Some("1234"), gid(1), t0()),
            RedeemOutcome::Rejected
        );
        let events = c.pull_events();
        assert!(matches!(
            events.last(),
            Some(PreAuthorizedCodeEvent::Locked { .. })
        ));
        assert_eq!(events.len(), 6);
    }

    #[test]
    fn record_round_trip_and_debug_hides_hash() {
        let c = code(Some("w"), Some("1234"));
        let record = c.to_record();
        assert_eq!(
            PreAuthorizedCode::from_record(record.clone()).to_record(),
            record
        );
        let debug = format!("{c:?}");
        assert!(!debug.contains("1234"));
        assert!(!debug.contains("hash"));
    }

    #[test]
    fn tx_code_hash_rules() {
        assert!(TxCodeHash::new("", TxCodeInputMode::Text, 4).is_err());
        assert!(TxCodeHash::new("1234", TxCodeInputMode::Text, 3).is_err());
        assert!(TxCodeHash::new("1234", TxCodeInputMode::Text, 9).is_err());
        let h = TxCodeHash::new("1234", TxCodeInputMode::Numeric, 4).unwrap();
        assert!(h.matches("1234"));
        assert!(!h.matches("1235"));
        assert_eq!(
            "numeric".parse::<TxCodeInputMode>().unwrap(),
            TxCodeInputMode::Numeric
        );
        assert!("x".parse::<TxCodeInputMode>().is_err());
    }
}
