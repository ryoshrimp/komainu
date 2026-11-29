//! Initial access tokens (RFC 7591 §1.2): bearer credentials that authorize registrations.

use std::fmt;
use std::str::FromStr;

use time::OffsetDateTime;
use uuid::Uuid;

use crate::TokenHash;
use crate::error::DomainError;

/// Identifier of an [`InitialAccessToken`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct InitialAccessTokenId(Uuid);

impl InitialAccessTokenId {
    pub fn new(id: Uuid) -> Self {
        Self(id)
    }

    pub fn as_uuid(&self) -> Uuid {
        self.0
    }
}

impl fmt::Display for InitialAccessTokenId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.hyphenated().fmt(f)
    }
}

impl FromStr for InitialAccessTokenId {
    type Err = DomainError;
    fn from_str(s: &str) -> Result<Self, DomainError> {
        Uuid::parse_str(s)
            .map(Self)
            .map_err(|_| DomainError::InvalidValue {
                field: "initial_access_token_id",
                reason: "not a UUID",
            })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitialAccessTokenStatus {
    Active,
    Revoked,
}

impl InitialAccessTokenStatus {
    /// The string stored in databases.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Revoked => "revoked",
        }
    }
}

impl FromStr for InitialAccessTokenStatus {
    type Err = DomainError;
    fn from_str(s: &str) -> Result<Self, DomainError> {
        match s {
            "active" => Ok(Self::Active),
            "revoked" => Ok(Self::Revoked),
            _ => Err(DomainError::InvalidValue {
                field: "initial_access_token_status",
                reason: "unknown value",
            }),
        }
    }
}

/// Input of [`InitialAccessToken::issue`].
#[derive(Debug, Clone)]
pub struct NewInitialAccessToken {
    pub id: InitialAccessTokenId,
    pub token_hash: TokenHash,
    /// 1 to 100 characters.
    pub label: String,
    pub expires_at: Option<OffsetDateTime>,
    /// `Some` must be at least 1.
    pub max_uses: Option<u32>,
}

/// Why [`InitialAccessToken::consume`] refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitialAccessTokenRejection {
    Revoked,
    Expired,
    Exhausted,
}

impl InitialAccessTokenRejection {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Revoked => "revoked",
            Self::Expired => "expired",
            Self::Exhausted => "exhausted",
        }
    }
}

/// A credential that authorizes dynamic client registrations, with an optional expiry and
/// use limit.
#[derive(Debug, Clone)]
pub struct InitialAccessToken {
    id: InitialAccessTokenId,
    token_hash: TokenHash,
    label: String,
    expires_at: Option<OffsetDateTime>,
    max_uses: Option<u32>,
    uses: u32,
    status: InitialAccessTokenStatus,
    created_at: OffsetDateTime,
    revoked_at: Option<OffsetDateTime>,
}

/// Persistence form of [`InitialAccessToken`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialAccessTokenRecord {
    pub id: InitialAccessTokenId,
    pub token_hash: TokenHash,
    pub label: String,
    pub expires_at: Option<OffsetDateTime>,
    pub max_uses: Option<u32>,
    pub uses: u32,
    pub status: InitialAccessTokenStatus,
    pub created_at: OffsetDateTime,
    pub revoked_at: Option<OffsetDateTime>,
}

impl InitialAccessToken {
    pub fn issue(new: NewInitialAccessToken, now: OffsetDateTime) -> Result<Self, DomainError> {
        if !(1..=100).contains(&new.label.chars().count()) {
            return Err(DomainError::InvalidValue {
                field: "label",
                reason: "length must be 1 to 100 characters",
            });
        }
        if new.max_uses == Some(0) {
            return Err(DomainError::InvalidValue {
                field: "max_uses",
                reason: "must be at least 1",
            });
        }
        Ok(Self {
            id: new.id,
            token_hash: new.token_hash,
            label: new.label,
            expires_at: new.expires_at,
            max_uses: new.max_uses,
            uses: 0,
            status: InitialAccessTokenStatus::Active,
            created_at: now,
            revoked_at: None,
        })
    }

    /// Counts one registration. Fails without changing state when the token is not usable.
    /// `now >= expires_at` is expired, like the other tokens.
    pub fn consume(&mut self, now: OffsetDateTime) -> Result<(), InitialAccessTokenRejection> {
        if self.status == InitialAccessTokenStatus::Revoked {
            return Err(InitialAccessTokenRejection::Revoked);
        }
        if self.expires_at.is_some_and(|at| now >= at) {
            return Err(InitialAccessTokenRejection::Expired);
        }
        if self.max_uses.is_some_and(|max| self.uses >= max) {
            return Err(InitialAccessTokenRejection::Exhausted);
        }
        self.uses = self.uses.saturating_add(1);
        Ok(())
    }

    /// An error when already revoked.
    pub fn revoke(&mut self, now: OffsetDateTime) -> Result<(), DomainError> {
        if self.status == InitialAccessTokenStatus::Revoked {
            return Err(DomainError::InvalidState("token is already revoked"));
        }
        self.status = InitialAccessTokenStatus::Revoked;
        self.revoked_at = Some(now);
        Ok(())
    }

    pub fn id(&self) -> InitialAccessTokenId {
        self.id
    }

    pub fn token_hash(&self) -> &TokenHash {
        &self.token_hash
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    pub fn uses(&self) -> u32 {
        self.uses
    }

    pub fn max_uses(&self) -> Option<u32> {
        self.max_uses
    }

    pub fn expires_at(&self) -> Option<OffsetDateTime> {
        self.expires_at
    }

    pub fn status(&self) -> InitialAccessTokenStatus {
        self.status
    }

    pub fn created_at(&self) -> OffsetDateTime {
        self.created_at
    }

    pub fn revoked_at(&self) -> Option<OffsetDateTime> {
        self.revoked_at
    }

    pub fn to_record(&self) -> InitialAccessTokenRecord {
        InitialAccessTokenRecord {
            id: self.id,
            token_hash: self.token_hash,
            label: self.label.clone(),
            expires_at: self.expires_at,
            max_uses: self.max_uses,
            uses: self.uses,
            status: self.status,
            created_at: self.created_at,
            revoked_at: self.revoked_at,
        }
    }

    /// Restores a token from storage. Does not validate.
    pub fn from_record(record: InitialAccessTokenRecord) -> Self {
        Self {
            id: record.id,
            token_hash: record.token_hash,
            label: record.label,
            expires_at: record.expires_at,
            max_uses: record.max_uses,
            uses: record.uses,
            status: record.status,
            created_at: record.created_at,
            revoked_at: record.revoked_at,
        }
    }
}

#[cfg(test)]
mod tests {
    use time::Duration;

    use super::*;

    fn t0() -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH
    }

    fn token(expires_at: Option<OffsetDateTime>, max_uses: Option<u32>) -> InitialAccessToken {
        InitialAccessToken::issue(
            NewInitialAccessToken {
                id: InitialAccessTokenId::new(Uuid::from_u128(1)),
                token_hash: TokenHash::from_bytes([7; 32]),
                label: "partner".to_owned(),
                expires_at,
                max_uses,
            },
            t0(),
        )
        .unwrap()
    }

    #[test]
    fn issue_validates() {
        let mut new = NewInitialAccessToken {
            id: InitialAccessTokenId::new(Uuid::from_u128(1)),
            token_hash: TokenHash::from_bytes([7; 32]),
            label: String::new(),
            expires_at: None,
            max_uses: None,
        };
        assert!(InitialAccessToken::issue(new.clone(), t0()).is_err());
        new.label = "a".repeat(101);
        assert!(InitialAccessToken::issue(new.clone(), t0()).is_err());
        new.label = "a".repeat(100);
        new.max_uses = Some(0);
        assert!(InitialAccessToken::issue(new.clone(), t0()).is_err());
        new.max_uses = Some(1);
        assert!(InitialAccessToken::issue(new, t0()).is_ok());
    }

    #[test]
    fn consume_counts_uses_until_exhausted() {
        let mut t = token(None, Some(2));
        t.consume(t0()).unwrap();
        t.consume(t0()).unwrap();
        assert_eq!(t.consume(t0()), Err(InitialAccessTokenRejection::Exhausted));
        assert_eq!(t.uses(), 2);
    }

    #[test]
    fn consume_fails_without_changing_state() {
        let at = t0() + Duration::hours(1);
        let mut t = token(Some(at), None);
        t.consume(at - Duration::seconds(1)).unwrap();
        let before = t.to_record();
        assert_eq!(t.consume(at), Err(InitialAccessTokenRejection::Expired));
        assert_eq!(t.to_record(), before);

        let mut t = token(None, None);
        t.revoke(t0()).unwrap();
        let before = t.to_record();
        assert_eq!(t.consume(t0()), Err(InitialAccessTokenRejection::Revoked));
        assert_eq!(t.to_record(), before);

        let mut t = token(None, Some(1));
        t.consume(t0()).unwrap();
        let before = t.to_record();
        assert_eq!(t.consume(t0()), Err(InitialAccessTokenRejection::Exhausted));
        assert_eq!(t.to_record(), before);
    }

    #[test]
    fn revoke_twice_is_an_error() {
        let mut t = token(None, None);
        t.revoke(t0()).unwrap();
        assert_eq!(t.revoked_at(), Some(t0()));
        assert!(t.revoke(t0()).is_err());
    }

    #[test]
    fn id_round_trips_through_text() {
        let id = InitialAccessTokenId::new(Uuid::from_u128(0xAB));
        assert_eq!(id.to_string().parse::<InitialAccessTokenId>().unwrap(), id);
        assert!("x".parse::<InitialAccessTokenId>().is_err());
    }
}
