use ddd_toolkit::{AggregateRoot, Entity};
use time::{Duration, OffsetDateTime};

use super::event::RefreshTokenEvent;
use crate::error::DomainError;
use crate::{ClientId, Grant, GrantId, Jkt, TokenHash, X5tS256};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshTokenStatus {
    Active,
    Rotated { rotated_at: OffsetDateTime },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotateRefreshTokenError {
    /// Already rotated: the caller must revoke the grant.
    Replayed {
        grant_id: GrantId,
    },
    ClientMismatch,
    Expired,
}

/// A refresh token. Its id is the SHA-256 of the token.
/// Its scope is always the grant's, so it is not stored here.
#[derive(Debug, Entity, AggregateRoot)]
pub struct RefreshToken {
    #[entity(id)]
    id: TokenHash,
    grant_id: GrantId,
    client_id: ClientId,
    dpop_jkt: Option<Jkt>,
    x5t_s256: Option<X5tS256>,
    instance_jkt: Option<Jkt>,
    status: RefreshTokenStatus,
    issued_at: OffsetDateTime,
    expires_at: OffsetDateTime,
    #[aggregate(events)]
    events: Vec<RefreshTokenEvent>,
}

/// Persistence form of [`RefreshToken`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefreshTokenRecord {
    pub id: TokenHash,
    pub grant_id: GrantId,
    pub client_id: ClientId,
    pub dpop_jkt: Option<Jkt>,
    /// The certificate the token is bound to (RFC 8705). Not set together with `dpop_jkt`.
    pub x5t_s256: Option<X5tS256>,
    /// The client instance key the token is bound to (client authentication by an extension).
    pub instance_jkt: Option<Jkt>,
    pub status: RefreshTokenStatus,
    pub issued_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

impl RefreshToken {
    /// `expires_at` is `min(now + ttl, grant.created_at() + max_lifetime)`; with `None` (or a
    /// limit beyond the representable range) there is no cap.
    ///
    /// The grant must be active; otherwise `InvalidState`. A grant whose limit has passed gives
    /// `InvalidValue`.
    pub fn issue(
        token_hash: TokenHash,
        grant: &Grant,
        now: OffsetDateTime,
        ttl: Duration,
        max_lifetime: Option<Duration>,
        dpop_jkt: Option<Jkt>,
        instance_jkt: Option<Jkt>,
    ) -> Result<RefreshToken, DomainError> {
        if !grant.is_active() {
            return Err(DomainError::InvalidState("grant is revoked"));
        }
        let mut expires_at = now.saturating_add(ttl);
        if let Some(limit) = max_lifetime.and_then(|max| grant.created_at().checked_add(max)) {
            if limit <= now {
                return Err(DomainError::invalid(
                    "refresh_token",
                    "grant exceeded its maximum lifetime",
                ));
            }
            expires_at = expires_at.min(limit);
        }
        let mut token = RefreshToken {
            id: token_hash,
            grant_id: *grant.id(),
            client_id: grant.client_id().clone(),
            dpop_jkt,
            x5t_s256: None,
            instance_jkt,
            status: RefreshTokenStatus::Active,
            issued_at: now,
            expires_at,
            events: Vec::new(),
        };
        token.record_event(RefreshTokenEvent::Issued {
            grant_id: token.grant_id,
            client_id: token.client_id.clone(),
            occurred_at: now,
        });
        Ok(token)
    }

    pub fn grant_id(&self) -> GrantId {
        self.grant_id
    }

    pub fn client_id(&self) -> &ClientId {
        &self.client_id
    }

    /// `Some` when presenting the token requires a proof from the same key.
    pub fn dpop_jkt(&self) -> Option<&Jkt> {
        self.dpop_jkt.as_ref()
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

    /// `Some` when presenting the token requires the same certificate.
    pub fn x5t_s256(&self) -> Option<&X5tS256> {
        self.x5t_s256.as_ref()
    }

    /// `Some` when a refresh must authenticate with the same client instance key.
    pub fn instance_jkt(&self) -> Option<&Jkt> {
        self.instance_jkt.as_ref()
    }

    /// Fails with `Replayed` (and records `ReplayDetected`) for a token that was already rotated,
    /// then `ClientMismatch`, then `Expired`.
    fn check_usable(
        &mut self,
        client_id: &ClientId,
        now: OffsetDateTime,
    ) -> Result<(), RotateRefreshTokenError> {
        if matches!(self.status, RefreshTokenStatus::Rotated { .. }) {
            self.record_event(RefreshTokenEvent::ReplayDetected {
                grant_id: self.grant_id,
                client_id: self.client_id.clone(),
                occurred_at: now,
            });
            return Err(RotateRefreshTokenError::Replayed {
                grant_id: self.grant_id,
            });
        }
        if *client_id != self.client_id {
            return Err(RotateRefreshTokenError::ClientMismatch);
        }
        if now >= self.expires_at {
            return Err(RotateRefreshTokenError::Expired);
        }
        Ok(())
    }

    pub fn rotate(
        &mut self,
        client_id: &ClientId,
        now: OffsetDateTime,
    ) -> Result<(), RotateRefreshTokenError> {
        self.check_usable(client_id, now)?;
        self.status = RefreshTokenStatus::Rotated { rotated_at: now };
        self.record_event(RefreshTokenEvent::Rotated {
            grant_id: self.grant_id,
            client_id: self.client_id.clone(),
            occurred_at: now,
        });
        Ok(())
    }

    /// Uses the token without rotating it: it stays active and keeps its expiry.
    ///
    /// Fails like [`RefreshToken::rotate`]: `Replayed` for a token that was already rotated
    /// (and records `ReplayDetected`), `ClientMismatch`, then `Expired`.
    /// On success it records [`RefreshTokenEvent::Used`] and changes nothing else.
    pub fn use_in_place(
        &mut self,
        client_id: &ClientId,
        now: OffsetDateTime,
    ) -> Result<(), RotateRefreshTokenError> {
        self.check_usable(client_id, now)?;
        self.record_event(RefreshTokenEvent::Used {
            grant_id: self.grant_id,
            client_id: self.client_id.clone(),
            occurred_at: now,
        });
        Ok(())
    }

    pub fn to_record(&self) -> RefreshTokenRecord {
        RefreshTokenRecord {
            id: self.id,
            grant_id: self.grant_id,
            client_id: self.client_id.clone(),
            dpop_jkt: self.dpop_jkt.clone(),
            x5t_s256: self.x5t_s256.clone(),
            instance_jkt: self.instance_jkt.clone(),
            status: self.status,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
        }
    }

    /// Restores a token from storage. Queues no events and does not validate.
    pub fn from_record(record: RefreshTokenRecord) -> Self {
        RefreshToken {
            id: record.id,
            grant_id: record.grant_id,
            client_id: record.client_id,
            dpop_jkt: record.dpop_jkt,
            x5t_s256: record.x5t_s256,
            instance_jkt: record.instance_jkt,
            status: record.status,
            issued_at: record.issued_at,
            expires_at: record.expires_at,
            events: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::*;
    use super::*;
    use crate::RevocationReason;

    const HASH: TokenHash = TokenHash::from_bytes([8; 32]);

    fn issued() -> RefreshToken {
        RefreshToken::issue(
            HASH,
            &code_grant(),
            t0(),
            Duration::seconds(100),
            None,
            None,
            None,
        )
        .unwrap()
    }

    #[test]
    fn with_certificate_binds_unless_dpop_bound() {
        let x5t = crate::X5tS256::of_der(b"cert");
        let token = issued().with_certificate(x5t.clone()).unwrap();
        assert_eq!(token.x5t_s256(), Some(&x5t));
        assert_eq!(
            RefreshToken::from_record(token.to_record()).x5t_s256(),
            Some(&x5t)
        );
        let jkt = crate::Jkt::parse("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs").unwrap();
        let dpop = RefreshToken::issue(
            HASH,
            &code_grant(),
            t0(),
            Duration::seconds(100),
            None,
            Some(jkt),
            None,
        )
        .unwrap();
        assert!(matches!(
            dpop.with_certificate(x5t),
            Err(DomainError::InvalidState(_))
        ));
        assert_eq!(issued().x5t_s256(), None);
    }

    #[test]
    fn issue_keeps_the_dpop_jkt_through_rotation_and_records() {
        let jkt = crate::Jkt::parse("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs").unwrap();
        let mut token = RefreshToken::issue(
            HASH,
            &code_grant(),
            t0(),
            Duration::seconds(100),
            None,
            Some(jkt.clone()),
            None,
        )
        .unwrap();
        assert_eq!(token.dpop_jkt(), Some(&jkt));
        token.rotate(&cid(), t0()).unwrap();
        assert_eq!(token.dpop_jkt(), Some(&jkt));
        let restored = RefreshToken::from_record(token.to_record());
        assert_eq!(restored.dpop_jkt(), Some(&jkt));
        assert_eq!(issued().dpop_jkt(), None);
    }

    #[test]
    fn issue_keeps_the_instance_jkt_through_rotation_and_records() {
        let jkt = crate::Jkt::parse("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs").unwrap();
        let mut token = RefreshToken::issue(
            HASH,
            &code_grant(),
            t0(),
            Duration::seconds(100),
            None,
            None,
            Some(jkt.clone()),
        )
        .unwrap();
        assert_eq!(token.instance_jkt(), Some(&jkt));
        token.rotate(&cid(), t0()).unwrap();
        let restored = RefreshToken::from_record(token.to_record());
        assert_eq!(restored.instance_jkt(), Some(&jkt));
        assert_eq!(issued().instance_jkt(), None);
    }

    #[test]
    fn issue_requires_active_grant() {
        let mut grant = code_grant();
        grant.revoke(RevocationReason::UserDisabled, t0());
        let result =
            RefreshToken::issue(HASH, &grant, t0(), Duration::seconds(100), None, None, None);
        assert!(matches!(result, Err(DomainError::InvalidState(_))));
    }

    fn issue_with(now: OffsetDateTime, max: Option<Duration>) -> Result<RefreshToken, DomainError> {
        RefreshToken::issue(
            HASH,
            &code_grant(),
            now,
            Duration::seconds(100),
            max,
            None,
            None,
        )
    }

    #[test]
    fn max_lifetime_caps_expiry_from_grant_creation() {
        let created = code_grant().created_at();
        let expires = |now, max| issue_with(now, max).unwrap().to_record().expires_at;
        assert_eq!(expires(t0(), None), t0() + Duration::seconds(100));
        // The cap is further away than the ttl: the ttl wins.
        assert_eq!(
            expires(t0(), Some(Duration::seconds(500))),
            t0() + Duration::seconds(100)
        );
        // The cap is counted from the grant, not from `now`.
        let later = t0() + Duration::seconds(450);
        assert_eq!(
            expires(later, Some(Duration::seconds(500))),
            created + Duration::seconds(500)
        );
    }

    #[test]
    fn issue_fails_once_the_max_lifetime_has_passed() {
        let max = Some(Duration::seconds(500));
        let at_limit = code_grant().created_at() + Duration::seconds(500);
        assert!(matches!(
            issue_with(at_limit, max),
            Err(DomainError::InvalidValue { .. })
        ));
        assert!(issue_with(at_limit - Duration::seconds(1), max).is_ok());
    }

    #[test]
    fn max_lifetime_beyond_the_time_range_means_no_cap() {
        let token = issue_with(t0(), Some(Duration::seconds(i64::MAX))).unwrap();
        assert_eq!(token.to_record().expires_at, t0() + Duration::seconds(100));
    }

    #[test]
    fn rotate_once_then_replay() {
        let mut token = issued();
        token.pull_events();
        token.rotate(&cid(), t0()).unwrap();
        assert_eq!(
            token.rotate(&cid(), t0()),
            Err(RotateRefreshTokenError::Replayed { grant_id: gid(1) })
        );
        assert!(matches!(
            token.pull_events().as_slice(),
            [
                RefreshTokenEvent::Rotated { .. },
                RefreshTokenEvent::ReplayDetected { .. }
            ]
        ));
        assert_eq!(
            RefreshToken::from_record(token.to_record()).to_record(),
            token.to_record()
        );
    }

    #[test]
    fn use_in_place_keeps_the_token_active_and_reusable() {
        let mut token = issued();
        token.pull_events();
        let before = token.to_record();
        assert_eq!(token.use_in_place(&cid(), t0()), Ok(()));
        assert_eq!(
            token.use_in_place(&cid(), t0() + Duration::seconds(50)),
            Ok(())
        );
        assert_eq!(token.to_record(), before);
        assert_eq!(token.to_record().status, RefreshTokenStatus::Active);
        assert_eq!(token.to_record().expires_at, t0() + Duration::seconds(100));
        assert!(matches!(
            token.pull_events().as_slice(),
            [
                RefreshTokenEvent::Used { .. },
                RefreshTokenEvent::Used { .. }
            ]
        ));
    }

    #[test]
    fn use_in_place_checks_client_then_expiry() {
        let other = ClientId::try_new("c2".to_owned()).unwrap();
        let mut token = issued();
        assert_eq!(
            token.use_in_place(&other, t0()),
            Err(RotateRefreshTokenError::ClientMismatch)
        );
        assert_eq!(
            token.use_in_place(&cid(), t0() + Duration::seconds(100)),
            Err(RotateRefreshTokenError::Expired)
        );
        assert_eq!(
            token.use_in_place(&other, t0() + Duration::seconds(100)),
            Err(RotateRefreshTokenError::ClientMismatch)
        );
    }

    #[test]
    fn use_in_place_on_a_rotated_token_is_a_replay() {
        let mut token = issued();
        token.pull_events();
        token.rotate(&cid(), t0()).unwrap();
        token.pull_events();
        assert_eq!(
            token.use_in_place(&cid(), t0()),
            Err(RotateRefreshTokenError::Replayed { grant_id: gid(1) })
        );
        assert!(matches!(
            token.pull_events().as_slice(),
            [RefreshTokenEvent::ReplayDetected { .. }]
        ));
    }

    #[test]
    fn client_and_expiry_checks() {
        let other = ClientId::try_new("c2".to_owned()).unwrap();
        let mut token = issued();
        assert_eq!(
            token.rotate(&other, t0()),
            Err(RotateRefreshTokenError::ClientMismatch)
        );
        assert_eq!(
            token.rotate(&cid(), t0() + Duration::seconds(100)),
            Err(RotateRefreshTokenError::Expired)
        );
        // Client mismatch is checked before expiry.
        assert_eq!(
            token.rotate(&other, t0() + Duration::seconds(100)),
            Err(RotateRefreshTokenError::ClientMismatch)
        );
        assert_eq!(token.rotate(&cid(), t0() + Duration::seconds(99)), Ok(()));
    }

    #[test]
    fn issue_with_max_ttl_saturates() {
        let token = RefreshToken::issue(HASH, &code_grant(), t0(), Duration::MAX, None, None, None)
            .unwrap();
        assert_eq!(
            token.to_record().expires_at,
            t0().saturating_add(Duration::MAX)
        );
    }
}
