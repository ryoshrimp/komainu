//! How the times written into a Credential are chosen (OpenID4VCI 1.0 section 15.4.1).

use rand::{TryRng, rngs::SysRng};
use time::{Duration, OffsetDateTime};

/// How the Credential Endpoint chooses the times written into a Credential
/// (OpenID4VCI 1.0 section 15.4.1).
///
/// The times are `iat`, `nbf` and `exp` of an SD-JWT VC and `signed`, `validFrom` and
/// `validUntil` of an mdoc. The `expires_at` and `not_before` of a
/// [`CredentialData`](crate::CredentialData) are moved back by the same amount as `iat`, so
/// the Credential becomes valid and expires up to `window` (or `unit`) earlier than the data
/// source asked. Times are never moved forward, and never before the `notBefore` of the signing
/// certificate.
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IssuanceTime {
    /// Every time is the time of the request.
    Exact,
    /// Each Credential is moved back by its own random number of whole seconds in
    /// `0..=window`.
    Randomized {
        /// The largest move. Between 1 second and [`IssuanceTime::MAX`] (whole seconds).
        window: Duration,
    },
    /// Every time is moved back by `now % unit` (from the Unix epoch, so one day is
    /// 00:00:00 UTC).
    Rounded {
        /// The unit. Between 1 second and [`IssuanceTime::MAX`] (whole seconds).
        unit: Duration,
    },
}

impl IssuanceTime {
    /// The largest `window` and `unit`: 7 days.
    pub const MAX: Duration = Duration::days(7);

    /// Whether `window` or `unit` is in `1 second..=MAX` (whole seconds).
    pub(super) fn is_valid(&self) -> bool {
        match self {
            Self::Exact => true,
            Self::Randomized { window: d } | Self::Rounded { unit: d } => {
                (1..=Self::MAX.whole_seconds()).contains(&d.whole_seconds())
            }
        }
    }

    /// The number of seconds to move one Credential back: 0 for `Exact`, a fresh random
    /// value in `0..=window` for `Randomized`, `now.unix_timestamp().rem_euclid(unit)` for
    /// `Rounded`. `None` only when the OS random source fails.
    pub(crate) fn offset(&self, now: OffsetDateTime) -> Option<Duration> {
        debug_assert!(self.is_valid());
        let seconds = match *self {
            Self::Exact => 0,
            Self::Randomized { window } => {
                let n = window.whole_seconds() as u64;
                // `n <= 604800`, so the bias of the remainder is below 2^-44.
                (SysRng.try_next_u64().ok()? % (n + 1)) as i64
            }
            Self::Rounded { unit } => now.unix_timestamp().rem_euclid(unit.whole_seconds()),
        };
        Some(Duration::seconds(seconds))
    }
}

impl Default for IssuanceTime {
    /// `Randomized { window: 1 day }`.
    fn default() -> Self {
        Self::Randomized {
            window: Duration::days(1),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_is_zero() {
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        assert_eq!(IssuanceTime::Exact.offset(now), Some(Duration::ZERO));
    }

    #[test]
    fn rounded_to_a_day() {
        // 2023-11-14T22:13:20Z
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let rounded = IssuanceTime::Rounded {
            unit: Duration::days(1),
        };
        assert_eq!(rounded.offset(now), Some(Duration::seconds(80_000)));
    }

    #[test]
    fn randomized_stays_in_the_window_and_reaches_both_ends() {
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).unwrap();
        let time = IssuanceTime::Randomized {
            window: Duration::seconds(10),
        };
        let drawn: Vec<i64> = (0..1000)
            .map(|_| time.offset(now).unwrap().whole_seconds())
            .collect();
        assert!(drawn.iter().all(|d| (0..=10).contains(d)));
        assert!(drawn.contains(&0));
        assert!(drawn.contains(&10));
    }

    #[test]
    fn default_is_a_day_window() {
        assert_eq!(
            IssuanceTime::default(),
            IssuanceTime::Randomized {
                window: Duration::days(1)
            }
        );
    }
}
