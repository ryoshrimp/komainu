//! The time source of the Credential Endpoint.

use time::OffsetDateTime;

/// The time source of the Credential Endpoint (proof `iat`, transaction and notification
/// lifetimes). Implement it to control time in tests.
pub trait Clock: Send + Sync + 'static {
    /// The current time in UTC.
    fn now(&self) -> OffsetDateTime;
}

/// `OffsetDateTime::now_utc()`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
}
