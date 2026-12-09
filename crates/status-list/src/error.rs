//! Errors of the manager and its configuration.

use crate::encoding::EncodingError;
use crate::store::StoreError;
use crate::token::TokenError;

/// An invalid [`StatusListConfig`](crate::StatusListConfig), found by
/// [`StatusListManagerBuilder::build`](crate::StatusListManagerBuilder::build).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// The base URL is not `https` (`http` is allowed for `localhost` and `127.0.0.1`), or it has a query or a fragment.
    #[error("invalid status list base URL")]
    BaseUrl,
    /// The list size is not in `8..=MAX_LEN`, or `size * bits` is not a multiple of 8.
    #[error("invalid status list size")]
    ListSize,
    /// The number of open lists is not in `1..=64`.
    #[error("invalid number of open status lists")]
    OpenLists,
    /// The close threshold is not in `1..=90`.
    #[error("invalid status list close threshold")]
    CloseThreshold,
    /// The ttl is shorter than one second.
    #[error("invalid status list ttl")]
    Ttl,
    /// The validity is not longer than the ttl.
    #[error("status list validity must be longer than ttl")]
    Validity,
}

/// A failure of the [`StatusListManager`](crate::StatusListManager).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StatusListError {
    /// There is no entry at this index to update.
    #[error("no status list entry at this index")]
    NotAllocated,
    /// The entry is INVALID, which cannot change.
    #[error("an INVALID status cannot change")]
    Final,
    /// The status does not fit in the bits of the list.
    #[error("status does not fit in the bits of the list")]
    StatusTooLarge,
    /// The index is not less than the size of the list.
    #[error("status list index out of range")]
    IndexOutOfRange,
    /// There is no such list.
    #[error("unknown status list")]
    UnknownList,
    /// No free index was found in 32 attempts.
    #[error("no free status list index found")]
    AllocationFailed,
    /// The store failed.
    #[error("status list store failed: {0}")]
    Store(#[from] StoreError),
    /// Building a token failed.
    #[error("status list token failed: {0}")]
    Token(#[from] TokenError),
    /// The stored data is corrupt, so the list could not be built.
    #[error("stored status list is inconsistent: {0}")]
    Encoding(#[from] EncodingError),
}
