//! The storage abstraction of the Status Issuer.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngExt as _;
use time::OffsetDateTime;

use crate::encoding::Bits;
use crate::signer::BoxFuture;
use crate::status::Status;

/// A list id: 16 random bytes in base64url without padding (22 characters).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ListId(String);

impl ListId {
    /// A new random id from the OS-seeded CSPRNG.
    #[must_use]
    pub fn random() -> ListId {
        let mut bytes = [0u8; 16];
        rand::rng().fill(&mut bytes);
        ListId(URL_SAFE_NO_PAD.encode(bytes))
    }

    /// Accepts only 22 characters of base64url.
    #[must_use]
    pub fn parse(s: &str) -> Option<ListId> {
        let ok = s.len() == 22
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        ok.then(|| ListId(s.to_owned()))
    }

    /// The id as a string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ListId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A list to create.
#[derive(Debug, Clone)]
pub struct NewList {
    /// The id.
    pub id: ListId,
    /// Bits per status.
    pub bits: Bits,
    /// The number of statuses.
    pub size: u32,
    /// When the list was created.
    pub created_at: OffsetDateTime,
}

/// A stored list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListInfo {
    /// The id.
    pub id: ListId,
    /// Bits per status.
    pub bits: Bits,
    /// The number of statuses.
    pub size: u32,
    /// Whether new indexes may be allocated.
    pub open: bool,
    /// The number of entries.
    pub used: u32,
    /// When the list was created.
    pub created_at: OffsetDateTime,
}

/// The context an entry was issued in. `Debug` hides the subject and the identifier.
#[derive(Clone, PartialEq, Eq)]
pub struct EntryContext {
    /// The subject of the credential.
    pub subject: Option<String>,
    /// The client the credential was issued to.
    pub client_id: String,
    /// The credential configuration.
    pub credential_configuration_id: String,
    /// The credential identifier.
    pub credential_identifier: Option<String>,
    /// The time of the issuance request. The times in the credential itself can be earlier
    /// (`IssuanceTime` of `komainu-vci`).
    pub issued_at: OffsetDateTime,
}

impl fmt::Debug for EntryContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntryContext")
            .field("client_id", &self.client_id)
            .field(
                "credential_configuration_id",
                &self.credential_configuration_id,
            )
            .field("issued_at", &self.issued_at)
            .finish_non_exhaustive()
    }
}

/// An allocated index. `Debug` hides the context.
#[derive(Clone, PartialEq, Eq)]
pub struct Entry {
    /// The list.
    pub list_id: ListId,
    /// The index in the list.
    pub idx: u32,
    /// The current status.
    pub status: Status,
    /// The context it was issued in.
    pub context: EntryContext,
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry")
            .field("list_id", &self.list_id)
            .field("idx", &self.idx)
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// Matches entries whose every given field is equal. All `None` matches nothing.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct EntryQuery {
    /// The subject.
    pub subject: Option<String>,
    /// The client.
    pub client_id: Option<String>,
    /// The credential configuration.
    pub credential_configuration_id: Option<String>,
    /// The credential identifier.
    pub credential_identifier: Option<String>,
}

impl EntryQuery {
    /// An empty query, which matches nothing.
    #[must_use]
    pub fn new() -> EntryQuery {
        EntryQuery::default()
    }

    /// Requires this subject.
    #[must_use]
    pub fn subject(mut self, v: impl Into<String>) -> EntryQuery {
        self.subject = Some(v.into());
        self
    }

    /// Requires this client.
    #[must_use]
    pub fn client_id(mut self, v: impl Into<String>) -> EntryQuery {
        self.client_id = Some(v.into());
        self
    }

    /// Requires this credential configuration.
    #[must_use]
    pub fn credential_configuration_id(mut self, v: impl Into<String>) -> EntryQuery {
        self.credential_configuration_id = Some(v.into());
        self
    }

    /// Requires this credential identifier.
    #[must_use]
    pub fn credential_identifier(mut self, v: impl Into<String>) -> EntryQuery {
        self.credential_identifier = Some(v.into());
        self
    }

    /// Whether no field is set. An empty query matches nothing: a store returns no entries for it.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.subject.is_none()
            && self.client_id.is_none()
            && self.credential_configuration_id.is_none()
            && self.credential_identifier.is_none()
    }

    pub(crate) fn matches(&self, entry: &Entry) -> bool {
        let c = &entry.context;
        !self.is_empty()
            && self
                .subject
                .as_ref()
                .is_none_or(|v| c.subject.as_ref() == Some(v))
            && self.client_id.as_ref().is_none_or(|v| &c.client_id == v)
            && self
                .credential_configuration_id
                .as_ref()
                .is_none_or(|v| &c.credential_configuration_id == v)
            && self
                .credential_identifier
                .as_ref()
                .is_none_or(|v| c.credential_identifier.as_ref() == Some(v))
    }
}

/// The result of [`StatusListStore::try_allocate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Allocation {
    /// Recorded. `used` is the new count of entries of the list.
    Allocated {
        /// The new count of entries.
        used: u32,
    },
    /// The index already has an entry.
    Taken,
    /// The list is closed or unknown.
    Closed,
}

/// The result of [`StatusListStore::set_status`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SetOutcome {
    /// The status was set.
    Updated,
    /// There is no entry.
    NotAllocated,
    /// The entry is INVALID and was left unchanged.
    Final,
}

/// The non-VALID statuses of a list.
#[derive(Debug, Clone)]
pub struct Snapshot {
    /// Bits per status.
    pub bits: Bits,
    /// The number of statuses.
    pub size: u32,
    /// `(idx, status)` of every non-VALID entry.
    pub statuses: Vec<(u32, Status)>,
}

/// Where lists and entries are kept.
pub trait StatusListStore: Send + Sync + 'static {
    /// Fails with `StoreError` if the id exists. `list.size` must be greater than 0.
    fn create_list<'a>(&'a self, list: &'a NewList) -> BoxFuture<'a, Result<(), StoreError>>;

    /// Every list, oldest first.
    fn lists(&self) -> BoxFuture<'_, Result<Vec<ListInfo>, StoreError>>;

    /// Idempotent. An unknown id is not an error.
    fn close_list<'a>(&'a self, id: &'a ListId) -> BoxFuture<'a, Result<(), StoreError>>;

    /// Atomically: if the list is open and `idx` is free, records `context` with VALID and
    /// returns the new count of entries of the list. `Taken` if `idx` has an entry, `Closed`
    /// if the list is closed or unknown. `idx < size` is the caller's duty.
    fn try_allocate<'a>(
        &'a self,
        id: &'a ListId,
        idx: u32,
        context: &'a EntryContext,
    ) -> BoxFuture<'a, Result<Allocation, StoreError>>;

    /// Atomically: `NotAllocated` if there is no entry, `Final` if its status is INVALID
    /// (unchanged), else sets it.
    fn set_status<'a>(
        &'a self,
        id: &'a ListId,
        idx: u32,
        status: Status,
    ) -> BoxFuture<'a, Result<SetOutcome, StoreError>>;

    /// The entry at `idx`, if allocated.
    fn entry<'a>(
        &'a self,
        id: &'a ListId,
        idx: u32,
    ) -> BoxFuture<'a, Result<Option<Entry>, StoreError>>;

    /// Ordered by `issued_at`, then list id and idx. At most `limit` entries.
    fn find<'a>(
        &'a self,
        query: &'a EntryQuery,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<Entry>, StoreError>>;

    /// `None` for an unknown list.
    fn snapshot<'a>(
        &'a self,
        id: &'a ListId,
    ) -> BoxFuture<'a, Result<Option<Snapshot>, StoreError>>;
}

/// A store failure.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct StoreError(Box<dyn std::error::Error + Send + Sync>);

impl StoreError {
    /// Wraps the cause.
    pub fn new(source: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> StoreError {
        StoreError(source.into())
    }
}
