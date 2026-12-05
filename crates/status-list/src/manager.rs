//! The Status Issuer: allocation, updates and lookups.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rand::RngExt as _;
use time::OffsetDateTime;
use url::Url;

use crate::encoding::{Bits, MAX_LEN, StatusList};
use crate::error::{ConfigError, StatusListError};
use crate::signer::StatusListSigner;
use crate::status::Status;
use crate::store::{
    Allocation, Entry, EntryContext, EntryQuery, ListId, ListInfo, NewList, SetOutcome,
    StatusListStore,
};
use crate::token::{TokenClaims, TokenError, TokenFormat, build_cwt, build_jwt};

/// The most entries [`StatusListManager::find`] returns.
const FIND_LIMIT: u32 = 1000;
/// The most attempts to find a free index.
const ALLOCATE_ATTEMPTS: usize = 32;

/// A source of the current time.
pub trait Clock: Send + Sync + 'static {
    /// The current time.
    fn now(&self) -> OffsetDateTime;
}

/// The system clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
}

/// The settings of a [`StatusListManager`]. Checked by
/// [`StatusListManagerBuilder::build`].
#[derive(Debug, Clone)]
#[must_use]
pub struct StatusListConfig {
    base_url: Url,
    bits: Bits,
    list_size: u32,
    open_lists: u32,
    close_threshold_percent: u8,
    ttl: Duration,
    validity: Duration,
}

impl StatusListConfig {
    /// The defaults for everything but the base URL: 1 bit, 2^20 statuses, 4 open lists,
    /// a 50% close threshold, a 5 minute ttl and 24 hours of validity.
    pub fn new(base_url: Url) -> StatusListConfig {
        StatusListConfig {
            base_url,
            bits: Bits::One,
            list_size: 1 << 20,
            open_lists: 4,
            close_threshold_percent: 50,
            ttl: Duration::from_secs(5 * 60),
            validity: Duration::from_secs(24 * 60 * 60),
        }
    }

    /// Bits per status of new lists.
    pub fn bits(mut self, bits: Bits) -> StatusListConfig {
        self.bits = bits;
        self
    }

    /// The number of statuses of new lists.
    pub fn list_size(mut self, size: u32) -> StatusListConfig {
        self.list_size = size;
        self
    }

    /// The number of lists to keep open.
    pub fn open_lists(mut self, n: u32) -> StatusListConfig {
        self.open_lists = n;
        self
    }

    /// A list used beyond this percentage is closed.
    pub fn close_threshold_percent(mut self, percent: u8) -> StatusListConfig {
        self.close_threshold_percent = percent;
        self
    }

    /// The `ttl` of tokens, and how long they are cached.
    pub fn ttl(mut self, ttl: Duration) -> StatusListConfig {
        self.ttl = ttl;
        self
    }

    /// The `exp - iat` of tokens.
    pub fn validity(mut self, validity: Duration) -> StatusListConfig {
        self.validity = validity;
        self
    }

    fn validate(&self) -> Result<(), ConfigError> {
        let url = &self.base_url;
        let scheme_ok = match url.scheme() {
            "https" => true,
            "http" => matches!(url.host_str(), Some("localhost" | "127.0.0.1")),
            _ => false,
        };
        if !scheme_ok || url.query().is_some() || url.fragment().is_some() {
            return Err(ConfigError::BaseUrl);
        }
        let size_ok = (8..=MAX_LEN).contains(&self.list_size)
            && u64::from(self.list_size) * u64::from(self.bits.get()) % 8 == 0;
        if !size_ok {
            return Err(ConfigError::ListSize);
        }
        if !(1..=64).contains(&self.open_lists) {
            return Err(ConfigError::OpenLists);
        }
        if !(1..=90).contains(&self.close_threshold_percent) {
            return Err(ConfigError::CloseThreshold);
        }
        if self.ttl < Duration::from_secs(1) {
            return Err(ConfigError::Ttl);
        }
        if self.validity <= self.ttl {
            return Err(ConfigError::Validity);
        }
        Ok(())
    }
}

/// Where a Referenced Token finds its status (draft-21 §6.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusReference {
    /// The list.
    pub list_id: ListId,
    /// The index in the list.
    pub idx: u32,
    /// The URI of the list.
    pub uri: String,
}

impl StatusReference {
    /// `{"status_list": {"idx": <idx>, "uri": <uri>}}`
    #[must_use]
    pub fn to_json(&self) -> serde_json::Map<String, serde_json::Value> {
        let mut map = serde_json::Map::new();
        map.insert(
            "status_list".to_owned(),
            serde_json::json!({ "idx": self.idx, "uri": self.uri }),
        );
        map
    }

    /// `{"status_list": {"idx": <idx>, "uri": <uri>}}` as CBOR, for the `status` claim of
    /// an mdoc MSO (draft-21 §6.3).
    #[must_use]
    pub fn to_cbor(&self) -> komainu_cose::cbor::Value {
        use komainu_cose::cbor::Value;
        Value::Map(vec![(
            Value::from("status_list"),
            Value::Map(vec![
                (Value::from("idx"), Value::from(self.idx)),
                (Value::from("uri"), Value::from(self.uri.as_str())),
            ]),
        )])
    }
}

/// A signed Status List Token.
#[derive(Debug, Clone)]
pub struct SignedToken {
    /// The format.
    pub format: TokenFormat,
    /// A JWT is the UTF-8 compact JWS, a CWT the tagged COSE_Sign1.
    pub body: bytes::Bytes,
    /// The `iat`.
    pub issued_at: OffsetDateTime,
    /// `issued_at + ttl`.
    pub cache_until: OffsetDateTime,
}

/// Allocates indexes, updates statuses and finds entries. Cheap to clone (an `Arc` inside).
#[derive(Clone)]
pub struct StatusListManager {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for StatusListManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StatusListManager")
            .field("config", &self.inner.config)
            .finish_non_exhaustive()
    }
}

struct Inner {
    config: StatusListConfig,
    /// The base URL without a trailing `/`.
    base: String,
    store: Arc<dyn StatusListStore>,
    signer: Arc<dyn StatusListSigner>,
    clock: Arc<dyn Clock>,
    /// Signed tokens until their `cache_until`. Concurrent builds of the same token are not deduplicated.
    cache: Mutex<TokenCache>,
}

#[derive(Default)]
struct TokenCache {
    /// Bumped by every status update, so a token built from an older snapshot is not cached.
    generation: u64,
    tokens: HashMap<(ListId, TokenFormat), SignedToken>,
}

impl StatusListManager {
    /// Starts a manager.
    pub fn builder(
        config: StatusListConfig,
        store: Arc<dyn StatusListStore>,
        signer: Arc<dyn StatusListSigner>,
    ) -> StatusListManagerBuilder {
        StatusListManagerBuilder {
            config,
            store,
            signer,
            clock: Arc::new(SystemClock),
        }
    }

    /// The URI of a list: `{base}/status-lists/{id}`.
    #[must_use]
    pub fn uri(&self, id: &ListId) -> String {
        format!("{}/status-lists/{}", self.inner.base, id.as_str())
    }

    /// The URI of the Aggregation endpoint: `{base}/status-lists`.
    #[must_use]
    pub fn aggregation_uri(&self) -> String {
        format!("{}/status-lists", self.inner.base)
    }

    /// Allocates a random free index in one of the open lists, creating and closing lists as needed.
    ///
    /// # Errors
    ///
    /// [`StatusListError::AllocationFailed`] if 32 attempts found no free index,
    /// [`StatusListError::Store`] if the store failed.
    pub async fn allocate(
        &self,
        context: EntryContext,
    ) -> Result<StatusReference, StatusListError> {
        let inner = &self.inner;
        let mut candidates = self.open_lists().await?;
        for _ in 0..ALLOCATE_ATTEMPTS {
            if candidates.is_empty() {
                candidates = self.open_lists().await?;
                continue;
            }
            let (pos, idx) = {
                let mut rng = rand::rng();
                let pos = rng.random_range(0..candidates.len());
                (pos, rng.random_range(0..candidates[pos].size))
            };
            let list = &candidates[pos];
            match inner.store.try_allocate(&list.id, idx, &context).await? {
                Allocation::Allocated { used } => {
                    let threshold = u64::from(inner.config.close_threshold_percent);
                    if u64::from(used) * 100 > u64::from(list.size) * threshold {
                        inner.store.close_list(&list.id).await?;
                    }
                    return Ok(StatusReference {
                        list_id: list.id.clone(),
                        idx,
                        uri: self.uri(&list.id),
                    });
                }
                Allocation::Taken => {}
                Allocation::Closed => {
                    candidates.swap_remove(pos);
                }
            }
        }
        Err(StatusListError::AllocationFailed)
    }

    /// The open lists, after creating enough of them.
    async fn open_lists(&self) -> Result<Vec<ListInfo>, StatusListError> {
        let inner = &self.inner;
        let mut open: Vec<ListInfo> = inner
            .store
            .lists()
            .await?
            .into_iter()
            .filter(|l| l.open && l.size > 0)
            .collect();
        let now = inner.clock.now();
        while open.len() < inner.config.open_lists as usize {
            let new = NewList {
                id: ListId::random(),
                bits: inner.config.bits,
                size: inner.config.list_size,
                created_at: now,
            };
            inner.store.create_list(&new).await?;
            open.push(ListInfo {
                id: new.id,
                bits: new.bits,
                size: new.size,
                open: true,
                used: 0,
                created_at: now,
            });
        }
        Ok(open)
    }

    /// Sets the status of an entry.
    ///
    /// # Errors
    ///
    /// [`StatusListError::UnknownList`], [`StatusListError::IndexOutOfRange`],
    /// [`StatusListError::StatusTooLarge`], [`StatusListError::NotAllocated`],
    /// [`StatusListError::Final`] (the entry is INVALID) or [`StatusListError::Store`].
    pub async fn set_status(
        &self,
        id: &ListId,
        idx: u32,
        status: Status,
    ) -> Result<(), StatusListError> {
        let store = &self.inner.store;
        let list = store
            .lists()
            .await?
            .into_iter()
            .find(|l| &l.id == id)
            .ok_or(StatusListError::UnknownList)?;
        if idx >= list.size {
            return Err(StatusListError::IndexOutOfRange);
        }
        if status.value() > list.bits.max_status() {
            return Err(StatusListError::StatusTooLarge);
        }
        match store.set_status(id, idx, status).await? {
            SetOutcome::Updated => {
                let mut cache = self.inner.cache.lock().unwrap_or_else(|e| e.into_inner());
                cache.generation += 1;
                cache.tokens.retain(|(list, _), _| list != id);
                Ok(())
            }
            SetOutcome::Final => Err(StatusListError::Final),
            SetOutcome::NotAllocated => Err(StatusListError::NotAllocated),
        }
    }

    /// The entry at `idx`, if allocated.
    ///
    /// # Errors
    ///
    /// [`StatusListError::Store`] if the store failed.
    pub async fn entry(&self, id: &ListId, idx: u32) -> Result<Option<Entry>, StatusListError> {
        Ok(self.inner.store.entry(id, idx).await?)
    }

    /// Entries matching the query, at most 1000. An empty query matches nothing.
    ///
    /// # Errors
    ///
    /// [`StatusListError::Store`] if the store failed.
    pub async fn find(&self, query: &EntryQuery) -> Result<Vec<Entry>, StatusListError> {
        if query.is_empty() {
            return Ok(Vec::new());
        }
        Ok(self.inner.store.find(query, FIND_LIMIT).await?)
    }

    /// The path of the base URL without a trailing `/`: empty for the root.
    #[cfg(feature = "axum")]
    pub(crate) fn base_path(&self) -> String {
        self.inner
            .config
            .base_url
            .path()
            .trim_end_matches('/')
            .to_owned()
    }

    /// The current time of the manager's clock.
    #[cfg(feature = "axum")]
    pub(crate) fn now(&self) -> OffsetDateTime {
        self.inner.clock.now()
    }

    /// The signed Status List Token of a list, from the cache until its `cache_until`.
    /// `None` for an unknown list.
    ///
    /// # Errors
    ///
    /// [`StatusListError::Store`], [`StatusListError::Token`] or [`StatusListError::Encoding`]
    /// (the stored data is inconsistent).
    pub async fn token(
        &self,
        id: &ListId,
        format: TokenFormat,
    ) -> Result<Option<SignedToken>, StatusListError> {
        let inner = &self.inner;
        let now = inner.clock.now();
        let generation = {
            let cache = inner.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(hit) = cache.tokens.get(&(id.clone(), format))
                && now < hit.cache_until
            {
                return Ok(Some(hit.clone()));
            }
            cache.generation
        };
        let Some(snapshot) = inner.store.snapshot(id).await? else {
            return Ok(None);
        };
        let mut list = StatusList::new(snapshot.bits, snapshot.size)?;
        for (idx, status) in snapshot.statuses {
            list.set(idx, status)?;
        }
        let issued_at = now.replace_nanosecond(0).unwrap_or(now);
        let secs = |d: Duration| {
            time::Duration::try_from(Duration::from_secs(d.as_secs()))
                .ok()
                .and_then(|d| issued_at.checked_add(d))
                .ok_or(TokenError::Encoding("time"))
        };
        let cache_until = secs(inner.config.ttl)?;
        let uri = self.uri(id);
        let aggregation_uri = self.aggregation_uri();
        let claims = TokenClaims {
            uri: &uri,
            issued_at,
            expires_at: secs(inner.config.validity)?,
            ttl: inner.config.ttl,
            list: &list,
            aggregation_uri: Some(&aggregation_uri),
        };
        let body = match format {
            TokenFormat::Jwt => bytes::Bytes::from(build_jwt(&claims, &*inner.signer).await?),
            TokenFormat::Cwt => bytes::Bytes::from(build_cwt(&claims, &*inner.signer).await?),
        };
        let token = SignedToken {
            format,
            body,
            issued_at,
            cache_until,
        };
        {
            let mut cache = inner.cache.lock().unwrap_or_else(|e| e.into_inner());
            if cache.generation == generation {
                cache.tokens.insert((id.clone(), format), token.clone());
            }
        }
        Ok(Some(token))
    }

    /// The URIs of all lists, closed ones included, oldest first.
    ///
    /// # Errors
    ///
    /// [`StatusListError::Store`] if the store failed.
    pub async fn list_uris(&self) -> Result<Vec<String>, StatusListError> {
        Ok(self
            .inner
            .store
            .lists()
            .await?
            .iter()
            .map(|l| self.uri(&l.id))
            .collect())
    }
}

/// Builds a [`StatusListManager`].
#[must_use]
pub struct StatusListManagerBuilder {
    config: StatusListConfig,
    store: Arc<dyn StatusListStore>,
    signer: Arc<dyn StatusListSigner>,
    clock: Arc<dyn Clock>,
}

impl StatusListManagerBuilder {
    /// Uses this clock instead of [`SystemClock`].
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> StatusListManagerBuilder {
        self.clock = clock;
        self
    }

    /// Checks the config and builds the manager.
    ///
    /// # Errors
    ///
    /// A [`ConfigError`] naming the invalid setting.
    pub fn build(self) -> Result<StatusListManager, ConfigError> {
        self.config.validate()?;
        let base = self
            .config
            .base_url
            .as_str()
            .trim_end_matches('/')
            .to_owned();
        Ok(StatusListManager {
            inner: Arc::new(Inner {
                config: self.config,
                base,
                store: self.store,
                signer: self.signer,
                clock: self.clock,
                cache: Mutex::default(),
            }),
        })
    }
}
