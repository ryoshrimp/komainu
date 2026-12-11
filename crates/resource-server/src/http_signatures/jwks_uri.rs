//! A `ClientKeyResolver` that fetches each client's JWK Set from its `jwks_uri`.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use komainu_jose::JwkSet;
use time::OffsetDateTime;
use url::Url;

use super::error::ConfigError;
use super::keys::{ClientKeyResolver, KeyLookup};
use crate::challenge::is_https_or_loopback_http;
use crate::remote::{self, FetchError};
use crate::{BoxFuture, Clock, SystemClock};

type JwksUriFn = Box<dyn Fn(&str) -> Option<Url> + Send + Sync>;
type KeysResult = Result<Option<Arc<JwkSet>>, Box<dyn std::error::Error + Send + Sync>>;

/// Fetching a JWK Set failed. The text has the URL and the cause.
#[derive(Debug, thiserror::Error)]
#[error("jwks_uri {url}: {cause}")]
struct FetchKeysError {
    url: String,
    cause: String,
}

impl FetchKeysError {
    fn new(url: &Url, cause: impl Into<String>) -> Self {
        Self {
            url: url.to_string(),
            cause: cause.into(),
        }
    }
}

struct Entry {
    url: String,
    /// The keys and when they were fetched.
    keys: Option<(Arc<JwkSet>, OffsetDateTime)>,
    last_attempt: OffsetDateTime,
}

struct Config {
    cache_ttl: time::Duration,
    min_refetch_interval: time::Duration,
    max_body_bytes: usize,
    max_clients: usize,
}

/// Fetches each client's JWK Set from its `jwks_uri` and caches it.
///
/// A set is used for `cache_ttl`. Fetches for one client are at least `min_refetch_interval`
/// apart, whether they succeeded or not; in between, `keys` answers from the cache, or with an
/// empty set when nothing valid is cached. Keys older than `cache_ttl` are never used, even
/// when fetching again fails.
pub struct JwksUriClientKeys {
    jwks_uri: JwksUriFn,
    client: reqwest::Client,
    config: Config,
    clock: Arc<dyn Clock>,
    cache: Mutex<HashMap<String, Entry>>,
}

impl fmt::Debug for JwksUriClientKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwksUriClientKeys")
            .field("cache_ttl", &self.config.cache_ttl)
            .field("min_refetch_interval", &self.config.min_refetch_interval)
            .field("max_body_bytes", &self.config.max_body_bytes)
            .field("max_clients", &self.config.max_clients)
            .finish_non_exhaustive()
    }
}

impl JwksUriClientKeys {
    /// `jwks_uri` maps a client_id to the URL of its JWK Set, or `None` for an unknown client
    /// (then `keys` gives `Ok(None)` without fetching).
    pub fn builder(
        jwks_uri: impl Fn(&str) -> Option<Url> + Send + Sync + 'static,
    ) -> JwksUriClientKeysBuilder {
        JwksUriClientKeysBuilder {
            jwks_uri: Box::new(jwks_uri),
            cache_ttl: Duration::from_secs(3600),
            min_refetch_interval: Duration::from_secs(60),
            http_timeout: Duration::from_secs(5),
            max_body_bytes: 65536,
            max_clients: 10_000,
            clock: Arc::new(SystemClock),
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Entry>> {
        self.cache.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn valid(&self, entry: &Entry, now: OffsetDateTime) -> Option<Arc<JwkSet>> {
        let (keys, at) = entry.keys.as_ref()?;
        (now - *at < self.config.cache_ttl).then(|| Arc::clone(keys))
    }

    /// What to answer from the cache, or `None` when a fetch is due.
    fn cached_answer(
        &self,
        client_id: &str,
        url: &Url,
        lookup: KeyLookup,
        now: OffsetDateTime,
    ) -> Option<Arc<JwkSet>> {
        let mut cache = self.lock();
        if cache
            .get(client_id)
            .is_some_and(|entry| entry.url != url.as_str())
        {
            cache.remove(client_id);
        }
        let entry = cache.get(client_id)?;
        let valid = self.valid(entry, now);
        if lookup == KeyLookup::Cached && valid.is_some() {
            return valid;
        }
        (now - entry.last_attempt < self.config.min_refetch_interval)
            .then(|| valid.unwrap_or_default())
    }

    async fn fetch(&self, url: &Url) -> Result<JwkSet, FetchKeysError> {
        let request = self
            .client
            .get(url.as_str())
            .header("accept", "application/json");
        let body = remote::read_body(request, self.config.max_body_bytes)
            .await
            .map_err(|e| {
                FetchKeysError::new(
                    url,
                    match e {
                        FetchError::Timeout => "timed out".to_owned(),
                        FetchError::Transport { message } => message,
                        FetchError::Status { status } => format!("status {status}"),
                        FetchError::TooLarge { limit } => {
                            format!("the body is larger than {limit} bytes")
                        }
                    },
                )
            })?;
        let text = std::str::from_utf8(&body)
            .map_err(|_| FetchKeysError::new(url, "the body is not UTF-8"))?;
        JwkSet::from_json(text)
            .map_err(|e| FetchKeysError::new(url, format!("invalid JWK Set: {e}")))
    }

    fn store(
        &self,
        client_id: &str,
        url: &Url,
        started: OffsetDateTime,
        keys: Option<Arc<JwkSet>>,
    ) {
        let mut cache = self.lock();
        let previous = cache.remove(client_id);
        let kept = previous
            .filter(|entry| entry.url == url.as_str())
            .and_then(|entry| entry.keys);
        if cache.len() >= self.config.max_clients {
            self.evict(&mut cache, started);
        }
        cache.insert(
            client_id.to_owned(),
            Entry {
                url: url.to_string(),
                keys: keys.map(|keys| (keys, started)).or(kept),
                last_attempt: started,
            },
        );
    }

    /// Makes room for one entry: drops the expired ones, then the oldest-fetched one.
    fn evict(&self, cache: &mut HashMap<String, Entry>, now: OffsetDateTime) {
        let interval = self.config.min_refetch_interval;
        cache.retain(|_, entry| {
            self.valid(entry, now).is_some() || now - entry.last_attempt < interval
        });
        if cache.len() >= self.config.max_clients
            && let Some(oldest) = cache
                .iter()
                .min_by_key(|(_, e)| e.keys.as_ref().map_or(e.last_attempt, |(_, at)| *at))
                .map(|(id, _)| id.clone())
        {
            cache.remove(&oldest);
        }
    }
}

impl ClientKeyResolver for JwksUriClientKeys {
    fn keys<'a>(&'a self, client_id: &'a str, lookup: KeyLookup) -> BoxFuture<'a, KeysResult> {
        Box::pin(async move {
            let Some(url) = (self.jwks_uri)(client_id) else {
                return Ok(None);
            };
            if !is_https_or_loopback_http(&url) {
                return Err(FetchKeysError::new(&url, "jwks_uri must be https").into());
            }
            let now = self.clock.now();
            if let Some(keys) = self.cached_answer(client_id, &url, lookup, now) {
                return Ok(Some(keys));
            }
            match self.fetch(&url).await {
                Ok(set) => {
                    let set = Arc::new(set);
                    self.store(client_id, &url, now, Some(Arc::clone(&set)));
                    Ok(Some(set))
                }
                Err(error) => {
                    self.store(client_id, &url, now, None);
                    Err(error.into())
                }
            }
        })
    }
}

/// Builds a [`JwksUriClientKeys`].
#[must_use]
pub struct JwksUriClientKeysBuilder {
    jwks_uri: JwksUriFn,
    cache_ttl: Duration,
    min_refetch_interval: Duration,
    http_timeout: Duration,
    max_body_bytes: usize,
    max_clients: usize,
    clock: Arc<dyn Clock>,
}

impl JwksUriClientKeysBuilder {
    /// How long a fetched set is used. Default 3600 s.
    pub fn cache_ttl(mut self, ttl: Duration) -> Self {
        self.cache_ttl = ttl;
        self
    }

    /// Shortest time between two fetches for the same client. Default 60 s.
    pub fn min_refetch_interval(mut self, interval: Duration) -> Self {
        self.min_refetch_interval = interval;
        self
    }

    /// Limit of one HTTP exchange. Default 5 s.
    pub fn http_timeout(mut self, timeout: Duration) -> Self {
        self.http_timeout = timeout;
        self
    }

    /// Largest JWK Set body, in bytes. Default 65536.
    pub fn max_body_bytes(mut self, bytes: usize) -> Self {
        self.max_body_bytes = bytes;
        self
    }

    /// Most clients kept in the cache. Default 10 000.
    pub fn max_clients(mut self, clients: usize) -> Self {
        self.max_clients = clients;
        self
    }

    /// Default `SystemClock`.
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// # Errors
    /// `ConfigError::OutOfRange` with the name of the setting: `"cache ttl"` (under 1 s),
    /// `"min refetch interval"` (under 1 s or over `cache_ttl`), `"http timeout"` (0),
    /// `"max body bytes"` (0), `"max clients"` (0), `"http client"` (building the reqwest
    /// client failed).
    pub fn build(self) -> Result<JwksUriClientKeys, ConfigError> {
        let second = Duration::from_secs(1);
        let convert = |d: Duration, name: &'static str| {
            time::Duration::try_from(d).map_err(|_| ConfigError::OutOfRange(name))
        };
        if self.cache_ttl < second {
            return Err(ConfigError::OutOfRange("cache ttl"));
        }
        if self.min_refetch_interval < second || self.min_refetch_interval > self.cache_ttl {
            return Err(ConfigError::OutOfRange("min refetch interval"));
        }
        if self.max_body_bytes == 0 {
            return Err(ConfigError::OutOfRange("max body bytes"));
        }
        if self.http_timeout.is_zero() {
            return Err(ConfigError::OutOfRange("http timeout"));
        }
        if self.max_clients == 0 {
            return Err(ConfigError::OutOfRange("max clients"));
        }
        let config = Config {
            cache_ttl: convert(self.cache_ttl, "cache ttl")?,
            min_refetch_interval: convert(self.min_refetch_interval, "min refetch interval")?,
            max_body_bytes: self.max_body_bytes,
            max_clients: self.max_clients,
        };
        let client = remote::client(self.http_timeout)
            .map_err(|_| ConfigError::OutOfRange("http client"))?;
        Ok(JwksUriClientKeys {
            jwks_uri: self.jwks_uri,
            client,
            config,
            clock: self.clock,
            cache: Mutex::new(HashMap::new()),
        })
    }
}
