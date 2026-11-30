//! The source of the verification keys: static keys, or a cache of fetched ones.

use std::sync::{Arc, Mutex, MutexGuard};

use komainu_bearer::Clock;
use komainu_jose::{Algorithm, JwkSet};
use time::{Duration, OffsetDateTime};

use crate::error::KeyFetchError;
use crate::fetch;

pub(crate) enum KeysOutcome {
    Keys(Arc<JwkSet>),
    /// A fetch is running, or a needed fetch would start less than `min_refetch_interval`
    /// after the last one, so nothing was fetched.
    RefetchTooSoon,
}

pub(crate) enum KeyStore {
    Static(Arc<JwkSet>),
    Remote(Box<Remote>),
}

/// Where the `jwks_uri` comes from.
pub(crate) enum Target {
    Fixed(String),
    Discover {
        metadata_url: String,
        issuer: String,
    },
}

pub(crate) struct Remote {
    pub(crate) client: reqwest::Client,
    pub(crate) target: Target,
    pub(crate) algorithms: Vec<Algorithm>,
    pub(crate) cache_ttl: Duration,
    pub(crate) min_refetch_interval: Duration,
    pub(crate) max_body_bytes: usize,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) state: Mutex<State>,
}

#[derive(Default)]
pub(crate) struct State {
    /// The URL that `keys`, `last_attempt` and `fetching` belong to.
    jwks_url: Option<String>,
    keys: Option<(Arc<JwkSet>, OffsetDateTime)>,
    /// When the last finished JWKS fetch (successful or not) started.
    last_attempt: Option<OffsetDateTime>,
    fetching: usize,
    generation: u64,
    metadata: Option<(String, OffsetDateTime)>,
    metadata_last_attempt: Option<OffsetDateTime>,
}

impl State {
    fn reset_jwks(&mut self, url: &str) {
        if self.jwks_url.as_deref() == Some(url) {
            return;
        }
        if self.jwks_url.is_some() {
            self.keys = None;
            self.last_attempt = None;
            self.fetching = 0;
            self.generation += 1;
        }
        self.jwks_url = Some(url.to_owned());
    }
}

/// Records the end of a JWKS fetch when dropped, even if the future is dropped midway.
struct Fetching<'a> {
    remote: &'a Remote,
    started: OffsetDateTime,
    generation: u64,
    keys: Option<Arc<JwkSet>>,
}

impl Drop for Fetching<'_> {
    fn drop(&mut self) {
        let mut state = self.remote.lock();
        if state.generation != self.generation {
            return;
        }
        state.fetching = state.fetching.saturating_sub(1);
        state.last_attempt = Some(
            state
                .last_attempt
                .map_or(self.started, |at| at.max(self.started)),
        );
        // Keep the keys of the newest fetch when fetches overlap.
        if let Some(keys) = self.keys.take()
            && state
                .keys
                .as_ref()
                .is_none_or(|(_, at)| *at <= self.started)
        {
            state.keys = Some((keys, self.started));
        }
    }
}

enum Begin<'a> {
    Valid(Arc<JwkSet>),
    TooSoon,
    Fetch(Fetching<'a>),
}

impl Remote {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn too_soon(&self, last: Option<OffsetDateTime>, now: OffsetDateTime) -> bool {
        last.is_some_and(|at| now - at < self.min_refetch_interval)
    }

    fn valid_keys(&self, state: &State, now: OffsetDateTime) -> Option<Arc<JwkSet>> {
        let (keys, at) = state.keys.as_ref()?;
        (now - *at < self.cache_ttl).then(|| Arc::clone(keys))
    }

    /// The `jwks_uri`: the setting, or the metadata's value. `None` when the metadata is not
    /// valid and fetching it would be too soon.
    async fn jwks_uri(&self) -> Result<Option<String>, KeyFetchError> {
        let (metadata_url, issuer) = match &self.target {
            Target::Fixed(uri) => return Ok(Some(uri.clone())),
            Target::Discover {
                metadata_url,
                issuer,
            } => (metadata_url, issuer),
        };
        let now = self.clock.now();
        {
            let state = self.lock();
            if let Some((uri, at)) = &state.metadata
                && now - *at < self.cache_ttl
            {
                return Ok(Some(uri.clone()));
            }
            if self.too_soon(state.metadata_last_attempt, now) {
                return Ok(None);
            }
        }
        let result = async {
            let body = fetch::get(&self.client, metadata_url, self.max_body_bytes).await?;
            fetch::parse_metadata(metadata_url, &body, issuer)
        }
        .await;
        let mut state = self.lock();
        state.metadata_last_attempt =
            Some(state.metadata_last_attempt.map_or(now, |at| at.max(now)));
        let uri = result?;
        state.metadata = Some((uri.clone(), now));
        Ok(Some(uri))
    }

    /// Under one lock: drops the state of another `jwks_uri`, re-checks, and counts the fetch.
    fn begin(&self, uri: &str, refresh: bool) -> Begin<'_> {
        let now = self.clock.now();
        let mut state = self.lock();
        state.reset_jwks(uri);
        if refresh {
            if self.too_soon(state.last_attempt, now) || state.fetching > 0 {
                return Begin::TooSoon;
            }
        } else {
            if let Some(keys) = self.valid_keys(&state, now) {
                return Begin::Valid(keys);
            }
            if self.too_soon(state.last_attempt, now) {
                return Begin::TooSoon;
            }
        }
        state.fetching += 1;
        let generation = state.generation;
        drop(state);
        Begin::Fetch(Fetching {
            remote: self,
            started: now,
            generation,
            keys: None,
        })
    }

    async fn fetch_jwks(
        &self,
        uri: &str,
        mut guard: Fetching<'_>,
    ) -> Result<Arc<JwkSet>, KeyFetchError> {
        let body = fetch::get(&self.client, uri, self.max_body_bytes).await?;
        let keys = Arc::new(fetch::parse_jwks(uri, &body, &self.algorithms)?);
        guard.keys = Some(Arc::clone(&keys));
        Ok(keys)
    }

    async fn cached(&self) -> Result<Arc<JwkSet>, KeyFetchError> {
        let valid = self.valid_keys(&self.lock(), self.clock.now());
        if let Some(keys) = valid {
            return Ok(keys);
        }
        let Some(uri) = self.jwks_uri().await? else {
            return Err(KeyFetchError::Unavailable);
        };
        match self.begin(&uri, false) {
            Begin::Valid(keys) => Ok(keys),
            Begin::TooSoon => Err(KeyFetchError::Unavailable),
            Begin::Fetch(guard) => self.fetch_jwks(&uri, guard).await,
        }
    }

    async fn refresh(&self) -> Result<KeysOutcome, KeyFetchError> {
        {
            let state = self.lock();
            if self.too_soon(state.last_attempt, self.clock.now()) || state.fetching > 0 {
                return Ok(KeysOutcome::RefetchTooSoon);
            }
        }
        let Some(uri) = self.jwks_uri().await? else {
            return Ok(KeysOutcome::RefetchTooSoon);
        };
        match self.begin(&uri, true) {
            Begin::Valid(_) | Begin::TooSoon => Ok(KeysOutcome::RefetchTooSoon),
            Begin::Fetch(guard) => self.fetch_jwks(&uri, guard).await.map(KeysOutcome::Keys),
        }
    }
}

impl KeyStore {
    pub(crate) fn is_static(&self) -> bool {
        matches!(self, Self::Static(_))
    }

    /// Valid cached keys, or a fetch when there are none.
    pub(crate) async fn cached(&self) -> Result<Arc<JwkSet>, KeyFetchError> {
        match self {
            Self::Static(keys) => Ok(Arc::clone(keys)),
            Self::Remote(remote) => remote.cached().await,
        }
    }

    /// Fetches the JWKS again unless that is too soon. Never returns `Unavailable`.
    pub(crate) async fn refresh(&self) -> Result<KeysOutcome, KeyFetchError> {
        match self {
            Self::Static(keys) => Ok(KeysOutcome::Keys(Arc::clone(keys))),
            Self::Remote(remote) => remote.refresh().await,
        }
    }
}
