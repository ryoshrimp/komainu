//! Finding one URL in the issuer's RFC 8414 metadata, and caching it.

use std::sync::{Arc, Mutex, MutexGuard};

use reqwest::header::ACCEPT;
use serde_json::Value;
use time::OffsetDateTime;

use super::http::{FetchError, read_body};
use crate::Clock;
use crate::server_url::{ServerUrlKind, check_server_url};

/// The settings of a [`Discovery`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct DiscoveryConfig {
    /// How long a fetched value is used.
    pub(crate) cache_ttl: time::Duration,
    /// The shortest time between the starts of two fetches.
    pub(crate) min_refetch_interval: time::Duration,
    /// The longest body that is read.
    pub(crate) max_body_bytes: usize,
}

/// Why the metadata is not usable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InvalidMetadata {
    /// The body is not a JSON object.
    NotObject,
    /// `issuer` is not the configured issuer (or missing).
    IssuerMismatch,
    /// The member is missing or not a string.
    MissingMember,
    /// The member's value breaks the URL rules.
    MemberNotAllowed,
}

#[derive(Debug)]
pub(crate) enum DiscoveryError {
    /// There is no valid cache, and the last fetch started less than `min_refetch_interval` ago.
    /// Nothing was fetched.
    TooSoon,
    /// The metadata could not be fetched.
    Fetch(FetchError),
    /// The metadata was fetched but cannot be used.
    Invalid(InvalidMetadata),
}

#[derive(Default)]
struct State {
    /// The member's value and when it was fetched.
    cached: Option<(String, OffsetDateTime)>,
    /// When the last fetch started, whether it worked or not.
    last_attempt: Option<OffsetDateTime>,
}

/// Takes one member (a URL) from the issuer's metadata and caches it.
pub(crate) struct Discovery {
    /// The issuer as the caller wrote it; the metadata's `issuer` must equal it.
    issuer: String,
    metadata_url: String,
    member: &'static str,
    config: DiscoveryConfig,
    clock: Arc<dyn Clock>,
    client: reqwest::Client,
    state: Mutex<State>,
}

impl Discovery {
    pub(crate) fn new(
        issuer: String,
        metadata_url: String,
        member: &'static str,
        config: DiscoveryConfig,
        clock: Arc<dyn Clock>,
        client: reqwest::Client,
    ) -> Self {
        Self {
            issuer,
            metadata_url,
            member,
            config,
            clock,
            client,
            state: Mutex::new(State::default()),
        }
    }

    pub(crate) fn metadata_url(&self) -> &str {
        &self.metadata_url
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // The state is plain data, so a poisoned lock is still usable.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The member's value: the valid cache, or a fetch.
    pub(crate) async fn get(&self) -> Result<String, DiscoveryError> {
        let now = self.clock.now();
        {
            let state = self.lock();
            if let Some((value, at)) = &state.cached
                && now - *at < self.config.cache_ttl
            {
                return Ok(value.clone());
            }
            if state
                .last_attempt
                .is_some_and(|t| now - t < self.config.min_refetch_interval)
            {
                return Err(DiscoveryError::TooSoon);
            }
        }
        let result = self.fetch().await;
        let mut state = self.lock();
        state.last_attempt = Some(state.last_attempt.map_or(now, |t| t.max(now)));
        let value = result?;
        state.cached = Some((value.clone(), now));
        Ok(value)
    }

    async fn fetch(&self) -> Result<String, DiscoveryError> {
        let request = self
            .client
            .get(&self.metadata_url)
            .header(ACCEPT, "application/json");
        let body = read_body(request, self.config.max_body_bytes)
            .await
            .map_err(DiscoveryError::Fetch)?;
        let invalid = DiscoveryError::Invalid;
        let Ok(Value::Object(members)) = serde_json::from_slice::<Value>(&body) else {
            return Err(invalid(InvalidMetadata::NotObject));
        };
        if members.get("issuer").and_then(Value::as_str) != Some(self.issuer.as_str()) {
            return Err(invalid(InvalidMetadata::IssuerMismatch));
        }
        let Some(value) = members.get(self.member).and_then(Value::as_str) else {
            return Err(invalid(InvalidMetadata::MissingMember));
        };
        if check_server_url(value, ServerUrlKind::Endpoint).is_err() {
            return Err(invalid(InvalidMetadata::MemberNotAllowed));
        }
        Ok(value.to_owned())
    }
}
