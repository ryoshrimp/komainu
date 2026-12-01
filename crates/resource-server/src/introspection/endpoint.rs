//! Where the introspection endpoint is.

use std::sync::{Arc, Mutex, MutexGuard};

use crate::Clock;
use crate::server_url::{ServerUrlKind, check_server_url};
use reqwest::header::ACCEPT;
use serde_json::Value;
use time::OffsetDateTime;

use super::error::IntrospectionError;
use super::http;

/// Finds the endpoint URL: the setting itself, or the one in the issuer's metadata.
pub(crate) enum EndpointResolver {
    Fixed(String),
    Discover(Box<Discovery>),
}

#[derive(Default)]
struct State {
    /// The endpoint and when it was fetched.
    metadata: Option<(String, OffsetDateTime)>,
    /// When the last fetch started, whether it worked or not.
    last_attempt: Option<OffsetDateTime>,
}

pub(crate) struct Discovery {
    /// The issuer as the caller wrote it; the metadata's `issuer` must equal it.
    issuer: String,
    metadata_url: String,
    cache_ttl: time::Duration,
    min_refetch_interval: time::Duration,
    clock: Arc<dyn Clock>,
    client: reqwest::Client,
    max_body_bytes: usize,
    state: Mutex<State>,
}

impl Discovery {
    pub(crate) fn new(
        issuer: String,
        metadata_url: String,
        cache_ttl: time::Duration,
        min_refetch_interval: time::Duration,
        clock: Arc<dyn Clock>,
        client: reqwest::Client,
        max_body_bytes: usize,
    ) -> Self {
        Self {
            issuer,
            metadata_url,
            cache_ttl,
            min_refetch_interval,
            clock,
            client,
            max_body_bytes,
            state: Mutex::new(State::default()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // The state is plain data, so a poisoned lock is still usable.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn endpoint(&self) -> Result<String, IntrospectionError> {
        let now = self.clock.now();
        {
            let state = self.lock();
            if let Some((endpoint, fetched_at)) = &state.metadata
                && now - *fetched_at < self.cache_ttl
            {
                return Ok(endpoint.clone());
            }
            if state
                .last_attempt
                .is_some_and(|t| now - t < self.min_refetch_interval)
            {
                return Err(IntrospectionError::Unavailable {
                    url: self.metadata_url.clone(),
                });
            }
        }
        let result = self.fetch().await;
        let mut state = self.lock();
        if state.last_attempt.is_none_or(|t| t < now) {
            state.last_attempt = Some(now);
        }
        let endpoint = result?;
        state.metadata = Some((endpoint.clone(), now));
        Ok(endpoint)
    }

    async fn fetch(&self) -> Result<String, IntrospectionError> {
        let url = &self.metadata_url;
        let request = self.client.get(url).header(ACCEPT, "application/json");
        let body = http::send(request, url, self.max_body_bytes).await?;
        let invalid = |reason| IntrospectionError::InvalidMetadata {
            url: url.clone(),
            reason,
        };
        let Ok(Value::Object(members)) = serde_json::from_slice::<Value>(&body) else {
            return Err(invalid("not a JSON object"));
        };
        if members.get("issuer").and_then(Value::as_str) != Some(self.issuer.as_str()) {
            return Err(invalid("issuer does not match"));
        }
        let Some(endpoint) = members
            .get("introspection_endpoint")
            .and_then(Value::as_str)
        else {
            return Err(invalid("missing introspection_endpoint"));
        };
        check_server_url(endpoint, ServerUrlKind::Endpoint)
            .map_err(|_| invalid("introspection_endpoint is not allowed"))?;
        Ok(endpoint.to_owned())
    }
}

impl EndpointResolver {
    /// The endpoint URL.
    pub(crate) async fn endpoint(&self) -> Result<String, IntrospectionError> {
        match self {
            Self::Fixed(url) => Ok(url.clone()),
            Self::Discover(d) => d.endpoint().await,
        }
    }
}
