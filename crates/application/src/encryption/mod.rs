//! Selection of the encryption key of a resource server (or a client) from its registered keys.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use komainu_domain::{ClientKeys, JweAlgorithm, JweEncryption, JwksUri};
use komainu_jose::jwe::{
    ContentEncryptionAlgorithm, EncryptionKey, EncryptionKeySet, KeyManagementAlgorithm,
};
use time::OffsetDateTime;

use crate::assertion::{JWKS_CACHE_TTL, JWKS_MIN_REFETCH_INTERVAL};
use crate::port::{Clock, JwksFetcher};

/// Converts the domain's `alg` to the JOSE type. `impl From` is not possible (both types are
/// in other crates).
pub(crate) fn jose_alg(alg: JweAlgorithm) -> KeyManagementAlgorithm {
    match alg {
        JweAlgorithm::EcdhEs => KeyManagementAlgorithm::EcdhEs,
        JweAlgorithm::EcdhEsA128Kw => KeyManagementAlgorithm::EcdhEsA128Kw,
        JweAlgorithm::EcdhEsA256Kw => KeyManagementAlgorithm::EcdhEsA256Kw,
        JweAlgorithm::RsaOaep256 => KeyManagementAlgorithm::RsaOaep256,
    }
}

/// Converts the domain's `enc` to the JOSE type.
#[cfg_attr(not(test), expect(dead_code))]
pub(crate) fn jose_enc(enc: JweEncryption) -> ContentEncryptionAlgorithm {
    match enc {
        JweEncryption::A128Gcm => ContentEncryptionAlgorithm::A128Gcm,
        JweEncryption::A256Gcm => ContentEncryptionAlgorithm::A256Gcm,
    }
}

/// Why no encryption key could be selected.
#[derive(Debug, thiserror::Error)]
#[cfg_attr(not(test), expect(dead_code))]
pub(crate) enum EncryptionKeyError {
    #[error("no fetcher is configured for jwks_uri")]
    NoFetcher,
    #[error("fetching the JWK Set failed: {0}")]
    Fetch(String),
    #[error("the JWK Set is not valid")]
    InvalidJwks,
    #[error("no key for {0}")]
    NoKey(&'static str),
}

#[derive(Default)]
struct CacheEntry {
    /// The fetched JSON and when it was fetched.
    body: Option<(Arc<str>, OffsetDateTime)>,
    /// When the last finished fetch (successful or not) started.
    last_attempt: Option<OffsetDateTime>,
    /// Fetches of this URI that are running now.
    fetching: usize,
}

/// Selects encryption keys from a registered `jwks` or `jwks_uri`.
///
/// Share one instance (`Arc<EncryptionKeyResolver>`) so that the `jwks_uri` cache is one. The
/// cache holds the fetched JSON, which is parsed again at every selection, because the
/// signature-key `JwksResolver` skips the keys that an encryption key needs.
pub struct EncryptionKeyResolver {
    fetcher: Option<Arc<dyn JwksFetcher>>,
    clock: Arc<dyn Clock>,
    cache: Mutex<HashMap<JwksUri, CacheEntry>>,
}

impl EncryptionKeyResolver {
    /// Without a `fetcher`, the keys of a `jwks_uri` are always `NoFetcher`.
    pub fn new(fetcher: Option<Arc<dyn JwksFetcher>>, clock: Arc<dyn Clock>) -> Self {
        Self {
            fetcher,
            clock,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Selects the key for `alg` from `keys`. A `jwks` is parsed on the spot. A `jwks_uri` uses
    /// the cache (valid for `JWKS_CACHE_TTL`); when the cached keys hold none that fits, the
    /// JWK Set is fetched once more, unless the last fetch was less than
    /// `JWKS_MIN_REFETCH_INTERVAL` ago.
    #[cfg_attr(not(test), expect(dead_code))]
    pub(crate) async fn key_for(
        &self,
        keys: &ClientKeys,
        alg: JweAlgorithm,
    ) -> Result<EncryptionKey, EncryptionKeyError> {
        let alg = jose_alg(alg);
        match keys {
            ClientKeys::Jwks(doc) => select(doc.as_str(), alg),
            ClientKeys::JwksUri(uri) => self.key_from_uri(uri, alg).await,
        }
    }

    async fn key_from_uri(
        &self,
        uri: &JwksUri,
        alg: KeyManagementAlgorithm,
    ) -> Result<EncryptionKey, EncryptionKeyError> {
        let Some(fetcher) = &self.fetcher else {
            return Err(EncryptionKeyError::NoFetcher);
        };
        let now = self.clock.now();
        {
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            let entry = cache.entry(uri.clone()).or_default();
            let valid = entry
                .body
                .as_ref()
                .filter(|(_, at)| now - *at < JWKS_CACHE_TTL)
                .map(|(body, _)| Arc::clone(body));
            if let Some(body) = &valid
                && let Ok(key) = select(body, alg)
            {
                return Ok(key);
            }
            let too_soon = entry
                .last_attempt
                .is_some_and(|at| now - at < JWKS_MIN_REFETCH_INTERVAL);
            match valid {
                // A running fetch counts as too soon too, so that requests whose keys do not
                // fit do not pile up fetches.
                Some(_) if too_soon || entry.fetching > 0 => {
                    return Err(EncryptionKeyError::NoKey(alg.as_str()));
                }
                // Requests without valid keys still fetch while another fetch runs.
                None if too_soon => {
                    return Err(EncryptionKeyError::Fetch("refetching too soon".to_owned()));
                }
                _ => {}
            }
            entry.fetching += 1;
        }
        // The guard records the end of the fetch, also when this future is dropped.
        let mut guard = Fetching {
            cache: &self.cache,
            uri,
            started: now,
            body: None,
        };
        let body = fetcher
            .fetch(uri)
            .await
            .map_err(|e| EncryptionKeyError::Fetch(e.to_string()))?;
        // A body that is not a JWK Set, or has no keys, is not cached.
        match EncryptionKeySet::from_json(&body) {
            Ok(set) if !set.is_empty() => {}
            _ => return Err(EncryptionKeyError::InvalidJwks),
        }
        let key = select(&body, alg);
        guard.body = Some(Arc::from(body));
        key
    }
}

/// Records the end of a fetch in the cache when dropped.
struct Fetching<'a> {
    cache: &'a Mutex<HashMap<JwksUri, CacheEntry>>,
    uri: &'a JwksUri,
    started: OffsetDateTime,
    body: Option<Arc<str>>,
}

impl Drop for Fetching<'_> {
    fn drop(&mut self) {
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        let entry = cache.entry(self.uri.clone()).or_default();
        entry.fetching = entry.fetching.saturating_sub(1);
        entry.last_attempt = Some(
            entry
                .last_attempt
                .map_or(self.started, |at| at.max(self.started)),
        );
        // Keep the body of the newest fetch when fetches overlap.
        if let Some(body) = self.body.take()
            && entry
                .body
                .as_ref()
                .is_none_or(|(_, at)| *at <= self.started)
        {
            entry.body = Some((body, self.started));
        }
    }
}

/// Selects the key for `alg` from the JWK Set `json`.
pub(crate) fn select_key(
    json: &str,
    alg: JweAlgorithm,
) -> Result<EncryptionKey, EncryptionKeyError> {
    select(json, jose_alg(alg))
}

fn select(json: &str, alg: KeyManagementAlgorithm) -> Result<EncryptionKey, EncryptionKeyError> {
    EncryptionKeySet::from_json(json)
        .map_err(|_| EncryptionKeyError::InvalidJwks)?
        .select(alg)
        .ok_or(EncryptionKeyError::NoKey(alg.as_str()))
}

#[cfg(test)]
mod tests;
