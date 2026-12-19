//! The authorization server's public keys: where they come from, fetching and caching them.
//! `jwt::JwtVerifier` and `introspection::IntrospectionVerifier` (signed responses) share it.

mod error;
mod fetch;
mod store;

use std::sync::{Arc, Mutex};

use komainu_jose::{Algorithm, JwkSet};

pub use error::KeyFetchError;
pub(crate) use store::{KeyStore, KeysOutcome};
use store::{Remote, State, Target};

use crate::Clock;
use crate::remote;
use crate::server_url::{ServerUrlKind, authorization_server_metadata_url, check_server_url};

/// Where the verifier gets the authorization server's public keys.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum KeySource {
    /// Fetches the JWKS at this URL (the authorization server's `jwks_uri`).
    JwksUri(String),
    /// Fetches the authorization server metadata (RFC 8414) of the issuer and uses its
    /// `jwks_uri`.
    Discover,
    /// Uses these keys and never fetches anything.
    Static(JwkSet),
}

impl KeySource {
    #[cfg(feature = "jwt")]
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Self::JwksUri(_) => "JwksUri",
            Self::Discover => "Discover",
            Self::Static(_) => "Static",
        }
    }
}

/// Why a [`KeySource`] cannot be used. Each verifier maps it to its own `BuildError`.
pub(crate) enum SourceError {
    InvalidUrl {
        field: &'static str,
        reason: &'static str,
    },
    NoUsableStaticKey,
    #[cfg_attr(not(feature = "jwt"), allow(dead_code))]
    HttpClient(String),
}

/// Checks the URLs and the static keys of `source`. Builds nothing.
pub(crate) fn check_source(
    source: &KeySource,
    issuer: &str,
    algorithms: &[Algorithm],
) -> Result<(), SourceError> {
    match source {
        KeySource::Discover => {
            check_server_url(issuer, ServerUrlKind::Issuer).map_err(|reason| {
                SourceError::InvalidUrl {
                    field: "issuer",
                    reason,
                }
            })?;
        }
        KeySource::JwksUri(uri) => {
            check_server_url(uri, ServerUrlKind::Endpoint).map_err(|reason| {
                SourceError::InvalidUrl {
                    field: "jwks_uri",
                    reason,
                }
            })?;
        }
        KeySource::Static(set) => {
            if !set
                .keys()
                .iter()
                .any(|k| algorithms.contains(&k.algorithm()))
            {
                return Err(SourceError::NoUsableStaticKey);
            }
        }
    }
    Ok(())
}

/// The cache settings of a [`KeyStore`].
pub(crate) struct StoreSettings {
    pub(crate) cache_ttl: time::Duration,
    pub(crate) min_refetch_interval: time::Duration,
    pub(crate) max_body_bytes: usize,
    pub(crate) clock: Arc<dyn Clock>,
}

/// Builds the key store of an already checked `source` (see [`check_source`]). `client` makes
/// the HTTP client and is not called for [`KeySource::Static`]. Fetches nothing.
pub(crate) fn build_store(
    source: &KeySource,
    issuer: &str,
    algorithms: &[Algorithm],
    settings: StoreSettings,
    client: impl FnOnce() -> Result<reqwest::Client, SourceError>,
) -> Result<KeyStore, SourceError> {
    let (target, client) = match source {
        KeySource::Static(set) => return Ok(KeyStore::Static(Arc::new(set.clone()))),
        KeySource::Discover => {
            let parsed = check_server_url(issuer, ServerUrlKind::Issuer).map_err(|reason| {
                SourceError::InvalidUrl {
                    field: "issuer",
                    reason,
                }
            })?;
            let client = client()?;
            let target = Target::Discover(Box::new(remote::Discovery::new(
                issuer.to_owned(),
                authorization_server_metadata_url(&parsed),
                "jwks_uri",
                remote::DiscoveryConfig {
                    cache_ttl: settings.cache_ttl,
                    min_refetch_interval: settings.min_refetch_interval,
                    max_body_bytes: settings.max_body_bytes,
                },
                Arc::clone(&settings.clock),
                client.clone(),
            )));
            (target, client)
        }
        KeySource::JwksUri(uri) => (Target::Fixed(uri.clone()), client()?),
    };
    Ok(KeyStore::Remote(Box::new(Remote {
        client,
        target,
        algorithms: algorithms.to_vec(),
        cache_ttl: settings.cache_ttl,
        min_refetch_interval: settings.min_refetch_interval,
        max_body_bytes: settings.max_body_bytes,
        clock: settings.clock,
        state: Mutex::new(State::default()),
    })))
}
