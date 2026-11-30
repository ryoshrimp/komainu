//! The source of the verification keys.
//!
//! Only [`KeySource::Static`] is implemented; fetching is a placeholder.

use std::sync::Arc;

use komainu_jose::JwkSet;

use crate::error::KeyFetchError;

pub(crate) enum KeysOutcome {
    Keys(Arc<JwkSet>),
    /// Nothing was fetched because it would be too soon (or a fetch is running).
    RefetchTooSoon,
}

#[expect(dead_code, reason = "the client is used once fetching is implemented")]
pub(crate) enum KeyStore {
    Static(Arc<JwkSet>),
    Remote { client: reqwest::Client },
}

impl KeyStore {
    pub(crate) fn is_static(&self) -> bool {
        matches!(self, Self::Static(_))
    }

    /// Valid cached keys, or a fetch when there are none.
    pub(crate) async fn cached(&self) -> Result<Arc<JwkSet>, KeyFetchError> {
        match self {
            Self::Static(keys) => Ok(Arc::clone(keys)),
            Self::Remote { .. } => Err(KeyFetchError::Unavailable),
        }
    }

    /// Fetches the JWKS again unless that is too soon.
    pub(crate) async fn refresh(&self) -> Result<KeysOutcome, KeyFetchError> {
        match self {
            Self::Static(keys) => Ok(KeysOutcome::Keys(Arc::clone(keys))),
            Self::Remote { .. } => Ok(KeysOutcome::RefetchTooSoon),
        }
    }
}
