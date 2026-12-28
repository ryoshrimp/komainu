//! Where the verification keys of a client come from.

use std::collections::HashMap;
use std::sync::Arc;

use komainu_jose::JwkSet;

use crate::BoxFuture;

/// Whether the resolver may answer from its cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyLookup {
    /// Cached keys are fine.
    Cached,
    /// A `keyid` was not found in the cached keys; fetch again if the resolver can.
    Refresh,
}

/// Gives the public keys of a client, to verify its request signatures.
pub trait ClientKeyResolver: Send + Sync + 'static {
    /// `Ok(Some(_))` with the client's keys, `Ok(None)` for a client this resolver does not
    /// know. `Err` only when the lookup itself failed (network, store); its `Display` is
    /// logged.
    #[allow(
        clippy::type_complexity,
        reason = "the shape of the design's signature"
    )]
    fn keys<'a>(
        &'a self,
        client_id: &'a str,
        lookup: KeyLookup,
    ) -> BoxFuture<'a, Result<Option<Arc<JwkSet>>, Box<dyn std::error::Error + Send + Sync>>>;
}

/// Fixed keys per client. `lookup` is ignored.
#[derive(Debug, Clone, Default)]
pub struct StaticClientKeys {
    clients: HashMap<String, Arc<JwkSet>>,
}

impl StaticClientKeys {
    /// No client.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the keys of `client_id`, replacing earlier ones.
    #[must_use]
    pub fn with_client(mut self, client_id: impl Into<String>, keys: JwkSet) -> Self {
        self.clients.insert(client_id.into(), Arc::new(keys));
        self
    }
}

impl ClientKeyResolver for StaticClientKeys {
    fn keys<'a>(
        &'a self,
        client_id: &'a str,
        _lookup: KeyLookup,
    ) -> BoxFuture<'a, Result<Option<Arc<JwkSet>>, Box<dyn std::error::Error + Send + Sync>>> {
        Box::pin(async move { Ok(self.clients.get(client_id).cloned()) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn known_and_unknown_clients() {
        let resolver = StaticClientKeys::new().with_client("a", JwkSet::default());
        for lookup in [KeyLookup::Cached, KeyLookup::Refresh] {
            assert!(resolver.keys("a", lookup).await.unwrap().is_some());
            assert!(resolver.keys("b", lookup).await.unwrap().is_none());
        }
    }
}
