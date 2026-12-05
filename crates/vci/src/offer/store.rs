use std::collections::HashMap;
use std::sync::Mutex;

use time::OffsetDateTime;

use super::CredentialOffer;

/// A boxed future, the same type as `komainu_resource_server::BoxFuture`.
#[cfg(not(feature = "credential-endpoint"))]
pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;
#[cfg(feature = "credential-endpoint")]
use komainu_resource_server::BoxFuture;

const MAX_STORED: usize = 10_000;

/// A credential offer kept for delivery by reference.
#[derive(Clone)]
#[non_exhaustive]
pub struct StoredOffer {
    /// The id in the URL of the offer.
    pub id: String,
    /// The offer.
    pub offer: CredentialOffer,
    /// When the offer stops being served.
    pub expires_at: OffsetDateTime,
}

impl std::fmt::Debug for StoredOffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredOffer")
            .field("id", &"<redacted>")
            .field("offer", &self.offer)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Why a [`CredentialOfferStore`] failed.
#[derive(Debug, thiserror::Error)]
#[error("credential offer store failed: {0}")]
pub struct CredentialOfferStoreError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// Where `CredentialOfferEndpoint` keeps offers until a wallet fetches them.
pub trait CredentialOfferStore: Send + Sync + 'static {
    /// Saves an offer under its id.
    fn put<'a>(
        &'a self,
        offer: StoredOffer,
    ) -> BoxFuture<'a, Result<(), CredentialOfferStoreError>>;

    /// The offer with this id when it has not expired at `now`. An expired offer is `None` and may
    /// be deleted.
    fn get<'a>(
        &'a self,
        id: &'a str,
        now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<Option<CredentialOffer>, CredentialOfferStoreError>>;
}

/// A [`CredentialOfferStore`] in the memory of the process.
///
/// Every `put` drops the expired offers. At 10,000 offers a `put` first drops the one that
/// expires first.
#[derive(Debug, Default)]
pub struct InMemoryCredentialOfferStore {
    offers: Mutex<HashMap<String, (CredentialOffer, OffsetDateTime)>>,
}

impl InMemoryCredentialOfferStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl CredentialOfferStore for InMemoryCredentialOfferStore {
    fn put<'a>(
        &'a self,
        offer: StoredOffer,
    ) -> BoxFuture<'a, Result<(), CredentialOfferStoreError>> {
        Box::pin(async move {
            let mut offers = self.offers.lock().unwrap_or_else(|e| e.into_inner());
            let now = OffsetDateTime::now_utc();
            offers.retain(|_, (_, expires_at)| *expires_at > now);
            if offers.len() >= MAX_STORED
                && !offers.contains_key(&offer.id)
                && let Some(oldest) = offers
                    .iter()
                    .min_by_key(|(_, (_, expires_at))| *expires_at)
                    .map(|(id, _)| id.clone())
            {
                offers.remove(&oldest);
            }
            offers.insert(offer.id, (offer.offer, offer.expires_at));
            Ok(())
        })
    }

    fn get<'a>(
        &'a self,
        id: &'a str,
        now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<Option<CredentialOffer>, CredentialOfferStoreError>> {
        Box::pin(async move {
            let mut offers = self.offers.lock().unwrap_or_else(|e| e.into_inner());
            match offers.get(id) {
                Some((offer, expires_at)) if *expires_at > now => Ok(Some(offer.clone())),
                Some(_) => {
                    offers.remove(id);
                    Ok(None)
                }
                None => Ok(None),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::offer::AuthorizationCodeGrant;
    use time::Duration;

    fn stored(id: &str, expires_at: OffsetDateTime) -> StoredOffer {
        let offer = CredentialOffer::builder("https://issuer.example")
            .credential_configuration_id("identity")
            .authorization_code(AuthorizationCodeGrant::new())
            .build()
            .unwrap();
        StoredOffer {
            id: id.to_owned(),
            offer,
            expires_at,
        }
    }

    #[tokio::test]
    async fn expiry() {
        let store = InMemoryCredentialOfferStore::new();
        let now = OffsetDateTime::now_utc();
        store
            .put(stored("old", now - Duration::seconds(5)))
            .await
            .unwrap();
        store
            .put(stored("new", now + Duration::minutes(5)))
            .await
            .unwrap();
        // The next put dropped the expired one.
        assert!(store.offers.lock().unwrap().get("old").is_none());
        assert!(store.get("new", now).await.unwrap().is_some());
        assert!(
            store
                .get("new", now + Duration::minutes(6))
                .await
                .unwrap()
                .is_none()
        );
        assert!(store.offers.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn at_the_limit_the_oldest_expiry_goes() {
        let store = InMemoryCredentialOfferStore::new();
        let now = OffsetDateTime::now_utc();
        for i in 0..MAX_STORED {
            let expires_at = now + Duration::seconds(60 + i as i64);
            store
                .put(stored(&format!("id{i}"), expires_at))
                .await
                .unwrap();
        }
        store
            .put(stored("extra", now + Duration::hours(1)))
            .await
            .unwrap();
        assert_eq!(store.offers.lock().unwrap().len(), MAX_STORED);
        assert!(store.get("id0", now).await.unwrap().is_none());
        assert!(store.get("id1", now).await.unwrap().is_some());
        assert!(store.get("extra", now).await.unwrap().is_some());
    }
}
