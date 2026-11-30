use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use komainu_application::port::BoxFuture;
use komainu_application::{
    FetchedMetadataDocument, MetadataDocumentFetchError, MetadataDocumentFetcher,
};
use komainu_domain::ClientId;

/// A fake that answers per URL and counts the calls.
///
/// A URL without a configured response gets `Err(MetadataDocumentFetchError::Status(404))`.
#[derive(Debug, Default, Clone)]
pub struct StaticMetadataDocumentFetcher {
    state: Arc<Mutex<State>>,
}

#[derive(Debug, Default)]
struct State {
    responses: HashMap<ClientId, Result<FetchedMetadataDocument, MetadataDocumentFetchError>>,
    calls: HashMap<ClientId, usize>,
}

impl StaticMetadataDocumentFetcher {
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets (overwrites) the response for `url`.
    pub fn set(
        &self,
        url: &ClientId,
        response: Result<FetchedMetadataDocument, MetadataDocumentFetchError>,
    ) {
        self.lock().responses.insert(url.clone(), response);
    }

    /// How many times `url` was fetched.
    pub fn calls(&self, url: &ClientId) -> usize {
        self.lock().calls.get(url).copied().unwrap_or(0)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl MetadataDocumentFetcher for StaticMetadataDocumentFetcher {
    fn fetch<'a>(
        &'a self,
        url: &'a ClientId,
    ) -> BoxFuture<'a, Result<FetchedMetadataDocument, MetadataDocumentFetchError>> {
        let mut state = self.lock();
        *state.calls.entry(url.clone()).or_insert(0) += 1;
        let out = state
            .responses
            .get(url)
            .cloned()
            .unwrap_or(Err(MetadataDocumentFetchError::Status(404)));
        Box::pin(std::future::ready(out))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::test_util::block_on;

    fn url(path: &str) -> ClientId {
        ClientId::try_new(format!("https://c.example.com/{path}")).unwrap()
    }

    #[test]
    fn unset_url_is_404_and_set_response_is_returned() {
        let fetcher = StaticMetadataDocumentFetcher::new();
        let (a, b) = (url("a"), url("b"));
        assert_eq!(
            block_on(fetcher.fetch(&a)).unwrap_err(),
            MetadataDocumentFetchError::Status(404)
        );
        fetcher.set(
            &a,
            Ok(FetchedMetadataDocument {
                body: "{}".to_owned(),
                max_age: Some(Duration::from_secs(60)),
            }),
        );
        let doc = block_on(fetcher.fetch(&a)).unwrap();
        assert_eq!(doc.body, "{}");
        assert_eq!(doc.max_age, Some(Duration::from_secs(60)));
        fetcher.set(&b, Err(MetadataDocumentFetchError::Timeout));
        for _ in 0..2 {
            assert_eq!(
                block_on(fetcher.fetch(&b)).unwrap_err(),
                MetadataDocumentFetchError::Timeout
            );
        }
        assert_eq!(fetcher.calls(&a), 2);
        assert_eq!(fetcher.calls(&b), 2);
        assert_eq!(fetcher.calls(&url("c")), 0);
    }
}
