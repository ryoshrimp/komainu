use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use komainu_jose::{Secret, SigningKey};
use komainu_status_list::BoxFuture;
use komainu_status_list::{
    Allocation, Bits, ConfigError, EntryContext, EntryQuery, KeySigner, ListId, ListInfo,
    MemoryStore, NewList, SetOutcome, Snapshot, Status, StatusListConfig, StatusListError,
    StatusListManager, StatusListStore, StoreError,
};
use time::OffsetDateTime;
use url::Url;

const ES: &str = include_str!("fixtures/es256.pem");

fn signer() -> Arc<KeySigner> {
    Arc::new(KeySigner::new(
        SigningKey::from_pkcs8_pem(&Secret::new(ES.to_owned())).unwrap(),
    ))
}

fn config() -> StatusListConfig {
    StatusListConfig::new(Url::parse("https://issuer.example").unwrap())
}

fn manager_with(config: StatusListConfig, store: Arc<dyn StatusListStore>) -> StatusListManager {
    StatusListManager::builder(config, store, signer())
        .build()
        .unwrap()
}

fn manager(config: StatusListConfig) -> StatusListManager {
    manager_with(config, Arc::new(MemoryStore::new()))
}

fn ctx(subject: &str) -> EntryContext {
    EntryContext {
        subject: Some(subject.to_owned()),
        client_id: "app".to_owned(),
        credential_configuration_id: "cfg".to_owned(),
        credential_identifier: None,
        issued_at: OffsetDateTime::from_unix_timestamp(1_765_000_000).unwrap(),
    }
}

#[tokio::test]
async fn default_allocation_is_spread_and_random() {
    let m = manager(config());
    let mut lists = HashSet::new();
    let mut seen = HashSet::new();
    let mut prev: Option<(ListId, u32)> = None;
    let mut consecutive = 0;
    for _ in 0..1000 {
        let r = m.allocate(ctx("a")).await.unwrap();
        assert!(seen.insert((r.list_id.clone(), r.idx)));
        if let Some((l, i)) = &prev
            && *l == r.list_id
            && i.abs_diff(r.idx) == 1
        {
            consecutive += 1;
        }
        lists.insert(r.list_id.clone());
        prev = Some((r.list_id, r.idx));
    }
    assert_eq!(lists.len(), 4);
    assert!(consecutive < 10, "{consecutive}");
}

#[tokio::test]
async fn closes_a_list_beyond_the_threshold() {
    let m = manager(
        config()
            .list_size(16)
            .open_lists(1)
            .close_threshold_percent(50),
    );
    let mut refs = Vec::new();
    for _ in 0..9 {
        refs.push(m.allocate(ctx("a")).await.unwrap());
    }
    let first = refs[0].list_id.clone();
    assert!(refs.iter().all(|r| r.list_id == first));
    assert_eq!(m.list_uris().await.unwrap().len(), 1);
    refs.push(m.allocate(ctx("a")).await.unwrap());
    assert_ne!(refs[9].list_id, first);
    assert_eq!(m.list_uris().await.unwrap().len(), 2);
    let unique: HashSet<_> = refs.iter().map(|r| (r.list_id.clone(), r.idx)).collect();
    assert_eq!(unique.len(), 10);
    assert_eq!(refs[0].uri, m.uri(&first));
}

/// A store whose `try_allocate` always says `Taken`.
struct AlwaysTaken(MemoryStore, Arc<AtomicUsize>);

impl StatusListStore for AlwaysTaken {
    fn create_list<'a>(&'a self, l: &'a NewList) -> BoxFuture<'a, Result<(), StoreError>> {
        self.0.create_list(l)
    }
    fn lists(&self) -> BoxFuture<'_, Result<Vec<ListInfo>, StoreError>> {
        self.0.lists()
    }
    fn close_list<'a>(&'a self, id: &'a ListId) -> BoxFuture<'a, Result<(), StoreError>> {
        self.0.close_list(id)
    }
    fn try_allocate<'a>(
        &'a self,
        _: &'a ListId,
        _: u32,
        _: &'a EntryContext,
    ) -> BoxFuture<'a, Result<Allocation, StoreError>> {
        self.1.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(Allocation::Taken) })
    }
    fn set_status<'a>(
        &'a self,
        id: &'a ListId,
        idx: u32,
        s: Status,
    ) -> BoxFuture<'a, Result<SetOutcome, StoreError>> {
        self.0.set_status(id, idx, s)
    }
    fn entry<'a>(
        &'a self,
        id: &'a ListId,
        idx: u32,
    ) -> BoxFuture<'a, Result<Option<komainu_status_list::Entry>, StoreError>> {
        self.0.entry(id, idx)
    }
    fn find<'a>(
        &'a self,
        q: &'a EntryQuery,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<komainu_status_list::Entry>, StoreError>> {
        self.0.find(q, limit)
    }
    fn snapshot<'a>(
        &'a self,
        id: &'a ListId,
    ) -> BoxFuture<'a, Result<Option<Snapshot>, StoreError>> {
        self.0.snapshot(id)
    }
}

#[tokio::test]
async fn allocation_fails_when_every_index_is_taken() {
    let calls = Arc::new(AtomicUsize::new(0));
    let m = manager_with(
        config(),
        Arc::new(AlwaysTaken(MemoryStore::new(), calls.clone())),
    );
    assert!(matches!(
        m.allocate(ctx("a")).await,
        Err(StatusListError::AllocationFailed)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 32);
}

#[tokio::test]
async fn set_status_updates_the_entry() {
    let m = manager(config().bits(Bits::Two));
    let r = m.allocate(ctx("a")).await.unwrap();
    m.set_status(&r.list_id, r.idx, Status::SUSPENDED)
        .await
        .unwrap();
    assert_eq!(
        m.entry(&r.list_id, r.idx).await.unwrap().unwrap().status,
        Status::SUSPENDED
    );
    m.set_status(&r.list_id, r.idx, Status::INVALID)
        .await
        .unwrap();
    assert!(matches!(
        m.set_status(&r.list_id, r.idx, Status::VALID).await,
        Err(StatusListError::Final)
    ));
    assert_eq!(
        m.entry(&r.list_id, r.idx).await.unwrap().unwrap().status,
        Status::INVALID
    );
}

#[tokio::test]
async fn set_status_errors() {
    let m = manager(config().list_size(16).open_lists(1));
    let r = m.allocate(ctx("a")).await.unwrap();
    let free = (0..16).find(|i| *i != r.idx).unwrap();
    assert!(matches!(
        m.set_status(&r.list_id, free, Status::INVALID).await,
        Err(StatusListError::NotAllocated)
    ));
    assert!(matches!(
        m.set_status(&r.list_id, 16, Status::INVALID).await,
        Err(StatusListError::IndexOutOfRange)
    ));
    assert!(matches!(
        m.set_status(&r.list_id, r.idx, Status::SUSPENDED).await,
        Err(StatusListError::StatusTooLarge)
    ));
    assert!(matches!(
        m.set_status(&ListId::random(), 0, Status::INVALID).await,
        Err(StatusListError::UnknownList)
    ));
    assert!(m.entry(&r.list_id, free).await.unwrap().is_none());
}

#[tokio::test]
async fn find_by_context() {
    let m = manager(config());
    assert!(m.find(&EntryQuery::new()).await.unwrap().is_empty());
    m.allocate(ctx("alice")).await.unwrap();
    let bob = m.allocate(ctx("bob")).await.unwrap();
    let found = m.find(&EntryQuery::new().subject("bob")).await.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!((&found[0].list_id, found[0].idx), (&bob.list_id, bob.idx));
    assert!(
        m.find(&EntryQuery::new().subject("carol"))
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn uris_and_reference() {
    let m = manager(StatusListConfig::new(
        Url::parse("https://issuer.example/vc/").unwrap(),
    ));
    assert_eq!(
        m.aggregation_uri(),
        "https://issuer.example/vc/status-lists"
    );
    let r = m.allocate(ctx("a")).await.unwrap();
    assert_eq!(
        r.uri,
        format!(
            "https://issuer.example/vc/status-lists/{}",
            r.list_id.as_str()
        )
    );
    assert_eq!(r.to_json()["status_list"]["idx"], r.idx);
    assert_eq!(r.to_json()["status_list"]["uri"], r.uri);
    let uris = m.list_uris().await.unwrap();
    assert_eq!(uris.len(), 4);
    assert!(uris.contains(&r.uri));
    assert_eq!(ListId::parse(r.list_id.as_str()), Some(r.list_id.clone()));
    assert!(ListId::parse("short").is_none());
}

#[test]
fn config_errors() {
    let build = |c: StatusListConfig| {
        StatusListManager::builder(c, Arc::new(MemoryStore::new()), signer())
            .build()
            .err()
    };
    let url = |s: &str| StatusListConfig::new(Url::parse(s).unwrap());
    assert!(build(config()).is_none());
    assert!(build(url("http://localhost:8080/x")).is_none());
    assert!(build(url("http://127.0.0.1")).is_none());
    assert!(matches!(
        build(url("http://issuer.example")),
        Some(ConfigError::BaseUrl)
    ));
    assert!(matches!(
        build(url("https://issuer.example/?a=b")),
        Some(ConfigError::BaseUrl)
    ));
    assert!(matches!(
        build(url("https://issuer.example/#f")),
        Some(ConfigError::BaseUrl)
    ));
    assert!(matches!(
        build(config().list_size(7)),
        Some(ConfigError::ListSize)
    ));
    assert!(matches!(
        build(config().list_size((1 << 24) + 8)),
        Some(ConfigError::ListSize)
    ));
    assert!(matches!(
        build(config().list_size(12)),
        Some(ConfigError::ListSize)
    ));
    assert!(build(config().list_size(12).bits(Bits::Two)).is_none());
    assert!(matches!(
        build(config().open_lists(0)),
        Some(ConfigError::OpenLists)
    ));
    assert!(matches!(
        build(config().open_lists(65)),
        Some(ConfigError::OpenLists)
    ));
    assert!(matches!(
        build(config().close_threshold_percent(0)),
        Some(ConfigError::CloseThreshold)
    ));
    assert!(matches!(
        build(config().close_threshold_percent(91)),
        Some(ConfigError::CloseThreshold)
    ));
    assert!(matches!(
        build(config().ttl(Duration::from_millis(999))),
        Some(ConfigError::Ttl)
    ));
    assert!(matches!(
        build(
            config()
                .ttl(Duration::from_secs(10))
                .validity(Duration::from_secs(10))
        ),
        Some(ConfigError::Validity)
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_allocation_has_no_duplicates() {
    let m = manager(config().list_size(64).open_lists(2));
    let tasks: Vec<_> = (0..64)
        .map(|_| {
            let m = m.clone();
            tokio::spawn(async move { m.allocate(ctx("a")).await.unwrap() })
        })
        .collect();
    let mut seen = HashSet::new();
    for t in tasks {
        let r = t.await.unwrap();
        assert!(seen.insert((r.list_id, r.idx)));
    }
    assert_eq!(seen.len(), 64);
}
