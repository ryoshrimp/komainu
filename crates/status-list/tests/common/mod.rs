#![allow(dead_code)]

pub mod conformance;
#[cfg(feature = "pg-tests")]
pub mod postgres;

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use komainu_status_list::{
    Allocation, BoxFuture, Clock, Entry, EntryContext, EntryQuery, ListId, ListInfo, MemoryStore,
    NewList, SetOutcome, Snapshot, Status, StatusListStore, StoreError,
};
use time::OffsetDateTime;

/// A memory store that counts `snapshot` calls and can make them fail.
#[derive(Default)]
pub struct SpyStore {
    pub inner: MemoryStore,
    pub snapshots: AtomicUsize,
    pub fail: AtomicBool,
    /// Called after `snapshot` has read, before it returns.
    pub after_snapshot: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl StatusListStore for SpyStore {
    fn create_list<'a>(&'a self, l: &'a NewList) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner.create_list(l)
    }
    fn lists(&self) -> BoxFuture<'_, Result<Vec<ListInfo>, StoreError>> {
        self.inner.lists()
    }
    fn close_list<'a>(&'a self, id: &'a ListId) -> BoxFuture<'a, Result<(), StoreError>> {
        self.inner.close_list(id)
    }
    fn try_allocate<'a>(
        &'a self,
        id: &'a ListId,
        idx: u32,
        c: &'a EntryContext,
    ) -> BoxFuture<'a, Result<Allocation, StoreError>> {
        self.inner.try_allocate(id, idx, c)
    }
    fn set_status<'a>(
        &'a self,
        id: &'a ListId,
        idx: u32,
        s: Status,
    ) -> BoxFuture<'a, Result<SetOutcome, StoreError>> {
        self.inner.set_status(id, idx, s)
    }
    fn entry<'a>(
        &'a self,
        id: &'a ListId,
        idx: u32,
    ) -> BoxFuture<'a, Result<Option<Entry>, StoreError>> {
        self.inner.entry(id, idx)
    }
    fn find<'a>(
        &'a self,
        q: &'a EntryQuery,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<Entry>, StoreError>> {
        self.inner.find(q, limit)
    }
    fn snapshot<'a>(
        &'a self,
        id: &'a ListId,
    ) -> BoxFuture<'a, Result<Option<Snapshot>, StoreError>> {
        self.snapshots.fetch_add(1, Ordering::SeqCst);
        if self.fail.load(Ordering::SeqCst) {
            return Box::pin(async { Err(StoreError::new("down")) });
        }
        let inner = self.inner.snapshot(id);
        Box::pin(async move {
            let snapshot = inner.await;
            let hook = self.after_snapshot.lock().unwrap().take();
            if let Some(hook) = hook {
                hook();
            }
            snapshot
        })
    }
}

/// A clock that only moves when told to.
pub struct TestClock(Mutex<OffsetDateTime>);

impl TestClock {
    pub fn new(unix: i64) -> TestClock {
        TestClock(Mutex::new(
            OffsetDateTime::from_unix_timestamp(unix).unwrap(),
        ))
    }
    pub fn advance(&self, secs: i64) {
        *self.0.lock().unwrap() += time::Duration::seconds(secs);
    }
}

impl Clock for TestClock {
    fn now(&self) -> OffsetDateTime {
        *self.0.lock().unwrap()
    }
}
