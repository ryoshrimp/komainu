//! The in-memory store.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::signer::BoxFuture;
use crate::status::Status;
use crate::store::{
    Allocation, Entry, EntryContext, EntryQuery, ListId, ListInfo, NewList, SetOutcome, Snapshot,
    StatusListStore, StoreError,
};

/// Everything in a `Mutex`. Lost when the process ends: for tests and single-process demos.
#[derive(Debug, Default)]
pub struct MemoryStore {
    inner: Mutex<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    /// In creation order.
    lists: Vec<ListInfo>,
    entries: HashMap<ListId, BTreeMap<u32, Entry>>,
}

impl MemoryStore {
    /// An empty store.
    #[must_use]
    pub fn new() -> MemoryStore {
        MemoryStore::default()
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl StatusListStore for MemoryStore {
    fn create_list<'a>(&'a self, list: &'a NewList) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let mut inner = self.lock();
            if inner.lists.iter().any(|l| l.id == list.id) {
                return Err(StoreError::new(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "status list id exists",
                )));
            }
            inner.lists.push(ListInfo {
                id: list.id.clone(),
                bits: list.bits,
                size: list.size,
                open: true,
                used: 0,
                created_at: list.created_at,
            });
            Ok(())
        })
    }

    fn lists(&self) -> BoxFuture<'_, Result<Vec<ListInfo>, StoreError>> {
        Box::pin(async move { Ok(self.lock().lists.clone()) })
    }

    fn close_list<'a>(&'a self, id: &'a ListId) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            if let Some(l) = self.lock().lists.iter_mut().find(|l| &l.id == id) {
                l.open = false;
            }
            Ok(())
        })
    }

    fn try_allocate<'a>(
        &'a self,
        id: &'a ListId,
        idx: u32,
        context: &'a EntryContext,
    ) -> BoxFuture<'a, Result<Allocation, StoreError>> {
        Box::pin(async move {
            let mut inner = self.lock();
            let Some(pos) = inner.lists.iter().position(|l| &l.id == id && l.open) else {
                return Ok(Allocation::Closed);
            };
            let entries = inner.entries.entry(id.clone()).or_default();
            if entries.contains_key(&idx) {
                return Ok(Allocation::Taken);
            }
            entries.insert(
                idx,
                Entry {
                    list_id: id.clone(),
                    idx,
                    status: Status::VALID,
                    context: context.clone(),
                },
            );
            let list = &mut inner.lists[pos];
            list.used += 1;
            Ok(Allocation::Allocated { used: list.used })
        })
    }

    fn set_status<'a>(
        &'a self,
        id: &'a ListId,
        idx: u32,
        status: Status,
    ) -> BoxFuture<'a, Result<SetOutcome, StoreError>> {
        Box::pin(async move {
            let mut inner = self.lock();
            let Some(entry) = inner.entries.get_mut(id).and_then(|e| e.get_mut(&idx)) else {
                return Ok(SetOutcome::NotAllocated);
            };
            if entry.status == Status::INVALID {
                return Ok(SetOutcome::Final);
            }
            entry.status = status;
            Ok(SetOutcome::Updated)
        })
    }

    fn entry<'a>(
        &'a self,
        id: &'a ListId,
        idx: u32,
    ) -> BoxFuture<'a, Result<Option<Entry>, StoreError>> {
        Box::pin(async move {
            Ok(self
                .lock()
                .entries
                .get(id)
                .and_then(|e| e.get(&idx))
                .cloned())
        })
    }

    fn find<'a>(
        &'a self,
        query: &'a EntryQuery,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<Entry>, StoreError>> {
        Box::pin(async move {
            let inner = self.lock();
            let mut found: Vec<&Entry> = inner
                .entries
                .values()
                .flat_map(BTreeMap::values)
                .filter(|e| query.matches(e))
                .collect();
            found.sort_by(|a, b| {
                (a.context.issued_at, &a.list_id, a.idx).cmp(&(
                    b.context.issued_at,
                    &b.list_id,
                    b.idx,
                ))
            });
            Ok(found.into_iter().take(limit as usize).cloned().collect())
        })
    }

    fn snapshot<'a>(
        &'a self,
        id: &'a ListId,
    ) -> BoxFuture<'a, Result<Option<Snapshot>, StoreError>> {
        Box::pin(async move {
            let inner = self.lock();
            let Some(list) = inner.lists.iter().find(|l| &l.id == id) else {
                return Ok(None);
            };
            let statuses = inner
                .entries
                .get(id)
                .into_iter()
                .flat_map(BTreeMap::values)
                .filter(|e| e.status != Status::VALID)
                .map(|e| (e.idx, e.status))
                .collect();
            Ok(Some(Snapshot {
                bits: list.bits,
                size: list.size,
                statuses,
            }))
        })
    }
}
