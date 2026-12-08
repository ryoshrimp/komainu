//! Behavior every [`StatusListStore`] must have, for store implementations.
//!
//! Run [`run_store_conformance`] against your store in a test. Not for production use.

use std::sync::Arc;

use crate::{
    Allocation, Bits, EntryContext, EntryQuery, ListId, NewList, SetOutcome, Status,
    StatusListStore,
};
use time::OffsetDateTime;

/// A whole-second time, as Postgres keeps microseconds only.
fn at(secs: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_765_000_000 + secs).unwrap()
}

fn ctx(subject: Option<&str>, client: &str, secs: i64) -> EntryContext {
    EntryContext {
        subject: subject.map(str::to_owned),
        client_id: client.to_owned(),
        credential_configuration_id: "cfg".to_owned(),
        credential_identifier: None,
        issued_at: at(secs),
    }
}

fn new_list(size: u32, secs: i64) -> NewList {
    NewList {
        id: ListId::random(),
        bits: Bits::Two,
        size,
        created_at: at(secs),
    }
}

/// Runs the cases in order against `store` and panics at the first one that fails.
///
/// Give a fresh, empty store. Must run inside a Tokio runtime (cases spawn tasks).
///
/// # Panics
///
/// When a case fails.
pub async fn run_store_conformance(store: Arc<dyn StatusListStore>) {
    // create_list and lists
    let a = new_list(100, 0);
    let b = new_list(100, 1);
    store.create_list(&a).await.unwrap();
    store.create_list(&b).await.unwrap();
    assert!(store.create_list(&a).await.is_err());
    let lists = store.lists().await.unwrap();
    assert_eq!(lists.len(), 2);
    assert_eq!((&lists[0].id, &lists[1].id), (&a.id, &b.id));
    for (info, new) in lists.iter().zip([&a, &b]) {
        assert!(info.open);
        assert_eq!(info.used, 0);
        assert_eq!(
            (info.bits, info.size, info.created_at),
            (Bits::Two, 100, new.created_at)
        );
    }

    // try_allocate
    let c = ctx(Some("alice"), "app", 10);
    assert_eq!(
        store.try_allocate(&a.id, 5, &c).await.unwrap(),
        Allocation::Allocated { used: 1 }
    );
    assert_eq!(
        store.try_allocate(&a.id, 7, &c).await.unwrap(),
        Allocation::Allocated { used: 2 }
    );
    assert_eq!(
        store.try_allocate(&a.id, 5, &c).await.unwrap(),
        Allocation::Taken
    );
    assert_eq!(
        store.try_allocate(&ListId::random(), 0, &c).await.unwrap(),
        Allocation::Closed
    );
    assert_eq!(store.lists().await.unwrap()[0].used, 2);

    // close_list
    store.close_list(&b.id).await.unwrap();
    store.close_list(&b.id).await.unwrap();
    store.close_list(&ListId::random()).await.unwrap();
    assert!(!store.lists().await.unwrap()[1].open);
    assert_eq!(
        store.try_allocate(&b.id, 0, &c).await.unwrap(),
        Allocation::Closed
    );

    // entry
    let e = store.entry(&a.id, 5).await.unwrap().unwrap();
    assert_eq!(
        (e.list_id.clone(), e.idx, e.status),
        (a.id.clone(), 5, Status::VALID)
    );
    assert_eq!(e.context, c);
    assert!(store.entry(&a.id, 6).await.unwrap().is_none());

    // set_status
    let set = |idx, s| {
        let store = store.clone();
        let id = a.id.clone();
        async move { store.set_status(&id, idx, Status::new(s)).await.unwrap() }
    };
    assert_eq!(set(6, 2).await, SetOutcome::NotAllocated);
    assert_eq!(set(5, 2).await, SetOutcome::Updated);
    assert_eq!(set(5, 0).await, SetOutcome::Updated);
    assert_eq!(set(5, 1).await, SetOutcome::Updated);
    assert_eq!(set(5, 0).await, SetOutcome::Final);
    assert_eq!(set(5, 2).await, SetOutcome::Final);
    assert_eq!(
        store.entry(&a.id, 5).await.unwrap().unwrap().status,
        Status::INVALID
    );

    // snapshot: non-VALID only
    assert_eq!(set(7, 2).await, SetOutcome::Updated);
    let snap = store.snapshot(&a.id).await.unwrap().unwrap();
    assert_eq!((snap.bits, snap.size), (Bits::Two, 100));
    let mut statuses = snap.statuses;
    statuses.sort();
    assert_eq!(statuses, [(5, Status::INVALID), (7, Status::SUSPENDED)]);
    assert_eq!(set(7, 0).await, SetOutcome::Updated);
    assert_eq!(
        store.snapshot(&a.id).await.unwrap().unwrap().statuses.len(),
        1
    );
    assert!(
        store
            .snapshot(&b.id)
            .await
            .unwrap()
            .unwrap()
            .statuses
            .is_empty()
    );
    assert!(store.snapshot(&ListId::random()).await.unwrap().is_none());

    // find
    let d = new_list(100, 2);
    store.create_list(&d).await.unwrap();
    store
        .try_allocate(&d.id, 1, &ctx(Some("bob"), "app", 30))
        .await
        .unwrap();
    store
        .try_allocate(&d.id, 2, &ctx(Some("alice"), "other", 20))
        .await
        .unwrap();
    store
        .try_allocate(&d.id, 3, &ctx(None, "app", 40))
        .await
        .unwrap();
    let e_list = new_list(100, 4);
    store.create_list(&e_list).await.unwrap();
    let with_id = |secs: i64, cfg: &str, ident: &str| EntryContext {
        credential_configuration_id: cfg.to_owned(),
        credential_identifier: Some(ident.to_owned()),
        ..ctx(None, "idc", secs)
    };
    store
        .try_allocate(&d.id, 11, &with_id(10, "cfg2", "id-1"))
        .await
        .unwrap();
    store
        .try_allocate(&d.id, 10, &with_id(10, "cfg2", "id-1"))
        .await
        .unwrap();
    store
        .try_allocate(&e_list.id, 0, &with_id(10, "cfg2", "id-2"))
        .await
        .unwrap();
    let subjects = |v: &[crate::Entry]| -> Vec<(Option<String>, i64)> {
        v.iter()
            .map(|e| {
                (
                    e.context.subject.clone(),
                    e.context.issued_at.unix_timestamp() - 1_765_000_000,
                )
            })
            .collect()
    };
    let alice = store
        .find(&EntryQuery::new().subject("alice"), 10)
        .await
        .unwrap();
    assert_eq!(
        subjects(&alice),
        [
            (Some("alice".to_owned()), 10),
            (Some("alice".to_owned()), 10),
            (Some("alice".to_owned()), 20)
        ]
    );
    let by_client = store
        .find(&EntryQuery::new().client_id("app"), 10)
        .await
        .unwrap();
    assert_eq!(by_client.len(), 4);
    assert!(
        by_client
            .windows(2)
            .all(|w| w[0].context.issued_at <= w[1].context.issued_at)
    );
    let first_two = store
        .find(&EntryQuery::new().client_id("app"), 2)
        .await
        .unwrap();
    assert_eq!(
        first_two
            .iter()
            .map(|e| (e.list_id.clone(), e.idx))
            .collect::<Vec<_>>(),
        [(a.id.clone(), 5), (a.id.clone(), 7)]
    );
    let cfg2 = store
        .find(&EntryQuery::new().credential_configuration_id("cfg2"), 10)
        .await
        .unwrap();
    assert_eq!(cfg2.len(), 3);
    let keys: Vec<_> = cfg2.iter().map(|e| (e.list_id.clone(), e.idx)).collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted);
    let ident = store
        .find(&EntryQuery::new().credential_identifier("id-1"), 10)
        .await
        .unwrap();
    assert_eq!(ident.iter().map(|e| e.idx).collect::<Vec<_>>(), [10, 11]);
    assert!(ident.iter().all(|e| e.list_id == d.id));
    let both = store
        .find(&EntryQuery::new().subject("alice").client_id("other"), 10)
        .await
        .unwrap();
    assert_eq!(both.len(), 1);
    assert!(store.find(&EntryQuery::new(), 10).await.unwrap().is_empty());
    assert!(
        store
            .find(&EntryQuery::new().subject("nobody"), 10)
            .await
            .unwrap()
            .is_empty()
    );

    // Concurrent allocation of one index
    let race = new_list(100, 3);
    store.create_list(&race).await.unwrap();
    let tasks: Vec<_> = (0..64)
        .map(|_| {
            let store = store.clone();
            let id = race.id.clone();
            tokio::spawn(async move {
                store
                    .try_allocate(&id, 42, &ctx(None, "race", 50))
                    .await
                    .unwrap()
            })
        })
        .collect();
    let mut allocated = 0;
    for t in tasks {
        match t.await.unwrap() {
            Allocation::Allocated { .. } => allocated += 1,
            Allocation::Taken => {}
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(allocated, 1);
    let info = store
        .lists()
        .await
        .unwrap()
        .into_iter()
        .find(|l| l.id == race.id)
        .unwrap();
    assert_eq!(info.used, 1);
}
