mod common;

use std::sync::Arc;

use komainu_status_list::MemoryStore;

#[tokio::test(flavor = "multi_thread")]
async fn memory_store_conforms() {
    common::conformance::store_conformance(Arc::new(MemoryStore::new())).await;
}
