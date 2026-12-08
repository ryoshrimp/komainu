use std::sync::Arc;

use komainu_status_list::MemoryStore;
use komainu_status_list::conformance::run_store_conformance;

#[tokio::test(flavor = "multi_thread")]
async fn memory_store_conforms() {
    run_store_conformance(Arc::new(MemoryStore::new())).await;
}
