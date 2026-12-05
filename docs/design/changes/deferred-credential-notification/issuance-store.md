# `IssuanceStore`: transaction と通知の記録の保存

[README](README.md) の F-11 と、F-3〜F-9 の保存の部分を受け持つ。

## 1. 公開インターフェース

`crates/vci/src/credential/store.rs`（feature `credential-endpoint`）。

```rust
/// SHA-256 of a `transaction_id` or `notification_id`. The ids themselves are never stored.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct IdHash([u8; 32]);

impl IdHash {
    pub fn as_bytes(&self) -> &[u8; 32];
    pub fn from_bytes(bytes: [u8; 32]) -> Self;  // ストアの実装が読み戻すため
}
// Debug は "IdHash(..)"。of（文字列から作る）と new_id（乱数から作る）は pub(crate)。

/// A deferred issuance waiting for the data source.
#[derive(Clone, PartialEq, Eq)]   // Debug は手書きにし、reference を伏せる（N-4）
#[non_exhaustive]
pub struct PendingIssuance {
    pub credential_configuration_id: String,
    pub credential_identifier: Option<String>,
    pub client_id: String,
    pub subject: Option<String>,
    /// The holder keys of the proofs, as JWK JSON, in the order of the proofs (empty without key binding).
    pub holder_keys: Vec<String>,
    pub reference: Option<String>,
    pub expires_at: OffsetDateTime,
}

/// What was issued in one 200 response, kept for the Notification Endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IssuedCredentials {
    pub credential_configuration_id: String,
    pub credential_identifier: Option<String>,
    pub client_id: String,
    pub subject: Option<String>,
    pub issued_at: OffsetDateTime,
    /// The `status` claim of every Credential of the response, in order (`None` without one).
    pub statuses: Vec<Option<Map<String, Value>>>,
    pub expires_at: OffsetDateTime,
}
// どちらも、ストアの実装が読み戻した値から作れるよう pub fn new(..全フィールド..) を持つ。
// IssuedCredentials::new は引数が 8 つになるので #[allow(clippy::too_many_arguments)] を付ける
// （#[non_exhaustive] のまま外の crate から作れる手段がほかにないため）。

/// Storage of transactions and notification records. Every method ignores and never returns
/// a record with `expires_at <= now`.
pub trait IssuanceStore: Send + Sync + 'static {
    /// Saves a new transaction. Ids are random, so a duplicate `id` may overwrite.
    fn put_transaction<'a>(&'a self, id: &'a IdHash, record: &'a PendingIssuance, now: OffsetDateTime)
        -> BoxFuture<'a, Result<(), IssuanceStoreError>>;
    /// Reads a transaction without removing it.
    fn get_transaction<'a>(&'a self, id: &'a IdHash, now: OffsetDateTime)
        -> BoxFuture<'a, Result<Option<PendingIssuance>, IssuanceStoreError>>;
    /// Removes and returns a transaction, atomically: of concurrent calls for one `id`, at most
    /// one gets `Some`.
    fn take_transaction<'a>(&'a self, id: &'a IdHash, now: OffsetDateTime)
        -> BoxFuture<'a, Result<Option<PendingIssuance>, IssuanceStoreError>>;
    /// Saves a notification record.
    fn put_notification<'a>(&'a self, id: &'a IdHash, record: &'a IssuedCredentials, now: OffsetDateTime)
        -> BoxFuture<'a, Result<(), IssuanceStoreError>>;
    /// Reads a notification record (it stays: notifications are idempotent).
    fn get_notification<'a>(&'a self, id: &'a IdHash, now: OffsetDateTime)
        -> BoxFuture<'a, Result<Option<IssuedCredentials>, IssuanceStoreError>>;
}

/// A failure of the store (answered with 500).
#[derive(Debug, thiserror::Error)]
#[error("issuance store failed: {0}")]
pub struct IssuanceStoreError(#[source] pub Box<dyn std::error::Error + Send + Sync>);
```

`lib.rs` で `IdHash`、`PendingIssuance`、`IssuedCredentials`、`IssuanceStore`、`IssuanceStoreError`、`InMemoryIssuanceStore` を、feature `postgres` で `PostgresIssuanceStore` を再エクスポートする。

## 2. 契約

- 期限: `expires_at <= now` の記録は、どのメソッドでもないものとして扱う（比べるのは秒より細かい部分も含めてよい。エンドポイントが渡す `now` は秒に切り捨ててある）。
- 原子性: `take_transaction` だけが原子的な取り出しを要する。`get_transaction` と `take_transaction` の間に別の呼び出しが割り込んでもよい（エンドポイントが [deferred-credential.md §5.2](deferred-credential.md#52-処理の順序) の 14 で判定する）。
- `put_*` の `now` は、期限切れの記録を消す機会として使ってよい（使わなくてもよい）。

## 3. `InMemoryIssuanceStore`

```rust
/// An in-memory `IssuanceStore` for tests and single-process deployments. Records are lost on
/// restart. At most 10 000 transactions and 10 000 notification records.
#[derive(Default)]
pub struct InMemoryIssuanceStore { /* Mutex<HashMap<IdHash, PendingIssuance>>、Mutex<HashMap<IdHash, IssuedCredentials>> */ }

impl InMemoryIssuanceStore {
    pub fn new() -> Self;
}
```

- 既存の `InMemoryCredentialOfferStore`（`crates/vci/src/offer/store.rs`）と同じ流儀にする: `std::sync::Mutex`、`put_*` で期限切れを消し、それでも上限なら最も早く期限が切れるものを 1 つ追い出す。
- `take_transaction` は 1 回のロックの中で `remove` してから期限を見る（期限切れなら `None`）。

## 4. `PostgresIssuanceStore`（feature `postgres`）

`crates/vci/src/credential/postgres.rs`、`crates/vci/migrations/0001_issuance.sql`。

```rust
#[cfg_attr(docsrs, doc(cfg(feature = "postgres")))]
#[derive(Clone)]
pub struct PostgresIssuanceStore { pool: sqlx::PgPool }

impl PostgresIssuanceStore {
    pub fn new(pool: sqlx::PgPool) -> Self;
    /// Creates or updates the tables. Safe to call more than once and from several processes.
    pub async fn migrate(&self) -> Result<(), sqlx::migrate::MigrateError>;
    /// Deletes expired transactions and notification records. Returns how many rows went.
    pub async fn delete_expired(&self, now: OffsetDateTime) -> Result<u64, IssuanceStoreError>;
}
```

- `migrate` は `komainu-status-list` の `PostgresStore::migrate` と同じく `Migrator::with_migrations(vec![Migration::new(1, "issuance", MigrationType::Simple, include_str!("../../migrations/0001_issuance.sql").into_sql_str(), false)])` と `dangerous_set_table_name("_komainu_vci_migrations")` を使う（AS と Status List のマイグレーション表とぶつからない）。

```sql
CREATE TABLE komainu_vci_transactions (
    id_hash BYTEA PRIMARY KEY,
    credential_configuration_id TEXT NOT NULL,
    credential_identifier TEXT,
    client_id TEXT NOT NULL,
    subject TEXT,
    holder_keys JSONB NOT NULL,        -- JWK の JSON 文字列の配列
    reference TEXT,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX komainu_vci_transactions_expires_at ON komainu_vci_transactions (expires_at);

CREATE TABLE komainu_vci_notifications (
    id_hash BYTEA PRIMARY KEY,
    credential_configuration_id TEXT NOT NULL,
    credential_identifier TEXT,
    client_id TEXT NOT NULL,
    subject TEXT,
    issued_at TIMESTAMPTZ NOT NULL,
    statuses JSONB NOT NULL,           -- オブジェクトか null の配列
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX komainu_vci_notifications_expires_at ON komainu_vci_notifications (expires_at);
```

- `put_*`: `INSERT ... ON CONFLICT (id_hash) DO UPDATE SET ...`。
- `get_*`: `SELECT ... WHERE id_hash = $1 AND expires_at > $2`。
- `take_transaction`: `DELETE FROM komainu_vci_transactions WHERE id_hash = $1 AND expires_at > $2 RETURNING ...`（1 文なので原子的）。
- `delete_expired`: 2 つの表から `expires_at <= $1` を消し、行数の和を返す。
- 読み戻した値の形が違うときは `IssuanceStoreError`: `id_hash` が 32 バイトでない、`holder_keys` が文字列の配列でない、`statuses` がオブジェクトか `null` の配列でない。
- sqlx のエラーは `IssuanceStoreError(Box::new(e))` にする。

## 5. 受け入れ条件

インメモリ実装: `crates/vci/tests/store.rs`（T1）。Postgres 実装: `crates/vci/tests/postgres.rs`（T4、`testcontainers-modules` の Postgres。`crates/status-list/tests/postgres.rs` と同じ立ち上げ方）。同じ検査を両方に対して行う（テストの本体は `crates/vci/tests/common/store.rs` の関数にして、ストアを引数で渡し、両方のファイルから `mod common;` で使う）。Postgres の立ち上げの補助は `crates/status-list/tests/common/` のものを `crates/vci/tests/common/postgres.rs` に複製する。`crates/vci/tests/common/mod.rs` は `crates/status-list/tests/common/mod.rs` と同じ形にする: `#![allow(dead_code)]`、`pub mod store;`、`#[cfg(feature = "pg-tests")] pub mod postgres;`（sqlx は feature `postgres` でだけ入るため）。

- 置いた記録を `get_*` で同じ値として読める（`Option` の `None` と空の配列を含む）。
- `expires_at == now` と `expires_at < now` の記録は `get_*` と `take_transaction` で `None`。
- `take_transaction` の後は `get_transaction` も `take_transaction` も `None`。
- 同じ ID への 16 の並行な `take_transaction` のうち `Some` はちょうど 1 つ。
- `get_notification` を 2 回呼んでも同じ記録が返る。
- インメモリ: 10 001 件目の `put_transaction` で最も早く期限が切れるものが消える。期限切れの記録は次の `put_*` で消える。
- Postgres: `migrate()` を 2 回呼べる。`delete_expired` が期限切れの行だけを消し、その数を返す。
