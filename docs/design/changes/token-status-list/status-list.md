# komainu-status-list

- 状態: 実装済み
- 最終更新: 2026-12-05
- 責務: Token Status List（draft-ietf-oauth-status-list-21）の Status Issuer と Status Provider。
  Verifier 側の取得と検証はしない。
- 配置: `crates/status-list/`
- 関連要件: F-1〜F-8、N-1〜N-5

## クレートの構成

| feature | 有効にするもの | 追加の依存 |
|---|---|---|
| なし（既定） | encoding、token、store（抽象とメモリ実装）、manager | `komainu-jose`、`komainu-cose`、`miniz_oxide`、`base64`、`bytes`、`serde_json`、`time`、`url`、`rand`、`thiserror` |
| `axum` | `StatusListManager::router` | `axum`、`tracing` |
| `postgres` | `PostgresStore` | `sqlx` |
| `pg-tests` | `postgres` と `axum`、Docker の Postgres を使うテスト | なし |

`pg-tests` が `axum` も有効にするので、共通の検証（`--workspace --features pg-tests`）で router も clippy とテストの対象になる。

- dev-dependencies: `tokio`（`macros`、`rt-multi-thread`）、`testcontainers-modules`（postgres）、`sqlx`、`tower`（`ServiceExt::oneshot`）、`http-body-util`。
  ワークスペースにあるものはそれを使う。
- `Cargo.toml` に `[[test]] name = "router" required-features = ["axum"]` と `[[test]] name = "postgres" required-features = ["pg-tests"]` を書く。
- `exclude = ["tests/fixtures/"]`。

`src/lib.rs` の公開: `encoding::{Bits, StatusList, EncodingError}`、`Status`、
`signer::{StatusListSigner, KeySigner, SignerError, BoxFuture}`、`token::{TokenClaims, TokenFormat, TokenError, build_jwt, build_cwt}`、
`store::{StatusListStore, StoreError, ListId, ListInfo, NewList, Allocation, Entry, EntryContext, EntryQuery, Snapshot, SetOutcome}`、
`memory::MemoryStore`、`manager::{StatusListManager, StatusListManagerBuilder, StatusListConfig, StatusReference, SignedToken, Clock, SystemClock}`、
`error::{StatusListError, ConfigError}`、`postgres::PostgresStore`（feature `postgres`）。
crate docs の冒頭に draft-21 に固定していることを書く。

## encoding

### 公開インターフェース

```rust
// crates/status-list/src/encoding.rs
/// Bits per status (draft-21 §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Bits { One, Two, Four, Eight }
impl Bits {
    pub fn new(bits: u8) -> Option<Bits>;     // 1, 2, 4, 8 以外は None
    pub const fn get(self) -> u8;
    pub const fn max_status(self) -> u8;      // 1, 3, 15, 255
}

/// The largest list: 2^24 statuses (at most 16 MiB uncompressed, with 8 bits).
pub const MAX_LEN: u32 = 1 << 24;

#[derive(Clone, PartialEq, Eq)]
pub struct StatusList { /* bits, len, bytes */ }
impl StatusList {
    /// All statuses VALID. `len` must be 1..=MAX_LEN and `len * bits` a multiple of 8.
    pub fn new(bits: Bits, len: u32) -> Result<StatusList, EncodingError>;
    pub fn bits(&self) -> Bits;
    pub fn len(&self) -> u32;
    pub fn is_empty(&self) -> bool;           // 常に false（len >= 1）。clippy の len_without_is_empty 対策
    pub fn get(&self, idx: u32) -> Option<Status>;
    pub fn set(&mut self, idx: u32, status: Status) -> Result<(), EncodingError>;
    /// ZLIB (RFC 1950) at the highest level.
    pub fn compress(&self) -> Vec<u8>;
    /// base64url without padding of `compress()`: the `lst` of a JWT.
    pub fn to_lst(&self) -> String;
    pub fn from_compressed(bits: Bits, zlib: &[u8]) -> Result<StatusList, EncodingError>;
    pub fn from_lst(bits: Bits, lst: &str) -> Result<StatusList, EncodingError>;
}

// crates/status-list/src/status.rs
/// A status value (draft-21 §7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Status(u8);
impl Status {
    pub const VALID: Status;      // 0x00
    pub const INVALID: Status;    // 0x01
    pub const SUSPENDED: Status;  // 0x02
    pub const fn new(value: u8) -> Status;
    pub const fn value(self) -> u8;
}
```

`Debug` of `StatusList` shows `bits` and `len` only.

### 振る舞い

- インデックス `i` の状態は、バイト `i * bits / 8` の、下位ビットから数えて `(i * bits) % 8` ビット目から `bits` ビット（draft-21 §4.1）。
- `compress` は `miniz_oxide::deflate::compress_to_vec_zlib(bytes, 10)`（miniz の最高レベル）。
- `from_compressed` は `miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(zlib, MAX_LEN as usize * bits / 8)` で展開し、
  `len = bytes.len() * 8 / bits` とする。上限を超えたら `InvalidLength`、空の展開結果は `Zlib`。
  こうして `from_compressed` の結果も `new` の条件（`len <= MAX_LEN`）を必ず満たす。
- `from_lst` は base64url（パディングなし。パディングや標準 base64 の文字はエラー）を復号してから `from_compressed`。

### エラー

| 状況 | 返すもの | 呼び出し側の扱い |
|---|---|---|
| `new` の `len` が 0、`MAX_LEN` 超え、`len * bits` が 8 の倍数でない | `EncodingError::InvalidLength` | 設定の誤り |
| `get` の `idx >= len` | `None` | |
| `set` の `idx >= len` | `EncodingError::IndexOutOfRange` | |
| `set` の値が `bits.max_status()` を超える | `EncodingError::StatusTooLarge` | |
| base64url の誤り | `EncodingError::Base64` | |
| 展開後が `MAX_LEN * bits / 8` バイト超え（要素数が `MAX_LEN` 超え） | `EncodingError::InvalidLength` | |
| ZLIB の誤り、展開後が空 | `EncodingError::Zlib` | |

`EncodingError` は `#[non_exhaustive]`、`thiserror`。

### 受け入れ条件

- draft-21 付録 C の各ベクタ（bits 1、2、4、8）: `from_lst` で得た各インデックスの状態が付録の表と一致する。
  付録の状態から `new` と `set` で作ったリストを `to_lst` して `from_lst` すると同じリストになる（圧縮後のバイト列は一致を求めない）。
- bits 2 で `set(_, Status::new(4))` は `StatusTooLarge`、`set(_, Status::new(3))` は成功する。
- `new(Bits::One, 12)` は `InvalidLength`、`new(Bits::Two, 4)` は成功する（8 ビット）。
- bits 1 で `2^21 + 1` バイトの 0 を ZLIB にしたもの（要素数 `2^24 + 8`）の `from_compressed` は `InvalidLength`。`2^21` バイトなら成功し `len() == MAX_LEN`。
- 空のバイト列を ZLIB にしたものは `Zlib`。
- `EncodingError` の Display: `InvalidLength` → `"invalid status list length"`、`IndexOutOfRange` → `"status list index out of range"`、
  `StatusTooLarge` → `"status does not fit in the bits of the list"`、`Base64` → `"invalid base64url in lst"`、`Zlib` → `"invalid zlib data in lst"`。

### 実装メモ

- 付録 C のベクタは draft-21 から写し、`tests/fixtures/appendix-c.json`（`bits`、`lst`、`statuses`: `[[idx, value], ...]`、
  `len`）に置く。`exclude` に `tests/fixtures/` を加える。
- `Status::new` が `bits` を見ないのは、リストごとに bits が違うため。範囲の検査は `set` と manager でする。

## token

### 公開インターフェース

```rust
// crates/status-list/src/signer.rs
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Signs Status List Tokens. The same signer makes JWTs and CWTs.
pub trait StatusListSigner: Send + Sync + 'static {
    /// RS256 or ES256. A CWT needs ES256.
    fn algorithm(&self) -> komainu_jose::Algorithm;
    /// Written as the JWT `kid` and the COSE `kid` (label 4, the UTF-8 bytes).
    fn kid(&self) -> Option<&str> { None }
    /// Written as the JWT `x5c` and the COSE `x5chain` (label 33).
    fn x5c(&self) -> Option<&komainu_jose::CertificateChain> { None }
    /// Signs `message` (hashing it): RSASSA-PKCS1-v1_5 for RS256, the 64-byte `r || s` for ES256.
    fn sign<'a>(&'a self, message: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, SignerError>>;
}

/// Signs with a key in memory, with `SigningKey::sign_message`. `kid` is the key's `kid`.
#[derive(Debug)]
pub struct KeySigner { /* key, x5c */ }
impl KeySigner {
    pub fn new(key: komainu_jose::SigningKey) -> KeySigner;
    /// Fails with `SignerError` unless the first certificate holds the key's public key
    /// (compared as SPKI DER).
    pub fn with_x5c(self, chain: komainu_jose::CertificateChain) -> Result<KeySigner, SignerError>;
}

#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct SignerError(Box<dyn std::error::Error + Send + Sync>); // #[source] は付けない（transparent と併用できない）
impl SignerError { pub fn new(source: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> SignerError; }

// crates/status-list/src/token.rs
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TokenFormat { Jwt, Cwt }
impl TokenFormat { pub const fn media_type(self) -> &'static str; } // application/statuslist+jwt | +cwt

pub struct TokenClaims<'a> {
    pub uri: &'a str,                      // sub
    pub issued_at: OffsetDateTime,         // iat
    pub expires_at: OffsetDateTime,        // exp
    pub ttl: std::time::Duration,          // ttl（秒、端数は切り捨て、1 以上）
    pub list: &'a StatusList,
    pub aggregation_uri: Option<&'a str>,
}

pub async fn build_jwt(claims: &TokenClaims<'_>, signer: &dyn StatusListSigner) -> Result<String, TokenError>;
pub async fn build_cwt(claims: &TokenClaims<'_>, signer: &dyn StatusListSigner) -> Result<Vec<u8>, TokenError>;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TokenError {
    #[error("a status list CWT needs ES256")]
    UnsupportedAlgorithm,          // CWT に ES256 以外
    #[error("invalid status list token claim: {0}")]
    InvalidClaims(&'static str),   // "ttl"（0）、"exp"（exp <= iat）
    #[error("signing the status list token failed: {0}")]
    Signer(#[from] SignerError),
    #[error("encoding the status list token failed: {0}")]
    Encoding(&'static str),        // CBOR や COSE の組み立ての失敗
}
```

### 振る舞い

- JWT: ヘッダーは `{"alg":<alg>,"typ":"statuslist+jwt"}` に、あれば `kid` と `x5c`（標準 base64 の DER、パディングあり）を加えた JSON。
  ペイロードは README §4.4 のとおり（時刻は整数秒）。署名入力 `base64url(header).base64url(payload)` を `signer.sign` に渡し、
  結果を base64url にして連結する。
- CWT: 保護ヘッダーに `1: -7`（`Sign1Builder::unsigned` が入れる）、`16: "application/statuslist+cwt"`、あれば `4`（kid）と `33`（x5chain）。
  非保護ヘッダーは空。x5chain は `HeaderMap::set_x5chain` で書く（1 枚なら bstr、2 枚以上なら配列。komainu-cose の扱いのまま）。
  ペイロードは README §4.4 の CBOR マップ（`Value::to_vec` の決定的符号化）。`unsigned(Algorithm::Es256)` の `to_be_signed()` を
  `signer.sign` に渡し、`attach_signature` し、`to_tagged_vec()` を返す。
- `build_*` はどちらも `claims` を先に検査し、署名の前に失敗する。

### 受け入れ条件

- ES256 と RS256 の `KeySigner` で作った JWT が `jws::verify(token, &[key.verifying_key()], &VerifyOptions::new().require_typ("statuslist+jwt"))` に通り、
  ペイロードの `status_list.lst` を `from_lst` すると元のリストになる。
- ES256 で作った CWT を `CoseSign1::from_slice` で読むとタグ 18 があり、`verify` に通り、保護ヘッダー 16 とクレーム 2、4、6、65533、65534 が期待どおり。
- RS256 の signer で `build_cwt` は `UnsupportedAlgorithm`。`ttl` 0 と `exp <= iat` は `InvalidClaims`。
- `with_x5c` に別の鍵の証明書を渡すと `SignerError`。正しい証明書なら JWT に `x5c`、CWT に label 33 が入る。

## store

### 公開インターフェース

```rust
// crates/status-list/src/store.rs
/// A list id: 16 random bytes in base64url without padding (22 characters).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ListId(String);
impl ListId {
    pub fn random() -> ListId;                          // rand::rng()
    pub fn parse(s: &str) -> Option<ListId>;            // 22 文字の base64url だけ
    pub fn as_str(&self) -> &str;
}

#[derive(Debug, Clone)]
pub struct NewList { pub id: ListId, pub bits: Bits, pub size: u32, pub created_at: OffsetDateTime }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListInfo {
    pub id: ListId, pub bits: Bits, pub size: u32,
    pub open: bool, pub used: u32, pub created_at: OffsetDateTime,
}

#[derive(Clone, PartialEq, Eq)]               // Debug は subject と identifier を伏せる
pub struct EntryContext {
    pub subject: Option<String>,
    pub client_id: String,
    pub credential_configuration_id: String,
    pub credential_identifier: Option<String>,
    pub issued_at: OffsetDateTime,
}

#[derive(Clone, PartialEq, Eq)]               // Debug は context を伏せる
pub struct Entry { pub list_id: ListId, pub idx: u32, pub status: Status, pub context: EntryContext }

/// Matches entries whose every given field is equal. All `None` matches nothing.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct EntryQuery {
    pub subject: Option<String>,
    pub client_id: Option<String>,
    pub credential_configuration_id: Option<String>,
    pub credential_identifier: Option<String>,
}
impl EntryQuery {
    pub fn new() -> EntryQuery;
    pub fn subject(self, v: impl Into<String>) -> EntryQuery;
    pub fn client_id(self, v: impl Into<String>) -> EntryQuery;
    pub fn credential_configuration_id(self, v: impl Into<String>) -> EntryQuery;
    pub fn credential_identifier(self, v: impl Into<String>) -> EntryQuery;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Allocation { Allocated { used: u32 }, Taken, Closed }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SetOutcome { Updated, NotAllocated, Final }

/// The non-VALID statuses of a list.
#[derive(Debug, Clone)]
pub struct Snapshot { pub bits: Bits, pub size: u32, pub statuses: Vec<(u32, Status)> }

pub trait StatusListStore: Send + Sync + 'static {
    /// Fails with `StoreError` if the id exists.
    fn create_list<'a>(&'a self, list: &'a NewList) -> BoxFuture<'a, Result<(), StoreError>>;
    /// Every list, oldest first.
    fn lists(&self) -> BoxFuture<'_, Result<Vec<ListInfo>, StoreError>>;
    /// Idempotent. An unknown id is not an error.
    fn close_list<'a>(&'a self, id: &'a ListId) -> BoxFuture<'a, Result<(), StoreError>>;
    /// Atomically: if the list is open and `idx` is free, records `context` with VALID and
    /// returns the new count of entries of the list. `Taken` if `idx` has an entry, `Closed`
    /// if the list is closed or unknown. `idx < size` is the caller's duty.
    fn try_allocate<'a>(&'a self, id: &'a ListId, idx: u32, context: &'a EntryContext)
        -> BoxFuture<'a, Result<Allocation, StoreError>>;
    /// Atomically: `NotAllocated` if there is no entry, `Final` if its status is INVALID
    /// (unchanged), else sets it.
    fn set_status<'a>(&'a self, id: &'a ListId, idx: u32, status: Status)
        -> BoxFuture<'a, Result<SetOutcome, StoreError>>;
    fn entry<'a>(&'a self, id: &'a ListId, idx: u32) -> BoxFuture<'a, Result<Option<Entry>, StoreError>>;
    /// Ordered by `issued_at`, then list id and idx. At most `limit` entries.
    fn find<'a>(&'a self, query: &'a EntryQuery, limit: u32) -> BoxFuture<'a, Result<Vec<Entry>, StoreError>>;
    /// `None` for an unknown list.
    fn snapshot<'a>(&'a self, id: &'a ListId) -> BoxFuture<'a, Result<Option<Snapshot>, StoreError>>;
}

#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct StoreError(Box<dyn std::error::Error + Send + Sync>); // #[source] は付けない
impl StoreError { pub fn new(source: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> StoreError; }

// crates/status-list/src/memory.rs
/// Everything in a `Mutex`. Lost when the process ends: for tests and single-process demos.
#[derive(Debug, Default)]
pub struct MemoryStore { /* ... */ }
impl MemoryStore { pub fn new() -> MemoryStore; }
```

### PostgresStore

```rust
// crates/status-list/src/postgres.rs（feature postgres）
#[derive(Debug, Clone)]
pub struct PostgresStore { /* pool */ }
impl PostgresStore {
    pub fn new(pool: sqlx::PgPool) -> PostgresStore;
    /// Runs the migrations of this crate, recorded in `_komainu_status_list_migrations`.
    pub async fn migrate(&self) -> Result<(), sqlx::migrate::MigrateError>;
}
impl StatusListStore for PostgresStore { /* ... */ }
```

`migrations/0001_status_list.sql`:

```sql
CREATE TABLE komainu_status_lists (
    id          TEXT PRIMARY KEY,
    seq         BIGSERIAL NOT NULL UNIQUE,
    bits        SMALLINT NOT NULL CHECK (bits IN (1, 2, 4, 8)),
    size        INTEGER NOT NULL CHECK (size > 0),
    open        BOOLEAN NOT NULL DEFAULT TRUE,
    used        INTEGER NOT NULL DEFAULT 0,
    created_at  TIMESTAMPTZ NOT NULL
);
CREATE TABLE komainu_status_list_entries (
    list_id                     TEXT NOT NULL REFERENCES komainu_status_lists (id),
    idx                         INTEGER NOT NULL CHECK (idx >= 0),
    status                      SMALLINT NOT NULL DEFAULT 0 CHECK (status BETWEEN 0 AND 255),
    subject                     TEXT,
    client_id                   TEXT NOT NULL,
    credential_configuration_id TEXT NOT NULL,
    credential_identifier       TEXT,
    issued_at                   TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (list_id, idx)
);
CREATE INDEX komainu_status_list_entries_subject ON komainu_status_list_entries (subject);
CREATE INDEX komainu_status_list_entries_client ON komainu_status_list_entries (client_id);
CREATE INDEX komainu_status_list_entries_nonzero ON komainu_status_list_entries (list_id) WHERE status <> 0;
```

- マイグレーションは `komainu-adapter-postgres` と同じく `Migration::new` を手で並べ、`Migrator::with_migrations`、
  `dangerous_set_table_name("_komainu_status_list_migrations")` で流す。
- `lists` は `ORDER BY seq`。`find` は `ORDER BY issued_at, list_id COLLATE "C", idx LIMIT $n`（メモリ実装の `String` の順と一致させる）。
- `try_allocate` は 1 トランザクション: `UPDATE komainu_status_lists SET used = used + 1 WHERE id = $1 AND open RETURNING used`
  （行がなければ `Closed`）→ `INSERT ... ON CONFLICT DO NOTHING`（0 行ならロールバックして `Taken`）→ コミットして `Allocated { used }`。
  `UPDATE` の行ロックで同じリストへの割り当ては直列になり、`used` は記録の数と一致する。
- `set_status` は `UPDATE ... SET status = $3 WHERE list_id = $1 AND idx = $2 AND status <> 1 RETURNING 1`。0 行なら同じキーで
  `SELECT status` し、その値が 1（INVALID）なら `Final`、それ以外（行がない、または UPDATE の後に並行して割り当てられた）なら `NotAllocated`。
- `snapshot` は `komainu_status_lists` の行と `SELECT idx, status ... WHERE list_id = $1 AND status <> 0`。
- `u32` と `INTEGER` の変換で範囲外（データの破損）は `StoreError`。

### 受け入れ条件

共通の適合テスト（`tests/common/conformance.rs` の `pub async fn store_conformance(store: Arc<dyn StatusListStore>)`、
`#[tokio::test(flavor = "multi_thread")]` から呼び、並行割り当ては `tokio::spawn` で行う）を
`MemoryStore` と `PostgresStore` の両方で走らせ、次を確かめる。

- `create_list` の後の `lists` に `open: true, used: 0` で現れ、作成順に並ぶ。同じ id の二度目は `StoreError`。
- `try_allocate` は空きなら `Allocated { used: n }`（n は 1 ずつ増える）、同じ idx の二度目は `Taken`、閉じたリストと不明なリストは `Closed`。
- `close_list` は二度呼んでも成功し、不明な id でも成功する。
- `set_status` は割り当て済みなら `Updated`、未割り当てなら `NotAllocated`、INVALID の後は何を設定しても `Final` で値が変わらない。
  SUSPENDED から VALID には戻せる。
- `snapshot` は非 VALID の状態だけを返し、不明なリストは `None`。
- `find` は指定したフィールドがすべて一致する記録だけを `issued_at` 順に返し、`limit` で切る。全部 `None` のクエリは空を返す。
- 並行割り当て: 同じリストに 64 タスクから同じ idx の `try_allocate` を同時に送ると、`Allocated` はちょうど 1 つ。
- テストで使う時刻はすべて秒に丸めた値にする（Postgres の `TIMESTAMPTZ` はマイクロ秒精度のため）。

## manager

### 公開インターフェース

```rust
// crates/status-list/src/manager.rs
pub trait Clock: Send + Sync + 'static { fn now(&self) -> OffsetDateTime; }
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;
impl Clock for SystemClock { /* OffsetDateTime::now_utc() */ }

#[derive(Debug, Clone)]
#[must_use]
pub struct StatusListConfig { /* 下の「設定」の表 */ }
impl StatusListConfig {
    pub fn new(base_url: url::Url) -> StatusListConfig;
    pub fn bits(self, bits: Bits) -> StatusListConfig;
    pub fn list_size(self, size: u32) -> StatusListConfig;
    pub fn open_lists(self, n: u32) -> StatusListConfig;
    pub fn close_threshold_percent(self, percent: u8) -> StatusListConfig;
    pub fn ttl(self, ttl: Duration) -> StatusListConfig;
    pub fn validity(self, validity: Duration) -> StatusListConfig;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusReference { pub list_id: ListId, pub idx: u32, pub uri: String }
impl StatusReference {
    /// `{"status_list": {"idx": <idx>, "uri": <uri>}}`
    pub fn to_json(&self) -> serde_json::Map<String, serde_json::Value>;
}

#[derive(Debug, Clone)]
pub struct SignedToken {
    pub format: TokenFormat,
    pub body: bytes::Bytes,         // JWT は UTF-8 の compact JWS、CWT はタグ付き COSE_Sign1
    pub issued_at: OffsetDateTime,
    pub cache_until: OffsetDateTime, // issued_at + ttl
}

/// Cheap to clone (an `Arc` inside).
#[derive(Clone)]
pub struct StatusListManager { /* Arc<Inner> */ }
impl StatusListManager {
    pub fn builder(config: StatusListConfig, store: Arc<dyn StatusListStore>, signer: Arc<dyn StatusListSigner>)
        -> StatusListManagerBuilder;
    pub fn uri(&self, id: &ListId) -> String;
    pub fn aggregation_uri(&self) -> String;
    pub async fn allocate(&self, context: EntryContext) -> Result<StatusReference, StatusListError>;
    pub async fn set_status(&self, id: &ListId, idx: u32, status: Status) -> Result<(), StatusListError>;
    pub async fn entry(&self, id: &ListId, idx: u32) -> Result<Option<Entry>, StatusListError>;
    /// At most 1000 entries.
    pub async fn find(&self, query: &EntryQuery) -> Result<Vec<Entry>, StatusListError>;
    pub async fn list_uris(&self) -> Result<Vec<String>, StatusListError>;
    /// `None` for an unknown list. Served from the cache until `cache_until`.
    pub async fn token(&self, id: &ListId, format: TokenFormat) -> Result<Option<SignedToken>, StatusListError>;
    #[cfg(feature = "axum")]
    pub fn router<S: Clone + Send + Sync + 'static>(&self) -> axum::Router<S>;
}

#[must_use]
pub struct StatusListManagerBuilder { /* ... */ }
impl StatusListManagerBuilder {
    pub fn clock(self, clock: Arc<dyn Clock>) -> StatusListManagerBuilder;
    pub fn build(self) -> Result<StatusListManager, ConfigError>;
}

// crates/status-list/src/error.rs
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    #[error("invalid status list base URL")]
    BaseUrl,              // https でない（localhost と 127.0.0.1 の http は可）、クエリかフラグメントがある
    #[error("invalid status list size")]
    ListSize,             // 8..=MAX_LEN でない、または size * bits が 8 の倍数でない
    #[error("invalid number of open status lists")]
    OpenLists,            // 1..=64 でない
    #[error("invalid status list close threshold")]
    CloseThreshold,       // 1..=90 でない
    #[error("invalid status list ttl")]
    Ttl,                  // 1 秒未満
    #[error("status list validity must be longer than ttl")]
    Validity,             // ttl 以下
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StatusListError {
    #[error("no status list entry at this index")]
    NotAllocated,                     // set_status の対象に記録がない
    #[error("an INVALID status cannot change")]
    Final,                            // INVALID の記録を変えようとした
    #[error("status does not fit in the bits of the list")]
    StatusTooLarge,                   // リストの bits に入らない値
    #[error("status list index out of range")]
    IndexOutOfRange,                  // idx >= リストの size
    #[error("unknown status list")]
    UnknownList,                      // set_status の対象のリストがない
    #[error("no free status list index found")]
    AllocationFailed,                 // 32 回試して空きが見つからない
    #[error("status list store failed: {0}")]
    Store(#[from] StoreError),
    #[error("status list token failed: {0}")]
    Token(#[from] TokenError),
    #[error("stored status list is inconsistent: {0}")]
    Encoding(#[from] EncodingError),  // ストアのデータが壊れていて StatusList::new／set が失敗した
}
```

`Duration` はすべて `std::time::Duration`。`bytes` は直接の依存として加える（T1 でワークスペースに `bytes = "1"` を追加）。

### 振る舞い

`allocate(context)`:

1. `store.lists()` から開いたリストを取り出す。`open_lists` 本より少なければ、足りない分だけ `NewList { id: ListId::random(), bits: config.bits, size: config.list_size, created_at: now }`
   を `create_list` する（別のプロセスと同時に作って本数が超えても構わない）。
2. 最大 32 回: 開いたリストを一様乱数で 1 本選び、`[0, size)` の一様乱数の idx で `try_allocate`。
   - `Allocated { used }`: `used * 100 > size * close_threshold_percent` なら `close_list` する。`StatusReference` を返す。
   - `Taken`: 次の試行へ。
   - `Closed`: そのリストを候補から外す。候補が空になったら手順 1 からやり直す（やり直しも 32 回に数える）。
3. 32 回で決まらなければ `AllocationFailed`。

- リストの bits と size はリストごとに保存した値を使う。`config` を変えても既存のリストは変わらない。
- 乱数は `rand::rng()`（OS の乱数で初期化された CSPRNG）。

`set_status(id, idx, status)`:

1. `store.snapshot` ではなく `store.lists()` でリストの bits と size を引く（なければ `UnknownList`）。
2. `idx >= size` なら `IndexOutOfRange`、`status.value() > bits.max_status()` なら `StatusTooLarge`。
3. `store.set_status` の `NotAllocated` と `Final` をそのままエラーにする。`Updated` なら、そのリストのキャッシュ（両形式）を消す。

`token(id, format)`:

1. キャッシュに `(id, format)` があり `now < cache_until` ならそれを返す。
2. `store.snapshot(id)`。`None` なら `Ok(None)`。
3. `StatusList::new(bits, size)` に非 VALID の状態を `set` し、`TokenClaims { uri: self.uri(id), issued_at: now, expires_at: now + validity, ttl, list, aggregation_uri: Some(aggregation_uri) }`
   で `build_jwt` か `build_cwt`。`now` はナノ秒を 0 にした値。
   `StatusList::new` や `set` の失敗（ストアのデータの破損）は `StatusListError::Encoding`。
4. `cache_until = issued_at + 秒に切り捨てた ttl`。キャッシュに入れて返す。キャッシュは `Mutex<HashMap<(ListId, TokenFormat), SignedToken>>`。生成中の重複は防がない。
   期限切れの要素は `token` が呼ばれたときにそのキーだけ置き換える。

`find(query)`: クエリのフィールドがすべて `None` なら空を返す（ストアを呼ばない）。`store.find(query, 1000)`。

`list_uris()`: `store.lists()` のすべて（閉じたものも）の `uri`。

### 設定

| キー | 型 | 既定値 | 意味 |
|---|---|---|---|
| `base_url` | `url::Url` | なし（必須） | URI の前半。末尾の `/` は除く |
| `bits` | `Bits` | `Bits::One` | 新しく作るリストの bits |
| `list_size` | `u32` | `1 << 20` | 新しく作るリストの要素数 |
| `open_lists` | `u32` | `4` | 並行して開いておくリストの数 |
| `close_threshold_percent` | `u8` | `50` | この割合を超えて使ったリストを閉じる |
| `ttl` | `Duration` | 5 分 | トークンの `ttl` と、キャッシュの期間 |
| `validity` | `Duration` | 24 時間 | トークンの `exp - iat` |

### 受け入れ条件

- [T3] 既定の設定で 1000 回 `allocate` すると、4 本のリストすべてに割り当てがあり、連続する 2 回の idx の差が 1 である回数は 10 回未満。
- [T3] `list_size(16)`、`open_lists(1)`、`close_threshold_percent(50)` で 9 回割り当てると最初のリストが閉じ、10 回目は新しいリストから割り当てられる。
  割り当てた (リスト, idx) に重複がない。
- [T3] `try_allocate` が常に `Taken` を返すストアでは 32 回で `AllocationFailed`。
- [T3] `set_status` で SUSPENDED にした後の `entry(..).status` が SUSPENDED。INVALID にした後に VALID を設定すると `Final`。
  [T3] 未割り当ての idx は `NotAllocated`、`idx >= size` は `IndexOutOfRange`、bits 1 のリストに SUSPENDED は `StatusTooLarge`、不明なリストは `UnknownList`。
- [T4] SUSPENDED にした後の `token` の JWT を復号するとその idx が 2。
- [T4] `token` を同じ時刻に 2 回呼ぶと `snapshot` は 1 回だけ呼ばれる。`set_status` の後と、時計を `ttl` 進めた後は再び呼ばれる。
- [T4] `token` の JWT の `iat`、`exp`、`ttl`、`sub`、`status_list.aggregation_uri` が設定どおり。不明なリストは `Ok(None)`。
- [T3] `find` は空のクエリで空、`subject` 指定で該当の記録だけを返す。
- [T3] `ConfigError` の各条件で `build` が失敗する。

## router

### 振る舞い

`router()` は `{base のパス}/status-lists` と `{base のパス}/status-lists/{list_id}` に `GET` を置く。README §4.3 の表のとおりに答える。

- 判定順: `list_id` が `ListId::parse` に通らない → 404、`time` クエリ → 501、`Accept` が合わない → 406、`token` が `None`（不明なリスト）→ 404、失敗 → 500、成功 → 200。
- Aggregation（`/status-lists`）は `Accept` も `time` も見ず、常に 200 の `application/json`（失敗は 500）。`Access-Control-Allow-Origin: *` だけを付け、`Cache-Control` と `Vary` は付けない。
- `time` の判定はクエリ文字列を `&` で分けて、`time` か `time=` で始まる項目があるか。
- `Accept` の解釈: ヘッダーが無いか空なら JWT。あれば `,` で分け、各項目の `;` より前を小文字にして前後の空白を除き、
  パラメーターに `q=0`（`q=0.0` なども、数値として 0）があれば飛ばす。残りを書かれた順に見て、
  `application/statuslist+jwt`、`application/*`、`*/*` なら JWT、`application/statuslist+cwt` なら CWT を選ぶ。
  どれも無ければ 406。q の値による並べ替えはしない。複数の `Accept` ヘッダーはカンマでつないだものとして扱う。
- `Cache-Control: max-age=<cache_until - now の秒、切り捨て、0 以上>`。
- 500 のログは `tracing::error!` で `Display` だけ。リスト ID は出してよい。
- gzip は rustdoc に、`tower_http::compression::CompressionLayer` を `router()` に重ねる例を書く（doctest は `ignore` ではなく、
  `tower-http` を dev-dependency にせずに済むよう `text` のコードブロックにする）。

### 受け入れ条件

- README §4.3 の各行（Accept なし、`*/*`、`application/*`、`+jwt`、`+cwt`、`text/html` → 406、`application/statuslist+cwt;q=0, */*` → JWT、
  `time` 付き → 501（`Accept: text/html` でも 501）、不明なリスト → 404、不正な形の `list_id` → 404、POST → 405、Aggregation）。
- リストの 200 に `Access-Control-Allow-Origin: *`、`Vary: Accept`、`Cache-Control: max-age=300`（時計を止めた状態で）が付く。
- Aggregation の 200 には `Access-Control-Allow-Origin: *` が付き、`Cache-Control` と `Vary` は付かない。
- `base_url = https://issuer.example/vc` のとき `/vc/status-lists/...` で答え、`/status-lists/...` は 404。
- ストアが失敗すると 500 で本文が空。
