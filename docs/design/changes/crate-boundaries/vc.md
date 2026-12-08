# VC 側の crate

[README](README.md) のうち、`komainu-vci`、`komainu-status-list`、`komainu-vc-postgres`、`komainu-vc-http` を扱う。
型は Rust の記法で書く。ここに書かない公開項目は今のまま残す。

## 1. komainu-vci

- 責務: OID4VCI のメタデータ・Nonce・Credential Offer・Credential の発行（Deferred と Notification を含む）の処理。HTTP の入口（axum）と永続化の実装（sqlx）は持たない
- 配置: `crates/vci/`
- 関連要件: F-5、F-8、F-9、F-10、N-1

### 1.1 feature

```toml
[features]
# QR code (SVG) of a Credential Offer URI.
qr = ["dep:qrcode"]
# `mso_mdoc` Credentials (ISO/IEC 18013-5 mdoc): `MdocSigner` and the `mso_mdoc` format.
mdoc = ["dep:komainu-mdoc", "dep:komainu-cose"]
# Token Status List entries for every Credential (`CredentialEndpointBuilder::status_list`)
# and the status check of key attestations.
status-list = ["dep:komainu-status-list"]
# `conformance`: the store conformance tests (for store implementations). Not for production use.
test-util = ["dep:tokio"]   # tokio は optional の通常の依存（features = ["rt"]）。T3〜T6 は ["credential-endpoint", "dep:tokio"]
```

- 既定の feature はない。`test-util` は T3 で足す（§3.6）。
- 今の `credential-endpoint` と `credential-offer` の中身（`CredentialEndpoint`、`CredentialEndpointBuilder`、`IssuanceStore`、`InMemoryIssuanceStore`、`CredentialOfferEndpoint`、`CredentialOfferStore`、`InMemoryCredentialOfferStore` など）は feature なしで使える。`#[cfg(feature = "credential-endpoint")]`、`#[cfg(feature = "credential-offer")]` と、それに対応する `doc(cfg(...))` を消す。
- `komainu-sd-jwt` と `tracing` は必須の依存になる。`axum`、`sqlx`、`komainu-resource-server` は依存から消える（`axum` と `komainu-resource-server` は T5、`sqlx` は T3）。
- `[[test]]` の `required-features` を新しい feature 名に直す（`credential-endpoint` だけを求めていたテストは `required-features` を消す）。
- T6 の前（T3〜T5）は `credential-endpoint`、`credential-offer`、`mso-mdoc` の名前を残し、T6 でまとめて変える。

### 1.2 再エクスポートの変更

| 今 | 変更後 | タスク |
|---|---|---|
| `pub use komainu_resource_server::{BearerLayer, Clock, SystemClock, VerifiedToken}` | 消す。`Clock`・`SystemClock` は自前のもの（§1.3）を `pub use` する。`BearerLayer` は `komainu_vc_http::BearerLayer` で使う（§4.1） | T4（`Clock`・`SystemClock`）、T5（残り） |
| `pub use komainu_mdoc as mdoc`（`mso-mdoc`） | 消す。facade では `komainu::mdoc`、単体では `komainu-mdoc` を依存に入れる | T7 |
| `pub use komainu_status_list as status_list`（`status-list`） | 消す。facade では `komainu::status_list` | T7 |
| `PostgresIssuanceStore`、`PostgresCredentialOfferStore` | 消す。`komainu_vc_postgres` へ（§3） | T3 |

`pub use komainu_jose::{VerifyingKey, CertificateChain, SigningKey}` と `pub use url::Url` は、公開のシグネチャに出てくる型なので残す。

### 1.3 HTTP を使わない入口

`komainu-vc-http` が使う入口。利用者が axum 以外の HTTP フレームワークで組み込むときにも使う。新規のファイルは `src/clock.rs`、`src/token.rs`、`src/response.rs`。

```rust
// src/clock.rs
/// The time source of the Credential Endpoint (proof `iat`, transaction and notification lifetimes).
pub trait Clock: Send + Sync + 'static {
    fn now(&self) -> time::OffsetDateTime;
}
/// `OffsetDateTime::now_utc()`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;
impl Clock for SystemClock { /* now_utc */ }
```

`CredentialEndpointBuilder::clock` の引数は `Arc<dyn komainu_vci::Clock>` になる。`komainu_resource_server::Clock` とは別の trait である（README §2.2）。

```rust
// src/token.rs
/// The verified access token of a request, as the issuer needs it. Built by the HTTP layer
/// (`komainu-vc-http` builds it from `komainu_resource_server::VerifiedToken`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AccessToken {
    /// `client_id` of the token.
    pub client_id: String,
    /// `sub` of the token, when it has one (none for client credentials).
    pub subject: Option<String>,
    /// The scopes of the token.
    pub scopes: std::collections::BTreeSet<String>,
    /// `authorization_details` of the token, as JSON objects.
    pub authorization_details: Vec<serde_json::Map<String, serde_json::Value>>,
}

impl AccessToken {
    pub fn new(client_id: impl Into<String>) -> Self;
    pub fn with_subject(self, subject: impl Into<String>) -> Self;
    pub fn with_scopes(self, scopes: impl IntoIterator<Item = impl Into<String>>) -> Self;
    pub fn with_authorization_details(self, details: Vec<serde_json::Map<String, serde_json::Value>>) -> Self;
}
```

- `CredentialDataRequest::token` の型は `&'a AccessToken` になる（今は `&'a VerifiedToken`）。`CredentialDataRequest::new` の引数も同じ。
- `VerifiedToken` にあって `AccessToken` にない項目（`audiences`、`expires_at`、`confirmation`）は、今の vci が使っていないので持たない。

```rust
// src/response.rs
/// The largest request body the Credential, Deferred Credential and Notification Endpoints
/// read (64 KiB, also the largest decrypted JWE plaintext).
pub const MAX_REQUEST_BYTES: usize = 65_536;

/// A request to the Credential, Deferred Credential or Notification Endpoint.
#[derive(Debug, Clone, Copy)]
pub struct EndpointRequest<'a> {
    /// The `Content-Type` header, when present and `HeaderValue::to_str` succeeds (visible
    /// ASCII only), as today.
    pub content_type: Option<&'a str>,
    /// The body. `None` when it was longer than `MAX_REQUEST_BYTES` or could not be read.
    /// A `Some` longer than `MAX_REQUEST_BYTES` is treated like `None`.
    pub body: Option<&'a [u8]>,
}

/// What an endpoint answers. The HTTP layer adds `Cache-Control: no-store` to every variant
/// (today `no_store` wraps both the success and the error answers, the 403 included).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EndpointResponse {
    /// 200, 202 or 204 with this body.
    Success { status: u16, body: ResponseBody },
    /// 400 with `{"error":"<error>"}` (`application/json`).
    BadRequest { error: &'static str },
    /// 403 `insufficient_scope`; the HTTP layer answers as `BearerLayer` does for these scopes
    /// (an empty list for a token whose `authorization_details` select nothing).
    InsufficientScope { scopes: Vec<String> },
    /// 503 with no body: the status list of a key attestation could not be fetched or verified.
    ServiceUnavailable,
    /// 500 with no body. The cause was already logged.
    Internal,
}

/// The body of a successful answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResponseBody {
    /// No body (204).
    Empty,
    /// `application/json` (the exact `Content-Type` the endpoint uses today).
    Json(String),
    /// `application/jwt`: an encrypted response.
    Jwt(String),
}
```

`CredentialEndpoint` に足すメソッド:

```rust
impl CredentialEndpoint {
    /// OID4VCI section 8. `POST` at `paths().credential`.
    pub async fn credential(&self, token: &AccessToken, request: EndpointRequest<'_>) -> EndpointResponse;
    /// Section 9. `POST` at `paths().deferred`.
    pub async fn deferred_credential(&self, token: &AccessToken, request: EndpointRequest<'_>) -> EndpointResponse;
    /// Section 11. `POST` at `paths().notification`.
    pub async fn notification(&self, token: &AccessToken, request: EndpointRequest<'_>) -> EndpointResponse;
    /// The paths of the endpoints the metadata declares.
    pub fn paths(&self) -> EndpointPaths;
}

#[derive(Debug, Clone, PartialEq, Eq)]
// src/credential/endpoint.rs（`pub use` で `komainu_vci::EndpointPaths`）
#[non_exhaustive]
pub struct EndpointPaths {
    pub credential: String,
    pub deferred: Option<String>,
    pub notification: Option<String>,
}
```

- 判定の順序と結果は今の `Inner::serve`、`serve_deferred`、`serve_notification` と同じにする。とくに `Content-Type` の検査は本文の長さより先に行う（`body: None` で `Content-Type` も不正なら、今と同じく `Content-Type` の側のエラーになる）。本文が `None` のときの結果は今の `to_bytes` の失敗と同じ（Credential と Deferred は `invalid_credential_request`、Notification は `invalid_notification_request`）。
- `require_scopes` で拒否していた箇所は、`komainu-vci` が自分で判定する。条件は今の `Authenticated::require_scopes` と同じで、`scope` が RFC 6749 §3.3 の scope-token の文字（`0x21`、`0x23..=0x5B`、`0x5D..=0x7E`、空でない）だけからなり、かつ `token.scopes` に含まれるときに通す。通さないときは `InsufficientScope { scopes: vec![scope.clone()] }` を返す。文字の判定は `komainu-vci` の非公開の関数として持つ（`komainu_resource_server::challenge::is_scope_token` と同じ式）。`insufficient_scope(&[])` の箇所は `InsufficientScope { scopes: vec![] }` を返す。
- 500 のときのログ（`tracing::error!(%cause, "credential issuance failed")`）は今のまま `komainu-vci` が出す。

ほかの部品に足すメソッド:

```rust
impl CredentialIssuerMetadata {
    /// The bytes served at `well_known_path()`: `serde_json::to_vec` of the metadata with the
    /// `jwks` of `credential_request_encryption` filled in (the same bytes as today; not through
    /// `serde_json::Value`, which would reorder the keys).
    pub async fn document_bytes(&self) -> Result<Vec<u8>, DecryptionKeyError>;
}

impl CredentialOfferEndpoint {
    /// The path the offers are served under (`{path}/{id}`).
    pub fn path(&self) -> &str;
    /// The JSON of the offer `id`. `Ok(None)` for an unknown or expired id and for an id that is
    /// not 22 characters of base64url of 16 bytes.
    pub async fn offer_json(&self, id: &str) -> Result<Option<String>, CredentialOfferStoreError>;
}
```

- 既存の `CredentialIssuerMetadata::document()`（`serde_json::Value` を返す）は今のまま残す。
- `NonceIssuer::issue` と `CredentialIssuerMetadata::nonce_endpoint` はすでに公開なので、Nonce Endpoint はそれだけで組める。
- `JwtVcIssuerMetadata` は `Serialize` を実装しているので、HTTP 層は `serde_json::to_vec(&metadata)` で今と同じ本文を作れる。`well_known_path` も公開済みなので、足すメソッドはない。

T4 では `komainu-vci` の各 `router` メソッドの中身を、上の入口を呼んで axum の応答に写す形に書き直す。T5 でその写し替えを `komainu-vc-http` に移し、`router` メソッドを消す。

### 1.4 エラー

新しいエラー型はない。`EndpointResponse` は応答の内容であって `Result` ではない（HTTP の応答をそのまま表すため）。

### 1.5 受け入れ条件

- `komainu-vci` を feature なしで依存に入れたとき、`cargo tree` に `axum`、`sqlx`、`reqwest`、`qrcode`、`komainu-resource-server` が出ない。
- 自前の `HeaderMap` も axum も使わずに、`CredentialEndpoint::credential` に `content_type: Some("application/json")` と正しい本文を渡すと、`Success { status: 200, body: ResponseBody::Json(_) }` が返る（`crates/vci/tests/credential.rs` に HTTP を使わないテストを 1 件足す）。
- 本文が `MAX_REQUEST_BYTES` を超えたリクエスト（`body: None`）に `BadRequest { error: "invalid_credential_request" }` が返る。

## 2. komainu-status-list

- 責務: Token Status List の型・符号化、発行側の `StatusListManager`、検証側の `StatusListChecker`。HTTP と DB を持たない
- 配置: `crates/status-list/`
- 関連要件: F-1、F-3、N-1

変更:

- feature `axum`、`postgres`、`pg-tests` を消す。`[features]` の節がなくなる。`axum`、`sqlx`、`tracing` の依存を消す（`tracing` は `router.rs` だけが使っている）。
- `src/router.rs` を消し、中身を `komainu-vc-http` の `src/status_list.rs` に移す（§4）。
- `src/postgres.rs` と `migrations/` を `komainu-vc-postgres` に移す（§3）。
- `StatusListManager::base_path` と `StatusListManager::now` を `pub(crate)` から `pub` にし、doc コメントを付ける（`komainu-vc-http` が使う）。

```rust
impl StatusListManager {
    /// The path part of the configured base URI, without a trailing `/`. The lists are served at
    /// `{base_path}/status-lists/{list_id}`.
    pub fn base_path(&self) -> String;
    /// The current time of the manager's clock.
    pub fn now(&self) -> OffsetDateTime;
}
```

- `tests/router.rs` を `crates/vc-http/tests/status_list_router.rs` に（T5）、`tests/postgres.rs` を `crates/vc-postgres/tests/status_list.rs` に（T3）移す。
- feature `test-util` と `conformance` モジュールを足す（§3.6、T3）。

受け入れ条件:

- `cargo tree -p komainu-status-list --all-features -e normal` に `axum`、`sqlx`、`tracing` が出ない。

## 3. komainu-vc-postgres

- 責務: `komainu-vci` の `IssuanceStore`・`CredentialOfferStore` と、`komainu-status-list` の `StatusListStore` の Postgres 実装、およびそのマイグレーション。HTTP は持たない
- 配置: `crates/vc-postgres/`
- 関連要件: F-1、F-2

### 3.1 Cargo.toml

```toml
[package]
name = "komainu-vc-postgres"
description = "PostgreSQL stores for komainu-vci and komainu-status-list"
# version, edition, license, repository は workspace から

[features]
# `PostgresIssuanceStore` and `PostgresCredentialOfferStore`.
vci = ["dep:komainu-vci"]
# `PostgresStatusListStore`.
status-list = ["dep:komainu-status-list"]
# Tests against a Postgres in Docker. Also enables `vci` and `status-list`.
pg-tests = ["vci", "status-list"]

[dependencies]
komainu-vci = { workspace = true, optional = true }
komainu-status-list = { workspace = true, optional = true }
sqlx.workspace = true
serde_json.workspace = true
time.workspace = true
thiserror.workspace = true   # 使うなら

[dev-dependencies]
tokio = { workspace = true, features = ["macros", "rt-multi-thread"] }
testcontainers-modules.workspace = true
komainu-vci = { workspace = true, features = ["test-util"] }
komainu-status-list = { workspace = true, features = ["test-util"] }
komainu-jose = { workspace = true, features = ["test-util"] }   # 移すテストが使うなら

[lints]
workspace = true

[[test]]
name = "vci"
required-features = ["pg-tests"]
[[test]]
name = "status_list"
required-features = ["pg-tests"]
```

依存は移す元のファイルが実際に使うものに合わせる（上は目安）。ルートの `Cargo.toml` の `members` と `[workspace.dependencies]` に足す。

### 3.2 公開インターフェース

```rust
// feature vci
pub struct PostgresIssuanceStore;          // 今の komainu_vci::PostgresIssuanceStore をそのまま移す
pub struct PostgresCredentialOfferStore;   // 今の komainu_vci::PostgresCredentialOfferStore をそのまま移す
// feature status-list
pub struct PostgresStatusListStore;        // 今の komainu_status_list::PostgresStore を改名して移す
```

- 各型のメソッド（3 つとも `new(pool: PgPool)` と `migrate(&self) -> Result<(), MigrateError>`、`PostgresIssuanceStore` と `PostgresCredentialOfferStore` は `delete_expired(...)` も）と trait の実装、`Debug` は今のまま。
- `PostgresStore` を `PostgresStatusListStore` に改名するのは、1 つの crate に複数の store が並ぶためである。
- 今の `PostgresCredentialOfferStore` は `postgres` と `credential-offer` の両方が要るが、移動後は `vci` だけで使える（`credential-offer` の中身は T6 で feature なしになるが、T3 の時点では `komainu-vci/credential-offer` を `vci` feature が有効にする）。
- T3 の時点の `vci` feature は `["dep:komainu-vci", "komainu-vci/credential-endpoint", "komainu-vci/credential-offer"]`、T6 で `["dep:komainu-vci"]` に直す。

### 3.3 データ

- マイグレーションの SQL を `crates/vc-postgres/migrations/vci/0001_issuance.sql`、`migrations/vci/0002_credential_offers.sql`、`migrations/status-list/0001_status_list.sql` に `git mv` する。中身は変えない（sqlx は適用済みのマイグレーションのチェックサムを照合するため）。
- `src/migrations.rs` に、今の `komainu_vci::migrations::migrator()`（履歴テーブル `_komainu_vci_migrations`、版 1 と 2）と、今の `komainu_status_list::PostgresStore::migrate` の中の migrator（履歴テーブル `_komainu_status_list_migrations`）を移す。版・名前・`MigrationType`・履歴テーブル名を変えない。
- 版 2（credential_offers）を feature によらず同じ履歴に入れる今の扱い（`crates/vci/src/migrations.rs` の doc コメント）を保つ。

### 3.4 振る舞い

移動だけで、SQL・トランザクション・エラーの写し方は変えない。移す元が `komainu-vci` の `pub(crate)` の項目を使っているときは、その項目を `pub` にして doc コメントを付ける（外部の store の実装者も同じものが要るため）。今のところ store は公開 API（`IdHash::as_bytes`・`from_bytes`、`Bits::new` など）だけを使っている。

### 3.5 受け入れ条件

- F-1、F-2（README §2.3）。
- F-2 の確かめ方: `crates/vc-postgres/tests/vci.rs` に、版 1 と 2 を適用済みの履歴テーブル（`_komainu_vci_migrations` に版 1・2 の行と、移動前と同じチェックサム）を持つ DB に対して `PostgresIssuanceStore::migrate` が成功し、行数が 2 のままであるテストを置く。チェックサムは `Migrator` から取らず、移動前の SQL ファイルの SHA-384 をテストに定数で書く。status-list も同じ形で `tests/status_list.rs` に置く。
- `komainu-vci` と `komainu-status-list` の `Cargo.toml` に `sqlx` がない。

### 3.6 適合性テスト

今は store の適合性テストを各 crate の `tests/common/` に置き、メモリ版と Postgres 版のテストが共有している（`crates/vci/tests/common/store.rs` の `store_conformance`、`crates/status-list/tests/common/conformance.rs` の `store_conformance`）。Postgres 版が別の crate に移るので、これを公開の関数にする（`komainu-testkit` の `run_store_conformance` と同じ考え方。外部の store 実装者も使える）。

```rust
// komainu-vci: lib.rs に `#[cfg(feature = "test-util")] pub mod conformance;`、中身は src/conformance.rs
// komainu_vci::conformance::run_issuance_store_conformance
/// Runs every case against `store` and panics, naming the failed cases, when any fails.
/// Give a fresh, empty store. Must run inside a Tokio runtime (cases spawn tasks).
pub async fn run_issuance_store_conformance(store: Arc<dyn IssuanceStore>);

// komainu-status-list: lib.rs に `#[cfg(feature = "test-util")] pub mod conformance;`、中身は src/conformance.rs
// komainu_status_list::conformance::run_store_conformance
/// Runs every case against `store` and panics, naming the failed cases, when any fails.
/// Give a fresh, empty store. Must run inside a Tokio runtime (cases spawn tasks).
pub async fn run_store_conformance(store: Arc<dyn StatusListStore>);
```

- 今のケースは `tokio::spawn` を使うので、両 crate に `tokio = { workspace = true, features = ["rt"], optional = true }` を通常の依存として足し、`test-util` で有効にする（`komainu-status-list` は `test-util = ["dep:tokio"]`）。

- 中身は今の `store_conformance` を移す。ケースの内容は変えない。補助の関数（`now`、`id`、`pending`、`issued` など）は `conformance` モジュールの非公開の関数にする。メモリ版のテストや今の `crates/vci/tests/postgres.rs` が補助の関数を直接使っていれば、使う側のテスト（`crates/vci/tests/store.rs`、`crates/vc-postgres/tests/vci.rs` など）に必要なものだけ写す。Postgres のコンテナを起動する `tests/common/postgres.rs` も `crates/vc-postgres/tests/common/` に写す。
- `#![deny(missing_docs)]` に従い doc コメントを付け、`#[cfg_attr(docsrs, doc(cfg(feature = "test-util")))]` を付ける。
- メモリ版（`crates/vci/tests/store.rs`、`crates/status-list/tests/memory.rs`）と `crates/vc-postgres/tests/{vci,status_list}.rs` がこの関数を呼ぶ。`crates/vci/tests/common/store.rs` と `crates/status-list/tests/common/conformance.rs` は、ほかに使うものがなければ消す。
- 自分自身を `test-util` 付きで dev-dependency にする形は取らず、メモリ版のテストの `[[test]]` に `required-features = ["test-util"]`（vci は T6 まで `["credential-endpoint", "test-util"]`）を付ける。CI の `features` ジョブの `--all-features` と、ワークスペース全体の `cargo nextest run --workspace --features pg-tests`（`komainu-vc-postgres` の dev-dependency が `test-util` を有効にし、feature の統合で有効になる）で走る。

## 4. komainu-vc-http

- 責務: VC のエンドポイントの axum の `Router` を作る。処理は `komainu-vci`・`komainu-status-list` の公開 API に任せ、HTTP の写し替え（本文の読み取り、ヘッダー、状態コード）だけを持つ
- 配置: `crates/vc-http/`
- 関連要件: F-3、F-4

### 4.1 Cargo.toml と公開インターフェース

```toml
[package]
name = "komainu-vc-http"
description = "axum routers for komainu-vci and komainu-status-list"

[features]
# `status_list_router`.
status-list = ["dep:komainu-status-list", "komainu-vci/status-list"]

[dependencies]
komainu-vci.workspace = true      # T5 から T6 までは features = ["credential-endpoint", "credential-offer"]
komainu-resource-server = { workspace = true, default-features = false }
komainu-status-list = { workspace = true, optional = true }
axum.workspace = true
serde_json.workspace = true
tracing.workspace = true
time.workspace = true

[dev-dependencies]
# 移すテストが `use` している crate のうち vc-http の通常の依存にないもの（vci の通常の依存の url・sha2・serde・komainu-cose なども含む）。下は目安
komainu-vci = { workspace = true, features = ["mdoc", "qr"] }   # T6 までは ["mso-mdoc", "qr"]
komainu-jose = { workspace = true, features = ["test-util"] }
komainu-mdoc.workspace = true
komainu-cose.workspace = true
komainu-sd-jwt.workspace = true
url.workspace = true
sha2.workspace = true
serde.workspace = true
tower = { workspace = true, features = ["util"] }
tokio = { workspace = true, features = ["macros", "rt-multi-thread"] }
http-body-util.workspace = true
base64.workspace = true

[lints]
workspace = true
```

```rust
pub use komainu_resource_server::BearerLayer;

/// `GET` (and `HEAD`) at `metadata.well_known_path()`.
/// 200 with `Content-Type: application/json;charset=UTF-8`, `Cache-Control: public, max-age=3600`
/// and `Access-Control-Allow-Origin: *`; 500 with `Cache-Control: no-store` when the document
/// cannot be built (logged).
pub fn metadata_router<S>(metadata: &CredentialIssuerMetadata) -> Router<S>
where S: Clone + Send + Sync + 'static;

/// `GET` (and `HEAD`) at `metadata.well_known_path()` (`/.well-known/jwt-vc-issuer...`).
/// 200 with `Content-Type: application/json;charset=UTF-8`, `Cache-Control: public, max-age=3600`
/// and `Access-Control-Allow-Origin: *`.
pub fn jwt_vc_issuer_router<S>(metadata: &JwtVcIssuerMetadata) -> Router<S>
where S: Clone + Send + Sync + 'static;

/// `POST` at the metadata's `nonce_endpoint`; a router with no route when it has none.
pub fn nonce_router<S>(nonces: &NonceIssuer, metadata: &CredentialIssuerMetadata) -> Router<S>
where S: Clone + Send + Sync + 'static;

/// `GET {offers.path()}/{id}`.
pub fn credential_offer_router<S>(offers: &CredentialOfferEndpoint) -> Router<S>
where S: Clone + Send + Sync + 'static;

/// `POST` at the Credential Endpoint, and at the Deferred Credential and Notification Endpoints
/// when the metadata declares them, behind `bearer`.
pub fn credential_router<S>(endpoint: &CredentialEndpoint, bearer: BearerLayer) -> Router<S>
where S: Clone + Send + Sync + 'static;

/// `GET {base path}/status-lists/{list_id}` and `GET {base path}/status-lists`.
#[cfg(feature = "status-list")]
pub fn status_list_router<S>(manager: &StatusListManager) -> Router<S>
where S: Clone + Send + Sync + 'static;
```

各関数の doc コメントは、移す元の `router` メソッドの doc コメント（応答の状態コード・ヘッダーの説明、`nonce_router` と `metadata_router` を一緒に `merge` する注意、`status_list_router` の圧縮の例）を引き継ぐ。

### 4.2 振る舞い

- `credential_router`: `Authenticated` の `token()` から `komainu_vci::AccessToken` を作り（`client_id`、`subject`、`scopes`、`authorization_details` を写す）、`Content-Type` と本文を `EndpointRequest` にする。本文は `axum::body::to_bytes(body, komainu_vci::MAX_REQUEST_BYTES)` で読み、失敗なら `body: None`。`EndpointResponse` を次のように写す。
  - `Success { status, body }`: その状態コード。`Json` は今の `JSON_CONTENT_TYPE`、`Jwt` は `application/jwt`、`Empty` は本文なし
  - `BadRequest { error }`: 400、`{"error":"<error>"}`
  - `InsufficientScope { scopes }`: `Authenticated::insufficient_scope(&scopes.iter().map(String::as_str).collect::<Vec<_>>())`（引数は `&[&str]`）の `BearerRejection` を応答にする
  - `Internal`: 500、本文なし
  - すべての応答（`InsufficientScope` の 403 も）に `Cache-Control: no-store` を付ける（今の `no_store` と同じ）
- `metadata_router`、`jwt_vc_issuer_router`、`nonce_router`、`credential_offer_router`、`status_list_router` は、移す元の処理（`metadata.rs` の `response`、`jwt_vc_issuer.rs` の `router`、`metadata.rs` と `jwt_vc_issuer.rs` が共有する `json_response`、`nonce.rs` の `nonce_response`、`offer/endpoint.rs` の `serve`、`status-list` の `router.rs`）をそのまま移し、`komainu-vci`・`komainu-status-list` の公開 API（§1.3、§2）を呼ぶ形にする。
- `Content-Type` の定数（`JSON_CONTENT_TYPE` など）が `komainu-vci` の `pub(crate)` にあるときは、`komainu-vc-http` に同じ値の定数を持つ（公開しない）。

### 4.3 テスト

- `crates/vci/tests/` のうち `.router` を使う `credential.rs`、`deferred.rs`、`encryption.rs`、`jwt_vc_issuer.rs`（`m.router::<()>()` の形）、`key_attestation.rs`、`mdoc.rs`、`metadata.rs`、`notification.rs`、`offer.rs`、`status_list.rs` を `crates/vc-http/tests/` に同じ名前で移す。ファイルの中で HTTP を使わないテスト（router を呼ばないもの）は `crates/vci/tests/` の同じ名前のファイルに残す。
- `crates/vci/src/nonce.rs` の `#[cfg(test)]` のうち `nonce_response` と `router` を確かめるテストは、`crates/vc-http/src/nonce.rs` の `#[cfg(test)]` に移す。
- `crates/status-list/tests/router.rs` を `crates/vc-http/tests/status_list_router.rs` に移す。
- 移したテストの `#[cfg(feature = ...)]` を次のように直す（vc-http には `credential-endpoint`・`mso-mdoc` がなく、残すと `unexpected_cfgs` で落ちるか分岐が入れ替わる）。
  - ファイル先頭の `#![cfg(feature = "credential-endpoint")]` は消す。
  - `#[cfg(feature = "mso-mdoc")]` は消して中身を常に有効にし、`#[cfg(not(feature = "mso-mdoc"))]` の側（`crates/vci/tests/credential.rs` の 585 行目付近）は消す。vc-http の dev-dependency で `komainu-vci/mdoc` が常に有効なので、今 CI の `--all-features` 相当で走っている側の期待値を残すことになる。
  - `#[cfg(feature = "status-list")]` は vc-http の feature `status-list` の cfg としてそのまま残す（意味が同じ）。
- 移した結果 vci 側に何も残らないファイル（`mdoc.rs`、`offer.rs` など）は、vci の `Cargo.toml` の `[[test]]` の項目も消す。
- 移したテストが `komainu_vci::mdoc::…`・`komainu_vci::status_list::…` を使っていれば、`komainu_mdoc::…`・`komainu_status_list::…` に書き換える（T7 で vci の再エクスポートを消すため）。
- doc の例（`crates/vci/src/metadata.rs`、`crates/vci/src/jwt_vc_issuer.rs` の `axum::Router` と `.router()` を使う例、`crates/vci/README.md` と `crates/status-list/README.md` の例）は、`komainu_vc_http` の関数の doc と `crates/vc-http/README.md` に移す。vci と status-list の側には、HTTP の入口は `komainu-vc-http` にあると一文書く。
- 移したテストの組み立ての呼び出し（`metadata.router()` → `komainu_vc_http::metadata_router(&metadata)` など）だけを変え、期待値は変えない。
- テストが使う fixtures（`crates/vci/tests/fixtures/`、`crates/status-list/tests/fixtures/`）と `common/` は、`crates/vc-http/tests/` に必要なものだけ写す。crate の外のパスを参照しない（公開時のパッケージに含まれないため。#175 と同じ扱い）。
- `[[test]]` の `required-features`: `mdoc.rs` は `komainu-vci/mdoc`（T6 の前は `komainu-vci/mso-mdoc`）が要るので、`komainu-vc-http` の dev-dependency に `komainu-vci = { workspace = true, features = ["mdoc", "qr"] }` を入れて必須にする。`status_list.rs` と `status_list_router.rs` は `required-features = ["status-list"]`。

### 4.4 受け入れ条件

- F-3、F-4（README §2.3）。
- `cargo tree -p komainu-vc-http --all-features -e normal` に `sqlx`、`reqwest` が出ない。

### 4.5 実装メモ

- `komainu-vc-http` の `credential_router` は `komainu-resource-server` の `Authenticated` extractor を使う。`BearerLayer` は利用者が組み立てて渡す（今の `CredentialEndpoint::router(bearer)` と同じ）。
- `komainu-server`（`src/credential_issuer.rs` の `router` の組み立て）と facade の examples・tests の `.router(...)` の呼び出しを、T5 で `komainu_vc_http::*_router(...)` に替える。
