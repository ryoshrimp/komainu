# Status List の確認器を komainu-status-list に移す

[README](README.md) の §4.4 の詳細。今の実装と規則は
[Wallet Attestation の status-check.md](../wallet-attestation/status-check.md) にあり、それを公開 API にして移す。
検証の規則（Status List Token の表）とキャッシュの規則は変えない。

## 公開インターフェース

既存の `komainu_status_list::StatusReference`（発行側の参照。`list_id` を持つ）とは別の型として、確認側の参照を
`StatusListRef` と名付ける。既存の `StatusReference` は変えない。

`crates/status-list/src/check.rs`（新規）に置き、crate のルートから公開する。

```rust
pub trait StatusListFetcher: Send + Sync + 'static {
    /// GETs `uri` with `Accept: application/statuslist+jwt` and returns the body.
    /// Does not parse or validate the body.
    fn fetch<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Result<String, StatusListFetchError>>;
}

// 変種と `#[error(..)]` は今の crates/application/src/port/status_list.rs の定義をそのまま移す
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StatusListFetchError { Forbidden, Timeout, Status(u16), TooLarge, Transport(String) }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusListRef { idx: u32, uri: String }
impl StatusListRef {
    /// `None` unless `uri` starts with `https://`.
    pub fn new(idx: u32, uri: impl Into<String>) -> Option<Self>;
    /// Reads `status.status_list.{idx, uri}` of a JWT's `status` claim. `None` when malformed.
    pub fn from_claim(status: &serde_json::Value) -> Option<Self>;
    pub fn idx(&self) -> u32;
    pub fn uri(&self) -> &str;
}

pub struct StatusListChecker { .. }   // Debug はキャッシュの件数だけ
impl StatusListChecker {
    pub fn new(fetcher: Arc<dyn StatusListFetcher>, max_cache: Duration) -> Self;
    pub async fn check(
        &self,
        scope: &str,
        reference: &StatusListRef,
        anchors: &TrustAnchors,
        now: OffsetDateTime,
    ) -> Result<Status, CheckError>;
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CheckError {
    #[error("status list fetch failed: {0}")]
    Fetch(#[source] StatusListFetchError),
    #[error("status list token rejected: {0}")]
    Token(&'static str),
    #[error("status index out of range")]
    IndexOutOfRange,
}
```

`BoxFuture` は crate の既存の `signer::BoxFuture`（`Pin<Box<dyn Future<Output = T> + Send + 'a>>`）を使う。
`komainu_application::port::BoxFuture` と同じ型なので、既存の fetcher の実装はそのまま当てはまる。

## データ

キャッシュは `Mutex<HashMap<(String, String), Entry>>`。キーは `(scope, uri)`（今の `(client_id, uri)` を一般化したもの）。
`Entry { list: StatusList, expires_at: OffsetDateTime }`、最大 1024 件、満杯なら期限の最も早いものを捨てる（今と同じ）。
ロックは `.await` をまたいで持たない（`check` の future が `Send` であるため）。

## 振る舞い

- `check` はキャッシュの期限内のリストがあればそれを使い、なければ `fetcher.fetch(uri)` → `verify_token` →
  キャッシュに入れる。時刻は呼び出し元が `now` で渡す（clock を持たない）。
- `verify_token` は今の `crates/application/src/client_attestation/status.rs` のもの（x5c の読み取り、
  `validate_chain(Basic)`、ES256/RS256、`typ: statuslist+jwt`、`sub` = URI、`iat`、`exp`、`ttl`、`status_list`）を移す。
  失敗の理由（固定の文字列）は `CheckError::Token` に入れる。x5c の読み取り（1〜10 枚）と `iat`・`exp` の数値の
  読み取りも小さな関数として一緒に移す。
- ログは出さない（`tracing` は optional のまま）。ログは呼び出し元が出す。

### application 側

- `crates/application/src/port/status_list.rs` は `pub use komainu_status_list::{StatusListFetcher, StatusListFetchError};`
  にする（`komainu_application::port::StatusListFetcher` のパスは残る）。
- `crates/application/src/client_attestation/status.rs` は `StatusListChecker`（status-list のもの）を持つ薄い包みにする:
  `parse_status` は `StatusListRef::from_claim` に、`check(client_id, uri, idx, anchors)` は
  `checker.check(client_id, &reference, anchors, clock.now())` に置き換え、結果を今と同じ形に写す。

| `check` の結果 | Wallet Attestation の扱い（今と同じ） |
|---|---|
| `Ok(Status::VALID)` | `CheckOutcome::Valid` |
| `Ok(その他)` | `CheckOutcome::NotValid` |
| `Err(IndexOutOfRange)` | `ClientAuthRejection::Invalid { reason: "attestation_status" }` |
| `Err(Fetch(_) \| Token(_))` | `warn` ログ（URI と理由）の後、`ClientAuthRejection::Unavailable { reason: "status_list_unavailable" }` |

- `crates/adapter-reqwest/src/status_list.rs` は `komainu_application::port` から使い続ける（変更は `use` だけで済む想定）。

## エラー

上の `CheckError`。

## 受け入れ条件

| ID | 条件 | テスト |
|---|---|---|
| S-1 | 有効な Status List Token で VALID・INVALID が読める | `crates/status-list/tests/check.rs`（新規） |
| S-2 | 2 回目の `check` は取得しない（キャッシュ）。期限後は取り直す。`scope` が違えば別に取る | 同上 |
| S-3 | アンカーに連ならない、`sub` の違い、期限切れ、`typ` の違いは `CheckError::Token` | 同上 |
| S-4 | 取得の失敗は `CheckError::Fetch`、範囲外の idx は `IndexOutOfRange` | 同上 |
| S-5 | `StatusListRef::from_claim` が https 以外と壊れた値を拒む | 単体テスト |
| S-6 | 既存の Wallet Attestation のテストが変更なしで通る | `crates/application/tests/wallet_attestation.rs`、`crates/komainu/tests/wallet_attestation.rs` |

## 実装メモ

- `crates/status-list/Cargo.toml` の dev-dependencies に `komainu-jose = { workspace = true, features = ["test-util"] }`
  を足す（新しい依存ではない）。
- application の `status.rs` にある単体テストは、status-list 側に移せるものは移し、写し方（上の表）のテストを残す。
- `Status` は既存の `komainu_status_list::Status`。
