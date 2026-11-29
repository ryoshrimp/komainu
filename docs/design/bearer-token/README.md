# Bearer トークンヘルパー（RFC 6750）設計書

- 状態: レビュー済み
- 最終更新: 2026-11-29
- 関連: [Issue #11](https://github.com/ryoshrimp/komainu/issues/11)、[Issue #30](https://github.com/ryoshrimp/komainu/issues/30)（RFC 7591 / 7592 / 9728。本書の部品を使う）、[RFC 6750](https://www.rfc-editor.org/rfc/rfc6750)（Bearer Token Usage）、[RFC 9728 §5.1](https://www.rfc-editor.org/rfc/rfc9728#section-5.1)（`resource_metadata` 属性）、[RFC 9700 §4.10.2](https://www.rfc-editor.org/rfc/rfc9700)、[MCP Authorization](https://modelcontextprotocol.io/specification/latest/basic/authorization)、[Resource Indicators 設計書](../resource-indicators/README.md)、[ライブラリファサード設計書](../library-facade/README.md)

## 1. 概要

komainu が発行したアクセストークンを、リソースサーバー（RS）が RFC 6750 に沿って受け取って確かめるためのヘルパーを、新しい crate `komainu-bearer` として提供する。

- axum のレイヤー（tower の `Layer`）が、`Authorization: Bearer` ヘッダーからトークンを取り出す。設定で有効にしたときだけフォームボディからも取り出す。取り出したトークンを差し替え可能な検証 trait で確かめ、audience に自分の Resource URI が含まれることを必ず確かめる。結果は extensions に入れる。
- ハンドラはエクストラクタ `Authenticated` で結果を受け取り、`require_scopes` で必要な scope を確かめる。
- 失敗すると、RFC 6750 §3 の `WWW-Authenticate: Bearer` 付きの 400、401、403 を返す。RFC 9728 の `resource_metadata` 属性も付けられる。
- 同じプロセスで `TokenService::verify_access_token` を呼ぶ検証の実装を `komainu-http` に置く。このため `AccessTokenInfo` に audience を足す。

## 2. 要件

### 2.1 利用者と目的

| 利用者 | 目的 |
|---|---|
| komainu を組み込んだアプリの開発者（AS と RS が同じプロセス・DB） | 自分の API を、komainu が発行したアクセストークンで守る |
| 別プロセスの RS の開発者（将来） | 同じレイヤーとエクストラクタのまま、検証の実装を Introspection（RFC 7662）や JWT（RFC 9068）に替える |
| komainu の開発者（#30 の RFC 7591 / 7592） | `registration_access_token` の取り出しと §3 のエラー応答に、同じ低レベル部品を使う |
| MCP クライアント | 401 の `WWW-Authenticate` から、保護リソースメタデータの URL（`resource_metadata`）を見つける |

### 2.2 スコープ

やること:

- 新しい crate `crates/bearer`（パッケージ名 `komainu-bearer`）。内容は §4.1 の公開 API 全部
- RFC 6750 §2.1（`Authorization` ヘッダー）と §2.2（フォームボディ。設定で有効にしたときだけ）の取り出し
- RFC 6750 §3 のエラー応答と `WWW-Authenticate: Bearer` ヘッダー（属性 `realm`、`error`、`error_description`、`scope`）、RFC 9728 の `resource_metadata` 属性
- audience の検査（必須）と、ハンドラ側での scope の検査
- `komainu-application` の `AccessTokenInfo` への `audiences` の追加
- `komainu-http` の `TokenServiceVerifier`（同じプロセスの検証の実装）、ファサード `komainu` からの再エクスポート、例 `crates/komainu/examples/resource_server.rs`
- チェックリスト `docs/security/rfc6750.md`（新規）、README、CHANGELOG、`crates/bearer/README.md`、`scripts/release.py` の `ORDER` の更新

やらないこと:

- RFC 6750 §2.3 の URI クエリパラメーター（`?access_token=`）。クエリにトークンがあっても読まない（「トークンなし」として扱う）
- Introspection（RFC 7662）を HTTP で呼ぶ検証の実装と、JWT（RFC 9068）を手元で検証する実装。trait で後から足せる形にするだけ
- 保護リソースメタデータの文書（`/.well-known/oauth-protected-resource`）の配信と、RFC 7591 / 7592 そのもの（#30）
- トークンがなくても通す（匿名でも使える）エンドポイント向けの「任意の認証」
- DPoP（RFC 9449、#32）など、Bearer 以外の方式
- `scripts/release.py` の `ORDER` に `komainu-adapter-http` が抜けている既存の問題（本件とは別に直す）

### 2.3 機能要件

用語:

- **Resource URI**: RS 自身の識別子。AS 側でクライアントの `access_token_audiences` に登録し、トークンの audience に入る値と同じ文字列。比較は入力のままのバイト列の完全一致（[Resource Indicators 設計書](../resource-indicators/README.md) と同じ）。
- **検証器**: trait `TokenVerifier` の実装。トークン文字列から `VerifiedToken` を求める。
- **チャレンジ**: `WWW-Authenticate: Bearer ...` ヘッダーの値。

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | ヘッダーからトークンを取り出す | `Authorization: Bearer <b64token>` のとき、`<b64token>` を検証器に渡す。scheme の大文字小文字は区別しない（`bearer`、`BEARER` も可）。scheme とトークンの間の空白は 1 個以上の SP。末尾の SP・HTAB は無視する |
| F-2 | 書式違反は `invalid_request` | `Authorization` ヘッダーが 2 つ以上ある、または scheme が Bearer で、その後ろ（区切りの空白とトークン）が §5.1 の規則に合わない（区切りに HTAB を含む、トークンが空、b64token の書式に合わない、非 ASCII を含む）なら 400 `invalid_request` を返す。scheme が Bearer 以外なら値の中身は見ない（F-3）。検証器は呼ばない |
| F-3 | トークンがないときは 401 だけ | `Authorization` ヘッダーがない、または scheme が Bearer 以外（`Basic` など）で、フォームからも取り出せないとき、401 を返す。チャレンジは `error` を含まない（RFC 6750 §3.1） |
| F-4 | フォームボディからの取り出し（任意） | `allow_form_body(true)` のときだけ、メソッドが GET・HEAD 以外で `Content-Type` が `application/x-www-form-urlencoded` なら、ボディの `access_token` を取り出す。ボディはハンドラにそのまま渡る（ハンドラの `Form` でも読める）。`access_token` が 2 回以上あれば `invalid_request`。空の値（`access_token=`）は `invalid_request`。既定（無効）ではボディを読まない |
| F-5 | 方式は 1 つだけ | ヘッダーとフォームの両方にトークンがあれば 400 `invalid_request`（RFC 6750 §2 の MUST NOT） |
| F-6 | フォームボディの上限と読み取り失敗 | F-4 でボディが上限（`BearerConfig::with_max_form_bytes`、既定 16 KiB）を超えたら 413 を返す。ボディは空でチャレンジは付けない。上限超え以外の理由で読み取りに失敗したら 400 `invalid_request`（`UnreadableBody`）を返す。どちらの場合も検証器は呼ばない |
| F-7 | 検証 | 取り出したトークンを `TokenVerifier::verify` に渡す。`Ok(None)` なら 401 `invalid_token`。`Err(_)` なら 500（ボディは空、チャレンジは付けない）を返し、`tracing::error!` で 1 行残す。トークンの値はログに出さない |
| F-8 | audience の検査（必須） | 検証器が `Some` を返しても、`VerifiedToken::audiences` に設定の Resource URI が含まれなければ 401 `invalid_token`。audience が空のトークンは必ずこれに当たる |
| F-9 | 結果をハンドラに渡す | 検証と audience の検査に通ると、リクエストの extensions に `Authenticated` を入れて内側のサービスを呼ぶ。ハンドラは `Authenticated` をエクストラクタとして受け取れる。レイヤーを付けていないルートで `Authenticated` を使うと 500 になり、`tracing::error!` で 1 行残す |
| F-10 | scope の検査 | `authenticated.require_scopes(&["read", "write"])` は、トークンの scope が要求の全件を含めば `Ok(())`、1 つでも欠ければ `Err(BearerRejection)` を返す。`BearerRejection` を返すと 403 `insufficient_scope` で、チャレンジの `scope` 属性に要求の全件を、指定した順にスペース区切りで入れる（重複は最初の 1 回だけ）。空の要求は常に `Ok(())`。scope-token でない要素（空文字列や空白を含む値）はトークンに含まれ得ないので、常に欠けとして扱う（属性からは省く。§5.2） |
| F-11 | チャレンジの属性 | 400、401、403 には必ず `WWW-Authenticate` を付ける。属性の順は `realm`、`error`、`error_description`、`scope`、`resource_metadata`。設定していない属性と、そのエラーに関係のない属性は出さない（形式は §5.2） |
| F-12 | `resource_metadata` | `Challenge::with_resource_metadata(url)` を設定すると、400、401、403 のチャレンジに `resource_metadata="<url>"` を付ける |
| F-13 | `error_description` | エラーごとに §5.3 の英語の固定文を入れる。トークンの値、検証器の内部エラー、設定の Resource URI は入れない |
| F-14 | 応答のヘッダー | 400、401、403、413、500 のボディは空で、`Cache-Control: no-store` を付ける |
| F-15 | 同じプロセスの検証器 | `komainu_http::TokenServiceVerifier::new(token_service)` は、`verify_access_token` が `Some` を返したトークンを `VerifiedToken` に写して返す。`None` は `Ok(None)`、`StoreError` は `Err(VerifyError)` |
| F-16 | `AccessTokenInfo` の audience | `verify_access_token` の戻り値 `AccessTokenInfo` に、保存したアクセストークンの audience（`AccessToken::audiences()` の順）が入る。不透明・JWT の両方 |
| F-17 | 低レベル部品だけでも使える | `bearer_from_headers`、`bearer_from_form`、`BearerToken::new`、`Challenge::response` は、レイヤーを使わずに単独で呼べる（#30 の `registration_access_token` 用） |
| F-18 | ファサード | `komainu` の `http` feature で `komainu::bearer`（`komainu_bearer` の再エクスポート）が使え、例 `resource_server` が動く |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | セキュリティ | トークンの値を、ログ、`Debug` の出力、`error_description` に出さない（`BearerToken` の `Debug` は `BearerToken(..)`）。audience の検査は省けない（設定で Resource URI を必ず指定する） | 単体テスト（`format!("{:?}", token)` に値が含まれない）、型（`BearerConfig::new` が Resource URI を必須の引数にする） |
| N-2 | 依存 | `komainu-bearer` は `komainu-application`、`komainu-domain`、askama に依存しない。新しい外部クレートを足さない（ワークスペースの依存だけを使う） | `cargo tree -p komainu-bearer -e normal --prefix none \| tail -n +2 \| grep '^komainu-'` が何も出さない（1 行目の `komainu-bearer` 自身は除く） |
| N-3 | 互換性 | `AccessTokenInfo` へのフィールド追加は破壊的変更として CHANGELOG の `### Changed` に書き、該当コミットを `feat(application)!:` にする | CHANGELOG と `git log` のレビュー |
| N-4 | 品質ゲート | `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo test --workspace --features pg-tests`、`python3 -m unittest discover -s scripts -p 'test_*.py'` が通る | コマンド（pg-tests は Docker が必要。Docker がなければ `--features pg-tests` を外して実行し、その旨を報告する） |
| N-5 | ドキュメント | 公開 API のすべてに rustdoc（英語）がある。`crates/bearer` の doctest が通る | `crates/bearer/src/lib.rs` に `#![deny(missing_docs)]`（`crates/jose/src/lib.rs` と同じ）を置いてビルドが通る。`cargo test -p komainu-bearer --doc`、`cargo doc -p komainu-bearer --no-deps` が警告なし |

### 2.5 前提と制約

- Rust（ワークスペースの版、edition 2024）。axum 0.8、tower 0.5。新しい外部クレートは足さない。
- `komainu-bearer` の依存は次だけにする: `axum`、`tower`、`http-body-util`（上限超えの判定に `LengthLimitError` を使う）、`url`、`tracing`、`thiserror`、`form_urlencoded`、`time`。dev-dependencies は `tokio`（`macros`、`rt-multi-thread`）と `tower`（`util` feature、`ServiceExt::oneshot` 用）。
- `crates/bearer/Cargo.toml` の `[package]` は `crates/http/Cargo.toml` と同じ形にする:

  ```toml
  [package]
  name = "komainu-bearer"
  description = "Bearer token (RFC 6750) helpers for resource servers that accept komainu access tokens"
  version.workspace = true
  edition.workspace = true
  license.workspace = true
  repository.workspace = true
  readme = "README.md"
  keywords = ["oauth2", "axum", "bearer", "resource-server", "rfc6750"]
  categories = ["authentication", "web-programming::http-server"]

  [lints]
  workspace = true
  ```
- 依存の向き: `komainu-http` → `komainu-bearer`。`komainu` → `komainu-bearer`（`http` feature のときだけ）。`komainu-bearer` は他の komainu crate に依存しない。
- ワークスペースの書き方に合わせる: `[lints] workspace = true`、`version.workspace = true` など。非同期 trait は `Pin<Box<dyn Future + Send + 'a>>` を返す形（`komainu-application` の `BoxFuture` と同じ。crate が別なので `komainu-bearer` に同じ型エイリアスを定義する）。
- rustdoc とコード中のコメントは英語（既存 crate と同じ）。
- コミット本文に `Refs #11` を付ける。

## 3. 全体構成

```mermaid
graph LR
  subgraph komainu-bearer
    X[bearer_from_headers / bearer_from_form] --> L[BearerLayer]
    C[Challenge] --> L
    V[[TokenVerifier trait]] --> L
    L --> A[Authenticated エクストラクタ]
  end
  subgraph komainu-http
    TV[TokenServiceVerifier] -. impl .-> V
    TV --> TS[TokenService::verify_access_token]
  end
  F[komainu ファサード] -- 再エクスポート --> komainu-bearer
```

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| 取り出し | ヘッダー・フォームから Bearer トークンを取り出す | `crates/bearer/src/extract.rs` | §4.1.1、§5.1 |
| エラーとチャレンジ | `BearerError` の定義と、そこから `WWW-Authenticate` と応答を作る | `crates/bearer/src/error.rs`、`crates/bearer/src/challenge.rs` | §4.1.2、§5.2、§5.3 |
| 検証 trait | 検証方法の差し替え口と、その結果の型 | `crates/bearer/src/verifier.rs` | §4.1.3 |
| レイヤーとエクストラクタ | 設定、取り出し → 検証 → audience 検査 → extensions、scope 検査 | `crates/bearer/src/config.rs`、`crates/bearer/src/layer.rs`、`crates/bearer/src/authenticated.rs` | §4.1.4、§4.1.5、§5.4 |
| `AccessTokenInfo` | audience を返す | `crates/application/src/token/request.rs`、`crates/application/src/token/mod.rs` | §4.2 |
| `TokenServiceVerifier` | 同じプロセスの検証器 | `crates/http/src/bearer.rs` | §4.3 |
| ファサードと例 | 再エクスポートと使い方の例 | `crates/komainu/src/lib.rs`、`crates/komainu/examples/resource_server.rs` | §4.4 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| 置く crate | 新しい crate `komainu-bearer` | 将来の外部 RS が、AS の依存（askama、application など）を持たずに使える。AS 側の 7591 / 7592 も同じ部品を使える | `komainu-http` の公開モジュールや feature（外部 RS も AS 一式に依存することになる） |
| 同じプロセスの検証器の置き場所 | `komainu-http` | `komainu-http` はすでに `komainu-application` に依存している。`komainu-bearer` を application から切り離したままにできる | `komainu-bearer` の feature（feature で依存が変わる）、ファサード（ファサードを使わない組み込みで使えない） |
| API の形 | tower の `Layer` とエクストラクタ | フォームボディ（§2.2）を読んだあと、ボディを戻してハンドラに渡せる。検証は一か所で行い、ハンドラは scope だけを見る | エクストラクタだけ（フォームを読むとハンドラがボディを読めない） |
| audience の検査 | レイヤーで必須 | RFC 9700 §4.10.2 と MCP の仕様は、RS が自分宛てのトークンだけを受け付けることを求める。検証器ごとに実装させると漏れる | 設定したときだけ、検査しない |
| 検証結果の型 | 固定の構造体 `VerifiedToken`（文字列と基本型）。`#[non_exhaustive]` を付け、構築子 `new` と `with_subject` で作る | scope の検査と audience の検査をレイヤー側で共通にできる。Introspection 応答や JWT のクレームからも作りやすい。`iss` や `jti` を後から足しても破壊的変更にならない | 関連型で汎用にする（scope・audience の取り出し方を trait で別に決める必要がある）、`non_exhaustive` なしの公開フィールド（フィールドを足すと破壊的変更） |
| `BearerToken` の構築 | 取り出し関数に加え、公開の `BearerToken::new`（b64token を検査） | 独自の検証器のテストや、#30 でトークンを別の経路から得る場合に使える。書式の保証は保てる | 取り出し関数からだけ得られるようにする |
| エラー応答のボディ | 空 | RFC 6750 §3 は情報をチャレンジに載せる。ボディの形式を決めずに済む | JSON（RFC 6749 §5.2 の形。RS の API の形式とぶつかりうる） |
| 検証器の内部エラー | 500、チャレンジなし | DB 障害などは「トークンが無効」ではない。401 を返すとクライアントがトークンを捨ててしまう | 401 `invalid_token`、503 |

### 3.2 主要な流れ

```mermaid
sequenceDiagram
  participant C as クライアント
  participant L as BearerLayer
  participant V as TokenVerifier
  participant H as ハンドラ
  C->>L: GET /api/items  Authorization: Bearer abc
  L->>L: 取り出し（F-1〜F-6）。失敗なら 400 / 401 / 413
  L->>V: verify("abc")
  V-->>L: Ok(Some(VerifiedToken)) / Ok(None) / Err
  L->>L: audience に resource があるか（F-8）。なければ 401 invalid_token
  L->>H: extensions に Authenticated を入れて呼ぶ
  H->>H: authenticated.require_scopes(&["read"])?
  H-->>C: 200、または 403 insufficient_scope
```

## 4. コンポーネント間の契約

### 4.1 `komainu-bearer` の公開 API

`crates/bearer/src/lib.rs` は次をクレートルートから公開する。モジュールは非公開にする。

```rust
pub use authenticated::{Authenticated, BearerRejection};
pub use challenge::{Challenge, ChallengeError};
pub use config::{BearerConfig, BearerConfigError};
pub use error::{BearerError, InvalidRequestReason};
pub use extract::{BearerToken, bearer_from_form, bearer_from_headers};
pub use layer::{BearerLayer, BearerService};
pub use verifier::{BoxFuture, TokenVerifier, VerifiedToken, VerifyError};
```

#### 4.1.1 取り出し

```rust
/// A bearer token taken from a request. `Debug` prints `BearerToken(..)`.
#[derive(Clone, PartialEq, Eq)]
pub struct BearerToken(String);

impl BearerToken {
    /// Errors (`InvalidRequest(MalformedHeader)`) unless `token` is a b64token (§5.1 step 5).
    pub fn new(token: impl Into<String>) -> Result<Self, BearerError>;
    /// The token as sent (the b64token of RFC 6750 §2.1).
    pub fn as_str(&self) -> &str;
}

/// RFC 6750 §2.1. `Ok(None)` when there is no `Authorization` header or its scheme is not
/// `Bearer`.
pub fn bearer_from_headers(headers: &HeaderMap) -> Result<Option<BearerToken>, BearerError>;

/// RFC 6750 §2.2. `body` is an `application/x-www-form-urlencoded` body; the caller checks the
/// method and the content type. `Ok(None)` when there is no `access_token` field.
pub fn bearer_from_form(body: &[u8]) -> Result<Option<BearerToken>, BearerError>;
```

- `bearer_from_headers` が返す `Err` は `BearerError::InvalidRequest(_)` だけ。理由は F-2 のとおり（§5.1）。
- `bearer_from_form` が返す `Err` は `BearerError::InvalidRequest(InvalidRequestReason::MalformedForm)` だけ。`access_token` が 2 回以上ある、空の値である、値が b64token の書式に合わない、のいずれか。`access_token` 以外のフィールドは見ない。

#### 4.1.2 エラーとチャレンジ

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BearerError {
    /// No token at all (401, no `error` attribute).
    Missing,
    /// 400 `invalid_request`.
    InvalidRequest(InvalidRequestReason),
    /// 401 `invalid_token`: unknown, expired, revoked, or not for this resource.
    InvalidToken,
    /// 403 `insufficient_scope`. `required` goes to the `scope` attribute, in this order.
    InsufficientScope { required: Vec<String> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidRequestReason {
    /// Two or more `Authorization` headers.
    MultipleAuthorizationHeaders,
    /// The `Authorization` header is not a valid `Bearer` credential.
    MalformedHeader,
    /// `access_token` in the form is repeated, empty or malformed.
    MalformedForm,
    /// A token in both the header and the form.
    MultipleMethods,
    /// The form body could not be read (other than being too large).
    UnreadableBody,
}

impl BearerError {
    /// 401, 400, 401 or 403.
    pub fn status(&self) -> StatusCode;
    /// `None`, `invalid_request`, `invalid_token` or `insufficient_scope`.
    pub fn code(&self) -> Option<&'static str>;
}

/// The `realm` and `resource_metadata` attributes shared by every challenge of one resource.
#[derive(Debug, Clone, Default)]
pub struct Challenge { /* realm: Option<String>, resource_metadata: Option<Url> */ }

impl Challenge {
    pub fn new() -> Self;
    /// Errors when `realm` is empty or has a character outside %x20-21 / %x23-5B / %x5D-7E.
    pub fn with_realm(self, realm: impl Into<String>) -> Result<Self, ChallengeError>;
    /// RFC 9728 §5.1. Errors unless the scheme is `https`, or `http` with a loopback host
    /// (`localhost`, `127.0.0.1`, `[::1]`).
    pub fn with_resource_metadata(self, url: Url) -> Result<Self, ChallengeError>;
    /// The `WWW-Authenticate` value for `error` (§5.2).
    pub fn header_value(&self, error: &BearerError) -> HeaderValue;
    /// The whole response: `error.status()`, empty body, `WWW-Authenticate`,
    /// `Cache-Control: no-store`.
    pub fn response(&self, error: &BearerError) -> Response;
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChallengeError {
    #[error("realm must be non-empty printable ASCII without '\"' or '\\'")]
    InvalidRealm,
    #[error("resource_metadata must be an https URL (http only for loopback)")]
    InvalidResourceMetadata,
}
```

#### 4.1.3 検証 trait

```rust
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// How a resource server checks a bearer token. Implement it for introspection (RFC 7662) or
/// local JWT validation (RFC 9068); `komainu_http::TokenServiceVerifier` is the in-process one.
pub trait TokenVerifier: Send + Sync + 'static {
    /// `Ok(Some(_))` for a token that is valid now (known, not expired, not revoked).
    /// `Ok(None)` for any other token. `Err` only when the check itself failed (store down,
    /// network error), never for a bad token.
    fn verify<'a>(
        &'a self,
        token: &'a BearerToken,
    ) -> BoxFuture<'a, Result<Option<VerifiedToken>, VerifyError>>;
}

/// What a valid token stands for. Build it with `new` and `with_subject`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifiedToken {
    pub client_id: String,
    /// `None` for a token without a resource owner (`client_credentials`).
    pub subject: Option<String>,
    pub scopes: BTreeSet<String>,
    /// Resource URIs, in the order the authorization server gave them.
    pub audiences: Vec<String>,
    pub expires_at: OffsetDateTime,
}

impl VerifiedToken {
    /// `subject` is `None`.
    pub fn new(
        client_id: impl Into<String>,
        scopes: BTreeSet<String>,
        audiences: Vec<String>,
        expires_at: OffsetDateTime,
    ) -> Self;
    pub fn with_subject(self, subject: impl Into<String>) -> Self;
}

/// The check could not be done. The layer answers 500 and logs `Display` of this value.
#[derive(Debug, thiserror::Error)]
#[error("token verification failed: {0}")]
pub struct VerifyError(#[source] Box<dyn std::error::Error + Send + Sync>);

impl VerifyError {
    pub fn new(source: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self;
}
```

- レイヤーは `expires_at` を見ない。期限切れを `None` にするのは検証器の責務。`expires_at` はハンドラへの情報として渡す。
- `VerifyError` の `Display` にトークンの値を入れてはならない（実装者向けの rustdoc に書く）。

#### 4.1.4 設定とレイヤー

```rust
#[derive(Debug, Clone)]
pub struct BearerConfig { /* 下の表 */ }

impl BearerConfig {
    /// `resource` is this resource server's Resource URI, compared byte for byte with the
    /// token's audiences. Errors when it is empty.
    pub fn new(resource: impl Into<String>) -> Result<Self, BearerConfigError>;
    pub fn with_challenge(self, challenge: Challenge) -> Self;
    pub fn allow_form_body(self, allow: bool) -> Self;
    /// Errors when `bytes` is 0.
    pub fn with_max_form_bytes(self, bytes: usize) -> Result<Self, BearerConfigError>;
    pub fn resource(&self) -> &str;
    pub fn challenge(&self) -> &Challenge;
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum BearerConfigError {
    #[error("resource must not be empty")]
    EmptyResource,
    #[error("max_form_bytes must be at least 1")]
    ZeroMaxFormBytes,
}

/// Checks the bearer token of every request and puts `Authenticated` in its extensions.
#[derive(Clone)]
pub struct BearerLayer { /* Arc<BearerConfig>, Arc<Challenge>, Arc<dyn TokenVerifier> */ }

impl BearerLayer {
    pub fn new(config: BearerConfig, verifier: Arc<dyn TokenVerifier>) -> Self;
}

impl<S> tower::Layer<S> for BearerLayer {
    type Service = BearerService<S>;
}

/// The service of `BearerLayer`.
#[derive(Clone)]
pub struct BearerService<S> { /* ... */ }

impl<S> tower::Service<axum::extract::Request> for BearerService<S>
where
    S: tower::Service<axum::extract::Request, Response = axum::response::Response>
        + Clone + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = axum::response::Response;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;
}
```

使い方（rustdoc の例にもする）:

```rust
let config = BearerConfig::new("https://api.example")?
    .with_challenge(Challenge::new().with_realm("api")?);
let layer = BearerLayer::new(config, Arc::new(verifier));
let app = Router::new()
    .route("/items", get(list_items))
    .route_layer(layer);

async fn list_items(auth: Authenticated) -> Result<String, BearerRejection> {
    auth.require_scopes(&["read"])?;
    Ok(format!("hello, {}", auth.token().client_id))
}
```

#### 4.1.5 エクストラクタ

```rust
/// The verified token of the request. Put there by `BearerLayer`.
#[derive(Debug, Clone)]
pub struct Authenticated { /* VerifiedToken, Arc<Challenge> */ }

impl Authenticated {
    pub fn token(&self) -> &VerifiedToken;
    /// `Err` (403 `insufficient_scope`) unless the token has every scope in `required`.
    pub fn require_scopes(&self, required: &[&str]) -> Result<(), BearerRejection>;
}

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for Authenticated {
    /// 500 with an empty body when the layer is missing.
    type Rejection = axum::response::Response;
}

/// An error response with the resource's challenge. Return it from a handler.
#[derive(Debug, Clone)]
pub struct BearerRejection { /* BearerError, Arc<Challenge> */ }

impl BearerRejection {
    pub fn error(&self) -> &BearerError;
}

impl axum::response::IntoResponse for BearerRejection {
    // `Challenge::response(&error)`
}
```

### 4.2 `AccessTokenInfo`（komainu-application）

```rust
pub struct AccessTokenInfo {
    pub grant_id: GrantId,
    pub client_id: ClientId,
    pub subject: Option<Subject>,
    pub scope: ScopeSet,
    /// The token's audience (RFC 8707), in issue order. Empty when none was given.
    pub audiences: Vec<ResourceUri>,
    pub issued_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}
```

`verify_access_token` は `access.audiences().to_vec()` を入れる。ほかの振る舞い（`None` になる条件）は変えない。

### 4.3 `TokenServiceVerifier`（komainu-http）

```rust
/// `TokenVerifier` that calls `TokenService::verify_access_token` in this process.
#[derive(Clone)]
pub struct TokenServiceVerifier { /* TokenService */ }

impl TokenServiceVerifier {
    pub fn new(token: TokenService) -> Self;
}

impl komainu_bearer::TokenVerifier for TokenServiceVerifier { /* §5.5 */ }
```

`komainu-http` の `lib.rs` から `pub use bearer::TokenServiceVerifier;` で公開する。`komainu-http` の `Cargo.toml` に `komainu-bearer.workspace = true` を足す。

### 4.4 ファサード

- ルートの `Cargo.toml` の `[workspace] members` に `"crates/bearer"` を、`[workspace.dependencies]` に `komainu-bearer = { path = "crates/bearer", version = "0.1.0-alpha.3" }` を足す。
- `crates/komainu/Cargo.toml`: `http = ["dep:komainu-http", "dep:axum", "dep:komainu-bearer"]`、`komainu-bearer = { workspace = true, optional = true }`。
- `crates/komainu/src/lib.rs`: `#[cfg(feature = "http")] pub use komainu_bearer as bearer;`。Features の表の `http` の行に `[bearer]` を足す。
- 例 `crates/komainu/examples/resource_server.rs`（`required-features = ["http", "std"]`）。`custom_screens` と同じくインメモリのストアで動かす。構成:
  - AS の issuer は `http://127.0.0.1:3000`（`HttpConfig::new_insecure("http://127.0.0.1:3000")`）。`127.0.0.1:3000` で待ち受ける。
  - `ApplicationConfig` で scope `read` を使えるようにする（`custom_screens` の設定の仕方に合わせる）。
  - 起動時に `RegisterClient` で `client_credentials` のコンフィデンシャルクライアントを登録する（grant type `client_credentials`、scope `read`、`access_token_audiences = ["http://127.0.0.1:3000/api"]`、client secret は起動時に生成して表示）。
  - `/api/items`（scope `read` が必要）を `BearerLayer::new(BearerConfig::new("http://127.0.0.1:3000/api")?, Arc::new(TokenServiceVerifier::new(komainu.token().clone())))` で守り、`Komainu::router()` と merge する。
  - トークンの取り方と API の呼び方の `curl` を標準出力に出す。
  - 結合テスト `crates/komainu/tests/resource_server.rs` は、例と同じ手順（ストア、クライアントの登録、ルーター）をテスト側に書く（例のファイルを `#[path]` で読み込むと例の `main` が `dead_code` になり、clippy の `-D warnings` に通らないため）。待ち受けはせず、`ServiceExt::oneshot` でルーターを呼ぶ。
  - `crates/komainu/Cargo.toml` に `[[test]] name = "resource_server"`、`required-features = ["http", "std"]` を足す（例の `[[example]]` と揃える）。

## 5. コンポーネント詳細

### 5.1 取り出しの規則（`bearer_from_headers`）

上から順に判定する。

1. `headers.get_all(AUTHORIZATION)` が 0 件なら `Ok(None)`。2 件以上なら `InvalidRequest(MultipleAuthorizationHeaders)`。
2. 値をバイト列として扱う。最初の SP または HTAB の前を scheme とする。どちらもなければ値全体を scheme とする。
3. scheme が ASCII の大文字小文字を無視して `bearer` に一致しなければ `Ok(None)`（`Basic` などは「トークンなし」扱い。値の残りは見ないので、非 ASCII を含んでもよい）。
4. scheme の直後の区切りが HTAB を含めば `InvalidRequest(MalformedHeader)`（RFC 6750 §2.1 は `1*SP`）。1 個以上の SP を飛ばし、末尾の SP・HTAB を除いた残りをトークンとする。残りが空なら `InvalidRequest(MalformedHeader)`。
5. トークンが b64token（`1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"="`）に完全一致しなければ `InvalidRequest(MalformedHeader)`。途中の空白、2 つ目の語（`Bearer a b`）、非 ASCII もここで弾かれる。
6. `Ok(Some(BearerToken(token)))`。

`bearer_from_form` は `form_urlencoded::parse(body)` で読み、`access_token` の値を集める。0 件なら `Ok(None)`。2 件以上、または 1 件でも空か b64token に合わなければ `InvalidRequest(MalformedForm)`。

### 5.2 チャレンジの形式（`Challenge::header_value`）

- 形式: `Bearer` の後ろに、属性があれば 1 個の SP を置き、`name="value"` を `, `（カンマと SP）でつなぐ。属性が 1 つもなければ値は `Bearer` だけ。
- 属性の順と出す条件:

| 属性 | 出す条件 | 値 |
|---|---|---|
| `realm` | `with_realm` を設定したとき（全エラー） | 設定値 |
| `error` | `Missing` 以外 | `BearerError::code()` |
| `error_description` | `Missing` 以外 | §5.3 |
| `scope` | `InsufficientScope` のとき | `required` を、重複を除いて（最初の 1 回を残す）スペースでつないだもの。値が scope-token（RFC 6749 §3.3、`%x21 / %x23-5B / %x5D-7E` の 1 文字以上）でない要素は省く。全部省かれたら属性も出さない |
| `resource_metadata` | `with_resource_metadata` を設定したとき（全エラー） | `Url::as_str()` |

- 例: `Bearer realm="api", error="insufficient_scope", error_description="The access token does not have the required scope.", scope="read write", resource_metadata="https://api.example/.well-known/oauth-protected-resource"`
- `realm` と `resource_metadata` は、それぞれ `with_realm` と `with_resource_metadata` で `"` と `\` を含まないことを確かめるので、エスケープはしない（`Url` の直列化は query と fragment の `\` を残すため、`with_resource_metadata` は `as_str()` に `"` か `\` があれば `InvalidResourceMetadata` を返す）。

### 5.3 エラーと応答

| 状況 | `BearerError` | ステータス | `error` | `error_description` |
|---|---|---|---|---|
| トークンなし（F-3） | `Missing` | 401 | なし | なし |
| `Authorization` が 2 つ以上 | `InvalidRequest(MultipleAuthorizationHeaders)` | 400 | `invalid_request` | `Only one Authorization header is allowed.` |
| ヘッダーの書式違反 | `InvalidRequest(MalformedHeader)` | 400 | `invalid_request` | `The Authorization header is not a valid Bearer credential.` |
| フォームの `access_token` の違反 | `InvalidRequest(MalformedForm)` | 400 | `invalid_request` | `The access_token form parameter is malformed.` |
| ヘッダーとフォームの両方 | `InvalidRequest(MultipleMethods)` | 400 | `invalid_request` | `Use only one method to send the access token.` |
| フォームボディの読み取り失敗（上限超え以外） | `InvalidRequest(UnreadableBody)` | 400 | `invalid_request` | `The request body could not be read.` |
| 検証器が `None`、audience が合わない | `InvalidToken` | 401 | `invalid_token` | `The access token is invalid, expired, revoked, or not for this resource.` |
| scope が足りない | `InsufficientScope` | 403 | `insufficient_scope` | `The access token does not have the required scope.` |
| フォームボディが上限超え（F-6） | （なし） | 413 | — | — |
| 検証器が `Err`（F-7）、レイヤーなしで `Authenticated`（F-9） | （なし） | 500 | — | — |

- どの応答もボディは空で、`Cache-Control: no-store` を付ける。413 と 500 には `WWW-Authenticate` を付けない。
- ログ: 500 のときだけ `tracing::error!` を出す。F-7 は `error = %verify_error`、F-9 は `"Authenticated used without BearerLayer"`。400 と 401 と 403 はログを出さない（アクセスログは利用側の TraceLayer に任せる）。

### 5.4 レイヤーの振る舞い（`BearerService::call`）

1. `bearer_from_headers(req.headers())` を呼ぶ。`Err(e)` なら `challenge.response(&e)` を返す。
2. `allow_form_body` が有効で、メソッドが GET・HEAD 以外で、`Content-Type` のメディアタイプ（`;` の前を trim）が ASCII の大文字小文字を無視して `application/x-www-form-urlencoded` のとき:
   1. `axum::body::to_bytes(body, max_form_bytes)` でボディを読む。`Err(e)` のうち、`e` の `source()` を `http_body_util::LengthLimitError` に downcast できるもの（axum の rustdoc の例と同じ判定）は 413。それ以外の `Err` は `challenge.response(&InvalidRequest(UnreadableBody))`。
   2. `bearer_from_form(&bytes)` を呼ぶ。`Err(e)` なら `challenge.response(&e)`。
   3. 読んだバイト列で `Body::from(bytes)` を作り直し、リクエストに戻す。
3. ヘッダーとフォームの両方が `Some` なら `InvalidRequest(MultipleMethods)`。両方 `None` なら `Missing`。
4. `verifier.verify(&token).await`。`Err` なら 500（§5.3）。`Ok(None)` なら `InvalidToken`。
5. `verified.audiences` が `config.resource()` と等しい要素を含まなければ `InvalidToken`。
6. `req.extensions_mut().insert(Authenticated { token: verified, challenge })` として内側のサービスを呼び、その応答をそのまま返す。

`poll_ready` は `self.inner.poll_ready(cx)` に委ねる。`call` では `let clone = self.inner.clone(); let inner = std::mem::replace(&mut self.inner, clone);` として、準備済みのほうを future に移す（tower の一般的な書き方）。

### 5.5 `TokenServiceVerifier::verify`

`token.as_str()` で `TokenService::verify_access_token` を呼び、次のように写す。

| `AccessTokenInfo` | `VerifiedToken` |
|---|---|
| `client_id` | `client_id.as_inner().to_string()` |
| `subject` | `subject.as_inner().clone()`（`Some` のときだけ `with_subject` で入れる） |
| `scope` | `scope.iter().map(\|t\| t.as_str().to_owned()).collect()` |
| `audiences` | `ResourceUri::as_str()` の順 |
| `expires_at` | そのまま |

`StoreError` は `VerifyError::new(error)` に包む。`StoreError` の `Display` にトークンの値は入らない。

### 5.6 受け入れ条件の補足（境界値）

単体テスト（`crates/bearer` 内）と統合テスト（`crates/bearer/tests/layer.rs`、`crates/http/tests/bearer.rs`）で、少なくとも次を確かめる。

- 取り出し: `Bearer abc` → `abc`、`bearer abc` → `abc`、`Bearer  abc`（SP 2 個）→ `abc`、`Bearer abc ` → `abc`、`Bearer` → `MalformedHeader`、`Bearer ` → `MalformedHeader`、`Bearer\tabc` → `MalformedHeader`、`Bearer a b` → `MalformedHeader`、`Bearer abc==` → `abc==`、`Bearer =abc` → `MalformedHeader`、`Bearer a%b` → `MalformedHeader`、`Bearer` + 非 ASCII のトークン → `MalformedHeader`、`Basic Zm9vOmJhcg==` → `Ok(None)`、`Basic` + 非 ASCII → `Ok(None)`、ヘッダー 2 つ → `MultipleAuthorizationHeaders`。`BearerToken::new("abc")` → `Ok`、`BearerToken::new("a b")` → `Err`。
- フォーム: 無効時は `Content-Type: application/x-www-form-urlencoded` で `access_token=abc` を送っても 401 で `error` なし。有効時は 200 になり、ハンドラの `Form` が他のフィールドを読める。`access_token` 2 回 → 400。GET では読まない。上限 + 1 バイトで 413、ちょうど上限なら読める。
- チャレンジ: 401（トークンなし、realm と resource_metadata なし）の値が `Bearer` だけ。§5.2 の例と同じ文字列になる。
- audience: `audiences = []` のトークン → 401 `invalid_token`。`audiences = ["https://api.example/"]` と設定 `https://api.example` → 401（完全一致）。
- scope: トークン `{read}` に `require_scopes(&["read", "write"])` → 403、`scope="read write"`。`require_scopes(&[])` → `Ok`。`require_scopes(&["write", "write"])` → 403、`scope="write"`。`require_scopes(&["read", ""])` → 403、`scope="read"`。`require_scopes(&[""])` → 403、`scope` 属性なし。
- ボディの読み取り失敗 → 400 `invalid_request`。エラーを返すボディは、新しい依存を足さずに `Body::new(Full::new(Bytes::from_static(b"a=b")).map_err(\|e: Infallible\| match e {}).with_trailers(async { Some(Err(std::io::Error::other("boom"))) }))` で作る（`http_body_util::{Full, BodyExt}`）。
- 検証器の `Err` → 500、`WWW-Authenticate` なし。
- `crates/http/tests/bearer.rs`: 既存のテストのハーネスで作った AS のルーターに、`BearerLayer` で守った保護ルートを merge して確かめる。JWT トークンは `crates/http/tests/jwt_access_token.rs` と同じ組み立て（`TestEnv::with_signing`、`AppState::with_signing_keys`、`rotate_due`）で発行する。実際に `client_credentials` で発行した不透明トークンと JWT トークンで 200。`/revoke` で失効させた後は 401 `invalid_token`。別の Resource URI 向けのトークンは 401。
- `crates/komainu/tests/resource_server.rs`: 例と同じ組み立てで、`client_credentials` で取ったトークンを付けた `GET /api/items` が 200、トークンなしで 401。
- `crates/application` のテスト: `resource` を指定して発行したトークンの `verify_access_token` の `audiences` がその値になる。`resource` なしでクライアントの許可リストが 0 件なら空。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T4
  T2 --> T3 --> T4 --> T5
```

### T1. `AccessTokenInfo` に audience を足す

- 依存: なし
- 対象: `crates/application/src/token/request.rs`、`crates/application/src/token/mod.rs`、`crates/application/tests/token_resources.rs`（既存の補助関数を使う）
- 内容: §4.2。F-16。
- 完了条件: §5.6 の application のテストが通る。既存のテストがすべて通る。コミットは `feat(application)!:`。
- 検証: `cargo test -p komainu-application`、`cargo clippy -p komainu-application --all-targets -- -D warnings`

### T2. `komainu-bearer` の crate と低レベル部品

- 依存: なし
- 対象: `Cargo.toml`（members と workspace.dependencies）、`crates/bearer/Cargo.toml`、`crates/bearer/README.md`（`crates/http/README.md` と同じ形の短い説明）、`crates/bearer/src/lib.rs`（crate の rustdoc を含む）、`crates/bearer/src/extract.rs`、`crates/bearer/src/error.rs`、`crates/bearer/src/challenge.rs`
- 内容: §4.1.1、§4.1.2、§5.1、§5.2、§5.3 のうち `BearerError` と `Challenge::response` の範囲（400、401、403）。F-1〜F-3、F-11〜F-13、F-14 のうち 400・401・403、F-17。`Cargo.toml` は §2.5 の雛形。`lib.rs` に `#![deny(missing_docs)]` を置き、このタスクで存在するモジュールだけを公開する（T3 で残りを足す）。
- 完了条件: §5.6 の「取り出し」「チャレンジ」と、各 `BearerError` のステータス・`code()`・`error_description` の単体テストが通る。`BearerToken` の `Debug` に値が出ないテストが通る。
- 検証: `cargo test -p komainu-bearer`、`cargo clippy -p komainu-bearer --all-targets -- -D warnings`、N-2 のコマンド

### T3. 検証 trait、レイヤー、エクストラクタ

- 依存: T2
- 対象: `crates/bearer/src/verifier.rs`、`crates/bearer/src/config.rs`、`crates/bearer/src/layer.rs`、`crates/bearer/src/authenticated.rs`、`crates/bearer/src/lib.rs`、`crates/bearer/tests/layer.rs`
- 内容: §4.1.3〜§4.1.5、§5.4。F-4〜F-10、F-14 のうち 413・500。テストでは固定の `VerifiedToken` を返す偽の検証器を使う。
- 完了条件: §5.6 の「フォーム」「audience」「scope」「ボディの読み取り失敗」「検証器の `Err`」と、レイヤーなしでの `Authenticated` → 500 のテストが通る。413 と 500 に `Cache-Control: no-store` があり `WWW-Authenticate` がないことを確かめる。§4.1.4 の使い方の例が doctest として通る（`no_run` でよい）。
- 検証: `cargo test -p komainu-bearer`、`cargo clippy -p komainu-bearer --all-targets -- -D warnings`、`cargo doc -p komainu-bearer --no-deps`

### T4. `TokenServiceVerifier`、ファサード、例

- 依存: T1、T3
- 対象: `crates/http/Cargo.toml`、`crates/http/src/bearer.rs`、`crates/http/src/lib.rs`、`crates/http/tests/bearer.rs`、`crates/komainu/Cargo.toml`、`crates/komainu/src/lib.rs`、`crates/komainu/examples/resource_server.rs`、`crates/komainu/tests/resource_server.rs`
- 内容: §4.3、§4.4（`[[example]]` と `[[test]]` の `required-features` を含む）、§5.5。F-15、F-18。
- 完了条件: §5.6 の `crates/http/tests/bearer.rs` と `crates/komainu/tests/resource_server.rs` の項目が通る。`cargo build -p komainu --example resource_server` が通る。
- 検証: `cargo test -p komainu-http --test bearer`、`cargo test -p komainu --features http,std`、`cargo build -p komainu --example resource_server`、`cargo clippy --workspace --all-targets -- -D warnings`

### T5. ドキュメントとリリース設定

- 依存: T4
- 対象: `docs/security/rfc6750.md`（新規）、`docs/security/rfc8707.md`、`docs/security/rfc9068.md`、`docs/security/rfc9700.md`、`docs/security/rfc7662.md`、`docs/security/rfc9701.md`、`README.md`、`CHANGELOG.md`、`scripts/release.py`
- 内容:
  - 既存のチェックリスト（`rfc8707.md`、`rfc9068.md`、`rfc9700.md`、`rfc7662.md`、`rfc9701.md`）の「See also」に `rfc6750.md` を足す。`rfc9068.md` の RS 側の `aud` 検査の行と、`rfc9700.md` §4.10.2 の行の Notes に、`komainu-bearer` が同じプロセスの RS で audience を検査することを書き足す（Status は実態に合わせて見直す）。
  - `docs/security/rfc6750.md`: 既存のチェックリスト（`docs/security/rfc8707.md`）と同じ形（英語、`Status` の凡例、Section・Requirement・Status・Notes の表、`## Using it`）。§2（各方式。§2.3 は `Not implemented` とし、理由を書く）、§3（エラーコードとステータス、属性）、§3.1、§5（セキュリティ: トークンをログに出さない、TLS は利用側の責務で `Not applicable`）、RFC 9728 §5.1 の `resource_metadata`、RFC 9700 §4.10.2 の audience 検査の行を入れる。
  - `README.md`: 「What is supported」に Bearer ヘルパーの 1 項目、「Embedding as a library」に例 `resource_server` の実行コマンド、「Crates」の表に `komainu-bearer` の行、セキュリティのチェックリスト一覧の段落に `docs/security/rfc6750.md` へのリンク。
  - `CHANGELOG.md` の `[Unreleased]`: `### Added` に `komainu-bearer` crate、`TokenServiceVerifier`、`komainu::bearer`、例。`### Changed` に `AccessTokenInfo::audiences` の追加。既存の `### Changed` と同じく特別な印は付けず、文で書く（例: ``- `AccessTokenInfo` (from `TokenService::verify_access_token`) has a new public field `audiences`; code that builds `AccessTokenInfo` with a struct literal must set it.``）。
  - `scripts/release.py`: `ORDER` の `"komainu-http"` の前に `"komainu-bearer"` を足す。
- 完了条件: 上の各ファイルが更新され、リンクが切れていない。`scripts` のテストが通る。
- 検証: `python3 -m unittest discover -s scripts -p 'test_*.py'`、`cargo publish --workspace --dry-run --locked`（失敗する場合は、その理由が本件と無関係（`komainu-adapter-http` が `ORDER` にないことなど）かを確かめて報告する）、目視

## 7. 未決事項

なし。
