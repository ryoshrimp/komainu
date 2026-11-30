# 保護リソースメタデータ（RFC 9728）設計書

- 状態: レビュー済み
- 最終更新: 2026-11-30
- 関連: [Issue #30](https://github.com/ryoshrimp/komainu/issues/30)（RFC 7591 / 7592 / 9728 / CIMD。本書は RFC 9728 の分）、[RFC 9728](https://www.rfc-editor.org/rfc/rfc9728)（OAuth 2.0 Protected Resource Metadata）、[MCP Authorization](https://modelcontextprotocol.io/specification/latest/basic/authorization)、[Bearer トークンヘルパー設計書](../bearer-token/README.md)、[動的クライアント登録設計書](../dynamic-client-registration/README.md)、[認可サーバーメタデータ設計書](../authorization-server-metadata/README.md)

## 1. 概要

komainu を組み込んだリソースサーバー（RS）が、RFC 9728 の保護リソースメタデータ（`/.well-known/oauth-protected-resource`）を配信できるようにする。

- `komainu-bearer` に型 `ProtectedResourceMetadata` を足す。Resource 識別子などを検証して持ち、JSON にし、RFC 9728 §3.1 の well-known のパスだけを持つ axum の `Router` を返す。
- `BearerConfig::with_metadata` でメタデータを Bearer レイヤーの設定に渡すと、resource が一致するかを確かめ、401 などのチャレンジの `resource_metadata` 属性と、メタデータの `bearer_methods_supported` を自動で揃える。
- ファサード `komainu` に `Komainu::protected_resource_metadata(resource)` を足し、`authorization_servers` に issuer を入れた状態で作れるようにする。

これで MCP クライアントは、401 の `WWW-Authenticate` からメタデータを見つけ、そこから認可サーバー（komainu）を見つけられる。

## 2. 要件

### 2.1 利用者と目的

| 利用者 | 目的 |
|---|---|
| komainu を組み込んだアプリの開発者（RS を同じプロセスに置く） | 自分の API（MCP サーバーなど）の保護リソースメタデータを、数行の設定で配信する |
| komainu-bearer だけを使う別プロセスの RS の開発者 | 同じ型で、issuer を自分で指定してメタデータを配信する |
| MCP クライアント | 401 の `resource_metadata` からメタデータを取り、`authorization_servers` から AS を見つける。`scopes_supported` から要求する scope を選ぶ |

### 2.2 スコープ

やること:

- `komainu-bearer` の新しいモジュール `metadata`（`ProtectedResourceMetadata`、`ProtectedResourceMetadataError`）。serde / serde_json を依存に足す
- `BearerConfig::with_metadata`、`BearerConfig::metadata`、`BearerConfigError::MetadataResourceMismatch`
- ファサードの `Komainu::protected_resource_metadata`
- 例 `crates/komainu/examples/resource_server.rs` と `crates/komainu/tests/resource_server.rs` の更新
- チェックリスト `docs/security/rfc9728.md`（新規）、`docs/security/rfc6750.md` の RFC 9728 §5.1 の行、README、CHANGELOG の更新

やらないこと:

- メタデータの項目のうち `jwks_uri`、`resource_signing_alg_values_supported`、`tls_client_certificate_bound_access_tokens`、`authorization_details_types_supported`、`dpop_signing_alg_values_supported`、`dpop_bound_access_tokens_required`。RS が署名しない・mTLS / RAR / DPoP（#32）に対応していないため
- 署名付きメタデータ（§2.2 の `signed_metadata`）と、人が読む項目の言語タグ付き（§2.1、`resource_name#ja` など）
- ルートの `/.well-known/oauth-protected-resource` への配信（Resource にパスがあるとき）。§3.1 のパス挿入の URL だけに配信する
- AS メタデータの `protected_resources`（RFC 9728 §4）。スタンドアロンの `komainu-server` は RS を持たないため、サーバー設定・CLI は変えない
- CORS のプリフライト（`OPTIONS`）への応答。GET だけを受け付ける
- 利用者のアプリで RS 側をネストした（`Router::nest`）ときのパスの書き換え
- OAuth Client ID Metadata Document（#30 の残り。別の PR）

### 2.3 機能要件

用語:

- **Resource 識別子**: RS の識別子（RFC 9728 §1.2）。[Bearer トークンヘルパー設計書](../bearer-token/README.md) の Resource URI と同じもので、トークンの audience とバイト列で比べる。
- **正規形**: `url::Url::parse(s)` が成功し、`Url::as_str()` が `s` と等しいこと。ただし Url のパスが `/` のときは、`s` が `as_str()` から末尾の `/` を除いたものでもよい（例: `https://api.example` と `https://api.example/` はどちらも正規形）。
- **well-known のパス**: `/.well-known/oauth-protected-resource` に、Resource 識別子のパスをつなげたもの。パスが `/` なら何もつなげない（§3.1）。
- **well-known の URL**: Resource 識別子の scheme・host・port に well-known のパスをつなげたもの。

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | Resource 識別子を検証する | 正規形で、scheme が `https`、または `http` で host が `localhost`・`127.0.0.1`・`[::1]` のどれか、かつ query も fragment もなく（`?`・`#` を含まない）、userinfo もなく（`url.username()` が空で `url.password()` が `None`）、パスのどのセグメントも `:` や `*` で始まらない（axum 0.8 の `Router::route`・`merge` がそうしたパスで panic するため）ときだけ受け付ける。それ以外は `ProtectedResourceMetadataError::InvalidResource` |
| F-2 | 入力の文字列をそのまま保持する | `new("https://api.example")` の `resource()` と JSON の `resource` は `https://api.example`（末尾 `/` を足さない）。`new("https://api.example/")` なら `https://api.example/` |
| F-3 | well-known のパスと URL を求める | `https://api.example/mcp` → パス `/.well-known/oauth-protected-resource/mcp`、URL `https://api.example/.well-known/oauth-protected-resource/mcp`。`https://api.example` と `https://api.example/` → パス `/.well-known/oauth-protected-resource`。`http://127.0.0.1:3000/api/` → URL `http://127.0.0.1:3000/.well-known/oauth-protected-resource/api/` |
| F-4 | 認可サーバーを足す | `with_authorization_server(issuer)` は F-1 と同じ規則（正規形、https かループバック http、query・fragment・userinfo なし、`:`・`*` で始まるセグメントなし）で検証し、入力の文字列のまま末尾に足す。違反は `InvalidAuthorizationServer`、すでにある値とバイト列で同じなら `DuplicateAuthorizationServer`（`https://auth.example` と `https://auth.example/` は別の値として両方載る） |
| F-5 | scope を設定する | `with_scopes_supported(scopes)` は一覧を置き換える。RFC 6749 の scope-token（`%x21 / %x23-5B / %x5D-7E` の 1 文字以上）でなければ `InvalidScope`、重複は `DuplicateScope`。空の一覧は「項目を出さない」 |
| F-6 | 人が読む項目を設定する | `with_resource_name(name)`: 空文字列、または制御文字（`char::is_control`）を含めば `InvalidResourceName`。`with_resource_documentation`・`with_resource_policy_uri`・`with_resource_tos_uri`（`Url`）: scheme が `https` か `http` でなければ `InvalidDocumentUrl`。同じメソッドを再度呼ぶと上書き |
| F-7 | JSON にする | メンバーの順は `resource`、`authorization_servers`、`scopes_supported`、`bearer_methods_supported`、`resource_name`、`resource_documentation`、`resource_policy_uri`、`resource_tos_uri`。空の一覧と未設定の項目は出さない。`bearer_methods_supported` は常に出す（F-9） |
| F-8 | 配信する | `router()` の `Router` に well-known のパスで GET すると、200、本文 F-7、`Content-Type: application/json;charset=UTF-8`（AS メタデータと同じ値）、`Cache-Control: public, max-age=3600`、`Access-Control-Allow-Origin: *`。HEAD は同じヘッダーで本文なし（axum の既定）。他のメソッドは 405。他のパスは 404（ルートがない）。パスの照合は percent-encode されたままのバイト列の完全一致（`/%E3%81%82` で登録したルートに `/%e3%81%82` で来た要求は 404） |
| F-9 | `bearer_methods_supported` | `new` 直後は `["header"]`。`BearerConfig` に渡したあとは、`allow_form_body(true)` なら `["header", "body"]`、そうでなければ `["header"]`。`allow_form_body` と `with_metadata` を呼ぶ順に関係なく同じ結果になる。`query` は出さない |
| F-10 | `BearerConfig` に渡す | `BearerConfig::with_metadata(m)` は `m.resource()` と `BearerConfig::resource()` をバイト列で比べ、違えば `BearerConfigError::MetadataResourceMismatch`。一致すれば、チャレンジの `resource_metadata` を `m.well_known_url()` にする（realm は残す）。2 回呼べば後の値で置き換える。`with_challenge` と呼ぶ順に関係なく、メタデータがあれば `resource_metadata` はメタデータの URL になる |
| F-11 | 渡したメタデータを取り出す | `BearerConfig::metadata()` は、F-9 の `bearer_methods_supported` が反映された値を返す。渡していなければ `None` |
| F-12 | ファサードで作る | `Komainu::protected_resource_metadata(resource)` は `ProtectedResourceMetadata::new(resource)?.with_authorization_server(<AS メタデータの issuer>)` と同じ値を返す。issuer が F-4 を満たさないとき（`HttpConfig::new_insecure` で作ったループバック以外の `http`、`https://Auth.example` や `https://auth.example:443` のような正規形でない値。`HttpConfig` は正規形かを確かめない）は `InvalidAuthorizationServer` |
| F-13 | 例 | 例 `resource_server` で、`/api/items` にトークンなしで GET すると 401 の `WWW-Authenticate` が `Bearer resource_metadata="http://127.0.0.1:3000/.well-known/oauth-protected-resource/api"` になり、その URL に GET すると `resource` が `http://127.0.0.1:3000/api`、`authorization_servers` が `["http://127.0.0.1:3000"]` の JSON が返る |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | なりすまし対策（RFC 9728 §7.3） | 配信する `resource` は、well-known の URL を導いた Resource 識別子と同じ文字列で、`BearerConfig` で使う場合はトークンの audience の比較に使う文字列とも同じ | F-2、F-10 の単体テスト |
| N-2 | 公開 API の文書 | `komainu-bearer` の新しい公開項目すべてに rustdoc がある（`#![deny(missing_docs)]` を通る） | `RUSTDOCFLAGS="-D warnings" cargo doc -p komainu-bearer --no-deps` が通る |
| N-3 | 検査 | 既存のテストと lint がすべて通る | `cargo test --workspace --all-features`、`cargo clippy --workspace --all-targets --all-features -- -D warnings`、`cargo fmt --all -- --check` |

### 2.5 前提と制約

- Rust 2024 edition、axum 0.8、`url` 2、serde 1、serde_json 1（すべて workspace の依存にある）。
- `komainu-bearer` は AS の crate（`komainu-http`、`komainu-application`）に依存しない。issuer は呼び出し側が文字列で渡す。
- 公開する列挙型には `#[non_exhaustive]` を付け、エラーは `thiserror` で書く（既存の `ChallengeError`、`BearerConfigError` と同じ）。
- `komainu-bearer` は未リリース（CHANGELOG の `[Unreleased]` にある）なので互換性の制約はないが、既存の `BearerConfig::challenge()` の型（`&Challenge`）は変えない。
- `url::Url` は再エクスポートしない（既存の `Challenge::with_resource_metadata` と同じ。利用者は `url` を直接依存に足す）。
- 公開項目の rustdoc の文言は実装者が書く（§4.1 のコメントは要点だけ）。
- 文書（rustdoc、`docs/security`、README、CHANGELOG）は既存と同じく英語で書く。

## 3. 全体構成

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| `ProtectedResourceMetadata` | 項目の検証、JSON、well-known のパスと URL、配信の `Router` | `crates/bearer/src/metadata.rs` | §5.1 |
| `BearerConfig` の拡張 | メタデータを受け取り、チャレンジと `bearer_methods_supported` を揃える | `crates/bearer/src/config.rs` | §5.2 |
| ファサード | issuer を補ってメタデータを作る | `crates/komainu/src/builder.rs` | §5.3 |
| 例とテスト | 使い方を示し、F-13 を確かめる | `crates/komainu/examples/resource_server.rs`、`crates/komainu/tests/resource_server.rs` | §5.3 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| 置き場所 | `komainu-bearer` | RS 向けの部品が一か所にまとまる。増える依存は serde / serde_json だけ | 新しい crate（公開の手順と `scripts/release.py` の `ORDER` が増える） |
| URL の持ち方（`resource`、`authorization_servers`） | 入力の `String`（`Url` で検証だけする） | `Url` に直すと `https://api.example` が `https://api.example/` になり、トークンの audience・AS メタデータの `issuer` とのバイト列の比較が崩れる | `Url` で保持 |
| BearerConfig との連携 | `BearerConfig::with_metadata` | resource・`resource_metadata`・`bearer_methods_supported` の食い違いが起きない | 利用者が別々に設定する |

### 3.2 主要な流れ

```mermaid
sequenceDiagram
  participant C as MCP クライアント
  participant RS as RS（BearerLayer と metadata の Router）
  participant AS as komainu（AS）
  C->>RS: GET /api/items（トークンなし）
  RS-->>C: 401 WWW-Authenticate: Bearer resource_metadata="…/.well-known/oauth-protected-resource/api"
  C->>RS: GET /.well-known/oauth-protected-resource/api
  RS-->>C: 200 {"resource": "…/api", "authorization_servers": ["…"], …}
  C->>AS: GET /.well-known/oauth-authorization-server
  C->>AS: 認可要求（resource=…/api）とトークン要求
  C->>RS: GET /api/items（Authorization: Bearer …）
```

組み込み側の手順:

1. `komainu.protected_resource_metadata(RESOURCE)?`（または `ProtectedResourceMetadata::new(RESOURCE)?.with_authorization_server(ISSUER)?`）に scope などを足す。
2. `BearerConfig::new(RESOURCE)?.with_metadata(metadata)?` で設定を作り、`BearerLayer::new(config.clone(), verifier)` を API の `route_layer` にする。
3. `config.metadata().expect("set above").router()` を、BearerLayer の外側で、アプリのルートに `merge` する。

## 4. コンポーネント間の契約

### 4.1 `komainu-bearer` の公開 API（追加分）

`lib.rs` で再エクスポートする: `pub use metadata::{ProtectedResourceMetadata, ProtectedResourceMetadataError};`

```rust
/// RFC 9728 protected resource metadata of one resource.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ProtectedResourceMetadata { /* private fields, §5.1 */ }

/// Why a [`ProtectedResourceMetadata`] value was rejected.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProtectedResourceMetadataError {
    #[error("resource must be an https URL (http only for loopback) in canonical form, without query, fragment, userinfo or path segments starting with ':' or '*'")]
    InvalidResource,
    #[error("authorization server must be an https URL (http only for loopback) in canonical form, without query, fragment, userinfo or path segments starting with ':' or '*'")]
    InvalidAuthorizationServer,
    #[error("authorization server is listed twice")]
    DuplicateAuthorizationServer,
    #[error("scope must be a non-empty scope-token")]
    InvalidScope,
    #[error("scope is listed twice")]
    DuplicateScope,
    #[error("resource_name must be non-empty and have no control characters")]
    InvalidResourceName,
    #[error("documentation, policy and terms of service URLs must be http or https")]
    InvalidDocumentUrl,
}

impl ProtectedResourceMetadata {
    /// F-1, F-2. `bearer_methods_supported` is `["header"]`, every other member is empty.
    pub fn new(resource: &str) -> Result<Self, ProtectedResourceMetadataError>;
    /// F-4. Appends one issuer identifier.
    pub fn with_authorization_server(self, issuer: &str) -> Result<Self, ProtectedResourceMetadataError>;
    /// F-5. Replaces the list; an empty list leaves the member out.
    pub fn with_scopes_supported<I, S>(self, scopes: I) -> Result<Self, ProtectedResourceMetadataError>
    where I: IntoIterator<Item = S>, S: Into<String>;
    /// F-6.
    pub fn with_resource_name(self, name: impl Into<String>) -> Result<Self, ProtectedResourceMetadataError>;
    pub fn with_resource_documentation(self, url: Url) -> Result<Self, ProtectedResourceMetadataError>;
    pub fn with_resource_policy_uri(self, url: Url) -> Result<Self, ProtectedResourceMetadataError>;
    pub fn with_resource_tos_uri(self, url: Url) -> Result<Self, ProtectedResourceMetadataError>;

    /// The resource identifier, exactly as given to `new`.
    pub fn resource(&self) -> &str;
    pub fn authorization_servers(&self) -> &[String];
    pub fn scopes_supported(&self) -> &[String];
    /// `"header"`, then `"body"` when the form body is allowed (F-9).
    pub fn bearer_methods_supported(&self) -> &[&'static str];
    pub fn resource_name(&self) -> Option<&str>;
    pub fn resource_documentation(&self) -> Option<&Url>;
    pub fn resource_policy_uri(&self) -> Option<&Url>;
    pub fn resource_tos_uri(&self) -> Option<&Url>;

    /// F-3. For example `/.well-known/oauth-protected-resource/mcp`.
    pub fn well_known_path(&self) -> String;
    /// F-3. For example `https://api.example/.well-known/oauth-protected-resource/mcp`.
    pub fn well_known_url(&self) -> Url;

    /// F-8. A router with `GET <well_known_path>` only. Merge it at the root of the app,
    /// outside the `BearerLayer`.
    pub fn router<S>(&self) -> axum::Router<S>
    where S: Clone + Send + Sync + 'static;
}

/// F-8: 200, the JSON body, `Content-Type`, `Cache-Control` and `Access-Control-Allow-Origin`.
impl axum::response::IntoResponse for ProtectedResourceMetadata { /* … */ }
```

`BearerConfig`（`crates/bearer/src/config.rs`）への追加:

```rust
pub enum BearerConfigError {
    // existing: EmptyResource, ZeroMaxFormBytes
    /// The metadata's `resource` differs from this config's Resource URI.
    #[error("metadata resource does not match the configured resource")]
    MetadataResourceMismatch,
}

impl BearerConfig {
    /// F-10. Sets the challenge's `resource_metadata` to `metadata.well_known_url()` and keeps
    /// `bearer_methods_supported` in step with `allow_form_body`.
    pub fn with_metadata(self, metadata: ProtectedResourceMetadata) -> Result<Self, BearerConfigError>;
    /// F-11.
    pub fn metadata(&self) -> Option<&ProtectedResourceMetadata>;
}
```

### 4.2 ファサード（`crates/komainu/src/builder.rs`）

```rust
impl Komainu {
    /// F-12. Protected resource metadata (RFC 9728) for a resource server that accepts this
    /// server's tokens, with `authorization_servers` set to the issuer.
    #[cfg(feature = "http")]
    pub fn protected_resource_metadata(
        &self,
        resource: &str,
    ) -> Result<komainu_bearer::ProtectedResourceMetadata, komainu_bearer::ProtectedResourceMetadataError>;
}
```

issuer は `self.metadata().issuer`（`HttpConfig` の `public_base_url` で、末尾の `/` は除かれている）。

### 4.3 配信する JSON の例

Resource 識別子 `https://api.example/mcp`、`allow_form_body(false)`、全項目を設定したとき（実際の本文は改行・空白なしの 1 行。`serde_json::to_vec` の出力）:

```json
{"resource":"https://api.example/mcp","authorization_servers":["https://auth.example"],"scopes_supported":["mcp:read","mcp:write"],"bearer_methods_supported":["header"],"resource_name":"Example MCP server","resource_documentation":"https://api.example/docs","resource_policy_uri":"https://api.example/policy","resource_tos_uri":"https://api.example/tos"}
```

`new("https://api.example/mcp")` だけのとき:

```json
{"resource":"https://api.example/mcp","bearer_methods_supported":["header"]}
```

## 5. コンポーネント詳細

### 5.1 `ProtectedResourceMetadata`（`crates/bearer/src/metadata.rs`）

#### データ

| フィールド | 型 | JSON | 出さない条件 |
|---|---|---|---|
| `resource` | `String` | `resource` | なし |
| `authorization_servers` | `Vec<String>` | `authorization_servers` | 空 |
| `scopes_supported` | `Vec<String>` | `scopes_supported` | 空 |
| `bearer_methods_supported` | `Vec<&'static str>` | `bearer_methods_supported` | なし |
| `resource_name` | `Option<String>` | `resource_name` | `None` |
| `resource_documentation` | `Option<Url>` | `resource_documentation`（`Url::as_str()`） | `None` |
| `resource_policy_uri` | `Option<Url>` | `resource_policy_uri` | `None` |
| `resource_tos_uri` | `Option<Url>` | `resource_tos_uri` | `None` |

宣言の順を F-7 のメンバーの順にし、`#[serde(skip_serializing_if = ...)]` で空を出さない。`Url` は `serde` の機能を使わず、`serialize_with` で `as_str()` を出す（`url` の `serde` 機能は有効にしない）。

#### 振る舞い

- URL の検証（`resource` と `authorization_servers` で共通の private 関数）: `Url::parse` が成功する → 正規形（§2.3 の用語）→ scheme と host（`Challenge::with_resource_metadata` と同じ判定。共通の `pub(crate)` 関数に切り出す）→ `url.query().is_none() && url.fragment().is_none()` かつ入力に `?` と `#` がない → `url.username()` が空で `url.password()` が `None` → `url.path_segments()` のどれも `:`・`*` で始まらない。どれかが成り立たなければ呼び出し元の変種のエラー。
- `well_known_path`: `url.path()` が `/` なら `/.well-known/oauth-protected-resource`、そうでなければ `/.well-known/oauth-protected-resource` + `url.path()`（`url` は `resource` を parse したもの。パスは percent-encode 済みの文字列をそのまま使う）。
- `well_known_url`: `resource` を parse した `Url` に `set_path(&self.well_known_path())` したもの。`resource` は検証済みなので失敗しない。
- `router`: `Router::new().route(&self.well_known_path(), get(<self の clone を Arc で持つハンドラ>))`。ハンドラは `IntoResponse` と同じ応答を返す。`:`・`*` で始まるセグメントは F-1 で拒否済みで、`{`・`}` は url crate が percent-encode するので、axum のパラメーターとは解釈されず panic もしない。
- `IntoResponse`: 本文は `serde_json::to_vec(&self)`（文字列とその一覧だけなので失敗しない。`expect` でよい）。ヘッダーは F-8 の 3 つ。Content-Type の値は `metadata.rs` に private の定数 `JSON_CONTENT_TYPE = "application/json;charset=UTF-8"` として置く（`komainu-http` の同名の定数と同じ値）。

#### エラー

| 状況 | 返すもの | 呼び出し側の扱い |
|---|---|---|
| Resource 識別子が F-1 に合わない | `InvalidResource` | 設定の誤り。起動時に止める |
| issuer が F-4 に合わない／重複 | `InvalidAuthorizationServer`／`DuplicateAuthorizationServer` | 同上 |
| scope が F-5 に合わない／重複 | `InvalidScope`／`DuplicateScope` | 同上 |
| `resource_name` が F-6 に合わない | `InvalidResourceName` | 同上 |
| 文書の URL が http(s) でない | `InvalidDocumentUrl` | 同上 |

#### 受け入れ条件（単体テスト、`metadata.rs` の `#[cfg(test)]`）

- 受け付ける: `https://api.example`、`https://api.example/`、`https://api.example/mcp`、`https://api.example/mcp/`、`https://api.example:8443/a/b`、`http://localhost:3000/api`、`http://127.0.0.1/api`、`http://[::1]:8080`。
- 拒否する（`InvalidResource`）: `http://api.example/mcp`（ループバック以外の http）、`ftp://api.example`、`https://api.example/mcp?x=1`、`https://api.example/mcp?`、`https://api.example/mcp#f`、`https://api.example/mcp#`、`https://API.example/mcp`（正規形でない）、`https://api.example/a/../b`（正規形でない）、`https://api.example/a b`（正規形でない）、`https://user@api.example/mcp`・`https://user:pw@api.example/mcp`（userinfo）、`https://api.example/:v1`・`https://api.example/a/*x`（`:`・`*` で始まるセグメント。`https://api.example/a:b` は受け付ける）、`not a url`、空文字列。
- F-3 の例 3 つのパスと URL が一致する。`https://api.example/%E3%81%82` のパスは `/.well-known/oauth-protected-resource/%E3%81%82`。
- F-4: `https://u@auth.example` は `InvalidAuthorizationServer`。`https://auth.example` を 2 回足すと 2 回目が `DuplicateAuthorizationServer`。`https://auth.example` と `https://auth.example/` は両方載る。`http://auth.example` は `InvalidAuthorizationServer`。
- F-5: `["read", "write"]` は受け付ける。`["read", "read"]` は `DuplicateScope`、`[""]`・`["a b"]`・`["a\"b"]` は `InvalidScope`。
- F-6: `""`・`"a\nb"` は `InvalidResourceName`。`mailto:x@example.com` は `InvalidDocumentUrl`。
- F-7: §4.3 の 2 つの例と同じ設定で、JSON 文字列が §4.3 の 1 行の文字列と完全一致する。
- F-8（`router()` に tower の `oneshot`）: well-known のパスへの GET が 200・F-8 の 3 ヘッダー・§4.3 の本文。HEAD が 200・同じヘッダー・空の本文。POST が 405。`/.well-known/oauth-protected-resource`（Resource にパスがあるとき）が 404。`/%e3%81%82` 版（Resource が `/%E3%81%82` のとき）が 404。

### 5.2 `BearerConfig` の拡張（`crates/bearer/src/config.rs`）

#### データ

`BearerConfig` に `metadata: Option<ProtectedResourceMetadata>` を足す。

#### 振る舞い

- `with_metadata(m)`: `m.resource() != self.resource` なら `MetadataResourceMismatch`。一致すれば、`m` の `bearer_methods_supported` を `self.allow_form_body` に合わせ（F-9）、`self.challenge` の `resource_metadata` を `m.well_known_url()` にして、`self.metadata = Some(m)`。
- `allow_form_body(allow)`: 既存の処理に加え、メタデータがあればその `bearer_methods_supported` を合わせる。
- `with_challenge(c)`: 既存の処理に加え、メタデータがあれば `c` の `resource_metadata` をメタデータの URL で上書きしてから保持する。
- `bearer_methods_supported` を書き換える `pub(crate) fn set_form_body_method(&mut self, allow: bool)` を `ProtectedResourceMetadata` に置く。`Challenge` の `resource_metadata` を検証なしで入れる `pub(crate)` の手段が要れば `challenge.rs` に足す（検証済みの URL なので `with_resource_metadata` が失敗しないことを `expect` で表してもよい）。

#### 受け入れ条件（`config.rs` の単体テストと `crates/bearer/tests/metadata.rs`）

- `BearerConfig::new("https://api.example/mcp")` に `new("https://api.example/mcp/")` のメタデータを渡すと `MetadataResourceMismatch`。
- 一致するメタデータを渡すと、`challenge()` で作る 401 の `WWW-Authenticate` が `Bearer resource_metadata="https://api.example/.well-known/oauth-protected-resource/mcp"` になる。`with_realm("api")` の challenge を先に `with_challenge` していれば `Bearer realm="api", resource_metadata="…"`。
- `with_metadata` のあとに `with_challenge(Challenge::new().with_resource_metadata(<別の URL>)?)` を呼んでも、`resource_metadata` はメタデータの URL のまま。
- `allow_form_body(true)` を `with_metadata` の前に呼んでも後に呼んでも、`metadata().unwrap().bearer_methods_supported()` は `["header", "body"]`。
- `with_metadata` を 2 回呼ぶと、`metadata()` と `resource_metadata` は 2 回目の値になる（Resource が同じで `resource_name` だけ違う 2 つで確かめる）。
- `crates/bearer/tests/metadata.rs`（結合テスト、tower の `oneshot`）: `BearerLayer` を `route_layer` にした API のルートに `config.metadata().unwrap().router()` を merge した `Router` で、メタデータの GET がトークンなしで 200 になり、API へのトークンなしの GET が 401 で `WWW-Authenticate` に `resource_metadata` が載る。単体の router のテストは T1 の `metadata.rs` に書くので、ここでは繰り返さない。

### 5.3 ファサード・例・テスト

- `Komainu::protected_resource_metadata`: §4.2。`crates/komainu/src/lib.rs` の rustdoc の機能表の `http` 行は「Bearer token helpers and protected resource metadata」に直す（T3）。
- 例 `crates/komainu/examples/resource_server.rs`: `komainu.protected_resource_metadata(RESOURCE)?.with_scopes_supported(["read"])?` を作り、`BearerConfig::new(RESOURCE)?.with_metadata(metadata)?` を使う。`app` に `config.metadata().expect("set above").router()` を merge する。冒頭の doc コメントと `println!` に、メタデータの `curl` を足す。
- `crates/komainu/tests/resource_server.rs`: 例と同じ組み立てに直し、F-13 の 2 点（401 の `WWW-Authenticate` の完全一致、メタデータの GET の `resource`・`authorization_servers`・`scopes_supported`・`bearer_methods_supported`）を足す。`HttpConfig::new_insecure("http://auth.internal")` と `HttpConfig::new("https://Auth.example")`（`Komainu::build` は issuer と `public_base_url` の一致を求めるので、`ApplicationConfig::new` にも同じ文字列を渡す）の `Komainu` で `protected_resource_metadata` が `InvalidAuthorizationServer` になるテストも、同じ `crates/komainu/tests/resource_server.rs`（`required-features = ["http", "std"]`）に足す。

### 5.4 ドキュメント

- `docs/security/rfc9728.md`（新規）: `docs/security/rfc6750.md` と同じ形（英語、冒頭の説明、Checked on、Keep it current、Design notes、See also、`Status` の凡例、Section・Requirement・Status・Notes の表、`## Using it`）。行: §1.2（Resource 識別子: https、fragment なし、query は拒否）、§2（各メンバー。対応する 8 項目は `Met`。本書 §2.2「やらないこと」で除外した 6 項目のうち、`dpop_signing_alg_values_supported` と `dpop_bound_access_tokens_required` は `Gap (#32)`、残りの 4 項目は `Not implemented` とその理由）、§2.1（言語タグ: `Not implemented`）、§2.2（`signed_metadata`: `Not implemented`）、§3.1（パス挿入）、§3.2（200、Notes には実際の値 `application/json;charset=UTF-8` を書く）、§3.3（クライアントの検証: `Not applicable`。RS 側は `resource` を Resource 識別子と同じ文字列にする: `Met`）、§4（AS メタデータの `protected_resources`: `Not implemented`）、§5.1（`resource_metadata` 属性: `Met`、`BearerConfig::with_metadata` で自動）、§7.1（TLS: 利用側の責務で `Not applicable`）、§7.3（なりすまし: `Met`）。
- `docs/security/rfc6750.md` の RFC 9728 §5.1 の行: 「komainu does not serve the metadata document itself」を、`BearerConfig::with_metadata` と `ProtectedResourceMetadata::router` の説明に変え、`rfc9728.md` へリンクする。See also に `rfc9728.md` を足す。
- README: 機能一覧の Bearer の項の近くに RFC 9728 の項を足し、チェックリストの段落に `docs/security/rfc9728.md` を足す。
- CHANGELOG の `[Unreleased]` `### Added` に、追加した公開 API（`ProtectedResourceMetadata`、`ProtectedResourceMetadataError`、`BearerConfig::with_metadata` / `metadata`、`BearerConfigError::MetadataResourceMismatch`、`Komainu::protected_resource_metadata`）、例の変更、チェックリストを、既存の komainu-bearer の項とは別の新しい箇条として足す。
- `crates/bearer/README.md`（crate のトップ文書）の説明と `crates/bearer/Cargo.toml` の `description` に、RFC 9728 の保護リソースメタデータを足す。`keywords` は変えない（上限の 5 個）。
- `docs/design/bearer-token/README.md` は変えない。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2 --> T3 --> T4
```

各コミットの本文に `Refs #30` を付ける。

### T1. `ProtectedResourceMetadata`

- 依存: なし
- 対象: `crates/bearer/Cargo.toml`（`serde`、`serde_json` を `[dependencies]` に）、`crates/bearer/src/metadata.rs`（新規）、`crates/bearer/src/lib.rs`、`crates/bearer/src/challenge.rs`（scheme・host の判定を `pub(crate)` 関数に切り出す）
- 内容: §4.1 の `ProtectedResourceMetadata` と `ProtectedResourceMetadataError`、§5.1。F-1〜F-8。`bearer_methods_supported` を書き換える `pub(crate)` のメソッドは T2 で足す。
- 完了条件: §5.1 の受け入れ条件の単体テスト（router のテストを含め、すべて `metadata.rs` の `#[cfg(test)]`）が通る。既存の `challenge.rs` のテストが通る。コミットは `feat(bearer):`。
- 検証: `cargo test -p komainu-bearer`、`cargo clippy -p komainu-bearer --all-targets -- -D warnings`、`RUSTDOCFLAGS="-D warnings" cargo doc -p komainu-bearer --no-deps`

### T2. `BearerConfig::with_metadata`

- 依存: T1
- 対象: `crates/bearer/src/config.rs`、`crates/bearer/src/metadata.rs`（`set_form_body_method`）、`crates/bearer/src/challenge.rs`（必要なら）、`crates/bearer/tests/metadata.rs`（新規）
- 内容: §4.1 の `BearerConfig` の追加、§5.2。F-9〜F-11。
- 完了条件: §5.2 の受け入れ条件のテストが通る。コミットは `feat(bearer):`。
- 検証: T1 と同じコマンド

### T3. ファサードと例

- 依存: T2
- 対象: `crates/komainu/src/builder.rs`、`crates/komainu/src/lib.rs`（機能表の `http` 行）、`crates/komainu/examples/resource_server.rs`、`crates/komainu/tests/resource_server.rs`
- 内容: §4.2、§5.3。F-12、F-13。
- 完了条件: §5.3 のテスト（F-13 は `crates/komainu/tests/resource_server.rs` の `oneshot` で確かめる）が通る。例がビルドできる。`cargo run -p komainu --example resource_server` と curl での確認は任意。コミットは `feat(komainu):`。
- 検証: `cargo test -p komainu --all-features`、`cargo build -p komainu --example resource_server`、N-3 のコマンド

### T4. ドキュメント

- 依存: T3
- 対象: `docs/security/rfc9728.md`（新規）、`docs/security/rfc6750.md`、`README.md`、`CHANGELOG.md`、`crates/bearer/README.md`、`crates/bearer/Cargo.toml`（`description`）
- 内容: §5.4。
- 完了条件: §5.4 の各ファイルが更新され、`rfc9728.md` の表の各行の `Notes` がコード上の名前（型・メソッド・ファイル）を指す。外部 URL 以外のリンク先がすべて存在する。コミットは `docs:`。
- 検証: 次のコマンドが標準出力・標準エラーとも何も出さない（リンクの `#` より前のパスを、各ファイルのディレクトリ基準で確かめる）。あわせて N-3 のコマンド

  ```sh
  for f in docs/security/rfc9728.md docs/security/rfc6750.md README.md; do
    [ -e "$f" ] || { echo "$f: missing"; continue; }
    d=$(dirname "$f")
    grep -o '](\([^)]*\))' "$f" | sed 's/^](//; s/)$//; s/#.*//' | grep -v '^https\?:' | grep -v '^$' |
      while read -r l; do [ -e "$d/$l" ] || echo "$f: $l"; done
  done
  ```

## 7. 未決事項

なし。
