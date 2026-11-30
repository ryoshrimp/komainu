# 認可サーバーメタデータの公開項目の拡張 設計書

- 状態: 実装済み
- 最終更新: 2026-11-30
- 関連: [Issue #23](https://github.com/ryoshrimp/komainu/issues/23)、[RFC 8414](https://www.rfc-editor.org/rfc/rfc8414) §2・§2.1、[認可サーバーメタデータ設計書](../authorization-server-metadata/README.md)（U-1）、[署名鍵設計書](../signing-keys/README.md)、[保護リソースメタデータ設計書](../protected-resource-metadata/README.md)（人が読む項目の前例）

## 1. 概要

`GET /.well-known/oauth-authorization-server` で返すメタデータ（RFC 8414）に、次の 3 つを足す。

1. 運用者が手で書く項目: `service_documentation`、`op_policy_uri`、`op_tos_uri`、`ui_locales_supported`
2. `scopes_supported` を載せない設定（スコープ一覧を公開したくない運用向け）
3. 署名付きメタデータ `signed_metadata`（RFC 8414 §2.1）。AS の署名鍵で署名し、鍵（kid）が変わるまで同じ JWT を使い回す

設定は、単体サーバーでは TOML の `[metadata]` セクション、組み込みでは `komainu_http::MetadataConfig` で行う。サーバーは `[metadata]` を `MetadataConfig` に変換するので、内容は同じになる。Issue #23 のうち「組み込み利用者が任意のフィールドを追加できる API」は今回は作らず、別の Issue に切り出す（§2.2）。

## 2. 要件

### 2.1 利用者と目的

| 利用者 | 目的 |
| --- | --- |
| 単体サーバーの運用者 | 説明ページ・利用規約・ポリシーの URL と UI の言語を、設定ファイルだけで公開する。スコープ一覧を隠す。署名付きメタデータを有効にする |
| komainu を組み込む開発者 | 同じことを Rust の値で設定する。issuer にパスがあって自前のルートで配信するときも、ルーターと同じ応答（署名を含む）を返す |
| クライアント | `signed_metadata` を AS の `jwks_uri` の鍵で検証し、署名された値を使う（RFC 8414 §2.1） |

### 2.2 スコープ

やること:

- `komainu_http::MetadataConfig`（値の検証つき）と `AppState::with_metadata_config`
- `AuthorizationServerMetadata` への 4 項目の追加と、`scopes_supported` を外す設定
- `signed_metadata`: application の `CachedJwtSigner`（鍵ごとのキャッシュ）、ハンドラーでの付与、失敗時の扱い
- `AppState::metadata_response` / `Komainu::metadata_response`（ルーターと同じ応答を組み込み側が自前のルートで返すため）
- facade の `KomainuBuilder::with_metadata_config` と、署名が無効なのに `signed_metadata` を求めたときの `BuildError`
- サーバー設定の `[metadata]` セクション、検証、配線、設定例
- ドキュメント: README、getting-started、CHANGELOG、`docs/security/rfc8414.md`（新規）、旧設計書の U-1

やらないこと:

- 組み込み利用者が任意のフィールドを追加できる API。PR の作成時に別の Issue を立て、#23 はこの PR で閉じる
- 言語タグ付きの人が読む項目（RFC 8414 §2 の `service_documentation#ja` など）
- `ui_locales_supported` の値を、実際の画面の言語と突き合わせること（`ScreenRenderer` は組み込み側が実装するので、komainu には分からない）
- BCP 47 のレジストリ（IANA Language Subtag Registry）との照合。書式だけを確かめる。私用タグ（`x-private`）と grandfathered タグ（`i-klingon`）は書式で拒否する（UI の言語として使う場面がないため）
- `signed_metadata` の署名アルゴリズムを別に選ぶ設定。`[signing].algorithms` の先頭を使う
- `signed_metadata` の JWT に `exp` を付けること、OpenID Connect の `/.well-known/openid-configuration`
- `max-age` を設定可能にすること（旧設計書 U-3 のまま）

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
| --- | --- | --- |
| F-1 | 手書きの URL 項目を載せる | `MetadataConfig::new().with_service_documentation(Url::parse("https://docs.example.com/").unwrap())` を渡したとき、本文に `"service_documentation": "https://docs.example.com/"` が出る（値は `Url::as_str()`）。`op_policy_uri`・`op_tos_uri` も同じ。設定しない項目のキーは出ない |
| F-2 | URL の scheme を確かめる | `ftp://example.com/` や `mailto:a@example.com` を渡すと `MetadataConfigError::InvalidDocumentUrl` になる。`http://` と `https://` は受け付ける |
| F-3 | UI の言語を載せる | `with_ui_locales_supported(["ja", "en-US"])` のとき本文に `"ui_locales_supported": ["ja", "en-US"]`（渡した順と大文字小文字のまま）。空の一覧を渡すとキーは出ない |
| F-4 | 言語タグの書式を確かめる | §4.2 の書式に合わない値（`""`、`"j"`、`"ja_JP"`、`"123"`、`"ja-"`、`"en-abcdefghi"`）は `MetadataConfigError::InvalidUiLocale(値)`。大文字小文字を無視して同じ値が 2 回あれば（`["en-US", "en-us"]`）`MetadataConfigError::DuplicateUiLocale("en-us")`（2 回目の値） |
| F-5 | スコープ一覧を隠せる | スコープ `read`・`write` を設定し、`with_publish_scopes(false)` を渡すと `scopes_supported` のキーが出ない。既定（`true`）では今までどおり出る |
| F-6 | 署名付きメタデータを載せる | 署名鍵が有効で `with_signed_metadata(true)` のとき、本文の最後のメンバーとして `signed_metadata`（compact JWS の文字列）が出る。§4.4 のクレームを持ち、`GET /jwks` の鍵で検証できる。ヘッダーの `alg` は `[signing].algorithms` の先頭、`kid` はその時点の有効な鍵 |
| F-7 | 鍵が変わるまで署名を使い回す | 同じ鍵が有効な間に 2 回 GET すると、`signed_metadata` の文字列が完全に一致する。`SigningKeyService::rotate_now` で鍵を替えた後の GET では、`kid` が新しい鍵のものに変わり、`iat` がその時刻になる |
| F-8 | 署名に失敗しても応答する | `signed_metadata` を作れないとき（有効な鍵がない、署名済みの JWT がないままストアが落ちている、など。§4.1）は 200 で、`signed_metadata` だけを除いた本文を返し、`Cache-Control: no-store` と `Pragma: no-cache` を付ける。`Access-Control-Allow-Origin: *` と `Content-Type` は成功時と同じ。`tracing::warn!` を出すこと（コードレビューで確かめる） |
| F-8a | ストア障害の間は直前の署名を使う | 一度署名した後にストアが落ちたとき（`SigningKeyError::Store`）は、直前の `signed_metadata` を付けて成功時と同じ応答（`public, max-age=3600`）を返す |
| F-9 | 署名なしは今までどおり | `with_signed_metadata(false)`（既定）のときは署名を試みず、本文とヘッダーは今の実装と同じ（`Cache-Control: public, max-age=3600`） |
| F-10 | 組み込み側が同じ応答を返せる | `AppState::metadata_response().await` と `Komainu::metadata_response().await` の状態コード・§4.4 の表のヘッダー・本文（`signed_metadata` の文字列を含む）が、同じ状態で `GET /.well-known/oauth-authorization-server` に送った応答と一致する |
| F-11 | `with_*` の順に結果が左右されない | `AppState` で `with_metadata_config` と `with_signing_keys`・`with_registration`・`with_client_metadata_document` をどの順で呼んでも、`AppState::metadata()` の値と配信する本文が同じになる |
| F-12 | 署名が無効なのに求めたら起動時に止める | facade: `ApplicationConfig::signing` が `None` で `with_signed_metadata(true)` の `MetadataConfig` を渡すと、`KomainuBuilder::build` が `BuildError::SignedMetadataRequiresSigning`。サーバー: `[signing]` が無効（`encryption_key` が空）で `metadata.signed_metadata = true` のとき、設定の検証が `metadata.signed_metadata requires signing to be enabled (set signing.encryption_key)` で失敗する |
| F-13 | TOML で設定できる | `[metadata]` の 6 キー（§4.6）が `MetadataConfig` の対応するメソッドに渡る。URL が絶対 URL でない、または F-2・F-4 に当たる値は、`metadata.<キー>: <理由>` の形の設定エラーで起動しない |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
| --- | --- | --- | --- |
| N-1 | 性能 | 署名は鍵（kid）が変わったときだけ行う。キャッシュが当たる間のリクエストは、`SigningKeyService` の鍵キャッシュの参照と文字列のシリアライズだけで済む（JWS の計算をしない） | F-7 のテスト（同じ文字列が返ること）とコードレビュー |
| N-2 | 可用性 | 署名の失敗でメタデータ自体を返せなくならない。ストア障害の間も、署名済みなら `signed_metadata` を出し続ける | F-8・F-8a のテスト |
| N-3 | キャッシュの正しさ | 署名に失敗した応答を共有キャッシュに残さない | F-8 のテスト（`no-store`） |
| N-4 | 安全性 | `signed_metadata` は AS が公開している鍵（`GET /jwks`）だけで署名する | F-6 のテスト（`GET /jwks` の鍵で検証） |

### 2.5 前提と制約

- 署名鍵の基盤（`SigningKeyService`、鍵のキャッシュ、ローテーション、`GET /jwks`）は実装済み。退役した鍵も `retire_overlap_days` の間は JWKS に残るので、`max-age=3600` のキャッシュで古い `signed_metadata` を受け取ったクライアントも検証できる
- `SigningConfig::new` は空のアルゴリズム一覧を拒否するので、「先頭」は常にある
- `AuthorizationServerMetadata` は `#[non_exhaustive]` なので、フィールドの追加は破壊的変更ではない
- 新しい依存は追加しない（`url`、`serde_json`、`tracing` は `komainu-http` の既存の依存）。`komainu-jose` は `komainu-http` では dev-dependency にしかないので、JWT のクレームは application（`CachedJwtSigner`）の中で組み立てる（§4.1）。`crates/server/Cargo.toml` には `url` がすでにある
- サーバー設定は `crates/server/src/config.rs` の `DEFAULTS` に既定値を書き、`Config` の各セクションは必須フィールドとして読む（既存の方式）

## 3. 全体構成

```mermaid
flowchart LR
  TOML["[metadata]"] -->|config.rs: metadata_config| MC[MetadataConfig]
  MC --> KB[KomainuBuilder::with_metadata_config]
  KB --> AS[AppState::with_metadata_config]
  AS --> MD[AuthorizationServerMetadata]
  AS --> SG[CachedJwtSigner]
  SK[SigningKeyService] --> SG
  H[GET /.well-known/oauth-authorization-server] --> R[AppState::metadata_response]
  R --> MD
  R -->|signed_metadata 有効時| SG
```

| コンポーネント | 責務 | 配置 | 詳細 |
| --- | --- | --- | --- |
| `CachedJwtSigner` | 有効な鍵で JWT を署名し、同じ kid の間は結果を使い回す | `crates/application/src/signing/cached.rs`（新規） | §4.1 |
| `MetadataConfig` | 手書き項目・スコープ公開・署名の設定と、その検証 | `crates/http/src/metadata.rs` | §4.2 |
| `AuthorizationServerMetadata` | 追加の 4 項目を持ち、設定に従って `scopes_supported` を空にする | `crates/http/src/metadata.rs` | §4.3 |
| `AppState` | 設定を受け取り、メタデータと署名器を組み立てる。応答を作る | `crates/http/src/state.rs`、`crates/http/src/metadata.rs` | §4.3、§4.4 |
| facade | `with_metadata_config`、`metadata_response`、`BuildError` | `crates/komainu/src/builder.rs` | §4.5 |
| サーバー設定 | `[metadata]` の読み込み・検証・変換 | `crates/server/src/config.rs`、`crates/server/src/wiring.rs` | §4.6 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
| --- | --- | --- | --- |
| 署名のタイミング | リクエスト時に有効な鍵を確かめ、kid が変わったときだけ署名 | 起動時に 1 回だけ署名すると、その鍵が JWKS から消えた後に検証できなくなる | 起動時に 1 回（上の理由）、毎リクエスト署名（無駄な計算） |
| 失敗時の応答 | `signed_metadata` を除いて 200、`no-store` | `signed_metadata` は任意項目なのでクライアントは壊れない。障害時にメタデータ全体を失わない | 503（障害でメタデータが取れなくなる） |
| 言語タグの検証 | 書式だけ（§4.2） | レジストリ照合は依存かデータの同梱が必要で、運用者の誤記防止には書式で足りる | `language-tags` crate などによる完全な検証 |
| 設定の型の置き場所 | `komainu-http` | メタデータの JSON は http 層の責務（旧設計書 §3） | `ApplicationConfig`（URL や言語は application の判断に使わない） |

### 3.2 主要な流れ

起動時:

1. サーバーは `[metadata]` を `metadata_config()`（§4.6）で `MetadataConfig` にし、`KomainuBuilder::with_metadata_config` に渡す
2. `KomainuBuilder::build` は `signed_metadata` と `ApplicationConfig::signing` の組み合わせを確かめ（F-12）、`AppState::new(...)` に `.with_metadata_config(config)` を足す
3. `AppState` は `MetadataConfig` と署名鍵サービスの両方がそろった時点で `CachedJwtSigner::new(service, algorithms[0])` を作る（どちらを後に呼んでも同じ、F-11）

リクエスト時（`signed_metadata` が有効なとき）:

```mermaid
sequenceDiagram
  participant C as Client
  participant H as metadata::serve
  participant S as CachedJwtSigner
  participant K as SigningKeyService
  C->>H: GET /.well-known/oauth-authorization-server
  H->>S: get_or_sign(issuer, metadata)
  S->>K: signer(alg)（鍵キャッシュ）
  alt kid がキャッシュと同じ
    S-->>H: キャッシュした JWT
  else kid が違う／キャッシュなし
    S->>S: iss・iat・メンバーで署名し、kid と JWT を保存
    S-->>H: 新しい JWT
  else ストア障害でキャッシュあり
    S-->>H: キャッシュした JWT
  end
  H-->>C: 200, 本文 + signed_metadata, max-age=3600
  Note over H,C: 失敗時は signed_metadata なし、no-store、Pragma: no-cache、warn ログ
```

## 4. コンポーネント間の契約

### 4.1 application: `CachedJwtSigner`（`crates/application/src/signing/cached.rs`、新規）

```rust
/// Signs a JWT with the active key of one algorithm and reuses the result while that key
/// stays active. Cheap to share behind an `Arc`.
pub struct CachedJwtSigner {
    service: Arc<SigningKeyService>,
    algorithm: SigningAlgorithm,
    // (kid of the key that signed, the compact JWT). std::sync::Mutex; never held across .await.
    cached: Mutex<Option<(String, Arc<str>)>>,
}

impl CachedJwtSigner {
    /// `algorithm` should be one of `service.config().algorithms()`; otherwise every call of
    /// `get_or_sign` fails with `SigningKeyError::AlgorithmNotEnabled`.
    pub fn new(service: Arc<SigningKeyService>, algorithm: SigningAlgorithm) -> Self;

    /// The algorithm given to `new`.
    pub fn algorithm(&self) -> SigningAlgorithm;

    /// Returns the cached JWT when the active key of the algorithm has the kid it was signed
    /// with. Otherwise signs `Claims { registered: { iss: issuer, iat: now }, custom: members }`
    /// (now: the service's clock) with that key (no `typ` header), caches it and returns it.
    /// When looking up the active key fails with `SigningKeyError::Store` and a JWT is
    /// cached, returns the cached JWT instead of the error.
    ///
    /// `members` must serialize to a JSON object without the registered claim names
    /// (`iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`). It is ignored on a cache hit.
    ///
    /// # Errors
    ///
    /// Whatever `SigningKeyService` returns when it looks up the active key
    /// (`AlgorithmNotEnabled`, `NoActiveKey`, `Store` with nothing cached, `Crypto`) or
    /// signs (`Crypto`, including the encoding errors of `komainu_jose::jwt::encode`).
    /// Nothing is cached on error.
    pub async fn get_or_sign<T: Serialize + ?Sized>(
        &self,
        issuer: &str,
        members: &T,
    ) -> Result<Arc<str>, SigningKeyError>;
}
```

- クレームの型は `komainu_jose::jwt::{Claims, RegisteredClaims}`（crate のルートには再エクスポートされていない）。`custom` には `members` の参照をそのまま入れる
- 有効な鍵の取得は既存の `SigningKeyService::signer`（`pub(crate)`）、署名は既存の `SigningKeyService::encode_jwt(&key, &claims, None)` を使う。こうすると、kid を確かめた鍵と署名する鍵が必ず同じになる
- ストア障害で直前の JWT を返すのは `Store` のときだけ。`NoActiveKey` などの他のエラーはキャッシュがあってもそのまま返す。キャッシュした JWT の鍵は退役しても `retire_overlap_days` の間は JWKS に残るので、検証できる
- `now` を `CachedJwtSigner` から取れるように、`SigningKeyService` に `pub(crate) fn now(&self) -> OffsetDateTime`（`self.clock.now()`）を足す
- kid は `SigningKey::kid()` の値（`Option<&Kid>`）。AS の鍵には必ず kid がある。`None` だったときは、キャッシュせずに毎回署名する（エラーにはしない）
- 同時に来たリクエストがどちらも署名することがあるが、後に書いた方が残るだけで、どちらの JWT も有効なので許す
- `crates/application/src/signing/mod.rs` に `mod cached; pub use cached::CachedJwtSigner;` を足し、`crates/application/src/lib.rs` の既存の signing の再エクスポートに並べる

### 4.2 http: `MetadataConfig`（`crates/http/src/metadata.rs`）

```rust
/// Optional members of the authorization server metadata. The default publishes no extra
/// member, publishes `scopes_supported` and does not sign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataConfig { /* private fields */ }

impl Default for MetadataConfig { /* Self::new() */ }

impl MetadataConfig {
    /// No optional member, `publish_scopes = true`, `signed_metadata = false`.
    pub fn new() -> Self;

    /// Sets `service_documentation`, replacing an earlier value.
    /// # Errors
    /// `InvalidDocumentUrl` unless the scheme is `http` or `https`.
    pub fn with_service_documentation(self, url: Url) -> Result<Self, MetadataConfigError>;
    /// Same rules as `with_service_documentation`.
    pub fn with_op_policy_uri(self, url: Url) -> Result<Self, MetadataConfigError>;
    /// Same rules as `with_service_documentation`.
    pub fn with_op_tos_uri(self, url: Url) -> Result<Self, MetadataConfigError>;

    /// Sets `ui_locales_supported` (replacing an earlier value), keeping order and case.
    /// An empty list omits the member.
    /// # Errors
    /// `InvalidUiLocale(tag)` for a tag that is not well-formed (see below);
    /// `DuplicateUiLocale(tag)` for the second of two tags that are equal ignoring ASCII case.
    pub fn with_ui_locales_supported<I, S>(self, tags: I) -> Result<Self, MetadataConfigError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>;

    /// `false` omits `scopes_supported`. Default `true`.
    pub fn with_publish_scopes(self, publish: bool) -> Self;

    /// `true` adds `signed_metadata` when signing keys are given
    /// (`AppState::with_signing_keys`). Default `false`.
    pub fn with_signed_metadata(self, enabled: bool) -> Self;

    pub fn service_documentation(&self) -> Option<&Url>;
    pub fn op_policy_uri(&self) -> Option<&Url>;
    pub fn op_tos_uri(&self) -> Option<&Url>;
    pub fn ui_locales_supported(&self) -> &[String];
    pub fn publish_scopes(&self) -> bool;
    pub fn signed_metadata(&self) -> bool;
}

/// Why a `MetadataConfig` value was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MetadataConfigError {
    #[error("documentation, policy and terms of service URLs must be http or https")]
    InvalidDocumentUrl,
    #[error("not a well-formed language tag: {0:?}")]
    InvalidUiLocale(String),
    #[error("duplicate language tag: {0:?}")]
    DuplicateUiLocale(String),
}
```

言語タグの書式（BCP 47 の簡略形。`InvalidUiLocale` の判定）:

- `-` で区切った各部分（サブタグ）が 1〜8 文字の ASCII 英数字
- 先頭のサブタグは 2〜8 文字の ASCII 英字
- 空文字列、空のサブタグ（`ja-`、`-ja`、`ja--JP`）、`_` などの他の文字を含むものは不可
- 例: 可 `ja`、`en-US`、`zh-Hant-TW`、`sr-Latn`、`de-CH-1996`。不可 `""`、`j`、`ja_JP`、`123`、`ja-`、`en-abcdefghi`

検証の範囲と順:

- URL は scheme（`http` / `https`）だけを確かめる。host・userinfo・fragment は確かめず、`Url` の値をそのまま `as_str()` で出す（`Url` は http(s) なら host を必ず持つ）
- `with_ui_locales_supported` は先頭から 1 つずつ、まず書式、次にそれまでの値との重複を確かめ、最初に見つけたエラーを返す（例: `["en", "ja_JP", "EN"]` は `InvalidUiLocale("ja_JP")`）

`crates/http/src/lib.rs` で `MetadataConfig` と `MetadataConfigError` を `pub use` する（`AuthorizationServerMetadata` と並べる）。あわせて `pub use url::Url;` を足し、利用者が `url` crate を自分で依存に足さなくても `komainu_http::Url` で値を作れるようにする。facade は `pub use komainu_http as http;` なので、`komainu::http::Url` でそのまま使える。

### 4.3 http: `AuthorizationServerMetadata` と `AppState`

`AuthorizationServerMetadata` に、既存の最後のフィールド `client_id_metadata_document_supported` の後へ次をこの順で足す（JSON のキーの順になる）。

```rust
    /// RFC 8414 §2. From `MetadataConfig::service_documentation`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_documentation: Option<String>,
    /// RFC 8414 §2. From `MetadataConfig::ui_locales_supported`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ui_locales_supported: Vec<String>,
    /// RFC 8414 §2. From `MetadataConfig::op_policy_uri`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op_policy_uri: Option<String>,
    /// RFC 8414 §2. From `MetadataConfig::op_tos_uri`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op_tos_uri: Option<String>,
```

- `AuthorizationServerMetadata::new` は 4 つとも空（`None` / 空の `Vec`）で作る。値は `Url::as_str()` の文字列
- `signed_metadata` はこの構造体に持たせない。応答を作るときにだけ足す（§4.4）。`AppState::metadata()` と `Komainu::metadata()` は署名なしの値を返し、その rustdoc にそう書く
- `MetadataConfig::publish_scopes()` が `false` のときは `scopes_supported` を空にする（キーが出ない）

`AppState` の変更:

```rust
pub struct AppState {
    // 既存フィールド ...
    pub(crate) metadata_config: Arc<MetadataConfig>,              // 既定 MetadataConfig::new()
    pub(crate) metadata_signer: Option<Arc<CachedJwtSigner>>,
}

impl AppState {
    /// Applies `config` to the metadata: the optional members, `publish_scopes` and
    /// `signed_metadata`. Replaces an earlier `MetadataConfig`. The result does not depend on
    /// the order of this and the other `with_*` methods. `signed_metadata` takes effect only
    /// together with `with_signing_keys`; without signing keys the member is never added.
    #[must_use]
    pub fn with_metadata_config(self, config: MetadataConfig) -> Self;

    /// The response of `GET /.well-known/oauth-authorization-server`, including
    /// `signed_metadata` when it is enabled. For embedders that serve the metadata from their
    /// own route (for example when the issuer has a path).
    pub async fn metadata_response(&self) -> Response;
}
```

- 順に依存しないようにするため、`with_metadata_config` と `with_signing_keys` は、どちらも最後に共通の内部処理（例: `fn rebuild_metadata(&mut self)`）を呼ぶ。この処理は、`MetadataConfig` の 4 項目と `publish_scopes` をメタデータに反映する。また、`metadata_config.signed_metadata()` が真で `signing_keys` があれば `metadata_signer` を `Some(Arc::new(CachedJwtSigner::new(service, service.config().algorithms()[0])))` にし、そうでなければ `None` にする。作り直すたびに新しい `CachedJwtSigner` を作り、古い署名を使い回さない
- `publish_scopes` を `false` から `true` に戻す設定を後から渡したときのために、反映は `token.server_capabilities()` のスコープから毎回作り直す（空にしたままにしない）
- `with_registration` と `with_client_metadata_document` は今のまま（自分のフィールドだけを変えるので、順に依存しない）

### 4.4 応答（`crates/http/src/metadata.rs`）

`metadata::serve` は `state.metadata_response().await` を返す。`metadata_response` は次のとおり動く。

1. `metadata_signer` が `None` なら、既存の `metadata_response(&state.metadata)`（同期関数）を返す。今と同じ応答になる（F-9）
2. `Some(signer)` なら、`signer.get_or_sign(&metadata.issuer, &*metadata)` を呼ぶ（`metadata` は `AuthorizationServerMetadata`。JSON のオブジェクトになり、登録済みクレーム名を持たないので §4.1 の条件を満たす。`issuer` はクレームの `iss` と本文のメンバーの両方に入る）
3. 成功したら、本文は `#[derive(Serialize)] struct Signed<'a> { #[serde(flatten)] metadata: &'a AuthorizationServerMetadata, signed_metadata: &'a str }` をシリアライズしたものにする（`signed_metadata` が最後のキーになる）。ヘッダーは既存と同じ 3 つ
4. 失敗したら `tracing::warn!(error = %error, "signed metadata could not be produced")` を出す。本文は署名なしと同じにし、`Cache-Control: no-store` と `Pragma: no-cache` にする（既存の `no-store` 応答と同じ組み合わせ）

署名する JWT（F-6）:

| 部分 | 内容 |
| --- | --- |
| ヘッダー | `alg`: `[signing].algorithms` の先頭（例: `ES256`）、`kid`: 有効な鍵の kid。`typ` は付けない |
| クレーム | `iss`（= `issuer`）、`iat`（署名した時刻、秒）、および `signed_metadata` を除く本文のメンバーすべて（キーと値は署名なしの本文と同じ。`issuer` も含む）。`exp`・`aud` は付けない |

応答ヘッダー:

| 場合 | `Content-Type` | `Cache-Control` | `Pragma` | `Access-Control-Allow-Origin` |
| --- | --- | --- | --- | --- |
| 署名なし（既定）／署名に成功（ストア障害で直前の JWT を使った場合を含む） | `application/json;charset=UTF-8` | `public, max-age=3600` | なし | `*` |
| 署名に失敗 | `application/json;charset=UTF-8` | `no-store` | `no-cache` | `*` |

`HEAD` は axum の既定どおりで、GET と同じヘッダーを返し、本文は空。`impl IntoResponse for AuthorizationServerMetadata` は今のまま（署名なし）にする。

### 4.5 facade（`crates/komainu/src/builder.rs`）

```rust
impl KomainuBuilder {
    /// Optional metadata members (RFC 8414). Default: `MetadataConfig::new()`.
    /// With `signed_metadata`, `ApplicationConfig::signing` must be set
    /// (otherwise `BuildError::SignedMetadataRequiresSigning`).
    #[cfg(feature = "http")]
    pub fn with_metadata_config(self, config: komainu_http::MetadataConfig) -> Self;
}

impl Komainu {
    /// Same response as the router's `GET /.well-known/oauth-authorization-server`
    /// (including `signed_metadata`). Use it from your own route when the issuer has a path.
    #[cfg(feature = "http")]
    pub async fn metadata_response(&self) -> axum::response::Response;
}

pub enum BuildError {
    // 既存 ...
    /// `MetadataConfig::signed_metadata` is on but `ApplicationConfig::signing` is `None`.
    #[cfg(feature = "http")]
    #[error("signed metadata requires signing; set ApplicationConfig::signing")]
    SignedMetadataRequiresSigning,
}
```

- `build` の中で `application_config.signing.is_none() && metadata_config.signed_metadata()` のとき、上のエラーを返す。検査は `AppState::new` を呼ぶ前に行う
- `AppState::new(...)` の鎖に `.with_metadata_config(metadata_config)` を足す（場所はどこでもよい。F-11 により順は結果に影響しない）
- 戻り値の型は `axum::response::Response`（`http` feature は `dep:axum` を含み、`Komainu::router()` も `axum::Router` を返している）
- `Komainu::metadata` の rustdoc にある「issuer にパスがあるとき」の説明を、`metadata_response` を使う形に直す。`metadata()` は署名なしの値であることも書く

### 4.6 サーバー設定（`crates/server/src/config.rs`、`crates/server/src/wiring.rs`）

`[metadata]` セクション:

| キー | 型 | 既定値 | 意味 |
| --- | --- | --- | --- |
| `service_documentation` | 文字列（省略可） | なし | 人が読む説明ページの URL。http か https の絶対 URL |
| `op_policy_uri` | 文字列（省略可） | なし | クライアント登録者向けのポリシーの URL |
| `op_tos_uri` | 文字列（省略可） | なし | 利用規約の URL |
| `ui_locales_supported` | 文字列の配列 | `[]` | UI の言語タグ（§4.2 の書式） |
| `publish_scopes` | bool | `true` | `false` で `scopes_supported` を出さない |
| `signed_metadata` | bool | `false` | `true` で `signed_metadata` を付ける。`[signing]` が有効であること |

- `Config` に `pub metadata: MetadataSection` を足す。`MetadataSection` の 3 つの URL は `#[serde(default)] Option<String>`、残りは必須フィールドとし、`DEFAULTS` に `[metadata]`、`ui_locales_supported = []`、`publish_scopes = true`、`signed_metadata = false` を足す
- 変換は `pub fn metadata_config(section: &MetadataSection) -> Result<MetadataConfig, ConfigError>` に 1 つにまとめる。`validate` と配線の両方がこれを呼ぶ（`client_metadata_document_parts` と同じやり方）
  - URL: `Url::parse` に失敗したら `metadata.<キー>: not an absolute URL: <エラー>`、`InvalidDocumentUrl` なら `metadata.<キー>: must be http or https`
  - 言語: `metadata.ui_locales_supported: <MetadataConfigError の Display>`
- `validate` で、`metadata.signed_metadata && !config.signing.enabled()` のとき、F-12 の文言のエラーにする
- 配線（`wiring.rs`）: `Settings` に `pub metadata: MetadataConfig` を足し、`Settings::from_config` の `Config` の分解に `metadata` を加えて `metadata_config(&metadata)?` で作る。`services(...)` に最後の引数 `metadata: MetadataConfig` を足し、その中で `KomainuBuilder::with_metadata_config(metadata)` を呼ぶ。`services` を呼んでいる `crates/server/src/serve.rs`、`crates/server/src/lib.rs`、`crates/server/tests/e2e_cimd.rs` は `settings.metadata`（テストでは `MetadataConfig::new()`）を渡すよう直す
- `Url` は `crates/server/Cargo.toml` の既存の `url` 依存のものを使う（`komainu_http::Url` と同じ型）
- `config/komainu.example.toml` に、`[clients]` の後にコメントアウトした `[metadata]` の例を足す（既存の書き方に合わせ、各キーに一行の説明を付ける）。`example_file_is_valid` テストが通ること
- 環境変数（`KOMAINU_METADATA__PUBLISH_SCOPES` など）は、既存の figment の仕組みでそのまま効く

## 5. コンポーネント詳細

§4 で契約まで書いた。内部の実装は次の点だけ守ればよい。

- `CachedJwtSigner` のテストは `crates/application/tests/signing.rs` の既存のヘルパー（環境、`claims(&env)`、時計の操作、`rotate_now`）を使う
- http のテストは `crates/http/tests/metadata.rs` に足す。署名鍵ありの `AppState` の作り方は、`crates/http/tests/jwks.rs` の `signing_harness()` に合わせる
- `signed_metadata` の検証には `komainu_jose::jwt::decode` を使わない（`aud` と `exp` を必須にしているため、`MissingClaim` で失敗する）。`GET /jwks` の本文から `JwkSet::from_json(..)?.keys()` で鍵を取り、`jws::verify(token, keys, &VerifyOptions::new())` で署名を確かめ、`Verified.payload` を `serde_json::Value` として読む
- 鍵がない状態は、`signing_harness()` で `rotate_due` を呼ばずに作る（`NoActiveKey`）。ストア障害は `harness.env.store.fail_next()` で作る（F-8a は、一度 GET して署名させた後、鍵キャッシュの TTL（`CACHE_TTL` = 60 秒）が切れるよう時計を `Duration::seconds(60)` 以上進めてから `fail_next()` して GET する。既存の `signing_within_the_cache_ttl_does_not_touch_the_store` と同じ進め方）

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2 --> T3 --> T4 --> T5
```

### T1. application: `CachedJwtSigner`

- 依存: なし
- 対象: `crates/application/src/signing/cached.rs`（新規）、`crates/application/src/signing/mod.rs`、`crates/application/src/lib.rs`、`crates/application/tests/signing.rs`
- 内容: §4.1（N-1 の土台）
- 完了条件（テスト）:
  - 同じ鍵が有効な間の 2 回の `get_or_sign` が同じ内容を返す（2 回目に別の `members` を渡しても、1 回目の JWT が返る）
  - `env.clock.advance(..)` で時計を進めて `rotate_now` した後の呼び出しでは、ヘッダーの `kid` が新しい鍵のものになり、payload の `iat` が進めた後の時計の値になる（ヘッダーは既存の `kid_of`、payload は `base64_url_decode` で読む）
  - 有効な鍵がないときは `SigningKeyError::NoActiveKey`、`SigningConfig` にないアルゴリズムでは `AlgorithmNotEnabled` になり、その後に鍵ができると署名できる（エラーをキャッシュしない）
  - 一度署名した後、時計を `Duration::seconds(60)` 以上進めて（鍵キャッシュの TTL を切らす）`env.store.fail_next()` すると、直前の JWT が返る。署名前に同じ障害を起こすと `SigningKeyError::Store`
- 検証: `cargo test -p komainu-application`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`

### T2. http: `MetadataConfig`、追加項目、署名付きの応答

- 依存: T1
- 対象: `crates/http/src/metadata.rs`、`crates/http/src/state.rs`、`crates/http/src/lib.rs`、`crates/http/tests/metadata.rs`（必要なら `crates/http/tests/common/mod.rs`）
- 内容: §4.2〜§4.4（F-1〜F-11、F-8a）
- 完了条件:
  - F-1〜F-5 を `MetadataConfig` の単体テストと、`crates/http/tests/metadata.rs` の HTTP テストで確かめる（F-4 は §4.2 の可・不可の例をすべて含める）
  - F-6・F-7: 署名鍵ありで GET し、`signed_metadata` を `GET /jwks` の鍵で検証する。クレームの `iss` と `iat` があり、他のクレームが署名なしの本文のメンバーと一致する。2 回の GET で文字列が一致し、`rotate_now` の後は `kid` が変わる
  - F-8: 鍵がない状態で 200、`signed_metadata` なし、`Cache-Control: no-store`、`Pragma: no-cache`
  - F-8a: 一度署名させた後のストア障害で、直前と同じ `signed_metadata` と `public, max-age=3600` が返る
  - F-9: 既存の `serves_the_document_with_headers` などがそのまま通る
  - F-10: `harness.state.metadata_response().await` とルーターの応答の状態コード・3 つのヘッダー・本文が一致する（署名あり・なしの両方）
  - F-11: 署名鍵・動的登録・client ID metadata document をすべて有効にし、`with_metadata_config` を最初に呼んだ `AppState` と最後に呼んだ `AppState` で、`metadata()` と本文（`signed_metadata` を除く）が等しく、`registration_endpoint` と `client_id_metadata_document_supported` が残り、どちらにも `signed_metadata` が付く
- 検証: `cargo test -p komainu-http`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo fmt --all -- --check`

### T3. facade

- 依存: T2
- 対象: `crates/komainu/src/builder.rs`、`crates/komainu/tests/builder.rs`
- 内容: §4.5（F-10、F-12 の facade 分）
- 完了条件:
  - `with_signed_metadata(true)` で署名なしの `ApplicationConfig` を渡すと `BuildError::SignedMetadataRequiresSigning`
  - `komainu::http::Url` で作った URL で `with_service_documentation` を設定した `MetadataConfig` を渡すと、`komainu.router()` の応答の本文に `service_documentation` が出る
  - `komainu.metadata_response().await` の本文が、`komainu.router()` に GET を送った本文と等しい
  - `Komainu::metadata` の rustdoc がパス付き issuer で `metadata_response` を案内している
- 検証: `cargo test -p komainu`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo doc -p komainu --no-deps`

### T4. サーバー設定

- 依存: T3
- 対象: `crates/server/src/config.rs`、`crates/server/src/wiring.rs`、`crates/server/src/serve.rs`、`crates/server/src/lib.rs`、`crates/server/tests/e2e_cimd.rs`、`config/komainu.example.toml`
- 内容: §4.6（F-12 のサーバー分、F-13）
- 完了条件（`config.rs` の単体テスト）:
  - `[metadata]` なしで読むと既定値（`publish_scopes = true`、`signed_metadata = false`、他は空）
  - 6 キーを書いたとき、`metadata_config` の結果の各ゲッターがその値になる
  - `service_documentation = "docs"`（相対）、`op_tos_uri = "ftp://x"`、`ui_locales_supported = ["ja_JP"]`、`["en", "EN"]` がそれぞれ `metadata.<キー>` で始まるエラーになる
  - 署名なしで `signed_metadata = true` のとき F-12 の文言のエラーになり、`encryption_key` を設定すると通る
  - `example_file_is_valid` が通る
  - 配線が `with_metadata_config` を呼んでいる（コードレビュー）
  - `cargo test -p komainu-server --features pg-tests --no-run` でテストを含めてビルドが通る（`e2e_cimd.rs` を含め、`services` の呼び出し元の更新漏れがない）
- 検証: `cargo test -p komainu-server --lib`、`cargo test -p komainu-server --features pg-tests --no-run`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`

### T5. ドキュメント

- 依存: T4
- 対象: `README.md`、`docs/getting-started.md`、`CHANGELOG.md`、`docs/security/rfc8414.md`（新規）、`docs/design/authorization-server-metadata/README.md`、この設計書
- 内容:
  - `README.md`: 「Not supported (yet)」から signed metadata を外す。メタデータの説明（`## What is supported` の RFC 8414 の行）に、`[metadata]` で手書き項目・スコープの非公開・署名を設定できることを一文で足す
  - `docs/getting-started.md`: 設定の説明に `[metadata]` の節を足す（§4.6 の表の内容、`signed_metadata` には `[signing]` が要ること、署名に失敗したときの応答）。`## Operations notes` のパス付き issuer の説明に、組み込みでは `Komainu::metadata_response` を使えることを足す
  - `CHANGELOG.md` の `## [Unreleased]` の `### Added`: `[metadata]` セクション、`MetadataConfig`、`MetadataConfigError`、`AppState::with_metadata_config`、`AppState::metadata_response`、`KomainuBuilder::with_metadata_config`、`Komainu::metadata_response`、`BuildError::SignedMetadataRequiresSigning`、`CachedJwtSigner`、`AuthorizationServerMetadata` の 4 フィールド、`komainu_http::Url`（`komainu::http::Url`）の再エクスポート
  - `docs/security/rfc8414.md`: `docs/security/rfc9728.md` と同じ形（英語、冒頭の説明、Checked on、Keep it current、Design notes、See also、`Status` の凡例、Section・Requirement・Status・Notes の表）。行（この順）:
    - §2 の各メンバー（1 メンバー 1 行、すべて `Met`）: `issuer`、`authorization_endpoint`、`token_endpoint`、`jwks_uri`（署名鍵が有効なときだけ出すと Notes に書く）、`registration_endpoint`（動的登録が有効なときだけ）、`scopes_supported`（`publish_scopes = false` で出さない）、`response_types_supported`、`response_modes_supported`、`grant_types_supported`、`token_endpoint_auth_methods_supported`、`token_endpoint_auth_signing_alg_values_supported`、`service_documentation`、`ui_locales_supported`、`op_policy_uri`、`op_tos_uri`、`revocation_endpoint`、`revocation_endpoint_auth_methods_supported`、`revocation_endpoint_auth_signing_alg_values_supported`、`introspection_endpoint`、`introspection_endpoint_auth_methods_supported`、`introspection_endpoint_auth_signing_alg_values_supported`、`code_challenge_methods_supported`。任意の 4 項目と `signed_metadata` は「設定したときだけ出す」と Notes に書く
    - §2.1（`signed_metadata`: `Met`。鍵が変わるまで使い回すこと、失敗時の扱い）
    - §2.2（言語タグ付きの項目: `Not implemented`、理由は §2.2 のやらないこと）
    - §3（well-known のパス: `Met`）、§3.1（パスの挿入: 運用者・組み込み側の責務で `Met`、getting-started と `Komainu::metadata_response` を参照）、§3.2（200 と JSON: `Met`）、§3.3（クライアントの検証: `Not applicable`）
    - §4（文字列の比較: `Not applicable`、クライアント側の規定）
    - §6.1（TLS: `Not applicable`、利用側の責務）、§6.2（なりすまし: `issuer` は `public_base_url` と同じ: `Met`）、§6.3（公開する情報: `Met`、`publish_scopes` でスコープを隠せる）、§6.4（保護リソース: `Not applicable`、保護リソースのメタデータは komainu-bearer の責務で `rfc9728.md` を参照）
    - `docs/security/` の他のファイルや README から RFC のチェックリストへのリンク一覧があれば、そこにも足す
  - `docs/design/authorization-server-metadata/README.md`: U-1 の「仮の扱い」を「解消: [公開項目の拡張設計書](../authorization-server-metadata-members/README.md)（任意フィールドの追加 API は別 Issue）」にする。§2.2 の「やらないこと」の 2 行を次のように直す。`signed_metadata`・`jwks_uri`・OIDC の行は 3 行に分け、`signed_metadata` の行に「→ [公開項目の拡張設計書](../authorization-server-metadata-members/README.md) で実装」、`jwks_uri` の行に「→ 署名鍵設計書で実装」を添え、OIDC の行はそのまま残す。手書き項目と任意フィールドの行は 2 行に分け、手書き項目の行に同じ設計書へのリンク、任意フィールドの行に「→ 別 Issue（PR 作成時に立てる）」を添える（Issue 番号へのリンクは付けない）
  - この設計書の状態を「実装済み」にする
- 完了条件:
  - 上記の各ファイルに差分があり、`rfc8414.md` の行が上の一覧と一致する
  - 追加・変更した相対リンクの先がすべて存在する（`grep -o '](\.\{0,2\}/[^)]*)'` などで抜き出して確かめる）
  - CHANGELOG に上の 11 項目がある
  - `cargo test --workspace --doc` が通る
- 検証: `cargo test --workspace --doc`、ドキュメントは目視

## 7. 未決事項

なし。
