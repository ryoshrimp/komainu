# JWT アクセストークン（RFC 9068）設計書

- 状態: 実装済み
- 最終更新: 2026-11-29
- 関連: [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068)（JWT Profile for OAuth 2.0 Access Tokens）、[Issue #29](https://github.com/ryoshrimp/komainu/issues/29)（本書はその「RFC 9068」の項目だけを扱う）、[Issue #28](https://github.com/ryoshrimp/komainu/issues/28)（RFC 8707）、[Issue #11](https://github.com/ryoshrimp/komainu/issues/11)（リソースサーバー側の Bearer 検証）、[Issue #30](https://github.com/ryoshrimp/komainu/issues/30)（動的クライアント登録）、[署名鍵設計書](../signing-keys/README.md)、[認可サーバー設計書 §8 ロードマップ](../authorization-server/README.md#8-ロードマップ)

## 1. 概要

アクセストークンを、不透明な文字列に加えて RFC 9068 の JWT（`typ: at+jwt`）でも発行できるようにする。リソースサーバーは komainu に問い合わせず、`GET /jwks` の公開鍵で署名と期限を確かめられる。

- 形式はクライアントごとに選ぶ（既定は従来の不透明トークン）。JWT を選んだクライアントには、`aud` に入れる audience（リソースサーバーの識別子）と署名アルゴリズム（既定 RS256）を登録する。
- 署名には実装済みの署名鍵基盤を使う（作業単位を開く前に `SigningKeyService::signer` で鍵を取り出し、`SigningKeyService::encode_jwt` で署名する。§4.4）。
- JWT でも従来どおりトークンのハッシュを DB に保存する。`/revoke`、`verify_access_token`、認可コード再使用時のグラント失効はそのまま効く。ただし、JWT を自分で検証するリソースサーバーには失効が届かない（§2.4 N-5）。

## 2. 要件

### 2.1 利用者と目的

| 利用者 | 目的 |
|---|---|
| komainu の運用者 | クライアントごとに、JWT アクセストークンを出すか、どのリソースサーバー向け（`aud`）か、どのアルゴリズムで署名するかを決める |
| リソースサーバーの開発者 | komainu に問い合わせずに、JWKS で JWT アクセストークンを検証して `sub`・`scope`・`client_id` を得る |
| セキュリティの確認者 | RFC 9068 の要件ごとに、komainu が満たすかを一覧で確かめる |

### 2.2 スコープ

やること:

- クライアントの登録項目 `access_token_format`・`access_token_audiences`・`access_token_signing_alg` と、その不変条件
- 永続化（PostgreSQL のマイグレーション、テスト用ストア）、管理 API、CLI
- トークンエンドポイントでの JWT アクセストークンの発行（`authorization_code`・`refresh_token`・`client_credentials`・`jwt-bearer` のすべてのグラント）
- `OpaqueToken` の長さの上限を 512 バイトから 8192 バイトに広げる（JWT を `/revoke`・`verify_access_token` に渡せるようにするため）
- チェックリスト `docs/security/rfc9068.md`、README・CHANGELOG・getting-started・設計書の更新。リソースサーバーでの検証手順と、失効が届かない差の説明

やらないこと:

- RFC 7662（Introspection）、RFC 9701（JWT Introspection Response）。Issue #29 の別項目として後で設計する
- RFC 8707 の `resource` パラメータ（#28）。`aud` はクライアントに登録した値だけで決める
- リソースサーバー側の JWT 検証ヘルパー（#11）
- `auth_time`・`acr`・`amr`・`groups`・`roles`・`entitlements` などの任意クレーム
- JWT の暗号化（JWE）
- client_credentials での `sub`（= client_id）と利用者の `sub` の衝突対策（§3.1。#30 で扱う）
- メタデータの変更（`issuer`・`jwks_uri` は既にある）
- `token_type` の変更（`Bearer` のまま）
- アクセストークンの寿命をクライアントごとに変えること（`access_token_ttl` を共通で使う）

### 2.3 機能要件

用語:

- **JWT クライアント**: `access_token_format = jwt` のクライアント。
- **Resource URI**: `access_token_audiences` に登録する、リソースサーバーの識別子（§4.1 の `ResourceUri`）。

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 既定は不透明トークン | 項目を指定しないで登録したクライアントは `opaque`・audience 空・`RS256` になり、発行されるアクセストークンは従来と同じ 43 文字の不透明トークン |
| F-2 | JWT クライアントを登録できる | `access_token_format = jwt` と audience 1〜10 件で登録できる。0 件・11 件・重複はエラー |
| F-3 | 不透明トークンのクライアントに audience を付けられない | `opaque` で audience が 1 件以上あると、`register` も `update` もエラー |
| F-4 | Resource URI の検証 | `https://api.example`・`https://api.example/v1`・`https://api.example/`・`HTTPS://API.example`・`http://localhost:8080` は可（入力のまま保存し、`https://api.example` と `https://api.example/` は別の値）。`http://api.example`（ループバック以外の `http`）・`https://api.example#x`・`https://api.example?x=1`・`https://user@api.example`・`https://api.example:0`・`https://ドメイン.example`（非 ASCII）・`api.example`・`urn:example:api`・256 バイト以上・空白を含むものはエラー |
| F-5 | 署名アルゴリズムの検証 | JWT クライアントの登録・更新で、`[signing]` が無効（`Dependencies::signing_keys` が `None`）か、`access_token_signing_alg` が `SigningConfig::algorithms()` にないと `AdminError::AccessTokenAlgorithmNotEnabled` になる。`opaque` のクライアントではこの検査をしない |
| F-6 | JWT を発行する | JWT クライアントへの成功応答の `access_token` は §4.4 のヘッダーとクレームを持つ JWS（compact）で、`GET /jwks` の鍵で検証できる。`token_type` は `Bearer`、`expires_in` は従来どおり |
| F-7 | `sub` の決め方 | `authorization_code`・`refresh_token`・`jwt-bearer` ではグラントの subject（利用者の UUID）。`client_credentials` では client_id |
| F-8 | `aud` の形 | audience が 1 件なら JSON の文字列、2 件以上なら登録順の配列 |
| F-9 | 発行時に鍵がない | 署名サービスがない・アルゴリズムが無効・有効な鍵がない・署名に失敗した・JWT が 8192 バイトを超えた・audience が 0 件（DB を直接書き換えた場合）のときは `server_error`（500）。作業単位を commit しないので、グラント・アクセストークン・リフレッシュトークンは残らず、認可コードも未使用のまま残る |
| F-10 | JWT でも失効が効く | JWT を `POST /revoke` に渡すとグラントが失効し、その後 `verify_access_token` は `None` を返す。認可コードの再使用でグラントが失効したときも同じ |
| F-11 | `verify_access_token` が JWT を受け付ける | 発行した JWT を渡すと、不透明トークンと同じ `AccessTokenInfo` を返す（DB のハッシュで引く。署名は確かめない） |
| F-12 | 形式を途中で変えられる | `update` で `opaque` → `jwt`（audience を同時に指定）、`jwt` → `opaque`（audience を同時に空に）にできる。変更前に発行したトークンは、期限まで従来どおり使える |
| F-13 | 管理 API と CLI で扱える | `komainu client create --access-token-format jwt --access-token-audience <URI>... [--access-token-signing-alg ES256]`、`client update` の同じオプションと `--clear-access-token-audiences`。`client show` などの出力に 3 項目が出る |
| F-14 | 使えないアルゴリズムの警告 | `komainu serve` の起動時、`access_token_signing_alg` が `[signing]` で有効でない JWT クライアント（`[signing]` 自体が無効な場合を含む）ごとに警告ログを 1 行出す。起動は止めない。発行時は F-9 |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 長さ | 上限は保証しない。8192 バイトを超える JWT は発行せず、F-9 と同じく `server_error` にする。目安として、audience 10 件 × 255 バイト・RS256・短いスコープ（`read`）の構成は 8192 バイト以下に収まる | application の統合テスト（目安の構成で発行して長さを確かめる。長いスコープで超える構成で `TokenError::Server` と何も残らないことを確かめる） |
| N-2 | セキュリティ | JWT のヘッダーは `alg`（クライアントの `access_token_signing_alg`）・`typ: at+jwt`・`kid` だけ。`alg: none` や HMAC は使わない（`encode_jwt` は `SigningKey` の ES256 か RS256 だけを使う）。クレームに秘密（認可コード、リフレッシュトークン、ハッシュ）を入れない | application の統合テストでヘッダーとクレームのキー集合を確かめる |
| N-3 | 互換性 | `NewClient`・`ClientRecord`・domain の `ClientUpdate`・`RegisterClient`・`ClientView` のフィールド追加、`AdminError` のバリアント追加（`#[non_exhaustive]` でない）、`OpaqueToken` の上限の変更（client secret・認可コード・リフレッシュトークン・cookie・フォームの解析にも及ぶ）を CHANGELOG の `### Changed` に書く。該当コミットは `feat(...)!:` にする。既存のクライアントは `opaque`・audience 空・`RS256` で読み込まれ、挙動は変わらない | CHANGELOG と `git log` のレビュー |
| N-4 | 品質ゲート | `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo test --workspace --features pg-tests` が通る | コマンド（pg-tests は Docker 必須） |
| N-5 | 失効の差の説明 | README と `docs/security/rfc9068.md` に「JWT を自分で検証するリソースサーバーは、失効したトークンを期限（`access_token_ttl_secs`）まで受け入れる。短い TTL にするか、将来の Introspection を使う」旨が書かれている | 目視 |

### 2.5 前提と制約

- Rust（ワークスペースの既存の版）。新しい外部クレートは足さない。ワークスペースに既にあるクレート（`serde_json`・`uuid` など）を別のクレートの依存・dev-dependency に足すのは可。JWT の組み立ては `komainu-jose`（`jwt::Claims`・`RegisteredClaims`・`Audience`）、署名は `SigningKeyService::signer`（鍵の取り出し）と `SigningKeyService::encode_jwt` を使う。
- `ApplicationConfig::validate` は既に `signing.retire_overlap >= access_token_ttl` を求めている（鍵の退役後も、発行済みの JWT が期限まで検証できるため）。本書では変えない。
- 既存の不変条件の書き方（`DomainError::ClientInvariant("...")`）、`allowed_origins` の追加（マイグレーション 0006、CLI の `--allowed-origin`・`--clear-allowed-origins`）の形に合わせる。
- コミットには `Refs #29` を付ける。

## 3. 全体構成

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| `ResourceUri` | audience の検証 | `crates/domain/src/shared/resource_uri.rs`（新規） | §4.1 |
| `AccessTokenFormat` / `Client` | 3 項目の保持と不変条件 | `crates/domain/src/client/client.rs` | §4.2 |
| `OpaqueToken` | 上限を 8192 バイトに | `crates/domain/src/shared/token.rs` | §4.3 |
| 管理ユースケース | 3 項目の登録・更新・表示、アルゴリズムの検査 | `crates/application/src/admin/` | §4.5 |
| トークンユースケース | JWT の組み立て・署名・保存 | `crates/application/src/token/mod.rs`、`crates/application/src/token/grant.rs`、`crates/application/src/token/access_jwt.rs`（新規）、`crates/application/src/signing/mod.rs` | §4.4 |
| 永続化 | `clients` の 3 列 | `crates/adapter-postgres/`、`crates/testkit/` | §4.6 |
| CLI・起動 | 3 項目のオプションと出力、起動時の警告 | `crates/server/src/cli/`、`crates/server/src/serve.rs` | §4.7 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| 形式の選び方 | クライアントごと | 同じサーバーで、JWT を検証するリソースサーバー向けと、不透明トークンで足りるクライアントを混在できる | サーバー全体の設定（全クライアントで一斉に変わる）、リソースごと（RFC 8707 が先に要る） |
| `aud` の決め方 | クライアントに登録した Resource URI | RFC 8707 がない今、RFC 9068 §3 の「既定の resource indicator」をクライアントごとに持つ形 | サーバー全体の既定 audience 1 つ（リソースサーバーが複数だと区別できない） |
| 署名アルゴリズム | クライアントごと、既定 RS256 | RFC 9068 §2.1 は RS256 を MUST。ES256 を使いたい構成も選べる | 常に RS256、`[signing]` の先頭 |
| 保存 | JWT のハッシュを `access_tokens` に保存 | 失効・`verify_access_token`・再使用時の失効・将来の Introspection が同じ仕組みで済む | 保存しない（AS 側での失効が効かない） |
| 署名鍵の取り出し | 作業単位を開く前に、有効なアルゴリズムの鍵を取り出しておく | `sign_jwt` は鍵のキャッシュ（60 秒）が切れていると `store.begin()` で接続をもう 1 本取る。作業単位の中で呼ぶと、同時要求が多いときに接続プールが詰まる。先に取り出せば入れ子にならない。代わりに `prepare` はクライアント認証の前に全要求で呼ぶので、`[signing]` が有効なら opaque の要求にもキャッシュの確認がかかり、キャッシュが切れた瞬間は同時要求の数だけ DB を読む（60 秒に 1 回）。これは許容する | 作業単位の中で `sign_jwt`（入れ子の接続を許す） |
| 使えないアルゴリズムの扱い | 起動時に警告ログ、発行時に 500 | 設定を変えたあとでも起動でき、運用者が原因に気づける | 何もしない（気づきにくい）、起動を止める（JWT と関係ないクライアントまで止まる） |
| client_credentials の `sub` | client_id をそのまま | RFC 9068 §2.2。管理 API と CLI では client_id を選べず、client_id も利用者 ID もランダムな UUID v7 で生成されるので、衝突しうるのはストアを直接書き換えた場合だけ。DCR（#30）でクライアントが client_id を選べるようになるときに対策を入れる | 接頭辞を付ける（RS が client_id と照合できなくなる） |
| トークンの長さ | `OpaqueToken` の上限を 8192 バイトに | 提示されたトークンを解析する入口が `OpaqueToken` 1 つなので、そこを広げるのが最小。8192 は N-1 の目安の構成（約 4 KB）に余裕を持たせた値。client secret・認可コード・リフレッシュトークン・cookie・フォームの解析の上限も 8192 になるが、どれもハッシュの照合に使うだけで、HTTP の本文の上限は別にあるので容認する | JWT 用の別の型（入口が 2 つになり、`/revoke` で形式を判別する必要が出る） |

### 3.2 主要な流れ

```mermaid
sequenceDiagram
  participant C as クライアント
  participant H as komainu-http
  participant T as TokenService
  participant S as SigningKeyService
  participant RS as リソースサーバー
  C->>H: POST /token
  H->>T: exchange(...)
  T->>S: 有効なアルゴリズムの鍵を取り出す（作業単位の外）
  S-->>T: 鍵（キャッシュ切れなら DB から読む）
  T->>T: 作業単位を開き、クライアント認証とグラントの処理（従来どおり）
  T->>T: 取り出した鍵で JWT に署名
  T->>T: JWT のハッシュで AccessToken を保存
  T-->>H: TokenResponse（access_token = JWT）
  H-->>C: 200
  C->>RS: Authorization: Bearer <JWT>
  RS->>H: GET /jwks（キャッシュ）
  RS->>RS: typ・alg・署名・iss・aud・exp を検証
```

## 4. コンポーネント間の契約

### 4.1 ResourceUri（komainu-domain）

```rust
/// A resource server identifier used as an access token audience (RFC 9068 §3, RFC 8707 §2).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResourceUri(String);

impl ResourceUri {
    /// Validates without normalizing. Errors: `DomainError::invalid("resource_uri", ...)`.
    pub fn try_new(value: impl Into<String>) -> Result<ResourceUri, DomainError>;
    pub fn as_str(&self) -> &str;
}
impl fmt::Display for ResourceUri { /* as_str */ }
```

`crates/domain/src/shared/mod.rs` と `komainu-domain` のルートから公開する（`Origin` と同じ並び）。

検証の規則（`try_new`）。値は正規化せず、入力のまま保存する（リソースサーバーは `aud` を文字列で比較するため、登録した文字列がそのまま `aud` に出る）。

1. 長さが 1〜255 バイト以外、空白・制御文字を含む、`\`・`#`・`?` を含む場合はエラー。
2. `url::Url::parse` に失敗したらエラー（`api.example` のような相対参照はここで落ちる）。
   非 ASCII の文字は 1. の前に検査してエラーにする（IDN は受け付けない。`url` が punycode に変換して入力と食い違うため）。
3. `scheme()` が `https`、または `http` で `host_str()` が `localhost`・`127.0.0.1`・`[::1]` のいずれか（`Origin` と同じループバック）。それ以外（`urn:` など）はエラー。`scheme()` は小文字で返るので `HTTPS://...` も通る（保存は入力のまま）。
4. ユーザー名・パスワードがない。`host_str()` がある。`port()` が `Some(0)` ならエラー（`Origin` と同じ）。
5. 末尾の `/` の有無・大文字小文字の違いは、別の値として扱う（重複の検査も文字列の比較）。

### 4.2 Client（komainu-domain）

```rust
/// How the token endpoint issues access tokens to a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AccessTokenFormat {
    /// A random opaque string (43 characters).
    #[default]
    Opaque,
    /// An RFC 9068 JWT.
    Jwt,
}
impl AccessTokenFormat {
    /// "opaque" / "jwt"
    pub fn as_str(&self) -> &'static str;
}
impl FromStr for AccessTokenFormat { /* "opaque" / "jwt"; else DomainError::invalid("access_token_format", "unknown value") */ }
```

`AccessTokenFormat` は `client.rs` に置き、`crates/domain/src/client/mod.rs` の `pub use client::{...}` に足して、`ClientType` などと同じく `komainu-domain` のルートから公開する。

- `NewClient`・`ClientRecord` に次を足す。
  - `pub access_token_format: AccessTokenFormat`
  - `pub access_token_audiences: Vec<ResourceUri>`
  - `pub access_token_signing_alg: SigningAlgorithm`
- domain の `ClientUpdate` に同じ 3 つを `Option<...>` で足す（`Some` で置き換え、`None` で現状維持）。`ClientUpdate` は `#[derive(Default)]` なので、`..Default::default()` で作っている箇所は直さなくてよい。
- `Client` に 3 つのフィールドとゲッター `access_token_format(&self) -> AccessTokenFormat`、`access_token_audiences(&self) -> &[ResourceUri]`、`access_token_signing_alg(&self) -> SigningAlgorithm` を足す。`to_record`・`from_record` も対応させる。
- `check_invariants` に次を足す（`allowed_origins` の検査の後）。`register` と `update` で効き、`update` で違反したら状態を変えない（既存と同じ）。`from_record` は検査しない（既存と同じ）。

| 規則 | エラー（`DomainError::ClientInvariant`） |
|---|---|
| `Opaque` で audience が空でない | `"access_token_audiences require the jwt access token format"` |
| `Jwt` で audience が 0 件または 11 件以上 | `"access_token_audiences must contain 1 to 10 entries"` |
| 重複（文字列の比較） | `"access_token_audiences must not contain duplicates"` |

`access_token_signing_alg` は `Opaque` でも保持する（無視される）。既定は `SigningAlgorithm::Rs256`。domain の `SigningAlgorithm` に `Default` は足さない（呼び出し側が明示する。§4.5・§4.7 の既定値）。

### 4.3 OpaqueToken（komainu-domain）

- `OpaqueToken::try_new` の長さの上限を 8192 バイトにする（文字の規則 VSCHAR は変えない）。エラー文言は `"length must be 1 to 8192 bytes"`。doc コメントの `1-512 bytes` も直す。
- 既存のテスト `a.repeat(512)` を 8192 と 8193 の境界に直す。`crates/application/tests/revocation.rs:222-228` の「形式上有効だが未発行（512）」「不正（513）」も 8192・8193 に直す（テストの意図を保つため）。

### 4.4 トークンの発行（komainu-application）

新しいモジュール `crates/application/src/token/access_jwt.rs`（crate 内だけ）。`token/mod.rs` は既に `use komainu_jose::{JwkSet, jwt};` しているので、`jwt` という名前のモジュールは作らない。

```rust
/// RFC 9068 custom claims (the registered ones go in `RegisteredClaims`).
#[derive(Serialize)]
pub(crate) struct AccessTokenClaims {
    pub client_id: String,
    /// Space-separated, in `ScopeSet` order. Omitted when the scope is empty.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

/// The `typ` header value (RFC 9068 §2.1).
pub(crate) const ACCESS_TOKEN_TYP: &str = "at+jwt";

/// Signing keys taken out before the unit of work opens (one entry per enabled algorithm).
pub(crate) struct AccessTokenSigners {
    /// `None` when `Dependencies::signing_keys` is `None`.
    entries: Option<Vec<(SigningAlgorithm, Result<Arc<SigningKey>, String>)>>,
}

impl AccessTokenSigners {
    /// For each algorithm in `SigningConfig::algorithms()`, calls `SigningKeyService::signer`.
    /// A failure is kept as `Err(error.to_string())` and does not fail the request here.
    pub(crate) async fn prepare(signing_keys: Option<&SigningKeyService>) -> AccessTokenSigners;
    /// Errors (the message goes into `StoreError::Other`):
    /// - signing not configured: "access token signing is not configured"
    /// - algorithm not enabled: "access token signing algorithm is not enabled: RS256"
    /// - the kept failure: "access token signing failed: {message}"
    pub(crate) fn get(&self, algorithm: SigningAlgorithm) -> Result<&SigningKey, String>;
}
```

`SigningKeyService`（`crates/application/src/signing/mod.rs`）の変更:

- 既存の `async fn signer(&self, algorithm) -> Result<Arc<SigningKey>, SigningKeyError>` を `pub(crate)` にする（中身は変えない）。
- `impl SigningKeyService` に関連関数（self なし）`pub(crate) fn encode_jwt<T: Serialize>(key: &SigningKey, claims: &Claims<T>, typ: Option<&str>) -> Result<String, SigningKeyError>` を足す（中身は `jwt::encode(claims, key, &options(typ))`）。既存の `sign_jwt` はこれを呼ぶ形に直す。

鍵の取り出し（作業単位の外で行う）:

- `TokenService::exchange` で、`self.grants.find(...)` の後、`self.authenticate_client(...)` の前に `let signers = AccessTokenSigners::prepare(self.deps.signing_keys.as_deref()).await;` を呼ぶ。
- キャッシュが新しければ DB に触れない。切れていれば `load()` が作業単位の外で接続を 1 本使って返す。そのため、作業単位の中で接続を入れ子に取ることはない。
- `opaque` のクライアントの要求でも呼ぶ（その時点ではクライアントが分からないため）。失敗は保持するだけなので、不透明トークンの発行には影響しない。
- `GrantHandler::handle`（`crates/application/src/token/grant.rs`）の引数の末尾に `signers: &'a AccessTokenSigners` を足す（呼び出しは `token/mod.rs` の `exchange` の 1 か所）。4 つのハンドラの実装はそれを `TokenService` の private メソッド `authorization_code`・`refresh_token`・`client_credentials`・`jwt_bearer` に渡し、この 4 つのメソッドの引数の末尾にも `signers: &AccessTokenSigners` を足す。
- `issue_tokens` は既に self を含めて 7 引数で、8 つ目を足すと `clippy::too_many_arguments` に当たる（ワークスペースに `#[allow]` の前例はなく、付けない）。そこで引数 `now: OffsetDateTime` を、`access_jwt.rs` に置く次の構造体に置き換える。

```rust
/// When and with which keys `issue_tokens` issues.
#[derive(Clone, Copy)]
pub(crate) struct IssueAt<'a> {
    pub now: OffsetDateTime,
    pub signers: &'a AccessTokenSigners,
}
```

  シグネチャは `issue_tokens(&self, uow, client, grant, scope, refresh, at: IssueAt<'_>)`。4 つのメソッドは `IssueAt { now, signers }` を作って渡す。

`TokenService::issue_tokens` の変更:

1. `client.access_token_format()` が `Opaque` なら従来どおり（`at.signers` は使わない。従来の `now` は `at.now`）。
2. `Jwt` なら、`AccessToken::issue` の前に次の値で `Claims<AccessTokenClaims>` を作る。
   - `iss`: `self.own_issuer()`（`ApplicationConfig::issuer` の末尾 `/` を除いたもの。komainu-http ではメタデータの `issuer` と同じ）
   - `sub`: `grant.subject()` があればその文字列、なければ `client.id()` の文字列（F-7）
   - `aud`: `client.access_token_audiences()` が 1 件なら `Audience::One`、2 件以上なら `Audience::Many`（登録順。F-8）。0 件（`from_record` は不変条件を検査しないので、DB を直接書き換えると起こりうる）なら `TokenError::Server(StoreError::Other("jwt access token client has no audience".to_owned()))`
   - `iat`: `at.now`、`exp`: `at.now + deps.config.access_token_ttl`。`komainu-jose` が秒に切り捨てて encode するので、JWT の値は `AccessToken::issue` が保存する `issued_at`・`expires_at` を秒に切り捨てたもの
   - `jti`: `deps.random` の 16 バイトから作る UUID v4 の hyphenated 表記（`uuid::Builder::from_random_bytes(bytes).into_uuid()`）
   - `nbf`: なし。カスタム: `client_id` は `client.id()`、`scope` は `scope`（発行するスコープ）を空白区切りにしたもの。空なら `None`
3. `at.signers.get(client.access_token_signing_alg())` で鍵を得る。`Err(message)` は `TokenError::Server(StoreError::Other(message))`。鍵があれば `SigningKeyService::encode_jwt(key, &claims, Some(ACCESS_TOKEN_TYP))` で署名する。`Err(e)` は `TokenError::Server(StoreError::Other(format!("access token signing failed: {e}")))`（F-9）。
4. 得た文字列を `OpaqueToken::try_new(Secret::new(jwt))` で包む。失敗（8192 バイト超）は `domain_failure`（N-1）。
5. 以降は従来どおり、そのトークンの `hash()` で `AccessToken::issue` と `access_tokens().insert` を行い、`TokenResponse.access_token` にそのトークンを入れる。

`issue_tokens` は作業単位の中で呼ばれ、エラーを返すと呼び出し元は commit しない（既存の経路）。そのため F-9 のとき、`issue_tokens` より前に済んだグラントの挿入や認可コードの消費も残らない。

`TokenResponse`・`AccessTokenInfo`・`verify_access_token`・`revoke` は変えない（ハッシュで引くので形式によらず動く。F-10・F-11）。監査イベント `token.issued` も変えない。

### 4.5 管理ユースケース（komainu-application）

- `RegisterClient` に `access_token_format: AccessTokenFormat`、`access_token_audiences: Vec<ResourceUri>`、`access_token_signing_alg: SigningAlgorithm` を、`ClientView` に同じ 3 つを足す。domain へそのまま渡す。`update_client` は domain の `ClientUpdate` をそのまま受け取るので、更新の入力の型は変えない。
- 構造体リテラルで `RegisterClient`・`NewClient`・`ClientRecord`・`ClientUpdate` を作っている箇所（application・http・komainu・adapter-postgres・testkit・server のテスト、examples、CLI）は `access_token_format: AccessTokenFormat::Opaque, access_token_audiences: Vec::new(), access_token_signing_alg: SigningAlgorithm::Rs256`（`ClientUpdate` は `None`。`..Default::default()` の箇所は不要）を足す。
- T1 の時点では `RegisterClient` に 3 項目がまだない。`register_client` が作る `NewClient` と、`crates/adapter-postgres/src/client.rs` の読み込みが作る `ClientRecord` には、T1 では上の既定値を仮に入れる（コメント `// T2 で置き換える` は付けない）。T2 で `RegisterClient` の値と DB の列に置き換える。
- `AdminError` に次を足す。

```rust
/// A jwt-format client names an algorithm that `Dependencies::signing_keys` does not enable
/// (or signing is not configured).
#[error("access token signing algorithm is not enabled: {}", .0.as_str())]
AccessTokenAlgorithmNotEnabled(SigningAlgorithm),
```

- 検査（F-5）: `register_client` は `Client::register` の後、`update_client` は `client.update(...)` の後（どちらも保存より前）に、結果のクライアントが `Jwt` なら `deps.signing_keys` が `Some(s)` かつ `s.config().algorithms()` が `client.access_token_signing_alg()` を含むことを確かめ（発行時の `AccessTokenSigners::prepare` と同じく `deps.signing_keys` を根拠にし、`deps.config.signing` は見ない。`TestEnv::new` に `signing` 付きの config を渡しても `signing_keys` が `None` なら署名なしとみなす）、満たさなければ `AccessTokenAlgorithmNotEnabled(alg)` を返す（作業単位は commit しない）。更新後の値で判定するので、`--access-token-signing-alg` だけ、または `--access-token-format` だけの更新でも効く。
- 鍵が実際にあるか（`NoActiveKey`）は登録時には確かめない（鍵は起動後のローテーションで作られるため。発行時に F-9）。
- 起動時の検査（F-14）のために次を足す。

```rust
impl AdminService {
    /// Jwt-format clients whose `access_token_signing_alg` is not enabled by
    /// `Dependencies::signing_keys` (all jwt-format clients when it is `None`).
    /// Pages through `clients().list` 1000 at a time, in client id order.
    pub async fn clients_with_disabled_access_token_alg(
        &self,
        ctx: &RequestContext,
    ) -> Result<Vec<(ClientId, SigningAlgorithm)>, AdminError>;
}
```

  判定は F-5 と同じ関数を使う（`register_client`・`update_client` と共有する private な `fn access_token_alg_enabled(config: &ApplicationConfig, client: &Client) -> bool` など）。

### 4.6 永続化

- マイグレーション `crates/adapter-postgres/migrations/0007_client_access_token_format.sql`:

```sql
ALTER TABLE clients
    ADD COLUMN access_token_format text NOT NULL DEFAULT 'opaque'
        CHECK (access_token_format IN ('opaque', 'jwt')),
    ADD COLUMN access_token_audiences text[] NOT NULL DEFAULT '{}',
    ADD COLUMN access_token_signing_alg text NOT NULL DEFAULT 'RS256'
        CHECK (access_token_signing_alg IN ('RS256', 'ES256'));
```

- `crates/adapter-postgres/src/lib.rs` に 0006 と同じ形で登録する（名前 `client_access_token_format`）。
- `crates/adapter-postgres/src/client.rs`: SELECT・INSERT・UPDATE の SQL に 3 列を足す。読み込みは `AccessTokenFormat::from_str`・`ResourceUri::try_new`・`SigningAlgorithm::from_str` を `valid(..., "clients.<列名>")` で包む（`allowed_origins` と同じ）。
- `crates/testkit`: メモリのストアとフィクスチャのリテラルに 3 項目を足す。コンフォーマンステスト `crates/testkit/src/conformance/cases.rs` に `client_access_token_format_roundtrip`（`Jwt`・audience 2 件・`Es256` で保存して読み戻すと同じ。更新で `Opaque`・空・`Rs256` に戻して読み戻すと同じ）を足す。`case!` の並びでは `client_allowed_origins_roundtrip` の直後に置く。
- `crates/testkit/tests/in_memory_conformance.rs` のケース名の列挙に同じ位置で足し、テスト名 `nineteen_cases_with_the_documented_names` を `twenty_cases_with_the_documented_names` に、件数の assert を 20 に直す。

### 4.7 server（CLI）

- `komainu client create`:
  - `--access-token-format <opaque|jwt>`（既定 `opaque`）
  - `--access-token-audience <URI>`（繰り返し可、既定は空）
  - `--access-token-signing-alg <RS256|ES256>`（既定 `RS256`）
- `komainu client update`: 同じ 3 つ（指定したものだけ置き換え。`--access-token-audience` は全件を置き換え）と `--clear-access-token-audiences`。`--access-token-audience` と `--clear-access-token-audiences` は同時に指定できない（`--allowed-origin` と同じ）。
- 値の検証は clap の `value_parser`（列挙値）と `ResourceUri::try_new`。不変条件違反は既存どおり `AdminError::Invalid` で終了コード 2。
- `crates/server/src/cli/mod.rs` の `admin_exit` の網羅的な match で、`AdminError::AccessTokenAlgorithmNotEnabled(_)` を `Exit::usage` の側（`UnknownScope` などと同じ並び、終了コード 2）に足す。
- 起動時の警告（F-14）: `crates/server/src/serve.rs` で、初回の鍵ローテーション（`rotation::run_once`）の後、リスナーを開く前に `services.komainu.admin().clients_with_disabled_access_token_alg(&background_context())` を呼ぶ。結果の各要素について `tracing::warn!(client_id = %id, alg = alg.as_str(), "jwt access token client uses a signing algorithm that is not enabled; token requests will fail")` を出す。呼び出し自体が失敗したら `tracing::warn!(%error, "cannot check jwt access token clients")` を出して起動を続ける。
- 出力（`crates/server/src/cli/output.rs`）: JSON に `access_token_format`（文字列）、`access_token_audiences`（文字列の配列）、`access_token_signing_alg`（文字列）。テキストに `access_token_format: jwt`、`access_token_audiences: <空白区切り>`、`access_token_signing_alg: RS256` の 3 行（`allowed_origins` の後）。
- 設定ファイル（`config.rs`）は変えない。`config/komainu.example.toml` の `[signing]` の `algorithms` のコメントに「JWT アクセストークンの既定 RS256 を使うなら `"RS256"` を含める。あとで外すと、そのアルゴリズムの JWT クライアントのトークン要求は失敗する」旨を英語で足す。

### 4.8 リソースサーバーでの検証手順（ドキュメントに書く内容）

RFC 9068 §4 に沿って、README の JWT アクセストークンの節と `docs/security/rfc9068.md` に次を書く。

1. ヘッダーの `typ` が `at+jwt`（大文字小文字を区別しない比較、`application/at+jwt` も可）。
2. `alg` が期待するもの（`RS256` か `ES256`）。`none` は拒否。
3. `kid` で `jwks_uri`（`GET /jwks`）の鍵を選び、署名を検証。未知の `kid` なら JWKS を取り直す。
4. `iss` がメタデータの `issuer` と完全一致。
5. `aud` に自分の Resource URI を含む。
6. `exp` が現在より後（時計のずれは数十秒まで）。
7. `scope` で認可判断。`sub` が client_id と同じ値のとき（client_credentials）は利用者ではない。

`komainu-jose` の `jwt::decode` と `Validation::new(iss, aud).require_typ("at+jwt")` で 1〜6 を行える例を README に載せる（`jwt::decode` の実際のシグネチャに合わせる）。

## 5. コンポーネント詳細

§4 の契約で足りるため、別ファイルは作らない。テストの置き場所と内容は §6 の各タスクに書く。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
  T2 --> T3
  T3 --> T4
```

### T1. ResourceUri・AccessTokenFormat・Client の 3 項目・OpaqueToken の上限

- 依存: なし
- 対象: `crates/domain/src/shared/resource_uri.rs`（新規）、`crates/domain/src/shared/mod.rs`、`crates/domain/src/shared/token.rs`、`crates/domain/src/client/client.rs`、`crates/domain/src/client/mod.rs`、`crates/application/tests/revocation.rs`（§4.3 の境界）、および `NewClient`・`ClientRecord`・domain の `ClientUpdate` をリテラルで作っている全箇所（コンパイルを通すため。§4.5 の既定値を足すだけ。`register_client` と adapter-postgres の読み込みは §4.5 の仮の既定値）
- 内容: §4.1〜§4.3（F-1〜F-4 の domain 部分、F-12 の domain 部分）
- 完了条件: 次の単体テストが通り、ワークスペース全体がコンパイルできる
  - `ResourceUri::try_new`: F-4 の可の 3 例が成功し、値が入力のまま。F-4 のエラーの各例と、255 バイトちょうどの https URI が成功・256 バイトがエラー
  - `AccessTokenFormat`: `as_str`・`FromStr` の往復、未知の値でエラー
  - `Client`: §4.2 の 3 規則（`register` と `update` の両方。`update` 違反時に状態が変わらない）、`Opaque` → `Jwt`（audience を同時に指定）と `Jwt` → `Opaque`（同時に空）の更新が成功、`Jwt` への変更だけで audience を空のままにするとエラー
  - `OpaqueToken`: 8192 バイトが可、8193 バイトがエラー
  - `crates/application/tests/revocation.rs` の境界のテストが 8192・8193 で通る
- 検証: `cargo test -p komainu-domain`、`cargo test -p komainu-application --test revocation`、`cargo build --workspace --all-targets --features pg-tests`

### T2. 3 項目の永続化・管理 API・CLI

- 依存: T1
- 対象: `crates/adapter-postgres/migrations/0007_client_access_token_format.sql`（新規）、`crates/adapter-postgres/src/lib.rs`、`crates/adapter-postgres/src/client.rs`、`crates/adapter-postgres/tests/`、`crates/testkit/src/`、`crates/testkit/tests/`、`crates/application/src/admin/mod.rs`、`crates/application/src/admin/error.rs`、`crates/application/tests/admin.rs`、`RegisterClient` をリテラルで作っている全箇所、`crates/server/src/cli/mod.rs`、`crates/server/src/cli/client.rs`、`crates/server/src/cli/output.rs`、`crates/server/src/serve.rs`、`crates/server/tests/cli.rs`、`crates/server/tests/signing.rs`、`config/komainu.example.toml`
- 内容: §4.5、§4.6、§4.7（F-5、F-13、F-14、N-3）
- 完了条件:
  - testkit のコンフォーマンステスト（メモリと PostgreSQL の両方）で、§4.6 の往復が同じ
  - application の統合テスト（`TestEnv::with_signing` で `SigningConfig` を RS256 だけ有効にした環境）: JWT クライアントを RS256 で登録し `get_client` で 3 項目を読み戻せる。ES256 で登録すると `AccessTokenAlgorithmNotEnabled(Es256)`。署名なしの環境で JWT クライアントを登録すると `AccessTokenAlgorithmNotEnabled(Rs256)`。署名なしでも `opaque` のクライアントは登録できる。既存の `opaque` クライアントを `update` で `Jwt`（audience 付き）にでき、署名なしの環境では同じ更新がエラーで、クライアントは変わらない。`clients_with_disabled_access_token_alg` が、RS256 だけ有効の環境で、ES256 の JWT クライアント（ストアに `ClientRecord` を直接入れて作る）だけを返し、RS256 の JWT クライアントと `opaque` のクライアントは返さない
  - CLI のテスト（既存の CLI テストの形に合わせる）:
    - 設定に `crates/server/tests/signing.rs` と同じ形で `\n[signing]\nencryption_key = "..."\nalgorithms = ["RS256"]\n` を追記した環境で、`create --access-token-format jwt --access-token-audience https://api.example --access-token-audience https://b.example` が保存され、出力（JSON とテキスト）に 3 項目がある。`update --access-token-format opaque --clear-access-token-audiences` で戻る
    - `--access-token-audience` と `--clear-access-token-audiences` の同時指定はエラー
    - `[signing]` のない既存の設定で、`create --access-token-format jwt --access-token-audience https://api.example` が終了コード 2 で失敗する
  - 起動時の警告（F-14。`crates/server/tests/signing.rs` に足す）: `algorithms = ["ES256"]` の設定で CLI から ES256 の JWT クライアントを作り、`algorithms = ["RS256"]` に書き換えて `ServeProcess::spawn` で起動すると、readiness が通り（起動を止めない）、`serve.log` に警告の文言 `jwt access token client uses a signing algorithm that is not enabled` とその client_id を含む行がある。呼び出し自体の失敗時に起動を続けることはコードレビューで確かめる
- 検証: `cargo test -p komainu-application --test admin`、`cargo test -p komainu-testkit`、`cargo test -p komainu-adapter-postgres --features pg-tests`、`cargo test -p komainu-server --features pg-tests --test cli --test signing`（Docker 必須）

### T3. JWT アクセストークンの発行

- 依存: T2
- 対象: `crates/application/src/token/access_jwt.rs`（新規）、`crates/application/src/token/mod.rs`、`crates/application/src/token/grant.rs`、`crates/application/src/signing/mod.rs`、`crates/application/Cargo.toml`（dev-dependency に `serde_json`）、`crates/application/tests/token.rs`（または新規 `crates/application/tests/jwt_access_token.rs`）、`crates/http/tests/token.rs`（または新規 `crates/http/tests/jwt_access_token.rs`）
- 内容: §4.4（F-6〜F-11、N-1、N-2）
- 完了条件: 次の統合テストが通る
  - JWT の検証は `let jwks = JwkSet::from_json(&signing_keys.jwks_json().await?)?;` と `jwt::decode::<T>(token, jwks.keys(), &Validation::new(issuer, audience).require_typ("at+jwt"), now)` で行う（実際のシグネチャに合わせてよい）
  - ヘッダーとクレームのキー集合は、JWT の各部を base64url で戻して `serde_json::Value` のオブジェクトのキーを見る（`serde_json` を application の dev-dependency に足す）
  - application（RS256 有効の `TestEnv::with_signing`。鍵は `rotate_now` などの既存の手段で作る）
    - 認可コードフローで JWT クライアントに発行した `access_token` が検証でき、`sub` が利用者の UUID、`client_id`・`scope`・`iss`・`aud`（1 件なので文字列）・`jti`（UUID 形式）が §4.4 どおり、`exp - iat` が `access_token_ttl`。ヘッダーのキーが `alg`・`typ`・`kid` だけで `alg = RS256`、クレームのキーが `iss`・`sub`・`aud`・`exp`・`iat`・`jti`・`client_id`・`scope` だけ
    - `refresh_token` で更新したアクセストークンも JWT で、`jti` が前と違う
    - `client_credentials` で `sub == client_id`。空のスコープでは発行されない（`Client::resolve_scope` が既定スコープのない要求を `invalid_scope` にするため）ので、`scope` クレームを省く処理は `access_jwt.rs` の単体テストで確かめ、統合テストでは空スコープの要求が `invalid_scope` で何も残らないことを確かめる
    - `jwt-bearer` で `sub` がマッピング先の利用者の UUID（既存の jwt-bearer テストの準備を使う）
    - audience 2 件のクライアントで `aud` が登録順の配列
    - ES256 を有効にした環境で `access_token_signing_alg = Es256` のクライアントの JWT は `alg = ES256`
    - `opaque` のクライアントのアクセストークンは従来どおり 43 文字で `.` を含まない
    - 発行した JWT で `verify_access_token` が `Some`、`/revoke`（`revoke`）の後は `None`（F-10・F-11）
    - 認可コードを 2 回使ってグラントが失効すると、1 回目の JWT の `verify_access_token` が `None`
    - キャッシュの再読み込みが作業単位の外で行われても署名結果が正しい: 鍵を作って一度発行した後、時計を 61 秒進めて（キャッシュ切れ）から client_credentials で発行し、新しい JWT が検証できる（認可コードの期限 60 秒に当たらないよう client_credentials を使う）。作業単位の中で接続を入れ子に取らないこと（`issue_tokens` とハンドラから `SigningKeyService` の async メソッドを呼ばないこと）はテストではなくコードレビューで確かめる
    - 署名なしの環境（ストアに JWT クライアントの `ClientRecord` を直接入れる）・鍵がない環境（RS256 有効だが鍵を作らない）で、認可コードフローの発行が `TokenError::Server` になり、`access_tokens`・`refresh_tokens`・`grants` に何も残らず、同じ認可コードが未使用のまま残る（F-9）
    - 同じ環境で `opaque` のクライアントは従来どおり発行できる
    - N-1 の目安の構成（audience 10 件 × 255 バイト、スコープ `read`）で発行した JWT が 8192 バイト以下。スコープの定義を増やして 8192 バイトを超える構成では `TokenError::Server` になり、何も残らない
  - http: `POST /token`（client_credentials、JWT クライアント）の 200 応答の `access_token` を `GET /jwks` の鍵で検証できる。その JWT を `POST /revoke` に渡すと 200 で、その後 `verify_access_token` がその JWT に `None` を返す（512 バイトを超えるトークンが `/revoke` のフォームを通ることの確認）
- 検証: `cargo test -p komainu-application`、`cargo test -p komainu-http`

### T4. ドキュメント

- 依存: T3
- 対象: `README.md`、`CHANGELOG.md`、`docs/getting-started.md`、`docs/security/rfc9068.md`（新規）、`docs/design/authorization-server/README.md`、`docs/design/authorization-server/domain.md`、`docs/design/authorization-server/application.md`、`docs/design/authorization-server/adapters.md`、`docs/design/authorization-server/server.md`、本書
- 内容:
  - `docs/security/rfc9068.md`: `docs/security/rfc10017.md` と同じ形（英語、冒頭の説明・`Checked on`・`Design notes` へのリンク、`Status` の凡例、表 `| Section | Requirement | Status | Notes |`、Notes の節）。少なくとも次の行: §2.1 `typ` が `at+jwt` / §2.1 RS256 のサポート（MUST）/ §2.1 `alg: none` を使わない / §2.2 必須クレーム `iss`・`exp`・`aud`・`sub`・`client_id`・`iat`・`jti` / §2.2 client_credentials の `sub`（`Met`。Notes に衝突対策は DCR #30 で扱うと書く）/ §2.2.1 `auth_time`・`acr`・`amr`（`Not implemented`。OpenID Connect がない）/ §2.2.2 Identity Claims（`Not implemented`。OpenID Connect がない）/ §2.2.3.1 `groups`・`roles`・`entitlements`（`Not implemented`）/ §2.2.3 `scope` / §3 `resource` がないときの既定の audience（`Met`、クライアントの `access_token_audiences`）/ §3 `resource` パラメータ（`Gap (#28)`）/ §4 リソースサーバーの検証（`Not applicable`。手順を README に書いたことを Notes に）/ §4 メタデータの `jwks_uri` / 鍵のローテーション（RFC に節がないので節番号は `—`）/ §6 暗号化（`Not implemented`）/ 失効が JWT を検証するリソースサーバーに届かないこと（N-5）を Notes に
  - README（英語）の「What is supported」に JWT アクセストークン（RFC 9068、クライアントごとの形式・audience・アルゴリズム）を足し、§4.8 の検証手順と N-5 の注意を短い節で書き、`docs/security/rfc9068.md` へのリンクを他のチェックリストの隣に足す
  - CHANGELOG の `[Unreleased]`: `### Added` に `ResourceUri`、`AccessTokenFormat`、3 項目、JWT 発行、マイグレーション `0007`、CLI のオプション、チェックリスト。`### Changed` に N-3 の構造体の変更（既定値を足せばよいこと）、`AdminError::AccessTokenAlgorithmNotEnabled` の追加、`OpaqueToken` の上限 8192
  - getting-started: 「JWT access tokens」の節を足す。①`[signing]` を有効にして `algorithms = ["ES256", "RS256"]` ②`komainu client create ... --access-token-format jwt --access-token-audience https://api.example` の例 ③リソースサーバーは `/jwks` で検証すること ④失効が届かないので TTL を短くすること ⑤あとで `algorithms` からアルゴリズムを外すと、そのクライアントのトークン要求が失敗し、起動時に警告が出ること（F-14）
  - 認可サーバー設計書: README のロードマップに本書の行を「次のリリースで実装済み（Unreleased）」で足す。domain.md に `ResourceUri`・`AccessTokenFormat`・Client の 3 項目・`OpaqueToken` の上限を、application.md に JWT の発行と `AccessTokenAlgorithmNotEnabled` を、adapters.md にマイグレーション 0007 を、server.md に CLI のオプションを書き添える。本書の状態を「実装済み」にする
- 完了条件: 上の項目がドキュメントにあり、N-4 の品質ゲートが通る
- 検証: 目視、`grep -o '](\.\./[^)]*)' docs/security/rfc9068.md` で出たパスが存在すること、N-4 のコマンド

## 7. 未決事項

なし。
