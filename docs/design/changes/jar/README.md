# JWT-Secured Authorization Request（RFC 9101、JAR）設計書

- 状態: レビュー済み
- 最終更新: 2026-12-11
- 関連: [#41](https://github.com/ryoshrimp/komainu/issues/41)（FAPI 2.0 Message Signing）、[RFC 9101](https://www.rfc-editor.org/rfc/rfc9101)、[RFC 9126 §3](https://www.rfc-editor.org/rfc/rfc9126#section-3)、[FAPI 2.0 Message Signing §5.3](https://openid.net/specs/fapi-message-signing-2_0-final.html)、[core PAR](../../core/par.md#振る舞いの決定)、[FAPI モードの設計書](../fapi2-mode/README.md)、[RFC 9126 の準拠表](../../../security/rfc9126.md)

## 1. 概要

`POST /par` で、署名付きのリクエストオブジェクト（`request` パラメータ、RFC 9101）を受けて検証する。FAPI 2.0 Message Signing §5.3.1 の認可サーバーの要件（`aud` は issuer、`nbf` は 60 分以内の過去、`exp` は `nbf` から 60 分以内、`typ` の `oauth-authz-req+jwt` を受ける）を満たす。署名の鍵は `private_key_jwt` と同じく、クライアントの `jwks` か `jwks_uri` から取る。署名付きリクエストを必須にするクライアント属性 `require_signed_request_object` とサーバー全体の設定、AS メタデータのメンバーを足す。`/authorize` に直接来た `request` は `request_not_supported` で拒み、外部 URL の `request_uri` は今までどおり受けない。

## 2. 要件

### 2.1 利用者と目的

- FAPI 2.0 Message Signing の認可要求の署名（否認防止 NR1・NR2）を使うクライアントと、それを受ける認可サーバーの運用者。
- RFC 9101 に沿って、認可要求の改ざんを防ぎ送り手を確かめたいクライアント（FAPI でないものを含む）。

### 2.2 スコープ

- やること
  - `/par` の `request` の検証と、クレームから認可要求のパラメータを組み立てること（§5.2）。
  - クライアント属性 `require_signed_request_object`（ドメイン、保存、管理 CLI、DCR、CIMD）とサーバー全体の設定 `oauth.require_signed_request_object`（§5.1）。
  - 署名付きリクエストが必須のときの `/par`・`/authorize` の拒否（§5.2、§5.3）。
  - `/authorize` の `request` を `request_not_supported` で拒むこと（§5.3）。
  - AS メタデータの `request_object_signing_alg_values_supported` と `require_signed_request_object`（§5.4）。
  - 準拠表 `docs/security/rfc9101.md` の新設と、関係する文書・サイトの更新（§5.5）。
- やらないこと
  - `/authorize` の `request`（値渡しの JAR）。拒むだけ。
  - 外部 URL の `request_uri`（参照渡しの JAR。取得、SSRF 対策）。今までどおり `/par` が出した URN だけを受ける。
  - JWE で暗号化したリクエストオブジェクト（RFC 9101 §6.1）、`request_object_encryption_*` のメタデータ。
  - クライアントメタデータ `request_object_signing_alg`（クライアントごとの `alg` の指定）。
  - リクエストオブジェクトの `jti` の再送防止（FAPI も RFC 9101 も求めない）。
  - `security_profile = "fapi2"` と `require_signed_request_object` の連動。`fapi2` は Security Profile で、Message Signing は別のプロファイル。fapi2 のクライアントが `request` を送るときに `alg` を ES256 に限るだけ。
  - 押し込んだ要求（PAR の行）に、署名付きだったかを保存すること（§5.3 の「属性の変更の窓」）。
  - JARM、HTTP Message Signatures、FAPI 2.0 Message Signing の準拠表と適合テスト（#41 の別の項目）。
  - `request_parameter_supported`・`request_uri_parameter_supported`（OpenID Connect Discovery のメンバー。認可エンドポイントについてのものなので出さない）。
  - 領域の設計書（`docs/design/core/par.md`、`docs/design/clients/README.md`、`docs/design/metadata/README.md`）への転記。マイルストーンの区切りで行う。
  - #41 のチェックボックスの更新と Issue のクローズ。

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | `/par` で署名付きリクエストオブジェクトを受ける | `private_key_jwt` のクライアントが、自分の鍵で ES256 署名した `request`（`iss`・`client_id` が自分、`aud` が issuer、`nbf` が今、`exp` が `nbf` + 300 秒、`response_type`・`redirect_uri`・`code_challenge` などを含む）だけを本文に入れて `/par` を呼ぶと `201`。返った `request_uri` で `/authorize` を呼ぶと、クレームの値で認可が進み、認可コードが発行される |
| F-2 | クレームを検証する | §5.2 の「検証の順序」の各条件に違反すると `400 invalid_request_object` と表の `error_description` になり、PAR の行は作られない |
| F-3 | 本文のほかのパラメータは使わない | `request` と一緒に本文に `scope=other` を送っても、保存されるのはクレームの `scope` |
| F-4 | FAPI クライアントは ES256 だけ | `security_profile = "fapi2"` のクライアントの RS256 の `request` は `400 invalid_request_object`（`request object alg is not allowed`）。FAPI でないクライアントの RS256 は通る |
| F-5 | 署名付きリクエストを必須にできる | 属性か `oauth.require_signed_request_object` が真のとき、`request` のない `/par` は `400 invalid_request`（`signed request object is required`）、`request_uri` のない `/authorize` は `invalid_request` のリダイレクト（`signed request object is required`） |
| F-6 | 属性を付け外しできる | CLI の `client create --require-signed-request-object`、`client update --require-signed-request-object true\|false`、DCR と CIMD の `require_signed_request_object` で付き、`client show` と DCR の応答に出る。鍵のないクライアントに付けると失敗する |
| F-7 | `/authorize` の `request` を拒む | `request_uri` のない `/authorize` に `request` があると `request_not_supported` でリダイレクトする（`request objects are only accepted at the pushed authorization request endpoint`） |
| F-8 | メタデータに出す | `request_object_signing_alg_values_supported` が `["RS256","ES256"]`、`require_signed_request_object` がサーバー全体の設定の値 |
| F-9 | 文書が実装に合う | §5.5 の更新がされ、リンクチェックとサイトのビルドが通る |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 互換性 | `request` を使わないクライアントの `/par` と `/authorize` は、F-7（今まで無視していた `request` を拒む）を除いて変わらない | 既存のテストがそのまま通る（期待値を変えるのは `/par` の `request` を扱う `request_uri_and_request_in_the_body_are_rejected` だけ） |
| N-2 | トランザクション | `jwks_uri` を取りに行く間、作業単位（DB のトランザクション）を開いたままにしない | §5.2 の手順のとおりに実装されていることをレビューで確かめる。`jwks_uri` のクライアントの `/par` のテストが通る |
| N-3 | 検査 | CLAUDE.md の確認がすべて通る | `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run --workspace --features pg-tests`、`cargo test --doc --workspace --features pg-tests` |
| N-4 | 文書 | リンクとサイト | `python3 -I scripts/check_md_links.py docs/security/*.md README.md CHANGELOG.md`、`cd site && npm ci && npm run build && npm run check:links` |

### 2.5 前提と制約

- 規約は CLAUDE.md と `docs/security/README.md` に従う。準拠表、README、CHANGELOG は英語。
- `komainu-jose` の JWS は `RS256` と `ES256` だけを扱う。`none` を含むほかの `alg` は `JoseError::UnsupportedAlgorithm` になる。
- ドメインの規則により、鍵（`jwks`・`jwks_uri`）を持てるのは `private_key_jwt` のクライアント、拡張の認証方式のクライアント、Introspection の応答の暗号化を使うシークレット認証のクライアントである。公開クライアントは鍵を持てないので、`request` は「鍵がない」（行 5）で拒まれる。拡張の認証方式（Wallet など）のクライアントは、鍵を持っていれば `request` を使え、属性も付けられる（特別扱いしない。テストは `private_key_jwt` のクライアントで行う）。暗号化用の鍵しかないクライアントは、`jwks` なら署名の鍵が見つからず行 6、`jwks_uri` なら `JwksResolver` が署名用の鍵のない集合を `InvalidJwks` にするので行 5 で拒まれる。
- 時計のずれの許容は `ASSERTION_LEEWAY`（60 秒）と同じ値にする。

## 3. 全体構成

| コンポーネント | 責務 | 配置 | 詳細 |
|---|---|---|---|
| ドメインと保存 | 属性 `require_signed_request_object`、不変条件、列 | `crates/domain/src/client/`、`crates/adapter-postgres/`、`crates/testkit/src/store.rs` | §5.1 |
| 管理・DCR・CIMD・設定 | 属性の入口と出口、サーバー全体の設定 | `crates/application/src/admin/`、`registration/`、`client_metadata/`、`config.rs`、`crates/server/src/cli/`、`crates/server/src/config/`、`crates/server/src/wiring.rs` | §5.1 |
| リクエストオブジェクトの検証 | `request` の検証とパラメータの組み立て | `crates/application/src/authorization/request_object.rs`（新規） | §5.2 |
| `/par` | `request` の受け入れ、必須の検査 | `crates/application/src/authorization/pushed.rs` | §5.2 |
| `/authorize` | `request` の拒否、必須の検査 | `crates/application/src/authorization/validate.rs` | §5.3 |
| メタデータ | 2 つのメンバー | `crates/application/src/capabilities.rs`、`crates/http/src/metadata.rs` | §5.4 |
| 文書 | 準拠表など | `docs/`、`README.md`、`CHANGELOG.md`、`site/` | §5.5 |

### 3.1 技術選定

該当なし（`komainu-jose` の `jwt::decode`・`jws::peek_header` と、既存の `JwksResolver` を使う）。

### 3.2 主要な流れ

```mermaid
sequenceDiagram
  participant C as クライアント
  participant P as PushedAuthorizationService
  participant R as request_object::verify
  participant J as JwksResolver
  C->>P: POST /par（クライアント認証、request、DPoP）
  P->>P: DPoP の Proof、クライアント認証、request_uri の拒否、request の重複
  P->>P: 認証の作業単位を捨てる
  P->>R: request、クライアント、issuer、now
  R->>R: 長さ・形・alg・typ（鍵を取る前）
  R->>J: jwks_uri の鍵（Cached、未知の kid なら Refresh を 1 回）
  R->>R: 署名、iss・aud・exp・nbf・iat、nbf と寿命、client_id、パラメータの組み立て
  R-->>P: AuthorizeParams
  P->>P: 作業単位を開き直し、クライアントを読み直して鍵の一致を確かめる
  P->>P: redirect_uri 必須、dpop_jkt の照合、validate_request、保存（今までどおり）
  P-->>C: 201 request_uri
```

## 4. コンポーネント間の契約

### 4.1 ドメイン（`komainu_domain`）

- `NewClient`、`ClientRecord` に `pub require_signed_request_object: bool` を足す。
- `ClientUpdate` に `pub require_signed_request_object: Option<bool>` を足す（`None` は変えない）。`Default` では `None`。
- `Client` に非公開フィールドと `pub fn require_signed_request_object(&self) -> bool` を足す。
- `Client::update` は `update.require_signed_request_object.unwrap_or(self.require_signed_request_object)`（FAPI との連動はない）。
- 不変条件（`check_invariants`）: `require_signed_request_object && keys.is_none()` なら `violation("require_signed_request_object requires keys")`。置く場所は `introspection encryption requires keys` の直後。
- 鍵が外れる更新: `Client::update` は、シークレット認証のクライアントの Introspection の暗号化を外すときに、暗号化のために持っていた鍵を自動で外す（`private_key_jwt` とシークレット認証の切り替えは既存の検査で拒まれるので、この経路だけである）。属性が真のままこれが起きると、更新後の不変条件の検査で上の違反になり、更新は失敗する（属性を自動で外さない。署名必須が黙って外れないようにするため）。外すには、同じ更新で `require_signed_request_object` を `false` にするか、先に外す。CLI では既存の不変条件の違反と同じく終了コード 2 とメッセージ、DCR では `400 invalid_client_metadata` になる。

### 4.2 アプリケーション（`komainu_application`）

`RESERVED_METADATA_MEMBERS`（`crates/application/src/capabilities.rs`）に `"require_signed_request_object"` と `"request_object_signing_alg_values_supported"` を足す。

```rust
// authorization/error.rs
pub enum AuthorizeErrorCode {
    // 既存の値に加えて:
    /// RFC 9101 §7: the request object is invalid (only from `/par`).
    InvalidRequestObject,   // "invalid_request_object"
    /// RFC 9101 §7: `request` at the authorization endpoint.
    RequestNotSupported,    // "request_not_supported"
}

// config.rs
pub struct ApplicationConfig {
    // 既存のフィールドに加えて:
    /// RFC 9101 §10.5: every client must push a signed request object. Default `false`.
    pub require_signed_request_object: bool,
}
impl ApplicationConfig {
    /// Sets `require_signed_request_object`.
    pub fn with_require_signed_request_object(mut self, value: bool) -> Self;
}

// admin/mod.rs（更新は `AdminService::update_client` がドメインの `ClientUpdate` をそのまま受ける）
pub struct RegisterClient { /* ... */ pub require_signed_request_object: bool }
pub struct ClientView     { /* ... */ pub require_signed_request_object: bool }

// capabilities.rs
pub struct ServerCapabilities {
    // 既存のフィールドに加えて:
    /// `[Rs256, Es256]`: the algorithms of a request object (RFC 9101). Always present.
    pub request_object_signing_algs: Vec<Algorithm>,
    /// `ApplicationConfig::require_signed_request_object`.
    pub require_signed_request_object: bool,
}
```

- `AuthorizeErrorCode` は `#[non_exhaustive]` でないので、値を足すのは破壊的変更である（CHANGELOG に書く）。
- `AuthorizeParams::request` の doc コメントを「`/par` verifies it as a request object; `/authorize` refuses it」に直す。

### 4.3 HTTP（`komainu_http`）

```rust
pub struct AuthorizationServerMetadata {
    // `require_pushed_authorization_requests` の直後に:
    /// RFC 9101 §10.5: `ApplicationConfig::require_signed_request_object`. Always set.
    pub require_signed_request_object: bool,
    // `dpop_signing_alg_values_supported` の直後に:
    /// RFC 8414 §2 / RFC 9101 §4: the algorithms of a request object at `/par`. Always set.
    pub request_object_signing_alg_values_supported: Vec<&'static str>,
}
```

`/par` と `/authorize` のハンドラーは変えない（エラーの `error` は `AuthorizeErrorCode::as_str` から作られる）。

### 4.4 エラーと応答の一覧

| 場面 | 違反 | 応答 |
|---|---|---|
| `/par` | リクエストオブジェクトの検証の失敗（§5.2 の表） | `400 invalid_request_object`、表の `error_description` |
| `/par` | `request` が 2 個以上 | `400 invalid_request`、`a parameter appears more than once` |
| `/par` | 必須なのに `request` がない | `400 invalid_request`、`signed request object is required` |
| `/authorize`（`request_uri` なし） | `request` がある | `request_not_supported` でリダイレクト、`request objects are only accepted at the pushed authorization request endpoint` |
| `/authorize`（`request_uri` なし） | 必須のクライアントかサーバー | `invalid_request` でリダイレクト、`signed request object is required` |
| CLI の `create`・`update` | 鍵のないクライアントに属性 | 終了コード 2、`invalid input: client invariant violated: require_signed_request_object requires keys` など既存の形 |
| DCR の登録・更新 | 同上、または真偽値でない | `400 invalid_client_metadata` |
| CIMD の取り込み・更新 | 同上 | `TerminalReason::InvalidDocument` |

`/authorize` の 2 つのリダイレクトは、DCR・CIMD の確認待ちのクライアントでは既存の保留の流れ（[clients §4.8](../../clients/README.md#48-自己申告のクライアントの画面と認可エラー)）を通る。ほかのリダイレクトのエラーと同じ扱いである。

## 5. コンポーネント詳細

### 5.1 属性と設定

#### ドメインと保存

- §4.1 のとおり。
- マイグレーション `crates/adapter-postgres/migrations/0030_client_require_signed_request_object.sql`:

  ```sql
  -- #41: RFC 9101 §10.5.
  ALTER TABLE clients
      ADD COLUMN require_signed_request_object boolean NOT NULL DEFAULT false;
  ```

- `crates/adapter-postgres/src/client.rs` の列の一覧、読み取り、`INSERT`、`UPDATE` に足す（`require_pushed_authorization_requests` と同じ並べ方。`security_profile` の後ろ）。
- `crates/testkit/src/store.rs` のメモリのストアと、`ClientRecord`・`NewClient` を作っているすべての箇所（テスト、examples、testkit の conformance）に `false` を足す。

#### 管理 CLI

- `client create --require-signed-request-object`（真偽値のフラグ。`--require-pushed-authorization-requests` と同じ形。help: `Require the client to push a signed request object to /par (RFC 9101).`）。
- `client update --require-signed-request-object true|false`。
- `client show` のテキストに `require_signed_request_object: <bool>`（`require_pushed_authorization_requests` の行の直後）、`--output json` と `client list --output json` に `"require_signed_request_object": <bool>`。
- `--security-profile fapi2` はこの属性を変えない。

#### DCR

- `validate::validate` で `boolean(members, "require_signed_request_object")?.unwrap_or(false)` を読み、`NewClient` に入れる。真偽値でなければ既存の `boolean` の失敗（`400 invalid_client_metadata`）。RFC 7592 の更新で省くと `false`（`require_pushed_authorization_requests` と同じ）。
- `metadata::client_information` に `"require_signed_request_object": <bool>` を常に出す。
- ソフトウェアステートメントのクレームにも書ける（既存の上書きの仕組みで、追加の処理は要らない）。

#### CIMD

- `client_metadata/document.rs` で `require_pushed_authorization_requests` と同じく `boolean(&members, "require_signed_request_object")?.unwrap_or(false)` を読む。CIMD のクライアントは `private_key_jwt`（`jwks_uri`）を使えるので、属性を付けられる。

#### サーバー全体の設定

- `ApplicationConfig::require_signed_request_object`（§4.2）。既定は `false`。
- `crates/server/src/config/oauth.rs` の `[oauth]` に `require_signed_request_object: bool`（既定 `false`）。`config/mod.rs` の設定例に `require_signed_request_object = false` を `require_pushed_authorization_requests` の直後に足す。`wiring.rs` で `with_require_signed_request_object` に渡す。
- 真にしても PAR の必須化（`require_pushed_authorization_requests`）は変えない。`/authorize` に直接来た要求は §5.3 の検査で拒まれるので、実際には PAR が必須になる。

#### 受け入れ条件

- `jwks` を持つ `private_key_jwt` のクライアントを `--require-signed-request-object` で作ると、`client show --output json` に `"require_signed_request_object": true` が出る。`update --require-signed-request-object false` で外れる。
- 属性が真で、Introspection の暗号化の鍵を持つシークレット認証のクライアントから、属性を変えずに暗号化を外す更新は、不変条件の違反（`require_signed_request_object requires keys`）で失敗する（ドメインの単体テスト）。同じ更新で属性を `false` にすれば成功する。
- `client_secret_basic` のクライアントを `--require-signed-request-object` で作ると、終了コード 2 になる。
- DCR で `"require_signed_request_object": true` と `jwks` を付けた登録は成功し、応答に `true` が出る。`jwks` も `jwks_uri` もない `client_secret_basic` の登録で付けると `400 invalid_client_metadata`。`"require_signed_request_object": "yes"` は `400 invalid_client_metadata`。
- CIMD の文書に `"require_signed_request_object": true` を書くと、取り込んだクライアントの属性が真になる。
- PostgreSQL のストアで、属性を付けたクライアントを保存して読み直すと真になる（`crates/adapter-postgres/tests/postgres.rs`）。既存の行は `false`。
- `[oauth] require_signed_request_object = true` を読んだ設定の `config.oauth.require_signed_request_object` が真になる（`crates/server/src/config/tests/oauth.rs`）。`wiring.rs` のテスト（`pushed_authorization_request_settings_reach_the_application` と同じ形）で、`ApplicationConfig::require_signed_request_object` まで届く。

### 5.2 `/par` のリクエストオブジェクト

#### 公開しない関数（`authorization/request_object.rs`）

```rust
/// The longest accepted request object, in bytes. A fixed value, independent of
/// `HttpConfig::max_body_bytes` (the body carries it URL-encoded, so the body limit is
/// usually reached first).
pub(crate) const REQUEST_OBJECT_MAX_LEN: usize = 16 * 1024;
/// The `typ` a request object may carry (RFC 9101 §10.8).
pub(crate) const REQUEST_OBJECT_TYP: &str = "oauth-authz-req+jwt";
/// FAPI 2.0 Message Signing §5.3.1: `nbf` at most this far in the past.
pub(crate) const REQUEST_OBJECT_MAX_AGE: time::Duration = time::Duration::minutes(60);
/// FAPI 2.0 Message Signing §5.3.1: `exp - nbf` at most this.
pub(crate) const REQUEST_OBJECT_MAX_LIFETIME: time::Duration = time::Duration::minutes(60);

/// Why a request object was refused. `description()` is the `error_description`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RequestObjectError { /* §5.2 の表の行ごとに 1 つ */ }

impl RequestObjectError {
    pub(crate) fn description(&self) -> &'static str;
}

/// Checks the shape, `alg` and `typ` of `token` before any key is fetched.
/// `fapi2`: only ES256 is allowed.
pub(crate) fn check_header(token: &str, fapi2: bool) -> Result<(), RequestObjectError>;

/// Calls `check_header(token, fapi2)` first (rows 1-4), then verifies `token` with `keys` and turns its claims into the parameters of the request.
/// `client_id` is the authenticated client; `issuer` is the server's issuer (no trailing `/`,
/// the value the client assertion audience uses).
pub(crate) fn verify(
    token: &str,
    fapi2: bool,
    keys: &[VerifyingKey],
    client_id: &str,
    issuer: &str,
    now: OffsetDateTime,
) -> Result<AuthorizeParams, RequestObjectError>;
```

鍵の取得（`Jwks` の読み取り、`jwks_uri` の `JwksResolver::keys`）は `PushedAuthorizationService` 側で行い、`verify` は鍵を受け取るだけにする（I/O を持たない）。サービスは鍵を取る前に `check_header` を呼び（`alg` の違反で鍵を取りに行かないため）、`verify` も最初に `check_header` を呼ぶ（単体テストで行 1〜4 を `verify` だけで確かめられるようにするため）。行 5（`NoKeys`）はサービスのテスト（`crates/application/tests/pushed_authorization.rs`）で、行 18（`ClientChanged`）は下の `check_reloaded` の単体テストで確かめる。

`verify` が `KeyNotFound` で失敗し、鍵が `jwks_uri` から来ていれば、`Freshness::Refresh` で取り直して 1 回だけ `verify` をやり直す（`verify_client_assertion` と同じ）。`JwksResolver::keys` の `Refresh` は、前回の取得から `JWKS_MIN_REFETCH_INTERVAL`（60 秒）未満なら取り直さず、有効なキャッシュがあればそれを `Ok` で返し、なければ `RefetchTooSoon` を返す。前者は同じ鍵で検証し直して `KeyNotFound`（行 6）、後者も行 6 にする。取り直しを実際に行って失敗したとき（`KeyResolveError::Fetch`・`InvalidJwks`）は行 5（`NoKeys`）にする。`private_key_jwt` のクライアント認証が同じ要求の中で `jwks_uri` を `Cached` で読んでいても、キャッシュが有効なら取得は起きず `last_attempt` は更新されない。

#### 検証の順序とエラー

上から順に確かめ、最初の違反を返す。すべて `400 invalid_request_object` である。

| # | 条件 | `RequestObjectError` | `error_description` |
|---|---|---|---|
| 1 | `.` が 4 個（JWE の 5 区切り） | `Encrypted` | `encrypted request objects are not supported` |
| 2 | `REQUEST_OBJECT_MAX_LEN` を超える、JWS の形でない、ヘッダーが読めない（`peek_header` の `UnsupportedAlgorithm` 以外の失敗） | `Malformed` | `request object is malformed` |
| 3 | `alg` が `RS256`・`ES256` 以外（`none` を含む。`peek_header` の `UnsupportedAlgorithm`）、または `fapi2` で `ES256` 以外 | `AlgorithmNotAllowed` | `request object alg is not allowed` |
| 4 | `typ` があり、`oauth-authz-req+jwt` でない（大文字小文字を区別せず、`application/` の接頭辞を許す。RFC 7515 §4.1.9）。`JWT` も拒む | `Typ` | `request object typ is not allowed` |
| 5 | クライアントが鍵（`jwks`・`jwks_uri`）を持たない、`jwks` が読めない、`jwks_uri` が取れない | `NoKeys` | `the client has no usable keys for request objects` |
| 6 | 署名を検証できる鍵がない（`kid` が合わない） | `KeyNotFound` | `request object signature is invalid` |
| 7 | 署名が合わない | `Signature` | `request object signature is invalid` |
| 8 | `iss` がない、または認証したクライアントの `client_id` でない | `Issuer` | `request object iss must be the client_id` |
| 9 | `aud` がない、または issuer（文字列か、issuer を含む配列）でない | `Audience` | `request object aud must be the issuer` |
| 10 | `exp` がない、または `now >= exp + 60 秒` | `Expired` | `request object is expired` |
| 11 | `nbf` が `now + 60 秒` より後、または `iat` が `now + 60 秒` より後 | `NotYetValid` | `request object is not yet valid` |
| 12 | `nbf` がない | `MissingNbf` | `request object nbf is missing` |
| 13 | `now - nbf > 60 分` | `TooOld` | `request object nbf is too old` |
| 14 | `exp - nbf > 60 分` | `LifetimeTooLong` | `request object lifetime is too long` |
| 15 | `client_id` クレームがない、文字列でない、認証したクライアントの `client_id` でない | `ClientId` | `request object client_id does not match the client` |
| 16 | `request` か `request_uri` のクレームがある | `NestedRequest` | `request object must not contain request or request_uri` |
| 17 | パラメータのクレームの型が違う（下の表） | `ClaimType` | `request object claim has the wrong type` |
| 18 | 手順 3.5 の読み直しで、クライアントが見つからない、無効、CIMD のクライアントを扱わなくなった、認証方式か鍵が変わった（サービスだけが返す） | `ClientChanged` | `the client changed during the request` |
| — | ほかのクレーム（`cty` ヘッダー、重複したクレーム、登録クレームの型の誤りなど `jwt::decode` の失敗のうち上にないもの） | `Malformed` | `request object is malformed` |

- 6〜11 は `jwt::decode::<serde_json::Map<String, Value>>` に `Validation::new(client_id, issuer).leeway(ASSERTION_LEEWAY.unsigned_abs()).max_token_len(REQUEST_OBJECT_MAX_LEN)` を渡して確かめ、`JoseError` を上の値に写す（`KeyNotFound` → 6、`InvalidSignature`・`AlgorithmMismatch` → 7、`InvalidIssuer`・`MissingClaim("iss")` → 8、`InvalidAudience`・`MissingClaim("aud")` → 9、`Expired`・`MissingClaim("exp")` → 10、`NotYetValid`・`InvalidClaim("iat")` → 11、ほか → `Malformed`）。`jwt::decode` は登録クレームの型の誤りも `InvalidClaim(<name>)` にするので、`"iat": "x"` は 11 になり（未来の `iat` と区別できない。そのまま受け入れる）、`"iss": 1`・`"aud": 1`・`"exp": "x"`・`"nbf": "x"` は `Malformed` になる。テストの期待値はこの写像に従う。`require_typ` は使わない（`typ` の省略を許すため、4 で自分で確かめる）。
- 13 と 14 には許容幅を足さない。13 の境界は `now - nbf == 60 分` が通り、1 秒でも超えると拒む。14 も `exp - nbf == 60 分` が通る。
- 4 の `typ` の比較は、`komainu-jose` の非公開の `typ_matches` と同じ規則を `request_object.rs` に書く（`komainu-jose` の公開 API は変えない）。
- `sub` は見ない（RFC 9101 §10.8 はクライアントが `sub` に client_id を使わないよう勧めるだけで、AS の検査はない）。

#### クレームからパラメータへ

`verify` が返す `AuthorizeParams` は次のとおり。`client_id`、`request`、`request_uri` は `None`、`duplicated` は空である（JSON のオブジェクトなので重複はない）。

| クレーム | 受ける型 | パラメータ |
|---|---|---|
| `response_type`、`redirect_uri`、`scope`、`state`、`code_challenge`、`code_challenge_method`、`dpop_jkt`、`issuer_state` | 文字列 | 同名のフィールドにそのまま。空文字列はフォームの `collect_params` と同じく「ない」（`None`）とみなす |
| `authorization_details` | 配列（RFC 9396 の形）か文字列 | 配列は `serde_json::to_string` した文字列、文字列はそのまま。検証は `validate_request` が今までどおり行う |
| `resource` | 文字列か、文字列の配列 | `resources` に順に（空文字列もフォームと同じく残す）。空の配列は `resources` が空 |
| `iss`、`aud`、`exp`、`nbf`、`iat`、`jti`、`sub`、`client_id` | — | パラメータにしない |
| ほか | — | 無視する |

型が表と違えば 17 の `ClaimType` である（例: `"scope": ["a"]`、`"resource": [1]`、`"authorization_details": {}`）。

#### `PushedAuthorizationService::push` の変更

今の手順の「`request_uri` の拒否」の後を次にする。ほかは変えない。

1. `params.duplicated` に `"request"` があれば `invalid_request`（`a parameter appears more than once`）。
2. `params.request` がなく、`deps.config.require_signed_request_object || client.require_signed_request_object()` なら `invalid_request`（`signed request object is required`）。
3. `params.request` があれば:
   1. `request_object::check_header(token, client.security_profile() == Some(SecurityProfile::Fapi2))`。
   2. 認証の作業単位 `uow` をコミットせずに捨てる。`authenticate_presented`、`verify_client_assertion`、`authenticate_extension` が返す作業単位は読み取りだけで、書き込み（`jti` の記録、監査）は別の作業単位でコミット済みである（設計時に確認済み）。
   3. 鍵を取る（`client.keys()` が `Jwks` なら `JwkSet::from_json`、`JwksUri` なら `deps.jwks.keys(uri, Freshness::Cached)`。失敗は `NoKeys`）。
   4. `request_object::verify(token, fapi2, keys, client.id().as_str(), issuer, deps.clock.now())`（`fapi2` は手順 1 と同じ値）。`KeyNotFound` で鍵が `jwks_uri` から来ていれば、上の取り直しを 1 回だけ行う。
   5. 新しい作業単位を開き、クライアントを読み直す。見つからない、有効でない（`Client::is_active` が偽）、`client_metadata_documents.serves(deps)` が偽で CIMD のクライアント、`auth_method()` か `keys()` が手順 3 の時点と違う、のどれかなら行 18（`ClientChanged`）。読み直したクライアントを以降で使う。
   6. `params` を `verify` の結果で置き換える。本文のほかのパラメータ（`scope`、`dpop_jkt` などすべて）は使わない。
4. 以降（`redirect_uri` の必須、`dpop_jkt` の照合、`validate_request`、保存、監査）は今までどおり、置き換えた `params` で行う。DPoP の Proof の鍵とクレームの `dpop_jkt` の照合も今の規則のままである。
5. 監査 `authorization_request.pushed` に、`request` を使ったときだけ detail `"request_object": "signed"` を足す。失敗は今までどおり監査に残さない。

`issuer` は `private_key_jwt` のアサーションの `aud` と同じ値（`TokenService` の `own_issuer`。末尾の `/` を取った issuer）を使う。`PushedAuthorizationService` から使えるよう、必要なら `pub(crate)` にする。

#### 受け入れ条件

`crates/application/tests/pushed_authorization.rs` に足す（`jwks` のクライアントは既存の `private_key_jwt` のテストの鍵を使う）。

- F-1 のとおり。加えて、`typ` なし、`typ = "oauth-authz-req+jwt"`、`typ = "application/oauth-authz-req+jwt"` のどれでも `201`。`aud` が `[issuer, "https://other.example"]` でも `201`。
- 表の 1〜17 の各行について、その条件だけを破ったリクエストオブジェクトが `400 invalid_request_object` と表の `error_description` になり、PAR の行も監査も残らない。境界: `nbf = now - 3600` は通り `now - 3601` は 13、`exp - nbf = 3600` は通り `3601` は 14、`nbf = now + 60` は通り `now + 61` は 11。
- `typ = "JWT"` は 4。`alg = "none"`（署名なし）は 3。
- RS256 の鍵で署名した `request` は FAPI でないクライアントで `201`、`fapi2` のクライアントで 3（鍵を取りに行かない: `jwks_uri` のクライアントで取得の回数が増えない）。
- 本文に `request` と `scope=other`、`dpop_jkt=<別の値>` を一緒に送ると、保存されたパラメータはクレームのもので、本文の `dpop_jkt` との食い違いは `invalid_dpop_proof` にならない。
- `request` が 2 個なら `400 invalid_request`（`a parameter appears more than once`）。
- 属性が真のクライアントの `request` のない `/par` は `400 invalid_request`（`signed request object is required`）。`ApplicationConfig::require_signed_request_object` が真のときも、属性のないクライアントで同じ。
- `jwks_uri` のクライアントで、キャッシュにない `kid` の `request` は 1 回だけ取り直して通る。前提: 先に別の要求で鍵のキャッシュを作り、時計を `JWKS_MIN_REFETCH_INTERVAL` 以上・`JWKS_CACHE_TTL` 未満だけ進め、フェッチャーの鍵の集合を新しい `kid` を含むものに差し替えてから `/par` を呼ぶ（クライアント認証のアサーションは古い鍵で署名する）。時計を進めなければ、行 6 になる。
- 行 18 は、`pushed.rs` の判定関数 `fn check_reloaded(before: &Client, after: Option<Client>, serves_documents: bool) -> Result<Client, RequestObjectError>` の単体テスト（`pushed.rs` の `#[cfg(test)]`）で、見つからない・無効・CIMD を扱わない・認証方式が違う・鍵が違う・同じ（`Ok`）の 6 通りを確かめる。手順 3.5 はこの関数を使う。
- 既存のテスト `request_uri_and_request_in_the_body_are_rejected` の `request=eyJ`（`client_secret_basic`）は、`400 invalid_request_object`（`request object is malformed`）を期待するように変える。`request_uri` の側は変えない。
- 押し込んだ `request_uri` で `/authorize` から認可コードの発行まで進み、コードの `dpop_jkt`・`scope`・`resource` がクレームの値になる。
- HTTP の層で、`request` 付きの `/par` が `201` になり、検証の失敗が `400` の JSON `{"error":"invalid_request_object","error_description":...}` になる（`crates/http/tests/par.rs`）。`crates/http/tests/common` に `private_key_jwt`（`jwks`）のクライアントのフィクスチャがないので、T2 で足す。

### 5.3 `/authorize`

`validate_request` の手順 5〜9 の中、重複の検査の直後、PAR の必須の検査の前に次を足す。

1. `entry == RequestEntry::Front` で `params.request.is_some()` なら `fail(AuthorizeErrorCode::RequestNotSupported, "request objects are only accepted at the pushed authorization request endpoint")`。
2. PAR の必須の検査（既存）の直後に、`entry == RequestEntry::Front` で `deps.config.require_signed_request_object || client.require_signed_request_object()` なら `fail(AuthorizeErrorCode::InvalidRequest, "signed request object is required")`。

- `request_uri` 付きの `/authorize`（`RequestEntry::FromPushed`）では、クエリの `request` は今までどおり見ない（保存したパラメータには `request` が入らない）。`/par`（`RequestEntry::Pushed`）では `push` が先に `request` を処理しているので、どちらの検査にも当たらない。
- `request` の重複は、1 より前の既存の重複の検査で `invalid_request` になる（変えない）。
- **属性の変更の窓**: 押し込んだ行には署名付きだったかを保存しないので、署名のない要求を押し込んだ後、`request_uri` を使うまで（最大 600 秒）の間に属性を真にしても、その `request_uri` は通る。受け入れる（運用者が属性を変える頻度は低く、窓は PAR の寿命で閉じる）。

#### 受け入れ条件

`crates/application/tests/authorization.rs`（必要なら `pushed_authorization.rs`）に足す。

- `request_uri` のない `/authorize` に `request=eyJ...` を付けると、`error=request_not_supported` でリダイレクトする。`request` を付けない同じ要求は今のとおり通る。
- `request_uri` と `request` を両方付けた `/authorize` は、今のとおり保存したパラメータで進む。
- PAR の必須化（属性とサーバー全体の設定）が偽のとき、属性が真のクライアントの `request_uri` のない `/authorize` は `error=invalid_request`（`signed request object is required`）でリダイレクトする。サーバー全体の `require_signed_request_object` が真のときも同じ。PAR の必須化も真なら、先に当たる既存の検査の `pushed authorization request is required` になる。
- 属性が真のクライアントでも、`request` で押し込んだ `request_uri` の `/authorize` は通る。
- `/authorize` の `request` を扱う既存のテストはないので、上のテストを新しく足す。

### 5.4 メタデータ

- `ServerCapabilities::new` で `request_object_signing_algs: vec![Algorithm::Rs256, Algorithm::Es256]`、`require_signed_request_object: config.require_signed_request_object`。`private_key_jwt` を無効にしても `request_object_signing_algs` は変えない（JAR は `/par` で常に使えるため。鍵を持てるクライアントがなくなるだけ）。
- `AuthorizationServerMetadata::new` で、`require_signed_request_object` と `request_object_signing_alg_values_supported`（`as_str` の列）を常に出す。`signed_metadata` にも同じ値が入る（既存の仕組み）。
- `ExtensionClientAuth::metadata` が同じ名前を足そうとすれば、既存の `RESERVED_METADATA_MEMBERS` の検査で拒まれる。

#### 受け入れ条件

- 既定の設定のメタデータに `"require_signed_request_object": false` と `"request_object_signing_alg_values_supported": ["RS256","ES256"]` がある（`crates/http/tests/metadata.rs`、`crates/application/tests/capabilities.rs`）。
- `with_require_signed_request_object(true)` で `"require_signed_request_object": true` になる。
- メンバーの並び（シリアライズの順）を確かめている既存のテストは、§4.3 の位置で更新する。

### 5.5 文書

英語で書く。

- **`docs/security/rfc9101.md`（新規）**: `docs/security/README.md` の「How to write a checklist」の形に従う。
  - 前書き: JAR の一文の説明。komainu は `/par` の `request`（値渡し）だけを受け、`/authorize` の `request` と参照渡しの `request_uri` は受けないことを書く。
  - `Checked on`: 作業日と「against the code at the commit that adds this file」。`Keep it current`: 既存の準拠表と同じ文。`Design notes`: 本書（`../design/changes/jar/README.md`）。`See also`: RFC 9126、RFC 7523、RFC 8414、FAPI 2.0 Security Profile の準拠表。
  - `Status` の定義: 使う値だけ（`Met`、`Met when configured`、`Not implemented`、`Not applicable` のうち使うもの）。
  - 表: RFC 9101 の AS 側の BCP 14 の要件を節ごとに並べる。少なくとも次の行を持つ。§4（`request`・`request_uri` をリクエストオブジェクトに入れない → 16 で拒む）、§5（署名付きか署名と暗号化 → 署名付きだけ、暗号化は `Not implemented`）、§5（`request` と `request_uri` を同時に使わない）、§5（`client_id` の一致）、§5・§6.3（リクエストオブジェクトの中のパラメータだけを使う）、§5.2・§5.2.3（参照渡しの `request_uri` と取得 → `Not implemented`。`/par` の URN だけ）、§6.1（JWE の復号 → `Not implemented`、`invalid_request_object`）、§6.2（署名の検証、`kid` の鍵、アルゴリズムの検証、失敗は `invalid_request_object`）、§6.3（エラーは RFC 6749 §5.2 の形で返す）、§7（エラーコード）、§9.2・§9.3・§10.5（`require_signed_request_object` のサーバーとクライアントのメタデータ、`alg=none` の拒否 → `Met when configured` と `Met`）、§10.1（適切なアルゴリズム → RS256 と ES256、FAPI クライアントは ES256）、§10.2（送り手の確認 → 署名とクライアント認証）、§10.4（SSRF → 取得しないので `Not applicable`）、§10.8（`typ` → 省略か `oauth-authz-req+jwt` だけ）。RFC 9126 §3（`client_id` クレームと認証したクライアントの一致、`iss` は komainu では必須）。各行の `Notes` にテスト名を 1〜3 個。意図して外す MUST・SHOULD はない（JWE の復号は「If applicable」、参照渡しは OPTIONAL なので `Not implemented`。`Not followed on purpose` の規則は使わない）。RFC 9700 の準拠表と重なる行があれば、`docs/security/README.md` の規則（`See §x of the [RFC 9700 checklist](rfc9700.md).`）に従う。
  - `## Notes` に `### FAPI 2.0 Message Signing` を置き、§5.3.1 の 5 項目（`/par` での検証、`aud`、`nbf` の 60 分、`exp` の 60 分、`typ`）をどう満たすかを書く。FAPI 2.0 Message Signing の準拠表はまだないことを書く。`### Where komainu is stricter` に、`iss` 必須、`nbf` 必須（全クライアント）、`typ = JWT` の拒否、`/authorize` の `request` の拒否を書く。
- **`docs/security/README.md`**: 表に RFC 9101 の行（`| RFC 9101, JWT-Secured Authorization Request (JAR) | [rfc9101.md](rfc9101.md) | Authorization server | — |`）を RFC 9126 の行の前に足す。
- **`docs/security/rfc9126.md`**: §3 の行を `Met` にし、`Notes` を「`/par` verifies a signed Request Object; see the `[RFC 9101 checklist](rfc9101.md)`」の形に直す。`## Notes` の「The `request_uri` of JAR (a URL the server fetches) is not supported.」は残し、`request` を `/authorize` で拒むことを足す。`Checked on` の文末に再確認した行を書く。
- **`docs/security/rfc8414.md`**: `request_object_signing_alg_values_supported`（`Met`、`["RS256","ES256"]`）と `require_signed_request_object`（RFC 9101 §10.5、`Met`、`oauth.require_signed_request_object` の値）の行を足す。
- **ルートの `README.md`**: PAR の項目の後に JAR の項目を足す（`/par` の `request`、FAPI 2.0 Message Signing §5.3.1 の規則、必須化の設定とクライアント属性、準拠表へのリンク）。FAPI 2.0 の残りの機能として JAR を挙げている箇所があれば外す。
- **`CHANGELOG.md` の `[Unreleased]`**
  - `### Added`: `/par` の署名付きリクエストオブジェクト（#41）、`require_signed_request_object`（CLI、DCR、CIMD、`oauth.require_signed_request_object`）、メタデータの 2 メンバー。PostgreSQL はマイグレーション 0030 が要る（`komainu migrate`）。
  - `### Changed`: `/authorize` の `request` が無視されず `request_not_supported` になること。破壊的変更（既存の「Breaking (new fields): ...」の書き方）として `NewClient::require_signed_request_object`、`ClientRecord::require_signed_request_object`、`ClientUpdate::require_signed_request_object`（`komainu_domain`）、`RegisterClient::require_signed_request_object`、`ClientView::require_signed_request_object` と `AuthorizeErrorCode` の 2 値（`komainu_application`）。`#[non_exhaustive]` の型（`ApplicationConfig`、`ServerCapabilities`、`AuthorizationServerMetadata`）へのフィールドの追加は破壊的変更として挙げない。
- **サイト**
  - `site/src/data/specs.ts`: `rfc9126` と同じグループの、`rfc9126` の直後に `rfc9101` の項目を足す（`id: 'rfc9101'`、`numbers: ['RFC 9101']`、`urls: [rfc(9101)]`、英日の `title`・`summary`・`plain`、`vc` は付けない、`related: ['rfc9126', 'fapi2-security-profile']`、`guides: []`）。`rfc9126` の `plain` に JAR が使えることを足し、`related`（上限 4 個）の `rfc8414` を `rfc9101` に置き換える。
  - `site/src/i18n/en.ts`・`ja.ts` の `notYetText` から JAR を外す（JARM などは残す）。
  - 準拠表の新しい見出し（`### FAPI 2.0 Message Signing`、`### Where komainu is stricter` など）が `site/src/i18n/doc-headings.ts` にない場合は足す（ビルドが求めるとき）。

#### 受け入れ条件

F-9 と N-4 のとおり。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
  T2 --> T3
  T1 --> T4
  T2 --> T5
  T3 --> T5
  T4 --> T5
```

### T1. 属性と設定

- 依存: なし
- 対象: `crates/domain/src/client/client.rs`（と再輸出）、`crates/adapter-postgres/migrations/0030_client_require_signed_request_object.sql`、`crates/adapter-postgres/src/client.rs`、`crates/adapter-postgres/tests/`、`crates/testkit/src/store.rs`・`conformance/`、`crates/application/src/admin/mod.rs`、`registration/validate.rs`・`metadata.rs`、`client_metadata/document.rs`、`config.rs`、`crates/server/src/cli/client.rs`・`output.rs`、`crates/server/src/config/oauth.rs`・`mod.rs`・`tests/oauth.rs`、`crates/server/src/wiring.rs`、`NewClient`・`ClientRecord` を作っている各テストと examples
- 内容: §5.1。F-6
- 完了条件: §5.1 の受け入れ条件のテストが通る。ドメインの不変条件と `Client::update` の単体テストがある。
- 検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run --workspace --features pg-tests`

### T2. `/par` のリクエストオブジェクト

- 依存: T1
- 対象: `crates/application/src/authorization/request_object.rs`（新規）、`authorization/mod.rs`、`authorization/pushed.rs`、`authorization/error.rs`（`InvalidRequestObject`）、`authorization/params.rs`（doc コメント）、必要なら `token/mod.rs`（`own_issuer` の可視性）、`crates/application/tests/pushed_authorization.rs`、`crates/http/tests/par.rs`、`crates/http/tests/common/`（`private_key_jwt` のクライアントのフィクスチャ）
- 内容: §5.2。F-1〜F-5（`/par` の分）
- 完了条件: §5.2 の受け入れ条件のテストが通る。`request_object.rs` に検証の各行と境界の単体テストがある。既存の「`/par` は `request` を拒む」テストは新しい振る舞いに直す。
- 検証: T1 と同じ

### T3. `/authorize` の `request` と必須化

- 依存: T1、T2（受け入れ条件の「`request` で押し込んだ `request_uri`」に T2 が要り、`error.rs` も T2 の後に触る）
- 対象: `crates/application/src/authorization/validate.rs`、`authorization/error.rs`（`RequestNotSupported`）、`crates/application/tests/authorization.rs`（と必要なら `pushed_authorization.rs`）、`crates/http/tests/authorize.rs`（`request` を扱う既存のテストがあれば）
- 内容: §5.3。F-5（`/authorize` の分）、F-7
- 完了条件: §5.3 の受け入れ条件のテストが通る。
- 検証: T1 と同じ

### T4. メタデータ

- 依存: T1
- 対象: `crates/application/src/capabilities.rs`、`crates/application/tests/capabilities.rs`、`crates/http/src/metadata.rs`、`crates/http/tests/metadata.rs`
- 内容: §5.4。F-8
- 完了条件: §5.4 の受け入れ条件のテストが通る。
- 検証: T1 と同じ

### T5. 文書

- 依存: T2、T3、T4
- 対象: `docs/security/rfc9101.md`（新規）、`docs/security/README.md`、`docs/security/rfc9126.md`、`docs/security/rfc8414.md`、`README.md`、`CHANGELOG.md`、`site/src/data/specs.ts`、`site/src/i18n/en.ts`・`ja.ts`、必要なら `site/src/i18n/doc-headings.ts`
- 内容: §5.5。F-9
- 完了条件: §5.5 の更新がされ、準拠表のテスト名が実在する。
- 検証: `python3 -I scripts/check_md_links.py docs/security/*.md README.md CHANGELOG.md`、`cd site && npm ci && npm run build && npm run check:links`

## 7. 未決事項

なし。
