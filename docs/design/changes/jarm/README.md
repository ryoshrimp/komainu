# JWT Secured Authorization Response Mode（JARM）設計書

- 状態: レビュー済み
- 最終更新: 2026-12-11
- 関連: [#41](https://github.com/ryoshrimp/komainu/issues/41)（FAPI 2.0 Message Signing）、[JARM（Final）](https://openid.net/specs/oauth-v2-jarm-final.html)、[FAPI 2.0 Message Signing §5.4](https://openid.net/specs/fapi-message-signing-2_0-final.html)、[JAR の設計書](../jar/README.md)、[Introspection の署名アルゴリズムの設計書](../introspection-signing-alg/README.md)、[core の認可応答の `iss`](../../core/README.md#認可応答の-iss)、[RFC 9207 の準拠表](../../../security/rfc9207.md)

## 1. 概要

`/authorize` の認可応答（コードの応答とエラーの応答）を、`response_mode=jwt`（`response_type=code` では `query.jwt` と同じ）のとき、AS の署名鍵で署名した JWT にして `response` パラメータ 1 つで返す（JARM §2.1、§2.3.1、§2.3.4）。JWT は `iss`・`aud`（client_id）・`exp` と、`code`・`state` またはエラーの `error`・`error_description`・`state` を持つ。クライアントには署名アルゴリズム `authorization_signed_response_alg`（CLI の既定は ES256、DCR・CIMD で省けば JARM どおり RS256。FAPI クライアントは ES256 だけ）と、使える response mode の一覧 `response_modes`（FAPI 2.0 Message Signing §5.3.3。`query` を含まない一覧で JARM を必須にする）を足す。AS メタデータに `response_modes_supported` の JWT の値と `authorization_signing_alg_values_supported` を出す。暗号化した応答は扱わない。準拠表 `docs/security/jarm.md` を作り、あわせて `docs/security/rfc9700.md` のリンク切れを直す。

## 2. 要件

### 2.1 利用者と目的

- FAPI 2.0 Message Signing の認可応答の署名（否認防止 NR3、§5.4.1「署名した認可応答を提供し、その使用を求める」）を使うクライアントと、それを受ける AS の運用者。
- 認可応答の改ざん検知と送り手・宛先の確認（JARM §1、§5.3 の mix-up 対策）を、FAPI でないクライアントでも使いたい運用者。

### 2.2 スコープ

- やること
  - `response_mode` パラメータの読み取り（`/authorize` のクエリ、`/par` の本文、リクエストオブジェクトのクレーム）と検証（§5.2）。
  - 署名した認可応答（コードの応答、`/authorize` が返すすべてのリダイレクトのエラー、同意の拒否、ログイン後に返す保留エラー）（§5.3）。
  - クライアント属性 `response_modes` と `authorization_signed_response_alg`（ドメイン、保存、管理 CLI、DCR、CIMD）と、署名できない設定の登録・更新の拒否、起動時の警告（§5.1）。
  - 保留中の認可要求と保留エラーに、署名して返すかを保存すること（§5.3）。
  - AS メタデータの `response_modes_supported`（`query.jwt`、`jwt`）と `authorization_signing_alg_values_supported`（§5.4）。
  - 準拠表 `docs/security/jarm.md` の新設、関係する文書・サイトの更新、`docs/security/rfc9700.md` のリンク修正（§5.5）。
- やらないこと
  - 暗号化した応答（JARM §2.2 の Nested JWT）、`authorization_encrypted_response_*` のクライアントメタデータと `authorization_encryption_*_values_supported`。
  - `fragment`、`form_post`、`fragment.jwt`、`form_post.jwt`。`response_type` は `code` だけなので要らない。
  - サーバー全体で JARM を必須にする設定。クライアントの `response_modes` だけで決める。
  - `security_profile = "fapi2"` と `response_modes` の連動。fapi2 は Security Profile で、Message Signing は別のプロファイルである（JAR と同じ方針）。fapi2 は `authorization_signed_response_alg` を ES256 に固定するだけ。
  - `/authorize` が画面で示すエラー（`client_id` や `redirect_uri` が信用できないもの）。今までどおりリダイレクトしない。
  - FAPI 2.0 Message Signing の適合テスト（Message Signing のプラン）。#41 の別の項目とする。
  - 領域の設計書（`docs/design/core/`、`docs/design/clients/`、`docs/design/metadata/`）への転記。マイルストーンの区切りで行う。
  - #41 のチェックボックスの更新と Issue のクローズ。

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | コードの応答を署名する | 署名が有効（ES256）な AS で、`response_mode=jwt` と `state=xyz` を付けた認可要求に同意すると、`303` の `Location` で komainu が付けるクエリのパラメータが `response` だけになる（登録したリダイレクト URI がもともと持つクエリは残る）。その値は AS の JWKS の鍵で検証できる ES256 の JWT で、`iss` が issuer、`aud` が client_id、`exp` が応答の時刻 + 300 秒、`code` と `state=xyz` を持ち、`code` で `/token` からトークンが取れる |
| F-2 | エラーの応答を署名する | `response_mode=jwt` の要求で `scope` が許されないと、`response` の JWT に `error=invalid_scope`、`error_description`、`state` が入る。同意の拒否は `error=access_denied`。ログインを待った保留エラーも、ログイン後に JWT で返る |
| F-3 | `query.jwt` も同じ | `response_mode=query.jwt` は `jwt` と同じ応答になる |
| F-4 | 使えない `response_mode` を拒む | `fragment`、`form_post`、`fragment.jwt`、`form_post.jwt`、未知の値は `invalid_request`（`response_mode is not supported`）。署名が無効な AS か、クライアントのアルゴリズムが有効でない AS での `jwt` は `invalid_request`（`response_mode jwt is not available`）で、署名せずに返す |
| F-5 | クライアントが JARM を必須にできる | `response_modes = ["jwt"]` のクライアントが `response_mode` なし（`query`）で要求すると `invalid_request`（`response_mode is not allowed for this client`）になり、そのエラーは JWT で返る |
| F-6 | 属性を付け外しできる | CLI の `client create --response-mode jwt --authorization-signed-response-alg ES256`、`client update --response-mode ... / --clear-response-modes / --authorization-signed-response-alg`、DCR と CIMD の `response_modes`・`authorization_signed_response_alg` で付き、`client show` と DCR の応答に出る。省いたときの `authorization_signed_response_alg` は CLI で `ES256`、DCR・CIMD で `RS256`（fapi2 なら `ES256`） |
| F-7 | 署名できない設定の登録を拒む | `response_modes` に `jwt` か `query.jwt` があり、署名が無効か `authorization_signed_response_alg` が `[signing].algorithms` にないクライアントの登録・更新は失敗する（CLI は終了コード 2、DCR は `400 invalid_client_metadata`、CIMD は取り込みの失敗） |
| F-8 | FAPI クライアントは ES256 だけ | `security_profile = "fapi2"` で `authorization_signed_response_alg = RS256` のクライアントは登録・更新できない。fapi2 を付ける更新は、アルゴリズムを省けば ES256 にする |
| F-9 | メタデータに出す | 署名が有効なら `response_modes_supported` が `["query","query.jwt","jwt"]`、`authorization_signing_alg_values_supported` が `[signing].algorithms`。無効なら `["query"]` で、後者は出さない |
| F-10 | 起動時に警告する | 保存済みのクライアントのうち、F-7 の条件に当てはまるものごとに `komainu serve` が警告を出す |
| F-11 | 文書が実装に合う | §5.5 の更新がされ、リンクチェックとサイトのビルドが通る |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 互換性 | `response_mode` を送らず、`response_modes` を設定していないクライアントの応答は変わらない（`code`・`state`・`iss` のクエリ）。既存のクライアントの行は `response_modes` が NULL（どれでも使える）、`authorization_signed_response_alg` は管理者が登録した行と fapi2 の行が `ES256`、それ以外の DCR・CIMD の行が `RS256` になる | 既存のテストがそのまま通る |
| N-2 | 書き込みの原子性 | 署名に失敗したら、コード、同意、要求の状態の変更、保留エラーの削除をコミットしない | §5.3 の手順のとおり、署名をコミットの前に行うことをテストとレビューで確かめる |
| N-3 | 検査 | CLAUDE.md の確認がすべて通る | `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run --workspace --features pg-tests`、`cargo test --doc --workspace --features pg-tests` |
| N-4 | 文書 | リンクとサイト | `python3 -I scripts/check_md_links.py docs/security/*.md README.md CHANGELOG.md`、`cd site && npm ci && npm run build && npm run check:links` |

### 2.5 前提と制約

- 規約は CLAUDE.md と `docs/security/README.md` に従う。準拠表、README、CHANGELOG は英語。
- AS の署名は `Dependencies::signing_keys`（`SigningKeyService`）の鍵で行う。`SigningKeyService::signer` はキャッシュが古いとストアの接続を開くので、既存の `AccessTokenSigners`（`token/access_jwt.rs`）と同じく、作業単位を開く前に鍵を取り出しておき、作業単位の中ではストアに触れない `SigningKeyService::encode_jwt` で署名する（§5.3）。`[signing]` が無効なら `None`。アルゴリズムは `ES256` と `RS256` だけ（`komainu_domain::SigningAlgorithm`）。ライブラリの `KomainuBuilder` とサーバーの `wiring.rs` は、`ApplicationConfig::signing` と `Dependencies::signing_keys` と `AppState::with_signing_keys` を同じ設定から作る。登録時の検査（§5.1）は `ApplicationConfig::signing` を、要求時の判定（§5.2）と起動時の警告は `Dependencies::signing_keys` を見る。
- JARM §3 の `authorization_signed_response_alg` の既定は `RS256` で、メタデータを省いたときの規定である。DCR と CIMD（クライアントがメタデータを書く経路）は省けば `RS256`（fapi2 なら `ES256`）にする。管理 CLI の `client create` は komainu 独自の入口なので、`[signing].algorithms` の既定 `["ES256"]` に合わせて既定を `ES256` にする（`--introspection-signed-response-alg` と同じ）。komainu は値を常に保存する。既定の `[signing]` のまま DCR で `response_modes` に `jwt` を書き `authorization_signed_response_alg` を省いた登録は、`RS256` が有効でないので §5.1 の検査で拒まれる（受け入れる。`ES256` を明示すればよい）。
- FAPI 2.0 Message Signing §5.4.1 の NOTE に従い、署名した応答では RFC 9207 の `iss` を JWT の中だけに入れ、クエリには `response` だけを置く。
- `response_type` は `code` だけなので、`jwt` は常に `query.jwt` を意味する（JARM §2.3.4）。

## 3. 全体構成

| コンポーネント | 責務 | 配置 | 詳細 |
|---|---|---|---|
| ドメインと保存（クライアント） | `ResponseMode`、属性 `response_modes`・`authorization_signed_response_alg`、不変条件、列 | `crates/domain/src/client/`、`crates/adapter-postgres/`、`crates/testkit/src/store.rs` | §5.1 |
| 管理・DCR・CIMD・CLI・起動 | 属性の入口と出口、署名できない設定の拒否、起動時の警告 | `crates/application/src/admin/`、`registration/`、`client_metadata/`、`crates/server/src/cli/`、`crates/server/src/serve.rs` | §5.1 |
| 要求の検証 | `response_mode` の読み取り、検証、届け方の決定 | `crates/application/src/authorization/params.rs`、`validate.rs`、`request_object.rs` | §5.2 |
| 応答の組み立て | 署名した応答と署名しない応答の `Location`、保存 | `crates/application/src/authorization/response.rs`（新規）、`authorization/mod.rs`、`crates/domain/src/authorization/`、`crates/adapter-postgres/` | §5.3 |
| HTTP | 署名の失敗をエラー画面にする | `crates/http/src/authorize.rs` | §5.3 |
| メタデータ | 2 つのメンバー | `crates/application/src/capabilities.rs`、`crates/http/src/metadata.rs`、`crates/http/src/state.rs` | §5.4 |
| 文書 | 準拠表など | `docs/`、`README.md`、`CHANGELOG.md`、`site/` | §5.5 |

### 3.1 技術選定

該当なし（`SigningKeyService::signer`・`encode_jwt` と `komainu_jose::jwt::Claims` を使う）。

### 3.2 主要な流れ

```mermaid
sequenceDiagram
  participant U as ブラウザ
  participant A as AuthorizationService
  participant V as validate_request
  participant R as response::location
  participant S as SigningKeyService
  U->>A: GET /authorize（response_mode=jwt）
  A->>V: パラメータ、クライアント
  V->>V: redirect_uri、届け方（signed）、state、response_mode の検証
  V-->>A: ValidatedRequest { signed_response: true, ... }
  A->>A: 保留中の要求を保存（signed_response を含む）
  U->>A: 同意（decide）
  A->>S: ResponseSigners::prepare（作業単位を開く前に鍵を取り出す）
  S-->>A: 有効なアルゴリズムの鍵
  A->>R: 鍵、クライアント、redirect_uri、signed、[(code), (state)]
  R->>R: encode_jwt({iss, aud, exp, code, state})
  R-->>A: redirect_uri?response=JWT
  A->>A: コード・同意などを保存してコミット
  A-->>U: 303 Location
```

## 4. コンポーネント間の契約

### 4.1 ドメイン（`komainu_domain`）

```rust
// client/client.rs（再輸出: komainu_domain::ResponseMode）
/// A `response_mode` value komainu supports (JARM §2.3; `response_type` is always `code`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ResponseMode {
    /// `query` (RFC 6749 §4.1.2).
    Query,
    /// `query.jwt` (JARM §2.3.1).
    QueryJwt,
    /// `jwt` (JARM §2.3.4): `query.jwt` for `response_type=code`.
    Jwt,
}
impl ResponseMode {
    /// "query" | "query.jwt" | "jwt".
    pub fn as_str(&self) -> &'static str;
    /// True for `QueryJwt` and `Jwt`.
    pub fn is_jwt(&self) -> bool;
}
impl FromStr for ResponseMode {
    type Err = DomainError; // DomainError::invalid("response_mode", "unknown value")
}
// doc コメントに「Not the same type as `komainu_application::ResponseMode`, which lists what the
// server advertises.」と書く。

impl SecurityProfile {
    // FAPI2_SIGNING_ALG の doc コメントに「authorization responses」を足す（値は変えない）。
}
```

- `NewClient`、`ClientRecord` に次を足す（`require_signed_request_object` の後ろ）。

  ```rust
  /// FAPI 2.0 Message Signing §5.3.3 `response_modes`. `None`: any mode the server supports.
  /// `Some` is non-empty and has no duplicates.
  pub response_modes: Option<Vec<ResponseMode>>,
  /// JARM §3 `authorization_signed_response_alg`.
  pub authorization_signed_response_alg: SigningAlgorithm,
  ```

- `ClientUpdate` に次を足す。`Default` では両方 `None`。

  ```rust
  /// `Some(Some(..))` replaces the response modes, `Some(None)` removes the list (any mode).
  pub response_modes: Option<Option<Vec<ResponseMode>>>,
  /// `Some` replaces the authorization response signing algorithm.
  pub authorization_signed_response_alg: Option<SigningAlgorithm>,
  ```

- `Client` に非公開フィールドと次を足す。

  ```rust
  pub fn response_modes(&self) -> Option<&[ResponseMode]>;
  pub fn authorization_signed_response_alg(&self) -> SigningAlgorithm;
  /// True when `response_modes` is `None`, or has a mode with the same `is_jwt()` as `mode`
  /// (`jwt` and `query.jwt` are interchangeable).
  pub fn allows_response_mode(&self, mode: ResponseMode) -> bool;
  /// True when `response_modes` is `Some` and has no `Query`: every response is signed.
  pub fn requires_signed_response(&self) -> bool;
  /// True when `response_modes` is `Some` and has `QueryJwt` or `Jwt`.
  pub fn declares_signed_response(&self) -> bool;
  ```

- `Client::update`: `response_modes` は `update.response_modes.unwrap_or_else(|| self.response_modes.clone())`。`authorization_signed_response_alg` は `introspection_signed_response_alg` と同じく `update.authorization_signed_response_alg.unwrap_or(if fapi2 { SecurityProfile::FAPI2_SIGNING_ALG } else { self.authorization_signed_response_alg })`。
- 不変条件（`check_invariants`）。置く場所は `require_signed_request_object requires keys` の直後と、fapi2 の検査の最後。
  - `response_modes` が `Some` で空なら `violation("response_modes must not be empty")`。
  - `response_modes` に重複があれば `violation("response_modes must not contain duplicates")`。
  - fapi2 で `authorization_signed_response_alg != FAPI2_SIGNING_ALG` なら `violation("fapi2 client must use ES256 for authorization_signed_response_alg")`。
- 認可要求と保留エラー（`authorization/request.rs`、`authorization/deferred_error.rs`）:
  - `NewAuthorizationRequest`、`AuthorizationRequestRecord`、`NewDeferredAuthorizationError`、`DeferredAuthorizationErrorRecord` に `pub signed_response: bool` を足す（doc: `/// The response goes back as a signed JWT (JARM).`）。
  - `AuthorizationRequest::signed_response(&self) -> bool`、`DeferredAuthorizationError::signed_response(&self) -> bool` を足す。

### 4.2 アプリケーション（`komainu_application`）

```rust
// authorization/error.rs
pub enum AuthorizeError {
    // 既存の値に加えて（Store の前）:
    /// The signed authorization response (JARM) could not be produced: signing is off, the
    /// client's algorithm is not enabled, there is no active key, or signing failed. Show an
    /// error page (500); never redirected. Holds the cause for the log.
    #[error("authorization response could not be signed: {0}")]
    ResponseSigning(String),
}

// authorization/params.rs
pub struct AuthorizeParams {
    // `request` の後ろに:
    /// `response_mode` (OAuth 2.0 Multiple Response Types §2.1, JARM §2.3).
    pub response_mode: Option<String>,
}

// admin/error.rs（IntrospectionAlgorithmNotEnabled の直後）
pub enum AdminError {
    /// A client whose `response_modes` names `jwt` or `query.jwt` has an
    /// `authorization_signed_response_alg` that `ApplicationConfig::signing` does not enable
    /// (or signing is not configured).
    #[error("authorization response signing algorithm is not enabled: {}", .0.as_str())]
    AuthorizationResponseAlgorithmNotEnabled(SigningAlgorithm),
}

// admin/mod.rs
// 型は komainu_domain::ResponseMode（application の中ではフルパスで書き、capabilities の
// ResponseMode と衝突させない）。
pub struct RegisterClient {
    /* ... */
    pub response_modes: Option<Vec<komainu_domain::ResponseMode>>,
    pub authorization_signed_response_alg: SigningAlgorithm,
}
pub struct ClientView {
    /* ... */
    pub response_modes: Option<Vec<komainu_domain::ResponseMode>>,
    pub authorization_signed_response_alg: SigningAlgorithm,
}
impl AdminService {
    /// Clients that declare a signed response (`Client::declares_signed_response`) whose
    /// `authorization_signed_response_alg` is not enabled by `Dependencies::signing_keys`
    /// (all such clients when it is `None`). Pages through `clients().list` 1000 at a time,
    /// in client id order.
    pub async fn clients_with_disabled_authorization_response_alg(
        &self,
        ctx: &RequestContext,
    ) -> Result<Vec<(ClientId, SigningAlgorithm)>, AdminError>;
}

// capabilities.rs
/// (doc に「A client's own list uses `komainu_domain::ResponseMode`.」を足す)
pub enum ResponseMode {
    Query,
    /// `"query.jwt"` (JARM). Advertised when signing keys are enabled.
    QueryJwt,
    /// `"jwt"` (JARM). Advertised when signing keys are enabled.
    Jwt,
}
```

- `AuthorizeError::ResponseSigning` は `SigningKeyError` を持たない（`Clone` でなく、作業単位の前に取り出した鍵の失敗を後で返すため）。中身は §5.3 の `ResponseSigners::get` の文言か `encode_jwt` の失敗の `Display`。
- `AuthorizeError` と `AdminError` は `#[non_exhaustive]` でないので、値を足すのは破壊的変更である（CHANGELOG に書く）。`AdminError` を網羅的に `match` している `crates/server/src/cli/mod.rs` の `admin_exit` は、新しい値を `IntrospectionAlgorithmNotEnabled` と同じ腕（終了コード 2）に入れる。`AuthorizeError` を `match` している `crates/http/src/authorize.rs` の `authorize_failure` は §5.3 のとおりにする。
- `capabilities::ResponseMode` は `#[non_exhaustive]` なので、値の追加は破壊的変更ではない。`ServerCapabilities::new` の `response_modes` は `[Query]` のまま（JWT の値は HTTP の層が署名鍵とともに足す。§5.4）。
- `RESERVED_METADATA_MEMBERS` に `"authorization_signing_alg_values_supported"` を足す（`introspection_signing_alg_values_supported` の直後）。

### 4.3 HTTP（`komainu_http`）

```rust
pub struct AuthorizationServerMetadata {
    // `introspection_encryption_enc_values_supported` の直後に:
    /// JARM §4. The `[signing]` algorithms; empty (and omitted) when signing is off.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub authorization_signing_alg_values_supported: Vec<&'static str>,
}
```

### 4.4 エラーと応答の一覧

「届け方」は §5.2 で決める `signed`（真なら `response` の JWT、偽なら今までのクエリ）。

| 場面 | 違反 | 応答 |
|---|---|---|
| `/authorize`・`/par` | `response_mode` が 2 個以上 | `invalid_request`、`a parameter appears more than once`（既存の重複の検査） |
| 同上 | `response_mode` が `query`・`query.jwt`・`jwt` 以外 | `invalid_request`、`response_mode is not supported` |
| 同上 | `jwt`・`query.jwt` で、署名できない | `invalid_request`、`response_mode jwt is not available`（`signed` は必ず偽） |
| 同上 | クライアントの `response_modes` が求めたモードを許さない | `invalid_request`、`response_mode is not allowed for this client` |
| `/authorize`（すべてのリダイレクト） | 署名に失敗（署名が無効、アルゴリズムが有効でない、有効な鍵がない、鍵の取り出しでのストアの失敗、署名の失敗） | `AuthorizeError::ResponseSigning`、500 のエラー画面。何もコミットしない（即リダイレクトのエラーの監査イベントだけは残す。§5.3） |
| CLI の `create`・`update` | 不変条件の違反、署名できない設定 | 終了コード 2、`invalid input: client invariant violated: ...` か `authorization response signing algorithm is not enabled: ES256` |
| CLI | `--response-mode` の値が不正 | 終了コード 2（clap の値の検査） |
| DCR の登録・更新 | 型の誤り、未知の値、不変条件の違反、署名できない設定 | `400 invalid_client_metadata` |
| CIMD の取り込み・更新 | 同上 | `TerminalReason::InvalidDocument` |

`/par` では、上の 4 行の検証の失敗は今の `/par` の検証エラーと同じく `400` の JSON（`invalid_request`）になり、届け方は関係しない。

## 5. コンポーネント詳細

### 5.1 属性（ドメイン、保存、管理、DCR、CIMD、CLI、起動）

#### ドメインと保存

- §4.1 のとおり。
- マイグレーション `crates/adapter-postgres/migrations/0031_client_authorization_response.sql`（`lib.rs` の一覧に `client_authorization_response` として足す）:

  ```sql
  -- #41: JARM §3 and FAPI 2.0 Message Signing §5.3.3. NULL response_modes: any mode.
  ALTER TABLE clients
      ADD COLUMN response_modes text[]
          CHECK (response_modes IS NULL OR response_modes <@ ARRAY['query', 'query.jwt', 'jwt']),
      ADD COLUMN authorization_signed_response_alg text NOT NULL DEFAULT 'ES256'
          CHECK (authorization_signed_response_alg IN ('RS256', 'ES256'));
  -- A client that wrote its own metadata gets the JARM default (RS256) unless it is fapi2.
  UPDATE clients SET authorization_signed_response_alg = 'RS256'
      WHERE origin IN ('dynamic', 'metadata_document') AND security_profile IS NULL;
  ```

  `origin` の値は既存のマイグレーション（0012 と CIMD のもの）の CHECK に合わせる。こうすると、既存の DCR・CIMD のクライアントは、メタデータを省いて登録し直したとき（RFC 7592 の PUT、CIMD の再取得）と同じ値になり、再取得で内容が変わったと見なされない。

- `crates/adapter-postgres/src/client.rs` の列の一覧、読み取り、`INSERT`、`UPDATE` に足す（`require_signed_request_object` の後ろ）。`response_modes` は `Option<Vec<String>>` で読み書きし、読み取りで `ResponseMode::from_str` に失敗したら既存の不正な行と同じ扱い（`StoreError::Other`）にする。
- `crates/testkit/src/store.rs` と、`ClientRecord`・`NewClient`・`RegisterClient` を作っているすべての箇所（テスト、examples、testkit の conformance）に `response_modes: None`、`authorization_signed_response_alg: SigningAlgorithm::Es256` を足す。

#### 登録時の検査（`admin/checks.rs`）

```rust
/// A client that declares a signed response (`response_modes` names `jwt` or `query.jwt`)
/// needs `alg` enabled by `config.signing`. Others are not checked.
pub(crate) fn check_authorization_response_signing(
    config: &ApplicationConfig,
    response_modes: Option<&[ResponseMode]>,
    alg: SigningAlgorithm,
) -> Result<(), AdminError>;
```

- `response_modes` に `is_jwt()` の値がなければ `Ok`。あれば `config.signing` が `Some` で `algorithms()` に `alg` を含むときだけ `Ok`、ほかは `AuthorizationResponseAlgorithmNotEnabled(alg)`。
- 呼ぶ場所: `AdminService::register_client`（`check_introspection_alg` の直後）、`update_client`（同）、`RegistrationService` の登録と更新（`check_profile_signing` の直後）、CIMD の `document::interpret`（2 つの属性を読んだ後、`NewClient` を組み立てる前。`map_err(invalid)` で `TerminalReason::InvalidDocument`）。`register_client`・`update_client` は更新後の `Client` の値（`response_modes()`、`authorization_signed_response_alg()`）を渡す。

#### 管理と CLI

- `RegisterClient`・`ClientView` は §4.2 のとおり。`AdminService::register_client` は `NewClient` にそのまま渡す。
- `client create`:
  - `--response-mode <query|query.jwt|jwt>`（繰り返し可。`value_parser` で 3 値に限る。help: `Response modes the client may use (FAPI 2.0 Message Signing). Repeat it. Omit it to allow every mode; give only jwt to require signed responses (JARM).`）。与えなければ `None`、与えれば与えた順の `Some(vec)`。
  - `--authorization-signed-response-alg <ES256|RS256>`（`--introspection-signed-response-alg` と同じく `Option<String>` で受け、省けば fapi2 でもそうでなくても `ES256` をコードで入れる。`ACCESS_TOKEN_ALGS` と同じ値の検査。help: `Algorithm for signing authorization responses (JARM). Must be in [signing].algorithms when the client uses jwt.`）。
- `client update`:
  - `--response-mode`（繰り返し可。与えれば `Some(Some(vec))`）と `--clear-response-modes`（`Some(None)`。`--response-mode` と同時は clap の `conflicts_with` で拒む）。
  - `--authorization-signed-response-alg <ES256|RS256>`（`Option`）。
- `client show` のテキストに `response_modes: <空白区切り。None は空>` と `authorization_signed_response_alg: <alg>`（`require_signed_request_object` の行の直後）。`--output json` と `client list --output json` に `"response_modes": [..] | null` と `"authorization_signed_response_alg": "ES256"`。
- `--security-profile fapi2` は `response_modes` を変えない。`authorization_signed_response_alg` は、既定が ES256 なので変わらない（`RS256` を明示すれば不変条件で終了コード 2）。

#### DCR

- `validate::validate` で次を読み、`NewClient` に入れる。
  - `response_modes`: `string_array(members, "response_modes", RegistrationError::metadata)?` を `ResponseMode::from_str` で写す。未知の値は `domain_error`（`400 invalid_client_metadata`）。省けば `None`。空の配列は不変条件で `400 invalid_client_metadata`。
  - `authorization_signed_response_alg`: `string(members, ...)?` を `SigningAlgorithm` に写す（`ES256`・`RS256` 以外は `400 invalid_client_metadata`。`none` も）。省けば、`security_profile` が `fapi2` なら `ES256`（`FAPI2_SIGNING_ALG`）、そうでなければ JARM §3 の既定 `RS256`。
- `metadata::client_information` に `"authorization_signed_response_alg"` を常に、`"response_modes"` を `Some` のときだけ出す（`require_signed_request_object` の直後）。
- RFC 7592 の更新で省けば上の既定に戻る（ほかの属性と同じ）。ソフトウェアステートメントのクレームにも書ける（既存の上書きの仕組み）。

#### CIMD

- `client_metadata/document.rs` で DCR と同じ規則（alg の省略は fapi2 なら `ES256`、ほかは `RS256`）で 2 つを読む（失敗は `TerminalReason::InvalidDocument`）。

#### 起動時の警告

- `AdminService::clients_with_disabled_authorization_response_alg`（§4.2）は、`declares_signed_response()` が真で、`signing_keys` が `None` か `config().algorithms()` に `authorization_signed_response_alg()` を含まないクライアントを返す。
- `crates/server/src/serve.rs` で `introspection_clients_with_disabled_alg` の警告の直後に置く。

  ```rust
  tracing::warn!(
      client_id = %id.as_inner(),
      alg = alg.as_str(),
      "client uses the jwt response mode with a signing algorithm that is not enabled; its jwt authorization responses will fail"
  );
  ```

  `Err` のときは `tracing::warn!(%error, "cannot check authorization response signing algorithms")` を出して起動を続ける。

#### 受け入れ条件

- ドメインの単体テスト: `ResponseMode` の `as_str`・`from_str`（未知の値は失敗）・`is_jwt`。`allows_response_mode`（`None` はすべて真、`["jwt"]` は `QueryJwt` と `Jwt` が真で `Query` が偽、`["query"]` はその逆）、`requires_signed_response`、`declares_signed_response`。空の `response_modes`・重複は不変条件の違反。fapi2 で `RS256` は違反。fapi2 を付ける更新でアルゴリズムを省くと `ES256` になる。
- `client create --response-mode jwt`（署名 `[ES256]` の設定）で作ると `client show --output json` に `"response_modes": ["jwt"]`、`"authorization_signed_response_alg": "ES256"` が出る。`update --clear-response-modes` で `null` に戻る。`update --response-mode query --response-mode jwt` で `["query","jwt"]` になる（`crates/server/tests/cli.rs`）。
- 署名なしの設定で `client create --response-mode jwt` は終了コード 2 と `authorization response signing algorithm is not enabled: ES256`。署名 `[ES256]` で `--response-mode jwt --authorization-signed-response-alg RS256` も終了コード 2（`crates/server/tests/signing.rs`）。`--response-mode` を付けなければ、署名なしでも `RS256` でも作れる。
- `AdminService` のテスト（`crates/application/tests/admin.rs`）: 上の拒否と、拒否のときクライアントが保存されないこと。既存のクライアントを `response_modes = Some(vec![Jwt])` に更新するとき、署名が無効なら拒否される。
- DCR（`crates/application/tests/registration.rs`）: `"response_modes": ["jwt"]` と `"authorization_signed_response_alg": "ES256"`（署名 `[ES256]`）の登録は成功し、応答に両方が出る。`"response_modes": []`、`["fragment"]`、`"jwt"`（配列でない）、`"authorization_signed_response_alg": "none"`、署名なしでの `["jwt"]` は `400 invalid_client_metadata`。省くと応答に `response_modes` がなく、`authorization_signed_response_alg` は `RS256`（`"security_profile": "fapi2"` なら `ES256`）。署名 `[ES256]` で `"response_modes": ["jwt"]` だけを書き alg を省いた登録は `400 invalid_client_metadata`。
- CIMD（`crates/application/tests/client_metadata.rs`）: 文書の `"response_modes": ["jwt"]` と `"authorization_signed_response_alg": "ES256"` が取り込まれる。alg を省いた文書（`response_modes` なし）は `RS256` になる。`["fragment"]` は取り込みの失敗。
- PostgreSQL（`crates/adapter-postgres/tests/postgres.rs`）: `response_modes = Some([Query, Jwt])`・`RS256` のクライアントを保存して読み直すと同じ値。`None` も往復する。マイグレーションの `UPDATE` は、既存のマイグレーションのテストの形（あれば）に合わせて確かめ、なければレビューで確かめる。
- 起動時の警告（`crates/server/tests/signing.rs`）: `with("ES256")` の設定で `--response-mode jwt` のクライアントを作り、設定を `with("RS256")` に書き換えて `serve` すると、ログに警告の文言と `client_id` と `ES256` が出る。

### 5.2 要求の検証

#### パラメータ

- `AuthorizeParams::from_pairs` で `response_mode` を読む（`collect_params` の名前に足す。重複は `duplicated` に入る）。`to_pairs` は `dpop_jkt` の後ろに `("response_mode", ...)` を出す（`/par` が保存し、`request_uri` の `/authorize` が読み直す）。`Debug` にそのまま出す。
- リクエストオブジェクト（`request_object.rs` の「クレームからパラメータへ」の表）: `response_mode` を「文字列」の行に足す（空文字列は `None`、型が違えば `ClaimType`）。

#### `validate_request` の変更

`redirect_uri` を解決し、private-use スキームの検査を通った後（手順 4 の `state` の検査の前）に、エラーの届け方 `signed` を決める。

```rust
/// Whether `client` can get a signed response now: `Dependencies::signing_keys` is set and
/// its algorithms include `client.authorization_signed_response_alg()`.
fn can_sign(deps: &Dependencies, client: &Client) -> bool;
```

1. `requested`: `has("response_mode")` なら「不明」。`params.response_mode` がなければ `Query`、`ResponseMode::from_str` に成功すればその値、失敗すれば「不明」。
2. `signed` = `can_sign(deps, client) && ((requested が既知で is_jwt() && client.allows_response_mode(requested)) || ((requested が不明か Query) && client.requires_signed_response()))`。

   - `jwt` を求め、クライアントの `response_modes` がそれを許すなら署名する。`response_modes` が JWT を許さないクライアント（例: `["query"]`）には、`jwt` を求めても署名しない（受け付けると宣言していない形で返さない）。
   - `query` を求めても（不明な値や重複でも）、JARM を必須にしたクライアントには署名して返す（エラーもクライアントが検証できる形にする）。

`RequestInvalid::Rejected` に `signed_response: bool` を足し、以降のすべての `rejected(..)`（`state is malformed` を含む）にこの `signed` を入れる。

手順 5〜9 の中、`signed request object is required` の検査の直後、`response_type` の検査の前に次を足す。

1. `params.response_mode` があり `ResponseMode::from_str` に失敗したら `fail(InvalidRequest, "response_mode is not supported")`。
2. `mode`（省略は `Query`）が `is_jwt()` で `!can_sign(deps, client)` なら `fail(InvalidRequest, "response_mode jwt is not available")`。
3. `!client.allows_response_mode(mode)` なら `fail(InvalidRequest, "response_mode is not allowed for this client")`。

重複は 1 より前の既存の検査で `a parameter appears more than once` になる。`ValidatedRequest` に `signed_response: bool`（= `mode.is_jwt()`。ここまで来れば署名できる）を足す。

- `/par`（`RequestEntry::Pushed`）でも同じ検査が走り、失敗は今の `/par` の検証エラーと同じ JSON の `400` になる。`/par` が受けた `response_mode` は保存したパラメータに入り、`request_uri` の `/authorize` で同じ検査をもう一度通る。
- **署名の可否の変化**: 要求の受け付けから応答までに `[signing]` が変わる（再起動）と、保存した `signed_response` のとおりに署名しようとして失敗することがある。§5.3 の `ResponseSigning` の 500 になる。受け入れる（設定の変更は再起動を伴い、窓は要求の寿命で閉じる）。

#### 受け入れ条件

`crates/application/tests/jarm.rs`（新規）に置く。署名の env は `crates/application/tests/common/mod.rs` に足す `pub fn signing_env(config: ApplicationConfig, algorithms: &[SigningAlgorithm]) -> TestEnv`（指定したアルゴリズムで `with_signing` し、`rotate_due` まで済ませる。`rotated_signing_env` はこれを `&[Es256, Rs256]` で呼ぶ形に直す）で作る。

- `response_mode` の各値: `query`・省略は今のクエリ、`jwt`・`query.jwt` は `response` の JWT、`fragment`・`form_post`・`fragment.jwt`・`form_post.jwt`・`abc` は `invalid_request`（`response_mode is not supported`）のリダイレクト。`response_mode` が 2 個なら `a parameter appears more than once`。
- 署名なしの env での `jwt` は `invalid_request`（`response_mode jwt is not available`）で、`Location` に `error` と `iss` があり `response` がない。`signing_env(.., &[Es256])` で `authorization_signed_response_alg = RS256` のクライアント（`response_modes` なし）の `jwt` も同じ。
- `response_modes = ["jwt"]` のクライアントの `response_mode` なしの要求は `invalid_request`（`response_mode is not allowed for this client`）で、その応答は `response` の JWT。`response_modes = ["query"]` のクライアントの `jwt` は同じエラーでクエリの応答。
- `response_mode=jwt` で `state` が不正（`State::try_new` の失敗）でも、エラーは JWT で返り、JWT に `state` がない。
- `/par` に `response_mode=jwt` を送り、その `request_uri` の `/authorize` が JWT の応答になる。`/par` に `response_mode=fragment` を送ると `400 invalid_request`。リクエストオブジェクトの `response_mode` クレームも同じに使われ（`crates/application/tests/pushed_authorization.rs`）、`"response_mode": 1` は `400 invalid_request_object`（`request object claim has the wrong type`）。
- `params.rs` の単体テスト: `to_pairs` の往復に `response_mode` が入る。

### 5.3 応答の組み立てと保存

#### 公開しない関数（`authorization/response.rs`、新規）

```rust
/// The lifetime of a signed authorization response (JARM §2.1 recommends at most 10 minutes).
pub(crate) const AUTHORIZATION_RESPONSE_TTL: time::Duration = time::Duration::minutes(5);

/// Signing keys taken out before the unit of work opens, one entry per algorithm of
/// `SigningConfig::algorithms()` (same shape as `AccessTokenSigners`).
pub(crate) struct ResponseSigners { /* None when `Dependencies::signing_keys` is None */ }

impl ResponseSigners {
    /// Calls `SigningKeyService::signer` for each enabled algorithm. A failure is kept as its
    /// `Display` and only reported when that algorithm is used.
    pub(crate) async fn prepare(signing_keys: Option<&SigningKeyService>) -> ResponseSigners;
    /// The key of `alg`. `Err` holds the message of `AuthorizeError::ResponseSigning`:
    /// "authorization response signing is not configured" (no signing keys),
    /// "signing algorithm is not enabled: RS256" (not in the configuration), or the kept
    /// message of `signer` (for example "no active signing key for ES256").
    pub(crate) fn get(&self, alg: SigningAlgorithm) -> Result<&SigningKey, String>;
}

/// Where and how an authorization response goes.
pub(crate) struct ResponseTarget<'a> {
    pub issuer: &'a str,
    pub client_id: &'a ClientId,
    /// The client's `authorization_signed_response_alg`.
    pub alg: SigningAlgorithm,
    pub redirect_uri: &'a RedirectUri,
    pub signed: bool,
}

/// The `Location` of an authorization response. No store access.
///
/// `params` are the response parameters in order (`code`, `state` or `error`,
/// `error_description`, `state`), without `iss`.
/// - `signed == false`: `params` followed by `("iss", issuer)` in the query (as today).
///   `signers` and `alg` are not used.
/// - `signed == true`: a JWT signed with `signers.get(alg)` by `SigningKeyService::encode_jwt`
///   (no `typ` header) whose claims are `iss` (issuer), `aud` (`client_id`, a single string),
///   `exp` (`now` + `AUTHORIZATION_RESPONSE_TTL`) and `params` as string members; the query
///   carries only `("response", jwt)`.
///
/// # Errors
/// `AuthorizeError::ResponseSigning` when `signed` and `signers.get(alg)` or `encode_jwt` fails.
pub(crate) fn location(
    signers: &ResponseSigners,
    target: &ResponseTarget<'_>,
    params: &[(&str, &str)],
    now: OffsetDateTime,
) -> Result<String, AuthorizeError>;
```

- JWT のクレームは `jwt::Claims { registered: RegisteredClaims { iss, aud, exp, ..Default }, custom: serde_json::Map }` で作る。
- 既存のクエリの応答（`error_location`、`issue_code` の中の組み立て）はこの関数の `signed == false` に置き換える。結果の文字列は今と同じにする（`iss` が最後）。

#### `AuthorizationService` の変更

`start`、`resume`、`confirm_error_redirect`、`decide` は、最初の `store.begin()` の前に `ResponseSigners::prepare(deps.signing_keys.as_deref())` を呼び、`proceed`・`reject`・`issue_code` には `&ResponseSigners` を渡す（`signing_keys` が `None` なら何もしない。鍵はふつうキャッシュから取れる）。`location` はすべて、ストアへの書き込みをコミットする前に呼ぶ。失敗したら `?` で返し、作業単位はコミットせずに捨てる。ただし `reject` の即リダイレクトだけは、作業単位に呼び出し側の監査イベント（`authorization.pkce_challenge_reused` など）しかないので、`location` が失敗してもコミットしてから `ResponseSigning` を返す（監査を失わない）。

| 場所 | 今 | 変更 |
|---|---|---|
| `start` → `reject`（ログイン済みで即リダイレクト） | `redirect_error` | `rejection` と `signed_response` から `location` を作り、`uow.commit()` の前に呼ぶ。`AuthorizeError::Redirect { location, error }` は今のまま |
| `reject`（保留） | `DeferredAuthorizationError::create` | `NewDeferredAuthorizationError::signed_response` に `signed_response` を入れる |
| `start` → 新しい要求 | `AuthorizationRequest::create` | `NewAuthorizationRequest::signed_response` に `ValidatedRequest::signed_response` を入れる |
| `issue_code`（`proceed`、`decide` の同意） | 同期関数 | 同期のまま `signers` を引数に足し、`location(signers, &ResponseTarget { alg: client.authorization_signed_response_alg(), signed: request.signed_response(), .. }, &[("code", ..), ("state", ..)], now)` |
| `decide` の拒否 | `error_location` | `location(signers, &ResponseTarget { signed: request.signed_response(), .. }, &[("error","access_denied"), ("error_description", ..), ("state", ..)], now)` |
| `resume` の保留エラー、`confirm_error_redirect` | `error_location` | `location(signers, &ResponseTarget { signed: deferred.signed_response(), .. }, ..)`。アルゴリズムは `load_deferred` が返すクライアントのもの。`delete` と `commit` の前に呼ぶ |

- `redirect_error`・`error_location` は `location` を使う形にするか消す（`signed == false` の呼び出しが残るなら残してよい）。
- `AuthorizeOutcome::Redirect` と `AuthorizeError::Redirect` の doc コメントに「or a single `response` JWT (JARM)」を足す。
- 監査は変えない。

#### 保存

- マイグレーション `crates/adapter-postgres/migrations/0032_signed_authorization_response.sql`（`lib.rs` の一覧に `signed_authorization_response` として足す）:

  ```sql
  -- #41: JARM. Whether the response to the client is a signed JWT.
  ALTER TABLE authorization_requests
      ADD COLUMN signed_response boolean NOT NULL DEFAULT false;
  ALTER TABLE deferred_authorization_errors
      ADD COLUMN signed_response boolean NOT NULL DEFAULT false;
  ```

- `crates/adapter-postgres/src/authorization_request.rs` と `deferred_error.rs` の列の一覧、読み取り、`INSERT` に足す（`signed_response` は作った後に変わらないので、`request_uri_hash` と同じく `UPDATE` には足さない）。testkit のストアと、2 つの `New*`・`*Record` を作っているすべての箇所（`crates/testkit/src/conformance/cases.rs` を含む）に `false` を足す。`conformance/cases.rs`（メモリと PostgreSQL の両方のストアで走る）に、`signed_response = true` の `AuthorizationRequest` と `DeferredAuthorizationError` を保存して読み直すと `true` のままであるケースを足す。

#### HTTP

- `authorize_failure`（`crates/http/src/authorize.rs`）に `AuthorizeError::ResponseSigning(error)` の腕を足す: `tracing::error!(%error, "authorization response signing failed")` を出し、`(screens.unavailable(), "error_page")`。`/authorize/decision`・`/authorize/error-redirect`・ログイン後の `resume` は `authorize_failure` を通るので、ほかは変えない。

#### 受け入れ条件

`crates/application/tests/jarm.rs` に置く。JWT は `komainu_jose::jwt::decode` と `SigningKeyService::jwks_json` の鍵で検証する。

- F-1: `skip_consent` のクライアントとログイン済みのセッションで `start` すると `Redirect` の `Location` のクエリが `response` だけで、JWT のヘッダーの `alg` が `ES256`、`kid` が JWKS にあり、クレームが `iss`・`aud`（文字列の client_id）・`exp`（= 時計 + 300）・`code`・`state` だけ。`code` で `TokenService` からトークンが取れる。クライアントが `RS256` なら `alg` が `RS256`。
- 同意を経る流れ（`decide` の承認）と拒否（`access_denied`）、即リダイレクトのエラー（`invalid_scope`）、ログインを待った保留エラー（`resume`）、未確認のクライアントの保留エラー（`confirm_error_redirect`）のそれぞれで JWT になり、エラーでは `error`・`error_description`・（あれば）`state` を持ち `code` がない。
- `state` を送らなければ JWT に `state` がない。署名した応答のクエリに `iss` がない。
- N-2: 署名のある env の `AuthorizationService` で `response_mode=jwt` の要求を `start` して同意待ちにした後、同じ `Dependencies` を複製して `signing_keys` だけを `None` にした `AuthorizationService`（ストアは同じ）で `decide` の承認を呼ぶと `Err(AuthorizeError::ResponseSigning(_))`（文言は `authorization response signing is not configured`）になり、要求は `Pending` のまま、コードと同意は保存されていない。ログインを待った保留エラーを同じ形で `resume` すると同じエラーになり、保留エラーは消えていない（もう一度 `find` できる）。
- 既存のテスト（`success_redirect_without_state_ends_with_iss` など）は変えずに通る。
- 即リダイレクトのエラーで署名に失敗しても監査イベントは保存される: `signing_env` を使わず、`TestEnv::new(config).with_signing(SigningConfig::new(vec![Es256], ..))` で署名を有効にしたまま `rotate_due` を呼ばない（鍵がない）env を作る。ログイン済みの管理者クライアントが、発行済みのコードと同じ `code_challenge` と `response_mode=jwt` で `start` すると、`can_sign` は真なので `signed` が真になり、`Err(AuthorizeError::ResponseSigning(m))`（`m` は `no active signing key for ES256`）が返り、`authorization.pkce_challenge_reused` の監査イベントが保存されている。
- 保存の往復は上の `conformance/cases.rs` のケースで確かめる（`cargo nextest run --workspace --features pg-tests` で PostgreSQL でも走る）。
- HTTP（`crates/http/tests/jarm.rs`、新規。`jwt_access_token.rs` と同じく `with_signing_keys` を付けたハーネス）: `GET /authorize?...&response_mode=jwt` からログイン・同意を経て、`303` の `Location` が `response` の JWT になる。`authorize_failure` が `ResponseSigning` を `500` のエラー画面にすることは、`authorize.rs` の単体テスト（`#[cfg(test)]`）か、`signing_keys` を `None` にした `AuthorizationService` を持つ `AppState` で同意を送るテストで確かめる。

### 5.4 メタデータ

- `AppState::with_signing_keys`（`crates/http/src/state.rs`）で、`introspection_signing_alg_values_supported` と同じく次を設定する。
  - `response_modes_supported` に `query.jwt` と `jwt` をこの順で足す（`["query","query.jwt","jwt"]`）。値は `capabilities::ResponseMode::{QueryJwt, Jwt}::as_str()` から作る。
  - `authorization_signing_alg_values_supported` を `service.config().algorithms()` の `as_str` の列にする。
- `with_signing_keys` を呼ばなければ `["query"]` のまま、`authorization_signing_alg_values_supported` は空で出ない。`signed_metadata` にも同じ値が入る（既存の仕組み）。
- doc コメント（`with_signing_keys`、`ServerCapabilities::response_modes`、`capabilities::ResponseMode`）を合わせる。

#### 受け入れ条件

- `crates/http/tests/metadata.rs`: 署名なしで `"response_modes_supported": ["query"]` で `authorization_signing_alg_values_supported` がない（既存の期待のまま）。`with_signing_keys`（`[ES256, RS256]`）で `["query","query.jwt","jwt"]` と `["ES256","RS256"]`（設定の順）。
- `crates/application/tests/capabilities.rs` の `response_modes` の期待は `[Query]` のまま。
- `ExtensionClientAuth::metadata` が `authorization_signing_alg_values_supported` を足そうとすると、既存の `RESERVED_METADATA_MEMBERS` の検査で拒まれる。
- メンバーの並び（シリアライズの順）を確かめている既存のテストは、§4.3 の位置で更新する。
- `AuthorizationServerMetadata::new` では `authorization_signing_alg_values_supported: Vec::new()` とする。`metadata.rs` の単体テスト `every_serialized_member_is_reserved` に `m.authorization_signing_alg_values_supported = vec!["x"];` を足し、予約名の入れ忘れを検出できるようにする。

### 5.5 文書

英語で書く。

- **`docs/security/jarm.md`（新規）**: `docs/security/README.md` の「How a checklist is written」に従う。見出しは `# JARM checklist`。
  - 前書き: [JWT Secured Authorization Response Mode for OAuth 2.0（Final）](https://openid.net/specs/oauth-v2-jarm-final.html) の一文の説明と、AS 側の要件を挙げること。komainu は `response_type=code` だけなので `query.jwt`（と `jwt`）だけを扱い、署名だけで暗号化しないこと。
  - `Checked on`（作業日と「against the code at the commit that adds this file」）、`Keep it current`（既存の準拠表と同じ文）、`Design notes`（`../design/changes/jarm/README.md`）、`See also`（RFC 9207、RFC 8414、RFC 9101、FAPI 2.0 Security Profile の準拠表）。
  - `Status`: `Met`、`Met when configured`、`Not implemented`、`Not applicable` のうち使うもの。
  - 表の行は少なくとも次のとおり。各行の `Notes` にテスト名を 1〜3 個。
    - §2.1: `iss`・`aud`・`exp` を常に入れる（`Met`）。`exp` の寿命 10 分以内の推奨（`Met`、5 分）。認可応答のパラメータをすべて JWT に入れる、エラーでも（`Met`）。
    - §2.2: 署名か署名と暗号化（署名だけ。暗号化は `Not implemented`）。AS がアルゴリズムを決める（クライアントの `authorization_signed_response_alg`）。
    - §2.3.1: `query.jwt` で `response` をクエリに入れる（`Met`）。§2.3.2・§2.3.3: `fragment.jwt`・`form_post.jwt`（`Not implemented`、`invalid_request`）。§2.3.4: `jwt` は `code` では `query.jwt`（`Met`）。
    - §3: `authorization_signed_response_alg`（`Met`）。省略時の既定 `RS256`（`Met`: DCR と CIMD は省けば `RS256`（fapi2 は `ES256`）。`komainu client create` の既定 `ES256` は管理者の入口の既定で、komainu は値を常に保存する。RFC 9701 の準拠表の `introspection_signed_response_alg` の行と同じ書き方。既定の `[signing]` では DCR で `ES256` を明示する必要があることも書く）。`none` を許さない（`Met`、`ES256`・`RS256` だけ）。`authorization_encrypted_response_alg`・`_enc`（`Not implemented`）。
    - §4: `authorization_signing_alg_values_supported`（`Met when configured`、署名が有効なとき）。`response_modes_supported` に JWT の値（`Met when configured`）。`authorization_encryption_*`（`Not implemented`）。
    - §2.4、§5.1〜§5.3: クライアント側の処理と検証（`Not applicable`、一行にまとめる）。
    - §5.4: 応答の暗号化（`Not implemented`。PKCE が必須なのでコードの漏洩に備えていることを書く）。
  - `## Notes` に `### FAPI 2.0 Message Signing` を置き、§5.4.1 の「署名した応答を提供し、その使用を求め、発行する」を、`response_modes = ["jwt"]` のクライアント（`Met when configured`）で満たすこと、§5.4.1 の NOTE（`iss` は JWT の中だけ）に従うこと、§5.3.3 の `response_modes` を受けること、FAPI クライアントは ES256 だけであること、FAPI 2.0 Message Signing の準拠表と適合テストはまだないことを書く。`### Where komainu is stricter` に、`response_modes` を許さないモードを拒むこと、署名できない設定の登録を拒むことを書く。
- **`docs/security/README.md`**: 表に `| JWT Secured Authorization Response Mode (JARM) | [jarm.md](jarm.md) | Authorization server | — |` を FAPI 2.0 Security Profile の行の前に足す。
- **`docs/security/rfc8414.md`**: `response_modes_supported` の行の Notes を「`["query"]`, plus `query.jwt` and `jwt` when signing is on ([JARM checklist](jarm.md))」に直し、`authorization_signing_alg_values_supported`（JARM §4、`Met when configured`）の行を足す。`Checked on` の文末に追加した日を書く。
- **`docs/security/rfc9207.md`**: §2 の 2 行（成功とエラーの `iss`）の Notes に「With JARM (`response_mode=jwt`) `iss` is a claim of the `response` JWT instead of a query parameter (FAPI 2.0 Message Signing §5.4.1); see the [JARM checklist](jarm.md).」を足す。`Checked on` の文末に追加した日を書く。
- **`docs/security/rfc9701.md`**: FAPI 2.0 Message Signing の節の前置きの「signed authorization requests (JAR, §5.3) and signed authorization responses (JARM, §5.4), tracked in #41」を、JAR は [RFC 9101 checklist](rfc9101.md)、JARM は [JARM checklist](jarm.md) にある、と直す。
- **`docs/security/rfc9700.md`**: 148 行目の `[Operations notes](getting-started.md#operations-notes)` を `../getting-started.md#operations-notes` に直す。
- **`docs/conformance/fapi2.md`**: 「komainu does not support mutual TLS, OpenID Connect, JAR or JARM, so the other variants ... are not run.」を、mTLS と OpenID Connect に対応していないこと、Message Signing のプランはまだ走らせていないこと、に直す。
- **ルートの `README.md`**: JAR の項目の後に JARM の項目を足す（`response_mode=jwt`・`query.jwt`、`response` の JWT の中身、`--authorization-signed-response-alg`（既定 ES256、FAPI クライアントは ES256）、`--response-mode jwt` で必須にすること、署名（`[signing]`）が要ること、暗号化しないこと、準拠表へのリンク）。DCR・CIMD で `authorization_signed_response_alg` を省けば `RS256`（fapi2 は `ES256`）になり、既定の `[signing]`（`["ES256"]`）では `ES256` を明示しないと `response_modes: ["jwt"]` の登録が拒まれることも書く。CLI の書式の一覧に `[--response-mode query|query.jwt|jwt]...` と `[--authorization-signed-response-alg ES256|RS256]` を足す。FAPI 2.0 の残りとして JARM を挙げている箇所があれば外す。
- **`CHANGELOG.md` の `[Unreleased]`**
  - `### Added`: JARM（#41）、クライアントの `response_modes` と `authorization_signed_response_alg`（CLI、DCR、CIMD）、メタデータの 2 メンバー、起動時の警告と `AdminService::clients_with_disabled_authorization_response_alg`。PostgreSQL はマイグレーション 0031 と 0032 が要る（`komainu migrate`）。
  - `### Changed`: `response_mode` を読むようになり、`query` 以外（`jwt`・`query.jwt` を除く）が `invalid_request` になること。破壊的変更（「Breaking (new fields): ...」の書き方）として `NewClient`・`ClientRecord`・`ClientUpdate`・`NewAuthorizationRequest`・`AuthorizationRequestRecord`・`NewDeferredAuthorizationError`・`DeferredAuthorizationErrorRecord`（`komainu_domain`）、`RegisterClient`・`ClientView`・`AuthorizeParams`（`komainu_application`）のフィールド、`AuthorizeError::ResponseSigning` と `AdminError::AuthorizationResponseAlgorithmNotEnabled`。`#[non_exhaustive]` の型（`ServerCapabilities`、`capabilities::ResponseMode`、`AuthorizationServerMetadata`）への追加は挙げない。
- **サイト**
  - `site/src/data/specs.ts`: `rfc9101` の直後に `jarm` の項目を足す（`id: 'jarm'`、`numbers: ['JARM']`、`urls: ['https://openid.net/specs/oauth-v2-jarm-final.html']`、英日の `title`・`summary`・`plain`（`rfc9101` と同じ粒度で、komainu での使い方と対応しないものを書く）、`related: ['rfc9101', 'rfc9207', 'fapi2-security-profile']`、`guides: []`）。`rfc9101` の `related` に `jarm` を足す（上限 4 個）。
  - `site/src/i18n/en.ts`・`ja.ts` の `notYetText` から JARM を外す。
  - 準拠表の新しい見出しが `site/src/i18n/doc-headings.ts` にない場合は足す（ビルドが求めるとき）。

#### 受け入れ条件

F-11 と N-4 のとおり。準拠表の `Notes` のテスト名が実在する。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
  T2 --> T3
  T3 --> T4
```

T3 はコードの上では T1 にだけ依存するが、`capabilities.rs` と HTTP のテストの衝突を避けるため T2 の後に置く。

### T1. クライアントの属性

- 依存: なし
- 対象: `crates/domain/src/client/client.rs`（と再輸出）、`crates/adapter-postgres/migrations/0031_client_authorization_response.sql`、`crates/adapter-postgres/src/client.rs`・`lib.rs`、`crates/adapter-postgres/tests/`、`crates/testkit/src/store.rs`・`conformance/`、`crates/application/src/admin/`（`mod.rs`、`error.rs`、`checks.rs`）、`registration/validate.rs`・`metadata.rs`・`mod.rs`、`client_metadata/document.rs`、`crates/server/src/cli/client.rs`・`output.rs`・`mod.rs`、`crates/server/src/serve.rs`、`crates/server/tests/cli.rs`・`signing.rs`、`NewClient`・`ClientRecord`・`RegisterClient` を作っている各テストと examples
- 内容: §5.1。F-6、F-7、F-8、F-10
- 完了条件: §5.1 の受け入れ条件のテストが通る。
- 検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run --workspace --features pg-tests`

### T2. 署名した認可応答

- 依存: T1
- 対象: `crates/application/src/authorization/`（`params.rs`、`validate.rs`、`request_object.rs`、`response.rs`（新規）、`mod.rs`、`error.rs`）、`crates/domain/src/authorization/request.rs`・`deferred_error.rs`、`crates/adapter-postgres/migrations/0032_signed_authorization_response.sql`、`crates/adapter-postgres/src/authorization_request.rs`・`deferred_error.rs`・`lib.rs`、`crates/testkit/src/store.rs`、`crates/http/src/authorize.rs`、`crates/application/tests/jarm.rs`（新規）、`pushed_authorization.rs`、`crates/http/tests/jarm.rs`（新規）、2 つの `New*`・`*Record` を作っている各テスト
- 内容: §5.2、§5.3。F-1〜F-5、N-2
- 完了条件: §5.2・§5.3 の受け入れ条件のテストが通る。既存の `iss` のテストが変えずに通る。
- 検証: T1 と同じ

### T3. メタデータ

- 依存: T2
- 対象: `crates/application/src/capabilities.rs`、`crates/http/src/metadata.rs`、`crates/http/src/state.rs`、`crates/http/tests/metadata.rs`
- 内容: §5.4。F-9
- 完了条件: §5.4 の受け入れ条件のテストが通る。
- 検証: T1 と同じ

### T4. 文書

- 依存: T3
- 対象: `docs/security/jarm.md`（新規）、`docs/security/README.md`、`rfc8414.md`、`rfc9207.md`、`rfc9701.md`、`rfc9700.md`、`docs/conformance/fapi2.md`、`README.md`、`CHANGELOG.md`、`site/src/data/specs.ts`、`site/src/i18n/en.ts`・`ja.ts`、必要なら `site/src/i18n/doc-headings.ts`
- 内容: §5.5。F-11
- 完了条件: §5.5 の更新がされ、準拠表のテスト名が実在する。
- 検証: `python3 -I scripts/check_md_links.py docs/security/*.md README.md CHANGELOG.md`、`cd site && npm ci && npm run build && npm run check:links`

## 7. 未決事項

なし。
