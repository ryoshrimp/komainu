# トークン Introspection（RFC 7662）設計書

- 状態: 実装済み
- 最終更新: 2026-11-29
- 関連: [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)（OAuth 2.0 Token Introspection）、[Issue #29](https://github.com/ryoshrimp/komainu/issues/29)（本書はその「RFC 7662」の項目だけを扱う）、[Issue #28](https://github.com/ryoshrimp/komainu/issues/28)（RFC 8707）、[JWT アクセストークン設計書](../jwt-access-tokens/README.md)、[トークン失効設計書](../token-revocation/README.md)、[認可サーバーメタデータ設計書](../authorization-server-metadata/README.md)、[認可サーバー設計書 §8 ロードマップ](../authorization-server/README.md#8-ロードマップ)

## 1. 概要

リソースサーバーが、受け取ったアクセストークンが今有効か、何を表すか（`scope`・`sub`・`client_id`・期限）を komainu に問い合わせる `POST /introspect` を追加する。

- 呼び出し元のリソースサーバーは、**クライアントとして登録し、新しい権限フラグ `introspection_allowed` を付ける**。認証は `/token` と同じ仕組み（`client_secret_basic`・`client_secret_post`・`private_key_jwt`）を使う。
- 権限のある呼び出し元は、**すべてのアクセストークン**（不透明トークンと JWT）を調べられる。audience による絞り込みは、不透明トークンが audience を持つようになる RFC 8707（#28）で扱う。
- 対象はアクセストークンだけ。リフレッシュトークンは `active: false` になる。
- 判定は `verify_access_token` と同じ（DB のハッシュで引く）なので、JWT を失効させるとすぐに `active: false` になる。JWT を自分で検証するリソースサーバーに失効が届かない問題（RFC 9068 設計書の N-5）への答えとして、ドキュメントに「すぐ反映させたいなら Introspection を使う」と書く。

## 2. 要件

### 2.1 利用者と目的

| 利用者 | 目的 |
|---|---|
| リソースサーバーの開発者 | 受け取ったトークン（不透明トークンでも JWT でも）を `POST /introspect` に渡し、有効か、誰の何のスコープかを得る |
| komainu の運用者 | どのクライアント（リソースサーバー）に Introspection を許すかを、管理 API と CLI で決める |
| 組み込み利用者（Rust 開発者） | `Komainu::router()` を使えば `/introspect` が公開される。HTTP を通さずに `TokenService::introspect` も呼べる |
| セキュリティの確認者 | RFC 7662 の要件ごとに、komainu が満たすかを一覧（`docs/security/rfc7662.md`）で確かめる |

### 2.2 スコープ

やること:

- クライアントの登録項目 `introspection_allowed`（既定 `false`、機密クライアントだけ）と、その永続化（マイグレーション 0008）・管理 API・CLI
- `TokenService::introspect` と `POST /introspect`（`application/x-www-form-urlencoded`、パラメータは `token` 必須・`token_type_hint` 任意）
- `private_key_jwt` の `aud` に introspection エンドポイントの URL を使えるようにする
- メタデータの `introspection_endpoint`・`introspection_endpoint_auth_methods_supported`・`introspection_endpoint_auth_signing_alg_values_supported`
- 監査イベント `token_introspection.not_allowed`、メトリクス `komainu_introspection_requests_total`
- チェックリスト `docs/security/rfc7662.md`、README・CHANGELOG・getting-started・設計書の更新

やらないこと:

- RFC 9701（JWT 形式の Introspection 応答）。本書では `Accept: application/token-introspection+jwt` を無視し、常に JSON で返す。[JWT 形式の Introspection 応答設計書](../jwt-introspection-response/README.md)で実装した（注記）
- audience（Resource URI）による、呼び出し元ごとの見せる範囲の絞り込み（#28 で扱う）
- リフレッシュトークンの Introspection
- 応答の `username`・`nbf`、拡張メンバー
- Bearer トークンによる呼び出し元の認証（RFC 7662 §2.1 が挙げるもう一つの方式）。public client（`none`）による呼び出し
- リソースサーバー専用の種別・テーブル
- CORS、レート制限、応答のキャッシュ
- 成功した Introspection の監査記録（頻度が高いため。メトリクスで数える）

### 2.3 機能要件

用語:

- **Introspector**: `introspection_allowed = true` の、有効（`active`）な機密クライアント。
- **有効なアクセストークン**: `verify_access_token` が `Some` を返すトークン。すなわち、ハッシュが `access_tokens` にあり、期限内で、グラントが active で、発行先のクライアントが active。

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 既定は Introspection 不可 | 項目を指定しないで登録したクライアントは `introspection_allowed = false`。既存のクライアントもマイグレーション後に `false` |
| F-2 | 機密クライアントだけに許せる | public client で `introspection_allowed = true` にすると、`register` も `update` も `DomainError::ClientInvariant("introspection_allowed requires a confidential client")` |
| F-3 | 有効なアクセストークンの応答 | Introspector が有効なアクセストークンを渡すと 200 で §4.5 の `active: true` の JSON。発行先が別のクライアントでも同じ |
| F-4 | 無効なトークンの応答 | 未発行・形式不正（`OpaqueToken` として解析できない）・期限切れ・グラント失効（`/revoke`、認可コード再使用、リフレッシュトークン再使用など）・発行先クライアントが無効・リフレッシュトークン、のいずれでも 200 で `{"active":false}` だけ |
| F-5 | JWT の `aud`・`jti` | JWT アクセストークンの `active: true` の応答には、提示された JWT のペイロードの `aud` と `jti` が入る。`aud` の形は件数で決める（1 件なら文字列、2 件以上なら配列）。komainu は 1 件のとき `Audience::One` で発行するので、提示された JWT と同じ形になる。不透明トークンの応答には `aud`・`jti` がない |
| F-6 | `sub` | グラントに利用者がいれば利用者の UUID、いなければ（client_credentials）client_id。JWT の `sub`（RFC 9068 設計書の F-7）と同じ値 |
| F-7 | 失効がすぐ反映される | JWT を `/revoke` で失効させた直後の Introspection は `active: false` |
| F-8 | 呼び出し元の認証 | `client_secret_basic`・`client_secret_post`・`private_key_jwt` で認証する。認証の失敗は `/revoke` と同じく 401 `invalid_client`（Basic を試みたときは `WWW-Authenticate: Basic realm="komainu"`）で、監査 `client_authentication.failed` が残る。（注記: 認証情報のない要求は、[JWT 形式の Introspection 応答設計書](../jwt-introspection-response/README.md) F-11 で 400 `invalid_request`（`WWW-Authenticate` なし、監査なし）に変わった） |
| F-9 | 権限のない呼び出し元 | 認証に成功したが `introspection_allowed = false` のクライアントは 401 `invalid_client`（Basic のときは `WWW-Authenticate` 付き）。監査 `token_introspection.not_allowed` が 1 件残る。トークンは調べない。public client も同じ: `allow_public_clients = true` で `none` が登録されていれば `Endpoint::Introspection` でも `PublicId` の認証は通り（メタデータでは広告しない）、その後の権限チェックで `not_allowed` になる |
| F-10 | 不正なリクエスト | `Content-Type` がフォームでない、`token` がない・空、`token` または `token_type_hint` が重複、クライアント認証の形が不正（`/revoke` と同じ判定）のときは 400 `invalid_request` |
| F-11 | `token_type_hint` | 値によらず無視する（`refresh_token` でもアクセストークンとして引く。未知の値でもエラーにしない） |
| F-12 | `private_key_jwt` の `aud` | Introspection での client assertion は、`aud` が issuer・`{issuer}/token`・`{issuer}/introspect` のいずれかを含めば受け付ける。`{issuer}/revoke` は受け付けない |
| F-13 | メタデータ | `introspection_endpoint` が `{public_base_url}/introspect`。`introspection_endpoint_auth_methods_supported` が `revocation_endpoint_auth_methods_supported` から `none` を除いたもの。`introspection_endpoint_auth_signing_alg_values_supported` が `revocation_endpoint_auth_signing_alg_values_supported` と同じ（空なら省く） |
| F-14 | 管理 API と CLI | `komainu client create --introspection-allowed`、`komainu client update --introspection-allowed <true\|false>`。`client show` などの出力に `introspection_allowed` が出る |
| F-15 | 応答ヘッダー | 200 もエラーも `token_headers()` の `Content-Type: application/json;charset=UTF-8`、`Cache-Control: no-store`、`Pragma: no-cache`。CORS のヘッダーは付けない |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | セキュリティ | 応答に秘密（トークンそのもの、ハッシュ、client secret）と `username` を含めない。`active: false` の応答は `active` だけで、理由を区別しない | http の統合テストで応答のキー集合を確かめる |
| N-2 | 読み取りだけ | 成功時（active・inactive とも）は監査を残さず、トークン・グラントの状態も変えない。書くのは F-8・F-9 の監査と、呼び出し元が `private_key_jwt` のときの既存の `jti` の記録（リプレイ対策。`verify_client_assertion` が別の作業単位で commit する）だけ | application の統合テストで、成功の前後で監査の件数が変わらないことを確かめる |
| N-3 | 互換性 | `NewClient`・`ClientRecord`・domain の `ClientUpdate`・`RegisterClient`・`ClientView` のフィールド追加と、`AuditKind::TokenIntrospectionNotAllowed` の追加（`AuditKind` は `#[non_exhaustive]` でないため網羅的な `match` に影響する）を CHANGELOG の `### Changed` に書き、該当コミット（T1・T2・T3）は `feat(...)!:` にする。`ServerCapabilities`・`AuthorizationServerMetadata` は `#[non_exhaustive]` なので非破壊 | CHANGELOG と `git log` のレビュー |
| N-4 | 品質ゲート | `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo test --workspace --features pg-tests` が通る | コマンド（pg-tests は Docker 必須） |
| N-5 | 失効の差の説明 | README・`docs/security/rfc9068.md`・`docs/security/rfc7662.md` に「JWT を自分で検証するリソースサーバーは、失効を `exp` まで知らない。すぐ反映させたいなら `/introspect` を使う」旨が書かれている | 目視 |

### 2.5 前提と制約

- Rust（ワークスペースの既存の版）。新しい外部クレートは足さない。
- クライアント認証は既存の `TokenService::authenticate_client`（`AuthMethodRegistry`）を使い、`Endpoint` に `Introspection` を足す。
- 判定は既存の `verify_access_token` と同じ条件にする（利用者の無効化は見ない。これも `verify_access_token` と同じ）。
- JWT の `aud`・`jti` は `komainu_jose::jwt::peek_unverified` で読む。ハッシュが `access_tokens` にあることで komainu が発行したトークンだと分かるので、署名は検証しない。
- 既存の書き方に合わせる: 不変条件は `DomainError::ClientInvariant("...")`、項目追加は `allowed_origins`（0006）・`access_token_format`（0007）の形、CLI の真偽値は `skip_consent` の形（`create` はフラグ、`update` は `<true|false>`）、エンドポイントは `crates/http/src/revoke.rs` の形。
- コミットには `Refs #29` を付ける。

## 3. 全体構成

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| `Client` | `introspection_allowed` の保持と不変条件 | `crates/domain/src/client/client.rs` | §4.1 |
| 永続化 | `clients.introspection_allowed` 列 | `crates/adapter-postgres/`、`crates/testkit/` | §4.2 |
| 管理ユースケース・CLI | 項目の登録・更新・表示 | `crates/application/src/admin/`、`crates/server/src/cli/` | §4.3 |
| トークンユースケース | `introspect`、`Endpoint::Introspection`、監査 | `crates/application/src/token/`、`crates/application/src/audit.rs`、`crates/application/src/capabilities.rs` | §4.4 |
| HTTP | `POST /introspect`、メタデータ、メトリクス | `crates/http/src/introspect.rs`（新規）、`crates/http/src/lib.rs`、`crates/http/src/metadata.rs`、`crates/http/src/oauth_error.rs`、`crates/http/src/metrics.rs` | §4.5、§4.6 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| 呼び出し元の登録 | クライアント + 権限フラグ | 既存のクライアント認証（3 方式、監査、無効化）がそのまま使え、足すのは 1 列だけ | リソースサーバー専用の種別（テーブル・CLI・認証を別に作る必要がある）、機密クライアントなら誰でも（どのクライアントも他人のトークンを調べられる） |
| 見せる範囲 | Introspector にはすべてのアクセストークン | 不透明トークンは audience を持たないので、今は絞りようがない。#28 で audience が付いたら絞る | 今 JWT だけ audience で絞る（形式によって振る舞いが変わり、#28 でまた変わる） |
| 対象のトークン | アクセストークンだけ | リソースサーバーはリフレッシュトークンを持たない。他人のリフレッシュトークンの状態を見せない | 両方、発行先本人だけリフレッシュトークンも |
| 権限のない呼び出し元 | 401 `invalid_client` | RFC 7662 §2.3 は、権限のない保護リソースからの要求に 401 を返すとしている | `active: false`（設定の誤りに気づけない）、403 |
| JWT の `aud`・`jti` | 提示された JWT のペイロードから読む | 保存していない値を、発行したそのままの形で返せる。ハッシュの一致で発行元が保証される | 列を足して保存する（マイグレーションが増える）、クライアントの現在の audience を返す（発行後に変わりうる） |
| 成功の記録 | メトリクスだけ | リソースサーバーは要求のたびに呼ぶので、監査に残すとテーブルが膨らむ | 監査に残す |

### 3.2 主要な流れ

```mermaid
sequenceDiagram
  participant RS as リソースサーバー
  participant H as komainu-http
  participant T as TokenService
  RS->>H: POST /introspect（クライアント認証 + token）
  H->>T: introspect(ctx, auth, request)
  T->>T: クライアント認証（Endpoint::Introspection）
  alt introspection_allowed = false
    T->>T: 監査 token_introspection.not_allowed を commit
    T-->>H: Err(InvalidClient)
    H-->>RS: 401 invalid_client
  else 許可あり
    T->>T: ハッシュで access_tokens・grants・clients を引く（書き込みなし）
    T-->>H: Ok(Introspection::Active / Inactive)
    H-->>RS: 200 {"active": true, ...} / {"active": false}
  end
```

## 4. コンポーネント間の契約

### 4.1 Client（komainu-domain）

- `NewClient`・`ClientRecord` に `pub introspection_allowed: bool` を、domain の `ClientUpdate` に `pub introspection_allowed: Option<bool>`（`Some` で置き換え）を足す（`access_token_signing_alg` の後）。
- `Client` にフィールドとゲッター `pub fn introspection_allowed(&self) -> bool` を足し、`register`・`update`・`to_record`・`from_record` を対応させる。
- `check_invariants` に、`introspection_allowed` が `true` で `client_type` が `ClientType::Public` なら `DomainError::ClientInvariant("introspection_allowed requires a confidential client")` を足す（access token の検査の後）。`update` で違反したら状態を変えない（既存と同じ）。`from_record` は検査しない（既存と同じ）。
- 構造体リテラルで `NewClient`・`ClientRecord`・`ClientUpdate` を作っている全箇所に `introspection_allowed: false`（`ClientUpdate` は `None`。`..Default::default()` の箇所は不要）を足す。

### 4.2 永続化

- マイグレーション `crates/adapter-postgres/migrations/0008_client_introspection.sql`:

```sql
ALTER TABLE clients
    ADD COLUMN introspection_allowed boolean NOT NULL DEFAULT false;
```

- `crates/adapter-postgres/src/lib.rs` に 0007 と同じ形で登録する（名前 `client_introspection`）。`crates/adapter-postgres/src/client.rs` の SELECT・INSERT・UPDATE に列を足す。
- `crates/testkit`: メモリのストアとフィクスチャのリテラルに項目を足す。コンフォーマンステスト `crates/testkit/src/conformance/cases.rs` に `client_introspection_allowed_roundtrip`（機密クライアントを `true` で保存して読み戻すと `true`。更新で `false` にして読み戻すと `false`）を、`client_access_token_format_roundtrip` の直後に足す。
- `crates/testkit/tests/in_memory_conformance.rs` のケース名の配列の `client_access_token_format_roundtrip` の直後に足し、テスト名 `twenty_cases_with_the_documented_names` を `twenty_one_cases_with_the_documented_names` に直す。`crates/testkit/src/conformance/` の doc コメントなどに件数の記述があれば直す。
- `crates/adapter-postgres/tests/postgres.rs` に、既存の `migrate_0004_keeps_existing_clients_and_checks_keys` と同じ形のテストを足す: 0001〜0007 まで流して行を INSERT し、`migrate` の後に読み込んだクライアントの `introspection_allowed()` が `false`（F-1）。

### 4.3 管理ユースケースと CLI

- `RegisterClient` に `pub introspection_allowed: bool` を、`ClientView` に同じものを足す（`access_token_signing_alg` の後）。domain へそのまま渡す。`RegisterClient` をリテラルで作っている全箇所に `introspection_allowed: false` を足す。
- `komainu client create`: `--introspection-allowed`（フラグ、既定 `false`）。
- `komainu client update`: `--introspection-allowed <true|false>`（`skip_consent` と同じ `Option<bool>`）。
- 不変条件の違反（public client に付けた）は既存どおり `AdminError::Invalid` で終了コード 2。
- 出力（`crates/server/src/cli/output.rs`）: JSON に `introspection_allowed`（真偽値）、テキストに `introspection_allowed: true` の 1 行。どちらも `skip_consent` の後。

### 4.4 トークンユースケース（komainu-application）

公開する型（`crates/application/src/token/request.rs` と `error.rs`。`token/mod.rs` の `pub use` と crate ルートから `RevocationRequest` などと同じく公開する）:

```rust
/// Parameters of `POST /introspect` (RFC 7662 §2.1), without client credentials.
/// `Debug` is written by hand, as for `RevocationRequest`: `token` is shown as `Redacted`.
#[derive(Clone, Default)]
pub struct IntrospectionRequest {
    pub token: Option<String>,
    pub token_type_hint: Option<String>,
    /// Names of parameters that appeared more than once.
    pub duplicated: Vec<&'static str>,
}

impl IntrospectionRequest {
    /// Same rules as `RevocationRequest::from_pairs` (uses
    /// `collect_params(pairs, ["token", "token_type_hint"])`): unknown parameters are
    /// ignored, an empty value counts as absent.
    pub fn from_pairs(pairs: impl IntoIterator<Item = (String, String)>) -> Self;
}

/// The answer of `TokenService::introspect` (RFC 7662 §2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Introspection {
    /// `{"active": false}`.
    Inactive,
    Active(IntrospectedToken),
}

/// What an active access token stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntrospectedToken {
    pub scope: ScopeSet,
    pub client_id: ClientId,
    /// The user's id, or the client id when the grant has no user (client_credentials).
    pub subject: String,
    pub issued_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    /// `ApplicationConfig::issuer` without a trailing `/`.
    pub issuer: String,
    /// The presented JWT's `aud`, in its order. Empty for an opaque token.
    pub audiences: Vec<String>,
    /// The presented JWT's `jti`. `None` for an opaque token.
    pub jti: Option<String>,
}

/// Errors of the introspection endpoint (RFC 7662 §2.3, RFC 6749 §5.2).
#[derive(Debug, thiserror::Error)]
pub enum IntrospectionError {
    #[error("invalid_request")]
    InvalidRequest,
    /// Authentication failed, or the client may not introspect. Same meaning of
    /// `basic_attempted` as [`TokenError::InvalidClient`].
    #[error("invalid_client")]
    InvalidClient { basic_attempted: bool },
    #[error("store error: {0}")]
    Server(StoreError),
}

impl IntrospectionError {
    /// "invalid_request", "invalid_client" or "server_error".
    pub fn code(&self) -> &'static str;
}
impl From<StoreError> for IntrospectionError { /* Server */ }
```

`TokenService` に足すメソッド:

```rust
/// Handles `POST /introspect` (RFC 7662). Only access tokens can be active.
pub async fn introspect(
    &self,
    ctx: &RequestContext,
    auth: ClientAuthentication,
    request: IntrospectionRequest,
) -> Result<Introspection, IntrospectionError>;
```

振る舞い（順に）:

1. `request.duplicated` が空でなければ `InvalidRequest`。`request.token` が `None` なら `InvalidRequest`（クライアント認証より前。`revoke` と同じ順）。
2. `self.authenticate_client(ctx, &auth, Endpoint::Introspection)`。エラーの写し方は `revoke` と同じ（`InvalidClient` → `InvalidClient`、`InvalidRequest` → `InvalidRequest`、`Server` → `Server`、その他 → `Server(StoreError::Other("unexpected client authentication error"))`）。
3. 認証したクライアントの `introspection_allowed()` が `false` なら、監査イベント（kind `AuditKind::TokenIntrospectionNotAllowed`、`as_str` は `"token_introspection.not_allowed"`、outcome `Failure`、actor `Client`、`.client(client.id())`、detail なし）を、認証で得た作業単位に追加して commit し、`InvalidClient { basic_attempted }` を返す。`basic_attempted` は `auth` が `ClientAuthentication::Basic` のとき `true`。
4. `parse_token(&raw)` が `None` なら `Ok(Inactive)`。
5. 得た作業単位で、`verify_access_token` と同じ条件（`access_tokens().find(hash)`、`is_valid_at(now)`、グラントが active、発行先クライアントが active）を確かめる。判定は private ヘルパー（例: `async fn find_active_access(uow: &mut dyn UnitOfWork, token: &OpaqueToken, now: OffsetDateTime) -> Result<Option<(AccessToken, Client)>, StoreError>`。戻り値の形は実装に合わせてよい）に切り出し、`verify_access_token` もそれを使う（判定を複製しない）。満たさなければ `Ok(Inactive)`。リフレッシュトークンは `access_tokens` にないので、ここで `Inactive` になる（F-4）。`token_type_hint` は見ない（F-11）。
6. `IntrospectedToken` を作る。`scope`・`client_id`・`issued_at`・`expires_at` はアクセストークンの値。`subject` は `access.subject()` があれば `as_inner().to_string()`、なければ発行先の client_id の文字列（`issue_tokens` の `sub` と同じ規則）。`issuer` は `self.own_issuer()`。
7. 提示された文字列が `.` を含むとき、`jwt::peek_unverified(raw, 8192)` を呼ぶ（不透明トークンは base64url なので `.` を含まない。上限 8192 は、`raw` が手順 4 で `OpaqueToken` の上限 8192 バイトを通っているため同じ値。domain に公開定数があればそれを使う）。成功すれば `aud`（`Audience::One(a)` → `vec![a]`、`Many(v)` → `v`、`None` → 空）と `jti` を入れる。失敗したら（起こらないはずだが）空と `None` のまま。`.` を含まなければ空と `None`。
8. 作業単位は commit せずに捨てる（N-2）。`Ok(Active(token))` を返す。

その他の変更:

- `Endpoint` に `Introspection` を足す。`verify_client_assertion` の受け付ける `aud` は `Endpoint::Introspection => vec![issuer, &token_endpoint, &introspection_endpoint]`（`introspection_endpoint = format!("{issuer}/introspect")`、F-12）。
- `AuditKind` に `TokenIntrospectionNotAllowed` を足す（`TokenRevocationClientMismatch` の後）。DB の制約はないのでマイグレーションは不要。
- `ServerCapabilities` に次を足し、`from_config` で埋める。

```rust
/// `revocation_endpoint_auth_methods` without `None` (a public client cannot introspect).
pub introspection_endpoint_auth_methods: Vec<TokenEndpointAuthMethod>,
/// Same as `revocation_endpoint_auth_signing_algs`.
pub introspection_endpoint_auth_signing_algs: Vec<Algorithm>,
```

### 4.5 HTTP（komainu-http）

`POST /introspect`（`crates/http/src/introspect.rs`、`crates/http/src/revoke.rs` と同じ形）:

- ルーターに `.route("/introspect", post(introspect::introspect))` を足す（`/revoke` の後）。`OPTIONS` は登録しない（CORS なし。F-15）。
- フォームでない `Content-Type`、`split_client_credentials` の失敗、`client_authentication` の `InvalidClient` 以外のエラーは、`revoke_inner` と同じ写し方で `IntrospectionError` にする。
- `Accept` は見ない。

成功の応答（200、`token_headers()`）の本文。キーはこの順で、値がないものは出さない:

| キー | 値 | `Introspection::Active` での出所 |
|---|---|---|
| `active` | `true` / `false` | — |
| `scope` | 空白区切り（`ScopeSet` の `to_string()`）。空なら省く | `scope` |
| `client_id` | 文字列 | `client_id` |
| `token_type` | `"Bearer"` | 固定 |
| `exp` | Unix 秒（整数、切り捨て） | `expires_at` |
| `iat` | Unix 秒（整数、切り捨て） | `issued_at` |
| `sub` | 文字列 | `subject` |
| `aud` | 1 件なら文字列、2 件以上なら配列。0 件なら省く | `audiences` |
| `iss` | 文字列 | `issuer` |
| `jti` | 文字列。`None` なら省く | `jti` |

`Inactive` の本文は `{"active":false}` だけ。

例（JWT、audience 1 件）:

```json
{"active":true,"scope":"read write","client_id":"0193...","token_type":"Bearer","exp":1764400000,"iat":1764399400,"sub":"0193...","aud":"https://api.example","iss":"https://auth.example","jti":"6f1c..."}
```

エラーの応答（`crates/http/src/oauth_error.rs` に `introspection_error_response(&IntrospectionError) -> Response` を足す。`revocation_error_response` と同じ形）:

| エラー | ステータス | `error` | `error_description` |
|---|---|---|---|
| `InvalidRequest` | 400 | `invalid_request` | `The request is malformed.` |
| `InvalidClient` | 401（`basic_attempted` なら `WWW-Authenticate: Basic realm="komainu"`） | `invalid_client` | `Client authentication failed.` |
| `Server` | 500 | `server_error` | `Temporarily unavailable.`（原因は `tracing::error!(error = %source, "introspection endpoint store error")`） |

メトリクス（`crates/http/src/metrics.rs` に `count_introspection_request(result: &str)`）: `komainu_introspection_requests_total{result}`。`result` は `active`・`inactive`、またはエラーの `code()`。`/revoke` は成功を `success` 1 つで数えるが、こちらは有効なトークンの割合を見たいので意図して `active`・`inactive` に分ける。

### 4.6 メタデータ

`AuthorizationServerMetadata` に次を足す（`revocation_endpoint_auth_signing_alg_values_supported` の後。`introspection_endpoint` は `revocation_endpoint` の後）。

```rust
pub introspection_endpoint: String,                       // "{issuer}/introspect"
pub introspection_endpoint_auth_methods_supported: Vec<&'static str>,
#[serde(skip_serializing_if = "Vec::is_empty")]
pub introspection_endpoint_auth_signing_alg_values_supported: Vec<&'static str>,
```

`AuthorizationServerMetadata::new` で `ServerCapabilities` の §4.4 の 2 項目から埋める。doc コメントの「RFC 8414 / RFC 7009 / RFC 7636 member names」に RFC 7662 を、「`/authorize`, `/token` and `/revoke`」に `/introspect` を足す。

## 5. コンポーネント詳細

§4 の契約で足りるため、別ファイルは作らない。テストの置き場所と内容は §6 の各タスクに書く。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
  T2 --> T3
  T3 --> T4
  T4 --> T5
```

### T1. Client の `introspection_allowed`

- 依存: なし
- 対象: `crates/domain/src/client/client.rs`、および domain の 3 構造体（`NewClient`・`ClientRecord`・`ClientUpdate`）をリテラルで作っている全箇所（testkit の `crates/testkit/src/store.rs`・`crates/testkit/src/conformance/fixtures.rs` などを含む。コンパイルを通すため `introspection_allowed: false` / `None` を足すだけ。`register_client` が作る `NewClient` と adapter-postgres の読み込みが作る `ClientRecord` には、T1 では `false` を仮に入れ、T2 で置き換える）。`RegisterClient`（application）は T2 で扱う
- 内容: §4.1（F-1・F-2 の domain 部分）
- 完了条件: 次の単体テストが通り、ワークスペース全体がコンパイルできる
  - 機密クライアントを `introspection_allowed = true` で `register` でき、ゲッターが `true`
  - public client で `true` の `register` がエラー、`update` で `Some(true)` にするとエラーで状態が変わらない
  - `update` で `Some(false)` → `Some(true)` に変えられ、`None` なら変わらない
  - `to_record` → `from_record` で値が保たれる
- 検証: `cargo test -p komainu-domain`、`cargo build --workspace --all-targets --features pg-tests`

### T2. 永続化・管理 API・CLI

- 依存: T1
- 対象: `crates/adapter-postgres/migrations/0008_client_introspection.sql`（新規）、`crates/adapter-postgres/src/lib.rs`、`crates/adapter-postgres/src/client.rs`、`crates/adapter-postgres/tests/postgres.rs`、`crates/testkit/src/`、`crates/testkit/tests/in_memory_conformance.rs`、`crates/application/src/admin/mod.rs`、`crates/application/tests/admin.rs`、`RegisterClient` をリテラルで作っている全箇所、`crates/server/src/cli/client.rs`、`crates/server/src/cli/output.rs`、`crates/server/tests/cli.rs`
- 内容: §4.2、§4.3（F-1、F-2、F-14、N-3）
- 完了条件:
  - testkit のコンフォーマンステスト（メモリと PostgreSQL の両方）で §4.2 の往復が同じ。ケース名の配列のテストが新しい名前で通る
  - PostgreSQL のマイグレーションテスト（§4.2）で、既存の行が `false` になる
  - application の統合テスト: `introspection_allowed: true` の機密クライアントを登録し `get_client` で `true` を読み戻せる。public client で `true` の登録が `AdminError::Invalid`。既存のクライアントを `update` で `true` → `false` にできる
  - CLI のテスト（既存の形に合わせる）: `create --introspection-allowed` の出力（JSON とテキスト）に `introspection_allowed` が `true` で出る。指定しなければ `false`。`update --introspection-allowed false` で `false` になる。public client（`--type public`）に `--introspection-allowed` を付けると終了コード 2
- 検証: `cargo test -p komainu-application --test admin`、`cargo test -p komainu-testkit`、`cargo test -p komainu-adapter-postgres --features pg-tests`、`cargo test -p komainu-server --features pg-tests --test cli`（Docker 必須）

### T3. `TokenService::introspect`

- 依存: T2
- 対象: `crates/application/src/token/mod.rs`、`crates/application/src/token/request.rs`、`crates/application/src/token/error.rs`、`crates/application/src/lib.rs`（公開の追加）、`crates/application/src/audit.rs`、`crates/application/src/capabilities.rs`、`crates/application/tests/introspection.rs`（新規）、`crates/application/tests/capabilities.rs`
- 内容: §4.4（F-3〜F-7、F-9〜F-12、N-2）
- 完了条件: 次の統合テストが通る（呼び出し元は `introspection_allowed = true` の `client_secret_basic` のクライアント。対象のトークンは別のクライアントに発行する）
  - 認可コードフローの不透明トークン: `Active` で `scope`・`client_id`（発行先）・`subject`（利用者の UUID）・`issued_at`・`expires_at`（`AccessTokenInfo` と同じ）・`issuer`、`audiences` が空、`jti` が `None`
  - client_credentials のトークン: `subject` が発行先の client_id
  - JWT クライアント（audience 2 件、`TestEnv::with_signing`）のトークン: `audiences` が JWT の `aud` と同じ順、`jti` が JWT の `jti`。audience 1 件でも `audiences` は 1 要素
  - `Inactive` になる: 未発行のトークン、`OpaqueToken` として不正な文字列（空白を含む、8193 バイト）、期限切れ（時計を `access_token_ttl` 進める）、`revoke` 後（JWT でも）、発行先クライアントを `disable` した後、リフレッシュトークン（`token_type_hint = "refresh_token"` を付けても）
  - `token_type_hint` に未知の値を付けても `Active`
  - `introspection_allowed = false` のクライアント: `InvalidClient { basic_attempted: true }`（Basic）・`{ basic_attempted: false }`（Post）。監査 `token_introspection.not_allowed` が 1 件増え、client_id がそのクライアント
  - public client（`allow_public_clients = true` の環境、`PublicId`）: `InvalidClient { basic_attempted: false }`
  - 認証の失敗（secret 違い）: `InvalidClient`、監査 `client_authentication.failed`
  - `token` なし・`duplicated` あり: `InvalidRequest`
  - N-2: `Active` と `Inactive` の呼び出しの前後で監査の件数が変わらない
  - `private_key_jwt` の呼び出し元（既存の private_key_jwt テストの準備を使う）: `aud` が `{issuer}/introspect` の assertion で成功し、`{issuer}/revoke` だけの assertion は `InvalidClient`
  - `ServerCapabilities::from_config`: `introspection_endpoint_auth_methods` が `revocation_endpoint_auth_methods` から `None` を除いたもの（`allow_public_clients = true` の設定で確かめる）、`introspection_endpoint_auth_signing_algs` が `revocation_endpoint_auth_signing_algs` と同じ
- 検証: `cargo test -p komainu-application`

### T4. `POST /introspect` とメタデータ

- 依存: T3
- 対象: `crates/http/src/introspect.rs`（新規）、`crates/http/src/lib.rs`、`crates/http/src/oauth_error.rs`、`crates/http/src/metrics.rs`、`crates/http/src/metadata.rs`、`crates/http/tests/introspect.rs`（新規）、`crates/http/tests/metadata.rs`（期待 JSON 全体の `assert_eq!` に 3 項目を struct の順で足す）、`crates/server/tests/serve.rs`。`crates/komainu/tests` と `crates/server/tests/e2e_scenario.rs` はメタデータを部分的にしか見ないので変更しない
- 内容: §4.5、§4.6（F-3、F-4、F-8〜F-10、F-13、F-15、N-1）
- 完了条件: 次の統合テストが通る
  - Basic 認証の Introspector が、`/token`（client_credentials）で得た別クライアントのトークンを渡すと 200。本文のキー集合が `active`・`scope`・`client_id`・`token_type`・`exp`・`iat`・`sub`・`iss` だけで、`active = true`、`token_type = "Bearer"`、`exp`・`iat` が整数。ヘッダーが `Content-Type: application/json;charset=UTF-8`（完全一致）・`Cache-Control: no-store`・`Pragma: no-cache` で、`Access-Control-Allow-Origin` がない
  - JWT クライアント（audience 1 件）のトークン: `aud` が文字列、`jti` がある
  - 未発行のトークン: 200 で本文がちょうど `{"active":false}`
  - `/revoke` で失効させた後: `{"active":false}`（F-7）
  - `introspection_allowed = false` のクライアント（Basic）: 401、`error = invalid_client`、`WWW-Authenticate: Basic realm="komainu"`。`client_secret_post` なら `WWW-Authenticate` がない
  - `Content-Type: application/json` の要求・`token` なし: 400 `invalid_request`
  - `Accept: application/token-introspection+jwt` を付けても JSON で返る
  - `OPTIONS /introspect` は 2xx にならない（405）
  - メトリクス: `crates/server/tests/serve.rs` の既存の形で、`/introspect` を 1 回呼んだ後に `komainu_introspection_requests_total` が出る。`result` の値ごとの検証はテスト用のレコーダー（新しい依存）が要るのでやらない
  - メタデータ: `introspection_endpoint` が `{public_base_url}/introspect`、`introspection_endpoint_auth_methods_supported` に `none` がない（`allow_public_clients = true` の設定でも）、`private_key_jwt` が有効なら `introspection_endpoint_auth_signing_alg_values_supported` が `["RS256","ES256"]`
- 検証: `cargo test -p komainu-http`、`cargo test -p komainu-server --features pg-tests --test serve`（Docker 必須）

### T5. ドキュメント

- 依存: T4
- 対象: `README.md`、`CHANGELOG.md`、`docs/getting-started.md`、`docs/security/rfc7662.md`（新規）、`docs/security/rfc9068.md`、`docs/design/authorization-server/README.md`、`docs/design/authorization-server/domain.md`、`docs/design/authorization-server/application.md`、`docs/design/authorization-server/adapters.md`、`docs/design/authorization-server/server.md`、`docs/design/authorization-server/http.md`、本書
- 内容:
  - `docs/security/rfc7662.md`: `docs/security/rfc9068.md` と同じ形（英語、冒頭の説明・`Checked on`・`Design notes` へのリンク・`See also`、`Status` の凡例、表 `| Section | Requirement | Status | Notes |`）。少なくとも次の行: §2.1 `POST` と `application/x-www-form-urlencoded` / §2.1 `token`（REQUIRED）・`token_type_hint`（OPTIONAL、無視する）/ §2.1 呼び出し元の認証（MUST。クライアント認証と `introspection_allowed`）/ §2.1 Bearer トークンでの認証（`Not implemented`）/ §2.2 `active`（REQUIRED）と任意メンバー（`scope`・`client_id`・`token_type`・`exp`・`iat`・`sub`・`aud`・`iss`・`jti` は `Met`、`username`・`nbf` は `Not implemented`）/ §2.2 無効なトークンには `active: false` だけ / §2.3 エラー応答と権限のない呼び出し元への 401 / §4 呼び出し元の認可（`Met`。`introspection_allowed`）/ §4 呼び出し元ごとの見せる範囲の制限（`Gap (#28)`）/ §4 TLS（`Not applicable`。運用者の責任）/ §4 応答のキャッシュ（`Met`。`Cache-Control: no-store`）/ §4 トークンの総当たり対策（トークンは 256 ビットの乱数か署名付き JWT であること、レート制限はないこと）/ §5 プライバシー（`username` を返さないこと）/ RFC 8414 の `introspection_endpoint` 関連メタデータ（RFC 7662 自体には節がないので `—`）/ N-5 の失効の差を Notes に
  - `docs/security/rfc9068.md`: 失効が届かないことを書いた行・Notes に「`/introspect`（RFC 7662）を使えばすぐ反映される」旨を足し、`See also` に `rfc7662.md` を足す
  - README（英語）の「What is supported」に Introspection（RFC 7662、`introspection_allowed` のクライアントだけ、すべてのアクセストークン、リフレッシュトークンは `active: false`、RFC 9701 は未対応）を足す。JWT アクセストークンの節の失効の注意に `/introspect` を足す。メタデータの説明に `introspection_endpoint` を足す。チェックリストへのリンクを他のチェックリストの隣に足す
  - CHANGELOG の `[Unreleased]`: `### Added` に `POST /introspect`、`TokenService::introspect` と公開型、`introspection_allowed`、マイグレーション `0008`、CLI のオプション、メタデータの 3 項目、監査イベント、メトリクス、チェックリスト。コンフォーマンスケース `client_introspection_allowed_roundtrip`。`### Changed` に N-3 の構造体の変更（`introspection_allowed: false` を足せばよいこと）、`AuditKind::TokenIntrospectionNotAllowed` の追加、既存の書き方に合わせた「外部のストアアダプターは `introspection_allowed` を保存して読む必要がある（`komainu-testkit` のコンフォーマンスで確かめる）」
  - getting-started: 「Token introspection」の節を足す。①リソースサーバーを `komainu client create ... --grant-type client_credentials --introspection-allowed` で登録する例（`grant_types` は空にできないため何か 1 つ要る、と書く）②`curl -u <id>:<secret> -d token=... https://.../introspect` の例と応答例 ③すべてのアクセストークンを調べられるので、信頼できるリソースサーバーだけに許すこと
  - 認可サーバー設計書: README のロードマップの「未定」の行から Introspection を外し、本書の行を「次のリリースで実装済み（Unreleased）」で足す。domain.md に `introspection_allowed` を、application.md に `introspect` と監査イベントを、adapters.md にマイグレーション 0008 を、server.md に CLI のオプションを、http.md のエンドポイント一覧に `POST /introspect`（`OPTIONS`・CORS は対象外）とメトリクスを書き添える。本書の状態を「実装済み」にする
- 完了条件: 上の項目がドキュメントにあり、N-4 の品質ゲートが通る
- 検証: 目視、`grep -o '](\.\./[^)]*)' docs/security/rfc7662.md` で出たパスが存在すること、N-4 のコマンド

## 7. 未決事項

なし。
