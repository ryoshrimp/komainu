# JWT 形式の Introspection 応答（RFC 9701）設計書

- 状態: レビュー済み
- 最終更新: 2026-11-29
- 関連: [RFC 9701](https://www.rfc-editor.org/rfc/rfc9701)（JWT Response for OAuth Token Introspection）、[Issue #29](https://github.com/ryoshrimp/komainu/issues/29)（本書はその「RFC 9701」の項目を扱う）、[Issue #28](https://github.com/ryoshrimp/komainu/issues/28)（RFC 8707）、[トークン Introspection 設計書](../token-introspection/README.md)、[JWT アクセストークン設計書](../jwt-access-tokens/README.md)、[署名鍵の設計書](../signing-keys/README.md)

## 1. 概要

`POST /introspect`（RFC 7662、実装済み）に、署名付き JWT で応答する形式を足す。リソースサーバーが `Accept: application/token-introspection+jwt` を付けると、komainu は RFC 7662 の応答（JSON）をクレーム `token_introspection` に入れて署名した JWT を返す。リソースサーバーは `GET /jwks` の鍵で検証し、応答が komainu 自身のもので、自分あての（`aud`）ものだと確かめられる。

- 署名アルゴリズムはクライアント（リソースサーバー）ごとの新しい登録項目 `introspection_signed_response_alg`（既定 RS256、RFC 9701 §6 の既定どおり）で決める。
- 応答 JWT の `aud` は呼び出し元の client_id。
- 暗号化（JWE）はしない。audience による応答の絞り込み（RFC 9701 §5 の MUST）は、RFC 7662 と同じく #28 で扱う。
- あわせて、認証情報をまったく付けない `/introspect` の要求を 401 から 400 `invalid_request` に変える（RFC 9701 §5 の Note）。

## 2. 要件

### 2.1 利用者と目的

| 利用者 | 目的 |
|---|---|
| リソースサーバーの開発者 | Introspection の応答を署名付き JWT で受け取り、応答の出所と宛先を検証する（応答を他へ渡す、記録して後で証拠にする、など） |
| komainu の運用者 | リソースサーバーごとに応答の署名アルゴリズムを管理 API と CLI で決める |
| 組み込み利用者（Rust 開発者） | `TokenService::introspect_jwt` を HTTP なしで呼べる |
| セキュリティの確認者 | RFC 9701 の要件ごとに、komainu が満たすかを `docs/security/rfc9701.md` で確かめる |

### 2.2 スコープ

やること:

- クライアントの登録項目 `introspection_signed_response_alg`（`RS256` / `ES256`、既定 `RS256`）と、その永続化（マイグレーション 0009）・管理 API・CLI
- `Introspection` の JSON 表現（RFC 7662 §2.2 のメンバー）を application に移し、JSON 応答と JWT のクレームで共有する
- `TokenService::introspect_jwt`（署名付き JWT を返す）
- `POST /introspect` の `Accept` の解釈と、`application/token-introspection+jwt` の応答
- 認証情報のない `/introspect` の要求を 400 `invalid_request` にする（JSON・JWT のどちらを求めても）
- メタデータ `introspection_signing_alg_values_supported`
- チェックリスト `docs/security/rfc9701.md`、`docs/security/rfc7662.md`・README・CHANGELOG・getting-started・設計書の更新

やらないこと:

- 暗号化（JWE、Nested JWT）。クライアントの `introspection_encrypted_response_alg`・`introspection_encrypted_response_enc`、メタデータの `introspection_encryption_alg_values_supported`・`introspection_encryption_enc_values_supported`。`jose` クレートに JWE がなく、新しいクレートを足さないため
- 「呼び出し元のリソースサーバー向けでないトークンは `active: false`」（RFC 9701 §5 の MUST）と、`scope` の絞り込み（SHOULD）。#28 で audience の仕組みと一緒に扱う。チェックリストに `Gap (#28)` と書く
- 動的クライアント登録（RFC 7591）での `introspection_signed_response_alg` の受け付け（komainu に動的登録がない）
- 登録時・起動時のアルゴリズムの検査と警告（JWT を求めるかは要求ごとに決まるため。要求時に 500 とログで知らせる）
- エラー応答（400・401・500）の JWT 化。エラーは今までどおり JSON
- メトリクスの変更（`komainu_introspection_requests_total` の `result` はそのまま）
- 応答 JWT への `sub`・`exp`・`jti`・`nbf` などのトップレベルクレーム

### 2.3 機能要件

用語:

- **JWT を求める要求**: §4.5 の規則で、`Accept` が `application/token-introspection+jwt` を受け付けると判定された要求。それ以外は **JSON を求める要求**。
- **Introspector**、**有効なアクセストークン**: [トークン Introspection 設計書 §2.3](../token-introspection/README.md#23-機能要件) と同じ。

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 既定のアルゴリズム | 項目を指定しないで登録したクライアントは `introspection_signed_response_alg = RS256`。既存のクライアントもマイグレーション後に `RS256` |
| F-2 | 管理 API と CLI | `komainu client create --introspection-signed-response-alg ES256`、`komainu client update CLIENT_ID --introspection-signed-response-alg RS256`。`RS256`・`ES256` 以外は clap が拒否する（終了コード 2）。`client show` などの出力に `introspection_signed_response_alg` が出る。どのクライアント（public client、`introspection_allowed = false` を含む）にも設定でき、登録時に `[signing]` の有無やアルゴリズムを検査しない |
| F-3 | JWT の応答 | Introspector が JWT を求める要求をすると、200、`Content-Type: application/token-introspection+jwt`、`Cache-Control: no-store`、`Pragma: no-cache` で、本文は JWS Compact Serialization の JWT だけ（改行なし） |
| F-4 | JWT のヘッダー | `alg` が呼び出し元の `introspection_signed_response_alg`、`typ` が `token-introspection+jwt`、`kid` がその時点の有効な鍵の kid。他のヘッダーはない |
| F-5 | JWT のクレーム | ちょうど `iss`（`ApplicationConfig::issuer` から末尾の `/` を除いたもの）・`aud`（呼び出し元の client_id の文字列。配列でない）・`iat`（Unix 秒の整数）・`token_introspection` の 4 つ |
| F-6 | `token_introspection` | 同じトークンについての JSON 応答の本文と同じ JSON オブジェクト（キーの集合・値とも）。無効なトークンなら `{"active":false}` |
| F-7 | 無効なトークンも JWT | JWT を求める要求で、トークンが無効（トークン Introspection 設計書の F-4 の各場合）なら、200 の JWT で `token_introspection` が `{"active":false}` |
| F-8 | JSON の応答は変わらない | JSON を求める要求（`Accept` なし、`*/*`、`application/json` など）への応答は、本書の前と同じ本文・ヘッダー（F-11 の場合を除く） |
| F-9 | JWT を作れない | JWT を求める要求で、次のどれかのときは 500 `server_error`（JSON。`token_headers()`）で、原因をログ（`tracing::error!`）に出す: 署名鍵サービスがない（`[signing]` が無効）、呼び出し元のアルゴリズムが `[signing].algorithms` にない、そのアルゴリズムの有効な鍵がない、署名に失敗した。トークンが無効で `{"active":false}` を返す場合も同じ |
| F-10 | エラーは JSON | JWT を求める要求でも、400・401・500 のエラーは今までどおり JSON（`invalid_request`・`invalid_client`・`server_error`） |
| F-11 | 認証情報のない要求 | HTTP 層の `client_authentication` が `ClientAuthentication::None` を返す `/introspect` の要求（Basic の `Authorization` がなく、本文の `client_id`・`client_secret` がない・空の要求。`Authorization: Bearer ...` など Basic 以外のスキームだけの要求も含む）は、`Accept` によらず 400 `invalid_request`（`WWW-Authenticate` なし）。監査（今までの `client_authentication.failed`）は残さない。認証情報があって認証に失敗した要求は今までどおり 401 `invalid_client` |
| F-12 | メタデータ | 署名が有効（`AppState::with_signing_keys` を呼んだ）なら、`introspection_signing_alg_values_supported` が `[signing].algorithms` の順の名前（例 `["ES256","RS256"]`）。署名が無効なら出さない |
| F-13 | 権限のない呼び出し元 | `introspection_allowed = false` のクライアントが JWT を求めても、今までどおり 401 `invalid_client`（JSON）。署名はしない |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 接続の入れ子を作らない | 署名（`SigningKeyService::sign_jwt`。鍵のキャッシュが古いとストアに接続する）は、Introspection の作業単位を捨てた後に行う | §4.4 の手順どおりかをコードレビューで確かめる。application の統合テストが通る |
| N-2 | 互換性 | `NewClient`・`ClientRecord`・domain の `ClientUpdate`・`RegisterClient`・`ClientView` へのフィールド追加、認証情報のない要求の 401 → 400 と、その要求で監査 `client_authentication.failed` を残さなくなることを CHANGELOG の `### Changed` に書き、該当コミット（T1・T2・T3）は `feat(...)!:` にする。`AuthorizationServerMetadata` は `#[non_exhaustive]` なので非破壊 | CHANGELOG と `git log` のレビュー |
| N-3 | 品質ゲート | `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo test --workspace --features pg-tests` が通る | コマンド（pg-tests は Docker 必須） |
| N-4 | 秘密を出さない | JWT のクレームとログに、トークンそのもの・ハッシュ・client secret を含めない。ログに出すのは原因のメッセージ（アルゴリズム名など）だけ | テストで JWT のペイロードのキー集合を確かめる。コードレビュー |

### 2.5 前提と制約

- Rust（ワークスペースの既存の版）。新しい外部クレートは足さない。
- 署名は既存の `SigningKeyService::sign_jwt`（`komainu_jose::jwt::encode`）を使う。鍵の管理・ローテーション・`/jwks` は変えない。
- 判定（どのトークンが有効か、何を返すか）は既存の `TokenService::introspect` と同じものを使い、複製しない。
- 既存の書き方に合わせる: 列の追加は `access_token_signing_alg`（0007）の形、CLI のアルゴリズム指定は `--access-token-signing-alg` の形、署名の失敗は JWT アクセストークン（F-9）と同じく `StoreError::Other` に入れて 500。
- サーバーの既定の `[signing].algorithms` は `["ES256"]`、クライアントの既定は RS256（RFC 9701 §6）なので、既定のままでは JWT を求める要求は F-9 の 500 になる。これは意図した組み合わせで（ユーザー決定）、README・CHANGELOG・getting-started に注意として書く（T5）。
- コミットには `Refs #29` を付ける。

## 3. 全体構成

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| `Client` | `introspection_signed_response_alg` の保持 | `crates/domain/src/client/client.rs` | §4.1 |
| 永続化 | `clients.introspection_signed_response_alg` 列 | `crates/adapter-postgres/`、`crates/testkit/` | §4.2 |
| 管理ユースケース・CLI | 項目の登録・更新・表示 | `crates/application/src/admin/`、`crates/server/src/cli/` | §4.3 |
| トークンユースケース | `Introspection` の JSON 表現、`introspect_jwt`、認証情報なしの 400 | `crates/application/src/token/` | §4.4 |
| HTTP | `Accept` の解釈、JWT の応答、メタデータ | `crates/http/src/introspect.rs`、`crates/http/src/oauth_error.rs`、`crates/http/src/metadata.rs`、`crates/http/src/state.rs` | §4.5、§4.6 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| 署名アルゴリズムの決め方 | クライアントごとの `introspection_signed_response_alg`（既定 RS256） | RFC 9701 §6 のクライアントメタデータそのもの。`access_token_signing_alg` と同じ形で運用者に分かりやすい | サーバー全体で 1 つ（RS256 を選べない場合がある）、`access_token_signing_alg` を流用（意味が混ざる） |
| `aud` | 呼び出し元の client_id | リソースサーバーはクライアントとして登録済みで、追加の登録項目なしに一意に決まる | 登録した Resource URI（列と CLI が増え、#28 の設計を先取りする） |
| 作れないとき | 500 `server_error` | 設定の誤りなので黙って格下げしない。JWT アクセストークンの F-9 と同じ | 406（設定の誤りを利用者の要求の問題に見せる）、JSON に戻す（署名を求めたリソースサーバーに黙って格下げする） |
| 認証情報のない要求 | 400 `invalid_request` | RFC 9701 §5 の Note に文字どおり合わせる。認証を試みて失敗した要求は RFC 6749 §5.2 のとおり 401 のまま | 401 のまま（RFC 7662 とは合うが RFC 9701 の Note と食い違う） |
| JSON 表現の置き場所 | application の `impl Serialize for Introspection` | JSON 応答と JWT のクレームが同じ表現であることを型で保証する | http に残し JWT 用に別に組み立てる（二重管理） |
| `Accept` の解釈 | JWT のメディア範囲が `q=0` 以外で含まれていれば JWT。q による優先度は比べない | JWT を明示したリソースサーバーは JWT を求めていると見なしてよく、規則が単純で予測しやすい | RFC 9110 の q で優先度を比べる（`application/json` と並んだときの扱いが複雑になる） |
| `Vary` ヘッダー | 付けない | 応答は `Cache-Control: no-store` で共有キャッシュに残らない | `Vary: Accept` |
| 暗号化 | しない | `jose` に JWE がなく、新しいクレートを足さない制約がある | JWE の自作 |

### 3.2 主要な流れ

```mermaid
sequenceDiagram
  participant RS as リソースサーバー
  participant H as komainu-http
  participant T as TokenService
  participant K as SigningKeyService
  RS->>H: POST /introspect（Accept: application/token-introspection+jwt）
  H->>H: Accept を解釈（JWT を求める要求）
  H->>T: introspect_jwt(ctx, auth, request)
  T->>T: introspect と同じ判定（作業単位は捨てる）
  T->>K: sign_jwt(client の alg, claims, "token-introspection+jwt")
  K-->>T: JWT / エラー
  T-->>H: Ok(SignedIntrospection) / Err(Server)
  H-->>RS: 200 application/token-introspection+jwt / 500 server_error（JSON）
```

## 4. コンポーネント間の契約

### 4.1 Client（komainu-domain）

- `NewClient`・`ClientRecord` に `pub introspection_signed_response_alg: SigningAlgorithm` を、domain の `ClientUpdate` に `pub introspection_signed_response_alg: Option<SigningAlgorithm>`（`Some` で置き換え）を足す（いずれも `introspection_allowed` の後）。
- `Client` にフィールドとゲッター `pub fn introspection_signed_response_alg(&self) -> SigningAlgorithm` を足し（`introspection_allowed()` の後）、`register`・`update`・`to_record`・`from_record` を対応させる。不変条件は足さない。
- 構造体リテラルで `NewClient`・`ClientRecord` を作っている全箇所に `introspection_signed_response_alg: SigningAlgorithm::Rs256` を、`ClientUpdate` には `None` を足す（`..Default::default()` の箇所は不要）。

### 4.2 永続化

- マイグレーション `crates/adapter-postgres/migrations/0009_client_introspection_signed_response_alg.sql`:

```sql
ALTER TABLE clients
    ADD COLUMN introspection_signed_response_alg text NOT NULL DEFAULT 'RS256'
        CHECK (introspection_signed_response_alg IN ('RS256', 'ES256'));
```

- `crates/adapter-postgres/src/lib.rs` に 0008 と同じ形で登録する（名前 `client_introspection_signed_response_alg`）。`crates/adapter-postgres/src/client.rs` の SELECT・INSERT・UPDATE に列を足す（`introspection_allowed` の後。読み込みは `access_token_signing_alg` と同じく `SigningAlgorithm::from_str` で、失敗は `corrupted("clients.introspection_signed_response_alg")`）。
- `crates/testkit`: メモリのストアとフィクスチャのリテラルに項目を足す。コンフォーマンステスト `crates/testkit/src/conformance/cases.rs` に `client_introspection_signed_response_alg_roundtrip`（`ES256` で保存して読み戻すと `ES256`。更新で `RS256` にして読み戻すと `RS256`）を、`client_introspection_allowed_roundtrip` の直後に足す。
- `crates/testkit/tests/in_memory_conformance.rs` のケース名の配列の `client_introspection_allowed_roundtrip` の直後に足し、テスト名 `twenty_one_cases_with_the_documented_names` を `twenty_two_cases_with_the_documented_names` に直す。`crates/testkit/src/conformance/cases.rs` の `pub(super) static CASES: [StoreCase; 21]` を `[StoreCase; 22]` にする。
- `crates/adapter-postgres/tests/postgres.rs` に、0008 のマイグレーションテスト `migrate_0008_defaults_introspection_allowed_to_false` と同じ形のテスト `migrate_0009_defaults_introspection_signed_response_alg_to_rs256` を足す: 0001〜0008 まで流して行を INSERT し、`migrate` の後に読み込んだクライアントの `introspection_signed_response_alg()` が `RS256`（F-1）。

### 4.3 管理ユースケースと CLI

- `RegisterClient` と `ClientView` に `pub introspection_signed_response_alg: SigningAlgorithm` を足す（`introspection_allowed` の後）。domain へそのまま渡す。`RegisterClient` をリテラルで作っている全箇所に `introspection_signed_response_alg: SigningAlgorithm::Rs256` を足す。`AdminService::update_client` は domain の `ClientUpdate` を受けるので、§4.1 の追加で足りる。
- 登録・更新で、アルゴリズムが `[signing]` で有効かは検査しない（`access_token_signing_alg` の `AccessTokenAlgorithmNotEnabled` に当たるものは作らない）。起動時の警告も足さない。
- `komainu client create`: `#[arg(long, value_parser = ACCESS_TOKEN_ALGS, default_value = "RS256")] introspection_signed_response_alg: String`（オプション名 `--introspection-signed-response-alg`）。
- `komainu client update`: `#[arg(long, value_parser = ACCESS_TOKEN_ALGS)] introspection_signed_response_alg: Option<String>`。
- 値の変換は `--access-token-signing-alg` と同じ（`parse::<SigningAlgorithm>`）。定数 `ACCESS_TOKEN_ALGS` はそのまま共用する（名前は変えない）。
- 出力（`crates/server/src/cli/output.rs`）: JSON に `introspection_signed_response_alg`（`"RS256"` などの文字列）、テキストに `introspection_signed_response_alg: RS256` の 1 行。どちらも `introspection_allowed` の後。

### 4.4 トークンユースケース（komainu-application）

#### `Introspection` の JSON 表現

`crates/application/src/token/request.rs` の `Introspection` に `impl serde::Serialize` を足す。表現は、現在 `crates/http/src/introspect.rs` の `ActiveBody` と `{"active":false}` が作っているものと同じ（[トークン Introspection 設計書 §4.5](../token-introspection/README.md#45-httpkomainu-http) の表）:

- `Inactive` → `{"active":false}`
- `Active(token)` → キーはこの順で、値がないものは出さない: `active`（`true`）、`scope`（`ScopeSet::to_string()`。空なら省く）、`client_id`、`token_type`（`"Bearer"`）、`exp`・`iat`（Unix 秒の整数）、`sub`、`aud`（1 件なら文字列、2 件以上なら配列、0 件なら省く）、`iss`、`jti`（`None` なら省く）

http の `ActiveBody`・`Audience` は消し、JSON の応答は `Json(&introspection)` で作る（F-8）。

#### 公開する型と定数

```rust
/// The `typ` header of a JWT introspection response (RFC 9701 §5).
pub const TOKEN_INTROSPECTION_JWT_TYP: &str = "token-introspection+jwt";

/// The answer of `TokenService::introspect_jwt` (RFC 9701).
#[derive(Debug, Clone)]
pub struct SignedIntrospection {
    /// The same value `introspect` would return; the JWT's `token_introspection` claim is its
    /// JSON form. Kept so the caller can count active and inactive answers.
    pub introspection: Introspection,
    /// The signed JWT (JWS Compact Serialization).
    pub jwt: String,
}
```

`TOKEN_INTROSPECTION_JWT_TYP` と `SignedIntrospection` は `token/mod.rs` の `pub use` と crate ルートから、`Introspection` などと同じく公開する。`IntrospectionError` は変えない。

#### `TokenService` に足す・変えるメソッド

```rust
/// Handles `POST /introspect` with `Accept: application/token-introspection+jwt` (RFC 9701).
/// Same checks and errors as `introspect`; the answer is signed with the calling client's
/// `introspection_signed_response_alg`.
pub async fn introspect_jwt(
    &self,
    ctx: &RequestContext,
    auth: ClientAuthentication,
    request: IntrospectionRequest,
) -> Result<SignedIntrospection, IntrospectionError>;
```

振る舞い:

1. 既存の `introspect` の本体を private メソッド `async fn introspect_for(&self, ctx: &RequestContext, auth: ClientAuthentication, request: IntrospectionRequest) -> Result<(Introspection, Client, OffsetDateTime), IntrospectionError>` に切り出す。`Client` は認証した呼び出し元、`OffsetDateTime` は判定に使った時刻 `now`。`now` は入力の検査（手順 2）の後、`authenticate_client` の前に `self.deps.clock.now()` で 1 回だけ取り、`find_active_access` に渡す（`parse_token` の失敗などで早めに `Inactive` になる経路でも、その `now` を返す）。`introspect` は `.0` を返し、`introspect_jwt` は 3 つとも使う。この private メソッドは作業単位を内部で開いて捨てる（戻ったときには作業単位がない。N-1）。
2. 切り出したメソッドの先頭の検査に、F-11 を足す: `request.duplicated` が空でない、または `request.token` が `None` なら `InvalidRequest`（既存）。次に、`auth` が `ClientAuthentication::None` なら `InvalidRequest`（監査なし。`authenticate_client` を呼ぶ前）。`introspect` にも効く。
3. `introspect_jwt` は判定の後、次で署名する:
   - `self.deps.signing_keys` が `None` → `Err(Server(StoreError::Other("introspection response signing is not configured".into())))`
   - `algorithm = client.introspection_signed_response_alg()`
   - クレームは `Claims { registered: RegisteredClaims { iss: Some(self.own_issuer().to_owned()), aud: Some(Audience::One(client.id().as_inner().to_string())), iat: Some(now), ..Default::default() }, custom: IntrospectionResponseClaims { token_introspection: &introspection } }`。`now` は `introspect_for` が返した時刻。`IntrospectionResponseClaims` は private の `#[derive(Serialize)] struct IntrospectionResponseClaims<'a> { token_introspection: &'a Introspection }`。（`RegisteredClaims` は `Default` を実装している）
   - `service.sign_jwt(algorithm, &claims, Some(TOKEN_INTROSPECTION_JWT_TYP)).await`
   - エラーの写し方: `SigningKeyError::AlgorithmNotEnabled` → `StoreError::Other(format!("introspection response signing algorithm is not enabled: {}", algorithm.as_str()))`、それ以外 → `StoreError::Other(format!("introspection response signing failed: {error}"))`。どちらも `IntrospectionError::Server` に入れる
4. `Ok(SignedIntrospection { introspection, jwt })`。

`introspect` の振る舞いは F-11 以外変えない（JSON の応答・監査・メトリクスとも同じ）。

### 4.5 HTTP（komainu-http）

#### `Accept` の解釈

`crates/http/src/introspect.rs` に private 関数 `fn wants_jwt(headers: &HeaderMap) -> bool` を足す。規則:

- すべての `Accept` ヘッダーの値を対象にする（複数あれば全部）。UTF-8 でない値は無視する。
- 各値を `,` で分け、各要素の前後の空白を除く。要素を `;` で分け、最初の部分（前後の空白を除く）をメディア範囲、残りをパラメータとする。パラメータは `=` で名前と値に分け、それぞれ前後の空白を除く（`=` がないパラメータは無視）。
- メディア範囲が `application/token-introspection+jwt` と ASCII の大文字小文字を区別せずに一致する要素があり、その要素のパラメータに `q` の値が 0（`q=0`、`q=0.0`、`q=0.00`、`q=0.000`。名前は大文字小文字を区別しない、前後の空白は除く）がなければ `true`。`q` の値がこの 4 つ以外（`q=0.0000`、`q=abc`、`q="0"` など）なら 0 とみなさない。`q` 以外のパラメータは無視する。
- それ以外（`Accept` なし、`*/*`、`application/*`、`application/json` など）は `false`。

例: `application/token-introspection+jwt` → `true`、`Application/Token-Introspection+JWT; charset=utf-8` → `true`、`application/json, application/token-introspection+jwt;q=0.5` → `true`、`application/token-introspection+jwt;q=0` → `false`、`application/token-introspection+jwt ; q = 0` → `false`、`application/token-introspection+jwt;q=abc` → `true`、`*/*` → `false`。

#### 応答

- `introspect_inner` は、`IntrospectionRequest` と `ClientAuthentication` を作るまで今までどおり。その後、`wants_jwt(headers)` が `false` なら `state.token.introspect`、`true` なら `state.token.introspect_jwt` を呼ぶ。
- JSON の成功（200）は `Json(&introspection)` と `token_headers()`（F-8）。
- JWT の成功（200）は、本文が `signed.jwt` の文字列、ヘッダーが `Content-Type: application/token-introspection+jwt`（パラメータなし）、`Cache-Control: no-store`、`Pragma: no-cache`。`crates/http/src/oauth_error.rs` の `token_headers()` の隣に、同じ形で `pub(crate) fn token_introspection_jwt_headers()` を足して使う。
- メトリクス: JSON・JWT とも、成功は `signed.introspection`（または `introspection`）が `Active` なら `active`、`Inactive` なら `inactive` で数える。エラーは今までどおり `code()`。
- `Vary` ヘッダーは付けない（§3.1）。
- エラー（400・401・500）は今までどおり `failure()` → `introspection_error_response`（JSON）。500 のログは既存の `tracing::error!(error = %source, "introspection endpoint store error")` のままでよい（`source` に §4.4 のメッセージが入る）。
- F-11 は application が `InvalidRequest` を返すので、HTTP 側の追加の分岐は要らない（`client_authentication` は変更しない）。

### 4.6 メタデータ

`AuthorizationServerMetadata` に次を足す（`introspection_endpoint_auth_signing_alg_values_supported` の後）。

```rust
/// RFC 9701 §7. The `[signing]` algorithms; empty (and omitted) when signing is off.
#[serde(skip_serializing_if = "Vec::is_empty")]
pub introspection_signing_alg_values_supported: Vec<&'static str>,
```

- `AuthorizationServerMetadata::new` は空にする。
- `AppState::with_signing_keys` で、`jwks_uri` と同じく、`service.config().algorithms()` の順に `SigningAlgorithm::as_str()` を並べて入れる（F-12）。
- doc コメントの対応 RFC の一覧に RFC 9701 を足す。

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

### T1. Client の `introspection_signed_response_alg`

- 依存: なし
- 対象: `crates/domain/src/client/client.rs`、および domain の 3 構造体（`NewClient`・`ClientRecord`・`ClientUpdate`）をリテラルで作っている全箇所（testkit の `crates/testkit/src/store.rs`・`crates/testkit/src/conformance/fixtures.rs` などを含む。コンパイルを通すため `SigningAlgorithm::Rs256` / `None` を足すだけ。`register_client` が作る `NewClient` と adapter-postgres の読み込みが作る `ClientRecord` には、T1 では `SigningAlgorithm::Rs256` を仮に入れ、T2 で置き換える）。`RegisterClient`（application）は T2 で扱う
- 内容: §4.1（F-1 の domain 部分）
- 完了条件: 次の単体テストが通り、ワークスペース全体がコンパイルできる
  - `introspection_signed_response_alg = ES256` で `register` でき、ゲッターが `ES256`
  - `update` で `Some(RS256)` に変えられ、`None` なら変わらない
  - `to_record` → `from_record` で値が保たれる
- 検証: `cargo test -p komainu-domain`、`cargo build --workspace --all-targets --features pg-tests`

### T2. 永続化・管理 API・CLI

- 依存: T1
- 対象: `crates/adapter-postgres/migrations/0009_client_introspection_signed_response_alg.sql`（新規）、`crates/adapter-postgres/src/lib.rs`、`crates/adapter-postgres/src/client.rs`、`crates/adapter-postgres/tests/postgres.rs`、`crates/testkit/src/`、`crates/testkit/tests/in_memory_conformance.rs`、`crates/application/src/admin/mod.rs`、`crates/application/tests/admin.rs`、`RegisterClient` をリテラルで作っている全箇所（`crates/komainu/examples/`・`crates/komainu/tests/`・`crates/http/tests/`・`crates/application/tests/`・`crates/adapter-postgres/tests/` を含む）、`crates/server/src/cli/client.rs`、`crates/server/src/cli/output.rs`、`crates/server/tests/cli.rs`
- 内容: §4.2、§4.3（F-1、F-2、N-2）
- 完了条件:
  - testkit のコンフォーマンステスト（メモリと PostgreSQL の両方）で §4.2 の往復が同じ。ケース名の配列のテストが新しい名前で通る
  - PostgreSQL のマイグレーションテスト（§4.2）で、既存の行が `RS256` になる
  - application の統合テスト: `ES256` で登録し `get_client` で `ES256` を読み戻せる。`[signing]` なしの環境でも登録が成功する（検査しない）。`update` で `RS256` に変えられる
  - CLI のテスト（既存の形に合わせる）: `create --introspection-signed-response-alg ES256` の出力（JSON とテキスト）に `ES256` が出る。指定しなければ `RS256`。`update --introspection-signed-response-alg RS256` で `RS256` になる。`--introspection-signed-response-alg HS256` は終了コード 2
- 検証: `cargo build --workspace --all-targets --features pg-tests`、`cargo test -p komainu-application --test admin`、`cargo test -p komainu-testkit`、`cargo test -p komainu-adapter-postgres --features pg-tests`、`cargo test -p komainu-server --features pg-tests --test cli`（Docker 必須）

### T3. `Introspection` の JSON 表現と `TokenService::introspect_jwt`

- 依存: T2
- 対象: `crates/application/src/token/mod.rs`、`crates/application/src/token/request.rs`、`crates/application/src/lib.rs`（公開の追加）、`crates/application/tests/introspection.rs`、`crates/http/src/introspect.rs`（`ActiveBody`・`Audience` を消して `Json(&introspection)` にする。JSON の応答が変わらないことは既存の http テストで確かめる）
- 内容: §4.4（F-4〜F-7、F-9、F-11、F-13、N-1、N-4）
- 完了条件:
  - 単体テスト（`request.rs`）: `Inactive` が `{"active":false}`。`Active` で scope 空・audience 0 件・`jti` なし のとき `scope`・`aud`・`jti` がない。audience 1 件で `aud` が文字列、2 件で配列。キーの順が §4.4 のとおり（`serde_json::to_string` の文字列で比べる）
  - 統合テスト（`introspection.rs`、署名あり環境は `crates/application/tests/jwt_access_token.rs` の `signing_env` と同じ作り方。`algorithms` は `[ES256, RS256]`）:
    - 既定（RS256）の Introspector が有効なトークンを `introspect_jwt` すると、JWT のヘッダーが `alg = RS256`・`typ = token-introspection+jwt`・`kid` あり。`SigningKeyService` の公開鍵で `komainu_jose::jws::verify`（`VerifyOptions` で `typ = token-introspection+jwt` を要求）が成功する（`jwt::decode` は `exp` を必須とするので使わない）。ペイロードのキーがちょうど `iss`・`aud`・`iat`・`token_introspection` で、`aud` が呼び出し元の client_id の文字列、`iss` が issuer、`token_introspection` が同じトークンの `introspect` の結果を `serde_json::to_value` したものと等しい。`signed.introspection` も `introspect` の結果と等しい
    - `ES256` の Introspector: `alg = ES256`
    - 未発行のトークン: `token_introspection` が `{"active":false}`、`signed.introspection` が `Inactive`
    - `algorithms = [ES256]` だけの環境で RS256 の Introspector: `Err(Server(_))` で、メッセージに `not enabled` と `RS256` を含む。トークンが未発行でも同じ
    - 署名なしの環境（`signing_keys` が `None`）: `Err(Server(_))` で、メッセージに `not configured` を含む
    - `introspection_allowed = false` のクライアント: `InvalidClient`（署名なしの環境でも 500 にならない）
    - `ClientAuthentication::None`: `introspect` と `introspect_jwt` のどちらも `InvalidRequest`。監査の件数が変わらない
    - 既存の `introspect` のテストがすべて通る（認証情報なしを 401 と期待していたテストがあれば `InvalidRequest` に直す）
- 検証: `cargo test -p komainu-application`、`cargo test -p komainu-http --test introspect`

### T4. `Accept` の解釈・JWT の応答・メタデータ

- 依存: T3
- 対象: `crates/http/src/introspect.rs`、`crates/http/src/oauth_error.rs`、`crates/http/src/metadata.rs`、`crates/http/src/state.rs`、`crates/http/tests/introspect.rs`、`crates/http/tests/jwks.rs`（署名ありのメタデータのテスト `metadata_has_jwks_uri_with_signing_keys` の隣に足す。`signing_harness` は `signing_env()` を使うので、`algorithms = [ES256, RS256]` の版は `signing_env` と同じ作り方で `SigningConfig` の algorithms だけ変えたヘルパーを足す）、`crates/http/tests/metadata.rs`（署名なしでは期待 JSON が変わらないことを既存テストで確かめる。変更不要のはず）
- 内容: §4.5、§4.6（F-3、F-8〜F-13）
- 完了条件:
  - 単体テスト（`introspect.rs` の `wants_jwt`）: §4.5 の例のとおり。加えて、`Accept` が 2 つのヘッダーに分かれていて 2 つ目に JWT がある → `true`、`application/token-introspection+jwt;Q=0.000` → `false`
  - 統合テスト（`crates/http/tests/introspect.rs`、署名は既存の `jwt_token_has_string_aud_and_jti` と同じく `with_signing_keys` で有効にし、`algorithms` に RS256 を含める）:
    - 既存の `jwt_accept_header_still_gets_json` を置き換え: `Accept: application/token-introspection+jwt` で 200、`Content-Type` が `application/token-introspection+jwt`（完全一致）、`Cache-Control: no-store`、`Pragma: no-cache`。本文を `.` で 3 つに分け、ヘッダー（base64url を復号した JSON）の `typ`、ペイロードの `aud`・`token_introspection.active = true` を確かめる（署名の検証は T3 で済んでいるので不要）
    - 未発行のトークンで JWT: 200 で `token_introspection` が `{"active":false}`
    - `Accept: */*`・`application/json`・なし: 今までどおりの JSON（F-8）
    - 署名なしのハーネスで JWT を求める: 500、`error = server_error`、`Content-Type: application/json;charset=UTF-8`
    - `introspection_allowed = false` のクライアントが JWT を求める: 401 `invalid_client`（JSON）
    - 認証情報なし（`Authorization` なし、本文は `token` だけ）: JSON でも JWT でも 400 `invalid_request`、`WWW-Authenticate` がない
    - `Authorization: Bearer xxx` だけ（本文は `token` だけ）: 400 `invalid_request`
    - 本文が `token=x&client_id=&client_secret=` だけ: 400 `invalid_request`
    - 不正な Basic（パスワード違い）は今までどおり 401
  - メタデータ: 署名なしでは `introspection_signing_alg_values_supported` がない。`with_signing_keys` の後は `[signing].algorithms` の順の配列（`algorithms = [ES256, RS256]` で `["ES256","RS256"]`）
- 検証: `cargo test -p komainu-http`、`cargo test --workspace --features pg-tests`（Docker 必須）

### T5. ドキュメント

- 依存: T4
- 対象: `README.md`、`CHANGELOG.md`、`docs/getting-started.md`、`docs/security/rfc9701.md`（新規）、`docs/security/rfc7662.md`、`docs/design/authorization-server/README.md`、`docs/design/authorization-server/domain.md`、`docs/design/authorization-server/application.md`、`docs/design/authorization-server/adapters.md`、`docs/design/authorization-server/server.md`、`docs/design/authorization-server/http.md`、`docs/design/token-introspection/README.md`、本書
- 内容:
  - `docs/security/rfc9701.md`: `docs/security/rfc7662.md` と同じ形（英語、冒頭の説明・`Checked on`・`Design notes` へのリンク・`See also`、`Status` の凡例、表 `| Section | Requirement | Status | Notes |`）。少なくとも次の行（Section 列は「§n 節タイトル」。節タイトルは §3 Resource Server Management、§4 Requesting a JWT Response、§5 JWT Response、§6 Client Metadata、§7 Authorization Server Metadata、§8.1 Cross-JWT Confusion、§8.2 Token Data Leakage、§9 Privacy Considerations）: §4 `Accept: application/token-introspection+jwt` で JWT を求める（`Met`。解釈の規則を Notes に）/ §5 `Content-Type: application/token-introspection+jwt`（`Met`）/ §5 `typ` が `token-introspection+jwt`（`Met`）/ §5 `iss`・`aud`・`iat`（`Met`。`aud` は呼び出し元の client_id）/ §5 `token_introspection` が RFC 7662 の応答（`Met`。無効なら `active: false` だけ）/ §5 `sub`・`exp` を入れない（`Met`）/ §5 呼び出し元向けでないトークンは `active: false`（`Gap (#28)`）/ §5 `scope` の絞り込み（`Gap (#28)`）/ §5 Note 認証なしの要求を 400 で拒否（`Met`）/ §5 署名（`Met`）・暗号化（`Not implemented`）/ §6 `introspection_signed_response_alg`（`Met`。既定 RS256、管理 API と CLI で設定。動的登録はない）/ §6 `introspection_encrypted_response_alg`・`_enc`（`Not implemented`）/ §7 `introspection_signing_alg_values_supported`（`Met`）/ §7 暗号化のメタデータ（`Not implemented`）/ §8.1 `typ` による取り違えの防止（`Met`。リソースサーバーが `typ` を確かめること）/ §8.2 TLS（`Not applicable`。運用者の責任）と呼び出し元の認証（`Met`）/ §9 プライバシー（`Met`。`username` を返さない）/ §3 リソースサーバーの認可（`Met`。`introspection_allowed`）。JWT を作れないときの 500 を Notes に
  - `docs/security/rfc7662.md`: 最後の行「JWT form of the response (RFC 9701)」を `Met` にして `rfc9701.md` へリンクする。§2.3 か認証の行の Notes に「認証情報のない要求は RFC 9701 §5 に合わせて 400 で、監査を残さない」を足す。`See also` に `rfc9701.md` を足す
  - README（英語）: Introspection の項の「RFC 9701 は未対応」を、対応したこと（`Accept: application/token-introspection+jwt`、`introspection_signed_response_alg`（既定 RS256 なので `[signing].algorithms` に RS256 が要る）、暗号化なし、audience の制限は #28）に置き換える。メタデータの説明に `introspection_signing_alg_values_supported` を足す。チェックリストへのリンクを他のチェックリストの隣に足す
  - CHANGELOG の `[Unreleased]`: `### Added` に JWT 形式の応答、`TokenService::introspect_jwt`・`SignedIntrospection`・`TOKEN_INTROSPECTION_JWT_TYP`、`impl Serialize for Introspection`、`introspection_signed_response_alg`、マイグレーション `0009`、CLI のオプション、メタデータの項目、チェックリスト、コンフォーマンスケース。`### Changed` に N-2 の構造体の変更（`introspection_signed_response_alg: SigningAlgorithm::Rs256` を足せばよいこと）、認証情報のない `/introspect` が 401 から 400 になり監査 `client_authentication.failed` を残さなくなったこと、外部のストアアダプターが新しい列を保存して読む必要があること。既存の「`Accept: application/token-introspection+jwt` は無視される」旨の記述は消す
  - getting-started の「Token introspection」の節に、JWT の応答の取り方を足す: ①`[signing].algorithms` にクライアントのアルゴリズム（既定 RS256）を入れる、または `--introspection-signed-response-alg ES256` で登録する ②`curl -H 'Accept: application/token-introspection+jwt' ...` の例 ③`GET /jwks` の鍵で署名を検証し、`typ`・`iss`・`aud`（自分の client_id）・`iat` を確かめること。`exp` がないので、JWT アクセストークン用の検証器（`exp` を必須とするもの）はそのまま使えないこと ④作れないときは 500 になり、既定の `[signing].algorithms = ["ES256"]` とクライアントの既定 RS256 の組み合わせでは必ず 500 になること
  - 認可サーバー設計書: README のロードマップに本書の行を「次のリリースで実装済み（Unreleased）」で足す。domain.md に `introspection_signed_response_alg` を、application.md に `introspect_jwt` を、adapters.md にマイグレーション 0009 を、server.md に CLI のオプションを、http.md の `/introspect` に `Accept` と JWT の応答を書き添える
  - `docs/design/token-introspection/README.md`: 「やらないこと」の RFC 9701 の行に本書へのリンクと「本書で実装」の旨を、F-8 の認証失敗の説明に「認証情報なしの要求は本書 F-11 で 400 に変わった」旨の注記を足す（それ以外は書き換えない）
  - 本書の状態を「実装済み」にする
- 完了条件: 上の項目がドキュメントにあり、N-3 の品質ゲートが通る
- 検証: 目視、`grep -o '](\.\./[^)]*)' docs/security/rfc9701.md` で出たパスが存在すること、N-3 のコマンド

## 7. 未決事項

なし。
