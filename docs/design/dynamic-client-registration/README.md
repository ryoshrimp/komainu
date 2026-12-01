# 動的クライアント登録（RFC 7591 / 7592）設計書

- 状態: 実装済み
- 最終更新: 2026-11-30
- 関連: [Issue #30](https://github.com/ryoshrimp/komainu/issues/30)、[RFC 7591](https://www.rfc-editor.org/rfc/rfc7591)（Dynamic Client Registration）、[RFC 7592](https://www.rfc-editor.org/rfc/rfc7592)（Dynamic Client Registration Management）、[RFC 9700 §4.11.2](https://www.rfc-editor.org/rfc/rfc9700#section-4.11.2)（認可サーバーのオープンリダイレクタ）、[RFC 8414 §2](https://www.rfc-editor.org/rfc/rfc8414#section-2)（`registration_endpoint`）、[Bearer トークンヘルパー設計書](../bearer-token/README.md)、[認可サーバー設計書](../authorization-server/README.md)、[JWT Bearer アサーション設計書](../assertion/README.md)

## 1. 概要

クライアントが HTTP で自分を登録し（RFC 7591）、登録した内容を読み・書き換え・削除できる（RFC 7592）ようにする。今は管理者が CLI かライブラリ API（`AdminService::register_client`）で登録するしかない。MCP クライアントのように、事前の取り決めなしにつながってくるクライアントを受け入れるのが主な目的である。

- `POST /register` で登録する。誰に許すかは設定で `disabled`（既定。エンドポイントを出さない）、`initial_access_token`、`open` から選ぶ。
- 登録の応答に `registration_access_token`（RAT）と `registration_client_uri`（`/register/{client_id}`）を入れる。クライアントはこの RAT で `GET` / `PUT` / `DELETE /register/{client_id}` を呼ぶ。RAT は `PUT` のたびに作り直す。
- 初期アクセストークンは DB にハッシュだけを保存し、CLI で発行・一覧・失効する。
- RFC 7591 §2 のメタデータを全部受け付けて保存し、返す。言語タグ付きの値（`client_name#ja` など）も扱う。`skip_consent` などの特権的な項目はクライアントからは決められない。
- `software_statement` は、信頼する発行者（既存の TrustedIssuer）の鍵で検証し、中の値をリクエストの値より優先する。
- `DELETE` は論理削除（状態 `deleted`。戻せない）とし、グラントを失効させる。`purge_grace` が過ぎたら関連する行ごと物理削除する。
- 一定期間使われなかった動的クライアントを、cleanup が自動で論理削除する。
- 同意画面で、動的に登録したクライアントには「管理者が確認していないアプリ」の表示とリダイレクト先のホストを出す。
- 前提として、RFC 9700 §4.11.2 の Gap を直す。`/authorize` のリダイレクトできるエラーは、ログインしていなければいったん保留し、ログインの後でクライアントへ返す。動的クライアントの場合は、ログインの有無に関係なく、リダイレクトの前に確認画面（「未確認のアプリ・{host} へ移動します」と続行ボタン）を挟む。自己申告のリダイレクト URI は、ログインしても信頼できるようにはならないためである。

## 2. 要件

### 2.1 利用者と目的

| 利用者 | 目的 |
|---|---|
| MCP クライアントなど、事前登録なしにつながるクライアント | `open` の AS に自分を登録し、そのまま認可コードフローを始める |
| 組織内で配布するアプリの開発者 | 管理者からもらった初期アクセストークンで、自分のクライアントを登録・更新する |
| ソフトウェア発行者（ストア、配布元） | 署名した software statement で、登録内容（名前、リダイレクト URI など）を保証する |
| komainu の運用者 | 登録の可否と範囲を設定で決め、CLI で初期アクセストークンと動的クライアントを管理する |
| エンドユーザー | 同意画面で、確認されていないアプリかどうかとリダイレクト先を見て判断する |

### 2.2 スコープ

やること:

- RFC 9700 §4.11.2 の修正（保留したエラー `DeferredAuthorizationError`）
- クライアントの登録元（`admin` / `dynamic`）、状態 `deleted`、RFC 7591 のメタデータ、RAT のハッシュ、最初に使われた時刻の追加
- 初期アクセストークン（ドメイン、保存、管理 API、CLI）
- 管理者による論理削除（`AdminService::delete_client`、CLI `client delete`）と、削除したクライアントの物理削除
- 登録サービス `RegistrationService`（登録、読み取り、更新、削除）と、その検証規則
- software statement の検証（TrustedIssuer に `software_statements_allowed` を追加）
- HTTP エンドポイント `POST /register`、`GET/PUT/DELETE /register/{client_id}`、メタデータの `registration_endpoint`
- ファサード `komainu` と `komainu-server` の配線、設定 `[registration]`
- 未使用の動的クライアントの自動削除
- 同意画面・ログイン画面での「未確認」表示とリダイレクト先ホスト
- ドキュメント（チェックリスト `docs/security/rfc7591.md` と `docs/security/rfc7592.md` の新規作成、`docs/security/rfc9700.md` の更新など）

やらないこと:

- RFC 9728（Protected Resource Metadata）の配信と Client ID Metadata Document。#30 の残りとして別の PR で扱う。RFC 9728 は[設計書](../protected-resource-metadata/README.md)、Client ID Metadata Document は[設計書](../client-id-metadata-document/README.md)で実装した
- プロセス内のレート制限。前段のリバースプロキシに任せ、その旨を文書に書く
- クライアントが `client_id` を選ぶこと、`client_secret` の有効期限（常に `client_secret_expires_at = 0`）
- 動的登録での `urn:ietf:params:oauth:grant-type:jwt-bearer`（発行者との紐付けは管理者の仕事なので）
- ロゴなどの画像の取得・表示（同意画面に出さない）
- OpenID Connect Dynamic Client Registration 固有の項目（`id_token_signed_response_alg` など）

### 2.3 機能要件

| ID | 要件 |
|---|---|
| F-1 | `/authorize` のリダイレクトできるエラーは、管理者登録のクライアントでは、有効なログインセッションがあるときだけすぐにリダイレクトする。ないときはエラーを保留してログイン画面を出し、ログインに成功した後で、同じエラーをクライアントへリダイレクトする |
| F-1a | 動的クライアントのリダイレクトできるエラーは、セッションの有無に関係なく保留し、（ログインの後で）確認画面を出す。利用者が続行を押したときだけクライアントへリダイレクトする。同意画面で利用者が拒否した `access_denied` は、同意画面で既に未確認の表示を見ているので確認画面を挟まない |
| F-2 | 設定 `registration.mode = disabled` のとき、`/register` と `/register/{client_id}` は 404 で、メタデータに `registration_endpoint` を出さない |
| F-3 | `mode = initial_access_token` のとき、`POST /register` は有効な初期アクセストークン（`Authorization: Bearer`）を要求する。ないときは 401 と `error` なしの `WWW-Authenticate: Bearer`、無効なら 401 `invalid_token` |
| F-4 | `mode = open` のとき、`POST /register` は認証なしで登録する |
| F-5 | 登録に成功すると 201 で、`client_id`、`client_id_issued_at`、（シークレット方式なら）`client_secret` と `client_secret_expires_at = 0`、`registration_access_token`、`registration_client_uri`、登録された全メタデータを返す |
| F-6 | メタデータが不正なら 400 `invalid_client_metadata`、リダイレクト URI が不正なら 400 `invalid_redirect_uri`、software statement が不正なら 400 `invalid_software_statement`、発行者が信頼されていなければ 400 `unapproved_software_statement` を返す |
| F-7 | `GET /register/{client_id}` は、正しい RAT のとき現在の登録内容を 200 で返す。RAT は作り直さず、受け取ったものをそのまま返す |
| F-8 | `PUT /register/{client_id}` は、正しい RAT のとき登録内容を丸ごと置き換え、新しい RAT を入れて 200 で返す。古い RAT はすぐに使えなくなる |
| F-9 | `DELETE /register/{client_id}` は、正しい RAT のときクライアントを論理削除し、有効なグラントをすべて失効させて 204 を返す |
| F-10 | 7592 のエンドポイントは、RAT が無効、`client_id` と RAT が一致しない、クライアントが `deleted` か `disabled`、管理者が登録したクライアント、のどれでも 401 `invalid_token` を返す（RAT がないときは `error` なしの `Bearer`） |
| F-11 | 管理者は CLI で初期アクセストークンを発行（ラベル、任意の期限と使用回数上限）・一覧・失効できる。平文のトークンは発行時に一度だけ表示する |
| F-12 | 管理者は CLI で、どの登録元のクライアントも論理削除できる。`deleted` のクライアントは更新・有効化・シークレット再発行ができない |
| F-13 | `deleted` になってから `purge_grace` を過ぎたクライアントは、関連するグラント・トークン・同意・認可要求ごと物理削除される。監査ログは残る |
| F-14 | `registration.unused_client_ttl` が設定されているとき、作られてからその時間がたっても一度も使われていない（認可コードもトークンも発行されていない）動的クライアントを、cleanup が論理削除する |
| F-15 | software statement は、`iss` が有効で `software_statements_allowed` の TrustedIssuer の JWKS で署名を確かめる。中の値はリクエストの同じ項目より優先し、元の JWT をそのまま応答に含める |
| F-16 | `registration.require_software_statement = true` のとき、software statement がない登録は 400 `invalid_software_statement` |
| F-17 | 同意画面とログイン画面で、動的クライアントには「管理者が確認していないアプリ」の表示と、使われるリダイレクト URI のホストを出す |
| F-18 | 管理者の CLI `client list` / `client show` に登録元と状態 `deleted` を出す |

### 2.4 非機能要件

| ID | 要件 |
|---|---|
| N-1 | 初期アクセストークン、RAT、クライアントシークレットは平文で保存しない（既存の `TokenHash` と同じ SHA-256 ハッシュ）。ログと監査ログにも平文を出さない |
| N-2 | 登録・更新・削除・初期アクセストークンの発行と失効は、すべて監査ログに残す（主体は `Client` / `Admin` / `System`） |
| N-3 | 登録系の応答には `Cache-Control: no-store` と `Pragma: no-cache` を付ける |
| N-4 | 動的登録でも、リダイレクト URI の検証は管理者登録と同じ `Client` の不変条件で行う（別の検証を作らない） |
| N-5 | 新しい外部依存を足さない |
| N-6 | 既存の品質ゲートを通す: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo test --workspace --features pg-tests`、`python3 -m unittest discover -s scripts -p 'test_*.py'`。Docker がない環境では `pg-tests` を外して実行し、その旨を報告する |
| N-7 | rustdoc とコード内コメントは英語で書く |
| N-8 | リクエストボディは 64 KiB まで（超えたら 413）。software statement の JWT は 16 KiB まで |

### 2.5 前提と制約

- 次の破壊的変更がある。CHANGELOG の `### Changed` に書き、該当するタスクのコミットは `feat(<範囲>)!:` にする。
  - 値の追加: `ClientStatus::Deleted`、`RevocationReason::ClientDeleted`、`ClientEvent::Deleted`、`AdminError::ClientDeleted`、`ApplicationConfigError` の新しい値、`AuthorizeOutcome::ErrorRedirectConfirmation`
  - 項目の追加: `ClientRecord`、`NewTrustedIssuer`、`TrustedIssuerUpdate`、`TrustedIssuerRecord`、`ConsentPrompt`、`LoginFormView`、`PurgeCounts`、`PurgeReport`、`ClientView`
  - 戻り値の変更: `Client::disable` / `Client::enable` が `Result<(), DomainError>` を返す
  - trait へのメソッドの追加: `UnitOfWork`、`ClientRepository`、`PurgeRepository`（外部の保存の実装者に影響）。`Screens` には既定の実装付きでメソッドを足す（影響なし）
- `ApplicationConfig`、`AuthorizationServerMetadata`、画面のコンテキスト型は `#[non_exhaustive]` なので、項目の追加は破壊的変更ではない。
- `client_id` は今と同じ UUID v7。管理者登録と動的登録の `client_id` は同じ空間で重ならない。
- DB は PostgreSQL。マイグレーションは `0011` から始まる。
- RAT の検証には `komainu-bearer` の低レベル部品（`bearer_from_headers`、`Challenge`）を使う。`BearerLayer` は使わない（AS 自身のエンドポイントで、audience を持たないため）。

## 3. 全体構成

```mermaid
flowchart LR
  C[クライアント] -->|POST /register| H[komainu-http registration.rs]
  C -->|GET/PUT/DELETE /register/:id| H
  H --> R[RegistrationService]
  R --> V[メタデータ検証 validate.rs]
  R --> S[SSA 検証 software_statement.rs]
  S --> TI[(trusted_issuers)]
  R --> D[domain Client / InitialAccessToken]
  R --> DB[(clients / initial_access_tokens / grants)]
  A[CLI / AdminService] --> D
  M[MaintenanceService cleanup] --> DB
  U[ブラウザ] -->|/authorize| AZ[AuthorizationService]
  AZ --> DE[(deferred_authorization_errors)]
```

- ドメイン（`komainu-domain`）: `Client` に登録元・メタデータ・RAT ハッシュ・`first_used_at`・`deleted_at` を足す。`InitialAccessToken` と `DeferredAuthorizationError` を新しく作る。
- アプリケーション（`komainu-application`）: 新しいモジュール `registration`（`RegistrationService`、検証、SSA）。`admin` に初期アクセストークンと削除を足す。`authorization` で §4.11.2 を直す。`maintenance` に未使用クライアントの削除と削除済みクライアントの物理削除を足す。
- HTTP（`komainu-http`）: 新しいモジュール `registration.rs`。
- 保存（`komainu-adapter-postgres`、`komainu-testkit`）: 新しいテーブル 2 つと列の追加。
- 配線（`komainu`、`komainu-server`）: ファサードに `registration`、サーバーの設定に `[registration]`、CLI に `access-token` と `client delete`。

### 3.1 技術選定

| 項目 | 選択 | 理由 |
|---|---|---|
| メタデータの保存 | `clients.registration_metadata jsonb` | RFC 7591 の項目は多く、言語タグ付きの値もある。検索に使わないので列に分けない。既存の列と重なる項目（`redirect_uris` など）は既存の列だけに持ち、jsonb には入れない |
| RAT の保存 | `clients.registration_token_hash bytea UNIQUE NULL` | クライアントにつき 1 つで、PUT で入れ替えるだけなので別テーブルは要らない |
| 初期アクセストークン | 新しいテーブル `initial_access_tokens` | 発行・失効・使用回数を管理者が独立に扱う |
| §4.11.2 の保留 | 新しいテーブル `deferred_authorization_errors` | `AuthorizationRequest` は PKCE などが必須で、エラーの要求を表せない。ID は `AuthorizationRequestId` と同じ空間にし、ログイン画面の URL をそのまま使う |
| SSA の署名検証 | 既存の `komainu-jose` と、JWT Bearer アサーションと同じ許可アルゴリズム | 新しい依存を足さない。TrustedIssuer の静的 JWKS をそのまま使う |
| RAT の取り出し | `komainu_bearer::bearer_from_headers` | Bearer 設計書で約束した使い方 |

### 3.2 主要な流れ

**登録（`open`）**

1. `POST /register` に JSON。`Content-Type` が `application/json` でなければ 400 `invalid_client_metadata`。
2. `RegistrationService::register` が、モードと初期アクセストークンを確かめる（`initial_access_token` なら、トークンを `find_for_update` して `consume`）。
3. software statement があれば検証して、中の値でリクエストを上書きする。
4. メタデータを検証して `NewClient` と `RegistrationMetadata` を作る（§5.4）。
5. `client_id`（UUID v7）、シークレット（シークレット方式のとき）、RAT を作り、`Client::register_dynamic` で集約を作って保存する。監査 `client.registered`（主体 `Client`）。
6. 201 で応答する。

**更新（`PUT`）**

1. `Authorization: Bearer <RAT>` を取り出し、ハッシュで `find_by_registration_token_for_update` する。パスの `client_id` と一致し、`dynamic` かつ `active` でなければ 401。
2. ボディの `client_id` がない、またはパスと一致しなければ 400 `invalid_client_metadata`（RFC 7592 §2.2 の MUST）。`registration_access_token`、`registration_client_uri`、`client_secret_expires_at`、`client_id_issued_at` は無視する（`read` の応答をそのまま送り返すクライアントとつながるようにするため）。`client_secret` があり、今のシークレットと一致しなければ 400 `invalid_client_metadata`。
3. 登録と同じ検証をして、`Client::replace_registration` で丸ごと置き換える（省略した項目は既定値に戻る）。認証方式の系統（public の `none`、シークレット方式の `client_secret_basic` / `client_secret_post`、鍵方式の `private_key_jwt`）をまたぐ変更は 400 `invalid_client_metadata`。系統内の変更（basic ⇔ post）は許す。
4. 新しい RAT を作ってハッシュを保存する。監査 `client.updated`（主体 `Client`）。200 で応答する。

**§4.11.2 のエラー保留**

1. `start` がリダイレクトできるエラーを見つけたとき、`session_subject` で有効なセッションがあれば今までどおりリダイレクトする。
2. なければ `DeferredAuthorizationError` を作り（ID、クライアント、リダイレクト URI、`state`、エラーコード、説明、CSRF のハッシュ、期限）、`LoginRequired { request_id }` を返す。
3. ログイン画面の表示（`login_form`）とログイン（`login`）は、ID が保留エラーなら、そのクライアント名と CSRF を使う。
4. `resume` は、ID が保留エラーで、有効なセッションがあれば、行を消してエラーへリダイレクトする（`iss` と `state` を付ける）。
5. 動的クライアント（T7 で入れる）: `start` はセッションがあっても保留エラーを作る。`resume`（またはセッションがあるときの `start`）は `ErrorRedirectConfirmation { request_id }` を返し、確認画面を出す。利用者が `POST /authorize/error-redirect`（`request_id` と CSRF）で続行すると、行を消してエラーへリダイレクトする。

## 4. コンポーネント間の契約

型名・関数名はこの章のとおりに実装する。ここにない private な補助関数は自由に足してよい。

### 4.1 ドメイン: 保留エラー（§4.11.2）

`crates/domain/src/authorization/deferred_error.rs`（`crates/domain/src/authorization/mod.rs` から再エクスポート）。

```rust
/// A redirectable authorization error held until the user signs in (RFC 9700 §4.11.2).
#[derive(Debug, Clone)]
pub struct NewDeferredAuthorizationError {
    pub id: AuthorizationRequestId,
    pub client_id: ClientId,
    pub redirect_uri: RedirectUri,
    pub state: Option<State>,
    /// `error` parameter value, e.g. "invalid_scope".
    pub error: String,
    pub error_description: String,
    pub csrf_token_hash: TokenHash,
}

#[derive(Debug, Clone)]
pub struct DeferredAuthorizationError { /* private fields */ }

impl DeferredAuthorizationError {
    pub fn create(new: NewDeferredAuthorizationError, now: OffsetDateTime, ttl: Duration) -> Self;
    pub fn id(&self) -> AuthorizationRequestId;
    pub fn client_id(&self) -> &ClientId;
    pub fn redirect_uri(&self) -> &RedirectUri;
    pub fn state(&self) -> Option<&State>;
    pub fn error(&self) -> &str;
    pub fn error_description(&self) -> &str;
    pub fn verify_csrf(&self, token: &OpaqueToken) -> bool;
    pub fn is_expired(&self, now: OffsetDateTime) -> bool;
    pub fn expires_at(&self) -> OffsetDateTime;
    pub fn to_record(&self) -> DeferredAuthorizationErrorRecord;
    /// Does not validate, like the other aggregates (the adapter trusts DB constraints).
    pub fn from_record(record: DeferredAuthorizationErrorRecord) -> Self;
}
```

- `ttl` は `ApplicationConfig` の認可要求の TTL と同じ値を使う。`DeferredAuthorizationErrorRecord` は全項目 `pub` の記録型（他の集約の `*Record` と同じ作り）。
- `verify_csrf` は `AuthorizationRequest::verify_csrf` と同じく定数時間で比べる。

### 4.2 ドメイン: クライアントの拡張

`crates/domain/src/client/client.rs`。

```rust
pub enum ClientStatus { Active, Disabled, Deleted }      // "deleted" を追加

pub enum ClientOrigin { Admin, Dynamic }                 // as_str: "admin" / "dynamic"

/// Human-readable value with optional language-tagged variants (RFC 7591 §2.2).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Localized<T> {
    /// Value of the member without a language tag.
    pub default: Option<T>,
    /// Values keyed by the BCP 47 tag, lower-cased (see `LanguageTag`).
    pub tagged: BTreeMap<LanguageTag, T>,
}

/// BCP 47 language tag: 1..=35 ASCII alphanumerics and '-', not starting or ending with '-'.
/// Stored lower-cased; `PartialEq`, `Eq` and `Ord` therefore compare case-insensitively.
/// Serialized as a plain string; deserialization goes through `try_new`.
pub struct LanguageTag(String);                          // try_new, as_str; Debug, Clone, Hash, PartialEq, Eq, PartialOrd, Ord

// IssuerId（既存）にも、文字列としての Serialize / Deserialize（デシリアライズは `try_new` を通す）を手で実装して足す。

/// RFC 7591 metadata that has no dedicated column. Stored as JSON.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RegistrationMetadata {
    pub client_name: Localized<String>,     // default は常に None（既定の名前は name 列だけに持つ）
    pub client_uri: Localized<HttpsUrl>,
    pub logo_uri: Localized<HttpsUrl>,
    pub tos_uri: Localized<HttpsUrl>,
    pub policy_uri: Localized<HttpsUrl>,
    pub contacts: Vec<String>,              // 0..=10, 各 1..=320 文字
    pub software_id: Option<String>,        // 1..=255 文字
    pub software_version: Option<String>,   // 1..=255 文字
    /// The software statement as received, returned unmodified (RFC 7591 §3.2.1).
    pub software_statement: Option<String>,
    /// `iss` of the verified software statement.
    pub software_statement_issuer: Option<IssuerId>,
}

/// Absolute `https` URL of at most 2000 bytes, without a fragment.
pub struct HttpsUrl(String);                             // try_new, as_str, Serialize/Deserialize は文字列

pub struct DynamicRegistration {
    pub metadata: RegistrationMetadata,
    pub registration_token_hash: TokenHash,
}

impl Client {
    pub fn register_dynamic(new: NewClient, secret_hash: Option<TokenHash>,
        registration: DynamicRegistration, now: OffsetDateTime) -> Result<Self, DomainError>;
    /// RFC 7592 PUT. Replaces every field of `new` except `id` (must equal the current id).
    /// Secret, origin and `created_at` are kept. `keys: None` removes the keys.
    pub fn replace_registration(&mut self, new: NewClient,
        registration: DynamicRegistration, now: OffsetDateTime) -> Result<(), DomainError>;
    /// Redirect URI rules of the invariants, callable before building a client.
    /// Errors from here are the ones mapped to `invalid_redirect_uri`.
    pub fn check_redirect_uris(client_type: ClientType, grant_types: &[GrantType],
        redirect_uris: &[RedirectUri]) -> Result<(), DomainError>;
    /// Logical deletion. Irreversible. Error if already deleted.
    pub fn delete(&mut self, now: OffsetDateTime) -> Result<(), DomainError>;
    pub fn origin(&self) -> ClientOrigin;
    pub fn registration_metadata(&self) -> Option<&RegistrationMetadata>;  // dynamic のとき Some
    pub fn registration_token_hash(&self) -> Option<&TokenHash>;
    pub fn first_used_at(&self) -> Option<OffsetDateTime>;
    pub fn deleted_at(&self) -> Option<OffsetDateTime>;
    pub fn is_deleted(&self) -> bool;
}
```

- `Client::register` は今までどおり `origin = Admin` で、メタデータと RAT は `None`。
- `update`、`rotate_secret`、`disable`、`enable` は、`Deleted` のとき `DomainError::ClientInvariant("client is deleted")` を返す。そのため `disable` と `enable` の戻り値を `()` から `Result<(), DomainError>` に変える（呼び出し側も直す）。`is_active` は `Active` のときだけ真。
- `check_redirect_uris` は、今の `check_invariants` からリダイレクト URI の規則（件数、重複、スキームとホスト、private-use scheme）を切り出したもので、`check_invariants` もこれを呼ぶ。
- `replace_registration` は `origin = Dynamic` かつ `Deleted` でないときだけ成功する。`new.auth_method` の系統（`none` / シークレット方式 / `private_key_jwt`）が今と違えば `DomainError::invalid("token_endpoint_auth_method", ...)`。`client_type` は `new.client_type` が今と同じであることを確かめる。
- `delete` は `ClientEvent::Deleted { client_id, occurred_at }` を記録する。
- `ClientRecord` に `origin`、`registration_metadata: Option<RegistrationMetadata>`、`registration_token_hash: Option<TokenHash>`、`first_used_at`、`deleted_at` を足す。`from_record` は今までどおり検証しない（「`origin = Dynamic` ⇔ メタデータと RAT ハッシュがある」「`status = Deleted` ⇔ `deleted_at` がある」は DB の CHECK 制約とインメモリの保存で守る）。
- `RevocationReason`（`crates/domain/src/token/grant.rs`）に `ClientDeleted`（`"client_deleted"`）を足す。

### 4.3 ドメイン: 初期アクセストークン

`crates/domain/src/client/initial_access_token.rs`（`crates/domain/src/client/mod.rs` から再エクスポート）。

```rust
pub struct InitialAccessTokenId(Uuid);                   // new, as_uuid, Display, FromStr
pub enum InitialAccessTokenStatus { Active, Revoked }

pub struct NewInitialAccessToken {
    pub id: InitialAccessTokenId,
    pub token_hash: TokenHash,
    pub label: String,                      // 1..=100 文字
    pub expires_at: Option<OffsetDateTime>,
    pub max_uses: Option<u32>,              // Some なら 1 以上
}

pub enum InitialAccessTokenRejection { Revoked, Expired, Exhausted }   // as_str: "revoked" / "expired" / "exhausted"

#[derive(Debug, Clone)]
pub struct InitialAccessToken { /* private fields, same as the record */ }

/// All fields `pub`.
pub struct InitialAccessTokenRecord {
    pub id: InitialAccessTokenId,
    pub token_hash: TokenHash,
    pub label: String,
    pub expires_at: Option<OffsetDateTime>,
    pub max_uses: Option<u32>,
    pub uses: u32,
    pub status: InitialAccessTokenStatus,
    pub created_at: OffsetDateTime,
    pub revoked_at: Option<OffsetDateTime>,
}

impl InitialAccessToken {
    pub fn issue(new: NewInitialAccessToken, now: OffsetDateTime) -> Result<Self, DomainError>;
    /// Counts one registration. Fails without changing state when not usable.
    pub fn consume(&mut self, now: OffsetDateTime) -> Result<(), InitialAccessTokenRejection>;
    pub fn revoke(&mut self, now: OffsetDateTime) -> Result<(), DomainError>;  // 既に Revoked ならエラー
    pub fn id(&self) -> InitialAccessTokenId;
    pub fn label(&self) -> &str;
    pub fn uses(&self) -> u32;
    pub fn max_uses(&self) -> Option<u32>;
    pub fn expires_at(&self) -> Option<OffsetDateTime>;
    pub fn status(&self) -> InitialAccessTokenStatus;
    pub fn created_at(&self) -> OffsetDateTime;
    pub fn revoked_at(&self) -> Option<OffsetDateTime>;
    pub fn to_record(&self) -> InitialAccessTokenRecord;
    pub fn from_record(record: InitialAccessTokenRecord) -> Self;
}
```

- `consume` は期限の境界を `now >= expires_at` で期限切れとする（他のトークンと同じ）。

### 4.4 ドメイン: TrustedIssuer の拡張

`crates/domain/src/issuer/issuer.rs` の `NewTrustedIssuer` と `TrustedIssuerRecord` に `software_statements_allowed: bool`、`TrustedIssuerUpdate` に `software_statements_allowed: Option<bool>`（`None` は変えない。既存の項目と同じ流儀）を足し、`TrustedIssuer::software_statements_allowed(&self) -> bool` を足す。`allowed_clients` は、`software_statements_allowed = false` なら従来どおり 1〜100 件、`true` なら 0〜100 件にする（SSA だけを出す発行者を、使わない jwt-bearer クライアントなしで登録できるようにするため）。登録時と更新後の両方で確かめる。

### 4.5 ポート（`crates/application/src/port/repository.rs`、`store.rs`）

```rust
pub trait ClientRepository: Send {
    // 既存: find, find_for_update, insert, update, list
    fn find_by_registration_token_for_update(&mut self, hash: &TokenHash)
        -> BoxFuture<'_, Result<Option<Client>, StoreError>>;
    /// Sets `first_used_at = now` when it is NULL. No-op otherwise or when the client is absent.
    fn mark_used(&mut self, id: &ClientId, now: OffsetDateTime) -> BoxFuture<'_, Result<(), StoreError>>;
    /// Marks active or disabled dynamic clients with `first_used_at IS NULL AND created_at <= created_before`
    /// as deleted (`deleted_at = now`) and returns their ids.
    fn delete_unused_dynamic(&mut self, created_before: OffsetDateTime, now: OffsetDateTime)
        -> BoxFuture<'_, Result<Vec<ClientId>, StoreError>>;
}

pub trait InitialAccessTokenRepository: Send {
    fn find_by_hash_for_update(&mut self, hash: &TokenHash)
        -> BoxFuture<'_, Result<Option<InitialAccessToken>, StoreError>>;
    fn find_for_update(&mut self, id: InitialAccessTokenId)
        -> BoxFuture<'_, Result<Option<InitialAccessToken>, StoreError>>;
    fn insert(&mut self, token: &InitialAccessToken) -> BoxFuture<'_, Result<(), StoreError>>;
    fn update(&mut self, token: &InitialAccessToken) -> BoxFuture<'_, Result<(), StoreError>>;
    fn list(&mut self, page: &ListPage<InitialAccessTokenId>)
        -> BoxFuture<'_, Result<Vec<InitialAccessToken>, StoreError>>;
}

pub trait DeferredAuthorizationErrorRepository: Send {
    fn find(&mut self, id: AuthorizationRequestId)
        -> BoxFuture<'_, Result<Option<DeferredAuthorizationError>, StoreError>>;
    fn insert(&mut self, error: &DeferredAuthorizationError) -> BoxFuture<'_, Result<(), StoreError>>;
    /// Returns whether a row was deleted.
    fn delete(&mut self, id: AuthorizationRequestId) -> BoxFuture<'_, Result<bool, StoreError>>;
}
```

- `UnitOfWork` に `initial_access_tokens()` と `deferred_authorization_errors()` を足す。
- `PurgeRepository::purge_expired` は、期限切れの保留エラーと、`status = 'deleted' AND deleted_at <= cutoff` のクライアントを（それを参照する認可要求・保留エラー・認可コード・アクセストークン・リフレッシュトークン・同意・グラントを先に消してから）消す。`PurgeCounts` に `deferred_authorization_errors` と `clients` を足す。
- `ClientRepository::list` は `deleted` も返す（CLI で見えるように）。

### 4.6 設定（`crates/application/src/config.rs`）

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RegistrationMode { #[default] Disabled, InitialAccessToken, Open }

#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct RegistrationPolicy {
    pub mode: RegistrationMode,
    /// Scopes a dynamic client may request. `None` = every configured scope.
    pub allowed_scopes: Option<Vec<ScopeToken>>,
    /// `access_token_audiences` given to every dynamic client.
    pub access_token_audiences: Vec<ResourceUri>,
    /// `None` disables the automatic deletion of unused dynamic clients.
    pub unused_client_ttl: Option<Duration>,
    pub require_software_statement: bool,
}

impl Default for RegistrationPolicy { /* Disabled, None, [], Some(24h), false */ }
impl RegistrationPolicy { pub fn new(mode: RegistrationMode) -> Self; /* + with_* builders */ }

impl ApplicationConfig {
    pub fn with_registration(self, policy: RegistrationPolicy) -> Self;
    pub fn registration(&self) -> &RegistrationPolicy;  // 既存の公開項目の流儀に合わせ pub field でもよい
}
```

- `validate()` は、`allowed_scopes` の各スコープが `scopes` に定義されていること、`unused_client_ttl` が `Some` なら 1 時間以上であることを確かめ、違えば `ApplicationConfigError` の新しい値を返す。

### 4.7 アプリケーション: 登録サービス

`crates/application/src/registration/{mod.rs,error.rs,metadata.rs,validate.rs,software_statement.rs}`。`lib.rs` から `RegistrationService`、`RegistrationRequest`、`ClientInformation`、`RegistrationError`、`RegistrationErrorCode` を再エクスポートする。

```rust
/// Client metadata as JSON members (RFC 7591 §2), as received.
#[derive(Debug, Clone, Default)]
pub struct RegistrationRequest {
    pub members: serde_json::Map<String, serde_json::Value>,
}

/// Client information response (RFC 7591 §3.2.1, RFC 7592 §3).
#[derive(Debug, Clone)]
pub struct ClientInformation {
    /// Serialized as the JSON response body as is.
    pub body: serde_json::Map<String, serde_json::Value>,
}

impl RegistrationService {
    pub fn new(deps: Dependencies) -> Self;
    pub fn mode(&self) -> RegistrationMode;
    /// POST /register. `initial_token` is the Bearer token, if any.
    /// `client_configuration_base` is `{public_base_url}/register` (no trailing slash).
    pub async fn register(&self, ctx: &RequestContext, request: RegistrationRequest,
        initial_token: Option<&OpaqueToken>, client_configuration_base: &str)
        -> Result<ClientInformation, RegistrationError>;
    pub async fn read(&self, ctx: &RequestContext, client_id: &str, token: &OpaqueToken,
        client_configuration_base: &str) -> Result<ClientInformation, RegistrationError>;
    pub async fn update(&self, ctx: &RequestContext, client_id: &str, token: &OpaqueToken,
        request: RegistrationRequest, client_configuration_base: &str)
        -> Result<ClientInformation, RegistrationError>;
    pub async fn delete(&self, ctx: &RequestContext, client_id: &str, token: &OpaqueToken)
        -> Result<(), RegistrationError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationErrorCode {
    InvalidRedirectUri, InvalidClientMetadata, InvalidSoftwareStatement, UnapprovedSoftwareStatement,
}

#[derive(Debug, thiserror::Error)]
pub enum RegistrationError {
    /// 404: registration is disabled.
    #[error("registration is disabled")] Disabled,
    /// 401 invalid_token: missing/invalid initial access token or registration access token,
    /// client mismatch, client not dynamic, not active.
    #[error("invalid token")] InvalidToken,
    /// 400 with the RFC 7591 §3.2.2 body.
    #[error("{code:?}: {description}")]
    Invalid { code: RegistrationErrorCode, description: String },
    #[error(transparent)] Store(#[from] StoreError),
}
```

- `RegistrationErrorCode::as_str` は RFC 7591 §3.2.2 の値を返す。
- `register` の手順と検証規則は §5.2〜§5.5。`client_configuration_base` に `/{client_id}` を付けたものが `registration_client_uri`。
- `read` / `update` / `delete` は、`client_id` が UUID として読めないときも `InvalidToken` を返す（存在を漏らさない）。
- 応答（`ClientInformation::body`）の組み立ては `metadata.rs` の `fn client_information(client: &Client, secret: Option<&OpaqueToken>, rat: &OpaqueToken, base: &str) -> ClientInformation` に一本化する。

### 4.8 アプリケーション: 管理 API

`crates/application/src/admin/initial_access_token.rs` と `crates/application/src/admin/mod.rs`。

```rust
pub struct IssueInitialAccessToken { pub label: String, pub expires_at: Option<OffsetDateTime>, pub max_uses: Option<u32> }
pub struct IssuedInitialAccessToken { pub view: InitialAccessTokenView, pub token: OpaqueToken }
pub struct InitialAccessTokenView { pub id, pub label, pub uses, pub max_uses, pub expires_at, pub status, pub created_at, pub revoked_at }

impl AdminService {
    pub async fn issue_initial_access_token(&self, ctx: &RequestContext, input: IssueInitialAccessToken)
        -> Result<IssuedInitialAccessToken, AdminError>;
    pub async fn list_initial_access_tokens(&self, ctx: &RequestContext, page: ListPage<InitialAccessTokenId>)
        -> Result<Vec<InitialAccessTokenView>, AdminError>;
    pub async fn revoke_initial_access_token(&self, ctx: &RequestContext, id: InitialAccessTokenId)
        -> Result<(), AdminError>;
    /// Logical deletion. Revokes active grants with `RevocationReason::ClientDeleted`.
    pub async fn delete_client(&self, ctx: &RequestContext, id: &ClientId) -> Result<(), AdminError>;
}
```

- `revoke_initial_access_token` は、見つからなければ `AdminError::NotFound`、既に失効していれば `AdminError::Conflict`。
- `AdminError` に `ClientDeleted` を足す。`update_client`、`rotate_client_secret`、`disable_client`、`enable_client` で対象が `deleted` なら返す。`delete_client` で既に `deleted` なら `ClientDeleted`。
- `ClientView` に `origin` と `deleted_at`、`registration_metadata` の主な値（`software_id` など）を足す。
- 削除の処理（状態の変更、グラントの失効、監査）は次の関数を `admin/mod.rs` に置き、`RegistrationService::delete` と共有する:
  `pub(crate) async fn delete_client_in(deps: &Dependencies, ctx: &RequestContext, uow: &mut dyn UnitOfWork, client: &mut Client, actor: AuditActor, now: OffsetDateTime) -> Result<(), AdminError>`
- `crates/application/src/support.rs` の `client_events(deps, ctx, client)` に `actor: AuditActor` 引数を足す（今の呼び出し側は `AuditActor::Admin` を渡す）。
- `AdminService` の private メソッド `check_enabled`、`check_scopes`、`check_keys` と、`register_client` の中にある公開クライアントの検査（`allow_public_clients = false` なら `AdminError::PublicClientsDisabled`）を `check_public_allowed(deps, client_type)` として、同じ中身の `pub(crate)` 自由関数として `crates/application/src/admin/checks.rs` に切り出す（引数は `&Dependencies` と検査する値、戻り値は `Result<(), AdminError>`）。`AdminService` と `RegistrationService` の両方から呼ぶ。`check_access_token_alg` は動的クライアントが常に opaque なので呼ばない。
- 監査の種類を足す: `ClientDeleted`（`"client.deleted"`）、`InitialAccessTokenIssued`（`"initial_access_token.issued"`）、`InitialAccessTokenRevoked`（`"initial_access_token.revoked"`）、`RegistrationRejected`（`"client_registration.rejected"`。初期アクセストークンの拒否と SSA の拒否で、主体 `Client`）。

### 4.9 アプリケーション: 認可・保守

- `AuthorizationService::start` の、リダイレクトできるエラーの分岐（`fail`）は §3.2 のとおり。保留エラーを作ったときの `StartResult` は `outcome = LoginRequired { request_id }` で `csrf_token = Some(..)`。`start` が `ErrorRedirectConfirmation` を返すときも `csrf_token = Some(..)` で、HTTP 層は CSRF の Cookie を出す（保留エラーの `csrf_token_hash` にそのハッシュを入れる）。`resume` が `ErrorRedirectConfirmation` を返すときは、ログイン画面で出した CSRF の Cookie（保留エラーの `csrf_token_hash`）をそのまま使う。
- `login_form`、`login`、`resume` は、`load_pending` で認可要求が見つからなければ保留エラーを探す。`decide` は保留エラーを扱わない（今までどおり `NotFound` 系のエラー）。
- 確認画面（T7）: `AuthorizeOutcome` に `ErrorRedirectConfirmation { request_id: AuthorizationRequestId, prompt: ErrorRedirectPrompt }` を足す（`ErrorRedirectPrompt { client_name: String, redirect_host: String, error: String }`）。動的クライアントでは、`start` はセッションがあっても保留エラーを作り、セッションがあれば `ErrorRedirectConfirmation` を返す。`resume` も保留エラーが動的クライアントのものなら同じものを返す。`AuthorizationService::confirm_error_redirect(ctx, request_id, csrf, session) -> Result<AuthorizeOutcome, AuthorizeError>` を足し、CSRF とセッションを確かめて行を消し `Redirect { location }` を返す。
- `login` は保留エラーでも監査 `LoginSucceeded` / `LoginFailed` を残す。
- 認可コードを発行するとき（`proceed` と `decide` の承認）と、`client_credentials` か jwt-bearer でトークンを発行するとき、同じ作業単位で `clients().mark_used(client_id, now)` を呼ぶ（jwt-bearer は [Issue #115](https://github.com/ryoshrimp/komainu/issues/115) で追加）。
- `ConsentPrompt` と `LoginFormView` に `unverified: bool`（`origin = Dynamic` で真）と `redirect_host: String` を足す。保留エラーのログイン画面でも入れる。`redirect_host` は使うリダイレクト URI のホストで、既定でないポートなら `:port` を付ける。IDN は punycode のまま、IPv6 は `[...]` で囲む。private-use scheme ならスキーム名（例: `com.example.app`）。
- `MaintenanceService::purge_expired` は、`unused_client_ttl` が `Some` なら先に `delete_unused_dynamic(now - ttl, now)` を呼び、返った各クライアントに監査 `client.deleted`（主体 `System`、details は `{"reason": "unused"}`）を同じ作業単位で残す。集約は通さない（使われていないのでグラントがなく、失効させるものがないため）。`PurgeReport` に `unused_clients_deleted: u64` を足す。rustdoc の「Writes no audit event」を直す。

### 4.10 HTTP（`crates/http/src/registration.rs`）

| メソッドとパス | 成功 | 失敗 |
|---|---|---|
| `POST /register` | 201、JSON | 400（§3.2.2 の JSON、または Authorization の形が不正）、401、404、413 |
| `GET /register/{client_id}` | 200、JSON | 400（Authorization の形が不正）、401、404（無効時） |
| `PUT /register/{client_id}` | 200、JSON | 400、401、404 |
| `DELETE /register/{client_id}` | 204 | 400（Authorization の形が不正）、401、404 |

- 401 は `WWW-Authenticate: Bearer error="invalid_token"` を付ける（`komainu_bearer::Challenge` で組み立てる）。トークンがないときは `error` なしの `Bearer`（RFC 6750 §3.1）。
- 400 の本文は `{"error": "...", "error_description": "..."}`。
- `Content-Type` が `application/json` でない（パラメータ付きの `application/json; charset=utf-8` は受け付ける）、JSON の構文エラー、トップレベルがオブジェクトでない、のどれも 400 `invalid_client_metadata`。415 は使わない。
- ボディが 64 KiB を超えたら 413 で、本文は `{"error": "invalid_client_metadata", "error_description": "request body too large"}`。
- `Authorization` ヘッダーは `komainu_bearer::bearer_from_headers` で読む。形が不正（`Basic` など別の方式、重複、空）なら 400 `invalid_request`（RFC 6750 §3.1）で `WWW-Authenticate: Bearer error="invalid_request"`。ただし `open` の `POST /register` ではヘッダーを読まない。取り出したトークンが `OpaqueToken` として不正なら `InvalidToken`（401）。
- `POST /authorize/error-redirect`（T7）: フォーム `request_id` と `csrf_token`。`/authorize/decision` と同じ CSRF Cookie とセッションを使う。
- すべての応答に `Cache-Control: no-store` と `Pragma: no-cache`。
- ルートは `RegistrationMode::Disabled` でもつなぐが、ハンドラが 404 を返す（設定を実行中に変えないので、つながないのと同じ見え方になる）。
- CORS は付けない（ブラウザから呼ぶ想定がない）。
- `AuthorizationServerMetadata` に `registration_endpoint: Option<String>` を足し、`Disabled` でなければ `{public_base_url}/register` を入れる。

### 4.11 ファサードとサーバー

- `Komainu` に、既存の `admin()` などと同じ形のアクセサー `registration() -> &RegistrationService` を足す。
- サーバーの設定（`crates/server/src/config.rs`）に `[registration]` 節を足す:

```toml
[registration]
mode = "disabled"                 # "disabled" | "initial_access_token" | "open"
allowed_scopes = ["read"]         # 省略で定義済みの全スコープ
access_token_audiences = []
unused_client_ttl_secs = 86400    # 0 で自動削除しない
require_software_statement = false
```

- CLI（`crates/server/src/cli/`）:
  - `komainu-server access-token create --label <s> [--expires-in-secs <n>] [--max-uses <n>]`、`access-token list`、`access-token revoke <id>`（新しいファイル `access_token.rs`）
  - `komainu-server client delete <client_id>`
  - `komainu-server issuer create` に `--software-statements <allow|deny>`（既定は `deny`）、`issuer update` に同じオプション（省略で変えない）
  - `client list` / `client show` に `origin` と `deleted_at`

## 5. コンポーネント詳細

### 5.1 保存（PostgreSQL）

`0011_deferred_authorization_errors.sql`:

```sql
CREATE TABLE deferred_authorization_errors (
    id uuid PRIMARY KEY,
    client_id text NOT NULL REFERENCES clients(id),
    redirect_uri text NOT NULL,
    state text,
    error text NOT NULL,
    error_description text NOT NULL,
    csrf_token_hash bytea NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX deferred_authorization_errors_expires_idx ON deferred_authorization_errors (expires_at);
```

`0012_dynamic_client_registration.sql`:

```sql
ALTER TABLE clients
    ADD COLUMN origin text NOT NULL DEFAULT 'admin' CHECK (origin IN ('admin', 'dynamic')),
    ADD COLUMN registration_metadata jsonb,
    ADD COLUMN registration_token_hash bytea UNIQUE,
    ADD COLUMN first_used_at timestamptz,
    ADD COLUMN deleted_at timestamptz;
ALTER TABLE clients DROP CONSTRAINT clients_status_check;   -- 0001 の名前を確かめて合わせる
ALTER TABLE clients ADD CONSTRAINT clients_status_check CHECK (status IN ('active', 'disabled', 'deleted'));
ALTER TABLE clients ADD CONSTRAINT clients_dynamic_check
    CHECK ((origin = 'dynamic') = (registration_metadata IS NOT NULL AND registration_token_hash IS NOT NULL));
ALTER TABLE clients ADD CONSTRAINT clients_deleted_check CHECK ((status = 'deleted') = (deleted_at IS NOT NULL));
CREATE INDEX clients_unused_dynamic_idx ON clients (created_at)
    WHERE origin = 'dynamic' AND first_used_at IS NULL AND status <> 'deleted';

CREATE TABLE initial_access_tokens (
    id uuid PRIMARY KEY,
    token_hash bytea NOT NULL UNIQUE,
    label text NOT NULL,
    expires_at timestamptz,
    max_uses integer CHECK (max_uses IS NULL OR max_uses >= 1),
    uses integer NOT NULL DEFAULT 0 CHECK (uses >= 0),
    status text NOT NULL CHECK (status IN ('active', 'revoked')),
    created_at timestamptz NOT NULL,
    revoked_at timestamptz
);

ALTER TABLE trusted_issuers ADD COLUMN software_statements_allowed boolean NOT NULL DEFAULT false;
```

- 制約名は 0001 で自動で付いた名前に合わせる（実装時に `\d clients` で確かめる）。
- `crates/adapter-postgres/src/lib.rs` に `Migration::new(11, ...)` と `Migration::new(12, ...)` を登録する。
- `crates/testkit/src/store.rs`（インメモリ）にも同じ振る舞いを入れ、`crates/testkit/src/conformance/cases.rs` に新しいリポジトリのケースを足す（`delete_unused_dynamic`、`mark_used` の冪等性、RAT ハッシュの一意性、削除済みクライアントの物理削除と関連行）。

### 5.2 登録の手順（`RegistrationService::register`）

1. `mode` が `Disabled` なら `Disabled`。
2. `InitialAccessToken` なら、`initial_token` がなければ `InvalidToken`（監査は下と同じやり方で reason `missing`）。あればハッシュで `find_by_hash_for_update` し、見つからないか `consume` が失敗したら `InvalidToken`。このとき作業単位を捨て（`drop(uow)`）、別の作業単位で監査 `client_registration.rejected`（details `{"reason": "missing" | "not_found" | "revoked" | "expired" | "exhausted"}`）をコミットする（既存の `login` の失敗と同じやり方）。`Open` なら `initial_token` は無視する。
3. `software_statement` メンバーがあれば §5.5 で検証し、クレームでメンバーを上書きする。なく、`require_software_statement` なら `Invalid(InvalidSoftwareStatement)`。
4. §5.3・§5.4 でメンバーを検証し、`NewClient` と `RegistrationMetadata` を作る。
5. `client_id`、シークレット（`client_secret_basic` / `client_secret_post` のとき）、RAT（`new_opaque_token`）を作る。
6. 既存の管理者登録と同じ検査（§4.8 の `admin/checks.rs` の `check_public_allowed`、`check_scopes`、`check_keys`、`check_enabled`）を通す。PUT（`update`）でも同じ検査を通す。`AdminError` はすべて `Invalid(InvalidClientMetadata)`（`description` はエラーの英文）にする。ただし `AdminError::Store` は `RegistrationError::Store`。
7. `Client::register_dynamic` で作る。`DomainError` は §5.4 の対応で `RegistrationError` にする。
8. 保存と監査（`client.registered`、主体 `Client`）を同じ作業単位で行い、`commit` する。2 で消費した初期アクセストークンの更新も同じ作業単位に入れる（登録に失敗したら使用回数は増えない）。software statement の拒否（§5.5）も 2 と同じく別の作業単位で `client_registration.rejected`（details `{"reason": "software_statement_invalid" | "software_statement_unapproved"}`）を残す。

### 5.3 メタデータの読み取り規則

- 値の型が違うメンバー（文字列のはずが数値など）は `InvalidClientMetadata`。ただし `redirect_uris` の誤りは `InvalidRedirectUri`。
- 知らないメンバーは無視し、応答にも返さない。
- `#` を含むメンバー名は、`#` の前が `client_name` / `client_uri` / `logo_uri` / `tos_uri` / `policy_uri` のときだけ言語タグ付きとして扱う。タグが `LanguageTag` として不正なら、また大文字小文字だけが違う同じタグが 2 つあれば `InvalidClientMetadata`。それ以外の `#` 付きメンバーは無視する。
- サーバーが決めるメンバー（`client_id`、`client_secret`、`registration_access_token`、`registration_client_uri`、`client_id_issued_at`、`client_secret_expires_at`）は、登録時には無視する。PUT では `client_id` と `client_secret` だけ §3.2 の規則で確かめ、残りは無視する。
- komainu 独自の項目（`skip_consent`、`introspection_allowed`、`allowed_origins`、`access_token_format` など）は「知らないメンバー」として無視する。

### 5.4 メタデータの検証と既定値

| メンバー | 規則 | 既定値 | `NewClient` への対応 |
|---|---|---|---|
| `redirect_uris` | 文字列の配列。`authorization_code` を使うなら必須（1..=10） | なし | `redirect_uris`（`RedirectUri::try_new`、不変条件は `Client` が確かめる） |
| `token_endpoint_auth_method` | `client_secret_basic`、`client_secret_post`、`none`、`private_key_jwt` | `client_secret_basic` | `auth_method`。`none` なら `client_type = Public`、それ以外は `Confidential` |
| `grant_types` | `authorization_code`、`refresh_token`、`client_credentials` の部分集合。重複は 1 つにまとめる。`jwt-bearer` などそれ以外は `InvalidClientMetadata` | `["authorization_code"]` | `grant_types` |
| `response_types` | `code` だけ。`authorization_code` を含むなら `["code"]`、含まないなら空配列か省略でなければ `InvalidClientMetadata` | `grant_types` から決める | 保存しない（応答では `grant_types` から作る） |
| `scope` | 空白区切り。各スコープが `allowed_scopes`（既定は定義済み全部）に含まれなければ `InvalidClientMetadata` | 許可されている全部 | `allowed_scopes` と `default_scopes` の両方に同じ値 |
| `jwks` / `jwks_uri` | 同時に指定したら `InvalidClientMetadata`。`private_key_jwt` ならどちらか必須 | なし | `keys` |
| `client_name`（と `#tag`） | 1..=100 文字 | `client_id` の文字列 | `name` に既定の値、`RegistrationMetadata.client_name` に全部 |
| `client_uri`、`logo_uri`、`tos_uri`、`policy_uri`（と `#tag`） | `HttpsUrl` | なし | `RegistrationMetadata` |
| `contacts` | 文字列の配列、0..=10、各 1..=320 文字 | `[]` | `RegistrationMetadata` |
| `software_id`、`software_version` | 文字列、1..=255 文字 | なし | `RegistrationMetadata` |
| `software_statement` | §5.5 | なし | `RegistrationMetadata` |

- `client_credentials` は confidential でだけ使える。`refresh_token` は `authorization_code` と一緒のときだけ（`Client` の不変条件）。
- 固定値: `skip_consent = false`、`allowed_origins = []`、`access_token_format = Opaque`、`access_token_audiences = registration.access_token_audiences`、`introspection_allowed = false`、introspection の他の項目は空。`access_token_signing_alg` と `introspection_signed_response_alg` は、どちらも `SigningAlgorithm::Rs256` に固定する（CLI の既定値と同じ。opaque なので access token の署名には使われない）。
- `DomainError` の対応: `RedirectUri::try_new` の失敗（`field = "redirect_uri"`）と `Client::check_redirect_uris` の失敗は `InvalidRedirectUri`。そのため `NewClient` を作る前に `check_redirect_uris` を呼ぶ。それ以外は `InvalidClientMetadata`。`error_description` には `DomainError` の英文をそのまま入れる。文字列の照合で振り分けない。
- RFC 7591 §5 の SHOULD（`client_uri` などのホストが `redirect_uris` と合うか）は確かめない。これらの URI は同意画面に出さず、ネイティブアプリでは合わないのが普通だからである。チェックリストに理由を書く。

応答の本文（`client_information`）は、上の表の全メンバーを現在の値で入れる（`client_name` は `name` 列の値、`response_types` は `grant_types` から作った値、言語タグ付きの値は小文字にしたタグ）。加えて `client_id`、`client_id_issued_at`（`created_at` の Unix 秒）、シークレット方式なら `client_secret_expires_at: 0` と（登録時だけ）`client_secret`、`registration_access_token`、`registration_client_uri`。

### 5.5 software statement の検証（`software_statement.rs`）

1. 文字列で 16 KiB 以下の compact JWS であること。そうでなければ `InvalidSoftwareStatement`。
2. ヘッダーの `alg` は、JWT Bearer アサーションで許しているアルゴリズムだけ（`none` と HMAC は不可）。
3. ペイロードの `iss` を `IssuerId` として読み、`trusted_issuers().find` する。見つからない、無効、`software_statements_allowed = false` のどれかなら `UnapprovedSoftwareStatement`。
4. その発行者の JWKS で署名を確かめる（`kid` があれば一致する鍵、なければ `alg` が合う全部の鍵を試す。既存のアサーション検証と同じ選び方）。失敗は `InvalidSoftwareStatement`。
5. `exp` があり `now >= exp` なら、`iat` があり `iat > now + 60 秒` なら、`nbf` があり `nbf > now + 60 秒` なら `InvalidSoftwareStatement`。`exp`、`iat`、`nbf` はなくてよい。
6. クレームに空でない文字列の `software_id` がない、`sub` か `aud` がある、ヘッダーに `typ` があり `JWT` でも `software-statement+jwt` でもない（大文字小文字は区別しない）、のどれかなら `InvalidSoftwareStatement`。同じ発行者が署名した JWT Bearer アサーションなど別用途の JWT を SSA として通さないため。
7. クレームにサーバーが決めるメンバー（§5.3）か `software_statement` があれば `InvalidSoftwareStatement`。`iss`、`exp`、`iat`、`nbf`、`jti` 以外のクレームでリクエストのメンバーを上書きする（同じ名前のメンバーはクレームの値が勝つ）。言語タグ付きにできる項目は、クレームに基本名か `#tag` 付きの名前が 1 つでもあれば、リクエスト側のその項目（基本名と全部の `#tag`）を捨ててから上書きする。
8. `RegistrationMetadata` に元の JWT と `iss` を入れる。
9. PUT で `software_statement` を送ってきたら、同じ規則でもう一度検証する。送ってこなければ、保存してある SSA はなくなる（丸ごと置き換えの意味どおり）。`require_software_statement = true` なら PUT でも SSA が必須。

### 5.6 RAT の扱い

- 形式は既存の `OpaqueToken`（`new_opaque_token`）。保存は `TokenHash`。
- `read` では作り直さず、リクエストで受け取った RAT をそのまま応答の `registration_access_token` に入れる（平文を保存しないため）。
- `update` では新しい RAT を作り、同じ作業単位でハッシュを書き換える。
- `client_secret` は `read` / `update` の応答に入れない（ハッシュしか持っていない）。

### 5.7 同意画面とログイン画面

- `ConsentScreen` と `LoginScreen`（`crates/http/src/screens.rs`）に `unverified: bool` と `redirect_host: &str` を足す。
- 既定の画面（テンプレート）は、`unverified` のとき名前の横に「Unverified application」の注意と「You will be redirected to {redirect_host}」を出す。英語の文言は既存の画面に合わせる。
- 管理者が登録したクライアントでは今と同じ表示（`unverified = false` のときは何も足さない）。既存のスナップショット（`crates/http/src/snapshots`）は変えず、未確認の同意画面・ログイン画面・確認画面のスナップショットを新しく足す。
- 確認画面: `Screens` に `fn error_redirect(&self, screen: &ErrorRedirectScreen<'_>) -> Result<String, RenderError>` を足し、既定の実装は `DefaultScreens` の実装を呼ぶ。`ErrorRedirectScreen { request, form, client_name, redirect_host, error }`（`#[non_exhaustive]`、`form.action` は `{base_url}/authorize/error-redirect`）。文言は「Unverified application {client_name} could not be authorized ({error}). Continue to {redirect_host}?」と続行ボタン。

### 5.8 セキュリティ上の注意

- 初期アクセストークンと RAT の比較はハッシュの一致（DB の一意索引）で行い、平文同士を比べない。
- `client_name` は自己申告なので、同意画面では必ず「未確認」とホストを並べる。
- `open` モードでは誰でもクライアントを作れる。前段でのレート制限を README とチェックリストに書く。未使用の自動削除で溜まり続けないようにする。
- 動的クライアントの `client_id` は UUID v7 で、ユーザーの `sub` と同じ形にはならない（`docs/security/rfc9068.md:31` の懸念）。チェックリストで確かめたと書く。
- RFC 7592 §2.1 の「存在しないクライアントの RAT は失効させる（SHOULD）」: RAT はクライアントの行に持つので、クライアントが `deleted` なら RAT は使えず（F-10）、物理削除で行ごと消える。別に失効させる処理は要らない。

## 6. タスク計画

```mermaid
flowchart TD
  T1[T1 §4.11.2 エラー保留] --> T2[T2 クライアント拡張と保存]
  T2 --> T3[T3 管理 API・CLI・保守]
  T3 --> T4[T4 登録サービス]
  T4 --> T5[T5 software statement]
  T3 --> T6[T6 HTTP・ファサード・サーバー]
  T5 --> T6
  T6 --> T7[T7 同意画面の未確認表示]
  T7 --> T8[T8 ドキュメント]
```

### T1. RFC 9700 §4.11.2: ログイン前のエラーを保留する

- 依存: なし
- 対象: `crates/domain/src/authorization/deferred_error.rs`（新規）と `mod.rs`、`crates/application/src/port/{repository,store}.rs`、`crates/application/src/authorization/mod.rs`、`crates/adapter-postgres/migrations/0011_deferred_authorization_errors.sql`、`crates/adapter-postgres/src/{deferred_error.rs,uow.rs,purge.rs,lib.rs}`、`crates/testkit/src/store.rs`、`crates/testkit/src/conformance/cases.rs`、`crates/http/src/{authorize,login}.rs`（必要なら）、`crates/server/tests/e2e_scenario.rs`
- 内容: §4.1、§4.5 の `DeferredAuthorizationErrorRepository`、§4.9 の前半、§3.2 の流れ。purge に保留エラーを足す
- 完了条件:
  - セッションなしで `scope` が不正な `/authorize` を開いたとき、クライアントへはリダイレクトされず、ログイン画面へのリダイレクトになる
  - その後ログインに成功したとき、`error=invalid_scope`、`state`、`iss` 付きでクライアントのリダイレクト URI へリダイレクトされ、保留エラーの行は消える
  - 有効なセッションがあるとき、今までどおりすぐにエラーへリダイレクトされる
  - 保留エラーの ID で `/authorize/decision` を呼んだとき、エラー画面になる
  - 期限を過ぎた保留エラーは purge で消える
- 検証: `cargo test -p komainu-application`、`cargo test -p komainu-testkit`、`cargo test -p komainu-server --test e2e_scenario`、N-6 の品質ゲート

### T2. クライアントの拡張・初期アクセストークン・保存

- 依存: T1（`UnitOfWork`、`PurgeCounts`、`purge.rs`、インメモリの保存、conformance を同じく変えるので、衝突しないよう T1 の後）
- 対象: `crates/domain/Cargo.toml`（workspace の `serde` を足す）、`crates/domain/src/client/{client.rs,initial_access_token.rs,event.rs,mod.rs}`、`crates/domain/src/issuer/issuer.rs`、`crates/domain/src/token/grant.rs`、`crates/application/src/port/{repository,store}.rs`、`crates/adapter-postgres/migrations/0012_dynamic_client_registration.sql`、`crates/adapter-postgres/src/{client.rs,initial_access_token.rs,trusted_issuer.rs,purge.rs,uow.rs,lib.rs}`、`crates/testkit/src/store.rs`、`crates/testkit/src/conformance/cases.rs`、`crates/testkit/tests/in_memory_conformance.rs`、既存の呼び出し側のコンパイル修正（`software_statements_allowed: false` を渡す、`disable` / `enable` の `Result` を扱うなど）
- 内容: §4.2、§4.3、§4.4、§4.5（`ClientRepository` の追加、`InitialAccessTokenRepository`、purge の削除済みクライアント）、§5.1 の `0012`
- 完了条件:
  - `deleted` のクライアントに `update` / `enable` / `rotate_secret` / `disable` / `replace_registration` を呼んだとき、エラーになる
  - `replace_registration` で `client_secret_basic` から `private_key_jwt` へ、または `none` へ変えようとしたとき、エラーになる。`client_secret_post` へは変えられる
  - `LanguageTag` の `ja` と `JA` が等しくなる
  - `register_dynamic` したクライアントを保存して読み直したとき、メタデータ（言語タグ付きの値を含む）、RAT ハッシュ、`origin = dynamic` が同じになる
  - `mark_used` を 2 回呼んだとき、`first_used_at` は 1 回目の時刻のままになる
  - `delete_unused_dynamic` が、使われていない古い動的クライアントだけを `deleted` にし、その ID を返す（管理者登録・使用済み・新しいものは変わらない）
  - `deleted_at <= cutoff` のクライアントは、関連する行ごと purge で消え、監査ログは残る
  - `InitialAccessToken::consume` が、失効・期限切れ・回数超過のとき状態を変えずに失敗する
  - インメモリと PostgreSQL の両方で conformance が通る
- 検証: `cargo test -p komainu-domain`、`cargo test -p komainu-testkit`、`cargo test -p komainu-adapter-postgres --features pg-tests`、N-6 の品質ゲート

### T3. 管理 API・CLI・保守

- 依存: T2
- 対象: `crates/application/src/admin/{mod.rs,error.rs,initial_access_token.rs,issuer.rs}`、`crates/application/src/audit.rs`、`crates/application/src/config.rs`（`RegistrationPolicy` のうち `unused_client_ttl` を使う部分。§4.6 全体をここで入れる）、`crates/application/src/maintenance.rs`、`crates/application/src/authorization/mod.rs` と `crates/application/src/token/mod.rs`（`mark_used` の呼び出し）、`crates/application/src/admin/checks.rs`（新規）、`crates/application/src/support.rs`、`crates/server/src/cli/{mod.rs,access_token.rs,client.rs,issuer.rs,output.rs}`
- 内容: §4.6、§4.8、§4.9 の `mark_used` と保守の部分、§4.11 の CLI（`[registration]` 節と cleanup の配線は T6）
- 完了条件:
  - `access-token create` を実行したとき、平文のトークンが一度だけ表示され、`access-token list` には平文が出ない
  - `access-token revoke` したトークンは `consume` で `Revoked` になる
  - `client delete` したとき、状態が `deleted` になり、そのクライアントの有効なグラントが `client_deleted` で失効し、監査 `client.deleted` が残る
  - 認可コードを発行したとき、`client_credentials` でトークンを発行したとき、`first_used_at` が入る
  - `unused_client_ttl` を過ぎた未使用の動的クライアントは、`purge_expired` で `deleted` になり、主体 `System`・`reason = unused` の監査が残る（アプリケーション層のテストで確かめる）
  - `issuer create --software-statements allow` で作った発行者は `software_statements_allowed = true` になり、`issuer update --software-statements deny` で `false` に戻る
  - 既に失効した初期アクセストークンを `revoke` すると `Conflict` になる
- 検証: `cargo test -p komainu-application`、`cargo test -p komainu-server`、N-6 の品質ゲート

### T4. 登録サービス（RFC 7591 / 7592）

- 依存: T3（`delete_client_in` と `RegistrationPolicy` を使う）
- 対象: `crates/application/src/registration/{mod.rs,error.rs,metadata.rs,validate.rs}`、`crates/application/src/lib.rs`、`crates/application/src/deps.rs`（必要なら）
- 内容: §4.7、§5.2（手順 3 は SSA がないときの `require_software_statement` だけ。SSA があれば T5 までは `InvalidSoftwareStatement` を返す）、§5.3、§5.4、§5.6、§3.2 の更新の流れ
- 完了条件:
  - `Disabled` で `register` を呼んだとき `Disabled` になる
  - `InitialAccessToken` で、トークンなし・失効済み・回数超過のとき `InvalidToken` になり、`client_registration.rejected` の監査が残る。正しいトークンのとき登録されて使用回数が 1 増える
  - 必須項目だけの登録で、既定値（`client_secret_basic`、`["authorization_code"]`、`["code"]`、許可スコープ全部）が応答に入る
  - `token_endpoint_auth_method = none` で `allow_public_clients = false` のとき `InvalidClientMetadata` になる
  - `http://example.com/cb`（ループバック以外の http）を送ったとき `InvalidRedirectUri` になる
  - `grant_types` に `jwt-bearer` を含めたとき、`jwks` と `jwks_uri` を両方送ったとき、`skip_consent: true` を送ったとき（無視されて `false` のまま）の結果が §5.3・§5.4 どおりになる
  - `client_name#ja` を送ったとき、`read` の応答に同じタグで返る。`client_name#ja` と `client_name#JA` を両方送ったとき `InvalidClientMetadata` になる
  - `read` で受け取った RAT がそのまま返り、`update` で新しい RAT が返って古い RAT では `InvalidToken` になる
  - 別のクライアントの RAT、管理者登録のクライアント、`deleted` / `disabled` のクライアントでは `InvalidToken` になる
  - `update` の本文の `client_id` がない・パスと違うとき、`client_secret` が今と違うとき、public や `private_key_jwt` へ変えようとしたとき `InvalidClientMetadata` になる。`read` の応答をそのまま送ったときは成功する
  - `delete` の後、グラントが失効し、同じ RAT の `read` が `InvalidToken` になる
- 検証: `cargo test -p komainu-application`、N-6 の品質ゲート

### T5. software statement の検証

- 依存: T4
- 対象: `crates/application/src/registration/software_statement.rs`、`crates/application/src/registration/mod.rs`、`crates/application/src/assertion/verify.rs`（共通部分を `pub(crate)` で切り出す場合だけ）、`crates/domain/src/issuer/issuer.rs`、`crates/server/src/cli/issuer.rs`（SSA 専用の発行者を許すため）
- 内容: §5.5、§5.2 の手順 3
- 完了条件:
  - 信頼する発行者の鍵で署名した SSA の `client_name` と `redirect_uris` が、リクエストの値より優先される
  - 応答に元の SSA が文字列のまま入る
  - 未登録・無効・`software_statements_allowed = false` の発行者の SSA で `UnapprovedSoftwareStatement` になる
  - 署名不正、`alg: none`、`exp` 切れ、未来の `nbf`、16 KiB 超え、クレームに `client_id` があるときに `InvalidSoftwareStatement` になる
  - SSA に `client_name` があり、リクエストに `client_name#ja` があるとき、応答に `client_name#ja` が残らない
  - `require_software_statement = true` で SSA がないとき `InvalidSoftwareStatement` になる
  - `software_id` がない、`sub` か `aud` がある、`typ` が `JWT` でも `software-statement+jwt` でもない SSA で `InvalidSoftwareStatement` になる
  - `software_statements_allowed = true` なら許可クライアント 0 件の発行者を登録でき、`false` なら 0 件は拒否される
- 検証: `cargo test -p komainu-application`、N-6 の品質ゲート

### T6. HTTP エンドポイント・メタデータ・ファサード・サーバーの設定

- 依存: T5
- 対象: `crates/http/src/{registration.rs,lib.rs,state.rs,metadata.rs}`、`crates/komainu/src/{builder.rs,lib.rs}`、`crates/server/src/{config.rs,wiring.rs,serve.rs,cleanup.rs}`、`crates/server/tests/`（DCR の e2e を追加）、設定の例（`crates/server` の例示 TOML があれば）
- 内容: §4.10（`/authorize/error-redirect` を除く）、§4.11 の設定とファサード、`[registration]` から `RegistrationPolicy`（`unused_client_ttl` を含む）への配線
- 完了条件:
  - `mode = disabled` のとき、`POST /register` が 404 で、メタデータに `registration_endpoint` がない
  - `mode = open` のとき、`POST /register` が 201 で `Cache-Control: no-store` 付きの JSON を返し、メタデータに `registration_endpoint` がある
  - `Content-Type: text/plain`、JSON の構文エラー、配列の JSON で 400 `invalid_client_metadata`、`application/json; charset=utf-8` で 201、ボディが 64 KiB 超えで 413 になる
  - RAT なしの `GET /register/{id}` が 401 と `WWW-Authenticate: Bearer`、無効な RAT で `error="invalid_token"` 付き、`Authorization: Basic ...` で 400 `invalid_request` になる
  - 設定 `unused_client_ttl_secs = 0` のとき `RegistrationPolicy.unused_client_ttl` が `None` になる
  - e2e: 登録した public クライアントで PKCE 付きの認可コードフローが最後まで通り、`DELETE` の後はトークンエンドポイントで `invalid_client` になる
- 検証: `cargo test -p komainu-http`、`cargo test -p komainu-server`、N-6 の品質ゲート

### T7. 未確認表示とエラーの確認画面

- 依存: T6
- 対象: `crates/application/src/authorization/mod.rs`（`ConsentPrompt`、`LoginFormView`、`ErrorRedirectConfirmation`、`confirm_error_redirect`）、`crates/http/src/{screens.rs,consent.rs,login.rs,authorize.rs,lib.rs}`、テンプレート、`crates/http/src/snapshots/*`、`crates/server/tests/`
- 内容: §3.2 の 5、§4.9 の画面と確認画面の部分、§4.10 の `/authorize/error-redirect`、§5.7
- 完了条件:
  - 動的クライアントの同意画面とログイン画面に「Unverified application」とリダイレクト先ホストが出る
  - 保留エラーのログイン画面にも同じ表示が出る
  - 管理者登録のクライアントの画面は今と同じ（既存のスナップショットが変わらない）
  - private-use scheme のリダイレクト URI ではスキーム名が、既定でないポートでは `host:port` が出る
  - 動的クライアントで、ログイン済みのまま `scope` が不正な `/authorize` を開いたとき、リダイレクトされず確認画面が出る。続行を押すとエラーへリダイレクトされる。CSRF が違うと続行できない
  - 動的クライアントで、未ログインのときはログインの後に確認画面が出る
  - 管理者登録のクライアントでは確認画面が出ない（T1 の振る舞いのまま）
- 検証: `cargo test -p komainu-http`、N-6 の品質ゲート

### T8. ドキュメント

- 依存: T7
- 対象: `docs/security/rfc7591.md`（新規）、`docs/security/rfc7592.md`（新規）、`docs/security/rfc9700.md`（§2.6/§4.15.1 の行、§4.11.2 を Met に、Notes）、`docs/security/rfc9068.md`、`docs/security/rfc8414.md`（あれば `registration_endpoint`）、`README.md`、`docs/getting-started.md`、`docs/design/authorization-server/README.md` §8 のロードマップ、`CHANGELOG.md`、`docs/design/authorization-server/server.md` と `docs/design/assertion/README.md`（F-8）の「`--client` は必須」の記述（SSA 専用の発行者は 0 件でよい）、`docs/design/authorization-server/http.md` の `komainu_authorization_requests_total` の `result` 値に `error_redirect_confirmation` を足す、本書の状態を「実装済み」に
- 内容: チェックリストは既存の `docs/security/*.md` の書式（節ごとに Met / Partially met / Not applicable と根拠）に合わせる。レート制限は前段に任せることを README とチェックリストに書く
- 完了条件:
  - RFC 7591 と RFC 7592 の MUST / SHOULD がすべてチェックリストに載り、根拠のコードかテストを指している
  - `docs/security/rfc9700.md` に Gap (#30) が残っていない（RFC 9728 と CIMD に関する行を除く）
  - CHANGELOG の `### Changed` に、§2.5 の破壊的変更の一覧がすべて載っている
- 検証: `python3 -m unittest discover -s scripts -p 'test_*.py'`、`cargo test --workspace --doc`

## 7. 未決事項

なし。
