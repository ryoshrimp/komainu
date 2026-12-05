# Pushed Authorization Requests（RFC 9126） 設計書

- 状態: 実装済み
- 最終更新: 2026-12-02
- 関連: [#31](https://github.com/ryoshrimp/komainu/issues/31)（PAR と RAR。RAR は [changes/rfc9396-rar](../rfc9396-rar/README.md) で実装済み。本書は PAR だけ）、[#35](https://github.com/ryoshrimp/komainu/issues/35)（M2）、[#41](https://github.com/ryoshrimp/komainu/issues/41)（JAR）、[RFC 9126](https://www.rfc-editor.org/rfc/rfc9126)、[core](../../core/README.md)、[clients](../../clients/README.md)

## 1. 概要

クライアントが認可要求のパラメータを先に `POST /par` へ送り（クライアント認証つき）、返された `request_uri` だけを付けて `/authorize` にブラウザを送れるようにする。`/par` では `/authorize` と同じ検証をして、通ったパラメータをそのまま新しいテーブルに保存する。`/authorize` は `request_uri` から保存したパラメータを一度だけ取り出し、同じ検証をもう一度通してから今までどおりの流れ（ログイン、同意、認可コード）に乗せる。PAR の利用は、クライアントごとの `require_pushed_authorization_requests` か AS 全体の設定で必須にできる。

## 2. 要件

### 2.1 利用者と目的

- クライアント: 認可要求の中身をブラウザ（URL）に載せずに送り、改ざんや漏えいを防ぐ。`authorization_details` のような長い値を URL の長さの制限なしに送る。
- 運用者: クライアントごと、または AS 全体で PAR を必須にする（FAPI 2.0 などの要件）。
- ライブラリ利用者: `AppState` がそのまま `/par` を提供する。追加の組み立ては要らない。

### 2.2 スコープ

- やること
  - `POST /par`（RFC 9126 §2）: クライアント認証、検証、保存、`201` の応答、エラー応答、CORS（`OPTIONS` の preflight を含む）
  - `/authorize`（`GET` と `POST`）の `request_uri` の受け付け（§4）
  - PAR の必須化: クライアントの `require_pushed_authorization_requests` と、AS 全体の設定
  - クライアントの `require_pushed_authorization_requests` を、管理 CLI・動的クライアント登録（DCR、RFC 7591/7592）・Client ID Metadata Document（CIMD）で扱う
  - AS メタデータの `pushed_authorization_request_endpoint` と `require_pushed_authorization_requests`
  - `private_key_jwt` の `aud` に `/par` の URL を加える
  - 保存（マイグレーション 0018）と、期限切れの行の定期削除
  - 監査イベント `authorization_request.pushed`、メトリクス `komainu_pushed_authorization_requests_total`
  - 設定 `oauth.pushed_authorization_request_ttl_secs` と `oauth.require_pushed_authorization_requests`
  - 文書（セキュリティチェックリスト `docs/security/rfc9126.md` ほか）と CHANGELOG
- やらないこと
  - JAR（RFC 9101）の `request` パラメータ。`/par` では `invalid_request` で拒否し、`/authorize` では今までどおり無視する（#41）
  - 登録していない `redirect_uri` を PAR で許すこと（RFC 9126 §2.4 の MAY）。登録との完全一致を今までどおり求める
  - `/par` での DPoP の Proof（`DPoP` ヘッダー、RFC 9449 §10.1）。`dpop_jkt` はほかのパラメータと同じく押し込めて、`/authorize` と同じ検査を受ける（DPoP の実装を取り込んだときに足した）。Proof は #178
  - `request_uri` の使い回し。一回限りとする
  - PAR を無効にする設定。`/par` は常に提供する
  - `/par` の要求の失敗の監査（クライアント認証の失敗は今までどおり記録される）

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | `/par` で認可要求を受け付ける | 認証したクライアントの要求が §4.4 の検証を通ると、`201` と `{"request_uri":"urn:ietf:params:oauth:request_uri:<43 文字>","expires_in":<TTL 秒>}`、`Cache-Control: no-store` を返し、パラメータを保存する |
| F-2 | `/par` の不正な要求を拒否する | 検証に通らない要求は `400` で、`/authorize` がリダイレクトで返すのと同じ `error`（§4.5 の表）を JSON で返し、何も保存しない。本文に `request_uri` か `request` があれば `invalid_request` |
| F-3 | `/par` でクライアントを認証する | `/token` と同じ方式（`client_secret_basic`、`client_secret_post`、`private_key_jwt`、公開クライアントの `none`）で認証し、失敗は `/token` と同じ `401 invalid_client`（Basic を試したときは `WWW-Authenticate` 付き）。本文の `client_id` は省略でき、ある場合に認証したクライアントと違えば `400 invalid_request` |
| F-4 | `/authorize` で `request_uri` を使う | `client_id` と、有効な `request_uri` を付けた `/authorize` は、保存したパラメータで要求したのと同じ結果（同意画面、認可コードの `scope`・`resource`・`authorization_details`・PKCE）になる。クエリのほかのパラメータ（`client_id` を除く）は結果に影響しない |
| F-5 | `request_uri` は一回限り | 同じ `request_uri` での 2 回目の `/authorize` は、1 回目の結果によらずエラー画面（§4.6）になる |
| F-6 | 使えない `request_uri` を拒否する | 形式が違う、知らない、期限切れ、使用済み、`client_id` が保存した値と違う、のいずれでも、リダイレクトせずに同じエラー画面（`ErrorKind::InvalidRequestUri`、`400`）を出す |
| F-7 | PAR を必須にできる | クライアントの `require_pushed_authorization_requests` か設定 `oauth.require_pushed_authorization_requests` が true のとき、`request_uri` のない `/authorize` は `error=invalid_request`、`error_description=pushed authorization request is required` で拒否する（リダイレクト。DCR/CIMD のクライアントは今までどおり保留の流れを経る） |
| F-8 | クライアントの必須化を設定できる | 管理 CLI の `client create --require-pushed-authorization-requests`、`client update --require-pushed-authorization-requests true\|false`、DCR と CIMD のメタデータ `require_pushed_authorization_requests`（真偽値、省略時 false）で設定でき、`client show` と DCR の応答に出る |
| F-9 | メタデータで公開する | AS メタデータに `pushed_authorization_request_endpoint`（`{issuer}/par`）と `require_pushed_authorization_requests`（設定の値）を常に出す |
| F-10 | `private_key_jwt` の `aud` と CIMD | `/par` の認証では、クライアントアサーションの `aud` に issuer、`{issuer}/token`、`{issuer}/par` のどれかがあれば受け付ける。まだ保存していない CIMD クライアントが最初に `/par` を呼んだときも、文書を取得して認証する（`/token` とは違う） |
| F-11 | 有効期間を設定できる | `oauth.pushed_authorization_request_ttl_secs`（既定 60、1〜600）が `expires_in` と保存した行の期限になる。範囲外は起動時に失敗する（サーバーの設定の検査と `ApplicationConfig::validate` の両方） |
| F-12 | ブラウザから呼べる | 公開クライアントの `allowed_origins` にある `Origin` からの `POST /par` と `OPTIONS /par` に、`/token` と同じ CORS ヘッダーを付ける |
| F-13 | 期限切れの行を消す | 定期削除（`MaintenanceService::purge_expired`）が、期限から猶予を過ぎた行と、削除済みクライアントの行を消し、件数を `PurgeCounts::pushed_authorization_requests` に数える |
| F-14 | 監査とメトリクス | `/par` の成功で監査イベント `authorization_request.pushed`（成功、actor はクライアント、`client_id` 付き）を残す。`komainu_pushed_authorization_requests_total{result}` を、成功は `success`、失敗は `PushedAuthorizationError::code()`（`invalid_request`、`invalid_client` など。`/revoke` の `komainu_revocation_requests_total` と同じ流儀）の値で数える |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 秘密の扱い | `request_uri` の乱数部分は 32 バイト（base64url で 43 文字）。DB にはその SHA-256 だけを保存する。ログ（`tracing`）と監査に `request_uri` を出さない | Postgres の adapter のテストで保存した値が平文でないこと、監査の単体テスト |
| N-2 | 一回限りの保証 | 同時に 2 つの `/authorize` が同じ `request_uri` を使っても、パラメータを取り出せるのは 1 つだけ（`DELETE ... RETURNING`） | 適合テスト（`take` の 2 回目が `None`） |
| N-3 | 互換性 | PAR を使わず必須化もしていないとき、`/authorize`・`/token` の応答と監査は変わらない | 既存のテストの期待値を書き換えずに通す（引数やフィールドの追加に伴う呼び出しの修正は可）。`crates/http/tests/metadata.rs` はフィールドの追加分だけ直す |
| N-4 | 入力の大きさ | `/par` の本文は他のフォームと同じ上限（`HttpConfig::max_body_bytes`、既定 16 KiB）。超えたら `413` | 既存の `RequestBodyLimitLayer` を通るルートに置くことを http のテストで確かめる |

### 2.5 前提と制約

- Rust（ワークスペースの MSRV と edition に従う）、axum、sqlx 0.9。新しいクレートは足さない。
- 層の規則に従う: 型と不変条件は `komainu-domain`、ユースケースと port は `komainu-application`、HTTP は `komainu-http`、設定と CLI は `komainu-server`、保存は `komainu-adapter-postgres`、インメモリの実装と適合テストは `komainu-testkit`。
- 発行する値は core §4.10 に従う（32 バイトの乱数、保存はハッシュ）。
- `AuthorizeParams`、`NewClient`、`ClientUpdate`、`ClientRecord`、`PurgeCounts`、`AuditKind`、`ApplicationConfigError`、`RegisterClient`、`ClientView`、`UnitOfWork`、`NonRedirectableError`（`#[non_exhaustive]` ではない。`komainu-http` の `From<NonRedirectableError> for ErrorKind` も網羅的な `match` なので同じタスクで直す）へのフィールド・メソッド・列挙子の追加は破壊的変更になる（0.x のため可。CHANGELOG に書く）。`ApplicationConfig`、`ServerCapabilities`、`ErrorKind` は `#[non_exhaustive]` なので追加は破壊的変更ではない。
- `issuer` と `HttpConfig::public_base_url` は等しい（`AppState::new` が確かめている）ので、`/par` の URL は `{issuer}/par` と書く。
- RFC 9126 より厳しくしている点（チェックリストに書く）: `request_uri` は一回限り、未登録の `redirect_uri` は許さない、期限は最大 600 秒。
- 利用者に見える変更は `CHANGELOG.md` の `[Unreleased]` に英語で書く。

## 3. 全体構成

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| 押し込んだ要求の集約 | `PushedAuthorizationRequest`（ハッシュ、クライアント、パラメータ、期限） | `crates/domain/src/authorization/pushed.rs`（新規） | §4.1 |
| クライアントの必須化 | `Client::require_pushed_authorization_requests` | `crates/domain/src/client/client.rs` | §4.1 |
| port | `PushedAuthorizationRequestRepository`、`UnitOfWork::pushed_authorization_requests`、`PurgeCounts` | `crates/application/src/port/` | §4.2 |
| 保存 | マイグレーション 0018、adapter、定期削除 | `crates/adapter-postgres/` | §4.3 |
| インメモリと適合テスト | testkit のストアと共通の適合ケース | `crates/testkit/` | §4.3 |
| 検証の共通化 | `/authorize` の検証（手順 3 の `redirect_uri` から 10b まで）を `/par` と共有する関数に切り出す | `crates/application/src/authorization/validate.rs`（新規） | §4.4 |
| `/par` のユースケース | `PushedAuthorizationService::push` | `crates/application/src/authorization/pushed.rs`（新規） | §4.5 |
| `/authorize` の `request_uri` | 取り出しと再検証、必須化 | `crates/application/src/authorization/mod.rs`、`params.rs`、`error.rs` | §4.6 |
| クライアント認証 | `Endpoint::PushedAuthorization` と `aud` | `crates/application/src/token/mod.rs` | §4.7 |
| HTTP | `POST /par`、CORS、エラー画面、メタデータ、メトリクス | `crates/http/src/` | §4.8 |
| クライアント登録 | 管理 CLI、DCR、CIMD | `crates/application/src/admin/`、`registration/`、`client_metadata/`、`crates/server/src/cli/` | §4.9 |
| 設定 | `ApplicationConfig` の 2 項目、サーバーの設定 | `crates/application/src/config.rs`、`crates/server/src/config.rs`、`crates/server/src/wiring.rs` | §4.10 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| 保存の形 | 検証を通った生のパラメータ（名前と値の組）を新しいテーブルに保存し、`/authorize` で同じ検証をもう一度通す | `/authorize` の流れ（CSRF、保留のエラー、ログイン、同意）を変えずに済む。保存から使用までの間のクライアント設定の変更も反映される | `/par` で `AuthorizationRequest` を作る（CSRF トークンとクッキー、保留の流れを作り直す必要がある） |
| 一回限りの実現 | `DELETE ... RETURNING` で取り出し、そのトランザクションをすぐコミットする | 同時の使用でも 1 つだけが取り出せる。後の検証の失敗で行が戻らない | 使用済みの印を付ける（行が残り、更新の競合を考える必要がある） |
| `/par` のサービスの置き場所 | `AuthorizationService` と `TokenService` を持つ `PushedAuthorizationService` を `AppState::new` の中で作る | クライアント認証（`TokenService` の認証方式の登録）と検証（`AuthorizationService`）の両方を使え、`AppState::new` の引数を変えずに済む | `TokenService` にメソッドを足す（認可要求の検証が token のモジュールに入る） |

### 3.2 主要な流れ

```mermaid
sequenceDiagram
  participant C as クライアント
  participant B as ブラウザ
  participant H as http
  participant P as PushedAuthorizationService
  participant A as AuthorizationService
  C->>H: POST /par（クライアント認証、response_type, redirect_uri, scope, code_challenge, ...）
  H->>P: push(ctx, auth, AuthorizeParams)
  P->>P: クライアント認証（Endpoint::PushedAuthorization）
  P->>P: validate_request（RequestEntry::Pushed）
  P->>P: パラメータを保存（ハッシュ、期限）、監査
  P-->>C: 201 {request_uri, expires_in}
  C->>B: /authorize?client_id=...&request_uri=urn:...
  B->>H: GET /authorize
  H->>A: start(AuthorizeParams{client_id, request_uri})
  A->>A: take（取り出して削除、コミット）
  A->>A: 保存したパラメータ＋client_id で通常の手順（RequestEntry::FromPushed）
  A-->>B: ログイン／同意画面（以降は今までどおり）
```

## 4. コンポーネント間の契約

### 4.1 ドメイン（`komainu-domain`）

`crates/domain/src/authorization/pushed.rs` に置き、`authorization/mod.rs` と crate の直下から再公開する。形は `DeferredAuthorizationError` に合わせる。

```rust
/// Input of [`PushedAuthorizationRequest::create`].
#[derive(Debug, Clone)]
pub struct NewPushedAuthorizationRequest {
    /// SHA-256 of the random part of `request_uri` (`OpaqueToken::hash`).
    pub request_uri_hash: TokenHash,
    pub client_id: ClientId,
    /// The authorization request parameters other than `client_id`, in request order
    /// (see `AuthorizeParams::to_pairs`).
    pub parameters: Vec<(String, String)>,
}

/// An authorization request pushed to `/par` (RFC 9126), usable once until `expires_at`.
#[derive(Clone)]
pub struct PushedAuthorizationRequest { /* request_uri_hash, client_id, parameters, created_at, expires_at */ }

/// Persistence form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushedAuthorizationRequestRecord {
    pub request_uri_hash: TokenHash,
    pub client_id: ClientId,
    pub parameters: Vec<(String, String)>,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

impl PushedAuthorizationRequest {
    pub fn create(new: NewPushedAuthorizationRequest, now: OffsetDateTime, ttl: Duration) -> Self; // expires_at = now.saturating_add(ttl)
    pub fn request_uri_hash(&self) -> &TokenHash;
    pub fn client_id(&self) -> &ClientId;
    pub fn parameters(&self) -> &[(String, String)];
    pub fn expires_at(&self) -> OffsetDateTime;
    /// `expires_at <= now`.
    pub fn is_expired(&self, now: OffsetDateTime) -> bool;
    pub fn to_record(&self) -> PushedAuthorizationRequestRecord;
    pub fn from_record(record: PushedAuthorizationRequestRecord) -> Self;
}
```

- `Debug` は手で実装し、`parameters` の値を出さない（名前だけを出す）。`authorization_details` や `state` を含むため（N-1）。
- `Client` に `require_pushed_authorization_requests: bool` を足す。`NewClient` と `ClientRecord` は `bool`、`ClientUpdate` は `Option<bool>`（`None` は変えない）。アクセサは `pub fn require_pushed_authorization_requests(&self) -> bool`。`Client::register`、`from_record`、`to_record`、`update` などフィールドを写す箇所すべてに足す。

### 4.2 port（`komainu-application`）

`crates/application/src/port/repository.rs`:

```rust
/// Authorization requests pushed to `/par` (RFC 9126).
pub trait PushedAuthorizationRequestRepository: Send {
    /// A duplicate `request_uri_hash` is `Conflict`.
    fn insert(
        &mut self,
        request: &PushedAuthorizationRequest,
    ) -> BoxFuture<'_, Result<(), StoreError>>;
    /// Deletes the row and returns it, expired or not. `None` when there is no row.
    /// Of two concurrent calls for the same hash, at most one gets `Some`.
    fn take(
        &mut self,
        request_uri_hash: &TokenHash,
    ) -> BoxFuture<'_, Result<Option<PushedAuthorizationRequest>, StoreError>>;
}
```

- `UnitOfWork` に `fn pushed_authorization_requests(&mut self) -> &mut dyn PushedAuthorizationRequestRepository;` を `deferred_authorization_errors` の次に足す。
- `PurgeCounts` に `pub pushed_authorization_requests: u64` を `deferred_authorization_errors` の次に足す。`PurgeRepository::purge_expired(cutoff)` は `expires_at <= cutoff` の行と、削除済みクライアント（`status = 'deleted' AND deleted_at <= cutoff`）の行を消して数える。
- `port/mod.rs`（と crate の公開一覧）から新しいトレイトを再公開する。

### 4.3 保存

`crates/adapter-postgres/migrations/0018_pushed_authorization_requests.sql`:

```sql
-- Authorization requests pushed to /par (RFC 9126). Only the hash of request_uri is stored.
CREATE TABLE pushed_authorization_requests (
    request_uri_hash bytea PRIMARY KEY CHECK (octet_length(request_uri_hash) = 32),
    client_id text NOT NULL REFERENCES clients (id),
    parameters jsonb NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX pushed_authorization_requests_expires_idx ON pushed_authorization_requests (expires_at);
ALTER TABLE clients ADD COLUMN require_pushed_authorization_requests boolean NOT NULL DEFAULT false;
```

- `parameters` は `[["response_type","code"],["scope","read write"],...]` の形（名前と値の 2 要素の配列を順に並べた配列）。読み出しで形が違えば `StoreError::Other` にする。
- adapter は `crates/adapter-postgres/src/pushed_authorization_request.rs`（新規）。`take` は `DELETE FROM pushed_authorization_requests WHERE request_uri_hash = $1 RETURNING ...`。`insert` の主キー違反は `StoreError::Conflict`（既存の adapter と同じ変換）。
- `crates/adapter-postgres/src/purge.rs` に期限切れの削除と `delete_of_deleted_clients!("pushed_authorization_requests")` を足す（`clients` を消す前）。`clients.rs` は新しい列を読み書きし、`delete_unused_metadata_document`（`crates/adapter-postgres/src/client.rs:378`）の `delete_of_clients!` の一覧にも `pushed_authorization_requests` を足す（`/par` を呼んだだけでトークンまで進まなかった CIMD クライアントを消すときに外部キー違反にならないように）。外部キーは `ON DELETE CASCADE` にしない（既存の表に合わせる）。
- testkit: `crates/testkit/src/store.rs` に `pushed_authorization_requests: HashMap<TokenHash, PushedAuthorizationRequestRecord>`（既存の書き方に合わせる）と、トランザクション・purge・`delete_unused_metadata_document` の扱いを足す。`crates/testkit/tests/in_memory_conformance.rs` の委譲を足す。`crates/testkit/src/conformance/cases.rs` に、insert と take（2 回目は `None`、期限切れも返す、重複の insert は `Conflict`）、purge の件数、`delete_unused_metadata_document` が押し込んだ要求の行も消すこと、クライアントの新しい列の往復の適合ケースを足す。

### 4.4 検証の共通化（`crates/application/src/authorization/validate.rs`、crate 内だけ）

`AuthorizationService::start` の手順のうち、クライアントを見つけた後の手順を次の関数に切り出す。範囲は、今の `start`（`crates/application/src/authorization/mod.rs:254` 以降）のコメント番号で、手順 3 の `redirect_uri` の解析・解決・private-use スキームの検査から、手順 10b の PKCE の再利用の確認までとする。`client_id` と `redirect_uri` の重複検査（手順 1 の先頭）は `validate_request` の最初にも置く（`start` では重複の検査がクライアントの検索より前に要るので、`start` 側にも残す。どちらも `NonRedirectableError::DuplicateParameter`）。`start` と `push` の両方がこれを呼ぶ。検査の順序、エラーコード、`error_description` は今の `start` と同じにする（N-3）。

```rust
/// Where the parameters came from.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum RequestEntry {
    /// `/authorize` without `request_uri`.
    Front,
    /// `POST /par`.
    Pushed,
    /// `/authorize` with `request_uri`: the stored parameters.
    FromPushed,
}

pub(crate) struct ValidatedRequest {
    pub redirect_uri: RedirectUri,
    pub redirect_uri_provided: bool,
    pub state: Option<State>,
    pub scope: ScopeSet,
    pub resources: Vec<ResourceUri>,
    pub authorization_details: AuthorizationDetails,
    pub pkce: PkceChallenge,
}

pub(crate) enum RequestInvalid {
    /// Not reported to the redirect URI.
    NonRedirectable(NonRedirectableError),
    /// Reported to `redirect_uri` (or held, see `reject`). `state` is `None` when `state`
    /// was malformed or duplicated.
    Rejected { redirect_uri: RedirectUri, state: Option<State>, rejection: Rejection },
}

/// The checks of `/authorize` after the client is found, in the order of `start`.
/// Appends the `authorization.pkce_challenge_reused` audit event to `uow` when it rejects
/// for that reason; the caller commits.
pub(crate) async fn validate_request(
    deps: &Dependencies,
    ctx: &RequestContext,
    uow: &mut dyn UnitOfWork,
    client: &Client,
    params: &AuthorizeParams,
    entry: RequestEntry,
) -> Result<Result<ValidatedRequest, RequestInvalid>, StoreError>;
```

- `Rejection` は `pub(crate)` にして、このモジュールから使えるようにする。
- PAR の必須化（§4.6 の手順 B）は `validate_request` の中で行い、`RequestInvalid::Rejected` を返す。`entry == RequestEntry::Front` のときだけ、重複パラメータの検査（`a parameter appears more than once`）の直後に行う。`Pushed` と `FromPushed` では行わない。`start` は `Rejected` を今までどおり `reject` に渡す。
- それ以外の検査は 3 つの入口で同じ。

### 4.5 `/par` のユースケース（`crates/application/src/authorization/pushed.rs`）

```rust
#[derive(Clone)]
pub struct PushedAuthorizationService { /* authorization: AuthorizationService, token: TokenService */ }

impl PushedAuthorizationService {
    /// `authorization` and `token` must be built from the same `Dependencies`.
    pub fn new(authorization: AuthorizationService, token: TokenService) -> Self;

    /// Handles `POST /par` (RFC 9126 §2). `params` has no `client_id`: the HTTP layer moves
    /// it into `auth`.
    pub async fn push(
        &self,
        ctx: &RequestContext,
        auth: ClientAuthentication,
        params: AuthorizeParams,
    ) -> Result<PushedAuthorizationResponse, PushedAuthorizationError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushedAuthorizationResponse {
    /// `urn:ietf:params:oauth:request_uri:` followed by 43 base64url characters.
    pub request_uri: String,
    /// Seconds; `ApplicationConfig::pushed_authorization_request_ttl`.
    pub expires_in: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum PushedAuthorizationError {
    /// 400 with an authorization error code (RFC 9126 §2.3).
    #[error("{}", code.as_str())]
    Rejected { code: AuthorizeErrorCode, description: String },
    /// Same meaning as `TokenError::InvalidClient` (401).
    #[error("invalid_client")]
    InvalidClient { basic_attempted: bool },
    /// Same meaning as `TokenError::TemporarilyUnavailable` (503).
    #[error("temporarily_unavailable")]
    TemporarilyUnavailable,
    /// 500; logged by the HTTP layer, not shown to the client.
    #[error("store error: {0}")]
    Server(StoreError),
}

impl PushedAuthorizationError {
    /// The `error` value: the code of `Rejected`, "invalid_client",
    /// "temporarily_unavailable" or "server_error".
    pub fn code(&self) -> &'static str;
}
```

`push` の手順:

1. `TokenService::authenticate_client(ctx, &auth, Endpoint::PushedAuthorization)` で認証し、`(uow, client)` を得る。`TokenError` の写し方: `InvalidClient` → `InvalidClient`、`InvalidRequest` → `Rejected{InvalidRequest, "The request is malformed."}`、`TemporarilyUnavailable` → `TemporarilyUnavailable`、`Server(e)` → `Server(e)`、それ以外 → `Server(StoreError::Other("unexpected client authentication error"))`（`revoke` と同じ）。
2. `params.request_uri` があれば `Rejected{InvalidRequest, "request_uri must not be pushed"}`。`params.request` があれば `Rejected{InvalidRequest, "request objects are not supported"}`。
3. `params.client_id` は HTTP 層が `auth` に移しているので使わない。`validate_request(deps, uow, &client, &params, RequestEntry::Pushed)` を呼ぶ（検証はクライアントを引数の `&Client` から得る）。
   - 確認待ち（unverified）の DCR・CIMD のクライアントも受け付ける。`/par` はブラウザを経ない直接の呼び出しなので、エラーは保留の流れ（`reject`）に回さず、次の手順で即時に `400` で返す。保留の扱いは `/authorize` の側だけで今までどおり効く。
4. `Err(RequestInvalid::Rejected{rejection, ..})` なら、`uow` をコミットしてから（PKCE の再利用の監査を残すため）`Rejected{rejection.code, rejection.description}` を返す。`Err(RequestInvalid::NonRedirectable(e))` なら、コミットせずに下の表の `Rejected{InvalidRequest, …}` を返す。

   | `NonRedirectableError` | `error_description` |
   |---|---|
   | `DuplicateParameter` | `a parameter appears more than once` |
   | `InvalidRedirectUri` | `redirect_uri is malformed` |
   | `RedirectUriMismatch` | `redirect_uri is not registered for this client` |
   | `MissingRedirectUri` | `redirect_uri is required for this client` |
   | `RedirectUriSchemeNotAllowed` | `redirect_uri scheme is not allowed` |
   | そのほか（起きない） | `the request is invalid` |

5. `new_opaque_token` で値を作り、`PushedAuthorizationRequest::create(NewPushedAuthorizationRequest{ request_uri_hash: token.hash(), client_id, parameters: params.to_pairs() }, now, config.pushed_authorization_request_ttl)` を `insert` する。
6. 監査 `AuditKind::AuthorizationRequestPushed`（`authorization_request.pushed`、`AuditOutcome::Success`、`AuditActor::Client`、`.client(client.id())`）を足してコミットする。`request_uri` は監査に入れない。
7. `request_uri = format!("urn:ietf:params:oauth:request_uri:{}", token.expose())`、`expires_in = u64::try_from(ttl.whole_seconds()).unwrap_or(0)` を返す（`validate` で 1〜600 秒が保証される）。

### 4.6 `/authorize` の `request_uri`

`AuthorizeParams`（`params.rs`）に次を足す。どちらも空の値は「なし」、重複は `duplicated` に載る。

```rust
    /// `request_uri` (RFC 9126 §4).
    pub request_uri: Option<String>,
    /// `request` (RFC 9101). Only detected: `/par` rejects it, `/authorize` ignores it.
    pub request: Option<String>,
```

```rust
impl AuthorizeParams {
    /// The parameters to store for a pushed request: `response_type`, `redirect_uri`,
    /// `scope`, `state`, `code_challenge`, `code_challenge_method`, `authorization_details`
    /// (each when present, in this order), then every `resource` in order. Never
    /// `client_id`, `request_uri` or `request`.
    pub fn to_pairs(&self) -> Vec<(String, String)>;
}
```

`AuthorizeParams` の手書きの `Debug` は `request` を伏せる（`authorization_details` と同じ）。`request_uri` は出してよいが、伏せてもよい（伏せることを推奨）。

`AuthorizationService::start` の手順（今の手順 1 の前に A を足し、B を `validate_request` に足す）:

- A. `params.request_uri` があるとき:
  1. `request_uri` か `client_id` が重複していれば `NonRedirectableError::DuplicateParameter`。`client_id` がなければ `MissingClientId`。
  2. `request_uri` が `urn:ietf:params:oauth:request_uri:` で始まり、残りが `OpaqueToken::try_new` に通ることを確かめる。通らなければ `NonRedirectableError::InvalidRequestUri`。
  3. 新しい `uow` で `pushed_authorization_requests().take(&token.hash())` を呼び、すぐコミットする（以降の失敗でも行は戻らない）。
  4. `None`、`is_expired(now)`、保存した `client_id` がクエリの `client_id` と文字列として違う、のどれかなら `InvalidRequestUri`。
  5. `params` を `AuthorizeParams::from_pairs(保存したパラメータ ＋ ("client_id", クエリの client_id))` で置き換え、`entry = RequestEntry::FromPushed` として今の手順 1 以降（CIMD の準備、クライアントの検索、`validate_request`、要求の作成、`proceed`）に進む。クエリのほかのパラメータは使わない。
- `request_uri` がなければ `entry = RequestEntry::Front`。
- B.（`validate_request` の中、§4.4）`entry == Front` で、`deps.config.require_pushed_authorization_requests || client.require_pushed_authorization_requests()` なら、`RequestInvalid::Rejected{ rejection: Rejection{InvalidRequest, "pushed authorization request is required"}, .. }` を返し、`start` が `reject` する。

`NonRedirectableError`（`error.rs`）に足す:

```rust
    /// `request_uri` is malformed, unknown, expired, already used, or was pushed by another
    /// client (RFC 9126 §4).
    InvalidRequestUri,
```

`resume`、`decide`、ログイン、保留のエラーの流れは変えない（`start` が作る `AuthorizationRequest` は入口によらず同じ形）。

### 4.7 クライアント認証の `aud`（`crates/application/src/token/mod.rs`）

- `Endpoint` に `PushedAuthorization` を足し、`authenticate_client` を `pub(crate)` にする。
- アサーションの `aud` の候補: `Endpoint::PushedAuthorization => vec![issuer, &token_endpoint, &par_endpoint]`（`par_endpoint = format!("{issuer}/par")`）。
- 認証方式の有効・無効（`disabled_auth_methods`、公開クライアントの可否）と失敗の監査は `/token` と同じ。
- CIMD の準備（`client_metadata_documents.prepare`、`token/mod.rs` の 2 か所: 共有秘密・公開クライアントの経路と `private_key_jwt` の経路）は、`Endpoint::PushedAuthorization` のとき `ResolveEndpoint::Authorize` を渡す。これで、まだ保存していない CIMD クライアントが最初に `/par` を呼んでも文書を取得して登録する（`/token` と `/revoke`・`/introspect` は今までどおり `ResolveEndpoint::Token`）。`Endpoint` に `fn resolve_endpoint(self) -> ResolveEndpoint` を足して写す。`ResolveEndpoint` の rustdoc（`crates/application/src/client_metadata/mod.rs:39`）は「`/authorize` と `/par` は新しいクライアントを登録し、`/token`・`/revoke`・`/introspect` は登録しない」に書き直す。

### 4.8 HTTP（`komainu-http`）

- `crates/http/src/par.rs`（新規）に `pub(crate) async fn par(State, Ctx, HeaderMap, Bytes) -> Response`。`revoke.rs` と同じ形にする:
  1. `cors::request_origin` を取り、内側の処理の後で `cors::apply(&state.token, origin, client_id, &mut response)` を呼ぶ。
  2. `Content-Type` がフォームでなければ `Rejected{InvalidRequest, "The request is malformed."}`。
  3. `split_client_credentials` が `None`（認証のパラメータの重複）なら同じ `invalid_request`。
  4. `client_authentication(headers, credentials)` の `TokenError` は §4.5 の手順 1 と同じ写し方。
  5. `AuthorizeParams::from_pairs(rest)` を `state.pushed_authorization.push(ctx, auth, params)` に渡す。
- 成功: `201 Created`、本文 `{"request_uri":"…","expires_in":60}`、ヘッダーは `token_headers()`（`Content-Type: application/json;charset=UTF-8`、`Cache-Control: no-store`、`Pragma: no-cache`）。
- 失敗: 本文 `{"error":"…","error_description":"…"}`、ヘッダーは `token_headers()`。状態は `Rejected` → `400`、`InvalidClient` → `401`（`basic_attempted` なら `WWW-Authenticate: Basic realm="komainu"`）、`TemporarilyUnavailable` → `503`（説明 `The client metadata is temporarily unavailable.`）、`Server` → `500`（説明 `Temporarily unavailable.`、`tracing::error!` で記録）。`InvalidClient` の説明は `Client authentication failed.`。`oauth_error.rs` に `pushed_authorization_error_response(&PushedAuthorizationError) -> Response` を足す（`error_description` は `String` を取れる構造体にする）。
- ルート: `lib.rs` の `forms` に `.route("/par", post(par::par).options(cors::preflight))`。
- `AppState` に `pub(crate) pushed_authorization: PushedAuthorizationService` を足し、`AppState::new` の中で `PushedAuthorizationService::new(authorization.clone(), token.clone())` で作る。`AppState::new` の引数は変えない。
- メトリクス: `metrics.rs` に `pub(crate) fn count_pushed_authorization_request(result: &str)`（`komainu_pushed_authorization_requests_total`、ラベル `result`）。値は `success` か `PushedAuthorizationError::code()`。
- エラー画面: `screens.rs` の `ErrorKind` に `InvalidRequestUri`（`/// request_uri is invalid, expired or already used.`）、`default_message` は `The request_uri is invalid, expired or already used.`、`From<NonRedirectableError>` に対応を足す。状態は他の `NonRedirectable` と同じ `400`。メトリクスのラベルは今までどおり `error_page`。
- メタデータ（`metadata.rs`）: `AuthorizationServerMetadata` に `pub pushed_authorization_request_endpoint: String`（`format!("{issuer}/par")`、`introspection_endpoint` の次）と `pub require_pushed_authorization_requests: bool`（`ServerCapabilities::require_pushed_authorization_requests`、常に出す）を足す。

### 4.9 クライアントの `require_pushed_authorization_requests`

| 入口 | 形 | 省略時 | 不正な値 | 出力 |
|---|---|---|---|---|
| 管理 CLI `client create` | `--require-pushed-authorization-requests`（フラグ） | false | — | `client show` の人向けの出力に `require_pushed_authorization_requests: true\|false`、JSON の出力にフィールド |
| 管理 CLI `client update` | `--require-pushed-authorization-requests true\|false` | 変えない | clap のエラー | 同上 |
| DCR（登録と RFC 7592 の更新） | JSON の真偽値 | false | `invalid_client_metadata`、`require_pushed_authorization_requests must be a boolean` | 登録・読み出し・更新の応答に常に出す |
| CIMD | JSON の真偽値 | false | 文書を拒否（`TerminalReason::InvalidDocument`） | — |

- application の `RegisterClient` に `pub require_pushed_authorization_requests: bool`、`ClientView` に同名の `bool` を足し、`AdminService` の登録・更新が `NewClient`・`ClientUpdate` に写す。更新の入力型（`ClientUpdate` を直接使っていなければその型）にも `Option<bool>` を足す。
- 必須化したクライアントの PAR 自体は、§4.5 の検証で特別に扱わない。

### 4.10 設定

- `ApplicationConfig`（`crates/application/src/config.rs`）:
  - `pub pushed_authorization_request_ttl: Duration`（既定 60 秒）と `with_pushed_authorization_request_ttl(value)`。setter は既存の `with_authorization_request_ttl` と同じく値をそのまま入れる（丸めない）。
  - `ApplicationConfig::validate` に検査を足す: 1 秒未満か 600 秒を超えたら `ApplicationConfigError::PushedAuthorizationRequestTtlOutOfRange`（`#[error("pushed_authorization_request_ttl must be between 1 and 600 seconds")]`）。`ApplicationConfigError` は `#[non_exhaustive]` ではないので、列挙子の追加は破壊的変更（§2.5 の一覧に入れる）。
  - `pub require_pushed_authorization_requests: bool`（既定 false）と `with_require_pushed_authorization_requests(value)`。
- `ServerCapabilities` に `pub require_pushed_authorization_requests: bool` を足し、`ServerCapabilities::new` が `config.require_pushed_authorization_requests` を写す。
- サーバーの設定（`crates/server/src/config.rs` の `OauthConfig` と組み込みの既定の TOML、`config/komainu.example.toml`）:

  ```toml
  [oauth]
  # Lifetime of a request_uri issued by /par (RFC 9126). 1 to 600.
  pushed_authorization_request_ttl_secs = 60
  # Require every client to use /par.
  require_pushed_authorization_requests = false
  ```

  `pushed_authorization_request_ttl_secs` が 0 なら `oauth.pushed_authorization_request_ttl_secs must be 1 or greater`、600 を超えたら `oauth.pushed_authorization_request_ttl_secs must be 600 or less` で起動に失敗する。`crates/server/src/wiring.rs` で `ApplicationConfig` に写す。

## 5. コンポーネント詳細

§4 で足りる。実装上の注意だけを書く。

- `start` の切り出し（§4.4）は振る舞いを変えないリファクタリングとして先に行い、既存のテストがそのまま通ることを確かめてから `request_uri` を足す。
- `/authorize` で取り出した後に CIMD の文書が一時的に取れない（`ClientMetadataUnavailable`）などで失敗しても、`request_uri` は戻らない。クライアントは `/par` からやり直す（文書に書く）。
- `validate_request` は `uow` を借りるだけで、コミットとロールバックは呼び出し側が決める。

実装で確かめた事実（利用者に見える振る舞いは `docs/security/rfc9126.md` にも書いた）。

- PAR を使わない `/authorize` でも、`request` の重複は `invalid_request`（`a parameter appears more than once`）のリダイレクトで、`request_uri` の重複はエラー画面（`NonRedirectableError::DuplicateParameter`）で拒否する。
- 管理者が CLI で DCR・CIMD のクライアントの `require_pushed_authorization_requests` を `true` にしても、クライアント自身の RFC 7592 の更新（省略すると `false`）や CIMD の文書の再取得で書き戻される。強制するならサーバー全体の `oauth.require_pushed_authorization_requests` を使う。
- `request_uri` を取り出した後に失敗しても、`request_uri` は戻らない。クライアントは `/par` からやり直す。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
  T2 --> T3
  T1 --> T4
  T3 --> T5
  T4 --> T5
```

### T1. ドメイン、port、保存

- 依存: なし
- 対象: `crates/domain/src/authorization/pushed.rs`（新規）、`crates/domain/src/authorization/mod.rs`、`crates/domain/src/lib.rs`、`crates/domain/src/client/client.rs`、`crates/application/src/port/repository.rs`、`crates/application/src/port/store.rs`、`crates/application/src/port/mod.rs`、`crates/application/src/lib.rs`、`crates/adapter-postgres/migrations/0018_pushed_authorization_requests.sql`（新規）、`crates/adapter-postgres/src/pushed_authorization_request.rs`（新規）、`crates/adapter-postgres/src/{lib,uow,client,purge}.rs`、`crates/server/src/cleanup.rs`（`PurgeCounts` の件数のログに `pushed_authorization_requests` を足す）、`crates/testkit/src/store.rs`、`crates/testkit/tests/in_memory_conformance.rs`、`crates/testkit/src/conformance/cases.rs`、`NewClient`・`ClientRecord` を作る既存のコード（admin、DCR、CIMD、testkit の fixtures、examples、テスト。値は `false`）
- 内容: §4.1、§4.2、§4.3
- 完了条件: `PushedAuthorizationRequest` の `is_expired` の境界（`expires_at == now` で期限切れ）と `Debug` が値を出さないことの単体テストがある。適合テスト（insert、take の 2 回目が `None`、期限切れも返す、重複の insert が `Conflict`、purge の件数、削除済みクライアントの行の削除、`delete_unused_metadata_document` での行の削除、クライアントの新しい列の往復）がインメモリと Postgres の両方で通る。既存テストが通る
- 検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run -p komainu-domain -p komainu-testkit -p komainu-adapter-postgres --features pg-tests`、`cargo build --workspace --all-targets --features pg-tests`

### T2. 検証の共通化と `/authorize` の `request_uri`

- 依存: T1
- 対象: `crates/application/src/authorization/validate.rs`（新規）、`crates/application/src/authorization/mod.rs`、`crates/application/src/authorization/params.rs`、`crates/application/src/authorization/error.rs`、`crates/application/src/config.rs`（§4.10 の 2 項目と `ServerCapabilities` は T5 でなくここで足す）、`crates/application/src/capabilities.rs`、`crates/http/src/screens.rs`、`crates/application/tests/pushed_authorization.rs`（新規）、`crates/http/tests/` の該当テスト
- 内容: §4.4、§4.6、§4.8 のエラー画面、§4.10 の `ApplicationConfig` と `ServerCapabilities`
- 完了条件: 切り出しの後も既存の認可のテストが期待値を変えずに通る（N-3）。application のテストで、テスト内で `PushedAuthorizationRequest` を直接 insert して F-4（保存した値で同意画面と認可コードができる、クエリのほかの値は無視される）、F-5、F-6（形式違い、未知、期限切れ、使用済み、別のクライアント）、F-7（クライアントの値と設定の値のそれぞれで、`request_uri` なしが `invalid_request` のリダイレクトになり、DCR のクライアントでは保留になる）を確かめる。`to_pairs` と `from_pairs` の往復（`resource` の順序を含む）の単体テストがある。`ApplicationConfig::validate` が 0 秒と 601 秒の `pushed_authorization_request_ttl` を拒否する。http のテストで `InvalidRequestUri` が `400` のエラー画面になる
- 検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run -p komainu-application -p komainu-http`

### T3. `POST /par`

- 依存: T2
- 対象: `crates/application/src/authorization/pushed.rs`（新規）、`crates/application/src/authorization/mod.rs`、`crates/application/src/token/mod.rs`、`crates/application/src/client_metadata/mod.rs`（rustdoc だけ）、`crates/application/src/audit.rs`、`crates/application/src/lib.rs`、`crates/http/src/par.rs`（新規）、`crates/http/src/lib.rs`、`crates/http/src/state.rs`、`crates/http/src/oauth_error.rs`、`crates/http/src/metrics.rs`、`crates/http/src/metadata.rs`、`crates/http/tests/par.rs`（新規）、`crates/http/tests/metadata.rs`、`crates/application/tests/pushed_authorization.rs`
- 内容: §4.5、§4.7、§4.8（エラー画面を除く）
- 完了条件: application のテストで F-1、F-2（§4.5 の表と、`invalid_scope`・`invalid_target`・`invalid_authorization_details`・`unauthorized_client`・PKCE の再利用で監査が残ること）、F-3（各認証方式、本文の `client_id` の不一致）、F-10（`aud` に `/par` の URL、未保存の CIMD クライアントの最初の `/par`）、確認待ちの DCR クライアントの `/par` の成功と、検証エラーが保留されずに即時の `400` になること、F-14 の監査を確かめる。http のテストで `201` と本文・ヘッダー、`400`・`401`（`WWW-Authenticate`）、フォームでない `Content-Type`、`/par` から `/authorize` を経て `/token` で引き換えるまでの通し、CORS（許可した `Origin` と許可しない `Origin`、preflight）、`413`、メタデータの 2 項目（F-9）を確かめる
- 検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run -p komainu-application -p komainu-http`

### T4. クライアントの設定（管理 CLI・DCR・CIMD）

- 依存: T1
- 対象: `crates/application/src/admin/mod.rs`、`crates/application/src/registration/validate.rs`、`crates/application/src/registration/metadata.rs`、`crates/application/src/client_metadata/document.rs`、`crates/server/src/cli/client.rs`、`crates/server/src/cli/output.rs`、それぞれのテスト
- 内容: §4.9
- 完了条件: 管理 CLI で作成・更新・表示ができる。DCR で true・false・省略・真偽値でない値（`invalid_client_metadata`）を確かめ、応答に出る。CIMD で true・省略・真偽値でない値（文書の拒否）を確かめる
- 検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run -p komainu-application -p komainu-server --features pg-tests`

### T5. サーバーの設定、文書、CHANGELOG

- 依存: T3、T4
- 対象: `crates/server/src/config.rs`、`crates/server/src/wiring.rs`、`config/komainu.example.toml`、`docs/security/rfc9126.md`（新規）、`docs/security/README.md`、`docs/design/README.md`（ロードマップの行）、`docs/design/clients/README.md`（42 行目の「komainu にない」の記述）、`README.md`（対応 RFC の一覧）、エンドポイントやメタデータを挙げているほかの文書（`grep -rn "authorization_details_types_supported\|revocation_endpoint\|/revoke" docs README.md` で探し、エンドポイントの一覧には `/par` を、メタデータの例には `pushed_authorization_request_endpoint` と `require_pushed_authorization_requests` を足す）、`CHANGELOG.md`、本書の状態
- 内容: §4.10 のサーバーの設定。チェックリストは既存の `docs/security/rfc9396.md` の形で、RFC 9126 の各節（§2.1〜§2.4、§3、§4、§5、§7）の対応と、§2.5 の「RFC より厳しくしている点」、§5 の「取り出し後の失敗で `request_uri` は戻らない」を書く。CHANGELOG には追加した機能と破壊的変更（§2.5 の型の一覧）を書く
- 完了条件: 設定の既定値、範囲外の値の起動時のエラー（0 と 601）、`wiring` が `ApplicationConfig` に写すことのテストがある。サイトのビルドとリンクの確認が通る
- 検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run --workspace --features pg-tests`、`cargo test --doc --workspace --features pg-tests`、`cd site && npm ci && npm run build && npm run check:links`

## 7. 未決事項

なし。
