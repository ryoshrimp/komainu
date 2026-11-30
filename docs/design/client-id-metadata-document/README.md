# OAuth Client ID Metadata Document 設計書

- 状態: 実装済み
- 最終更新: 2026-11-30
- 対象の仕様: **[draft-ietf-oauth-client-id-metadata-document-03](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03)（2026-11-02）**。以降、本書で「ドラフト」と書いたらこの版を指す。別の版に追随するときは、本書・チェックリスト・rustdoc の版の表記を同時に書き換える
- 関連: [Issue #30](https://github.com/ryoshrimp/komainu/issues/30)、[動的クライアント登録設計書](../dynamic-client-registration/README.md)、[JWT Bearer アサーション設計書](../assertion/README.md)（`jwks_uri` の取得と SSRF 対策）、[保護リソースメタデータ設計書](../protected-resource-metadata/README.md)、[RFC 7591 §2](https://www.rfc-editor.org/rfc/rfc7591#section-2)（クライアントメタデータ）、[RFC 7523](https://www.rfc-editor.org/rfc/rfc7523)（`private_key_jwt`）、[RFC 8414](https://www.rfc-editor.org/rfc/rfc8414)

## 1. 概要

`client_id` に https の URL を使い、その URL に置いた JSON（クライアント ID メタデータ文書）でクライアントを表すしくみ（ドラフト）を実装する。MCP のように事前登録も動的登録もしないクライアントが、URL を名乗るだけで認可コードフローを始められる。#30 のうち DCR と RFC 9728 は実装済みで、これが残りである。

- 既定はオフ。設定で有効にし、`allowed_hosts` で受け付けるホストを絞れる。
- 初めて見る URL の `client_id` が来たら、SSRF 対策付きで文書を取得・検証し、`clients` テーブルに `origin = metadata_document` の行を作る。文書と取得時刻・期限も行に持つ。以降の認可・トークンの処理は既存のクライアントと同じ道を通る。
- 初めての取得（行の作成）は `/authorize` でだけ行う。トークン系のエンドポイントに未知の URL が来ても取得せず、`invalid_client` にする。
- 期限（`Cache-Control: max-age` を 5 分〜24 時間に収めた値、指定なしは 1 時間）が切れたら、次に `/authorize` かトークン系のエンドポイントで使われたときに取り直す。
- 文書が不正になった・`client_id` が合わない・許可リストから外れた（終端失敗）ときと、認証方式が `none` と `private_key_jwt` の間で切り替わったときは、そのクライアントのグラントをすべて失効させる。タイムアウトなどの一時的な失敗では失効させない。
- トークンエンドポイントの認証方式は `none`（`allow_public_clients = true` のときだけ）と `private_key_jwt`。
- 同意画面とログイン画面では DCR と同じく「未確認」と表示し、`client_id` のホストも出す。

## 2. 要件

### 2.1 利用者と目的

| 利用者 | 目的 |
|---|---|
| MCP クライアントなど、URL を名乗るだけのクライアント | 登録なしに、自分のメタデータ文書の URL を `client_id` にして認可コードフローを始める |
| クライアントの開発者 | 文書を書き換えるだけで、リダイレクト URI や鍵を更新する |
| komainu の運用者 | 受け付けるかどうかとホストを設定で決め、問題のあるクライアントを CLI で止める・消す |
| エンドユーザー | 同意画面で、確認されていないアプリであることと `client_id` のホスト・リダイレクト先を見て判断する |

### 2.2 スコープ

やること:

- `ClientId` が URL の形（ドラフト §3）も受け付けるようにする
- クライアントの登録元 `metadata_document` と、文書の保存（取得時刻・期限）
- 文書の取得のポートと、SSRF 対策付きの実装（既存の `ReqwestJwksFetcher` の中身を共通にする）
- 文書の検証と、`NewClient` への読み替え
- 取得・キャッシュ・作成・更新・失効を受け持つ `ClientMetadataDocumentResolver`
- `/authorize`、トークンエンドポイント（`/token`、`/revoke`、`/introspect` のクライアント認証）からの呼び出しと、エラーの返し方
- 管理者の操作（無効化・有効化・削除は可、更新とシークレットの再発行は拒否）
- 未使用の CIMD クライアントの自動削除
- 同意画面・ログイン画面・エラーの確認画面での「未確認」と `client_id` のホストの表示
- AS メタデータの `client_id_metadata_document_supported`
- ファサードと `komainu-server` の配線、設定 `[client_metadata_document]`
- ドキュメント（チェックリスト `docs/security/client-id-metadata-document.md` の新規作成、README、CHANGELOG など）

やらないこと:

- ドラフトの他の版（-03 以外）への対応
- PAR（RFC 9126）。komainu は PAR を実装していないため、ドラフトの PAR に関する規定は「該当なし」とする
- ロゴの取得・表示（ドラフト §10.9。同意画面に出さない）
- `software_statement`（文書の中にあっても無視する）
- 管理者による CIMD クライアントの事前登録・更新
- 共有シークレットによる認証（`client_secret_basic` / `client_secret_post`。ドラフト §4.1 で禁止）と `client_secret_jwt`
- `urn:ietf:params:oauth:grant-type:jwt-bearer`（発行者との紐付けは管理者の仕事なので）
- `Expires` ヘッダーや `ETag` による条件付き取得（`Cache-Control` だけを見る）
- プロセスをまたぐ取得の重複排除（プロセス内だけで行う）

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | URL の `client_id` を受け付ける | 無効のとき、URL の `client_id` の `/authorize` はエラー画面（`unknown client`）になり、文書は取得されない。有効のとき、§5.1 の規則を満たさない URL（`http://`、フラグメント付き、パスが `/`、`.` か `..` のセグメント、userinfo 付き、256 バイト以上）はエラー画面になる |
| F-2 | 許可リストで絞れる | `allowed_hosts = ["*.example.com"]` のとき、`https://app.example.com/c` は通り、`https://example.com/c` と `https://evil.test/c` は取得されずにエラー画面になる。空なら全ホストを通す |
| F-3 | 自分の識別子と衝突する URL を拒否する | `client_id` が issuer、登録済みの TrustedIssuer の ID、`access_token_audiences` のどれかと同じとき、取得せずにエラー画面になる |
| F-4 | 初回の取得でクライアントを作る | 正しい文書の URL で `/authorize` を開いたとき、`origin = metadata_document` の行ができ、同意画面が出る。監査 `client.registered`（主体 `system`、`origin = metadata_document`）が残る |
| F-5 | 文書を検証する | 次の文書のとき取得失敗（終端）になる: `client_id` が取得した URL と違う、`client_secret` か `client_secret_expires_at` がある、認証方式が共有シークレット系だけ、`jwks` と `jwks_uri` の両方がある、`jwks` に秘密鍵がある、JSON でない、5 KiB を超える、`Content-Type` が JSON でない、200 以外（408・429・5xx を除く）、`grant_types` か `response_types` の共通部分が空、`grant_types` の共通部分に `authorization_code` がない |
| F-6 | 認証方式を選ぶ | §5.3 の表のとおりに選ぶ。`private_key_jwt` を選んだクライアントは、文書の鍵で署名したアサーションでだけ認証できる。`none` を選んだクライアントが Basic などで認証情報を送ったとき `invalid_client` になる |
| F-7 | 期限切れのときだけ取り直す | 期限内は、`/authorize` を何度開いても文書は取得されない。期限が切れたあとの最初の `/authorize` かトークン要求で 1 回取得し、行の期限が延びる。`max-age=60` は 5 分、`max-age=999999` は 24 時間、指定なしは 1 時間になる |
| F-8 | 一時的な失敗ではグラントを残す | 期限切れの後の取得がタイムアウト・503 のとき、`/authorize` は 503 のエラー画面、`/token`・`/revoke`・`/introspect` は 503 `temporarily_unavailable` になる。グラントは失効せず、行の文書もそのまま残る。取得が直れば同じリフレッシュトークンが使える |
| F-9 | 終端失敗でグラントを失効させる | 期限切れの後の文書が F-5 のどれかになったとき、または許可リストから外れたとき、そのクライアントの有効なグラントがすべて `client_metadata_invalidated` で失効し、`/authorize` はリダイレクトせずにエラー画面、`/token` は `invalid_client` になる。監査 `client.metadata_invalidated` が残る |
| F-10 | 認証方式の系統の切り替えでグラントを失効させる | 文書の認証方式が `none` から `private_key_jwt` へ（またはその逆へ）変わったとき、行は新しい内容に更新され、それまでのグラントが `client_metadata_invalidated` で失効する。リダイレクト URI や鍵だけが変わったときは失効しない |
| F-11 | 変わったときだけ更新を記録する | 再取得で内容が同じなら期限だけ延び、監査は残らない。内容が変わったら `client.updated`（主体 `system`、`reason = metadata_refreshed`）が残る |
| F-12 | 取得の頻度を抑える | 同じ URL の取得中に同じ URL の要求が来たら、取得せず待たずに一時的な失敗になる（取得は 1 回だけ）。取得に失敗してから 10 秒以内の同じ URL の要求は、取得せずに直前と同じ種類（一時的・終端）の失敗になる。失敗の結果はキャッシュしない（10 秒を過ぎたら取り直す） |
| F-13 | 管理者が止められる | `client disable` した CIMD クライアントは、再取得の後も `disabled` のままで、`/authorize` はエラー画面になる。`client enable` で戻る。`client update` と `client rotate-secret` は拒否される。`client delete` すると論理削除になり、purge で物理削除されるまでその URL は使えない |
| F-14 | 未使用のクライアントを消す | 一度も使われずに `[client_metadata_document] unused_client_ttl_secs`（既定 86400、最小 3600。DCR の設定とは別で、DCR が無効でも効く）を過ぎた CIMD クライアントは、cleanup で関連する行ごと物理削除され、監査 `client.deleted`（主体 `system`、`reason = unused`）が残る。次に同じ URL が来たら作り直される |
| F-15 | 未確認と表示する | CIMD クライアントの同意画面・ログイン画面に「Unverified application」、`client_id` のホスト、リダイレクト先のホストが出る。ログイン済みでリダイレクトできるエラーになったとき、確認画面（DCR の F-1a と同じ）が出る |
| F-16 | AS メタデータで知らせる | 有効なときだけ `/.well-known/oauth-authorization-server` に `"client_id_metadata_document_supported": true` が出る。無効なときはキーごと出ない |
| F-17 | トークン系では作らない | 行のない URL の `client_id` で `/token`・`/revoke`・`/introspect` を呼ぶと、文書は取得されず `invalid_client` になり、行もできない |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | SSRF | 文書の取得は https だけ、リダイレクトに従わない、グローバルでない IP（ループバック、プライベート、リンクローカルなど）へつながない、プロキシを使わない。文書中の `jwks_uri` も既存の `JwksResolver` を通るので同じ規則になる | adapter-http のテスト（非グローバル IP、リダイレクト、http の拒否）。既存の JWKS 取得のテストが変わらず通る |
| N-2 | 資源 | 本文は既定 5 KiB（設定で変えられる、上限 64 KiB）まで読み、超えたら打ち切る。タイムアウトは 5 秒 | adapter-http のテスト |
| N-3 | 取得の頻度 | F-12。待ち合わせはしない（application は非同期の実行環境に依存しない）。URL ごとの状態は、取得が成功するか `FAILURE_BACKOFF` を過ぎれば消える（メモリが増え続けない） | application のテスト（取得の回数を数え、`fetch` の中から同じ URL の `prepare` を呼べる偽の fetcher。既存の noop-waker の `block_on` で動く） |
| N-4 | 互換性 | 無効のとき（既定）、既存の振る舞い・スナップショット・AS メタデータは変わらない | 既存のテストとスナップショットが変わらず通る |
| N-5 | 版の明示 | 実装している版（draft-ietf-oauth-client-id-metadata-document-03）が、本書・チェックリスト・関係する公開 API の rustdoc・README に書かれている | T7 の完了条件 |
| N-6 | 品質ゲート | `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo test --workspace --features pg-tests`、`python3 -m unittest discover -s scripts -p 'test_*.py'` が通る（Docker がなければ `--features pg-tests` を外し、その旨を報告する） | CI と各タスクの検証 |

### 2.5 前提と制約

- Rust（edition 2024）のワークスペース。外部の依存は増やさない（`reqwest`、`url`、`serde_json` などの既存のものだけを使う）。
- rustdoc とコード中のコメントは英語で書く。
- 次は公開 API の破壊的な変更になるので、CHANGELOG の `### Changed` に載せ、コミットは `feat(<範囲>)!:` にする。
  - `ClientId` の検証規則が広がる（URL の形を受け付ける）
  - `ClientOrigin` に `MetadataDocument` が増える
  - `ClientRecord` に `metadata_document` が増える
  - `RevocationReason` に `ClientMetadataInvalidated` が増える
  - `NonRedirectableError` に `InvalidClientMetadataDocument` が、`AuthorizeError` に `ClientMetadataUnavailable` が、`TokenError`・`RevocationError`・`IntrospectionError` に `TemporarilyUnavailable` が増える
  - `komainu_http::ErrorKind` に `InvalidClientMetadataDocument` と `ClientMetadataUnavailable` が増える
  - `Dependencies` に `client_metadata_documents` が増える
  - `ApplicationConfig` に `client_metadata_document` が増える
  - `ApplicationConfigError`（`#[non_exhaustive]` なし）に `ClientMetadataScopeUndefined`、`ClientMetadataUnusedTtlTooShort`、`ClientMetadataHostPatternInvalid` が増える
  - `ClientRepository` に `delete_unused_metadata_document` が増える（外部で実装している場合は破壊的）
  - `PurgeReport` に `unused_metadata_document_clients_deleted` が増える
  - `ConsentPrompt` と `LoginFormView` に `client_id_host` が増える
  - `AuthorizationServerMetadata` に `client_id_metadata_document_supported` が増える
  - `AuditKind` に `ClientMetadataInvalidated` が増える
  - 新しい公開型（`MetadataDocumentState`、`MetadataRefresh`、`ClientMetadataDocumentPolicy`、`HostPattern`、`ClientMetadataDocumentResolver`、`ResolveEndpoint`、`ResolveError`、`TerminalReason`、`MetadataDocumentFetcher`、`FetchedMetadataDocument`、`MetadataDocumentFetchError`、`ReqwestMetadataDocumentFetcher`、`MetadataDocumentFetcherConfig`）は `### Added` に載せる
- PostgreSQL のマイグレーションは `0013` から。
- DCR の設計（[dynamic-client-registration](../dynamic-client-registration/README.md)）の決定、特に `Client` の不変条件、`RegistrationMetadata`、未確認表示、エラーの確認画面をそのまま使う。

## 3. 全体構成

```mermaid
flowchart LR
  subgraph http[komainu-http]
    A[/authorize/] --> R
    T[/token /revoke /introspect/] --> R
  end
  subgraph app[komainu-application]
    R[ClientMetadataDocumentResolver] --> V[document::interpret]
    R --> P[(ClientRepository / GrantRepository)]
    R --> F[[MetadataDocumentFetcher port]]
  end
  subgraph adapter[komainu-adapter-http]
    F --> H[ReqwestMetadataDocumentFetcher]
    H --> S[SafeHttpClient]
    J[ReqwestJwksFetcher] --> S
  end
```

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| `ClientId` の URL 形式 | ドラフト §3 の URL を `client_id` として受け付ける | `crates/domain/src/shared/client_id.rs` | §4.1、§5.1 |
| クライアントの拡張 | 登録元 `metadata_document`、文書の状態、作成・更新 | `crates/domain/src/client/client.rs` | §4.2 |
| 保存 | 列の追加と制約、未使用の物理削除 | `crates/adapter-postgres`、`crates/testkit/src/store.rs` | §4.4、§5.6 |
| 取得のポート | 文書を取りに行く（SSRF 対策付き） | `crates/application/src/port/metadata_document.rs`、`crates/adapter-http/src/` | §4.3、§5.4 |
| 文書の検証 | JSON を検証し `NewClient` と `RegistrationMetadata` に読み替える | `crates/application/src/client_metadata/document.rs` | §5.2、§5.3 |
| リゾルバー | キャッシュの判定、取得、作成・更新・失効、監査 | `crates/application/src/client_metadata/mod.rs` | §4.5、§5.5 |
| 認可・トークンへの組み込み | 既存の `clients().find` の前にリゾルバーを呼ぶ | `crates/application/src/{authorization,token}/` | §4.6 |
| HTTP・ファサード・サーバー | エラーの対応付け、AS メタデータ、設定、配線 | `crates/http`、`crates/komainu`、`crates/server` | §4.7、§4.8 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| 保存 | `clients` に行を作る | 認可リクエスト・コード・同意・グラントが `clients(id)` を外部キーで参照しており、既存のフローをそのまま使える | メモリだけに持つ（外部キーを外す大きな変更になる） |
| HTTP の取得 | 既存の `ReqwestJwksFetcher` の中身を `SafeHttpClient` に切り出して共有 | SSRF 対策（非グローバル IP の拒否、リダイレクトなし、https だけ、サイズ上限）を一か所に保つ | 別に実装する（対策がずれる） |
| 文書のメタデータの型 | DCR の `RegistrationMetadata` を使う | 表示用の項目（`client_name` の言語タグ付きの値、`client_uri` など）が同じで、検証も流用できる | 新しい型 |
| 期限 | `Cache-Control: max-age` を 5 分〜24 時間に収める | ドラフト §6.2 がキャッシュヘッダーの尊重と上下限を求めている | 固定の期限 |

### 3.2 主要な流れ

**初回の `/authorize`**

1. `authorization::start` が `ClientId::try_new` で URL の `client_id` を受け取る。
2. 既存の `uow` を始める前に、`deps.client_metadata_documents.prepare(&deps, ctx, &client_id, ResolveEndpoint::Authorize)` を呼ぶ。
3. リゾルバーは、URL の形でなければ・無効なら何もしない（`Ok(())`）。URL の形なら §5.5 の手順で、行がない・期限切れなら取得し、検証して行を作る（または更新する）。
4. 戻ったら、`start` は今までどおり `clients().find` で行を読み、`Client::is_active` で絞る。以降の処理は変わらない。

**期限切れ後のトークン要求**

1. `token::authenticate_presented`（とアサーションの `client_id` を取り出した後）で、`uow` の前に `prepare(&deps, ctx, &client_id, ResolveEndpoint::Token)` を呼ぶ。
2. `ResolveEndpoint::Token` では、行がなければ取得せずに `Ok(())` を返す（呼び出し側の `find` で見つからず `invalid_client` になる）。行があって期限切れのときだけ取り直す。
3. 取得が一時的に失敗したら `TokenError::TemporarilyUnavailable`（503）、終端失敗なら `TokenError::InvalidClient`（401）を返す。終端失敗ではリゾルバーがグラントを失効させてから返す。

**再取得で内容が変わった**

1. リゾルバーが新しい文書から `NewClient` を作り、行を `find_for_update` で読み、`Client::refresh_metadata_document` を呼ぶ。
2. 認証方式の系統が変わっていれば、その `uow` の中で有効なグラントをすべて失効させる（理由 `client_metadata_invalidated`）。
3. 内容が同じなら期限だけを延ばす（イベントなし）。

## 4. コンポーネント間の契約

### 4.1 ドメイン: `ClientId`

`ClientId` は次のどちらかを受け付ける。どちらでもなければ今までどおり `DomainError::Invalid("client_id", ...)`。

- 今までの形: 1〜64 文字の `[A-Za-z0-9._~-]`
- URL の形: `https://` で始まり、§5.1 の規則を満たす 255 バイト以下の文字列

```rust
impl ClientId {
    /// `true` when the id is a client ID metadata document URL
    /// (draft-ietf-oauth-client-id-metadata-document-03 §3).
    pub fn is_metadata_document_url(&self) -> bool;
    /// The host of a metadata document URL (lower-cased as `url` parses it), `None` otherwise.
    /// Parses the URL on every call.
    pub fn metadata_document_host(&self) -> Option<String>;
}
```

- 比較は文字列の完全一致のまま（正規化しない。ドラフト §3）。`url::Url` で解析するのは検証とホストの取り出しのためだけで、保存・比較には元の文字列を使う。
- `ClientId` は今の `#[derive(ValueObject)]`（`String` 一つの newtype）のまま、検証の関数だけを広げる。ホストは値の中に持たず、`metadata_document_host` のたびに解析する。`url` クレートが `komainu-domain` の依存になければ、ワークスペースの既存の `url` を足す（新しい外部の依存ではない）。

### 4.2 ドメイン: クライアントの拡張（`crates/domain/src/client/client.rs`）

```rust
pub enum ClientOrigin {
    Admin,
    Dynamic,
    /// Resolved from a client ID metadata document
    /// (draft-ietf-oauth-client-id-metadata-document-03).
    MetadataDocument, // as_str: "metadata_document"
}

/// What a metadata document client carries in addition to a [`NewClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataDocumentState {
    /// The display metadata of the document (`software_statement` is always `None`).
    pub metadata: RegistrationMetadata,
    pub fetched_at: OffsetDateTime,
    /// When the cached document must be fetched again.
    pub expires_at: OffsetDateTime,
}

/// Result of [`Client::refresh_metadata_document`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetadataRefresh {
    /// Some field other than `fetched_at` / `expires_at` changed.
    pub changed: bool,
    /// The authentication method moved between `none` and `private_key_jwt`.
    pub auth_family_changed: bool,
}

impl Client {
    pub fn register_from_metadata_document(
        new: NewClient,
        state: MetadataDocumentState,
        now: OffsetDateTime,
    ) -> Result<Client, DomainError>;

    /// Replaces every field of `new` (whose `id` must equal the current one) and the state.
    /// Keeps `status` (a disabled client stays disabled), `first_used_at` and `created_at`.
    /// Records `ClientEvent::Updated` only when `changed`. Error when deleted or not a
    /// metadata document client.
    pub fn refresh_metadata_document(
        &mut self,
        new: NewClient,
        state: MetadataDocumentState,
        now: OffsetDateTime,
    ) -> Result<MetadataRefresh, DomainError>;

    /// `Some` for metadata document clients.
    pub fn metadata_document(&self) -> Option<&MetadataDocumentState>;
}

pub struct ClientRecord {
    // ...今までの項目
    /// `Some` exactly when `origin` is `MetadataDocument`.
    pub metadata_document: Option<MetadataDocumentState>,
}
```

不変条件（`check_invariants` に足す）:

- `origin == MetadataDocument` ⇔ `id.is_metadata_document_url()`。管理者登録と DCR のクライアントは URL の ID を持てない。
- `MetadataDocument` のクライアントは、`secret_hash` が `None`、`auth_method` が `None` か `PrivateKeyJwt`、`skip_consent == false`、`introspection_allowed == false`、`allowed_origins` が空、`grant_types` に `JwtBearer` を含まない。
- `MetadataDocument` のクライアントへの `update` と `rotate_secret` は `DomainError::InvalidState("client is a metadata document client")`。`disable` / `enable` / `delete` は今までどおり使える。`replace_registration` は今までどおり `Dynamic` だけ。

`RevocationReason` に `ClientMetadataInvalidated`（`"client_metadata_invalidated"`）を足す。

### 4.3 ポート: 文書の取得（`crates/application/src/port/metadata_document.rs`、新規）

```rust
/// A fetched client ID metadata document.
#[derive(Debug, Clone)]
pub struct FetchedMetadataDocument {
    pub body: String,
    /// `max-age` of `Cache-Control`; `Some(ZERO)` for `no-store` / `no-cache`; `None` when absent.
    pub max_age: Option<Duration>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MetadataDocumentFetchError {
    /// Not https, IP literal, non-global address, or redirect (SSRF guard).
    #[error("forbidden")]
    Forbidden,
    #[error("timeout")]
    Timeout,
    #[error("status {0}")]
    Status(u16),
    #[error("too large")]
    TooLarge,
    /// `Content-Type` is not `application/json` (parameters allowed).
    #[error("not json")]
    NotJson,
    #[error("transport: {0}")]
    Transport(String),
}

pub trait MetadataDocumentFetcher: Send + Sync {
    /// GET `url` with `Accept: application/json`; only a 200 response is a success.
    fn fetch<'a>(
        &'a self,
        url: &'a ClientId,
    ) -> BoxFuture<'a, Result<FetchedMetadataDocument, MetadataDocumentFetchError>>;
}
```

一時的・終端の分け方（§5.5 で使う）:

| エラー | 分類 |
|---|---|
| `Timeout`、`Transport`、`Status(408 / 429 / 500..=599)` | 一時的 |
| `Forbidden`、`TooLarge`、`NotJson`、それ以外の `Status` | 終端 |

### 4.4 ポート: 保存（`crates/application/src/port/repository.rs`）

`ClientRepository` に足す:

```rust
/// Physically deletes metadata document clients with `first_used_at IS NULL`,
/// `created_at <= created_before` and `status <> 'deleted'`, together with the rows that
/// refer to them (authorization codes, access tokens, refresh tokens, authorization
/// requests, deferred authorization errors, consents, grants, trusted issuer links).
/// Audit events are kept. Returns their ids.
fn delete_unused_metadata_document(
    &mut self,
    created_before: OffsetDateTime,
) -> BoxFuture<'_, Result<Vec<ClientId>, StoreError>>;
```

`insert` は同じ ID の行があれば今までどおり `StoreError::Conflict`。`find` / `find_for_update` / `update` は `metadata_document` も読み書きする。インメモリの保存（`crates/testkit/src/store.rs`）も上の rustdoc と同じ表（インメモリにある分）を消す。conformance では、消した後に CIMD クライアントの認可リクエスト・同意・グラントが残っていないことを確かめる。

### 4.5 アプリケーション: 設定とリゾルバー

`crates/application/src/config.rs`:

```rust
/// Policy for client ID metadata documents
/// (draft-ietf-oauth-client-id-metadata-document-03).
#[non_exhaustive]
#[derive(Debug, Clone)] // `Default` is implemented by hand (= `new(false)`)
pub struct ClientMetadataDocumentPolicy {
    /// `false` (default): URL client ids are unknown clients and nothing is fetched.
    pub enabled: bool,
    /// Empty: every host. `*.example.com` matches subdomains of `example.com` (not itself).
    pub allowed_hosts: Vec<HostPattern>,
    /// `None`: every scope the server defines.
    pub allowed_scopes: Option<Vec<ScopeToken>>,
    pub access_token_audiences: Vec<ResourceUri>,
    /// Never-used metadata document clients older than this are deleted by
    /// `MaintenanceService::purge_expired`. `None`: never. Default 24 hours, at least 1 hour.
    /// Independent of `RegistrationPolicy::unused_client_ttl`.
    pub unused_client_ttl: Option<Duration>,
}

impl ClientMetadataDocumentPolicy {
    /// Empty `allowed_hosts`, `allowed_scopes: None`, no audiences,
    /// `unused_client_ttl: Some(24 hours)` (same shape as `RegistrationPolicy::new`).
    pub fn new(enabled: bool) -> Self;
    pub fn with_allowed_hosts(self, hosts: Vec<HostPattern>) -> Self;
    pub fn with_allowed_scopes(self, scopes: Vec<ScopeToken>) -> Self;
    pub fn with_access_token_audiences(self, audiences: Vec<ResourceUri>) -> Self;
    pub fn with_unused_client_ttl(self, ttl: Option<Duration>) -> Self;
}

/// `example.com` (exact, ASCII case-insensitive) or `*.example.com` (proper subdomains).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPattern(/* ... */);
impl HostPattern {
    pub fn parse(value: &str) -> Result<Self, ApplicationConfigError>;
    pub fn matches(&self, host: &str) -> bool;
}

impl ApplicationConfig {
    pub fn with_client_metadata_document(self, policy: ClientMetadataDocumentPolicy) -> Self;
}
```

`ApplicationConfig::validate` は、`allowed_scopes` が `RegistrationPolicy` と同じく定義済みのスコープだけかを確かめる（違えば `ApplicationConfigError::ClientMetadataScopeUndefined`）。`unused_client_ttl` が 1 時間未満なら `RegistrationPolicy` と同じ要領でエラー（`ApplicationConfigError::ClientMetadataUnusedTtlTooShort`）。`impl Default` は手で書き、`new(false)` と同じ値（24 時間）にする。`HostPattern::parse` は、空文字・`*.` だけ・`*` が先頭の `*.` 以外の位置にある（`*.*.example.com` など）・ホスト名として不正な値で `ApplicationConfigError::ClientMetadataHostPatternInvalid(String)` を返す。

`crates/application/src/client_metadata/mod.rs`（新規）:

```rust
/// Which endpoint asks. Only `Authorize` may fetch a URL that has no row yet.
/// (Named so to avoid confusion with the crate-private `token::Endpoint`.)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolveEndpoint { Authorize, Token }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalReason {
    /// `client_id` in the document differs from the URL.
    ClientIdMismatch,
    /// The document or the response is invalid (F-5).
    InvalidDocument,
    /// The URL is outside `allowed_hosts`, or equals one of the server's own identifiers.
    NotAllowed,
}

#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
    /// Fetch failed transiently; nothing was changed.
    #[error("metadata document temporarily unavailable")]
    Transient,
    /// Grants were revoked if the client existed.
    #[error("metadata document rejected: {0:?}")]
    Terminal(TerminalReason),
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Share one instance (`Arc`) so that single-flight and the failure throttle are one.
pub struct ClientMetadataDocumentResolver { /* fetcher, deps parts, in-flight map */ }

impl ClientMetadataDocumentResolver {
    /// `fetcher: None` behaves as if the policy were disabled.
    pub fn new(
        fetcher: Option<Arc<dyn MetadataDocumentFetcher>>,
        clock: Arc<dyn Clock>,
    ) -> Self;

    /// Makes the stored row of `client_id` fresh. A no-op (`Ok`) when `client_id` is not a
    /// URL, the policy is disabled, or the fetcher is missing. Commits its own units of work;
    /// call it before the caller's unit of work.
    pub async fn prepare(
        &self,
        deps: &Dependencies,
        ctx: &RequestContext,
        client_id: &ClientId,
        endpoint: ResolveEndpoint,
    ) -> Result<(), ResolveError>;
}
```

`prepare` の呼び方はこの形（`deps` を引数で受け取る）だけにする。リゾルバー自身は `Dependencies` を持たない（fetcher・clock・URL ごとの状態だけを持つ）。`client_metadata` モジュールは `komainu_application::client_metadata` として公開する。

`Dependencies` に `pub client_metadata_documents: Arc<ClientMetadataDocumentResolver>` を足す。testkit の `env.rs` は `fetcher: None` で作り、`with_metadata_document_fetcher(fetcher)` で差し替えられるようにする。testkit に `StaticMetadataDocumentFetcher`（URL → `Result<FetchedMetadataDocument, MetadataDocumentFetchError>` の表と、呼ばれた回数）を足す。

監査（`crates/application/src/audit.rs`）:

| 種類 | 文字列 | 主体 | detail |
|---|---|---|---|
| 作成 | `client.registered`（既存） | `System` | `origin = metadata_document` |
| 内容の変更 | `client.updated`（既存） | `System` | `reason = metadata_refreshed`、系統が変わったら `auth_method_changed = true` |
| 終端失敗・系統の切り替えによる失効 | `client.metadata_invalidated`（新規 `AuditKind::ClientMetadataInvalidated`） | `System` | `reason = client_id_mismatch / invalid_document / not_allowed / auth_method_changed` |

グラントの失効は既存の `grant_events` で `grant.revoked` も残す。

### 4.6 アプリケーション: 認可・トークン・管理・保守への組み込み

- `authorization::start`: `ClientId::try_new` の後、`deps.store.begin()` の前に `prepare(.., ResolveEndpoint::Authorize)`。`Transient` → `AuthorizeError::ClientMetadataUnavailable`、`Terminal(_)` → `AuthorizeError::NonRedirectable(NonRedirectableError::InvalidClientMetadataDocument)`、`Store(e)` → `AuthorizeError::Store(e)`。`load_pending` / `load_deferred`（同意・ログインの後の続き）では呼ばない（行は `start` で新しくなっている）。
- 有効でないとき、URL の `client_id` は行がないので今までどおり `UnknownClient` になる（F-1）。
- `token::authenticate_presented`: `uow` の前に `prepare(.., ResolveEndpoint::Token)`。認証方式（Basic・Post・PublicId）によらず呼ぶ。`Transient` → `TokenError::TemporarilyUnavailable`、`Terminal(_)` → `TokenError::InvalidClient { basic_attempted }`（監査は、今の未知のクライアントのときと同じ扱い）、`Store(e)` → `TokenError::Server(e)`。
- アサーションの経路（`verify_client_assertion`、`token/mod.rs` の `iss` を読んだ後・`find` の前）: 同じく `prepare(.., ResolveEndpoint::Token)`。`AssertionRejected` に `Unavailable` を足し、`Transient` → `AssertionRejected::Unavailable` → `TokenError::TemporarilyUnavailable`（監査しない）。`Terminal(_)` → `AssertionRejected::Reason("metadata_document_rejected")`（既存の `client.authentication_failed` の監査に、この `reason` で残る）。`Store(e)` → `AssertionRejected::Store(e)`。
- `/revoke` と `/introspect`: 同じ `authenticate_client` を通る。`RevocationError` と `IntrospectionError` に `TemporarilyUnavailable` を足し、`revoke`（`token/mod.rs` の 240 行付近）と `introspect`（384 行付近）の `match` で `TokenError::TemporarilyUnavailable` をそれへ写す（今は `Err(_)` で `StoreError::Other` にしている）。`code()` は `"temporarily_unavailable"`。`/introspect` は `introspection_allowed = false` のため、認証の後で今までどおり拒否される。
- `none` を選んだクライアントの認証は、既存の public クライアントの規則（`client_type() == Public && allow_public_clients`）をそのまま使う。`allow_public_clients = false` のときは §5.3 のとおり `none` を選ばないので、`none` だけの文書は終端失敗になる。
- `is_unverified(client)` は `Dynamic` か `MetadataDocument` のとき `true`。`ConsentPrompt` と `LoginFormView` に `client_id_host: Option<String>`（`MetadataDocument` のときだけ `Some`）を足す。エラーの確認画面（`ErrorRedirectConfirmation`）も `is_unverified` を使っているので、そのまま CIMD にも効く。
- `AdminService::update_client` / `rotate_client_secret` は、行を読んだ後、ドメインのメソッドを呼ぶ前に `origin == MetadataDocument` を調べ、そうなら既存の `AdminError::Conflict` を返す（`From<DomainError>` の対応は変えない。ドメインの `InvalidState` は保険として残る）。`register_client` は URL の ID を受け付けない（不変条件で拒否され、今までどおり `AdminError::Invalid`）。
- `MaintenanceService::purge_expired`: `client_metadata_document.unused_client_ttl` が `Some(ttl)` かつ CIMD が有効なら、`delete_unused_metadata_document(now - ttl)` を呼び、ID ごとに `client.deleted`（主体 `System`、`reason = unused`、`origin = metadata_document`）を残す。`PurgeReport` に `unused_metadata_document_clients_deleted: u64` を足す。

### 4.7 HTTP（`crates/http`）

- `screens.rs` の公開 enum `ErrorKind` に 2 つ足す。
  - `InvalidClientMetadataDocument`: 文言「The application's metadata could not be verified.」。`impl From<NonRedirectableError> for ErrorKind` で `NonRedirectableError::InvalidClientMetadataDocument` から写す。
  - `ClientMetadataUnavailable`: 文言「The application's metadata is temporarily unavailable. Please try again later.」。
- `Screens` に `pub(crate) fn metadata_unavailable(&self) -> Response`（503、`ErrorKind::ClientMetadataUnavailable`）を足す。既存の `unavailable()`（500、`ErrorKind::TemporarilyUnavailable`）は変えない。
- `authorize_failure`: `AuthorizeError::ClientMetadataUnavailable` → `screens.metadata_unavailable()`（503）。`InvalidClientMetadataDocument` は `screens.bad_request(error)` の既存の道（400 のエラー画面）。どちらもクライアントへはリダイレクトしない（ドラフト §6.1）。
- `token_error_response`・`revocation_error_response`・`introspection_error_response`（`oauth_error.rs`。名前は今のものに合わせる）: `TemporarilyUnavailable` → 503、`error = "temporarily_unavailable"`、`Cache-Control: no-store`。`TokenError::code()` は `"temporarily_unavailable"`。
- `AuthorizationServerMetadata` に `client_id_metadata_document_supported: bool`（`false` のときは `skip_serializing`）を足す。`AppState::with_client_metadata_document(enabled: bool)` で `true` にし、メタデータを作り直す（`with_registration` と同じ要領）。
- 同意・ログイン画面のテンプレートに `client_id_host` を出す（`Client ID host: {host}`）。スナップショットを足す。

### 4.8 ファサードとサーバー

- `komainu::KomainuBuilder::with_metadata_document_fetcher(Arc<dyn MetadataDocumentFetcher>)` と、`ApplicationConfig` の `client_metadata_document.enabled` が `true` で fetcher が指定されていなければ `ReqwestMetadataDocumentFetcher::new(MetadataDocumentFetcherConfig::default())` を使う（JWKS と同じ要領）。`AppState::with_client_metadata_document(policy.enabled)` を呼ぶ。
- `komainu-adapter-http`:

```rust
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct MetadataDocumentFetcherConfig {
    pub timeout: Duration,            // default 5s
    pub max_body_bytes: usize,        // default 5120, at most 65536
    pub allow_non_global_for_testing: bool, // default false
}
pub struct ReqwestMetadataDocumentFetcher { /* SafeHttpClient */ }
impl ReqwestMetadataDocumentFetcher {
    pub fn new(config: MetadataDocumentFetcherConfig) -> Result<Self, FetcherBuildError>;
}
```

  `FetcherBuildError` は `ReqwestJwksFetcher::new` の今のエラー型をそのまま使う（型名は今のものに合わせる）。

- `komainu-server` の設定 `[client_metadata_document]`:

```toml
[client_metadata_document]
enabled = false
allowed_hosts = []            # "app.example.com" / "*.example.com"
allowed_scopes = []           # empty: every defined scope
access_token_audiences = []
max_document_bytes = 5120     # 1..=65536
unused_client_ttl_secs = 86400 # 0: never delete; otherwise at least 3600
```

  `config.rs` に `ClientMetadataDocumentConfig` と `client_metadata_document_parts()`（`registration_parts()` と同じ形）を足し、`wiring.rs` で `ClientMetadataDocumentPolicy` と fetcher を作る。

## 5. コンポーネント詳細

### 5.1 URL の規則（ドラフト §3、§10.1）

`ClientId` の URL の形は次をすべて満たす。

- 255 バイト以下
- `url::Url` で解析でき、スキームが `https`
- userinfo（ユーザー名・パスワード）がない
- フラグメント（`#`）がない
- パスが空でも `/` でもない
- パスのセグメントに `.` と `..` がない（`url` が解析で取り除く前の元の文字列で、`/./`、`/../`、末尾の `/.`、`/..` を探す。`%2e` の形も同じ扱い）
- 元の文字列が `url::Url` の文字列化と一致しなくてもよい（比較は元の文字列で行う）。ただし、ホストに大文字がある・既定のポート `:443` を書いている、などで一致しない URL も受け付ける
- クエリは許す（ドラフトは SHOULD NOT なので拒否しない）

次はリゾルバーの中で確かめる（`ClientId` の型の規則ではない。終端失敗 `NotAllowed`）。

- ホストが IP アドレスのリテラルでない（取得側の `Forbidden` でも止まるが、先に止める）
- `allowed_hosts` が空でなければ、どれかに一致する
- issuer（`ApplicationConfig::issuer`）、`IssuerId::try_new(url)` で引ける TrustedIssuer の ID、`access_token_audiences`（CIMD の設定のものと DCR の設定のもの）と一致しない

### 5.2 文書の検証（`client_metadata/document.rs`）

`fn interpret(url: &ClientId, body: &str, policy: &ClientMetadataDocumentPolicy, config: &ApplicationConfig) -> Result<(NewClient, RegistrationMetadata), TerminalReason>`

1. JSON のオブジェクトとして解析する。できなければ `InvalidDocument`。
2. `client_id` が文字列で、`url` の文字列と完全に一致する。違えば `ClientIdMismatch`。
3. `client_secret`、`client_secret_expires_at` があれば `InvalidDocument`（ドラフト §4.1）。
4. `jwks` と `jwks_uri` が両方あれば `InvalidDocument`。`jwks` は既存の `JwksDocument` で検証し、秘密鍵の項目（`d`、`p`、`q`、`dp`、`dq`、`qi`、`k`）を含む鍵があれば `InvalidDocument`。
5. 認証方式を §5.3 で選ぶ。選べなければ `InvalidDocument`。
6. `grant_types`（なければ `["authorization_code"]`）と、サーバーが受け付ける集合（`authorization_code`、`refresh_token`、`private_key_jwt` のときだけ `client_credentials`）の共通部分を取る。空か、`authorization_code` を含まなければ `InvalidDocument`（行は `/authorize` でしか作られないため。`client_credentials` は `authorization_code` と併せて宣言した `private_key_jwt` のクライアントだけが使える）。知らない値は無視する（ドラフト §6）。
7. `response_types`（なければ `["code"]`）に `code` がなければ `InvalidDocument`。`code` 以外は無視する。`grant_types` に `authorization_code` が残っていなければ `response_types` は見ない。
8. `scope`（空白区切り）と `allowed_scopes`（`None` なら定義済みの全部）の共通部分を `allowed_scopes` と `default_scopes` にする。`scope` がなければ許可されている全部。共通部分が空なら `InvalidDocument`。知らないスコープは無視する。
9. 表示用のメタデータ（`client_name` とその言語タグ付き、`client_uri`、`logo_uri`、`tos_uri`、`policy_uri`、`contacts`、`software_id`、`software_version`）は DCR の `registration/validate.rs` の読み取り規則をそのまま使う（`software_statement` は無視し、常に `None`）。規則に反したら `InvalidDocument`。`client_uri` が `client_id` と同じオリジンかは確かめない（ドラフト §4.4）。
10. `name`（`ClientName`）は `client_name`（言語タグなし）、なければ `client_id` のホスト。100 文字を超えたら先頭 100 文字。
11. `redirect_uris` を `RedirectUri` で解析し、`Client::check_redirect_uris(client_type, grant_types, uris)` で確かめる。だめなら `InvalidDocument`。ループバックのポートの扱いは既存の `RedirectUri` のまま（ドラフト §4.2）。
12. `NewClient` の残りは固定値: `skip_consent = false`、`allowed_origins = []`、`access_token_format = Opaque`、`access_token_audiences = policy.access_token_audiences`、`access_token_signing_alg = Rs256`、`introspection_allowed = false`、`introspection_signed_response_alg = Rs256`、`introspection_resources = []`。`client_type` は `none` なら `Public`、`private_key_jwt` なら `Confidential`。`keys` は `jwks` / `jwks_uri` から（`private_key_jwt` でないときは `None`。文書に鍵があっても使わない）。

DCR の検証の関数を流用するときは、`pub(crate)` で切り出してよい。DCR の振る舞いは変えない。

### 5.3 認証方式の選び方（ドラフト §5）

`supported` は、`allow_public_clients` が `true` なら `[private_key_jwt, none]`、`false` なら `[private_key_jwt]`（この優先順）。

| 文書 | 候補 |
|---|---|
| `token_endpoint_auth_methods_supported`（複数形）がある | その配列。単数形もあるとき、単数形が配列に含まれなければ `InvalidDocument` |
| 単数形 `token_endpoint_auth_method` だけ | その 1 つ |
| どちらもない | `["none"]`（RFC 7591 の既定 `client_secret_basic` ではない） |

候補のうち `supported` に入っているものを、`supported` の優先順で 1 つ選ぶ（両方あれば `private_key_jwt`）。知らない方式は無視する。1 つも選べなければ `InvalidDocument`。候補が共有シークレット系（`client_secret_basic`、`client_secret_post`、`client_secret_jwt`）だけでも同じ。`private_key_jwt` を選んだのに `jwks` も `jwks_uri` もなければ `InvalidDocument`。

`none` のクライアントが認証情報を送ったときは、既存の認証の規則で `invalid_client` になる（ドラフト §5 の「送ってきたら `invalid_client`」）。

### 5.4 取得（`crates/adapter-http`）

- `SafeHttpClient`（`pub(crate)`）を `lib.rs` から切り出す。今の `ReqwestJwksFetcher` の作り方（`GlobalOnlyResolver`、`redirect::Policy::none()`、`no_proxy`、`https_only`、IP リテラルの拒否、`status != 200` で `Status`、本文の上限、`map_error`）をそのまま移し、上限とタイムアウトを引数にする。`ReqwestJwksFetcher` の公開 API と振る舞いは変えない。
- `ReqwestMetadataDocumentFetcher::fetch` は `Accept: application/json` を付けて GET し、`Content-Type` の MIME 型が `application/json` でなければ `NotJson`。`Cache-Control` を解析して `max_age` を返す（`no-store` か `no-cache` があれば `Some(0)`、`max-age=N` があれば `Some(N 秒)`、解析できない値は無視して `None`）。
- URL は `ClientId` の元の文字列をそのまま使う。

### 5.5 リゾルバーの手順（`ClientMetadataDocumentResolver::prepare`）

定数: `MIN_TTL = 5 分`、`MAX_TTL = 24 時間`、`DEFAULT_TTL = 1 時間`、`FAILURE_BACKOFF = 10 秒`。

1. `client_id` が URL でない、`enabled = false`、fetcher がない → `Ok(())`。
2. §5.1 の後半（IP リテラル、`allowed_hosts`、自分の識別子との衝突）を確かめる。だめなら手順 8 の終端失敗（`NotAllowed`）へ。
3. `uow` を始めて `clients().find` で行を読み、`uow` を閉じる。行があり、`status == Deleted` なら `Ok(())`（呼び出し側の `find` + `is_active` で拒否される）。行があって `now < expires_at` なら `Ok(())`。行がなく `endpoint == ResolveEndpoint::Token` なら、取得せずに `Ok(())`（F-17。呼び出し側で `invalid_client` になる）。
4. URL ごとの状態を見る（プロセス内の `std::sync::Mutex<HashMap<ClientId, Slot>>`。`fetch` を待つ間はロックを持たない）。
   - 取得中なら、待たずに `Err(Transient)` を返す（`JwksResolver` の `fetching` と同じ考え方。非同期の実行環境に依存しないため）。
   - 直前の失敗から `FAILURE_BACKOFF` 以内なら、その失敗の種類を返す（終端なら手順 8 のグラントの失効は行わない。既に行われている）。
   - それ以外は自分が取得役になり、`Slot` を「取得中」にする。取得が終わったら（`Drop` でも確実に）、成功なら `Slot` を消し、失敗なら失敗の種類と時刻だけを残す（`FAILURE_BACKOFF` を過ぎた `Slot` は次に見たときに消す）。
5. `fetcher.fetch(client_id)`。エラーを §4.3 の表で分ける。一時的なら `Err(Transient)`（行は変えない）。終端なら手順 8 へ（`InvalidDocument`）。
6. `document::interpret`。エラーなら手順 8 へ。
7. `expires_at = now + clamp(max_age.unwrap_or(DEFAULT_TTL), MIN_TTL, MAX_TTL)`。`uow` を始めて `find_for_update`。
   - 行がない → `Client::register_from_metadata_document` して `insert`。`Conflict` なら（他のプロセスが先に作った）`uow` を捨てて `Ok(())`。監査 `client.registered`。
   - 行がある → 行の `fetched_at` が今回の `fetched_at` 以上なら（他が先に更新した）何もしない。そうでなければ `refresh_metadata_document`。`auth_family_changed` なら有効なグラントをすべて `ClientMetadataInvalidated` で失効させ、監査 `client.metadata_invalidated`（`reason = auth_method_changed`）。`changed` なら監査 `client.updated`。`update` して `commit`。
   - `Ok(())`。
8. 終端失敗: `uow` を始めて `find_for_update`。行があって `Deleted` でなければ、有効なグラントをすべて `ClientMetadataInvalidated` で失効させ、監査 `client.metadata_invalidated`（`reason` は理由に応じて）を残して `commit`。行は消さず、文書と期限も変えない（エラーはキャッシュしないので、次は `FAILURE_BACKOFF` の後に取り直す）。`Err(Terminal(reason))`。

`prepare` のログ（`tracing`）は実装していない（application クレートは `tracing` に依存しない）。監査とメトリクスだけで追う。

### 5.6 保存（PostgreSQL、`0013_client_id_metadata_document.sql`）

```sql
ALTER TABLE clients DROP CONSTRAINT clients_origin_check;
ALTER TABLE clients ADD CONSTRAINT clients_origin_check
    CHECK (origin IN ('admin', 'dynamic', 'metadata_document'));
ALTER TABLE clients
    ADD COLUMN metadata_fetched_at timestamptz,
    ADD COLUMN metadata_expires_at timestamptz;
ALTER TABLE clients DROP CONSTRAINT clients_dynamic_check;
ALTER TABLE clients ADD CONSTRAINT clients_dynamic_check
    CHECK ((origin = 'dynamic') = (registration_token_hash IS NOT NULL));
ALTER TABLE clients ADD CONSTRAINT clients_registration_metadata_check
    CHECK ((origin IN ('dynamic', 'metadata_document')) = (registration_metadata IS NOT NULL));
ALTER TABLE clients ADD CONSTRAINT clients_metadata_document_check
    CHECK ((origin = 'metadata_document')
           = (metadata_fetched_at IS NOT NULL AND metadata_expires_at IS NOT NULL));
CREATE INDEX clients_unused_metadata_document_idx ON clients (created_at)
    WHERE origin = 'metadata_document' AND first_used_at IS NULL AND status <> 'deleted';

ALTER TABLE grants DROP CONSTRAINT grants_revocation_reason_check;
ALTER TABLE grants ADD CONSTRAINT grants_revocation_reason_check
    CHECK (revocation_reason IN ('code_replay', 'refresh_token_replay', 'client_disabled',
        'user_disabled', 'client_request', 'client_deleted', 'client_metadata_invalidated'));
```

- `origin` の CHECK 制約の名前は、`0012` が `ADD COLUMN ... CHECK` で作った自動の名前（`clients_origin_check`）を前提にする。違えば実装時に `\d clients` で確かめた名前にする。
- 文書の表示用メタデータは既存の `registration_metadata`（jsonb）に入れる。
- `delete_unused_metadata_document` は、対象の ID を `SELECT ... FOR UPDATE` で決め、`purge.rs` の削除済みクライアントの消し方と同じ順（`authorization_codes`、`access_tokens`、`refresh_tokens`、`authorization_requests`、`deferred_authorization_errors`、`consents`、`grants`、最後に `clients`。TrustedIssuer との紐付けは `ON DELETE CASCADE` で消える）で消す。§4.4 の rustdoc の表と同じである。監査ログは消さない。
- `clients.id` は `text` のままでよい（長さの制約はない）。

### 5.7 画面

- 同意画面・ログイン画面: DCR の「Unverified application」とリダイレクト先ホストの表示に、`client_id_host` があれば「Client ID host: {host}」を足す。`client_name` は文書の値（自己申告）を出す。
- エラーの確認画面（DCR の F-1a）: `is_unverified` が `true` になるので、ログイン済みのリダイレクトできるエラーでも確認画面を挟む。表示する内容は DCR と同じ。
- 取得の失敗の画面: 一時的なら新しい `metadata_unavailable`（503、`ErrorKind::ClientMetadataUnavailable`）、終端なら `bad_request`（400、`ErrorKind::InvalidClientMetadataDocument`）。どちらもクライアントへのリンクやリダイレクトを出さない。

### 5.8 セキュリティ上の注意

- 文書の値はすべて自己申告である。`client_name` で他のアプリを名乗れるので、画面では必ず `client_id` のホストを並べて出す（ドラフト §10.6）。
- 同意は `client_id`（URL の文字列）ごとに記録されるので、ホストが同じでもパスが違えば別のクライアントになる（ドラフト §10.12）。
- 文書の取得と `jwks_uri` の取得は、どちらも非グローバル IP を拒否する（ドラフト §10.7）。`allow_non_global_for_testing` はテスト専用で、サーバーの設定からは変えられない。
- 自分の issuer などと同じ URL を拒否し、なりすましを防ぐ（ドラフト §10.1）。komainu が発行する `client_id`（UUID v7）は `https://` で始まらない（ドラフト §9.1）。
- 未使用の CIMD クライアントは物理削除する。消えても次に作り直されるだけなので、論理削除の猶予は要らない。管理者の `delete` は論理削除で、purge までは同じ URL を使えない（ブロックしたいときは `disable` を使う、と文書に書く）。

## 6. タスク計画

```mermaid
flowchart TD
  T1[T1 ClientId・ドメイン・保存] --> T2[T2 取得のポートと実装]
  T1 --> T3[T3 文書の検証とリゾルバー]
  T2 --> T3
  T3 --> T4[T4 認可・トークンへの組み込み]
  T4 --> T5[T5 管理・保守・画面]
  T5 --> T6[T6 HTTP・ファサード・サーバー]
  T6 --> T7[T7 ドキュメント]
```

### T1. `ClientId` の URL 形式・クライアントの拡張・保存

- 依存: なし
- 対象: `crates/domain/src/shared/client_id.rs`、`crates/domain/src/client/{client.rs,mod.rs}`、`crates/domain/src/token/grant.rs`、`crates/domain/src/lib.rs`、`crates/application/src/port/repository.rs`、`crates/application/src/support.rs`（`RevocationReason` の文字列）、`crates/adapter-postgres/migrations/0013_client_id_metadata_document.sql`、`crates/adapter-postgres/src/{client.rs,grant.rs}`（必要なもの）、`crates/testkit/src/store.rs`、`crates/testkit/src/conformance/{cases.rs,fixtures.rs}`、既存の呼び出し側のコンパイル修正（`ClientRecord` の新しい項目）
- 内容: §4.1、§4.2、§4.4、§5.1 の前半、§5.6
- 完了条件:
  - `ClientId::try_new` が、今までの形と §5.1 の URL を受け付け、§2.3 F-1 に挙げた不正な URL と 256 バイトの URL を拒否する。`https://Example.com/c` と `https://example.com/c` は別の ID として扱われる
  - `metadata_document_host` が `https://app.example.com:8443/c` で `Some("app.example.com")` を返し、今までの形の ID で `None` を返す
  - 管理者登録（`Client::register`）と `register_dynamic` に URL の ID を渡すとエラーになり、`register_from_metadata_document` に今までの形の ID を渡すとエラーになる
  - `register_from_metadata_document` に `client_secret_basic` や `skip_consent = true` などの §4.2 の不変条件に反する `NewClient` を渡すとエラーになる
  - `refresh_metadata_document` が、同じ内容で `changed = false`、リダイレクト URI だけ変えて `changed = true, auth_family_changed = false`、`none` → `private_key_jwt` で `auth_family_changed = true` を返し、`disabled` の状態を保つ。`deleted` のクライアントではエラーになる
  - `MetadataDocument` のクライアントへの `update` / `rotate_secret` がエラーになり、`disable` / `enable` / `delete` は成功する
  - 保存して読み直したとき、`origin`、`metadata_document`（表示用メタデータ・取得時刻・期限）が同じになる
  - `delete_unused_metadata_document` が、使われていない古い CIMD クライアントだけを §4.4 の表の行ごと物理削除し、その ID を返す（DCR・使用済み・新しい・`deleted` のものは残る）。消した後に、そのクライアントの認可リクエスト・同意・グラントが残っていない
  - グラントを `ClientMetadataInvalidated` で失効させて保存・読み直しできる
  - インメモリと PostgreSQL の両方で conformance が通る
- 検証: `cargo test -p komainu-domain`、`cargo test -p komainu-testkit`、`cargo test -p komainu-adapter-postgres --features pg-tests`、N-6 の品質ゲート

### T2. 文書の取得のポートと SSRF 対策付きの実装

- 依存: T1（ポートの引数の URL 形式の `ClientId`）
- 対象: `crates/application/src/port/{metadata_document.rs,mod.rs}`、`crates/application/src/lib.rs`、`crates/adapter-http/src/{lib.rs,safe_client.rs,metadata_document.rs}`（ファイルの分け方は既存に合わせてよい）、`crates/testkit/src/{metadata_document.rs,lib.rs}`
- 内容: §4.3、§4.8 の adapter-http の部分、§5.4。testkit の `StaticMetadataDocumentFetcher`
- 完了条件:
  - 既存の `ReqwestJwksFetcher` のテストが変わらず通る
  - `ReqwestMetadataDocumentFetcher` が、http の URL、ループバックへの解決、IP リテラル、3xx で `Forbidden` を返す（`allow_non_global_for_testing = false` のとき）
  - 本文が `max_body_bytes` を 1 バイト超えると `TooLarge`、`Content-Type: text/html` で `NotJson`、404 で `Status(404)` になる（テスト用のローカルサーバーと `allow_non_global_for_testing = true` で確かめる。https を要するテストができなければ、解析の部分を関数に切り出して単体で確かめる）
  - `Cache-Control: max-age=600` で `Some(600 秒)`、`no-store` で `Some(0)`、ヘッダーなしで `None`、`max-age=abc` で `None` になる
  - リクエストに `Accept: application/json` が付く
- 検証: `cargo test -p komainu-adapter-http`、`cargo test -p komainu-testkit`、N-6 の品質ゲート

### T3. 文書の検証とリゾルバー

- 依存: T1、T2
- 対象: `crates/application/src/client_metadata/{mod.rs,document.rs}`（新規）、`crates/application/src/config.rs`、`crates/application/src/deps.rs`、`crates/application/src/audit.rs`、`crates/application/src/registration/metadata.rs`（共通部分を `pub(crate)` にする場合だけ）、`crates/application/src/lib.rs`、`crates/testkit/src/env.rs`、`crates/komainu/src/builder.rs`（`Dependencies` の新しい項目を埋めるだけ。fetcher は `None`）、`Dependencies` を直接作っている `crates/http/tests/revoke.rs`・`crates/adapter-postgres/tests/postgres.rs`（同じく埋めるだけ）、`crates/testkit/src/metadata_document.rs`（再入できる偽の fetcher が要れば）
- 内容: §4.5、§5.1 の後半、§5.2、§5.3、§5.5
- 完了条件:
  - 無効のとき・URL でない ID のとき、`prepare` が fetcher を呼ばずに `Ok` を返す
  - 正しい文書で行ができ、`client.registered`（`origin = metadata_document`）が残る。2 回目の `prepare` は期限内なので fetcher を呼ばない
  - §2.3 F-5 の各文書で `Terminal(InvalidDocument)` か `Terminal(ClientIdMismatch)` になり、行がなければ作られない
  - §5.3 の表の各行（複数形だけ、単数形だけ、両方で単数形が含まれない、どちらもない、共有シークレットだけ、`private_key_jwt` で鍵なし、`allow_public_clients = false` で `none` だけ）が表どおりになる
  - `allowed_hosts`、issuer・TrustedIssuer・audience との衝突で `Terminal(NotAllowed)` になり、fetcher は呼ばれない
  - 期限切れで fetcher が `Timeout` のとき `Transient` になり、グラントも行も変わらない
  - 期限切れで文書が不正になったとき `Terminal` になり、有効なグラントが `client_metadata_invalidated` で失効し、`client.metadata_invalidated` が残る。行の文書と期限は変わらない
  - 期限切れで認証方式が `none` → `private_key_jwt` に変わったとき、行が更新され、グラントが失効し、`client.metadata_invalidated`（`auth_method_changed`）と `client.updated` が残る
  - 内容が同じ再取得で、期限だけが延び、監査が残らない
  - `max_age` が 60 秒・999999 秒・`None`・0 のとき、期限がそれぞれ 5 分・24 時間・1 時間・5 分後になる
  - `ResolveEndpoint::Token` で行のない URL を渡すと、fetcher を呼ばずに `Ok` を返し、行はできない
  - 取得中（偽の fetcher の `fetch` の中から同じ URL の `prepare` を呼ぶ）の 2 件目が fetcher を呼ばずに `Transient` を返し、1 件目は成功する。終わった後に URL ごとの状態が残らない
  - `unused_client_ttl` が 1 時間未満で `ApplicationConfig::validate` がエラーになる
  - 失敗の直後 10 秒以内の `prepare` は fetcher を呼ばずに同じ種類の失敗を返し、10 秒を過ぎると再び呼ぶ
  - `disabled` の行が再取得の後も `disabled` のままである
- 検証: `cargo test -p komainu-application`、N-6 の品質ゲート

### T4. 認可・トークンへの組み込み

- 依存: T3
- 対象: `crates/application/src/authorization/{mod.rs,error.rs}`、`crates/application/src/token/{mod.rs,error.rs,auth.rs}`、`crates/http/src/oauth_error.rs`、`crates/http/src/authorize.rs`、`crates/http/src/screens.rs`（`ErrorKind` の 2 つの種類、`From<NonRedirectableError>`、`metadata_unavailable`）
- 内容: §4.6 の前半（`start`、`authenticate_presented`、アサーションの経路、`/revoke`・`/introspect`、エラー）、§4.7 のエラーの対応付けとエラー画面
- 完了条件:
  - 有効なとき、正しい文書の URL で `start` すると同意画面の結果になる。無効なときは `UnknownClient` になる
  - 一時的な失敗で `start` が `ClientMetadataUnavailable`、終端失敗で `InvalidClientMetadataDocument` になり、どちらもリダイレクトの結果にならない
  - `none` の CIMD クライアントで、PKCE 付きの認可コードフローとリフレッシュが通る（`allow_public_clients = true`）
  - `private_key_jwt` の CIMD クライアントで、文書の `jwks` の鍵で署名したアサーションで `/token` が通り、別の鍵では `invalid_client` になる
  - `none` の CIMD クライアントが `client_secret` を送ると `invalid_client` になる
  - 期限切れの後の一時的な失敗で、`/token`（リフレッシュ）が `TemporarilyUnavailable` になり、直った後は同じリフレッシュトークンが使える
  - 期限切れの後の終端失敗で、`/token` が `InvalidClient` になり、直った後も古いリフレッシュトークンは `invalid_grant` になる
  - 期限切れの後の一時的な失敗で、`/revoke` と `/introspect` が `TemporarilyUnavailable` になる
  - アサーションの経路の終端失敗で `client.authentication_failed`（`reason = metadata_document_rejected`）が残る
  - 行のない URL の `client_id` で `/token` を呼ぶと、fetcher が呼ばれずに `InvalidClient` になる（F-17）
  - HTTP: `/token`・`/revoke`・`/introspect` の `TemporarilyUnavailable` が 503、`error = temporarily_unavailable`、`Cache-Control: no-store` になる。`/authorize` の一時的な失敗が 503 のエラー画面、終端失敗が 400 のエラー画面になり、`Location` を返さない。既存の `unavailable()` の 500 は変わらない
- 検証: `cargo test -p komainu-application`、`cargo test -p komainu-http`、N-6 の品質ゲート

### T5. 管理・保守・画面

- 依存: T4
- 対象: `crates/application/src/admin/{mod.rs,error.rs}`、`crates/application/src/maintenance.rs`、`crates/application/src/authorization/mod.rs`（`is_unverified`、`ConsentPrompt`、`LoginFormView`）、`crates/http/src/{screens.rs,consent.rs,login.rs}`、テンプレート、`crates/http/src/snapshots/*`、`crates/server/src/cli/client.rs`（表示に `origin` が出ていれば `metadata_document` を出す）、`crates/server/src/cleanup.rs`
- 内容: §4.6 の後半（管理、保守、画面）、§4.7 の画面、§5.7
- 完了条件:
  - `AdminService::update_client` / `rotate_client_secret` が CIMD クライアントで `AdminError::Conflict` になる（削除済みのクライアントは、CIMD でも、origin を調べる前に `load_client` が今までどおり `AdminError::ClientDeleted` を返す）。`disable_client` でグラントが失効し、再取得の後も `disabled` のまま。`enable_client` で戻る。`delete_client` で `deleted` になる
  - CIMD が有効で `client_metadata_document.unused_client_ttl` を過ぎた未使用の CIMD クライアントが `purge_expired` で消え、`client.deleted`（`reason = unused`、`origin = metadata_document`）が残り、`PurgeReport.unused_metadata_document_clients_deleted` に数が入る。DCR が無効（`registration.unused_client_ttl` が `None`）でも消える。CIMD が無効なとき・`unused_client_ttl` が `None` のときは消えない
  - `komainu-server` の cleanup のログに、消した CIMD クライアントの数が出る（`crates/server/src/cleanup.rs`）
  - CIMD クライアントの同意画面とログイン画面に「Unverified application」、`Client ID host: {host}`、リダイレクト先のホストが出る（スナップショット）
  - CIMD クライアントで、ログイン済みのまま `scope` が不正な `/authorize` を開いたとき、確認画面が出る
  - 管理者登録・DCR のクライアントの画面は今と同じ（既存のスナップショットが変わらない）
- 検証: `cargo test -p komainu-application`、`cargo test -p komainu-http`、`cargo test -p komainu-server`、N-6 の品質ゲート

### T6. HTTP・ファサード・サーバーの設定

- 依存: T5
- 対象: `crates/http/src/{metadata.rs,state.rs}`、`crates/komainu/src/{builder.rs,lib.rs}`、`crates/server/src/{config.rs,wiring.rs}`、`crates/server/tests/`（CIMD の e2e を追加）、設定の例（`crates/server` の例示 TOML があれば）
- 内容: §4.7 の AS メタデータ、§4.8
- 完了条件:
  - 無効のとき、AS メタデータに `client_id_metadata_document_supported` がない（既存のスナップショット・テストが変わらない）。有効のとき `true` が出る
  - 設定 `[client_metadata_document]` の `allowed_hosts` に `*.` だけ・空文字・`*.*.example.com` を書くと設定エラーになる。`max_document_bytes = 0` と `65537`、`unused_client_ttl_secs = 60` も設定エラーになる。`unused_client_ttl_secs = 0` は「消さない」（`None`）になる
  - ファサードで有効にし fetcher を渡さないと、`ReqwestMetadataDocumentFetcher` が既定の設定で使われる
  - e2e: `StaticMetadataDocumentFetcher` を渡した `komainu-server` の構成で、CIMD の public クライアントが PKCE 付きの認可コードフローを最後まで通り、同意画面に `client_id` のホストが出る
- 検証: `cargo test -p komainu-http`、`cargo test -p komainu`、`cargo test -p komainu-server`、N-6 の品質ゲート

### T7. ドキュメント

- 依存: T6
- 対象: `docs/security/client-id-metadata-document.md`（新規）、`docs/security/rfc8414.md`（あれば）、`docs/security/rfc9700.md`（#30 に関する行）、`README.md`、`docs/getting-started.md`（設定の例）、`docs/design/authorization-server/README.md` のロードマップ、`docs/design/dynamic-client-registration/README.md` の「やらないこと」の CIMD の行に本書へのリンク、`CHANGELOG.md`、本書の状態を「実装済み」に
- 内容: チェックリストは既存の `docs/security/*.md` の書式（節ごとに Met / Partially met / Not applicable と根拠）に合わせ、冒頭に「draft-ietf-oauth-client-id-metadata-document-03（2026-11-02）に対する確認」と書く。README には有効化の手順、`allowed_hosts`、管理者の `delete` と `disable` の違い（§5.8）を書く
- 完了条件:
  - ドラフト -03 の MUST / SHOULD / MAY がすべてチェックリストに載り、根拠のコードかテストを指している（PAR は Not applicable）
  - 実装している版（-03）が、チェックリスト、README、`ClientMetadataDocumentPolicy` と `ReqwestMetadataDocumentFetcher` と `ClientOrigin::MetadataDocument` の rustdoc に書かれている
  - CHANGELOG の `### Added` に機能が、`### Changed` に §2.5 の破壊的変更の一覧がすべて載っている
  - `docs/security/rfc9700.md` に #30 の Gap が残っていない
- 検証: `python3 -m unittest discover -s scripts -p 'test_*.py'`、`cargo test --workspace --doc`

## 7. 未決事項

なし。
