# RS 登録簿、アクセストークンと Introspection 応答の暗号化

- 責務: RS の暗号化鍵の登録と解決、JWT アクセストークンの暗号化、JWT 形式の Introspection 応答の暗号化、`JwtVerifier` の復号。RS ごとのほかの設定（寿命、scope など）は持たない
- 配置: `crates/domain/src/resource_server/`、`crates/domain/src/client/client.rs`、`crates/application/src/{admin,token,encryption}/`、`crates/application/src/port/store.rs`、`crates/adapter-postgres/`、`crates/http/src/{metadata.rs,state.rs}`、`crates/server/src/cli/`、`crates/resource-server/src/jwt/`
- 関連要件: F-9〜F-13、N-4、N-6

## 共通の型（ドメイン）

`komainu-domain` は `komainu-jose` に依存しないので、alg と enc はドメインに列挙型を持ち、アプリケーション層で `komainu-jose::jwe` の型に変換する（`impl From` は孤児ルールで書けないので、`crates/application/src/encryption/mod.rs` の `jose_alg` / `jose_enc` で変換する。「鍵の解決」）。

```rust
// crates/domain/src/shared/jwe.rs（新規。lib.rs から再公開）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JweAlgorithm { EcdhEs, EcdhEsA128Kw, EcdhEsA256Kw, RsaOaep256 }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JweEncryption { A128Gcm, A256Gcm }
// どちらも as_str（"ECDH-ES" など RFC の綴り）と FromStr（未知は DomainError::invalid(<field>, ..)）を持つ。

/// alg と enc の組（どちらか一方だけは持てない）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JweSettings { pub alg: JweAlgorithm, pub enc: JweEncryption }
```

## RS 登録簿

### 公開インターフェース

```rust
// crates/domain/src/resource_server/mod.rs（新規）
/// 登録した RS。Resource URI ごとに 1 件。
pub struct ResourceServer { /* uri, keys, encryption, created_at, updated_at */ }
impl ResourceServer {
    pub fn new(new: NewResourceServer) -> Result<Self, DomainError>;
    pub fn from_record(record: ResourceServerRecord) -> Self;
    pub fn to_record(&self) -> ResourceServerRecord;
    pub fn uri(&self) -> &ResourceUri;
    pub fn keys(&self) -> &ClientKeys;          // 既存の Jwks(JwksDocument) | JwksUri(JwksUri) を流用
    pub fn encryption(&self) -> JweSettings;
    pub fn created_at(&self) -> OffsetDateTime;
    pub fn updated_at(&self) -> OffsetDateTime;
    /// keys と encryption の差し替え。None は変えない。
    pub fn update(&self, update: ResourceServerUpdate, now: OffsetDateTime) -> Result<Self, DomainError>;
}
pub struct NewResourceServer { pub uri: ResourceUri, pub keys: ClientKeys, pub encryption: JweSettings, pub now: OffsetDateTime }
pub struct ResourceServerUpdate { pub keys: Option<ClientKeys>, pub encryption: Option<JweSettings> }
pub struct ResourceServerRecord { pub uri: ResourceUri, pub keys: ClientKeys, pub encryption: JweSettings, pub created_at: OffsetDateTime, pub updated_at: OffsetDateTime }

// crates/application/src/port/store.rs（UnitOfWork に足す。破壊的変更）
fn resource_servers(&mut self) -> &mut dyn ResourceServerRepository;

// crates/application/src/port/repository.rs（既存の repository と同じ書き方）
pub trait ResourceServerRepository: Send {
    fn find(&mut self, uri: &ResourceUri) -> BoxFuture<'_, Result<Option<ResourceServer>, StoreError>>;
    /// Takes a row lock. update と delete の前に使う。
    fn find_for_update(&mut self, uri: &ResourceUri) -> BoxFuture<'_, Result<Option<ResourceServer>, StoreError>>;
    /// uris のうち登録してあるもの（uri の昇順）。uris が空なら空。
    fn find_many(&mut self, uris: &[ResourceUri]) -> BoxFuture<'_, Result<Vec<ResourceServer>, StoreError>>;
    /// A duplicate URI is `Conflict`.
    fn insert(&mut self, rs: &ResourceServer) -> BoxFuture<'_, Result<(), StoreError>>;
    /// A missing row is `Other`.
    fn update(&mut self, rs: &ResourceServer) -> BoxFuture<'_, Result<(), StoreError>>;
    /// 消したら true、なければ false。
    fn delete(&mut self, uri: &ResourceUri) -> BoxFuture<'_, Result<bool, StoreError>>;
    /// In ascending URI order.
    fn list(&mut self, page: &ListPage<ResourceUri>) -> BoxFuture<'_, Result<Vec<ResourceServer>, StoreError>>;
}
```

future は repository だけを借りる（既存の注記のとおり、adapter は最初の `.await` の前に引数から要るものを写す）。

`UnitOfWork` に足すと、次の実装がすべて壊れるので同じタスク（T5）で足す。

- `crates/testkit/src/store.rs:136` の `InMemoryUnitOfWork`（メモリ実装の `ResourceServerRepository` と状態 `resource_servers: BTreeMap<ResourceUri, ResourceServer>` を足す）
- `crates/adapter-postgres/src/uow.rs:52` の `PgUnitOfWork`（`crates/adapter-postgres/src/resource_server.rs` を新しく作る）
- `crates/testkit/tests/in_memory_conformance.rs:119` の `BrokenUow`（ほかのメソッドと同じく失敗を返す）
- 適合テスト `crates/testkit/src/conformance/{cases.rs,fixtures.rs}` に、挿入・重複の `Conflict`・`find_many`・`find_for_update`・更新・削除（あり/なし）・`list` のページ送りのケースを足す（メモリと PostgreSQL の両方で走る）

```rust
// crates/application/src/admin/resource_server.rs（新規）
pub struct RegisterResourceServer { pub uri: String, pub keys: ClientKeys, pub alg: JweAlgorithm, pub enc: JweEncryption }
pub struct UpdateResourceServer { pub keys: Option<ClientKeys>, pub encryption: Option<JweSettings> }
#[derive(Debug, Clone)]
pub struct ResourceServerView { pub uri: ResourceUri, pub keys: ClientKeys, pub encryption: JweSettings, pub created_at: OffsetDateTime, pub updated_at: OffsetDateTime }

impl AdminService {
    /// uri は ResourceUri として解析し、不正なら AdminError::Invalid。
    /// jwks は EncryptionKeySet::from_json で読み、select(alg) で鍵が選べなければ AdminError::InvalidJwks。
    /// jwks_uri は登録時に取得しない（取得はトークンの発行時）。重複は AdminError::Conflict。
    /// 監査 ResourceServerRegistered。
    pub async fn register_resource_server(&self, ctx: &RequestContext, input: RegisterResourceServer) -> Result<ResourceServerView, AdminError>;
    /// find_for_update で読む。ない URI は AdminError::NotFound。更新後の keys と alg の組を register と同じく検査する。
    /// 監査 ResourceServerUpdated。
    pub async fn update_resource_server(&self, ctx: &RequestContext, uri: &ResourceUri, update: UpdateResourceServer) -> Result<ResourceServerView, AdminError>;
    /// ない URI は AdminError::NotFound。監査 ResourceServerRemoved。
    pub async fn remove_resource_server(&self, ctx: &RequestContext, uri: &ResourceUri) -> Result<(), AdminError>;
    /// ない URI は AdminError::NotFound。
    pub async fn get_resource_server(&self, ctx: &RequestContext, uri: &ResourceUri) -> Result<ResourceServerView, AdminError>;
    /// page.limit は list_issuers と同じく 1..=1000 に丸める。
    pub async fn list_resource_servers(&self, ctx: &RequestContext, page: ListPage<ResourceUri>) -> Result<Vec<ResourceServerView>, AdminError>;
}
```

形は既存の `admin/issuer.rs`（`register_issuer(&self, ctx, input)`、`get_issuer(&self, _ctx, id)`、`list_issuers(&self, _ctx, page: ListPage<IssuerId>)`）に合わせる。監査の種類は `AuditKind::{ResourceServerRegistered, ResourceServerUpdated, ResourceServerRemoved}`（`"resource_server.registered"`、`"resource_server.updated"`、`"resource_server.removed"`）。actor と outcome は issuer の監査と同じ。詳細に `uri`、`alg`、`enc`、`keys`（`"jwks"` か `"jwks_uri"`）を入れ、鍵の中身は入れない（`removed` は `uri` だけ）。

CLI（`crates/server/src/cli/resource_server.rs`、`crates/server/src/cli/mod.rs` の `Command::ResourceServer` と `AdminCommand::ResourceServer` に足し、`crates/server/src/lib.rs` の振り分けに足す）:

```text
komainu resource-server register --uri <URI> (--jwks-file <PATH> | --jwks-uri <URL>) --alg <ALG> --enc <ENC> [--format text|json]
komainu resource-server update <URI> [--jwks-file <PATH> | --jwks-uri <URL>] [--alg <ALG> --enc <ENC>] [--format text|json]
komainu resource-server remove <URI>
komainu resource-server show <URI> [--format text|json]
komainu resource-server list [--limit 100] [--after <URI>] [--format text|json]
```

- `--alg` は `ECDH-ES`、`ECDH-ES+A128KW`、`ECDH-ES+A256KW`、`RSA-OAEP-256`。`--enc` は `A128GCM`、`A256GCM`（clap の `ValueEnum`）。`register` では両方必須。`update` では clap の `requires` で両方そろえるか両方省く。
- `--jwks-file` と `--jwks-uri` は clap の `conflicts_with` で同時に使えない。`register` ではどちらか必須（`ArgGroup` の `required`）。
- `update` で何も指定しないと終了コード 2（`nothing to update`）。
- URI の解析と `--jwks-file` の読み込みは `issuer.rs` の `issuer_id` / `jwks` と同じく CLI で行い、失敗は `Exit::usage`（2）。
- 出力（text）:
  - `register`、`update`、`show`: issuer の `print_issuer_details` と同じく 1 行 1 項目。

    ```text
    uri: https://rs.example
    alg: ECDH-ES
    enc: A128GCM
    keys: jwks (2 keys)
    created_at: 2026-12-01T00:00:00Z
    updated_at: 2026-12-01T00:00:00Z
    ```

    `jwks_uri` のときは `keys: jwks_uri https://rs.example/jwks.json`。
  - `list`: 1 件 1 行のタブ区切り `{uri}\t{alg}\t{enc}\t{jwks|jwks_uri}`。
  - `remove`: `removed https://rs.example`。
- 出力（json）: `show` などは `{"uri":"…","alg":"…","enc":"…","jwks":<JWK Set の JSON>|null,"jwks_uri":"…"|null,"created_at":"…","updated_at":"…"}`、`list` はその配列。
- 終了コード（既存の `admin_exit` の表をそのまま使う）:

| 状況 | 終了コード | stderr |
|---|---|---|
| 成功 | 0 | なし |
| 引数の誤り（clap、URI の解析、ファイルを読めない、`nothing to update`） | 2 | clap の文か `error: <理由>` |
| `AdminError::Invalid` / `AdminError::InvalidJwks`（alg に合う鍵がない、など） | 2 | `error: invalid input: …` / `error: invalid jwks: …` |
| `AdminError::NotFound`（`update`、`remove`、`show` でない URI） | 3 | `error: not found` |
| `AdminError::Conflict`（`register` で同じ URI） | 4 | `error: already exists` |
| `AdminError::Store` ほか | 1 | `error: store error: …` |

### データ

`crates/adapter-postgres/migrations/0022_resource_servers.sql`（T5 が作る。`crates/adapter-postgres/src/lib.rs` の `Migrator::with_migrations` に `Migration::new(22, Cow::Borrowed("resource_servers"), ..)` を足す）。

```sql
CREATE TABLE resource_servers (
    uri text PRIMARY KEY CHECK (octet_length(uri) BETWEEN 1 AND 255),
    jwks text NULL,
    jwks_uri text NULL,
    encryption_alg text NOT NULL CHECK (encryption_alg IN ('ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A256KW', 'RSA-OAEP-256')),
    encryption_enc text NOT NULL CHECK (encryption_enc IN ('A128GCM', 'A256GCM')),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CHECK ((jwks IS NULL) <> (jwks_uri IS NULL))
);
```

`uri` は `ResourceUri` の正規化した文字列（クライアントの許可リストに入る値と同じ形）。クライアントの許可リストとの外部キーは張らない（RS の登録は任意で、許可リストより先に登録してもよい）。

### 受け入れ条件（RS 登録簿）

- 登録、`show`、`list`（`--after` と `--limit` のページ送り）、`update`、`remove` がメモリと PostgreSQL の両方で同じに動く（適合テスト）。
- `jwks` に alg に合う鍵がない状態で登録しようとすると `AdminError::InvalidJwks`（CLI は終了コード 2、`error: invalid jwks: …`）。
- 同じ URI の 2 回目の登録は `AdminError::Conflict`（終了コード 4）。ない URI の `update`、`remove`、`show` は `AdminError::NotFound`（終了コード 3）。
- 登録、更新、削除はそれぞれ監査に 1 件残り、詳細に鍵の中身が入らない。

## 鍵の解決

型はここだけで定義する（README §3.2 はここを参照する）。

### 公開インターフェース

```rust
// crates/application/src/encryption/mod.rs（新規）。lib.rs から pub use する
// （Dependencies の公開フィールドの型になるため。中のメソッドは pub(crate)）。
pub struct EncryptionKeyResolver { /* fetcher, clock, cache */ }
impl EncryptionKeyResolver {
    /// fetcher が None なら jwks_uri の鍵は常に NoFetcher。
    pub fn new(fetcher: Option<Arc<dyn JwksFetcher>>, clock: Arc<dyn Clock>) -> Self;
    /// keys から alg に合う鍵を 1 本選ぶ。Jwks はその場で解析し、JwksUri はキャッシュを使い、
    /// キャッシュの鍵に合うものがなければ 1 回だけ取り直す（最短再取得間隔を守る）。
    pub(crate) async fn key_for(&self, keys: &ClientKeys, alg: JweAlgorithm) -> Result<EncryptionKey, EncryptionKeyError>;
}
#[derive(Debug, thiserror::Error)]
pub(crate) enum EncryptionKeyError {
    #[error("no fetcher is configured for jwks_uri")] NoFetcher,
    #[error("fetching the JWK Set failed: {0}")] Fetch(String),
    #[error("the JWK Set is not valid")] InvalidJwks,
    #[error("no key for {0}")] NoKey(&'static str),
}

/// domain の JweAlgorithm / JweEncryption と jose の型の変換。どちらの型も application の外の
/// crate にあるので `impl From` は孤児ルールで書けない。トークンの発行（T6）と Introspection（T7）の両方がこれを使う。
pub(crate) fn jose_alg(alg: JweAlgorithm) -> KeyManagementAlgorithm;
pub(crate) fn jose_enc(enc: JweEncryption) -> ContentEncryptionAlgorithm;
```

`jose_alg` と `jose_enc` は `match` で 1 対 1 に写す（`EcdhEs` → `KeyManagementAlgorithm::EcdhEs` など。domain の 2 つの enum は `#[non_exhaustive]` にしないので `_` の腕は要らない）。`key_for` の中で `EncryptionKeySet::select(jose_alg(alg))` に使う。

`Dependencies`（`crates/application/src/deps.rs`）に公開フィールドを足す（破壊的変更、CHANGELOG に書く）:

```rust
/// Encryption keys of resource servers and clients. Shared by every clone, so the jwks_uri cache is one.
pub encryption_keys: Arc<EncryptionKeyResolver>,
```

- 組み立ては `jwks` と同じ `JwksFetcher` と `Clock` を渡す: `Arc::new(EncryptionKeyResolver::new(jwks_fetcher.clone(), clock.clone()))`。`Dependencies` を構造体リテラルで作っている箇所すべてに足す: `crates/komainu/src/builder.rs:519`、`crates/testkit/src/env.rs:35`（`with_jwks_fetcher` は `jwks` と一緒に `encryption_keys` も差し替える）、`crates/adapter-postgres/tests/postgres.rs` の 3 か所、`crates/http/tests/revoke.rs:286`、`crates/application/tests/common/mod.rs` の `reconfigured`。ファサードの公開 API（`KomainuBuilder::jwks_fetcher` など）とサーバー（`crates/server`）は変えない（ファサードの既定の `ReqwestJwksFetcher` をそのまま共有する）。
- キャッシュ: `JwksResolver` は解析ずみの `JwkSet`（`use: "sig"` 以外を読み飛ばす）を持つので共有しない。`EncryptionKeyResolver` は URI ごとに取得した JSON の文字列と取得時刻を持ち、選ぶたびに `EncryptionKeySet::from_json` で解析する。TTL（`JWKS_CACHE_TTL`、3600 秒）、最短再取得間隔（`JWKS_MIN_REFETCH_INTERVAL`、60 秒）、失敗時に有効なキャッシュを残すことは `assertion` の定数をそのまま使う。
- 選択は `EncryptionKeySet::select(alg)`（README §4.2）。
- タイムアウトと SSRF 対策は `JwksFetcher` の実装（`ReqwestJwksFetcher`）のものをそのまま使う（`private_key_jwt` のクライアントの `jwks_uri` と同じ扱い）。

## アクセストークンの暗号化

### 挿入箇所とシグネチャ

挿入箇所は `issue_access_jwt`（`crates/application/src/token/mod.rs:1725`）の 1 か所だけにする。`resolve_audiences` の呼び出しは 4 か所（`mod.rs` の 1132、1254、1593 と、`client_audiences` の中の 1714。`client_audiences` は client_credentials、`jwt-bearer`、拡張グラント（`extension.rs:512`、`516`）から使う）あるが、どれも `issue_tokens` に audience を渡すので、そこで 1 回判定すれば全グラントにかかる。

```rust
// crates/application/src/token/mod.rs

/// issue_tokens の失敗。Refused は別の UoW で監査を残してから error を返す。
pub(crate) enum IssueError {
    Token(TokenError),
    Refused { audit: Box<AuditEvent>, error: TokenError },
}
impl From<TokenError> for IssueError { /* Token(e) */ }
impl From<StoreError> for IssueError { /* Token(TokenError::Server(e)) */ }

async fn issue_tokens(
    &self,
    ctx: &RequestContext,                 // 追加（監査イベントを作るため）
    uow: &mut dyn UnitOfWork,
    client: &Client,
    grant: &Grant,
    (scope, audiences, details): (ScopeSet, Vec<ResourceUri>, AuthorizationDetails),
    refresh: bool,
    at: IssueAt<'_>,
) -> Result<TokenResponse, IssueError>;  // TokenError から変える

async fn issue_access_jwt(               // 同期から非同期に変える
    &self,
    ctx: &RequestContext,
    uow: &mut dyn UnitOfWork,
    client: &Client,
    grant: &Grant,
    (scope, audiences, details): (&ScopeSet, &[ResourceUri], &AuthorizationDetails),
    at: IssueAt<'_>,
) -> Result<IssuedAccessJwt, IssueError>;

/// 発行したアクセストークンの文字列（暗号化したときは JWE）と、JWT の jti。
pub(crate) struct IssuedAccessJwt { pub(crate) token: OpaqueToken, pub(crate) jti: String }
```

- `issue_tokens` の呼び出し 6 か所（`mod.rs` の 1145、1274、1330、1424、1601 と `extension.rs:539`）に `ctx` を足し、結果を `Step` に変える小さな関数で受ける: `Ok(r)` は今までどおり `self.issued(..)`、`Err(IssueError::Token(e))` は `Err(e)`、`Err(IssueError::Refused { audit, error })` は `Ok(Step::Refused { audit, error })`。`exchange` の `Step::Refused` の処理（`finish_rejected`、`mod.rs:1043`）は変えない。
- `issue_tokens` の中で、アクセストークンの `OpaqueToken` を作ってから `access.hash()` を取り `uow.access_tokens().insert(..)` する順は今のまま。暗号化は `issue_access_jwt` の中で終わるので、保存するハッシュは JWE の文字列（クライアントが提示する値）から取る。`AccessToken::issue(..)` の後に `.with_jti(issued.jti)` を付けて保存する（「jti の保存」）。

### 振る舞い

1. `issue_access_jwt` は今までどおりクレームを作り `encode_jwt` で署名する。
2. 同じ UoW で `uow.resource_servers().find_many(audiences)` を呼び、結果で分ける。
   - 0 件: 署名した JWT をそのまま使う。
   - 1 件で、audience が 1 件: その RS の設定で暗号化する。
   - 1 件以上で、audience が 2 件以上: `IssueError::Token(TokenError::InvalidTarget(InvalidTargetReason::EncryptionRequiresSingleAudience))`。監査は既存の `invalid_target` と同じく残さない（既存の `resolve_audiences` の拒否と同じ扱い）。
3. 暗号化: `self.deps.encryption_keys.key_for(rs.keys(), rs.encryption().alg).await` で鍵を得て、`jwe::encrypt(jwt.as_bytes(), &key, jose_enc(rs.encryption().enc), &EncryptOptions { typ: None, cty: Some("JWT".into()) })`。domain の型と jose の型の変換は `From` で書けない（両方とも外の crate の型なので孤児ルールに当たる）ので、`crates/application/src/encryption/mod.rs` の `jose_alg` / `jose_enc`（「鍵の解決」）を使う。
4. 鍵の解決か暗号化の失敗は `IssueError::Refused` にする。`error` は `TokenError::Server(StoreError::Other(..))`（500 `server_error`）。`audit` は次のとおり作り、`tracing::error!` に RS の URI と理由を出す。
   - `audit_event(&self.deps, ctx, AuditKind::TokenEncryptionFailed, AuditOutcome::Failure, AuditActor::Client(client.id().clone()))`（`"token.encryption_failed"`）、`.client(client.id())`。
   - 詳細: `grant_type`（`token.issued` と同じ値）、`resource_server`（RS の URI）、`alg`、`enc`、`reason`（`"no_fetcher"`、`"fetch_failed"`、`"invalid_jwks"`、`"no_key"`、`"encryption_failed"` のどれか。`EncryptionKeyError` の変種と `jwe::encrypt` の失敗に 1 対 1）。鍵の中身や取得した文書は入れない。
   - `exchange` は `finish_rejected` で今の UoW を commit せずに捨て（グラントの挿入、認可コードの使用済み、リフレッシュトークンの回転などはすべて取り消される）、別の UoW で監査だけを commit してから 500 を返す。
5. 長さ（README N-6）: 発行の上限 `MAX_ISSUED_ACCESS_TOKEN_LEN = 15360`（`crates/application/src/token/access_jwt.rs`、受け取り側の上限 16384 から 1024 を引いた値）で、最後にできた文字列（暗号化したときは JWE、しないときは JWS）の長さを `OpaqueToken::try_new` の前に確かめる。超えたら 500 `server_error` で何も保存しない。
   - 暗号化したもの: `IssueError::Refused`。監査は 4 と同じ `token.encryption_failed`（`reason: "too_long"`）。
   - 暗号化しないもの: `IssueError::Token(TokenError::Server(StoreError::Other("access token exceeds 15360 bytes")))`。監査は残さない（今の 8192 超えと同じ扱い。`token.encryption_failed` は暗号化の失敗だけに使う）。
   - これで、発行したトークンは必ず `token=<トークン>` のフォーム（16384 バイトまで）で Revocation と Introspection に送れる。
6. opaque のアクセストークン（`access_token_format = opaque`）には何もしない（RS 登録簿は JWT のときだけ使う）。
7. 応答の `token_type`、`expires_in` などは変えない。

`InvalidTargetReason`（`crates/application/src/token/error.rs:45`、`#[non_exhaustive]` ではない）に足す:

```rust
/// The audience includes a resource server that wants encrypted tokens, and has more than one value.
EncryptionRequiresSingleAudience,
```

`crates/http/src/oauth_error.rs` の `error_description` の `match` に `InvalidTargetReason::EncryptionRequiresSingleAudience => "a resource that requires encrypted access tokens must be the only resource"` を足し、同じファイルのテスト（各変種の文を確かめるもの）にも足す。

`AuditKind`（`crates/application/src/audit.rs`）に足す: `TokenEncryptionFailed` → `"token.encryption_failed"`（doc: `/// An access token could not be encrypted for its resource server.`）。

### jti の保存（T6）

Introspection の応答の `jti` は、暗号化の有無にかかわらず保存した値から返す（今の `token/mod.rs:631-636` の `jwt::peek_unverified(&raw, 8192)` は消す。JWE からは読めないため）。

- ドメイン（`crates/domain/src/token/access_token.rs`）: `AccessToken` に `jti: Option<String>` を足す。`pub fn with_jti(self, jti: String) -> Self`（1〜255 バイトでなければ `DomainError::invalid("jti", ..)` にするため `Result<Self, DomainError>` を返す）、`pub fn jti(&self) -> Option<&str>`。`AccessTokenRecord` に `pub jti: Option<String>`（公開フィールドなので、構造体リテラルで作っている `crates/adapter-postgres/src/access_token.rs` と `crates/testkit/src/conformance/cases.rs` を直す）。opaque のアクセストークンは `None`。
- 発行: `issue_access_jwt` が作った jti（今の UUID の文字列）を `IssuedAccessJwt.jti` で返し、`issue_tokens` が `with_jti` で付けて保存する。
- Introspection: `IntrospectedToken.jti` に `access.jti().map(str::to_owned)` を入れる。
- 保存: `crates/adapter-postgres/migrations/0023_access_token_jti.sql`（T6 が作る。`crates/adapter-postgres/src/lib.rs` に `Migration::new(23, Cow::Borrowed("access_token_jti"), ..)` を足す）。

  ```sql
  ALTER TABLE access_tokens
      ADD COLUMN jti text NULL CHECK (jti IS NULL OR octet_length(jti) BETWEEN 1 AND 255);
  ```

  `crates/adapter-postgres/src/access_token.rs` で読み書きし、`crates/testkit/src/conformance/cases.rs` に jti ありとなしの保存と読み戻しを足す。
- 既存の行: NULL のまま残し、埋め戻さない（平文のハッシュしかなく jti を復元できない）。NULL の行の Introspection は `jti` を出さない。アクセストークンは `access_token_ttl` で切れるので、更新から最長でその時間だけの差になる。CHANGELOG の `Changed` に書く。

### トークンの長さの上限

上限は 2 種類（README N-6）。受け取り側は 16384 バイト、発行側は 15360 バイト（16384 − 1024）。差の 1024 バイトは、フォームの本文（`token=` と `token_type_hint=access_token` など）が 16384 バイトに収まるための余裕。

- 受け取り側の上限を 16384 にするもの:
  - `crates/domain/src/shared/token.rs`: `OpaqueToken` を 1〜16384 バイトにし、メッセージを `length must be 1 to 16384 bytes` にする（rustdoc の `1-8192` も直す）。
  - `crates/resource-server/src/lib.rs`: アクセストークン用の定数を新しく足す。feature に関係なく公開する。
    ```rust
    /// The default longest access token that `JwtVerifier` and `IntrospectionVerifier` accept, in bytes.
    pub const DEFAULT_MAX_ACCESS_TOKEN_LEN: usize = 16384;
    ```
  - `crates/resource-server/src/jwt/verifier.rs:86` の既定値を `jws::DEFAULT_MAX_TOKEN_LEN` から `crate::DEFAULT_MAX_ACCESS_TOKEN_LEN` に替え、`:201` の rustdoc「Default 8192」を直す。`:344` で同じ値を `jwt::Validation::max_token_len` に渡しているので、内側の検証も 16384 になる。
  - `crates/resource-server/src/introspection/verifier.rs:140` の既定値を `crate::DEFAULT_MAX_ACCESS_TOKEN_LEN` にし、`:240` と `crates/resource-server/src/introspection/mod.rs:81` の doc を直す。
  - `crates/komainu/src/builder.rs:292` の doc の「8192 bytes」を「16384 bytes」に直す。
- 変えないもの:
  - `komainu_jose::jws::DEFAULT_MAX_TOKEN_LEN`（`crates/jose/src/jws.rs:17`）は 8192 のまま。DPoP の証明（`crates/jose/src/dpop.rs:121`）、VCI の proof（`crates/vci/src/proof.rs:178`）、`jwt::Validation` の既定が使っているため。
  - フォームの本文の上限（`crates/http/src/state.rs` の `max_body_bytes`、`crates/resource-server/src/config.rs` の `DEFAULT_MAX_FORM_BYTES`、どちらも 16384）。
- 発行側の上限: `crates/application/src/token/access_jwt.rs` に `pub(crate) const MAX_ISSUED_ACCESS_TOKEN_LEN: usize = 15360;` を置き、「振る舞い」5 のとおり使う。
- HTTP/2 と前段のプロキシのヘッダーの上限（`Authorization: Bearer` に 15 KiB 近い値が入る）の注意を `docs/` に書く（T8）。
- CHANGELOG（T6 が書く）: `Changed` に「`OpaqueToken`、`JwtVerifier`、`IntrospectionVerifier` が受け付けるアクセストークンの既定の上限を 16384 バイトにし、発行するアクセストークンの上限を 15360 バイトにした」。`Added` に `DEFAULT_MAX_ACCESS_TOKEN_LEN`。

置き換えるテスト（N-4 の例外。ここが唯一の一覧で、README N-4 はここを指す）:

| テスト | 理由 | 置き換え後 |
|---|---|---|
| `crates/vci/tests/metadata.rs:503` `into_response_has_the_same_headers_and_body` | `impl IntoResponse` を外す（vci-encryption.md） | `router_serves_the_document_with_the_same_headers`（同じヘッダーと本文を `router()` で確かめる） |
| `crates/application/tests/jwt_access_token.rs:497` `the_documented_maximal_configuration_fits_in_8192_bytes` | 名前と `len <= 8192` | `the_documented_maximal_configuration_fits_in_15360_bytes`（`len <= 15360`） |
| `crates/application/tests/jwt_access_token.rs:521` `the_maximal_configuration_with_authorization_details_fits_in_8192_bytes` | 同上 | `the_maximal_configuration_with_authorization_details_fits_in_15360_bytes` |
| `crates/application/tests/jwt_access_token.rs:573` `a_jwt_over_8192_bytes_is_a_server_error_and_nothing_is_stored` | 上限とメッセージ `length must be 1 to 8192 bytes` | `a_jwt_over_15360_bytes_is_a_server_error_and_nothing_is_stored`（スコープ名の数を増やして 15361 バイト以上にし、メッセージは `access token exceeds 15360 bytes`） |
| `crates/domain/src/shared/token.rs:93` `validation` | 8192 / 8193 の境界 | 同じ名前のまま 16384 / 16385 の境界に直す |

`crates/jose/src/jws.rs` のテスト（`DEFAULT_MAX_TOKEN_LEN + 1` を拒否するもの）は定数を変えないので触らない。`crates/application/tests/introspection.rs:429` の `jwt_audiences_and_jti` はテストの中で暗号化していない JWT を `peek_unverified(&token, 8192)` で読むだけなので変えずに通る（jti を保存した値から返すようにしても、値は発行した JWT の `jti` と同じ）。

### 受け入れ条件

- RS を登録していない状態では、発行されるトークンは今までと同じ JWS（既存テストが通る）。
- `https://rs.example` を `ECDH-ES` / `A128GCM` で登録し、`resource=https://rs.example` で発行すると、トークンは 5 区切りの JWE で、ヘッダーに `alg: "ECDH-ES"`、`enc: "A128GCM"`、`cty: "JWT"`、JWK に kid があれば同じ `kid` がある。RS の秘密鍵で復号すると、`typ: "at+jwt"` の今までどおりの JWS になる。
- `RSA-OAEP-256` / `A256GCM` で登録した RS でも同じく復号できる。
- 発行した JWE の文字列で Introspection とリボケーションができる（保存したハッシュが JWE から取ったものである）。
- 許可リストに `https://rs.example` と `https://other.example` を持つクライアントが両方を audience にすると 400 `invalid_target`、`error_description` は `a resource that requires encrypted access tokens must be the only resource`。`https://other.example` だけなら署名だけのトークン。
- 認可コード、リフレッシュトークン、クライアントクレデンシャル、Pre-Authorized Code、`jwt-bearer`、拡張グラントのどのグラントでも、上の規則が同じに働く。
- `jwks_uri` で登録した RS の `jwks_uri` が取得できないと 500 `server_error` で、監査に `token.encryption_failed`（`reason: "fetch_failed"`、`resource_server` あり）が 1 件だけ残り、`token.issued` は残らない。認可コードは使用済みにならず、リフレッシュトークンは回転しない（古いリフレッシュトークンが使える）。
- `jwks_uri` の 2 回目の発行はキャッシュを使い、フェッチャーを呼ばない（テストのフェッチャーで呼び出し回数を数える）。
- 受け取り側の長さ: `OpaqueToken` は 16384 バイトを受け入れ 16385 バイトを拒否する。`JwtVerifier` と `IntrospectionVerifier` の既定は 16384 バイトのトークンを長さでは拒否せず、16385 バイトは解析前（Introspection は問い合わせ前）に拒否する。
- 発行側の長さ（境界値）: できた文字列がちょうど 15360 バイトになる設定では発行でき、15361 バイトになる設定では 500 `server_error` で何も保存しない。暗号化したときは監査 `token.encryption_failed`（`reason: "too_long"`）が 1 件残り、暗号化しないときは監査が残らない。テストではスコープ名の長さで文字列の長さを 1 バイト単位で合わせる（暗号化したときは JWE の長さが平文の長さから決まる: ヘッダーの長さは固定、暗号文は平文と同じ長さ）。
- 15360 バイトのトークンを `token=<トークン>&token_type_hint=access_token` で `/introspect` と `/revoke` に送ると、413 にならずに処理される（フォームの上限 16384 は変えない）。
- DPoP の証明と VCI の proof の長さの上限は 8192 バイトのまま（`jws::DEFAULT_MAX_TOKEN_LEN` を変えない）。既存の DPoP と proof の長さのテストが変えずに通る。
- Introspection の `jti`: JWT のアクセストークン（暗号化したものも）の Introspection 応答に、発行した JWT の `jti` と同じ値が入る。`jti` が NULL の行（移行前の行を模して保存したもの）では `jti` を出さない。opaque のトークンでは出さない。

## Introspection 応答の暗号化

### 公開インターフェース

ドメインの `Client` に足す（`introspection_signed_response_alg` と同じ置き方）:

```rust
pub fn introspection_encryption(&self) -> Option<JweSettings>;
// NewClient、ClientUpdate、ClientRecord などに
pub introspection_encryption: Option<JweSettings>,                 // NewClient / ClientRecord
pub introspection_encryption: Option<Option<JweSettings>>,         // ClientUpdate（Some(None) で外す）
```

ドメインの規則:

- `introspection_encryption` が `Some` のクライアントは `keys`（`jwks` か `jwks_uri`）を持たなければならない。
- 今の「`keys` は `private_key_jwt` と拡張の認証方式だけ」の規則を、「`private_key_jwt`、拡張、または `introspection_encryption` が `Some`」に緩める。
- `introspection_encryption` が `Some` のまま `keys` を外す更新は `DomainError::invalid("keys", ..)`。
- DCR と CIMD は `introspection_encryption` を常に `None` にする（`introspection_signed_response_alg` を RS256 に固定しているのと同じ箇所）。DCR の要求に `introspection_encrypted_response_alg` / `enc` があっても無視する（既存の未知メンバーの扱い）。

管理 API（`crates/application/src/admin/mod.rs`）の `RegisterClient`、`UpdateClient`、`ClientView` に `introspection_encryption` を足す。

保存（`introspection_signed_response_alg` を持っている箇所と同じところに足す）: `crates/adapter-postgres/src/client.rs`（読み書きする列）、`crates/testkit/src/store.rs`（メモリ実装はドメインの `Client` をそのまま持つので、複製や比較のヘルパーがあればそれに足す）、`crates/testkit/src/conformance/{cases.rs,fixtures.rs}`（暗号化つきのクライアントの保存と読み戻し、`Some(None)` で外す更新のケース）、`crates/testkit/tests/in_memory_conformance.rs`。`ClientRepository` のトレイトのシグネチャは変わらない（`Client` の中身が増えるだけ）ので `BrokenUow` は変えない。

CLI（`crates/server/src/cli/client.rs`）:

- `client create` と `client update` に `--introspection-encrypted-response-alg <ALG>` と `--introspection-encrypted-response-enc <ENC>` を足す。両方そろえて使う（片方だけは終了コード 2。RFC 9701 の enc の既定値 `A128CBC-HS256` に対応しないため）。
- `client update --no-introspection-encryption` で外す（上の 2 つと同時には使えない）。
- `client show` に 2 つの値を出す（なければ出さないか `-`、既存の書き方に合わせる）。
- 鍵の登録には既存の `--jwks-file` / `--jwks-uri` を使う。今は `private_key_jwt` のときだけ使える制限を、`--introspection-encrypted-response-alg` を付けたときにも使えるように緩める。

### データ

`crates/adapter-postgres/migrations/0024_client_introspection_encryption.sql`（T7 が作る。`crates/adapter-postgres/src/lib.rs` に `Migration::new(24, Cow::Borrowed("client_introspection_encryption"), ..)` を足す）。

```sql
ALTER TABLE clients
    ADD COLUMN introspection_encrypted_response_alg text NULL
        CHECK (introspection_encrypted_response_alg IN ('ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A256KW', 'RSA-OAEP-256')),
    ADD COLUMN introspection_encrypted_response_enc text NULL
        CHECK (introspection_encrypted_response_enc IN ('A128GCM', 'A256GCM')),
    ADD CONSTRAINT clients_introspection_encryption_pair
        CHECK ((introspection_encrypted_response_alg IS NULL) = (introspection_encrypted_response_enc IS NULL));

-- 0004 と 0019 の `clients_keys_check` は secret 認証のクライアントに keys を禁じているので、
-- 暗号化を設定したクライアントだけ keys を持てるように作り直す（暗号化には keys が必須）。
ALTER TABLE clients DROP CONSTRAINT clients_keys_check;
ALTER TABLE clients ADD CONSTRAINT clients_keys_check CHECK (
    NOT (jwks IS NOT NULL AND jwks_uri IS NOT NULL)
    AND (auth_method <> 'private_key_jwt' OR jwks IS NOT NULL OR jwks_uri IS NOT NULL)
    AND (auth_method NOT IN ('client_secret_basic', 'client_secret_post', 'none')
         OR (jwks IS NULL AND jwks_uri IS NULL)
         OR (auth_method <> 'none' AND introspection_encrypted_response_alg IS NOT NULL))
    AND (introspection_encrypted_response_alg IS NULL
         OR jwks IS NOT NULL OR jwks_uri IS NOT NULL)
);
```

### 振る舞い

1. `introspect_jwt`（`token/mod.rs:515`）で、今までどおり署名した JWT を作る。
2. クライアントの `introspection_encryption()` が `Some` なら、`EncryptionKeyResolver::key_for(client.keys(), alg)` で鍵を選び、`jwe::encrypt(jwt.as_bytes(), &key, jose_enc(enc), &EncryptOptions { typ: None, cty: Some("JWT".into()) })` にする。`SignedIntrospection.jwt` に JWE の文字列を入れる。
3. 鍵の解決か暗号化の失敗は `IntrospectionError::Server(StoreError::Other(..))`（500 `server_error`）。`tracing::error!` にクライアント ID と理由を出す。監査は残さない（README §4.3）。`key_for` は `introspect_for` が UoW を閉じた後に呼ぶので、取得は UoW の外になる（読み取りだけなので取り消すものはない）。
4. HTTP 層は変えない（`Content-Type: application/token-introspection+jwt`）。`Accept` が JSON の問い合わせは今までどおり平文の JSON（RFC 9701 は JWT を求めたときだけ）。
5. AS メタデータ（`crates/http/src/metadata.rs`、`state.rs`）: `introspection_signing_alg_values_supported` を出す条件と同じ条件で、`introspection_encryption_alg_values_supported: ["ECDH-ES","ECDH-ES+A128KW","ECDH-ES+A256KW","RSA-OAEP-256"]` と `introspection_encryption_enc_values_supported: ["A128GCM","A256GCM"]` を出す。

### 受け入れ条件

- 暗号化を設定しないクライアントの Introspection 応答は今までと同じ。
- `--introspection-encrypted-response-alg ECDH-ES --introspection-encrypted-response-enc A256GCM --jwks-file rs.json` で登録した `client_secret_basic` のクライアントが JWT 形式で問い合わせると、本文は JWE で、復号すると `typ: "token-introspection+jwt"` の今までどおりの JWS になる。
- 片方だけの指定、鍵のない指定は登録できない（CLI は終了コード 2、管理 API は `AdminError::Invalid`）。
- 暗号化を設定したクライアントの `keys` を外す更新は失敗する。
- DCR で `introspection_encrypted_response_alg` を送っても、登録されたクライアントは暗号化しない。
- AS メタデータに 2 つのメンバーが、Introspection を有効にしたときだけ出る。

## JwtVerifier

### 公開インターフェース

```rust
// crates/resource-server/src/jwt/verifier.rs
impl JwtVerifierBuilder {
    /// 暗号化したアクセストークンの復号鍵。設定すると JWE を受け付け、設定しなければ JWE を拒否する。
    pub fn decryption_keys(mut self, keys: Vec<DecryptionKey>) -> Self;
    /// 受け付ける enc。既定値は [A128GCM, A256GCM]。
    pub fn decryption_enc(mut self, values: impl IntoIterator<Item = ContentEncryptionAlgorithm>) -> Self;
}
```

`decryption_keys`、`decryption_enc` は `crates/resource-server/src/jwt/` の中にあるので、`jwt` feature（`jwt = ["dep:komainu-jose", "dep:reqwest"]`）のときだけ存在する（`lib.rs:26` の `#[cfg(feature = "jwt")] pub mod jwt;`）。再公開も同じ条件にする:

```rust
// crates/resource-server/src/lib.rs
#[cfg(feature = "jwt")]
pub use komainu_jose::jwe::{ContentEncryptionAlgorithm, DecryptionKey, KeyManagementAlgorithm};
```

`jwt` を付けないビルド（`introspection` だけ、`dpop` だけ）は変わらない。`cargo check -p komainu-resource-server --no-default-features --features introspection` が通ることを確かめる。

### 振る舞い

1. トークンの区切りが 4 つ（5 部分）なら JWE として扱う。`decryption_keys` を設定していなければ `Ok(None)`（無効なトークン）。
2. 入力の長さは今の `max_token_len`（既定は新しい `DEFAULT_MAX_ACCESS_TOKEN_LEN` = 16384。「トークンの長さの上限」と README N-6）で制限する（JWE の文字列の長さで、解析の前に判定）。
3. `jwe::decrypt_with_any(token, &keys, &enc)` で復号する。失敗は `Ok(None)`。ヘッダーの `cty` が `"JWT"`（大文字小文字を区別しない）でなければ `Ok(None)`。
4. 平文を UTF-8 の文字列として、今の JWS の検証（`verify_str` の残り）にかける。
5. `decryption_keys` を設定していても、JWS のトークン（暗号化していないもの）は今までどおり受け付ける（RS の移行期間のため）。
6. `DecryptionKey` の作り方は rustdoc の例に書く（`DecryptionKey::from_pkcs8_pem(..., KeyManagementAlgorithm::EcdhEs)?.with_kid(...)`）。

### 受け入れ条件

- AS が暗号化して出したトークン（T6 の結合テスト）を、同じ RS の鍵を `decryption_keys` に渡した `JwtVerifier` が受け入れ、`VerifiedToken` の値が平文のトークンのときと同じになる。
- `decryption_keys` を渡していない `JwtVerifier` は JWE を `invalid_token` にする。
- 別の鍵で暗号化したトークン、`cty` のない JWE、改ざんした JWE は `invalid_token`。
- `decryption_keys` を渡した `JwtVerifier` も、暗号化していない JWS を受け入れる。

### 結合テストの置き場所（T6）

AS が出した JWE を `JwtVerifier` が受け入れるテストは `crates/komainu/tests/encrypted_access_token.rs`（新規）に置く。

- `crates/komainu/Cargo.toml` の `[dev-dependencies]` に `komainu-resource-server = { workspace = true, features = ["jwt"] }` を足す。`[dependencies]` の `komainu-resource-server`（`http` feature で入る optional、`jwt` なし）はそのまま。resolver 2 なので dev-dependencies の `jwt` は通常のビルドには入らない。
- `[[test]] name = "encrypted_access_token"`、`required-features = ["http", "std"]`（既存の `resource_server` テストと同じ。鍵は `DecryptionKey::generate_p256` で作るので `test-util` は要らない）。
- 流れ: RS を `ECDH-ES` / `A128GCM` と `jwks`（生成した鍵の `public_jwk()`）で登録 → `client_credentials` で `resource=` を付けて発行 → 同じ鍵を `decryption_keys` に渡した `JwtVerifier` が受け入れる。
