# ブラウザベースのアプリ対応（RFC 10017）設計書

- 状態: レビュー済み
- 最終更新: 2026-11-29
- 関連: [RFC 10017](https://www.rfc-editor.org/rfc/rfc10017)（OAuth 2.0 for Browser-Based Applications）、[Issue #28](https://github.com/ryoshrimp/komainu/issues/28)（本書はその「RFC 10017」の項目だけを扱う）、[Issue #2](https://github.com/ryoshrimp/komainu/issues/2)（ログアウト時のトークン失効）、[RFC 9700 チェックリスト](../../security/rfc9700.md)、[ネイティブアプリ設計書](../native-apps/README.md)、[認可サーバー設計書 §8 ロードマップ](../authorization-server/README.md#8-ロードマップ)

## 1. 概要

ブラウザで動く SPA が、BFF やトークン仲介サーバーなしに komainu からトークンを受け取れるようにする。RFC 10017 が認可サーバーに求めることのうち、未対応の 2 点を入れる。

1. トークンエンドポイントと失効エンドポイントで CORS を返す（§6.3.3.4）。返すのは、クライアントごとに登録した Origin（`allowed_origins`）から来た要求に限る。
2. リフレッシュトークンに最大寿命を設ける（§6.3.2.3）。ローテーションしても、グラントの作成から一定時間を過ぎたら更新できない。

PKCE の必須化、公開クライアントの扱い、リダイレクト URI の完全一致、リフレッシュトークンのローテーション、認可応答でトークンを出さないこと、パスワードグラントを持たないことは実装済みなので、本書ではチェックリスト（`docs/security/rfc10017.md`）に記録するだけにする。

## 2. 要件

### 2.1 利用者と目的

| 利用者 | 目的 |
|---|---|
| SPA の開発者 | ブラウザの `fetch` で `/token` と `/revoke` を直接呼べる |
| komainu の運用者 | どの Origin のページがどのクライアントとしてトークンを取れるかを、クライアントごとに決める。盗まれたリフレッシュトークンが使える期間に上限を設ける |
| セキュリティの確認者 | RFC 10017 の要件ごとに、komainu が満たすかを一覧で確かめる |

### 2.2 スコープ

やること:

- Origin を表すドメイン型 `Origin` と、クライアントの `allowed_origins`（公開クライアントだけ）
- `allowed_origins` の保存（PostgreSQL のマイグレーション、テスト用ストア）、管理 API、CLI（`--allowed-origin`）
- `POST /token`・`POST /revoke` の CORS 応答ヘッダーと、`OPTIONS /token`・`OPTIONS /revoke` のプリフライト
- リフレッシュトークンの最大寿命（設定 `refresh_token_max_lifetime`。既定は無制限）
- チェックリスト `docs/security/rfc10017.md`、`docs/security/rfc9700.md` の CORS の行、README・CHANGELOG・getting-started・ロードマップの更新

やらないこと:

- `/authorize`・ログイン・同意の画面への CORS（ブラウザの遷移で使うもので、`fetch` からは呼ばない）
- メタデータ・JWKS の CORS の変更（従来どおり `Access-Control-Allow-Origin: *`）
- `Access-Control-Allow-Credentials`（`/token` と `/revoke` は Cookie を使わない）
- 機密クライアントの CORS（BFF はサーバーから呼ぶので CORS は要らない）
- 動的クライアント登録・イントロスペクション・UserInfo の CORS（機能がない）
- リフレッシュトークンとユーザーのセッションの連動（§6.3.2.3 の SHOULD）。ログアウト時の失効と一緒に #2 で扱う
- 公開クライアントと機密クライアントで別のリフレッシュトークンの方針（§6.3.2.3 の MAY）。最大寿命はすべてのクライアントに効く
- DPoP などの送信者制約（ローテーションで §6.3.2.3 の MUST を満たす）
- Issue #28 の他の項目（RFC 8707 など）

### 2.3 機能要件

用語:

- **Origin 文字列**: `scheme://host` または `scheme://host:port`。パス・クエリ・フラグメント・末尾の `/`・ユーザー情報を含まない。
- **許可 Origin**: クライアントの `allowed_origins` に登録した `Origin`。

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | Origin を登録できる | `https://app.example`・`https://app.example:8443`・`http://localhost:5173`・`http://127.0.0.1:3000`・`http://[::1]` は登録できる。`HTTPS://App.Example` は `https://app.example` として保存される |
| F-2 | 不正な Origin を拒否する | `https://app.example:08443`・`https://app.example:`・`https://app.example:443`・`http://127.0.0.1:0`・`https://app.example/`・`https://app.example/cb`・`https://app.example?x`・`https://user@app.example`・`http://app.example`（ループバック以外の `http`）・`ftp://app.example`・`null`・`*`・空文字は登録できない |
| F-3 | `allowed_origins` は公開クライアントだけ | 機密クライアントに 1 つでも登録しようとすると、`register` も `update` もエラーになる |
| F-4 | 件数と重複 | 11 件以上、または正規化後に同じものが 2 つあるとエラーになる。0 件は可（既定） |
| F-5 | 許可 Origin からの要求に CORS を返す | `Origin: https://app.example` と `client_id=<その Origin を登録した公開クライアント>` の `POST /token` は、成功でもエラー（例 `invalid_grant`）でも `Access-Control-Allow-Origin: https://app.example` を返す。`POST /revoke` も同じ |
| F-6 | 許可しない要求では CORS を返さないが、処理は変えない | 登録していない Origin、`client_id` のない要求、機密クライアント（Basic・`client_secret_post`・アサーション）、存在しない・無効化したクライアント、解析できない `Origin` では `Access-Control-Allow-Origin` を付けない。ステータスと本文は `Origin` ヘッダーがない場合と同じ |
| F-7 | プリフライトに答える | `OPTIONS /token`・`OPTIONS /revoke` に解析できる `Origin` があれば、204 と §4.5 のヘッダーを返す。DB は引かない。`Origin` がない・解析できなければ 204 で CORS ヘッダーなし |
| F-8 | リフレッシュトークンに最大寿命を設ける | `refresh_token_max_lifetime` を設定すると、発行するリフレッシュトークンの `expires_at` は `min(now + refresh_token_ttl, grant.created_at + refresh_token_max_lifetime)` になる。ローテーションを続けても `grant.created_at + max` を超えない |
| F-9 | 最大寿命を過ぎたグラントは更新できない | `now >= grant.created_at + max` のときの `refresh_token` グラントは `invalid_grant`。DB は何も変えない（古いリフレッシュトークンもグラントもそのまま。再使用しても `invalid_grant` のまま。既存の期限切れと同じ扱い）。新しいトークンは出さない |
| F-10 | 最大寿命の既定は無制限 | 設定しなければ従来どおり `now + refresh_token_ttl` |
| F-11 | 管理 API と CLI で `allowed_origins` を扱える | `komainu client create --allowed-origin <O>`（繰り返し可）、`komainu client update --allowed-origin <O>...`（全件を置き換え）、`--clear-allowed-origins`。`client show` などの出力に `allowed_origins` が出る |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | セキュリティ | `Access-Control-Allow-Origin` の値は常に、要求の `Origin` を正規化した文字列で、かつ要求の `client_id` の許可 Origin と一致するもの。`*` は `/token`・`/revoke` で返さない。`Access-Control-Allow-Credentials` は返さない | http の統合テスト |
| N-2 | キャッシュ | `POST /token`・`POST /revoke`・プリフライトの応答には、要求に `Origin` があれば常に `Vary: Origin` を付ける（許可したかどうかによらない） | http の統合テスト |
| N-3 | 互換性 | `RegisterClient`・`NewClient`・`ClientUpdate`（domain。application の `update_client` もこれをそのまま受け取る）・`ClientRecord`・`ClientView` にフィールドが増えること、`ApplicationConfigError` にバリアントが増えること（`#[non_exhaustive]` でない）、`RefreshToken::issue` の引数が増えることの破壊的変更を CHANGELOG の `### Changed` に書く。該当コミットは `feat(...)!:` にする。既存のクライアントは `allowed_origins` 空で読み込まれ、挙動は変わらない | CHANGELOG と `git log` のレビュー |
| N-4 | 品質ゲート | `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo test --workspace --features pg-tests` が通る | コマンド（pg-tests は Docker 必須） |

### 2.5 前提と制約

- Rust（ワークスペースの既存の版）、axum、`url` クレート。新しい依存は足さない（`tower-http` の `CorsLayer` も使わない。クライアントごとの判定が要るため。§3.1）。
- 既存の不変条件の書き方（`DomainError::ClientInvariant("...")`）、`RedirectUri` のループバック判定（`localhost`・`127.0.0.1`・`[::1]`）に合わせる。
- コミットには `Refs #28` を付ける。

## 3. 全体構成

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| `Origin` | Origin 文字列の検証と正規化 | `crates/domain/src/shared/origin.rs` | §4.1 |
| `Client` | `allowed_origins` の保持と不変条件 | `crates/domain/src/client/client.rs` | §4.2 |
| `RefreshToken` / `Grant` | 最大寿命を考えた有効期限 | `crates/domain/src/token/` | §4.3 |
| 管理ユースケース | `allowed_origins` の登録・更新・表示 | `crates/application/src/admin/mod.rs` | §4.4 |
| トークンユースケース | CORS の可否の判定、最大寿命 | `crates/application/src/token/mod.rs`、`crates/application/src/config.rs` | §4.4 |
| CORS（http） | 応答ヘッダーとプリフライト | `crates/http/src/cors.rs`（新規）、`token.rs`、`revoke.rs`、`lib.rs` | §4.5 |
| 永続化 | `clients.allowed_origins` 列 | `crates/adapter-postgres/`、`crates/testkit/` | §4.6 |
| CLI・設定 | `--allowed-origin`、`refresh_token_max_lifetime_secs` | `crates/server/src/` | §4.7 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| 許可 Origin の決め方 | クライアントごとの `allowed_origins` | 運用者が明示した Origin だけに絞れる。リダイレクト URI と Origin が違う構成（別ドメインのコールバック）にも対応できる | リダイレクト URI の Origin から導く（暗黙で、`http://localhost` のネイティブアプリ用 URI まで許してしまう） |
| CORS の実装 | 自前の小さな関数（`cors.rs`） | 実際の要求ではクライアントごとに判定するため、静的な設定の `CorsLayer` では書けない | `tower-http::cors::CorsLayer`（`AllowOrigin::async_predicate` でも要求本文の `client_id` は見えない） |
| プリフライトの判定 | 解析できる Origin なら何でも許す | プリフライトには本文がなく `client_id` が分からない。実際の要求で判定すれば、許可しない Origin のページは応答を読めない（RFC 10017 §6.3.3.4 の方式） | プリフライトで全クライアントの許可 Origin を引く（DB を毎回引くうえ、判定の粒度が粗い） |
| 許可しない要求 | 処理はするが CORS ヘッダーを付けない | CORS はブラウザが読めるかどうかを決めるだけで、拒否しても非ブラウザの要求は防げない。`Origin` を送る非ブラウザのクライアント（Electron など）を壊さない | 403 で拒否する |
| リフレッシュトークンの方針 | ローテーション＋最大寿命（全クライアント共通） | §6.3.2.3 の「ローテーションか送信者制約」と「最大寿命か無操作期限」を最小の変更で両方満たす（無操作期限は既存の `refresh_token_ttl`） | 公開クライアントだけ別の TTL（設定が増え、MAY なので後回し） |

### 3.2 主要な流れ

```mermaid
sequenceDiagram
  participant B as ブラウザ（SPA）
  participant H as komainu-http
  participant T as TokenService
  B->>H: OPTIONS /token（Origin: https://app.example）
  H-->>B: 204 ACAO: https://app.example, Allow-Methods: POST, ...
  B->>H: POST /token（Origin, client_id=spa, code, code_verifier）
  H->>T: exchange(...)
  T-->>H: 成功またはエラー
  H->>T: cors_allowed(spa, https://app.example)
  T-->>H: true（公開・有効・許可 Origin に含む）
  H-->>B: 200/400 + ACAO: https://app.example, Vary: Origin
```

`Origin` ヘッダーがない要求（サーバー間・CLI）は、`cors_allowed` を呼ばず従来どおりに応答する。

## 4. コンポーネント間の契約

### 4.1 Origin（komainu-domain）

```rust
/// A web origin (`scheme://host[:port]`) as sent in the `Origin` request header.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Origin(String);

impl Origin {
    /// Parses and normalizes. Errors: `DomainError::invalid("origin", ...)`.
    pub fn try_new(value: impl Into<String>) -> Result<Origin, DomainError>;
    /// The normalized form, e.g. `https://app.example:8443`.
    pub fn as_str(&self) -> &str;
}
impl fmt::Display for Origin { /* as_str */ }
```

`crates/domain/src/shared/mod.rs` と `komainu-domain` のルートから `Origin` を公開する（`RedirectUri` と同じ並び）。

解析の規則（`try_new`）:

1. 長さが 1〜253 バイト以外、空白・制御文字を含む、`\` を含む場合はエラー。
2. `url::Url::parse` に失敗したらエラー。
3. 元の文字列は、大文字小文字を区別せず `https://` か `http://` で始まる。`url` の結果の `scheme()` が `https` か `http`。
4. ユーザー名・パスワードがない。`query()`・`fragment()` が `None`。`path()` が `/` で、かつ元の文字列が `/` で終わらない（パスや末尾の `/` を含まない）。
5. `host_str()` がある。`http` のときは `host_str()` が `localhost`・`127.0.0.1`・`[::1]` のいずれか（`RedirectUri` のループバックと同じ 3 つ）。
6. `port()` が `Some(0)` ならエラー。
7. `expected = scheme() + "://" + host_str() + port().map(|p| format!(":{p}"))` とする。元の文字列を ASCII 小文字にしたものが `expected` と等しいときだけ受け入れ、`expected` を保存する（正規化した値）。元の文字列からポートを切り出す処理は要らない。`url` が読み替えた別表記（`https://127.1`、パーセントエンコード、全角、IDN の非 ASCII 表記、既定ポートの明示 `https://app.example:443`、ゼロ埋め `:08443`、空のポート `:`）はどれもここで不一致になりエラー。

例: `HTTPS://App.Example:8443` → `https://app.example:8443`。`http://LOCALHOST:5173` → `http://localhost:5173`。`https://app.example:443`・`https://app.example:08443`・`https://app.example:`・非 ASCII の IDN（`https://例え.jp`）・`https://app.example/` はエラー。Punycode（`https://xn--r8jz45g.jp`。大文字の `XN--` も小文字化して可）はそのまま可。`http://[::1]:5173` は可。

### 4.2 Client（komainu-domain）

- `NewClient`・`ClientRecord` に `pub allowed_origins: Vec<Origin>`、domain の `ClientUpdate` に `pub allowed_origins: Option<Vec<Origin>>`（`Some` で置き換え）を足す。
- `Client` に `allowed_origins: Vec<Origin>` と `pub fn allowed_origins(&self) -> &[Origin]`、`pub fn allows_origin(&self, origin: &Origin) -> bool`（`is_active()` かつ `ClientType::Public` かつ `allowed_origins` に含む）を足す。
- `check_invariants` に次を足す（`redirect_uris` の検査の後）。`register` と `update` で効き、`update` で違反したら状態を変えない（既存と同じ）。`from_record` は検査しない（既存と同じ）。

| 規則 | エラー（`DomainError::ClientInvariant`） |
|---|---|
| 機密クライアントで `allowed_origins` が空でない | `"allowed_origins are only allowed for public clients"` |
| 件数が 10 を超える | `"allowed_origins must contain at most 10 entries"` |
| 重複（`Origin` は正規化済みなので値の比較） | `"allowed_origins must not contain duplicates"` |

### 4.3 RefreshToken と Grant（komainu-domain）

```rust
impl Grant {
    pub fn created_at(&self) -> OffsetDateTime;
}

impl RefreshToken {
    /// `expires_at = min(now + ttl, grant.created_at() + max_lifetime)` (no cap when `None`).
    pub fn issue(
        token_hash: TokenHash,
        grant: &Grant,
        now: OffsetDateTime,
        ttl: Duration,
        max_lifetime: Option<Duration>,
    ) -> Result<RefreshToken, DomainError>;
}
```

- `grant.created_at().checked_add(max_lifetime)` が `None`（`OffsetDateTime` の範囲を超える）なら上限なしとして扱う（panic しない。§4.7 の `secs()` が大きな値を `i64::MAX` 秒にするため）。
- `max_lifetime` があって `grant.created_at().checked_add(max_lifetime)` が `Some(limit)` で `limit <= now` なら `Err(DomainError::invalid("refresh_token", "grant exceeded its maximum lifetime"))`。application はこれを呼ぶ前に §4.4 の検査で `InvalidGrant` にするので、通常はこの経路を通らない（念のための防御）。
- 既存の呼び出し元（application の `issue_tokens`、テスト）は引数を足して直す。

### 4.4 application

設定（`crates/application/src/config.rs`）:

```rust
pub struct ApplicationConfig {
    // ...
    /// Upper bound on a refresh token's life, counted from the grant's creation. `None`: no bound.
    pub refresh_token_max_lifetime: Option<Duration>,
}
impl ApplicationConfig {
    pub fn with_refresh_token_max_lifetime(self, value: Duration) -> Self; // Some(value)
}
```

- `new` の既定は `None`。`validate` で `Some(d)` かつ `d <= Duration::ZERO` なら `ApplicationConfigError::RefreshTokenMaxLifetime`（新設。`#[error("refresh token max lifetime must be positive")]`）。この enum は `#[non_exhaustive]` でないので破壊的変更（N-3）。

トークンユースケース（`crates/application/src/token/mod.rs`）:

- `refresh_token` の処理で、グラントを読み込んで `is_active` を確かめた直後に、`refresh_token_max_lifetime` が `Some(max)` で `now >= grant.created_at() + max`（`checked_add` が `None` なら検査しない）なら `TokenError::InvalidGrant`。エラーで返るので作業単位は commit されず、`rotate` のメモリ上の変更は捨てられる（DB は変わらない。F-9）。
- 上限付きで発行したトークンは `expires_at <= created_at + max` なので、通常は先に `rotate` が `Expired` を返して `InvalidGrant` になる。この検査に届くのは、最大寿命を設定する前に発行したトークンか、`max` を縮めた場合だけ（その防御）。
- `issue_tokens` は `RefreshToken::issue(..., deps.config.refresh_token_ttl, deps.config.refresh_token_max_lifetime)` を呼ぶ。
- 次のメソッドを足す。

```rust
impl TokenService {
    /// Whether the token and revocation endpoints may send CORS headers for `origin`
    /// to a request that names `client_id` (RFC 10017 §6.3.3.4).
    /// `Ok(false)` for an unknown client id, a malformed client id, a disabled or
    /// confidential client, or an origin it has not registered.
    pub async fn cors_allowed(&self, client_id: &str, origin: &Origin) -> Result<bool, StoreError>;
}
```

`ClientId::try_new` に失敗したら `Ok(false)`。`verify_access_token` と同じく `begin()` して `clients().find()` し、commit せずに捨てる（読み取り専用の作業単位はない。新しいポートは作らない）。`Client::allows_origin` を返す。`exchange` の中でもクライアントを引くので、要求 1 件で 2 回引くことになるが許す。

管理ユースケース（`crates/application/src/admin/mod.rs`）:

- `RegisterClient` に `pub allowed_origins: Vec<Origin>`、`ClientView` に `pub allowed_origins: Vec<Origin>` を足し、domain へそのまま渡す。`update_client` は domain の `ClientUpdate` をそのまま受け取るので、application 側の更新入力の変更は不要。
- 構造体リテラルで `RegisterClient` を作っている箇所（§2 の調査。application・http・komainu・adapter-postgres のテスト、examples、CLI）は `allowed_origins: Vec::new()` を足す。

`komainu-application` のルートから `Origin` を再公開する必要はない（`komainu-domain` から使う。既存の `RedirectUri` の扱いに合わせる。`komainu` クレートの再公開も `RedirectUri` に合わせる）。

### 4.5 http（komainu-http）

新しいモジュール `crates/http/src/cors.rs`（crate 内だけ）:

```rust
/// Parses the `Origin` request header; `None` when absent, not UTF-8, or not a valid `Origin`.
pub(crate) fn request_origin(headers: &HeaderMap) -> Option<Origin>;
/// Adds `Vary: Origin` (appends; keeps existing `Vary` values).
pub(crate) fn add_vary_origin(response: &mut Response);
/// Adds `Access-Control-Allow-Origin: <origin>`.
pub(crate) fn allow_origin(response: &mut Response, origin: &Origin);
/// `OPTIONS /token` and `OPTIONS /revoke`.
pub(crate) async fn preflight(headers: HeaderMap) -> Response;
```

プリフライト（`preflight`）の応答:

- 常に 204、本文なし。
- `request_origin` が `Some(o)` なら: `Access-Control-Allow-Origin: o`、`Access-Control-Allow-Methods: POST`、`Access-Control-Allow-Headers: Content-Type`、`Access-Control-Max-Age: 600`、`Vary: Origin`。
- `None` なら CORS ヘッダーも `Vary` も付けない。`Access-Control-Request-Method`・`Access-Control-Request-Headers` は見ない（返す値は固定。ブラウザが照合する）。

ルーター（`crates/http/src/lib.rs`）: `.route("/token", post(token::token).options(cors::preflight))`、`/revoke` も同じ。既存のミドルウェア（セキュリティヘッダー、計測など）はそのまま通る。

`POST /token`・`POST /revoke`（`token.rs`・`revoke.rs`）: 既存のハンドラー本体を内側の関数に移し（早期 return を含めてそのまま）、外側のハンドラーで内側の応答に CORS を付ける。内側の関数は応答と、決まった `client_id`（`Option<String>`）を返す。`ClientAuthentication` は `Clone` でなく `exchange` に move されるので、`client_id` は `exchange` の前に `if let ClientAuthentication::PublicId { client_id } = &authentication { Some(client_id.clone()) }` で取っておく。

1. ハンドラーの冒頭で `let origin = cors::request_origin(&headers);`。
2. 要求の `client_id` を決める: `split_client_credentials` の結果から `client_authentication` で得た `ClientAuthentication::PublicId { client_id }` のときだけその値。それ以外（Basic、Post、Assertion、None、本文が form でない、`client_id` がない、`client_authentication` の失敗）は CORS なし。
3. 処理は従来どおり行い、応答（成功・エラーとも）を作る。
4. `origin` が `Some(o)` なら `add_vary_origin`。さらに 2. の `client_id` があって `state.token.cors_allowed(client_id, &o)` が `Ok(true)` なら `allow_origin(o)`。`Err` は `tracing::warn!` で記録し、CORS なしで応答する（ステータスは変えない）。

`state.token` に `TokenService` があるので `AppState` は変えない。

### 4.6 永続化

- マイグレーション `crates/adapter-postgres/migrations/0006_client_allowed_origins.sql`: `ALTER TABLE clients ADD COLUMN allowed_origins text[] NOT NULL DEFAULT '{}';`
- `crates/adapter-postgres/src/client.rs`: 列を手書きで並べている SELECT・INSERT・UPDATE の 3 つの SQL に `allowed_origins` を足し、`redirect_uris_to_db` と同じ形の `allowed_origins_to_db` を足す。読み込みは `valid(Origin::try_new(o), "clients.allowed_origins")`（`redirect_uris` と同じ）。
- `crates/testkit`: メモリのストアとコンフォーマンステストのフィクスチャ（`ClientRecord` のリテラル）に `allowed_origins` を足す。コンフォーマンステストに「`allowed_origins` を保存して読み戻すと同じ」を 1 つ足す。

### 4.7 server（CLI と設定）

- `komainu client create`: `--allowed-origin <ORIGIN>`（繰り返し可、既定は空）。
- `komainu client update`: `--allowed-origin <ORIGIN>`（繰り返し可。指定すると全件を置き換え）と `--clear-allowed-origins`（空にする）。両方は同時に指定できない（`--redirect-uri` と `--clear-redirect-uris` と同じ）。
- 不正な値は `Origin::try_new` のエラー、不変条件違反は既存と同じ経路で使い方の誤りとして終了する。
- 出力（`crates/server/src/cli/output.rs`）: JSON に `allowed_origins`（文字列の配列）、テキストに `allowed_origins: <空白区切り>` を足す（`redirect_uris` と同じ `join(" ")`。空なら `allowed_origins: `）。
- 設定（`crates/server/src/config.rs`）: `[oauth] refresh_token_max_lifetime_secs`（`Option<u64>`、省略で無制限）。`DEFAULTS`（埋め込み TOML）には書かず `#[serde(default)]` にする。`if let Some(0) = oauth.refresh_token_max_lifetime_secs` のとき既存と同じ文言 `oauth.refresh_token_max_lifetime_secs must be 1 or greater` でエラー（既存の `positive` の配列は `u64` だけなので並べない）。`crates/server/src/wiring.rs` で `Some` のとき `with_refresh_token_max_lifetime` を呼ぶ。`config/komainu.example.toml` にコメント付きで載せる（コメントアウトした例）。

## 5. コンポーネント詳細

§4 の契約で足りるため、別ファイルは作らない。テストの置き場所と内容は §6 の各タスクに書く。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
  T2 --> T3
  T3 --> T4
  T3 --> T6
  T4 --> T6
  T5 --> T6
```

### T1. Origin 型と Client の allowed_origins

- 依存: なし
- 対象: `crates/domain/src/shared/origin.rs`（新規）、`crates/domain/src/shared/mod.rs`、`crates/domain/src/lib.rs`、`crates/domain/src/client/client.rs`、および `NewClient`・`ClientRecord`・domain の `ClientUpdate` をリテラルで作っている全箇所（コンパイルを通すため。`allowed_origins: Vec::new()` / `None` を足すだけ）
- 内容: §4.1・§4.2（F-1〜F-4）
- 完了条件: 次の単体テストが通り、ワークスペース全体がコンパイルできる
  - `Origin::try_new`: F-1 の 5 例が成功し、`HTTPS://App.Example:8443` → `https://app.example:8443`、`http://LOCALHOST:5173` → `http://localhost:5173`、`http://[::1]:5173` が成功。F-2 の各例（`:08443`・`:`・`:443`・`:0` を含む）、`https://127.1`、`https://例え.jp`、`https://app.example\@evil.com` がエラー
  - `Client`: F-3（`register` と `update` の両方。`update` 違反時に状態が変わらない）、F-4（11 件、`https://A.example` と `https://a.example` の重複）、`allows_origin` が公開・有効・登録済みで `true`、無効化したクライアントと未登録の Origin で `false`
- 検証: `cargo test -p komainu-domain origin`、`cargo test -p komainu-domain client`、`cargo build --workspace --all-targets --features pg-tests`

### T2. allowed_origins の永続化・管理 API・CLI

- 依存: T1
- 対象: `crates/adapter-postgres/migrations/0006_client_allowed_origins.sql`（新規）、`crates/adapter-postgres/src/client.rs`、`crates/adapter-postgres/tests/`、`crates/testkit/src/`、`crates/application/src/admin/mod.rs`、`RegisterClient` をリテラルで作っている全箇所、`crates/server/src/cli/client.rs`、`crates/server/src/cli/output.rs`
- 内容: §4.4 の管理ユースケース、§4.6、§4.7 の CLI（F-11、N-3）
- 完了条件:
  - testkit のコンフォーマンステスト（メモリと PostgreSQL の両方）で、`allowed_origins` を保存して読み戻すと同じ
  - application の統合テスト: 公開クライアントを `allowed_origins` 付きで登録し `get_client` で読み戻せる。機密クライアントに付けると登録エラー。`update_client` で置き換え・空にできる
  - CLI のテスト（既存の CLI テストの形に合わせる）: `create --allowed-origin` が 2 件保存され、`update --clear-allowed-origins` で空になる。`--allowed-origin` と `--clear-allowed-origins` の同時指定はエラー。出力に `allowed_origins` がある
- 検証: `cargo test -p komainu-application --test admin`、`cargo test -p komainu-testkit`、`cargo test -p komainu-adapter-postgres --features pg-tests`、`cargo test -p komainu-server --features pg-tests --test cli`（`crates/server/tests/cli.rs` は `#![cfg(feature = "pg-tests")]`。Docker 必須）

### T3. CORS の判定と応答

- 依存: T2
- 対象: `crates/application/src/token/mod.rs`（`cors_allowed`）、`crates/application/tests/token.rs`、`crates/http/src/cors.rs`（新規）、`crates/http/src/lib.rs`、`crates/http/src/token.rs`、`crates/http/src/revoke.rs`、`crates/http/tests/`（`cors.rs` を新規に足してよい）、`crates/http/tests/common/mod.rs`
- 内容: §4.4 の `cors_allowed`、§4.5（F-5〜F-7、N-1、N-2）
- 完了条件:
  - application: `cors_allowed` が公開・有効・登録済みの Origin で `true`、未登録の Origin・機密クライアント・存在しない ID・不正な ID（空文字）・無効化したクライアントで `false`
  - http の統合テスト（`crates/http/tests/common/mod.rs` の `public(grants, redirect_uri)` が返す `RegisterClient` の `allowed_origins` を `vec![https://app.example]` にして登録し、返った `id()` を `client_id` に使う。以下で `spa` はその ID。`Reply::header()` は値を 1 つ返すので、`Vary` はその値に `Origin` を含むことを確かめる）
    - `OPTIONS /token` に `Origin: https://evil.example` → 204、`Access-Control-Allow-Origin: https://evil.example`、Methods `POST`、Headers `Content-Type`、Max-Age `600`、`Vary` に `Origin`。`Origin` なし → 204 で `Access-Control-Allow-Origin` なし。`OPTIONS /revoke` も同じ
    - `POST /token`（`Origin: https://app.example`、`client_id=spa`、不正な `code`）→ 400 `invalid_grant` かつ `Access-Control-Allow-Origin: https://app.example`、`Vary` に `Origin`、`Access-Control-Allow-Credentials` なし
    - 同じ要求で `Origin: https://evil.example` → 400 `invalid_grant`、`Access-Control-Allow-Origin` なし、`Vary` に `Origin`
    - 機密クライアントの Basic 認証の要求に `Origin: https://app.example` → `Access-Control-Allow-Origin` なし
    - `Origin` なしの要求 → `Vary: Origin` も `Access-Control-Allow-Origin` もなし（従来どおり）
    - `POST /revoke`（`Origin: https://app.example`、`client_id=spa`、任意の `token`）→ 200 かつ `Access-Control-Allow-Origin: https://app.example`
    - 認可コードフローの通し（`/authorize` → ログイン → 同意 → `POST /token` に `Origin`）で 200 と `Access-Control-Allow-Origin` が付く
- 検証: `cargo test -p komainu-application --test token cors`、`cargo test -p komainu-http`

### T4. リフレッシュトークンの最大寿命

- 依存: T3（同じ `crates/application/src/token/mod.rs`・`crates/application/tests/token.rs` を変えるので T3 の後に行う）
- 対象: `crates/domain/src/token/grant.rs`、`crates/domain/src/token/refresh_token.rs`、`crates/application/src/config.rs`、`crates/application/src/token/mod.rs`、`crates/application/tests/token.rs`、`crates/server/src/config.rs`、`crates/server/src/wiring.rs`、`config/komainu.example.toml`
- 内容: §4.3、§4.4 の設定と `refresh_token` の検査、§4.7 の設定（F-8〜F-10）
- 完了条件:
  - domain: `RefreshToken::issue` の `expires_at` が `max_lifetime` なしで `now + ttl`、ありで `min(now + ttl, created + max)`。`created + max <= now` でエラー
  - application（テスト用の時計を進める既存の手段を使う）: `refresh_token_ttl = 30 日`、`max = 45 日` で、認可コードから 0 日目に発行 → 20 日目に更新した新トークンの `expires_at` がグラント作成から 45 日目（50 日目ではない）→ 46 日目に更新すると `InvalidGrant`、もう一度使っても `InvalidGrant`（グラントは有効なまま）。`max` なしでは従来どおり
  - 設定前に発行したトークンの防御: `max` なしで 0 日目に発行（`expires_at` は 30 日目）→ `max = 10 日` の設定に変えたサービスで 15 日目に更新すると `InvalidGrant`、DB のトークンは Active のまま
  - domain: `max_lifetime` が `OffsetDateTime` の範囲を超える値（例 `Duration::seconds(i64::MAX)`）でも panic せず `now + ttl`
  - `ApplicationConfig::validate` が `max = 0` でエラー
  - server: `refresh_token_max_lifetime_secs = 0` が設定エラー、省略で `None`、指定で `Some`（既存の設定テストの形に合わせる）
- 検証: `cargo test -p komainu-domain refresh_token`、`cargo test -p komainu-application`、`cargo test -p komainu-server`

### T5. RFC 10017 チェックリスト

- 依存: なし
- 対象: `docs/security/rfc10017.md`（新規）
- 内容: `docs/security/rfc9700.md` と同じ形（英語、冒頭の説明・`Checked on`・`Keep it current`・`Design notes: [RFC 10017 design](../design/browser-based-apps/README.md)`、`Status` の凡例、表 `| Section | Requirement | Status | Notes |`、表の後の Notes の節）で、RFC 10017 が認可サーバーに求める要件を並べる。少なくとも次の行を含める
  - §6.3.2.1 PKCE 必須 / §6.3.2.3 ローテーションか送信者制約・最大寿命か無操作期限・初期寿命を超えて延ばさない・セッションとの連動（SHOULD、`Gap (#2)`）・クライアント種別ごとの方針（MAY）/ §6.3.3.1 共有秘密を要求しない / §6.3.3.2 同意なしの自動承認（公開クライアントで記憶した同意を使わない）/ §6.3.3.2.1 リダイレクト URI の完全一致 / §6.3.3.3 postMessage（`Not applicable`。`response_mode=web_message` がない）/ §6.3.3.4 CORS（トークン・失効・メタデータ・JWKS は `Met`、DCR・イントロスペクション・UserInfo は `Not applicable`）/ §7.2 認可応答でトークンを出さない / §7.3 パスワードグラントを持たない / §9.1 ID トークン（`Not applicable`。OpenID Connect がない）
  - T1〜T4 で入る機能の行は `Met` にし、Notes に実装の場所（ファイルへの相対リンク）を書く。T5 を先に行う場合も、最終形（`Met`）で書いてよい（T6 で実装と照らし合わせて直す）
- 完了条件: 上の行がそろい、各行の `Status` と `Notes` が RFC の節番号と一致する。リンク切れがない
- 検証: 目視と `grep -o '](\.\./[^)]*)' docs/security/rfc10017.md` で出たパスが存在すること

### T6. ドキュメントの仕上げ

- 依存: T3、T4、T5
- 対象: `README.md`、`CHANGELOG.md`、`docs/getting-started.md`、`docs/security/rfc9700.md`、`docs/security/rfc10017.md`、`docs/design/authorization-server/README.md`、`docs/design/authorization-server/domain.md`、`docs/design/authorization-server/application.md`、`docs/design/authorization-server/http.md`、`docs/design/authorization-server/server.md`、本書
- 内容:
  - README の「What is supported」（英語）に、`/token`・`/revoke` の CORS（クライアントごとの `allowed_origins`、RFC 10017）とリフレッシュトークンの最大寿命を足し、`docs/security/rfc10017.md` へのリンクを rfc9700.md のリンクの隣に足す
  - CHANGELOG の `[Unreleased]`: `### Added` に `Origin`、`allowed_origins`、CORS、プリフライト、`refresh_token_max_lifetime`（`[oauth] refresh_token_max_lifetime_secs`）、マイグレーション `0006`、CLI のオプション、チェックリスト。`### Changed` に N-3 の構造体の変更（`allowed_origins: Vec::new()` を足せばよいこと）、`ApplicationConfigError::RefreshTokenMaxLifetime` の追加、`RefreshToken::issue` の引数の追加
  - getting-started: 「Browser-based apps (SPA)」の節を足す。①`[clients] allow_public = true` ②`komainu client create --name spa --type public --grant-type authorization_code --grant-type refresh_token --redirect-uri https://app.example/callback --allowed-origin https://app.example --scope read` の例 ③PKCE と `client_id` だけでトークンを取ること ④リフレッシュトークンをブラウザに置くなら `refresh_token_max_lifetime_secs` を設定するよう勧めること
  - `docs/security/rfc9700.md` の §2.6 の行（CORS はメタデータと JWKS だけ、の記述）を、`/token`・`/revoke` の CORS を含む形に直す。`Checked on` は変えなくてよい
  - `docs/security/rfc10017.md` を実装と照らし合わせて直す
  - 認可サーバー設計書: README のロードマップに本書の行を「次のリリースで実装済み（Unreleased）」で足す。domain.md に `Origin` と `Client.allowed_origins`、`RefreshToken::issue` の最大寿命を、application.md に `cors_allowed` と `refresh_token_max_lifetime` を、http.md に `/token`・`/revoke` の CORS とプリフライトを、server.md に CLI の `--allowed-origin`・`--clear-allowed-origins` と `refresh_token_max_lifetime_secs` を書き添える。本書の状態を「実装済み」にする
- 完了条件: 上の項目がドキュメントにあり、N-4 の品質ゲートが通る
- 検証: N-4 のコマンド

## 7. 未決事項

なし。
