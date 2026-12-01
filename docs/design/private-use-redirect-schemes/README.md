# private-use スキームのリダイレクト URI の拒否 設計書

- 状態: 草案
- 最終更新: 2026-12-01
- 関連: [Issue #103](https://github.com/ryoshrimp/komainu/issues/103)、[MCP Authorization Security Considerations](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations)（Communication Security）、[MCP authorization checklist](../../security/mcp-authorization.md)、[ネイティブアプリ設計書](../native-apps/README.md)（F-8: private-use スキームの `.` 必須）、[RFC 8252](https://www.rfc-editor.org/rfc/rfc8252) §7.1

## 1. 概要

MCP Authorization 仕様（2026-07-28）の Communication Security は、すべてのリダイレクト URI を `localhost` か HTTPS に限っている（MUST）。komainu は今、公開クライアントに RFC 8252 §7.1 の private-use スキーム（`com.example.app:/cb` など）を許しており、DCR、CIMD、管理者の登録のどれからでも登録できる。

本書では `[clients] allow_private_use_redirect_schemes`（既定 `false`）を足し、false の間はすべてのクライアントの private-use スキームを、登録・更新のときと `/authorize` のときの両方で拒否する。RFC 8252 のネイティブアプリに private-use スキームを使わせたい運用者は true にすれば、今の振る舞いに戻せる。

## 2. 要件

### 2.1 利用者と目的

- 運用者: 既定のままで MCP の MUST を満たせる。MCP 以外のネイティブアプリを private-use スキームで動かしたいときだけ、設定一つで許せる。
- ライブラリ利用者: `ApplicationConfig::allow_private_use_redirect_schemes` で同じことを選べる。

### 2.2 スコープ

ここで「private-use スキームの URI」は、`RedirectUri::scheme()` が `https` でも `http` でもない URI を指す（§4.1 の `RedirectUri::is_private_use`）。`javascript:`、`data:`、`file:` なども含む。これらは今も公開クライアントでは `.` がないため `private-use redirect_uri scheme must contain a period` で拒否されており、設定が false の間はエラーの文言が `private-use redirect_uri schemes are not allowed` に変わる（意図どおり。拒否されることは変わらない）。

- やること:
  - `ApplicationConfig::allow_private_use_redirect_schemes`（既定 `false`）と、サーバー設定の `[clients] allow_private_use_redirect_schemes`
  - 設定が false のとき、private-use スキームの URI を次のすべてで拒否する
    - DCR の登録（`POST /register`）と更新（`PUT /register/{client_id}`）
    - CIMD の文書の検証（初回の取得と取り直しの両方。どちらも同じ検証関数を通る）
    - 管理者による登録（`AdminService::register_client`）と、`redirect_uris` を変える更新（`AdminService::update_client`）
    - `/authorize`（すでに登録済みのクライアントも含む）
  - テスト（domain、application、http、server の設定）
  - `docs/security/mcp-authorization.md`、`docs/security/rfc9700.md`、`docs/security/rfc7591.md`、`docs/mcp.md`、`docs/getting-started.md`、`README.md`、`config/komainu.example.toml`、`CHANGELOG.md` の更新
- やらないこと:
  - 機密クライアントの扱いの変更。機密クライアントは今も private-use スキームを登録できず（`redirect_uri scheme or host is not allowed`）、そのまま
  - 「`.` を含むこと」（ネイティブアプリ設計書 F-8）の変更。設定が true のときは今と同じ規則で検証する
  - 保存済みのクライアントの書き換えや削除、起動時の警告。設定が false でも保存済みのデータは読み込め、`/authorize` で使われたときだけ拒否する（ただし下の CIMD と DCR の PUT は例外として拒否・失効が起きる）
  - `redirect_uris` を変えない管理者の更新（名前の変更など）での検証。private-use の URI を登録済みのクライアントでも、管理者 API ではほかの項目を今までどおり変えられる
  - `/token` 独自の検証。認可コードは `/authorize` を通ったリクエストにしか発行されないので、`/authorize` で拒否すれば足りる
  - 設定を false に切り替えたときの、登録済みのクライアントへの次の副作用を防ぐこと（ユーザーと確認のうえ、今の仕組みのままとし、CHANGELOG の Breaking に書く）
    - CIMD: 文書は `/authorize` と `/token`（`crates/application/src/token/mod.rs` の `ResolveEndpoint::Token`）でキャッシュが切れると取り直され、同じ検証を通る。private-use の URI を持つ文書は不正な文書として `reject`（`crates/application/src/client_metadata/mod.rs`）され、そのクライアントのグラント（リフレッシュトークンを含む）がすべて取り消される
    - DCR の `PUT /register/{client_id}`: RFC 7592 の更新は全項目を置き換えるので `redirect_uris` を必ず送り直し、`validate` を通る。private-use の URI を登録済みの DCR クライアントは、名前だけの変更も `invalid_redirect_uri` で拒否される
  - クライアントごとの許可（クライアント単位の例外設定）
  - `http` のループバックや `https` の扱いの変更

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 既定では DCR で private-use スキームを登録できない | 既定の設定（`allow_public_clients` だけ true）で `{"redirect_uris": ["com.example.app:/cb"], "token_endpoint_auth_method": "none"}` を `POST /register` すると `400 invalid_redirect_uri` で、`error_description` は `client invariant violated: private-use redirect_uri schemes are not allowed`（`DomainError::ClientInvariant` の `Display` のまま）。`PUT /register/{client_id}` で `redirect_uris` を同じ値にしたときも同じ |
| F-2 | 既定では CIMD で private-use スキームを使えない | 既定の設定で `redirect_uris` が `["com.example.app:/cb"]` の文書を返す `client_id` を解決すると、今の不正な文書と同じく `TerminalReason::InvalidDocument` になる（テストの `s.authorize()`、つまり `ResolveEndpoint::Authorize` での解決の層。`AuthorizationService::start` の層では `NonRedirectableError::InvalidClientMetadataDocument`） |
| F-3 | 既定では管理者も private-use スキームを登録できない | `allow_public_clients` が true で、`redirect_uris` が `com.example.app:/cb` の公開クライアントを `register_client` すると `AdminError::Invalid(DomainError::ClientInvariant("private-use redirect_uri schemes are not allowed"))`。`https` の URI で登録したクライアントを `update_client` で `redirect_uris: Some(vec![com.example.app:/cb])` に変えるときも同じエラーで、保存された値は変わらない |
| F-4 | 登録済みのクライアントでも、既定では `/authorize` で拒否する | private-use の URI を保存済みの公開クライアント（DCR のクライアントを直接保存したもの、または設定 true で管理者が登録したもの）で、設定 false のサーバーにその `redirect_uri` で `/authorize` すると、リダイレクトせずに `NonRedirectableError::RedirectUriSchemeNotAllowed` になる。HTTP では `ErrorKind::RedirectUriSchemeNotAllowed` に写り、既存の `RedirectUriMismatch` と同じ `bad_request` の経路で `400` のエラー画面になる。文言は `The redirect_uri scheme is not allowed by this server.`（テストは写像と文言の単体テストまで。`400` の経路は既存の種類と共通なので結合テストは足さない） |
| F-5 | 設定を true にすれば今と同じ | `allow_private_use_redirect_schemes` が true なら、F-1〜F-4 の操作はどれも今と同じ結果になる（登録でき、`/authorize` は同意画面かログイン画面に進む）。`myapp:/cb`（`.` なし）は今と同じく `private-use redirect_uri scheme must contain a period` |
| F-6 | 管理者 API では `redirect_uris` を指定しない更新は通す | `com.example.app:/cb` を保存済みの公開クライアントを、設定 false の環境で `update_client(ClientUpdate { name: Some(..), ..Default::default() })` すると成功する（管理者 API に限る。DCR の PUT は §2.2 のとおり拒否される） |
| F-7 | 機密クライアントの扱いは変わらない | 機密クライアントで `com.example.app:/cb` を登録すると、DCR、CIMD、管理者 API のどれでも、設定によらず今と同じ `redirect_uri scheme or host is not allowed`（DCR と CIMD は同じ関数を呼ぶので domain のテストで担保する。CIMD の文言は `InvalidDocument` にまとめられ外から見えない。管理者 API は application のテストでも確かめる） |
| F-8 | サーバーの設定で選べる | `komainu.toml` の `[clients]` に `allow_private_use_redirect_schemes = true` を書く（または環境変数 `KOMAINU_CLIENTS__ALLOW_PRIVATE_USE_REDIRECT_SCHEMES=true`）と、`ApplicationConfig::allow_private_use_redirect_schemes` が true になる。書かなければ false |
| F-9 | 対応表と文書を更新する | `docs/security/mcp-authorization.md` の Communication Security の行が `Met` になり、同ファイルと `docs/mcp.md` の Known gaps から #103 が消える。§5.5 のほかの文書も更新される |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 保存済みデータとの互換 | 設定が false でも、private-use の URI を持つ保存済みのクライアントは読み込めて、管理者 API で `redirect_uris` を指定しない（`None` の）更新ができる（CIMD の取り直しと DCR の PUT は §2.2 のとおり例外） | F-6 のテスト（名前の更新で確かめる）。`Client::check_invariants` は private-use を許したまま検証する（§4.1） |
| N-2 | 判定の一本化 | 「private-use か」の判定は `RedirectUri::is_private_use` だけで行う（domain の `check_redirect_uris` の中でも使う）。「許すか」は `Client::check_redirect_uris` の引数（DCR、CIMD、管理者 API の 3 経路がここを呼ぶ）と `/authorize` の一か所の `if` だけで決める | §5 の実装箇所以外に `scheme()` で private-use を判定するコードや、別の検査関数を足さない（レビューで確かめる） |
| N-3 | 破壊的変更の明示 | 既定の振る舞いの変更（CIMD の取り直しでの失効、DCR の PUT の拒否を含む）と、公開 API の変更（`check_redirect_uris` の引数、`NonRedirectableError` の新しい種類）が CHANGELOG の `### Changed` に既存の `- Breaking (...)` の形で書かれる | T4 の完了条件 |

### 2.5 前提と制約

- Rust（`rust-toolchain.toml` の版）。テストの組み方は既存のもの（`crates/domain/src/client/client.rs` と `crates/domain/src/shared/redirect_uri.rs` の `mod tests`、`crates/application/tests/*` と `common`、`crates/http/src/screens.rs` の `mod tests`、`crates/server/src/config.rs` の `mod tests`）に合わせる。
- private-use スキームは公開クライアントにしか登録できない（`check_redirect_uris`）。公開クライアントは `allow_public_clients` が true のときだけ使える。
- `NonRedirectableError` は `#[non_exhaustive]` ではない公開の列挙型なので、種類を足すと外部の網羅的な `match` が壊れる。`Client::check_redirect_uris` の引数を足すのも破壊的変更。0.x の間はマイナー版で許されるので、CHANGELOG に書いたうえで行う。`komainu-http` の `ErrorKind` は `#[non_exhaustive]` なので、足しても壊れない。
- 対応表（`docs/security/*.md`）は既存のテストやコードを行番号つきで参照している。新しいテストは各ファイルの末尾に足して、ずれをなるべく減らす。それでもずれる参照（§5.5 の一覧）は T4 で直す。
- CI は `cargo fmt --all -- --check` を実行する（`.github/workflows/ci.yml`）。各タスクの検証に含める。

## 3. 全体構成

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| ドメイン | private-use の判定と、許すかどうかを引数に取るリダイレクト URI の検証 | `crates/domain/src/shared/redirect_uri.rs`、`crates/domain/src/client/client.rs` | 本書 §5.1 |
| アプリケーションの設定と検証 | 設定値を持ち、DCR・CIMD・管理者・`/authorize` で検証に渡す | `crates/application/src/config.rs`、`crates/application/src/registration/validate.rs`、`crates/application/src/client_metadata/document.rs`、`crates/application/src/admin/`、`crates/application/src/authorization/` | 本書 §5.2 |
| HTTP のエラー画面 | 新しいエラーの種類を画面に出す | `crates/http/src/screens.rs` | 本書 §5.3 |
| サーバーの設定 | `[clients]` のキーを読み、`ApplicationConfig` に渡す | `crates/server/src/config.rs`、`crates/server/src/wiring.rs`、`config/komainu.example.toml` | 本書 §5.4 |
| 文書 | 対応表、使い方、変更履歴 | `docs/`、`README.md`、`CHANGELOG.md` | 本書 §5.5 |

### 3.1 技術選定

該当なし（既存の `RedirectUri` と `ApplicationConfig` の仕組みを使う）。

### 3.2 主要な流れ

- 登録・更新: DCR（`validate`）と CIMD（文書の検証）は `Client::check_redirect_uris(.., deps.config.allow_private_use_redirect_schemes)` を呼び、エラーをそれぞれ今の扱い（`invalid_redirect_uri`、`InvalidDocument`）にする。管理者の登録は `Client::register` の前に、`redirect_uris` を変える更新は `client.update` の後に、同じ `Client::check_redirect_uris(.., 設定値)` を呼ぶ。`Client::register` や `Client::update` の中の `check_invariants` は常に許す（`true`）。
- `/authorize`: `resolve_redirect_uri` で今回のリダイレクト URI を決めた直後に、それが private-use で設定が false なら `RedirectUriSchemeNotAllowed` で止める（リダイレクトしない）。

## 4. コンポーネント間の契約

### 4.1 `komainu-domain`

```rust
impl RedirectUri {
    /// True when the scheme is neither `https` nor `http`: a private-use URI scheme
    /// (RFC 8252 §7.1), such as `com.example.app:/cb`. MCP allows only `https` and
    /// `localhost` redirect URIs, so `ApplicationConfig::allow_private_use_redirect_schemes`
    /// decides whether these are accepted.
    pub fn is_private_use(&self) -> bool;
}

impl Client {
    /// The redirect URI rules of the client invariants, callable before a client is built.
    /// Errors from here are the ones to map to `invalid_redirect_uri`.
    /// `allow_private_use` false rejects every private-use URI (`RedirectUri::is_private_use`)
    /// of a public client with
    /// `ClientInvariant("private-use redirect_uri schemes are not allowed")`.
    /// The client invariants call this with `true`, so stored clients stay valid.
    pub fn check_redirect_uris(
        client_type: ClientType,
        grant_types: &[GrantType],
        redirect_uris: &[RedirectUri],
        allow_private_use: bool,
    ) -> Result<(), DomainError>;
}
```

`check_redirect_uris` の判定（URI ごと。件数と重複の検査は今のまま先に行う）:

| 条件 | 結果 |
|---|---|
| `https` | 可 |
| `http`、ループバック、公開クライアント | 可 |
| `http`（上以外） | `redirect_uri scheme or host is not allowed`（今のまま） |
| private-use、公開クライアント、`allow_private_use` が false | `private-use redirect_uri schemes are not allowed`（新規。`.` の有無より先に判定する） |
| private-use、公開クライアント、`allow_private_use` が true | `.` を含めば可、含まなければ `private-use redirect_uri scheme must contain a period`（今のまま） |
| private-use、機密クライアント | `redirect_uri scheme or host is not allowed`（今のまま。設定によらない） |

### 4.2 `komainu-application`

```rust
pub struct ApplicationConfig {
    // 既存のフィールドはそのまま。`allow_public_clients` の直後に足す。
    /// Accept redirect URIs with a private-use scheme (RFC 8252 §7.1, such as
    /// `com.example.app:/cb`) for public clients. MCP allows only `https` and `localhost`
    /// redirect URIs, so this defaults to `false`: registration (admin, DCR, CIMD) rejects
    /// them, and `/authorize` refuses such a redirect URI of an already registered client
    /// (`NonRedirectableError::RedirectUriSchemeNotAllowed`).
    pub allow_private_use_redirect_schemes: bool,
}

impl ApplicationConfig {
    /// Sets `allow_private_use_redirect_schemes`.
    #[must_use]
    pub fn with_allow_private_use_redirect_schemes(mut self, value: bool) -> Self;
}

pub enum NonRedirectableError {
    // 既存の種類はそのまま。`MissingRedirectUri` の直後に足す。
    /// The redirect URI has a private-use scheme and
    /// `ApplicationConfig::allow_private_use_redirect_schemes` is false.
    #[error("redirect_uri scheme is not allowed")]
    RedirectUriSchemeNotAllowed,
}
```

- `ApplicationConfig::new` の既定値は `false`。`with_allow_public_clients` と同じ形（`#[must_use]` の有無も既存に合わせる）にする。
- 管理者の API のエラーは `AdminError::Invalid(DomainError::ClientInvariant("private-use redirect_uri schemes are not allowed"))`（新しい種類は足さない。今の `redirect_uri` の検証エラーと同じ扱い）。

### 4.3 `komainu-http`

```rust
pub enum ErrorKind {
    // 既存の種類はそのまま。`MissingRedirectUri` の直後に足す。
    /// `redirect_uri` has a private-use scheme, which this server does not allow.
    RedirectUriSchemeNotAllowed,
}
```

- `default_message` は `"The redirect_uri scheme is not allowed by this server."`。
- `From<NonRedirectableError>` で `RedirectUriSchemeNotAllowed` に写す。ステータスは、既存の `RedirectUriMismatch` と同じ経路（`bad_request`）で `400`。

### 4.4 サーバーの設定

```toml
[clients]
allow_public = false
allow_private_use_redirect_schemes = false
```

- 環境変数は `KOMAINU_CLIENTS__ALLOW_PRIVATE_USE_REDIRECT_SCHEMES`（既存の `KOMAINU_<SECTION>__<KEY>` の規則どおり）。
- 型は `bool`。既定値は `crates/server/src/config.rs` の既定の TOML（`allow_public = false` の行の直後）に書く。

## 5. コンポーネント詳細

### 5.1 ドメイン

- `crates/domain/src/shared/redirect_uri.rs`: §4.1 の `is_private_use` を `is_loopback` の近くに足す。中身は `!matches!(self.scheme(), "http" | "https")`。メッセージ文字列を共有する定数は置かない（公開 API を増やさない。文言は domain の 1 か所にしか書かない）。
- `crates/domain/src/client/client.rs`:
  - `check_redirect_uris` に引数 `allow_private_use: bool` を足し、§4.1 の表どおりにする。今の `scheme if client_type == ClientType::Public` の枝の先頭で `if uri.is_private_use() && !allow_private_use` を見る（判定は N-2 のとおり `is_private_use` で書く）。
  - `check_invariants` の呼び出しは `true` を渡す。
- エラー: §4.1 の表。

受け入れ条件（テスト。各ファイルの `mod tests` の末尾に足す）:

- `redirect_uri.rs`: `is_private_use_cases` — `com.example.app:/cb`、`com.example.app://host/cb`、`myapp:/cb` は true。`https://app.example/cb`、`http://127.0.0.1/cb`、`HTTP://LocalHost/cb` は false
- `client.rs`:
  - `private_use_redirect_uris_follow_the_flag` — 公開クライアント・`authorization_code` で、`com.example.app:/cb` は `allow_private_use` が true なら `Ok`、false なら `Err(DomainError::ClientInvariant("private-use redirect_uri schemes are not allowed"))`。`myapp:/cb` は false なら同じ新しいエラー、true なら `private-use redirect_uri scheme must contain a period`。`https://app.example/cb` と `http://127.0.0.1/cb` はどちらの値でも `Ok`。機密クライアントで `com.example.app:/cb` はどちらの値でも `redirect_uri scheme or host is not allowed`（F-5、F-7）
  - 既存の `Client::register` を使うテスト（`com.example.app:/cb` を登録しているもの）は変えずに通る（N-1）

### 5.2 アプリケーション

- `crates/application/src/config.rs`: §4.2 のフィールド、rustdoc、ビルダー。既定値は `false`。
- `crates/application/src/registration/validate.rs`: `Client::check_redirect_uris` の呼び出しに `deps.config.allow_private_use_redirect_schemes` を足す（エラーの扱いは今のまま `RegistrationError::redirect_uri`）。`POST` と `PUT` はどちらもこの `validate` を通る。
- `crates/application/src/client_metadata/document.rs`: `Client::check_redirect_uris` の呼び出しに `config.allow_private_use_redirect_schemes` を足す（エラーの扱いは今のまま `invalid`）。
- `crates/application/src/admin/mod.rs`（`checks.rs` には何も足さない）:
  - `register_client`: `checks::check_public_allowed` の後、`Client::register` の前に `let grants: Vec<GrantType> = input.grant_types.iter().copied().collect();` で `Vec` に直し（`grant_types` は `BTreeSet`。`registration/validate.rs` と `client_metadata/document.rs` と同じ）、`Client::check_redirect_uris(input.client_type, &grants, &input.redirect_uris, deps.config.allow_private_use_redirect_schemes).map_err(AdminError::Invalid)?`（`AdminError` への変換は既存の `?` の変換に合わせる）。
  - `update_client`: `Client::update` は `ClientUpdate` を値で受け取るので、呼ぶ前に `let checks_redirects = update.redirect_uris.is_some();` で控える。`client.update(..)?` で更新した後、保存する前に、`checks_redirects` のときだけ、更新後のクライアントの `client_type()`、`grant_types()`（`BTreeSet` なので上と同じく `Vec` に直す）、`redirect_uris()` で同じ呼び出しをする（エラーなら保存しない）。`redirect_uris` を指定した更新は、保存済みと同じ private-use の値でも拒否される（`Some(vec![])` は通る）。クライアントの種類を見るので、機密クライアントは設定によらず今のエラーになる（F-7）。
- `crates/application/src/authorization/error.rs`: §4.2 の種類を足す。
- `crates/application/src/authorization/mod.rs`（`start`）: `resolve_redirect_uri` の結果の `redirect_uri` を得た直後（`// 4: state ...` の前）に、次を足す。

  ```rust
  if redirect_uri.is_private_use() && !deps.config.allow_private_use_redirect_schemes {
      return Err(non_redirectable(NonRedirectableError::RedirectUriSchemeNotAllowed));
  }
  ```

  `NonRedirectableError` を網羅的に `match` している箇所（`crates/application` の中にあれば）にも足す。
  - `start` に 3 行足すので、`authorization/mod.rs` の後ろの行を指す文書の参照がずれる（§5.5 で直す）。

受け入れ条件（テスト。各ファイルの末尾に足す）:

- `crates/application/tests/registration.rs`
  - `private_use_redirect_uri_is_rejected_by_default`: `fixture_with(RegistrationPolicy::new(RegistrationMode::Open), config().with_allow_public_clients(true))` で、`{"redirect_uris": ["com.example.app:/cb"], "token_endpoint_auth_method": "none"}` の登録が `RegistrationErrorCode::InvalidRedirectUri` になる（F-1）。`error_description` が `client invariant violated: private-use redirect_uri schemes are not allowed` であることも確かめる。`PUT` は、`{"redirect_uris": ["https://app.example/cb"], "token_endpoint_auth_method": "none"}`（公開クライアント）で登録したクライアントを、同じファイルの既存の `update` のテストの組み立て方で `redirect_uris: ["com.example.app:/cb"]`（`token_endpoint_auth_method` は `none` のまま）に更新しようとして、同じコードと `error_description` になることを確かめる（機密クライアントだと既存のエラーで落ちてしまい検証にならない）
  - `private_use_redirect_uri_is_accepted_when_allowed`: 上の設定に `.with_allow_private_use_redirect_schemes(true)` を足すと登録できる（F-5）
- `crates/application/tests/client_metadata.rs`
  - `private_use_redirect_uri_document_is_rejected_by_default`: `setup()`（`base_config()`）で `doc(json!({"redirect_uris": ["com.example.app:/cb"]}))` を返すと `terminal(s.authorize())` が `TerminalReason::InvalidDocument`（F-2）
  - `private_use_redirect_uri_document_is_accepted_when_allowed`: `setup_with(base_config().with_allow_private_use_redirect_schemes(true))` で同じ文書が通る（`authorize` がエラーにならない。同じファイルの既存の成功のテストと同じ確かめ方にする）（F-5）
- `crates/application/tests/admin.rs`
  - `private_use_redirect_uri_requires_the_flag`: `config().with_allow_public_clients(true)` で `public(&[GrantType::AuthorizationCode])` の `redirect_uris` を `com.example.app:/cb` にして `register_client` すると §4.2 のエラー。`https` で登録したクライアントを `update_client` で `redirect_uris: Some(vec![com.example.app:/cb])` にしても同じエラーで、`get_client`（または同じファイルで使っている読み出し）で `redirect_uris` が `https` のままであることを確かめる（F-3）
  - `update_without_redirect_uris_keeps_private_use_clients_editable`: `Fixture::with_config(config().with_allow_public_clients(true))`（private-use は false）で、`insert_dynamic_client(&fx, "dyn", "com.example.app:/cb")`（公開クライアントとして直接保存される）のクライアントを `fx.admin.update_client` で `ClientUpdate { name: Some(..), ..Default::default() }` に更新すると成功し、名前が変わる（F-6、N-1）
  - `confidential_private_use_redirect_uri_keeps_its_error`: 機密クライアントで `com.example.app:/cb` を `register_client` すると、設定 false でも true でも `AdminError::Invalid(DomainError::ClientInvariant("redirect_uri scheme or host is not allowed"))`（F-7）
- `crates/application/tests/authorization.rs`
  - 既存の `dynamic_setup` の `Fixture::with_config(config().with_allow_public_clients(true))` に `.with_allow_private_use_redirect_schemes(true)` を足す（rustfmt で複数行に折られ、後ろの行がずれる。ずれた参照は §5.5 で直す）。これで `com.example.app:...` を使う既存の `unverified_prompts_show_the_redirect_host` と `non_loopback_redirect_is_not_flagged` が今のまま通る
  - `private_use_redirect_uri_is_refused_at_authorize_by_default`: `Fixture::with_config(config().with_allow_public_clients(true))`（private-use は既定の false）で、`insert_dynamic_client(&fx, "dyn", "com.example.app:/cb")` のクライアントに `dynamic_params(&client, "com.example.app:/cb", &[("scope", "read")])` で `session: None` の `start` をすると `non_redirectable` で `NonRedirectableError::RedirectUriSchemeNotAllowed`（F-4。検査はセッションの処理より前なので `None` だけで確かめる）。対照として `insert_dynamic_public_client(&fx, "pub", &["https://app.example/cb"])` の公開クライアントで同じことをすると `AuthorizeOutcome::LoginRequired` になる
  - `private_use_redirect_uri_is_accepted_at_authorize_when_allowed`: 設定 true（`dynamic_setup("com.example.app:/cb")`）なら同意画面に進む（F-5。既存の `unverified_prompts_show_the_redirect_host` と重なるが、F-4 との対としてこの名前で置く）

### 5.3 HTTP のエラー画面

- `crates/http/src/screens.rs`: §4.3。`ErrorKind` の種類、`default_message`、`From<NonRedirectableError>`。
- ほかに `ErrorKind` や `NonRedirectableError` を網羅的に `match` していてコンパイルが通らなくなる箇所があれば足す。

受け入れ条件（テスト）:

- `crates/http/src/screens.rs` の `mod tests` の末尾に `redirect_uri_scheme_not_allowed_has_its_own_message`: `ErrorKind::from(NonRedirectableError::RedirectUriSchemeNotAllowed)` が `ErrorKind::RedirectUriSchemeNotAllowed` で、`default_message()` が §4.3 の文言（F-4）
- 既存のスナップショット（`crates/http/src/snapshots/*.html`）は変わらない

### 5.4 サーバーの設定

- `crates/server/src/config.rs`: `ClientsConfig` に `pub allow_private_use_redirect_schemes: bool` を足し、既定の TOML の `allow_public = false` の直後に `allow_private_use_redirect_schemes = false` を足す。
- `crates/server/src/wiring.rs`: `.with_allow_public_clients(clients.allow_public)` の直後に `.with_allow_private_use_redirect_schemes(clients.allow_private_use_redirect_schemes)`。
- `config/komainu.example.toml`: `[clients]` の `allow_public = false` の直後に、次の 1 行を足す（コメントは既存の書き方に合わせて英語）。

  ```toml
  allow_private_use_redirect_schemes = false   # true accepts native-app schemes such as com.example.app:/cb (RFC 8252); MCP allows only https and localhost
  ```

受け入れ条件（テスト。`crates/server/src/config.rs` の `mod tests` の末尾に足す。既存のテストの設定の読み方に合わせる）:

- `clients_allow_private_use_redirect_schemes_defaults_to_false`: 何も書かない設定で false。`[clients]` に `allow_private_use_redirect_schemes = true` を書くと true（F-8）。`clients_allow_private_use_redirect_schemes_reads_the_env`: 既存の `jail.set_env("KOMAINU_DATABASE__URL", ..)` のテストに合わせ、`KOMAINU_CLIENTS__ALLOW_PRIVATE_USE_REDIRECT_SCHEMES=true` で true になる（F-8）。既存の `example_file_is_valid`（`config.rs`）と `crates/server/src/wiring.rs` のテストが `config/komainu.example.toml` を読むので、それらも通る

### 5.5 文書

- `docs/security/mcp-authorization.md`
  - 「Security, Communication Security」の行: Status を `Met` にし、Notes を「`https` は全クライアント、`http` は公開クライアントのループバックだけ（今の文のまま）。private-use スキームは `[clients] allow_private_use_redirect_schemes`（既定 false）が false の間、登録（管理者、DCR、CIMD）と `/authorize` の両方で拒否する。true にすると MCP の要件から外れる」という内容にし、`Client::check_redirect_uris` と `start` へのリンク、テスト `private_use_redirect_uri_is_rejected_by_default`、`private_use_redirect_uri_document_is_rejected_by_default`、`private_use_redirect_uri_requires_the_flag`、`private_use_redirect_uri_is_refused_at_authorize_by_default` を置く。表の他の行の書き方（英語、「Test `<名前>` ([<ファイル名>](<相対パス>), line <行番号>)」）に合わせる
  - Known gaps から `#103` の行を消す
  - 既存の行番号つきの参照を直す（下の「行番号の参照」）
- `docs/mcp.md`: Known gaps から `#103` の行を消す。`[clients]` の例（`allow_public = true`）の直後に、private-use スキームは既定で拒否され、MCP では有効にしないことを一文で足す
- `docs/security/rfc9700.md` の §2.6 の `http` の行: 古い参照（`client.rs:1024` の `Client::check_invariants`）を、同じファイルの書式（`authorize.rs:21` のような `<ファイル>:<行>`）で `Client::check_redirect_uris` の定義行を指すように直し（T4 の行番号の照合の対象にする）、private-use スキームは設定が true のときだけ公開クライアントに許すことを Notes に足す
- `docs/security/rfc7591.md` の §2 の `redirect_uris` の行: 括弧の中の「a private-use scheme with a period」を「a private-use scheme with a period, only when `allow_private_use_redirect_schemes` is true」の意味に直す
- `docs/getting-started.md` の「Native apps」: ループバックの説明の後に、private-use スキーム（`com.example.app:/callback`）を使うには `[clients] allow_private_use_redirect_schemes = true` が必要で、MCP の要件からは外れることを短く足す
- `README.md` の設定の表: `[clients]` の Items を `` `allow_public`, `allow_private_use_redirect_schemes` `` にする
- `README.md` の「Private-use URI schemes for public clients must contain a period ... `com.example.app:/cb`」の段落（103〜104 行目付近）: `allow_private_use_redirect_schemes = true` のときだけ使えること（既定では拒否）を足す
- `CHANGELOG.md` の `[Unreleased]`（英語で、既存の項目の書き方に合わせる）:
  - `### Added` に「`[clients] allow_private_use_redirect_schemes` と `ApplicationConfig::allow_private_use_redirect_schemes`（#103）」
  - `### Changed` に、既存の `- Breaking (...)` の形で次を足す
    - 既定で private-use スキームのリダイレクト URI を登録（管理者、DCR、CIMD）と `/authorize` で拒否するようになったこと（今の振る舞いに戻すには true にする）。登録済みのクライアントへの影響として、CIMD のクライアントは次に文書を取り直したとき（`/authorize` か `/token`）に不正な文書として扱われグラントが取り消されること、DCR のクライアントは `PUT /register/{client_id}` で更新できなくなること
    - `Client::check_redirect_uris` の引数 `allow_private_use` と、`NonRedirectableError::RedirectUriSchemeNotAllowed`（網羅的な `match` が壊れる）
  - `ErrorKind::RedirectUriSchemeNotAllowed` は `#[non_exhaustive]` の列挙型への追加なので、Breaking ではなく `### Added` に書く
- 行番号の参照: T1〜T3 で変えたファイルを指す参照は、`docs/security/*.md` 全体で `grep -nE "lines? [0-9]+|\.rs:[0-9]+|#L[0-9]+" docs/security/*.md` を実行して洗い、実際の行に直す。少なくとも次がずれる
  - `mcp-authorization.md`: `authorization/mod.rs` の line 389 と lines 969 to 980（`start` に足す 3 行）、`config.rs` の line 484（フィールドとビルダーを足す）、`client.rs` の lines 1147 to 1186（`check_redirect_uris`）、`crates/application/tests/authorization.rs` の line 1173、1455、1483、1503（`dynamic_setup` の折り返し）

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2 --> T3 --> T4
```

### T1. ドメインの判定と検証の引数

- 依存: なし
- 対象: `crates/domain/src/shared/redirect_uri.rs`、`crates/domain/src/client/client.rs`、`crates/application/src/registration/validate.rs`、`crates/application/src/client_metadata/document.rs`（呼び出しのコンパイルを通すため、この時点では `true` を渡す）
- 内容: §4.1、§5.1。F-5、F-7 のドメイン側、N-1
- 完了条件: §5.1 のテストが通り、ワークスペースのコンパイルと既存のテストが通る
- 検証: `cargo test -p komainu-domain`、`cargo test --workspace`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo fmt --all -- --check`

### T2. 設定と、登録・`/authorize` での拒否

- 依存: T1
- 対象: `crates/application/src/config.rs`、`crates/application/src/registration/validate.rs`、`crates/application/src/client_metadata/document.rs`、`crates/application/src/admin/mod.rs`、`crates/application/src/authorization/error.rs`、`crates/application/src/authorization/mod.rs`、`crates/application/tests/registration.rs`、`crates/application/tests/client_metadata.rs`、`crates/application/tests/admin.rs`、`crates/application/tests/authorization.rs`、`crates/http/src/screens.rs`（`From<NonRedirectableError>` の網羅のため）。ほかに新しい種類や設定でコンパイルや既存のテストが通らなくなる箇所
- 内容: §4.2、§4.3、§5.2、§5.3。F-1〜F-7
- 完了条件: §5.2 と §5.3 のテストが通り、既存のテストもすべて通る（既定が拒否になったことで落ちる既存のテストは、§5.2 のとおり設定を true にして直す。直したテストは一覧にして報告する）
- 検証: `cargo test --workspace`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo fmt --all -- --check`、`git diff --stat main -- crates/http/src/snapshots/` が空

### T3. サーバーの設定

- 依存: T2
- 対象: `crates/server/src/config.rs`、`crates/server/src/wiring.rs`、`config/komainu.example.toml`
- 内容: §4.4、§5.4。F-8
- 完了条件: §5.4 のテストが通る。`config/komainu.example.toml` を読む `example_file_is_valid` と `wiring.rs` のテストも通る
- 検証: `cargo test -p komainu-server`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo fmt --all -- --check`

### T4. 対応表・文書・CHANGELOG

- 依存: T3（テスト名と行番号を参照するため）
- 対象: `docs/security/*.md`（行番号の参照を含む）、`docs/mcp.md`、`docs/getting-started.md`、`README.md`（設定の表と 103〜104 行目付近の段落）、`CHANGELOG.md`
- 内容: §5.5。F-9、N-3
- 完了条件: §5.5 の各ファイルが更新され、Notes に書いたテスト名がすべてリポジトリにあり、書いた行番号がその関数の行と一致する。T1〜T3 で変えたファイルを指す既存の行番号の参照も、実際の行と一致する
- 検証: `grep -rn "#103" docs/ README.md --include=*.md | grep -v "docs/design/"` が Known gaps の行を出さない。Notes に書いた各テスト名を `grep -rn "fn <テスト名>" crates/` で確かめ、行番号を比べる。`grep -nE "lines? [0-9]+|\.rs:[0-9]+" docs/security/*.md` の出力のうち、T1〜T3 で変えたファイルを指すものを一つずつ照らし合わせる

## 7. 未決事項

なし。
