# ループバックへのリダイレクトの警告 設計書

- 状態: レビュー済み
- 最終更新: 2026-12-01
- 関連: [Issue #102](https://github.com/ryoshrimp/komainu/issues/102)、[MCP Authorization Security Considerations](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations)、[MCP authorization checklist](../../security/mcp-authorization.md)、[Client ID Metadata Document checklist](../../security/client-id-metadata-document.md)、[CIMD 設計書](../client-id-metadata-document/README.md)、[ネイティブアプリ設計書](../native-apps/README.md)（ループバックの定義）

## 1. 概要

MCP Authorization 仕様（2026-07-28）の Security Considerations は、CIMD だけでは `localhost` の URL へのなりすましを防げないため、`localhost` だけのリダイレクト URI について認可サーバーが追加の警告を出すこと（SHOULD）を求めている。CIMD の `client_id` は公開の URL なので、攻撃者は正規のクライアントの `client_id` と、そのクライアントが登録したループバックの `redirect_uri` を使って、同じマシンで待ち受ける自分のプログラムに認可コードを受け取らせることができる。

本書では、自己申告のクライアント（DCR と CIMD）について、**今回のリクエストの `redirect_uri` がループバック**のとき、ログイン画面と同意画面に追加の警告を出す。

## 2. 要件

### 2.1 利用者と目的

- エンドユーザー: 同じマシンの別のプログラムが応答を受け取れることを知り、自分で始めた操作でなければ中断できる。
- 運用者・ライブラリ利用者: 既定画面でこの警告が出る。独自の `ScreenRenderer` を使う場合も、画面のコンテキストからループバックかどうかが分かる。

### 2.2 スコープ

- やること:
  - `ConsentPrompt` と `LoginFormView`（`komainu-application`）、`ConsentScreen` と `LoginScreen`（`komainu-http`）に `loopback_redirect: bool` を足す
  - 既定の `login.html` と `consent.html` に警告を出す
  - テスト（application の結合テスト、http の既定画面スナップショットと `crates/http/tests/screens.rs`）
  - `docs/security/mcp-authorization.md`、`docs/security/client-id-metadata-document.md`、`docs/mcp.md`、`CHANGELOG.md` の更新
- やらないこと:
  - 管理者が登録したクライアント（`ClientOrigin` が `Dynamic` でも `MetadataDocument` でもないもの）への警告。管理者が確かめたリダイレクト URI なので出さない
  - 判定に「登録済みのリダイレクト URI がすべてループバックか」を使うこと。認可コードの送り先は今回の `redirect_uri` なので、それだけで判定する（登録済みがすべてループバックなら、今回の `redirect_uri` も必ずループバックなので、その場合も含む）
  - エラー転送の確認画面（`error_redirect.html`、`ErrorRedirectPrompt`、`ErrorRedirectScreen`）への警告。送るのはエラーだけで、認可コードもアクセス許可も送らない
  - エラーを保留したリクエスト（deferred error。未ログインで `scope` の誤りなどが起き、ログイン後にエラーだけを転送するもの）のログイン画面への警告。同じ理由で、その `LoginFormView` の `loopback_redirect` は常に false にする
  - `docs/security/rfc7591.md` の §5 の行の更新。DCR の自己申告の扱いの要件で、MCP の今回の要件とは別なので触れない
  - ループバックの定義の変更、`https://localhost` や `127.0.0.2` などへの拡張。既存の `RedirectUri::is_loopback()` をそのまま使う
  - 警告の多言語化。既定画面は英語のまま
  - 管理者が登録したクライアントにもリダイレクト先を出すこと（#105）、private-use スキームの扱い（#103）

### 2.3 機能要件

ここで「自己申告のクライアント」は `ClientOrigin::Dynamic` または `ClientOrigin::MetadataDocument` のクライアント（既存の `is_unverified` が true になるもの）、「ループバック」は `RedirectUri::is_loopback()` が true の URI（`http` で、ホストが `localhost`、`127.0.0.1`、`[::1]` のいずれか）を指す。

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 自己申告のクライアントで今回の `redirect_uri` がループバックなら、同意画面のデータで分かる | DCR のクライアントが `http://127.0.0.1:3000/cb`、`http://localhost:3000/cb`、`http://[::1]:3000/cb` のいずれかで同意画面に進んだとき、`ConsentPrompt::loopback_redirect` が true になる。CIMD のクライアントが `http://localhost:3000/cb` で進んだときも true になる |
| F-2 | 同じく、ログイン画面のデータで分かる | F-1 と同じ条件で未ログインのとき、`login_form` が返す `LoginFormView::loopback_redirect` が true になる。エラーを保留したリクエスト（deferred error）のログイン画面では、`redirect_uri` がループバックでも false になる |
| F-3 | ループバックでないときは警告しない | 自己申告のクライアントで `redirect_uri` が `https://app.example/cb` や `com.example.app:/cb` のとき、`loopback_redirect` は false。ループバックと `https` の両方を登録した DCR のクライアントが `https` の URI で来たときも false、ループバックの URI で来たときは true |
| F-4 | 管理者が登録したクライアントには警告しない | 管理者が登録した公開クライアントが `http://127.0.0.1:3000/cb` で来ても、`unverified` と `loopback_redirect` はどちらも false |
| F-5 | 既定画面に警告を出す | `loopback_redirect` が true の `LoginScreen` と `ConsentScreen` を `DefaultScreens` で描くと、§4.3 の警告の段落が出る。false なら出ず、既存のスナップショット（`crates/http/src/snapshots/*.html`）は 1 バイトも変わらない |
| F-6 | 独自の画面に渡る | `ScreenRenderer` を差し替えたとき、`login` と `consent` に渡るコンテキストの `loopback_redirect` が F-1〜F-4 の値になる |
| F-7 | 対応表を更新する | `docs/security/mcp-authorization.md` の該当行が `Met` になり、同ファイルと `docs/mcp.md` の Known gaps から #102 が消える。`docs/security/client-id-metadata-document.md` の §10.6 の行に警告のことが書かれる |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 互換性 | `ConsentScreen` と `LoginScreen` は `#[non_exhaustive]` のままで、フィールドの追加だけで済む。既存の `ScreenRenderer` 実装はそのままコンパイルが通る | `cargo test -p komainu-http` |
| N-2 | 不変条件 | `loopback_redirect` が true なら `unverified` も必ず true | F-4 のテスト。生成は §5 の `is_loopback_redirect` の一か所だけにする |
| N-3 | エスケープ | 警告の文言は固定の文字列で、利用者の入力を含まない | §5.2 の新しいスナップショットに §4.3 の段落がそのままの形で 1 回含まれる |

### 2.5 前提と制約

- Rust（`rust-toolchain.toml` の版）、askama のテンプレート、既存のテストの組み方（`crates/application/tests/*`、`crates/http/src/screens.rs` のスナップショット、`crates/http/tests/common`）に合わせる。
- ループバックの `http` は公開クライアントにしか登録できず、公開クライアントは記憶した同意で同意画面を飛ばさない（ネイティブアプリ設計書 F-3 相当）。そのため、ループバックへ認可コードを送る前には必ず同意画面が出る。
- `ConsentPrompt` と `LoginFormView` は `#[non_exhaustive]` ではない公開の構造体なので、フィールドの追加は外部でこれらを組み立てるコードにとって破壊的変更になる。0.x の間はマイナー版で許されるので、CHANGELOG に書いたうえでそのまま足す。

## 3. 全体構成

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| 認可のユースケース | 画面用のデータに `loopback_redirect` を入れる | `crates/application/src/authorization/mod.rs` | 本書 §5.1 |
| HTTP の画面 | コンテキストに受け渡し、既定画面で警告を描く | `crates/http/src/screens.rs`、`crates/http/src/authorize.rs`、`crates/http/src/login.rs`、`crates/http/templates/` | 本書 §5.2 |
| 対応表と変更履歴 | 要件の対応状況を更新する | `docs/security/`、`docs/mcp.md`、`CHANGELOG.md` | 本書 §5.3 |

### 3.1 技術選定

該当なし（既存の askama と `RedirectUri::is_loopback()` を使う）。

### 3.2 主要な流れ

1. `/authorize` → `AuthorizationService::start` → 未ログインなら `LoginRequired`、ログイン済みなら `proceed` が `ConsentPrompt` を組み立てる（`loopback_redirect` を含む）。
2. `GET /login` → `AuthorizationService::login_form` が `LoginFormView` を返す（`loopback_redirect` を含む）。
3. `crates/http/src/authorize.rs` と `crates/http/src/login.rs` が、それぞれ `ConsentScreen` と `LoginScreen` にそのまま写す。
4. `DefaultScreens` は `ConsentPage` と `LoginPage` に写し、テンプレートが警告を出す。

## 4. コンポーネント間の契約

### 4.1 `komainu-application`

```rust
#[derive(Debug, Clone)]
pub struct ConsentPrompt {
    // 既存のフィールドはそのまま。`redirect_host` の直後に足す。
    /// True when the client is unverified (see `unverified`) and the redirect URI of this
    /// request is a loopback URI (`RedirectUri::is_loopback`), so any program on the user's
    /// device could receive the response. Always false when `unverified` is false.
    pub loopback_redirect: bool,
}

#[derive(Debug, Clone)]
pub struct LoginFormView {
    // 既存のフィールドはそのまま。`redirect_host` の直後に足す。
    /// Same as `ConsentPrompt::loopback_redirect`, for the redirect URI of the pending
    /// request. Always false for a deferred error, which sends only an error.
    pub loopback_redirect: bool,
}
```

### 4.2 `komainu-http`

`LoginScreen<'a>` と `ConsentScreen<'a>`（どちらも `#[non_exhaustive]` のまま）の `redirect_host` の直後に足す。

```rust
    /// True when `unverified` is true and the redirect URI is a loopback URI (`http` with
    /// `localhost`, `127.0.0.1` or `[::1]`), so any program on the user's device could
    /// receive the response. The default screens then show an extra warning. Always false
    /// when `unverified` is false.
    pub loopback_redirect: bool,
```

### 4.3 既定画面の警告

`login.html` と `consent.html` の `{% if unverified %}` の中、`Client ID host` の段落の後（`client_id_host` が `None` なら `You will be redirected to` の段落の後）に、`loopback_redirect` が true のときだけ次の段落を出す。文言は両画面で同じ。

```html
<p role="note"><strong>Warning:</strong> You will be redirected to a program on this device. Any program running on this device could receive this access, not only the application named above. Continue only if you started this from an application you trust.</p>
```

- `role` は既存の "Unverified application" の注意書きに合わせて `note` にする（`alert` はログイン失敗のメッセージが使っており、読み込み時から出ている文言には付けない）。
- 改行は既存の `client_id_host` と同じく `{% if %}` の内側に置き、二つの `{% endif %}` の間に入れる。挿入後の該当行（両テンプレート共通）は次のとおり。`loopback_redirect` が false のときの出力は、変更前と 1 バイトも変わらないこと（F-5）。

  ```
  <p>You will be redirected to <strong>{{ redirect_host }}</strong></p>{% if let Some(host) = client_id_host %}
  <p>Client ID host: <strong>{{ host }}</strong></p>{% endif %}{% if loopback_redirect %}
  <p role="note"><strong>Warning:</strong> You will be redirected to a program on this device. Any program running on this device could receive this access, not only the application named above. Continue only if you started this from an application you trust.</p>{% endif %}{% endif %}
  ```

- `LoginPage` と `ConsentPage`（`screens.rs` 内の askama の構造体）にも `loopback_redirect: bool` を足す。

## 5. コンポーネント詳細

### 5.1 認可のユースケース（`crates/application/src/authorization/mod.rs`）

- `is_unverified` の近くに、次の非公開関数を足す。`ConsentPrompt` と `LoginFormView` を組み立てる箇所はすべてこれを使う。

  ```rust
  /// True when the client is unverified and `uri` is a loopback URI; see
  /// `ConsentPrompt::loopback_redirect`.
  fn is_loopback_redirect(client: &Client, uri: &RedirectUri) -> bool {
      is_unverified(client) && uri.is_loopback()
  }
  ```

- `proceed` の `ConsentPrompt` には `is_loopback_redirect(client, request.redirect_uri())` を入れる。
- `login_form` は、保留中のリクエストが見つかった枝では `is_loopback_redirect(&client, request.redirect_uri())`、保留されたエラーの枝（`load_deferred`）では `false` を `LoginFormView::loopback_redirect` に入れる。
- エラー: 追加なし。

受け入れ条件（テスト）。新しいテストは各ファイルの末尾に足す（対応表が既存のテストを行番号つきで参照しているため、既存の行をずらさない）。

- `crates/application/tests/common/mod.rs`: 複数の URI を登録できる補助関数を足す。

  ```rust
  /// A dynamically registered public client with these redirect URIs.
  pub fn insert_dynamic_public_client(fx: &Fixture, id: &str, redirect_uris: &[&str]) -> ClientId
  ```

  中身は `insert_dynamic_client` と同じで、種別は常に `public(&[GrantType::AuthorizationCode])` を元にする（ループバックの `http` は公開クライアントにしか登録できないため）。既存の `insert_dynamic_client` は変えない。
- `crates/application/tests/authorization.rs`（DCR、既存の `dynamic_setup` と `dynamic_params` を使う。`redirect_uri` は必ず `dynamic_params` で渡す。`params` だけだと既定の `REDIRECT` になり、ループバックだけを登録したクライアントでは `redirect_uri` の不一致になるため）。テスト名は次のとおり
  - `loopback_redirect_is_flagged_for_dynamic_clients`: `http://127.0.0.1:3000/cb`、`http://localhost:3000/cb`、`http://[::1]:3000/cb` のそれぞれで、ログイン済みなら `ConsentPrompt::loopback_redirect` が true、未ログインなら `login_form` の `loopback_redirect` が true（F-1、F-2）
  - `non_loopback_redirect_is_not_flagged`: `https://app.example/cb`、`com.example.app:/cb` では両方 false（F-3）
  - `loopback_redirect_is_judged_per_request`: `insert_dynamic_public_client` で `["https://app.example/cb", "http://127.0.0.1:3000/cb"]` を登録したクライアントで、`https` の URI なら false、ループバックの URI なら true（F-3）。セッションは `dynamic_setup` と同じく、別に登録した機密クライアント（`register(&fx, confidential(&ALL_GRANTS))`）の `live_session` で作る
  - `admin_public_client_has_no_loopback_warning`: `Fixture::with_config(config().with_allow_public_clients(true))` で、`public(&[GrantType::AuthorizationCode])` の `redirect_uris` を `vec![RedirectUri::try_new("http://127.0.0.1:3000/cb".into()).unwrap()]` に替えて `register_public` で登録し、`dynamic_params` でその URI を渡す。セッションは上と同じく別の機密クライアントの `live_session` で作る。ログイン済みの `ConsentPrompt` と未ログインの `LoginFormView` の両方で、`unverified` と `loopback_redirect` が false（F-4）
  - `deferred_error_login_has_no_loopback_warning`: `dynamic_setup("http://127.0.0.1:3000/cb")` のクライアントで `dynamic_params(&client, "http://127.0.0.1:3000/cb", &[("scope", "admin")])` を未ログインで `start` し（`LoginRequired` になる）、`login_form` を呼ぶと `unverified` は true、`loopback_redirect` は false（F-2）
- `crates/application/tests/client_metadata_admin.rs`（CIMD）
  - `Flow` に redirect URI を持たせる。`flow_with` を `flow_with_redirect(config, redirect_uri: &str)` に一般化し（文書の `redirect_uris` を `[redirect_uri]` にする）、`Flow` のフィールドに `redirect_uri: String` を足して、`start_with`、`session`、そのほか `CB` を前提にしている `Flow` のメソッドはその値を使う。既存の `flow_with(config)` は `flow_with_redirect(config, CB)` を呼ぶだけにし、既存のテストは変えずに通す
  - `metadata_document_loopback_redirect_is_flagged`: `flow_with_redirect(base_config(), "http://localhost:3000/cb")` で、未ログインの `login_form` と、`session()` の後の `ConsentPrompt` の `loopback_redirect` が true（F-1、F-2）
  - 既存の `consent_and_login_views_carry_the_client_id_host`（`https`）に、`view` と `prompt` の `loopback_redirect` が false であることの確認を足す（F-3）

### 5.2 HTTP の画面

- `crates/http/src/screens.rs`: §4.2 のフィールドと rustdoc を足す。`LoginPage` と `ConsentPage` にフィールドを足し、`DefaultScreens::login` と `DefaultScreens::consent` で写す。
- `crates/http/src/authorize.rs`（`ConsentScreen` を組み立てる箇所）と `crates/http/src/login.rs`（`LoginScreen` を組み立てる箇所）で `prompt.loopback_redirect`、`view.loopback_redirect` を写す。`LoginScreen` や `ConsentScreen` をほかに組み立てている箇所（テストを含む）にも `loopback_redirect` を足す（`false` でよい）。
- `crates/http/templates/login.html`、`crates/http/templates/consent.html`: §4.3。

受け入れ条件（テスト）:

- `crates/http/src/screens.rs` の `mod tests`
  - 既存のスナップショットのテストはすべて `loopback_redirect: false` を足すだけで、スナップショットのファイルは変えずに通る（F-5）
  - 新しく `loopback_login_matches_snapshot` と `loopback_consent_matches_snapshot` を足す。入力は既存の `metadata_document_login_matches_snapshot` と `metadata_document_consent_matches_snapshot` と同じにし、`redirect_host` を `"127.0.0.1:3000"`、`loopback_redirect` を `true` に変える。期待値は `crates/http/src/snapshots/login_loopback.html` と `crates/http/src/snapshots/consent_loopback.html`。これらのファイルは、既存の `login_metadata_document.html`、`consent_metadata_document.html` を写し、ホストを替えて §4.3 の段落を手で挿入して作る（描画結果から作らない。テストが描画結果と手書きの期待値を突き合わせるようにする）。スナップショットには §4.3 の段落がちょうど 1 回含まれる（F-5、N-3）
- `crates/http/tests/screens.rs`（F-6）
  - `Call::Login` と `Call::Consent` に `loopback_redirect: bool` を足して記録する。既存の `four_screens_use_the_custom_renderer` の分解（`Call::Login { .. }`、`Call::Consent { .. }`）はフィールドを列挙しているので、`loopback_redirect` を足して `false` であることを確かめる（管理者が登録した機密クライアント、`https://app.example/cb`）
  - 動的登録を有効にし、`Recorder` を画面に使う harness を、このファイルの中に関数として作る。`TestEnv::new(app_config().with_allow_public_clients(true).with_registration(RegistrationPolicy::new(RegistrationMode::Open)))` から `HttpConfig::new(BASE).unwrap().with_cookie_secure(false).with_csrf_cookie_ttl(...)` と `AppState::new(...).with_screens(recorder).with_registration(RegistrationService::new(deps))` を組み立てる（`crates/http/tests/common/mod.rs` の `with_screens` と `crates/http/tests/registration.rs` の `harness` を合わせた形）。`common/mod.rs` は変えない
  - `h.create_user("alice")` を呼んだうえで、`POST /register`（`content-type: application/json`）で `{"redirect_uris": ["http://127.0.0.1:3000/cb"], "token_endpoint_auth_method": "none", "grant_types": ["authorization_code"], "response_types": ["code"], "client_name": "App"}` を登録する。リクエストは `axum::http::Request::builder()` で組み立てて `h.send` に渡し、応答の本文を `serde_json` で読んで `client_id` を取る（`common` に JSON を送る補助関数はなく、`common/mod.rs` は変えない）
  - `/authorize` の URI は、`authorize_uri` が `redirect_uri` を埋め込んでいるため使わず、テストの中で `format!` で組み立てる（`redirect_uri=http%3A%2F%2F127.0.0.1%3A3000%2Fcb`、ほかの引数は `authorize_uri_with_scope` と同じ）
  - その URI で `/authorize` → `/login` を開くと、`Recorder` が記録した `login` の `loopback_redirect` が true。ログインして同意画面に進むと、`consent` の `loopback_redirect` も true

### 5.3 対応表と変更履歴

- `docs/security/mcp-authorization.md`
  - 「Security, CIMD Security」の `SHOULD: display additional warnings for localhost-only redirect URIs` の行: Status を `Met` にし、Notes を「自己申告のクライアント（DCR と CIMD）で今回の `redirect_uri` がループバックのとき、ログイン画面と同意画面が警告を出す。判定は登録済みの URI の全体ではなく今回の `redirect_uri`（登録済みがすべてループバックの場合を含む）」という内容にし、テンプレートと `crates/application/tests/` のテスト名へのリンクを置く。表の他の行の書き方（英語、リンクの形）に合わせる
  - Known gaps から `#102` の行を消す
  - 載せるテストは `loopback_redirect_is_flagged_for_dynamic_clients`、`metadata_document_loopback_redirect_is_flagged`、`loopback_redirect_is_judged_per_request`、`admin_public_client_has_no_loopback_warning`。参照は、既存の行と同じく「Test `<名前>` ([<ファイル名>](<相対パス>), line <行番号>)」の形にする。行番号は T3 の時点の実際の行にする
  - 既存の行番号つきの参照（`crates/application/src/authorization/mod.rs` への `line 376`、`lines 950 to 961` など）は T1 でずれるので、`grep -nE "lines? [0-9]+" docs/security/mcp-authorization.md docs/security/client-id-metadata-document.md` で出た箇所のうち T1・T2 で変えたファイルを指すものを、実際の行に直す
- `docs/mcp.md` の「Known gaps」から `#102` の行を消す
- `docs/security/client-id-metadata-document.md` の §10.6 の行: Notes に、ループバックへのリダイレクトで追加の警告を出すことと、テスト `metadata_document_loopback_redirect_is_flagged` を足す（同じ行の既存の参照と同じ形）。Status（`Partially met`）と note 1 はそのまま
- `CHANGELOG.md` の `[Unreleased]`（英語で、既存の項目の書き方に合わせる）:
  - `### Added` に「ログイン画面と同意画面が、DCR と CIMD のクライアントでリダイレクト先がループバックのときに追加の警告を出す。`komainu-http` の `LoginScreen::loopback_redirect` と `ConsentScreen::loopback_redirect`、`komainu-application` の `ConsentPrompt::loopback_redirect` と `LoginFormView::loopback_redirect` を追加」
  - 既存の `### Changed` に、`client_id_host` を足したときの項目（`- Breaking (CIMD): ConsentPrompt and LoginFormView have the new field client_id_host (a struct literal must set it), ...`）にならって `- Breaking: ConsentPrompt and LoginFormView have the new field loopback_redirect (a struct literal must set it).` の形の項目を足す

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2 --> T3
```

### T1. 画面用データにループバックの判定を足す

- 依存: なし
- 対象: `crates/application/src/authorization/mod.rs`、`crates/application/tests/common/mod.rs`、`crates/application/tests/authorization.rs`、`crates/application/tests/client_metadata_admin.rs`、ほかに `ConsentPrompt` や `LoginFormView` を組み立てていてコンパイルが通らなくなる箇所
- 内容: §4.1、§5.1。F-1〜F-4 の application 側
- 完了条件: §5.1 のテストがすべて通り、既存のテストも通る
- 検証: `cargo test -p komainu-application`、`cargo clippy -p komainu-application --all-targets -- -D warnings`

### T2. 画面のコンテキストと既定画面に警告を足す

- 依存: T1
- 対象: `crates/http/src/screens.rs`、`crates/http/src/authorize.rs`、`crates/http/src/login.rs`、`crates/http/templates/login.html`、`crates/http/templates/consent.html`、`crates/http/src/snapshots/login_loopback.html`（新規）、`crates/http/src/snapshots/consent_loopback.html`（新規）、`crates/http/tests/screens.rs`、ほかに `LoginScreen` や `ConsentScreen` を組み立てていてコンパイルが通らなくなる箇所
- 内容: §4.2、§4.3、§5.2。F-5、F-6
- 完了条件: §5.2 のテストがすべて通る。既存のスナップショットのファイルに差分がない（`git diff --stat main -- crates/http/src/snapshots/` と `git status --short crates/http/src/snapshots/` に出るのが新しい 2 ファイルだけ）
- 検証: `cargo test -p komainu-http`、`cargo test --workspace`、`cargo clippy --workspace --all-targets -- -D warnings`、`git diff --stat main -- crates/http/src/snapshots/`、`git status --short crates/http/src/snapshots/`

### T3. 対応表と CHANGELOG を更新する

- 依存: T2（テスト名を参照するため）
- 対象: `docs/security/mcp-authorization.md`、`docs/security/client-id-metadata-document.md`、`docs/mcp.md`、`CHANGELOG.md`
- 内容: §5.3。F-7
- 完了条件: §5.3 の 4 ファイルが更新され、Notes に書いたテスト名がすべてリポジトリに存在し、書いた行番号がその関数の行と一致する。T1・T2 で変えたファイルを指す既存の行番号の参照も、実際の行と一致する
- 検証: `grep -rn "#102" docs/ --include=*.md | grep -v "docs/design/"` が Known gaps の行を出さない。Notes に書いた各テスト名を `grep -rn "fn <テスト名>" crates/` で確かめ、行番号を比べる。`grep -nE "lines? [0-9]+" docs/security/mcp-authorization.md docs/security/client-id-metadata-document.md` で出た参照のうち、T1・T2 で変えたファイルを指すものを一つずつ照らし合わせる

## 7. 未決事項

なし。
