# 認証の文脈の記録と判定（I-1） 設計書

- 状態: 実装済み
- 最終更新: 2026-12-29
- 関連: [#34](https://github.com/ryoshrimp/komainu/issues/34)、[OIDC の着手前の決定](../oidc-groundwork/README.md)（F-1、F-2、§6.2 の I-1）、契約は [authentication.md](../oidc-groundwork/authentication.md)、[OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)、[RFC 9470](https://www.rfc-editor.org/rfc/rfc9470)

## 1. 概要

OIDC の着手前の決定のうち I-1 を実装する。ログインの時刻・強さ・方法（`auth_time`、`acr`、`amr`）をセッションから Grant まで記録し、認可要求の `max_age`・`prompt`・`acr_values` を満たすかを komainu が判定する。ライブラリの利用者が自分のログイン画面を使うための `LoginMode::External` と `complete_login` も足す。

振る舞いの契約は [authentication.md](../oidc-groundwork/authentication.md) が正である。この文書は、I-1 の範囲、契約が決めていないコード上の形、タスクだけを書く。

## 2. 要件

### 2.1 利用者と目的

- 認可サーバーの運用者とクライアント: `max_age` などで、ログインし直しを求められる。
- ライブラリの利用者: 自分の axum アプリのログイン画面で本人確認を済ませ、komainu に認可を続けさせる。
- #34（ID トークン）の実装者: Grant から `auth_time`・`acr`・`amr` を読める。

### 2.2 スコープ

やること:

- 認証の文脈の型と記録、マイグレーション、`komainu-testkit` の対応
- `nonce`・`max_age`・`acr_values`・`prompt`・`login_hint` の解析と、PAR・JAR での受け渡し
- セッションの判定と、エラーで終える処理
- `LoginMode`（`Screen` と `External`）と `complete_login`
- 内蔵のログイン画面のユーザー名欄に `login_hint` を初期表示する
- Device Authorization Grant（RFC 8628）の、`External` でのログインと、認証の文脈の記録

やらないこと:

- `nonce` の検査と、認可要求・コードへの保存（I-2）。I-1 では `AuthorizeParams` に読み、PAR と JAR で落とさないだけである
- `LoginMode::Delegated`、`ConsentMode`、`DelegatedAuthenticator`（I-6）
- IdP 連携、設定ファイルの `login.password`、サーバーでの `acr_values_supported` の組み立て（I-5）。`komainu-server` の設定は変えない
- 領域の設計書（core、library）の更新。[運用](../../README.md#運用)のとおり、マイルストーンの区切りでまとめて行う
- `RequestContext` を作る公開関数。利用者のルートでは手で組む（rustdoc に例と `client_ip` の注意を書く）
- ID トークン、アクセストークンの JWT・Introspection・メタデータへの `acr` などの出力（#34）

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | [oidc-groundwork F-1](../oidc-groundwork/README.md#23-機能要件) | 同左 |
| F-2 | [oidc-groundwork F-2](../oidc-groundwork/README.md#23-機能要件) | 同左 |
| F-3 | 利用者のルートでログインを完了できる | `LoginMode::External` で、`GET /login` が `login_url` へ `303` で送り、`Komainu::complete_login` の後に認可が続く |
| F-4 | 利用者のアプリの古いセッションが、新しいログインとして記録されない | `External` で `auth_time` を渡さずに `complete_login` か `complete_device_login` を呼ぶと、再認証の要求がなくても `InvalidAuthentication` になり、セッションはできない |
| F-5 | 端末のログインも利用者のルートで済ませられる | `External` で、未ログインの `/device` が `login_url` へ送り、`Komainu::complete_device_login` の後にコードの入力画面が出る。komainu のパスワード画面は出ない |

細かい受け入れ条件は [authentication.md の一覧](../oidc-groundwork/authentication.md#受け入れ条件)で、全部を I-1 のテストにする。

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 既定の動作 | 新しいパラメーターも設定も使わなければ応答は変わらない | 既存のテストの期待値を変えない（型の変更に伴う呼び出しの書き換えは可） |
| N-2 | 個人情報 | `login_hint` をログ、監査、メトリクス、`Debug` に出さない。CSRF が一致しないブラウザには返さない | `AuthorizeParams`、`LoginHint`、`LoginScreen`（`username`）、`NewPushedAuthorizationRequest` と `PushedAuthorizationRequestRecord`（`parameters` は名前だけ）の `Debug` のテスト。`login_form` のテスト |

### 2.5 前提と制約

- 新しい外部の依存は足さない。`komainu-application` は URL の検査のため、ワークスペースに既にある `url` を直接使う。
- 公開 API の破壊的変更は CHANGELOG の Breaking に書く（[CLAUDE.md](../../../../CLAUDE.md)）。
- PR は 1 つで、タスクごとにコミットを分ける。

## 3. 全体構成

| コンポーネント | 責務 | 配置 |
|---|---|---|
| 認証の文脈 | `Acr`、`Amr`、`AuthenticationContext` | `crates/domain/src/identity/authentication.rs` |
| 認証への要求 | `MaxAge`、`Prompt`、`LoginHint`、`AuthenticationRequirements` | `crates/domain/src/authorization/authentication_requirements.rs` |
| 判定 | [判定の表](../oidc-groundwork/authentication.md#セッションで足りるかの判定)を実装する純粋な関数 | `crates/application/src/authorization/session_check.rs` |
| ログインの完了 | [完了の処理](../oidc-groundwork/authentication.md#完了の処理)。`login` と `complete_login` が共有する | `crates/application/src/authorization/mod.rs` |
| エラーで終える | [同名の処理](../oidc-groundwork/authentication.md#エラーで終える)。`start`・`resume`・`decide` が共有する | 同上 |
| 利用者のルート向けの関数 | Cookie、リダイレクト、エラー画面、セキュリティヘッダー | `crates/http/src/login.rs`、`crates/komainu/src/builder.rs` |

## 4. コンポーネント間の契約

[authentication.md](../oidc-groundwork/authentication.md) にないものだけを書く。

### 4.1 ドメイン

```rust
/// 0〜2147483647 秒。
pub struct MaxAge(u32);
impl MaxAge {
    pub const MAX_SECONDS: u32 = 2_147_483_647;
    pub fn try_new(seconds: u32) -> Result<Self, DomainError>;
    pub fn as_seconds(&self) -> u32;
}
/// 解釈する値だけ。DB の文字列は "none" と "login"（as_str と FromStr）。
pub enum Prompt { None, Login }
/// 1〜255 文字。制御文字（char::is_control）を含まない。Debug は値を出さない。
pub struct LoginHint(String);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthenticationRequirements {
    pub max_age: Option<MaxAge>,
    /// 要求の順。重複は最初の 1 つだけ残す。
    pub acr_values: Vec<Acr>,
    /// 重複なし。None があれば、それだけ。
    pub prompt: Vec<Prompt>,
    pub login_hint: Option<LoginHint>,
}
impl AuthenticationRequirements {
    pub fn is_silent(&self) -> bool;           // prompt に None がある
    pub fn requires_login(&self) -> bool;      // prompt に Login がある
    pub fn reauthenticate(&self) -> bool;      // requires_login() か max_age がある
}
```

| 型 | 変更 |
|---|---|
| `LoginSession::start` | `subject` の次に `authentication: AuthenticationContext` を受ける。`authentication()` を足す |
| `LoginSessionRecord` | `authentication: AuthenticationContext` |
| `NewAuthorizationRequest` | `authentication_requirements: AuthenticationRequirements` |
| `AuthorizationRequestRecord` | `authentication_requirements`、`login_completed_at: Option<OffsetDateTime>`、`authentication: Option<AuthenticationContext>` |
| `AuthorizationRequest` | 上の 3 つと `created_at()` の読み出し。`complete_login(&mut self, now) -> Result<(), AuthorizationRequestError>`（保留中で期限内のときだけ。イベントは残さない。2 回目は時刻を上書きする）。`approve(subject, authentication: AuthenticationContext, now)`、`deny(subject: Option<Subject>, now)` |
| `AuthorizationCodeRecord`、`GrantRecord`、`DeviceAuthorizationRecord` | `authentication: Option<AuthenticationContext>`。集約に `authentication()` を足す |
| `DeviceAuthorization::approve` | `subject` の次に `authentication: AuthenticationContext` を受ける。`Grant::from_device_authorization` が引き継ぐ |

拒否では文脈を写さない（`NULL` のまま）。

### 4.2 データベース

`crates/adapter-postgres/migrations/0037_authentication_context.sql` で（0035 と 0036 は `develop` が使っている）、[authentication.md の表](../oidc-groundwork/authentication.md#データ)の列を一度に全部足す。`login_sessions.auth_time` は `created_at` で埋めてから `NOT NULL` にする。さらに、次の `CHECK` を付ける。

- `authorization_requests.max_age` は `NULL` か 0 以上
- `authorization_requests`、`authorization_codes`、`grants`、`device_authorizations` で、`auth_time` が `NULL` なら `acr` は `NULL`、`amr` は空

`AuthorizationRequestRepository::update` は `login_completed_at` と文脈の列も書く。読み出した値が型の規則に反すれば、ほかの列と同じく `corrupted` にする。

### 4.3 アプリケーション

```rust
/// session_check.rs（pub(crate)）
pub(crate) enum SessionCheck {
    Proceed,
    Login,
    Reject(AuthorizeErrorCode), // LoginRequired か UnmetAuthenticationRequirements
}
pub(crate) fn check_session(
    request: &AuthorizationRequest,
    session: Option<&AuthenticationContext>,
    acr_values_supported: &[Acr],
    now: OffsetDateTime,
) -> SessionCheck;
```

- `max_age` の判定は、秒に丸めず `Duration` で比べる。
- `openid` の有無は、既定スコープを補った後の `request.scope()` で見る。
- `AuthorizeParams` に `nonce`、`max_age`、`acr_values`、`prompt`、`login_hint`（どれも `Option<String>`）を足す。`Debug` では `nonce` と `login_hint` を伏せる。`to_pairs` では `response_mode` の後に、この順で並べる。
- JAR の `max_age` は、`Value::Number` なら `to_string()` した文字列として渡し、範囲は `validate_request` が見る（`-1` や `1.5` は `max_age is invalid`）。文字列と数値以外は、ほかのクレームと同じ `ClaimType` である。
- `AuthorizeError::LoginRejected` を足す。自己申告のクライアントで有効なセッションがないときに返す。
- `decide` の戻り値を `Result<AuthorizeOutcome, AuthorizeError>` に変える。`Redirect` のほか、`ErrorRedirectConfirmation` を返しうる。「ログインを求める」は、今と同じ `NonRedirectableError::LoginRequired` である。拒否（`approve = false`）では判定をしない。
- 同意画面の拒否は今の経路のまま `Ok(Redirect)` を返し、「エラーで終える」処理を通さない。監査の内容も変えない（`error` を付けない）。自己申告のクライアントでも確認画面を出さない。
- 「エラーで終える」処理で JARM の署名に失敗したら、何もコミットせずに `ResponseSigning` を返す（今の `decide` と同じ）。
- 管理者が登録したクライアントへのリダイレクトは、`Err(AuthorizeError::Redirect { .. })` で返す（コミットの後。メトリクスのラベルが `redirect_error` になる）。
- 保存前の要求（`start`）を終えるときも、監査は残してコミットする。確認画面のための保留した認可エラーは、保存前の要求と同じ ID で保存する。

完了の処理は、(a) 要求の読み込みと CSRF の確認（手順 1）と、(b) 申告の検査から監査まで（手順 2〜6）の 2 つの関数に分ける。`login` は (a)、パスワードの照合、(b) の順に、同じ作業単位で呼ぶ。CSRF が違えば照合に進まないのは今と同じである。`login.failed` は (b) だけが 1 件残し、`login` は `username` を渡して detail に付けさせる。照合の失敗の監査は今のままである。

`login` は、(b) の `Inactive` を `InvalidCredentials` に変えて返す。画面で無効なユーザーを見分けられないようにするためである。

### 4.4 ログインの方法

```rust
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginMode {
    Screen { password: bool },
    External { login_url: String },
}
impl Default for LoginMode { /* Screen { password: true } */ }

impl ApplicationConfig {
    pub fn with_login(self, value: LoginMode) -> Self;
    pub fn with_acr_values_supported(self, value: Vec<Acr>) -> Self;
}
impl AuthorizationService {
    pub fn login_mode(&self) -> &LoginMode;
}
```

`LoginFormView` に足す項目（保留した認可エラーでは、順に `false`、`None`、空、`None`）:

```rust
pub reauthenticate: bool,
pub max_age: Option<MaxAge>,
pub acr_values: Vec<Acr>,
pub login_hint: Option<LoginHint>,
```

`AuthorizationService::login_form` は `csrf: Option<&OpaqueToken>` を 3 つ目の引数に受け、認可要求の CSRF と一致したときだけ `login_hint` を入れる（ほかの項目は今と同じく返す）。`External` のルートは、Cookie を読んで渡す `Komainu::login_form`（§4.5）を使う。

- `GET /login` は、CSRF の Cookie があることを見て、`login_form` で要求が有効なことを確かめてから外へ送る。期限切れや未知の `request_id` は、今と同じエラー画面で終わる。
- `login` を `Screen { password: true }` 以外で呼ぶと、`RequestNotFound` を返す（`POST /login` は `400`）。
- 内蔵の画面は、最初の表示で `LoginScreen::username` に `login_hint` を入れる。失敗後の再表示は、今と同じく入力された値である。

`ApplicationConfigError` に足す値と、検査する場所:

| 値 | 条件 | 場所 |
|---|---|---|
| `LoginUrlInvalid` | `http`・`https` の絶対 URL でない、フラグメントを持つ、クエリに `request_id`、`device_login`、`user_code` のどれかを持つ | `ApplicationConfig::validate` |
| `LoginUrlInsecure` | `issuer` が `https` で `login_url` が `http` | 同上 |
| `LoginUrlHostMismatch` | `login_url` のホストが `issuer` と違う、または `issuer` が URL でない | 同上 |
| `PasswordLoginDisabledWithoutIdentityProvider` | `Screen { password: false }`。IdP がまだないので、I-5 までは常にこの誤り | `KomainuBuilder::build` |

検査は表の順に行い、`build` では `validate`、`PasswordLoginDisabledWithoutIdentityProvider`、認証 port の決定の順にする（今は認証 port が先なので、`application_config` の確定の後へ移す）。`External` で認証 port がないときは `BuildError::MissingComponent("authenticator")` で、この誤りの文言から `std` の話を外して `{0} is required and has no default in this configuration` にする。

### 4.5 HTTP と facade

```rust
impl AppState { // komainu-http。Komainu::complete_login が呼ぶ
    pub async fn complete_login(
        &self,
        ctx: &RequestContext,
        headers: &HeaderMap,
        request_id: AuthorizationRequestId,
        user: AuthenticatedUser,
    ) -> Response;
}
```

`Komainu::complete_login` は、契約のとおり同じ引数で、これを呼ぶだけである。facade には、ログイン画面の内容を読む関数も足す（`AppState` にも同じ形で置く）。

```rust
impl Komainu {
    /// komainu_csrf の Cookie を headers から読み、AuthorizationService::login_form を呼ぶ。
    pub async fn login_form(
        &self,
        ctx: &RequestContext,
        headers: &HeaderMap,
        request_id: AuthorizationRequestId,
    ) -> Result<LoginFormView, AuthorizeError>;
}
```

利用者のルートは router のミドルウェアを通らないので、`complete_login` が、router と同じセキュリティヘッダー（`security_headers.rs` の処理を関数に切り出して使う）を付ける。

| 結果 | 応答 | `komainu_login_attempts_total` の `result` |
|---|---|---|
| 成功 | `303` で `{public_base_url}/authorize/resume?request_id=...`、`komainu_session` の `Set-Cookie` | `success` |
| CSRF の Cookie がない | `400`（`CsrfMismatch`） | `error` |
| `Inactive` | `403`（`LoginRejected`） | `inactive` |
| `InvalidAuthentication` | `500`（`TemporarilyUnavailable`）。理由をログに出す | `error` |
| `Authorize`、`Store` | `POST /login` と同じ | `error` |

`POST /login` で、差し替えた認証 port が不正な値を申告したとき（`InvalidAuthentication`）も `500` にする。`AuthorizeError::LoginRejected` は `403` のエラー画面で、`komainu_authorization_requests_total` の `result` は `error_page` である。

`/authorize/decision` は、クライアントへ送る応答（`Err(AuthorizeError::Redirect)` を含む）では `komainu_csrf` を消し、確認画面と `/login` への送りでは残す。`/authorize` と `/authorize/resume` は今と同じく消さない。

端末のログインは、`AppState` と `Komainu` に同じ形の `complete_device_login` を置く。動作は[契約の表](../oidc-groundwork/authentication.md#ログインと同意の方法)のとおりで、メトリクスは `complete_login` と同じ `komainu_login_attempts_total` で数える。監査は `method=external` で、クライアントを付けない。`DeviceAuthorizationService::login` を `Screen { password: true }` 以外で呼ぶと、照合せずに `RequestNotFound` を返す。`DeviceAuthorizationService::complete_login` を `External` 以外で呼ぶと、`external login is not enabled` を返し、監査に残さない。

## 5. コンポーネント詳細

[authentication.md](../oidc-groundwork/authentication.md)

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2 --> T3 --> T4 --> T5
```

どのタスクも、最後に次を通す（以下「共通の検証」）。

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --features pg-tests -- -D warnings
cargo clippy -p komainu --all-targets --no-default-features --features vci -- -D warnings
cargo nextest run --workspace --features pg-tests
cargo test --doc --workspace --features pg-tests
```

### T1. 認証の文脈を記録する

- 依存: なし
- 対象: `crates/domain/src/{identity,authorization,token}`、`crates/application/src/{port/authenticator.rs,authentication.rs,support.rs,authorization}`、`crates/adapter-postgres/{migrations,src}`、`crates/testkit/src`、`crates/http/src/login.rs`、`CHANGELOG.md`、これらの変更でコンパイルできなくなる呼び出し側
- 内容: §4.1 と §4.2 の全部。`AuthenticatedUser` と `AuthenticationOutcome` の変更、`BuiltinAuthenticator` の `amr = ["pwd"]`。`login` を完了の処理に作り替え、`login_completed_at`、監査の `method=password`、`LoginError` の 2 つの値を足す（`login_post` では、どちらも `500` にする。`Inactive` は `login` からは返らない）。承認で文脈を写し、コードと Grant が引き継ぐ。`AuthenticationRequirements` は型と保存だけで、`start` は既定値（空）を渡す
- 完了条件: F-1 のテストが通る。`auth_time` が 60 秒先なら丸め、61 秒先なら `InvalidAuthentication` になる。`amr` が 11 件か重複ありでも同じ誤りになる。`run_store_conformance` に、新しい列の往復と `update` のケースがある。0036 までの DB にあるセッションが、移行後に `auth_time = created_at` になる
- 検証: 共通の検証

### T2. 認可要求のパラメーターを解析する

- 依存: T1
- 対象: `crates/application/src/authorization/{params.rs,validate.rs,request_object.rs,mod.rs}`、`crates/application/tests`、`CHANGELOG.md`
- 内容: §4.3 の `AuthorizeParams` と JAR。[パラメーターの表](../oidc-groundwork/authentication.md#データ)の検査を `validate_request` の `scope` の直後に足し、結果を `NewAuthorizationRequest` に渡す
  `NewPushedAuthorizationRequest` と `PushedAuthorizationRequestRecord` の `Debug` も直す（`crates/domain/src/authorization/pushed.rs`）
- 完了条件: 表の境界値（`max_age` の 0、2147483647、2147483648、`+1`。先頭の 0 の `007`。`acr_values` の 10 件と 11 件、重複、連続する空白。`prompt=none login`、`none consent`、`none none`、`consent`、連続する空白。`login_hint` の 255 文字と 256 文字）のテストがある。`/par` と JAR のどちらから送った値も、保存した認可要求に残る。`nonce` は PAR の保存した一覧に残り、認可要求には残らない。5 つのどれも、重複は `invalid_request` になる
- 検証: 共通の検証

### T3. セッションを判定し、エラーで終える

- 依存: T2
- 対象: `crates/application/src/authorization/{session_check.rs,mod.rs,error.rs}`、`crates/application/src/{config.rs,support.rs}`、`crates/http/src/{authorize.rs,consent.rs,screens.rs}`、`crates/application/tests`、`crates/http/tests`、`docs/security/rfc9700.md`、`CHANGELOG.md`
- 内容: §4.3 の残り、`acr_values_supported`、`ErrorKind::LoginRejected`。`rfc9700.md` の §4.11.2 の行と Notes に、`prompt=none` のときだけ、管理者が登録したクライアントへログインなしでリダイレクトすることと、その理由を書く
- 完了条件: `check_session` の単体テストが判定の表の全行と境界（60 秒と 61 秒）を通る。[受け入れ条件](../oidc-groundwork/authentication.md#受け入れ条件)のうち `complete_login`・`External` 以外が、ユースケースか HTTP のテストになっている（古い `auth_time` は、認証 port を差し替えて確かめる）。`request_uri` から来た要求を `login_required` で終えると、その `request_uri` は再び使えない。JARM のクライアントには、署名した応答で返る。DCR のクライアントで有効なセッションがあれば確認画面になり、続けるとエラーが返る。拒否は、`max_age` を過ぎていてもすぐ `access_denied` を返し、DCR のクライアントでも確認画面を挟まない。署名に失敗すると、認可要求は保留中のままで `request_uri` も残る
- 検証: 共通の検証と、`python3 -I scripts/check_md_links.py docs/security/rfc9700.md`

### T4. 利用者のルートでログインを完了する

- 依存: T3
- 対象: `crates/application/{Cargo.toml,src/config.rs,src/authorization/mod.rs}`、`crates/http/src/{login.rs,screens.rs,security_headers.rs,state.rs}`、`crates/komainu/{src/builder.rs,tests}`、`CHANGELOG.md`、`docs/design/changes/authentication-context/README.md`
- 内容: §4.4 と §4.5、`login_hint` の初期表示。`LoginScreen` の `Debug` は `username` を伏せる。`Komainu::complete_login` の rustdoc に、自分のルートで `Komainu::login_form` を読み、本人確認の後に `complete_login` を呼ぶ例（コンパイルするもの）を書く。例は `RequestContext` を手で組み、プロキシの背後では接続元の代わりに利用者が信頼できる値を入れるよう注意する。この文書の状態を「実装済み」にする
- 完了条件: `LoginScreen` の `Debug` に `username` の値が出ない。`login_hint` は、CSRF の一致する Cookie があるときだけ `login_form` に入る。F-3 と F-4 のテストがある（router と利用者のルートをつないで、`/authorize` からコードの発行まで通す）。設定の誤り 4 つと、認証 port のない `External` が `build` で失敗する。`login_url` に元からあるクエリが残る。`External` での `POST /login` は `400` になる。10 分前の `auth_time` の `complete_login` は、`prompt=login` の要求を `login_required` で終える。`complete_login` のエラー画面に `Content-Security-Policy` と `X-Frame-Options` が付く
- 検証: 共通の検証と、`cd site && npm ci && npm run build && npm run check:links`

### T5. 端末のログインと記録を合わせる

- 依存: T4
- 対象: `crates/domain/src/{authorization/device.rs,token/grant.rs}`、`crates/adapter-postgres/{migrations/0037_authentication_context.sql,src/device_authorization.rs,tests}`、`crates/testkit/src`、`crates/application/src/{config.rs,login.rs,device/mod.rs}`、`crates/http/src/{device.rs,login.rs}`、`crates/komainu/{src/builder.rs,tests}`、`CHANGELOG.md`、この文書の状態
- 内容: 契約の `/device` の表、`complete_device_login`、`device_authorizations` の列と、許可から Grant までの記録。Device Authorization Grant は `develop` に後から入ったので、別のタスクにした
- 完了条件: F-5 と、契約の受け入れ条件のうち端末の 2 つがテストになっている。`External` での `POST /device/login` は `400` で、認証 port の `authenticate` が呼ばれない。`verification_uri_complete` が有効なら、`External` のログインを挟んでもコードが欄に入り、無効なら入らない。内蔵のログインで許可した `device_code` の Grant に `auth_time` と `amr=["pwd"]` が残り、リフレッシュしても変わらない。拒否した端末の認可には残らない。`run_store_conformance` に列の往復がある。`Screen` での `/device` の既存のテストの期待値は変わらない
- 検証: 共通の検証と、T4 のサイトの確認

## 7. 未決事項

なし。
