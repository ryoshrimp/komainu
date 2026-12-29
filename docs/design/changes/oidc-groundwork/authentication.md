# 認証の文脈とログインの完了

- 責務: 認証した側が申告した値を検査して記録し、認可要求を満たすかを判定する。利用者の本人確認そのものはしない
- 配置: `crates/domain/src/identity`、`crates/application/src/authorization`、`crates/application/src/port/authenticator.rs`、`crates/http/src/login.rs`
- 関連要件: F-1、F-2、N-4

## 公開インターフェース

### ドメインの型（`komainu-domain`）

```rust
/// 1〜255 文字。%x21 / %x23-5B / %x5D-7E（空白、"、\ を含まない）。
pub struct Acr(String);
/// 1〜64 文字。文字の範囲は Acr と同じ。RFC 8176 の登録値に限らない。
pub struct Amr(String);

pub struct AuthenticationContext { /* 非公開 */ }
impl AuthenticationContext {
    /// amr は 0〜10 件、重複なし。申告の順を保つ。
    pub fn try_new(auth_time: OffsetDateTime, acr: Option<Acr>, amr: Vec<Amr>)
        -> Result<Self, DomainError>;
    pub fn auth_time(&self) -> OffsetDateTime;
    pub fn acr(&self) -> Option<&Acr>;
    pub fn amr(&self) -> &[Amr];
}
```

`Acr::try_new` と `Amr::try_new` は `DomainError::invalid` を返す。`LoginSession` は `AuthenticationContext` を必ず持ち、`AuthorizationRequest`、`AuthorizationCode`、`Grant` は `Option<AuthenticationContext>` を持つ。

### 認証 port（`komainu-application`）

```rust
#[non_exhaustive]
pub struct AuthenticatedUser {
    pub subject: Subject,
    pub acr: Option<Acr>,
    pub amr: Vec<Amr>,
    /// None なら komainu の現在時刻を使う。External では必須（「完了の処理」の 2）。
    pub auth_time: Option<OffsetDateTime>,
}
impl AuthenticatedUser {
    pub fn new(subject: Subject) -> Self;
    pub fn with_acr(self, acr: Acr) -> Self;
    pub fn with_amr(self, amr: Vec<Amr>) -> Self;
    pub fn with_auth_time(self, auth_time: OffsetDateTime) -> Self;
}

pub enum AuthenticationOutcome {
    Authenticated(AuthenticatedUser), // 今は Subject（破壊的変更）
    InvalidCredentials,
    Disabled,
}
```

`ResourceOwnerAuthenticator` の 2 つのメソッドのシグネチャは変えない。リダイレクト型の認証はこの trait に入れない。`BuiltinAuthenticator` は `amr = ["pwd"]` を返し、`acr` は返さない。

### 認証 port の決め方

builder は、ログインの方法ごとに `ResourceOwnerAuthenticator` を次のとおり決める。

| `LoginMode` | 利用者が渡した | 渡していない |
|---|---|---|
| `Screen` | それを使う | `BuiltinAuthenticator` |
| `External` | それを使う（`is_active` だけが呼ばれる） | `BuildError::MissingComponent("authenticator")` |
| `Delegated` | それを使う（同上） | `DelegatedAuthenticator`（[delegation.md](delegation.md#委譲中のユーザー)） |

`BuiltinAuthenticator::is_active` は `users` にいない `Subject` を無効とみなすので、`External` では既定にしない。

### ログインの完了

```rust
impl AuthorizationService {
    /// 利用者のルートで本人確認を終えた後に呼ぶ。LoginMode::External のときだけ使える。
    pub async fn complete_login(
        &self,
        ctx: &RequestContext,
        request_id: AuthorizationRequestId,
        csrf: &OpaqueToken,
        user: AuthenticatedUser,
    ) -> Result<LoggedIn, LoginError>;
}

pub enum LoginError {
    InvalidCredentials,
    /// 追加。ResourceOwnerAuthenticator::is_active が false。
    Inactive,
    /// 追加。申告の値が不正。文言は固定の英文。
    InvalidAuthentication(&'static str),
    Authorize(AuthorizeError),
    Store(StoreError),
}
```

`DeviceAuthorizationService` には、端末のログイン（[RFC 8628 の設計書](../device-authorization-grant/README.md)）のために、認可要求を取らない `complete_login(ctx, user) -> Result<LoggedIn, LoginError>` を足す。CSRF は、今の `/device/login` と同じく HTTP の層が確かめる。

facade は、Cookie とリダイレクトまで済ませる次の関数も出す（feature `http`）。

```rust
impl Komainu {
    /// CSRF の Cookie を headers から読み、成功なら komainu_session を付けて
    /// /authorize/resume へ 303 を返す。失敗ならエラー画面を返す。
    pub async fn complete_login(
        &self,
        ctx: &RequestContext,
        headers: &HeaderMap,
        request_id: AuthorizationRequestId,
        user: AuthenticatedUser,
    ) -> Response;

    /// 端末のログイン。device_login と user_code は、login_url に付いてきた値をそのまま渡す。
    /// device_login が komainu_device_csrf の Cookie と一致し、本人確認が済んでいれば、
    /// komainu_session を付けて /device へ 303 を返す。
    pub async fn complete_device_login(
        &self,
        ctx: &RequestContext,
        headers: &HeaderMap,
        device_login: &str,
        user_code: Option<&str>,
        user: AuthenticatedUser,
    ) -> Response;
}
```

### ログインと同意の方法

```rust
#[non_exhaustive]
pub enum LoginMode {
    /// 既定。komainu の画面。password が false なら IdP のボタンだけを出す。
    Screen { password: bool },
    /// ライブラリの利用者のルート。
    External { login_url: String },
    /// 委譲 API。
    Delegated { login_url: String },
}
#[non_exhaustive]
pub enum ConsentMode {
    Screen, // 既定
    Delegated { consent_url: String },
}
```

`ApplicationConfig` に `login: LoginMode`（既定 `Screen { password: true }`）、`consent: ConsentMode`、`acr_values_supported: Vec<Acr>`（既定は空）を足す。再認証の要求などは、`login_form` が返す `LoginFormView` の `reauthenticate`（`prompt=login` か `max_age` があるときに真）、`max_age`、`acr_values`、`login_hint` で読める。`login_hint` は、CSRF が認可要求と一致したときだけ返す。内蔵のログイン画面は、ユーザー名欄に `login_hint` を初期表示する。`GET /login` の動作は次のとおりである。

| `LoginMode` | `GET /login?request_id=...` | `POST /login`（ID とパスワード） |
|---|---|---|
| `Screen { password: true }` | ログイン画面 | 今のまま |
| `Screen { password: false }` | IdP のボタンだけのログイン画面 | `400` のエラー画面（`RequestNotFound`） |
| `External` | `303` で `{login_url}?request_id={request_id}` | 同上 |
| `Delegated` | `303` で `{login_url}?login_challenge={値}`（[delegation.md](delegation.md)） | 同上 |

URL に元からあるクエリは保ち、パラメーターを後ろに足す。`External` の `login_url` は、`complete_login` が `komainu_csrf` の Cookie を読めるように、`public_base_url` と同じホストに限る（ポートは違ってよい）。`Delegated` は別のホストでよい。CSRF の Cookie がないときは、どの方法でも今と同じ `CsrfMismatch` である。

Device Authorization Grant の `/device` は、`External` では次のように動く。`Screen` では今のままである。`Delegated` での扱いは I-6 で決める。

| 要求 | `External` での動作 |
|---|---|
| 未ログインの `GET /device` | `komainu_device_csrf` の Cookie を今と同じく作るか延ばし、`303` で `{login_url}?device_login={Cookie の値}` へ送る。引き継ぐコードがあれば `&user_code={コード}` も付ける |
| `POST /device/login` | `400` のエラー画面（`DeviceCodeNotFound`）。パスワードの照合をしない |
| `Komainu::complete_device_login` | `device_login` と Cookie を定数時間で比べ、Cookie がないか違えば `400`（`CsrfMismatch`）で、申告を検査しない。成功なら `komainu_session` を設定し、`komainu_device_csrf` を消して、`303` で `/device` へ送る（引き継ぐコードの条件は今と同じ）。ほかの失敗とセキュリティヘッダーは `Komainu::complete_login` と同じ |

`device_login` は URL に載るが、同じ値の Cookie（`HttpOnly`）がなければ使えない。端末のグラントが無効なら `/device` がなく、この Cookie も発行されないので、`complete_device_login` は有効かどうかを検査しない。

## データ

マイグレーションで次の列を足す。

| 表 | 列 | 既存の行 |
|---|---|---|
| `login_sessions` | `auth_time timestamptz NOT NULL`、`acr text`、`amr text[] NOT NULL DEFAULT '{}'` | `auth_time = created_at` |
| `authorization_requests` | `max_age integer`、`acr_values text[] NOT NULL DEFAULT '{}'`、`prompt text[] NOT NULL DEFAULT '{}'`、`login_hint text`、`login_completed_at timestamptz`、`auth_time timestamptz`、`acr text`、`amr text[] NOT NULL DEFAULT '{}'` | `NULL` と空 |
| `authorization_codes`、`grants`、`device_authorizations` | `auth_time timestamptz`、`acr text`、`amr text[] NOT NULL DEFAULT '{}'` | `NULL` と空 |

- 承認（`AuthorizationRequest::approve`）のときに、セッションの文脈を認可要求へ写す。認可コードと Grant はそれを引き継ぐ。
- 端末の許可（`DeviceAuthorization::approve`）のときも、許可したセッションの文脈を写し、`device_code` の Grant が引き継ぐ。拒否では写さない。
- ユーザーのログインを経ない Grant（`client_credentials`、`jwt_bearer`、`pre-authorized_code`、拡張グラント）は、`auth_time` が `NULL` である。
- リフレッシュでは Grant の値をそのまま使う（OIDC Core §12.2）。

認可要求のパラメーターの検査は、`scope` の検査の後に行う。PAR と JAR でも同じ値を受ける。`AuthorizeParams::to_pairs`（`/par` が保存する一覧）と JAR の `to_params` の両方に、`nonce`、`max_age`、`acr_values`、`prompt`、`login_hint` を足す。JAR の `max_age` は、JSON の数値と 10 進数の文字列のどちらも受ける。重複は、ほかのパラメーターと同じく `invalid_request` である。

| パラメーター | 受け付ける値 | 誤り |
|---|---|---|
| `max_age` | 0〜2147483647 の 10 進数。数字だけ（符号は不可、先頭の 0 は可） | `invalid_request`（`max_age is invalid`） |
| `acr_values` | 空白 1 つで区切った `Acr`、重複を除く前で最大 10 件。連続や前後の空白は誤り（`scope` と同じ） | `invalid_request`（`acr_values is invalid`） |
| `prompt` | 空白 1 つで区切る（`acr_values` と同じ）。同じ値の重複は 1 つとみなす。`none` と `login` を解釈し、ほかの値は無視する。`none` とほかの値の併用は誤り | `invalid_request`（`prompt is invalid`） |
| `login_hint` | 1〜255 文字。制御文字を含まない | 誤りにせず、なかったものとして扱う |

## 振る舞い

### 完了の処理

どのログインの方法も、1 つのトランザクションで次を行う。

1. 認可要求（または保留した認可エラー）が保留中で期限内か、CSRF が一致するかを確かめる。
2. `auth_time` を検査する。`External` では、端末のログインや保留した認可エラーも含めて、`None` なら `InvalidAuthentication`（`auth_time is required`）。現在時刻とみなすと、利用者のアプリの古いセッションが新しいログインとして記録され、そのときの再認証の要求も、同じセッションを使う後の要求の `max_age` も見逃すためである。現在時刻より 60 秒を超えて先なら `InvalidAuthentication`。60 秒以内の先なら現在時刻に丸める。過去の値はそのまま使う。
3. `is_active(subject)` が `false` なら `Inactive`。
4. `LoginSession` を作る。セッションの有効期間は、`auth_time` ではなく現在時刻から数える。
5. 認可要求の `login_completed_at` に現在時刻を入れる。保留した認可エラーでは何もしない。
6. 監査 `login.succeeded` を、detail `method`（`password`、`identity_provider`、`external`、`delegated`）付きで残す。

2 と 3 の失敗は、`login.failed` を今と同じく別のトランザクションで残す（理由は `invalid_authentication` と `disabled`）。`InvalidAuthentication` の文言は次の 4 つである: `external login is not enabled`、`auth_time is required`、`auth_time is in the future`、`amr is invalid`（件数の超過か重複）。最初の 1 つは設定の誤りなので、手順 1 の前に返し、監査に残さない。

### セッションで足りるかの判定

`/authorize`、`/authorize/resume`、`/authorize/decision` が、同じ関数で判定する。`/authorize/decision` の拒否では判定しない。コードを発行しないので、認証の新しさが要らないためである。

- **ログインし直した直後**とは、`login_completed_at` があり、`auth_time >= 認可要求の created_at - 60 秒` であることをいう。60 秒は IdP との時計のずれのためである。
- **新しさ**: `prompt=login` は、ログインし直した直後だけを満たすとみなす。`max_age` は、`now - auth_time <= max_age` か、ログインし直した直後なら満たす。
- **`acr`**: `acr_values` があるとき、セッションの `acr` がそのどれかと一致すれば満たす。

判定の結果は、上から順に最初に当てはまったものにする。

| 条件 | 結果 |
|---|---|
| セッションがない、または新しさを満たさない。`prompt=none` | `login_required` でリダイレクト |
| セッションはあるが、新しさを満たさない。`login_completed_at` あり | `login_required` でリダイレクト（ログインを繰り返さない） |
| セッションがない、または新しさを満たさない | ログインを求める |
| `acr` を満たす、または `acr_values` なし | 続ける |
| `acr` を満たさない。`login_completed_at` なし、`prompt=none` でなく、`acr_values` のどれかが `acr_values_supported` にある | ログインを求める |
| `acr` を満たさない。`scope` に `openid` あり | 続ける。実際の `acr` を記録する |
| `acr` を満たさない。`openid` なし | `unmet_authentication_requirements` でリダイレクト |

`openid` の有無で分けるのは、OIDC Core §3.1.2.1 が `acr_values` を任意の要求とし、RFC 9470 §5 がアクセストークンでは満たせなければ失敗させるよう勧めるためである。`/authorize/decision` で「ログインを求める」になったら、セッションがないときの今の動作と同じく、`303` で `/login` へ送る。

### エラーで終える

`prompt=none` で同意が要るときは `consent_required` で終える。判定の `login_required` と `unmet_authentication_requirements`、IdP 連携の `auth_time` の欠落、委譲の拒否も、次の同じ処理で終える。`AuthorizeErrorCode` に上の 3 つのコードを足す。

| コード | `error_description` |
|---|---|
| `login_required` | `the user must sign in again` |
| `consent_required` | `the user must consent` |
| `unmet_authentication_requirements` | `the requested authentication requirements cannot be met` |
| `access_denied`（ログインの拒否。I-5 と I-6 で使う） | `the resource owner denied the request`（今と同じ文言） |

同意画面の拒否は今の経路のままで、この処理を通さない。

1. 保存済みの認可要求は拒否済み（`denied`）にして、後から続けられないようにする。`start` の中でまだ保存していなければ、保存しない。
2. `request_uri` から来た要求なら、`/authorize/decision` の拒否と同じく使い切る。
3. 監査 `authorization.denied` を、detail `error`（上のコード）付きで残す。主体が決まっていなければ `subject` を付けない。
4. 返し方を決める。

| クライアント | 有効なセッション | 返し方 |
|---|---|---|
| 管理者が登録 | 問わない | クライアントへ `303`。`iss` と JARM は既存の経路と同じ |
| 自己申告（DCR、CIMD） | あり | 確認画面（`ErrorRedirectConfirmation`）。保留した認可エラーを、認可要求と同じ ID と CSRF のハッシュで保存する |
| 自己申告 | なし | `403` のエラー画面（`ErrorKind::LoginRejected`）。ログインしていない人をクライアントの URL へ送らないためである |

管理者が登録したクライアントへの `prompt=none` の応答は、RFC 9700 §4.11.2 の保留（ログイン画面を先に出す）をしない。画面を出さないことが `prompt=none` の意味だからである。ほかの検証の誤りは、今と同じく保留する。

`AuthorizationRequest::deny` は `subject: Option<Subject>` を受ける。`AuthorizationRequestEvent::Denied` と、それを監査に変える処理の `subject` も `Option` にする。

`ErrorKind::LoginRejected` の文言は `Sign-in could not be completed.` で、理由を区別しない。

## エラー

| 状況 | 返すもの | 呼び出し側の扱い |
|---|---|---|
| `complete_login`（端末のものも）を `External` 以外で呼ぶ | `LoginError::InvalidAuthentication("external login is not enabled")` | 設定の誤り。500 にする |
| 申告の値が不正 | `LoginError::InvalidAuthentication` | facade の関数は `500` のエラー画面（`TemporarilyUnavailable`）にし、ログに出す |
| ユーザーが無効 | `LoginError::Inactive` | facade の関数は `403` のエラー画面（`ErrorKind::LoginRejected`） |
| `login_url` か `consent_url` が `http`・`https` の絶対 URL でない、フラグメントを持つ、`login_url` のクエリに `request_id`、`device_login`、`user_code` のどれかがある | `ApplicationConfig::validate` の誤り。サーバーは終了コード 2 | 設定を直す |
| 公開 URL が `https` なのに `login_url` か `consent_url` が `http`。`External` の `login_url` のホストが公開 URL と違う | `BuildError::InvalidConfig`。サーバーは終了コード 2 | 同上 |
| `Screen { password: false }` で IdP がない | `BuildError::InvalidConfig`（IdP は builder に渡すため） | 同上 |
| `External` か `Delegated` で IdP がある | 同上 | 同上 |

## 設定

| キー | 型 | 既定値 | 意味 |
|---|---|---|---|
| `login.password` | bool | `true` | ID とパスワードのログインを画面に出すか |

`External` はライブラリ専用で、設定ファイルには出さない。`acr_values_supported` は、サーバーが IdP の `trusted_acr_values` と `delegation.acr_values` の和から作る。

## 受け入れ条件

- 内蔵のログインで得たコードを引き換えると、Grant の `auth_time` がログインの時刻、`amr` が `["pwd"]` になる。
- `max_age=60` で、`auth_time` が 60 秒前なら続き、61 秒前ならログインを求める。
- `max_age=0` でログインした後、30 秒後に同意しても、もう一度ログインを求めない。
- `prompt=login` で、30 秒前に別の要求でログインしたセッションがあっても、ログインを求める。
- `complete_login` が 10 分前の `auth_time` を渡すと、`prompt=login` の要求は `login_required` で終わる。
- `auth_time` が 60 秒先なら現在時刻に丸め、61 秒先なら `InvalidAuthentication` になる。
- `acr_values=1 2` は、`openid` ありなら成功し、なしなら `unmet_authentication_requirements` になる。
- `/par` で送った `prompt=login` と、JAR の中の数値の `max_age=0` でも、ログインを求める。
- `max_age=60` で、50 秒前のセッションの人が 20 秒かけて同意すると、`/login` へ送られ、ログインの後に認可が完了する。
- `login_required` で終えた認可要求の `request_id` で `/authorize/resume` を開いても、続けられない。
- `prompt=none` でセッションがないとき、管理者のクライアントには `login_required` が返り、DCR のクライアントでは `403` の画面になってリダイレクトしない。
- `External` で認証 port を渡さない builder は、`build` が失敗する。
- `External` で、`auth_time` なしで `complete_login` か `complete_device_login` を呼ぶと、再認証の要求がなくても `InvalidAuthentication` になり、セッションはできない。
- `max_age` を過ぎてから同意画面で拒否すると、ログインを求めずに `access_denied` が返る。
- `External` で、未ログインの `/device` から `login_url` へ送られ、`complete_device_login` の後にコードを入力して許可すると、端末がトークンを得る。Grant に申告した `auth_time`・`acr`・`amr` が残る。
- `External` で、`device_login` が Cookie と違う `complete_device_login` は `400` になり、セッションを作らない。
- 新しいパラメーターのない要求では、既存のテストの応答が変わらない。
