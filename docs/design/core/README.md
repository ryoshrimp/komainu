# コアの設計

- 最終更新: 2026-12-01
- 関連仕様: [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749)（認可コード §4.1、クライアントクレデンシャル §4.4、リフレッシュトークン §6）、[RFC 6750](https://www.rfc-editor.org/rfc/rfc6750)
- 関連 crate: `komainu-domain`、`komainu-application`、`komainu-http`、`komainu-adapter-postgres`、`komainu-adapter-std`、`komainu-testkit`、`komainu-server`
- 関連する設計書: [ロードマップと領域の一覧](../README.md)

## 1. 概要

komainu は Rust で書く OAuth 2.0 認可サーバーである。RFC 6749 の認可コードグラント、クライアントクレデンシャルグラント、リフレッシュトークンを核とし、組み込み用のライブラリ crate 群と、それを組み立てた単体サーバーバイナリ `komainu` の両方を提供する。

この文書は、ドメインモデル、port と adapter の分担、認可・トークン発行の流れ、ログイン・同意・セッション、監査、サーバーと管理 CLI を扱う。JWT アクセストークン、Introspection、動的クライアント登録、JWT アサーション、署名鍵、メタデータは別の領域の文書が扱う（本文中に「→」で示す）。PKCE は [pkce.md](pkce.md)、ネイティブアプリ・ブラウザベースのアプリ・画面の埋め込み・認可応答の `iss`・時間の設定の上限は [client-environments.md](client-environments.md) が扱う。

対象の DB は PostgreSQL 16 以上である。利用者は 4 種類を想定している。`komainu` バイナリを設定ファイルと CLI で動かす運用者、`komainu-application` と `komainu-http` を自分の axum アプリへ組み込み port を差し替える Rust 開発者、トークンを取得するクライアント開発者、`TokenService::verify_access_token` などでトークンを検証するリソースサーバー開発者である。目的は OAuth の学習と、OSS としての公開である。

## 2. 責務と範囲

### やっていること

- 認可エンドポイント（`response_type=code` のみ）とトークンエンドポイント（`authorization_code`、`client_credentials`、`refresh_token`）
- クライアント認証 `client_secret_basic`（必須）と `client_secret_post`（クライアントごとに選ぶ）。`private_key_jwt` は後から足した拡張である（→ [clients §4.11 JWT アサーション](../clients/README.md#411-jwt-アサーション)）
- リソースオーナーの認証を port で抽象化し、既定実装として内蔵のユーザーストア（ID とパスワード）、ログイン画面、ログインセッションを持つ
- 同意画面と、同意の記憶（機密クライアントだけ）、クライアントごとの同意省略（`skip_consent`）
- リフレッシュトークンのローテーションと、再利用の検知による Grant 単位の失効
- 認可コードの再利用を検知したときの、そのコードから発行したトークンの失効（RFC 6749 §4.1.2）
- アクセストークンを検証するライブラリ API（`TokenService::verify_access_token`）
- 管理 CLI（クライアントとユーザーの作成・参照・更新・無効化、DB のマイグレーション）
- 運用に必要な機能: 構造化ログ、DB への監査ログ、Prometheus のメトリクス、ヘルスチェック、期限切れデータの定期削除、グレースフルシャットダウン
- PostgreSQL の adapter（`sqlx`）

### やらないこと

- OpenID Connect。まだ設計していない（順番は[ロードマップ](../README.md#ロードマップ)の「未定」）
- Implicit グラント（§4.2）と Resource Owner Password Credentials グラント（§4.3）。どちらも RFC 9700 が使わないよう求めており、アクセストークンを URL やパスワードで扱う危険があるため、永続的に実装しない
- 認可リクエストの部分的な同意。同意は要求したスコープ全体への承認か拒否だけである。クライアントが要求していないスコープをユーザーが選び直す体験は、仕様が求めておらず、画面と状態が増えるため採らない
- 同梱の画面の多言語化。同梱の `DefaultScreens` は英語だけである。差し替えと多言語化は `ScreenRenderer` の実装で行う（→ `library/`）
- ログイン試行の回数制限。失敗は監査に残すだけで、制限はリバースプロキシや WAF に任せる。認可サーバーが持つとクライアント IP の信頼境界（→ §6 の `X-Forwarded-For`）まで抱えることになるため
- TLS の終端。リバースプロキシに任せる。`public_base_url` は `https` を必須とし、ローカル開発のときだけ `server.allow_insecure_http = true` で `http` を許す
- PostgreSQL 以外の DB の adapter。インメモリ実装と store の適合性テストは公開 crate `komainu-testkit` で提供する。組み込み利用者は port を実装して差し替えられ、その実装を適合性テストで確かめられる
- 外部 IdP へのリダイレクト型の認証（SAML、OIDC）。認証 port は「ユーザー名とパスワードを確かめる」ものだけである（→ §6）
- 管理用の REST API と画面。管理は CLI だけである（→ §6）

## 3. 構成

```mermaid
flowchart TD
    server["komainu-server<br/>(bin: serve / migrate / admin)"] --> http["komainu-http<br/>(axum Router)"]
    server --> pg["komainu-adapter-postgres"]
    server --> std["komainu-adapter-std"]
    http --> app["komainu-application<br/>(ユースケース + port)"]
    pg --> app
    std --> app
    app --> domain["komainu-domain"]
    domain --> ddd["ddd-toolkit"]
    testkit["komainu-testkit<br/>(インメモリ adapter と適合性テスト)"] --> app
```

| crate | 役割 |
|---|---|
| `komainu-domain` | 集約と値オブジェクト。仕様上のルールを型で守らせる。I/O、async、乱数、設定を持たない |
| `komainu-application` | ユースケース（`AuthorizationService`、`TokenService`、`AdminService`、`MaintenanceService`）と port の trait。トランザクション境界、OAuth エラーへの変換、監査の記録を持つ |
| `komainu-adapter-postgres` | `UnitOfWorkFactory` と全リポジトリの PostgreSQL 実装、マイグレーション |
| `komainu-adapter-std` | `Clock`、`SecureRandom`、`PasswordHasher`（Argon2id）の本番実装 |
| `komainu-testkit` | テスト用のインメモリ実装、固定の時計・乱数、store 実装の適合性テスト |
| `komainu-http` | エンドポイント、画面、Cookie、OAuth エラーの HTTP 表現、セキュリティヘッダー、request id、メトリクス。ビジネスルールは持たない |
| `komainu-server` | 設定の読み込みと検証、DI の組み立て、メインと ops の 2 つのリスナー、CLI、定期削除ジョブ |

依存の向きの規則は次の 3 つである。

- `komainu-domain` は komainu のほかの crate に依存しない。
- `komainu-application` は `komainu-domain` だけに依存する。`sqlx`、`axum`、`tokio` に依存せず、`std::future` と `Pin` だけで非同期を書く。
- adapter と `komainu-http` は `komainu-application` に依存し、互いには依存しない。

`ddd-toolkit` に直接依存するのは `komainu-domain` だけである（`derive` と `secret` と `serde` の feature だけを使う）。ほかの crate は `komainu_domain::Secret` と `komainu_domain::AggregateRoot` の再エクスポートを使う。リポジトリの port を komainu 自身で定義するのは、`ddd-toolkit` の破壊的変更の影響をドメイン層に閉じ込めるためである。

## 4. 振る舞いの決定

### 4.1 エンドポイントと認可コードの流れ

| エンドポイント | 用途 |
|---|---|
| `GET /authorize`、`POST /authorize` | 認可。POST は form のボディを GET のクエリと同じに扱う |
| `GET /login`、`POST /login` | ログイン画面と送信 |
| `GET /authorize/resume` | ログイン後の続き |
| `POST /authorize/decision` | 同意の送信（`approve` か `deny`） |
| `POST /logout` | ログアウト |
| `POST /token` | トークンエンドポイント |

`router` は `/` にマウントする。プレフィックスを付けるときは、同じプレフィックスで `nest` する（`public_base_url` は `Location` の組み立てにだけ使う）。

そのほかのエンドポイント（`/revoke`、`/introspect`、`/register`、メタデータ、JWKS）は各領域の文書が扱う。

ログイン前の流れは次のとおりである。ログイン済みで同意も記憶されていれば、認可リクエストの検証の直後にリダイレクトして終わる。

1. `GET /authorize` が認可リクエストを検証して DB に保存し、`302` で `/login?request_id=<id>` へ送る。同時に CSRF トークンを Cookie `komainu_csrf` に入れる。
2. `POST /login`（`username`、`password`、`request_id`、`csrf_token`）が成功するとログインセッションを作り、`Set-Cookie: komainu_session` とともに `303` で `/authorize/resume` へ送る。
3. 同意が要るなら `200` で同意画面を返す。
4. `POST /authorize/decision` が同意を記録し、認可コードを発行して `redirect_uri?code=...&state=...` へ `303` で送る。拒否なら `error=access_denied` を付けて返す。

認可リクエストはログインと同意の間、DB に保存する（有効期間の既定は 600 秒）。画面の遷移では `request_id` だけを持ち回り、リクエストの中身を URL やフォームへ載せ直さない。リダイレクトの状態コードは、GET の後は `302`、POST の後は `303` である（RFC 9700 §4.12）。

### 4.2 認可リクエストの検証

検証は次の順に行い、最初に当てはまったものを返す。`redirect_uri` を信頼できる段階（1〜3）より前の誤りはリダイレクトせず、`400` のエラー画面にする（RFC 6749 §4.1.2.1）。

1. `client_id` か `redirect_uri` の重複 → エラー画面（`The request contains duplicated parameters.`）
2. `client_id` がない、不正、未知、無効化済み → エラー画面
3. `redirect_uri` が不正、登録と一致しない、省略可能でないのに省略 → エラー画面
4. `state` が不正 → `invalid_request` でリダイレクト（`state` は付けない）
5. ほかのパラメーターの重複 → `invalid_request`
6. `response_type` がない → `invalid_request`、`code` 以外 → `unsupported_response_type`
7. クライアントが `authorization_code` を許されていない、または公開クライアントで `clients.allow_public = false` → `unauthorized_client`
8. `state` がなく `oauth.require_state = true` → `invalid_request`
9. `scope` の構文の誤り、許可されていないスコープ → `invalid_scope`

リダイレクトのエラーには `error`、`error_description`（固定の英文）、`state` の順にクエリを付ける。DB の障害（`StoreError`）は、リダイレクトしてよい段階でも `500` のエラー画面にする（→ §6 の #96）。

認可リクエストが見つからない、期限切れ、処理済みのとき、画面は同じ文言（`This authorization request has expired or was already used. Please start again from the application.`）にして、理由を区別しない。CSRF の不一致も `400` のエラー画面である。

`redirect_uri` の比較は登録済みの文字列との完全一致である（RFC 6749 §3.1.2.3）。例外は、公開クライアントのループバック `http`（`localhost`、`127.0.0.1`、`[::1]`）で、ポートを無視して比べる（RFC 8252 §7.3）。クライアントの登録の規則は §4.9 にある。

### 4.3 ログインとセッション

- ログイン失敗は、ユーザーが存在しない、パスワードが違う、ユーザーが無効化されている、のどれでも画面には同じ `Invalid username or password.` を出し、`200` でログイン画面を再表示する。ユーザー名の入力値は残し、パスワードは空にする。存在の有無を漏らさないためである。
- ユーザーが存在しないときも、ダミーのハッシュに対して同じ時間をかけて検証する（`PasswordHasher::verify_dummy`）。ただしパスワードが空または 128 文字を超えるときは検証せずに失敗にする。長さはユーザーの存在と無関係なので、時間差から何も漏れない。
- ログインの試行は、成功も失敗も監査に残す。失敗の監査には理由（`invalid_credentials` か `disabled`）と、入力されたユーザー名を 64 文字に切ったものを入れる。失敗の監査は、本来のトランザクションが捨てられた後に別のトランザクションで書く。
- ログインセッションの Cookie `komainu_session` は `HttpOnly; SameSite=Lax; Path=/` で、`session.cookie_secure = true` のとき `Secure` を付ける。有効期間は `session.ttl_secs`（既定 8 時間）である。セッションは DB にハッシュで保存し、使うたびに有効期限とユーザーの有効性（`ResourceOwnerAuthenticator::is_active`）を確かめる。
- ログアウトは CSRF を確かめない。ログアウトさせられる以上の害がなく、確認を挟むとログアウトが失敗しうるためである。セッションがなくても同じ画面（`Signed out.`）を返す。
- ログインとパスワードの規則: ユーザー名は 3〜64 文字（`[A-Za-z0-9._-]`、小文字化し、重複は大文字小文字を区別せず判定する）。新しいパスワードは 8 文字以上（ユーザーの作成とパスワード変更のときだけ。ログインは 1〜128 文字を受け付け、古い短いパスワードを締め出さない）。パスワードのハッシュは Argon2id で、`argon2` crate の既定のパラメーターを使う。計算は `spawn_blocking` で行う。

### 4.4 同意

- 同意の記憶は機密クライアントだけに使う。公開クライアントには毎回同意画面を出す（RFC 8252 §8.6。リダイレクト先を横取りされたときに同意を使い回されないため）。
- 記憶した同意は `(subject, client_id)` ごとに持ち、要求したスコープがすべて含まれるときだけ使う。承認のたびにスコープを和集合で広げる。
- `skip_consent` を立てたクライアントは、同意画面を出さずに承認する。管理者が登録する自社のクライアントを想定している。
- 同意画面には、クライアント名と、設定した `[[scopes]]` の説明を出す。承認（`Allow`）と拒否（`Deny`）の 2 つのボタンだけで、部分的な承認はない。
- 拒否は `error=access_denied` でリダイレクトする。

### 4.5 CSRF

- ログインと同意の POST は、フォームの `csrf_token`、Cookie `komainu_csrf`、認可リクエストに保存したハッシュの 3 つが一致しなければ `400`（`The form has expired. Please start again from the application.`）にする。比較は時間定数である。
- CSRF の確認で弾いた POST は、ユーザー名とパスワードの照合まで進まないので、監査には残さない。
- Cookie `komainu_csrf` は `HttpOnly; SameSite=Lax; Path=/` で、有効期間は認可リクエストの有効期間と同じである。決定の送信に成功したら削除する。
- Cookie は 1 つだけなので、同じブラウザで認可を並行して 2 つ始めると、先に始めたほうの画面が CSRF の不一致になる（→ §6 の #95）。

### 4.6 認可コードの引換え

認可コードは 43 文字で、有効期間は 60 秒である（`oauth.authorization_code_ttl_secs`）。引換えは 1 つのトランザクションで、クライアント認証、コードの行ロック（`SELECT ... FOR UPDATE`）、検証、Grant・アクセストークン・リフレッシュトークンの作成、コードの引換え済みへの更新、監査、コミットまでを行う。同じコードを 10 個並行して引き換えても成功は 1 つで、残りは `invalid_grant` になる。

- 引換え済みのコードをもう一度使うと、そのコードから発行した Grant を失効し（理由 `code_replay`）、その状態をコミットしてから `400 invalid_grant` を返す。失効はトークンの行を書き換えず、Grant の状態を検証のたびに見ることで効かせる。
- クライアントの不一致、期限切れ、`redirect_uri` の不一致、PKCE の不一致のときは、`invalid_grant` を返すだけで、コードの状態を変えない（再利用の検知だけが状態を変える）。検査の順は、再利用、クライアントの不一致、期限切れ、`redirect_uri`、PKCE である。
- 認可リクエストに `redirect_uri` が付いていたなら、引換え時にも同じ値を要求する。付いていなかったなら、引換え時に付いた値は保存した値と一致しなければならない。
- 発行するアクセストークンのスコープは、コードに紐づくスコープである。引換え時の `scope` は無視する。
- リフレッシュトークンは、クライアントが `refresh_token` グラントを許されているときだけ発行する。

トークンレスポンスは `200` で、`access_token`、`token_type`（`Bearer`）、`expires_in`（既定 3600）、`scope`（要求と同じでも常に付ける）、`refresh_token`（発行したときだけ）を返す。`Cache-Control: no-store` と `Pragma: no-cache` を成功にもエラーにも付ける。エラーは RFC 6749 §5.2 の JSON（`error`、`error_description`は固定の英文）である。

```http
HTTP/1.1 200 OK
Content-Type: application/json;charset=UTF-8
Cache-Control: no-store
Pragma: no-cache

{"access_token":"<43 chars>","token_type":"Bearer","expires_in":3600,"refresh_token":"<43 chars>","scope":"read write"}
```

トークンエンドポイントの検査の順は次のとおりで、最初の誤りを返す。

1. パラメーターの重複 → `invalid_request`
2. `grant_type` がない → `invalid_request`、未知 → `unsupported_grant_type`
3. クライアント認証（§4.8）の失敗 → `invalid_client`
4. クライアントがそのグラントを許されていない → `unauthorized_client`
5. グラントごとの処理

ステータスは、`invalid_client` が `401`、`server_error` が `500`、ほかは `400` である。`Content-Type` が `application/x-www-form-urlencoded` でない `/token` は `invalid_request` にする。

### 4.7 クライアントクレデンシャルとリフレッシュトークン

クライアントクレデンシャルグラントは、リフレッシュトークンを発行しない（RFC 6749 §4.4.3）。`scope` を省くとクライアントの `default_scopes` を使い、それが空なら `invalid_scope` にする。許可されていないスコープも `invalid_scope` である。公開クライアントはこのグラントを使えない。

リフレッシュトークンの決定は次のとおりである。

- 使うたびに新しいリフレッシュトークンを発行し、古いものを使用済みにする（ローテーション）。有効期間は `oauth.refresh_token_ttl_secs`（既定 30 日）である。
- 使用済みのリフレッシュトークンをもう一度使うと、同じ Grant の全トークンを失効し（理由 `refresh_token_replay`）、`invalid_grant` を返す。盗まれた系列が使われた時点で、正規の持ち主の系列ごと止める。
- `oauth.refresh_token_max_lifetime_secs` を設定すると、Grant の作成時からの絶対的な上限になる。リフレッシュトークンの期限は「発行時刻 + ttl」と「Grant の作成 + 上限」の早いほうである。上限を過ぎた Grant からは、リフレッシュトークンを新しく発行せず `invalid_grant` にする。既定は上限なしである（→ [client-environments.md](client-environments.md#リフレッシュトークンの最大寿命)）。
- `scope` を省くと Grant のスコープになり、指定するときは Grant のスコープの部分集合でなければならない（RFC 6749 §6）。広げようとすると `invalid_scope` である。新しいリフレッシュトークンのスコープは常に Grant のスコープである。
- クライアントの不一致、期限切れ、Grant の失効は `invalid_grant` である。

Grant はひとつの認可から派生したトークンの集まりを表す集約である。クライアントの無効化（理由 `client_disabled`）とユーザーの無効化（理由 `user_disabled`）でも失効する。失効は何度行っても結果が同じで、すでに失効していれば事象を重ねて記録しない。

### 4.8 クライアント認証

| 条件 | 結果 |
|---|---|
| `Authorization: Basic` とボディの `client_secret` がどちらもある | `400 invalid_request` |
| `Basic` の ID とボディの `client_id` が違う | `400 invalid_request` |
| `Basic` が壊れている（base64、`:` の欠落、URL デコードの失敗） | `401 invalid_client` |
| `Basic` が正しい | Basic で認証 |
| ボディに `client_id` と `client_secret` | `client_secret_post` |
| ボディに `client_id` だけ | 公開クライアントの識別 |
| ボディに `client_secret` だけ | `400 invalid_request` |
| どれもない | `401 invalid_client` |

- Basic の ID とシークレットは URL デコードしてから照合する（RFC 6749 §2.3.1）。
- クライアントが登録した認証方式と違う方式で来たら失敗にする。公開クライアントを `client_secret_*` で通すことも、機密クライアントを ID だけで通すこともできない。
- 認証に失敗した `Basic` の応答には `WWW-Authenticate: Basic realm="komainu"` を付ける。
- 認証の失敗は `client_authentication.failed` として監査に残す。使われた方式と、提示された `client_id` の先頭 64 文字を記録する。形式の誤り（`invalid_request` の行）は、クライアントを特定する前なので監査に残さない。
- シークレットの比較は時間定数である。

### 4.9 クライアントの登録内容

クライアントの集約は次の不変条件を守る。違反は管理 CLI で入力の誤り（終了コード 2）になる。

- 機密クライアントはシークレット（ハッシュだけを保存）を持ち、認証方式は `client_secret_basic`、`client_secret_post`、`private_key_jwt` のどれかである。公開クライアントはシークレットを持たず、認証方式は `none`、`client_credentials` を使えない。`client_type` は作成後に変えられない。
- `authorization_code` を許すクライアントは、リダイレクト URI を 1〜10 件持つ。許さなければ持たない。`refresh_token` は `authorization_code` と一緒でなければ許されない。
- リダイレクト URI のスキームは `https` である。公開クライアントだけが、ループバックの `http`（RFC 8252 §7.3）と、ドットを含む逆ドメイン形式のカスタムスキーム（RFC 8252 §7.1）を使える。機密クライアントに `http` は許さない（RFC 9700 §2.6）。ループバック URI はポートを無視して照合し、プライベート URI スキームは `clients.allow_private_use_redirect_schemes` が `true` のときだけ受け付ける（→ [client-environments.md](client-environments.md#リダイレクト-uri-の照合と登録)）。
- `default_scopes` は `allowed_scopes` の部分集合である。`allowed_scopes` は、設定の `[[scopes]]` で定義したスコープだけを使える。
- CORS を許す `allowed_origins` は、公開クライアントだけが最大 10 件持つ（→ [client-environments.md](client-environments.md#ブラウザベースのアプリcors)）。
- JWT アクセストークン、Introspection の許可、署名アルゴリズムに関する登録内容は → `tokens/`。

### 4.10 発行する値の形式と長さ

発行する値は、種類ごとに次の形である。

- `client_id` は、ハイフン付きの UUIDv7 文字列（36 文字）である。ドメインは 1〜64 文字の `[A-Za-z0-9._~-]` を許し、動的に登録されるクライアントの識別子など、ほかの形も通せる。
- 認可コード、opaque のアクセストークン、リフレッシュトークン、クライアントシークレットは、いずれも 32 バイトの OS 乱数を base64url（パディングなし）にした 43 文字である。ログインセッションのトークンと CSRF トークンも同じ形である。トークンを受け取る側は、1〜8192 バイトの印字可能文字（VSCHAR）を受け付ける。JWT 形式のアクセストークンが `/revoke` と `verify_access_token` を通れるように、上限を広くしてある。
- 保存するのは SHA-256 のハッシュだけで、平文は DB にもログにも残さない。クライアントシークレットも同じである。
- ほかの識別子（Grant、認可リクエスト、監査イベント、ユーザー）は UUIDv7 である。

`state` は 1〜1024 文字の VSCHAR である（1024 は komainu 独自の上限）。

### 4.11 アクセストークンの検証

`TokenService::verify_access_token` は、トークンのハッシュで引き、期限、Grant の状態、クライアントの有効性を確かめて、`Ok(Some(AccessTokenInfo))` か `Ok(None)` を返す。未知、壊れている、期限切れ、失効、クライアント無効化のどれも `Ok(None)` で、理由を区別しない。DB の障害だけがエラーである。クライアントを無効化すると、発行済みのトークンはすぐ無効になる。HTTP での検証は `POST /introspect` である（→ `tokens/` の Introspection）。

### 4.12 画面とセキュリティヘッダー

- 同梱の画面 `DefaultScreens` は askama のテンプレートで、ログイン、同意、エラー、ログアウト完了と、未確認クライアントへのエラーリダイレクトの確認（RFC 9700 §4.11.2）がある。外部の CSS・JS・画像を読まず、最小限のインライン CSS だけを持つ。自動エスケープにより、クライアント名の `<script>` は無害化される。画面は `ScreenRenderer` で差し替えられ、`Accept-Language` は `ScreenRequest` で renderer に渡る（→ `library/`）。
- HTML を返すレスポンスには、`X-Frame-Options: DENY`、`Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'`、`Cache-Control: no-store`、`Referrer-Policy: no-referrer`、`X-Content-Type-Options: nosniff` を付ける。クリックジャッキングを防ぐためである。CSP は既定が厳格な値で、`ContentSecurityPolicy` で差し替えられる（→ `library/`）。
- クライアントに `frame_ancestors` を登録すると、そのクライアントの画面に限り `X-Frame-Options` を外し、CSP の `frame-ancestors` をその一覧にする（→ [client-environments.md](client-environments.md#画面の埋め込みframe_ancestors)）。
- CSP に `form-action` を入れない。同意後のクライアントへのリダイレクトを妨げるブラウザがあるためである。
- テンプレートの構造体は CSRF トークンの平文を持つので `Debug` を derive しない。

### 4.13 request id とメトリクス

- すべてのリクエストに `x-request-id` を付ける。受け取った値が 1〜128 文字の印字可能 ASCII ならそのまま使い、そうでなければ UUIDv7 を作る。応答にも付け、ログと監査の `request_id` と同じ値になる。
- ログの `path` にはクエリを含めない（`code` や `state` がログに出ないようにする）。
- メトリクスは `komainu_http_requests_total`（`method`、`route`、`status`）、`komainu_http_request_duration_seconds`（`method`、`route`）、`komainu_token_requests_total`（`grant_type` は `authorization_code`、`client_credentials`、`refresh_token`、`jwt_bearer`、`other`。`result`）、`komainu_authorization_requests_total`（`result`）、`komainu_login_attempts_total`（`result` は `success`、`invalid_credentials`、`error`）、`komainu_cleanup_runs_total`（`result` は `success`、`failure`）、`komainu_cleanup_deleted_total`（`kind` は削除した対象の種類）である。ラベルは件数の少ない値だけにする。
- フォームのボディは既定で 16 KiB までで、超えると `413` である。
- クライアント IP は、接続元のアドレスを記録する。`X-Forwarded-For` は読まない（→ §6 の #3）。

### 4.14 監査

監査イベントは DB の `audit_events` に追記し、記録する操作と同じトランザクションでコミットする。種類は次のとおりである。いずれも、秘密の値を含めない。

| 種類 | 結果 | 主体 |
|---|---|---|
| `client.registered`、`client.updated`、`client.secret_rotated`、`client.disabled`、`client.enabled` | success | admin |
| `user.created`、`user.password_changed`、`user.disabled`、`user.enabled` | success | admin |
| `login.succeeded`、`login.failed`、`logout` | success / failure | ユーザー |
| `consent.granted`、`authorization.approved`、`authorization.denied`、`authorization_code.issued` | success / failure | ユーザー |
| `authorization_code.replay_detected`、`refresh_token.replay_detected` | failure | クライアント |
| `grant.revoked` | success | 再利用の検知ならクライアント、無効化なら admin |
| `token.issued` | success | クライアント |
| `client_authentication.failed` | failure | クライアント |

認可コードの引換えで起きる複数のドメインイベント（引換え、Grant の作成、トークンの発行）は、`token.issued` の 1 件にまとめる。`details` には文字列だけの値を入れ、スコープはスペース区切りの辞書順にする。クライアント登録の追加機能の監査（Introspection の拒否、DCR など）は各領域の文書が扱う。保存期間は `cleanup.audit_retention_days`（既定 90 日）である。

### 4.15 トランザクションと永続化

- ユースケース 1 回につきトランザクション（Unit of Work）は 1 つで、分離レベルは READ COMMITTED のままにする。競合する操作は行ロックで直列化する。エラーのときはコミットせずに捨てる。
- 例外は 3 つで、エラーを返す前にコミットする。認可コードの再利用による Grant の失効、リフレッシュトークンの再利用による Grant の失効、ログインとクライアント認証の失敗の監査である。いずれも、エラー応答を返してもなお残す必要がある副作用だからである。
- 集約が起こしたドメインイベントは、コミットの前に `pull_events` で取り出し、監査イベントに変換して同じトランザクションに追記する。
- DB の障害を表す `StoreError` は `Conflict`（一意制約違反）、`Unavailable`（接続・プール・直列化失敗）、`Other` の 3 つである。ユーザー名の重複は `Conflict` から CLI の終了コード 4 になる。DB から読んだ値がドメインの値として不正なときは `Other`（`corrupted <table>.<column>`）にする。
- 保存するテーブルは、クライアント、ユーザー、ログインセッション、認可リクエスト、認可コード、同意、Grant、アクセストークン、リフレッシュトークン、監査イベントである。時刻は `timestamptz`、ハッシュは `bytea`、スコープは辞書順の `text[]` で持つ。Grant には認可コードへの外部キーを張らない（コードのほうが先に削除されるため）。
- 期限切れのデータは、定期削除ジョブが消す（§4.16）。トークンが残っている Grant は消さない。

### 4.16 サーバーの運用

起動の流れは、設定の読み込みと検証、DB への接続（`--migrate` ならマイグレーション）、依存の組み立て、メインと ops の 2 つのリスナーの起動である。DB に接続できないときは再試行せず終了コード 1 で終わる。起動後に DB が落ちても、プロセスは動かし続ける（`/readyz` が `503`、各リクエストが `500`）。

- **ops のリスナー**（`ops.listen`、既定 `127.0.0.1:9090`）は、メインと分けてある。`GET /healthz` は常に `200`、`GET /readyz` は DB に届けば `200`、届かなければ `503`、`GET /metrics` は Prometheus のテキスト形式である。メトリクスや健康診断を公開側のポートに出さないためである。
- **停止**は SIGTERM と SIGINT で、新しい接続を止めて処理中のリクエストを待つ。待つ上限は `server.shutdown_timeout_secs`（既定 30 秒）で、超えたら警告して終了コード 1 にする。
- **定期削除ジョブ**は `cleanup.interval_secs`（既定 600 秒）ごとに、期限の切れたデータを削除する。削除の基準は、期限から `cleanup.grace_secs`（既定 24 時間）が過ぎたもの、監査イベントは `cleanup.audit_retention_days` を過ぎたものである。猶予を置くのは、時計のずれや調査のために、期限直後のデータをしばらく残すためである。失敗しても次の周期で再実行し、複数のサーバーが同時に動かしても害はない（排他しない）。
- **ログ**は `log.format`（`json` か `pretty`）と `log.filter` で決め、`RUST_LOG` があればそちらを優先する。トークン、コード、シークレット、パスワード、セッション ID、`database.url` を出さない。

### 4.17 設定

設定は TOML ファイルと環境変数で与える。優先順位は既定値、ファイル、環境変数の順に強い。環境変数は `KOMAINU_` で始め、階層を `__` でつなぐ（`KOMAINU_DATABASE__URL`）。`[[scopes]]` は環境変数では指定できない。項目の網羅は `config/komainu.example.toml` が正である。ここでは、意味と既定値の理由があるものだけを挙げる。

| 設定 | 既定 | 意味と理由 |
|---|---|---|
| `--config` | カレントの `komainu.toml` | 設定ファイル。`--config` で指定したファイルがなければ終了コード 2。指定がなく `komainu.toml` もなければ、既定値と環境変数だけで動く |
| `server.public_base_url` | なし（必須） | 外部から見える URL。リダイレクトの `Location` と、`iss` などの組み立てに使う。`https` を必須にする。クエリとフラグメントは禁止で、末尾の `/` は取り除いて持つ |
| `database.acquire_timeout_secs` | 5 | 接続プールから接続を取る待ち時間 |
| `server.allow_insecure_http` | `false` | ローカル開発のときだけ `http` を許す |
| `session.cookie_secure` | `true` | Cookie に `Secure` を付ける。`https` で `false` なら警告する |
| `session.ttl_secs` | 28800（8 時間） | ログインセッションの有効期間 |
| `oauth.authorization_code_ttl_secs` | 60 | 認可コードは短命にする（RFC 6749 §4.1.2 は最大 10 分を推奨） |
| `oauth.access_token_ttl_secs` | 3600 | アクセストークンの有効期間 |
| `oauth.refresh_token_ttl_secs` | 2592000（30 日） | リフレッシュトークンの有効期間 |
| `oauth.refresh_token_max_lifetime_secs` | なし | Grant の作成からの絶対的な上限。省略すると上限なし |
| `oauth.authorization_request_ttl_secs` | 600 | ログインと同意に使える時間。CSRF の Cookie の有効期間にもなる |
| `oauth.require_state` | `false` | `true` で `state` を必須にする |
| `clients.allow_private_use_redirect_schemes` | `false` | プライベート URI スキームのリダイレクト URI を許すか。MCP の Communication Security に合わせて既定では拒否する（→ [client-environments.md](client-environments.md#リダイレクト-uri-の照合と登録)） |
| `clients.allow_public` | `false` | 公開クライアントを許すかどうか。PKCE を求める設計のため、既定では許さない |
| `[[scopes]]` | 空 | 定義したスコープ。クライアントの `allowed_scopes` はこの部分集合に限る。同意画面の説明も兼ねる |
| `cleanup.*` | §4.16 | 定期削除 |
| 時間を表す設定すべて | 上限 3153600000 秒（`*_days` は 36500 日） | 日時の計算の溢れを防ぐ共通の上限（→ [client-environments.md](client-environments.md#時間の設定の上限)） |

検証は最初の誤りで終了コード 2 になる。`*_secs` と `audit_retention_days` と `max_connections` は 1 以上、`server.listen` と `ops.listen` は読めて、同じでないこと、`[[scopes]]` は重複がなく説明が 1〜200 文字であることを確かめる。`database.url` は `Secret` で持ち、`Debug` に出ない。

### 4.18 管理 CLI

`komainu` は `serve`、`migrate`、`client`、`user` のサブコマンドを持つ（`issuer` と `client` の JWT アサーション関連のオプションは → `clients/`）。

- `client create` は、機密クライアントのとき ID とシークレットを標準出力に出し、`Store the client secret now. It cannot be shown again.` を標準エラー出力に出す。シークレットは作成と `rotate-secret` のときしか見られず、`show` と `list` には出ない。
- `client update` で `--redirect-uri` や `--grant-type` を指定した項目は、一覧をまるごと置き換える。指定しない項目は変えない。リダイレクト URI を空にするには `--clear-redirect-uris` を使う。
- `client rotate-secret` は旧シークレットを即座に無効にする（→ §6 の #93）。`client disable` はそのクライアントの有効な Grant をすべて失効する。
- `user create` と `user set-password` は、パスワードを標準入力の最初の 1 行から読む（引数やシェルの履歴に残さないため）。`user set-password` は既存のセッションと Grant を失効しない（→ §6 の #2）。`user disable` はユーザーの Grant を失効し、ログインセッションを削除する。
- 出力は `text` と `json` から選ぶ。
- 終了コードは、0 が成功、1 が実行時のエラー、2 が使い方・設定・入力値の誤り、3 が対象なし、4 が重複である。エラーは 1 行で標準エラー出力に出す。
- 管理コマンドは DB に接続して `AdminService` を呼び、`client_ip` は記録しない。マイグレーションが未適用なら終了コード 1 になる。

### 4.19 ドメインの規則（抜粋）

- 値オブジェクトは作成時に検証する。スコープは `ScopeSet`（重複を畳み、空白の並びの誤りを拒否する）、`Origin` と `ResourceUri` は正規化と形の制限を持つ。
- 期限は `now >= expires_at` で切れとみなす。時刻は UTC で、現在時刻は外から渡す。
- 秘密は `Secret<T>` で持ち、`Debug` に出ず、比較は時間定数である。
- 認可コードの引換えの検査の順は、再利用の検知（Grant の失効をともなう）、クライアントの不一致、期限切れ、`redirect_uri` の不一致である。リフレッシュトークンは、再利用、クライアントの不一致、期限切れの順である。
- 認可リクエストの承認と拒否は、保留中で期限内のときだけ行える。

### 4.20 PKCE

認可コードグラントでは、すべてのクライアントに PKCE の `S256` を求める。`plain` は受け付けない。認可リクエストで `code_challenge` を検証して保存し、引換えで `code_verifier` を照合する。照合の失敗は `invalid_grant` で、コードの状態は変えない（`code_verifier` がないときは `400 invalid_request`）。同じ `code_challenge` を別の認可コードで再び使うと、認可の時点で拒否して監査に残す。詳細は [pkce.md](pkce.md) にある。

### 4.21 クライアントが動く環境

ネイティブアプリのリダイレクト URI（ループバックのポート無視、プライベート URI スキームの既定拒否）、ブラウザベースのアプリのための CORS とリフレッシュトークンの最大寿命、画面の埋め込みの許可、リダイレクトの状態コード（POST の後は `303`）、認可応答の `iss`（RFC 9207）、時間の設定の共通の上限は、[client-environments.md](client-environments.md) にまとめる。

## 5. 設計判断の記録

PKCE と、クライアントが動く環境ごとの判断の記録は、それぞれ [pkce.md](pkce.md) と [client-environments.md](client-environments.md) の「設計判断の記録」にある。

### 層と依存

- 決めたこと: `komainu-domain`、`komainu-application`、アダプターの 3 層に分け、リポジトリの port は komainu で定義する。`ddd-toolkit` はドメインだけが使う。
- 理由: 自作ライブラリの破壊的変更を 1 層に閉じ込める。アプリケーション層を `tokio` から切り離すと、組み込み利用者がランタイムと DB を選べる。
- 却下した案: アプリケーション層でも `ddd-toolkit` のリポジトリ trait を使う案。破壊的変更が全体に及ぶ。
- 出どころ: PR #1

### 技術の選定

- 決めたこと: HTTP は `axum` と `tower-http`、DB は `sqlx`（マイグレーションを同梱）、画面は `askama`、パスワードは `argon2`（Argon2id）、トークンのハッシュは `sha2`（SHA-256）、時刻は `time`、ID は `uuid`（UUIDv7）、設定は `figment`（TOML と環境変数）、CLI は `clap`、メトリクスは `metrics` と `metrics-exporter-prometheus`、DB テストは `testcontainers-modules`、エラーは `thiserror`（`anyhow` は `run()` と CLI の最上位だけ）。
- 理由: `axum` は `tokio` と親和性が高く組み込みやすい。`askama` はコンパイル時に検査され、自動でエスケープする。トークンは十分に長い乱数なので、遅いハッシュは要らず、リクエストごとのコストを避けるため SHA-256 にする。UUIDv7 は時刻順で索引に効く。`metrics` は記録と出力が分かれていて組み込みやすい。DB のテストは、原子性を確かめるため本物の PostgreSQL を使う。
- 却下した案: `actix-web`、`diesel`・`sea-orm`、`tera`、`bcrypt`（OWASP が Argon2id を推奨）、`chrono`（`sqlx` との相性）、ULID、`config-rs`、`prometheus` crate、共有 DB でのテスト、ライブラリ crate での `anyhow`。
- 出どころ: PR #1

### Grant という集約

- 決めたこと: ひとつの認可から派生したトークンの集まりを `Grant` として持ち、失効は Grant に対して行う。
- 理由: コードやリフレッシュトークンの再利用を検知したとき、派生した全トークンを 1 回の更新で止められる。トークンの行を書き換えず、検証のたびに Grant の状態を見るので、止め漏れがない。
- 却下した案: トークンごとに失効フラグを立てる案。系列が長いと更新が多く、漏れうる。
- 出どころ: PR #1

### 引換えの失敗でコードの状態を変えない

- 決めたこと: 認可コードの引換えで、クライアントの不一致・期限切れ・`redirect_uri` の不一致・PKCE の不一致のときは、コードの状態を変えず、再利用の検知だけが状態を変える。
- 理由: 旧文書に理由の記述はない。推測では、他者が失敗する引換えを送るだけで正規のクライアントのコードが使えなくなるのを避けるためである。
- 却下した案: 旧文書に記述がない。
- 出どころ: PR #1

### 公開クライアントでは同意を記憶しない

- 決めたこと: 同意の記憶は機密クライアントだけである。
- 理由: 公開クライアントはリダイレクト先を横取りされやすく、RFC 8252 §8.6 が毎回の同意を勧めるため。
- 却下した案: すべてのクライアントで記憶する案。
- 出どころ: PR #1

### ログイン失敗を区別しない

- 決めたこと: ユーザーの不在、パスワードの誤り、無効化のどれも同じ画面の文言にし、不在のときもダミーの検証で時間を合わせる。
- 理由: ユーザー名の列挙を防ぐ。
- 却下した案: 無効化を別の文言にする案。管理者以外に状態を漏らす。
- 出どころ: PR #1

### トランザクションの例外

- 決めたこと: ユースケースの失敗はロールバックするが、再利用の検知による Grant の失効と、認証失敗の監査はコミットしてから失敗を返す。
- 理由: 失敗を返すこと自体が目的の処理でも、その副作用（失効、記録）は残さないと意味がない。
- 却下した案: すべての失敗をロールバックする案。再利用を検知しても失効が消える。
- 出どころ: PR #1

### CSRF の Cookie を 1 つにする

- 決めたこと: CSRF トークンの Cookie は `komainu_csrf` の 1 つだけにする。
- 理由: 認可リクエストごとに Cookie を作ると、使われなかった Cookie が溜まる。
- 却下した案: Cookie 名に `request_id` を含める案。
- 出どころ: PR #1。複数タブの扱いは #95

### 監査の保存先を DB にする

- 決めたこと: 監査は DB の `audit_events` に、操作と同じトランザクションで書く。
- 理由: 操作と記録の原子性を保つ。外部への出力は、`ddd-toolkit` の outbox が試験的（`ddd_toolkit::delivery`）なので採らない。
- 却下した案: ログへの出力だけにする案、outbox の採用。
- 出どころ: PR #1。外部出力は #94

### トークンの検索キーと保存

- 決めたこと: 認可コード、トークン、セッションは、SHA-256 のハッシュを主キーとして持つ。
- 理由: DB が漏れても平文のトークンは得られない。トークンは十分に長い乱数なので、ハッシュに塩や遅い関数は要らない。
- 却下した案: 平文の保存、Argon2 でのハッシュ。
- 出どころ: PR #1

## 6. 未対応と今後

| 内容 | Issue |
|---|---|
| クライアントシークレットのローテーションに猶予期間を置く。今は旧シークレットが即座に無効になる | #93 |
| 監査ログを外部（SIEM、outbox）へ出力する。今は DB の `audit_events` だけで、`ddd-toolkit` の outbox が試験的なため見送っている | #94 |
| CSRF の Cookie が 1 つなので、同じブラウザで認可を並行して始めると先のタブが失敗する | #95 |
| パスワードの変更で、既存のログインセッションと Grant を失効しない。ログアウト時の失効と、リフレッシュトークンとログインセッションの連動（RFC 10017 §6.3.2.3 の SHOULD）も今はなく、一緒に扱う | #2 |
| 認可エンドポイントの `StoreError` を、リダイレクトの `server_error` ではなく `500` のエラー画面にしている | #96 |
| `X-Forwarded-For` を読まず、クライアント IP に接続元を記録する。信頼するプロキシの設定が要る | #3 |
| `ddd-toolkit` の次の破壊的変更の版が出たときの追従方針を決める（今は crates.io の 0.5） | （起票予定: C-core-1） |
| 外部 IdP へのリダイレクト型の認証を、認証 port でどう扱うかを決める | （起票予定: C-core-3） |
| 管理用の REST API と画面を用意するかを決める | （起票予定: C-core-4） |
| PKCE の検証に失敗したことを監査に残すかを決める | #97 |
| OIDC 対応のとき、`nonce` を使う機密クライアントの PKCE を免除するかを決める（今はすべてのクライアントに PKCE を求める） | （起票予定: C-core-5） |
| 公開クライアントと機密クライアントで別のリフレッシュトークンの方針を持たせるかを決める（RFC 10017 §6.3.2.3 の MAY。今は全クライアント共通） | （起票予定: C-core-6） |
