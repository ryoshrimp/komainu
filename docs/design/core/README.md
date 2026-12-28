# コアの設計

- 最終更新: 2026-12-28
- 関連仕様: [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749)（認可コード §4.1、クライアントクレデンシャル §4.4、リフレッシュトークン §6）、[RFC 6750](https://www.rfc-editor.org/rfc/rfc6750)、[RFC 9126](https://www.rfc-editor.org/rfc/rfc9126)（PAR）、[RFC 9396](https://www.rfc-editor.org/rfc/rfc9396)（RAR）、[RFC 9449](https://www.rfc-editor.org/rfc/rfc9449) §10.1（PAR での DPoP の Proof）、[RFC 9101](https://www.rfc-editor.org/rfc/rfc9101)（JAR）、[JARM](https://openid.net/specs/oauth-v2-jarm-final.html)、[RFC 7239](https://www.rfc-editor.org/rfc/rfc7239) と [RFC 9440](https://www.rfc-editor.org/rfc/rfc9440)（信頼するプロキシ）
- 関連 crate: `komainu-domain`、`komainu-application`、`komainu-http`、`komainu-adapter-postgres`、`komainu-adapter-std`、`komainu-testkit`、`komainu-server`
- 関連する設計書: [ロードマップと領域の一覧](../README.md)、[PAR（`par.md`）](par.md)、[RAR（`rar.md`）](rar.md)、[信頼するプロキシ（`proxy.md`）](proxy.md)、[JAR（`jar.md`）](jar.md)、[JARM（`jarm.md`）](jarm.md)

## 1. 概要

komainu は Rust で書く OAuth 2.0 認可サーバーである。RFC 6749 の認可コードグラント、クライアントクレデンシャルグラント、リフレッシュトークンを核とし、組み込み用のライブラリ crate 群と、それを組み立てた単体サーバーバイナリ `komainu` の両方を提供する。

この文書は、ドメインモデル、port と adapter の分担、認可・トークン発行の流れ、ログイン・同意・セッション、監査、サーバーと管理 CLI を扱う。JWT アクセストークン、Introspection、動的クライアント登録、JWT アサーション、署名鍵、メタデータは別の領域の文書が扱う（本文中に「→」で示す）。信頼するプロキシとクライアント IP は [§4.25](#425-信頼するプロキシとクライアント-ip)、署名付きリクエスト（JAR）は [§4.26](#426-署名付きリクエストjarrfc-9101)、署名した認可応答（JARM）は [§4.27](#427-署名した認可応答jarm) が扱う。PKCE は [§4.20](#420-pkce)、ネイティブアプリ・ブラウザベースのアプリ・画面の埋め込み・認可応答の `iss`・時間の設定の上限は [§4.21](#421-クライアントが動く環境) が扱う。

対象の DB は PostgreSQL 16 以上である。利用者は 4 種類を想定している。`komainu` バイナリを設定ファイルと CLI で動かす運用者、`komainu-application` と `komainu-http` を自分の axum アプリへ組み込み port を差し替える Rust 開発者、トークンを取得するクライアント開発者、`TokenService::verify_access_token` などでトークンを検証するリソースサーバー開発者である。目的は OAuth の学習と、OSS としての公開である。

## 2. 責務と範囲

### やっていること

- 認可エンドポイント（`response_type=code` のみ）とトークンエンドポイント（`authorization_code`、`client_credentials`、`refresh_token`）
- クライアント認証 `client_secret_basic`（必須）と `client_secret_post`（クライアントごとに選ぶ）。`private_key_jwt` と mTLS（`tls_client_auth`、`self_signed_tls_client_auth`）は後から足した拡張である（→ [clients §4.11 JWT アサーション](../clients/README.md#411-jwt-アサーション)、[mTLS クライアント認証](../clients/mtls.md)）
- リソースオーナーの認証を port で抽象化し、既定実装として内蔵のユーザーストア（ID とパスワード）、ログイン画面、ログインセッションを持つ
- 同意画面と、同意の記憶（機密クライアントだけ）、クライアントごとの同意省略（`skip_consent`）
- 送信者制約のないリフレッシュトークンのローテーションと、再利用の検知による Grant 単位の失効（送信者制約のあるものはローテーションしない）
- 認可コードの再利用を検知したときの、そのコードから発行したトークンの失効（RFC 6749 §4.1.2）
- アクセストークンを検証するライブラリ API（`TokenService::verify_access_token`）
- Pushed Authorization Requests（`POST /par`、RFC 9126。[§4.22](#422-pushed-authorization-requestsrfc-9126)）と Rich Authorization Requests（`authorization_details`、RFC 9396。[§4.23](#423-rich-authorization-requestsrfc-9396)）
- ソケットの引き継ぎ（systemd のソケット起動など。[§4.24](#424-ソケットの引き継ぎ)）
- 信頼するプロキシの範囲に基づくクライアント IP の記録と、TLS を終端するプロキシからのクライアント証明書の受け取り（RFC 7239、RFC 9440。[§4.25](#425-信頼するプロキシとクライアント-ip)）
- 署名付きリクエストオブジェクト（`/par` の `request`、RFC 9101。[§4.26](#426-署名付きリクエストjarrfc-9101)）
- 署名した認可応答（`response_mode=jwt`、JARM。[§4.27](#427-署名した認可応答jarm)）
- 管理 CLI（クライアントとユーザーの作成・参照・更新・無効化、DB のマイグレーション）
- 運用に必要な機能: 構造化ログ、DB への監査ログ、Prometheus のメトリクス、ヘルスチェック、期限切れデータの定期削除、グレースフルシャットダウン
- PostgreSQL の adapter（`sqlx`）

### やらないこと

- OpenID Connect。本体はまだ設計していない（#34。順番は[ロードマップ](../README.md#ロードマップ)の「未定」）。着手前の決定は済んだ（[OIDC の着手前の決定](../changes/oidc-groundwork/README.md)）
- Implicit グラント（§4.2）と Resource Owner Password Credentials グラント（§4.3）。どちらも RFC 9700 が使わないよう求めており、アクセストークンを URL やパスワードで扱う危険があるため、永続的に実装しない
- 認可リクエストの部分的な同意。同意は要求したスコープ全体への承認か拒否だけである。クライアントが要求していないスコープをユーザーが選び直す体験は、仕様が求めておらず、画面と状態が増えるため採らない
- 同梱の画面の多言語化。同梱の `DefaultScreens` は英語だけである。差し替えと多言語化は `ScreenRenderer` の実装で行う（→ [library §4.2](../library/README.md#42-画面の差し替え)）
- ログイン試行の回数制限。失敗は監査に残すだけで、制限はリバースプロキシや WAF に任せる
- TLS の終端。リバースプロキシに任せる。`public_base_url` は `https` を必須とし、ローカル開発のときだけ `server.allow_insecure_http = true` で `http` を許す
- PostgreSQL 以外の DB の adapter。インメモリ実装と store の適合性テストは公開 crate `komainu-testkit` で提供する。組み込み利用者は port を実装して差し替えられ、その実装を適合性テストで確かめられる
- 外部 IdP へのリダイレクト型の認証（SAML、OIDC）。今の認証 port は「ユーザー名とパスワードを確かめる」ものだけである。OIDC の IdP 連携は同梱すると決めたが、まだ実装していない（#140、[IdP 連携](../changes/oidc-groundwork/identity-provider.md)）。認証 port はリダイレクト型に広げない。SAML は XML 署名の検証が要るので保留する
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
| `POST /par` | 押し込んだ認可要求（PAR）。[§4.22](#422-pushed-authorization-requestsrfc-9126) |

`router` は `/` にマウントする。プレフィックスを付けるときは、同じプレフィックスで `nest` する（`public_base_url` は `Location` の組み立てにだけ使う）。

そのほかのエンドポイント（`/revoke`、`/introspect`、`/register`、メタデータ、JWKS）は各領域の文書が扱う。

ログイン前の流れは次のとおりである。ログイン済みで同意も記憶されていれば、認可リクエストの検証の直後にリダイレクトして終わる。

1. `GET /authorize` が認可リクエストを検証して DB に保存し、`303` で `/login?request_id=<id>` へ送る。同時に CSRF トークンを Cookie `komainu_csrf` に入れる。
2. `POST /login`（`username`、`password`、`request_id`、`csrf_token`）が成功するとログインセッションを作り、`Set-Cookie: komainu_session` とともに `303` で `/authorize/resume` へ送る。
3. 同意が要るなら `200` で同意画面を返す。
4. `POST /authorize/decision` が同意を記録し、認可コードを発行して `redirect_uri?code=...&state=...` へ `303` で送る。拒否なら `error=access_denied` を付けて返す。

認可リクエストはログインと同意の間、DB に保存する（有効期間の既定は 600 秒）。画面の遷移では `request_id` だけを持ち回り、リクエストの中身を URL やフォームへ載せ直さない。リダイレクトの状態コードは常に `303` である（RFC 9700 §4.12、FAPI 2.0 Security Profile §5.3.2.2-11）。

### 4.2 認可リクエストの検証

検証は次の順に行い、最初に当てはまったものを返す。`redirect_uri` を信頼できる段階（1〜3）より前の誤りはリダイレクトせず、`400` のエラー画面にする（RFC 6749 §4.1.2.1）。

1. `client_id` か `redirect_uri` の重複 → エラー画面（`The request contains duplicated parameters.`）
2. `client_id` がない、不正、未知、無効化済み → エラー画面
3. `redirect_uri` が不正、登録と一致しない、省略可能でないのに省略 → エラー画面
4. `state` が不正 → `invalid_request` でリダイレクト（`state` は付けない）
5. ほかのパラメーターの重複 → `invalid_request`
   - 続けて、`/authorize` に直接来た `request` → `request_not_supported`、PAR の必須化と署名付きリクエストの必須化 → `invalid_request`（→ [§4.26](#426-署名付きリクエストjarrfc-9101)）、`response_mode` の誤り → `invalid_request`（→ [§4.27](#427-署名した認可応答jarm)）の順に検査する
6. `response_type` がない → `invalid_request`、`code` 以外 → `unsupported_response_type`
7. クライアントが `authorization_code` を許されていない、または公開クライアントで `clients.allow_public = false` → `unauthorized_client`
8. `state` がなく `oauth.require_state = true` → `invalid_request`
9. `scope` の構文の誤り、許可されていないスコープ → `invalid_scope`

`CredentialDatasets` を渡した AS では、`issuer_state`（OID4VCI）の検査がクライアントと `redirect_uri` の確認の後に加わる（→ [credential-issuer の `issuer_state`](../credential-issuer/authorization-server.md#issuer_state)）。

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
- `skip_consent` を立てたクライアントは、同意画面を出さずに承認する。管理者が登録する自社のクライアントを想定している。管理者の明示した設定なので、公開クライアントでも効く。
- 公開クライアントでも、承認時に同意は保存する（使わないだけ）。理由は [§5 の「公開クライアントでは同意を記憶しない」](#公開クライアントでは同意を記憶しない) にある。
- 同意画面には、クライアント名と、設定した `[[scopes]]` の説明を出す。承認（`Allow`）と拒否（`Deny`）の 2 つのボタンだけで、部分的な承認はない。
- 拒否は `error=access_denied` でリダイレクトする。

### 4.5 CSRF

- ログインと同意の POST は、フォームの `csrf_token`、Cookie `komainu_csrf`、認可リクエストに保存したハッシュの 3 つが一致しなければ `400`（`The form has expired. Please start again from the application.`）にする。比較は時間定数である。
- CSRF の確認で弾いた POST は、ユーザー名とパスワードの照合まで進まないので、監査には残さない。
- Cookie `komainu_csrf` は `HttpOnly; SameSite=Lax; Path=/` で、有効期間は認可リクエストの有効期間と同じである。決定の送信に成功したら削除する。
- Cookie は 1 つだけなので、同じブラウザで認可を並行して 2 つ始めると、先に始めたほうの画面が CSRF の不一致になる（→ §6 の #95）。

### 4.6 認可コードの引換え

認可コードは 43 文字で、有効期間は 60 秒である（`oauth.authorization_code_ttl_secs`。FAPI モードのクライアントは、設定が 60 秒より長くても 60 秒に切る。[fapi2.md](../clients/fapi2.md#制約の一覧)）。引換えは 1 つのトランザクションで、クライアント認証、コードの行ロック（`SELECT ... FOR UPDATE`）、検証、Grant・アクセストークン・リフレッシュトークンの作成、コードの引換え済みへの更新、監査、コミットまでを行う。同じコードを 10 個並行して引き換えても成功は 1 つで、残りは `invalid_grant` になる。

- 引換え済みのコードをもう一度使うと、そのコードから発行した Grant を失効し（理由 `code_replay`）、その状態をコミットしてから `400 invalid_grant` を返す。失効はトークンの行を書き換えず、Grant の状態を検証のたびに見ることで効かせる。
- クライアントの不一致、期限切れ、`redirect_uri` の不一致、PKCE の不一致のときは、`invalid_grant` を返すだけで、コードの状態を変えない（再利用の検知だけが状態を変える）。検査の順は、再利用、クライアントの不一致、期限切れ、`redirect_uri`、PKCE である。
- 認可リクエストに `redirect_uri` が付いていたなら、引換え時にも同じ値を要求する。付いていなかったなら、引換え時に付いた値は保存した値と一致しなければならない。
- 発行するアクセストークンのスコープは、コードに紐づくスコープである。引換え時の `scope` は無視する。
- リフレッシュトークンは、クライアントが `refresh_token` グラントを許されているときだけ発行する。

トークンレスポンスは `200` で、`access_token`、`token_type`（`Bearer`。DPoP の Proof があれば `DPoP`。[tokens §4.11](../tokens/README.md#411-dpoprfc-9449)）、`expires_in`（既定 3600）、`scope`（要求と同じでも常に付ける）、`refresh_token`（発行したときだけ）を返す。`Cache-Control: no-store` と `Pragma: no-cache` を成功にもエラーにも付ける。エラーは RFC 6749 §5.2 の JSON（`error`、`error_description`は固定の英文）である。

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

- 送信者制約のあるリフレッシュトークン（認証方式が `none` でないクライアントのもの、`dpop_jkt`、`x5t_s256` か `instance_jkt` のあるもの）はローテーションしない。`x5t_s256` は証明書に結び付いた公開クライアントのトークンで、機密クライアントのものは直接は結び付かない（[tokens の証明書に結び付いたアクセストークン](../tokens/mtls.md#リフレッシュトークン)）。応答に `refresh_token` を含めず、トークンは発行時の期限（発行時刻 + `oauth.refresh_token_ttl_secs`、既定 30 日。最大寿命があればその早いほう）まで何度でも使える。使っても期限は延びない。それ以外（結び付けのない公開クライアント）は使うたびに新しいトークンを発行し、古いものを使用済みにする。新しいトークンも発行から `refresh_token_ttl_secs` 生きる。
- 送信者制約があるかどうかは、クライアントの認証方式（要求の時点のクライアントで見る）と、トークンの記録の鍵の紐付け（`dpop_jkt`、`x5t_s256`、`instance_jkt`）で決める。認証方式が `none` でないものには、`client_secret_*`、`private_key_jwt`、mTLS の 2 方式、Wallet Attestation、第三者の `ExtensionClientAuth`（インスタンス鍵を返さないものも）が入る。クライアント認証そのものがトークンを結び付けるとみなす。紐付けのない公開クライアントのトークンを DPoP の Proof つきで送ると、そのときはローテーションし、新しいトークンは Proof の鍵に結び付く。次からはローテーションしない。
- ローテーションしないときに `refresh_token` を応答に含めないのは、DB にはハッシュだけを持ち、同じ値を返せないためである。RFC 6749 §6 は新しいリフレッシュトークンの発行を任意としており、クライアントは手元のトークンを使い続ける。ローテーションしない使用は、ローテーションと同じく監査に残さない（`token.issued` は残り、detail `refresh_token_issued` は `"false"` になる）。使用済み（ローテーション済み）のトークンは、送信者制約つきでも再利用とみなす。ローテーションしない使用の検査の順序はローテーションと同じで、ローテーション済み、クライアント、期限の順である。機密クライアントのリフレッシュトークンは DPoP の鍵に結び付けない（→ [tokens §4.11](../tokens/README.md#411-dpoprfc-9449)）。
- 使用済みのリフレッシュトークンをもう一度使うと、送信者制約の有無によらず、同じ Grant の全トークンを失効し（理由 `refresh_token_replay`）、`invalid_grant` を返す。盗まれた系列が使われた時点で、正規の持ち主の系列ごと止める。
- `oauth.refresh_token_max_lifetime_secs` を設定すると、Grant の作成時からの絶対的な上限になる。リフレッシュトークンの期限は「発行時刻 + ttl」と「Grant の作成 + 上限」の早いほうである。上限を過ぎた Grant からは、リフレッシュトークンを新しく発行せず `invalid_grant` にする。既定は上限なしである（→ [§4.21](#リフレッシュトークンの最大寿命)）。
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

- 機密クライアントの認証方式は `client_secret_basic`、`client_secret_post`、`private_key_jwt`、`tls_client_auth`、`self_signed_tls_client_auth` のどれかである。`client_secret_*` はシークレット（ハッシュだけを保存）を持ち、ほかの 3 つは持たない（→ [clients §4.11](../clients/README.md#411-jwt-アサーション)、[mTLS クライアント認証](../clients/mtls.md#登録)）。公開クライアントはシークレットを持たず、認証方式は `none`、`client_credentials` を使えない。`client_type` は作成後に変えられない。
- `authorization_code` を許すクライアントは、リダイレクト URI を 1〜10 件持つ。許さなければ持たない。`refresh_token` は `authorization_code` と一緒でなければ許されない。
- リダイレクト URI のスキームは `https` である。公開クライアントだけが、ループバックの `http`（RFC 8252 §7.3）と、ドットを含む逆ドメイン形式のカスタムスキーム（RFC 8252 §7.1）を使える。機密クライアントに `http` は許さない（RFC 9700 §2.6）。ループバック URI はポートを無視して照合し、プライベート URI スキームは `clients.allow_private_use_redirect_schemes` が `true` のときだけ受け付ける（→ [§4.21](#リダイレクト-uri-の照合と登録)）。
- `default_scopes` は `allowed_scopes` の部分集合である。`allowed_scopes` は、設定の `[[scopes]]` で定義したスコープだけを使える。
- CORS を許す `allowed_origins` は、公開クライアントだけが最大 10 件持つ（→ [§4.21](#ブラウザベースのアプリcors)）。
- 署名付きリクエストと署名した認可応答のための属性（`require_signed_request_object`、`response_modes`、`authorization_signed_response_alg`）は、不変条件を含めて [jar.md](jar.md#必須化)、[jarm.md](jarm.md#クライアントの属性) が扱う。
- FAPI モードの属性 `security_profile` は、付けると上の不変条件に加えて、認証方式、送信者制約、PAR の必須、署名アルゴリズムの値を固定する。付け方、制約の一覧、外せない規則は [clients の FAPI モード](../clients/fapi2.md#振る舞いの決定) が扱う。
- JWT アクセストークン、Introspection の許可、署名アルゴリズムに関する登録内容は → [tokens §4.1](../tokens/README.md#41-アクセストークンの形式)、[§4.4](../tokens/README.md#44-introspection)。

### 4.10 発行する値の形式と長さ

発行する値は、種類ごとに次の形である。

- `client_id` は、ハイフン付きの UUIDv7 文字列（36 文字）である。ドメインは 1〜64 文字の `[A-Za-z0-9._~-]` を許し、動的に登録されるクライアントの識別子など、ほかの形も通せる。
- 認可コード、opaque のアクセストークン、リフレッシュトークン、クライアントシークレットは、いずれも 32 バイトの OS 乱数を base64url（パディングなし）にした 43 文字である。ログインセッションのトークンと CSRF トークンも同じ形である。トークンを受け取る側は、1〜16384 バイトの印字可能文字（VSCHAR）を受け付ける。JWT 形式のアクセストークンが `/revoke` と `verify_access_token` を通れるように、上限を広くしてある。
- 保存するのは SHA-256 のハッシュだけで、平文は DB にもログにも残さない。クライアントシークレットも同じである。
- ほかの識別子（Grant、認可リクエスト、監査イベント、ユーザー）は UUIDv7 である。

`state` は 1〜1024 文字の VSCHAR である（1024 は komainu 独自の上限）。

### 4.11 アクセストークンの検証

`TokenService::verify_access_token` は、トークンのハッシュで引き、期限、Grant の状態、クライアントの有効性を確かめて、`Ok(Some(AccessTokenInfo))` か `Ok(None)` を返す。未知、壊れている、期限切れ、失効、クライアント無効化のどれも `Ok(None)` で、理由を区別しない。DB の障害だけがエラーである。クライアントを無効化すると、発行済みのトークンはすぐ無効になる。HTTP での検証は `POST /introspect` である（→ [tokens §4.4](../tokens/README.md#44-introspection)）。

### 4.12 画面とセキュリティヘッダー

- 同梱の画面 `DefaultScreens` は askama のテンプレートで、ログイン、同意、エラー、ログアウト完了と、未確認クライアントへのエラーリダイレクトの確認（RFC 9700 §4.11.2）がある。外部の CSS・JS・画像を読まず、最小限のインライン CSS だけを持つ。自動エスケープにより、クライアント名の `<script>` は無害化される。画面は `ScreenRenderer` で差し替えられ、`Accept-Language` は `ScreenRequest` で renderer に渡る（→ [library §4.2](../library/README.md#42-画面の差し替え)）。
- HTML を返すレスポンスには、`X-Frame-Options: DENY`、`Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'`、`Cache-Control: no-store`、`Referrer-Policy: no-referrer`、`X-Content-Type-Options: nosniff` を付ける。クリックジャッキングを防ぐためである。CSP は既定が厳格な値で、`ContentSecurityPolicy` で差し替えられる（→ [library §4.3](../library/README.md#43-httpconfig-と-csp)）。
- クライアントに `frame_ancestors` を登録すると、そのクライアントの画面に限り `X-Frame-Options` を外し、CSP の `frame-ancestors` をその一覧にする（→ [§4.21](#画面の埋め込みframe_ancestors)）。
- CSP に `form-action` を入れない。同意後のクライアントへのリダイレクトを妨げるブラウザがあるためである。
- テンプレートの構造体は CSRF トークンの平文を持つので `Debug` を derive しない。

### 4.13 request id とメトリクス

- すべてのリクエストに `x-request-id` を付ける。受け取った値が 1〜128 文字の印字可能 ASCII ならそのまま使い、そうでなければ UUIDv7 を作る。応答にも付け、ログと監査の `request_id` と同じ値になる。
- ログの `path` にはクエリを含めない（`code` や `state` がログに出ないようにする）。
- メトリクスは `komainu_http_requests_total`（`method`、`route`、`status`）、`komainu_http_request_duration_seconds`（`method`、`route`）、`komainu_token_requests_total`（`grant_type` は `authorization_code`、`client_credentials`、`refresh_token`、`jwt_bearer`、`other`。`result`）、`komainu_authorization_requests_total`（`result`）、`komainu_login_attempts_total`（`result` は `success`、`invalid_credentials`、`error`）、`komainu_cleanup_runs_total`（`result` は `success`、`failure`）、`komainu_cleanup_deleted_total`（`kind` は削除した対象の種類）である。ラベルは件数の少ない値だけにする。
- フォームのボディは既定で 16 KiB までで、超えると `413` である。
- クライアント IP は、既定では接続元のアドレスを記録する。信頼するプロキシを設定したときだけ、直前の接続元がそのプロキシなら、運用者が選んだ `X-Forwarded-For` か `Forwarded` を右から辿って決める（→ [§4.25](#425-信頼するプロキシとクライアント-ip)）。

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
| `clients.allow_private_use_redirect_schemes` | `false` | プライベート URI スキームのリダイレクト URI を許すか。MCP の Communication Security に合わせて既定では拒否する（→ [§4.21](#リダイレクト-uri-の照合と登録)） |
| `clients.allow_public` | `false` | 公開クライアントを許すかどうか。PKCE を求める設計のため、既定では許さない |
| `[[scopes]]` | 空 | 定義したスコープ。クライアントの `allowed_scopes` はこの部分集合に限る。同意画面の説明も兼ねる |
| `cleanup.*` | §4.16 | 定期削除 |
| 時間を表す設定すべて | 上限 3153600000 秒（`*_days` は 36500 日） | 日時の計算の溢れを防ぐ共通の上限（→ [§4.21](#時間の設定の上限)） |

検証は最初の誤りで終了コード 2 になる。`*_secs` と `audit_retention_days` と `max_connections` は 1 以上、`server.listen` と `ops.listen` は読めて、同じでないこと、`[[scopes]]` は重複がなく説明が 1〜200 文字であることを確かめる。`database.url` は `Secret` で持ち、`Debug` に出ない。

### 4.18 管理 CLI

`komainu` は `serve`、`migrate`、`client`、`user` のサブコマンドを持つ（`issuer` と `client` の JWT アサーション関連のオプションは → [clients §4.11](../clients/README.md#411-jwt-アサーション)）。

- `client create` は、機密クライアントのとき ID とシークレットを標準出力に出し、`Store the client secret now. It cannot be shown again.` を標準エラー出力に出す。シークレットは作成と `rotate-secret` のときしか見られず、`show` と `list` には出ない。
- `client create` と `client update` の `--scope` と `--default-scope` は、スペース区切りの文字列で `allowed_scopes` と `default_scopes` を設定する。`client create` で省くと `allowed_scopes` と `default_scopes` は空になり、`client update` で省くと変えない。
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

認可コードグラントの PKCE（RFC 7636）と、`code_challenge` の再利用の検知を扱う。認可リクエストの検証全体の順序は [§4.2](#42-認可リクエストの検証)、認可コードの引換えの順序は [§4.6](#46-認可コードの引換え) にある。

#### PKCE の受け付け方

PKCE はすべてのクライアントで必須で、必須を外す設定はない。方式は `S256` だけを受け付ける。

認可エンドポイントは、`code_challenge` と `code_challenge_method` を次のとおり検査する。検査は `scope` の検査（`invalid_scope`）と `resource` の検査の後、認可リクエストを保存する前に行う。エラーは `invalid_request` で、`redirect_uri` が信頼できる段階なのでリダイレクトで返す。

| 条件 | `error_description` |
|---|---|
| `code_challenge` がない | `code_challenge is required` |
| `code_challenge_method` がない、`plain`、`s256` など `S256` 以外 | `code_challenge_method must be S256` |
| `code_challenge` が正規の base64url（パディングなし）で 32 バイトに戻らない（末尾の余りビットが 0 でないものを含む） | `code_challenge is malformed` |
| `code_challenge`、`code_challenge_method`、`code_verifier` が複数回現れる | `a parameter appears more than once` |

方式を省いた場合は、RFC 7636 §4.3 の既定値 `plain` とみなして拒否する（`S256` とはみなさない）。

認可リクエストと認可コードには `code_challenge`（43 文字）と方式だけを保存する。`code_verifier` は `Secret` で扱い、保存・ログ・監査に出さない。

トークンエンドポイント（`grant_type=authorization_code`）は、`code_verifier` を次のとおり扱う。

| 条件 | 結果 | コード |
|---|---|---|
| `code_verifier` がない | `400 invalid_grant` | 未使用のまま |
| 43〜128 文字の `[A-Za-z0-9-._~]` でない | `invalid_grant` | 未使用のまま |
| `base64url(sha256(code_verifier))` が保存した challenge と一致しない | `invalid_grant` | 状態を変えない |

`code` がないときは、`code_verifier` の検査より先に `invalid_request` にする（両方ないときも同じ）。値が空の `code_verifier=` は欠落と同じ扱いである（RFC 6749 §3.2）。欠落のエラー応答の `error_description` は、ほかの `invalid_grant` と同じ固定の英文で、メトリクス `komainu_token_requests_total` の `result` も `invalid_grant` に数える。`pre-authorized_code` グラントに `code_verifier` が付いていれば、ほかのグラントのパラメーターが混ざった要求として `invalid_request` である。

challenge の比較は時間定数で行う。`client_credentials` と `refresh_token` のグラントは `code_verifier` を読まない。ただし重複の検査はグラントの種類で分ける前に行うので、`code_verifier` が 2 回現れればどのグラントでも `invalid_request` になる。

引換えの検査の順序は、再利用の検知、クライアントの不一致、期限切れ、`redirect_uri` の不一致、PKCE の不一致である。PKCE の比較は再利用の検知より後なので、使用済みのコードに形式の正しい `code_verifier` を付けて送ると、検証が成功するかどうかによらず再利用として Grant を失効する（理由 `code_replay`、監査 `authorization_code.replay_detected` と `grant.revoked`）。

PKCE の検証に失敗しても、監査には残さない。ほかの `invalid_grant` と同じ扱いである（→ [§6](#6-未対応と今後) の #97）。

#### challenge の再利用の検知

認可リクエストを受け付ける最後の段階（`response_type`、`state`、`scope`、`resource`、`code_challenge` の検査がすべて通った後）で、同じ `client_id` と `code_challenge` を持つ認可コードがすでにあれば、`invalid_request`（`code_challenge was already used`）で拒否し、監査イベント `authorization.pkce_challenge_reused` を残す（結果は失敗、主体はクライアント。`code_challenge` の値は記録しない）。固定値の challenge を使い回すクライアントを見つけ、PKCE が認可コードの差し込みを防ぐ前提を守るためである（RFC 9700 §2.1.1）。

- 見る対象は認可コードの行（発行済み、引換え済みのどちらも。期限切れでも、削除前なら数える）。クライアントごとに判定するので、別のクライアントが同じ challenge を使ってもよい。
- 認可リクエストが存在するだけでは数えない。認可 URL を再読み込みしても拒否されないようにするためである。認可コードを発行する時点では再検査しないので、同じ challenge の 2 つの要求が並行して来れば、どちらもコードを得られる。
- 検知できる期間は認可コードの保持期間（`expires_at` に `cleanup.grace_secs`（既定 24 時間）を足した時点まで）である。削除済みのコードは数えない。
- 拒否は通常の認可エラーと同じ経路を通る。ログイン済みで検証済みのクライアントなら即座にリダイレクトし（監査を残すためここで作業単位を commit する）、そうでなければログイン後、または動的登録・CIMD のクライアントではエラーリダイレクトの確認画面（RFC 9700 §4.11.2）の後に返す。監査は `/authorize` の時点で 1 回だけ残す。
- 認可コードの表に `(client_id, code_challenge)` の索引を持つ。

### 4.21 クライアントが動く環境

クライアントが動く環境ごとの規則を扱う。リダイレクト URI の照合と登録の規則（RFC 8252、RFC 9700 §2.6、MCP の Communication Security）、リダイレクトの状態コード（RFC 9700 §4.12）、CORS とリフレッシュトークンの最大寿命（RFC 10017）、画面の埋め込み（RFC 9700 §4.16）、認可応答の `iss`（RFC 9207）、時間の設定の上限である。クライアントの登録内容の全体は [§4.9](#49-クライアントの登録内容) にある。

#### リダイレクト URI の照合と登録

**用語。** ループバック URI は、元の文字列が大文字小文字を区別せず `http://` で始まり（スキームが `http` で、`//` を書いてある）、`\` を含まず、`host()` が `localhost`・`127.0.0.1`・`[::1]` のいずれかで、元の文字列から切り出したホスト（`url` の解析結果ではない）を ASCII 小文字にしたものがそれと一致する URI である。`HTTP://LocalHost/cb` は含む。`url` が別表記から読み替えるもの（`127.1`、`2130706433`、`[0:0:0:0:0:0:0:1]`、`local%68ost`、全角）、`http:/localhost/cb`、`http:localhost/cb` は含まない。

- 照合は登録済みの文字列との完全一致である。ループバック URI だけは、元の文字列からポート部分を取り除いた文字列で照合する。登録側と要求側のどちらのポートも無視する。ポート以外（パス、クエリ、スキーム、ホスト）は完全一致のままで、`127.0.0.1`、`localhost`、`[::1]` の間の読み替えもしない。`https` のループバックは、ループバック URI に含めないので完全一致である。
- ポートを無視して受け付けても、リダイレクト先のホストが登録値のホストと変わることはない。`http://localhost:1@evil.com/cb` や `http://evil.com\@localhost/cb` を要求しても、`http://localhost/cb` の登録とは一致しない。
- 認可リクエストに `redirect_uri` を付けたときは、付けた URI（ポート付き）へリダイレクトする。トークンリクエストの `redirect_uri` は、認可リクエストで使った URI と完全一致でなければならない（`invalid_grant`）。ループバック URI を 1 つだけ登録したクライアントが `redirect_uri` を省いたときは、登録値そのもの（ポートなし）へリダイレクトする。
- `localhost` は RFC 8252 §8.3 が NOT RECOMMENDED とするが、MCP クライアントが広く使うので受け付ける。README は IP リテラル（`127.0.0.1`、`[::1]`）を勧める。
- ポートだけが違う URI を同じクライアントに複数登録すると、重複として拒否する。`http://127.0.0.1/cb` と `http://localhost/cb` は重複ではない。
- `http` で登録できるのは、ループバック URI で、かつ公開クライアントの場合だけである（RFC 9700 §2.6）。機密クライアントは、ループバックでも `http` を登録できず（`redirect_uri scheme or host is not allowed`）、`https` のループバック（`https://127.0.0.1:9000/cb`、`https://localhost:3000/callback`）を使う。
- 次の項目の設定が `true` のとき、公開クライアントのプライベート URI スキーム（RFC 8252 §7.1）は、`.` を含む逆ドメイン形式に限る（ネイティブアプリの規則。設定が `false` の間は、次の項目のとおりどのスキームも拒否する）。`myapp:/cb`、`javascript:`、`data:`、`file:` は拒否する。機密クライアントはスキームによらず `https` だけである。
- `[clients] allow_private_use_redirect_schemes`（既定 `false`、環境変数 `KOMAINU_CLIENTS__ALLOW_PRIVATE_USE_REDIRECT_SCHEMES`。ライブラリでは `ApplicationConfig::allow_private_use_redirect_schemes`）が `false` の間は、すべてのクライアントでプライベート URI スキームを拒否する。拒否する場所は、DCR の登録と更新（`POST /register`、`PUT /register/{client_id}`）、CIMD の文書の検証（初回の取得と取り直し）、管理者による登録と `redirect_uris` を変える更新、`/authorize`（登録済みのクライアントを含む）である。`/authorize` では、`redirect_uri` を信頼できないものとして `400` のエラー画面（`The redirect_uri scheme is not allowed by this server.`）にする。登録側のエラーは `private-use redirect_uri schemes are not allowed` である。`true` にすると RFC 8252 のネイティブアプリがプライベート URI スキームを使える。
- `/token` では独自にスキームを検証しない。認可コードは `/authorize` を通った要求にしか発行されないので、`/authorize` で拒否すれば足りる。クライアントごとの例外設定（クライアント単位の許可）は持たない。
- 設定を `false` に切り替えると、プライベート URI スキームを登録済みのクライアントに次の副作用がある（CHANGELOG の Breaking に書いてある。意図した動作で、防ぐ仕組みは置かない）。
  - CIMD のクライアント: 文書は `/authorize` と `/token` でキャッシュが切れると取り直され、同じ検証を通る。プライベート URI スキームを持つ文書は不正な文書として扱われ、そのクライアントのグラント（リフレッシュトークンを含む）がすべて取り消される。
  - DCR のクライアント: `PUT /register/{client_id}` は RFC 7592 に従って全項目を置き換え、`redirect_uris` を必ず送り直して検証を通る。そのため、プライベート URI スキームを登録済みのクライアントは、名前だけの変更でも `invalid_redirect_uri` で拒否される。
  - 管理者の更新は、`redirect_uris` を変えなければ検証しないので、ほかの項目変えられる。
- ループバックとスキームの規則（上の項目）に合わなくなった保存済みのクライアントは移行しない。読み込めて認可も動く（プライベート URI スキームは上の設定に従う）。規則に合わなくなったクライアントは、`client update` で何かを変えるときに全体を検証し直すため、URI を直すまで失敗する（`rotate-secret`、無効化、有効化は影響を受けない）。直し方は `komainu client update <id> --redirect-uri <新しい値>...`（全件を指定し直す）か、公開クライアントとして登録し直すことである。

#### リダイレクトの状態コード

認可の流れのリダイレクトは、GET の後も POST の後もすべて `303 See Other` である。RFC 9700 §4.12 は `307` を禁じて `303` を勧め、FAPI 2.0 Security Profile §5.3.2.2-11 は状態コードでリダイレクトするとき `303` を勧める。対象は `GET /authorize` と `POST /authorize`（ログイン画面へ、クライアントへ、リダイレクト可能なエラー）、`GET /authorize/resume`（ログイン画面へ、クライアントへ）、`POST /login` の成功（`/authorize/resume` へ）、`POST /authorize/decision` と `POST /authorize/error-redirect`（クライアントへ、セッション切れならログインへ）である。`302`、`307`、`308` は使わない。`Location` と `Set-Cookie` は状態コードによらず同じである。`redirect`（`authorize.rs`）が常に `303` を返し、ハンドラーは状態コードを選ばない。`GET /login` と `POST /logout` はリダイレクトしない（画面を返す）。すべてのクライアントに効き、FAPI モードのクライアントだけには限らない。ハンドラーは状態コードを選ばない（`302` や `307` を誤って返す余地をなくすため）。設定で `302` に戻す口は持たない。

#### 認可応答の `iss`

認可応答のリダイレクトには、成功（`code`、`state`、`iss`）とエラー（`error`、`error_description`、`state`、`iss`）のどちらにも、`iss`（`ApplicationConfig` の issuer）を最後に付ける（RFC 9207）。`redirect_uri` に元からあるクエリは保つ。リダイレクトしないエラー（HTML のエラー画面）には付けない。メタデータは常に `authorization_response_iss_parameter_supported: true` を返し、省く設定はない（対応すると宣言したら常に送るのが RFC 9207 の要求である）。応答モードは `query`、`query.jwt`、`jwt` である。署名した応答（JARM）では `iss` をクエリに置かず JWT の中だけに入れる（[core JARM](jarm.md#振る舞いの決定)）。

issuer は `ApplicationConfig::new(issuer)` で必須とし、空なら検証で拒否する。`AppState::new` は、認可の issuer と `HttpConfig` の `public_base_url`（末尾の `/` は除く）が文字列として違えば `IssuerMismatch` で失敗する。ファサードの `KomainuBuilder` は、`http` 機能があれば `public_base_url` を issuer にした `ApplicationConfig` を既定にし、なければ `MissingApplicationConfig` で失敗する。

#### ブラウザベースのアプリ（CORS）

`POST /token`、`POST /revoke`、`POST /par` に CORS を返す。返すのは、クライアントごとの `allowed_origins`（公開クライアントだけが最大 10 件持つ）に含まれる Origin からの要求に限る。

- Origin は `scheme://host[:port]` で、パス、クエリ、フラグメント、末尾の `/`、ユーザー情報を含まない。スキームとホストは小文字に正規化する。既定ポート（`https` の 443 など）の明示、ゼロ始まりやポート 0、`null`、`*`、空文字、ループバック以外の `http` は登録できない。件数は 0〜10、正規化後の重複は不可で、機密クライアントに 1 つでも登録するとエラーになる。
- 要求に `Origin` があり、`client_id` がその Origin を登録した有効な公開クライアントを指すときだけ、`Access-Control-Allow-Origin: <Origin>` を成功とエラーの両方の応答に付ける。そうでない要求（未登録の Origin、`client_id` のない要求、機密クライアント、存在しない・無効なクライアント、解析できない `Origin`）は処理を変えず、ヘッダーを付けない。
- `Origin` が有効なら、許可の有無によらず `Vary: Origin` を付ける。`*` は `/token`、`/revoke`、`/par` で返さず、`Access-Control-Allow-Credentials` も返さない（Cookie を使わない）。
- `OPTIONS /token`、`OPTIONS /revoke`、`OPTIONS /par` は、解析できる `Origin` があれば、DB を引かずに `204` と `Access-Control-Allow-Origin`、`Access-Control-Allow-Methods: POST`、`Access-Control-Allow-Headers: Content-Type`、`Access-Control-Max-Age: 600`、`Vary: Origin` を返す。`Origin` がない、または解析できなければ、CORS ヘッダーなしの `204` である。
- メタデータと JWKS の CORS は `Access-Control-Allow-Origin: *` である。`/authorize`、ログイン、同意の画面には付けない（ブラウザの遷移で使い、`fetch` では呼ばない）。
- CLI は `--allowed-origin`（繰り返し可。`update` では全件を置き換える）と `--clear-allowed-origins` を持つ。

#### リフレッシュトークンの最大寿命

`oauth.refresh_token_max_lifetime_secs`（既定は上限なし）を設定すると、リフレッシュトークンの `expires_at` は、発行時刻に `refresh_token_ttl` を足した時刻と、Grant の作成時刻に最大寿命を足した時刻の早いほうになる。ローテーションを続けても、Grant の作成時刻に最大寿命を足した時刻を超えない（RFC 10017 §6.3.2.3）。ローテーションしないトークンも、発行時にこの上限で期限が決まる。上限を過ぎた Grant に対する `refresh_token` グラントは `invalid_grant` で、DB は何も変えない（既存の期限切れと同じ扱い）。ブラウザにリフレッシュトークンを置く構成では、この設定を勧める。値は正でなければならず、`0` 以下は設定の検証で拒否する。最大寿命はすべてのクライアントに効く。

#### 画面の埋め込み（`frame_ancestors`）

既定では、画面（HTML）の応答は埋め込みを禁じる（[§4.12](#412-画面とセキュリティヘッダー)）。クライアントに `frame_ancestors`（Origin の一覧、0〜10 件、重複なし）を登録すると、そのクライアントの**ログイン画面と同意画面**に限り、`X-Frame-Options` を付けず、CSP の `frame-ancestors` をその一覧（登録した順、空白区切り）にする（RFC 9700 §4.16）。カスタムの CSP を設定していても同じである。

- 管理者が登録したクライアントだけが持てる。DCR と CIMD のクライアントが指定すると `frame_ancestors are only allowed for clients registered by an administrator` で拒否する（RFC 9700 §4.16 は、埋め込みを許す Origin を管理者が設定すると書いている）。
- エラー画面、ログアウト完了、エラーリダイレクトの確認画面は、常に埋め込みを禁じる。
- CLI は `--frame-ancestor`（繰り返し可）と `--clear-frame-ancestors`（ほかの指定と同時に使えない）を持ち、`client show`（テキストと JSON）と `client list`（JSON）に出す。`--clear-frame-ancestors` は `client update` だけのオプションである。
- 残る危険がある。許可した Origin のページはクリックジャッキングを仕掛けられる。CSP2 に対応しないブラウザは、`X-Frame-Options` を外すと任意の Origin の埋め込みを許してしまう。Cookie が `SameSite=Lax` なので、動くのは同一サイトの親だけで、別サイトの親ではログインや CSRF の確認が壊れる。Origin が同一サイトかどうかの検査は、Public Suffix List が要るので行わない。`self` とワイルドカードは使えず、完全な Origin だけである。

#### 時間の設定の上限

時間を表す設定（TTL、猶予、保持期間、鍵の期間など）は、すべて共通の上限 100 年（`ApplicationConfig::MAX_DURATION`、`*_secs` で 3153600000、`*_days` で 36500）を超えられない。極端な値が日時の足し算・引き算を溢れさせて panic するのを防ぐためである。

- サーバーの設定の読み込みと、`ApplicationConfig::validate`（ライブラリ）のどちらでも検査する。サーバーでは `<設定名> must be 3153600000 or less`（日の設定は `36500 or less`）、ライブラリでは `ApplicationConfigError` の上限超過のエラーになる。`signing.rotation_interval_secs` は既存の検査で上限が決まるので足さない。
- 上限をすり抜けた値（たとえばライブラリに `Duration::MAX` を渡したとき）でも panic しないよう、設定値から期限を求める計算は飽和させ、`MaintenanceService::purge_expired` の引き算は checked にして、溢れたらその削除を飛ばす。
- 未使用クライアントの TTL（`registration.unused_client_ttl_secs`、`client_metadata_document.unused_client_ttl_secs`）の `0` は通る。
- 負の `Duration` は弾かない（ライブラリから渡した場合の振る舞いは変えない。意図して見送った）。上限は設定ごとに変えない。

### 4.22 Pushed Authorization Requests（RFC 9126）

クライアントが認可要求を `POST /par` へ先に送り、返された `request_uri` で `/authorize` を呼ぶ。`/par` と `/authorize` は同じ検証を通り、`request_uri` は認可の完了（認可コードの発行か拒否）で使い切る。クライアントごと、またはサーバー全体で PAR を必須にできる（FAPI モードのクライアントは必須で、`redirect_uri` も必須になる。[fapi2.md](../clients/fapi2.md#制約の一覧)）。クライアント認証、保存、一回限りの強制、必須化、RFC より厳しくしている点は [par.md](par.md#振る舞いの決定) にある。`DPoP` ヘッダーの Proof（RFC 9449 §10.1）の検証は [par.md](par.md#par-の-dpop-proof) にある。

### 4.23 Rich Authorization Requests（RFC 9396）

認可要求とトークン要求で `authorization_details` を受け付ける。`type` ごとの検証と包含の判定は port `AuthorizationDetailsPolicy` に任せ、付与した内容を同意画面、トークン応答、JWT アクセストークン、Introspection に載せる。検査の手順、エラー、同意、トークン要求の絞り込みは [rar.md](rar.md#振る舞いの決定) にある。JWT と Introspection への反映は [tokens §4.10](../tokens/README.md#410-authorization_detailsrfc-9396) が書く。VC の発行で使う `openid_credential` の型は、この port の上に載り、`CredentialDatasets` を渡したときだけ有効になる（→ [credential-issuer の認可サーバー側](../credential-issuer/authorization-server.md#openid_credential-の検査)）。

### 4.24 ソケットの引き継ぎ

`komainu serve` は、systemd のソケット起動などで渡されたソケットを受け取って待ち受けられる。環境変数 `LISTEN_FDS` と `LISTEN_PID` で渡され、`listenfd` が読む。

| 環境 | 振る舞い |
|---|---|
| ソケットがない（`LISTEN_FDS` が未設定、`0`、数値として読めない値。`LISTEN_PID` があって自分の PID でない場合も） | `server.listen` と `ops.listen` に bind する。`listenfd` の振る舞いで、systemd の取り決めでも `0` はソケットなしである |
| ソケットが 1 つ以上あり、2 つの TCP listener（既定では fd 3 がメイン、fd 4 が ops。先頭の fd は `LISTEN_FDS_FIRST_FD` で変えられる） | 渡されたソケットで待ち受ける。bind しない。`server.listen` と `ops.listen` の値は設定の検査だけに使い、待ち受けには使わない |
| ソケットがあるが、2 つの TCP listener でない | 起動に失敗し、終了コード 1。ログと標準エラー出力に `inherited sockets: expected 2 TCP listeners (main, ops)` を出す |

- `listenfd` が確かめるのはソケットの種類とアドレスファミリーだけで、`listen()` 済みかは見ない。渡されたソケットの検査は、DB への接続とマイグレーションの後に行う。そのため、`serve --migrate` では、fd の並びが間違っていても、マイグレーションは済んでから失敗する。
- `listenfd` は、`LISTEN_FDS` が数値として読めたとき `LISTEN_FDS` と `LISTEN_PID` を環境から取り除くので、ランタイムがスレッドを起こす前に読む。
- 起動ログ `komainu started` の `listen` と `ops_listen` は、実際に待ち受けている `local_addr`（`:0` の設定でも実ポートが出る）になる。フィールド `inherited` は、渡されたソケットで待ち受けているかを示す。
- server は SIGTERM と SIGINT での停止に `tokio::signal::unix` を無条件に使っていて、Unix 以外ではもともとビルドできない。ソケットの引き継ぎも `#[cfg(unix)]` で分けず、Unix 以外は対象にしない。
- server のテスト（`crates/server/tests/`）は、起動を伴うものすべてで、親が 2 つの listener を bind したまま子に渡し（`command-fds` で fd 3 と fd 4 に渡し、`LISTEN_FDS=2`）、`komainu serve` に引き継がせる。テスト自身が起動する場合も、プロセス内で待ち受ける場合も、同じ listener を使う。起動しないテストが設定の値のためだけにアドレスを使うときも、衝突しないアドレスを使う。

### 4.25 信頼するプロキシとクライアント IP

komainu は TLS を終端せず、リバースプロキシの後ろに置く。既定では接続元のアドレスを監査の `client_ip` に記録する。信頼するプロキシの CIDR を設定したときだけ、直前の接続元がそのプロキシなら、選んだ 1 つのヘッダー（`X-Forwarded-For` か `Forwarded`）を右から辿ってクライアント IP を決める。同じ設定で、TLS を終端するプロキシから RFC 9440 の `Client-Cert` と `Client-Cert-Chain` を受け取る（mTLS）。設定、辿り方、証明書の受け取りの規則、運用者の責任は [proxy.md](proxy.md#振る舞いの決定) にある。

### 4.26 署名付きリクエスト（JAR、RFC 9101）

`POST /par` で、署名付きのリクエストオブジェクト（`request`）を検証して、クレームから認可要求を組み立てる。`/authorize` に直接来た `request` は `request_not_supported` で拒み、外部 URL の `request_uri` は受けない。クライアント属性とサーバー全体の設定で必須にできる。検証の順序とエラー、鍵の扱い、必須化は [jar.md](jar.md#振る舞いの決定) にある。

### 4.27 署名した認可応答（JARM）

`response_mode=jwt`（`query.jwt`）の認可応答を、AS の署名鍵で署名した JWT にして、`response` パラメータ 1 つで返す。クライアントの `response_modes` で必須にでき、署名できない設定は登録時に拒む。`response_mode` の検証、届け方の決定、署名の失敗の扱いは [jarm.md](jarm.md#振る舞いの決定) にある。

## 5. 設計判断の記録

### 層と依存

- 決めたこと: `komainu-domain`、`komainu-application`、アダプターの 3 層に分け、リポジトリの port は komainu で定義する。`ddd-toolkit` はドメインだけが使う。
- 理由: 自作ライブラリの破壊的変更を 1 層に閉じ込める。アプリケーション層を `tokio` から切り離すと、組み込み利用者がランタイムと DB を選べる。
- 却下した案: アプリケーション層でも `ddd-toolkit` のリポジトリ trait を使う案。破壊的変更が全体に及ぶ。
- 出どころ: PR #1

### 技術の選定

- 決めたこと: HTTP は `axum` と `tower-http`、DB は `sqlx`（マイグレーションを同梱）、画面は `askama`、パスワードは `argon2`（Argon2id）、トークンのハッシュは `sha2`（SHA-256）、時刻は `time`、ID は `uuid`（UUIDv7）、設定は `figment`（TOML と環境変数）、CLI は `clap`、メトリクスは `metrics` と `metrics-exporter-prometheus`、DB テストは `testcontainers`（非公開の crate `komainu-test-support` が共有のコンテナを用意する）、エラーは `thiserror`（`anyhow` は `run()` と CLI の最上位だけ）。
- 理由: `axum` は `tokio` と親和性が高く組み込みやすい。`askama` はコンパイル時に検査され、自動でエスケープする。トークンは十分に長い乱数なので、遅いハッシュは要らず、リクエストごとのコストを避けるため SHA-256 にする。UUIDv7 は時刻順で索引に効く。`metrics` は記録と出力が分かれていて組み込みやすい。DB のテストは、原子性を確かめるため本物の PostgreSQL を使う。コンテナは 1 つを全テストで使い回し（テストが終わっても止めない。片付けは `docker rm -f -v komainu-test-postgres-16-v1`）、テストごとに空の DB を作って、終わりに `DROP DATABASE ... WITH (FORCE)` で消す。テストごとにコンテナを起動する形は、並列数を上げると起動の負荷が重なるので採らない。
- 却下した案: `actix-web`、`diesel`・`sea-orm`、`tera`、`bcrypt`（OWASP が Argon2id を推奨）、`chrono`（`sqlx` との相性）、ULID、`config-rs`、`prometheus` crate、共有 DB でのテスト（共有するのはコンテナだけで、DB はテストごとに分ける）、ライブラリ crate での `anyhow`。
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

### PKCE をすべてのクライアントで必須にし、`S256` だけにする

- 決めたこと: 機密クライアントを含むすべてのクライアントで PKCE を必須にし、`plain` を受け付けない。必須を外す設定も、クライアントごとの設定も用意しない。`code_challenge_method` を省いたときは `plain` とみなして拒否する。
- 理由: OAuth 2.1 ドラフト §7.5.1 と RFC 9700 §2.1.1 が PKCE を省いてよいとするのは、OpenID Connect の `nonce` で認可コードの差し込みを防いでいる機密クライアントだけである。komainu は OIDC に対応していないので、この例外は当てはまらない。設定を変えなくても OAuth 2.1 と同じ水準の保護が最初から有効になる。
- 却下した案: `plain` 方式の許可、PKCE を任意にする設定、クライアントごとの設定。
- 出どころ: PR #21（PKCE の設計）
- 置き換える予定（#142、未実装）: 既定は必須のまま、管理者が機密クライアントごとに `required`・`nonce`・`optional` を選べるようになる。`S256` だけなのは変わらない（[PKCE の要否](../changes/oidc-groundwork/pkce.md)）

### `code_verifier` の欠落と形式の誤りを、コードを探す前に弾く

- 決めたこと: `code_verifier` がない、または形式が正しくないときは、認可コードを探す前に拒否する。どちらも `invalid_grant` を返し、コードの状態は変えない。
- 理由: 再利用の検知は Grant を失効させる。コードを盗んだだけで `code_verifier` を知らない者が、コードの再送で正規の Grant を失効させられるようでは、PKCE が防ぎたい攻撃者に DoS の手段を与える。形式の正しい検証子を持つ要求だけを再利用の検知に進ませる。欠落も `invalid_grant` にするのは、PKCE の失敗（欠落、形式の誤り、不一致）のエラーをそろえるためと、FAPI 2.0 の適合テスト `fapi2-security-profile-final-ensure-pkce-code-verifier-required` が `invalid_grant` を期待するため（RFC 6749 §5.2 は `invalid_request` だが、RFC 7636 §4.6 の検証の失敗とみなす）。
- 却下した案: コードの検索を先にして、再利用の検知を最初に行う。
- 出どころ: PR #21。欠落時のエラーを `invalid_grant` にしたのは #39
- 置き換える予定（#142、未実装）: `required` 以外のクライアントでは、`code_verifier` の欠落は、コードを読んで challenge の有無を見てから決めるようになる（[PKCE の要否](../changes/oidc-groundwork/pkce.md)）

### challenge を持たない認可リクエストと認可コードを持たない

- 決めたこと: 認可リクエストと認可コードの challenge の列は必須で、challenge を持たない行は保存しない。
- 理由: challenge を持たない行は、PKCE が必須の流れでは使えない。
- 影響: challenge の再利用の検知は、challenge を保存した認可コードの間でだけ効く。
- 出どころ: PR #21
- 置き換える予定（#142、未実装）: `required` 以外のクライアントでは、challenge のない行も保存するようになる（[PKCE の要否](../changes/oidc-groundwork/pkce.md)）

### challenge の再利用の検知に既存の認可コードの表を使う

- 決めたこと: 専用の表を作らず、認可コードの表に `(client_id, code_challenge)` の索引を足して検知する。判定は認可コードの発行の有無で行う。
- 理由: 専用の表は保持期間の設定と掃除を新たに持つことになる。認可コードの表なら、保持期間も掃除も既存のものを使える。
- 却下した案: 警告だけにして拒否しないモード、拒否の有無を切り替える設定、メトリクスでの検知（`komainu_authorization_requests_total` の `result` は応答の形のラベルで、理由を表さない）、認可リクエストの存在で判定する案（再読み込みを拒否してしまう）。
- 出どころ: #57、PR #86

### ループバックのポートを無視し、それ以外を厳密にする

- 決めたこと: ループバック URI のポートだけを無視して照合し、ループバック以外は完全一致にする。ループバック URI の判定は、`url` の読み替えを受けない素直な表記に限る。
- 理由: ネイティブアプリは OS から空きポートをもらって待ち受けるので、登録時にポートを決められない（RFC 8252 §7.3、§8.4）。一方で、ホスト部分の別表記（`127.1`、`local%68ost`、`\` を使った `@` の隠し方）を許すと、`url` の解釈と登録値の照合がずれて、ほかのホストへのリダイレクトを許しかねない。
- 却下した案: `https` のループバックのポート無視（完全一致にする）。ループバックのホスト間の読み替え（`127.0.0.1` で登録して `localhost` で要求するなど）。`127.0.0.0/8` の他のアドレスと別表記のループバック扱い。Claimed HTTPS スキーム（§7.2）専用の処理（通常の `https` の完全一致で足りる）。
- 出どころ: #28（RFC 8252）、PR #54

### 機密クライアントの `http` を拒否する

- 決めたこと: 機密クライアントのリダイレクト URI は、ループバックでも `https` だけにする。
- 理由: RFC 9700 §2.6 が、リダイレクト URI に `http` を許すのを、公開クライアントのループバックに限っている。
- 却下した案: 既存の保存済みクライアントの DB 移行（管理者が CLI で直す）。
- 影響: 破壊的変更である。例と手引きは機密クライアントに `https` のリダイレクト URI（`https://127.0.0.1:9000/cb` など）を使い、ループバックの `http` は公開クライアントだけだと書く。
- 出どころ: #28（RFC 9700）、PR #58

### 認可の流れのリダイレクトは `303` を返す

- 決めたこと: `redirect`（`authorize.rs`）が常に `303` を返し、ハンドラーは状態コードを選ばない。
- 理由: RFC 9700 §4.12 が `307` を禁じ `303` を勧めており、POST の本文（資格情報）の再送を避けられる。FAPI 2.0 Security Profile §5.3.2.2-11 も、状態コードでリダイレクトするとき `303` を勧める。
- 却下した案: ミドルウェアで `302` を `303` に書き換える（隠れた変更になり、意図しない応答まで変える）。GET の後だけ `302` を残す（FAPI 2.0 の SHOULD に合わず、ブラウザの動きは同じなので残す理由がない）。
- 経緯: 初めは POST の後だけ `303` で、ハンドラーが `ScreenCtx` に状態コードを載せて渡していた（PR #58）。#269 ですべて `303` にし、状態コードを渡す仕組みを消した。
- 出どころ: #28（RFC 9700）、PR #58、#269

### プライベート URI スキームを既定で拒否する

- 決めたこと: `allow_private_use_redirect_schemes` を既定 `false` にして、DCR・CIMD・管理者の登録・`/authorize` のすべてで拒否する。`true` にすれば RFC 8252 のプライベート URI スキームを使える。
- 理由: MCP Authorization 仕様（2026-07-28）の Communication Security は、すべてのリダイレクト URI を `localhost` か HTTPS に限っている（MUST）。既定のままで MCP の MUST を満たし、MCP 以外のネイティブアプリを動かしたい運用者だけが設定で許す。登録の拒否だけでは、すでに登録済みのクライアントが残るので、`/authorize` でも拒否する。
- 却下した案: 公開クライアントの `.` 必須の検査だけにとどめる（MCP の MUST を満たさない）。
- 出どころ: #103、PR #122

### 公開クライアントのプライベート URI スキームに `.` を必須にする

- 決めたこと: 公開クライアントのプライベート URI スキームは逆ドメイン形式（`.` を含む）に限る。
- 理由: RFC 8252 §7.1 と §8.4。`javascript:` や `data:`、`file:` のような危険なスキームを誤って登録できないようにする。
- 出どころ: #28（RFC 8252）、PR #54

### CORS の許可 Origin をクライアントごとの登録にする

- 決めたこと: クライアントごとの `allowed_origins` で許可 Origin を決め、CORS は自前の小さな関数（`cors.rs`）で付ける。許可しない要求は、処理を変えずに CORS ヘッダーだけを付けない。プリフライトは、解析できる Origin なら何でも許す。
- 理由: 運用者が明示した Origin だけに絞れ、リダイレクト URI と Origin が違う構成（別ドメインのコールバック）にも対応できる。静的な設定の `tower-http` の `CorsLayer` は、要求本文の `client_id` を見て判定できないので使えない。プリフライトには本文がなく `client_id` が分からないので、実際の要求で判定する。許可しない Origin のページは応答を読めないので、それで足りる（RFC 10017 §6.3.3.4 の方式）。CORS はブラウザが応答を読めるかどうかを決めるだけで、非ブラウザの要求の拒否にはならない。拒否しないので、`Origin` を送る非ブラウザのクライアント（Electron など）を壊さない。
- 却下した案: リダイレクト URI の Origin から導く（暗黙で、`http://localhost` のネイティブアプリ用 URI まで許してしまう）。プリフライトで全クライアントの許可 Origin を引く（DB を毎回引き、粒度が粗い）。許可しない要求を 403 で拒否する。
- やらないこと: 機密クライアントの CORS（BFF はサーバーから呼ぶので要らない）。CORS を付けるのは `POST /token`、`POST /revoke`、`POST /par` とそのプリフライトだけで（`crates/http/src/lib.rs` のルート）、動的クライアント登録（`/register`）と Introspection（`/introspect`）には付けない。
- 出どころ: #28（RFC 10017）、PR #60

### リフレッシュトークンは、送信者制約がなければローテーションし、最大寿命を足す

- 決めたこと: 送信者制約のあるトークンはローテーションせず、期限を延ばさない。送信者制約のないトークン（DPoP なしの公開クライアント）はローテーションする。最大寿命（既定は無制限）はどちらにも効く。
- 理由: RFC 10017 §6.3.2.3 の「ローテーションか送信者制約」と「最大寿命か無操作期限」を最小の変更で両方満たせる（無操作期限は既存の `refresh_token_ttl`）。FAPI 2.0 Security Profile §5.3.2.1 の 9 項は、例外的な場合を除いてローテーションを禁じ、HAIP 1.0 §4 は FAPI 2.0 への準拠を求める。送信者制約のあるトークンの期限を延ばさないのは、漏れたトークンを使い続けて期限を延ばせないようにし、期限を発行時に決まって分かりやすくするためである。
- 却下した案: 公開クライアントだけ別の TTL にする（§6.3.2.3 の MAY で、設定が増えるので後回し）。ローテーションしないトークンの期限を使うたびに延ばす（ローテーションしないトークンが際限なく生き続ける）。設定でローテーションの有無を切り替える（必要になったら別の Issue で足す）。ローテーションしつつ旧トークンでの再試行を一定時間認める方式（FAPI 2.0 Security Profile §5.3.2.1 NOTE 1。送信者制約のない公開クライアントは FAPI の対象外なので、今のまま即時に再利用を検知する）。
- 出どころ: #28（RFC 10017）、PR #60、#200

### 画面の埋め込みを許すクライアントを、管理者の登録に限る

- 決めたこと: `frame_ancestors` は管理者が登録したクライアントだけが持てる。ヘッダーは `X-Frame-Options` を付けず、CSP の `frame-ancestors` だけにする。ヘッダーの組み立ては、ハンドラーが応答の拡張に `FrameAncestors` を載せ、`security_headers` ミドルウェアが読む形にする。
- 理由: `X-Frame-Options` は複数の Origin を表せず、`ALLOW-FROM` は廃止されている。ヘッダーのロジックをミドルウェアに集めると、`ScreenRenderer` を差し替えても動く。RFC 9700 §4.16 は埋め込みを許す Origin を管理者が設定すると書くので、DCR と CIMD のクライアントは対象にしない。
- 却下した案: DCR と CIMD のクライアントの `frame_ancestors`。Origin が同一サイトかどうかの検査（Public Suffix List が要る）。`self` とワイルドカード。エラー画面・ログアウト完了・確認画面の埋め込み。
- 出どころ: #56、PR #86

### 認可応答の `iss` はアプリケーション層で付け、issuer を型で必須にする

- 決めたこと: `iss` はアプリケーション層でリダイレクト先の組み立てと同時に付ける。`ApplicationConfig` の issuer は必須の `String` で、`Default` を持たない。issuer と `public_base_url` の食い違いは `AppState::new` で検出する。メタデータの宣言は真偽値の項目にする。
- 理由: リダイレクト先の組み立てはアプリケーション層にあり、http で書き換えると 2 か所に分かれる。必須にしておけば、`Default` と検証の組み合わせで空の issuer を後から弾くより、渡し忘れを型で防げる。食い違いは、ファサード以外の組み立て方でも起こりうるので `AppState::new` で見る。RFC 9207 は、対応を宣言したら常に送ることを求めるので、省く設定は用意しない。
- 却下した案: http での書き換え。`Default` と検証による issuer の既定。issuer を `ApplicationConfig` から外す案。ファサードだけでの食い違いの検査。メタデータで `ApplicationConfig` の issuer を優先する案。
- 影響: `private_key_jwt` と jwt-bearer は、`disabled_auth_methods` と `disabled_grant_types` で無効にしない限り常に有効になる（issuer が常にあるため）。
- 出どころ: #28（RFC 9207）、PR #52

### 時間の設定に共通の上限を設ける

- 決めたこと: すべての時間の設定に共通の上限 100 年を設け、読み込みと検証の両方で弾き、そのうえで計算も飽和・checked にする。
- 理由: #76 の未使用クライアントの掃除（`now - unused_client_ttl`）と同じ形の panic が、トークンの発行、掃除の猶予、監査ログの保持期間、署名鍵のローテーションにもあった。`cleanup.audit_retention_days` は起動時の配線で `Duration::days(i64::MAX)` が panic する。入口で弾くだけでは、ライブラリに `time::Duration` を直接渡す利用者を守れない。
- 却下した案: 設定ごとに別々の上限。負の `Duration` を弾くこと。設定値を使わない日時の計算（クライアントメタデータの取得キャッシュの期限など、すでに 24 時間以内に丸めている）と、std の `Duration` を使う tokio のタイマーの変更（サーバー側の上限で足りる）。
- 出どころ: #76、PR #81

### PAR の判断の記録

PAR の判断（生のパラメータを保存して再検証する、サービスの置き場所、一回限りを認可の完了時に強制する）は [par.md](par.md#設計判断の記録) にある。

### RAR の判断の記録

RAR の判断（`type` ごとの検証の port、絞り込みの `contains`、`jsonb` での保存、`locations` を同意の記憶に入れない）は [rar.md](rar.md#設計判断の記録) にある。

### ソケットの引き継ぎに `listenfd` を使い、テストは親が bind したソケットを渡す

- 決めたこと: `komainu serve` は `listenfd` でソケットを引き継げるようにし、server のテストは `command-fds` で、親が bind したままのソケットを子に渡す。
- 理由: テストが空きポートを探して閉じ、子が bind し直すまでの間に別のプロセスがそのポートを取る競合をなくす。設定の `public_base_url` にはポートが要るので、書く時点でポートが決まっている必要もある。どちらの crate も `unsafe` を中に閉じるので、ワークスペースの `unsafe_code = "forbid"` を保てる。systemd のソケット起動にもそのまま使える。
- 却下した案: `:0` で bind して実アドレスを出す（テストの設定にポートが要り、書く時点で分からない）。起動に失敗したら再試行する（競合の窓が残る）。nextest で直列化する（遅く、`cargo test` では効かない）。
- 出どころ: #213、PR #216

### server の設定を節ごとのファイルに分ける

- 決めたこと: `crates/server/src/config/` は、節ごと（全般、`[oauth]`、クライアント関連、メタデータ、Credential Issuer）のファイルと、節ごとのテストに分かれている。Credential Issuer の組み込みも 1 つのモジュールにまとめている。`komainu_server::config` の公開項目のパスは変えない。
- 理由: ファイルが大きく、読む単位が節と合わない。分けても公開 API は変わらない。`[oauth]` の値の解釈は `config/oauth.rs` にまとめる。`access_token_parts`（`[registration]` と `[client_metadata_document]` の `access_token_format` と `access_token_signing_alg` を解釈する）は `config/clients.rs` だけが使うが、`config/oauth.rs` に置いたまま動かさない。
- 却下した案: なし。
- 出どころ: #213、PR #216

### 信頼するプロキシの判断の記録

信頼するプロキシとクライアント IP の判断（ヘッダーを 1 つ選ぶ、右から辿る、解析を `komainu-resource-server` に置く、証明書の受け取りのオプトインと信頼の範囲、連鎖の検証を komainu が行う、RFC 9440 の形式だけを受け取る、`sfv` による読み取り）は [proxy.md](proxy.md#設計判断の記録) にある。

### JAR の判断の記録

JAR の判断（`/par` だけで受ける、鍵の取得を application のサービスに置く、作業単位を開かずに取得して読み直す、クレームだけを使う、属性を自動で外さない、属性の変更の窓）は [jar.md](jar.md#設計判断の記録) にある。

### JARM の判断の記録

JARM の判断（エラーも署名して届け方を早く決める、署名の可否を登録時と要求時の両方で見る、署名をコミットの前に行う、届け方を保存する、既定のアルゴリズムを入口ごとに分ける、`iss` を JWT の中だけに置く）は [jarm.md](jarm.md#設計判断の記録) にある。

## 6. 未対応と今後

| 内容 | Issue |
|---|---|
| クライアントシークレットのローテーションに猶予期間を置く。今は旧シークレットが即座に無効になる | #93 |
| 監査ログを外部（SIEM、outbox）へ出力する。今は DB の `audit_events` だけで、`ddd-toolkit` の outbox が試験的なため見送っている | #94 |
| CSRF の Cookie が 1 つなので、同じブラウザで認可を並行して始めると先のタブが失敗する | #95 |
| パスワードの変更で、既存のログインセッションと Grant を失効しない。ログアウト時の失効と、リフレッシュトークンとログインセッションの連動（RFC 10017 §6.3.2.3 の SHOULD）も今はなく、一緒に扱う | #2 |
| 認可エンドポイントの `StoreError` を、リダイレクトの `server_error` ではなく `500` のエラー画面にしている | #96 |
| `ddd-toolkit` の次の破壊的変更の版が出たときの追従方針を決める（今は crates.io の 0.5） | #139 |
| OIDC の IdP 連携を同梱する。認証 port はリダイレクト型に広げず、SAML は保留する。方針は決まっていて、まだ実装していない（[IdP 連携](../changes/oidc-groundwork/identity-provider.md)） | #140 |
| 管理用の REST API と画面を用意するかを決める | #141 |
| PKCE の検証に失敗したことを監査に残すかを決める | #97 |
| PKCE の要否を、管理者が機密クライアントごとに `required`（既定）・`nonce`・`optional` から選べるようにする。方針は決まっていて、まだ実装していない（今はすべてのクライアントに PKCE を求める。[PKCE の要否](../changes/oidc-groundwork/pkce.md)） | #142 |
| 公開クライアントと機密クライアントで別のリフレッシュトークンの方針を持たせるかを決める（RFC 10017 §6.3.2.3 の MAY。ローテーションの有無は送信者制約で分かれたが、TTL と最大寿命は全クライアント共通） | #143 |
| `authorization_details` の `type` ごとの中身の検査を、設定で有効にできるようにする。今は共通フィールドだけを検査し、`type` ごとの検査は `AuthorizationDetailsPolicy` の実装だけが行う（RFC 9396 §5） | #172 |
| `/par` の検証の失敗を監査に残すかを決める。今は成功と、クライアント認証の失敗、PKCE の challenge の再利用だけを残す | #219 |
| 管理者が CLI で DCR・CIMD のクライアントに設定した `require_pushed_authorization_requests` が、クライアント自身の更新や文書の再取得で書き戻される。管理者の設定を維持するかを決める | #220 |
| `/authorize` の `request`（値渡しの JAR）を受けるかを決める。今は `request_not_supported` で拒み、署名付きのリクエストオブジェクトは `/par` だけで受ける（RFC 9101 §5。[jar.md](jar.md#やらないこと)） | #292 |
| 外部 URL の `request_uri`（参照渡しの JAR）を受けるかを決める。取得と SSRF 対策が要る。今は `/par` が出した URN だけを受ける（RFC 9101 §5.2。[jar.md](jar.md#やらないこと)） | #293 |
| JWE で暗号化したリクエストオブジェクトと `request_object_encryption_*` のメタデータに対応するかを決める（RFC 9101 §6.1。[jar.md](jar.md#やらないこと)） | #294 |
| クライアントメタデータ `request_object_signing_alg` で、クライアントごとにリクエストオブジェクトの `alg` を指定できるようにするかを決める（[jar.md](jar.md#やらないこと)） | #295 |
| 暗号化した認可応答（JARM §2.2 の Nested JWT）と `authorization_encrypted_response_*` に対応するかを決める（[jarm.md](jarm.md#やらないこと)） | #296 |
| サーバー全体で JARM を必須にする設定を足すかを決める。今はクライアントの `response_modes` だけで必須にする（[jarm.md](jarm.md#やらないこと)） | #297 |
| ログの span（`http_request`）と `request finished` に `client_ip` を足すかを決める（[proxy.md](proxy.md#やらないこと)） | #298 |
| Credential Issuer のルートでクライアント IP を決めて使うかを決める。今はそのルートはクライアント IP を決めるミドルウェアを通らない（[proxy.md](proxy.md#やらないこと)） | #299 |
| `Komainu` や `AppState` から、`HttpConfig`、`TrustedProxies`、クライアント IP の判定の結果を取り出す公開 API を用意するかを決める（[proxy.md](proxy.md#やらないこと)） | #300 |
