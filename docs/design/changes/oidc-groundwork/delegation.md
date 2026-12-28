# ログインと同意の委譲 API

- 責務: ログインと同意の画面を別プロセスのアプリに任せ、結果を受け取る。トークンの発行と、クライアントやユーザーの管理はしない
- 配置: `crates/application/src/delegation`、`crates/http/src/delegation.rs`、`crates/server/src/serve.rs`、`crates/server/src/config`
- 関連要件: F-5、F-6、F-7、N-1

## 公開インターフェース

### 専用リスナー

委譲 API は `delegation.listen` のリスナーだけに出す。メインのリスナーでは `404` である。facade は `Komainu::delegation_router() -> Option<Router>` で返し（委譲を設定していなければ `None`）、`Komainu::router()` には含めない。

共通の規則:

- メソッドは `POST`、本文は `application/x-www-form-urlencoded`、応答は JSON で、`Cache-Control: no-store` を付ける。本文の上限はメインと同じ設定を使う。
- 認証は `/introspect` と同じクライアント認証で、機密クライアントだけである。さらにクライアントの `delegation_allowed`（既定 `false`、管理者の CLI `--delegation-allowed <true|false>` だけで設定。公開クライアントに付けると不変条件の違反）が要る。認証の失敗も、許可がないことも `401 invalid_client` で、監査に残す（許可がないときは `delegation.not_allowed`）。
- クライアントアサーションの `aud` は、`/token` と同じ値を受け付ける。
- 信頼するプロキシ、クライアント証明書、request id、メトリクスのミドルウェアは、メインと同じものを通す。CORS は付けない。

### エンドポイント

| パス | 入力（クライアント認証のほか） | `200` の応答 |
|---|---|---|
| `/delegation/login/get` | `login_challenge` | 下のログインの内容 |
| `/delegation/login/accept` | `login_challenge`、`subject`、任意で `acr`、`amr`（空白区切り）、`auth_time`（Unix 秒。`reauthenticate` が真なら必須）、`claims`（JSON のオブジェクト） | `{"redirect_to": "..."}` |
| `/delegation/login/reject` | `login_challenge` | `{"redirect_to": "..."}` |
| `/delegation/consent/get` | `consent_challenge` | 下の同意の内容 |
| `/delegation/consent/accept` | `consent_challenge` | `{"redirect_to": "..."}` |
| `/delegation/consent/reject` | `consent_challenge` | `{"redirect_to": "..."}` |
| `/delegation/subjects/revoke` | `subject` | `{"sessions": 2, "grants": 5}` |

ログインの内容:

```json
{
  "client": { "client_id": "...", "client_name": "...", "unverified": false, "client_id_host": null },
  "redirect_host": "app.example",
  "loopback_redirect": false,
  "scope": "openid read",
  "resources": [],
  "authorization_details": [],
  "reauthenticate": false,
  "max_age": null,
  "acr_values": [],
  "login_hint": null,
  "expires_at": 1798467000
}
```

- 値は、今のログイン画面と同意画面が使うもの（`LoginFormView`、`ConsentPrompt`）と同じである。`resources` は `target_resources()`、`authorization_details` の要素は `{"type": "...", "description": "..." か null, "detail": { 要求の要素そのもの }}` である。
- `unverified` が真のクライアントは自己申告なので、アプリは警告を出す。`loopback_redirect` が真なら、同じ端末のどのアプリも名乗れることも警告する。komainu の画面が出す警告を、委譲ではアプリが引き受ける。
- `reauthenticate` が真のとき、アプリは自分のセッションを使わず、もう一度認証させる。`prompt=login` か `max_age` があるときに真になる。このとき `auth_time` のない `accept` は `400 invalid_request` にする。省けば現在時刻とみなすので、古いセッションの使い回しを見逃すためである。
- 保留した認可エラー（RFC 9700 §4.11.2）のためのログインでは、`scope` は空文字列、`resources` と `authorization_details` は空になる。

同意の内容は、上の `reauthenticate`・`max_age`・`acr_values`・`login_hint` の代わりに `subject`、`acr`、`amr`、`auth_time`、`scopes`（`[{"name", "description"}]`）を持つ。

### 完了 URL（メインのリスナー）

`redirect_to` は `{public_base_url}/login/delegated?verifier=...` か `{public_base_url}/authorize/delegated?verifier=...` である。アプリは、利用者のブラウザをそこへリダイレクトする。

## データ

表 `delegated_interactions`:

| 列 | 型 | 意味 |
|---|---|---|
| `challenge_hash` | `bytea PRIMARY KEY` | challenge（43 文字）のハッシュ |
| `kind` | `text NOT NULL` | `login`、`consent` |
| `request_id` | `uuid NOT NULL` | 認可要求か、保留した認可エラーの ID |
| `status` | `text NOT NULL` | `pending`、`accepted`、`rejected`、`used` |
| `verifier_hash` | `bytea UNIQUE` | accept か reject のときに作る |
| `subject`、`acr`、`amr`、`auth_time` | [authentication.md](authentication.md#データ) の列と同じ型 | ログインは申告の値、同意は表示したときのセッションの値 |
| `expires_at` | `timestamptz NOT NULL`（索引あり） | 認可要求の期限と同じ |

`clients` に `delegation_allowed boolean NOT NULL DEFAULT false` を足す。ドメインでは `skip_consent` と同じく `Client` に平らに置き、`ClientUpdate` では `Option<bool>` にする（3 つの設定の型のどれにも当たらないため）。`grants` の `revocation_reason` に `subject_revoked` を足す。期限切れの行は定期削除ジョブが消す。

## 振る舞い

### ログイン

1. `GET /login` は、CSRF の Cookie が認可要求と一致するかを確かめてから `pending` の行を作り、`{login_url}?login_challenge=...` へ `303` で送る。再読み込みのたびに新しい行ができる。前の行も期限まで使える。
2. アプリは `login/get` で内容を取り、本人を確かめて `login/accept` を呼ぶ。komainu は値の形式を検査し、`verifier` を作って `redirect_to` を返す。この時点ではセッションを作らない。
3. ブラウザが完了 URL に来たら、`accepted` の行を `used` にし、CSRF の Cookie を確かめ、[ログインの完了](authentication.md#完了の処理)を行う。すべて 1 つのトランザクションである。

`login/reject` の後に完了 URL へ来たときは、[エラーで終える](authentication.md#エラーで終える)処理で `access_denied` にする。保留した認可エラーのためのログインなら、クライアントによらず `403` のエラー画面（`ErrorKind::LoginRejected`）にし、保留した行を消す。

### 同意

同意が要るとき（core §4.4 の規則は変えない。`skip_consent` か記憶した同意があれば、アプリは呼ばれない）、`pending` の行を作って `{consent_url}?consent_challenge=...` へ送る。完了 URL では、CSRF の Cookie と、今のセッションの `subject` が行の `subject` と同じことを確かめてから、`/authorize/decision` と同じ承認か拒否の処理をする。承認すると同意を記憶するのも同じである。セッションがない、または[判定](authentication.md#セッションで足りるかの判定)が「ログインを求める」なら、行を `used` にせずに `303` で `/login` へ送る。ログインの後は、新しい `consent_challenge` を作る。

### 委譲中のユーザー

- `subject` はアプリが決める文字列（`Subject` の規則: 1〜255 バイト、制御文字なし）で、komainu のユーザーでなくてよい。同じ人にはいつも同じ値を渡す。値を別の人に使い回してはならない。
- ログインを委譲し、認証 port を渡していなければ、`DelegatedAuthenticator` を使う（[認証 port の決め方](authentication.md#認証-port-の決め方)）。`authenticate` は常に `InvalidCredentials`、`is_active` は常に `true` を返す。`user disable` は効かないので、人を止めるときは `subjects/revoke` を呼び、アプリの側でもログインを断る。
- `subjects/revoke` は、その `subject` のログインセッションを消し、`accepted` のまま完了していないログインの行と、引き換え前の認可コードを消し（コードは `AuthorizationCodeRepository::delete_unredeemed_by_subject` を足す）、有効な Grant を理由 `subject_revoked` で失効する。何もなくても `200` で 0 を返す。ログインを委譲しているときだけ使え、同意だけの委譲では `404 not_found` である。監査は `subject.revoked`（主体は呼んだクライアント）と、Grant ごとの `grant.revoked` を残す。
- `claims` は `user_claims` の行をまるごと置き換える。`accept` と同じトランザクションで書く。省けば変えない。ライブラリで `UserClaims` を差し替えていると、書いた値は読まれない。

## エラー

応答は `{"error": "...", "error_description": "..."}` で、文言は固定の英文である。

| 状況 | 応答 | 呼び出し側の扱い |
|---|---|---|
| 必須の項目がない、重複、形式の誤り、`claims` の検査の失敗 | `400 invalid_request` | 実装の誤りとして直す |
| クライアント認証の失敗、許可がない | `401 invalid_client` | 設定を直す |
| challenge が未知、期限切れ、種類が違う | `404 not_found` | 利用者にアプリからやり直してもらう |
| `get` 以外で、`pending` でない challenge | `409 already_handled` | 同上 |
| その種類の委譲が有効でない | `404 not_found` | 設定を直す |
| DB の障害 | `503 temporarily_unavailable` | 時間を置いて再試行 |

完了 URL の誤りはエラー画面にする。`verifier` が未知、期限切れ、使用済みなら `400`（`RequestNotFound`）、Cookie の不一致は `400`（`CsrfMismatch`）、同意で有効なセッションの `subject` が違えば `400`（`LoginRequired`）である。どの場合も行の状態は変えない。

## 設定

| キー | 型 | 既定値 | 意味 |
|---|---|---|---|
| `delegation.listen` | string | `127.0.0.1:9091` | 専用リスナー。`server.listen` と `ops.listen` と違うこと |
| `delegation.login_url` | string | なし | 書くとログインを委譲する。`[[identity_providers]]` や `login.password = false` とは併用できない |
| `delegation.consent_url` | string | なし | 書くと同意を委譲する |
| `delegation.acr_values` | string の配列 | `[]` | アプリが満たせる `acr` |

- `login_url` も `consent_url` もなければ、リスナーを開かない。
- ソケットの引き継ぎでは、委譲が有効なときだけ、main、ops、delegation の順に 3 つを期待する。無効なら今と同じ 2 つである。
- リスナーは平文の HTTP である。別のホストから呼ぶなら、TLS を終端するプロキシを前に置く。

## 受け入れ条件

- ログインだけを委譲すると、外のアプリの `accept` の後に komainu の同意画面が出る。同意だけを委譲すると、内蔵のログインの後に外の同意アプリへ送られる。
- メインのリスナーに `/delegation/login/get` を送ると `404` になる。
- `delegation_allowed = false` の機密クライアントは `401 invalid_client` になり、監査に `delegation.not_allowed` が残る。
- 攻撃者が自分で始めて `accept` させた完了 URL を、被害者のブラウザで開いても、セッションはできない。
- 完了 URL を 2 回開くと、2 回目は `RequestNotFound` になる。
- `accept` を 2 回呼ぶと、2 回目は `409` になる。
- `login_challenge` を `consent/accept` に渡すと `404` になる。
- `reauthenticate` が真の要求に `auth_time` なしで `accept` すると、`400 invalid_request` になる。
- 自己申告のループバックのクライアントでは、`login/get` と `consent/get` の両方で `loopback_redirect` が真になる。
- `reauthenticate` が真の要求に古い `auth_time` で `accept` すると、クライアントは `login_required` を受け取る。
- `subjects/revoke` の後、その人のアクセストークンは Introspection で無効になり、次の認可ではログインから始まる。引き換え前だったコードは `invalid_grant` になる。
- `accept` の後、完了の前に `subjects/revoke` を呼ぶと、完了 URL は `RequestNotFound` になる。
