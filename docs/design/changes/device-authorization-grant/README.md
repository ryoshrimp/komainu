# Device Authorization Grant（RFC 8628）設計書

- 状態: 実装済み
- 最終更新: 2026-12-28
- 関連: [#33](https://github.com/ryoshrimp/komainu/issues/33)、[RFC 8628](https://www.rfc-editor.org/rfc/rfc8628)、[RFC 10027（BCP 247）](https://www.rfc-editor.org/rfc/rfc10027)、[core の設計](../../core/README.md)、[Pre-Authorized Code の設計](../../credential-issuer/offer.md)、[チェックリストの書き方](../../../security/README.md)

## 1. 概要

テレビや CLI のように、ブラウザーや入力手段を持たない端末がトークンを取れるようにする。端末は `POST /device_authorization` で `device_code` と `user_code` を受け取り、利用者は手元のブラウザーで `/device` を開いて `user_code` を入力し、許可する。端末はその間 `/token` をポーリングする。

この種のフローは、攻撃者が自分のコードを他人に許可させるフィッシングに弱い。RFC 10027 に照らし、既定では無効にしたうえで、短い有効期限、試行回数の制限、毎回の確認画面で危険を減らす。

## 2. 要件

### 2.1 利用者と目的

- 端末やアプリの開発者: リダイレクトを受けられない環境で、利用者の代わりに API を呼ぶトークンを取りたい。
- 利用者（リソースオーナー）: どの端末に何を許すのかを確かめてから許可したい。心当たりがなければ拒否したい。
- komainu の運用者: 必要なときだけ有効にし、許すクライアントを自分で選びたい。

### 2.2 スコープ

- やること:
  - `POST /device_authorization`、`/device` の画面 4 種、`/token` の `device_code` グラント
  - 認可サーバーメタデータ、監査、メトリクス、期限切れの行の掃除
  - `komainu-server` の設定と CLI
  - `docs/security/rfc8628.md` と `docs/security/rfc10027.md`、README、CHANGELOG、サイトの仕様一覧
- やらないこと:
  - 動的登録（DCR）と Client ID Metadata Document（CIMD）のクライアントへの許可
  - `security_profile = "fapi2"` のクライアントへの許可
  - ネットワークが違うときの遮断。警告だけにする
  - 汎用のレート制限。数えるのは `user_code` の入力ミスだけ
  - `verification_uri` を別の URL（短縮 URL など）にする設定
  - `/device_authorization` の CORS と DPoP Proof。Proof は `/token` で検証する
  - RFC 8628 §3.5 の指数バックオフなど、クライアント側の実装
  - Token Exchange（#33 に残る）

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 既定では無効 | 設定がないとき、`/device_authorization` と `/device` は 404、`/token` は `unsupported_grant_type`、メタデータに関連する値は出ない |
| F-2 | 端末がコードを取れる | 有効で、`device_code` を許されたクライアントが要求すると、200 で 4.2 の JSON と `Cache-Control: no-store` が返る |
| F-3 | 利用者がコードを入力できる | 未ログインで `/device` を開くとログイン画面、ログイン後はコードの入力画面が出る。正しいコードを送ると確認画面が出る |
| F-4 | 利用者が許可・拒否できる | 許可すると次のポーリングでトークンが返り、拒否すると `access_denied` が返る |
| F-5 | ポーリングを制御する | 許可の前は `authorization_pending`。間隔より早い要求は `slow_down` になり、以後の間隔が 5 秒延びる |
| F-6 | 期限が切れる | 発行から `ttl` を過ぎると、画面はコードを受け付けず、`/token` は `expired_token` を返す |
| F-7 | 入力ミスを制限する | 同じユーザーが 5 回間違えると、最初のミスから 15 分たつまで、正しいコードでも 429 になる |
| F-8 | 確認画面で見分けられる | クライアント名、コード、要求元の IP と時刻、権限、注意書きが出る。要求元と利用者のネットワークが違えば警告が出る |
| F-9 | 同意を毎回求める | `skip_consent` や過去の同意があっても確認画面が出る。許可しても `consents` に行は増えない |
| F-10 | QR 用の URL を選べる | 有効にすると応答に `verification_uri_complete` が入り、開くとコードが欄に入った状態で出る。送信は利用者が行う |
| F-11 | 許すクライアントを限る | 管理者が登録したクライアントだけに `device_code` を付けられる。DCR、CIMD、`fapi2` では付けられない |
| F-12 | リフレッシュトークンを使える | `device_code` と `refresh_token` だけのクライアントを登録でき、応答に `refresh_token` が入る |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | コードの強さ | `device_code` は 256 ビットの乱数。`user_code` は 20 文字の集合から偏りなく選んだ 8 文字（約 34.5 ビット） | 単体テスト（集合、棄却法） |
| N-2 | コードを残さない | DB には SHA-256 だけを置く。ログ、監査、`Debug` の出力に、どちらのコードも `user_code` のハッシュも出ない。`user_code` は短く、DB のハッシュからは総当たりで戻せるので、そこは短い有効期限で守る | 単体テストと、監査の詳細を調べる結合テスト |
| N-3 | 並行時の正しさ | 同じ `device_code` の同時の交換で、トークンが出るのは 1 回だけ。同じユーザーの同時の入力ミスも漏れなく数える | Postgres の並行テスト |
| N-4 | 既存の利用者 | 独自の `ScreenRenderer` は変更なしでコンパイルできる。無効のとき、既存のテストの結果は変わらない | 既存のテスト |

### 2.5 前提と制約

- Rust のワークスペースの既存の層（domain → application → http／adapter-postgres／testkit → komainu／server）に従う。新しい依存は足さない。
- rustdoc、`docs/`（`docs/design/` を除く）、README、CHANGELOG は英語で書く。
- 独自のストアを実装している利用者には、`UnitOfWork` と `PurgeCounts` への追加が破壊的変更になる。`#[non_exhaustive]` でない `GrantType`、`GrantOrigin`、`AuditKind`、`ApplicationConfigError`、`TokenRequest` への追加も同じ。同じ URN の `ExtensionGrant` を登録していた利用者は、組み込みの名前と重なるので起動時にエラーになる。どちらも CHANGELOG に書く。
- プロキシの後ろでは、`[proxy].trusted` がないと要求元の IP がプロキシの IP になり、ネットワークの違いを見分けられない。文書に書く。

### 2.6 リスク評価（RFC 10027 §2）

komainu が製品として行う評価。どの資源をこのフローで守ってよいかの評価は運用者が行い、その必要を README とチェックリストに書く。

| 攻撃 | 影響 | 緩和策 | 残る危険 |
|---|---|---|---|
| 攻撃者が自分のコードを送りつけ、利用者に許可させる | 攻撃者の端末が利用者のトークンを得る | 既定で無効、管理者が登録したクライアントだけ、10 分の期限、確認画面の注意書き・コード・IP・時刻・違うネットワークの警告、毎回の同意、`verification_uri_complete` は既定で返さない | 利用者が警告を読まずに許可する。攻撃者が同じネットワークにいる |
| 1 つのコードを多数に送る | 同上、被害者が増える | 最初に照合したユーザーに結び付け、ほかの人には無効にする | 最初の 1 人 |
| `user_code` の総当たり | 他人の端末を自分のアカウントにつなぐ（端末の利用者のデータが攻撃者のアカウントに入る） | 34.5 ビット、ログイン必須、ユーザーごとに 15 分で 5 回 | 多数のアカウントを持つ攻撃者 |
| ログイン中の利用者のブラウザーに許可を送らせる（CSRF、クリックジャッキング） | 攻撃者の端末がトークンを得る | セッションから導いた CSRF の値、`SameSite=Lax`、`frame-ancestors 'none'` | XSS など、komainu と同じオリジンの侵害 |
| `device_code` の盗み見 | トークンの横取り | 256 ビット、クライアントへの結び付け、1 回だけの交換、DPoP と mTLS | パブリッククライアントで端末自体が侵害されたとき |

利用者が防げない攻撃が残るので、同じ端末の中で済む用途と、価値の高い資源には使わないよう、README と `docs/security/rfc10027.md` で勧める（RFC 10027 §6.2.1.5）。

## 3. 全体構成

| コンポーネント | 責務 | 配置 | 詳細 |
|---|---|---|---|
| ドメイン | コードの状態遷移、ポーリングの判定、入力ミスの数え方、クライアントの不変条件 | `crates/domain/src/authorization/device.rs` ほか | 5.1 |
| 保存 | 2 つの表と、メモリ・Postgres のリポジトリ、掃除 | `crates/application/src/port/`、`crates/testkit/`、`crates/adapter-postgres/` | 5.2 |
| `DeviceAuthorizationService` | 発行、ログイン、コードの照合、許可と拒否 | `crates/application/src/device/` | 5.3 |
| `device_code` グラント | ポーリングの応答とトークンの発行 | `crates/application/src/token/` | 5.4 |
| HTTP と画面 | 端点、Cookie、画面、メタデータ、メトリクス | `crates/http/src/device.rs` ほか | 5.5 |
| サーバーと facade | 設定、CLI、組み立て | `crates/server/`、`crates/komainu/` | 5.6 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| グラントの実装 | 組み込みのグラント | 状態の保存と画面が要る。メタデータや CLI とも揃う | `ExtensionGrant`（ポーリングの状態を持てない） |
| 入力ミスの記録 | DB の表（ユーザーごと） | 複数台で動かしても効く | セッションごと（ログインし直すと戻る）、メモリ（台数分だけ緩む） |
| 画面の CSRF 対策 | ログイン後のフォームは、セッショントークンから導いた値。ログインのフォームは、専用の Cookie との照合 | 導いた値は、別のサブドメインから Cookie を植え付けられても偽造できない。専用の Cookie は、並行する `/authorize` の Cookie を上書きしない | 全部を Cookie との照合だけにする（植え付けに弱い）、`komainu_csrf` の共用 |

### 3.2 主要な流れ

```mermaid
sequenceDiagram
  participant D as 端末
  participant K as komainu
  participant U as 利用者のブラウザー
  D->>K: POST /device_authorization
  K-->>D: device_code, user_code, verification_uri
  D->>K: POST /token（device_code）
  K-->>D: 400 authorization_pending
  U->>K: GET /device
  K-->>U: ログイン画面
  U->>K: POST /device/login
  K-->>U: 303 /device（コードの入力画面）
  U->>K: POST /device（user_code）
  K-->>U: 確認画面
  U->>K: POST /device/decision（approve）
  K-->>U: 完了画面
  D->>K: POST /token（device_code）
  K-->>D: 200 トークン
```

状態遷移:

```mermaid
stateDiagram-v2
  [*] --> pending
  pending --> pending: 照合でユーザーに結び付く／ポーリング
  pending --> approved: 許可
  pending --> denied: 拒否
  approved --> redeemed: /token
```

期限切れは状態として保存せず、`expires_at` と今の時刻から決める。

## 4. コンポーネント間の契約

### 4.1 設定（application）

```rust
/// crates/application/src/config.rs
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeviceAuthorizationConfig {
    /// 60 to 1800 seconds. Defaults to 600.
    pub ttl: Duration,
    /// Defaults to false.
    pub verification_uri_complete: bool,
}
impl DeviceAuthorizationConfig {
    pub fn new() -> Self;                                       // Default も同じ値
    pub fn with_ttl(self, value: Duration) -> Self;
    pub fn with_verification_uri_complete(self, value: bool) -> Self;
}

// ApplicationConfig に足す
pub device_authorization: Option<DeviceAuthorizationConfig>,    // 既定は None（無効）
pub fn with_device_authorization(self, value: DeviceAuthorizationConfig) -> Self;
/// The settings when the flow is on: configured, and device_code is not in disabled_grant_types.
pub fn active_device_authorization(&self) -> Option<&DeviceAuthorizationConfig>;
```

- `validate` は、`ttl` が範囲の外なら `ApplicationConfigError::DeviceAuthorizationTtlOutOfRange` を返す。
- 有効かどうかの判定は、どの層でも `active_device_authorization().is_some()` を使う。
- 最初の間隔（5 秒）、延ばす幅（5 秒）、入力ミスの上限（5 回）と時間（15 分）は定数で、設定にしない。

### 4.2 `POST /device_authorization`

要求は `application/x-www-form-urlencoded`。クライアント認証は `/token` と同じ方式を受ける（パブリッククライアントは `client_id` だけ）。

| パラメーター | 扱い |
|---|---|
| `scope` | 任意。`Client::resolve_scope` で決める |
| `resource` | 任意、繰り返し可。クライアントの許可リストの部分集合。省略時は許可リストの全部（`/authorize` と同じ） |
| `authorization_details` | 任意。`validate_new` を `AuthorizationDetailStage::AuthorizationRequest` で呼ぶ |
| その他 | 無視する。空の値は省略と同じで、空の `resource` も取り除く（RFC 8628 §3.1。空の `resource` を `invalid_target` にする `/authorize` とは違う）。`resource` 以外の、上の表のパラメーターと認証用のパラメーターが重複したら `invalid_request` |

成功は `200`、`application/json;charset=UTF-8`、`Cache-Control: no-store`、`Pragma: no-cache`。

```json
{
  "device_code": "<base64url 43 文字>",
  "user_code": "WDJB-MJHT",
  "verification_uri": "https://auth.example.com/device",
  "verification_uri_complete": "https://auth.example.com/device?user_code=WDJB-MJHT",
  "expires_in": 600,
  "interval": 5
}
```

`verification_uri_complete` は設定が有効なときだけ入れる。URL は issuer の末尾の `/` を除いたものから作る。

失敗は RFC 6749 §5.2 の形（`error` と `error_description`）。

| 状況 | ステータス | `error` |
|---|---|---|
| フォームでない、重複、認証情報の形が不正 | 400 | `invalid_request` |
| クライアント認証の失敗 | 401 | `invalid_client`（Basic なら `WWW-Authenticate`） |
| `device_code` を許されていないクライアント | 400 | `unauthorized_client` |
| scope が不正 | 400 | `invalid_scope` |
| resource が不正か、許可リストにない | 400 | `invalid_target` |
| `authorization_details` が不正 | 400 | `invalid_authorization_details` |
| Wallet Attestation の challenge など | 400 | `/revoke` と同じ |
| 認証に要る外部の取得の失敗 | 503 | `temporarily_unavailable` |
| ストアの失敗、`user_code` の衝突が 5 回続いた | 500 | `server_error` |

### 4.3 `POST /token`

`grant_type=urn:ietf:params:oauth:grant-type:device_code` と `device_code`（必須）。`resource` と `authorization_details` は、認可コードと同じ規則で、許可された範囲を狭めるために使える。他のグラントのパラメーターは無視する。

既存の `exchange` の共通の検査（重複、DPoP Proof、クライアント認証、証明書の結び付け）は、今の順のまま行う。たとえば `dpop_bound_access_tokens` のクライアントが Proof なしでポーリングすると、許可の前でも `invalid_dpop_proof` になる。それを通った要求を、次の表で判定する（最初の 2 行は共通の検査の途中で決まる）。

| 状況（上から順に判定） | 応答 |
|---|---|
| 無効 | 400 `unsupported_grant_type` |
| クライアントに `device_code` が許されていない | 400 `unauthorized_client` |
| `device_code` がない | 400 `invalid_request` |
| 知らないコード、別のクライアントのコード | 400 `invalid_grant`（状態は変えない） |
| 使用済み | 400 `invalid_grant`。`device_authorization.replayed` を監査に残す。発行済みのグラントは失効させない |
| 期限切れ | 400 `expired_token` |
| 拒否された | 400 `access_denied` |
| 許可済み | ユーザーが無効（`deps.authenticator.is_active` が `false`）なら 400 `invalid_grant`。そうでなければトークンを返す |
| 許可の前で、間隔より早い | 400 `slow_down`。間隔に 5 秒足し、最後のポーリングの時刻を更新する |
| 許可の前 | 400 `authorization_pending`。最後のポーリングの時刻を更新する |

- 「間隔より早い」は `now + 1 秒 < last_polled_at + interval`。1 秒は通信のゆらぎの分。最初のポーリングは早すぎると見なさない。
- 許可済みのコードには間隔を適用しない。
- トークンの発行に失敗したら（`invalid_target` など）、コードは使用済みにしない。
- DPoP と mTLS の結び付け、リフレッシュトークンの発行条件は、認可コードと同じ。

### 4.4 `/device` の画面

すべて HTML。無効のときは経路を登録しない。どの応答も既存の `add_security_headers` を通り、`frame-ancestors 'none'` になる（クライアントの `frame_ancestors` は使わない）。

| 要求 | 条件 | 応答 |
|---|---|---|
| `GET /device[?user_code=...]` | 未ログイン | 200 ログイン画面 |
| | ログイン済み | 200 コードの入力画面 |
| `POST /device/login` | 成功 | `komainu_session` を設定し、303 で `/device` へ（引き継ぐコードがあれば `?user_code=` を付ける） |
| | 失敗 | 200 ログイン画面（`LoginErrorKind::InvalidCredentials`） |
| `GET /device`、`POST /device/login` | `LoginMode::External` | [authentication.md](../oidc-groundwork/authentication.md#ログインと同意の方法) の表のとおり |
| `POST /device` | コードが正しい | 200 確認画面 |
| | コードが違う | 200 入力画面（`DeviceCodeErrorKind::InvalidCode`） |
| | 回数の上限 | 429 入力画面（`TooManyAttempts`）と `Retry-After`（秒、切り上げ） |
| `POST /device/decision` | 許可・拒否 | 200 完了画面 |
| | コードが期限切れ、決定済み、自分に結び付いていない | 400 エラー画面（`ErrorKind::DeviceCodeNotFound`） |

フォームの項目:

| フォーム | 項目 |
|---|---|
| ログイン | `csrf_token`、`username`、`password`、`user_code`（引き継ぐときだけ、隠し項目） |
| コードの入力 | `csrf_token`、`user_code` |
| 確認 | `csrf_token`、`user_code`（隠し項目）、`decision`（`approve` か `deny`） |

共通の規則:

- CSRF（ログイン後の 2 つのフォーム）: `csrf_token` は `DeviceAuthorizationService::csrf_token(session)` の値。送られた値を、今のセッション Cookie から計算し直した値と定数時間で比べる。Cookie は使わない。値はセッションと同じ間だけ有効になる。
- CSRF（ログインのフォーム）: Cookie `komainu_device_csrf`（`HttpOnly`、`SameSite=Lax`、`Path=/`、`Max-Age` は `csrf_cookie_ttl`、`Secure` は設定どおり）とフォームの値を定数時間で比べる。値は 32 バイトの乱数の base64url（43 文字）。ログイン画面を出す応答は、43 文字の base64url の Cookie があればその値を使って `Max-Age` を延ばし、なければ新しく作る。ログインに成功したら Cookie を消す。
- どちらも、合わないときと、`csrf_token` がないか重複しているときは 400（`ErrorKind::CsrfMismatch`）。判定の順は、本文の形、セッション、CSRF、残りの項目。
- ログイン以外の `POST` でセッションが無効なら、303 で `/device` へ戻す。
- フォームでない本文と、`csrf_token` 以外の必須の項目がないか重複しているときは 400（`ErrorKind::DeviceCodeNotFound`）。空の値は「ある」と見なし、`POST /device` の空の `user_code` はミスに数える。
- クエリと隠し項目の `user_code` を引き継ぐのは、`verification_uri_complete` が有効で、正規化すると 8 文字になるときだけ。それ以外は黙って捨てる。引き継ぐ値は `WDJB-MJHT` の形に直す。引き継いだコードを自動で照合することはない。
- コードの誤りで入力画面を出し直すときは、送られた値をそのまま欄に残す（64 文字で切る）。上限のときは欄を空にする。どちらも `prefilled` は `false`。
- 確認画面の再読み込み（同じ `POST /device`）は、同じユーザーなら同じ画面を返す。

### 4.5 認可サーバーメタデータ

有効なときだけ、`device_authorization_endpoint`（`{issuer}/device_authorization`）を足し、`grant_types_supported` に URN を入れる。`mtls_endpoint_aliases` があれば、そこにも `device_authorization_endpoint` を入れる。`RESERVED_METADATA_MEMBERS` にも足す。

### 4.6 監査とメトリクス

| `AuditKind` | 文字列 | 結果・主体 | 詳細 |
|---|---|---|---|
| `DeviceAuthorizationIssued` | `device_authorization.issued` | Success・Client | `scope` |
| `DeviceAuthorizationApproved` | `device_authorization.approved` | Success・User | `scope`、`requested_ip`、`network`（`same`／`different`／`unknown`）、あれば `authorization_details_types` |
| `DeviceAuthorizationDenied` | `device_authorization.denied` | Failure・User（`authorization.denied` と同じ） | 同上 |
| `DeviceAuthorizationReplayed` | `device_authorization.replayed` | Failure・Client | `grant_id` |
| `UserCodeFailed` | `device_authorization.user_code_failed` | Failure・User | `failures`、`locked`（`true`／`false`） |

- 発行にはクライアントを、ほかの 4 つにはユーザーも付ける。`UserCodeFailed` のクライアントは、コードの行が見つかったとき（期限切れや、他人が先に照合したときなど）だけ付ける。入力されたコードは残さない。
- 交換は既存の `token.issued` に入る。`authorization_pending`、`slow_down`、上限に達した後の入力は、数が多いので監査に残さない。
- メトリクス: `komainu_device_authorization_requests_total{result}`（`success` かエラーコード）、`komainu_device_verifications_total{result}`（下の表）。`komainu_token_requests_total` の `grant_type` に `device_code` を足す。ログインは既存の `komainu_login_attempts_total` で数える。

| `result` | 数える応答（`POST /device` と `POST /device/decision` だけ） |
|---|---|
| `confirm` | 確認画面 |
| `invalid_code` | コードの誤り、`/device/decision` の `InvalidCode` |
| `too_many_attempts` | 429 |
| `approved`／`denied` | 完了画面 |
| `login_required` | `/device` への 303 |
| `error` | CSRF の不一致、項目の欠落、500 |

## 5. コンポーネント詳細

### 5.1 ドメイン

#### 公開インターフェース

```rust
/// crates/domain/src/authorization/device.rs

/// A user_code in its normalized form: 8 characters of USER_CODE_ALPHABET.
/// Debug は中身を出さない。
#[derive(Clone, PartialEq, Eq)]
pub struct UserCode(/* private */);
impl UserCode {
    pub const ALPHABET: &'static [u8; 20] = b"BCDFGHJKLMNPQRSTVWXZ";
    pub const LENGTH: usize = 8;
    /// Uppercases ASCII letters, drops every character outside the alphabet, and
    /// accepts the rest when it is exactly 8 characters.
    pub fn parse(input: &str) -> Result<Self, DomainError>;
    /// "WDJB-MJHT".
    pub fn formatted(&self) -> String;
    /// SHA-256 of the normalized form.
    pub fn hash(&self) -> TokenHash;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceAuthorizationStatus {
    Pending,
    Approved,
    Denied,
    Redeemed { grant_id: GrantId },
}

/// Debug は手書き（下の DeviceAuthorizationRecord と同じ理由）。
#[derive(Clone)]
pub struct NewDeviceAuthorization {
    /// SHA-256 of the device_code.
    pub id: TokenHash,
    pub user_code_hash: TokenHash,
    pub client_id: ClientId,
    pub scope: ScopeSet,
    pub resources: Vec<ResourceUri>,
    pub authorization_details: AuthorizationDetails,
    /// Address the device sent the request from.
    pub requested_ip: Option<IpAddr>,
    pub ttl: Duration,
}

/// Persistence form. Debug は手書きで、user_code_hash を出さない（TokenHash の Debug は先頭 4
/// バイトを出し、user_code をほぼ特定できるため）。NewDeviceAuthorization と集約も同じ。
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceAuthorizationRecord {
    pub id: TokenHash,
    pub user_code_hash: TokenHash,
    pub client_id: ClientId,
    pub scope: ScopeSet,
    pub resources: Vec<ResourceUri>,
    pub authorization_details: AuthorizationDetails,
    pub requested_ip: Option<IpAddr>,
    pub interval_secs: u32,
    pub last_polled_at: Option<OffsetDateTime>,
    pub subject: Option<Subject>,
    pub status: DeviceAuthorizationStatus,
    pub issued_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

/// Result of DeviceAuthorization::poll, in the order of design 4.3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PollOutcome {
    /// Another client's code.
    Rejected,
    Replayed { grant_id: GrantId },
    Expired,
    Denied,
    /// The status is now Redeemed with the given grant id.
    Redeemed { subject: Subject },
    SlowDown,
    Pending,
}

/// The code is not pending, has expired, or belongs to another user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceAuthorizationUnavailable;

/// 項目は DeviceAuthorizationRecord と同じ（すべて非公開）。
#[derive(Entity, AggregateRoot)]
pub struct DeviceAuthorization {
    #[entity(id)]
    id: TokenHash,
    // ...
    #[aggregate(events)]
    events: Vec<DeviceAuthorizationEvent>,
}
impl DeviceAuthorization {
    pub const INITIAL_INTERVAL_SECS: u32 = 5;
    pub const SLOW_DOWN_INCREMENT_SECS: u32 = 5;
    pub const POLL_LEEWAY: Duration = Duration::seconds(1);
    pub fn issue(new: NewDeviceAuthorization, now: OffsetDateTime) -> Self;
    /// Binds a pending code to the first user who enters it; the same user may repeat it.
    pub fn claim(&mut self, subject: &Subject, now: OffsetDateTime)
        -> Result<(), DeviceAuthorizationUnavailable>;
    /// Only the user who claimed the code can decide.
    pub fn approve(&mut self, subject: &Subject, now: OffsetDateTime)
        -> Result<(), DeviceAuthorizationUnavailable>;
    pub fn deny(&mut self, subject: &Subject, now: OffsetDateTime)
        -> Result<(), DeviceAuthorizationUnavailable>;
    pub fn poll(&mut self, client_id: &ClientId, grant_id: GrantId, now: OffsetDateTime)
        -> PollOutcome;
    pub fn to_record(&self) -> DeviceAuthorizationRecord;
    pub fn from_record(record: DeviceAuthorizationRecord) -> Self;
    pub fn client_id(&self) -> &ClientId;
    pub fn scope(&self) -> &ScopeSet;
    /// resources followed by the locations of the authorization details, without duplicates
    /// (as AuthorizationRequest::target_resources).
    pub fn target_resources(&self) -> Vec<ResourceUri>;
    pub fn authorization_details(&self) -> &AuthorizationDetails;
    pub fn requested_ip(&self) -> Option<IpAddr>;
    pub fn interval_secs(&self) -> u32;
    pub fn subject(&self) -> Option<&Subject>;
    pub fn status(&self) -> DeviceAuthorizationStatus;
    pub fn issued_at(&self) -> OffsetDateTime;
    pub fn expires_at(&self) -> OffsetDateTime;
    /// now >= expires_at.
    pub fn is_expired(&self, now: OffsetDateTime) -> bool;
}

/// Wrong user_code entries of one user. Not an aggregate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserCodeAttempts {
    pub subject: Subject,
    pub failures: u8,
    /// When the count starts over. Meaningful only when failures > 0.
    pub window_ends_at: OffsetDateTime,
}
impl UserCodeAttempts {
    pub const MAX_FAILURES: u8 = 5;
    pub const WINDOW: Duration = Duration::minutes(15);
    /// No failures yet; window_ends_at is now + WINDOW.
    pub fn new(subject: Subject, now: OffsetDateTime) -> Self;
    /// Some(end of the window) when 5 failures were made and the window has not ended.
    pub fn blocked_until(&self, now: OffsetDateTime) -> Option<OffsetDateTime>;
    /// Counts a failure. The first one, or one after the window ended, starts a new window.
    pub fn record_failure(&mut self, now: OffsetDateTime);
}
```

`DeviceAuthorizationEvent` は `Issued`、`Approved`、`Denied`、`Replayed`、`Redeemed`。どれも `client_id` と `occurred_at` を持ち、`Issued` 以外は `subject`、`Issued`／`Approved`／`Denied` は `scope`、`Replayed`／`Redeemed` は `grant_id` も持つ。コードもハッシュも持たない。

既存の型の変更:

- `GrantType::DeviceCode`（`urn:ietf:params:oauth:grant-type:device_code`）。`FromStr` と `parse_builtin` が受ける。
- `GrantOrigin::DeviceCode { code_hash: TokenHash }`。イベントと DB の文字列は `device_code`。
- `Grant::from_device_authorization(id: GrantId, authorization: &DeviceAuthorization, subject: Subject, now: OffsetDateTime) -> Grant`。scope と authorization_details は許可されたものの全部、resources は `target_resources()`。`issuer_state` はなし。

#### 不変条件（`crates/domain/src/client/invariants.rs`）

| 条件 | エラーの文言 |
|---|---|
| `refresh_token` があり、`authorization_code` も `device_code` もない | `refresh_token requires the authorization_code or device_code grant`（既存の文言を変える） |
| `device_code` があり、`origin` が `Admin` でない | `device_code is only allowed for clients registered by an administrator` |
| `device_code` があり、`fapi2` | `fapi2 client must not use the device_code grant` |

`redirect_uris` の規則は変えない（`authorization_code` がなければ空）。パブリックもコンフィデンシャルも `device_code` を使える。

#### 受け入れ条件

- `wdjb mjht`、`WDJB-MJHT`、`W.D.J.B.M.J.H.T` が同じ `UserCode` になり、7 文字、9 文字、空はエラーになる。
- 別のユーザーが先に照合したコードの `claim` はエラーになり、同じユーザーなら何度でも成功する。
- 照合していないユーザーの `approve` と `deny`、2 回目の決定、期限ちょうどの決定はエラーになる。
- 発行直後の 1 回目の `poll` は `Pending`。3 秒後の 2 回目は `SlowDown` で間隔が 10 秒になり、その 9 秒後は `Pending`（1 秒の猶予）になる。
- 使用済みのコードは、期限の後でも `Replayed` になる。
- 5 回目のミスの後は `blocked_until` が最初のミスの 15 分後を返し、その時刻ちょうどに `None` になる。その後のミスは 1 回目として数える。

### 5.2 保存

#### 公開インターフェース

```rust
/// crates/application/src/port/repository.rs
pub trait DeviceAuthorizationRepository: Send {
    /// Returns false, storing nothing, when the user_code_hash is taken (the unit of work
    /// stays usable). StoreError::Conflict when the id is taken.
    fn insert(&mut self, authorization: &DeviceAuthorization)
        -> BoxFuture<'_, Result<bool, StoreError>>;
    /// Reads the row and locks it until the unit of work ends.
    fn find_for_update(&mut self, id: &TokenHash)
        -> BoxFuture<'_, Result<Option<DeviceAuthorization>, StoreError>>;
    /// Same, by the hash of the user_code.
    fn find_by_user_code_for_update(&mut self, user_code_hash: &TokenHash)
        -> BoxFuture<'_, Result<Option<DeviceAuthorization>, StoreError>>;
    /// Writes interval_secs, last_polled_at, subject and status. A Redeemed status refers to a
    /// grant that must be stored already.
    fn update(&mut self, authorization: &DeviceAuthorization)
        -> BoxFuture<'_, Result<(), StoreError>>;
}

pub trait UserCodeAttemptRepository: Send {
    /// Returns the user's row, creating UserCodeAttempts::new when there is none, and locks it
    /// until the unit of work ends. A concurrent call for the same user waits.
    fn lock(&mut self, subject: &Subject, now: OffsetDateTime)
        -> BoxFuture<'_, Result<UserCodeAttempts, StoreError>>;
    fn update(&mut self, attempts: &UserCodeAttempts) -> BoxFuture<'_, Result<(), StoreError>>;
}

// UnitOfWork に足す
fn device_authorizations(&mut self) -> &mut dyn DeviceAuthorizationRepository;
fn user_code_attempts(&mut self) -> &mut dyn UserCodeAttemptRepository;
// PurgeCounts に足す
pub device_authorizations: u64,
pub user_code_attempts: u64,
```

#### データ（`0035_device_authorizations.sql`）

```sql
CREATE TABLE device_authorizations (
    id bytea PRIMARY KEY CHECK (octet_length(id) = 32),
    user_code_hash bytea NOT NULL UNIQUE CHECK (octet_length(user_code_hash) = 32),
    client_id text NOT NULL REFERENCES clients (id),
    scope text[] NOT NULL,
    resources text[] NOT NULL,
    authorization_details jsonb NOT NULL,
    requested_ip inet,
    interval_secs integer NOT NULL CHECK (interval_secs >= 5),
    last_polled_at timestamptz,
    subject text,
    status text NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'redeemed')),
    grant_id uuid REFERENCES grants (id),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    CHECK (status = 'pending' OR subject IS NOT NULL),
    CHECK ((status = 'redeemed') = (grant_id IS NOT NULL))
);
-- expires_at、grant_id、client_id に索引を張る（0019 と同じ）

CREATE TABLE user_code_attempts (
    subject text PRIMARY KEY,
    failures smallint NOT NULL CHECK (failures BETWEEN 0 AND 5),
    window_ends_at timestamptz NOT NULL
);
CREATE INDEX user_code_attempts_window_ends_at_idx ON user_code_attempts (window_ends_at);
```

同じマイグレーションで、`grants_origin_check` に `device_code` を足し、`grants_origin_code_hash_required_check` の対象にも `device_code` を足す（どちらも張り替え）。

#### 振る舞い

- Postgres の `insert` は `ON CONFLICT (user_code_hash) DO NOTHING` を使い、行が入ったかどうかを返す。一意制約の違反でトランザクションを壊さないため。
- Postgres の `lock` は `INSERT ... ON CONFLICT (subject) DO UPDATE SET subject = EXCLUDED.subject RETURNING ...` とし、行がないときの同時の要求も直列にする。
- 掃除: `device_authorizations` は `expires_at <= cutoff`、`user_code_attempts` は `window_ends_at <= cutoff` で消す。`grants` より先に消し、`grants` を消す条件に「`device_authorizations` から参照されていない」を足す。削除済みクライアントの掃除でも、`pre_authorized_codes` と同じ位置で消す。

#### 受け入れ条件（testkit の適合ケース。メモリと Postgres の両方で通す）

- 全項目を持つ行が往復する。IPv4、IPv6、IP なしを含む。
- `user_code_hash` が重なる `insert` は `false` を返し、同じ作業単位で別のコードを入れて確定できる。
- `lock` は、なければ 0 回の行を返し、`update` の結果が次の `lock` で読める。
- 掃除が期限切れの行だけを消し、件数を返す。使用済みの行と、そのグラントを同じ回で消せる。
- Postgres: 2 つの作業単位が同じ `subject` を `lock` すると、後の方は先の方が終わるまで待つ。

### 5.3 `DeviceAuthorizationService`

#### 公開インターフェース

```rust
/// crates/application/src/device/mod.rs
#[derive(Clone)]
pub struct DeviceAuthorizationService { /* AuthorizationService と TokenService */ }

/// Parameters of POST /device_authorization, without client credentials.
/// Debug は手書きで、authorization_details を伏せる（TokenRequest と同じ）。
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct DeviceAuthorizationRequest {
    pub scope: Option<String>,
    pub resources: Vec<String>,
    pub authorization_details: Option<String>,
    pub duplicated: Vec<&'static str>,
}
impl DeviceAuthorizationRequest {
    pub fn from_pairs(pairs: impl IntoIterator<Item = (String, String)>) -> Self;
}

/// Debug はコードを出さない。
#[non_exhaustive]
pub struct DeviceAuthorizationResponse {
    pub device_code: OpaqueToken,
    /// "WDJB-MJHT".
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: Option<String>,
    pub expires_in: u64,
    pub interval: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceNetwork { Same, Different, Unknown }

/// The data of the confirmation screen.
/// Debug は手書きで、user_code を伏せる。
#[derive(Clone)]
#[non_exhaustive]
pub struct DevicePrompt {
    pub client_name: String,
    /// "WDJB-MJHT".
    pub user_code: String,
    pub scopes: Vec<ScopeView>,
    /// From DeviceAuthorization::target_resources.
    pub resources: Vec<String>,
    pub authorization_details: Vec<AuthorizationDetailView>,
    pub requested_ip: Option<IpAddr>,
    pub network: DeviceNetwork,
    pub requested_at: OffsetDateTime,
    /// Whole minutes since requested_at.
    pub requested_minutes_ago: u64,
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DeviceVerificationError {
    #[error("login required")]
    LoginRequired,
    /// Wrong, expired, decided, or entered by another user first.
    #[error("invalid user code")]
    InvalidCode,
    #[error("too many attempts")]
    TooManyAttempts { retry_after: Duration },
    #[error("store error: {0}")]
    Store(StoreError),
}

impl DeviceAuthorizationService {
    /// Both must be built from the same Dependencies.
    pub fn new(authorization: AuthorizationService, token: TokenService) -> Self;
    pub fn is_enabled(&self) -> bool;
    /// verification_uri_complete is on.
    pub fn accepts_prefilled_code(&self) -> bool;
    pub async fn authorize(&self, ctx: &RequestContext, auth: ClientAuthentication,
        request: DeviceAuthorizationRequest)
        -> Result<DeviceAuthorizationResponse, TokenError>;
    /// The CSRF token of the forms shown to this session: base64url (no padding) of
    /// SHA-256("komainu:device-csrf:" followed by the session token).
    pub fn csrf_token(&self, session: &OpaqueToken) -> String;
    pub async fn is_signed_in(&self, session: Option<&OpaqueToken>) -> Result<bool, StoreError>;
    pub async fn login(&self, ctx: &RequestContext, credentials: LoginCredentials)
        -> Result<LoggedIn, LoginError>;
    pub async fn verify(&self, ctx: &RequestContext, session: Option<&OpaqueToken>,
        user_code: &str) -> Result<DevicePrompt, DeviceVerificationError>;
    pub async fn decide(&self, ctx: &RequestContext, session: Option<&OpaqueToken>,
        user_code: &str, approve: bool) -> Result<(), DeviceVerificationError>;
}
```

`authorize` のエラーは `TokenError` をそのまま使う。応答の形も `error` の値も `/token` と同じだからで、`token_error_response` で HTTP に直せる。無効のときの `authorize` は `TokenError::UnsupportedGrantType`、`verify` と `decide` は `InvalidCode` を返す（HTTP 層は経路を出さないので、ライブラリから直接呼んだときだけ起きる）。

#### 振る舞い

`authorize`:

1. 重複があれば `InvalidRequest`。
2. `Endpoint::DeviceAuthorization`（パスは `device_authorization`、`resolve_endpoint` は `ResolveEndpoint::Token`）で認証する。DPoP の鍵は渡さない（`/revoke` と同じ）。
3. `device_code` を許されていなければ `UnauthorizedClient`。
4. scope、resource、`authorization_details` を 4.2 の規則で決める。
5. コードを作って保存する。`user_code` が衝突したら作り直し、5 回続いたら `TokenError::Server`。
6. 監査を足して確定する。

`verify`:

1. セッションのユーザーを決める。なければ `LoginRequired`。
2. `user_code_attempts().lock` でユーザーの行をロックする。
3. 上限に達していれば、コードを調べずに `TooManyAttempts`。
4. `UserCode::parse`、`find_by_user_code_for_update`、クライアントの確認（有効で、今も `device_code` を許されている）、`claim` の順に進む。どれかが失敗したらミスとして数え、監査とともに**確定してから** `InvalidCode` を返す。5 回目のミスも `InvalidCode` で、次から `TooManyAttempts` になる。
5. 成功したら結び付けを保存して確定し、`DevicePrompt` を返す。成功しても回数は戻さない。攻撃者が自分のコードを挟んで回数を戻せないようにするため。

空白だけの入力もミスに数える（HTML の `required` が先に止める）。

`decide`: セッションのユーザーを決め、コードを探し、`approve` か `deny` を行う。クライアントの確認は `verify` と同じ。失敗は `InvalidCode` で、回数には数えない。自分が照合したコード以外は、存在しないコードと同じ結果になるので、総当たりの手がかりにならない。許可のときは `clients().mark_used` を呼ぶ。`consents` は読み書きしない。

ネットワークの比較（`DeviceNetwork`）: 今の要求の `ctx.client_ip` と `requested_ip` を比べる。IPv4 射影 IPv6 は IPv4 に直す。

| 条件 | 結果 |
|---|---|
| どちらかがない | `Unknown` |
| 両方 IPv4 で同じ、または両方 IPv6 で先頭 64 ビットが同じ | `Same` |
| それ以外（IPv4 と IPv6 の組を含む） | `Different` |

IPv4 と IPv6 の組を `Different` にするのは、攻撃者が別の版の IP で要求して警告を避けられないようにするため。

既存コードの共有: `AuthorizationService` と `TokenService` の `deps` を `pub(crate)` にして読む（公開 API は変わらない）。`AuthorizationService` の、パスワードの照合からセッションの作成までと `session_subject` を、クレート内の関数（`crates/application/src/login.rs`）に移し、両方から使う。`/login` の振る舞いと監査は変えない。デバイスのログインの監査にはクライアントを付けない。`ScopeView` と `AuthorizationDetailView` の組み立ても共有する。`user_code` の生成は `generate_tx_code` の棄却法を共通の関数にして使う。

登録側: `check_enabled` は、無効のときに `device_code` を含む登録・更新を `AdminError::GrantTypeDisabled(GrantType::DeviceCode)` で断る。DCR（`registration/validate.rs`）は、`jwt-bearer` と同じ形の `invalid_client_metadata`（`grant type is not supported: ...`）で断る。CIMD は今のまま、対応しない `grant_types` を無視する。

#### 受け入れ条件

- 4 回間違えた後の正しいコードは通り、その後の 1 回のミスで上限に達する。
- 上限の後は、正しいコードでも `TooManyAttempts` になり、そのコードは誰にも結び付かない。15 分後に通る。
- あるユーザーの上限は、別のユーザーに影響しない。
- 照合の後にクライアントが無効になると、`decide` は `InvalidCode` になる。
- `skip_consent` のクライアントでも `verify` は `DevicePrompt` を返し、許可の後も `consents` は空のまま。
- `user_code` の生成は、棄却する範囲の乱数のバイトを読み飛ばし、20 文字のどれも出す。衝突したら作り直し、5 回続くと `TokenError::Server` になる。
- `DeviceNetwork` の表の各行（IPv4 射影 IPv6 と IPv4 の一致、同じ `/64`、違う `/64`、IPv4 と IPv6、片方なし）が、書いたとおりになる。
- 空の `resource` は省略と同じになる。`authorization_details` の `locations` が `DevicePrompt::resources` に入る。
- `csrf_token` は、セッションが違えば違う値になる。
- 監査のどの行にも、`user_code`、`device_code`、そのハッシュが出ない。

### 5.4 `device_code` グラント

- `TokenRequest` に `device_code: Option<String>` を足す（`Debug` では伏せる）。
- `TokenError` に `AuthorizationPending`、`SlowDown`、`AccessDenied`、`ExpiredToken` を足す。`code()` は RFC 8628 §3.5 の文字列。HTTP は 400。

| 値 | `error_description` |
|---|---|
| `authorization_pending` | `The user has not decided yet.` |
| `slow_down` | `Polling too fast; wait 5 seconds longer between requests.` |
| `access_denied` | `The user denied the request.` |
| `expired_token` | `The device code has expired.` |

- `GrantRegistry::builtin` の最後に `DeviceCodeGrant` を足す。`is_available` は `active_device_authorization().is_some()`。
- `Step::RejectedCommitted` に `error: TokenError` を足し、状態と監査を確定してからその値を返す。Pre-Authorized Code は `InvalidGrant`、このグラントは `AuthorizationPending` と `SlowDown` で使う。
- 使用済みは `Step::Refused` に `InvalidGrant` と監査を入れて返す。
- 発行は `authorization_code` ハンドラーと同じ順（`narrow`、`enrich_details`、`resolve_audiences`、グラントの保存、コードの更新、`issue_tokens`）。`grant_type` は `GrantType::DeviceCode`。リフレッシュ時に使う `origin_grant_type` も対応させる。

#### 受け入れ条件

- 4.3 の表の各行が、書いたとおりの `error` になる。
- `slow_down` と `authorization_pending` の後、`interval_secs` と `last_polled_at` が保存されている。
- 許可の後に `resource` の誤りで失敗しても、正しい要求でトークンを取れる。
- 許可の後にユーザーが無効になると `invalid_grant` になる。
- 使用済みのコードを送っても、発行済みのトークンは Introspection で有効のまま。
- DPoP の Proof を付けた交換で `token_type` が `DPoP` になる。
- リフレッシュトークンで更新でき、Introspection と失効が他のグラントと同じに動く。

### 5.5 HTTP と画面

#### 公開インターフェース

```rust
/// crates/http/src/screens.rs
pub mod form_fields { pub const USER_CODE: &str = "user_code"; /* 追加 */ }

/// A form of the device screens. Method is always post.
#[non_exhaustive]
#[derive(Debug, Clone, Copy)]
pub struct DeviceFormTarget<'a> {
    pub action: &'a str,
    /// Hidden field csrf_token.
    pub csrf_token: &'a str,
}

#[non_exhaustive]
#[derive(Clone, Copy)] // Debug は手書きで、user_code を伏せる
pub struct DeviceLoginScreen<'a> {
    pub request: ScreenRequest<'a>,
    /// action is {base_url}/device/login.
    pub form: DeviceFormTarget<'a>,
    pub username: &'a str,
    pub error: Option<LoginErrorKind>,
    /// When Some, send it back in the hidden field user_code.
    pub user_code: Option<&'a str>,
}

#[non_exhaustive]
#[derive(Clone, Copy)] // Debug は手書きで、user_code を伏せる
pub struct DeviceCodeScreen<'a> {
    pub request: ScreenRequest<'a>,
    /// action is {base_url}/device.
    pub form: DeviceFormTarget<'a>,
    /// Value to pre-fill; empty on the first display.
    pub user_code: &'a str,
    /// True when user_code came from a link and not from the user.
    pub prefilled: bool,
    pub error: Option<DeviceCodeErrorKind>,
}

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceCodeErrorKind {
    InvalidCode,
    TooManyAttempts { retry_after_secs: u64 },
}

#[non_exhaustive]
#[derive(Debug, Clone, Copy)]
pub struct DeviceConfirmScreen<'a> {
    pub request: ScreenRequest<'a>,
    /// action is {base_url}/device/decision.
    pub form: DeviceFormTarget<'a>,
    pub prompt: &'a DevicePrompt,
}

#[non_exhaustive]
#[derive(Debug, Clone, Copy)]
pub struct DeviceDoneScreen<'a> {
    pub request: ScreenRequest<'a>,
    pub approved: bool,
}

// ScreenRenderer に足す。どれも既定の実装は DefaultScreens を呼ぶ（error_redirect と同じ）
fn device_login(&self, screen: &DeviceLoginScreen<'_>) -> Result<String, RenderError>;
fn device_code(&self, screen: &DeviceCodeScreen<'_>) -> Result<String, RenderError>;
fn device_confirm(&self, screen: &DeviceConfirmScreen<'_>) -> Result<String, RenderError>;
fn device_done(&self, screen: &DeviceDoneScreen<'_>) -> Result<String, RenderError>;

// ErrorKind に足す
DeviceCodeNotFound, // "This code has expired or was already used. Please start again on your device."
```

`AppState::new` の引数は変えない。中で `DeviceAuthorizationService` を作り、`router` は `is_enabled()` のときだけ `/device_authorization`、`/device`、`/device/login`、`/device/decision` を `forms` の群（本文の上限つき）に足す。`ServerCapabilities` に `device_authorization: bool` を足し、メタデータはそれを見る。

#### 既定の画面（英語）

- ログイン: 見出し `Sign in to connect a device`。
- コードの入力: 見出し `Connect a device`。`Enter the code shown on your device.` の下に入力欄（`autocomplete="off"`、`autocapitalize="characters"`、`required`）。`prefilled` なら `Check that this is the code shown on your device before you continue.` を足す。
  - `InvalidCode`: `This code is not valid or has expired. Check the code on your device and try again.`
  - `TooManyAttempts`: `Too many wrong codes. Try again in N minutes.`（分に切り上げ。1 分なら `1 minute`）
- 確認: 次の順に出す。
  1. 見出し `{client_name} wants to access your account from another device`
  2. 注意書き（`role="note"`）: `Continue only if you started this yourself, on a device that you have with you. If someone sent you this code or a link, choose Deny.`
  3. コードと `Check that your device shows this code.`
  4. `Requested N minutes ago (2026-12-28 13:55 UTC) from 203.0.113.5`。IP がなければ `from ...` を省く。1 分未満は `Requested less than a minute ago (...)`、1 分は `1 minute ago`
  5. `Different` のときだけ警告（`role="alert"`）: `The request came from a different network than the one you are using now. If the device is next to you and on the same network, choose Deny.`
  6. scope、resource、`authorization_details`（`consent.html` と同じ形）
  7. ボタン。`Deny`、`Allow` の順に、同じ大きさと同じ見た目で並べる。Enter キーで許可にならないよう、`Deny` を先に置く
- 完了: 許可は `Device connected` と `You can return to your device.`、拒否は `Request denied` と `The device was not given access. You can close this page.`

`Same` と `Unknown` のときは何も言わない。同じネットワークでも安全とは限らず、安心させる文言は出さない。

#### 受け入れ条件

- 4.2 と 4.4 の表の各行が、書いたとおりのステータスと画面になる。
- 別のセッションから導いた値や、`komainu_device_csrf` と同じ値を `csrf_token` に入れた `POST /device` と `POST /device/decision` は 400 になり、状態が変わらない。
- `komainu_device_csrf` がないか、フォームの値と違う `POST /device/login` は 400（`CsrfMismatch`）になり、セッションを作らない。43 文字の base64url でない Cookie は作り直し、ログインに成功したら消す。
- `/authorize` の途中で別のタブの `/device` を開いても、`/authorize` の流れを続けられる。
- `verification_uri_complete` が無効なら、`?user_code=` を付けて開いても欄は空のまま。有効なら、ログインを挟んでも欄に入る。
- クライアント名、scope の説明、クエリの値がエスケープされる。
- 既定の画面のスナップショット（`src/snapshots/`）: ログイン、入力（初回、リンクから、誤り、上限）、確認（同じ・違うネットワーク、IP なし、詳細つき）、完了（許可、拒否）。
- 無効のときのメタデータが、変更の前と同じ。

### 5.6 サーバーと facade

#### 設定（`komainu-server`）

```toml
# Device Authorization Grant (RFC 8628). Off by default.
[device_authorization]
enabled = false
ttl_secs = 600                     # 60 to 1800
verification_uri_complete = false  # true: also return a link (for a QR code) that carries the code
```

| キー | 型 | 既定値 | 意味 |
|---|---|---|---|
| `enabled` | bool | `false` | 有効にする |
| `ttl_secs` | 整数 | `600` | 両方のコードの有効期間。範囲の外は、無効のときも設定のエラー（終了コードは既存の設定エラーと同じ） |
| `verification_uri_complete` | bool | `false` | QR 用の URL を返す |

環境変数は既存の規則どおり（`KOMAINU_DEVICE_AUTHORIZATION__ENABLED` など）。`oauth.disabled_grant_types` に `device_code` の URN を書けて、書くと `enabled = true` でも無効になる。

#### CLI

`client create` と `client update` の `--grant-type` の候補に URN を足す。無効のときに指定すると、既存の「無効なグラント」と同じエラーになる。

#### facade

`Komainu::device_authorization(&self) -> &DeviceAuthorizationService` を足す（`http` feature の有無によらない）。

#### 受け入れ条件

- `enabled = true` のサーバーで、CLI で作ったパブリッククライアント（`device_code` と `refresh_token`）が、発行から許可、トークンの取得、更新まで通る（結合テスト）。
- `ttl_secs` が 59 と 1801 なら起動せず、項目名を含むエラーが出る。
- `serve` の掃除のログに 2 つの件数が出る。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2 --> T3 --> T4 --> T5 --> T6 --> T7
```

どのタスクも、終わった時点でワークスペース全体がコンパイルでき、既存のテストが通る。共通の検証:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --features pg-tests -- -D warnings
```

### T1. ドメイン

- 依存: なし
- 対象: `crates/domain/src/authorization/{device,event,mod}.rs`、`crates/domain/src/client/{kinds,invariants}.rs` とそのテスト、`crates/application/src/admin/checks.rs`、`crates/application/src/registration/validate.rs`、`GrantType` を網羅している `match`
- 内容: 5.1 のうち `GrantOrigin` と `Grant::from_device_authorization` を除く全部。DCR での拒否（F-11）。設定がまだないので、`check_enabled` は `device_code` を常に `GrantTypeDisabled` で断る（T3 で設定を見るように変える）
- 完了条件: 5.1 の受け入れ条件と、不変条件の 3 行のテストが通る。DCR が `device_code` を断るテストが通る
- 検証: 共通 + `cargo nextest run -p komainu-domain -p komainu-application`

### T2. 保存

- 依存: T1
- 対象: `crates/domain/src/token/grant.rs`、`crates/application/src/port/{repository,store,mod}.rs`、`crates/application/src/token/mod.rs`（`origin_grant_type`）、`crates/testkit/src/{store.rs,conformance/cases.rs}`、`crates/testkit/tests/in_memory_conformance.rs`、`crates/adapter-postgres/src/{device_authorization,user_code_attempt,grant,uow,purge,lib}.rs`、`crates/adapter-postgres/migrations/0035_device_authorizations.sql`、`crates/server/src/cleanup.rs`
- 内容: 5.2 の全部と、`GrantOrigin::DeviceCode`、`Grant::from_device_authorization`。掃除のログに 2 つの件数を足す
- 完了条件: 5.2 の適合ケースが、メモリと Postgres の両方で通る
- 検証: 共通 + `cargo nextest run -p komainu-domain -p komainu-testkit -p komainu-adapter-postgres -p komainu-server --features pg-tests`（feature のない crate では外す）

### T3. 発行と照合のユースケース

- 依存: T2
- 対象: `crates/application/src/{config,audit,support,login,capabilities,lib}.rs`、`crates/application/src/device/`、`crates/application/src/authorization/mod.rs`、`crates/application/src/pre_authorization/mod.rs`、`crates/application/src/token/mod.rs`（`Endpoint`）、`crates/application/src/admin/checks.rs`、`crates/application/tests/device_authorization.rs`
- 内容: 4.1、4.6 の監査、5.3 の全部（F-2、F-7、F-9、F-11）
- 完了条件: 5.3 の受け入れ条件のテストが通る。既存のログインのテストが変更なしで通る
- 検証: 共通 + `cargo nextest run -p komainu-application`

### T4. `device_code` グラント

- 依存: T3
- 対象: `crates/application/src/token/{mod,grant,request,error}.rs`、`crates/http/src/{oauth_error,token}.rs`、`crates/application/tests/device_grant.rs`、`crates/adapter-postgres/tests/postgres.rs`
- 内容: 4.3 と 5.4 の全部（F-4、F-5、F-6、F-12）、N-3 の並行テスト 2 つ（同時の交換、同時の入力ミス）
- 完了条件: 5.4 の受け入れ条件と並行テストが通る
- 検証: 共通 + `cargo nextest run -p komainu-application -p komainu-http -p komainu-adapter-postgres --features pg-tests`

### T5. HTTP と画面

- 依存: T4
- 対象: `crates/http/src/{device,screens,state,lib,metadata,metrics,cookies,form}.rs`、`crates/http/templates/device_*.html`、`crates/http/src/snapshots/device_*.html`、`crates/http/tests/{device,metadata}.rs`
- 内容: 4.2、4.4、4.5、4.6 のメトリクス、5.5 の全部（F-1、F-3、F-8、F-10）
- 完了条件: 5.5 の受け入れ条件のテストが通る
- 検証: 共通 + `cargo nextest run --workspace --features pg-tests`

### T6. サーバーと facade

- 依存: T5
- 対象: `crates/server/src/config/`、`crates/server/src/{wiring.rs,cli/client.rs}`、`crates/server/tests/{e2e_device,cli}.rs`、`crates/komainu/src/{builder,lib}.rs`、`crates/komainu/tests/builder.rs`、`config/komainu.example.toml`
- 内容: 5.6 の全部
- 完了条件: 5.6 の受け入れ条件のテストが通る
- 検証: 共通 + `cargo nextest run --workspace --features pg-tests` と `cargo test --doc --workspace --features pg-tests`

### T7. 文書

- 依存: T6
- 対象: `docs/security/{rfc8628,rfc10027,README}.md`、`README.md`、`CHANGELOG.md`、`docs/getting-started.md`、`docs/design/README.md`、`docs/security/rfc8414.md`（メンバーが増える行）、`site/src/data/specs.ts`、`site/src/i18n/{doc-headings,en,ja}.ts`、この設計書の状態欄
- 内容:
  - チェックリスト 2 つを `docs/security/README.md` の規則で書く。BCP 14 の語を含む要件を漏らさず並べ、実装とテストを見て判定する。RFC 10027 では、§6.1 の緩和策ごとに採否と理由、画面と有効期限の点検の結果を書く。§2 のリスク評価の行は 2.6 を根拠にする。近接の確認は、IP の表示と警告だけなので `Partially met` にする
  - README に機能、既定で無効なこと、`[proxy].trusted` の必要、守る資源の評価は運用者が行うこと、同じ端末の中で済む用途と価値の高い資源には使わないことを書く。最後の 2 つは `rfc10027.md` の §2 と §6.2.1.5 の行にも書く。getting-started に、有効化から `curl` でトークンを取るまでの短い節を足す
  - CHANGELOG の `[Unreleased]` に、追加と破壊的変更（2.5）を書く
  - ロードマップの表と、サイトの仕様一覧（`rfc8628`、`rfc10027`）に足す。見出しの対訳も足す。`en.ts` と `ja.ts` の「デバイス認可グラントは未実装」という文を直す
  - `Gap` と、MUST／SHOULD の `Partially met` は、番号のない一覧にして報告する。Issue は起票しない（起票はユーザーに確認してから）
- 完了条件: 2 つのチェックリストに、判定のない行がない。getting-started の節のコマンドが、書いたとおりに動く。サイトのビルドとリンク検査が通る
- 検証: `python3 -I scripts/check_md_links.py docs/security/*.md`、`cd site && npm ci && npm run build && npm run check:links`

## 7. 未決事項

なし。
