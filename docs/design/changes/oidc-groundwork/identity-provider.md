# IdP 連携

- 責務: OIDC の RP として外部の IdP でログインさせ、外部ユーザーを komainu のユーザーに引く。IdP のトークンは保存せず、API の呼び出しにも使わない
- 配置: `crates/application/src/identity_provider`、`crates/adapter-reqwest/src/identity_provider.rs`、`crates/http/src/login.rs`、`crates/server/src/config`、`crates/server/src/cli`
- 関連要件: F-3、F-4、N-1、N-3

## 公開インターフェース

### HTTP（メインのリスナー）

| エンドポイント | 入力 | 成功 |
|---|---|---|
| `POST /login/idp` | フォーム: `request_id`、`csrf_token`、`provider`（IdP の ID） | `303` で IdP の認可エンドポイントへ |
| `GET /login/idp/{id}/callback` | クエリ: `state` と、`code` か `error`。あれば `iss` | `komainu_session` を付けて `303` で `/authorize/resume?request_id=...` へ |

IdP に登録するリダイレクト URI は `{public_base_url}/login/idp/{id}/callback` である。IdP ごとに分けるのは、応答の取り違え（mix-up、RFC 9700 §4.4）を防ぐためである。

### port（`komainu-application`）

```rust
pub trait IdentityProviderClient: Send + Sync + 'static {
    /// {issuer}/.well-known/openid-configuration を取る。キャッシュは呼び出し側が持つ。
    fn metadata<'a>(&'a self, issuer: &'a str)
        -> BoxFuture<'a, Result<IdentityProviderMetadata, IdentityProviderError>>;
    fn jwks<'a>(&'a self, jwks_uri: &'a str)
        -> BoxFuture<'a, Result<String, IdentityProviderError>>;
    /// トークンエンドポイントでコードを引き換え、id_token を返す。
    fn exchange_code<'a>(&'a self, exchange: CodeExchange<'a>)
        -> BoxFuture<'a, Result<Secret<String>, IdentityProviderError>>;
}

#[non_exhaustive]
pub struct IdentityProviderMetadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub authorization_response_iss_parameter_supported: bool,
}

#[non_exhaustive]
pub struct CodeExchange<'a> {
    pub token_endpoint: &'a str,
    pub client_id: &'a str,
    pub client_secret: &'a Secret<String>,
    pub auth_method: IdentityProviderAuthMethod, // ClientSecretBasic（既定） | ClientSecretPost
    pub code: &'a str,
    pub code_verifier: &'a str,
    pub redirect_uri: &'a str,
}

/// Display はログに出る。トークン、コード、クレームの値を入れない。
#[non_exhaustive]
pub enum IdentityProviderError { Unavailable(String), Rejected(String), Invalid(String) }

/// 外部ユーザーから komainu の利用者を引く。
pub trait ExternalIdentityResolver: Send + Sync + 'static {
    fn resolve<'a>(&'a self, uow: &'a mut dyn UnitOfWork, identity: &'a ExternalIdentity)
        -> BoxFuture<'a, Result<Option<Subject>, StoreError>>;
}

#[non_exhaustive]
pub struct ExternalIdentity {
    pub provider_id: String,
    pub issuer: String,
    pub subject: String,
    /// 検証済みの ID トークンのクレーム。
    pub claims: serde_json::Map<String, serde_json::Value>,
}
```

```rust
#[non_exhaustive]
pub struct IdentityProviderConfig {
    pub id: String,
    pub display_name: String,
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Secret<String>,
    pub auth_method: IdentityProviderAuthMethod,
    pub scopes: Vec<String>,
    pub id_token_signing_algs: Vec<SigningAlgorithm>,
    pub trusted_acr_values: Vec<Acr>,
    pub provisioning: Provisioning, // Deny（既定） | Create
    pub allow_private_network: bool,
}
impl IdentityProviderConfig {
    /// 残りは「設定」の表の既定値。フィールドを書き換えて変える。
    pub fn new(id: String, display_name: String, issuer: String,
        client_id: String, client_secret: Secret<String>) -> Self;
}
```

値の検査は `build` が行い、誤りは `BuildError::InvalidConfig` である。

- builder は `identity_provider(IdentityProviderConfig)`、`identity_provider_client(Arc<dyn IdentityProviderClient>)`、`external_identity_resolver(Arc<dyn ExternalIdentityResolver>)` を持つ。`client` の既定は feature `reqwest` の実装、`resolver` の既定は対応表を読む `MappingTableIdentityResolver` である。
- IdP があるのに `client` がなければ `BuildError::MissingIdentityProviderClient`。
- 既存の `JwksFetcher` を使わず `jwks` をこの port に置くのは、社内の IdP への接続を IdP ごとに許すためである。既存の取得器は、グローバルなアドレスにしか接続しない。
- `ExternalIdentityResolver` が `users` にいない `Subject` を返すなら、認証 port も差し替える。既定の `is_active` はその人を無効とみなす。
- `LoginScreen` に `identity_providers: &[IdentityProviderView]`（`id`、`display_name`）と `password_enabled: bool` を足す。`form_fields` に `PROVIDER` を足す。フォームの宛先は `{公開 URL}/login/idp` で、IdP ごとに 1 つのフォームにする。
- `LoginErrorKind` に `IdentityProviderFailed`（`Sign-in with the external provider failed. Please try again.`）と `UserNotRegistered`（`Your account is not registered on this server.`）を足す。

### CLI

| コマンド | 動作 | 終了コード |
|---|---|---|
| `komainu identity link --provider <id> --subject <sub> --user <ユーザー名>` | 対応を足す | 0。IdP が設定にない 2、ユーザーがない 3、対応が既にある 4 |
| `komainu identity list [--user <ユーザー名>]` | 発行者、`sub`、ユーザー名、作成時刻を出す。`--output json` も可 | 0 |
| `komainu identity unlink --provider <id> --subject <sub>` | 対応を消す。既存のセッションと Grant は消さない | 0。対応がない 3 |

## データ

| 表 | 列 |
|---|---|
| `identity_provider_logins` | `state_hash bytea PRIMARY KEY`（32 バイト）、`request_id uuid NOT NULL`、`provider_id text NOT NULL`、`fresh boolean NOT NULL`、`expires_at timestamptz NOT NULL`（索引あり） |
| `external_identities` | `issuer text`、`subject text`（どちらも 1〜255 バイト）、`user_id uuid REFERENCES users ON DELETE CASCADE`、`created_at timestamptz`。主キーは `(issuer, subject)`。`user_id` に索引 |

- `users.password_hash` を `NULL` 可にし、`User::password_hash()` は `Option<&PasswordHash>` を返す。`User::create_without_password(id, username, now)` を足す。パスワードのないユーザーが内蔵のログインに来たら、`verify_dummy` をしてから `InvalidCredentials` にする。
- jwt-bearer の `trusted_issuers` と `issuer_subjects` は使わない。そちらは「その発行者のアサーションでトークンを出す」許可で、ログインの許可とは別だからである。
- `identity_provider_logins` の期限は認可要求と同じで、定期削除ジョブが消す。

## 振る舞い

### 始める（`POST /login/idp`）

1. 認可要求と CSRF を、`POST /login` と同じく確かめる。
2. `state` を 43 文字の乱数で作り、そのハッシュを保存する。
3. `nonce` と `code_verifier` は保存せず、CSRF の Cookie の値を鍵にして導く。`base64url(HMAC-SHA256(csrf_token, "komainu-idp-nonce" || 0x00 || state))` と、ラベルを `komainu-idp-verifier` に替えたものである。Cookie の値は URL に出ないので、`state` を見た者には計算できず、始めたブラウザにも結び付く。
4. IdP の認可エンドポイントへ、`response_type=code`、`client_id`、`redirect_uri`、`scope`、`state`、`nonce`、`code_challenge`、`code_challenge_method=S256` を付けて送る。
   - 認可要求の `login_hint` があれば渡す。
   - `acr_values` のうち `trusted_acr_values` にあるものを渡す。
   - 認可要求に `prompt=login` か `max_age` があれば、`prompt=login` と `max_age=0` を付け、`fresh` を真にして保存する。

### 戻る（callback）

1. `state` のハッシュで行を引き、削除してコミットする。行がない、期限切れ、パスの `{id}` と違うときは `400` のエラー画面（`RequestNotFound`）。
2. 認可要求を読み、CSRF の Cookie がその要求と一致するかを確かめる。一致しなければ `CsrfMismatch`。
3. `iss` があれば、設定の `issuer` と完全一致するかを確かめる。IdP のメタデータが対応を宣言しているのに `iss` がなければ失敗にする。
   IdP の `error` は、ここまでの検査を通った後にだけ扱う。偽の `error` で画面や監査を動かせないようにするためである。
4. トランザクションを開かずに、コードを引き換え、ID トークンを検証する。
   - 署名は `jwks_uri` の鍵で検証する。`alg` は設定の一覧にあるものだけで、`none` と HMAC は設定できない。鍵が見つからなければ 1 回だけ取り直す。
   - `iss` は完全一致。`aud` は `client_id` を含み、複数なら `azp` が `client_id` と一致する。`exp` と `iat` のずれは 60 秒まで許す。`nonce` は一致が必須。`sub` は 1〜255 バイト。
5. 新しいトランザクションで外部ユーザーを引く。なければ `provisioning` に従う。
6. `AuthenticatedUser` を作り、[ログインの完了](authentication.md#完了の処理)に渡す。

引き継ぐ値は次のとおりである。

| 値 | 規則 |
|---|---|
| `auth_time` | ID トークンにあればその値。なければ、`fresh` が偽なら現在時刻、真なら、[エラーで終える](authentication.md#エラーで終える)処理で `login_required` にする。IdP が再認証したと確かめられないためである |
| `acr` | `trusted_acr_values` にあるときだけ。ほかは捨てる |
| `amr` | `Amr` として読める値を、先頭から最大 10 件。読めない値と重複は捨てる |

### 自動の作成（`provisioning = "create"`）

`User::create_without_password` でユーザーを作り、対応を足し、`login.succeeded` と同じトランザクションでコミットする。ユーザー名はユーザーの ID（UUID の文字列、36 文字）で、IdP の名前やメールアドレスからは作らない。ID トークンにある標準クレームは、このときだけ `user_claims` に書く（[user-claims.md](user-claims.md#保存する値の検査)の検査で落ちる値は捨て、残りの全体が 16384 バイトを超えたら何も書かずに続ける）。2 回目以降のログインでは更新しない。

同じ外部ユーザーの初回のログインが 2 つ並ぶと、片方が `StoreError::Conflict` になる。そのときは新しいトランザクションで 1 回だけ引き直す。

`ExternalIdentityResolver` を差し替えた builder で `provisioning = "create"` を使うと、`BuildError::InvalidConfig` にする。

## エラー

| 状況 | 返すもの | 監査（`login.failed` の reason） |
|---|---|---|
| IdP が `error` を返した | ログイン画面を `IdentityProviderFailed` で再表示 | `identity_provider_error` |
| メタデータ、JWKS、引き換えの失敗 | 同上。詳細はログだけに出す | `identity_provider_unavailable` |
| ID トークンの検証の失敗、`iss` の不一致 | 同上 | `identity_provider_invalid_response` |
| 対応がなく `provisioning = "deny"` | ログイン画面を `UserNotRegistered` で再表示。detail に `provider` と `external_subject`（全体。最大 255 バイト）を残し、管理者が `identity link` に使えるようにする | `user_not_registered` |
| `fresh` が真で `auth_time` がない | [エラーで終える](authentication.md#エラーで終える)処理で `login_required` | `auth_time_missing` |
| ユーザーが無効 | ログイン画面を `IdentityProviderFailed` で再表示（無効だとは伝えない） | `disabled` |
| `provider` が設定にない | `400` のエラー画面（`RequestNotFound`） | なし |

対応を作ったとき、消したときは、監査 `identity.linked` と `identity.unlinked` を残す。

## 設定

`[[identity_providers]]`。環境変数では指定できない（`[[scopes]]` と同じ）。

| キー | 型 | 既定値 | 意味 |
|---|---|---|---|
| `id` | string | 必須 | `[a-z0-9-]{1,32}`。重複不可。リダイレクト URI に入る |
| `display_name` | string | 必須 | 1〜64 文字。ボタンに出す |
| `issuer` | string | 必須 | `https` の URL。クエリとフラグメントは不可。重複不可 |
| `client_id` | string | 必須 | IdP に登録した ID |
| `client_secret` | string | なし | `Secret` で持つ。`client_secret_file` とのどちらか一方だけが必須 |
| `client_secret_file` | string | なし | ファイルから読む。末尾の改行は除く |
| `token_endpoint_auth_method` | string | `client_secret_basic` | `client_secret_post` も可 |
| `scopes` | string の配列 | `["openid"]` | `openid` を含むこと |
| `id_token_signing_algs` | string の配列 | `["RS256", "ES256"]` | 受け付ける署名 |
| `trusted_acr_values` | string の配列 | `[]` | 引き継ぐ `acr` |
| `provisioning` | string | `"deny"` | `"create"` で自動作成 |
| `allow_private_network` | bool | `false` | 社内の IdP のために、グローバルでないアドレスへの接続を許す |

メタデータと JWKS のキャッシュは、どちらも 1 時間である。メタデータの `issuer` が設定と違えば使わない。各エンドポイントは、`allow_private_network` によらず `https` でなければならない。

## 受け入れ条件

- テスト用の IdP で、ログインから認可コードの発行まで通る。セッションの `amr` が ID トークンと同じになる。
- ほかのブラウザで得た callback の URL を開くと `CsrfMismatch` になり、IdP へコードを送らない。
- 同じ callback の URL を 2 回開くと、2 回目は `RequestNotFound` になる。
- `nonce`、`aud`、`iss`、`alg`、署名のどれか 1 つを崩した ID トークンは、それぞれ拒まれる。
- `trusted_acr_values` にない `acr` は、セッションに残らない。
- `max_age=300` の要求で、IdP が `auth_time` を返さなければ `login_required` になる。
- `provisioning = "deny"` で拒まれた後、監査の値で `identity link` すると、次のログインは成功する。
- `provisioning = "create"` で同じ人が同時に 2 回ログインしても、ユーザーは 1 人だけできる。
- `allow_private_network = false` で、`issuer` が `10.0.0.0/8` に解決されると接続しない。`true` なら接続するが、`http` のエンドポイントは `true` でも拒む。

## 実装メモ

- HTTP は `adapter-reqwest` の `SafeHttpClient` を使う。`POST` のメソッドを足す。今の `allow_non_global` は宛先の制限と `https` の強制を一緒に外すので、2 つの設定に分け、`allow_private_network` では宛先の制限だけを外す。
- HMAC は `crates/application/src/hmac_token.rs` と同じ crate を使う。
