# トークンの設計

- 最終更新: 2026-12-20
- 関連仕様: [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068)（JWT アクセストークン）、[RFC 7516](https://www.rfc-editor.org/rfc/rfc7516)（JWE）、[RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)（Resource Indicators）、[RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)（Token Introspection）、[RFC 9701](https://www.rfc-editor.org/rfc/rfc9701)（JWT 形式の Introspection 応答）、[RFC 7009](https://www.rfc-editor.org/rfc/rfc7009)（Token Revocation）、[RFC 9700](https://www.rfc-editor.org/rfc/rfc9700)（セキュリティ BCP）、[RFC 9396](https://www.rfc-editor.org/rfc/rfc9396)（Rich Authorization Requests）、[RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)（DPoP）、[RFC 7800](https://www.rfc-editor.org/rfc/rfc7800)（`cnf` クレーム）、[RFC 8705](https://www.rfc-editor.org/rfc/rfc8705)（mTLS。§3 の証明書に結び付いたトークン）
- 関連 crate: `komainu-domain`、`komainu-application`、`komainu-http`、`komainu-jose`、`komainu-adapter-postgres`、`komainu-server`
- 関連する設計書: [ロードマップと領域の一覧](../README.md)、[core](../core/README.md)、[clients](../clients/README.md)、[keys](../keys/README.md)、[resource-server](../resource-server/README.md)、[JWE による暗号化](encryption.md)、[証明書に結び付いたアクセストークン](mtls.md)

## 1. 概要

アクセストークンの形式と、発行したトークンを使う側（リソースサーバー）と取り消す側（クライアント）に向けた 3 つのエンドポイントを扱う。

- 形式。アクセストークンはクライアントごとに、不透明（opaque）か JWT（RFC 9068）のどちらかで発行する。JWT は `typ: at+jwt` で署名し、リソースサーバーが `GET /jwks` の鍵で自分で検証できる。
- 対象の絞り込み。`resource` パラメータ（RFC 8707）で、トークンの `aud` を、クライアントが許されたリソースサーバーに絞る。`aud` は不透明トークンにも保存する。
- Introspection（`POST /introspect`）。リソースサーバーがトークンの有効性と内容を問い合わせる。応答は JSON か、署名した JWT（RFC 9701）である。
- 失効（`POST /revoke`）。クライアントが自分のトークンを取り消す。
- 送信者制約（DPoP、RFC 9449）。`POST /token` の Proof を検証し、その公開鍵に結び付けたアクセストークンとリフレッシュトークンを発行する（§4.11）。
- 送信者制約（証明書、RFC 8705 §3）。mTLS で認証したクライアントなどのアクセストークンとリフレッシュトークンを、TLS クライアント証明書に結び付けて発行する（§4.13）。
- 暗号化（JWE）。JWT アクセストークンを、登録したリソースサーバーの鍵で暗号化して発行できる。JWT 形式の Introspection 応答は、クライアントの鍵で暗号化できる（§4.12）。

クライアントの登録内容の検証と管理 CLI は [core](../core/README.md)、DCR と CIMD で作るクライアントは [clients](../clients/README.md) が扱う。署名鍵の管理と `/jwks`、メタデータの公開内容、リソースサーバー側の検証ライブラリは、それぞれ別の領域の文書（[`keys/`](../keys/README.md)、[`metadata/`](../metadata/README.md)、[`resource-server/`](../resource-server/README.md)）が扱う。

## 2. 責務と範囲

### やっていること

- クライアントごとの `access_token_format`（`opaque` か `jwt`）、`access_token_audiences`、`access_token_signing_alg`（`RS256` か `ES256`）
- RFC 9068 の JWT アクセストークンの発行（全グラント）と、その SHA-256 ハッシュの保存
- `resource`（RFC 8707）の受け付け、対象 resource の認可要求・同意・認可コード・グラントへの記録、トークンごとの audience の決定と保存
- `POST /introspect`（RFC 7662）と、呼び出し元の権限 `introspection_allowed`、呼び出し元の resource の一覧 `introspection_resources`
- `Accept: application/token-introspection+jwt` による JWT 形式の応答（RFC 9701）と、クライアントごとの署名アルゴリズム `introspection_signed_response_alg`
- `authorization_details`（RFC 9396）の JWT アクセストークンと Introspection への反映、`locations` の audience への反映（§4.10）
- DPoP（RFC 9449）。`POST /token` の Proof の検証と `jti` の再送防止、DPoP トークンの発行（`token_type: DPoP`、`cnf.jkt`）、公開クライアントのリフレッシュトークンの結び付け、任意の `DPoP-Nonce`、認可要求の `dpop_jkt`、Introspection の `token_type: DPoP` と `cnf.jkt`（§4.11）
- 証明書に結び付いたトークン（RFC 8705 §3）。`cnf.x5t#S256` の発行、公開クライアントのリフレッシュトークンの結び付け、Introspection の `cnf`、DPoP との優先順、`mtls_endpoint_aliases`（§4.13）
- `POST /revoke`（RFC 7009）
- リソースサーバーの登録簿（暗号化の鍵）、JWT アクセストークンの暗号化（RFC 9068 §6）、JWT 形式の Introspection 応答の暗号化（RFC 9701 §5）、トークンの長さの上限、Introspection の `jti`（[encryption.md](encryption.md)）
- DCR と CIMD のクライアントのアクセストークンの形式と署名アルゴリズムを、サーバー設定で選ぶこと
- 管理 CLI の項目（`--access-token-format` など）と、起動時の警告

### やらないこと

- JWT に `auth_time`・`acr`・`amr`・`groups`・`roles`・`entitlements` などの任意クレームを入れない。認証コンテキストは #34 が扱う
- JWE の暗号化は、リソースサーバー（RS）の登録簿に載せた RS 向けの JWT アクセストークンと、`introspection_encrypted_response_alg` / `enc` を設定したクライアント向けの JWT 形式の Introspection 応答だけである。設計と契約は [encryption.md](encryption.md)（#145）。それ以外のトークンは署名だけで、暗号化しない。DCR と CIMD で Introspection の暗号化を登録することはできない
- resource に応じて scope を縮小（downscoping）しない。トークンの `scope` は認可した値のままである（#146）
- アクセストークンの有効期間をクライアントごとに持たない。全クライアントで `access_token_ttl` を共通に使う（#144）
- リフレッシュトークンを Introspection の対象にしない。リソースサーバーはリフレッシュトークンを持たず、他人のリフレッシュトークンの状態を見せないためである
- Bearer トークンによる Introspection 呼び出し元の認証、public client による呼び出しを許さない
- `/introspect` に CORS、レート制限、応答のキャッシュを付けない。成功した Introspection は監査に残さない。リソースサーバーが要求ごとに呼ぶので、監査の表が膨らむためである。メトリクスで数える
- `resource` の正規化をしない。入力のまま保存し、バイト単位で完全一致を見る
- 許可する resource を決めるサーバー全体の登録簿を持たない。許可する resource はクライアントごとの一覧である。RS の登録簿（`resource_servers`）はアクセストークンの暗号化の鍵を引くためだけにあり、許可の判定には使わない（[encryption.md](encryption.md#rs-の登録簿)）
- クライアントによる形式の選択（登録メタデータで選ぶこと）を認めない。リソースサーバーが検証できる形式は運用者が知っている
- 認可エンドポイントと `/revoke`・`/introspect` で `DPoP` ヘッダーを読まない。RFC 9449 は認可要求に Proof を求めず（`dpop_jkt` で鍵を渡す）、`/revoke` と `/introspect` は Proof で認証しない。`POST /par` は読む（[core の PAR](../core/par.md#par-の-dpop-proof)）
- DPoP の Proof の署名アルゴリズムは ES256 と RS256 だけである。`komainu-jose` がほかを扱わない
- `dpop_bound_access_tokens` のクライアントの Proof を `/par` で必須にしない。強制は `/token` で行う
- DPoP の Proof の失敗を監査に残さない。メトリクスのエラーコード別の数だけで数える（#221）

## 3. 構成

- `komainu-domain`: `Client` の不変条件、`ResourceUri`（Resource URI の検証）、`OpaqueToken`（1〜16384 バイト）、`AccessToken`（audience を持つ）、`Grant`（対象 resource を持つ）。
- `komainu-application`: `TokenService`（`token/` にトークン発行、`introspect`、`introspect_jwt`、`revoke`、`verify_access_token`）。JWT の組み立ては `token/access_jwt.rs`、audience の決定は `token/target.rs`。`admin`（クライアントの登録・更新と、起動時の検査用の問い合わせ）、`config`（DCR と CIMD のポリシーの検査）。
- `komainu-http`: `POST /introspect`、`POST /revoke`、エラー応答の組み立て（`oauth_error.rs`）、メトリクス。`/revoke` は CORS に対応する（→ [core §4.21](../core/README.md#ブラウザベースのアプリcors)）。
- `komainu-jose`: JWE の暗号化（`jwe`。→ [keys §4.21](../keys/README.md#421-jwe-の暗号化と復号)）、JWT の署名と、提示された JWT のペイロードの署名なしの読み取り（`jwt::peek_unverified`）、DPoP の Proof の検証（`dpop`。AS と RS が共用する。→ [keys §4.19](../keys/README.md#419-dpop-の-proof-の検証)）。
- `komainu-adapter-postgres`: `clients`・`access_tokens`・`grants`・`consents`・認可要求・認可コードの列。
- `komainu-server`: 管理 CLI の `client create` / `client update`、`komainu serve` の起動時の警告、設定の `[registration]`・`[client_metadata_document]`。

```mermaid
flowchart LR
    C[クライアント] -- /token resource --> T[TokenService]
    T -- 発行 --> S[(access_tokens\nhash, audiences)]
    T -- JWT の署名 --> K[署名鍵サービス]
    RS[リソースサーバー] -- JWT を自分で検証 --> J[/jwks/]
    RS -- POST /introspect --> T
    C -- POST /revoke --> T
    T -- 失効 --> G[(grants)]
```

不透明トークンも JWT も、トークンの SHA-256 ハッシュを `access_tokens` に保存する。`/revoke`・`/introspect`・`verify_access_token` は、署名を見ずにこのハッシュで引く。

## 4. 振る舞いの決定

### 4.1 アクセストークンの形式

クライアントは次の 3 項目を持つ。

| 項目 | 意味 | 既定 |
|---|---|---|
| `access_token_format` | `opaque` か `jwt` | `opaque` |
| `access_token_audiences` | 許可する Resource URI の一覧 | 空 |
| `access_token_signing_alg` | JWT の署名アルゴリズム（`RS256`、`ES256`） | `RS256` |

不変条件は次のとおりである。

- `access_token_audiences` は、`opaque` では 0〜10 件、`jwt` では 1〜10 件である。11 件以上と重複は許さない。
- `access_token_signing_alg` は `opaque` でも保持し、使わない。ドメインの `SigningAlgorithm` に既定値はなく、呼び出し側が `RS256` を明示する。

全グラント（`authorization_code`、`refresh_token`、`client_credentials`、`jwt-bearer`）が、この形式でアクセストークンを発行する。`token_type` は `Bearer` である（DPoP の Proof があれば `DPoP`。§4.11。証明書に結び付けても `Bearer`。§4.13）。

#### JWT の中身

ヘッダーは `alg`・`typ`（`at+jwt`）・`kid` だけである。`alg` が `none` と HMAC は使わない。クレームは次のとおりである。`nbf` は付けない。秘密はクレームに入れない。

| クレーム | 値 |
|---|---|
| `iss` | issuer（末尾の `/` を除く） |
| `sub` | グラントの利用者。`client_credentials` では `client_id` |
| `aud` | トークンの audience（§4.2）。1 件は文字列、2 件以上は登録順の配列 |
| `iat`、`exp` | 発行時刻と `iat + access_token_ttl` |
| `jti` | 乱数 16 バイトの UUID v4 |
| `client_id` | 発行先のクライアント |
| `scope` | 空白区切り。空なら省く |
| `authorization_details` | 発行した要素（RFC 9396）の配列。なければ省く（§4.10） |
| `cnf` | DPoP トークンのときは `{"jkt": <Proof の鍵のサムプリント>}`（RFC 9449 §6.1。§4.11）、証明書に結び付いたトークンのときは `{"x5t#S256": <葉の証明書の DER の SHA-256>}`（RFC 8705 §3.1。[§4.13](#413-証明書に結び付いたアクセストークンrfc-8705-3)） |

`client_credentials` の `sub` は `client_id` そのままである。リソースサーバーは `sub == client_id` のとき、利用者のトークンではないと見分けられる。

#### 発行できないとき

署名サービスがない、アルゴリズムが有効でない、有効な鍵がない、署名に失敗した、トークンが 15360 バイト（受け取り側の上限 16384 から 1024 を引いた値）を超える、暗号化する RS の鍵を得られない・暗号化に失敗した、のどれでも `server_error`（500）になる。作業単位を commit しないので、グラントもトークンも残らず、認可コードは未使用のままである。目安として、audience 10 件（各 255 バイト）、RS256、短いスコープは 8192 バイトに収まる。暗号化したトークン（JWE）は鍵の包み方と enc で長さが変わるが、同じ 15360 バイトを超えたら発行しない（[encryption.md](encryption.md#長さの上限)）。

署名鍵の取り出し（`PreparedSigners::prepare`）は、作業単位を開く前に行う。鍵のキャッシュ（60 秒）が切れると接続をもう 1 本使うため、作業単位の中で呼ぶと、同時要求で接続プールが詰まる。代わりに、`[signing]` が有効なら opaque の要求にもキャッシュの確認がかかる（60 秒に 1 回、DB を読む）。

#### 検証の手順（リソースサーバー）

RFC 9068 §4 に従い、リソースサーバーは次を確かめる。`typ` が `at+jwt`（大文字小文字を区別せず、`application/at+jwt` も可）、`alg` が期待値（`none` を拒否）、`kid` で `/jwks` の鍵を選ぶ（未知の `kid` では取り直す）、`iss` がメタデータの issuer、`aud` に自分の Resource URI、`exp`、`scope`。実装は `komainu-resource-server` が持つ（→ [resource-server §4.5](../resource-server/README.md#45-jwt-の手元検証jwtverifier)）。

### 4.2 audience と Resource Indicators

#### 用語

- Resource URI: `ResourceUri` の規則に合う、リソースサーバーを表す URI。
- 許可リスト: クライアントの `access_token_audiences`。
- 対象 resource: 認可の時点で決まる、そのグラントで使えるリソースサーバーの一覧。許可リストの部分集合である。
- audience: 1 つのアクセストークンの `aud`。対象 resource の部分集合である。

#### Resource URI の検証

入力のまま保存し、比較は文字列の完全一致である。正規化しない。条件は次のとおりである。

- 1〜255 バイト。空白、制御文字、`\`、`#`、`?` を含まない。非 ASCII（IDN）は不可
- `https`、または loopback（`localhost`、`127.0.0.1`、`[::1]`）の `http`。userinfo は不可、port 0 は不可
- `urn:` と相対参照は不可
- 末尾の `/` の有無と、大文字小文字は別の値になる

#### 認可要求

`resource` は繰り返して指定できる（パラメータ重複の検査の対象外）。空の値（`resource=`）は「省略」ではなく `invalid_target` である。

- 各値を `ResourceUri` として検査し、重複を除いて最初に現れた順に並べる。
- 省略したときは、許可リスト全件を対象 resource にする（0 件なら空）。
- 不正な値、または許可リストにない値が 1 つでもあれば、`redirect_uri` に `error=invalid_target`（`state` と `iss` 付き）を返す。ただし、すぐにリダイレクトするのは、ログイン済みで、DCR と CIMD 以外のクライアントのときだけである。それ以外は、エラーを保留として保存し、ログイン画面（`LoginRequired`）か、ログイン済みなら確認画面（`ErrorRedirectConfirmation`）を経てからリダイレクトする（→ [clients §4.8](../clients/README.md#48-自己申告のクライアントの画面と認可エラー)）。認可要求は作らず、監査しない。`error_description` は固定で、`resource is not a valid resource uri` か `resource is not allowed for this client` である。許可リストの中身は出さない。
- 判定は、スコープの解決（`invalid_scope`）の後、PKCE の検査の前に行う。

#### 同意

同意画面に、対象 resource を「Resource servers」として表示する（空なら欄を出さない）。許可した同意は、スコープと resource のどちらも和集合にして保存する。保存済みの同意で画面を省くのは、機密クライアントで、要求のスコープが保存済みのスコープの部分集合、かつ要求の resource が保存済みの resource の部分集合のときだけである。公開クライアントは毎回画面を出す。監査 `consent.granted` の detail に resource が入る。

#### トークン要求の audience の決定

`authorization_code`・`refresh_token`・`client_credentials`・`jwt-bearer` のすべてで、次の手順で audience を決める。

1. 候補を決める。`authorization_code` は認可コードの対象 resource、`refresh_token` はグラントの対象 resource、`client_credentials` と `jwt-bearer` は許可リスト全件である。
2. `resource` が指定されていれば、各値が候補にあるかを調べる（なければ `invalid_target`、`resource is not allowed for this grant`。不正な URI は `resource is not a valid resource uri`）。
3. 省略されていれば、候補が 0 件なら audience は空、1 件ならその 1 件、2 件以上なら `invalid_target`（`resource is required for this client`）である。
4. 決まった audience が、今の許可リストにすべてあるかを調べる。なければ `invalid_target`（`resource is no longer allowed for this client`）。許可リストから外した値を含むグラントでも、残った値だけを指定すれば発行できる。
5. `jwt` のクライアントで audience が空なら、`invalid_target`（`a jwt access token requires a resource`）である。

`client_credentials` と `jwt-bearer` では、決まった audience をそのグラントの対象 resource にする。`refresh_token` はグラントの対象 resource を変えず、次のリフレッシュで別の部分集合を選べる。

`invalid_target` は 400 で返し、グラントもトークンも作らない（認可コードは未使用のまま、commit しない）。リプレイの検知と `invalid_grant` が先に判定される。`invalid_target` は監査しない。メトリクス `komainu_token_requests_total` の `result` に `invalid_target` が入る。発行に成功したときの監査 `token.issued` に、audience（空白区切り）が入る。`AccessToken::issue` は、audience がグラントの対象 resource の部分集合でなければ `InvalidState` にする。

境界値の例は次のとおりである。

| 状況 | 結果 |
|---|---|
| 許可リスト `[A, B]`、認可要求 `resource=B&resource=A&resource=B` | 対象 resource は `[B, A]` |
| 末尾の `/` だけが違う | `invalid_target` |
| 許可リスト `[A]`、`resource` を省略 | `aud` は `[A]` |
| 許可リスト `[]`、`resource=A` | `invalid_target` |
| 対象 `[A, B]` のグラントで許可リストを `[A]` にしたあとのリフレッシュ | `resource=A` は発行できる。`B` と省略は `invalid_target` |

#### 保存

audience は `access_tokens.audiences` に、不透明トークンでも JWT でも保存する。Introspection と `verify_access_token` は、JWT を読まずにこの列を使う。

### 4.3 失効と JWT

JWT のハッシュも `access_tokens` に保存するので、`/revoke`、認可コードの再使用によるグラントの失効、クライアントの無効化は JWT にも効く。ただし、JWT を自分で検証するリソースサーバーには失効が届かず、`exp` までそのトークンを受け入れる。すぐに反映させたいリソースサーバーは `/introspect` を使う。短い `access_token_ttl` も対策になる。

`ApplicationConfig::validate` は、`signing.retire_overlap >= access_token_ttl` を求める。退役した鍵でも、発行済みの JWT が期限まで検証できるためである。

`OpaqueToken` の上限は 16384 バイトである（暗号化したアクセストークンを受け取れるように 8192 から上げた。発行するトークンの上限は 15360 バイトで、フォームの本文の上限 16384 の中に必ず収まる）。提示されたトークンを解析する入口が 1 つなので、JWT 用の別の型を作らない。client secret・認可コード・リフレッシュトークン・cookie・フォームの解析にもこの上限が及ぶが、いずれもハッシュで照合するだけなので害はない。

### 4.4 Introspection

`POST /introspect`（`application/x-www-form-urlencoded`）は、`token`（必須）と `token_type_hint`（任意）を受け取る。

#### 呼び出し元

呼び出し元のリソースサーバーは、クライアントとして登録する。次の 2 項目を持つ。

| 項目 | 意味 | 不変条件 |
|---|---|---|
| `introspection_allowed` | Introspection を許す。既定は `false` | 機密クライアントだけ。public client で `true` にすると `ClientInvariant("introspection_allowed requires a confidential client")` |
| `introspection_resources` | 呼び出し元のリソースサーバー自身を表す Resource URI | `introspection_allowed` が `true` なら 1〜10 件必須。`false` なら 1 件以上でエラー。重複不可 |

認証は `/token` と同じ仕組み（`client_secret_basic`、`client_secret_post`、`private_key_jwt`、mTLS の `tls_client_auth` と `self_signed_tls_client_auth`）である。`private_key_jwt` の `aud` は、issuer、`{issuer}/token`、`{issuer}/introspect` のどれかを含めばよい（FAPI のクライアントは issuer の文字列だけ。[FAPI モード](../clients/fapi2.md#制約の一覧)。FAPI でないクライアントは、`mtls_base_url` を設定したときの別名の URL も受け付ける。[tokens の別名](../tokens/mtls.md#as-メタデータと別名)）。`{issuer}/revoke` は受け付けない。

`introspection_allowed` を `false` にするとき、登録済みの `introspection_resources` を消すには `--clear-introspection-resources` を同時に指定する。

#### 判定

- トークンは、`verify_access_token` と同じ条件で有効と見なす。ハッシュが `access_tokens` にあり、期限内で、グラントが active で、発行先のクライアントが active である。利用者の無効化は見ない。
- 有効なトークンの audience と、呼び出し元の `introspection_resources` に共通の値がなければ、`active: false` にする（RFC 9701 §5 の MUST）。audience が空のトークンと、`introspection_resources` が空の呼び出し元は、常に `active: false` になる。JSON 応答も JWT 応答も同じ判定である。
- 未発行、形式不正、期限切れ、グラント失効（`/revoke`、認可コードの再使用、リフレッシュトークンの再使用など）、クライアントの無効化、リフレッシュトークンは、いずれも `{"active":false}` だけを返す。理由は区別しない。
- `token_type_hint` は無視する。未知の値でもエラーにしない。

#### 応答

有効なトークンには 200 で次の JSON を返す。

| メンバー | 値 |
|---|---|
| `active` | `true` |
| `scope` | 発行したスコープ |
| `client_id` | 発行先のクライアント |
| `sub` | 利用者の UUID。`client_credentials` では `client_id` |
| `iat`、`exp` | 発行時刻と期限 |
| `iss` | issuer |
| `aud` | 保存した audience 全件。1 件は文字列、2 件以上は配列 |
| `jti` | JWT のときだけ。ペイロードを署名なしで読む（`jwt::peek_unverified`。ハッシュの一致で発行元が保証される） |
| `authorization_details` | 発行した要素の配列。なければ省く（§4.10） |

`username` と `nbf` は返さない。応答に秘密（トークン、ハッシュ、client secret）を含めない。`aud` を JWT から読まず保存した値から返すので、不透明トークンも同じ形で答えられる。

#### エラー

| 状況 | 応答 |
|---|---|
| フォームでない `Content-Type`、`token` がない・空、パラメータの重複、認証の形が不正 | 400 `invalid_request`（`token` の欠落と重複は認証より先に判定する） |
| 認証情報がまったくない | 400 `invalid_request`。`WWW-Authenticate` なし、監査なし（RFC 9701 §5 の Note） |
| 認証に失敗 | 401 `invalid_client`。Basic を試みたときは `WWW-Authenticate: Basic realm="komainu"`。監査 `client_authentication.failed` |
| `introspection_allowed = false`（public client も、認証が通った後にここに入る） | 401 `invalid_client`。監査 `token_introspection.not_allowed`。トークンは調べない |
| クライアントのメタデータが一時的に使えない | 503 `temporarily_unavailable` |
| ストアの障害 | 500 `server_error` |

200 もエラーも `Content-Type: application/json;charset=UTF-8`、`Cache-Control: no-store`、`Pragma: no-cache` である。CORS のヘッダーは付けず、`OPTIONS` のルートもない。成功の Introspection は書き込まない。書くのは、認証失敗と権限なしの監査と、`private_key_jwt` の `jti` の記録だけである。

メトリクス `komainu_introspection_requests_total` が、結果（`active`、`inactive`、エラーコード）を数える。

#### アプリケーションの型

`TokenService::introspect(ctx, auth, IntrospectionRequest)` が `Result<Introspection, IntrospectionError>` を返す。`Introspection` は `Inactive` か `Active(IntrospectedToken)` である。`IntrospectionError` は `InvalidRequest`・`InvalidClient { basic_attempted }`・`TemporarilyUnavailable`・`Server` で、`code()` がそれぞれ `invalid_request`・`invalid_client`・`temporarily_unavailable`・`server_error` を返す。

### 4.5 JWT 形式の Introspection 応答

リソースサーバーが `Accept: application/token-introspection+jwt` を付けると、署名した JWT で答える。

#### 署名アルゴリズム

クライアントごとの `introspection_signed_response_alg`（`RS256` か `ES256`）で署名する。CLI の既定は `ES256` である（既定の `[signing].algorithms` で署名でき、FAPI 2.0 は `RS256` を許さない）。`introspection_allowed` や public client かどうかによらず、どのクライアントにも設定できる。署名が有効なとき、`introspection_allowed` のクライアントのアルゴリズムが `[signing].algorithms` にないと、登録・更新を `AdminError::IntrospectionAlgorithmNotEnabled` で拒否する。署名が無効なとき、`introspection_allowed` でないときは検査しない（署名が無効なのは、JWT 形式の応答を求める者がいないための意図した設定でありうる）。

更新の検査は、更新後のクライアントに対して行うので、保存済みのずれたクライアントの名前などの無関係な項目を変える更新も拒否する。直すには、同じ更新でアルゴリズムを有効な値にするか、`introspection_allowed` を偽に（`introspection_resources` も空に）する。`introspection_allowed` を偽にするだけでは、`introspection_resources` に `introspection_allowed` が要る不変条件で拒否される。保存済みのクライアントの値は書き換えない。`RS256` で検証しているリソースサーバーを、断りなく壊さないためである。DCR と CIMD のクライアントの値は、クライアントが選べず、`RS256`（FAPI モードのクライアントは `ES256`。[FAPI モード](../clients/fapi2.md#入口ごとの既定値と正規化)）で、これらの経路は `introspection_allowed` が偽なので検査に当たらない。管理者が `update_client` で DCR のクライアントに Introspection を許可したときは、ほかのクライアントと同じ検査が効く（CIMD のクライアントは更新できない）。

#### 応答

200、`Content-Type: application/token-introspection+jwt`（パラメータなし）、`Cache-Control: no-store`、`Pragma: no-cache`。本文は JWS Compact Serialization の JWT だけである。

- ヘッダーは `alg`・`typ`（`token-introspection+jwt`）・`kid` だけである。
- クレームはちょうど `iss`（issuer）、`aud`（呼び出し元の `client_id`。文字列）、`iat`、`token_introspection` の 4 つである。`token_introspection` は、同じトークンへの JSON 応答と同じオブジェクト（無効なら `{"active":false}`）である。`sub` と `exp` は入れない。JWT アクセストークン用の検証器は `exp` を必須とするので、取り違えて使えないようにするためである。
- 無効なトークンも、200 の JWT で `{"active":false}` を返す。
- 400・401・500 のエラーは、JWT を求めた要求でも JSON である。権限のない呼び出し元は 401 で、署名しない。

#### 署名できないとき

署名サービスがない（`[signing]` が無効）、クライアントのアルゴリズムが `[signing].algorithms` にない、そのアルゴリズムの有効な鍵がない、署名に失敗した、のどれでも 500 `server_error`（JSON）を返し、原因を `tracing::error!` で記録する。トークンが無効な場合も同じである。406 を返したり JSON に戻したりすると、設定の誤りを隠すので採らない。署名が無効なときと、保存済みのクライアントのアルゴリズムが（検査の導入前の登録や設定の変更で）有効でないときは 500 になる。後者は起動時に警告する（§4.8）。

署名は、Introspection の作業単位を捨てた後に行う。`SigningKeyService::sign_jwt` は鍵のキャッシュが切れるとストアに接続するので、接続の入れ子を避けるためである。

#### `Accept` の解釈

`Accept` のすべてのヘッダー値を `,` で分け、`;` でパラメータを分ける。メディア範囲が `application/token-introspection+jwt`（ASCII の大文字小文字を区別しない）で、`q` が 0（`q=0`、`0.0`、`0.00`、`0.000`）でなければ JWT を求める要求とする。`*/*`、`application/json`、`Accept` なしは JSON である。`q` による優先度は比べない。`Vary` は付けない（`no-store` で共有キャッシュに残らない）。

JSON の表現は `Introspection` の `Serialize` に置き、JSON 応答と JWT のクレームの同一性を型で保証する。メソッドは `TokenService::introspect_jwt` で、`SignedIntrospection { introspection, jwt }` を返す。

### 4.6 失効

`POST /revoke`（`application/x-www-form-urlencoded`）は、`token`（必須）と `token_type_hint`（任意）を受け取る。認証は `/token` と同じ（`client_secret_basic`、`client_secret_post`、`private_key_jwt`、mTLS の 2 方式、`clients.allow_public` が有効なときの public client の `client_id` だけの認証）である。

- アクセストークンでもリフレッシュトークンでも、提示された時点で、そのグラントを失効させる。トークン単体の失効状態は持たない。トークンはグラントが active の間だけ有効なので、同じグラントのアクセストークンとリフレッシュトークンが同時に無効になる。理由は `client_request` で、監査 `grant.revoked` に残る。
- 期限切れのトークンや、ローテーション済みのリフレッシュトークンでも、ハッシュが見つかれば、そのグラントを失効させる。このとき `refresh_token.replay_detected` は記録しない。消去（purge）済みのトークンは、見つからない扱いである。
- 未知のトークンと形式が不正なトークンには、200 で何もしない。失効済みのグラントも 200 である。
- 別のクライアントに発行されたトークンは、グラントの状態を見ずに 400 `invalid_grant`（`The token was issued to another client.`）である。監査 `token_revocation.client_mismatch`（details は `token_type` と `grant_id`）を残す。
- パラメータの検査（`token` の欠落と重複）は、認証より先に行う（`/token` と同じ順）。`token_type_hint` の未知の値は無視する。
- `token_type_hint` は検索の順序だけに使う（`refresh_token` ならリフレッシュトークンを先に探す）。`unsupported_token_type` は返さない。両方を失効できるためである。
- エラーは 400 `invalid_request`、401 `invalid_client`（Basic を試みたときは `WWW-Authenticate`）、503 `temporarily_unavailable`、500 `server_error` である。RFC 7009 §2.2.1 の `Retry-After` は付けない。応答は `no-store` である。メトリクスは `komainu_revocation_requests_total` である。
- `/revoke` は CORS に対応し、public client の `client_id` でオリジンを判定する（→ [core §4.21](../core/README.md#ブラウザベースのアプリcors)）。メタデータの `revocation_endpoint` で公開する。

実装は `TokenService::revoke` と `komainu-http` の `revoke.rs` である。

### 4.7 メタデータ

`introspection_endpoint` は `{issuer}/introspect` である。`introspection_endpoint_auth_methods_supported` は、失効エンドポイントの方式から `none` を除いたものである。`introspection_endpoint_auth_signing_alg_values_supported` は、失効エンドポイントと同じである（空なら省く）。署名が有効なときは `introspection_signing_alg_values_supported` に、`[signing].algorithms` の順で名前を並べる。署名が無効なら省く。メタデータ全体は [metadata](../metadata/README.md#42-メンバーと出どころ) が扱う。

### 4.8 運用

#### 管理 CLI

`komainu client create` と `komainu client update` に、次の項目がある。`client show` などの出力にも表示する。

| オプション | 意味 |
|---|---|
| `--access-token-format <opaque\|jwt>` | 形式 |
| `--access-token-audience <URI>` | 繰り返せる。`update` は全件を置き換える。opaque でも使える |
| `--access-token-signing-alg <RS256\|ES256>` | JWT の署名アルゴリズム |
| `--clear-access-token-audiences` | audience を空にする。`update` 専用で、`--access-token-audience` と同時には指定できない |
| `--introspection-allowed` | `create` のフラグ。`update` は `<true\|false>` |
| `--introspection-resource <URI>` | 繰り返せる。`update` は全件を置き換える |
| `--clear-introspection-resources` | 呼び出し元の resource を空にする。`update` 専用で、`--introspection-resource` と同時には指定できない |
| `--introspection-signed-response-alg <RS256\|ES256>` | Introspection の JWT 応答の署名アルゴリズム |

不変条件に反する指定、`AccessTokenAlgorithmNotEnabled`、`IntrospectionAlgorithmNotEnabled` は、終了コード 2 である。`register` と `update` は、`access_token_format` が `jwt` のとき、署名のアルゴリズムが、署名サービスが有効にしているアルゴリズムに含まれるかを（更新後の値で）検査する。署名鍵が実際にあるか（`NoActiveKey`）は、登録時には確かめない。起動後のローテーションで作られるので、足りなければ発行時に 500 になる。

#### 起動時の警告

`komainu serve` は、初回の鍵のローテーションの後、リスナーを開く前に次を調べ、該当するクライアントごとに警告をログに出す。起動は続ける。

- 署名が有効でないアルゴリズムを指す JWT クライアント（`AdminService::clients_with_disabled_access_token_alg`。1000 件ずつページ送りで調べる）
- `introspection_allowed` が `true` で、`introspection_resources` が空のクライアント（`AdminService::introspection_clients_without_resources`）。そのクライアントへの Introspection は、すべて `active: false` になる
- 署名が有効なとき、`introspection_signed_response_alg` が `[signing].algorithms` にない Introspection クライアント（`introspection_allowed`。`AdminService::introspection_clients_with_disabled_alg`）。そのクライアントへの JWT 形式の Introspection 応答は 500 になる

#### 永続化

`clients` の列とマイグレーションは次のとおりである。0007 が `access_token_format`・`access_token_audiences`・`access_token_signing_alg`、0008 が `introspection_allowed`、0009 が `introspection_signed_response_alg`、0010 が `introspection_resources`（と、認可要求・認可コード・同意・グラントの `resources`、`access_tokens.audiences`）である。

DCR と CIMD のクライアントの `introspection_signed_response_alg` は、クライアントが選べず、`RS256` である。FAPI モードのクライアントは `ES256` である（[FAPI モード](../clients/fapi2.md#入口ごとの既定値と正規化)）。

0010 は、既存のグラント、未使用の認可コード、処理中の認可要求の resource を、クライアントの `access_token_audiences` で埋める。以前のグラントは登録した全 audience 向けだったので、同じ意味になる。これを写さないと、JWT クライアントのリフレッシュが失敗する。同意とアクセストークンには resource を移さない（移すのはグラントなどだけである）。

### 4.9 DCR と CIMD のクライアントのポリシー

DCR（RFC 7591）と CIMD のクライアントは、既定では常に opaque のトークンを受け取る。JWT をローカルで検証するリソースサーバーは、これを受け付けられない。運用者は、サーバー設定で DCR と CIMD のそれぞれに形式と署名アルゴリズムを選べる。

#### 設定

`[registration]` と `[client_metadata_document]` に次の項目がある。値は大文字小文字を区別する（`signing.algorithms` と同じ）。

| 項目 | 値 | 既定 |
|---|---|---|
| `access_token_format` | `"opaque"`、`"jwt"` | `opaque` |
| `access_token_signing_alg` | `"ES256"`、`"RS256"`（`jwt` のときだけ使う） | `ES256` |

知らない値は `ConfigError`（`registration.access_token_format: unknown format: {値}` など）で、終了コード 2 になる。署名の有効化には `encryption_key`（32 バイトの標準 base64）が必要である。

#### ポリシーとクライアントの組み立て

`RegistrationPolicy` と `ClientMetadataDocumentPolicy`（どちらも `#[non_exhaustive]`）が `access_token_format` と `access_token_signing_alg` を持ち、builder の `with_access_token_format` と `with_access_token_signing_alg` で設定する。クライアントを組み立てるとき、`jwt` ならポリシーのアルゴリズムを、`opaque` なら必ず `RS256` を入れる。opaque のクライアントの行を、設定の既定値によらず同じに保つためである。CIMD の再取得で、アルゴリズムだけの違いが `client.updated` の監査を生まないようにする。

形式は、DCR の登録と `PUT`、CIMD の取得と再取得で保存する。設定を変えた後は、既存のクライアントが次の `PUT` か次の再取得（キャッシュの `expires_at` 後）で置き換わる。グラント（リフレッシュトークン）は失効しない。既存のクライアントの一括移行はしない。

#### 起動時の検査

`ApplicationConfig::validate` は、使われるポリシー（DCR は mode が `Disabled` 以外、CIMD は有効）で `access_token_format` が `jwt` のとき、順に次を検査する。DCR を先に検査する。

1. `access_token_audiences` が空 → `JwtAccessTokenWithoutAudience(section)`
2. `signing` がない → `JwtAccessTokenWithoutSigning(section)`
3. アルゴリズムが `signing.algorithms()` にない → `JwtAccessTokenAlgorithmDisabled { section, alg }`

`section` は `"registration"` か `"client_metadata_document"` である。`ApplicationConfigError` は `#[non_exhaustive]` でなく、変種の追加は破壊的な変更である。`komainu-server` は `Settings::from_config` 経由で終了コード 2 にする。`access_token_audiences` の件数の上限（10）と重複の検査も、起動時に行う（→ [clients §4.9](../clients/README.md#49-ポリシーの設定と検査)）。

MCP の例（`komainu-resource-server` の `jwt_mcp_server`）と `scripts/mcp-e2e/run.sh` は、この形式の組み合わせの動作を確かめる（→ [resource-server §4.10](../resource-server/README.md#410-結合確認)）。

### 4.10 authorization_details（RFC 9396）

認可要求とトークン要求で受け付けた `authorization_details` の検査、同意、絞り込みは [core の RAR](../core/rar.md#振る舞いの決定) が書く。ここでは、発行したトークンへの反映と、audience との関係を書く。

- **JWT アクセストークン**: 発行した要素（なければ省く）を、トップレベルのクレーム `authorization_details` に JSON の配列として入れる（RFC 9396 §9.1）。クレームに入れる要素は、要素の `locations` が `aud` に含まれるかを見ずに、発行した全要素である。`komainu-resource-server` の検証結果（`VerifiedToken`）は、JWT のクレームと Introspection の応答から `authorization_details` を読んで持つが、リソースサーバーが自分で `locations` と `aud` を照らし合わせる（audience に関係する要素だけに絞る RECOMMENDED は #171）。
- **Introspection**: 有効な応答（JSON と JWT 形式の `token_introspection`）に、空でなければ `authorization_details` を入れる。audience による絞り込み（§4.4）は変えない。
- **目安の大きさ**: audience 10 件（各 255 バイト）と 2048 バイトの `authorization_details` を持つ RS256 の JWT が 8192 バイトに収まる。超えたら §4.1 のとおり `server_error` である。
- **`locations` と audience**: 認可要求の `locations` は `resource` と同じ許可リストで検査し、対象 resource に足す（同意画面と認可コードの対象 resource に反映する。同意の記憶には入れない）。トークン要求の audience は次のとおりになる。

  | トークン要求の `resource` | 発行する要素の `locations` | audience |
  |---|---|---|
  | あり | あり・なし | `resource` の値（§4.2 の規則）。`locations` は足さない |
  | なし | あり | `locations` の和集合。認可要求で `resource` に指定しただけの値は入らない（欲しければ `resource` を指定する） |
  | なし | なし | §4.2 の規則（候補が 1 件ならそれ、2 件以上は `invalid_target`、JWT で空なら `invalid_target`） |

  `resource` を指定したとき、発行する要素の `locations` が audience に含まれなくても発行する。`locations` は要素の中身として運ぶ。`client_credentials` と `jwt-bearer` の候補は今までどおりクライアントの許可リストで、`locations` を渡すだけである。
- 監査 `token.issued` の detail には、要素の `type` を重複なく並べた `authorization_details_types` が入る。要素の中身は残さない。

### 4.11 DPoP（RFC 9449）

`POST /token` の `DPoP` ヘッダーの Proof を検証し、その公開鍵に結び付けた（sender-constrained）トークンを発行する。盗まれたアクセストークンやリフレッシュトークンを、鍵を持たない者が使えないようにするためである。Proof の構文と署名の検証は `komainu-jose` が持ち（[keys §4.19](../keys/README.md#419-dpop-の-proof-の検証)）、リソースサーバーが DPoP トークンを受け付ける側は [resource-server §4.12](../resource-server/README.md#412-dpop) が書く。`POST /par` での Proof は [core の PAR](../core/par.md#par-の-dpop-proof) が書く。

#### Proof の受け付け

- `DPoP` ヘッダーが 0 個なら Proof なしで、Bearer を発行する。2 個以上、または ASCII でない値は、アプリケーションを呼ばずに 400 `invalid_dpop_proof` にする。
- Proof は `htm` が `POST`、`htu` が issuer から作ったトークンエンドポイントの URL（クエリとフラグメントは比べない。`mtls_base_url` を設定したときは別名の URL も受け付ける。[tokens の別名](../tokens/mtls.md#as-メタデータと別名)）、`iat` が `dpop.iat_leeway_secs`（既定 60 秒、1〜600）の内であることを確かめる。`ath` は求めない。`iat` の確認は 2 段で、クライアントが分かる前は許容幅を `max(dpop.iat_leeway_secs, 10 秒)` にし、クライアント認証の後に認証したクライアントの許容幅で確かめ直す（FAPI モードのクライアントは `dpop.iat_leeway_secs` を 10〜60 秒に収めた値で、Proof の鍵の `alg` が `ES256` かも確かめる。[FAPI モード](../clients/fapi2.md#制約の一覧)）。検証の失敗、確かめ直しの失敗、`jti` が 255 バイトを超える、再送は、どれも 400 `invalid_dpop_proof` である。
- 順序は、重複パラメータ、グラント種別、Proof の検証、nonce、`jti` の記録、クライアント認証、Proof の許容幅と `alg` の確かめ直し、グラントへの対応、`dpop_bound_access_tokens`、グラントの処理である。
- `jti` は `used_assertions` に種別 `dpop_proof`、発行者を鍵のサムプリント、期限を `iat` に認証の前の許容幅を足した時刻として記録する。独自の作業単位で記録して確定し、閉じてからクライアント認証の作業単位を開く（1 つの要求が接続を同時に 2 本持たないため）。記録の後に失敗した要求（クライアント認証、グラントの処理）の Proof は、再利用できない。
- 認証の前に記録するので、認証していない者も、自分の鍵の正しい Proof を作れば行を 1 つ書き込める。これは許す。公開クライアントはそもそも認証がなく、認証の後に回しても防げない。行は期限で切れて、定期削除が消す。要求数の制限は前段（リバースプロキシなど）で行う。
- nonce は `dpop.nonce_secret` を設定したときだけ使う（既定は空で無効）。値は、発行時刻（Unix 秒、8 バイト）と、その時刻と文脈の文字列に対する HMAC-SHA256 の先頭 16 バイトをつなげた base64url で、状態を持たない。タグは定数時間で比べ、時刻は `dpop.nonce_lifetime_secs`（既定 300 秒、10〜3600）前から 5 秒先までを有効とする。秘密値を変えると発行済みの nonce は無効になり、クライアントは `use_dpop_nonce` を受けて再送する。秘密値は 32 バイト以上で、`signing.encryption_key` と同じ形式（標準の base64）なので `komainu key generate-encryption-key` の出力を使える。
- nonce が有効なとき、Proof に nonce がないか無効なら 400 `use_dpop_nonce` と新しい `DPoP-Nonce` を返す。`jti` を記録する前に確かめるので、nonce を取りに来るだけの最初の要求は `jti` を使わない。Proof のない要求には nonce を求めない（Proof が要るかどうかは `dpop_bound_access_tokens` で決まる）。成功と失敗のどちらの応答にも新しい `DPoP-Nonce` を付ける。
- ブラウザから使えるように、CORS のプリフライトは `Access-Control-Allow-Headers` に `DPoP` を含め、`/token` の応答は `Access-Control-Expose-Headers: DPoP-Nonce` を付ける。プリフライトは `/token` と `/revoke` で共用なので `/revoke` にも `DPoP` の許可が付くが、害はない。
- Proof の失敗はメトリクスのエラーコード（`invalid_dpop_proof`、`use_dpop_nonce`）で数え、監査には残さない（#221）。

#### 発行と結び付け

- Proof があれば、アクセストークンをその鍵に結び付けて `token_type: DPoP` で返す。サムプリントは各トークンの行に保存する（`NULL` は Bearer）。JWT には `cnf: {"jkt": …}` も入れる。`dpop_bound_access_tokens` が真のクライアントは Proof を必須にし、ないと 400 `invalid_dpop_proof` である。
- 認可コードとリフレッシュトークンは、結び付け先の鍵の Proof がないと使えない。

  | グラント | 条件 | 結果 |
  |---|---|---|
  | `authorization_code` | コードに `dpop_jkt` があり、Proof がないか鍵が違う | `invalid_grant`。コードを使い切らず、再送の検知（グラントの失効）も起こさない |
  | `refresh_token` | トークンに結び付けがあり、Proof がないか鍵が違う | `invalid_grant`。トークンを使い切らず、再送の検知も起こさない |
  | `authorization_code`、`pre-authorized_code`、`refresh_token` | Proof あり、クライアントの認証方式が `none` | 新しいリフレッシュトークンを Proof の鍵に結び付ける（RFC 9449 §5）。以前の結び付けは引き継ぐ。以前は結び付けがなくても、Proof 付きで来た公開クライアントのものは結び付ける |
  | `refresh_token` | 機密クライアント | 新しいリフレッシュトークンは結び付けない（クライアント認証がその役を果たす） |
  | `client_credentials`、`jwt-bearer`、拡張グラント | Proof あり | アクセストークンだけを結び付ける |
  | すべて | Proof なし | Bearer（証明書に結び付けるときは §4.13） |

  鍵が違う要求でコードやトークンを使い切ったりグラントを失効させたりしないよう、照合は使い切る前に行う。結び付いたリフレッシュトークンをローテーションしない扱いは [core §4.7](../core/README.md#47-クライアントクレデンシャルとリフレッシュトークン) が書く。
- 認可要求の `dpop_jkt`（RFC 9449 §10）で、Proof を示す前に認可コードを鍵に結び付けられる。値は RFC 7638 のサムプリントで、43 文字の base64url（最後の文字の余りのビットは 0）だけを受け付け、形が違えば `invalid_request`（`dpop_jkt is malformed`）でリダイレクトする。重複は拒否する。認可コードに引き継ぎ、同意画面には出さない。認可エンドポイントは `DPoP` ヘッダーを読まない。
- クライアントが DPoP を必須にする `dpop_bound_access_tokens`（RFC 9449 §5.2）は DCR、CIMD、管理 CLI で設定する（[clients §4.3](../clients/README.md#43-クライアントメタデータの検証)）。AS メタデータは `dpop_signing_alg_values_supported` を常に出す（[metadata §4.2](../metadata/README.md#42-メンバーと出どころ)）。
- 監査 `token.issued` の detail に、DPoP のときだけ `dpop_jkt` を入れる。
- Introspection は DPoP トークンに `token_type: DPoP` と `cnf: {"jkt": …}` を足す（JSON と署名付き応答のどちらも。JWT のトークンも DB の値を使う）。Bearer の応答は変えない（証明書に結び付いたトークンは `Bearer` と `cnf.x5t#S256`。§4.13）。同居する RS 向けの `TokenServiceVerifier` も、サムプリントを `cnf.jkt` として `VerifiedToken` に載せる。

### 4.12 JWE による暗号化

リソースサーバー（RS）の登録簿に載せた RS 向けの JWT アクセストークンと、`introspection_encrypted_response_alg` / `enc` を設定したクライアント向けの JWT 形式の Introspection 応答を、JWE で暗号化できる。登録簿、鍵の解決、audience の規則、失敗の扱い、トークンの長さの上限（受け取り側 16384、発行側 15360）、Introspection の `jti` は [encryption.md](encryption.md) が扱う。JWE の形とアルゴリズムは [keys §4.21](../keys/README.md#421-jwe-の暗号化と復号)、RS 側の復号は [resource-server §4.13](../resource-server/README.md#413-暗号化したアクセストークンの復号) にある。

### 4.13 証明書に結び付いたアクセストークン（RFC 8705 §3）

mTLS の認証方式のクライアントと、属性 `tls_client_certificate_bound_access_tokens` が真のクライアントのトークンを、TLS クライアント証明書に結び付けて発行する（`cnf.x5t#S256`、`token_type: Bearer`）。DPoP の Proof があれば Proof を優先する。リフレッシュ、Introspection、登録、メタデータの `mtls_endpoint_aliases` と `[proxy] mtls_base_url` は [mtls.md](mtls.md#振る舞いの決定) が扱う。RS での照合は [resource-server §4.14](../resource-server/README.md#414-証明書に結び付いたアクセストークンmtls) にある。

## 5. 設計判断の記録

### アクセストークンの形式をクライアントごとに選ぶ

- 決めたこと: 形式、audience、署名アルゴリズムをクライアントごとに持つ。
- 理由: リソースサーバーごとに検証できる形式が違う。1 つの認可サーバーに、opaque だけのクライアントと JWT のクライアントが共存できる。
- 却下した案: サーバー全体の設定（共存できない）。リソースごとの設定（RFC 8707 が前提になる）。
- 出どころ: #29

### 署名アルゴリズムの既定を RS256 にする

- 決めたこと: クライアントの既定は `RS256`、`ES256` も選べる。
- 理由: RFC 9068 §2.1 が `RS256` を MUST としている。
- 却下した案: 常に `RS256` にする。`[signing].algorithms` の先頭を使う（設定を変えると発行物が変わる）。
- 出どころ: #29

### JWT のハッシュを保存する

- 決めたこと: JWT のハッシュを `access_tokens` に保存する。
- 理由: `/revoke`、`/introspect`、認可コードの再使用によるグラントの失効が、JWT にも効く。
- 却下した案: 保存しない。認可サーバー側の失効が効かなくなる。
- 出どころ: #29

### 使えないアルゴリズムは警告と発行時の 500 で扱う

- 決めたこと: 有効でないアルゴリズムの JWT クライアントは、起動時に警告し、発行時に 500 にする。
- 理由: JWT と関係のないクライアントまで止めない。
- 却下した案: 何もしない。起動を止める。
- 出どころ: #29

### `client_credentials` の `sub` を `client_id` のままにする

- 決めたこと: `sub` に `client_id` をそのまま入れる。
- 理由: RFC 9068 §2.2 の形である。接頭辞を付けると、リソースサーバーが `client_id` と照合できなくなる。管理 API と CLI では `client_id` を選べず、どちらもランダムな UUID v7 なので、利用者の `sub` と衝突しうるのはストアを直接書き換えたときだけである。DCR で `client_id` を選べる場合の衝突は、DCR 側で防ぐ。
- 却下した案: 接頭辞を付ける。
- 出どころ: #29、#30

### 長いトークンを `OpaqueToken` の上限の拡張で受ける

- 決めたこと: `OpaqueToken` の上限を 512 から 8192 バイトにする（のちに JWE のアクセストークンのために 16384 バイトに上げた。[encryption.md](encryption.md#長さの上限)）。
- 理由: 提示されたトークンを解析する入口が 1 つなので、最小の変更で済む。
- 却下した案: JWT 用の別の型を作る（`/revoke` で形式の判別が要る）。
- 出どころ: #29

### 署名鍵の取り出しを作業単位の前に行う

- 決めたこと: `PreparedSigners::prepare` を、作業単位を開く前に呼ぶ。引数は `IssueAt { now, signers }` に束ねる。
- 理由: 鍵のキャッシュが切れたときの `store.begin()` で接続をもう 1 本使うので、作業単位の中で呼ぶと同時要求で接続プールが詰まる。代わりに、`[signing]` が有効なら opaque の要求にもキャッシュの確認がかかる。60 秒に 1 回の DB の読み取りで済むので許容する。
- 却下した案: 作業単位の中で取り出す。
- 出どころ: #29

### 許可リストに既存の `access_token_audiences` を使う

- 決めたこと: `resource` の許可リストを、既存の `access_token_audiences` にする。
- 理由: 新しい項目を足すと、2 つの一覧の関係を説明する必要が出る。
- 却下した案: `allowed_resources` を新設する。サーバー全体の登録簿（変更が大きい）。
- 出どころ: #28

### `resource` の省略は候補が 1 件のときだけ許す

- 決めたこと: 候補が 1 件ならその 1 件、2 件以上なら `invalid_target` にする。
- 理由: 複数の audience を持つトークンの使い回しを防ぐ（RFC 9700 §4.10.2）。
- 却下した案: 全件を audience にする（使い回しを防げない）。常に `resource` を必須にする（全クライアントの改修が要る）。
- 出どころ: #28

### 複数の `resource` を、明示すれば許す

- 決めたこと: クライアントが複数の `resource` を明示すれば、複数の audience を持つトークンを発行する。
- 理由: RFC 8707 §2.2 と RFC 9700 §4.10.2 が、複数のリソースサーバーへの制限を認めている。
- 却下した案: 1 件に限る。
- 出どころ: #28

### Introspection の呼び出し元に `introspection_resources` を必須にする

- 決めたこと: Introspection を許すクライアントに、自分のリソースサーバーを表す `introspection_resources` を必須にする。
- 理由: RFC 9701 §5 の MUST を満たすために、呼び出し元がどのリソースサーバーかを知る必要がある。`access_token_audiences`（自分が使うリソースサーバー）とは意味が違うので分ける。
- 却下した案: 未登録は全件を見せる（MUST に反する）。`access_token_audiences` を流用する（意味が混ざる）。
- 出どころ: #28

### audience をトークンごとに保存する

- 決めたこと: `access_tokens.audiences` に保存し、opaque にも持たせる。
- 理由: JWT の解析に頼ると、opaque のトークンを絞り込めない。
- 却下した案: JWT のペイロードから読む。
- 出どころ: #28

### Resource URI を正規化せず、完全一致で比べる

- 決めたこと: 入力のまま保存し、バイト単位で完全一致を見る。リソースサーバーも `aud` を文字列で比較する。
- 理由: 認可サーバーとリソースサーバーで正規化の規則がずれると、別のリソースを同じと見なす恐れがある。
- 却下した案: 正規化する。
- 出どころ: #28。scheme と host の大文字を受け入れるかは #104 が決める

### 既存のグラントに許可リストを写す

- 決めたこと: マイグレーションで、既存のグラントなどの resource を `access_token_audiences` で埋める。
- 理由: 以前のグラントは登録した全 audience 向けだったので、同じ意味になる。空のままだと既存のリフレッシュが壊れる。
- 却下した案: 空のままにする。
- 出どころ: #28

### Introspection の呼び出し元を、クライアントと権限のフラグで表す

- 決めたこと: リソースサーバーをクライアントとして登録し、`introspection_allowed` を付ける。
- 理由: 既存のクライアント認証（3 方式、監査、無効化）をそのまま使える。足すのは列だけである。
- 却下した案: リソースサーバー専用の種別（テーブル、CLI、認証を別に作る）。機密クライアントなら誰でも許す（他人のトークンを調べられる）。
- 出どころ: #29

### 権限のない呼び出し元に 401 を返す

- 決めたこと: 認証後に `introspection_allowed = false` なら 401 `invalid_client` にし、監査を残す。
- 理由: RFC 7662 §2.3 が、権限のない呼び出し元に 401 を返すとしている。
- 却下した案: `active: false`（設定の誤りに気づけない）。403。
- 出どころ: #29

### Introspection の対象をアクセストークンだけにする

- 決めたこと: リフレッシュトークンは `active: false` にする。
- 理由: リソースサーバーはリフレッシュトークンを持たない。他人のリフレッシュトークンの状態を見せない。
- 却下した案: 両方を対象にする。発行先本人にだけリフレッシュトークンを見せる。
- 出どころ: #29

### 成功した Introspection をメトリクスだけで数える

- 決めたこと: 成功は監査に残さず、メトリクスで数える。
- 理由: リソースサーバーが要求ごとに呼ぶので、監査の表が膨らむ。
- 却下した案: 監査に残す。
- 出どころ: #29

### JWT 応答の署名アルゴリズムをクライアントごとに持つ

- 決めたこと: クライアントごとの `introspection_signed_response_alg` にする。CLI の既定は `ES256` である（次の判断）。DCR と CIMD のクライアントは選べず、`RS256`（FAPI モードのクライアントは `ES256`）である。
- 理由: RFC 9701 §6 のクライアントメタデータそのもので、`access_token_signing_alg` と同じ形で運用者に分かりやすい。
- 却下した案: サーバー全体で 1 つにする（`RS256` を選べない場合がある）。`access_token_signing_alg` を流用する（意味が混ざる）。
- 出どころ: #29（RFC 9701 の PR #65）

### Introspection 応答の署名アルゴリズムの既定を ES256 にし、無効なものを拒否する

- 決めたこと: CLI の既定を `ES256` にし、署名が有効なら Introspection クライアントの無効なアルゴリズムを登録・更新で拒否する。
- 理由: 既定値どうしの不一致で 500 になり、FAPI 2.0 は `RS256` を許さない。
- 却下した案: 既定を `[signing].algorithms` の先頭にする（設定を変えると新しいクライアントの値が変わる）。警告だけにする（誤設定が残る）。署名が無効でも拒否する（JSON だけの運用に `[signing]` を強いる）。保存済みのクライアントの値を書き換える（`RS256` で検証している RS を断りなく壊す）。
- 出どころ: #118、#41、PR #271

### JWT 応答の `aud` を呼び出し元の `client_id` にする

- 決めたこと: `aud` は呼び出し元の `client_id` の文字列にする。
- 理由: リソースサーバーはクライアントとして登録済みなので、追加の登録項目なしに一意に決まる。
- 却下した案: 登録した Resource URI を使う（列と CLI が増える）。
- 出どころ: #29（PR #65）

### JWT 応答を作れないときは 500 にする

- 決めたこと: 500 `server_error`（JSON）にする。
- 理由: 設定の誤りなので、黙って格下げしない。
- 却下した案: 406（利用者の要求の問題に見せてしまう）。JSON に戻す（署名を求めたリソースサーバーに黙って格下げする）。
- 出どころ: #29（PR #65）

### 認証情報のない `/introspect` を 400 にする

- 決めたこと: 認証情報がまったくない要求は 400 `invalid_request` にし、監査しない。
- 理由: RFC 9701 §5 の Note に合わせる。認証を試みて失敗した要求は RFC 6749 §5.2 のとおり 401 のままである。
- 却下した案: 401 のまま（RFC 9701 の Note と食い違う）。
- 出どころ: #29（PR #65）

### `Accept` を `q` の優先度を比べずに解釈する

- 決めたこと: JWT のメディア範囲が `q=0` 以外で含まれていれば JWT で答える。
- 理由: JWT を明示したリソースサーバーは JWT を求めていると見なせる。規則が単純で予測しやすい。
- 却下した案: RFC 9110 の `q` で優先度を比べる（`application/json` と並んだときの扱いが複雑になる）。
- 出どころ: #29（PR #65）

### JWT 応答の署名を作業単位の後に行う

- 決めたこと: Introspection の作業単位を捨てた後に署名する。
- 理由: `sign_jwt` は鍵のキャッシュが切れるとストアに接続するので、接続の入れ子を避ける。
- 却下した案: 作業単位の中で署名する。
- 出どころ: #29（PR #65）

### JWT 応答を暗号化しない

- 決めたこと: 当初は暗号化（JWE）をしなかった。のちに、Introspection 応答はクライアントの `introspection_encrypted_response_alg` / `enc` で暗号化できるようにした（[encryption.md](encryption.md#introspection-応答の暗号化)）。
- 当初の理由: `komainu-jose` に JWE がなく、新しい依存を足さない方針だった。
- 当初却下した案: JWE を自作する。のちに `komainu-jose::jwe` として RustCrypto の部品で自作した（新しい crate は足していない）。
- 出どころ: #29（PR #65）

### トークンの失効をグラント単位にする

- 決めたこと: アクセストークンもリフレッシュトークンも、提示された時点でグラントを失効させる。
- 理由: トークン単体の失効状態を持たなくて済む。同じグラントの 2 種類のトークンが同時に無効になり、盗まれたトークンの被害が広がらない。
- 却下した案: トークン単位で失効する（状態が増える）。
- 出どころ: PR #13（RFC 7009）

### 失効でグラントを行ロックしてから更新する

- 決めたこと: 失効は、リフレッシュトークン、グラントの順にロックする。グラントは `find_for_update` で引き、失効と監査を同じ作業単位で commit する。
- 理由: 同時のリフレッシュトークンのローテーションと直列になり、ロックの順が揃うので、デッドロックしない。失効と監査が一緒に残る。
- 却下した案: ロックなしで更新する（同時のローテーションと競合する）。
- 出どころ: PR #13（RFC 7009）

### DCR と CIMD の形式を、サーバー設定で選ぶ

- 決めたこと: DCR と CIMD それぞれに、サーバー設定で形式と署名アルゴリズムを持たせる。
- 理由: リソースサーバーが検証できる形式は運用者が知っている。クライアントに選ばせる標準のメンバーがない。アルゴリズムの既定 `ES256` は `signing.algorithms` の既定 `["ES256"]` と合うので、形式を `jwt` にするだけで動く。
- 却下した案: クライアントが登録メタデータで選ぶ。
- 出どころ: #101、PR #110

### Proof の検証を `komainu-jose` に置き、AS と RS で共用する

- 決めたこと: Proof の構文、署名、`htm`、`htu`、`iat`、`ath` の検証を `komainu-jose` の `dpop` に置く。`jti` の再送防止と nonce は、AS と RS がそれぞれ持つ。
- 理由: 同じ検証を両側で使え、JWS の分割と署名の検証を内部で再利用できる。再送防止の置き場所は AS（DB）と RS（メモリ）で違う。
- 却下した案: application と resource-server に別々に書く（重複する）。
- 出どころ: #32、PR #177

### nonce を HMAC で署名した時刻にする

- 決めたこと: nonce を、時刻に HMAC-SHA256 で署名した値にして、状態を持たない。
- 理由: 複数のインスタンスで共有でき、書き込みが増えない。`hmac` は既存の `sha2` と同じ RustCrypto である。
- 却下した案: DB に nonce を保存する（書き込みが増える）。AES-GCM で暗号化する（秘匿は要らない）。
- 出どころ: #32、PR #177

### `jti` を `used_assertions` に記録し、認証より前に確定する

- 決めたこと: Proof の `jti` を既存の `used_assertions` に種別 `dpop_proof` で記録し、クライアント認証の前に独自の作業単位で確定する。nonce の検証はその前に行う。
- 理由: 既存の期限切れの削除と原子的な記録をそのまま使える。認証の前に確定するので、後で失敗した要求の Proof も再利用できない。nonce を先に確かめると、nonce を取りに来るだけの要求で `jti` を使わずに済む。認証していない者が行を書ける点は、公開クライアントに認証がなく、後に回しても防げないため許す。
- 却下した案: 専用のテーブル（ほぼ同じ形の重複）。
- 出どころ: #32、PR #177

### 結び付けをトークンごとの行に持つ

- 決めたこと: サムプリントを、認可要求、認可コード、アクセストークン、リフレッシュトークンの行に持ち、`NULL` を Bearer とする。証明書のサムプリント（`x5t_s256`）は、アクセストークンとリフレッシュトークンの行だけに持つ。
- 理由: 結び付けはトークンごとに決まる。リフレッシュトークンのローテーションで引き継ぐかどうかも、トークンの行で決められる。
- 却下した案: グラントに保存する（リフレッシュで鍵を変えられず、機密クライアントの扱いと合わない）。
- 出どころ: #32、PR #177

### 公開クライアントのリフレッシュトークンだけを鍵に結び付ける

- 決めたこと: 認証方式が `none` のクライアントのリフレッシュトークンだけを、Proof の鍵に結び付ける。機密クライアントは結び付けない。
- 理由: RFC 9449 §5 が、公開クライアントのリフレッシュトークンを結び付けることを求める。機密クライアントはクライアント認証で守られる。
- 出どころ: #32、PR #177

### 証明書に結び付いたトークンの判断の記録

DPoP と証明書の両方がある要求の扱い、証明書がない要求の `invalid_request`、機密クライアントのリフレッシュトークン、リフレッシュでの証明書の照合、`mtls_endpoint_aliases` を設定したときだけ出すこと、CIMD での扱いは、[mtls.md の設計判断の記録](mtls.md#設計判断の記録)にある。出どころ: #40、PR #285

### アクセストークンと Introspection 応答の暗号化の判断

RS の鍵を DB の登録簿に持つこと、暗号化する RS を含む audience を 1 件に限ること、暗号化の失敗でトークンを発行しないこと、暗号化の鍵のキャッシュを署名の検証用と分けること、トークンの長さの上限、`jti` の保存、Introspection 応答の暗号化の設定を管理者だけにすること、その失敗を監査に残さないことは、[encryption.md の設計判断の記録](encryption.md#設計判断の記録)にある。出どころ: #145、PR #186

## 6. 未対応と今後

| 内容 | Issue |
|---|---|
| Introspection 応答の `scope` を、呼び出し元の resource に関係するものだけに絞る（RFC 9701 §5 の SHOULD）。scope と resource の対応表の仕組みを決める | #67 |
| `ResourceUri` が scheme と host の大文字を別の値として扱う。canonical URI の大文字を受け入れるかを決める | #104 |
| `AdminError::AccessTokenAlgorithmNotEnabled` の doc コメントを、実際の判定（`Dependencies::signing_keys`）に合わせる | #119 |
| `AuditKind` と `RevocationReason` を `#[non_exhaustive]` にするかを、0.1.0 の前に決める | #92 |
| resource に応じて scope を縮小するかを決める | #146 |
| アクセストークンの有効期間をクライアントごとに持たせるかを決める | #144 |
| ~~JWT アクセストークンと JWT 形式の Introspection 応答の暗号化に対応するかを決める~~ 解決: 対応した（[encryption.md](encryption.md)） | #145 |
| JWT アクセストークンの `authorization_details` を、トークンの audience に関係する要素だけに絞る（RFC 9396 §9.1 の RECOMMENDED）。`locations` のない要素の扱いも決める | #171 |
| DPoP の Proof の失敗（`invalid_dpop_proof`、`use_dpop_nonce`）を監査に残すかを決める。今はメトリクスのエラーコード別の数だけを残す。PKCE の失敗（#97）、`/par` の失敗（#219）と合わせて考える | #221 |
| Introspection 応答とアクセストークンの署名に `PS256` と `EdDSA` を足すかを決める。FAPI 2.0 Security Profile §5.4.1 が認めるが、`komainu-jose` は `RS256` と `ES256` だけを持つ（[clients §6](../clients/README.md#6-未対応と今後)） | 起票予定: C-clients-2 |
| mTLS で結び付けるクライアント証明書の鍵に、RSA 2048〜4096 ビットと P-256 以外を使えるようにするかを決める。AS はそれ以外の鍵の証明書を「証明書なし」として扱う（[mtls.md](mtls.md#やらないこと)） | 起票予定: C-keys-1 |
