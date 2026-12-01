# クライアント登録と認証の設計

- 最終更新: 2026-12-01
- 関連仕様: [RFC 7591](https://www.rfc-editor.org/rfc/rfc7591)（動的クライアント登録）、[RFC 7592](https://www.rfc-editor.org/rfc/rfc7592)（登録の管理）、[draft-ietf-oauth-client-id-metadata-document-03](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/03/)、[RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) §4.11.2
- 関連 crate: `komainu-domain`、`komainu-application`、`komainu-http`、`komainu-adapter-reqwest`、`komainu-adapter-postgres`、`komainu-server`、`komainu`
- 関連する設計書: [ロードマップと領域の一覧](../README.md)、[core](../core/README.md)

## 1. 概要

管理者が CLI で登録する以外に、クライアントが自分で登録する方法を 2 つ持つ。

- 動的クライアント登録（DCR）。`POST /register` でクライアントを作り、`GET`・`PUT`・`DELETE /register/{client_id}` で読み取り・更新・削除をする。初期アクセストークンで登録を絞ることも、software statement で登録内容を発行者に保証させることもできる。
- Client ID Metadata Document（CIMD）。`client_id` に https の URL を使い、その URL の JSON 文書でクライアントを表す。初めて見る URL を `/authorize` で取得して検証し、クライアントの行を作る。

どちらのクライアントも、メタデータを自己申告している。そのため、画面に「未確認のアプリ」と出し、リダイレクト先のホストを並べて見せ、リダイレクトできる認可エラーはログインや確認を経てからしか返さない。ポリシーの `access_token_audiences` は起動時に検査する。

どちらも既定では無効である。管理者が登録したクライアントの扱い（クライアントの登録内容、認証、同意）は [core](../core/README.md) が扱う。

## 2. 責務と範囲

### やっていること

- `POST /register` と `GET`・`PUT`・`DELETE /register/{client_id}`（RFC 7591 / 7592）。モードは `disabled`・`initial_access_token`・`open`
- 初期アクセストークンの発行・一覧・失効（管理 CLI の `access-token`）
- software statement の検証と、信頼する発行者ごとの許可（管理 CLI の `issuer --software-statements`）
- 動的クライアントの論理削除と、未使用のクライアントの自動削除
- URL の `client_id` の取得・検証・キャッシュ・再取得と、失敗時の扱い（CIMD）。認証方式は `none` と `private_key_jwt`
- SSRF 対策を備えた取得（文書と `jwks_uri` で同じ規則）
- 自己申告のクライアント（動的登録、CIMD）の同意画面・ログイン画面での「未確認」の表示、リダイレクト先ホストの表示、ループバックへのリダイレクトの警告
- 自己申告のクライアントに対する、リダイレクトできる認可エラーの保留と確認画面（RFC 9700 §4.11.2）
- DCR と CIMD のポリシーの `access_token_audiences` の起動時の検査
- fetcher がないのに CIMD を有効にした組み立ての拒否
- AS メタデータの `registration_endpoint` と `client_id_metadata_document_supported`

### やらないこと

- 登録エンドポイントへのレート制限。リバースプロキシに任せる。`open` モードで作られたクライアントは、未使用の自動削除で溜まり続けない
- クライアントによる `client_id` の指定、`client_secret` の有効期限（`client_secret_expires_at` は常に `0`）
- PAR（RFC 9126）。komainu にないので、CIMD のドラフトの PAR の規定は該当しない
- 動的登録での `jwt-bearer` グラント。信頼する発行者との紐付けは管理者の仕事である
- ロゴなどの画像の取得と表示
- OIDC の動的登録に固有のメンバー
- CIMD の条件付き取得（`ETag`、`Expires`）と、プロセスをまたぐ取得の重複排除。`Cache-Control` だけを読む
- CIMD の事前登録と管理者による更新。管理者が行えるのは無効化・有効化・削除だけである
- 管理者が登録したクライアントのリダイレクト先ホストの表示（#105）
- RFC 7591 §5 の SHOULD の一部。`client_uri` などのドメインとリダイレクト URI の整合の確認（#131）、メタデータの URI が有効なページかの確認（#133）、同じ `software_id` と `software_version` で違うリダイレクト URI の登録を疑うこと（#132）、`client_uri` などを画面に出すこと（#130）。ネイティブアプリでは `client_uri` とリダイレクト URI のホストが合わないため、整合の確認は今のところ行わない
- CIMD の SHOULD の一部。クエリを含む URL の拒否（#126）、`no-store` と 5 分未満の `max-age` の文書をキャッシュしないこと（#127）、外向き通信を制限する手引き（#128）、Client Identifier URL の事前登録（#129）
- 別のクライアント宛ての登録アクセストークンの失効（#78）。使えなくなるだけで、失効の処理は持たない

## 3. 構成

登録と取得は 6 つの crate に分かれる。

- `komainu-domain`: クライアントの来歴 `ClientOrigin`（`Admin`・`Dynamic`・`MetadataDocument`）、`ClientId`、登録メタデータ、初期アクセストークン、保留した認可エラー。管理者登録と同じ `Client` の不変条件を使う。
- `komainu-application`: `registration`（DCR のユースケース、メタデータの検証、software statement の検証）、`client_metadata`（CIMD のリゾルバと文書の検証）、`authorization`（未確認のクライアントの画面用の値と認可エラーの保留）、`config`（ポリシーと起動時の検査）。
- `komainu-http`: `registration`（エンドポイント）、`screens` と画面のテンプレート、`POST /authorize/error-redirect`。
- `komainu-adapter-reqwest`: CIMD の文書と `jwks_uri` を取得する HTTP クライアントと、`jwks_uri` の取得、CIMD の fetcher。`reqwest` の feature を切った `komainu` では、fetcher を `KomainuBuilder::with_metadata_document_fetcher` で渡す。
- `komainu-adapter-postgres`: 保存。
- `komainu-server`: 設定の `[registration]`・`[client_metadata_document]`、管理 CLI の `access-token`・`issuer`・`client`。

```mermaid
flowchart LR
    A[クライアント] -- POST /register --> R[registration]
    A -- client_id が URL --> Z[/authorize/]
    Z --> M[client_metadata リゾルバ]
    M -- 文書を取得 --> F[adapter-reqwest]
    R --> D[(clients)]
    M --> D
    Z -- 未確認の表示 --> S[ログイン・同意画面]
```

## 4. 振る舞いの決定

### 4.1 登録のモードとエンドポイント

`[registration] mode` で動作が決まる。

| mode | 動作 |
|---|---|
| `disabled`（既定） | `/register` 系は 404。AS メタデータに `registration_endpoint` を出さない |
| `initial_access_token` | `POST /register` に有効な初期アクセストークンが要る |
| `open` | `POST /register` は認証なし |

ルートは `disabled` でも組み込むが 404 を返し、エンドポイントの有無を区別させない。応答は `Cache-Control: no-store`、`Pragma: no-cache` を付け、CORS は許可しない。リクエストボディは 64 KiB までで、超えると 413 と `{"error":"invalid_client_metadata","error_description":"request body too large"}` を返す。`Content-Type` が `application/json`（`charset` 付きは可）でないとき、JSON の構文が不正なとき、トップレベルがオブジェクトでないときは、415 ではなく 400 `invalid_client_metadata` にする。

登録に成功すると 201 で、`client_id`、`client_id_issued_at`、`client_secret_expires_at`（常に `0`）、機密クライアントなら `client_secret`、`registration_access_token`（RAT）、`registration_client_uri` と、受理したメタデータを返す。`client_id` は UUID v7 で、クライアントは選べない。ユーザーの `sub` と同じ形にならないため、`sub` と取り違えない（[RFC 9068 のチェックリスト](../../security/rfc9068.md)の懸念）。

認証の失敗は次のとおりに返す。

| 場面 | 応答 |
|---|---|
| 初期アクセストークンがない | 401。`WWW-Authenticate: Bearer`（`error` なし） |
| 初期アクセストークンが無効（存在しない、失効、期限切れ、使用回数の上限） | 401 `invalid_token` |
| `Authorization` の形式が不正 | 400 `invalid_request`（`open` の `POST` では読まない） |
| RAT が無効、別のクライアントのもの、削除済みや無効化されたクライアント、管理者が登録したクライアント | 401 `invalid_token` |
| パスの `client_id` が RAT のクライアントと一致しない（形式が不正な場合も含む） | 401 `invalid_token`（存在を漏らさない） |

メタデータの検証の失敗は 400 で、`error` は `invalid_client_metadata`、`invalid_redirect_uri`、`invalid_software_statement`、`unapproved_software_statement` のどれかである。

### 4.2 初期アクセストークン

`initial_access_token` モードで `POST /register` を許可するトークンである。管理 CLI の `access-token create --label <名前> [--expires-in-secs <秒>] [--max-uses <回数>]` で発行し、`list`、`revoke` もある。平文は発行時に一度だけ表示し、DB にはハッシュだけを保存する。使うたびに使用回数を数え、上限に達すると使えない。

### 4.3 クライアントメタデータの検証

型の誤りは `invalid_client_metadata` にする（`redirect_uris` の誤りだけは `invalid_redirect_uri`）。知らないメンバーは無視する。管理者登録と同じ `Client` の不変条件を通し、別の検証を作らない。

- `redirect_uris`: `authorization_code` を使うなら必須で 1〜10 個。リダイレクト URI の規則は [core](../core/client-environments.md#リダイレクト-uri-の照合と登録) のとおりで、DCR 側でも先に検査する。
- `token_endpoint_auth_method`: `client_secret_basic`（既定）、`client_secret_post`、`none`（公開クライアント）、`private_key_jwt`。サーバーの設定 `clients.allow_public` が偽（ライブラリでは `allow_public_clients`）なら `none` を拒否する。
- `grant_types`: `authorization_code`（既定）、`refresh_token`、`client_credentials` の部分集合。`jwt-bearer` は拒否する。`client_credentials` は機密クライアントだけ、`refresh_token` は `authorization_code` と併用のときだけ。
- `response_types`: `code` だけ。
- `scope` と既定のスコープ: `allowed_scopes`（既定は定義済みの全スコープ）の範囲に収める。
- `jwks` と `jwks_uri`: 同時指定は不可。`private_key_jwt` ではどちらかが必須。
- `client_name`: 1〜100 文字。省略すると `client_id` の文字列。
- `client_uri`、`logo_uri`、`tos_uri`、`policy_uri`: https の URL で 2000 バイト以下、フラグメントなし。
- `contacts`: 0〜10 件で、各 1〜320 文字。`software_id`、`software_version`: 1〜255 文字。
- 言語タグ付きのメンバー（`client_name#ja` など）: `client_name`、`client_uri`、`logo_uri`、`tos_uri`、`policy_uri` で受け、タグは BCP 47 として小文字にそろえる。大文字小文字だけが違う重複は不正。
- サーバーが決めるメンバー（`client_id`、`client_secret`、`registration_access_token`、`registration_client_uri`、`client_id_issued_at`、`client_secret_expires_at`）は登録時に無視する。`skip_consent`、`introspection_allowed`、`allowed_origins` のような komainu 独自の項目も無視し、偽・空に固定する。
- アクセストークンの形式、audience、署名アルゴリズム: `[registration]` の `access_token_format`、`access_token_audiences`、`access_token_signing_alg` を全クライアントに適用する。クライアントは選べない。

### 4.4 更新と削除

`PUT /register/{client_id}` はメタデータ全体を置き換える。省略した項目は既定値に戻る（RFC 7592 §2.2）。

- `client_id` は必須で、パスと一致させる。`client_secret` を送るなら今の値と一致させる。RAT、`registration_client_uri`、`client_secret_expires_at`、`client_id_issued_at` は無視するので、読み取りの応答をそのまま送り返せる。
- 認証方式の系統（`none`、シークレット方式、`private_key_jwt`）をまたぐ変更は 400。`client_secret_basic` と `client_secret_post` の間は変えられる。クライアントの種別も変えない。
- 更新のたびに RAT を作り直して応答で返し、古い RAT は直ちに使えなくなる。`GET` は RAT を作り直さず、受け取ったものを返す。`client_secret` は読み取りと更新の応答に入れない。

`DELETE /register/{client_id}` は 204 を返し、クライアントを論理削除（`deleted`、戻せない）して有効なグラントを `client_deleted` で失効する。管理者は `client delete` で、どの来歴のクライアントも削除できる。削除済みのクライアントは、更新・有効化・シークレットの再発行ができない。`purge_grace` を過ぎると、グラント・トークン・同意・認可要求の行ごと物理削除し、監査ログだけが残る。RAT はクライアントの行にあるため、削除や物理削除で使えなくなり、別の失効の処理はない。

未使用の動的クライアントは、`[registration] unused_client_ttl_secs`（既定 86400。`0` で無効。それ以外は 3600 以上）を過ぎると cleanup が論理削除する。`first_used_at` が空のものが対象で、認可コードの発行（`proceed` と `decide`）と、`client_credentials`・`jwt-bearer` のトークン発行で記録する。監査は `client.deleted`（主体は System、reason は `unused`）。

### 4.5 software statement

信頼する発行者（`TrustedIssuer`）のうち `software_statements_allowed` が真のものだけが、software statement（SSA）の署名者になれる。管理 CLI の `issuer create`・`update` の `--software-statements allow|deny`（既定 `deny`）で決める。SSA 専用の発行者は `allowed_clients` を空にでき、許可しないときは 1〜100 件が要る。`[registration] require_software_statement` が真なら、登録と更新の両方で SSA を必須にする。

SSA の検証は、JWS の compact 形式で 16 KiB までの文字列を、その発行者の JWKS で行う。

- アルゴリズムは `jwt-bearer` と同じ許可の範囲で、`none` と HMAC は使えない。
- `iss` を持ち、許可された発行者に一致しないと `unapproved_software_statement`。署名の失敗などは `invalid_software_statement`。
- `exp` が過去、`iat` と `nbf` が現在から 60 秒を超えて未来なら不正。この 3 つは省略できる。
- `software_id`（空でない文字列）が必須。`sub` と `aud` は持てない。`typ` があれば `JWT` か `software-statement+jwt`（大小無視）で、別の用途の JWT を SSA として通さない。
- サーバーが決めるメンバーと `software_statement` をクレームに含めると不正。
- SSA のクレームの値は、リクエスト本文の値より優先する。`iss`、`exp`、`iat`、`nbf`、`jti` はメタデータにならない。言語タグ付きのメンバーは、クレームに基本名か `#tag` があれば、リクエスト側の基本名と全タグを捨てる。
- 元の SSA の文字列を保存し、応答にも含める。`PUT` で SSA を送らないと、保存済みの SSA は消える。

登録の拒否は、失敗した unit of work とは別に監査する。

### 4.6 Client ID Metadata Document

#### 有効化と client_id

`[client_metadata_document] enabled`（既定 `false`）が真のときだけ URL の `client_id` を扱い、AS メタデータに `client_id_metadata_document_supported: true` を出す。無効なときはキーごと出さず、URL の `client_id` は未知のクライアントになる。`allowed_hosts` で取得を許すホストを絞る。`example.com` は ASCII の大小を無視した完全一致、`*.example.com` は proper subdomain だけ（`example.com` 自身は含まない）。空なら全ホストを許す。先頭の `*.` 以外の `*` は設定の誤りである。

`client_id` は、1〜64 文字の `[A-Za-z0-9._~-]` か、255 バイト以下の https の URL である。URL には、`http` を使わない、フラグメントを持たない、パスが `/` だけでない、`.` や `..` のセグメントを持たない、userinfo を持たない、という規則を課す。比較は文字列の完全一致で、正規化しない（draft §3）。自分の識別子と衝突する URL（issuer と同じ URL、登録済みの `TrustedIssuer` の ID、`access_token_audiences` の値と同じもの）と、ホストが IP リテラルの URL（グローバルな IP も含む）は、取得せずにエラーにする。IP リテラルは `allowed_hosts` の外と同じく `not_allowed` として扱う。

#### 取得の契機

- `/authorize` で初めて見る URL を取得し、文書の検証後に `origin = metadata_document` の行を作る。文書、取得時刻、期限も保持する。
- `/token`・`/revoke`・`/introspect` で、行のない URL は取得せず `invalid_client` にする。期限が切れた行は、`/authorize` とこれらのトークン系で取り直す。
- 保留した認可エラーの読み出しなど、`/authorize` の続き（`load_pending`、`load_deferred`）は取得しない。

#### 文書の検証

- 200 のみ成功。`Content-Type` は JSON（パラメータは可）。本文は既定 5 KiB まで（`max_document_bytes`。1〜65536）。タイムアウトは 5 秒。
- 文書の `client_id` が取得した URL と一致する。`client_secret` と `client_secret_expires_at` は持てない。`jwks` と `jwks_uri` は同時に持てず、`jwks` に秘密鍵を含められない。
- 認証方式は `none`（`clients.allow_public` が真のときだけ）と `private_key_jwt`。共有シークレットの方式（`client_secret_basic`・`client_secret_post`・`client_secret_jwt`）は禁止する（draft §4.1）。`none` のクライアントが認証情報を送ると `invalid_client`。
- `grant_types` と `response_types` の共通部分が空か `authorization_code` を含まないと不正。
- 文書の `software_statement` は無視する。ロゴは取得も表示もしない。表示用のメタデータは DCR と同じ型と規則（§4.3）で扱う。
- 行の不変条件は、`origin = MetadataDocument` と URL の `client_id` が同値であること、シークレットなし、`skip_consent` と `introspection_allowed` が偽、`allowed_origins` が空、`jwt-bearer` なしである。

#### 期限、再取得、失敗

- 期限は `Cache-Control: max-age` を 5 分〜24 時間に収める。指定がないと 1 時間。`no-store` と `no-cache` は max-age を 0 とみなして下限の 5 分になる。
- 期限切れの再取得で内容が同じなら、期限だけ延ばして監査しない。変わったら `client.updated`（主体 system、reason `metadata_refreshed`）。作成時は `client.registered`（主体 system、origin `metadata_document`）。
- 終端の失敗（文書の不正、`client_id` の不一致、許可リスト外、認証方式の系統の切替 `none` ⇔ `private_key_jwt`）は、全グラントを `client_metadata_invalidated` で失効し、監査 `client.metadata_invalidated`（reason は `client_id_mismatch`・`invalid_document`・`not_allowed`・`auth_method_changed`）を残す。
- 取得そのものの終端の失敗は、https 以外・非グローバル IP（リテラルも解決先も）・リダイレクト、サイズ超過、JSON でない、200 以外のステータスである。
- 一時的な失敗（タイムアウト、通信エラー、408・429・5xx）は失効しない。`/authorize` は 503 のエラー画面（`metadata_unavailable`）、トークン系は 503 `temporarily_unavailable`。文書が終端の失敗のときは 400 のエラー画面で、クライアントへのリンクとリダイレクトを出さない。
- 同じ URL の取得が進行中なら待たずに一時的な失敗を返す（プロセス内だけ）。失敗後 10 秒以内は取得せず、直前と同じ種類の失敗を返す。失敗の結果はキャッシュしない。
- 管理者が無効化したクライアントは、再取得後も無効のままである。管理者は CIMD クライアントの更新とシークレットの再発行ができず（`InvalidState`）、無効化・有効化・削除はできる。削除は論理削除で、物理削除までは同じ URL が使えない。ブロックしたいときは無効化を使う。

#### 未使用のクライアント

`[client_metadata_document] unused_client_ttl_secs`（既定 86400。`0` で無効。それ以外は 3600 以上）を過ぎた未使用のクライアントを、cleanup が関連する行ごと物理削除する。DCR の設定とは独立で、DCR が無効でも効く。監査は `client.deleted`（主体 system、reason `unused`）。次に同じ URL が来たら作り直す。

### 4.7 取得の安全性

文書の取得と `jwks_uri` の取得は、同じ HTTP クライアントで同じ規則を課す。

- https のみ。非グローバルな IP（リテラルも、ホストの解決先も）を拒否する。リダイレクトを辿らない。サイズに上限を設ける。プロキシを使わない。
- 非グローバル IP の許可は、テスト専用の `allow_non_global_for_testing` だけで、サーバーの設定からは変えられない。

CIMD の同意は、`client_id` の URL の文字列ごとに記録する（draft §10.12）。komainu が発行する UUID v7 の `client_id` は `https://` で始まらないため、URL の `client_id` とは混ざらない。

### 4.8 自己申告のクライアントの画面と認可エラー

動的登録と CIMD のクライアントは、メタデータが自己申告である。

**同意・ログイン画面**

- 「Unverified application」と「You will be redirected to {redirect_host}」を出す。`client_name` は自己申告なので、必ず「未確認」とホストを並べる。
- `redirect_host` は、ホスト（既定でないポートなら `:port` 付き）、IDN は punycode、IPv6 は `[...]`、private-use scheme ならスキーム名である。
- CIMD のクライアントには「Client ID host: {host}」も出す。ポートの表示は #90 で扱う。
- 管理者が登録したクライアントには未確認の表示を出さない。

**ループバックへのリダイレクト**

CIMD の `client_id` は公開の URL なので、攻撃者が正規のクライアントの `client_id` とそのループバックのリダイレクト URI を使い、同じ端末で認可コードを受け取るおそれがある（MCP の Authorization Security Considerations が画面での警告を SHOULD とする）。自己申告のクライアントで、この要求のリダイレクト URI がループバックのとき、ログイン画面と同意画面に「この端末のプログラムにリダイレクトされる。この端末で動くどのプログラムも受け取りうる」旨の警告を足す。標準のテンプレートが警告を出し、`ScreenRenderer` を差し替える利用者は `loopback_redirect` の値を読める。

- 登録済みの URI すべてではなく、この要求の `redirect_uri` で判断する。コードの送り先はこの URI だからである。
- 管理者が登録したクライアントには警告を出さない。URI を管理者が確認している。
- エラーの確認画面には出さない。エラーしか送らないためである。

**認可エラーの保留**

`/authorize` でリダイレクトできるエラーが起きたとき（RFC 9700 §4.11.2）、自己申告のリダイレクト URI は、ログインしても信頼できるようにならない。そこで次のとおりにする。

- 管理者が登録したクライアント: 有効なセッションがあれば即リダイレクトする。なければエラーを保留し、ログイン画面を出す。ログイン成功後に `error`、`state`、`iss` を付けてリダイレクトし、保留の行を消す。
- 動的登録と CIMD のクライアント: セッションの有無に関係なくエラーを保留し、確認画面（「Unverified application {client_name} could not be authorized ({error}). Continue to {redirect_host}?」と続行ボタン）を出す。`POST /authorize/error-redirect`（`request_id` と `csrf_token`。`/authorize/decision` と同じ CSRF の Cookie とセッション）で続行したときだけリダイレクトする。
- 同意画面での拒否（`access_denied`）は確認画面を挟まない。
- 保留したエラーの期限は認可要求の TTL と同じである。`decide` は保留したエラーを扱わない。ログインの成否は監査に残す。保留したエラーの ID でもログイン画面を出せる。

### 4.9 ポリシーの設定と検査

`[registration]` のキーは `mode`、`allowed_scopes`、`access_token_audiences`、`access_token_format`、`access_token_signing_alg`、`unused_client_ttl_secs`、`require_software_statement`。`[client_metadata_document]` のキーは `enabled`、`allowed_hosts`、`allowed_scopes`、`access_token_audiences`、`access_token_format`、`access_token_signing_alg`、`max_document_bytes`、`unused_client_ttl_secs`。`access_token_format = "jwt"` には `access_token_audiences` と `[signing]` が要る。

起動時（`KomainuBuilder::build` が呼ぶ `ApplicationConfig::validate`）に、使っているポリシー（`registration.mode` が `disabled` でない、または `client_metadata_document.enabled`）の `access_token_audiences` を検査する。10 件を超える、または重複する（文字列の完全一致で、`ResourceUri` の正規化はしない）と、`AccessTokenAudiencesTooMany`、`AccessTokenAudienceDuplicated` を返し、サーバーは終了コード 2 で終わる。検査しないと、登録や取得のたびにクライアントの不変条件で失敗するためである。使っていないポリシーは検査せず、クライアントごとの audience は不変条件が見る。上限は `Client::MAX_ACCESS_TOKEN_AUDIENCES`（10）を共有する。

`reqwest` の feature がなく `with_metadata_document_fetcher` も呼ばずに `client_metadata_document.enabled` を真にして `KomainuBuilder::build` を呼ぶと、`BuildError::MissingMetadataDocumentFetcher` を返す。AS メタデータに `client_id_metadata_document_supported: true` を出しながら URL の `client_id` を扱えない状態を作らないためである。`AppState` を直接組み立てる利用者は、告知を自分で決める。アプリケーション層のリゾルバに fetcher がないときは、無効として動く。

### 4.10 監査と保存

監査の種類は `client.registered`（動的登録は主体が Client、CIMD は System）、`client.updated`、`client.deleted`、`client.metadata_invalidated`、`initial_access_token.issued`、`initial_access_token.revoked`、`client_registration.rejected`。`client_registration.rejected` の reason は `missing`、`not_found`、`revoked`、`expired`、`exhausted`、`software_statement_invalid`、`software_statement_unapproved` である。管理 CLI の `client list`・`show` は来歴（origin）と `deleted_at` を出す。

保存は、`clients` に `origin`、`first_used_at`、`deleted_at`、RAT のハッシュ、登録メタデータ（JSON）を持つ。初期アクセストークン、保留した認可エラー、`trusted_issuers` の `software_statements_allowed` は専用の行である。初期アクセストークンと RAT は SHA-256 のハッシュで保存・比較し、ログと監査に平文を出さない。

## 5. 設計判断の記録

### CIMD のクライアントを `clients` の行にする

- 決めたこと: 取得した URL ごとに `clients` に行を作る。
- 理由: 認可要求、認可コード、同意、グラントが `clients(id)` を外部キーで参照している。メモリだけで持つと、外部キーを外す大きな変更になる。
- 却下した案: 取得のたびにメモリ上のクライアントを作り、保存しない。
- 出どころ: `client-id-metadata-document/` §3.1

### 取得の HTTP クライアントを共通にする

- 決めたこと: 文書と `jwks_uri` の取得を、SSRF 対策を一か所に集めた HTTP クライアントで行う。
- 理由: 非グローバル IP の拒否、リダイレクトなし、サイズ上限などの規則を取得経路ごとに書くと、規則が食い違う。
- 却下した案: CIMD 専用の取得を別に作る。
- 出どころ: `client-id-metadata-document/` §3.1

### 登録メタデータを JSON で持つ

- 決めたこと: 列に重ならないメタデータは、`registration_metadata` の JSON 1 列に入れる。
- 理由: 検索に使わないため、列を増やす利点がない。CIMD は表示用のメタデータとして同じ型を流用する。
- 却下した案: メンバーごとに列を持つ。
- 出どころ: `dynamic-client-registration/` §4

### RAT をクライアントの行に持つ

- 決めたこと: RAT のハッシュを `clients` の列に持つ。
- 理由: RAT は 1 クライアントに 1 つで、クライアントの削除で一緒に消える。RFC 7592 §2.1 の「存在しないクライアントの RAT を失効する」にも、別の処理なしで合う。
- 却下した案: RAT を別テーブルに持つ。
- 出どころ: `dynamic-client-registration/` §4

### 保留した認可エラーを別の表にする

- 決めたこと: 保留したエラーは `AuthorizationRequest` と別の表に持つ。ID は `AuthorizationRequestId` と同じ空間で、ログイン画面の URL をそのまま使える。
- 理由: `AuthorizationRequest` は PKCE の `code_challenge` を必須とするため、エラーを表せない。
- 却下した案: `AuthorizationRequest` にエラーの列を足す。
- 出どころ: `dynamic-client-registration/` §4

### 自己申告のクライアントのエラーを必ず確認画面に通す

- 決めたこと: 動的登録と CIMD のクライアントは、セッションの有無に関係なくエラーを保留する。
- 理由: 自己申告のリダイレクト URI は、ログインしても信頼できるようにならない。
- 却下した案: セッションがあれば即リダイレクトする（管理者登録と同じ扱い）。
- 出どころ: `dynamic-client-registration/` §4

### RAT を Bearer のヘルパーで取り出す

- 決めたこと: `BearerLayer` ではなく Bearer ヘルパーで取り出す。
- 理由: `BearerLayer` はリソースサーバー用で audience を持つ。認可サーバー自身は audience を持たない。
- 却下した案: `BearerLayer` を使う。
- 出どころ: `dynamic-client-registration/` §4

### SSA の検証に既存の JOSE を使う

- 決めたこと: `komainu-jose` と `jwt-bearer` の許可アルゴリズムで検証する。SSA 専用の発行者を許すため、`allowed_clients` を空にできる。
- 理由: 検証の道具と許可を増やさない。
- 却下した案: SSA 専用のアルゴリズムの設定を持つ。
- 出どころ: `dynamic-client-registration/` §4

### 共有シークレットを CIMD で禁止する

- 決めたこと: CIMD では `none` と `private_key_jwt` だけ許す。
- 理由: 公開の URL の文書にシークレットを置けない。draft §4.1 も共有シークレットを禁じる。
- 却下した案: 文書に `client_secret` を書かせる。
- 出どころ: `client-id-metadata-document/` §4

### 失敗の結果をキャッシュしない

- 決めたこと: 取得の失敗はキャッシュしない。ただし、失敗後 10 秒は再取得せずに同種の失敗を返す。
- 理由: 一時的な障害を長く引きずらないためキャッシュしない。短い間だけ取得を控えて、失敗中の相手を叩き続けない。
- 却下した案: 失敗も期限までキャッシュする。
- 出どころ: `client-id-metadata-document/` §4

### 未使用のクライアントの削除の違い

- 決めたこと: 未使用の動的クライアントは論理削除、CIMD のクライアントは物理削除する。
- 理由: CIMD の行は未使用なら次に同じ URL が来たときに取得して作り直せるため、論理削除の猶予を置かない。
- 却下した案: どちらも同じ扱いにする。
- 出どころ: `client-id-metadata-document/` §4、`dynamic-client-registration/` §4

### ループバックの警告を要求の URI で判断する

- 決めたこと: 登録済みの URI すべてではなく、この要求のリダイレクト URI がループバックかで警告を出す。
- 理由: コードの送り先は、この要求の URI だからである。
- 却下した案: 登録した全 URI がループバックのときだけ警告する。管理者登録のクライアントにも警告する。
- 出どころ: `cimd-localhost-warning/`（#102）

### fetcher がないときは組み立てを失敗させる

- 決めたこと: `BuildError::MissingMetadataDocumentFetcher` を返す。署名に sealer がないときの `BuildError::MissingKeySealer` と同じ形にする。
- 理由: 告知だけして URL の `client_id` を扱えない状態を、起動の時点で止める。
- 却下した案: 告知を黙って止める。
- 出どころ: `cimd-fetcher-required/`（#79）

### ポリシーの audience を起動時に検査する

- 決めたこと: §4.9 のとおり、使っているポリシーの `access_token_audiences` を `ApplicationConfig::validate` で検査する。
- 理由: 検査しないと、すべての登録や取得がクライアントの不変条件で失敗する。
- 却下した案: 登録や取得のときにエラーを返す。
- 出どころ: `policy-access-token-audiences-validation/`（#109）

## 6. 未対応と今後

| 内容 | Issue |
|---|---|
| CIMD のドラフトの更新に追従する（今は draft-03）。版を変えるときは、この文書、チェックリスト、rustdoc を同時に直す | #80 |
| 同意・ログイン画面の `client_id` のホストにポートを表示する | #90 |
| Client Identifier URL の事前登録に対応するかを決める | #129 |
| クエリを含む URL の `client_id` を拒否するかを決める | #126 |
| `no-store` と 5 分未満の `max-age` の文書をキャッシュしないかを決める | #127 |
| 取得で外向き通信を制限する手引きを足すかを決める | #128 |
| `client_uri`、`logo_uri`、`tos_uri`、`policy_uri` を画面に出すかを決める | #130 |
| `logo_uri` などのドメインとリダイレクト URI の整合を確かめるかを決める | #131 |
| 同じ `software_id` と `software_version` で違うリダイレクト URI の登録を疑うかを決める | #132 |
| メタデータの URI が有効なページかを確かめるかを決める | #133 |
| 別のクライアント宛ての RAT を失効させるかを決める | #78 |
| 事前登録のクライアントにも同意画面でリダイレクト先のホスト名を出す | #105 |
| 信頼する発行者の `allowed_clients` に削除済みのクライアントを入れられる | #117 |
