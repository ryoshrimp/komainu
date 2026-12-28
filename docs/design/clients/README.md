# クライアント登録と認証の設計

- 最終更新: 2026-12-20
- 関連仕様: [RFC 7591](https://www.rfc-editor.org/rfc/rfc7591)（動的クライアント登録）、[RFC 7592](https://www.rfc-editor.org/rfc/rfc7592)（登録の管理）、[draft-ietf-oauth-client-id-metadata-document-03](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/03/)、[RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) §4.11.2、[RFC 7521](https://www.rfc-editor.org/rfc/rfc7521)・[RFC 7523](https://www.rfc-editor.org/rfc/rfc7523)（JWT アサーション）、[draft-ietf-oauth-attestation-based-client-auth-12](https://datatracker.ietf.org/doc/draft-ietf-oauth-attestation-based-client-auth/12/)（Wallet Attestation）、[OpenID4VC HAIP 1.0](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html) §4.4.1、[RFC 8705](https://www.rfc-editor.org/rfc/rfc8705) §2（mTLS のクライアント認証）、[FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html)
- 関連 crate: `komainu-domain`、`komainu-application`、`komainu-http`、`komainu-jose`、`komainu-adapter-reqwest`、`komainu-status-list`、`komainu-adapter-postgres`、`komainu-server`、`komainu`
- 関連する設計書: [ロードマップと領域の一覧](../README.md)、[core](../core/README.md)、[Wallet Attestation](wallet-attestation.md)、[FAPI モード](fapi2.md)、[mTLS クライアント認証](mtls.md)、[keys](../keys/README.md)、[metadata](../metadata/README.md)、[tokens](../tokens/README.md)

## 1. 概要

クライアントの登録と認証を扱う。管理者が CLI で登録する以外に、クライアントが自分で登録する方法を 2 つ持つ。

- 動的クライアント登録（DCR）。`POST /register` でクライアントを作り、`GET`・`PUT`・`DELETE /register/{client_id}` で読み取り・更新・削除をする。初期アクセストークンで登録を絞ることも、software statement で登録内容を発行者に保証させることもできる。
- Client ID Metadata Document（CIMD）。`client_id` に https の URL を使い、その URL の JSON 文書でクライアントを表す。初めて見る URL を `/authorize` で取得して検証し、クライアントの行を作る。

どちらのクライアントも、メタデータを自己申告している。そのため、画面に「未確認のアプリ」と出し、リダイレクト先のホストを並べて見せ、リダイレクトできる認可エラーはログインや確認を経てからしか返さない。ポリシーの `access_token_audiences` は起動時に検査する。

どちらも既定では無効である。クライアントの認証には、`client_secret_*` のほかに JWT アサーションの `private_key_jwt` がある。また、信頼する外部の発行者のアサーションでアクセストークンを得る `jwt-bearer` グラント（RFC 7523）を持つ。どちらも [§4.11](#411-jwt-アサーション) が扱う。ウォレットは、Wallet Provider が署名した Client Attestation とその鍵による PoP でも認証できる（Attestation-Based Client Authentication、[Wallet Attestation](wallet-attestation.md)）。TLS のクライアント証明書でも認証できる（`tls_client_auth`、`self_signed_tls_client_auth`。[mTLS クライアント認証](mtls.md)）。クライアントの属性 `security_profile = "fapi2"` で、FAPI 2.0 Security Profile の制約をまとめてかけられる（[FAPI モード](fapi2.md)）。管理者が登録したクライアントの扱い（クライアントの登録内容、`client_secret_*` の認証、同意）は [core](../core/README.md) が扱う。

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
- `private_key_jwt` によるクライアント認証（トークン・失効・Introspection）と、`jwks_uri` の鍵のキャッシュ（RFC 7521 / 7523）
- `jwt-bearer` グラントと、信頼する発行者・外部の `sub` の対応づけの管理（管理 CLI の `issuer`）
- アサーションのリプレイの防止（`used_assertions`）
- Wallet Attestation によるクライアント認証（`attest_jwt_client_auth`、`attest_jwt_client_auth_dpop`）、`POST /challenge`、attestation の `status` の失効の確認、インスタンス鍵への Refresh Token の結び付け、管理者による `client_id` の指定（[Wallet Attestation](wallet-attestation.md)）
- mTLS によるクライアント認証（`tls_client_auth`、`self_signed_tls_client_auth`）と、そのための属性の登録（[mTLS クライアント認証](mtls.md)）
- FAPI モード（`security_profile = "fapi2"`）。登録時と要求時の制約、CLI・DCR・CIMD での付け方、外せない規則（[FAPI モード](fapi2.md)）

### やらないこと

- 登録エンドポイントへのレート制限。リバースプロキシに任せる。`open` モードで作られたクライアントは、未使用の自動削除で溜まり続けない
- クライアントによる `client_id` の指定、`client_secret` の有効期限（`client_secret_expires_at` は常に `0`）
- 動的登録での `jwt-bearer` グラント。信頼する発行者との紐付けは管理者の仕事である
- 自己発行アサーションのグラント（`iss` がクライアント自身）
- SAML アサーション（RFC 7522）、`client_secret_jwt`（アサーションの署名は `RS256` と `ES256` だけ）、`jwt-bearer` でのリフレッシュトークン、公開クライアントの `jwt-bearer`、信頼する発行者の `jwks_uri`（#51）
- ロゴなどの画像の取得と表示
- OIDC の動的登録に固有のメンバー
- CIMD の条件付き取得（`ETag`、`Expires`）と、プロセスをまたぐ取得の重複排除。`Cache-Control` だけを読む
- CIMD の事前登録と管理者による更新。管理者が行えるのは無効化・有効化・削除だけである
- 管理者が登録したクライアントのリダイレクト先ホストの表示（#105）
- RFC 7591 §5 の SHOULD の一部。`client_uri` などのドメインとリダイレクト URI の整合の確認（#131）、メタデータの URI が有効なページかの確認（#133）、同じ `software_id` と `software_version` で違うリダイレクト URI の登録を疑うこと（#132）、`client_uri` などを画面に出すこと（#130）。ネイティブアプリでは `client_uri` とリダイレクト URI のホストが合わないため、整合の確認は今のところ行わない
- CIMD の SHOULD の一部。クエリを含む URL の拒否（#126）、`no-store` と 5 分未満の `max-age` の文書をキャッシュしないこと（#127）、外向き通信を制限する手引き（#128）、Client Identifier URL の事前登録（#129）
- 別のクライアント宛ての登録アクセストークンの失効（#78）。使えなくなるだけで、失効の処理は持たない
- Wallet Attestation の範囲外（[Wallet Attestation](wallet-attestation.md)）
  - 未登録のウォレットの自動受け入れ。製品ごとに `client_id` を事前に登録する
  - `komainu-resource-server` 側の attestation の検証
  - CWT 形式の Status List Token の取得（#222）と、証明書チェーンの失効の確認（CRL、OCSP。#223）
  - 成功の応答への `OAuth-Client-Attestation-Challenge` ヘッダーの付与（draft の MAY で、必要がない）
  - 失効と Introspection での `DPoP` ヘッダーの受け付け。結合モードはトークンエンドポイントと PAR だけで使える
  - パスのない URL（`https://wallet.example` など）の `client_id`（#224）
  - トラストアンカーの DB への保存と CLI での管理。設定ファイルで持つ
  - Client Attester の鍵を `kid` と `jku`、クライアントのメタデータで見つけること（#205）、認可コードのインスタンス鍵への結び付け（#206）

## 3. 構成

登録と取得とアサーションは 6 つの crate に分かれる。

- `komainu-domain`: クライアントの来歴 `ClientOrigin`（`Admin`・`Dynamic`・`MetadataDocument`）、`ClientId`、登録メタデータ、初期アクセストークン、保留した認可エラー。管理者登録と同じ `Client` の不変条件を使う。
- `komainu-application`: `registration`（DCR のユースケース、メタデータの検証、software statement の検証）、`client_metadata`（CIMD のリゾルバと文書の検証）、`authorization`（未確認のクライアントの画面用の値と認可エラーの保留）、`config`（ポリシーと起動時の検査）、`assertion`（アサーションの検証と `jwks_uri` の鍵のキャッシュ）。`jwt-bearer` とクライアント認証は `token` にある。
- `komainu-http`: `registration`（エンドポイント）、`screens` と画面のテンプレート、`POST /authorize/error-redirect`。
- `komainu-adapter-reqwest`: CIMD の文書と `jwks_uri` を取得する HTTP クライアントと、`jwks_uri` の取得、CIMD の fetcher。`reqwest` の feature を切った `komainu` では、fetcher を `KomainuBuilder::with_metadata_document_fetcher` で渡す。
- `komainu-adapter-postgres`: 保存（信頼する発行者、使われたアサーションを含む）。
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

- `redirect_uris`: `authorization_code` を使うなら必須で 1〜10 個。リダイレクト URI の規則は [core](../core/README.md#リダイレクト-uri-の照合と登録) のとおりで、DCR 側でも先に検査する。
- `token_endpoint_auth_method`: `client_secret_basic`（既定）、`client_secret_post`、`none`（公開クライアント）、`private_key_jwt`、`tls_client_auth`、`self_signed_tls_client_auth`（mTLS の 2 方式は使える設定のときだけ。[mTLS クライアント認証](mtls.md#使える方式)）。サーバーの設定 `clients.allow_public` が偽（ライブラリでは `allow_public_clients`）なら `none` を拒否する。
- `grant_types`: `authorization_code`（既定）、`refresh_token`、`client_credentials` の部分集合。`jwt-bearer` は拒否する。`client_credentials` は機密クライアントだけ、`refresh_token` は `authorization_code` と併用のときだけ。
- `response_types`: `code` だけ。
- `scope` と既定のスコープ: `allowed_scopes`（既定は定義済みの全スコープ）の範囲に収める。
- `jwks` と `jwks_uri`: 同時指定は不可。`private_key_jwt` と `self_signed_tls_client_auth` ではどちらかが必須。
- `client_name`: 1〜100 文字。省略すると `client_id` の文字列。
- `client_uri`、`logo_uri`、`tos_uri`、`policy_uri`: https の URL で 2000 バイト以下、フラグメントなし。
- `contacts`: 0〜10 件で、各 1〜320 文字。`software_id`、`software_version`: 1〜255 文字。
- 言語タグ付きのメンバー（`client_name#ja` など）: `client_name`、`client_uri`、`logo_uri`、`tos_uri`、`policy_uri` で受け、タグは BCP 47 として小文字にそろえる。大文字小文字だけが違う重複は不正。
- サーバーが決めるメンバー（`client_id`、`client_secret`、`registration_access_token`、`registration_client_uri`、`client_id_issued_at`、`client_secret_expires_at`）は登録時に無視する。`skip_consent`、`introspection_allowed`、`allowed_origins` のような komainu 独自の項目も無視し、偽・空に固定する。
- `tls_client_auth_subject_dn`、`tls_client_auth_san_dns`、`tls_client_auth_san_uri`、`tls_client_auth_san_ip`、`tls_client_auth_san_email`: `tls_client_auth` のクライアントを識別する証明書の項目で、ちょうど 1 つを送る。受ける値と、方式との食い違いの検査は [mTLS クライアント認証](mtls.md#登録)が書く。応答には、あるときだけ返す。
- `security_profile`: `"fapi2"` だけを受ける文字列で、省略するとなし。付けると、FAPI の制約が登録時にかかり、既定値が入る。付けたクライアントは、RFC 7592 の更新と CIMD の再取得で外せない。制約の一覧と入口ごとの既定値は [FAPI モード](fapi2.md#制約の一覧)が書く。
- `require_pushed_authorization_requests`: 真偽値で、省略時は偽。ほかの型は `invalid_client_metadata`、CIMD では文書を拒否する。詳細は [core の PAR](../core/par.md#par-の必須化)。
- `require_signed_request_object`、`response_modes`、`authorization_signed_response_alg`: 署名付きリクエスト（JAR）と署名した認可応答（JARM）のための属性である。型の誤りは `invalid_client_metadata`、CIMD では文書を拒否する。値の意味、省略時の既定、鍵や署名の設定との整合の検査は [JAR](../core/jar.md#必須化)、[JARM](../core/jarm.md#クライアントの属性) が書く。
- `dpop_bound_access_tokens`（RFC 9449 §5.2）: 真偽値で、省略時は偽。ほかの型は `invalid_client_metadata`、CIMD では文書を拒否する。応答には常に含め、RFC 7592 の更新でも同じ。真のクライアントは、`/token` で DPoP の Proof を必須にする（[tokens §4.11](../tokens/README.md#411-dpoprfc-9449)）。管理 CLI は `client create` / `client update` の `--dpop-bound-access-tokens true|false` で設定し、`client show` に出る。
- `tls_client_certificate_bound_access_tokens`（RFC 8705 §3.4）: 真偽値で、省略時は偽（`fapi2` では [FAPI モードの表](fapi2.md#送信者制約の既定)）。登録の入口、`client_cert = false` のときの扱い、CLI の `--tls-client-certificate-bound-access-tokens` は [tokens の登録](../tokens/mtls.md#登録)にある。
- アクセストークンの形式、audience、署名アルゴリズム: `[registration]` の `access_token_format`、`access_token_audiences`、`access_token_signing_alg` を全クライアントに適用する。クライアントは選べない。
- `authorization_details_types`（RFC 9396）: 文字列の配列で、各値は `AuthorizationDetailType` として正しく、20 件以下。サーバーが対応していない値と、`[registration]` の `allowed_authorization_details_types`（省略時は対応するすべて）にない値は `invalid_client_metadata`。応答には常に含め、省略時は `[]`。CIMD では同じメンバーを、対応していて許可された値に絞り（先頭 20 件で打ち切り）、文書は拒否しない。管理 CLI は `client create` / `client update` の `--authorization-details-types "a b"`（update で `""` なら空にし、省略すれば現状維持）。管理 API で対応していない値を渡すと `AdminError::UnsupportedAuthorizationDetailsType` で、CLI は使い方の誤り（終了コード 2）として報告する。`authorization_details` の検査と使われ方は [core の RAR](../core/rar.md#振る舞いの決定) が書く。

### 4.4 更新と削除

`PUT /register/{client_id}` はメタデータ全体を置き換える。省略した項目は既定値に戻る（RFC 7592 §2.2）。

- `client_id` は必須で、パスと一致させる。`client_secret` を送るなら今の値と一致させる。RAT、`registration_client_uri`、`client_secret_expires_at`、`client_id_issued_at` は無視するので、読み取りの応答をそのまま送り返せる。
- 認証方式の系統（`none`、シークレット方式、`private_key_jwt` と mTLS の 2 方式）をまたぐ変更は 400。`client_secret_basic` と `client_secret_post` の間は変えられる。クライアントの種別も変えない。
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

### 4.11 JWT アサーション

RFC 7521 / RFC 7523 の 2 つの使い方を扱う。クライアント認証 `private_key_jwt` と、信頼する発行者のアサーションを使う `jwt-bearer` グラントである。SAML アサーション（RFC 7522）は扱わない（ロードマップで保留）。

- クライアント認証: トークンエンドポイントと失効・Introspection のエンドポイントで、`client_assertion_type` が `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` の `client_assertion` を受け付ける。署名の鍵はクライアントに登録した JWKS か `jwks_uri` である。
- 認可グラント: `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` と `assertion` を受け付ける。アサーションは、管理者が登録した外部の発行者（信頼する発行者）が署名する。発行者の `sub` を管理者が対応づけたユーザーのアクセストークンを返す。リフレッシュトークンは返さない。

#### 登録と管理

- `komainu client create --auth-method private_key_jwt` には、`--jwks-file` か `--jwks-uri` のどちらか一方を必ず付ける。この 2 つは、`private_key_jwt` と `self_signed_tls_client_auth` では必須、`tls_client_auth` では任意で、Introspection 応答の暗号化のときにも使う。それ以外では使えず、同時にも使えない。違反は終了コード 2 である。シークレットは作らず、出力もしない。`client update` も同じ 2 つのオプションを持つ。`client show` は認証方式と、鍵の種類（`jwks (N keys)` か `jwks_uri` の URL）を出す。
- 鍵の検査は `JwkSet::from_json` で行う。使える鍵が 1〜10 個、秘密のメンバー（`d` など）は拒否する。失敗は `AdminError::InvalidJwks`（終了コード 2）である。`jwks_uri` での登録には、fetcher が組み立てに入っている必要がある（なければ `InvalidJwks`）。`jwks_uri` は https の URL で、userinfo と fragment を持たず、2048 バイト以下である。JWKS を直接持つ場合は 65536 バイト以下である。
- クライアントの不変条件: `private_key_jwt` は機密クライアントで、シークレットを持たず、鍵が必須である。`client_secret_*` は鍵を持たず、シークレットのハッシュが必須である。`none` は公開クライアントである。`jwt-bearer` グラントは機密クライアントだけが持てる。`rotate_secret` は `private_key_jwt` のクライアントには使えない。`client update` で変えられる認証方式は、`client_secret_basic` と `client_secret_post` の間、`private_key_jwt` と mTLS の 2 方式の間、2 方式どうしである。`client_secret_*` と `private_key_jwt` の行き来はできない（新しいクライアントを登録する。mTLS の 2 方式との行き来も同じ。[mTLS クライアント認証](mtls.md#登録)）。
- 動的登録（`POST /register`）は `jwt-bearer` グラントを拒否する（`grant type is not supported`）。CIMD のクライアントは `private_key_jwt` を使えて、文書の `jwks` か `jwks_uri`（どちらか一方）で鍵を示す。CIMD のクライアントは `jwt-bearer` を持てない（[§4.6](#46-client-id-metadata-document)）。
- 信頼する発行者は `komainu issuer` で管理する。
  - `create --issuer <URL> --jwks-file <PATH> --client <ID>`（`--client` は繰り返せる）。`--software-statements allow|deny`（既定は `deny`）。
  - `update`（`--jwks-file`、`--client`、`--software-statements` のどれか 1 つ以上。`--client` は全体を置き換える）、`list`、`show`、`disable`、`enable`。
  - `map-subject --issuer --subject --username`（同じ発行者と `sub` は上書き）、`unmap-subject`、`list-subjects`。
  - 発行者の ID は 1〜255 バイトの 0x21〜0x7E で、アサーションの `iss` と完全に一致させる。鍵は JWKS を直接持つ（使える鍵が 1〜10 個）。許可するクライアントは 1〜100 個で、`--software-statements allow` のときだけ 0 個にできる。外部の `sub` は 1〜255 バイトで制御文字を含まない。
  - 検査の順序は、ドメインの不変条件、JWKS、クライアントの存在（知らないクライアントは `AdminError::UnknownClient`、終了コード 2）である。重複する発行者は終了コード 4、`map-subject` で発行者かユーザーがないときは終了コード 3、解析の失敗は終了コード 2 である。無効なユーザーは対応づけられるが、グラントの時点で拒否される。
- 監査の種類: `issuer.registered`、`issuer.updated`、`issuer.disabled`、`issuer.enabled`、`issuer.subject_mapped`、`issuer.subject_unmapped`、`assertion.rejected`、クライアント認証の失敗は `client_authentication.failed`（method は `private_key_jwt`）。
- 無効化: `disabled_auth_methods` に `private_key_jwt`（mTLS の 2 方式も書ける）、`disabled_grant_types` に `jwt-bearer` を設定すると機能を止められる（サーバーの `[oauth]`）。止めた方式を使うクライアントの登録は管理で拒否し、メタデータにも出さない。`ApplicationConfig::issuer` は必須の文字列で、アサーションの `aud` の基準になる。

#### クライアント認証（private_key_jwt）

- アサーションのクレームは `iss` と `sub` がともに `client_id`、`aud`、`exp`、`jti` である。署名の algorithm は `RS256` と `ES256` だけで、`none` と HMAC は拒否する。`typ` ヘッダーは見ない（#89）。
- `aud` は、発行者の識別子か、エンドポイントの URL である。FAPI のクライアントは、発行者の識別子の文字列だけで、アサーションの署名は `ES256` だけである（[FAPI モード](fapi2.md#制約の一覧)）。URL を受け付けるエンドポイントは、トークンが `{issuer}/token`、失効が `{issuer}/token` と `{issuer}/revoke`、Introspection が `{issuer}/token` と `{issuer}/introspect`、PAR が `{issuer}/token` と `{issuer}/par` である。発行者の末尾の `/` は取り除いて比べる。`[proxy] mtls_base_url` を設定したときは、FAPI でないクライアントは、同じ URL の別名も受け付ける（[tokens の別名](../tokens/mtls.md#as-メタデータと別名)）。
- 時刻と大きさ: `exp` と `nbf` には 60 秒の leeway を許す。`exp` が現在から 300 秒より先なら拒否する（ちょうど 300 秒は通す）。`jti` は必須で、空と 255 バイト超を拒否する。アサーション全体は 8192 バイト以下である。
- リクエストの形は、`komainu-http` の `client_auth.rs` が次の順で決める。
  1. `client_assertion_type` も `client_assertion` もなければ、ほかの方式の処理へ進む。
  2. 片方だけがあれば `400 invalid_request`。
  3. 両方があって、`Authorization: Basic` か `client_secret` も付いていれば `400 invalid_request`。
  4. `client_assertion_type` が上の URN でなければ `401 invalid_client`（`WWW-Authenticate` なし）。
  5. そうでなければ、アサーションで認証する。
- `client_id`、`client_secret`、`client_assertion_type`、`client_assertion` のどれかが重複しても `400 invalid_request` である。空文字列は、ないものとして扱う。
- `400 invalid_request` を返す場合は 3 つある（#136）。
  1. 複数の認証方式を併用したとき。`client_assertion` と、`Authorization: Basic` か `client_secret` の併用である。
  2. `client_assertion_type` と `client_assertion` の片方だけがあるとき、または上の 4 つのパラメーターのどれかが重複しているとき。
  3. フォームの `client_id` がアサーションの `iss` と違うとき。失効と Introspection のエンドポイントでも同じである。この場合は監査に残さない。

  RFC 7521 §4.2.1 はこれらを `invalid_client` とすることを求めるため、この選択の見直しは #136 で決める。
- 検証の順序（トークン、失効、Introspection で共通）。
  1. アサーションの署名を検証せずに `iss` と `sub` を読む。どちらかがなければ `malformed`、両者が違えば `subject_mismatch`。
  2. フォームの `client_id` が `iss` と違えば、上記の `400 invalid_request`。
  3. `iss` を `ClientId` にできなければ `unknown_client`。URL の `client_id` は CIMD の文書を準備する（取得の失敗が一時的なら `temporarily_unavailable`、確定した失敗は reason `metadata_document_rejected`）。
  4. 読み取り専用のトランザクションでクライアントを読み、トランザクションを閉じる。なければ（文書を扱わない設定の CIMD クライアントを含む）`unknown_client`、無効なら `client_disabled`、方式が違えば `method_not_allowed`。
  5. 鍵を決める。JWKS を直接持つなら `JwkSet::from_json`（失敗は `invalid_jwks`）。`jwks_uri` なら `JwksResolver` のキャッシュを使う（取得の失敗と、再取得の間隔が短すぎるときは `key_fetch_failed`）。
  6. `verify_assertion` で署名とクレームを検証する。`jwks_uri` の鍵で `key_not_found` になれば、1 回だけ再取得して検証し直す（間隔が短すぎれば `key_not_found`）。
  7. `jti` を新しいトランザクションで記録して、確定する。すでにあれば `replay`。
  8. リクエストのトランザクションでクライアントを読み直す。無効・方式・鍵のどれかが変わっていれば `client_changed`。
- 失敗は `401 invalid_client` を `WWW-Authenticate` なしで返し、監査 `client_authentication.failed`（method `private_key_jwt`、reason）を残す。reason は `malformed`、`subject_mismatch`、`unknown_client`、`client_disabled`、`method_not_allowed`、`invalid_jwks`、`key_fetch_failed`、`key_not_found`、`signature`、`issuer`、`audience`、`expired`、`not_yet_valid`、`lifetime_too_long`、`missing_sub`、`missing_jti`、`replay`、`client_changed`、`metadata_document_rejected` に、FAPI のクライアントが `ES256` 以外で署名したときの `algorithm_not_allowed` である。ストアの失敗はサーバーエラーになる。
- 成功した後は、クライアントの扱いは `client_secret_*` と同じである。

#### jwks_uri の鍵のキャッシュと取得

- `jwks_uri` の鍵は `JwksResolver` が持つ。キャッシュの有効期間は 3600 秒（`JWKS_CACHE_TTL`）で、ちょうど 3600 秒で無効になる。
- 未知の `kid` は 1 回だけ再取得する。ただし前回の取得から 60 秒（`JWKS_MIN_REFETCH_INTERVAL`）以上たっているときだけである。取得に失敗したときは、期限切れのキャッシュを使わず、失敗として扱う（`invalid_client`）。失敗は「前回の試行の時刻」だけを更新する。
- 取得が進行中のときに別の再取得は重ねない。エントリー数の上限は持たない。fetcher がない組み立てでは、取得は `Transport("no fetcher configured")` で失敗する。
- 取得の安全性は [§4.7](#47-取得の安全性) の規則に従う（https のみ、非グローバルアドレスの拒否、リダイレクトなし、プロキシなし、5 秒のタイムアウト、本文 64 KiB、200 以外は失敗）。取得はデータベースのトランザクションの外で行い、取得中にコネクションを持たない。

#### jwt-bearer グラント

- リクエスト: クライアントは自分の認証方式で認証する。`assertion` がなければ `400 invalid_request`、クライアントが `jwt-bearer` を許されていなければ `400 unauthorized_client` である。スコープは指定がなければクライアントの既定を使う。スコープとリソースインジケーター（`resource`）はアサーションの検証より前に解決する（`invalid_scope` は監査しない）。
- アサーションの `aud` は、発行者の識別子か `{issuer}/token` である（`mtls_base_url` を設定したときは、別名の `/token` も。[tokens の別名](../tokens/mtls.md#as-メタデータと別名)）。`iss` は信頼する発行者に完全一致する。`sub` は必須で、検証の時刻と `exp`・`jti` の規則はクライアント認証と同じである。
- 検証の失敗は `400 invalid_grant` で、監査 `assertion.rejected`（`issuer_presented` は 64 文字に切る、`client_id`、reason）を残す。reason は次のとおり。
  - `malformed`、`unknown_issuer`、`issuer_disabled`、`client_not_allowed`（発行者の許可するクライアントにない）、`invalid_jwks`、`algorithm_not_allowed`（FAPI のクライアントが `ES256` 以外で署名した）
  - 検証の reason（`key_not_found`、`signature`、`audience`、`expired`、`not_yet_valid`、`lifetime_too_long`、`missing_sub`、`missing_jti`）
  - `unknown_subject`（`sub` の対応づけがない）、`user_disabled`（対応づけたユーザーが無効か存在しない）、`replay`
- `sub` からユーザーへの対応づけは `AssertionSubjectResolver` が行う。標準の実装は対応表 `MappingTableSubjectResolver` で、ライブラリの利用者は差し替えられる。
- 成功すると、`Grant`（origin は `jwt_bearer`）を保存し、`mark_used` でクライアントの使用を記録し、アクセストークンを発行する。リフレッシュトークンは発行しない。監査 `token.issued` に発行者を残す。アクセストークンの有効期間は設定のアクセストークンの TTL で、アサーションの `exp` には合わせない（#135）。
- アサーションの `jti` は、リクエストのトランザクションの中で `authorization_grant` の種類として記録する。記録の前にスコープなどを解決しているので、記録後に失敗するのはサーバーエラーだけである。
- `mark_used` は、トークンを発行するときだけ、グラントの保存の直後に呼ぶ。アサーションが拒否されたとき、スコープが不正なときは呼ばない（`client_credentials` と同じ）。これで、`jwt-bearer` だけを使う動的クライアントが、未使用のクライアントの自動削除（`unused_client_ttl`）に消されない。
- 対応づけたユーザーを無効にすると、そのユーザーの有効なグラント（`jwt-bearer` のものを含む）が失効する。

#### リプレイの防止

- 使われたアサーションは、表 `used_assertions` に記録する。主キーは `(kind, issuer, jti)` で、`kind` は `client_authentication` か `authorization_grant` である。`INSERT ... ON CONFLICT DO NOTHING` で、記録できたかすでにあったかを分ける。複数のインスタンスでも安全である。
- クライアント認証の `jti` は専用のトランザクションで記録して確定する。後続の処理が失敗しても、同じアサーションの再利用は `401 invalid_client`（reason `replay`）になる。失効のエンドポイントでも、早い段階で返したときを含めて `jti` を残す。
- 記録の `expires_at` は `exp + 60` 秒（`ASSERTION_LEEWAY`）である。期限を過ぎた記録は、保守の `MaintenanceService::purge_expired` が、`cleanup.grace_secs` の猶予の後に消す（`PurgeCounts::used_assertions`）。

#### メタデータ

- 認可サーバーメタデータの `token_endpoint_auth_methods_supported`、`revocation_endpoint_auth_methods_supported`、`introspection_endpoint_auth_methods_supported` に `private_key_jwt` が入る（Introspection は `none` を除く。mTLS の 2 方式は使える設定のときだけ入る。[mTLS クライアント認証](mtls.md#使える方式)）。`grant_types_supported` に `jwt-bearer` の URN が入る。`*_endpoint_auth_signing_alg_values_supported` は `["RS256", "ES256"]` である。止めた方式は出さない。

#### 構成上の決まり

- `komainu-application` は `komainu-jose` に直接依存する（`komainu-jose` は I/O を持たず、port にしない）。検証は `assertion/verify.rs`、鍵のキャッシュは `assertion/jwks.rs`、定数は `assertion/mod.rs`（`ASSERTION_LEEWAY`、`ASSERTION_MAX_LIFETIME`、`ASSERTION_MAX_LEN`、`JWKS_CACHE_TTL`、`JWKS_MIN_REFETCH_INTERVAL`）にある。
- `jwks_uri` の取得は `JwksFetcher` port の後ろにある。実装は `komainu-adapter-reqwest` の `ReqwestJwksFetcher` で、facade は feature `reqwest` で既定の fetcher を作る。fetcher を差し替えるには `KomainuBuilder::jwks_fetcher`、対応づけの解決を差し替えるには `KomainuBuilder::subject_resolver` を使う。
- 保存は `0004_assertion.sql` が作る。`clients.jwks` と `clients.jwks_uri`（`private_key_jwt` のときだけ、ちょうど一方）、`grants.origin` の `jwt_bearer`、表 `trusted_issuers`、`trusted_issuer_clients`（外部キーはカスケード）、`issuer_subjects`（主キーは `(issuer_id, subject)`）、`used_assertions` である。テスト用のメモリ上のストアは、同じ適合テストを通る。

#### 秘密とログ

- アサーションと鍵の内容、シークレットはログに出さない。`jwks_uri` の SSRF 対策は [§4.7](#47-取得の安全性) と同じである。

### 4.12 Wallet Attestation

Attestation-Based Client Authentication（draft-12、HAIP 1.0 §4.4.1）で、ウォレットが Wallet Provider の Client Attestation と PoP（または DPoP の Proof）でクライアント認証する。公開拡張点 `ExtensionClientAuth` を実装する `WalletAttestationAuth` が、トークン・PAR・失効・Introspection で検証する。トラストアンカーはクライアントごとの設定ファイルで持ち、`status` の失効は Status List で確かめる。詳しくは [Wallet Attestation](wallet-attestation.md) が扱う（拡張点の口は [keys §4.20](../keys/README.md#420-クライアント認証の拡張の口)、メタデータのメンバーは [metadata §4.6](../metadata/README.md#46-拡張が足すメンバー)）。

### 4.13 FAPI モード

クライアントの属性 `security_profile = "fapi2"` で、FAPI 2.0 Security Profile の認可サーバーの制約（認証方式、送信者制約、PAR の必須、ES256 だけの署名、認可コードと `request_uri` の有効期間の上限、DPoP の `iat` の許容幅、アサーションの `aud`、PAR の `redirect_uri`）をそのクライアントにかける。CLI、DCR、CIMD から付けられ、付けたクライアントは自分では外せない。制約の一覧、入口ごとの既定値と正規化、外せない規則は [fapi2.md](fapi2.md#振る舞いの決定) にある。

### 4.14 mTLS クライアント認証

TLS のクライアント証明書でクライアント認証する 2 つの方式（`tls_client_auth`、`self_signed_tls_client_auth`）を、`/token`・`/par`・`/revoke`・`/introspect` で使える。証明書は TLS を終端するプロキシから受け取る。使える設定、属性の登録、認証の手順と reason は [mtls.md](mtls.md#振る舞いの決定) にある。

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

### SAML アサーションに対応しない

- 決めたこと: RFC 7522（SAML）は扱わない。
- 理由: 要望がなく、XML 署名の検証が要るため。ロードマップで保留している。
- 出どころ: #19、#50（クローズ済み）

### 外部の発行者の鍵は JWKS を直接持つ

- 決めたこと: 信頼する発行者の鍵は JWKS の直接指定だけにする。`jwks_uri` は使えない。
- 理由: 発行者は運用者が登録するので、鍵の更新も CLI で足りる。`JwksResolver` は発行者にも再利用できる。
- 出どころ: #51（`jwks_uri` を許すかの判断）
- この判断は [external-jwks](../changes/external-jwks/README.md) で変えた（`jwks_uri` も使える）。

### クライアント認証の `jti` を先に確定する

- 決めたこと: クライアント認証の `jti` は、署名とクレームの検証の直後に専用のトランザクションで記録して確定する。
- 理由: リクエストと一緒に巻き戻すと、認証の後に要求が失敗したとき、盗まれたアサーションを別の `grant_type` で再利用できる。確定すれば、後続が失敗しても再利用は `401` になる。RFC 7523 は要求ごとに新しいアサーションを作る前提なので、再送が `401` になる影響は小さい。
- 却下した案: リクエストのトランザクションで記録する。
- 出どころ: #19、PR #26

### グラントのアサーションの `jti` はリクエストのトランザクションで記録する

- 決めたこと: `jwt-bearer` の `jti` は、スコープなどを先に解決してから、リクエストのトランザクションで記録する。
- 理由: 記録の後に起きる失敗がサーバーエラーだけになり、クライアントの落ち度で `jti` が消費されない。
- 出どころ: #19、PR #26

### 認証方式の切り替えを許さない

- 決めたこと: `client update` で `client_secret_*` と `private_key_jwt` を行き来できない（`AdminError::Invalid`）。
- 理由: シークレットと鍵の不変条件が崩れるため。新しいクライアントを登録する。
- 出どころ: #19、PR #26

### `jwks_uri` の取得をトランザクションの外で行う

- 決めたこと: 取得は最大 5 秒かかるため、読み取り専用のトランザクションでクライアントを読んで閉じ、取得して検証し、`jti` の記録、リクエストのトランザクションの順に進める。リクエストのトランザクションでクライアントを読み直し、変わっていれば `client_changed` で拒否する。
- 理由: 遅い JWKS の取得でコネクションプールを使い切らないため。
- 出どころ: #19、PR #26

### 取得に失敗したときは期限切れのキャッシュを使わない

- 決めたこと: `jwks_uri` の取得の失敗では、期限切れの鍵で検証せず、`invalid_client` にする。
- 理由: 失効した鍵で認証が通る窓を作らないため。
- 出どころ: #19、PR #26

### jwt-bearer でも使用を記録する（mark_used）

- 決めたこと: `jwt-bearer` でトークンを発行したときも、グラントの保存の直後に `mark_used` を呼ぶ。拒否やスコープの失敗では呼ばない。
- 理由: `jwt-bearer` だけを使う動的クライアントが、未使用のクライアントの削除で消されないようにするため。
- 出どころ: #115、PR #123
- 補足: 既存の `first_used_at` を埋めるマイグレーションは持たない。

### Wallet Attestation を拡張点の公開型にする

Wallet Attestation の認証は内蔵の方式にせず、`ExtensionClientAuth` を実装する公開型にして、拡張点の口を広げる。信頼はクライアントごとのトラストアンカー、鮮度は `iat` の窓・`jti`・challenge・結合モード、失効は Status List で確かめる。個々の判断（却下した案を含む）は [Wallet Attestation の設計判断の記録](wallet-attestation.md#設計判断の記録)にある。出どころ: #39、PR #185

### FAPI モードの判断の記録

FAPI モードの判断（クライアント単位にする、クライアント自身では外せない、署名を ES256 だけにする、許容幅を 2 段で確かめる、上限をサーバー全体の設定を変えずにかける、PAR の `redirect_uri` を Wallet にも必須にする、アサーションの `aud` を issuer の文字列だけにする、送信者制約を DPoP か証明書にする）は [fapi2.md](fapi2.md#設計判断の記録) にある。

### mTLS クライアント認証の判断の記録

mTLS クライアント認証の判断（方式を登録で決めて `client_id` だけの要求を振り分ける、鍵を取りに行く間に作業単位を開かない、切り替えを許す範囲）は [mtls.md](mtls.md#設計判断の記録) にある。証明書の解析と DN の比較は [keys の設計判断の記録](../keys/README.md#証明書の解析は-x509-cert-だけで行う)、受け取りの判断は [core の信頼するプロキシ](../core/proxy.md#設計判断の記録)にある。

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
| ~~信頼する発行者の鍵に `jwks_uri` を許すかを決める~~ 解決: 許す。jwt-bearer と software statement の両方で、クライアントの `jwks_uri` と同じ取得とキャッシュを使う（[external-jwks](../changes/external-jwks/README.md)） | #51 |
| クライアントアサーションの `typ` ヘッダーを確かめるかを決める | #89 |
| `jwt-bearer` のアクセストークンの有効期間をアサーションに合わせるかを決める | #135 |
| アサーション認証の複数方式の併用と `client_id` の不一致を `invalid_client` にするかを決める | #136 |
| Client Attester の鍵を `kid` と `jku`、クライアントのメタデータで解決する（Attestation-Based Client Authentication §10.8） | #205 |
| 認可コードなどをクライアントインスタンスの鍵に結び付ける（同 §10.4） | #206 |
| CWT 形式の Status List Token による Wallet Attestation の失効の確認に対応するかを決める。今は JWT 形式だけを取得する | #222 |
| Wallet Attestation の証明書チェーンの失効の確認（CRL、OCSP）に対応するかを決める。今はトラストアンカーへの検証だけで、チェーンの失効は見ない | #223 |
| パスのない URL の `client_id`（`https://wallet.example` など）を管理者の登録で使えるようにするかを決める。今は `ClientId` の規則により、パスが空の https の URL は登録できない | #224 |
| DCR のクライアントに `fapi2` を強制する登録ポリシーと、サーバー全体で `fapi2` を強制する設定を足すかを決める（[fapi2.md](fapi2.md#やらないこと)） | #301 |
| FAPI 2.0 の PS256 と EdDSA の署名に対応するかを決める。今は ES256 だけで §5.4.1 を満たす（[fapi2.md](fapi2.md#やらないこと)） | #302 |
| mTLS のクライアント証明書の失効（CRL、OCSP）を確認するかを決める。今は連鎖の検証だけで、失効は見ない（[mtls.md](mtls.md#やらないこと)） | #303 |
| CIMD のクライアントで mTLS の認証方式を使えるようにするかを決める。今は `none` と `private_key_jwt` だけ（[mtls.md](mtls.md#やらないこと)） | #304 |
| `ExtensionClientAuth` に TLS のクライアント証明書を渡すかを決める。今は `RequestContext` には入るが、拡張の trait は受け取らない（[mtls.md](mtls.md#やらないこと)） | #305 |
