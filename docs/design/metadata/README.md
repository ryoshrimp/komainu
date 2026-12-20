# 認可サーバーメタデータの設計

- 最終更新: 2026-12-20
- 関連仕様: [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414)（認可サーバーメタデータ）、[RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)（認可応答の `iss`）、[RFC 9701](https://www.rfc-editor.org/rfc/rfc9701)（JWT 形式の Introspection 応答）、[RFC 5646](https://www.rfc-editor.org/rfc/rfc5646)（言語タグ）、[RFC 9126](https://www.rfc-editor.org/rfc/rfc9126)（PAR）、[RFC 9396](https://www.rfc-editor.org/rfc/rfc9396)（RAR）、[RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)（DPoP）、[RFC 9101](https://www.rfc-editor.org/rfc/rfc9101)（JAR）、[JARM](https://openid.net/specs/oauth-v2-jarm-final.html)
- 関連 crate: `komainu-application`、`komainu-http`、`komainu-server`、`komainu`
- 関連する設計書: [ロードマップと領域の一覧](../README.md)、[credential-issuer](../credential-issuer/README.md)、[core](../core/README.md)、[clients](../clients/README.md)、[Wallet Attestation](../clients/wallet-attestation.md)、[tokens](../tokens/README.md)、[keys](../keys/README.md)

## 1. 概要

認可サーバー（AS）が自分の設定を公開する `GET /.well-known/oauth-authorization-server`（RFC 8414）を扱う。クライアントや運用ツールは、このメタデータからエンドポイントの URL と、サーバーが対応するグラント種別・クライアント認証方式・PKCE の方式などを知る。

- 値は実際の設定とレジストリから組み立て、実装していない機能を載せない。
- 運用者は、サービスの説明ページなどの任意のメンバーを足し、`scopes_supported` を隠し、メタデータ自体に署名（`signed_metadata`）できる。
- 公開する範囲は、サーバーが提供する機能の増減に合わせて変わる。このため、メンバーごとの出どころと有無の条件を §4 に表で示す。

## 2. 責務と範囲

### やっていること

- `GET /.well-known/oauth-authorization-server` を常に提供する（HEAD も受ける）
- RFC 8414 の必須メンバーと、実装済みの任意メンバーの公開（エンドポイント、`response_types_supported`、グラント種別、認証方式、署名アルゴリズム、`code_challenge_methods_supported`、`scopes_supported`、`jwks_uri`、`registration_endpoint`、`client_id_metadata_document_supported`、`authorization_response_iss_parameter_supported` など）
- 運用者が書くメンバー（`service_documentation`、`op_policy_uri`、`op_tos_uri`、`ui_locales_supported`）と、`scopes_supported` を隠す設定
- `signed_metadata`（RFC 8414 §2.1）の生成とキャッシュ
- 登録した `ExtensionClientAuth` が足すメンバー（Wallet Attestation の `client_attestation_*` と `challenge_endpoint` など。§4.6）
- パスを持つ issuer のためにメタデータの応答だけを取り出せる口（`metadata_response()`）
- 署名付きリクエスト（JAR）と署名した認可応答（JARM）のメンバー（`require_signed_request_object`、`request_object_signing_alg_values_supported`、`response_modes_supported` の JWT の値、`authorization_signing_alg_values_supported`）

### やらないこと

- OpenID Connect の `/.well-known/openid-configuration`（OIDC の Discovery は #42 で扱う）
- 組み込み利用者が任意のフィールドを足す API（#84）
- パスを持つ issuer のときの、ホスト直下のパス（`/.well-known/oauth-authorization-server/<path>`）の提供。リバースプロキシか組み込み側のルーティングで対応する（§4.5）
- `Cache-Control` の `max-age` の設定とエンドポイントの無効化（#147）
- 言語タグ付きのメンバー（`service_documentation#ja` など）（#148）
- `ui_locales_supported` と画面の言語の照合。画面を描くのは組み込み側（`ScreenRenderer`）で、komainu には画面の対応言語が分からないためである

## 3. 構成

| 層 | 型 | 役割 |
|----|----|------|
| application | `ServerCapabilities` | サーバーが対応する機能の一覧。URL は知らない。グラント種別・認証方式・署名アルゴリズムはレジストリから、`response_types` や `response_modes` はメタデータのためだけに持つ |
| application | `CachedJwtSigner` | `signed_metadata` の JWT を、署名鍵の `kid` ごとにキャッシュして返す |
| http | `AuthorizationServerMetadata` | `HttpConfig` と `ServerCapabilities` から JSON の本体を組み立てる。`AppState::new` で一度だけ作り `Arc` で持つ |
| http | `MetadataConfig` | 運用者が書くメンバーと、`publish_scopes`、`signed_metadata` の設定 |
| server | `[metadata]` セクション | TOML と環境変数から `MetadataConfig` を作る |
| komainu | `Komainu::metadata()`、`Komainu::metadata_response()`、`KomainuBuilder::with_metadata_config` | ライブラリ利用者向けの口 |

`MetadataConfig` は JSON の組み立てが HTTP 層の関心事なので `komainu-http` に置き、`ApplicationConfig` には入れない。`AppState` の `with_*`（署名鍵、DCR、CIMD、メタデータ設定）は呼ぶ順に依存せず、そのたびにメタデータを組み直す。

## 4. 振る舞いの決定

### 4.1 エンドポイントと応答

- `issuer`（`public_base_url`）は `HttpConfig::new` の検証で https の絶対 URL、クエリとフラグメントなしを満たす。開発用の `new_insecure` では http も許す。
- `GET /.well-known/oauth-authorization-server` は `komainu_http::router` が常に提供する。クエリは無視する。HEAD は本文なしの 200、それ以外のメソッドは 405 である（405 に CORS ヘッダーはつけない）。
- 本文は JSON で、`Content-Type: application/json;charset=UTF-8`、`Cache-Control: public, max-age=3600`、`Access-Control-Allow-Origin: *` をつける。`Pragma` はつけない。
- CORS ヘッダーは応答に直接つける。単純な GET にはプリフライトがなく、`tower-http` の `CorsLayer` を足す必要がないためである。

### 4.2 メンバーと出どころ

メンバーは次の順で並ぶ。`issuer` は `public_base_url` をそのまま使い、エンドポイントは `{issuer}/...` である。

| メンバー | 値 | 有無 |
|----------|----|------|
| `issuer` | `public_base_url` | 常にある |
| `jwks_uri` | `{issuer}/jwks` | 署名鍵が有効なときだけ（[keys](../keys/README.md)） |
| `registration_endpoint` | `{issuer}/register` | DCR が有効なときだけ（[clients](../clients/README.md)） |
| `authorization_endpoint` | `{issuer}/authorize` | 常にある |
| `token_endpoint` | `{issuer}/token` | 常にある |
| `revocation_endpoint` | `{issuer}/revoke` | 常にある |
| `introspection_endpoint` | `{issuer}/introspect` | 常にある |
| `pushed_authorization_request_endpoint` | `{issuer}/par`（RFC 9126） | 常にある |
| `require_pushed_authorization_requests` | `oauth.require_pushed_authorization_requests` | 常にある |
| `require_signed_request_object` | `oauth.require_signed_request_object`（RFC 9101 §10.5。[core の JAR](../core/jar.md#必須化)） | 常にある |
| `response_types_supported` | `["code"]` | 常にある |
| `response_modes_supported` | `["query"]`。署名が有効なら `["query", "query.jwt", "jwt"]`（JARM。[core の JARM](../core/jarm.md#as-メタデータ)） | 常にある |
| `grant_types_supported` | レジストリの有効なグラント種別 | 常にある |
| `token_endpoint_auth_methods_supported` | レジストリの有効な認証方式（mTLS の 2 方式を含む。[clients の mTLS クライアント認証](../clients/mtls.md#使える方式)） | 常にある |
| `revocation_endpoint_auth_methods_supported` | 上と同じ | 常にある |
| `token_endpoint_auth_signing_alg_values_supported` | `private_key_jwt` が使う署名アルゴリズム | 空なら省く |
| `revocation_endpoint_auth_signing_alg_values_supported` | 上と同じ | 空なら省く |
| `introspection_endpoint_auth_methods_supported` | 失効エンドポイントの方式から `none` を除く | 常にある |
| `introspection_endpoint_auth_signing_alg_values_supported` | 失効エンドポイントと同じ | 空なら省く |
| `introspection_signing_alg_values_supported` | `[signing].algorithms` の順（RFC 9701 §7） | 署名が無効なら省く |
| `introspection_encryption_alg_values_supported`、`introspection_encryption_enc_values_supported` | 対応する JWE の `alg`（`ECDH-ES`、`ECDH-ES+A128KW`、`ECDH-ES+A256KW`、`RSA-OAEP-256`）と `enc`（`A128GCM`、`A256GCM`）（RFC 9701 §7。[tokens の暗号化](../tokens/encryption.md#introspection-応答の暗号化)） | 署名が無効なら省く |
| `authorization_signing_alg_values_supported` | `[signing].algorithms` の順（JARM §4。[core の JARM](../core/jarm.md#as-メタデータ)） | 署名が無効なら省く |
| `code_challenge_methods_supported` | `["S256"]` | 常にある |
| `authorization_response_iss_parameter_supported` | `true`（RFC 9207） | 常にある |
| `dpop_signing_alg_values_supported` | `["ES256", "RS256"]`（RFC 9449 §5.1。[tokens §4.11](../tokens/README.md#411-dpoprfc-9449)） | 常にある |
| `tls_client_certificate_bound_access_tokens`、`mtls_endpoint_aliases` | `true`（RFC 8705 §3.3）、`[proxy] mtls_base_url` の下の 4 つのエンドポイント（§5）。[tokens の証明書に結び付いたアクセストークン](../tokens/mtls.md#as-メタデータと別名) | 前者は `proxy.client_cert` が真のときだけ、後者は `mtls_base_url` があるときだけ |
| `request_object_signing_alg_values_supported` | `["RS256", "ES256"]`（RFC 9101、RFC 8414 §2。`private_key_jwt` を無効にしても変えない。[core の JAR](../core/jar.md#監査とメタデータ)） | 常にある |
| `scopes_supported` | `[[scopes]]` の順 | スコープがない、または `publish_scopes = false` なら省く |
| `authorization_details_types_supported` | 対応する `type`（`AuthorizationDetailsPolicy::supported_types()`、RFC 9396 §10） | 1 つ以上あるときだけ（[core の RAR](../core/rar.md#port-と設定)） |
| `client_id_metadata_document_supported` | `true` | CIMD が有効なときだけ |
| `pre-authorized_grant_anonymous_access_supported` | `false` | Pre-Authorized Code グラントが有効なときだけ（匿名のウォレットは受けない。→ [credential-issuer の認可サーバー側](../credential-issuer/authorization-server.md#pre-authorized-code-グラント)） |
| `service_documentation`、`ui_locales_supported`、`op_policy_uri`、`op_tos_uri` | 運用者の設定 | 設定したものだけ |
| `signed_metadata` | 署名した JWT | 有効で署名できたときだけ。最後に置く |

`grant_types_supported` は、グラント種別のレジストリのうち有効なものを並べる。`authorization_code`、`client_credentials`、`refresh_token` が基本で、信頼する発行者を設定すると `urn:ietf:params:oauth:grant-type:jwt-bearer` が加わる。`client_credentials` は機密クライアントしか使えないが、サーバー全体の対応として載せる。認証方式は `client_secret_basic`、`client_secret_post`、`private_key_jwt`、`tls_client_auth`、`self_signed_tls_client_auth` の順で並べ、公開クライアントを許すと最後に `none` が付く。`self_signed_tls_client_auth` は `proxy.client_cert` が真のときだけ、`tls_client_auth` はさらに `oauth.tls_client_auth_trust_anchors` があるときだけ出す（[clients の mTLS クライアント認証](../clients/mtls.md#使える方式)）。`oauth.disabled_auth_methods` で止めた方式は出さない。失効エンドポイントはトークンエンドポイントと同じクライアント認証を使うので、両者の一覧は等しい。

`ServerCapabilities` は固定の一覧を明示して列挙し、enum の全 variant を並べない。実装していない variant が載るのを防ぐためである。

### 4.3 運用者が書くメンバー

`[metadata]` セクション（組み込みでは `komainu_http::MetadataConfig`）で設定する。

| キー | 型 | 既定 |
|------|----|------|
| `service_documentation`、`op_policy_uri`、`op_tos_uri` | 文字列（URL） | なし（省く） |
| `ui_locales_supported` | 文字列の配列 | `[]`（省く） |
| `publish_scopes` | 真偽値 | `true` |
| `signed_metadata` | 真偽値 | `false`（`[signing]` が有効なときだけ設定できる） |

環境変数でも指定できる（例: `KOMAINU_METADATA__PUBLISH_SCOPES`）。`config/komainu.example.toml` にコメントアウトした例がある。

#### 検証

- URL は絶対 URL で、スキームは `http` か `https` に限る（`MetadataConfigError::InvalidDocumentUrl`）。エラー文言は `metadata.<key>: not an absolute URL: ...`、`metadata.<key>: must be http or https` である。
- `ui_locales_supported` の各要素は、BCP 47 の簡易な構文に合うことを確かめる。サブタグは 1〜8 文字の ASCII 英数字を `-` でつなぎ、先頭は 2〜8 文字の英字とする。`ja`、`en-US`、`zh-Hant-TW`、`sr-Latn`、`de-CH-1996` は通り、`""`、`j`、`ja_JP`、`123`、`ja-`、`en-abcdefghi` は通らない（`InvalidUiLocale`）。private-use や grandfathered のタグも構文で落ちる。UI の言語として使う場面がないためである。
- 大文字小文字を区別せずに重複を調べ、重複は `DuplicateUiLocale` で拒む。順序と大文字小文字は設定のまま公開する。要素ごとに、構文、重複の順で確かめる。
- IANA の言語レジストリとの照合はしない。照合にはデータか依存が要り、構文の検査で打ち間違いは防げるからである。
- サーバー設定は `metadata_config(section)` の一つの関数を検証と組み立てで共有する。

### 4.4 signed_metadata

- `signed_metadata = true` にすると、署名していない本文のメンバーすべて（`issuer` を含む）を主張（claim）として持つ JWT を作り、本文の最後に `signed_metadata` として加える。
- JWT の主張は `iss`（issuer）、`iat`（署名した時刻）、本文のメンバーである。`exp` と `aud` はつけない。ヘッダーの `alg` は `[signing].algorithms` の先頭、`kid` は現役鍵で、`typ` はつけない。
- `CachedJwtSigner::get_or_sign` は、現役鍵の `kid` が変わるまで同じ JWT を返す。署名は起動時でなくリクエスト時に行う。起動時に署名した JWT の鍵が JWKS から消えうるためである。リクエストごとの署名は無駄なので採らない。
- 署名鍵のストアが失敗したときは、キャッシュがあればその JWT を返す（通常の `max-age=3600` のまま）。それ以外のエラー（現役鍵がないなど）は呼び出し元に返す。`kid` がない鍵はキャッシュしない。同時に二重に署名することは許す。
- 署名できなかったときは `signed_metadata` を除いた 200 を返し、`Cache-Control: no-store` と `Pragma: no-cache` をつけ、`tracing::warn!` で `signed metadata could not be produced` と記録する。`Content-Type` と CORS ヘッダーはそのままにする。503 にするとメタデータ自体が失われるので採らない。
- 退役した鍵は `retire_overlap_days` の間 JWKS に残るので、キャッシュした JWT は検証できる。
- `signed_metadata` を有効にして署名が無効なときは、設定の検証が `metadata.signed_metadata requires signing to be enabled (set signing.encryption_key)` で、ライブラリのビルドが `BuildError::SignedMetadataRequiresSigning`（`signed metadata requires signing; set ApplicationConfig::signing`）で失敗する。
- `AppState::metadata()` と `Komainu::metadata()` は署名していない本体を返す。署名を含む応答は `metadata_response()`（非同期）で得る。ルーターの応答と同じである。

### 4.5 パスを持つ issuer

issuer が `https://example.com/auth` のようにパスを持つとき、RFC 8414 §3.1 はメタデータを `/.well-known/oauth-authorization-server/auth` に置くと定める。komainu はルーター内の `/.well-known/oauth-authorization-server` だけを提供するので、ホスト直下のパスは運用者か組み込み側が用意する。

- 単独のサーバーでは、リバースプロキシで振り分ける。nginx の例を次に示す。

```
location = /.well-known/oauth-authorization-server/auth {
    proxy_pass http://127.0.0.1:8080/.well-known/oauth-authorization-server;
}
location /auth/ {
    proxy_pass http://127.0.0.1:8080/;
}
```

- 組み込みでは、`Router::nest("/auth", ...)` の内側の `/.well-known/...` へ RFC のパスを振り分けるか、自分のルートから `Komainu::metadata_response()` を返す。
- 手順は `docs/getting-started.md` の運用の注意に書く。

### 4.6 拡張が足すメンバー

登録した `ExtensionClientAuth`（[keys §4.20](../keys/README.md#420-クライアント認証の拡張の口)）は、AS メタデータに足すメンバーを返せる。組み込み利用者が任意のフィールドを足す API（#84）ではなく、クライアント認証の拡張が自分の仕様のメンバーを出すための口である。

- メンバーは `issuer` だけで決まる値で、登録順に組み込みのメンバーの後ろへ足す。`signed_metadata` の署名の対象にも同じメンバーが入る。
- 拡張の認証方式の名前は、`token_endpoint_auth_methods_supported`、`revocation_endpoint_auth_methods_supported`、`introspection_endpoint_auth_methods_supported` に、組み込みの方式の後ろへ並べる（広告する名前だけ）。
- メンバー名が組み込みのメンバー名（`RESERVED_METADATA_MEMBERS`。この文書の表と `signed_metadata`、`op_policy_uri`、`op_tos_uri` など、komainu が出しうる名前をすべて並べた定数）や、ほかの拡張のメンバー名と重なると、`build()` が `InvalidExtension` で失敗する。
- Wallet Attestation が足すメンバーは `client_attestation_signing_alg_values_supported`、`client_attestation_pop_signing_alg_values_supported`、`client_attestation_pop_methods_supported`（運用者が選んだときだけ）、`challenge_endpoint`（challenge が有効なときだけ）で、値と条件は [clients の Wallet Attestation](../clients/wallet-attestation.md#as-メタデータ) にある。

## 5. 設計判断の記録

### 機能の一覧をアプリケーション層に置き、URL は HTTP 層で足す

- 決めたこと: `ServerCapabilities` が対応する機能を持ち、HTTP 層の `AuthorizationServerMetadata` が URL と合わせて JSON にする。本体は `AppState::new` で一度作り、`Arc` で共有する。
- 理由: 機能の有無は application の知識で、URL と JSON は HTTP の関心事である。リクエストごとの再構築は無駄である。
- 却下した案: リクエストごとに本体を組み直す
- 出どころ: #23、PR #24

### メタデータの値はレジストリと設定から作り、列挙は明示する

- 決めたこと: `grant_types_supported` などはレジストリから作る。固定の一覧は variant の全列挙でなく明示した値にする。値は `as_str()` から取り、文字列リテラルを重ねない。
- 理由: 実装していない variant が自動で載るのを防ぐ。レジストリと同じ根拠から作れば、無効にした方式が一覧からも消える。
- 却下した案: enum の全 variant を自動で並べる
- 出どころ: #23、PR #24

### 運用者のメンバーの検証は構文までにする

- 決めたこと: `ui_locales_supported` は BCP 47 の簡易構文と重複だけを調べる。`language-tags` クレートは足さない。
- 理由: IANA のレジストリの照合には依存かデータが要る。構文の検査で打ち間違いは防げる。
- 却下した案: `language-tags` クレートで IANA のレジストリまで完全に検証する
- 出どころ: #23、PR #85

### signed_metadata は最初の要求で署名し、鍵ごとにキャッシュする

- 決めたこと: §4.4 のとおり、現役鍵の `kid` が変わるまで同じ JWT を使う。失敗時は 200 で署名なしを返し、キャッシュさせない。
- 理由: 起動時の署名は鍵が消えうる。毎回の署名は無駄である。503 はメタデータ全体を失わせる。
- 却下した案: 起動時に 1 回だけ署名する、リクエストのたびに新しく署名する（キャッシュしない）、署名に失敗したら 503 を返す
- 出どころ: #23、PR #85

### MetadataConfig は HTTP 層に置く

- 決めたこと: `MetadataConfig` を `komainu-http` に置き、`ApplicationConfig` には入れない。
- 理由: メタデータの JSON の組み立ては HTTP 層の関心事である。
- 却下した案: `ApplicationConfig` に置く
- 出どころ: #23、PR #85

### 拡張のメンバーは予約名と衝突させず、組み込みの後ろに足す

- 決めたこと: 拡張が足すメンバーは、組み込みのメンバーの一覧（`RESERVED_METADATA_MEMBERS`）とほかの拡張のメンバーに重なれば `build()` で失敗させ、重ならなければ組み込みのメンバーの後ろに足す。
- 理由: 拡張が組み込みの値（`issuer` や `token_endpoint` など）を上書きできると、メタデータの信頼が崩れる。実行時に気づくより、組み立ての時点で止めるほうが安全である。
- 予約の一覧は手で書くので、komainu が出すメンバーが抜けないことをテストで確かめる。`AuthorizationServerMetadata` を `..` を使わない構造体式で全フィールドを埋め、フィールドを足すとコンパイルが通らなくなるようにする。拡張は空にし、出力されたキーに `signed_metadata` を足した集合が予約の集合と等しいことを確かめる（空の値が出力から落ちて、抜けを見逃すのを防ぐ）。`introspection_encryption_alg_values_supported` と `introspection_encryption_enc_values_supported` も予約に入っていて、この 2 つを返す `ExtensionClientAuth` は `build()` で失敗する。
- 却下した案: 予約の一覧だけを直す（手で書く一覧は、また抜ける）。
- 出どころ: #39、PR #185、#288、PR #291

### JAR と JARM のメンバーの出し方

- 決めたこと: JAR のメンバー（`require_signed_request_object`、`request_object_signing_alg_values_supported`）は常に出し、JARM のメンバー（`response_modes_supported` の `query.jwt` と `jwt`、`authorization_signing_alg_values_supported`）は署名鍵が有効なときだけ出す。`request_parameter_supported` と `request_uri_parameter_supported` は出さない。
- 理由: JAR は `/par` で常に使える（`private_key_jwt` を無効にしても、鍵を持てるクライアントがなくなるだけである）。JARM は AS の署名鍵がなければ署名できない。`request_parameter_supported` と `request_uri_parameter_supported` は OpenID Connect Discovery の、認可エンドポイントについてのメンバーである。
- 却下した案: なし。
- 出どころ: #41、PR #279、PR #280

## 6. 未対応と今後

| 内容 | Issue |
|------|-------|
| 組み込み利用者が任意のフィールドを足す API | #84 |
| OIDC の Discovery（`/.well-known/openid-configuration`） | #42 |
| `max-age` を設定できるようにするか、エンドポイントを無効にできるようにするかを決める（今は `max-age=3600` 固定で常に提供する） | #147 |
| 言語タグ付きメンバー（`service_documentation#ja` など）に対応するかを決める | #148 |
| `signed_metadata` の署名アルゴリズムの個別選択と `exp` の付与を決める | #149 |
