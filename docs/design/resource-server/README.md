# リソースサーバーの設計

- 最終更新: 2026-12-21
- 関連仕様: [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750)（Bearer トークン）、[RFC 9728](https://www.rfc-editor.org/rfc/rfc9728)（Protected Resource Metadata）、[RFC 9421](https://www.rfc-editor.org/rfc/rfc9421)（HTTP Message Signatures）、[RFC 9530](https://www.rfc-editor.org/rfc/rfc9530)（Digest Fields）、[RFC 9068](https://www.rfc-editor.org/rfc/rfc9068)（JWT アクセストークン）、[RFC 7516](https://www.rfc-editor.org/rfc/rfc7516)（JWE）、[RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)（Introspection）、[RFC 9701](https://www.rfc-editor.org/rfc/rfc9701)（JWT 形式の Introspection 応答）、[RFC 7800](https://www.rfc-editor.org/rfc/rfc7800)（`cnf` クレーム）、[RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)（DPoP）、[RFC 8414](https://www.rfc-editor.org/rfc/rfc8414)（AS メタデータ）、[RFC 9700](https://www.rfc-editor.org/rfc/rfc9700)（OAuth 2.0 セキュリティ BCP）、[MCP Authorization](https://modelcontextprotocol.io/specification/draft/basic/authorization)
- 関連 crate: `komainu-resource-server`、`komainu-http`、`komainu-jose`、`komainu`
- 関連する設計書: [ロードマップと領域の一覧](../README.md)、[credential-issuer](../credential-issuer/README.md)、[core](../core/README.md)、[clients](../clients/README.md)、[tokens](../tokens/README.md)、[metadata](../metadata/README.md)、[keys](../keys/README.md)（Proof の検証と `cnf` の値型、JWE の復号）

## 1. 概要

komainu が発行したアクセストークンで、リソースサーバー（RS）の API を守るための部品と、MCP サーバーの組み立て方を扱う。

- crate `komainu-resource-server` は、AS の実装（application、domain、テンプレート）に依存しない。別プロセスの RS は、この crate だけに依存して使える。
- `BearerLayer`（axum と tower の層）が `Authorization: Bearer` からトークンを取り出し、差し替え可能な `TokenVerifier` で検証し、RFC 6750 §3 の `WWW-Authenticate` つきで拒否する。トークンの `aud` が RS の Resource URI を含むことは、層が常に確かめる。
- 検証器は 3 つある。AS と同じプロセスで使う `TokenServiceVerifier`（`komainu-http`）、AS に問い合わせる `IntrospectionVerifier`（feature `introspection`。feature `introspection-jwt` と `signed_response` で、署名付きの JWT 形式の応答も検証できる）、公開鍵で手元検証する `JwtVerifier`（feature `jwt`）。
- `ProtectedResourceMetadata` が RFC 9728 のメタデータを組み立て、axum の `Router` として配信する。
- feature `dpop` を有効にして `BearerConfig::with_dpop` を設定すると、`Authorization: DPoP` と Proof を検証する DPoP モードになる（§4.12）。設定しなければ、`cnf` 付きのトークンは Bearer として受け付けない（`with_mtls` で `x5t#S256` を照合する場合を除く。§4.14）。
- MCP サーバーの example、公式 TS SDK を使う結合確認、手引き `docs/mcp.md` を持つ。FAPI 2.0 の手引き `docs/fapi2.md` と、その手順で使うクライアント側の example `fapi_client` も扱う（§4.16）。FAPI 2.0 の適合テスト用の example `fapi_resource_server`（Introspection と DPoP 必須。`RS_TRUSTED_PROXIES` があれば DPoP か証明書。環境変数 2 つで JWT 形式の応答。環境変数 `RS_SIGNATURE_CLIENTS` と `RS_SIGNATURE_KEY` が両方あれば HTTP メッセージ署名）も持つ（→ [conformance の FAPI 2.0 の環境](../conformance/fapi2.md)）。

## 2. 責務と範囲

### やっていること

- Bearer トークンの取り出し（ヘッダー、許可したときだけフォーム本文）と、RFC 6750 の失敗応答の組み立て
- 検証結果 `VerifiedToken` の共通の形と、`TokenVerifier` による検証器の差し替え
- Resource URI との audience の一致の強制と、`require_scopes` による scope の確認
- 401 の `WWW-Authenticate` に載せる既定の scope と `resource_metadata`（RFC 9728 §5.1）
- Protected Resource Metadata の組み立てと配信（path insertion の well-known パス）
- JWT アクセストークン（RFC 9068 §4）の手元検証と、AS の公開鍵の取得・キャッシュ
- 暗号化した JWT アクセストークン（RFC 9068 §6）の復号（§4.13）
- Introspection（RFC 7662）による検証と、AS メタデータからのエンドポイント発見
- Introspection の署名付きの JWT 形式の応答（RFC 9701）の要求と検証（オプトイン。FAPI 2.0 Message Signing §5.5.2。§4.6）
- DPoP（RFC 9449）の検証。`Authorization: DPoP` と Proof、トークンの `cnf.jkt` との照合、`jti` の再送防止、任意の `DPoP-Nonce`、`WWW-Authenticate: DPoP`、PRM の DPoP のメンバー（§4.12）
- feature `mtls`: `BearerConfig::with_mtls`（`MtlsConfig`、`MtlsMode`）による、`cnf.x5t#S256` のトークンと `Client-Cert` の照合（RFC 8705 §3。§4.14）
- feature `http-signatures`: `HttpSignatureLayer` による HTTP メッセージ署名（RFC 9421、`Content-Digest` は RFC 9530）の検証と応答の署名（§4.15。[http-signatures.md](http-signatures.md)）
- 信頼するプロキシの範囲の解析と判定、RFC 9440 の `Client-Cert` と `Client-Cert-Chain` の読み取りと除去（`proxy`。feature `mtls`。`komainu-http` も使う）
- MCP サーバーの example、結合確認（`scripts/mcp-e2e`）、CI のジョブ、手引き `docs/mcp.md`
- FAPI 2.0 の手引き `docs/fapi2.md` の範囲と環境、example `fapi_client`（クライアント側の署名の補助。§4.16）
- FAPI 2.0 の適合テスト用の example `fapi_resource_server`（Introspection と DPoP 必須。`RS_TRUSTED_PROXIES` があれば DPoP か証明書。環境変数 2 つで JWT 形式の応答。環境変数 `RS_SIGNATURE_CLIENTS` と `RS_SIGNATURE_KEY` が両方あれば HTTP メッセージ署名。→ [conformance の FAPI 2.0 の環境](../conformance/fapi2.md)）

### やらないこと

- URI の query の `access_token`（RFC 6750 §2.3）の受け入れ。常に読まず、トークンなしとして扱う。URL に載るトークンは履歴やログに残るので、RFC 9700 が禁じている。
- Introspection 応答のキャッシュ。キャッシュすると失効の反映が遅れる。
- JWT 検証での失効の検知。手元の検証では分からない。寿命を短くするか Introspection を使う。
- JWT 検証での、期限切れ鍵の使い続け、`Cache-Control` の解釈、背景での鍵の取得。期限切れの鍵は取得に失敗しても使わない。取得は検証の要求で遅延して行う。
- `IntrospectionVerifier` が暗号化した Introspection 応答を求めることと、復号すること（JWE が返ったらエラー。#317）。FAPI 2.0 Message Signing §5.5.2 が求めるのは、署名の検証だけである。JWE の復号は `jwt` feature の `JwtVerifier` だけが、`decryption_keys` を設定したときに行う（§4.13）。
- 取得先アドレスの制限（SSRF 対策）。URL は RS の運用者が設定する値で、プライベートアドレスの AS も使えるようにする。
- ファサード crate `komainu` からの JWT・Introspection の検証器の再エクスポート（別プロセスの RS が AS 一式に依存しなくて済むようにする）。例外は `http_signatures` で、同じプロセスの API でも使うので、ファサードの feature `http-signatures` で再エクスポートする。
- 認証が任意の（匿名を許す）エンドポイント。
- PRM の `resource_signing_alg_values_supported` と `authorization_details_types_supported`。前者は JWS の `alg` を挙げるメンバーで、HTTP メッセージ署名には当たらない。後者は RAR に対応しないため。`jwks_uri` は `with_jwks_uri` で出せる（`http-signatures` の応答の署名鍵用）。`tls_client_certificate_bound_access_tokens` は feature `mtls` で出す（下記）。
- PRM の `signed_metadata` と言語タグ付きメンバー、リソースにパスがあるときのルートの well-known での配信、`Router::nest` のパス書き換え、AS メタデータの `protected_resources`（RFC 9728 §4。単独の AS には RS がない）。
- MCP クライアント側の要件の確認、OIDC Discovery、CIMD の結合確認（komainu は SSRF 対策でグローバルな https の文書しか取りに行かず、ローカルの文書を取得できない）。
- JSON 形式の Introspection で `iss`・`iat`・`nbf`・`jti`・`username` を検査・読み取りすること（JWT 形式の応答の `iss`・`aud`・`iat` は検査する。§4.6）、取得に失敗したときに期限切れのメタデータを使い続けること。
- JWT 検証で `nbf`・`iat`・`jti` を必須にすること、`auth_time` と `acr` を読むこと、RS256 と ES256 以外のアルゴリズム。
- 証明書に結び付いたトークンの、証明書の連鎖、有効期間、失効の検証。照合は DER の SHA-256 だけで、X.509 としては読まず、`Client-Cert-Chain` も使わない（§4.14）。Bearer としては `with_mtls` がなければ受け付けず、`Authorization: DPoP` では常に受け付けない。
- DPoP の Proof の ES256 と RS256 以外の署名アルゴリズム
- `DpopReplayCache` の共有ストア（Redis など）の同梱。複数台構成の利用者は trait を実装する
- `private_key_jwt` での RS のクライアント認証（#153）
- JWT 形式の応答の `aud` に `client_id` 以外を許す設定。AS は `client_id` を入れるので、設定を誤る余地を作らない。
- JWT 形式の応答の古さの専用の上限。応答は必ず要求の後に作られるので、`iat` の範囲で足りる（§4.6）。
- 署名付きの応答を求めた要求に、JSON が返ったときの JSON へのフォールバック（エラーにする）。
- JWT 形式の応答の `cnf.jwk` のサムプリントの計算（JSON 形式と同じく `Unsupported`）。
- 署名付きの Introspection 応答の鍵の取得（`keys`）と `http_signatures::JwksUriClientKeys` の統合（#316）。前者は 1 つの AS の JWK Set を、後者は client_id ごとの多数の JWK Set を持つ。
- HTTP メッセージ署名のやらないことは [http-signatures.md](http-signatures.md#やらないこと) にある。
- PRM の配信での CORS プリフライト（OPTIONS）への応答（#154）

## 3. 構成

| 層 | 型 | 役割 |
|----|----|------|
| resource-server | `BearerLayer`、`BearerService`、`BearerConfig` | トークンの取り出し、検証、audience の確認、拒否応答 |
| resource-server | `Authenticated`、`BearerRejection` | 検証済みの結果の extension と extractor、ハンドラー側の拒否 |
| resource-server | `TokenVerifier`、`VerifiedToken`、`VerifyError` | 検証器の trait と、結果の共通の形 |
| resource-server | `Challenge`、`ChallengeError` | `WWW-Authenticate: Bearer` の組み立て |
| resource-server | `BearerToken`、`bearer_from_headers`、`bearer_from_form` | 単体でも使える取り出しの部品 |
| resource-server | `ProtectedResourceMetadata` | RFC 9728 のメタデータと、その配信用の `Router` |
| resource-server | `Clock`、`SystemClock` | 検証器が時刻を読む口 |
| resource-server（feature `jwt`） | `jwt::JwtVerifier` とそのビルダー、`KeySource` | JWT の手元検証と鍵の取得 |
| resource-server（feature `introspection`） | `introspection::IntrospectionVerifier` とそのビルダー、`IntrospectionEndpoint`、`ClientCredentials`、`ClientAuthMethod` | Introspection での検証 |
| resource-server（feature `introspection-jwt`） | `introspection::SignedResponse`、`IntrospectionVerifierBuilder::signed_response`、`KeySource` | Introspection の署名付きの JWT 形式の応答の要求と検証（`komainu-jose` に依存） |
| resource-server（feature `dpop`） | `DpopMode`、`DpopConfig`、`DpopReplayCache`、`InMemoryDpopReplayCache`、`DpopNonces`、`BearerConfig::with_dpop`、`AuthScheme` | DPoP モードの設定、再送防止、nonce |
| resource-server（feature `mtls`） | `MtlsConfig`、`MtlsMode`、`BearerConfig::with_mtls` | `cnf.x5t#S256` のトークンと `Client-Cert` の照合 |
| resource-server（feature `http-signatures`） | `http_signatures::HttpSignatureLayer`、`HttpSignatureConfig`、`RequestPolicy`、`ClientKeyResolver`、`SignatureNonceCache` | HTTP メッセージ署名の検証と応答の署名（`komainu-jose` に依存） |
| resource-server（feature `mtls`） | `proxy::TrustedNetworks`、`TrustedNetworksError`、`proxy::client_certificate`、`client_certificate_chain`、`remove_client_certificate`、`ClientCertificateError` | 信頼するプロキシの判定と、RFC 9440 のヘッダーの読み取り・除去。`komainu-http` と `MtlsConfig` が使う |
| http | `TokenServiceVerifier` | 同一プロセスの AS に対する検証器 |
| jose | `komainu-jose` | JWT 検証でヘッダーを読む `jws::peek_header` と署名の検証、暗号化したトークンの復号（`jwe`）、DPoP の Proof の検証（`dpop`） |
| komainu | `komainu::resource_server`、`Komainu::protected_resource_metadata`、`Komainu::dpop_nonces` | `http`（`dpop` と `mtls` つき）、`vci`、`http-signatures` のどれかで再エクスポートされる部品（検証器は含まない。`http_signatures` は `http-signatures` で入る）、PRM の既定値つきの入口、AS の nonce を RS で使うための `DpopNonces` |

`remote`（AS メタデータの発見のキャッシュと HTTP クライアント）、スコープ文字列の解析、サーバー URL の検証は private なモジュールで、公開しない。この非公開は compile_fail の doctest で確かめる。`jwt`、`introspection`、`introspection-jwt` は feature で切り、既定では無効である（`introspection-jwt` は `introspection` と `komainu-jose` を有効にする。`introspection` だけのビルドは `komainu-jose` に依存しない）。ファサードは `jwt`、`introspection`、`introspection-jwt` を有効にしない（`http` は `dpop` と `mtls`、`http-signatures` は `http-signatures` を有効にする）。JWKS の取得とキャッシュは非公開のモジュール `keys` にあり、`JwtVerifier` と `IntrospectionVerifier` が使う。`InMemoryDpopReplayCache` と `InMemorySignatureNonceCache` が共有する、`(String, String)` を期限まで覚える型は、非公開のモジュール `replay` にある。

MCP サーバーの組み立ては `crates/resource-server` の example（`mcp_server` は Introspection、`jwt_mcp_server` は JWT）、結合確認は `scripts/mcp-e2e`、手引きは `docs/mcp.md` にある。FAPI 2.0 の適合テストのリソースサーバーは example `fapi_resource_server`（Introspection と DPoP 必須。`RS_TRUSTED_PROXIES` があれば DPoP か証明書。`RS_INTROSPECTION_JWT_ISSUER` と `RS_JWKS_URL` があれば JWT 形式の応答。環境変数 `RS_SIGNATURE_CLIENTS` と `RS_SIGNATURE_KEY` が両方あれば HTTP メッセージ署名。詳細は [conformance の FAPI 2.0 の環境](../conformance/fapi2.md)）である。

## 4. 振る舞いの決定

### 4.1 トークンの取り出し

#### Authorization ヘッダー

- scheme は大文字小文字を区別しない。scheme の後は 1 つ以上の空白（SP）で、HTAB は `invalid_request`。末尾の SP と HTAB は取り除く。トークンは b64token でなければならない。
- `Authorization` ヘッダーが 2 つ以上あると 400 `invalid_request`。
- Bearer 以外の scheme（`Basic` など）は、値を調べずトークンなしとして扱い、401 で `error` 属性を付けない。

#### フォーム本文

- `allow_form_body(true)` のときだけ読む（RFC 6750 §2.2）。メソッドが GET と HEAD でなく、`Content-Type` が `application/x-www-form-urlencoded`（大文字小文字を区別せず、`;` 以降のパラメーターは無視）のときに限る。
- `access_token` が繰り返される、空、不正なときは 400 `invalid_request`。読んだ本文はハンドラーに戻す。
- 読む上限は `with_max_form_bytes`（既定 16 KiB）で、超えると 413（本文なし、challenge なし）。本文が読めないときは 400。
- ヘッダーとフォームの両方があると 400。
- URI の query は読まない（§2 やらないこと）。

#### 部品の単体利用

`bearer_from_headers`、`bearer_from_form`、`BearerToken::new`、`Challenge::response` は層なしで使える。`BearerToken` の `Debug` は `BearerToken(..)` と出し、値を出さない。

### 4.2 検証と audience

#### 層の流れ

1. トークンを取り出す。なければ 401。
2. `TokenVerifier::verify` を呼ぶ。`Ok(None)` は 401 `invalid_token`。`Err` は 500（本文なし、challenge なし）で、`tracing::error` に原因を残し、トークンは記録しない。
3. `VerifiedToken` の `confirmation` が `Some`（`cnf` 付きの送信者制約付きトークン）なら 401 `invalid_token`。値は問わない。Bearer として受け付けると、盗まれたトークンが鍵なしで使えるからである（RFC 9449 §7）。DPoP のトークンは `Authorization: DPoP` で提示させ、§4.12 の流れで検証する。ただし feature `mtls` の `BearerConfig::with_mtls` があれば、`X5tS256` のトークンは信頼するプロキシが渡した `Client-Cert` の証明書と照合し、一致すれば通す（§4.14 の表）。
4. `VerifiedToken` の `audiences` が空か、Resource URI を含まなければ 401 `invalid_token`。比較はバイト単位で完全一致である。
5. `Authenticated` を request の extension に入れる。

層は `expires_at` を見ない。期限は検証器の責務である。層なしで `Authenticated` を extractor に使うと 500 になり、`tracing::error` に "Authenticated used without BearerLayer" を出す。

#### VerifiedToken

`#[non_exhaustive]` の構造体で、`client_id`、`subject`（`Option`）、`scopes`（`BTreeSet`）、`audiences`（AS が返した順の `Vec`）、`expires_at`、`confirmation`（`Option<Confirmation>`。`cnf` クレームで、Bearer トークンは `None`。`with_confirmation` で足す）と、`authorization_details`（RFC 9396 の要素のオブジェクトを AS が返した順に並べた `Vec`。`with_authorization_details` で足す）を持つ。JWT 検証器は `authorization_details` クレームから、Introspection 検証器は応答のメンバーから読む。ないときは空で、配列でない、オブジェクトでない要素を含むときは、トークンを拒む（要素の中身は確かめない）。Credential Issuer がトークンの `openid_credential` 要素を読むために使う（→ [credential-issuer の Credential エンドポイント](../credential-issuer/credential-endpoint.md#構成の決め方と認可)、要素の形は [tokens §4.10](../tokens/README.md#410-authorization_detailsrfc-9396)）。同じプロセスの AS 向けの `TokenServiceVerifier` も、保存したアクセストークンの `authorization_details` を同じ形で渡す。`BearerConfig::new` は Resource URI が空だとエラーにする。

#### scope の確認

ハンドラーが `require_scopes(&[...])` を呼ぶ。足りないと 403 `insufficient_scope` で、`scope` 属性は要求した scope を順序のまま重複なく並べる。要求が空なら通す。scope-token でない要素（空、空白を含む）は常に不足として扱い、属性には出さない。残りがなければ属性ごと省く。

`require_scopes` で表せない確認（トークンの `authorization_details` が元の要求を今も許しているか、など）のために、`Authenticated::insufficient_scope(&[...])` が同じ 403 `insufficient_scope` の `BearerRejection` を返す（要求した scope を属性に並べ、空なら属性を省く。`require_scopes` もこれを使う）。Credential Issuer の Deferred Credential エンドポイントが認可を再検査するときに使う（→ [credential-issuer の Deferred と Notification](../credential-issuer/deferred-and-notification.md#deferred-credential-エンドポイント)）。

### 4.3 失敗応答

#### WWW-Authenticate の形

`Bearer a="b", c="d"` の形で、属性の順は `realm`、`error`、`error_description`、`scope`、`resource_metadata`。属性がなければ `Bearer` だけを返す。応答は 400、401、403、413、500 のいずれかで、本文は空、`Cache-Control: no-store` を付ける。413 と 500 は `WWW-Authenticate` を付けない。

| 状況 | 状態 | error | error_description |
|---|---|---|---|
| ヘッダーが複数 | 400 | `invalid_request` | Only one Authorization header is allowed. |
| Bearer として不正 | 400 | `invalid_request` | The Authorization header is not a valid Bearer credential. |
| `access_token` が不正 | 400 | `invalid_request` | The access_token form parameter is malformed. |
| ヘッダーとフォームの両方 | 400 | `invalid_request` | Use only one method to send the access token. |
| 本文が読めない | 400 | `invalid_request` | The request body could not be read. |
| トークンなし | 401 | なし | なし |
| 無効、期限切れ、失効、audience 不一致 | 401 | `invalid_token` | The access token is invalid, expired, revoked, or not for this resource. |
| scope 不足 | 403 | `insufficient_scope` | The access token does not have the required scope. |

`error_description` は固定の英語で、トークンの値や内部のエラーを含めない。

#### Challenge の設定

- `realm` は印字可能な ASCII で、`"` と `\` を含まない（`ChallengeError::InvalidRealm`）。
- `resource_metadata` は https か、ループバックの http に限る（`InvalidResourceMetadata`）。
- `Challenge::with_scope(iter)` が 401（トークンなし、`invalid_token`）に載せる既定の scope を決める。scope-token でない要素は `InvalidScope`、繰り返しは `DuplicateScope`。空のリストは既定を消す。
- 400 には scope を付けない。403 の `scope` は常に要求した scope だけで、既定の scope にならない。
- `BearerConfig::with_metadata` は `resource_metadata` だけを上書きし、`scope` と `realm` を残す。`with_challenge` との呼び出し順に依存しない。

### 4.4 Protected Resource Metadata

#### 入力の検証

- `resource` は正規形でなければならない。URL として解釈して文字列化した結果が入力と等しいこと（path が `/` だけのときは末尾の `/` を省ける）、https か、`localhost`、`127.0.0.1`、`[::1]` の http、query、fragment、userinfo がないこと、path の区間が `:` や `*` で始まらないこと（axum が panic する）。違反は `InvalidResource`。
- `authorization_servers` も同じ規則で、`InvalidAuthorizationServer`、重複（バイト完全一致）は `DuplicateAuthorizationServer`。
- `scopes_supported` は scope-token（`InvalidScope`、`DuplicateScope`）。空なら出さない。
- `resource_name` は空でなく、制御文字を含まない（`InvalidResourceName`）。`resource_documentation`、`resource_policy_uri`、`resource_tos_uri` は http か https の URL（`InvalidDocumentUrl`）。
- `resource` と `authorization_servers` は `String` のまま持つ。`Url` で持つと `https://api.example` が `https://api.example/` に変わり、audience や AS の issuer とのバイト比較を壊す。

#### JSON と配信

- メンバーの順は `resource`、`authorization_servers`、`scopes_supported`、`bearer_methods_supported`、`resource_name`、`resource_documentation`、`resource_policy_uri`、`resource_tos_uri`。空のものは出さない。
- `bearer_methods_supported` は `["header"]`、`allow_form_body(true)` のときは `["header","body"]`。`"query"` は出さない。
- well-known のパスは `/.well-known/oauth-protected-resource` に resource の path を足したもの（RFC 9728 §3.1。path が `/` のときは足さない）。パーセントエンコードを含めバイト単位で一致させる。
- `router()` は GET に 200、`Content-Type: application/json;charset=UTF-8`、`Cache-Control: public, max-age=3600`、`Access-Control-Allow-Origin: *` を返す。HEAD は本文なし。そのほかのメソッドは 405、ほかのパスは 404。

#### BearerConfig との結びつき

`BearerConfig::with_metadata` は、メタデータの `resource` が config の Resource URI とバイト完全一致するか確かめ、違えば `BearerConfigError::MetadataResourceMismatch` を返す。一致すれば challenge の `resource_metadata` に well-known の URL を入れる。RFC 9728 §7.3 の、メタデータの `resource` と audience の比較文字列を同じにする要求を、この形で満たす。`BearerConfig::metadata()` で取り出す。

ファサードの `Komainu::protected_resource_metadata(resource)` は `authorization_servers` に komainu の issuer を入れる。issuer が正規形でない（ループバック以外の http を `HttpConfig::new_insecure` で許したときなど）と `InvalidAuthorizationServer` になる。

### 4.5 JWT の手元検証（JwtVerifier）

#### 検証の手順

RFC 9068 §4 に沿う。トークンの `.` が 4 つ（5 部分）なら JWE として先に復号する（`decryption_keys` がないか長さが上限を超えれば `None`。`decrypt_with_any` に失敗するか、ヘッダーの `cty` が `JWT`（大文字小文字を区別しない）でなければ `None`。中身の JWT を次の手順にかける）。`jws::peek_header` で署名を確かめずにヘッダーを読み（`max_token_len`、既定 16384（`DEFAULT_MAX_ACCESS_TOKEN_LEN`）を超えるトークンは `None`）、次を確かめる。

- `typ` が `at+jwt`（`application/at+jwt` も可、大文字小文字を区別しない）。
- `alg` が、ビルダーに必須で渡した許可リスト（`Algorithm::Rs256`、`Es256` のみ）にある。既定のアルゴリズムはない。許可したアルゴリズムの鍵だけを署名の検証に渡す。
- `crit` と `cty` を持つヘッダーは拒否する。
- 署名、`iss`（完全一致）、`aud` が resource を含むこと、`exp`（leeway、既定 60 秒、最大 3600 秒）。`nbf` と `iat` が leeway を超えて未来なら `None`。
- `client_id` と `sub` が必須。
- `cnf` は `parse_cnf` で読む。なければ `None`。`jkt` と `x5t#S256` は 32 バイトを表す 43 文字の base64url なら `Jkt`、`X5tS256`。`jwk` は `komainu-jose` で読めれば、そのサムプリントの `Jkt` にする。`jwe`、`jku`、鍵メンバーなしは `Unsupported`。`cnf` がオブジェクトでない値（null を含む）、鍵メンバーが 2 つ以上、値の形の誤り、読めない `jwk`（秘密鍵、未対応の鍵種）はトークンを無効にする（`Ok(None)`）。

不合格はすべて `Ok(None)`（401）で、鍵の取得の失敗だけが `Err`（500）になる。

#### クレームの写し

- `subject` は `sub` が `client_id` と同じなら `None`、違えば `Some(sub)`（`TokenServiceVerifier` と揃える）。
- `scope` は SP で分け、空や scope-token でない要素があれば `None`。
- `aud` は文字列も配列も受け、順を保つ。`expires_at` は `exp`。

#### 鍵の取得

鍵の取得とキャッシュは、`IntrospectionVerifier`（`signed_response`。§4.6）と共用する非公開のモジュール `keys` にある。キャッシュは検証器ごとに持つ。

`KeySource` は 3 つ。`JwksUri(String)`、`Discover`（ビルダーの issuer から RFC 8414 のメタデータ URL を作る。`{scheme}://{host}/.well-known/oauth-authorization-server{path}`、path の末尾の `/` を除く。メタデータの `issuer` が一致し、`jwks_uri` を持つこと）、`Static(JwkSet)`（HTTP なし。未知の `kid` は `None`）。

- キャッシュは `cache_ttl`（既定 3600 秒）。未知の `kid` では `min_refetch_interval`（既定 60 秒、1 秒以上かつ `cache_ttl` 以下）を過ぎていて取得中でなければ取り直し、そうでなければ待たずに `Ok(None)` を返す。取得は同じ間隔で最大 1 回で、同時の取り直しは 1 つにまとめる。`warm_up` で起動時に温められる。
- 有効な鍵がなく、直前の取得の試行から `min_refetch_interval` が経っていないときは、取りに行かず `KeyFetchError::Unavailable`（500）になる。
- 取得に失敗（接続、timeout、200 以外、3xx は追わない、本文が `max_body_bytes`（既定 64 KiB）を超える、JSON でない、使える鍵がない、メタデータの `issuer` の不一致、`jwks_uri` の欠落）すると `KeyFetchError`（`Timeout`、`Transport`、`Status`、`TooLarge`、`InvalidMetadata { reason }`、`InvalidJwks`、`Unavailable`）を `VerifyError` に包む。
- `http_timeout` は 5 秒、リダイレクトは追わず、プロキシは環境の既定に従う。`User-Agent` は `komainu-resource-server/<version>`。
- URL は https か、ループバック（`localhost`、`127.0.0.0/8`、`::1`）の http。userinfo と fragment は不可。issuer は query も不可。

#### ビルダーのエラー

`BuildError` は `EmptyIssuer`、`EmptyResource`、`NoAlgorithms`、`NoUsableStaticKey`、`InvalidUrl { field, reason }`、`InvalidSetting { name }`、`HttpClient`。`InvalidUrl` の理由は固定の文言（"not a URL"、"must be https (http only for loopback)"、"must not have userinfo"、"must not have a fragment"、"must not have a query"）。

### 4.6 Introspection での検証（IntrospectionVerifier）

#### 要求

- AS の introspection エンドポイントに `POST` する。本文は `token=<トークン>&token_type_hint=access_token`、`Accept: application/json`。既定では、応答は JSON の形式で受ける。ビルダーの `signed_response`（feature `introspection-jwt`）を設定したときだけ、`Accept: application/token-introspection+jwt` だけを送り、JWT 形式の応答だけを受ける（下の「JWT 形式の応答」）。
- RS 自身のクライアント資格情報で認証する。`ClientAuthMethod` は `ClientSecretBasic`（既定。`urlencode(id):urlencode(secret)` を base64 にする。RFC 6749 §2.3.1）と `ClientSecretPost`。AS は登録された `token_endpoint_auth_method` だけを受けるので、`ClientSecretPost` を使う RS のクライアントは `--auth-method client_secret_post` で登録する。違うと 401 の `Status` になる。
- 資格情報の秘密は `Debug`、`Display`、ログに出さない（`ClientCredentials` の `Debug` は `<redacted>`）。
- RS のクライアントは `introspection_allowed` と、Resource URI を含む `introspection_resources` を持つ。AS の `active: true` の応答は必ず `aud` を含み、`client_credentials` の `sub` は `client_id` である。
- エンドポイントは `IntrospectionEndpoint::Url(String)` か `Discover { issuer }`（AS メタデータの `introspection_endpoint`）。メタデータは `cache_ttl`（既定 3600 秒）でキャッシュし、`min_refetch_interval` を守り、期限切れのものは使わない。

#### 応答の写し

- `active` が false なら `None`。`client_id` と `exp` と `aud` のどれかがない、`token_type` が `Bearer` でも `DPoP` でもない（あるときだけ、大文字小文字を区別しない）、`token_type` が `DPoP` なのに `cnf.jkt` がない、`exp` が leeway（既定 60 秒、最大 3600 秒）を超えて過去、もまた `None`。
- `cnf` は JWT と同じ規則で読む。ただし `introspection` の feature は `komainu-jose` に依存しないので、`jwk` は `Unsupported` にする。`token_type: DPoP` の応答は §4.12 の検証に使える。
- `sub` がないか `client_id` と同じなら `subject` は `None`。scope は JWT 検証と同じ解析を使う。
- `max_token_len`（既定 16384）を超えるトークンは AS に問い合わせず `None`。
- 接続、timeout、200 以外（3xx、400、401 を含む）、本文が大きすぎる、JSON のオブジェクトでない、`active` が欠ける、または bool でない（`InvalidResponse`、理由は `active is not a boolean`）ときは `IntrospectionError`（`Unavailable`、`Status` など）を `VerifyError` に包み、500 にする。
- 応答はキャッシュしない。検証 2 回は AS への要求 2 回で、失効が即座に効く。

**JWT 形式の応答**

`signed_response(SignedResponse::new(issuer, KeySource, [Algorithm]))` を設定すると、RFC 9701 の署名付きの応答を求めて検証する。設定しなければ JSON である。FAPI 2.0 Message Signing §5.5.2 が、RS に署名付きの応答を要求して検証することを求める（#152）。

- 検査の順は、署名付きの JWT であること、`typ`（`token-introspection+jwt`）、`cty` がないこと、`alg` が許可リストにあること、鍵があること、署名、クレームの形、`iss`（設定の issuer とバイト単位で等しい）、`aud`（`client_id` を含む。`aud` は `ClientCredentials` の `client_id` に固定で、設定できない）、`iat`、`exp` と `nbf`（あれば）、`token_introspection` が JSON のオブジェクトで `active` が bool であること。その後は JSON 形式と同じ規則で `VerifiedToken` か `None` にする。
- 応答に `exp` がないので、`iat` が「要求を送る直前 − leeway」から「本文を読み終えた時刻 + leeway」までにあることを求め、古い応答の使い回しを防ぐ。`komainu_jose::jwt::decode` は `exp` を必須にするので使わず、`jws::verify` で署名と `typ` を確かめ、クレームは自分で検査する。
- アルゴリズムは必須で既定がない。許可リストにない `alg`（`none`、`HS256` を含む）は、鍵を使う前に拒む。FAPI 2.0 では `Algorithm::Es256` だけを許す。
- 検証の失敗と、JSON や JWE が返ったことは、`IntrospectionError::InvalidResponse`（層は 500）にする。AS の応答を信用できないだけで、トークンを判定できていないからである。401 にするとクライアントがトークンを捨てる。JSON へのフォールバックはしない。
- 未知の `kid` は、鍵を 1 回取り直す（`min_refetch_interval` を守る）。ほかの要求が取り直した最中なら、キャッシュを読み直して検証し直す。鍵がなければエラーにする（`JwtVerifier` は `None`）。AS の鍵が事前公開なしに替わった直後は、鍵を取得している間に届いたほかの要求が 500 になりうる。
- エラーと `Debug` に、トークン、クライアントの秘密、応答の JWT を含めない。
- 署名の検査は、`typ` を大文字小文字を区別せず、`application/` の接頭辞も認めて比べる。鍵は `kid` で選び、`kid` がなければ同じ `alg` の鍵を使う。クレームの重複キーは全階層で拒む（後の値を採る JSON 形式より厳しい）。鍵を取れなかったときは `IntrospectionError::KeyFetch` を返す。
- `Content-Type` は見ない（`typ` と署名で足りる）。200 以外、timeout、大きすぎる本文は JSON 形式と同じエラーで、本文を読まない。応答の JWT の長さの上限は `max_body_bytes` である（`max_token_len` はアクセストークンだけの上限）。
- `cache_ttl`、`min_refetch_interval`、`http_timeout`、`max_body_bytes`、`clock` は、JWKS とそのメタデータの取得にも使う。`leeway` は `exp` のほか、`iat` と `nbf` にも使う。
- `BuildError` は、`signed_response` を設定したときだけ、issuer が空、アルゴリズムが空、`IntrospectionEndpoint::Discover` の issuer と `SignedResponse` の issuer がバイト単位で違う、鍵の置き場の URL が規則に反する、`KeySource::Static` に許可したアルゴリズムの鍵がない、のどれかを返す。`KeySource::JwksUri` と `Static` では、issuer は `iss` との文字列の比較にだけ使い、URL としては検査しない（`JwtVerifier` と同じ）。
- `warm_up` は、`Discover` のメタデータの後に、`signed_response` があれば鍵も取る（`Static` は何もしない）。`IntrospectionEndpoint::Discover` と `KeySource::Discover` を両方使うと、同じメタデータを別々に 1 回ずつ取る。まとめない（どちらも `cache_ttl` の間はキャッシュする）。
- 署名で分かるのは、AS が発行したことと、改ざんがないことである。応答はトークンを名指ししないので、同じ RS 宛ての別の応答へのすり替えは防げない。TLS は引き続き要る。
- JWE（暗号化）の応答は復号しない。`cnf.jwk` は JSON 形式と同じく `Unsupported` である。

### 4.7 共通の部品

`Clock` と `SystemClock` は検証器が時刻を読む口で、テストで差し替える。サーバー URL の検証（https かループバックの http、userinfo・fragment・query の有無）、AS メタデータの URL の組み立て、scope の解析は 2 つの検証器で共有し、非公開のまま保つ。`remote` は AS メタデータの発見のキャッシュと HTTP クライアント（リダイレクトなし、timeout、`User-Agent`）を持つ。

### 4.8 同一プロセスの検証

`TokenServiceVerifier`（`komainu-http`）は `TokenService::verify_access_token` を包む。`AccessTokenInfo` が `audiences` を持つ。AS と RS を同じプロセスで動かす example `resource_server`（`127.0.0.1:3000`、`client_credentials`、scope `read`、audience `http://127.0.0.1:3000/api`）が使う。

### 4.9 MCP サーバーの example

- `mcp_server`（feature `introspection` が必要）と `jwt_mcp_server`（feature `jwt` が必要）は、`rmcp` の Streamable HTTP サーバーを `BearerLayer` で守る。ツール `whoami` が `client_id`、`sub`、`scopes` を返す。
- 設定は環境変数で、`MCP_AS_ISSUER`（既定 `http://127.0.0.1:8080`）、`MCP_RESOURCE`（既定 `http://127.0.0.1:8090/mcp`）、`MCP_LISTEN`（既定 `127.0.0.1:8090`）。`mcp_server` は RS のクライアント資格情報として `MCP_CLIENT_ID` と `MCP_CLIENT_SECRET` が必須である。
- PRM は `with_scopes_supported(["mcp"])`、401 の challenge は `Challenge::new().with_scope(["mcp"])`。`rmcp` の `allowed_hosts` は Resource URI の host から作る。
- 層の順は、認証、scope `mcp` の確認（足りなければ 403 `insufficient_scope`）、セッションの束縛。束縛は MCP セッション ID を、作ったトークンの（client, subject）に結び付け、別のトークンからの利用を 404 にする。DELETE でセッションを消す。
- example の制限は `docs/mcp.md` §3 に書いてある。束縛は `initialize` で始まるセッションにしか効かない。`rmcp` 3.12 は 2026-07-28 のプロトコルの要求をセッションなしで扱うので、束縛するものがなく、`BearerLayer` のトークン確認だけが守りになる。また `rmcp` がアイドルのセッションを閉じても example のセッションの表からは消えないので、表は増える。

FAPI 2.0 の適合テスト用の example `fapi_resource_server`（Introspection と DPoP 必須。`RS_TRUSTED_PROXIES` があれば DPoP か証明書。環境変数 `RS_SIGNATURE_CLIENTS` と `RS_SIGNATURE_KEY` が両方あれば HTTP メッセージ署名）は、[conformance の FAPI 2.0 の環境](../conformance/fapi2.md#example-fapi_resource_server)にある。

### 4.10 結合確認

- `scripts/mcp-e2e/run.sh [opaque|jwt|all]`（既定 `all`）が komainu と example をビルドし、シナリオごとに一時の設定を書き、クライアントを作り、komainu を起動して AS のメタデータと PRM（`/.well-known/oauth-protected-resource/mcp`）を待ち、`client.mjs` を実行する。成功すると `mcp-e2e: ok` を出す。`MCP_E2E_KEEP_LOGS=1` でログを残す。`opaque` は Introspection、`jwt` は JWT の検証器を使う。
- `client.mjs` は公式 TS SDK（`@modelcontextprotocol/sdk` 1.32.2）で、ログインと同意まで自動で進め、一連の流れを確かめる。確かめるのは、401 の challenge（`scope="mcp"` と `resource_metadata`）、PRM が komainu の issuer を挙げること、動的クライアント登録、認可要求の S256・`resource`・認可応答の `iss`、トークン要求の `resource`、`tools/list` と `whoami` の結果、scope 不足の 403 `insufficient_scope`、別のクライアントのトークンがセッションを使えないこと（404）、トークンの形式（`opaque` なら JWT でない。`jwt` なら `typ` が `at+jwt` で `aud` に MCP の URL を含む）である。
- CI のジョブ `mcp-e2e` が `run.sh` を走らせる（postgres:17、docs だけの変更では省く）。

### 4.11 手引き docs/mcp.md

英語の手引きで、章は概要、MCP クライアント向けの komainu の設定（`allow_public`、`[[scopes]]`、CIMD を推奨、DCR、事前登録、`access_token_audiences` に MCP の Resource URI を含める）、MCP サーバーの保護（RS のクライアントを `--introspection-allowed --introspection-resource` で作る、PRM、`BearerLayer`、scope の確認、Resource URI は末尾の `/` なし小文字の endpoint URL、`allowed_hosts`、セッションの束縛）、検証器の選び方、ローカルで試す手順、既知の不足。検証器は、Introspection がすべてのクライアントに使え、JWT は `access_token_format = "jwt"` で登録したクライアント（`[signing]` が必要）だけに使えると書く。

### 4.12 DPoP

feature `dpop`（`komainu-jose` に依存する）を有効にし、`BearerConfig::with_dpop(DpopConfig)` を設定すると、層が `Authorization: DPoP` と `DPoP` ヘッダーの Proof（RFC 9449 §7）を検証する。設定しなければ DPoP のスキームを認識せず、`cnf` 付きのトークンは Bearer として拒む（§4.2。`with_mtls` があれば `x5t#S256` のトークンは §4.14 で照合する）。Proof の検証は AS と同じ `komainu-jose::dpop` である（[keys §4.19](../keys/README.md#419-dpop-の-proof-の検証)）。AS がトークンを結び付ける側は [tokens §4.11](../tokens/README.md#411-dpoprfc-9449) が書く。

#### モード

| モード | `Bearer`（ヘッダー、フォーム） | `DPoP` |
|---|---|---|
| `Disabled`（設定しない場合） | 受け付ける（`cnf` 付きは拒否。`x5t#S256` は §4.14 の例外） | スキームを認識しない（トークンなしと同じ） |
| `Allowed` | 受け付ける（`cnf` 付きは拒否。`x5t#S256` は §4.14 の例外） | 検証する |
| `Required` | 検証器を呼ばずに 401（`DPoP error="invalid_token"`） | 検証する |

`DpopConfig` は、モード、外から見えるオリジン（`htu` は、オリジンに要求のパスを足したもの）、再送防止の `DpopReplayCache` を持つ。オリジンは https か、ループバックの http で、パスは空か `/` だけ、クエリ、フラグメント、userinfo を持たない。`iat` の許容幅は既定 60 秒で、1〜600 秒にする。

#### 検証の流れ

1. `Authorization: DPoP <token>` を読む。トークンの形は Bearer と同じ（b64token）。`Authorization` が 2 個以上なら `invalid_request`。フォーム本文にもトークンがあれば `invalid_request`（複数の方法）。
2. `DPoP` ヘッダーがちょうど 1 個でなければ 401 `invalid_dpop_proof`。Proof を検証する。`htm` は要求のメソッド、`htu` はオリジンとパス（`OriginalUri` があればそれ）、`ath` はトークンのハッシュである。
3. nonce を設定している（`DpopConfig::with_nonces`）なら、Proof の `nonce` を確かめる。ないか無効なら 401 `use_dpop_nonce` と新しい `DPoP-Nonce` を返し、検証器は呼ばない。同じプロセスの AS と組み合わせるときは、ファサードの `Komainu::dpop_nonces()` で AS と同じ秘密値の nonce を使える（Credential Issuer の Credential Endpoint が使う。→ [credential-issuer のアクセストークンの検証と AS との組み合わせ](../credential-issuer/credential-endpoint.md#アクセストークンの検証と-as-との組み合わせ)）。
4. `TokenVerifier` でトークンを検証し、`confirmation` が `Jkt` で Proof のサムプリントと等しいかを確かめる。`cnf` がない、`X5tS256`、`Unsupported` のトークンは 401 `invalid_token` である。
5. audience を確かめる（Bearer と同じ）。
6. `DpopReplayCache` に `(サムプリント, jti)` を記録する。記録済みなら 401 `invalid_dpop_proof`。キャッシュが失敗したら 503（本文なし）である。記録する時点で `iat` に許容幅を足した期限が過ぎていれば、Proof を拒む。
7. `Authenticated` を extension に入れる（`scheme()` は `Dpop`）。

再送の記録を検証器の後ろに置くのは、有効なトークンを持たない者がキャッシュを埋められないようにするためである。トークンの検証が Proof の有効期間より長くかかったときの、すでに切れた記録も作らない。`InMemoryDpopReplayCache`（上限 100,000 件）は、呼ぶたびに期限切れを掃除し、上限に達して空きがなければ失敗する（503）。古い記録を追い出すと再送防止が弱まるためである。

#### 失敗応答

- `WWW-Authenticate` は、`Disabled` なら `Bearer` だけ、`Allowed` なら `Bearer` と `DPoP algs="ES256 RS256"` の 2 つ、`Required` なら `DPoP` だけを返す。`error` 属性は、エラーが起きたスキームの側にだけ付け、資格情報がない場合はどちらにも付けない。`realm`、`scope`、`resource_metadata` は両方のスキームに付ける。`require_scopes` の 403 は、`Authenticated::scheme()` のスキームの側に `insufficient_scope` を付ける。
- DPoP のエラーは `invalid_dpop_proof`（401）と `use_dpop_nonce`（401。`DPoP-Nonce` ヘッダー付き）である。`AuthScheme`、`Authenticated::scheme()`、`Challenge::header_values`、これらのエラーは feature によらず公開し、feature なしでは常に Bearer になる。

#### メタデータと Introspection

- 成功した応答には `DPoP-Nonce` を付けない。必要になるまで足さないためである（401 `use_dpop_nonce` にだけ付ける）。
- PRM は、DPoP が有効なとき `dpop_signing_alg_values_supported`（`["ES256","RS256"]`）を出し、`Required` なら `dpop_bound_access_tokens_required: true` も出す。
- `IntrospectionVerifier` は `token_type` が `DPoP` の応答を受け付け、`cnf.jkt` を読む。JWT の検証器は `cnf.jkt` か、`cnf.jwk` のサムプリントを使う（§4.5）。

### 4.13 暗号化したアクセストークンの復号

AS は、リソースサーバー（RS）の登録簿に載せた RS 向けの JWT アクセストークンを JWE で暗号化して発行できる（[tokens の暗号化](../tokens/encryption.md)。JWE の形は [keys §4.21](../keys/README.md#421-jwe-の暗号化と復号)）。`jwt` feature の `JwtVerifier` が復号する。

- ビルダーの `decryption_keys` に復号鍵（`DecryptionKey`）の一覧を渡すと、JWE を受け付ける。渡さなければ、JWE（`.` が 4 つのトークン）は無効なトークンとして拒否する。受け付ける `enc` は `decryption_enc` で決め、既定は `A128GCM` と `A256GCM` である。
- 復号は、ヘッダーに `kid` があればその `kid` の鍵だけ、なければ `alg` が合う鍵を順に試す。中身は `cty` が `JWT`（大文字小文字を区別しない）の署名した JWT でなければならず、復号した JWT を §4.5 の検証にかける。トークンの長さの上限（既定 `DEFAULT_MAX_ACCESS_TOKEN_LEN`、16384 バイト）は JWE の文字列に、解析の前にかける。
- 別の鍵で暗号化したもの、`cty` がないもの、改ざんしたもの、`zip` を持つものは、無効なトークンである（層の応答は 401 `invalid_token`）。
- `decryption_keys` を設定していても、暗号化していない JWS も受け付ける。
- `DecryptionKey`、`KeyManagementAlgorithm`、`ContentEncryptionAlgorithm` は `jwt` feature のときだけ再公開する。`introspection` だけのビルドは `komainu-jose` に依存しない。`dpop` だけのビルドは `komainu-jose` に依存するが、JWE の復号は行わない（行うのは `jwt` feature の `JwtVerifier` だけ）。
- `IntrospectionVerifier` は、暗号化した Introspection 応答を求めず、復号もしない（§2。JWT 形式の応答に JWE が返ったらエラー）。

### 4.14 証明書に結び付いたアクセストークン（mtls）

feature `mtls` を有効にして `BearerConfig::with_mtls(MtlsConfig)` を設定すると、層が `cnf.x5t#S256` を持つ Bearer トークンを、信頼するプロキシが渡した `Client-Cert`（RFC 9440）の証明書と照合する（RFC 8705 §3）。AS が結び付けて発行する側は [tokens の証明書に結び付いたアクセストークン](../tokens/mtls.md)が書く。feature は `komainu-jose` と `reqwest` に依存しない。

- `MtlsConfig` は、モード（`MtlsMode`）と、`Client-Cert` を信じるプロキシの範囲を持つ。範囲は CIDR か単一のアドレスで、AS の `proxy.trusted` と同じ判定を使う（[core の信頼するプロキシ](../core/proxy.md#信頼するプロキシの範囲)）。作成は、空、CIDR でもアドレスでもない値、ホスト部が 0 でない CIDR、接頭辞長 0 の範囲（IPv4 射影 IPv6 の `::ffff:0:0/96` を含む）を、最初に見つけた要素の入力のままの文字列とともに拒む。
- 層は、最初に直前の接続元（`ConnectInfo<SocketAddr>` の IP）が信頼する範囲に入るかを決める。入らないか `ConnectInfo` がなければ、`Client-Cert` と `Client-Cert-Chain` を要求から取り除き、内側のサービスにも渡さない。信頼する接続元のヘッダーは内側にも渡す。
- Bearer の流れでは、検証器の応答の後の `confirmation` の検査を、次の表にする。`Authorization: DPoP` の流れは変えず、証明書は見ない。`MtlsMode::Required` は Bearer の資格情報だけに効く。

  | `confirmation` | `with_mtls` なし | `Allowed` | `Required` |
  |---|---|---|---|
  | なし | 通す | 通す | `invalid_token` |
  | `X5tS256` | `invalid_token` | 証明書と一致すれば通す。それ以外は `invalid_token` | 同じ |
  | `Jkt`、`Unsupported` | `invalid_token` | `invalid_token` | `invalid_token` |

- 証明書の読み取りは `X5tS256` のトークンのときだけ行う。読み方は [core の信頼するプロキシ](../core/proxy.md#クライアント証明書の受け取り)と同じで、読めなければ証明書なしとして扱う。照合は、DER の SHA-256 のパディングなしの base64url と `cnf` の値の文字列の一致である。違う、ない、壊れている、信頼しない接続元、のどれも 401 `invalid_token` で、JWT と Introspection の検証器は変えない（`cnf.x5t#S256` は読んでいる）。
- `DpopMode::Required` は Bearer を検証器の前に拒むので、証明書に結び付いたトークンも通らない。DPoP のトークンと証明書に結び付いたトークンの両方を受け付けるには、`DpopMode::Allowed` と `MtlsMode::Required` を使う（DPoP のトークンは Proof で通り、`cnf` のない Bearer は拒まれる）。
- ログは、信頼する接続元のヘッダーの形が悪いときと、`ConnectInfo` のない要求で証明書に結び付いたトークンが来たとき（`into_make_service_with_connect_info` が要る）に warn、それ以外（信頼しない接続元のヘッダーの除去、ヘッダーなし、不一致）は debug とする。ヘッダーの値とトークンは記録しない。
- PRM は、`with_mtls` があれば `tls_client_certificate_bound_access_tokens: true` を出し、なければ省く。`with_metadata` との呼び出し順によらない。
- 運用の前提は rustdoc と crate の README に書く。プロキシは、外から来た `Client-Cert` と `Client-Cert-Chain` を必ず消すか上書きする（RFC 9440 §4）。CIDR にはそのようなプロキシだけを入れ、プロキシはハンドシェイクで秘密鍵の所持を確かめる。サービスは `ConnectInfo<SocketAddr>` を渡して動かす。

### 4.15 HTTP メッセージ署名（http-signatures）

feature `http-signatures` が、RFC 9421 のリクエストの署名の検証（`RequestVerifier`）、応答の署名（`ResponseSigner`）、RFC 9530 の `Content-Digest`、`BearerLayer` の内側に置く層 `HttpSignatureLayer`、クライアントの検証鍵を引く `ClientKeyResolver`、応答の署名鍵を公開する PRM の `jwks_uri` と `jwks_router` を提供する。アルゴリズムは `ecdsa-p256-sha256` だけで、FAPI 2.0 Http Signatures のドラフトの必須項目はプロファイル（`RequestPolicy::fapi2`、`ResponseSigner::fapi2`）で強制する。検証の順序とエラー、層の応答、鍵の解決は [http-signatures.md](http-signatures.md) が書く。

### 4.16 FAPI 2.0 の手引きと example fapi_client

手引き `docs/fapi2.md`（英語）は、komainu を FAPI 2.0 の認可サーバーとして試す開発者と、FAPI のリソースサーバーを Rust で書く開発者に向けて、登録からリソースサーバーまでを手元で通して動かす手順を書く。章は、1〜4 が登録とトークンの取得、5〜7 が mTLS、8〜10 が Message Signing、11〜13 がリソースサーバーと HTTP 署名と適合テスト。章の中身（コマンド、出力）は手引きが正で、ここには写さない。本番の構成ではなく、手元の `http` と試験用の CA で動かす。

- **やらないこと**: Caddy 以外のプロキシの設定例（必要な条件を文章で書く）、手引きの日本語訳（#246。日本語のサイトでは見出しだけを訳す）、応答の HTTP 署名をクライアントとして検証すること（ライブラリに検証器がないので、ヘッダーを見せるところまで。#311）、適合テストでの HTTP 署名（#315）。
- **環境**: issuer は `http://localhost:8080`（`allow_insecure_http = true`）。DPoP と HTTP 署名は `http://localhost:8090` で試し、証明書に結び付いたトークンは Caddy の `https://localhost:9443` で試す。DPoP の `htu` と HTTP 署名の `@target-uri` は `RS_ORIGIN` から決まり、9443 では合わないからである。手引きで登録する FAPI のクライアントは、audience を Resource URI `http://localhost:8090/resource` にする。audience が空のトークンは Introspection で常に `{"active":false}` になるため。作業ファイルは `fapi2-demo/` に置く（秘密鍵を含むので、コミットせず、終わったら消すと手引きに書く）。
- **example `fapi_client`**（`crates/komainu/examples/fapi_client.rs`。`required-features = ["std", "http-signatures"]`、`test = true`）は、手引きのコマンドをそのまま動かせるように、クライアント側の鍵、JWK Set、`private_key_jwt` のアサーション、DPoP Proof、Request Object、HTTP 署名と、受け取った JWT の確認を作る。クライアントの実装ではない。`wallet_proofs`（[credential-issuer の手引きと example](../credential-issuer/guide.md)）と同じ作りで、使い方の誤りは終了コード 2、ほかの失敗は `error: <理由>` で終了コード 1、成功は結果だけを標準出力に出して 0 とする。守る規則は次のとおり。
  - 鍵は P-256 の PKCS#8 PEM だけを受ける。JWT は ES256 で、`kid` は JWK のサムプリントにする。DPoP Proof だけは `kid` を付けず、公開鍵を `jwk` ヘッダーに入れる。
  - `verify` は署名（ES256 だけ）、`iss`、`aud` を確かめる。`exp` があれば今と比べ、過ぎていれば失敗にする。`exp` がなければ `iat` が今から前後 60 秒以内であることを確かめる（RFC 9701 の応答には `exp` がないため）。`typ` は確かめない。
  - `sign-request` は `RequestSigner::fapi2` で署名し、`Content-Digest`（本文があるとき）、`Signature-Input`、`Signature` を `<名前>: <値>` の行で出す（`curl -H @FILE` に渡せる）。`--header` は署名の対象にするヘッダーで、`Authorization`（必須）と `DPoP` だけを受け（大文字小文字を区別しない）、ほかの名前、`Authorization` なし、同じ名前の繰り返しは使い方の誤りにする。渡したヘッダーは出力せず、乱数の `nonce` を常に付ける。
  - 単体テストはサブコマンドごとに、作ったものを `komainu::jose` か `RequestVerifier` で検証する。CI の `features` ジョブが `cargo test -p komainu --no-default-features --features std,http-signatures --example fapi_client` を走らせる。
- **手引きを直すときに守ること**: コマンドは実際に動かして出力を書き写す。見出しを変えたら、サイトの `guide-sections.ts` と `doc-headings.ts` を直す（ビルドが止まる。[site §4.3](../site/README.md#43-ガイド)、対訳表は [site §4.7](../site/README.md#47-日本語ページの表示)）。example `fapi_resource_server` の HTTP 署名の環境変数は [conformance の FAPI 2.0 の環境](../conformance/fapi2.md#example-fapi_resource_server)にある。

## 5. 設計判断の記録

### RS の部品は AS から独立した 1 つの crate にする

- 決めたこと: `BearerLayer`、PRM、JWT・Introspection の検証器を `komainu-resource-server` に置き、JWT と Introspection は feature で切る。application、domain、テンプレートに依存しない。ファサードは検証器を再エクスポートしない（同じプロセスの API でも使う `http-signatures` だけは、ファサードの feature で載せる）。
- 理由: 別プロセスの RS が AS の実装に依存せずに使える。検証器ごとに crate を分けると、共通の部品の置き場所と公開面が増える。非公開のまま共有できる 1 つの crate が最も小さい。
- 却下した案: `komainu-http` のモジュールにする（外部の RS が AS 一式に依存する）、`jwt` の検証器を別 crate にし Introspection も別 crate にする（共通の部品を公開するか重複する）、`komainu-jose` に置く（HTTP の層が混ざる）、ファサードで検証器まで再エクスポートする。
- 出どころ: #11、#70、#71、#113、PR #69、PR #83、PR #99、PR #125

### 層と extractor の組にし、audience を層で常に確かめる

- 決めたこと: 層が取り出しと検証と audience の確認を行い、ハンドラーは `Authenticated` を受け取る。audience の確認は省けない。
- 理由: フォーム本文はハンドラーからは読めない。audience の確認を検証器に任せると、実装ごとに漏れる。トークンを別の RS に使い回す攻撃（RFC 9700 §4.10.2、MCP）を層で止める。
- 却下した案: extractor だけにする（本文を戻せない）、audience の確認を任意にする、検証器ごとに確認する。
- 出どころ: #11、PR #69

### VerifiedToken は固定の構造体にする

- 決めたこと: `#[non_exhaustive]` の構造体にし、`Authenticated` はそれを持つ。`BearerToken::new` は公開する。
- 理由: 検証器ごとに結果の型が違うと層とハンドラーが総称になる。`non_exhaustive` で項目を後から足せる。`BearerToken::new` は `registration_access_token` など他の用途の部品に使う。
- 却下した案: 関連型で総称にする、`non_exhaustive` のない公開項目。
- 出どころ: #11、PR #69

### 失敗の応答は本文を空にし、検証器の内部エラーは 500 にする

- 決めたこと: 400、401、403、413、500 の本文は空にして `Cache-Control: no-store` を付け、検証器の `Err` は challenge なしの 500 にする。
- 理由: クライアントは `WWW-Authenticate` を読めば足りる。401 の `invalid_token` を返すと、クライアントはトークンを捨てて再認可を始めるので、AS の一時的な障害で認可の嵐になる。
- 却下した案: JSON の本文、内部エラーを 401 `invalid_token` にする、503 にする。
- 出どころ: #11、PR #69

### URI の query のトークンは読まない

- 決めたこと: `access_token` の query は読まず、トークンなしとして扱う。
- 理由: URL のトークンはログと履歴に残る。RFC 6750 §2.3 は推奨せず、RFC 9700 が禁じる。
- 出どころ: #11、PR #69

### 401 の既定の scope は `Challenge::with_scope` で足す

- 決めたこと: 401（トークンなし、`invalid_token`）にだけ既定の scope を載せる。403 は要求した scope だけ、400 は scope なし。不正な要素は `ChallengeError` で拒む。
- 理由: MCP は 401 の `scope` を「リソースに必要な scope」として使う。403 の `scope` は不足分を示すので、既定を混ぜない。
- 却下した案: `BearerConfig` に scope 専用の設定を足す（層だけの設定で API が二重になる）、不正な要素を黙って捨てる（誤設定に気づけない）、`scopes_supported` を自動で既定の scope にする（`scope` は必要なものを指し、無ければクライアントは `scopes_supported` に戻る）、DCR の 401 の challenge を変える。
- 出どころ: #100、#88、PR #107

### PRM は同じ crate に置き、BearerConfig に結び付ける

- 決めたこと: `ProtectedResourceMetadata` は `komainu-resource-server` に置き、`BearerConfig::with_metadata` で結ぶ。入力は `String` で持ち、正規形を検証する。
- 理由: 別設定にすると `resource_metadata` と audience がずれる。RFC 9728 §7.3 が、メタデータの `resource` と audience の比較文字列を同一にするよう求める。
- 却下した案: 新しい crate にする、`Url` で持つ、メタデータと `BearerConfig` を別の設定にする。
- 出どころ: #30、PR #73

### JWT 検証は komainu-jose と reqwest で作り、鍵を遅延して取る

- 決めたこと: 署名の検証は `komainu-jose`、鍵の取得は `reqwest` を使う。鍵のキャッシュは AS 側の鍵の解決と同じ考え方で、未知の `kid` で取り直し、背景では取らない。アルゴリズムは必須で既定を持たない。
- 理由: RFC 9068 の検証と JOSE の規則を 1 か所に揃える。背景の取得を持たなければ、RS の寿命管理が単純になる。アルゴリズムを明示させると、アルゴリズムの混同を防げる。
- 却下した案: `jsonwebtoken`、期限切れの鍵へのフォールバック、`Cache-Control` の解釈、背景の取得、`RS256` を既定にする、RS256 と ES256 の両方を既定にする。
- 出どころ: #71、PR #83

### サーバー URL の規則は https かループバックの http にし、宛先は制限しない

- 決めたこと: 取得先の URL は https か、ループバックの http にする。宛先アドレスは制限しない。プロキシは環境に従い、リダイレクトは追わない。
- 理由: URL は RS の運用者が設定する値であり、AS が受け取る外部の入力ではない。プライベートアドレスの AS を使えるようにする。
- 却下した案: AS 側の SSRF 対策を流用する（運用者の設定を不当に狭める）、URL に制約を置かない、プロキシを無効にする。
- 出どころ: #71、#70、PR #83、PR #99

### Introspection の応答はキャッシュせず、既定は JSON、JWT 形式はオプトインにする

- 決めたこと: 応答はキャッシュしない。応答の形式は既定で JSON。feature `introspection-jwt` と `signed_response` を設定したときだけ、RFC 9701 の署名付きの JWT 形式を求めて検証する（JSON へのフォールバックはない）。RS のクライアント認証は `client_secret_basic` と `client_secret_post`。
- 理由: キャッシュすると失効が遅れ、Introspection を使う意味が減る。JWT 形式は、FAPI 2.0 Message Signing §5.5.2 を満たしたい RS に要る（#152）。既定にすると、JSON 形式のみを使う利用者に `komainu-jose` の依存が増え、既存の挙動も変わるので、新しい feature に分けてオプトインにした。JWT の鍵の取得とキャッシュは `JwtVerifier` と共用する（`keys`）。`private_key_jwt` は RS の鍵管理が増え、必要になれば `ClientAuthMethod` に足せる（#153）。
- 却下した案: TTL つきのキャッシュ、`private_key_jwt`、メタデータを起動時に一度だけ取る（メタデータは `cache_ttl` で更新する）、JWT 形式を `introspection` の既定にする、`jwt` feature と合わせて有効にする、JSON へのフォールバック。
- 出どころ: #70、PR #99、#152

### 検証器の `subject` は `client_id` と同じなら `None` にする

- 決めたこと: `sub` が `client_id` と同じなら `None`、違えば `Some(sub)` にする。3 つの検証器で同じ規則にする。
- 理由: `client_credentials` の `sub` は `client_id` で、利用者を指さない。クライアント ID と利用者 ID は衝突しない。
- 出どころ: #11、#70、#71、PR #99

### MCP の example は Introspection で作り、結合確認は公式 SDK で行う

- 決めたこと: 結合確認は DCR（`[registration] mode = "open"`）で登録したクライアントで行う。example の検証は Introspection を主にし、JWT は `access_token_format = "jwt"` のクライアントの別のシナリオで確かめる。クライアントは `@modelcontextprotocol/sdk` 1.32.2、MCP サーバーは `rmcp` 3.12。起動役は bash。CI で走らせる。
- 理由: DCR と CIMD のクライアントには既定で不透明トークンが出るので、Introspection が実運用の形に近い。公式 SDK が DCR、PKCE、`resource` を自前で処理する。`rmcp` は Streamable HTTP を正しく話し、axum の `Router` に載る。
- 却下した案: 手書きの最小 JSON-RPC、`@modelcontextprotocol/client` 2.4.0（利用例が少なく API が動いている）、MCP Inspector（手動操作が要る）、CIMD での結合確認（ローカルの文書を取りに行けない）、事前登録（SDK の登録処理を確かめられない）、Node での起動役（プロセス管理とクライアントが混ざる）、同一プロセスの検証器を使う example（実運用の形から遠い）。
- 出どころ: #88、#70、#80、#35、PR #106

### 証明書の照合は、直前の接続元が信頼するプロキシのときだけ行う

- 決めたこと: `Client-Cert` を信じるのは、直前の接続元が `MtlsConfig` の範囲に入るときだけにする。入らない接続元のヘッダーは取り除く。
- 理由: AS の `proxy.trusted` と同じである。証明書は公開情報なので、偽のヘッダーを信じると結び付けが意味を失う。
- 却下した案: 常に信じる。利用者の関数に任せる。
- 出どころ: #40、PR #285

### DPoP の再送防止を trait にし、メモリ内の実装を同梱する

- 決めたこと: `jti` の再送防止を `DpopReplayCache` trait にし、`InMemoryDpopReplayCache` を同梱する。上限に達したら追い出さずに失敗させ、層は 503 を返す。
- 理由: RS は DB を持たない。複数台構成では、利用者が共有ストアを実装できる。追い出すと、記録を追い出された Proof を再送できてしまう。
- 却下した案: Redis などを同梱する（依存が増える）。
- 出どころ: #32、PR #177

### RS の `Confirmation` を `komainu-jose` の型にしない

- 決めたこと: RS の `Confirmation`（`Jkt`、`X5tS256`、`Unsupported`）は文字列だけを持つ独自の型にする。`cnf` の読み取りは共通の部品で行い、`jwk` のサムプリントを計算するのは feature `jwt`（`komainu-jose` を使う）だけにする。`jwk` が壊れた鍵と、正しいが未対応の鍵（Ed25519 など）は分けず、どちらもトークンを無効にする。
- 理由: feature `introspection` だけのビルドで、`komainu-jose` に依存させないためである。どちらの失敗も層の応答は同じ 401 なので、分ける利点がない。`jwe`、`jku`、鍵メンバーがない `cnf` は、読めないことを表す `Unsupported` にして、Bearer として拒む。
- 出どころ: #32、PR #169

### JwtVerifier は復号鍵を設定したときだけ JWE を受け、JWS も受け続ける

- 決めたこと: `decryption_keys` を設定したときだけ JWE を復号する。設定していなければ JWE を拒否する。設定していても、暗号化していない JWS は受け付ける。
- 理由: RS の移行期間のため。
- 出どころ: #145、PR #186

### 署名付きの Introspection 応答は、検証に失敗したら 500 にし、`iat` の範囲で古さを防ぐ

- 決めたこと: JWT 形式の応答の検証の失敗は `IntrospectionError::InvalidResponse`（層は 500）にする。応答に `exp` がないので、`iat` が「要求を送る直前 − leeway」から「本文を読み終えた時刻 + leeway」までにあることを求める。`aud` は `ClientCredentials` の `client_id` に固定する。アルゴリズムは必須で既定を持たない。
- 理由: AS の応答を信用できないだけで、トークンを判定できていない。401 にするとクライアントがトークンを捨てる。毎回問い合わせるので、応答は必ず要求の後に作られ、専用の上限の設定を足さずに済む。komainu の AS は `client_id` を `aud` に入れるので、設定を誤る余地を作らない。アルゴリズムを明示させると、取り違えを防げる。
- 却下した案: 検証の失敗を `Ok(None)`（401）にする。`iat` の専用の `max_age` や、未来の `iat` だけを拒む。`aud` の設定を足す。`ES256` を既定にする。
- 出どころ: #152、#41、PR #287

### 署名付きの Introspection 応答の未知の `kid` は、エラーにし、取得の完了を待たない

- 決めたこと: 応答の `kid` の鍵がなく、取り直しても見つからないときは `IntrospectionError` にする（`JwtVerifier` は `Ok(None)`）。AS の鍵が事前公開なしに替わった直後に、鍵を取得している間に届いたほかの要求が 500 になることは許容する。
- 理由: `kid` は攻撃者が選んだ値ではなく、AS の応答の値だからである。取得の完了を待つと、`JwtVerifier` と共用するキャッシュの仕組みを変えることになる。
- 却下した案: 未知の `kid` を `Ok(None)`（401）にする。取得の完了を待つ。
- 出どころ: #152、PR #287

### FAPI 2.0 の手引きのクライアント側の署名は、新しい example で作る

- 決めたこと: 手引きが使うクライアント側の署名（アサーション、DPoP Proof、Request Object、HTTP 署名、JWT の確認）を、example `fapi_client` に置く。
- 理由: 読者が手引きのコマンドをそのまま動かせる。
- 却下した案: `wallet_proofs` に足す（ウォレット用の名前と合わない）。`openssl` とシェルで書く（ES256 の署名を DER から変換する長い関数が要る）。
- 出どころ: #290、PR #330

### 手引きのプロキシの例は Caddy だけにする

- 決めたこと: mTLS のプロキシの設定例は Caddy だけを載せ、ほかのプロキシには満たすべき条件を文章で書く。
- 理由: 適合テストと同じで、`Client-Cert` の形式（DER の base64）を設定だけで出せる。
- 却下した案: nginx も載せる（標準の変数は PEM で、設定だけでは形式を作れない）。
- 出どころ: #290、PR #330

### 手引きの mTLS のポートは 9443 にする

- 決めたこと: 手引きの mTLS のホストを `https://localhost:9443` にする。
- 理由: 8443 は開発用のサービスがよく使い、手引きを確かめるマシンでも使用中だった。
- 却下した案: 8443（最初の案）。
- 出どころ: #290、PR #330

### HTTP メッセージ署名の判断の記録

アルゴリズムの絞り込み、RFC 9421 の汎用の規則と FAPI のプロファイルの分離、再送防止、応答の署名のコンポーネント、`sfv` クレートの採用などの判断は、[http-signatures.md](http-signatures.md#設計判断の記録)に書く。

## 6. 未対応と今後

| 内容 | Issue |
|------|-------|
| ~~DPoP（`dpop_*` の PRM メンバーを含む）~~ 解決: 対応した（§4.12） | #32 |
| `resource` の scheme と host の大文字小文字が違う URL を別の Resource として扱う件（audience のバイト比較による。`docs/mcp.md` の既知の不足） | #104 |
| `mcp-e2e` のジョブに `timeout-minutes` を設定する | #120 |
| Introspection の RS のクライアント認証に `private_key_jwt` を足すか、`introspection_endpoint_auth_methods_supported` で方式を選ぶかを決める | #153 |
| PRM の配信で CORS プリフライト（OPTIONS）に応じるかを決める | #154 |
| `ecdsa-p256-sha256` 以外の HTTP メッセージ署名のアルゴリズム（RFC 9421 §3.3）に対応するかを決める（[http-signatures.md](http-signatures.md#やらないこと)） | #307 |
| HTTP メッセージ署名の `@query-param` とトレーラー（`tr`）に対応するかを決める（RFC 9421 §2.2.8、§2.1.4。[http-signatures.md](http-signatures.md#やらないこと)） | #308 |
| `Accept-Signature` による署名の要求と交渉に対応するかを決める（RFC 9421 §5。[http-signatures.md](http-signatures.md#やらないこと)） | #309 |
| `Content-Digest` の `sha-512` などと、`Repr-Digest`、`Want-Content-Digest`、`Want-Repr-Digest` に対応するかを決める（RFC 9530。[http-signatures.md](http-signatures.md#やらないこと)） | #310 |
| 応答の署名を検証する部品（クライアント側）を用意するかを決める（[http-signatures.md](http-signatures.md#やらないこと)） | #311 |
| `nonce` のない HTTP メッセージ署名の再送を、署名値の記録で防ぐかを決める。今は `created` の窓と任意の `nonce` だけである（[http-signatures.md](http-signatures.md#やらないこと)） | #312 |
| `HttpSignatureLayer` 自身が返す応答（401、413、400、500、503）に署名するかを決める（[http-signatures.md](http-signatures.md#やらないこと)） | #313 |
| AS と同じプロセスで、AS のクライアント登録から HTTP メッセージ署名の検証鍵を引く `ClientKeyResolver` を用意するかを決める（[http-signatures.md](http-signatures.md#鍵の解決)） | #314 |
| 適合テストの環境で example `fapi_resource_server` の HTTP メッセージ署名を有効にし、スイートで確かめるかを決める（[http-signatures.md](http-signatures.md#やらないこと)） | #315 |
| 署名付きの Introspection 応答の鍵の取得（`keys`）と `http_signatures::JwksUriClientKeys` を統合するかを決める（§2） | #316 |
| `IntrospectionVerifier` で暗号化した Introspection 応答（JWE）を復号するかを決める（§2） | #317 |
