# 署名付きリクエスト（JAR、RFC 9101）

- 最終更新: 2026-12-20
- 関連仕様: [RFC 9101](https://www.rfc-editor.org/rfc/rfc9101)（JAR）、[RFC 9126 §3](https://www.rfc-editor.org/rfc/rfc9126#section-3)（PAR の `request`）、[FAPI 2.0 Message Signing §5.3](https://openid.net/specs/fapi-message-signing-2_0-final.html)（署名付きリクエストオブジェクト）、[RFC 7515 §4.1.9](https://www.rfc-editor.org/rfc/rfc7515#section-4.1.9)（`typ`）
- 関連 crate: `komainu-domain`、`komainu-application`、`komainu-http`、`komainu-adapter-postgres`、`komainu-testkit`、`komainu-server`
- 関連する設計書: [core](README.md)、[PAR](par.md)（`/par` の流れ）、[JARM](jarm.md)、[RFC 9101 の準拠表](../../security/rfc9101.md)、[metadata §4.2](../metadata/README.md#42-メンバーと出どころ)、[clients の FAPI モード](../clients/fapi2.md)

`POST /par` で、クライアントが署名した認可要求（リクエストオブジェクト、`request` パラメータ）を受けて検証する。FAPI 2.0 Message Signing §5.3.1 の認可サーバーの要件（`aud` は issuer、`nbf` は 60 分以内の過去、`exp` は `nbf` から 60 分以内、`typ` の `oauth-authz-req+jwt` を受ける）を満たす。署名の鍵は `private_key_jwt` と同じく、クライアントの `jwks` か `jwks_uri` から取る。署名付きリクエストを必須にするクライアント属性 `require_signed_request_object` とサーバー全体の設定を持つ。FAPI でないクライアントも使える。

## 振る舞いの決定

### 受け付ける場所

- `request` は `/par` だけで受ける。`request_uri` のない `/authorize` に `request` があれば、`request_not_supported` でリダイレクトする（`request objects are only accepted at the pushed authorization request endpoint`）。`request_uri` つきの `/authorize` では、クエリの `request` は見ない（保存したパラメータには `request` が入らない。重複だけは `invalid_request`）。
- 外部 URL の `request_uri`（参照渡し）は受けない。`request_uri` は `/par` が出した URN だけである。`/par` の本文に `request_uri` があれば `invalid_request`（`request_uri must not be pushed`）。
- `/par` の本文に `request` が 2 個以上あれば `400 invalid_request`（`a parameter appears more than once`）。
- `/par` の手順は、`DPoP` の Proof の検証、クライアント認証、`request_uri` の拒否、`request` の重複の検査、必須の検査、リクエストオブジェクトの検証、以降は通常の `/par` である（`redirect_uri` の必須、`dpop_jkt` の照合、`/authorize` と共有する検証、保存、監査。[PAR](par.md#振る舞いの決定)）。

### 検証の順序とエラー

上から順に確かめ、最初の違反を返す。すべて `400 invalid_request_object` で、失敗しても PAR の行も監査も残らない。

| # | 条件 | `error_description` |
|---|---|---|
| 1 | `.` が 4 個（JWE の 5 区切り） | `encrypted request objects are not supported` |
| 2 | 16 KiB（固定値）を超える、JWS の形でない、ヘッダーが読めない | `request object is malformed` |
| 3 | `alg` が `RS256`・`ES256` 以外（`none` を含む）、または FAPI クライアントで `ES256` 以外 | `request object alg is not allowed` |
| 4 | `typ` があり、`oauth-authz-req+jwt` でない（大文字小文字を区別せず、`application/` の接頭辞を許す。`JWT` も拒む。`typ` の省略は許す） | `request object typ is not allowed` |
| 5 | クライアントが鍵（`jwks`・`jwks_uri`）を持たない、`jwks` が読めない、`jwks_uri` が取れない | `the client has no usable keys for request objects` |
| 6 | 署名を検証できる鍵がない（`kid` が合わない） | `request object signature is invalid` |
| 7 | 署名が合わない | `request object signature is invalid` |
| 8 | `iss` がない、または認証したクライアントの `client_id` でない | `request object iss must be the client_id` |
| 9 | `aud` がない、または issuer（文字列か、issuer を含む配列）でない | `request object aud must be the issuer` |
| 10 | `exp` がない、または過ぎている | `request object is expired` |
| 11 | `nbf` か `iat` が未来 | `request object is not yet valid` |
| 12 | `nbf` がない | `request object nbf is missing` |
| 13 | `nbf` が 60 分より古い | `request object nbf is too old` |
| 14 | `exp - nbf` が 60 分を超える | `request object lifetime is too long` |
| 15 | `client_id` クレームがない、文字列でない、認証したクライアントの `client_id` でない | `request object client_id does not match the client` |
| 16 | `request` か `request_uri` のクレームがある | `request object must not contain request or request_uri` |
| 17 | パラメータのクレームの型が違う（下の表） | `request object claim has the wrong type` |
| 18 | 鍵を取った後の読み直しで、クライアントが見つからない、無効、CIMD のクライアントを扱わなくなった、認証方式か鍵が変わった | `the client changed during the request` |

- 16 KiB の上限は `HttpConfig::max_body_bytes`（既定 16 KiB、超えると `413`）とは独立した固定値である。本文は URL エンコードされるので、ふつうは本文の上限に先に当たる。
- 行 1〜4 は鍵を取る前に確かめる。`alg` の違反で鍵を取りに行かないためである。
- 時刻の許容幅は 60 秒で、アサーションの `ASSERTION_LEEWAY` と同じである（行 10、11）。`iat` の型の誤りは行 11 になり、未来の `iat` と区別しない。`iss`・`aud`・`exp`・`nbf` の型の誤りは `request object is malformed` である。行 13 と 14 には許容幅を足さず、境界の 60 分ちょうどは通る。
- `cty` ヘッダーや重複したクレームなど、上にない JWT の失敗は `request object is malformed` である。
- `sub` は見ない（RFC 9101 §10.8 はクライアントが `sub` に `client_id` を使わないよう勧めるだけで、AS の検査はない）。

### 鍵の取得と作業単位

- 鍵は `private_key_jwt` と同じく、`jwks` か、`jwks_uri` のキャッシュから取る。署名用の鍵を持たないクライアント（暗号化用の鍵だけ）は、`jwks` なら行 6、`jwks_uri` なら行 5 で拒まれる。公開クライアントは鍵を持てないので、行 5 になる。
- `jwks_uri` で `kid` が見つからなければ、鍵を取り直して 1 回だけ検証をやり直す。取り直しは前回の取得から 60 秒（`JWKS_MIN_REFETCH_INTERVAL`）以上たっているときだけで、それ未満なら取り直さず、行 6 にする。取り直しを実際に行って失敗したときは行 5 にする。
- 鍵を取る間、DB の作業単位を開いたままにしない。認証が返した作業単位は読み取りだけで（書き込みの `jti` の記録と監査は別の作業単位で確定している）、これを捨ててから鍵を取る。検証の後で新しい作業単位を開いてクライアントを読み直し、鍵を取った時点と同じクライアントかを確かめる（行 18）。以降は読み直したクライアントを使う。

### クレームから認可要求へ

検証を通ったら、クレームだけから認可要求のパラメータを組み立てる。本文のほかのパラメータ（`scope`、`dpop_jkt` など）は、一切使わない（RFC 9101 §6.3）。`client_id`、`request`、`request_uri` はパラメータにしない。

| クレーム | 受ける型 | パラメータ |
|---|---|---|
| `response_type`、`redirect_uri`、`scope`、`state`、`code_challenge`、`code_challenge_method`、`dpop_jkt`、`issuer_state`、`response_mode` | 文字列 | 同名のフィールドにそのまま。空文字列は、フォームと同じく「ない」とみなす |
| `authorization_details` | 配列（RFC 9396 の形）か文字列 | 配列は JSON の文字列にし、検証は通常どおり行う |
| `resource` | 文字列か、文字列の配列 | `resource` に順に入れる |
| `iss`、`aud`、`exp`、`nbf`、`iat`、`jti`、`sub`、`client_id` | — | パラメータにしない |
| ほか | — | 無視する |

型が表と違えば行 17 である。Proof の鍵とクレームの `dpop_jkt` の照合は、`dpop_jkt` を本文で送ったときと同じ規則で行う（[PAR の DPoP Proof](par.md#par-の-dpop-proof)）。`response_mode` のクレームは [JARM](jarm.md) の規則で扱う。

### 必須化

- クライアント属性 `require_signed_request_object`、またはサーバー全体の `oauth.require_signed_request_object`（ライブラリでは `ApplicationConfig::require_signed_request_object`）が真のとき、`request` のない `/par` は `400 invalid_request`（`signed request object is required`）、`request_uri` のない `/authorize` は `invalid_request` のリダイレクト（同じ文言）になる。DCR・CIMD の未確認のクライアントでは、保留の流れを通る（[clients §4.8](../clients/README.md#48-自己申告のクライアントの画面と認可エラー)）。
- 真にしても PAR の必須化は変えないが、`/authorize` に直接来た要求は拒まれるので、実際には PAR が必須になる。
- 属性は鍵（`jwks` か `jwks_uri`）を持つクライアントだけが付けられる（不変条件 `require_signed_request_object requires keys`）。拡張の認証方式のクライアントも、鍵を持っていれば付けられる。シークレット認証のクライアントが Introspection の暗号化を外して鍵も外れる更新は、属性が真のままだと不変条件の違反で失敗する。属性を自動では外さない。外すには同じ更新で偽にする。
- 属性は FAPI モードと連動しない。FAPI クライアントが `request` を送るときに `alg` を ES256 に限るだけである（→ [clients の FAPI モード](../clients/fapi2.md)）。
- 属性の入口は、管理 CLI の `client create --require-signed-request-object`、`client update --require-signed-request-object true|false`（`client show` と JSON の出力に出る）、DCR の `require_signed_request_object`、CIMD の同名のメンバーである。DCR と CIMD は省くと偽（RFC 7592 の更新で省いても偽）、真偽値でなければ DCR は `invalid_client_metadata`、CIMD は文書を拒否する。鍵のないクライアントに付けると、CLI は終了コード 2、DCR は `invalid_client_metadata` になる。
- 押し込んだ要求（PAR の行）には、署名付きだったかを保存しない。署名のない要求を押し込んだ後、`request_uri` を使うまでの間（最大 600 秒）に属性を真にしても、その `request_uri` は通る。受け入れる。

### 監査とメタデータ

- 監査 `authorization_request.pushed` の detail に、`request` を使ったときだけ `"request_object": "signed"` を入れる。
- AS メタデータに `request_object_signing_alg_values_supported`（`["RS256", "ES256"]`。`private_key_jwt` を無効にしても変えない）と `require_signed_request_object`（サーバー全体の設定の値）を常に出す。拡張がこの名前のメンバーを足そうとすれば `RESERVED_METADATA_MEMBERS` の検査で拒まれる（[metadata §4.2](../metadata/README.md#42-メンバーと出どころ)）。

### RFC 9101 より厳しくしている点

- `iss` を必須にし、認証したクライアントの `client_id` と一致させる。
- `nbf` を、FAPI でないクライアントも含めて必須にし、60 分以内の過去、`exp` は `nbf` から 60 分以内とする（FAPI 2.0 Message Signing §5.3.1）。
- `typ` が `JWT` のものは拒む（RFC 9101 §10.8）。`typ` の省略は許す。
- `/authorize` の `request` を、無視せず拒む。

### やらないこと

- `/authorize` の `request`（値渡し）を受けること（起票予定: C-core-1）。
- 外部 URL の `request_uri`（参照渡し。取得と SSRF 対策が要る）（起票予定: C-core-2）。
- JWE で暗号化したリクエストオブジェクト（RFC 9101 §6.1）と、`request_object_encryption_*` のメタデータ（起票予定: C-core-3）。
- クライアントメタデータ `request_object_signing_alg`（クライアントごとの `alg` の指定）（起票予定: C-core-4）。
- リクエストオブジェクトの `jti` の再送防止。FAPI 2.0 も RFC 9101 も求めない。
- `security_profile = "fapi2"` と `require_signed_request_object` の連動。FAPI 2.0 の Security Profile と Message Signing は別のプロファイルである。
- `request_parameter_supported` と `request_uri_parameter_supported`（OpenID Connect Discovery のメンバー）。認可エンドポイントについてのものなので、OIDC の Discovery で扱う（#42）。

## 設計判断の記録

### `/par` だけで受け、`/authorize` の `request` は拒む

- 決めたこと: 署名付きリクエストオブジェクトを `/par` だけで受け、`/authorize` の `request` は `request_not_supported` で拒む。
- 理由: `/authorize` の `request` を無視すると、署名した要求を送ったクライアントの意図に反して、本文の署名のないパラメータで認可が進む。RFC 9101 §7 の `request_not_supported` で拒める。
- 却下した案: なし。`/authorize` で受けることと外部 URL の `request_uri` は、見送った機能として「やらないこと」にある。
- 出どころ: #41、PR #279

### 鍵の取得を `PushedAuthorizationService` に置き、検証関数は I/O を持たない

- 決めたこと: 検証関数は鍵を受け取るだけにし、`jwks` の読み取りと `jwks_uri` の取得は `PushedAuthorizationService` が行う。サービスは鍵を取る前にヘッダー（行 1〜4）を確かめる。
- 理由: `alg` の違反で鍵を取りに行かない。検証の各行を、鍵の取得なしで単体テストできる。
- 却下した案: なし。
- 出どころ: #41、PR #279

### 鍵を取る間は作業単位を開かず、取った後にクライアントを読み直す

- 決めたこと: 認証の作業単位を捨ててから鍵を取り、新しい作業単位でクライアントを読み直して、認証方式と鍵が変わっていないことを確かめる。変わっていれば行 18 で拒む。
- 理由: `jwks_uri` の取得の間、DB のトランザクションを握らない。取得の間にクライアントが無効になったり鍵が替わったりしても、古い鍵で検証した要求を受け入れない。
- 却下した案: なし。
- 出どころ: #41、PR #279

### クレームだけを使い、本文のほかのパラメータは使わない

- 決めたこと: `request` を使うとき、認可要求のパラメータはクレームだけから作る。
- 理由: 署名で守られていない本文の値が、署名された値と混ざらないようにする（RFC 9101 §6.3）。
- 却下した案: なし。
- 出どころ: #41、PR #279

### 属性が外れる更新は失敗させ、自動で外さない

- 決めたこと: 鍵が外れる更新で `require_signed_request_object` が真のままなら、不変条件の違反として更新を失敗させる。
- 理由: 署名必須が黙って外れないようにする。
- 却下した案: 鍵と一緒に属性を自動で外す。
- 出どころ: #41、PR #279

### 属性の変更の窓を受け入れる

- 決めたこと: 押し込んだ要求に署名付きだったかを保存しない。
- 理由: 運用者が属性を変える頻度は低く、窓は PAR の寿命で閉じる。
- 却下した案: なし。
- 出どころ: #41、PR #279
