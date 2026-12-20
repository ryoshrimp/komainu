# HTTP メッセージ署名（RFC 9421、RFC 9530）

- 最終更新: 2026-12-20
- 関連仕様: [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421)（HTTP Message Signatures）、[RFC 9530](https://www.rfc-editor.org/rfc/rfc9530)（`Content-Digest`）、[RFC 9651](https://www.rfc-editor.org/rfc/rfc9651)（Structured Field Values）、[FAPI 2.0 Http Signatures](https://openid.bitbucket.io/fapi/fapi-2_0-http-signatures.html)（2026-06 のドラフト。版番号がない。読んだ日は 2026-12-11）、[RFC 9728](https://www.rfc-editor.org/rfc/rfc9728)（PRM の `jwks_uri`）、[RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)（`DPoP` ヘッダー）
- 関連 crate: `komainu-resource-server`（feature `http-signatures`）、`komainu-jose`、`komainu`（feature `http-signatures`）
- 関連する設計書: [resource-server](README.md)（`BearerLayer` は [§4.2](README.md#42-検証と-audience)、PRM は [§4.4](README.md#44-protected-resource-metadata)、DPoP は [§4.12](README.md#412-dpop)）、[library の feature](../library/README.md#feature)、[clients の FAPI モード](../clients/fapi2.md)、準拠表の [RFC 9421](../../security/rfc9421.md) と [RFC 9728](../../security/rfc9728.md)

リソースサーバー（RS）が、リクエストの署名を検証し、応答に署名する。FAPI 2.0 の否認防止（リソースへのリクエストと応答の署名）に使うが、FAPI でなくても使える。FAPI 2.0 Message Signing の Final には HTTP 署名の章がないので、RFC 9421 の汎用の規則に、FAPI 2.0 Http Signatures のドラフトの必須項目を強制するプロファイル（`RequestPolicy::fapi2`、`ResponseSigner::fapi2`）を重ねる。認可サーバー（AS）は HTTP 署名を使わない。

部品は次のとおりである。リクエストの署名を検証する `RequestVerifier`、応答に署名する `ResponseSigner`、リクエストに署名する `RequestSigner`（クライアントとテスト用）、`Content-Digest` の作成と照合、両方を axum に組み込む層 `HttpSignatureLayer`、クライアントの検証鍵を引く `ClientKeyResolver`、応答の署名鍵を公開する PRM の `jwks_uri` と `jwks_router`。アルゴリズムは `ecdsa-p256-sha256` だけである。feature `http-signatures` を有効にしない利用者には、API も振る舞いも変わらない（PRM の `jwks_uri` は設定しない限り出ない）。公開する項目は `komainu_resource_server::http_signatures` の下にあり、ルートには再エクスポートしない。

## 振る舞いの決定

### 署名の対象

| 識別子 | 値（RFC 9421） | リクエスト | 応答 | 応答（`req` 付き） |
|---|---|---|---|---|
| `@method` | メソッドをそのまま（大文字小文字を変えない） | ○ | ✕ | ○ |
| `@target-uri` | `RequestView` の target URI の文字列 | ○ | ✕ | ○ |
| `@authority` | authority を小文字にし、scheme の既定のポート（http 80、https 443）を除く | ○ | ✕ | ○ |
| `@scheme` | 小文字 | ○ | ✕ | ○ |
| `@request-target` | path と、あれば `?` と query | ○ | ✕ | ○ |
| `@path` | path。空なら `/` | ○ | ✕ | ○ |
| `@query` | `?` と query。query がなければ `?` | ○ | ✕ | ○ |
| `@status` | 3 桁の数字 | ✕ | ○ | ✕ |
| フィールド（パラメータなし、`sf`、`key`、`bs`） | §2.1 | ○ | ○ | ○ |
| `@query-param`、`tr`、上以外の `@` で始まる名前 | | ✕ | ✕ | ✕ |

✕ は `UnsupportedComponent` で拒む。

- `bs` を `sf` か `key` と一緒に使うと `Malformed("component")` である。
- `req` はリクエストの署名では使えない。`@method` などの派生コンポーネントに `sf`・`key`・`bs` が付いていても拒む。
- フィールドの値は、同名のヘッダーの値をそれぞれ前後の SP・HTAB を除いて `, ` でつなぐ。可視 ASCII と SP・HTAB 以外を含む値は `Malformed("field value")` である。`bs` は、除いた後のバイト列を Byte Sequence にする。
- `sf` と `key` を使えるフィールドは、Dictionary である `content-digest`、`repr-digest`、`signature`、`signature-input`、`accept-signature` だけで、ほかは `UnsupportedComponent` である。Dictionary として解析できなければ `Malformed("structured field")`、`key` のメンバーがなければ `ComponentNotFound` である。
- 署名ベースの各行は `<識別子>: <値>` と LF で、最後の `"@signature-params"` の行だけ LF を付けない。識別子とパラメータは Structured Field の正規の直列化で書く。検証と作成は同じ組み立てを使う。
- 受け取った `Signature-Input` の識別子は、名前に大文字があれば `Malformed("component")` にする。小文字にして照合しない（RFC 9421 §2.1 が小文字を求める）。パラメータは `sf`・`key`・`bs`・`req`・`tr` だけを認める。`key` の値は String、そのほかは Boolean の true（`;req` の形）だけを認め、`;req=?0` のような形は `Malformed("component")` である。
- `RequestView` が持つ target URI は、クライアントが要求を送った絶対 URI（RFC 9110 §7.1）で、`http` か `https`、authority があり、fragment（`#`）と user information（authority の `@`）を含まない。正規化せず、与えられたままを使う。違反は `Malformed("target uri")` である。

### `Content-Digest`（RFC 9530）

- `sha-256` だけを作り、照合する。`sha-512`、`Repr-Digest`、`Want-Content-Digest`、`Want-Repr-Digest` は扱わない（起票予定: C-resource-server-4）。
- 複数のヘッダーは `, ` でつないで 1 つの Dictionary として読む。Byte Sequence の Dictionary でなければ `Malformed("content-digest")`、`sha-256` のメンバーがなければ `UnsupportedDigest`、本文の SHA-256 と違えば `DigestMismatch` である。ヘッダーがなければ何もしない。
- 検証器は、`sha-256` のメンバーがあれば、署名に含まれていなくても本文と照合する。`sha-256` のメンバーがないときは、`content-digest` が署名に含まれていれば `UnsupportedDigest` で拒み、含まれていなければ無視する（RFC 9530 §2 は未知のアルゴリズムを無視してよいとする）。公開関数 `verify_content_digest` は署名に含まれるかを知らないので、`sha-256` がなければ常に `UnsupportedDigest` を返す。

### 検証の順序とエラー

`RequestVerifier::verify` が、上から順に確かめ、最初に当たった行のエラー（`SignatureError`）を返す。エラーの `Display` に、ヘッダーの値と署名値は含めない。

| # | 確かめること | 違反のエラー |
|---|---|---|
| 1 | `Signature-Input` と `Signature` の両方がある（複数行なら `, ` でつないで 1 つの Dictionary として読む） | `MissingSignature` |
| 2 | どちらも Dictionary として解析できる | `Malformed("signature-input")`、`Malformed("signature")` |
| 3 | 検証する署名のラベルを選ぶ。`with_label` があればそのラベルだけ。なければ、`with_tag` があるときは、メンバーが Inner List で `tag` パラメータが String でその値に等しいものだけ（形の誤ったメンバーは候補にしない）。どちらもなければ全ラベルが候補で、署名が 2 つ以上あるリクエストは拒む | 候補が 0 個: `MissingSignature`、2 個以上: `AmbiguousSignature` |
| 4 | そのラベルの `Signature-Input` のメンバーが Inner List で、要素がすべて String。`Signature` に同じラベルのメンバーがあり、Byte Sequence | `Malformed("signature-input")`、`Signature` にないとき `MissingSignature`、Byte Sequence でないとき `Malformed("signature")` |
| 5 | 各要素を識別子にする。パラメータと使える組み合わせは「署名の対象」のとおり | `Malformed("component")`、`UnsupportedComponent` |
| 6 | 同じ識別子が 2 回ない | `DuplicateComponent` |
| 7 | パラメータの型。`created`・`expires` は Integer、`nonce`・`alg`・`keyid`・`tag` は String。ほかのパラメータは無視する（署名ベースには入る） | `Malformed("signature parameters")` |
| 8 | `created` があり、今との差（前後どちらも）が `created_leeway` 以内。`expires` があれば `expires >= created` で、`now <= expires + created_leeway` | `created` がない、または範囲外: `InvalidTime`。値が時刻にできない、または `expires < created`: `Malformed("signature parameters")` |
| 9 | `with_tag` があれば `tag` がその値（3 で選んだ後なので、`with_label` で選んだときだけ意味がある） | `TagMismatch` |
| 10 | `with_required_component` の各要素が署名にある。`require_dpop_when_present` で `DPoP` ヘッダーがあれば `dpop` がある。`require_content_digest_with_body` で本文が空でなければ `content-digest` がある | `MissingComponent(<識別子>)` |
| 11 | `alg` があれば `ecdsa-p256-sha256` | `UnsupportedAlgorithm` |
| 12 | `Content-Digest` を本文と照合する（上の「`Content-Digest`」の規則） | `DigestMismatch`、`UnsupportedDigest`、`Malformed("content-digest")` |
| 13 | 署名ベースを組み立てる。署名したコンポーネントがメッセージにない | `ComponentNotFound` など |
| 14 | 鍵を選ぶ（下の「鍵の選び方」） | `UnknownKey`、`UnsupportedAlgorithm`、`Unavailable` |
| 15 | 署名が 64 バイトで、鍵で検証に通る | `InvalidSignature` |
| 16 | nonce のキャッシュがあり、`nonce` があれば、`check_and_record(client_id, nonce, created + created_leeway + 1 秒)` が `Ok(true)` | `Ok(false)`: `Replay`、`Err`: `Unavailable` |

- 検証器は、署名が 2 つ以上あるリクエスト（プロキシが足した別の署名など）を、`with_label` か `with_tag` がなければ `AmbiguousSignature` で拒む。そういう構成ではラベルかタグを設定する。
- `now` は秒未満を切り捨てた Unix 秒である。`created` が整数秒なので、窓の端ちょうどが小数秒で落ちないようにする。`created_leeway` は 1〜600 秒で、既定は 60 秒である。窓は過去にも未来にも同じ幅で効く。
- 16 の期限に 1 秒を足すのは、窓の端ちょうどの `created` で期限が今と等しくなり、記録されずに `Replay` になるのを避けるためである。`nonce` の記録は、署名の検証に通った後にだけ行う。
- `Unavailable` は、鍵の取得か nonce の記録が失敗したことを表す。層は 503 にする。

#### 鍵の選び方

1. `resolver.keys(client_id, KeyLookup::Cached)` を呼ぶ。`Ok(None)` は `UnknownKey`、`Err` は `Unavailable`。
2. `keyid` があれば、`Kid` として読み（読めなければ `UnknownKey`）、集合から引く。見つからなければ `KeyLookup::Refresh` で 1 回だけ取り直し、もう一度引く。それでもなければ `UnknownKey`。
3. `keyid` がなければ、集合の ES256 の鍵がちょうど 1 つならそれを使う。0 個か 2 個以上なら `UnknownKey`（取り直さない）。
4. 選んだ鍵が ES256 でなければ `UnsupportedAlgorithm`（`keyid` で RSA の鍵を指した場合）。

### FAPI 2.0 Http Signatures のプロファイル

- `RequestPolicy::new()` は RFC 9421 だけで、ラベルは任意（署名が 1 つのとき）、`tag` と必須のコンポーネントはなく、`created` の窓は 60 秒である。
- `RequestPolicy::fapi2()` は、ドラフトの §5.3.1.2 に沿って、`tag` が `fapi-2-request`、`@method`・`@target-uri`・`authorization` が必須、`DPoP` ヘッダーがあれば `dpop` が必須、本文があれば `content-digest` が必須、`created` の窓は 60 秒である。
- `ResponseSigner::fapi2` は、`tag` を `fapi-2-response` にし、リクエストの `signature` と `signature-input` も含める（§5.3.2.1）。`RequestSigner::fapi2` は `tag` を `fapi-2-request` にする。
- 行ごとの判定は準拠表の [RFC 9421](../../security/rfc9421.md#fapi-20-http-signatures) にある。プロファイルを設定したときだけ満たす行は `Met when configured` である。

### 鍵の解決

RS は、検証済みのアクセストークンの `client_id` の鍵を `ClientKeyResolver` に問い合わせる。`KeyLookup::Cached` はキャッシュでよい問い合わせ、`Refresh` は `keyid` がキャッシュになかったので取り直せるなら取り直す問い合わせである。知らないクライアントは `Ok(None)`、取得そのものの失敗だけが `Err` である。

AS は、クライアントの `jwks` と `jwks_uri` を `private_key_jwt` のために持つが、配信しない。RS には鍵の場所を教える必要がある。実装は 2 つ同梱する。

- `StaticClientKeys` は、運用者が設定した client_id ごとの JWK Set を返す。`lookup` は見ない。少数の既知のクライアントとテスト向けである。
- `JwksUriClientKeys` は、client_id から `jwks_uri` を返す関数を受け取り、JWK Set を取得してキャッシュする。AS のクライアント登録から鍵を引く実装は同梱しない（起票予定: C-resource-server-8）。

`JwksUriClientKeys::keys` の規則:

1. 関数が `None` を返す client_id は `Ok(None)` で、取得しない。URL が https か、ループバック（`localhost`、`127.0.0.1`、`[::1]`）の http でなければ `Err` である。
2. キャッシュの URL が今の URL と違えば、その要素を捨てる（クライアントの `jwks_uri` の変更）。
3. `Cached` で、鍵が `cache_ttl` 内なら、それを返す。
4. 最後の取得の試みから `min_refetch_interval` 内なら、`Cached` で期限が切れた場合も `Refresh` の場合も、取得しない。`cache_ttl` 内の鍵があればそれを、なければ空の JWK Set を返す（呼び出し側で `UnknownKey` になる）。取得の失敗が続く間、要求ごとに取りに行かないためである。
5. それ以外は取得する。200 の本文を JWK Set として読み、失敗（タイムアウト、200 以外、本文が上限を超える、JSON の誤り）は `Err` にする。取得の試みの時刻は成否によらず記録する。`cache_ttl` を過ぎた鍵は、取得に失敗しても使わない。

- 設定は `cache_ttl`（既定 3600 秒、1 秒以上）、`min_refetch_interval`（既定 60 秒、1 秒以上で `cache_ttl` 以下）、`http_timeout`（既定 5 秒）、`max_body_bytes`（既定 65536）、`max_clients`（既定 10 000）、`clock` で、範囲外は `ConfigError::OutOfRange` である。
- HTTP クライアントは `JwtVerifier` と同じ作法（リダイレクトしない、タイムアウト、`User-Agent`、本文の上限）である（[§4.5](README.md#45-jwt-の手元検証jwtverifier)）。
- 同じ client_id の取得が並んで走ることは許し、後に終わった方で上書きする。`JwtVerifier` の鍵の取得のような、重複の抑止はしない。
- 要素の数が `max_clients` に達したら、期限の切れた要素を捨て（最後の取得の試みから `min_refetch_interval` 内の要素は、期限が切れていても捨てない）、それでも空きがなければ最も古く取得した要素を捨ててから入れる。古さは鍵を取得した時刻で比べ、鍵のない要素は取得の試みの時刻で比べる。

### 秘密を出さない

署名鍵、署名値、`Authorization` と `DPoP` の値を、`Debug` とログに出さない。`SignatureError` の `Display` はヘッダーの値と署名値を含まない。`RequestView` の `Debug` はメソッド、target URI、ヘッダー名だけを、`ResponseSigner` と `RequestSigner` の `Debug` は `kid`、ラベル、`tag` だけを出す。

### 署名の作成

鍵は ES256 で `kid` を持つものだけを受ける（`UnsupportedKey`、`MissingKid`）。`keyid` はその `kid` である。ラベルの既定は `sig1`、`tag` は設定したときだけ付く。

応答（`ResponseSigner::sign`）が署名に含めるコンポーネントは、この順である。

1. `"@status"`
2. `"content-digest"`（本文が空でないとき）
3. `"@method";req`
4. `"@target-uri";req`
5. `"content-digest";req`（リクエストに `Content-Digest` ヘッダーがあるとき）
6. リクエストの署名を検証済みのとき、その署名のコンポーネントの各要素に `req` を足したもの（その順。1〜5 と等しいものは重ねない）
7. `"signature-input";req;key="<L>"` と `"signature";req;key="<L>"`（`with_request_signature(true)` で、検証済みのリクエストの署名があるとき。`<L>` はそのラベル）

パラメータは `created`（`Clock` の今の Unix 秒）、`keyid`、`tag` の順で、`alg`・`expires`・`nonce` は付けない。リクエスト（`RequestSigner::sign`）のコンポーネントは、`"@method"`、`"@target-uri"`、`"authorization"`（ヘッダーがあるとき）、`"dpop"`（同）、`"content-digest"`（本文が空でないとき）の順で、パラメータは `created`、`keyid`、`nonce`（与えたとき）、`tag` の順である。

- 6 は RFC 9421 §2.4 の SHOULD（リクエストの署名のコンポーネントをすべて署名する）による。7 は同じ節が NOT RECOMMENDED とするが、FAPI 2.0 Http Signatures §5.3.2.1 が求めるので、`ResponseSigner::fapi2` だけが既定で含める。
- `Content-Digest` は本文から作って設定する（ハンドラーが付けたものは置き換える）。本文が空なら、署名に入らない古いダイジェストを残さないよう、既存のものを取り除く。
- 既存の `Signature-Input` と `Signature` は Dictionary として読み、同じラベルがあれば `LabelInUse`、読めなければ `Malformed` にする。新しいメンバーを末尾に足し、1 行の正規の直列化で置き換える。失敗したときは、ヘッダーを変えない。
- 署名したコンポーネントがメッセージにない（検証済みの署名のラベルがリクエストのヘッダーにないなど）と `ComponentNotFound` である。

### 層

`HttpSignatureLayer` は、検証だけ、署名だけ、両方を設定できる。どちらも設定しなければ何もしない。

- `BearerLayer` の内側に置く。axum では `.layer(HttpSignatureLayer)` を先、`.layer(BearerLayer)` を後に書く。層は、`BearerLayer` が入れる `Authenticated` から、トークンの `client_id` と認証のスキームを読む。
- 署名の対象の target URI は、設定した `origin`（外から見えるオリジン。`DpopConfig` と同じ規則で、https かループバックの http、パスは空か `/`、query・fragment・userinfo なし）の末尾の `/` を除いた文字列に、リクエストの path と query（なければ `/`）をつないで作る。`Host` ヘッダーは使わない。
- 検証に成功したら、`VerifiedSignature` をリクエストの extension に入れ、読んだ本文を戻して内側を呼ぶ。ハンドラーは `Extension<VerifiedSignature>` で読める。
- 署名を設定していれば、内側を呼ぶ前にメソッド、target URI、リクエストのヘッダーの写しを取り、応答の本文を `max_body_bytes` まで読んで署名する。検証を設定していなければ、リクエストの署名は渡さない。検証だけを設定すると、応答に署名を付けない。
- 層自身が返す応答（下の表）には署名しない（起票予定: C-resource-server-7）。

| 場面 | 原因 | 応答 |
|---|---|---|
| リクエスト | 検証を設定していて、`Authenticated` がない（層の順序の誤り） | 500、本文なし、`Cache-Control: no-store`。`tracing::error!` に原因 |
| リクエスト | `Content-Length` が上限を超える、または読んだ本文が上限を超える | 413、本文なし。challenge も `Cache-Control` もない |
| リクエスト | 本文が読めない | 400、本文なし、`Cache-Control: no-store` |
| リクエスト | `SignatureError::Unavailable` | 503、本文なし、`Cache-Control: no-store`。`tracing::warn!` に原因 |
| リクエスト | ほかの `SignatureError`（`RequestView` を作れない target URI を含む） | 401、本文なし、下の `WWW-Authenticate`、`Cache-Control: no-store`。`tracing::debug!` に `SignatureError` の `Display` |
| 応答 | 本文が上限を超える、本文が読めない、署名に失敗した | 500、本文なし、`Cache-Control: no-store`。`tracing::error!` に原因。ハンドラーの応答は捨てる |

- 401 の `WWW-Authenticate` は、`Authenticated` の challenge で付ける。RFC 9110 §15.5.2 が 401 に challenge を求めるためである。トークンは有効なので `invalid_token` にせず、トークンがない場合と同じく `error` 属性を付けない。スキームは `Authenticated` のスキームに従う。
- 本文の上限 `max_body_bytes` は、リクエストと応答の両方に効き、既定は 1 MiB（1 048 576 バイト）である。上限を超えて読まない。
- 応答の署名は本文を全部読んでから行うので、SSE などの終わらない応答や上限を超える応答には使えない（500 になる）。そういうルートには層を付けない。
- `Content-Digest` は層が見た本文に対して作り、確かめる。圧縮と解凍の層（`CompressionLayer`、`RequestDecompressionLayer`）を、この層の外側に置かない。外側で圧縮すると、RFC 9530 の対象である、送る本文とずれる。

### 応答の鍵の公開

- クライアントは、RS が応答に署名する鍵を知る必要がある。FAPI 2.0 Http Signatures は、RS の鍵の公開方法もアルゴリズムも定めないので、次は komainu の選択である。アルゴリズムは `ecdsa-p256-sha256` で、署名の `keyid` は JWK Set の鍵の `kid` である。
- `ProtectedResourceMetadata::with_jwks_uri` が PRM の `jwks_uri`（RFC 9728 §2）を出す。https（ループバックだけ http）で、fragment と userinfo は不可、query は可で、違反は `ProtectedResourceMetadataError::InvalidJwksUri` である。PRM の JSON では `resource` と `authorization_servers` の後、`scopes_supported` の前に出し、設定しなければ出さない。
- `jwks_router(path, keys)` が、その URL のパスで `ResponseSigner::verifying_key()` の JWK Set を `Content-Type: application/jwk-set+json`、`Cache-Control: public, max-age=300`、`Access-Control-Allow-Origin: *` で返す。`BearerLayer` の外側でマージする。
- PRM の `jwks_uri` と `jwks_router` の `path` を合わせるのは利用者の責任で、層もメタデータも照合しない。
- PRM の `resource_signing_alg_values_supported` は使わない。RFC 9728 では JWS の `alg` を挙げるメンバーで、HTTP メッセージ署名には当たらない。

### やらないこと

- `ecdsa-p256-sha256` 以外のアルゴリズム（`rsa-pss-sha512`、`rsa-v1_5-sha256`、`hmac-sha256`、`ecdsa-p384-sha384`、`ed25519`。起票予定: C-resource-server-1）。
- `@query-param` コンポーネントと、パラメータ `tr`（トレーラー）（起票予定: C-resource-server-2）。署名に入っていれば `UnsupportedComponent` で拒む。
- `Accept-Signature`（RFC 9421 §5）による署名の要求と交渉（起票予定: C-resource-server-3）。
- `Content-Digest` の `sha-256` 以外、`Repr-Digest`、`Want-Content-Digest`、`Want-Repr-Digest`（起票予定: C-resource-server-4）。
- 応答の署名の検証（クライアント側の処理。起票予定: C-resource-server-5）。
- 署名値そのものを記録して、`nonce` なしの再送を防ぐこと。`created` の窓と任意の `nonce` の確認だけを行う（起票予定: C-resource-server-6）。
- 層自身が返す応答（401、413、400、500、503）への署名（起票予定: C-resource-server-7）。
- AS と同じプロセスで、AS のクライアント登録から鍵を引く `ClientKeyResolver`（起票予定: C-resource-server-8）。
- 適合テスト用の example `fapi_resource_server` での HTTP メッセージ署名（起票予定: C-resource-server-9）。
- PRM の `resource_signing_alg_values_supported`（上の「応答の鍵の公開」）。

## 設計判断の記録

### アルゴリズムは `ecdsa-p256-sha256` だけにする

- 決めたこと: `ecdsa-p256-sha256` だけを作り、検証する。`alg` が別の値なら `UnsupportedAlgorithm` にする。
- 理由: `komainu-jose` の ES256 の `sign_message` と `verify_message` が、RFC 9421 §3.3.4 と同じ 64 バイトの `r || s` を扱うので、新しい暗号の実装を書かずに済む。
- 却下した案: なし（ほかのアルゴリズムは[やらないこと](#やらないこと)）。
- 出どころ: #41、PR #281

### RFC 9421 の汎用の規則に、FAPI のプロファイルを重ねる

- 決めたこと: 検証の規則 `RequestPolicy` を、RFC 9421 だけの `new()` と、ドラフトの必須項目を足す `fapi2()` に分ける。署名側も `fapi2` の入口で `tag` などを決める。
- 理由: FAPI でなくても、リクエストの送り手と改ざんの有無を確かめたい、または応答に署名したい RS が使える。FAPI 2.0 Message Signing の Final には HTTP 署名の章がなく、ドラフトを必須項目の出どころにする。
- 却下した案: なし。
- 出どころ: #41、PR #281

### 署名値は記録せず、`created` の窓と任意の `nonce` で再送を防ぐ

- 決めたこと: `created` が今から `created_leeway`（既定 60 秒）以内にあることを確かめ、`nonce` があって `SignatureNonceCache` を設定したときだけ、同じ `(client_id, nonce)` の再利用を `Replay` で拒む。`nonce` のない署名は確認しない。窓は未来の方向にも同じ幅で効かせる。
- 理由: ドラフトが求めるのは、古すぎる `created` を拒めることだけである。komainu は未来の方向も同じ窓で確かめる。`nonce` を使わない署名は、窓の中なら同じリクエストを再送できる。再送を許せない署名者は、`nonce`（`RequestSigner::sign` が受け取る）とキャッシュを使い、`@method`、`@target-uri`、本文を署名する。記録の期限は窓の終わりまでである。
- 却下した案: 署名値そのものを記録する（[やらないこと](#やらないこと)）。
- 出どころ: #41、PR #281

### 応答の署名は、リクエストの署名のコンポーネントをすべて `req` で覆う

- 決めたこと: 署名付きのリクエストへの応答は、その署名のコンポーネントをすべて `req` で含める。リクエストの `signature` と `signature-input` を含めるかは `with_request_signature` で選び、`ResponseSigner::fapi2` だけが既定で含める。
- 理由: RFC 9421 §2.4 が前者を SHOULD、後者を NOT RECOMMENDED とする。FAPI 2.0 Http Signatures §5.3.2.1 は後者を求めるので、プロファイルでだけ含める。
- 却下した案: リクエストの `signature` と `signature-input` だけを含め、署名のコンポーネントは含めない（最初の設計。RFC 9421 §2.4 の SHOULD に合わせて替えた）。
- 出どころ: #41、PR #281

### `Content-Digest` は `sha-256` だけを扱い、署名に含まれない未知のアルゴリズムは無視する

- 決めたこと: 作成も照合も `sha-256` だけにする。`sha-256` のメンバーがあれば署名に含まれていなくても照合し、ないときは署名に含まれる場合だけ拒む。
- 理由: RFC 9530 §2 が、未知のアルゴリズムを無視してよいとする。
- 却下した案: なし。
- 出どころ: #41、PR #281

### Structured Field の処理は `sfv` クレートに任せる

- 決めたこと: `Signature-Input`、`Signature`、`Content-Digest` の解析と作成、署名ベースの `@signature-params` と `sf` の値の直列化を `sfv` で行う。Byte Sequence の base64 の符号化も `sfv` が行うので、`base64` クレートは使わない。
- 理由: RFC 9651 の Dictionary、Inner List、パラメータ、Byte Sequence の解析と、正規の直列化がそろっている。署名ベースは正規の直列化に依存する。
- 却下した案: 必要な部分だけを自前で書く（依存は増えないが、解析と直列化のテストをすべて書くことになる）、`base64` クレート。
- 出どころ: #41、PR #281

### 検証失敗の 401 は、`error` 属性のない challenge で返す

- 決めたこと: 層が署名の検証に失敗したリクエストに返す 401 は、`BearerLayer` と同じ challenge を付け、トークンがない場合と同じ形（`error` 属性なし）にする。
- 理由: RFC 9110 §15.5.2 は 401 に challenge を求める。トークンは有効なので `invalid_token` にしない。
- 却下した案: なし。
- 出どころ: #41、PR #281

### クライアントの鍵の取得は、失敗しても要求ごとに取りに行かない

- 決めたこと: `JwksUriClientKeys` は、最後の取得の試みから `min_refetch_interval` 内なら、成否によらず取得しない。`cache_ttl` を過ぎた鍵は、取得に失敗しても使わない。
- 理由: 取得の失敗が続く間に、要求ごとに取りに行かないため。期限切れの鍵を使い続けない方針は `JwtVerifier` と同じである（[resource-server の判断](README.md#jwt-検証は-komainu-jose-と-reqwest-で作り鍵を遅延して取る)）。
- 却下した案: なし。
- 出どころ: #41、PR #281

### 再送防止の記憶は、DPoP と同じ振る舞いにする

- 決めたこと: `InMemorySignatureNonceCache` は `InMemoryDpopReplayCache` と同じく、呼ぶたびに期限切れを掃除し、上限（既定 100 000 件）に達して空きがなければ失敗させる（層は 503）。2 つの型は、`(String, String)` を期限まで覚える非公開の `replay` を共有する。共有ストアが要る複数台構成の利用者は、`SignatureNonceCache` を実装する。`InMemorySignatureNonceCache` は期限を実時間で見るので、`RequestVerifier::with_clock` で時計を差し替えると、正しい署名が `Replay` になりうる。
- 理由: 古い記録を追い出すと再送防止が弱まる（[resource-server の判断](README.md#dpop-の再送防止を-trait-にしメモリ内の実装を同梱する)）。
- 却下した案: `SignatureNonceCache` と `DpopReplayCache` を 1 つの trait にまとめる（理由は [library](../library/README.md#同じ処理は-1-つにし公開の-trait-は統合しない)）。
- 出どころ: #41、PR #281、#288、PR #291
