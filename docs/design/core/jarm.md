# 署名した認可応答（JARM）

- 最終更新: 2026-12-20
- 関連仕様: [JARM（Final）](https://openid.net/specs/oauth-v2-jarm-final.html)、[FAPI 2.0 Message Signing](https://openid.net/specs/fapi-message-signing-2_0-final.html) §5.4（署名した認可応答）と §5.3.3（`response_modes`）、[RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)（認可応答の `iss`）
- 関連 crate: `komainu-domain`、`komainu-application`、`komainu-http`、`komainu-adapter-postgres`、`komainu-testkit`、`komainu-server`
- 関連する設計書: [core](README.md)（認可応答の `iss` は [§4.21](README.md#認可応答の-iss)）、[JAR](jar.md)、[PAR](par.md)、[JARM の準拠表](../../security/jarm.md)、[metadata §4.2](../metadata/README.md#42-メンバーと出どころ)、[keys §4.5](../keys/README.md#45-署名器のキャッシュ)、[clients の FAPI モード](../clients/fapi2.md)

`/authorize` の認可応答（コードの応答とエラーの応答）を、`response_mode=jwt` のとき AS の署名鍵で署名した JWT にして、`response` パラメータ 1 つで返す（JARM §2.1、§2.3.1、§2.3.4）。`response_type` は `code` だけなので、`jwt` は `query.jwt` と同じである。FAPI 2.0 Message Signing の認可応答の署名（否認防止 NR3）に使い、FAPI でないクライアントも使える。クライアントごとに、署名のアルゴリズム `authorization_signed_response_alg` と、使える response mode の一覧 `response_modes` を持つ。暗号化した応答は扱わない。

## 振る舞いの決定

### 署名した応答

- 署名した応答の `Location` は、komainu が付けるクエリのパラメータが `response` だけである（登録した `redirect_uri` がもともと持つクエリは残る）。FAPI 2.0 Message Signing §5.4.1 の NOTE に従い、RFC 9207 の `iss` はクエリに置かず、JWT の中だけに入れる。
- JWT のヘッダーは、クライアントの `authorization_signed_response_alg` の `alg` と、AS の鍵の `kid` を持つ（`typ` は付けない）。クレームは `iss`（issuer）、`aud`（`client_id`。単一の文字列）、`exp`（応答の時刻の 5 分後。JARM §2.1 の 10 分以内の推奨に従う）と、応答のパラメータすべてである。成功は `code` と（あれば）`state`、エラーは `error`、`error_description`、（あれば）`state` で、`state` を送らなければ入れない。
- 署名するのは、認可コードの応答、`/authorize` が返すリダイレクトのすべてのエラー、同意の拒否（`access_denied`）、ログイン後に返す保留したエラー、未確認クライアントの確認を経て返すエラーである。署名したエラーの JWT も `code` を持たない。
- `client_id` や `redirect_uri` が信用できずにリダイレクトしないエラー（画面で示すもの）は署名しない。
- 署名したあとの暗号化（Nested JWT）はしない。

### `response_mode` の検証

- `response_mode` は `/authorize`（クエリと POST の本文）、`/par` の本文、リクエストオブジェクトのクレーム（[JAR](jar.md#クレームから認可要求へ)）から読む。`/par` が受けた値は保存したパラメータに入り、`request_uri` の `/authorize` で同じ検査をもう一度通る。
- 値は `query`（省略時）、`query.jwt`、`jwt` である。次の検査を、`signed request object is required` の検査の直後、`response_type` の検査の前に行い、失敗は `invalid_request` である（`/par` では `400` の JSON で、届け方は関係しない）。

  | 場面 | `error_description` |
  |---|---|
  | `response_mode` が 2 個以上（既存の重複の検査） | `a parameter appears more than once` |
  | 3 つ以外の値（`fragment`、`form_post`、`fragment.jwt`、`form_post.jwt`、未知の値） | `response_mode is not supported` |
  | `jwt`・`query.jwt` で、署名できない（署名が無効、またはクライアントのアルゴリズムが有効でない） | `response_mode jwt is not available`（署名せずに返す） |
  | クライアントの `response_modes` が求めたモードを許さない | `response_mode is not allowed for this client` |

- エラーを署名して返すかどうか（届け方）は、`redirect_uri` を解決した後、`state` の検査の前に決める。署名できる（署名が有効で、クライアントのアルゴリズムが有効）うえで、`jwt` か `query.jwt` を求めていてクライアントがそれを許す、または、`query` を求めた（不明な値や重複を含む）が、そのクライアントが JARM を必須にしている、のどちらかのとき署名する。`response_modes` が JWT を許さないクライアントには、`jwt` を求められても署名しない（受け付けると宣言していない形で返さない）。JARM を必須にしたクライアントには、`query` を求められても、エラーをクライアントが検証できる形で返す。`state is malformed` のエラーも同じ届け方で、JWT に `state` を入れない。
- 届け方は、認可要求と保留したエラーに保存する（`signed_response`）。ログインや確認の後に返すときも、受け付けたときの届け方で返す。受け付けから応答までに `[signing]` が変わると（再起動を伴う）、署名しようとして失敗することがある（下の署名の失敗）。受け入れる。

### クライアントの属性

- `response_modes`（FAPI 2.0 Message Signing §5.3.3）: `query`、`query.jwt`、`jwt` の一覧で、省略すると、サーバーが対応するどのモードも使える。空にできず、重複を含められない。`jwt` と `query.jwt` は同じものとして扱い、どちらを書いても `jwt` も `query.jwt` も許す。`query` を含まない一覧は、JARM を必須にする（すべての応答を署名する）。
- `authorization_signed_response_alg`: `ES256` か `RS256`（JARM §3。`none` は不可）。省いたときの既定は、DCR と CIMD（クライアントが自分でメタデータを書く入口）では JARM の既定の `RS256`、FAPI モードなら `ES256` である。管理 CLI の `client create` は komainu 独自の入口なので、`[signing].algorithms` の既定 `["ES256"]` に合わせて `ES256` にする。値は常に保存する。FAPI モードのクライアントは `ES256` だけで（`RS256` は不変条件の違反。FAPI モードを付ける更新でアルゴリズムを省くと `ES256` になる）、`response_modes` とは連動しない。
- 既定の `[signing]` のまま、DCR で `response_modes` に `jwt` を書いて `authorization_signed_response_alg` を省いた登録は、`RS256` が有効でないので拒まれる。受け入れる。`ES256` を明示すればよい。
- **署名できない設定の登録・更新を拒む**。`response_modes` に `jwt` か `query.jwt` があり、署名が無効か、クライアントのアルゴリズムが `[signing].algorithms` にないとき、CLI は終了コード 2（`authorization response signing algorithm is not enabled: ES256`）、DCR は `400 invalid_client_metadata`、CIMD は取り込みの失敗になる。JWT を宣言しないクライアントは検査しない。
- **起動時の警告**。保存済みのクライアントのうち、JWT を宣言していて、アルゴリズムが有効でないものごとに、`komainu serve` が `client_id` とアルゴリズムを添えた警告を出す（設定の後からの変更で、要求時に失敗するため）。検査に失敗しても起動は続ける。
- 入口は、管理 CLI の `client create --response-mode <query|query.jwt|jwt>`（繰り返し可）と `--authorization-signed-response-alg`、`client update` の `--response-mode`、`--clear-response-modes`、`--authorization-signed-response-alg`、DCR と CIMD の同名のメンバーである。`client show`（テキストと JSON）は両方を常に出す（`response_modes` が未設定ならテキストは空、JSON は `null`）。DCR の応答は `authorization_signed_response_alg` を常に、`response_modes` を設定したときだけ出す。

### 署名の失敗

- 署名はストアへの書き込みをコミットする前に行う。署名に失敗したら、コード、同意、要求の状態の変更、保留したエラーの削除を、何もコミットしない。署名の鍵は、作業単位を開く前に取り出しておく（署名器のキャッシュが古いと、ストアの接続を開くため。アクセストークンの署名と同じ。[keys §4.5](../keys/README.md#45-署名器のキャッシュ)）。
- 失敗の原因は、署名が無効、アルゴリズムが有効でない、有効な鍵がない、鍵の取り出しでのストアの失敗、署名そのものの失敗である。`AuthorizeError::ResponseSigning` になり、`/authorize` は 500 のエラー画面を出す。リダイレクトはしない。
- 例外として、ログイン済みで即リダイレクトするエラー（`authorization.pkce_challenge_reused` など、呼び出し側の監査イベントを持つもの）は、署名に失敗しても監査をコミットしてから `ResponseSigning` を返す。

### AS メタデータ

- `response_modes_supported` は、署名が無効なら `["query"]`、有効なら `["query", "query.jwt", "jwt"]` である。`authorization_signing_alg_values_supported` は `[signing].algorithms` の順で、署名が無効なら出さない。どちらも `signed_metadata` に入る。拡張が足そうとしたときは `RESERVED_METADATA_MEMBERS` の検査で拒まれる（[metadata §4.2](../metadata/README.md#42-メンバーと出どころ)）。

### やらないこと

- 暗号化した応答（JARM §2.2 の Nested JWT）と、`authorization_encrypted_response_*`、`authorization_encryption_*_values_supported`（起票予定: C-core-5）。
- `fragment`、`form_post`、`fragment.jwt`、`form_post.jwt`。`response_type` は `code` だけなので要らず、`invalid_request` で拒む。OpenID Connect の応答モードとして扱う場合は #42 で決める。
- サーバー全体で JARM を必須にする設定。必須にするのはクライアントの `response_modes` だけである（起票予定: C-core-6）。
- `security_profile = "fapi2"` と `response_modes` の連動。FAPI 2.0 の Security Profile と Message Signing は別のプロファイルで、FAPI モードは `authorization_signed_response_alg` を `ES256` に固定するだけである（[JAR](jar.md#やらないこと)と同じ方針）。
- 画面で示すエラーの署名（上のとおり、リダイレクトしないので署名先がない）。

## 設計判断の記録

### エラーも署名し、届け方を `redirect_uri` の解決の直後に決める

- 決めたこと: 署名した応答は、コードだけでなくエラーも署名する。届け方は、`redirect_uri` を解決した後、`state` などほかの検査より前に決める。JARM を必須にしたクライアントには、`query` を求められても署名して返し、JWT を許さないクライアントには、`jwt` を求められても署名しない。
- 理由: クライアントが応答を検証できる形にそろえる（JARM §2.1、FAPI 2.0 Message Signing §5.4.1）。届け方を決める前にエラーになる検査（`state` の誤りなど）でも、同じ形で返せる。
- 却下した案: なし。
- 出どころ: #41、PR #280

### 署名の可否を要求の時点と登録の時点の両方で見る

- 決めたこと: 署名できない設定は、登録と更新で拒み（クライアントが JWT を宣言しているときだけ）、保存済みのものは起動時に警告し、要求の時点でも `jwt` を拒むか署名の失敗にする。
- 理由: 登録の検査だけでは、`[signing]` を後から変えたときに合わなくなるクライアントを防げない。要求の検査だけでは、署名できないクライアントを登録できてしまう。
- 却下した案: なし。
- 出どころ: #41、PR #280

### 署名はコミットの前に行い、鍵は作業単位の前に取り出す

- 決めたこと: 署名の鍵はストアの作業単位を開く前に取り出し、署名は書き込みをコミットする前に、ストアに触れない形で行う。失敗したら何もコミットしない。
- 理由: 署名器のキャッシュが古いとストアの接続を開くので、作業単位の中では呼べない。署名に失敗したのに、コードや同意だけが保存されると、クライアントが受け取れないコードが残る。
- 却下した案: なし。
- 出どころ: #41、PR #280

### 届け方を認可要求と保留したエラーに保存する

- 決めたこと: 署名して返すかどうかを、認可要求と保留したエラーの行に保存する。
- 理由: ログインや確認の後に返すとき、受け付けたときの検証の結果（クライアントが `jwt` を求めていたか）で返せる。
- 却下した案: なし。
- 出どころ: #41、PR #280

### `authorization_signed_response_alg` の既定を入口ごとに分け、常に保存する

- 決めたこと: DCR と CIMD は JARM の既定の `RS256`（FAPI モードは `ES256`）、管理 CLI は `ES256` を既定にし、値は常に保存する。既存の DCR・CIMD のクライアントの行は、メタデータを省いて登録し直したときと同じ `RS256`（FAPI モードは `ES256`）にそろえる。
- 理由: JARM §3 の既定はメタデータを省いたときの規定で、CLI は komainu 独自の入口なので、`[signing].algorithms` の既定に合わせる（`--introspection-signed-response-alg` と同じ）。既存の行をそろえておくと、RFC 7592 の更新や CIMD の再取得で、内容が変わったと見なされない。
- 却下した案: なし。
- 出どころ: #41、PR #280

### 署名した応答の `iss` を JWT の中だけに置く

- 決めたこと: 署名した応答では、RFC 9207 の `iss` をクエリに置かず、JWT の `iss` クレームだけにする。
- 理由: FAPI 2.0 Message Signing §5.4.1 の NOTE に従う。
- 却下した案: なし。
- 出どころ: #41、PR #280
