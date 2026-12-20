# FAPI モード（FAPI 2.0 Security Profile）

- 最終更新: 2026-12-20
- 関連仕様: [FAPI 2.0 Security Profile（Final）](https://openid.net/specs/fapi-security-profile-2_0-final.html) §5.3.2、§5.4、[RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)（DPoP）、[RFC 8705](https://www.rfc-editor.org/rfc/rfc8705)（mTLS）、[RFC 9126](https://www.rfc-editor.org/rfc/rfc9126)（PAR）、[RFC 7523](https://www.rfc-editor.org/rfc/rfc7523)（JWT アサーション）、[OpenID4VC HAIP 1.0](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html) §4
- 関連 crate: `komainu-domain`、`komainu-application`、`komainu-adapter-postgres`、`komainu-server`、`komainu`
- 関連する設計書: [clients](README.md)、[mTLS クライアント認証](mtls.md)、[core の PAR](../core/par.md)、[core の JAR](../core/jar.md)、[core の JARM](../core/jarm.md)、[tokens §4.11 DPoP](../tokens/README.md#411-dpoprfc-9449)、[FAPI 2.0 Security Profile の準拠表](../../security/fapi2-security-profile.md)、[HAIP の準拠表](../../security/haip.md)、[conformance の FAPI 2.0 の環境](../conformance/fapi2.md)、[tokens の証明書に結び付いたアクセストークン](../tokens/mtls.md)

FAPI 2.0 Security Profile の認可サーバーの制約を、クライアントの属性 `security_profile = "fapi2"` でまとめてかける。制約がかかるかはクライアントごとに決まり、同じサーバーに FAPI のクライアントと、HAIP の Wallet、MCP の公開クライアントが同居できる。属性のないクライアントの振る舞いは変わらない（ただし Wallet は PAR で `redirect_uri` が必須になる）。FAPI 2.0 の要件ごとの対応状況は準拠表が持ち、ここは制約の設計と理由を書く。

## 振る舞いの決定

### 単位と属性

- `security_profile` は `"fapi2"` だけを受ける（大文字小文字を区別する）。ほかの文字列は不正な値である。クライアントにないとき（`None`）は制約がない。
- 付ける入口は 3 つある。管理 CLI（`client create --security-profile fapi2`、`client update --security-profile fapi2|none`）、動的クライアント登録（DCR。クライアントメタデータの `security_profile`。software statement のクレームにも書ける）、Client ID Metadata Document（CIMD。文書の同名のメンバー）である。DCR の応答には、付いていれば `security_profile` を返す。保存は `clients.security_profile`（`NULL` は制約なし）である。
- AS メタデータ（RFC 8414）は変えない。メタデータはサーバー全体で受け付けるものを示すので、FAPI のクライアントにだけ狭くなることはここと準拠表の `### Per-client profile` に書く。
- 一度付けた属性は、クライアント自身（DCR の RFC 7592 の更新、CIMD の文書の再取得）では外せない。更新で `security_profile` を省くか別の値にすると、DCR は `400 invalid_client_metadata`（`error_description` は `invalid security_profile: cannot be removed`）、CIMD は `InvalidDocument` である。外せるのは運用者の管理 CLI（`update --security-profile none`）だけである。ただし CIMD のクライアントは管理の更新を受け付けないので、運用者も CLI では外せない。使うのをやめるには削除する（論理削除で、cleanup が `cleanup.grace_secs` の後に行を消すまで同じ URL は使えない。消えた後は文書から取り込み直し、文書に `security_profile` がなければ FAPI でないクライアントになる）。文書から外すと、再取得のたびに `InvalidDocument` になって使えなくなるだけで、属性は残る。
- 外したとき、登録時に書き込んだ値（DPoP、PAR、署名アルゴリズム）はそのまま残る。

### 制約の一覧

登録時の違反は、入口ごとに次のように返る。CLI は終了コード 2 と `invalid input: client invariant violated: …` などのメッセージ、DCR は `400 invalid_client_metadata`（`error_description` に最初の違反 1 つ）、CIMD は `InvalidDocument`（既存の文書の検証の失敗と同じ扱いで、`/authorize`・`/par`・`/token` の応答もその扱いのまま）である。不変条件の検査は、表の認証方式から認可応答の署名までの 6 行をこの順に行い、最初の違反だけを返す。

| 何に | どの値で | いつ | 違反したとき |
|---|---|---|---|
| 認証方式（FAPI §5.3.2.1-3、-6） | 機密クライアントの `private_key_jwt`、`tls_client_auth`、`self_signed_tls_client_auth`。CIMD は `private_key_jwt` だけ。公開クライアントは認証方式が `none` なので、この検査で拒まれる | 登録・更新と、要求ごと（`/token`、`/par`、`/revoke`、`/introspect`） | 登録時は上の返り方。要求時に認証が通らなければ `401 invalid_client` |
| 送信者制約（§5.3.2.1-4、-5） | `dpop_bound_access_tokens` と `tls_client_certificate_bound_access_tokens` の少なくとも一方が真 | 登録・更新と、`/token`（DPoP が必須のとき Proof がなければ `400 invalid_dpop_proof`。証明書だけを必須にしたクライアントが証明書も Proof も送らなければ `400 invalid_request`。→ [tokens の証明書に結び付いたアクセストークン](../tokens/mtls.md#結び付けの決定)） | 両方が偽なら登録時の違反 |
| PAR の必須（§5.3.2.2-3） | `require_pushed_authorization_requests` が真 | 登録・更新と、`/authorize`（`request_uri` のない要求は `invalid_request`） | 偽なら登録時の違反 |
| アクセストークンの署名（§5.4.1-1.2） | `access_token_signing_alg` は `ES256`（形式が opaque でも） | 登録・更新 | `RS256` の明示は登録時の違反 |
| Introspection 応答の署名 | `introspection_signed_response_alg` は `ES256` | 登録・更新 | 同上 |
| 認可応答の署名（JARM） | `authorization_signed_response_alg` は `ES256` | 登録・更新 | 同上 |
| 署名鍵の有効化 | 形式が JWT なら、`signing.algorithms` に `ES256` がある | 登録・更新 | `AdminError::AccessTokenAlgorithmNotEnabled`。CLI は終了コード 2、DCR は `400 invalid_client_metadata`（`access token signing algorithm is not enabled: ES256`）、CIMD は `InvalidDocument`。opaque 形式にはこの検査をかけない |
| software statement の署名（DCR） | JWS の `alg` は `ES256`（結果が `fapi2` のとき） | DCR の登録・更新 | `400 invalid_software_statement`。監査 `client_registration.rejected` の reason は `software_statement_invalid` |
| クライアントアサーションの署名（§5.4.1-1.2） | JWS の `alg` は `ES256`。鍵を取る前に読んで確かめる | 要求ごと | `401 invalid_client`、監査 `client_authentication.failed` の reason `algorithm_not_allowed`（ヘッダーが読めなければ `malformed`） |
| クライアントアサーションの `aud`（§5.3.2.1-8） | issuer の文字列だけ。エンドポイントの URL、配列（issuer だけを入れたものも）、mTLS の別名の URL は受けない | 要求ごと | `401 invalid_client`、reason `audience` |
| jwt-bearer のアサーションの署名 | JWS の `alg` は `ES256`（グラントを使うクライアントが `fapi2` のとき）。`aud` の規則は変えない（FAPI の §5.3.2.1-8 はクライアント認証のアサーションの規定） | `/token` | `400 invalid_grant`、監査 `assertion.rejected` の reason `algorithm_not_allowed` |
| DPoP の Proof の署名 | Proof の鍵の `alg` は `ES256` | `/token`、`/par`（クライアント認証の後） | `400 invalid_dpop_proof` |
| DPoP の Proof の `iat`（§5.3.2.1-13） | 許容幅は `dpop.iat_leeway_secs` を 10〜60 秒に収めた値 | `/token`、`/par`（クライアント認証の後） | `400 invalid_dpop_proof` |
| リクエストオブジェクトの署名（FAPI Message Signing） | `request` の JWS の `alg` は `ES256` | `/par` | `400 invalid_request_object`（[core の JAR](../core/jar.md#検証の順序とエラー)） |
| 認可コードの有効期間（§5.3.2.1-11） | `min(oauth.authorization_code_ttl_secs, 60)` 秒 | 発行のとき | 期限を過ぎたコードは `invalid_grant` |
| `request_uri` の有効期間（§5.3.2.2-12） | `expires_in` と有効期間は `min(oauth.pushed_authorization_request_ttl_secs, 599)` 秒 | `/par` | なし（短くして返す） |
| PAR の `redirect_uri`（§5.3.2.2-6） | `redirect_uri` が必須。Wallet（`attest_jwt_client_auth`、`attest_jwt_client_auth_dpop`）のクライアントにも同じ | `/par` | `400 invalid_request`（`redirect_uri is required for this client`） |
| リダイレクト URI（§5.3.2.2-8） | 機密クライアントの既存の規則（`https` だけ）のまま | 登録 | 既存の規則のとおり |

- `redirect_uri` が必須でない属性のない `private_key_jwt` のクライアントは、登録が 1 つなら省略できる既存の規則のままである。
- リフレッシュトークンは、FAPI のクライアントが機密クライアントなので、既存の規則（認証方式が `none` でないクライアントのトークンはローテーションしない）で §5.3.2.1-9 を満たす。
- 登録時の検査を通った値でも、サーバーの設定の変更（`oauth.disabled_auth_methods`、`signing.algorithms` など）に追従するため、認証方式と署名は要求ごとに確かめる。
- RS256 の拒否は、FAPI のクライアントにかかわる JWT（クライアントアサーション、jwt-bearer のアサーション、DPoP の Proof、software statement、リクエストオブジェクト、アクセストークン、Introspection 応答、認可応答）に及ぶ。

### 送信者制約の既定

FAPI のクライアントは DPoP か証明書のどちらか（両方でもよい）で送信者制約をかける。省略した値は、認証方式が `tls_client_auth` か `self_signed_tls_client_auth` なら証明書、それ以外なら DPoP になる（結び付けの決定は [tokens の証明書に結び付いたアクセストークン](../tokens/mtls.md#結び付けの決定)、登録の入口は[登録](../tokens/mtls.md#登録)）。

| `dpop_bound_access_tokens` | `tls_client_certificate_bound_access_tokens` | 結果（DPoP、証明書） |
|---|---|---|
| 省略 | 省略 | 既定（mTLS の方式は偽と真、それ以外は真と偽） |
| 真 | 省略 | 真、偽 |
| 省略 | 真 | 偽、真 |
| 偽 | 省略 | 偽、既定の証明書の値 |
| 省略 | 偽 | 既定の DPoP の値、偽 |
| 指定 | 指定 | 指定のまま |

結果が両方とも偽になる登録は、上の表の送信者制約の違反で拒む。CIMD は証明書の結び付けのメンバーを `client_cert` が偽のとき読まず、省略として扱う。`fapi2` の文書で証明書のメンバーだけが真なら、DPoP が必須になる。

### 入口ごとの既定値と正規化

`fapi2` を付けた登録・更新では、省略された項目に FAPI の値を書き込む。読み替えはしない。保存する値と、要求時に読む値は同じである。

- **CLI の `create`**: `--auth-method` を省けば、`--type` によらず `private_key_jwt`（`--type public` と一緒なら不変条件の違反で終了コード 2）。`--access-token-signing-alg`、`--introspection-signed-response-alg`、`--authorization-signed-response-alg` を省けば `ES256`（`fapi2` でなければ、それぞれ `RS256`、`ES256`、`ES256`）。`--require-pushed-authorization-requests` は値を取らないフラグで、`fapi2` なら常に真である。鍵の要否の検査は、既定値を決めた後の認証方式で行う。明示の違反（`--auth-method client_secret_basic`、`--type public`、`RS256` の明示など）は CLI では弾かず、不変条件の違反として終了コード 2 になる。
- **CLI の `update`**: 更新後の `security_profile` が `fapi2` のとき、省略された PAR と 3 つの署名アルゴリズムには、保存済みの値ではなく FAPI の値を書き込む。送信者制約は、保存済みの 2 つが両方とも偽（`fapi2` を付けたばかりのクライアント）のときだけ、更新後の認証方式を使って上の表で決める。認証方式は書き換えず、省略なら保存済みの値で判定する。`none` で外したときは何も書き換えない。
- **DCR の登録**: `token_endpoint_auth_method` を省けば `private_key_jwt`（`fapi2` でなければ `client_secret_basic`）。`private_key_jwt` で `jwks`・`jwks_uri` がなければ既存の検査で違反になる。アクセストークンと Introspection 応答の署名アルゴリズムは、クライアントがメタデータで送れない値なので、登録ポリシー（`registration.access_token_signing_alg`）によらず `ES256` にする。`authorization_signed_response_alg` はクライアントが送れる値で、省略したときだけ `ES256` になり、`RS256` を明示すると不変条件の違反（`400 invalid_client_metadata`）である。PAR は省略なら真である。
- **CIMD**: 認証方式のメンバーが `token_endpoint_auth_method` と `token_endpoint_auth_methods_supported` の両方ともなければ、CIMD の規則どおり `none` とみなして `InvalidDocument` にする（`private_key_jwt` を補わない）。どちらかがあれば、候補に `private_key_jwt` があればそれを選び、なければ `InvalidDocument`（`none` は選ばない）。アクセストークンと Introspection 応答の署名アルゴリズムは、ポリシー（`client_metadata_document.access_token_signing_alg`）によらず `ES256` である。`authorization_signed_response_alg` は文書に書け、省略したときだけ `ES256` になり、`RS256` を明示すると不変条件の違反（`InvalidDocument`）である。PAR は省略なら真である。

### やらないこと

- Wallet Attestation の PoP の署名アルゴリズムへの制約。HAIP §4 がクライアント認証を置き換えるので、FAPI モードの対象外である。
- OpenID Connect（§5.3.2.2-14 の `nonce`、§5.3.2.3）。ID Token を発行しない（OIDC は M4 の #34、#42）。
- サーバー全体で `fapi2` を強制する設定と、DCR のクライアントに `fapi2` を強制する登録ポリシー（起票予定: C-clients-1）。
- PS256 と EdDSA の署名（起票予定: C-clients-2）。ES256 だけで §5.4.1 を満たす。
- 認可サーバー以外の要件（クライアント §5.3.3、リソースサーバー §5.3.4）。準拠表の末尾の 1 行にまとめてある。

## 設計判断の記録

### FAPI モードはクライアント単位にする

- 決めたこと: 制約はクライアントの属性 `security_profile` で有効にし、そのクライアントの要求にだけかける。
- 理由: 1 つの komainu に、FAPI のクライアント、HAIP の Wallet（`attest_jwt_client_auth`。HAIP §4.4.1 が FAPI のクライアント認証を置き換える）、MCP の公開クライアントが同居できる。サーバー全体の切り替えでは、後の 2 つが使えなくなる。FAPI の制約の多くは、すでにクライアントの属性（`dpop_bound_access_tokens`、`require_pushed_authorization_requests`、`token_endpoint_auth_method`）で表せる。FAPI モードは、それらをまとめて、外せない形でかける。運用者は 1 つのクライアントに `fapi2` を付けるだけでよく、外し忘れや設定のずれが起きない。
- 却下した案: サーバー全体の 1 つのスイッチ（上の同居ができない）。サーバー全体の既定値とクライアント単位の上書きの両方（組み合わせが増え、検査と文書が重くなる。必要になったら、登録ポリシーで「DCR のクライアントに `fapi2` を強制する」設定を足せば足りる）。
- 出どころ: #40、PR #272、PR #276

### 一度付けたら、クライアント自身では外せない

- 決めたこと: DCR の更新と CIMD の再取得では外せず、外せるのは運用者の管理 CLI だけにする。CIMD のクライアントは管理の更新を受け付けないので、運用者の CLI でも外せない。
- 理由: FAPI モードは、FAPI の制約をまとめて、外せない形でかけるものである（[クライアント単位にする](#fapi-モードはクライアント単位にする)判断）。CIMD のクライアントを CLI で変えられないのは、既存の規則（CIMD の文書の内容は文書が決める）による。
- 却下した案: なし。
- 出どころ: #40、PR #272、PR #276

### 署名は ES256 だけにし、RS256 を FAPI にかかわるすべての JWT で拒む

- 決めたこと: FAPI のクライアントの署名は ES256 だけにする。クライアントアサーション、jwt-bearer のアサーション、DPoP の Proof、software statement に RS256 を使うと拒む。アサーションの拒否の reason は `algorithm_not_allowed` とする。
- 理由: FAPI は「PS256、ES256、EdDSA を使う」と定め、ES256 だけでも満たす（§5.4.1-1.2）。jwt-bearer のアサーションと software statement にも及ぼすのは、FAPI のクライアントにかかわる JWT に RS256 を残さないためである。
- 却下した案: PS256 と EdDSA の追加（要望があれば別の Issue にする）。クライアントアサーションと DPoP の Proof だけに限る（jwt-bearer と software statement に RS256 が残る）。
- 出どころ: #40、#268、PR #276

### 許容幅を 2 段で確かめる

- 決めたこと: DPoP の Proof の `iat` を、認証の前と後の 2 段で確かめる。認証の前は、クライアントがまだ分からないので、`max(dpop.iat_leeway_secs, 10 秒)` で検証し、`jti` の記録の期限は `iat` にこの幅を足した時刻にする。認証の後に、認証したクライアントの幅（`fapi2` なら 10〜60 秒に収めた値、それ以外は `dpop.iat_leeway_secs`）で確かめ直し、`fapi2` なら Proof の `alg` も確かめる。
- 理由: Proof は、クライアントを特定するクライアント認証より前に検証される。FAPI のクライアントの許容幅は、クライアントが分かってからでないと決まらない。
- 却下した案: なし。
- 影響: `dpop.iat_leeway_secs` が 10 未満のサーバーで、FAPI でないクライアントの `iat` が許容幅の外・10 秒以内の Proof は、認証の前ではなく認証の後に `400 invalid_dpop_proof` になる（認証に失敗すれば `401 invalid_client`）。その `jti` は記録される。
- 出どころ: #40、PR #276

### 有効期間と許容幅の上限は、サーバー全体の設定を変えずにクライアントにかける

- 決めたこと: 認可コードと `request_uri` の有効期間、DPoP の `iat` の許容幅は、サーバー全体の設定のままにし、FAPI のクライアントにだけ上限をかける。設定の検査は変えない。署名鍵の `signing.algorithms` も変えず、`ES256` がないサーバーでは、JWT 形式の FAPI クライアントの登録を拒む。
- 理由: [クライアント単位にする](#fapi-モードはクライアント単位にする)判断と同じで、同居するほかのクライアントの振る舞いを変えないため。
- 却下した案: なし。
- 出どころ: #40、PR #272、PR #276

### PAR の `redirect_uri` を Wallet でも必須にする

- 決めたこと: FAPI のクライアントと、`attest_jwt_client_auth`・`attest_jwt_client_auth_dpop` のクライアントは、`/par` で `redirect_uri` が必須である。属性のない `private_key_jwt` のクライアントは、登録が 1 つなら省略できる既存の規則のままである。
- 理由: FAPI 2.0 §5.3.2.2-6 が `redirect_uri` を求め、HAIP は FAPI の規定を採る。Wallet は HAIP に沿うので、属性ではなく認証方式で必須にする。対象は `/par` だけで、PAR なしで `/authorize` を呼ぶ経路は変えない。FAPI のクライアントは PAR が必須なのでその経路に届かず、Wallet のその経路は HAIP の外である。
- 却下した案: なし。
- 出どころ: #40、#267、PR #276

### アサーションの `aud` は issuer の文字列だけにする

- 決めたこと: FAPI のクライアントのクライアントアサーションは、`aud` が issuer の文字列のときだけ受ける。エンドポイントの URL と配列は受けない。そのため `Expected` に単一の `aud` を求める指定を持たせ、JSON の文字列でなければ `audience` で拒む。
- 理由: FAPI 2.0 §5.3.2.1-8 が issuer identifier を `aud` にすることを求める。
- 却下した案: なし。
- 出どころ: #40、#266、PR #276

### 送信者制約は DPoP か証明書のどちらかにする

- 決めたこと: FAPI のクライアントは `dpop_bound_access_tokens` か `tls_client_certificate_bound_access_tokens` の少なくとも一方が真であればよい。両方真も許す（この場合 DPoP の Proof が必須になる）。認証方式は 3 つ（`private_key_jwt`、`tls_client_auth`、`self_signed_tls_client_auth`）で、省いたときの既定は `private_key_jwt` のままにする。
- 理由: FAPI 2.0 §5.3.2.1-5 は DPoP か mTLS のどちらかを求める。mTLS の方式のクライアントは、証明書で送信者制約をかけたい。
- 却下した案: `dpop_bound_access_tokens` を常に必須にする（FAPI モードの最初の設計。mTLS の認証方式と証明書に結び付いたトークンが入ったとき、DPoP か証明書のどちらかに替えた）。認証方式を `private_key_jwt` だけにする（同じく最初の設計。mTLS の 2 方式が入ったとき、3 つに広げた）。
- 出どころ: #40、PR #276、PR #283、PR #285
