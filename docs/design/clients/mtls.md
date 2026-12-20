# mTLS クライアント認証（RFC 8705 §2）

- 最終更新: 2026-12-20
- 関連仕様: [RFC 8705](https://www.rfc-editor.org/rfc/rfc8705) §2（`tls_client_auth`、`self_signed_tls_client_auth`）、[RFC 9440](https://www.rfc-editor.org/rfc/rfc9440)（`Client-Cert`）、[RFC 5280](https://www.rfc-editor.org/rfc/rfc5280)、[RFC 4514](https://www.rfc-editor.org/rfc/rfc4514)（DN の文字列）、[FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html) §5.3.2.1-6
- 関連 crate: `komainu-jose`、`komainu-domain`、`komainu-application`、`komainu-http`、`komainu-adapter-postgres`、`komainu-server`、`komainu`
- 関連する設計書: [clients](README.md)、[FAPI モード](fapi2.md)、[core の信頼するプロキシ](../core/proxy.md#クライアント証明書の受け取り)（証明書の受け取り）、[keys §4.22 X.509 証明書の照合](../keys/README.md#422-x509-証明書の照合と-tls-クライアントのプロファイル)、[metadata §4.2](../metadata/README.md#42-メンバーと出どころ)、[tokens の証明書に結び付いたアクセストークン](../tokens/mtls.md)

TLS のクライアント証明書でクライアント認証する 2 つの方式を持つ。`tls_client_auth`（PKI。CA が発行した証明書を、登録したサブジェクト DN か SAN で確かめる）と、`self_signed_tls_client_auth`（登録した `jwks` / `jwks_uri` の鍵の `x5c` の証明書と照合する）である。komainu は TLS を終端しないので、証明書は TLS を終端するプロキシから RFC 9440 の `Client-Cert` と `Client-Cert-Chain` で受け取る。受け取りの規則、信頼するプロキシ、運用者の責任は [core の信頼するプロキシ](../core/proxy.md#クライアント証明書の受け取り)が書く。ここは、受け取った証明書での認証と、そのための登録を書く。FAPI のクライアントはこの 2 方式も使える（[FAPI モード](fapi2.md)）。

## 振る舞いの決定

### 使える方式

- `self_signed_tls_client_auth` は `proxy.client_cert` が真のときだけ使える。`tls_client_auth` はさらに `oauth.tls_client_auth_trust_anchors` が設定されているときだけ使える。AS メタデータの `token_endpoint_auth_methods_supported`、`revocation_endpoint_auth_methods_supported`、`introspection_endpoint_auth_methods_supported` には、使える方式だけが出る（Introspection は `none` を除く。`oauth.disabled_auth_methods` で外した方式も出ない。順序は `client_secret_basic`、`client_secret_post`、`private_key_jwt`、`tls_client_auth`、`self_signed_tls_client_auth`、`none`）。`*_endpoint_auth_signing_alg_values_supported` には何も足さない。
- 使えない方式のクライアントを登録しようとすると拒む。CLI は終了コード 2（`client authentication method is disabled: tls_client_auth`。`proxy.client_cert` が偽でも、信頼アンカーがなくても同じ文言）、DCR は `400 invalid_client_metadata` である。登録済みのクライアントは、読み込みや認証の時点では検査しない（認証が失敗する）。
- 設定のキーは `proxy.client_cert`（既定 `false`。検査は [core の信頼するプロキシ](../core/proxy.md#設定)）と `oauth.tls_client_auth_trust_anchors`（信頼アンカーの CA 証明書の PEM ファイルのパス。既定は空で、空なら `tls_client_auth` は使えない）である。環境変数は `KOMAINU_OAUTH__TLS_CLIENT_AUTH_TRUST_ANCHORS`。パスが読めない、PEM でない場合は設定エラー（終了コード 2、`oauth.tls_client_auth_trust_anchors: …`）である。`client_cert` が偽なのに信頼アンカーがあれば、`tls_client_auth` は使えない旨の警告を出して起動する。
- ライブラリでは、`ApplicationConfig` の証明書の設定は `KomainuBuilder` が `HttpConfig` の `TrustedProxies` の値で上書きする（2 つがずれないようにするため。[core の信頼するプロキシ](../core/proxy.md#設定)）。信頼アンカーは `ApplicationConfig::with_tls_client_auth_trust_anchors` で渡す。

### 登録

- `tls_client_auth` のクライアントは、証明書のどの項目で識別するかを、次の 5 つの属性のちょうど 1 つで持つ（RFC 8705 §2.1.2）。2 つ以上、方式との食い違い（`tls_client_auth` で 0 個、ほかの方式で 1 個）は登録の失敗である。

  | 属性（DCR のメンバー） | 受ける値 |
  |---|---|
  | `tls_client_auth_subject_dn` | 1〜1024 バイトで制御文字を含まない RFC 4514 の DN。登録時に解析して、読めなければ `not an RFC 4514 name` で拒む |
  | `tls_client_auth_san_dns` | ワイルドカードも末尾の `.` もない ASCII の DNS 名（253 バイト以下、ラベルは 1〜63 バイト） |
  | `tls_client_auth_san_uri` | scheme で始まる、印字可能な ASCII の URI（2048 バイト以下） |
  | `tls_client_auth_san_ip` | IPv4 か IPv6 のアドレス |
  | `tls_client_auth_san_email` | `@` を 1 つ含む、印字可能な ASCII のメールアドレス（320 バイト以下） |

- 機密クライアントだけが使え、シークレットを持たない。`self_signed_tls_client_auth` は鍵（`jwks` か `jwks_uri`）が必須で、`jwks` には `x5c` の証明書を持つ鍵が要る（なければ登録の失敗）。`tls_client_auth` の鍵は任意で、リクエストオブジェクトや Introspection の暗号化に使える。`jwks_uri` は登録時には取りに行かない。公開クライアントは `none` だけ、CIMD のクライアントは `none` か `private_key_jwt` だけで、2 方式は持てない。
- 入口は、管理 CLI、DCR、RFC 7592 の更新である。CLI は `client create --auth-method tls_client_auth|self_signed_tls_client_auth` と、互いに排他の 5 つのオプション（`--tls-client-auth-subject-dn`、`--tls-client-auth-san-dns`、`--tls-client-auth-san-uri`、`--tls-client-auth-san-ip`、`--tls-client-auth-san-email`）を持ち、`client update` も同じオプションを持つ。属性の値の誤りと、鍵の要否の違反は終了コード 2 である。`client show` と `client list --output json` は、属性があるときだけそのメンバーを出す。DCR の応答も、属性があるときだけ返す。RFC 7592 の更新で属性を省くと属性は外れる（方式が `tls_client_auth` なら違反）。
- 鍵と方式の変更。`client update` で方式だけを変えたときも、鍵の検査をやり直す（`self_signed_tls_client_auth` に変えるなら `x5c` を確かめるため）。方式の切り替えは次のとおりで、`tls_client_auth` から離れると属性も外れる。

  | 今 \ 後 | `client_secret_*` | `none` | `private_key_jwt` | mTLS の 2 方式 |
  |---|---|---|---|---|
  | `client_secret_*` | 可（`client_secret_*` どうし） | 不変条件の違反 | 不可 | 不可 |
  | `none` | 不変条件の違反 | 可 | 不可 | 不変条件の違反 |
  | `private_key_jwt` | 不可 | 不可 | 可 | 可 |
  | mTLS の 2 方式 | 不可 | 不変条件の違反 | 可 | 可 |

  秘密と鍵を行き来する切り替えは `cannot switch between secret and private_key_jwt`（`client_secret_*` と `private_key_jwt`）、`cannot switch between secret and mutual TLS methods`（`client_secret_*` と 2 方式）で拒む。拡張の方式と組み込みの方式の行き来も不可である。RFC 7592 の更新は、`private_key_jwt` と mTLS の 2 方式を同じ系統として扱う。

### 認証

`/token`、`/par`、`/revoke`、`/introspect` で使える。クライアントは本文に `client_id` だけを入れる（`PublicId`）。方式はクライアントの登録で決まり、`client_id` から読んだクライアントの方式が 2 方式のどちらかなら、その方式で認証する。それ以外（見つからない、ほかの方式）は今までどおり `none` として扱う。CIMD の URL の `client_id` は今までどおり `none` である。振り分けの後に方式が `disabled_auth_methods` で外されていれば、監査して `401 invalid_client` である。証明書があっても、`none` の公開クライアントと `client_secret_*` の要求の扱いは変わらない。

検証は次の順に行い、最初の違反で `401 invalid_client` を返す。`WWW-Authenticate` は付けない。監査 `client_authentication.failed` に、method（`tls_client_auth` か `self_signed_tls_client_auth`）と次の reason が残る。

| 順 | 条件 | reason |
|---|---|---|
| 1 | リクエストに証明書がない（受け取りの失敗や、信頼しない接続元のものを含む） | `no_client_certificate` |
| 2 | クライアントが見つからない | `unknown_client` |
| 3 | クライアントが無効 | `client_disabled` |
| 4 | クライアントの方式が振り分けのときと違う | `client_changed` |
| 5 | `tls_client_auth` で、信頼アンカーがない | `no_trust_anchors` |
| 6 | `tls_client_auth` で、連鎖が信頼アンカーまで届かない（署名、名前、有効期間、CA の制約、EKU など。内訳は監査に書かず、`request_id` とともにデバッグログに出す） | `untrusted_certificate` |
| 7 | `tls_client_auth` で、登録した属性が証明書と合わない | `subject_mismatch` |
| 8 | `self_signed_tls_client_auth` で、葉の有効期間の外（許容幅なし） | `certificate_expired` |
| 9 | `self_signed_tls_client_auth` で、`jwks` が読めない、鍵がない | `invalid_jwks` |
| 10 | `self_signed_tls_client_auth` で、`jwks_uri` の取得の失敗 | `invalid_jwks`、`key_fetch_failed`（`private_key_jwt` と同じ名前） |
| 11 | `self_signed_tls_client_auth` で、葉の DER が鍵の `x5c` の先頭の証明書のどれとも一致しない | `certificate_mismatch` |
| 12 | 新しい作業単位でクライアントを読み直し、見つからない、無効、方式・鍵・属性のどれかが変わっている | `client_changed` |

- `tls_client_auth` は連鎖（`Client-Cert-Chain` の中間 CA を含む）を信頼アンカーに対して検証する。`TlsClient` のプロファイルは EKU に `clientAuth` を求める（[keys §4.22](../keys/README.md#422-x509-証明書の照合と-tls-クライアントのプロファイル)）。属性は DN か SAN の種類ごとの規則で照合する。
- `self_signed_tls_client_auth` は連鎖を検証せず、葉だけを見る（`Client-Cert-Chain` は使わない）。登録した `jwks` の鍵の `x5c` の先頭の証明書との DER の一致で認証する。`jwks_uri` の鍵は、キャッシュにない証明書のとき 1 回だけ取り直して比べ直す（前回の取得から 60 秒以上たっているときだけ。間隔が短ければ `certificate_mismatch`）。`x5c` の鍵と JWK の鍵の一致は確かめない。
- 秘密鍵の所持は、プロキシでの TLS ハンドシェイクで確かめられている前提に立つ。証明書の検証に失効の確認は含めない。
- クライアントの `security_profile` は認証では見ない（FAPI のクライアントも同じ検証）。
- 成功の監査は足さない（ほかの方式と同じ）。ストアの失敗はサーバーエラーになる。

### やらないこと

- 証明書に結び付いたアクセストークンと、`mtls_endpoint_aliases`（[tokens の証明書に結び付いたアクセストークン](../tokens/mtls.md)が扱う）。
- CRL・OCSP による証明書の失効の確認（起票予定: C-clients-3）。
- CIMD のクライアントの mTLS（起票予定: C-clients-4）。
- 拡張の認証方式（`ExtensionClientAuth`）に証明書を渡すこと。`PresentedClientCredentials` は変えず、証明書は `RequestContext` には入るが、拡張の trait は `RequestContext` を受け取らない（起票予定: C-clients-5）。
- P-256 と RSA 以外の鍵（P-384、Ed25519 など）の証明書（[keys §4.22](../keys/README.md#422-x509-証明書の照合と-tls-クライアントのプロファイル)。起票予定: C-keys-1）。
- komainu 自身による TLS の終端と、nginx の URL エンコードした PEM や Envoy の `x-forwarded-client-cert` などの独自形式（[core の信頼するプロキシ](../core/proxy.md#やらないこと)）。

## 設計判断の記録

信頼するプロキシからの受け取り、連鎖の検証を komainu が行うこと、自己署名の証明書を `x5c` との DER の一致で検証すること、信頼アンカーのキー名は、[core の信頼するプロキシの設計判断の記録](../core/proxy.md#設計判断の記録)にある。証明書の解析と DN の比較の判断は [keys の設計判断の記録](../keys/README.md#5-設計判断の記録)にある。

### 方式をクライアントの登録で決め、`client_id` だけの要求を振り分ける

- 決めたこと: `client_id` だけの要求（`PublicId`）で、登録した方式が 2 方式のどちらかなら、その方式で認証する。`ClientAuthentication` は変えない。
- 理由: RFC 8705 §2 は、証明書で認証するクライアントがリクエストに `client_id` を含めることを求める。方式は登録に書いてあるので、リクエストの形（`ClientAuthentication`）を増やさずに済む。
- 却下した案: なし。
- 出どころ: #40、PR #283

### 鍵を取りに行く間、作業単位を開かない

- 決めたこと: `jwks_uri` の鍵は、作業単位を開かずに取得する。クライアントを読んで閉じ、検証し、新しい作業単位でクライアントを読み直して、方式・鍵・属性が変わっていれば `client_changed` で拒む。
- 理由: 遅い取得でコネクションを持ち続けないため（`private_key_jwt` と同じ。[clients の設計判断の記録](README.md#jwks_uri-の取得をトランザクションの外で行う)）。
- 却下した案: なし。
- 出どころ: #40、PR #283

### mTLS の方式の切り替えは、シークレットのある方式との間だけ許さない

- 決めたこと: `private_key_jwt` と mTLS の 2 方式の間、2 方式どうしは切り替えられる。`client_secret_*` と 2 方式の間は切り替えられない。
- 理由: `client_secret_*` はシークレットを持って鍵を持たず、`private_key_jwt` と 2 方式はシークレットを持たない。秘密と鍵の不変条件が崩れるため、既存の `client_secret_*` と `private_key_jwt` の切り替えの禁止（[認証方式の切り替えを許さない](README.md#認証方式の切り替えを許さない)）と同じ扱いにした。`private_key_jwt` と 2 方式の間、2 方式どうしは、どちらもシークレットを持たないので許す。
- 却下した案: なし。
- 出どころ: #40、PR #283
