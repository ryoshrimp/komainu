# 証明書に結び付いたアクセストークン（RFC 8705 §3）

- 最終更新: 2026-12-20
- 関連仕様: [RFC 8705](https://www.rfc-editor.org/rfc/rfc8705) §3（証明書に結び付いたトークン）、§5（`mtls_endpoint_aliases`）、§6.2、[RFC 9440](https://www.rfc-editor.org/rfc/rfc9440)（`Client-Cert`）、[RFC 7800](https://www.rfc-editor.org/rfc/rfc7800)（`cnf`）、[RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)（DPoP）、[FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html) §5.3.2.1-5
- 関連 crate: `komainu-domain`、`komainu-application`、`komainu-http`、`komainu-adapter-postgres`、`komainu-server`、`komainu`、`komainu-resource-server`
- 関連する設計書: [tokens](README.md)（DPoP は [§4.11](README.md#411-dpoprfc-9449)）、[clients の mTLS クライアント認証](../clients/mtls.md)、[clients の FAPI モード](../clients/fapi2.md#送信者制約の既定)、[core の信頼するプロキシ](../core/proxy.md#クライアント証明書の受け取り)、[resource-server §4.14](../resource-server/README.md#414-証明書に結び付いたアクセストークンmtls)、[metadata §4.2](../metadata/README.md#42-メンバーと出どころ)

アクセストークンを、TLS クライアント証明書に結び付けて発行する。認可サーバー（AS）はトークンに証明書の SHA-256（`cnf` の `x5t#S256`）を付け、JWT アクセストークンと Introspection の応答に出す。リソースサーバー（RS）は、信頼するプロキシが `Client-Cert` で渡した証明書と照合する。盗まれたトークンは、証明書の秘密鍵を持たない者には使えない。FAPI のクライアントの送信者制約は、DPoP か証明書のどちらかになる。以下で「フラグ」はクライアントの属性 `tls_client_certificate_bound_access_tokens` を、「mTLS の認証方式」は `tls_client_auth` と `self_signed_tls_client_auth` を指す。

## 振る舞いの決定

### 結び付けの決定

結び付けは `/token` で、クライアント認証と DPoP の検査（`dpop_bound_access_tokens`）の後、グラントを処理する前に決める。失敗してもコードもリフレッシュトークンも消費しない。上から順に当てはめる。

| 順 | 条件 | 結果 |
|---|---|---|
| 1 | 検証済みの DPoP の Proof がある | DPoP の鍵に結び付ける（`token_type: DPoP`、`cnf.jkt`）。証明書があっても使わない |
| 2 | 証明書があり、認証方式が mTLS の 2 方式か、フラグが真 | 証明書に結び付ける |
| 3 | 証明書も Proof もなく、フラグが真 | `400 invalid_request` |
| 4 | それ以外 | 結び付けない（Bearer） |

- 「証明書がある」は、信頼するプロキシが渡した `Client-Cert` が読めたことである（[core の信頼するプロキシ](../core/proxy.md#クライアント証明書の受け取り)）。`proxy.client_cert` が偽なら、証明書はない。
- 証明書に結び付いたトークンは、`cnf` に `{"x5t#S256": <葉の証明書の DER の SHA-256、パディングなしの base64url>}` を持ち、`token_type` は `Bearer` である。RFC 8705 は `token_type` を定めず、§3 が RFC 6750 の要求を使うためである。JWE で暗号化したアクセストークンも中身は同じである。
- mTLS の認証方式のクライアントは、フラグが偽でも結び付く。フラグが真なら、ほかの方式（`private_key_jwt`、`client_secret_*`、`none`、拡張）でも、証明書を付けた要求は結び付く。フラグが偽でこれらの方式なら、証明書を送っても結び付けない。
- 証明書は所持の証明にだけ使い、連鎖も有効期間も検証しない（RFC 8705 §6.2）。秘密鍵の所持は、プロキシでの TLS ハンドシェイクで確かめられている前提に立つ。mTLS の認証方式の検証は [clients](../clients/mtls.md#認証) が書く。
- 順 3 の `invalid_request` は、ほかの `invalid_request` と同じく監査に残さず、`request_id` 付きのデバッグログに出す。
- 結び付けは DPoP か証明書の 1 つだけで、両方には結び付かない。アクセストークンとリフレッシュトークンの記録は、鍵のサムプリントと証明書のサムプリントの両方を持つ行を作れない。フラグと `dpop_bound_access_tokens` が両方とも真のクライアントは、Proof が必須で、結び付きは DPoP になる。
- 監査 `token.issued` には、アクセストークンに実際に付けた結び付けを書く。証明書なら `x5t_s256`、Proof なら `dpop_jkt` である。リフレッシュで証明書に結び付いたトークンが出るときも、証明書のサムプリントが残る。
- `/par` は証明書を認可コードに結び付けない。`/revoke` と `/introspect` は、トークンの結び付けと呼び出し元を照らさない。

### リフレッシュトークン

- 公開クライアント（認証方式 `none`）でフラグが真なら、リフレッシュトークンは発行時と同じ証明書に結び付く。使えるのはその証明書の要求だけで、ローテーションしない（送信者制約があるトークンの扱いは [core §4.7](../core/README.md#47-クライアントクレデンシャルとリフレッシュトークン)）。
- 機密クライアントのリフレッシュトークンは、証明書に直接結び付けない（クライアント認証がその役を果たす）。`tls_client_auth` のクライアントは、同じサブジェクトの新しい証明書で更新でき、新しいアクセストークンは新しい証明書に結び付く。`client_credentials`、`jwt-bearer`、拡張グラントは、アクセストークンだけを結び付ける。
- 結び付いたリフレッシュトークンは、要求の証明書のサムプリントが保存した値と等しいときだけ使える。Proof があっても証明書は省けない。別の証明書、Proof だけの要求は `400 invalid_grant` で、トークンを使い切らず、再利用の検知（グラントの失効）も起こさない。監査にも残さない（DPoP の鍵の不一致と同じ）。
- 結び付いたリフレッシュトークンを証明書も Proof もなしで使うと、フラグが真なら順 3 の `400 invalid_request`、偽なら `400 invalid_grant` になる。
- 発行後にフラグが偽になっても、結び付いたリフレッシュトークンで出すアクセストークンは証明書に結び付く。
- フラグを後から真にした公開クライアントの、結び付いていないトークンは、今のローテーションで新しいトークンに替わり、新しいほうが結び付く。

### Introspection と同一プロセスの検証

- 証明書に結び付いたトークンの応答は、`token_type: Bearer` と `cnf: {"x5t#S256": …}` を持つ。JSON と、署名付きの応答（RFC 9701）の `token_introspection` のどちらも同じである。JWT のトークンも、DB の値を使う。
- 同じプロセスの `TokenServiceVerifier`（`komainu-http`）は、サムプリントを `Confirmation::X5tS256` として `VerifiedToken` に載せる。RS での照合は [resource-server §4.14](../resource-server/README.md#414-証明書に結び付いたアクセストークンmtls) が書く。

### 登録

| 入口 | 名前 | 省略時 |
|---|---|---|
| 管理 CLI `client create` | `--tls-client-certificate-bound-access-tokens <true\|false>` | `fapi2` なら [clients の表](../clients/fapi2.md#送信者制約の既定)、それ以外は偽 |
| 管理 CLI `client update` | 同じ | 現状維持 |
| DCR、CIMD | `tls_client_certificate_bound_access_tokens`（真偽値。型の誤りは `dpop_bound_access_tokens` と同じ扱い） | 同上 |

- CLI の出力（text と JSON）と DCR の応答は、`dpop_bound_access_tokens` と並べて常に出す。
- `proxy.client_cert` が偽のとき、フラグが真の登録は拒む。DCR は `400 invalid_client_metadata`、CLI は終了コード 2（`tls_client_certificate_bound_access_tokens needs client certificates, which are disabled`）である。管理 CLI の更新は、偽から真に変えるときだけ検査するので、すでに真のクライアントは `client_cert` が偽でもほかの属性を更新できる。
- CIMD は、`client_cert` が偽のときメンバーを読まず、省略として扱う（型の検査もしない）。文書は複数の AS が共有するので、komainu が対応しないことを理由に拒まない。`fapi2` の文書で証明書のメンバーだけが真なら、DPoP が必須になる。
- `fapi2` の不変条件は、DPoP と証明書の少なくとも一方が真であることである（[clients](../clients/fapi2.md#送信者制約の既定)）。

### AS メタデータと別名

- `tls_client_certificate_bound_access_tokens: true` は、`proxy.client_cert` が真のときだけ出し、偽ならメンバーごと省く。どちらのメンバーも、拡張が足すメンバーの名前と重ねられない予約の名前である（[metadata](../metadata/README.md#拡張のメンバーは予約名と衝突させず組み込みの後ろに足す)）。
- `mtls_endpoint_aliases`（RFC 8705 §5）は、`[proxy] mtls_base_url` を設定したときだけ出す。値は `{mtls_base_url}/token`、`/revoke`、`/introspect`、`/par` の 4 つで、`signed_metadata` にも入る。AS は別名のホストと本来のホストで同じ振る舞いをし、`Host` は見ない。
- 別名を設けるのは、証明書を求めるホストを `/authorize` のホストと分けるためである。プロキシが `/authorize` と同じホストで証明書を求めると、ブラウザーが証明書の選択を出すことがある。

設定は `[proxy] mtls_base_url`（既定は空で、別名なし。環境変数 `KOMAINU_PROXY__MTLS_BASE_URL`）である。例は `https://mtls.auth.example.com`。起動時の検査は、すべて設定エラー（終了コード 2）である。

| 条件 | 理由の文言（先頭に `proxy.` が付く） |
|---|---|
| `client_cert` が偽なのに空でない | `proxy.mtls_base_url requires proxy.client_cert` |
| 絶対 URL でない | `mtls_base_url is not an absolute URL: …` |
| クエリかフラグメントがある | `mtls_base_url must not have a query or a fragment` |
| `https` でない（`public_base_url` が `http` のときだけ `http` も可） | `mtls_base_url must use https`、`mtls_base_url has an unsupported scheme: …` |
| ホストがない | `mtls_base_url must have a host` |
| `public_base_url` と同じ | `mtls_base_url must differ from public_base_url`（`Url` に読み、末尾の `/` を除いて比べる。ホストの大文字小文字と既定のポートは同じとみなす） |

保存する値は、入力から末尾の `/` を除いた文字列である。ライブラリでは `HttpConfig::with_mtls_base_url`（誤りは `HttpConfigError::InvalidMtlsBaseUrl`）で渡し、`KomainuBuilder` が `ApplicationConfig` に写す。`AppState::new` を直接使う利用者は `ApplicationConfig::with_mtls_base_url` を自分で呼ぶ。

別名の値は `ServerCapabilities` が `client_cert` が真のときだけ持ち、メタデータ、`htu`、`aud` はすべてこの値を使う。公開する別名と受け付ける別名が食い違わない。別名を受け付ける場所は次のとおりである。`mtls_base_url` がなければ、どれも拒む。

- DPoP の Proof（`/token` と `/par`）の `htu`。本来の URL での検証が URI の不一致で失敗したときだけ、別名の URL で検証し直す。再送の記録と nonce は共通である。
- クライアントアサーションの `aud`。FAPI でないクライアントは、今受け付けているエンドポイントの URL のそれぞれについて、別名の URL も受け付ける。FAPI のクライアントは issuer の文字列だけのままである。
- `jwt-bearer` の外部アサーションの `aud`。FAPI かどうかによらず、issuer と `{issuer}/token` に、別名の `/token` を足す。
- 拡張の認証方式に渡す `endpoint_url` は本来の URL のままで、`issuer` とほかのメンバーも変わらない。

### やらないこと

- DPoP の鍵と証明書の両方に結び付いたトークン（[判断](#dpop-の-proof-と証明書の両方がある要求はdpop-だけに結び付ける)）。
- 結び付けでの証明書の連鎖、有効期間、失効（CRL、OCSP）の確認。mTLS の認証方式の連鎖の検証は [clients](../clients/mtls.md#認証) にある（その失効の確認は、起票予定: C-clients-3）。
- komainu 自身による TLS の終端と、RFC 9440 以外の形式の証明書ヘッダー（[core の信頼するプロキシ](../core/proxy.md#やらないこと)）。
- 葉の鍵が RSA 2048〜4096 ビットか P-256 以外の証明書の結び付け。AS はそのような証明書を「証明書なし」として扱う。RS は DER のハッシュだけを使うので、鍵の種類を問わない（起票予定: C-keys-1）。
- `komainu serve` の Credential Endpoint での mTLS。HAIP に合わせて DPoP 必須のままにする。mTLS の認証方式のクライアントも、Proof を付ければ使える。
- 別名のホストと本来のホストで振る舞いを変えること。

## 設計判断の記録

### DPoP の Proof と証明書の両方がある要求は、DPoP だけに結び付ける

- 決めたこと: Proof と証明書が両方ある要求は、DPoP だけに結び付ける。結び付けは両方を同時に表せない型で渡し、トークンの行も両方を持てない。
- 理由: Proof は明示の意思表示である。仕様に両方への結び付けの定めがなく、RS の `cnf` の読み取りも、確認方法を 2 つ持つ `cnf` を拒む（[keys の判断](../keys/README.md#cnf-は鍵メンバーをちょうど-1-つだけ受け読めない-cnf-を誤りにする)）。DPoP を必須にする Credential Endpoint を、mTLS のクライアントが使い続けられる。
- 却下した案: 証明書を優先する。両方に結び付ける。要求を拒む。
- 出どころ: #40、PR #285

### 証明書も Proof もない要求は `invalid_request` にする

- 決めたこと: フラグが真のクライアントが証明書も Proof も付けずに `/token` を呼ぶと、`400 invalid_request` にする。コードもリフレッシュトークンも消費しない。
- 理由: 結び付かないトークンを出さない。プロキシの設定の誤りにも気付ける。RFC 8705 §3.4 は、この場合の AS の動きを定めていない。
- 却下した案: 結び付けずに発行する。`invalid_client` にする。
- 出どころ: #40、PR #285

### 機密クライアントのリフレッシュトークンは、証明書に直接結び付けない

- 決めたこと: 公開クライアントのリフレッシュトークンだけを証明書に結び付ける。機密クライアントのものは結び付けない。
- 理由: DPoP の鍵の結び付けと同じ扱いである（[公開クライアントのリフレッシュトークンだけを鍵に結び付ける](README.md#公開クライアントのリフレッシュトークンだけを鍵に結び付ける)）。機密クライアントはクライアント認証で守られ、証明書の更新で同じサブジェクトの新しい証明書を使える。
- 却下した案: なし。
- 出どころ: #40、PR #285

### リフレッシュでは、Proof で証明書を代えず、証明書そのものを照合する

- 決めたこと: 証明書に結び付いたリフレッシュトークンは、要求の証明書のサムプリントで照合する。要求の結び付けが DPoP になる場合でも、証明書を省けない。
- 理由: Proof は証明書の秘密鍵の所持を示さない。Proof を足すだけで結び付けを外せてしまう。
- 却下した案: なし。
- 出どころ: #40、PR #285

### 証明書を所持の証明にだけ使う

- 決めたこと: 結び付けでは、証明書の連鎖も有効期間も検証せず、DER のハッシュだけを使う。
- 理由: RFC 8705 §6.2。秘密鍵の所持はプロキシの TLS ハンドシェイクで確かめられている。
- 却下した案: なし。
- 出どころ: #40、PR #285

### `mtls_endpoint_aliases` を、`mtls_base_url` を設定したときだけ出す

- 決めたこと: `[proxy] mtls_base_url` を設定したときだけ、`mtls_endpoint_aliases` を出し、別名の `htu` と `aud` を受け付ける。
- 理由: 証明書を求めるホストを `/authorize` のホストと分けたい運用のためである。
- 却下した案: 出さない（最初の設計。プロキシが同じリスナーで証明書を任意に求める前提なので、別名のエンドポイントは要らないとした。分けたい運用のために替えた）。
- 出どころ: #40、PR #283、PR #285

### 別名の値を `ServerCapabilities` の 1 か所で決める

- 決めたこと: メタデータの別名、`htu`、`aud` は、`ServerCapabilities` の値（`client_cert` が真のときの `mtls_base_url`）だけを使い、`HttpConfig` の値を直接見ない。
- 理由: 公開する別名と受け付ける別名が食い違わない。
- 却下した案: なし。
- 出どころ: #40、PR #285

### CIMD は、対応しないメンバーを拒まず無視する

- 決めたこと: `client_cert` が偽の AS は、CIMD の `tls_client_certificate_bound_access_tokens` を読まず、書かれていないものとして扱う。
- 理由: 文書は複数の AS が共有する。対応しないスコープを落とすのと同じ方針である。
- 却下した案: 文書を拒む。
- 出どころ: #40、PR #285
