# 信頼するプロキシとクライアント IP（RFC 7239、RFC 9440）

- 最終更新: 2026-12-20
- 関連仕様: [RFC 7239](https://www.rfc-editor.org/rfc/rfc7239)（`Forwarded`）、[RFC 9440](https://www.rfc-editor.org/rfc/rfc9440)（`Client-Cert`、`Client-Cert-Chain`）、[RFC 8941 §3.3.5](https://www.rfc-editor.org/rfc/rfc8941#section-3.3.5)（Byte Sequence）、[RFC 8705](https://www.rfc-editor.org/rfc/rfc8705)（mTLS）
- 関連 crate: `komainu-resource-server`（feature `mtls` の `proxy`）、`komainu-http`、`komainu-application`、`komainu-server`、`komainu`
- 関連する設計書: [core §4.13](README.md#413-request-id-とメトリクス)、[RFC 9700 の準拠表 §4.13](../../security/rfc9700.md#413-forwarded-headers)、[library の RFC 9440 と信頼するプロキシの置き場所](../library/README.md#rfc-9440-と信頼するプロキシは-komainu-resource-server-に置く)、[clients の mTLS クライアント認証](../clients/mtls.md)、[tokens の証明書に結び付いたアクセストークン](../tokens/mtls.md)、[resource-server の証明書に結び付いたアクセストークン](../resource-server/README.md#414-証明書に結び付いたアクセストークンmtls)

komainu は TLS を終端せず、リバースプロキシの後ろに置く。直前の接続元（TCP の相手）が運用者の指定した信頼するプロキシのときだけ、そのプロキシが付けたヘッダーを信じる。使い道は 2 つある。監査ログの `client_ip` を、プロキシのアドレスではなく利用者のアドレスにすること。TLS を終端するプロキシから、クライアント証明書（RFC 8705 の mTLS）を RFC 9440 の `Client-Cert` と `Client-Cert-Chain` で受け取ること。どちらも既定では無効で、信頼するプロキシがなければ接続元のアドレスをそのまま記録し、証明書は読まない。

## 振る舞いの決定

### 設定

| キー | 既定値 | 意味 |
|---|---|---|
| `proxy.trusted` | `[]` | 信頼するプロキシの CIDR か単一のアドレスの配列。空なら信頼するプロキシなし |
| `proxy.client_ip_header` | `"x-forwarded-for"` | クライアント IP を読むヘッダー。`"x-forwarded-for"` か `"forwarded"` |
| `proxy.client_cert` | `false` | 信頼するプロキシから `Client-Cert` と `Client-Cert-Chain` を読む |
| `proxy.mtls_base_url` | 空 | 証明書を求めるホストの URL。メタデータの `mtls_endpoint_aliases` に出る（[tokens の証明書に結び付いたアクセストークン](../tokens/mtls.md#as-メタデータと別名)。環境変数 `KOMAINU_PROXY__MTLS_BASE_URL` と検査もそこが扱う） |

- 環境変数は `KOMAINU_PROXY__TRUSTED`、`KOMAINU_PROXY__CLIENT_IP_HEADER`、`KOMAINU_PROXY__CLIENT_CERT` で、配列は `["10.0.0.0/8"]` の形で書く。角括弧のない値は型エラーである。`[proxy]` の未知のキーは、ほかの表と同じく黙って無視する。
- 起動時の検査はすべて設定エラー（終了コード 2）である。`trusted` の要素が CIDR でもアドレスでもない（`proxy.trusted: not a CIDR or an IP address: …`）、ホスト部が 0 でない CIDR（`10.0.0.1/8`。直した形の `10.0.0.0/8` を添える）、未知の `client_ip_header`、`client_cert` が真で `trusted` が空、`client_cert` が真で `trusted` に接頭辞長 0 の範囲（`0.0.0.0/0`、`::/0`）がある場合である。`client_cert` が偽のとき `trusted` の `/0` は警告だけで、起動できる（その範囲のどの接続元もクライアント IP を名乗れる）。
- ライブラリでは `HttpConfig::with_trusted_proxies(TrustedProxies)` で渡す。`HttpConfig::new` の既定は信頼するプロキシなしである。`KomainuBuilder` は、`ApplicationConfig` の証明書の設定を `HttpConfig` の `TrustedProxies` の値で上書きする（2 つがずれないようにするため）。自前のルートで同じ判定を使うときは、`HttpConfig` に渡す前の `TrustedProxies` を clone して持ち、`client_ip` を呼ぶ。

### 信頼するプロキシの範囲

- 要素は CIDR（`10.0.0.0/8`、`2001:db8::/32`）か単一のアドレス（`/32` か `/128` の扱い）である。前後の空白は除かない（`" 10.0.0.0/8"` は誤り）。重複はそのまま持ち、件数に上限はない。
- IPv4 射影 IPv6 の範囲（`::ffff:0:0/96` の中。`::ffff:10.0.0.0/104` など）は IPv4 の範囲に直して持つ。照合も、照合するアドレスと戻り値も、IPv4 射影 IPv6 を IPv4 にした形で行う。接頭辞長が 96 未満の範囲（`::/0` など）は IPv6 の範囲のままなので、`::/0` は IPv4 の接続元を含まない。
- 接頭辞長 0 の範囲が 1 つでもあれば「すべてのアドレスを信頼する」とみなす。

### クライアント IP の決め方

1 リクエストに 1 回、メモリ上だけで決める（DB や外部への問い合わせはしない）。接続元のアドレスは axum の `ConnectInfo<SocketAddr>` から取り、ないとき（組み立て方によっては付かない）はヘッダーを読まずに `None` にする。

1. 接続元が信頼するプロキシでなければ、接続元を返す。選ばなかったほうのヘッダーを含め、ヘッダーは読まない。
2. 選んだヘッダーの値を、複数行なら出現順にすべて集め、行ごとに要素に分けて、出現順に 1 本の列にする（閉じていない引用符の影響は、その行の中で止まる）。ヘッダーがない、または ASCII でない値があれば、接続元を返す。
3. 要素を右端から左へ見る。要素がアドレスとして読めなければ、それまでに決まったアドレスを返して止まる。読めて信頼するプロキシに入らなければ、それがクライアントである。入れば左へ進む。
4. すべて信頼するアドレスだったら、左端の要素を返す。

不正なヘッダーはエラーにしない。信頼しないアドレスや読めない要素より左は、偽装されうるので採らない。

- `X-Forwarded-For` は `,` で分け、要素の前後の空白を除く。空の要素は読めない。読める形は、IPv4、IPv6、ポート付きの IPv4（ポートは 1〜5 桁の数字で、値は見ない）、角括弧付きの IPv6（ポート付きも）である。`unknown` やホスト名は読めない。
- `Forwarded` は `forwarded-element`（引用文字列の中の `,` と `;` では分けない）ごとに、`;` で区切った `名前=値` の組から `for`（名前は大文字小文字を区別しない）だけを見る。`for` がちょうど 1 つあり、値が IPv4、ポート付きの IPv4、角括弧付きの IPv6（ポート付きも）のどれかであれば読める（ポートは `_` で始まる隠しポートでもよい）。`for` がない、2 つ以上ある、`unknown` や `_` で始まる隠し識別子、角括弧のない IPv6 は読めない。引用符が閉じていない値は、その位置以降を 1 つの読めない要素にする。引用していない値は、`:` や `[` を含んでもそのまま受け取る（`for=203.0.113.9:4711` も読める。プロキシの実装の違いに寛容にするためで、信頼の判定は変わらない）。
- 決めたアドレスは拡張 `ClientIp` に入れ、ハンドラーの `Ctx` が `RequestContext.client_ip` に渡し、監査の `client_ip` に記録される。ミドルウェアは `request_id` の 1 つ内側に置く。信頼するプロキシがなくても、記録は IPv4 射影 IPv6 を IPv4 にした形になる。

### クライアント証明書の受け取り

- **形式**は RFC 9440 だけである。`Client-Cert` は Byte Sequence（`:` で DER の base64 を囲む）で葉の証明書、`Client-Cert-Chain` は Byte Sequence の List で中間 CA の証明書を葉に近い順に並べたもの（省略可、8 個まで）である。ヘッダー名は固定で、設定で変えられない。nginx の URL エンコードした PEM や Envoy の `x-forwarded-client-cert` などの独自形式は受け取らない。
- **オプトイン**である。`client_cert` を IP とは別に有効にする。クライアント IP のために信頼したプロキシが `Client-Cert` を消さない構成のとき、外から公開の証明書を差し込まれて、`self_signed_tls_client_auth` のクライアントになりすませるためである。
- **信頼の判定**は、直前の接続元（正規化したアドレス）が `trusted` に入るときだけ読む。`X-Forwarded-For` のように辿らない。証明書を見たのは TLS を終端した直前のプロキシだけだからである。
- **捨てる**。`client_cert` が偽のとき、直前の接続元が信頼するプロキシでないとき、読んだ後のどちらでも、2 つのヘッダーをリクエストから取り除いてからハンドラーに渡す。Credential Issuer のルートのように `router()` の外にあるルートにも、`komainu serve` が `strip_client_certificate_headers`（読まずに消すだけ）を掛ける。どのコードも、外から来た値を見ない。
- **読み方**。前後の SP と HTAB を除いた値を RFC 8941 の Structured Field として読む。`Client-Cert` は 1 行だけで、パラメータのない空でない Byte Sequence の Item である。`Client-Cert-Chain` は全部の行を `, ` でつないだ List で、要素は同じ形の Item（Inner List は不可）で、1〜8 個である。`Client-Cert` がなければ `Client-Cert-Chain` は読まない（証明書なし、ログなし）。葉は `ClientCertificate`（`komainu-application`）として DER を検査し、読める鍵は RSA 2048〜4096 ビットか P-256 に限る。
- **不正な値**は、証明書なしとして扱い、`request_id` とともに warn ログを出す。`Client-Cert` が複数行、Byte Sequence でない、base64 でない、証明書として読めない、連鎖が不正（空、9 個以上、要素が不正）の場合である。連鎖だけが不正でも証明書なしにする。mTLS を求めるクライアントの認証は `invalid_client` で失敗する（reason `no_client_certificate`。[clients の mTLS クライアント認証](../clients/mtls.md#認証)）。
- **連鎖の検証は komainu が行う**。プロキシはクライアント証明書を求めるが検証しない（Caddy の `client_auth { mode request }`、nginx の `ssl_verify_client optional_no_ca`）。同じリスナーで 2 つの方式と自己署名の証明書の結び付けが共存するためである。検証と登録内容との照合は [clients の mTLS クライアント認証](../clients/mtls.md#認証)が書く。秘密鍵の所持は、プロキシでの TLS ハンドシェイクで確かめられている前提に立つ。
- RS（`komainu-resource-server`）も同じ読み取りと除去を使う（[resource-server の証明書に結び付いたアクセストークン](../resource-server/README.md#414-証明書に結び付いたアクセストークンmtls)）。

### 運用者の責任

komainu が信頼境界を守れるのは、プロキシが次を守るときだけである。手引き（`docs/getting-started.md`）に書く。

- 信頼するプロキシは、直前の接続元のアドレスを選んだヘッダーの右端に足す（`X-Forwarded-For` なら追記、`Forwarded` なら `for=` の要素の追加）。外から来た値は残しても、消しても、上書きしてもよい。選ばなかったヘッダーは読まないので、扱いは問わない。nginx の `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` と Caddy の `reverse_proxy` の既定は、`x-forwarded-for` についてこの条件を満たす。どちらも既定では `Forwarded` を付けないので、`"forwarded"` を選ぶときはプロキシ側で `Forwarded: for=` を足す設定が要る（ないとプロキシのアドレスが記録される）。
- `Client-Cert` と `Client-Cert-Chain` は、外から来た値を必ず消すか上書きする（RFC 9440 §4）。Caddy では `header_up Client-Cert ":{http.request.tls.client.certificate_der_base64}:"` のように付ける。

### やらないこと

- `X-Forwarded-Proto`、`X-Forwarded-Host`、`Forwarded` の `proto`・`host`・`by` の利用。URL は `server.public_base_url` から作り、リクエストのヘッダーから作らない。
- ログインの回数制限。制限はリバースプロキシや WAF に任せる（[core §2](README.md#やらないこと)）。
- 独自の証明書ヘッダー（nginx の URL エンコードした PEM、Envoy の `x-forwarded-client-cert` など）と、komainu 自身による TLS の終端。
- 証明書のヘッダー名の設定。名前は RFC 9440 が決めている。
- Credential Issuer のルートでのクライアント IP。そのルートはクライアント IP を決めるミドルウェアを通らず、使わない（起票予定: C-core-8）。
- ログの span（`http_request`）や `request finished` への `client_ip` の追加（起票予定: C-core-7）。
- `Komainu` や `AppState` から、`HttpConfig`、`TrustedProxies`、判定の結果を取り出す公開 API（起票予定: C-core-9）。

## 設計判断の記録

### 読むヘッダーを運用者が 1 つ選ぶ

- 決めたこと: クライアント IP を読むヘッダーは `X-Forwarded-For` か `Forwarded` のどちらか 1 つを運用者が選び、選ばなかったヘッダーは読まない。
- 理由: 両方読むと、片方しか消さないプロキシ越しに、もう片方で偽装される。
- 却下した案: 両方読む（`Forwarded` を優先）。
- 出どころ: #3、PR #277

### 右から辿り、信頼するアドレスを飛ばし、読めない要素で止まる

- 決めたこと: 右端から辿り、信頼するプロキシのアドレスを飛ばして最初の信頼しないアドレスを採る。読めない要素に当たったら、そこまでに決まったアドレスを返す。
- 理由: 右端ほど信頼するプロキシが付けた値で、左ほど偽装されうる。読めない要素の左を飛び越えて採ると、偽装された値を信じることになる。
- 却下した案: 左端を採る（偽装できる）。右から N 個目を採る（段数の設定が要り、構成の変更に弱い）。
- 出どころ: #3、PR #277

### 信頼する範囲の解析は `ipnet` を内部だけで使い、`komainu-resource-server` に置く

- 決めたこと: CIDR の解析と照合に `ipnet` 2.x を使い、公開 API に出さない。解析と判定（`TrustedNetworks`）は `komainu-resource-server` の `proxy`（feature `mtls`）にあり、`komainu-http` の `TrustedProxies` がそれを持つ。
- 理由: `IpNet::contains` と接頭辞長の取り出しがあり、境界の誤りを自前で抱えずに済む。再公開すると `ipnet` の版が komainu の semver に響く。RS と AS が同じ判定を使えば、片方だけ直す事故が起きない（置き場所の判断は [library](../library/README.md#rfc-9440-と信頼するプロキシは-komainu-resource-server-に置く)）。
- 却下した案: 自前の実装、`ipnet::IpNet` の再公開。最初は `komainu-http` が持っていた（AS と RS に解析が 2 つあり、判定がずれうるので #288 で移した）。
- 出どころ: #3、PR #277、#288、PR #291

### クライアント証明書の受け取りを IP と別にオプトインにし、直前の接続元だけを信じる

- 決めたこと: `client_cert` を設定し、`trusted` が空か `/0` を含めば設定エラーにする。読むのは直前の接続元が信頼するプロキシのときだけで、ヘッダーは辿らない。読まない場合も読んだ後も、2 つのヘッダーは必ず取り除く。
- 理由: IP のために信頼したプロキシが `Client-Cert` を消さない構成だと、外から公開の証明書を差し込まれて、`self_signed_tls_client_auth` のクライアントになりすまされる。`/0` は誰でも差し込める。証明書を見たのは TLS を終端した直前のプロキシだけである。
- 却下した案: `X-Forwarded-For` と同じ信頼で読む（なりすましの恐れ）。
- 出どころ: #40、#3、PR #277、PR #283

### 連鎖の検証は komainu が行い、プロキシは証明書を求めるだけにする

- 決めたこと: プロキシはクライアント証明書を求めるが検証せず、komainu が `Client-Cert` と `Client-Cert-Chain` を信頼アンカーまで検証する。`self_signed_tls_client_auth` は、`x5c` の先頭の証明書との DER の一致で検証する。信頼アンカーのキーは `oauth.tls_client_auth_trust_anchors` である。
- 理由: 自己署名の証明書がプロキシで弾かれると、`self_signed_tls_client_auth` と共存できない。同じリスナーで両方式を使うために、プロキシは検証しない。
- 却下した案: プロキシに連鎖を検証させる。`self_signed_tls_client_auth` を、登録した `jwks` の公開鍵との一致で検証する（PR #277 の決定は当初そうだったが、RFC 8705 §2.2.2 の `x5c` との DER の一致に PR #283 で替えた）。
- 出どころ: #40、PR #277、PR #283

### 受け取る形式を RFC 9440 だけにする

- 決めたこと: `Client-Cert` と `Client-Cert-Chain` だけを受け取り、独自形式は受け取らない。
- 理由: 解釈の誤りの面が増える。
- 却下した案: nginx の URL エンコードした PEM や Envoy の `x-forwarded-client-cert` も選べるようにする。
- 出どころ: #40、PR #277

### RFC 9440 の読み取りに `sfv` を使い、AS と RS で 1 つにする

- 決めたこと: RFC 8941 の Byte Sequence と List の解析に `sfv` を使い、`komainu_resource_server::proxy` の `client_certificate`、`client_certificate_chain`、`remove_client_certificate` に 1 つだけ置く。`komainu-http` はこれを使い、証明書として読む処理（`ClientCertificate`）だけを持つ。
- 理由: AS（`komainu-http`）と RS（`MtlsConfig`）が別々の読み取りを持つと、受け付ける書き方がずれる（base64 の末尾の余ったビットや、値の前後のタブの扱いがずれていた）。`sfv` にそろえると、読める書き方が広がるだけで、読めた DER は従来どおり証明書として検査する。
- 却下した案: 自前の最小の解析（PR #283 の設計では、Byte Sequence とその List だけを読めばよいので、`sfv` は依存が増える割に使う型が少ないとして採った。#288 で AS と RS の 2 か所を 1 つにするとき、`sfv` を使う形に替えた）。
- 出どころ: #40、PR #283、#288、PR #291
