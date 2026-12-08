# SD-JWT VC

- 最終更新: 2026-12-08
- 関連仕様: [draft-ietf-oauth-sd-jwt-vc-28](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-sd-jwt-vc-28)（以下 SD-JWT VC。RFC Editor 待ち）、[RFC 9901](https://www.rfc-editor.org/rfc/rfc9901)、[RFC 7515 §4.1.6](https://www.rfc-editor.org/rfc/rfc7515#section-4.1.6)（`x5c`）、[W3C SRI §3.5](https://www.w3.org/TR/SRI/#the-integrity-attribute)（`vct#integrity`）
- 関連 crate: `komainu-sd-jwt`、`komainu-jose`、`komainu-vci`、`komainu-vc-http`
- 関連する設計書: [credential-formats](README.md)、[SD-JWT（`sd-jwt.md`）](sd-jwt.md)、[発行者の鍵と証明書（`issuer-keys.md`）](issuer-keys.md)、[keys §4.16 鍵の読み込みと JWK](../keys/README.md#416-鍵の読み込みと-jwk)、チェックリスト [SD-JWT VC](../../security/sd-jwt-vc.md)

`komainu-sd-jwt` の `vc` モジュールが、SD-JWT VC の形式でクレデンシャルを作る。`vct` などの SD-JWT VC のクレームは型付きのセッターで受け取り、選択的開示にしてはいけないクレームを拒み、ヘッダーの `typ` を `dc+sd-jwt` に固定する。Verifier が Issuer の鍵を見つける手段として、JWS ヘッダーの `x5c`（`komainu-jose`）と、JWT VC Issuer Metadata（`/.well-known/jwt-vc-issuer`、`komainu-vci`）を持つ。準拠する版は draft-ietf-oauth-sd-jwt-vc-28 に固定する。Credential エンドポイントでの発行は `credential-issuer/` が扱う（→ [credential-issuer の Credential エンドポイント](../credential-issuer/credential-endpoint.md)）。

## 振る舞いの決定

### クレームの渡し方と検査

- `vct` は必須の引数で、`iss`・`sub`・`iat`・`nbf`・`exp`・`vct#integrity`・`aka_vcts`・`status`・`cnf`（`holder_key`）は型付きのセッターで渡す。同じセッターを 2 回呼ぶと後の値で上書きする（`aka_vcts` も追加ではなく置き換え）。時刻は整数の秒で書き、端数は切り捨てる。呼ばなかったクレームは出さない。時刻を自動で入れることはしない。
- 渡す claims の最上位にセッターが書くクレームと同じ名前（`vct`、`vct#integrity`、`aka_vcts`、`iss`、`sub`、`iat`、`nbf`、`exp`、`cnf`、`status`）があれば、セッターを呼んだかどうかに関わらず拒む。入れ子の中の同じ名前は対象外である。
- 値の形を確かめる。`vct`・`iss`・`sub` は空と制御文字を拒む。`aka_vcts` は空の配列、空か制御文字を含む要素、`vct` と同じ値、重複を拒む。`status` は空のオブジェクトを拒む。`vct#integrity` は W3C SRI §3.5 の integrity metadata の形で、ハッシュのアルゴリズムは `sha256`・`sha384`・`sha512` だけを受け、ハッシュの長さは確かめない。
- `status` は呼び出し側が作ったオブジェクトをそのまま入れる。Credential Endpoint が Token Status List の参照を入れるときの組み込みは `credential-issuer/` が扱う（→ [credential-issuer の Token Status List の発行への組み込み](../credential-issuer/credential-endpoint.md#token-status-list-の発行への組み込み)）。

### 選択的開示

- `vct`・`vct#integrity`・`aka_vcts`・`status` は選択的開示にできない（SD-JWT VC §2.2.2.3）。それらの Pointer を `disclosable` に渡すと、`iss`・`nbf`・`exp`・`cnf`・`aud` と同じく拒む。`sub` と `iat` は開示にでき、そのときペイロードから外れて Disclosure になる。
- 開示の対象がなければ、ペイロードのどの階層にも `_sd` を出さず（デコイの設定にかかわらず）、Disclosure も作らない。Compact Serialization は `<JWS>~` になる。

### 署名と `typ`

- ヘッダーの `typ` は `dc+sd-jwt` に固定し、`sign` は引数に取らない（SD-JWT VC §2.2.1 の MUST）。旧来の `vc+sd-jwt` は使わない。
- 外で署名した JWS を付け戻すときは、ペイロードの一致に加えて、ヘッダーの `typ` が `dc+sd-jwt` に合うことを確かめる。比べ方は `komainu-jose` の `jws::verify` の `require_typ` と同じで、`application/` の接頭辞と大文字小文字を無視する。`typ` がないか違えば拒む。
- Holder の鍵は `cnf` の `jwk` だけで結び付ける。`cnf` を必須にしない（SD-JWT VC では任意）。HAIP として必須にするのは、より上の層の仕事である（→ [credential-issuer の Credential エンドポイント](../credential-issuer/credential-endpoint.md)）。

### `x5c` と証明書チェーン

- `komainu-jose` の `CertificateChain` が X.509 の証明書チェーン（DER か、`CERTIFICATE` の PEM ブロックの並び）を読み、先頭の証明書を署名鍵のものとする。読むだけで、証明書どうしの署名・有効期間・用途・失効は検証しない。空のチェーン、DER・PEM として読めないもの、先頭の証明書の鍵が RS256・ES256 で使えない鍵（RSA 2048〜4096 ビットか P-256 以外）のものを拒む。PEM は `CERTIFICATE` 以外のブロックや前置きの文字列があれば拒む。
- `SignOptions` に `x5c` を渡すと、JWS と JWT のどちらの署名でも、ヘッダーに `x5c`（各証明書の DER を標準の base64、パディングあり、改行なし、チェーンの順で並べた配列）を書く。先頭の証明書の公開鍵が署名鍵と一致しなければ署名しない（`kid` は比べず、SPKI の DER で比べる）。`x5c` を付けない署名のヘッダーには `x5c` が入らない。
- `jws::verify` と `jwt::decode` は `x5c` を読まず、信頼もしない（→ [keys §4.14 JWS の検証](../keys/README.md#414-jws-の検証)）。`x5c` を付けるとヘッダーが大きくなり、検証する側の `max_token_len` の既定（8192 バイト）を超えうるので、`SignOptions::x5c` の rustdoc と `komainu-jose` の README に、検証する側で上限を広げるよう書く。
- `x5c` で発行するときは `iss` を入れない。SD-JWT VC §2.5 は、`x5c` の仕組みが `iss` を認証しないとし、証明書に結び付かない `iss` を入れないよう勧めている。`iss` と証明書の結び付きは呼び出し側の責任である。
- 外で署名した JWS を付け戻す `attach` は、ペイロードの一致と `typ` だけを確かめ、ヘッダーの `x5c` は検査しない。そのため、`x5c` つきの JWS を外で作って付け戻す経路も使える（Credential エンドポイントの `CredentialSigner` は、この経路で `x5c` つきの JWS を受ける）。`x5c` つきの JWS を署名する実装は、メモリ上の鍵に証明書を持たせる `KeySigner` と、発行者の鍵のストアの鍵で署名する `StoreCredentialSigner` で、後者は [`issuer-keys.md`](issuer-keys.md) が扱う。

### JWT VC Issuer Metadata

- `komainu-vci` の `JwtVcIssuerMetadata` が、`issuer` と、`jwks_uri` か `jwks` のどちらか一方を持つメタデータを作る（SD-JWT VC §4.2 は両方を禁じるので、作るときに選び、型で両方を持てなくする）。`jwks` は鍵が 1 つ以上要る。
- `issuer` は https の URL で、正規形（`.`・`..` のセグメントを含まない）、クエリ・フラグメント・ユーザー情報を持たず、パスのセグメントが `:` か `*` で始まらない。Credential Issuer メタデータの識別子の規則に加えて、スキームが https であることを求め、ループバックの http も拒む（SD-JWT VC §4 が `iss` を HTTPS の URL と定めるため）。`jwks_uri` は https で、フラグメントとユーザー情報を持たない。
- 場所は `/.well-known/jwt-vc-issuer` の後ろに `issuer` のパスを続けたもの（パス末尾の `/` は除く）。`issuer` が `https://issuer.example/tenant/1234` なら `/.well-known/jwt-vc-issuer/tenant/1234`、パスがなければ `/.well-known/jwt-vc-issuer` である。
- 応答のヘッダーは Credential Issuer メタデータと同じ（`Content-Type: application/json;charset=UTF-8`、`Cache-Control: public, max-age=3600`、`Access-Control-Allow-Origin: *`）。HTTP の入口は `komainu-vc-http` の `jwt_vc_issuer_router` で。`komainu-vci` は axum に依存しない。VC の `iss` との一致は呼び出し側の責任で、`kid` のある鍵で署名する（SD-JWT VC §4.3）。

## 設計判断の記録

### SD-JWT VC を `komainu-sd-jwt` の `vc` モジュールに置く

- 決めたこと: `vc` モジュールは `komainu-sd-jwt` に置く。
- 理由: 形式の話なので SD-JWT の隣に置く。axum に依存せず、Credential エンドポイントからも外部の Issuer からも使える。
- 却下した案: `komainu-vci` に置く（形式とプロトコルが混ざる）、専用の crate（公開の順や文書の更新が増える）。
- 出どころ: #37、PR #175

### SD-JWT VC のクレームを型付きのセッターで受ける

- 決めたこと: SD-JWT VC のクレームは型付きのセッターで受け、claims に同じ名前があれば拒む。`typ` は `dc+sd-jwt` に固定する。
- 理由: 必須の `vct` を型で強制でき、時刻の形や選択的開示の禁止を crate が保証できる。`typ` は SD-JWT VC §2.2.1 で MUST なので、間違えようがない形にする。
- 却下した案: claims の JSON に書かせて後から検査する。`SignOptions` を渡させて `typ` を選ばせる。
- 出どころ: #37、PR #175

### `x5c` の証明書を `x509-cert` で読む

- 決めたこと: 証明書の読み取りに RustCrypto の `x509-cert` を使う。
- 理由: `pkcs8` と同じ `der`・`spki` を使うので依存が重ならない。PEM のチェーンを読む関数がある。
- 却下した案: 証明書を解析しない（鍵と証明書の食い違いに気づけない）、`der` で SPKI だけを手で取り出す（ASN.1 を自前で辿る）。
- 出どころ: #37、PR #175

### 証明書の出どころは呼び出し側が渡す

- 決めたこと: `komainu-jose` は証明書の出どころを持たず、`x5c` に入れる証明書チェーンは呼び出し側が `CertificateChain` で渡す。`komainu-jose` は先頭の証明書の公開鍵と署名鍵の一致だけを見る。
- 理由: 署名鍵のストアに証明書を持たせると、DB、CLI、ローテーションまで広がる。
- 却下した案: 署名鍵のストアに持たせる。
- 関連: 発行者の鍵のストアは [`issuer-keys.md`](issuer-keys.md) にある。
- 出どころ: #37、PR #175

### JWT VC Issuer Metadata を `komainu-vci` に置き、鍵の指定をどちらか一方に限る

- 決めたこと: メタデータの型は `komainu-vci` に置く。鍵は `jwks_uri` か `JwkSet` のどちらか一方を、作るときに選ぶ。
- 理由: `komainu-vci` は Credential Issuer メタデータと同じく well-known の文書を出す crate である。SD-JWT VC §4.2 が「どちらか一方、両方は不可」と定めるので、型で両方を持てないようにする。
- 却下した案: `komainu-sd-jwt` に置く（axum への依存が入る）、両方を `Option` で持ち `build` で検査する。
- 出どころ: #37、PR #175

### SD-JWT VC で作らないもの

- 決めたこと: Type Metadata（SD-JWT VC §5〜§6）の作成と公開は持たない。`vct#integrity` の値は呼び出し側が計算して渡し、形だけを確かめる（起票予定: C-credential-formats-1）。Token Status List の中身（`status` の値）は呼び出し側が渡す。`cnf` は `jwk` だけにする。SD-JWT VC は `jwk` を RECOMMENDED にし、HAIP も `jwk` を使うので、意図的に `holder_key` だけにする（起票予定: C-credential-formats-2）。Holder の側と Verifier の側（KB-JWT、検証）、証明書チェーンの検証（証明書どうしの署名、有効期間、用途、失効）は持たない。
- 理由: チェーンの中身は Issuer の運用者の責任である。
- 出どころ: #37、PR #175

### 準拠する版を draft-28 に固定する

- 決めたこと: 準拠する版は draft-ietf-oauth-sd-jwt-vc-28 に固定し、rustdoc とチェックリストに書く。RFC になったときの差分の点検は別に行う（起票予定: C-credential-formats-3）。
- 出どころ: #37、PR #175
