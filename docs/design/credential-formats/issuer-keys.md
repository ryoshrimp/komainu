# 発行者の鍵と証明書

- 最終更新: 2026-12-08
- 関連仕様: ISO/IEC 18013-5:2021（Annex B の証明書プロファイル）、[RFC 5280](https://www.rfc-editor.org/rfc/rfc5280)（X.509 の証明書とチェーンの検証）、[RFC 2986](https://www.rfc-editor.org/rfc/rfc2986)（PKCS#10 の CSR）、[RFC 4514](https://www.rfc-editor.org/rfc/rfc4514)（主体者名の文字列）
- 関連 crate: `komainu-jose`、`komainu-domain`、`komainu-application`、`komainu-adapter-postgres`、`komainu-testkit`、`komainu`、`komainu-server`
- 関連する設計書: [credential-formats](README.md)、[mdoc（`mdoc.md`）](mdoc.md)、[SD-JWT VC の `x5c`（`sd-jwt-vc.md`）](sd-jwt-vc.md#x5c-と証明書チェーン)、[Token Status List（`status-list.md`）](status-list.md)、[keys §4.3 鍵の生成と保存](../keys/README.md#43-鍵の生成と保存)、[keys §4.9 サーバーの設定と鍵暗号化鍵](../keys/README.md#49-サーバーの設定と鍵暗号化鍵)

mdoc の `issuerAuth`、`x5c` つきの SD-JWT VC、Status List Token は、X.509 の証明書を持つ発行者の鍵で署名する。この文書は、その証明書を扱う `komainu-jose` の `x509` モジュール（CSR の作成、チェーンの検証、mdoc の Document Signer 証明書のプロファイル）と、鍵を保管する発行者の鍵のストア、その運用の入口（`komainu credential-key`、`[credential_keys]`）を扱う。鍵はストアの中で作って CSR を出し、外の CA（mdoc では IACA）が発行した証明書を後から取り付ける。秘密鍵はサーバーの外に出ない。

## 振る舞いの決定

### CSR

- ES256 の `SigningKey` と、RFC 4514 形式の主体者名（例: `CN=Example DS,O=Example,C=JP`）から、PEM（`CERTIFICATE REQUEST`）の CSR を作る。署名は ecdsa-with-SHA256 で、ES256 以外の鍵は拒む。主体者名が読めなければ拒む。
- 属性は空にする（extensionRequest を入れない）。Document Signer の拡張は CA が決める。

### 証明書チェーンの検証

- 信頼アンカー（`TrustAnchors`）は 1 枚以上の CA 証明書の集合で、自己署名でなくてもよい。0 枚の集合は作れない。
- 検証は、葉を先頭にしたチェーンと信頼アンカー、プロファイル、検証時刻から行う。チェーンの末尾が信頼アンカーと同じ証明書なら、それを除いた残りを検証して返す（HAIP の形と同じく、信頼アンカーを含めても含めなくても通る。保存するときは除く）。
  1. チェーンの末尾の証明書の発行者名と一致する主体者名を持つ信頼アンカーを探す。なければ拒む。
  2. 葉から順に、次の証明書（最後は信頼アンカー）の公開鍵で署名を検証する。発行者名と主体者名は DER のバイト列で比べる。
  3. 各証明書と信頼アンカーの有効期間に検証時刻が入ることを確かめる。
  4. 中間 CA と信頼アンカーは、`basicConstraints` が `cA=TRUE`、`keyUsage` があれば `keyCertSign`、`pathLenConstraint` があればそれを満たすことを求める。
  5. 葉は `cA=TRUE` でなく、`keyUsage` に `digitalSignature` があることを求める。
  6. 知らない critical な拡張があれば拒む。知っている拡張は `basicConstraints`、`keyUsage`、`extKeyUsage`、`subjectKeyIdentifier`、`authorityKeyIdentifier`、`subjectAltName`、`issuerAltName`、`cRLDistributionPoints`、`certificatePolicies`、`nameConstraints` である（`nameConstraints` が critical なら、未対応として拒む）。
- チェーンの署名は、ECDSA（P-256・P-384・P-521、SHA-256・SHA-384・SHA-512）と、RSA 2048 ビット以上の PKCS#1 v1.5（SHA-256・SHA-384・SHA-512）を受け、それ以外（RSA-PSS、Ed25519 など）は拒む。ECDSA は、証明書の署名アルゴリズムのハッシュで、発行者の鍵の曲線と組み合わせを問わず検証する。
- 失効（CRL、OCSP）は確かめない。I/O を持たない（起票予定: C-credential-formats-8）。
- 検証に通ったチェーンから、葉の `notBefore`・`notAfter`・主体者名・発行者名を取り出せる。

### mdoc の Document Signer 証明書のプロファイル

- mdoc の用途では、上のチェーンの検証に加えて、ISO/IEC 18013-5 Annex B.1.4 の要点を葉と、その発行者である信頼アンカー（IACA）に対して検査する。
  - チェーンが DS の 1 枚だけで、IACA が直接発行している。
  - v3 で、シリアルが正で 20 バイト以下である。
  - 有効期間が 457 日以下である。
  - 主体者名に `countryName` があり、IACA の `countryName` と同じである。
  - `authorityKeyIdentifier` が IACA の `subjectKeyIdentifier` と一致し、`subjectKeyIdentifier` がある。
  - `keyUsage` が critical で `digitalSignature` だけである。
  - `extKeyUsage` が critical で `1.0.18013.5.1.2`（mdlDS）を含む。
  - `cRLDistributionPoints` と `issuerAltName` がある。
  - 葉の鍵が P-256 である。
- SD-JWT VC と Status List Token の鍵は、上のチェーンの検証だけを求める。
- `komainu-jose` の feature `test-util` は、実行時に IACA（P-256・P-384・P-521・RSA 3072）と DS、中間 CA を作るテスト用の CA（`TestCa`）を持つ。本番のコードからは使わない。ファサード `komainu` は `komainu-jose` を `komainu::jose` として公開し、feature `test-util` で同じものを使える。

### 発行者の鍵のストア

- 鍵の用途は `mdoc`、`sd-jwt-vc`、`status-list`（証明書を持つ）と `request-encryption`（証明書を持たない）である。`request-encryption` は Credential Request の復号に使い、この文書では扱わない（→ [credential-issuer の Credential Request・Response の暗号化](../credential-issuer/encryption.md#発行者鍵ストアの-request-encryption)）。署名の鍵は ES256 だけである。
- 作成: 主体者名を読めるか確かめ、ES256 の鍵を作る。`kid` は JWK サムプリント（43 文字）である。秘密鍵（PKCS#8 の DER）は、AS の署名鍵と同じ `KeySealer`（`signing.encryption_key`）で封印して保存し、AAD の接頭辞だけを変える。CSR の PEM を返す。用途の信頼アンカーが未設定でも作れる（取り付けのときに要る）。
- 証明書の取り付け: PEM のチェーンを読み、葉の公開鍵の JWK サムプリントが `kid` と一致すること、用途の信頼アンカーがあること、チェーンの検証（mdoc は Document Signer のプロファイル、それ以外は基本の検証）に通ることを求める。通れば、信頼アンカーと同じ証明書を末尾から除いたチェーンと葉の有効期間を保存する。取り付け済みの鍵に新しい証明書を付け直せる。有効になる前の証明書も取り付けられるよう、検証の時刻は「今」と葉の `notBefore` の遅いほうにする（その時点でチェーン全体が有効であることを求める。IACA と中間 CA の有効期間にも使う）。証明書を持たない用途の鍵には取り付けない。
- 状態は、証明書がなければ `pending_certificate`、有効期間の前なら `not_yet_valid`、期間内なら `active`、後なら `expired` である。
- 署名に使う鍵は、用途ごとに `active` の鍵のうち証明書の `notBefore` が最新のもの（同じなら `kid` が大きいほう）である。なければ失敗する。鍵の読み込みは 60 秒キャッシュし、`notAfter` を過ぎたらキャッシュを捨てて読み直す。`notAfter` まで 30 日を切った鍵を使うときは警告をログに出す。自動作成と自動ローテーションはしない。新しい鍵を作って証明書を取り付ければ、`notBefore` が最新のものに切り替わる。
- 失効は行の削除である（`revoke`）。監査には `credential_key.created`・`credential_key.certificate_attached`・`credential_key.revoked` を、`kid` と用途（と `notAfter`）だけで記録し、秘密を載せない。`Debug`、ログ、CLI の出力にも秘密鍵を出さない。
- 保存は application の port `CredentialSigningKeyRepository`（`UnitOfWork` から取る）と、PostgreSQL のテーブル `credential_signing_keys`、testkit のインメモリ実装が受け持つ。テーブルは、封印した秘密鍵と公開鍵を `kid` ごとに、証明書があればそのチェーンと有効期間とともに持つ。

### ファサードとサーバー

- `KomainuBuilder::credential_keys` を呼ぶと、`CredentialKeyService` が有効になる。`key_sealer` が要り、署名（`signing`）の有効・無効とは独立である。
- ストアの鍵で署名する口は 2 つある。`StoreCredentialSigner` は、用途 `mdoc` で作ると `MdocSigner`、用途 `sd-jwt-vc` で作ると `CredentialSigner`（`x5c` つき、`alg` は ES256）になり、用途と違うトレイトで使うと署名のときに失敗する。`StoreStatusListSigner` は Status List Token の署名で、トークンごとに現役の `status-list` の鍵を取り直すので（`StatusListSigner::for_token`）、新しい証明書は鍵のキャッシュの時間のうちに効き、失効した鍵は再起動なしに使われなくなる。`for_token` を介さずに署名すると失敗する。
- サーバーの設定は `[credential_keys]` で、用途ごとの信頼アンカーの PEM ファイル（`mdoc_trust_anchors`、`sd_jwt_vc_trust_anchors`、`status_list_trust_anchors`）を指す。空は未設定である。ファイルが読めない、PEM として正しくないときは設定の誤りとして終了コード 2 で終わる。構成の形式ごとに、必要な信頼アンカーが空ならサーバーの設定が拒む（→ [credential-issuer のサーバーの設定の検査](../credential-issuer/server.md#検査)）。
- CLI `komainu credential-key` は `create`（`--usage`、`--subject`。`kid` と CSR の PEM を出す。`--format json` で `{"kid", "csr"}`）、`attach-cert <KID> --chain <FILE>`（`-` は標準入力）、`list`、`revoke <KID>` を持つ。鍵暗号化鍵は `signing.encryption_key` を共用するので、設定すると AS の署名鍵も有効になる。`signing.encryption_key` が空なら、どのサブコマンドも DB に接続する前に終了コード 2 で終わる。
- 終了コードは、信頼アンカー未設定・主体者名の誤り・証明書が鍵と合わない・証明書の拒否・用途が証明書を持たない場合が 2、`KID` が見つからないときが 3、それ以外が 1 である。

## 設計判断の記録

### チェーンの検証を `komainu-jose` に自作する

- 決めたこと: RFC 5280 §6 の要点のチェーン検証を、`komainu-jose` に自作する。
- 理由: 必要な検査が少なく、Annex B の検査と一体にしたい。I/O を持たない `komainu-jose` の方針に合う。
- 却下した案: `webpki`（ECDSA P-521 と任意の EKU の扱いが合わない）、`x509-verify`。
- 出どころ: #38、PR #184

### CSR と P-384・P-521 の検証に RustCrypto を使う

- 決めたこと: CSR は `x509-cert` を使って組み立てる。ただし `RequestBuilder` は空でも extensionRequest を入れるので使わず、`CertReqInfo` 型で CSR の本体を組み立てて署名する（DER を手で書かない）。P-384・P-521 の署名検証は RustCrypto の `p384`・`p521` で行う。
- 理由: `x509-cert` は既に依存している。`p384`・`p521` は `p256` と同じ系列で API がそろう。DER の組み立てを自作しない。
- 却下した案: 自前の DER 組み立て、`ring`（別の系列で依存が重い）。
- 出どころ: #38、PR #184

### テスト用の CA を実行時に作る

- 決めたこと: テストと例では、実行時の時刻から IACA と DS を作るテスト用の CA（feature `test-util`）を使い、固定の証明書を置かない。
- 理由: 固定の証明書は Annex B の 457 日で期限が切れ、例とテストが壊れる。例と各 crate のテストで同じものを使える。
- 却下した案: 固定の PEM ファイルと時計の注入。
- 出どころ: #38、PR #184

### 発行者の鍵を AS の署名鍵と別のストアに持つ

- 決めたこと: 発行者の鍵は、`credential_signing_keys` に保管し、AS の署名鍵（`signing_keys`）と混ぜない。発行者の鍵は JWKS に載せない。封印の鍵暗号化鍵は共用する。
- 出どころ: #38、PR #184

### 鍵はストアの中で作り、証明書を後から取り付ける

- 決めたこと: 鍵をストアの中で作って CSR を出し、CA の証明書を取り付ける。外で作った秘密鍵の取り込み（PKCS#8）は持たない。署名の鍵は ES256 だけで、P-384 と P-521 は証明書の検証にだけ使う（ES256 以外の発行者の鍵は起票予定: C-credential-formats-4）。
- 出どころ: #38、PR #184

### 取り付けの検証の時刻を、有効になる前の証明書にも合わせる

- 決めたこと: 取り付けの検証の時刻は「今」と葉の `notBefore` の遅いほうにする。
- 理由: まだ有効でない証明書は検証で拒まれるので、未来に有効になる証明書を事前に取り付けられるようにするため。
- 出どころ: #38、PR #184

### 署名に使う鍵を `notBefore` が最新の鍵にする

- 決めたこと: 署名に使う鍵は、`active` の鍵のうち証明書の `notBefore` が最新のものにする。鍵の自動作成と自動ローテーションはしない。期限の 30 日前からの警告だけを出す。
- 出どころ: #38、PR #184

### 発行者の鍵のストアで持たないもの

- 決めたこと: IACA の運用（IACA 証明書や CRL の発行）と、証明書の失効の確認（CRL、OCSP）は、取り付けのときにも署名のときにも持たない（起票予定: C-credential-formats-8）。
- 出どころ: #38、PR #184
