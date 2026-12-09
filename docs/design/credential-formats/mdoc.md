# mdoc

- 最終更新: 2026-12-08
- 関連仕様: ISO/IEC 18013-5:2021（§8.3.2.1.2.2 IssuerSigned、§9.1.2 Issuer data authentication、Annex B 証明書プロファイル）、[OpenID4VCI 1.0 付録 A.2](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html)（`mso_mdoc`）、[draft-ietf-oauth-status-list-21 §6.3](https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/)（mdoc の `status`）
- 関連 crate: `komainu-mdoc`、`komainu-cose`、`komainu-jose`、`komainu-status-list`、`komainu-vci`
- 関連する設計書: [credential-formats](README.md)、[CBOR と COSE（`cose.md`）](cose.md)、[発行者の鍵と証明書（`issuer-keys.md`）](issuer-keys.md)、[Token Status List（`status-list.md`）](status-list.md)、チェックリスト [ISO/IEC 18013-5](../../security/iso18013-5.md)

`komainu-mdoc` は、mdoc の発行者側の構造を組み立てる。IssuerSignedItem、MSO（Mobile Security Object）、`issuerAuth`（COSE_Sign1）、IssuerSigned を作り、CBOR に書き出し、外部署名の口を持つ。発行した IssuerSigned を読み戻して署名と digest を検査する関数も持つが、証明書の信頼は判断しない。Credential エンドポイントでの `mso_mdoc` の発行は `komainu-vci` の feature `mdoc` が行う（→ [credential-issuer の Credential エンドポイント](../credential-issuer/credential-endpoint.md)）。

## 振る舞いの決定

### IssuerSigned と MSO の形

- IssuerSigned は `nameSpaces`（名前空間ごとの IssuerSignedItemBytes の配列）と `issuerAuth`（タグなしの COSE_Sign1）の 2 つのキーだけを持つ。CBOR のキーの並びは `komainu-cose` の決定的エンコーディングで決まる。

  ```
  IssuerSigned = { "nameSpaces": { + tstr => [ + #6.24(bstr .cbor IssuerSignedItem) ] },
                   "issuerAuth": COSE_Sign1 }
  IssuerSignedItem = { "digestID": uint, "random": bstr, "elementIdentifier": tstr, "elementValue": any }
  issuerAuth の payload = #6.24(bstr .cbor MobileSecurityObject) のバイト列
  MobileSecurityObject = { "version": "1.0", "digestAlgorithm": "SHA-256",
    "valueDigests": { + tstr => { + uint => bstr } }, "deviceKeyInfo": { "deviceKey": COSE_Key },
    "docType": tstr, "validityInfo": { "signed": tdate, "validFrom": tdate, "validUntil": tdate },
    ? "status": any }
  tdate = #6.0(tstr)   ; "YYYY-MM-DDThh:mm:ssZ"
  ```

- digest は SHA-256 だけである。IssuerSignedItemBytes は IssuerSignedItem を tag 24 で包んだもので、digest はその全体（tag 24 のヘッダーから）をエンコードしたバイト列の SHA-256 である。
- digestID は名前空間ごとに OS の乱数から `0..2^31` を引き、重複したら引き直す。`random` は OS の乱数の 32 バイトである。
- 要素は名前空間ごとにまとめ、`nameSpaces` の各配列の要素の順は追加した順にする。要素が 0 個、名前空間名か要素名が空、同じ名前空間の同じ要素名の重複は拒む。要素の値は `cbor::Value` で渡す。JSON からの変換はしない。
- tdate は UTC の秒までで、`2026-12-05T01:02:03Z` の形（小数なし、`Z`）のテキストを tag 0 で包む。秒の端数は切り捨てる。`signed <= validFrom < validUntil` でなければ拒む（ISO は `validFrom >= signed` を求めるので、`signed` と `validFrom` が同じ時刻でもよい）。
- `deviceKey` は COSE_Key（EC2 P-256）で、Holder の鍵を入れる。そのため、`deviceKey` にできる proof の鍵は ES256 だけである。
- `status` はそのまま入れる。Token Status List の参照は `komainu-status-list` が CBOR に直す（`{"status_list": {"idx": uint, "uri": tstr}}`、draft-21 §6.3）。
- `issuerAuth` の保護ヘッダーは `{1: -7}`、非保護ヘッダーは `{33: x5chain}` である。署名は外部署名の口で付け戻す（署名対象は COSE の Sig_structure）。付け戻すとき、署名が x5chain の先頭の鍵で検証できなければ拒む。

### 読み戻しと検査

- IssuerSigned の `verify` は、`issuerAuth` の署名（`x5chain` の先頭の鍵）、MSO の形（`version` が `"1.0"`、`digestAlgorithm` が `"SHA-256"`、必須のキーと型）、`docType` の一致、IssuerSigned の全要素の digest が MSO の `valueDigests` の同じ名前空間・digestID にあって一致することを検査する。`valueDigests` にあって IssuerSigned にない要素は許す（選択的開示）。証明書の信頼と有効期間は見ない。
- IssuerSigned を読むとき、`nameSpaces` と `issuerAuth` の 2 つのキーだけを持つマップで、各要素が tag 24 のバイト列であることを確かめる。`x5chain` がない、または読めないときは COSE のエラーをそのまま返す。

### Credential エンドポイントでの発行

- `mso_mdoc` の構成の発行は、`komainu-vci` の feature `mdoc` で有効になる。Credential の docType は構成の `doctype`、要素はデータソースが返す名前空間ごとの要素、`deviceKey` は proof の鍵の COSE_Key（`kid` を除く）、バッチ発行では proof ごとに 1 つ発行する。応答の `credential` は IssuerSigned の CBOR の base64url（パディングなし）である。
- 署名は `MdocSigner` が受け持つ。1 つの Credential の署名ごとに、証明書チェーンと鍵を対で固定する。ES256 だけで、発行者の鍵のストアが署名する経路は [`issuer-keys.md`](issuer-keys.md) が扱う。
- 有効期間は次のとおり。`signed` は発行時刻、`validFrom` は `not_before` と発行時刻の遅いほう、`validUntil` は `expires_at` か、なければ `validFrom` に `mdoc_validity`（既定 365 日）を足した時刻である。既定のときは DS 証明書の `notAfter` で打ち切る。明示した `expires_at` が `notAfter` を超える、`validUntil <= validFrom`、発行時刻が証明書の有効期間の外、のどれかなら 500 で拒む（バッチ発行の発行時刻のずらし方は → [credential-issuer のバッチ発行した Credential の発行時刻](../credential-issuer/issuance-time.md)）。
- `status_list` を設定したエンドポイントでは、MSO に Token Status List の参照を入れる。SD-JWT VC と同じく Credential ごとに 1 つ割り当てる。割り当ては、署名器の取得と有効期間の確認の後に行い、失敗した発行で Status List の枠を使わない。mdoc の Credential に付けられる `status` は Status List の参照だけで、自前の `status` を CBOR で渡す口は持たない。
- 500 は本文なしで、ログには `Display` だけを出す。要素の値はログに出さない。
- 構成の誤りは build で拒む。`mso_mdoc` の構成があるのに署名器がない、鍵の結び付けがない（`cryptographic_binding_methods_supported` が空）、`credential_signing_alg_values_supported` に ES256（-7）も ESP256（-9）もない（`issuerAuth` の `alg` は -7 のまま）、proof の `proof_signing_alg_values_supported` に `ES256` 以外がある、のどれかである。feature `mdoc` がないときは `mso_mdoc` の構成を使えない。

## 設計判断の記録

### mdoc の発行者側を `komainu-mdoc` に置く

- 決めたこと: MSO と IssuerSigned の組み立て、外部署名、読み戻しと検査は `komainu-mdoc` に置く。鍵の選択、証明書の信頼、提示はしない。
- 出どころ: #38、PR #184

### digestID と `random` は注入せず OS の乱数で作る

- 決めたこと: digestID と `random` は `komainu-jose` の鍵生成と同じ OS の乱数で作り、乱数源は注入しない。テストは構造と性質で確かめる。
- 理由: `komainu-mdoc` は application に依存しない。
- 却下した案: `SecureRandom` の注入。
- 出どころ: #38、PR #184

### 構成の誤りを build で拒む

- 決めたこと: `mso_mdoc` の構成の誤り（署名器がない、鍵の結び付けがない、署名アルゴリズムに ES256 も ESP256 もない、ES256 以外の proof）は、実行時でなくエンドポイントの build で拒む。
- 出どころ: #38、PR #184

### mdoc で持たないもの

- 決めたこと: 次は持たない。mdoc の提示（DeviceResponse、DeviceSigned、DeviceAuth、SessionTranscript）、ISO 18013-7、Verifier 側の信頼の判断。SHA-384・SHA-512 の digest、decoy digest、`expectedUpdate` の設定。CBOR のクレームの JSON からの変換（要素は `cbor::Value` で渡す）。発行者の鍵を JWKS に載せること（AS の署名鍵とは混ぜない）。`credential_signing_alg_values_supported` の ES256（-7）と ESP256（-9）以外の値。
- 出どころ: #38、PR #184

発行者の証明書（IACA、Document Signer）、鍵のストア、CLI に関する判断は [`issuer-keys.md`](issuer-keys.md) に書く。
