# Nonce エンドポイントと proof の検証

- 最終更新: 2026-12-08
- 関連仕様: [OID4VCI 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html) §7（Nonce エンドポイント）、§8.2.1.1（`jwt` proof）、§13.8（`c_nonce` の使い回し）、Appendix F.1（proof の種類）、[RFC 7515](https://www.rfc-editor.org/rfc/rfc7515)（JWS）、[RFC 2104](https://www.rfc-editor.org/rfc/rfc2104)（HMAC）
- 関連 crate: `komainu-vci`、`komainu-vc-http`、`komainu-jose`
- 関連する設計書: [credential-issuer](README.md)、[metadata.md](metadata.md)、[credential-endpoint.md](credential-endpoint.md)、[keys §4.14 JWS の検証](../keys/README.md#414-jws-の検証)、[keys §4.19 DPoP の Proof の検証](../keys/README.md#419-dpop-の-proof-の検証)、チェックリスト [OpenID4VCI](../../security/oid4vci.md)

ウォレットが鍵の所有を示す proof（`jwt` 形式）の鮮度を、`c_nonce` で確かめる。ナンスは HMAC で守った自己完結の文字列で、保存先を持たない。`ProofVerifier` は proof の JWT を、署名、ヘッダー、クレーム、ナンスの順に検査し、通った公開鍵を Credential の `cnf` に入れる値として返す。Key Attestation と `attestation` の proof の種類は [key-attestation.md](key-attestation.md) に書く。

## 振る舞いの決定

### ナンスの形と発行

- ナンスは、版、発行時刻、乱数と、それに対する HMAC-SHA256 の MAC を並べた 57 バイトを、base64url で書いた 76 文字である。MAC の入力には、用途のラベル `komainu-vci c_nonce\0` を前に付ける。ラベルは、同じ秘密がほかの用途に使い回されたときに、MAC を分けるためである。
- 鍵 `NonceKey` は 32 バイト以上の秘密で、これ未満は作れない。CSPRNG で作った値を使い、パスフレーズは使わない。ナンスは公開されるので、弱い秘密はオフラインで総当たりされる。複数インスタンスで同じ鍵を共有すれば、保存先なしに互いのナンスを検査できる。
- 有効期間（TTL）は既定で 300 秒、設定できる範囲は 1〜3600 秒である。発行時刻から TTL 未満なら通り、TTL 以上経つと期限切れである。
- ナンスは期限までなら何度でも使える（OID4VCI §13.8 が許す）。使用済みを記録しないので、記録のための port も後始末も要らない。
- `NonceKey` を切り替えると、古い鍵のナンスは `invalid_nonce` になり、ウォレットが取り直す。古い鍵での検査は行わない。
- 検査の失敗は理由つき（`NonceRejection`）で区別するが、ウォレットには `invalid_nonce` としか返さない。理由はログのためである。

### Nonce エンドポイント

- `POST {nonce_endpoint}` に 200 と `{"c_nonce":"<76 文字>"}` を返す。`Content-Type: application/json;charset=UTF-8`、`Cache-Control: no-store`、`Access-Control-Allow-Origin: *` を付ける。本文は読まない。`GET` は 405 である。
- パスは識別子から導いたもの（[metadata.md](metadata.md#識別子と-url)）で、`nonce_router`（`komainu-vc-http`）が配信する。メタデータが `nonce_endpoint` を載せるのは、鍵の束縛を持つ構成があるときだけで、その構成があるときは `nonce_router` も載せる。
- 乱数の取得に失敗したときは 500 で、本文は空である。
- 応答に `DPoP-Nonce` は付けない（起票予定: C-security-3）。

### proof の検証

次の順に確かめ、最初の失敗を返す。署名の検証より前の手順は、許していないアルゴリズムの鍵で署名を検証しないためである。

1. 要求した構成が存在し、鍵の束縛を持つ。なければ `unknown_credential_configuration`、鍵の束縛がなければ `invalid_credential_request`（`KeyBindingNotSupported`）。
2. proof が 8192 バイト（`jws::DEFAULT_MAX_TOKEN_LEN`）以下であること。超えれば署名を検証せずに `invalid_proof` である。
3. `jws::peek_header` でヘッダーを読み、`alg` が構成の `proof_signing_alg_values_supported`（`ES256`、`RS256` のうち宣言したもの）にあること。
4. `kid` を持たないこと（`kid` の禁止は jose でなく vci が見る。jose は DPoP の Proof で `kid` を許すため）。`jwt` の proof は `jwk` ヘッダーの鍵で署名する。`x5c` や DID の解決は行わない（起票予定: C-security-2）。
5. `jws::verify_embedded_jwk` で、`typ` が `openid4vci-proof+jwt` であること（jose が照合する）と、`jwk` ヘッダーの公開鍵で署名が通ること。秘密鍵のパラメーターを含む `jwk` は拒む。jose は `x5c`・`x5u`・`jku` のヘッダーも拒む（鍵の出どころを 1 つにするため）。
6. クレームを読む。`aud` は文字列で、Issuer の識別子と等しい。配列は受けない（Appendix F.1 は「Credential Issuer の識別子」とだけ書き、RFC 7519 の配列は使わない）。`iat` は整数である。`iss` は任意で、あればアクセストークンの `client_id` と等しい。`nonce` は必須である（仕様は `nonce_endpoint` を任意とするが、鍵の束縛を持つ構成では再送を防ぐため、必ずナンスを求める。ないときは `invalid_proof`）。`iat` は小数を受け付けない。
7. ナンスを検査する。`iat` は、ナンスの発行時刻から許容幅（leeway）を引いた時刻以上、現在時刻に許容幅を足した時刻以下である。許容幅は既定 60 秒で、0〜300 秒に設定できる。

失敗は `ProofError` の `error_code()` で、`invalid_proof`（署名、ヘッダー、クレーム）、`invalid_nonce`（ナンス）、`unknown_credential_configuration`、`invalid_credential_request` に分ける。Credential エンドポイントはこれを 400 の `error` にする。成功なら公開鍵、`iat`、`iss` を持つ `VerifiedProof` を返す。

## 設計判断の記録

### ナンスを HMAC で守った自己完結の文字列にする

- 決めたこと: ナンスは HMAC-SHA256 で守った版・時刻・乱数・MAC の文字列にし、使用済みを記録しない。期限までの使い回しを許す。
- 理由: 保存先も後始末も要らず、複数インスタンスでも鍵を共有するだけで動く。OID4VCI §13.8 が使い回しを許す。
- 却下した案: ストアに保存して使い捨てにする（ストアの抽象と後始末が要る）。ナンスを AEAD で暗号化する（隠す情報がない）。
- 出どころ: #36、PR #174

### proof の署名検証を `komainu-jose` に置く

- 決めたこと: `jwk` ヘッダーの鍵での署名検証を、jose の `verify_embedded_jwk` として公開する。DPoP の Proof の検証と共用する。
- 理由: 署名と鍵の読み取りを 1 か所にまとめ、`alg: none` や秘密鍵の混入の防止を jose の既存の検査に任せられる。
- 却下した案: `komainu-vci` で `peek_header` と `VerifyingKey::from_jwk` を組み合わせる（ヘッダーの JSON を 2 度読む実装が vci に漏れる）。
- 出どころ: #36、#32、PR #174

### proof のクレームを `serde` の derive で読む

- 決めたこと: クレームは名前つきフィールドの derive で読み、重複キーをエラーにする。`komainu-jose` の `jwt::decode` は使わない。
- 理由: 既存の依存で済み、`jwt::decode` は `iss` と `exp` を必須にするので proof に合わない。
- 出どころ: #36、PR #174

### HMAC に `hmac` と `sha2` を使う

- 決めたこと: RustCrypto の `hmac` と `sha2` を使う。
- 理由: すでに Cargo.lock にある。
- 却下した案: `ring`（新しい依存）。
- 出どころ: #36、PR #174

### proof の種類を `jwt` だけにする

- 決めたこと: この文書で扱う proof は `jwt` で（`attestation` は [key-attestation.md](key-attestation.md) が扱う）、`di_vp` は持たない（起票予定: C-security-1）。`x5c`、DID、`trust_chain` の鍵の解決も持たない（起票予定: C-security-2）。
- 理由: HAIP が使うのは `jwt` で、`jwk` ヘッダーの鍵なら外部の解決を持たずに検証できる。
- 出どころ: #36、#39、PR #174
