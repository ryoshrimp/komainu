# Credential Request・Response の暗号化

- 最終更新: 2026-12-08
- 関連仕様: [OID4VCI 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html) §8.2（`credential_response_encryption`）、§8.3.1.2、§9.1、§10（暗号化）、§12.2.4（メタデータの暗号化のメンバー）、[RFC 7516](https://www.rfc-editor.org/rfc/rfc7516)（JWE）
- 関連 crate: `komainu-vci`、`komainu-jose`（`jwe`）、`komainu-domain`、`komainu-application`（発行者鍵ストア）、`komainu-adapter-postgres`、`komainu`（`StoreRequestDecryptionKeys`）、`komainu-server`
- 関連する設計書: [credential-issuer](README.md)、[metadata.md](metadata.md)、[credential-endpoint.md](credential-endpoint.md)、[deferred-and-notification.md](deferred-and-notification.md)、[server.md](server.md)、[keys §4.21 JWE の暗号化と復号](../keys/README.md#421-jwe-の暗号化と復号)、[credential-formats §発行者の鍵と証明書](../credential-formats/issuer-keys.md)、チェックリスト [OpenID4VCI](../../security/oid4vci.md)

Credential Request の復号、Credential Response（Deferred を含む）の暗号化、メタデータの暗号化の情報の公開、復号鍵の供給を扱う。JWE の暗号化と復号そのもの（アルゴリズム、`zip=DEF` の圧縮と上限つきの伸長）は [keys §4.21](../keys/README.md#421-jwe-の暗号化と復号) にあり、ここは Credential Issuer がそれをどう使うかを決める。Notification は暗号化しない。

## 振る舞いの決定

### 設定とメタデータ

- 要求の暗号化（`RequestEncryption`）は、復号鍵の供給元（`DecryptionKeySource`）、受け付ける `enc`（既定は `A128GCM`・`A256GCM`）、受け付ける `zip`（既定は空）、平文の要求を拒むか（既定は拒まない）を持つ。応答の暗号化（`ResponseEncryption`）は、受け付ける `alg`（既定は `ECDH-ES`、`ECDH-ES+A128KW`、`ECDH-ES+A256KW`、`RSA-OAEP-256` の全部）、`enc`、`zip`、必須かを持つ。
- `ResponseEncryption` だけを設定すると、メタデータの組み立てが失敗する。応答を暗号化するなら要求も暗号化しなければならないためである（§8.2）。`enc` や `alg` の列が空のときも失敗する。`zip` の列が空なのは「圧縮なし」の意味で、エラーではない。
- メタデータには、設定したときだけ次のメンバーを出す。`credential_request_encryption` は `jwks`、`enc_values_supported`、`zip_values_supported`（空でないときだけ、`enc` の直後）、`encryption_required` を持つ。`credential_response_encryption` は `alg_values_supported`、`enc_values_supported`、`zip_values_supported`（空でないときだけ）、`encryption_required` を持つ。メンバーの位置は `display` の後で、構成のマップの前である。
- `jwks` には、供給元が返す鍵の公開 JWK を、供給元の順（新しいものが先）に並べる。`kid` のない鍵は使わず（警告を出して飛ばし）、載せない。供給元が鍵を返さなければ `"keys": []` になる。秘密の成分は出さない。鍵は非同期に取るので、配信する文書は `CredentialIssuerMetadata::document` が組み立てる（`Serialize` の出力は `jwks` を持たない）。鍵を取れなければ、配信は 500（`Cache-Control: no-store`）である。

### 要求の受け取り

Credential エンドポイントと Deferred Credential エンドポイントで共通である。

1. `Content-Type` のメディアタイプ（パラメーターは無視し、大文字と小文字を区別しない）で分ける。
   - `application/json` は平文で、要求の暗号化が必須なら 400 `invalid_encryption_parameters` である。
   - `application/jwt` は暗号化した要求で、要求の暗号化を設定していなければ 400 `invalid_credential_request` である。
   - それ以外は 400 `invalid_credential_request` である。
2. 暗号化した要求は、本文を UTF-8 として読み、JWE のヘッダーを見る。ヘッダーに `kid` がない、`enc` が受け付ける値にない、`zip` が受け付ける値にない、`crit` がある、のどれでも 400 `invalid_encryption_parameters` である。供給元が鍵を返せなければ 500、復号に失敗すれば 400 `invalid_encryption_parameters` である。伸長後の平文は 64 KiB 以下でなければならない（本文の上限と同じ）。復号した平文を、平文の要求と同じに扱う。
3. 要求の `credential_response_encryption` を検査する。これは proof の検証より前に行う。
   - 値がオブジェクトでない、`jwk` がオブジェクトでない、`enc` が文字列でない、`zip` が文字列でない、のどれでも 400 `invalid_encryption_parameters` である。ほかの未知のメンバーは無視する。
   - 応答の暗号化を設定していない、要求が平文だった、`jwk` が鍵として読めない（`alg` のない JWK を含む）、`alg` が受け付ける値にない、`enc` が受け付ける値にない、`zip` が受け付ける値にない、のどれでも 400 `invalid_encryption_parameters` である。
   - `credential_response_encryption` がなく、応答の暗号化が必須なら、400 `invalid_encryption_parameters` である。

### 応答

- 成功の応答（Credential の 200 と 202、Deferred の 200 と 202）は、要求が指定した鍵と `enc`（と `zip`）で JWE に暗号化し、`Content-Type: application/jwt`、`Cache-Control: no-store` で返す。指定がなければ平文の JSON である。暗号化の失敗は、鍵を検査済みなので内部の不具合として 500 である。
- エラーの応答（400、401、500）は暗号化しない（§8.3.1.2）。証明が不正な暗号化した要求は、平文の 400 `invalid_proof` である。
- Deferred では、最初の Credential Request の `credential_response_encryption` を保存しない。Deferred Credential Request に指定があればそれで暗号化し、なければ暗号化しない（§9.1）。
- Notification は、`application/json` だけを受け付ける。`application/jwt` は 400 `invalid_notification_request` である。

### サーバーの設定

`[credential_issuer.request_encryption]` は、`keys`（JWK Set のファイル）、`enc_values`、`zip_values`、`required` である。`[credential_issuer.response_encryption]` は、`enc_values`、`zip_values`、`required` である。応答の鍵はウォレットのものなので、`keys` は指定できない。`zip_values` に `DEF` 以外を書くと設定の誤りである。検査は [server.md](server.md#検査) にある。サーバーは復号鍵を JWK Set のファイルから読み、発行者鍵ストアの `request-encryption` の鍵は使わない（起票予定: C-credential-issuer-9）。

### 発行者鍵ストアの `request-encryption`

ライブラリの利用者は、発行者鍵ストア（[credential-formats §発行者の鍵と証明書](../credential-formats/issuer-keys.md)）で復号鍵を管理できる。

- 鍵の用途 `request-encryption` は、証明書を持たない。作った鍵はすぐ使われ、状態は常に有効である。鍵は P-256 で、JWE の `alg` は用途から `ECDH-ES` に決まるので保存しない。一覧の表示にも `alg` は出さない。
- `komainu credential-key create --usage request-encryption` が作る。`--subject` は取らず、指定すると終了コード 2 である（`mdoc`・`sd-jwt-vc`・`status-list` では `--subject` が必須で、ないと終了コード 2 である）。出力は `kid: <kid>`（JSON なら `{"kid":"<kid>"}`）である。`list` は証明書のない形で出し、`revoke` は用途を問わず消す。`attach-cert` を `request-encryption` の鍵に使うと、終了コード 2 である。
- 鍵の生成は専用の操作（`create_request_encryption_key`）で、汎用の `create` と `current` は `request-encryption` を受けない。
- facade の `StoreRequestDecryptionKeys` が、ストアの `request-encryption` の鍵を `DecryptionKeySource` として渡す。鍵は作成の新しい順に並べ、失効した鍵は含めない。60 秒キャッシュし、作成と失効でキャッシュを消す。ストアが失敗すると、供給元は鍵を取れないとして応答する（メタデータと暗号化した要求は 500 で、平文の要求は影響を受けない）。
- 鍵の交換は手で行い、自動のローテーションは持たない。新しい鍵を作ると、新旧の 2 本が `jwks` に載り、ウォレットはどちらでも暗号化できる。メタデータの `Cache-Control: max-age=3600` と鍵のキャッシュ 60 秒が過ぎてから、古い鍵を `revoke` する。

## 設計判断の記録

### 復号鍵の供給元を trait にする

- 決めたこと: 復号鍵は `DecryptionKeySource`（新しいものを先に並べる）で供給し、固定の鍵の `StaticDecryptionKeys` を添える。
- 理由: メタデータの `jwks` と、要求の復号の両方に同じ供給元を使う。
- 出どころ: #36、PR #186

### メタデータの配信を非同期の `document` 経由にする

- 決めたこと: `CredentialIssuerMetadata` は `IntoResponse` を実装せず、`jwks` を含めた文書を `document`（バイト列は `document_bytes`）で組み立てて配信する。`Serialize` の出力は `jwks` を持たない。
- 理由: `jwks` は鍵の供給元から非同期に取るので、同期の変換では組み立てられない。
- 出どころ: #36、PR #186

### エラー応答を暗号化しない

- 決めたこと: 400、401、500 の応答は暗号化しない。
- 理由: OID4VCI §8.3.1.2 に従う。
- 出どころ: #36、PR #186

### Deferred の応答の暗号化の指定を保存しない

- 決めたこと: 最初の Credential Request の `credential_response_encryption` を `IssuanceStore` に保存せず、Deferred Credential Request の指定だけで暗号化する。
- 理由: §9.1 が Deferred Credential Request に指定を求める。`IssuanceStore` の形を変えずに済む。
- 出どころ: #36、PR #186

### 圧縮は設定した値だけを受け付ける

- 決めたこと: 要求の `zip` と応答の `zip` は、`zip_values` に設定した値だけを受け付ける。既定は空である。
- 理由: 暗号化前の圧縮は、攻撃者が平文の一部を操れると圧縮後の長さから中身が漏れうる（RFC 8725 §3.6）。圧縮の判断の全体は [keys §5 zip=DEF](../keys/README.md#zipdef-は許した値だけを読み認証の後に上限つきで伸長する) にある。適合テスト（`oid4vci-1_0-issuer-happy-flow` の暗号化の変種）が `zip=DEF` を付けた要求を送るので、適合テストの設定は両方を有効にする（→ [conformance §4.1](../conformance/README.md#41-環境と実行)）。
- 出どころ: #39、PR #193

### 復号鍵を発行者鍵ストアの用途にする

- 決めたこと: 発行者鍵ストアに `request-encryption` の用途を設け、証明書を持たない P-256 の鍵を、署名の鍵と同じ封印と CLI で管理できるようにする。
- 理由: 理由の記録はない。
- 出どころ: #36、PR #186
