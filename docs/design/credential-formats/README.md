# credential-formats の設計

- 最終更新: 2026-12-08
- 関連仕様: [RFC 9901](https://www.rfc-editor.org/rfc/rfc9901)（SD-JWT）、[draft-ietf-oauth-sd-jwt-vc-28](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-sd-jwt-vc-28)（SD-JWT VC）、[RFC 8949](https://www.rfc-editor.org/rfc/rfc8949)（CBOR）、[RFC 9052](https://www.rfc-editor.org/rfc/rfc9052)・[RFC 9053](https://www.rfc-editor.org/rfc/rfc9053)（COSE）、ISO/IEC 18013-5:2021（mdoc）、[draft-ietf-oauth-status-list-21](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21)（Token Status List）、[RFC 5280](https://www.rfc-editor.org/rfc/rfc5280)（X.509）
- 関連 crate: `komainu-sd-jwt`、`komainu-cose`、`komainu-mdoc`、`komainu-status-list`、`komainu-jose`（`x5c`、`x509`）、`komainu-vci`（JWT VC Issuer Metadata、`MdocSigner`）、`komainu-vc-http`、`komainu-vc-postgres`、`komainu-application`（発行者の鍵のストア）、`komainu-adapter-reqwest`
- 関連する設計書: [ロードマップと領域の一覧](../README.md)、[keys（`komainu-jose` と JWS）](../keys/README.md)、[clients（Wallet Attestation の Status List の確認）](../clients/wallet-attestation.md)、Credential Issuer の設計（→ [credential-issuer](../credential-issuer/README.md)）

## 1. 概要

`credential-formats` は、発行する Credential の形式と、それを支える部品の設計を扱う。SD-JWT（RFC 9901）、SD-JWT VC、CBOR と COSE、mdoc（ISO/IEC 18013-5）の MSO、Token Status List の 5 つの形式と、mdoc・SD-JWT VC・Status List Token の署名に使う X.509 の証明書と発行者の鍵のストアを、それぞれの crate の単位で書く。OpenID4VCI のエンドポイントとプロトコルは `credential-issuer/` が扱い、この領域の crate は Issuer に依存しない（→ [credential-issuer の Credential エンドポイント](../credential-issuer/credential-endpoint.md)）。

利用者は 2 種類を想定している。VC の部品だけをライブラリとして使う開発者は、`komainu-sd-jwt`、`komainu-cose`、`komainu-mdoc`、`komainu-status-list` を単体で使う（HTTP フレームワークや DB は自分で選ぶ）。komainu の Credential Issuer を組み込む開発者と運用者は、これらを `komainu-vci` 経由で使う。

## 2. 責務と範囲

### やっていること

- SD-JWT（RFC 9901）の Issuer 側。オブジェクトのプロパティと配列の要素の選択的開示、入れ子と再帰的な Disclosure、デコイの digest、`cnf` による Holder の鍵の結び付け、`komainu-jose` の鍵か外の署名での署名（`komainu-sd-jwt`）
- SD-JWT VC（draft-28）の Issuer 側。`vct` などのクレームの型付きのセッターと検査、`typ: dc+sd-jwt` の固定、`x5c` つきの署名（`komainu-sd-jwt` の `vc`、`komainu-jose` の `CertificateChain` と `SignOptions::x5c`）、JWT VC Issuer Metadata（`komainu-vci`、`komainu-vc-http`）
- CBOR の決定的なエンコードと厳格なデコード、COSE_Sign1（ES256）の署名と検証と外部署名、`x5chain`、COSE_Key（EC2 P-256 の公開鍵）、`komainu-jose` の生の署名と P-256 の座標の口（`komainu-cose`）
- mdoc の IssuerSignedItem・MSO・`issuerAuth`・IssuerSigned の組み立てと、読み戻しての署名と digest の検査（`komainu-mdoc`）
- X.509 の CSR の作成、信頼アンカーまでのチェーンの検証、mdoc の Document Signer 証明書のプロファイルの検査（`komainu-jose` の `x509`）。発行者の鍵のストアと、CLI `komainu credential-key`（`komainu-application`、`komainu-adapter-postgres`、`komainu-server`）
- Token Status List（draft-21）の Status Issuer と Status Provider。符号化、JWT と CWT の Status List Token、インデックスの割り当て、状態の更新と検索、保存の抽象、HTTP での配布と Aggregation（`komainu-status-list`、`komainu-vc-http`、`komainu-vc-postgres`）。Status List Token の確認器（`StatusListChecker`）

### やらないこと

- Holder 側と Verifier 側の SD-JWT（Disclosure の選択、KB-JWT の作成、SD-JWT と KB-JWT の検証。→ [sd-jwt.md](sd-jwt.md#設計判断の記録)）。SD-JWT VC の Holder・Verifier 側（→ [sd-jwt-vc.md](sd-jwt-vc.md#設計判断の記録)）
- mdoc の提示（DeviceResponse、DeviceSigned、DeviceAuth、SessionTranscript）、ISO 18013-7、Verifier 側の信頼の判断（→ [mdoc.md](mdoc.md#設計判断の記録)）。Combined Issuance（同じリクエストで SD-JWT VC と mdoc を出す。→ [credential-issuer の Combined Issuance](../credential-issuer/server.md#combined-issuance)）
- SD-JWT VC の Type Metadata の作成と公開（起票予定: C-credential-formats-1）。`cnf` の `jwk` 以外の形（起票予定: C-credential-formats-2）。→ [sd-jwt-vc.md](sd-jwt-vc.md#設計判断の記録)
- JWS JSON Serialization（RFC 9901 §8）、`sha-256` 以外の digest、配列の要素へのデコイ（→ [sd-jwt.md](sd-jwt.md#設計判断の記録)）。mdoc の SHA-384・SHA-512 の digest、decoy digest、`expectedUpdate`（→ [mdoc.md](mdoc.md#設計判断の記録)）
- ES256 以外の COSE のアルゴリズムと、P-256 以外の COSE_Key（起票予定: C-credential-formats-4）。CBOR の浮動小数点数・不定長・`undefined`（`Value` に型を持たない設計。→ [cose.md](cose.md#設計判断の記録)）。COSE_Sign、COSE_Mac、COSE_Encrypt、カウンター署名（→ [cose.md](cose.md#設計判断の記録)）
- IACA の運用（IACA 証明書や CRL の発行）と、発行者の証明書の失効の確認（CRL、OCSP。起票予定: C-credential-formats-8。→ [issuer-keys.md](issuer-keys.md#設計判断の記録)）。発行者の鍵の取り込み、自動作成、自動ローテーション（→ [issuer-keys.md](issuer-keys.md#設計判断の記録)）
- Status List の過去時点の取得（起票予定: C-credential-formats-6）、状態を変える HTTP の管理 API、メタデータの `status_list_aggregation_endpoint`、gzip 圧縮、プロセスをまたいだキャッシュの無効化（起票予定: C-credential-formats-7）、CWT 形式の Status List Token の確認（起票予定: C-clients-1）。→ [status-list.md](status-list.md#設計判断の記録)
- OpenID4VCI のエンドポイントとプロトコル（Credential エンドポイント、Credential Offer、メタデータ、Nonce、Deferred、Key Attestation など。→ [credential-issuer](../credential-issuer/README.md)）

## 3. 構成

```mermaid
graph LR
  sdjwt[komainu-sd-jwt<br/>SD-JWT, SD-JWT VC]
  cose[komainu-cose<br/>CBOR, COSE]
  mdoc[komainu-mdoc<br/>MSO, IssuerSigned]
  sl[komainu-status-list<br/>Status List]
  jose[komainu-jose<br/>x5c, x509]
  vci[komainu-vci]
  vchttp[komainu-vc-http]
  vcpg[komainu-vc-postgres]
  app[komainu-application<br/>CredentialKeyService]
  reqwest[komainu-adapter-reqwest]
  sdjwt --> jose
  cose --> jose
  mdoc --> cose
  mdoc --> jose
  sl --> cose
  sl --> jose
  vci --> sdjwt
  vci -.mdoc.-> mdoc
  vci -.status-list.-> sl
  vchttp --> vci
  vchttp -.status-list.-> sl
  vchttp --> rs[komainu-resource-server]
  vcpg -.vci.-> vci
  vcpg -.status-list.-> sl
  app --> jose
  reqwest --> sl
```

| crate | 役割 | 設計 |
|---|---|---|
| `komainu-sd-jwt` | SD-JWT の Issuer 側と、`vc` モジュールの SD-JWT VC | [sd-jwt.md](sd-jwt.md)、[sd-jwt-vc.md](sd-jwt-vc.md) |
| `komainu-cose` | CBOR と COSE（COSE_Sign1、COSE_Key）。`cbor` モジュールを持つ | [cose.md](cose.md) |
| `komainu-mdoc` | mdoc の IssuerSigned と MSO | [mdoc.md](mdoc.md) |
| `komainu-status-list` | Token Status List。HTTP と DB は持たない | [status-list.md](status-list.md) |
| `komainu-jose` | `x5c` の証明書チェーンと `x509`（CSR、チェーンの検証、Document Signer のプロファイル） | [sd-jwt-vc.md](sd-jwt-vc.md)、[issuer-keys.md](issuer-keys.md) |
| `komainu-vci` | JWT VC Issuer Metadata の型、`MdocSigner`、`mso_mdoc` の発行（feature `mdoc`）と Status List の割り当て（feature `status-list`） | → [credential-issuer](../credential-issuer/README.md) |
| `komainu-vc-http` | JWT VC Issuer Metadata と Status List の HTTP の入口 | [sd-jwt-vc.md](sd-jwt-vc.md)、[status-list.md](status-list.md) |
| `komainu-vc-postgres` | `komainu-status-list` の Postgres のストア | [status-list.md](status-list.md) |
| `komainu-application`、`komainu-domain`、`komainu-adapter-postgres` | 発行者の鍵のストア（`CredentialKeyService`、`credential_signing_keys`） | [issuer-keys.md](issuer-keys.md) |
| `komainu-adapter-reqwest` | Status List Token の取得（SSRF を防ぐ） | [status-list.md](status-list.md) |

- 形式の crate（`komainu-sd-jwt`、`komainu-cose`、`komainu-mdoc`、`komainu-status-list`）は Issuer の crate（`komainu-vci`）に依存しない。ほかの komainu の crate への依存は `komainu-jose` と `komainu-cose` だけである。`komainu-vci` はこれらを feature で選んで使う（`mdoc` が `komainu-mdoc` と `komainu-cose`、`status-list` が `komainu-status-list`）。
- 認可サーバー（`komainu-application`、`komainu-http`）から、形式の crate への依存はない。認可サーバー側の機能（`openid_credential` の `authorization_details`、`pre-authorized_code` グラント）は [credential-issuer の認可サーバー側](../credential-issuer/authorization-server.md) が扱う。発行者の鍵のストアだけは `komainu-application` と `komainu-domain` に置き、`komainu-jose` の `x509` に依存する。
- 公開の順序は `komainu-jose`、`komainu-cose`、`komainu-status-list`、`komainu-mdoc`、`komainu-sd-jwt` の順で、`komainu-vci` はこれらより後である（→ [library §4.6 公開の順序の検証](../library/README.md#46-公開の順序の検証)）。
- チェックリストは `docs/security/` にあり、RFC 9901、SD-JWT VC、RFC 8949、RFC 9052 と RFC 9053、ISO/IEC 18013-5、Token Status List の各表が、要件ごとの状態を持つ。

## 4. 振る舞いの決定

- [SD-JWT](sd-jwt.md#振る舞いの決定): JSON Pointer による開示の指定と処理の順、入力の検査（`iss`・`exp`・`nbf`・`cnf` と `aud` の開示の禁止）、ソルトとデコイ、署名の 2 つの口。
- [SD-JWT VC](sd-jwt-vc.md#振る舞いの決定): `vct` などのセッターと検査、`typ: dc+sd-jwt` の固定、`x5c` と `CertificateChain`、JWT VC Issuer Metadata。
- [CBOR と COSE](cose.md#振る舞いの決定): 決定的なエンコードと厳格なデコード、COSE_Sign1 と外部署名、`x5chain`、COSE_Key。
- [mdoc](mdoc.md#振る舞いの決定): IssuerSigned と MSO の形、読み戻しと検査、Credential エンドポイントでの有効期間と Status List の参照。
- [発行者の鍵と証明書](issuer-keys.md#振る舞いの決定): CSR、チェーンの検証と Document Signer のプロファイル、鍵のストアと選び方、`credential-key` の CLI と `[credential_keys]`。
- [Token Status List](status-list.md#振る舞いの決定): 符号化、Status List Token、割り当て、状態の更新、配布の HTTP、ストア、確認器。

## 5. 設計判断の記録

- [SD-JWT](sd-jwt.md#設計判断の記録): 別の crate にする、JSON Pointer、署名の 2 つの口、SHA-256 だけ、Issuer 側だけ。
- [SD-JWT VC](sd-jwt-vc.md#設計判断の記録): `komainu-sd-jwt` の `vc` モジュール、型付きのセッター、`x509-cert`、証明書は呼び出し側が渡す、JWT VC Issuer Metadata、作らないもの、draft-28 に固定する。
- [CBOR と COSE](cose.md#設計判断の記録): 自前で実装する、`cbor` モジュールと `Value`、鍵に `komainu-jose` の型を使う、ES256 だけ、厳格なデコード。
- [mdoc](mdoc.md#設計判断の記録): `komainu-mdoc` に置く、乱数を注入しない、構成の誤りを build で拒む、持たないもの。
- [発行者の鍵と証明書](issuer-keys.md#設計判断の記録): チェーンの検証の自作、RustCrypto の利用、テスト用の CA、鍵のストア、`notBefore` が最新の鍵。
- [Token Status List](status-list.md#設計判断の記録): 専用の crate、`miniz_oxide`、署名のトレイト、ランダムな割り当て、Postgres と HTTP の置き場、確認器の置き場、CWT の型をラベル 16 に書く、持たないもの。

## 6. 未対応と今後

| 内容 | Issue |
|---|---|
| SD-JWT VC の Type Metadata（§5〜§6）を作って公開するかを決める | （起票予定: C-credential-formats-1） |
| SD-JWT VC の `cnf` に `jwk` 以外（`kid`、`jkt`、`x5t#S256` など）を使えるようにするかを決める | （起票予定: C-credential-formats-2） |
| SD-JWT VC と Token Status List が RFC になったら、準拠する版を更新して差分を点検する | （起票予定: C-credential-formats-3） |
| COSE と発行者の鍵で ES256 以外（ES384、EdDSA など）に対応するかを決める | （起票予定: C-credential-formats-4） |
| Status List Token の過去時点の取得（`time` クエリ、draft-21 §8.4）に対応するかを決める | （起票予定: C-credential-formats-6） |
| 別のプロセスでの Status List の状態の更新を、配布しているプロセスのキャッシュにすぐ反映するかを決める | （起票予定: C-credential-formats-7） |
| Wallet Attestation と Key Attestation の失効の確認で CWT 形式の Status List Token に対応するかを決める | （起票予定: C-clients-1） |
| Wallet Attestation と Key Attestation の証明書チェーンの失効（CRL、OCSP）を確認するかを決める | （起票予定: C-clients-2） |
| 発行者の証明書チェーンの失効を、証明書の取り付けのときに確かめるかを決める | （起票予定: C-credential-formats-8） |
