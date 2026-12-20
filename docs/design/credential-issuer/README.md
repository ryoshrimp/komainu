# credential-issuer の設計

- 最終更新: 2026-12-20
- 関連仕様: [OpenID for Verifiable Credential Issuance 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html)（OID4VCI。付録 D の Key Attestation、§10 の暗号化、§15.4.1 を含む）、[OpenID4VC HAIP 1.0](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html)、[RFC 7516](https://www.rfc-editor.org/rfc/rfc7516)（JWE）、[RFC 9396](https://www.rfc-editor.org/rfc/rfc9396)（RAR）、[RFC 6750](https://www.rfc-editor.org/rfc/rfc6750)（Bearer）、[RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)（DPoP）、[RFC 8414](https://www.rfc-editor.org/rfc/rfc8414)（メタデータの URL）、[draft-ietf-oauth-status-list-21](https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/21/)
- 関連 crate: `komainu-vci`、`komainu-vc-http`、`komainu-vc-postgres`、`komainu-resource-server`、`komainu-application`（`CredentialDatasets`、`PreAuthorizationService`、発行者鍵ストア）、`komainu-domain`、`komainu-http`、`komainu-status-list`、`komainu-jose`（`jwe`）、`komainu-adapter-reqwest`、`komainu-server`、`komainu`（facade）
- 関連する設計書: [ロードマップと領域の一覧](../README.md)、[credential-formats（Credential の形式と Status List）](../credential-formats/README.md)、[core（`authorization_details`）](../core/rar.md)、[tokens（`authorization_details` のトークンへの反映）](../tokens/README.md#410-authorization_detailsrfc-9396)、[resource-server（Bearer と DPoP）](../resource-server/README.md)、[keys（拡張点）](../keys/README.md#拡張の契約)、[keys §4.21 JWE](../keys/README.md#421-jwe-の暗号化と復号)、[clients（Wallet Attestation）](../clients/wallet-attestation.md)、[library（crate の境界）](../library/README.md)、[site](../site/README.md)

## 1. 概要

`credential-issuer` は、OpenID4VCI 1.0 の Credential Issuer の設計を扱う。ウォレットに Verifiable Credential を発行する側のメタデータ、Nonce エンドポイントと proof の検証、Credential エンドポイント、Credential Offer、Deferred Credential と Notification、それと組む認可サーバー側の VC 固有の機能（`openid_credential` の `authorization_details`、Pre-Authorized Code グラント）に加え、Key Attestation、バッチ発行した Credential の発行時刻、Credential Request・Response の暗号化、`komainu-server` への組み込みを扱う。

Credential Issuer は OAuth の保護されたリソースにあたる。アクセストークンは `komainu-resource-server` が確かめ、Credential の中身は [credential-formats](../credential-formats/README.md) の crate が作る。`komainu-vci` は HTTP のフレームワークも DB も持たない。利用者は、部品を自分で組むライブラリの開発者と、`komainu` の facade やサーバーで組み込みで使う開発者・運用者の 2 種類を想定している。

## 2. 責務と範囲

### やっていること

- Credential Issuer のメタデータ。型と builder での組み立てと検査、エンドポイントの URL の導出、`/.well-known/openid-credential-issuer` での配信（`komainu-vci`、`komainu-vc-http`）
- Nonce エンドポイントと、HMAC で守った自己完結の `c_nonce`。`jwt` proof の検証（署名、クレーム、ナンス）
- Credential エンドポイント。構成の決定と認可（`scope` か `authorization_details`）、proof の検証、バッチ発行、SD-JWT VC と mdoc の組み立てと署名、Token Status List の割り当て
- Credential Offer。型、by value と by reference の URI、by reference の配信とストア、QR コード
- Deferred Credential エンドポイントと Notification エンドポイント、待ち状態と通知の記録（`IssuanceStore`）
- 認可サーバー側の VC 固有の機能。`CredentialDatasets` port、`openid_credential` の検証と `credential_identifiers` の付与、Pre-Authorized Code グラントと `tx_code`、`issuer_state`
- Key Attestation。構成ごとの任意と必須、`jwt` proof の `key_attestation` ヘッダーと `attestation` proof、`x5c` とトラストアンカーでの検証、`status` の確認、`attested_keys` ごとの発行（[key-attestation.md](key-attestation.md)）
- バッチ発行した Credential の発行時刻のずらし方（`IssuanceTime`）（[issuance-time.md](issuance-time.md)）
- 同じ `scope` を持つ構成の Credential Type をそろえる検査（[metadata.md](metadata.md#credential-の構成)）
- Credential Request・Response の暗号化と圧縮、メタデータの暗号化のメンバー、復号鍵の供給、発行者鍵ストアの `request-encryption`（[encryption.md](encryption.md)）
- `komainu-server` への組み込み。`[credential_issuer]` の検査と配線、クレームの保存、CLI（`credential-data`、`credential-offer`、`credential-status`）、Combined Issuance（[server.md](server.md)）
- `komainu-vci` の HTTP を使わない入口、`komainu-vc-http`、`komainu-vc-postgres` の役割分担と store の適合性テスト（[crates.md](crates.md)）。crate の構成、依存、公開の順序は [library §5 VC にもアダプター crate を作る](../library/README.md#vc-にもアダプター-crate-を作る)
- Credential 発行の手引き（`docs/credential-issuance.md`）の範囲、AS 一般の記述との分担、example `wallet_proofs`（[guide.md](guide.md)）
- 保護リソース側の入口。`VerifiedToken` の `authorization_details`、`Authenticated::insufficient_scope`（→ [resource-server](../resource-server/README.md)）

### やらないこと

- 形式の中身（SD-JWT、SD-JWT VC、mdoc、COSE、Status List の符号化と配布）。→ [credential-formats](../credential-formats/README.md)
- 匿名のウォレットでの Pre-Authorized Code のトークン要求（AS メタデータは `pre-authorized_grant_anonymous_access_supported: false`）。→ [authorization-server.md](authorization-server.md#設計判断の記録)（#234）
- proof の種類 `di_vp`（#247）、鍵の取り方の `x5c`・DID・`trust_chain`（#248）、Nonce エンドポイントの `DPoP-Nonce`（#249）。→ [nonce-and-proof.md](nonce-and-proof.md#設計判断の記録)
- `jwt_vc_json`、`jwt_vc_json-ld`、`ldp_vc` の形式（#236）。→ [metadata.md](metadata.md#設計判断の記録)
- `Accept-Language` による表示の絞り込み、CORS のプリフライト（`OPTIONS`）への応答（#235）、色の CSS としての検査、`http` のロゴ。→ [metadata.md](metadata.md#設計判断の記録)
- ナンスの使い捨てと、古い `NonceKey` での検査。→ [nonce-and-proof.md](nonce-and-proof.md#振る舞いの決定)
- 通知による Status List の自動の失効、待つ間に埋め込む側から発行を押し込む API、`tx_code` の利用者への送達。→ [deferred-and-notification.md](deferred-and-notification.md#設計判断の記録)、[offer.md](offer.md#振る舞いの決定)
- 署名付きの Credential Issuer メタデータ（#203）、要求の JSON の重複キーの検出（#233）
- Key Attestation の、JWT 以外の形式、クライアントごとのトラストアンカー、`key_storage`・`user_authentication` の値の強さの解釈（完全一致だけを見る）、`x5c` のチェーンの失効（CRL、OCSP。#223）、CWT 形式の Status List Token（#222）、`status` を確かめる Status List の署名者を別のアンカーで検証すること（#239）。→ [key-attestation.md](key-attestation.md#設計判断の記録)
- 発行時刻のずらしで、内部の記録の時刻を変えること、時刻を未来へずらすこと、証明書の `notAfter` で値がそろうことへの対処。→ [issuance-time.md](issuance-time.md#振る舞いの決定)
- `DEF` 以外の圧縮、既定で `zip` を受け付けること、Notification の暗号化。→ [encryption.md](encryption.md#設計判断の記録)
- `scope` を持つ構成が 1 つもない構成を拒むこと、型が同じ構成が `scope` を共有するのを拒むこと。→ [metadata.md](metadata.md#設計判断の記録)
- サーバーの CLI での Pre-Authorized Code の Offer（HAIP が authorization_code に固定しているため。ライブラリでは使える）、Credential 構成のデータベース管理（設定ファイルで定義する）、VCI の復号鍵の自動ローテーション（手で交換する）、ユーザーの削除と連動した保存したクレームの削除（#237）、構成の `claims` の `path` の配列の添字と `null`（#238）、サーバーの復号鍵に発行者鍵ストアの `request-encryption` を使うこと（#240）。→ [server.md](server.md#サーバーで対応しないもの)、[encryption.md](encryption.md#サーバーの設定)
- 1 回の Credential Request で複数の形式を返す機能（Combined Issuance は結合テストで示す）。→ [server.md](server.md#combined-issuance)

## 3. 構成

```mermaid
graph LR
  wallet[ウォレット]
  as[認可サーバー<br/>CredentialDatasets<br/>PreAuthorizationService]
  vchttp[komainu-vc-http<br/>axum の Router]
  vci[komainu-vci<br/>メタデータ, Nonce, proof<br/>Credential, Deferred, Notification, Offer]
  rs[komainu-resource-server<br/>BearerLayer]
  formats[credential-formats<br/>sd-jwt, mdoc, status-list]
  vcpg[komainu-vc-postgres<br/>IssuanceStore, OfferStore]
  wallet --> vchttp
  wallet --> as
  vchttp --> rs
  vchttp --> vci
  vci --> formats
  vcpg --> vci
```

| 部品 | 役割 | 設計 |
|---|---|---|
| `komainu-vci` | メタデータ、Nonce と proof、`CredentialEndpoint`（Credential、Deferred、Notification）、`CredentialOffer` と配信、QR。HTTP と DB を持たない | [metadata.md](metadata.md)、[nonce-and-proof.md](nonce-and-proof.md)、[credential-endpoint.md](credential-endpoint.md)、[deferred-and-notification.md](deferred-and-notification.md)、[offer.md](offer.md)、[key-attestation.md](key-attestation.md)、[issuance-time.md](issuance-time.md)、[encryption.md](encryption.md)、[crates.md](crates.md#http-を使わない入口) |
| `komainu-vc-http` | axum の `Router`。メタデータ、JWT VC Issuer Metadata、Nonce、Credential Offer、Credential（`BearerLayer` の内側）、Status List | [credential-endpoint.md](credential-endpoint.md#入口と責務の分け方)、[crates.md](crates.md#komainu-vc-http) |
| `komainu-vc-postgres` | `IssuanceStore`、`CredentialOfferStore`、`StatusListStore` の Postgres 実装（feature `vci`、`status-list`） | [deferred-and-notification.md](deferred-and-notification.md#保存)、[offer.md](offer.md)、[crates.md](crates.md#komainu-vc-postgres) |
| `komainu-application`、`komainu-domain`、`komainu-http`、`komainu` | AS 側の `CredentialDatasets`、`CredentialDetailsPolicy`、`PreAuthorizationService`、`issuer_state`、AS メタデータ、`KomainuBuilder::credential_datasets` | [authorization-server.md](authorization-server.md) |
| `komainu-resource-server` | `BearerLayer`（Bearer と DPoP）、`VerifiedToken::authorization_details`、`Authenticated::insufficient_scope` | [credential-endpoint.md](credential-endpoint.md#アクセストークンの検証と-as-との組み合わせ)、[resource-server](../resource-server/README.md) |
| `komainu-server` | `[credential_issuer]` の検査と配線、クレームの保存、CLI（`credential-data`、`credential-offer`、`credential-status`）。Status List の署名と配信、暗号化の鍵の設定 | [server.md](server.md) |

- `komainu-vci` の依存する komainu の crate は、`komainu-jose` と `komainu-sd-jwt`、feature に応じた `komainu-status-list`・`komainu-mdoc`・`komainu-cose` だけである。`komainu-resource-server`、AS の crate、axum には依存しない。feature は `qr`、`status-list`、`mdoc`、`test-util` である。
- AS の `TxCodeSpec` と vci の `TxCode` は、AS の crate に vci が依存しないよう、別の型にしてある（→ [offer.md](offer.md#設計判断の記録)）。
- facade `komainu` の feature は `vci`（`komainu-vci`、`komainu-vc-http`、`komainu-sd-jwt`、`komainu-resource-server` と QR）、`mdoc`、`status-list`、`postgres`（`komainu-vc-postgres` を引く）である。`komainu-vc-postgres` の `vci` と `status-list` は、`vci`（または `status-list`）と `postgres` の両方が有効なときに有効になる。crate の境界と公開の順序は → `library/` の crate の境界（[library §5](../library/README.md#vc-にもアダプター-crate-を作る)）。
- チェックリストは `docs/security/oid4vci.md` と、RFC 9396 の表が、要件ごとの状態を持つ。

## 4. 振る舞いの決定

- [メタデータ](metadata.md#振る舞いの決定): 識別子とエンドポイントの URL、メンバーの出どころと順、構成と `key_binding` と表示と claims の検査、配信の HTTP。
- [Nonce と proof](nonce-and-proof.md#振る舞いの決定): HMAC の `c_nonce` の形と有効期間、Nonce エンドポイント、`jwt` proof の検証の順。
- [Credential エンドポイント](credential-endpoint.md#振る舞いの決定): 処理の順序、構成の決定と認可、proof の扱い、エラー、クレームの出どころ、署名と組み立て、Status List の割り当て、アクセストークンの検証。
- [Credential Offer](offer.md#振る舞いの決定): Offer の型と検査、URI と QR、by reference の配信とストア。
- [Deferred と Notification](deferred-and-notification.md#振る舞いの決定): 保留の 202、Deferred 要求の検査と認可の再検査、Notification の検査と冪等、`IssuanceStore`。
- [認可サーバー側](authorization-server.md#振る舞いの決定): `CredentialDatasets` と有効化、`openid_credential` の検査、`credential_identifiers` の付与、Pre-Authorized Code と `tx_code`、`issuer_state`。
- [Key Attestation](key-attestation.md#振る舞いの決定): 構成ごとの任意と必須とメタデータ、信頼の起点、proof の受け取りと鍵の数、検証の順と上限、`jwt` proof のヘッダー、`attestation` proof、`status` の確認と 503。
- [発行時刻](issuance-time.md#振る舞いの決定): `IssuanceTime` の 3 つの決め方、ずらす時刻、証明書の有効期間での頭打ち、乱数、サーバーの設定。
- [暗号化](encryption.md#振る舞いの決定): 設定とメタデータ、要求の受け取りと検査、応答と Deferred、サーバーの設定、発行者鍵ストアの `request-encryption`。
- [サーバーへの組み込み](server.md#振る舞いの決定): 有効化と配線、設定の検査、クレームの保存と `credential-data`、Offer の CLI と `issuer_state`、Token Status List の CLI、Combined Issuance。
- [VC の crate の役割分担](crates.md#振る舞いの決定): HTTP を使わない入口（`EndpointResponse`）、`komainu-vc-http`、`komainu-vc-postgres`、store の適合性テスト。
- [手引きと example](guide.md#振る舞いの決定): 手引きの範囲と確かめ方、手引きの「やらないこと」、AS 一般の記述との分担、手引きを保守するときに守ること、example `wallet_proofs` の挙動。
- 同じ `scope` を持つ構成の Credential Type: [メタデータ](metadata.md#credential-の構成)。

## 5. 設計判断の記録

- [メタデータ](metadata.md#設計判断の記録): AS の crate に依存しない別の crate、形式を型で持つ、builder と `build()`、URL を導く、`key_binding`、配信の範囲、持たないもの。
- [Nonce と proof](nonce-and-proof.md#設計判断の記録): HMAC の自己完結のナンス、署名検証を jose に置く、`serde` の derive、`jwt` だけ。
- [Credential エンドポイント](credential-endpoint.md#設計判断の記録): HTTP に依存しない、`BearerLayer` に任せる、`CredentialSigner`、`credential_identifiers` の port、`insufficient_scope`、同じ鍵の proof、重複キー。
- [Credential Offer](offer.md#設計判断の記録): AS から切り離す、`tx_code` の長さ、`grants`、QR の crate、保存先の port と Postgres、匿名と送達。
- [Deferred と Notification](deferred-and-notification.md#設計判断の記録): `CredentialDataSource` の戻り値、1 つの port、ID のハッシュ、同じ組み立て、認可の再検査、自動失効をしない、冪等、引っ張る形、Postgres の置き場。
- [認可サーバー側](authorization-server.md#設計判断の記録): 一回限りのコードを AS が保存する、`CredentialDatasets` の有無で有効にする、不透明な `issuer_state`、匿名を受けない、再使用でグラントを失効、`tx_code` の失敗のコミット、同意のない経路で受けない、型の衝突を拒む。
- [Key Attestation](key-attestation.md#設計判断の記録): proof の形、任意と必須、発行者全体の信頼の起点、`x5c` だけ、鍵ごとの発行、`status` の確認、`nonce` 必須。
- [発行時刻](issuance-time.md#設計判断の記録): 既定のランダム化、データソースの時刻もずらす、ISO/IEC 18013-5 の `signed` からの逸脱、乱数、ビルダーの型。
- [暗号化](encryption.md#設計判断の記録): 復号鍵の供給元、非同期の `document`、エラー応答、Deferred の指定、圧縮、鍵ストアの用途。
- [サーバーへの組み込み](server.md#設計判断の記録): Combined Issuance を機能にしない、DPoP を必須に固定、構成の ID を識別子にする、クレームの保存、`issuer_state`、`status-list` の鍵、キャッシュ時間。
- [VC の crate の役割分担](crates.md#設計判断の記録): 型の写し替え、`Clock`、`ServiceUnavailable`、マイグレーションの履歴、適合性テスト。
- [手引きと example](guide.md#設計判断の記録): ウォレット側の JWT を example で作る、public クライアントの最小構成、SD-JWT VC を先に mDL を後に、AS 一般の節の分担、手順を動かして確かめる。
- [メタデータ](metadata.md#1-つの-scope-を-1-つの-credential-type-に限る): 1 つの `scope` を 1 つの Credential Type に限る。

## 6. 未対応と今後

| 内容 | Issue |
|---|---|
| 署名付き Credential Issuer Metadata（`signed_metadata`、HAIP 1.0 §4.1）に対応する | #203 |
| Credential Issuer のメタデータ、Nonce、Offer の配信で CORS のプリフライト（`OPTIONS`）に応じるかを決める（Protected Resource Metadata の #154 が関連する） | #235 |
| `jwt_vc_json`、`jwt_vc_json-ld`、`ldp_vc` の形式に対応するかを決める | #236 |
| Credential、Deferred、Notification の要求の JSON の重複キーを検出するかを決める（今は `serde_json` の後勝ち） | #233 |
| Pre-Authorized Code のトークン要求で、`client_id` のない匿名のウォレットを受けるかを決める（OID4VCI §6.1。今は `invalid_client`） | #234 |
| proof の種類 `di_vp` に対応するかを決める | #247 |
| proof の鍵の取り方 `x5c`、DID、`trust_chain` に対応するかを決める | #248 |
| Nonce エンドポイントの `DPoP-Nonce` に対応するかを決める | #249 |
| Key Attestation の `status` を確かめる Status List の署名者を、Key Attestation と別のアンカーで検証できるようにするかを決める | #239 |
| Key Attestation の Status List Token の CWT 形式と、`x5c` のチェーンの失効（CRL、OCSP）に対応するかを決める（Wallet Attestation と共通） | （#222）、（#223） |
| ユーザーを削除したときに、保存したクレーム（`credential-data`）の行を消すかを決める | #237 |
| 構成の `claims` の `path` で、配列の添字と `null` を扱うかを決める | #238 |
| サーバーの `request_encryption` が、JWK Set のファイルの代わりに発行者鍵ストアの `request-encryption` の鍵を使えるようにするかを決める | #240 |
| Credential 発行の手引き（`docs/credential-issuance.md`）に書いたコマンドを、CI で動かして確かめるかを決める | （起票予定: C-credential-issuer-1） |
| 手引きの暗号化の章で、暗号化した Credential Request の作成と応答の復号を、`wallet_proofs` で試せるようにするかを決める | （起票予定: C-credential-issuer-2） |
| Credential 発行の手引きの日本語訳を持つかを決める（`docs/` と `README.md` の日本語訳の一部） | #246 |
