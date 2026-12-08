# Credential エンドポイント

- 最終更新: 2026-12-08
- 関連仕様: [OID4VCI 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html) §8（Credential エンドポイント）、§8.3.1.1（`insufficient_scope`）、Appendix A（形式）、[RFC 6750](https://www.rfc-editor.org/rfc/rfc6750)（Bearer）、[RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)（DPoP）、[RFC 7638](https://www.rfc-editor.org/rfc/rfc7638)（JWK Thumbprint）、[draft-ietf-oauth-status-list-21](https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/21/)
- 関連 crate: `komainu-vci`、`komainu-vc-http`、`komainu-resource-server`、`komainu-sd-jwt`
- 関連する設計書: [credential-issuer](README.md)、[nonce-and-proof.md](nonce-and-proof.md)、[authorization-server.md](authorization-server.md)、[deferred-and-notification.md](deferred-and-notification.md)、[credential-formats §SD-JWT VC](../credential-formats/sd-jwt-vc.md)、[credential-formats §mdoc](../credential-formats/mdoc.md#credential-エンドポイントでの発行)、[credential-formats §Token Status List](../credential-formats/status-list.md)、[resource-server §4.12 DPoP](../resource-server/README.md#412-dpop)、[tokens §4.10 authorization_details](../tokens/README.md#410-authorization_detailsrfc-9396)、チェックリスト [OpenID4VCI](../../security/oid4vci.md)

`POST /credential` の中身である。HTTP を持たない `komainu-vci` の `CredentialEndpoint` が、検証済みのアクセストークンと要求（`EndpointRequest`）を受け取り、構成の決定、認可、proof の検証、クレームの取得、Credential の組み立てと署名を行って `EndpointResponse` を返す。axum への結び付け、トークンの検証（`BearerLayer`）、Deferred と Notification への振り分けは `komainu-vc-http` が受け持つ。Credential の中身（SD-JWT VC、mdoc、Status List）は credential-formats に書き、ここは発行の流れと契約を扱う。暗号化した要求と応答は [encryption.md](encryption.md)、Key Attestation は [key-attestation.md](key-attestation.md)、サーバーへの組み込みは [server.md](server.md)、`komainu-vci` の HTTP を使わない入口と 2 つのアダプター crate は [crates.md](crates.md) に書く。

## 振る舞いの決定

### 入口と責務の分け方

- `komainu-vci` は HTTP のフレームワークを持たない。`CredentialEndpoint::credential` は、検証済みの `AccessToken`（subject、client_id、scope、`authorization_details`）と `EndpointRequest`（`Content-Type` と本文）を受け取り、`EndpointResponse` を返す。応答は次のいずれかである。成功（200）、不正な要求（400、`{"error":"<code>"}`）、`insufficient_scope`（403）、内部のエラー（500、本文なし）。Key Attestation の確認ができないときの 503（`ServiceUnavailable`）は [key-attestation.md](key-attestation.md#status-の確認) と [crates.md](crates.md#http-を使わない入口) にある。
- `komainu-vc-http` の `credential_router` が、Credential、Deferred Credential、Notification のパスを `BearerLayer` の内側に載せる。ほかのメソッドは 405 で、401 以外の応答には `Cache-Control: no-store` を付ける。
- 500 は本文を持たず、ログには `Display` だけを出す。要求、クレーム、Credential、トークンはログに出さない。

### 処理の順序

`BearerLayer` がトークンを検証し（失敗は 401）、次の順に検査する。最初に当たったもので応答する。

1. `Content-Type` が `application/json`（パラメーターは無視し、大文字小文字を区別しない）であること。`application/jwt` は暗号化した要求として扱う。それ以外は `invalid_credential_request`。
2. 本文が 64 KiB（`MAX_REQUEST_BYTES`）以下であること。超えれば読むのをやめて `invalid_credential_request`。
3. JSON のオブジェクトであること。
4. 応答の暗号化の指定を検査する。
5. `credential_identifier` と `credential_configuration_id` のちょうど一方があり、空でない文字列であること。
6. 構成を決め、認可を確かめる。
7. proof を検査する。
8. `CredentialDataSource::credential_data` を 1 回呼ぶ。
9. 鍵ごと（鍵の束縛がなければ 1 つ）に Credential を組み立てて署名する。
10. 200 を返す。

`proofs` 以外の未知のメンバー（単数形の `proof` を含む）は無視する。

### 構成の決め方と認可

- `credential_identifier` のときは、トークンの `authorization_details` のうち、`type` が `openid_credential` で、`credential_identifiers` に識別子を含む最初の要素の `credential_configuration_id` を使う。見つからないか、その構成がメタデータにないときは `unknown_credential_identifier` である。
- `credential_configuration_id` のときは、次の順に確かめる。(1) メタデータにない構成は `unknown_credential_configuration`。(2) トークンの `authorization_details` にその構成の `openid_credential` 要素があれば `invalid_credential_request`（§8.2 は、`authorization_details` で許したときは `credential_identifier` を使うと定める）。(3) 構成に `scope` がなければ `invalid_credential_request`（`authorization_details` でしか許せない構成のため）。(4) トークンの scope に構成の `scope` がなければ 403 `insufficient_scope`（`WWW-Authenticate` つき）。
- 構成は存在するがトークンがそれを許していないときは、§8.3.1.1 に従い 403 `insufficient_scope` を返す。`credential_request_denied` は、データソースが拒否したときだけに使う。
- 形式は SD-JWT VC（`dc+sd-jwt`）と、feature `mdoc` のときの `mso_mdoc` である。

### proof の扱い

| 状況 | 結果 |
|---|---|
| 構成に `key_binding` がなく `proofs` がある（`proofs` の形を見る前に判定し、`ProofVerifier` は呼ばない） | `invalid_credential_request` |
| 構成に `key_binding` があり `proofs` がない | `invalid_proof` |
| `proofs` がオブジェクトでない、キーがちょうど 1 つでない、値が配列でない、配列が空、要素が文字列でない | `invalid_credential_request` |
| キーが `jwt` と `attestation` のどちらでもない（`di_vp` など）、`attestation` が要素 1 つの配列でない、Key Attestation を使わない構成への `attestation` | `invalid_credential_request` |
| 配列の長さが `batch_size`（未宣言なら 1）を超える | `invalid_credential_request` |
| 各 proof の検証の最初の失敗 | `ProofError::error_code()`（[nonce-and-proof.md](nonce-and-proof.md#proof-の検証)） |
| 2 つ以上の proof の鍵の JWK Thumbprint が同じ | `invalid_proof` |

proof は配列の順に検証し、最初の誤りで止める。proof の検証に渡す `ProofContext` は、トークンの `client_id` で作る。`key_binding` のない構成には `cnf` のない Credential を返す。

### エラー

400 の本文は `{"error":"<code>"}` だけで、`error_description` は付けない。

| 状態 | `error` | 状況 |
|---|---|---|
| 401 | `BearerLayer` の応答 | トークンがない、無効、DPoP の誤り |
| 400 | `invalid_credential_request` | 処理の順序の 1〜3、5、構成と proof の該当行 |
| 400 | `unknown_credential_configuration` | 未知の `credential_configuration_id` |
| 400 | `unknown_credential_identifier` | トークンにない `credential_identifier` |
| 400 | `invalid_proof` / `invalid_nonce` | proof の検証 |
| 400 | `credential_request_denied` | データソースが `Denied` を返した |
| 403 | `insufficient_scope` | scope が足りない |
| 500 | 本文なし | データソースの `Unavailable`、署名の失敗、Credential の組み立ての失敗 |

### クレームの出どころ

- `CredentialDataSource` が、利用者のクレームを返す port である。要求ごとに 1 回呼ばれ、検証済みのトークン、構成、`credential_identifier`、検証済みの proof を受け取る。`CredentialIssuance::Ready` で発行し、`Pending` で保留にする（[deferred-and-notification.md](deferred-and-notification.md)）。
- `CredentialData` は、クレーム、`sub`、有効期間、`status`、選択的開示にするクレームの指定を持つ。クレームの最上位に `SdJwtVcBuilder` が自分で設定するクレーム（`vct`、`iss`、`sub`、`iat`、`nbf`、`exp`、`cnf`、`status` など）があれば 500 にする。
- データソースが拒否したときは `CredentialDataError::Denied`（400）、取得に失敗したときは `Unavailable`（500）を返す。

### 署名と組み立て

- 署名は `CredentialSigner` が行う。メモリ上の鍵なら `KeySigner` を使い、KMS や HSM は trait を実装して差し込む。AS の鍵ストアの鍵で署名する組み立ては facade の `StoreCredentialSigner` が持つ（[library §5](../library/README.md#facade-は再エクスポートと組み立てを持つ)）。署名器の `alg` が構成の `credential_signing_alg_values_supported` と合わなければ、組み立てが失敗する。
- 鍵ごとに `SdJwtVcBuilder` で組み立てる。`now` は秒に切り捨てる。Credential に書く時刻（`iat`、`nbf`、`exp`）は、`now` から Credential ごとにずらす（[issuance-time.md](issuance-time.md)）。Disclosure の salt は Credential ごとに作るので、バッチの Credential は互いに違う。
- 応答は `{"credentials":[{"credential":"..."}, ...]}` である。SD-JWT VC の `credential` は末尾に `~` を含む compact 形式（KB-JWT なし）、mdoc は IssuerSigned の CBOR の base64url である（[credential-formats §mdoc](../credential-formats/mdoc.md#credential-エンドポイントでの発行)）。
- バッチは、メタデータの `batch_credential_issuance.batch_size` が上限である。鍵ごとに 1 つ発行し、`jwt` proof は 1 つにつき鍵 1 つ、Key Attestation があれば `attested_keys` の全部が鍵になる（[key-attestation.md](key-attestation.md#proof-の受け取り)）。

### Token Status List の発行への組み込み

- `status_list`（`StatusListManager`）を組み立てたエンドポイントは、Credential ごと（バッチなら鍵ごと）に Status List の枠を 1 つ割り当て、`status.status_list` に書く。割り当てには `EntryContext`（アクセストークンの `sub`、`client_id`、構成 ID、`credential_identifier`、リクエストの時刻）を渡して記録し、後から `set_status` で失効できるようにする。
- `EntryContext::subject` にはアクセストークンの `sub` を入れる（Credential の `sub` ではない。理由は [credential-formats §Token Status List](../credential-formats/status-list.md#インデックスの割り当て)）。
- `CredentialData::status` を返すデータソースと `status_list` の併用は 500 にする（どちらの `status` が正かが決まらない）。割り当ては 1 つもしない。割り当ての失敗も 500 で、それまでに割り当てた記録は VALID のまま残る（使われないだけで害はない）。署名の失敗で残る記録も同じである。
- Status List 自体の形式と配布は [credential-formats §Token Status List](../credential-formats/status-list.md) が扱う。feature は `status-list` である。

### アクセストークンの検証と AS との組み合わせ

- Credential Issuer は OAuth の保護されたリソースで、トークンは `komainu-resource-server` の `BearerLayer` が確かめる。トークンの `aud` は、`BearerConfig` のリソース（Credential エンドポイント自身）でなければならない。
- 同じプロセスの AS と組むときは `TokenServiceVerifier`（AS 自身の検証器）を使い、別のプロセスの AS とは JWT か Introspection の検証器を使う。
- DPoP を `Required` にしたときは、AS と Issuer が DPoP の nonce を共有する。同じプロセスなら `Komainu::dpop_nonces()` で AS の nonce の保管を渡す（→ [resource-server §4.12](../resource-server/README.md#412-dpop)）。
- トークンの `authorization_details` は、検証結果の `VerifiedToken::authorization_details` を通して読む（JWT と Introspection のどちらでも埋まる）。`openid_credential` 要素の形は [tokens §4.10](../tokens/README.md#410-authorization_detailsrfc-9396) と [core §RAR](../core/rar.md) にある。

## 設計判断の記録

### エンドポイントを HTTP のフレームワークに依存させない

- 決めたこと: `CredentialEndpoint` は `EndpointRequest` と `AccessToken` を受け取って `EndpointResponse` を返し、axum を知らない。HTTP への結び付けと `BearerLayer` の内側への配置は `komainu-vc-http` が持つ。
- 理由: HTTP と Postgres を別の crate に分ける理由は [library §5 VC にもアダプター crate を作る](../library/README.md#vc-にもアダプター-crate-を作る) にある。
- 出どころ: #36、PR #180、#213

### アクセストークンの検証を `BearerLayer` に任せる

- 決めたこと: トークンの検証、DPoP、`WWW-Authenticate` は `komainu-resource-server` の `BearerLayer` が行い、エンドポイントは検証済みのトークンだけを見る。
- 理由: DPoP、Bearer、`WWW-Authenticate` を再実装しない。
- 却下した案: Credential エンドポイントの自前の検証。
- 出どころ: #36、PR #180

### 署名を `CredentialSigner` trait にする

- 決めたこと: 署名を `CredentialSigner` trait にし、メモリ上の鍵のための `KeySigner` を添える。
- 理由: KMS や HSM で署名でき、メモリ上の鍵なら `KeySigner` で済む。
- 却下した案: `SigningKey` を直接受ける（KMS に対応できない）。AS の鍵管理を使う（vci が AS の crate に依存する）。
- 出どころ: #36、PR #180

### `credential_identifiers` を埋め込む側の port で決める

- 決めたこと: `credential_identifiers` は AS 側の port（`CredentialDatasets`）が返し、Credential エンドポイントはトークンにある識別子だけを受け付ける。
- 理由: 利用者ごとに複数のデータセット（例: 複数の免許）を表せる。
- 却下した案: 構成 ID をそのまま 1 つの識別子にする。
- 出どころ: #36、PR #180

### 認可の不足を `insufficient_scope` にする

- 決めたこと: 構成は存在するがトークンが許していないとき、403 `insufficient_scope` を返す。`credential_request_denied` は、データソースが拒否したときだけに使う。`scope` を持たない構成を `credential_configuration_id` で要求されたら `invalid_credential_request` にする。
- 理由: §8.3.1.1 に従う。`scope` のない構成は `authorization_details` でしか許せない。
- 出どころ: #36、PR #180

### 同じ鍵の proof が 2 つあれば `invalid_proof` にする

- 決めたこと: 1 つの要求の中で JWK Thumbprint が同じ proof が 2 つ以上あれば `invalid_proof` にする。
- 理由: §8.3 の「1 つの鍵に束縛する Credential は高々 1 つ」に合わせる。
- 出どころ: #36、PR #180

### 要求の JSON の重複キーを検出しない

- 決めたこと: 要求の JSON の重複したキーは検出せず、`serde_json` の既定（後勝ち）のままにする。
- 理由: 理由の記録はない。重複キーを拒むかは決めていない（起票予定: C-credential-issuer-1）（JOSE の側は [keys §4.16](../keys/README.md#416-鍵の読み込みと-jwk) のとおり重複キーを拒む）。
- 出どころ: #36、PR #180
