# Key Attestation

- 最終更新: 2026-12-08
- 関連仕様: [OID4VCI 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html) 付録 D（Key Attestation）、付録 F.1（`jwt` proof）、付録 F.3（`attestation` proof）、§12.2.4（`key_attestations_required`）、[HAIP 1.0](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html) §4.5.1、[draft-ietf-oauth-status-list-21](https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/21/)
- 関連 crate: `komainu-vci`、`komainu-status-list`、`komainu-vc-http`、`komainu-adapter-reqwest`、`komainu-server`
- 関連する設計書: [credential-issuer](README.md)、[nonce-and-proof.md](nonce-and-proof.md)、[credential-endpoint.md](credential-endpoint.md)、[metadata.md](metadata.md)、[server.md](server.md)、[credential-formats §Token Status List（確認器）](../credential-formats/status-list.md#確認器verifier-側)、[clients §Wallet Attestation](../clients/wallet-attestation.md)、チェックリスト [OpenID4VCI](../../security/oid4vci.md)・[HAIP](../../security/haip.md)

ウォレットの鍵ストレージ（Wallet Provider など）が署名した Key Attestation を、Credential エンドポイントが受け取って検証する。受け取り方は 2 つあり、`jwt` proof のヘッダー `key_attestation`（付録 F.1）と、proof の種類 `attestation`（付録 F.3）である。Credential の構成ごとに「任意」か「必須」を選べ、必須はメタデータの `key_attestations_required` に出る。attestation の署名者は `x5c` と発行者全体のトラストアンカーで確かめ、`status` があれば Token Status List で失効を確かめる。attestation が証明する鍵（`attested_keys`）ごとに Credential を発行する。HAIP 準拠のウォレットが求める Key Attestation を受け付ける発行側であることが目的である。Wallet Attestation（クライアント認証）は別の機能である（[clients §Wallet Attestation](../clients/wallet-attestation.md)）。

## 振る舞いの決定

### 構成とメタデータ

- Key Attestation の要求は構成ごとに「任意」か「必須」で、`key_binding` が前提である。`key_binding` のない構成に指定すると、メタデータの組み立てが失敗する。
- 「必須」では、受け付ける `key_storage` と `user_authentication` の値を指定できる。指定した列が空、空の文字列、制御文字、重複を含むときは、組み立てが失敗する。値の意味（付録 D.2 の `iso_18045_*` や URL）は確かめない。
- `proof_types_supported` は次のとおりである。`attestation` の `proof_signing_alg_values_supported` は `key_binding` の値と同じで、付録 F の「`alg` は `proof_signing_alg_values_supported` のどれか」を proof と attestation の両方に同じ並びで適用する。

  | 要求 | `proof_types_supported` |
  |---|---|
  | なし | `jwt` だけ |
  | 任意 | `jwt` と `attestation`（`key_attestations_required` なし） |
  | 必須 | `jwt` と `attestation` の両方に `key_attestations_required` |

  `key_attestations_required` は、指定した値だけを持つオブジェクトである（どちらも指定しなければ `{}`）。
- Credential の形式は問わない。`mso_mdoc` の構成でも使える（鍵は ES256 だけになる）。

### 信頼の起点

- 署名者のトラストアンカーは、発行者全体で 1 組である。`CredentialEndpointBuilder::key_attestation_trust` で渡し、Key Attestation を使う構成があるのに渡していなければ、組み立てが失敗する。使う構成がないのに渡しても、害がないのでエラーにしない。
- attestation の署名者は `x5c` のチェーンだけで示す。`kid`（DID など）や `trust_chain`、`jwk` を持つヘッダーは拒む。

### proof の受け取り

- `proofs` は、キーがちょうど 1 つで、`jwt` か `attestation` である。`attestation` は要素がちょうど 1 つの配列である（付録 F.3）。
- Key Attestation を使わない構成への `attestation` は、`invalid_credential_request` である。「必須」の構成で `key_attestation` のない `jwt` proof は `invalid_proof` である。「任意」では、ヘッダーがなければ通常の `jwt` proof として検証する。構成が Key Attestation を使わないときは、ヘッダーの `key_attestation` を読まない。
- 全 proof の鍵の合計が `batch_size`（宣言がなければ 1）を超えるときは `invalid_proof` で、黙って切らない。proof をまたぐ重複を含め、同じ JWK Thumbprint の鍵が 2 つあるときも `invalid_proof` である。
- 発行は鍵ごとに 1 本である。束縛する鍵は、proof の並び順に、各 proof の中は `attested_keys` の順に並べる。Credential の数は鍵の数になる。
- `CredentialDataSource` は、検証済みの Key Attestation（`key_storage` など）を要求から読める。Deferred では、保留した要求が全部の鍵を保存し、取りに来た 2 回目の要求ではデータソースに attestation を渡さない（[deferred-and-notification.md](deferred-and-notification.md)）。

### Key Attestation の検証

次の順に確かめ、最初の違反で止める。違反はすべて `invalid_proof` で、`nonce` が無効なときだけ `invalid_nonce` である。理由は固定の文字列で、ログに出すだけで応答には出さない。

1. アンカーが設定されている。
2. 長さが 24 KiB 以下で、ヘッダーが読め、`x5c` が 1〜10 枚の DER として読め、`kid`・`trust_chain`・`jwk` を持たない。24 KiB は、`jwt` proof に埋め込んで JWE で暗号化しても、要求本文の上限（64 KiB）に収まる大きさである。`x5c` の枚数は Wallet Attestation の規則と同じである。
3. ヘッダーの `alg` が、構成の proof の `alg` の並びにある。
4. `x5c` のチェーンがアンカーに至り、葉の鍵の `alg` がヘッダーの `alg` と同じである。
5. 葉の鍵で署名が通り、`typ` が `key-attestation+jwt` である。
6. 本文が JSON のオブジェクトである。
7. `iat` が数値で、`iat <= now + leeway` である。
8. `exp` は、`jwt` proof に埋め込むときは必須で、`attestation` proof の種類では任意である。あれば `now < exp` である。
9. `attested_keys` が 1〜64 個の配列で、各要素が公開鍵として読め、その `alg` が構成の proof の `alg` の並びにあり、JWK Thumbprint が重複しない。
10. `key_storage`・`user_authentication` はあれば空でない文字列の配列で、`certification` はあれば文字列である。
11. 「必須」で `key_storage` を指定していれば、attestation の `key_storage` に同じ文字列が 1 つ以上ある（クレームがなければ違反）。`user_authentication` も同じである。値の強さの順序は解釈せず、完全一致だけを見る。
12. `status` はあれば、`status.status_list.idx`（u32）と `uri`（https）が読める。
13. `nonce` は必須で、Nonce エンドポイントの `c_nonce` として有効である。付録 D.1 では OPTIONAL だが、Nonce エンドポイントを持つ発行者は `c_nonce` を求めると付録 F.1・F.3 が定めるので、それに従う。ないときは `invalid_proof`、無効なときは `invalid_nonce` である。
14. `iat` が `nonce` の発行時刻 - leeway 以後である。

`iss` などほかのクレームは読まない。attestation と `jwt` proof の JWT、`x5c` の値は `Debug` にもログにも出さない。検証済みの attestation の `Debug` は、鍵の数、`key_storage`、`user_authentication`、`status` の有無だけを出す。

### `jwt` proof のヘッダー `key_attestation`

- ヘッダーの値は文字列で、上の検証を `exp` 必須で行う。
- proof のヘッダーは `jwk` か `kid` のどちらか 1 つだけを持つ。`x5c` や両方は拒む。
  - `jwk` のときは、その JWK Thumbprint が `attested_keys` のどれかと同じで、その鍵で署名が通る。違えば `invalid_proof` である。
  - `kid` のときは、値を照合しない。`attested_keys` の鍵を 1 本ずつ試し、署名が通った鍵を署名鍵にする。全部を一度に渡すと、`kid` の一致する先頭の鍵しか試されないためである。
- そのあとの検査（`typ`、`aud`、`iat`、`iss`、`nonce`、`iat` の窓）は、Key Attestation のない `jwt` proof と同じである（[nonce-and-proof.md](nonce-and-proof.md#proof-の検証)）。束縛する鍵は `attested_keys` の全部である。
- proof の JWT の長さの上限は、ヘッダーに `key_attestation` があるとき 24 KiB × 4/3 + 8 KiB、ないときは通常の 8 KiB である。上限を決めるために、先に 64 KiB までで生のヘッダーを読む。
- `kid` の proof は、最大 64 回の署名検証になる。`batch_size` を超える鍵の数はエンドポイントで拒むが、検証はその前に済んでいる。64 個の上限が、この負荷を抑える。

### `attestation` proof

- attestation 1 つの検証（`exp` は任意）を通ると、`attested_keys` の全部を束縛する鍵にする。
- proof の `iss` の照合（クライアントとの一致）は行わない。attestation の `iss` は鍵ストレージの提供者で、クライアントではないためである。

### `status` の確認

- `status` を持つ attestation は、Token Status List で確かめる。状態が VALID なら通し、VALID 以外とリストの範囲外の `idx` は `invalid_proof` である。
- 確認器がない（feature `status-list` がない、またはエンドポイントに渡していない）のに `status` があるときは、確かめられないので `invalid_proof` である。
- Status List Token の取得または検証に失敗したときは、503 である。本文はなく、`Cache-Control: no-store` を付け、`Retry-After` は付けない。HTTP を使わない入口では `EndpointResponse::ServiceUnavailable` が表す（[crates.md](crates.md#http-を使わない入口)）。
- Status List Token の署名者は、Key Attestation と同じアンカーで検証する。Status List を発行するのは attestation の署名者と同じ提供者（同じ PKI）とみなすためである。別の CA が発行していれば検証に失敗し、503 になる。確認器の中身（取得、キャッシュ、検証）は [credential-formats §Token Status List（確認器）](../credential-formats/status-list.md#確認器verifier-側)にあり、同じ確認器を Wallet Attestation も使う。キャッシュはアンカーごとに分ける（区切りの名前は `key_attestation` である）。

### サーバーの設定

`komainu-server` は、`[credential_issuer]` の `key_attestation_trust_anchors`（PEM のファイル）でアンカーを渡し、構成ごとの `key_attestations`（`optional`、`required`）、`key_storage`、`user_authentication` で要求を決める。`key_attestation_status_check` を真にすると確認器を組み、Status List の取得には `komainu-adapter-reqwest` の取得を使い、Status List Token を 300 秒を上限にキャッシュする（設定にしない）。設定の検査は [server.md](server.md#検査) にある。

## 設計判断の記録

### proof の形は `jwt` の `key_attestation` と `attestation` の両方にする

- 決めたこと: 両方を受け付ける。
- 理由: HAIP §4.5.1 が両方を求める。
- 却下した案: どちらか一方（もう一方のウォレットとつながらない）。
- 出どころ: #39、PR #189

### 要求の度合いを構成ごとの任意と必須にする

- 決めたこと: 構成ごとに任意か必須を選べる。必須は `key_attestations_required` で表す。
- 理由: 任意なら、Key Attestation を送らない既存のウォレットを壊さずに、送るウォレットの attestation を検証できる。
- 却下した案: 必須だけ。
- 出どころ: #39、PR #189

### 信頼の起点を発行者全体で 1 組にする

- 決めたこと: Key Attestation の署名者のアンカーは、発行者全体で 1 組の `TrustAnchors` である。
- 理由: 鍵ストレージはウォレット製品とは別の提供者が多く、設定が簡単になる。
- 却下した案: クライアントごと（Wallet Attestation と同じ形だが、設定が増える）。
- 出どころ: #39、PR #189

### 署名者を `x5c` だけで示す

- 決めたこと: attestation の署名者は `x5c` で示し、`kid`（DID など）や `trust_chain` は受けない。
- 理由: HAIP が `x5c` を必須にし、既存のチェーンの検証を使える。
- 却下した案: `kid`、`trust_chain`（C-security-2 で対応するかを決める）。
- 出どころ: #39、PR #189

### 発行を鍵ごとに 1 本にし、`batch_size` を超えたら拒む

- 決めたこと: `attested_keys` の鍵ごとに 1 本発行し、合計が `batch_size`（宣言なしは 1）を超えたら拒む。
- 理由: 付録 F の SHOULD に合わせる。黙って切ると、ウォレットはどの鍵に発行されたかを `cnf` から推し量るしかない。バッチを宣言しない発行者に複数鍵の attestation が来ると必ず失敗するが、ウォレットは 1 鍵の attestation を作り直せる。
- 却下した案: 先頭の `batch_size` 本だけ束縛する、署名鍵だけ束縛する。
- 出どころ: #39、PR #189

### `status` を組み込みで確かめる

- 決めたこと: 付録 D の `status` を、Token Status List の確認器で取得して確かめる。署名者は Key Attestation と同じアンカーで検証する。
- 理由: Wallet Attestation の確認器を共用できる。Status List の発行者は attestation の署名者と同じ提供者とみなす。
- 却下した案: フックだけを渡す、確かめない、確認器に別のアンカーを渡す（起票予定: C-credential-issuer-8）。
- 確認器の置き場の判断は [credential-formats §Token Status List](../credential-formats/status-list.md#確認器を-komainu-status-list-に置く) にある。
- 出どころ: #39、PR #189

### `nonce` を必須にする

- 決めたこと: attestation の `nonce` を必須にし、`c_nonce` として検証する。
- 理由: 付録 D.1 では OPTIONAL だが、付録 F.1・F.3 が Nonce エンドポイントを持つ発行者に `c_nonce` を求める。
- 出どころ: #39、PR #189

### Key Attestation で対応しないもの

- 決めたこと: 次は対応しない。
  - JWT 以外の形式の Key Attestation（付録 D.1 の JWT だけを扱う）。proof の種類 `di_vp`（起票予定: C-security-1）。
  - attestation の署名者を `kid`（DID など）や `trust_chain` で示すこと、`jwt` proof の `x5c` ヘッダー（attestation の有無によらない。起票予定: C-security-2）。
  - クライアントごとのトラストアンカー（発行者全体で 1 組）。`key_storage` と `user_authentication` の値の強さの順序の解釈（完全一致だけを見る）。
  - `x5c` のチェーンの失効の確認（CRL、OCSP。起票予定: C-clients-2）。CWT 形式の Status List Token の確認（起票予定: C-clients-1）。
  - `status` を確かめる Status List の署名者を、Key Attestation と別のアンカーで検証すること（起票予定: C-credential-issuer-8）。
- 理由: 署名者の示し方と信頼の起点は上の判断のとおり。ほかは、HAIP が `x5c` を必須とすること以上の理由の記録はない。
- 出どころ: #39、PR #189
