# komainu-server への組み込み

- 最終更新: 2026-12-08
- 関連仕様: [OID4VCI 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html)、[HAIP 1.0](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html) §3.2（Combined Issuance）・§4.3（`scope`）、[RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)（DPoP）
- 関連 crate: `komainu-server`、`komainu`（facade）、`komainu-vci`、`komainu-vc-http`、`komainu-vc-postgres`、`komainu-status-list`、`komainu-resource-server`、`komainu-adapter-reqwest`
- 関連する設計書: [credential-issuer](README.md)、[credential-endpoint.md](credential-endpoint.md)、[key-attestation.md](key-attestation.md)、[encryption.md](encryption.md)、[issuance-time.md](issuance-time.md)、[offer.md](offer.md)、[authorization-server.md](authorization-server.md)、[credential-formats §発行者の鍵と証明書](../credential-formats/issuer-keys.md)、[credential-formats §Token Status List](../credential-formats/status-list.md)、[resource-server §4.12 DPoP](../resource-server/README.md#412-dpop)、チェックリスト [HAIP](../../security/haip.md)

`komainu-server` は、設定に `[credential_issuer]` を書くと、`serve` のルーターに Credential Issuer を載せる。メタデータ、Nonce、Credential（Deferred と Notification を含む）、Credential Offer の配信、Status List が対象で、署名は発行者鍵ストア（`[credential_keys]`）の鍵で行い、クレームはデータベースに保存したものを使う。運用者は CLI（`credential-data`、`credential-offer`、`credential-status`）で、クレームの保存、Offer の作成、Status List の状態の更新を行う。設定項目の網羅は `config/komainu.example.toml` と rustdoc が正で、ここは意味と判断を扱う。

## 振る舞いの決定

### 有効化と配線

- `[credential_issuer]` がなければ、サーバーは認可サーバーだけである。`/.well-known/openid-credential-issuer`、`/credential`、`/nonce` などは存在せず（404）、3 つの CLI は使い方の誤り（終了コード 2）になる。
- あれば、`komainu-vc-http` の `Router` を `serve` のルーターに合わせる。Credential Issuer のルーターの本文の上限は 256 KiB である。暗号化した要求とバッチの proof が、フォームのエンドポイントの上限より大きいためである。Credential Issuer のパスは AS のパスと重ならない（重なると axum が起動時に panic する）。
- 署名は発行者鍵ストアの鍵で行い、SD-JWT VC と mdoc の署名の `alg` は ES256（COSE の -7）である（`[credential_keys]` の鍵は P-256）。`[credential_issuer]` があるときは、`serve` と `credential-*` の CLI のどれでも `[credential_keys]` を読む。発行の鍵があるかは、起動時には検査しない（鍵がなければ発行のときに失敗する）。
- メタデータの `credential_issuer` は `server.public_base_url` で、`authorization_server` は出さない（Issuer 自身が認可サーバーである）。構成、`batch_size`、Deferred と Notification のエンドポイント、暗号化、表示は設定から組み立てる。
- アクセストークンの検証は `BearerLayer` で、リソースは Credential エンドポイント（`{public_base_url}/credential`）、検証器は AS 自身（`TokenServiceVerifier`）である。DPoP は必須で、HAIP に合わせて設定では変えられない。`iat` の許容は `[dpop]` の `iat_leeway_secs` である。`[dpop]` の nonce が有効なときは、AS と同じ nonce の保管を Credential エンドポイントにも付ける（[resource-server §4.12](../resource-server/README.md#412-dpop)）。Credential を受けるクライアントは、アクセストークンの audience に `{public_base_url}/credential` を指定して登録する（`client create --access-token-audience`）。`authorization_details` を使うなら、`--authorization-details-types openid_credential` も要る。
- 認可サーバーには `ServerCredentialDatasets` を渡す。`credential_identifiers` は構成の ID をそのまま 1 つ返す。`issuer_state` は、サーバーが発行した値だけを受ける（次の節）。`[[authorization_details_types]]` に `openid_credential` を書くと衝突するので、設定の誤りにする。サーバーは Pre-Authorized Code を発行しないので、そのグラントの要求は常に `invalid_grant` になる（理由は設計判断の記録の「サーバーで対応しないもの」）。
- Notification の通知は、ログに出すだけである（`event`、構成の ID、`event_description` の有無）。
- `[cleanup]` が有効なら、既存の掃除と同じ間隔の別のループで、Deferred と Notification の記録と by reference の Offer の期限切れを消す。application の掃除のジョブには混ぜない。
- `komainu migrate` と `serve --migrate` は、`[credential_issuer]` の有無にかかわらず、発行の記録、Offer、Status List の保存のマイグレーションも流す。

### 検査

次の誤りは、設定の読み込みで終了コード 2 になる。

- `signing.encryption_key` がない（発行者鍵はデータベースに封印して保存するため）。構成が 1 つもない。構成の ID が空か重複している。
- `format` は `dc+sd-jwt`（`vct` が必須、`doctype` は空）か `mso_mdoc`（`doctype` が必須、`vct` は空）である。形式に対応する `[credential_keys]` の信頼アンカー（`sd_jwt_vc_trust_anchors`、`mdoc_trust_anchors`）が空だと拒む。`[credential_issuer.status_list]` があるときは `status_list_trust_anchors` も要る。
- `scope` は、空でなければ `[[scopes]]` にあるもので、`openid` は使えない。同じ `scope` を Credential Type の違う構成に付けるのは拒む（[metadata.md](metadata.md#credential-の構成)）。
- `key_attestations` は空、`optional`、`required` で、`optional`・`required` には `proof_signing_algs` と `key_attestation_trust_anchors` が要る。`key_storage` と `user_authentication` は `required` のときだけ使える。`key_attestation_status_check` には `key_attestation_trust_anchors` が要る（[key-attestation.md](key-attestation.md#サーバーの設定)）。
- `batch_size` は 0（バッチなし）か 2〜100 である。
- `issuance_time` と `issuance_time_secs`（[issuance-time.md](issuance-time.md#サーバーの設定)）。
- `nonce_secret` と `issuer_state_secret` は、空か、標準の base64 で 32 バイト以上でなければならない。空なら起動のたびに乱数の鍵を作り、警告を出す（複数のインスタンスで共有されない）。有効期間は、`nonce_ttl_secs` が 1〜3600（既定 300）、`issuer_state_ttl_secs` が 1〜2592000（既定 86400）、`offer_ttl_secs` が 1〜86400（既定 600）である。
- 暗号化の設定（[encryption.md](encryption.md#サーバーの設定)）。`request_encryption.keys` は JWK Set のファイルで、鍵が 1 つ以上、すべてが `kid`（一意）と秘密の成分 `d` を持つ P-256 の EC 鍵で、`alg` は `ECDH-ES`（省略時）、`ECDH-ES+A128KW`、`ECDH-ES+A256KW` のどれかである（公開の成分 `x`・`y` を書くなら `d` と一致する）。`enc_values` が空なら `A128GCM` と `A256GCM` である。`response_encryption.keys` は指定できない。
- 構成の `claims` の `path` は、空でない文字列の並びで、`dc+sd-jwt` は 1 つ以上、`mso_mdoc` は `[名前空間, 要素]` の 2 つである。配列の添字や `null` は扱わない（起票予定: C-credential-issuer-7）。
- `[credential_issuer.status_list]` は、`bits` が 1・2・4・8、`list_size` が 8〜16777216 で `list_size × bits` が 8 の倍数、`ttl_secs` が 1 以上、`validity_secs` が `ttl_secs` より大きい。範囲は `komainu-status-list` の検査と同じで、ライブラリより先に起動時に同じ理由で拒む。

### クレームの保存と `credential-data`

- クレームは、ユーザー（アクセストークンの `sub`）と構成の ID ごとに、JSON のオブジェクト、「発行できる状態か」（`ready`）、更新時刻を 1 行で保存する。ユーザーへの外部キーは張らず、ユーザーを削除しても行は残るので、`credential-data delete` で消す（起票予定: C-credential-issuer-6）。
- 発行のとき、データソースは次のように答える。トークンに `sub` がない（クライアントクレデンシャル）、構成が設定にない、行がない、は拒否（400 `credential_request_denied`）である。データベースの失敗と、保存したクレームを Credential にできない失敗は 500 で、クレームの値はログに出さない。`ready` でない行は、Deferred が有効なら保留（5 秒後に再度）、無効なら拒否（障害ではなく、まだ発行できないデータへの要求として警告ログを出す）である。Deferred の要求も同じ手順で、行が `ready` になっていれば発行する。
- SD-JWT VC のクレームは、トップレベルに `vct`、`vct#integrity`、`iss`、`sub`、`iat`、`nbf`、`exp`、`cnf`、`status` を置けない（Credential の組み立てが付けるため。CLI が拒む）。発行のとき、トップレベルのクレームはすべて選択的開示にする。`sub` は付けない。HAIP の PID は `sub` を持たず、ユーザーの識別子を Credential に漏らさないためである。
- mdoc のクレームは `{ "<名前空間>": { "<要素>": 値 } }` で、名前空間と要素が 1 つ以上ずつ要る。値は CBOR に写す。文字列、真偽値、`null`、配列、オブジェクト（文字列キーの map）はそのまま、整数は整数、小数は浮動小数点にする。`{"$full_date": "YYYY-MM-DD"}` はタグ 1004 の文字列、`{"$tdate": "<RFC 3339>"}` はタグ 0 の文字列、`{"$bytes": "<base64url>"}` はバイト列にする。`$` で始まるキーを 1 つだけ持つオブジェクトを特別扱いし、知らない `$` のキーは CLI が拒む。
- CLI `credential-data` は次のとおりである。ユーザー名は、トークンの `sub` に引く。構成の ID が設定にないと終了コード 2 である。
  - `set --user <名前> --configuration <ID> [--pending]` は、標準入力の JSON を構成の形式に合わせて検査して保存する。`--pending` で `ready` を偽にする。JSON の不備は終了コード 2 である。
  - `show` は、保存した JSON を標準出力に出す（運用者が求めたので隠さない）。`list [--user]` は、ユーザー、構成の ID、`ready`、更新時刻を出し、クレームは出さない。`ready` と `delete` は行を更新、削除する。ユーザーや行がなければ終了コード 1 である。

### Credential Offer の CLI と `issuer_state`

- `credential-offer create --configuration <ID>...`（`--by-reference`、`--output uri|json`）が、authorization_code グラントの Offer を作る。`--configuration` は 1 つ以上で、設定にない ID は終了コード 2 である。既定は by value の URI を出し、`--by-reference` はデータベースに保存して `credential_offer_uri` を出す（保存の期限は `offer_ttl_secs`）。`--output json` は `{"uri", "offer"}` を出す。
- Offer に入れる `issuer_state` は、サーバーの秘密で HMAC-SHA256 を付けた自己完結の値（版、期限、構成の ID の並び、乱数、MAC）で、保存先を持たない。秘密を持つどのインスタンスでも検査でき、MAC は定数時間で比べる。長さは AS の上限の 512 バイト以下で、期限は `issuer_state_ttl_secs` である。AS は、クライアントを問わず値を受ける（Offer を受け取るウォレットは、事前には分からないため）。値はログに出さない。
- `issuer_state_secret` が空だと、CLI で作った Offer の `issuer_state` をサーバーが受けないので、CLI は終了コード 2 で、設定を促す。
- 期限切れ、改ざん、形式違いの `issuer_state` は、PAR で `invalid_request` になる。PAR で受けた値は `/authorize` で再度は照合されない。

### Token Status List

- `[credential_issuer.status_list]`（`bits`、`list_size`、`ttl_secs`、`validity_secs`）があると、発行する Credential に `status` を付け、Status List Token を配信する。割り当てと `status` の付与は `komainu-vci` が行う（クレームに `status` を置けないのはそのため）。mdoc の Credential にも付く。
- Status List Token は専用の鍵の用途 `status-list` で署名する。Credential の署名鍵と役割を分けるためで、mdoc だけの構成でも使える（鍵と証明書は [credential-formats §発行者の鍵と証明書](../credential-formats/issuer-keys.md)）。適合テストの設定の `credential.status_list_trust_anchor_pem` には、`[credential_keys]` の `status_list_trust_anchors` の PEM を渡す（→ [conformance §4.2](../conformance/README.md#42-テスト用-pki)）。
- CLI `credential-status list --user <名前> [--configuration <ID>]` は、そのユーザーに発行した Credential の Status List の枠（リスト、インデックス、状態、構成、`client_id`、発行時刻）を出す。`credential-status set --list <リスト> --index <番号> --status valid|invalid|suspended` は状態を変える。失敗は終了コード 1 である。`[credential_issuer.status_list]` がなければ終了コード 2 である。状態を変える HTTP の管理 API は持たない（[credential-formats §Token Status List](../credential-formats/status-list.md)）。

### Combined Issuance

- HAIP 1.0 は、SD-JWT VC と mdoc の Combined Issuance を §3.2 の「Additional scenarios」の箇条書きと §1 の一文でしか述べず、BCP 14 のキーワードを持つ要件はない。komainu は、1 つのアクセストークンで `dc+sd-jwt` と `mso_mdoc` の Credential を続けて発行できる。
- サーバーの結合テストで、2 つの場面を確かめる。1 つは、1 回の認可で `scope=pid mdl` を求めたトークンで、同じトークンと DPoP の鍵を使い、`pid` と `mdl` の Credential Request を別々に送る場面である。もう 1 つは、`openid_credential` の `authorization_details` を 2 件（`pid`、`mdl`）持つ 1 回の認可で、トークン応答の `credential_identifiers` それぞれで Credential Request を送る場面である。どちらも、`pid` は SD-JWT VC（`vct`）、`mdl` は mdoc（クレームの値）が 200 で返る。このとき、2 つの構成の `scope` は別々である（HAIP §4.3）。`credential_identifier` で選ぶ経路は scope を確かめない。
- 準拠表（`docs/security/haip.md` の §3.2 の行）は、このテストを根拠に引く。

## 設計判断の記録

### Combined Issuance は専用の機能を持たず、結合テストで示す

- 決めたこと: 1 回の Credential Request で複数の形式を返すような機能は持たない。既存の機能の組み合わせで発行できることを、結合テストで示す。
- 理由: HAIP は Combined Issuance に規範的な仕組みを求めない。
- 出どころ: #38、#39、PR #208

### DPoP を必須に固定する

- 決めたこと: サーバーの Credential Issuer は DPoP を必須にし、設定では変えられない。
- 理由: HAIP に合わせる。
- 出どころ: #39、PR #190

### 構成の ID をそのまま `credential_identifier` にする

- 決めたこと: 認可サーバーに渡す `CredentialDatasets` は、構成の ID を、その構成の唯一の `credential_identifier` として返す。`authorization_details` による要求も受け付け、トークン応答に `credential_identifiers` が載る。
- 理由: 理由の記録はない。port の契約は 1〜10 件の識別子を求め、空だと `authorization_details` の要求が拒否される。ライブラリの [`credential_identifiers` の port](credential-endpoint.md#credential_identifiers-を埋め込む側の-port-で決める) の判断は、構成の ID をそのまま 1 つの識別子にする案を却下している。サーバーが保存するクレームは、ユーザーと構成の組ごとに 1 行である。
- 出どころ: #39、PR #190

### クレームをデータベースに持ち、CLI で管理する

- 決めたこと: クレームをデータベースの 1 つの表に持ち、CLI で作成、確認、更新する。`sub` は Credential に付けない。
- 理由: `sub` を付けない理由は、ユーザーの識別子を Credential に漏らさないためである。表の形に関する理由の記録はない。
- 対応しないもの: ユーザーを消したときに行を連動して消すこと（範囲外。起票予定: C-credential-issuer-6）。
- 出どころ: #39、PR #190

### `issuer_state` を自己完結の値にする

- 決めたこと: `issuer_state` は、HMAC で守った自己完結の値にし、保存先を持たない。
- 理由: 秘密を持つどのインスタンスでも、ストアなしで検査できる。
- 出どころ: #39、PR #190

### Status List Token を専用の鍵で署名する

- 決めたこと: Status List Token は、用途 `status-list` の専用の鍵で署名する。
- 理由: Credential の署名鍵と役割を分ける。mdoc だけの構成でも使える。
- 出どころ: #37、#39、PR #190

### Key Attestation の Status List のキャッシュ時間を固定する

- 決めたこと: Key Attestation の `status` を確かめる Status List Token のキャッシュは 300 秒で、設定にしない。
- 理由: 理由の記録はない。
- 出どころ: #39、PR #190

### サーバーで対応しないもの

- 決めたこと: サーバーの CLI で Pre-Authorized Code の Offer を作らない。Credential 構成をデータベースで管理せず、設定ファイルで定義する。
- 理由: Pre-Authorized Code は、HAIP が authorization_code に固定しているので、サーバーでは扱わない。ライブラリでは引き続き使える（そのため、サーバーでこのグラントの要求は常に `invalid_grant` になる）。構成を設定ファイルで定義する理由の記録はない。
- 出どころ: #39、PR #190
