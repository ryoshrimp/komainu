# VC 発行のための認可サーバー側

- 最終更新: 2026-12-08
- 関連仕様: [OID4VCI 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html) §5.1.1（`openid_credential` の `authorization_details`）、§5.1.3（`issuer_state`）、§6（Pre-Authorized Code グラント）、§6.1（`tx_code`）、§12.3（AS メタデータ）、[RFC 9396](https://www.rfc-editor.org/rfc/rfc9396)（RAR）、[RFC 6749 §4.1.2](https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2)
- 関連 crate: `komainu-domain`、`komainu-application`、`komainu-http`、`komainu`（facade）、`komainu-adapter-postgres`
- 関連する設計書: [credential-issuer](README.md)、[credential-endpoint.md](credential-endpoint.md)、[offer.md](offer.md)、[core §RAR](../core/rar.md)、[tokens §4.10](../tokens/README.md#410-authorization_detailsrfc-9396)、[keys §4.11 拡張の契約](../keys/README.md#拡張の契約)、[metadata §4.2 メンバーと出どころ](../metadata/README.md#42-メンバーと出どころ)、チェックリスト [OpenID4VCI](../../security/oid4vci.md)

Credential Issuer と組む認可サーバーに必要な、VC 固有の機能である。`openid_credential` の `authorization_details` の検査とトークンへの `credential_identifiers` の付与、Pre-Authorized Code グラントと `tx_code`、認可要求の `issuer_state` を扱う。いずれも、利用者のデータの有無を知る埋め込む側の port `CredentialDatasets` を渡したときだけ有効になる。`authorization_details` の一般の機構は [core §RAR](../core/rar.md)、アクセストークンへの反映は [tokens §4.10](../tokens/README.md#410-authorization_detailsrfc-9396) にある。

## 振る舞いの決定

### `CredentialDatasets` と有効化

- `CredentialDatasets` は application の port で、`credential_configuration_ids()`（Issuer が出す構成の ID。検証のたびに呼ばれるので、キャッシュした値を返す）、`credential_identifiers`（トークンを発行する要素ごとに、利用者が受け取れる識別子）、`accept_issuer_state`（既定はすべて拒否）を持つ。
- `KomainuBuilder::credential_datasets` で渡す。渡さない AS では、`openid_credential` は普通の型として扱われ、Pre-Authorized Code グラントと `issuer_state` は無効で、認可要求の `issuer_state` は読まずに捨てる（未知のパラメーターと同じ）。
- 渡した AS では、`openid_credential` を処理するポリシー `CredentialDetailsPolicy` が、既存のポリシー（設定の `[[authorization_details_types]]` か利用者の実装）を包む。ほかの型の要素は内側にそのまま渡す。包まれる側が `openid_credential` を持つと、`build` が `BuildError::AuthorizationDetailsTypeConflict` を返す。AS メタデータの `authorization_details_types_supported` に `openid_credential` が出る。
- ウォレットのクライアントは、許された型に `openid_credential` を持たなければならない。`locations` を使うなら、`access_token_audiences` に Credential Issuer の識別子も要る。

### `openid_credential` の検査

- 認可要求で受ける要素は、`credential_configuration_id` が文字列で、`credential_configuration_ids()` にあることを求める。`credential_identifiers` と `format` を持つ要素は拒む（前者はトークン応答だけのメンバー、後者は構成 ID を使うときに禁じられている）。`claims` があれば、オブジェクトの空でない配列でなければならない。違反は `invalid_authorization_details` である。
- 同意画面には `Credential: <credential_configuration_id>` と出す。
- 包含の判定（リフレッシュなどで要求を絞るとき）は、`credential_configuration_id` が等しく、要求の `claims` がないか、許可した `claims` と JSON として等しく、要求の `locations` が許可の部分集合のときに成り立つ。

### トークンへの `credential_identifiers` の付与

- 認可コードの引換えとリフレッシュで、発行する `openid_credential` 要素ごとに `CredentialDatasets::credential_identifiers` を呼び、返った配列を要素の `credential_identifiers` に入れる。これがトークン応答、JWT アクセストークン、Introspection、同じプロセスの検証器の `VerifiedToken` に現れる。グラントと認可コードには保存しない（保存するのは認可要求のままの要素）。
- 識別子は 1〜10 個、各 1〜64 バイトで、制御文字（U+0000〜U+001F、U+007F）を含まず、重複しない。守られていなければ 500 `server_error` である。値はログに出さない。上限を小さくするのは、識別子が JWT アクセストークンに入るためである。`authorization_details` は最大 10 要素なので、識別子だけで最大およそ 10 × 10 × 67 バイトが加わる。トークンの長さは、受け取り側（RS の既定を含む）の上限が 16384 バイト、発行側の上限が 15360 バイトである（[tokens §4.1](../tokens/README.md#41-アクセストークンの形式)）ので、要素と識別子を多く使う構成では、上限の範囲に収まるかを確かめる。
- `NoDataset` か空の配列なら `invalid_authorization_details`（400）、`Unavailable` なら 500 で、トークンは発行しない。コードの引換えは巻き戻るので、認可コードは使われないまま残る。
- `CredentialDatasets` の結果はキャッシュしない。`CredentialDatasetRequest` はグラントの種類（認可コードか、pre-authorized_code か）を持ち、port が区別できる。
- `client_credentials` と `jwt-bearer` では `openid_credential` を受けない。
- 付与は、`AuthorizationDetailsPolicy` の `enrich`（トークンを発行する要素ごとに呼ぶ）で行う。既定の実装は要素をそのまま返すので、既存の実装は影響を受けない。`Rejected` は `invalid_authorization_details`、`Failed` は `server_error` になり、返した要素の `type` が元と違えば 500 にする（ポリシーの誤り）。返した要素はトークン応答とアクセストークンに入り、グラントには保存しない。文脈 `AuthorizationDetailEnrichContext` は、クライアント、subject に加えて、`issuer_state` と元のグラントの種類を `Option` で持つ。`Option` なのは、利用者が `new` で作る既存のテストを壊さないためで、AS は常に値を入れる。

### Pre-Authorized Code グラント

- 埋め込む側が、本人確認を終えた手続きで `Komainu::pre_authorization()` の `PreAuthorizationService::issue` を呼ぶ。入力は subject、構成 ID、`tx_code` の仕様（任意）、有効期間で、平文のコードと（あれば）`tx_code` を一度だけ返す。構成 ID は `credential_configuration_ids()` で確かめる。`CredentialDatasets` がなければ `NotEnabled` である。
- コードは、認可コードなどと同じ不透明なトークンで、ハッシュだけを保存する。有効期間は既定 300 秒で、`ApplicationConfig::pre_authorized_code_ttl` が 60〜86400 秒の範囲で決める（範囲外は起動時の設定の誤り）。`tx_code` の仕様 `TxCodeSpec` は、4〜8 文字の数字、または `I`・`O`・`0`・`1` を除く英数字である。
- トークン要求（`grant_type=urn:ietf:params:oauth:grant-type:pre-authorized_code`）は、登録済みのクライアントの認証を求める。`client_id` がない匿名のウォレットは受けない。AS メタデータは `pre-authorized_grant_anonymous_access_supported: false` を出す。クライアントの許可の `grant_types` にこの URN があること。クライアントの許可された型に `openid_credential` がなければ `unauthorized_client` である。コードは、発行時に `with_client` でクライアントに束縛してもしなくてもよい。束縛したコードを別のクライアントが引き換えると `invalid_grant` である。
- `pre-authorized_code` がない、`code`・`redirect_uri`・`code_verifier`・`refresh_token`・`assertion` がある、`scope` や `authorization_details` がある要求は `invalid_request` である（コードが許す内容は発行時に決まる）。`resource` は通常の規則で受ける。
- `tx_code` が要らないコードに来たとき、要るコードに来ないときは `invalid_request`、値が違うときは `invalid_grant` である（§6.3）。値の違いが 5 回に達するとコードをロックする。失敗の回数は、要求がエラーを返してもコミットして残す。
- コードは一回限りである。2 回目の使用は `invalid_grant` で、そのコードから発行したグラントを失効させる（認可コードと同じ）。ただし、期限が切れた後の再使用は失効を起こさない（`invalid_grant` だけ）。
- 引換えの判定は次の順で、最初に当たったもので決まる。(1) 期限切れ、(2) ロック済み、(3) 束縛したクライアントと違う（ここまでは `invalid_grant`）。(4) `tx_code` の有無がコードの設定と食い違う（`invalid_request`）。(5) `tx_code` の値が違う。未使用なら失敗を数え（5 回でロック）、使用済みなら数えずに `invalid_grant` である。(6) 使用済みなら再使用として扱う。(7) 未使用なら引き換える。`tx_code` の値は SHA-256 のハッシュどうしを定数時間で比べる。
- 引換えが成功すると、構成 ID ごとの `openid_credential` 要素を持つグラントを作り、既存の発行処理で `credential_identifiers` を付けてトークンを出す。クライアントが許せばリフレッシュトークンも出す。audience は `client_credentials` と同じ規則で決める。
- 期限切れのコードは定期の掃除で消す。ストアは Postgres とインメモリである。

### `issuer_state`

- 認可要求の `issuer_state` は、1〜512 バイトの不透明な値である。AS は意味を知らず、意味（手続きの ID など）は Credential Issuer が決める。
- `CredentialDatasets` がある AS では、クライアントと `redirect_uri` を確かめた後、ログインの前に `accept_issuer_state` で検査する。形が不正、または `false` なら `invalid_request`、検査に失敗したら `server_error`（`redirect_uri` に返す。`/par` では 500）で、監査に残す。既定の実装はすべて拒否する。
- PAR では `/par` で一度だけ検査し、受け入れた値を保存して、`/authorize` ではその値を写す（port を呼ばない）。
- 受け入れた値は、認可コードとグラントに載せ、トークン発行と refresh で `CredentialDatasets` の入力に渡す。同意画面、Introspection、アクセストークンには出さない。監査には、値でなく有無（`issuer_state_present`）だけを残す。

### 拡張点の公開

`ExtensionGrant` と `ExtensionClientAuth` の公開は、鍵とトークンの拡張の口として [keys §4.11 拡張の契約](../keys/README.md#拡張の契約) と [§4.20](../keys/README.md#420-クライアント認証の拡張の口) にある。内蔵の `PreAuthorizedCodeGrant` は、その公開 trait ではなく内部の `GrantHandler` で実装する。

## 設計判断の記録

### Pre-Authorized Code を AS が一回限りのコードとして保存する

- 決めたこと: コードは AS が専用のテーブルにハッシュで保存し、一回限りと `tx_code` の試行回数を AS が保証する。
- 理由: 一回限りと総当たりの制限を、埋め込む側に任せずに AS が保証できる。
- 却下した案: 署名つきの無状態コード（一回限りにできない）。埋め込む側の port で持つ（総当たり対策が利用者任せになる）。
- 出どころ: #36、#151、PR #182

### グラントの種類を `CredentialDatasets` の有無で有効にする

- 決めたこと: Pre-Authorized Code グラントと `issuer_state` は、`CredentialDatasets` を渡した AS だけで有効にする。設定の項目は足さない。
- 理由: `GrantHandler::is_available` は設定しか受け取らないので、有効かどうかを `ApplicationConfig` の内部の値（`CredentialDatasets` の有無）で表す。利用者は設定できない。
- 出どころ: #36、#151、PR #182

### `issuer_state` を AS では不透明な値にする

- 決めたこと: AS は `issuer_state` を発行も保存もせず、port で検証して持ち回る。
- 理由: 値の意味は Credential Issuer が決める。
- 却下した案: AS が発行・保存する（保存と失効の管理が増える）。
- 出どころ: #36、#151、PR #182

### 匿名のウォレットを受けない

- 決めたこと: Pre-Authorized Code グラントにも、登録済みのクライアントの認証を求める。コードは発行時にクライアントに束縛してもしなくてもよい。AS メタデータの `pre-authorized_grant_anonymous_access_supported` は `false` である。
- 理由: 理由の記録はない。匿名を受けるかは決めていない（起票予定: C-credential-issuer-2）。
- 出どころ: #36、PR #182

### pre-authorized_code の再使用でグラントを失効させる

- 決めたこと: 2 回目の使用は `invalid_grant` にし、そのコードから発行したグラントを失効させる。
- 理由: §6.1 は再使用の扱いを決めていない。認可コード（RFC 6749 §4.1.2）にならう。
- 出どころ: #36、PR #182

### 束縛と `tx_code` を再使用の判定より先に見る

- 決めたこと: 引換えの判定で、期限、ロック、束縛したクライアント、`tx_code` の有無と値を、再使用（グラントの失効）の判定より先に見る。期限切れの後の再使用は失効を起こさない。使用済みのコードに違う `tx_code` が来たときは、失敗を数えずに `invalid_grant` にする。
- 理由: コードだけを知る第三者（束縛と違うクライアント、`tx_code` を知らない者）に、正規のグラントを失効させないため。束縛のないコードで `tx_code` もないものは、コードを知る登録済みのクライアントなら誰でも失効を起こせる（認可コードと同じ）。
- 想定した攻撃: 漏れたコードを送って、正規のウォレットが得たグラントを失効させる。
- 出どころ: #36、PR #182

### `tx_code` の失敗をエラーの応答でもコミットする

- 決めたこと: `tx_code` の失敗回数は、要求がエラーを返してもコミットし、5 回でコードをロックする。
- 理由: 要求ごとに巻き戻すと失敗回数が残らず、総当たりを止められない。
- 出どころ: #36、PR #182

### `openid_credential` を同意のない経路で受けない

- 決めたこと: `client_credentials` と `jwt-bearer` で `openid_credential` を受けず、`invalid_authorization_details` にする。
- 理由: 同意画面を経ずに要素を受け取る経路なので、Credential の発行を許さない。
- 出どころ: #36、PR #180

### `openid_credential` と、設定やほかの実装の型の衝突を起動時に拒む

- 決めたこと: `CredentialDatasets` を渡し、かつ包まれる側が `openid_credential` を持つと、`build` が `AuthorizationDetailsTypeConflict` で失敗する。
- 理由: 理由の記録はない。
- 出どころ: #36、PR #180

### 付与を `AuthorizationDetailsPolicy::enrich` にする

- 決めたこと: トークンに入れる要素の補完を、`AuthorizationDetailsPolicy` に既定の実装つきのメソッド `enrich` として足し、`CredentialDetailsPolicy` が `openid_credential` に `credential_identifiers` を足す。`CredentialDatasets` は `Dependencies::credential_datasets` で渡す（`KomainuBuilder::credential_datasets` がこれを設定する）。`Rejected` は `invalid_authorization_details`、`Failed` は `server_error` にし、`type` が変わったら 500 にする。文脈の `issuer_state` と `grant_type` は `Option` にする。
- 理由: 既定の実装が要素をそのまま返すので、既存の実装を壊さない。`Option` は、利用者が `new` で作る既存のテストを壊さないため。
- 出どころ: #36、PR #180、PR #182
