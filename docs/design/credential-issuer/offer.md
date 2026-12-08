# Credential Offer

- 最終更新: 2026-12-08
- 関連仕様: [OID4VCI 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html) §4（Credential Offer）、§4.1.1（パラメーター）、§4.1（by value と by reference）、§6.1（Pre-Authorized Code）、[RFC 3986](https://www.rfc-editor.org/rfc/rfc3986)
- 関連 crate: `komainu-vci`（feature `qr`）、`komainu-vc-http`、`komainu-vc-postgres`
- 関連する設計書: [credential-issuer](README.md)、[authorization-server.md](authorization-server.md)、[metadata.md](metadata.md)、チェックリスト [OpenID4VCI](../../security/oid4vci.md)

Credential Offer（Issuer がウォレットに「この Credential を受け取れる」と知らせる JSON）を作り、by value か by reference の URI にして、QR コードにする。Offer の型は AS の crate に依存せず、`pre-authorized_code` と `tx_code` の仕様は、AS が発行したものを文字列と数として受け取る。コードの発行は [authorization-server.md](authorization-server.md#pre-authorized-code-グラント) にある。

## 振る舞いの決定

### `CredentialOffer` の型と検査

- `CredentialOffer::builder(credential_issuer)` で、構成 ID（`credential_configuration_id`）を呼んだ順に足し、`pre_authorized_code` と `authorization_code` のグラントを付け、`build()` で検査する。`from_json` は同じ検査を通して読む（ウォレットやテスト用）。`Deserialize` は実装せず、不正な値の `CredentialOffer` は作れない。
- 検査は次のとおり。`credential_issuer` は Credential Issuer メタデータの識別子と同じ規則（https、クエリとフラグメントなし）。構成 ID は 1 個以上で、各 1〜255 バイト、制御文字なし、重複なし。`pre-authorized_code` は 1 文字以上で制御文字なし。`issuer_state` は 1〜512 バイトで制御文字なし（AS の `IssuerState` と同じ）。`authorization_server` は https の URL。
- `tx_code` の `length` は 1〜8、`description` は 300 文字以下である。`input_mode` は `numeric` か `text` で、`numeric` も省略せずに出す（ウォレットの実装差を避けるため）。読むときは省略を `numeric` として扱う。
- `build` はグラントが 1 つもなければ拒む。`from_json` は `grants` がない JSON も受け付ける（ウォレット側の用途）。
- JSON のキーの順は `credential_issuer`、`credential_configuration_ids`、`grants` である。`grants` のキーは `urn:ietf:params:oauth:grant-type:pre-authorized_code` と `authorization_code`、中は `pre-authorized_code`（ハイフン）、`tx_code`、`authorization_server`、`issuer_state` で、`None` は出さない。
- `Debug` は `pre-authorized_code` の値を `<redacted>` にする。`tx_code` の仕様と `issuer_state` は秘密ではないのでそのまま出す。
- `check_against(&metadata)` は、メタデータとの食い違いを返す。識別子が違う（`IssuerMismatch`）、構成 ID がメタデータにない（`UnknownConfigurationId`）、`authorization_server` がメタデータの AS にない、メタデータの AS が 2 つ以上あるのにグラントに `authorization_server` がない（`UnknownAuthorizationServer`）。

### URI と QR

- by value は `openid-credential-offer://?credential_offer=<JSON>`、by reference は `openid-credential-offer://?credential_offer_uri=<URL>` である。値は `application/x-www-form-urlencoded` の規則（スペースは `+`）で符号化する。by reference の URL は https でなければならない。
- `OfferUri::with_base` で scheme を変えられる（ユニバーサルリンクやカスタム scheme）。`base` は `scheme:` で始まり、クエリとフラグメントを含まない。
- `qr_svg(&OfferUri)`（feature `qr`）は、誤り訂正 M の QR コードを SVG の文字列で返す。モジュールの大きさは 4 px、周囲に 4 モジュールの余白、黒と白で、XML 宣言を付けず HTML に埋め込める。最大の版（40）に入らなければ `QrError::TooLong` で、by reference を使う。

### by reference の配信

- `CredentialOfferEndpoint`（`komainu-vci`、HTTP のフレームワークを持たない）が、Offer を `CredentialOfferStore`（port）に保存して by reference の URI を返す（`publish`）。配信の URL は `{credential_issuer}/credential-offer/{id}` で、`id` は 128 ビットの乱数の base64url（22 文字）である。有効期間は呼び出し側が渡す（通常はコードの期限と同じ）。過去の期限は `AlreadyExpired`、Offer の識別子がメタデータと違えば拒む。`publish` は `check_against` を呼ばない。
- `komainu-vc-http` の `credential_offer_router` が `GET` で配信する。200、`Content-Type: application/json`、`Cache-Control: no-store`、`Access-Control-Allow-Origin: *`（ブラウザで動くウォレット用）。未知・期限切れ・形が違う `id` は本文なしの 404、ストアの失敗は本文なしの 500、`GET` 以外は 405 である。ログは出さない（原因を知りたい利用者は、自分の `CredentialOfferStore` の実装でログに出す）。
- ストアはインメモリ（10000 件まで。超えると最も早く期限が切れるものを追い出す）と、`komainu-vc-postgres` の `PostgresCredentialOfferStore` である。後者は `migrate` と `delete_expired` を持ち、`delete_expired` は定期の掃除で呼ぶ。

### `tx_code` の送達

`tx_code` は、利用者に別の経路（メールや SMS など）で伝える値である。AS の発行 API が平文を一度だけ返し、送るのは埋め込む側である。この文書の範囲にも komainu の機能にも、送達は含まない。

## 設計判断の記録

### Offer の型を AS から切り離す

- 決めたこと: `CredentialOffer` は `komainu-vci` に置き、AS の crate に依存させない。`tx_code` の仕様は、AS の `TxCodeSpec` と別の型 `TxCode` で持つ。
- 理由: Offer は Issuer が配る JSON で、AS を使わない Issuer も使える。AS の型を引くと vci が AS の crate に依存する。
- 却下した案: AS の `TxCodeSpec` を共有する（依存の向きが逆になる）。
- 出どころ: #36、#151、PR #170、PR #182

### `tx_code` の長さを 1〜8 にする

- 決めたこと: Offer の `tx_code.length` は 1〜8 にする。AS の `TxCodeSpec` は 4〜8 である。
- 理由: §4.1.1 に上限はなく、下限は 1 である。8 を超える入力は手入力として現実的でない。AS が発行するのは 4〜8 だけなので、Offer は仕様の下限までを受け入れる。
- 出どころ: #36、PR #182

### `grants` を `build` で必須にする

- 決めたこと: `build` はグラントを 1 つ以上要求する。`from_json` は受け付ける。
- 理由: グラントのない Offer はウォレットが認可コードフローを選ぶことを前提とするので、`build` の利用者には `AuthorizationCodeGrant` を足せば同じ意味になる。ウォレット側で読むときまでは縛らない。
- 出どころ: #36、PR #182

### QR に `qrcode` crate を使う

- 決めたこと: `qrcode`（0.15、`default-features = false`、`std` と `svg` だけ）で SVG の QR を作る。
- 理由: 純 Rust で依存が少なく、SVG なら画像処理の依存が要らない。
- 却下した案: `fast_qr`（版の更新が少ない）。自作。
- 出どころ: #36、PR #182

### Offer の保存先を port にする

- 決めたこと: by reference の Offer の保存は `CredentialOfferStore` の port にし、インメモリと `komainu-vc-postgres` の `PostgresCredentialOfferStore` を持つ。
- 理由: `komainu-vci` は DB に依存しない（HTTP と Postgres を別の crate に置く理由は [library §5](../library/README.md#vc-にもアダプター-crate-を作る)）。
- 出どころ: #36、PR #170、PR #182、#213

### 匿名のウォレットと `tx_code` の送達を扱わない

- 決めたこと: Offer が示す Pre-Authorized Code のトークン要求は、登録済みのクライアントだけが送る。`tx_code` の送達（メール、SMS）は埋め込む側が行う。
- 理由: AS が匿名を受けない判断は [authorization-server.md](authorization-server.md#匿名のウォレットを受けない) にある。送達は、AS の発行 API が平文を一度だけ返し、送るのは埋め込む側とした。
- 出どころ: #36、PR #182
