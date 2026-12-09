# Rich Authorization Requests（RFC 9396）

- 最終更新: 2026-12-08
- 関連仕様: [RFC 9396](https://www.rfc-editor.org/rfc/rfc9396)（RAR）
- 関連 crate: `komainu-domain`、`komainu-application`、`komainu-http`、`komainu-adapter-postgres`、`komainu-server`、`komainu`
- 関連する設計書: [core](README.md)（認可リクエストの検証は [§4.2](README.md#42-認可リクエストの検証)）、[tokens §4.10](../tokens/README.md#410-authorization_detailsrfc-9396)（JWT アクセストークンと Introspection への反映、`locations` と audience）、[clients §4.3](../clients/README.md#43-クライアントメタデータの検証)（クライアントごとの許可 `type`）、[metadata §4.2](../metadata/README.md#42-メンバーと出どころ)（`authorization_details_types_supported`）、[par](par.md)

認可要求とトークン要求で `authorization_details`（RFC 9396）を受け付け、スコープでは表せない細かい許可（「この口座からこの金額を送金」など）を扱う。要素の `type` ごとの検証と包含の判定は application の port `AuthorizationDetailsPolicy` に任せ、サーバーは設定 `[[authorization_details_types]]` で型を定義する既定の実装を使う。付与した内容は同意画面に出し、トークン応答、JWT アクセストークン、Introspection に載せる。VC に固有の `openid_credential` は、この port の上に実装する（→ [credential-issuer の認可サーバー側](../credential-issuer/authorization-server.md)）。

## 振る舞いの決定

### 値と検査

- 要素は JSON オブジェクトで、`type`（必須、1〜255 バイトの文字列）を持つ。RFC 9396 §2.2 の共通フィールドだけを `komainu-domain` が検査する。`locations` は `ResourceUri` として正しい文字列の配列、`actions`・`datatypes`・`privileges` は文字列の配列、`identifier` は文字列である。ほかのフィールドは検査せず、port に任せる。
- 上限は、パラメータの値 2048 バイト（JSON を解析する前に見る）と、要素 10 までである。空の配列は拒否する（RFC より厳しい）。
- 認可要求とトークン要求（`client_credentials`・`jwt-bearer`）で、新しく付与する要素は次の順に検査する。どこで失敗しても `invalid_authorization_details` になる。
  1. 解析と共通フィールドの検査
  2. `type` が port の `supported_types()` にある
  3. `type` がクライアントの許可 `type` にある（空ならどの要素も不可）
  4. `locations` の各値が、クライアントの許可リスト（`access_token_audiences`。`resource` と同じ）にある
  5. 要素ごとに port の `validate`
- `error_description` は理由ごとの固定の英文である。許可リストなどの中身は出さない。

  | 理由 | `error_description` |
  |---|---|
  | 値が 2048 バイトを超える | `authorization_details is too large` |
  | JSON でない、配列でない、要素がオブジェクトでない | `authorization_details must be a JSON array of objects` |
  | 空の配列 | `authorization_details must not be empty` |
  | 要素が 10 を超える | `authorization_details has too many elements` |
  | `type` がない | `an authorization details object has no type` |
  | 共通フィールドの型が違う | `an authorization details object has a malformed common field` |
  | 対応していない `type` | `an authorization details type is not supported` |
  | クライアントに許可されていない `type` | `an authorization details type is not allowed for this client` |
  | `locations` が許可リストにない | `a location is not allowed for this client` |
  | port が拒否した | `an authorization details object was rejected` |
  | 付与済みの内容を超える（トークン要求） | `the requested authorization details exceed what was granted` |

- 認可要求では、`resource` の検査（`invalid_target`）の直後、PKCE の検査の前に行う。DCR・CIMD のクライアントのエラーは `invalid_target` と同じく保留する（[clients §4.8](../clients/README.md#48-自己申告のクライアントの画面と認可エラー)）。パラメータが重複していれば `invalid_request` である。トークン要求では、重複は `invalid_request` である。
- 要素の JSON は `serde_json::Value` と Postgres の `jsonb` を通るので、数値の表記（`1.10`、`f64` に収まらない整数）とオブジェクトのキーの順は保たない。金額などは文字列で表す。既定の `contains` は `1` と `1.0` を別の値として扱う。

### port と設定

- `AuthorizationDetailsPolicy` は 4 つを持つ。対応する `type`（`supported_types`。AS メタデータと、要求・登録の `type` の検査に使う）、要素ごとの検証（`validate`。文脈はクライアントと、認可要求かトークン要求かの段階）、包含の判定（`contains`。RFC 9396 §6.1 が `type` ごとの規則を求める）、同意画面の説明（`describe`）である。port は同期にする（既定の実装は I/O を伴わない。`enrich` だけは非同期）。拒否は理由を持たず、クライアントには固定の説明を返す。理由を残したい実装は自分でログに出す。このほか、トークンを発行するときに要素を補う `enrich`（既定の実装は何もしない）があり、`credential_identifiers` の付与に使う（→ [credential-issuer の `enrich`](../credential-issuer/authorization-server.md#付与を-authorizationdetailspolicyenrich-にする)）。
- 既定の実装 `ConfiguredAuthorizationDetailsPolicy` は、設定の `[[authorization_details_types]]`（`type` は 1〜255 バイトで重複不可、`description` は 1〜200 文字）を使う。`supported_types` は定義の `type`、`validate` は常に成功、`contains` は 2 つの要素の JSON の一致（キーの順は問わない）、`describe` は定義の説明である。
- `KomainuBuilder::authorization_details_policy` で渡した実装は、設定の定義より優先する。対応する `type` の正は port の `supported_types()` である。`[registration]` と `[client_metadata_document]` の `allowed_authorization_details_types` が対応する `type` に収まらなければ、`KomainuBuilder::build` が `BuildError::UnsupportedAuthorizationDetailsType` を返し、サーバーは起動に失敗する。
- クライアントごとの許可 `type` は管理 CLI、DCR、CIMD で設定する（[clients §4.3](../clients/README.md#43-クライアントメタデータの検証)）。空のクライアントは `authorization_details` を使えない。

### 同意

- 同意画面（`ConsentScreen`）は、要素ごとに `type`、説明、整形した JSON を持つ。既定のテンプレートは、説明（なければ `type`）と `<pre>` の JSON をエスケープして出す。
- `authorization_details` つきの要求は、記憶した同意があっても同意画面を出す。ただし `skip_consent` のクライアントは出さない。同意の記憶（機密クライアントのみ）はスコープと `resources` だけを更新し、要素も `locations` も記憶しない。部分的な同意（要素ごとの承認・拒否）はなく、全体の承認か拒否だけである。
- `resource` を省いた認可要求では、`resources` がクライアントの許可リスト全体になり、同意の記憶にも全体が入る（`locations` は許可リストの中の値なので、結果として覆われる）。
- 認可コードとグラントは要素を引き継ぐ。`locations` は、認可要求の対象リソースに足して同意画面と認可コードの `resources` に反映するが、同意の記憶には入れない（→ [tokens §4.10](../tokens/README.md#410-authorization_detailsrfc-9396)）。

### トークン要求

- コード引換えと `refresh_token` は、要求に `authorization_details` がなければ、付与済みの要素全体を発行する。あれば、要求の各要素が、`type` が同じで port の `contains` が真になる付与済みの要素のどれかに含まれることを確かめ、1 つでも含まれなければ `invalid_authorization_details`（`400`）にする。含まれれば要求どおりを発行する。refresh で絞っても、グラントの付与内容は変わらない。
- 発行する要素すべてについて、要求の有無によらず、`type` の対応、クライアントの許可 `type`、`locations` の許可リストを、今のクライアントの状態で確かめ直す。付与の後で許可が外れた要素は発行しない（`resource` の許可リストと同じ考え方）。`validate` は付与時に済んでいるので行わない。
- `client_credentials` と `jwt-bearer` は、認可要求と同じ検査を通った要素をグラントとアクセストークンに入れる。省略時は「なし」で、その後の refresh は上の規則に従う。
- 発行した要素が 1 つ以上あれば、トークン応答に `authorization_details` を入れる。なければ入れない。JWT アクセストークンと Introspection への反映は [tokens §4.10](../tokens/README.md#410-authorization_detailsrfc-9396) が書く。
- 監査イベント `AuthorizationApproved` と `TokenIssued` には、要素の `type` を重複なく辞書順に並べた値を `authorization_details_types` として残す（要素がなければ足さない）。要素の中身は監査にも `tracing` にも出さない。`AuthorizationDetails` と `AuthorizeParams`・`TokenRequest` の `Debug` は `type` だけを出すか、値を伏せる。

### 保存

`authorization_requests`、`authorization_codes`、`grants`、`access_tokens` に、`authorization_details`（`jsonb`、既定 `[]`）を持つ。`clients` は許可 `type` の列（`text[]`）を持つ。同意の表には足さない（記憶に使わないため）。

### RFC 9396 より厳しくしている点

- 空の配列を拒否する。
- `locations` は `ResourceUri` として正しく、クライアントの許可リストにある値に限る。
- DCR で `authorization_details_types` を省略したクライアントは、`authorization_details` を使えない。

### やらないこと

- `type` ごとの中身の検査を設定だけで有効にすること。JSON Schema での検証は入れていない（[core §6](README.md#6-未対応と今後) の #172）。
- トークン応答で、付与した内容を要求と違う形に書き換えること。既定の実装は要求どおりを返す。
- 数値の表記を保つこと。

## 設計判断の記録

### `type` ごとの検証を application の port にする

- 決めたこと: `type` ごとの検証、包含の判定、同意画面の説明を、application の port `AuthorizationDetailsPolicy` に任せ、設定を使う既定の実装を置く。
- 理由: ライブラリ利用者が `type` ごとに差し替えられ、OpenID4VCI の `openid_credential` も同じ口で載る。
- 却下した案: JSON Schema（依存が増え、差し替えられない）。`type` の許可だけ（不正な値が通る）。
- 出どころ: #31、PR #173

### 絞り込みの比較を port の `contains` にする

- 決めたこと: トークン要求の絞り込みは、要素ごとに port の `contains` で判定する。既定は JSON の一致である。
- 理由: RFC 9396 §6.1 は、`type` ごとの比較規則を求めている。
- 却下した案: 要素の JSON 一致に固定する（`type` ごとの規則を書けない）。
- 出どころ: #31、PR #173

### 要素を `jsonb` と `serde_json::Map` で持つ

- 決めたこと: 保存は Postgres の `jsonb`、ドメインの表現は `serde_json::Map<String, Value>` を包んだ型にする。
- 理由: 要素の形は `type` ごとに違い、未知のフィールドを失わずに運ぶ必要がある。既存の `registration_metadata` と同じ持ち方である。
- 却下した案: 正規化したテーブル（形が定まらない）。独自の値型（変換が増える）。
- 出どころ: #31、PR #173

### `locations` を同意の記憶に入れない

- 決めたこと: 認可要求の `resources`（同意の記憶に使う）には `resource` パラメータの値だけを入れ、`locations` を足した対象リソースは別に持って、同意画面と認可コードに使う。
- 理由: `authorization_details` への同意は、その要求の中身へのものであり、同じ `resource` への一般の同意として記憶すると、後の `authorization_details` なしの要求の画面が省かれてしまう。
- 却下した案: `locations` も `resources` に混ぜて記憶する。
- 出どころ: #31、PR #173
