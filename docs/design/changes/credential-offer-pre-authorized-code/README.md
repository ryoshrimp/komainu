# Credential Offer と Pre-Authorized Code グラント 設計書

- 状態: 実装済み
- 最終更新: 2026-12-05
- 関連: [#36](https://github.com/ryoshrimp/komainu/issues/36)（OpenID4VCI）、[#151](https://github.com/ryoshrimp/komainu/issues/151)（拡張ポイントの公開）、[#35](https://github.com/ryoshrimp/komainu/issues/35)（M2）、[OpenID for Verifiable Credential Issuance 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html)（以下 OID4VCI）§3.5、§4、§5.1.3、§6.1、§12.3、[RFC 6749 §4.5](https://www.rfc-editor.org/rfc/rfc6749#section-4.5)、[RFC 8414](https://www.rfc-editor.org/rfc/rfc8414)、設計書 [credential-endpoint](../credential-endpoint/README.md)、[credential-issuer-metadata](../credential-issuer-metadata/README.md)、[keys](../../keys/README.md) §4.11

## 1. 概要

OID4VCI の残りの入口を作る。認可サーバー（AS）には Pre-Authorized Code グラント（`urn:ietf:params:oauth:grant-type:pre-authorized_code`、§6.1）と `tx_code`、認可要求の `issuer_state`（§5.1.3）を足す。`komainu-vci` には Credential Offer（§4）の型、`openid-credential-offer://` の URI、`credential_offer_uri` を配る Router、QR コードの SVG を足す。

あわせて #151 を決める。トークンエンドポイントのグラントとクライアント認証方式を、内部の型を出さない狭い公開 trait（`ExtensionGrant`、`ExtensionClientAuth`）として利用者に開く。Pre-Authorized Code グラントは内蔵グラントとして既存の内部の仕組みで実装する。

## 2. 要件

### 2.1 利用者と目的

- VC を発行したい開発者（ライブラリ利用者）。窓口や郵送などで本人確認を済ませた利用者に、QR コードを見せるだけで Credential を渡したい（Pre-Authorized Code）。自社サイトの手続きの続きとしてウォレットを起動したい（`issuer_state` つきの認可コードフロー）。
- komainu を AS として使い、独自のグラント（トークン交換の亜種など）や独自のクライアント認証方式（Wallet Attestation など）を足したい開発者（#151）。
- ウォレット。OID4VCI 1.0 のとおりに Offer を受け取り、トークンを得る。

### 2.2 スコープ

- やること
  - `komainu-domain`: `GrantType::PreAuthorizedCode`、`GrantType::Extension`、`TokenEndpointAuthMethod::Extension`、集約 `PreAuthorizedCode`、`Grant` の `issuer_state` と `GrantOrigin::PreAuthorizedCode`・`GrantOrigin::Extension`、`AuthorizationCode` と認可要求の `issuer_state`（[authorization-server.md §1](authorization-server.md#1-komainu-domain)）。
  - `komainu-application`: 公開 trait `ExtensionGrant`・`ExtensionClientAuth` とレジストリへの登録、内蔵グラント `pre-authorized_code`、発行 API `PreAuthorizationService`、`issuer_state` の検証（`CredentialDatasets::accept_issuer_state`）、port `PreAuthorizedCodeRepository`、掃除（[authorization-server.md §2〜§5](authorization-server.md#2-拡張ポイントの公開151)）。
  - `komainu-http`: トークン要求の `pre-authorized_code`・`tx_code`、拡張の認証情報の受け渡し、認可要求・PAR の `issuer_state`、AS メタデータ（[authorization-server.md §6](authorization-server.md#6-komainu-http)）。
  - `komainu-adapter-postgres`・`komainu-testkit`: マイグレーション `0019_pre_authorized_codes.sql` とリポジトリ、インメモリ実装と適合テスト。
  - `komainu`（ファサード）: `KomainuBuilder::grant_handler`・`client_auth_method`、`Komainu::pre_authorization()`。
  - `komainu-vci`: `CredentialOffer` と URI、feature `credential-offer` の `CredentialOfferEndpoint` と port `CredentialOfferStore`、feature `qr` の SVG（[credential-offer.md](credential-offer.md)）。
  - `komainu-server`: マイグレーションの適用と、期限切れの pre-authorized_code の掃除（既存の掃除ジョブに載る）。サーバーは `CredentialDatasets` を渡さないので、グラントと `issuer_state` は有効にならない（設定の項目も足さない）。
  - CHANGELOG、crate の README、[keys](../../keys/README.md) の §2・§3・§5・§6 の #151 の記述、OID4VCI のチェックリスト（`docs/security/oid4vci.md`）、サイトの仕様ページ、設計書の一覧とロードマップ。
- やらないこと
  - 匿名のウォレット（トークン要求に `client_id` がない）。AS メタデータは `pre-authorized_grant_anonymous_access_supported: false` を出し、`client_id` がない要求は今までどおり `invalid_client`。
  - サーバーバイナリでの pre-authorized_code の発行（管理 CLI・管理 API）。`CredentialDatasets` がサーバーにないため。
  - Deferred・Notification エンドポイント、暗号化、`mso_mdoc`、Wallet Attestation（#39）。#39 は本書の `ExtensionClientAuth` の上に載せる想定。
  - `tx_code` の利用者への送達（メール・SMS）。発行 API が平文を一度だけ返し、送るのは埋め込む側。
  - Offer の `credential_offer_uri` の保存の Postgres 実装。port とインメモリ実装だけを持つ（`komainu-vci` は DB に依存しない、#170）。
  - 公開 trait で足したグラントのリフレッシュトークン以外の後続処理（失効の連鎖の独自規則など）。
- 仕様からの逸脱と方針
  - Pre-Authorized Code グラントにも登録済みのクライアントを求める（§6.1 は匿名を許すが、上のとおり見送る）。コードは発行時に `client_id` に束縛してもしなくてもよい。
  - `tx_code` が要らないコードに `tx_code` が来たら `invalid_request`、要るコードに来なければ `invalid_request`、値が違えば `invalid_grant`（§6.3）。
  - pre-authorized_code の 2 回目の使用は、認可コードと同じくそのコードから発行したグラントを失効させる（RFC 6749 §4.1.2 にならう。§6.1 は使い回しの扱いを決めていない）。

### 2.3 機能要件

AS（[authorization-server.md](authorization-server.md)）

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | pre-authorized_code を発行できる | `CredentialDatasets` を渡した `Komainu` で `pre_authorization().issue(...)` を呼ぶと、平文のコード（43 文字の base64url）、`tx_code` の平文（指定時）、有効期限が返り、ストアにはハッシュだけが残る |
| F-2 | 発行時の入力を検査する | `credential_configuration_ids` が空・11 個以上・重複・`credential_configuration_ids()` にない、`ttl` が 60〜86400 秒の外、`tx_code` の桁数が 4〜8 の外、`client_id` が未登録・無効・`pre-authorized_code` を許していない・`authorization_details_types` に `openid_credential` がない、のいずれかで `PreAuthorizationError::InvalidInput` か `UnknownClient` になり、何も保存しない |
| F-3 | トークンと引き換えられる | `grant_type=urn:ietf:params:oauth:grant-type:pre-authorized_code` と正しいコード（と `tx_code`）を、そのグラントを許した登録済みクライアントが送ると 200 になり、トークン応答の `authorization_details` に構成ごとの `openid_credential` 要素と `credential_identifiers` が入る。`scope` は空 |
| F-4 | 使い回しを拒否する | 使用済みのコードを送ると `invalid_grant` になり、最初の引換えで発行したグラントのアクセストークンとリフレッシュトークンが失効する |
| F-5 | 期限切れ・束縛違いを拒否する | 期限切れ、未知のコード、発行時に束縛した `client_id` と違うクライアント、のいずれかで `invalid_grant`。使用済みのコードでも、束縛違いのクライアントや違う `tx_code` からの要求ではグラントを失効させない |
| F-6 | `tx_code` を検査する | 要るのに無い・要らないのに有ると `invalid_request`。値が違うと `invalid_grant` で失敗回数が増え、5 回目の失敗でコードが使えなくなる（以後は正しい値でも `invalid_grant`） |
| F-7 | リフレッシュトークンを出す | クライアントが `refresh_token` グラントを許していればリフレッシュトークンが出て、refresh で `credential_identifiers` が付け直される |
| F-8 | メタデータに出す | グラントが有効なとき、AS メタデータの `grant_types_supported` に URN が入り、`pre-authorized_grant_anonymous_access_supported` が `false` で出る。無効なときはどちらも出ない |
| F-9 | `issuer_state` を受け付ける | `CredentialDatasets` を渡した AS で、`issuer_state` つきの認可要求（直接または PAR）を `accept_issuer_state` が受け入れると、その値が認可コード・グラントに残り、`credential_identifiers` の問い合わせに `issuer_state` として渡る |
| F-10 | 不正な `issuer_state` を拒否する | 513 バイト以上・制御文字を含む、または `accept_issuer_state` が拒否すると、認可要求が `invalid_request` でクライアントに戻る（`redirect_uri` が確かなとき）。`CredentialDatasets` がない AS では `issuer_state` を無視する。空の `issuer_state` は既存のパラメーターと同じく「なし」として扱う |
| F-11 | 独自グラントを足せる | `KomainuBuilder::grant_handler` で登録した `ExtensionGrant` の `grant_type` を許したクライアントがトークン要求を送ると、`handle` の `GrantDecision` どおりにトークンが出る。`GrantRejection` はその OAuth エラーになる |
| F-12 | 独自の認証方式を足せる | `KomainuBuilder::client_auth_method` で登録した `ExtensionClientAuth` の方式で登録したクライアントが、その方式の認証情報をトークン・失効・Introspection・PAR に送ると認証され、`verify` が `Err` なら `invalid_client` |
| F-13 | 登録の衝突を拒否する | 内蔵と同じ名前、同じ名前の 2 回登録、絶対 URI でないグラント名、`ExtensionClientAuth::credential_names` が内蔵の認証パラメーター名を含む、のいずれかで `KomainuBuilder::build` が `BuildError` を返す |
| F-14 | 掃除する | 期限から 1 日たった pre-authorized_code を既存の掃除（`MaintenanceService::purge_expired`）が消し、`PurgeCounts::pre_authorized_codes` に数が出る |

`komainu-vci`（[credential-offer.md](credential-offer.md)）

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-20 | Offer を組み立てられる | `CredentialOffer::builder(issuer)` に構成 ID と `pre-authorized_code`・`authorization_code` のグラントを足して `build` すると、§4.1.1 の JSON に直列化できる。構成 ID がない・重複、グラントが 1 つもない、`tx_code.length` が 1〜8 の外、で `CredentialOfferError` |
| F-21 | メタデータと照合できる | `CredentialOffer::check_against(&metadata)` が、メタデータにない構成 ID、`credential_issuer` の不一致、`authorization_servers` にない `authorization_server` を `CredentialOfferError` にする |
| F-22 | URI を作れる | `offer.by_value_uri()` が `openid-credential-offer://?credential_offer=<percent-encoded JSON>`、`CredentialOffer::by_reference_uri(url)` が `...?credential_offer_uri=<percent-encoded URL>` を返す。`scheme` を変えられる |
| F-23 | by reference で配れる | feature `credential-offer` の `CredentialOfferEndpoint` を組み込むと、`publish` で保存した Offer が `GET {credential_issuer}/credential-offer/{id}` から `application/json`・`Cache-Control: no-store` で返り、期限切れ・未知の ID は 404 |
| F-24 | QR を作れる | feature `qr` の `qr_svg(uri)` が SVG 文字列を返し、URI が QR の容量（誤り訂正 M）を超えると `QrError::TooLong` |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | コードの推測困難 | pre-authorized_code は 256 ビットの乱数、`credential_offer_uri` の ID は 128 ビット以上の乱数 | 単体テストで長さと文字種 |
| N-2 | 秘密を残さない | pre-authorized_code と `tx_code` は SHA-256 のハッシュで保存する。`Debug`・ログ・監査に平文を出さない。`tx_code` の比較は定数時間 | 単体テスト（`Debug` の出力）、レビュー |
| N-3 | 総当たり対策 | `tx_code` の失敗は 5 回でコードを使えなくする。失敗回数の加算と判定は 1 つの UoW で行い、同時の要求でも 5 回を超えて試せない | Postgres の結合テスト（`pg-tests`）で同時 10 要求 |
| N-4 | 一回限り | 同じコードの同時の引換えで、トークンが出るのは高々 1 回 | Postgres の結合テストで同時 2 要求 |
| N-5 | 監査 | 発行（`pre_authorized_code.issued`）、引換え（既存の `token.issued`）、`tx_code` の失敗（`pre_authorized_code.tx_code_failed`）、使い回し（`pre_authorized_code.replayed`）、拡張グラント・拡張認証の失敗を監査に残す | 単体テスト |
| N-6 | 互換性 | 拡張を登録しない利用者と、`CredentialDatasets` を渡さない利用者の振る舞い（トークン応答、メタデータ、認可要求）は変わらない | 既存のテストが通る |
| N-7 | 依存 | `komainu-vci` は AS の crate に依存しない。QR の依存（`qrcode`）は feature `qr` のときだけ入る | `cargo tree` の CI 検査 |

### 2.5 前提と制約

- 安定版の Rust（edition 2024）、axum 0.8、既存のヘキサゴナル構成（domain → application → adapters/http）。
- `GrantType` と `TokenEndpointAuthMethod` は `Copy` でなくなる（`Extension` が `Arc<str>` を持つため）。これを持つ公開型 `AuthorizationDetailStage`・`AuthorizationDetailContext`（利用者が実装する `AuthorizationDetailsPolicy` の入力）と `GrantOrigin` も `Copy` でなくなる。ワークスペース内の利用箇所を直し、0.x の破壊的変更として CHANGELOG に書く。`ClientAuthentication` の `#[non_exhaustive]` 化も同じ扱い。
- `CredentialDatasets`・`CredentialDatasetRequest` への追加は既定実装つきのメソッドと `#[non_exhaustive]` 構造体のフィールドで行い、利用者の実装を壊さない。
- 公開する trait は `komainu-application` に置き、`komainu` が再エクスポートする。HTTP の型（`http::HeaderMap` など）は使わない（`komainu-application` は HTTP に依存しない）。

## 3. 全体構成

```mermaid
graph LR
  subgraph Issuer[埋め込む側のアプリ]
    APP[本人確認済みの手続き]
  end
  APP -- issue --> PAS[PreAuthorizationService]
  PAS -- 保存 --> STORE[(pre_authorized_codes)]
  APP -- CredentialOffer + publish --> OFFER[CredentialOfferEndpoint]
  APP -- qr_svg --> QR[QR の SVG]
  W[ウォレット] -- GET credential-offer/id --> OFFER
  W -- POST /token pre-authorized_code --> TOK[TokenService]
  TOK -- 内蔵グラント --> PAG[PreAuthorizedCodeGrant]
  PAG --> STORE
  TOK -- credential_identifiers --> CD[CredentialDatasets]
  W -- /authorize issuer_state --> AUTHZ[AuthorizationService]
  AUTHZ -- accept_issuer_state --> CD
```

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| ドメインの追加 | `GrantType`・`TokenEndpointAuthMethod` の拡張、`PreAuthorizedCode` 集約、`issuer_state` | `crates/domain/src/` | [authorization-server.md §1](authorization-server.md#1-komainu-domain) |
| 拡張ポイント | `ExtensionGrant`・`ExtensionClientAuth` とレジストリ | `crates/application/src/token/extension.rs` | [authorization-server.md §2](authorization-server.md#2-拡張ポイントの公開151) |
| Pre-Authorized Code | 発行 API、内蔵グラント、掃除 | `crates/application/src/pre_authorization/`、`crates/application/src/token/grant.rs` | [authorization-server.md §3](authorization-server.md#3-pre-authorized-code-グラント) |
| `issuer_state` | 認可要求での検証と持ち回り | `crates/application/src/authorization/` | [authorization-server.md §4](authorization-server.md#4-issuer_state) |
| 永続化 | Postgres とインメモリ | `crates/adapter-postgres/`、`crates/testkit/` | [authorization-server.md §5](authorization-server.md#5-永続化と掃除) |
| HTTP | フォームとメタデータ | `crates/http/src/` | [authorization-server.md §6](authorization-server.md#6-komainu-http) |
| ファサード | 登録 API と再エクスポート | `crates/komainu/src/builder.rs` | [authorization-server.md §7](authorization-server.md#7-ファサードとサーバー) |
| Credential Offer | Offer の型、URI、配信、QR | `crates/vci/src/offer/` | [credential-offer.md](credential-offer.md) |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| コードの保存 | AS が新しいテーブルにハッシュで保存 | 一回限り・`tx_code` の試行回数を AS が保証できる | 署名つきの無状態コード（一回限りにできない）、埋め込む側の port（総当たり対策が利用者任せ） |
| 公開 trait の形 | 判断だけを返す狭い trait | `TokenService`・`UnitOfWork`・`Step` を公開すると内部の変更が破壊的変更になる | 内部型ごとの公開 |
| QR | `qrcode` crate（0.15、`default-features = false`、`std` と `svg` だけ） | 純 Rust で依存が少ない。SVG なら画像処理の依存が要らない | `fast_qr`（版の更新が少ない）、自作 |
| `issuer_state` | AS には不透明な値。port で検証し持ち回る | 値の意味（手続きの ID など）は Credential Issuer が決める | AS が発行・保存（保存と失効の管理が増える） |

### 3.2 主要な流れ

Pre-Authorized Code（同一端末でも別端末でも同じ）

1. 埋め込む側が本人確認を終えた手続きで `komainu.pre_authorization().issue(PreAuthorizedCodeRequest { subject, credential_configuration_ids, tx_code: Some(TxCodeSpec::numeric(6)), .. })` を呼ぶ。平文のコードと `tx_code` が返る。
2. 埋め込む側が `CredentialOffer` を組み立て、by value の URI か、`CredentialOfferEndpoint::publish` で by reference の URI を作り、`qr_svg` で QR にする。`tx_code` は別経路（メールなど）で利用者へ送る。
3. ウォレットが Offer を読み（by reference なら GET）、Credential Issuer のメタデータと AS のメタデータを取る。
4. ウォレットが登録済みの `client_id` で `POST /token`（`grant_type`、`pre-authorized_code`、`tx_code`、必要なら DPoP）を送る。AS はクライアントを認証し、内蔵グラントがコードを引き換え、`CredentialDatasets::credential_identifiers` を構成ごとに呼んでトークン応答を返す。
5. ウォレットは既存の Nonce・Credential エンドポイントで Credential を受け取る（[credential-endpoint](../credential-endpoint/README.md)）。

`issuer_state` つきの認可コードフロー

1. 埋め込む側が手続きの ID を `issuer_state` にした Offer を出す（`authorization_code` グラント）。
2. ウォレットが `/authorize`（または PAR）に `issuer_state` を付ける。AS は `CredentialDatasets::accept_issuer_state` を呼び、受け入れられれば認可要求に保存する。
3. ログインと同意の後、`issuer_state` は認可コード、グラントへ移る。トークン発行と refresh のたびに `CredentialDatasetRequest::issuer_state` として port に渡る。

## 4. コンポーネント間の契約

- 公開 trait と型: [authorization-server.md §2](authorization-server.md#2-拡張ポイントの公開151)（`ExtensionGrant`、`GrantDecision`、`ExtensionClientAuth`、`PresentedClientCredentials`）、[§3](authorization-server.md#3-pre-authorized-code-グラント)（`PreAuthorizationService`、`PreAuthorizedCodeRequest`、`TxCodeSpec`）、[§4](authorization-server.md#4-issuer_state)（`CredentialDatasets::accept_issuer_state`、`CredentialDatasetRequest::issuer_state`）。
- 永続化の port: [authorization-server.md §5](authorization-server.md#5-永続化と掃除)（`PreAuthorizedCodeRepository`）。
- HTTP: [authorization-server.md §6](authorization-server.md#6-komainu-http)（トークン要求のパラメーター、エラー、AS メタデータ）。
- `komainu-vci`: [credential-offer.md §1〜§4](credential-offer.md)。AS と `komainu-vci` の間に型の依存はなく、文字列（コード、`tx_code` の仕様、`issuer_state`、構成 ID）だけでつながる。`TxCodeSpec`（AS）と `TxCode`（vci）は同じ JSON（§4.1.1 の `tx_code`）を表すが、別々に定義する（#170）。

## 5. コンポーネント詳細

- [authorization-server.md](authorization-server.md): ドメイン、拡張ポイント、Pre-Authorized Code グラント、`issuer_state`、永続化、HTTP、ファサードとサーバー。
- [credential-offer.md](credential-offer.md): `komainu-vci` の Credential Offer。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
  T1 --> T3
  T2 --> T4
  T3 --> T4
  T4 --> T6
  T5 --> T6
  T6 --> T7
```

### T1. ドメインの拡張（`GrantType`・`TokenEndpointAuthMethod`・`PreAuthorizedCode`・`issuer_state`）

- 依存: なし
- 対象: `crates/domain/src/client/client.rs`、`crates/domain/src/authorization/`（`code.rs`、`request.rs`、新規 `pre_authorized.rs`）、`crates/domain/src/token/grant.rs`、`crates/domain/src/lib.rs`、`crates/application/src/port/authorization_details.rs`（`AuthorizationDetailStage`・`AuthorizationDetailContext` の `Copy` を外す）、`Copy` を外したことで壊れるワークスペース内の利用箇所（`crates/application`、`crates/adapter-postgres`、`crates/http`、`crates/server`、`crates/testkit`、各テスト）、マイグレーション `crates/adapter-postgres/migrations/0019_pre_authorized_codes.sql`（[authorization-server.md §5.2](authorization-server.md#52-マイグレーション-0019_pre_authorized_codessql) の全文。`pre_authorized_codes` の CREATE、`issuer_state` の列、`grants`・`clients` の CHECK の差し替えを含む）、Postgres の既存リポジトリの読み書き（`crates/adapter-postgres/src/{grant.rs,client.rs,authorization_code.rs,authorization_request.rs,pushed_authorization_request.rs}` の `issuer_state`、`GrantOrigin::PreAuthorizedCode`・`Extension`、拡張の認証方式のクライアント）、テストキットのインメモリ実装（`crates/testkit/src/store.rs`）の同じ項目
- 完了条件: [authorization-server.md §1](authorization-server.md#1-komainu-domain) の型とメソッドがあり、単体テスト（`PreAuthorizedCode` の状態遷移と判定の順、`GrantType`・`TokenEndpointAuthMethod` の `FromStr`、`IssuerState` の検査、拡張の認証方式のクライアントの不変条件）が通り、`GrantOrigin` の 2 つの新しい値と `issuer_state` が Postgres とインメモリで往復する。既存のテストがすべて通る
- 検証: 共通の検証

### T2. 拡張ポイントの公開（#151）

- 依存: T1
- 対象: 新規 `crates/application/src/token/extension.rs`、`crates/application/src/token/{grant.rs,auth.rs,mod.rs,request.rs}`、`crates/application/src/{lib.rs,capabilities.rs,config.rs,deps.rs}`（`ApplicationConfigError::UnknownGrantType`・`UnknownAuthMethod`、`Dependencies` の拡張の一覧）、`crates/application/src/registration/validate.rs`、`crates/application/src/admin/mod.rs`、`crates/http/src/{client_auth.rs,token.rs,revoke.rs,introspect.rs,par.rs,metadata.rs}`、`crates/komainu/src/builder.rs`、`crates/komainu/src/lib.rs`、テスト `crates/application/tests/extension_grant.rs`、`crates/application/tests/extension_client_auth.rs`、`crates/http/tests/extension.rs`、`docs/design/keys/README.md`
- 完了条件: F-11〜F-13 の受け入れ条件をテストで確かめる。[authorization-server.md §2](authorization-server.md#2-拡張ポイントの公開151) の公開 API が `komainu` から使える。keys の設計書の #151 の記述を更新する
- 検証: 共通の検証

### T3. `issuer_state`

- 依存: T1
- 対象: `crates/application/src/port/credential_datasets.rs`（`accept_issuer_state`、`IssuerStateRequest`、`CredentialDatasetRequest` の `issuer_state`・`grant_type`、`CredentialDetailsPolicy::enrich` で写す）、`crates/application/src/port/authorization_details.rs`（`AuthorizationDetailEnrichContext` の `issuer_state`・`grant_type`）、`crates/application/src/{deps.rs,config.rs}` と `crates/komainu/src/builder.rs`（`Dependencies::credential_datasets`、`ApplicationConfig::credential_datasets_present`）、`crates/application/src/authorization/{params.rs,validate.rs,mod.rs,pushed.rs,error.rs}`、`crates/application/src/token/mod.rs`（`credential_identifiers` の問い合わせ）、`crates/http/src/{authorize.rs,par.rs}`、テスト `crates/application/tests/issuer_state.rs`、`crates/http/tests/authorize.rs`
- 完了条件: F-9・F-10 の受け入れ条件をテストで確かめる
- 検証: 共通の検証

### T4. Pre-Authorized Code グラント

- 依存: T2、T3
- 対象: 新規 `crates/application/src/pre_authorization/mod.rs`、`crates/application/src/port/store.rs`（`PreAuthorizedCodeRepository`）、`crates/application/src/token/{grant.rs,request.rs,error.rs,mod.rs}`（内蔵グラント、`Step::RejectedCommitted`、使い回しの失効）、`crates/application/src/{maintenance.rs,capabilities.rs,config.rs,lib.rs}`、`crates/adapter-postgres/src/{pre_authorized_code.rs,uow.rs,purge.rs,lib.rs}`、`crates/testkit/src/store.rs`、`crates/testkit/src/conformance/`、`crates/http/src/{token.rs,metadata.rs}`、`crates/komainu/src/{builder.rs,lib.rs}`（`Komainu::pre_authorization()`、再エクスポート）、`crates/server/src/cleanup.rs`、テスト `crates/application/tests/pre_authorized_code.rs`、`crates/http/tests/pre_authorized_code.rs`、`crates/adapter-postgres/tests/`（同時実行）
- 完了条件: F-1〜F-8・F-14、N-1〜N-5 をテストで確かめる
- 検証: 共通の検証

### T5. Credential Offer（`komainu-vci`）

- 依存: なし
- 対象: 新規 `crates/vci/src/offer/{mod.rs,uri.rs,endpoint.rs,store.rs,qr.rs}`、`crates/vci/src/lib.rs`、`crates/vci/Cargo.toml`、`Cargo.toml`（`qrcode` をワークスペースの依存に追加）、`crates/komainu/Cargo.toml`（feature `vci` が `credential-offer` と `qr` も有効にする）、テスト `crates/vci/tests/offer.rs`、`.github/workflows/ci.yml`（`komainu-vci` の `cargo tree` の検査に `--features credential-offer,qr` の段を足す。許す komainu の crate は `komainu-jose` だけ）
- 完了条件: F-20〜F-24、N-7 をテストで確かめる
- 検証: 共通の検証

### T6. 例と結合テスト

- 依存: T4、T5
- 対象: 新規 `crates/komainu/examples/pre_authorized_offer.rs`、`crates/komainu/tests/pre_authorized_flow.rs`（`Komainu` と `CredentialEndpoint` を 1 つの Router にまとめ、発行 → Offer → トークン → Credential までを通す）
- 完了条件: 結合テストで、`tx_code` つきの Offer から SD-JWT VC を受け取れる
- 検証: 共通の検証と `cargo run -p komainu --example pre_authorized_offer --features vci`（起動して URL を出すところまで）

### T7. 文書とサイト

- 依存: T6
- 対象: `CHANGELOG.md`、`crates/vci/README.md`、`crates/komainu/README.md`、`docs/security/oid4vci.md`、`docs/design/README.md`（一覧とロードマップ）、`docs/design/keys/README.md`（T2 で未更新の箇所）、`site/` の仕様ページ、本書の状態欄（実装済み）
- 完了条件: チェックリストの §3.5・§4・§4.1.1・§5.1.3・§6.1・§12.3 の行が実装の状態と一致する。サイトのビルドとリンク検査が通る
- 検証: 共通の検証と `cd site && npm ci && npm run build && npm run check:links`

### 共通の検証

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --features pg-tests -- -D warnings
cargo nextest run --workspace --features pg-tests
cargo test --doc --workspace --features pg-tests
```

## 7. 未決事項

なし。
