# Credential エンドポイント（SD-JWT VC の発行） 設計書

- 状態: 実装済み
- 最終更新: 2026-12-05
- 関連: [#36](https://github.com/ryoshrimp/komainu/issues/36)（OpenID4VCI）、[#37](https://github.com/ryoshrimp/komainu/issues/37)（SD-JWT VC）、[#35](https://github.com/ryoshrimp/komainu/issues/35)（M2）、[OpenID for Verifiable Credential Issuance 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html)（以下 OID4VCI）§5.1.1、§6.2、§8、§12.2.4、[RFC 9396](https://www.rfc-editor.org/rfc/rfc9396)、[RFC 6750 §3](https://www.rfc-editor.org/rfc/rfc6750#section-3)、設計書 [credential-issuer-metadata](../credential-issuer-metadata/README.md)、[nonce-endpoint-jwt-proof](../nonce-endpoint-jwt-proof/README.md)、[sd-jwt-vc](../sd-jwt-vc/README.md)、[rfc9396-rar](../rfc9396-rar/README.md)、[rfc9449-dpop](../rfc9449-dpop/README.md)、[resource-server](../../resource-server/README.md)

## 1. 概要

OID4VCI の Credential エンドポイント（`POST {credential_issuer}/credential`、§8）を `komainu-vci` の feature `credential-endpoint` として作り、SD-JWT VC（`dc+sd-jwt`）を即時に発行できるようにする。アクセストークンの検証は `komainu-resource-server` の `BearerLayer`、proof の検証は既存の `ProofVerifier`、VC の組み立ては `komainu-sd-jwt` の `SdJwtVcBuilder` を使う。クレームは埋め込む側が port（`CredentialDataSource`）で渡し、署名は `CredentialSigner` trait で受ける。

どの Credential を発行してよいかは、アクセストークンの `scope` と `authorization_details`（`type: openid_credential`）の両方で判定する。そのため認可サーバー側では、`openid_credential` 要素を検証し、トークン応答に `credential_identifiers` を入れる port `CredentialDatasets` を足し、`komainu-resource-server` の `VerifiedToken` に `authorization_details` を載せる。

## 2. 要件

### 2.1 利用者と目的

- VC を発行したい開発者（ライブラリ利用者）。`komainu-vci` でメタデータ・Nonce・Credential エンドポイントを 1 つの axum アプリにまとめ、クレームの出どころ（自社の DB など）と署名鍵（メモリ上の鍵か KMS）だけを書けば発行できるようにしたい。
- komainu を認可サーバーとして使う開発者。`KomainuBuilder` に `CredentialDatasets` を渡すと、ウォレットが `authorization_details` で Credential を要求でき、トークン応答に `credential_identifiers` が入るようにしたい。
- ウォレット。OID4VCI 1.0 のとおりに Credential を受け取る。

### 2.2 スコープ

- やること
  - `komainu-resource-server`: `VerifiedToken::authorization_details` を足し、JWT 検証器と Introspection 検証器がそれを埋める（[credential-endpoint.md §1](credential-endpoint.md#1-komainu-resource-server-の変更)）。
  - `komainu-application`: port `CredentialDatasets`、`openid_credential` 型の検証（既存の `AuthorizationDetailsPolicy` との合成）、トークン発行での `credential_identifiers` の付与（[authorization-server.md](authorization-server.md)）。
  - `komainu`（ファサード）: `KomainuBuilder::credential_datasets`、feature `vci`（`komainu-vci` の再エクスポート、`credential-endpoint` を有効にする）。
  - `komainu-vci`: メタデータの `batch_credential_issuance`（`batch_size`）。feature `credential-endpoint` で `CredentialEndpoint`、`CredentialSigner` と `KeySigner`、`CredentialDataSource`（[credential-endpoint.md](credential-endpoint.md)）。
  - CI の依存の検査の変更、CHANGELOG、crate の README、OID4VCI と RFC 9396 のチェックリスト、サイトの仕様ページ、設計書の一覧とロードマップ。
- やらないこと（別の Issue）
  - Deferred Credential エンドポイント（§9）、Notification エンドポイント（§11）。応答に `transaction_id`、`interval`、`notification_id` を出さない。
  - Credential Request・Response の暗号化（§10）。要求に `credential_response_encryption` があれば `invalid_encryption_parameters` で拒否する。`application/jwt` の要求は `invalid_credential_request`。
  - `mso_mdoc` の発行（#38）。メタデータに `mso_mdoc` の構成があると `CredentialEndpoint` を組み立てられない。
  - Pre-Authorized Code グラント、Credential Offer。`ProofContext` はいつもトークンの `client_id` で作る（匿名のウォレットは扱わない）。
  - proof の種類 `di_vp`、`attestation`、鍵の証明（#39）。`jwt` 以外は `invalid_credential_request`。
  - Token Status List の生成。`status` は port が渡したものをそのまま載せる。
  - サーバーバイナリ（`komainu-server`）への組み込み。クレームの出どころがないため。`[[authorization_details_types]]` で `openid_credential` を定義しても、`CredentialDatasets` がなければ普通の型として扱われる（今までどおり）。
  - `client_credentials`・`jwt-bearer` での `openid_credential`（同意画面を経ずに要素を受け取る経路なので拒否する）。
  - 要求の JSON の重複したキーの検出（serde_json の既定の後勝ちのまま）。
- 仕様からの逸脱と方針
  - 構成は存在するがトークンがそれを許していないとき、§8.3.1.1 に従い RFC 6750 の 403 `insufficient_scope` を返す（`credential_request_denied` は port が拒否したときだけに使う）。
  - `scope` を持たない構成を `credential_configuration_id` で要求されたら `invalid_credential_request`（その構成は `authorization_details` でしか許せないため）。
  - 1 つの要求の中で同じ鍵の proof が 2 つ以上あれば `invalid_proof`（§8.3「1 つの鍵に束縛する Credential は高々 1 つ」に合わせる）。

### 2.3 機能要件

AS 側（[authorization-server.md](authorization-server.md)）

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | `openid_credential` 要素を受け付ける | `CredentialDatasets` を渡した AS で、`credential_configuration_id` が `credential_configuration_ids()` にある要素の認可要求が同意画面を経て認可コードになる。AS メタデータの `authorization_details_types_supported` に `openid_credential` が出る |
| F-2 | 不正な `openid_credential` 要素を拒否する | `credential_configuration_id` がない・文字列でない・未知、`credential_identifiers` を含む、`format` を含む、`claims` が空の配列かオブジェクトの配列でない、のいずれかで認可要求が `invalid_authorization_details` になる。`client_credentials`・`jwt-bearer` のトークン要求では `openid_credential` 要素は `invalid_authorization_details` |
| F-3 | トークン応答に `credential_identifiers` を入れる | 認可コードの引換えと refresh で、発行する `openid_credential` 要素ごとに port の `credential_identifiers` を呼び、返った配列を要素の `credential_identifiers` に入れてトークン応答・JWT アクセストークン・Introspection・同じプロセスの `TokenServiceVerifier` の `VerifiedToken` に出す。グラントに保存した要素には入れない |
| F-4 | port の結果を検査する | 空の配列なら `invalid_authorization_details`（400）、`Err` なら 500 `server_error`、要件（§authorization-server.md 2.2）に合わない識別子なら 500 になり、トークンを発行しない |
| F-5 | 同意画面に出す | `openid_credential` 要素の説明が `Credential: <credential_configuration_id>` になる |
| F-6 | 型の衝突を拒否する | `CredentialDatasets` を渡し、かつ `authorization_details_policy` か設定 `[[authorization_details_types]]` の `supported_types()` が `openid_credential` を含むと、`KomainuBuilder::build` が `BuildError::AuthorizationDetailsTypeConflict` を返す |

Resource Server 側（[credential-endpoint.md §1](credential-endpoint.md#1-komainu-resource-server-の変更)）

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-7 | `VerifiedToken` に `authorization_details` が入る | JWT のクレームと Introspection の応答の `authorization_details` が、オブジェクトの配列なら同じ順で入る。なければ空。配列でない、オブジェクトでない要素を含む、のどちらかならトークンを拒否する（401 `invalid_token`） |

Credential Issuer 側（[credential-endpoint.md](credential-endpoint.md)）

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-8 | `batch_size` を宣言できる | `batch_size(5)` で `"batch_credential_issuance":{"batch_size":5}` が `nonce_endpoint`（なければ `credential_endpoint`）の直後に出る。`batch_size(1)` と `0` は `build()` が `MetadataError::InvalidBatchSize`。呼ばなければ出ない |
| F-9 | `scope` で許された構成を発行できる | トークンの `scope` に構成の `scope` があり、正しい proof が 1 つの要求に 200 `{"credentials":[{"credential":"<SD-JWT VC>"}]}` を返す。VC の `vct` は構成のもの、`iss` は `credential_issuer`、`iat` は現在時刻、`cnf.jwk` は proof の鍵、署名は `typ: dc+sd-jwt` |
| F-10 | `credential_identifier` で発行できる | トークンの `openid_credential` 要素の `credential_identifiers` にある識別子で要求すると、その要素の `credential_configuration_id` の構成で発行し、port に識別子が渡る |
| F-11 | batch 発行できる | `batch_size` が N のとき、proof が 1〜N 個なら proof の順に同じ数の Credential を返す。各 Credential の `cnf.jwk` はそれぞれの proof の鍵で、Disclosure の salt はすべて違う。port は 1 回だけ呼ばれる |
| F-12 | 要求の誤りを区別して返す | [credential-endpoint.md §3.5](credential-endpoint.md#35-エラー) の表のとおりの状態コードと `error` になる |
| F-13 | 鍵の束縛がない構成も発行できる | `key_binding` のない構成で proofs のない要求に、`cnf` のない Credential を 1 つ返す |
| F-14 | 組み立てで誤りを拒否する | `mso_mdoc` の構成があると `CredentialEndpointError::UnsupportedFormat`、署名器のアルゴリズムが構成の `credential_signing_alg_values_supported` にないと `CredentialEndpointError::SigningAlgorithmNotSupported` |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 依存 | feature なしの `komainu-vci` は komainu の crate のうち `komainu-jose` だけに依存する。`credential-endpoint` を有効にすると `komainu-resource-server`（既定の feature なし）と `komainu-sd-jwt` が加わる。どちらでも `reqwest` に依存しない | CI の lint ジョブ（§T3） |
| N-2 | キャッシュ | Credential エンドポイントの応答はすべて（200、400、403、500）`Cache-Control: no-store`。401 は `BearerLayer` の応答に従う | テスト |
| N-3 | 大きさの上限 | 本文は 64 KiB（65536 バイト）まで。超えたら読まずに 400 `invalid_credential_request`。proof の数は `batch_size`（未宣言なら 1）まで | テスト |
| N-4 | 秘密の扱い | クレーム、Credential、proof、アクセストークンをログに出さない。500 のログには port と署名器のエラーの `Display` だけを出す | コードレビュー |
| N-5 | 互換性 | `VerifiedToken` は `#[non_exhaustive]` なのでフィールドの追加は破壊的変更にならない。`AuthorizationDetailsPolicy` と `KomainuBuilder` の既存の API は変えない | `cargo semver-checks` は使わない。既存テストが変更なしで通る |

### 2.5 前提と制約

- Rust 2024、ワークスペースの依存の版に合わせる。新しい外部依存は足さない（`tracing` は `komainu-vci` の依存に足すが、ワークスペースにすでにある）。
- `komainu-vci` は `#![deny(missing_docs)]`。feature つきの公開項目には `#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]` を付ける。
- 時刻は `komainu_resource_server::Clock` で受ける（既定 `SystemClock`）。時刻の比較は整数秒。
- port の非同期は既存の流儀どおり `BoxFuture`（application は `komainu_application::port::BoxFuture`、vci は `komainu_resource_server::BoxFuture` を再エクスポート）。`async-trait` は使わない。
- `scripts/release.py` の公開順は `komainu-sd-jwt` と `komainu-resource-server` が `komainu-vci` より前なので変えない。

## 3. 全体構成

```mermaid
flowchart LR
  W[ウォレット] -- "認可要求 authorization_details / scope" --> AS[komainu AS<br/>application + http]
  AS -- "credential_identifiers(subject, client, 構成 ID)" --> DS[CredentialDatasets<br/>埋め込む側]
  AS -- "トークン応答<br/>authorization_details + credential_identifiers" --> W
  W -- "POST /nonce" --> N[NonceIssuer]
  W -- "POST /credential + AT + proofs" --> BL[BearerLayer<br/>resource-server]
  BL -- "Authenticated(VerifiedToken)" --> CE[CredentialEndpoint<br/>komainu-vci]
  CE --> PV[ProofVerifier]
  CE -- "credential_data" --> SRC[CredentialDataSource<br/>埋め込む側]
  CE --> SD[SdJwtVcBuilder<br/>komainu-sd-jwt]
  CE -- "sign(payload)" --> SG[CredentialSigner<br/>KeySigner / KMS]
```

| コンポーネント | 責務 | 配置 | 詳細 |
|---|---|---|---|
| `CredentialDatasets` と `openid_credential` の検証 | 要素の検証と `credential_identifiers` の付与（`AuthorizationDetailsPolicy::enrich`） | `crates/application/src/port/credential_datasets.rs`、`crates/application/src/port/authorization_details.rs`、`crates/application/src/token/mod.rs` | [authorization-server.md](authorization-server.md) |
| `KomainuBuilder::credential_datasets` | port を受け取り、既存のポリシーと合成する | `crates/komainu/src/builder.rs` | [authorization-server.md §4](authorization-server.md#4-komainubuilderbuild-の変更) |
| `VerifiedToken::authorization_details` | トークンの `authorization_details` を検証結果に載せる | `crates/resource-server/src/{verifier,jwt/claims,introspection/response}.rs` | [credential-endpoint.md §1](credential-endpoint.md#1-komainu-resource-server-の変更) |
| `batch_credential_issuance` | メタデータに batch の上限を出す | `crates/vci/src/metadata.rs` | [credential-endpoint.md §2](credential-endpoint.md#2-メタデータの-batch_credential_issuance) |
| `CredentialEndpoint` ほか | 要求の検査、認可、proof、発行、応答 | `crates/vci/src/credential/` | [credential-endpoint.md §3](credential-endpoint.md#3-credentialendpoint) |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| エンドポイントの置き場所 | `komainu-vci` の feature `credential-endpoint` | メタデータ・Nonce と同じ crate で揃い、メタデータだけ使う利用者の依存は増えない | 常に依存を足す（メタデータだけの利用者も依存が増える）、新しい crate（crate と公開順が増える） |
| アクセストークンの検証 | `komainu-resource-server` の `BearerLayer` | DPoP、Bearer、`WWW-Authenticate` を再実装しない | 自前の検証 |
| 署名 | `CredentialSigner` trait と `KeySigner` | KMS・HSM で署名でき、メモリ上の鍵なら `KeySigner` で済む | `SigningKey` を直接受ける（KMS に対応できない）、AS の鍵管理（vci が AS の crate に依存する） |
| `credential_identifiers` | 埋め込む側の port | 利用者ごとに複数のデータセット（例: 複数の免許）を表せる | 構成 ID をそのまま 1 つ |

### 3.2 主要な流れ

1. 認可（AS）: ウォレットが `authorization_details=[{"type":"openid_credential","credential_configuration_id":"identity_sd_jwt"}]` か `scope=identity` で認可要求を出す。AS は `openid_credential` を検証して同意画面に出し、コードを発行する。
2. トークン（AS）: コード引換えで AS が `CredentialDatasets::credential_identifiers` を呼び、要素に `credential_identifiers` を足してトークン応答・アクセストークンに入れる。
3. ナンス（Issuer）: ウォレットが `POST /nonce` で `c_nonce` を受け取り、proof に入れて署名する。
4. 発行（Issuer）: ウォレットが `POST /credential` に、`credential_identifier`（`authorization_details` のとき）か `credential_configuration_id`（`scope` のとき）と `proofs` を送る。`BearerLayer` がトークンを検証し、`CredentialEndpoint` が構成を決め、認可を確かめ、proof を検証し、`CredentialDataSource` からクレームを受け取り、proof ごとに SD-JWT VC を組み立てて `CredentialSigner` で署名し、200 で返す。

## 4. コンポーネント間の契約

### 4.1 AS → Credential Issuer: アクセストークンの `authorization_details`

AS が発行するトークン（JWT のクレームと Introspection の応答）の `authorization_details` の `openid_credential` 要素は次の形になる。グラントに保存した要素（認可要求のまま）に `credential_identifiers` を足したもの。

```json
{
  "type": "openid_credential",
  "credential_configuration_id": "identity_sd_jwt",
  "locations": ["https://issuer.example"],
  "credential_identifiers": ["identity-1", "identity-2"]
}
```

- `credential_identifiers` は 1〜10 個の、空でなく制御文字（U+0000..U+001F、U+007F）を含まない 64 バイト以下の文字列で、重複しない（JWT アクセストークンを小さく保つため。典型的な構成では RS の既定のトークン長の上限 8192 バイトに収まるが、最大の構成では超えるので RS 側の上限を上げる。[authorization-server.md §2.2](authorization-server.md#22-credential_identifiers-の要件)）。
- Credential Issuer は、この要素を `VerifiedToken::authorization_details` から読み、`type` が `"openid_credential"` で `credential_identifiers` が文字列の配列の要素だけを照合に使う。形が違う要素は無視する（照合で見つからなければ `unknown_credential_identifier`）。
- AS と Issuer が別のプロセスで、AS が komainu でなくてもよい。Issuer が期待するのはこの形だけ。

### 4.2 Credential Issuer の HTTP API

[credential-endpoint.md §3.3](credential-endpoint.md#33-http-api) に書く。

### 4.3 公開 API（追加分）

- `komainu-application` / `komainu`: [authorization-server.md §2](authorization-server.md#2-公開インターフェース)
- `komainu-resource-server`: [credential-endpoint.md §1](credential-endpoint.md#1-komainu-resource-server-の変更)
- `komainu-vci`: [credential-endpoint.md §2](credential-endpoint.md#2-メタデータの-batch_credential_issuance)、[§3.1](credential-endpoint.md#31-公開インターフェース)

## 5. コンポーネント詳細

- [authorization-server.md](authorization-server.md): AS 側（port、検証、トークン発行、`KomainuBuilder`）
- [credential-endpoint.md](credential-endpoint.md): `komainu-resource-server` の変更、メタデータ、`CredentialEndpoint`

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
  T1 --> T4
  T3 --> T4
  T2 --> T5
  T4 --> T5
```

共通の検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run --workspace --features pg-tests`、`cargo test --doc --workspace --features pg-tests`。

### T1. `VerifiedToken::authorization_details`（resource-server）

- 依存: なし
- 対象: `crates/resource-server/src/verifier.rs`、`crates/resource-server/src/jwt/claims.rs`、`crates/resource-server/src/introspection/response.rs`、同 crate の `tests/`
- 内容: [credential-endpoint.md §1](credential-endpoint.md#1-komainu-resource-server-の変更)。F-7。
- 完了条件: JWT と Introspection のそれぞれで、配列・なし・配列でない・オブジェクトでない要素、の 4 通りのテストが通る。既存のテストは変更なしで通る。
- 検証: 共通の検証と `cargo test -p komainu-resource-server --all-features`

### T2. AS の `openid_credential` と `CredentialDatasets`

- 依存: T1（`crates/http/src/bearer.rs` で `VerifiedToken::with_authorization_details` を使う）
- 対象: `crates/application/src/port/credential_datasets.rs`（新規）、`crates/application/src/port/authorization_details.rs`（`enrich`）、`crates/application/src/port/mod.rs`、`crates/application/src/authorization_details.rs`、`crates/application/src/token/mod.rs`、`crates/application/src/lib.rs`、`crates/komainu/src/builder.rs`、`crates/komainu/Cargo.toml`（`[[test]] name = "credential_datasets"`、`required-features = ["http", "std"]`。CI の `features` ジョブには足さない。既定の feature で走る `cargo nextest run --workspace` で走る）、`crates/http/src/bearer.rs`（`TokenServiceVerifier` が `authorization_details` を写す）、テスト（`crates/application` のユニットテストと `crates/komainu/tests/credential_datasets.rs`）
- 内容: [authorization-server.md](authorization-server.md) のすべて。F-1〜F-6。
- 完了条件: [authorization-server.md §6](authorization-server.md#6-受け入れ条件) のテストが通る。`CredentialDatasets` を渡さない構成の既存テストが変更なしで通る。
- 検証: 共通の検証

### T3. メタデータの `batch_size`、feature `credential-endpoint` の土台、署名器

- 依存: なし
- 対象: `crates/vci/Cargo.toml`、`crates/vci/src/metadata.rs`、`crates/vci/src/error.rs`、`crates/vci/src/lib.rs`、`crates/vci/src/credential/mod.rs`（新規）、`crates/vci/src/credential/signer.rs`（新規）、`crates/vci/tests/metadata.rs`、`.github/workflows/ci.yml`
- 内容: [credential-endpoint.md §2](credential-endpoint.md#2-メタデータの-batch_credential_issuance) と、§3.1 の `CredentialSigner`、`KeySigner`、`SignerError`、`BoxFuture` の再エクスポート。feature `credential-endpoint` を足す（`komainu-resource-server`（`default-features = false`、feature を何も有効にしない。`jwt`・`introspection`・`dpop` は利用者が自分の依存で有効にする）、`komainu-sd-jwt`、`tracing` を optional で）。`[dev-dependencies]` には `komainu-resource-server` を足さない（テストは手書きの `TokenVerifier` を使う。`komainu-sd-jwt` の検証 API は本体の依存で使える）。CI の lint ジョブの `komainu-vci` の依存の検査を 2 つにする: feature なしは今のまま、`--features credential-endpoint` では `komainu-jose`、`komainu-resource-server`、`komainu-sd-jwt` 以外の komainu の crate と `reqwest` を拒む。`features` ジョブに `cargo test -p komainu-vci --features credential-endpoint` を足す。F-8、N-1。
- 完了条件: F-8 のテスト、`KeySigner` で署名した JWS が `typ: dc+sd-jwt`・鍵の `kid`・（指定時）`x5c` を持ち `jws::verify` で通るテスト。
- 検証: 共通の検証、`cargo test -p komainu-vci`、`cargo test -p komainu-vci --features credential-endpoint`、CI の lint の 2 つのコマンドを手元で実行する

### T4. `CredentialEndpoint`

- 依存: T1、T3
- 対象: `crates/vci/src/credential/{mod,endpoint,request,data}.rs`、`crates/vci/src/error.rs`、`crates/vci/src/lib.rs`、`crates/vci/src/configuration.rs`（`pub(crate)` のアクセサー）、`crates/vci/src/metadata.rs`（`credential_endpoint` の rustdoc にある「まだ Credential エンドポイントを提供しない、404」の記述を直す）、`crates/vci/tests/credential.rs`（新規、`required-features = ["credential-endpoint"]`）
- 内容: [credential-endpoint.md §3](credential-endpoint.md#3-credentialendpoint)。F-9〜F-14、N-2〜N-4。
- 完了条件: [credential-endpoint.md §3.7](credential-endpoint.md#37-受け入れ条件) のテストが通る。
- 検証: 共通の検証と `cargo test -p komainu-vci --features credential-endpoint`

### T5. ファサードの feature `vci`、文書とサイト

- 依存: T2、T4
- 対象: `crates/komainu/Cargo.toml`、`crates/komainu/src/lib.rs`、`crates/vci/README.md`、ルートの `README.md`、`CHANGELOG.md`、`docs/security/oid4vci.md`、`docs/security/rfc9396.md`、`site/src/data/specs.ts`、`docs/design/README.md`、本書の「状態」
- 内容:
  - ファサード: feature `vci = ["dep:komainu-vci", "komainu-vci/credential-endpoint"]`、`#[cfg(feature = "vci")] pub use komainu_vci as vci;`。CI の `features` ジョブに `cargo check -p komainu --features vci` を足す。
  - crate の README: Credential エンドポイントの使い方（metadata・nonce・credential の 3 つの `Router` を merge し、`BearerLayer` を渡す doctest。`TokenVerifier` はテスト用の固定の実装でよい）。「Credential エンドポイントができるまで本番で公開しない」の注意を消し、代わりに対応範囲（即時発行の `dc+sd-jwt` だけ、Deferred・Notification・暗号化はない）を書く。Cargo.toml の `description` に Credential Endpoint を足す。
  - ルートの README: `komainu-vci` の行と「What is supported」に Credential エンドポイントを足す。
  - CHANGELOG の `[Unreleased]`: vci の Credential エンドポイントと `batch_size`、resource-server の `VerifiedToken::authorization_details`、AS の `openid_credential` と `KomainuBuilder::credential_datasets`、ファサードの feature `vci`。
  - チェックリスト `oid4vci.md`: §8 Credential Endpoint の行を分けて Met にする（要求、`credential_identifier`/`credential_configuration_id`、`proofs`、応答、エラー）。§12.2.4 `batch_credential_issuance` と §3.3.2/§8.2 の batch の行を Met。§5.1.1・§6.2（`authorization_details` と `credential_identifiers`）を Met にし、§3.5 などの AS の行は Pre-Authorized Code とメタデータだけを Gap (#36) に残す。§9、§10、§11 は Gap (#36) のまま。根拠のリンクは `crates/vci/src/credential/endpoint.rs` などのファイル名。
  - チェックリスト `rfc9396.md`: `openid_credential` の型を足したことを該当する行の Notes に書く。
  - サイトの仕様ページ（英語と日本語）: OID4VCI の項の「まだ発行できない」を、即時発行の SD-JWT VC ができることに書き換える。SD-JWT VC の項の「認可サーバーに組み込んでいない」を直す。
  - 設計書の一覧: ロードマップに本書の行（済、Unreleased）。本書の状態を「実装済み」に。
- 完了条件: サイトのビルドとリンクの検査、doctest が通る。
- 検証: 共通の検証、`cargo check -p komainu --features vci`、`cd site && npm ci && npm run build && npm run check:links`

## 7. 未決事項

なし。
