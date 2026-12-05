# Deferred Credential エンドポイントと Notification エンドポイント 設計書

- 状態: 実装済み
- 最終更新: 2026-12-05
- 関連: [#36](https://github.com/ryoshrimp/komainu/issues/36)（OpenID4VCI）、[#35](https://github.com/ryoshrimp/komainu/issues/35)（M2）、[OpenID for Verifiable Credential Issuance 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html)（以下 OID4VCI）§8.3、§9、§11、§12.2.4、[RFC 6750 §3](https://www.rfc-editor.org/rfc/rfc6750#section-3)、設計書 [credential-endpoint](../credential-endpoint/README.md)、[token-status-list](../token-status-list/README.md)、[credential-offer-pre-authorized-code](../credential-offer-pre-authorized-code/README.md)

## 1. 概要

`komainu-vci` の Credential エンドポイントに、後で発行する経路（Deferred Credential エンドポイント、OID4VCI §9）と、ウォレットが受け取った結果を知らせる経路（Notification エンドポイント、§11）を足す。

- 埋め込む側の port `CredentialDataSource` は、クレーム（Ready）か「まだ用意できない」（Pending）を返す。Pending なら Credential エンドポイントは 202 で `transaction_id` と `interval` を返し、ウォレットは `POST {credential_issuer}/deferred_credential` で同じ port がもう一度呼ばれるまで待つ。
- 発行に成功した 200 応答（即時・Deferred とも）には、Notification を有効にしていれば `notification_id` を付ける。ウォレットが `POST {credential_issuer}/notification` で `credential_accepted` などを送ると、埋め込む側の port `NotificationHandler` に事象と発行時の文脈が渡る。
- 待ち状態（transaction）と `notification_id` は、1 つの port `IssuanceStore` に保存する。インメモリ実装と、feature `postgres` の Postgres 実装を用意する。

## 2. 要件

### 2.1 利用者と目的

- VC を発行したい開発者（ライブラリ利用者）。審査や外部システムの応答待ちのように、要求のその場ではクレームを用意できない Credential も発行したい。また、ウォレットが Credential を受け取れたか・消したかを知り、自分の台帳や失効の判断に使いたい。
- ウォレット。OID4VCI 1.0 のとおりに 202 を受けて待ち、Deferred Credential エンドポイントで受け取り、Notification エンドポイントで結果を知らせる。

### 2.2 スコープ

- やること（`komainu-resource-server` の 1 メソッドのほかは `komainu-vci`）
  - メタデータの `deferred_credential_endpoint` と `notification_endpoint`（[deferred-credential.md §1](deferred-credential.md#1-メタデータ)）。
  - `CredentialDataSource` の戻り値を `CredentialIssuance`（Ready / Pending）にする（[deferred-credential.md §2](deferred-credential.md#2-credentialdatasource-の変更)）。
  - port `IssuanceStore` と `InMemoryIssuanceStore`（[issuance-store.md](issuance-store.md)）。
  - Credential エンドポイントの 202 応答と Deferred Credential エンドポイント（[deferred-credential.md §3〜§5](deferred-credential.md#3-credentialendpointbuilder-の変更)）。
  - `komainu-resource-server` の `Authenticated::insufficient_scope`（追加だけ。Deferred 要求の認可の再検査で、`scope` で表せない 403 を返すため。[deferred-credential.md §5.4](deferred-credential.md#54-認可の再検査)）。
  - Notification エンドポイント、port `NotificationHandler`、200 応答の `notification_id`（[notification.md](notification.md)）。
  - feature `postgres` の `PostgresIssuanceStore` と migrations（[issuance-store.md §4](issuance-store.md#4-postgresissuancestorefeature-postgres)）。ファサード `komainu` の feature `postgres` から有効にする。
  - CI の依存の検査と feature の検査、CHANGELOG、crate の README、OID4VCI のチェックリスト、サイトの仕様ページ、設計書の一覧とロードマップ。
- やらないこと
  - Credential Response の暗号化（§10）。Credential エンドポイントと Deferred Credential エンドポイントのどちらでも、要求に `credential_response_encryption` があれば今までどおり `invalid_encryption_parameters` にする（#36 の残り）。
  - 通知による Status List の自動の失効。通知は署名されず誰でも（トークンを持つウォレットなら）送れるので、失効するかは `NotificationHandler` を書く側が決める。port には発行した各 Credential の `status` クレームを渡す。
  - サーバーバイナリ（`komainu-server`）への組み込み。Credential エンドポイント自体が組み込まれていないため。
  - Deferred の待ちの間に埋め込む側から「発行できた」を押し込む API。ウォレットが Deferred 要求を送るたびに `CredentialDataSource` を呼び直す（引っ張る形）だけにする。
  - 期限切れの行の自動の掃除。インメモリ実装は保存のときに消す。Postgres 実装は `delete_expired` を用意し、呼ぶ頻度は埋め込む側が決める。
- 仕様からの逸脱と方針
  - Deferred 要求のトークンは、元の要求と `client_id`・`sub` が同じで、かつ今もその構成の発行を許していなければならない（§9「発行に有効なアクセストークン」の解釈）。`client_id` か `sub` が違えば `invalid_transaction_id`（他人の transaction の存在を明かさない）、認可がもうなければ 403 `insufficient_scope`。
  - `notification_id` の照合も `client_id`・`sub` で行い、違えば `invalid_notification_id`。
  - Notification 要求では `client_id`・`sub` だけを照合し、`scope` や `authorization_details` は確かめ直さない（通知は発行ではなく、受け取った本人からの報告なので。Deferred 要求との違いは意図したもの）。
  - 同じ `notification_id` への通知は、事象が違っても何度でも受け付けて毎回 `NotificationHandler` を呼ぶ（§11 の冪等性は「同じ通知を何度送っても結果が同じ」と読み、事象の遷移は検査しない）。

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | エンドポイントを宣言できる | メタデータの builder で `deferred_credential_endpoint()` と `notification_endpoint()` を呼ぶと、`"deferred_credential_endpoint":"{issuer}/deferred_credential"` と `"notification_endpoint":"{issuer}/notification"` が `nonce_endpoint`（なければ `credential_endpoint`）の直後にこの順で出る。呼ばなければ出ない |
| F-2 | 組み立ての食い違いを拒否する | Deferred を宣言して `issuance_store` を渡さない、宣言せずに渡す、Notification を宣言して `issuance_store` か `notification_handler` を渡さない、宣言せずに `notification_handler` を渡す、のいずれも `build()` が `CredentialEndpointError` の該当する値を返す（[deferred-credential.md §3](deferred-credential.md#3-credentialendpointbuilder-の変更)） |
| F-3 | Pending なら 202 を返す | port が Pending を返すと、Credential エンドポイントが 202 `{"transaction_id":"<43 文字>","interval":<秒>}` を返し、`credentials` と `notification_id` を出さない。ストアに transaction が 1 件増える |
| F-4 | Deferred 要求で発行できる | 202 の `transaction_id` を、同じ `client_id`・`sub` のトークンで `POST /deferred_credential` に送ると、port が Ready を返せば 200 `{"credentials":[...]}` を返す。Credential の `cnf.jwk` は元の要求の proof の鍵で、数も同じ。port には `deferred: true` と、Pending で渡した `reference` が渡る |
| F-5 | まだなら 202 を返し直す | Deferred 要求で port がまた Pending を返すと、202 で同じ `transaction_id` と新しい `interval` を返す。transaction は残る |
| F-6 | transaction を使い捨てる | 200 を返した `transaction_id` をもう一度送ると `invalid_transaction_id`。同じ ID の 2 つの要求が同時に Ready になっても、200 を返すのは 1 つだけで、もう 1 つは `invalid_transaction_id` |
| F-7 | Deferred 要求の誤りを区別して返す | [deferred-credential.md §5.3](deferred-credential.md#53-エラー) の表のとおりの状態コードと `error` になる |
| F-8 | `notification_id` を出す | Notification を有効にしたとき、即時と Deferred の 200 応答に `notification_id`（43 文字）が付き、応答ごとに違う。無効なら付かない |
| F-9 | 通知を受け付ける | 有効な `notification_id` と `event` を同じ `client_id`・`sub` のトークンで送ると、`NotificationHandler` が事象・説明・発行の文脈（構成 ID、識別子、発行時刻、各 Credential の `status`）とともに呼ばれ、204 を返す。同じ通知を 2 回送ると 2 回とも 204 で、handler も 2 回呼ばれる |
| F-10 | 通知の誤りを区別して返す | [notification.md §3.3](notification.md#33-エラー) の表のとおりの状態コードと `error` になる |
| F-11 | Postgres に保存できる | [issuance-store.md §5](issuance-store.md#5-受け入れ条件) のストアの共通テストが `InMemoryIssuanceStore` と `PostgresIssuanceStore` の両方で通る。`migrate()` を 2 回呼んでもよい。`delete_expired` が期限切れの行だけを消す |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 依存 | Deferred と Notification は feature `credential-endpoint` に含め、新しい依存を足さない。feature `postgres` は `credential-endpoint` と `sqlx` を加える。どの組み合わせでも komainu の crate は `komainu-jose`・`komainu-resource-server`・`komainu-sd-jwt`（`status-list` では `komainu-status-list` と `komainu-cose` も）だけ、`reqwest` に依存しない | CI の lint ジョブ（T4） |
| N-2 | キャッシュ | Deferred Credential エンドポイントと Notification エンドポイントの応答はすべて（200、202、204、400、403、500）`Cache-Control: no-store`。401 は `BearerLayer` の応答に従う | テスト |
| N-3 | 大きさの上限 | 両エンドポイントとも本文は 64 KiB（65536 バイト）まで。超えたら読まずに 400。`reference` は 1024 バイトまで | テスト |
| N-4 | 秘密の扱い | `transaction_id` と `notification_id` は 256 ビットの乱数で、ストアには SHA-256 のハッシュだけを置く。ID、`reference`、`event_description`、クレーム、Credential、トークンをログに出さない。ID を持つ型の `Debug` は伏せる | テストとコードレビュー |
| N-5 | 互換性 | 既存の Credential エンドポイントは、`CredentialDataSource` の戻り値の型が変わるほかは、Deferred も Notification も宣言しない構成で今までと同じ応答を返す（Credential エンドポイントは未リリースなので戻り値の変更は許す） | 既存の `crates/vci/tests/credential.rs` が port の書き換えだけで通る |

### 2.5 前提と制約

- Rust 2024、ワークスペースの依存の版に合わせる。新しい外部依存は足さない（`sqlx` と `testcontainers-modules` はワークスペースにすでにある）。
- `komainu-vci` は `#![deny(missing_docs)]`。feature つきの公開項目には `#[cfg_attr(docsrs, doc(cfg(feature = "...")))]` を付ける。
- 時刻は `Clock` で受け、整数秒で比べる。port の非同期は `BoxFuture`（`komainu_resource_server::BoxFuture` の再エクスポート）。`async-trait` は使わない。
- 乱数は既存の `nonce.rs` と同じく `rand::rngs::SysRng`、ハッシュは `sha2`、符号化は `base64` の URL_SAFE_NO_PAD。
- Postgres 実装は `komainu-status-list` の `PostgresStore` と同じ形（自分の migrations と、自分のマイグレーション表）にする。AS の `komainu-adapter-postgres` には依存しない（#170 の「`komainu-vci` は AS の crate に依存しない」）。

## 3. 全体構成

```mermaid
flowchart LR
  W[ウォレット] -- "POST /credential + AT + proofs" --> CE[CredentialEndpoint<br/>credential]
  CE -- "credential_data" --> SRC[CredentialDataSource<br/>埋め込む側]
  CE -- "Pending: put_transaction" --> ST[IssuanceStore<br/>InMemory / Postgres]
  W -- "POST /deferred_credential + AT + transaction_id" --> DE[CredentialEndpoint<br/>deferred_credential]
  DE -- "get / take_transaction" --> ST
  DE -- "credential_data（deferred）" --> SRC
  CE -- "Ready: put_notification" --> ST
  DE -- "Ready: put_notification" --> ST
  W -- "POST /notification + AT + notification_id, event" --> NE[CredentialEndpoint<br/>notification]
  NE -- "get_notification" --> ST
  NE -- "notify" --> NH[NotificationHandler<br/>埋め込む側]
```

3 つのエンドポイントは 1 つの `CredentialEndpoint` の `router()` が同じ `BearerLayer` の後ろで提供する。

| コンポーネント | 責務 | 配置 | 詳細 |
|---|---|---|---|
| メタデータ | 2 つのエンドポイントの URL を出す | `crates/vci/src/metadata.rs` | [deferred-credential.md §1](deferred-credential.md#1-メタデータ) |
| `CredentialIssuance` | port の Ready / Pending | `crates/vci/src/credential/data.rs` | [deferred-credential.md §2](deferred-credential.md#2-credentialdatasource-の変更) |
| `IssuanceStore` ほか | transaction と通知の記録の保存 | `crates/vci/src/credential/store.rs`、`crates/vci/src/credential/postgres.rs`、`crates/vci/migrations/` | [issuance-store.md](issuance-store.md) |
| Deferred | 202 応答と Deferred Credential エンドポイント | `crates/vci/src/credential/{endpoint,deferred}.rs` | [deferred-credential.md §3〜§5](deferred-credential.md#3-credentialendpointbuilder-の変更) |
| Notification | `notification_id` の発行と Notification エンドポイント | `crates/vci/src/credential/{endpoint,notification}.rs` | [notification.md](notification.md) |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| 「後で発行」の伝え方 | `CredentialDataSource` の戻り値（Ready / Pending） | port が 1 つで済み、即時と後での判断を埋め込む側が要求ごとにできる | 別の port（「発行できたか」を問い合わせる）、構成ごとの静的な設定 |
| 待ち状態と通知の保存 | 1 つの port `IssuanceStore` | 埋め込む側が実装・運用する保存先が 1 つで済む | 2 つの port（実装が倍になる）、署名・暗号化した ID に状態を入れる（`sub` を外に出さないための暗号化が要り、ID が長くなり、使い捨てにできない） |
| Postgres 実装の置き場所 | `komainu-vci` の feature `postgres` | `komainu-status-list` と同じ形。feature なしなら DB に依存しない | `komainu-adapter-postgres`（AS の crate が vci に依存する）、新しい crate（crate と公開順が増える） |
| ID の保存 | SHA-256 のハッシュ | ストアが漏れても ID を使えない。256 ビットの乱数なので塩は要らない | 平文 |
| 組み立て | `CredentialEndpointBuilder` に足す | `router()` 1 つで 3 つのパスを出せ、認可の判定や発行の処理を共有できる | 別の型（同じ設定を 2 回渡すことになる） |

### 3.2 主要な流れ

1. 要求（Credential エンドポイント）: ウォレットが proof 付きで `POST /credential` を送る。トークン・構成・認可・proof の検査は今までどおり。`CredentialDataSource` が Pending を返すと、エンドポイントは `transaction_id` を作り、構成 ID・識別子・`client_id`・`sub`・proof の鍵・`reference` をストアに置いて 202 を返す。
2. 待ち（Deferred Credential エンドポイント）: ウォレットは `interval` 秒ごとに `POST /deferred_credential` を送る。エンドポイントは transaction を読み、`client_id`・`sub` と認可を確かめ、`CredentialDataSource` を `deferred: true` で呼ぶ。Pending なら 202 を返し直す。
3. 発行: Ready なら、保存した鍵ごとに Credential を組み立てて署名し、transaction をストアから原子的に取り出してから 200 を返す。
4. 通知: Notification が有効なら、200 を返す前に `notification_id` を作って発行の文脈をストアに置き、応答に付ける。ウォレットは受け取った結果を `POST /notification` で知らせ、エンドポイントは `NotificationHandler` を呼んで 204 を返す。

## 4. コンポーネント間の契約

### 4.1 HTTP API

- Credential エンドポイントの 202: [deferred-credential.md §4](deferred-credential.md#4-credential-エンドポイントの変更)
- Deferred Credential エンドポイント: [deferred-credential.md §5](deferred-credential.md#5-deferred-credential-エンドポイント)
- Notification エンドポイントと 200 の `notification_id`: [notification.md §2〜§3](notification.md#2-notification_id-の発行)

### 4.2 `transaction_id` と `notification_id`

- `SysRng` の 32 バイトを base64url（パディングなし）にした 43 文字。応答に出すのはこれだけで、ストアには `IdHash`（その ASCII 文字列の SHA-256）を渡す。
- 要求の ID が 43 文字の base64url でなければ、ストアを引かずに `invalid_transaction_id`（`invalid_notification_id`）にする。

### 4.3 公開 API（追加分）

- 埋め込む側の port: `CredentialDataSource`（変更）と `CredentialIssuance`・`Pending`（[deferred-credential.md §2](deferred-credential.md#2-credentialdatasource-の変更)）、`IssuanceStore`（[issuance-store.md §1](issuance-store.md#1-公開インターフェース)）、`NotificationHandler`（[notification.md §1](notification.md#1-公開インターフェース)）
- 組み立て: [deferred-credential.md §1、§3](deferred-credential.md#3-credentialendpointbuilder-の変更)

## 5. コンポーネント詳細

- [deferred-credential.md](deferred-credential.md): メタデータ、`CredentialDataSource` の変更、builder、Credential エンドポイントの 202、Deferred Credential エンドポイント
- [issuance-store.md](issuance-store.md): `IssuanceStore`、インメモリ実装、Postgres 実装
- [notification.md](notification.md): `NotificationHandler`、`notification_id`、Notification エンドポイント

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
  T2 --> T3
  T1 --> T4
  T3 --> T5
  T4 --> T5
```

共通の検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run --workspace --features pg-tests`（なければ `cargo test`）、`cargo test --doc --workspace --features pg-tests`。

### T1. メタデータ、`CredentialIssuance`、`IssuanceStore` とインメモリ実装

- 依存: なし
- 対象: `crates/vci/src/metadata.rs`、`crates/vci/src/credential/data.rs`、`crates/vci/src/credential/store.rs`（新規）、`crates/vci/src/credential/notification.rs`（新規。§1 の型だけ）、`crates/vci/src/credential/mod.rs`、`crates/vci/src/credential/endpoint.rs`（戻り値の型の追従だけ。Pending は 500）、`crates/vci/src/lib.rs`、`crates/vci/tests/metadata.rs`、`crates/vci/tests/credential.rs`・`crates/vci/tests/status_list.rs`・`crates/vci/README.md` の doctest・`crates/komainu/tests/pre_authorized_flow.rs`・`crates/komainu/examples/pre_authorized_offer.rs`（port の戻り値の書き換え `Ok(data.into())` だけ。README の説明文は T5）、`crates/vci/tests/store.rs`（新規）、`crates/vci/tests/common/mod.rs`（新規、[issuance-store.md §5](issuance-store.md#5-受け入れ条件) の形）と `crates/vci/tests/common/store.rs`（新規。ストアの共通テストの本体）、`crates/vci/Cargo.toml`（`[[test]] name = "store"`、`required-features = ["credential-endpoint"]`）
- 内容: [deferred-credential.md §1、§2](deferred-credential.md#1-メタデータ)、[issuance-store.md §1〜§3](issuance-store.md#1-公開インターフェース)、[notification.md §1](notification.md#1-公開インターフェース) の型（`NotificationHandler`、`Notification`、`NotificationEvent`、`NotificationError`）。F-1。
- 完了条件: F-1 のテスト、[issuance-store.md §5](issuance-store.md#5-受け入れ条件) のインメモリ実装のテストが通る。既存のテストが port の書き換えだけで通る。
- 検証: 共通の検証、`cargo test -p komainu-vci --features credential-endpoint`、`cargo test -p komainu-vci --features status-list`

### T2. Credential エンドポイントの 202 と Deferred Credential エンドポイント

- 依存: T1
- 対象: `crates/vci/src/credential/endpoint.rs`、`crates/vci/src/credential/deferred.rs`（新規）、`crates/vci/src/credential/request.rs`、`crates/vci/src/error.rs`、`crates/resource-server/src/authenticated.rs` と同 crate のテスト、`crates/vci/tests/deferred.rs`（新規）、`crates/vci/tests/status_list.rs`、`crates/vci/Cargo.toml`（`[[test]] name = "deferred"`、`required-features = ["credential-endpoint"]`）
- 内容: [deferred-credential.md §3〜§6](deferred-credential.md#3-credentialendpointbuilder-の変更)（builder は `issuance_store` と `transaction_ttl`。`build()` の `MissingIssuanceStore`・`UnusedIssuanceStore` は Notification の宣言も含めてここで判定し、テストもここに置く。`notification_handler`・`MissingNotificationHandler`・`UnusedNotificationHandler`・`/notification` のルートは T3。T2 の時点では Notification を宣言しても `/notification` は出さず、`notification_id` も付けない）。F-2（Deferred の分）、F-3〜F-7、N-2〜N-4。
- 完了条件: [deferred-credential.md §7](deferred-credential.md#7-受け入れ条件) のテストが通る。
- 検証: 共通の検証、`cargo test -p komainu-resource-server --all-features`、`cargo test -p komainu-vci --features credential-endpoint`、`cargo test -p komainu-vci --features status-list`

### T3. Notification エンドポイントと `notification_id`

- 依存: T2
- 対象: `crates/vci/src/credential/endpoint.rs`、`crates/vci/src/credential/deferred.rs`、`crates/vci/src/credential/notification.rs`、`crates/vci/src/error.rs`、`crates/vci/tests/notification.rs`（新規）、`crates/vci/tests/status_list.rs`、`crates/vci/Cargo.toml`（`[[test]] name = "notification"`、`required-features = ["credential-endpoint"]`）
- 内容: [notification.md §2〜§4](notification.md#2-notification_id-の発行) と、builder の `notification_handler`・`notification_ttl`、`build()` の Notification の検査。F-2（Notification の分）、F-8〜F-10、N-2〜N-4。
- 完了条件: [notification.md §5](notification.md#5-受け入れ条件) のテストが通る。
- 検証: 共通の検証、`cargo test -p komainu-vci --features credential-endpoint`、`cargo test -p komainu-vci --features status-list`

### T4. `PostgresIssuanceStore`

- 依存: T1
- 対象: `crates/vci/Cargo.toml`、`crates/vci/src/credential/postgres.rs`（新規）、`crates/vci/src/credential/mod.rs`、`crates/vci/src/lib.rs`、`crates/vci/migrations/0001_issuance.sql`（新規）、`crates/vci/tests/postgres.rs`（新規、`required-features = ["pg-tests"]`）、`crates/vci/tests/common/postgres.rs`（新規）、`crates/komainu/Cargo.toml`、`.github/workflows/ci.yml`
- 内容: [issuance-store.md §4](issuance-store.md#4-postgresissuancestorefeature-postgres)。feature `postgres = ["credential-endpoint", "dep:sqlx"]`、`pg-tests = ["postgres"]`。`[dev-dependencies]` に `testcontainers-modules`（ワークスペースの版）を足す（`tokio` の `macros`・`rt-multi-thread` はすでにある）。Postgres の立ち上げは `crates/status-list/tests/common/` の補助を `crates/vci/tests/common/` に複製する。`Cargo.toml` の `exclude` に `migrations/` を入れない（`include_str!` で読むため）。ファサードの `postgres` に `"komainu-vci?/postgres"` を足す。CI: lint ジョブの `komainu-vci` の依存の検査に `--features postgres` を足し（許す komainu の crate は `credential-endpoint` と同じ、`reqwest` を拒む）、clippy に `-p komainu-vci --features postgres` を足す。`features` ジョブに `cargo check -p komainu-vci --features postgres` を足す。F-11、N-1。
- 完了条件: [issuance-store.md §5](issuance-store.md#5-受け入れ条件) の Postgres のテストが通る。
- 検証: 共通の検証、`cargo test -p komainu-vci --features pg-tests`（Docker が要る）、CI の lint の依存の検査のコマンドを手元で実行する

### T5. 文書とサイト

- 依存: T3、T4
- 対象: `crates/vci/README.md`、`crates/vci/Cargo.toml`（`description`）、ルートの `README.md`、`CHANGELOG.md`、`docs/security/oid4vci.md`、`site/src/data/specs.ts`、`docs/design/README.md`、本書の「状態」
- 内容:
  - crate の README: Deferred と Notification の使い方（メタデータで宣言し、builder に `InMemoryIssuanceStore`（本番は `PostgresIssuanceStore`）と `NotificationHandler` を渡す doctest）。対応範囲の記述から「Deferred・Notification がない」を消す。`description` に Deferred Credential Endpoint と Notification Endpoint を足す。
  - ルートの README: 「What is supported」の OID4VCI の項に Deferred と Notification を足す。
  - CHANGELOG の `[Unreleased]`: resource-server の `Authenticated::insufficient_scope`、vci の Deferred Credential エンドポイント・Notification エンドポイント・`IssuanceStore`（インメモリと Postgres）、`CredentialDataSource` の戻り値の変更（Credential エンドポイントの項に書き足す）。
  - チェックリスト `oid4vci.md`: §8.3 の「即時発行だけ」の行を、`transaction_id`・`interval`・`notification_id` を出す Met に。§9、§11、§12.2.4 の `deferred_credential_endpoint`・`notification_endpoint` を Met に。§10 は Gap (#36) のまま。根拠のリンクは `crates/vci/src/credential/deferred.rs` などのファイル名。
  - サイトの仕様ページ（英語と日本語）: OID4VCI の項に Deferred と Notification ができることを書く。
  - 設計書の一覧: ロードマップに本書の行（済、Unreleased）を足し、M2 の行の「残り」から Deferred・Notification を消す。本書の状態を「実装済み」に。
- 完了条件: サイトのビルドとリンクの検査、doctest が通る。
- 検証: 共通の検証、`cd site && npm ci && npm run build && npm run check:links`

## 7. 未決事項

なし。
