# VC の crate の役割分担

- 最終更新: 2026-12-08
- 関連仕様: [OID4VCI 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html) §8（Credential エンドポイント）、[RFC 6749 §3.3](https://www.rfc-editor.org/rfc/rfc6749#section-3.3)（scope-token）
- 関連 crate: `komainu-vci`、`komainu-vc-http`、`komainu-vc-postgres`、`komainu-status-list`、`komainu-resource-server`
- 関連する設計書: [credential-issuer](README.md)、[credential-endpoint.md](credential-endpoint.md)、[key-attestation.md](key-attestation.md)、[library §5 VC にもアダプター crate を作る](../library/README.md#vc-にもアダプター-crate-を作る)、[credential-formats §Token Status List](../credential-formats/status-list.md)

Credential Issuer の部品は 3 つの crate に分かれる。処理の中心の `komainu-vci` は HTTP も DB も持たない。axum の入口は `komainu-vc-http`、Postgres の保存は `komainu-vc-postgres` である。ここは、Issuer の処理がこの分担でどう受け渡されるか（`komainu-vci` の HTTP を使わない入口、2 つのアダプターの責務）を扱う。crate の構成、依存の向き、feature、公開の順序は [library](../library/README.md) が扱う。

## 振る舞いの決定

### HTTP を使わない入口

`komainu-vc-http` が使う入口である。axum 以外の HTTP フレームワークで組み込む利用者も、同じ入口を使う。

- `CredentialEndpoint` は、Credential、Deferred Credential、Notification のそれぞれについて、検証済みのアクセストークン（`AccessToken`）と要求（`EndpointRequest`）を受け取り、応答の内容（`EndpointResponse`）を返す。`Result` ではなく、HTTP の応答をそのまま表す。
- `AccessToken` は、トークンの `client_id`、`sub`（クライアントクレデンシャルでは無い）、scope、`authorization_details` だけを持つ。リソースサーバーの `VerifiedToken` が持つほかの項目（`aud`、有効期限、`cnf`）は、`komainu-vci` が使わないので持たず、`komainu-vci` は `komainu-resource-server` に依存しない。
- `EndpointRequest` は、`Content-Type` と本文である。本文は 64 KiB（`MAX_REQUEST_BYTES`。復号後の JWE の平文の上限でもある）を超えるか読めなければ `None` で、`Some` でも上限を超えていれば `None` と同じに扱う。検査の順序は HTTP と同じで、`Content-Type` の検査が本文の長さより先である。本文が `None` のときの結果は、Credential と Deferred が `invalid_credential_request`、Notification が `invalid_notification_request` である。
- `EndpointResponse` は次のいずれかである。

  | 応答 | 内容 |
  |---|---|
  | `Success` | 200、202、204 と本文（なし、`application/json;charset=UTF-8`、暗号化した `application/jwt`） |
  | `BadRequest` | 400 と `{"error":"<code>"}` |
  | `InsufficientScope` | 403 `insufficient_scope`。要求が必要とする scope を持つ（`authorization_details` が何も選ばないトークンでは空） |
  | `ServiceUnavailable` | 503、本文なし。Key Attestation の `status` の Status List を取得・検証できないとき（[key-attestation.md](key-attestation.md#status-の確認)） |
  | `Internal` | 500、本文なし。原因は `komainu-vci` がログに出している |

  `ServiceUnavailable` は、Key Attestation の確認ができないときの 503 を、振る舞いを変えずに表すために持つ。HTTP 層はすべての応答に `Cache-Control: no-store` を付ける（403 を含む）。
- scope の判定は `komainu-vci` が自分で行う。構成の `scope` が scope-token の文字（RFC 6749 §3.3）だけからなり、トークンの scope に含まれるときに通す。通さないときは、その scope 1 つを持つ `InsufficientScope` を返す。HTTP 層は、リソースサーバーの `Authenticated::insufficient_scope` で `BearerLayer` と同じ 403（`WWW-Authenticate` つき）にする。
- 時刻の源は、`komainu-vci` 自前の `Clock` である（`komainu-resource-server` の `Clock` とは別）。
- メタデータの配信用のバイト列（`document_bytes`。`serde_json::to_vec` と同じで、キーの順序を保つため `serde_json::Value` を経由しない）、Credential Offer の配信用の JSON と配信のパス、Nonce の発行は、いずれも公開の API で組める。Offer の id が不明、期限切れ、または 16 バイトの base64url（22 文字）でないときは、見つからないものとして扱う。

### `komainu-vc-http`

- メタデータ、JWT VC Issuer Metadata、Nonce、Credential Offer、Credential（Deferred と Notification を含む）、Status List（feature `status-list`）のそれぞれの axum の `Router` を作る関数を持つ。処理は `komainu-vci` と `komainu-status-list` の公開 API に任せ、HTTP の写し替え（本文の読み取り、ヘッダー、状態コード）だけを持つ。
- Credential の `Router` は、`BearerLayer` の内側に Credential、Deferred（宣言したとき）、Notification（宣言したとき）のパスを載せる。`BearerLayer` は利用者が組み立てて渡す。リソースサーバーの検証済みトークンから `AccessToken` を作り、本文を 64 KiB まで読んで `EndpointRequest` にし、`EndpointResponse` を HTTP の応答に写す。
- `komainu-vc-http` は `sqlx` と `reqwest` に依存しない。

### `komainu-vc-postgres`

- `IssuanceStore`、`CredentialOfferStore`（feature `vci`）と、`StatusListStore`（feature `status-list`）の Postgres 実装、およびそのマイグレーションを持つ。HTTP を持たない。
- マイグレーションの SQL、版、名前、履歴の表の名前は、実装を `komainu-vci` と `komainu-status-list` から移したときと同じに保つ。適用済みのマイグレーションのチェックサムを照合するので、変えると既存のデータベースの移行が失敗するためである。Credential Offer の表のマイグレーション（版 2）は、feature によらず同じ履歴に入れる。
- Status List の store の型は、1 つの crate に複数の store が並ぶので `PostgresStatusListStore` と呼ぶ。

### store の適合性テスト

- `komainu-vci` の `IssuanceStore` と `komainu-status-list` の `StatusListStore` の適合性テストは、公開の関数（feature `test-util`。本番では使わない）である。ケースを順に実行し、最初に失敗したケースで panic する。空の store を渡し（`IssuanceStore` は、ほかと共有しないもの）、Tokio のランタイムの中で呼ぶ（ケースがタスクを起動する）。
- AS 側の testkit の適合性テストと違い、最初の失敗で止める。
- メモリ版のテストと `komainu-vc-postgres` のテストが同じ関数を呼ぶ。外部の store の実装者も、自分の実装の確認に使える。

## 設計判断の記録

### 型の写し替えを `komainu-vc-http` に置く

- 決めたこと: `VerifiedToken` から `AccessToken` への写し替えと、`InsufficientScope` から `BearerRejection`（`Cache-Control: no-store` つき）への写し替えは、`komainu-vc-http` が持つ。
- 理由: `komainu-vci` を `komainu-resource-server` に依存させない（HTTP を使わない入口を、axum とリソースサーバーなしで使えるようにする）。
- 出どころ: #213、PR #215〜#218

### 時刻の源を `komainu-vci` 自前の `Clock` にする

- 決めたこと: `komainu-vci` は自前の `Clock` を持ち、`komainu-application`、`komainu-resource-server`、`komainu-status-list` の `Clock` と統合しない。
- 理由: 扱う時刻の意味と、依存させたくない向きが crate ごとに違う。
- 出どころ: #213、PR #215〜#218

### `EndpointResponse` に `ServiceUnavailable` を持つ

- 決めたこと: `EndpointResponse` に、503（本文なし）を表す `ServiceUnavailable` を持つ。Key Attestation の Status List を取得・検証できないときに返す。
- 理由: 同じときの 503 を、振る舞いを変えずに表すため。
- 出どころ: #213、PR #215〜#218

### マイグレーションの履歴を変えない

- 決めたこと: `komainu-vc-postgres` へ移すとき、マイグレーションの版・名前・履歴の表を変えない。
- 理由: sqlx が適用済みのマイグレーションのチェックサムを照合する。
- 出どころ: #213、PR #215〜#218

### 適合性テストを公開の関数にする

- 決めたこと: store の適合性テストを `test-util` の公開の関数にする。
- 理由: Postgres 版が別の crate に移るので、メモリ版と Postgres 版のテストが同じケースを共有できるようにする。公開の関数にする判断は [library §5 適合性テストは関数にする](../library/README.md#適合性テストは関数にする) にある。
- 出どころ: #213、PR #215〜#218
