# Deferred Credential と Notification

- 最終更新: 2026-12-08
- 関連仕様: [OID4VCI 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html) §8.3（Credential Response、202）、§9（Deferred Credential エンドポイント）、§11（Notification エンドポイント）、[RFC 6750 §3.1](https://www.rfc-editor.org/rfc/rfc6750#section-3.1)
- 関連 crate: `komainu-vci`、`komainu-vc-http`、`komainu-vc-postgres`、`komainu-resource-server`
- 関連する設計書: [credential-issuer](README.md)、[credential-endpoint.md](credential-endpoint.md)、[metadata.md](metadata.md)、[credential-formats §Token Status List](../credential-formats/status-list.md)、[resource-server](../resource-server/README.md)、チェックリスト [OpenID4VCI](../../security/oid4vci.md)

Credential をすぐに出せないときは、データソースが「保留」を返し、エンドポイントは `transaction_id` を持つ 202 を返す。ウォレットは `interval` 秒おきに Deferred Credential エンドポイントへ取りに来る。発行できたウォレットは、Notification エンドポイントで受け取りの結果を知らせる。待ち状態と通知の記録は、1 つの port `IssuanceStore` が保存する。

## 振る舞いの決定

### 保留（202）

- `CredentialDataSource` は `CredentialIssuance` を返す。`Ready(data)` ならすぐ発行し、`Pending` なら保留にする。`Pending` は `interval`（秒に切り上げ、最小 1）と、任意の `reference`（1024 バイトまでの不透明な値。Deferred 要求のたびにデータソースへ返す。例: 審査のジョブの ID）を持つ。`Debug` は `reference` を伏せる。
- Pending を返したエンドポイントは、`transaction_id`（256 ビットの乱数の base64url、43 文字）を作り、構成 ID、識別子、`client_id`、`sub`、検証済みの proof の鍵（JWK）、`reference` をストアに置いて、`202 {"transaction_id":"...","interval":n}` を返す。`Cache-Control: no-store` である。
- 保留を宣言していない（メタデータに `deferred_credential_endpoint` がない）エンドポイントで Pending を返す、または `reference` が 1024 バイトを超えるのは 500 である。
- `transaction_id` の有効期間は、最初の 202 から数えて既定 24 時間で、設定できる。上限は 1 年で、超える値は 1 年に切り詰める（`now + ttl` のオーバーフローを避けるため。エラーにはしない）。
- 宣言と部品の食い違い（Deferred を宣言して `IssuanceStore` を渡さない、宣言せずに渡す、Notification を宣言して `IssuanceStore` か `NotificationHandler` を渡さない、宣言せずに `NotificationHandler` を渡す）は、組み立て（`build()`）が拒む。

### Deferred Credential エンドポイント

`POST /deferred_credential` は、`BearerLayer` の検証の後、次の順に検査する。最初に失敗したものが応答になる。

1. `Content-Type`、本文の大きさ（64 KiB）、JSON のオブジェクト、応答の暗号化の指定は Credential エンドポイントと同じ（`invalid_credential_request`）。
2. `transaction_id` がない、文字列でない → `invalid_credential_request`。43 文字の base64url でない → `invalid_transaction_id`。
3. ストアに記録がない（ない、期限切れ、使用済み）→ `invalid_transaction_id`。
4. 記録の `client_id` か `sub` が今のトークンと違う → `invalid_transaction_id`（他人の transaction の存在を明かさない）。
5. 記録の構成がエンドポイントにもうない、または構成の鍵の束縛の有無と記録の鍵が食い違う（再起動で構成が変わった）→ `credential_request_denied`。transaction は消さない（認可を確かめる前なので。期限で消える）。
6. 認可を再検査する。元の要求の選び方（`credential_identifier` か `scope`）を記録の値でやり直し、今のトークンがその構成の発行をまだ許していなければ 403 `insufficient_scope` である。
7. `credential_data` を `deferred` つきで呼ぶ。`Pending` なら 202（新しい `interval`。記録は変えない）。`Denied` なら transaction を消して `credential_request_denied`。`Unavailable` なら 500。
8. `Ready` なら、保存した鍵ごとに Credential を組み立てて署名し、transaction をストアから原子的に取り出してから 200 を返す。取り出しに負けた要求は `invalid_transaction_id` である。

- Credential の `iat` と Status List の `issued_at` は、Deferred 要求の時刻である。Status List の `EntryContext` は記録の値で作る。取り出しに負けたときに割り当てた Status List の枠が使われずに残るのは、有効のまま参照されないだけで害がない。
- 同じ `transaction_id` の 2 つの要求が同時に Ready になっても、200 を返すのは 1 つだけである。使い捨てのため、200 の後の同じ ID は `invalid_transaction_id` になる。
- すべての応答に `Cache-Control: no-store` を付ける（401 は `BearerLayer` の応答）。500 は本文なしである。

### Notification エンドポイント

- Notification を有効にしたエンドポイントは、Credential と Deferred の 200 の直前に `notification_id`（256 ビットの乱数、43 文字）を作り、発行の文脈（構成 ID、識別子、`client_id`、`sub`、発行時刻、応答の各 Credential の `status`）を `IssuanceStore` に置き、応答に `notification_id` を付ける。記録の有効期間は既定 24 時間で、上限は 1 年である。記録の保存に失敗したら 500 にして、署名した Credential を捨てる。Deferred では transaction を先に取り出してあるので、ウォレットは同じ `transaction_id` で受け取り直せない。その代わりに、Credential を 2 回渡さないことを優先する。
- `POST /notification` は、`BearerLayer` の後、次の順に検査する。`Content-Type` と本文の大きさ（64 KiB）と JSON のオブジェクト、`notification_id`（文字列）、`event`（`credential_accepted`、`credential_failure`、`credential_deleted` のどれか。大文字小文字を区別する）、`event_description`（あれば文字列で、`%x20-21 / %x23-5B / %x5D-7E` の文字だけ）は、違えば `invalid_notification_request` である。続いて、43 文字の base64url でない、記録がない（期限切れを含む）、記録の `client_id` か `sub` が違う場合は `invalid_notification_id` である。通れば `NotificationHandler::notify` を呼び、成功なら 204 である。handler の失敗は 500 である。
- Notification では `client_id` と `sub` だけを照合し、`scope` と `authorization_details` は確かめ直さない（通知は発行ではなく、受け取った本人からの報告である）。
- 同じ `notification_id` への通知は、事象が違っても何度でも受け付け、毎回 `NotificationHandler` を呼ぶ。冪等は「同じ通知を何度送っても結果が同じ」と読み、事象の遷移は検査しない。
- `NotificationHandler` は、事象、説明、発行の文脈を受け取る。Status List の自動の失効は行わない。通知は署名されず、トークンを持つウォレットなら誰でも送れるので、失効するかは handler を書く側が決める。handler には、発行した各 Credential の `status` を渡す。

### 保存

- `IssuanceStore`（port）は、transaction（置く、読む、原子的に取り出す）と通知の記録（置く、読む）を扱う。期限切れの記録は、どのメソッドでも「ない」ものとして扱う。原子的な取り出しだけを要し、読むことと取り出すことの間に別の呼び出しが割り込んでよい。
- ID（`transaction_id` と `notification_id`）は SHA-256 のハッシュだけを保存する。256 ビットの乱数なので、塩は要らない。ストアが漏れても ID を使えない。ID と `reference`、`event_description`、クレーム、Credential、トークンはログに出さず、ID を持つ型の `Debug` は伏せる。
- インメモリ実装は 10000 件までで、期限切れの記録は保存のときに消し、超えたときは最も早く期限が切れるものを追い出す。Postgres 実装 `PostgresIssuanceStore`（`komainu-vc-postgres`）は `migrate` と `delete_expired` を持つ。`delete_expired` は、利用側が決めた間隔で呼ぶ（`komainu-server` は定期の掃除に載せる）。

## 設計判断の記録

### 「後で発行」を `CredentialDataSource` の戻り値で伝える

- 決めたこと: 保留は `CredentialDataSource` の戻り値（`Ready` と `Pending`）で伝える。
- 理由: port が 1 つで済み、即時と後での判断を埋め込む側が要求ごとにできる。
- 却下した案: 別の port（「発行できたか」を問い合わせる）。構成ごとの静的な設定。
- 出どころ: #36、PR #183

### 待ち状態と通知の記録を 1 つの port にする

- 決めたこと: transaction と通知の記録を、1 つの port `IssuanceStore` で保存する。
- 理由: 埋め込む側が実装し運用する保存先が 1 つで済む。
- 却下した案: 2 つの port（実装が倍になる）。署名・暗号化した ID に状態を入れる（`sub` を外に出さないための暗号化が要り、ID が長くなり、使い捨てにできない）。
- 出どころ: #36、PR #183

### ID をハッシュで保存する

- 決めたこと: `transaction_id` と `notification_id` は SHA-256 のハッシュだけを保存する。
- 理由: ストアが漏れても ID を使えない。256 ビットの乱数なので塩は要らない。
- 却下した案: 平文で保存する。
- 出どころ: #36、PR #183

### Deferred と Notification を同じ組み立てで出す

- 決めたこと: `CredentialEndpointBuilder` に足し、`CredentialEndpoint` 1 つで 3 つのパスを出す。
- 理由: 認可の判定や発行の処理を共有でき、同じ設定を 2 回渡さずに済む。
- 却下した案: 別の型。
- 出どころ: #36、PR #183

### Deferred 要求で認可を再検査する

- 決めたこと: Deferred 要求のトークンは、元の要求と `client_id` と `sub` が同じで、今もその構成の発行を許していなければならない。違えば `invalid_transaction_id`、認可がなければ 403 `insufficient_scope` である。`scope` で表せない 403 を返すため、`komainu-resource-server` の `Authenticated::insufficient_scope` を使う。
- 理由: §9 の「発行に有効なアクセストークン」の解釈。他人の transaction の存在を明かさない。
- 出どころ: #36、PR #183

### 通知で Status List を自動で失効させない

- 決めたこと: 通知による自動の失効は行わない。handler に `status` を渡し、失効するかは handler を書く側が決める。
- 理由: 通知は署名されず、トークンを持つウォレットなら誰でも送れる。
- 出どころ: #36、PR #183

### Notification の冪等を事象の遷移の検査にしない

- 決めたこと: 同じ `notification_id` への通知は、事象が違っても何度でも受け付け、毎回 handler を呼ぶ。
- 理由: §11 の冪等性を「同じ通知を何度送っても結果が同じ」と読む。
- 出どころ: #36、PR #183

### 引っ張る形だけにする

- 決めたこと: 待つ間に埋め込む側から「発行できた」を押し込む API は持たない。ウォレットが Deferred 要求を送るたびに `CredentialDataSource` を呼び直す。
- 理由: 理由の記録はない。
- 出どころ: #36、PR #183

### Postgres 実装を `komainu-vc-postgres` に置く

- 決めたこと: `PostgresIssuanceStore` は `komainu-vc-postgres` の feature `vci` に置く。
- 理由: HTTP と Postgres を別の crate に置く理由は [library §5](../library/README.md#vc-にもアダプター-crate-を作る) にある。
- 出どころ: #36、PR #183、#213
