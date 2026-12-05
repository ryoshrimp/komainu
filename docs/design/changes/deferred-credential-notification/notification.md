# Notification: `NotificationHandler`、`notification_id`、Notification エンドポイント

[README](README.md) の F-2（Notification の分）、F-8〜F-10 を受け持つ。

## 1. 公開インターフェース

`crates/vci/src/credential/notification.rs`（feature `credential-endpoint`。T1 で型を、T3 で処理を作る）。

```rust
/// Receives the notifications of wallets (OID4VCI section 11). Called on every notification,
/// also for the same `notification_id` and event more than once.
pub trait NotificationHandler: Send + Sync + 'static {
    fn notify<'a>(&'a self, notification: &'a Notification) -> BoxFuture<'a, Result<(), NotificationError>>;
}

/// One notification.
#[derive(Clone)]   // Debug は手書きにし、event_description を伏せる（N-4）
#[non_exhaustive]
pub struct Notification {
    pub event: NotificationEvent,
    /// `event_description` as sent by the wallet (printable ASCII, not trusted).
    pub event_description: Option<String>,
    /// What was issued in the response that carried the `notification_id`.
    pub issued: IssuedCredentials,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotificationEvent {
    /// `credential_accepted`
    CredentialAccepted,
    /// `credential_failure`
    CredentialFailure,
    /// `credential_deleted`
    CredentialDeleted,
}

impl NotificationEvent {
    /// The value on the wire, e.g. `"credential_accepted"`.
    pub fn as_str(&self) -> &'static str;
}

/// A failure of the handler (answered with 500).
#[derive(Debug, thiserror::Error)]
#[error("notification handler failed: {0}")]
pub struct NotificationError(#[source] pub Box<dyn std::error::Error + Send + Sync>);
```

`Notification` はテストと埋め込む側が作れるよう `pub fn new(event, event_description, issued) -> Self` を持つ。`lib.rs` で 4 つの型と trait を再エクスポートする。

handler の rustdoc に次を書く: 通知は署名されておらず、トークンを持つウォレットなら事象を偽れる。`credential_failure`・`credential_deleted` で Credential を失効するかは handler が決める（`issued.statuses` に Status List の参照がある）。

## 2. `notification_id` の発行

Notification を宣言した（`notification_handler` を渡した）エンドポイントでは、Credential エンドポイントと Deferred Credential エンドポイントの 200 を返す直前に次を行う。

1. `notification_id` を作る（README §4.2）。
2. `IssuedCredentials` を作る: 構成 ID・識別子・`client_id`・`subject`（Credential エンドポイントでは今のトークン、Deferred では transaction の記録の値）、`issued_at`（Credential の `iat` と同じ時刻）、`statuses`（応答の各 Credential に入れた `status`。`CredentialData::status` か Status List の参照。なければ `None`）、`expires_at = now + notification_ttl`。
3. `put_notification` で置く。ストアのエラーは 500（署名済みの Credential は捨てる。Deferred では transaction はもう取り出してあるので、ウォレットは同じ ID で受け取り直せない。この順にするのは、Credential を 2 回渡さないことを優先するため）。
4. 200 の本文を `{"credentials":[...],"notification_id":"..."}` にする。

`issue` は Credential の文字列と、入れた `status` の組を返すように変える。

## 3. Notification エンドポイント

`crates/vci/src/credential/notification.rs`。

### 3.1 HTTP API

```http
POST /notification HTTP/1.1
Authorization: DPoP <AT>   (または Bearer)
Content-Type: application/json

{"notification_id":"3fwe98js...","event":"credential_failure","event_description":"Could not store the Credential. Out of storage."}
```

成功: `204 No Content`（本文なし、`Cache-Control: no-store`）。未知のメンバーは無視する。

### 3.2 処理の順序

1. アクセストークン（`BearerLayer`、401）
2. `Content-Type` が `application/json` でない → `invalid_notification_request`
3. 本文が 64 KiB を超える → `invalid_notification_request`
4. JSON のオブジェクトでない → `invalid_notification_request`
5. `notification_id` がない・文字列でない → `invalid_notification_request`
6. `event` がない・文字列でない・3 つの値のどれでもない（大文字小文字を区別する）→ `invalid_notification_request`
7. `event_description` があり、文字列でないか、%x20-21 / %x23-5B / %x5D-7E 以外の文字を含む → `invalid_notification_request`
8. `notification_id` が 43 文字の base64url でない → `invalid_notification_id`
9. `get_notification(&hash, now)` が `None`（ない・期限切れ）→ `invalid_notification_id`
10. 記録の `client_id` か `subject` が今のトークンと違う → `invalid_notification_id`
11. `NotificationHandler::notify` → `Err` なら 500
12. 204

`event_description` の長さは本文の上限のほかに制限しない。

### 3.3 エラー

400 の本文は `{"error":"<code>"}` だけ。すべて `Cache-Control: no-store`。

| 状態 | `error` | 状況 |
|---|---|---|
| 401 | （`BearerLayer` の応答） | トークンがない・無効 |
| 400 | `invalid_notification_request` | §3.2 の 2〜7 |
| 400 | `invalid_notification_id` | §3.2 の 8〜10 |
| 500 | 本文なし | ストアと handler のエラー |

## 4. 実装メモ

- 要求の検査（§3.2 の 2〜7）は `crates/vci/src/credential/request.rs` に `parse_notification(&[u8]) -> Result<NotificationRequest, ErrorCode>` として置き、`is_json` と `MAX_BODY_BYTES` を共有する。Deferred 要求の `parse_deferred` も同じファイルに置く。
- ログ（N-4）: `notification_id`、`event_description` は出さない。500 は原因の `Display` だけ。

## 5. 受け入れ条件

`crates/vci/tests/notification.rs`（新規）。handler はテスト用の実装（受け取った `Notification` を記録し、`Err` を返すよう切り替えられる）。

- F-2: [deferred-credential.md §3](deferred-credential.md#3-credentialendpointbuilder-の変更) の `MissingNotificationHandler`・`UnusedNotificationHandler`（`MissingIssuanceStore`・`UnusedIssuanceStore` は T2 で確かめる）。
- F-8: 即時の 200 と Deferred の 200 に 43 文字の `notification_id` があり、2 つの応答で違う。Notification を宣言しない構成では付かない。
- F-9: 3 つの事象それぞれで 204、handler に `event`・`event_description`・`issued`（構成 ID、識別子、`issued_at`、batch の数だけの `statuses`）が渡る。同じ通知 2 回で 204 が 2 回、handler の呼び出しも 2 回。`event_description` なしでも 204。Deferred で発行した Credential の通知の `issued` の構成 ID・識別子・`client_id`・`subject` が transaction の記録の値になり、`issued_at` は Deferred 要求の時刻になる。
- F-10: §3.3 の各行。特に、`"Credential_accepted"`（大文字）、`event_description` に `"` か `\` か非 ASCII を含む、別の `client_id`・`sub`、期限切れ（時刻を進める）、handler の `Err` で 500。
- feature `status-list`: `issued.statuses` に Status List の参照が入る（`crates/vci/tests/status_list.rs` に足す）。
- N-2: 204・400・500 のすべてに `Cache-Control: no-store`。
- N-3: 65537 バイトの本文で `invalid_notification_request`。
