# Deferred: メタデータ、`CredentialDataSource`、Credential エンドポイントの 202、Deferred Credential エンドポイント

[README](README.md) の F-1〜F-7 を受け持つ。ストアは [issuance-store.md](issuance-store.md)、`notification_id` は [notification.md](notification.md) を見る。

## 1. メタデータ

`crates/vci/src/metadata.rs`。

```rust
impl CredentialIssuerMetadataBuilder {
    /// Declares the Deferred Credential Endpoint at `{credential_issuer}/deferred_credential`.
    pub fn deferred_credential_endpoint(self) -> Self;
    /// Declares the Notification Endpoint at `{credential_issuer}/notification`.
    pub fn notification_endpoint(self) -> Self;
}

impl CredentialIssuerMetadata {
    pub fn deferred_credential_endpoint(&self) -> Option<&Url>;
    pub fn notification_endpoint(&self) -> Option<&Url>;
}
```

- URL は `nonce_endpoint` と同じ `endpoint_url(&issuer, "deferred_credential")`、`endpoint_url(&issuer, "notification")` で作る（`credential_issuer` にパスがあればその下）。
- JSON のメンバーの順は OID4VCI §12.2.4 の表の順: `credential_issuer`、`authorization_servers`、`credential_endpoint`、`nonce_endpoint`、`deferred_credential_endpoint`、`notification_endpoint`、`batch_credential_issuance`、`display`、`credential_configurations_supported`。宣言しなければメンバーを出さない。
- 2 回呼んでも 1 回と同じ。`build()` の検査は増やさない。
- テストは `crates/vci/tests/metadata.rs`（T1）に置く。

## 2. `CredentialDataSource` の変更

`crates/vci/src/credential/data.rs`。

```rust
pub trait CredentialDataSource: Send + Sync + 'static {
    /// Ready with the claims, or Pending when they are not available yet.
    fn credential_data<'a>(
        &'a self,
        request: &'a CredentialDataRequest<'a>,
    ) -> BoxFuture<'a, Result<CredentialIssuance, CredentialDataError>>;
}

/// What the data source answers.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum CredentialIssuance {
    /// Issue now with these claims.
    Ready(CredentialData),
    /// Not yet: the wallet gets a `transaction_id` (needs the Deferred Credential Endpoint).
    Pending(Pending),
}

impl From<CredentialData> for CredentialIssuance { /* Ready */ }
impl From<Pending> for CredentialIssuance { /* Pending */ }

/// A deferred issuance.
#[derive(Clone)]
pub struct Pending { interval: std::time::Duration, reference: Option<String> }

impl Pending {
    /// `interval`: how long the wallet should wait before asking again. Rounded up to whole
    /// seconds, at least 1.
    pub fn new(interval: Duration) -> Self;
    /// An opaque value (at most 1024 bytes) given back in
    /// `CredentialDataRequest::reference` on every Deferred request, e.g. the id of a review job.
    pub fn reference(self, reference: impl Into<String>) -> Self;
}
// Debug は reference を伏せる（"Pending { interval: .., reference: Some(..) }"）。

#[derive(Clone, Copy)]   // Debug は手書きにし、reference を伏せる（N-4）。今の derive(Debug) は外す
#[non_exhaustive]
pub struct CredentialDataRequest<'a> {
    pub credential_configuration_id: &'a str,
    pub credential_identifier: Option<&'a str>,
    pub token: &'a VerifiedToken,
    /// `true` on a Deferred Credential Request.
    pub deferred: bool,
    /// The `reference` of the `Pending` that started this transaction (Deferred only).
    pub reference: Option<&'a str>,
}

impl<'a> CredentialDataRequest<'a> {
    pub fn new(...) -> Self; // 今までどおり。deferred: false、reference: None
    /// The request of a Deferred Credential Request.
    pub fn deferred(self, reference: Option<&'a str>) -> Self; // deferred: true
}
```

- `CredentialDataError` は変えない（`Denied` → `credential_request_denied`、`Unavailable` → 500）。
- Deferred 要求の `token` は、元の要求のトークンではなく今の要求のトークン。
- `interval` の丸め: `Duration::as_secs()` に、端数があれば 1 を足し、0 なら 1。応答では整数で出す。

## 3. `CredentialEndpointBuilder` の変更

`crates/vci/src/credential/endpoint.rs`。

```rust
impl CredentialEndpointBuilder {
    /// Where transactions and notification ids are kept. Required when the metadata declares
    /// the Deferred Credential Endpoint or the Notification Endpoint.
    pub fn issuance_store(self, store: Arc<dyn IssuanceStore>) -> Self;
    /// How long a `transaction_id` is valid, counted from the first 202. Default 24 hours.
    pub fn transaction_ttl(self, ttl: std::time::Duration) -> Self;
    /// Receives notifications (T3). Required when the metadata declares the Notification Endpoint.
    pub fn notification_handler(self, handler: Arc<dyn NotificationHandler>) -> Self;
    /// How long a `notification_id` is valid, counted from the 200. Default 24 hours (T3).
    pub fn notification_ttl(self, ttl: std::time::Duration) -> Self;
}

// crates/vci/src/error.rs の CredentialEndpointError に足す
/// The metadata declares the Deferred Credential or the Notification Endpoint without `issuance_store`.
MissingIssuanceStore,
/// `issuance_store` was given but the metadata declares neither endpoint.
UnusedIssuanceStore,
/// The metadata declares the Notification Endpoint without `notification_handler` (T3).
MissingNotificationHandler,
/// `notification_handler` was given but the metadata does not declare the Notification Endpoint (T3).
UnusedNotificationHandler,
```

`build()` の検査の順: 構成の検査（今までどおり）→ `MissingIssuanceStore` → `UnusedIssuanceStore` → `MissingNotificationHandler` → `UnusedNotificationHandler`。ttl は `interval` と同じく秒に切り上げ（最小 1 秒）、1 年（365 日）を超えれば 1 年に切り詰める（`now + ttl` のオーバーフローを避けるため。エラーにはしない）。

`router()` は、今の `credential_endpoint` のパスに加え、宣言したものについて `deferred_credential_endpoint().path()` と `notification_endpoint().path()` に `POST` を出し、3 つとも同じ `.route_layer(bearer)` の後ろに置く。

## 4. Credential エンドポイントの変更

今の処理の順（[credential-endpoint §3.2](../credential-endpoint/credential-endpoint.md#32-処理の順序)）の、port を呼んだ後だけが変わる。

- `Ready(data)`: 今までどおり発行する。Notification が有効なら [notification.md §2](notification.md#2-notification_id-の発行) の `notification_id` を付ける。
- `Pending(pending)`:
  1. Deferred を宣言していない → 500（ログ `"CredentialDataSource returned Pending without the Deferred Credential Endpoint"`）。
  2. `reference` が 1024 バイトを超える → 500。
  3. `transaction_id` を作り（README §4.2）、次の `PendingIssuance` を `put_transaction(&hash, &record, now)` で置く。ストアのエラーは 500。
     - `credential_configuration_id`、`credential_identifier`、`client_id`、`subject`（トークンのもの）
     - `holder_keys`: 検証した proof の鍵を `VerifyingKey::to_jwk()` で JWK の JSON にしたもの（proof の順、鍵の束縛のない構成では空）。`to_jwk()` は失敗すると空文字を返すので、空文字なら 202 を返さず 500
     - `reference`、`expires_at = now + transaction_ttl`
  4. 202 `{"transaction_id":"...","interval":n}`（`Content-Type: application/json;charset=UTF-8`、`Cache-Control: no-store`）。
- Status List の割り当ては Ready のときだけ行う（Pending では割り当てない）。

## 5. Deferred Credential エンドポイント

`crates/vci/src/credential/deferred.rs`（`Inner` の `impl` の続き。発行の処理 `issue` は endpoint.rs のものを共有する）。

### 5.1 HTTP API

要求:

```http
POST /deferred_credential HTTP/1.1
Authorization: DPoP <AT>   (または Bearer)
Content-Type: application/json

{"transaction_id":"8xLOxBtZp8..."}
```

未知のメンバーは無視する。

成功（200）: Credential エンドポイントの 200 と同じ形（`{"credentials":[{"credential":"..."}], "notification_id":"..."}`、`notification_id` は有効なときだけ）。

まだ（202）: `{"transaction_id":"<要求と同じ>","interval":n}`。

### 5.2 処理の順序

最初に失敗したものが応答になる。

1. アクセストークン（`BearerLayer`、401）
2. `Content-Type` が `application/json`（`request::is_json`）でない → `invalid_credential_request`
3. 本文が 64 KiB を超える → `invalid_credential_request`
4. JSON のオブジェクトでない → `invalid_credential_request`
5. `credential_response_encryption` がある → `invalid_encryption_parameters`
6. `transaction_id` がない・文字列でない → `invalid_credential_request`
7. `transaction_id` が 43 文字の base64url（`[A-Za-z0-9_-]`）でない → `invalid_transaction_id`
8. `get_transaction(&hash, now)` が `None`（ない・期限切れ・使用済み）→ `invalid_transaction_id`
9. 記録の `client_id` か `subject` が今のトークンと違う → `invalid_transaction_id`
10. 記録の構成がもうエンドポイントにない、または構成の鍵の束縛の有無と記録の `holder_keys`（空かどうか）が食い違う（再起動で構成が変わった）→ `credential_request_denied`。transaction は消さない（認可を確かめる前なので。期限で消える）
11. 認可の再検査（§5.4）→ 403 `insufficient_scope`
12. `credential_data` を `CredentialDataRequest::new(config, identifier, token).deferred(reference)` で呼ぶ
    - `Pending` → 202（`interval` は新しい値。記録は変えない。`reference` も記録のまま）
    - `Denied` → `take_transaction` で消して `credential_request_denied`
    - `Unavailable` → 500
13. `Ready(data)`: Status List を使うのに `data.status` がある → 500（Credential エンドポイントと同じ検査）。記録の `holder_keys` を `VerifyingKey::from_jwk` で戻し（失敗は 500）、鍵ごとに（空なら 1 つ）Credential を組み立てて署名する。`iat` と Status List の `issued_at` は今の時刻。Status List の `EntryContext` は記録の値（`subject`・`client_id`・構成 ID・識別子）で作る
14. `take_transaction(&hash, now)` が `None`（競争に負けた・期限が切れた）→ `invalid_transaction_id`
15. Notification が有効なら `notification_id` を置く（T3）
16. 200

ストアのエラーはどこでも 500。8 で読んでから 14 で取り出すまでの間に別の要求が取り出せば、後の方は 14 で `invalid_transaction_id` になる（F-6）。13 で割り当てた Status List の項目は、14 で負けると使われずに残る（有効のまま参照されないだけで害はない）。

### 5.3 エラー

400 の本文は `{"error":"<code>"}` だけ。すべて `Cache-Control: no-store`。

| 状態 | `error` | 状況 |
|---|---|---|
| 401 | （`BearerLayer` の応答） | トークンがない・無効 |
| 400 | `invalid_credential_request` | §5.2 の 2〜4、6 |
| 400 | `invalid_encryption_parameters` | §5.2 の 5 |
| 400 | `invalid_transaction_id` | §5.2 の 7〜9、14 |
| 400 | `credential_request_denied` | §5.2 の 10、`CredentialDataError::Denied`（こちらは transaction を消す） |
| 403 | `insufficient_scope`（`WWW-Authenticate`） | §5.4 |
| 500 | 本文なし | `Unavailable`、ストア・署名器のエラー、鍵を戻せない |

### 5.4 認可の再検査

元の要求の選び方（[credential-endpoint §3.4](../credential-endpoint/credential-endpoint.md#34-構成と認可proof)、`endpoint.rs` の `select`）を記録の値で行い直す。`select` の判定を、`Selector` と今のトークンから `Result<(構成 ID, 識別子), 失敗の理由>` を返す共通の関数にまとめ、Credential エンドポイントと Deferred の両方で使う。

- 記録に `credential_identifier` がある: `Selector::Identifier(識別子)` で判定する。見つからないか、見つかった構成 ID が記録と違えば `auth.insufficient_scope(&[])` の 403。
- ない（`scope` で許された）: `Selector::Configuration(構成 ID)` で判定する。`require_scopes` の失敗はその 403。それ以外の失敗（トークンの `authorization_details` に同じ構成の要素が現れた、構成に `scope` がなくなった）は `auth.insufficient_scope(&[])` の 403。

`komainu-resource-server` に次を足す（追加だけの変更。`crates/resource-server/src/authenticated.rs`）。

```rust
impl Authenticated {
    /// A 403 `insufficient_scope` for this request's scheme, listing `required` in the `scope`
    /// attribute (omitted when empty). For checks that `require_scopes` cannot express.
    pub fn insufficient_scope(&self, required: &[&str]) -> BearerRejection;
}
```

`require_scopes` はこれを使って書き直してよい。`scope` 属性が空のときに属性を出さないことを、resource-server のテストで確かめる。

## 6. 実装メモ

- ID の生成とハッシュは `crates/vci/src/credential/store.rs` の `pub(crate) fn new_id() -> (String, IdHash)` と `IdHash::of(&str)`（[issuance-store.md §1](issuance-store.md#1-公開インターフェース)）にまとめ、Deferred と Notification で共有する。
- 202 と 200 の本文は `serde_json::json!` で組む。`interval` は `u64`。
- ログ（N-4）: 500 のときは原因の `Display` だけ。ID、`reference`、トークンは出さない。

## 7. 受け入れ条件

`crates/vci/tests/deferred.rs`（新規）と `crates/vci/tests/metadata.rs`、`crates/resource-server` のテスト。時刻は固定の `Clock`、port はテスト用の実装（呼ばれた回数と `deferred`・`reference` を記録し、返す値を切り替えられる）。

- F-1: 宣言あり・なしの JSON（メンバーの位置を含む）。`credential_issuer` にパスがある場合の URL。
- F-2: §3 の 4 つのエラー（Deferred の 2 つは T2、Notification の 2 つは T3）。
テスト用に、`InMemoryIssuanceStore` を包んでメソッドごとの呼び出し回数を数える `IssuanceStore` を `crates/vci/tests/deferred.rs` に書く。

- F-3: Pending で 202、`transaction_id` が 43 文字の base64url、`interval` が `Duration::from_millis(1500)` で 2・`Duration::ZERO` で 1、`credentials` がない。`put_transaction` が 1 回呼ばれる。Deferred を宣言せず Pending を返すと 500。`reference` が 1025 バイトで 500。
- F-4: 鍵 2 つの batch の Pending → Deferred で Ready → 200 の 2 つの Credential の `cnf.jwk` の JWK Thumbprint（RFC 7638）が、元の proof の鍵のものと同じ順で一致する。port が `deferred: true` と `reference` を受け取る。鍵の束縛がない構成でも 200。
- F-5: Deferred で Pending → 202、同じ `transaction_id`。続けて Ready で 200。
- F-6: 200 の後に同じ ID で `invalid_transaction_id`。`CredentialDataSource` の中で `tokio::sync::Barrier`（2）を待ってから両方に Ready を返す port で、同じ ID の 2 つの要求を `#[tokio::test(flavor = "multi_thread")]` で並行に送り、200 が 1 つ・`invalid_transaction_id` が 1 つ。
- F-7: §5.3 の各行。特に、別の `client_id`・別の `sub` で `invalid_transaction_id`、期限切れ（時刻を進める）で `invalid_transaction_id`、`scope` を失ったトークン・識別子を失ったトークンで 403、`Denied` の後に同じ ID で `invalid_transaction_id`、42 文字の ID で port もストアも呼ばれない。構成の鍵の束縛が変わった（鍵の束縛のある構成の記録を、ない構成のエンドポイントに置いた）ときに `credential_request_denied`。Status List と `data.status` の衝突で 500（feature `status-list`）。
- N-2: 200・202・400・403・500 のすべてに `Cache-Control: no-store`。
- N-3: 65537 バイトの本文で `invalid_credential_request`。
- N-5: 既存の `crates/vci/tests/credential.rs`・`status_list.rs` が port の戻り値の書き換え（`Ok(data.into())`）だけで通る。
- feature `status-list`: Deferred の 200 の Credential に Status List の参照が入り、Pending では割り当てられない（`crates/vci/tests/status_list.rs` に足す）。
