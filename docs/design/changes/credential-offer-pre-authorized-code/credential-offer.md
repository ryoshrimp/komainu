# Credential Offer（komainu-vci）の詳細

[README](README.md) の `komainu-vci` 側のコンポーネント。OID4VCI 1.0 §4 を扱う。AS の crate には依存しない（#170）。

## 1. 構成と feature

| モジュール | feature | 中身 |
|---|---|---|
| `crates/vci/src/offer/mod.rs` | なし（常に入る） | `CredentialOffer`、`CredentialOfferBuilder`、`PreAuthorizedCodeGrant`、`AuthorizationCodeGrant`、`TxCode`、`TxCodeInputMode`、`CredentialOfferError` |
| `crates/vci/src/offer/uri.rs` | なし | `OfferUri`（by value と by reference の URI） |
| `crates/vci/src/offer/store.rs` | `credential-offer` | port `CredentialOfferStore`、`InMemoryCredentialOfferStore`、`StoredOffer`、`CredentialOfferStoreError` |
| `crates/vci/src/offer/endpoint.rs` | `credential-offer` | `CredentialOfferEndpoint`（`publish` と Router） |
| `crates/vci/src/offer/qr.rs` | `qr` | `qr_svg`、`QrError` |

```toml
# crates/vci/Cargo.toml
[features]
credential-offer = []             # rand・axum・time は既存の必須の依存
qr = ["dep:qrcode"]

[dependencies]
qrcode = { workspace = true, optional = true }  # ルートの Cargo.toml: qrcode = { version = "0.15.0", default-features = false, features = ["std", "svg"] }
```

`komainu` の feature `vci` は `komainu-vci/credential-offer` と `komainu-vci/qr` も有効にする。CI の `cargo tree` の検査に `--features credential-offer,qr` の段を足し、komainu の crate は `komainu-jose` 以外に依存しないことを確かめる。

## 2. `CredentialOffer`（公開）

```rust
/// OID4VCI 1.0 §4.1.1 の Credential Offer。
#[derive(Clone, PartialEq, Eq)] // Debug・Serialize は手書き、Deserialize は持たない（下の「直列化」）
pub struct CredentialOffer { /* credential_issuer, credential_configuration_ids, grants */ }

impl CredentialOffer {
    pub fn builder(credential_issuer: impl Into<String>) -> CredentialOfferBuilder;
    pub fn credential_issuer(&self) -> &str;
    pub fn credential_configuration_ids(&self) -> &[String];
    pub fn pre_authorized_code(&self) -> Option<&PreAuthorizedCodeGrant>;
    pub fn authorization_code(&self) -> Option<&AuthorizationCodeGrant>;
    /// JSON（キーの順は credential_issuer, credential_configuration_ids, grants）。
    pub fn to_json(&self) -> String;
    /// JSON を読み、build と同じ検査をする。ウォレット側やテスト用。
    pub fn from_json(json: &str) -> Result<Self, CredentialOfferError>;
    /// §4.1 の by value の URI。
    pub fn by_value_uri(&self) -> OfferUri;
    /// §4.1 の by reference の URI。`offer_uri` は https の URL。
    pub fn by_reference_uri(offer_uri: &Url) -> OfferUri;
    /// メタデータとの照合（F-21）。
    pub fn check_against(&self, metadata: &CredentialIssuerMetadata) -> Result<(), CredentialOfferError>;
}

pub struct CredentialOfferBuilder { /* … */ }
impl CredentialOfferBuilder {
    /// 呼んだ順に並ぶ。
    pub fn credential_configuration_id(self, id: impl Into<String>) -> Self;
    pub fn pre_authorized_code(self, grant: PreAuthorizedCodeGrant) -> Self;
    pub fn authorization_code(self, grant: AuthorizationCodeGrant) -> Self;
    pub fn build(self) -> Result<CredentialOffer, CredentialOfferError>;
}

#[derive(Clone, PartialEq, Eq)] // Debug は手書き（コードを伏せる）
pub struct PreAuthorizedCodeGrant { /* pre_authorized_code, tx_code, authorization_server */ }
impl PreAuthorizedCodeGrant {
    pub fn new(pre_authorized_code: impl Into<String>) -> Self;
    pub fn tx_code(self, tx_code: TxCode) -> Self;
    pub fn authorization_server(self, issuer: impl Into<String>) -> Self;
    pub fn code(&self) -> &str;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationCodeGrant { /* issuer_state, authorization_server */ }
impl AuthorizationCodeGrant {
    pub fn new() -> Self;
    pub fn issuer_state(self, issuer_state: impl Into<String>) -> Self;
    pub fn authorization_server(self, issuer: impl Into<String>) -> Self;
}
impl Default for AuthorizationCodeGrant { /* new と同じ */ }

/// §4.1.1 の `tx_code`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxCode { /* input_mode, length, description */ }
impl TxCode {
    pub fn numeric(length: u32) -> Self;
    pub fn text(length: u32) -> Self;
    /// `length` を出さない（§4.1.1 では任意）。
    pub fn unspecified(input_mode: TxCodeInputMode) -> Self;
    pub fn description(self, description: impl Into<String>) -> Self;
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TxCodeInputMode { #[default] Numeric, Text }

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CredentialOfferError {
    #[error("credential_issuer must be an https URL without query or fragment")] InvalidCredentialIssuer,
    #[error("no credential_configuration_id")]                                   NoConfiguration,
    #[error("invalid credential_configuration_id")]                              InvalidConfigurationId,
    #[error("duplicate credential_configuration_id: {0}")]                       DuplicateConfigurationId(String),
    #[error("no grant")]                                                          NoGrant,
    #[error("invalid pre-authorized_code")]                                      InvalidPreAuthorizedCode,
    #[error("invalid tx_code")]                                                   InvalidTxCode,
    #[error("invalid issuer_state")]                                              InvalidIssuerState,
    #[error("invalid authorization_server")]                                     InvalidAuthorizationServer,
    #[error("unknown credential_configuration_id: {0}")]                         UnknownConfigurationId(String),
    #[error("credential_issuer does not match the metadata")]                    IssuerMismatch,
    #[error("authorization_server is not in the metadata")]                      UnknownAuthorizationServer,
    #[error("malformed credential offer JSON")]                                  Malformed,
}
```

検査（`build` と `from_json`）:

- `credential_issuer`: `CredentialIssuerMetadata` の `credential_issuer` と同じ規則（https、クエリとフラグメントなし）。
- 構成 ID: 1 個以上。各 1〜255 バイトで制御文字なし（メタデータの構成 ID の規則に合わせる）。重複は `DuplicateConfigurationId`。
- グラント: `grants` は省略可能（§4.1.1）だが、本書では 1 つ以上を必須にする（グラントなしの Offer はウォレットが認可コードフローを選ぶ前提で、`build` の利用者には `AuthorizationCodeGrant::new()` を足せば同じ意味になるため）。`from_json` は `grants` がない JSON も受け付ける（ウォレット側の用途。`NoGrant` は `build` だけ）。
- `pre-authorized_code`: 1 文字以上、制御文字なし。
- `tx_code.length`: 1〜8（§4.1.1 に上限はないが、AS の `TxCodeSpec` が 4〜8 で、それより長いと手入力が現実的でない。下限は仕様どおり 1）。`description`: 300 文字（`chars().count()`）以下（§4.1.1）。
- `issuer_state`: 1〜512 バイト、制御文字なし（AS の `IssuerState` と同じ）。
- `authorization_server`: https の URL。

直列化:

- `grants` のキーは `urn:ietf:params:oauth:grant-type:pre-authorized_code` と `authorization_code`。中は `pre-authorized_code`（ハイフン）、`tx_code`、`authorization_server`、`issuer_state`。`None` のフィールドは出さない。
- `CredentialOffer` は `serde::Serialize` を手書きで実装する（上のキーは非公開の中間の構造体で表す）。`Deserialize` は実装しない。読み込みは `from_json` だけで、中間の構造体に読んでから `build` と同じ検査を通すので、不正な値の `CredentialOffer` は作れない。
- `Debug`: `CredentialOffer` と `PreAuthorizedCodeGrant` の `Debug` は手書きで、`pre-authorized_code` の値を `"<redacted>"` にする（AS 側の N-2 と同じ方針）。`tx_code` の仕様と `issuer_state` は秘密ではないのでそのまま出す。
- `TxCodeInputMode` は `"numeric"`・`"text"`。`input_mode` が `numeric` のときも省略せずに出す（ウォレットの実装差を避ける）。`from_json` では省略を許し、`numeric` として読む（OID4VCI 1.0 §4.1.1 の既定値。`TxCodeInputMode` は `Default`（`Numeric`）を実装する）。

`check_against`:

- `credential_issuer` がメタデータの `credential_issuer()` と文字列で一致しない → `IssuerMismatch`。
- 構成 ID がメタデータの `credential_configuration_ids()` にない → `UnknownConfigurationId(id)`（最初の 1 つ）。
- グラントの `authorization_server` が `authorization_servers()` にない（メタデータが空なら `credential_issuer` と一致しない）→ `UnknownAuthorizationServer`。§4.1.1 では、メタデータに AS が 2 つ以上あるとき `authorization_server` を付けるべきなので、メタデータに 2 つ以上あってグラントに `authorization_server` がないときも `UnknownAuthorizationServer`。

## 3. `OfferUri`（公開）

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferUri(String);
impl OfferUri {
    /// 既定の scheme は `openid-credential-offer`。
    pub fn as_str(&self) -> &str;
    /// scheme を変える（`https://wallet.example/offer` のようなユニバーサルリンク、
    /// またはカスタム scheme）。`base` は `scheme:` で始まり、クエリとフラグメントを含まない。
    pub fn with_base(self, base: &str) -> Result<Self, CredentialOfferError>;
}
impl std::fmt::Display for OfferUri { /* as_str */ }
```

- by value: `openid-credential-offer://?credential_offer=<JSON>`。JSON は `application/x-www-form-urlencoded` の規則で percent-encode する（`url::form_urlencoded`、スペースは `+`）。
- by reference: `openid-credential-offer://?credential_offer_uri=<URL>`、同じくエンコード。
- `with_base` の結果は `<base>?credential_offer=...` の形（`base` が `scheme://` で終わるときは `scheme://?...`）。不正な `base` は `CredentialOfferError::Malformed`。

## 4. by reference の配信（feature `credential-offer`）

### 4.1 port（公開）

```rust
pub trait CredentialOfferStore: Send + Sync + 'static {
    fn put<'a>(&'a self, offer: StoredOffer) -> BoxFuture<'a, Result<(), CredentialOfferStoreError>>;
    /// 期限内の Offer。期限切れは None（消してもよい）。
    fn get<'a>(&'a self, id: &'a str, now: OffsetDateTime)
        -> BoxFuture<'a, Result<Option<CredentialOffer>, CredentialOfferStoreError>>;
}

#[non_exhaustive]
pub struct StoredOffer { pub id: String, pub offer: CredentialOffer, pub expires_at: OffsetDateTime }

#[derive(Debug, thiserror::Error)]
#[error("credential offer store failed: {0}")]
pub struct CredentialOfferStoreError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// プロセス内の実装。`put` のたびに期限切れを消す。上限 10,000 件を超える `put` は
/// 最も古い期限のものを消してから入れる。
pub struct InMemoryCredentialOfferStore { /* Mutex<HashMap> */ }
impl InMemoryCredentialOfferStore { pub fn new() -> Self; }
```

`BoxFuture` は `Pin<Box<dyn Future<Output = T> + Send + 'a>>`。feature `credential-endpoint` が再エクスポートする `komainu_resource_server::BoxFuture` と同じ型なので、`credential-offer` だけのときは `offer` モジュールに同じ定義の `pub type BoxFuture` を置き、`credential-endpoint` があるときは再エクスポートを使う（`lib.rs` の `cfg` で 1 つだけ公開する）。

### 4.2 `CredentialOfferEndpoint`（公開）

```rust
#[derive(Clone)]
pub struct CredentialOfferEndpoint { /* store: Arc<dyn CredentialOfferStore>, base: Url */ }

impl CredentialOfferEndpoint {
    /// 配信の URL は `{credential_issuer}/credential-offer/{id}`。
    pub fn new(metadata: &CredentialIssuerMetadata, store: Arc<dyn CredentialOfferStore>) -> Self;
    /// Offer を保存し、by reference の URI を返す。`expires_at` はコードの期限と同じにする。
    /// offer の credential_issuer がメタデータと違えば IssuerMismatch。
    pub async fn publish(
        &self,
        offer: &CredentialOffer,
        expires_at: OffsetDateTime,
    ) -> Result<OfferUri, PublishError>;
    /// GET {credential_issuer の path}/credential-offer/{id}。
    pub fn router<S>(&self) -> Router<S> where S: Clone + Send + Sync + 'static;
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PublishError {
    #[error(transparent)] Offer(#[from] CredentialOfferError),
    #[error("expires_at is not in the future")] AlreadyExpired,
    #[error(transparent)] Store(#[from] CredentialOfferStoreError),
}
```

- ログは出さない（`credential-offer` は `tracing` に依存しない）。ストアの失敗は 500 を返すだけで、原因を知りたい利用者は自分の `CredentialOfferStore` の実装でログを出す。
- `id` は 128 ビットの乱数の base64url（22 文字）。`rand` の OS 乱数を使う（既存の `NonceKey::generate` と同じ）。
- 応答: 200、`Content-Type: application/json`、`Cache-Control: no-store`、`Access-Control-Allow-Origin: *`（ブラウザで動くウォレットのため。Nonce エンドポイントと同じ）。本文は `to_json`。
- 404: 未知・期限切れ・`id` が 22 文字の base64url でない。本文なし。500: ストアの失敗（本文なし、ログなし）。GET 以外は 405。
- `publish` は `check_against` を呼ばない（呼び出し側が先に呼べる。配信の場所だけに責任を持つ）。

## 5. QR（feature `qr`）

```rust
/// URI を QR コードの SVG にする。誤り訂正 M、モジュールの大きさ 4 px、周囲 4 モジュールの余白、
/// 黒（#000000）と白（#ffffff）。
pub fn qr_svg(uri: &OfferUri) -> Result<String, QrError>;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum QrError {
    /// 誤り訂正 M の最大の版（40）に入らない。by reference を使う。
    #[error("the URI does not fit in a QR code")]
    TooLong,
}
```

- `qrcode` のエラーの写像: `DataTooLong` → `TooLong`。それ以外（`InvalidVersion`、`UnsupportedCharacterInMode`、`InvalidEciDesignator`、`InvalidCharacter`）は、版を自動で選びバイトモードで符号化する本書の使い方では起きない。起きても panic せず `TooLong` に写す（rustdoc にその旨を書く）。
- 返す SVG は `<svg` で始まる文字列。`width`・`height`・`viewBox` を持つ。HTML にそのまま埋め込める（XML 宣言を付けない）。
- テストは SVG の形（`<svg`、`viewBox`）と、長すぎる入力での `TooLong` を確かめる。読み取りの検証はしない（デコーダーの依存を足さないため）。

## 6. 例

`crates/komainu/examples/pre_authorized_offer.rs`（T6）は次をつなぐ。

1. `Komainu` に `CredentialDatasets`（固定の識別子を返す）を渡して組み立てる。
2. `pre_authorization().issue(...)` でコードと `tx_code` を得る。
3. `CredentialOffer::builder(...).pre_authorized_code(PreAuthorizedCodeGrant::new(code).tx_code(TxCode::numeric(6)))` を作り、`CredentialOfferEndpoint::publish` で URI を得て、`qr_svg` を標準出力に出す。
4. `Komainu::router()`、`CredentialIssuerMetadata::router`、`NonceIssuer::router`、`CredentialEndpoint` の Router、`CredentialOfferEndpoint::router` を 1 つにまとめて待ち受ける。
