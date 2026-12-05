# VCI の暗号化と発行者鍵ストアの `request-encryption`

- 責務: Credential Request の復号、Credential Response（Deferred を含む）の暗号化、発行者メタデータの暗号化の情報、復号鍵の供給。Notification は暗号化しない
- 配置: `crates/vci/src/`、`crates/domain/src/credential_key/`、`crates/application/src/credential_key/`、`crates/adapter-postgres/`、`crates/komainu/src/`、`crates/server/src/cli/credential_key.rs`
- 関連要件: F-3〜F-8、N-4

## VCI

### 公開インターフェース

```rust
// crates/vci/src/encryption.rs（新規。lib.rs から再公開する）
use komainu_jose::jwe::{ContentEncryptionAlgorithm, DecryptionKey, KeyManagementAlgorithm};
// komainu-resource-server は credential-endpoint feature のときだけの依存で、metadata.rs と encryption.rs は
// feature に関係なくコンパイルされるので使わない。feature に関係なくある crate::future::BoxFuture を使う。
use crate::future::BoxFuture;

/// Credential Request を復号する鍵の供給元。メタデータの jwks にも使う。
pub trait DecryptionKeySource: Send + Sync + 'static {
    /// 今使える鍵。新しいものを先に並べる。kid のない鍵は使わない（警告を出して飛ばす）。
    fn keys(&self) -> BoxFuture<'_, Result<Vec<DecryptionKey>, DecryptionKeyError>>;
}

/// 鍵の供給元のエラー。メタデータは 500、Credential エンドポイントは 500 を返す。
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DecryptionKeyError {
    #[error("decryption keys are unavailable: {0}")]
    Unavailable(String),
}

/// 固定の鍵。
#[derive(Clone)]
pub struct StaticDecryptionKeys { /* Vec<DecryptionKey> */ }
/// 手で実装する。鍵は kid だけを出す: StaticDecryptionKeys { kids: ["k1", "k2"] }
impl fmt::Debug for StaticDecryptionKeys;
impl StaticDecryptionKeys {
    pub fn new(keys: Vec<DecryptionKey>) -> Self;
}
impl DecryptionKeySource for StaticDecryptionKeys { /* そのまま返す */ }

/// メタデータの credential_request_encryption。
#[derive(Clone)]
pub struct RequestEncryption { /* keys, enc_values, required */ }
/// 手で実装する。keys は中身を出さず "<DecryptionKeySource>" と出す:
/// RequestEncryption { keys: <DecryptionKeySource>, enc_values: [A128GCM, A256GCM], required: false }
impl fmt::Debug for RequestEncryption;
impl RequestEncryption {
    /// 既定値: enc は [A128GCM, A256GCM]、required は false。
    pub fn new(keys: Arc<dyn DecryptionKeySource>) -> Self;
    pub fn enc_values(self, values: impl IntoIterator<Item = ContentEncryptionAlgorithm>) -> Self;
    pub fn required(self, required: bool) -> Self;
}

/// メタデータの credential_response_encryption。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseEncryption { /* alg_values, enc_values, required */ }
impl ResponseEncryption {
    /// 既定値: alg は KeyManagementAlgorithm::ALL、enc は [A128GCM, A256GCM]、required は false。
    pub fn new() -> Self;
    pub fn alg_values(self, values: impl IntoIterator<Item = KeyManagementAlgorithm>) -> Self;
    pub fn enc_values(self, values: impl IntoIterator<Item = ContentEncryptionAlgorithm>) -> Self;
    pub fn required(self, required: bool) -> Self;
}
impl Default for ResponseEncryption;

// crates/vci/src/metadata.rs（変更）
impl CredentialIssuerMetadataBuilder {
    pub fn credential_request_encryption(self, settings: RequestEncryption) -> Self;
    pub fn credential_response_encryption(self, settings: ResponseEncryption) -> Self;
}
impl CredentialIssuerMetadata {
    /// 配信する文書。credential_request_encryption.jwks を keys() から組み立てる。
    pub async fn document(&self) -> Result<serde_json::Value, DecryptionKeyError>;
    pub fn credential_request_encryption(&self) -> Option<&RequestEncryption>;
    pub fn credential_response_encryption(&self) -> Option<&ResponseEncryption>;
}
```

`BoxFuture` の置き場所（今は `crates/vci/src/offer/store.rs:8-12` にあり、`offer/mod.rs:12` の `#[cfg(feature = "credential-offer")] mod store;` で切られているので、`credential-offer` なしでは使えない）:

- `crates/vci/src/future.rs`（新規、feature に関係なくコンパイルする。`lib.rs` に `mod future;`）:

  ```rust
  /// A boxed future, the same type as `komainu_resource_server::BoxFuture`.
  pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;
  ```

- `crates/vci/src/offer/store.rs:8-12`: `#[cfg(not(feature = "credential-endpoint"))] pub type BoxFuture ..` と `#[cfg(feature = "credential-endpoint")] use komainu_resource_server::BoxFuture;` の 2 つを消し、`use crate::future::BoxFuture;` にする。
- `crates/vci/src/offer/mod.rs:28-29`: `#[cfg(all(feature = "credential-offer", not(feature = "credential-endpoint")))] pub use store::BoxFuture;` を消す。
- `crates/vci/src/lib.rs`: `:51` の `pub use komainu_resource_server::{BearerLayer, BoxFuture, Clock, SystemClock, VerifiedToken};` から `BoxFuture` を外し、`:57-59` の `pub use offer::BoxFuture;` を消して、cfg なしの `pub use future::BoxFuture;` を 1 つ置く。
- `crates/vci/src/encryption.rs` は `use crate::future::BoxFuture;`。`credential/` の下（`notification.rs`、`data.rs`、`store.rs`、`postgres.rs`、`signer.rs`）の `use komainu_resource_server::BoxFuture` はそのままでよい。
- 型の別名なので、`komainu_vci::BoxFuture` はどの feature の組でも `komainu_resource_server::BoxFuture` と同じ型のままで、利用者には破壊的変更にならない（`credential-offer` なしのときに新しく使えるようになるだけ。CHANGELOG の `Changed` に書く）。
- 確かめ方: `cargo check -p komainu-vci --no-default-features`、`--no-default-features --features credential-offer`、`--no-default-features --features credential-endpoint`、`--all-features` のどれも通る。

`CredentialIssuerMetadata` の変更点（破壊的変更として CHANGELOG に書く）:

- `PartialEq` と `Eq` の derive をやめ、`PartialEq` を手で実装する（`RequestEncryption` の `keys` は `Arc::ptr_eq` で比べる）。`Eq` は外す。`Debug` と `Clone` の derive は残す（`RequestEncryption` が `Debug` と `Clone` を持つので通る）。
- `Serialize` は残す。ただし `credential_request_encryption` は `jwks` を持たない形で出る（鍵は非同期に取るため）。配信する文書は `document()` だけが正しい。rustdoc にこの差を書く。
- `impl IntoResponse` を外す（非同期に鍵を取れないため）。`router()` は `document()` を使い、成功したら既存の `json_response`（`metadata.rs` の `pub(crate) fn json_response`）で今と同じヘッダーを付けて返す。`document()` が失敗したら 500 を返し、`Cache-Control: no-store` を付け、`tracing::error!` に理由を出す（`tracing` は `credential-endpoint` だけの依存なので、`#[cfg(feature = "credential-endpoint")]` の内側で出し、ない構成では出さない。または `tracing` を必須の依存にする。前者にする）。
- 既存のテスト `crates/vci/tests/metadata.rs:503` の `into_response_has_the_same_headers_and_body` は `into_response()` を呼ぶのでコンパイルできなくなる。これを `router()` に `GET` を送り、本文が `document()` の JSON と同じで、ヘッダー（`Content-Type: application/json;charset=UTF-8`、`Cache-Control: public, max-age=3600`、`Access-Control-Allow-Origin: *`）が今と同じであることを確かめるテスト `router_serves_the_document_with_the_same_headers` に置き換える（README N-4 の例外）。

`MetadataError` に足す:

```rust
/// credential_response_encryption を設定したが credential_request_encryption がない
/// （OpenID4VCI §8.2：応答を暗号化するなら要求も暗号化しなければならない）。
#[error("credential_response_encryption needs credential_request_encryption")]
ResponseEncryptionWithoutRequestEncryption,
/// enc_values か alg_values が空。
#[error("encryption {0} must not be empty")]
EmptyEncryptionValues(&'static str), // "enc_values" / "alg_values"
```

### データ

メタデータの JSON（`document()`）。設定したときだけ出る。

```json
"credential_request_encryption": {
  "jwks": { "keys": [ { "kty": "EC", "crv": "P-256", "x": "...", "y": "...", "use": "enc", "alg": "ECDH-ES", "kid": "..." } ] },
  "enc_values_supported": ["A128GCM", "A256GCM"],
  "encryption_required": false
},
"credential_response_encryption": {
  "alg_values_supported": ["ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A256KW", "RSA-OAEP-256"],
  "enc_values_supported": ["A128GCM", "A256GCM"],
  "encryption_required": false
}
```

- `jwks.keys` は `DecryptionKey::public_jwk()` を `keys()` の順に並べたもの。kid のない鍵は載せない。`keys()` が空なら `"keys": []` で出す（`tracing::warn!`）。
- 並びは、ほかのメンバーの後、`credential_configurations_supported` の前に置く。既存のメンバーの順序は変えない。

### 振る舞い

要求の受け取り（Credential と Deferred Credential で共通）:

1. `Content-Type` のメディアタイプで分ける（パラメーターは無視、大文字小文字は区別しない）。
   - `application/json`: 平文。`credential_request_encryption.required` が true なら 400 `invalid_encryption_parameters`。
   - `application/jwt`: 暗号化。`credential_request_encryption` を設定していなければ 400 `invalid_credential_request`。
   - それ以外: 400 `invalid_credential_request`（今までどおり）。
2. 暗号化のとき: 本文を UTF-8 として読み（失敗は `invalid_encryption_parameters`）、`jwe::peek_header` で読む。ヘッダーに `kid` がない、`enc` が `enc_values` にない、`zip` か `crit` がある、のどれでも 400 `invalid_encryption_parameters`。`keys()` の失敗は 500。`jwe::decrypt_with_any(jwe, &keys, &enc_values)` の失敗は 400 `invalid_encryption_parameters`。平文を今の `parse` / `parse_deferred` に渡す。
3. `credential_response_encryption` の検査（`parse` が今 `invalid_encryption_parameters` で拒否している箇所を置き換える）。
   - 値がオブジェクトでない、`jwk` がオブジェクトでない、`enc` が文字列でない: 400 `invalid_encryption_parameters`。
   - `credential_response_encryption` を設定していない、要求が平文だった、`zip` がある: 400 `invalid_encryption_parameters`。
   - `EncryptionKey::from_jwk(jwk, None)` が失敗する（`alg` がないものを含む）、その alg が `alg_values` にない、`enc` が `enc_values` にない: 400 `invalid_encryption_parameters`。
   - ほかの未知のメンバーは無視する。
   - `credential_response_encryption` がなく、`ResponseEncryption.required` が true: 400 `invalid_encryption_parameters`。
   - この検査は証明（proof）の検証より前に行う。
4. 応答: 成功（Credential の 200、Credential の 202、Deferred の 200、Deferred の 202）で受信者の鍵があれば、今までの JSON 本文を `jwe::encrypt(本文, key, enc, &EncryptOptions::default())` で暗号化し、`Content-Type: application/jwt` で返す。`Cache-Control: no-store` は今までどおり。暗号化の失敗（鍵は検査ずみなので内部の不具合）は 500。
5. エラー応答（400、401、500）は暗号化しない（OpenID4VCI §8.3.1.2）。
6. Deferred: 最初の Credential Request の `credential_response_encryption` は保存しない。Deferred Credential Request にあればそれで暗号化し、なければ暗号化しない（§9.1）。そのため `IssuanceStore` は変えない。
7. Notification は今までどおり `application/json` だけを受け付ける。

要求の型（`crates/vci/src/credential/request.rs`、crate 内）。手順 3 の形の検査は `parse` / `parse_deferred` で、設定との照合はエンドポイントで行う:

```rust
/// 受信者の鍵と enc。形と JWK の検査は済んでいる。
#[derive(Debug, Clone)]
pub(crate) struct ResponseEncryptionParams {
    pub(crate) key: EncryptionKey,                 // EncryptionKey::from_jwk(jwk, None) の結果
    pub(crate) enc: ContentEncryptionAlgorithm,    // 知らない値は invalid_encryption_parameters
}

#[derive(Debug)]
pub(crate) struct CredentialRequest {
    pub(crate) selector: Selector,
    pub(crate) proofs: Option<Value>,
    /// credential_response_encryption があればその値（追加）。
    pub(crate) response_encryption: Option<ResponseEncryptionParams>,
}

/// Deferred Credential Request（新規。今は transaction_id の String を返している）。
#[derive(Debug)]
pub(crate) struct DeferredCredentialRequest {
    pub(crate) transaction_id: String,
    pub(crate) response_encryption: Option<ResponseEncryptionParams>,
}

pub(crate) fn parse(body: &[u8]) -> Result<CredentialRequest, ErrorCode>;                   // 変えない（中身だけ）
pub(crate) fn parse_deferred(body: &[u8]) -> Result<DeferredCredentialRequest, ErrorCode>;  // String から変える
```

- `parse` と `parse_deferred` から、`credential_response_encryption` を `invalid_encryption_parameters` で拒否している今の処理（`request.rs:46`、`:101`）を外し、上の形の検査に置き換える。
- 呼び出し側 `crates/vci/src/credential/endpoint.rs:466`（`request::parse`）と `crates/vci/src/credential/deferred.rs:37`（`request::parse_deferred`、`is_id` の検査は `transaction_id` に対して行う）を直す。
- 設定との照合は `crates/vci/src/encryption.rs` の crate 内の関数 1 つにまとめる:

  ```rust
  /// 手順 3 のうち設定に依る規則。Ok(None) は平文で返す。
  pub(crate) fn response_encryption(
      requested: Option<ResponseEncryptionParams>,
      settings: Option<&ResponseEncryption>,
      request_was_encrypted: bool,
  ) -> Result<Option<ResponseEncryptionParams>, ErrorCode>;
  ```

### エラー

| 状況 | 返すもの | 呼び出し側の扱い |
|---|---|---|
| 暗号化の条件を満たさない、復号できない、応答の鍵や enc が不正 | 400 `{"error":"invalid_encryption_parameters"}` | Wallet が要求を直す |
| 暗号化を設定していないのに `application/jwt` | 400 `invalid_credential_request` | 同上 |
| `keys()` の失敗、応答の暗号化の失敗 | 500（本文なし、今の内部エラーと同じ） | 運用者がログを見る |
| メタデータの `document()` の失敗 | 500、`no-store` | 同上 |
| 応答の暗号化を要求の暗号化なしで設定、値が空 | `MetadataError`（build の失敗） | 組み込み側が設定を直す |

### 設定

ビルダーで渡す（`RequestEncryption`、`ResponseEncryption` の既定値は上の公開インターフェースのとおり）。サーバーの設定ファイルは VCI を持たないので足さない。

### 受け入れ条件

- 暗号化を設定しないメタデータの `serde_json::to_value` と `document()` は、今の JSON と同じ（既存テストが通る）。
- `credential_request_encryption` を設定したメタデータの `document()` に、`StaticDecryptionKeys` の鍵の公開 JWK が `use: "enc"`、`alg`、`kid` つきで並び、秘密のパラメーター（`d`）が出ない。
- `ResponseEncryption` だけを設定した build は `ResponseEncryptionWithoutRequestEncryption`。`enc_values([])` は `EmptyEncryptionValues("enc_values")`。
- `application/jwt` の要求をメタデータの鍵で暗号化して送ると、平文の要求と同じ Credential が発行される。
- その要求に `credential_response_encryption`（`ECDH-ES` の P-256 JWK、`A256GCM`）があると、200 の本文は `application/jwt` の JWE で、Wallet の秘密鍵で復号すると今までの JSON（`credentials` を持つ）になる。202 も同じく `transaction_id` を持つ JSON になる。
- `RSA-OAEP-256` の JWK を渡したときも同じく復号できる。
- 平文の要求に `credential_response_encryption` があると 400 `invalid_encryption_parameters`。
- `RequestEncryption.required(true)` で平文の要求は 400 `invalid_encryption_parameters`。`ResponseEncryption.required(true)` で `credential_response_encryption` のない要求は 400 `invalid_encryption_parameters`。
- `kid` のない JWE、メタデータにない `kid`、`enc_values` にない enc、別の鍵で暗号化した JWE、`zip` を持つ JWE、`jwk` に `alg` のない `credential_response_encryption`、`zip` を持つ `credential_response_encryption` は、どれも 400 `invalid_encryption_parameters`。
- 暗号化を設定していない発行者に `application/jwt` を送ると 400 `invalid_credential_request`。
- 証明が不正な暗号化した要求は 400 `invalid_proof`（平文）で、本文は暗号化されない。
- Deferred: 最初の要求で `credential_response_encryption` を渡し、Deferred の要求で渡さないと、Deferred の応答は平文。Deferred の要求で別の鍵を渡すと、その鍵で暗号化される。
- Notification に `application/jwt` を送ると今までどおり 400 `invalid_notification_request`。
- `DecryptionKeySource::keys()` が失敗すると、メタデータと暗号化した要求は 500 になり、平文の要求（required でないとき）は影響を受けない。

### 実装メモ

- 既存の `is_json`（`credential/request.rs:32`）を、メディアタイプを返す関数に置き換える。
- テストの Wallet 側の暗号化と復号は `komainu-jose::jwe` を使う。

## 発行者鍵ストア

### 公開インターフェース

```rust
// crates/domain/src/credential_key/key.rs
pub enum CredentialKeyUsage {
    Mdoc,              // "mdoc"
    SdJwtVc,           // "sd-jwt-vc"
    RequestEncryption, // "request-encryption"（新規）
}
impl CredentialKeyUsage {
    /// 証明書を持つ用途か（RequestEncryption だけ false）。
    pub fn has_certificate(&self) -> bool;
}
```

- `CredentialSigningKey::new` は、`RequestEncryption` で `certificate` が `Some` なら `DomainError` にする。
- `CredentialSigningKey::status` は、`RequestEncryption` なら常に `Active` を返す。
- `select_current` は今までどおり用途で絞る（`RequestEncryption` を渡した場合の結果は使わない）。
- `algorithm` 列は `ES256` のまま（`CHECK (algorithm = 'ES256')` を変えない。「P-256 の鍵」の意味で使う）。JWE の alg は用途から `ECDH-ES` に決まり、保存しない。表示は今のまま `algorithm` を出さない（既存の CLI の `list` の行、JSON の `CredentialKeySummary`、監査の詳細はどれも `algorithm` を持たず `usage` を出している）ので、`request-encryption` の鍵にも alg の表示は足さない。`ECDH-ES` は `usage` から分かることを `docs/` に書く（T8）。

```rust
// crates/application/src/credential_key/mod.rs
impl CredentialKeyService {
    /// request-encryption の鍵を作る。証明書は要らず、すぐ使われる。kid（JWK Thumbprint）を返す。
    /// 監査 CredentialKeyCreated（usage: "request-encryption"）。
    pub async fn create_request_encryption_key(&self, actor: AuditActor) -> Result<String, CredentialKeyError>;
    /// request-encryption の鍵をすべて、作った日時の新しい順に返す。alg は ECDH-ES、kid は保存した kid。
    /// 60 秒キャッシュし（current と同じ CACHE_TTL）、create と revoke でキャッシュを消す。
    pub async fn decryption_keys(&self) -> Result<Vec<DecryptionKey>, CredentialKeyError>;
}
```

キャッシュの形: 既存の `Slot { keys: HashMap<CredentialKeyUsage, Loaded>, generation }`（`Loaded` は署名鍵と証明書の連鎖）とは別の欄を同じ `Slot` に足し、`generation` と消し方を共有する。`HashMap` の値を enum にはしない（`current` の型を変えないため）。

```rust
#[derive(Default)]
struct Slot {
    keys: HashMap<CredentialKeyUsage, Loaded>,
    /// request-encryption の鍵（追加）。
    decryption: Option<LoadedDecryption>,
    generation: u64,
}
#[derive(Clone)]
struct LoadedDecryption {
    loaded_at: OffsetDateTime,
    keys: Vec<DecryptionKey>,
}
```

- 読み込み: `uow.credential_signing_keys().list()` から `usage == RequestEncryption` の行を `created_at` の新しい順に取り、`self.sealer.open(row.sealed_private_key(), &aad(kid))?` で開き、`DecryptionKey::from_pkcs8_der(&der, KeyManagementAlgorithm::EcdhEs)?.with_kid(Kid::new(kid))`（[jose-jwe.md](jose-jwe.md) の公開インターフェースにある）にする。保存は `current` と同じく `generation` が変わっていないときだけ。
- 期限: `loaded_at + CACHE_TTL` を過ぎたら読み直す（証明書がないので `not_after` は使わない）。
- `create_request_encryption_key` と `revoke` は既存の `clear_cache`（`keys` を空にし `generation` を進める）で `decryption` も `None` にする。

既存のメソッドの変更:

- `create(RequestEncryption, ..)` は `Err(CredentialKeyError::UnsupportedUsage(RequestEncryption))`。
- `attach_certificate` の対象が `RequestEncryption` の鍵なら `Err(CredentialKeyError::CertificateNotUsed)`。
- `current(RequestEncryption)` は `Err(CredentialKeyError::UnsupportedUsage(RequestEncryption))`。
- `list` は `RequestEncryption` の鍵も返す（`status: active`、証明書の欄は `None`）。
- `revoke` は用途を問わず消す。

`CredentialKeyError` に足す:

```rust
#[error("{0} is not supported by this operation")]
UnsupportedUsage(CredentialKeyUsage),
#[error("this key does not use a certificate")]
CertificateNotUsed,
```

ファサード（`crates/komainu/src/request_decryption.rs`、新規。`StoreCredentialSigner` と同じ feature で公開する）:

```rust
/// 発行者鍵ストアの request-encryption 鍵を、VCI の DecryptionKeySource として使う。
#[derive(Clone)]
pub struct StoreRequestDecryptionKeys { service: CredentialKeyService }
impl StoreRequestDecryptionKeys {
    pub fn new(service: CredentialKeyService) -> Self;
}
impl komainu_vci::DecryptionKeySource for StoreRequestDecryptionKeys {
    // service.decryption_keys() を呼び、CredentialKeyError を DecryptionKeyError::Unavailable(e.to_string()) にする。
}
```

CLI（`crates/server/src/cli/credential_key.rs`）:

- `--usage` に `request-encryption` を足す。
- `Create` の `subject: String`（`#[arg(long)]`、`credential_key.rs:38`）を `subject: Option<String>` に変え、用途ごとに `run` の中で検査する（clap では用途に依る必須を書けないため）。
  - `request-encryption` で `--subject` あり: 終了コード 2、stderr `error: --subject is not used with request-encryption`。
  - `mdoc` か `sd-jwt-vc` で `--subject` なし: 終了コード 2、stderr `error: --subject is required for mdoc`（`sd-jwt-vc` なら `for sd-jwt-vc`）。今は clap が必須を検査しているので、このメッセージの変化を CHANGELOG に書く。
- `create --usage request-encryption` の出力（CSR は出さない）:
  - text: 既存の `create` と同じ形の 1 行 `kid: <kid>`（例 `kid: 3x8pX…`）。
  - json: `{"kid":"<kid>"}`（既存の `{"kid":..,"csr":..}` から `csr` を除いた形）。
- `list` の行は既存の `line` の「証明書なし」の形 `<kid>  request-encryption  active  created=<rfc3339>`。
- `revoke` は既存どおり `revoked <kid>`。
- 終了コード（既存の `exit` 関数に足す）:

| エラー | 終了コード | stderr |
|---|---|---|
| `TrustAnchorsNotConfigured`、`InvalidSubject`、`CertificateKeyMismatch`、`CertificateRejected`（既存） | 2 | `error: <Display>` |
| `UnsupportedUsage`（新規。CLI からは通常起きないが API の誤用として） | 2 | `error: request-encryption is not supported by this operation` |
| `CertificateNotUsed`（新規。`attach-certificate` に `request-encryption` の鍵） | 2 | `error: this key does not use a certificate` |
| `NotFound`（既存） | 3 | `error: credential signing key not found` |
| ほか（`Store`、`Crypto`、`NoActiveKey`） | 1 | `error: <Display>` |

### データ

`crates/adapter-postgres/migrations/0021_credential_key_request_encryption.sql`（T3 が作る。`crates/adapter-postgres/src/lib.rs` に `Migration::new(21, Cow::Borrowed("credential_key_request_encryption"), ..)` を足す）:

```sql
ALTER TABLE credential_signing_keys DROP CONSTRAINT <usage の CHECK の名前>;
ALTER TABLE credential_signing_keys ADD CONSTRAINT credential_signing_keys_usage_check
    CHECK (usage IN ('mdoc', 'sd-jwt-vc', 'request-encryption'));
ALTER TABLE credential_signing_keys ADD CONSTRAINT credential_signing_keys_request_encryption_no_cert
    CHECK (usage <> 'request-encryption' OR (certificate_chain IS NULL AND not_before IS NULL AND not_after IS NULL));
```

`0020_credential_signing_keys.sql` の `usage` の `CHECK` は無名なので、PostgreSQL の既定名 `credential_signing_keys_usage_check` になっている。1 行目の `<usage の CHECK の名前>` はこの名前にする。

### 振る舞い

鍵の交換は手で行う。新しい鍵を作ると、新旧の 2 本が `jwks` に載る（Wallet はどちらでも暗号化できる）。メタデータの `Cache-Control: max-age=3600` と鍵のキャッシュ 60 秒が過ぎてから、古い鍵を `revoke` する。この手順を `docs/` に書く（T8）。

### 受け入れ条件

- `create_request_encryption_key` の後、`decryption_keys()` がその鍵を返し、`list` に `request-encryption`・`active` で出る。監査に `credential_key.created` が残る。
- 2 本作ると `decryption_keys()` は新しい順に 2 本を返す。1 本を `revoke` すると 1 本になる（キャッシュがあっても `revoke` の直後に反映される）。
- `create(RequestEncryption, ..)`、`current(RequestEncryption)` は `UnsupportedUsage`。`attach_certificate` は `CertificateNotUsed`。
- `decryption_keys()` の鍵で `jwe::decrypt` でき、`public_jwk()` の `kid` が `list` の kid と一致する。
- PostgreSQL で、`request-encryption` の行に証明書を入れる `UPDATE` は制約で失敗する。
- ファサード: `StoreRequestDecryptionKeys` を `RequestEncryption::new` に渡したメタデータの `jwks` に、CLI で作った鍵が載る。
- CLI: `create --usage request-encryption --subject CN=x` は終了コード 2 で `error: --subject is not used with request-encryption`。`--subject` なしなら `kid: <kid>` を出して終了コード 0。`create --usage mdoc` を `--subject` なしで呼ぶと終了コード 2 で `error: --subject is required for mdoc`。`attach-certificate` に `request-encryption` の kid を渡すと終了コード 2 で `error: this key does not use a certificate`。
- 既存の `crates/server/tests/credential_key.rs` のうち `--subject` なしを clap のエラーとして確かめるテストがあれば、新しいメッセージに合わせて直す。
