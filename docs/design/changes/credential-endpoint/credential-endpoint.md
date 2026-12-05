# Credential Issuer 側: `komainu-resource-server` の変更と `CredentialEndpoint`

[README](README.md) の F-7〜F-14、N-1〜N-4 を実現する。

## 1. `komainu-resource-server` の変更

### 1.1 `VerifiedToken`（`crates/resource-server/src/verifier.rs`）

```rust
pub struct VerifiedToken {
    // 既存のフィールドは変えない。
    /// The `authorization_details` of the token (RFC 9396), in the order the authorization
    /// server gave them. Empty when the token has none.
    pub authorization_details: Vec<serde_json::Map<String, serde_json::Value>>,
}

impl VerifiedToken {
    /// Sets the authorization details.
    pub fn with_authorization_details(
        mut self,
        details: Vec<serde_json::Map<String, serde_json::Value>>,
    ) -> Self;
}
```

- `VerifiedToken::new` は `authorization_details` を空にする。`serde_json` は root の依存にすでにある。
- 型の中身（`type` があるかなど）は検査しない。形（オブジェクトの配列）だけを検査する。

### 1.2 JWT（`crates/resource-server/src/jwt/claims.rs`）と Introspection（`crates/resource-server/src/introspection/response.rs`）

`AccessTokenClaims` に `cnf` と同じく「ない」と「`null`」を区別する `authorization_details: Option<Value>` を足す。Introspection では `members.get("authorization_details")` を読む。どちらも次の規則で `to_verified` に入れる。

| 値 | 結果 |
|---|---|
| ない | 空の `Vec` |
| オブジェクトだけの配列（空の配列を含む） | その順の `Vec` |
| 配列でない（`null` を含む） | `to_verified` が `None`（トークンを拒否、401 `invalid_token`） |
| 配列だが、オブジェクトでない要素を 1 つでも含む | `to_verified` が `None`（要素を捨てずに、トークン全体を拒否） |

### 1.3 テスト

`crates/resource-server` の既存のテスト（`tests/` の JWT とIntrospection の結合テスト、またはモジュール内のユニットテストのうち、既存の `cnf` のテストがある場所）に、JWT と Introspection のそれぞれで上の 4 通り（配列、ない、配列でない、オブジェクトでない要素）を足す。

## 2. メタデータの `batch_credential_issuance`

### 2.1 API（`crates/vci/src/metadata.rs`、`crates/vci/src/error.rs`）

```rust
impl CredentialIssuerMetadataBuilder {
    /// Declares batch issuance (OID4VCI 1.0 section 12.2.4): a Credential Request may carry up
    /// to `batch_size` proofs. Must be 2 or more.
    pub fn batch_size(mut self, batch_size: u32) -> Self;
}

impl CredentialIssuerMetadata {
    /// `batch_credential_issuance.batch_size`, if declared.
    pub fn batch_size(&self) -> Option<u32>;
}

pub enum MetadataError {
    // 既存のバリアントは変えない（#[non_exhaustive]）。
    /// `batch_size` is less than 2.
    #[error("batch_size must be 2 or more")]
    InvalidBatchSize,
}
```

### 2.2 JSON

`CredentialIssuerMetadata` に `#[serde(skip_serializing_if = "Option::is_none")] batch_credential_issuance: Option<BatchCredentialIssuance>` を `nonce_endpoint` と `display` の間に置く。`BatchCredentialIssuance { batch_size: u32 }` は crate 内部の型。

```json
{"credential_issuer":"https://issuer.example","credential_endpoint":"https://issuer.example/credential","nonce_endpoint":"https://issuer.example/nonce","batch_credential_issuance":{"batch_size":5},"credential_configurations_supported":{...}}
```

### 2.3 テスト（`crates/vci/tests/metadata.rs`）

- `batch_size(5)` で上の位置に出る（`nonce_endpoint` があるとき、ないとき）。
- `batch_size(1)`、`batch_size(0)` で `build()` が `Err(MetadataError::InvalidBatchSize)`。
- 呼ばなければ `batch_credential_issuance` が出ず、`batch_size()` が `None`。

## 3. `CredentialEndpoint`

ここから下はすべて feature `credential-endpoint` の中にある。公開項目に `#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]` を付ける。

### 3.1 公開インターフェース

モジュール構成: `crates/vci/src/credential/mod.rs`（再エクスポート）、`signer.rs`（T3）、`data.rs`、`request.rs`（crate 内部、要求の解析）、`endpoint.rs`。`lib.rs` は `#[cfg(feature = "credential-endpoint")] mod credential;` と、下の型の再エクスポート、`pub use komainu_resource_server::BoxFuture;` を持つ。

#### 署名（`signer.rs`、T3）

```rust
/// Signs SD-JWT VC issuer-signed JWTs.
pub trait CredentialSigner: Send + Sync + 'static {
    /// The JWS `alg` (for example `ES256`). Checked against the configurations at build time.
    fn algorithm(&self) -> &str;

    /// Signs `payload` (the JWT claims as JSON) and returns a compact JWS whose header has
    /// `typ: dc+sd-jwt` and this signer's `alg`.
    ///
    /// # Errors
    ///
    /// [`SignerError`] when signing failed. Its `Display` is logged.
    fn sign<'a>(&'a self, payload: &'a [u8]) -> BoxFuture<'a, Result<String, SignerError>>;
}

/// Signs with a key in memory.
pub struct KeySigner { /* SigningKey, Option<CertificateChain> */ }

impl KeySigner {
    pub fn new(key: SigningKey) -> Self;
    /// Puts `x5c` in the header.
    pub fn with_x5c(self, chain: CertificateChain) -> Self;
}

impl CredentialSigner for KeySigner { /* algorithm = key.algorithm() の JOSE 名 */ }

/// A signing failure.
#[derive(Debug, thiserror::Error)]
#[error("credential signing failed: {0}")]
pub struct SignerError(#[source] Box<dyn std::error::Error + Send + Sync>);

impl SignerError {
    pub fn new(source: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self;
}
```

- `KeySigner::sign` は `komainu_jose::jws::sign(payload, &key, &SignOptions::new().typ("dc+sd-jwt"))`（`x5c` を指定したときは `.x5c(chain.clone())` も）で作る。`kid` は鍵が持っていれば `jws::sign` が入れる。`algorithm()` は `key.algorithm()` の JOSE の名前。
- `SigningKey`、`CertificateChain`（`komainu_jose::x5c`）は `komainu_jose` のもの。`komainu-vci` から `pub use` する（利用者が `komainu-jose` を直接依存しなくて済むように）。

#### クレームの出どころ（`data.rs`）

```rust
/// Supplies the claims of a Credential.
pub trait CredentialDataSource: Send + Sync + 'static {
    /// Called once per Credential Request, after the access token and the proofs are checked.
    ///
    /// # Errors
    ///
    /// [`CredentialDataError::Denied`] makes the response `400 credential_request_denied`,
    /// [`CredentialDataError::Unavailable`] `500`.
    fn credential_data<'a>(
        &'a self,
        request: &'a CredentialDataRequest<'a>,
    ) -> BoxFuture<'a, Result<CredentialData, CredentialDataError>>;
}

#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct CredentialDataRequest<'a> {
    /// The configuration being issued.
    pub credential_configuration_id: &'a str,
    /// `credential_identifier` of the request, when it used one.
    pub credential_identifier: Option<&'a str>,
    /// The verified access token (subject, client, scopes, authorization_details).
    pub token: &'a VerifiedToken,
}

impl<'a> CredentialDataRequest<'a> {
    /// For unit tests of an implementation.
    pub fn new(credential_configuration_id: &'a str, credential_identifier: Option<&'a str>,
               token: &'a VerifiedToken) -> Self;
}

/// The claims and options of the Credentials to issue. Used for every Credential of a batch.
#[derive(Debug, Clone)]
pub struct CredentialData { /* claims, disclosable, subject, expires_at, not_before, status */ }

impl CredentialData {
    /// The claims. Must not have `vct`, `vct#integrity`, `aka_vcts`, `iss`, `sub`, `iat`,
    /// `nbf`, `exp`, `cnf` or `status` at the top level (the endpoint or the setters below set
    /// them); a Credential with one of them fails with `500`.
    pub fn new(claims: serde_json::Map<String, serde_json::Value>) -> Self;
    /// Makes the claim at a JSON Pointer (RFC 6901, for example `/family_name`) selectively
    /// disclosable, as `SdJwtVcBuilder::disclosable`.
    pub fn disclosable(self, pointer: impl Into<String>) -> Self;
    pub fn subject(self, sub: impl Into<String>) -> Self;
    pub fn expires_at(self, at: OffsetDateTime) -> Self;
    pub fn not_before(self, at: OffsetDateTime) -> Self;
    /// The `status` claim as it is (for example a Token Status List reference).
    pub fn status(self, status: serde_json::Map<String, serde_json::Value>) -> Self;
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CredentialDataError {
    /// The issuer refuses to issue (`credential_request_denied`).
    #[error("the credential request was denied")]
    Denied,
    /// The data could not be read. `Display` is logged; it must not contain personal data.
    #[error("credential data unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}
```

`CredentialData` は `disclosable` の JSON Pointer を順に保存しておき、組み立て時に `SdJwtVcBuilder::disclosable` にそのまま渡す。

#### エンドポイント（`endpoint.rs`）

```rust
/// The Credential Endpoint (OID4VCI 1.0 section 8), immediate issuance of `dc+sd-jwt` only.
#[derive(Clone)]
pub struct CredentialEndpoint { /* Arc<内部状態> */ }

impl CredentialEndpoint {
    pub fn builder(
        metadata: &CredentialIssuerMetadata,
        nonces: NonceIssuer,
        signer: Arc<dyn CredentialSigner>,
        data: Arc<dyn CredentialDataSource>,
    ) -> CredentialEndpointBuilder;

    /// A router answering `POST` at the path of `metadata.credential_endpoint()`, behind
    /// `bearer` (which checks the access token).
    pub fn router<S>(&self, bearer: BearerLayer) -> Router<S>
    where S: Clone + Send + Sync + 'static;
}

pub struct CredentialEndpointBuilder { .. }

impl CredentialEndpointBuilder {
    /// Default `SystemClock`.
    pub fn clock(self, clock: Arc<dyn Clock>) -> Self;
    /// Passed to `ProofVerifier::iat_leeway`.
    pub fn iat_leeway(self, leeway: Duration) -> Self;
    pub fn build(self) -> Result<CredentialEndpoint, CredentialEndpointError>;
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CredentialEndpointError {
    /// A configuration has a format this endpoint cannot issue (`mso_mdoc`). Holds its id.
    #[error("credential configuration {0:?} has a format this endpoint cannot issue")]
    UnsupportedFormat(String),
    /// The signer's algorithm is not in a configuration's
    /// `credential_signing_alg_values_supported`. Holds the configuration id.
    #[error("the signer's algorithm is not supported by credential configuration {0:?}")]
    SigningAlgorithmNotSupported(String),
}
```

- `Clock`、`SystemClock`、`BearerLayer` は `komainu_resource_server` のもの。`Clock`・`SystemClock`・`BearerLayer`・`VerifiedToken` を `komainu-vci` から再エクスポートする。
- `router` のパスは `NonceIssuer::router` と同じく、メタデータの URL のパス部分を使う。`POST` 以外は 405（axum の既定）。`BearerLayer` はこのルートだけに掛ける（`route_layer`）。
- build の検査: すべての構成について、`mso_mdoc` なら `UnsupportedFormat`。`credential_signing_algs` が指定されていて `CredentialSigningAlg::jose(signer.algorithm())` を含まなければ `SigningAlgorithmNotSupported`（指定がなければ通す）。構成の順で最初の誤りを返す。
- 内部で `ProofVerifier::new(metadata, nonces)` を作る（`iat_leeway` を渡す）。メタデータから、構成ごとの `vct`、`scope`、`key_binding` の有無と、`credential_issuer`、`batch_size` を写し取る（足りない `pub(crate)` のアクセサーは `configuration.rs` に足す）。

### 3.2 処理の順序

`BearerLayer` がトークンを検証し（失敗は 401、`BearerLayer` の応答）、ハンドラーが `Authenticated` を受け取ってから次の順に検査する。最初に当たったもので応答する。

1. `Content-Type` が `application/json`（パラメーターは無視、大文字小文字を区別しない）でなければ `invalid_credential_request`。`application/jwt`（暗号化した要求）もこれに当たる。
2. 本文が 65536 バイトを超えたら `invalid_credential_request`（`axum::body::to_bytes` に上限を渡し、超えたら読むのをやめる）。
3. JSON のオブジェクトでなければ `invalid_credential_request`。
4. `credential_response_encryption` があれば `invalid_encryption_parameters`。
5. `credential_identifier` と `credential_configuration_id` がちょうど一方だけあり、それが空でない文字列でなければ `invalid_credential_request`。
6. 構成を決める（§3.4）。
7. proof を検査する（§3.4）。
8. `CredentialDataSource::credential_data` を 1 回呼ぶ。
9. 鍵ごと（鍵の束縛がなければ 1 つ）に Credential を組み立てて署名する（§3.6）。
10. 200 を返す。

`proofs` 以外の未知のメンバー（`proof` を含む）は無視する。

### 3.3 HTTP API

要求:

```http
POST /credential HTTP/1.1
Authorization: DPoP <AT>   (または Bearer)
DPoP: <DPoP proof>         (DPoP のとき)
Content-Type: application/json

{"credential_identifier":"identity-1","proofs":{"jwt":["<proof JWT>","<proof JWT>"]}}
```

または `{"credential_configuration_id":"identity_sd_jwt","proofs":{"jwt":["..."]}}`。

成功（200）:

```http
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-store

{"credentials":[{"credential":"<SD-JWT VC>"},{"credential":"<SD-JWT VC>"}]}
```

`credential` は `SdJwt::to_compact_string()`（末尾の `~` を含む、KB-JWT なし）。

### 3.4 構成と認可、proof

構成の決め方:

- `credential_identifier` のとき: `token.authorization_details` のうち `type == "openid_credential"`、`credential_configuration_id` が文字列、`credential_identifiers` が文字列の配列の要素を順に見て、配列に識別子を含む最初の要素の `credential_configuration_id` を使う。見つからなければ `unknown_credential_identifier`。見つかった ID がメタデータにない構成なら `unknown_credential_identifier`。
- `credential_configuration_id` のとき:
  1. メタデータにない → `unknown_credential_configuration`。
  2. トークンの `authorization_details` に、その ID の `openid_credential` 要素がある → `invalid_credential_request`（§8.2: `authorization_details` で許されたときは `credential_identifier` を使う）。
  3. 構成に `scope` がない → `invalid_credential_request`（README §2.2 の逸脱）。
  4. `Authenticated::require_scopes(&[scope])` が失敗 → その `BearerRejection` の応答（403 `insufficient_scope` と `WWW-Authenticate`）に `Cache-Control: no-store` を足して返す。

proof:

| 状況 | 結果 |
|---|---|
| `proofs` がオブジェクトでない、キーがちょうど 1 つでない、値が配列でない、配列が空、要素が文字列でない | `invalid_credential_request` |
| キーが `jwt` でない（`di_vp`、`attestation` など） | `invalid_credential_request` |
| 配列の長さが上限（`batch_size`、未宣言なら 1）を超える | `invalid_credential_request` |
| 構成に `key_binding` があり `proofs` がない | `invalid_proof` |
| 構成に `key_binding` がなく `proofs` がある（`proofs` の形を見る前に判定し、`ProofVerifier` は呼ばない） | `invalid_credential_request` |
| 各 proof を `ProofVerifier::verify(config_id, jwt, &ProofContext::client(&token.client_id), now)` で検証し、最初の `Err` | その `ProofError::error_code()`（`invalid_proof`、`invalid_nonce` など） |
| 2 つ以上の proof の鍵の JWK Thumbprint（RFC 7638）が同じ | `invalid_proof` |

判定の順は: 構成の `key_binding` の有無と `proofs` の有無（表の 4・5 行目）→ `proofs` の形（1・2 行目）→ 長さ（3 行目）→ 各 proof の検証（6 行目）→ 鍵の重複（7 行目）。proof は配列の順に検証し、最初の誤りで止める。Thumbprint は `VerifyingKey::jwk_thumbprint()` で比べる。

### 3.5 エラー

400 の本文は `{"error":"<code>"}` だけ（`error_description` は付けない）。すべて `Content-Type: application/json`、`Cache-Control: no-store`。

| 状態 | `error` | 状況 |
|---|---|---|
| 401 | （`BearerLayer` の応答） | トークンがない・無効・DPoP の誤り |
| 400 | `invalid_credential_request` | §3.2 の 1〜3、5、§3.4 の該当行 |
| 400 | `invalid_encryption_parameters` | `credential_response_encryption` がある |
| 400 | `unknown_credential_configuration` | 未知の `credential_configuration_id` |
| 400 | `unknown_credential_identifier` | トークンにない `credential_identifier` |
| 400 | `invalid_proof` / `invalid_nonce` | §3.4 |
| 400 | `credential_request_denied` | `CredentialDataError::Denied` |
| 403 | `insufficient_scope`（`WWW-Authenticate`） | `scope` が足りない |
| 500 | 本文なし | `CredentialDataError::Unavailable`、`SignerError`、SD-JWT の組み立ての失敗、署名の結果を `attach` できない |

500 のときは `tracing::error!` で、エラーの `Display` だけを出す（N-4。要求、クレーム、Credential、トークンは出さない）。

### 3.6 Credential の組み立て

各鍵（`VerifiedProof::key()`。束縛がなければ鍵なしで 1 回）について:

```
SdJwtVcBuilder::new(vct, Value::Object(data.claims.clone()))   // 鍵ごとに複製する
  .issuer(credential_issuer)
  .issued_at(now)
  .holder_key(key)            // 鍵があるとき
  .subject(..)                // data にあるとき
  .expires_at(..) .not_before(..) .status(..)   // data にあるとき
  .disclosable(..)            // data の順に
  .build()                    // Err → 500
→ unsigned.payload() を signer.sign → unsigned.attach(jws)（Err → 500）→ to_compact_string()
```

- `now` は `clock` の現在時刻を秒に切り捨てたもの。1 つの要求の中では同じ `now` を使う。
- Disclosure の salt は `SdJwtVcBuilder` が Credential ごとに作るので、batch の Credential は互いに違う salt になる。
- `data.claims` の最上位に `SdJwtVcBuilder` が自分で設定するクレーム（`vct`、`vct#integrity`、`aka_vcts`、`iss`、`sub`、`iat`、`nbf`、`exp`、`cnf`、`status`）があると、`build()` が `SdJwtError::VcClaimConflict` を返すので 500 にする（ログはクレーム名だけ）。`CredentialData::new` の rustdoc にこの一覧を書く。

### 3.7 受け入れ条件

`crates/vci/tests/credential.rs`（`required-features = ["credential-endpoint"]`）。アクセストークンはテスト用の `TokenVerifier`（固定の文字列 → 固定の `VerifiedToken`）で、`BearerLayer` は Bearer を受け付ける設定にする。DPoP は `komainu-resource-server` 側のテストに任せる。

- F-9: `scope` で 200、`credentials` が 1 つ。VC を `komainu_sd_jwt` で検証・解析して、`vct`、`iss`、`iat`、`cnf.jwk`（proof の鍵）、ヘッダーの `typ: dc+sd-jwt` と `kid` を確かめる。Disclosure に `disclosable` のクレームがある。
- F-10: `credential_identifier` で 200。`CredentialDataSource` に識別子と構成 ID が渡る。
- F-11: `batch_size(3)` で proof 3 つ → 3 つの Credential、それぞれの `cnf.jwk` が proof の鍵、salt がすべて違う、port の呼び出しが 1 回。proof 4 つ → `invalid_credential_request`。`batch_size` 未宣言で proof 2 つ → `invalid_credential_request`。同じ鍵 2 つ → `invalid_proof`。
- F-12: §3.5 の各行（401 を除く）を 1 つずつ。`Content-Type: text/plain`、65537 バイトの本文、JSON の配列、`credential_response_encryption`、両方・どちらもなし、未知の構成、未知の識別子、トークンの `authorization_details` にある構成を `credential_configuration_id` で、`scope` のない構成を `credential_configuration_id` で、`scope` 不足（403 と `WWW-Authenticate`）、`proofs` の形の誤り（`proof` だけ、`di_vp`、空の配列）、`invalid_nonce`、`Denied`、`Unavailable`（500）、署名器のエラー（500）。
- F-13: `key_binding` のない構成で `proofs` なし → `cnf` のない Credential。`proofs` あり → `invalid_credential_request`。
- F-14: `mso_mdoc` の構成を含むメタデータで `build()` が `UnsupportedFormat`。`ES384` の構成と `ES256` の署名器で `SigningAlgorithmNotSupported`。
- N-2: 200、400、403、500 の応答に `Cache-Control: no-store`。
- 401: トークンなしで 401（`BearerLayer` が働いている）。
- `GET` で 405。
- `CredentialData` のクレームに `sub` を入れると 500（`VcClaimConflict`）。
