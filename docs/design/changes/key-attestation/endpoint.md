# Credential Endpoint への組み込み

[README](README.md) の §4.3 の詳細。

## 公開インターフェース

README §4.3 のとおり。

```rust
impl CredentialEndpointBuilder {
    pub fn key_attestation_trust(mut self, anchors: TrustAnchors) -> Self;
    #[cfg(feature = "status-list")]
    pub fn key_attestation_status(mut self, checker: Arc<komainu_status_list::StatusListChecker>) -> Self;
}
```

`CredentialEndpoint::builder` は内部で `ProofVerifier` を作るので、`key_attestation_trust` はその
`ProofVerifier::key_attestation_trust` に渡す。`iat_leeway` と同じく `build()` で組み立てる。

`CredentialDataRequest`（`#[non_exhaustive]`、`Copy`）に `pub proofs: &'a [VerifiedProof]` を足す。`new` は空のスライスで
作り、`proofs(self, proofs)` で設定する。

## データ

構成ごとの Key Attestation の要求は 2 か所で持つ。

- `ProofVerifier`（T3）: `configurations: HashMap<String, ProofConfig>`、`ProofConfig { algs: Option<Vec<Algorithm>>, key_attestations: Option<KeyAttestationRequirement> }`。`ProofVerifier::new` でメタデータから写す。
- エンドポイント内部の `Configuration`（T4）: `key_attestation: bool` を足す（手順 3 と `build()` の判定に使う）。

```rust
// crate::credential::request
pub(crate) enum Proofs<'a> {
    Jwt(Vec<&'a str>),
    Attestation(&'a str),
}
/// `proofs` を読む。形の誤りは `invalid_credential_request`。
pub(crate) fn proofs(proofs: &Value, max_jwt: usize) -> Result<Proofs<'_>, ErrorCode>;
```

既存の `jwt_proofs` を置き換える。`proofs` は「キーが 1 つだけのオブジェクト」で、キーは `jwt` か `attestation`。
`jwt` は 1〜`max_jwt` 個の文字列の配列（今と同じ）、`attestation` はちょうど 1 個の文字列の配列（付録 F.3 の MUST）。
それ以外はすべて `invalid_credential_request`（今と同じ）。

`Inner` に `key_attestation_status: Option<Arc<StatusListChecker>>`（feature `status-list`）を足す。

## 振る舞い

### `build()`

既存の検査の後に、Key Attestation を使う（`key_attestations` が `Some`）構成があるのにアンカーがなければ
`CredentialEndpointError::KeyAttestationTrustMissing(<構成の id>)`（最初に見つかった構成）。
アンカーや確認器を渡したのに使う構成がない場合は、エラーにしない（害がないため）。

### 手順 7: proof の検証（`verify_proofs`）

async にする（status の確認があるため）。

1. key binding と `proofs` の有無は今と同じ。
2. `request::proofs(proofs, self.batch_size)` で読む。
3. `Proofs::Attestation` で、構成の `key_attestations` が `None` なら `invalid_credential_request`
   （受け付けない proof type）。
4. 各 proof を検証する。`Jwt` は `ProofVerifier::verify`（`ProofContext::client`）、`Attestation` は
   `ProofVerifier::verify_attestation`。エラーは `error(e.error_code())`（今と同じ）。
5. 全 proof の `keys()` を並べ、合計が `self.batch_size` を超えたら `invalid_proof`。JWK Thumbprint の重複
   （proof をまたぐものを含む）も `invalid_proof`。
6. Key Attestation の `status` を確かめる（下の節）。
7. 検証済みの `Vec<VerifiedProof>` を返す。

### status の確認

`status` を持つ Key Attestation ごとに（同じ attestation が 2 回出ることは 5 の重複で防がれる）:

- 確認器がない（feature `status-list` がない、または `key_attestation_status` を呼んでいない）: `invalid_proof`
  （`warn` ログ、理由 `key_attestation_status_unchecked`）。
- `StatusListRef::new(idx, uri)` を作り（`KeyAttestation` の検証で https を確かめ済みなので `None` にはならないが、なったら `invalid_proof`）、`checker.check("key_attestation", &reference, anchors, now)` を呼ぶ。
  `anchors` は Key Attestation のアンカー（`ProofVerifier` から `pub(crate)` で読む）。
  - `Ok(Status::VALID)`: 通す。
  - `Ok(その他)`: `invalid_proof`。
  - `Err(CheckError::IndexOutOfRange)`: `invalid_proof`。
  - `Err(CheckError::Fetch(_) | CheckError::Token(_))`: 503（`warn` ログに URI と理由。トークンは出さない）。

503 の応答は本文なしで、`Cache-Control: no-store`（`handle` が付ける）。`Retry-After` は付けない。

### 発行

`serve` で、データソースを呼ぶ前に `CredentialDataRequest::new(..).proofs(&verified)` を作る。

束縛する鍵は全 proof の `keys()` を順に連結したもの（jwt proof の並び順、各 proof の中は `attested_keys` の順）。
`issue_all`（SD-JWT VC と mdoc）にはこの並びを渡す。Credential の本数は鍵の数になる（今は proof の数）。

### Deferred

`defer` は連結した鍵の並びを JWK で `PendingIssuance` に保存する（今は proof ごとの鍵）。2 回目の要求
（Deferred Credential Endpoint）では `CredentialDataRequest::proofs` は空で、保存した鍵で発行する（今と同じ）。
`PendingIssuance` の形は変わらない（鍵の配列）。

## エラー

```rust
// CredentialEndpointError（#[non_exhaustive]）に足す
/// A configuration uses key attestations but `key_attestation_trust` was not called. Holds its id.
#[error("credential configuration {0:?} uses key attestations but no trust anchors were given")]
KeyAttestationTrustMissing(String),
```

## 受け入れ条件

テストは `crates/vci/tests/`（既存の `credential.rs` の作り方に合わせる。必要なら `key_attestation.rs` を新規に足し、
`Cargo.toml` の `[[test]]` に `required-features = ["credential-endpoint"]` で登録する。status のテストは
`required-features = ["status-list"]`）。

| ID | 条件 |
|---|---|
| E-1 | `attestation` proof type で、2 鍵の attestation と `batch_size` 2 で Credential が 2 本返り、それぞれの `cnf.jwk` が attested key |
| E-2 | 同じ要求を batch なしの発行者に送ると `invalid_proof` |
| E-3 | Key Attestation を使わない構成への `attestation` は `invalid_credential_request` |
| E-4 | `attestation` の配列が 2 要素なら `invalid_credential_request` |
| E-5 | jwt proof + `key_attestation`（2 鍵）で Credential が 2 本返る |
| E-6 | 2 つの jwt proof の attestation が同じ鍵を含むと `invalid_proof` |
| E-7 | `CredentialDataSource` が受け取る `proofs` から `key_storage` が読める |
| E-8 | `Pending` で保存され、Deferred の 2 回目で全部の鍵に発行される。2 回目の `proofs` は空 |
| E-9 | Key Attestation を使う構成でアンカーがないと `build()` が `KeyAttestationTrustMissing` |
| E-10 | status が VALID なら発行、INVALID なら `invalid_proof`、取得の失敗と別の CA の Status List Token は 503、確認器なしは `invalid_proof`（feature `status-list` のテスト。fetcher はテスト用の実装） |
| E-11 | `mso_mdoc` の構成で attestation の鍵が `deviceKey` になる（feature `mso-mdoc`） |
| E-12 | Key Attestation を使わない既存のテストが通る |
| E-13 | 24 KiB 近い attestation を埋め込んだ jwt proof を、JWE で暗号化した要求（既存の暗号化した要求のテストの作り方に合わせる）で送ると発行される |

## 実装メモ

- `error("invalid_proof")` などの既存の応答の関数を使う。503 は `StatusCode::SERVICE_UNAVAILABLE.into_response()`
  を `internal` と同じ形で足す。
- status のテストの Status List Token は `komainu_status_list::build_jwt` と `KeySigner`（x5c 付き）で作れる。
  アンカーは Key Attestation と同じ `TestCa`。
- `verify_proofs` を async にするので、呼び出し元の `serve` で `.await` する。
