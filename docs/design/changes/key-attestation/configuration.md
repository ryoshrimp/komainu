# 構成とメタデータ

[README](README.md) の §4.1 の詳細。

## 公開インターフェース

```rust
impl CredentialConfiguration {
    pub fn key_attestations(mut self, requirement: KeyAttestationRequirement) -> Self;
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyAttestationRequirement {
    Optional,
    Required(KeyAttestationsRequired),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyAttestationsRequired {
    key_storage: Option<Vec<String>>,
    user_authentication: Option<Vec<String>>,
}
impl KeyAttestationsRequired {
    pub fn new() -> Self;
    pub fn key_storage<I, S>(mut self, values: I) -> Self where I: IntoIterator<Item = S>, S: Into<String>;          // 置き換え
    pub fn user_authentication<I, S>(mut self, values: I) -> Self where I: IntoIterator<Item = S>, S: Into<String>; // 置き換え
}
```

`KeyAttestationRequirement`、`KeyAttestationsRequired` は crate のルートから公開する（`CredentialConfiguration` と同じ）。
crate 内では `CredentialConfiguration::key_attestation_requirement(&self) -> Option<&KeyAttestationRequirement>`
（`pub(crate)`）で読む。

## データ

`CredentialConfiguration` に `key_attestations: Option<KeyAttestationRequirement>` を足す。`None` は
これまでどおり（Key Attestation を使わない）。

## 振る舞い

### 検査（`CredentialConfiguration::check`）

既存の順序の「key binding」の後に次を足す。

1. `key_attestations` があって `proof_signing_algs` がなければ `ConfigurationError::KeyAttestationWithoutKeyBinding`。
2. `Required` の `key_storage`・`user_authentication` は、指定されたら空でない配列で、各値が空でなく制御文字を含まず、
   重複しないこと。違えば `ConfigurationError::InvalidKeyAttestationRequirement`。値の文字列の意味（付録 D.2 の
   `iso_18045_*` や URL）は確かめない。

### メタデータの出力

`proof_types_supported` の出力を次にする（`key_binding` のないときは今と同じく出さない）。

| `key_attestations` | `proof_types_supported` |
|---|---|
| `None` | `{"jwt": {"proof_signing_alg_values_supported": [..]}}`（今と同じ） |
| `Optional` | `{"jwt": {..}, "attestation": {"proof_signing_alg_values_supported": [..]}}` |
| `Required(r)` | `{"jwt": {.., "key_attestations_required": R}, "attestation": {.., "key_attestations_required": R}}` |

`R` は `r` の設定された値だけを持つオブジェクト（`{"key_storage": [..], "user_authentication": [..]}`。
どちらも未設定なら `{}`）。`attestation` の `proof_signing_alg_values_supported` は `key_binding` の値と同じ。
`cryptographic_binding_methods_supported` は今と同じ（`jwk` / `cose_key`）。

付録 F の「alg は `proof_signing_alg_values_supported` のどれか」は、proof と attestation の両方に同じ並びを使う。

## エラー

```rust
// ConfigurationError（#[non_exhaustive]）に足す
/// `key_attestations` was set without `key_binding`.
#[error("key attestations need key binding")]
KeyAttestationWithoutKeyBinding,
/// A `key_storage` or `user_authentication` list is empty, or has an empty, control-character or duplicate value.
#[error("key attestation requirement values must be non-empty, unique and have no control characters")]
InvalidKeyAttestationRequirement,
```

`CredentialIssuerMetadataBuilder::build` はこれまでどおり `MetadataError::InvalidConfiguration` で包む。

## 受け入れ条件

| ID | 条件 | テスト |
|---|---|---|
| C-1 | `Optional` で `attestation` が出て、`key_attestations_required` が出ない | 単体テスト（JSON の比較） |
| C-2 | `Required` で両方の proof type に `key_attestations_required` が出る。値なしは `{}` | 単体テスト |
| C-3 | `Required` の `key_storage` が出力に入る | 単体テスト |
| C-4 | `key_binding` なしの `key_attestations` は `KeyAttestationWithoutKeyBinding` | 単体テスト |
| C-5 | 空の配列、空文字、制御文字、重複は `InvalidKeyAttestationRequirement` | 単体テスト |
| C-6 | `key_attestations` なしの出力は変わらない | 既存のテスト |

## 実装メモ

- 既存の `ProofTypes` / `JwtProof` の `Serialize` 用の構造体に `attestation: Option<..>` と
  `key_attestations_required: Option<..>` を `skip_serializing_if` で足すのが簡単。
- `mso_mdoc` の構成でも使える（鍵は ES256 だけになる。既存の mdoc の検査がそのまま効く）。
