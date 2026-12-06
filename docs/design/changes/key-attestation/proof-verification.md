# Key Attestation と proof の検証

[README](README.md) の §4.2 の詳細。

## 公開インターフェース

README §4.2 のとおり。`KeyAttestation`、`AttestationStatus` は `crates/vci/src/key_attestation.rs`（新規）に置き、
crate のルートから公開する。`ProofVerifier` は `crates/vci/src/proof.rs` のまま。

## データ

```rust
pub struct ProofVerifier {
    /* 既存のフィールド */
    key_attestation_anchors: Option<TrustAnchors>,   // 新規
}

pub struct VerifiedProof {
    keys: Vec<VerifyingKey>,          // 束縛する鍵。1 個以上。key() は keys[0] ではなく下の signing_key
    signing_key: VerifyingKey,        // jwt proof の署名鍵、または attestation の最初の鍵
    issued_at: OffsetDateTime,
    issuer: Option<String>,
    key_attestation: Option<KeyAttestation>,
}

pub struct KeyAttestation {
    attested_keys: Vec<VerifyingKey>,
    key_storage: Vec<String>,
    user_authentication: Vec<String>,
    certification: Option<String>,
    issued_at: OffsetDateTime,
    expires_at: Option<OffsetDateTime>,
    status: Option<AttestationStatus>,
    chain: CertificateChain,
    claims: Map<String, Value>,
}

pub struct AttestationStatus { idx: u32, uri: String }
```

定数: `MAX_ATTESTATION_LEN = 24 * 1024`、`MAX_ATTESTED_KEYS = 64`、`KEY_ATTESTATION_TYP = "key-attestation+jwt"`、
x5c は 1〜10 枚（Wallet Attestation の `read_x5c` と同じ規則。vci に同じ小さな関数を置く。application には依存しない）。

## 振る舞い

### Key Attestation の検証（共通、`pub(crate) fn verify_key_attestation`）

入力: attestation の JWT、構成の proof の alg の並び、構成の `KeyAttestationRequirement`、アンカー、`NonceIssuer`、
leeway、`now`、用途（`Use::JwtProof` か `Use::ProofType`）。順に確かめ、最初の違反で止める。

| # | 確かめること | 違反の理由（`InvalidProof { reason }`） |
|---|---|---|
| 1 | アンカーが設定されている | `key_attestation_untrusted` |
| 2 | 長さが `MAX_ATTESTATION_LEN` 以下（`peek_header` と `VerifyOptions::max_token_len` にもこの値を渡す）。ヘッダーが読め、`x5c` が 1〜10 枚の DER として読める。`kid`・`trust_chain`・`jwk` を持たない | `key_attestation_header` |
| 3 | ヘッダーの `alg` が構成の proof の alg の並びにある | `key_attestation_alg` |
| 4 | `validate_chain(&chain, anchors, CertificateProfile::Basic, now)` が通り、葉の鍵の alg がヘッダーの `alg` と同じ | `key_attestation_chain` |
| 5 | 葉の鍵で署名を検証し、`typ` が `key-attestation+jwt`（`jws::verify` と `require_typ`） | `key_attestation_signature` |
| 6 | 本文が JSON のオブジェクト | `key_attestation_claims` |
| 7 | `iat` が数値で、`iat <= now + leeway` | `key_attestation_iat` |
| 8 | `exp`: `Use::JwtProof` では必須。あれば数値で `now < exp` | `key_attestation_exp` |
| 9 | `attested_keys` が 1〜`MAX_ATTESTED_KEYS` 個の配列で、各要素が `VerifyingKey::from_jwk` で読める公開鍵、その alg が構成の proof の alg の並びにあり、JWK Thumbprint が重複しない | `key_attestation_keys` |
| 10 | `key_storage`・`user_authentication`: あれば空でない文字列の配列。`certification`: あれば文字列 | `key_attestation_claims` |
| 11 | `Required` で `key_storage` を指定していれば、attestation の `key_storage` に同じ文字列が 1 つ以上ある（クレームがなければ違反）。`user_authentication` も同じ | `key_attestation_key_storage` / `key_attestation_user_authentication` |
| 12 | `status`: あれば `status.status_list.idx`（u32）と `uri`（https）が読める | `key_attestation_status` |
| 13 | `nonce` が文字列で、`NonceIssuer` で有効（期限内）。ないときは `InvalidProof`、無効なときは `ProofError::InvalidNonce` | `key_attestation_nonce` / （`invalid_nonce`） |
| 14 | `iat >= nonce の発行時刻 - leeway` | `key_attestation_iat` |

`nonce` は必須にする（付録 D.1 は OPTIONAL だが、発行者が Nonce Endpoint を持つときは c_nonce を求める付録 F.1・F.3 の
MUST に従う。komainu の `ProofVerifier` は必ず `NonceIssuer` を持つ）。`iss` などほかのクレームは読まずに
`claims()` に残す。x5c に信頼のアンカー自身が入っていても `validate_chain` の既存の扱い（末尾のアンカーを落とす）に従う。

### jwt proof（`ProofVerifier::verify`）

ヘッダーに `key_attestation` があるかで分ける。

| 構成の `key_attestations` | `key_attestation` なし | `key_attestation` あり |
|---|---|---|
| `None` | 今と同じ | 今と同じ（ヘッダーを読まない。`jwk` がなければ今と同じく拒否） |
| `Optional` | 今と同じ | 下の手順 |
| `Required` | `invalid_proof`（`key_attestation_required`） | 下の手順 |

proof のヘッダーは `komainu_jose::jws::Header` では `key_attestation`・`jwk`・`x5c` が読めないので、vci 内に「最初のセグメントを base64url で解き JSON オブジェクトとして読む」小さな関数を置く（application の `client_attestation/jwt.rs` の `header_json` と同じ形）。
proof JWT の長さの上限は、ヘッダーに `key_attestation` があるとき `MAX_PROOF_WITH_ATTESTATION_LEN = MAX_ATTESTATION_LEN * 4 / 3 + 8192`、ないときは今と同じ `DEFAULT_MAX_TOKEN_LEN`（8192）。先に長さ 64 KiB までで生のヘッダーを読み、`key_attestation` の有無で上限を決める。

`key_attestation` ありの手順:

1. ヘッダーの `key_attestation` が文字列でなければ `key_attestation_header`。
2. Key Attestation を `Use::JwtProof` で検証する（上の表）。
3. proof のヘッダーは `jwk` か `kid` のどちらか一方だけを持つ（`x5c` や両方は `proof_key`）。
   - `jwk`: その JWK Thumbprint が `attested_keys` のどれかと同じ（違えば `proof_key_not_attested`）。
     既存の `jws::verify_embedded_jwk` で検証する。
   - `kid`: 値は照合しない。`attested_keys` の鍵 1 本ごとに `jws::verify(token, &[key.with_kid(header_kid)], ..)` を呼ぶ
     （1 回の呼び出しに全部を渡すと `kid` の一致する先頭の鍵しか試されない）。`AlgorithmMismatch`・`InvalidSignature`・
     `KeyNotFound` は次の鍵へ進み、通った鍵を署名鍵とする。どれでも通らなければ `signature`。
4. 以降は既存の jwt proof の検査（`typ`、`aud`、`iat`、`iss`、`nonce`、iat の窓）。
5. `VerifiedProof { keys: attested_keys, signing_key, issued_at: proof の iat, issuer: proof の iss, key_attestation: Some(..) }`。

`key_attestation` なしの成功は `keys: [jwk の鍵]`、`key_attestation: None`。

### `attestation` proof type（`ProofVerifier::verify_attestation`）

1. 構成がなければ `UnknownCredentialConfiguration`、`key_binding` がなければ `KeyBindingNotSupported`、
   `key_attestations` が `None` なら `invalid_proof`（`attestation_not_supported`）。
2. Key Attestation を `Use::ProofType` で検証する。
3. `VerifiedProof { keys: attested_keys, signing_key: attested_keys[0], issued_at: attestation の iat, issuer: None, key_attestation: Some(..) }`。

`ProofContext`（`iss` の照合）は使わない。attestation の `iss` は鍵ストレージの提供者で、クライアントではないため。

### `Debug`

`KeyAttestation` と `VerifiedProof` の `Debug` は JWT や証明書の中身を出さない。`KeyAttestation` は鍵の数、
`key_storage`、`user_authentication`、`status` の有無だけ。

## エラー

`ProofError` は変えない。`error_code()` は `InvalidProof` が `invalid_proof`、`InvalidNonce` が `invalid_nonce`（既存どおり）。
理由の文字列は上の表のとおりで、テストとログでだけ使う（応答には出さない）。

## 受け入れ条件

テストは `crates/vci/src/proof.rs` と `crates/vci/src/key_attestation.rs` の単体テスト。証明書は
`komainu_jose::x509::test_util::TestCa`（dev-dependency で `test-util` が有効）で作る。

| ID | 条件 |
|---|---|
| P-1 | 有効な attestation（`attestation` proof type）で `keys()` が `attested_keys` と同じ並び、`issuer()` が `None` |
| P-2 | jwt proof + `key_attestation`（`jwk` が 2 番目の attested key）で `keys()` が全部の鍵、`key()` が署名鍵 |
| P-3 | jwt proof + `key_attestation`（`kid: "0"`）で通る。2 番目の attested key で署名した場合も通る |
| P-4 | attestation にない鍵の `jwk` で署名した proof は `invalid_proof` |
| P-5 | `Required` の構成で `key_attestation` のない jwt proof は `invalid_proof`。`Optional` では通る。`None` では `key_attestation` を無視して今と同じ |
| P-6 | 別の CA のチェーン、x5c なし、`kid` だけのヘッダー、`typ` の違い、構成にない `alg` は `invalid_proof` |
| P-7 | jwt proof 用の attestation に `exp` がないと `invalid_proof`。`attestation` proof type では通る。期限切れは両方で `invalid_proof` |
| P-8 | `nonce` のない attestation は `invalid_proof`、無効な `nonce` の attestation は `invalid_nonce` |
| P-9 | `attested_keys` が空、秘密鍵入り、重複、65 個は `invalid_proof`。長さ 24 KiB を超える attestation は `invalid_proof`、24 KiB 近い attestation を埋め込んだ jwt proof は通る |
| P-10 | `Required` の `key_storage: ["iso_18045_high"]` で、attestation が `["iso_18045_high", "x"]` なら通り、`["iso_18045_moderate"]` やクレームなしは `invalid_proof` |
| P-11 | `status` が読めれば `KeyAttestation::status()` に入り、壊れていれば `invalid_proof` |
| P-12 | `Debug` に JWT や `x5c` の値が出ない |
| P-13 | `key_attestations` が `None` の構成で `verify_attestation` は `invalid_proof` |

## 実装メモ

- `nonce` の扱い（なしは `invalid_proof`、無効は `invalid_nonce`）は既存の jwt proof に合わせている。
- 既存の `verify` は `kid` があると拒否している。`key_attestation` のない proof ではその挙動を残す。
- `with_header_kid` に相当する処理（鍵に proof ヘッダーの `kid` を付ける）は `VerifyingKey::with_kid` で書ける。
- 鍵の alg は `VerifyingKey::algorithm()`（EC P-256 は ES256、RSA は RS256）で比べる。
- 1 つの proof で検証する JWS は最大 2 つ（attestation と proof）。`kid` の proof は最大 `MAX_ATTESTED_KEYS` 回の
  署名検証になる。`batch_size` を超える鍵の数はエンドポイントで落ちるが、検証はその前に済んでいる点に注意
  （上限 64 で抑える）。
