# komainu-jose::jwe

- 責務: JWE Compact Serialization の暗号化と復号、暗号化鍵（公開）と復号鍵（秘密）の型。鍵の保管、取得、キャッシュはしない
- 配置: `crates/jose/src/jwe/`（`pub mod jwe;` として公開し、主な型を `lib.rs` から再公開する）
- 関連要件: F-1、F-2、N-1〜N-3、N-5

## 公開インターフェース

```rust
// crates/jose/src/jwe/algorithm.rs
/// JWE の "alg"。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyManagementAlgorithm {
    EcdhEs,          // "ECDH-ES"
    EcdhEsA128Kw,    // "ECDH-ES+A128KW"
    EcdhEsA256Kw,    // "ECDH-ES+A256KW"
    RsaOaep256,      // "RSA-OAEP-256"
}
impl KeyManagementAlgorithm {
    pub const ALL: [Self; 4];
    pub fn as_str(&self) -> &'static str;
}
impl FromStr for KeyManagementAlgorithm { type Err = JoseError; } // 未知 → UnsupportedAlgorithm
impl Display / Serialize / Deserialize（文字列）

/// JWE の "enc"。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ContentEncryptionAlgorithm {
    A128Gcm, // "A128GCM"
    A256Gcm, // "A256GCM"
}
impl ContentEncryptionAlgorithm {
    pub const ALL: [Self; 2];
    pub fn as_str(&self) -> &'static str;
}
impl FromStr / Display / Serialize / Deserialize（同上）

// crates/jose/src/jwe/key.rs
/// 受信者の公開鍵。alg を 1 つに決めて持つ。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptionKey { /* 鍵、alg、kid: Option<Kid> */ }
impl EncryptionKey {
    /// JWK（JSON 文字列）から作る。alg は JWK の "alg"、なければ引数 `alg`。
    /// どちらもなければ InvalidKey("alg")。両方あって違えば AlgorithmMismatch。
    /// "use" が "enc" 以外、秘密鍵のパラメーター（"d" など）、kty と alg の不一致、
    /// P-256 以外の曲線、2048 ビット未満の RSA は InvalidKey。
    pub fn from_jwk(json: &str, alg: Option<KeyManagementAlgorithm>) -> Result<Self, JoseError>;
    pub fn algorithm(&self) -> KeyManagementAlgorithm;
    pub fn kid(&self) -> Option<&Kid>;
}

/// 受信者の JWK Set のうち、暗号化に使えるもの。
#[derive(Debug, Clone, Default)]
pub struct EncryptionKeySet { /* JWK の JSON 値の並び（順序を保つ） */ }
impl EncryptionKeySet {
    /// `{"keys":[...]}` を読む。個々の JWK の不備（未対応の kty など）は飛ばす。
    /// 全体が JSON でない、"keys" が配列でないときだけ Malformed。
    pub fn from_json(json: &str) -> Result<Self, JoseError>;
    /// README §4.2 の規則で 1 本選ぶ。なければ None。
    pub fn select(&self, alg: KeyManagementAlgorithm) -> Option<EncryptionKey>;
    pub fn is_empty(&self) -> bool;
}

/// 自分の秘密鍵。alg を 1 つに決めて持つ。Debug は秘密を出さない。
#[derive(Clone)]
pub struct DecryptionKey { /* 秘密鍵、alg、kid: Option<Kid> */ }
impl DecryptionKey {
    /// P-256 の鍵を作る。alg は ECDH-ES 系のどれか。RsaOaep256 なら UnsupportedAlgorithm。
    pub fn generate_p256(alg: KeyManagementAlgorithm) -> Result<Self, JoseError>;
    /// PKCS#8 DER から作る（P-256 か RSA 2048 ビット以上）。kty と alg が合わなければ InvalidKey。
    pub fn from_pkcs8_der(der: &Secret<Vec<u8>>, alg: KeyManagementAlgorithm) -> Result<Self, JoseError>;
    pub fn from_pkcs8_pem(pem: &Secret<String>, alg: KeyManagementAlgorithm) -> Result<Self, JoseError>;
    pub fn to_pkcs8_der(&self) -> Result<Secret<Vec<u8>>, JoseError>;
    pub fn with_kid(self, kid: Kid) -> Self;
    /// 公開鍵の JWK Thumbprint（RFC 7638）を kid にする。
    pub fn with_thumbprint_kid(self) -> Self;
    pub fn kid(&self) -> Option<&Kid>;
    pub fn algorithm(&self) -> KeyManagementAlgorithm;
    /// 公開鍵。kid と alg を引き継ぐ。
    pub fn encryption_key(&self) -> EncryptionKey;
    /// 公開鍵の JWK（"kty"、"crv"/"x"/"y" か "n"/"e"、"use":"enc"、"alg"、あれば "kid"）。
    pub fn public_jwk(&self) -> serde_json::Value;
}

// crates/jose/src/jwe/mod.rs
/// 入力の上限（1 MiB）。
pub const MAX_JWE_LEN: usize = 1024 * 1024;

/// 暗号化のオプション。
#[derive(Debug, Clone, Default)]
pub struct EncryptOptions {
    /// 保護ヘッダーの "typ"。
    pub typ: Option<String>,
    /// 保護ヘッダーの "cty"。入れ子の JWT なら Some("JWT")。
    pub cty: Option<String>,
}

/// 平文を暗号化して Compact Serialization の文字列を返す。
pub fn encrypt(
    plaintext: &[u8],
    key: &EncryptionKey,
    enc: ContentEncryptionAlgorithm,
    options: &EncryptOptions,
) -> Result<String, JoseError>;

/// 保護ヘッダー（検証前）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct JweHeader {
    pub alg: KeyManagementAlgorithm,
    pub enc: ContentEncryptionAlgorithm,
    pub kid: Option<Kid>,
    pub typ: Option<String>,
    pub cty: Option<String>,
}

/// ヘッダーだけを読む（鍵を選ぶため）。"zip"、"crit"、未対応の alg / enc はここで拒否する。
pub fn peek_header(jwe: &str) -> Result<JweHeader, JoseError>;

/// 復号の結果。
#[derive(Debug)]
pub struct Decrypted {
    pub header: JweHeader,
    /// 平文。Drop で zeroize する（`Zeroizing<Vec<u8>>`）。
    pub plaintext: Zeroizing<Vec<u8>>,
}

/// 復号する。ヘッダーの alg と key.algorithm() が違えば AlgorithmMismatch。
/// `allowed_enc` に含まれない enc は UnsupportedAlgorithm。
pub fn decrypt(
    jwe: &str,
    key: &DecryptionKey,
    allowed_enc: &[ContentEncryptionAlgorithm],
) -> Result<Decrypted, JoseError>;

/// 鍵の候補から選んで復号する。ヘッダーに kid があれば kid が一致する鍵だけ、
/// なければ alg が一致する鍵を順に試す（最初に成功したもの）。候補がなければ KeyNotFound。
pub fn decrypt_with_any(
    jwe: &str,
    keys: &[DecryptionKey],
    allowed_enc: &[ContentEncryptionAlgorithm],
) -> Result<Decrypted, JoseError>;
```

`JoseError` に次を足す（`#[non_exhaustive]` なので追加は互換）。

```rust
/// 復号に失敗した（タグ不一致、鍵の展開失敗、RSA の復号失敗を区別しない）。
#[error("decryption failed")]
DecryptionFailed,
```

## データ

なし（永続化しない）。

## 振る舞い

- 形式: `BASE64URL(ヘッダー).BASE64URL(暗号化した CEK).BASE64URL(IV).BASE64URL(暗号文).BASE64URL(タグ)`。区切りが 4 つでない、どれかの部分が base64url（パディングなし）でない、`ECDH-ES` で暗号化した CEK が空でない、ほかの alg で空、IV が 12 バイトでない、タグが 16 バイトでない、のどれでも `Malformed`。
- `decrypt` と `peek_header` は、入力が `MAX_JWE_LEN` を超えたら解析前に `Malformed("too large")`。
- ヘッダーは JSON のオブジェクトで、重複したメンバーは拒否する（既存の `json.rs` の重複検査を使う）。`zip` か `crit` があれば `UnsupportedHeader("zip")` / `UnsupportedHeader("crit")`。
- ECDH-ES（RFC 7518 §4.6）
  - 暗号化: 一時鍵を作り、受信者の公開鍵と ECDH。Concat KDF（SHA-256、1 回の繰り返しで足りる長さ）で鍵を作る。`AlgorithmID` は `ECDH-ES` なら enc の名前、`+A*KW` なら alg の名前。`keydatalen` は `ECDH-ES` なら enc の鍵長、`+A128KW` は 128、`+A256KW` は 256。`PartyUInfo` / `PartyVInfo` はヘッダーの `apu` / `apv` を base64url で戻したもの（なければ空）。
  - `ECDH-ES` は導いた鍵をそのまま CEK にする。`+A*KW` は乱数の CEK を、導いた鍵で AES Key Wrap（RFC 3394、初期値 `A6A6A6A6A6A6A6A6`）する。展開時の初期値の不一致は `DecryptionFailed`。
  - 復号: `epk` は `kty: "EC"`、`crv: "P-256"`、`x`、`y`（各 32 バイト）だけを受け付け、曲線上の点でなければ `InvalidKey("epk")`。
- RSA-OAEP-256: `rsa::Oaep::new::<sha2::Sha256>()`（MGF1 も SHA-256）。復号の失敗は `DecryptionFailed`。
- AES-GCM: `aes_gcm::{Aes128Gcm, Aes256Gcm}`。CEK の長さが enc に合わなければ `DecryptionFailed`。
- 一時鍵、共有秘密、導いた鍵、CEK は使い終えたら zeroize する。

## エラー

| 状況 | 返すもの | 呼び出し側の扱い |
|---|---|---|
| 形式の不備、大きすぎる | `JoseError::Malformed(&str)` | 利用箇所の規則（README §4.3） |
| `zip` / `crit` | `JoseError::UnsupportedHeader(&str)` | 同上 |
| 未対応の alg / enc、許可しない enc | `JoseError::UnsupportedAlgorithm` | 同上 |
| 鍵の alg とヘッダーの alg が違う | `JoseError::AlgorithmMismatch` | 同上 |
| 候補の鍵がない | `JoseError::KeyNotFound` | 同上 |
| `epk` や JWK が不正 | `JoseError::InvalidKey(&str)` | 同上 |
| タグ不一致、鍵の展開失敗、RSA の失敗 | `JoseError::DecryptionFailed`（新規） | 同上 |

## 設定

なし。

## 受け入れ条件

- 4 alg × 2 enc の 8 通りで、`encrypt` → `decrypt` が元の平文に戻り、ヘッダーの `alg`、`enc`、`kid`、`typ`、`cty` が渡したとおりになる。
- RFC 7518 付録 C の ECDH-ES の例（Alice と Bob の鍵、`apu: "QWxpY2U"`、`apv: "Qm9i"`）で、導いた鍵が `VqqN6vgjbSBcIijNcacQGg` になる（Concat KDF の単体テスト）。
- RFC 3394 §4.1 と §4.6 のテストベクトルで AES Key Wrap と Unwrap が一致する。
- 暗号化した CEK、IV、暗号文、タグのどれか 1 バイトを変えた JWE は `DecryptionFailed` になる。ヘッダーの 1 バイトを変えた JWE は、ヘッダー検査のエラー（`Malformed`、`InvalidKey`、`UnsupportedAlgorithm`）か、検査を通った場合は AAD が変わるので `DecryptionFailed` になる。どれも panic しない。
- `zip: "DEF"` を含むヘッダーは `UnsupportedHeader("zip")`、`crit` を含むものは `UnsupportedHeader("crit")`。
- `alg: "RSA1_5"`、`enc: "A128CBC-HS256"` は `UnsupportedAlgorithm`。`allowed_enc` が `[A256Gcm]` のとき `A128GCM` の JWE は `UnsupportedAlgorithm`。
- 曲線上にない `epk`（例: `y` を 1 ずらす）は `InvalidKey("epk")`。
- `MAX_JWE_LEN + 1` バイトの入力は `Malformed`。
- `EncryptionKey::from_jwk` は `use: "sig"`、`d` を含む JWK、P-384、1024 ビットの RSA を `InvalidKey` にする。
- `EncryptionKeySet::select(EcdhEs)` は、`use: "sig"` の EC 鍵と `use: "enc"` の EC 鍵が並ぶとき後者を返す。`alg: "RSA-OAEP-256"` の鍵しかなければ None。
- `decrypt_with_any` は、kid が一致する鍵がないとき `KeyNotFound`、kid のない JWE では alg が一致する鍵を順に試して成功したものを返す。
- `DecryptionKey` の `Debug` 出力に秘密鍵の値が出ない。

## 実装メモ

- 既存の `b64.rs`（base64url）、`json.rs`（重複メンバーの検査）、`kid.rs`、`thumbprint.rs` を使う。
- 依存の足し方（新しい crate は増えない。README N-1）:
  - ワークスペースの `Cargo.toml` の `[workspace.dependencies]` に `aes = "0.9"` を足す（`Cargo.lock` の `aes` は 0.9.4 で、`aes-gcm` 0.11.1 の依存としてロック済み）。`p256 = "0.14"` は変えない。
  - `crates/jose/Cargo.toml` の `[dependencies]` で `p256.workspace = true` を `p256 = { workspace = true, features = ["ecdh"] }` にし、`aes = { workspace = true, features = ["zeroize"] }` と `aes-gcm = { workspace = true, features = ["zeroize"] }`（ワークスペースの定義は `default-features = false, features = ["aes", "alloc"]`）を足す。`zeroize` は鍵スケジュールを Drop で消すために必要（この feature がないと消えない）。`zeroize` は `Cargo.lock` にあり、新しい crate は増えない。`ecdh` はこの crate でだけ有効にする。
  - `p256` の `ecdh` は `elliptic-curve/ecdh` を有効にし、それが `hkdf` 0.13 を引く。`hkdf` 0.13.0 は `sqlx-postgres` の依存として `Cargo.lock` にあるので、新しい `name =` は増えない。
  - feature の統合: `p256` を使うほかの crate（`komainu-application`、`komainu-http`、`komainu-resource-server`）も、同じビルドに `komainu-jose` が入るので `ecdh` 付きの `p256` を使うことになる。API が増えるだけで既存の動作は変わらない。
  - `Cargo.lock` の版は変えない（`cargo update` をしない）。T1 の検証で `git diff Cargo.lock` に既存の crate の版の変化がなく、`name =` の行が増えていないことを確かめる（`[[package]]` の `dependencies` の配列に `aes`、`hkdf` が足されるのはよい）。
- `rsa` 0.10 の OAEP は `rsa::oaep::Oaep`。乱数は既存の `rand` の使い方に合わせる。
- `DecryptionKey` の PKCS#8 の読み書きは `SigningKey` の実装（`key.rs`）に倣う。
