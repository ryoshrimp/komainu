# Nonce エンドポイントと `jwt` proof の検証 設計書

- 状態: レビュー済み
- 最終更新: 2026-12-02
- 関連: [#36](https://github.com/ryoshrimp/komainu/issues/36)（OpenID4VCI）、[#32](https://github.com/ryoshrimp/komainu/issues/32)（DPoP）、[#39](https://github.com/ryoshrimp/komainu/issues/39)（鍵の証明、HAIP）、[OpenID for Verifiable Credential Issuance 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html)（以下 OID4VCI）§7、§8.2、§8.3.1.2、§12.2.4、§13.8、Appendix F.1 と F.4、設計書 [credential-issuer-metadata](../credential-issuer-metadata/README.md)

## 1. 概要

OID4VCI の Credential Issuer（`komainu-vci`）に、Nonce エンドポイント（§7）と、所持証明（proof）の種類 `jwt` の検証（Appendix F）を足す。Credential エンドポイントはまだ作らない。後でそれが使う部品として、ナンスを発行・検査する `NonceIssuer` と、proof を検証して束縛する公開鍵を返す `ProofVerifier` を置く。

- ナンスは状態を持たない。発行時刻と乱数に HMAC-SHA256 を付けた文字列で、有効期限内なら何度でも通る（使い捨てではない）。
- proof の鍵はヘッダーの `jwk` だけを受け付ける。そのため `komainu-jose` に「ヘッダーの `jwk` で検証する」関数を足す（DPoP でも使う）。
- メタデータは、鍵の束縛（`key_binding`）を持つ構成が 1 つでもあれば `nonce_endpoint` を載せる。`key_binding` に渡せるアルゴリズムは、komainu が検証できる `ES256` と `RS256` に絞る。

## 2. 要件

### 2.1 利用者と目的

- komainu で VC を発行したい開発者。後で作る Credential エンドポイントの手前で、proof の検証（署名、`aud`、`iat`、`nonce`）を仕様どおりに任せたい。
- ウォレット。`POST {nonce_endpoint}` で `c_nonce` を取り、それを入れた proof を作る。
- メンテナー。Credential エンドポイントの Issue が、この部品をそのまま束ねられるようにしたい。

### 2.2 スコープ

- やること
  - `komainu-jose`: ヘッダーの `jwk` で JWS を検証する `jws::verify_embedded_jwk` と、その結果の `EmbeddedKeyVerified`。署名側として、署名鍵の公開鍵をヘッダーの `jwk` に入れる `SignOptions::embed_jwk()`（テスト、doctest、ウォレットや DPoP のクライアント（#32）が proof を作るため）。
  - `komainu-vci`: `NonceKey`（`from_bytes`、`generate`）、`NonceIssuer`（発行、検査、`router`）、`NonceError`。
  - `komainu-vci`: `ProofVerifier`、`ProofContext`、`VerifiedProof`、`ProofError`（`error_code()` で §8.3.1.2 のエラーコードを返す）。
  - `komainu-vci`: メタデータの `nonce_endpoint` と `CredentialIssuerMetadata::nonce_endpoint()`。`key_binding` のアルゴリズムを `ES256` と `RS256` に絞る。
  - `komainu-vci` の依存に `komainu-jose`、`hmac`、`sha2`、`rand`、`base64`、`time` を足す。CI の依存の検査は `komainu-jose` だけを許すように変える。
  - CHANGELOG、crate の README、OID4VCI のチェックリスト、サイトの仕様ページ、設計書の一覧とロードマップ。
- やらないこと
  - Credential エンドポイントと、その要求の `proofs` オブジェクトの解析（proof の種類が 1 つだけか、配列が空でないか、batch の上限）。`ProofVerifier::verify` は proof の JWT を 1 つ受け取る。
  - proof の種類 `di_vp` と `attestation`、鍵の取り方の `kid`（DID）、`x5c`、`trust_chain`、`key_attestation` の検証。`x5c` と鍵の証明は #39 で扱う。
  - ナンスの使い捨て（再利用の検出）。§13.8 はウォレットが拒否されるまで同じナンスを使い回せるとしており、状態を持たないことを選んだ。
  - 古い `NonceKey` での検査（鍵の切り替え）。切り替えると古いナンスは `invalid_nonce` になり、ウォレットが取り直す。
  - Nonce エンドポイントの `DPoP-Nonce` ヘッダー。#32 で扱う。
  - CORS プリフライト（OPTIONS）への応答。メタデータと同じく扱わない。
  - ファサード crate `komainu` への feature `vci` の追加。
  - `EdDSA` など、`komainu-jose` がまだ検証できないアルゴリズム。
- 仕様からの逸脱と方針
  - OID4VCI §12.2.4 は `nonce_endpoint` を任意とし、ない場合は「ナンスを求めない」ことを意味する。komainu は、鍵の束縛がある構成を持つ Issuer では必ずナンスを求める（proof に `nonce` がなければ `invalid_proof`）。§13.8 の推奨に従い、再送攻撃を防ぐため。
  - `aud` は配列を受け付けない（Appendix F.1 は「Credential Issuer の識別子」とだけ書く。RFC 7519 の配列は使わない）。
  - `iat` は整数だけを受け付ける（小数の NumericDate は `invalid_proof`）。

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | ヘッダーの `jwk` で JWS を検証できる（jose） | `jwk` に ES256 の公開鍵を入れて署名した JWS は `verify_embedded_jwk` が通り、その鍵と payload を返す。`jwk` がないと `KeyNotFound`、`jwk` がオブジェクトでないと `Malformed("header.jwk")`、`d` を含むと `InvalidKey("private key parameters")`、`x5c`・`x5u`・`jku` があると `UnsupportedHeader("x5c")` など、鍵の種類と `alg` が合わないと `AlgorithmMismatch`、署名が違うと `InvalidSignature`、`require_typ` と合わないと `InvalidTyp` |
| F-1b | ヘッダーに `jwk` を入れて署名できる（jose） | `SignOptions::new().typ("openid4vci-proof+jwt").embed_jwk()` で `sign` すると、ヘッダーに `alg`、`typ`、`jwk`（`key.verifying_key().to_jwk()` の JSON オブジェクト、秘密鍵のパラメーターなし）が入り、`verify_embedded_jwk` で通る。鍵に `kid` があれば今までどおり `kid` も書く。`embed_jwk` を呼ばない `sign` の出力は今までと 1 バイトも変わらない |
| F-2 | 既存の `jws::verify` の振る舞いが変わらない（jose） | ヘッダーに `jwk` や `x5c` があっても、既存のテストどおり `verify` は鍵の一覧で検証する |
| F-3 | ナンスを発行できる | `NonceIssuer::issue(now)` は 76 文字の base64url（パディングなし）を返し、2 回呼ぶと違う値になる |
| F-4 | ナンスを検査できる | 発行から TTL 未満なら通る。TTL 以上経つと、別の `NonceKey` で発行したものと、1 文字でも変えたものと、長さが違うものと、版が 1 でないものと、発行時刻が `now + leeway` より後のものは、どれも拒まれ、§5.2 の `NonceRejection` のとおりの理由になる（`nonce.rs` のユニットテスト）。`ProofVerifier` を通すと `ProofError::InvalidNonce` になる（T3） |
| F-5 | `NonceKey` を秘密から作れる | 32 バイト以上なら `Ok`。31 バイト以下は `NonceError::KeyTooShort`。`NonceKey::generate()` は OS の乱数から 32 バイトを作る。`{:?}` に鍵の中身が出ない |
| F-6 | TTL を変えられる | 既定は 300 秒。`ttl(Duration::from_secs(0))` は 1 秒、`ttl(Duration::from_secs(7200))` は 3600 秒になる |
| F-7 | Nonce エンドポイントを配信できる | `nonces.router(&metadata)` は `nonce_endpoint` のパスで `POST` に 200、本文 `{"c_nonce":"<76 文字>"}`、`Content-Type: application/json;charset=UTF-8`、`Cache-Control: no-store`、`Access-Control-Allow-Origin: *` を返す。本文は読まない。`GET` は 405。メタデータに `nonce_endpoint` がなければ、何も配信しない空の `Router` を返す |
| F-8 | メタデータに `nonce_endpoint` が出る | `key_binding` を持つ構成が 1 つでもあれば、`credential_endpoint` の直後に `"nonce_endpoint": "<識別子>/nonce"` が出て、`nonce_endpoint()` が `Some` を返す。識別子が `https://issuer.example/` なら `https://issuer.example/nonce`、`https://issuer.example/tenant` なら `https://issuer.example/tenant/nonce`。1 つもなければメンバーが出ず `None` |
| F-9 | `key_binding` を検証できるアルゴリズムに絞る | `key_binding(["ES256", "RS256"])` は通る。`["EdDSA"]`、`["ES384"]`、`["es256"]` は `build()` が `InvalidConfiguration { source: ConfigurationError::InvalidProofSigningAlgorithm, .. }` を返す。空と重複は今までどおり |
| F-10 | 正しい proof を検証できる | §5.3 の手順をすべて満たす proof で `verify` が通り、`VerifiedProof::key()` が `jwk` の鍵、`issued_at()` が `iat` を返す |
| F-11 | proof の誤りを区別して返す | §5.3 の各手順に違反する proof が、表のとおりの `ProofError` と `error_code()` になる |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | ナンスの予測不能性 | 乱数 16 バイトを OS の乱数（`rand::rngs::SysRng`）から取り、HMAC-SHA256 を付ける。乱数が取れなければナンスを出さない（500） | コードレビュー。テストで 2 回の発行が違う値になる |
| N-2 | MAC の比較 | 定数時間で比べる（`hmac` の `verify_slice`） | コードレビュー |
| N-3 | キャッシュ | Nonce エンドポイントの応答はすべて `Cache-Control: no-store`（500 も含む） | テスト。500 は応答を組み立てる内部関数（§5.2）に `Err(NonceError::Random)` を渡すユニットテスト |
| N-4 | proof の大きさ | 8192 バイト（`jws::DEFAULT_MAX_TOKEN_LEN`）を超える proof は署名を検証せずに `invalid_proof` | テスト |
| N-5 | 依存 | `komainu-vci` は komainu の crate のうち `komainu-jose` だけに依存し、`reqwest` に依存しない | CI の lint ジョブ |
| N-6 | 秘密の扱い | `NonceKey` と `NonceIssuer` の `Debug` に鍵が出ない。鍵はメモリ上で `Secret`（`komainu-jose` が再エクスポートする `ddd_toolkit::secret::Secret`）か `zeroize` で持つ | テスト（`format!("{:?}")` に鍵のバイトの 16 進や base64 が含まれない） |

### 2.5 前提と制約

- Rust 2024、ワークスペースの依存の版に合わせる。`hmac` はワークスペースの依存にまだないので `hmac = "0.13"` を足す（Cargo.lock には 0.13.0 がある。`sha2` 0.11 と同じ `digest` 0.11）。
- `komainu-vci` は README を crate の doc に取り込み、`#![deny(missing_docs)]`。公開する型はすべて rustdoc を書く。
- 時刻は `time::OffsetDateTime` を引数で受け取る（テストのため）。`router` の中だけ `OffsetDateTime::now_utc()` を使う。時刻の比較はすべて整数秒（`now.unix_timestamp()` と `iat`、ナンスの発行時刻）で行い、秒未満は切り捨てる。
- 公開する期間（TTL、leeway、その既定値の定数）の型は `std::time::Duration`。
- `komainu-jose` の既存の公開 API と振る舞いは変えない。足すだけにする。
- `scripts/release.py` の公開順は `komainu-jose` が `komainu-vci` より前なので変えなくてよい。

## 3. 全体構成

```mermaid
graph LR
  W[ウォレット] -- POST /nonce --> NR[NonceIssuer::router]
  NR --> NI[NonceIssuer]
  W -- "proof（後の Credential エンドポイント）" --> CE[呼び出し側]
  CE --> PV[ProofVerifier::verify]
  PV --> NI
  PV --> J[komainu_jose::jws::verify_embedded_jwk]
  M[CredentialIssuerMetadata] -. 構成と識別子 .-> PV
  M -. nonce_endpoint のパス .-> NR
```

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| `jws::verify_embedded_jwk` | ヘッダーの `jwk` で JWS Compact を検証する | `crates/jose/src/jws.rs`、`crates/jose/src/jwk.rs` | §5.1 |
| `NonceKey`、`NonceIssuer` | ナンスの発行と検査、Nonce エンドポイントの配信 | `crates/vci/src/nonce.rs` | §5.2 |
| `ProofVerifier` ほか | `jwt` proof の検証 | `crates/vci/src/proof.rs` | §5.3 |
| メタデータの変更 | `nonce_endpoint` の導出と出力、`key_binding` のアルゴリズムの制限 | `crates/vci/src/metadata.rs`、`crates/vci/src/configuration.rs` | §5.4 |
| エラー | `NonceError`、`ProofError` | `crates/vci/src/error.rs` | §5.2、§5.3 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| ナンスの状態 | HMAC-SHA256 で守った自己完結の文字列 | 保存先が要らず、複数インスタンスでも鍵を共有するだけで動く。§13.8 は使い回しを許す | ストアに保存して使い捨て（ストアの抽象と後始末が要る）、ナンスを AEAD で暗号化（隠す情報がない） |
| proof の署名検証 | `komainu-jose` に `verify_embedded_jwk` を足す | 署名と鍵の読み取りを 1 か所にまとめ、DPoP（#32）でも使う。`alg: none` や秘密鍵の混入の防止を jose の既存の検査に任せられる | `komainu-vci` で `peek_header` と `VerifyingKey::from_jwk` を組み合わせる（ヘッダーの JSON を 2 度読む実装が vci に漏れる） |
| proof のクレームの読み取り | `serde` の derive（名前つきフィールドは重複キーをエラーにする） | 既存の依存で済む | `komainu-jose` の `jwt::decode`（`iss` と `exp` を必須にするため proof に合わない） |
| HMAC | `hmac` 0.13 と `sha2` 0.11 | RustCrypto で、すでに Cargo.lock にある | `ring`（新しい依存） |

### 3.2 主要な流れ

1. 起動時: 開発者が `CredentialIssuerMetadata` を組み立て、秘密（32 バイト以上）から `NonceKey` と `NonceIssuer` を作り、`ProofVerifier::new(&metadata, nonces.clone())` を作る。`metadata.router()` と `nonces.router(&metadata)` を axum の `Router` に `merge` する。
2. ナンスの取得: ウォレットが `POST {nonce_endpoint}` を送る。`NonceIssuer` が現在時刻でナンスを発行し、`{"c_nonce": ...}` を返す。
3. proof の検証（後の Credential エンドポイント）: 呼び出し側が要求から構成 ID と proof の JWT を取り出し、アクセストークンから分かるクライアント（`ProofContext`）と現在時刻を添えて `ProofVerifier::verify` を呼ぶ。成功なら `VerifiedProof::key()` を発行する VC の `cnf` に入れる。失敗なら `ProofError::error_code()` を `error` にした 400 を返す。

## 4. コンポーネント間の契約

### 4.1 `komainu-jose` → `komainu-vci`

```rust
// crates/jose/src/jws.rs
/// A JWS verified with the public key in its `jwk` header parameter.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct EmbeddedKeyVerified {
    /// The header.
    pub header: Header,
    /// The key read from the `jwk` header parameter.
    pub key: VerifyingKey,
    /// The payload bytes.
    pub payload: Vec<u8>,
}

pub fn verify_embedded_jwk(
    token: &str,
    options: &VerifyOptions,
) -> Result<EmbeddedKeyVerified, JoseError>;
```

`Header` には `jwk` を足さない（`parse_header` の失敗の仕方を変えないため）。

```rust
impl SignOptions {
    /// Writes the public key of the signing key as the `jwk` header parameter.
    pub fn embed_jwk(self) -> Self;
}
```

`sign` は `embed_jwk` があるとき、`alg`、`kid`（鍵にあれば）、`typ`（あれば）に続けて `jwk` を書く。値は `key.verifying_key().to_jwk()` の JSON オブジェクト（文字列ではない）。

### 4.2 ナンスの形式

`c_nonce` = base64url（パディングなし）で符号化した 57 バイト。76 文字。

| 位置 | 長さ | 内容 |
|---|---|---|
| 0 | 1 | 版。`0x01` |
| 1 | 8 | 発行時刻。UNIX 秒の符号なし 64 ビット、ビッグエンディアン |
| 9 | 16 | 乱数 |
| 25 | 32 | HMAC-SHA256。鍵は `NonceKey`、入力は用途のラベル `b"komainu-vci c_nonce\0"`（20 バイト）に先頭 25 バイトを続けたもの。ラベルは同じ秘密がほかの用途に使い回されたときに MAC を分けるため |

ウォレットにとっては不透明な文字列。形式は komainu の内部の約束で、版を上げれば変えられる。

### 4.3 `komainu-vci` の公開 API（追加分）

```rust
pub struct NonceKey { /* 秘密 */ }
impl NonceKey {
    pub fn from_bytes(secret: &[u8]) -> Result<Self, NonceError>;
    pub fn generate() -> Result<Self, NonceError>; // OS の乱数から 32 バイト
}

#[derive(Clone)]
pub struct NonceIssuer { /* Arc<NonceKey>、ttl */ }
impl NonceIssuer {
    pub const DEFAULT_TTL: std::time::Duration; // 300 秒
    pub fn new(key: NonceKey) -> Self;
    pub fn ttl(self, ttl: std::time::Duration) -> Self;
    pub fn issue(&self, now: time::OffsetDateTime) -> Result<String, NonceError>;
    pub fn router<S>(&self, metadata: &CredentialIssuerMetadata) -> axum::Router<S>
    where S: Clone + Send + Sync + 'static;
}

#[derive(Clone)]
pub struct ProofVerifier { /* 識別子、構成 ID → 許すアルゴリズム、NonceIssuer、leeway */ }
impl ProofVerifier {
    pub const DEFAULT_IAT_LEEWAY: std::time::Duration; // 60 秒
    pub fn new(metadata: &CredentialIssuerMetadata, nonces: NonceIssuer) -> Self;
    pub fn iat_leeway(self, leeway: std::time::Duration) -> Self;
    pub fn verify(
        &self,
        credential_configuration_id: &str,
        proof_jwt: &str,
        context: &ProofContext,
        now: time::OffsetDateTime,
    ) -> Result<VerifiedProof, ProofError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofContext { /* クライアント ID か匿名 */ }
impl ProofContext {
    pub fn client(client_id: impl Into<String>) -> Self;
    pub fn anonymous() -> Self;
}

#[derive(Debug, Clone)]
pub struct VerifiedProof { /* key、issued_at、issuer */ }
impl VerifiedProof {
    pub fn key(&self) -> &komainu_jose::VerifyingKey;
    pub fn issued_at(&self) -> time::OffsetDateTime;
    pub fn issuer(&self) -> Option<&str>;
}

impl CredentialIssuerMetadata {
    pub fn nonce_endpoint(&self) -> Option<&Url>;
}
```

`komainu-vci` は `komainu_jose::VerifyingKey` を `VerifiedProof::key` で公開するので、`pub use komainu_jose::VerifyingKey;` を再エクスポートする（`Url` と同じ扱い）。

## 5. コンポーネント詳細

### 5.1 `jws::verify_embedded_jwk`（komainu-jose）

- 責務: JWS Compact をヘッダーの `jwk` の公開鍵で検証する。その鍵を信頼してよいか（誰の鍵か）は決めない。
- 関連要件: F-1、F-2

#### 振る舞い

次の順に検査し、最初に当たった誤りを返す。

1. `options` に `typ` があれば `check_typ`（`verify` と同じ）。
2. `split(token, options.max_token_len)`、ヘッダーの解析（`parse_header` と同じ失敗。`alg: none` は `UnsupportedAlgorithm`、`crit` は `UnsupportedHeader("crit")`）。
3. `options` の `typ` との照合（`verify` と同じ。違えば `InvalidTyp`）。
4. ヘッダーに `x5c`、`x5u`、`jku` があれば `UnsupportedHeader("x5c")`（それぞれの名前）。鍵の出どころを 1 つにするため。`kid` は jose では拒まない（DPoP では許されるため。proof での禁止は vci が見る）。
5. `jwk` がなければ `KeyNotFound`。JSON オブジェクトでなければ `Malformed("header.jwk")`。オブジェクトを `VerifyingKey::from_jwk_map` で読む（秘密鍵のパラメーターは `InvalidKey("private key parameters")`、未対応の鍵は今の `from_jwk` と同じエラー）。
6. 鍵のアルゴリズムがヘッダーの `alg` と違えば `AlgorithmMismatch`。
7. 署名を検証する（違えば `InvalidSignature`）。
8. `EmbeddedKeyVerified { header, key, payload }` を返す。

#### 実装メモ

- `parse_header` の中身を「ヘッダーの `Map` も返す」内部関数に分け、`parse_header` と `verify_embedded_jwk` の両方から使う。`parse_header` の公開されている振る舞い（`peek_header`、`verify`）は変えない。
- `HeaderOut` に `jwk: Option<Value>`（`to_jwk()` の JSON を読んだオブジェクト）を足し、`embed_jwk` のときだけ最後に書く。
- 結合テスト（`crates/jose/tests/`）は `SigningKey::generate_es256()` / `generate_rsa(RsaKeySize::…)` と `SignOptions::embed_jwk()` で作れるものに限る: 正常系、`InvalidSignature`（payload の書き換え）、`InvalidTyp`、`KeyNotFound`（`embed_jwk` なし）。`AlgorithmMismatch`、`x5c` の追加、`jwk` が文字列、`d` を含む `jwk` のように、ヘッダーを手で組む必要があるものは `jws.rs` の `#[cfg(test)]` のユニットテストに書き、`pub(crate)` の `SigningKey::sign_raw` で署名する。

### 5.2 `NonceKey`、`NonceIssuer`（komainu-vci）

- 責務: ナンスを発行し、検査する。Nonce エンドポイントを配信する。ナンスの使用済みは記録しない。
- 関連要件: F-3〜F-8、N-1〜N-3、N-6

#### データ

- `NonceKey`: 32 バイト以上の秘密。上限は設けない（HMAC は長い鍵をハッシュする）。
- `NonceIssuer`: `Arc<NonceKey>` と TTL（秒、1〜3600）。`Clone` は鍵を共有する。

#### 振る舞い

- `NonceKey::from_bytes`: 31 バイト以下は `NonceError::KeyTooShort`。rustdoc に「CSPRNG で作った 32 バイト以上の値を、すべてのインスタンスで共有する。パスフレーズを使わない（ナンスは公開されるので、弱い秘密はオフラインで総当たりされる）」と書く。
- `NonceKey::generate`: `SysRng` から 32 バイト。取れなければ `NonceError::Random`。1 インスタンスだけのときや、テストに使う。
- `NonceIssuer::ttl`: 秒に切り捨ててから 1〜3600 に丸める。
- `issue(now)`: `now.unix_timestamp()`（負なら 0）を発行時刻にし、§4.2 の形で返す。乱数が取れなければ `NonceError::Random`。
- 検査（crate 内部の `pub(crate) fn check(&self, nonce: &str, now: OffsetDateTime, leeway: std::time::Duration) -> Result<i64, NonceRejection>`、成功なら発行時刻の UNIX 秒）: 次の順に見て、どれかなら拒む。比較は整数秒。

  ```rust
  pub(crate) enum NonceRejection { Malformed, UnknownVersion, InvalidMac, IssuedInFuture, Expired }
  impl NonceRejection { pub(crate) fn reason(self) -> &'static str; }
  ```

  1. 長さが 76 文字でない、base64url として読めない → `Malformed`（`"malformed"`）
  2. 版が `0x01` でない → `UnknownVersion`（`"unknown version"`）
  3. MAC が合わない（定数時間比較） → `InvalidMac`（`"invalid mac"`）
  4. 発行時刻 > `now` + leeway → `IssuedInFuture`（`"issued in the future"`）
  5. `now` ≥ 発行時刻 + TTL → `Expired`（`"expired"`）

  TTL は検査する時点の `NonceIssuer` の値を使う。`reason()` の文字列が `ProofError::InvalidNonce` の `reason` になる。版の違うナンスや長さの違うナンスは、ユニットテストで §4.2 の形を直接組んで作る。
- `router(&metadata)`: `metadata.nonce_endpoint()` が `None` なら空の `Router`。`Some` ならそのパスに `post` で登録する。ハンドラーは本文を読まず、`issue(OffsetDateTime::now_utc())` の結果を内部関数 `fn nonce_response(result: Result<String, NonceError>) -> Response` に渡して、次を返す。rustdoc に「`key_binding` を使うなら、`metadata.router()` と一緒にこの `Router` を必ず merge する（しないとメタデータが答えない `nonce_endpoint` を広告する）」と書く。
  - 成功: 200、本文 `{"c_nonce":"..."}`、`Content-Type: application/json;charset=UTF-8`、`Cache-Control: no-store`、`Access-Control-Allow-Origin: *`
  - `NonceError::Random`: 500、本文なし、`Cache-Control: no-store`
  - `POST` 以外のメソッドは axum の既定（405）

#### エラー

| 状況 | 返すもの | 呼び出し側の扱い |
|---|---|---|
| 秘密が 32 バイト未満 | `NonceError::KeyTooShort` | 設定の誤りとして起動を止める |
| OS の乱数が取れない | `NonceError::Random` | ナンスを出さない。router は 500 |

`NonceError` は `#[non_exhaustive]` の `thiserror` の enum。

#### 設定

| キー | 型 | 既定値 | 意味 |
|---|---|---|---|
| `NonceIssuer::ttl` | `Duration` | 300 秒 | ナンスの有効期間。1〜3600 秒に丸める |

#### 受け入れ条件

- F-3〜F-8 のとおり（F-4 は `nonce.rs` のユニットテストで `check` を呼んで確かめる）。加えて、発行時刻＋TTL−1 秒は通り、＋TTL 秒は `Expired`。`now` に秒未満の端数があっても結果は変わらない。
- `nonce_response(Err(NonceError::Random))` が 500、本文なし、`Cache-Control: no-store`。
- `format!("{:?}", key)` と `format!("{:?}", issuer)` に秘密のバイト列が出ない。

### 5.3 `ProofVerifier`（komainu-vci）

- 責務: `jwt` の proof を 1 つ検証し、束縛する公開鍵を返す。`proofs` の解析と、その鍵で何を発行するかは呼び出し側。
- 関連要件: F-10、F-11、N-4

#### データ

`ProofVerifier::new` はメタデータから次を写し取る（以後メタデータを参照しない）。

- `credential_issuer` の文字列
- 構成 ID ごとの「許す proof のアルゴリズム」（`key_binding` で渡した名前を `komainu_jose::Algorithm` にしたもの）。`key_binding` のない構成は「束縛なし」として持つ。

`iat_leeway` は秒に切り捨ててから 0〜300 秒に丸める。既定 60 秒。

#### 振る舞い

`verify(id, jwt, context, now)` は次の順に検査し、最初に当たった誤りを返す。

| # | 検査 | 誤りのとき |
|---|---|---|
| 1 | `id` がメタデータの構成にある | `UnknownCredentialConfiguration` |
| 2 | その構成に `key_binding` がある | `KeyBindingNotSupported` |
| 3 | `jwt` が 8192 バイト以下で、`jws::peek_header(jwt, DEFAULT_MAX_TOKEN_LEN)` で読める | `InvalidProof { reason }`。`reason` は下の対応表 |
| 4 | （欠番。`typ` は手順 7 の `require_typ("openid4vci-proof+jwt")` で jose が照合する。jose は署名の検証より前に `typ` を見るので、照合の規則（先頭の `application/` を無視し、大文字小文字を区別しない）を vci に写さない） | 手順 7 の `InvalidTyp` → `InvalidProof { reason: "typ" }` |
| 5 | `alg` がその構成の許すアルゴリズムにある | `InvalidProof { reason: "alg" }` |
| 6 | ヘッダーに `kid` がない | `InvalidProof { reason: "kid" }` |
| 7 | `jws::verify_embedded_jwk`（`require_typ("openid4vci-proof+jwt")`）が通る | `InvalidProof { reason }`。`reason` は下の対応表 |
| 8 | payload が JSON オブジェクトで、`aud`、`iat`、`iss`、`nonce` の 4 つのクレームに重複がない（ほかのキーの重複は見ない）。読み取りは `#[derive(Deserialize)]` の構造体で、4 つのフィールドを `#[serde(default, deserialize_with = "present")] Option<serde_json::Value>` で受ける。`present` は値を `Some` に包むので、キーがなければ `None`、`null` なら `Some(Value::Null)` になる（`null` は「ない」ではなく型の誤りとして 9〜13 で落ちる）。型はここでは見ない | `InvalidProof { reason: "claims" }` |
| 9 | `aud` があり、文字列で、`credential_issuer` と完全に一致する | `InvalidProof { reason: "aud" }` |
| 10 | `iat` があり、`i64` に収まる整数で、`OffsetDateTime::from_unix_timestamp` が受け付ける | `InvalidProof { reason: "iat" }` |
| 11 | `iss` は、ないか文字列（`null` は誤り）。`context` が `client(id)` なら、ないか `id` と一致する。`anonymous()` ならない | `InvalidProof { reason: "iss" }` |
| 12 | `nonce` がある | `InvalidProof { reason: "nonce missing" }` |
| 13 | `nonce` が文字列で、§5.2 の検査を通る（`leeway` は `iat_leeway`） | 文字列でなければ `InvalidNonce { reason: "malformed" }`。検査に落ちたら `InvalidNonce { reason: rejection.reason() }` |
| 14 | ナンスの発行時刻 − leeway ≤ `iat` ≤ `now.unix_timestamp()` + leeway（整数秒） | `InvalidProof { reason: "iat" }` |

手順 3 と 7 の `JoseError` から `reason` への対応（`JoseError` は `#[non_exhaustive]` なので最後に `_` の腕を置く）:

| `JoseError` | 手順 3 の `reason` | 手順 7 の `reason` |
|---|---|---|
| `UnsupportedAlgorithm`（ヘッダーの `alg`） | `"alg"` | — |
| `UnsupportedAlgorithm`（`jwk` の `alg` メンバー）、`KeyNotFound`、`InvalidKey(_)`、`Malformed("header.jwk")`、`UnsupportedHeader(_)`（`x5c`、`x5u`、`jku`） | — | `"jwk"` |
| `UnsupportedHeader("crit")` | `"malformed"` | — |
| `InvalidSignature`、`AlgorithmMismatch` | — | `"signature"` |
| `InvalidTyp` | — | `"typ"`（手順 4 で落ちるので通常は来ない） |
| `Malformed(_)` ほか、`_` | `"malformed"` | `"malformed"` |

手順 7 の `UnsupportedHeader` は、`crit` は手順 3 で落ちているので、来るのは鍵の出どころの拒否だけ。手順 7 の `UnsupportedAlgorithm` は、ヘッダーの `alg` は手順 3 で読めているので、来るのは `jwk` の `alg` メンバーだけ。

すべて通れば `VerifiedProof { key, issued_at: iat, issuer: iss }` を返す。手順 3 と 5 は `peek_header` の結果で、署名の検証の前に行う（許していないアルゴリズムの鍵で RSA の検証をしないため）。`iat` は `OffsetDateTime` にできない範囲なら手順 10 で拒む。

`key_attestation` と `trust_chain` のヘッダーは読まない（`trust_chain` は `kid` が要るので手順 6 で落ちる。`key_attestation` は無視しても検証の結果は変わらない）。

#### エラー

`ProofError`（`#[non_exhaustive]`、`thiserror`）:

| バリアント | `error_code()` | 状況 | 呼び出し側の扱い |
|---|---|---|---|
| `UnknownCredentialConfiguration` | `unknown_credential_configuration` | 手順 1 | 400 の Credential Error Response |
| `KeyBindingNotSupported` | `invalid_credential_request` | 手順 2（束縛のない構成に proof が来た） | 400 |
| `InvalidProof { reason: &'static str }` | `invalid_proof` | 手順 3〜12、14 | 400 |
| `InvalidNonce { reason: &'static str }` | `invalid_nonce` | 手順 13 | 400。ウォレットはナンスを取り直す |

`reason` はログ用で、仕様の値ではない。`Display` は `invalid proof: aud` のように `reason` を含める。

#### 受け入れ条件

- proof は `crates/vci/tests/proof.rs` で `SigningKey::generate_es256()` / `generate_rsa` と `SignOptions::new().typ("openid4vci-proof+jwt").embed_jwk()` の `jws::sign` で作る（`kid` の違反は `kid` 付きの鍵で、署名の違反は payload の書き換えで、ヘッダーの誤りは base64url のヘッダーを差し替えて作る）。jose の対応表のうち vci のテストで作れないもの（`x5c` など）は、jose 側のテストに任せる。
- 正しい proof（ES256 と RS256 のそれぞれ、`iss` あり・なし）が通り、`key()` の `jwk_thumbprint()` がヘッダーの鍵と一致する。
- `InvalidNonce` は代表として、期限切れ（`now` を TTL 秒進める）と、別の `NonceKey` で発行したナンスを確かめる。
- 上の表の手順ごとに、その手順だけを破った proof が書いたとおりのバリアントと `reason` になる。
- `iat` の境界: ナンスの発行時刻 − 60 秒と `now` + 60 秒は通り、それぞれ 1 秒外れると `"iat"`。
- `iat_leeway(Duration::from_secs(600))` は 300 秒になる。
- `aud` が `["<識別子>"]`（配列）だと `"aud"`。識別子の末尾の `/` の有無が違うだけでも `"aud"`。

### 5.4 メタデータの変更（komainu-vci）

- `CredentialIssuerMetadata` に `nonce_endpoint: Option<Url>` を足す。`build()` で、`key_binding` のある構成が 1 つでもあれば `credential_endpoint` と同じ導出（識別子の末尾の `/` を除いて `/nonce` を付ける）で埋める。JSON では `credential_endpoint` の直後、`None` なら出さない。
- 導出の関数は `credential_endpoint(issuer)` を「末尾のセグメントを受け取る」形に一般化し、両方から使う。
- `check_proof_signing_algs` の各要素を `komainu_jose::Algorithm` として読めるか（`"ES256"`、`"RS256"`、大文字小文字は区別する）で検査する。読めなければ `InvalidProofSigningAlgorithm`。`is_jose_signature_alg` は `credential_signing_algs` の検査に残す。`ConfigurationError::InvalidProofSigningAlgorithm` のメッセージは「komainu が検証できる JOSE のアルゴリズム（ES256、RS256）」を言うように変える。
- これは今まで通していた `EdDSA` などを `build()` で拒む破壊的変更（0.x のため許す）。CHANGELOG は `### Changed` に書く。`configuration.rs` の既存のユニットテスト（`check(&["ES256", "EdDSA"])` が通ること、`key_binding(["EdDSA"])` の JSON の期待値）は ES256 と RS256 を使う形に書き換え、`EdDSA` は拒まれるテストにする。
- `CredentialConfiguration` に crate 内部の `pub(crate) fn proof_signing_algs(&self) -> Option<&[String]>` を足す（`ProofVerifier::new` が使う）。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2 --> T3 --> T4
```

T2 は T1 の新しい API を使わないが、依存の追加と CHANGELOG の衝突を避けるため直列にする。

各タスクの検証は、CLAUDE.md の次の 4 つに、タスクごとの追加を足したもの（以下「共通の検証」）。

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --features pg-tests -- -D warnings
cargo nextest run --workspace --features pg-tests   # Docker が要る。nextest がなければ cargo test
cargo test --doc --workspace --features pg-tests
```

### T1. `komainu-jose` に `verify_embedded_jwk` と `SignOptions::embed_jwk` を足す

- 依存: なし
- 対象: `crates/jose/src/jws.rs`、`crates/jose/src/jwk.rs`（`from_jwk_map` を `pub(crate)` に）、`crates/jose/tests/`、`CHANGELOG.md`
- 内容: §4.1 と §5.1。F-1、F-1b、F-2。CHANGELOG の `[Unreleased]` の `### Added` に、`jws::verify_embedded_jwk`、`EmbeddedKeyVerified`、`SignOptions::embed_jwk` を 1 項目で書く（#36 と #32 の部品として）。
- 完了条件: §5.1 の各誤りと成功（ES256、RS256）のテスト、F-1b のテストが通る。既存の jose のテストが変更なしで通る。
- 検証: 共通の検証

### T2. ナンスとメタデータの `nonce_endpoint`

- 依存: T1
- 対象: ルートの `Cargo.toml`（`hmac`）、`crates/vci/Cargo.toml`、`crates/vci/src/{lib.rs,nonce.rs,error.rs,metadata.rs,configuration.rs}`、`crates/vci/tests/`、`.github/workflows/ci.yml`（依存の検査）、`docs/security/oid4vci.md`（下の 2 行だけ）、`CHANGELOG.md`
- 内容: §4.2、§4.3 の `NonceKey`・`NonceIssuer`・`NonceError`・`nonce_endpoint()`、§5.2、§5.4。F-3〜F-9、N-1〜N-3、N-5、N-6。
  - CI の lint の手順は名前を「komainu-vci depends on no komainu crate other than komainu-jose and not on reqwest」にし、2 段の grep にする: `if grep -vE '^komainu-jose ' <<<"$deps" | grep -E '^(komainu-[a-z-]+|reqwest) '; then exit 1; fi`（`if` の条件の中なので `pipefail` でも止まらない。`|| true` は付けない）。
  - `tests/metadata.rs` と `configuration.rs` のユニットテストのうち、`key_binding` を使う構成の JSON（`nonce_endpoint` が増える）と `EdDSA` を通していたもの（§5.4）を直す。
  - チェックリストの §12.2.4 `key_binding` の行（アルゴリズムを ES256 と RS256 に）と `nonce_endpoint` の行（`key_binding` があれば載る。Met）を、事実と食い違わないようこのタスクで直す。
  - CHANGELOG: `### Added` の komainu-vci の項目に Nonce エンドポイント（`NonceKey`、`NonceIssuer`）と `nonce_endpoint` を足す。`### Changed` に `key_binding` を ES256 と RS256 に絞った破壊的変更を書く。
- 完了条件: §5.2 の受け入れ条件、F-8、F-9 のテストが通る。`tests/metadata.rs` と既存のユニットテストが通る。
- 検証: 共通の検証と、`cargo tree -p komainu-vci -e normal --prefix none | tail -n +2` に `komainu-jose` 以外の komainu の crate と `reqwest` が出ないこと

### T3. `ProofVerifier`

- 依存: T2
- 対象: `crates/vci/src/{lib.rs,proof.rs,error.rs,nonce.rs}`、`crates/vci/tests/proof.rs`、`CHANGELOG.md`
- 内容: §4.3 の `ProofVerifier`・`ProofContext`・`VerifiedProof`・`ProofError` と `VerifyingKey` の再エクスポート、§5.3。F-4（`InvalidNonce` として）、F-10、F-11、N-4。CHANGELOG の komainu-vci の項目に `ProofVerifier` を足す。
- 完了条件: §5.3 の受け入れ条件のテストが通る。
- 検証: 共通の検証

### T4. 文書とサイト

- 依存: T3
- 対象: `crates/vci/README.md`、`docs/security/oid4vci.md`、`site/src/data/specs.ts`、`docs/design/README.md`、本書の「状態」
- 内容:
  - crate の README: Nonce エンドポイントと proof の検証の使い方（§3.2 の流れのコード例。`metadata.router()` と `nonces.router(&metadata)` を両方 merge し、`SignOptions::embed_jwk()` で作った proof を `verify` する doctest）。`key_binding` を使うなら Nonce の `Router` の merge が必須なことを書く。Credential エンドポイントができるまで本番で公開しない、の注意は残す。
  - チェックリスト: §7 Nonce Endpoint の行を Met に（DPoP-Nonce は #32 の Gap として注記）。§8 の行は残し、key proof の検証（Appendix F の `jwt`）の行を足して Met にする。`di_vp`、`attestation`、`x5c`・鍵の証明は Gap のまま（#36、#39）。根拠のリンクは `crates/vci/src/nonce.rs` と `proof.rs`。
  - サイトの仕様ページ（英語と日本語）: 対応範囲に Nonce エンドポイントと proof の検証を足す。Credential の発行はまだできないことは残す。
  - 設計書の一覧: ロードマップに本書の行（済、Unreleased）を足す。本書の状態を「実装済み」に。
- 完了条件: サイトのビルドとリンクの検査が通る。doctest が通る。
- 検証: 共通の検証と、`cd site && npm ci && npm run build && npm run check:links`

## 7. 未決事項

なし。
