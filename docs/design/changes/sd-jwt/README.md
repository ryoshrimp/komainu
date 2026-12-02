# SD-JWT の発行 設計書

- 状態: レビュー済み
- 最終更新: 2026-12-02
- 関連: Issue #37（SD-JWT VC、Token Status List）、#36（OpenID4VCI 1.0）、#35（ロードマップ M2）、[RFC 9901: Selective Disclosure for JSON Web Tokens (SD-JWT)](https://www.rfc-editor.org/rfc/rfc9901)、鍵と JOSE の設計書 [`docs/design/keys/README.md`](../../keys/README.md)

## 1. 概要

VC 発行基盤（M2）の最初の部品として、RFC 9901 の SD-JWT を Issuer の立場で作る crate `komainu-sd-jwt` を足す。呼び出し側はクレームの JSON と、選択的開示にする箇所を JSON Pointer（RFC 6901）で渡す。crate は Disclosure を作って digest に置き換え、署名する前のペイロードを返す。署名は `komainu-jose` の `SigningKey` でその場で行うか、認可サーバーの `SigningKeyService::sign_jws` で行って結果を付け戻す。

SD-JWT は 2025-11 に RFC 9901 になった。Issue #37 が挙げる SD-JWT VC（draft-ietf-oauth-sd-jwt-vc-28）と Token Status List（draft-ietf-oauth-status-list-21）は、2026-12-02 の時点でまだ RFC ではない（どちらも RFC Editor 待ち）。今回はその土台になる SD-JWT の発行だけを作り、SD-JWT VC と Status List は #36 の Credential エンドポイントと合わせて別に設計する。

## 2. 要件

### 2.1 利用者と目的

- komainu を VC 発行基盤として組み込む開発者。クレームの一部を Holder が選んで開示できるクレデンシャルを作る。
- 今後の #36（OpenID4VCI）と #37 の残り（SD-JWT VC）の実装。どちらもこの crate の上に、`vct` などのクレームと `typ` を決めるだけで載せられるようにする。

### 2.2 スコープ

- やること
  - 新しい crate `komainu-sd-jwt`（`crates/sd-jwt/`）。RFC 9901 の Issuer 側（§4.1、§4.2、§9、§10 のうち Issuer の要件）。
  - オブジェクトのプロパティと配列の要素の選択的開示。入れ子（構造化）と再帰的な Disclosure（§4.2.6）を含む。
  - デコイの digest（既定で入れる）。
  - Holder の公開鍵を `cnf`（RFC 7800 の `jwk`）として入れること。
  - `komainu-jose` の `SigningKey` での署名と、外部で署名した JWS を付け戻す 2 段の署名。
  - RFC 9901 のチェックリスト `docs/security/rfc9901.md` と、サイトの仕様ページ（`site/src/data/specs.ts`）。
  - 公開の順序（`scripts/release.py` の `ORDER`）と、crate を列挙している文書の更新。
- やらないこと
  - Holder 側（Disclosure の選択、Key Binding JWT の作成）と Verifier 側（SD-JWT と KB-JWT の検証）。チェックリストでは最後の 1 行で `Not applicable` にする（§4.4）。
  - SD-JWT VC（`vct`、`dc+sd-jwt`、Type Metadata）と Token Status List。どちらも RFC になっていないので、#36 と合わせて別に設計する。
  - JWS JSON Serialization（RFC 9901 §8）。Compact Serialization だけを出す。
  - `sha-256` 以外のハッシュ関数。
  - 認可サーバー（`komainu-application`、`komainu-http`、`komainu`）への組み込み。発行のエンドポイントは #36 で作る。
  - `iat`、`exp`、`nbf` の丸めやランダム化（§10.1）。値は呼び出し側が決める。rustdoc とチェックリストに書く。
  - クレデンシャルの一括発行（§10.1 の batch）。1 回の `build` が 1 枚を作り、ソルトは毎回新しく作るので、呼び出し側が回数ぶん呼べばよい。

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | クレームの JSON と JSON Pointer の一覧から、署名前の SD-JWT を作れる | `{"given_name":"Alice","family_name":"Möbius"}` と `["/family_name"]` で `build` すると、ペイロードに `family_name` がなく、`_sd` に digest が 1 つ（とデコイ）、`_sd_alg` が `"sha-256"` で、Disclosure が 1 つ返る |
| F-2 | Disclosure と digest の形が RFC 9901 §4.2.1〜§4.2.3 どおりになる | ソルト `_26bc4LT-ac6q2KI6cBW5es`、名前 `family_name`、値 `"Möbius"` の Disclosure が `WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsImZhbWlseV9uYW1lIiwiTcO2Yml1cyJd`（RFC の空白なしの例）になる。RFC の Disclosure `WyJfMjZiYzRMVC1hYzZxMktJNmNCVzVlcyIsICJmYW1pbHlfbmFtZSIsICJNw7ZiaXVzIl0` の digest が `X9yH0Ajrdm1Oij4tWso9UzzKJvPoDxwmuEcO3XAdRC0`、`WyJsa2x4RjVqTVlsR1RQVW92TU5JdkNBIiwgIkZSIl0` の digest が `w0I8EKcdCtUPkGCNUrfwVp2xEgNjtoIDlOxc9-PlOhs` になる |
| F-3 | 配列の要素を選択的開示にできる | `{"nationalities":["DE","FR","US"]}` と `["/nationalities/1"]` で、配列が `["DE",{"...":"<digest>"},"US"]` になり、Disclosure は 2 要素の配列 `[salt,"FR"]` になる |
| F-4 | 入れ子と再帰的な Disclosure を作れる | `["/address/street","/address"]` で、`address` の Disclosure の値の中に `street` の digest を持つ `_sd`（とデコイ）があり、Disclosure は 2 つ返る。ペイロードの直下には `address` がない。間を飛ばした祖先（`["/a/b/c","/a"]`。`/a/b` は開示にしない）では、`a` の Disclosure の値の中の `b` に `_sd` がある。配列の要素の中のオブジェクト（`["/arr/0/x","/arr/0"]`）では、`arr[0]` の Disclosure の値に `_sd` がある |
| F-5 | 既定でデコイの digest が入る。止めることも、数を変えることもできる | 既定では `_sd` を持つオブジェクトごとに、Disclosure と結び付かない digest が 1〜3 個増える。`Decoys::None` では増えない。`Decoys::between(5, 5)` では 5 個増える |
| F-6 | `_sd` の digest の並びが元のクレームの順に依存しない | `_sd` の配列がいつも辞書順に並んでいる |
| F-7 | Holder の公開鍵を `cnf` に入れられる | `holder_key(&vk)` を渡すと、ペイロードの直下に `"cnf":{"jwk":{...}}` があり、`jwk` が `vk.to_jwk()` と同じ JSON になる |
| F-8 | `SigningKey` で署名して Compact Serialization を得られる | `sign(&key, &SignOptions::new().typ("example+sd-jwt"))` の結果を `to_compact_string` すると `<JWS>~<D1>~…~<Dn>~` になり、JWS は `komainu_jose::jws::verify` で検証でき、ヘッダーの `typ` が `example+sd-jwt` になる。Disclosure が 0 個なら `<JWS>~` になる |
| F-9 | 外部で署名した JWS を付け戻せる | `payload()` のバイト列を署名した Compact JWS を `attach` すると `SdJwt` になる。ペイロードが違う JWS、3 つに分かれない文字列、`alg` が `none` などの非対応の JWS は `SdJwtError::JwsMismatch` になる |
| F-10 | RFC 9901 で禁じられた入力を拒む | 次の入力で `build` が §5 のエラーを返す: クレームがオブジェクトでない、クレームの中に `_sd`、`...`、`_sd_alg` という名前のキーがある、`holder_key` を渡したのに `cnf` がある、Pointer の書式が誤り、Pointer が空（ルート）、Pointer の指す値がない、同じ Pointer が 2 回ある、先頭のトークンが `iss`、`exp`、`nbf`、`cnf` の Pointer（`/iss`、`/cnf/jwk`、`/cnf/jwk/x` など）、`/aud`、`aud` が配列でないときの `/aud/...`、`/aud/0/x` のように `aud` の要素より深い Pointer、`Decoys::between` の下限が上限より大きい。`aud` が配列のときの `/aud/0` は通る |
| F-11 | 作った SD-JWT から元のクレームを復元できる | テストの中の小さな復元器（Disclosure をすべて使い、digest を元の値に戻し、デコイを捨て、`_sd_alg` を除き、`holder_key` を渡したときだけ `cnf` を除く）で、任意のクレームと Pointer の組み合わせについて元の JSON と一致する（proptest）。生成器は、予約名（`_sd`、`...`、`_sd_alg`）と `iss`、`aud`、`exp`、`nbf`、`cnf` をキーに使わず、Pointer は生成したクレームの中の実在する場所から重複なく選ぶ |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | ソルトのエントロピー | ソルトは OS の CSPRNG（`rand::rngs::SysRng`）の 128 ビットを base64url（パディングなし、22 文字）にしたもの。Disclosure ごとに独立に作る | 単体テストで、ソルトが 22 文字で、1000 個作って重複しないことを確かめる |
| N-2 | デコイ | デコイの digest は、CSPRNG の 32 バイトの乱数を base64url にした文字列の SHA-256 を base64url にしたもの。Disclosure の digest と同じ関数を使う | 単体テスト（長さ 43 文字、Disclosure の digest と重ならない） |
| N-3 | クレームの値を漏らさない | `SdJwtError` の表示と、`Disclosure`、`UnsignedSdJwt`、`SdJwt` の `Debug` にクレームの値とソルトを出さない（RFC 9901 §10.2）。エラーに出すのは Pointer とクレームの名前だけ | 単体テストで `format!("{:?}")` に値とソルトが含まれないことを確かめる |
| N-4 | 依存 | ワークスペースにない依存を足さない。I/O、時計、非同期の実行環境を持たない | `crates/sd-jwt/Cargo.toml` の依存がすべて `workspace = true` |
| N-5 | 文書 | 公開 API すべてに rustdoc がある（`#![deny(missing_docs)]`）。crate の README に使い方の例があり、doctest として動く | `cargo test --doc -p komainu-sd-jwt` |

### 2.5 前提と制約

- Rust のワークスペース（edition、版、ライセンスは `workspace = true`）。版は他の crate と同じ `0.1.0-alpha.4`。
- `komainu-jose` は RS256 と ES256 だけを持つ。SD-JWT の署名もこの 2 つになる。RFC 9901 §9.4 は「ハッシュ関数の衝突耐性を署名のハッシュに合わせる」ことを SHOULD にしているが、どちらも SHA-256 なので `sha-256` で揃う。
- `komainu-jose` の base64url の関数は crate の外に出ていない。`komainu-sd-jwt` は `base64` crate を直接使う。
- JSON は `serde_json` で扱う。ワークスペースの `serde_json` は `preserve_order` を有効にしていないので、オブジェクトのキーは辞書順で出る。RFC 9901 は Disclosure の JSON の正規化を求めない（digest は base64url の文字列に対して取る）ので、これで差し支えない。
- 文書の言語は、`docs/`、README、CHANGELOG が英語、設計書が日本語（`CLAUDE.md`）。

## 3. 全体構成

```mermaid
graph LR
  caller[呼び出し側<br/>（今後の #36）] -->|claims + pointers| builder[SdJwtBuilder]
  builder -->|build| unsigned[UnsignedSdJwt<br/>payload + disclosures]
  unsigned -->|sign SigningKey| jose[komainu-jose<br/>jws::sign]
  unsigned -->|payload| sks[SigningKeyService::sign_jws<br/>（komainu-application）]
  sks -->|JWS| attach[UnsignedSdJwt::attach]
  jose --> sdjwt[SdJwt]
  attach --> sdjwt
  sdjwt -->|to_compact_string| out["JWS~D1~…~Dn~"]
```

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| `komainu-sd-jwt` | RFC 9901 の Issuer 側。Disclosure、digest、デコイ、`cnf` を作り、署名前のペイロードと署名後の Compact Serialization を出す | `crates/sd-jwt/` | 本書 §4、§5 |
| `komainu-jose`（変更なし） | JWS の署名。`SigningKey`、`VerifyingKey`、`SignOptions` を `komainu-sd-jwt` が使う | `crates/jose/` | [`docs/design/keys/README.md`](../../keys/README.md) |
| 公開の順序 | `komainu-sd-jwt` を `komainu-jose` の直後に公開する | `scripts/release.py` | [`docs/design/library/README.md`](../../library/README.md) §4.6 |
| チェックリストとサイト | RFC 9901 の要件ごとの対応状況。サイトの仕様ページの元 | `docs/security/rfc9901.md`、`site/src/data/specs.ts` | 本書 §4.4、§4.5 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| 置き場所 | 新しい crate `komainu-sd-jwt` | SD-JWT は JOSE の上に載る別の仕様で、今後 SD-JWT VC と KB-JWT の検証が増える。`komainu-jose` を小さく保てる | `komainu-jose` のモジュールにする（crate は増えないが、JOSE の crate に JOSE 以外の仕様が混ざる） |
| 開示する箇所の指定 | JSON Pointer（RFC 6901）の一覧 | クレームの JSON をそのまま渡せ、配列の要素も入れ子も 1 つの書き方で指せる。標準で、呼び出し側の設定ファイルにも書ける | 型付きのツリー（`SdValue` などで JSON を組み直す。表現力は同じだが既存の JSON を変換する手間が要る）、ビルダーのメソッドの入れ子 |
| JSON Pointer の解釈 | crate の中で実装する（`serde_json::Value::pointer` は使わない） | エスケープ（`~0`、`~1`）の解釈と、Pointer の書式の誤りを区別したエラーにするため。`Value::pointer` は書式の誤りと値がないことを区別しない | `serde_json::Value::pointer` |
| ハッシュ | `sha2` の SHA-256 | RFC 9901 が実装を必須にしている。`komainu-jose` の署名のハッシュと揃う | `sha-384` などの選択肢（必要になるまで足さない） |
| 乱数 | `rand::rngs::SysRng`（OS の CSPRNG） | `komainu-jose` の鍵生成と同じ。ソルトに 128 ビットの暗号論的乱数が要る | 呼び出し側から乱数源を渡す（テスト以外に使い道がない） |
| 署名の口 | `SigningKey` で署名する `sign` と、外部の JWS を付け戻す `attach` の 2 つ | 認可サーバーの鍵は暗号化されて `SigningKeyService` の外に出ないので、ペイロードを渡して JWS を受け取る形が要る | `SigningKey` だけを受ける（認可サーバーの鍵で署名できない）、署名関数のクロージャーを受ける（エラー型が呼び出し側ごとに違って扱いにくい） |

### 3.2 主要な流れ

1. 呼び出し側が `SdJwtBuilder::new(claims)` に、`disclosable("/family_name")` などで Pointer を足し、必要なら `decoys(...)`、`holder_key(&vk)` を設定して `build()` を呼ぶ。
2. `build` は入力を検査し（§5「振る舞い」の 1）、Pointer の深い順に値を取り出して Disclosure に置き換え（同 2〜4）、その途中と最後に `_sd` を確定させ（デコイを足して並べる。同 5）、`_sd_alg` と `cnf` を足して（同 6）、ペイロードを compact な JSON のバイト列にする。
3. 署名の方法は 2 つある。
   - `komainu-jose` の鍵を持っているとき: `unsigned.sign(&key, &SignOptions::new().typ("example+sd-jwt"))`。
   - 認可サーバーの鍵で署名するとき: `let jws = signing_key_service.sign_jws(alg, unsigned.payload(), Some("example+sd-jwt")).await?; unsigned.attach(jws)?`。
4. `SdJwt::to_compact_string()` を Holder に渡す。

## 4. コンポーネント間の契約

### 4.1 crate の公開 API（`komainu-sd-jwt`）

```rust
// crates/sd-jwt/src/lib.rs
#![doc = include_str!("../README.md")]
#![deny(missing_docs)]

pub use builder::{Decoys, SdJwtBuilder};
pub use disclosure::Disclosure;
pub use error::SdJwtError;
pub use sd_jwt::{SdJwt, UnsignedSdJwt};

/// The value of `_sd_alg` that this crate writes (RFC 9901 §4.1.1).
pub const SD_ALG: &str = "sha-256";
```

```rust
/// Builds an SD-JWT (RFC 9901) from a JSON object and JSON Pointers to the
/// values that are to be selectively disclosable.
/// `Debug` は手書きで、Pointer、`Decoys`、Holder の鍵の有無だけを出す（クレームの値は出さない。N-3）。
#[derive(Clone)]
pub struct SdJwtBuilder { /* claims, pointers, decoys, holder_key */ }

impl SdJwtBuilder {
    /// Starts a builder. `claims` must be a JSON object; this is checked by `build`.
    pub fn new(claims: serde_json::Value) -> Self;
    /// Makes the value at `pointer` (RFC 6901) selectively disclosable.
    pub fn disclosable(self, pointer: impl Into<String>) -> Self;
    /// Same as calling `disclosable` for each pointer.
    pub fn disclosables<I, S>(self, pointers: I) -> Self
    where I: IntoIterator<Item = S>, S: Into<String>;
    /// Sets how many decoy digests to add. Default: `Decoys::default()` (1 to 3).
    pub fn decoys(self, decoys: Decoys) -> Self;
    /// Binds the SD-JWT to the Holder's key with `cnf` (`{"jwk": ...}`).
    pub fn holder_key(self, key: &komainu_jose::VerifyingKey) -> Self;
    /// Checks the input, creates the Disclosures and returns the unsigned SD-JWT.
    pub fn build(self) -> Result<UnsignedSdJwt, SdJwtError>;
}

/// How many decoy digests to add to each object that has `_sd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Decoys {
    /// No decoy digests.
    None,
    /// A number chosen at random in `min..=max` for each object.
    Between {
        /// The fewest decoys per object.
        min: u8,
        /// The most decoys per object.
        max: u8,
    },
}

impl Decoys {
    /// `Decoys::Between { min, max }`. `min > max` is reported by `build`.
    pub const fn between(min: u8, max: u8) -> Self;
}

impl Default for Decoys {
    /// `Decoys::Between { min: 1, max: 3 }`.
    fn default() -> Self;
}
```

```rust
/// A Disclosure (RFC 9901 §4.2) and its digest.
#[derive(Clone, PartialEq, Eq)]
pub struct Disclosure { /* encoded, digest, claim_name */ }

impl Disclosure {
    /// The base64url-encoded Disclosure, as it appears after `~`.
    pub fn as_str(&self) -> &str;
    /// The base64url-encoded SHA-256 digest of `as_str()`.
    pub fn digest(&self) -> &str;
    /// The claim name for an object property, `None` for an array element.
    pub fn claim_name(&self) -> Option<&str>;
}

// Debug は claim_name と digest だけを出す（ソルトと値を出さない）。
impl std::fmt::Debug for Disclosure { /* ... */ }
```

```rust
/// An SD-JWT whose Issuer-signed JWT is not signed yet.
#[derive(Clone)]
pub struct UnsignedSdJwt { /* payload: Vec<u8>, disclosures: Vec<Disclosure> */ }

impl UnsignedSdJwt {
    /// The JWT payload (compact JSON, UTF-8) to sign.
    pub fn payload(&self) -> &[u8];
    /// The Disclosures, in the order they were created (deepest first).
    pub fn disclosures(&self) -> &[Disclosure];
    /// Signs the payload with `key`. `options` sets `typ`.
    pub fn sign(
        self,
        key: &komainu_jose::SigningKey,
        options: &komainu_jose::jws::SignOptions,
    ) -> Result<SdJwt, SdJwtError>;
    /// Attaches a JWS Compact Serialization that was made elsewhere from `payload()`.
    pub fn attach(self, jws: impl Into<String>) -> Result<SdJwt, SdJwtError>;
}

/// A signed SD-JWT without a Key Binding JWT.
#[derive(Clone)]
pub struct SdJwt { /* jws: String, disclosures: Vec<Disclosure> */ }

impl SdJwt {
    /// The Issuer-signed JWT (JWS Compact Serialization).
    pub fn issuer_signed_jwt(&self) -> &str;
    /// The Disclosures.
    pub fn disclosures(&self) -> &[Disclosure];
    /// `<Issuer-signed JWT>~<Disclosure 1>~...~<Disclosure N>~`.
    pub fn to_compact_string(&self) -> String;
}

// UnsignedSdJwt と SdJwt の Debug は、Disclosure の数と、SdJwt では JWS の長さだけを出す。
```

```rust
/// Errors from building or signing an SD-JWT. Messages name pointers and claim
/// names, never claim values or salts.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SdJwtError {
    #[error("claims must be a JSON object")]
    ClaimsNotObject,
    #[error("reserved claim name {name:?} at {pointer:?}")]
    ReservedClaimName { pointer: String, name: String },
    #[error("cnf is already in the claims and a holder key was given")]
    CnfConflict,
    #[error("invalid JSON Pointer {pointer:?}")]
    InvalidPointer { pointer: String },
    #[error("the root cannot be selectively disclosable")]
    RootPointer,
    #[error("nothing at JSON Pointer {pointer:?}")]
    PointerNotFound { pointer: String },
    #[error("JSON Pointer {pointer:?} is given more than once")]
    DuplicatePointer { pointer: String },
    #[error("{name:?} must not be selectively disclosable (RFC 9901 section 9.7)")]
    CriticalClaim { name: String },
    #[error("decoys: min {min} is greater than max {max}")]
    InvalidDecoys { min: u8, max: u8 },
    #[error("the JWS does not match the payload")]
    JwsMismatch,
    #[error("could not generate random bytes")]
    Random,
    #[error(transparent)]
    Jose(#[from] komainu_jose::JoseError),
}
```

各バリアントのフィールドにも rustdoc を付ける（`#![deny(missing_docs)]`）。

### 4.2 ペイロードと Disclosure の形

- ペイロードは、元のクレームから選択的開示の値を取り除き、§5「振る舞い」のとおり `_sd`、`...`、`_sd_alg`、`cnf` を足した JSON オブジェクトを `serde_json::to_vec` で compact にしたもの。
- `_sd_alg` はいつもペイロードの直下に `"sha-256"` として入れる（`_sd` が 1 つもなくても入れる）。入れ子のオブジェクトには入れない。
- オブジェクトのプロパティの Disclosure は `[salt, name, value]`、配列の要素は `[salt, value]` を `serde_json::to_string` で compact にし、UTF-8 のバイト列を base64url（パディングなし）にしたもの。
- digest は、Disclosure の base64url の文字列（ASCII）の SHA-256 を base64url（パディングなし）にしたもの。
- 配列の要素の置き換えは `{"...": "<digest>"}` で、他のキーを持たない。
- `cnf` は `{"jwk": <VerifyingKey::to_jwk() を JSON として読んだもの>}`。`to_jwk` が出す `kid`、`use`、`alg` もそのまま入る。
- Compact Serialization は `<JWS>~` の後ろに各 Disclosure と `~` を続けたもの。末尾の `~` は省かない（RFC 9901 §4）。Disclosure の順は `disclosures()` の順。

### 4.3 公開の順序（`scripts/release.py`）

- `ORDER` の `komainu-jose` の直後に `komainu-sd-jwt` を足す。`komainu-sd-jwt` は `komainu-jose` だけに（バージョンつきで）依存する。CI の lint ジョブが `scripts/test_release.py` の `test_real_workspace` でワークスペースと `ORDER` の一致を確かめるので、`ORDER` は crate を足すのと同じコミットで直す（T1）。
- crate の数と一覧を持つ文書を合わせて直す（T2）。
  - `docs/releasing.md`: 冒頭の「eleven crates」と番号つきの一覧、Trusted Publishing の節の「each of the eleven crates」。`komainu-sd-jwt` は新しい crate なので、同じ節の「A brand-new crate must be published once manually」に当たる。その段落に、`komainu-sd-jwt` が次のリリースでこの手順を要することを 1 文足す。
  - `docs/design/library/README.md` §4.6 の `ORDER` の一覧。
  - `CLAUDE.md` の「11 クレート」を「12 クレート」にする。
  - `README.md` の crate の表と、機能の箇条書き（§6 の T2）。
- `scripts/test_release.py` は `release.ORDER` を参照しているので、変更は要らない。ワークスペースの実体に対する `check_order` が空であるテストで、`ORDER` とワークスペースの一致を確かめる。

### 4.4 チェックリスト（`docs/security/rfc9901.md`）

- `docs/security/README.md` の書き方に従う。見出しは `# RFC 9901 checklist`、前書き、箇条書き（Checked on 2026-12-02、Keep it current、Design notes にこの設計書、See also）、Status の定義、`| Section | Requirement | Status | Notes |` の表。
- 前書きは「the requirements that concern an **Issuer**」とする。
- Status に使う値は、`site/src/lib/checklist.ts` が受け付けるものだけにする: `Met`、`Not implemented`、`Not applicable`（必要なら `Partially met`）。`Gap` は使わない（追う Issue がないため）。
- 載せる節（Issuer の要件で BCP 14 のキーワードを持つもの）: §4（形式、末尾の `~`）、§4.1（署名、`none` の禁止、予約名、digest の重複、明示的な型付け）、§4.1.1、§4.1.2、§4.2.1〜§4.2.6、§9.1、§9.3、§9.4、§9.7、§9.8、§9.11、§10.1、§10.2、§10.3、§10.4。
- Status の決め方
  - crate が満たすものは `Met`。Notes に、満たしているコードとテストを書く。RFC の例で確かめるもの（F-2）は単体テストなので、`crates/sd-jwt/src/disclosure.rs` のようにファイルと `tests::<名前>` を書く。公開 API で確かめるものは `crates/sd-jwt/tests/issuance.rs` のテスト名を書く。
  - 呼び出し側が決めるもの（§4.1 と §9.11 の `typ`、§10.1 の時刻の丸めと一括発行ごとの鍵、§9.8 の鍵の公開、§10.2 の保存、§10.3 の転送路）は `Not applicable` にし、Notes に「呼び出し側の責任」であることと、crate がしていること（`SignOptions::typ` を通す、`Debug` に値を出さない、など）を書く。
  - §4.2.5 の配列へのデコイ（MAY）は `Not implemented`。オブジェクトの `_sd` へのデコイ（MAY）は `Met`。
  - §10.4（条件によって入らないクレームの有無を隠すためにデコイを足す SHOULD）は `Not applicable`。どのクレームが条件つきかを知っているのは呼び出し側で、crate は `_sd` を持つオブジェクトにだけデコイを入れる。Notes にこの理由と、`Decoys` で数を変えられることを書く。
  - §8（JWS JSON Serialization、OPTIONAL）は 1 行で `Not implemented`。
  - Holder と Verifier の要件（§4.3、§7 など）は、表の最後の 1 行 `Holder and Verifier requirements not listed above` にまとめて `Not applicable`。
- `docs/security/README.md` を直す。
  - 索引の表に行を足す: `| RFC 9901, SD-JWT | [rfc9901.md](rfc9901.md) | Issuer | — |`。
  - 「How a checklist is written」の前書きの決まり（Layout の 2）に、Issuer 側のチェックリストは **Issuer** と書くことを足す。
  - Status の表の `Not applicable` の意味に、ライブラリーの crate を呼ぶアプリケーションが決めること（the application that calls a library crate）を足す。
  - 「Which requirements are listed」に、Issuer 側のチェックリストでは他の側の要件を `Holder and Verifier requirements not listed above` の 1 行にまとめることを足す。

### 4.5 サイト（`site/src/data/specs.ts`）

- `specGroups` に新しいグループ `{ en: 'Verifiable credentials', ja: '検証可能なクレデンシャル' }` を最後に足し、`id: 'rfc9901'` の項目を置く。
- `numbers: ['RFC 9901']`、`urls: [rfc(9901)]`、`title` は英日とも `Selective Disclosure for JSON Web Tokens (SD-JWT)`、`summary` と `plain`（英日 2 段落ずつ）を書く。`plain` の 2 段落めは komainu の対応（Issuer 側だけ、`komainu-sd-jwt` crate、認可サーバーにはまだ組み込んでいない）。
- `related` は既存の id から `['rfc9068', 'rfc7523']` とする（JOSE の RFC は仕様の一覧に id を持たないため）。`guides` は空。
- 仕様の一覧の説明文を、OAuth 以外の仕様も含む言い方に直す。`site/src/i18n/en.ts` の `specs.description` を `The OAuth 2.0 and related specifications komainu implements, each with a one-line explanation and a requirement-by-requirement checklist.` に、`site/src/i18n/ja.ts` の同じキーを `komainu が実装している OAuth 2.0 と関連仕様の一覧です。仕様ごとに 1 行の説明と、要件単位のチェックリストがあります。` にする。ほかの文言（「What komainu implements」など）は仕様の種類を言っていないので変えない。
- サイトは `docs/security/rfc9901.md` から仕様ページを作る（`site/src/lib/checklist.ts`）。`npm run build` と `npm run check:links` で確かめる。

## 5. コンポーネント詳細

### komainu-sd-jwt

- 責務: RFC 9901 の Issuer 側で、SD-JWT を作って署名する。Holder と Verifier の処理、HTTP、鍵の保管はしない。
- 配置: `crates/sd-jwt/`（`Cargo.toml`、`README.md`、`src/lib.rs`、`src/builder.rs`、`src/disclosure.rs`、`src/pointer.rs`、`src/sd_jwt.rs`、`src/error.rs`、`src/random.rs`、`tests/issuance.rs`）
- 関連要件: F-1〜F-11、N-1〜N-5

#### 公開インターフェース

§4.1 のとおり。

#### データ

- `Cargo.toml`: `name = "komainu-sd-jwt"`、`description = "SD-JWT (RFC 9901) issuance for komainu"`、`version.workspace = true` などは `komainu-jose` に合わせる。`keywords = ["sd-jwt", "jwt", "selective-disclosure", "oauth", "verifiable-credentials"]`、`categories = ["cryptography", "authentication"]`。
- 依存: `komainu-jose`（`workspace = true`。ルートの `[workspace.dependencies]` に `komainu-sd-jwt` と並べて足す）、`serde_json`、`sha2`、`base64`、`rand`、`thiserror`。dev-dependencies: `proptest`。
- `[lints] workspace = true`。

#### 振る舞い

`build` は次の順で処理する。

1. 入力の検査
   1. `claims` がオブジェクトでなければ `ClaimsNotObject`。
   2. `claims` の中（入れ子を含む）に `_sd`、`...`、`_sd_alg` という名前のキーがあれば `ReservedClaimName`（`pointer` はそのキーの Pointer）。
   3. `holder_key` があり、直下に `cnf` があれば `CnfConflict`。
   4. `Decoys::Between { min, max }` で `min > max` なら `InvalidDecoys`。
   5. 各 Pointer を RFC 6901 で解釈する。空でなく `/` で始まらなければ `InvalidPointer`。`~` の後が `0` か `1` でなければ `InvalidPointer`。空文字列は `RootPointer`。
   6. Pointer を解釈した後のトークン列で重複を調べ、あれば `DuplicatePointer`（`pointer` は後に出たほう）。
   7. 検証に要るクレームを守る（RFC 9901 §9.7）。先頭のトークンが `iss`、`exp`、`nbf`、`cnf` なら、深さに関係なく `CriticalClaim`（`name` は先頭のトークン）。先頭のトークンが `aud` のときは、`aud` が配列で、トークンがちょうど 2 つ（`/aud/<添字>`）のときだけ許し、それ以外（`/aud`、`aud` が配列でない、`/aud/0/x`）は `CriticalClaim { name: "aud" }`。この検査は手順 8 より先に行うので、`/cnf/jwk` は `cnf` がクレームになくても `CriticalClaim` になる。
   8. 各 Pointer の指す値が元の `claims` にあるかを確かめる。途中がオブジェクトならキーで、配列なら 10 進の添字（先頭の `0` は `0` だけ、`-` は不可、範囲外は不可）でたどる。どこかでたどれなければ `PointerNotFound`。添字の書式の誤り（`01`、`-`、数字以外）は `InvalidPointer`。
2. 処理の順: Pointer をトークン列の長さの長い順に並べる（同じ長さなら入力の順）。子を先に Disclosure にして、親の Disclosure の値の中に子の digest が入るようにする（§4.2.6 の再帰的な Disclosure）。
3. オブジェクトのプロパティ（親がオブジェクト）: 親からキーを取り除き、新しいソルトで `[salt, name, value]` の Disclosure を作り、digest を親の「`_sd` の候補」に加える。
4. 配列の要素（親が配列）: 新しいソルトで `[salt, value]` の Disclosure を作り、その要素を `{"...": digest}` に置き換える。添字は変わらないので、同じ配列のほかの Pointer に影響しない。
5. `_sd` の確定: `_sd` の候補を持ったオブジェクトに、`Decoys` に従ってデコイの digest を足し（`Between` は `min..=max` から `random::below` で個数を選ぶ）、全体を辞書順に並べて `_sd` として入れる。候補がないオブジェクトには `_sd` を入れない（デコイも入れない）。確定させる時点は次の 2 つで、どのオブジェクトもちょうど 1 回だけ確定する。
   - 手順 3 と 4 で値を Disclosure にする直前に、その値の部分木（値そのものと、すべての子孫）の中で候補を持つオブジェクトをすべて確定させる。直接の子でない子孫（`/a/b/c` と `/a` の `b`）も、配列の要素の中のオブジェクト（`/arr/0/x` と `/arr/0` の `arr[0]`）もここで確定する。
   - すべての Pointer を処理したあと、ペイロードに残っている木の中で候補を持つオブジェクトをすべて確定させる。
   - 実装は、Pointer の木を後順（子を先）にたどる再帰でもよい。結果が上と同じであればよい。
6. 直下に `_sd_alg: "sha-256"` を足し、`holder_key` があれば `cnf: {"jwk": ...}` を足す。
7. ペイロードを `serde_json::to_vec` で compact にする。digest が全体で重複していないことを `debug_assert!` で確かめる（ソルトとデコイが 128 ビット以上の乱数なので、実際には起きない）。

`sign` は `komainu_jose::jws::sign(payload, key, options)` の結果で `SdJwt` を作る。

`attach` は次を確かめて `SdJwt` を作る。

1. `.` で 3 つに分かれる。
2. `komainu_jose::jws::peek_header(jws, jws.len())` がエラーにならない（`alg` が RS256 か ES256 であることを含む）。
3. 2 つめの部分が `payload()` の base64url（パディングなし）と一致する。

どれかに外れたら `JwsMismatch`。署名そのものは検証しない（鍵を持っていないため）。

乱数は `random.rs` にまとめる。`fn fill(buf: &mut [u8]) -> Result<(), SdJwtError>` が `SysRng` で埋め、失敗したら `Random`。`fn below(n: u32) -> Result<u32, SdJwtError>` は `0..n` の一様な整数を返す（`fill` で 4 バイトを取り、偏りが出ないように棄却サンプリングする。`n` は 1 以上）。デコイの個数は `min + below(max - min + 1)`。テストでソルトを固定するための口（`#[cfg(test)]` の関数か、crate の中だけで見える `build_with` のような関数）は crate の外に出さない。

#### エラー

| 状況 | 返すもの | 呼び出し側の扱い |
|---|---|---|
| クレームがオブジェクトでない | `ClaimsNotObject` | 呼び出し側の誤り。直して呼び直す |
| 予約名のキーがある | `ReservedClaimName { pointer, name }` | 同上 |
| `holder_key` と `cnf` の両方 | `CnfConflict` | 同上 |
| Pointer の書式の誤り、添字の書式の誤り | `InvalidPointer { pointer }` | 同上 |
| 空の Pointer | `RootPointer` | 同上 |
| Pointer の指す値がない | `PointerNotFound { pointer }` | 同上 |
| 同じ場所を指す Pointer が 2 つ | `DuplicatePointer { pointer }`（後に出たほう） | 同上 |
| `iss`、`aud`、`exp`、`nbf`、`cnf` を指す | `CriticalClaim { name }` | 同上 |
| デコイの下限が上限より大きい | `InvalidDecoys { min, max }` | 同上 |
| 付け戻した JWS がペイロードと合わない | `JwsMismatch` | 署名の手順の誤り |
| OS の乱数が取れない | `Random` | 一時的な障害として扱う |
| `sign` での署名の失敗 | `Jose(JoseError)` | `komainu-jose` と同じ。`attach` は `JoseError` を返さない（`peek_header` のエラーも `JwsMismatch` にする） |

#### 設定

該当なし（ビルダーの引数だけ）。

#### 受け入れ条件

§2.3 の F-1〜F-11 と §2.4 の N-1〜N-5。テストは `crates/sd-jwt/tests/issuance.rs`（公開 API）と各モジュールの単体テスト（RFC の例、ソルトの固定が要るもの）に置く。F-11 の復元器はテストの中だけに置き、公開しない。

#### 実装メモ

- RFC 9901 の例は Disclosure の JSON に `", "` の空白を入れているが、`serde_json::to_string` は空白を入れない。F-2 の Disclosure の例は RFC §4.2.1 が「同じく有効」として挙げる空白なしの版で確かめ、digest の例は RFC の文字列をそのまま digest 関数に渡して確かめる。
- `rand` 0.10 の `SysRng` の使い方は `crates/jose/src/key.rs:138` に合わせる。
- `Disclosure` の `PartialEq` はテストのために付ける。比較は `encoded` だけで十分（digest と claim_name は encoded から決まる）。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
  T2 --> T3
```

### T1. `komainu-sd-jwt` crate

- 依存: なし
- 対象: `crates/sd-jwt/`（新規）、`Cargo.toml`（`members` と `[workspace.dependencies]`）、`Cargo.lock`、`scripts/release.py`（`ORDER`）
- 内容: §4.1、§4.2、§5 のとおりに crate を作る。`ORDER` の `komainu-jose` の直後に `komainu-sd-jwt` を足す（§4.3）。README（英語。概要、例、対応範囲と対象外、`typ` と時刻の丸めが呼び出し側の責任であること）。F-1〜F-11、N-1〜N-5。
- 完了条件: §2.3、§2.4 の受け入れ条件を満たすテストが通る。README の例が doctest として動く。`check_order` がワークスペースに対して空を返す。
- 検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run -p komainu-sd-jwt`（なければ `cargo test -p komainu-sd-jwt`）、`cargo test --doc -p komainu-sd-jwt`、`python3 -m unittest discover -s scripts -p 'test_*.py'`

### T2. crate の一覧と文書

- 依存: T1
- 対象: `docs/releasing.md`、`docs/design/library/README.md`（§4.6）、`README.md`（機能の箇条書きと crate の表）、`CHANGELOG.md`（`[Unreleased]` の `### Added`）、`CLAUDE.md`
- 内容: §4.3 のとおり。README の crate の表に `| komainu-sd-jwt | SD-JWT (RFC 9901) issuance: Disclosures, decoy digests, cnf, signing with komainu-jose or an external signer |` を足す。README の機能の箇条書きの最後に、SD-JWT の発行（RFC 9901 へのリンク、`komainu-sd-jwt` crate、ライブラリーとして使うもので認可サーバーにはまだ組み込んでいないこと、Holder と Verifier の側は持たないこと）を 1 項目足す。CHANGELOG に新しい crate を書く（Issue #37 へのリンク）。
- 完了条件: 文書の crate の数と一覧が 12 になる（`grep -rn 'eleven\|11 クレート' docs/releasing.md CLAUDE.md` が何も返さない）。
- 検証: `grep -n 'komainu-sd-jwt' README.md CHANGELOG.md docs/releasing.md docs/design/library/README.md`、`cd site && npm ci && npm run build && npm run check:links`（README はサイトのガイドの元なので）

### T3. RFC 9901 のチェックリストとサイトの仕様ページ

- 依存: T2（チェックリストにテストの名前を書くため T1 が要る。設計書の状態とロードマップを「実装済み」にするので、最後に行う）
- 対象: `docs/security/rfc9901.md`（新規）、`docs/security/README.md`（索引と書き方の決まり）、`site/src/data/specs.ts`、`site/src/i18n/en.ts`、`site/src/i18n/ja.ts`、`docs/design/README.md`（ロードマップの表）
- 内容: §4.4、§4.5 のとおり。`docs/design/README.md` のロードマップの表は、M2 の行の状態を「未着手」から「着手。SD-JWT の発行（RFC 9901、[#37](https://github.com/ryoshrimp/komainu/issues/37) の一部）を実装済み（Unreleased）。設計は [changes/sd-jwt](changes/sd-jwt/README.md)、[チェックリスト](../security/rfc9901.md)」に変える（行は増やさない）。この設計書の「状態」を「実装済み」にする。領域の文書への統合は M2 の区切りで行い、統合先はそのとき決める。
- 完了条件: チェックリストの各行の Status が定義どおりで、Notes のテスト名が実在する。サイトに `/specs/rfc9901/` と `/ja/specs/rfc9901/` ができる。
- 検証: `cd site && npm ci && npm run build && npm run check:links`、チェックリストのテスト名を `grep` で確かめる

## 7. 未決事項

なし。
