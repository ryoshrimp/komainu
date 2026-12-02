# cnf クレーム（RFC 7800）と JWK Thumbprint URI（RFC 9278） 設計書

- 状態: 実装済み
- 最終更新: 2026-12-02
- 関連: Issue #32（DPoP、M2）、#40（mTLS）、[鍵の設計](../../keys/README.md)、[リソースサーバーの設計](../../resource-server/README.md)

## 1. 概要

DPoP（RFC 9449、#32）の下ごしらえとして、送信者制約付きトークンの共通部品を作る。

- `komainu-jose` に、JWK Thumbprint（RFC 7638）の値型、JWK Thumbprint URI（RFC 9278）、`cnf` クレーム（RFC 7800）の型を足す。
- `komainu-resource-server` が JWT とイントロスペクションの応答から `cnf` を読み、`VerifiedToken` に載せる。`BearerLayer` は `cnf` 付きのトークンを Bearer として受け付けない。
- RFC 7800 と RFC 9278 のチェックリストとサイトの仕様ページを足す。

認可サーバーが `cnf` 付きのトークンを発行すること（保存、JWT への埋め込み、イントロスペクションの応答）は DPoP の設計で決める。この設計の範囲では、komainu の認可サーバーは `cnf` 付きのトークンを出さない。

## 2. 要件

### 2.1 利用者と目的

- `komainu-jose` を使う開発者。DPoP や mTLS の実装（komainu 自身を含む）で、鍵の thumbprint と `cnf` を型として扱いたい。
- `komainu-resource-server` を使うリソースサーバーの開発者。送信者制約付きトークンを Bearer として誤って受け付けないようにしたい。将来の DPoP 対応で、トークンに結び付いた鍵を知りたい。
- komainu を評価する人。RFC 7800 と RFC 9278 への対応状況をチェックリストで確かめたい。

### 2.2 スコープ

- やること
  - `komainu-jose`: `JwkThumbprint`、`CertificateThumbprint`、`JwkThumbprintUri`、`Confirmation`、`VerifyingKey::jwk_thumbprint`、`VerifyingKey::jwk_thumbprint_uri`。
  - `komainu-resource-server`: `Confirmation` 型、`VerifiedToken::confirmation`、`JwtVerifier` と `IntrospectionVerifier` の `cnf` の読み取り、`BearerLayer` での拒否。
  - チェックリスト `docs/security/rfc7800.md`、`docs/security/rfc9278.md`、サイトの仕様ページ、README、CHANGELOG、鍵とリソースサーバーの設計書の更新。
- やらないこと
  - DPoP（RFC 9449）の proof の検証、`DPoP` 認証スキーム、認可サーバーでの `cnf` の発行と保存（#32 の残り）。イントロスペクションの `token_type` が `Bearer` 以外の応答を無効にする既存の扱いも変えない（DPoP の設計で見直す）。
  - mTLS（RFC 8705、#40）。`x5t#S256` は値として読むだけで、証明書との照合はしない。
  - `cnf` の `jwe`、`jku`、`kid` メンバーの解釈。対称鍵の `jwk`。
  - `jkt` と `x5t#S256` を両方持つ `cnf`（DPoP と mTLS の二重の拘束）。誤りとして扱う。
  - SHA-256 以外のハッシュの JWK Thumbprint URI。
  - README のロードマップ表の更新（#32 を閉じるときに行う）。

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | JWK Thumbprint を値型で扱う | `JwkThumbprint::try_new` は §4.1 の thumbprint 文字列だけを受け付け、`VerifyingKey::jwk_thumbprint()` の値は `thumbprint()` の文字列と一致する |
| F-2 | JWK Thumbprint URI を作り、読む | RFC 7638 §3.1 の鍵で `jwk_thumbprint_uri().to_string()` が `urn:ietf:params:oauth:jwk-thumbprint:sha-256:NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs` になり、その文字列を `JwkThumbprintUri::parse` で読むと同じ値に戻る |
| F-3 | SHA-256 以外の URI を拒む | `...:sha-384:<値>` や IANA にない名前は `JoseError::InvalidValue { field: "jwk_thumbprint_uri", reason: "unsupported hash algorithm" }` |
| F-4 | `cnf` を読み書きする | 知らないメンバーのない `{"jkt":"<値>"}` と `{"x5t#S256":"<値>"}` は、読んで書くと `serde_json::Value` として同じになる。`{"jwk":{...}}` は、読んで書いて読み直すと同じ `Confirmation`（同じ `VerifyingKey`）になる。知らないメンバー（`kid` など）は無視する。鍵メンバー（§4.2）がちょうど 1 つで、それが `jwk`、`jkt`、`x5t#S256` のどれかでなければ誤り |
| F-5 | 鍵と `cnf` を照合する | `Confirmation::matches_key(&key)` は `Jwk` と `Jkt` で thumbprint が一致するとき `true`、`X5tS256` では常に `false` |
| F-6 | リソースサーバーが `cnf` を `VerifiedToken` に載せる | `cnf.jkt` の JWT は `confirmation == Some(Confirmation::Jkt(..))`、`cnf` のない JWT は `None`。イントロスペクションの応答も、`cnf.jkt` と `cnf` なしでは同じ結果になる（`jwk` の違いは §4.3） |
| F-7 | `cnf` 付きのトークンを Bearer で受け付けない | `BearerLayer` は `confirmation.is_some()` のトークンに 401 `invalid_token` を返し、内側のサービスを呼ばない |
| F-8 | 対応状況を公開する | `docs/security/rfc7800.md` と `docs/security/rfc9278.md` があり、サイトに `/specs/rfc7800/` と `/specs/rfc9278/`（日本語は `/ja/specs/...`）が出る |

### 2.4 非機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| N-1 | `komainu-resource-server` の既定の依存を増やさない | feature なし、または `introspection` だけのビルドで `komainu-jose` に依存しない。CI の lint ジョブ（`.github/workflows/ci.yml` の `cargo tree -p komainu-resource-server -e normal --prefix none` の 2 つ）がすでに確かめている |
| N-2 | 既存の公開 API を壊さない | `VerifyingKey::thumbprint() -> String` は残す。`VerifiedToken::new` の引数は変えない（`VerifiedToken` は `#[non_exhaustive]` なのでフィールド追加は非破壊） |
| N-3 | 秘密鍵を `cnf` に載せない | 秘密鍵のパラメーター（`d` など）を含む `jwk` は誤り |

### 2.5 前提と制約

- `komainu-jose` は RSA（2048〜4096 ビット、RS256）と EC P-256（ES256）の署名用の公開鍵だけを扱う（`VerifyingKey::from_jwk`）。`cnf.jwk` もこの範囲になり、それ以外の鍵（Ed25519、P-384、`use` が `sig` でない鍵など）は誤りになる。
- base64url は既存の `b64` モジュール（パディングなし、正準な末尾ビットのみ）に合わせる。
- RFC 7800 §1.1: メンバー名は大文字と小文字を区別する。RFC 9278 は大文字小文字と比較の規則を定めていないので、この設計では URI を文字列として厳密に比べる（§5.1）。

## 3. 全体構成

| コンポーネント | クレート・ファイル | 役割 |
|---|---|---|
| thumbprint の値型 | `crates/jose/src/thumbprint.rs`（新規） | `JwkThumbprint`、`CertificateThumbprint`、`JwkThumbprintUri` |
| `cnf` の型 | `crates/jose/src/confirmation.rs`（新規） | `komainu_jose::Confirmation`（serde 対応） |
| RS の `cnf` | `crates/resource-server/src/confirmation.rs`（新規） | `komainu_resource_server::Confirmation` と共通の読み取り |
| RS の検証器 | `crates/resource-server/src/jwt/claims.rs`、`crates/resource-server/src/introspection/response.rs` | `cnf` を読み `VerifiedToken` に載せる |
| RS の層 | `crates/resource-server/src/layer.rs` | `cnf` 付きを拒否 |
| 文書 | `docs/security/`、`site/src/data/specs.ts`、`README.md`、`CHANGELOG.md`、`docs/design/` | 対応状況の公開 |

### 3.1 技術選定

- 新しい依存も、既存の依存の feature も足さない。`komainu-jose` は既存の `sha2`、`base64`、`serde`、`serde_json`、`ddd-toolkit`（`derive`、`secret`）を使う。値型の serde は手で実装する（`ddd-toolkit` の `serde` feature は使わない）。
- リソースサーバーの `Confirmation` は `komainu-jose` の型を使わない（N-1）。`jwt` feature のときだけ `cnf.jwk` の解析に `komainu-jose` を使う。

### 3.2 主要な流れ

```mermaid
sequenceDiagram
    participant C as クライアント
    participant L as BearerLayer
    participant V as TokenVerifier
    C->>L: Authorization: Bearer <token>
    L->>V: verify(token)
    V-->>L: Some(VerifiedToken { confirmation })
    alt confirmation が Some
        L-->>C: 401 invalid_token
    else audiences に resource がない
        L-->>C: 401 invalid_token
    else
        L->>L: Authenticated を extensions に入れて内側へ
    end
```

## 4. コンポーネント間の契約

### 4.1 thumbprint の文字列形式

「thumbprint 文字列」は、SHA-256 の値（32 バイト）を base64url（パディングなし）にした文字列。検証の規則は両クレートで同じにし、次の順に調べる。

1. 長さ（UTF-8 のバイト数）がちょうど 43。
2. バイトがすべて `A-Z`、`a-z`、`0-9`、`-`、`_`。
3. 最後の文字が `A E I M Q U Y c g k o s w 0 4 8` のどれか（32 バイトの正準な符号化）。

`komainu-jose` では、1 のあと `b64::decode` が 32 バイトを返すことで 2 と 3 を確かめてよい。

### 4.2 `cnf` の JSON

RFC 7800 §3.1 の `cnf` は JSON オブジェクト。鍵を表すメンバー（「鍵メンバー」）は次の 5 つとし、メンバー名は大文字小文字を区別して比べる。

| メンバー | 値 | 定義 | この設計での扱い |
|---|---|---|---|
| `jwk` | 公開鍵の JWK（オブジェクト） | RFC 7800 §3.2 | 読む |
| `jkt` | JWK Thumbprint の thumbprint 文字列 | RFC 9449 §6.1 | 読む |
| `x5t#S256` | 証明書の SHA-256 thumbprint 文字列 | RFC 8705 §3.1 | 読む |
| `jwe` | 暗号化した JWK | RFC 7800 §3.3 | 数えるが、中は読まない |
| `jku` | JWK Set の URL | RFC 7800 §3.5 | 数えるが、中は読まない |

- 鍵メンバーの数は、値の型に関係なく、その名前のメンバーがあれば 1 と数える。
- 鍵メンバーが 2 つ以上ある `cnf` は誤り。RFC 7800 §3.1 の「`cnf` は 1 つの鍵だけを表す（`jwk`、`jwe`、`jku` は高々 1 つ）」を満たし、さらに `jkt` と `x5t#S256` の併用も拒む（RFC は禁じていないが、komainu は 1 つのトークンに 1 つの確認方法だけを扱う）。
- それ以外のメンバー（`kid`、未知の名前）は読まずに無視する（RFC 7800 §3.1 の MUST）。
- `cnf` の中の重複したメンバー名は調べない（`serde_json` の扱いどおり、後のものが残る）。

### 4.3 `cnf` の値と結果の対応

| `cnf` | `komainu_jose::Confirmation` | RS（`JwtVerifier`） | RS（`IntrospectionVerifier`） |
|---|---|---|---|
| メンバーがない | （呼ばれない。`Option` なら `None`） | `None` | `None` |
| `null`、オブジェクトでない値 | `Err` | トークン無効 | トークン無効 |
| 鍵メンバーが 2 つ以上 | `Err` | トークン無効 | トークン無効 |
| `jkt` だけ（thumbprint 文字列） | `Jkt` | `Some(Jkt(値))` | `Some(Jkt(値))` |
| `jkt` だけ（形式が誤り） | `Err` | トークン無効 | トークン無効 |
| `x5t#S256` だけ（thumbprint 文字列） | `X5tS256` | `Some(X5tS256(値))` | `Some(X5tS256(値))` |
| `x5t#S256` だけ（形式が誤り） | `Err` | トークン無効 | トークン無効 |
| `jwk` だけ（`from_jwk` が受け付ける） | `Jwk` | `Some(Jkt(鍵の thumbprint))` | `Some(Unsupported)` |
| `jwk` だけ（`from_jwk` が拒む、オブジェクトでない） | `Err` | トークン無効 | `Some(Unsupported)` |
| `jwe` だけ、`jku` だけ | `Err` | `Some(Unsupported)` | `Some(Unsupported)` |
| 鍵メンバーが 0 個（`{}`、`{"kid":"x"}`、未知の名前だけ） | `Err` | `Some(Unsupported)` | `Some(Unsupported)` |

- 「トークン無効」は、検証器が `Ok(None)` を返すこと（層は 401 `invalid_token`）。
- `JwtVerifier` は、`from_jwk` が拒む鍵を「壊れた鍵」と「正しいが未対応の鍵（Ed25519 など）」に分けない。どちらもトークン無効にする。`Unsupported` でもトークン無効でも層の応答は同じ 401 なので、分ける利点がない。
- イントロスペクションで `jwk` を検証しないのは、`introspection` だけのビルドに `komainu-jose` がないため（N-1）。
- `komainu_jose::Confirmation` に `Unsupported` に当たる値はない。読めない `cnf` は誤りにする（独自クレームに `Option<Confirmation>` を持つ JWT は `jwt::decode` が拒む）。読めない `cnf` を持つトークンも受け取りたい利用者は、`cnf` を `serde_json::Value` で受ける。

## 5. コンポーネント詳細

### 5.1 `komainu-jose`: thumbprint の値型（`crates/jose/src/thumbprint.rs`）

#### 公開インターフェース

`lib.rs` で `mod thumbprint;` と `pub use thumbprint::{CertificateThumbprint, JwkThumbprint, JwkThumbprintUri};`。

```rust
/// RFC 7638 の SHA-256 JWK Thumbprint（43 文字の base64url）。
#[derive(ValueObject)]
#[value_object(validate = validate_jwk_thumbprint, error = JoseError)]
pub struct JwkThumbprint(String);

/// 証明書の SHA-256 thumbprint（RFC 8705 の x5t#S256。43 文字の base64url）。
#[derive(ValueObject)]
#[value_object(validate = validate_certificate_thumbprint, error = JoseError)]
pub struct CertificateThumbprint(String);

fn validate_jwk_thumbprint(value: &JwkThumbprint) -> Result<(), JoseError>;          // check(.., "jwk_thumbprint")
fn validate_certificate_thumbprint(value: &CertificateThumbprint) -> Result<(), JoseError>; // check(.., "x5t#S256")
fn check(s: &str, field: &'static str) -> Result<(), JoseError>;                      // §4.1

impl JwkThumbprint {
    /// この thumbprint の JWK Thumbprint URI。
    pub fn to_uri(&self) -> JwkThumbprintUri;
}

/// RFC 9278 の JWK Thumbprint URI。ハッシュは SHA-256 だけ。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct JwkThumbprintUri { /* JwkThumbprint を持つ */ }

impl JwkThumbprintUri {
    pub const PREFIX: &'static str = "urn:ietf:params:oauth:jwk-thumbprint:sha-256:";
    pub fn new(thumbprint: JwkThumbprint) -> Self;
    pub fn parse(uri: &str) -> Result<Self, JoseError>;
    pub fn thumbprint(&self) -> &JwkThumbprint;
    /// 鍵の thumbprint がこの URI の値と等しいとき true。
    pub fn matches(&self, key: &VerifyingKey) -> bool;
}
impl fmt::Display for JwkThumbprintUri;   // PREFIX + thumbprint
impl FromStr for JwkThumbprintUri;        // Err = JoseError、parse と同じ

impl VerifyingKey {
    pub fn jwk_thumbprint(&self) -> JwkThumbprint;
    pub fn jwk_thumbprint_uri(&self) -> JwkThumbprintUri;
}
```

- `ValueObject` の derive が出すもの（`try_new`、`as_inner`、`Debug`、`Clone`、`PartialEq`、`Eq`、`Hash` など）は `Kid`（`crates/jose/src/kid.rs`）と同じ。`Display` は `Kid` と同じく、`JwkThumbprint` と `CertificateThumbprint` の両方に手で実装し、中の文字列をそのまま出す。
- `JwkThumbprint`、`CertificateThumbprint`、`JwkThumbprintUri` に `Serialize` と `Deserialize` を手で実装する。どれも JSON の文字列。`Deserialize` は `String` を読んで `try_new`／`parse` に通し、誤りは `serde::de::Error::custom(JoseError の Display)` にする。
- `impl VerifyingKey` の 2 つの関数は `thumbprint.rs` に書く。`jwk_thumbprint()` は `JwkThumbprint(self.thumbprint())` と直接作る（`thumbprint()` は必ず §4.1 の形を返すので検証を通さない。`expect` と `unwrap` は使わない。その理由をコメントに書く）。

#### 振る舞い

`JwkThumbprintUri::parse(uri)`:

1. `uri` が `urn:ietf:params:oauth:jwk-thumbprint:`（小文字、完全一致）で始まらなければ「形が違う」。
2. 残りを最初の `:` で「ハッシュ名」と「値」に分ける。`:` がなければ「形が違う」。
3. ハッシュ名が `sha-256`（小文字、完全一致）でなければ「未対応のハッシュ」。空のハッシュ名、`SHA-256`、`sha-384` はここに入る。
4. 値を §4.1 で検証する。誤りなら「値が誤り」（`JwkThumbprint::try_new` のエラーはそのまま返さず、下の表のエラーに置き換える）。空の値や、値の中に `:` がある場合もここに入る。

大文字小文字を区別するのは、RFC 9278 が比較の規則を定めておらず、例も RFC 9449 などの利用例も小文字だけだから。`Display` は `PREFIX` + 値で、`parse` できた文字列は `to_string()` で必ず元に戻る。

#### エラー

| 条件 | エラー |
|---|---|
| thumbprint の長さが 43 バイトでない | `JoseError::InvalidValue { field, reason: "length must be 43" }` |
| 長さは 43 だが、文字が base64url でない、または末尾が正準でない | `JoseError::InvalidValue { field, reason: "not base64url of 32 bytes" }` |
| URI の形が違う（手順 1、2） | `JoseError::InvalidValue { field: "jwk_thumbprint_uri", reason: "not a JWK thumbprint URI" }` |
| 未対応のハッシュ（手順 3） | `JoseError::InvalidValue { field: "jwk_thumbprint_uri", reason: "unsupported hash algorithm" }` |
| 値が誤り（手順 4） | `JoseError::InvalidValue { field: "jwk_thumbprint_uri", reason: "invalid thumbprint" }` |

上 2 行の `field` は、`JwkThumbprint` が `"jwk_thumbprint"`、`CertificateThumbprint` が `"x5t#S256"`。`JoseError::InvalidValue` の doc コメント（今は「A `Kid` or `typ` value」）を、thumbprint と URI も含む言い方に直す。

#### 受け入れ条件

- RFC 7638 §3.1 の鍵で `jwk_thumbprint().as_inner()` が `NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs`。
- RFC 9278 §6 の URI（RFC 本文では折り返されているので、1 行につないだ `urn:ietf:params:oauth:jwk-thumbprint:sha-256:NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs`）が `parse` でき、`to_string()` で同じ文字列に戻る。
- `parse` の誤り: `URN:IETF:...` と `urn:ietf:params:oauth:jwk-thumbprint`（`:` なし）は "not a JWK thumbprint URI"。`...:sha-384:<値>`、`...:SHA-256:<値>`、`...::<値>` は "unsupported hash algorithm"。`...:sha-256:`、`...:sha-256:short`、`...:sha-256:<値>:x` は "invalid thumbprint"。
- thumbprint の誤り: 42 バイトと 44 バイトは "length must be 43"。43 バイトで `+` や `=` を含む値、末尾が `B` の値、非 ASCII を含んで 43 バイトの値は "not base64url of 32 bytes"。
- `matches` は同じ鍵で `true`、別の鍵で `false`。
- 3 つの型とも、`serde_json` で文字列として往復する。誤った文字列の `Deserialize` はエラーになる（文言は比べない）。

### 5.2 `komainu-jose`: `Confirmation`（`crates/jose/src/confirmation.rs`）

#### 公開インターフェース

`lib.rs` で `mod confirmation;` と `pub use confirmation::Confirmation;`。

```rust
/// RFC 7800 の `cnf` クレーム。鍵メンバーはちょうど 1 つ。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Confirmation {
    /// `jwk`: 公開鍵そのもの（RFC 7800 §3.2）。
    Jwk(VerifyingKey),
    /// `jkt`: JWK Thumbprint（RFC 9449 §6.1）。
    Jkt(JwkThumbprint),
    /// `x5t#S256`: 証明書の thumbprint（RFC 8705 §3.1）。
    X5tS256(CertificateThumbprint),
}

impl Confirmation {
    /// `cnf` の値（JSON オブジェクトの文字列）を読む。
    pub fn from_json(json: &str) -> Result<Self, JoseError>;
    /// `Jwk` は鍵から計算した値、`Jkt` はその値、`X5tS256` は `None`。
    pub fn jwk_thumbprint(&self) -> Option<JwkThumbprint>;
    /// `key` がこの確認方法の鍵であるとき true。`X5tS256` は常に false。
    pub fn matches_key(&self, key: &VerifyingKey) -> bool;
}
impl Serialize for Confirmation;
impl<'de> Deserialize<'de> for Confirmation;
```

利用者は独自クレームの型に `cnf: Option<Confirmation>` を持たせて `jwt::decode` と `jwt::encode` で使う（rustdoc の例にする）。

```rust
#[derive(Serialize, Deserialize)]
struct MyClaims {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cnf: Option<komainu_jose::Confirmation>,
}
```

#### 振る舞い

- `Deserialize`: `serde_json::Map<String, Value>` として読み（オブジェクトでなければ serde のエラー）、§4.2 と §4.3 の規則で判定する。
  1. 鍵メンバー 5 つのうち、あるものを数える。ちょうど 1 つでなければ誤り。
  2. それが `jwe` か `jku` なら誤り（未対応）。
  3. `jkt` と `x5t#S256` は JSON の文字列で、§4.1 の形式であること。
  4. `jwk` はオブジェクトで、`VerifyingKey::from_jwk`（値を文字列に直して渡すか、`jwk.rs` の `from_jwk_map` を `pub(crate)` にして使う）が受け付けること。秘密鍵のパラメーター、対称鍵、未対応の `kty` は誤り。`kid` は `VerifyingKey` に残り、その他の追加メンバーは `from_jwk` の扱いどおり捨てられる。
- `from_json(json)`: `serde_json::from_str::<Confirmation>(json)` の結果を返し、誤りはすべて `JoseError::InvalidClaim("cnf")` にする。
- `Serialize`: 1 メンバーだけのオブジェクト。`{"jwk": <VerifyingKey の Serialize>}`、`{"jkt": "<値>"}`、`{"x5t#S256": "<値>"}`。`VerifyingKey` の `Serialize` は `use` と `alg` を足して決まった順に出すので、`jwk` は元の JSON と同じにはならない（F-4）。
- `jwt::decode` の中で `cnf` が誤りだった場合は、既存の扱いどおり `JoseError::InvalidClaim("custom claims")` になる。

#### エラー

| 条件 | `from_json` | `Deserialize` |
|---|---|---|
| JSON として読めない、オブジェクトでない | `JoseError::InvalidClaim("cnf")` | serde のエラー |
| 鍵メンバーが 0 個か 2 個以上 | 同上 | `de::Error::custom("cnf must have exactly one key member")` |
| `jwe` か `jku` | 同上 | `de::Error::custom("unsupported cnf member")` |
| `jkt`／`x5t#S256`／`jwk` の値が誤り | 同上 | `de::Error::custom("invalid cnf member")` |

テストでは serde のエラーの文言を比べない（誤りになることだけ確かめる）。

#### 受け入れ条件

- `{"jkt":"<RFC 7638 の値>","kid":"x"}` を読むと `Jkt`、書くと `{"jkt":"<値>"}`。
- `{"jwk":<RFC 7638 §3.1 の鍵>}` を読むと `Jwk`、`jwk_thumbprint()` が RFC 7638 の値。書いて読み直すと同じ値。
- 次は誤り: `{"jwk":..,"jkt":..}`、`{"jkt":..,"x5t#S256":..}`、`{"jwk":..,"jku":".."}`、`{}`、`{"kid":"x"}`、`{"jku":"https://as.example/jwks"}`、`{"jwe":"a.b.c.d.e"}`、`"str"`、`null`、`{"jkt":123}`、`{"jkt":"short"}`、`d` を含む `jwk`、`{"jwk":"str"}`。
- `jwt::encode` してから `jwt::decode` すると、独自クレームの `cnf` が同じ値に戻る（`Jwk`、`Jkt`、`X5tS256` の 3 通り）。`cnf` が `{"jku":".."}` の JWT は `decode` が `InvalidClaim("custom claims")`。
- `matches_key`: `Jwk(k)` と `Jkt(k の thumbprint)` は `k` で `true`、別の鍵で `false`。`X5tS256` は `false`。

### 5.3 `komainu-resource-server`: `Confirmation` と `VerifiedToken`（`crates/resource-server/src/confirmation.rs`、`verifier.rs`）

#### 公開インターフェース

```rust
/// トークンの `cnf` クレーム（RFC 7800）。リソースサーバーが照合に使う形。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Confirmation {
    /// 鍵の SHA-256 JWK Thumbprint（43 文字の base64url）。`cnf.jkt`、または
    /// `JwtVerifier` が `cnf.jwk` から計算した値。
    Jkt(String),
    /// 証明書の SHA-256 thumbprint（`cnf.x5t#S256`。43 文字の base64url）。
    X5tS256(String),
    /// このクレートが読めない確認方法。
    Unsupported,
}

pub struct VerifiedToken {
    // 既存のフィールドに追加
    /// 送信者制約。`None` は Bearer トークン。
    pub confirmation: Option<Confirmation>,
}

impl VerifiedToken {
    /// 送信者制約を設定する。
    pub fn with_confirmation(mut self, confirmation: Confirmation) -> Self;
}
```

- `lib.rs` で `mod confirmation;`（cfg なし）と `pub use confirmation::Confirmation;`。`Confirmation` 型は feature に関係なく公開する（`TokenVerifier` を自作する利用者が使う）。
- `VerifiedToken::new` は `confirmation: None` で作る。`VerifiedToken` の doc の「Build it with」に `with_confirmation` を足す。独自の `TokenVerifier` が `Jkt`／`X5tS256` に入れる文字列の形式は検査しない（doc に「43 文字の base64url を入れる」と書く）。

#### 振る舞い（内部の共通関数）

`confirmation.rs` に置き、3 つとも `#[cfg(any(feature = "jwt", feature = "introspection"))]` を付ける（`mod scope;` と同じ条件。feature なしの clippy で `dead_code` にならないようにする）。

```rust
/// `cnf.jwk` の値から thumbprint 文字列を作る関数。`None` はトークン無効。
pub(crate) type JwkThumbprinter = fn(&serde_json::Value) -> Option<String>;

/// `cnf` の値を読む。`Err(())` はトークン無効。
/// `jwk` が `None` のとき、`jwk` メンバーは `Confirmation::Unsupported` になる。
pub(crate) fn parse_cnf(
    value: &serde_json::Value,
    jwk: Option<JwkThumbprinter>,
) -> Result<Confirmation, ()>;

/// §4.1 の thumbprint 文字列かどうか。
pub(crate) fn is_thumbprint(s: &str) -> bool;
```

- §4.2 と §4.3 のとおり。判定の順序: オブジェクトでない（`null` を含む）→ `Err`。鍵メンバーが 2 つ以上 → `Err`。0 個 → `Unsupported`。1 つなら、`jkt`／`x5t#S256` は文字列かつ `is_thumbprint` で `Jkt`／`X5tS256`、そうでなければ `Err`。`jwe`／`jku` は `Unsupported`。`jwk` は、`jwk` 引数が `None` なら `Unsupported`、`Some(f)` なら `f(値)` が `Some(t)` で `Jkt(t)`、`None` で `Err`。
- `JwtVerifier` は `Some(..)`（§5.4）、`IntrospectionVerifier` は `None` を渡す。`jwk` 関数には `cnf.jwk` の値（オブジェクトとは限らない）をそのまま渡す。
- `jwt` だけのビルドで `JwkThumbprinter` の `None` の枝が、`introspection` だけのビルドで `Some` の枝が使われなくても、警告は出ない（引数の値なので）。もし feature の組み合わせで警告が出たら、その項目に合う `cfg` を付けて解く（`#[allow(dead_code)]` は使わない）。

### 5.4 `JwtVerifier` の読み取り（`crates/resource-server/src/jwt/claims.rs`）

- `AccessTokenClaims` に `cnf` を足す。メンバーがないときは `None`、`null` のときは `Some(Value::Null)` になるように読む。

  ```rust
  #[serde(default, deserialize_with = "present")]
  cnf: Option<serde_json::Value>,
  // fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> { Value::deserialize(d).map(Some) }
  ```

  `komainu_jose::Confirmation` は使わない（§4.3 の `Unsupported` を出すため）。
- `to_verified` で、`cnf` が `Some(value)` なら `parse_cnf(&value, Some(jwk_thumbprint))` に通す。`Err` なら `None`（トークン無効）。`jwk_thumbprint` は、値がオブジェクトでなければ `None`、そうでなければ `VerifyingKey::from_jwk(&value.to_string())` の `thumbprint()`。`from_jwk` が誤りなら `None`。
- 得た値を `with_confirmation` で載せる。

### 5.5 `IntrospectionVerifier` の読み取り（`crates/resource-server/src/introspection/response.rs`）

- `to_verified` の既存の判定（`token_type`、`client_id`、`sub`、`scope`、`aud`、`exp`）は順序も内容も変えない。そのあと、`members.get("cnf")` が `Some(value)` なら `parse_cnf(value, None)` に通す。`Err` なら `None`。
- `token_type` が `Bearer` 以外（`DPoP` など）の応答は、今までどおり `cnf` を見る前にトークン無効になる。このため、テストの応答には `token_type` を入れない（または `Bearer` にする）。

### 5.6 `BearerLayer`（`crates/resource-server/src/layer.rs`）

- `verify` が `Ok(Some(v))` を返したあと、audience の確認の前に、`v.confirmation.is_some()` なら `reject(BearerError::InvalidToken)` を返す。`tracing::debug!("sender-constrained token presented as a bearer token")` を出す（トークンの値は出さない）。
- `BearerError` に新しい種類は足さない。応答は既存の `invalid_token` と同じ（`WWW-Authenticate` の `error_description` も同じ）。

### 5.7 受け入れ条件（5.3〜5.6）

- JWT 検証器（`crates/resource-server/tests/jwt_verify.rs`。既存のテストの JWT の作り方に合わせる）: `cnf: {"jkt": <値>}` は `confirmation == Some(Jkt(値))`。`cnf: {"jwk": <RFC 7638 §3.1 の鍵>}` は `Some(Jkt("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"))`。`cnf: {"x5t#S256": <値>}` は `Some(X5tS256(値))`。`cnf: {"jku": ".."}` と `cnf: {}` は `Some(Unsupported)`。`cnf: {"jkt": "short"}`、`cnf: "x"`、`cnf: null`、`cnf: {"jkt":..,"x5t#S256":..}`、`cnf: {"jwk":..,"jku":..}`、秘密鍵を含む `jwk`、`kty: "OKP"` の `jwk` は `verify` が `Ok(None)`。`cnf` なしは `None`。
- イントロスペクション検証器（`introspection_verify.rs`）: `"cnf": {"jkt": <値>}` は `Some(Jkt(値))`、`"cnf": {"jwk": {...}}` と `"cnf": {"jwk": "x"}` は `Some(Unsupported)`、`"cnf": {"x5t#S256": "bad"}` と `"cnf": null` は `Ok(None)`、`cnf` なしは `None`。
- 表の全行は `confirmation.rs` の単体テストで確かめる（テストモジュールにも `#[cfg(all(test, any(feature = "jwt", feature = "introspection")))]` を付け、feature なしの `cargo test` と clippy が通るようにする。`parse_cnf` を直接呼ぶ。`jwk` 引数は固定値を返す関数でよい）。`is_thumbprint` は §5.1 の thumbprint の誤りの例と同じ入力で確かめる。
- 層（`tests/layer.rs`）: `with_confirmation(Confirmation::Jkt(..))` を付けた `VerifiedToken` を返すテスト用の検証器で、401、`WWW-Authenticate` に `error="invalid_token"`、内側のサービスは呼ばれない。`Unsupported` でも同じ。`confirmation: None` は従来どおり通る。
- CI と同じ 4 通りの clippy（feature なし、`jwt`、`introspection`、`--all-features`）が通る。

### 5.8 実装メモ

- `komainu_http::TokenServiceVerifier`（認可サーバー同居）は `VerifiedToken::new` で作るので、変更なしで `confirmation: None` になる。
- 利用者向けの説明も直す（T3 の対象）: `crates/resource-server/src/jwt/mod.rs` と `crates/resource-server/src/introspection/mod.rs` の「A token is accepted when ...」の節に、`cnf` の読み取り（§4.3 の要点）と、`cnf` 付きのトークンを `BearerLayer` が 401 にすることを足す。`crates/resource-server/README.md` に同じ趣旨を 1〜2 文で足す。

## 6. タスク計画

```mermaid
graph LR
    T1[T1 jose: thumbprint の値型] --> T2[T2 jose: Confirmation]
    T2 --> T3[T3 RS: cnf の読み取りと拒否]
    T3 --> T4[T4 文書とサイト]
```

### T1 `komainu-jose`: thumbprint の値型

- 依存: なし
- 対象: `crates/jose/src/thumbprint.rs`（新規）、`crates/jose/src/lib.rs`、`crates/jose/src/error.rs`（`InvalidValue` の doc）、`crates/jose/tests/rfc_vectors.rs`、`crates/jose/README.md`（機能の一覧があれば 1 行足す）
- 内容: §5.1。RFC 9278 §6 の例を `rfc_vectors.rs` に足す。公開項目に英語の rustdoc を付ける（既存の書き方に合わせる）。
- 完了条件: §5.1 の受け入れ条件がテストになって通る。
- 検証: `cargo fmt --all -- --check`、`cargo clippy -p komainu-jose --all-targets -- -D warnings`、`cargo test -p komainu-jose`、`cargo test --doc -p komainu-jose`

### T2 `komainu-jose`: `Confirmation`

- 依存: T1
- 対象: `crates/jose/src/confirmation.rs`（新規）、`crates/jose/src/lib.rs`、`crates/jose/src/jwk.rs`（`from_jwk_map` を `pub(crate)` にする場合）、`crates/jose/README.md`（同上）
- 内容: §5.2。
- 完了条件: §5.2 の受け入れ条件がテストになって通る。
- 検証: T1 と同じ。

### T3 `komainu-resource-server`: `cnf` の読み取りと拒否

- 依存: コードの上では T1 と T2 に依存しない（既存の `VerifyingKey::from_jwk` と `thumbprint()` だけを使う）。順番は T2 のあとにする（T4 が全部に依存するため、一列に進める）。
- 対象: `crates/resource-server/src/confirmation.rs`（新規）、`verifier.rs`、`lib.rs`、`jwt/claims.rs`、`jwt/mod.rs`（doc）、`introspection/response.rs`、`introspection/mod.rs`（doc）、`layer.rs`、`crates/resource-server/README.md`、`crates/resource-server/tests/jwt_verify.rs`、`introspection_verify.rs`、`layer.rs`
- 内容: §5.3〜§5.6、§5.8。
- 完了条件: §5.7 の受け入れ条件がテストになって通る。
- 検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo clippy -p komainu-resource-server --all-targets -- -D warnings`、同 `--features jwt`、同 `--features introspection`、同 `--all-features`、`cargo test -p komainu-resource-server --all-features`、`cargo test --doc -p komainu-resource-server --all-features`、`cargo tree -p komainu-resource-server -e normal --prefix none --features introspection | grep komainu-jose`（何も出ないこと）

### T4 文書とサイト

- 依存: T1、T2、T3
- 対象:
  - `docs/security/rfc7800.md`、`docs/security/rfc9278.md`（新規）、`docs/security/README.md`（表に 2 行）
  - `site/src/data/specs.ts`（Tokens のグループに `rfc7800`、`rfc9278`）、`site/src/i18n/doc-headings.ts`（チェックリストの `##`／`###` 見出しの訳。足さないとビルドが落ちる）
  - `README.md`（"What is supported" に 1 項目、Crates 表の `komainu-jose` と `komainu-resource-server` の説明）
  - `CHANGELOG.md` の `[Unreleased]` に `### Added` と `### Changed`
  - `docs/design/keys/README.md`（thumbprint の値型と `Confirmation` の節）、`docs/design/resource-server/README.md`（`VerifiedToken::confirmation` と層の拒否）、この設計書の「状態」を「実装済み」に
- 内容:
  - チェックリストは `docs/security/README.md` の「How a checklist is written」に従う（見出し、前書き、Checked on／Keep it current／Design notes／See also、使う Status の定義、表）。表に載せるのは BCP 14 のキーワードがある要件だけ。
  - `docs/security/README.md` の表の行: `| RFC 7800, Proof-of-Possession Key Semantics for JWTs | [rfc7800.md](rfc7800.md) | Resource server | — |`、`| RFC 9278, JWK Thumbprint URI | [rfc9278.md](rfc9278.md) | Library (`komainu-jose`) | — |`。RFC 番号の順に入れる。RFC 9278 はどちらのサーバーの要件でもないので、Side 列と前書きは規則の例外としてライブラリを対象にする。
  - `rfc7800.md`: 前書きは「**resource server**（`cnf` を受け取る側）と、`komainu-jose` で `cnf` を読み書きするアプリケーションに関わる要件」。認可サーバーが `cnf` を発行するのは #32 であることを前書きに書く。Design notes はこの設計書。See also は RFC 9068、RFC 7662、RFC 6750、RFC 9278 のチェックリスト。行:

    | Section | Requirement | Status | Notes の要点 |
    |---|---|---|---|
    | §3 | MUST: `sub` か `iss` の少なくとも一方がある（発行者） | Not applicable | 発行者の要件。`JwtVerifier` は RFC 9068 に従い `iss` と `sub` の両方を求めるので、欠けた JWT は受け付けない |
    | §3.1 | MUST: 理解できない confirmation メンバーを無視する | Met | RS の `parse_cnf`（[confirmation.rs](../../crates/resource-server/src/confirmation.rs)）。`kid` や未知の名前は読まず、鍵メンバーが読めない `cnf` は `Confirmation::Unsupported` にする（Bearer としては 401）。別に注記: `komainu_jose::Confirmation` も鍵メンバーの横の未知のメンバーは無視するが、読める鍵メンバーがない `cnf` は誤りにする |
    | §3.1 | MUST: `cnf` は 1 つの鍵だけを表す（`jwk`、`jwe`、`jku` は高々 1 つ）（発行者） | Not applicable | 発行者の要件。komainu は受け取る側で確かめ、2 つ以上なら拒む。より厳しく、`jkt` と `x5t#S256` も数える |
    | §3.2 | MUST: `jwk` はその鍵種の必須メンバーを持つ（発行者） | Not applicable | 発行者の要件。`VerifyingKey::from_jwk` が確かめ、欠けていれば拒む。RSA と P-256 だけ |
    | §3.2 | MAY: `jwk` は `kid` などのメンバーを持てる | Met | `from_jwk` は `kid` を保つ。`use` が `sig` 以外、鍵と合わない `alg`、秘密鍵のパラメーターは拒み、他は無視する |
    | §3.2 | 対称鍵の `jwk`（MAY: JWT が暗号化されていれば使える。MUST: そうでなければ鍵を暗号化する） | Not applicable | 対称鍵と `jwe` を扱わない。1 行にまとめる |
    | §3.5 | `jku`（MUST: 複数の鍵なら `kid` を含める。MUST: 完全性の保護。MUST: TLS とサーバーの検証） | Not applicable | `jku` を取りに行かない。1 行にまとめる |
    | — | Client and authorization server requirements not listed above | Not applicable | 提示者（クライアント）と発行者の要件。komainu の認可サーバーは `cnf` を発行しない（#32） |

    `## Notes` に、キーワードのない事項を書く: §3.3 `jwe` と §3.4 `kid` を読まないこと、§4 の audience の制限（`BearerLayer` が `aud` を確かめる）、`cnf` 付きのトークンを Bearer として受け付けないこと（RFC 9449 §7、RFC 8705 との関係）、認可サーバーの発行は #32。
  - `rfc9278.md`: 前書きは「`komainu-jose` が JWK Thumbprint URI を作り、読むときの要件（**library**）」。行:

    | Section | Requirement | Status | Notes の要点 |
    |---|---|---|---|
    | §4 | MUST: ハッシュの識別子は IANA の "Named Information Hash Algorithm Registry" の "Hash Name String" の値 | Met | `JwkThumbprintUri`（[thumbprint.rs](../../crates/jose/src/thumbprint.rs)）は `sha-256` だけを作り、読む。他の名前は登録済みでも `unsupported hash algorithm` で拒む |

    `## Notes` に: §3 の URI の形と大文字小文字を区別して比べること、§5 の SHA-256 が必須であること（唯一の対応）、§7.1（Multiple Public Keys per Private Key）は利用側の注意であること。
  - `specs.ts` の各項目: `id`、`numbers`、`urls`（`rfc(7800)`、`rfc(9278)`）、`title`（`en` と `ja` の両方に英語の正式名。`Proof-of-Possession Key Semantics for JSON Web Tokens (JWTs)`、`JWK Thumbprint URI`）、`summary`／`plain`（英日、既存の項目と同じ調子。komainu での現状＝ライブラリと RS の読み取りだけで、発行は今後、を書く）、`related`（`rfc7800` は `rfc9278`、`rfc9068`、`rfc7662`、`rfc6750`。`rfc9278` は `rfc7800`、`rfc9068`）、`guides` は空。既存の項目の `related` は変えない。
  - README の "What is supported": `komainu-jose` で `cnf`（RFC 7800）と JWK Thumbprint URI（RFC 9278）を扱え、リソースサーバーが送信者制約付きトークンを Bearer として受け付けないこと。チェックリストへのリンクを付ける。
  - CHANGELOG（英語）: Added に新しい公開型と関数、`VerifiedToken::confirmation`。Changed に `BearerLayer` の挙動（`cnf` 付きの JWT とイントロスペクション応答が 401 `invalid_token` になる。誤った `cnf` のトークンも同じ）。Issue は #32。
- 完了条件: F-8。チェックリストのリンクがすべて解決する。
- 検証: `python3 -I scripts/check_md_links.py docs/security/*.md`、`cd site && npm ci && npm run build && npm run check:links`、`cargo test --doc --workspace --features pg-tests`

## 7. 未決事項

なし。
