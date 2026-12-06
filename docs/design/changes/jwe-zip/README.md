# Credential Request と Credential Response の JWE 圧縮（zip=DEF） 設計書

- 状態: レビュー済み
- 最終更新: 2026-12-07
- 関連: [#39](https://github.com/ryoshrimp/komainu/issues/39)（HAIP と適合テスト）、[changes/jwe](../jwe/README.md)（JWE 本体。`zip` は対象外としていた）、[changes/vci-conformance](../vci-conformance/README.md)、[適合テストの手順書](../../../conformance/oid4vci.md)、チェックリスト [OpenID4VCI](../../../security/oid4vci.md)
- 参考: RFC 7516 §4.1.3・§5.1・§5.2（`zip`）、RFC 7518 §7.3（`DEF`）、RFC 1951（DEFLATE）、RFC 8725 §3.6（暗号化前の圧縮）、OpenID4VCI 1.0 §8.2・§10・§12.2.4

## 1. 概要

OpenID4VCI 1.0 は、Credential Request と Credential Response の JWE に `zip`（圧縮）を使えるようにしている。Wallet は要求の `credential_response_encryption.zip` で応答の圧縮を求め、発行者はメタデータの `credential_request_encryption.zip_values_supported` と `credential_response_encryption.zip_values_supported` で受け付ける値を示す。komainu は今 `zip` を一律に拒否しており、OpenID4VCI 適合テストの `oid4vci-1_0-issuer-happy-flow`（暗号化の変種）が `zip=DEF` を付けた要求で `invalid_encryption_parameters` になって落ちる。本書では `komainu-jose::jwe` に `DEF` の圧縮と伸長を足し、VCI の要求と応答の両方で、設定したときだけ `zip=DEF` を受け付ける。

## 2. 要件

### 2.1 利用者と目的

- `komainu-vci` と `komainu-server` で Credential Issuer を動かす運用者: `zip=DEF` を使う Wallet（適合テストのスイートを含む）と相互運用する。
- `komainu-jose` を JWE のライブラリとして使う組み込み利用者: `zip=DEF` の JWE を作り、許したときだけ読む。

### 2.2 スコープ

- やること
  - `komainu-jose::jwe`: 圧縮アルゴリズムの型 `CompressionAlgorithm`（`DEF` だけ）、`EncryptOptions::zip` による暗号化前の圧縮、`JweHeader::zip`、許す `zip` と平文の長さの上限を取る `DecryptOptions` と `decrypt_with_options`・`decrypt_with_any_options`
  - `komainu-vci`: `RequestEncryption::zip_values` と `ResponseEncryption::zip_values`（既定は空）、メタデータの `zip_values_supported`、要求の `credential_response_encryption.zip`、`zip` を付けた要求の JWE の伸長。Credential エンドポイントと Deferred Credential エンドポイントの両方
  - `komainu-server`: `[credential_issuer.request_encryption]` と `[credential_issuer.response_encryption]` の `zip_values`、`config/komainu.example.toml`、`conformance/vci/komainu.toml` で両方を有効にする
  - CHANGELOG、`crates/jose/README.md`、`crates/vci/README.md`、`docs/getting-started.md`、チェックリスト（OpenID4VCI）、適合テストの手順書の Known failures、設計書の索引
- やらないこと
  - `DEF` 以外の圧縮（RFC 7518 で登録されているのは `DEF` だけ）
  - 既定で `zip` を受け付けること。暗号化前の圧縮は、攻撃者が平文の一部を操れると圧縮後の長さから中身が漏れうる（RFC 8725 §3.6）ので、`zip_values` を設定したときだけにする
  - VCI 以外の JWE（暗号化した JWT アクセストークン、Introspection 応答、`JwtVerifier` の復号）での `zip`。`jwe::decrypt` と `jwe::decrypt_with_any` は今までどおり `zip` を拒否するので、これらは変わらない
  - `crit` の受け付け（今までどおり拒否）
  - 適合テストのスイートを走らせて結果を確かめること（手順書に従って利用者が走らせる）。Known failures の `zip=DEF` の項は、本書の実装で直る前提で消す

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | `zip=DEF` の JWE を作れる | `EncryptOptions { zip: Some(CompressionAlgorithm::Deflate), .. }` で `encrypt` すると、保護ヘッダーに `"zip":"DEF"` が入る。4 つの alg × 2 つの enc のすべてで、`decrypt_with_options(.., &DecryptOptions::new(&ALL).allowed_zip(&[Deflate]))` が元の平文を返す。0 バイトの平文も戻せる。`b"a"` を 10240 個並べた平文では、暗号文（5 区切りの 4 番目を base64url で復号したもの）が 10240 バイトより短い |
| F-2 | 圧縮は生の DEFLATE | 圧縮後のバイト列は RFC 1951 の生の DEFLATE（zlib や gzip のヘッダーなし）で、`miniz_oxide::inflate::decompress_to_vec` で元に戻る（crate 内の単体テスト） |
| F-3 | 既定の復号は `zip` を拒否する | 復号できる鍵（`decrypt_with_any` では `kid` が合う鍵を含む鍵の列）で、`zip=DEF` の JWE を `decrypt` と `decrypt_with_any` に渡すと `JoseError::UnsupportedHeader("zip")`。`DecryptOptions::new(..)` だけ（`allowed_zip` なし）の `decrypt_with_options` も同じ |
| F-4 | ヘッダーで `zip` を読める | `peek_header` は `"zip":"DEF"` を `JweHeader::zip == Some(Deflate)` として返す。`zip` がなければ `None`。`"zip":"GZ"`、`"zip":"def"`、`"zip":1` は `UnsupportedHeader("zip")` |
| F-5 | 伸長後の長さに上限がある | `DecryptOptions::max_plaintext_len(n)` で、伸長後（`zip` なしなら復号後）の平文が `n` バイトを超えると `JoseError::Malformed("plaintext too large")`。`zip=DEF` の経路と `zip` なしの経路のそれぞれで、平文がちょうど `n` バイト（例: `n = 100`）なら通り、`n + 1` バイトなら拒否する。`b"\0"` を 2 MiB 並べた平文を `zip=DEF` で暗号化したもの（圧縮後は数 KiB）を `n = 65536` で復号すると、この誤りになる。`max_plaintext_len` を呼ばない `DecryptOptions::new(..).allowed_zip(..)` では、`MAX_JWE_LEN`（1 MiB）ちょうどの平文が通り、`MAX_JWE_LEN + 1` バイトは拒否する（`zip=DEF` の経路で確かめる） |
| F-6 | 壊れた圧縮データを拒否する | 保護ヘッダーに `zip=DEF` があり、復号した平文が DEFLATE として読めない JWE は `JoseError::Malformed("zip")`。crate 内の単体テストで、圧縮せずに `zip` ヘッダーを付けた JWE（平文は `b"the plaintext"`。DEFLATE として読むと失敗することを確かめてある）を作って確かめる。DEFLATE のストリームの終わりより後ろにあるバイトは、拒否せずに捨てる（`miniz_oxide` の動き。後ろのバイトも AES-GCM で認証されているので害はない）。同じ単体テストで、`deflate(b"abc")` の後ろに `b"xyz"` を足した平文の JWE が `b"abc"` に戻ることを確かめる |
| F-7 | メタデータに `zip_values_supported` を出す | `RequestEncryption::zip_values([Deflate])` と `ResponseEncryption::zip_values([Deflate])` を設定すると、`credential_request_encryption` と `credential_response_encryption` にそれぞれ `"zip_values_supported":["DEF"]` が出る。設定しないか空なら、このメンバーは出ない（既存のメタデータの JSON は変わらない） |
| F-8 | 応答を圧縮する | `ResponseEncryption::zip_values([Deflate])` のとき、暗号化した要求の `credential_response_encryption` に `"zip":"DEF"` があれば、Credential エンドポイントの 200・202 と Deferred Credential エンドポイントの 200・202 の JWE の保護ヘッダーに `"zip":"DEF"` が入り、伸長すると今までと同じ JSON になる。`zip` がなければ今までどおり圧縮しない |
| F-9 | 応答の `zip` の誤りを拒否する | 要求の `credential_response_encryption.zip` が、`ResponseEncryption` の `zip_values` にない（既定の空を含む）、`"DEF"` 以外の文字列（`"def"`、`"GZ"`）、文字列でない（`1`、`null`）のどれでも 400 `invalid_encryption_parameters` |
| F-10 | 圧縮した要求を受け付ける | `RequestEncryption::zip_values([Deflate])` のとき、保護ヘッダーに `"zip":"DEF"` を持つ要求の JWE を伸長して、今までの平文の JSON と同じに扱う（Credential と Deferred Credential の両方） |
| F-11 | 要求の `zip` の誤りを拒否する | 要求の JWE の `zip` が `RequestEncryption` の `zip_values` にない（既定の空を含む）、または `"DEF"` 以外のとき、400 `invalid_encryption_parameters`。伸長後の平文が `MAX_BODY_BYTES`（65536 バイト）を超えるときも 400 `invalid_encryption_parameters` |
| F-12 | サーバーで設定できる | `[credential_issuer.request_encryption]` と `[credential_issuer.response_encryption]` に `zip_values = ["DEF"]` を書くと F-7〜F-11 の動きになる。書かないか `[]` なら `zip` を受け付けない。`"DEF"` 以外の値（`"def"` を含む）は設定エラー（終了コード 2）で、メッセージは `credential_issuer.<request_encryption または response_encryption>.zip_values: unknown value: <値>`（`crates/server/tests/config_exit.rs` で、`[credential_issuer.response_encryption]` に `zip_values = ["def"]` を書いた設定の終了コードと標準エラーのメッセージを確かめる。`request_encryption` 側は鍵ファイルの検査が先に走るので、`crates/server/src/config/credential_issuer.rs` の単体テストで `zip_values("request_encryption", ..)` を直接呼んで確かめる） |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 依存 | 新しい crate を足さない。ワークスペースにある `miniz_oxide`（0.9、`komainu-status-list` が使用）を `komainu-jose` の依存に足すことは許す | `Cargo.lock` に新しい `name =` が増えないこと |
| N-2 | 伸長爆弾 | 伸長は `max_plaintext_len` を超えた時点で止め、それ以上のメモリを確保しない（`miniz_oxide::inflate::decompress_to_vec_with_limit` を使う） | F-5 のテスト |
| N-3 | 認証してから伸長 | 伸長は AES-GCM のタグを検証して復号に成功した後にだけ行う。`zip` を許すかどうかの検査は鍵の処理より前に行う | コードレビュー |
| N-4 | 秘密の扱い | 圧縮前後と伸長前後の平文は `Zeroizing<Vec<u8>>` に入れる。伸長に失敗したときの `DecompressError::output`（途中まで伸長した平文）も `zeroize` してから捨てる。`miniz_oxide` が内部でバッファを伸ばすときに残る途中の複製は消せないので、rustdoc にそう書く | コードレビュー |
| N-5 | 互換 | `zip_values` を設定しない利用者の動き（応答、メタデータの JSON）と、VCI 以外の JWE の利用は変わらない | 既存のテストが通る。変えてよい既存テストは §5.6 の表のものだけ |

### 2.5 前提と制約

- Rust 2024。依存の版はワークスペースの `Cargo.toml` に従う。`miniz_oxide` は `miniz_oxide.workspace = true` で足す。
- `jwe` モジュールはまだリリースしていない（`[Unreleased]` の `### Added` にある）。そのため `EncryptOptions` と `JweHeader` へのフィールドの追加と `peek_header` の変更は破壊的変更として扱わず、`### Changed` には書かない。`[Unreleased]` の `### Added` にある `komainu-jose` の `jwe` の項（「`zip` and `crit` are rejected.」で終わるもの）を書き換える（T1）。
- 利用者に見える変更は、変更をしたタスクが `CHANGELOG.md` の `[Unreleased]` に書く（T1 は `komainu-jose`、T2 は `komainu-vci`、T3 は `komainu-server`）。
- 既存の規約: `komainu-jose` の誤りはすべて `JoseError`、VCI の誤りは `{"error":"<code>"}` の 400。

## 3. 全体構成

| コンポーネント | 責務 | 配置 | 詳細 |
|---|---|---|---|
| JWE の圧縮 | `zip=DEF` の圧縮・伸長と、それを許す復号の入口 | `crates/jose/src/jwe/`（`algorithm.rs`、`mod.rs`） | §5.1 |
| VCI の圧縮 | 設定、メタデータ、要求の `zip` の解釈、要求の伸長、応答の圧縮 | `crates/vci/src/encryption.rs`、`crates/vci/src/credential/{request.rs,endpoint.rs}` | §5.2 |
| サーバーの設定 | `zip_values` の読み込みと `RequestEncryption`・`ResponseEncryption` への受け渡し | `crates/server/src/config/credential_issuer.rs`、`crates/server/src/credential_issuer.rs` | §5.3 |
| 文書 | 利用者向けの文書とチェックリスト | `docs/`、`crates/*/README.md`、`config/`、`conformance/vci/` | §5.4 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| DEFLATE | `miniz_oxide` 0.9（`deflate::compress_to_vec`、`inflate::decompress_to_vec_with_limit`） | ワークスペースにすでにあり、上限つきの伸長がある。pure Rust | `flate2`（新しい依存）|
| 圧縮レベル | 6（`miniz_oxide` の既定と同じ） | 速さと縮み方の釣り合い。結果は仕様で決まっていない | — |

### 3.2 主要な流れ

- 応答の圧縮: `request::parse` が `credential_response_encryption.zip` を `ResponseEncryptionParams::zip` に読む → `encryption::response_encryption` が設定の `zip_values` と照らす → `endpoint::answer` が `EncryptOptions { zip: params.zip, .. }` で `jwe::encrypt` する。
- 要求の伸長: `endpoint` の要求本文の読み込み（今の `peek_header` → `kid`・`enc` の検査 → `keys()` → `decrypt_with_any`）で、`peek_header` の後に `header.zip` を設定の `zip_values` と照らし、`decrypt_with_any` を `decrypt_with_any_options` に置き換える。

## 4. コンポーネント間の契約

### 4.1 `komainu-jose::jwe`（公開）

```rust
// algorithm.rs。KeyManagementAlgorithm と同じ形。mod.rs から pub use する。
/// A supported JWE compression algorithm (the `zip` header, RFC 7516 §4.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CompressionAlgorithm {
    /// `DEF`: raw DEFLATE (RFC 1951), RFC 7518 §7.3.
    Deflate,
}

impl CompressionAlgorithm {
    pub const ALL: [Self; 1] = [Self::Deflate];
    /// `"DEF"`.
    pub fn as_str(&self) -> &'static str;
}
// FromStr: "DEF" だけ（大文字小文字を区別）。ほかは JoseError::UnsupportedAlgorithm。
// Display、Serialize（as_str の文字列）、Deserialize（FromStr）も KeyManagementAlgorithm と同じに実装する。
// mod.rs の `pub use algorithm::{..}` と、crates/jose/src/lib.rs の `pub use jwe::{..}`（クレート直下）の両方に足す。

// mod.rs
#[derive(Debug, Clone, Default)]
pub struct EncryptOptions {
    pub typ: Option<String>,
    pub cty: Option<String>,
    /// The `zip` of the protected header. The plaintext is compressed before encryption.
    pub zip: Option<CompressionAlgorithm>,   // 追加
}

#[non_exhaustive]
pub struct JweHeader {
    // 既存の alg、enc、kid、typ、cty に加えて
    /// The `zip` header.
    pub zip: Option<CompressionAlgorithm>,   // 追加
}

/// What [`decrypt_with_options`] and [`decrypt_with_any_options`] accept.
#[derive(Debug, Clone, Copy)]
pub struct DecryptOptions<'a> {
    allowed_enc: &'a [ContentEncryptionAlgorithm],
    allowed_zip: &'a [CompressionAlgorithm],
    max_plaintext_len: usize,
}

impl<'a> DecryptOptions<'a> {
    /// `allowed_enc`, no `zip`, and plaintexts of at most `MAX_JWE_LEN` bytes.
    pub fn new(allowed_enc: &'a [ContentEncryptionAlgorithm]) -> Self;
    /// The `zip` values accepted. Empty (the default) refuses every `zip`.
    pub fn allowed_zip(self, values: &'a [CompressionAlgorithm]) -> Self;
    /// The longest plaintext, after decompression, in bytes.
    pub fn max_plaintext_len(self, len: usize) -> Self;
}

pub fn decrypt_with_options(jwe: &str, key: &DecryptionKey, options: &DecryptOptions<'_>)
    -> Result<Decrypted, JoseError>;
pub fn decrypt_with_any_options(jwe: &str, keys: &[DecryptionKey], options: &DecryptOptions<'_>)
    -> Result<Decrypted, JoseError>;

// 既存の関数は署名を変えず、次と同じ意味にする。
// decrypt(jwe, key, allowed_enc) == decrypt_with_options(jwe, key, &DecryptOptions::new(allowed_enc))
// decrypt_with_any(jwe, keys, allowed_enc) == decrypt_with_any_options(jwe, keys, &DecryptOptions::new(allowed_enc))
```

`Decrypted::plaintext` は伸長後の平文。`Decrypted::header.zip` は保護ヘッダーの `zip`。

誤り（`decrypt_with_options`。上から順に検査する。`parse` の中の順は今のままで、`zip` の解釈を今の `for name in ["zip", "crit"]` のループの位置、つまり `crit` の検査の直後で `alg` の解釈の前に置く）:

| 状況 | 返すもの |
|---|---|
| 入力の長さ、区切り、base64url、ヘッダーの JSON | `Malformed(..)`（今までどおり） |
| `crit` がある | `UnsupportedHeader("crit")`（今までどおり） |
| `zip` が文字列 `"DEF"` でない | `UnsupportedHeader("zip")` |
| `alg`・`enc` がない、未対応、`kid`・`typ`・`cty` の型、encrypted key・iv・tag の長さ | 今の `parse` のとおり（`Malformed(..)` または `UnsupportedAlgorithm`） |
| `alg` が鍵と違う | `AlgorithmMismatch`（今までどおり） |
| `enc` が `allowed_enc` にない | `UnsupportedAlgorithm`（今までどおり） |
| `zip` があり `allowed_zip` にない | `UnsupportedHeader("zip")` |
| タグ不一致、鍵の展開・RSA の復号の失敗 | `DecryptionFailed`（今までどおり） |
| 伸長できない | `Malformed("zip")` |
| 平文（伸長後）が `max_plaintext_len` を超える | `Malformed("plaintext too large")` |

`peek_header` は今の `parse` の検査（上の表の 4 行目まで）をする（`zip` が `"DEF"` なら通す）。`decrypt_with_any_options` の鍵の選び方は `decrypt_with_any` と同じ（`kid` があればその鍵、なければ `alg` が合う鍵。候補がなければ `KeyNotFound`）。誤りは、候補の鍵が `DecryptionFailed` か `AlgorithmMismatch` で失敗したときだけ次の鍵を試し、すべて失敗したら最後の誤りを返す。それ以外の誤り（`UnsupportedHeader`、`UnsupportedAlgorithm`、認証が通った後の `Malformed("zip")`・`Malformed("plaintext too large")` など）は、ほかの鍵を試さずにすぐ返す。`decrypt_with_any` はこの関数を呼ぶので同じ動きになる（今は全ての誤りで次の鍵を試すが、`DecryptionFailed` と `AlgorithmMismatch` 以外は鍵によらず同じ結果なので、外から見える違いは伸長の誤りが上書きされなくなることだけ）。

### 4.2 `komainu-vci`（公開）

```rust
impl RequestEncryption {
    /// The `zip` values a Credential Request may be compressed with
    /// (`zip_values_supported`). Empty, the default, refuses compressed requests.
    pub fn zip_values(self, values: impl IntoIterator<Item = CompressionAlgorithm>) -> Self;
}
impl ResponseEncryption {
    /// The `zip` values a Wallet may ask the Credential Response to be compressed with
    /// (`zip_values_supported`). Empty, the default, refuses `zip` in `credential_response_encryption`.
    pub fn zip_values(self, values: impl IntoIterator<Item = CompressionAlgorithm>) -> Self;
}
```

- 両方に `pub(crate) zip_values: Vec<CompressionAlgorithm>` を足す。重複は取り除かず、与えた順に出す（`enc_values` と同じ）。空でも `build` の誤りにはしない（空は「圧縮なし」の意味）。
- `PartialEq for RequestEncryption` と `Debug for RequestEncryption` に `zip_values` を足す（`ResponseEncryption` は derive なので自動）。
- 直列化: `zip_values` が空でないときだけ、`enc_values_supported` の直後に `"zip_values_supported": [...]` を出す。`serialize_map` の長さもそれに合わせる。
- `CompressionAlgorithm` は `komainu_vci` から再輸出しない。利用者は `ContentEncryptionAlgorithm` と同じく `komainu_jose::jwe`（ファサードでは `komainu::jose::jwe`）から使う。

### 4.3 `komainu-vci`（内部）

```rust
// credential/request.rs
pub(crate) struct ResponseEncryptionParams {
    pub(crate) key: EncryptionKey,
    pub(crate) enc: ContentEncryptionAlgorithm,
    pub(crate) zip: Option<CompressionAlgorithm>,   // 追加
}
```

### 4.4 サーバーの設定

```toml
[credential_issuer.request_encryption]
zip_values = ["DEF"]     # 既定は []（圧縮した要求を受け付けない）
[credential_issuer.response_encryption]
zip_values = ["DEF"]     # 既定は []（応答の圧縮を受け付けない）
```

`EncryptionSection` に `#[serde(default)] pub zip_values: Vec<String>` を足す。`RequestEncryptionSettings` と `ResponseEncryptionSettings` に `pub zip_values: Vec<CompressionAlgorithm>` を足す。

## 5. コンポーネント詳細

### 5.1 JWE の圧縮（`crates/jose/src/jwe/`）

- 圧縮と伸長は `mod.rs` の非公開関数（または非公開の子モジュール `zip.rs`）に分ける。`fn deflate(plaintext: &[u8]) -> Zeroizing<Vec<u8>>`（`miniz_oxide::deflate::compress_to_vec(plaintext, 6)`）と `fn inflate(data: &[u8], max_len: usize) -> Result<Zeroizing<Vec<u8>>, JoseError>`（下の `decrypt_with_options` の伸長の規則）。F-2 の単体テストは `deflate` の結果を `miniz_oxide::inflate::decompress_to_vec` で戻し、F-6 の単体テストのため、`encrypt` の中身を `fn seal(aead_plaintext: &[u8], key: &EncryptionKey, enc: ContentEncryptionAlgorithm, options: &EncryptOptions, zip_header: Option<CompressionAlgorithm>) -> Result<String, JoseError>` のような非公開関数に切り出す（`zip_header` はヘッダーに書く `zip`、`aead_plaintext` は AES-GCM にそのまま渡すバイト列。`epk` は今までどおり関数の中で足す）。`encrypt` は `seal(&deflate(plaintext) または plaintext, key, enc, options, options.zip)` を呼ぶ。テストは `zip_header` を付けて圧縮しないバイト列を渡す。
- `encrypt`: `options.zip` が `Some` なら、ヘッダーに `"zip": "DEF"` を入れ、`deflate(plaintext)` の結果を AES-GCM で暗号化する。`None` なら今までどおり。ヘッダーのほかのメンバーは変えない。rustdoc の「The header holds `alg`, `enc`, `kid` ...」に `zip` を足す。
- `parse`: `crit` の検査はそのまま。`zip` は、なければ `None`、文字列 `"DEF"` なら `Some(Deflate)`、それ以外（ほかの文字列、文字列でない値）は `UnsupportedHeader("zip")`。今の `for name in ["zip", "crit"]` のループから `zip` を外す。
- `decrypt_with_options`: 今の `decrypt` の本体をここに移し、§4.1 の表の順に検査する。`zip` の許可の検査は `enc` の検査の直後（鍵の処理の前）。AES-GCM の復号の後、`zip` が `Some(Deflate)` なら `miniz_oxide::inflate::decompress_to_vec_with_limit(&plaintext, max_plaintext_len)` で伸長し、`Err` の `status` が `TINFLStatus::HasMoreOutput` なら `Malformed("plaintext too large")`、ほかの `Err` は `Malformed("zip")`。どちらの `Err` も、`output`（途中まで伸長した平文）を `zeroize` してから捨てる。`zip` が `None` なら復号した平文の長さを `max_plaintext_len` と比べる。結果は `Zeroizing<Vec<u8>>` に入れる。
- `decrypt`・`decrypt_with_any` は `DecryptOptions::new(allowed_enc)` で新しい関数を呼ぶだけにする。
- モジュールの rustdoc（`//!` の 1 段落目）の「`zip` and `crit` are rejected」を、「`crit` is rejected; `zip` (`DEF`) is written with [`EncryptOptions::zip`] and read only when [`DecryptOptions::allowed_zip`] allows it」の意味に直す。`peek_header`・`decrypt`・`decrypt_with_any` の rustdoc の誤りの説明も §4.1 に合わせる。
- `JoseError::UnsupportedHeader` の rustdoc（`crit`, or `cty` in a JWT）に `zip` を、`JoseError::Malformed` の rustdoc（length, segments, base64url, JSON, header member types）に「a JWE plaintext that cannot be decompressed or is too long」の意味を足す。
- `crates/jose/README.md` の JWE の項の「`zip` and `crit` are rejected」を、`zip=DEF` を書けること、読むのは `DecryptOptions::allowed_zip` で許したときだけであること、`crit` は拒否することに直す（T1 で行う）。

### 5.2 VCI の圧縮（`crates/vci/src/`）

- `credential/request.rs` の `response_encryption`: `if object.contains_key("zip") { return Err(INVALID) }` を消し、`zip` メンバーがなければ `None`、文字列で `CompressionAlgorithm::from_str` が通れば `Some`、それ以外は `Err(INVALID)` にする。rustdoc の「and no `zip`」を「and an optional string `zip` the library knows」に直す。
- `encryption.rs` の `response_encryption`: 今の条件に「`params.zip` が `Some(z)` で `settings.zip_values` が `z` を含まない」を足して `Err(INVALID)` にする。
- `credential/endpoint.rs` の要求本文の読み込み（`peek_header` を呼ぶ関数）: `peek_header` の後の検査に「`header.zip` が `Some(z)` で `settings.zip_values` が `z` を含まない」を足して `INVALID` にする。`jwe::decrypt_with_any(jwe, &keys, &settings.enc_values)` を `jwe::decrypt_with_any_options(jwe, &keys, &DecryptOptions::new(&settings.enc_values).allowed_zip(&settings.zip_values).max_plaintext_len(MAX_BODY_BYTES))` に置き換える。誤りは今までどおりすべて 400 `invalid_encryption_parameters`。
- `credential/endpoint.rs` の `answer`: `EncryptOptions::default()` を `EncryptOptions { zip: params.zip, ..EncryptOptions::default() }` にする。Deferred（`credential/deferred.rs`）は同じ `response_encryption` と `answer` を通るので、別の変更は要らない。
- 要求の処理順は変えない（平文の要求に `credential_response_encryption` があれば、`zip` の有無にかかわらず 400 `invalid_encryption_parameters`）。

### 5.3 サーバーの設定（`crates/server/src/`）

- `config/credential_issuer.rs`: `EncryptionSection::zip_values` を足し、`enc_values` と同じ要領の関数 `zip_values(section, values)` で `Vec<CompressionAlgorithm>` に読む。既定値はなく、空は空のまま。読めない値は `invalid(format!("credential_issuer.{section}.zip_values: unknown value: {value}"))`。
- `credential_issuer.rs`: `RequestEncryption::new(..)` と `ResponseEncryption::new()` の連鎖に `.zip_values(encryption.zip_values.clone())` を足す。
- `config/komainu.example.toml`: 両方の節に `# zip_values = []   # ["DEF"]: ...` の行を足す（要求側は「accept requests compressed with DEF」、応答側は「compress the response when the wallet asks」の意味の注釈。RFC 8725 §3.6 の注意を一言添える）。
- `conformance/vci/komainu.toml`: 両方の節に `zip_values = ["DEF"]` を足す。

### 5.4 文書

- `crates/vci/README.md`: 172 行目の「Not supported: encryption of the request and the response (§10)」が今の実装と食い違っているので、要求と応答の暗号化（§10）に対応していること、`zip` は `zip_values` を設定したときだけ受け付けることに直す。
- `docs/getting-started.md`: 「Encrypted Credential Requests and Responses」の節の表に `zip` の行（`DEF`、`zip_values` を設定したときだけ）を足し、「Not supported」の文から `zip` を外す。同じ節の「the server has no VCI configuration of its own」は今のサーバー（`[credential_issuer.request_encryption]`・`[credential_issuer.response_encryption]` がある）と食い違っているので、サーバーでは両節の設定（`zip_values` を含む）で使えることに直す。
- `docs/security/oid4vci.md`: §12.2.4 の `credential_request_encryption`・`credential_response_encryption` の行の「`zip_values_supported` is never published, because `zip` is refused」を、`zip_values(..)` を設定したときに出すことに直す。§10 の行の「`zip` and `crit` are refused」を、`zip` は `RequestEncryption::zip_values` で許したときだけ伸長し（伸長後の上限は 65536 バイト）、応答は `credential_response_encryption.zip` が `ResponseEncryption::zip_values` にあれば圧縮すること、`crit` は拒否することに直す。T2 で足した `crates/vci/tests/encryption.rs` のテスト名（T2 の実装者が付けたもの）を書き添える。
- `docs/conformance/oid4vci.md`: Known failures の `oid4vci-1_0-issuer-happy-flow`（encrypted variant）の項を消す。見出しの数（`63 modules: 53 passed, 2 skipped, 8 failed`）は走らせ直していないので変えない。
- `docs/design/README.md`: JWE の行の「`A128CBC-HS256`、`zip`、JWE JSON Serialization は対象外」から `zip` を外し、本書の行（1 列目「済」、2 列目は内容と「設計は [changes/jwe-zip](changes/jwe-zip/README.md)」、[#39](https://github.com/ryoshrimp/komainu/issues/39) の一部、3 列目「次のリリースで実装済み（Unreleased）」）を「バッチ発行した Credential の発行時刻」の行の後に足す。
- 本書の「状態」を「実装済み」に、「最終更新」を実装した日にする。

### 5.5 受け入れ条件のテスト

| 要件 | テストの場所 |
|---|---|
| F-1、F-3、F-4、F-5 | `crates/jose/tests/jwe.rs` |
| F-2、F-6 | `crates/jose/src/jwe/mod.rs` の `#[cfg(test)]`（圧縮せずに `zip` ヘッダーを付けた JWE を作る内部の補助関数を使う） |
| F-7〜F-11 | `crates/vci/tests/encryption.rs` |
| F-12 | `crates/server/src/config/credential_issuer.rs` の `#[cfg(test)]`（値の読み込み）、`crates/server/tests/config_exit.rs`（`zip_values = ["def"]` が終了コード 2 とメッセージ）、`crates/server/tests/credential_issuer.rs`（`zip_values` を設定したサーバーで、メタデータの `zip_values_supported` と、`zip=DEF` を求めた要求の応答のヘッダーと中身） |

### 5.6 影響を受ける既存のコードとテスト

ここに挙げたもの以外の既存テストは、変えずに通す。テスト用の補助関数（`crates/vci/tests/encryption.rs` の `open` など）は、既存の呼び出しの動きを変えない限り、足したり引数を増やしたりしてよい（F-8 で `zip` を許して復号する補助関数が要る）。

| 対象 | 変え方 | 理由 |
|---|---|---|
| `crates/jose/tests/jwe.rs` の `zip_and_crit_are_rejected` | `peek_header` の `zip=DEF` は通ることに直し、`decrypt` は `UnsupportedHeader("zip")` のまま確かめる。`crit` は今までどおり | F-4 で `peek_header` が `DEF` を返すようになる |
| `crates/vci/tests/encryption.rs` の `the_response_encryption_rules` と `bad_jwes_are_invalid_encryption_parameters` | 変えない（既定の空の `zip_values` で今までどおり 400 になることを確かめ続ける） | — |
| `EncryptOptions { typ, cty }` を書いている箇所（`crates/application/src/token/mod.rs` の 2 か所、`crates/resource-server/tests/jwt_verify.rs`、`crates/jose/tests/jwe.rs` の `options()`） | `..EncryptOptions::default()` か `zip: None` を足す | フィールドの追加でコンパイルが通らなくなる |

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2 --> T3
```

### T1. `komainu-jose` の `zip=DEF`

- 依存: なし
- 対象: `crates/jose/Cargo.toml`、`crates/jose/src/jwe/{algorithm.rs,mod.rs}`、`crates/jose/src/error.rs`（rustdoc だけ）、`crates/jose/tests/jwe.rs`、`crates/jose/README.md`、§5.6 の `EncryptOptions` の箇所（`crates/application/src/token/mod.rs`、`crates/resource-server/tests/jwt_verify.rs`）、`CHANGELOG.md`
- 内容: §4.1、§5.1。F-1〜F-6、N-1〜N-4
- CHANGELOG: `[Unreleased]` の `### Added` にある `komainu-jose` の `jwe` の項を書き換え、`CompressionAlgorithm`、`EncryptOptions::zip`、`JweHeader::zip`、`DecryptOptions`、`decrypt_with_options`、`decrypt_with_any_options` を足し、「`zip` and `crit` are rejected.」を「`crit` is rejected; `zip` (`DEF`) is read only when `DecryptOptions::allowed_zip` allows it」の意味に直す（§2.5。`### Changed` には書かない）
- 完了条件: §5.5 の F-1〜F-6 のテストが通る。`Cargo.lock` に新しい `name =` が増えない
- 検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run -p komainu-jose --all-features`、`cargo test --doc -p komainu-jose`、`cargo nextest run -p komainu-application`、`cargo nextest run -p komainu-resource-server --all-features`（`EncryptOptions` の変更のため。`jwt_verify.rs` は feature `jwt` が要る）。`cargo-nextest` がなければ `cargo nextest run` を `cargo test` に読み替える（以下のタスクも同じ）

### T2. `komainu-vci` の要求と応答の `zip`

- 依存: T1
- 対象: `crates/vci/src/encryption.rs`、`crates/vci/src/credential/request.rs`、`crates/vci/src/credential/endpoint.rs`、`crates/vci/tests/encryption.rs`、`CHANGELOG.md`
- 内容: §4.2、§4.3、§5.2。F-7〜F-11、N-5
- CHANGELOG: `### Added` に `RequestEncryption::zip_values`、`ResponseEncryption::zip_values`、メタデータの `zip_values_supported`、`credential_response_encryption.zip` と圧縮した要求の受け付け（既定は無効）
- 完了条件: §5.5 の F-7〜F-11 のテストが通り、既存の `crates/vci/tests/encryption.rs` が変えずに通る
- 検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run -p komainu-vci --all-features`（`pg-tests` を含むので Docker が要る）、`cargo test --doc -p komainu-vci --all-features`

### T3. サーバーの設定と文書

- 依存: T2
- 対象: `crates/server/src/config/credential_issuer.rs`、`crates/server/src/credential_issuer.rs`、`crates/server/tests/credential_issuer.rs`、`crates/server/tests/config_exit.rs`、`config/komainu.example.toml`、`conformance/vci/komainu.toml`、§5.4 の文書、本書、`CHANGELOG.md`
- 内容: §4.4、§5.3、§5.4。F-12
- CHANGELOG: `### Added` に `[credential_issuer.request_encryption]` と `[credential_issuer.response_encryption]` の `zip_values`
- 完了条件: §5.5 の F-12 のテストが通る。§5.4 の文書がすべて直っている
- 検証: CLAUDE.md の「確認」の 4 つのコマンドすべてと、`cd site && npm ci && npm run build && npm run check:links`（`docs/` を変えるため）

## 7. 未決事項

なし。
