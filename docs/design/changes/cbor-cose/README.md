# CBOR と COSE の土台 設計書

- 状態: 実装済み
- 最終更新: 2026-12-05
- 関連: Issue #38（mdoc の発行）、#35（ロードマップ M2）、[RFC 8949: CBOR](https://www.rfc-editor.org/rfc/rfc8949)、[RFC 9052: COSE Structures and Process](https://www.rfc-editor.org/rfc/rfc9052)、[RFC 9053: COSE Initial Algorithms](https://www.rfc-editor.org/rfc/rfc9053)、[RFC 9360: COSE Header Parameters for X.509 Certificates](https://www.rfc-editor.org/rfc/rfc9360)、鍵と JOSE の設計書 [`docs/design/keys/README.md`](../../keys/README.md)、SD-JWT の設計書 [`changes/sd-jwt`](../sd-jwt/README.md)

## 1. 概要

#38 で mdoc（ISO/IEC 18013-5）を発行するには、CBOR のエンコードとデコードと、COSE_Sign1 の署名が要る。MSO を発行者の鍵で署名する `issuerAuth` に COSE_Sign1 を使い、Holder の鍵を MSO に入れる `deviceKey` に COSE_Key を使う。今回は、その土台になる新しい crate `komainu-cose` を作る。CBOR の値の型と決定的エンコーディング、COSE_Sign1 の署名と検証（ES256）、COSE_Key（EC2 P-256）を持つ。鍵は `komainu-jose` の `SigningKey` と `VerifyingKey` を使い、jose には生の署名と検証、P-256 の座標を扱う公開 API を足す。mdoc の構造（MSO、IssuerSigned など）と発行のエンドポイントは #38 の残りで作る。

## 2. 要件

### 2.1 利用者と目的

- #38 の mdoc 発行を実装する開発者。MSO を CBOR にし、tag 24 で包み、COSE_Sign1 で署名し、Holder の鍵を COSE_Key にする。
- komainu をライブラリーとして使う開発者。CBOR と COSE_Sign1 の小さな実装を単体で使える。

### 2.2 スコープ

- やること
  - 新しい crate `komainu-cose`（`crates/cose/`）。
  - `cbor` モジュール: CBOR の値の型 `Value`、決定的なエンコード（RFC 8949 §4.2.1 Core Deterministic Encoding）、厳格なデコード（整形式で妥当なもの。深さの上限と重複キーの拒否つき）、tag 24（Encoded CBOR data item、§3.4.5.1）で包む・ほどく関数。
  - COSE_Sign1（RFC 9052 §4.2、§4.4）の作成と署名、外部署名（署名対象を出して署名を付け戻す）、デコードと検証。detached payload を含む。
  - ヘッダー（RFC 9052 §3.1）: `alg`、`crit`、`kid` と、RFC 9360 の `x5chain`（ラベル 33）を型つきで読み書きする。ほかのラベルは `Value` のまま扱う。
  - アルゴリズムは ES256（RFC 9053 §2.1、値 -7）だけ。
  - COSE_Key（RFC 9052 §7、RFC 9053 §7.1）の EC2 P-256 の公開鍵。`VerifyingKey` との変換と、CBOR への書き出しと読み込み。読み込みは y の圧縮形（bool）も受け付ける。
  - `komainu-jose` の公開 API の追加（§4.1）。
  - fuzz の対象（`crates/cose/fuzz/`）。
  - チェックリスト `docs/security/rfc8949.md` と `docs/security/rfc9052.md`（RFC 9052 と 9053 をまとめる）、サイトの仕様ページ。
  - 公開の順序（`scripts/release.py` の `ORDER`）と、crate を列挙している文書の更新。
- やらないこと
  - mdoc の構造（MSO、IssuerSignedItem、DeviceResponse など）と発行の流れ、発行者証明書（IACA）の扱い、Combined Issuance。#38 の残りで設計する。
  - COSE_Sign（複数署名）、COSE_Mac / COSE_Mac0、COSE_Encrypt / COSE_Encrypt0、鍵の合意（ECDH）、カウンター署名。
  - ES256 以外のアルゴリズム（ES384、ES512、EdDSA、RS256 など）。RSA の `SigningKey` で署名しようとするとエラーにする。
  - COSE_Key の秘密鍵（`d`）、OKP と RSA と Symmetric の鍵、COSE_KeySet。
  - CBOR の浮動小数点数（major type 7 の追加情報 25〜27）、`undefined` と未割り当ての simple value、不定長の文字列・配列・マップ。デコードはエラーにし、エンコードでは作れない（`Value` に該当するバリアントがない）。
  - serde との連携（`Serialize` / `Deserialize` の実装）、CBOR 診断記法の出力、CDDL による検証。
  - タグの意味の解釈（tag 0 の日時、tag 2 と 3 の bignum、tag 1004 の日付など）。`Value::Tag` に番号と中身を持つだけにする。tag 24 だけは包む・ほどく関数を持つ。
  - `x5chain` の証明書チェーンの検証（信頼、有効期間、名前）。`komainu-jose` の `CertificateChain` と同じく、読むだけにする。
  - 認可サーバー（`komainu-application`、`komainu-http`、`komainu`）と `komainu-vci` への組み込み。

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | CBOR の値を RFC 8949 の preferred serialization でエンコードできる | RFC 8949 Appendix A の例のうち、浮動小数点数、`undefined`、`simple(16)`、`simple(255)`、不定長を除くすべてについて、§4.1 の `Value` を `to_vec` すると表の 16 進のバイト列になる（例: `0` → `00`、`24` → `1818`、`1000000` → `1a000f4240`、`18446744073709551615` → `1bffffffffffffffff`、`-18446744073709551616` → `3bffffffffffffffff`、`"ü"` → `62c3bc`、`h'01020304'` → `4401020304`、`[1, [2, 3], [4, 5]]` → `8301820203820405`、`{"a": 1, "b": [2, 3]}` → `a26161016162820203`、`1(1363896240)` → `c11a514b67b0`、`24(h'6449455446')` → `d818456449455446`） |
| F-2 | マップのキーを決定的な順に並べる | `{false: 0, [-1]: 0, [100]: 0, "aa": 0, "z": 0, -1: 0, 100: 0, 10: 0}` の順で作った `Value::Map` を `to_vec` すると、キーが `10`、`100`、`-1`、`"z"`、`"aa"`、`[100]`、`[-1]`、`false` の順（エンコード後のバイト列の辞書順、RFC 8949 §4.2.1）に並ぶ。同じ要素を別の順で作ったマップは同じバイト列になる |
| F-3 | CBOR をデコードできる | F-1 の各バイト列を `Value::from_slice` すると元の `Value` になる。最短でない長さ（`1800` は `0`、`5800` は空のバイト列）も受け付ける。キーが決定的な順に並んでいないマップ（`a202000100`、つまり `{2: 0, 1: 0}`）も受け付け、`to_vec` すると決定的な順（`a201000200`）になる |
| F-4 | 整形式でない・妥当でない・対応しない CBOR を拒む | 次で `from_slice` が §4.2 のエラーを返す: 空の入力と途中で切れた入力（`UnexpectedEnd`）、余りのバイト（`00 00` → `TrailingBytes`）、追加情報 28〜30（`Malformed`）、不定長（`5f`、`9f`、`bf`、`7f` → `Unsupported`）、break（`ff` → `Malformed`）、浮動小数点数（`f97e00`、`fa47c35000`、`fb3ff199999999999a` → `Unsupported`）、`undefined`（`f7`）と `simple(16)`（`f0`）と `f820`（→ `Unsupported`）、`f800`〜`f81f`（`f818` を含む → `Malformed`）、不正な UTF-8 のテキスト（`62c328` → `InvalidUtf8`）、重複したキー（`a201000100`、つまり `{1: 0, 1: 0}` → `DuplicateKey`）、深さが `MAX_DEPTH` を超える入れ子（`81` を 33 個続けて `00` → `TooDeep`）。宣言された長さが残りの入力より長いとき（`5bffffffffffffffff`）は、メモリを確保する前に `UnexpectedEnd` を返す |
| F-5 | 往復で値と決定性が保たれる | 任意の `Value`（キーのエンコード後のバイト列が重複しないもの）について `to_vec(from_slice(to_vec(v))) == to_vec(v)` であり、マップのキーを決定的な順に並べて作った `v` では `from_slice(to_vec(v)) == v` になる（proptest） |
| F-6 | tag 24 で包み、ほどける | `Value::embed(&v)` が `Value::Tag(24, Value::Bytes(v.to_vec()?))` になり、`unembed` で `v` に戻る（テストの `v` のマップのキーは決定的な順にしておく）。tag 24 でない値、中身がバイト列でない tag 24、中身が CBOR として正しくない tag 24 の `unembed` は `CborError::NotEmbeddedCbor` か、中身のデコードのエラーになる |
| F-7 | COSE_Sign1 を ES256 で署名できる | `Sign1Builder::new(payload).sign(&es256_key)` の結果の `to_vec()` が 4 要素の配列（タグなし）で、保護ヘッダーが `{1: -7}`（バイト列 `43a10126`）、署名が 64 バイトになる。`to_tagged_vec()` は先頭が `d2`（tag 18）になる。RSA の鍵では `CoseError::UnsupportedKey` になる |
| F-8 | 署名対象（Sig_structure）が RFC 9052 §4.4 のとおりになる | 保護ヘッダー `{1: -7}`、ペイロード `"This is the content."`（20 バイト）、外部 AAD が空のとき、`to_be_signed()` が `846a5369676e61747572653143a101264054` の後ろにペイロードの 20 バイトを続けたものになる |
| F-9 | 外部で作った署名を付け戻せる | `unsigned(Algorithm::Es256)` の `to_be_signed()` を `SigningKey::sign_message` で署名し、`attach_signature` した結果が、同じ鍵で `verify` できる。64 バイトでない署名は `InvalidSignature`。`x5chain` があり、署名が先頭の証明書の鍵で検証できないときは `CertificateKeyMismatch` |
| F-10 | COSE_Sign1 を検証できる | RFC 9052 Appendix C.2.1 の COSE_Sign1 を、Appendix C.7.1 の kid `11` の公開鍵で `verify(&key, &[])` すると成功する。自分で作ったもの（保護ヘッダーに `kid` `h'0102'` を入れて署名したもの）は、ペイロード、保護ヘッダーの `kid` の値（`protected_bytes()` の中の `0102` を `0103` にした保護ヘッダーで COSE_Sign1 の配列を組み立て直して `from_value` する）、外部 AAD、署名のどれかを 1 バイト変えると `InvalidSignature` になる。別の鍵では `InvalidSignature` |
| F-11 | 検証の前にヘッダーを検査する | 次で `verify` が §4.2 のエラーを返す: 保護ヘッダーに `alg` がない（`MissingAlgorithm`）、`alg` が非保護ヘッダーだけにある（`AlgorithmNotProtected`）、`alg` が -7 でない（`UnsupportedAlgorithm`）、鍵が ES256 でない（`UnsupportedKey`）、`crit` に読めないラベルか保護ヘッダーにないラベルがある、`crit` が非保護ヘッダーにある、`crit` が空（`InvalidHeader`） |
| F-12 | detached payload を扱える | `Sign1Builder::new(p).detached().sign(&k)` の `to_vec()` のペイロードが `null`（`f6`）になり、`verify_detached(&vk, &p, &[])` が成功する。detached なものの `verify` と、ペイロードを持つものの `verify_detached` は `CoseError::PayloadMismatch` |
| F-13 | COSE_Sign1 をデコードできる | タグなしと tag 18 つきの両方を `CoseSign1::from_slice` で読める。ほかのタグ、4 要素でない配列、型の違う要素、保護ヘッダーのバイト列がマップでない、ラベルが整数でもテキストでもない、同じラベルが保護と非保護の両方にある、ヘッダーの中の重複キーは `CoseError::Malformed`（重複キーは `Cbor(DuplicateKey)`）。保護ヘッダーが長さ 0 のバイト列（`40`）なら空のヘッダーとして読む。デコードしたものを `to_vec` すると、保護ヘッダーのバイト列は受け取ったまま保たれる |
| F-14 | `x5chain` を読み書きできる | 証明書 1 枚の `CertificateChain` を `set_x5chain` するとラベル 33 の値がバイト列に、2 枚以上なら バイト列の配列になる。`x5chain()` はどちらの形も（要素 1 つの配列も）読み、`CertificateChain` を返す。空の配列、バイト列でない要素を含む配列、バイト列でも配列でもない値は `InvalidHeader("x5chain")`。`SigningKey` で署名するとき、どちらかのヘッダーの `x5chain` の先頭の証明書の鍵が署名鍵と違えば `CertificateKeyMismatch` |
| F-15 | COSE_Key を書き出せる | `CoseKey::from_verifying_key(&es256_vk)` の `to_value()` が `{1: 2, -1: 1, -2: <x 32 バイト>, -3: <y 32 バイト>}` になる。`vk` に kid があれば `2: <kid の UTF-8 バイト列>` が加わる。RSA の鍵は `UnsupportedKey` |
| F-16 | COSE_Key を読み込める | RFC 9052 Appendix C.7.1 の kid `11` の公開鍵の COSE_Key（§5 の実装メモ）を `from_value` すると、x と y がその値の `VerifyingKey` になる。y が bool（圧縮形）のときも、同じ鍵の非圧縮形と同じ `VerifyingKey` になる。`kty` が 2 でない、`crv` が 1 でない、x か y の長さが 32 でない、点が曲線上にない、`d` がある、`alg` が -7 以外の値を持つ、`key_ops` があって 2（verify）を含む配列でないときは、それぞれ §4.2 のエラーになる |
| F-17 | jose の鍵で生の署名と検証ができる | `SigningKey::sign_message(m)` の結果を、対応する `VerifyingKey::verify_message(m, sig)` で検証できる。ES256 の署名は 64 バイト（r‖s）。`p256_coordinates()` と `from_p256_coordinates(x, y)` で同じ鍵に戻る |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 入力への耐性 | どんなバイト列を `Value::from_slice`、`CoseSign1::from_slice`、`CoseKey::from_slice` に渡してもパニックしない。確保するメモリは入力の長さに比例する範囲に収まる（宣言された長さを、残りの入力の長さと比べてから確保する。配列とマップの要素数は、1 要素につき最低 1 バイトとして同じく比べる） | 必須: F-4 の巨大な長さの単体テストと、fuzz の 3 つの対象がビルドできること。任意: nightly があるとき、fuzz の 3 つの対象を各 5 分ずつ回してクラッシュがない（回さなかったら PR に書く） |
| N-2 | 入れ子の深さ | 配列、マップ、タグの入れ子は `MAX_DEPTH = 32` まで。再帰でデコードしてもスタックを使い切らない | F-4 の単体テスト |
| N-3 | 依存 | ワークスペースにない依存を足さない。I/O、時計、非同期の実行環境を持たない。crate 自体は乱数を使わない（ES256 の署名は RFC 6979 の決定的な ECDSA。鍵の生成はテストと doctest だけ） | `crates/cose/Cargo.toml` の依存がすべて `workspace = true` |
| N-4 | 文書 | 公開 API すべてに rustdoc がある（`#![deny(missing_docs)]`）。crate の README に使い方の例があり、doctest として動く | `cargo test --doc -p komainu-cose` |
| N-5 | `unsafe` を使わない | ワークスペースの `unsafe_code = "forbid"` に従う | `[lints] workspace = true` |

### 2.5 前提と制約

- Rust のワークスペース（edition、版、ライセンスは `workspace = true`）。版は他の crate と同じ `0.1.0-alpha.4`。
- `komainu-jose` は RS256 と ES256 だけを持ち、生の署名と検証（`sign_raw`、`verify_raw`）は `pub(crate)`。P-256 の公開鍵の座標も外に出していない。§4.1 の公開 API を足して使う。
- ES256 の COSE の署名は、JWS と同じく r と s を 32 バイトずつ並べた 64 バイト（RFC 9053 §2.1）。ハッシュは SHA-256。`p256` の `Signer` は署名対象をそのまま受けて内部で SHA-256 をとるので、jose の `sign_raw` に Sig_structure のバイト列を渡せばよい。
- `CertificateChain`（`komainu-jose`）は DER の証明書を読み、先頭の証明書の鍵を `leaf_key()` で返す。`x5chain` にはこれを使う。
- 文書の言語は、`docs/`、README、CHANGELOG が英語、設計書が日本語（`CLAUDE.md`）。

## 3. 全体構成

```mermaid
graph LR
  mdoc["今後の mdoc（#38）"] -->|Value| cbor[komainu_cose::cbor]
  mdoc -->|payload + headers| builder[Sign1Builder]
  builder -->|sign SigningKey| sign1[CoseSign1]
  builder -->|unsigned| unsigned[UnsignedSign1]
  unsigned -->|to_be_signed / attach_signature| sign1
  sign1 -->|to_vec / to_value| out[CBOR]
  builder --> jose["komainu-jose<br/>sign_message / CertificateChain"]
  key[CoseKey] --> jose
  cbor --> builder
```

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| `komainu-cose` | CBOR の値とエンコード・デコード、COSE_Sign1、ヘッダー、COSE_Key | `crates/cose/` | 本書 §4.2、§5 |
| `komainu-jose`（変更あり） | 生の署名と検証、P-256 の座標の公開 API を足す | `crates/jose/` | 本書 §4.1 |
| fuzz | `komainu-cose` のデコーダーの fuzz | `crates/cose/fuzz/` | 本書 §5「fuzz」 |
| 公開の順序 | `komainu-cose` を `komainu-jose` の直後に公開する | `scripts/release.py` | 本書 §4.3 |
| チェックリストとサイト | RFC 8949、RFC 9052 / 9053 の要件ごとの対応状況と、仕様ページ | `docs/security/`、`site/src/data/specs.ts` | 本書 §4.4、§4.5 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| 実装 | 自前で実装する | `komainu-jose` と同じ方針。mdoc に要る範囲（Sign1、Key、ES256）に絞れ、依存が増えない。決定的エンコーディングとデコードの上限を自分で決められる | `coset` + `ciborium`（実績はあるが依存が増え、決定的エンコーディングとエラーの形を合わせる手間がある）、`minicbor` |
| crate の分け方 | `komainu-cose` 1 つに、`cbor` モジュールを置く | CBOR だけを使う利用者が今はいない。必要になったら分ける | `komainu-cbor` と `komainu-cose` に分ける |
| CBOR のデータの形 | 自前の列挙型 `cbor::Value` | `serde_json::Value` と同じ感覚で組み立てられ、実装が小さい。mdoc の構造は #38 で `Value` との変換を書けばよい | serde の `Serializer` / `Deserializer`（実装量が倍以上） |
| マップの持ち方 | `Vec<(Value, Value)>`（挿入順を保つ） | キーの型が任意で、エンコード時に決定的な順に並べ替える。デコードで重複を拒む | `BTreeMap`（`Value` に全順序を定義する必要がある） |
| 鍵 | `komainu-jose` の `SigningKey` / `VerifyingKey` | PEM と DER の読み込み、鍵の生成、`CertificateChain` をそのまま使える | `komainu-cose` に別の鍵の型を持つ（読み込みが二重になる） |
| 外部署名 | `UnsignedSign1` の `to_be_signed` と `attach_signature` | HSM や別の署名サービスで署名できる。`komainu-sd-jwt` の `attach` と同じ考え方 | `SigningKey` だけを受ける |
| アルゴリズム | ES256 だけ | mdoc は ECDSA か EdDSA を求め、`komainu-jose` が持つ EC は P-256 だけ | ES384 / ES512 / EdDSA（鍵の型を足す必要がある。必要になったら足す） |

### 3.2 主要な流れ

1. 署名（鍵を持っている）: 呼び出し側が `HeaderMap` を作り（`set_x5chain` など）、`Sign1Builder::new(payload).unprotected(h).sign(&key)` を呼ぶ。builder は保護ヘッダーに `alg: -7` を足して CBOR にし、Sig_structure を作り、`key.sign_message` で署名して `CoseSign1` を返す。`to_vec()` か `to_value()`（mdoc の構造に入れるとき）で取り出す。
2. 署名（外部）: `Sign1Builder::new(payload).unsigned(Algorithm::Es256)?` で `UnsignedSign1` を得て、`to_be_signed()` を外の署名器に渡し、返った 64 バイトを `attach_signature` する。
3. 検証: `CoseSign1::from_slice(bytes)?` で読み、`unprotected().x5chain()?` などで鍵を選び、`verify(&key, external_aad)` を呼ぶ。
4. Holder の鍵: `CoseKey::from_verifying_key(&vk)?.to_value()` を MSO の `deviceKeyInfo` に入れる。受け取った COSE_Key は `CoseKey::from_value(&v)?.verifying_key()` で使う。

## 4. コンポーネント間の契約

### 4.1 `komainu-jose` に足す公開 API

`crates/jose/src/key.rs` に足す。既存の `sign_raw` と `verify_raw` は、中身をこの公開関数に移すか、公開関数から呼ぶ（どちらでもよい）。

```rust
impl SigningKey {
    /// Signs `message` with the algorithm of the key: RS256 (RSASSA-PKCS1-v1_5 with SHA-256)
    /// or ES256 (ECDSA P-256 with SHA-256, the 64-byte `r || s` form).
    ///
    /// `message` is hashed by this function. Use it for formats other than JWS, such as the
    /// COSE `Sig_structure`; for a JWS use `jws::sign`.
    pub fn sign_message(&self, message: &[u8]) -> Result<Vec<u8>, JoseError>;
}

impl VerifyingKey {
    /// Verifies `signature` over `message` with the algorithm of the key (see
    /// `SigningKey::sign_message`). Fails with `JoseError::InvalidSignature`.
    pub fn verify_message(&self, message: &[u8], signature: &[u8]) -> Result<(), JoseError>;

    /// The affine coordinates `(x, y)` of a P-256 key, each 32 bytes big-endian.
    /// `None` for an RSA key.
    pub fn p256_coordinates(&self) -> Option<([u8; 32], [u8; 32])>;

    /// A P-256 key from its affine coordinates, each 32 bytes big-endian. The key has no kid.
    /// Fails with `JoseError::InvalidKey` unless both are 32 bytes and the point is on the curve
    /// (and not the identity).
    pub fn from_p256_coordinates(x: &[u8], y: &[u8]) -> Result<Self, JoseError>;

    /// A P-256 key from a SEC1 encoded point: 33 bytes compressed (`02` or `03` then x) or
    /// 65 bytes uncompressed (`04`, x, y). The key has no kid. Fails with `JoseError::InvalidKey`.
    pub fn from_p256_sec1(bytes: &[u8]) -> Result<Self, JoseError>;
}
```

`JoseError` に新しいバリアントは足さない。`InvalidKey` の `&'static str` は `"p256 point"` とする。

### 4.2 crate の公開 API（`komainu-cose`）

```rust
// crates/cose/src/lib.rs
#![doc = include_str!("../README.md")]
#![deny(missing_docs)]

pub mod cbor;

mod algorithm;
mod error;
mod header;
mod key;
mod sign1;

pub use algorithm::Algorithm;
pub use error::CoseError;
pub use header::{HeaderMap, Label, label};
pub use key::CoseKey;
pub use sign1::{CoseSign1, Sign1Builder, UnsignedSign1};

/// The CBOR tag of a tagged COSE_Sign1 (RFC 9052 §2).
pub const COSE_SIGN1_TAG: u64 = 18;
```

#### `cbor` モジュール

```rust
// crates/cose/src/cbor/mod.rs（ファイルの分け方は実装者が決めてよい）

/// The deepest nesting of arrays, maps and tags that `Value::from_slice` accepts.
pub const MAX_DEPTH: usize = 32;

/// The CBOR tag for an encoded CBOR data item (RFC 8949 §3.4.5.1).
pub const ENCODED_CBOR_TAG: u64 = 24;

/// A CBOR integer: `-2^64 ..= 2^64 - 1` (major types 0 and 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Integer(i128);

impl Integer {
    /// The value as `i128`.
    pub const fn get(self) -> i128;
    /// The value as `i64`, if it fits.
    pub fn as_i64(self) -> Option<i64>;
    /// The value as `u64`, if it fits.
    pub fn as_u64(self) -> Option<u64>;
}
// From<u8|u16|u32|u64|i8|i16|i32|i64> for Integer
// TryFrom<i128> for Integer（範囲外は CborError::IntegerOutOfRange）

/// A CBOR data item, limited to what this crate supports: no floating-point numbers,
/// no `undefined` and no other simple values.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Value {
    /// Major types 0 and 1.
    Integer(Integer),
    /// Major type 2.
    Bytes(Vec<u8>),
    /// Major type 3. Always valid UTF-8.
    Text(String),
    /// Major type 4.
    Array(Vec<Value>),
    /// Major type 5, in insertion order. `to_vec` sorts the keys.
    Map(Vec<(Value, Value)>),
    /// Major type 6: tag number and content.
    Tag(u64, Box<Value>),
    /// `false` or `true` (simple values 20 and 21).
    Bool(bool),
    /// `null` (simple value 22).
    Null,
}

impl Value {
    /// Encodes with Core Deterministic Encoding (RFC 8949 §4.2.1): shortest heads,
    /// definite lengths, map keys sorted by their encoded bytes.
    /// Fails with `CborError::DuplicateKey` if a map has two keys with the same encoding.
    pub fn to_vec(&self) -> Result<Vec<u8>, CborError>;
    /// Decodes exactly one data item that fills `bytes`. See §5 for what is rejected.
    pub fn from_slice(bytes: &[u8]) -> Result<Value, CborError>;
    /// `24(h'<value encoded>')`.
    pub fn embed(value: &Value) -> Result<Value, CborError>;
    /// The inverse of `embed`.
    pub fn unembed(&self) -> Result<Value, CborError>;

    /// `Some` if this is the matching variant.
    pub fn as_integer(&self) -> Option<Integer>;
    pub fn as_bytes(&self) -> Option<&[u8]>;
    pub fn as_text(&self) -> Option<&str>;
    pub fn as_array(&self) -> Option<&[Value]>;
    pub fn as_map(&self) -> Option<&[(Value, Value)]>;
    pub fn as_bool(&self) -> Option<bool>;
    pub fn is_null(&self) -> bool;
    /// The value for `key` in a map (the first match); `None` if this is not a map.
    pub fn get(&self, key: &Value) -> Option<&Value>;
}
// From<Integer>, From<i64>, From<u64>, From<i32>, From<u32>, From<bool>, From<&str>, From<String>,
// From<Vec<u8>>, From<&[u8]>, From<Vec<Value>> for Value

/// Errors from encoding or decoding CBOR.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CborError {
    #[error("unexpected end of input")]
    UnexpectedEnd,
    #[error("bytes after the data item")]
    TrailingBytes,
    #[error("malformed CBOR: {0}")]
    Malformed(&'static str),
    #[error("unsupported CBOR: {0}")]
    Unsupported(&'static str),
    #[error("text is not valid UTF-8")]
    InvalidUtf8,
    #[error("duplicate map key")]
    DuplicateKey,
    #[error("nested deeper than {MAX_DEPTH}")]
    TooDeep,
    #[error("integer out of the CBOR range")]
    IntegerOutOfRange,
    #[error("not an encoded CBOR data item (tag 24 with a byte string)")]
    NotEmbeddedCbor,
}
```

`CborError` は `cbor` モジュールに置き、公開パスは `komainu_cose::cbor::CborError` だけにする（crate 直下に再エクスポートしない）。`src/error.rs` は `CoseError` だけを持つ。`as_bytes` 以下の 1 行の rustdoc は省略しているが、実装ではすべてに付ける。`CborError` の各バリアントにも rustdoc を付ける。`Malformed` と `Unsupported` の文字列は `"reserved additional information"`、`"break outside an indefinite-length item"`、`"indefinite length"`、`"floating-point number"`、`"simple value"` のような固定の英語にする（テストはバリアントだけを比べる）。

#### COSE

```rust
/// A COSE algorithm (RFC 9053). Only ES256 is supported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Algorithm {
    /// ECDSA with P-256 and SHA-256, value -7 (RFC 9053 §2.1).
    Es256,
}

impl Algorithm {
    /// The COSE value (`-7`).
    pub const fn value(self) -> i64;
    /// The algorithm for a COSE value; `None` if not supported.
    pub fn from_value(value: i64) -> Option<Self>;
}
```

```rust
/// Header labels defined by RFC 9052 §3.1 and RFC 9360 that this crate reads.
pub mod label {
    /// `alg`
    pub const ALG: i64 = 1;
    /// `crit`
    pub const CRIT: i64 = 2;
    /// `content type`
    pub const CONTENT_TYPE: i64 = 3;
    /// `kid`
    pub const KID: i64 = 4;
    /// `x5chain` (RFC 9360)
    pub const X5CHAIN: i64 = 33;
}

/// A header label: an integer or a text string (RFC 9052 §3).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Label {
    /// An integer label.
    Int(i64),
    /// A text label.
    Text(String),
}
// From<i64> for Label, From<&str> for Label, From<String> for Label

/// A header map (RFC 9052 §3) in insertion order. Each label appears at most once.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeaderMap { /* entries: Vec<(Label, Value)> */ }

impl HeaderMap {
    /// An empty map.
    pub fn new() -> Self;
    /// Sets `label` to `value`, replacing and returning any earlier value.
    pub fn insert(&mut self, label: impl Into<Label>, value: Value) -> Option<Value>;
    /// The value of `label`.
    pub fn get(&self, label: &Label) -> Option<&Value>;
    /// Removes `label`, returning its value.
    pub fn remove(&mut self, label: &Label) -> Option<Value>;
    /// The entries in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = (&Label, &Value)>;
    /// The number of entries.
    pub fn len(&self) -> usize;
    /// `true` if there are no entries.
    pub fn is_empty(&self) -> bool;
    /// `alg`. `Ok(None)` if absent; `Err(UnsupportedAlgorithm)` if not an integer or not
    /// a supported value.
    pub fn algorithm(&self) -> Result<Option<Algorithm>, CoseError>;
    /// Sets `kid` (a byte string).
    pub fn set_kid(&mut self, kid: impl Into<Vec<u8>>);
    /// `kid`. `None` if absent or not a byte string.
    pub fn kid(&self) -> Option<&[u8]>;
    /// Sets `x5chain`: one certificate as a byte string, more as an array of byte strings
    /// (RFC 9360 §2).
    pub fn set_x5chain(&mut self, chain: &komainu_jose::CertificateChain);
    /// `x5chain`: a byte string, or an array of one or more byte strings.
    /// `Err(InvalidHeader)` for another shape (including an empty array),
    /// `Err(Jose(..))` if a certificate cannot be read.
    pub fn x5chain(&self) -> Result<Option<komainu_jose::CertificateChain>, CoseError>;
    /// The map as a CBOR value.
    pub fn to_value(&self) -> Value;
}
```

`HeaderMap` に `alg` と `crit` の setter は置かない。`alg` は builder が決め、`crit` は必要な呼び出し側が `insert(label::CRIT, ...)` で入れる。

```rust
/// Builds a COSE_Sign1 (RFC 9052 §4.2).
#[derive(Debug, Clone)]
pub struct Sign1Builder { /* protected, unprotected, payload, detached, external_aad */ }

impl Sign1Builder {
    /// Starts with `payload` and empty headers.
    pub fn new(payload: impl Into<Vec<u8>>) -> Self;
    /// Sets the protected header. `alg` is added by `sign` and `unsigned`.
    pub fn protected(self, headers: HeaderMap) -> Self;
    /// Sets the unprotected header.
    pub fn unprotected(self, headers: HeaderMap) -> Self;
    /// Sets the externally supplied data (RFC 9052 §4.3). Default: empty.
    pub fn external_aad(self, aad: impl Into<Vec<u8>>) -> Self;
    /// Leaves the payload out of the COSE_Sign1 (`nil`); it is still signed.
    pub fn detached(self) -> Self;
    /// Signs with `key`, which must be an ES256 key.
    pub fn sign(self, key: &komainu_jose::SigningKey) -> Result<CoseSign1, CoseError>;
    /// Prepares a COSE_Sign1 to be signed elsewhere with `alg`.
    pub fn unsigned(self, alg: Algorithm) -> Result<UnsignedSign1, CoseError>;
}

/// A COSE_Sign1 whose signature is to be made elsewhere.
#[derive(Debug, Clone)]
pub struct UnsignedSign1 { /* ... */ }

impl UnsignedSign1 {
    /// The algorithm the signature must use.
    pub fn algorithm(&self) -> Algorithm;
    /// The encoded `Sig_structure` (RFC 9052 §4.4) to sign.
    pub fn to_be_signed(&self) -> &[u8];
    /// Attaches the signature (64 bytes `r || s` for ES256).
    pub fn attach_signature(self, signature: impl Into<Vec<u8>>) -> Result<CoseSign1, CoseError>;
}

/// A signed COSE_Sign1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoseSign1 { /* protected_bytes, protected, unprotected, payload: Option<Vec<u8>>, signature */ }

impl CoseSign1 {
    /// Decodes a COSE_Sign1, tagged (18) or untagged.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CoseError>;
    /// Reads a COSE_Sign1 from a decoded CBOR value, tagged or untagged.
    pub fn from_value(value: &Value) -> Result<Self, CoseError>;
    /// The protected header, decoded.
    pub fn protected(&self) -> &HeaderMap;
    /// The protected header exactly as it is signed.
    pub fn protected_bytes(&self) -> &[u8];
    /// The unprotected header.
    pub fn unprotected(&self) -> &HeaderMap;
    /// The payload; `None` if detached.
    pub fn payload(&self) -> Option<&[u8]>;
    /// The signature.
    pub fn signature(&self) -> &[u8];
    /// Verifies a COSE_Sign1 that carries its payload.
    pub fn verify(&self, key: &komainu_jose::VerifyingKey, external_aad: &[u8]) -> Result<(), CoseError>;
    /// Verifies a COSE_Sign1 with a detached payload against `payload`.
    pub fn verify_detached(
        &self,
        key: &komainu_jose::VerifyingKey,
        payload: &[u8],
        external_aad: &[u8],
    ) -> Result<(), CoseError>;
    /// The untagged COSE_Sign1 as a CBOR value (an array of four).
    pub fn to_value(&self) -> Value;
    /// The untagged COSE_Sign1, encoded.
    pub fn to_vec(&self) -> Vec<u8>;
    /// The COSE_Sign1 with tag 18, encoded.
    pub fn to_tagged_vec(&self) -> Vec<u8>;
}
```

`to_vec` と `to_tagged_vec` が `Result` でないのは、`CoseSign1` のヘッダーがいつもエンコードできるからである（builder が作るときも `from_value` が読むときも、ヘッダーを一度エンコードして確かめる）。

```rust
/// An EC2 P-256 public key as a COSE_Key (RFC 9052 §7, RFC 9053 §7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoseKey { /* key: VerifyingKey, kid: Option<Vec<u8>> */ }

impl CoseKey {
    /// From a P-256 key. Its kid, if any, becomes the COSE `kid` (UTF-8 bytes).
    /// Fails with `UnsupportedKey` for an RSA key.
    pub fn from_verifying_key(key: &komainu_jose::VerifyingKey) -> Result<Self, CoseError>;
    /// Reads a COSE_Key map. See §5 for what is checked (`key_ops`, if present, must include verify).
    pub fn from_value(value: &Value) -> Result<Self, CoseError>;
    /// Decodes and reads a COSE_Key.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CoseError>;
    /// The key, without a kid.
    pub fn verifying_key(&self) -> &komainu_jose::VerifyingKey;
    /// The COSE `kid`.
    pub fn kid(&self) -> Option<&[u8]>;
    /// `{1: 2, -1: 1, -2: x, -3: y}`, plus `2: kid` if there is one.
    pub fn to_value(&self) -> Value;
    /// `to_value()`, encoded.
    pub fn to_vec(&self) -> Vec<u8>;
}
```

```rust
/// Errors from COSE.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CoseError {
    #[error(transparent)]
    Cbor(#[from] cbor::CborError),
    #[error("malformed COSE structure: {0}")]
    Malformed(&'static str),
    #[error("invalid header: {0}")]
    InvalidHeader(&'static str),
    #[error("no alg in the protected header")]
    MissingAlgorithm,
    #[error("alg is not in the protected header")]
    AlgorithmNotProtected,
    #[error("unsupported algorithm")]
    UnsupportedAlgorithm,
    #[error("unsupported key: {0}")]
    UnsupportedKey(&'static str),
    #[error("invalid COSE_Key: {0}")]
    InvalidKey(&'static str),
    #[error("the payload is detached, or it is not")]
    PayloadMismatch,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("the first certificate in x5chain does not hold the signing key")]
    CertificateKeyMismatch,
    #[error(transparent)]
    Jose(#[from] komainu_jose::JoseError),
}
```

各バリアントに rustdoc を付ける。`Jose` は署名の失敗と、`x5chain` の証明書が読めないときに使う。`JoseError::InvalidSignature` は `CoseError::InvalidSignature` に、`JoseError::InvalidKey` は COSE_Key の読み込みでは `CoseError::InvalidKey("point")` に変える。

### 4.3 公開の順序（`scripts/release.py`）

- `ORDER` の `komainu-jose` の直後に `komainu-cose` を足す（`komainu-cose` は `komainu-jose` だけに依存する）。`scripts/test_release.py` の `test_real_workspace` がワークスペースと `ORDER` の一致を確かめるので、crate を足すのと同じコミット（T2）で直す。
- crate の数と一覧を持つ文書を合わせて直す（T4）。
  - `docs/releasing.md`: 冒頭の「thirteen crates」と、Trusted Publishing の節の「each of the thirteen crates」を fourteen にする。番号つきの一覧では `ORDER` に合わせて `komainu-cose` を 2 番目に入れ、以降を繰り下げる。一覧の後の「`komainu-sd-jwt` depends only on `komainu-jose`, so it follows right after.」を「`komainu-cose` and `komainu-sd-jwt` depend only on `komainu-jose`, so they follow right after.」にする。同じ節の新しい crate の初回の手動公開の段落に、`komainu-cose` が次のリリースでこの手順を要することを 1 文足す。
  - `docs/design/library/README.md` §4.6 の `ORDER` の一覧と、crate の依存を説明する段落（「crate の依存は、`komainu-jose`（JOSE）と domain が土台で」で始まる段落）に、`komainu-cose` が `komainu-jose` だけに依存し、ほかの crate からはまだ依存されないことを 1 文足す。
  - `CLAUDE.md` の「13 クレート」を「14 クレート」にする。
  - `README.md` の crate の表と、機能の箇条書き。

### 4.4 チェックリスト

`docs/security/README.md` の「How a checklist is written」に従う（見出し、前書き、Checked on などの箇条書き、Status の定義、`| Section | Requirement | Status | Notes |` の表）。前書きと Side は、ライブラリーの crate を扱う `rfc9278.md` に合わせ、決まり文句は「This page lists the requirements that concern the **library** (`komainu-cose`, as a CBOR encoder and decoder) and says whether komainu meets them.」（RFC 9052 / 9053 では括弧の中を `komainu-cose`, when an application signs or verifies a COSE_Sign1 or reads or writes a COSE_Key にする）とする。

- Status は `Met`、`Not applicable`、`Not implemented`（MAY と OPTIONAL だけ）を使い、使うものだけを定義する。`Gap (#n)` と `Partially met` は使わず、新しい Issue は作らない。
- komainu-cose が持たない機能（CBOR の浮動小数点数、不定長、`undefined` とほかの simple value、COSE_Sign、COSE_Mac / COSE_Mac0、COSE_Encrypt / COSE_Encrypt0、鍵の合意、カウンター署名、ES256 以外のアルゴリズム、OKP / RSA / Symmetric の鍵、秘密鍵の COSE_Key）は、規約どおり機能ごとに 1 行の `Not applicable` にまとめる。
- 呼び出し側の責務の要件（鍵の選び方、`kid` の扱い、証明書チェーンの検証、CBOR を使うプロトコルの設計）は `Not applicable` にし、Notes に呼び出し側が行うことを書く。対象外の側の要件で個別に載せないものは、表の最後の 1 行にまとめる（RFC 8949 は `Requirements on protocols that use CBOR not listed above`、RFC 9052 / 9053 は `Requirements on applications not listed above`）。
- 意図して外す MUST / SHOULD は出ない設計にしてある。書いていて `Met` にも `Not applicable` にもできない行が出たら、Issue は作らず PR の本文に挙げてメンテナーの判断を仰ぐ。
- Notes は、規約どおりコードをファイルへのリンク（行番号なし）で示し、続けてテストの名前（`tests::<名前>` か `crates/cose/tests/<file>.rs` の関数名）を書く。
- 見出しは `## Notes` までにし、`###` の小見出しは置かない（`site/src/i18n/doc-headings.ts` に対訳が要るため）。

ファイルごとの内容:

- `docs/security/rfc8949.md`（`# RFC 8949 checklist`）。前書きは上の決まり文句を使う。載せる節: §3（整形式。追加情報 28〜30、break の位置）、§3.1（major type 0〜7）、§3.3、§3.4（タグは番号と中身を保つだけ。§3.4.5.1 の tag 24 は `Met`）、§4.1（preferred serialization）、§4.2.1（Core Deterministic Encoding）、§5.1〜§5.4（デコーダーの扱い。不正な UTF-8 の拒否）、§5.6（重複キーの拒否）、§10（セキュリティ: 資源の消費、入れ子の深さ）。浮動小数点数と不定長は上の `Not applicable` の行にする。
- `docs/security/rfc9052.md`（`# RFC 9052 and RFC 9053 checklist`）。前書きは RFC 9052 と RFC 9053 の両方を扱うと書き（`rfc7523.md` と同じ形）、上の決まり文句を使う。載せる節: RFC 9052 §2（タグつき・なし）、§3（同じラベルを両方のヘッダーに置かない、空の保護ヘッダーは長さ 0 のバイト列）、§3.1（`alg`、`crit`、`kid`）、§4.2、§4.3、§4.4、§7（COSE_Key）、§7.1、§9（実装の要件）、§10（CBOR の決定的エンコーディング）、§11（セキュリティ）、RFC 9053 §2.1（ES256、署名の形、鍵の種類の確認、決定的な ECDSA の SHOULD は RFC 6979 で `Met`）、§7.1.1（EC2 の鍵、点の確認）、§9（セキュリティ）。`x5chain`（RFC 9360）は表に 1 行足し、Notes に、チェーンは検証しない（呼び出し側の責務）ことを書く。
- `docs/security/README.md` の索引の表に 2 行足す: `| RFC 8949, CBOR | [rfc8949.md](rfc8949.md) | Library (`komainu-cose`) | — |`、`| RFC 9052 and RFC 9053, COSE | [rfc9052.md](rfc9052.md) | Library (`komainu-cose`) | — |`（RFC 番号の順の位置）。

### 4.5 サイト（`site/src/data/specs.ts`）

- `Verifiable credentials` のグループの `rfc9901` の前に、`id: 'rfc8949'`（`numbers: ['RFC 8949']`、`urls: [rfc(8949)]`、`title` は英日とも `Concise Binary Object Representation (CBOR)`）と、`id: 'rfc9052'`（`numbers: ['RFC 9052', 'RFC 9053']`、`urls: [rfc(9052), rfc(9053)]`、`title` は英日とも `CBOR Object Signing and Encryption (COSE)`）を足す。
- `summary` と `plain`（英日 2 段落ずつ）を、既存の項目と同じ調子で書く。`plain` の 2 段落めは komainu の対応（`komainu-cose` crate、COSE_Sign1 と COSE_Key と ES256 だけ、mdoc（#38）の部品で、まだどこからも使っていない）。
- `related` は `rfc8949` が `['rfc9052']`、`rfc9052` が `['rfc8949', 'rfc9901']`。`guides` は空。
- `npm run build` と `npm run check:links` で確かめる。

## 5. コンポーネント詳細

### komainu-cose

- 責務: CBOR の値のエンコードとデコード、COSE_Sign1 の署名と検証、COSE_Key の変換。mdoc の構造、証明書チェーンの検証、鍵の保管、HTTP はしない。
- 配置: `crates/cose/`（`Cargo.toml`、`README.md`、`src/lib.rs`、`src/cbor/`（`mod.rs`、`encode.rs`、`decode.rs` など。分け方は任意）、`src/algorithm.rs`、`src/header.rs`、`src/sign1.rs`、`src/key.rs`、`src/error.rs`、`tests/cbor.rs`、`tests/sign1.rs`、`tests/key.rs`、`tests/fixtures/`、`fuzz/`）
- 関連要件: F-1〜F-16、N-1〜N-5

#### 公開インターフェース

§4.2 のとおり。

#### データ

- `Cargo.toml`: `name = "komainu-cose"`、`description = "A small CBOR (RFC 8949) and COSE (RFC 9052, RFC 9053) implementation for komainu: COSE_Sign1 with ES256 and COSE_Key"`、`keywords = ["cbor", "cose", "mdoc", "signature", "verifiable-credentials"]`、`categories = ["cryptography", "encoding"]`、`exclude = ["fuzz/", "tests/fixtures/"]`。ほかは `komainu-jose` に合わせる（`version.workspace = true`、`readme = "README.md"` など）。
- 依存: `komainu-jose`、`thiserror`（ともに `workspace = true`）。dev-dependencies: `proptest`。ルートの `Cargo.toml` の `members` に `crates/cose` を、`[workspace.dependencies]` に `komainu-cose = { path = "crates/cose", version = "0.1.0-alpha.4" }` を、`exclude` に `crates/cose/fuzz` を足す。
- `[lints] workspace = true`。

#### 振る舞い

**エンコード（`Value::to_vec`）**

1. 整数、長さ、タグ番号の head は最短の形（追加情報 0〜23 は即値、24〜27 は 1、2、4、8 バイト）。負の整数は major type 1 で `-1 - n`。
2. 長さはいつも定長。
3. マップはエントリーごとにキーをエンコードし、そのバイト列のバイトごとの辞書順（一方が他方の接頭辞なら短いほうが前。RFC 8949 §4.2.1。長さを先に比べる RFC 7049 の canonical の順ではない）に並べる。隣り合う 2 つのキーのバイト列が同じなら `DuplicateKey`。
4. `Bool(false)` は `f4`、`Bool(true)` は `f5`、`Null` は `f6`。

**デコード（`Value::from_slice`）**

1. 先頭から 1 つのデータ項目を読み、残りがあれば `TrailingBytes`。入力が足りなければ `UnexpectedEnd`。
2. 追加情報 28〜30 は `Malformed("reserved additional information")`。追加情報 31 は、major type 2〜5 では `Unsupported("indefinite length")`、major type 7 では（break）`Malformed("break outside an indefinite-length item")`、major type 0、1、6 では `Malformed`。
3. major type 7: 20、21、22 は `Bool` と `Null`。23（`undefined`）と 0〜19 は `Unsupported("simple value")`。追加情報 24 は次の 1 バイトを読み、32 未満なら `Malformed`（RFC 8949 §3.3）、それ以外は `Unsupported("simple value")`。25〜27 は `Unsupported("floating-point number")`。
4. 長さ（バイト列、テキスト、配列の要素数、マップのエントリー数）は、残りの入力のバイト数と比べ、超えていれば `UnexpectedEnd`。配列は要素数を、マップはエントリー数の 2 倍を残りのバイト数と比べる。比べた後でだけ `Vec::with_capacity` する。
5. テキストは `String::from_utf8` に通し、失敗すれば `InvalidUtf8`。
6. 配列、マップ、タグに入るたびに深さを 1 増やし、`MAX_DEPTH` を超えたら `TooDeep`（一番外の項目の深さは 0。`81` を 32 個続けた後の `00` は通り、33 個は `TooDeep`）。
7. マップは読み終えたところで、各キーをエンコードしたバイト列（`to_vec` と同じ決定的なエンコード）で重複を調べ、あれば `DuplicateKey`。最短でない形で書かれた同じ整数や、要素の順だけが違うマップのキーも重複になる。キーの並び順は調べず、決定的な順でなくても受け付ける。このため `Value` の `==` は、デコードしたマップと並べ替えたマップを等しいとはみなさない（往復の比較はエンコード後のバイト列で行う）。
8. 最短でない head（`1800` など）は受け付ける。

**tag 24**: `embed` は `Value::Tag(24, Box::new(Value::Bytes(value.to_vec()?)))`。`unembed` は `Tag(24, Bytes(b))` でなければ `NotEmbeddedCbor`、そうなら `Value::from_slice(b)`。

**ヘッダーマップの読み込み**（`CoseSign1::from_value` の中）: CBOR のマップで、キーは整数（`i64` に収まるもの）かテキスト。そうでなければ `Malformed("header label")`。値は何でもよい（`alg` などの型は使うときに調べる）。

**Sign1Builder::unsigned(alg)**

1. 保護ヘッダーに `alg`（ラベル 1）が入っていれば `InvalidHeader("alg is set by the builder")`。非保護ヘッダーに `alg` があっても同じ。
2. 保護ヘッダーと非保護ヘッダーに同じラベルがあれば `InvalidHeader("label in both headers")`。
3. 保護ヘッダーの先頭に `1: alg.value()` を足し、`HeaderMap::to_value().to_vec()?` で保護ヘッダーのバイト列を作る（`alg` があるので空にはならない）。非保護ヘッダーも一度 `to_vec()?` して、エンコードできることを確かめる。
4. Sig_structure `["Signature1", protected_bytes, external_aad, payload]` を `Value::Array` で作り、`to_vec()` する。
5. `x5chain` がどちらかのヘッダーにあれば `x5chain()?` で読んでおく（不正なら `InvalidHeader` か `Jose`）。

**Sign1Builder::sign(key)**: `key.algorithm()` が ES256 でなければ `UnsupportedKey("ES256 only")`。`unsigned(Algorithm::Es256)` の後、`x5chain` があり、その `leaf_key()` が `key.verifying_key()` と（kid を除いて）違えば `CertificateKeyMismatch`。`key.sign_message(to_be_signed)` で署名し、`attach_signature` と同じ組み立てで `CoseSign1` を返す。

**UnsignedSign1::attach_signature(sig)**: 長さが 64 でなければ `InvalidSignature`。`x5chain` があれば、先頭の証明書の鍵で `verify_message(to_be_signed, sig)` し、失敗すれば `CertificateKeyMismatch`（別の鍵で署名した場合も、署名が壊れている場合も、この 1 つのエラーにする。意図どおりで、rustdoc にも書く）。`x5chain` がなければ長さだけを確かめ、署名の正しさは呼び出し側が `verify` で確かめる（rustdoc に書く）。`CoseSign1` を作る（detached ならペイロードは `None`）。

**CoseSign1::from_value**

1. `Tag(18, v)` なら `v` を、タグなしならそのまま使う。ほかのタグは `Malformed("tag")`。
2. 4 要素の配列でなければ `Malformed("not an array of four")`。
3. 1 つめがバイト列でなければ `Malformed("protected")`。長さ 0 なら空のヘッダー。そうでなければ `Value::from_slice` してマップとして読む（マップでなければ `Malformed("protected")`）。元のバイト列を `protected_bytes` に保つ。
4. 2 つめがマップでなければ `Malformed("unprotected")`。
5. 同じラベルが両方にあれば `Malformed("label in both headers")`。
6. 3 つめはバイト列か `Null`（detached）。4 つめはバイト列。違えば `Malformed`。
7. 保護ヘッダーと非保護ヘッダーは、`HeaderMap` に変換する前の生の `Value::Map` をそれぞれ `to_vec()?` で一度エンコードし（保護ヘッダーはデコードしたマップに対して行う）、エンコードできる（キーのエンコード後のバイト列が重複しない）ことを確かめる。デコードを経ずに組み立てた `Value` が渡されても、`to_vec` などが失敗しないようにするためである。

**CoseSign1::verify / verify_detached**

1. `verify` は `payload` が `None` なら、`verify_detached` は `Some` なら `PayloadMismatch`。
2. `crit`: 非保護ヘッダーにあれば `InvalidHeader("crit must be protected")`。保護ヘッダーにあれば、空でない配列で、各要素が整数かテキストのラベルで、そのラベルが保護ヘッダーにあり、かつ `label::ALG`、`CRIT`、`CONTENT_TYPE`、`KID`、`X5CHAIN` のどれかでなければ `InvalidHeader("crit")`。
3. 保護ヘッダーの `alg`: なければ、非保護ヘッダーにあるとき `AlgorithmNotProtected`、どちらにもなければ `MissingAlgorithm`。整数でない、または -7 でなければ `UnsupportedAlgorithm`。
4. `key.algorithm()` が ES256 でなければ `UnsupportedKey("ES256 only")`。
5. 署名が 64 バイトでなければ `InvalidSignature`。
6. Sig_structure を `protected_bytes`（受け取ったまま）、`external_aad`、ペイロードで作り、`key.verify_message` で確かめる。失敗は `InvalidSignature`。
7. `kid` と `x5chain` の内容は検証に使わない（鍵を選ぶのは呼び出し側）。

**CoseKey::from_value**

1. マップでなければ `InvalidKey("not a map")`。
2. `1`（kty）が整数 2 でなければ `UnsupportedKey("kty")`（ない場合は `InvalidKey("kty")`）。
3. `-1`（crv）が整数 1 でなければ `UnsupportedKey("crv")`（ない場合は `InvalidKey("crv")`）。
4. `-4`（d）があれば `InvalidKey("private key")`。
5. `3`（alg）があり、整数 -7 でなければ `UnsupportedAlgorithm`。
6. `-2`（x）が 32 バイトのバイト列でなければ `InvalidKey("x")`。
7. `-3`（y）が 32 バイトのバイト列なら `from_p256_coordinates(x, y)`。bool なら、`true` は `03 || x`、`false` は `02 || x` として `from_p256_sec1`（RFC 9053 §7.1.1 の sign bit は y の最下位ビット）。どちらでもなければ `InvalidKey("y")`。jose のエラーは `InvalidKey("point")`。
8. `2`（kid）があり、バイト列でなければ `InvalidKey("kid")`。
9. `4`（key_ops）があり、配列でない、または整数 2（verify）を含まなければ `InvalidKey("key_ops")`（RFC 9053 §2.1。検証に使う鍵だけを読むため）。
10. `5`（Base IV）、そのほかのラベルは読み飛ばす。

**CoseKey::to_value**: `{1: 2, -1: 1, -2: x, -3: y}`、kid があれば `2: kid`。`to_vec` で決定的な順（`1`、`2`、`-1`、`-2`、`-3`）に並ぶ。y はいつも非圧縮（バイト列）で書く。`from_verifying_key` は `key.kid()` があればその文字列の UTF-8 バイト列を kid にする。

#### fuzz

`crates/jose/fuzz/` と同じ形で `crates/cose/fuzz/` を作る（`Cargo.toml` の `package.name = "komainu-cose-fuzz"`、`publish = false`、`[workspace]` を持つ、`Cargo.lock` をコミットする）。

- `cbor_decode`: `Value::from_slice(data)` が `Ok(v)` なら、`v.to_vec()` が成功し、その結果 `b` を `from_slice` して再び `to_vec` すると `b` に戻ることを `assert!` する。
- `sign1_verify`: `CoseSign1::from_slice(data)` が `Ok` なら、固定の P-256 公開鍵（`from_p256_coordinates` に RFC 9052 C.7.1 の kid `11` の値）で `verify` を呼ぶ（結果は捨てる）。
- `cose_key_parse`: `CoseKey::from_slice(data)` が `Ok(k)` なら、`CoseKey::from_slice(&k.to_vec())` の `verifying_key()` が `k.verifying_key()` と等しいことを `assert!` する。

#### エラー

| 状況 | 返すもの | 呼び出し側の扱い |
|---|---|---|
| CBOR が整形式でない、対応しない、重複キー、深すぎる | `CborError::*`（COSE では `CoseError::Cbor`） | 受け取ったデータが不正。拒む |
| COSE_Sign1 の構造が違う | `CoseError::Malformed` | 同上 |
| ヘッダーの内容が不正（`crit`、`x5chain` の形、builder での `alg` の指定、同じラベル） | `CoseError::InvalidHeader` | 受け取ったものなら拒む。作るときなら呼び出し側の誤り |
| `alg` がない、保護されていない、対応しない | `MissingAlgorithm`、`AlgorithmNotProtected`、`UnsupportedAlgorithm` | 拒む |
| RSA の鍵、P-256 でない COSE_Key | `UnsupportedKey` | 呼び出し側の誤り、または対応していない鍵 |
| COSE_Key の形が不正、秘密鍵を含む、点が曲線上にない | `InvalidKey` | 拒む |
| detached とそうでないものの取り違え | `PayloadMismatch` | 呼び出し側の誤り |
| 署名が合わない、長さが違う | `InvalidSignature` | 拒む |
| `x5chain` の先頭の鍵と署名鍵が違う | `CertificateKeyMismatch` | 設定の誤り |
| 証明書が読めない、署名の失敗 | `Jose(JoseError)` | `komainu-jose` と同じ |

#### 設定

該当なし（`MAX_DEPTH` は定数）。

#### 受け入れ条件

§2.3 の F-1〜F-16 と §2.4 の N-1〜N-5。公開 API で確かめるものは `crates/cose/tests/`（`cbor.rs`、`sign1.rs`、`key.rs`）に置き、内部の関数で確かめるもの（深さの数え方など）は単体テストに置く。F-5 の proptest の生成器は、深さ 4 まで、マップのキーは整数かテキストに限って重複を除いたものにする。`from_slice(to_vec(v)) == v` を比べるときは、生成したマップのキーを決定的な順（エンコード後のバイト列の辞書順）に並べ替えてから比べる。

#### 実装メモ

- RFC 8949 Appendix A の表は 16 進で書かれている。テストにはそのまま 16 進の文字列で写し、小さな `hex` 関数をテストの中に書く（依存を足さない）。
- RFC 9052 Appendix C.2.1 の COSE_Sign1 のバイト列と、C.7.1 の kid `11` の公開鍵（x と y）は RFC 本文から写す。COSE_Key の F-16 のテストでは、その x と y で `{1: 2, -1: 1, -2: x, -3: y, 2: h'3131'}` を組み立てて読む。y の圧縮形のテストは、y の最下位ビットから bool を作って読み、非圧縮形と同じ鍵になることを確かめる。
- `p256` の署名は RFC 6979 の決定的な ECDSA だが、F-7〜F-9 は署名のバイト列を比べず、検証で確かめる。
- `p256` の `Signer::try_sign` は SHA-256 を内部でとるので、Sig_structure はハッシュせずに渡す（jose の `sign_raw` がそうしている）。
- `VerifyingKey` の `PartialEq` は kid も比べる。`CertificateKeyMismatch` の判定では、`komainu-jose` の `jws.rs` と同じく `to_spki_der()` どうしを比べる。`CoseKey` が持つ鍵は、`from_verifying_key` でも `from_value` でも `VerifyingKey::from_p256_coordinates` で作り直したもの（kid なし）にし、kid は `CoseKey` の `kid` に別に持つ。F-16 の比較は kid なしの鍵どうしなので `==` でよい。

### komainu-jose の変更

- 責務、配置: 既存のまま（`crates/jose/src/key.rs`）。
- 関連要件: F-17
- 公開インターフェース: §4.1。
- 受け入れ条件: F-17。加えて、RS256 の鍵の `sign_message` の結果が `verify_message` で検証でき、別のメッセージでは `InvalidSignature` になる。`from_p256_coordinates` に曲線上にない点、31 バイトの x、すべて 0 の点を渡すと `InvalidKey("p256 point")`。`from_p256_sec1` は 33 バイトと 65 バイトの両方を受け、ほかの長さを拒む。RSA の鍵の `p256_coordinates()` は `None`。
- 実装メモ: `p256::Sec1Point::from_affine_coordinates`、`p256::ecdsa::VerifyingKey::from_sec1_point`、`from_sec1_bytes` を使う（Cargo.lock の p256 0.14 では `EncodedPoint` が deprecated で、`from_encoded_point` はない。deprecated の名前は clippy の `-D warnings` で落ちる）。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T3
  T2 --> T3
  T3 --> T4
  T4 --> T5
```

### T1. `komainu-jose` の公開 API の追加

- 依存: なし
- 対象: `crates/jose/src/key.rs`
- 内容: §4.1 の 5 つの関数と、その単体テスト（F-17 と §5「komainu-jose の変更」の受け入れ条件）。
- 完了条件: F-17 のテストが通る。既存のテストが通る。
- 検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run -p komainu-jose`（なければ `cargo test -p komainu-jose`）、`cargo test --doc -p komainu-jose`

### T2. `komainu-cose` crate と `cbor` モジュール

- 依存: なし
- 対象: `crates/cose/`（新規。`Cargo.toml`、`README.md`、`src/lib.rs`、`src/cbor/`（`CborError` を含む）、`tests/cbor.rs`、`fuzz/` の `cbor_decode`）、ルートの `Cargo.toml`（`members`、`[workspace.dependencies]`、`exclude`）、`Cargo.lock`、`scripts/release.py`（`ORDER`、§4.3）
- 内容: §4.2 の `cbor` モジュールと §5 のエンコードとデコード。F-1〜F-6、N-1 のうち `Value::from_slice` の部分、N-2〜N-5。`lib.rs` はこの時点では `pub mod cbor;` だけでよい（COSE の型は T3 で足す）。README は英語で、概要、対応範囲と対象外を書き、例は CBOR の往復だけ（T3 で COSE の例を足す）。
- 完了条件: F-1〜F-6 のテストが通る。`check_order` がワークスペースに対して空を返す。`cargo check --manifest-path crates/cose/fuzz/Cargo.toml` が通る。
- 検証: T1 の fmt と clippy、`cargo nextest run -p komainu-cose`、`cargo test --doc -p komainu-cose`、`python3 -m unittest discover -s scripts -p 'test_*.py'`、`cargo check --manifest-path crates/cose/fuzz/Cargo.toml`

### T3. COSE_Sign1、ヘッダー、COSE_Key

- 依存: T1、T2
- 対象: `crates/cose/src/`（`algorithm.rs`、`header.rs`、`sign1.rs`、`key.rs`、`error.rs`、`lib.rs`）、`crates/cose/tests/sign1.rs`、`crates/cose/tests/key.rs`、`crates/cose/tests/fixtures/`、`crates/cose/README.md`、`crates/cose/fuzz/`（`sign1_verify`、`cose_key_parse`）
- 内容: §4.2 の COSE の型と §5 の振る舞い。F-7〜F-16。`crates/cose/tests/fixtures/` には `crates/jose/tests/fixtures/` から `es256.pem`、`es256b.pem`、`rsa2048.pem`、`x5c/ca.crt.pem`、`x5c/es256.crt.pem`、`x5c/es256b.crt.pem` を複製し、出所を書いた `README.md` を置く（`crates/sd-jwt/tests/fixtures/` と同じ形）。README に、ES256 の鍵を生成し、ペイロードを tag 24 で包んで COSE_Sign1 を作り、`x5chain` なしで検証する例（doctest）を足す。
- 完了条件: F-7〜F-16 のテストが通る。README の例が doctest として動く。fuzz の 3 つの対象がビルドできる。
- 検証: T2 と同じ。可能なら `cargo +nightly fuzz run <target> -- -max_total_time=300` を 3 つの対象で回す（nightly がなければ省き、その旨を PR に書く）。

### T4. crate の一覧と文書

- 依存: T3
- 対象: `docs/releasing.md`、`docs/design/library/README.md`（§4.6）、`README.md`（機能の箇条書きと crate の表）、`CHANGELOG.md`（`[Unreleased]` の `### Added`）、`CLAUDE.md`
- 内容: §4.3 のとおり。README の crate の表の `komainu-jose` の行の後に `| komainu-cose | CBOR ([RFC 8949](https://www.rfc-editor.org/rfc/rfc8949)) with deterministic encoding, COSE_Sign1 with ES256 and COSE_Key for P-256 ([RFC 9052](https://www.rfc-editor.org/rfc/rfc9052), [RFC 9053](https://www.rfc-editor.org/rfc/rfc9053)); a building block for mdoc |` を足す。機能の箇条書きの SD-JWT の項目の前に、CBOR と COSE の項目（`komainu-cose` crate、ライブラリーとして使うもので認可サーバーにはまだ組み込んでいない、mdoc（#38）の部品）を 1 つ足す。CHANGELOG に、新しい crate と `komainu-jose` の新しい関数（`sign_message`、`verify_message`、`p256_coordinates`、`from_p256_coordinates`、`from_p256_sec1`）を書く（Issue #38 へのリンク）。
- 完了条件: 文書の crate の数と一覧が 14 になる（`grep -rn 'thirteen\|13 クレート' docs/releasing.md CLAUDE.md` が何も返さない）。
- 検証: `grep -n 'komainu-cose' README.md CHANGELOG.md docs/releasing.md docs/design/library/README.md`、`cd site && npm ci && npm run build && npm run check:links`

### T5. チェックリスト、サイトの仕様ページ、ロードマップ

- 依存: T4（チェックリストにテストの名前を書くため T2、T3 が要る。設計書の状態を「実装済み」にするので最後に行う）
- 対象: `docs/security/rfc8949.md`（新規）、`docs/security/rfc9052.md`（新規）、`docs/security/README.md`、`site/src/data/specs.ts`、`docs/design/README.md`（ロードマップの表）、この設計書
- 内容: §4.4、§4.5 のとおり。`docs/design/README.md` のロードマップの M2 の行の状態の文に、CBOR と COSE の土台（`komainu-cose`、[#38](https://github.com/ryoshrimp/komainu/issues/38) の一部）を実装済み（Unreleased）であることと、設計 [changes/cbor-cose](README.md)、チェックリスト（[RFC 8949](../../../security/rfc8949.md)、[RFC 9052 / 9053](../../../security/rfc9052.md)）へのリンクを足す（行は増やさない）。この設計書の「状態」を「実装済み」にする。
- 完了条件: チェックリストの各行の Status が §4.4 と `docs/security/README.md` の定義どおりで、Notes のテスト名が実在する。`Met` と `Not applicable` で書けない行があれば PR の本文に挙げる。サイトに `/specs/rfc8949/`、`/specs/rfc9052/` と、その `/ja/` の版ができる。
- 検証: `cd site && npm ci && npm run build && npm run check:links`、チェックリストのテスト名を `grep` で確かめる

## 7. 未決事項

なし。
