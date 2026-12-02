# SD-JWT VC の発行 設計書

- 状態: 実装済み
- 最終更新: 2026-12-02
- 関連: Issue [#37](https://github.com/ryoshrimp/komainu/issues/37)（SD-JWT VC）、[#36](https://github.com/ryoshrimp/komainu/issues/36)（OpenID4VCI）、[#35](https://github.com/ryoshrimp/komainu/issues/35)（ロードマップ M2）、[draft-ietf-oauth-sd-jwt-vc-28](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-sd-jwt-vc-28)（以下 SD-JWT VC。2026-11-30、RFC Editor 待ち）、[RFC 9901](https://www.rfc-editor.org/rfc/rfc9901)、[RFC 7515 §4.1.6](https://www.rfc-editor.org/rfc/rfc7515#section-4.1.6)（`x5c`）、設計書 [changes/sd-jwt](../sd-jwt/README.md)、[changes/credential-issuer-metadata](../credential-issuer-metadata/README.md)、[keys](../../keys/README.md)

## 1. 概要

`komainu-sd-jwt`（RFC 9901 の SD-JWT の発行）の上に、SD-JWT VC の形式でクレデンシャルを作る `vc` モジュールを足す。`vct` などの SD-JWT VC のクレームは型付きのセッターで受け取り、選択的開示にしてはいけないクレームを拒み、ヘッダーの `typ` を `dc+sd-jwt` に固定する。

あわせて、Verifier が Issuer の鍵を見つける 2 つの手段を用意する。1 つは JWS ヘッダーの `x5c`（`komainu-jose` の `SignOptions` に足す）、もう 1 つは JWT VC Issuer Metadata（`/.well-known/jwt-vc-issuer`、`komainu-vci` に足す）。どちらもライブラリーとして出し、認可サーバーには組み込まない。

## 2. 要件

### 2.1 利用者と目的

- komainu を VC 発行基盤として組み込む開発者。HAIP などが求める SD-JWT VC を、仕様の細則（`typ`、選択的開示の禁止、`x5c` の形）を自分で調べずに作る。
- 今後の #36 の Credential エンドポイントと #39（HAIP）。この設計の API を呼んでクレデンシャルを作る。

### 2.2 スコープ

- やること
  - `komainu-jose`: 証明書チェーンの型 `CertificateChain` と、`SignOptions::x5c`。署名するときに、チェーンの先頭の証明書の公開鍵が署名鍵と一致するかを確かめる。
  - `komainu-sd-jwt`: `vc` モジュール（`SdJwtVcBuilder`、`UnsignedSdJwtVc`）。SD-JWT VC §2.2 の Issuer の要件。
  - `komainu-vci`: JWT VC Issuer Metadata（SD-JWT VC §4）の型 `JwtVcIssuerMetadata` と、それを返す axum の `Router`。
  - チェックリスト `docs/security/sd-jwt-vc.md`、サイトの仕様ページ、README、CHANGELOG、設計書の一覧。
- やらないこと
  - Token Status List（`status` の中身を作ること、Status List Token の発行）。`status` は呼び出し側が作った JSON オブジェクトをそのまま入れるだけにする。Status List は別の Issue で設計する。
  - SD-JWT VC Type Metadata（§5〜§6）の作成と公開。`vct#integrity` の値は呼び出し側が計算して渡す（形だけを確かめる）。
  - Credential エンドポイントなど、認可サーバー（`komainu-application`、`komainu-http`、`komainu`）への組み込み。#36 で行う。
  - `SigningKeyService` に `x5c` を通すこと、署名鍵ストアに証明書を持たせること。外部で署名する経路で `x5c` を使うには、#36 で `SigningKeyService` を広げる。
  - 証明書チェーンの検証（証明書どうしの署名、有効期間、用途、失効）。チェーンの中身は Issuer の運用者の責任で、`komainu-jose` は先頭の証明書の公開鍵と署名鍵の一致だけを見る。
  - `cnf` を必須にすること（SD-JWT VC では任意）。HAIP として必須にするのは #39 などの上の層で行う。
  - `cnf` の `jwk` 以外の形（`kid`、`jkt`、`x5t#S256` など）。SD-JWT VC は `jwk` を RECOMMENDED にし、HAIP も `jwk` を使うので、意図的に `holder_key`（`jwk`）だけにする。必要になったら `Confirmation` を受け取るセッターを足す。
  - 時刻（`iat`、`nbf`、`exp`）を自動で入れること。呼び出し側が渡した値だけを書く。
  - Holder の側、Verifier の側（KB-JWT、検証）。
  - 旧来の `typ` の `vc+sd-jwt`。

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | `vct` とクレームから署名前の SD-JWT VC を作れる | `SdJwtVcBuilder::new("https://credentials.example/identity", json!({"given_name":"Alice"})).disclosable("/given_name").build()` のペイロードに `"vct":"https://credentials.example/identity"`、`"_sd_alg":"sha-256"`、`_sd` があり、`given_name` がなく、Disclosure が 1 つ返る |
| F-2 | SD-JWT VC のクレームをセッターで入れられる。同じセッターを 2 回呼ぶと後の値で上書きする（`aka_vcts` も追加ではなく置き換え） | `aka_vcts(["a"]).aka_vcts(["b"])` で `aka_vcts` が `["b"]` になる。`issuer("https://issuer.example")`、`subject("user-1")`、`issued_at`、`not_before`、`expires_at`（`OffsetDateTime`）、`vct_integrity("sha256-…")`、`aka_vcts(["https://credentials.example/base"])`、`status(map)` を呼ぶと、ペイロードの最上位にそれぞれ `iss`、`sub`、`iat`、`nbf`、`exp`（整数の秒。端数は切り捨て）、`vct#integrity`、`aka_vcts`（配列）、`status`（オブジェクト）が入る。呼ばないものは出ない |
| F-3 | SD-JWT VC のクレーム名を claims に直接書くと拒む | claims の最上位に `vct`、`vct#integrity`、`aka_vcts`、`iss`、`sub`、`iat`、`nbf`、`exp`、`cnf`、`status` のどれかがあれば、セッターを呼んだかどうかに関わらず `build` が `SdJwtError::VcClaimConflict { name }` を返す。入れ子の中の同じ名前（例: `/address/iss`）は対象外 |
| F-4 | 値の形を確かめる | `vct` が空か制御文字（U+0000〜U+001F、U+007F〜U+009F）を含むと `InvalidVcClaim { name: "vct" }`。`iss` と `sub` も同じ規則で `name: "iss"`／`"sub"`。`aka_vcts` が空の配列、空か制御文字を含む要素、`vct` と同じ値、重複を含むと `name: "aka_vcts"`。`vct#integrity` が §4.3 の形でないと `name: "vct#integrity"`。`status` が空のオブジェクトだと `name: "status"` |
| F-5 | 選択的開示にしてはいけないクレームを拒む | `disclosable` に `/vct`、`/vct#integrity`、`/aka_vcts`、`/aka_vcts/0`、`/status`、`/status/status_list` を渡すと `SdJwtError::CriticalClaim { name }`（`name` は最上位の名前）。既存の `/iss`、`/nbf`、`/exp`、`/cnf`、`/aud` の扱いは `SdJwtBuilder` と同じ。`/sub` と `/iat` は開示の対象にでき、そのときペイロードに `sub`／`iat` がなく、Disclosure が作られる |
| F-6 | 開示の対象がなければ `_sd` も Disclosure も出さない | `disclosable` を呼ばずに `build` すると、ペイロードのどの階層にも `_sd` がなく（デコイの設定に関わらず）、`disclosures()` が空で、署名後の `to_compact_string()` が `<JWS>~` になる |
| F-7 | Holder の鍵に結び付けられる | `holder_key(&verifying_key)` を呼ぶと、ペイロードに `"cnf":{"jwk":{…}}` が入る（`SdJwtBuilder::holder_key` と同じ形）。呼ばないと `cnf` は出ない |
| F-8 | `typ: dc+sd-jwt` で署名できる | `UnsignedSdJwtVc::sign(&key)` の JWS のヘッダーが `{"alg":…,"kid":…(鍵にあれば),"typ":"dc+sd-jwt"}` になり、`jws::verify` に `VerifyOptions::new().require_typ("dc+sd-jwt")` を付けて検証が通る |
| F-9 | `x5c` 付きで署名できる | ES256 の鍵とその鍵の証明書を先頭にした 2 枚のチェーンで `sign_with_x5c(&key, &chain)` すると、ヘッダーに `"x5c":["<証明書1の DER の base64>","<証明書2…>"]`（標準の base64、パディングあり、改行なし、チェーンの順のまま）が入る。先頭の証明書の公開鍵が署名鍵と違うと `SdJwtError::Jose(JoseError::CertificateKeyMismatch)` |
| F-10 | 外部で署名した JWS を付け戻せる | `attach(jws)` は、ペイロードが一致し、ヘッダーの `typ` が `dc+sd-jwt` に合うとき（`jws::verify` の `require_typ` と同じ比べ方: `application/` の接頭辞と大文字小文字を無視。`application/DC+SD-JWT` も通る）だけ成功する。`typ` がない、または違うと `SdJwtError::TypMismatch`。ペイロードが違う、形が壊れていると既存どおり `JwsMismatch` |
| F-11 | 証明書チェーンを読める | `CertificateChain::from_der([der1, der2])` と `CertificateChain::from_pem(pem)`（`CERTIFICATE` のブロックを順に読む。それ以外のブロックや前置きの文字列があれば `InvalidCertificate("pem")`）が、1 枚以上の X.509 証明書のチェーンを返す。空のチェーンは `JoseError::InvalidCertificate("empty chain")`、DER として読めないものは `InvalidCertificate("der")`、PEM として読めないものは `InvalidCertificate("pem")`。先頭の証明書の公開鍵が RS256／ES256 で使える鍵（RSA 2048〜4096 ビット、P-256）でなければ `InvalidKey(..)`（`VerifyingKey::from_spki_der` と同じ理由の文字列） |
| F-12 | `x5c` を JWS と JWT の両方で使える | `SignOptions::new().x5c(chain)` を `jws::sign` と `jwt::encode` に渡すと、どちらもヘッダーに F-9 の形の `x5c` が入り、鍵が一致しなければ `CertificateKeyMismatch` を返して何も署名しない。`x5c` を付けないときのヘッダーは今と 1 バイトも変わらない |
| F-13 | JWT VC Issuer Metadata を作れる | `JwtVcIssuerMetadata::with_jwks_uri("https://issuer.example/tenant", Url::parse("https://issuer.example/jwks")?)` が `{"issuer":"https://issuer.example/tenant","jwks_uri":"https://issuer.example/jwks"}` を、`with_jwks(issuer, &jwk_set)` が `{"issuer":…,"jwks":{"keys":[…]}}` を JSON として出す。`issuer` は渡した文字列そのまま |
| F-14 | Issuer Metadata の場所を作れる | `issuer` が `https://issuer.example` なら `well_known_path()` が `/.well-known/jwt-vc-issuer`、`https://issuer.example/tenant/1234` なら `/.well-known/jwt-vc-issuer/tenant/1234`、`https://issuer.example/tenant/` なら `/.well-known/jwt-vc-issuer/tenant`。`router()` はその場所の `GET`／`HEAD` に 200 と JSON を返し、他のパスは 404 |
| F-15 | Issuer Metadata の入力を確かめる | `issuer` が §4.4 の規則に合わないと `IssuerMetadataError::InvalidIssuer`（ループバックでも http は拒む）、`jwks_uri` が https でないか、フラグメントかユーザー情報を含むと `InvalidJwksUri`、`jwks` の鍵が 0 個だと `EmptyJwks` |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | クレームの値を漏らさない | `SdJwtError` の表示と、`SdJwtVcBuilder`、`UnsignedSdJwtVc` の `Debug` にクレームの値（`sub`、claims の値、`status` の中身）を出さない。出してよいのは `vct`、Pointer、クレームの名前だけ。`CertificateChain` の `Debug` は証明書の枚数だけ | 単体テストで `format!("{:?}")` と `to_string()` に値が含まれないことを確かめる |
| N-2 | 既存の挙動を変えない | `SdJwtBuilder`、`UnsignedSdJwt`、`jws::sign`、`jwt::encode` の既存のテストが変更なしで通る。`x5c` を付けない署名の出力は今と同じ | 既存テストの実行 |
| N-3 | 依存 | 足す依存は、`komainu-jose` の `x509-cert`（0.3 系、`default-features = false`、`features = ["pem", "std"]`。`pkcs8` 0.11 と同じ `der` 0.8／`spki` 0.8 を使う）、`komainu-sd-jwt` の `time`、`komainu-vci` の `komainu-jose` だけ。すべて `[workspace.dependencies]` に置き、各 crate は `workspace = true` で参照する | `Cargo.toml` の差分、`cargo tree -d` で `der`／`spki` が重複しない |
| N-4 | 文書 | 公開 API すべてに rustdoc があり、`vc` モジュールの rustdoc に使う例がある（doctest として動く）。rustdoc とチェックリストに、準拠するのが draft-ietf-oauth-sd-jwt-vc-28 であることを書く | `cargo test --doc --workspace` |

### 2.5 前提と制約

- 準拠する版は draft-ietf-oauth-sd-jwt-vc-28 に固定する。RFC になったら差分を点検する Issue を立てる（このタスク計画には含めない）。
- `komainu-jose` の署名は RS256 と ES256 だけ。`CertificateChain` の先頭の証明書も、この 2 つで使える鍵（RSA は既存の `check_rsa_modulus` と同じ 2048〜4096 ビット）だけを受け付ける。
- `komainu-sd-jwt` の `SdJwtBuilder` の検査（予約名、Pointer、重複、デコイ、§9.7 の重要クレーム）はそのまま使い、VC 用の検査はその前に足す。
- `serde_json` は `preserve_order` なしなので、ペイロードのキーは辞書順で出る。SD-JWT VC はクレームの順を決めていない。
- `komainu-vci` は今「他の komainu crate に依存しない」（CHANGELOG の記述）。`JwkSet` を受け取るため `komainu-jose` に依存させ、CHANGELOG の記述を直す。公開の順（`scripts/release.py` の `ORDER`）は `komainu-jose` が `komainu-vci` より前なので変えなくてよい。
- 文書の言語は、`docs/`、README、CHANGELOG が英語、設計書が日本語（`CLAUDE.md`）。

## 3. 全体構成

```mermaid
graph LR
  App[呼び出し側<br/>（将来は #36 の Credential エンドポイント）]
  VC[komainu-sd-jwt::vc<br/>SdJwtVcBuilder]
  SD[komainu-sd-jwt<br/>SdJwtBuilder]
  JOSE[komainu-jose<br/>SignOptions::x5c / CertificateChain]
  VCI[komainu-vci<br/>JwtVcIssuerMetadata]
  App --> VC --> SD
  VC --> JOSE
  App --> VCI --> JOSE
```

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| `komainu-jose` の `x5c` | 証明書チェーンを読み、JWS ヘッダーに `x5c` を書く。鍵と証明書の一致を確かめる | `crates/jose/src/x5c.rs`、`crates/jose/src/jws.rs` | 本書 §5.1 |
| `komainu-sd-jwt` の `vc` | SD-JWT VC のクレームを組み、検査し、`dc+sd-jwt` で署名する | `crates/sd-jwt/src/vc.rs` | 本書 §5.2 |
| `komainu-vci` の Issuer Metadata | JWT VC Issuer Metadata を作り、well-known の場所で返す | `crates/vci/src/jwt_vc_issuer.rs` | 本書 §5.3 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| VC の置き場所 | `komainu-sd-jwt` の `vc` モジュール | 形式の話なので SD-JWT の隣に置く。axum に依存せず、#36 からも外部の Issuer からも使える | `komainu-vci` に置く（形式とプロトコルが混ざる）、新しい crate（公開の順や文書の更新が増える） |
| VC のクレームの渡し方 | 型付きのセッター。claims に同じ名前があればエラー | 必須の `vct` を型で強制でき、時刻の形や選択的開示の禁止を crate が保証できる | claims の JSON に書かせて後から検査する |
| `typ` | `dc+sd-jwt` に固定（`sign` は引数に取らない） | SD-JWT VC §2.2.1 で MUST。間違えようがない形にする | `SignOptions` を渡させる |
| 証明書の読み取り | `x509-cert` 0.3 | RustCrypto の crate で、`pkcs8` 0.11 と同じ `der`／`spki` を使うので依存が重ならない。PEM のチェーンを読む関数がある | 証明書を解析しない（鍵と証明書の食い違いに気づけない）、`der` で SPKI だけを手で取り出す（ASN.1 を自前で辿る） |
| 証明書の出どころ | 呼び出し側が渡す | 署名鍵ストアに証明書を持たせると DB、CLI、ローテーションまで広がる。#36 で必要になってから考える | 署名鍵ストアに持たせる |
| Issuer Metadata の置き場所 | `komainu-vci` | 既存の Credential Issuer メタデータと同じく well-known の文書と axum の `Router` を出す crate | `komainu-sd-jwt`（axum への依存が入る） |
| Issuer Metadata の鍵 | `jwks_uri` か `JwkSet` のどちらか一方を、作るときに選ぶ | SD-JWT VC §4.2 は「どちらか一方、両方は不可」。型で両方を持てないようにする | 両方を `Option` で持ち、`build` で検査する |

### 3.2 主要な流れ

1. `x5c` 付きで発行する（`iss` は入れない。SD-JWT VC §2.5 は `x5c` の仕組みが `iss` を認証しないとし、証明書に結び付かない `iss` を入れないよう勧めている）: 呼び出し側が `CertificateChain::from_pem(pem)?` で証明書を読み、`SdJwtVcBuilder::new(vct, claims)` にセッターと `disclosable` を重ねて `build()?`、`sign_with_x5c(&key, &chain)?` で `SdJwt` を得て、`to_compact_string()` を Holder に渡す。
2. 外部で署名する: `build()?` の `payload()` を `SigningKeyService::sign_jws(alg, payload, Some("dc+sd-jwt"))` で署名し、`attach(jws)?` で `SdJwt` にする（この経路では `x5c` は使えない）。
3. Issuer Metadata で鍵を公開する: `JwtVcIssuerMetadata::with_jwks_uri(iss, jwks_url)?` を作り、`router()` をアプリの `Router` に `merge` する。VC の `iss` には同じ文字列を `issuer(..)` で入れ、`kid` のある鍵で `sign` する（`iss` の一致は呼び出し側の責任。SD-JWT VC §4.3）。

## 4. コンポーネント間の契約

### 4.1 `komainu-jose` に足す公開 API

```rust
// crates/jose/src/lib.rs
pub use x5c::CertificateChain;

// crates/jose/src/x5c.rs
/// An X.509 certificate chain for the `x5c` header (RFC 7515 §4.1.6): the certificate with
/// the signing key first, each next one certifying the one before. Only parsed, not validated.
#[derive(Clone, PartialEq, Eq)]
pub struct CertificateChain { /* DER の列と、先頭の証明書の VerifyingKey */ }

impl CertificateChain {
    /// Reads DER-encoded certificates, the one with the signing key first.
    pub fn from_der<I, B>(certificates: I) -> Result<Self, JoseError>
    where
        I: IntoIterator<Item = B>,
        B: Into<Vec<u8>>;

    /// Reads the `CERTIFICATE` PEM blocks of `pem` in order.
    pub fn from_pem(pem: &str) -> Result<Self, JoseError>;

    /// The DER of each certificate, in order.
    pub fn certificates(&self) -> &[Vec<u8>];

    /// The public key of the first certificate.
    pub fn leaf_key(&self) -> &VerifyingKey;
}

impl std::fmt::Debug for CertificateChain { /* "CertificateChain { certificates: <枚数> }" */ }

// crates/jose/src/jws.rs
impl SignOptions {
    /// Adds the `x5c` header. Signing fails with `CertificateKeyMismatch` unless the first
    /// certificate holds the public key of the signing key.
    pub fn x5c(mut self, chain: CertificateChain) -> Self;
}

// crates/jose/src/error.rs（#[non_exhaustive] の JoseError に足す）
/// A certificate or certificate chain could not be read.
#[error("invalid certificate: {0}")]
InvalidCertificate(&'static str),
/// The first certificate of `x5c` does not hold the signing key's public key.
#[error("the x5c certificate does not match the signing key")]
CertificateKeyMismatch,
```

- `jws::sign` が書くヘッダーのメンバーは `alg`、`kid`（鍵にあれば）、`typ`（設定されていれば）、`x5c`（設定されていれば）の順。`x5c` の各要素は DER を標準の base64（RFC 4648 §4、パディングあり、改行なし）にした文字列。base64url ではない。
- `x5c` を付けるとヘッダーが大きくなる。`jws::verify` と `jwt::decode` の既定の上限（`DEFAULT_MAX_TOKEN_LEN`、8192 バイト）を超えうるので、`SignOptions::x5c` の rustdoc と `crates/jose/README.md` に、検証する側で `max_token_len` を広げるよう書く。
- 一致の確かめ方: `chain.leaf_key().to_spki_der()` と `key.verifying_key().to_spki_der()` のバイト列が等しいこと。`kid` は比べない。
- `jws::verify` と `peek_header` は今までどおり `x5c` を読まず、信頼もしない（README の記述のまま）。`Header` に `x5c` の取得関数は足さない。

### 4.2 `komainu-sd-jwt` に足す公開 API

```rust
// crates/sd-jwt/src/lib.rs
pub mod vc;

// crates/sd-jwt/src/vc.rs
/// The `typ` of an SD-JWT VC (draft-ietf-oauth-sd-jwt-vc-28 §2.2.1).
pub const TYP: &str = "dc+sd-jwt";

/// Builds an SD-JWT VC (draft-ietf-oauth-sd-jwt-vc-28).
#[derive(Clone)]
pub struct SdJwtVcBuilder { /* vct、claims、各セッターの値、pointers、decoys、holder_key */ }

impl SdJwtVcBuilder {
    /// `vct` is required. `claims` must be a JSON object without the names the setters write.
    pub fn new(vct: impl Into<String>, claims: serde_json::Value) -> Self;
    /// `iss`.
    pub fn issuer(self, iss: impl Into<String>) -> Self;
    /// `sub`. It may be made disclosable with `disclosable("/sub")`.
    pub fn subject(self, sub: impl Into<String>) -> Self;
    /// `iat`, in whole seconds. It may be made disclosable with `disclosable("/iat")`.
    pub fn issued_at(self, at: time::OffsetDateTime) -> Self;
    /// `nbf`, in whole seconds.
    pub fn not_before(self, at: time::OffsetDateTime) -> Self;
    /// `exp`, in whole seconds.
    pub fn expires_at(self, at: time::OffsetDateTime) -> Self;
    /// `vct#integrity`: the integrity metadata of the Type Metadata document (§6).
    pub fn vct_integrity(self, integrity: impl Into<String>) -> Self;
    /// `aka_vcts`.
    pub fn aka_vcts<I, S>(self, types: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>;
    /// `status`, as given (for example a Token Status List reference).
    pub fn status(self, status: serde_json::Map<String, serde_json::Value>) -> Self;
    /// `cnf` with the Holder's key as `jwk`.
    pub fn holder_key(self, key: &komainu_jose::VerifyingKey) -> Self;
    /// Same as `SdJwtBuilder::disclosable`.
    pub fn disclosable(self, pointer: impl Into<String>) -> Self;
    /// Same as `SdJwtBuilder::disclosables`.
    pub fn disclosables<I, S>(self, pointers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>;
    /// Same as `SdJwtBuilder::decoys`.
    pub fn decoys(self, decoys: crate::Decoys) -> Self;
    /// Checks the input and returns the unsigned SD-JWT VC.
    pub fn build(self) -> Result<UnsignedSdJwtVc, SdJwtError>;
}

/// An SD-JWT VC whose Issuer-signed JWT is not signed yet.
#[derive(Clone)]
pub struct UnsignedSdJwtVc { /* UnsignedSdJwt */ }

impl UnsignedSdJwtVc {
    /// The JWT payload to sign.
    pub fn payload(&self) -> &[u8];
    /// The Disclosures.
    pub fn disclosures(&self) -> &[Disclosure];
    /// Signs with `typ: dc+sd-jwt`.
    pub fn sign(self, key: &komainu_jose::SigningKey) -> Result<SdJwt, SdJwtError>;
    /// Signs with `typ: dc+sd-jwt` and `x5c`.
    pub fn sign_with_x5c(
        self,
        key: &komainu_jose::SigningKey,
        chain: &komainu_jose::CertificateChain,
    ) -> Result<SdJwt, SdJwtError>;
    /// Attaches a JWS made elsewhere from `payload()`; its header `typ` must be `dc+sd-jwt`.
    pub fn attach(self, jws: impl Into<String>) -> Result<SdJwt, SdJwtError>;
}

// crates/sd-jwt/src/error.rs（#[non_exhaustive] の SdJwtError に足す）
/// A claim that an `SdJwtVcBuilder` setter writes is also in the claims.
#[error("{name:?} is set by the SD-JWT VC builder and must not be in the claims")]
VcClaimConflict {
    /// The top-level claim name.
    name: String,
},
/// An SD-JWT VC claim has a value that is not allowed.
#[error("invalid SD-JWT VC claim {name:?}")]
InvalidVcClaim {
    /// The claim name (`vct`, `iss`, `sub`, `vct#integrity`, `aka_vcts` or `status`).
    name: &'static str,
},
/// The attached JWS does not have `typ: dc+sd-jwt`.
#[error("the JWS header typ is not dc+sd-jwt")]
TypMismatch,
```

- 署名後は既存の `SdJwt` を返す（`issuer_signed_jwt`、`disclosures`、`to_compact_string`）。VC 専用の署名済みの型は作らない。
- `Disclosure`、`Decoys`、`SdJwt` は既存の型をそのまま使う。

### 4.3 ペイロードの形

`build` が作るペイロードの最上位（`_sd` などの SD-JWT のメンバーに加えて）:

| メンバー | 出る条件 | 値 |
|---|---|---|
| `vct` | 常に | `new` の第 1 引数の文字列 |
| `iss` | `issuer` を呼んだとき | 文字列 |
| `sub` | `subject` を呼んだとき（`/sub` を開示の対象にしたら Disclosure に移る） | 文字列 |
| `iat` | `issued_at` を呼んだとき（`/iat` を開示の対象にしたら Disclosure に移る） | `unix_timestamp()` の整数 |
| `nbf`、`exp` | 呼んだとき | `unix_timestamp()` の整数 |
| `vct#integrity` | 呼んだとき | 文字列 |
| `aka_vcts` | 呼んだとき | 文字列の配列（渡した順） |
| `status` | 呼んだとき | 渡したオブジェクト |
| `cnf` | `holder_key` を呼んだとき | `{"jwk":{…}}` |
| `_sd_alg` | 常に（`SdJwtBuilder` と同じ） | `"sha-256"` |

`vct#integrity` の形（F-4）: W3C SRI §3.5 の `integrity metadata` の ABNF に従う。前後に空白（WSP）があってよく、1 個以上の WSP で区切った 1 個以上のトークンで、各トークンが `hash-algo "-" base64-value *("?" option-expression)`。`hash-algo` は `sha256`、`sha384`、`sha512` のどれか（SRI は知らないアルゴリズムを無視するが、発行する側では知っているものだけにする）。`base64-value` は `A-Z a-z 0-9 + / - _` が 1 文字以上と末尾の `=` が 0〜2 個。`option-expression` は VCHAR（U+0021〜U+007E）のうち `?` と空白以外が 0 文字以上。ハッシュの長さは確かめない。

### 4.4 JWT VC Issuer Metadata（`komainu-vci` に足す公開 API）

```rust
// crates/vci/src/lib.rs
pub use error::IssuerMetadataError;
pub use jwt_vc_issuer::JwtVcIssuerMetadata;

// crates/vci/src/jwt_vc_issuer.rs
/// JWT VC Issuer Metadata (draft-ietf-oauth-sd-jwt-vc-28 §4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtVcIssuerMetadata { /* issuer: String、keys: jwks_uri の Url か jwks の JSON */ }

impl JwtVcIssuerMetadata {
    /// Metadata that points to a JWK Set document.
    pub fn with_jwks_uri(issuer: impl Into<String>, jwks_uri: Url) -> Result<Self, IssuerMetadataError>;
    /// Metadata that carries the JWK Set inline.
    pub fn with_jwks(issuer: impl Into<String>, jwks: &komainu_jose::JwkSet) -> Result<Self, IssuerMetadataError>;
    /// The issuer identifier, as given.
    pub fn issuer(&self) -> &str;
    /// `/.well-known/jwt-vc-issuer` followed by the issuer's path without a trailing `/`.
    pub fn well_known_path(&self) -> String;
    /// The issuer's origin with `well_known_path`.
    pub fn well_known_url(&self) -> Url;
    /// A router that answers `GET` (and `HEAD`) at `well_known_path` only.
    pub fn router<S>(&self) -> axum::Router<S>
    where
        S: Clone + Send + Sync + 'static;
}

impl serde::Serialize for JwtVcIssuerMetadata { /* {"issuer":…,"jwks_uri":…} または {"issuer":…,"jwks":{"keys":[…]}} */ }

// crates/vci/src/error.rs
/// Why `JwtVcIssuerMetadata` could not be made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum IssuerMetadataError {
    /// The issuer identifier is not acceptable.
    #[error("issuer must be an https URL in canonical form, without query, fragment, userinfo or path segments starting with ':' or '*'")]
    InvalidIssuer,
    /// The `jwks_uri` is not acceptable.
    #[error("jwks_uri must be an https URL without fragment or userinfo")]
    InvalidJwksUri,
    /// The JWK Set has no key.
    #[error("jwks must have at least one key")]
    EmptyJwks,
}
```

- `issuer` の規則は、既存の `parse_identifier`（`crates/vci/src/metadata.rs`）に加えて、スキームが `https` であること（SD-JWT VC §4 は `iss` を HTTPS の URL と定める。ループバックの http も拒む。ここは既存の Credential Issuer メタデータと違う）: 正規形、クエリ・フラグメント・ユーザー情報なし、`:` か `*` で始まるパスのセグメントなし。正規形の検査で `.` と `..` のセグメントも落ちる。`parse_identifier` は `pub(crate)` にして共有し、その後に `scheme() == "https"` を確かめる。
- `jwks` の JSON は `JwkSet::to_json()` を `serde_json::Value` に読んだもの。
- 応答のヘッダーは既存の `CredentialIssuerMetadata::router` と同じ（`Content-Type: application/json;charset=UTF-8`、`Cache-Control: public, max-age=3600`、`Access-Control-Allow-Origin: *`）。共通の部分は関数に切り出してよい。

### 4.5 チェックリスト（`docs/security/sd-jwt-vc.md`）

- 見出しは `# SD-JWT VC checklist`。書き方は `docs/security/README.md` の「How a checklist is written」と、既存の `docs/security/rfc9901.md` に合わせる（`Status` は `Met` と `Not applicable`。使う値だけを定義する）。
- 冒頭に、対象が draft-ietf-oauth-sd-jwt-vc-28 の Issuer の側であること、RFC になったら点検し直すことを書く。
- 行にする要件: §2.1（メディア型）、§2.2.1（`typ` が MUST）、§2.2.2.1（`vct` が MUST、大文字小文字を区別する文字列）、§2.2.2.2（`aka_vcts` の形と `vct` を含まないこと）、§2.2.2.3（各クレームと、選択的開示にしてはいけないクレーム）、§2.2.2.3 の `cnf`（`jwk` が RECOMMENDED。`jwk` だけにしたことを書く）、§2.2.2.3.1（`iss` と `sub` がなくても `cnf` を出せる）、§2.2.2.5（開示の対象がないときに `_sd` と Disclosure を出さない）、§4（JWT VC Issuer Metadata の場所、`issuer`、`jwks_uri` と `jwks` のどちらか一方、`kid` が RECOMMENDED）、§2.5 の `x5c`（鍵と証明書の一致、チェーンの検証は運用者、`iss` と証明書の結び付けは呼び出し側）。§4 の `iss` が HTTPS であることの行には、ループバックの http も拒むことを書く。Type Metadata（§5〜§6）は Issuer 向けのキーワードがないので行にせず、冒頭の文で作らないことを書く。`status` の中身は `Not applicable`（呼び出し側が作る）。Holder と Verifier の要件は最後の 1 行で `Not applicable`。
- `docs/security/rfc9901.md` の §4.1 の「SHOULD: explicitly type the SD-JWT」の行と §9.11 の行の `Notes` を書き直す: 「`SdJwtBuilder` は `typ` を付けない（呼び出し側が選ぶ）。`komainu_sd_jwt::vc` は `dc+sd-jwt` を固定で付ける」。今の「The crate sets none」「has no default」の文は消す。
- `docs/security/README.md` のチェックリストの一覧表に `SD-JWT VC (draft-ietf-oauth-sd-jwt-vc-28) | sd-jwt-vc.md | Issuer | —` の形の行（Open gaps は、`Gap (#n)` の行がないので `—`）を足す（既存の行の列に合わせる）。

### 4.6 サイト（`site/src/data/specs.ts`、`site/src/i18n/doc-headings.ts`）

- `specs.ts` の `rfc9901` の隣に、`id: 'sd-jwt-vc'`、`numbers: ['SD-JWT VC draft-28']`、`urls: ['https://datatracker.ietf.org/doc/html/draft-ietf-oauth-sd-jwt-vc-28']` の項目を足す。`title`、`summary`、`plain`（英日）、`related: ['rfc9901', 'oid4vci', 'rfc7800']`、`guides: []`。`plain` には、ドラフトで内容が変わりうること、チェックリストが draft-28 だけを対象にすることを書く（`client-id-metadata-document` の書き方に合わせる）。
- `rfc9901` の `related` に `'sd-jwt-vc'` を足す。
- チェックリストに新しい見出しを足したら、`doc-headings.ts` に日本語の対訳を足す（足りないとビルドが失敗する）。

## 5. コンポーネント詳細

### 5.1 `komainu-jose` の `x5c`

- 責務: 証明書チェーンを読み、署名するときに `x5c` ヘッダーを書く。証明書チェーンの検証はしない。
- 配置: `crates/jose/src/x5c.rs`（新規）、`crates/jose/src/jws.rs`、`crates/jose/src/error.rs`、`crates/jose/src/lib.rs`
- 関連要件: F-9、F-11、F-12、N-2、N-3

#### 公開インターフェース

§4.1 のとおり。

#### 振る舞い

1. `from_der`: 入力が 0 個なら `InvalidCertificate("empty chain")`。各要素を `x509_cert::Certificate::from_der` で読み、失敗したら `InvalidCertificate("der")`。DER のバイト列は渡されたまま持つ（読み直して書き出さない）。先頭の証明書の `subjectPublicKeyInfo` を DER にして `VerifyingKey::from_spki_der` に渡し、失敗したらそのエラーを返す。
2. `from_pem`: `Certificate::load_pem_chain` で読み、失敗したら `InvalidCertificate("pem")`（`CERTIFICATE` 以外のブロックや前置きの文字列があるときもこれになる）、0 個なら `InvalidCertificate("empty chain")`。各証明書を `to_der()` で DER に書き出してから 1. と同じ処理をする（`from_der` と違い、持つのは書き出し直したバイト列）。
3. `jws::sign`: `typ` の検査の後、`x5c` があれば `leaf_key().to_spki_der()` と `key.verifying_key().to_spki_der()` を比べ、違えば `CertificateKeyMismatch` を返す。ヘッダーの JSON に §4.1 の順でメンバーを書く。`jwt::encode` は `jws::sign` と同じヘッダーの書き方を使う（今の実装が共通でなければ共通にする）。

#### エラー

| 状況 | 返すもの | 呼び出し側の扱い |
|---|---|---|
| 空のチェーン | `JoseError::InvalidCertificate("empty chain")` | 設定の誤りとして起動時に止める |
| DER／PEM が読めない | `InvalidCertificate("der")`／`InvalidCertificate("pem")` | 同上 |
| 先頭の証明書の鍵が使えない（P-384、RSA 2048 ビット未満など） | `InvalidKey(..)` | 同上 |
| 先頭の証明書の鍵が署名鍵と違う | `CertificateKeyMismatch` | 鍵と証明書の組み合わせの誤り。署名しない |

#### 設定

該当なし（設定ファイルの項目は足さない）。

#### 受け入れ条件

- F-9、F-11、F-12 の受け入れ条件。
- 2 枚のチェーンの `certificates()` が渡した DER と同じバイト列を同じ順で返す。
- 前に秘密鍵のブロックがある PEM が `InvalidCertificate("pem")` になる。
- `format!("{chain:?}")` が `CertificateChain { certificates: 2 }` の形で、証明書の中身を含まない。
- `x5c` 付きで作った JWS が `jws::verify` で検証でき（`x5c` は無視される）、ヘッダーの `x5c` を base64 で戻すと渡した DER に一致する。

#### 実装メモ

- テスト用の証明書は openssl で作った固定のファイルを `crates/jose/tests/fixtures/x5c/` に置く: ES256 の鍵（PKCS#8 PEM）と、その鍵の証明書（CA が署名したもの）、CA の証明書、別の ES256 の鍵の証明書、RSA 2048 の鍵とその自己署名の証明書、P-384 の自己署名の証明書。作り方のコマンドを同じディレクトリの `README.md` に書く。有効期間は 100 年にする（期限切れでテストが落ちないように。有効期間は検査しないが、見た人が迷わないように）。
- `x509-cert` を `[workspace.dependencies]` に `x509-cert = { version = "0.3", default-features = false, features = ["pem", "std"] }` として足す。

### 5.2 `komainu-sd-jwt` の `vc`

- 責務: SD-JWT VC のクレームを組み、検査し、`typ: dc+sd-jwt` で署名する。Status List と Type Metadata は作らない。
- 配置: `crates/sd-jwt/src/vc.rs`（新規）、`crates/sd-jwt/src/builder.rs`、`crates/sd-jwt/src/error.rs`、`crates/sd-jwt/src/lib.rs`、`crates/sd-jwt/README.md`
- 関連要件: F-1〜F-10、N-1、N-2、N-4

#### 公開インターフェース

§4.2 のとおり。

#### 振る舞い

`build` は次の順に処理し、最初に見つかった誤りを返す。

1. `claims` がオブジェクトでなければ `ClaimsNotObject`。
2. `claims` の最上位のキーを辞書順に見て、`vct`、`vct#integrity`、`aka_vcts`、`iss`、`sub`、`iat`、`nbf`、`exp`、`cnf`、`status` のどれかがあれば `VcClaimConflict { name }`。
3. 値の検査（F-4）を `vct`、`iss`、`sub`、`vct#integrity`、`aka_vcts`、`status` の順に行う（呼ばれていないものは飛ばす）。
4. セッターの値を `claims` の最上位に入れる（§4.3）。`cnf` は入れず、`holder_key` を内部の `SdJwtBuilder` に渡す。
5. 内部の `SdJwtBuilder` に、Pointer、デコイ、Holder の鍵と、追加の重要クレーム `vct`、`vct#integrity`、`aka_vcts`、`status` を渡して `build` する。追加の重要クレームは `builder.rs` の `check_critical` で既存の `CRITICAL` と同じ扱い（その名前で始まる Pointer はすべて拒む）にする。そのための `pub(crate)` の手段（例: `SdJwtBuilder::extra_critical(&'static [&'static str])`）を `builder.rs` に足す。公開 API の `SdJwtBuilder` の挙動は変えない。
6. 結果を `UnsignedSdJwtVc` に包む。

- F-6 は既存の `SdJwtBuilder` が満たしている（`_sd` は Disclosure の digest がある階層にだけ書かれ、デコイもそこにだけ足される）。VC 側では何もせず、テストで確かめる。
- `sign` は `SignOptions::new().typ(TYP)`、`sign_with_x5c` は `SignOptions::new().typ(TYP).x5c(chain.clone())` で `UnsignedSdJwt::sign` を呼ぶ。
- `attach` は、`komainu_jose::jws::peek_header` でヘッダーを読み（読めなければ `JwsMismatch`）、`typ` が `dc+sd-jwt` に合わなければ `TypMismatch`、合えば `UnsignedSdJwt::attach` に任せる。比べ方は `komainu-jose` の `typ_matches`（`crates/jose/src/jws.rs`、非公開）と同じ: 両方から大文字小文字を無視して `application/` の接頭辞を取り、ASCII の大文字小文字を無視して比べる。`vc.rs` に同じ処理の関数を書く（`komainu-jose` の公開 API は増やさない）。
- セッターはすべて後勝ち（2 回目の呼び出しで上書き）。
- `vct` などを `disclosable` に渡したときの `CriticalClaim` の表示は既存のまま（「(RFC 9901 section 9.7)」）。`CriticalClaim` の rustdoc に、SD-JWT VC の `vc` モジュールでは draft-28 §2.2.2.3 の名前も対象になることを足す。
- `SdJwtVcBuilder` の `Debug` は `vct`、Pointer、デコイ、セットされたクレームの名前の一覧、`holder_key` の有無だけを出す。`UnsignedSdJwtVc` の `Debug` は Disclosure の数だけを出す。

#### エラー

| 状況 | 返すもの | 呼び出し側の扱い |
|---|---|---|
| claims に VC のクレーム名がある | `SdJwtError::VcClaimConflict { name }` | セッターで渡すよう直す（プログラムの誤り） |
| VC のクレームの値が不正 | `InvalidVcClaim { name }` | 入力の誤り。発行しない |
| 選択的開示にしてはいけないクレームを指定した | `CriticalClaim { name }` | プログラムの誤り |
| 鍵と証明書が合わない | `Jose(JoseError::CertificateKeyMismatch)` | 設定の誤り |
| 付け戻した JWS の `typ` が違う | `TypMismatch` | 署名側の誤り。`sign_jws` に `Some("dc+sd-jwt")` を渡す |
| その他 | `SdJwtBuilder`／`UnsignedSdJwt` と同じ | 同じ |

#### 設定

該当なし。

#### 受け入れ条件

- F-1〜F-10 の受け入れ条件。テストは `crates/sd-jwt/tests/vc.rs` に置き、名前を `f1_…`〜`f10_…` で始める（チェックリストから参照する）。
- F-8、F-9 のテストは、`jws::verify` でヘッダーとペイロードを確かめる。`x5c` の証明書は `crates/sd-jwt/tests/fixtures/x5c/` に §5.1 のものから必要なもの（ES256 の鍵と証明書、別の鍵の証明書）を写して使う（crate の外のファイルを参照しない）。
- N-1: `subject("secret-sub")` と claims `{"x":"secret-x"}`、`status({"secret":"secret-status"})` の builder と、その `build` の結果の `Debug` に `secret-` を含む文字列が出ない。

#### 実装メモ

- `time` を `crates/sd-jwt/Cargo.toml` の依存に足す（`time.workspace = true`）。`crates/jose/Cargo.toml` と同じく、`crates/sd-jwt/Cargo.toml` の `[package]` に `exclude = ["tests/fixtures/"]` を足す。
- README（英語）に「SD-JWT VC」の節を足す: doctest として動く例（`vct`、`issuer`、`expires_at`、`holder_key`、`disclosable`、`kid` 付きの鍵で `sign`。Issuer Metadata で鍵を公開する場合の形）と、`x5c` を使う場合の説明（`iss` を入れずに `sign_with_x5c` を呼ぶコード片。証明書のファイルが要るので ```` ```rust,ignore ```` にし、動く例は `crates/sd-jwt/tests/vc.rs` の F-9 のテストとする）、準拠する版が draft-28 であること、`status` と Type Metadata は呼び出し側が作ること。「What it does not do」から SD-JWT VC を外し、Token Status List と Type Metadata を残す。`lib.rs` の crate の説明を README から読んでいるので、README の例は doctest になる。

### 5.3 `komainu-vci` の JWT VC Issuer Metadata

- 責務: JWT VC Issuer Metadata を作り、well-known の場所で返す。鍵の中身や VC の `iss` との一致は扱わない。
- 配置: `crates/vci/src/jwt_vc_issuer.rs`（新規）、`crates/vci/src/error.rs`、`crates/vci/src/metadata.rs`（共有する関数の可視性）、`crates/vci/src/lib.rs`、`crates/vci/Cargo.toml`、`crates/vci/README.md`
- 関連要件: F-13〜F-15

#### 公開インターフェース

§4.4 のとおり。

#### 振る舞い

- `with_jwks_uri`: `issuer` を `parse_identifier` とスキームが `https` であることで確かめ（だめなら `InvalidIssuer`）、`jwks_uri` をスキームが `https`、フラグメントなし、ユーザー情報なしで確かめる（だめなら `InvalidJwksUri`）。
- `with_jwks`: `issuer` を同じく確かめ、`jwks.keys()` が空なら `EmptyJwks`。
- `well_known_path`: `issuer` のパスが `/` なら `/.well-known/jwt-vc-issuer`、それ以外はパスの末尾の `/` を 1 つ取って `/.well-known/jwt-vc-issuer` の後ろにつなぐ。
- `router`: 既存の `CredentialIssuerMetadata::router` と同じ作り（`GET` と `HEAD`、同じ応答ヘッダー）。

#### エラー

| 状況 | 返すもの | 呼び出し側の扱い |
|---|---|---|
| `issuer` が不正 | `IssuerMetadataError::InvalidIssuer` | 設定の誤りとして起動時に止める |
| `jwks_uri` が不正 | `InvalidJwksUri` | 同上 |
| 鍵が 0 個 | `EmptyJwks` | 同上 |

#### 設定

該当なし。

#### 受け入れ条件

- F-13〜F-15 の受け入れ条件。テストは `crates/vci/tests/jwt_vc_issuer.rs` に置き、`router` は `tower::ServiceExt::oneshot` で確かめる（`crates/vci/tests/metadata.rs` と同じやり方）。
- `issuer` に `https://issuer.example/a/../b`、`https://issuer.example?x=1`、`http://issuer.example`、`http://localhost:8080`（http はループバックでも拒む）を渡すと `InvalidIssuer`。

#### 実装メモ

- `komainu-jose` を `crates/vci/Cargo.toml` の依存に足す（`komainu-jose.workspace = true`）。CHANGELOG の `komainu-vci` の項目の「The crate depends on no other komainu crate.」を直す。
- README（英語）に JWT VC Issuer Metadata の節と例を足す。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
  T2 --> T3
  T3 --> T4
```

### T1. `komainu-jose` に `x5c` を足す

- 依存: なし
- 対象: `crates/jose/src/x5c.rs`（新規）、`crates/jose/src/jws.rs`、`crates/jose/src/jwt.rs`（ヘッダーの書き方が `jws.rs` と共通でない場合）、`crates/jose/src/error.rs`、`crates/jose/src/lib.rs`、`crates/jose/Cargo.toml`、`Cargo.toml`（`[workspace.dependencies]`）、`Cargo.lock`、`crates/jose/tests/fixtures/x5c/`（新規）、`crates/jose/README.md`、`CHANGELOG.md`
- 内容: §4.1、§5.1。F-9（jose の部分）、F-11、F-12、N-2、N-3。README に `x5c` を書けること、証明書チェーンを検証しないこと、`x5c` 付きのトークンを検証するときは `max_token_len` を広げることを足す。`crates/jose/Cargo.toml` の `exclude` に `tests/fixtures/` が入っていることを確かめる。CHANGELOG の `[Unreleased]` の `Added` に `CertificateChain` と `SignOptions::x5c` を書く。
- 完了条件: §5.1 の受け入れ条件のテストと既存のテストが通る。`cargo tree -p komainu-jose -d` に `der`／`spki` の重複がない。
- 検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run -p komainu-jose`（なければ `cargo test -p komainu-jose`）、`cargo test --doc -p komainu-jose`

### T2. `komainu-sd-jwt` に `vc` モジュールを足す

- 依存: T1
- 対象: `crates/sd-jwt/src/vc.rs`（新規）、`crates/sd-jwt/src/builder.rs`、`crates/sd-jwt/src/error.rs`、`crates/sd-jwt/src/lib.rs`、`crates/sd-jwt/Cargo.toml`、`Cargo.lock`、`crates/sd-jwt/tests/vc.rs`（新規）、`crates/sd-jwt/tests/fixtures/x5c/`（新規）、`crates/sd-jwt/README.md`、`CHANGELOG.md`
- 内容: §4.2、§4.3、§5.2。F-1〜F-10、N-1、N-2、N-4。CHANGELOG に SD-JWT VC の発行（draft-28）を書く。
- 完了条件: §5.2 の受け入れ条件のテストと、既存の `crates/sd-jwt/tests/issuance.rs` が変更なしで通る。README の例が doctest として動く。
- 検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run -p komainu-sd-jwt`、`cargo test --doc -p komainu-sd-jwt`

### T3. `komainu-vci` に JWT VC Issuer Metadata を足す

- 依存: T2（`CHANGELOG.md` と `Cargo.lock` の競合を避けるため直列に進める。API としては T1 も含めて既存の `JwkSet` だけを使う）
- 対象: `crates/vci/src/jwt_vc_issuer.rs`（新規）、`crates/vci/src/error.rs`、`crates/vci/src/metadata.rs`、`crates/vci/src/lib.rs`、`crates/vci/Cargo.toml`、`Cargo.lock`、`crates/vci/tests/jwt_vc_issuer.rs`（新規）、`crates/vci/README.md`、`CHANGELOG.md`
- 内容: §4.4、§5.3。F-13〜F-15。CHANGELOG に `JwtVcIssuerMetadata` を書き、`komainu-vci` の依存の記述を直す。
- 完了条件: §5.3 の受け入れ条件のテストと既存の `crates/vci/tests/metadata.rs` が通る。
- 検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run -p komainu-vci`、`cargo test --doc -p komainu-vci`

### T4. チェックリスト、サイト、文書

- 依存: T2、T3
- 対象: `docs/security/sd-jwt-vc.md`（新規）、`docs/security/rfc9901.md`、`site/src/data/specs.ts`、`site/src/i18n/doc-headings.ts`、`docs/security/README.md`（チェックリストの一覧表）、`README.md`（対応仕様の一覧と crate の表の `komainu-sd-jwt`、`komainu-vci` の行）、`docs/design/README.md`（ロードマップの表の M2 の行に SD-JWT VC を足す）、本設計書（状態を「実装済み」に）
- 内容: §4.5、§4.6。チェックリストの各行の `Notes` には、T1〜T3 で書いたコードとテストの名前を書く。
- 完了条件: チェックリストのすべての行に `Status` と `Notes` がある。サイトのビルドとリンクの検査が通る。
- 検証: `cd site && npm ci && npm run build && npm run check:links`、`cargo test --doc --workspace --features pg-tests`

## 7. 未決事項

なし。
