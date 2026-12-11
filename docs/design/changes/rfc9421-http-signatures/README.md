# HTTP Message Signatures（RFC 9421）のリソースサーバー向けヘルパー 設計書

- 状態: レビュー済み
- 最終更新: 2026-12-11
- 関連: [#41](https://github.com/ryoshrimp/komainu/issues/41)（FAPI 2.0 Message Signing）、[RFC 9421](https://www.rfc-editor.org/rfc/rfc9421)、[RFC 9530](https://www.rfc-editor.org/rfc/rfc9530)（Digest Fields）、[RFC 9651](https://www.rfc-editor.org/rfc/rfc9651)（Structured Field Values）、[FAPI 2.0 Http Signatures（2026-06 のドラフト）](https://openid.bitbucket.io/fapi/fapi-2_0-http-signatures.html)、[RFC 9728](https://www.rfc-editor.org/rfc/rfc9728)、[リソースサーバーの設計](../../resource-server/README.md)、[RFC 9449 の準拠表](../../../security/rfc9449.md)、[RFC 9728 の準拠表](../../../security/rfc9728.md)

## 1. 概要

`komainu-resource-server` に feature `http-signatures` を足し、RFC 9421 の HTTP Message Signatures を扱うモジュール `http_signatures` を置く。リクエストの署名の検証（`RequestVerifier`）、応答の署名の作成（`ResponseSigner`）、RFC 9530 の `Content-Digest` の作成と照合、両方を axum に組み込む層（`HttpSignatureLayer`）を提供する。アルゴリズムは `ecdsa-p256-sha256` だけにする。検証は RFC 9421 の汎用の規則に、FAPI 2.0 Http Signatures（ドラフト）の必須項目を強制するプロファイル（`RequestPolicy::fapi2`、`ResponseSigner::fapi2`）を重ねる。クライアントの検証鍵は `ClientKeyResolver` trait で引き、静的な実装と、クライアントごとの `jwks_uri` を取得してキャッシュする実装を同梱する。応答の署名鍵は、RFC 9728 の PRM の `jwks_uri` と JWKS の配信で公開できるようにする。

## 2. 要件

### 2.1 利用者と目的

- FAPI 2.0 の否認防止（リソースへのリクエストと応答の署名）を必要とする、komainu を AS に使うリソースサーバーの開発者。
- FAPI でなくても、RFC 9421 でリクエストの送り手と改ざんの有無を確かめたい、または応答に署名したいリソースサーバーの開発者。
- テストやクライアントの実装で、RFC 9421 の署名付きリクエストを作りたい開発者（`RequestSigner`）。

### 2.2 スコープ

- やること
  - feature `http-signatures` とモジュール `komainu_resource_server::http_signatures`（§4.1）。
  - 署名ベースの組み立て（RFC 9421 §2、§2.5）。対応するコンポーネントは §5.1 の表のとおり。
  - `Signature-Input` と `Signature` の解析と作成（RFC 9421 §4）。Structured Field は `sfv` クレートで扱う。
  - `Content-Digest`（RFC 9530 §2）の作成と照合。`sha-256` だけ。
  - リクエストの検証 `RequestVerifier` と、その規則 `RequestPolicy`（汎用と FAPI）（§5.2）。
  - 検証鍵の解決: `ClientKeyResolver` trait、`StaticClientKeys`、`JwksUriClientKeys`（§5.3）。
  - `nonce` の一度きりの確認: `SignatureNonceCache` trait と `InMemorySignatureNonceCache`（§5.2）。
  - 応答の署名 `ResponseSigner`（汎用と FAPI）と、リクエストの署名 `RequestSigner`（§5.4）。
  - axum・tower の層 `HttpSignatureLayer` と `HttpSignatureConfig`（§5.5）。
  - PRM の `jwks_uri`（`ProtectedResourceMetadata::with_jwks_uri`）と JWKS を配信する `jwks_router`（§5.6）。
  - 準拠表 `docs/security/rfc9421.md` の新設と、関係する文書・サイトの更新（§5.7）。
- やらないこと
  - `ecdsa-p256-sha256` 以外のアルゴリズム（`rsa-pss-sha512`、`rsa-v1_5-sha256`、`hmac-sha256`、`ecdsa-p384-sha384`、`ed25519`）。
  - `@query-param` コンポーネントと、コンポーネントのパラメータ `tr`（トレーラー）。どちらも署名に入っていれば `UnsupportedComponent` で拒む。
  - `Accept-Signature`（RFC 9421 §5）による署名の要求と交渉。
  - `Content-Digest` の `sha-256` 以外のアルゴリズム（`sha-512` など）、`Repr-Digest`、`Want-Content-Digest`、`Want-Repr-Digest`。
  - 応答の署名の検証（クライアント側の処理）。
  - 署名値そのものを記録して、`nonce` なしの再送を防ぐこと。`created` の窓と、任意の `nonce` の確認だけを行う。
  - 検証失敗の応答や、層自身が作る応答（401、413、500、503）への署名。
  - PRM の `resource_signing_alg_values_supported`（RFC 9728 §2。JWS の `alg` のメンバーで、HTTP Message Signatures には当たらない）。
  - AS と同じプロセスで、`ClientRepository` から鍵を引く実装（`komainu-http` 側）。
  - ファサード crate `komainu` からの再エクスポート（`jwt`・`introspection` と同じく、別プロセスの RS が AS 一式に依存しなくて済むようにする）。
  - `fapi_resource_server` の example への組み込みと、OpenID Foundation の適合テスト（#41 の別の項目）。
  - 領域の設計書（`docs/design/resource-server/README.md`）への転記。マイルストーンの区切りで行う。
  - #41 のチェックボックスの更新と Issue のクローズ。

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 署名ベースを RFC 9421 のとおりに組み立てる | RFC 9421 Appendix B.2.4 の応答と `test-key-ecc-p256` で、署名ベースが付録の文字列とバイト単位で一致し、付録の署名が検証に通る |
| F-2 | 署名付きリクエストを検証する | `RequestSigner` で ES256 の鍵（kid `k1`）で署名したリクエストを、同じ鍵の `StaticClientKeys` を持つ `RequestVerifier` が受け、`VerifiedSignature` の `label`・`keyid`・`created`・`components` が署名の値になる |
| F-3 | 不正な署名を拒む | §5.2 の「検証の順序」の各条件に違反すると、表の `SignatureError` になる |
| F-4 | FAPI の必須項目を強制する | `RequestPolicy::fapi2()` で、`tag` が `fapi-2-request` でない、`@method`・`@target-uri`・`authorization` のどれかが署名にない、`DPoP` ヘッダーがあるのに `dpop` が署名にない、本文があるのに `content-digest` が署名にない、のどれでも拒む |
| F-5 | `Content-Digest` を照合する | `Content-Digest` ヘッダーの `sha-256` が本文の SHA-256 と違うと `DigestMismatch`。`sha-256` のメンバーがなく、`content-digest` が署名に含まれていると `UnsupportedDigest`（含まれていなければ無視する） |
| F-6 | クライアントの鍵を引く | `StaticClientKeys` は登録した client_id の鍵だけを返す。`JwksUriClientKeys` は client_id から引いた `jwks_uri` を取得してキャッシュし、未知の `keyid` では 1 回だけ取り直す（`min_refetch_interval` の間は取り直さない） |
| F-7 | `nonce` の再送を拒む | `SignatureNonceCache` を設定したとき、同じ client_id と `nonce` の 2 回目のリクエストは `Replay`。`nonce` のない署名は確認しない |
| F-8 | 応答に署名する | `ResponseSigner` は応答に `Content-Digest`（本文があるとき）、`Signature-Input`、`Signature` を付け、§5.4 の順でコンポーネントとパラメータを並べる。リクエストが署名されていれば、その署名のコンポーネントをすべて `req` で含める。FAPI のプロファイルでは、リクエストの `signature` と `signature-input` も `req` で含める |
| F-9 | 層として組み込める | `BearerLayer` の内側に置いた `HttpSignatureLayer` が、検証に失敗したリクエストを 401 で拒み、成功したリクエストのハンドラーに `VerifiedSignature` を渡し、ハンドラーの応答に署名する |
| F-10 | 応答の鍵を公開できる | `ProtectedResourceMetadata::with_jwks_uri` で PRM に `jwks_uri` が出る。`jwks_router` が、その URL のパスで `ResponseSigner` の公開鍵の JWK Set を返す |
| F-11 | 文書が実装に合う | §5.7 の更新がされ、リンクチェックとサイトのビルドが通る |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 互換性 | feature `http-signatures` を有効にしない利用者には、API と振る舞いの変化がない。PRM の `jwks_uri` は設定しない限り出ない | 既存のテストがそのまま通る。`cargo check -p komainu-resource-server --no-default-features` が通る |
| N-2 | メモリ | 層が本文を読む上限は `HttpSignatureConfig::with_max_body_bytes`（既定 1 MiB）。超えるリクエストは 413、超える応答は 500 で、上限を超えて読まない | §5.5 の受け入れ条件のテスト |
| N-3 | 秘密 | `Debug` と `tracing` に署名鍵、署名値、`Authorization`・`DPoP` の値を出さない | `Debug` の単体テスト。レビュー |
| N-4 | 検査 | CLAUDE.md の確認がすべて通る | `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run --workspace --features pg-tests`、`cargo test --doc --workspace --features pg-tests` |
| N-5 | 文書 | リンクとサイト | `python3 -I scripts/check_md_links.py docs/security/*.md README.md CHANGELOG.md`、`cd site && npm ci && npm run build && npm run check:links` |

### 2.5 前提と制約

- 規約は CLAUDE.md と `docs/security/README.md` に従う。準拠表、README、CHANGELOG は英語。rustdoc は既存の `komainu-resource-server` と同じく英語。
- `#![deny(missing_docs)]` なので、公開する項目にはすべて doc コメントを書く。
- `komainu-jose` の `SigningKey::sign_message` と `VerifyingKey::verify_message` は、ES256 で RFC 9421 §3.3.4 と同じ 64 バイトの `r || s` を扱う。新しい暗号の実装は書かない。
- `JwkSet::from_json` は `use` が `sig` 以外の鍵、P-256 以外の EC 鍵、未知の `alg` の鍵を読み飛ばす。
- FAPI 2.0 Http Signatures はドラフトで、版番号がない。準拠表には読んだ日付（2026-12-11）と URL を書く。FAPI 2.0 Message Signing Final（2025-09）には HTTP 署名の章がない。
- 時刻は既存の `Clock` trait から読む（既定 `SystemClock`）。

## 3. 全体構成

| コンポーネント | 責務 | 配置 | 詳細 |
|---|---|---|---|
| 署名の中核 | コンポーネントの識別子、署名ベース、`Signature-Input`・`Signature` の解析と作成、`Content-Digest`、エラー | `crates/resource-server/src/http_signatures/{mod,component,base,fields,digest,error}.rs` | §5.1 |
| リクエストの検証 | `RequestPolicy`、`RequestVerifier`、`VerifiedSignature`、`SignatureNonceCache` | `http_signatures/{policy,verify,nonce}.rs` | §5.2 |
| 鍵の解決 | `ClientKeyResolver`、`KeyLookup`、`StaticClientKeys`、`JwksUriClientKeys` | `http_signatures/keys.rs`、`http_signatures/jwks_uri.rs` | §5.3 |
| 署名の作成 | `ResponseSigner`、`RequestSigner` | `http_signatures/sign.rs` | §5.4 |
| 層 | `HttpSignatureConfig`、`HttpSignatureLayer`、`HttpSignatureService` | `http_signatures/layer.rs` | §5.5 |
| 応答の鍵の公開 | PRM の `jwks_uri`、`jwks_router` | `crates/resource-server/src/metadata.rs`、`http_signatures/jwks_router.rs` | §5.6 |
| 文書 | 準拠表など | `docs/`、`README.md`、`CHANGELOG.md`、`crates/resource-server/README.md`、`site/` | §5.7 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| Structured Field Values | `sfv = "0.16"`（ワークスペースの依存に足す。0.16.1 で確認） | RFC 9651 の Dictionary、Inner List、パラメータ、Byte Sequence の解析と正規の直列化がそろっている。署名ベースの `@signature-params` と `sf` パラメータには正規の直列化が要る | 必要な部分だけを自前で書く（依存は増えないが、解析と直列化のテストを全部書くことになる） |
| ダイジェスト | `sha2`（既存のワークスペースの依存） | 既存 | — |
| base64 | 使わない | `Content-Digest`、`Signature`、`bs` の Byte Sequence の符号化は sfv が行う | `base64` クレート |
| 鍵の取得 | `reqwest`（既存、feature `jwt` と同じ）と private モジュール `remote::http` | `JwtVerifier` と同じ HTTP クライアントの作法（リダイレクトしない、タイムアウト、User-Agent、本文の上限）を使う | — |

`Cargo.toml`（`crates/resource-server`）:

```toml
[features]
http-signatures = ["dep:komainu-jose", "dep:reqwest", "dep:sfv", "dep:sha2"]

[dependencies]
sfv = { workspace = true, optional = true }
sha2 = { workspace = true, optional = true }
```

ルートの `Cargo.toml` の `[workspace.dependencies]` に `sfv = "0.16"` を足す。

`lib.rs` の `mod remote;` の cfg を `#[cfg(any(feature = "jwt", feature = "introspection", feature = "http-signatures"))]` にする（`JwksUriClientKeys` が `remote::http` を使う）。`remote/mod.rs` の `mod discovery;` と、その `pub(crate) use` には `#[cfg(any(feature = "jwt", feature = "introspection"))]` を付ける（`discovery` は `jwt`・`introspection` だけで有効な `server_url` を使うので、付けないと `--features http-signatures` だけでコンパイルエラーになる）。`remote::http` の項目が使われずに `dead_code` の警告になるなら、警告の出る項目だけに cfg を付けて消す。

使う sfv の API（0.16.1）:

- 解析: `sfv::Parser::new(bytes).parse::<sfv::Dictionary>()`（`Dictionary` は `IndexMap<Key, ListEntry>`）。`ListEntry::Item`・`ListEntry::InnerList`、`Item { bare_item, params }`、`InnerList { items, params }`、`Parameters` は `IndexMap<Key, BareItem>`。
- Inner List 1 つ（`@signature-params` の値）とメンバーの値（`key` の値）の正規の直列化: `sfv::ListSerializer::new()` に `members(std::iter::once(&entry))` で 1 要素だけを入れ、`finish()` する（1 要素の List の直列化は、その要素の直列化と同じ）。
- Dictionary の直列化（`Signature-Input`・`Signature`・`Content-Digest` の作成、`sf` の値）: `sfv::DictSerializer::new().members(..)`、`finish()`。
- ラベルとパラメータ名の検査: `sfv::KeyRef::from_str`（`Result<&KeyRef, sfv::Error>`）。
- `ListSerializer::members` と `DictSerializer::members` は `&ListEntry`（Dictionary は `(&KeyRef, &ListEntry)` の組）の iterator を取る。`finish()` は `Option<String>` を返し、`None` になるのは要素が 0 個のときだけなので、1 要素以上を入れた後は `expect` でよい。
- Integer の範囲（±999 999 999 999 999）を超える `created` などは解析の失敗で、`Malformed("signature-input")` になる。

T1 の最初に、この 3 つ（Inner List の直列化、メンバーの値の直列化、Key の検査）が上のとおりにできることを確かめるテストを書く。

### 3.2 主要な流れ

```mermaid
sequenceDiagram
  participant C as クライアント
  participant B as BearerLayer
  participant H as HttpSignatureLayer
  participant V as RequestVerifier
  participant K as ClientKeyResolver
  participant A as ハンドラー
  participant S as ResponseSigner
  C->>B: リクエスト（Authorization、DPoP、Signature-Input、Signature、Content-Digest）
  B->>B: トークンの検証、DPoP（今までどおり）
  B->>H: Authenticated を extension に入れて渡す
  H->>H: 本文を上限まで読む
  H->>V: client_id、RequestView（origin + パス）、本文
  V->>V: 解析、署名の選択、パラメータ、必須コンポーネント、時刻、alg、Content-Digest
  V->>K: keys(client_id, Cached)（未知の keyid なら Refresh で 1 回）
  V->>V: 署名ベース、署名の検証、nonce
  V-->>H: VerifiedSignature
  H->>A: VerifiedSignature を extension に入れ、本文を戻して渡す
  A-->>H: 応答
  H->>S: リクエストの写し、VerifiedSignature、応答の状態・ヘッダー・本文
  S-->>H: Content-Digest、Signature-Input、Signature を付ける
  H-->>B: 署名した応答
  B-->>C: 応答
```

## 4. コンポーネント間の契約

### 4.1 公開する項目

`lib.rs` に次を足す。モジュールの中の公開項目はすべて `http_signatures::` の下に置き、ルートには再エクスポートしない（`jwt`・`introspection` と同じ）。

```rust
#[cfg(feature = "http-signatures")]
pub mod http_signatures;
```

`http_signatures` が公開する項目（シグネチャは §5 の各節）:

| 項目 | 種類 | 節 |
|---|---|---|
| `SignatureAlgorithm` | enum | §5.1 |
| `ComponentId` | struct | §5.1 |
| `RequestView` | struct | §5.1 |
| `SignatureError`、`SigningError`、`ConfigError` | enum | §5.1 |
| `content_digest`、`verify_content_digest` | fn | §5.1 |
| `RequestPolicy` | struct | §5.2 |
| `RequestVerifier` | struct | §5.2 |
| `VerifiedSignature` | struct | §5.2 |
| `SignatureNonceCache`、`InMemorySignatureNonceCache` | trait、struct | §5.2 |
| `ClientKeyResolver`、`KeyLookup`、`StaticClientKeys` | trait、enum、struct | §5.3 |
| `JwksUriClientKeys`、`JwksUriClientKeysBuilder` | struct | §5.3 |
| `ResponseSigner`、`RequestSigner` | struct | §5.4 |
| `HttpSignatureConfig`、`HttpSignatureLayer`、`HttpSignatureService` | struct | §5.5 |
| `jwks_router` | fn | §5.6 |
| `FAPI2_REQUEST_TAG`（`"fapi-2-request"`）、`FAPI2_RESPONSE_TAG`（`"fapi-2-response"`）、`DEFAULT_LABEL`（`"sig1"`） | const `&str` | §5.2、§5.4 |

利用者が `komainu-jose` を直接の依存にしなくて済むよう、`http_signatures` で `pub use komainu_jose::{JwkSet, Kid, SigningKey, VerifyingKey};` とする（`jwt` の `pub use komainu_jose::{Algorithm, JwkSet}` と同じ作法）。

`ProtectedResourceMetadata` には、feature に関係なく `with_jwks_uri` と `jwks_uri` を足す（§5.6）。

### 4.2 層と BearerLayer の取り決め

- `HttpSignatureLayer` は `BearerLayer` の**内側**に置く（axum では `.layer(HttpSignatureLayer::new(..)).layer(BearerLayer::new(..))` の順。後に足した層が外側になる）。
- 検証を設定した `HttpSignatureLayer` は、リクエストの extension の `Authenticated`（`BearerLayer` が入れる）から `token().client_id` と `scheme()` を読む。`Authenticated` がなければ 500（本文なし）で、`tracing::error!` に `"HttpSignatureLayer used without BearerLayer"` を出す。
- 検証に失敗したときの 401 は、`Authenticated` の challenge で `WWW-Authenticate` を付ける（RFC 9110 §15.5.2 は 401 に challenge を求める）。`BearerError::Missing` と同じく `error` 属性を付けない（トークンは有効なので `invalid_token` にしない）。scheme は `Authenticated::scheme()` に従う。このために `Authenticated` に crate 内だけの `pub(crate) fn challenge(&self) -> &Challenge` を足し、401 は `challenge.response_for(&BearerError::Missing, authenticated.scheme())` で作る（`WWW-Authenticate` と `Cache-Control: no-store` が付き、本文は空）。
- 検証に成功したら、`VerifiedSignature` をリクエストの extension に入れる。ハンドラーは `Extension<VerifiedSignature>` で読める。

### 4.3 エラーと応答の一覧（層）

| 場面 | 原因 | 応答 |
|---|---|---|
| リクエスト | `Authenticated` がない（層の順序の誤り） | 500、本文なし、`Cache-Control: no-store` |
| リクエスト | `Content-Length` が上限を超える、または読んだ本文が上限を超える | 413、本文なし、challenge なし |
| リクエスト | 本文が読めない | 400、本文なし |
| リクエスト | `SignatureError::Unavailable`（鍵の取得、nonce のキャッシュの失敗） | 503、本文なし、`tracing::warn!` に原因 |
| リクエスト | ほかの `SignatureError` | 401、本文なし、§4.2 の `WWW-Authenticate`、`Cache-Control: no-store`。`tracing::debug!` に `SignatureError` の `Display`（ヘッダーの値や署名値は含めない） |
| 応答 | 応答の本文が上限を超える、本文が読めない、`SigningError` | 500、本文なし、`tracing::error!` に原因。ハンドラーの応答は捨てる |

## 5. コンポーネント詳細

### 5.1 署名の中核

#### 公開インターフェース

```rust
/// A signature algorithm of RFC 9421 §3.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignatureAlgorithm {
    /// `ecdsa-p256-sha256` (§3.3.4): ECDSA P-256 with SHA-256, the 64-byte `r || s` form.
    EcdsaP256Sha256,
}
impl SignatureAlgorithm {
    /// `"ecdsa-p256-sha256"`.
    pub fn as_str(self) -> &'static str;
}

/// A component identifier (RFC 9421 §2): a name and its parameters, in the order they were
/// added or received.
#[derive(Debug, Clone)]
pub struct ComponentId { /* name: String, params: sfv::Parameters（順序を保つ） */ }
/// Two identifiers are equal when the names are equal and they have the same parameters with
/// the same values, in any order.
impl PartialEq for ComponentId;
impl Eq for ComponentId;
impl ComponentId {
    /// `name` is a derived component (`@method`, `@target-uri`, `@authority`, `@scheme`,
    /// `@request-target`, `@path`, `@query`, `@status`) or a field name. A field name is
    /// lower-cased.
    ///
    /// # Errors
    /// `ConfigError::InvalidComponent` for an empty name, a field name with characters outside
    /// RFC 9110 `token`, or a name starting with `@` that is not in the list above
    /// (`@query-param` included).
    pub fn new(name: &str) -> Result<Self, ConfigError>;
    /// Adds `sf` (§2.1.1). Only for a field.
    pub fn sf(self) -> Result<Self, ConfigError>;
    /// Adds `key="<member>"` (§2.1.2). Only for a field; `member` must be an sf-key.
    pub fn key(self, member: &str) -> Result<Self, ConfigError>;
    /// Adds `bs` (§2.1.3). Only for a field, not with `sf` or `key`.
    pub fn bs(self) -> Result<Self, ConfigError>;
    /// Adds `req` (§2.4).
    pub fn req(self) -> Self;
    /// The name, such as `@method` or `content-digest`.
    pub fn name(&self) -> &str;
    /// Whether it has `req`.
    pub fn is_req(&self) -> bool;
}
/// The serialized form used in `Signature-Input` and the signature base, such as
/// `"@method"` or `"signature";req;key="sig1"`. Parameters are in the order they were added
/// (`ComponentId::new("signature")?.req().key("sig1")?` gives the example) or received.
impl fmt::Display for ComponentId;

/// The parts of a request that a signature base can cover.
#[derive(Clone)]
pub struct RequestView<'a> { /* method: &'a Method, target_uri: &'a str, uri: http::Uri（parse の結果）, headers: &'a HeaderMap */ }
/// Shows the method, the target URI and the header names only (no header values).
impl fmt::Debug for RequestView<'_>;
impl<'a> RequestView<'a> {
    /// `target_uri` is the absolute `http` or `https` URI the client sent the request to
    /// (RFC 9110 §7.1), kept as given (not normalized).
    ///
    /// # Errors
    /// `SignatureError::Malformed("target uri")` unless `target_uri` parses as an absolute
    /// `http::Uri` with the scheme `http` or `https` and an authority.
    pub fn new(
        method: &'a http::Method,
        target_uri: &'a str,
        headers: &'a http::HeaderMap,
    ) -> Result<Self, SignatureError>;
}

/// `sha-256=:<base64 of SHA-256(body)>:`, the value of a `Content-Digest` header (RFC 9530).
pub fn content_digest(body: &[u8]) -> http::HeaderValue;

/// Checks every `Content-Digest` header of `headers` against `body`.
///
/// # Errors
/// `SignatureError::Malformed("content-digest")` when it is not a Dictionary of Byte
/// Sequences, `UnsupportedDigest` when no member is `sha-256`, `DigestMismatch` when the
/// `sha-256` member differs from SHA-256 of `body`. No header is `Ok(())`.
pub fn verify_content_digest(headers: &http::HeaderMap, body: &[u8]) -> Result<(), SignatureError>;
```

`http` は axum が再エクスポートする `axum::http` を使い、`http` クレートを直接の依存に足さない。

```rust
/// Why a signature was not accepted. The `Display` never contains header values or
/// signature bytes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SignatureError {
    /// No `Signature-Input` or `Signature`, or no signature that the policy can use.
    #[error("no usable signature")]
    MissingSignature,
    /// More than one signature fits the policy.
    #[error("more than one signature fits the policy")]
    AmbiguousSignature,
    /// A header or a value is not in the form RFC 9421 or RFC 9530 requires. The text names it.
    #[error("malformed {0}")]
    Malformed(&'static str),
    /// The policy requires this component (its serialized form) and the signature lacks it.
    #[error("signature does not cover {0}")]
    MissingComponent(String),
    /// The signature covers a component that is not supported (§5.1's table).
    #[error("unsupported component {0}")]
    UnsupportedComponent(String),
    /// The signature covers a component that the message does not have.
    #[error("component {0} is not in the message")]
    ComponentNotFound(String),
    /// The same component appears twice in the signature.
    #[error("component {0} is covered twice")]
    DuplicateComponent(String),
    /// `created` is missing, not an integer, or outside the window; or `expires` has passed.
    #[error("signature time is not acceptable")]
    InvalidTime,
    /// `tag` is not the one the policy requires.
    #[error("signature tag does not match")]
    TagMismatch,
    /// `alg` is not `ecdsa-p256-sha256`, or the key is not a P-256 key.
    #[error("unsupported algorithm")]
    UnsupportedAlgorithm,
    /// No key of the client matches.
    #[error("no matching key")]
    UnknownKey,
    /// The signature does not verify.
    #[error("invalid signature")]
    InvalidSignature,
    /// `Content-Digest` does not match the body.
    #[error("content digest does not match the body")]
    DigestMismatch,
    /// `Content-Digest` has no `sha-256` member.
    #[error("no supported content digest algorithm")]
    UnsupportedDigest,
    /// The `nonce` was already used.
    #[error("signature nonce was already used")]
    Replay,
    /// Resolving the key or recording the nonce failed. The text is the cause.
    #[error("signature check unavailable: {0}")]
    Unavailable(String),
}

/// Why a message could not be signed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SigningError {
    /// A component to cover is not in the message (its serialized form).
    #[error("component {0} is not in the message")]
    ComponentNotFound(String),
    /// The message already has a signature with this label.
    #[error("label {0} is already used")]
    LabelInUse(String),
    /// An existing `Signature-Input` or `Signature` header is not a Dictionary.
    #[error("malformed {0}")]
    Malformed(&'static str),
    /// The key failed to sign.
    #[error("signing failed")]
    Signing,
}

/// An invalid setting.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// A component identifier is not acceptable. The text says why.
    #[error("invalid component: {0}")]
    InvalidComponent(&'static str),
    /// A label is not an sf-key (RFC 9651 §3.2: `lcalpha` or `*`, then `lcalpha`, digits, `_`, `-`, `.`, `*`).
    #[error("invalid label")]
    InvalidLabel,
    /// A tag is empty or has characters outside visible ASCII and space.
    #[error("invalid tag")]
    InvalidTag,
    /// The signing key is not an ES256 key.
    #[error("the signing key must be an ES256 key")]
    UnsupportedKey,
    /// The signing key has no `kid` (it becomes `keyid`).
    #[error("the signing key must have a kid")]
    MissingKid,
    /// A duration or a size is out of range. The text names the setting.
    #[error("{0} is out of range")]
    OutOfRange(&'static str),
    /// An origin or a URL is not acceptable. The text says why.
    #[error("invalid url: {0}")]
    InvalidUrl(&'static str),
}
```

#### 対応するコンポーネント

| 識別子 | 値（RFC 9421） | リクエスト | 応答（`req` なし） | 応答（`req` 付き） |
|---|---|---|---|---|
| `@method` | §2.2.1。メソッドをそのまま（大文字小文字を変えない） | ○ | ✕ `UnsupportedComponent` | ○（リクエストの値） |
| `@target-uri` | §2.2.2。`RequestView` の target URI の文字列 | ○ | ✕ | ○ |
| `@authority` | §2.2.3。authority を小文字にし、scheme の既定のポート（http 80、https 443）は除く | ○ | ✕ | ○ |
| `@scheme` | §2.2.4。小文字 | ○ | ✕ | ○ |
| `@request-target` | §2.2.5。path と、あれば `?` と query（origin-form） | ○ | ✕ | ○ |
| `@path` | §2.2.6。path。空なら `/` | ○ | ✕ | ○ |
| `@query` | §2.2.7。`?` と query。query がなければ `?` | ○ | ✕ | ○ |
| `@status` | §2.2.9。3 桁の数字 | ✕ `UnsupportedComponent` | ○ | ✕ |
| `@query-param` | §2.2.8 | ✕ `UnsupportedComponent` | ✕ | ✕ |
| その他の `@` で始まる名前 | — | ✕ `UnsupportedComponent` | ✕ | ✕ |
| フィールド（パラメータなし） | §2.1。同名のヘッダーの値をそれぞれ前後の SP・HTAB を除いて `, ` でつなぐ | ○ | ○ | ○ |
| フィールド `;sf` | §2.1.1。下の表の型で解析し、正規に直列化し直す | ○ | ○ | ○ |
| フィールド `;key="m"` | §2.1.2。Dictionary として解析し、メンバー `m` の値（パラメータ付き）を直列化 | ○ | ○ | ○ |
| フィールド `;bs` | §2.1.3。各値を Byte Sequence（`:base64:`）にし `, ` でつなぐ | ○ | ○ | ○ |
| `;tr` | §2.1.4 | ✕ `UnsupportedComponent` | ✕ | ✕ |

- `req` はリクエストの署名では使えない（`UnsupportedComponent`）。`@method` などの派生コンポーネントに `sf`・`key`・`bs` が付いていれば `UnsupportedComponent`。
- `sf` と `key` で使う型の表: `content-digest`、`repr-digest`、`signature`、`signature-input`、`accept-signature` は Dictionary。それ以外のフィールドに `sf` か `key` があると `UnsupportedComponent`。Dictionary として解析できなければ `Malformed("structured field")`、`key` のメンバーがなければ `ComponentNotFound`。
- ヘッダーの値が可視 ASCII と SP・HTAB 以外を含む（`HeaderValue::to_str` が失敗する）と `Malformed("field value")`。
- フィールドの値（パラメータなしと `bs`）は、各ヘッダーの値の前後の SP・HTAB を除いてから使う。`bs` は除いた後のバイト列を Byte Sequence にする（RFC 9421 §2.1.3）。
- 署名ベースの各行は `<ComponentId の Display>: <値>` と LF。最後の行は `"@signature-params": <Signature-Input のそのラベルの Inner List を sfv で正規に直列化した文字列>` で、LF を付けない（§2.5）。値が LF を含むことはない（`HeaderValue` が許さない）。
- 受け取った `Signature-Input` の識別子の扱い（検証の行 5）: 名前が大文字を含めば `Malformed("component")`（RFC 9421 §2.1 は小文字を求める。小文字にして照合しない）。`@` で始まり上の表にない名前と `@query-param` は `UnsupportedComponent`。パラメータ `sf`・`key`・`bs`・`req`・`tr` 以外は `Malformed("component")`。`key` の値は String、`sf`・`bs`・`req`・`tr` の値は Boolean の true（`;req` の形）だけを認め、ほか（`;req=?0`、`;key=tok` など）は `Malformed("component")`。`ComponentId::new` とは別の、crate 内の構築関数で作る。

#### 署名ベースを作る関数（crate 内）

検証と作成と、テストで共有する。`base.rs` に置く。

```rust
pub(crate) enum MessageView<'a> {
    Request(RequestView<'a>),
    /// `request` is needed only for components with `req`.
    Response { status: StatusCode, headers: &'a HeaderMap, request: Option<RequestView<'a>> },
}

/// Why a signature base could not be built. Mapped to `SignatureError` by the verifier and to
/// `SigningError` by the signers.
pub(crate) enum BaseError {
    Unsupported(String),  // → SignatureError::UnsupportedComponent / SigningError::Signing
    NotFound(String),     // → SignatureError::ComponentNotFound / SigningError::ComponentNotFound
    Malformed(&'static str), // → SignatureError::Malformed / SigningError::Malformed
}

/// The signature base (RFC 9421 §2.5) of `message` for `components`; `params` is the Inner
/// List of the label in `Signature-Input` (its items are the components, its parameters the
/// signature parameters).
pub(crate) fn signature_base(
    message: &MessageView<'_>,
    components: &[ComponentId],
    params: &sfv::InnerList,
) -> Result<String, BaseError>;
```

`req` のコンポーネントで `request` が `None` なら `NotFound`。署名を作る側は固定の並び（§5.4）だけを使うので `Unsupported` は起きないはずで、起きたら `SigningError::Signing` に写す（`debug_assert!` も置く）。`NotFound` は `SigningError::ComponentNotFound`（たとえば `ResponseSigner` に渡した `VerifiedSignature` のラベルが、リクエストのヘッダーにない場合）。

#### 受け入れ条件

- RFC 9421 Appendix B.2.4（`ecdsa-p256-sha256` の応答）の署名ベースが、付録の文字列とバイト単位で一致し、付録の `test-key-ecc-p256` の公開鍵で付録の署名が検証に通る（テストは付録の値を写す。鍵は Appendix B.1.3 の公開鍵を `VerifyingKey::from_spki_pem` で読む。付録の秘密鍵は SEC1 形式なので使わない）。
- sfv の 3 つの操作（§3.1）が期待どおりに直列化する: `("@method" "@path");created=1;keyid="k"` の Inner List を解析して直列化し直すと同じ文字列、Dictionary `a=1, b=:AQ==:;p` のメンバー `b` の値は `:AQ==:;p`、`KeyRef::from_str("Sig")` は失敗。
- `X-B: \t hello \t` の `"x-b";bs` が `:aGVsbG8=:` になる。
- §2.2 の各派生コンポーネントについて、RFC 9421 の本文の例（`POST /path?param=value HTTP/1.1`、`Host: www.example.com` のリクエスト）と同じ値になる。`@authority` は `https://www.example.com:443/` から `www.example.com`、`http://www.example.com:8080/` から `www.example.com:8080` になる。`@query` は query がないと `?`、`@path` は空のパスで `/`。
- 同名のヘッダーが 2 つ（`X-A: 1`、`X-A:  2 `）あると、`"x-a": 1, 2` になる。
- `"content-digest";key="sha-256"` が、そのメンバーの値（`:...:`）になる。
- `content_digest(b"{\"hello\": \"world\"}")` が `sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:` になる（RFC 9530 の例）。
- `verify_content_digest`（公開関数。署名に含まれるかは知らないので、`sha-256` がなければ常に `UnsupportedDigest`）は、`sha-256` が一致すれば `Ok`、違えば `DigestMismatch`、`sha-512` だけなら `UnsupportedDigest`、Dictionary でなければ `Malformed`。ヘッダーがなければ `Ok`。
- `ComponentId::new("@foo")` と `ComponentId::new("")` は `InvalidComponent`。`ComponentId::new("Content-Digest")` の `name()` は `content-digest`。`ComponentId::new("@method")?.sf()` は `InvalidComponent`。

### 5.2 リクエストの検証

#### 公開インターフェース

```rust
/// `"fapi-2-request"`, the `tag` of FAPI 2.0 Http Signatures for a request.
pub const FAPI2_REQUEST_TAG: &str = "fapi-2-request";

/// What a request signature must satisfy, in addition to RFC 9421.
#[derive(Debug, Clone)]
pub struct RequestPolicy { /* label, tag, required, dpop_when_present, content_digest_with_body, created_leeway */ }
impl RequestPolicy {
    /// RFC 9421 alone: any label (one signature), no tag, no required component, a
    /// `created` within 60 seconds.
    pub fn new() -> Self;
    /// FAPI 2.0 Http Signatures §5.3.1.2: tag `fapi-2-request`; `@method`, `@target-uri` and
    /// `authorization` required; `dpop` required when the request has a `DPoP` header;
    /// `content-digest` required when the request has a body; `created` within 60 seconds.
    pub fn fapi2() -> Self;
    /// Uses only the signature with this label.
    /// # Errors
    /// `ConfigError::InvalidLabel` unless `label` is an sf-key.
    pub fn with_label(self, label: &str) -> Result<Self, ConfigError>;
    /// Requires `tag` to be this value, and picks the signature by it.
    /// # Errors
    /// `ConfigError::InvalidTag` for an empty tag or one outside visible ASCII and space.
    pub fn with_tag(self, tag: &str) -> Result<Self, ConfigError>;
    /// Requires the signature to cover `component`. Adding the same one twice keeps one.
    pub fn with_required_component(self, component: ComponentId) -> Self;
    /// Requires `dpop` to be covered when the request has a `DPoP` header.
    pub fn require_dpop_when_present(self, require: bool) -> Self;
    /// Requires `content-digest` to be covered when the request has a body.
    pub fn require_content_digest_with_body(self, require: bool) -> Self;
    /// How far `created` may be from now, either way. Default 60 seconds.
    /// # Errors
    /// `ConfigError::OutOfRange("created leeway")` unless 1 to 600 seconds, both included
    /// (compared as `Duration`, as `DpopConfig::with_iat_leeway`).
    pub fn with_created_leeway(self, leeway: std::time::Duration) -> Result<Self, ConfigError>;
}
impl Default for RequestPolicy; // new()

/// Verifies the signature of a request.
#[derive(Clone)]
pub struct RequestVerifier { /* policy, resolver, nonces: Option<..>, clock */ }
impl fmt::Debug for RequestVerifier; // policy と nonces.is_some() だけを出す
impl RequestVerifier {
    pub fn new(policy: RequestPolicy, resolver: Arc<dyn ClientKeyResolver>) -> Self;
    /// Refuses a second use of the same `(client_id, nonce)` while the signature could be
    /// accepted. A signature without `nonce` is not checked.
    pub fn with_nonce_cache(self, cache: Arc<dyn SignatureNonceCache>) -> Self;
    /// Default `SystemClock`.
    pub fn with_clock(self, clock: Arc<dyn Clock>) -> Self;
    /// The policy.
    pub fn policy(&self) -> &RequestPolicy;
    /// Verifies the request of `client_id`. `body` is the whole body (empty for none).
    pub async fn verify(
        &self,
        client_id: &str,
        request: &RequestView<'_>,
        body: &[u8],
    ) -> Result<VerifiedSignature, SignatureError>;
}

/// A signature that was verified.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifiedSignature {
    /// The label in `Signature-Input` and `Signature`.
    pub label: String,
    /// The covered components, in the order of the signature.
    pub components: Vec<ComponentId>,
    /// `created`.
    pub created: OffsetDateTime,
    /// `expires`, if present.
    pub expires: Option<OffsetDateTime>,
    /// `keyid`, if present.
    pub keyid: Option<String>,
    /// `tag`, if present.
    pub tag: Option<String>,
    /// `nonce`, if present.
    pub nonce: Option<String>,
}

/// Remembers the `nonce` of accepted request signatures.
pub trait SignatureNonceCache: Send + Sync + 'static {
    /// Records `(client_id, nonce)` until `expires_at`; `Ok(true)` when it was not recorded
    /// yet, `Ok(false)` when it was (a replay) or when `expires_at` is not in the future.
    /// `Err` makes the verification `SignatureError::Unavailable`.
    fn check_and_record<'a>(
        &'a self,
        client_id: &'a str,
        nonce: &'a str,
        expires_at: OffsetDateTime,
    ) -> BoxFuture<'a, Result<bool, Box<dyn std::error::Error + Send + Sync>>>;
}

/// A `SignatureNonceCache` in the memory of this process, with the behavior of
/// `InMemoryDpopReplayCache` (expired entries are dropped first; a full cache fails).
#[derive(Debug)]
pub struct InMemorySignatureNonceCache { /* ... */ }
impl InMemorySignatureNonceCache {
    /// Up to 100 000 entries.
    pub fn new() -> Self;
    /// Up to `limit` entries.
    pub fn with_capacity_limit(limit: usize) -> Self;
}
impl Default for InMemorySignatureNonceCache;
```

`BoxFuture` と `Clock` はクレートのルートの既存の型を使う。`InMemorySignatureNonceCache` は `InMemoryDpopReplayCache` と同じ振る舞いにする。共通の private な実装に括り出してもよいが、`dpop` の公開 API と振る舞いは変えない。

#### 検証の順序とエラー

上から順に確かめ、最初に当たった行のエラーを返す。

| # | 確かめること | 違反のエラー |
|---|---|---|
| 1 | `Signature-Input` と `Signature` の両方がある（それぞれ複数行なら `, ` でつないで 1 つの Dictionary として解析） | `MissingSignature` |
| 2 | どちらも Dictionary として解析できる | `Malformed("signature-input")`、`Malformed("signature")` |
| 3 | 候補のラベルを選ぶ。`with_label` があればそのラベルだけ。なければ `Signature-Input` の全ラベルから、`with_tag` があれば、メンバーが Inner List で `tag` パラメータが String でその値に等しいものだけ（形の誤ったメンバーは候補にしない）。`with_label` も `with_tag` もなければ全ラベルが候補で、署名が 2 つ以上あるリクエスト（プロキシなどの別の署名を含む）は拒む。そういう構成ではラベルかタグを設定する | 候補が 0 個: `MissingSignature`、2 個以上: `AmbiguousSignature` |
| 4 | そのラベルの `Signature-Input` のメンバーが Inner List で、要素がすべて String。`Signature` に同じラベルのメンバーがあり、Byte Sequence | `Malformed("signature-input")`、`Signature` にないとき `MissingSignature`、Byte Sequence でないとき `Malformed("signature")` |
| 5 | 各要素を `ComponentId` にする。パラメータは `sf`・`key`・`bs`・`req`・`tr` だけを認め、ほかは `Malformed`。§5.1 の表で使えないもの | `Malformed("component")`、`UnsupportedComponent` |
| 6 | 同じ `ComponentId` が 2 回ない | `DuplicateComponent` |
| 7 | パラメータの型: `created`・`expires` は Integer、`nonce`・`alg`・`keyid`・`tag` は String。ほかのパラメータは無視する（署名ベースには含まれる） | `Malformed("signature parameters")` |
| 8 | `created` がある。`|now - created| <= created_leeway`（`now` は秒未満を切り捨てた Unix 秒。`created` が整数秒なので、窓の端ちょうどが小数秒で落ちないようにする）。`expires` があれば `expires >= created` で、`now <= expires + created_leeway` | `created` がない: `InvalidTime`。`created`・`expires` が `OffsetDateTime` にできない、または `expires < created`: `Malformed("signature parameters")`。範囲外: `InvalidTime` |
| 9 | `with_tag` があれば `tag` がその値（#3 で選んだので、`with_label` で選んだときだけ意味がある） | `TagMismatch` |
| 10 | `with_required_component` の各要素が署名にある。`require_dpop_when_present` で `DPoP` ヘッダーがあれば `dpop` がある。`require_content_digest_with_body` で本文が空でなければ `content-digest` がある | `MissingComponent(<識別子>)` |
| 11 | `alg` があれば `ecdsa-p256-sha256` | `UnsupportedAlgorithm` |
| 12 | `Content-Digest` ヘッダーがあれば本文と照合する。`sha-256` のメンバーがあれば、署名に含まれていなくても一致を確かめる。`sha-256` のメンバーがないときは、`content-digest` が署名に含まれていれば拒み、含まれていなければ無視する（RFC 9530 §2 は未知のアルゴリズムを無視してよいとする） | 不一致: `DigestMismatch`。`sha-256` がなく署名に含まれる: `UnsupportedDigest`。Dictionary でない: `Malformed("content-digest")` |
| 13 | 署名ベースを組み立てる。署名したコンポーネントがメッセージにない | `ComponentNotFound` など §5.1 のエラー |
| 14 | 鍵を選ぶ（下の「鍵の選び方」） | `UnknownKey`、`UnsupportedAlgorithm`、`Unavailable` |
| 15 | 署名が 64 バイトで、鍵で検証に通る | `InvalidSignature` |
| 16 | nonce のキャッシュがあり、`nonce` があれば `check_and_record(client_id, nonce, created + created_leeway + 1 秒)` が `Ok(true)`（1 秒を足すのは、窓の端ちょうどの `created` で `expires_at` が今と等しくなり、記録されずに `Replay` になるのを避けるため） | `Ok(false)`: `Replay`。`Err`: `Unavailable` |

#### 鍵の選び方

1. `resolver.keys(client_id, KeyLookup::Cached)` を呼ぶ。`Ok(None)` は `UnknownKey`、`Err(e)` は `Unavailable(e.to_string())`。
2. `keyid` があれば、`Kid` として読み（読めなければ `UnknownKey`）、`JwkSet::find` で引く。見つからなければ `keys(client_id, KeyLookup::Refresh)` を 1 回だけ呼び、もう一度引く。それでもなければ `UnknownKey`。
3. `keyid` がなければ、集合の鍵のうち `algorithm()` が `Es256` のものがちょうど 1 つならそれを使う。0 個か 2 個以上なら `UnknownKey`（取り直さない）。
4. 選んだ鍵の `algorithm()` が `Es256` でなければ `UnsupportedAlgorithm`。

#### 受け入れ条件

- `RequestSigner` で作った署名付きリクエストが、`RequestPolicy::new()` と `RequestPolicy::fapi2()`（`RequestSigner::fapi2` で作ったもの）の両方で通る。
- 検証の順序の表の各行について、その行だけに違反するリクエストが表のエラーになる（行 1〜16 のそれぞれに 1 つ以上のテスト）。
- `created` が now − 60 秒と now + 60 秒ちょうどなら通り、61 秒ずれると `InvalidTime`（既定の窓で）。nonce のキャッシュを設定し `nonce` 付きでも、now − 60 秒ちょうどが通る。
- `Signature-Input` に `sig1`（tag `other`）と `sig2`（tag `fapi-2-request`）があると、`fapi2()` は `sig2` を検証する。両方が `fapi-2-request` なら `AmbiguousSignature`。
- `keyid` が `k2` で、`StaticClientKeys` に `k1` しかないと `UnknownKey`。`Refresh` の呼び出しが 1 回あることを、呼び出しを数える `ClientKeyResolver` のテスト用の実装で確かめる。
- RSA の鍵（`keyid` で選ばれる）は `UnsupportedAlgorithm`。
- `InMemorySignatureNonceCache` を設定すると、同じ `nonce` の 2 回目は `Replay`、別の client_id の同じ `nonce` は通る。

### 5.3 鍵の解決

#### 公開インターフェース

```rust
/// Whether the resolver may answer from its cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyLookup {
    /// Cached keys are fine.
    Cached,
    /// A `keyid` was not found in the cached keys; fetch again if the resolver can.
    Refresh,
}

/// Gives the public keys of a client, to verify its request signatures.
pub trait ClientKeyResolver: Send + Sync + 'static {
    /// `Ok(Some(_))` with the client's keys, `Ok(None)` for a client this resolver does not
    /// know. `Err` only when the lookup itself failed (network, store); its `Display` is
    /// logged.
    fn keys<'a>(
        &'a self,
        client_id: &'a str,
        lookup: KeyLookup,
    ) -> BoxFuture<'a, Result<Option<Arc<JwkSet>>, Box<dyn std::error::Error + Send + Sync>>>;
}

/// Fixed keys per client. `lookup` is ignored.
#[derive(Debug, Clone, Default)]
pub struct StaticClientKeys { /* HashMap<String, Arc<JwkSet>> */ }
impl StaticClientKeys {
    pub fn new() -> Self;
    /// Sets the keys of `client_id`, replacing earlier ones.
    pub fn with_client(self, client_id: impl Into<String>, keys: JwkSet) -> Self;
}
impl ClientKeyResolver for StaticClientKeys;

/// Fetches each client's JWK Set from its `jwks_uri` and caches it.
pub struct JwksUriClientKeys { /* ... */ }
impl fmt::Debug for JwksUriClientKeys;
impl JwksUriClientKeys {
    /// `jwks_uri` maps a client_id to the URL of its JWK Set, or `None` for an unknown
    /// client (then `keys` gives `Ok(None)` without fetching).
    pub fn builder(
        jwks_uri: impl Fn(&str) -> Option<Url> + Send + Sync + 'static,
    ) -> JwksUriClientKeysBuilder;
}
impl ClientKeyResolver for JwksUriClientKeys;

pub struct JwksUriClientKeysBuilder { /* ... */ }
impl JwksUriClientKeysBuilder {
    /// How long a fetched set is used. Default 3600 s.
    pub fn cache_ttl(self, ttl: std::time::Duration) -> Self;
    /// Shortest time between two fetches for the same client. Default 60 s.
    pub fn min_refetch_interval(self, interval: std::time::Duration) -> Self;
    /// Limit of one HTTP exchange. Default 5 s.
    pub fn http_timeout(self, timeout: std::time::Duration) -> Self;
    /// Largest JWK Set body, in bytes. Default 65536.
    pub fn max_body_bytes(self, bytes: usize) -> Self;
    /// Most clients kept in the cache. Default 10 000.
    pub fn max_clients(self, clients: usize) -> Self;
    /// Default `SystemClock`.
    pub fn clock(self, clock: Arc<dyn Clock>) -> Self;
    /// # Errors
    /// `ConfigError::OutOfRange` with the name of the setting: `"cache ttl"` (under 1 s),
    /// `"min refetch interval"` (under 1 s or over `cache_ttl`), `"http timeout"` (0),
    /// `"max body bytes"` (0), `"max clients"` (0), `"http client"` (building the reqwest
    /// client failed).
    pub fn build(self) -> Result<JwksUriClientKeys, ConfigError>;
}
```

#### `JwksUriClientKeys` の振る舞い

- キャッシュの要素は client_id ごとに「URL、鍵の集合と取得した時刻、最後に取得を試みた時刻」。
- `keys(client_id, lookup)`:
  1. `jwks_uri(client_id)` が `None` なら `Ok(None)`。URL が `https`（`http` は `localhost`、`127.0.0.1`、`[::1]` だけ。`challenge::is_https_or_loopback_http` を使う）でなければ `Err`（`"jwks_uri must be https"`）。
  2. キャッシュの URL が今の URL と違えば、その要素を捨てる（クライアントの `jwks_uri` の変更）。
  3. `Cached` で、鍵が `cache_ttl` 内なら、それを返す。
  4. 最後の取得の試みから `min_refetch_interval` 内なら（`Cached` で期限が切れた場合も、`Refresh` の場合も）、取得しない。`cache_ttl` 内の鍵があればそれを、なければ `Ok(Some(空の JwkSet))` を返す（呼び出し側で `UnknownKey` になる。取得の失敗が続く間、要求ごとに取りに行かないため）。
  5. それ以外は取得する。`remote::http::client` と `read_body` を使い、200 の本文を `JwkSet::from_json` で読む。失敗（タイムアウト、200 以外、上限超え、JSON の誤り）は `Err`（URL と原因を `Display` に含める）。取得の試みの時刻は成否に関わらず記録する。期限切れの鍵は、取得に失敗しても使わない。
- 同じ client_id の取得が並んで走ることは許す（`jwt::keys` のような重複の抑止はしない）。後に終わった方で上書きする。
- 要素の数が `max_clients` に達したら、期限の切れた要素を捨て、それでも空きがなければ最も古く取得した要素を捨ててから入れる。

#### 受け入れ条件

- `StaticClientKeys` は登録した client_id で `Some`、ほかで `None`。
- `JwksUriClientKeys`（テストでは `127.0.0.1` で JWK Set を返す axum のサーバーを立てる。既存の `tests/jwt_fetch.rs` の作り方に倣う）:
  - 1 回目の `Cached` で取得し、`cache_ttl` 内の 2 回目は取得しない（サーバーへの要求の数で確かめる）。テスト用の `Clock` で `cache_ttl` を過ぎると取り直す。
  - `Refresh` は `min_refetch_interval` を過ぎていれば取り直し、過ぎていなければ取り直さない。
  - 404、本文が上限を超える、JSON でない、のどれでも `Err`。
  - `jwks_uri` が `http://example.com/jwks` なら取得せずに `Err`。マップが `None` を返す client_id は `Ok(None)`。
  - サーバーが 500 を返し続けるとき、`min_refetch_interval` 内の 2 回目の `keys` は取得せずに `Ok(Some(空))` を返し、その `JwksUriClientKeys` を使う `RequestVerifier` の検証は `UnknownKey` になる。

### 5.4 署名の作成

#### 公開インターフェース

```rust
/// `"sig1"`, the default label.
pub const DEFAULT_LABEL: &str = "sig1";
/// `"fapi-2-response"`, the `tag` of FAPI 2.0 Http Signatures for a response.
pub const FAPI2_RESPONSE_TAG: &str = "fapi-2-response";

/// Signs responses with an ES256 key.
#[derive(Clone)]
pub struct ResponseSigner { /* key, label, tag, include_request_signature, clock */ }
impl fmt::Debug for ResponseSigner; // kid、label、tag だけを出す
impl ResponseSigner {
    /// No tag, label `sig1`.
    /// # Errors
    /// `ConfigError::UnsupportedKey` unless `key.algorithm()` is `Es256`;
    /// `ConfigError::MissingKid` when `key.kid()` is `None`.
    pub fn new(key: SigningKey) -> Result<Self, ConfigError>;
    /// `new` with the tag `fapi-2-response` and `with_request_signature(true)`
    /// (FAPI 2.0 Http Signatures §5.3.2.1).
    pub fn fapi2(key: SigningKey) -> Result<Self, ConfigError>;
    /// # Errors
    /// `ConfigError::InvalidLabel` unless an sf-key.
    pub fn with_label(self, label: &str) -> Result<Self, ConfigError>;
    /// # Errors
    /// `ConfigError::InvalidTag`, as `RequestPolicy::with_tag`.
    pub fn with_tag(self, tag: &str) -> Result<Self, ConfigError>;
    /// Whether the response signature covers the request's `Signature-Input` and `Signature`
    /// (`req`). Default `false` (RFC 9421 §2.4 does not recommend it); `true` for `fapi2`.
    pub fn with_request_signature(self, include: bool) -> Self;
    /// Default `SystemClock`.
    pub fn with_clock(self, clock: Arc<dyn Clock>) -> Self;
    /// The public key, with its kid, to publish (see `jwks_router`).
    pub fn verifying_key(&self) -> VerifyingKey;
    /// Signs a response to `request`. Sets `Content-Digest` when `body` is not empty
    /// (replacing one the handler set), then adds this signature to `Signature-Input` and
    /// `Signature` (keeping members already there).
    pub fn sign(
        &self,
        request: &RequestView<'_>,
        request_signature: Option<&VerifiedSignature>,
        status: http::StatusCode,
        headers: &mut http::HeaderMap,
        body: &[u8],
    ) -> Result<(), SigningError>;
}

/// Signs requests with an ES256 key: for clients and for tests.
#[derive(Clone)]
pub struct RequestSigner { /* key, label, tag, clock */ }
impl fmt::Debug for RequestSigner;
impl RequestSigner {
    /// No tag, label `sig1`. Errors as `ResponseSigner::new`.
    pub fn new(key: SigningKey) -> Result<Self, ConfigError>;
    /// `new` with the tag `fapi-2-request`.
    pub fn fapi2(key: SigningKey) -> Result<Self, ConfigError>;
    pub fn with_label(self, label: &str) -> Result<Self, ConfigError>;
    pub fn with_tag(self, tag: &str) -> Result<Self, ConfigError>;
    pub fn with_clock(self, clock: Arc<dyn Clock>) -> Self;
    /// Signs a request. Sets `Content-Digest` when `body` is not empty, then adds the
    /// signature. `nonce`, when given, becomes the `nonce` parameter.
    pub fn sign(
        &self,
        method: &http::Method,
        target_uri: &str,
        headers: &mut http::HeaderMap,
        body: &[u8],
        nonce: Option<&str>,
    ) -> Result<(), SigningError>;
}
```

#### 署名に含めるもの

応答（`ResponseSigner::sign`）。コンポーネントはこの順:

1. `"@status"`
2. `"content-digest"`（`body` が空でないとき）
3. `"@method";req`
4. `"@target-uri";req`
5. `"content-digest";req`（リクエストに `Content-Digest` ヘッダーがあるとき）
6. `request_signature` が `Some` のとき、その `components` の各要素に `req` を足したもの（その順。1〜5 と等しいものは重ねない）。RFC 9421 §2.4 の SHOULD（リクエストの署名のコンポーネントをすべて署名する）
7. `"signature-input";req;key="<L>"` と `"signature";req;key="<L>"`（`with_request_signature(true)` で、`request_signature` が `Some` のとき。`<L>` はその `label`）。RFC 9421 §2.4 は NOT RECOMMENDED とするが、FAPI 2.0 Http Signatures §5.3.2.1 が求めるので、`fapi2` だけが既定で含める

パラメータはこの順: `created`（`clock` の今の Unix 秒）、`keyid`（鍵の kid）、`tag`（設定したとき）。`alg`・`expires`・`nonce` は付けない。

リクエスト（`RequestSigner::sign`）。コンポーネントはこの順:

1. `"@method"`
2. `"@target-uri"`
3. `"authorization"`（ヘッダーがあるとき）
4. `"dpop"`（ヘッダーがあるとき）
5. `"content-digest"`（`body` が空でないとき）

パラメータはこの順: `created`、`keyid`、`nonce`（与えたとき）、`tag`（設定したとき）。

両方に共通:

- `Content-Digest` は `content_digest(body)` で設定する。`body` が空なら、既存の `Content-Digest` を取り除く（署名に入らない古いダイジェストを残さない）。
- 既存の `Signature-Input`・`Signature` があれば、それぞれ Dictionary として読み、同じラベルがあれば `LabelInUse`、読めなければ `Malformed`。新しいメンバーを末尾に足し、1 行の正規の直列化で置き換える。
- 署名ベースは §5.1 と同じ関数で作る（検証と作成で 1 つの実装を共有する）。

#### 受け入れ条件

- `ResponseSigner::fapi2` が付けた署名の `Signature-Input` が、本文ありで署名付きのリクエストへの 200 の応答について、次と一致する（`created` は固定の時計、kid `rs1`、リクエストのラベル `sig1`）:
  `sig1=("@status" "content-digest" "@method";req "@target-uri";req "content-digest";req "authorization";req "signature-input";req;key="sig1" "signature";req;key="sig1");created=1800000000;keyid="rs1";tag="fapi-2-response"`
  （リクエストの署名は `("@method" "@target-uri" "authorization" "content-digest")`）
- `ResponseSigner::new` で同じ応答に署名すると、`"authorization";req` は含み、`"signature-input";req` と `"signature";req` は含まない。`with_request_signature(true)` にすると含む。
- その応答の署名ベースを組み立てて `verifying_key()` で検証すると通る（テストの中で §5.1 の公開しない関数を使う）。
- 本文が空の応答には `Content-Digest` が付かず、`"content-digest"` が署名にない。
- 応答にすでに `Signature-Input: sig1=...` があると `LabelInUse("sig1")`。`sig0` があれば、`sig0` を残して `sig1` を足す。
- `RequestSigner::fapi2` が付けた `Signature-Input` が、`Authorization` と `DPoP` と本文があるリクエストで `sig1=("@method" "@target-uri" "authorization" "dpop" "content-digest");created=1800000000;keyid="c1";tag="fapi-2-request"` になる。
- RSA の鍵は `UnsupportedKey`、kid のない鍵は `MissingKid`。

### 5.5 層

#### 公開インターフェース

```rust
/// The settings of an `HttpSignatureLayer`.
#[derive(Debug, Clone)]
pub struct HttpSignatureConfig { /* origin, verifier, signer, max_body_bytes */ }
impl HttpSignatureConfig {
    /// `origin` is the origin clients see (for example `https://api.example`); the target URI
    /// of a request is `origin` followed by the path and query of the request.
    /// # Errors
    /// `ConfigError::InvalidUrl` with the same rules as `DpopConfig::new`: `https` (`http`
    /// only for `localhost`, `127.0.0.1` and `[::1]`), an empty path or `/`, no query,
    /// fragment or user information.
    pub fn new(origin: Url) -> Result<Self, ConfigError>;
    /// Requires every request to carry a signature that `verifier` accepts.
    pub fn with_request_verifier(self, verifier: RequestVerifier) -> Self;
    /// Signs every response of the inner service with `signer`.
    pub fn with_response_signer(self, signer: ResponseSigner) -> Self;
    /// Largest request or response body read, in bytes. Default 1 MiB (1 048 576).
    /// # Errors
    /// `ConfigError::OutOfRange("max body bytes")` for 0.
    pub fn with_max_body_bytes(self, bytes: usize) -> Result<Self, ConfigError>;
}

/// A tower layer that verifies request signatures and signs responses. Put it inside
/// `BearerLayer`.
#[derive(Debug, Clone)]
pub struct HttpSignatureLayer { /* Arc<HttpSignatureConfig> */ }
impl HttpSignatureLayer {
    pub fn new(config: HttpSignatureConfig) -> Self;
}
impl<S> tower::Layer<S> for HttpSignatureLayer { type Service = HttpSignatureService<S>; }

/// The service of `HttpSignatureLayer`.
#[derive(Clone)]
pub struct HttpSignatureService<S> { /* ... */ }
impl<S> tower::Service<http::Request<axum::body::Body>> for HttpSignatureService<S>
where
    S: tower::Service<http::Request<axum::body::Body>, Response = axum::response::Response, Error = std::convert::Infallible>
        + Clone + Send + 'static,
    S::Future: Send + 'static;
```

`BearerService` と同じ形（`Response = axum::response::Response`、`Error = Infallible`、future は `Pin<Box<..>>`）にする。内側のサービスは `BearerService` の作法どおり clone してから呼ぶ。

#### 振る舞い

1. 検証も署名も設定されていなければ、何もせずに内側を呼ぶ。
2. target URI は、`origin` の文字列から末尾の `/` を除いたものに、`request.uri().path_and_query()`（なければ `/`）をつないだ文字列。`Host` ヘッダーは使わない（`DpopConfig::htu` と同じ考え方だが、query を含む）。
3. 検証を設定しているとき:
   1. extension の `Authenticated` を読む。なければ 500（§4.2）。
   2. `Content-Length` が `max_body_bytes` を超えれば 413。本文を `http_body_util::Limited` で `max_body_bytes` まで読む。超えれば 413、読めなければ 400。
   3. `RequestVerifier::verify(token.client_id, RequestView::new(method, target, headers)?, body)` を呼ぶ。`RequestView::new` の失敗も 401 にする。結果に応じて §4.3 の応答を返す。
   4. 成功なら `VerifiedSignature` を extension に入れ、読んだ本文を戻して内側を呼ぶ。
4. 署名を設定しているとき、内側を呼ぶ前に、メソッド、target URI、リクエストのヘッダーの写しを取っておく（本文は取っておかない）。内側の応答の本文を `max_body_bytes` まで読み、`ResponseSigner::sign(RequestView, 検証した VerifiedSignature か None, status, headers, body)` を呼び、本文を戻して返す。失敗は §4.3 の 500。
5. 署名を設定していて検証をしていないときは、`request_signature` は `None`。
6. 層自身が返す 401・413・400・500・503 には署名しない。
7. 制約（rustdoc と準拠表の Notes に書く）:
   - 応答の署名は本文を全部読んでから行うので、SSE などの終わらない応答や `max_body_bytes` を超える応答には使えない（500 になる）。そういうルートには層を付けない。
   - `Content-Digest` は層が見た本文に対して付けて確かめる。圧縮・解凍の層（`CompressionLayer`、`RequestDecompressionLayer`）を使うなら、この層の外側に置かない（外側で圧縮すると、RFC 9530 の対象である送る本文とずれる）。

#### 受け入れ条件

`tests/http_signatures.rs`（feature `http-signatures`。`BearerLayer` に固定の結果を返す `TokenVerifier` を付けたルーターで確かめる）:

- `RequestPolicy::fapi2()` と `ResponseSigner::fapi2` を設定し、`RequestSigner::fapi2` で署名した `POST`（本文あり）が 200 になり、ハンドラーが `Extension<VerifiedSignature>` の `label` を読める。応答の署名が §5.4 の形で、`verifying_key()` で検証に通る。
- 署名のない `POST` は 401 で、`WWW-Authenticate` が `Bearer`（`error` 属性なし）、`Cache-Control: no-store`、ハンドラーは呼ばれない。
- 署名した後に本文を 1 バイト変えると 401（`DigestMismatch`）。
- `Content-Length` が `max_body_bytes` + 1 なら 413。
- `BearerLayer` なしで検証を設定した層は 500。
- `ClientKeyResolver` が `Err` を返すと 503。
- ハンドラーの応答の本文が `max_body_bytes` を超えると 500。
- 検証だけを設定すると応答に `Signature` が付かない。署名だけを設定すると、署名のないリクエストも通り、応答の署名に `signature;req` が入らない。
- `origin` が `https://api.example` でリクエストが `/items?x=1` なら、検証で使う `@target-uri` は `https://api.example/items?x=1`（`Host: evil.example` を付けても変わらない）。

### 5.6 応答の鍵の公開

#### 公開インターフェース

```rust
// metadata.rs（feature に関係なく）
impl ProtectedResourceMetadata {
    /// Sets `jwks_uri` (RFC 9728 §2): the JWK Set of the keys the resource server signs
    /// responses with.
    /// # Errors
    /// `ProtectedResourceMetadataError::InvalidJwksUri` unless `https` (`http` only for
    /// loopback), without a fragment or user information. A query is allowed.
    pub fn with_jwks_uri(self, url: &str) -> Result<Self, ProtectedResourceMetadataError>;
    /// The `jwks_uri`, if set.
    pub fn jwks_uri(&self) -> Option<&Url>;
}
// ProtectedResourceMetadataError（#[non_exhaustive]）に追加:
//     /// `jwks_uri` is not acceptable.
//     InvalidJwksUri,

// http_signatures/jwks_router.rs
/// A router that answers `GET path` with `keys` as a JWK Set: `Content-Type:
/// application/jwk-set+json`, `Cache-Control: public, max-age=300` and
/// `Access-Control-Allow-Origin: *`. Merge it at the root of the app, outside `BearerLayer`.
///
/// # Panics
/// When `path` does not start with `/` (as `Router::route`).
pub fn jwks_router<S>(path: &str, keys: JwkSet) -> Router<S>
where
    S: Clone + Send + Sync + 'static;
```

- PRM の JSON では `jwks_uri` を `resource` と `authorization_servers` の後、`scopes_supported` の前に出す（RFC 9728 §2 の並び）。設定しなければ出さない。
- PRM の `jwks_uri` と `jwks_router` の `path` を合わせるのは利用者の責任で、層もメタデータも照合しない。rustdoc の例では同じ定数から両方を作る。
- `JwkSet::to_json` で本文を作る。`keys` は `JwkSet::new(vec![signer.verifying_key()])?` で作れる（`Result` を返す。rustdoc の例に書く）。

#### 受け入れ条件

- `with_jwks_uri("https://api.example/jwks.json")` で PRM の JSON に `"jwks_uri":"https://api.example/jwks.json"` が出る。設定しなければ出ない。`ftp://...`、`http://api.example/...`、`https://user@api.example/...` は `InvalidJwksUri`。
- `jwks_router("/jwks.json", keys)` の `GET /jwks.json` が 200 で、本文を `JwkSet::from_json` で読むと `ResponseSigner::verifying_key()` と同じ鍵（kid も）になる。ヘッダーは上のとおり。`POST` は 405。

### 5.7 文書

英語で書く。

- **`docs/security/rfc9421.md`（新規）**: `docs/security/README.md` の「How a checklist is written」に従う。
  - 見出しは `# RFC 9421 checklist`。前書き: HTTP Message Signatures の一文の説明。**resource server**（`komainu-resource-server` の feature `http-signatures`）の要件を挙げること、RFC 9530 の `Content-Digest` の行も含めること、AS（`komainu-server`）は HTTP 署名を使わないことを書く。
  - `Checked on`: 作業日と「against the code at the commit that adds this file」。`Keep it current`: 既存と同じ文。`Design notes`: 本書（`../design/changes/rfc9421-http-signatures/README.md`）。`See also`: RFC 9449、RFC 9728、FAPI 2.0 Security Profile の準拠表。
  - `Status` の定義: 使う値だけ。
  - 表: RFC 9421 の、署名者と検証者（RS が両方を担う）の BCP 14 の要件を節ごとに並べる。少なくとも次の行を持つ。§2（コンポーネントの値の作り方。§2.1 のフィールドの結合、§2.1.1〜§2.1.3 の `sf`・`key`・`bs`、§2.1.4 の `tr` → `Not implemented`、§2.2.x の各派生コンポーネント、§2.2.8 `@query-param` → `Not implemented`、§2.4 `req`）、§2.3（`@signature-params`）、§2.5（署名ベースの組み立て、重複の拒否、ない成分の失敗）、§3.1（署名の作成）、§3.2（検証の手順、各ステップ）、§3.2.1（アプリケーションの要件: 必須コンポーネント、`created`・`expires`、`tag`、`keyid`）、§3.3（アルゴリズム。`ecdsa-p256-sha256` だけ `Met`、ほかは `Not implemented`）、§3.3.7（`alg` と鍵の一致）、§4.1・§4.2・§4.3（フィールドの形、ラベル、複数の署名）、§5（`Accept-Signature` → `Not implemented`）、§7 の検証者・署名者向けの SHOULD・MUST のうち実装に関わるもの（§7.2.2 のリプレイ、§7.2.4 の時刻、§7.2.5 の `Content-Digest` で本文を守ること、§7.3.x のアルゴリズムと鍵の取り違え）。RFC 9530 の行は `Section` を `RFC 9530 §2` などとし、`Content-Digest` の作成と照合（`sha-256` だけ）、未知のアルゴリズムの扱い、`Repr-Digest` と `Want-*` の `Not implemented` を書く。各行の `Notes` にコードのファイルのリンクと、テスト名を 1〜3 個。
  - `## FAPI 2.0 Http Signatures` の節を表の後に置き、同じ列の表を持つ。`Section` はドラフトの節（`§5.3.1.2` など）。§5.3.1.2 の 8 項目と §5.3.2.1 の 7 項目を 1 行ずつ。`Met when configured`（`RequestPolicy::fapi2`、`ResponseSigner::fapi2` を設定したとき）を使う。ドラフトの URL、読んだ日付、版番号がないことを書く。クライアント側の要件（§5.3.1.1、§5.3.2.2）は最後の 1 行にまとめる。
  - `## Notes` に、`### Key resolution`（`ClientKeyResolver` と 2 つの実装、AS がクライアントの鍵を公開しないこと）、`### Replay`（`created` の窓と任意の `nonce`。署名値は記録しないこと。ドラフトは `created` の古さだけを求めるが、komainu は未来方向も同じ窓で確かめること）、`### Publishing the response key`（PRM の `jwks_uri` と `jwks_router`。ドラフトは RS の鍵の公開方法もアルゴリズムも定めず、これは komainu の選択であること）、`### Limits`（本文を全部読むこと、ストリーミングの応答に使えないこと、圧縮の層との順序）を置く。
- **`docs/security/README.md`**: 表の RFC 9396 の行の後に `| RFC 9421, HTTP Message Signatures (with RFC 9530 Content-Digest and FAPI 2.0 Http Signatures) | [rfc9421.md](rfc9421.md) | Resource server | — |` を足す。
- **`docs/security/rfc9728.md`**: §2 の `jwks_uri` の行を `Met`（`with_jwks_uri`、`jwks_router`、RFC 9421 の準拠表へのリンク）に直す。`resource_signing_alg_values_supported` の行は `Not implemented` のまま、`Notes` を「JWS の `alg` のメンバーで、HTTP Message Signatures の応答の署名には当たらない」旨に直す。`Checked on` の文末に再確認した行を書く。
- **`crates/resource-server/README.md`**: feature の一覧に `http-signatures` を足し、`BearerLayer` の内側に `HttpSignatureLayer` を置く短い例（`ignore` でない doctest でなくてよい。`text` か `rust,ignore`。ほかの例の作法に合わせる）を足す。`Cargo.toml` の `description` と `keywords` は変えない（keywords は上限 5 個）。
- **ルートの `README.md`**: リソースサーバーの機能の項目に、HTTP Message Signatures（RFC 9421、`ecdsa-p256-sha256`、FAPI 2.0 Http Signatures のプロファイル、準拠表へのリンク）を足す。FAPI 2.0 の残りとして HTTP 署名を挙げている箇所があれば外す。
- **`CHANGELOG.md` の `[Unreleased]`**:
  - `### Added`: feature `http-signatures`（#41）と主な型、`ProtectedResourceMetadata::with_jwks_uri` と `jwks_uri`。
  - `### Changed`: `ProtectedResourceMetadataError` に `InvalidJwksUri`（`#[non_exhaustive]` なので破壊的変更として挙げない）。
- **サイト**
  - `site/src/data/specs.ts`: `rfc9449` と同じグループに `rfc9421` の項目を足す（`id: 'rfc9421'`、`numbers: ['RFC 9421', 'RFC 9530']`、`urls: [rfc(9421), rfc(9530)]`、英日の `title`・`summary`・`plain`、`related: ['rfc9449', 'rfc9728', 'fapi2-security-profile']`、`guides: []`）。既存の項目の形（`vc` の有無など）に合わせる。
  - `site/src/i18n/en.ts`・`ja.ts` の `notYetText` から HTTP message signatures を外す（mutual TLS と JARM は残す）。
  - 準拠表の新しい見出し（`FAPI 2.0 Http Signatures`、`Key resolution`、`Replay`、`Publishing the response key`）が `site/src/i18n/doc-headings.ts` に要るなら足す（ビルドが求めるとき）。

#### 受け入れ条件

F-11 と N-5 のとおり。準拠表に書いたテスト名がすべて実在する（`grep` で確かめる）。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
  T2 --> T3
  T1 --> T4
  T2 --> T4
  T3 --> T5
  T3 --> T6
  T4 --> T7
  T5 --> T7
  T6 --> T7
```

### T1. 署名の中核

- 依存: なし
- 対象: ルートの `Cargo.toml`（`sfv = "0.16"`）、`crates/resource-server/Cargo.toml`（feature `http-signatures`、依存）、`crates/resource-server/src/lib.rs`、`src/http_signatures/{mod,component,base,fields,digest,error}.rs`（新規）、`Cargo.lock`
- 内容: §5.1。F-1、F-5（`content_digest`・`verify_content_digest`）。`ConfigError`・`SignatureError`・`SigningError` は全部の値をここで定義する。
- 完了条件: §5.1 の受け入れ条件の単体テストが通る。`cargo check -p komainu-resource-server --no-default-features` と `--features http-signatures` が通る。
- 検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo clippy -p komainu-resource-server --all-targets --features http-signatures -- -D warnings`、`cargo nextest run -p komainu-resource-server --features http-signatures`、`cargo test --doc -p komainu-resource-server --features http-signatures`

### T2. 署名の作成

- 依存: T1
- 対象: `src/http_signatures/sign.rs`（新規）、`mod.rs`
- 内容: §5.4。F-8。`ResponseSigner` と `RequestSigner`。
- 完了条件: §5.4 の受け入れ条件の単体テストが通る（「署名ベースを組み立てて検証すると通る」は T1 の関数で確かめる）。
- 検証: T1 と同じ

### T3. リクエストの検証と静的な鍵

- 依存: T2（テストで `RequestSigner` を使う）
- 対象: `src/http_signatures/{policy,verify,nonce,keys}.rs`（新規）、`mod.rs`、必要なら `src/dpop.rs`（キャッシュの共通化をする場合だけ。振る舞いは変えない）
- 内容: §5.2、§5.3 の `ClientKeyResolver`・`KeyLookup`・`StaticClientKeys`。F-2、F-3、F-4、F-7。
- 完了条件: §5.2 の受け入れ条件と、§5.3 の `StaticClientKeys` の受け入れ条件のテストが通る。`dpop` の既存のテストが通る。
- 検証: T1 と同じ。加えて `cargo nextest run -p komainu-resource-server --all-features`

### T4. 応答の鍵の公開

- 依存: T1、T2（`jwks_router` のテストで `ResponseSigner::verifying_key` を使う）
- 対象: `crates/resource-server/src/metadata.rs`、`src/http_signatures/jwks_router.rs`（新規）、`crates/resource-server/tests/metadata.rs`
- 内容: §5.6。F-10。
- 完了条件: §5.6 の受け入れ条件のテストが通る。既存の PRM のテストが変更なしで通る。
- 検証: T3 と同じ

### T5. `JwksUriClientKeys`

- 依存: T3
- 対象: `src/http_signatures/jwks_uri.rs`（新規）、`mod.rs`、`src/lib.rs`（`remote` の cfg）、`src/remote/mod.rs`（`discovery` の cfg）、`crates/resource-server/tests/http_signatures_keys.rs`（新規。`Cargo.toml` の `[[test]]` に `required-features = ["http-signatures"]` で足す）
- 内容: §5.3 の `JwksUriClientKeys`。F-6。
- 完了条件: §5.3 の `JwksUriClientKeys` の受け入れ条件のテストが通る。`--features jwt` だけ、`--features http-signatures` だけ、`--all-features` のそれぞれで警告なくビルドできる。
- 検証: T3 と同じ。加えて `cargo clippy -p komainu-resource-server --all-targets --features jwt -- -D warnings`

### T6. 層

- 依存: T3
- 対象: `src/http_signatures/layer.rs`（新規）、`mod.rs`、`src/authenticated.rs`（`pub(crate) fn challenge`）、`crates/resource-server/tests/http_signatures.rs`（新規。`[[test]]` に足す）
- 内容: §5.5、§4.2、§4.3。F-9。
- 完了条件: §5.5 の受け入れ条件のテストが通る。
- 検証: T3 と同じ

### T7. 文書

- 依存: T4、T5、T6
- 対象: `docs/security/rfc9421.md`（新規）、`docs/security/README.md`、`docs/security/rfc9728.md`、`crates/resource-server/README.md`、`README.md`、`CHANGELOG.md`、`site/src/data/specs.ts`、`site/src/i18n/en.ts`・`ja.ts`、必要なら `site/src/i18n/doc-headings.ts`
- 内容: §5.7。F-11。
- 完了条件: §5.7 の更新がされ、準拠表のテスト名が実在する。
- 検証: `python3 -I scripts/check_md_links.py docs/security/*.md README.md CHANGELOG.md`、`cd site && npm ci && npm run build && npm run check:links`、`cargo test --doc -p komainu-resource-server --all-features`（crate の README は rustdoc に入るため）

## 7. 未決事項

なし。
