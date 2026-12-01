# komainu-resource-server への統合 設計書

- 状態: 草案
- 最終更新: 2026-12-01
- 関連: [Issue #113](https://github.com/ryoshrimp/komainu/issues/113)、[#35](https://github.com/ryoshrimp/komainu/issues/35)（トラッキング）、[#111](https://github.com/ryoshrimp/komainu/issues/111)（設計書の統合）、[Bearer token helper 設計書](../bearer-token/README.md)、[bearer-jwt 設計書](../bearer-jwt/README.md)、[bearer-introspection 設計書](../bearer-introspection/README.md)

## 1. 概要

リソースサーバー向けの 3 つの crate、`komainu-bearer`、`komainu-bearer-jwt`、`komainu-bearer-introspection` を、`komainu-resource-server` という 1 つの crate にまとめる。3 つとも crates.io には未公開なので、旧名との互換は取らない。

- 検証方式は feature `jwt` と `introspection` で選ぶ。どちらも既定ではオフ。
- 2 つの方式で重複している HTTP の本文読み取りと、メタデータ発見のキャッシュは、非公開の共通モジュールにまとめる。
- 公開する型の名前と、API の振る舞いは変えない。

0.1.0-alpha.4 を公開すると crate 名を変えられなくなるので、それより前に終える。

## 2. 要件

### 2.1 利用者と目的

- **別プロセスのリソースサーバーの作者**: `komainu-resource-server` を 1 つ依存に足し、feature で検証方式を選ぶ。2 つの crate のバージョンを揃える必要がなくなる。
- **同じプロセスのリソースサーバーの作者**（facade `komainu` の利用者）: `komainu::bearer` の代わりに `komainu::resource_server` を使う。
- **komainu の保守者**: 本文の読み取りとメタデータのキャッシュを、1 か所で直せる。

### 2.2 スコープ

- やること:
  - `crates/bearer`、`crates/bearer-jwt`、`crates/bearer-introspection` を `crates/resource-server`（crate 名は `komainu-resource-server`）にまとめる
  - feature `jwt`（`komainu-jose` と reqwest に依存）と `introspection`（reqwest に依存）を足す。どちらも既定ではオフ
  - 2 つの `BuildError` を `jwt::BuildError` と `introspection::BuildError` に分ける
  - 本文の読み取り（`fetch::get` と `http::send`）と、メタデータ発見のキャッシュを、非公開の共通モジュール `remote` にまとめる
  - `check_server_url`、`ServerUrlKind`、`authorization_server_metadata_url`、`parse_scope` を `pub(crate)` にする
  - `Clock` と `SystemClock` はルートにだけ置く。`jwt` と `introspection` からの再エクスポートはやめる
  - User-Agent を両方とも `komainu-resource-server/<version>` にする
  - example（`mcp_server`、`jwt_mcp_server`）とテストに `required-features` を付ける
  - `komainu-http` と `komainu` の依存を付け替える。`komainu` の再エクスポート `komainu::bearer` は `komainu::resource_server` にする
  - docs.rs で全 feature をビルドし、feature が必要な項目にその旨を表示する
  - CI に、feature の組み合わせごとの検査を足す
  - crate 名やパスが出てくる文書と script を直す（§5.7）
- やらないこと:
  - 型名の変更（`BearerLayer`、`BearerConfig`、`KeyFetchError`、`IntrospectionError` などはそのまま）と、API の振る舞いの変更。エラーの文言も変えない。ただし User-Agent の文字列は例外として変える
  - 2 つのビルダーで同名の設定メソッド（`leeway` から `clock` までの 7 つ）の共通化。公開 API は今のまま、各ビルダーに残す
  - JWT とイントロスペクションを組み合わせた検証方式の追加
  - `komainu-adapter-http` の SSRF 対策つきクライアントとの共通化。リソースサーバーが取得する先は、設定した信頼済みの issuer なので前提が違う
  - facade `komainu` に `jwt` / `introspection` を転送する feature を足すこと。別プロセスのリソースサーバーは `komainu-resource-server` に直接依存する
  - `docs/design/` にある旧設計書（`bearer-token`、`bearer-jwt`、`bearer-introspection`、`challenge-scope` など）の旧 crate 名の修正。これは #111 で行う
  - `scripts/release.py` の `ORDER` に `komainu-adapter-http` がないなど、今回の改名と関係のないリリース手順の不備

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 1 つの crate で、旧 3 crate の公開 API をすべて提供する | §4.1 の対応表のとおり、旧 crate の公開項目がすべて新しいパスから使える（4 つのヘルパーと、方式ごとの `Clock` / `SystemClock` の再エクスポートを除く）。旧 crate のテストが、`use` と `mod common` の読み込み方の書き換え、ファイルの移動だけで通る |
| F-2 | 検証方式を feature で選べる | feature なしでは `jwt` モジュールも `introspection` モジュールもない（`komainu_resource_server::jwt::JwtVerifier` を使うとコンパイルエラー）。`--features jwt` では `jwt` だけがあり、`--features introspection` では `introspection` だけがある。feature なしでの不在は §4.4 の `compile_fail` doctest で確かめる。片方だけのときの他方の不在は、`#[cfg(feature = ...)] pub mod` の宣言で自明とし、検査しない |
| F-3 | feature がオフなら reqwest と `komainu-jose` に依存しない | `cargo tree -p komainu-resource-server -e normal --prefix none` の出力に、`reqwest ` と `komainu-jose ` で始まる行がない。`--features introspection` では `reqwest` はあるが `komainu-jose` はない。`--features jwt` では両方ある |
| F-4 | `BuildError` を方式ごとに分ける | `jwt::BuildError` と `introspection::BuildError` は別の型で、どちらもルートにはない。各バリアントと文言は今のまま |
| F-5 | ヘルパーを公開しない | `komainu_resource_server::check_server_url`、`ServerUrlKind`、`authorization_server_metadata_url`、`parse_scope` は crate の外から使えない（§4.4 の `compile_fail` doctest で確かめる） |
| F-6 | `Clock` はルートの 1 か所 | `komainu_resource_server::Clock` と `SystemClock` は使える。`jwt::Clock` と `introspection::Clock` はない（§4.4 の `compile_fail` doctest で確かめる） |
| F-7 | 共通化しても振る舞いは変わらない | 旧 `crates/bearer-jwt/tests/` と `crates/bearer-introspection/tests/` の全テスト（期待値を含む）が、`use` と `mod common` の読み込み方の書き換えだけで通る。エラーの `Display` の文言、`url` フィールドの値、`Unavailable` になる条件、送るヘッダー（`Accept` など）が今と同じ |
| F-8 | User-Agent を新しい名前にする | 両方の検証方式とも、送る HTTP リクエストの `User-Agent` が `komainu-resource-server/<CARGO_PKG_VERSION>` になる。T2 で足すテスト（§5.4 の受け入れ条件）で確かめる |
| F-9 | facade の再エクスポートを変える | `komainu` の `http` feature で、`komainu::resource_server::BearerLayer` などが使える。`komainu::bearer` はない（§4.4 の `compile_fail` doctest で確かめる）。facade は `komainu-resource-server` の `jwt` / `introspection` を有効にしない |
| F-10 | example を feature つきでビルドできる | `cargo build -p komainu-resource-server --features introspection --example mcp_server` と `cargo build -p komainu-resource-server --features jwt --example jwt_mcp_server` が通る。feature を付けずに `cargo build -p komainu-resource-server --examples` を実行しても、エラーにならずに 2 つの example を飛ばす。起動して動くことは N-3（mcp-e2e）で確かめる |
| F-11 | docs.rs で全 feature の文書が出る | `Cargo.toml` に `[package.metadata.docs.rs]` があり、`all-features = true` と `rustdoc-args = ["--cfg", "docsrs"]` が設定されている。`lib.rs` に `#![cfg_attr(docsrs, feature(doc_cfg))]` がある。nightly が手元にあれば `RUSTDOCFLAGS="--cfg docsrs" cargo +nightly doc -p komainu-resource-server --all-features --no-deps` で「Available on crate feature `jwt` only」の表示を目で確かめる（必須ではない） |
| F-12 | 文書と script が新しい名前を指す | §5.7 の各ファイルで `komainu-bearer`、`komainu-bearer-jwt`、`komainu-bearer-introspection`、`komainu::bearer`、`crates/bearer`、`crates/bearer-jwt`、`crates/bearer-introspection` が新しい名前とパスに置き換わっている（`docs/design/` の旧設計書を除く） |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | CI | feature なし、`jwt` だけ、`introspection` だけ、全 feature の 4 つの組み合わせで clippy が警告なしに通り、feature なしと全 feature でテストが通る。F-3 の依存の検査（feature なし、`introspection` だけ）も CI で行う | §5.6 のステップが `.github/workflows/ci.yml` にあり、PR の CI が通る |
| N-2 | 既存の検査 | `cargo clippy --workspace --all-targets --features pg-tests -- -D warnings` と `cargo test --workspace --features pg-tests` が今までどおり通る | CI |
| N-3 | MCP の結合確認 | `scripts/mcp-e2e/run.sh all` が通る | CI の `mcp-e2e` ジョブ |

### 2.5 前提と制約

- Rust 1.100（`rust-toolchain.toml`）、edition 2024、workspace の resolver は 3。
- workspace の全 crate は同じバージョン（`0.1.0-alpha.3`）を使う。新しい crate も `version.workspace = true` にする。
- `#![deny(missing_docs)]` を維持する。`pub mod jwt` と `pub mod introspection` にもモジュールの文書を書く。
- workspace の lint 設定（`unsafe_code = "forbid"`、`clippy::all = "warn"`）を使う。どの feature の組み合わせでも未使用の警告（`dead_code`、`unused_imports`）が出ないようにする。
- `cargo test --workspace` では、`komainu-http` の dev-dependencies が `jwt` と `introspection` を有効にする。そのため workspace 全体のビルドでは、feature の統合によって両方が有効になる。feature ごとの検査は `-p komainu-resource-server` で行う（§5.6）。

## 3. 全体構成

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| ルート（基盤） | RFC 6750 の抽出とチャレンジ、`BearerLayer`、`Authenticated`、`TokenVerifier`、RFC 9728 のメタデータ、`Clock`。旧 `komainu-bearer` の中身 | `crates/resource-server/src/` | §5.1 |
| `jwt` | RFC 9068 のローカル検証。旧 `komainu-bearer-jwt` の中身 | `crates/resource-server/src/jwt/` | §5.2 |
| `introspection` | RFC 7662 による検証。旧 `komainu-bearer-introspection` の中身 | `crates/resource-server/src/introspection/` | §5.3 |
| `remote`（非公開） | HTTP クライアントの作成、上限つきの本文読み取り、メタデータ発見のキャッシュ | `crates/resource-server/src/remote/` | §5.4 |
| 依存元 | `komainu-http`、`komainu`（facade）、`scripts/mcp-e2e`、`scripts/release.py` | 各ディレクトリ | §5.5 |

```mermaid
graph LR
  jwt --> remote
  introspection --> remote
  jwt --> root[ルート: Clock, TokenVerifier, server_url, scope]
  introspection --> root
  remote --> root
  http[komainu-http] --> root
  facade[komainu] --> root
```

`jwt`、`introspection`、`remote` と、ルートの `server_url`、`scope` の 2 モジュールは、`#[cfg(any(feature = "jwt", feature = "introspection"))]` などで必要なときだけコンパイルする（§5.1）。

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| 方式の選び方 | Cargo feature | 利用者が使わない方式の依存（reqwest、`komainu-jose`）を入れずに済む | 常に全部入れる（依存が重い） |
| docs.rs の feature 表示 | `#![cfg_attr(docsrs, feature(doc_cfg))]` | docs.rs（nightly）で `cfg` から自動で表示される。各項目に属性を書く必要がない | 手書きの「requires feature」の文 |

### 3.2 主要な流れ

統合の前後で、実行時の流れは変わらない。変わるのは次の 3 点だけ。

- `JwtVerifier` が鍵を取得するとき、`IntrospectionVerifier` がエンドポイントを発見するときに、`remote::Discovery` を通る。
- 本文の読み取りに `remote::read_body` を使う。
- 送る `User-Agent` が `komainu-resource-server/<version>` になる（F-8）。

## 4. コンポーネント間の契約

### 4.1 公開 API の対応表

旧パスから新しいパスへの対応。ここにない旧 crate の公開項目はない。

| 旧パス | 新しいパス | feature |
|---|---|---|
| `komainu_bearer::{Authenticated, BearerRejection, Challenge, ChallengeError, BearerConfig, BearerConfigError, BearerError, InvalidRequestReason, BearerToken, bearer_from_form, bearer_from_headers, BearerLayer, BearerService, ProtectedResourceMetadata, ProtectedResourceMetadataError, BoxFuture, TokenVerifier, VerifiedToken, VerifyError}` | `komainu_resource_server::<同じ名前>` | なし |
| `komainu_bearer::{Clock, SystemClock}` | `komainu_resource_server::{Clock, SystemClock}` | なし |
| `komainu_bearer::{parse_scope, ServerUrlKind, authorization_server_metadata_url, check_server_url}` | なし（`pub(crate)`） | — |
| `komainu_bearer_jwt::{JwtVerifier, JwtVerifierBuilder, KeySource, BuildError, KeyFetchError, Algorithm, JwkSet}` | `komainu_resource_server::jwt::<同じ名前>` | `jwt` |
| `komainu_bearer_jwt::{Clock, SystemClock}` | なし（ルートを使う） | — |
| `komainu_bearer_introspection::{IntrospectionVerifier, IntrospectionVerifierBuilder, IntrospectionEndpoint, ClientCredentials, ClientAuthMethod, BuildError, IntrospectionError}` | `komainu_resource_server::introspection::<同じ名前>` | `introspection` |
| `komainu_bearer_introspection::{Clock, SystemClock}` | なし（ルートを使う） | — |
| `komainu::bearer` | `komainu::resource_server` | `komainu` の `http` |

`jwt::{Algorithm, JwkSet}` は、今と同じく `komainu_jose` からの再エクスポートとして残す。

### 4.2 `Cargo.toml`

`crates/resource-server/Cargo.toml`:

```toml
[package]
name = "komainu-resource-server"
description = "Resource server support for komainu access tokens: RFC 6750 bearer tokens, RFC 9728 protected resource metadata, and token verification by RFC 9068 JWT or RFC 7662 introspection"
version.workspace = true
edition.workspace = true
license.workspace = true
repository.workspace = true
readme = "README.md"
keywords = ["oauth2", "resource-server", "bearer", "jwt", "introspection"]
categories = ["authentication", "web-programming::http-server"]

[package.metadata.docs.rs]
all-features = true
rustdoc-args = ["--cfg", "docsrs"]

[features]
jwt = ["dep:komainu-jose", "dep:reqwest"]
introspection = ["dep:reqwest"]

[dependencies]
# 旧 komainu-bearer の依存（すべて必須）
axum.workspace = true
url.workspace = true
thiserror.workspace = true
form_urlencoded.workspace = true
tower.workspace = true
http-body-util.workspace = true
tracing.workspace = true
time.workspace = true
serde.workspace = true
serde_json.workspace = true
# 方式ごとの依存
komainu-jose = { workspace = true, optional = true }
reqwest = { workspace = true, optional = true }

[dev-dependencies]
# 旧 3 crate の dev-dependencies の和。feature は各 crate で指定していたものの和にする
tower = { workspace = true, features = ["util"] }
tokio = { workspace = true, features = ["macros", "rt-multi-thread", "net", "time"] }
axum.workspace = true
rmcp = { workspace = true, features = ["server", "macros", "transport-streamable-http-server"] }
url.workspace = true

[[example]]
name = "mcp_server"
required-features = ["introspection"]

[[example]]
name = "jwt_mcp_server"
required-features = ["jwt"]

# tests/ の各ファイルにも [[test]] を書く（§5.5 の表）

[lints]
workspace = true
```

旧 `komainu-bearer-jwt` と `komainu-bearer-introspection` が通常の依存として使っていた crate（`serde`、`serde_json`、`time`、`thiserror`、`url`、`form_urlencoded`）は、旧 `komainu-bearer` もすでに必須で使っているので、optional にはしない。dev-dependencies は旧 3 crate の和で、通常の依存と重複する `axum` と `url` もそのまま残してよい。jwt のテストが使う `komainu_jose::{jws, SigningKey, Secret, Kid}` は、optional の通常依存から使う（そのテストは `required-features = ["jwt"]` なので成り立つ）。

workspace の `Cargo.toml`:

- `members` から `crates/bearer`、`crates/bearer-jwt`、`crates/bearer-introspection` を除き、`crates/resource-server` を足す（`crates/http` の前）。
- `[workspace.dependencies]` から `komainu-bearer`、`komainu-bearer-jwt`、`komainu-bearer-introspection` を除き、`komainu-resource-server = { path = "crates/resource-server", version = "0.1.0-alpha.3" }` を足す。feature はここでは指定しない。

### 4.3 crate ルート（`src/lib.rs`）

```rust
#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

mod authenticated;
mod challenge;
mod clock;
mod config;
mod error;
mod extract;
mod layer;
mod metadata;
#[cfg(any(feature = "jwt", feature = "introspection"))]
mod remote;
#[cfg(any(feature = "jwt", feature = "introspection"))]
mod scope;
#[cfg(any(feature = "jwt", feature = "introspection"))]
mod server_url;
mod verifier;

#[cfg(feature = "introspection")]
pub mod introspection;
#[cfg(feature = "jwt")]
pub mod jwt;

pub use authenticated::{Authenticated, BearerRejection};
pub use challenge::{Challenge, ChallengeError};
pub use clock::{Clock, SystemClock};
pub use config::{BearerConfig, BearerConfigError};
pub use error::{BearerError, InvalidRequestReason};
pub use extract::{BearerToken, bearer_from_form, bearer_from_headers};
pub use layer::{BearerLayer, BearerService};
pub use metadata::{ProtectedResourceMetadata, ProtectedResourceMetadataError};
pub use verifier::{BoxFuture, TokenVerifier, VerifiedToken, VerifyError};
```

`scope` と `server_url` は、今は兄弟 crate のためだけに公開されていて、旧 `komainu-bearer` の中では使われていない（`scope.rs` は `challenge::is_scope_token` を使うが、逆向きの依存はない）。feature なしでコンパイルすると未使用の警告が出るので、`cfg` で囲む。中の項目は `pub(crate)` にする。

`mod remote;` は T2 で足す。T1 の時点の `lib.rs` は、上から `remote` の 2 行を除いたものにする。

### 4.4 不在の検査（`compile_fail` doctest）

F-2、F-5、F-6、F-9 の「ない」ことを、`compile_fail` の doctest で確かめる。

- `crates/resource-server/src/lib.rs` の末尾に `#[cfg(doctest)] mod compile_fail;` を置き、`src/compile_fail.rs` に doctest だけを持つ項目（例: `/// ```compile_fail ... ``` ` を付けた空の `pub struct`。名前は自由）を並べる。`cfg(doctest)` なので通常のビルドと文書には出ない。
- 常に置くもの（各 1 つの doctest）:
  - `use komainu_resource_server::check_server_url;`
  - `use komainu_resource_server::ServerUrlKind;`
  - `use komainu_resource_server::authorization_server_metadata_url;`
  - `use komainu_resource_server::parse_scope;`
- feature つきで置くもの（`#[cfg(...)]` を項目に付ける）:
  - `#[cfg(not(feature = "jwt"))]`: `use komainu_resource_server::jwt::JwtVerifier;`
  - `#[cfg(not(feature = "introspection"))]`: `use komainu_resource_server::introspection::IntrospectionVerifier;`
  - `#[cfg(feature = "jwt")]`: `use komainu_resource_server::jwt::Clock;`
  - `#[cfg(feature = "introspection")]`: `use komainu_resource_server::introspection::Clock;`
- 対になる「ある」ことの確認は、移したテストがコンパイルできることで足りる。
- facade（F-9）: `crates/komainu/src/lib.rs` に同じ形で `#[cfg(all(doctest, feature = "http"))] mod compile_fail;` を置き、`use komainu::bearer;` の doctest を 1 つ書く。`komainu::resource_server::jwt` の不在は確かめない（workspace 全体のテストでは feature の統合で有効になるため）。
- `compile_fail` の doctest は、エラーの理由を問わずコンパイルに失敗すれば通る。各 doctest は `use` の 1 行と `fn main() {}` だけにし、ほかの理由で失敗しないようにする。

## 5. コンポーネント詳細

### 5.1 ルート（旧 `komainu-bearer`）

- 配置: `crates/bearer/` を `git mv` で `crates/resource-server/` に移す。`src/` 直下のファイル構成は今のまま。
- 変更点:
  - `scope.rs` の `parse_scope` と、`server_url.rs` の `ServerUrlKind`、`check_server_url`、`authorization_server_metadata_url` を `pub(crate)` にする（F-5）。`pub(crate)` にしたことで不要になった公開用の文書（`///`）は残してよい。
  - `lib.rs` は §4.3 のとおりにする。
  - `layer.rs` などの文書にある `komainu_bearer` へのリンクや言及を、新しい名前に直す。
- README（`crates/resource-server/README.md`）: 旧 `crates/bearer/README.md` を書き換え、次を書く。コードブロックは書かない（どの feature でも doctest が通るように）。
  - 一段落の概要（RFC 6750 のヘルパー、RFC 9728 のメタデータ、トークンの検証方式）
  - feature の表: `jwt`（`jwt::JwtVerifier`、RFC 9068 のローカル検証）、`introspection`（`introspection::IntrospectionVerifier`、RFC 7662）。どちらも既定ではオフ。型名はリンクにせずコード表記にする（README は `include_str!` で crate の文書になり、feature なしでは intra-doc link が切れるため）
  - 同じプロセスのリソースサーバーは facade `komainu` の `komainu::resource_server` と `komainu_http::TokenServiceVerifier` を使い、別プロセスのリソースサーバーはこの crate に直接依存すること
  - 旧 README と同じく、komainu の一部であることとリポジトリへのリンク

### 5.2 `jwt`（旧 `komainu-bearer-jwt`）

- 配置: `crates/bearer-jwt/src/{claims,error,fetch,keys,verifier}.rs` を `crates/resource-server/src/jwt/` に `git mv` で移し、`crates/bearer-jwt/src/lib.rs` を `src/jwt/mod.rs` にする。
- `jwt/mod.rs`:

  ```rust
  //! <旧 crates/bearer-jwt/README.md の本文（§5.2 の「文書」を参照）>

  mod claims;
  mod error;
  mod fetch;
  mod keys;
  mod verifier;

  pub use komainu_jose::{Algorithm, JwkSet};

  pub use error::{BuildError, KeyFetchError};
  pub use verifier::{JwtVerifier, JwtVerifierBuilder, KeySource};
  ```

- 変更点:
  - `komainu_bearer::` の `use` を `crate::` に直す。
  - `crate::error` や `crate::fetch` など、旧 crate のルートを指していたパスを `super::` か `crate::jwt::` に直す。文書のリンク（`[`JwtVerifierBuilder`](crate::JwtVerifierBuilder)` など）も同様に直す。
  - `fetch.rs` の `get` と `transport` は消し、`remote::read_body` を使う（§5.4）。`parse_jwks` は `fetch.rs` に残す。`parse_metadata` は消し、`remote::Discovery` を使う。
  - `keys.rs` の `Remote` のうち、メタデータに関する部分（`Target::Discover` の `metadata_url` / `issuer`、`State` の `metadata` と `metadata_last_attempt`、`jwks_uri` の中のキャッシュ）を `remote::Discovery` に置き換える。JWKS のキャッシュ（`keys`、`last_attempt`、`fetching`、`generation`、`Fetching` のガード）は `keys.rs` に残す。`Target` は `Fixed(String)` と `Discover(Box<remote::Discovery>)` になる（introspection と揃え、`clippy::large_enum_variant` を避ける）。
  - JWKS の取得は、今の `fetch::get` と同じく `Accept: application/json` を付ける。`client.get(uri).header(reqwest::header::ACCEPT, "application/json")` を `remote::read_body` に渡す。
  - HTTP クライアントは `remote::client(self.http_timeout)` で作る。エラーは今と同じく `BuildError::HttpClient(e.to_string())`。
- 文書: 旧 `crates/bearer-jwt/README.md` の本文を `jwt/mod.rs` の `//!` に移す。次の点を直す。
  - 見出しの段を 1 段上げる（先頭の `#` の見出しを消し、`##` を `#` に、`###` を `##` にする）。
  - `Clock` が `komainu-bearer` のもので、この crate が再エクスポートしているという段落は、「`Clock` / `SystemClock` はルートの `komainu_resource_server::Clock` / `SystemClock` を使う」と書き換える。
  - 例の `use` を `komainu_resource_server::{Authenticated, BearerConfig, BearerLayer, BearerRejection}` と `komainu_resource_server::jwt::{Algorithm, JwtVerifier, KeySource}` にする。
  - 「`komainu-bearer` と `komainu-jose` だけに依存」「facade は再エクスポートしない」の段落は、「feature `jwt` で有効になる。facade `komainu` はこのモジュールを有効にしない」と書き換える。
  - example の実行コマンドは `cargo run -p komainu-resource-server --features jwt --example jwt_mcp_server` にする。

### 5.3 `introspection`（旧 `komainu-bearer-introspection`）

- 配置: `crates/bearer-introspection/src/{endpoint,error,response,verifier}.rs` を `crates/resource-server/src/introspection/` に `git mv` で移し、`lib.rs` を `src/introspection/mod.rs` にする。`http.rs` は消す。
- `introspection/mod.rs`:

  ```rust
  //! <旧 crates/bearer-introspection/README.md の本文>

  mod endpoint;
  mod error;
  mod response;
  mod verifier;

  pub use error::{BuildError, IntrospectionError};
  pub use verifier::{
      ClientAuthMethod, ClientCredentials, IntrospectionEndpoint, IntrospectionVerifier,
      IntrospectionVerifierBuilder,
  };
  ```

- 変更点:
  - `komainu_bearer::` の `use` を `crate::` に直す。旧 crate のルートを指していたパスと文書のリンクを直す。`error.rs` の文書にある `komainu_bearer::check_server_url` の言及は、`check_server_url` が非公開になるので「the URL rules (`https`, or `http` on loopback; no userinfo, query or fragment)」のような説明に置き換える。説明の中身は `server_url.rs` の規則に合わせる。この規則は `jwt` の `BuildError` など、公開する項目の文書すべてに当てはめる: `pub(crate)` になったヘルパー（`check_server_url` など）を intra-doc link にしない（`rustdoc::private_intra_doc_links` で `cargo doc -D warnings` が落ちるため）。規則を文章で書くか、リンクにしないコード表記にする。
  - `http::send` の呼び出しを `remote::read_body` に置き換える（§5.4）。
  - `endpoint.rs` の `Discovery` を消し、`remote::Discovery` を使う。`EndpointResolver` は `Fixed(String)` と `Discover(Box<remote::Discovery>)` のまま。
  - HTTP クライアントは `remote::client(self.http_timeout)` で作る。
- 文書: 旧 `crates/bearer-introspection/README.md` の本文を `introspection/mod.rs` の `//!` に移す。直し方は §5.2 と同じ。example の実行コマンドは `cargo run -p komainu-resource-server --features introspection --example mcp_server` にする。

### 5.4 `remote`（非公開の共通モジュール）

- 配置: `crates/resource-server/src/remote/mod.rs`、`remote/http.rs`、`remote/discovery.rs`。`mod.rs` で `pub(crate) use` して、`crate::remote::{client, read_body, FetchError, Discovery, DiscoveryConfig, DiscoveryError, InvalidMetadata}` として使えるようにする。
- 責務: HTTP クライアントの作成、上限つきの本文読み取り、RFC 8414 メタデータの取得・検査・キャッシュ。トークンの検証そのものと、JWKS のキャッシュは持たない。
- すべての項目は `pub(crate)` にする。公開 API には現れない。

#### 公開インターフェース（crate の中だけ）

```rust
// remote/http.rs

/// 上限つきの本文読み取りの失敗。URL は持たない（呼び出し側が自分のエラー型に写すときに足す）。
#[derive(Debug)]
pub(crate) enum FetchError {
    /// reqwest のタイムアウト（`reqwest::Error::is_timeout()` が true）。
    Timeout,
    /// 接続・送信・読み取りの失敗。`message` は `reqwest::Error` の `to_string()`。
    Transport { message: String },
    /// 200 以外の状態。リダイレクトは追わない。
    Status { status: u16 },
    /// 本文が `max_body_bytes` を超えた（`Content-Length` で分かった場合も、読みながら超えた場合も）。
    TooLarge { limit: usize },
}

/// 検証方式が共通で使う reqwest のクライアント:
/// リダイレクトを追わない（`redirect::Policy::none()`）、`timeout(http_timeout)`、
/// `User-Agent: komainu-resource-server/<CARGO_PKG_VERSION>`。
pub(crate) fn client(http_timeout: std::time::Duration) -> Result<reqwest::Client, reqwest::Error>;

/// `request` を送り、200 の応答の本文を返す。本文が `max_body_bytes` を超えたら `TooLarge`。
/// 振る舞いは今の `bearer-jwt` の `fetch::get` と `bearer-introspection` の `http::send` と同じ:
/// 状態が 200 以外なら本文を読まずに `Status`。`Content-Length` が上限を超えていたら読まずに
/// `TooLarge`。チャンクごとに足して上限を超えた時点で `TooLarge`。
pub(crate) async fn read_body(
    request: reqwest::RequestBuilder,
    max_body_bytes: usize,
) -> Result<Vec<u8>, FetchError>;
```

```rust
// remote/discovery.rs

/// `Discovery` の設定値。
#[derive(Debug, Clone, Copy)]
pub(crate) struct DiscoveryConfig {
    pub(crate) cache_ttl: time::Duration,
    pub(crate) min_refetch_interval: time::Duration,
    pub(crate) max_body_bytes: usize,
}

/// メタデータが使えない理由。各方式が今の `reason` の文字列に写す。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InvalidMetadata {
    /// 本文が JSON のオブジェクトでない。
    NotObject,
    /// `issuer` が設定の issuer とバイト単位で一致しない（ない場合を含む）。
    IssuerMismatch,
    /// `member` がない、または文字列でない。
    MissingMember,
    /// `member` の値が `check_server_url(_, ServerUrlKind::Endpoint)` を通らない。
    MemberNotAllowed,
}

#[derive(Debug)]
pub(crate) enum DiscoveryError {
    /// 有効なキャッシュがなく、前回の取得の開始から `min_refetch_interval` 経っていない。取得はしていない。
    TooSoon,
    /// 取得に失敗した。
    Fetch(FetchError),
    /// 取得できたが使えない。
    Invalid(InvalidMetadata),
}

/// issuer の RFC 8414 メタデータから、1 つのメンバー（URL）を取り出してキャッシュする。
pub(crate) struct Discovery { /* 非公開 */ }

impl Discovery {
    /// `issuer`: 呼び出し側が書いたままの issuer。メタデータの `issuer` と比べる。
    /// `metadata_url`: `authorization_server_metadata_url` で作った URL。
    /// `member`: 取り出すメンバー名（`"jwks_uri"` または `"introspection_endpoint"`）。
    /// 引数は 6 つ（`clippy::too_many_arguments` の上限 7 に収める）。
    pub(crate) fn new(
        issuer: String,
        metadata_url: String,
        member: &'static str,
        config: DiscoveryConfig,
        clock: std::sync::Arc<dyn crate::Clock>,
        client: reqwest::Client,
    ) -> Self;

    /// エラーに入れる URL。
    pub(crate) fn metadata_url(&self) -> &str;

    /// メンバーの値。有効なキャッシュがあればそれを返し、なければ取得する。
    pub(crate) async fn get(&self) -> Result<String, DiscoveryError>;
}
```

#### 振る舞い（`Discovery::get`）

今の 2 つの実装（`bearer-jwt` の `Remote::jwks_uri`、`bearer-introspection` の `Discovery::endpoint`）と同じ規則にする。

1. `now = clock.now()` を取る。
2. ロックを取り、キャッシュ `(value, fetched_at)` があって `now - fetched_at < cache_ttl` なら、`value` を返す。
3. `last_attempt` があって `now - last_attempt < min_refetch_interval` なら `TooSoon` を返す。
4. ロックを離し、`GET metadata_url`（`Accept: application/json`）を `read_body` で読む。
5. 本文を検査する: JSON のオブジェクトか（`NotObject`）、`issuer` が一致するか（`IssuerMismatch`）、`member` が文字列であるか（`MissingMember`）、その値が `check_server_url(_, ServerUrlKind::Endpoint)` を通るか（`MemberNotAllowed`）。この順で調べる。
6. ロックを取り、`last_attempt` を `max(last_attempt, now)` にする（成功・失敗によらず。並行して走った取得が古い時刻で上書きしないように）。成功なら `(value, now)` をキャッシュに入れて返す。失敗ならキャッシュは変えずにエラーを返す。

ロックは `std::sync::Mutex` で、毒されていても `into_inner()` で使う（今と同じ）。並行する取得をまとめることはしない（今と同じ）。

#### 各方式でのエラーの写し方

| `remote` のエラー | `jwt::KeyFetchError`（`url` は取得した URL） | `introspection::IntrospectionError`（`url` は取得した URL） |
|---|---|---|
| `FetchError::Timeout` | `Timeout { url }` | `Timeout { url }` |
| `FetchError::Transport { message }` | `Transport { url, message }` | `Transport { url, message }` |
| `FetchError::Status { status }` | `Status { url, status }` | `Status { url, status }` |
| `FetchError::TooLarge { limit }` | `TooLarge { url, limit }` | `TooLarge { url, limit }` |
| `InvalidMetadata::NotObject` | `InvalidMetadata { url, reason: "not a JSON object" }` | `InvalidMetadata { url, reason: "not a JSON object" }` |
| `InvalidMetadata::IssuerMismatch` | `reason: "issuer does not match"` | `reason: "issuer does not match"` |
| `InvalidMetadata::MissingMember` | `reason: "missing jwks_uri"` | `reason: "missing introspection_endpoint"` |
| `InvalidMetadata::MemberNotAllowed` | `reason: "jwks_uri is not allowed"` | `reason: "introspection_endpoint is not allowed"` |
| `DiscoveryError::TooSoon` | `cached` では `Unavailable`、`refresh` では `Ok(KeysOutcome::RefetchTooSoon)`（今の `jwks_uri` が `Ok(None)` を返していた場合と同じ） | `Unavailable { url: metadata_url }` |

`url` には、メタデータのときは `Discovery::metadata_url()` を、JWKS とイントロスペクションのときはその URL を入れる（今と同じ）。写す関数は各方式の `error.rs` に、`pub(crate)` の関数（例: `fn from_fetch(url: &str, e: FetchError) -> KeyFetchError`）として置く。`From` の実装にはしない（URL を足す必要があるため）。

#### 受け入れ条件

- 旧 `crates/bearer-jwt/tests/fetch.rs` と `crates/bearer-introspection/tests/discover.rs` のテストが、期待値を変えずに通る（F-7）。
- `remote/http.rs` に、`read_body` の単体テストは足さない。上の 2 つのテストファイルが、上限・状態・タイムアウトの各場合を通しているため。
- User-Agent のテストを 2 つ足す（F-8）: `tests/jwt_fetch.rs` に JWKS の取得、`tests/introspection_verify.rs` にイントロスペクションの要求で、テストサーバーが受け取った `User-Agent` が `concat!("komainu-resource-server/", env!("CARGO_PKG_VERSION"))` と一致することを確かめる。テストサーバーの作りは各ファイルの既存のテストに合わせる。
- `jwt` だけ、または `introspection` だけで clippy が警告なしに通る。

### 5.5 テスト、example、依存元

#### テストと example の移動

`git mv` で移し、ファイル名に方式の接頭辞を付ける。

| 旧パス | 新しいパス | `required-features` |
|---|---|---|
| `crates/bearer/tests/layer.rs` | `crates/resource-server/tests/layer.rs` | なし |
| `crates/bearer/tests/metadata.rs` | `crates/resource-server/tests/metadata.rs` | なし |
| `crates/bearer-jwt/tests/fetch.rs` | `crates/resource-server/tests/jwt_fetch.rs` | `["jwt"]` |
| `crates/bearer-jwt/tests/verify.rs` | `crates/resource-server/tests/jwt_verify.rs` | `["jwt"]` |
| `crates/bearer-jwt/tests/common/mod.rs` | `crates/resource-server/tests/common/jwt.rs` | — |
| `crates/bearer-introspection/tests/build.rs` | `crates/resource-server/tests/introspection_build.rs` | `["introspection"]` |
| `crates/bearer-introspection/tests/discover.rs` | `crates/resource-server/tests/introspection_discover.rs` | `["introspection"]` |
| `crates/bearer-introspection/tests/verify.rs` | `crates/resource-server/tests/introspection_verify.rs` | `["introspection"]` |
| `crates/bearer-introspection/tests/common/mod.rs` | `crates/resource-server/tests/common/introspection.rs` | — |
| `crates/bearer-jwt/examples/jwt_mcp_server.rs` | `crates/resource-server/examples/jwt_mcp_server.rs` | `["jwt"]` |
| `crates/bearer-introspection/examples/mcp_server.rs` | `crates/resource-server/examples/mcp_server.rs` | `["introspection"]` |

- `tests/` の 7 つのテストファイルすべてに、`Cargo.toml` で `[[test]] name = "<ファイル名>"` を書く。`required-features` は上の表のとおり（「なし」なら書かない）。
- 共通ヘルパーは、各テストで `#[path = "common/jwt.rs"] mod common;`（introspection は `common/introspection.rs`）として読み込む。今の `use common::*;` はそのまま使える。
- `use komainu_bearer::...` を `use komainu_resource_server::...` に、`use komainu_bearer_jwt::...` を `use komainu_resource_server::jwt::...` に、`use komainu_bearer_introspection::...` を `use komainu_resource_server::introspection::...` に直す。`Clock` は `komainu_resource_server::Clock` から取る。
- example の冒頭の文書（`//!`）にある旧 crate 名をすべて新しい名前に直す。`cargo run` のコマンドは `-p komainu-resource-server --features <方式>` にする。

#### `komainu-http`

- `[dependencies]` の `komainu-bearer.workspace = true` を `komainu-resource-server.workspace = true` にする（feature なし）。
- `[dev-dependencies]` の `komainu-bearer-jwt` と `komainu-bearer-introspection` を消し、`komainu-resource-server = { workspace = true, features = ["jwt", "introspection"] }` を足す。
- `src/bearer.rs`、`src/registration.rs` と、`tests/bearer.rs`、`tests/bearer_jwt.rs`、`tests/bearer_introspection.rs` の `use` と文書を新しいパスに直す。テストファイルの名前は変えない。

#### `komainu`（facade）

- `[features]` の `http` を `["dep:komainu-http", "dep:axum", "dep:komainu-resource-server"]` にする。
- `[dependencies]` の `komainu-bearer = { workspace = true, optional = true }` を `komainu-resource-server = { workspace = true, optional = true }` にする（feature なし）。
- `src/lib.rs`: `pub use komainu_bearer as bearer;` を `pub use komainu_resource_server as resource_server;` にする。crate の文書の feature 表の `[`bearer`]: Bearer token helpers and protected resource metadata` を `[`resource_server`]: Bearer token helpers and protected resource metadata (without the `jwt` and `introspection` verifiers)` にする。
- `src/builder.rs` の文書と `komainu_bearer::` のパス、`examples/resource_server.rs`、`tests/resource_server.rs` の `komainu::bearer` を、新しいパスに直す。

#### script

- `scripts/mcp-e2e/run.sh` の 87〜88 行目を、次のようにする。続く行で example のバイナリを `target/debug/examples/<名前>` から探している箇所は、名前が変わらないのでそのまま。

  ```sh
  cargo build -p komainu-resource-server --features introspection --example mcp_server
  cargo build -p komainu-resource-server --features jwt --example jwt_mcp_server
  ```

- `scripts/release.py` の `ORDER` から `komainu-bearer`、`komainu-bearer-jwt`、`komainu-bearer-introspection` を消し、同じ位置（`komainu-adapter-postgres` の後、`komainu-http` の前）に `komainu-resource-server` を足す。`scripts/test_release.py` は `release.ORDER` を参照しているので変更は要らないが、`python3 -m unittest discover -s scripts -p 'test_*.py'` が通ることを確かめる。

### 5.6 CI

`.github/workflows/ci.yml` の `check` ジョブで、`cargo test -p komainu --no-default-features ...` の行の後に、次のステップを足す。

```yaml
      - run: cargo clippy -p komainu-resource-server --all-targets -- -D warnings
      - run: cargo clippy -p komainu-resource-server --all-targets --features jwt -- -D warnings
      - run: cargo clippy -p komainu-resource-server --all-targets --features introspection -- -D warnings
      - run: cargo clippy -p komainu-resource-server --all-targets --all-features -- -D warnings
      - run: cargo test -p komainu-resource-server
      - run: cargo test -p komainu-resource-server --all-features
      - name: komainu-resource-server without features depends on neither reqwest nor komainu-jose
        run: |
          deps=$(cargo tree -p komainu-resource-server -e normal --prefix none)
          if grep -E '^(reqwest|komainu-jose) ' <<<"$deps"; then exit 1; fi
      - name: komainu-resource-server with introspection does not depend on komainu-jose
        run: |
          deps=$(cargo tree -p komainu-resource-server -e normal --prefix none --features introspection)
          if grep -E '^komainu-jose ' <<<"$deps"; then exit 1; fi
```

- `cargo test -p komainu-resource-server`（feature なし）は、§4.4 の feature なしの `compile_fail` doctest を走らせるために要る。
- `cargo tree -p` は、選んだパッケージだけで feature を解決する（workspace の他の crate の dev-dependencies による統合は受けない）。実装時に、`--features jwt` を付けると 2 つの `grep` がそれぞれ見つけることを手で確かめ、検査が空振りしていないことを確認する。
- `release.yml` は `cargo clippy --workspace` と `cargo test --workspace` だけなので変えない。

### 5.7 文書

次のファイルの旧 crate 名とパスを置き換える。行の意味は変えない。ソースのパスにある行番号（例: `layer.rs`, line 157）は、移動後のファイルで指している行がずれていれば直す。

| ファイル | 直すこと |
|---|---|
| `README.md`（ルート） | 機能の箇条書き（38、45、50 行目あたり）、JWT の検証の節（393〜394 行目）、example の一覧（450 行目）、crate の表（466〜468 行目）。crate の表は `komainu-resource-server` の 1 行にまとめ、「RFC 6750 helper ... ; `jwt` feature: `JwtVerifier` ...; `introspection` feature: `IntrospectionVerifier` ...」と書く。README へのリンク（`crates/bearer-jwt/README.md` など）は、リポジトリ内のモジュールのソース（`crates/resource-server/src/jwt/mod.rs`、`crates/resource-server/src/introspection/mod.rs`。`crates/bearer/README.md` は `crates/resource-server/README.md`）に変える |
| `docs/mcp.md` | 17〜19、108、128〜136、186、199〜200 行目あたりの crate 名、example のパス、`cargo run` のコマンド（`--features` を付ける）、README へのリンク（上と同じくリポジトリ内のソースに） |
| `docs/security/*.md` | `mcp-authorization.md`、`rfc6750.md`、`rfc7591.md`、`rfc7592.md`、`rfc7662.md`、`rfc8414.md`、`rfc9068.md`、`rfc9700.md`、`rfc9728.md` の crate 名、ソースとテストのパス（`crates/bearer/src/...` → `crates/resource-server/src/...`、`crates/bearer-jwt/src/...` → `crates/resource-server/src/jwt/...`、`crates/bearer-jwt/tests/verify.rs` → `crates/resource-server/tests/jwt_verify.rs` など、§5.5 の表のとおり）、`komainu::bearer` |
| `scripts/mcp-e2e/README.md` | 14〜15 行目の example のパス |
| `CHANGELOG.md` | Unreleased の項目にある旧 crate 名を、その場で新しい名前に書き換える（旧 crate は未公開なので、統合したこと自体の項目は足さない）。`komainu-bearer` の項目は `komainu-resource-server`、`komainu-bearer-jwt` の項目は「`komainu-resource-server` の `jwt` feature（`komainu_resource_server::jwt`）」、`komainu-bearer-introspection` の項目は「`introspection` feature」とする。`cargo run` のコマンドと `komainu::bearer` も直す。`Clock` と `SystemClock` は方式の項目から外し、`komainu-resource-server` の項目に残す。`ServerUrlKind`、`check_server_url`、`authorization_server_metadata_url`、`parse_scope` を挙げている項目（「`komainu-bearer`: the shared parts for token verifiers ...」）は、`Clock` と `SystemClock` だけを残す形に書き直す。Changed にある「`komainu_bearer_jwt::Clock` / `SystemClock` を `komainu_bearer::Clock` などの再エクスポートにした」項目（651〜652 行目あたり）は削除する（`jwt::Clock` 自体がなくなり、旧 crate も未公開のため） |
| `docs/releasing.md` | crate の一覧、冒頭の数、43 行目あたりの「each of the nine crates」の数を、`scripts/release.py` の `ORDER` と同じにする（`komainu-adapter-http` が `ORDER` にないことはスコープ外なので、一覧も `ORDER` に合わせる） |

`docs/design/` の旧設計書は直さない（#111 で直す）。`grep -rn "komainu-bearer\|komainu_bearer\|komainu::bearer\|crates/bearer" --include=*.md --include=*.rs --include=*.toml --include=*.sh --include=*.py --include=*.yml . | grep -v '^./docs/design/' | grep -v '^./target/'` の結果が空になることで確かめる。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
  T1 --> T3
  T2 --> T4
```

### T1. crate の統合と依存元の付け替え

- 依存: なし
- 対象: `Cargo.toml`（workspace）、`Cargo.lock`、`crates/bearer*/` → `crates/resource-server/`（§5.1〜§5.3 のうち `remote` 以外、§5.5 のテストと example）、`crates/http/`、`crates/komainu/`、`scripts/mcp-e2e/run.sh`、`scripts/release.py`
- 内容: 3 crate を 1 つにまとめ、feature、`pub(crate)`、`Clock` の一本化、モジュールの文書、README、docs.rs の設定、`required-features`、§4.4 の `compile_fail` doctest（`komainu` の分を含む）を入れる。依存元を付け替える（F-1、F-2、F-3、F-4、F-5、F-6、F-9、F-10、F-11）。`lib.rs` には `mod remote;` をまだ入れない（§4.3）。この時点では `fetch::get` と `http::send`、2 つのメタデータ発見はそのまま各モジュールに残してよい。User-Agent はこのタスクで `komainu-resource-server/` にし、§5.4 の受け入れ条件にある User-Agent のテスト 2 つもこのタスクで足す（F-8。公開 API 経由なので `remote` がなくても書ける。T2 で `remote::client` に移す）
- 完了条件:
  - `crates/bearer`、`crates/bearer-jwt`、`crates/bearer-introspection` がない
  - §5.6 のコマンド（clippy 4 つ、test 2 つ、`cargo tree` の検査 2 つ）がすべて通る
  - §4.4 の `compile_fail` doctest が走って通る。`cargo test -p komainu-resource-server --doc` の出力で、`compile_fail` の行が feature なしで 6 件、`--all-features` で 6 件あることを目で確かめる。`cargo test -p komainu --doc` で 1 件あることも確かめる
  - User-Agent のテスト 2 つが通る
  - `cargo clippy --workspace --all-targets --features pg-tests -- -D warnings` と `cargo test --workspace` が通る（PostgreSQL のテストは環境があれば `--features pg-tests` も）
  - `cargo build -p komainu-resource-server --examples` が成功する（feature なしなら example を飛ばす）
  - `RUSTDOCFLAGS="-D warnings" cargo doc -p komainu-resource-server --all-features --no-deps` が通る
- 検証: 上のコマンド。`python3 -m unittest discover -s scripts -p 'test_*.py'`

注: §5.2・§5.3 の変更点のうち、`remote` に関わるもの（`fetch::get` / `transport` / `parse_metadata` の削除、`http.rs` の削除、`remote::Discovery` への置き換えと `Box<remote::Discovery>`、JWKS の `Accept` を呼び出し側で付けること、`remote::client` での作成、`remote` のエラーの写し方）は T2 で行い、それ以外（ファイルの移動、`use` とパスとリンクの書き換え、`Clock`、文書の移動）は T1 で行う。

### T2. 本文読み取りとメタデータ発見の共通化

- 依存: T1
- 対象: `crates/resource-server/src/remote/`（新規）、`src/lib.rs`、`src/jwt/{fetch,keys,verifier,error}.rs`、`src/introspection/{endpoint,verifier,error}.rs`、`src/introspection/http.rs`（削除）
- 内容: §5.4 のとおり `remote` を作り、2 つの方式から使う。`lib.rs` に `mod remote;` を足す。§5.2・§5.3 の変更点のうち T2 の分（T1 の後の注）を行う（F-7、F-8）
- 完了条件:
  - `src/jwt/fetch.rs` に `get` がなく、`src/introspection/http.rs` がない。メタデータの取得・検査・キャッシュの実装が `remote/discovery.rs` だけにある
  - T1 で足した User-Agent のテスト 2 つが変えずに通る
  - T1 の完了条件のコマンドがすべて通る。旧 `bearer-jwt` と `bearer-introspection` から移したテストの期待値は変えていない
- 検証: §5.6 のコマンド、`cargo test --workspace`

### T3. CI

- 依存: T1
- 対象: `.github/workflows/ci.yml`
- 内容: §5.6 のステップを足す（N-1）
- 完了条件: 足したステップを手元で順に実行して通る。`cargo tree` の検査は `--features jwt` を付けると失敗する（空振りしていない）ことを確かめる
- 検証: §5.6 のコマンドを手元で実行する。PR の CI が通る

### T4. 文書

- 依存: T2
- 対象: `README.md`、`docs/mcp.md`、`docs/security/*.md`、`scripts/mcp-e2e/README.md`、`CHANGELOG.md`、`docs/releasing.md`
- 内容: §5.7 のとおり直す（F-12）
- 完了条件: §5.7 の `grep` の結果が空。文書中の `crates/resource-server/...` へのリンク先のファイルが存在する。行番号の参照が、移動後のファイルで同じ内容を指している。`docs/releasing.md` の crate の一覧と数が `scripts/release.py` の `ORDER` と一致する
- 検証: §5.7 の `grep`。リンク先のパスを `ls` で確かめる

## 7. 未決事項

なし。
