# komainu-adapter-reqwest への改名と公開順の検証 設計書

- 状態: レビュー済み
- 最終更新: 2026-12-01
- 関連: [Issue #114](https://github.com/ryoshrimp/komainu/issues/114)（`komainu-adapter-http` を `komainu-adapter-reqwest` に改名する）、[Issue #87](https://github.com/ryoshrimp/komainu/issues/87)（リリーススクリプトの公開順に `komainu-adapter-http` が入っていない）、[Issue #35](https://github.com/ryoshrimp/komainu/issues/35)（トラッキング）、[docs/releasing.md](../../releasing.md)、[Bearer トークンヘルパー設計書](../bearer-token/README.md) §2.2

## 1. 概要

`komainu-adapter-http`（reqwest による SSRF 対策つきの `jwks_uri` とクライアント ID メタデータ文書の取得）は 0.1.0-alpha.3 のあとに足した未公開の crate で、名前が `komainu-http` と紛らわしく、ほかの adapter（`postgres` / `std`）の命名とも揃っていない。これを `komainu-adapter-reqwest` に改名し、`komainu` の feature `jwks-uri` も `reqwest` に改名する。どちらも未公開なので旧名との互換は取らない。

あわせて `scripts/release.py` の `ORDER` に新しい名前を足し、`ORDER` とワークスペースの食い違い（漏れ・未知の名前・依存順の誤り）を、cargo や crates.io を呼ぶ前に検出して止めるようにする。次のリリース（0.1.0-alpha.4）より前に終える。

## 2. 要件

### 2.1 利用者と目的

- komainu をライブラリとして組み込む開発者: 取得処理の crate と feature を、ほかの adapter と同じ「実装技術の名前」で選べる。
- リリース担当者: 公開対象の crate を `ORDER` に足し忘れたり、依存より前に並べたりしたとき、公開を始める前（CI の単体テストと dry-run）で気づける。

### 2.2 スコープ

- やること:
  - `crates/adapter-http` を `crates/adapter-reqwest` に移し（`git mv`）、crate 名を `komainu-adapter-reqwest` にする。description・keywords・crate の README・crate の doc コメントを、JWKS とクライアント ID メタデータ文書の両方を表す内容にする
  - `komainu` の feature `jwks-uri` を `reqwest` に、再エクスポート `komainu::adapter_http` を `komainu::adapter_reqwest` に変える
  - 旧名を使う生きた文書とコードを直す（§5.1 の一覧）
  - `scripts/release.py` の `ORDER` に `komainu-adapter-reqwest` を足し、`ORDER` の検証を足す。`scripts/test_release.py` にテストを足す
  - `docs/releasing.md` の公開順の一覧と説明を `ORDER` と一致させる
- やらないこと:
  - 型名（`ReqwestJwksFetcher`、`ReqwestMetadataDocumentFetcher`、`JwksFetcherConfig`、`MetadataDocumentFetcherConfig`、`BuildError` など）と振る舞いの変更。`komainu::BuildError` の変種名 `JwksFetcher` / `MetadataDocumentFetcher` も変えない
  - 旧名（crate 名・feature 名・再エクスポート名）の互換の別名
  - `komainu-adapter-std` への統合、リソースサーバー向け crate の取得処理との共通化
  - 過去の設計書（`docs/design/` の既存のもの）の旧名の書き換え。当時の記録として残す
  - CHANGELOG に「改名した」という行を足すこと（未公開なので、Unreleased の既存の行を新しい名前に書き換えるだけにする）
  - `cargo publish` を実際に試すこと
  - 新しい crate の初回公開と Trusted Publishing の設定手順の変更。`docs/releasing.md` の「A brand-new crate must be published once manually ...」の既存の手順で足りる（一覧の crate 数を直すだけ）

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | crate 名が `komainu-adapter-reqwest` になる | `cargo metadata --no-deps --format-version 1` のワークスペースメンバーに `komainu-adapter-reqwest` があり `komainu-adapter-http` がない。パッケージのディレクトリは `crates/adapter-reqwest` |
| F-2 | crate の説明が両方の取得を表す | `crates/adapter-reqwest/Cargo.toml` の `description` と `keywords` が §4.1 と一致する |
| F-3 | feature と再エクスポートの名前が変わる | `komainu` の `[features]` が `default = ["http", "postgres", "std", "reqwest"]` と `reqwest = ["dep:komainu-adapter-reqwest"]` を持ち、`jwks-uri` を持たない。`komainu::adapter_reqwest::ReqwestMetadataDocumentFetcher` で参照できる |
| F-4 | 振る舞いは変わらない | CI（`.github/workflows/ci.yml` の `check` ジョブ）と同じ `cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo test --workspace --features pg-tests`、`cargo test -p komainu --no-default-features --features http,std --test builder` が通る。Rust のテスト（`cargo test` の対象）の期待値は §4.2 の文言の 1 か所以外変えない |
| F-5 | `reqwest` なしのエラー文言が新しい feature 名を指す | `reqwest` なしで CIMD を有効にし fetcher を渡さずに `build()` した `BuildError::MissingMetadataDocumentFetcher` の `to_string()` が §4.2 の文言と一致する |
| F-6 | 生きた文書とコードに旧名が残らない | §5.1 の検証コマンドの `grep` が何も出さない |
| F-7 | `ORDER` が公開対象の crate をすべて依存順に含む | 実際のワークスペースで `release.check_order` が空のリストを返す（`scripts/test_release.py` のテスト）。`python3 scripts/release.py` の dry-run が `komainu-adapter-reqwest` を含む 13 行の計画を出す |
| F-8 | `ORDER` の食い違いで公開前に止まる | 漏れ・未知の名前・重複・公開対象外の名前・依存順の誤りのどれかがあると、`release.release()` は dry-run でも `--publish` でも、計画を出力する前、`subprocess.run` と `published` を一度も呼ばずに `RuntimeError` を投げる。メッセージは見つけた問題をすべて含む（§4.3） |

### 2.4 非機能要件

該当なし。

### 2.5 前提と制約

- Rust 2024 edition、ワークスペースは全 crate で版を共有（`0.1.0-alpha.3`）。`komainu-adapter-reqwest` は crates.io で空いている（2026-12-01 に確認）。
- `scripts/release.py` は Python 3 の標準ライブラリだけを使う。CI（`.github/workflows/ci.yml:46`、`release.yml:36`）は `python3 -m unittest discover -s scripts -p 'test_*.py'` を実行し、CI には cargo がある。
- crates.io の keywords は 5 個まで、各 20 文字以内で、英数字・`-`・`_`・`+` だけ。

## 3. 全体構成

| コンポーネント | 責務 | 配置 | 詳細 |
|---|---|---|---|
| `komainu-adapter-reqwest` | SSRF 対策つきの `jwks_uri` とメタデータ文書の取得（中身は変えない） | `crates/adapter-reqwest` | §5.1 |
| `komainu` facade | feature `reqwest` で上の crate を再エクスポートし、ビルダーの既定の fetcher に使う | `crates/komainu` | §5.1 |
| `komainu-server` | `komainu::adapter_reqwest` を使って fetcher を配線する | `crates/server/src/wiring.rs` | §5.1 |
| リリーススクリプト | `ORDER` の検証と公開 | `scripts/release.py` | §5.2 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| feature 名 | `reqwest` | `postgres` / `std` と同じく adapter の実装技術の名前に合わせる | `fetch`（用途の名前。ほかの feature と命名規則がずれる）、`jwks-uri` のまま（CIMD の取得も配線しており名前が中身とずれる） |
| `ORDER` の検証 | `cargo metadata` の結果から過不足と依存順を検証 | 追加の依存なしに、足し忘れと並べ間違いの両方を公開前に検出できる | 漏れだけの検証（並べ間違いは公開の途中で初めて分かる） |

### 3.2 主要な流れ

`release.release(publish)`:

1. `cargo metadata --no-deps --format-version 1 --locked` を読み、ワークスペースメンバーを `packages`（名前→パッケージ）にする（既存）。
2. `problems = check_order(packages)`。空でなければ `RuntimeError` を投げる（新規。ここより前に出力・外部呼び出しはしない）。
3. 計画を出力し、dry-run か公開を行う（既存）。

## 4. コンポーネント間の契約

### 4.1 crate のメタデータ

`crates/adapter-reqwest/Cargo.toml`（ほかの行は今のまま）:

```toml
[package]
name = "komainu-adapter-reqwest"
description = "SSRF-safe fetchers of JWK Sets and OAuth client ID metadata documents for komainu, built on reqwest"
keywords = ["oauth2", "jwks", "ssrf", "client-metadata", "reqwest"]
```

ルートの `Cargo.toml`:

- `members` の `"crates/adapter-http"` を `"crates/adapter-reqwest"` にする（位置は同じ）。
- `[workspace.dependencies]` の行を `komainu-adapter-reqwest = { path = "crates/adapter-reqwest", version = "0.1.0-alpha.3" }` にする（位置は同じ）。

`crates/komainu/Cargo.toml`:

```toml
[features]
default = ["http", "postgres", "std", "reqwest"]
reqwest = ["dep:komainu-adapter-reqwest"]

[dependencies]
komainu-adapter-reqwest = { workspace = true, optional = true }
```

`Cargo.lock` は `cargo build` で更新されたものをそのままコミットする。

### 4.2 Rust の公開名

- `crates/komainu/src/lib.rs`: `#[cfg(feature = "reqwest")] pub use komainu_adapter_reqwest as adapter_reqwest;`（`komainu::adapter_http` は消す。別名は残さない）
- `#[cfg(feature = "jwks-uri")]` はすべて `#[cfg(feature = "reqwest")]` に、`komainu_adapter_http::` はすべて `komainu_adapter_reqwest::` にする（`crates/komainu/src/builder.rs`、`crates/komainu/tests/builder.rs`）。
- `BuildError::MissingMetadataDocumentFetcher` の `#[error]` 文言と doc コメントの `jwks-uri` を `reqwest` にする。新しい文言:

  ```text
  a metadata document fetcher is required when client ID metadata documents are enabled; enable the `reqwest` feature or call KomainuBuilder::with_metadata_document_fetcher
  ```

  `crates/komainu/tests/builder.rs` の同じ文言の期待値も合わせる。同ファイルの `mod metadata_document_without_jwks_uri` は `mod metadata_document_without_reqwest` にする。

### 4.3 `scripts/release.py`

`ORDER`（`komainu-adapter-std` の直後に足す。ほかは今の順のまま）:

```python
ORDER = (
    "komainu-jose",
    "komainu-domain",
    "komainu-application",
    "komainu-adapter-std",
    "komainu-adapter-reqwest",
    "komainu-testkit",
    "komainu-adapter-postgres",
    "komainu-bearer",
    "komainu-bearer-jwt",
    "komainu-bearer-introspection",
    "komainu-http",
    "komainu",
    "komainu-server",
)
```

新しい関数:

```python
def check_order(packages, order=ORDER):
    """Return the problems of `order` against the workspace `packages` (name -> cargo metadata package)."""
```

- 引数 `packages`: `release()` が作る辞書（ワークスペースメンバーだけ。値は `cargo metadata` のパッケージ。使うキーは `name`、`publish`、`dependencies` の各要素の `name` と `req`）。`order`: 検証する並び（既定は `ORDER`。テストで差し替える）。
- 戻り値: 問題を表す英語の文字列のリスト。問題がなければ空。順序は下の表の検査の順、同じ検査の中では `order` の順（漏れは名前の昇順、依存順は crate の `order` の順のあと依存先の名前の昇順）。
- 「公開対象」は、`packages` のうち `publish` が `[]` でないもの（`publish = false` は `cargo metadata` で `[]`、制限なしは `null`）。`publish = ["other-registry"]` のような登録先の限定も公開対象に数える（今のワークスペースにはなく、`ORDER` は登録先を区別しないため、意図した扱い）。
- 検査と文言（`<name>` は crate 名、`<dep>` は依存先の crate 名）:

| 検査 | 条件 | 文言 |
|---|---|---|
| 未知の名前 | `order` の名前が `packages` にない | `unknown crate in ORDER: <name>` |
| 重複 | `order` に同じ名前が 2 回以上ある（2 回目以降ごとに 1 件） | `duplicate crate in ORDER: <name>` |
| 公開対象外 | `order` の名前の `publish` が `[]` | `crate not published but in ORDER: <name>` |
| 漏れ | 公開対象なのに `order` にない | `crate missing from ORDER: <name>` |
| 依存順 | `order` の各 crate（`packages` にあるものだけ。重複した名前は初出だけ）について、`dependencies` のうち `name` が `order` にあり `req` が `"*"` でないもの（normal・dev・build の種類も target も問わない。版指定のない path だけの依存は `cargo package` で落ちるので除く）の依存先が、その crate の初出位置より後ろ（または同じ位置）に初出する。同じ (crate, 依存先) の組は、`dependencies` に何項目あっても 1 件にまとめる | `<name> must come after <dep> in ORDER` |

新しい関数 `load_packages()`: 今の `release()` 冒頭の `cargo metadata --no-deps --format-version 1 --locked`（`cwd=ROOT, text=True`）の呼び出しと、`workspace_members` でのしぼり込みをそのまま切り出したもの。戻り値は `release()` の今の `packages` と同じ辞書。`release()` とテストの両方がこれを使う。`subprocess.check_output` は今までどおりモジュールの `subprocess` 経由で呼ぶ（既存テストの `release.subprocess.check_output` の patch がそのまま効く）。

`release()` の変更: `packages = load_packages()` の直後に `check_order(packages)` を呼び、空でなければ次の形で `RuntimeError` を投げる。計画の出力、`subprocess.run`、`published` はその後に置く（今の `plan` を作る行は検証の後に移す）。

```python
raise RuntimeError("ORDER does not match the workspace:\n" + "\n".join(f"- {p}" for p in problems))
```

## 5. コンポーネント詳細

### 5.1 改名（crate・feature・文書）

変えるもの（中身は名前の置き換え。行の意味は変えない）:

| ファイル | 変更 |
|---|---|
| `crates/adapter-http/` → `crates/adapter-reqwest/` | `git mv`。`Cargo.toml` は §4.1 |
| `crates/adapter-reqwest/README.md` | 見出しを `# komainu-adapter-reqwest`、1 文目を「SSRF-safe fetchers of `jwks_uri` JWK Sets and client ID metadata documents, built on reqwest.」にする |
| `crates/adapter-reqwest/src/lib.rs` | crate の doc コメントに旧 crate 名や feature 名があれば新しい名前にする（今の 1 行目はすでに両方を表しているので、そのままでよい） |
| `crates/adapter-reqwest/tests/fetch.rs` | `komainu_adapter_http` → `komainu_adapter_reqwest` |
| ルート `Cargo.toml`、`crates/komainu/Cargo.toml`、`Cargo.lock` | §4.1 |
| `crates/komainu/src/lib.rs` | §4.2。あわせて crate doc の `# Features` の表の `http` の行の後に `` | `reqwest` (default) | [`adapter_reqwest`]: SSRF-safe fetchers of `jwks_uri` and client ID metadata documents; the builder's default fetchers | `` を足す |
| `crates/komainu/src/builder.rs`、`crates/komainu/tests/builder.rs` | §4.2。doc コメントの `jwks-uri` も `reqwest` に |
| `crates/server/src/wiring.rs` | `komainu::adapter_http` → `komainu::adapter_reqwest` |
| `README.md` | CIMD の手順 3 の `` `jwks-uri` feature `` → `` `reqwest` feature ``。crate 一覧の表の行を `` | `komainu-adapter-reqwest` | `ReqwestJwksFetcher` and `ReqwestMetadataDocumentFetcher`, which fetch client `jwks_uri` and client ID metadata documents | `` にし、`komainu-adapter-std` の行の直後に移す |
| `docs/getting-started.md` | `` `jwks-uri` feature `` → `` `reqwest` feature `` |
| `docs/security/client-id-metadata-document.md`、`docs/security/mcp-authorization.md` | `jwks-uri` feature → `reqwest` feature、リンク先 `crates/adapter-http/` → `crates/adapter-reqwest/` |
| `CHANGELOG.md` の `[Unreleased]` | `komainu-adapter-http` → `komainu-adapter-reqwest`、feature の `jwks-uri` → `reqwest` の名前の置き換えだけ（「The new crate ... with `ReqwestJwksFetcher`」の行も文は変えない。メタデータ文書の fetcher は同じ Unreleased の別の行が書いている）。CLI のオプション `--jwks-uri` やメンバー名 `jwks_uri` は変えない |

変えないもの: `docs/design/` の既存の設計書、CLI オプション `--jwks-uri`、JSON メンバー・DB 列の `jwks_uri`、型名とエラーの変種名。

検証（F-6）: 次が何も出さない。

```sh
git grep -nE 'adapter[-_]http|"jwks-uri"|`jwks-uri`|^jwks-uri[[:space:]]*=' -- . ':!docs/design' ':!CHANGELOG.md'
git grep -nE 'adapter[-_]http|`jwks-uri` feature' -- CHANGELOG.md
```

### 5.2 リリーススクリプトと手順書

- `scripts/release.py`: §4.3。
- `scripts/test_release.py`:
  - fixture の `metadata()` は各パッケージに `"publish": None` と `"dependencies": []` を持たせ、`komainu-extra` は `"publish": []`（公開対象外）にする。これで既存のテストは検証を通る。
  - 既存の `test_missing_member_fails_before_any_operation` は、期待する例外を `KeyError` から `RuntimeError` に変える。
  - 新しいテスト（`check_order` を直接呼ぶ。fixture の辞書は最小限の `name`・`publish`・`dependencies` だけ持たせる）:
    - 公開対象の漏れ、未知の名前、重複、公開対象外の名前、依存順の誤りが、それぞれ §4.3 の文言で返る
    - 複数の問題があると、すべてが返る
    - `req` が `"*"` の依存は依存順の検査から外れる（`komainu-application` → `komainu-testkit` の path だけの dev-dependency と同じ形）
    - `ORDER` 外の依存先（外部 crate）は無視される
    - `release()` で問題があると、`publish=False` / `True` のどちらでも、`run` と `published` を呼ばず、標準出力に計画を出さずに `RuntimeError` になる
    - 重複した名前・未知の名前を含む `order` でも、依存順の問題は表の定義どおりに（初出位置で、未知の名前は除いて）返る。同じ依存先が normal と dev の 2 項目にあっても 1 件になる
    - 実際のワークスペース: `release.load_packages()` で読み、`check_order` が `[]` を返す（F-7。CI で `ORDER` の足し忘れを検出する）。さらに同じ `packages` で `order=tuple(n for n in release.ORDER if n != "komainu-adapter-reqwest")` を渡すと、結果が `["crate missing from ORDER: komainu-adapter-reqwest"]` になる
- `docs/releasing.md`:
  - 冒頭の「komainu is published as nine crates」と、One-time Trusted Publishing setup の手順 2 の「each of the nine crates above」の「nine」を「thirteen」にし、番号つき一覧を §4.3 の `ORDER` と同じ 13 個・同じ順にする。
  - 冒頭の「`komainu-testkit` comes before `komainu-adapter-postgres` and `komainu-http` because ...」の段落（Before publishing 節より前）の直後に、段落を 1 つ足す: 「`scripts/release.py` checks `ORDER` against `cargo metadata` before it does anything else: every workspace crate that is published must be listed exactly once, and each crate must come after every crate it depends on with a version requirement, including dev-dependencies. Dependencies without a version requirement (path only) are dropped from the package and are not checked.」

## 6. タスク計画

2 つのタスクは同じブランチ・同じ PR で、タスクごとに 1 コミットにする。コミット本文には T1 は `Refs #114`、T2 は `Refs #87` を付ける。

```mermaid
graph LR
  T1 --> T2
```

### T1. crate と feature の改名

- 依存: なし
- 対象: §5.1 の表のファイルすべて
- 内容: F-1〜F-6
- 完了条件: §5.1 の `git grep` が何も出さず、下の検証がすべて通る
- 検証:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`
  - `cargo test --workspace --features pg-tests`（Docker が必要。Docker がなければ `cargo test --workspace` を実行し、pg-tests は PR の CI の結果で確かめる）
  - `cargo test -p komainu --no-default-features --features http,std --test builder`
  - `cargo clippy -p komainu --no-default-features --features http,std --all-targets -- -D warnings`
  - `RUSTDOCFLAGS="-D warnings" cargo doc -p komainu --no-deps`
  - §5.1 の `git grep` 2 本

### T2. `ORDER` の追加と検証

- 依存: T1（新しい crate 名を使う。実ワークスペースのテストは T1 の後でないと通らない）
- 対象: `scripts/release.py`、`scripts/test_release.py`、`docs/releasing.md`
- 内容: F-7、F-8
- 完了条件: §5.2 の単体テストがすべて通り、dry-run が `komainu-adapter-reqwest` を含む 13 行の計画を出して成功する
- 検証:
  - `python3 -m unittest discover -s scripts -p 'test_*.py'`
  - `python3 scripts/release.py`（dry-run。`cargo publish --workspace --dry-run --locked` まで成功する）

## 7. 未決事項

なし。
