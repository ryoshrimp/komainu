# fetcher のない Client ID Metadata Document 設計書

- 状態: レビュー済み
- 最終更新: 2026-11-30
- 関連: Issue #79、#75、#30、[client-id-metadata-document](../client-id-metadata-document/README.md)、[docs/security/client-id-metadata-document.md](../../security/client-id-metadata-document.md)（§8 の行と note 2）

## 1. 概要

`komainu` crate を `jwks-uri` 機能なしでビルドし、`KomainuBuilder::with_metadata_document_fetcher` で fetcher も渡さずに `ApplicationConfig::client_metadata_document.enabled = true` にすると、AS メタデータには `client_id_metadata_document_supported: true` が出るのに、URL 形式の `client_id` は未知のクライアントとして扱われる。告知と実際の振る舞いが食い違う。

この組み合わせを `KomainuBuilder::build` のエラー（`BuildError::MissingMetadataDocumentFetcher`）にする。署名を有効にしてシーラーを渡さないと `BuildError::MissingKeySealer` になるのと同じ扱いで、設定の誤りに起動時に気づけるようにする。

## 2. 要件

### 2.1 利用者と目的

- komainu をライブラリとして組み込む開発者（`default-features = false` で `jwks-uri` を外す人）: CIMD を有効にしたのに動かない状態に、起動時のエラーで気づきたい。
- komainu の AS に接続するクライアント: AS メタデータの `client_id_metadata_document_supported` を信じて URL の `client_id` を使ったとき、未知のクライアントとして拒まれないこと。

### 2.2 スコープ

- やること:
  - `KomainuBuilder::build` で、CIMD が有効なのに fetcher がない場合を `BuildError::MissingMetadataDocumentFetcher` にする
  - `jwks-uri` なしの機能の組み合わせで動くテストを `crates/komainu/tests/builder.rs` に足し、CI でその組み合わせのテストを実行する
  - rustdoc、`docs/security/client-id-metadata-document.md`、`docs/getting-started.md`、`README.md`、`CHANGELOG.md` の更新
- やらないこと:
  - `komainu_http::AppState::with_client_metadata_document(bool)` の変更（`AppState` を直接組み立てる利用者が告知の有無を決める。今のまま）
  - application 層の `ClientMetadataDocumentResolver::new(None, ..)` の扱いの変更（fetcher がなければ無効と同じに振る舞う。今のまま）
  - server バイナリの変更（`crates/server/src/wiring.rs` は有効のとき必ず fetcher を作るので影響しない）
  - 既定の機能（`jwks-uri` あり）での振る舞いの変更（有効で fetcher がなければ今までどおり `ReqwestMetadataDocumentFetcher` を既定の設定で作る）
  - 過去の設計書（`docs/design/client-id-metadata-document/README.md`）の書き換え

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | fetcher なしで CIMD を有効にするとビルドが失敗する | `jwks-uri` なしのビルドで、`enabled = true` の `ApplicationConfig` を渡し、`with_metadata_document_fetcher` を呼ばずに `build()` すると `Err(BuildError::MissingMetadataDocumentFetcher)` になる。`to_string()` は §5 の文言と一致する |
| F-2 | fetcher を渡せばビルドできる | 同じ条件で `with_metadata_document_fetcher(Arc::new(StaticMetadataDocumentFetcher::new()))` を呼ぶと `build()` は `Ok` になり、`http` 機能ありなら `metadata().client_id_metadata_document_supported` は `true` |
| F-3 | 無効なら fetcher がなくてもビルドできる | `jwks-uri` なしのビルドで `enabled = false`（既定）なら、fetcher なしでも `build()` は `Ok` になり、`http` 機能ありなら `metadata().client_id_metadata_document_supported` は `false` |
| F-4 | 既定の機能の振る舞いは変わらない | 既定の機能のビルドで、既存のテスト `the_metadata_advertises_support_only_when_enabled`、`enabled_without_a_fetcher_uses_the_reqwest_fetcher`、`a_given_fetcher_replaces_the_default`（`crates/komainu/tests/builder.rs`）がそのまま通る |
| F-5 | CI が `jwks-uri` なしの組み合わせを確かめる | `.github/workflows/ci.yml` の `check` ジョブに `cargo test -p komainu --no-default-features --features http,std --test builder` があり、F-1〜F-3 と F-7 のテストがそこで実行される |
| F-7 | 検査の順序が決まっている | `enabled = true` で署名も設定し、fetcher もシーラーも渡さないと `Err(BuildError::MissingMetadataDocumentFetcher)` になる（`MissingKeySealer` ではない） |
| F-6 | ドキュメントが新しい振る舞いを書いている | §5「ドキュメント」の各箇所から「告知が出るのに URL の `client_id` は未知になる」という記述がなくなり、代わりに `BuildError::MissingMetadataDocumentFetcher` になることが書かれている |

### 2.4 非機能要件

該当なし。

### 2.5 前提と制約

- Rust（`rust-toolchain.toml` の版、CI は 1.100）。新しい依存は足さない。
- `BuildError` は `#[non_exhaustive]` なので、変種の追加は型としては破壊的変更ではない。ただし、これまでビルドが通っていた組み合わせが失敗するようになるので、実装のコミットは `feat(komainu)!:` とし、本文に `BREAKING CHANGE:` を書く。CIMD は未リリース（`CHANGELOG.md` の `[Unreleased]` の `Added`）なので、CHANGELOG では CIMD の既存の項目に追記する。`Changed` の `Breaking (CIMD)` の各項目は既存の公開型への変更（構造体のフィールドや列挙の変種の追加）を記録するものなので、今回はそこに足さない。コミットの `!` は、main を追っている利用者向けの印として付ける。
- コミット本文には `Refs #79` を付ける。

## 3. 全体構成

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| komainu（ファサード） | ビルド時に fetcher の有無を検査する | `crates/komainu/src` | 本書 §5 |
| CI | `jwks-uri` なしの組み合わせでビルダーのテストを実行する | `.github/workflows` | 本書 §5 |
| ドキュメント | 新しい振る舞いを書く | `docs/`、`README.md`、`CHANGELOG.md` | 本書 §5 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| 食い違いの解消方法 | ビルドエラー | 設定の誤りに起動時に気づける。`MissingKeySealer` と同じ形 | 告知を止めて黙って無効にする（ビルドは通るが、設定が効いていないことに気づきにくい） |

### 3.2 主要な流れ

`KomainuBuilder::build` の中の順序（既存の手順の間に 1 つ足す）:

1. ストア、時計・乱数・ハッシャー、認証器、`HttpConfig` と `ApplicationConfig` をそろえ、`application_config.validate()`（失敗は `InvalidConfig`）
2. JWKS の fetcher を決める（既存）
3. メタデータ文書の fetcher を決める（既存。`jwks-uri` ありで有効かつ未指定なら `ReqwestMetadataDocumentFetcher` を作る）
4. **新規**: `application_config.client_metadata_document.enabled` が `true` で、手順 3 の結果が `None` なら `Err(BuildError::MissingMetadataDocumentFetcher)`
5. 署名の設定があってシーラーがなければ `Err(BuildError::MissingKeySealer)`（既存）
6. 以降は既存どおり

手順 4 は `#[cfg]` で分けずに常に行う（`jwks-uri` ありでは有効なら必ず `Some` なので、エラーにはならない）。署名とメタデータ文書の両方が欠けているときは `MissingMetadataDocumentFetcher` が返る。

## 4. コンポーネント間の契約

公開 API の変更は `komainu::BuildError` の変種の追加だけ（§5）。`komainu_http`・`komainu_application` の公開 API は変えない。

## 5. コンポーネント詳細

### komainu（ファサード）

#### 公開インターフェース

`crates/komainu/src/builder.rs` の `BuildError` に、機能によらず存在する変種を足す。置き場所は `MissingKeySealer` の直後。

```rust
/// `ApplicationConfig::client_metadata_document` is enabled but there is no fetcher: the
/// `jwks-uri` feature is off and [`KomainuBuilder::with_metadata_document_fetcher`] was not
/// called.
#[error(
    "a metadata document fetcher is required when client ID metadata documents are enabled; \
     enable the `jwks-uri` feature or call KomainuBuilder::with_metadata_document_fetcher"
)]
MissingMetadataDocumentFetcher,
```

`to_string()` は次の 1 行になる（受け入れ条件で比べる文字列）:

```text
a metadata document fetcher is required when client ID metadata documents are enabled; enable the `jwks-uri` feature or call KomainuBuilder::with_metadata_document_fetcher
```

#### rustdoc

- `KomainuBuilder::with_metadata_document_fetcher`: doc コメント全体を次にする（今の「Without a fetcher, URL client ids stay unknown clients, ... (a build without the `jwks-uri` feature that passes no fetcher).」は括弧書きまで消す）。

  ```rust
  /// Fetches client ID metadata documents. Used only when
  /// `ApplicationConfig::client_metadata_document` is enabled. Default with `jwks-uri`:
  /// `ReqwestMetadataDocumentFetcher` with its default settings. Without the `jwks-uri` feature
  /// a fetcher is required when the policy is enabled; otherwise [`KomainuBuilder::build`]
  /// returns [`BuildError::MissingMetadataDocumentFetcher`].
  ```
- `KomainuBuilder::build` の `# Errors` の段落全体を次にする。

  ```rust
  /// Returns a [`BuildError`] when the application configuration is invalid, a required part
  /// (including a part that the configuration requires, such as the key sealer or the metadata
  /// document fetcher) is missing or the password hasher cannot be created.
  ```

#### エラー

| 状況 | 返すもの | 呼び出し側の扱い |
|---|---|---|
| `client_metadata_document.enabled = true`、`jwks-uri` なし、fetcher 未指定 | `Err(BuildError::MissingMetadataDocumentFetcher)` | 起動を止める。`with_metadata_document_fetcher` で fetcher を渡すか、`jwks-uri` 機能を有効にするか、CIMD を無効にする |

#### 受け入れ条件

`crates/komainu/tests/builder.rs` に `#[cfg(not(feature = "jwks-uri"))] mod metadata_document_without_jwks_uri` を足し、次のテストを置く。`http` の有無・`std` の有無のどちらでもコンパイルできるようにする（既存の `signing` モジュールの `builder()` と同じく、`#[cfg(not(feature = "std"))]` では `super::no_std_parts`、`#[cfg(feature = "http")]` では `http_config` を足す）。fetcher は `komainu_testkit::StaticMetadataDocumentFetcher`、設定は `ApplicationConfig::new("https://auth.example.com").with_client_metadata_document(ClientMetadataDocumentPolicy::new(enabled))`。

- `enabled_without_a_fetcher_is_a_build_error`: `enabled = true`、fetcher なしで `build().err().unwrap()` が `matches!(error, BuildError::MissingMetadataDocumentFetcher)` を満たし、`error.to_string()` が上の文言と一致する（F-1）。`BuildError` は `PartialEq` を、`Komainu` は `Debug` を持たないので、既存の `signing` モジュールと同じく `.err().unwrap()` と `matches!` で書く
- `enabled_with_a_fetcher_builds_and_advertises`: `enabled = true`、fetcher ありで `let result = ….build();` とし、`assert!(result.is_ok())`。`#[cfg(feature = "http")]` では続けて `result.ok().unwrap().metadata().client_id_metadata_document_supported` が `true`（F-2）
- `disabled_without_a_fetcher_builds`: `enabled = false`、fetcher なしで同じ形にし、`assert!(result.is_ok())`。`#[cfg(feature = "http")]` では `client_id_metadata_document_supported` が `false`（F-3）
- `metadata_document_check_comes_before_the_sealer_check`: `enabled = true` かつ `with_signing(…)`（`signing` モジュールの `signing()` と同じ設定）で、fetcher もシーラーも渡さないと `MissingMetadataDocumentFetcher` になる（§3.2 の順序、F-7）

どの機能の組み合わせでも警告なしでコンパイルできること（`http` なしで未使用の変数が出ないよう、上の `result` の形にする）。

既存の `#[cfg(all(feature = "http", feature = "jwks-uri"))] mod metadata_document` のテストは変えない（F-4）。例外として、`enabled_without_a_fetcher_uses_the_reqwest_fetcher` のコメントの「Without any fetcher the URL would be an unknown client.」は事実でなくなるので、「Without any fetcher the build would fail (`MissingMetadataDocumentFetcher`).」に直す。

### CI

`.github/workflows/ci.yml` の `check` ジョブで、`cargo test --workspace --features pg-tests` の直後に次の 1 行を足す（F-5）。`release.yml` は変えない。CI に足すのはこの 1 行だけとし（ユーザーと合意済み）、`http` なし・`std` なしの組み合わせと、`jwks-uri` なしの clippy は T1 の手元の検証だけで確かめる。

```yaml
      - run: cargo test -p komainu --no-default-features --features http,std --test builder
```

### ドキュメント

| ファイル | 箇所 | 変更 |
|---|---|---|
| `docs/security/client-id-metadata-document.md` | 表の §8 の行（`client_id_metadata_document_supported`） | Notes の「See note 2 for a build without a fetcher」を、「`KomainuBuilder::build` refuses to build when it is enabled and there is no fetcher (`BuildError::MissingMetadataDocumentFetcher`, note 2), so a `KomainuBuilder` build never advertises it without a fetcher. Test `enabled_without_a_fetcher_is_a_build_error`」に置き換える。Status は `Met` のまま |
| 同上 | Notes の「Configuration」の最後の箇条（The feature needs a fetcher...） | 最後の文を「Without the feature, pass one with `KomainuBuilder::with_metadata_document_fetcher`; otherwise `KomainuBuilder::build` returns `BuildError::MissingMetadataDocumentFetcher`.」にする |
| 同上 | Known limits の 2 | 番号は他の行から参照されているので番号を変えずに、全文を次にする。「A program that embeds komainu without the `jwks-uri` feature must pass a fetcher to turn the feature on; otherwise `KomainuBuilder::build` returns `BuildError::MissingMetadataDocumentFetcher`. A program that builds `komainu_http::AppState` itself decides the advertisement with `AppState::with_client_metadata_document`, and must pass `true` only when its resolver has a fetcher.」 |
| 同上 | Known limits の 5 | 全文を次にする。「Turning the feature off makes stored CIMD clients unknown. Nothing is revoked or deleted (test `stored_clients_are_unusable_when_the_policy_is_disabled`). A `ClientMetadataDocumentResolver` with no fetcher behaves the same (test `stored_clients_are_unusable_without_a_fetcher`); `KomainuBuilder` refuses an enabled policy without a fetcher (note 2).」 |
| `docs/getting-started.md` | §4 の CIMD の段落の 2 文目（`The server binary has a fetcher; ...` から段落の終わりまで） | 次の文に置き換える。「The server binary has a fetcher; a program that embeds komainu with `default-features = false` and without the `jwks-uri` feature must call `KomainuBuilder::with_metadata_document_fetcher`, or `KomainuBuilder::build` fails with `BuildError::MissingMetadataDocumentFetcher`.」 |
| `README.md` | 「To turn it on」の 3 | 末尾に「Without either, `KomainuBuilder::build` returns `BuildError::MissingMetadataDocumentFetcher`.」を足す |
| 同上 | 「Limits to know」の段落 | 最初の文を「Limits to know: the `client_id` host on the screens has no port, and turning the feature off makes the stored clients unknown (tokens already issued stay valid until they expire).」にする（`and a build with neither … as unknown` を消す）。続く「See the notes in …」はそのまま |
| `CHANGELOG.md` | `[Unreleased]` の `Changed` の「When `[client_metadata_document]` is disabled, or no fetcher is available, a CIMD client …」の項目 | 「or no fetcher is available」を「or a `ClientMetadataDocumentResolver` has no fetcher (`KomainuBuilder` refuses an enabled policy without a fetcher)」にする |
| `CHANGELOG.md` | `[Unreleased]` の `Added` の「`KomainuBuilder::with_metadata_document_fetcher` and `komainu::BuildError::MetadataDocumentFetcher`.」の項目 | `komainu::BuildError::MissingMetadataDocumentFetcher` も挙げ、「Without the feature, `build` returns `BuildError::MissingMetadataDocumentFetcher` when the policy is enabled and no fetcher is given.」を足す |

`docs/security/client-id-metadata-document.md` の「Checked on」は 2026-11-30 のまま。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
```

### T1. ビルダーの検査とテスト、CI

- 依存: なし
- 対象: `crates/komainu/src/builder.rs`、`crates/komainu/tests/builder.rs`、`.github/workflows/ci.yml`
- 内容: §3.2 の手順 4 と §5 の `BuildError::MissingMetadataDocumentFetcher`、rustdoc の更新、§5 の受け入れ条件の 4 つのテストと既存テストのコメントの修正、CI の 1 行（F-1〜F-5、F-7）
- 完了条件: 4 つの新しいテストが `jwks-uri` なしの組み合わせで通り、既定の機能のテストとリントがすべて通る
- 検証:
  - `cargo test -p komainu --no-default-features --features http,std --test builder`
  - `cargo test -p komainu --no-default-features --features std --test builder`（`http` なしでもコンパイルでき、F-1・F-3 が通る）
  - `cargo test -p komainu --no-default-features --features http --test builder` と `cargo test -p komainu --no-default-features --test builder`（`std` なしでもコンパイルでき、通る）
  - `cargo test -p komainu --test builder`（既定の機能。F-4）
  - `cargo fmt --all -- --check` と `cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`（CI と同じ）
  - `cargo clippy -p komainu --no-default-features --features http,std --all-targets -- -D warnings` と `cargo clippy -p komainu --no-default-features --features std --all-targets -- -D warnings`（警告なし）
- コミット: `feat(komainu)!: fetcher がないまま Client ID Metadata Document を有効にするとビルドを失敗させる`（本文に `BREAKING CHANGE:` と `Refs #79`）

### T2. ドキュメントの更新

- 依存: T1（エラーの名前とテスト名を参照する）
- 対象: `docs/security/client-id-metadata-document.md`、`docs/getting-started.md`、`README.md`、`CHANGELOG.md`
- 内容: §5「ドキュメント」の表のとおりに書き換える（F-6）
- 完了条件: 表の各箇所が書き換わり、次の検索で古い記述が見つからない
- 検証:
  - `grep -rn "still advertises\|stay unknown even\|See note 2 for a build without a fetcher\|or removing the fetcher\|no fetcher is available" README.md CHANGELOG.md docs/getting-started.md docs/security/client-id-metadata-document.md crates/komainu/src` が何も出さない
  - `for f in README.md CHANGELOG.md docs/getting-started.md docs/security/client-id-metadata-document.md; do grep -q MissingMetadataDocumentFetcher "$f" || echo "missing: $f"; done` が何も出さない
- コミット: `docs: fetcher がないときの Client ID Metadata Document の振る舞いを更新する`（複数の文書にまたがるので scope は付けない。既存の `docs: Client ID Metadata Document（ドラフト -03）の…` と同じ形。本文に `Refs #79`）

## 7. 未決事項

なし。
