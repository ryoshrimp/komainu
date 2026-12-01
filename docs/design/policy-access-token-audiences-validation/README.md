# DCR と CIMD のポリシーの access_token_audiences の起動時検査 設計書

- 状態: 確定
- 最終更新: 2026-12-01
- 関連: Issue #109、#101、[docs/design/jwt-access-token-for-dcr-cimd](../jwt-access-token-for-dcr-cimd/README.md)

## 1. 概要

DCR と CIMD のポリシー（`RegistrationPolicy` と `ClientMetadataDocumentPolicy`、server 設定では `[registration]` と `[client_metadata_document]`）の `access_token_audiences` は、起動時に件数も重複も検査されていない。一方、client の不変条件（`crates/domain/src/client/client.rs` の `Client::check_invariants`）は `access_token_audiences` を 10 件までとし、重複を許さない。そのため 11 件以上か重複のある設定は起動時に通り、DCR の登録や CIMD の取得のたびに不変条件違反で失敗する。

この設計では、`ApplicationConfig::validate` が使われるポリシーの `access_token_audiences` の件数と重複を検査し、誤った設定では起動しないようにする（server は終了コード 2）。上限値は domain の公開定数にし、不変条件と起動時検査で同じ値を使う。

## 2. 要件

### 2.1 利用者と目的

| 利用者 | 目的 |
| --- | --- |
| komainu の運用者 | 登録や取得のたびに失敗する設定を、起動時に原因つきで知る |
| ライブラリとして組み込む開発者 | `ApplicationConfig::validate`（`KomainuBuilder::build` から呼ばれる）で同じ誤りを検出する |

### 2.2 スコープ

- やること:
  - domain に上限の公開定数 `Client::MAX_ACCESS_TOKEN_AUDIENCES` を足し、`check_invariants` もそれを使う
  - `ApplicationConfig::validate` で、使われるポリシーの `access_token_audiences` の件数と重複を検査する
  - `ApplicationConfigError` に 2 つの変種を足す
  - server の終了コード 2 のテスト、設定例のコメント、CHANGELOG
- やらないこと:
  - 使われないポリシー（`registration.mode = "disabled"`、`client_metadata_document.enabled = false`）の検査。今の JWT 検査と同じく見ない
  - server の `registration_parts` と `client_metadata_document_parts`（`crates/server/src/config.rs`）への独自の検査。`ApplicationConfig::validate` の結果を使う
  - `ResourceUri` の正規化（大文字小文字、末尾の `/` など）をそろえての重複判定。domain と同じく文字列の完全一致にする
  - 管理 API や CLI でクライアントごとに渡す `access_token_audiences` の検査（domain の不変条件がすでに見ている）
  - `README.md` の設定表と `docs/mcp.md` の更新（キーの一覧と使い方だけで、制約は書いていない。制約は設定例のコメントと型の doc コメントに書く）
  - 不変条件のエラーメッセージ（`"access_token_audiences must contain at most 10 entries"` など）の変更

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
| --- | --- | --- |
| F-1 | 件数の超過を起動時に拒む | 使われるポリシーの `access_token_audiences` が 11 件以上のとき、`validate` は `Err(AccessTokenAudiencesTooMany(<節名>))` を返す。ちょうど 10 件なら件数では拒まない |
| F-2 | 重複を起動時に拒む | 使われるポリシーの `access_token_audiences` に `ResourceUri::as_str` が同じ値が 2 つ以上あるとき、`validate` は `Err(AccessTokenAudienceDuplicated { section: <節名>, audience: <最初に 2 度目が現れた値> })` を返す |
| F-3 | 形式によらず検査する | F-1、F-2 は `access_token_format` が `Opaque` でも `Jwt` でも同じに働く |
| F-4 | 使われないポリシーは見ない | `RegistrationMode::Disabled` の `RegistrationPolicy`、`enabled = false` の `ClientMetadataDocumentPolicy` は、11 件以上や重複があっても `validate` は（他に誤りがなければ）`Ok(())` を返す |
| F-5 | server は起動しない | server 設定の `[registration]`（`mode = "open"`）に 11 件、または `[client_metadata_document]`（`enabled = true`）に重複があるとき、`komainu migrate` は終了コード 2 で終わり、標準エラーに §4.2 のメッセージを含む |
| F-6 | 上限を 1 か所で持つ | domain の `check_invariants` の件数比較、application の `check_access_token_audiences` の件数比較、`AccessTokenAudiencesTooMany` のメッセージが、どれも `Client::MAX_ACCESS_TOKEN_AUDIENCES` を使う（10 のリテラルを書かない。レビューで確かめる）。domain の不変条件のメッセージ（`&'static str`）は対象外 |

### 2.4 非機能要件

該当なし（起動時に 1 度だけ、最大でも数十件の比較）。

### 2.5 前提と制約

- Rust（`rust-toolchain.toml` の版）、エラーは `thiserror`。
- `ApplicationConfigError` は `#[non_exhaustive]` ではないので、変種の追加は Breaking。CHANGELOG の `[Unreleased]` の `### Changed` に、#101 の JWT の変種と同じ形の Breaking 項目として書く。
- server は起動時に `Settings::from_config`（`crates/server/src/wiring.rs`）で `ApplicationConfig::validate` を呼び、エラーを `anyhow!("invalid configuration: {e}")` に包んで `Exit::usage`（終了コード 2、`crates/server/src/lib.rs`）にする。`crates/server/src/config.rs` の `ConfigError` は通らない。標準エラーには `invalid configuration: ` が前に付くので、テストはメッセージの包含で確かめる（既存の `contradictory_jwt_access_token_settings_exit_2` と同じ経路と照合方法）。server のコードは変えない。
- 検証コマンドの既定は `cargo test -p <crate>`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo fmt --all --check`。

## 3. 全体構成

| コンポーネント | 責務 | 配置 | 詳細 |
| --- | --- | --- | --- |
| domain `Client` | 上限の公開定数と、クライアントごとの不変条件 | `crates/domain/src/client/client.rs` | §5.1 |
| application `ApplicationConfig` | 起動時の設定検査 | `crates/application/src/config.rs` | §5.2 |
| server | 設定の読み込みと終了コード | `crates/server/tests/config_exit.rs`、`config/komainu.example.toml` | §5.3 |

### 3.1 技術選定

該当なし（既存の構成のまま）。

### 3.2 主要な流れ

1. server（または `KomainuBuilder::build`）が `ApplicationConfig` を組み立て、`validate` を呼ぶ。
2. `validate` は `ClientMetadataUnusedTtlTooShort` までの既存の検査のあと、`DurationTooLong` の前に、使われるポリシーごとに §5.2 の順で検査する。
3. 最初の違反を `Err` で返す。server はメッセージを標準エラーに書き、終了コード 2 で終わる。

## 4. コンポーネント間の契約

### 4.1 domain の公開定数

```rust
impl Client {
    /// The largest number of `access_token_audiences` a client can have.
    pub const MAX_ACCESS_TOKEN_AUDIENCES: usize = 10;
}
```

`Client` は既存の公開型（クレート直下に re-export 済み）なので、新しい re-export は要らない。application では `crates/application/src/config.rs` 先頭の既存の `use komainu_domain::{…}` に `Client` を足して使う（変種の doc コメントの intra-doc link もこれで解決する）。

### 4.2 `ApplicationConfigError` の新しい変種

既存の `JwtAccessTokenAlgorithmDisabled` の直後、`DurationTooLong` の前に置く。

```rust
/// A used policy has more than [`Client::MAX_ACCESS_TOKEN_AUDIENCES`]
/// `access_token_audiences`. Holds the section name.
#[error("{0}.access_token_audiences must contain at most {max} entries", max = Client::MAX_ACCESS_TOKEN_AUDIENCES)]
AccessTokenAudiencesTooMany(&'static str),
/// A used policy lists the same `access_token_audiences` value twice. Holds the section name
/// and the repeated value.
#[error("{section}.access_token_audiences must not contain duplicates: {audience}")]
AccessTokenAudienceDuplicated {
    section: &'static str,
    audience: String,
},
```

- 節名（`section`）は `"registration"` か `"client_metadata_document"`。既存の JWT の変種と同じ値。
- `audience` は `ResourceUri::as_str()` の値をそのまま持つ（引用符で囲まない）。
- メッセージの上限値は上のとおり `Client::MAX_ACCESS_TOKEN_AUDIENCES` から出す（リテラルにしない）。§5.2 のメッセージのテストで文字列を固定する。

メッセージの例:

- `registration.access_token_audiences must contain at most 10 entries`
- `client_metadata_document.access_token_audiences must not contain duplicates: https://api.example.com/`

## 5. コンポーネント詳細

### 5.1 domain `Client`

- `impl Client` に §4.1 の定数を足す。
- `check_invariants` の `self.access_token_audiences.len() > 10` を `> Self::MAX_ACCESS_TOKEN_AUDIENCES` に変える。不変条件のメッセージ（`"access_token_audiences must contain at most 10 entries"`、`"... 1 to 10 entries"`）は `&'static str` なので変えない。
- `frame_ancestors` の上限 10 は対象外（触らない）。

受け入れ条件:

- 定数の値（10）はコードで確かめる（専用のテストは足さない）。
- 既存の不変条件のテスト（11 件で `"access_token_audiences must contain at most 10 entries"`）がそのまま通る。

### 5.2 application `ApplicationConfig::validate`

非公開の補助関数を足す。

```rust
/// Checks the count and the duplicates of a used policy's `access_token_audiences`.
fn check_access_token_audiences(
    section: &'static str,
    audiences: &[ResourceUri],
) -> Result<(), ApplicationConfigError>
```

- 件数が `Client::MAX_ACCESS_TOKEN_AUDIENCES` を超えれば `AccessTokenAudiencesTooMany(section)`。
- そうでなければ先頭から順に見て、それまでに出た値と `as_str()` が一致する最初の要素で `AccessTokenAudienceDuplicated { section, audience: その値.as_str().to_owned() }`。
- どちらもなければ `Ok(())`。関数は `ApplicationConfig` の関連関数でも自由関数でもよい（`self` は使わない）。

あわせて doc コメントを直す。

- `RegistrationPolicy::access_token_audiences` と `ClientMetadataDocumentPolicy::access_token_audiences` のフィールドの doc コメントに「At most [`Client::MAX_ACCESS_TOKEN_AUDIENCES`] values, without duplicates; checked by [`ApplicationConfig::validate`] when the policy is used.」の趣旨を足す。
- `validate` の doc コメントに、使われるポリシーの `access_token_audiences` の件数と重複も検査することを足す。

`validate` の既存の 2 つのブロックを次の順にする（それ以外の検査の位置は変えない）。

```rust
if registration.mode != RegistrationMode::Disabled {
    check_access_token_audiences("registration", &registration.access_token_audiences)?;
    self.check_jwt_access_token("registration", ...)?;
}
if metadata.enabled {
    check_access_token_audiences("client_metadata_document", &metadata.access_token_audiences)?;
    self.check_jwt_access_token("client_metadata_document", ...)?;
}
```

結果として、検査順は「registration の件数 → registration の重複 → registration の JWT 検査 → client_metadata_document の件数 → 重複 → JWT 検査 → 期間の上限（`DurationTooLong`）」になる。件数と重複が両方あるときは件数を返す。

エラー:

| 状況 | 返すもの | 呼び出し側の扱い |
| --- | --- | --- |
| 使われるポリシーの audiences が 11 件以上 | `AccessTokenAudiencesTooMany(section)` | server は終了コード 2、`KomainuBuilder::build` は既存どおりエラーを返す |
| 使われるポリシーの audiences に重複 | `AccessTokenAudienceDuplicated { section, audience }` | 同上 |

受け入れ条件（`crates/application/src/config.rs` の `mod tests` に新しいテスト関数として足す。既存のテストは広げない）:

- テスト名は `validate_checks_access_token_audiences`（下の振る舞い）と `access_token_audiences_error_messages`（メッセージ）。
- `n` 件の異なる `ResourceUri`（`https://api{i}.example.com/`、i = 0..n）を返す補助関数 `audiences(n: usize) -> Vec<ResourceUri>` を `mod tests` に足す。重複の値 `a` は `https://api0.example.com/`、別の値 `b` は `https://api1.example.com/` とする。

- registration（`Open`、`Opaque`）に 11 件 → `AccessTokenAudiencesTooMany("registration")`。10 件 → `Ok(())`。
- registration（`Open`、`Opaque`）に `[a, b, a]` → `AccessTokenAudienceDuplicated { section: "registration", audience: a }`。
- client_metadata_document（`enabled = true`、`Opaque`）でも同じ 2 つ（節名 `"client_metadata_document"`）。
- registration（`Open`、`Jwt`、署名なし）に 11 件 → `AccessTokenAudiencesTooMany("registration")`（JWT 検査より先）。
- registration（`Open`、`Opaque`）に 11 件かつ重複（`audiences(10)` に `a` を足した 11 件） → `AccessTokenAudiencesTooMany("registration")`（件数が先）。
- registration（`Open`）と client_metadata_document（`enabled`）の両方に重複 → registration のエラー。
- `RegistrationMode::Disabled` に 11 件・重複、`ClientMetadataDocumentPolicy::new(false)` に 11 件・重複 → `Ok(())`。
- 2 つの変種の `to_string()` が §4.2 の例と一致する。

### 5.3 server

- `crates/server/tests/config_exit.rs` に `access_token_audiences_violations_exit_2` を足す。既存の `contradictory_jwt_access_token_settings_exit_2` と同じ形（`write(<ケース名>, &body)` と `exit_code` を使い、`code == Some(2)` と `stderr.contains(message)` を確かめる）で、次の 2 件を回す。ケース名は `aud-too-many` と `aud-duplicated`。
  - `[registration]` に `mode = "open"` と `https://api{n}.example.com/`（n = 0..=10 の 11 件）→ `registration.access_token_audiences must contain at most 10 entries`
  - `[client_metadata_document]` に `enabled = true` と `["https://api.example.com/", "https://api.example.com/"]` → `client_metadata_document.access_token_audiences must not contain duplicates: https://api.example.com/`
  - どちらも `access_token_format` は既定（opaque）のまま、`[signing]` なし。
- `config/komainu.example.toml` の 2 行を次の最終形にする（行末に足すだけなので、`#` の桁揃えは崩れない）。

```toml
# access_token_audiences = []     # resource URIs given to every dynamic client; at most 10, no duplicates
```

```toml
# access_token_audiences = []     # resource URIs given to every such client; at most 10, no duplicates
```
- `crates/server/src/config.rs` のコードは変えない。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
```

### T1. 上限の定数と validate の検査

- 依存: なし
- 対象: `crates/domain/src/client/client.rs`、`crates/application/src/config.rs`
- 内容: §4.1、§4.2、§5.1、§5.2（doc コメントの更新を含む）を実装し、§5.2 の受け入れ条件のテストを足す（F-1〜F-4、F-6）
- 完了条件: §5.2 の受け入れ条件のテストが通り、既存のテスト（§5.1 の不変条件のテストを含む）も通る。F-6 の 3 か所が `Client::MAX_ACCESS_TOKEN_AUDIENCES` を使っている
- 検証: `cargo test -p komainu-domain && cargo test -p komainu-application && cargo clippy --workspace --all-targets -- -D warnings && cargo fmt --all --check`

### T2. server のテスト、設定例、CHANGELOG

- 依存: T1
- 対象: `crates/server/tests/config_exit.rs`、`config/komainu.example.toml`、`CHANGELOG.md`
- 内容: §5.3 を実装する（F-5）。CHANGELOG の `[Unreleased]` に次の 3 項目を足す（Markdown は次のとおり。行の折り返しは 100 桁以内で既存に合わせてよい）。
  - `### Changed` の、#101 の項目（`- Breaking (new values): ApplicationConfigError::JwtAccessTokenWithoutAudience, …`）の直後:

    ```markdown
    - Breaking (new values): `ApplicationConfigError::AccessTokenAudiencesTooMany` and
      `AccessTokenAudienceDuplicated`. An exhaustive `match` on `ApplicationConfigError` no longer
      compiles.
    ```

  - `### Added` の末尾:

    ```markdown
    - `Client::MAX_ACCESS_TOKEN_AUDIENCES` in `komainu-domain`, the largest number of
      `access_token_audiences` a client can have (10).
    ```

  - `### Fixed` の末尾:

    ```markdown
    - `ApplicationConfig::validate` rejects more than 10 or duplicate `access_token_audiences` in a
      used `RegistrationPolicy` or `ClientMetadataDocumentPolicy`, so the server exits with code 2
      instead of failing every registration or metadata document fetch (#109).
    ```

- 完了条件: `access_token_audiences_violations_exit_2` が通る。CHANGELOG と設定例に上の内容がある
- 検証: `cargo test -p komainu-server --test config_exit && cargo clippy --workspace --all-targets -- -D warnings && cargo fmt --all --check`

## 7. 未決事項

なし。
