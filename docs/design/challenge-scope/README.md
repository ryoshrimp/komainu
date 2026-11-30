# 401 のチャレンジに付ける scope 設計書

- 状態: レビュー済み
- 最終更新: 2026-12-01
- 関連: [Issue #100](https://github.com/ryoshrimp/komainu/issues/100)、[Issue #88](https://github.com/ryoshrimp/komainu/issues/88)、[MCP Authorization 2026-07-28 の Scope Selection Strategy](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)、[RFC 6750 §3](https://www.rfc-editor.org/rfc/rfc6750#section-3)、[RFC 6749 §3.3](https://www.rfc-editor.org/rfc/rfc6749#section-3.3)、[Bearer トークンヘルパー設計書](../bearer-token/README.md)、[MCP 認可の対応表](../../security/mcp-authorization.md)

## 1. 概要

MCP Authorization 仕様（2026-07-28）の Scope Selection Strategy は、MCP サーバーが 401 の `WWW-Authenticate` に `scope`（RFC 6750 §3）を含めることを SHOULD としている。クライアントはこの `scope` を最初の認可要求に使う。今の `komainu-bearer` は 403 `insufficient_scope` にしか `scope` を付けられない。

`Challenge` に「401 に付ける既定の scope」を設定する `with_scope` を足し、トークンなし（`BearerError::Missing`）と `invalid_token` の 401 に `scope` 属性を付ける。MCP の example、手引き、結合テストもこれを使うように更新する。

## 2. 要件

### 2.1 利用者と目的

| 利用者 | 目的 |
|---|---|
| `komainu-bearer` で API や MCP サーバーを守る開発者 | 401 でクライアントに必要な scope を伝え、最初の認可要求で正しい scope を取らせる |
| セキュリティの確認者 | MCP の対応表の「Gap (#100)」が解消されたことを確かめる |

### 2.2 スコープ

やること:

- `Challenge::with_scope` と `Challenge::scope` を足し、`ChallengeError` に `InvalidScope` と `DuplicateScope` を足す
- `Challenge::header_value` で、`Missing` と `InvalidToken` のときに設定した scope を `scope` 属性にする
- 単体テスト（`challenge.rs`、`config.rs`）と結合テスト（`crates/bearer/tests/layer.rs`）
- `docs/security/rfc6750.md`、`docs/security/mcp-authorization.md`、`CHANGELOG.md` の更新
- MCP の example（`crates/bearer-introspection/examples/mcp_server.rs`）で `with_scope(["mcp"])` を設定し、`docs/mcp.md` と `scripts/mcp-e2e/client.mjs` を合わせる

やらないこと:

- `BearerConfig` に専用のメソッド（`with_challenge_scope` など）を足すこと。`with_challenge` で `Challenge` ごと渡す
- 400 `invalid_request` に `scope` を付けること（MCP 仕様が求めるのは 401 だけ）
- 403 `insufficient_scope` に既定の scope を混ぜること。403 の `scope` は今と同じく `required` だけから作る
- `ProtectedResourceMetadata` の `scopes_supported` を自動で既定の scope にすること。仕様の `scope` は「そのリソースに必要な scope」で、`scopes_supported` の全部とは限らない。`scope` がなければクライアントは `scopes_supported` に戻る
- DCR の 401（`crates/http/src/registration.rs` の `Challenge::new()`）を変えること

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 401 に付ける既定の scope を `Challenge` に設定できる | `Challenge::new().with_scope(["read", "write"])` が `Ok` で、`scope()` が `["read", "write"]` を返す |
| F-2 | 既定の scope の値を検査する | scope-token でない値（`""`、`"a b"`、`"a\"b"`、`"a\\b"`、`"é"`）は `Err(ChallengeError::InvalidScope)`、同じ値が 2 回あれば `Err(ChallengeError::DuplicateScope)` になる |
| F-3 | 空のリストで既定の scope を消せる | `with_scope(["read"])` の後に `with_scope(Vec::<String>::new())` を呼ぶと `scope()` が空になり、401 に `scope` 属性が付かない |
| F-4 | `Missing` の 401 に `scope` が付く | scope `["mcp"]` と metadata を設定した層にトークンなしで要求すると、`WWW-Authenticate` が `Bearer scope="mcp", resource_metadata="<URL>"` になる |
| F-5 | `invalid_token` の 401 に `scope` が付く | 同じ層に不明なトークンで要求すると、`WWW-Authenticate` が `Bearer error="invalid_token", error_description="...", scope="mcp", resource_metadata="<URL>"` になる |
| F-6 | 400 と 403 は変わらない | 既定の scope を設定しても、400 `invalid_request` に `scope` は付かない。403 は `require_scopes(&["admin"])` なら `scope="admin"` だけで、既定の scope は混ざらない |
| F-7 | `BearerConfig::with_metadata` の前後どちらでも scope が残る | `with_challenge(scope 付き)` → `with_metadata`、`with_metadata` → `with_challenge(scope 付き)` のどちらでも 401 に `scope` が付く |
| F-8 | MCP の example が 401 に `scope="mcp"` を返す | `scripts/mcp-e2e/run.sh` の check 1 で、最初の 401 に `resource_metadata` と `scope="mcp"` の両方があることを確かめ、`mcp-e2e: ok` で終わる。確かめるのはサーバーがヘッダーを返すことまで（e2e の scope は `scopes_supported` もクライアントの設定も `mcp` なので、クライアントが 401 の `scope` を使ったかは区別できない） |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 互換性 | `with_scope` を呼ばない既存の利用者には、ヘッダーの値が 1 バイトも変わらない | 既存のテスト（`challenge.rs`、`config.rs`、`tests/layer.rs`）が変更なしで通る |
| N-2 | ヘッダーの安全性 | `scope` 属性に `"`、`\`、空白の混じった値、非 ASCII が入らない | F-2 のテスト。`header_value` の `expect` が panic しない |

### 2.5 前提と制約

- Rust（`rust-toolchain.toml` の版）、axum。`komainu-bearer` の既存の流儀（ビルダーは `with_*` で `self` を返し、検査するものは `Result<Self, ChallengeError>`）に合わせる
- `ChallengeError` は `#[non_exhaustive]` なので、列挙子を足しても破壊的変更にならない。`Challenge` に非公開のフィールドを足すのも同じ
- CI は `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo test --workspace --features pg-tests`、`mcp-e2e` ジョブ
- コード内のコメントと rustdoc は英語（既存に合わせる）。`docs/security/*.md`、`docs/mcp.md`、`CHANGELOG.md` も英語

## 3. 全体構成

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| `Challenge` | チャレンジの属性（realm、既定の scope、resource_metadata）を持ち、`WWW-Authenticate` の値を作る | `crates/bearer/src/challenge.rs` | 本書 §5.1 |
| `BearerConfig` | `Challenge` を保持し、metadata の URL を同期する（変更なし。scope が残ることをテストで確かめる） | `crates/bearer/src/config.rs` | 本書 §5.2 |
| MCP の example と結合テスト | `with_scope(["mcp"])` を使う例と、その 401 を確かめる e2e | `crates/bearer-introspection/examples/mcp_server.rs`、`scripts/mcp-e2e/client.mjs` | 本書 §5.3 |

### 3.1 技術選定

新しい依存は足さない。

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| 設定の場所 | `Challenge::with_scope` | realm、resource_metadata と同じ場所で、`with_challenge` でそのまま層に渡る。`Challenge` を単体で使う所でも使える | `BearerConfig::with_challenge_scope`（層専用になる）、両方（API が二重になる） |
| 検査 | `with_scopes_supported` と同じ（不正・重複はエラー、空は消す） | 同じ crate の scope のリストの扱いをそろえる。設定ミスに起動時に気づける | 黙って除く（403 の `required` と同じ。設定ミスに気づきにくい） |

### 3.2 主要な流れ

1. 開発者が `Challenge::new().with_scope(["mcp"])?` を `BearerConfig::with_challenge` に渡す。`with_metadata` は `resource_metadata` だけを上書きし、scope は残る。
2. `BearerLayer::new` が `config.challenge()` を複製して持つ（変更なし）。
3. トークンがない、または検証に失敗した要求に、層が `challenge.response(&BearerError::Missing | InvalidToken)` を返す。`header_value` が既定の scope を `scope` 属性にする。
4. ハンドラーの `require_scopes` が失敗すると 403 になり、`scope` は `required` から作る（既定の scope は使わない）。

## 4. コンポーネント間の契約

公開 API の追加は §5.1 の 2 つのメソッドと 2 つの列挙子だけ。`BearerConfig`、`BearerLayer`、`Authenticated`、`BearerError` の公開 API は変えない。

`WWW-Authenticate` の値の形（属性の順は今と同じ `realm`、`error`、`error_description`、`scope`、`resource_metadata`。設定されていないもの、当てはまらないものは省く）:

| `BearerError` | ステータス | `scope` 属性の中身 |
|---|---|---|
| `Missing` | 401 | `Challenge::scope()` を空白 1 つで連結したもの。空なら属性なし |
| `InvalidToken` | 401 | 同上 |
| `InvalidRequest(_)` | 400 | 付けない |
| `InsufficientScope { required }` | 403 | 今と同じ（`required` のうち scope-token のものを順に、重複を除いて。空なら属性なし） |

例（realm なし、scope `["mcp"]`、metadata あり）:

```text
Bearer scope="mcp", resource_metadata="http://127.0.0.1:8090/.well-known/oauth-protected-resource/mcp"
Bearer error="invalid_token", error_description="The access token is invalid, expired, revoked, or not for this resource.", scope="mcp", resource_metadata="http://127.0.0.1:8090/.well-known/oauth-protected-resource/mcp"
```

## 5. コンポーネント詳細

### 5.1 `Challenge`

- 責務: 1 つのリソースのチャレンジの属性を持ち、エラーごとの `WWW-Authenticate` と応答を作る。トークンの検査はしない
- 配置: `crates/bearer/src/challenge.rs`
- 関連要件: F-1〜F-6、N-1、N-2

#### 公開インターフェース

```rust
#[derive(Debug, Clone, Default)]
pub struct Challenge {
    realm: Option<String>,
    scope: Vec<String>,          // 追加。既定は空
    resource_metadata: Option<Url>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChallengeError {
    // 既存の InvalidRealm と InvalidResourceMetadata は doc と #[error] ごとそのまま残す
    InvalidRealm,
    InvalidResourceMetadata,
    /// A scope is not an RFC 6749 scope-token.
    #[error("scope must be an RFC 6749 scope-token")]
    InvalidScope,               // 追加
    /// A scope is given twice.
    #[error("scope must not be repeated")]
    DuplicateScope,             // 追加
}

impl Challenge {
    /// Sets the `scope` attribute of the 401 responses (`Missing` and `InvalidToken`),
    /// replacing an earlier value. An empty list removes it.
    ///
    /// # Errors
    ///
    /// Returns [`ChallengeError::InvalidScope`] when a scope is not an RFC 6749 scope-token,
    /// and [`ChallengeError::DuplicateScope`] when one is repeated.
    pub fn with_scope<I, S>(self, scopes: I) -> Result<Self, ChallengeError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>;

    /// The scopes set with [`with_scope`](Self::with_scope), in order.
    pub fn scope(&self) -> &[String];
}
```

- `with_scope` は失敗したとき `self` を捨てる（`with_realm` と同じ）。入力の順を保つ。検査は先頭から順に行い、最初に見つかった問題のエラーを返す
- rustdoc を次のように直す
  - 構造体 `Challenge`: 「The `realm`, `scope` and `resource_metadata` attributes shared by every challenge of one resource.」
  - `Challenge::new`: 「A challenge without `realm`, `scope` and `resource_metadata`.」
  - `header_value`: 既存の文の後に「`scope` is the list set with [`with_scope`](Self::with_scope) for a 401 (`Missing`, `InvalidToken`), `required` for a 403, and absent for a 400.」を足す
  - `response`: 変更なし（`header_value` を参照する）

#### 振る舞い

`header_value(&self, error)` の `scope` 属性の決め方:

- `Missing` か `InvalidToken` で、`self.scope` が空でなければ `scope="<self.scope を " " で連結>"`。`with_scope` で検査済みなので、ここで除外や重複の除去はしない
- `InsufficientScope { required }` は今のコードのまま
- それ以外（`InvalidRequest`）は付けない

`BearerError` は `#[non_exhaustive]` だが同じ crate の中なので、`match` は全列挙子を明示し、`_` を使わない（列挙子を足したときにコンパイルで気づけるように）。

#### エラー

| 状況 | 返すもの | 呼び出し側の扱い |
|---|---|---|
| scope に scope-token でない値（空文字、`%x21 / %x23-5B / %x5D-7E` 以外の文字を含む） | `Err(ChallengeError::InvalidScope)` | 起動時の設定ミスとして `?` で返す |
| 同じ scope が 2 回 | `Err(ChallengeError::DuplicateScope)` | 同上 |

scope-token の判定は既存の `is_scope_token`（同じファイル）を使う。

#### 受け入れ条件

- `Challenge::new().scope()` は空
- `with_scope(["read", "write"])` の後、`header_value(&Missing)` は `Bearer scope="read write"`、realm と metadata も設定すると `Bearer realm="api", scope="read write", resource_metadata="https://api.example/m"`
- `header_value(&InvalidToken)` は `Bearer error="invalid_token", error_description="The access token is invalid, expired, revoked, or not for this resource.", scope="read write"`
- `header_value(&InvalidRequest(MalformedHeader))` に `scope=` が含まれない
- `header_value(&InsufficientScope { required: vec!["admin".into()] })` の `scope` は `"admin"` だけ
- `with_scope(["a"])` → `with_scope(Vec::<String>::new())` で `scope()` が空、`header_value(&Missing)` が `Bearer`
- `with_scope(["b"])` → `with_scope(["c"])` で `scope()` が `["c"]`（置き換え）
- `with_scope([""])`、`with_scope(["a b"])`、`with_scope(["a\"b"])`、`with_scope(["a\\b"])`、`with_scope(["é"])` は `InvalidScope`、`with_scope(["a", "a"])` は `DuplicateScope`
- `with_scope(["a b", "x", "x"])` は `InvalidScope`（先頭から検査）

### 5.2 `BearerConfig`

- 責務: 変更なし。`sync_challenge` は `std::mem::take(&mut self.challenge).with_resource_metadata(...)` で `Challenge` 全体を引き継ぐため、scope もそのまま残る
- 配置: `crates/bearer/src/config.rs`
- 関連要件: F-7

rustdoc を次のように直す。

- `with_challenge`: 「Sets the challenge (realm, `resource_metadata`)」を「Sets the challenge (realm, scope, `resource_metadata`)」に
- `with_metadata`: 「(the realm is kept)」を「(the realm and the scope are kept)」に

受け入れ条件:

- `config.rs` のテストに、`realm_is_kept_in_either_order` と同じ形で、scope `["mcp"]` が `with_challenge` → `with_metadata` と `with_metadata` → `with_challenge` のどちらでも `header(&c)` に `scope="mcp"` として残るテストを足す

### 5.3 MCP の example、手引き、結合テスト

- 配置: `crates/bearer-introspection/examples/mcp_server.rs`、`docs/mcp.md`、`scripts/mcp-e2e/client.mjs`、`scripts/mcp-e2e/README.md`（変更が要る場合だけ）
- 関連要件: F-8

example（`run` 関数の中）:

```rust
let challenge = Challenge::new().with_scope(["mcp"])?;
let config = BearerConfig::new(&resource)?
    .with_challenge(challenge)
    .with_metadata(metadata)?;
```

`use komainu_bearer::{...}` に `Challenge` を足す。example 冒頭のドキュメントコメントは振る舞いを列挙していないので変えない。

`docs/mcp.md` の「6. Known gaps」から `#100` の行を消す。「What the example does」の **Protected resource metadata** と **`BearerLayer`** の項に、`Challenge::with_scope(["mcp"])` を `with_challenge` で渡しているため 401 が `WWW-Authenticate: Bearer scope="mcp", resource_metadata="..."` になること、MCP クライアントはこの `scope` を最初の認可要求に使うことを書く。

`scripts/mcp-e2e/client.mjs` の check 1 を次に変える（番号は変えない）:

```js
check(
  "1 first request: 401 with scope mcp and resource_metadata",
  seen.first?.status === 401 &&
    seen.first.challenge.includes('scope="mcp"') &&
    /resource_metadata="[^"]+"/.test(seen.first.challenge),
);
```

### 5.4 ドキュメント

- `docs/security/rfc6750.md` の §3 の 2 行目（`realm`, `scope`, `error`, `error_description`）: 「`scope` is only in `insufficient_scope` ...」を、「`scope` of a `401` (missing token, `invalid_token`) is the list set with `Challenge::with_scope` (a `Result`; a value that is not a scope-token is `ChallengeError::InvalidScope`, a repeated one `ChallengeError::DuplicateScope`, an empty list removes it); a `400` has none; a `403` `insufficient_scope` lists the scopes the handler asked for ...」の趣旨に書き換える
- `docs/security/mcp-authorization.md`:
  - Scope Selection Strategy の行（今は `Gap (#100)`）を `Met` にし、Notes を次の要旨に差し替える（行番号は書かない）: 「`Challenge::with_scope` sets the `scope` of a 401 (missing token, `invalid_token`); the `Challenge` goes into the layer with `BearerConfig::with_challenge` ([challenge.rs](../../crates/bearer/src/challenge.rs)). Tests `challenge_scope_on_401` and `challenge_scope_not_on_400_or_403` in `crates/bearer/tests/layer.rs`. Verified by `scripts/mcp-e2e`: the first 401 has `scope="mcp"` (check 1). komainu does not fill it from `scopes_supported`; without it a client falls back to `scopes_supported`」
  - Refresh Tokens の行の「`scopes_supported` and the challenge scopes are the values the author gives (`with_scopes_supported`)」に `with_scope` を足す
  - 「Known gaps」から `#100` の行を消す
- `CHANGELOG.md` の `[Unreleased]` の `### Added` に、T1 で `Challenge::with_scope` と `Challenge::scope`、`ChallengeError::InvalidScope` と `ChallengeError::DuplicateScope`、401（missing token、`invalid_token`）に `scope` が付くことを 1 項目で足す。T2 でその項目の末尾に「The `mcp_server` example sets `scope="mcp"`.」を足す

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
```

### T1. `Challenge` に 401 の既定の scope を足す

- 依存: なし
- 対象: `crates/bearer/src/challenge.rs`、`crates/bearer/src/config.rs`、`crates/bearer/tests/layer.rs`、`docs/security/rfc6750.md`、`CHANGELOG.md`
- 内容: §5.1 の API・振る舞い・rustdoc・単体テスト、§5.2 の rustdoc とテスト、§5.4 の `rfc6750.md` と `CHANGELOG.md`（API の部分）。`tests/layer.rs` の `use komainu_bearer::{...}` に `ProtectedResourceMetadata` を足す。`tests/layer.rs` に次のテストを足す（F-1〜F-6）
  - `challenge_scope_on_401`（F-4、F-5）: `config().with_challenge(Challenge::new().with_scope(["mcp"]).unwrap()).with_metadata(ProtectedResourceMetadata::new(RESOURCE).unwrap()).unwrap()` の層で、ヘッダー全体を完全一致で確かめる
    - トークンなし: `401` と `Bearer scope="mcp", resource_metadata="https://api.example/.well-known/oauth-protected-resource"`
    - 不明なトークン（`Bearer nope`）: `401` と `Bearer error="invalid_token", error_description="The access token is invalid, expired, revoked, or not for this resource.", scope="mcp", resource_metadata="https://api.example/.well-known/oauth-protected-resource"`
  - `challenge_scope_not_on_400_or_403`: 同じ既定の scope（`["read", "write"]`）の設定で、
    - `Authorization: Bearer good` を 2 つ付けた要求（`MultipleAuthorizationHeaders`）は `400` で、`WWW-Authenticate` に `scope=` を含まない
    - `scope_check` と同じ形で `require_scopes(&["admin"])` を呼ぶルート `/s` を作り、`Bearer good`（scope は `read` と空文字）で要求すると `403` で、`WWW-Authenticate` が `Bearer error="insufficient_scope", error_description="The access token does not have the required scope.", scope="admin"` と完全一致する（realm も metadata も付けない設定にする。既定の scope が混ざらないことをこれで確かめる）
- 完了条件: §5.1、§5.2 の受け入れ条件がテストになって通る。既存のテストは変更せずに通る（N-1）
- 検証: `cargo fmt --all -- --check && cargo clippy -p komainu-bearer --all-targets -- -D warnings && cargo test -p komainu-bearer && cargo test --workspace`

### T2. MCP の example と結合テストで 401 の scope を使う

- 依存: T1
- 対象: `crates/bearer-introspection/examples/mcp_server.rs`、`docs/mcp.md`、`scripts/mcp-e2e/client.mjs`、`docs/security/mcp-authorization.md`、`CHANGELOG.md`
- 内容: §5.3、§5.4 の `mcp-authorization.md` と `CHANGELOG.md` の追記（F-8）
- 完了条件: example がビルドでき、e2e の check 1 が `scope="mcp"` を確かめる。対応表の Scope Selection Strategy が `Met` で、`docs/security/mcp-authorization.md` と `docs/mcp.md` の Known gaps に `#100` がない
- 検証: `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings`、`node --check scripts/mcp-e2e/client.mjs`。PostgreSQL が使えるなら `KOMAINU_DATABASE__URL=... scripts/mcp-e2e/run.sh` が `mcp-e2e: ok` で終わること（使えなければ CI の `mcp-e2e` ジョブで確かめる）

## 7. 未決事項

なし
