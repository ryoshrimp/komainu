# komainu-vci と komainu の feature status-list

- 状態: 実装済み
- 最終更新: 2026-12-05
- 責務: Credential Endpoint が発行する Credential ごとに Status List のインデックスを割り当て、`status` を書き、文脈を記録する。
  状態の更新とトークンの配布は `komainu-status-list` に任せる。
- 配置: `crates/vci/`、`crates/komainu/`
- 関連要件: F-9、N-4

## 公開インターフェース

```toml
# crates/vci/Cargo.toml
[features]
status-list = ["credential-endpoint", "dep:komainu-status-list"]

# crates/komainu/Cargo.toml
[features]
status-list = ["vci", "komainu-vci/status-list", "dep:komainu-status-list", "komainu-status-list/axum"]
postgres = ["dep:komainu-adapter-postgres", "komainu-status-list?/postgres"]  # 既存の postgres に追加。status-list と両方有効なら PostgresStore を使える
```

```rust
// crates/vci/src/lib.rs（feature status-list）
pub use komainu_status_list as status_list;

// crates/vci/src/credential/endpoint.rs
impl CredentialEndpointBuilder {
    /// Gives every Credential a Token Status List entry (draft-ietf-oauth-status-list-21):
    /// one index per Credential of a batch, written as `status.status_list`, with the context
    /// recorded so the Credential can be revoked later with `StatusListManager::set_status`.
    #[cfg(feature = "status-list")]
    pub fn status_list(self, manager: komainu_status_list::StatusListManager) -> CredentialEndpointBuilder;
}

// crates/komainu/src/lib.rs
#[cfg(feature = "status-list")]
pub use komainu_status_list as status_list;
```

`crates/komainu/src/lib.rs` の crate docs の feature の表に `status-list` の行を加える。

## 振る舞い

`status_list` が設定されているとき、`serve` の「data を得た後、Credential を作る前」に次を行う。設定されていなければ今までと同じ。

1. `data.status` が `Some` なら 500（`internal` で、`Display` は `"CredentialData::status conflicts with the status list"`）。
   割り当ては一つもしない。
2. Credential ごと（proof がなければ 1 つ、あれば proof ごと）に、`issue()` の中の `data.status` を `builder.status` に渡している分岐の位置で `manager.allocate(EntryContext { subject: token.subject.clone(),
   client_id: token.client_id.clone(), credential_configuration_id, credential_identifier: identifier, issued_at: now })` を呼び、
   `StatusReference::to_json()` を `SdJwtVcBuilder::status` に渡す。`now` は `serve` が使っている秒単位の時刻。
3. `allocate` の失敗は 500（`Display` だけをログ）。それまでに割り当てた記録は VALID のまま残る（使われないだけで害はない）。
   署名の失敗で残る記録も同じ。

`EntryContext::subject` はアクセストークンの `sub`（利用者）で、`CredentialData::subject`（Credential の `sub`）ではない。
利用者単位でまとめて失効させるため。

## エラー

| 状況 | 返すもの | 呼び出し側の扱い |
|---|---|---|
| `data.status` と `status_list` の両方 | 500、本文なし | 設定の誤り。どちらか一方にする |
| `allocate` の失敗（ストア、`AllocationFailed`） | 500、本文なし | 再試行 |

## 受け入れ条件

- `status_list` なしの既存のテストがすべて通る。
- `MemoryStore` の manager を設定した endpoint で 1 つ発行すると、Credential の JWT のペイロードに
  `status.status_list.idx`（整数）と `status.status_list.uri`（`{base}/status-lists/` で始まる）があり、
  `manager.entry` がその記録（`client_id`、アクセストークンの `sub`、configuration id）を返す。`manager.token` の JWT を復号するとその idx は VALID。
- その記録に `set_status(INVALID)` した後の `manager.token` では、その idx が INVALID。
- バッチ（proof 3 つ）で発行すると 3 つの Credential の idx（またはリスト）がすべて異なり、記録が 3 つある。
  `credential_identifier` で要求したときは記録にその値が入る。
- `CredentialData::status` を返す data source と `status_list` の組み合わせは 500 で、ストアに記録がない。
- 常に失敗するストアの manager では 500 で本文が空。
- `cargo tree -p komainu-vci -e normal --features status-list` の komainu クレートは `komainu-jose`、`komainu-cose`、`komainu-resource-server`、
  `komainu-sd-jwt`、`komainu-status-list` だけ（CI のチェックを足す）。
- `cargo check -p komainu --features status-list` が通る。

## 実装メモ

- CI の features ジョブに `cargo test -p komainu-vci --features status-list` と `cargo check -p komainu --features status-list` を、
  lint ジョブに上の `cargo tree` のチェックを加える。
- `crates/vci/Cargo.toml` の `[[test]]` で新しいテストファイルを使うなら `required-features = ["status-list"]` を付ける。
