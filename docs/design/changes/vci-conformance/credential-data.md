# クレームの保存と Deferred

- 責務: ユーザーごと・構成ごとの Credential のクレームを DB に保存し、CLI で管理し、Credential Endpoint に
  `CredentialDataSource` として渡す。保留中のデータには Deferred（`Pending`）を返す。
- 配置: `crates/adapter-postgres/migrations/0026_credential_data.sql`、`crates/server/Cargo.toml`、`crates/server/src/credential_data.rs`、
  `crates/server/src/cli/credential_data.rs`、`crates/server/src/cli/mod.rs`、`crates/server/src/lib.rs`、
  `crates/server/tests/credential_data.rs`
- 関連要件: F-4、F-5、N-2

## 公開インターフェース

サーバーのクレート内だけで使う（`pub(crate)`）。

```rust
/// One row of `credential_data`.
pub(crate) struct CredentialDataRow {
    pub subject: String,
    pub credential_configuration_id: String,
    pub claims: serde_json::Value,   // JSON object
    pub ready: bool,
    pub updated_at: OffsetDateTime,
}

pub(crate) struct CredentialDataRepository { pool: PgPool }
impl CredentialDataRepository {
    pub fn new(pool: PgPool) -> Self;
    pub async fn upsert(&self, subject: &str, configuration_id: &str, claims: &Value, ready: bool) -> Result<(), sqlx::Error>;
    pub async fn get(&self, subject: &str, configuration_id: &str) -> Result<Option<CredentialDataRow>, sqlx::Error>;
    pub async fn list(&self, subject: Option<&str>) -> Result<Vec<CredentialDataRow>, sqlx::Error>;
    pub async fn set_ready(&self, subject: &str, configuration_id: &str) -> Result<bool, sqlx::Error>; // false: 行がない
    pub async fn delete(&self, subject: &str, configuration_id: &str) -> Result<bool, sqlx::Error>;
}

/// `CredentialDataSource` backed by the repository. T2 で実装する（`komainu-vci` の型を使うため）。
pub(crate) struct DbCredentialDataSource {
    repository: CredentialDataRepository,
    formats: HashMap<String, ConfigurationFormat>,   // 構成 ID → 形式（T2 で設定から作る）
    deferred: bool,                                   // `[credential_issuer] deferred`
}
pub(crate) enum ConfigurationFormat { SdJwtVc, MsoMdoc }
```

`Debug` は `claims` を `<redacted>` にする（N-2）。

## データ

テーブルは [README の 4.2](README.md#42-db-テーブル-credential_dataコンポーネント-credential-datamd)。マイグレーション:

```sql
CREATE TABLE credential_data (
    subject TEXT NOT NULL,
    credential_configuration_id TEXT NOT NULL,
    claims JSONB NOT NULL,
    ready BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (subject, credential_configuration_id)
);
```

`users` への外部キーは張らない（subject は文字列で持つ）。ユーザーを消しても行は残るので、`credential-data delete` で消す
（ユーザー削除と連動させるのは範囲外）。

### クレームの JSON

- `dc+sd-jwt`: JSON オブジェクト。トップレベルに `vct`、`vct#integrity`、`iss`、`sub`、`iat`、`nbf`、`exp`、`cnf`、`status`
  を置けない（CLI が拒否する）。発行時、トップレベルのクレームはすべて選択的開示にする（`disclosable("/<name>")`）。
  `sub` は付けない（HAIP の PID は `sub` を持たない。ユーザーの識別子を Credential に漏らさない）。
- `mso_mdoc`: `{ "<namespace>": { "<element>": <value>, ... }, ... }`。名前空間が 1 つ以上、要素が 1 つ以上要る。
  値は次の規則で CBOR にする。
  - 文字列、真偽値、null、配列、オブジェクトはそのまま（オブジェクトは文字列キーの map）
  - 整数は整数、小数は float
  - `{"$full_date": "YYYY-MM-DD"}` は tag 1004 の tstr、`{"$tdate": "<RFC 3339>"}` は tag 0 の tstr、
    `{"$bytes": "<base64url>"}` は bstr。`$` で始まるキーが 1 つだけのオブジェクトを特別扱いし、知らない `$` キーは CLI が拒否する

CLI の `set` は、構成の形式が分かる T2 以降は形式に合わせて検査する。T1 では構成を知らないので、両方の形のどちらかとして
妥当かだけを見る（JSON オブジェクトであること、予約クレームがないこと、`$` キーの形）。

## 振る舞い

### `DbCredentialDataSource::credential_data`

1. `request.token.subject` がなければ `CredentialDataError::Denied`（クライアント資格情報のトークンでは発行しない）。
2. `get(subject, credential_configuration_id)`。行がなければ `Denied`。DB の失敗は `Unavailable`（ログは `Display` だけ）。
3. `ready = false` で `deferred = true` なら `Pending::new(5 秒)`。`deferred = false` なら `Denied` と警告ログ
   （まだ発行できるデータではないので、障害ではなく要求の拒否として扱う）。
4. 形式に合わせて `CredentialData` を作る（上の規則）。変換の失敗は `Unavailable` とログ（クレームの値は出さない）。
5. `CredentialIssuance::Ready` で返す。

Deferred Credential Request（`request.deferred` が `Some`）でも同じ手順で、行が `ready` になっていれば発行し、まだなら再び `Pending`。

### CLI `komainu credential-data`

- `set --user <username> --configuration <id> [--pending]`: 標準入力の JSON を読み、検査して `upsert`。
  `--pending` で `ready = false`。ユーザー名は既存の `user` CLI と同じ方法で subject に引く。ない場合は終了コード 1。
- `show`: その行の JSON を標準出力に出す（運用者が明示的に求めたので、ここでは隠さない）。なければ終了コード 1。
- `list [--user]`: `subject`、構成 ID、`ready`、`updated_at` を表で出す（クレームは出さない）。
- `ready`: `set_ready`。なければ終了コード 1。
- `delete`: `delete`。なければ終了コード 1。

T2 で、`[credential_issuer]` がない設定では使い方の誤り（終了コード 2）にし、`--configuration` が設定にない構成 ID なら
終了コード 2 にする。

## エラー

| 場面 | 結果 |
|------|------|
| 行がない、subject がない、Deferred 無効で保留 | `Denied`（400 `credential_request_denied`） |
| DB の失敗、変換の失敗 | `Unavailable`（500） |
| CLI の JSON の不備 | 終了コード 2 と理由 |
| CLI のユーザー・行がない | 終了コード 1 |

## 設定

T2 の `[credential_issuer] deferred`。この文書には他にない。

## 受け入れ条件

- [ ] マイグレーション後に `credential_data` ができ、`upsert`／`get`／`list`／`set_ready`／`delete` が往復する（pg-tests）
- [ ] CLI `set` → `show` で同じ JSON が返り、`list` にクレームが出ない
- [ ] CLI `set` が予約クレーム（`iss` など）や知らない `$` キーを拒否する
- [ ] （T2）`DbCredentialDataSource` が SD-JWT VC で全トップレベルクレームを disclosable にし、`sub` を付けない
- [ ] （T2）mdoc で `$full_date`／`$tdate`／`$bytes` がそれぞれ tag 1004／tag 0／bstr になる
- [ ] （T2）行がなければ `Denied`、subject がなければ `Denied`
- [ ] （T2）`ready = false` で Deferred が有効なら `Pending`、`credential-data ready` 後の Deferred Credential Request で発行される
- [ ] （T2）`[credential_issuer]` がない設定で `credential-data` が終了コード 2

## 実装メモ

- 既存の CLI（`crates/server/src/cli/user.rs`）のユーザー名から subject を引く処理を流用する。
- T1 は表、`CredentialDataRepository`、CLI、クレームの JSON の検査（形式に依らない部分）まで。`sqlx` は server では
  dev-dependencies にしかないので、ワークスペースの `sqlx` を通常の依存に足す（新しい外部クレートではない）。
- mdoc の変換は `komainu_cose::cbor::Value` を使う（facade の `mso-mdoc` で再公開されているものを使い、依存を足さない）。
