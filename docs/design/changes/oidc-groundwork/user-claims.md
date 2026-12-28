# ユーザーのクレーム

- 状態: レビュー済み（実装の単位 I-3）
- 責務: `Subject` から名前やメールアドレスなどのクレームを引く。どのクレームを誰に返すかは決めない（呼び出し側の #34 が決める）
- 配置: port と既定の実装は `crates/application/src/port/user_claims.rs`、検査・対応表・呼び出し側の関数は `crates/application/src/user_claims.rs`、管理は `crates/application/src/admin/user_claims.rs`、表は `crates/adapter-postgres/src/user_claims.rs`、CLI は `crates/server/src/cli/user_claims.rs`
- やらないこと（I-3）: UserInfo エンドポイントと `openid` スコープ（I-4）、IdP 連携と委譲 API からの書き込み（I-5、I-6）、値を部分的に変えるコマンド、一覧のコマンド、クレームを読み書きする HTTP API
- 関連要件: F-8、F-9、N-2

## 公開インターフェース

```rust
pub trait UserClaims: Send + Sync + 'static {
    /// request.names のうち持っているものを返す。利用者を知らなければ空の Map。
    fn claims<'a>(&'a self, uow: &'a mut dyn UnitOfWork, request: UserClaimsRequest<'a>)
        -> BoxFuture<'a, Result<serde_json::Map<String, serde_json::Value>, UserClaimsError>>;
}

#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct UserClaimsRequest<'a> {
    pub subject: &'a Subject,
    pub client_id: &'a ClientId,
    /// 返してよいクレームの名前。重複なし。
    pub names: &'a [&'a str],
}

impl<'a> UserClaimsRequest<'a> {
    pub fn new(subject: &'a Subject, client_id: &'a ClientId, names: &'a [&'a str]) -> Self;
}

/// 既定の実装。`uow.user_claims()` の行から names にあるものだけを返す。
#[derive(Debug, Default, Clone, Copy)]
pub struct StoredUserClaims;

/// Display はログに出る。クレームの値を入れない。
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum UserClaimsError {
    #[error("user claims lookup failed: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("store error: {0}")]
    Store(#[from] StoreError),
}
```

- builder は `user_claims(Arc<dyn UserClaims>)` を持つ。既定は同梱の表を読む `StoredUserClaims` である。`Dependencies::user_claims: Arc<dyn UserClaims>` に入る。使っている実装は `Komainu::user_claims(&self) -> &Arc<dyn UserClaims>` で取れる。
- `komainu-testkit` に `StaticUserClaims`（`StaticUserClaims::new(claims: serde_json::Map<String, serde_json::Value>)`）を足す。どの `Subject` にも、`names` で絞らずに渡した値をそのまま返す。呼び出し側が余分な値を捨てることを試すためで、そのことを rustdoc に書く。`TestEnv` の既定は `StoredUserClaims` で、`TestEnv::with_user_claims(Arc<dyn UserClaims>)` で差し替える。

### リポジトリ

`crates/application/src/port/repository.rs` に足し、`UnitOfWork` に `fn user_claims(&mut self) -> &mut dyn UserClaimsRepository;` を足す。

```rust
/// Debug はクレームの名前も値も出さない（`claims` は `<redacted>`）。
#[derive(Clone, PartialEq)]
pub struct UserClaimsRecord {
    pub subject: Subject,
    pub claims: serde_json::Map<String, serde_json::Value>,
    pub updated_at: OffsetDateTime,
}

pub trait UserClaimsRepository: Send {
    fn find(&mut self, subject: &Subject)
        -> BoxFuture<'_, Result<Option<UserClaimsRecord>, StoreError>>;
    /// 行を足すか、claims と updated_at をまるごと置き換える。
    fn upsert(&mut self, record: &UserClaimsRecord) -> BoxFuture<'_, Result<(), StoreError>>;
    /// 行を消したら true、なければ false。
    fn delete(&mut self, subject: &Subject) -> BoxFuture<'_, Result<bool, StoreError>>;
}
```

リポジトリは値を検査しない。検査は書き込むユースケースが行う。

### 検査、対応表、呼び出し側の関数

`crates/application/src/user_claims.rs`（`pub mod`。項目は crate の直下にも re-export する）。

```rust
/// 「保存する値の検査」を行う。
pub fn validate_user_claims(claims: &serde_json::Map<String, serde_json::Value>)
    -> Result<(), InvalidUserClaims>;

/// Display に値を入れない。クレームの名前は入れてよい（端末に出すため）。監査には入れない。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum InvalidUserClaims {
    #[error("claims must be at most 16384 bytes as JSON")]
    TooLarge,
    #[error("claims must not contain U+0000")]
    NulCharacter,
    #[error("claim `{0}` cannot be set")]
    Reserved(String),
    #[error("claim `{0}` must not be null")]
    Null(String),
    /// expected は "a boolean" など。
    #[error("claim `{name}` must be {expected}")]
    WrongType { name: String, expected: &'static str },
}

/// スコープに対応するクレームの名前。対応のないスコープでは空。表の順で返す。
pub fn claim_names_for_scope(scope: &str) -> &'static [&'static str];

/// 呼び出し側の入口。`source` を引き、names にない値と最上位の null を捨てて返す。`sub` は付けない。
pub async fn find_user_claims(
    source: &dyn UserClaims,
    uow: &mut dyn UnitOfWork,
    request: UserClaimsRequest<'_>,
) -> Result<serde_json::Map<String, serde_json::Value>, UserClaimsError>;
```

検査は `TooLarge`、`NulCharacter`、クレームごとの検査の順に行い、最初の誤りを返す。1 つのクレームの検査は `Reserved`、`Null`、`WrongType` の順である（`{"sub": null}` は `Reserved`、`{"name": null}` は `Null`）。複数のクレームが誤っているときにどれを返すかは決めない。

### 管理のユースケース

```rust
/// クレームの行を指す方法。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserClaimsOwner {
    /// 内蔵のユーザー。いなければ AdminError::NotFound。無効なユーザーも指せる。
    User(Username),
    /// 任意の Subject。ユーザーの有無を確かめない。
    Subject(Subject),
}

impl AdminService {
    pub async fn set_user_claims(&self, ctx: &RequestContext, owner: &UserClaimsOwner,
        claims: serde_json::Map<String, serde_json::Value>) -> Result<(), AdminError>;
    /// 行がなければ NotFound。
    pub async fn get_user_claims(&self, ctx: &RequestContext, owner: &UserClaimsOwner)
        -> Result<serde_json::Map<String, serde_json::Value>, AdminError>;
    /// 行がなければ NotFound。
    pub async fn delete_user_claims(&self, ctx: &RequestContext, owner: &UserClaimsOwner)
        -> Result<(), AdminError>;
}
```

- `AdminError` に `InvalidUserClaims(InvalidUserClaims)` を足す（`#[error("invalid user claims: {0}")]`）。
- `set` は検査を DB の前に行う。ユーザーの解決、行の変更、監査は 1 つのトランザクションで行う。
- 監査は `AuditKind::UserClaimsUpdated`（`user.claims_updated`）と `AuditKind::UserClaimsDeleted`（`user.claims_deleted`）。actor は `admin`、`subject` に対象を入れ、`details` は空にする。`get` と、失敗した操作は監査に残さない。

### CLI

| コマンド | 動作 | 終了コード |
|---|---|---|
| `komainu user claims set --user <ユーザー名>` | 標準入力の JSON で行をまるごと置き換える | 0。JSON の不備 2、ユーザーがない 3 |
| `komainu user claims show --user <ユーザー名>` | 保存した JSON を整形して標準出力に出す | 0。ユーザーか行がない 3 |
| `komainu user claims delete --user <ユーザー名>` | 行を消す | 0。ユーザーか行がない 3 |

`--user` の代わりに `--subject <値>` を使える（委譲で来る、komainu にいない利用者のため）。このときはユーザーの有無を確かめない。`--user` と `--subject` はどちらか一方だけが必須で、両方またはどちらもなければ 2、ユーザー名や `Subject` の形式の誤りも 2 である。DB の障害はほかの管理コマンドと同じく 1。`set` と `delete` は成功しても何も出さない。`set` は JSON の検査をユーザーの検索より先に行うので、両方が誤りなら 2 になる。DB への接続はほかの管理コマンドと同じくコマンドの処理より先なので、接続できなければ JSON が誤りでも 1 になる。JSON のエラーの文に入力の値を入れない（オブジェクトでない入力を serde で直接 Map に読むと値が文に出るので、`Value` に読んでから確かめる）。変更は監査 `user.claims_updated` と `user.claims_deleted` に残し、値も名前も入れない。

## データ

```sql
CREATE TABLE user_claims (
    subject text PRIMARY KEY CHECK (octet_length(subject) BETWEEN 1 AND 255),
    claims jsonb NOT NULL,
    updated_at timestamptz NOT NULL
);
```

マイグレーションは `0036_user_claims.sql`。0035 は並行して進む Device Authorization Grant が使うので空ける。sqlx は未適用の版を番号によらず適用するので、後から 0035 が入ってもよい。`updated_at` は `Clock` の時刻を書く。保存した `claims` がオブジェクトでなければ、行の破損として `StoreError` を返す（`error.rs` の `corrupted`）。

`credential_data` とは分ける。そちらは Credential の構成ごとの値で、形も寿命も違うためである。

### 保存する値の検査

`user claims set`、委譲 API の `claims`、IdP 連携の自動作成は、同じ検査を通す。

- JSON のオブジェクトで、直列化して（`serde_json::to_vec`。空白なし）16384 バイト以下。空のオブジェクトは置ける。
- 名前にも値にも、どの深さでも U+0000 を含まない（PostgreSQL の `jsonb` が保存できないため）。
- 置けない名前: `sub`、`iss`、`aud`、`exp`、`iat`、`nbf`、`jti`、`auth_time`、`nonce`、`acr`、`amr`、`azp`、`at_hash`、`c_hash`、`s_hash`、`sid`、`cnf`、`_claim_names`、`_claim_sources`。
- 標準クレーム（OIDC Core §5.1）の型: `email_verified` と `phone_number_verified` は真偽値、`updated_at` は 0 以上の整数（`serde_json` の `as_u64` が値を返すもの。`1.0` のような小数の表記は拒む）、`address` は文字列だけを値に持つオブジェクト、ほかは空でない文字列。
- 最上位の `null` の値は置けない。標準にない名前の型は問わず、その中の `null` も許す。`address` の値は空の文字列でもよく、空のオブジェクトも許す。
- 同じ名前が 2 回あるときは、後の値を採る（`serde_json` の動作）。

## 振る舞い

- **読む時点**: UserInfo が呼ばれるたびに引く。認可の時点の写しは持たない。名前を直せばすぐ反映され、写しを消し忘れることもない。
- **ID トークン**: 認可コードフローでは、スコープで求めたクレームを ID トークンに入れず、UserInfo だけで返す（OIDC Core §5.4）。
- **スコープから名前への対応**は komainu が固定で持つ。

| スコープ | クレーム |
|---|---|
| `profile` | `name`、`family_name`、`given_name`、`middle_name`、`nickname`、`preferred_username`、`profile`、`picture`、`website`、`gender`、`birthdate`、`zoneinfo`、`locale`、`updated_at` |
| `email` | `email`、`email_verified` |
| `address` | `address` |
| `phone` | `phone_number`、`phone_number_verified` |

- 呼び出し側は `find_user_claims` を使う。port が返した値から `names` にないものと `null` を捨て、`sub` を自分で付ける。port の実装の誤りで、同意していない値が漏れないようにするためである。
- `preferred_username` を内蔵のユーザー名から補うことはしない。返したければ保存する。

## エラー

| 状況 | 返すもの | 呼び出し側の扱い |
|---|---|---|
| 利用者のクレームがない | `Ok` で空の Map | `sub` だけを返す |
| 会員 DB につながらない | `UserClaimsError::Unavailable` | UserInfo は `503`。値を欠いたまま `200` にしない |
| DB の障害 | `UserClaimsError::Store` | 同上 |
| 利用者が無効 | port は呼ばれない | `is_active` が偽なら、UserInfo は `401 invalid_token` |

## 設定

なし。

## 受け入れ条件

- `{"name": "Alice", "email": "a@example.com"}` を保存し、`names = ["name"]` で引くと、`name` だけが返る。
- 行のない `Subject` では空の Map が返る。
- `{"sub": "x"}`、`{"email_verified": "true"}`、`{"name": null}`、16385 バイトの JSON は、`set` が終了コード 2 で拒む。
- 差し替えた `UserClaims` が `names` にない `email` を返しても、呼び出し側が捨てる。
- `set` の後の監査に、クレームの名前も値も出ない。
- `komainu user claims set` のバイナリで入れた後、同じ DB の `PgUnitOfWorkFactory` と `StoredUserClaims` を `claim_names_for_scope("profile")` の名前で `find_user_claims` を通して引くと、`name` が返る（F-9）。`openid` や未知のスコープでは空になる。
- 16384 バイトの JSON と `{}` は保存できる。U+0000 を含む文字列（JSON のエスケープで書いたもの）と `["a"]` は終了コード 2 で、2 のときは既存の行が変わらない。
- `--subject` に、ユーザーにない値を渡しても `set`、`show`、`delete` ができる。いないユーザー名では 3 になる。
- builder に渡した `UserClaims` が `Komainu::user_claims` で返り、それを引いても表の値は返らない（F-8）。渡さなければ表の値が返る。
- `UserClaimsRecord` の `Debug` に、クレームの名前も値も出ない。

## タスク計画

検証はどのタスクも [CLAUDE.md](../../../../CLAUDE.md) の「確認」のコマンド（fmt、clippy、nextest、doctest）である。

```mermaid
graph LR
  T1 --> T2 --> T3
```

### T1. port、表、既定の実装

- 依存: なし
- 対象: `crates/application/src/port/{user_claims,repository,store,mod}.rs`、`crates/application/src/deps.rs`、`crates/adapter-postgres/migrations/0036_user_claims.sql`、`crates/adapter-postgres/src/{user_claims,uow,lib}.rs`、`crates/testkit/src/{store,env,lib}.rs` と新しい `user_claims.rs`、`crates/testkit/src/conformance/cases.rs`、`crates/testkit/tests/in_memory_conformance.rs`、`crates/testkit/Cargo.toml` と `Cargo.lock`、`crates/adapter-postgres/tests/postgres.rs`、`crates/komainu/src/builder.rs`、`crates/komainu/tests/user_claims.rs`、`crates/komainu/Cargo.toml`
- 内容: `UserClaims`、`UserClaimsRequest`、`UserClaimsError`、`StoredUserClaims`、`UserClaimsRepository` と 2 つの store の実装、適合ケース `user_claims_roundtrip`（足す、置き換える、引く、消す、ない行）、`Dependencies`、builder、`StaticUserClaims`（F-8）。`komainu-testkit` の通常の依存に、ワークスペースの `serde_json` を足す（外部の依存は増えない）。`postgres.rs` で `Dependencies` を全フィールドで組み立てている 3 か所に `user_claims` を足す。`tests/user_claims.rs` は `crates/komainu/Cargo.toml` の `[[test]]` に `required-features = ["http", "std"]` で登録する
- 完了条件: 適合ケースがインメモリと PostgreSQL の両方で通る。builder の受け入れ条件、`names` での絞り込み、ない行、`Debug` のテストが通る。「確認」のコマンドに加えて `cargo clippy -p komainu --all-targets --no-default-features --features vci -- -D warnings` が通る（CI の lint と同じ）

### T2. 検査、対応表、管理のユースケース

- 依存: T1
- 対象: `crates/application/src/{user_claims,lib,audit}.rs`、`crates/application/src/admin/{user_claims,mod,error}.rs`、`crates/application/tests/user_claims.rs`、`crates/server/src/cli/mod.rs`（`admin_exit` の新しい `AdminError` を終了コード 2 にする）
- 内容: `validate_user_claims`、`claim_names_for_scope`、`find_user_claims`、`AdminService` の 3 つのメソッド、監査の 2 種類（F-9、N-2）
- 完了条件: 検査の各規則と境界値（16384 と 16385 バイト）、余分な値と `null` を捨てること、対応表、監査の中身のテストが通る

### T3. CLI と文書

- 依存: T2
- 対象: `crates/server/src/cli/{user_claims,user,mod}.rs`、`crates/server/tests/user_claims.rs`（`pg-tests`）、`README.md`、`CHANGELOG.md`、この文書の状態
- 内容: `komainu user claims set | show | delete`（F-9）。README のコマンド一覧に足す。CHANGELOG の Added に port と CLI と移行（`komainu migrate`）を、Changed に **Breaking** として `UnitOfWork::user_claims`、`Dependencies::user_claims`、`AdminError` と `AuditKind` の追加を書く。値を返すエンドポイントはまだないことも書く。この文書の状態を「実装済み（I-3）」にする
- 完了条件: 受け入れ条件のうち、終了コード、`--subject`、監査、F-9 のものを、実際のバイナリと PostgreSQL のテストで確かめられる。サイトのビルドとリンク検査（`cd site && npm ci && npm run build && npm run check:links`）が通る

## 未決事項

なし。
