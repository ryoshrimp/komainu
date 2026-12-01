# jwt-bearer グラントでのクライアント使用記録 設計書

- 状態: 草案
- 最終更新: 2026-12-01
- 関連: [Issue #115](https://github.com/ryoshrimp/komainu/issues/115)、[Issue #30](https://github.com/ryoshrimp/komainu/issues/30)、[PR #72](https://github.com/ryoshrimp/komainu/pull/72)、[動的クライアント登録 設計書](../dynamic-client-registration/README.md) §4.9

## 1. 概要

未使用の動的クライアントの掃除（`RegistrationPolicy::unused_client_ttl`）は、`first_used_at` が空のクライアントを削除する。`first_used_at` を書く `ClientRepository::mark_used` は、認可コードの発行と `client_credentials` でしか呼ばれず、jwt-bearer グラント（RFC 7523）では呼ばれない。そのため、管理者が `client update` で動的クライアントの許可グラントを jwt-bearer に変え、そのクライアントが jwt-bearer だけを使っていると、使われていても未使用として掃除されうる。

本書では、jwt-bearer でトークンを発行するときにも `mark_used` を呼ぶようにする。

## 2. 要件

### 2.1 利用者と目的

- 運用者: 動的クライアントに jwt-bearer を足して（または jwt-bearer だけにして）使わせても、使われている限り掃除されない。

### 2.2 スコープ

- やること:
  - `TokenService` の jwt-bearer グラントの処理（`crates/application/src/token/mod.rs` の `jwt_bearer`）で、トークンを発行するときに `mark_used` を呼ぶ
  - jwt-bearer だけを使った動的クライアントが掃除されないことを確かめるテスト
  - `CHANGELOG.md` の `### Fixed` と、動的クライアント登録 設計書 §4.9 の記述の更新
- やらないこと:
  - アサーションが拒否されたとき（`Step::Rejected`）や、スコープ・audience の解決で失敗したときに使用済みにすること。トークンを発行したときだけを「使用」とする（`client_credentials` と同じ）
  - `ClientRepository::mark_used` の契約、`first_used_at` の列、掃除の条件（`delete_unused_dynamic`、`delete_unused_metadata_document`）の変更
  - リフレッシュトークンのグラントでの `mark_used`。jwt-bearer はリフレッシュトークンを発行せず、リフレッシュトークンは認可コードの発行（そこで使用済みになる）からしか生まれない
  - 動的登録で jwt-bearer を拒否する今の振る舞いの変更
  - PostgreSQL アダプタの変更（`mark_used` は実装済みで、適合テスト `crates/testkit/src/conformance/cases.rs` で確かめられている）
  - 既存データの補正。修正前に jwt-bearer だけでグラントを得た動的クライアントは `first_used_at` が空のままで、アップグレード後に TTL までに一度もトークンを取らなければ掃除される。動的登録では jwt-bearer を拒否するので対象はまれで、次に jwt-bearer で発行した時点で使用済みになる。マイグレーションは足さず、CHANGELOG に一言書く
  - 「未使用の動的クライアントはグラントを持たない」という前提の記述（DCR 設計書 §4.9 の purge の項、`crates/application/src/maintenance.rs` の rustdoc）の変更。本修正で正しくなるので変えない

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | jwt-bearer でトークンを発行したクライアントを使用済みにする | jwt-bearer でトークンを発行したとき、そのクライアントの `first_used_at` が発行時刻（`Clock::now()`）になる。すでに入っていれば変わらない（これは `mark_used` の契約で、適合テスト `crates/testkit/src/conformance/cases.rs` が確かめるので本書のテストの対象外） |
| F-2 | 拒否されたアサーションでは使用済みにしない | アサーションが拒否された（監査 `assertion.rejected` が残る）とき、`first_used_at` は空のまま |
| F-3 | jwt-bearer だけを使った動的クライアントは掃除されない | 動的登録したクライアントを管理者の更新で jwt-bearer だけにし、jwt-bearer でトークンを発行してから `unused_client_ttl` を過ぎて `purge_expired` を呼んでも、そのクライアントは `Active` のまま。同じ条件で一度も使っていない動的クライアントは `Deleted` になる |

### 2.4 非機能要件

該当なし（クエリが 1 回増えるだけで、`client_credentials` と同じ負荷）。

### 2.5 前提と制約

- Rust（ワークスペースの既存の版）。テストはインメモリのストア（`komainu-testkit`）を使うアプリケーション層の結合テスト。
- `mark_used` は `jwt_bearer` が受け取った作業単位（`uow`）で呼ぶ。この作業単位は成功時（`Step::Issued`）だけコミットされ、拒否やエラーのときは捨てられる（`TokenService` の `exchange`）。

## 3. 全体構成

変更するのは `komainu-application` の `TokenService` だけ。

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| `TokenService`（jwt-bearer） | アサーションを検証し、グラントを作ってトークンを発行する | `crates/application/src/token/mod.rs` | 本書 §5 |

### 3.1 技術選定

該当なし。

### 3.2 主要な流れ

jwt-bearer の成功時の流れは次のようになる（太字が追加）。

1. スコープと audience を解決する
2. アサーションを検証する（拒否なら `Step::Rejected` を返し、`uow` は捨てられる）
3. `Grant::for_jwt_bearer` でグラントを作り、`uow.grants().insert(&grant)`
4. **`uow.clients().mark_used(client.id(), now)`**
5. `issue_tokens` でトークンを発行し、`Step::Issued` を返す（呼び出し元が監査を足してコミットする）

## 4. コンポーネント間の契約

公開インターフェースの変更はない。使う既存の契約は次のとおり（`crates/application/src/port/repository.rs`）。

```rust
/// Sets `first_used_at = now` when it is NULL. No-op otherwise or when the client is absent.
fn mark_used(
    &mut self,
    id: &ClientId,
    now: OffsetDateTime,
) -> BoxFuture<'_, Result<(), StoreError>>;
```

## 5. コンポーネント詳細

### 5.1 `TokenService::jwt_bearer`（`crates/application/src/token/mod.rs`）

- `uow.grants().insert(&grant).await?;` の直後に `uow.clients().mark_used(client.id(), now).await?;` を足す。`now` はグラントの作成に使ったものと同じ値。`client_credentials`（同ファイルの `uow.clients().mark_used(client.id(), now).await?;`）と同じ形にする。
- エラー: `mark_used` の `StoreError` は `?` で `TokenError` に変わる（`client_credentials` と同じ）。呼び出し側の扱いは変わらない。
- 監査イベントは足さない。

### 5.2 テスト（`crates/application/tests/token.rs` の `mod jwt_bearer`）

`first_used_at` と purge の既存テストは `crates/application/tests/registration_admin.rs` にあるが、本テストは jwt-bearer の補助関数（`request`、`rejected`、`map`、`jwks_document`、定数 `IDP`・`GRANT`）を使い回すため `token.rs` の `mod jwt_bearer` に置く。必要な import（`RegistrationService`、`RegistrationRequest`、`RegistrationPolicy`、`RegistrationMode`、`ClientUpdate`、`ClientStatus`、`OpaqueToken`、`Secret`、`serde_json::json` など）はモジュール内に足す。

テスト関数 `jwt_bearer_marks_a_dynamic_client_used_and_keeps_it_from_the_purge` を足す。組み立て方:

1. `config().with_registration(RegistrationPolicy::new(RegistrationMode::Open).with_unused_client_ttl(Some(Duration::hours(24))))` で `Fixture::with_config` を作る（TTL は既定値と同じだが、テストの前提として明示する。既存の purge テストと同じ書き方）。`assertion_fixture` は使わない（違いは JWKS フェッチャーだけで、jwt-bearer は発行者の静的な `jwks` を使う）。`RegistrationService::new(fx.env.deps.clone())` を作る。
2. 動的クライアントを 2 つ登録する。呼び出しは `block_on(service.register(&ctx(), RegistrationRequest { members: json!({ "redirect_uris": [REDIRECT] }).as_object().cloned().unwrap() }, None, "https://as.example.com/register"))`（第 3 引数は初期アクセストークンで `None`、第 4 引数は `client_configuration_base`）。`registration.rs` のヘルパーは private なので、テスト内に直接書く（common へは移さない）。1 つ目を「使う」クライアント、2 つ目を「使わない」クライアントにする。1 つ目は本文（`ClientInformation::body`）の `client_id` と `client_secret` から `Registered { id: ClientId::try_new(..), secret: OpaqueToken::try_new(Secret::new(..)) }` を作り、認証には `.basic()` を使う。
3. `block_on(fx.admin.update_client(&ctx(), &id, ClientUpdate { grant_types: Some([GrantType::JwtBearer].into()), redirect_uris: Some(vec![]), ..Default::default() })).unwrap()` で、1 つ目の許可グラントを jwt-bearer だけにする（`authorization_code` を外すので `redirect_uris` を空にする）。
4. 補助関数 `fn trust(fx: &Fixture, client: &ClientId) -> SigningKey` を `mod jwt_bearer` に切り出す。中身は `setup` の該当部分と同じで、`key_with_kid("idp-1")` の生成、発行者 `IDP` の登録（`allowed_clients` は `client` だけ）、`create_user(fx, "alice")`、`map(fx, "u-1", "alice")`。`setup` は変えない。1 つ目のクライアントでこれを呼ぶ。
5. F-2: `key_with_kid("idp-1")` で作った別の鍵で署名したアサーション（jti は F-1 と別の値）で jwt-bearer を要求し、結果が `Err(TokenError::InvalidGrant)`、`rejected(&fx) == [(IDP.to_owned(), "signature".to_owned())]`、1 つ目の `first_used_at` が `None` であることを確かめる。
6. F-1: 要求前に `let now = fx.env.clock.now();` を取り、`assertion_with(&fx, &key, IDP, "u-1", "<jti>", ISSUER, 60)`（`key` は `trust` の戻り値）で作った正しいアサーションで jwt-bearer を要求してトークンが発行される（`Ok`）ことと、1 つ目の `first_used_at` が `Some(now)` であることを確かめる（`FixedClock` は自動では進まない）。
7. F-3: `fx.env.clock.advance(Duration::hours(25))` の後 `block_on(fx.maintenance.purge_expired(&ctx()))` を呼ぶ。`unused_clients_deleted == 1`、1 つ目が `ClientStatus::Active`、2 つ目が `ClientStatus::Deleted` であることを確かめる。

状態はストアから直接読む: `fx.env.store.state().clients[&id].first_used_at` と `.status`（`registration_admin.rs` の既存テストと同じ）。

### 5.3 動的クライアント登録 設計書（`docs/design/dynamic-client-registration/README.md` §4.9）

「認可コードを発行するとき（`proceed` と `decide` の承認）と、`client_credentials` でトークンを発行するとき、同じ作業単位で `clients().mark_used(client_id, now)` を呼ぶ。」を、「…`client_credentials` か jwt-bearer でトークンを発行するとき、…」に直す。末尾に「（jwt-bearer は [Issue #115](https://github.com/ryoshrimp/komainu/issues/115) で追加）」と添える。

### 5.4 CHANGELOG（`CHANGELOG.md`）

`## [Unreleased]` の `### Fixed` の末尾に次を足す。

```markdown
- A dynamic client that only uses the jwt-bearer grant is now marked used when it gets a token, so
  the cleanup of unused clients (`unused_client_ttl`) no longer deletes it (#115). A client that
  got its tokens only by jwt-bearer before this fix is marked used the next time it gets one; until then it
  can still be deleted once it is older than `unused_client_ttl`.
```

## 6. タスク計画

### T1. jwt-bearer でクライアントを使用済みにする

- 依存: なし
- 対象: `crates/application/src/token/mod.rs`、`crates/application/tests/token.rs`、`docs/design/dynamic-client-registration/README.md`、`CHANGELOG.md`
- 内容: §5.1〜§5.4（F-1、F-2、F-3）
- 完了条件: §5.2 のテストが通り、§5.1 の変更を戻すとそのテストが失敗する。既存のテストがすべて通る。
- 検証: `cargo test -p komainu-application --test token jwt_bearer`、`cargo test --workspace`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo fmt --all -- --check`（PostgreSQL アダプタを変えないので `--features pg-tests` は付けなくてよい。CI は付けて実行する）

## 7. 未決事項

なし。
