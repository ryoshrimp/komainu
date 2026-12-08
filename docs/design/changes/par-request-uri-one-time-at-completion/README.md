# PAR の request_uri の一回限りの強制を認可の完了時に行う 設計書

- 状態: レビュー済み
- 最終更新: 2026-12-08
- 関連: [#202](https://github.com/ryoshrimp/komainu/issues/202)、[#197](https://github.com/ryoshrimp/komainu/issues/197)、[changes/rfc9126-par](../rfc9126-par/README.md)、[changes/conformance-browser-modules](../conformance-browser-modules/README.md)、[docs/security/rfc9126.md](../../../security/rfc9126.md)、[docs/conformance/oid4vci.md](../../../conformance/oid4vci.md)、FAPI 2.0 Security Profile（Final）5.3.2.2 Note 3、RFC 9126 §4

## 1. 概要

今の komainu は、`/authorize` が `request_uri` を受け取った時点で、押し込まれた要求（PAR）の行を `DELETE ... RETURNING` で消す。そのため、認可ページの読み込み直しやブラウザの先読みで 2 回目の `/authorize` がエラー画面になる。FAPI 2.0 Security Profile 5.3.2.2 Note 3 は、一回限りの強制を認可ページの読み込み時ではなく認可の時点で行うよう勧めている。適合テストの `fapi2-security-profile-final-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds` もこの振る舞いを確かめる。

この変更では、`/authorize` は PAR の行を読むだけにし、認可の完了（認可コードの発行、またはユーザーの拒否）のときに、同じトランザクションで行に使用済みの印（`used_at`）を付ける。同じ `request_uri` から作った別の認可要求は、印が付いた後は完了できない。

## 2. 要件

### 2.1 利用者と目的

- komainu を使うクライアントとそのユーザー: 認可ページを読み込み直しても、ログインと同意を続けられる。
- komainu のメンテナー: OID4VCI の適合テスト（HAIP の 4 プラン）で、上のモジュールを通し、認定の条件（`FAILED` と `INTERRUPTED` がない）を満たす。

### 2.2 スコープ

- やること
  - `pushed_authorization_requests` に `used_at`（使用済みの時刻）と `retain_until`（行を残す期限）を足す。`authorization_requests` に `request_uri_hash`（元になった PAR）を足す。
  - port `PushedAuthorizationRequestRepository` の `take` をやめ、`find` と `mark_used` にする。Postgres の adapter とメモリの store（testkit）、ストアの適合ケースを合わせる。
  - `/authorize`（`AuthorizationService::start`）は PAR の行を読むだけにする。認可コードの発行（`proceed` の自動承認、`decide` の承認）とユーザーの拒否（`decide` の拒否）で `mark_used` する。
  - purge は PAR の行を `retain_until` で消す。
  - `docs/security/rfc9126.md`、`docs/conformance/oid4vci.md`、CHANGELOG、設計書の索引を直す。`conformance/vci/run.sh all` を手元で回し、結果を文書に書く。
- やらないこと
  - 検証エラーのリダイレクト（即時のリダイレクトと、ログイン後まで保留するエラー）での使用済みの印。これは認可の完了ではない。読み込み直しても同じエラーになるだけで、コードは出ない。
  - 同じ `request_uri` から作った、ほかの pending の認可要求を無効にすること。完了時に `mark_used` が失敗することで防ぐ。
  - 設定項目の追加（今の「読み込み時に消費」に戻す切り替えなど）。
  - 完了時に PAR の期限（`expires_at`）を見ること。期限は `/authorize` での読み込み時だけ確かめる（§2.3 F-5）。
  - HTTP 層（`crates/http`）の画面やルーティングの変更。後続の完了の失敗は、今ある `NonRedirectableError::InvalidRequestUri` のエラー画面で出す。
  - 適合テストのブラウザ設定（`conformance/vci/plans/haip.json`）と `expected-failures.json` の変更。

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 完了前なら同じ `request_uri` を何度でも読み込める | 押し込んだ要求の `request_uri` で、ログインせずに `/authorize` を 2 回呼ぶと、2 回とも `AuthorizeOutcome::LoginRequired` になる（それぞれ別の `request_id`）。2 回目の `request_id` でログインして同意すると、認可コード付きのリダイレクトになる |
| F-2 | 完了した後は使えない | 認可コードを発行した後、またはユーザーが拒否した後の同じ `request_uri` での `/authorize` は、`NonRedirectableError::InvalidRequestUri` になる |
| F-3 | 同じ `request_uri` から作った別の要求は、先に完了したものがあると完了できない | 要求 A と B を同じ `request_uri` から作り、B を承認（または拒否）した後で、A の `decide`（承認・拒否とも）は `NonRedirectableError::InvalidRequestUri` になり、認可コード・同意・監査イベントを書かず、A は pending のまま。A がログイン後の `resume` で同意済みにより自動承認される場合も同じエラーになる。A の `resume` で同意が要る場合は、今どおり `ConsentRequired` を返してよい（同意画面は出し、決定のときに失敗する） |
| F-4 | 同時の完了は 1 つだけ通る | 同じ PAR の行に対して、2 つのトランザクションが `mark_used` を呼ぶと、`true` を返すのは 1 つだけ（もう一方は先のトランザクションの終了を待ってから `false`） |
| F-5 | PAR の期限は読み込み時だけ見る | PAR の期限（`expires_at`）を過ぎた後でも、期限内に作った認可要求は、その認可要求の期限内なら完了できる。期限を過ぎた `request_uri` の新しい `/authorize` は今どおり `InvalidRequestUri` |
| F-6 | 完了以外の失敗では使用済みにしない | PAR のパラメータが `/authorize` の再検証で失敗した後も、同じ `request_uri` の `/authorize` は 1 回目と同じ outcome（即時のエラーのリダイレクト、保留の `LoginRequired`、または `ErrorRedirectConfirmation`）になり、`InvalidRequestUri` にはならない。テストでは、未ログインで保留される場合（`LoginRequired`）と、ログイン済みの管理クライアントで即時にリダイレクトされる場合の 2 つを確かめる。`ClientMetadataUnavailable`、クライアントの無効化など、検証より前の失敗でも行は変わらない。テストでは、無効にしたクライアントの `/authorize` が `UnknownClient` になった後、有効に戻すと同じ `request_uri` で `LoginRequired` になることも確かめる |
| F-7 | ほかのクライアントの `client_id` では行が残る | `request_uri` をほかのクライアントの `client_id` で使うと `InvalidRequestUri` になり、そのあと本来のクライアントでは使える |
| F-8 | 使用済みの行は purge まで残る | purge は `retain_until <= cutoff` の PAR の行だけを消す。`expires_at` を過ぎても `retain_until` 前の行は残る |
| F-9 | 適合テストが通る | `conformance/vci/run.sh all` の 4 プランすべてで、`fapi2-security-profile-final-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds` が `FINISHED`・`PASSED` になる。ほかのモジュールの結果は [docs/conformance/oid4vci.md](../../../conformance/oid4vci.md) の 2026-12-07 の手元の実行の表（「After the change」）から変わらない（`par-attempt-reuse-request_uri` などの 3 つは `REVIEW` のまま）。`run.sh all` の終了コードは 0 |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 一回限りの保証 | 同じ `request_uri` から認可コードが 2 つ出ることはない（並行でも）。Postgres では行ロックで直列化する（`UPDATE ... WHERE used_at IS NULL`） | ストアの適合ケース（F-4）、アプリケーションのテスト（F-3） |
| N-2 | 秘密の扱い | `authorization_requests.request_uri_hash` は `request_uri` の乱数部分の SHA-256（32 バイト）だけ。ログ（`tracing`）と監査に `request_uri` もそのハッシュも出さない | レビュー、Postgres の列の `CHECK` |
| N-3 | データの寿命 | PAR の行の `retain_until` は、`/par` の時刻 + `pushed_authorization_request_ttl` + `authorization_request_ttl`（既定 60 + 600 秒）。行は `retain_until` を過ぎ、`purge_grace` の後の purge で消える | ドメインの単体テスト（`create` の `retain_until` と飽和）、`/par` のアプリケーションテスト（保存した行の `retain_until`）、ストアの適合ケース（F-8） |

### 2.5 前提と制約

- Rust（edition とツールチェーンはワークスペースのとおり）、Postgres（`sqlx`）。マイグレーションは `crates/adapter-postgres/migrations/` の連番で、次は `0028`。
- 0.x なので、公開型の変更（`NewAuthorizationRequest` などへのフィールド追加、port のメソッドの置き換え）は破壊的変更として CHANGELOG の `### Changed` に書く。
- `retain_until` = `expires_at` + `authorization_request_ttl`。認可要求は PAR の期限内に作られ、作った時刻 + `authorization_request_ttl` で期限が切れるので、派生した認可要求が完了しうる間は PAR の行が必ず残る。`authorization_request_ttl` を途中で縮めた場合もこの関係は保たれる。延ばした場合に行がなければ、`mark_used` が `false` を返して完了がエラーになる（安全側）。
- ストアのトランザクションは READ COMMITTED（既存どおり）。

## 3. 全体構成

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| ドメイン | `PushedAuthorizationRequest` に `used_at`・`retain_until`、`AuthorizationRequest` に `request_uri_hash` を持たせる | `crates/domain/src/authorization/` | §5.1 |
| port | PAR のリポジトリの `find`・`mark_used` | `crates/application/src/port/repository.rs` | §4.1 |
| Postgres adapter | 列の追加、`find`・`mark_used`、purge | `crates/adapter-postgres/` | §5.2 |
| メモリの store | 同上 | `crates/testkit/src/store.rs` | §5.3 |
| 認可サービス | 読み込み時は読むだけ、完了時に `mark_used` | `crates/application/src/authorization/` | §5.4 |
| 文書 | チェックリスト、適合テストの結果、CHANGELOG | `docs/`、`CHANGELOG.md` | §6 T3 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| 使用済みの記録 | PAR の行に `used_at` を付け、`retain_until` まで残す | 行ロックで同時の完了を直列化でき、テーブルが増えない。PAR の期限（既定 60 秒）より派生した認可要求の寿命（600 秒）が長いので、`retain_until` で purge を遅らせる | 使用済みハッシュの別テーブル（テーブルが増える）。完了時に同じ PAR 由来のほかの pending 要求を無効にする（同時の完了で互いの行ロックを待ち、デッドロックの恐れ） |
| 後続の完了の失敗 | 今ある `InvalidRequestUri` のエラー画面（400、リダイレクトしない） | 読み込み時の使用済みと同じ扱いで、画面の追加が要らない | クライアントへ `error` をリダイレクト（読み込み時の扱いと揃わない） |

### 3.2 主要な流れ

```mermaid
sequenceDiagram
  participant B as ブラウザ
  participant A as AuthorizationService
  participant S as Store
  B->>A: start（1 回目、request_uri）
  A->>S: find（読むだけ）
  A->>S: insert 認可要求 A（request_uri_hash）
  A-->>B: LoginRequired（A）
  B->>A: start（2 回目、同じ request_uri）
  A->>S: find（まだ used_at は空）
  A->>S: insert 認可要求 B（request_uri_hash）
  A-->>B: LoginRequired（B）
  B->>A: login（B）→ resume（B）
  A-->>B: ConsentRequired（B）
  B->>A: decide（B、承認）
  A->>S: mark_used（true）、コード発行、commit
  A-->>B: コード付きリダイレクト
  B->>A: decide（A）または start（3 回目）
  A->>S: mark_used（false）／find（used_at あり）
  A-->>B: InvalidRequestUri のエラー画面
```

## 4. コンポーネント間の契約

### 4.1 port `PushedAuthorizationRequestRepository`

```rust
/// Authorization requests pushed to `/par` (RFC 9126).
pub trait PushedAuthorizationRequestRepository: Send {
    /// A duplicate `request_uri_hash` is `Conflict`.
    fn insert(
        &mut self,
        request: &PushedAuthorizationRequest,
    ) -> BoxFuture<'_, Result<(), StoreError>>;
    /// Reads the row, expired or used or not, without a lock. `None` when there is no row.
    fn find(
        &mut self,
        request_uri_hash: &TokenHash,
    ) -> BoxFuture<'_, Result<Option<PushedAuthorizationRequest>, StoreError>>;
    /// Sets `used_at` to `now` when the row exists and `used_at` is not set, and returns whether
    /// it did. Does not look at `expires_at`. Of two concurrent calls for the same hash, at most
    /// one returns `true`; the other waits until the unit of work of the first ends.
    fn mark_used(
        &mut self,
        request_uri_hash: &TokenHash,
        now: OffsetDateTime,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;
}
```

- `take` は削除する（T2）。T1 の間は残し、T2 で呼び出し側がなくなってから消す。
- `mark_used` の `now` は、同じ unit of work で `approve`・`deny` に渡すのと同じ値（`proceed` では `proceed` の中で取る `now`、`decide` では `decide` の `now`）。
- port のトレイトと各メソッドの doc コメントを、この契約に合わせて書き直す。
- `mark_used` が `true` を返したトランザクションがロールバックされたら、`used_at` は空に戻る（通常のトランザクションの意味のとおり）。

### 4.2 purge

`PurgeRepository::purge_expired(cutoff)` は、`pushed_authorization_requests` を `retain_until <= cutoff` で消す（今は `expires_at <= cutoff`）。`PurgeCounts::pushed_authorization_requests` の意味（消した行数）は変えない。

### 4.3 エラー

| 状況 | 返すもの | 呼び出し側（HTTP 層）の扱い |
|---|---|---|
| `start` で行がない、期限切れ（`expires_at <= now`）、`used_at` あり、`client_id` が違う、形式が違う | `AuthorizeError::NonRedirectable(NonRedirectableError::InvalidRequestUri)` | 今どおりエラー画面（`ErrorKind::InvalidRequestUri`、400、"The request_uri is invalid, expired or already used."） |
| 完了時（`proceed` の自動承認、`decide`）に `mark_used` が `false` | 同上 | 同上。`decide` と `resume` のエラーは今どおり `NonRedirectableError` をエラー画面にする経路を通る |

## 5. コンポーネント詳細

### 5.1 ドメイン

`crates/domain/src/authorization/pushed.rs`

- `PushedAuthorizationRequest` と `PushedAuthorizationRequestRecord` に次を足す。

  ```rust
  /// When an authorization request made from this one was completed (code issued or denied).
  pub used_at: Option<OffsetDateTime>,
  /// Until when the row is kept (purge). `expires_at` + `authorization_request_ttl`.
  pub retain_until: OffsetDateTime,
  ```

- `create` の引数を変える。`used_at` は `None`、`retain_until` は `expires_at.saturating_add(retention)`。

  ```rust
  pub fn create(
      new: NewPushedAuthorizationRequest,
      now: OffsetDateTime,
      ttl: Duration,
      retention: Duration,
  ) -> Self;
  ```

- 読み出しを足す: `pub fn used_at(&self) -> Option<OffsetDateTime>`、`pub fn retain_until(&self) -> OffsetDateTime`、`pub fn is_used(&self) -> bool`（`used_at.is_some()`）。
- `Debug` に `used_at` と `retain_until` を足す（秘密ではない）。
- `to_record`・`from_record` を合わせる。
- 型の doc コメントの "usable once until `expires_at`" を、「`expires_at` まで `/authorize` で読み込め、認可の完了で使い切る」に直す。
- 単体テストを足す: `create` の `retain_until` が `expires_at + retention` になること、`retention` が `Duration::MAX` でも飽和すること（既存の `create_with_max_ttl_saturates` に合わせる）、`is_used`。

`crates/domain/src/authorization/request.rs`

- `NewAuthorizationRequest`、`AuthorizationRequest`、`AuthorizationRequestRecord` に次を足す。

  ```rust
  /// SHA-256 of the random part of the `request_uri` this request was made from (RFC 9126).
  /// `None` for a request given in the query.
  pub request_uri_hash: Option<TokenHash>,
  ```

- 読み出し `pub fn request_uri_hash(&self) -> Option<&TokenHash>` を足す。`approve`・`deny` は変えない。

### 5.2 Postgres adapter

`crates/adapter-postgres/migrations/0028_pushed_request_completion.sql`（新規）

```sql
-- #202: request_uri is used up when the authorization completes, not when /authorize loads it.
ALTER TABLE pushed_authorization_requests
    ADD COLUMN used_at timestamptz,
    ADD COLUMN retain_until timestamptz;
UPDATE pushed_authorization_requests SET retain_until = expires_at;
ALTER TABLE pushed_authorization_requests
    ALTER COLUMN retain_until SET NOT NULL,
    ADD CONSTRAINT pushed_authorization_requests_retain_check CHECK (retain_until >= expires_at);
DROP INDEX pushed_authorization_requests_expires_idx;
CREATE INDEX pushed_authorization_requests_retain_idx ON pushed_authorization_requests (retain_until);
ALTER TABLE authorization_requests
    ADD COLUMN request_uri_hash bytea
        CHECK (request_uri_hash IS NULL OR octet_length(request_uri_hash) = 32);
```

- `authorization_requests.request_uri_hash` に外部キーは付けない（PAR の行は purge やクライアントの削除で先に消えうる。行がなければ `mark_used` が `false` を返す）。
- `src/pushed_authorization_request.rs`
  - `from_row` と `insert` に `used_at`、`retain_until` を足す。
  - `find`: `SELECT ... FROM pushed_authorization_requests WHERE request_uri_hash = $1`。
  - `mark_used`: `UPDATE pushed_authorization_requests SET used_at = $2 WHERE request_uri_hash = $1 AND used_at IS NULL`、`rows_affected() == 1` を返す。
  - `take` は T2 で削除する。T1 では、`take` の `RETURNING` に `used_at, retain_until` を足す（`from_row` が新しい列を読むため。足さないと実行時に失敗する）。
- `src/authorization_request.rs`: `insert` と `from_row` に `request_uri_hash` を足す（`hash_to_db`／`hash_from_db` の `Option` 版。`codec.rs` になければ足す）。`update` は `request_uri_hash` を書き換えない（作成時に決まる）。
- `src/purge.rs`: PAR の削除を `DELETE FROM pushed_authorization_requests WHERE retain_until <= $1` にする。

### 5.3 メモリの store（testkit）

`crates/testkit/src/store.rs`

- `find`: `working.pushed_authorization_requests` から複製して返す。
- `mark_used`: 行があり `used_at` が `None` なら `Some(now)` にして `true`、それ以外は `false`。並行性は既存の作業コピーとコミットの仕組みに従う（既存の `delete` と同じ程度の保証でよい）。下の `concurrent_mark_used_has_one_winner` はメモリの store では逐次に走るので通る。行ロックの直列化を実際に確かめるのは Postgres での実行である。
- purge: PAR は `r.retain_until <= cutoff` で消す。
`crates/testkit/src/conformance/cases.rs`（ケースはメモリの store と Postgres の両方で走る）

- 補助関数 `pushed(n, client, expires)` に引数 `retain: i64` を足し、`retain_until: t(retain)`、`used_at: None` にする。既存の呼び出しは `retain = expires` にする（既存のケースの期待値は変わらない）。時刻は `t(n)` を使う（Postgres の `timestamptz` はマイクロ秒精度）。
- 既存の `pushed_authorization_request_roundtrip` を `find` と `mark_used` で書き直す: insert 前の `find` は `None`、往復で `to_record` が等しい（`used_at`・`retain_until` を含む）、重複の insert は `Conflict`、期限切れの行も `find` で返る、`mark_used(hash, t(5))` の 1 回目は `true` で `find` の `used_at` が `Some(t(5))`、2 回目は `false`、行のない hash の `mark_used` は `false`、`mark_used` の後でコミットせずに落とすと `used_at` が `None` のまま。T1 の間は `take` の確認も残し、T2 で消す。
- 既存の authorization request の往復のケースに `request_uri_hash: Some(..)` と `None` の両方を含める。
- 既存の `purge_expired_deletes_only_expired_rows` に、`expires_at <= cutoff < retain_until` の PAR を 1 つ足し、残ることを確かめる（件数の期待値は変えない）。
- 新しいケース `concurrent_mark_used_has_one_winner` を `concurrent_code_redemption_has_one_winner` の直後に足す（F-4）。同じ `tokio::join!` の形で、2 つの unit of work が同じ hash に `mark_used` してコミットし、`true` が 1 つだけであることを確かめる。
- `CASES` の要素数を 1 増やし、`crates/testkit/tests/in_memory_conformance.rs` のケース名の一覧のテスト（今は `forty_four_cases_with_the_documented_names`）の一覧と関数名を合わせる。`BrokenUow` の委譲は変えなくてよい。

### 5.4 認可サービス

`crates/application/src/authorization/mod.rs`

- `take_pushed` を `load_pushed` に名前を変え、`find` で読む。次のどれかなら `InvalidRequestUri`: 行がない、`is_expired(now)`、`is_used()`、`client_id` が違う。今と同じく `start` の本体とは別の unit of work を開き、行は変えないので、コミットせずに落としてよい。戻り値は `(AuthorizeParams, TokenHash)`。
- `NonRedirectableError::InvalidRequestUri` の doc コメントに「同じ `request_uri` から作った別の要求がすでに完了した」を足す。
- `start` は、`request_uri` から来た要求の `NewAuthorizationRequest::request_uri_hash` を `Some(hash)`、クエリから来た要求では `None` にする。`reject`（検証エラー）には渡さず、使用済みにしない（F-6）。
- 完了の前に、同じ unit of work で次を行う私有メソッドを足し、下の 3 か所で最初の書き込みより前に呼ぶ。

  ```rust
  /// Marks the pushed request of `request` used (FAPI 2.0 SP 5.3.2.2 Note 3). `Ok` when the
  /// request did not come from `/par`.
  async fn use_up_request_uri(
      uow: &mut dyn UnitOfWork,
      request: &AuthorizationRequest,
      now: OffsetDateTime,
  ) -> Result<(), AuthorizeError>;
  ```

  `request.request_uri_hash()` が `Some` で `mark_used` が `false` なら `InvalidRequestUri` を返す。呼び出し側は unit of work をコミットせずに返すので、何も書かれない。
  1. `proceed` の自動承認（`skip_consent` か同意済み）: `approve` の前。`is_new` の真偽によらない。
  2. `decide` の承認: CSRF と `session_subject` の確認の後、`consents().upsert` の前。
  3. `decide` の拒否: 同じく `deny` の前。
- 同意画面を出す・ログインを求める分岐では呼ばない。使用済みの PAR から作った要求でも、`resume` は同意画面を出してよい（F-3）。
- `take` の呼び出しがなくなったら、port と 2 つの store から `take` を消す。

`crates/application/src/authorization/pushed.rs`

- `PushedAuthorizationRequest::create` に `deps.config.authorization_request_ttl` を `retention` として渡す（T1）。

テスト（`crates/application/tests/pushed_authorization.rs`）

- 変える: `request_uri_is_single_use`（1 回目の `start` をログイン済み・同意不要で完了させ、2 回目が `InvalidRequestUri`）、`request_uri_is_consumed_even_when_the_request_fails`（F-6 に合わせ、2 回目も `LoginRequired` になると確かめる名前と中身にする）、`request_uri_of_another_client`（F-7）。
- 足す: F-1（2 回読み込んで 2 回目でログイン・同意・コード）、F-2 の拒否の場合、F-3（`decide` の承認・拒否、`resume` の自動承認、`resume` で同意が要る場合は `ConsentRequired`）、F-5（PAR の期限を過ぎてから同意して通る）、F-6 の 3 つの場合（保留、即時のリダイレクト、無効にしたクライアント）、N-3（`/par` で保存した行の `retain_until` が `now + pushed_authorization_request_ttl + authorization_request_ttl`）。
- HTTP の結合テスト（`crates/http/tests/par.rs`）に 1 つ足す。`push_and_authorize_with` は押し込みから承認までを一度に行うので、押し込んで `request_uri` を返す補助関数と、`/authorize` を GET して `request_id` と CSRF（クッキー `komainu_csrf` の値）を返す補助関数に分け、`push_and_authorize_with` はそれらを使う形に直す。テストの流れ:
  1. 押し込み、`/authorize` を 2 回 GET する。2 回ともログイン画面へのリダイレクトで、`request_id`・CSRF は A（1 回目）と B（2 回目）で別。
  2. B の `request_id` と CSRF でログインし、B を承認して、コード付きのリダイレクトになる。
  3. A の `request_id` と A の CSRF（クッキーとフォームの両方）、手順 2 のセッションで `/authorize/decision` に承認を POST する。400 で、本文に "The request_uri is invalid, expired or already used." がある（CSRF の不一致の 400 と区別するため）。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2 --> T3
```

### T1. ドメイン・port・ストアに使用済みの印を足す

- 依存: なし
- 対象: `crates/domain/src/authorization/pushed.rs`、`crates/domain/src/authorization/request.rs`、`crates/application/src/port/repository.rs`、`crates/application/src/authorization/pushed.rs`（`create` の引数）、`crates/application/src/authorization/mod.rs`（`NewAuthorizationRequest` に `request_uri_hash: None` を足すだけ）、`crates/adapter-postgres/migrations/0028_pushed_request_completion.sql`（新規）、`crates/adapter-postgres/src/{pushed_authorization_request,authorization_request,purge,codec}.rs`、`crates/testkit/src/store.rs`、`crates/testkit/src/conformance/cases.rs`、`crates/testkit/tests/in_memory_conformance.rs`、`crates/application/tests/pushed_authorization.rs`（`create` の呼び出し）、`NewAuthorizationRequest` の構築箇所（`crates/domain/src/authorization/request.rs` のテスト、`crates/domain/src/token/mod.rs` など。どれも `request_uri_hash: None`）、`AuthorizationRequestRecord` の構築箇所（`cases.rs`。§5.3 で `Some` にするもの以外は `None`）、そのほかコンパイルで見つかる構築箇所
- 内容: §5.1〜§5.3。port に `find` と `mark_used` を足す（`take` は残し、`RETURNING` に新しい列を足す）。purge を `retain_until` にする。F-4、F-8、N-2、N-3（ドメインの単体テストとストアの部分）。
- 完了条件: §5.1 の単体テストと §5.3 の適合ケースがメモリと Postgres の両方で通る。既存のテストがすべて通る（認可の流れの振る舞いはまだ変わらない。purge は `retain_until` を見るように変わる）。
- 検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run --workspace --features pg-tests`、`cargo test --doc --workspace --features pg-tests`

### T2. 認可の完了時に使用済みにする

- 依存: T1
- 対象: `crates/application/src/authorization/mod.rs`、`crates/application/src/authorization/error.rs`（doc コメント）、`crates/application/src/port/repository.rs`（`take` の削除）、`crates/adapter-postgres/src/pushed_authorization_request.rs`、`crates/testkit/src/store.rs`、`crates/testkit/src/conformance/cases.rs`（`take` の確認を消す）、`crates/application/tests/pushed_authorization.rs`、`crates/http/tests/par.rs`
- 内容: §5.4。F-1〜F-3、F-5〜F-7、N-1、N-3（`/par` のテスト）。
- 完了条件: §5.4 のテストが通り、F-1〜F-3、F-5〜F-7 をそれぞれ 1 つ以上のテストが確かめている。`take` がコードベースに残っていない（`grep -rn "fn take" crates/application/src/port crates/adapter-postgres/src/pushed_authorization_request.rs crates/testkit/src/store.rs` で PAR のものがない）。
- 検証: T1 と同じ 4 つのコマンド

### T3. 文書と適合テスト

- 依存: T2
- 対象: `docs/security/rfc9126.md`、`docs/conformance/oid4vci.md`、`CHANGELOG.md`、`docs/design/README.md`、本書（状態を「実装済み」に）。過去の設計書（`docs/design/changes/rfc9126-par/`、`docs/design/changes/conformance-browser-modules/`）は当時の記録なので変えない
- 内容:
  - `docs/security/rfc9126.md`: 「Where komainu is stricter than the RFC」の一回限りの行を「完了（コード発行か拒否）で使い切る。完了前の読み込み直しは通る」に直す。「Single use」節を、§3.2 の流れ、同時の完了（行ロック）、完了以外の失敗（`ClientMetadataUnavailable`、クライアントの無効化・削除、検証エラー、ほかのクライアントの `client_id`）では使い切らないこと、PAR の期限は読み込み時だけ見ること、行が `retain_until` まで残ることに書き直す。§8 の行の "A row is deleted when it is used" を、使った後も purge まで残ることに直す。FAPI 2.0 SP 5.3.2.2 Note 3 に合わせたことを書く。
  - `conformance/vci/run.sh all` を手元で回す（Docker が要る。所要時間は 4 プランで数十分）。
  - `docs/conformance/oid4vci.md`: Known failures に今回の実行の日付と 4 プランの結果の表を足し、`ensure-reused` が通ったことを書く。CI の節の「#202 まで赤い」、公開スイートの手順の「#202 まではエラー画面のスクリーンショットを上げる」を、2 回目にログインと同意をする手順に直す。
  - `CHANGELOG.md` の `[Unreleased]`: `### Changed` に振る舞いの変更（完了時に使い切る、読み込み直しが通る、ほかのクライアントや検証エラーでは使い切らない）と、破壊的変更（既存の項目と同じく "Breaking (new members): ..."、"Breaking (arguments): ..." の形で。`PushedAuthorizationRequestRepository::take` を `find`・`mark_used` に置き換え、`PushedAuthorizationRequest::create` の引数、`NewAuthorizationRequest`・`AuthorizationRequestRecord`・`PushedAuthorizationRequestRecord` のフィールド、マイグレーション `0028`）を書く。
  - `docs/design/README.md` のロードマップに、この設計書へのリンクつきの行を足す（既存の行の書き方に合わせる）。PAR の行の「`request_uri`（1 回限り）」に「認可の完了で使い切る」を補う。
- 完了条件: F-9 を満たす。`grep -rn "#202\|issues/202" docs/conformance docs/security README.md` の各行に、#202 が未解決であることを表す言い回し（"Until"、"until"、"tracked in"）がない。サイトのビルドとリンク検査が通る。
- 検証: `conformance/vci/run.sh all`（終了コード 0、各プランの `<plan>.log` で対象モジュールが `PASSED`）、`cd site && npm ci && npm run build && npm run check:links`

## 7. 未決事項

なし。
