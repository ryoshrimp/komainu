# 時間の設定の上限 設計書

- 状態: レビュー済み
- 最終更新: 2026-11-30
- 関連: Issue #76、#72、#75、[dynamic-client-registration](../dynamic-client-registration/README.md)、[client-id-metadata-document](../client-id-metadata-document/README.md)

## 1. 概要

時間の設定（TTL、猶予、保持期間、鍵の期間など）に上限がないため、極端に大きな値を設定すると、日時の足し算・引き算が溢れて panic する。#76 で見つかったのは未使用クライアントの掃除（`now - unused_client_ttl`）だが、同じ形の panic はトークンの発行（`now + ttl`）、掃除の猶予と監査ログの保持期間、署名鍵のローテーションにもある。`cleanup.audit_retention_days` は起動時の配線で `Duration::days(i64::MAX)` が panic する。

時間の設定すべてに共通の上限 100 年を設け、設定の読み込み（server）と `ApplicationConfig::validate`（ライブラリ）の両方で弾く。さらに、上限をすり抜けた値でも panic しないよう、設定値を使う日時の計算を checked または飽和にする。

## 2. 要件

### 2.1 利用者と目的

- `komainu` サーバーの運用者: 設定ファイルの書き間違い（桁の多すぎる値など）を、起動時に分かるエラーで知りたい。
- komainu をライブラリとして組み込む開発者: `ApplicationConfig` に `time::Duration` を直接渡しても、極端な値で要求の処理や掃除が panic しないこと。

### 2.2 スコープ

- やること:
  - server の設定ファイルのうち、時間を表す `*_secs` と `*_days` の設定すべてに上限を設ける（§5.3 の表。`signing.rotation_interval_secs` は既存のチェックで上限が決まるので足さない）
  - `ApplicationConfig::validate` で、`ApplicationConfig` が持つ時間の値すべてに上限を設ける（§5.2 の表）
  - `MaintenanceService::purge_expired` の 4 つの引き算を checked にし、溢れたらその削除を飛ばす
  - domain と application で、設定値を使って期限を求める足し算・引き算を飽和させる（§5.1、§5.2 の一覧）
  - `docs/getting-started.md`、`config/komainu.example.toml`、`CHANGELOG.md` の更新
- やらないこと:
  - 負の `Duration` を弾くこと（ライブラリから負の値を渡した場合の振る舞いは今のまま）
  - 設定ごとに別々の上限を設けること（すべて共通の 100 年）
  - 設定値を使わない日時の計算（クライアントメタデータの取得キャッシュの期限など。すでに 24 時間以内に丸められている）、std の `Duration` を使う tokio のタイマー（server 側の上限で十分）
  - 過去の設計書（dynamic-client-registration など）の書き換え

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | server の設定で上限を超えた時間を弾く | §5.3 の各設定に上限＋1（秒の設定は `3153600001`、日の設定は `36501`）を書くと、設定の読み込みが `<設定名> must be 3153600000 or less`（日の設定は `36500 or less`。`client_metadata_document.unused_client_ttl_secs` だけは §5.3 の一本化したメッセージ）のエラーになる。ちょうど上限なら、その設定についてはエラーにならない |
| F-2 | `ApplicationConfig::validate` で上限を超えた時間を弾く | §5.2 の各値を `ApplicationConfig::MAX_DURATION + 1 秒` にすると `Err(ApplicationConfigError::DurationTooLong("<名前>"))` になり、`to_string()` は `<名前> must be at most 100 years`。ちょうど `MAX_DURATION` なら、その値についてはエラーにならない |
| F-3 | 掃除が極端な値でも panic しない | `validate` を通さずに `registration.unused_client_ttl`・`client_metadata_document.unused_client_ttl`・`purge_grace`・`audit_retention` をそれぞれ `Duration::MAX` にしても `purge_expired` は `Ok` を返し、その値に対応する削除は 0 件になる（溢れない他の削除は今までどおり行う） |
| F-4 | 期限の計算が極端な値でも panic しない | §5.1 の各関数に `Duration::MAX` を渡しても panic せず、期限は §5.1 の受け入れ条件の値（足し算は `起点.saturating_add(ttl)`。溢れるときは起点のオフセットでの 9999-12-31 23:59:59.999999999）になる |
| F-5 | ドキュメントに上限が載っている | `docs/getting-started.md` と `config/komainu.example.toml` に上限の説明があり、`CHANGELOG.md` の `[Unreleased]` に変更が載っている |

### 2.4 非機能要件

該当なし（性能や運用への影響はない）。

### 2.5 前提と制約

- Rust（`rust-toolchain.toml` の版）、`time` 0.3（`large-dates` 機能は使っていない。`OffsetDateTime` の範囲は ±9999 年）。
- `time::OffsetDateTime::{checked_add, checked_sub, saturating_add, saturating_sub}` を使う。新しい依存は足さない。
- 上限 100 年は `36_500` 日 = `3_153_600_000` 秒。server の既存の `MAX_SIGNING_DAYS = 36_500`（`crates/server/src/config.rs:559`）と同じ値で、エラーメッセージの言い回し（`{name} must be {MAX} or less`）もこれに合わせる。
- `ApplicationConfigError` に値を足すのは公開 API の破壊的変更（`#[non_exhaustive]` ではない）なので、コミットは `feat(...)!:` / `fix(...)!:` にする。

## 3. 全体構成

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| domain | 期限の計算を飽和させる | `crates/domain/src` | 本書 §5.1 |
| application | `ApplicationConfig::validate` の上限、掃除と期限の計算を checked／飽和にする | `crates/application/src` | 本書 §5.2 |
| server | 設定ファイルの上限、ドキュメント | `crates/server/src/config.rs`、`docs/`、`config/` | 本書 §5.3 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| 溢れの扱い（期限の足し算） | `OffsetDateTime::saturating_add` | 期限が「ずっと先」になるのは意図どおりで、エラーにする理由がない | エラーを返す（呼び出し側のエラー型が広がる） |
| 溢れの扱い（掃除の引き算） | `checked_sub` で `None` ならその削除を飛ばす | そこまで古い行はありえないので結果は同じ。-9999 年の日時を DB に渡さずに済む | `saturating_sub`（最小値を PostgreSQL に渡すとエラーになる。`timestamptz` は紀元前 4713 年より前を扱えない） |

`validate` を通した値（100 年以内）なら、引き算の結果は PostgreSQL の範囲に収まる。`validate` を通さない値（例: 7000 年）で cutoff が PostgreSQL の範囲外になり DB エラーになるのはスコープ外で、この設計は panic しないことだけを保証する。

### 3.2 主要な流れ

- server: `config::validate` が上限を確かめる → 通った値だけが `wiring` で `Duration` になる → `ApplicationConfig::validate` がもう一度確かめる。
- ライブラリ: `KomainuBuilder` が `ApplicationConfig::validate` を呼ぶ（`crates/komainu/src/builder.rs:288`、変更なし）。

## 4. コンポーネント間の契約

- `ApplicationConfig::MAX_DURATION: time::Duration = Duration::days(36_500)`（公開の関連定数）。server の上限（秒の `3_153_600_000`、日の `36_500`）はこれと同じ長さ。
- `ApplicationConfigError::DurationTooLong(&'static str)`。中身は §5.2 の表の「名前」列の文字列。komainu では既存どおり `BuildError::InvalidConfig` に包まれて返る。
- domain のコンストラクタのシグネチャは変えない。

## 5. コンポーネント詳細

### 5.1 domain

公開インターフェースは変えない。次の計算を飽和させる（`a + d` → `a.saturating_add(d)`、`a - d` → `a.saturating_sub(d)`）。テストコード内の計算は変えない。

| ファイル:行（現状） | 計算 |
|---|---|
| `crates/domain/src/token/access_token.rs:65` | `expires_at: now + ttl` |
| `crates/domain/src/token/refresh_token.rs:66` | `let mut expires_at = now + ttl;`（`:67` の `checked_add` はそのまま） |
| `crates/domain/src/identity/session.rs:37` | `expires_at: now + ttl` |
| `crates/domain/src/authorization/request.rs:131` | `expires_at: now + ttl` |
| `crates/domain/src/authorization/code.rs:95` | `expires_at: now + ttl` |
| `crates/domain/src/authorization/deferred_error.rs:60` | `expires_at: now + ttl` |
| `crates/domain/src/signing_key/rotation.rs:33` | `activates_at + policy.active_period()` |
| `crates/domain/src/signing_key/rotation.rs:38` | `retires_at + policy.retire_overlap()` |
| `crates/domain/src/signing_key/rotation.rs:79` | `cur.retires_at() - policy.prepublish()` |
| `crates/domain/src/signing_key/key.rs:227` | `self.record.retires_at + overlap` |

受け入れ条件（テストは各ファイルの `#[cfg(test)] mod tests` に足す）:

- `AccessToken::issue`・`LoginSession::start`・`AuthorizationRequest::create`・`AuthorizationCode::issue`・`DeferredAuthorizationError::create` に `ttl = Duration::MAX` を渡すと panic せず、`expires_at` が `now.saturating_add(Duration::MAX)` と等しい。
- `RefreshToken::issue` に `ttl = Duration::MAX`、`max_lifetime = None` を渡すと panic せず、`expires_at` が `now.saturating_add(Duration::MAX)` と等しい。
- `rotation.rs:33/38` を通る鍵の作成（`active_period` と `retire_overlap` を大きくした `SigningPolicy`。`SigningPolicy::new(Duration::MAX, Duration::days(7), Duration::MAX)` など作れる値で）は panic せず、`retires_at` が `activates_at.saturating_add(active_period)`、`deletes_at` が `retires_at.saturating_add(retire_overlap)` と等しい。
- `rotation.rs:79` は `SigningPolicy::new(Duration::MAX, Duration::MAX - Duration::seconds(1), Duration::ZERO)` で `plan_rotation` を呼んでも panic せず、後継の鍵が計画される（`retires_at - prepublish` が下に溢れて最小値になり、`now >=` が成り立つため）。
- `key.rs:227` の `retire` に `overlap = Duration::MAX` を渡すと panic せず、`deletes_at` は元の値のまま（`min` で小さい方が残る）。
- 既存のテストがすべて通る（通常の値では結果が変わらない）。

### 5.2 application

#### 公開インターフェース

```rust
impl ApplicationConfig {
    /// Longest duration any setting may have: 100 years (36 500 days).
    pub const MAX_DURATION: Duration = Duration::days(36_500);
}

pub enum ApplicationConfigError {
    // 既存の値はそのまま
    /// A duration setting is longer than [`ApplicationConfig::MAX_DURATION`]. Holds the
    /// setting's name.
    #[error("{0} must be at most 100 years")]
    DurationTooLong(&'static str),
}
```

`DurationTooLong` は列挙の最後に足す。

#### `ApplicationConfig::validate`

既存のチェック（`ClientMetadataUnusedTtlTooShort` まで）を今の順で行ったあとに、次の表の順で `value > MAX_DURATION` を確かめ、最初に超えたものの名前で `DurationTooLong` を返す。`Option` の値は `Some` のときだけ確かめる。ちょうど `MAX_DURATION` は通す。

| 名前 | 値 |
|---|---|
| `authorization_code_ttl` | `self.authorization_code_ttl` |
| `access_token_ttl` | `self.access_token_ttl` |
| `refresh_token_ttl` | `self.refresh_token_ttl` |
| `refresh_token_max_lifetime` | `self.refresh_token_max_lifetime`（`Option`） |
| `authorization_request_ttl` | `self.authorization_request_ttl` |
| `login_session_ttl` | `self.login_session_ttl` |
| `purge_grace` | `self.purge_grace` |
| `audit_retention` | `self.audit_retention` |
| `registration.unused_client_ttl` | `self.registration.unused_client_ttl`（`Option`） |
| `client_metadata_document.unused_client_ttl` | `self.client_metadata_document.unused_client_ttl`（`Option`） |
| `signing.active_period` | `self.signing` が `Some` のとき `policy().active_period()` |
| `signing.retire_overlap` | 同 `policy().retire_overlap()` |

`prepublish` は `SigningPolicy::new` が `active_period` より短いことを保証しているので確かめない。

名前はドット区切りにする（server の設定名と同じ形で、どの値かが一目で分かるため）。既存のメッセージ（`registration unused_client_ttl must be at least one hour` など）の空白区切りは変えない。

`validate` の rustdoc（「Returns the first violation.」）はそのままでよい。`MAX_DURATION` に触れる一文を足す。

#### `MaintenanceService::purge_expired`

`crates/application/src/maintenance.rs` の 4 つの `now - x` を `now.checked_sub(x)` にする。

- `None`（溢れた）なら、その削除を呼ばない。件数は 0（`unused_clients_deleted`、`unused_metadata_document_clients_deleted` は 0、`counts` は `PurgeCounts::default()`、`audit_events` は 0）。監査も残さない。
- `Some(cutoff)` なら今までどおり。
- `delete_unused_dynamic(cutoff, now)` の第 2 引数 `now` は変えない。
- rustdoc に「A cutoff that would overflow skips that deletion」の旨を一文足す。

#### application 内の期限の計算

| ファイル:行（現状） | 変更 |
|---|---|
| `crates/application/src/token/mod.rs:1324` | `at.now + deps.config.access_token_ttl` → `at.now.saturating_add(...)` |
| `crates/application/src/authorization/mod.rs:603` | `now + deps.config.login_session_ttl` → `now.saturating_add(...)` |

`crates/application/src/token/mod.rs:1183` の `checked_add` はそのまま。`crates/application/src/client_metadata/mod.rs:281` は TTL が 24 時間以内に丸められているので変えない。

#### エラー

| 状況 | 返すもの | 呼び出し側の扱い |
|---|---|---|
| 時間の値が `MAX_DURATION` を超える | `ApplicationConfigError::DurationTooLong(名前)` | server は起動を止めてエラーを出す（既存の `wiring` の扱いのまま）。komainu は `BuildError::InvalidConfig` で返す |

#### 受け入れ条件

- §5.2 の表の各値について、`MAX_DURATION + Duration::seconds(1)` で `DurationTooLong(名前)` になり、`MAX_DURATION` では `Ok(())` になる。テストは `crates/application/src/config.rs` の `mod tests` に置き、既存のテストと同じく `ApplicationConfig::new(...)` に有効なスコープ等を足した基準の設定から 1 つだけ変える。署名の 2 つは `SigningPolicy::new(active, Duration::days(7), overlap)` で作り、`active_period` を試すときは `overlap = Duration::days(7)`、`retire_overlap` を試すときは `active = Duration::days(90)` にする（`retire_overlap` を大きくしても `RetireOverlapTooShort` には当たらない）。
- `DurationTooLong("access_token_ttl").to_string()` が `access_token_ttl must be at most 100 years` になる。
- F-3（`validate` を通さない設定を `Fixture::with_config` に渡す。`Fixture` は `validate` を呼ばない）:
  - `registration.unused_client_ttl`: `crates/application/tests/registration_admin.rs` に置く。既存の未使用クライアントのテストと同じく、通常の TTL（24 時間）なら消える古さの未使用の動的クライアントを用意し、TTL を `Duration::MAX` にすると `purge_expired` が `Ok` で `unused_clients_deleted == 0` を返し、クライアントが残る。
  - `client_metadata_document.unused_client_ttl`: `crates/application/tests/client_metadata_admin.rs` に置く。`ClientMetadataDocumentPolicy::new(true)` で同じ要領（`unused_metadata_document_clients_deleted == 0`、クライアントが残る）。
  - `purge_grace`: `crates/application/tests/maintenance.rs` に置く。`Duration::MAX` にすると `Ok` で `counts == PurgeCounts::default()` になり、通常の猶予なら消える期限切れのアクセストークンが残る。
  - `audit_retention`: 同ファイル。`Duration::MAX` にすると `Ok` で `audit_events == 0` になり、監査ログが残る。
- 発行（`validate` を通さない設定、`crates/application/tests/token.rs` と `crates/application/tests/authorization.rs` など既存の該当テストのファイルに置く）:
  - `access_token_ttl = Duration::MAX` で、opaque のクライアントと JWT アクセストークンのクライアント（署名を有効にし、`crates/application/tests/jwt_access_token.rs` の既存の準備の仕方に合わせる）の両方で `client_credentials` の発行が panic せず `Ok` になる。
  - `login_session_ttl = Duration::MAX` でログインが panic せず成功する。

### 5.3 server

#### 設定

`crates/server/src/config.rs` に定数を足す。

```rust
/// Largest value of a `*_days` duration setting: 100 years, as `ApplicationConfig::MAX_DURATION`.
const MAX_DURATION_DAYS: u64 = 36_500;
/// Largest value of a `*_secs` duration setting: 100 years, as `ApplicationConfig::MAX_DURATION`.
const MAX_DURATION_SECS: u64 = MAX_DURATION_DAYS * 86_400; // 3_153_600_000
```

`MAX_DURATION_DAYS` は既存の `MAX_SIGNING_DAYS`（`config.rs:559`）を改名したもので、使っている箇所をすべて置き換え、rustdoc も上のとおり書き換える。値と既存の signing のメッセージ（`{name} must be 36500 or less`）は変えない。`config.rs` の `mod tests` に `assert_eq!(MAX_DURATION_SECS, ApplicationConfig::MAX_DURATION.whole_seconds() as u64)` のテストを足して一致を保つ（`komainu::application::ApplicationConfig` を import する）。`ClientMetadataDocumentConfig::unused_client_ttl_secs` の rustdoc（`config.rs:212`）は `0 turns the automatic deletion of unused clients off; otherwise 3600 to 3153600000.` に書き換える。

`config::validate` で足すチェック（`refresh_token_max_lifetime_secs` の 0 チェック（`config.rs:352`）の直後に、この表の順で確かめる。`0` を許す設定は `0` も通す）:

| 設定 | 上限 | 備考 |
|---|---|---|
| `server.shutdown_timeout_secs` | `MAX_DURATION_SECS` | |
| `database.acquire_timeout_secs` | `MAX_DURATION_SECS` | |
| `session.ttl_secs` | `MAX_DURATION_SECS` | |
| `oauth.authorization_code_ttl_secs` | `MAX_DURATION_SECS` | |
| `oauth.access_token_ttl_secs` | `MAX_DURATION_SECS` | |
| `oauth.refresh_token_ttl_secs` | `MAX_DURATION_SECS` | |
| `oauth.refresh_token_max_lifetime_secs` | `MAX_DURATION_SECS` | 省略時は確かめない |
| `oauth.authorization_request_ttl_secs` | `MAX_DURATION_SECS` | |
| `registration.unused_client_ttl_secs` | `MAX_DURATION_SECS` | `0` は「消さない」 |
| `cleanup.interval_secs` | `MAX_DURATION_SECS` | |
| `cleanup.grace_secs` | `MAX_DURATION_SECS` | |
| `cleanup.audit_retention_days` | `MAX_DURATION_DAYS` | |

エラーメッセージ: 秒の設定は `<設定名> must be 3153600000 or less`、日の設定は `<設定名> must be 36500 or less`（`invalid(...)` で作る既存の形）。

`config::validate` の外で確かめるもの:

| 設定 | 場所とメッセージ |
|---|---|
| `client_metadata_document.unused_client_ttl_secs` | `client_metadata_document_parts` の既存の下限チェックを、範囲 `MIN_UNUSED_CLIENT_TTL_SECS..=MAX_DURATION_SECS` のチェックに広げる（wiring と共用しているので食い違わない）。メッセージは一本化して `client_metadata_document.unused_client_ttl_secs must be 0 or 3600 to 3153600000` にする |
| `signing.active_days`・`signing.prepublish_days`・`signing.retire_overlap_days` | `validate_signing` の既存のチェックのまま |
| `signing.rotation_interval_secs` | 既存の「`prepublish_days` の秒数未満」で上限が決まるので足さない |

`crates/server/src/wiring.rs` は変えない（`secs()` と `days` の飽和はそのまま残る。上限を通った値しか来ない）。

#### ドキュメント

- `docs/getting-started.md`: `## 2. Configure` の「All other items have defaults; see ...」の文の直後に「Duration settings (`*_secs`, `*_days`) are at most 100 years (`3153600000` seconds, `36500` days).」の趣旨の一文を足す。`:101` のコメントは `# 0 turns the deletion off, otherwise 3600 to 3153600000` にする。
- `config/komainu.example.toml`: 先頭付近に同じ趣旨のコメントを 1 行足す。`:66` のコメントは `else 3600 to 3153600000`、`:55` のコメントは `0 turns it off, else 3600 to 3153600000` にする（下限 3600 は `ApplicationConfig::validate` の既存のチェックで実際に効いている）。
- `CHANGELOG.md` の `[Unreleased]`: 既存の `### Changed` に `- Breaking (new values): ...` の形で「`ApplicationConfigError::DurationTooLong` と `ApplicationConfig::MAX_DURATION` を足し、`ApplicationConfig::validate` と server の設定が時間の設定を 100 年までに制限する」旨を英語で書く。`### Fixed` を新しく作り（Keep a Changelog の順で `### Changed` の後）、「極端に大きな時間の設定で掃除・トークンの発行・起動が panic していたのを直した（#76）」を英語で書く。

#### 受け入れ条件

- §5.3 の 2 つの表の各設定（signing の 3 つと `rotation_interval_secs` を除く）について、上限＋1 でエラー（メッセージに設定名と上限が入る）、ちょうど上限なら `load_validated(...)` が `Ok` になる。テストは `crates/server/src/config.rs` の `mod tests` の既存の形（figment の `Jail`、`EXAMPLE.replace(...)`）に合わせる。`with_extra(jail, "[section]", line)` が使えるのはコメントアウトされていない節（`[oauth]`、`[cleanup]` など）だけ。`EXAMPLE` でコメントアウトされている `[registration]` と `[client_metadata_document]` は、`client_metadata_document_error` と同じく `format!("{EXAMPLE}\n[registration]\n{line}\n")` の形で末尾に節を足す（`with_extra` で足すと直前の `[clients]` 節に入り、`deny_unknown_fields` がないので黙って無視される）。上限ちょうどで他のチェックに当たる組み合わせはない（`oauth.access_token_ttl_secs` を上限にしても、signing が無効な `EXAMPLE` では `retire_overlap_days` のチェックは走らない）。全設定を 1 つのテストで回してよい。
- `cleanup.audit_retention_days = 36501` で起動前（`config::validate`）にエラーになり、wiring での panic に至らない。
- `registration.unused_client_ttl_secs = 0` と `client_metadata_document.unused_client_ttl_secs = 0` は今までどおり通る。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2 --> T3
```

### T1. domain の期限の計算を飽和させる

- 依存: なし
- 対象: §5.1 の表のファイル
- 内容: §5.1 のとおり飽和させ、各ファイルの `mod tests` にテストを足す（F-4）
- 完了条件: §5.1 の受け入れ条件を満たすテストが通る
- 検証: `cargo test -p komainu-domain` と `cargo clippy -p komainu-domain --all-targets -- -D warnings`

### T2. application の上限と checked 計算

- 依存: T1（`Duration::MAX` で発行が panic しないことを確かめるため）
- 対象: `crates/application/src/config.rs`、`crates/application/src/maintenance.rs`、`crates/application/src/token/mod.rs`、`crates/application/src/authorization/mod.rs`、`crates/application/tests/maintenance.rs`（ほか必要なテストファイル）
- 内容: §5.2 のすべて（F-2、F-3、F-4 のうち application の分）。コミットは破壊的変更（`!`）
- 完了条件: §5.2 の受け入れ条件を満たすテストが通る。`komainu` クレートを含むワークスペース全体がビルドできる
- 検証: `cargo test -p komainu-application`、`cargo test -p komainu`、`cargo clippy --workspace --all-targets -- -D warnings`

### T3. server の設定の上限とドキュメント

- 依存: T2
- 対象: `crates/server/src/config.rs`、`docs/getting-started.md`、`config/komainu.example.toml`、`CHANGELOG.md`
- 内容: §5.3 のすべて（F-1、F-5）
- 完了条件: §5.3 の受け入れ条件を満たすテストが通り、ドキュメントが更新されている
- 検証: `cargo test -p komainu-server`、`cargo clippy --workspace --all-targets -- -D warnings`

## 7. 未決事項

なし。
