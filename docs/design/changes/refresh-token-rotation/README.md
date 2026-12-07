# 送信者制約のあるリフレッシュトークンをローテーションしない 設計書

- 状態: レビュー済み
- 最終更新: 2026-12-07
- 関連: [#200](https://github.com/ryoshrimp/komainu/issues/200)、[#39](https://github.com/ryoshrimp/komainu/issues/39)（HAIP 1.0 準拠表）、[#143](https://github.com/ryoshrimp/komainu/issues/143)（クライアントの種類ごとのリフレッシュトークンの方針）、[#199](https://github.com/ryoshrimp/komainu/pull/199)、[core §4.7](../../core/README.md#47-クライアントクレデンシャルとリフレッシュトークン)、[適合テストの記録](../../../conformance/oid4vci.md)、チェックリスト [RFC 9700](../../../security/rfc9700.md)

## 1. 概要

komainu は、すべてのクライアントでリフレッシュトークンを使うたびにローテーションし、ローテーション済みのトークンの再送でグラントごと失効させている。FAPI 2.0 Security Profile（Final）§5.3.2.1 の 9 項は、例外的な場合を除いてローテーションを禁じている。HAIP 1.0 §4 は FAPI 2.0 の当てはまる規定への準拠を求めるので、M2 の範囲で合わせる。送信者制約のあるリフレッシュトークン（機密クライアントのもの、DPoP 鍵に結び付いたもの、クライアントインスタンス鍵に結び付いたもの）はローテーションせず、同じトークンを期限まで何度でも使えるようにする。送信者制約のない公開クライアントのトークンは、RFC 9700 §4.14.2 のとおり今のままローテーションと再利用検知を続ける。適合テスト `fapi2-security-profile-final-refresh-token` の失敗（4 プランとも）を解消する。

## 2. 要件

### 2.1 利用者と目的

- HAIP・FAPI 2.0 に準拠したい運用者と、そのクライアント（Wallet、機密クライアント）。トークン応答を受け取りそこねたクライアントが、同じリフレッシュトークンで再試行できるようにする（FAPI 2.0 §5.3.2.1 NOTE 1）。

### 2.2 スコープ

- やること
  - `refresh_token` グラントで、提示されたリフレッシュトークンが送信者制約つき（§3.2 の判定）なら、ローテーションせずに使う。応答に `refresh_token` を含めない。トークンの期限は延ばさない（理由は §2.5）。
  - 送信者制約のないトークンは今のままローテーションする（新しいトークンを発行し、古いものを使用済みにし、再送でグラントを失効させる）。
  - ドメインの `RefreshToken` に、状態を変えずに使うメソッドとイベントを足す。
  - テストと、§5「文書」に挙げた文書（設計書、`docs/security/` のチェックリスト、`README.md`、サイトの文言、適合テストの記録、`CHANGELOG.md`）を直す。
- やらないこと
  - 設定による切り替え。挙動は固定で、送信者制約のあるトークンをローテーションし続ける設定は作らない（必要になったら別の Issue で足す）。
  - FAPI 2.0 §5.3.2.1 NOTE 1 の「ローテーションしつつ旧トークンでの再試行を一定時間認める」方式。送信者制約のない公開クライアントは FAPI の対象外（FAPI 2.0 は機密クライアントか送信者制約を前提とする）なので、今のまま即時に再利用検知する。
  - DB のマイグレーション。列も状態の値も変わらない。
  - 既存のローテーション済み（`rotated`）のトークンの扱いの変更。送信者制約つきでも、`rotated` のトークンが再送されたら、今までどおり再利用とみなしてグラントを失効させる。
  - 新しい監査イベント。ローテーションと同じく、ローテーションしない使用も監査には残さない（`token.issued` は今までどおり残り、detail `refresh_token_issued` が `"false"` になる）。
  - 失効エンドポイント（`/revoke`）、Introspection、メトリクスの変更。
  - 機密クライアントのリフレッシュトークンを DPoP 鍵に結び付けること（RFC 9449 §5 のとおり、機密クライアントのものはクライアント認証で結び付く）。
  - `conformance/vci/expected-failures.json` の変更（このモジュールは通る見込みなので入れない）。

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 機密クライアントのトークンはローテーションしない | 機密クライアント（`client_secret_basic`）が認可コードで得たリフレッシュトークン R で `refresh_token` グラントを送ると、アクセストークンが発行され、応答に `refresh_token` がない。もう一度 R を送ると、また成功する。グラントは active のまま、ストアのリフレッシュトークンは R の 1 件だけで、状態は `Active` |
| F-2 | DPoP 鍵に結び付いたトークンはローテーションしない | 公開クライアントが DPoP の Proof つきで得たリフレッシュトークン（`dpop_jkt` あり）を、同じ鍵の Proof つきで 2 回送ると、2 回とも成功し、応答に `refresh_token` がない。違う鍵の Proof では今までどおり `invalid_grant` で、グラントは active のまま |
| F-3 | インスタンス鍵に結び付いたトークンはローテーションしない | Wallet Attestation で認証したクライアントのリフレッシュトークン（`instance_jkt` あり）を、同じインスタンス鍵で 2 回送ると、2 回とも成功し、応答に `refresh_token` がない |
| F-4 | 送信者制約のないトークンは今のままローテーションする | DPoP なしの公開クライアント（認証方式 `none`）のリフレッシュトークン R1 で送ると、新しい R2 が応答にあり、R1 は `Rotated`。R1 を再送すると `invalid_grant` で、グラントが理由 `refresh_token_replay` で失効し、監査 `refresh_token.replay_detected` が残る。R2 も以後 `invalid_grant` |
| F-5 | ローテーションしないトークンの期限は延びない | `refresh_token_ttl` 30 日で、機密クライアントのトークンを発行後 20 日目に使っても、`expires_at` は発行時刻 + 30 日のまま。30 日目以降に送ると `invalid_grant` で、グラントは active のまま、ストアは変わらない |
| F-6 | 最大寿命は両方の方式に効く | `refresh_token_max_lifetime` を設定し、グラントの作成時刻 + 最大寿命を過ぎてから送ると、ローテーションしないトークンでも、するトークンでも `invalid_grant` で、ストアは変わらない |
| F-7 | 送信者制約つきでもローテーション済みのトークンは再利用とみなす | 状態が `Rotated` のトークン（この変更の前にローテーションされたもの）を、機密クライアントが送ると、今までどおり `invalid_grant` で、グラントが理由 `refresh_token_replay` で失効する |
| F-8 | 同時の使用 | PostgreSQL で、機密クライアントが 1 つのリフレッシュトークンで 10 件同時に送ると、10 件とも成功し、グラントは active、`refresh_tokens` は `active` の 1 行だけ。公開クライアント（DPoP なし）で同じことをすると、今までどおり成功 1 件、`invalid_grant` 9 件で、グラントは `refresh_token_replay` で失効する |
| F-9 | 検査の順序は変えない | クライアント不一致、期限切れ、DPoP の不一致、インスタンス鍵の不一致、グラントの失効、スコープの拡大は、ローテーションしないトークンでも今と同じエラー（`invalid_grant`、`invalid_scope` など）になる |
| F-10 | 紐付けのない公開クライアントのトークンを DPoP つきで送る | DPoP なしで得た公開クライアントのトークン R1（`dpop_jkt` なし）を DPoP の Proof つきで送ると、ローテーションして R2 が応答にあり、R2 は Proof の鍵に結び付く（今の `refresh_jkt` の引き継ぎ）。R2 を同じ鍵の Proof つきで送ると、ローテーションせず、応答に `refresh_token` がない |
| F-11 | 拡張のクライアント認証 | インスタンス鍵を返さない `ExtensionClientAuth`（認証方式が `none` でない）で認証したクライアントのトークンは、F-1 と同じくローテーションしない |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 適合テスト | `fapi2-security-profile-final-refresh-token` が「Refresh token not rotated. Skipping lost refresh token test.」の経路で通る | 手動。`conformance/vci/run.sh`（実装の PR の必須条件にはしない。記録の更新は §5「文書」） |

### 2.5 前提と制約

- 規約は [CLAUDE.md](../../../../CLAUDE.md) に従う。
- リフレッシュトークンは DB にハッシュだけを持つ。同じ値を応答に返すことはできないので、ローテーションしないときは `refresh_token` を応答に含めない。RFC 6749 §6 は新しいリフレッシュトークンの発行を任意（MAY）としており、クライアントは手元のトークンを使い続ける。適合テストのスイート（`RefreshTokenRequestSteps`）も、応答に `refresh_token` がないことを正しい振る舞いとして扱う。
- 送信者制約つきのトークンの期限は、使っても延ばさない（ユーザーの決定）。今は使うたびに新しいトークンが `refresh_token_ttl` だけ生きるので、`refresh_token_ttl` は実質「無操作期限」だった。変更後、送信者制約つきのトークンでは「発行からの固定の期限」になり、使い続けているクライアントも `refresh_token_ttl`（既定 30 日）ごとに認可をやり直す。理由: 漏れたトークンを使い続けて期限を延ばすことができず、期限が発行時に決まって分かりやすい。却下した案: 使うたびに `expires_at` を `min(now + refresh_token_ttl, Grant の作成 + 最大寿命)` に延ばす（今の無操作期限の意味を保てるが、ローテーションしないトークンが際限なく生き続ける）。運用者向けに CHANGELOG に書く。
- RFC 9700 §2.2.2 と §4.14.2 は、公開クライアントのリフレッシュトークンを「送信者制約にするか、ローテーションするか」のどちらかにすることを求める。送信者制約のある公開クライアントのトークン（DPoP、インスタンス鍵）をローテーションしなくても、この MUST は満たす。機密クライアントのトークンはクライアント認証で結び付いている（RFC 9700 §4.14.2）。

## 3. 全体構成

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| ドメインのリフレッシュトークン | ローテーションしない使用の検査とイベント | `crates/domain/src/token/` | 本書 §5 |
| トークンサービス | `refresh_token` グラントで、ローテーションするかどうかを決めて処理する | `crates/application/src/token/` | 本書 §5 |

### 3.1 技術選定

該当なし。

### 3.2 主要な流れ

`TokenService` の `refresh_token`（`crates/application/src/token/mod.rs`）の流れ。変わるのは 5、6、9、10 である。

1. `refresh_token` パラメーターがない → `invalid_request`
2. 形式が誤り → `invalid_grant`
3. ハッシュで行ロックつきで探す。ない → `invalid_grant`
4. DPoP の不一致 → `invalid_grant`。インスタンス鍵の不一致 → 監査 `token.rejected` で拒否（今のまま）
5. **送信者制約の判定**: 次のどれかに当たれば「送信者制約つき」とする。
   - トークンに `dpop_jkt` がある
   - トークンに `instance_jkt` がある
   - 要求したクライアントの認証方式が `none` でない（`is_public(client)` が偽）。`client_secret_*`、`private_key_jwt`、Wallet Attestation、第三者の `ExtensionClientAuth`（インスタンス鍵を返さないものも）がこれに当たる。クライアント認証そのものがトークンを結び付けるとみなす
6. 送信者制約つきなら `old.use_in_place(client.id(), now)`、そうでなければ `old.rotate(client.id(), now)` を呼ぶ。どちらも `Err(Replayed)` ならグラントを `refresh_token_replay` で失効させる（`Step::Replay`）。ほかのエラーは `invalid_grant`
7. グラントを行ロックつきで探す。失効していれば `invalid_grant`（今のまま）
8. 最大寿命の検査、スコープ・`authorization_details`・audience の決定（今のまま）
9. `issue_tokens` を呼ぶ。第 6 引数 `refresh` を、ローテーションするときは `true`、しないときは `false` にする。`false` なら新しいリフレッシュトークンは作られず、応答の `refresh_token` は `None` になる
10. ローテーションしたときだけ `uow.refresh_tokens().update(&old)` で古いトークンを保存する。ローテーションしないときは、トークンの行を変えないので `update` しない

判定 5 のうち、クライアントの認証方式は要求の時点のクライアントで見る（今の `refresh_jkt` の引き継ぎと同じく、`is_public(client)` で決める）。鍵の紐付け（`dpop_jkt`、`instance_jkt`）はトークンの記録で見る。そのため、紐付けのない公開クライアントのトークンを DPoP つきで送ると、そのときはローテーションし、新しいトークンは Proof の鍵に結び付くので（`refresh_jkt: old.dpop_jkt().or_else(|| dpop.filter(|_| is_public(client)))`、今のまま）、次からはローテーションしない（F-10）。

## 4. コンポーネント間の契約

### 4.1 HTTP の応答

`POST /token`（`grant_type=refresh_token`）の成功応答。

| 提示したトークン | 今 | 変更後 |
|---|---|---|
| 送信者制約つき（§3.2 の 5） | `200`、新しい `refresh_token` あり。提示したトークンは以後 `invalid_grant`（再送でグラント失効） | `200`、`refresh_token` なし。提示したトークンは期限まで何度でも使える |
| 送信者制約なし | `200`、新しい `refresh_token` あり | 変わらない |

エラー応答は変わらない。

### 4.2 ドメインの公開 API（`komainu-domain`）

```rust
impl RefreshToken {
    /// Uses the token without rotating it: it stays active and keeps its expiry.
    ///
    /// Fails like [`RefreshToken::rotate`]: `Replayed` for a token that was already rotated
    /// (and records `ReplayDetected`), `ClientMismatch`, then `Expired`.
    /// On success it records [`RefreshTokenEvent::Used`] and changes nothing else.
    pub fn use_in_place(
        &mut self,
        client_id: &ClientId,
        now: OffsetDateTime,
    ) -> Result<(), RotateRefreshTokenError>;
}

pub enum RefreshTokenEvent {
    Issued { .. },
    Rotated { .. },
    /// The token was used without rotation.
    Used {
        grant_id: GrantId,
        client_id: ClientId,
        occurred_at: OffsetDateTime,
    },
    ReplayDetected { .. },
}
```

- 検査の順序は `rotate` と同じ（`Rotated` の状態 → クライアント → 期限）。
- `RefreshTokenEvent` は `#[non_exhaustive]` でないので、`Used` を足すのは公開 API の破壊的な変更である（CHANGELOG の既存の書き方 `Breaking (new values; ... is exhaustive)` で書く）。
- `RotateRefreshTokenError` の名前と値は変えない（`use_in_place` も同じ型を返す）。
- `crates/application/src/support.rs` の `refresh_events` は、`Used` を `Issued`、`Rotated` と同じく監査に出さない（`None`）。

## 5. コンポーネント詳細

### ドメインのリフレッシュトークン

- 変更: `crates/domain/src/token/refresh_token.rs` に `use_in_place`、`crates/domain/src/token/event.rs` に `RefreshTokenEvent::Used` を足す（§4.2）。
- 単体テスト（同じファイルの `mod tests`）
  - `use_in_place_keeps_the_token_active_and_reusable`: 先に `pull_events()` で `Issued` を捨て（既存の `rotate_once_then_replay` と同じ）、2 回呼んで 2 回とも `Ok`、`to_record()` の `status` が `Active`、`expires_at` が発行時のまま、イベントが `Used` 2 件。
  - `use_in_place_checks_client_then_expiry`: 別のクライアントで `ClientMismatch`、`expires_at` ちょうどで `Expired`。
  - `use_in_place_on_a_rotated_token_is_a_replay`: `rotate` の後に呼ぶと `Replayed { grant_id }` で、`ReplayDetected` が記録される。

### トークンサービス

- 変更: `crates/application/src/token/mod.rs` の `refresh_token` を §3.2 のとおりにする。送信者制約の判定は関数 `fn is_sender_constrained(token: &RefreshToken, client: &Client) -> bool` として、`is_public` の近くに置く。`crates/application/src/support.rs` の `refresh_events` の `match` に `Used` を足す。
- 既存テストの扱い: F-1〜F-11 に合わせて次のとおり直す。ここにないもので `cargo nextest` で落ちたものは、ローテーションの仕組み自体を確かめるテストなら公開クライアントに移し、リフレッシュを道具として使っているだけなら「手元のトークンを使い続ける」形に直す。
  - アプリケーション層のテストで公開クライアントを使うときは、`token_dpop.rs` の `public_flow` と同じく、`cfg.allow_public_clients = true` の構成、`public(&[GrantType::AuthorizationCode, GrantType::RefreshToken])`、`register_public`、`ClientAuthentication::PublicId` を使う。
  - `crates/application/tests/token.rs`
    - `refresh_rotation_and_replay_detection`: 公開クライアントに移し、F-4 を確かめる。
    - 新しく `confidential_refresh_is_not_rotated` を足し、F-1 と F-7 を確かめる。F-7 の `Rotated` のトークンは、`fx.env.store.modify_state(|s| ...)`（`crates/testkit/src/store.rs`）で `refresh_tokens` の該当の行の `status` を `RefreshTokenStatus::Rotated { rotated_at }` にして作る。
    - `refresh_max_lifetime_caps_the_rotated_token_and_stops_refreshing`、`refresh_without_max_lifetime_is_not_capped`: ローテーションの期限の計算を確かめるテストなので、公開クライアントに移す（`max_lifetime_setup` に公開クライアントの版を足す）。
    - 新しく `unrotated_refresh_token_keeps_its_expiry` を足し、F-5 と、F-6 のローテーションしない側を確かめる。
    - `token_issued_before_the_max_lifetime_was_set_is_refused_without_changes`: 機密クライアントのまま（変わらず通るはず）。
    - `refresh_scope_can_only_narrow_the_grant_scope`: 機密クライアントのまま、2 回目以降のリフレッシュに最初のトークンを使う形に直す。
    - `token_issued_audit_for_refresh_and_client_credentials`: 機密クライアントのまま、リフレッシュの `token.issued` の detail `refresh_token_issued` の期待を `"false"` に直す。
  - `crates/application/tests/token_dpop.rs`
    - DPoP に結び付いた公開クライアントのトークンのテストを F-2 に合わせる。F-2 と F-10 のテストがなければ足す。
    - `a_confidential_clients_refresh_token_is_not_bound`: 機密クライアントのまま、`second.refresh_token` の代わりに最初のトークンを使い続ける形に直す（「Proof なしでも、別の鍵の Proof でも使える」ことを確かめる意図は保つ）。
  - `crates/application/tests/wallet_attestation.rs`: インスタンス鍵に結び付いたトークンのテストを F-3 に合わせる。F-3 のテストがなければ足す。
  - `crates/application/tests/extension_client_auth_hooks.rs` の、コメント「The token survives the refusals and the rotated one keeps the binding.」の段落: ローテーションしなくなるので、`second.refresh_token` を使わず、最初の `refresh` で「`key-b` では `invalid_grant`、`key-a` では成功」を確かめる形に直し、コメントを「The token survives the refusals and keeps the binding.」にする。F-11 のテスト `extension_client_without_an_instance_key_is_not_rotated` を同じファイルに足す（`builtin_clients_refresh_tokens_are_not_bound` の近く）: `refresh_flow` と同じ形で、`Hook` のモード `"ok"`（`ClientAuthVerified::new()`、インスタンス鍵なし）の `present(&id, "ok")` で認可コードを引き換え、同じリフレッシュトークンで 2 回リフレッシュして 2 回とも成功し、応答に `refresh_token` がないことを確かめる。
  - `crates/application/tests/revocation.rs` の `a_rotated_refresh_token_still_revokes_without_replay_detection`: ローテーション済みのトークンを作るために公開クライアントに移す（テスト名は変えない。`docs/security/rfc7009.md` から参照されている）。
  - `crates/application/tests/token_authorization_details.rs`、`pre_authorized_code.rs`、`client_metadata_flow.rs`、`token_resources.rs`、`access_token_encryption.rs`: リフレッシュの応答の `refresh_token` を次の要求に使っているものや、`is_some()` を期待しているものは、手元のトークンを使い続ける形、または `is_none()` の期待に直す。
  - `crates/adapter-postgres/tests/postgres.rs`: `concurrent_refresh_rotates_once` を F-8 の 2 つのテストにする。公開クライアント用に、`client_type: ClientType::Public`、`secret_hash: None`、認証方式 `none` のクライアントを作る seed と、`allow_public_clients = true` の構成の `service` を足し、`ClientAuthentication::PublicId` で送る。公開クライアントのほうを `concurrent_refresh_rotates_once`（期待は今のまま）、機密クライアントのほうを `concurrent_refresh_without_rotation_all_succeed` とする。
  - `crates/server/tests/e2e_scenario.rs`（`web` は機密クライアント。ここでの「F-6」「F-7」は e2e のコメントの番号で、本書の要件 ID とは別）
    - コメント `// F-6: refresh rotates the token.` の段落: コメントを `// F-6: refresh keeps the sender-constrained token.` にし、応答に `refresh_token` がないこと（`tokens3.get("refresh_token").is_none()`）を確かめる。`refresh3` と `secrets.push(("refresh token 3", ...))`、`assert_ne!(refresh3, refresh2)` を消す。`refresh2` をもう一度送って 200 になることを確かめ、その応答の `access_token` を `secrets.push(("access token 4", ...))` で足す（N-3 のログの検査のため）。
    - コメント `// F-7: replaying the rotated token fails and kills the whole series.` の段落を消す（`access2`・`access3` が無効になる確認も消す）。
    - 監査の「1 件以上」のリストと件数の表の両方から `refresh_token.replay_detected` を外す。`grant.revoked` は 3、コメントを「The code replay revokes its grant, disabling the service client revokes its grant, and the revocation endpoint revokes the quiet client's grant.」にする。`token.issued` は 7、コメントを「Three code exchanges, two refreshes, the client credentials call and the jwt-bearer call.」にする。
- HTTP のテスト: 新しくは足さない（応答の形は `TokenResponse` の `refresh_token: None` の既存の直列化で決まる）。

### 文書

セキュリティ機能を変えるので、ローテーションを前提にした記述を同じ PR ですべて直す。

- `docs/design/core/README.md`
  - §2「やっていること」の「リフレッシュトークンのローテーションと、再利用の検知による Grant 単位の失効」を「送信者制約のないリフレッシュトークンのローテーションと、再利用の検知による Grant 単位の失効（送信者制約のあるものはローテーションしない）」にする。
  - §4.7 のリフレッシュトークンの決定の最初の 2 項目を、次の趣旨に書き換える。「送信者制約のあるリフレッシュトークン（認証方式が `none` でないクライアントのもの、`dpop_jkt` か `instance_jkt` のあるもの）はローテーションしない。応答に `refresh_token` を含めず、トークンは発行時の期限（発行時刻 + `oauth.refresh_token_ttl_secs`、既定 30 日。最大寿命があればその早いほう）まで何度でも使える。使っても期限は延びない。それ以外（DPoP なしの公開クライアント）は使うたびに新しいトークンを発行し、古いものを使用済みにする。新しいトークンも発行から `refresh_token_ttl_secs` 生きる。」「使用済みのリフレッシュトークンをもう一度使うと、送信者制約の有無によらず、同じ Grant の全トークンを失効し…（以下今のまま）」
  - §4.21「リフレッシュトークンの最大寿命」の「ローテーションを続けても、Grant の作成時刻に最大寿命を足した時刻を超えない」の後に「ローテーションしないトークンも、発行時にこの上限で期限が決まる」を足す。
  - §5 の判断の記録「リフレッシュトークンは、ローテーションに最大寿命を足す」の見出しを「リフレッシュトークンは、送信者制約がなければローテーションし、最大寿命を足す」にする。「決めたこと」を「送信者制約のあるトークンはローテーションせず、期限を延ばさない。送信者制約のないトークン（DPoP なしの公開クライアント）はローテーションする。最大寿命（既定は無制限）はどちらにも効く」にし、「DPoP などの送信者制約は使わない（#32）」の文を消す。「理由」に FAPI 2.0 §5.3.2.1 の 9 項と HAIP 1.0 §4、期限を延ばさない理由（§2.5）を足す。「却下した案」に「ローテーションしないトークンの期限を使うたびに延ばす」と「設定で切り替える」を足す。「出どころ」に `#200` を足す。
  - §6 の #143 の行の「（RFC 10017 §6.3.2.3 の MAY。今は全クライアント共通）」を「（RFC 10017 §6.3.2.3 の MAY。ローテーションの有無は送信者制約で分かれたが、TTL と最大寿命は全クライアント共通）」にする。#143 は TTL の話なので閉じない。
- `docs/security/rfc9700.md`（英語）
  - §2.2.2、§4.14.2 の行の Notes を次にする。`` Refresh tokens that are sender-constrained (those of a client that authenticates, or bound to a DPoP key or a client instance key) are not rotated, as FAPI 2.0 Security Profile §5.3.2.1 requires. A public client's token without such a binding is rotated on every use (`RefreshToken::rotate` in [refresh_token.rs](../../crates/domain/src/token/refresh_token.rs)), and reuse of a rotated token revokes the grant (`RevocationReason::RefreshTokenReplay`, `refresh_token` in [token/mod.rs](../../crates/application/src/token/mod.rs)) ``
  - §4.14.2 の SHOULD（無操作のときの失効）の行の Notes を次にする。`` A refresh token lives `refresh_token_ttl` (default 30 days, [config.rs](../../crates/application/src/config.rs)) from its issuance. A rotated token is replaced by a new one with the same lifetime, so use extends the series; a sender-constrained token is not rotated and keeps its expiry ``。状態は `Met` のまま。
- `docs/security/rfc10017.md`（英語）
  - §6.3.2.3 の「MUST: rotate refresh tokens or sender-constrain them (and detect replay)」の行: Notes の全文を次にする。`` A sender-constrained refresh token (that of a client that authenticates, or bound to a DPoP key or a client instance key) is not rotated. A public client's token without a binding is single-use: `RefreshToken::rotate` in [refresh_token.rs](../../crates/domain/src/token/refresh_token.rs) replaces it on every use, and reuse of a rotated token revokes the grant (`RevocationReason::RefreshTokenReplay`, `refresh_token` in [token/mod.rs](../../crates/application/src/token/mod.rs)) ``
  - 「MUST: limit the refresh token lifetime with a maximum lifetime or an idle expiry」の行: Notes の最初の文「Idle expiry: each rotation issues a token that lives `refresh_token_ttl` (`[oauth] refresh_token_ttl_secs`).」を「Idle expiry: each rotation issues a token that lives `refresh_token_ttl` (`[oauth] refresh_token_ttl_secs`); a sender-constrained token is not rotated and expires `refresh_token_ttl` after its issuance.」にする。残りは変えない。
  - 「MUST NOT: on rotation, extend ...」の行: 状態と本文は変えず、末尾に「Sender-constrained tokens are not rotated, so this applies only to public clients without a binding」を足す。
  - 「Refresh token lifetime」節: 「Every rotation gives」から「That is the idle expiry.」までの 2 文を「Every rotation gives the new refresh token a fresh `refresh_token_ttl` (default 30 days), so a public client's token without a binding that is used before it expires keeps the grant alive. That is the idle expiry. A sender-constrained token (that of a client that authenticates, or bound to a DPoP key or a client instance key) is not rotated and expires `refresh_token_ttl` after its issuance.」に置き換える。同じ節の「Without it, a token that is used before it expires can be rotated without end」を「Without it, a public client's token that is used before it expires can be rotated without end」にする。残りは変えない。
- `docs/security/mcp-authorization.md`（英語）の「MUST: rotate refresh tokens for public clients (OAuth 2.1 §4.3.1)」の行: Notes の「Every refresh token is single use and is rotated on each use; reuse of an old one revokes the grant」を「A public client's refresh token is single use and is rotated on each use, unless it is bound to a DPoP key or a client instance key (then it is sender-constrained, which OAuth 2.1 §4.3.1 also allows); reuse of a rotated one revokes the grant」にし、「line 101, 」を消す（行番号は変わるため）。状態は `Met` のまま。
- `docs/security/rfc6749.md`（英語）の §6 の MUST の行（クライアントの検査と期限）: Notes の `RefreshToken::rotate` を「`RefreshToken::rotate` and `RefreshToken::use_in_place`」にする。
- `docs/security/rfc6749.md`（英語）の §6 の MAY の行: 「Every refresh rotates the token and a replay revokes the grant.」を「A public client's token without a binding is rotated and a replay revokes the grant; a sender-constrained token is not rotated, and the response has no new refresh token.」にする。
- `docs/security/wallet-attestation.md`（英語）の §10.3 の行: 「and kept through rotation」を「(the token is sender-constrained, so it is not rotated)」にする。
- `README.md`（英語）の機能の一覧の「Refresh token rotation. Reusing a rotated refresh token revokes the whole token series」を「Refresh token rotation for public clients without a sender-constrained token (FAPI 2.0: sender-constrained tokens are not rotated). Reusing a rotated refresh token revokes the whole token series」にする。
- `site/src/i18n/en.ts` と `site/src/i18n/ja.ts` の「Refresh token rotation」の項目の `text` の先頭に、それぞれ「Sender-constrained tokens are not rotated, as FAPI 2.0 requires; other public clients' tokens are. 」「送信者制約のあるトークンは FAPI 2.0 に合わせてローテーションしません。それ以外の公開クライアントのトークンはローテーションし、」を足し、続く文と自然につながるようにする（ja は「ローテーション済みのトークンが再利用されると…」に続ける）。`title` は変えない。
- `docs/conformance/oid4vci.md`（英語）
  - 「Likely komainu behavior to review (no issue yet):」の見出しを「Refresh token rotation (fixed in [#200](https://github.com/ryoshrimp/komainu/issues/200), not re-run yet):」にする。その下の `fapi2-security-profile-final-refresh-token` の項は残し、末尾に「Sender-constrained refresh tokens are no longer rotated, so the module should take its "Refresh token not rotated" path.」を書き添える。
  - CI の段落の「Until #197 is settled (and the refresh token module below is reviewed), the modules listed under」を「Until #197 is settled, the modules listed under」にする（括弧ごと消す）。
  - 既存の実行の記録（件数）は変えない。
- `CHANGELOG.md` の `[Unreleased]`（英語）
  - `### Changed` に（節がなければ作る）: `The token endpoint no longer rotates sender-constrained refresh tokens (those of a client that authenticates, or bound to a DPoP key or a client instance key), as FAPI 2.0 Security Profile §5.3.2.1 requires. The response to a refresh has no `refresh_token`, and the same token can be used again until it expires. Using it does not extend its lifetime: such a token now expires `refresh_token_ttl` (default 30 days) after its issuance, so a client that refreshes regularly has to be authorized again after that time. A public client's refresh token without a binding is still rotated, and reuse of a rotated token still revokes the grant.`
  - 同じ節に: `` Breaking (new values; `RefreshTokenEvent` is exhaustive): `komainu_domain::RefreshTokenEvent::Used`. New method `RefreshToken::use_in_place`. ``
- `docs/design/README.md`: ロードマップの表に「済」の行を足す（他の `changes/` の行と同じ形）。
- この設計書の状態を「実装済み」にする。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
```

### T1. 送信者制約のあるリフレッシュトークンをローテーションしない

- 依存: なし
- 対象: `crates/domain/src/token/refresh_token.rs`、`crates/domain/src/token/event.rs`、`crates/application/src/token/mod.rs`、`crates/application/src/support.rs`、§5「トークンサービス」に挙げたテスト（`crates/application/tests/*.rs`、`crates/adapter-postgres/tests/postgres.rs`、`crates/server/tests/e2e_scenario.rs`）
- 内容: §3.2、§4.2、§5 の「ドメインのリフレッシュトークン」「トークンサービス」（F-1〜F-11）
- 完了条件: F-1〜F-11 を確かめるテストがあって通る。既存テストがすべて通る
- 検証（CLAUDE.md の確認手順）:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`
  - `cargo nextest run --workspace --features pg-tests`（Docker が要る。nextest がなければ `cargo test`。Docker が使えなければ `--features pg-tests` を外して実行し、そのことを報告する）
  - `cargo test --doc --workspace --features pg-tests`

### T2. 文書を直す

- 依存: T1
- 対象: `docs/design/core/README.md`、`docs/security/rfc9700.md`、`docs/security/rfc10017.md`、`docs/security/mcp-authorization.md`、`docs/security/rfc6749.md`、`docs/security/wallet-attestation.md`、`README.md`、`site/src/i18n/en.ts`、`site/src/i18n/ja.ts`、`docs/conformance/oid4vci.md`、`CHANGELOG.md`、`docs/design/README.md`、`docs/design/changes/refresh-token-rotation/README.md`
- 内容: §5「文書」のとおり
- 完了条件: §5「文書」の各項目が直っている。`grep -rn "Rotation applies to every client\|Every refresh rotates\|kept through rotation\|is rotated on each use;" docs/security` と `grep -n "no issue yet\|refresh token module below is reviewed" docs/conformance/oid4vci.md` が何も返さない
- 検証: `cd site && npm ci && npm run build && npm run check:links`（`docs/` を変えるため）

## 7. 未決事項

なし。
