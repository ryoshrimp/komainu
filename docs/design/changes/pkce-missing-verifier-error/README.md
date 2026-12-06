# `code_verifier` がないときのトークンエンドポイントのエラー 設計書

- 状態: レビュー済み
- 最終更新: 2026-12-07
- 関連: [#39](https://github.com/ryoshrimp/komainu/issues/39)、[core §4.20 PKCE](../../core/README.md#420-pkce)、[適合テストの記録](../../../conformance/oid4vci.md)、チェックリスト [RFC 7636](../../../security/rfc7636.md)・[RFC 9700](../../../security/rfc9700.md)

## 1. 概要

トークンエンドポイントは、`grant_type=authorization_code` の要求に `code_verifier` がないと `400 invalid_request` を返している（PR #21 で決めた）。OpenID Foundation の適合テスト `fapi2-security-profile-final-ensure-pkce-code-verifier-required`（HAIP の計画に含まれる）はここで `invalid_grant` を期待しており、失敗している（[docs/conformance/oid4vci.md](../../../conformance/oid4vci.md)）。PKCE の検証に失敗したときは、欠落、形式の誤り、不一致のどれでも `invalid_grant` を返すようにそろえる。欠落を認可コードを探す前に弾くことと、コードを使わない状態のまま残すことは変えない。

## 2. 要件

### 2.1 利用者と目的

- komainu を認可サーバーとして使う運用者と、HAIP・FAPI 2.0 の適合テストを通したい利用者。PKCE の失敗をクライアントが一つのエラーコードで扱えるようにし、適合テストの期待に合わせる。

### 2.2 スコープ

- やること
  - `grant_type=authorization_code` で `code_verifier` がないとき、`invalid_request` ではなく `invalid_grant` を返す。
  - テスト、設計書 `docs/design/core/README.md`、チェックリスト `docs/security/rfc7636.md`、適合テストの記録 `docs/conformance/oid4vci.md`、`CHANGELOG.md`、設計書の索引 `docs/design/README.md` を直す。
- やらないこと
  - `code` がないときのエラー。今のまま `invalid_request`。`code` と `code_verifier` の両方がないときも、`code` の検査が先なので `invalid_request`。
  - `pre-authorized_code` グラントに `code_verifier` が付いているときのエラー。他のグラントのパラメーターが混ざった要求として、今のまま `invalid_request`。
  - `code_verifier` が 2 回現れるときのエラー。グラントの種類で分ける前の重複の検査で、今のまま `invalid_request`。
  - 形式の誤りと不一致のエラー。今のまま `invalid_grant`。
  - `error_description` の変更。HTTP 層（`crates/http/src/oauth_error.rs`）がほかの `invalid_grant` と同じ固定の英文 `The grant is invalid, expired or already used.` を付ける。形式の誤りの場合も同じ文言なので、欠落にもそのまま使う。
  - `komainu-http` の変更。
  - 検査の順序の変更。欠落と形式の誤りは認可コードを探す前に弾く（[core §5「`code_verifier` の欠落と形式の誤りを、コードを探す前に弾く」](../../core/README.md#code_verifier-の欠落と形式の誤りをコードを探す前に弾く)の理由はそのまま当てはまる）。
  - PKCE の失敗を監査に残すこと（#97）。今のまま残さない。
  - `TokenError` の型の変更。既存の `InvalidGrant` を返すだけで、公開 API は変わらない。

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 欠落は `invalid_grant` | `grant_type=authorization_code`、正しい `code` と `redirect_uri`、`code_verifier` なしで `/token` に送ると、`400` で本文の `error` が `"invalid_grant"`、`error_description` が `"The grant is invalid, expired or already used."` になる。値が空の `code_verifier=` も欠落と同じ扱いになる（`collect_params` が空の値を `None` にする、RFC 6749 §3.2） |
| F-2 | 欠落ではコードを使わない | アプリケーション層のテストで、欠落の要求の後に、同じ `code` に正しい `code_verifier` を付けて送るとトークンが発行される |
| F-3 | 欠落では再利用の検知に進まない | 一度引き換えた `code` を `code_verifier` なしで送ると `invalid_grant` になり、最初に発行したアクセストークンは有効なままで、監査イベントは増えない |
| F-4 | `code` の欠落は今のまま | `code` も `code_verifier` もない要求は `invalid_request` になる |

### 2.4 非機能要件

該当なし。

### 2.5 前提と制約

- 規約は [CLAUDE.md](../../../../CLAUDE.md) に従う。HTTP 層（`komainu-http`）は `TokenError::InvalidGrant` を `400` と `{"error":"invalid_grant","error_description":"The grant is invalid, expired or already used."}` にするので、変えるのはアプリケーション層だけである。
- RFC 6749 §5.2 は、必須のパラメーターがない要求を `invalid_request` としている。一方、RFC 7636 §4.6 は検証の失敗を `invalid_grant` とし、欠落のときのコードは決めていない。PKCE を必須にしている komainu では、`code_verifier` がないことは検証の失敗の一つとみなし、適合テストの期待に合わせて `invalid_grant` にする。

## 3. 全体構成

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| トークンサービス | `authorization_code` グラントの検査と引き換え | `crates/application/src/token/` | 本書 §5 |

### 3.1 技術選定

該当なし。

### 3.2 主要な流れ

`TokenService` の `authorization_code` は次の順で検査する。変わるのは 2 の結果だけである。

1. `code` がない → `invalid_request`
2. `code_verifier` がない → `invalid_grant`（今は `invalid_request`）
3. `code` の形式が誤り → `invalid_grant`
4. `code_verifier` の形式が誤り → `invalid_grant`
5. 認可コードを探す（行ロック）。以降は今のまま

## 4. コンポーネント間の契約

HTTP の応答とメトリクスが変わる。

| 要求 | 今 | 変更後 |
|---|---|---|
| `grant_type=authorization_code`、`code` あり、`code_verifier` なし（または空） | `400` `{"error":"invalid_request", ...}` | `400` `{"error":"invalid_grant","error_description":"The grant is invalid, expired or already used."}` |

この要求は、メトリクス `komainu_token_requests_total` の `result` ラベルでも `invalid_request` ではなく `invalid_grant` に数えられる（`crates/http/src/token.rs` の `failure`）。ほかの要求の応答とメトリクスは変わらない。

## 5. コンポーネント詳細

### トークンサービス

- 変更: `crates/application/src/token/mod.rs` の `authorization_code` で、`request.code_verifier` がないときの `TokenError::InvalidRequest` を `TokenError::InvalidGrant` にする。検査の位置（`code` の検査の直後、コードを探す前）は変えない。
- テスト（`crates/application/tests/token.rs`）
  - `missing_code_verifier_is_invalid_request_and_keeps_the_code` を `missing_code_verifier_is_invalid_grant_and_keeps_the_code` に改め、`Err(TokenError::InvalidGrant)` を確かめる（F-2 の確認はそのまま）。
  - `replay_without_a_valid_code_verifier_does_not_revoke` の欠落の場合の期待を `Err(TokenError::InvalidGrant)` にする（F-3）。
  - 既存の `code_errors_are_invalid_grant_or_invalid_request` に、`code` と `code_verifier` の両方がない要求が `Err(TokenError::InvalidRequest)` になる場合を足す（F-4）。新しいテストは作らない。
- HTTP のテスト（`crates/http/tests/token.rs`）: `obtain_code` で得た `code` を `code_verifier` なしで送り、`400` になることを確かめるテスト `missing_code_verifier_is_400_invalid_grant` を足す（F-1）。`error` が `invalid_grant`、`error_description` が `The grant is invalid, expired or already used.` であることを JSON として確かめる。本文は `code_exchange_body` から `&code_verifier=...` を除いたものと、`&code_verifier=`（空の値）を付けたものの 2 通りで送る。正しい `code_verifier` での再送（F-2）はアプリケーション層のテストで確かめるので、HTTP のテストでは行わない。

### 文書

- `docs/design/core/README.md`
  - §4.20 のトークンエンドポイントの表で、「`code_verifier` がない」の結果を `400 invalid_grant` にする。
  - §5 の「`code_verifier` の欠落と形式の誤りを、コードを探す前に弾く」に、欠落も `invalid_grant` を返すこと、その理由（PKCE の失敗のエラーをそろえる、FAPI 2.0 の適合テストの期待）と出どころ（`#39`。PR 番号は実装の時点ではまだないので Issue で示す）を足す。
- `docs/security/rfc7636.md`: §4.5 の行の Notes を次の英文にする。`` `authorization_code` in [token/mod.rs](../../crates/application/src/token/mod.rs) answers a missing `code_verifier` with `invalid_grant` and keeps the code (`missing_code_verifier_is_invalid_grant_and_keeps_the_code` in [token.rs](../../crates/application/tests/token.rs)). A missing verifier is treated as a failed verification (§4.6) rather than a missing parameter (RFC 6749 §5.2), so every PKCE failure gives the same error, as the FAPI 2.0 conformance suite expects ``
- `docs/conformance/oid4vci.md`: `fapi2-security-profile-final-ensure-pkce-code-verifier-required` の項目の末尾に、英文 `Fixed since this run: komainu now returns invalid_grant (not re-run yet).` を書き添える（`invalid_grant` はコード書式）。既存の文と件数は実行の記録なので変えない。
- `CHANGELOG.md`: `[Unreleased]` の `### Changed` に、英語で次の趣旨を書く。The token endpoint now answers an authorization code request without `code_verifier` with `invalid_grant` instead of `invalid_request`, like a malformed or mismatched verifier. The code stays unused. The request is counted under `result="invalid_grant"` in `komainu_token_requests_total`.
- `docs/design/README.md`: 実装状況の表に「済」の行を足す（他の `changes/` の行と同じ形）。
- この設計書の状態を「実装済み」にする。

## 6. タスク計画

### T1. 欠落時のエラーを `invalid_grant` にする

- 依存: なし
- 対象: `crates/application/src/token/mod.rs`、`crates/application/tests/token.rs`、`crates/http/tests/token.rs`、`docs/design/core/README.md`、`docs/security/rfc7636.md`、`docs/conformance/oid4vci.md`、`CHANGELOG.md`、`docs/design/README.md`、`docs/design/changes/pkce-missing-verifier-error/README.md`
- 内容: §5 のとおり（F-1〜F-4）
- 完了条件: F-1〜F-4 のテストが通る。次の箇所が直っている: core §4.20 の表の「`code_verifier` がない」の行が `400 invalid_grant`、core §5 の判断の記録の追記、rfc7636.md の §4.5 の行、oid4vci.md の書き添え、CHANGELOG の `### Changed`、索引の行。`grep -rn "missing_code_verifier_is_invalid_request" crates docs/security docs/design/core` が何も返さない（変更の経緯として `invalid_request` に触れる CHANGELOG・oid4vci.md・core §5 の記述は残ってよい）
- 検証（CLAUDE.md の確認手順）:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`
  - `cargo nextest run --workspace --features pg-tests`（Docker が要る。使えなければ `cargo nextest run -p komainu-application -p komainu-http`（nextest がなければ `cargo test -p komainu-application -p komainu-http`）で代え、そのことを報告する）
  - `cargo test --doc --workspace --features pg-tests`
  - `cd site && npm ci && npm run build && npm run check:links`（`docs/` を変えるため）

## 7. 未決事項

なし。
