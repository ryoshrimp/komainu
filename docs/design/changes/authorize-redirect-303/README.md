# 認可の流れのリダイレクトをすべて 303 にする 設計書

- 状態: 実装済み
- 最終更新: 2026-12-10
- 関連: [#269](https://github.com/ryoshrimp/komainu/issues/269)、[#40](https://github.com/ryoshrimp/komainu/issues/40)（FAPI 2.0 のトラッキング）、[FAPI 2.0 Security Profile 設計書](../fapi2-security-profile/README.md)（§4.6.1 の G-4）、[core「リダイレクトの状態コード」](../../core/README.md#リダイレクトの状態コード)、[FAPI 2.0 Security Profile チェックリスト](../../../security/fapi2-security-profile.md)、[FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html) §5.3.2.2-11、[RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) §4.12

## 1. 概要

FAPI 2.0 Security Profile §5.3.2.2-11 は、認可サーバーが状態コードでリダイレクトするとき `303` を使うことを勧める（SHOULD）。今の komainu は POST の後は `303`、GET の後（`GET /authorize`、`GET /authorize/resume`）は `302` を返すので、チェックリストのこの行は `Gap (#269)` である。

認可の流れのリダイレクトを、GET の後も含めてすべて `303 See Other` にする。状態コードが 1 つになるので、ハンドラーが状態コードを選んで渡す仕組み（`ScreenCtx::redirect_status` と `start` の引数）を消し、`redirect` が常に `303` を返す形にする。すべてのクライアントに効く変更で、FAPI モード（#40）を待たない。

## 2. 要件

### 2.1 利用者と目的

- FAPI 2.0 や HAIP に合わせたい運用者: チェックリストの §5.3.2.2-11 の行が `Met` になり、HAIP が採る FAPI 2.0 の行の gap が #267 だけになる。
- komainu の開発者: リダイレクトの状態コードを選ぶ場所がなくなり、`302` や `307` を誤って返す余地がコードの上でなくなる。

### 2.2 スコープ

- やること:
  - `komainu-http` の認可の流れのリダイレクト（`GET /authorize`、`POST /authorize`、`GET /authorize/resume`、`POST /login`、`POST /authorize/decision`、`POST /authorize/error-redirect`）を、すべて `303` にする
  - `redirect` の状態コードの引数、`ScreenCtx::redirect_status`、`start` の `redirect_status` 引数を消す
  - `302` を確かめているテストを `303` に直す
  - チェックリスト（`docs/security/`）、README、CHANGELOG、core 設計書、サイトの仕様の一覧（`site/src/data/specs.ts`）を新しい挙動に合わせる
- やらないこと:
  - FAPI モード（クライアント単位、#40）とのつなぎ込み。この変更はすべてのクライアントに効く
  - 認可の流れの外のリダイレクト。`komainu-http` には他にない。認可の流れと関係ない `StatusCode::FOUND` や `302`（`crates/adapter-reqwest/src/status_list.rs`、`metadata_document.rs`、`crates/adapter-reqwest/tests/fetch.rs`、`crates/resource-server/tests/` のテスト用サーバー。リダイレクトを追わないことの確認）は対象外
  - `scripts/mcp-e2e/client.mjs`。すでに `302` と `303` の両方を受けるので変えない
  - `Location` と `Set-Cookie` の中身、応答の本文、メトリクスのラベル（`komainu_authorization_requests_total` の `result`）の変更。どれも今と同じにする
  - `docs/design/changes/fapi2-security-profile/README.md` の書き換え。当時の設計の記録として残す
  - 設定で `302` に戻す口。持たない

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | `GET /authorize` のリダイレクトは `303` | 未ログインで正しい認可リクエストを送ると、`303`、`Location: <public_base_url>/login?request_id=<id>`、`Set-Cookie: komainu_csrf=...` になる。ログイン済みで同意を記憶していれば `303` でクライアントの `redirect_uri?code=...` へ送る。リダイレクト可能なエラーは `303` で `redirect_uri?error=...` へ送る |
| F-2 | `GET /authorize/resume` のリダイレクトは `303` | セッションのない `GET /authorize/resume?request_id=<id>` は `303`、`Location: <public_base_url>/login?request_id=<id>` になる。同意が記憶済みのときの認可コードの応答、リダイレクト可能なエラーも `303` |
| F-3 | POST の後のリダイレクトは今と同じ `303` | `POST /authorize`、`POST /login` の成功、`POST /authorize/decision`、`POST /authorize/error-redirect` は今と同じ `303` と `Location` を返す |
| F-4 | 認可の流れで `302`、`307`、`308` を返さない | `crates/http/src/` で `StatusCode::FOUND`、`TEMPORARY_REDIRECT`、`PERMANENT_REDIRECT` を使う箇所がない。リダイレクトを返すのは `redirect`（`authorize.rs`）だけで、`redirect` が返すリダイレクトは `303` だけ（`Location` にできない文字列のときの `500` は今と同じ） |
| F-5 | チェックリストと文書が新しい挙動を表す | `fapi2-security-profile.md` の §5.3.2.2-11 の行が `Met` になり、§5.3 の表どおりに各文書とサイトのデータが直っている。`docs/security/`、`README.md`、`CHANGELOG.md`、`site/src/data/specs.ts` に `#269` が gap として残らない |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 互換性 | `Location`、`Set-Cookie`、本文、メトリクスは変わらない。変わるのは GET の後の状態コードだけ | 既存のテストが、状態コードの期待値の書き換えだけで通る（§5.2 のテストの改名と追加は別） |

### 2.5 前提と制約

- `ScreenCtx` と `redirect` は `pub(crate)` で、公開 API は変わらない。`AuthorizeOutcome::Redirect`（`komainu-application`）は型を変えず、doc コメントだけ直す。
- ブラウザは `302` と `303` のどちらでも GET で `Location` を開くので、ブラウザから見た動きは変わらない。`302` を決め打ちで確かめるクライアントやテストは `303` も受けるよう直す必要がある（CHANGELOG に書く）。
- プロジェクトの規約（CLAUDE.md）: コミットは Conventional Commits で本文に `Refs #269`、利用者に見える変更は CHANGELOG の `[Unreleased]` に英語で書く。`docs/` を変えるのでサイトの確認も要る。

## 3. 全体構成

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| 認可の流れのハンドラー | `/authorize`、`/authorize/resume`、`/login`、`/authorize/decision`、`/authorize/error-redirect`、`/logout` の HTTP の入出力 | `crates/http/src/authorize.rs`、`login.rs`、`consent.rs`、`screens.rs` | 本書 §5.1 |
| テスト | 状態コードの期待値 | `crates/http/tests/`、`crates/komainu/tests/`、`crates/server/tests/` | 本書 §5.2 |
| 文書 | チェックリスト、README、CHANGELOG、core 設計書、サイトの仕様の一覧 | `docs/security/`、`README.md`、`CHANGELOG.md`、`docs/design/core/README.md`、`site/src/data/specs.ts` | 本書 §5.3 |

### 3.1 技術選定

該当なし（既存の axum の `StatusCode::SEE_OTHER` を使う）。

### 3.2 主要な流れ

ログイン前の流れ（状態コードだけが変わる）:

1. `GET /authorize` → `303` で `/login?request_id=<id>`（`Set-Cookie: komainu_csrf`）
2. `GET /login?request_id=<id>` → `200` でログイン画面（リダイレクトしない。今と同じ）
3. `POST /login` → `303` で `/authorize/resume?request_id=<id>`（`Set-Cookie: komainu_session`）
4. `GET /authorize/resume` → `200` で同意画面、または同意が記憶済みなら `303` で `redirect_uri?code=...`
5. `POST /authorize/decision` → `303` で `redirect_uri?code=...`（拒否なら `error=access_denied`）

## 4. コンポーネント間の契約

外部から見える契約は HTTP の応答の状態コードだけである。

| エンドポイント | リダイレクトする場面 | 今 | 変更後 |
|---|---|---|---|
| `GET /authorize` | ログイン画面へ、クライアントへ（コード、リダイレクト可能なエラー） | `302` | `303` |
| `GET /authorize/resume` | ログイン画面へ（セッションなし）、クライアントへ（コード、リダイレクト可能なエラー） | `302` | `303` |
| `POST /authorize` | 同上 | `303` | `303` |
| `POST /login` | `/authorize/resume` へ | `303` | `303` |
| `POST /authorize/decision` | クライアントへ、ログイン画面へ（セッション切れ） | `303` | `303` |
| `POST /authorize/error-redirect` | クライアントへ、ログイン画面へ（セッション切れ） | `303` | `303` |

`GET /login` と `POST /logout` はリダイレクトしない（画面を返す）。今と同じである。`login_get` の `ScreenCtx` は今 `StatusCode::FOUND` を持つが、`login_screen` から `authorize_failure` に渡るエラー（`login_form` の `RequestNotFound` と Store 系）はリダイレクトにならないので、使われていない。今のチェックリストと FAPI 2.0 設計書の G-4 が「`login_get` は `302` を返す」と書いているのは不正確だった。`GET /login` のテストは足さない。

## 5. コンポーネント詳細

### 5.1 認可の流れのハンドラー（`crates/http/src/`）

#### 公開インターフェース（クレート内）

`authorize.rs`:

```rust
/// `303 See Other` to `location`, the only redirect status of the authorization flow
/// (FAPI 2.0 Security Profile section 5.3.2.2-11, RFC 9700 section 4.12): the user agent
/// follows with a GET and never replays a POST body.
pub(crate) fn redirect(location: &str) -> Response
```

- 返すもの: `location` が `HeaderValue` にできれば `303` と `Location: <location>`。できなければ今と同じ `internal_error()`（`500`）。
- `debug_assert!` は消す（状態コードを受け取らないので要らない）。
- doc コメントの文言は上を目安にし、`302` には触れない。

```rust
async fn start(
    state: &AppState,
    ctx: &komainu_application::RequestContext,
    headers: &HeaderMap,
    pairs: Vec<(String, String)>,
) -> Response
```

- `redirect_status: StatusCode` 引数を消す。`authorize_get` と `authorize_post` は同じ形で呼ぶ。

`screens.rs`:

```rust
#[derive(Clone, Copy)]
pub(crate) struct ScreenCtx<'a> {
    pub state: &'a AppState,
    pub headers: &'a HeaderMap,
    pub request_id: &'a str,
}
```

- `redirect_status` フィールドとその doc コメントを消す。

#### 振る舞い

- `redirect(screens.redirect_status, x)` の呼び出し（`authorize.rs` の `authorize_failure`、`outcome_response`、`login.rs` の `login_post` の成功、`consent.rs` の `decision` と `error_redirect`）は、すべて `redirect(x)` にする。
- `ScreenCtx { ..., redirect_status: ... }` の組み立て（`authorize.rs` の `start`、`resume`、`login.rs` の 3 か所、`consent.rs` の 2 か所）から `redirect_status` を消す。
- 使われなくなった `use`（`StatusCode` など）は消す。`cargo clippy -D warnings` が通ること。
- `crates/application/src/authorization/mod.rs` の `AuthorizeOutcome::Redirect` の doc コメント「Redirect (302 after a GET, 303 after a POST) to ...」を「Redirect (`303`) to ...」の形に直す。型と値は変えない。

#### エラー

変わらない。`Location` に使えない文字列は `500`（`internal_error()`）。

#### 受け入れ条件

- F-1〜F-4。`grep -rnE "StatusCode::(FOUND|TEMPORARY_REDIRECT|PERMANENT_REDIRECT)|redirect_status|\b302\b" crates/http/src crates/application/src` が何も出さない。

### 5.2 テスト

`302`（`StatusCode::FOUND`、`status.as_u16() == 302`、`response.status() == 302`）を認可の流れの応答に期待している箇所をすべて `303`（`StatusCode::SEE_OTHER`、または数値の比較なら `303`）にする。書き方はそのファイルの既存の形（定数か数値か）に合わせる。作業の時点の対象（行番号は目安）:

| ファイル | 箇所 |
|---|---|
| `crates/http/tests/authorize.rs` | 42、211、468、511、635、671、698、721、770、811、868、927、1007、1027 行 |
| `crates/http/tests/csp.rs` | 84 行 |
| `crates/http/tests/par.rs` | 229 行 |
| `crates/http/tests/screens.rs` | 434 行 |
| `crates/komainu/tests/builder.rs` | 239 行 |
| `crates/komainu/tests/credential_datasets.rs` | 307、435 行 |
| `crates/server/tests/e2e_scenario.rs` | 500、524、539、546、661、685、711 行 |
| `crates/server/tests/e2e_registration.rs` | 140、315 行 |
| `crates/server/tests/e2e_cimd.rs` | 152 行 |

- `crates/http/tests/authorize.rs` の `get_resume_redirects_to_login_with_302` を `get_resume_redirects_to_login_with_303` に改名し、doc コメントを「`GET /authorize/resume` answers `303` when it sends the user to the login screen (FAPI 2.0 Security Profile section 5.3.2.2-11).」にする（先頭の「F-2:」は外す）。
- GET の後の `303` を確かめるテストを 1 つ足す: `crates/http/tests/authorize.rs` に `get_authorize_redirects_with_303`（未ログインの `GET /authorize` が `303` で `<BASE>/login?request_id=...` を返し、`komainu_csrf` の Cookie を付ける）。doc コメントは「`GET /authorize` answers `303` when it sends the user to the login screen (FAPI 2.0 Security Profile section 5.3.2.2-11).」の形にする。既存の `post_authorize_redirects_with_303` と対になる。
- このファイルのテストの doc コメントの `F-<n>:` は、それぞれ出どころの設計書の要件 ID である。本書の ID はテストの doc コメントに書かない。既存の `post_authorize_redirects_with_303` などの doc コメントは変えない。
- 漏れの確認: `grep -rnE "StatusCode::FOUND|\b302\b" crates/http crates/komainu crates/server crates/testkit crates/application` の結果に認可の流れのものが残らない。
- 対象外: §2.2 の「やらないこと」に挙げたテスト用サーバーの `StatusCode::FOUND` と `302`。

### 5.3 文書

文書は英語（core 設計書だけ日本語）。§6 の T2 で、次のとおりに直す。

| ファイル | 箇所 | 直し方 |
|---|---|---|
| `docs/security/fapi2-security-profile.md` | §5.3.2.2-10 の行の `Notes` | 「`redirect` ... is called only with `302` or `303` (a `debug_assert!`).」を「`redirect` in [authorize.rs](../../crates/http/src/authorize.rs) always answers `303` (it takes no status code), so the authorization flow never answers `307`.」の形にする。`Status` は `Met` のまま。テスト名はそのまま |
| 同上 | §5.3.2.2-11 の行 | `Status` を `Met` にする。`Notes` を「Every redirect of the authorization flow is `303`: `redirect` in [authorize.rs](../../crates/http/src/authorize.rs) takes no status code. That covers `GET /authorize` and `GET /authorize/resume` as well as the `POST` handlers. See also §4.12 of the [RFC 9700 checklist](rfc9700.md). Tests: `get_authorize_redirects_with_303`, `get_resume_redirects_to_login_with_303`, `post_authorize_redirects_with_303` in [authorize.rs](../../crates/http/tests/authorize.rs).」の形にする |
| `docs/security/rfc9700.md` | §4.12 の行の `Notes` | 「`redirect` in [authorize.rs:21](...) is only called with `302` or `303` (checked by `debug_assert!`); POST handlers use `303`」を「`redirect` in [authorize.rs](../../crates/http/src/authorize.rs) always answers `303`, after a GET as well as after a POST」の形にする。設計書へのリンク（`#リダイレクトの状態コード`）は残す。`Status` は `Met` のまま |
| `docs/security/rfc6749.md` | §3.1 の行 | 「`authorize_get` (`302`) and `authorize_post` (`303`)」を「`authorize_get` and `authorize_post` (both redirect with `303`)」にする |
| `docs/security/haip.md` | §3 の行 | 「The rest is tracked by #203, #267 and #269.」を「The rest is tracked by #203 and #267.」にする |
| 同上 | §4 の行 | 「Two of those rows are gaps: §5.3.2.2-6 (`redirect_uri` in the pushed authorization request, #267) and §5.3.2.2-11 (303 redirects, a SHOULD, #269).」を「One of those rows is a gap: §5.3.2.2-6 (`redirect_uri` in the pushed authorization request, #267).」にする。`Status` は `Gap (#267)` のまま |
| `docs/security/README.md` | 一覧表の HAIP と FAPI 2.0 の行の最後の列 | `#269` を外す（HAIP は `#203, #267`、FAPI 2.0 は `#266, #267, #268, #137`） |
| `README.md` | HAIP の項目 | 「`redirect_uri` in the pushed authorization request is a gap (#267), and so is the SHOULD for `303` redirects (#269).」を「`redirect_uri` in the pushed authorization request is a gap (#267).」にする |
| 同上 | FAPI 2.0 Security Profile の項目 | 「The gaps are tracked by #266, #267, #268 and #269.」を「The gaps are tracked by #266, #267 and #268.」にする |
| `CHANGELOG.md` | `[Unreleased]` の `### Added` の FAPI 2.0 の項目 | 「tracked by #266, #267, #268 and #269」を「tracked by #266, #267 and #268」にする |
| 同上 | `[Unreleased]` の `### Changed` の末尾 | 項目を足す（下の文面）。前回の `302` から `303` への変更の項目に合わせ、Issue 番号は付けない |
| `docs/design/core/README.md` | 「ログイン前の流れ」の 1 番目と直後の段落 | 1 番目の「`302` で」を「`303` で」にする。「リダイレクトの状態コードは、GET の後は `302`、POST の後は `303` である（RFC 9700 §4.12）。」を「リダイレクトの状態コードは常に `303` である（RFC 9700 §4.12、FAPI 2.0 Security Profile §5.3.2.2-11）。」にする |
| 同上 | 「#### リダイレクトの状態コード」の本文 | 見出しは変えない（チェックリストからリンクされている）。本文を「認可の流れのリダイレクトは、GET の後も POST の後もすべて `303 See Other` である。RFC 9700 §4.12 は `307` を禁じて `303` を勧め、FAPI 2.0 Security Profile §5.3.2.2-11 は状態コードでリダイレクトするとき `303` を勧める。対象は `GET /authorize` と `POST /authorize`（ログイン画面へ、クライアントへ、リダイレクト可能なエラー）、`GET /authorize/resume`（ログイン画面へ、クライアントへ）、`POST /login` の成功（`/authorize/resume` へ）、`POST /authorize/decision` と `POST /authorize/error-redirect`（クライアントへ、セッション切れならログインへ）である。`302`、`307`、`308` は使わない。`Location` と `Set-Cookie` は状態コードによらず同じである。`redirect`（`authorize.rs`）が常に `303` を返し、ハンドラーは状態コードを選ばない。」の形にする |
| 同上 | 「### POST の後は `303` を返す」の決定の記録 | 下の「core の決定の記録」の文面で置き換える |
| `site/src/data/specs.ts` | HAIP の項目の `plain` の 2 段落目（en と ja） | en の「Of the FAPI 2.0 Security Profile provisions that HAIP takes, two are gaps」を「..., one is a gap」に、ja の「HAIP が採る FAPI 2.0 Security Profile の規定のうち 2 つは未対応です」を「... のうち 1 つは未対応です」にする。前後の文は変えない |
| 本書 | 冒頭の状態欄 | `実装済み` にし、最終更新の日付を直す |

core の決定の記録（「### POST の後は `303` を返す」の見出しから `- 出どころ:` の行まで）を、次で置き換える:

```markdown
### 認可の流れのリダイレクトは `303` を返す

- 決めたこと: `redirect`（`authorize.rs`）が常に `303` を返し、ハンドラーは状態コードを選ばない。
- 理由: RFC 9700 §4.12 が `307` を禁じ `303` を勧めており、POST の本文（資格情報）の再送を避けられる。FAPI 2.0 Security Profile §5.3.2.2-11 も、状態コードでリダイレクトするとき `303` を勧める。
- 却下した案: ミドルウェアで `302` を `303` に書き換える（隠れた変更になり、意図しない応答まで変える）。GET の後だけ `302` を残す（FAPI 2.0 の SHOULD に合わず、ブラウザの動きは同じなので残す理由がない）。
- 経緯: 初めは POST の後だけ `303` で、ハンドラーが `ScreenCtx` に状態コードを載せて渡していた（PR #58）。#269 ですべて `303` にし、状態コードを渡す仕組みを消した。
- 出どころ: #28（RFC 9700）、PR #58、#269
```

元の却下した案「POST 由来の専用の関数を分ける」は、状態コードを選ばなくなって意味を失うので消す。

CHANGELOG の `### Changed` に足す項目（英語）:

```markdown
- Every redirect of the authorization flow is now `303 See Other`, after a GET as well
  ([FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html)
  §5.3.2.2-11): `GET /authorize` and `GET /authorize/resume` answered `302 Found`. `Location` and
  `Set-Cookie` are the same as before, and browsers follow both the same way. A client or test that
  checks for a `302` after these GETs must accept `303`.
```

- `fapi2-security-profile.md` の冒頭の `Checked on` は変えない（この PR は 2 行を直すだけで、表全体を点検し直さない）。
- 決定の記録の見出しを変えるので、その見出しへのリンクがないことを `grep -rn "post-の後は" docs site/src` で確かめる（作業の時点ではない）。

#### 受け入れ条件

- F-5。`grep -rn "#269" docs/security README.md CHANGELOG.md site/src` が何も出さない。`grep -rnE "\b302\b" docs/security docs/design/core` が出す行は、core の「#### リダイレクトの状態コード」の本文（「`302`、`307`、`308` は使わない」）と、決定の記録「認可の流れのリダイレクトは `303` を返す」の `- 却下した案:` の行だけである。
- サイトのビルドとリンク検査が通る。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
```

### T1. 認可の流れのリダイレクトを `303` にする

- 依存: なし
- 対象: `crates/http/src/authorize.rs`、`crates/http/src/login.rs`、`crates/http/src/consent.rs`、`crates/http/src/screens.rs`、`crates/application/src/authorization/mod.rs`（doc コメントだけ）、§5.2 の表のテストファイル
- 内容: §5.1 と §5.2。F-1〜F-4、N-1
- 完了条件: §5.1 の受け入れ条件の `grep` が何も出さない。`get_authorize_redirects_with_303` を足し、`get_resume_redirects_to_login_with_303` に改名し、§5.2 の表の期待値を `303` にした上で、下の検証がすべて通る
- 検証:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`
  - `cargo nextest run --workspace --features pg-tests`（Docker が要る。nextest がなければ `cargo test --workspace --features pg-tests`）
  - `cargo test --doc --workspace --features pg-tests`

### T2. 文書を新しい挙動に合わせる

- 依存: T1（テスト名 `get_authorize_redirects_with_303`、`get_resume_redirects_to_login_with_303` を文書から参照するため）
- 対象: `docs/security/fapi2-security-profile.md`、`docs/security/rfc9700.md`、`docs/security/rfc6749.md`、`docs/security/haip.md`、`docs/security/README.md`、`README.md`、`CHANGELOG.md`、`docs/design/core/README.md`、`site/src/data/specs.ts`、本書（状態欄）
- 内容: §5.3。F-5
- 完了条件: §5.3 の受け入れ条件を満たす。文書が参照するテスト名がすべて `crates/http/tests/authorize.rs` にある
- 検証:
  - `grep -rn "#269" docs/security README.md CHANGELOG.md site/src`（何も出ない）
  - `grep -rnE "\b302\b" docs/security docs/design/core`（core の「リダイレクトの状態コード」の本文と、決定の記録の `- 却下した案:` の行だけが出る）
  - `cd site && npm ci && npm run build && npm run check:links`

## 7. 未決事項

なし。
