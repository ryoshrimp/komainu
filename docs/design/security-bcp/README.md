# OAuth 2.0 セキュリティ BCP（RFC 9700 / BCP 240）対応 設計書

- 状態: 実装済み
- 最終更新: 2026-11-29
- 関連: [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700)、[Issue #28](https://github.com/ryoshrimp/komainu/issues/28)（本書はその 5 項目目「RFC 9700」だけを扱う）、[ネイティブアプリ対応 設計書](../native-apps/README.md)、[認可サーバー設計書 §8 ロードマップ](../authorization-server/README.md#8-ロードマップ)

## 1. 概要

RFC 9700 が認可サーバーに求める MUST / SHOULD / MAY を一覧にし、komainu の現状を点検する。点検結果は生きた文書 `docs/security/rfc9700.md`（以下「チェックリスト」）に残し、機能を足すたびに更新する。

点検で見つかった不足のうち、次の 2 点を本 PR で直す。

1. `http` のリダイレクト URI（ループバック）を公開クライアントに限る（§2.6 の MUST）。
2. POST の処理の後のリダイレクトを `302` から `303` にする（§4.12 の MUST NOT 307・SHOULD 303）。

残りの不足は、既存の Issue を参照するか、新しい Issue（#56、#57）に切り出し、チェックリストから番号で参照する。

## 2. 要件

### 2.1 利用者と目的

| 利用者 | 目的 |
|---|---|
| komainu の運用者・導入を検討する人 | komainu が RFC 9700 のどの要件を満たし、どれを満たさないかを一か所で確かめる |
| komainu の開発者 | 次に足すべきセキュリティ機能を Issue で追う。機能を足したらチェックリストを更新する |
| エンドユーザー | 平文の `http` で機密クライアントに認可コードが渡らない。ログインの資格情報がリダイレクト先に再送されない |

### 2.2 スコープ

やること:

- チェックリスト `docs/security/rfc9700.md` の作成（認可サーバーに関わる要件だけ。§4 の章立て）
- 機密クライアントで `http` のリダイレクト URI を登録できなくする（F-1）
- POST の処理の後のリダイレクトを `303 See Other` にする（F-2）
- 不足の Issue への紐付け（既存 Issue の参照と、新規 2 件の作成）（F-3）
- README・CHANGELOG・ロードマップ・getting-started・examples の更新

やらないこと:

- 送信者制約トークン（DPoP / mTLS）、クライアントごとのフレーム埋め込み許可オリジン、パスワード変更時のトークン失効・ログアウト時のトークン失効（#2 で扱う）、固定値の PKCE challenge の検知、§4.11.2 の不足（認証前のエラーリダイレクト。DCR の導入時（またはその前）に直す）。いずれも Issue に紐付けるだけ（F-3）
- audience 制限（§2.3 / §4.10.2）。Issue #28 の RFC 8707 の項目で扱う（チェックリストでは Planned (#28, RFC 8707)）。新しい Issue は作らない
- GET の処理の後のリダイレクト（`GET /authorize`、`GET /authorize/resume`）の変更。`302` のまま（§4.12 は資格情報を含みうる POST だけを対象にしている）
- 既存の DB に保存された機密クライアントの移行。読み込みは従来どおりで、管理者が CLI で直す（§2.5）
- リソースサーバー・クライアントだけに向けた要件（チェックリストでは「対象外」と書く）
- 新しい設定項目

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | `http` のリダイレクト URI はループバック URI かつ公開クライアントに限る | ①機密クライアントの登録・更新で、`redirect_uris` にループバック URI（`http://127.0.0.1/cb`、`http://[::1]:8080/cb`、`http://localhost/cb`、`HTTP://LOCALHOST/cb` など）が 1 つでもあれば `DomainError::ClientInvariant("redirect_uri scheme or host is not allowed")` になる ②公開クライアントのループバック URI は従来どおり登録できる ③ループバック以外の `http` は従来どおりどちらの種別でも同じエラー ④機密クライアントの `https`（`https://127.0.0.1:9000/cb`、`https://localhost:3000/callback` を含む）は従来どおり登録できる ⑤DB に保存済みの、機密クライアント + `http` ループバックのクライアントは従来どおり読み込め（`from_record` は不変条件を検査しない）、`resolve_redirect_uri(Some(http://127.0.0.1:51234/cb))` も従来どおり Ok ⑥`komainu client create --name x --redirect-uri http://127.0.0.1/cb`（`--type` 省略 = 機密）は終了コード 2 で、stderr に `redirect_uri scheme or host is not allowed` が出る ⑦そのような既存クライアントは、`client update` で URI 以外（`--name`、`--scope` など）を変えるときも、URI を直すまで同じエラーになる（`update` がクライアント全体を検査し直すため）。`rotate-secret`・`disable`・`enable` は影響を受けない |
| F-2 | POST の処理の後のリダイレクトは `303`、GET の処理の後は `302` | ①`POST /authorize` が返すリダイレクト（ログイン画面へ、成功時のクライアントへ、リダイレクトできるエラー）は `303` ②`POST /login` の成功時（`/authorize/resume` へ）は `303`。エラーは従来どおり 400 の画面（`login` が返すのはリダイレクトできないエラーだけ） ③`POST /authorize/decision` の承認・拒否（`Ok(location)` の経路）と、セッション切れでログイン画面へ送るリダイレクト（`decide` が返す `LoginRequired` を `authorize_failure` が扱う経路）は `303` ④`GET /authorize` と `GET /authorize/resume` のリダイレクトは `302` のまま ⑤`Location`・`Set-Cookie` は従来と同じ ⑥`307` / `308` はどこでも返さない（`redirect` が `FOUND` / `SEE_OTHER` 以外を受けたら `debug_assert!` で落とす） |
| F-3 | 対応しない不足を Issue に紐付ける | 不足ごとに次の Issue を参照する。新規は #56 と #57 の 2 件で、ラベル `enhancement`、マイルストーンなし、本文で #28 と RFC 9700 の該当節を参照する。(a) 送信者制約トークン（§2.2.1・§4.10.1）: DPoP は #32、mTLS（RFC 8705）は #40 (b) クライアントごとのフレーム埋め込み許可オリジン（§4.16）: #56（新規） (c) パスワード変更時のリフレッシュトークン失効（§4.14.2、MAY）: #2。ログアウト時の失効も #2 で扱う（#2 にコメント済み） (d) 固定値の PKCE challenge の検知（§2.1.1）: #57（新規） (e) §4.11.2 の不足（エラーでリダイレクトする前にユーザーを認証する。現状はログイン前でもリダイレクトする）: #30（DCR の Issue。導入時（またはその前）に直す。Issue にコメントで追記済み）。audience 制限は Planned (#28, RFC 8707)。§4.13 の補足では関連 Issue #3 を参照してよい |
| F-4 | チェックリストがある | `docs/security/rfc9700.md` に §5.1 の形で全項目があり、各項目の状態が「満たす」「不足（Issue 番号）」「#28 で対応予定」「対象外」のどれかで、根拠（コードの場所または設計書）が書いてある。F-1・F-2 の項目は「満たす」 |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 互換性 | F-1 と F-2 は破壊的変更として CHANGELOG `[Unreleased]` の `### Changed` に書き、コミットに `!` を付ける。F-1 の項目には既存クライアントの直し方（`komainu client update <id> --redirect-uri https://...` または公開クライアントとして登録し直す）を書く | レビュー |
| N-2 | 品質ゲート | `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo test --workspace --features pg-tests` が通る | CI と同じコマンド |
| N-3 | ドキュメントと例の整合 | examples と getting-started が F-1 の後も動く（機密クライアントで `http` を使わない） | `cargo build --examples -p komainu`、手順の目視 |

### 2.5 前提と制約

- Rust（ワークスペースの edition・MSRV に従う）。新しい依存は足さない。
- クライアントの不変条件は `Client::check_invariants`（`crates/domain/src/client/client.rs`）にあり、`register` と `update` から呼ばれる。DB からの復元（`from_record`）では呼ばれないので、保存済みのクライアントは F-1 の後も読み込める（F-1 ⑤）。
- ループバック URI の定義は [ネイティブアプリ対応 設計書 §2.3](../native-apps/README.md#23-機能要件) と `RedirectUri::is_loopback` のまま変えない。
- komainu ではクライアント登録は管理者（CLI・ライブラリ API）だけができる。§4.11.2 は Gap (#30) とする。登録が管理者だけなので、当面の危険は小さい。
- GitHub への書き込み（Issue 作成）は、ユーザーの了承済み。`gh` で行う。

## 3. 全体構成

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| Client の不変条件 | 種別とリダイレクト URI のスキームの組み合わせを検証する | `crates/domain/src/client/client.rs` | 本書 §5.2 |
| HTTP のリダイレクト | ハンドラーの HTTP メソッドに応じて `302` / `303` を選ぶ | `crates/http/src/authorize.rs`、`login.rs`、`consent.rs`、`screens.rs` | 本書 §5.3 |
| チェックリスト | RFC 9700 の要件ごとの現状 | `docs/security/rfc9700.md` | 本書 §5.1 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| 303 の選び方 | ハンドラーが自分の HTTP メソッドに応じた状態コードを `ScreenCtx` に入れ、`redirect` がそれを使う | どの応答が POST 起点かがコード上で明示的。`authorize_failure` のように GET・POST の両方から呼ばれる関数でも正しく選べる | レスポンスを書き換えるミドルウェア（POST への `302` を `303` に置き換える）: 見えにくく、意図しない応答まで変わる。POST 起点の呼び出しだけ別関数にする: `start` と `authorize_failure` が GET・POST 共用なので分岐が散らばる |
| チェックリストの置き場所 | 設計書とは別の `docs/security/rfc9700.md` | 機能を足すたびに更新する生きた文書。設計書は今回の変更の記録 | 設計書の一章: 時点の記録になり、更新されなくなる |

### 3.2 主要な流れ

ブラウザでの認可（変更後の状態コード）:

```mermaid
sequenceDiagram
  participant B as ブラウザ
  participant AS as komainu
  participant C as クライアント
  B->>AS: GET /authorize
  AS-->>B: 302 /login?request_id=...
  B->>AS: POST /login（username, password）
  AS-->>B: 303 /authorize/resume?request_id=...
  B->>AS: GET /authorize/resume
  AS-->>B: 200 同意画面（または 302 クライアントへ）
  B->>AS: POST /authorize/decision
  AS-->>B: 303 redirect_uri?code=...&state=...&iss=...
  B->>C: GET redirect_uri?code=...
```

`303` を受けたブラウザは本文を捨てて GET で次へ進むので、ログインの資格情報がクライアントへ再送されない（§4.12）。

## 4. コンポーネント間の契約

外部から見える契約の変更は次の 2 つだけ。

| 契約 | 変更前 | 変更後 |
|---|---|---|
| クライアント登録・更新（CLI `komainu client create/update`、`AdminService`） | 機密クライアントでも `http` ループバックを登録できる | `DomainError::ClientInvariant("redirect_uri scheme or host is not allowed")`。CLI は従来の ClientInvariant と同じ終了コード・表示 |
| POST エンドポイントのリダイレクト（`POST /authorize`、`POST /login`、`POST /authorize/decision`） | `302 Found` | `303 See Other`（`Location` と `Set-Cookie` は同じ） |

## 5. コンポーネント詳細

### 5.1 チェックリスト（`docs/security/rfc9700.md`）

英語で書く（`docs/getting-started.md` と同じく利用者向けの文書のため）。章立て:

1. 冒頭: 対象（RFC 9700 のうち認可サーバーに関わる要件）、点検日、更新のルール（機能を足す・変える PR で該当行を更新する）。
2. 表: RFC 9700 の節ごとに 1 行以上。列は `Section`、`Requirement`（MUST / SHOULD / MAY と要旨）、`Status`、`Notes`（根拠のコードの場所・設計書へのリンク、または Issue 番号）。`Status` は `Met`、`Gap (#n)`、`Planned (#28, RFC 8707)`、`Not applicable` のいずれか。
3. 補足の節: 「§4.11.2 認証前のエラーリダイレクト（MUST を満たさない。クライアント登録が管理者だけなので redirect_uri は信頼できるが、DCR の導入時（またはその前）に #30 で直す）」「§4.13 `X-Forwarded-For` を信用しない（逆プロキシ側で消すのは運用者の責任。関連 Issue #3）」など、表の Notes に収まらない説明。

載せる項目（少なくとも）:

| 節 | 要旨 | 状態 |
|---|---|---|
| §2.1 / §4.1.3 | リダイレクト URI の完全一致（ループバックはポートだけ無視） | Met |
| §2.1 | オープンリダイレクタにならない | Met |
| §2.1.1 / §4.8 | PKCE（全クライアント必須、S256 のみ、ダウングレード対策）、メタデータで `code_challenge_methods_supported` | Met |
| §2.1.1 | 固定値の PKCE challenge の検知 | Gap (#57) |
| §2.1.2 | Implicit（クライアント向けの SHOULD NOT。サーバーは提供しない） | Met |
| §2.4 | ROPC を提供しない（MUST NOT） | Met |
| §2.2.1 / §4.10.1 | 送信者制約トークン | Gap (#32 DPoP、#40 mTLS) |
| §2.2.2 / §4.14 | 公開クライアントのリフレッシュトークンのローテーション・再利用時の系列失効、スコープは grant の部分集合 | Met |
| §4.14.2 | 非アクティブでの失効（使うたびに 30 日延長） | Met |
| §4.14.2 | パスワード変更時の失効（MAY） | Gap (#2) |
| §4.14.2 | ログアウト時の失効（MAY） | Gap (#2)（ログアウト時の失効も #2 で扱う。#2 にコメント済み） |
| §2.3 / §4.10.2 | audience 制限 | Planned (#28, RFC 8707) |
| §2.5 | クライアント認証の強制（SHOULD）、非対称鍵の認証（RECOMMENDED、`private_key_jwt`） | Met |
| §2.6 | `http` は公開（ネイティブ）クライアントのループバックだけ | Met（F-1） |
| §2.6 | 認可サーバーメタデータ（RFC 8414）の公開 | Met |
| §2.6 | 認可エンドポイントで CORS を出さない | Met（CORS はメタデータと JWKS だけ） |
| §4.14.2 | リフレッシュトークンを出すかのリスク判断 | Met（クライアントごとの `grant_types`） |
| §4.17 | ブラウザ内通信（postMessage など） | Not applicable |
| §4.2.4 / §4.3.1 / §4.5 | 認可コードの一回限りの使用と、再利用でトークンを失効 | Met |
| RFC 6749 §4.1.3 | token エンドポイントでの `redirect_uri` の照合（RFC 6749 由来） | Met |
| §4.2 | Referrer-Policy、認可応答後に code を含むページを返さない | Met |
| §4.4 | mix-up 対策（RFC 9207 `iss`） | Met |
| §4.7.1 | PKCE のサポートを検知できる（メタデータ）。ログイン・同意フォームの CSRF トークン | Met |
| §4.11.2 | エラーでリダイレクトする前にユーザーを認証する（MUST） | Gap (#30)（現状はログイン前でも未知の scope などをリダイレクトする） |
| §4.11.2 の補足 | 上の Gap は #30（動的クライアント登録）で解消した。[docs/security/rfc9700.md](../../security/rfc9700.md) を参照 | 解消済み |
| §4.12 | POST 後のリダイレクトは 303、307 を使わない | Met（F-2） |
| §4.13 | 逆プロキシが外からの `X-Forwarded-*` を消す（運用者の要件。komainu は XFF を使わない） | Not applicable |
| §4.16 | クリックジャッキング対策（`X-Frame-Options`、CSP `frame-ancestors`） | Met |
| §4.16 | 埋め込みを許すオリジンの設定（SHOULD） | Gap (#56) |
| §4.3 / §4.9 / §4.10 などリソースサーバー・クライアント向け | — | Not applicable |

根拠は実装時に該当コード・設計書を確かめて書く。状態が上の表と食い違う場合は、コードを正としてこの設計書の判断者（ユーザー）に報告する。

### 5.2 Client の不変条件（`crates/domain/src/client/client.rs`）

`check_invariants` のリダイレクト URI の検査を次に変える。

```rust
match uri.scheme() {
    "https" => {}
    "http" if uri.is_loopback() && self.client_type == ClientType::Public => {}
    "http" => return Err(violation("redirect_uri scheme or host is not allowed")),
    // 以下は従来どおり
}
```

- 根拠のコメントに RFC 9700 §2.6 を書く。
- 単体テスト: `redirect_uri_scheme_rules` を、機密クライアントの `http` ループバックは不可、公開クライアントは可に書き換える。ループバックのポート無視・重複・別表記のテスト（`loopback_client`、`loopback_duplicates_differing_only_by_port_are_rejected`、`non_loopback_http_spellings_are_rejected` など）で機密クライアントを使っているものは、検査したい内容が変わらないように公開クライアントに替える（機密クライアントでの拒否は 1 つのテストで確かめれば足りる）。
- `update` でも拒否されること（機密クライアントを `http` ループバックに更新しようとすると不可）と、`from_record` からの復元では拒否されず `resolve_redirect_uri` が従来どおり動くことのテストを足す。

### 5.3 HTTP のリダイレクト（`crates/http`）

- `authorize::redirect(location)` を `redirect(status: StatusCode, location: &str) -> Response` にし、`status` で `302` / `303` を返す。
- `redirect` は `status` が `FOUND` / `SEE_OTHER` 以外なら `debug_assert!` で落とす（F-2 ⑥）。
- `ScreenCtx` に `pub redirect_status: StatusCode` を足す。組み立てる 6 か所（`authorize.rs` の `start`・`resume`、`login.rs` の 3 か所（`logout` を含む）、`consent.rs`）すべてで、そのハンドラーのメソッドに合わせて入れる: POST（`authorize_post` 経由の `start`、`login_post`、`logout`、`decision`）は `StatusCode::SEE_OTHER`、GET（`authorize_get` 経由の `start`、`resume`、ログイン画面の GET）は `StatusCode::FOUND`。`logout` はリダイレクトしないが、値は POST に合わせる。
- `start` は引数 `redirect_status: StatusCode` を足し（`start(state, ctx, headers, pairs, redirect_status)`）、`authorize_get` は `FOUND`、`authorize_post` は `SEE_OTHER` を渡す。`authorize_failure`・`outcome_response` の中のリダイレクトは `screens.redirect_status` を使う。`login_post` の成功時と `decision` の成功時も同様。
- `redirect` のドキュメントコメントに「POST の後は 303（RFC 9700 §4.12）」と書く。
- 結合テスト（`crates/http/tests/authorize.rs`、`crates/komainu/tests/builder.rs`、`crates/server/tests/e2e_scenario.rs`）の `StatusCode::FOUND` の期待値のうち POST 起点のものを `SEE_OTHER` に変える。F-2 の受け入れ条件 ①〜④ を確かめるテストが無い組み合わせ（`POST /authorize` の 303、拒否時の 303、`decision` でセッション切れのときログイン画面へ送る 303、`GET /authorize` と `GET /authorize/resume` の 302）は足す。
- 現行の仕様を書いた文書とコメントも合わせる: `docs/design/authorization-server/http.md`（POST の後を `302` と書いている箇所）、`crates/application/src/authorization/mod.rs:50` 付近のドキュメントコメント（`302 to this absolute URI`）。

### 5.4 ドキュメント・例

- `crates/komainu/examples/minimal.rs`・`custom_screens.rs`: 機密クライアントのリダイレクト URI を `https://127.0.0.1:9000/cb` にする（表示する URL の中のエンコード済み `redirect_uri=http%3A%2F%2F...` も `https%3A%2F%2F...` に合わせる）。待ち受けは不要で、ブラウザのアドレスバーから `code` を拾う。
- `docs/getting-started.md`: 機密クライアント `web` の例を `https://localhost:3000/callback` にし、以降の手順の URL（エンコード済みの `redirect_uri` を含む）を合わせる。「機密クライアントでは `http` は使えない（RFC 9700 §2.6）。ローカルで試すときも `https` の URI を登録し、ブラウザのアドレスバーから `code` を拾う」と一文足す。ループバック（ネイティブアプリ）の節に「公開クライアントだけ」と明記する。
- `README.md`: ループバックの箇条に「公開クライアントだけ」を足し、セキュリティの節（なければ機能一覧の末尾）からチェックリストへリンクする。
- `CHANGELOG.md` `[Unreleased]`: `### Changed` に F-1（直し方を含む）と F-2、`### Added` にチェックリスト。
- `docs/design/authorization-server/README.md` §8: ネイティブアプリの行の後に `| 済 | OAuth 2.0 セキュリティ BCP（RFC 9700）の点検と対応。[設計書](../security-bcp/README.md)、[チェックリスト](../../security/rfc9700.md) | 次のリリースで実装済み（Unreleased） |` を足す。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T3
  T2 --> T3
```

### T1. 機密クライアントで http のリダイレクト URI を拒否する

- 依存: なし
- 対象: `crates/domain/src/client/client.rs`、`crates/komainu/examples/minimal.rs`、`crates/komainu/examples/custom_screens.rs`、`docs/getting-started.md`、`README.md`、`CHANGELOG.md`（F-1 の Changed。⑦ の副作用と直し方を含む）、`docs/design/authorization-server/domain.md`（不変条件 7）、F-1 の影響を受けるその他のテスト
- 内容: §5.2、§5.4 の examples・getting-started・README（ループバックの箇条）・CHANGELOG。F-1、N-1、N-3
- 完了条件: F-1 の受け入れ条件 ①〜⑤・⑦ を確かめる単体テストが通る。⑥ は CLI の結合テスト（`crates/server/tests/cli.rs`）で確かめる。examples がビルドできる
- 検証: `cargo test -p komainu-domain`、`cargo build --examples -p komainu`、N-2 のコマンド

### T2. POST の後のリダイレクトを 303 にする

- 依存: なし
- 対象: `crates/http/src/authorize.rs`、`crates/http/src/login.rs`、`crates/http/src/consent.rs`、`crates/http/src/screens.rs`、`crates/http/tests/authorize.rs`、`crates/komainu/tests/builder.rs`、`crates/server/tests/e2e_scenario.rs`、`crates/application/src/authorization/mod.rs`（コメント）、`docs/design/authorization-server/http.md`、`CHANGELOG.md`（F-2 の Changed）
- 内容: §5.3。F-2、N-1
- 完了条件: F-2 の受け入れ条件 ①〜⑥ を確かめるテストが通る
- 検証: `cargo test -p komainu-http`、N-2 のコマンド

### T3. Issue の紐付けとチェックリスト

- 依存: T1、T2
- 対象: `docs/security/rfc9700.md`、`README.md`（チェックリストへのリンク）、`CHANGELOG.md`（Added）、`docs/design/authorization-server/README.md`
- 内容: F-3、F-4、§5.1、§5.4 のロードマップと README のリンク
- 完了条件: F-3 の Issue（既存 #2・#30・#32・#40・#28、新規 #56・#57）がチェックリストから参照され、チェックリストが F-4 を満たしている。ロードマップに行がある
- 検証: `gh issue view` で各 Issue 番号の実在を確かめる、チェックリストのリンク（相対リンクと Issue 番号）の目視、`cargo test --workspace --features pg-tests`（ドキュメントだけの変更でも念のため）

## 7. 未決事項

なし。
