# 画面の埋め込み許可と PKCE challenge の再利用検知 設計書

- 状態: レビュー済み
- 最終更新: 2026-11-30
- 関連: [Issue #56](https://github.com/ryoshrimp/komainu/issues/56)（RFC 9700 §4.16）、[Issue #57](https://github.com/ryoshrimp/komainu/issues/57)（RFC 9700 §2.1.1）、[RFC 9700 チェックリスト](../../security/rfc9700.md)、[RFC 9700 設計書](../security-bcp/README.md)、[PKCE 設計書](../pkce/README.md)、[ブラウザーアプリ設計書](../browser-based-apps/README.md)（`allowed_origins` の前例）

## 1. 概要

RFC 9700 の点検（#28）で見つかった 2 つの不足を埋める。

1. **埋め込み許可（#56、§4.16 SHOULD）**: 管理者がクライアントごとに、ログイン画面と同意画面をフレームに埋め込んでよいオリジン（`frame_ancestors`、最大 10 件）を設定できるようにする。設定のあるクライアントの画面では `X-Frame-Options` を付けず、CSP の `frame-ancestors` をそのオリジンの一覧にする。それ以外は従来どおり `DENY` / `'none'`。
2. **PKCE challenge の再利用検知（#57、§2.1.1）**: 認可リクエストを受け付けるとき、同じクライアントで同じ `code_challenge` の認可コードがすでに発行されていれば、`invalid_request`（`code_challenge was already used`）で拒否し、監査イベント `authorization.pkce_challenge_reused` を記録する。判定には既存の `authorization_codes` 表を使う。

## 2. 要件

### 2.1 利用者と目的

| 利用者 | 目的 |
| --- | --- |
| 運用者（管理者） | 自社の同一サイトのアプリ（例: `https://app.example.com` から `https://auth.example.com` を埋め込む）に、ログイン・同意画面を iframe で表示させる。CLI で設定する |
| komainu を組み込む開発者 | 同じ設定を `AdminService`（`RegisterClient` / `ClientUpdate` の値）で行う。HTTP の管理エンドポイントはなく、作らない |
| 運用者・監査担当 | 固定の `code_challenge` を使い回す実装不良のクライアントを、拒否と監査ログで見つける |
| クライアント | 取引ごとに新しい `code_verifier` を作っていれば、何も変わらない |

### 2.2 スコープ

やること:

- domain: `Client` に `frame_ancestors: Vec<Origin>` を足す（`NewClient`、`ClientUpdate`、`ClientRecord`、アクセサー、不変条件）
- PostgreSQL: マイグレーション 0014（`authorization_codes (client_id, code_challenge)` の索引）、0015（`clients.frame_ancestors` 列）
- testkit: インメモリストアと適合テスト（2 ケース追加）
- application: `AuthorizationCodeRepository::exists_with_challenge`、`start` での再利用検知、`AuditKind::AuthorizationPkceChallengeReused`、`RegisterClient` / `ClientView` の `frame_ancestors`、`LoginFormView` / `ConsentPrompt` の `frame_ancestors`
- http: ログイン画面と同意画面の応答に、クライアントの `frame_ancestors` を反映するセキュリティヘッダー
- server: CLI `client create` / `update` の `--frame-ancestor`、`update` の `--clear-frame-ancestors`、`client show` / `list` の表示
- 既存テストの PKCE の値を、認可リクエストごとに別の値にする（再利用検知で落ちるため）
- ドキュメント: `docs/security/rfc9700.md`、README、getting-started、CHANGELOG

やらないこと:

- 動的登録（RFC 7591 / 7592）と Client ID Metadata Document のクライアントへの `frame_ancestors`。RFC 9700 §4.16 は「管理者が設定する」としているため。登録要求のメタデータにも足さない
- `frame_ancestors` のオリジンが AS と同一サイトかの検査（Public Suffix List が要る）。クロスサイトでは動かないことを文書に書くだけにする（§5.3）
- エラー画面、ログアウト後の画面、エラーのリダイレクト確認画面への埋め込み許可。エラー画面とログアウト後の画面はクライアントを特定できない場合があり、確認画面は動的・CIMD のクライアントにしか出ず、それらは `frame_ancestors` を持てないため
- `'self'` やワイルドカード（`https://*.example.com`）の指定。`Origin` 型で表せる完全なオリジンだけを受け付ける
- PKCE 再利用の警告だけのモードや、検知の on/off 設定
- 再利用検知のための専用の表と独自の保持期間。判定できる期間は認可コードが消えるまで（§3.2.1）
- 同じ `code_challenge` の認可リクエストが、コード発行前に同時に複数あるときの検知（§3.2.1）
- メトリクスの追加。`komainu_authorization_requests_total` の `result` は応答の形（`redirect_error` など）を表すラベルなので、理由別の値は足さない。監査イベントで数える
- 過去の設計書（PKCE 設計書など）の書き換え

### 2.3 機能要件

#### PKCE challenge の再利用検知（#57）

以下の「コードが発行済み」は、`authorization_codes` に同じ `client_id` と `code_challenge` の行があること（状態 `issued` / `redeemed`、期限切れでも未削除なら含む）を指す。

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| R-1 | 発行済みの challenge を拒否する | 管理者が登録したクライアント A で challenge `C` の認可コードを発行した後、ログインセッションのあるユーザーが A・`C`・`state=xyz` で `/authorize` を呼ぶと、`redirect_uri?error=invalid_request&error_description=code_challenge+was+already+used&state=xyz&iss=...` へのリダイレクトになる。新しい認可リクエストは作られない |
| R-2 | ログイン前は既存の遅延リダイレクトに乗る | R-1 と同じ要求をセッションなしで送ると、ログイン画面へのリダイレクトになり、ログイン後に R-1 と同じエラーがクライアントへリダイレクトされる（RFC 9700 §4.11.2 の既存の扱い） |
| R-2b | 動的・CIMD のクライアント | ログインセッションのあるユーザーが、動的登録または CIMD のクライアントで R-1 と同じ要求を送ると、既存の `reject` の動きどおりエラーのリダイレクト確認画面になり、確認後に R-1 と同じエラーがリダイレクトされる。監査イベントは `/authorize` を受けた時点の 1 件 |
| R-3 | コード発行前の再送は許す | ログインセッションのない状態で、同じ A・`C` の認可リクエストを 2 回送ると、2 回ともログイン画面へ進む（従来どおり受け付けられる）。その後、両方の認可リクエストでコードを発行できる（受付後の再検査はしない） |
| R-4 | 判定はクライアントごと | クライアント A で `C` のコードを発行した後でも、クライアント B が `C` を送ると受け付けられる |
| R-5 | 監査イベントを記録する | R-1・R-2・R-2b の拒否のたびに、`kind=authorization.pkce_challenge_reused`、`outcome=failure`、`actor=client`、`client_id=A` のイベントが 1 件記録される（R-2 では `/authorize` を受けた時点で記録し、ログイン後のリダイレクトでは増えない）。details は空で、challenge の値を含まない |
| R-6 | 検査の順序 | 再利用の検査は既存の検査（`response_type`、`state`、`scope`、`resource`、`code_challenge` の有無・方式・形式）がすべて通った後に行う。たとえば `scope` が不正で challenge も再利用なら、エラーは `invalid_scope` で、監査イベントは記録しない |
| R-7 | 期限切れで消えたコードは数えない | コードがメンテナンス（`purge_expired`）で削除された後は、同じ challenge を再び受け付ける |

#### 画面の埋め込み許可（#56）

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 管理者のクライアントに埋め込み許可オリジンを設定できる | `RegisterClient.frame_ancestors` / `ClientUpdate.frame_ancestors` で、機密・公開どちらのクライアントにも 0〜10 件の `Origin` を設定でき、`ClientView.frame_ancestors` で読める。`ClientUpdate.frame_ancestors = Some(vec![])` で空になり、`None` なら変わらない |
| F-2 | 件数と重複を検査する | 11 件、または同じオリジンを 2 回含むと `DomainError::ClientInvariant`（`AdminService` では既存の不変条件違反と同じエラー）になり、保存されない |
| F-3 | 管理者が登録したクライアントだけが持てる | `ClientOrigin::Dynamic` / `MetadataDocument` のクライアントに空でない `frame_ancestors` を設定しようとすると `DomainError::ClientInvariant("frame_ancestors are only allowed for clients registered by an administrator")` になる |
| F-4 | ログイン画面で反映する | `frame_ancestors = [https://app.example, https://b.example]` のクライアントの認可リクエストで `GET /login?...` を開くと、応答に `X-Frame-Options` がなく、`Content-Security-Policy` が `default-src 'none'; style-src 'unsafe-inline'; frame-ancestors https://app.example https://b.example` になる。ログイン失敗で再表示されたログイン画面（`POST /login` の 200 応答）も同じ |
| F-5 | 同意画面で反映する | 同じクライアントで同意画面（`/authorize` または `/authorize/resume` の 200 応答）を表示すると、F-4 と同じヘッダーになる |
| F-6 | 独自の CSP と組み合わせる | `HttpConfig` に `ContentSecurityPolicy::custom("default-src 'self'")` を設定したとき、F-4 の画面の CSP は `default-src 'self'; frame-ancestors https://app.example https://b.example` になる |
| F-7 | 設定がなければ従来どおり | `frame_ancestors` が空のクライアントのログイン・同意画面、および不明なクライアントのエラー画面、ログアウト後の画面、エラーのリダイレクト確認画面は、従来どおり `X-Frame-Options: DENY` と `frame-ancestors 'none'` を返す |
| F-8 | CLI で設定できる | `komainu client create ... --frame-ancestor https://app.example --frame-ancestor https://b.example` で作成でき、`client show` のテキスト出力に `frame_ancestors: https://app.example https://b.example`（既存の項目と同じスペース区切り）（空なら既存の項目と同じ空表記）、JSON 出力に `"frame_ancestors": ["https://app.example", "https://b.example"]` が出る。`client update --frame-ancestor X` で置き換え、`--clear-frame-ancestors` で空にできる。両方を同時に指定すると clap のエラーになる |
| F-9 | 保存できる | PostgreSQL とインメモリのどちらでも、`frame_ancestors` を保存・更新・読み出しでき、順序が保たれる |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 性能 | 再利用の判定は 1 回の索引検索（`authorization_codes (client_id, code_challenge)`）で済む | マイグレーション 0014 の索引と `EXPLAIN` を目視 |
| N-2 | 秘密の扱い | 監査イベント、ログ、エラー説明文に `code_challenge` と `code_verifier` の値を含めない | R-5 のテストで details が空であることを確かめる |
| N-3 | 互換性 | 既存の全テストが、PKCE の値を取引ごとに変えたうえで通る。`frame_ancestors` 列の既存行は空配列になる | `cargo test --workspace --features pg-tests`（Docker が必要） |

### 2.5 前提と制約

- Rust（`rust-toolchain.toml` の版）、ワークスペースの既存クレート構成と規約（エラー型、`BoxFuture` のリポジトリ、`#[non_exhaustive]` の扱い、英語の rustdoc）に従う
- ログインセッションと CSRF の Cookie は `SameSite=Lax`（`crates/http/src/cookies.rs`）。クロスサイトの iframe ではこれらが送られないので、埋め込んだ画面は同一サイトの親からでないと動かない。この制約は変えない
- 認可コードは `expires_at`（既定 60 秒）+ `purge_grace`（既定 24 時間）で削除される（`MaintenanceService::purge_expired`）
- コミットは Conventional Commits、本文に `Refs #56` / `Refs #57`

## 3. 全体構成

| コンポーネント | 責務 | 配置 | 詳細 |
|---|---|---|---|
| domain `Client` | `frame_ancestors` の保持と不変条件 | `crates/domain/src/client/client.rs` | §5.1 |
| application 認可 | 再利用の判定、監査、`LoginFormView` / `ConsentPrompt` への `frame_ancestors` の受け渡し | `crates/application/src/authorization/mod.rs`、`audit.rs`、`port/repository.rs` | §5.2 |
| application 管理 | `RegisterClient` / `ClientView` | `crates/application/src/admin/mod.rs` | §5.1 |
| ストア | 索引・列・問い合わせ | `crates/adapter-postgres`、`crates/testkit/src/store.rs` | §5.4 |
| http | 画面ごとのヘッダーの決定 | `crates/http/src/security_headers.rs`、`csp.rs`、`screens.rs`、`login.rs`、`authorize.rs` | §5.3 |
| CLI | オプションと表示 | `crates/server/src/cli/client.rs`、`output.rs` | §5.5 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| 再利用の記録 | 既存の `authorization_codes` を索引付きで引く | 新しい表・保持期間の設定・掃除が要らない。期間はコードの保持期間（既定約 24 時間）で、固定値を使うクライアントは通常この間に繰り返す | 専用表（challenge のハッシュと独自の保持期間）。期間を延ばせるが、表・設定・掃除が増える |
| 判定の基準 | 「コードが発行済み」の challenge | 同じ認可 URL の再読み込み（コード発行前）を誤って拒否しない | 「認可リクエストが存在する」challenge。再読み込みで拒否してしまう |
| 埋め込み許可のヘッダー | CSP `frame-ancestors` だけ。`X-Frame-Options` は外す | `X-Frame-Options` は複数オリジンを表せない（`ALLOW-FROM` は廃止） | 先頭のオリジンだけ `ALLOW-FROM`。現行ブラウザーが無視する |
| 画面とクライアントの受け渡し | ハンドラーが応答の extensions に `FrameAncestors` を入れ、ミドルウェアが読む | ヘッダーの付与をミドルウェアに集めたまま、クライアントごとの値を渡せる。独自の `ScreenRenderer` にも自動で効く | ハンドラーで直接ヘッダーを付ける。ミドルウェアと二重管理になる |

### 3.2 主要な流れ

#### 3.2.1 再利用検知

1. `AuthorizationService::start` が既存の検査 1〜10 を行う（変更なし）
2. 10 の後（新しい手順 10b）: `uow.authorization_codes().exists_with_challenge(&client_id, &challenge)` を呼ぶ
3. `true` なら、`authorization.pkce_challenge_reused` の監査イベントを `uow` に追加し、`Rejection { code: InvalidRequest, description: "code_challenge was already used" }` で既存の `reject` を呼ぶ。`reject` は、ログインセッションがあり検証済みのクライアントなら即時のリダイレクト、そうでなければ遅延エラーを作ってログインまたは確認画面へ進める（既存の動き）
4. `false` なら従来どおり手順 11 以降へ

`reject` の即時リダイレクトの経路は今は `uow` をコミットしない。監査イベントを残すため、この経路でも `uow.commit()` してから `Err(redirect_error(..))` を返すように変える（書き込みがなければコミットしても影響はない）。

判定は認可リクエストの受付時だけに行う。コード発行時（同意の承認時など）には再検査しないので、同じ challenge の認可リクエストが 2 つ並行して進むと、両方でコードが出ることがある（R-3）。固定値を使うクライアントは、いずれ次の受付で拒否される。

#### 3.2.2 埋め込み許可

```mermaid
sequenceDiagram
  participant B as ブラウザー（iframe）
  participant H as http ハンドラー
  participant A as application
  participant M as security_headers ミドルウェア
  B->>H: GET /login?request=...
  H->>A: login_form(request_id)
  A-->>H: LoginFormView { frame_ancestors, .. }
  H->>H: render → 応答 extensions に FrameAncestors(list)
  H-->>M: 応答
  M->>M: HTML かつ list が空でない → X-Frame-Options なし、CSP の frame-ancestors を list に
  M-->>B: 応答
```

同意画面（`outcome_response` の `ConsentRequired`）も同じ。

## 4. コンポーネント間の契約

### 4.1 domain（公開 API の追加・変更）

```rust
// crates/domain/src/client/client.rs
pub struct NewClient {
    // 既存の項目 …
    /// Origins that may frame the login and consent screens (RFC 9700 §4.16).
    pub frame_ancestors: Vec<Origin>,
}

pub struct ClientUpdate {
    // 既存の項目 …
    /// `Some` replaces the origins that may frame the screens.
    pub frame_ancestors: Option<Vec<Origin>>,
}

pub struct ClientRecord {
    // 既存の項目 …
    pub frame_ancestors: Vec<Origin>,
}

impl Client {
    /// Origins that may frame the login and consent screens. Empty: no framing.
    pub fn frame_ancestors(&self) -> &[Origin];
}
```

項目の位置は各構造体で `allowed_origins` の直後にする。`register_with`、`replace_registration`、`refresh_metadata_document`、`update`、`to_record`、`from_record` で他の項目と同じように受け渡す。`replace_registration`（RFC 7592）は `new.frame_ancestors` をそのまま使う（動的クライアントなので空でなければ F-3 の違反になる）。

### 4.2 application（公開 API の追加・変更）

```rust
// crates/application/src/port/repository.rs
pub trait AuthorizationCodeRepository: Send {
    // 既存のメソッド …
    /// Whether a code of `client_id` with `challenge` exists, in any status and including
    /// expired rows that are not purged yet (RFC 9700 §2.1.1).
    fn exists_with_challenge(
        &mut self,
        client_id: &ClientId,
        challenge: &CodeChallenge,
    ) -> BoxFuture<'_, Result<bool, StoreError>>;
}

// crates/application/src/audit.rs
pub enum AuditKind {
    // 既存の値 …（AuthorizationCodeReplayDetected の直後に置く）
    /// An authorization request reused the `code_challenge` of an issued code.
    AuthorizationPkceChallengeReused, // as_str: "authorization.pkce_challenge_reused"
}

// crates/application/src/admin/mod.rs
pub struct RegisterClient { /* 既存 …, allowed_origins の直後に */ pub frame_ancestors: Vec<Origin>, }
pub struct ClientView     { /* 既存 …, allowed_origins の直後に */ pub frame_ancestors: Vec<Origin>, }

// crates/application/src/authorization/mod.rs
pub struct ConsentPrompt { /* 既存 … */
    /// Origins that may frame this screen; see `Client::frame_ancestors`.
    pub frame_ancestors: Vec<Origin>,
}
pub struct LoginFormView { /* 既存 … */
    /// Origins that may frame this screen; see `Client::frame_ancestors`.
    pub frame_ancestors: Vec<Origin>,
}
```

`ErrorRedirectPrompt` には足さない（§2.2 やらないこと）。`registration/validate.rs` と `client_metadata/document.rs` の `NewClient` は `frame_ancestors: Vec::new()` にする。

### 4.3 PostgreSQL

```sql
-- crates/adapter-postgres/migrations/0014_authorization_codes_challenge_index.sql
-- Serves AuthorizationCodeRepository::exists_with_challenge (RFC 9700 §2.1.1).
CREATE INDEX authorization_codes_client_challenge_idx
    ON authorization_codes (client_id, code_challenge);

-- crates/adapter-postgres/migrations/0015_client_frame_ancestors.sql
ALTER TABLE clients ADD COLUMN frame_ancestors text[] NOT NULL DEFAULT '{}';
```

`crates/adapter-postgres/src/lib.rs` のマイグレーション一覧に、既存と同じ形（`Migration::new(14, "authorization_codes_challenge_index", ...)`、`Migration::new(15, "client_frame_ancestors", ...)`）で足す。`clients` の読み出しは `allowed_origins` と同じく `Origin::try_new` で検証し、失敗は `"clients.frame_ancestors"` を名前にした既存のデータ不正エラーにする。

### 4.4 HTTP の応答ヘッダー

HTML 応答（`Content-Type` が `text/html` で始まる）に付けるヘッダーは次のとおり。`Cache-Control`、`Referrer-Policy`、`X-Content-Type-Options` は変えない。

| 画面 | クライアントの `frame_ancestors` | `X-Frame-Options` | `Content-Security-Policy` |
|---|---|---|---|
| ログイン画面、同意画面 | 空でない `[o1, …, on]` | 付けない | 設定の CSP の末尾の `frame-ancestors 'none'` を `frame-ancestors o1 … on`（空白区切り、設定順）に置き換えたもの |
| ログイン画面、同意画面 | 空 | `DENY` | 設定の CSP（従来どおり） |
| それ以外の HTML（エラー、ログアウト後、エラーのリダイレクト確認） | — | `DENY` | 設定の CSP（従来どおり） |

### 4.5 CLI

| コマンド | 追加するオプション | 意味 |
|---|---|---|
| `komainu client create` | `--frame-ancestor <ORIGIN>`（複数可） | 埋め込みを許すオリジン |
| `komainu client update` | `--frame-ancestor <ORIGIN>`（複数可、`--clear-frame-ancestors` と排他） | 一覧を置き換える |
| `komainu client update` | `--clear-frame-ancestors` | 一覧を空にする |

ヘルプの説明（doc コメント）: `--frame-ancestor`: "Origin that may show the login and consent screens in a frame (repeatable). Framing works only from the same site as the server, and it weakens clickjacking protection; see docs/security/rfc9700.md."

不正なオリジンは `allowed_origins` と同じ扱い（`origins(&args.frame_ancestors)?` で検証し、既存の CLI エラーで終了する）。出力は `allowed_origins` の直後に `frame_ancestors` を置く。`client show` はテキスト・JSON とも、`client list` は JSON（`ClientJson` を共有）だけに出し、`list` のタブ区切りのテキスト出力は変えない。

## 5. コンポーネント詳細

### 5.1 domain と管理

不変条件（`Client::check_invariants`、`allowed_origins` の検査の直後）。メッセージは次の文字列で `DomainError::ClientInvariant` を返す。

| 条件 | メッセージ |
|---|---|
| `origin != ClientOrigin::Admin` かつ `frame_ancestors` が空でない | `frame_ancestors are only allowed for clients registered by an administrator` |
| 11 件以上 | `frame_ancestors must contain at most 10 entries` |
| 重複がある（`Origin::as_str` で比較） | `frame_ancestors must not contain duplicates` |

`AdminService::register_client` は `RegisterClient.frame_ancestors` を `NewClient` に渡し、`ClientView::of` は `client.frame_ancestors().to_vec()` を入れる。`update_client` は `ClientUpdate` をそのまま domain に渡すので追加の処理はない。`client.updated` の監査イベントの details は変えない。

### 5.2 application 認可

- `start`: §3.2.1 の手順 10b を足す。監査イベントは `audit_event(deps, ctx, AuditKind::AuthorizationPkceChallengeReused, AuditOutcome::Failure, AuditActor::Client).client(client.id())`（`client_id` は手順 11 で move されるため、検証済みの `client` から取る） を `uow.audit_log().append(&event)` で追加する
- `reject`: 即時リダイレクトの経路で `uow.commit().await?` を呼んでから `Err(redirect_error(..))` を返す
- `login_form`: `LoginFormView.frame_ancestors = client.frame_ancestors().to_vec()`（保留中の要求でも遅延エラーでも、そのクライアントの値）
- `ConsentPrompt` を作る箇所: `frame_ancestors = client.frame_ancestors().to_vec()`

### 5.3 http

```rust
// crates/http/src/security_headers.rs
/// Response extension set by the login and consent handlers: the origins that may frame
/// the screen. Absent or empty: `X-Frame-Options: DENY` and `frame-ancestors 'none'`.
#[derive(Debug, Clone)]
pub(crate) struct FrameAncestors(pub(crate) Vec<Origin>);

// crates/http/src/csp.rs
impl ContentSecurityPolicy {
    /// The header value with `frame-ancestors 'none'` replaced by `origins`
    /// (space-separated). Returns `as_str()` unchanged when `origins` is empty.
    pub(crate) fn with_frame_ancestors(&self, origins: &[Origin]) -> String;
}

// crates/http/src/screens.rs
impl ScreenCtx<'_> {
    /// Like `render`, and attaches `FrameAncestors(frame_ancestors.to_vec())` to a
    /// successful response when `frame_ancestors` is not empty.
    pub(crate) fn render_framed(
        &self,
        status: StatusCode,
        frame_ancestors: &[Origin],
        f: impl FnOnce(&dyn ScreenRenderer) -> Result<String, RenderError>,
    ) -> Response;
}
```

- `login_screen`（`crates/http/src/login.rs`）は `render` の代わりに `render_framed(StatusCode::OK, &view.frame_ancestors, ..)` を使う
- `outcome_response` の `ConsentRequired`（`crates/http/src/authorize.rs`）は `render_framed(StatusCode::OK, &prompt.frame_ancestors, ..)` を使う
- `add_security_headers` は、HTML の応答で `response.extensions().get::<FrameAncestors>()` が空でない一覧なら `X-Frame-Options` を付けず、CSP を `config.content_security_policy().with_frame_ancestors(list)` にする。描画に失敗した応答（`internal_error()`）には extension が付かないので従来どおり
- `ContentSecurityPolicy` の rustdoc（「常に `frame-ancestors 'none'` で終わり、変えられない」）を「クライアントの `frame_ancestors` があるログイン・同意画面ではその一覧に置き換わる」に直す。`custom` が `frame-ancestors` を拒否するのは変えない
- `ContentSecurityPolicy` の値は `strict()` でも `custom()` でも `frame-ancestors 'none'` で終わることが保証されているので、置き換えは末尾の `'none'` を差し替えるだけでよい。`Origin` の文字列はヘッダー値として安全（空白・制御文字を含まない）

埋め込みの残りの危険（`docs/security/rfc9700.md` の Notes に書く内容）:

- 許したオリジンのページは、透明な iframe を重ねるクリックジャッキングができる。許すのは管理者が信頼するオリジンだけにする
- `X-Frame-Options` を外すので、CSP level 2 に対応しないブラウザーでは、どのオリジンからでも埋め込めてしまう
- Cookie が `SameSite=Lax` なので、AS とサイトが違う親（クロスサイト）からの埋め込みではログインセッションと CSRF の Cookie が送られず、ログインも同意も失敗する。動くのは同一サイト（例: `app.example.com` と `auth.example.com`）の親だけ

### 5.4 ストア

- PostgreSQL `exists_with_challenge`: `SELECT EXISTS (SELECT 1 FROM authorization_codes WHERE client_id = $1 AND code_challenge = $2)`
- インメモリ（`crates/testkit/src/store.rs`）: 作業中の状態（`working.authorization_codes`）の値を走査し、`client_id` と `pkce.challenge()` が一致するものがあれば `true`。同じ作業単位で `insert` したコードも見える（PostgreSQL のトランザクション内と同じ）
- 適合テスト（`crates/testkit/src/conformance/cases.rs`）に 2 ケースを足し、`CASES` の配列長と `crates/testkit/tests/in_memory_conformance.rs` の名前一覧を更新する。T1 で 33 件（テスト名 `thirty_three_cases_with_the_documented_names`）、T3 で 34 件（`thirty_four_cases_with_the_documented_names`）にする（T3 は T1 の後に行う）
  - `authorization_code_exists_with_challenge`: 前準備としてクライアントを 2 つ（A・B）と、A の Grant を入れる（Postgres の CHECK により `redeemed` のコードには `grant_id` が要る）。コードを入れる前は `false`、A のコードを入れてコミットした後は A・同じ challenge で `true`、B や別の challenge では `false`、Grant を結んで `redeemed` に更新した後も `true`、コードの `expires_at` 以降の cutoff で `purge_expired` した後は `false`。手順は既存の認可コードの適合ケースと `fixtures.rs` の補助に合わせる
  - `client_frame_ancestors_roundtrip`: `client_allowed_origins_roundtrip` と同じ形で、2 件の保存・1 件への更新・空への更新を確かめる

### 5.5 既存テストの PKCE の値

再利用検知により、同じクライアントで固定の challenge（`ZtNPunH49FD35FWYhT5Tv8I7vRKQJ8uxMaL0_9eHjNA` や `aaa…` の verifier のもの）を使って 2 回以上コードを発行するテストは、2 回目の `/authorize` が `invalid_request` になる。

- 共通の補助を testkit に置く: `komainu_testkit::pkce::fresh_pair() -> (String /* verifier */, String /* challenge */)`。プロセス内のカウンター（`AtomicU64`）から、呼ぶたびに違う 43 文字の verifier（例: `format!("{n:0>43}")`）と、その S256 challenge（BASE64URL 無パディングの SHA-256）を返す。testkit の `[dependencies]` にワークスペースの `sha2` と `base64` を足す。testkit はこの変更の対象の全クレート（application、http、server、komainu、adapter-postgres）の dev-dependency にすでにある
- 認可パラメーターを組み立てる補助（application の `params`、http の `authorize_uri_with_scope`）は、毎回 `fresh_pair()` の challenge を使う
- トークン要求の verifier もその組から取る。http のテストのように本文に `code_verifier=aaa…` を直に書いている箇所も、補助から引く形に変える。結び方は実装者に任せる（例: challenge → verifier の対応を共有の表に覚え、コードを取った補助（`obtain_code` など）がコード → verifier を記録し、`code_request(code)` が引く形なら、呼び出し側を変えずに済む）
- PKCE そのものを検査するテストのうち、そのテスト内で 1 回だけコードを発行するものは固定値のままでよい
- 対象は固定値を使う次の全ファイル（一つのテスト関数の中で同じクライアントで 2 回以上コードを発行しないものは、変えなくても通る）: `crates/application/tests/common/mod.rs`、`crates/application/tests/token.rs`、`crates/http/tests/common/mod.rs`、`crates/http/tests/authorize.rs`、`crates/http/tests/token.rs`、`crates/http/tests/client_metadata.rs`、`crates/http/tests/cors.rs`、`crates/server/tests/e2e_scenario.rs`、`crates/server/tests/e2e_registration.rs`、`crates/server/tests/e2e_cimd.rs`、`crates/komainu/tests/builder.rs`、`crates/komainu/examples/custom_screens.rs`、`crates/adapter-postgres/tests/postgres.rs`、`crates/testkit/src/conformance/fixtures.rs`。ストア直書きのテスト（postgres・fixtures）は `start` を通らないので、多くは変更不要

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
  T1 --> T3
  T3 --> T4
  T3 --> T5
  T2 --> T6
  T4 --> T6
  T5 --> T6
```

### T1. 認可コードの challenge 検索（ストア）

- 依存: なし
- 対象: `crates/application/src/port/repository.rs`、`crates/adapter-postgres/migrations/0014_authorization_codes_challenge_index.sql`、`crates/adapter-postgres/src/lib.rs`、`crates/adapter-postgres/src/authorization_code.rs`、`crates/testkit/src/store.rs`、`crates/testkit/src/conformance/cases.rs`、`crates/testkit/tests/in_memory_conformance.rs`
- 内容: §4.2 の `exists_with_challenge`、§4.3 の索引、§5.4 の実装と適合テスト `authorization_code_exists_with_challenge`（R-7 の土台）
- 完了条件: インメモリと PostgreSQL の両方で適合テストが通る
- 検証: `cargo test -p komainu-testkit`、`cargo test -p komainu-adapter-postgres --features pg-tests`（Docker が必要）、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`

### T2. 認可リクエストでの再利用検知

- 依存: T1
- 対象: `crates/application/src/authorization/mod.rs`、`crates/application/src/audit.rs`、`crates/application/tests/authorization.rs`、`crates/testkit/Cargo.toml`、`crates/testkit/src/pkce.rs`（新規）、`crates/testkit/src/lib.rs`、§5.5 に挙げた全ファイル
- 内容: §3.2.1、§5.2 の `start` と `reject`、監査種別。§5.5 のテスト補助の変更。R-1〜R-7 のテスト（application の結合テストで R-1〜R-6・R-2b、R-7 はメンテナンスを挟む結合テスト、HTTP で R-1 を 1 本）
- 完了条件: R-1〜R-7 のテストと既存の全テストが通る
- 検証: `cargo test --workspace --features pg-tests`（Docker が必要）、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`

### T3. クライアントの `frame_ancestors`（domain・保存・AdminService）

- 依存: T1（マイグレーション番号 0014 → 0015 の順と、適合テストの件数 33 → 34 を固定するため）
- 対象: `crates/domain/src/client/client.rs`、`crates/application/src/admin/mod.rs`、`crates/application/src/registration/validate.rs`、`crates/application/src/client_metadata/document.rs`、`crates/adapter-postgres/migrations/0015_client_frame_ancestors.sql`、`crates/adapter-postgres/src/lib.rs`、`crates/adapter-postgres/src/client.rs`、`crates/testkit/src/store.rs`、`crates/testkit/src/conformance/{cases,fixtures}.rs`、`crates/testkit/tests/in_memory_conformance.rs`、`NewClient` / `RegisterClient` / `ClientRecord` を組み立てている全箇所（テスト・examples・`crates/server/src/cli/client.rs` は空の値で）
- 内容: §4.1、§4.2（管理の部分）、§4.3（0015）、§5.1、適合テスト `client_frame_ancestors_roundtrip`。F-1〜F-3、F-9
- 完了条件: domain の単体テスト（F-2・F-3 の各メッセージ、`update` での置き換えと違反時に状態が変わらないこと）、`AdminService` の結合テスト（F-1）、適合テストが通る
- 検証: `cargo test --workspace --features pg-tests`（Docker が必要）、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`

### T4. CLI の `--frame-ancestor`

- 依存: T3
- 対象: `crates/server/src/cli/client.rs`、`crates/server/src/cli/output.rs`、`crates/server/tests/cli.rs`
- 内容: §4.5。F-8
- 完了条件: `create` で 2 件、`update` で置き換え・`--clear-frame-ancestors`・排他エラー、`show` のテキスト・JSON 出力を確かめるテストが通る
- 検証: `cargo test -p komainu-server --test cli`

### T5. 画面の埋め込み許可ヘッダー

- 依存: T3
- 対象: `crates/application/src/authorization/mod.rs`（`LoginFormView`、`ConsentPrompt`）、`crates/http/src/security_headers.rs`、`crates/http/src/csp.rs`、`crates/http/src/screens.rs`、`crates/http/src/login.rs`、`crates/http/src/authorize.rs`、`crates/http/tests/csp.rs`（または `screens.rs`）
- 内容: §4.2（画面の部分）、§4.4、§5.3。F-4〜F-7
- 完了条件: `with_frame_ancestors` の単体テスト（空、1 件、2 件、`custom` の CSP）と、F-4〜F-7 の HTTP テストが通る
- 検証: `cargo test -p komainu-http`、`cargo clippy --workspace --all-targets -- -D warnings`

### T6. ドキュメント

- 依存: T2、T4、T5
- 対象: `docs/security/rfc9700.md`、`README.md`、`docs/getting-started.md`、`CHANGELOG.md`
- 内容:
  - `rfc9700.md`: §2.1.1 の行を `Met`（`start` の検査、`authorization.pkce_challenge_reused`、判定期間はコードの保持期間であることと、コード発行前の再送は許すこと）、§4.16 SHOULD の行を `Met`（`frame_ancestors`、CLI、対象画面）、§4.16 MUST の行の「cannot be changed」を直す。Notes に「§4.16: framing」節（§5.3 の 3 点）と「§2.1.1: constant PKCE challenges」節（判定の基準・期間・並行要求の扱い）を足す。Checked on は 2026-11-30 のまま
  - `README.md`: 「Secrets (tokens, codes, client secrets, …) are stored only as SHA-256 hashes」の段落（docs/security/rfc9700.md へのリンクの段落の直前）の後に、2 点を一文ずつ足す
  - `getting-started.md`: クライアント作成の箇所に `--frame-ancestor` の一文、PKCE の箇所に「認可リクエストごとに新しい `code_verifier` を作る。同じ challenge でコードが発行済みなら拒否される」の一文
  - `CHANGELOG.md` の Unreleased: Added（`frame_ancestors`、CLI オプション、再利用検知と監査種別、`exists_with_challenge`）、Changed（`NewClient` / `ClientUpdate` / `ClientRecord` / `RegisterClient` / `ClientView` / `LoginFormView` / `ConsentPrompt` の項目追加、`AuthorizationCodeRepository` のメソッド追加という破壊的変更、マイグレーション 0014・0015）
- 完了条件: 上の各箇所が実装と一致する。リンクが切れていない
- 検証: 目視、`cargo doc --workspace --no-deps`（rustdoc の警告がないこと）

## 7. 未決事項

なし。
