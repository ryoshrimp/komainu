# リソースサーバー向け Introspection 検証器（RFC 7662）設計書

- 状態: 確定
- 最終更新: 2026-11-30
- 関連: [Issue #70](https://github.com/ryoshrimp/komainu/issues/70)、[Issue #11](https://github.com/ryoshrimp/komainu/issues/11)（Bearer トークンヘルパー）、[Issue #71](https://github.com/ryoshrimp/komainu/issues/71)（JWT の検証器）、[Issue #67](https://github.com/ryoshrimp/komainu/issues/67)（Introspection 応答の scope の絞り込み）、[RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)、[RFC 8414 §3](https://www.rfc-editor.org/rfc/rfc8414#section-3)、[RFC 6749 §2.3.1](https://www.rfc-editor.org/rfc/rfc6749#section-2.3.1)、[Bearer トークンヘルパー設計書](../bearer-token/README.md)、[JWT 検証器設計書](../bearer-jwt/README.md)、[トークン Introspection 設計書](../token-introspection/README.md)

## 1. 概要

AS と別のプロセスで動くリソースサーバー（RS）が、komainu の `POST /introspect`（RFC 7662）を HTTP で呼んでトークンを確かめられるようにする。そのための `komainu_bearer::TokenVerifier` の実装 `IntrospectionVerifier` を、新しい crate `komainu-bearer-introspection` として提供する。

- RS は自分のクライアント資格情報（`client_secret_basic` か `client_secret_post`）で認証して `/introspect` を呼ぶ。応答は JSON だけを受け取る（RFC 9701 の JWT 応答は扱わない）。
- エンドポイントは URL を直接指定するか、issuer の AS メタデータ（RFC 8414）の `introspection_endpoint` から見つける。メタデータはキャッシュするが、Introspection の応答はキャッシュしない。失効が次の要求からすぐに届く。
- `komainu-bearer-jwt` と共通の部品（`Clock`、AS の URL の規則、メタデータの URL、scope の解析）を `komainu-bearer` に移し、両方の crate から使う。

## 2. 要件

### 2.1 利用者と目的

| 利用者 | 目的 |
|---|---|
| 別プロセスの RS の開発者 | `BearerLayer` の検証器を `IntrospectionVerifier` にするだけで、komainu が発行したトークン（不透明トークンでも JWT でも）で API を守る |
| 失効をすぐに反映させたい RS の開発者 | `/revoke` で失効したトークンを、次の要求から拒否する |
| セキュリティの確認者 | RS 側の Introspection の扱い（認証、応答の検査、秘密の扱い）を `docs/security/rfc7662.md` で確かめる |

### 2.2 スコープ

やること:

- 新しい crate `crates/bearer-introspection`（パッケージ名 `komainu-bearer-introspection`）。内容は §4.2 の公開 API 全部
- `/introspect` の呼び出しと、応答から `VerifiedToken` への写し（§5.3）
- RS のクライアント認証: `client_secret_basic`（既定）と `client_secret_post`
- エンドポイントの指定: URL の直接指定と、RFC 8414 のメタデータからの発見。メタデータのキャッシュ（§5.4）
- `komainu-bearer` への共通部品の移動と、`komainu-bearer-jwt` の置き換え（§4.1）
- `komainu-http` の結合テストで、komainu の `/introspect` を実際に呼び、失効がすぐ届くことを確かめる
- crate の README、ルートの README、`docs/security/rfc7662.md`、CHANGELOG、`scripts/release.py`、ワークスペースの `Cargo.toml` の更新

やらないこと:

- Introspection の応答のキャッシュ（失効をすぐ届けることを優先する。要求ごとの往復を避けたい RS は `komainu-bearer-jwt` を使う）
- RFC 9701 の JWT 形式の応答（`Accept: application/token-introspection+jwt`）の受け取り
- `private_key_jwt` など、client secret 以外のクライアント認証
- ファサード crate `komainu` からの再エクスポート（別プロセスの RS が AS 一式に依存しなくて済むよう、直接依存してもらう）
- `iss`・`iat`・`nbf`・`jti`・`username` の検査と読み取り
- `aud` に自分の Resource URI が含まれるかの検査（`BearerLayer` が行う）
- SSRF 対策としての宛先アドレスの制限（URL は RS の運用者が設定する値。`komainu-bearer-jwt` と同じ）
- メタデータの `introspection_endpoint_auth_methods_supported` の照合
- 期限の切れたメタデータを、取得に失敗したときに使い続けること

### 2.3 機能要件

用語:

- **エンドポイント**: Introspection エンドポイントの URL。設定の値か、メタデータの `introspection_endpoint`。
- **issuer**: `IntrospectionEndpoint::Discover` で渡す AS の識別子。メタデータの URL の組み立てと、メタデータの `issuer` との照合に使う。
- **AS の URL の規則**: §4.1.2 の `check_server_url` の規則。

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 有効なトークンを受け入れる | AS が 200 で `active: true`、`client_id`、`exp`（leeway を足して未来）、`aud` を返すと `Ok(Some(_))` |
| F-2 | 無効なトークンは `Ok(None)` | 応答が `active: false`、`active: true` でも §5.3 の「写せない」条件のどれか（`client_id`・`exp`・`aud` の欠落や型の誤り、期限切れ、`Bearer` 以外の `token_type` など）に当たる、トークンが `max_token_len` を超える（このときは AS に要求しない）、のどれでも `Ok(None)` |
| F-3 | 応答の写し | §5.3 のとおり。`sub` がないか `client_id` と等しいとき `subject` は `None`、それ以外は `Some(sub)`。`scope` がなければ `scopes` は空集合。`aud` が文字列なら 1 件、配列なら順序のまま。`expires_at` は `exp` |
| F-4 | 要求の形 | `POST`、`Content-Type: application/x-www-form-urlencoded`、`Accept: application/json`、本文は `token=<トークン>&token_type_hint=access_token`（§5.2） |
| F-5 | `client_secret_basic` | 既定の認証方式。`Authorization: Basic base64(urlenc(client_id) ":" urlenc(client_secret))`（RFC 6749 §2.3.1）を付け、本文に `client_id`・`client_secret` を入れない。`:` や `%`、空白を含む client_id・secret でも、符号化が RFC 6749 §2.3.1 のとおりで、komainu の AS の `form_decode`（`crates/http/src/client_auth.rs`）で元の値に戻る形になる（偽の AS でヘッダーの値を比べて確かめる） |
| F-6 | `client_secret_post` | `ClientAuthMethod::ClientSecretPost` のとき、`Authorization` を付けず、本文に `client_id`・`client_secret` を足す |
| F-7 | 失敗は `Err` | 接続失敗、タイムアウト、200 以外の状態（3xx・400・401 を含む）、本文の上限超え、JSON のオブジェクトでない本文、`active` がない・真偽値でない応答は、`Err(VerifyError)`。`VerifyError` の `source` は `IntrospectionError` |
| F-8 | URL の直接指定 | `IntrospectionEndpoint::Url` のとき、メタデータを取得せず、そのエンドポイントに要求する |
| F-9 | メタデータから発見 | `IntrospectionEndpoint::Discover` のとき、§5.4 の URL からメタデータを取り、`issuer` が issuer とバイト単位で一致すれば `introspection_endpoint` を使う。メタデータは `cache_ttl` の間は取得しない |
| F-10 | メタデータの失敗 | メタデータの取得の失敗（F-7 の通信・状態・本文の上限の失敗）と、§5.4 の検査の失敗は `Err(VerifyError)`。有効なメタデータがなく、最後のメタデータの取得から `min_refetch_interval` 未満のときは、取得せずに `Err(VerifyError)`（`IntrospectionError::Unavailable`） |
| F-11 | URL の制約 | エンドポイント（設定の値とメタデータの値の両方）と issuer（`Discover` のときだけ）は AS の URL の規則を満たす。設定の違反は `build` のエラー、メタデータの値の違反は F-10 |
| F-12 | 設定値の検査 | §5.1 の範囲外の設定値は `build` が `BuildError` |
| F-13 | 事前の取得 | `warm_up` は、`Discover` で有効なメタデータがあればそのまま、なければ取得して `Ok(())`。失敗は `Err(IntrospectionError)`。有効なメタデータがなく、最後の取得から `min_refetch_interval` 未満なら、取得せずに `Err(Unavailable)`。`Url` では何もしない |
| F-14 | 共通部品の移動 | `komainu_bearer` に `Clock`、`SystemClock`、`ServerUrlKind`、`check_server_url`、`authorization_server_metadata_url`、`parse_scope` がある。`komainu_bearer_jwt::Clock` と `komainu_bearer_jwt::SystemClock` は `komainu_bearer` のものの再エクスポートで、`komainu-bearer-jwt` の既存のテストが（`use` の変更なしに）通る |
| F-15 | komainu の Introspection で検証できる | komainu が `client_credentials` で発行したトークンを、別のクライアント（`introspection_allowed`、`introspection_resources` に RS の Resource URI）の資格情報で `BearerLayer` + `IntrospectionVerifier` が受け入れ、`/revoke` で失効させた直後の要求は 401 になる |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 依存 | `komainu-bearer-introspection` の normal 依存の komainu crate は `komainu-bearer` だけ。外部 crate はワークスペースの依存だけを使い、新しい外部 crate を足さない。`komainu-bearer` の normal 依存は変えない（bearer の N-2 を保つ） | `cargo tree -p komainu-bearer-introspection -e normal --depth 1 --prefix none \| grep '^komainu-'` が `komainu-bearer-introspection`・`komainu-bearer` だけを出す。`cargo tree -p komainu-bearer -e normal --prefix none \| tail -n +2 \| grep '^komainu-'` が何も出さない。`crates/bearer/Cargo.toml` の `[dependencies]` が変わらない |
| N-2 | 秘密を漏らさない | `BuildError`・`IntrospectionError`・`VerifyError` の `Display` と `Debug`、`IntrospectionVerifier`・`IntrospectionVerifierBuilder`・`ClientCredentials` の `Debug` に、トークンと client secret を含めない。この crate はトークンも secret もログに出さない | §5.6 の単体テスト（`Display`・`Debug` の文字列に含まれないこと）とコードレビュー |
| N-3 | 応答をキャッシュしない | 同じトークンで 2 回検証すると、AS への要求は 2 回 | §5.6 の単体テスト（要求回数を数える偽の AS） |
| N-4 | 品質ゲート | `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo test --workspace --features pg-tests` が通る。`#![deny(missing_docs)]` | コマンド（pg-tests は Docker 必須。なければ `--features pg-tests` を外して実行し、その旨を記録する） |
| N-5 | 互換性 | `komainu-bearer-jwt` の公開 API（パスと型）は変わらない。`komainu-bearer` への追加は非破壊 | F-14 のテストと、CHANGELOG のレビュー |

### 2.5 前提と制約

- Rust（`rust-toolchain.toml` の版）、edition 2024。ワークスペースの `[workspace.lints]` に従う（`unsafe_code = "forbid"`、clippy `all = "warn"`、CI は `-D warnings`）。
- 新しい外部 crate を足さない。`komainu-bearer-introspection` が使うもの: `komainu-bearer`、`reqwest`（ワークスペースの `default-features = false, features = ["rustls"]` のまま。`form` feature はないので本文は `form_urlencoded` で自分で組み立てる）、`url`、`form_urlencoded`、`serde_json`、`time`、`thiserror`。dev-dependencies は `tokio`（`macros`、`rt-multi-thread`、`net`、`time`）、`axum`。
- 公開 API の書き方は `komainu-bearer-jwt` に合わせる（`builder` と setter、`#[non_exhaustive]` のエラー enum、`thiserror`、英語の rustdoc、setter に `with_` を付けない）。
- komainu の AS は Basic の client_id と secret を form-urlencoded として復号する（`crates/http/src/client_auth.rs` の `form_decode`）。RS はそれに合わせて符号化する。
- komainu の AS は、クライアントに登録した認証方式（`token_endpoint_auth_method`）と同じ方式だけを受け入れる（`crates/application/src/token/mod.rs` の `client.auth_method() == wanted`）。`ClientAuthMethod::ClientSecretPost` を使う RS は、クライアントを `--auth-method client_secret_post` で登録する必要がある。方式が食い違うと 401（`IntrospectionError::Status`）になる。
- テストで base64 を扱うときは、新しい依存を足さず、期待値を固定の文字列で比べる。
- komainu の AS の `active: true` の応答は、`aud` を常に含み、client_credentials の `sub` は client_id である（`docs/security/rfc7662.md`）。
- コミットの本文に `Refs #70` を付ける。

## 3. 全体構成

```mermaid
graph LR
  RS[RS のハンドラ] --> L[komainu_bearer::BearerLayer]
  L -->|TokenVerifier::verify| V[IntrospectionVerifier]
  V --> E[EndpointResolver（メタデータのキャッシュ）]
  E -->|reqwest GET| M[AS のメタデータ]
  V -->|reqwest POST| I[AS の /introspect]
  V --> C[komainu_bearer の共通部品]
  J[komainu_bearer_jwt::JwtVerifier] --> C
```

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| 共通部品 | `Clock`、AS の URL の規則、メタデータの URL、scope の解析 | `crates/bearer/src/clock.rs`、`crates/bearer/src/server_url.rs`、`crates/bearer/src/scope.rs` | §4.1 |
| `IntrospectionVerifier`・`IntrospectionVerifierBuilder` | 設定の検査、要求の組み立て、応答の写し | `crates/bearer-introspection/src/verifier.rs`、`crates/bearer-introspection/src/response.rs` | §5.1〜§5.3 |
| `EndpointResolver`（crate 内） | エンドポイントの決定、メタデータの取得とキャッシュ | `crates/bearer-introspection/src/endpoint.rs` | §5.4 |
| HTTP（crate 内） | 送信、状態の確認、本文の上限 | `crates/bearer-introspection/src/http.rs` | §5.5 |
| エラー | `BuildError`・`IntrospectionError` | `crates/bearer-introspection/src/error.rs` | §4.2.4 |

依存の向き: `komainu-bearer-introspection` → `komainu-bearer`。`komainu-bearer-jwt` → `komainu-bearer`（今までどおり）。`komainu-http` → `komainu-bearer-introspection` は dev-dependency（結合テスト）だけ。

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| 置き場所 | 新しい crate `komainu-bearer-introspection` | `komainu-bearer` の「他の komainu crate に依存しない・新しい依存を足さない」方針を保てる。`komainu-bearer-jwt` と同じ形 | `komainu-bearer-jwt` に同居（crate 名と役割がずれる）、`komainu-bearer` の feature（feature で依存が変わる） |
| 共通部品 | `komainu-bearer` に移し、`komainu-bearer-jwt` は再エクスポート | 規則を 1 か所で保てる。`url`・`time` は `komainu-bearer` の既存の依存なので依存は増えない。利用者は時計を 1 つ実装すれば両方の検証器に渡せる | 各 crate に複製（規則がずれうる）、reqwest を使う HTTP 取得も移す（`komainu-bearer` に reqwest の依存が入る） |
| クライアント認証 | `client_secret_basic`（既定）と `client_secret_post` | RFC 6749 §2.3.1 で AS が必ず受ける方式と、その代替。秘密の文字列だけで設定できる | `private_key_jwt`（RS に署名鍵の管理が要る。後で `ClientAuthMethod` に足せる） |
| 応答の形式 | JSON だけ | TLS で AS から直接受け取るので、応答の署名がなくても出所は確かめられる。鍵の取得とキャッシュが要らない | RFC 9701 の JWT 応答（`komainu-bearer-jwt` の鍵のキャッシュを複製することになる） |
| 応答のキャッシュ | しない | 失効がすぐ届くことが Introspection を選ぶ理由。往復を避けたいなら `JwtVerifier` がある | 任意の TTL キャッシュ（失効の反映が遅れ、キーの管理と件数上限が要る） |
| エンドポイントの指定 | URL の直接指定と RFC 8414 の発見 | 発見なら issuer だけで設定でき、`komainu-bearer-jwt` の `KeySource::Discover` とそろう。メタデータを出さない構成では直接指定を使う | 直接指定だけ |
| メタデータのキャッシュ | TTL 3600 秒、最短再取得 60 秒。期限切れのメタデータは使わない | `komainu-bearer-jwt` のメタデータと同じ方針で、挙動を説明しやすい | 起動時に 1 度だけ取得（AS の設定変更に追従しない） |
| `subject` の写し | `sub` がないか `sub == client_id` なら `None` | `TokenServiceVerifier`・`JwtVerifier` と結果をそろえ、検証器を入れ替えてもハンドラが変わらない | 常に `Some(sub)` |
| `exp` の検査 | leeway（既定 60 秒）を足しても過去なら `Ok(None)` | `VerifiedToken` の契約（期限切れは `None`）を守る。AS と RS の時計のずれで、AS が有効とした直後のトークンを拒まないよう leeway を持つ | 検査しない（契約を AS 任せにする）、leeway なし |
| HTTP クライアント | `reqwest`（ワークスペースの設定）、リダイレクトは追わない、プロキシの設定は `ClientBuilder` の既定のまま変えない（`no_proxy()` も `proxy()` も呼ばない。`komainu-bearer-jwt` と同じ） | `komainu-bearer-jwt` と同じ。トークンと秘密をリダイレクト先に送らない | `komainu-adapter-http`（application と domain に依存する） |

### 3.2 主要な流れ

```mermaid
sequenceDiagram
  participant L as BearerLayer
  participant V as IntrospectionVerifier
  participant E as EndpointResolver
  participant AS as 認可サーバー
  L->>V: verify(token)
  V->>V: 長さの上限を超えれば Ok(None)
  V->>E: endpoint()
  alt Url、または有効なメタデータがある
    E-->>V: エンドポイント
  else Discover でメタデータがない・期限切れ
    E->>AS: GET /.well-known/oauth-authorization-server
    E-->>V: エンドポイント（失敗なら Err）
  end
  V->>AS: POST /introspect（クライアント認証 + token）
  AS-->>V: 200 {"active": ...}
  V->>V: §5.3 で写す
  V-->>L: Ok(Some(VerifiedToken)) / Ok(None) / Err
```

## 4. コンポーネント間の契約

### 4.1 `komainu-bearer` に足す共通部品

`crates/bearer/src/lib.rs` に次を足す（既存の `pub use` は変えない）。

```rust
mod clock;
mod scope;
mod server_url;

pub use clock::{Clock, SystemClock};
pub use scope::parse_scope;
pub use server_url::{ServerUrlKind, authorization_server_metadata_url, check_server_url};
```

#### 4.1.1 時計（`crates/bearer/src/clock.rs`）

`crates/bearer-jwt/src/clock.rs` の中身（`Clock` trait と `SystemClock`）をそのまま移す。rustdoc は「token verifiers」向けの一般的な説明に直す。

```rust
/// The current time, for token verifiers. Implement it to control time in tests.
pub trait Clock: Send + Sync + 'static {
    /// The current time in UTC.
    fn now(&self) -> OffsetDateTime;
}

/// `OffsetDateTime::now_utc()`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;
```

#### 4.1.2 AS の URL の規則（`crates/bearer/src/server_url.rs`）

`crates/bearer-jwt/src/url_rules.rs` の `check` と、`crates/bearer-jwt/src/fetch.rs` の `metadata_url` を移す。規則と reason の文字列は変えない。

```rust
/// What a URL given to a token verifier is used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServerUrlKind {
    /// An authorization server's issuer identifier: no query either.
    Issuer,
    /// An endpoint or document URL (`jwks_uri`, `introspection_endpoint`).
    Endpoint,
}

/// Parses `value` and checks the rules for a URL a resource server sends requests to:
/// `https`, or `http` to a loopback host (`localhost` in any case, `127.0.0.0/8`, `::1`); no
/// userinfo; no fragment; and for [`ServerUrlKind::Issuer`], no query. The error is a fixed
/// reason: "not a URL", "must be https (http only for loopback)", "must not have userinfo",
/// "must not have a fragment" or "must not have a query".
pub fn check_server_url(value: &str, kind: ServerUrlKind) -> Result<Url, &'static str>;

/// The RFC 8414 §3.1 metadata URL of `issuer`:
/// `{scheme}://{host[:port]}/.well-known/oauth-authorization-server{path}`, where `{path}`
/// is the issuer's path without trailing `/` (empty for `/`). `issuer` should have passed
/// [`check_server_url`] with [`ServerUrlKind::Issuer`].
pub fn authorization_server_metadata_url(issuer: &Url) -> String;
```

#### 4.1.3 scope の解析（`crates/bearer/src/scope.rs`）

`crates/bearer-jwt/src/claims.rs` の `parse_scopes` を移す。scope トークンの文字の判定は、`komainu-bearer` に既にある `crate::challenge::is_scope_token`（`crates/bearer/src/challenge.rs`）を使い、複製しない（`bearer-jwt` の `is_scope_token` は消す）。

```rust
/// Parses a `scope` value (RFC 6749 §3.3): tokens separated by single spaces (U+0020).
/// `None` (absent) gives an empty set. Returns `None` when the value is empty, has an empty
/// token (leading, trailing or repeated spaces) or a character outside
/// `%x21 / %x23-5B / %x5D-7E`.
pub fn parse_scope(scope: Option<&str>) -> Option<BTreeSet<String>>;
```

#### 4.1.4 `komainu-bearer-jwt` の置き換え

- `crates/bearer-jwt/src/clock.rs` と `crates/bearer-jwt/src/url_rules.rs` を消す。`lib.rs` の `pub use clock::{Clock, SystemClock};` を `pub use komainu_bearer::{Clock, SystemClock};` に変える。
- `url_rules::check(v, true)` を `check_server_url(v, ServerUrlKind::Issuer)`、`url_rules::check(v, false)` を `check_server_url(v, ServerUrlKind::Endpoint)`、`fetch::metadata_url` を `authorization_server_metadata_url`、`claims.rs` の `parse_scopes` を `komainu_bearer::parse_scope` に置き換える。振る舞いは変えない。
- `crates/bearer-jwt/tests/` の既存のテスト（URL の規則を公開 API 経由で確かめるものを含む）はそのまま残す。移した関数の新しい単体テストは §5.6 の F-14 のとおり `crates/bearer/src` の各モジュールに書く。
- `crates/bearer/README.md` は crate の概要だけなので更新しない。

### 4.2 `komainu-bearer-introspection` の公開 API

`crates/bearer-introspection/src/lib.rs` の公開物は次だけにする。

```rust
#![doc = include_str!("../README.md")]
#![deny(missing_docs)]

pub use komainu_bearer::{Clock, SystemClock};

pub use error::{BuildError, IntrospectionError};
pub use verifier::{
    ClientAuthMethod, ClientCredentials, IntrospectionEndpoint, IntrospectionVerifier,
    IntrospectionVerifierBuilder,
};
```

#### 4.2.1 エンドポイントの指定

```rust
/// Where the verifier finds the introspection endpoint.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum IntrospectionEndpoint {
    /// The endpoint URL itself, for example `https://auth.example/introspect`.
    Url(String),
    /// Fetches the authorization server metadata (RFC 8414) of this issuer and uses its
    /// `introspection_endpoint`. The metadata's `issuer` must equal it byte for byte.
    Discover {
        /// The issuer identifier.
        issuer: String,
    },
}
```

#### 4.2.2 クライアントの資格情報

```rust
/// How the resource server authenticates to the introspection endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum ClientAuthMethod {
    /// `Authorization: Basic` (RFC 6749 §2.3.1). The default.
    #[default]
    ClientSecretBasic,
    /// `client_id` and `client_secret` in the form body.
    ClientSecretPost,
}

/// The resource server's own client credentials. `Debug` hides the secret.
#[derive(Clone)]
pub struct ClientCredentials { /* client_id, client_secret, method */ }

impl ClientCredentials {
    /// Credentials sent with [`ClientAuthMethod::ClientSecretBasic`].
    pub fn new(client_id: impl Into<String>, client_secret: impl Into<String>) -> Self;
    /// Replaces the authentication method.
    pub fn method(self, method: ClientAuthMethod) -> Self;
}

impl std::fmt::Debug for ClientCredentials {
    /// `ClientCredentials { client_id: "...", client_secret: "<redacted>", method: ... }`
}
```

#### 4.2.3 検証器と設定

```rust
/// A [`TokenVerifier`](komainu_bearer::TokenVerifier) that asks the authorization server's
/// introspection endpoint (RFC 7662) about every token. Answers are not cached, so a
/// revoked token is rejected on the next request. Cloning shares the metadata cache.
#[derive(Clone)]
pub struct IntrospectionVerifier { /* Arc<Inner> */ }

impl std::fmt::Debug for IntrospectionVerifier {
    /* endpoint（Url なら URL、Discover なら issuer）、client_id、method だけ */
}

impl IntrospectionVerifier {
    /// Starts the settings. `credentials` are the resource server's own client
    /// credentials; the client must be allowed to introspect.
    pub fn builder(
        endpoint: IntrospectionEndpoint,
        credentials: ClientCredentials,
    ) -> IntrospectionVerifierBuilder;

    /// For [`IntrospectionEndpoint::Discover`], makes sure that the metadata is cached:
    /// does nothing while it is valid, fetches it otherwise. Does nothing for
    /// [`IntrospectionEndpoint::Url`]. Call it at start-up to fail early.
    pub async fn warm_up(&self) -> Result<(), IntrospectionError>;
}

impl komainu_bearer::TokenVerifier for IntrospectionVerifier { /* §5.2 */ }

/// Settings of [`IntrospectionVerifier`]. Every setter replaces the previous value.
#[derive(Clone)]
pub struct IntrospectionVerifierBuilder { /* ... */ }

impl std::fmt::Debug for IntrospectionVerifierBuilder { /* clock を省き、secret を伏せる */ }

impl IntrospectionVerifierBuilder {
    /// Clock skew allowance for `exp`. Default 60 s, at most 3600 s. Sub-second parts are
    /// dropped.
    pub fn leeway(self, leeway: std::time::Duration) -> Self;
    /// Longest token sent to the endpoint, in bytes. Longer tokens are rejected without a
    /// request. Default 8192, at least 1.
    pub fn max_token_len(self, len: usize) -> Self;
    /// How long fetched metadata is used. Default 3600 s, at least 1 s.
    pub fn cache_ttl(self, ttl: std::time::Duration) -> Self;
    /// Shortest time between two metadata fetches. Default 60 s, at least 1 s and at most
    /// `cache_ttl`.
    pub fn min_refetch_interval(self, interval: std::time::Duration) -> Self;
    /// Limit for one HTTP exchange, from connecting to reading the body. Default 5 s, more
    /// than 0.
    pub fn http_timeout(self, timeout: std::time::Duration) -> Self;
    /// Largest response body, in bytes. Default 65536, at least 1.
    pub fn max_body_bytes(self, bytes: usize) -> Self;
    /// The clock. Default [`SystemClock`].
    pub fn clock(self, clock: std::sync::Arc<dyn Clock>) -> Self;
    /// Checks the settings (§5.1) and builds the verifier. Fetches nothing.
    pub fn build(self) -> Result<IntrospectionVerifier, BuildError>;
}
```

`cache_ttl`・`min_refetch_interval` は `Url` のときも検査する（使わないが、設定の誤りは同じ規則で返す）。

#### 4.2.4 エラー

```rust
/// An invalid [`IntrospectionVerifierBuilder`] setting.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BuildError {
    /// The client id is empty.
    #[error("client_id must not be empty")]
    EmptyClientId,
    /// The client secret is empty.
    #[error("client_secret must not be empty")]
    EmptyClientSecret,
    /// A URL breaks the rules of `komainu_bearer::check_server_url`. `field` is "issuer" or
    /// "introspection_endpoint".
    #[error("invalid {field}: {reason}")]
    InvalidUrl {
        /// Which setting.
        field: &'static str,
        /// Why it was rejected.
        reason: &'static str,
    },
    /// A number or duration is out of range. `name` is the setter's name.
    #[error("invalid setting: {name}")]
    InvalidSetting {
        /// The setter's name, e.g. "leeway".
        name: &'static str,
    },
    /// The HTTP client could not be built.
    #[error("failed to build HTTP client: {0}")]
    HttpClient(String),
}

/// Asking the authorization server failed. It is the source of the `VerifyError` that
/// [`IntrospectionVerifier`] returns, so the layer answers 500. It never holds a token or
/// the client secret.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum IntrospectionError {
    /// The exchange took longer than `http_timeout`.
    #[error("request to {url} timed out")]
    Timeout {
        /// The requested URL.
        url: String,
    },
    /// Connecting, sending or reading failed.
    #[error("request to {url} failed: {message}")]
    Transport {
        /// The requested URL.
        url: String,
        /// The cause, from reqwest.
        message: String,
    },
    /// The status was not 200 (redirects are not followed). A 401 usually means that the
    /// resource server's credentials are wrong, that it may not introspect, or that
    /// [`ClientAuthMethod`] differs from the method registered for the client.
    #[error("{url} answered with status {status}")]
    Status {
        /// The requested URL.
        url: String,
        /// The status code.
        status: u16,
    },
    /// The body is larger than `max_body_bytes`.
    #[error("response from {url} is larger than {limit} bytes")]
    TooLarge {
        /// The requested URL.
        url: String,
        /// `max_body_bytes`.
        limit: usize,
    },
    /// The metadata is not usable. `reason` is one of the fixed strings of §5.4.
    #[error("authorization server metadata at {url} is invalid: {reason}")]
    InvalidMetadata {
        /// The requested URL.
        url: String,
        /// Why it was rejected.
        reason: &'static str,
    },
    /// The introspection response is not usable. `reason` is one of the fixed strings of
    /// §5.3.
    #[error("introspection response from {url} is invalid: {reason}")]
    InvalidResponse {
        /// The requested URL.
        url: String,
        /// Why it was rejected.
        reason: &'static str,
    },
    /// There is no valid metadata, and the last fetch started less than
    /// `min_refetch_interval` ago.
    #[error("no valid authorization server metadata from {url}; the last fetch was too recent to try again")]
    Unavailable {
        /// The metadata URL.
        url: String,
    },
}
```

`verify` が `Err` を返すときは `VerifyError::new(introspection_error)` で包む。すべてのバリアントが `url` を持つ。`url` はエンドポイントかメタデータの URL（設定の値か、メタデータで得た値）で、トークンも secret も含まない（client secret は URL に入れない。F-11 で userinfo を禁じている）。

## 5. コンポーネント詳細

### 5.1 設定の検査（`IntrospectionVerifierBuilder::build`）

上から順に確かめ、最初に当たったエラーを返す。

| 確かめること | エラー |
|---|---|
| client_id が空 | `EmptyClientId` |
| client secret が空 | `EmptyClientSecret` |
| `leeway` が 3600 秒を超える | `InvalidSetting { name: "leeway" }` |
| `max_token_len` が 0 | `InvalidSetting { name: "max_token_len" }` |
| `cache_ttl` が 1 秒未満 | `InvalidSetting { name: "cache_ttl" }` |
| `min_refetch_interval` が 1 秒未満、または `cache_ttl` を超える | `InvalidSetting { name: "min_refetch_interval" }` |
| `http_timeout` が 0 | `InvalidSetting { name: "http_timeout" }` |
| `max_body_bytes` が 0 | `InvalidSetting { name: "max_body_bytes" }` |
| `Discover` の issuer が `check_server_url(_, Issuer)` に反する（空文字列は `"not a URL"`） | `InvalidUrl { field: "issuer", reason }` |
| `Url` の URL が `check_server_url(_, Endpoint)` に反する | `InvalidUrl { field: "introspection_endpoint", reason }` |
| reqwest のクライアントが作れない | `HttpClient(e.to_string())` |

- `cache_ttl`・`min_refetch_interval`・`leeway` は `time::Duration` に直して持つ（`time::Duration::try_from(std)`。失敗したら対応する `InvalidSetting`）。`leeway` は秒未満を切り捨てる。
- reqwest の `Client` は `build` で 1 つ作る: `redirect(Policy::none())`、`timeout(http_timeout)`、`user_agent(concat!("komainu-bearer-introspection/", env!("CARGO_PKG_VERSION")))`。

### 5.2 検証の手順（`TokenVerifier::verify`）

`token.as_str()`（`komainu_bearer::BearerToken` の値）を `t` とする。

1. `t.len() > max_token_len` なら `Ok(None)`（要求しない）。
2. `EndpointResolver::endpoint()` でエンドポイントを得る。`Err(e)` なら `Err(VerifyError::new(e))`。
3. 本文を `form_urlencoded::Serializer` で組み立てる: `token=t`、`token_type_hint=access_token`。`ClientSecretPost` なら続けて `client_id`、`client_secret`。
4. `POST` を送る（§5.5）。ヘッダーは `Content-Type: application/x-www-form-urlencoded`、`Accept: application/json`。`ClientSecretBasic` なら `RequestBuilder::basic_auth(enc(client_id), Some(enc(client_secret)))`。`enc` は `form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>()`（RFC 6749 §2.3.1 の `application/x-www-form-urlencoded` 符号化。空白は `+`）。
5. 本文を §5.3 の `parse_response` で読む。`Err` なら `Err(VerifyError::new(e))`、`Inactive` なら `Ok(None)`、`Active(v)` なら `clock.now()` を読んで `to_verified` で写す。写せなければ `Ok(None)`。

この crate はトークン、secret、応答の本文をログに出さない（`Err` の内容は `BearerLayer` がログに出す）。

### 5.3 応答の読み取りと写し（`crates/bearer-introspection/src/response.rs`）

```rust
pub(crate) enum Parsed {
    Inactive,
    Active(serde_json::Map<String, serde_json::Value>),
}

/// Checks the body (the first table below). `url` is only used in the error.
pub(crate) fn parse_response(body: &[u8], url: &str) -> Result<Parsed, IntrospectionError>;

/// Maps an active answer (the second table). `None` when it cannot be mapped.
pub(crate) fn to_verified(
    members: &serde_json::Map<String, serde_json::Value>,
    now: OffsetDateTime,
    leeway: time::Duration,
) -> Option<VerifiedToken>;
```

本文の検査（失敗は `InvalidResponse { url, reason }`。`url` はエンドポイント）:

| 確かめること | reason |
|---|---|
| UTF-8 の JSON のオブジェクト | `"not a JSON object"` |
| `active` が真偽値 | `"active is not a boolean"` |

`active` が `false` なら、他のメンバーを見ずに `Inactive`。`true` なら次の表で写す。表の「写せない」ときは `Ok(None)`（`Err` にしない）。

| `VerifiedToken` のフィールド | 応答のメンバー | 写せない（`Ok(None)`）とき |
|---|---|---|
| `client_id` | `client_id`（文字列） | ない、文字列でない、空文字列 |
| `subject` | `sub`（文字列）。ないか、`client_id` と（バイト単位で）等しければ `None`、それ以外は `Some(sub)` | 文字列でない、空文字列 |
| `scopes` | `scope`（文字列）を `komainu_bearer::parse_scope` で解析。ないときは空集合 | 文字列でない、`parse_scope` が `None` |
| `audiences` | `aud`。文字列なら `vec![s]`、文字列の配列なら順序のまま | ない、文字列でも配列でもない、空の配列、配列に文字列でない要素か空文字列がある、文字列が空 |
| `expires_at` | `exp`（JSON の整数。Unix 秒）を `OffsetDateTime::from_unix_timestamp` で | ない、整数でない（小数を含む）、範囲外、`now >= exp + leeway`（期限切れ） |
| （写さない） | `token_type` | あって、文字列でないか、`Bearer` と（ASCII の大文字小文字を区別せずに）等しくない |

JSON の `null` は「ない」とは見なさず、型の誤りとして扱う（たとえば `"sub": null` や `"scope": null` は写せない）。

上の表にないメンバー（`iss`、`iat`、`nbf`、`jti`、`username` など）は読まない。組み立ては `VerifiedToken::new(client_id, scopes, audiences, exp)` に、`subject` があれば `.with_subject(sub)` を続ける。

期限の境界: `exp = now - leeway` で `Ok(None)`、`exp = now - leeway + 1` で `Ok(Some)`。

### 5.4 エンドポイントの決定とメタデータ（`EndpointResolver`、crate 内）

```rust
pub(crate) enum EndpointResolver {
    Fixed(String),
    Discover(Box<Discovery>),
}

impl EndpointResolver {
    /// The endpoint URL: the setting, or the valid cached metadata's value, or a fetch.
    pub(crate) async fn endpoint(&self) -> Result<String, IntrospectionError>;
}
```

`Discovery` の状態（`std::sync::Mutex` で守る。取得の `await` をまたいでロックを持たない）: `metadata: Option<(String, fetched_at)>`、`last_attempt: Option<OffsetDateTime>`（最後に終わったメタデータの取得の開始時刻。成否を問わない）。同時の取得を 1 回にまとめない（`komainu-bearer-jwt` のメタデータと同じ）。

`endpoint()`（`Discover`。`now` は `clock.now()`）:

1. `metadata` があり `now - fetched_at < cache_ttl` ならその値。
2. `last_attempt` があって `now - last_attempt < min_refetch_interval` なら `Err(Unavailable { url: メタデータの URL })`。
3. メタデータを取得して検査する（ロックの外）。ロックを取り、`last_attempt` を `now` で更新する（より新しい値があればそれを残す）。成功なら `metadata = Some((endpoint, now))` にして返し、失敗ならその `Err` を返す（古い `metadata` は消さないが、手順 1 で期限切れなので使わない）。

メタデータの URL は `authorization_server_metadata_url(&issuer)`（issuer は `build` で解析した `Url`）。取得は §5.5 の `GET`。

メタデータの検査（失敗は `InvalidMetadata { url, reason }`。`url` はメタデータの URL）:

| 確かめること | reason |
|---|---|
| 本文が UTF-8 の JSON のオブジェクト | `"not a JSON object"` |
| `issuer` が文字列で、設定に渡された issuer の文字列そのもの（解析後の `Url::as_str()` ではない）とバイト単位で等しい（RFC 8414 §3.3。`komainu-bearer-jwt` と同じ） | `"issuer does not match"` |
| `introspection_endpoint` が文字列 | `"missing introspection_endpoint"` |
| `introspection_endpoint` が `check_server_url(_, Endpoint)` を満たす | `"introspection_endpoint is not allowed"` |

他のメンバーは読まない。`warm_up` は `Discover` のとき `endpoint()` を呼び、`Ok` なら `Ok(())`、`Err` はそのまま返す。`Fixed` のときは何もせず `Ok(())`。

### 5.5 HTTP（`crates/bearer-introspection/src/http.rs`）

```rust
/// Sends `request` (already built with method, headers and body) and returns the body of a
/// 200 answer. `url` is only used in errors.
pub(crate) async fn send(
    request: reqwest::RequestBuilder,
    url: &str,
    max_body_bytes: usize,
) -> Result<Vec<u8>, IntrospectionError>;
```

呼び出し側が `client.get(url)` か `client.post(url)` に必要なヘッダーと本文を付けて渡す。メタデータの `GET` と Introspection の `POST` で共通:

- メタデータは `GET`、ヘッダー `Accept: application/json`。Introspection は §5.2 のとおり。
- タイムアウト（`reqwest::Error::is_timeout`）は `Timeout`、それ以外の reqwest のエラーは `Transport { message: e.to_string() }`。`e.to_string()` には URL が入りうるが、URL はトークンも secret も含まない。
- 状態が 200 でなければ `Status`（本文は読まない）。
- `Content-Length` が `max_body_bytes` を超えれば読まずに `TooLarge`。本文は `chunk()` で読み、累計が `max_body_bytes` を超えた時点で `TooLarge`。
- `Content-Type` は確かめない。

エラーの分け方と本文の読み方は `crates/bearer-jwt/src/fetch.rs` の `get` に倣う（HTTP 取得は reqwest を使うので crate ごとに持つ。§3.1）。

### 5.6 受け入れ条件の補足（テスト）

単体テストは `crates/bearer-introspection/tests/build.rs`（設定の検査と `Debug`。F-11・F-12・N-2 の一部）、`crates/bearer-introspection/tests/verify.rs`（Introspection の要求と応答）、`crates/bearer-introspection/tests/discover.rs`（メタデータ）。補助は `crates/bearer-introspection/tests/common/mod.rs` に置く: テスト用の時計（`komainu_bearer::Clock` を実装し、時刻を進められる）と、偽の AS（`tokio::net::TcpListener::bind("127.0.0.1:0")` に axum で `/.well-known/oauth-authorization-server` と `/introspect` を出す。応答の状態・本文・遅延を差し替えられ、要求の回数と、最後の要求のヘッダー・本文を記録する）。`crates/bearer-jwt/tests/common/mod.rs` の偽の AS を参考にする。

- F-1・F-3: `{"active":true,"client_id":"c","sub":"u","scope":"a b","aud":"https://api.example","exp":<now+60>,"token_type":"Bearer"}` で `Ok(Some)`、各フィールドが期待どおり。`sub` なし・`sub == client_id` で `subject: None`。`scope` なしで空集合。`aud` が配列のとき順序が保たれる。`token_type` が `bearer` でも通る。
- F-2: `{"active":false}` で `Ok(None)`。§5.3 の表の各「写せない」ケースで `Ok(None)`（`client_id` なし、`exp` が `"1"`・`1.5`、`aud` が `[]`・`[1]`・`""`、`scope` が `"a  b"`・`null`、`sub` が `""`・`null`、`token_type` が `"DPoP"`・`1`）。期限の境界は §5.3 のとおり。`max_token_len(10)` で 11 バイトのトークンは `Ok(None)` で、要求の回数が 0。
- F-4・F-5・F-6: 記録した要求が `POST`、`Content-Type`・`Accept` が §5.2 のとおり、本文の `token`・`token_type_hint`。Basic で client_id `a:b`、secret `p%q r` のとき、`Authorization` が `Basic YSUzQWI6cCUyNXErcg==`（`a%3Ab:p%25q+r` の base64）と等しい。Post で本文に `client_id`・`client_secret` があり `Authorization` がない。
- F-7: 401、500、302（`Location` 付き。追わないこと）、本文の上限超え（`max_body_bytes(100)` と 101 バイト）、`not json`、`[]`、`{}`、`{"active":"true"}`、タイムアウト（`http_timeout(100ms)` と応答しないハンドラ）で `Err`、`source` が対応する `IntrospectionError`（`Status`・`TooLarge`・`InvalidResponse` の reason・`Timeout`）。
- F-8: `Url` で、メタデータへの要求が 0 回。
- N-3（`verify.rs`）: `Url` で同じトークンを 2 回検証すると、Introspection の要求が 2 回。
- F-9: パス付きの issuer（`http://127.0.0.1:<port>/tenant/a/`）で `/.well-known/oauth-authorization-server/tenant/a` に要求が来る。2 回の検証でメタデータの取得が 1 回、Introspection の要求が 2 回。時計を `cache_ttl` 進めるとメタデータを取り直す。
- F-10: `issuer` 不一致、`introspection_endpoint` なし、`introspection_endpoint` が `http://api.example/introspect`（ループバックでない http）で `Err`、`source` が `InvalidMetadata` の対応する reason。メタデータの取得を失敗させた直後の 2 回目は取得せずに `Unavailable`（`url` がメタデータの URL）、`min_refetch_interval` 進めると取得する。
- F-11・F-12: §5.1 の各行で `build` のエラー。`http://localhost:1/introspect`・`http://127.0.0.2/introspect`・`http://[::1]:1/introspect` は可、`http://example.com/introspect`・`https://u:p@a.example/introspect`・`https://a.example/introspect#x` は不可。`Discover` で issuer `https://a.example?x=1` は不可。
- F-13: `warm_up` がメタデータの取得を 1 回行い、その後の検証でメタデータを取得しない。取得失敗で `Err`、その直後の `warm_up` は取得せずに `Unavailable`。`Url` では要求が 0 回。
- F-14（`crates/bearer/src/server_url.rs` と `crates/bearer/src/scope.rs` の `#[cfg(test)] mod tests`）: `check_server_url` の各規則と reason、`authorization_server_metadata_url` の 4 例（`komainu-bearer-jwt` 設計書 §5.5 の表）、`parse_scope` は `None` → 空集合、`Some("a b")` → `{a, b}`、`Some("a  b")`・`Some(" a")`・`Some("")`・`Some("a\"b")` → `None`。`cargo test -p komainu-bearer-jwt` が通る。
- N-2: client secret `s3cr3t-value` とトークン `tok-value` で、`Status`（401）と `Transport` の失敗の `VerifyError`、`BuildError`、`IntrospectionVerifier`・`IntrospectionVerifierBuilder`・`ClientCredentials` の `Debug` のどれにも `s3cr3t-value` と `tok-value` が含まれない。

結合テスト `crates/http/tests/bearer_introspection.rs`（F-15）: AS は `crates/http/tests/common/mod.rs` の `Harness::new()`（`BASE` は `https://auth.example.com`。不透明トークンなので署名鍵の設定は要らない）で作る。時計の包み方は `crates/http/tests/bearer_jwt.rs` に倣う。

1. アプリのクライアント（`confidential(&[GrantType::ClientCredentials])`、`redirect_uris` は空、`access_token_audiences` に `https://api.example`、トークンは既定の不透明形式）と、RS のクライアント（`confidential(&[GrantType::ClientCredentials])`、`introspection_allowed = true`、`introspection_resources` に `https://api.example`）を登録する。RS の client_id と secret は、`crates/http/tests/introspect.rs` の登録と同じ方法で得る。
2. アプリのクライアントで `/token`（`client_credentials`）からトークンを得る。
3. `h.router` を `axum::serve` で `127.0.0.1:0` に出す（`tokio::spawn`）。
4. `IntrospectionVerifier::builder(IntrospectionEndpoint::Url(format!("http://127.0.0.1:{port}/introspect")), ClientCredentials::new(rs_id, rs_secret)).clock(...)` を `BearerLayer`（`BearerConfig::new("https://api.example")`）に渡した保護ルートを作る。時計は `env.clock` を包んで `komainu_bearer::Clock` を実装した型（`bearer_jwt.rs` の `EnvClock` と同じ形）。
5. 保護ルートが 200 で、`client_id` がアプリのクライアントで `subject` が `None`。`/revoke` で失効させた直後は 401。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2 --> T3 --> T4 --> T5
```

### T1. 共通部品を `komainu-bearer` に移す

- 依存: なし
- 対象: `crates/bearer/src/{lib,clock,server_url,scope}.rs`、`crates/bearer-jwt/src/{lib,verifier,fetch,claims}.rs`（`clock.rs`・`url_rules.rs` は削除）、`CHANGELOG.md`（`## [Unreleased]` の `### Added` に、`komainu-bearer` の `Clock`・`SystemClock`・`ServerUrlKind`・`check_server_url`・`authorization_server_metadata_url`・`parse_scope` を 1 項目で。`komainu_bearer_jwt::Clock`・`SystemClock` が `komainu_bearer` のものの再エクスポートになったことは、同じ `## [Unreleased]` の既存の `### Changed` に 1 項目で）
- 内容: §4.1。F-14、N-5
- 完了条件: §5.6 の F-14 のテストが通る。`komainu-bearer-jwt` の既存のテストが変更なしに通る（テストの `use` も変えない）。`crates/bearer/Cargo.toml` の `[dependencies]` が変わらない
- 検証: `cargo test -p komainu-bearer -p komainu-bearer-jwt`、`cargo clippy -p komainu-bearer -p komainu-bearer-jwt --all-targets -- -D warnings`、`cargo doc -p komainu-bearer -p komainu-bearer-jwt --no-deps`

### T2. crate の骨組みと、URL を直接指定した Introspection

- 依存: T1
- 対象: `Cargo.toml`（`members` と `[workspace.dependencies]` に `komainu-bearer-introspection = { path = "crates/bearer-introspection", version = "0.1.0-alpha.3" }`）、`crates/bearer-introspection/Cargo.toml`（`description`、`readme = "README.md"`、`keywords`、`categories` は `komainu-bearer-jwt` に倣う。`[lints] workspace = true`）、`crates/bearer-introspection/README.md`（この時点では概要の数行。T5 で仕上げる）、`crates/bearer-introspection/src/{lib,error,verifier,response,endpoint,http}.rs`、`crates/bearer-introspection/tests/common/mod.rs`、`crates/bearer-introspection/tests/build.rs`、`crates/bearer-introspection/tests/verify.rs`
- 内容: §4.2 の型すべて（`IntrospectionError` の全バリアントを含む）、§5.1、§5.2、§5.3、§5.5。`endpoint.rs` の `EndpointResolver` はこの時点では `Fixed` だけを扱い、`Discover` の `build`（issuer の検査を含む）は成功させ、`endpoint()` は `Err(IntrospectionError::Unavailable { url })` を返す仮の実装でよい（T3 で置き換える）。T2 の `Discovery` はメタデータの URL だけを持ち、`cache_ttl` などの値と状態は T3 で足す（使われないフィールドで clippy の警告を出さないため）。`warm_up` も公開 API として置き、`Url` では `Ok(())`、`Discover` では `endpoint()` を呼ぶ（T3 で本実装になる）。F-1〜F-8、F-11・F-12 の `build` の検査（`Url` の URL と `Discover` の issuer）、N-2、N-3（`Url`）
- 完了条件: §5.6 の F-1〜F-8、F-11・F-12（`build` の検査）、N-2、N-3（`verify.rs`）のテストが通る。N-1 の `cargo tree` の確認が通る
- 検証: `cargo test -p komainu-bearer-introspection`、`cargo clippy -p komainu-bearer-introspection --all-targets -- -D warnings`、`cargo doc -p komainu-bearer-introspection --no-deps`、N-1 のコマンド

### T3. メタデータからの発見

- 依存: T2
- 対象: `crates/bearer-introspection/src/endpoint.rs`、`crates/bearer-introspection/src/verifier.rs`（`warm_up`）、`crates/bearer-introspection/tests/common/mod.rs`（偽の AS にメタデータを足す）、`crates/bearer-introspection/tests/discover.rs`
- 内容: §5.4、`warm_up` の本実装。F-9、F-10、F-11（メタデータの値）、F-13
- 完了条件: §5.6 の F-9・F-10・F-13 のテストが通る
- 検証: `cargo test -p komainu-bearer-introspection`、`cargo clippy -p komainu-bearer-introspection --all-targets -- -D warnings`

### T4. komainu の `/introspect` での結合テスト

- 依存: T3
- 対象: `crates/http/Cargo.toml`（dev-dependencies に `komainu-bearer-introspection`）、`crates/http/tests/bearer_introspection.rs`
- 内容: §5.6 の結合テスト。F-15
- 完了条件: テストが通る
- 検証: `cargo test -p komainu-http --test bearer_introspection`

### T5. ドキュメントとリリース設定

- 依存: T4
- 対象: `crates/bearer-introspection/README.md`、`crates/bearer-jwt/README.md`、`README.md`、`docs/security/rfc7662.md`、`CHANGELOG.md`、`scripts/release.py`
- 内容:
  - crate の README（英語。`#![doc = include_str!]` で rustdoc になるので、例は ` ```rust,no_run ` でコンパイルが通る形にする）: 用途、`BearerLayer` と組み合わせる最小の例（`IntrospectionEndpoint::Discover`、`ClientCredentials::new`、`warm_up`）、2 つの `IntrospectionEndpoint`、2 つの `ClientAuthMethod`、AS 側の登録（`komainu client create --introspection-allowed --introspection-resource URI`。`ClientSecretPost` を使うなら `--auth-method client_secret_post` で登録し、方式が食い違うと 401 になること）、応答をキャッシュしないこと（失効がすぐ届く。往復を避けたいなら `komainu-bearer-jwt`）、`subject` と `exp` の写し（§5.3）、エラーと 500 の関係、URL の制約と SSRF 対策をしない理由
  - `crates/bearer-jwt/README.md`: 時計（`Clock`）が `komainu-bearer` のものであることと、失効を届けたいときの案内に `komainu-bearer-introspection` を挙げる（該当する記述があれば）
  - ルートの README: 「## Crates」の表で `komainu-bearer-jwt` の行の後に `komainu-bearer-introspection` の行を足す。機能一覧の「Token introspection endpoint (`POST /introspect`, …)」の項目の末尾に、RS 側は `komainu-bearer-introspection` の `IntrospectionVerifier` を使えることを 1 文足す
  - `docs/security/rfc7662.md`: 表の末尾に「— | A resource server checks tokens through the endpoint」の行（Status `Met`、Notes に `komainu-bearer-introspection` の `IntrospectionVerifier`（[verifier.rs](../../crates/bearer-introspection/src/verifier.rs)）が行うこと: client secret での認証、`active` と §5.3 の検査、キャッシュしないこと）を足し、冒頭の Checked on を更新する
  - `CHANGELOG.md` の `## [Unreleased]` `### Added` に、`komainu-bearer-introspection` crate（`IntrospectionVerifier`、`IntrospectionVerifierBuilder`、`IntrospectionEndpoint`、`ClientCredentials`、`ClientAuthMethod`、`BuildError`、`IntrospectionError`）を 1 項目で
  - `scripts/release.py` の `ORDER` で `"komainu-bearer-jwt"` の直後に `"komainu-bearer-introspection"` を足す
- 完了条件: N-4 のコマンドと `python3 -m unittest discover -s scripts -p 'test_*.py'` が通る
- 検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo test --workspace --features pg-tests`、`cargo test -p komainu-bearer-introspection --doc`、`python3 -m unittest discover -s scripts -p 'test_*.py'`

## 7. 未決事項

なし
