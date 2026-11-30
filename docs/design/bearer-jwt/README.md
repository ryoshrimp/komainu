# リソースサーバー向け JWT アクセストークン検証器（RFC 9068）設計書

- 状態: レビュー済み
- 最終更新: 2026-11-30
- 関連: [Issue #71](https://github.com/ryoshrimp/komainu/issues/71)、[Issue #11](https://github.com/ryoshrimp/komainu/issues/11)（Bearer トークンヘルパー）、[Issue #70](https://github.com/ryoshrimp/komainu/issues/70)（Introspection の検証器。本書と同じ置き方を想定）、[RFC 9068 §4](https://www.rfc-editor.org/rfc/rfc9068#section-4)、[RFC 8414 §3](https://www.rfc-editor.org/rfc/rfc8414#section-3)、[Bearer トークンヘルパー設計書](../bearer-token/README.md)、[JWT アクセストークン設計書](../jwt-access-tokens/README.md)、[JOSE 設計書](../jose/README.md)

## 1. 概要

komainu が発行する JWT アクセストークン（RFC 9068）を、別プロセスのリソースサーバー（RS）が AS に問い合わせずに手元で検証できるようにする。そのための `komainu_bearer::TokenVerifier` の実装 `JwtVerifier` を、新しい crate `komainu-bearer-jwt` として提供する。

- 検証は RFC 9068 §4 の手順に沿う（`typ`、許可したアルゴリズム、署名、`iss`、`aud`、`exp`）。JWT の処理には `komainu-jose` を使う。
- 鍵の入手方法は 3 通りから選ぶ。`jwks_uri` を直接指定する、issuer の AS メタデータ（RFC 8414）から `jwks_uri` を見つける、`JwkSet` を直接渡す。取得した鍵はキャッシュし、未知の `kid` のときに取り直す。
- 手元で検証するので、失効したトークンは期限まで受け入れる。寿命を短くする前提であることをドキュメントに書く。

## 2. 要件

### 2.1 利用者と目的

| 利用者 | 目的 |
|---|---|
| 別プロセスの RS の開発者 | `BearerLayer` の検証器を `JwtVerifier` にするだけで、komainu が発行した JWT アクセストークンで API を守る |
| Introspection の往復を避けたい RS の開発者 | 要求ごとに AS へ問い合わせず、公開鍵だけで検証する |
| セキュリティの確認者 | RFC 9068 §4 の検証手順を、どのコードが担うかを一覧で確かめる |

### 2.2 スコープ

やること:

- 新しい crate `crates/bearer-jwt`（パッケージ名 `komainu-bearer-jwt`）。内容は §4.1 の公開 API 全部
- RFC 9068 §4 の検証と、クレームから `VerifiedToken` への写し（§5.3）
- 鍵の入手: `jwks_uri` の直接指定、RFC 8414 のメタデータからの発見、静的な `JwkSet`。キャッシュと未知の `kid` での取り直し（§5.4）
- `komainu-jose` に、署名を確かめずにヘッダーを読む関数 `jws::peek_header` を足す（§4.2）
- `komainu-http` の結合テストで、komainu が実際に発行した JWT を検証する
- crate の README、ルートの README、`docs/security/rfc9068.md`、CHANGELOG、`scripts/release.py`、ワークスペースの `Cargo.toml` の更新

やらないこと:

- ファサード crate `komainu` からの再エクスポート（別プロセスの RS が AS 一式に依存しなくて済むよう、直接依存してもらう）
- 失効の検知（Introspection は #70 で扱う）
- SSRF 対策としての宛先アドレスの制限。URL は RS の運用者が設定する値なので、プライベートアドレスの AS も使えるようにする（§3.1）
- `Cache-Control` など応答ヘッダーによるキャッシュ期間の決定。期間は設定値だけで決める
- 鍵の取得を裏で定期的に行うこと。取得は要求をきっかけに行う
- 期限の切れたキャッシュの鍵を、取得に失敗したときに使い続けること
- `nbf`・`iat`・`jti` の必須化、`auth_time`・`acr` などの任意クレームの読み取り
- RS256 と ES256 以外のアルゴリズム（`komainu-jose` が扱わない）、JWE

### 2.3 機能要件

用語:

- **issuer**: 設定で渡す AS の識別子。JWT の `iss` と、メタデータの `issuer` との照合に使う。
- **resource**: この RS の Resource URI。JWT の `aud` に含まれることを確かめる。`BearerConfig::new` に渡す値と同じにする。
- **許可アルゴリズム**: 設定で渡す、受け入れる `alg` の集合。
- **鍵の取得**: `jwks_uri` の JWKS を HTTP で取ること。`KeySource::Discover` では、その前にメタデータを取ることも含む。

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 正しいトークンを受け入れる | 許可アルゴリズムの鍵で署名され、ヘッダーの `typ` が `at+jwt`、`iss` が issuer と一致し、`aud` が resource を含み、`exp` が未来で、`client_id` と `sub` を持つトークンは `Ok(Some(_))`。`typ` は大文字小文字を区別せず、`application/at+jwt` も可 |
| F-2 | 不正なトークンは `Ok(None)` | 署名不正、`typ` の欠落・不一致、許可アルゴリズム外の `alg`（`none`、`HS256` を含む）、`iss` 不一致、`aud` が resource を含まない、期限切れ（leeway を超えた）、`nbf` が未来（leeway を超えた）、`iat` が未来（leeway を超えた）、`client_id`・`sub`・`exp`・`iss`・`aud` の欠落、型の誤り、`crit` か `cty` ヘッダーがある、JWS として壊れている、長さが上限を超えるトークンは、どれも `Ok(None)` |
| F-3 | クレームの写し | §5.3 のとおり。`sub` が `client_id` と等しいとき `subject` は `None`、それ以外は `Some(sub)`。`scope` がなければ `scopes` は空集合。`aud` が文字列なら 1 件、配列なら順序のまま。`expires_at` は `exp` |
| F-4 | `jwks_uri` を直接指定 | `KeySource::JwksUri` のとき、最初の検証で `jwks_uri` を 1 回取得し、TTL の間は取得しない |
| F-5 | メタデータから発見 | `KeySource::Discover` のとき、§5.5 の URL からメタデータを取り、`issuer` が issuer と一致すれば `jwks_uri` を使う。メタデータも TTL の間は取得しない |
| F-6 | 静的な鍵 | `KeySource::Static` のとき、HTTP の取得を一切しない。未知の `kid` は `Ok(None)` |
| F-7 | 未知の `kid` で取り直す | キャッシュの鍵で `kid` に合う鍵（`kid` がなければ同じアルゴリズムの鍵）がないとき、最後の取得から `min_refetch_interval` 以上経っていて、実行中の取得もなければ JWKS を取り直して、もう一度検証する。経っていないか実行中の取得があれば、取り直さず、その完了も待たずに `Ok(None)`。`Discover` でメタデータの取り直しが早すぎて JWKS を取れないときも `Ok(None)`。取り直しても見つからなければ `Ok(None)` |
| F-8 | 取得の失敗は `Err` | 接続失敗、タイムアウト、200 以外の状態（3xx を含む）、本文の上限超え、JSON でない本文、許可アルゴリズムの鍵が 0 件の JWKS（鍵が 0 件の場合を含む）、`issuer` の不一致や `jwks_uri` の欠落したメタデータは、`Err(VerifyError)`。`VerifyError` の `source` は `KeyFetchError` |
| F-9 | 鍵がない間の失敗を繰り返さない | 有効なキャッシュがなく、最後の取得から `min_refetch_interval` 未満のときは、取得せずに `Err(VerifyError)`（`KeyFetchError::Unavailable`） |
| F-10 | URL の制約 | issuer（`Discover` のときだけ）と `jwks_uri`（直接指定とメタデータの値の両方）は `https`、またはループバック（`localhost`、`127.0.0.0/8`、`[::1]`）の `http` だけを許す。userinfo や fragment があれば不可。issuer は query も不可。設定の違反は `build` のエラー、メタデータの値の違反は F-8 |
| F-11 | 許可アルゴリズムは必須 | `algorithms` を 1 件も指定しないと `build` が `BuildError::NoAlgorithms` |
| F-12 | 設定値の検査 | §5.1 の範囲外の設定値は `build` が `BuildError::InvalidSetting` |
| F-13 | 事前の取得 | `warm_up` は、キャッシュが有効ならそのまま、なければ取得して `Ok(())`。取得の失敗は `Err(KeyFetchError)`。`Static` では何もしない |
| F-14 | ヘッダーを読む | `komainu_jose::jws::peek_header` は、署名を確かめずにヘッダーを返す。`jws::verify` が `Malformed`・`UnsupportedAlgorithm`・`UnsupportedHeader("crit")` にする入力（署名の検証で決まるものを除く）では、同じエラーを返す |
| F-15 | komainu の JWT を検証できる | komainu が `client_credentials` で発行した JWT を、`/jwks` の内容で `BearerLayer` + `JwtVerifier` が受け入れ、`/revoke` で失効させた後も受け入れる（失効が届かないことの確認） |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 依存 | `komainu-bearer-jwt` の normal 依存の komainu crate は `komainu-bearer` と `komainu-jose` だけ。外部 crate はワークスペースの依存だけを使い、新しい外部 crate を足さない。`komainu-bearer` の依存は変えない（bearer の N-2 を保つ） | `cargo tree -p komainu-bearer-jwt -e normal --depth 1 --prefix none \| grep '^komainu-'` が `komainu-bearer-jwt`・`komainu-bearer`・`komainu-jose` だけを出す。`cargo tree -p komainu-bearer -e normal --prefix none \| tail -n +2 \| grep '^komainu-'` が何も出さない |
| N-2 | 秘密を漏らさない | `KeyFetchError`・`BuildError`・`VerifyError` の `Display` と `Debug` にトークンを含めない。この crate はトークンをログに出さない | §5.6 の単体テスト（トークンを含む失敗の `Display` を確かめる）とコードレビュー |
| N-3 | 取得の回数 | 同じ時点で `Ok(None)` になる未知の `kid` の要求が何件来ても、JWKS の取得は `min_refetch_interval` ごとに高々 1 回 | §5.6 の単体テスト（取得回数を数えるサーバー） |
| N-4 | 品質ゲート | `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo test --workspace --features pg-tests` が通る。`#![deny(missing_docs)]` | コマンド（pg-tests は Docker 必須。なければ `--features pg-tests` を外して実行し、その旨を記録する） |
| N-5 | 失効の説明 | crate の README と `docs/security/rfc9068.md` に「手元の検証では失効を検知できない。期限（`access_token_ttl_secs`）まで受け入れるので寿命を短くするか、Introspection を使う」旨が書かれている | 目視 |

### 2.5 前提と制約

- Rust（`rust-toolchain.toml` の版）、edition 2024。ワークスペースの `[workspace.lints]` に従う（`unsafe_code = "forbid"`、clippy `all = "warn"`、CI は `-D warnings`）。
- 新しい外部 crate を足さない。使うもの: `komainu-bearer`、`komainu-jose`、`reqwest`（ワークスペースの `default-features = false, features = ["rustls"]` のまま）、`url`、`serde`、`serde_json`、`time`、`thiserror`。dev-dependencies は `tokio`（`macros`、`rt-multi-thread`、`net`）、`axum`、`tower`（`util`）、`ddd-toolkit`（テストの鍵の読み込みに `Secret` が要るなら。`komainu_jose::Secret` の再エクスポートで足りるならそれを使う）。
- 公開 API の型の書き方は `komainu-bearer` に合わせる（構築子、`#[non_exhaustive]` のエラー enum、`thiserror`、英語の rustdoc）。ビルダーの setter の名前は §4.1.3 のとおり `with_` を付けない（`komainu_jose::jwt::Validation` と同じ書き方）。
- `komainu-jose` の `jwt::decode` は `alg` と期待値を照合しない。許可アルゴリズムの鍵だけを渡すことで照合する（README の注意書きと同じ）。
- コミットの本文に `Refs #71` を付ける。

## 3. 全体構成

```mermaid
graph LR
  RS[RS のハンドラ] --> L[komainu_bearer::BearerLayer]
  L -->|TokenVerifier::verify| V[JwtVerifier]
  V --> J[komainu_jose::jws::peek_header / jwt::decode]
  V --> K[KeyStore（キャッシュ）]
  K -->|reqwest GET| M[AS のメタデータ]
  K -->|reqwest GET| W[AS の jwks_uri]
```

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| `JwtVerifier`・`JwtVerifierBuilder` | 設定の検査と、RFC 9068 §4 の検証、`VerifiedToken` への写し | `crates/bearer-jwt/src/verifier.rs`、`crates/bearer-jwt/src/claims.rs` | §5.1〜§5.3 |
| `KeyStore`（crate 内） | 鍵の入手とキャッシュ、メタデータの発見、HTTP 取得 | `crates/bearer-jwt/src/keys.rs`、`crates/bearer-jwt/src/fetch.rs` | §5.4、§5.5 |
| URL の検査（crate 内） | F-10 の規則 | `crates/bearer-jwt/src/url_rules.rs` | §5.5 |
| エラー | `BuildError`・`KeyFetchError` | `crates/bearer-jwt/src/error.rs` | §4.1 |
| 時計 | `Clock` と `SystemClock` | `crates/bearer-jwt/src/clock.rs` | §4.1 |
| `jws::peek_header` | 署名を確かめずにヘッダーを読む | `crates/jose/src/jws.rs` | §4.2 |

依存の向き: `komainu-bearer-jwt` → `komainu-bearer`、`komainu-jose`。`komainu-http` → `komainu-bearer-jwt` は dev-dependency（結合テスト）だけ。

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| 置き場所 | 新しい crate `komainu-bearer-jwt` | `komainu-bearer` の「他の komainu crate に依存しない・新しい依存を足さない」方針を保てる。#70 の Introspection 検証器も同じ形にできる | `komainu-bearer` の `jwt` feature（feature で依存が変わる）、`komainu-jose` に置く（汎用の JOSE crate が bearer に依存する） |
| JWT の処理 | `komainu-jose` | ワークスペースにあり、AS の発行と同じ実装。`typ` の比較規則（大文字小文字、`application/`）も同じ | `jsonwebtoken`（dev-dependency にはあるが、normal 依存に足すと新しい依存になる） |
| HTTP クライアント | `reqwest`（ワークスペースの設定） | すでに `komainu-adapter-http` と server が使っている | `komainu-adapter-http` を使う（application と domain に依存する。SSRF 対策が RS の用途に合わない） |
| 鍵の入手 | `jwks_uri` の直接指定、RFC 8414 の発見、静的な `JwkSet` | 発見なら issuer だけで設定でき、AS の `jwks_uri` の変更にも追従する。静的な鍵はオフラインの RS とテストで使う | 発見だけ（AS がメタデータを出さない構成で使えない） |
| キャッシュ | TTL 3600 秒、最短再取得 60 秒、同時の取り直しを 1 回にまとめる。期限切れの鍵は使わない | AS 側の `JwksResolver`（`crates/application/src/assertion/jwks.rs`）と同じ方針で、挙動を説明しやすい。期限切れの鍵を使わないので、退役した鍵を長く信じない | 取得に失敗したら古い鍵を使い続ける（AS の障害に強いが、退役した鍵を信じる）、`Cache-Control` に従う（AS の応答次第で振る舞いが変わる） |
| 取得の契機 | 要求のとき（遅延取得）と `warm_up` | 裏のタスクを持たず、ランタイムに依存しない。起動時に確かめたい RS は `warm_up` を呼べる | 裏で定期取得（タスクの寿命管理が要る） |
| 許可アルゴリズム | 必須指定、既定なし | AS の `[signing] algorithms` とクライアントの `access_token_signing_alg` に合わせて、運用者に必ず選ばせる | 既定 RS256（ES256 だけの AS で誤設定に気づきにくい）、既定で両方（限定の意味が薄い） |
| `subject` の写し | `sub == client_id` なら `None` | `komainu_http::TokenServiceVerifier`（client_credentials で `None`）と結果をそろえ、検証器を入れ替えてもハンドラが変わらない。komainu の client_id と利用者 ID は衝突しない（`docs/security/rfc9068.md` §2.2） | 常に `Some(sub)`（実装ごとに結果がずれる） |
| URL の制約 | `https`、またはループバックの `http`。宛先アドレスは制限しない。リダイレクトは追わない | URL は運用者の設定なので SSRF の入口にならない。社内ネットワークの AS も使える。平文で鍵を取る構成は防ぐ | `komainu-adapter-http` と同じ SSRF 対策（社内の AS が使えない）、制約なし |
| プロキシ | reqwest の既定（環境変数のプロキシに従う） | RS の配置先の通常の HTTP 設定で AS に届く | `no_proxy`（AS 側は SSRF 対策で使うが、RS には不要） |
| 時刻 | crate の `Clock` trait、既定は `SystemClock` | 期限とキャッシュのテストで時刻を進めたい。`komainu-application` の `Clock` は依存できないので同じ形で別に持つ | `OffsetDateTime::now_utc` の直呼び（テストできない） |

### 3.2 主要な流れ

```mermaid
sequenceDiagram
  participant L as BearerLayer
  participant V as JwtVerifier
  participant K as KeyStore
  participant AS as 認可サーバー
  L->>V: verify(token)
  V->>V: peek_header（alg が許可外なら Ok(None)）
  V->>K: cached()
  alt キャッシュが有効
    K-->>V: 鍵
  else 期限切れ・未取得
    K->>AS: GET メタデータ（Discover でメタデータも期限切れのとき）
    K->>AS: GET jwks_uri
    K-->>V: 鍵（失敗なら Err）
  end
  V->>V: 許可アルゴリズムの鍵に絞って jwt::decode
  alt KeyNotFound（未知の kid）
    V->>K: refresh()
    K->>AS: GET jwks_uri（最短再取得の間隔を過ぎていれば）
    K-->>V: 鍵 / 取り直せない
    V->>V: もう一度 jwt::decode
  end
  V-->>L: Ok(Some(VerifiedToken)) / Ok(None) / Err
```

## 4. コンポーネント間の契約

### 4.1 `komainu-bearer-jwt` の公開 API

`crates/bearer-jwt/src/lib.rs` の公開物は次だけにする。

```rust
#![doc = include_str!("../README.md")]
#![deny(missing_docs)]

pub use komainu_jose::{Algorithm, JwkSet};

pub use clock::{Clock, SystemClock};
pub use error::{BuildError, KeyFetchError};
pub use verifier::{JwtVerifier, JwtVerifierBuilder, KeySource};
```

`Algorithm` と `JwkSet` を再エクスポートするので、利用者は `komainu-jose` に直接依存しなくてよい。

#### 4.1.1 時計

```rust
/// The current time. Implement it to control time in tests.
pub trait Clock: Send + Sync + 'static {
    /// The current time in UTC.
    fn now(&self) -> OffsetDateTime;
}

/// `OffsetDateTime::now_utc()`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock { /* OffsetDateTime::now_utc() */ }
```

#### 4.1.2 鍵の入手方法

```rust
/// Where the verifier gets the authorization server's public keys.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum KeySource {
    /// Fetches the JWKS at this URL (the authorization server's `jwks_uri`).
    JwksUri(String),
    /// Fetches the authorization server metadata (RFC 8414) of the issuer and uses its
    /// `jwks_uri`.
    Discover,
    /// Uses these keys and never fetches anything.
    Static(JwkSet),
}
```

#### 4.1.3 検証器と設定

```rust
/// A [`TokenVerifier`](komainu_bearer::TokenVerifier) for RFC 9068 JWT access tokens, checked
/// locally with the authorization server's public keys. Cloning shares the key cache.
#[derive(Clone)]
pub struct JwtVerifier { /* Arc<Inner> */ }

impl std::fmt::Debug for JwtVerifier { /* issuer, resource, algorithms, source の種類だけ */ }

impl JwtVerifier {
    /// `issuer` is compared byte for byte with `iss` (and with the metadata's `issuer` for
    /// [`KeySource::Discover`]). `resource` is this resource server's Resource URI and must be
    /// in `aud`; give it the same value as `BearerConfig::new`.
    pub fn builder(
        issuer: impl Into<String>,
        resource: impl Into<String>,
        source: KeySource,
    ) -> JwtVerifierBuilder;

    /// Makes sure that keys are cached: does nothing while the cache is valid, fetches
    /// otherwise. Does nothing for [`KeySource::Static`]. Call it at start-up to fail early.
    pub async fn warm_up(&self) -> Result<(), KeyFetchError>;
}

impl komainu_bearer::TokenVerifier for JwtVerifier { /* §5.2 */ }

/// Settings of [`JwtVerifier`]. Every setter replaces the previous value.
#[derive(Debug, Clone)]
pub struct JwtVerifierBuilder { /* ... */ }

impl JwtVerifierBuilder {
    /// The accepted `alg` values. Required: [`build`](Self::build) fails without at least one.
    /// Duplicates are ignored.
    pub fn algorithms(self, algorithms: impl IntoIterator<Item = Algorithm>) -> Self;
    /// Clock skew allowance for `exp`, `nbf` and `iat`. Default 60 s, at most 3600 s.
    /// Sub-second parts are dropped.
    pub fn leeway(self, leeway: std::time::Duration) -> Self;
    /// Longest token accepted, in bytes. Default 8192, at least 1.
    pub fn max_token_len(self, len: usize) -> Self;
    /// How long fetched keys (and metadata) are used. Default 3600 s, at least 1 s.
    pub fn cache_ttl(self, ttl: std::time::Duration) -> Self;
    /// Shortest time between two fetches of the same document. Default 60 s, at least 1 s and
    /// at most `cache_ttl`.
    pub fn min_refetch_interval(self, interval: std::time::Duration) -> Self;
    /// Limit for one HTTP exchange, from connecting to reading the body. Default 5 s, more
    /// than 0.
    pub fn http_timeout(self, timeout: std::time::Duration) -> Self;
    /// Largest response body, in bytes. Default 65536, at least 1.
    pub fn max_body_bytes(self, bytes: usize) -> Self;
    /// The clock. Default [`SystemClock`].
    pub fn clock(self, clock: std::sync::Arc<dyn Clock>) -> Self;
    /// Checks the settings (§5.1) and builds the verifier. Fetches nothing.
    pub fn build(self) -> Result<JwtVerifier, BuildError>;
}
```

`JwtVerifierBuilder` が `Debug` を derive できるよう、`clock` は `Debug` を手で実装したラッパーに持つか、`JwtVerifierBuilder` の `Debug` を手で書いて `clock` を省く（どちらでもよい）。

#### 4.1.4 エラー

```rust
/// An invalid [`JwtVerifierBuilder`] setting.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BuildError {
    /// The issuer is empty.
    #[error("issuer must not be empty")]
    EmptyIssuer,
    /// The resource is empty.
    #[error("resource must not be empty")]
    EmptyResource,
    /// No algorithm was given.
    #[error("at least one algorithm must be allowed")]
    NoAlgorithms,
    /// The static key set has no key of an allowed algorithm.
    #[error("the static key set has no key of an allowed algorithm")]
    NoUsableStaticKey,
    /// A URL breaks the rules (§5.5). `field` is "issuer" or "jwks_uri".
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

/// Fetching the keys failed. It is the source of the `VerifyError` that
/// [`JwtVerifier`] returns, so the layer answers 500. It never holds a token.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum KeyFetchError {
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
    /// The status was not 200 (redirects are not followed).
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
    /// The metadata is not usable. `reason` is one of the fixed strings of §5.5.
    #[error("authorization server metadata at {url} is invalid: {reason}")]
    InvalidMetadata {
        /// The requested URL.
        url: String,
        /// Why it was rejected.
        reason: &'static str,
    },
    /// The body is not a JWKS (RFC 7517 §5), or has no key of an allowed algorithm.
    #[error("JWKS at {url} is invalid")]
    InvalidJwks {
        /// The requested URL.
        url: String,
    },
    /// There are no valid keys, and the last fetch started less than `min_refetch_interval`
    /// ago.
    #[error("no valid keys; the last fetch was too recent to try again")]
    Unavailable,
}
```

`verify` が `Err` を返すときは `VerifyError::new(key_fetch_error)` で包む。

### 4.2 `komainu_jose::jws::peek_header`（komainu-jose）

`crates/jose/src/jws.rs` に足す公開関数。

```rust
/// Reads the header of a JWS Compact string **without verifying the signature**.
///
/// Use it only to decide how to verify (which key, which algorithm). Fails like
/// [`verify`] does before it looks at the keys: `Malformed` for the length, the segments,
/// base64url or JSON, `UnsupportedAlgorithm` for `none` and unknown `alg`, and
/// `UnsupportedHeader("crit")`.
pub fn peek_header(token: &str, max_token_len: usize) -> Result<Header, JoseError>;
```

中身は `split(token, max_token_len)` と `parse_header(&header_bytes)` を呼ぶだけにし、`verify` と同じ規則を共有する。`typ` の検査はしない。

## 5. コンポーネント詳細

### 5.1 設定の検査（`JwtVerifierBuilder::build`）

上から順に確かめ、最初に当たったエラーを返す。

| 確かめること | エラー |
|---|---|
| issuer が空 | `EmptyIssuer` |
| resource が空 | `EmptyResource` |
| 許可アルゴリズムが 0 件 | `NoAlgorithms` |
| `leeway` が 3600 秒を超える | `InvalidSetting { name: "leeway" }` |
| `max_token_len` が 0 | `InvalidSetting { name: "max_token_len" }` |
| `cache_ttl` が 1 秒未満 | `InvalidSetting { name: "cache_ttl" }` |
| `min_refetch_interval` が 1 秒未満、または `cache_ttl` を超える | `InvalidSetting { name: "min_refetch_interval" }` |
| `http_timeout` が 0 | `InvalidSetting { name: "http_timeout" }` |
| `max_body_bytes` が 0 | `InvalidSetting { name: "max_body_bytes" }` |
| `Discover` で issuer が §5.5 の規則（issuer 用）に反する | `InvalidUrl { field: "issuer", reason }` |
| `JwksUri` の URL が §5.5 の規則に反する | `InvalidUrl { field: "jwks_uri", reason }` |
| `Static` の `JwkSet` に許可アルゴリズムの鍵がない（0 件を含む） | `NoUsableStaticKey` |
| `JwksUri`・`Discover` で reqwest のクライアントが作れない | `HttpClient(e.to_string())` |

- `Static` のときは reqwest のクライアントを作らない。`Discover` 以外では issuer の URL 形式を確かめない（文字列の比較だけに使う）。
- `cache_ttl`・`min_refetch_interval` は `time::Duration` に直して持つ（`time::Duration::try_from(std)`。失敗は 3600 秒の上限がないので起こらないが、起きたら `InvalidSetting` にする）。`leeway` は `komainu_jose::jwt::Validation::leeway` に渡す。

`Validation` は `build` で 1 度だけ作って持つ: `Validation::new(issuer, resource).require_typ("at+jwt").leeway(leeway).max_token_len(max_token_len)`。

### 5.2 検証の手順（`TokenVerifier::verify`）

`token.as_str()`（`komainu_bearer::BearerToken` の値）を `t` とする。

1. `jws::peek_header(t, max_token_len)` が `Err` なら `Ok(None)`。
2. ヘッダーの `algorithm()` が許可アルゴリズムになければ `Ok(None)`。
3. `KeyStore::cached()` で鍵を得る。`Err(e)` なら `Err(VerifyError::new(e))`。
4. 鍵のうち `algorithm()` が許可アルゴリズムにあるものだけを `Vec<VerifyingKey>` に集め（clone）、`jwt::decode::<AccessTokenClaims>(t, &keys, &validation, clock.now())` を呼ぶ。
5. 結果が `Err(JoseError::KeyNotFound)` で、`KeySource` が `Static` でないとき:
   1. `KeyStore::refresh()` を呼ぶ。`Ok(KeysOutcome::RefetchTooSoon)` なら `Ok(None)`。`Err(e)` なら `Err(VerifyError::new(e))`（`refresh` は `Unavailable` を返さない。§5.4）。
   2. 得た鍵で手順 4 をもう一度行う。
6. `decode` が `Ok(decoded)` なら §5.3 で写す。写せなければ `Ok(None)`。
7. それ以外の `Err`（`KeyNotFound` を含む）は `Ok(None)`。

`clock.now()` は手順 4 の直前に毎回読む。この crate はトークンや失敗の理由をログに出さない（`Err` の内容は `BearerLayer` がログに出す）。

### 5.3 クレームの写し

`decode` の型引数（crate 内）:

```rust
#[derive(serde::Deserialize)]
struct AccessTokenClaims {
    client_id: String,
    #[serde(default)]
    scope: Option<String>,
}
```

`client_id` がない・文字列でないときは `decode` が `InvalidClaim("custom claims")` になり、手順 7 で `Ok(None)` になる。

| `VerifiedToken` のフィールド | 値 | 写せない（`Ok(None)`）とき |
|---|---|---|
| `client_id` | `client_id` | 空文字列 |
| `subject` | `sub` が `client_id` と（バイト単位で）等しければ `None`、それ以外は `Some(sub)` | `sub` がない、空文字列 |
| `scopes` | `scope` を `' '`（U+0020）で分けた集合。`scope` がなければ空集合 | `scope` が空文字列、分けた結果に空の要素がある（先頭・末尾・連続の空白）、要素に RFC 6749 §3.3 の scope-token で許されない文字（`%x21 / %x23-5B / %x5D-7E` 以外）がある |
| `audiences` | `aud` が `Audience::One(s)` なら `vec![s]`、`Many(v)` なら `v`（順序のまま） | （`decode` が resource を含むことを確かめ済み） |
| `expires_at` | `exp` | （`decode` が必須として確かめ済み） |

組み立ては `VerifiedToken::new(client_id, scopes, audiences, exp)` に、`subject` があれば `.with_subject(sub)` を続ける。

### 5.4 鍵のキャッシュ（`KeyStore`、crate 内）

`crates/application/src/assertion/jwks.rs` の `JwksResolver` と同じ振る舞いを、URI 1 つ分で持つ（依存できないので crate 内に書く）。

```rust
pub(crate) enum KeysOutcome {
    Keys(Arc<JwkSet>),
    /// A fetch is running, or a needed fetch (JWKS, or metadata for `Discover`) would start
    /// less than `min_refetch_interval` after the last one, so nothing was fetched.
    RefetchTooSoon,
}

impl KeyStore {
    /// Valid cached keys, or a fetch when there are none.
    pub(crate) async fn cached(&self) -> Result<Arc<JwkSet>, KeyFetchError>;
    /// Fetches the JWKS again unless that is too soon. Never returns `Unavailable`.
    pub(crate) async fn refresh(&self) -> Result<KeysOutcome, KeyFetchError>;
}
```

状態（`std::sync::Mutex` で守る。取得の `await` をまたいでロックを持たない）:

- JWKS: `keys: Option<(Arc<JwkSet>, fetched_at)>`、`last_attempt: Option<OffsetDateTime>`（最後に終わった取得の開始時刻。成否を問わない）、`fetching: usize`（実行中の取得の数）、`generation: u64`。`Discover` で `jwks_uri` が変わったら（§5.5）、`keys` と `last_attempt` を捨て、`fetching` を 0 にし、`generation` を 1 増やす。
- メタデータ（`Discover` だけ）: `jwks_uri: Option<(String, fetched_at)>`、`last_attempt`。メタデータには `fetching` を持たない（同時の取得を 1 回にまとめない。早すぎるかどうかだけで抑える）。

`now` は `clock.now()`。キャッシュが「有効」とは `now - fetched_at < cache_ttl`。「早すぎる」とは `last_attempt` があって `now - last_attempt < min_refetch_interval`。

`jwks_uri` の得方（`Discover` だけ。`JwksUri` は設定の値をそのまま使う）: 有効なメタデータがあればその値。なく、メタデータの取得が早すぎれば「得られない」。それ以外はメタデータを取得する（失敗は `Err`）。

`cached()`:

1. 有効な鍵があればそれを返す。
2. `jwks_uri` を得る。得られなければ `Err(KeyFetchError::Unavailable)`。
3. ロックを取り、その中で一度に: 有効な鍵があればそれを返す。JWKS の取得が早すぎれば `Err(KeyFetchError::Unavailable)`。それ以外は `fetching` を増やし、開始時刻と `generation` をガードに記録する。
4. ロックを外して JWKS を取得し、結果をそのまま返す。実行中の取得は見ない（同時に来た要求はそれぞれ取得する。2 回目以降の取得は `last_attempt` が入るまでの間だけ起こりうる）。

`refresh()`（手順 5 から呼ぶ。キャッシュ済みの鍵で見つからなかった後）:

1. JWKS の取得が早すぎる、または実行中の取得があれば、取得せず、その完了も待たずに `RefetchTooSoon`。
2. `jwks_uri` を得る。得られなければ `RefetchTooSoon`。`Err` はそのまま返す。メタデータの取得で `await` する間に、同時の `refresh()` もここへ来うる（メタデータは重複して取得しうる）。
3. ロックを取り、その中で一度に: 手順 1 の判定（早すぎる、実行中の取得がある）をもう一度行い、当たれば `RefetchTooSoon`。当たらなければ `fetching` を増やし、開始時刻と `generation` をガードに記録する。
4. ロックを外して JWKS を取得し、成功なら `Keys`、失敗なら `Err`。手順 3 の判定と加算を同じロックで行うので、JWKS の取得は N-3 のとおり高々 1 回になる。

取得の後始末は `JwksResolver` の `Fetching` ガードと同じ形にする。ガードは取得の開始時刻と、開始時の `generation` を持つ。future が途中で drop されても、ガードの `generation` が今の値と等しいときだけ次を行う（違えば何もしない）: `fetching` を減らし、`last_attempt` を開始時刻で更新し（より新しい値があればそれを残す）、成功した鍵は「より新しい取得の鍵」がなければ `(keys, started)` で入れる。

`Static` の `KeyStore` は `cached()` で常にその鍵を返す（`refresh()` は呼ばれない）。`warm_up` は `cached()` を呼び、`Err` を返し、`Ok` なら `Ok(())`。

JWKS の本文は `JwkSet::from_json` で読み、失敗か、`algorithm()` が許可アルゴリズムにある鍵が 0 件なら `InvalidJwks`。キャッシュには読んだ `JwkSet` をそのまま入れる。

### 5.5 HTTP の取得とメタデータ

URL の規則（`url::Url::parse` で解析する。失敗は reason `"not a URL"`）:

| 規則 | reason |
|---|---|
| scheme が `https`、または `http` でホストがループバック（ドメインの `localhost` を大文字小文字を区別せず、IPv4 の `127.0.0.0/8`、IPv6 の `::1`） | `"must be https (http only for loopback)"` |
| userinfo（ユーザー名かパスワード）がない | `"must not have userinfo"` |
| fragment がない | `"must not have a fragment"` |
| （issuer だけ）query がない | `"must not have a query"` |

メタデータの URL（RFC 8414 §3.1）: issuer を `Url` に解析し、パスの末尾の `/` を 1 つ以上取り除いたものを `p` とする（`/` だけなら空）。`{scheme}://{host[:port]}/.well-known/oauth-authorization-server{p}`。

| issuer | メタデータの URL |
|---|---|
| `https://auth.example` | `https://auth.example/.well-known/oauth-authorization-server` |
| `https://auth.example/` | `https://auth.example/.well-known/oauth-authorization-server` |
| `https://auth.example/tenant/a/` | `https://auth.example/.well-known/oauth-authorization-server/tenant/a` |
| `http://127.0.0.1:8080` | `http://127.0.0.1:8080/.well-known/oauth-authorization-server` |

メタデータの検査（失敗は `InvalidMetadata { url, reason }`）:

| 確かめること | reason |
|---|---|
| 本文が JSON のオブジェクト | `"not a JSON object"` |
| `issuer` が文字列で、設定の issuer とバイト単位で等しい（RFC 8414 §3.3） | `"issuer does not match"` |
| `jwks_uri` が文字列 | `"missing jwks_uri"` |
| `jwks_uri` が URL の規則（issuer 以外の行）を満たす | `"jwks_uri is not allowed"` |

他のメンバーは読まない。得た `jwks_uri` がキャッシュ中の JWKS の URL と違えば、JWKS の状態を捨ててから取得する。

HTTP の取得（メタデータと JWKS で共通）:

- reqwest の `Client` は `build` で 1 つ作る: `redirect(Policy::none())`、`timeout(http_timeout)`、`user_agent(concat!("komainu-bearer-jwt/", env!("CARGO_PKG_VERSION")))`。
- `GET`、ヘッダー `Accept: application/json`。
- タイムアウト（`reqwest::Error::is_timeout`）は `Timeout`、それ以外の reqwest のエラーは `Transport { message: e.to_string() }`。
- 状態が 200 でなければ `Status`（本文は読まない）。
- `Content-Length` が `max_body_bytes` を超えれば読まずに `TooLarge`。本文は `chunk()` で読み、累計が `max_body_bytes` を超えた時点で `TooLarge`。
- `Content-Type` は確かめない。本文が UTF-8 でなければ、JWKS は `InvalidJwks`、メタデータは `InvalidMetadata { reason: "not a JSON object" }`。

### 5.6 受け入れ条件の補足（テスト）

単体テスト（`crates/bearer-jwt/tests/verify.rs` は `Static` を使うもの、`crates/bearer-jwt/tests/fetch.rs` は偽の AS を使うもの。テスト用の時計と、鍵・トークンを作る補助は `crates/bearer-jwt/tests/common/mod.rs` に置き、偽の AS も T3 で同じモジュールに足す。偽の AS は `tokio::net::TcpListener::bind("127.0.0.1:0")` に axum で `/.well-known/oauth-authorization-server`・`/jwks` を出す偽の AS を立て、応答と取得回数を差し替えられるようにする）。鍵は `komainu_jose::SigningKey::generate_es256()`・`generate_rsa(RsaKeySize::...)`（遅ければ `crates/jose/tests/fixtures/` の PEM を `include_str!` で読む）、トークンは `komainu_jose::jwt::encode` と `SignOptions::new().typ("at+jwt")` で作る。時計はテスト用の `Clock`。

- F-1: ES256 と RS256 のそれぞれで `Ok(Some)`。`typ` が `AT+JWT`・`application/at+jwt` でも通る。
- F-2: 列挙した各ケースで `Ok(None)`。`exp` の境界は、`exp = now - leeway` で `Ok(None)`（`now >= exp + leeway` で期限切れ）、`exp = now - leeway + 1` で `Ok(Some)`。許可外の `alg` は、許可を `[Es256]` にして RS256 の鍵で署名したトークン。`alg: none` と `HS256` は手書きのヘッダーで作る。
- F-3: `sub == client_id` で `subject: None`、異なる値で `Some`。`scope` なしで空集合、`"a b"` で `{a, b}`、`"a  b"`・`" a"`・`""`・`"a\"b"` で `Ok(None)`。`aud` が配列のとき順序が保たれる。
- F-4・F-5: 2 回の検証で JWKS（とメタデータ）の取得が 1 回。時計を `cache_ttl` 進めると取り直す。
- F-5: パス付きの issuer で §5.5 の URL に要求が来る。`issuer` 不一致・`jwks_uri` なし・`jwks_uri` が `http://api.example/jwks`（ループバックでない http）で `Err`、`source` が `InvalidMetadata` の対応する reason。
- F-6: `Static` で取得が 0 回、未知の `kid` で `Ok(None)`。
- F-7・N-3: 鍵をローテーションした JWKS に差し替えると、新しい `kid` のトークンは取り直して `Ok(Some)`。直後（`min_refetch_interval` 未満）の別の未知の `kid` は取得せずに `Ok(None)`。N-3 は次の手順で確かめる: `warm_up` で鍵を取り、時計を `min_refetch_interval` 進め、取得回数の数え始めをここにする。未知の `kid`（JWKS にもない）のトークン 10 件を `futures` なしで `JoinSet` で同時に検証し、どれも `Ok(None)` で、数え始めからの取得は 1 回。
- F-8: 500、302（`Location` 付き。追わないこと）、本文の上限超え（`max_body_bytes(100)` と 101 バイト）、JSON でない本文、`{"keys":[]}`、許可が `[Rs256]` で ES256 の鍵だけの JWKS、タイムアウト（`http_timeout(100ms)` と応答しないハンドラ）で `Err`、`source` が対応する `KeyFetchError`。
- F-9: 取得を失敗させた直後の 2 回目は取得せずに `Unavailable`。`min_refetch_interval` 進めると取得する。
- F-10・F-11・F-12: §5.1 の各行と §5.5 の各規則で `build` のエラー。`http://localhost:1/jwks`・`http://127.0.0.2/jwks`・`http://[::1]:1/jwks` は可、`http://example.com/jwks`・`https://u:p@a.example/jwks`・`https://a.example/jwks#x` は不可。`Discover` で issuer `https://a.example?x=1` は不可、`JwksUri` なら issuer は `not a url` のような値でも可。
- F-13: `warm_up` が取得を 1 回行い、その後の検証で取得しない。取得失敗で `Err`。
- F-14（`crates/jose/src/jws.rs` の単体テスト）: 正しいトークンで `algorithm`・`kid`・`typ` が読める。署名を壊しても読める。`alg: none`、`crit`、セグメント不足、長さの上限超えでそれぞれ `verify` と同じエラー。
- N-2: 署名不正のトークンと取得失敗で、得た `VerifyError` の `Display` と `Debug` にトークンの文字列が含まれない。

結合テスト `crates/http/tests/bearer_jwt.rs`（F-15）: `crates/http/tests/jwt_access_token.rs` と同じ組み立て（`TestEnv::with_signing`、`AppState::with_signing_keys`、`rotate_due`）で AS を作り、JWT クライアント（audience `https://api.example`、RS256）に `client_credentials` で発行する。`GET /jwks` の本文を `oneshot` で取り、`127.0.0.1:0` の axum で `/jwks` として出す。`TestEnv` の時計は `FixedClock`（`crates/testkit/src/env.rs`、2026-01-01 固定）で、発行される `exp` もその時刻が基準なので、検証器にも同じ時刻を渡す: テストの中で `env.clock` を包む型を作って `komainu_bearer_jwt::Clock` を実装し（`komainu_application::Clock` とは別の trait）、`.clock(Arc::new(...))` で渡す。`JwtVerifier::builder(BASE, "https://api.example", KeySource::JwksUri(...)).algorithms([Algorithm::Rs256]).clock(...)` を `BearerLayer` に渡した保護ルートで、200 になり `client_id` が一致し `subject` が `None`。`/revoke` で失効させた後も 200 のまま。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2 --> T3 --> T4 --> T5
```

### T1. `komainu-jose` に `jws::peek_header` を足す

- 依存: なし
- 対象: `crates/jose/src/jws.rs`、`CHANGELOG.md`（`### Added` に 1 行）
- 内容: §4.2。F-14
- 完了条件: §5.6 の F-14 のテストが通る。`verify` の振る舞いは変わらない（既存のテストが通る）
- 検証: `cargo test -p komainu-jose`、`cargo clippy -p komainu-jose --all-targets -- -D warnings`

### T2. crate の骨組み、設定、静的な鍵での検証

- 依存: T1
- 対象: `Cargo.toml`（`members` と `[workspace.dependencies]` に `komainu-bearer-jwt = { path = "crates/bearer-jwt", version = "0.1.0-alpha.3" }`）、`crates/bearer-jwt/Cargo.toml`（`description`、`readme = "README.md"`、`keywords`、`categories` は `komainu-bearer` に倣う。`[lints] workspace = true`）、`crates/bearer-jwt/README.md`（この時点では概要の数行。T5 で仕上げる）、`crates/bearer-jwt/src/{lib,clock,error,verifier,claims,url_rules,keys}.rs`、`crates/bearer-jwt/tests/common/mod.rs`（テスト用の時計、鍵とトークンの補助）、`crates/bearer-jwt/tests/verify.rs`
- 内容: §4.1 の型すべて（`KeyFetchError` の型も含む）、§5.1、§5.2、§5.3、§5.5 の URL の規則。`keys.rs` の `KeyStore` はこの時点では `Static` だけを扱い、`JwksUri`・`Discover` の `build` は成功させ（reqwest のクライアントも作る）、`cached()` は `Err(KeyFetchError::Unavailable)`、`refresh()` は `Ok(RefetchTooSoon)` を返す仮の実装でよい（T3 で置き換える）。F-1〜F-3、F-6、F-10〜F-12、N-2（`build` と検証の部分）
- 完了条件: `Static` を使う F-1・F-2・F-3・F-6 と、F-10・F-11・F-12 のテストが通る。N-1 の `cargo tree` の確認が通る
- 検証: `cargo test -p komainu-bearer-jwt`、`cargo clippy -p komainu-bearer-jwt --all-targets -- -D warnings`、`cargo doc -p komainu-bearer-jwt --no-deps`、N-1 のコマンド

### T3. HTTP の取得、キャッシュ、メタデータの発見

- 依存: T2
- 対象: `crates/bearer-jwt/src/{keys,fetch}.rs`、`crates/bearer-jwt/src/verifier.rs`、`crates/bearer-jwt/tests/common/mod.rs`（偽の AS を足す）、`crates/bearer-jwt/tests/fetch.rs`（偽の AS を使うテスト）
- 内容: §5.4、§5.5（メタデータの URL と検査、HTTP の取得）、§5.2 の手順 5、`warm_up`。F-4、F-5、F-7、F-8、F-9、F-13、N-3、N-2（取得の失敗の部分）
- 完了条件: §5.6 の F-4・F-5・F-7・F-8・F-9・F-13・N-3 のテストが通る
- 検証: `cargo test -p komainu-bearer-jwt`、`cargo clippy -p komainu-bearer-jwt --all-targets -- -D warnings`

### T4. komainu が発行した JWT での結合テスト

- 依存: T3
- 対象: `crates/http/Cargo.toml`（dev-dependencies に `komainu-bearer-jwt`。`tokio` に `net` が要れば足す）、`crates/http/tests/bearer_jwt.rs`（`FixedClock` を包む時計の型を含む）
- 内容: §5.6 の結合テスト。F-15
- 完了条件: テストが通る
- 検証: `cargo test -p komainu-http --test bearer_jwt`

### T5. ドキュメントとリリース設定

- 依存: T4
- 対象: `crates/bearer-jwt/README.md`、`README.md`（「JWT access tokens」の節）、`docs/security/rfc9068.md`、`CHANGELOG.md`、`scripts/release.py`
- 内容:
  - crate の README（英語。`#![doc = include_str!]` で rustdoc になるので、例は ` ```rust,no_run ` でコンパイルが通る形にする）: 用途、`BearerLayer` と組み合わせる最小の例（`KeySource::Discover`、`algorithms([Algorithm::Rs256])`、`warm_up`）、3 つの `KeySource`、キャッシュの振る舞い、`resource` は `BearerConfig::new` と同じ値にすること、`subject` の写し（§5.3）、N-5 の失効の注意、URL の制約と SSRF 対策をしない理由
  - ルートの README の「## Crates」の表: `komainu-bearer` の行の後に `komainu-bearer-jwt` の行を足す
  - ルートの README の「JWT access tokens」: `komainu-jose` で手で検証する例の前に、`komainu-bearer-jwt` の `JwtVerifier` を使えば 1〜7 を行うことを書く（手で書く例は残す）
  - `docs/security/rfc9068.md`: §4 の「A resource server validates ...」の行の Notes に `komainu-bearer-jwt` の `JwtVerifier` が行うこと（[verifier.rs](../../crates/bearer-jwt/src/verifier.rs)）を足す（Status は `Not applicable` のまま）。「What a resource server checks」の節にも 1 文足す。Revocation の節に、`JwtVerifier` も失効を検知しないことを足す。冒頭の Checked on を更新する
  - `CHANGELOG.md` の `## [Unreleased]` `### Added` に、`komainu-bearer-jwt` crate（`JwtVerifier`、`JwtVerifierBuilder`、`KeySource`、`BuildError`、`KeyFetchError`、`Clock`、`SystemClock`）を 1 項目で
  - `scripts/release.py` の `ORDER` で `"komainu-bearer"` の直後に `"komainu-bearer-jwt"` を足す
- 完了条件: N-4 のコマンドと `python3 -m unittest discover -s scripts -p 'test_*.py'` が通る。N-5 を目視で確かめる
- 検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo test --workspace --features pg-tests`、`cargo test -p komainu-bearer-jwt --doc`、`python3 -m unittest discover -s scripts -p 'test_*.py'`

## 7. 未決事項

なし
