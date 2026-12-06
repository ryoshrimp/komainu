# PAR エンドポイントでの DPoP Proof（RFC 9449 §10.1） 設計書

- 状態: 実装済み
- 最終更新: 2026-12-06
- 関連: [#178](https://github.com/ryoshrimp/komainu/issues/178)、[changes/rfc9126-par](../rfc9126-par/README.md)、[changes/rfc9449-dpop](../rfc9449-dpop/README.md)、[changes/wallet-attestation](../wallet-attestation/README.md)、[RFC 9449 §10.1](https://www.rfc-editor.org/rfc/rfc9449#section-10.1)、チェックリスト [RFC 9449](../../../security/rfc9449.md)・[RFC 9126](../../../security/rfc9126.md)・[Wallet Attestation](../../../security/wallet-attestation.md)

## 1. 概要

RFC 9449 §10.1 は、PAR を持つ認可サーバーに、PAR エンドポイントで `DPoP` ヘッダー（Proof）と `dpop_jkt` の両方を受け付けることを求める（MUST）。今の `POST /par` は本文の `dpop_jkt` だけを扱い、`DPoP` ヘッダーを読まない。本書では、`/par` で Proof を `/token` と同じ規則（`htm`・`htu`・`iat`・nonce・`jti` の再送防止）で検証し、その鍵の thumbprint を押し込んだ要求の `dpop_jkt` にする。本文の `dpop_jkt` と食い違えば `invalid_dpop_proof` にする。あわせて Wallet Attestation の結合モード（`attest_jwt_client_auth_dpop`）を `/par` でも使えるようにする。

## 2. 要件

### 2.1 利用者と目的

- DPoP を使うクライアント（とくにブラウザやウォレット）が、PAR の段階で鍵を示して認可コードをその鍵に結び付けられるようにする。`dpop_jkt` を自分で計算しなくてよい。
- `attest_jwt_client_auth_dpop` で登録したウォレットが、`/par` でも PoP JWT の代わりに DPoP Proof で認証できるようにする（HAIP は `/par` と `/token` の両方でクライアント認証を求める）。

### 2.2 スコープ

- やること
  - `POST /par` で `DPoP` ヘッダーを読み、Proof を検証する（`htm` は `POST`、`htu` は `{issuer}/par`、`iat` の許容幅、nonce、`jti` の再送防止）。
  - Proof の鍵の thumbprint を、押し込んだ要求の `dpop_jkt` にする。本文の `dpop_jkt` と食い違えば `invalid_dpop_proof`。
  - Proof の鍵をクライアント認証に渡す（Wallet Attestation の結合モード、拡張クライアント認証の `ClientAuthRequest::dpop_jkt`）。
  - `/par` のすべての応答に、nonce の設定があれば `DPoP-Nonce` を、常に `Access-Control-Expose-Headers: DPoP-Nonce` を付ける。
  - 監査イベント `authorization_request.pushed`（`AuditKind::AuthorizationRequestPushed`）に、押し込んだ要求の `dpop_jkt` を detail で残す。押し込んだパラメータは監査に残さない方針（RFC 9126 チェックリストの §8）の例外とする。`dpop_jkt` は公開鍵の thumbprint で秘密ではなく、`/token` の `token.issued` もすでに残しているため。
  - チェックリスト（RFC 9449、RFC 9126、Wallet Attestation）、`docs/getting-started.md`、設計書の索引、CHANGELOG、関係する rustdoc を直す。
- やらないこと
  - `OPTIONS /par`（プリフライト）の変更。`crates/http/src/cors.rs` の `preflight` を `/token`・`/revoke` と共有しており、すでに `Access-Control-Allow-Headers: Content-Type, DPoP` を返している。テストで確かめ、doc コメントを直すだけにする。
  - `dpop_bound_access_tokens` のクライアントに、`/par` で Proof や `dpop_jkt` を求めること。DPoP の強制はこれまでどおり `/token` で行う。
  - `/authorize`（`GET`・`POST`）で `DPoP` ヘッダーを読むこと（RFC 9449 §10 は求めていない）。
  - `/revoke`・`/introspect` で Proof を読むこと。
  - Proof の失敗を監査ログに残すこと（`/token` と同じく、メトリクスのエラーコード別の数だけ）。
  - 設定の追加。nonce と許容幅は既存の `[dpop]`（`DpopPolicy`）をそのまま使う。

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | `/par` で Proof を検証する | `htm` `POST`・`htu` `{issuer}/par` の有効な Proof つきの PAR は 201 になる。`htu` が `{issuer}/token` の Proof、署名が壊れた Proof、`iat` が許容幅の外の Proof は 400 `invalid_dpop_proof` になる |
| F-2 | `jti` の再送を拒む | 同じ Proof（同じ鍵と `jti`）で 2 回目の PAR は 400 `invalid_dpop_proof` になる。1 回目がクライアント認証で 401 になっても、同じ Proof の 2 回目は 400 `invalid_dpop_proof` になる。`jti` が 256 バイト以上なら 400 `invalid_dpop_proof` |
| F-3 | nonce を扱う | nonce の設定があるとき、nonce のない Proof、または偽の nonce の Proof は 400 `use_dpop_nonce` になり、応答に `DPoP-Nonce` がある。その nonce を入れた Proof は 201 になる。nonce の設定がないとき、nonce のない Proof は 201 になる |
| F-4 | Proof の鍵を認可コードに結び付ける | 本文に `dpop_jkt` がなく Proof があるとき、`request_uri` で `/authorize` を通して得た認可コードは、同じ鍵の Proof つきの `/token` で引き換えられ、別の鍵の Proof では `invalid_grant` になる |
| F-5 | 本文の `dpop_jkt` と照合する | 本文の `dpop_jkt` が Proof の鍵の thumbprint と同じなら 201。形は正しいが違えば 400 `invalid_dpop_proof` になり、PAR の行も監査イベント `authorization_request.pushed` も残らず、`validate_request` 以降の検査（`issuer_state` のポートを含む）は行われない（記録済みの Proof の `jti` だけは残る）。本文の `dpop_jkt` の形が不正なら、Proof の有無にかかわらず従来どおり 400 `invalid_request`（`dpop_jkt is malformed`） |
| F-6 | `DPoP` ヘッダーの形を検査する | `DPoP` ヘッダーが 2 つ以上、または値が可視 ASCII でない（`HeaderValue::to_str` が失敗する）とき 400 `invalid_dpop_proof` |
| F-7 | 結合モードを使える | `attest_jwt_client_auth_dpop` で登録したクライアントが、`OAuth-Client-Attestation` と（PoP ヘッダーなしで）`cnf` の鍵の Proof を送ると 201 になる。Proof の鍵が `cnf` の鍵と違えば 401 `invalid_client` |
| F-8 | nonce を応答で知らせる | nonce の設定があるとき、`/par` のすべての応答（201、400、401、500、503）に `DPoP-Nonce` がある（`par` の外側で一度だけ付けるので、テストは 201、400、401 で確かめる）。設定がないときはない。どちらでも `Access-Control-Expose-Headers: DPoP-Nonce` がある |
| F-9 | Proof のない PAR はこれまでどおり | `DPoP` ヘッダーのない PAR の振る舞い（本文の `dpop_jkt` の扱いを含む）は、応答ヘッダーの追加（F-8）と監査の detail（F-10）を除いて変わらない |
| F-10 | 監査に鍵を残す | 押し込んだ要求に `dpop_jkt` がある（本文か Proof のどちらか由来）とき、`authorization_request.pushed` の detail に `dpop_jkt`（thumbprint の文字列）がある。ないときは detail に `dpop_jkt` がない |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | セキュリティ | `/par` の Proof の `jti` は `/token` と同じ `UsedAssertion`（kind `dpop_proof`、issuer は鍵の thumbprint）に、クライアント認証の前に独自のトランザクションで記録する。`/par` 向けの Proof は `htu` が違うので `/token` では使えない | F-2 のテストと、`/par` 向けの Proof を `/token` に送ると `invalid_dpop_proof` になるテスト |
| N-2 | 互換性 | `/token` の振る舞い（エラーコード、ヘッダー、記録の順序）は変わらない | 既存の `crates/application/tests/token_dpop.rs`、`crates/http/tests/` の DPoP のテストがそのまま通る |
| N-3 | 互換性（意図した変更） | これまで `/par` に `DPoP` ヘッダーを付けて送り、無視されていたクライアントは、Proof が検証されるようになる。不正な Proof（`htu` が `/token` のもの、nonce のないもの、`/token` と同じ Proof の使い回し）は 400 になる | CHANGELOG の `### Changed` に書く（T3） |

### 2.5 前提と制約

- Rust（ワークスペースの edition と MSRV に従う）、axum。DPoP の検証は `komainu_jose::dpop::{verify_proof, normalize_htu}` を使う。
- 公開 API の変更（`PushedAuthorizationService::push` の引数、`PushedAuthorizationError` の variant）は、CHANGELOG の既存の書き方（`Breaking (arguments): ...`、`Breaking (new values): ...`）で書く。
- 文書（`docs/`、CHANGELOG）は英語、設計書は日本語。

## 3. 全体構成

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| Proof の検証（共通化） | `/token` と `/par` の Proof を同じ規則で検証し、`jti` を記録する | `crates/application/src/token/mod.rs` | 本書 §4.1 |
| `/par` のユースケース | Proof を検証し、`dpop_jkt` と照合し、鍵をクライアント認証に渡して保存する | `crates/application/src/authorization/pushed.rs` | 本書 §4.2 |
| HTTP | `DPoP` ヘッダーの取り出し、`DPoP-Nonce` の付与、エラー応答 | `crates/http/src/dpop.rs`（新規）、`crates/http/src/par.rs`、`crates/http/src/token.rs`、`crates/http/src/oauth_error.rs` | 本書 §4.3 |

### 3.1 技術選定

該当なし（既存の DPoP の実装を共通化して使う）。

### 3.2 主要な流れ

`POST /par`（`DPoP` ヘッダーあり）:

1. HTTP: フォームの検査、クライアント認証情報の取り出し（従来どおり）。
2. HTTP: `DPoP` ヘッダーを取り出す（§4.3）。2 つ以上または非テキストなら `invalid_dpop_proof`。
3. application `push`: `check_dpop_proof(Some(proof), Endpoint::PushedAuthorization)` で Proof を検証し、`jti` を独自のトランザクションで記録してコミットする（失敗なら `invalid_dpop_proof` / `use_dpop_nonce`）。
4. `authenticate_client(ctx, &auth, Endpoint::PushedAuthorization, dpop.as_ref())`（結合モードはここで Proof の鍵を使う）。
5. `request_uri`・`request` の拒否（従来どおり）。
6. 照合: 本文の `dpop_jkt` が `Jkt` として読めて、Proof の鍵と違えば `invalid_dpop_proof`。Proof があって本文に `dpop_jkt` がなければ、`params.dpop_jkt` に Proof の thumbprint を入れる。
7. `validate_request`（従来どおり。本文の `dpop_jkt` の形の検査もここ）。
8. 保存、監査（`dpop_jkt` の detail）、コミット、201。
9. HTTP: 応答に `DPoP-Nonce`（設定があれば）と `Access-Control-Expose-Headers: DPoP-Nonce`、CORS を付ける。

`request_uri` での `/authorize` 以降は変更なし。保存したパラメータの `dpop_jkt` が従来どおり認可コードに入り、`/token` で照合される。

## 4. コンポーネント間の契約

### 4.1 Proof の検証の共通化（`crates/application/src/token/mod.rs`）

既存の非公開メソッド `TokenService::check_dpop_proof` を、Proof とエンドポイントを引数に取る形にして crate 内に公開する。

```rust
impl TokenService {
    /// Verifies a `DPoP` proof sent to `POST` `endpoint` and records its `jti` (own unit of
    /// work, committed before client authentication: a replayed proof stays rejected even if
    /// the request fails later). `Ok(None)` when `proof` is `None`.
    ///
    /// Errors: `InvalidDpopProof` (malformed, wrong `htm`/`htu`, `iat` out of the leeway,
    /// `jti` longer than 255 bytes, replayed), `UseDpopNonce` (a nonce is configured and the
    /// proof has none or a bad one), `Server` (the store failed).
    pub(crate) async fn check_dpop_proof(
        &self,
        proof: Option<&str>,
        endpoint: Endpoint,
    ) -> Result<Option<Jkt>, TokenError>;
}
```

- `htu` は `normalize_htu(&endpoint.url(self.own_issuer()))`（`Endpoint::url` は `{issuer}/token`、`{issuer}/par` を返す）。検査の中身と順序（署名などの検証 → nonce → `jti` の長さ → 記録）は今の実装のまま変えない。
- `exchange` は `self.check_dpop_proof(request.dpop_proof.as_deref(), Endpoint::Token)` を呼ぶ。
- `Endpoint` は `pub(crate)` のままでよい（`pushed.rs` は同じ crate）。

### 4.2 `/par` のユースケース（`crates/application/src/authorization/pushed.rs`、公開 API）

```rust
impl PushedAuthorizationService {
    /// Handles `POST /par` (RFC 9126 §2). `params` has no `client_id`: the HTTP layer moves
    /// it into `auth`. `dpop_proof` is the value of the single `DPoP` header (RFC 9449 §10.1).
    pub async fn push(
        &self,
        ctx: &RequestContext,
        auth: ClientAuthentication,
        params: AuthorizeParams,
        dpop_proof: Option<&str>,
    ) -> Result<PushedAuthorizationResponse, PushedAuthorizationError>;
}

#[non_exhaustive]
pub enum PushedAuthorizationError {
    // 既存の variant はそのまま。次の 2 つを足す。
    /// 400 `invalid_dpop_proof` (RFC 9449 §4.3, §10.1): the proof is invalid or replayed, or its
    /// key is not the `dpop_jkt` of the request.
    #[error("invalid_dpop_proof")]
    InvalidDpopProof,
    /// 400 `use_dpop_nonce` (RFC 9449 §8): the proof must carry the server-provided nonce.
    #[error("use_dpop_nonce")]
    UseDpopNonce,
}
```

- `code()` は `InvalidDpopProof` → `"invalid_dpop_proof"`、`UseDpopNonce` → `"use_dpop_nonce"` を返す（メトリクスのラベルにもなる）。`code()` の doc コメントの列挙も直す。
- `check_dpop_proof` の `TokenError` は次のように写す: `InvalidDpopProof` → `InvalidDpopProof`、`UseDpopNonce` → `UseDpopNonce`、`Server(e)` → `Server(e)`、それ以外（返らない） → `Server(StoreError::Other("unexpected DPoP proof error".to_owned()))`。非公開の関連関数 `fn from_dpop(error: TokenError) -> Self` として、既存の `from_authentication` の隣に置く。
- 処理の順序（`params` を `mut params` で受ける）:

```rust
let dpop = self.token
    .check_dpop_proof(dpop_proof, Endpoint::PushedAuthorization)
    .await
    .map_err(PushedAuthorizationError::from_dpop)?;
let AuthenticatedClient { mut uow, client, .. } = self.token
    .authenticate_client(ctx, &auth, Endpoint::PushedAuthorization, dpop.as_ref())
    .await
    .map_err(PushedAuthorizationError::from_authentication)?;
// 既存: request_uri と request の拒否（変更なし）
if let Some(jkt) = &dpop {
    match params.dpop_jkt.as_deref().map(Jkt::parse) {
        // 本文の値が読めて、Proof の鍵と違う。uow はコミットしない（request_uri の拒否と同じ）。
        Some(Ok(body)) if body.as_str() != jkt.as_str() => {
            return Err(PushedAuthorizationError::InvalidDpopProof);
        }
        // 一致、または形が不正（validate_request が invalid_request にする）。
        Some(_) => {}
        None => params.dpop_jkt = Some(jkt.as_str().to_owned()),
    }
}
// 既存: validate_request。Ok のとき issuer_state と dpop_jkt の両方を取り出す。
let (issuer_state, bound_jkt) = match validate_request(..).await? {
    Ok(validated) => (validated.issuer_state, validated.dpop_jkt),
    // Err の各腕は既存のまま
};
// 既存: 保存。監査イベントに bound_jkt があれば .detail("dpop_jkt", jkt.as_str())
```

  - `bound_jkt` は、Proof があれば Proof の thumbprint（本文に入れたか一致を確かめたため）、なければ本文の `dpop_jkt`。
  - 本文の `dpop_jkt` が重複しているとき（`params.duplicated` に入る）、`params.dpop_jkt` は最初の値。照合はその値で行い、重複そのものは従来どおり `validate_request` が弾く。
- `dpop_bound_access_tokens` は `/par` では見ない。
- 拡張クライアント認証に渡る `ClientAuthRequest::dpop_jkt`（`crates/application/src/token/extension.rs`）は、`/par` でも Proof があれば `Some` になる。doc コメントの「At the token endpoint ... `None` ... at the other endpoints」を「At `/token` and `/par` ... `None` without a proof, and at `/revoke` and `/introspect`」に直す。

### 4.3 HTTP（`komainu-http`）

新しいモジュール `crates/http/src/dpop.rs`（`lib.rs` に `mod dpop;`）:

```rust
/// The single `DPoP` header (RFC 9449 §4.3). `Ok(None)` when absent; `Err(())` when repeated
/// or not visible ASCII (`HeaderValue::to_str` fails).
pub(crate) fn proof_header(headers: &HeaderMap) -> Result<Option<&str>, ()>;

/// Adds `Access-Control-Expose-Headers: DPoP-Nonce` (always) and `DPoP-Nonce` (when
/// `token.dpop_nonce()` is `Some`) to a `/token` or `/par` response.
pub(crate) fn add_nonce_headers(token: &TokenService, response: &mut Response);
```

- `token.rs` は今のインライン実装をこの 2 つに置き換える（振る舞いは変えない。`DPoP` ヘッダーの誤りは従来どおり `TokenError::InvalidDpopProof`）。
- `par.rs`:
  - `par` は `par_inner` のあと、`cors::apply` の前に `add_nonce_headers(&state.token, &mut response)` を呼ぶ（すべての応答）。
  - `par_inner` は `cors::public_client_id` のあと、`AuthorizeParams::from_pairs` の前後どちらでもよいが `push` の前に `proof_header(headers)` を呼ぶ。`Err` なら `(failure(&PushedAuthorizationError::InvalidDpopProof), client_id)` を返す。`Ok(proof)` を `push(ctx, authentication, params, proof)` に渡す。
- `oauth_error.rs` の `pushed_authorization_error_response`:

| variant | ステータス | `error` | `error_description` |
|---|---|---|---|
| `InvalidDpopProof` | 400 | `invalid_dpop_proof` | `The DPoP proof is invalid.` |
| `UseDpopNonce` | 400 | `use_dpop_nonce` | `The DPoP proof must contain the server-provided nonce.` |

  ヘッダーは他の 400 と同じ `token_headers()`。`WWW-Authenticate` は付けない（`/token` と同じ）。
- `cors.rs` の `preflight` の doc コメント（「`OPTIONS /token` and `OPTIONS /revoke`」）に `OPTIONS /par` を足す。振る舞いは変えない。

### 4.4 エラーの一覧（`/par`）

判定の順に並べる。本文の `dpop_jkt` の食い違いは `validate_request` より前に判定するので、他の検証エラー（`redirect_uri`、scope、PKCE など）と重なったときは `invalid_dpop_proof` が返る（意図どおり）。

| 状況 | 応答 | 備考 |
|---|---|---|
| `DPoP` ヘッダーが 2 つ以上、または非テキスト | 400 `invalid_dpop_proof` | HTTP 層で判定。`jti` は記録されない |
| Proof が不正（構造、`typ`、`alg`、署名、`htm`、`htu`、`iat`）、`jti` が 255 バイト超、再送 | 400 `invalid_dpop_proof` | |
| nonce の設定があり、Proof の nonce がない・不正 | 400 `use_dpop_nonce` + `DPoP-Nonce` | |
| Proof は有効、クライアント認証が失敗 | 401 `invalid_client` など（従来どおり） | `jti` は記録済み |
| 本文の `dpop_jkt` が読めて Proof の鍵と違う | 400 `invalid_dpop_proof` | 何も保存しない |
| 本文の `dpop_jkt` の形が不正 | 400 `invalid_request` | 従来どおり（`validate_request`） |
| `validate_request` の他のエラー | 従来どおり | |
| ストアの失敗（Proof の記録、クライアント認証、保存のどの段でも） | 500 `server_error` | 従来どおりログに出す |

## 5. コンポーネント詳細

§4 で足りる。テストの置き場所と使う既存の補助:

- application のテスト: `crates/application/tests/pushed_authorization.rs`。Proof は `crates/application/tests/common/mod.rs` の `DpopKey::proof_for("POST", &format!("{ISSUER}/par"), jti, iat, nonce)` で作る。結合モードは `crates/application/tests/wallet_attestation.rs` に足す。
- HTTP のテスト: `crates/http/tests/par.rs`。`crates/http/tests/common/mod.rs` の Proof の補助 `proof(&self, h, jti, nonce)` は `htu` が `/token` 固定なので、パスを引数に取る `proof_for(&self, h, path, jti, nonce)`（`path` は `"/token"` や `"/par"`）を足し、既存の `proof` はそれを呼ぶ形にする。
- `push(...)` に引数を足すので直す呼び出し元: `crates/http/src/par.rs`、`crates/application/tests/pushed_authorization.rs`、`crates/application/tests/extension_client_auth_hooks.rs`、`crates/application/tests/issuer_state.rs`、`crates/application/tests/wallet_attestation.rs`。既存の呼び出しには `None` を足す。`rg -n "\.push\(" crates --type rust` で漏れを確かめる。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2 --> T3
```

### T1. application: Proof の検証の共通化と `/par` のユースケース

- 依存: なし
- 対象: `crates/application/src/token/mod.rs`、`crates/application/src/token/extension.rs`（doc だけ）、`crates/application/src/authorization/pushed.rs`、`crates/http/src/par.rs`（`push` に `None` を渡すだけ。コンパイルを通すため）、§5 の `push` の呼び出し元のテスト、`crates/application/tests/pushed_authorization.rs`、`crates/application/tests/wallet_attestation.rs`、必要なら `crates/application/tests/common/mod.rs`
- 内容: §4.1、§4.2。F-1〜F-5、F-7、F-9、F-10、N-1、N-2
- 完了条件: 次のテストが通る（application の層で、HTTP を通さずに）
  - 有効な Proof（`htu` `{ISSUER}/par`）で `push` が成功し、保存されたパラメータの `dpop_jkt` が Proof の thumbprint になる（F-1、F-4）
  - `htu` が `{ISSUER}/token` の Proof、署名を壊した Proof、`iat` が許容幅の外の Proof は `InvalidDpopProof`（F-1）
  - 同じ Proof の 2 回目は `InvalidDpopProof`。クライアント認証が失敗した 1 回目のあとでも同じ。`jti` が 256 バイトの Proof は `InvalidDpopProof`（F-2）
  - `/par` 向けの Proof を `exchange` に付けると `TokenError::InvalidDpopProof`（N-1）
  - nonce の設定があるとき nonce なしは `UseDpopNonce`、`TokenService::dpop_nonce()` の nonce を入れれば成功（F-3）
  - 本文の `dpop_jkt` が一致すれば成功、形は正しいが違えば `InvalidDpopProof` で PAR の行も監査イベントも残らない、形が不正なら `Rejected { code: InvalidRequest, .. }`（F-5）
  - Proof で押し込んだ要求を `/authorize`（`request_uri`）→ `/token` に通すと、同じ鍵の Proof で引き換えられ、別の鍵では `invalid_grant`（F-4。`pushed_authorization.rs` か `token_dpop.rs` の既存の流れのテストに倣う）
  - 結合モードのクライアントが Proof だけで `push` に成功し、Proof の鍵が `cnf` と違えば `InvalidClient`（F-7）
  - 監査イベントの detail に `dpop_jkt` がある（Proof 由来・本文由来）／ない（F-10）
  - 既存の DPoP と PAR のテストが、`push` の引数の追加を除いて変更なしで通る（N-2、F-9）
- 検証: `cargo nextest run -p komainu-application --features pg-tests`（nextest がなければ `cargo test -p komainu-application --features pg-tests`）、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo fmt --all -- --check`

### T2. HTTP: `DPoP` ヘッダー、`DPoP-Nonce`、エラー応答

- 依存: T1
- 対象: `crates/http/src/dpop.rs`（新規）、`crates/http/src/lib.rs`、`crates/http/src/par.rs`、`crates/http/src/token.rs`、`crates/http/src/oauth_error.rs`、`crates/http/src/cors.rs`（doc だけ）、`crates/http/tests/par.rs`、`crates/http/tests/cors.rs`、`crates/http/tests/common/mod.rs`
- 内容: §4.3、§4.4。F-1、F-3、F-4、F-6、F-8、N-2
- 完了条件: 次のテストが通る
  - `DPoP` ヘッダーつきの PAR が 201、その `request_uri` からの認可コードが同じ鍵の Proof で `/token` で引き換えられる（F-1、F-4 の HTTP 経由の確認）
  - `DPoP` ヘッダーが 2 つで 400 `invalid_dpop_proof`、`error_description` は `The DPoP proof is invalid.`。値に非 ASCII のバイトを含む `DPoP` ヘッダー（`HeaderValue::from_bytes` で作る）も 400 `invalid_dpop_proof`（F-6）
  - nonce の設定があるとき、nonce なしの Proof は 400 `use_dpop_nonce` で、`error_description` は `The DPoP proof must contain the server-provided nonce.`、応答に `DPoP-Nonce` がある（F-3）
  - nonce の設定があるとき 201、400（Proof なしの `invalid_request`）、401 の応答に `DPoP-Nonce` があり、設定がないときはない。どちらも `Access-Control-Expose-Headers: DPoP-Nonce` がある（F-8）
  - `crates/http/tests/cors.rs` の `preflight_answers_any_origin` が回すパスに `/par` を足し、`Access-Control-Allow-Headers` が `DPoP` を含むことを確かめる
  - `/token` の既存のテストが通る（N-2）
- 検証: `cargo nextest run -p komainu-http --features pg-tests`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo fmt --all -- --check`

### T3. 文書と CHANGELOG

- 依存: T2
- 対象: `docs/security/rfc9449.md`、`docs/security/rfc9126.md`、`docs/security/wallet-attestation.md`、`docs/getting-started.md`、`docs/design/README.md`、`docs/design/changes/par-dpop-proof/README.md`、`CHANGELOG.md`
- 内容:
  - `docs/security/rfc9449.md`:
    - §10.1 の行を `Met` にし、`/par` の振る舞い（`htu` `{issuer}/par`、nonce、`jti`、本文の `dpop_jkt` との照合と `invalid_dpop_proof`、Proof だけのときの結び付け）と T1・T2 で足したテスト名を書く。`The rest is tracked by #178.` を消す。
    - 次の行の「`/token`」だけを挙げている箇所に `/par` を足す: §4.1（2 つの `DPoP` ヘッダー）、§4.2（`ath` を検査しない行を「not checked at `/token` or `/par`」に）、§4.3 の `htm`・`htu`・`iat` の 3 行、§5 の `invalid_dpop_proof` の行（`PushedAuthorizationError::InvalidDpopProof` も挙げる）、§8（nonce の要求）、§8.2、§11.1 の 2 行（`jti` の記録、255 バイト）、§11.3、§12（CORS のプリフライト）。§5 の「every grant」と §5.2 はトークンエンドポイント固有なので変えない。
    - `### Where DPoP applies` の「The token endpoint (`POST /token`) is the only endpoint ... that reads the `DPoP` header」を、`/token` と `/par` の 2 つに直す。`/par` では Proof を必須にしないこと（`dpop_bound_access_tokens` も `/token` で強制）を一文足す。
    - `### Out of scope` の「PAR (RFC 9126) and the `DPoP` header there」の行を消す。
  - `docs/security/rfc9126.md`: §8 の行の「The parameters are not written to logs or audit events」に、`dpop_jkt`（公開鍵の thumbprint）だけは `authorization_request.pushed` の detail に残す例外を書く。
  - `docs/security/wallet-attestation.md`: §5.2 の行（「at `/token` only」「`/par` ... do not read a `DPoP` header」）、§6.3（`DPoP-Nonce`）、§7（normal mode の行。`/par` では Proof の鍵が認可コードに結び付くことを足す）、§7.3（「at `/token`」）、`Notes` の「Only the token endpoint reads a `DPoP` header for the combined mode.」を、`/token` と `/par` に直す。
  - `docs/getting-started.md`: DPoP の節（「the `DPoP` header of `POST /token`」、nonce の説明）に `/par` を足す。Wallet の設定例のコメント `combined_mode = true  # ... (a DPoP proof at /token)` を `/token and /par` に直す。
  - `docs/design/README.md`: 状態の表の PAR の行のあとに、本書への行（状態「済」、[#178](https://github.com/ryoshrimp/komainu/issues/178)、チェックリスト [RFC 9449](../security/rfc9449.md)、「次のリリースで実装済み（Unreleased）」）を足す。DPoP の行と PAR の行の「PAR は含まない」などの記述は、本書へのリンクを添えて直す（例:「PAR での Proof は [changes/par-dpop-proof](changes/par-dpop-proof/README.md)」）。
  - 本書の状態を「実装済み」にし、最終更新を直す。
  - `CHANGELOG.md` の `[Unreleased]`:
    - `### Added`: `POST /par` accepts a DPoP proof (RFC 9449 §10.1)。`htu` `{issuer}/par`、nonce、`jti` の再送防止、本文の `dpop_jkt` と食い違えば `invalid_dpop_proof`、Proof だけで認可コードが鍵に結び付くこと、`/par` の応答の `DPoP-Nonce` と `Access-Control-Expose-Headers`、結合モード（`attest_jwt_client_auth_dpop`）が `/par` でも使えること、監査の `dpop_jkt`。
    - `### Changed`: 「Breaking (arguments): `PushedAuthorizationService::push` takes the `DPoP` header value (`dpop_proof: Option<&str>`); pass `None` for no proof.」「Breaking (new values): `PushedAuthorizationError::InvalidDpopProof` and `PushedAuthorizationError::UseDpopNonce` (`400`). Add the new arm where you match them.」「`ClientAuthRequest::dpop_jkt` is now also set at `/par`.」「A `DPoP` header sent to `/par` was ignored and is now verified: a proof for `/token`, without the nonce, or reused, is refused with `400`.」（N-3）
- 完了条件: 上の箇所がすべて直っている。`grep -n "/token" docs/security/rfc9449.md` の各行が `/par` も挙げているか、トークンエンドポイント固有（グラント、アクセストークン、refresh token、`dpop_bound_access_tokens`）である。`docs/security/wallet-attestation.md` の §5.2、§6.3、§7、§7.3、`Notes` の該当行が `/par` も挙げている
- 検証: `cd site && npm ci && npm run build && npm run check:links`

## 7. 未決事項

なし。
