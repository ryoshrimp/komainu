# IntrospectionVerifier で JWT 形式の応答を検証する 設計書

- 状態: レビュー済み
- 最終更新: 2026-12-20
- 関連: [#152](https://github.com/ryoshrimp/komainu/issues/152)、[#41](https://github.com/ryoshrimp/komainu/issues/41)（FAPI 2.0 Message Signing）、[resource-server §4.6](../../resource-server/README.md#46-introspection-での検証introspectionverifier)、[tokens §4.5](../../tokens/README.md#45-jwt-形式の-introspection-応答)、[conformance の FAPI 2.0 の環境](../../conformance/fapi2.md)、[RFC 9701](https://www.rfc-editor.org/rfc/rfc9701)、[FAPI 2.0 Message Signing](https://openid.net/specs/fapi-message-signing-2_0-final.html) §5.5.2

## 1. 概要

komainu の AS は、`Accept: application/token-introspection+jwt` の要求に署名した JWT で答える（RFC 9701）。しかし `komainu-resource-server` の `IntrospectionVerifier` は JSON しか受けない。FAPI 2.0 Message Signing §5.5.2 は、Introspection を呼ぶ側（リソースサーバー、RS）に、署名付きの応答を要求し、検証することを求める。

`IntrospectionVerifier` に、JWT 形式の応答を要求して検証する設定をオプトインで足す。署名、`typ`、`iss`、`aud`、`iat` を検査し、`token_introspection` クレームから JSON 形式と同じ結果を組み立てる。既定は今の JSON のままとする。

## 2. 要件

### 2.1 利用者と目的

- FAPI 2.0 Message Signing に合わせたい RS の開発者: 設定を 1 つ足すだけで §5.5.2 を満たせる。
- 応答の出どころを確かめたい RS の開発者: AS が発行したことと、途中で書き換えられていないことを、署名で確かめられる。別の応答へのすり替えは防げないので、TLS は引き続き要る（§5.2）。

### 2.2 スコープ

- やること
  - feature `introspection-jwt` と、ビルダーの `signed_response`（§5.1）
  - JWT 形式の応答の検証（§5.2）と、JWKS の取得・キャッシュの `JwtVerifier` との共用（§5.3）
  - `cnf`（`jkt` と `x5t#S256`）の照合が JWT 形式でも働くことの、komainu の AS を使った結合テスト
  - example `fapi_resource_server` の JWT 形式への対応と、適合テストの `message-signing` のプランでの切り替え（§5.4）
  - 準拠表、手引き、設計書、CHANGELOG の更新（§5.5）
- やらないこと
  - 暗号化した応答（JWE）の復号。§5.5.2 が求めるのは署名の検証だけである。JWE が返ったらエラーにする
  - JSON へのフォールバック。JWT を求めた要求に JSON が返ったら、エラーにする
  - `aud` に `client_id` 以外の値を許す設定、応答の古さの上限の専用の設定
  - `cnf.jwk` のサムプリントの計算。JSON 形式と同じく `Unsupported` にする
  - `private_key_jwt` での RS のクライアント認証（#153）、AS 側の変更、ファサード `komainu` からの再エクスポート、`http-signatures` の `JwksUriClientKeys` との統合

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 既定は変わらない | `signed_response` を呼ばなければ、feature の有無によらず要求は `Accept: application/json` のままで、既存の Introspection のテストが変更なしで通る |
| F-2 | JWT 形式を要求する | `signed_response` を設定すると、`Accept: application/token-introspection+jwt` だけを送る。メソッド、本文、クライアント認証は JSON 形式と同じ |
| F-3 | 同じ結果になる | 同じ `token_introspection` の中身（重複キーのないもの）について、JSON 形式と JWT 形式の `verify` の結果（`VerifiedToken` か `None`）が等しい |
| F-4 | 検証する | §5.2 の表の各行の違反が、表の `reason` の `IntrospectionError::InvalidResponse` になる。`BearerLayer` は 500 を返す |
| F-5 | 鍵の更新に追従する | 未知の `kid` の応答で JWKS を 1 回取り直し、鍵があれば検証が通る。`min_refetch_interval` の間は取り直さない。ほかの要求が取り直した鍵がキャッシュにあれば、それで検証が通る |
| F-6 | `cnf` の照合 | komainu が発行した、DPoP 鍵に結び付いたトークンと証明書に結び付いたトークンのそれぞれで、JWT 形式の `IntrospectionVerifier` と `BearerLayer` が、正しい鍵・証明書なら 200、別のものなら 401 を返す |
| F-7 | 失効が効く | JWT 形式でも、失効したトークンは次の要求で 401 になる |
| F-8 | 依存を増やさない | `introspection` だけのビルドは `komainu-jose` に依存しない（CI の既存の検査が変更なしで通る） |
| F-9 | example の切り替え | 環境変数 2 つで JWT 形式になる（§5.4）。なければ今までどおり JSON |
| F-10 | 適合テスト | `message-signing` のプランでは RS が JWT 形式で問い合わせ、ほかの 4 プランでは JSON のまま。`run.sh security-profile message-signing` が終了コード 0 で、件数が今と同じ（47 と 61 モジュール） |
| F-11 | 文書 | `docs/security/fapi2-message-signing.md` に §5.5.2 の 2 行があり、`Met when configured` になっている。「Introspection の応答は JSON だけを受ける」という記述が、`docs/`（`docs/design/changes/` を除く）、crate の README と rustdoc に残らない（`IntrospectionVerifier`、`JSON だけ`、`JWT で受けること` を検索し、当たった行を読んで確かめる） |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 秘密を漏らさない | エラーと `Debug` に、トークン、クライアントの秘密、応答の JWT を含めない | テスト |
| N-2 | アルゴリズムの混同を防ぐ | 許可リストにない `alg`（`none`、`HS256` を含む）を、鍵を使う前に拒む | テスト |
| N-3 | 互換性 | 公開 API は追加だけ。`jwt::{KeySource, KeyFetchError, BuildError}` のパスと形は変わらない | `cargo test -p komainu-resource-server --all-features` と doctest |

### 2.5 前提と制約

- AS の応答のクレームは `iss`（issuer）、`aud`（呼び出し元の `client_id`。文字列）、`iat`、`token_introspection` のちょうど 4 つで、`exp` はない（RFC 9701 §5 は `exp` と `sub` を入れないことを勧める）。無効なトークンも 200 の JWT で `{"active":false}` を返す。エラー（400、401、500）は JSON である。
- `komainu_jose::jwt::decode` は `exp` を必須にするので使えない。`jws::verify` で署名と `typ` を確かめ、クレームは自分で検査する。`komainu-jose` は変えない。
- 新しい外部の依存は足さない。コード、rustdoc、`docs/`（設計書を除く）は英語で書く。

## 3. 全体構成

| コンポーネント | 責務 | 配置 | 詳細 |
|---|---|---|---|
| 設定と要求 | `SignedResponse`、`Accept` の切り替え | `crates/resource-server/src/introspection/` | §5.1 |
| 応答の検証 | JWT を検証し、`token_introspection` を取り出す | `crates/resource-server/src/introspection/signed.rs`（新規、非公開のモジュール） | §5.2 |
| 鍵 | JWKS の取得とキャッシュ | `crates/resource-server/src/keys/`（新規、非公開のモジュール。`jwt/` から移す） | §5.3 |
| example と適合テスト | JWT 形式への切り替え | `crates/resource-server/examples/fapi_resource_server.rs`、`conformance/fapi2/` | §5.4 |

### 3.1 設計判断

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| feature | 新しい `introspection-jwt = ["introspection", "dep:komainu-jose"]` | JSON だけの利用者の依存が増えない。名前で何が有効になるかが分かる | `jwt` と `introspection` の両方で有効にする（使わない `JwtVerifier` が付き、条件が見えにくい）、`introspection` に含める（非依存の検査と以前の判断を取り下げることになる） |
| 検証の失敗 | `IntrospectionError`（層は 500） | AS の応答を信用できないだけで、トークンは判定できていない。401 だとクライアントがトークンを捨てる。今の「JSON のオブジェクトでない」と同じ扱い | `Ok(None)`（401） |
| `iat` の範囲 | 「要求の開始 − leeway」から「受信 + leeway」まで | `exp` がないので、古い応答の使い回しを `iat` で防ぐ。毎回問い合わせるので、応答は必ず要求の後に作られる。設定が増えない | 専用の `max_age`、未来の `iat` だけを拒む |
| `aud` | `ClientCredentials` の `client_id` に固定 | komainu は `client_id` を入れる。設定を誤る余地がない | `aud` の設定を足す |
| アルゴリズム | 必須で既定なし | `JwtVerifier` と同じ。取り違えを防ぐ | `ES256` を既定にする |
| 適合テスト | `message-signing` だけ JWT 形式 | §5.5.2 が要るプランで実際に走らせ、ほかのプランで JSON 形式も走らせ続ける | 全プランを JWT（JSON が走らなくなる）、切り替えない |

## 4. コンポーネント間の契約

要求と応答の形は [tokens §4.5](../../tokens/README.md#45-jwt-形式の-introspection-応答) のとおりで、変えない。

```mermaid
sequenceDiagram
  participant L as BearerLayer
  participant V as IntrospectionVerifier
  participant A as AS
  L->>V: verify(token)
  V->>A: POST /introspect（Accept: application/token-introspection+jwt）
  A-->>V: 200 署名した JWT
  opt 鍵がキャッシュにない
    V->>A: GET jwks_uri
    A-->>V: JWKS
  end
  V->>V: 署名、typ、iss、aud、iat を検査し、token_introspection を取り出す
  V-->>L: VerifiedToken / None / エラー
  L->>L: cnf と audience を照合する（今と同じ）
```

## 5. コンポーネント詳細

### 5.1 公開インターフェース

どれも `#[cfg(feature = "introspection-jwt")]` で、`komainu_resource_server::introspection` に置く。

```rust
/// Asks for signed introspection responses (RFC 9701) and says how to verify them.
#[derive(Debug, Clone)]
pub struct SignedResponse { /* private */ }

impl SignedResponse {
    /// `issuer` is compared byte for byte with `iss` (and with the metadata's `issuer` for
    /// `KeySource::Discover`). `algorithms` are the accepted `alg` values; duplicates are ignored.
    pub fn new(
        issuer: impl Into<String>,
        source: KeySource,
        algorithms: impl IntoIterator<Item = Algorithm>,
    ) -> Self;
}

impl IntrospectionVerifierBuilder {
    /// Default: not set (JSON answers).
    pub fn signed_response(self, signed: SignedResponse) -> Self;
}

pub use komainu_jose::{Algorithm, JwkSet};
pub use crate::keys::{KeyFetchError, KeySource}; // jwt::KeySource、jwt::KeyFetchError と同じ型
```

`BuildError`（`introspection`）に足すもの。どれも `signed_response` を設定したときだけ返る。`build` の既存の設定値と URL の検査の後、HTTP クライアントを作る前に、次の順で確かめる。

| 順 | 変種 | 条件 |
|---|---|---|
| 1 | `EmptyIssuer` | `SignedResponse` の issuer が空 |
| 2 | `NoAlgorithms` | アルゴリズムが空 |
| 3 | `IssuerMismatch` | `IntrospectionEndpoint::Discover { issuer }` と `SignedResponse` の issuer がバイト単位で違う |
| 4 | `InvalidUrl { field: "issuer" \| "jwks_uri", .. }`（既存の変種） | `KeySource::Discover` の issuer、または `KeySource::JwksUri` の URL が規則（https かループバックの http など）に反する |
| 5 | `NoUsableStaticKey` | `KeySource::Static` に、許可したアルゴリズムの鍵がない |

`KeySource::JwksUri` と `Static` では、issuer は文字列の比較にだけ使い、URL としては検査しない（`JwtVerifier` と同じ）。

`IntrospectionError` に足すもの。`KeyFetch(KeyFetchError)`（`#[error(transparent)]`）。鍵を取れなかったときに返し、`KeyFetchError::Unavailable` もこれに包む。応答の検証の失敗は、既存の `InvalidResponse { url, reason }` で表す。

そのほかの振る舞い。

- `cache_ttl`、`min_refetch_interval`、`http_timeout`、`max_body_bytes`、`clock` は、JWKS とそのメタデータの取得にも使う。応答の JWT の長さの上限は `max_body_bytes` である（`max_token_len` はアクセストークンだけの上限）。`leeway` は `iat`（と、あれば `exp`、`nbf`）にも使う。rustdoc に書く。
- `warm_up` は、`signed_response` があれば、`Discover` のメタデータの後に鍵も取る（`Static` は何もしない）。`IntrospectionEndpoint::Url` でも鍵は取る。
- ビルダーの `Debug` に `signed_response` を足す。
- Rust の使用例（doctest）は `SignedResponse` に置く。`introspection/mod.rs` の rustdoc は `introspection` だけでもコンパイルされるので、文章だけを書く。`KeyFetchError` の rustdoc は、どちらの検証器にも通じる文に直す。
- `compile_fail.rs` に、`introspection` だけ（`introspection-jwt` なし）では `introspection::SignedResponse` がないことの `compile_fail` を足す。
- `IntrospectionEndpoint::Discover` と `KeySource::Discover` を両方使うと、同じメタデータを別々に 1 回ずつ取る。まとめない（どちらも `cache_ttl` の間はキャッシュされる）。

### 5.2 応答の検証

状態が 200 の応答の本文を、次の順に検査する。違反は `InvalidResponse { url: Introspection の URL, reason }` で、`reason` は表の固定の文字列である。`Content-Type` は見ない（`typ` と署名で足りる）。200 以外、timeout、大きすぎる本文は JSON 形式と同じエラーで、本文を読まない。

| 順 | 検査 | `reason` |
|---|---|---|
| 1 | UTF-8 の JWS Compact Serialization で、ヘッダーを読める（`jws::peek_header`）。JSON の本文、JWE（5 部分）、`alg` が `none` か未対応、`crit` があるものは不合格 | `not a signed JWT` |
| 2 | `typ` が `token-introspection+jwt`（大文字小文字を区別しない。`application/` の接頭辞があってもよい） | `unexpected typ` |
| 3 | `cty` がない | `unexpected cty` |
| 4 | `alg` が許可リストにある | `alg is not allowed` |
| 5 | `kid` の鍵（`kid` がなければ同じ `alg` の鍵）が、許可したアルゴリズムの鍵にある。なければ §5.3 のとおり 1 回取り直す | `no key for the signature` |
| 6 | 署名が正しい（鍵と `alg` の食い違いを含む） | `invalid signature` |
| 7 | クレームが、重複キーのない JSON のオブジェクトで、登録済みのクレームの型が正しい（`jwt::peek_unverified` と同じ基準） | `invalid claims` |
| 8 | `iss` があり、設定の issuer とバイト単位で等しい | `iss does not match` |
| 9 | `aud`（文字列か配列）があり、`client_id` を含む | `aud does not match` |
| 10 | `iat` があり、`開始 − leeway ≤ iat ≤ 受信 + leeway`（秒単位、両端を含む） | `iat is missing or out of range` |
| 11 | `exp` があれば `受信 < exp + leeway`、`nbf` があれば `nbf − leeway ≤ 受信` | `expired or not yet valid` |
| 12 | `token_introspection` が JSON のオブジェクト | `token_introspection is not a JSON object` |
| 13 | `token_introspection.active` が bool（既存の検査と文言） | `active is not a boolean` |

- 「開始」は要求を送る直前、「受信」は本文を読み終えた直後の `clock.now()` である。
- 13 の後は、既存の `to_verified` に `token_introspection` を渡す。有効期限、`token_type`、`cnf` などの規則は JSON 形式と同じで、不合格は `Ok(None)` である。`{"active":false}` も `Ok(None)` である。
- `peek_header`、`jws::verify`（`VerifyOptions` の既定は 8192 バイト）、`peek_unverified` のどれにも、長さの上限として `max_body_bytes` を渡す。`jws::verify` は `kid` が一致した最初の鍵を使うので、鍵は許可したアルゴリズムに絞ってから渡す（`JwtVerifier` と同じ）。
- 7 は、`jws::verify` が通った後に同じ文字列へ `jwt::peek_unverified` をかけて、重複キーと型の検査をし、登録済みのクレームを得る。署名を確かめた文字列なので、結果を信用してよい。`token_introspection` は `Verified.payload` を `serde_json` で読んで取り出す。重複キーの検査は全階層に及び、JSON 形式（後の値を採る）より厳しい。
- `to_verified` の `now` にも「受信」の時刻を使う。
- 署名を確かめる前のクレームは、判定に使わない。
- 応答はトークンを名指ししない（RFC 9701 に、問い合わせたトークンを示すクレームの定めがない）。`iat` の範囲内で、同じ RS 宛ての別の応答にすり替えられることは検出できない。TLS が引き続き要ることを、rustdoc に書く。

### 5.3 鍵の取得の共用

`jwt/keys.rs`、`jwt/fetch.rs`、`KeySource`、`KeyFetchError` と、`JwtVerifierBuilder::build` の中の鍵の置き場を組み立てる部分を、非公開のモジュール `keys`（cfg は `jwt` か `introspection-jwt`）に移し、両方の検証器が使う。`jwt` は `KeySource` と `KeyFetchError` を今の名前で再エクスポートする。キャッシュの規則と `JwtVerifier` の振る舞いは変えない（[resource-server §4.5](../../resource-server/README.md#45-jwt-の手元検証jwtverifier)）。キャッシュは検証器ごとに持ち、`JwtVerifier` と `IntrospectionVerifier` の間では共有しない。

未知の `kid`（§5.2 の 5）のときは `refresh` を 1 回呼ぶ。

| `refresh` の結果 | 返すもの |
|---|---|
| 新しい鍵 | 1 回だけ検証し直す。鍵がなければ `no key for the signature` |
| `RefetchTooSoon`（間隔が短いか、ほかの要求が取得している最中） | キャッシュをもう一度読む。最初に使ったものと違う鍵の組なら、1 回だけ検証し直す。同じか、鍵がなければ `no key for the signature` |
| 取得の失敗 | `IntrospectionError::KeyFetch` |
| `Static` | 取り直さず `no key for the signature` |

`JwtVerifier` は同じ場面で `Ok(None)` を返すが、ここではエラーにする。`kid` は攻撃者が選んだ値ではなく、AS の応答の値だからである。

AS の鍵が事前公開なしに替わった直後（`komainu key rotate` など）は、1 つの要求が鍵を取得している間に届いた、ほかの要求が 500 になりうる。取得の完了を待つと、`JwtVerifier` と共用するキャッシュの仕組みを変えることになるので、許容して rustdoc に書く。

### 5.4 example と適合テスト

**example `fapi_resource_server`**

| 変数 | 必須 | 既定 | 意味 |
|---|---|---|---|
| `RS_INTROSPECTION_JWT_ISSUER` | いいえ | なし（JSON） | AS の issuer。応答の `iss` と比べる |
| `RS_JWKS_URL` | 上があるとき必須 | なし | AS の `jwks_uri`。https かループバックの http |

- 両方あれば `SignedResponse::new(issuer, KeySource::JwksUri(url), [Algorithm::Es256])` を設定する。空文字列は、ほかの変数と同じく「ない」とみなす。片方だけなら、足りない変数の名前を示して終了コード 2 で終わる。
- `KeySource::Discover` を使わないのは、適合テストの issuer（`https://komainu.test`）がテスト用の CA の証明書を使い、RS のコンテナーから信頼できないためである。JWKS はループバックの `http://127.0.0.1:8080/jwks` から取る。
- `warm_up` は今までどおり呼ばない。鍵は最初の要求で取る。
- 起動時の行を `FAPI resource server on http://<listen> (resource <uri>, introspection <json|jwt>)` にする。
- `required-features` を `["introspection-jwt", "dpop", "mtls"]` にする。先頭の rustdoc、`conformance/fapi2/run.sh`、`.github/workflows/conformance-fapi2.yml`、`docs/conformance/fapi2.md`（これだけ T3 で直す）のビルドのコマンドを `--features introspection-jwt,dpop,mtls` にそろえる。

**`conformance/fapi2/`**

- `compose.yml` の `resource` の `environment` に、`RS_INTROSPECTION_JWT_ISSUER: ${RS_INTROSPECTION_JWT_ISSUER:-}` と `RS_JWKS_URL: ${RS_JWKS_URL:-}` を足す。
- `run.sh` は、プランの直前に、そのプランの形式（`message-signing` は `jwt`、ほかは `json`）が今の `resource` の形式と違えば、2 つの変数を設定（`json` なら空に）して `resource` だけを作り直し（`up -d --no-deps resource`）、既存の `wait_resource` で待つ。最初の起動は `json` である。作り直しの失敗は環境の失敗（終了コード 2）とする。
- 作り直すと前の `resource` のログが消えるので、作り直す前に `compose logs --no-color resource` を `.work/results/resource-json.log` のように、終わる形式の名前で残す。
- `jwt` のときの値は、`RS_INTROSPECTION_JWT_ISSUER=https://komainu.test` と `RS_JWKS_URL=http://127.0.0.1:8080/jwks` である。2 つの変数は `run.sh` の先頭で空に初期化し、`compose()` が必ず渡す。呼び出し元の環境の値は使わない。
- JWT 形式で動いたことは、`compose.log` の `resource` の起動の行が `introspection jwt` であることと、プランのリソースの呼び出しが 200 になることで確かめる（フォールバックはないので、JWT の検証に失敗すれば 500 になる）。

### 5.5 CI と文書

- `.github/workflows/ci.yml`: `lint` に `cargo clippy -p komainu-resource-server --all-targets --features introspection-jwt -- -D warnings`、`features` に `cargo test -p komainu-resource-server --features introspection` と `--features introspection-jwt` を足す。既存の依存の検査は変えない。
- `docs/security/fapi2-message-signing.md`: 冒頭の対象の節に、§5.5.2 は `komainu-resource-server` について点検すると書く。§5.5.1 の行の下に `§5.5.2-1`（署名付きの応答を要求する）と `§5.5.2-2`（検証する）を足す。どちらも `Met when configured` で、`signed_response` と feature、`Algorithm::Es256` だけを許すこと（FAPI 2.0 が `RS256` を許さないため）、テスト名を書く。末尾の「not listed above」の行から §5.5.2 を除く。`Status` の `Not applicable` の説明（リソースサーバー向けの要件）を、`komainu-resource-server` が満たすものを除くと直し、`Checked on` に更新の日付を足す。`### Conformance suite` の §5.5.1 の項目に、このプランの RS が署名付きの応答を要求して検証すること、スイート自身は検査しないことを書く。
- `docs/security/rfc9701.md`: 対象に `komainu-resource-server` を加える。§4 の要求、§5 の検査（今の「komainu's advice」の行）に `IntrospectionVerifier` を書く。§5 の暗号化の行に、`IntrospectionVerifier` は復号しないと書く。`Status` の説明と `Checked on` も同じように直す。
- `docs/security/{README,rfc7662,rfc7800}.md`、`docs/getting-started.md`（A signed JWT answer に Rust の例、An encrypted JWT answer の末尾の文）、`README.md`、`docs/conformance/fapi2.md`、`conformance/fapi2/README.md`、`crates/resource-server/README.md`（feature の表）、`src/introspection/mod.rs` の rustdoc、`CHANGELOG.md` の `[Unreleased]`。
- `site/src/data/specs.ts` の FAPI 2.0 Message Signing の説明（英日）: チェックリストの対象に、RS の署名付き Introspection 応答を足す。
- `docs/design/resource-server/README.md`: §1、§2（「やらないこと」から JWT の応答を外す。`private_key_jwt` は #153 として残す）、§3、§4.5（鍵の共用）、§4.6、§4.13、§5（「JSON だけを受ける」の判断を更新）、§6（#152 を解決に）。`docs/design/conformance/fapi2.md`: リソースサーバー、Introspection の宛先、バリアントの項目。
- 文書に新しい見出しは足さない（サイトの見出しの訳 `site/src/i18n/doc-headings.ts` を変えずに済む）。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
  T1 --> T3
  T2 --> T3
```

### T1. 検証器

- 依存: なし
- 対象: `crates/resource-server/{Cargo.toml,README.md}`、`crates/resource-server/src/{lib.rs,compile_fail.rs,keys/,jwt/,introspection/}`、`crates/resource-server/tests/{introspection_jwt.rs（新規）,common/introspection.rs}`、`crates/http/Cargo.toml`、`crates/http/tests/{bearer_introspection.rs,bearer_mtls.rs,common/mod.rs}`、`.github/workflows/ci.yml`
- 内容: §5.1〜§5.3、§5.5 の CI、crate の README と rustdoc。F-1〜F-8、N-1〜N-3
  - `tests/introspection_jwt.rs`（feature `introspection-jwt`）: §5.2 の表の各行、`iat` の両端、F-3 の JSON との比較、F-5、§5.1 の `BuildError` と `warm_up`、N-1、N-2
  - `crates/http/tests/`: komainu の AS に対して、F-6 の証明書は `bearer_mtls.rs`、DPoP と F-7 は `bearer_introspection.rs` に足す。dev-dependencies の `komainu-resource-server` に `introspection-jwt` と `dpop` を足す。AS は署名を有効にし（手本は `introspect.rs` の `signing_harness`）、RS のクライアントの `introspection_signed_response_alg` と `SignedResponse` のアルゴリズムを、AS で有効なものにそろえる。`DpopKey` に、リソースへの要求の Proof（メソッド、URL、`ath`）を作る補助を足す
  - `tests/common/introspection.rs` は `introspection` だけのテストも使うので、`komainu_jose` を使わない。`FakeAs` には、文字列で差し替えられる `/jwks` と取得の回数だけを足し、鍵と署名の補助は `introspection_jwt.rs` に置く
  - F-5 の「ほかの要求が取り直した鍵」のテストのため、`FakeAs` の `/jwks` に、応答を保留して合図で返す口を足す。手順: (1) キャッシュが空のとき、要求 A が鍵の取得を始め、応答（古い鍵）を保留する。(2) 時計を 1 秒進め、要求 B が取得を始めて新しい鍵を受け取り、完了する。(3) A の保留を解くと、A は古い鍵で照合に失敗し、`RefetchTooSoon` になり、キャッシュの新しい鍵で通る。時計を進めないと、後から終わった A の古い鍵がキャッシュを上書きする
- 完了条件: F-1〜F-8、N-1〜N-3 を満たす
- 検証: `cargo fmt --all -- --check`、`cargo clippy -p komainu-resource-server --all-targets -- -D warnings` を feature なし、`introspection`、`introspection-jwt`、`jwt`、`--all-features` で、`cargo clippy -p komainu-http --all-targets -- -D warnings`、`cargo test -p komainu-resource-server` を `--features introspection`、`--features introspection-jwt`、`--features jwt`、`--all-features` で、`cargo nextest run -p komainu-http`、`cargo tree -p komainu-resource-server -e normal --prefix none --features introspection` に `komainu-jose` がない

### T2. example と適合テスト

- 依存: T1
- 対象: `crates/resource-server/Cargo.toml`、`crates/resource-server/examples/fapi_resource_server.rs`、`conformance/fapi2/{compose.yml,run.sh,README.md}`、`.github/workflows/conformance-fapi2.yml`
- 内容: §5.4。F-9、F-10
- 完了条件: F-9、F-10 を満たす
- 検証: `cargo clippy -p komainu-resource-server --all-targets --all-features -- -D warnings`、片方の変数だけでの起動が終了コード 2、`bash -n conformance/fapi2/run.sh`、`cargo build --release` で komainu と example を作り直した後の `conformance/fapi2/run.sh security-profile message-signing`（Docker が要る。約 6 分）、`.work/results/` のログの `introspection json` と `introspection jwt`

### T3. 文書

- 依存: T1、T2
- 対象: §5.5 の `docs/`、`README.md`、`CHANGELOG.md`、`site/src/data/specs.ts`、本書の状態欄
- 内容: F-11。本書の状態を「実装済み」にする
- 完了条件: F-11 を満たす。`Notes` に書いたテスト名が、リンク先のファイルにある
- 検証: `python3 -I scripts/check_md_links.py` を変えた Markdown に対して、`cd site && npm ci && npm run build && npm run check:links`

## 7. 未決事項

なし。
