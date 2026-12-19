# 証明書に結び付いたアクセストークン（RFC 8705 §3）設計書

- 状態: レビュー済み
- 最終更新: 2026-12-19
- 関連: [#40](https://github.com/ryoshrimp/komainu/issues/40)（FAPI 2.0 Security Profile）、[mTLS クライアント認証の設計書](../mtls/README.md)（証明書の受け取りと §2 の認証）、[信頼するプロキシの設計書 §6](../trusted-proxies/README.md#6-クライアント証明書の受け取り決定実装は次の-pr)、[FAPI モードの設計書](../fapi2-mode/README.md)、[トークンの設計 §4.11](../../tokens/README.md#411-dpoprfc-9449)（DPoP）、[リソースサーバーの設計 §4.12](../../resource-server/README.md#412-dpop)、[RFC 8705](https://www.rfc-editor.org/rfc/rfc8705)、[RFC 9440](https://www.rfc-editor.org/rfc/rfc9440)、[RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)、[FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html)

## 1. 概要

アクセストークンを TLS クライアント証明書に結び付ける（RFC 8705 §3）。認可サーバー（AS）は、トークンに証明書の SHA-256（`cnf` の `x5t#S256`）を付け、JWT アクセストークンと Introspection の応答に出す。リソースサーバー（RS、`komainu-resource-server`）は、信頼するプロキシが RFC 9440 の `Client-Cert` で渡した証明書と照合する。盗まれたトークンは、証明書の秘密鍵を持たない者には使えない。これで `security_profile = "fapi2"` の送信者制約を「DPoP か mTLS」に広げる。

以下で「フラグ」は、クライアント属性 `tls_client_certificate_bound_access_tokens` を指す。「mTLS の認証方式」は `tls_client_auth` と `self_signed_tls_client_auth` を指す。

## 2. 要件

### 2.1 利用者と目的

- FAPI 2.0 §5.3.2.1-5 を DPoP ではなく mTLS で満たしたいクライアントと運用者。
- `komainu-resource-server` で API を守り、証明書に結び付いたトークンを受け付けたい開発者。

### 2.2 スコープ

- やること
  - ドメインと保存: フラグ、`x5t#S256` の値、FAPI の不変条件、マイグレーション 0034（§5.1）。
  - 登録の入口: CLI、DCR、CIMD（§5.2）。
  - 発行、リフレッシュ、Introspection、同一プロセスの検証（§5.3）。
  - AS メタデータと `mtls_endpoint_aliases`（§5.4）。
  - RS の feature `mtls`（§5.5）。
  - 文書とサイト（§5.6）。
- やらないこと
  - DPoP の鍵と証明書の両方に結び付いたトークン。
  - 失効（CRL、OCSP）の確認。komainu 自身による TLS の終端。RFC 9440 以外の形式の証明書ヘッダー。
  - `komainu serve` の Credential Endpoint での mTLS。HAIP に合わせて DPoP 必須のままにする。mTLS の認証方式のクライアントも、Proof を付ければ今と同じに使える。
  - FAPI 2.0 適合テストの mTLS 版（`sender_constrain=mtls`）と、`fapi_resource_server` の example の変更。
  - 別名のホストと本来のホストで振る舞いを変えること（`Host` は見ない）。
  - #40 のチェックボックスの更新とクローズ。

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | mTLS の認証方式のクライアントのトークンを証明書に結び付ける | フラグが `false` の `tls_client_auth` のクライアントが、Proof なしで `/token` を呼ぶと、`token_type` は `Bearer` で、JWT アクセストークンに `"cnf":{"x5t#S256":"<葉の証明書の DER の SHA-256、パディングなしの base64url>"}` が入る |
| F-2 | フラグが `true` のクライアントのトークンを証明書に結び付ける | mTLS 以外のどの認証方式（`private_key_jwt`、`client_secret_*`、`none`、拡張の方式）でも、証明書付きで `/token` を呼ぶと F-1 と同じ `cnf` が付く。フラグが `false` でこれらの方式なら、証明書を送っても `cnf` は付かない |
| F-3 | 証明書も Proof もなければ発行しない | フラグが `true` のクライアントがどちらも付けずに `/token` を呼ぶと `400 invalid_request`。コードもリフレッシュトークンも消費されず、後で証明書を付けて同じものを使える |
| F-4 | DPoP の Proof を優先する | Proof と証明書の両方があれば、`cnf` は `jkt` だけ、`token_type` は `DPoP`。フラグが `true` でも、Proof があれば証明書はなくてよい |
| F-5 | Introspection が `cnf` を返す | 証明書に結び付いたトークンの応答は `"token_type":"Bearer"` と `"cnf":{"x5t#S256":"..."}` を持つ。JWT の応答（RFC 9701）の `token_introspection` も同じ |
| F-6 | 公開クライアントのリフレッシュトークンを証明書に結び付ける | `none` でフラグが `true` のクライアントのリフレッシュトークンは、発行時と同じ証明書でだけ使え、別の証明書なら `400 invalid_grant`、証明書も Proof もなければ F-3 の `400 invalid_request`。使ってもローテーションしない |
| F-7 | 機密クライアントのリフレッシュトークンは証明書に直接結び付けない | `tls_client_auth` のクライアントは、同じサブジェクトの新しい証明書で更新でき、新しいアクセストークンは新しい証明書に結び付く |
| F-8 | FAPI のクライアントは DPoP か mTLS | `fapi2` は `dpop_bound_access_tokens` とフラグの少なくとも一方が `true`。登録（CLI の `create`、DCR、CIMD）で省略した値は §4.1 の表、更新は §5.1 のとおり。両方 `false` の登録は拒む |
| F-9 | メタデータ | `proxy.client_cert = true` なら `tls_client_certificate_bound_access_tokens: true` を出し、`false` ならメンバーごと省く |
| F-10 | 別名 | `proxy.mtls_base_url` を設定すると `mtls_endpoint_aliases` に 4 つのエンドポイントを出す。別名の URL を `htu` にした Proof が通る |
| F-11 | RS が証明書を照合する | 証明書に結び付いたトークンは、信頼する接続元からの `Client-Cert` がその証明書のときだけ通り、違う、ない、壊れている、信頼しない接続元、のどれでも `401 invalid_token`。JWT と Introspection の両方の検証器で同じ |
| F-12 | RS が送信者制約を必須にできる | `MtlsMode::Required` では `cnf` のない Bearer トークンが `401 invalid_token`。`DpopMode::Allowed` と合わせると、DPoP のトークンと証明書に結び付いたトークンの両方が通る |
| F-13 | 登録の制限 | `proxy.client_cert = false` のとき、フラグが `true` の登録は DCR で `400 invalid_client_metadata`、CLI で終了コード 2。CIMD の文書のフラグは無視し、書かれていないものとして扱う（今と同じ） |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 既存の動作 | フラグが `false` で mTLS の認証方式でないクライアントの `/token` と `/introspect` の応答は、JWT のクレームも含めて変わらない。RS は `with_mtls` を呼ばなければ今と同じ | 既存のテストが、構造体への項目の追加と §5.1 の FAPI の文言のほかは変更なしで通る（mTLS の認証方式のテストを除く） |
| N-2 | 依存 | ワークスペースに新しい外部 crate を足さない。RS の feature `mtls` は `komainu-jose` と `reqwest` に依存しない | `Cargo.lock` に `[[package]]` の追加がない。`cargo tree -p komainu-resource-server -e normal --prefix none --features mtls` |
| N-3 | 偽のヘッダー | RS は、信頼しない接続元の `Client-Cert` と `Client-Cert-Chain` を内側のサービスに渡さない | §5.5 のテスト |

### 2.5 前提と制約

- 秘密鍵の所持は、TLS を終端したプロキシのハンドシェイクで確かめられている。AS の証明書の受け取りは実装済みで、`RequestContext::client_certificate` に入る。
- 結び付けでは、証明書の連鎖も有効期間も検証しない。証明書は所持の証明にだけ使う（RFC 8705 §6.2）。mTLS の認証方式の検証は今のままである。
- AS は RSA（2048〜4096 ビット）と P-256 以外の鍵の証明書を「証明書なし」として扱う。この制約は残る。RS は DER のハッシュだけを使うので、鍵の種類を問わない。
- RFC 8705 は証明書に結び付いたトークンの `token_type` を定めない。§3 は RFC 6750 の要求を使うので `Bearer` にする。
- `cnf` の鍵のメンバーが 2 つあるトークンは、`komainu-jose` と RS の既存の実装が無効にする。

## 3. 全体構成

| コンポーネント | 責務 | 配置 | 詳細 |
|---|---|---|---|
| ドメインと保存 | 値の型、フラグ、FAPI の不変条件、列 | `crates/domain`、`crates/adapter-postgres`、`crates/testkit` | §5.1 |
| 登録の入口 | 管理、DCR、CIMD、CLI | `crates/application`、`crates/server/src/cli` | §5.2 |
| 発行と検証 | 結び付けの決定、リフレッシュ、Introspection | `crates/application/src/token`、`crates/http/src/bearer.rs` | §5.3 |
| メタデータと別名 | RFC 8414 のメンバー、`htu`、`aud` | `crates/application`、`crates/http`、`crates/komainu`、`crates/server` | §5.4 |
| RS の照合 | `Client-Cert` の読み取りと照合 | `crates/resource-server` | §5.5 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| 両方ある要求 | DPoP だけに結び付ける | Proof は明示の意思表示である。仕様に両方の結び付けの定めがなく、既存の検証側も拒む。DPoP 必須の Credential Endpoint を mTLS のクライアントが使い続けられる | 証明書を優先、両方に結び付ける、要求を拒む |
| 証明書がないとき | `400 invalid_request` | 結び付かないトークンを出さず、プロキシの設定の誤りにも気付ける（RFC 8705 §3.4 は AS の裁量） | 結び付けずに発行、`invalid_client` |
| RS の信頼の判定 | 直前の接続元が CIDR に入ること | AS の `proxy.trusted` と同じ。証明書は公開情報なので、偽のヘッダーを信じると結び付けが意味を失う | 常に信じる、利用者の関数に任せる |
| RS の Structured Fields | `sfv` | feature `http-signatures` で使っている | 自前の読み取り |

### 3.2 主要な流れ

```mermaid
sequenceDiagram
  participant C as クライアント
  participant P as プロキシ（TLS の終端）
  participant AS as komainu
  participant RS as リソースサーバー
  C->>P: POST /token（mTLS）
  P->>AS: Client-Cert: :DER:
  AS->>AS: 認証、結び付けの決定（§5.3）
  AS-->>C: access_token（cnf.x5t#S256）
  C->>P: GET /resource（同じ証明書、Bearer）
  P->>RS: Client-Cert: :DER:
  RS->>RS: トークンの検証、SHA-256(DER) == cnf.x5t#S256
  RS-->>C: 200、または 401 invalid_token
```

## 4. コンポーネント間の契約

### 4.1 komainu-domain

```rust
/// The SHA-256 thumbprint of a certificate (`x5t#S256`, RFC 8705 §3.1): 43 characters of
/// unpadded base64url.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct X5tS256(String);

impl X5tS256 {
    /// Accepts the same canonical form as [`Jkt::parse`].
    pub fn parse(value: &str) -> Result<Self, InvalidX5tS256>;
    /// The thumbprint of a certificate in DER.
    pub fn of_der(der: &[u8]) -> Self;
    pub fn as_str(&self) -> &str;
}

impl AccessToken {
    /// Binds the token to a certificate. `InvalidState` when it is bound to a DPoP key.
    pub fn with_certificate(self, x5t: X5tS256) -> Result<Self, DomainError>;
    pub fn x5t_s256(&self) -> Option<&X5tS256>;
}
// RefreshToken に同じ 2 つのメソッドを足す。

impl SecurityProfile {
    /// `(dpop_bound_access_tokens, tls_client_certificate_bound_access_tokens)` of a FAPI client
    /// that is registered with `method`, filling the omitted values.
    pub fn fapi2_sender_constraint(
        method: &TokenEndpointAuthMethod,
        dpop: Option<bool>,
        certificate: Option<bool>,
    ) -> (bool, bool);
}
```

- `AccessTokenRecord` と `RefreshTokenRecord` に `pub x5t_s256: Option<X5tS256>` を足す。`AccessToken::issue` と `RefreshToken::issue` の引数は変えない。`from_record` は今と同じく検査しない。両方ある記録は `with_certificate` と PostgreSQL の CHECK が防ぐ。
- `NewClient` と `ClientRecord` に `pub tls_client_certificate_bound_access_tokens: bool`、`ClientUpdate` に `Option<bool>` を足す。`Client::tls_client_certificate_bound_access_tokens(&self) -> bool`。
- `SecurityProfile::FAPI2_DPOP_BOUND_ACCESS_TOKENS` を削除し、使っている箇所を `fapi2_sender_constraint` に替える（未リリースの定数である）。

`fapi2_sender_constraint` の値。「既定」は、mTLS の認証方式なら `(false, true)`、それ以外なら `(true, false)`。

| `dpop` | `certificate` | 結果 |
|---|---|---|
| 省略 | 省略 | 既定 |
| `true` | 省略 | `(true, false)` |
| 省略 | `true` | `(false, true)` |
| `false` | 省略 | `(false, 既定の certificate)` |
| 省略 | `false` | `(既定の dpop, false)` |
| 指定 | 指定 | 指定のまま |

結果が `(false, false)` のとき、この関数は何もしない。不変条件（§5.1）が登録を拒む。

### 4.2 komainu-application

```rust
impl ClientCertificate {
    /// `x5t#S256` of the leaf.
    pub fn thumbprint(&self) -> X5tS256;
}

pub struct ApplicationConfig {
    /// The base URL of the endpoints that ask for a client certificate (RFC 8705 §5), without a
    /// trailing `/`. `None` by default. Used only while `client_certificates` is on.
    /// `KomainuBuilder` overwrites it with `HttpConfig::mtls_base_url()`.
    pub mtls_base_url: Option<String>,
    // ほかは変えない
}
impl ApplicationConfig {
    pub fn with_mtls_base_url(self, value: Option<String>) -> Self;
}
```

- `RegisterClient` と `ClientView` に `tls_client_certificate_bound_access_tokens: bool` を足す。
- `AccessTokenInfo` と `IntrospectedToken` に `pub x5t_s256: Option<X5tS256>` を足す。
- `ServerCapabilities` に `pub tls_client_certificate_bound_access_tokens: bool` を足す。値は `config.client_certificates`。
- `ServerCapabilities` に `pub mtls_base_url: Option<String>` を足す。値は、`config.client_certificates` が `true` のときの `config.mtls_base_url`、`false` なら `None`。メタデータ、`htu`、`aud` はすべてこの規則の値を使う（`HttpConfig` の値を直接見ない）ので、公開する別名と受け付ける別名は食い違わない。`AppState::new` を直接使う利用者は `ApplicationConfig::with_mtls_base_url` を自分で呼ぶ（rustdoc に書く）。
- `AdminError::ClientCertificatesDisabled`（文言 `tls_client_certificate_bound_access_tokens needs client certificates, which are disabled`）を足す。
- `RESERVED_METADATA_MEMBERS` に `tls_client_certificate_bound_access_tokens` と `mtls_endpoint_aliases` を足す。

### 4.3 komainu-http

```rust
impl HttpConfig {
    /// Sets the base URL that clients use for mutual TLS (RFC 8705 §5). The rules are those of
    /// `public_base_url`; `http` is accepted only when `public_base_url` is `http`.
    pub fn with_mtls_base_url(self, url: &str) -> Result<Self, HttpConfigError>;
    pub fn mtls_base_url(&self) -> Option<&str>;
}

pub enum HttpConfigError {
    /// `with_mtls_base_url`: the reason, such as "must use https".
    #[error("mtls_base_url {0}")]
    InvalidMtlsBaseUrl(String),
    // ほかは変えない
}

/// RFC 8705 §5.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct MtlsEndpointAliases {
    pub token_endpoint: String,
    pub revocation_endpoint: String,
    pub introspection_endpoint: String,
    pub pushed_authorization_request_endpoint: String,
}
```

`AuthorizationServerMetadata` に、`dpop_signing_alg_values_supported` の直後へ次の順で足す。`tls_client_certificate_bound_access_tokens: bool`（`false` なら省く）、`mtls_endpoint_aliases: Option<MtlsEndpointAliases>`（`None` なら省く）。

### 4.4 komainu-resource-server（feature `mtls`）

```rust
/// How a `BearerLayer` treats a Bearer credential when certificate-bound tokens are enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MtlsMode {
    /// A certificate-bound token is checked; a Bearer token without `cnf` is accepted too.
    Allowed,
    /// A Bearer credential must be a certificate-bound token.
    Required,
}

#[derive(Debug, Clone)]
pub struct MtlsConfig { /* private */ }

impl MtlsConfig {
    /// `trusted_proxies`: the CIDRs (`10.0.0.0/8`) or addresses of the proxies whose
    /// `Client-Cert` header is believed.
    pub fn new<I, S>(mode: MtlsMode, trusted_proxies: I) -> Result<Self, MtlsConfigError>
    where I: IntoIterator<Item = S>, S: AsRef<str>;
    pub fn mode(&self) -> MtlsMode;
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum MtlsConfigError {
    #[error("at least one trusted proxy is required")]
    NoTrustedProxy,
    #[error("not a CIDR or an IP address: {0}")]
    InvalidProxy(String),
    #[error("host bits are set in {0}")]
    HostBitsSet(String),
    #[error("a /0 range cannot be trusted: {0}")]
    TrustsEveryAddress(String),
}

impl BearerConfig {
    pub fn with_mtls(self, mtls: MtlsConfig) -> Self;
    pub fn mtls(&self) -> Option<&MtlsConfig>;
}
impl ProtectedResourceMetadata {
    /// True when `BearerConfig::with_mtls` is set.
    pub fn tls_client_certificate_bound_access_tokens(&self) -> bool;
}
```

### 4.5 エラーの一覧

| 状況 | 応答 | 監査 |
|---|---|---|
| フラグが `true`、証明書も Proof もない | `400 invalid_request` | なし（ほかの `invalid_request` と同じ）。`request_id` 付きの debug ログ |
| 証明書に結び付いたリフレッシュトークンを、別の証明書、Proof だけ、またはフラグが `false` で証明書なしで使う | `400 invalid_grant` | なし（DPoP の鍵の不一致と同じ） |
| FAPI のクライアントの登録で両方 `false` | DCR `400 invalid_client_metadata`、CIMD は不正な文書、CLI は終了コード 2 | 今の登録の失敗と同じ |
| `client_cert = false` でフラグ `true` の登録 | DCR `400 invalid_client_metadata`、CLI は終了コード 2。CIMD は無視する | 同上 |
| RS で証明書が一致しない | `401`、`WWW-Authenticate: Bearer error="invalid_token"` | なし |

## 5. コンポーネント詳細

### 5.1 ドメインと保存

- `X5tS256` は `crates/domain/src/shared/x5t.rs` に置く。`Jkt` と同じ判定は共通の関数にする。
- FAPI の不変条件: `dpop_bound_access_tokens` の検査を「どちらも `false` なら違反」に替える。文言は `fapi2 client must have dpop_bound_access_tokens or tls_client_certificate_bound_access_tokens`。両方 `true` は許す（この場合、`dpop_bound_access_tokens` により Proof が必須になる）。
- FAPI でないクライアントには、2 つの値の組み合わせの制約を設けない。
- `Client::update`: 省略した値は今の値を保つ。更新後が `fapi2` で、今の値が両方 `false` のときだけ、更新後の認証方式と更新の 2 つの `Option` をそのまま `fapi2_sender_constraint` に渡した値にする。見える変化は、プロファイルのない mTLS の認証方式のクライアントに `fapi2` を付けたとき、これまで `dpop_bound_access_tokens = true` になったのが、フラグだけ `true` になること。`ClientUpdate::security_profile` の rustdoc と CLI の `--security-profile` の説明も合わせて直す。
- マイグレーション `0034_certificate_bound_tokens.sql`。`crates/adapter-postgres/src/lib.rs` の一覧にも登録する。

```sql
-- #40: RFC 8705 §3.
ALTER TABLE clients
    ADD COLUMN tls_client_certificate_bound_access_tokens boolean NOT NULL DEFAULT false;
ALTER TABLE access_tokens
    ADD COLUMN x5t_s256 text CHECK (x5t_s256 IS NULL OR octet_length(x5t_s256) = 43),
    ADD CONSTRAINT access_tokens_one_confirmation CHECK (dpop_jkt IS NULL OR x5t_s256 IS NULL);
ALTER TABLE refresh_tokens
    ADD COLUMN x5t_s256 text CHECK (x5t_s256 IS NULL OR octet_length(x5t_s256) = 43),
    ADD CONSTRAINT refresh_tokens_one_confirmation CHECK (dpop_jkt IS NULL OR x5t_s256 IS NULL);
```

受け入れ条件:

- §4.1 の表の 6 行を、`private_key_jwt` と `tls_client_auth` の両方で確かめる。
- `dpop_jkt` のあるトークンへの `with_certificate` は `InvalidState`。
- `fapi2` のクライアントを両方 `false` に更新すると違反になる。`dpop_bound_access_tokens = true` の `fapi2` のクライアントを、2 つを省略して更新しても値が変わらない。両方 `false` の `tls_client_auth` のクライアントに `fapi2` だけを付けると `(false, true)`、`private_key_jwt` なら `(true, false)` になる。
- testkit の適合ケースで、クライアントのフラグと 2 種のトークンの `x5t_s256` が往復する（メモリと PostgreSQL の両方）。`refresh_tokens().update` でも保たれる。`dpop_jkt` と `x5t_s256` の両方がある行の INSERT は PostgreSQL で失敗する。

### 5.2 登録の入口

| 入口 | 名前 | 省略時 |
|---|---|---|
| CLI `client create` | `--tls-client-certificate-bound-access-tokens <true\|false>` | `fapi2` なら §4.1、それ以外は `false` |
| CLI `client update` | 同じ | 変えない |
| DCR、CIMD | `tls_client_certificate_bound_access_tokens`（真偽値。違う型は今の `dpop_bound_access_tokens` と同じ誤り） | 同上 |

- CLI の出力（text と JSON）と DCR の応答に、`dpop_bound_access_tokens` と並べて常に出す。
- 検査 `checks::check_certificate_bound(config, value: bool)`: `value` が `true` で `config.client_certificates` が `false` なら `AdminError::ClientCertificatesDisabled`。管理の登録と、DCR の登録と更新で呼ぶ。管理の更新では、`Client::update` の前後でフラグを比べ、`false` から `true` に変わったときだけ呼ぶ。
- CIMD では、`config.client_certificates` が `false` ならメンバーを読まず、省略として扱う。文書は複数の AS が共有するので、komainu が対応しないことを理由に拒まない（対応しないスコープを落とすのと同じ方針）。`fapi2` の文書でフラグだけが `true` なら、`fapi2_sender_constraint(method, dpop, None)` により DPoP が必須になる。型の検査（真偽値でない）も、読まないときは行わない。
- CLI は設定の `proxy.client_cert` を読んでいる `ApplicationConfig` を通るので、CLI だけの検査は足さない。

受け入れ条件: F-8、F-13。DCR で `security_profile = "fapi2"` と `tls_client_auth` だけを送ると、応答が `dpop_bound_access_tokens: false` と `tls_client_certificate_bound_access_tokens: true` になる。CIMD の `private_key_jwt` でフラグ `true` の文書は、`client_cert = true` ならフラグが `true`、`false` ならフラグが `false` のクライアントになり、どちらも受け付ける。フラグがすでに `true` のクライアントは、`client_cert = false` でもほかの属性を更新できる。

### 5.3 発行と検証（komainu-application）

結び付けは、両方に結び付いた状態を表せない型で渡す。

```rust
/// What the tokens of a request are bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SenderBinding<'a> {
    None,
    Dpop(&'a Jkt),
    Certificate(&'a X5tS256),
}
```

`GrantHandler::handle` と各グラントの `dpop: Option<&Jkt>` を `binding: SenderBinding<'_>` に替える。`IssueAt` の `access_jkt` と `refresh_jkt` は `access: SenderBinding` と `refresh: SenderBinding` に替える。

`TokenService::exchange` は、`supports_grant` と `dpop_bound_access_tokens` の検査（どちらも今のまま）の後で、上から順に決める。

| 順 | 条件 | 結果 |
|---|---|---|
| 1 | 検証済みの Proof がある | `Dpop` |
| 2 | 認証方式が mTLS かフラグが `true` で、証明書がある | `Certificate` |
| 3 | フラグが `true` で、証明書がない | `invalid_request` |
| 4 | それ以外 | `None` |

- `Certificate` のとき、アクセストークンの記録に `with_certificate`、JWT に `cnf: {"x5t#S256": ...}`、応答の `token_type` は `Bearer`。JWE のアクセストークンも中身は同じ。
- 監査 `token.issued` には、要求から決めた `binding` ではなく、実際にアクセストークンに付けた結び付けを書く。`Certificate` なら `x5t_s256`、`Dpop` なら今と同じ `dpop_jkt`。ハンドラーが発行した結果（`Step::Issued`）から `exchange` に伝える。下のリフレッシュの例外で結び付いたトークンも記録に残る。
- リフレッシュトークンの結び付け（`refresh`）: `dpop` を渡している今の箇所では、公開クライアントなら `binding`、それ以外は `None`。`client_credentials`、`jwt-bearer`、拡張グラントは今と同じく `None`。
- リフレッシュ（`refresh_token` グラント）
  - `old.x5t_s256()` があれば、要求の証明書（`ctx.client_certificate`）のサムプリントと等しくなければ `invalid_grant`。`binding` ではなく証明書そのものを見るので、Proof を足しても証明書は省けない。検査は `dpop_matches` の直後に置く。
  - `old.x5t_s256()` があって `binding` が `None`（発行後にフラグが `false` になった場合）なら、アクセストークンの `access` は `Certificate` にする。
  - `is_sender_constrained` に `x5t_s256().is_some()` を足す。
  - フラグを後から `true` にした公開クライアントの、結び付いていない古いトークンは、今のローテーションで新しいトークンに替わり、新しいほうが結び付く。
- 順 3 は更新の要求でも同じに働く。結び付いたリフレッシュトークンを証明書なしで使うと、フラグが `true` なら `invalid_request`、`false` なら `invalid_grant` になる。
- Introspection: `token_type` は `Bearer`、`cnf` は `{"x5t#S256": ...}`。`TokenServiceVerifier`（komainu-http）は `Confirmation::X5tS256` に写す。
- `/revoke` と `/introspect` は、トークンの結び付けを確かめない（今と同じ）。`/par` は証明書を認可コードに結び付けない。

受け入れ条件（`crates/application/tests/token_mtls.rs`、新規）: F-1〜F-7 を、認可コード、`client_credentials`、リフレッシュで確かめる。F-3 の後に同じコードが使えること。フラグを `false` に戻した公開クライアントの更新が、証明書ありで `cnf` 付き、証明書なしで `invalid_grant` になり、監査に `x5t_s256` が残ること。証明書に結び付いたリフレッシュトークンを Proof だけで使うと `invalid_grant` になること。`private_key_jwt` の再試行には新しいアサーションを使う（`jti` は認証時に消費される）。

### 5.4 メタデータと別名

設定 `[proxy]`:

| キー | 型 | 既定値 | 意味 |
|---|---|---|---|
| `mtls_base_url` | 文字列 | `""`（なし） | クライアントが mTLS で使うベース URL。例 `https://mtls.auth.example.com` |

- 設定エラー（終了コード 2）は `config::validate` で見つける: `client_cert = false` なのに空でない（`proxy.mtls_base_url requires proxy.client_cert`）、`with_mtls_base_url` の誤り（先頭に `proxy.` を付けて出す）。
- `with_mtls_base_url` の誤りは `InvalidMtlsBaseUrl` の次の理由: `is not an absolute URL: <url::ParseError>`、`must not have a query or a fragment`、`must use https`、`has an unsupported scheme: <scheme>`、`must have a host`、`must differ from public_base_url`。最後の判定は、どちらも `url::Url` に読み、末尾の `/` を除いた文字列で比べる（ホストの大文字小文字と既定ポートは `Url` が正規化する）。保存する値は、`public_base_url` と同じく、入力から末尾の `/` を除いた文字列。
- `allow_insecure_http` の扱い: `public_base_url` が `http` のときだけ `mtls_base_url` の `http` を受ける。
- メタデータの `mtls_endpoint_aliases` は、`ServerCapabilities::mtls_base_url` があるときに出す。値は `{mtls_base_url}/token`、`/revoke`、`/introspect`、`/par`。
- `KomainuBuilder` は `client_certificates` と同じ箇所で `mtls_base_url` を `ApplicationConfig` に写す。
- DPoP の Proof（`/token` と `/par`）: `htu` は本来の URL か、設定があれば別名の URL のどちらかと一致すればよい。別名の検証は、本来の URL での検証が `DpopError::UriMismatch` のときだけ行う。再送の記録とノンスは共通。
- クライアントアサーションの `aud`: FAPI でないクライアントは、今受け付けているエンドポイント URL のそれぞれについて、別名の URL も受け付ける。FAPI のクライアントは issuer の文字列だけのまま。
- jwt-bearer の外部アサーションの `aud`: FAPI かどうかによらず、今の issuer と `{issuer}/token` に、別名の `/token` を足す。
- 拡張の認証方式に渡す `endpoint_url` は本来の URL のまま。`issuer` とほかのメンバーも変わらない。

受け入れ条件: F-9、F-10。`mtls_base_url` がなければ `mtls_endpoint_aliases` は出ず、別名の `htu` は `invalid_dpop_proof`。`signed_metadata` にも新しいメンバーが入る。クライアントアサーションの別名の `aud` は、FAPI でないクライアントで通り、FAPI のクライアントで `invalid_client`。jwt-bearer の外部アサーションの別名の `/token` の `aud` は、どちらのクライアントでも通る。`mtls_base_url` がなければ、どの別名の `aud` も拒む。

### 5.5 リソースサーバー

- feature: `mtls = ["dep:base64", "dep:ipnet", "dep:sfv", "dep:sha2"]`。`base64` と `ipnet` を optional の依存に足す。`crates/komainu` の feature `http` に `komainu-resource-server/mtls` を足す（`dpop` と同じ）。配置は `crates/resource-server/src/mtls.rs`。
- `MtlsConfig::new`: `ipnet` で読む。IPv4 射影アドレスの範囲（`::ffff:0:0/96` 以下）は IPv4 の範囲に直してから判定する（komainu-http の `canonical_net` と同じ）。空なら `NoTrustedProxy`、プレフィックス長 0 は `TrustsEveryAddress`。誤りに入れる文字列はどれも入力のまま（正しい範囲の候補は出さない）。
- 層の流れ（`with_mtls` があるとき）
  1. 最初に、直前の接続元（`ConnectInfo<SocketAddr>` の IP を `to_canonical` した値）が信頼する範囲に入るかを決める。入らないか `ConnectInfo` がなければ、`Client-Cert` と `Client-Cert-Chain` を要求から取り除く。信頼する接続元のヘッダーは内側にも渡す。
  2. Bearer の流れで、検証器の応答の後の `confirmation` の検査を次の表に替える。

| `confirmation` | `with_mtls` なし | `Allowed` | `Required` |
|---|---|---|---|
| なし | 通す | 通す | `invalid_token` |
| `X5tS256` | `invalid_token` | 証明書と一致すれば通す。それ以外は `invalid_token` | 同じ |
| `Jkt`、`Unsupported` | `invalid_token` | `invalid_token` | `invalid_token` |

- 証明書の読み取りは、`X5tS256` のトークンのときだけ行う。`Client-Cert` がちょうど 1 行で、Structured Field の Item の Byte Sequence で、空でなく、パラメーターがないこと。それ以外は証明書なしとして扱う。ヘッダーの値とトークンはログに出さない。X.509 としては読まず、`Client-Cert-Chain` も使わない。
- 照合は、DER の SHA-256 のパディングなしの base64url と `cnf` の値の文字列の一致。
- `Authorization: DPoP` の流れは変えない。証明書は見ず、`X5tS256` のトークンは今のとおり拒む。`MtlsMode::Required` は Bearer の資格情報だけに効く。
- `DpopMode::Required` では Bearer を検証器の前に拒むので、証明書に結び付いたトークンも通らない。両方を受け付けるには `DpopMode::Allowed` と `MtlsMode::Required` を使う。この 2 つの組み合わせを `with_mtls` の rustdoc に書く。
- ログ: 信頼する接続元のヘッダーの形が悪いときは warn。`ConnectInfo` がない要求で証明書に結び付いたトークンが来たときは、`into_make_service_with_connect_info` が要ることを warn（これだけを出す）。信頼しない接続元のヘッダーを取り除いたとき、ヘッダーがないとき、証明書が一致しないときは debug。
- `MtlsConfig` と `with_mtls` の rustdoc、RS の `README.md` に、次の前提を書く。rustdoc には `into_make_service_with_connect_info::<SocketAddr>()` を使う例を 1 つ載せる。
  - プロキシは、外から来た `Client-Cert` と `Client-Cert-Chain` を必ず消すか上書きする（RFC 9440 §4）。証明書は公開情報なので、怠ると盗んだトークンを偽のヘッダーで使える。
  - CIDR にはプロキシだけを入れる。プロキシは証明書の秘密鍵の所持をハンドシェイクで確かめる。
  - サービスは `ConnectInfo<SocketAddr>` を渡して動かす。
- `Authenticated::scheme()` は `Bearer`。`WWW-Authenticate` の形は変えない。
- PRM: `with_mtls` があれば `tls_client_certificate_bound_access_tokens: true` を出し、なければ省く。`with_metadata` との呼び出し順によらない。
- 検証器（JWT、Introspection）は変えない。`cnf.x5t#S256` はすでに読んでいる。
- CI（`.github/workflows/ci.yml`）の RS の clippy に `--features mtls` の行を足し、`komainu-jose` と `reqwest` に依存しないことの確認も足す。`features` ジョブに `cargo test -p komainu-resource-server --features mtls` を足す。

受け入れ条件:

- `crates/resource-server/tests/mtls.rs`（新規、`required-features = ["mtls"]`）: 上の表の全部の欄、F-11 の失敗の 4 通り、2 行の `Client-Cert`、パラメーター付き、`ConnectInfo` なし、フォーム本文のトークン、N-3、PRM。`DpopMode::Allowed` と `MtlsMode::Required` の組み合わせ（`#[cfg(feature = "dpop")]`）で、DPoP のトークンが通り `cnf` のない Bearer が拒まれる。
- `MtlsConfig::new` の誤りの 4 通りと、`::ffff:0:0/96` が `TrustsEveryAddress` になること。
- `crates/http/tests/` に、AS が発行したトークンを RS の層が検証する結合テストを、JWT、Introspection、`TokenServiceVerifier` の 3 つで置く。正しい証明書で 200、別の証明書で 401。

### 5.6 文書

英語で書く（設計書を除く）。

| ファイル | 変更 | タスク |
|---|---|---|
| `crates/resource-server/README.md` と rustdoc（`BearerLayer`、`Confirmation`、`VerifiedToken::confirmation`、`DpopMode::Disabled`、`jwt`、`introspection`） | feature `mtls` の行。「`cnf` 付きのトークンは Bearer として拒む」を、`with_mtls` があれば証明書と照合する、に直す | T4 |
| `docs/security/rfc9728.md`、`docs/security/rfc7800.md` | `tls_client_certificate_bound_access_tokens` の行を `Met when configured` に、`x5t#S256` の記述を直す | T4 |
| `docs/design/resource-server/README.md` | §2 の「やらないこと」と §6 の mTLS の行を解決済みにし、本書へリンクする | T4 |
| `docs/security/rfc8705.md` | 前書き。§3・§3.1、§3.2、§3.3・§3.4、§4 を `Met` か `Met when configured` に、§5 を `Met when configured` に。§7.1（リフレッシュトークン）の行を足す。`## Notes` に `### Certificate-bound access tokens`（決定の表、リフレッシュトークン、証明書の更新で古いトークンが使えなくなること）。プロキシが `/authorize` と同じホストで証明書を求めると、ブラウザーが証明書の選択を出すことがあり、`mtls_base_url` で分けられること。RS の検査の場所 | T5 |
| `docs/security/fapi2-security-profile.md` | 前書き、§5.3.2.1-4、§5.3.2.1-5（「Mutual TLS is not supported」を消す）、`### Per-client profile` の表、`### Mutual TLS`、HAIP の段落 | T5 |
| `docs/security/rfc9700.md`（§2.2.1・§4.10.1）、`rfc9449.md`（98 行目）、`rfc8414.md`、`rfc7591.md`、`rfc7662.md`・`rfc9068.md`（`cnf` の記述があれば） | `Gap (#40)` を外し、新しいメンバーを足す | T5 |
| `docs/conformance/fapi2.md`、`docs/design/conformance/fapi2.md` | mTLS に対応していないという記述を、対応済みで適合テストの mTLS 版は未実施、に直す | T5 |
| `docs/design/tokens/README.md`、`docs/design/changes/mtls/README.md`（`mtls_endpoint_aliases` を出さないとした箇所） | 解決の注記と本書へのリンク | T5 |
| `docs/getting-started.md`、`README.md`、`config/komainu.example.toml` | 証明書に結び付いたトークン、`mtls_base_url`、CLI のオプション（toml は T3） | T5 |
| `CHANGELOG.md` の `[Unreleased]` | `Added`（AS、RS、マイグレーション 0034）、`Changed`（公開構造体の項目の追加、mTLS の認証方式のトークンが結び付くこと、FAPI の不変条件） | T5 |
| `site/src/data/specs.ts`、`site/src/i18n/{en,ja,doc-headings}.ts` | 「まだ対応していない」を直す。新しい見出しの訳を足す | T5 |

受け入れ条件: 準拠表に書いたテスト名が実在する。`rg -i 'not supported yet|does not support mutual TLS|not here yet|まだ対応|まだ実装|mTLS.*対応していない' docs README.md site/src -g '!docs/design/changes/**'` の結果に、証明書に結び付いたトークンに対応していないという記述が残らない。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
  T2 --> T3
  T3 --> T4
  T4 --> T5
```

1 タスク 1 コミットで、全部を 1 つの PR にする。T1〜T3 が AS 側、T4 が RS 側、T5 が文書である。

「共通の検証」は次の 4 つを指す（PostgreSQL のテストに Docker が要る）。

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --features pg-tests -- -D warnings
cargo nextest run --workspace --features pg-tests
cargo test --doc --workspace --features pg-tests
```

### T1. ドメイン、保存、登録の入口

- 依存: なし
- 対象: `crates/domain/src/shared/`、`crates/domain/src/client/client.rs`、`crates/domain/src/token/`、`crates/adapter-postgres/`、`crates/testkit/`、`crates/application/src/admin/`、`registration/`、`client_metadata/document.rs`、`crates/server/src/cli/`、`NewClient` などを作っているすべての箇所（`rg -l 'dpop_bound_access_tokens' crates`）、各テスト
- 内容: §4.1、§4.2 のうち `RegisterClient`・`ClientView`・`AdminError`（`crates/server/src/cli/mod.rs` の `admin_exit` で終了コード 2）、§5.1、§5.2。F-8、F-13。CLI の `unwrap_or(fapi2)` も `fapi2_sender_constraint` に替える
- 完了条件: §5.1 と §5.2 の受け入れ条件のテストが通る
- 検証: 共通の検証

### T2. 発行、リフレッシュ、Introspection

- 依存: T1
- 対象: `crates/application/src/client_certificate.rs`、`token/`、`crates/http/src/bearer.rs`、`crates/application/tests/token_mtls.rs`（新規）
- 内容: §4.2（`ClientCertificate`、`AccessTokenInfo`、`IntrospectedToken`）、§5.3。F-1〜F-7
- 完了条件: §5.3 の受け入れ条件のテストが通る
- 検証: 共通の検証

### T3. メタデータと別名

- 依存: T2
- 対象: `crates/application/src/config.rs`、`capabilities.rs`、`token/mod.rs`、`crates/http/src/state.rs`、`metadata.rs`、`lib.rs`、`crates/komainu/src/builder.rs`、`crates/server/src/config/`、`wiring.rs`、`config/komainu.example.toml`、各テスト
- 内容: §4.2 のうち `ApplicationConfig`・`ServerCapabilities`・`RESERVED_METADATA_MEMBERS`、§4.3、§5.4。F-9、F-10。`metadata.rs` の `every_serialized_member_is_reserved` に新しい 2 つのメンバーを入れる。`capabilities.rs` のモジュールと `ServerCapabilities` の rustdoc にある「URL に依存しない」という説明も直す
- 完了条件: §5.4 の受け入れ条件のテストが通る
- 検証: 共通の検証

### T4. リソースサーバー

- 依存: T3
- 対象: `crates/resource-server/`、`crates/komainu/Cargo.toml`、`crates/http/Cargo.toml`（dev-dependencies の feature）、`crates/http/tests/`、`.github/workflows/ci.yml`、§5.6 の T4 の文書
- 内容: §4.4、§5.5。F-11、F-12、N-2、N-3
- 完了条件: §5.5 の受け入れ条件のテストが通る。`Cargo.lock` に新しい `[[package]]` がない
- 検証: 共通の検証と、`cargo clippy -p komainu-resource-server --all-targets` を feature なし、`--features mtls`、`--all-features` の 3 通り（それぞれ `-- -D warnings`）、`cargo test -p komainu-resource-server --all-features`、`cargo test -p komainu-resource-server --features mtls`、`python3 -I scripts/check_md_links.py docs/security/*.md docs/design/resource-server/README.md`（サイトのビルドは T5 でまとめて行う）

### T5. 文書とサイト

- 依存: T4
- 対象: §5.6 の T5 の行
- 完了条件: §5.6 の受け入れ条件
- 検証: `python3 -I scripts/check_md_links.py docs/security/*.md docs/conformance/fapi2.md docs/design/conformance/fapi2.md docs/design/tokens/README.md docs/design/changes/mtls/README.md docs/getting-started.md README.md CHANGELOG.md`、`cd site && npm ci && npm run build && npm run check:links`

## 7. 未決事項

なし。
