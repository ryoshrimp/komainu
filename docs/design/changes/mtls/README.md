# mTLS クライアント認証（RFC 8705 §2）設計書

- 状態: レビュー済み
- 最終更新: 2026-12-11
- 関連: [#40](https://github.com/ryoshrimp/komainu/issues/40)（FAPI 2.0 Security Profile）、[信頼するプロキシの設計書 §6](../trusted-proxies/README.md#6-クライアント証明書の受け取り決定実装は次の-pr)（証明書の受け取りの決定）、[JAR の設計書](../jar/README.md)（鍵の取り直しと作業単位の扱いの先例）、[FAPI モードの設計書](../fapi2-mode/README.md)、[RFC 8705](https://www.rfc-editor.org/rfc/rfc8705)、[RFC 9440](https://www.rfc-editor.org/rfc/rfc9440)、[RFC 8941 §3.3.5](https://www.rfc-editor.org/rfc/rfc8941#section-3.3.5)、[RFC 5280](https://www.rfc-editor.org/rfc/rfc5280)、[RFC 4514](https://www.rfc-editor.org/rfc/rfc4514)

## 1. 概要

RFC 8705 §2 の 2 つのクライアント認証方式、`tls_client_auth`（PKI。CA が発行した証明書を、登録したサブジェクト DN か SAN で確かめる）と `self_signed_tls_client_auth`（登録した `jwks` / `jwks_uri` の `x5c` の証明書と照合する）を足す。komainu は TLS を終端しないので、TLS を終端したリバースプロキシから RFC 9440 の `Client-Cert` / `Client-Cert-Chain` で証明書を受け取る。受け取り方は[信頼するプロキシの設計書 §6](../trusted-proxies/README.md#6-クライアント証明書の受け取り決定実装は次の-pr) の決定に従う。`security_profile = "fapi2"` のクライアントは、`private_key_jwt` に加えて両方式を使えるようにする。証明書に結び付いたトークン（RFC 8705 §3、`cnf.x5t#S256`）は次の PR で行う。

## 2. 要件

### 2.1 利用者と目的

- FAPI 2.0 Security Profile §5.3.2.1-6 の「mTLS か `private_key_jwt`」の mTLS の側を使いたいクライアントと運用者。
- 共有シークレットも署名付きのアサーションも持たず、TLS のクライアント証明書だけで認証したいクライアント（社内 PKI の証明書を持つサービスなど）。
- 次の PR（RFC 8705 §3）。受け取った証明書を `RequestContext` から読む。解決: [証明書に結び付いたアクセストークンの設計書](../mtls-bound-tokens/README.md)で実装した。

### 2.2 スコープ

- やること
  - komainu-jose: 証明書のサブジェクト DN と SAN の取り出しと照合、`CertificateProfile::TlsClient`、JWK Set の `x5c` の読み取り、テスト用の証明書の発行（§5.1）。
  - komainu-domain と保存: 認証方式の 2 値、クライアント属性 `tls_client_auth_subject`、不変条件（FAPI を含む）、マイグレーション 0033（§5.2）。
  - komainu-application: `ClientCertificate`、`RequestContext::client_certificate`、設定、管理と DCR の入口と出口（§5.3）、認証の処理（§5.4）。
  - komainu-http: `Client-Cert` / `Client-Cert-Chain` の読み取りと除去のミドルウェア、`TrustedProxies` の拡張（§5.5）。
  - komainu-server: `[proxy] client_cert`、`[oauth] tls_client_auth_trust_anchors`、CLI（§5.6）。
  - 準拠表 `docs/security/rfc8705.md` の新設と、関係する文書・サイトの更新（§5.7）。
- やらないこと
  - 証明書に結び付いたアクセストークン（RFC 8705 §3）、`tls_client_certificate_bound_access_tokens`（クライアント属性と AS メタデータ）、komainu-resource-server での `cnf.x5t#S256` の検証。次の PR で行う。解決: [証明書に結び付いたアクセストークンの設計書](../mtls-bound-tokens/README.md)で実装した。
  - `mtls_endpoint_aliases`（RFC 8705 §5）。プロキシは同じリスナーで証明書を任意に求める前提なので（[§6](../trusted-proxies/README.md#6-クライアント証明書の受け取り決定実装は次の-pr)）、別名のエンドポイントは要らない。解決: 証明書を求めるホストを `/authorize` のホストと分けたい運用のために、`[proxy] mtls_base_url` を設定したときだけ出すことにした（[証明書に結び付いたアクセストークンの設計書 §5.4](../mtls-bound-tokens/README.md#54-メタデータと別名)）。
  - CRL・OCSP による失効の確認。
  - komainu 自身による TLS の終端。nginx の URL エンコードした PEM や Envoy の `x-forwarded-client-cert` などの独自形式。
  - Client ID Metadata Document（CIMD）のクライアントの mTLS。CIMD のクライアントは今の不変条件どおり `none` か `private_key_jwt` だけである。
  - 拡張の認証方式（`ExtensionClientAuth`）に証明書を渡すこと（`PresentedClientCredentials` は変えない。`RequestContext` には入るが、拡張のトレイトは `RequestContext` を受け取らない）。
  - P-256 と RSA 以外の鍵（P-384、Ed25519 など）の証明書。`CertificateChain` の制約による（§2.5）。
  - 領域の設計書（`docs/design/clients/README.md`、`docs/design/core/README.md`）への転記。マイルストーンの区切りで行う。
  - #40 のチェックボックスの更新と Issue のクローズ。

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | `tls_client_auth` で認証できる | 信頼アンカーの CA が発行した証明書（サブジェクト `CN=client-1,O=Example`）を信頼するプロキシが `Client-Cert` で送り、`tls_client_auth_subject_dn = "CN=client-1,O=Example"` のクライアントが本文に `client_id` だけを入れて `/token`（`client_credentials`）を呼ぶと、`200` でトークンが出る |
| F-2 | SAN でも照合できる | `tls_client_auth_san_dns = "client.example.com"` のクライアントは、SAN の dNSName に `Client.Example.com` を持つ証明書で認証できる。`tls_client_auth_san_uri`・`_san_ip`・`_san_email` も §5.1 の規則で同じく認証できる |
| F-3 | `self_signed_tls_client_auth` で認証できる | `jwks` の鍵の `x5c` の先頭に登録した自己署名の証明書と同じ証明書を送ると認証できる。`jwks_uri` のクライアントも同じで、キャッシュにない証明書なら 1 回だけ取り直す |
| F-4 | 照合に失敗すると拒む | 証明書がない、連鎖が信頼アンカーに届かない、サブジェクトか SAN が合わない、登録した証明書と違う、有効期間の外、のどれでも `401 invalid_client` になり、監査 `client_authentication.failed` に §5.4 の `reason` が残る |
| F-5 | 信頼しない接続元の証明書を使わない | `[proxy] trusted = ["10.0.0.0/8"]`、`client_cert = true` で、接続元 `198.51.100.7` からの `Client-Cert` 付きの要求は、証明書なしとして扱われる（F-4 の「証明書がない」）。`client_cert = false` なら接続元が信頼するプロキシでも同じ |
| F-6 | 使える方式だけを出す | `client_cert = true` のとき `token_endpoint_auth_methods_supported` などに `self_signed_tls_client_auth` が出る。`tls_client_auth` は加えて `tls_client_auth_trust_anchors` が設定されているときだけ出る。`client_cert = false` ならどちらも出ない |
| F-7 | 属性を登録できる | CLI の `client create --auth-method tls_client_auth --tls-client-auth-subject-dn ...`（SAN の 4 つも）、`client update`、DCR の `tls_client_auth_subject_dn` などで登録でき、`client show` と DCR の応答に出る。2 つ以上の指定、方式との食い違いは失敗する |
| F-8 | FAPI のクライアントに許す | `security_profile = "fapi2"` のクライアントを `tls_client_auth` か `self_signed_tls_client_auth` で登録できる。`client_secret_basic` などは今までどおり拒む。方式を省いたときの既定は `private_key_jwt` のまま |
| F-9 | 設定の誤りで起動しない | `client_cert = true` で `trusted` が空か `/0` を含む、`tls_client_auth_trust_anchors` が読めないか PEM でないとき、`ConfigError`（終了コード 2） |
| F-10 | 文書が実装に合う | §5.7 の更新がされ、リンクチェックとサイトのビルドが通る |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 偽装への耐性 | 信頼しない接続元の `Client-Cert` / `Client-Cert-Chain` は、どのハンドラーにも届かない（AS のルーターではミドルウェアが、`komainu serve` が merge する Credential Issuer のルートでは serve の除去の層が、ヘッダーを取り除く） | §5.5 のテスト（`client_certificate` のミドルウェアと `strip_client_certificate_headers` の単体テスト）と、`serve.rs` で merge したルーターに除去の層が掛かっていることのレビュー |
| N-2 | 互換性 | `[proxy] client_cert` を書かない設定、mTLS を使わないクライアントの振る舞いは変わらない。例外: 管理の更新で方式だけを変えたときも鍵の検査（`check_keys`）が走る（§5.3。CHANGELOG の Changed に書く） | 既存のテストが通る（期待値を変えるのは、§5.2 の FAPI の不変条件の文言と鍵の文言だけ） |
| N-3 | トランザクション | `jwks_uri` を取りに行く間、作業単位を開いたままにしない | §5.4 の手順のとおりであることをレビューで確かめる |
| N-4 | 検査 | CLAUDE.md の確認がすべて通る | `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run --workspace --features pg-tests`、`cargo test --doc --workspace --features pg-tests` |
| N-5 | 文書 | リンクとサイト | `python3 -I scripts/check_md_links.py docs/security/*.md README.md CHANGELOG.md`、`cd site && npm ci && npm run build && npm run check:links` |

### 2.5 前提と制約

- 規約は CLAUDE.md と `docs/security/README.md` に従う。準拠表、README、CHANGELOG、rustdoc は英語。
- 証明書は `komainu_jose::CertificateChain::from_der` で読む。葉の鍵は RSA 2048〜4096 ビットか P-256 に限られ、それ以外は読めない証明書（証明書なし）として扱う。連鎖の検証は既存の `komainu_jose::x509::validate_chain` を使う（署名、名前、有効期間、CA の制約、未知の重要な拡張。葉は CA でなく `keyUsage` に `digitalSignature` を持つ）。
- 秘密鍵の所持は、プロキシでの TLS ハンドシェイクで確かめられている前提に立つ（[§6](../trusted-proxies/README.md#6-クライアント証明書の受け取り決定実装は次の-pr)）。プロキシは証明書を求めるが検証しない（Caddy の `client_auth { mode request }`、nginx の `ssl_verify_client optional_no_ca`）。
- マイグレーションの番号は、先に入る JARM の PR が `0031` を使う前提で `0032` とする。規則は「JARM の PR のマイグレーションの次の番号」で、JARM の PR がまだ develop に入っていなくても `0031` を空けておく。JARM が別の番号で先に入ったら、rebase の時点でファイル名と本書・CHANGELOG の番号をその次に直す。JARM が `clients` に列や `NewClient` などにフィールドを足していたら、本書の「`require_signed_request_object` の後ろ」は「JARM が足したものの後ろ」と読み替える。 （実装時の注記: JARM の PR は `0031` と `0032` の 2 つを使って先に入ったので、本変更は `0033` にした。）
- [信頼するプロキシの設計書 §6](../trusted-proxies/README.md#6-クライアント証明書の受け取り決定実装は次の-pr) から変える点が 2 つある。(1) `self_signed_tls_client_auth` は「登録した `jwks` の公開鍵との一致」ではなく、RFC 8705 §2.2.2 どおり「`x5c` の先頭の証明書との DER の一致」で検証する。`x5c` のない `jwks` のクライアントは `self_signed_tls_client_auth` を使えない。(2) 信頼アンカーのキー名を `oauth.tls_client_auth_trust_anchors` に決める。§6 の本文は T7 で本書へのリンクを添えて直す。
- `client_cert = true` は `proxy.trusted` に `/0` があると設定エラーにする（誰でも `Client-Cert` を差し込めるため。§5.6）。
- `TokenEndpointAuthMethod` と `RequestContext` は `#[non_exhaustive]` でないので、値とフィールドの追加は破壊的変更である（CHANGELOG に書く）。

## 3. 全体構成

| コンポーネント | 責務 | 配置 | 詳細 |
|---|---|---|---|
| 証明書の照合 | サブジェクト DN・SAN の取り出しと照合、TLS クライアントのプロファイル、`x5c` の読み取り | `crates/jose/src/x509/identity.rs`（新規）、`x509/mod.rs`・`validate.rs`、`crates/jose/src/jwk.rs`、`x509/test_util.rs` | §5.1 |
| ドメインと保存 | 認証方式、属性、不変条件、列 | `crates/domain/src/client/`、`crates/adapter-postgres/`、`crates/testkit/` | §5.2 |
| 入口と設定 | `ClientCertificate`、`RequestContext`、`ApplicationConfig`、管理、DCR、メタデータ | `crates/application/src/` | §5.3 |
| 認証 | 方式の振り分けと 2 つの方式の検証 | `crates/application/src/token/auth.rs`、`token/mod.rs`、`token/mtls.rs`（新規） | §5.4 |
| HTTP | 証明書のヘッダーの読み取りと除去 | `crates/http/src/client_cert.rs`（新規）、`proxy.rs`、`middleware.rs`、`lib.rs` | §5.5 |
| facade | `KomainuBuilder` が HTTP 側の設定を `ApplicationConfig` に写す | `crates/komainu/src/builder.rs` | §5.5 |
| サーバー | 設定、CLI、Credential Issuer のルートでのヘッダーの除去 | `crates/server/src/config/`、`wiring.rs`、`serve.rs`、`cli/`、`config/komainu.example.toml` | §5.6 |
| 文書 | 準拠表など | `docs/`、`README.md`、`CHANGELOG.md`、`site/` | §5.7 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| 証明書の解析 | 既存の `x509-cert`（komainu-jose の中だけ） | 依存木に既にあり、`validate_chain` が使っている | `webpki`・`rustls-webpki`（サーバー証明書の検証向けで、DN の照合を持たない） |
| RFC 9440 の解析 | 自前の最小の解析（§5.5） | Byte Sequence と、その List だけを読めばよい | `sfv` crate（依存が増える割に使う型が少ない） |
| DN の比較 | RDN ごとに属性の OID と正規化した値を比べる（§5.1） | 文字列の完全一致は空白や大文字の違いで失敗しやすい | RFC 4518 の完全な文字列準備（Unicode の正規化まで要る）、RFC 4514 の文字列の完全一致 |

### 3.2 主要な流れ

```mermaid
sequenceDiagram
  participant C as クライアント
  participant P as プロキシ（TLS 終端）
  participant M as client_certificate ミドルウェア
  participant H as ハンドラー（/token など）
  participant T as TokenService
  C->>P: TLS（クライアント証明書）+ POST /token client_id=...
  P->>M: Client-Cert: :<DER の base64>:（外から来た値は消す）
  M->>M: 接続元が信頼するプロキシで client_cert = true なら読む。どちらにしてもヘッダーを取り除く
  M->>H: 拡張 ClientCert(Option<Arc<ClientCertificate>>)
  H->>T: RequestContext{client_certificate}, ClientAuthentication::PublicId
  T->>T: client_id のクライアントを読み、登録した方式で振り分ける
  T->>T: tls_client_auth: 連鎖の検証 + DN/SAN の照合 / self_signed: x5c と DER の一致
  T-->>H: 認証したクライアント
```

## 4. コンポーネント間の契約

### 4.1 komainu-jose

```rust
// x509/mod.rs
#[non_exhaustive]
pub enum CertificateProfile {
    Basic,
    MdocDocumentSigner,
    /// RFC 5280 checks, and an `extKeyUsage`, when present, must contain `id-kp-clientAuth`
    /// (1.3.6.1.5.5.7.3.2) or `anyExtendedKeyUsage` (2.5.29.37.0).
    TlsClient,
}

// x509/identity.rs（`pub use identity::{CertificateIdentity, DistinguishedName};`）
/// A distinguished name parsed from an RFC 4514 string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistinguishedName { /* private: x509_cert::name::Name */ }

impl DistinguishedName {
    /// Parses an RFC 4514 string (`CN=client-1,O=Example`). Attribute types are the names
    /// `x509-cert` knows (CN, O, OU, C, L, ST, STREET, DC, UID, SERIALNUMBER, ...) or dotted OIDs.
    /// A space before an attribute type (after `,` or `+`) or between a type and `=` is not
    /// allowed (RFC 4514 §3); spaces inside a value are.
    ///
    /// # Errors
    ///
    /// `X509Error::InvalidName` when the string is not a valid RFC 4514 name or has no RDN.
    pub fn parse(value: &str) -> Result<Self, X509Error>;
}

/// The subject and subject alternative names of a certificate.
#[derive(Debug, Clone)]
pub struct CertificateIdentity { /* private */ }

impl CertificateIdentity {
    /// Reads the leaf of `chain`.
    ///
    /// # Errors
    ///
    /// `X509Error::Malformed` when the `subjectAltName` extension cannot be decoded.
    pub fn of_leaf(chain: &CertificateChain) -> Result<Self, X509Error>;
    /// Whether the subject equals `dn` under the rules of §5.1.
    pub fn subject_matches(&self, dn: &DistinguishedName) -> bool;
    /// Whether a dNSName equals `name`, ASCII case-insensitively. No wildcard matching.
    pub fn has_dns_name(&self, name: &str) -> bool;
    /// Whether a uniformResourceIdentifier equals `uri` byte for byte.
    pub fn has_uri(&self, uri: &str) -> bool;
    /// Whether an iPAddress equals `ip` (IPv4-mapped IPv6 is not unified).
    pub fn has_ip(&self, ip: IpAddr) -> bool;
    /// Whether an rfc822Name equals `email`: the local part byte for byte, the domain ASCII
    /// case-insensitively.
    pub fn has_email(&self, email: &str) -> bool;
}

// jwk.rs
impl JwkSet {
    /// The DER of the first `x5c` entry of each member key that has one, in member order.
    /// Only keys that are kept in `keys()` are considered.
    pub fn certificates(&self) -> &[Vec<u8>];
}
```

- `JwkSet::from_json` は、残した鍵の `x5c` が「1 個以上の文字列の配列で、先頭が標準の base64（RFC 7517 §4.7。パディングの `=` は必須で、ないものは読めないとする）として読める」ときだけ、その先頭を `certificates` に入れる。それ以外の `x5c`（型が違う、空、base64 でない）は今までどおり無視し、エラーにしない（既存の `ignores_unknown_members` のテストが通るように）。`x5c` の証明書の鍵と JWK の鍵の一致は確かめない。`JwkSet::new` と `Default` の `certificates` は空。`PartialEq` は `certificates` も比べる。`Serialize`（`to_json`）は `x5c` を出さない（変えない）。
- `CertificateProfile::TlsClient` の EKU の検査は `validate_chain` の葉の検査（`check_leaf` の後）で行い、違反は `X509Error::Profile(0, "extKeyUsage does not allow clientAuth")`。

### 4.2 komainu-domain

```rust
pub enum TokenEndpointAuthMethod {
    // 既存の値に加えて（`PrivateKeyJwt` の後、`Extension` の前）:
    /// RFC 8705 §2.1: PKI mutual TLS.
    TlsClientAuth,              // "tls_client_auth"
    /// RFC 8705 §2.2: self-signed certificate mutual TLS.
    SelfSignedTlsClientAuth,    // "self_signed_tls_client_auth"
}

/// The certificate field a `tls_client_auth` client is identified by (RFC 8705 §2.1.2).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TlsClientAuthSubject {
    SubjectDn(String),
    SanDns(String),
    SanUri(String),
    SanIp(IpAddr),
    SanEmail(String),
}

impl TlsClientAuthSubject {
    /// The client metadata member, such as `tls_client_auth_subject_dn`.
    pub const MEMBERS: [&'static str; 5] = [
        "tls_client_auth_subject_dn", "tls_client_auth_san_dns", "tls_client_auth_san_uri",
        "tls_client_auth_san_ip", "tls_client_auth_san_email",
    ];
    /// Builds one from a member name of `MEMBERS` and its value.
    pub fn new(member: &str, value: &str) -> Result<Self, DomainError>;
    /// The member name.
    pub fn member(&self) -> &'static str;
    /// The stored kind: "subject_dn", "san_dns", "san_uri", "san_ip", "san_email".
    pub fn kind(&self) -> &'static str;
    /// Builds one from a stored kind and value.
    pub fn from_stored(kind: &str, value: &str) -> Result<Self, DomainError>;
    /// The value as a string (an IP address in `IpAddr`'s `Display` form).
    pub fn value(&self) -> String;
}

impl SecurityProfile {
    /// The authentication methods a FAPI client may use; `FAPI2_AUTH_METHOD` is the default.
    pub const FAPI2_AUTH_METHODS: [TokenEndpointAuthMethod; 3] = [PrivateKeyJwt, TlsClientAuth, SelfSignedTlsClientAuth];
}
```

- `NewClient`、`ClientRecord` に `pub tls_client_auth_subject: Option<TlsClientAuthSubject>`、`ClientUpdate` に `pub tls_client_auth_subject: Option<TlsClientAuthSubject>`（`None` は §5.2 の規則）、`Client` に非公開フィールドと `pub fn tls_client_auth_subject(&self) -> Option<&TlsClientAuthSubject>` を足す。並べる位置はどれも `require_signed_request_object` の後。

### 4.3 komainu-application

```rust
// client_certificate.rs（新規。lib.rs で `pub use client_certificate::ClientCertificate;`）
/// A TLS client certificate that a trusted proxy forwarded (RFC 9440).
#[derive(Debug, Clone)]
pub struct ClientCertificate { /* private: CertificateChain */ }

impl ClientCertificate {
    /// The leaf and the intermediates, nearest first.
    ///
    /// # Errors
    ///
    /// A `JoseError` from `CertificateChain::from_der` (the leaf key must be RSA 2048 to 4096
    /// bits or P-256).
    pub fn from_der(leaf: Vec<u8>, intermediates: Vec<Vec<u8>>) -> Result<Self, JoseError>;
    /// The leaf, DER.
    pub fn leaf_der(&self) -> &[u8];
    /// The leaf first, then the intermediates.
    pub fn chain(&self) -> &CertificateChain;
}

// context.rs
pub struct RequestContext {
    pub request_id: String,
    pub client_ip: Option<IpAddr>,
    /// The TLS client certificate a trusted proxy forwarded (`HttpConfig` trusted proxies with
    /// client certificates on). `None` for CLI and jobs, and when there is none.
    pub client_certificate: Option<Arc<ClientCertificate>>,
}

// config.rs
impl ApplicationConfig {
    /// Client certificates reach the use cases (RFC 8705). Default `false`: the mutual TLS
    /// methods are unavailable. `KomainuBuilder` overwrites it with
    /// `HttpConfig::trusted_proxies().client_certificates()`.
    pub client_certificates: bool,
    /// Trust anchors of `tls_client_auth`. Default `None`: `tls_client_auth` is unavailable.
    pub tls_client_auth_trust_anchors: Option<TrustAnchors>,
    pub fn with_client_certificates(mut self, value: bool) -> Self;
    pub fn with_tls_client_auth_trust_anchors(mut self, value: Option<TrustAnchors>) -> Self;
}

// admin/mod.rs
pub struct RegisterClient { /* ... */ pub tls_client_auth_subject: Option<TlsClientAuthSubject> }
pub struct ClientView     { /* ... */ pub tls_client_auth_subject: Option<TlsClientAuthSubject> }
```

- `ApplicationConfig` は `#[non_exhaustive]` なので、フィールドの追加は破壊的変更として挙げない。
- `KomainuBuilder::build` は、`http` feature があるとき、`ApplicationConfig` を決めた直後で `application_config.validate()` の前に、`client_certificates` を `http_config.trusted_proxies().client_certificates()` に上書きする（`application_config` が渡されていても）。`http` feature がなければ渡された値のまま。ライブラリの利用者は HTTP 側の 1 か所だけを設定すればよく、2 つが食い違わない。`with_client_certificates` は builder を通らない組み立て（テストの `Harness::from_config` など）のために公開のまま残す。
- `ClientAuthentication` は変えない。`client_id` だけの要求は今までどおり `PublicId` で、方式はクライアントの登録で決まる（§5.4）。

### 4.4 komainu-http

```rust
impl TrustedProxies {
    /// Reads `Client-Cert` and `Client-Cert-Chain` (RFC 9440) from a trusted proxy. Default
    /// `false`: the headers are always removed and never read.
    #[must_use]
    pub fn with_client_certificates(self, value: bool) -> Self;
    /// Whether client certificates are read.
    pub fn client_certificates(&self) -> bool;
    /// Whether `peer` (normalized with `IpAddr::to_canonical`) is in a trusted range.
    pub fn trusts(&self, peer: IpAddr) -> bool;
}
```

### 4.5 エラーと応答の一覧

| 場面 | 違反 | 応答 |
|---|---|---|
| `/token`・`/revoke`・`/introspect`・`/par` | mTLS の認証の失敗（§5.4 の表） | `401 invalid_client`（`WWW-Authenticate` は付けない。`basic_attempted: false`） |
| 同上 | `jwks_uri` の取得の失敗 | `401 invalid_client`、監査あり（§5.4 の行 8。`private_key_jwt` と同じ理由） |
| CLI の `create`・`update` | 属性の指定の誤り、方式との食い違い、FAPI の違反 | 終了コード 2、既存の形のメッセージ |
| CLI の `create`・`update` | 使えない方式（§5.3 の「使える方式」） | 終了コード 2、`client authentication method is disabled: tls_client_auth`（`client_cert = false` や信頼アンカーがないときも同じ文言。`AdminError::AuthMethodDisabled` の doc に「または設定で使えない」と足す） |
| DCR の登録・更新 | 同上 | `400 invalid_client_metadata` |
| 設定 | F-9 | `ConfigError`、終了コード 2 |

## 5. コンポーネント詳細

### 5.1 komainu-jose

#### `DistinguishedName` と `subject_matches`

- `parse` は `x509_cert::name::Name` の `FromStr`（RFC 4514）を使う。空文字列や RDN が 0 個は `InvalidName`。
- 照合の規則（`subject_matches`）。証明書のサブジェクトを `S`、登録した名前を `D` とする。
  1. RDN の個数が同じで、同じ位置の RDN どうしが一致すれば一致。順序は DER の順で比べる（RFC 4514 の文字列の順序の逆転は `x509-cert` の解析が扱う）。
  2. RDN どうしは、属性（AttributeTypeAndValue）の個数が同じで、`S` の各属性に OID と値が一致する `D` の属性が 1 対 1 に対応すれば一致（多値 RDN の並びは問わない）。
  3. 値は、両方を文字列として読めるときは正規化した文字列で比べる。文字列として読めるのは `UTF8String`、`PrintableString`、`IA5String`、`TeletexString`（Latin-1 として）、`BMPString`。正規化は「前後の空白（U+0020）を取り除き、内部の連続した空白を 1 つにし、`str::to_lowercase` で小文字にする」。どちらかが文字列として読めないときは、値の DER のバイト列の一致で比べる。
- `CertificateIdentity::of_leaf` は、葉の `subjectAltName` の dNSName、uniformResourceIdentifier、iPAddress（4 バイトか 16 バイト。ほかの長さの要素は無視する）、rfc822Name を出現順に持つ。拡張がなければどれも空。ほかの GeneralName（directoryName など）は無視する。`subject_matches` は葉の `subject` を使う（SAN の directoryName は見ない）。

#### `TlsClient` のプロファイル

- `validate_chain(chain, anchors, CertificateProfile::TlsClient, now)` は `Basic` の検査に加えて、葉に `extKeyUsage` があるとき `id-kp-clientAuth` か `anyExtendedKeyUsage` を含むことを求める（§4.1）。`extKeyUsage` がなければ求めない。

#### テスト用の発行（`x509/test_util.rs`、`test-util` feature）

```rust
/// The fields of a TLS client certificate made by `TestCa::issue_client` or `self_signed_client`.
#[derive(Debug, Clone)]
pub struct ClientCertOptions {
    /// RFC 4514, such as `CN=client-1,O=Example`.
    pub subject: String,
    pub dns_names: Vec<String>,
    pub uris: Vec<String>,
    pub ips: Vec<IpAddr>,
    pub emails: Vec<String>,
    /// `None`: no extKeyUsage. `Some(oids)`: an extKeyUsage with these dotted OIDs.
    pub extended_key_usage: Option<Vec<String>>,
    /// `notBefore` and `notAfter`, instead of `now - 1 day` and `now + 365 days`.
    pub validity: Option<(OffsetDateTime, OffsetDateTime)>,
}
impl ClientCertOptions { pub fn new(subject: &str) -> Self; } // EKU は Some([clientAuth])

impl TestCa {
    /// A TLS client certificate for `key` (keyUsage digitalSignature, a SAN when any name is
    /// given), followed by the intermediate CAs below the IACA.
    pub fn issue_client(&self, key: &VerifyingKey, options: &ClientCertOptions, now: OffsetDateTime) -> CertificateChain;
}

/// A self-signed TLS client certificate of `key` (not a CA, keyUsage digitalSignature).
pub fn self_signed_client(key: &SigningKey, options: &ClientCertOptions, now: OffsetDateTime) -> Vec<u8>;
```

#### 受け入れ条件（`crates/jose/tests/x509.rs` と各ファイルの `#[cfg(test)]`）

- `DistinguishedName::parse`: `"CN=client-1,O=Example"` は通り、`""`、`"CN"`、`"XX=1"` は `InvalidName`。
- `DistinguishedName::parse`: `"CN=client-1, O=Example"`（区切りの後ろの空白）と `"CN =client-1"` は `InvalidName`。
- `subject_matches`: サブジェクト `CN=client-1,O=Example` の証明書が、`"cn=Client-1,o=example"` と一致し、`"CN=client-2,O=Example"`、`"CN=client-1"`、`"O=Example,CN=client-1"`（順序が違う）と一致しない。多値 RDN `CN=a+UID=b` は `UID=b+CN=a` と一致する。サブジェクト `CN=client  1,O=Example`（値の中の連続した空白）の証明書は `"CN=client 1,O=Example"` と一致する。
- `has_dns_name`: SAN `client.example.com` は `Client.Example.COM` と一致し、`*.example.com` の SAN は `a.example.com` と一致しない。`has_ip`: `192.0.2.1` と `2001:db8::1` が一致し、`::ffff:192.0.2.1` は `192.0.2.1` と一致しない。`has_email`: `User@Example.com` は `User@example.COM` と一致し `user@example.com` と一致しない。`has_uri` は完全一致だけ。
- `TlsClient`: EKU なし・`clientAuth`・`anyExtendedKeyUsage` は通り、`serverAuth` だけは `Profile(0, ..)`。
- `JwkSet::from_json`: `x5c` 付きの鍵 2 個と `x5c` のない鍵 1 個で `certificates` は 2 個（メンバーの順）。`"x5c": [1]`、`"x5c": []`、`"x5c": ["!!"]` は無視される。読み飛ばされる鍵（`use: "enc"` など）の `x5c` は入らない。

### 5.2 ドメインと保存

#### 値の規則（`TlsClientAuthSubject::new`）

| メンバー | 受ける値 | 拒む値（`DomainError::invalid(<member>, ..)`） |
|---|---|---|
| `tls_client_auth_subject_dn` | 1〜1024 バイト、制御文字（U+0000〜U+001F、U+007F）を含まない | 空、長すぎる、制御文字。RFC 4514 としての解析はドメインでは行わない（§5.3 で application が `DistinguishedName::parse` で確かめる） |
| `tls_client_auth_san_dns` | 1〜253 バイトの ASCII で、`.` で分けた各ラベルが 1〜63 バイトの英数字と `-`（先頭と末尾は `-` でない） | ワイルドカード（`*`）を含む、末尾の `.`、それ以外の文字 |
| `tls_client_auth_san_uri` | 1〜2048 バイトの印字可能な ASCII（U+0021〜U+007E）で、`<scheme>:` で始まる（scheme は RFC 3986 の形） | それ以外 |
| `tls_client_auth_san_ip` | `IpAddr` の `FromStr` で読める | 読めない |
| `tls_client_auth_san_email` | 1〜320 バイトの印字可能な ASCII で、`@` がちょうど 1 個、その前後が空でない | それ以外 |

`from_stored` は `kind` を上の表の順に `subject_dn`、`san_dns`、`san_uri`、`san_ip`、`san_email` と読み、同じ規則で確かめる（読めなければ `DomainError::invalid("tls_client_auth_subject", "unknown kind")` など）。

#### 不変条件（`check_invariants`）

`require_signed_request_object requires keys` の直後に次を足す。

1. `auth_method == TlsClientAuth` で `tls_client_auth_subject.is_none()` なら `violation("tls_client_auth client requires a tls_client_auth subject")`。
2. `auth_method != TlsClientAuth` で `tls_client_auth_subject.is_some()` なら `violation("a tls_client_auth subject is only for tls_client_auth clients")`。

`match self.client_type` の `Confidential` に次の腕を足す。

- `TlsClientAuth`: `secret_hash.is_some()` なら `violation("tls_client_auth client must not have a secret")`。鍵は任意（リクエストオブジェクトや Introspection の暗号化に使える）。
- `SelfSignedTlsClientAuth`: `secret_hash.is_some()` なら `violation("self_signed_tls_client_auth client must not have a secret")`、`keys.is_none()` なら `violation("self_signed_tls_client_auth client requires keys")`。

公開クライアントは今までどおり `none` だけなので、2 方式の公開クライアントは `public client must use auth method none` で拒まれる。CIMD のクライアントは `metadata document client must use none or private_key_jwt` で拒まれる（変えない）。

FAPI: `self.auth_method != SecurityProfile::FAPI2_AUTH_METHOD` の検査を `!SecurityProfile::FAPI2_AUTH_METHODS.contains(&self.auth_method)` にし、文言を `"fapi2 client must use private_key_jwt, tls_client_auth or self_signed_tls_client_auth"` にする。この文言を期待している既存のテスト（`crates/domain/src/client/client.rs` の 3 か所、ほかに `grep` で見つかるもの）を直す。`dpop_bound_access_tokens` の必須は変えない。

#### 鍵と方式の変更

`private_key_jwt` と `Extension` を「自分の鍵を持つ方式」として扱っている箇所に、2 方式を足す。

- `Client::update` の `update.keys.is_some() && encryption.is_none() && !matches!(...)` の許す側と、`auth_method_has_keys` に `TlsClientAuth | SelfSignedTlsClientAuth` を足す（`TlsClientAuth` の鍵は任意だが、持つことを許す）。エラーの文言 `"only private_key_jwt, extension and introspection-encrypting clients have keys"` は `"only private_key_jwt, mutual TLS, extension and introspection-encrypting clients have keys"` にする（この文言を期待するテストを直す）。
- `Client::update` の方式の切り替え: 次の表のとおりにする（行が今の方式、列が更新後の方式。同じ方式は常に可）。`pkjwt` は `private_key_jwt`、`mtls` は `tls_client_auth` と `self_signed_tls_client_auth`、`secret` は `client_secret_basic` と `client_secret_post`、`ext` は拡張。

  | 今 \ 後 | `secret` | `none` | `pkjwt` | `mtls` | `ext` |
  |---|---|---|---|---|---|
  | `secret` | 可 | 不変条件（今のまま） | A | B | C |
  | `none` | 不変条件（今のまま） | 可 | A | 不変条件 | C |
  | `pkjwt` | A | A | 可 | 可 | C |
  | `mtls` | B | 不変条件 | 可 | 可 | C |
  | `ext` | C | C | C | C | 可（今のまま） |

  - A: `invalid("auth_method", "cannot switch between secret and private_key_jwt")`（今と同じ）。
  - B: `invalid("auth_method", "cannot switch between secret and mutual TLS methods")`（新規）。
  - C: `invalid("auth_method", "cannot switch between an extension method and a built-in one")`（今と同じ）。
  - 不変条件: 方式の検査を通り、更新後の `check_invariants` が `public client must use auth method none` などで失敗する（今の `none` ⇔ `secret` と同じ）。
  - 実装: 今の A の検査（`*method != self.auth_method && involves_jwt && !secret_pair`）に「もう片方が `mtls` でない」を条件に足す（今のままだと `pkjwt` ⇔ `mtls` が A になるため）。その後に「片方が `secret` で、もう片方が `mtls`」なら B を返す検査を足す。これで `pkjwt` ⇔ `mtls` と `mtls` どうしは、どちらの検査にも当たらない。既存のテスト（`update_auth_method_switching`、`update_none_to_secret_is_an_invariant_error_not_a_jwt_switch_error`）は変えずに通る。
- `Client::update` の `tls_client_auth_subject`: `update.tls_client_auth_subject` が `Some` ならそれにする。`None` のとき、更新後の方式が `TlsClientAuth` なら今の値を残し、そうでなければ `None` にする（方式を外すと属性も外れる）。
- `Client::replace_registration` の `family`: `TlsClientAuth` と `SelfSignedTlsClientAuth` は `PrivateKeyJwt` と同じ `2` にする（文言は変えない）。`next` の組み立てで `tls_client_auth_subject: new.tls_client_auth_subject` を写す。`refresh_metadata_document` と `register_with` も `new` から写す。
- `Client::rotate_secret`: 2 方式も `"client has no secret"`。
- `Client::refresh_metadata_document` の `auth_family_changed` は変えない（CIMD は 2 方式を持てない）。

#### 保存

- `crates/adapter-postgres/migrations/0033_client_tls_client_auth.sql`:

  ```sql
  -- #40: RFC 8705 §2.1.2.
  ALTER TABLE clients
      ADD COLUMN tls_client_auth_subject_kind text,
      ADD COLUMN tls_client_auth_subject_value text,
      ADD CONSTRAINT clients_tls_client_auth_subject_pair CHECK (
          (tls_client_auth_subject_kind IS NULL) = (tls_client_auth_subject_value IS NULL)
      ),
      ADD CONSTRAINT clients_tls_client_auth_subject_kind CHECK (
          tls_client_auth_subject_kind IN ('subject_dn', 'san_dns', 'san_uri', 'san_ip', 'san_email')
      );
  ```

- `crates/adapter-postgres/src/lib.rs` の `migrate` に、既存の `client_require_signed_request_object` と同じ形で `Migration::new(33, "client_tls_client_auth", include_str!("../migrations/0033_client_tls_client_auth.sql"))` を足し、`Migrator::with_migrations(vec![...])` の末尾に加える（ディレクトリから自動では読まれない）。JARM の `0031` が後から develop に入っても、番号の順に並べ直すだけでよい（sqlx の `run` は未適用のものを適用するだけで、順序の逆転を検査しない）。
- `crates/adapter-postgres/src/client.rs` の列の一覧、読み取り（`from_stored`。失敗は既存の不正な行と同じ扱い）、`INSERT`、`UPDATE` に足す（`require_signed_request_object` の後ろ）。`auth_method` の列は文字列なので変更は要らない。
- `crates/testkit/src/store.rs` のメモリのストアと、`ClientRecord`・`NewClient` を作っているすべての箇所（テスト、examples、testkit の conformance）に `tls_client_auth_subject: None` を足す。

#### 受け入れ条件

- ドメインの単体テスト（`client.rs` の `#[cfg(test)]`）
  - `tls_client_auth` で属性ありの登録は通り、属性なしは 1 の違反。`private_key_jwt` に属性を付けると 2 の違反。
  - `self_signed_tls_client_auth` で鍵なしは違反、`jwks` ありは通る。
  - `fapi2` で 2 方式の登録が通り、`client_secret_basic` は新しい文言の違反。
  - `private_key_jwt` から `tls_client_auth`（属性を同時に指定）への更新は通り、`client_secret_basic` から `tls_client_auth` は `cannot switch between secret and mutual TLS methods`。`tls_client_auth` から `private_key_jwt` へ更新すると属性が外れる。
  - `TlsClientAuthSubject::new` の表の各行（受ける値と拒む値を 1 つずつ）。`from_stored(kind(), value())` で元に戻る。
  - `"tls_client_auth".parse::<TokenEndpointAuthMethod>()` が `TlsClientAuth`、`parse_builtin` も通る。
- PostgreSQL のストアで、5 種類の属性のクライアントを保存して読み直すと同じ値になる。既存の行は `None`（`crates/adapter-postgres/tests/postgres.rs`）。

### 5.3 入口と設定（komainu-application）

#### 使える方式

- `AuthMethodRegistry::builtin` に `TlsClientAuth` と `SelfSignedTlsClientAuth` のハンドラーを足す。順序は client_secret_basic、client_secret_post、private_key_jwt、tls_client_auth、self_signed_tls_client_auth、none。`disabled_auth_methods` で外せる。
- `is_available`: `SelfSignedTlsClientAuth` は `config.client_certificates`、`TlsClientAuth` は `config.client_certificates && config.tls_client_auth_trust_anchors.is_some()`。`signing_algs` はどちらも `&[]`。メタデータ（`ServerCapabilities`）の 3 つの `*_auth_methods` は `available` に従うので、追加の変更は要らない。
- 登録（`admin/checks.rs` の `check_enabled`）: 方式が `disabled_auth_methods` にある場合に加えて、2 方式のどちらかが使えないなら `AdminError::AuthMethodDisabled(method)` にする（`AdminError` に値を足さない）。判定は `ClientAuthMethod::is_available` を呼ばず、同じ条件を `ApplicationConfig` の 2 つのメソッドとして書き、両方から使う: `pub(crate) fn self_signed_tls_client_auth_available(&self) -> bool { self.client_certificates }`、`pub(crate) fn tls_client_auth_available(&self) -> bool { self.client_certificates && self.tls_client_auth_trust_anchors.is_some() }`。`AdminError::AuthMethodDisabled` の doc を「`disabled_auth_methods` にあるか、設定で使えない（mTLS の方式）」に直す。DCR は既存の写像で `400 invalid_client_metadata` になる。既存のクライアントの読み込みや認証では検査しない（認証は §5.4 で失敗する）。
- `ApplicationConfig::disabled_auth_methods` の検証（`config.rs` の拡張名の検査）は、2 方式を組み込みとして受け入れる（`parse` が組み込みを返すので変更は要らないはず。テストで確かめる）。

#### 管理（`AdminService`）

- `RegisterClient`、`ClientView` に `tls_client_auth_subject`（§4.3）。`register_client` はドメインに渡すだけ。`update_client` はドメインの `ClientUpdate` をそのまま受ける。
- `checks::check_keys` の `signs` に 2 方式を足す（`jwks` を渡したときは `check_jwks` の 1〜10 個の鍵の検査をする）。`update_client` の `rechecks_keys` に「`update.auth_method` が `Some`」を足す（方式だけを `self_signed_tls_client_auth` に変える更新でも `x5c` を確かめるため）。加えて、方式が `SelfSignedTlsClientAuth` で鍵が `Jwks` のとき、`JwkSet::from_json(doc).certificates()` が空なら `AdminError::InvalidJwks("self_signed_tls_client_auth needs a key with x5c")`。`jwks_uri` は登録時に取りに行かない。
- 属性が `SubjectDn` のとき、`DistinguishedName::parse` に失敗したら `AdminError::Invalid(DomainError::invalid("tls_client_auth_subject_dn", "not an RFC 4514 name"))`。新しい関数 `pub(crate) fn check_tls_client_auth_subject(subject: Option<&TlsClientAuthSubject>) -> Result<(), AdminError>` を `checks.rs` に置き、`check_keys` を呼んでいるすべての箇所の直後で呼ぶ。`register_client` は入力の値を、`update_client` は `client.update` の後のクライアントの値（`client.tls_client_auth_subject()`。`update.tls_client_auth_subject` が `Some` のときだけ呼べばよい）を、DCR の登録と更新（`registration/mod.rs` の `check_keys` の 2 か所）は `new.tls_client_auth_subject` を渡す。DCR では `AdminError` から `invalid_client_metadata` への既存の写像を通る。

#### DCR（`registration/validate.rs`、`registration/metadata.rs`）

- `token_endpoint_auth_method` に 2 方式を受ける（`parse_builtin` が受ける）。
- `TlsClientAuthSubject::MEMBERS` の 5 つを `string(members, ..)` で読む。2 つ以上あれば `invalid_client_metadata`（`only one of tls_client_auth_subject_dn, tls_client_auth_san_dns, tls_client_auth_san_uri, tls_client_auth_san_ip, tls_client_auth_san_email is allowed`）。値は `TlsClientAuthSubject::new` で作り、失敗は `domain_error`。方式との食い違い（`tls_client_auth` で 0 個、ほかの方式で 1 個）はドメインの不変条件で `invalid_client_metadata` になる。
- 鍵（`jwks` / `jwks_uri`）は今もどの方式でも読んでいるので、読み方は変えない。今の `private_key_jwt requires jwks or jwks_uri` の検査の直後に、`auth_method == SelfSignedTlsClientAuth && keys.is_none()` なら `invalid_client_metadata`（`self_signed_tls_client_auth requires jwks or jwks_uri`）を足す。
- `client_information` に、属性があるときだけそのメンバー（例: `"tls_client_auth_san_dns": "client.example.com"`）を出す。
- `security_profile = "fapi2"` で `token_endpoint_auth_method` を省いたときは今までどおり `private_key_jwt`。
- RFC 7592 の更新で属性を省くと `None`（方式が `tls_client_auth` なら不変条件で失敗する）。

#### 受け入れ条件

- `crates/application/tests/` の管理のテスト（`admin.rs` か既存の該当ファイル）: `client_certificates` と信頼アンカーのある設定で `tls_client_auth` のクライアントを登録でき、`ClientView` に属性が出る。信頼アンカーのない設定では `AuthMethodDisabled(TlsClientAuth)`、`client_certificates = false` では 2 方式とも `AuthMethodDisabled`。`tls_client_auth_subject_dn = "CN"` は `Invalid`。`private_key_jwt`（`x5c` のない `jwks`）から方式だけを `self_signed_tls_client_auth` に変える更新は `InvalidJwks`。`x5c` のない `jwks` の `self_signed_tls_client_auth` は `InvalidJwks`。
- DCR（`crates/application/tests/registration.rs`）: `tls_client_auth` と `tls_client_auth_san_dns` の登録が `201` で応答に属性が出る。属性 2 個、属性 0 個、`private_key_jwt` と属性、`tls_client_auth_san_ip = "x"`、`tls_client_auth_subject_dn = "CN"`、鍵のない `self_signed_tls_client_auth` は `400 invalid_client_metadata`。`security_profile = "fapi2"` と `self_signed_tls_client_auth` と `x5c` 付きの `jwks` の登録が通る。
- メタデータ（`crates/application/tests/capabilities.rs`）: F-6 の 3 通り。`disabled_auth_methods = ["tls_client_auth"]` で信頼アンカーがあっても出ない。

### 5.4 認証

#### 振り分け（`TokenService::authenticate_client`）

`ClientAuthentication::PublicId { client_id }` のとき、今の `presented_method` による振り分けの前に次を行う。ほかの値は今までどおり。

1. `client_id` が `ClientId::try_new` で作れない、または `is_metadata_document_url()` なら、今までどおり `none` として扱う（CIMD のクライアントは 2 方式を持てない）。
2. 読み取りだけの作業単位でクライアントを読み、すぐ捨てる。見つかり、`auth_method()` が `TlsClientAuth` か `SelfSignedTlsClientAuth` なら、その方式を「提示された方式」とする。それ以外（見つからない、ほかの方式）は今までどおり `none`。
3. 提示された方式のハンドラーを `auth_methods.find` で探す。なければ（`disabled_auth_methods`）、今の `method_disabled` と同じく監査して `invalid_client`（`basic_attempted: false`）。
4. ハンドラーの `authenticate` を呼ぶ。`ClientAuthMethod::authenticate` の doc コメントの「`presented_method(auth) == Some(self.method())` のときだけ」を「2 方式は、`PublicId` で登録した方式がそれのときだけ」と補う。

#### 2 方式の検証（`token/mtls.rs`、`TokenService::authenticate_certificate`）

```rust
/// RFC 8705 §2. `method` is `TlsClientAuth` or `SelfSignedTlsClientAuth`. On rejection the
/// failure is audited in a new unit of work.
pub(crate) async fn authenticate_certificate(
    &self,
    ctx: &RequestContext,
    client_id: &str,
    method: TokenEndpointAuthMethod,
    endpoint: Endpoint,
) -> Result<(Box<dyn UnitOfWork>, Client), TokenError>;
```

上から順に確かめ、最初の違反で `fail_authentication(ctx, method.as_str(), Some(client_id), Some(reason))` を呼んで `TokenError::InvalidClient { basic_attempted: false }` を返す。すべての行で `401 invalid_client` と監査がある（`TemporarilyUnavailable` になる行はない）。

| # | 条件 | `reason` |
|---|---|---|
| 1 | `ctx.client_certificate` がない | `no_client_certificate` |
| 2 | クライアントを読み直して（読み取りだけの作業単位。取得の前に捨てる）、見つからない | `unknown_client` |
| 2a | 同じクライアントの `is_active()` が偽 | `client_disabled` |
| 2b | 同じクライアントの方式が `method` でない（振り分けの後に変わった） | `client_changed` |
| 3 | `tls_client_auth`: `config.tls_client_auth_trust_anchors` がない | `no_trust_anchors` |
| 4 | `tls_client_auth`: `validate_chain(cert.chain(), anchors, CertificateProfile::TlsClient, now)` が失敗 | `untrusted_certificate` |
| 5 | `tls_client_auth`: 属性が証明書と一致しない（`SubjectDn` は `DistinguishedName::parse` してから `subject_matches`、SAN は `has_*`。`CertificateIdentity::of_leaf` の失敗も含む） | `subject_mismatch` |
| 6 | `self_signed_tls_client_auth`: `now` が葉の `not_before`〜`not_after` の外（許容幅なし） | `certificate_expired` |
| 7 | `self_signed_tls_client_auth`: 鍵が `jwks` で `JwkSet::from_json` が失敗、またはクライアントに鍵がない | `invalid_jwks` |
| 8 | `self_signed_tls_client_auth`: `jwks_uri` の取得（`Freshness::Cached`）が失敗 | `KeyResolveError::InvalidJwks` は `invalid_jwks`、`Fetch` と `RefetchTooSoon` は `key_fetch_failed`（`private_key_jwt` の `key_failure` と同じ理由の名前。`key_failure` は `AssertionRejected` を返すので、理由の文字列を返す関数に分けて両方から使う） |
| 9 | `self_signed_tls_client_auth`: 葉の DER が `certificates()` のどれとも一致しない。鍵が `jwks_uri` から来ていれば、`Freshness::Refresh` で 1 回だけ取り直してもう一度比べる。取り直しの `RefetchTooSoon` と、取り直した集合でも一致しないときは `certificate_mismatch`。取り直しの `Fetch`・`InvalidJwks` は行 8 と同じ理由 | `certificate_mismatch` |
| 10 | 新しい作業単位を開いてクライアントを読み直し、見つからない、無効、`auth_method()`・`keys()`・`tls_client_auth_subject()` のどれかが 2 の時点と違う | `client_changed` |

- 4 の失敗の内訳（`X509Error`）は監査に書かない。`tracing::debug!` に `request_id` と `X509Error` を出す。
- 成功したら 10 の作業単位と読み直したクライアントを返す。成功の監査は足さない（ほかの方式と同じ）。
- `Client-Cert-Chain` は `tls_client_auth` だけが使う。`self_signed_tls_client_auth` は葉だけを見る。
- 2 の時点でクライアントの `security_profile` は見ない（FAPI のクライアントも同じ検証）。

#### 受け入れ条件（`crates/application/tests/mtls.rs`、新規）

テスト用の CA は `TestCa::iaca(TestCurve::P256, now)`、葉は `issue_client`、自己署名は `self_signed_client`（§5.1）。`RequestContext` に `ClientCertificate` を入れて `TokenService` を直接呼ぶ。

- F-1、F-2（5 種類の属性）、F-3（`jwks` と `jwks_uri`）が `client_credentials` で通る。中間 CA を挟んだ連鎖（`TestCa::intermediate`）も通る。
- 表の 1〜10 の各行（2 は振り分けの後で読む前に消せないので単体で確かめなくてよい。2a は無効にしたクライアント、8 は `jwks_uri` のフェッチャーを失敗させる）で `invalid_client` になり、監査の `reason` が表のとおり。4 には「別の CA の証明書」「期限切れ」「EKU が `serverAuth` だけ」を含める。
- `jwks_uri` のクライアントで、キャッシュにない証明書は 1 回だけ取り直して通る（JAR の §5.2 と同じ前提: 時計を `JWKS_MIN_REFETCH_INTERVAL` 以上・`JWKS_CACHE_TTL` 未満だけ進め、フェッチャーの集合を差し替える）。進めなければ 9。
- `disabled_auth_methods = ["tls_client_auth"]` で、登録済みの `tls_client_auth` のクライアントの認証は `method_disabled` で失敗する。
- 証明書付きでも、`none` の公開クライアントは今までどおり `none` で認証される。`client_secret_basic` の要求は証明書があっても今までどおり。
- `/par`、`/revoke`、`/introspect`（`introspection_allowed` のクライアント）でも `tls_client_auth` で認証できる（各 1 本）。
- `fapi2` の `tls_client_auth` のクライアントで、DPoP の Proof 付きの `/token` が通る（`dpop_bound_access_tokens` が真のため）。

### 5.5 HTTP（komainu-http）

#### `TrustedProxies`

- フィールド `client_certificates: bool`（既定 `false`）と §4.4 の 3 つのメソッドを足す。`trusts` は `client_ip` の規則 1 と同じ判定（正規化した値が CIDR のどれかに入る）。

#### 読み取り（`client_cert.rs`）

```rust
/// Why the certificate headers were ignored. Logged at warn with the request id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientCertError {
    /// `Client-Cert` appears more than once.
    Repeated,
    /// Not a Byte Sequence, not base64, or not a certificate `CertificateChain` accepts.
    Malformed,
    /// `Client-Cert-Chain` is not a List of Byte Sequences, has more than 8 members, or a
    /// member is not a certificate.
    MalformedChain,
}

/// Reads `Client-Cert` and `Client-Cert-Chain`. `Ok(None)` when `Client-Cert` is absent.
pub(crate) fn read(headers: &HeaderMap) -> Result<Option<ClientCertificate>, ClientCertError>;
```

- Byte Sequence（RFC 8941 §3.3.5）: 前後の SP と HTAB を除いた値が `:` で始まり `:` で終わり、その間が標準の base64 の文字（`A-Z a-z 0-9 + / =`）だけで、パディングの有無はどちらも受ける。中身が空なら `Malformed`。
- `Client-Cert` は 1 行だけを受ける（2 行以上は `Repeated`）。`to_str()` できなければ `Malformed`。
- `Client-Cert-Chain` は複数行を `,` でつないだ 1 つの List として読み、`,` で分けて各要素の前後の SP と HTAB を除き、それぞれを Byte Sequence として読む（パラメータ `;...` 付きの要素は `MalformedChain`）。空の要素、9 個以上は `MalformedChain`。
- `Client-Cert` がなく `Client-Cert-Chain` だけがあるときは `Ok(None)`（ログなし）。
- `ClientCertificate::from_der(leaf, chain)` の失敗は、葉が読めないなら `Malformed`、葉は読めて連鎖の要素が読めないなら `MalformedChain`（`CertificateChain::from_der` は連鎖の要素の鍵を見ないので、要素の失敗は DER として読めないときだけ。実装者は失敗の位置を見分けられるよう、葉だけを先に `from_der(leaf, vec![])` で読んでよい）。

#### ミドルウェア（`middleware.rs`）

- 拡張の型 `#[derive(Debug, Clone)] pub(crate) struct ClientCert(pub Option<Arc<ClientCertificate>>);` を足す。
- `pub(crate) async fn client_certificate(State(config): State<Arc<HttpConfig>>, mut request: Request, next: Next) -> Response`:
  1. `ConnectInfo<SocketAddr>` があり、`config.trusted_proxies().client_certificates()` が真で、`trusts(peer.ip())` が真なら `client_cert::read(request.headers())`。`Err(e)` なら `tracing::warn!(request_id = %id, error = ?e, "ignored the client certificate headers")`（`id` は拡張の `RequestId`）を出して `None`。
  2. それ以外は読まずに `None`。
  3. どの場合も `Client-Cert` と `Client-Cert-Chain` を `request.headers_mut()` から取り除き、`ClientCert(..)` を拡張に入れて `next.run(request)`。
- `router()` で `client_ip` のレイヤーの 1 つ内側に `from_fn_with_state(config.clone(), middleware::client_certificate)` を足す（`client_ip` と同じく `config` を move する前に clone する）。
- `Ctx::from_request_parts` は拡張の `ClientCert` があればその値を、なければ `None` を `client_certificate` に入れる（`router()` を通らない組み立てでは証明書を読まない）。
- `Ctx` 以外で `RequestContext` を作っている箇所は `client_certificate: None` にする（T3 で行う）。今あるのは `crates/server/src/wiring.rs`、`crates/komainu/src/lib.rs`（doctest）、`crates/komainu/examples/`（`custom_screens.rs`、`minimal.rs`、`pre_authorized_offer.rs`、`resource_server.rs`）、`crates/komainu/tests/`（`builder.rs`、`credential_datasets.rs`、`encrypted_access_token.rs`、`pre_authorized_flow.rs`、`resource_server.rs`、`wallet_attestation.rs`）、`crates/adapter-postgres/tests/`（`postgres.rs`、`signing_keys.rs`）、`crates/application/tests/common/mod.rs`、`crates/http/tests/common/mod.rs`（`rg 'RequestContext \{' crates` で確かめる）。
- `KomainuBuilder::build`（`crates/komainu/src/builder.rs`）は §4.3 のとおり `client_certificates` を上書きする。`crates/komainu/tests/builder.rs` に、`HttpConfig` の `TrustedProxies` で証明書を有効にすると `ApplicationConfig` を渡していても `Komainu` の `ServerCapabilities`（またはメタデータ）に `self_signed_tls_client_auth` が出るテストを足す。

#### 受け入れ条件

- `strip_client_certificate_headers` の単体テスト（`middleware.rs` か `client_cert.rs` の `#[cfg(test)]`）: 2 つのヘッダーが消え、ほかのヘッダーは残る。
- `client_cert.rs` の単体テスト: 正しい葉だけ、葉と 2 個の連鎖、2 行に分かれた連鎖、パディングなしの base64 が読める。`Client-Cert` 2 行は `Repeated`、`:abc`（閉じない）・`:!!:`・`::` は `Malformed`、DER でない中身は `Malformed`、連鎖の要素が 9 個・空の要素・`:x:;a=1` は `MalformedChain`、連鎖だけは `Ok(None)`。
- `crates/http/tests/mtls.rs`（新規。`tests/proxy.rs` と同じく `Harness::from_config` で作り、`ConnectInfo` を入れる）:
  - `trusted = ["10.0.0.0/8"]`、`client_cert = true`、信頼アンカーあり。接続元 `10.0.0.5` から `Client-Cert` 付きで `tls_client_auth` のクライアントの `client_credentials` の `/token` が `200`（F-1）。
  - 同じ要求を接続元 `198.51.100.7` から送ると `401 invalid_client`（F-5）。`HttpConfig` の `TrustedProxies` だけ `with_client_certificates(false)` にし、`ApplicationConfig` は `client_certificates = true` のまま（クライアントを登録できるように。`Harness::from_config` は builder を通らないので上書きされない）で、接続元 `10.0.0.5` でも `401`。
  - ハンドラーに届いた要求に `Client-Cert` が残っていない（テスト用のルートを `router()` に重ねるか、`Harness` に既にある仕組みで確かめる。難しければ、`client_certificate` ミドルウェアを `axum::Router` に単独で付けたテストでヘッダーが消えていることを確かめる）。
  - `Client-Cert: :!!:` は `401`（証明書なし）で、`500` にならない。
  - メタデータ（`/.well-known/oauth-authorization-server`）の `token_endpoint_auth_methods_supported` に 2 方式が出る（F-6）。

### 5.6 サーバー（komainu-server）

#### 設定

| キー | 型 | 既定値 | 意味 |
|---|---|---|---|
| `proxy.client_cert` | bool | `false` | 信頼するプロキシから RFC 9440 の `Client-Cert` / `Client-Cert-Chain` を読む。`true` には `proxy.trusted` が要る |
| `oauth.tls_client_auth_trust_anchors` | 文字列（パス） | `""` | `tls_client_auth` の信頼アンカー（CA 証明書の PEM ファイル）。空なら `tls_client_auth` は使えない |

- `DEFAULTS` の `[proxy]` に `client_cert = false`、`[oauth]` に `tls_client_auth_trust_anchors = ""`（`disabled_auth_methods` の後）を足す。環境変数は `KOMAINU_PROXY__CLIENT_CERT`、`KOMAINU_OAUTH__TLS_CLIENT_AUTH_TRUST_ANCHORS`。
- `ProxyConfig` に `pub client_cert: bool`、`OauthConfig` に `pub tls_client_auth_trust_anchors: String`。
- `trusted_proxies(proxy)` は `.with_client_certificates(proxy.client_cert)` を付けて返す。
- `pub fn tls_client_auth_trust_anchors(oauth: &OauthConfig) -> Result<Option<TrustAnchors>, ConfigError>` を `config/oauth.rs` に置く（`CredentialKeysSection::load` と同じ読み方。`trim` して空なら `None`、読めない・PEM でないは `invalid(format!("oauth.tls_client_auth_trust_anchors: {e}"))`）。`pub use` に足す。
- `validate`: `trusted_proxies` の呼び出しの後で、`proxy.client_cert && proxy.trusted.is_empty()` なら `invalid("proxy.client_cert requires proxy.trusted")`、`proxy.client_cert && trusts_every_address()` なら `invalid("proxy.client_cert cannot be used with a /0 range in proxy.trusted")`（今の `/0` の warn より前に検査する）。続けて `tls_client_auth_trust_anchors(&config.oauth)?` を呼び、`Some` で `!proxy.client_cert` なら `tracing::warn!("oauth.tls_client_auth_trust_anchors is set but proxy.client_cert is false; tls_client_auth is unavailable")`。
- `wiring.rs`: `ApplicationConfig` を作るところで `.with_client_certificates(proxy.client_cert).with_tls_client_auth_trust_anchors(tls_client_auth_trust_anchors(&oauth)?)`。CLI（`client create` など）も同じ `ApplicationConfig` を使うので、使える方式の検査（§5.3）は `serve` と同じ設定で働く（CLI も `serve` も builder を通り、builder が同じ値で上書きする）。
- `serve.rs`: `router.merge(built.router)`（Credential Issuer のルート）の後に、`Client-Cert` と `Client-Cert-Chain` を取り除くだけの層を全体に掛ける。関数は `komainu_http` に `pub async fn strip_client_certificate_headers(request: Request, next: Next) -> Response` として公開し（`router()` の中のミドルウェアとは別。読まずに消すだけ）、`axum::middleware::from_fn` で掛ける。AS のルートでは `client_certificate` のミドルウェアより外側で消すと証明書が読めなくなるので、merge した Credential Issuer のルーターにだけ掛ける（`built.router.layer(...)` を merge する）。
- `config/komainu.example.toml`: `[proxy]` に `client_cert = false  # read RFC 9440 Client-Cert from the trusted proxies (mutual TLS, RFC 8705); needs trusted`、`[oauth]` の `disabled_auth_methods` の後に `# tls_client_auth_trust_anchors = ""  # PEM file of the CAs of tls_client_auth client certificates; empty: tls_client_auth is unavailable` を足す。`disabled_auth_methods` のコメントの方式の一覧に 2 方式を足す。`with_section` の注意（[信頼するプロキシの設計書 §5.3](../trusted-proxies/README.md#53-proxy-の設定komainu-server)）に従い、テストは example の行の置き換えで作る。

#### CLI（`cli/client.rs`、`cli/output.rs`）

- `AUTH_METHODS` に `tls_client_auth` と `self_signed_tls_client_auth` を足す。
- `client create` と `client update` に、互いに排他（`conflicts_with_all`）の 5 つのオプションを足す: `--tls-client-auth-subject-dn <DN>`、`--tls-client-auth-san-dns <NAME>`、`--tls-client-auth-san-uri <URI>`、`--tls-client-auth-san-ip <IP>`、`--tls-client-auth-san-email <EMAIL>`。値は `TlsClientAuthSubject::new(<member>, value)` で作り、失敗は終了コード 2（`Exit::usage`）。
- `create` の鍵の検査（今の「`private_key_jwt` か Introspection の暗号化のときだけ `--jwks-file`・`--jwks-uri` がちょうど 1 つ要る」）を、`private_key_jwt` と `self_signed_tls_client_auth` は必須、`tls_client_auth` は任意、ほかは Introspection の暗号化のときだけ、に直す。エラーの文言も合わせる。
- `create` で `tls_client_auth` なのに 5 つのどれもない、ほかの方式で 1 つある、はドメインの不変条件で終了コード 2（CLI で先に弾かなくてよい）。
- `client show` のテキストに、属性があるとき `<member>: <value>`（例: `tls_client_auth_san_dns: client.example.com`）を `require_signed_request_object` の行の直後に出す。`--output json` と `client list --output json` は属性があるときだけそのメンバーを出す。

#### 受け入れ条件

- `crates/server/src/config/tests/general.rs`: `client_cert` を書かない設定で `false`。`trusted = ["10.0.0.0/8"]`・`client_cert = true` が通る。`trusted = []`・`client_cert = true` と、`trusted = ["0.0.0.0/0"]`・`client_cert = true` は `proxy.client_cert` を含むエラー。設定は example の行を置き換えて作る（`client_cert = false` の行を置き換える）。
- `crates/server/src/config/tests/oauth.rs`: `tls_client_auth_trust_anchors` に存在しないパスは `oauth.tls_client_auth_trust_anchors` を含むエラー、PEM でないファイルも同じ。テスト用の CA の PEM（`TestCa::certificate_pem` を一時ファイルに書く）は通る。
- `wiring.rs` のテスト（`pushed_authorization_request_settings_reach_the_application` と同じ形）: `client_cert` と信頼アンカーが `ApplicationConfig::client_certificates`・`tls_client_auth_trust_anchors` まで届く。`settings_with` は節を末尾に足すので、`[proxy]` と `[oauth]` は足さず、example の該当行を置き換えた文字列から作る。
- CLI のテスト（`crates/server/tests/cli.rs`、pg-tests。`common::write_config` に設定の行を足せる引数を足すか、別の書き出し関数を足す）: `client create --auth-method tls_client_auth --tls-client-auth-san-dns client.example.com --grant-type client_credentials` が通り、`client show --output json` に `"tls_client_auth_san_dns": "client.example.com"` が出る（`client_cert = true` と信頼アンカーのある設定で）。`--tls-client-auth-san-dns` と `--tls-client-auth-san-ip` の同時指定は clap のエラー（終了コード 2）。`--auth-method self_signed_tls_client_auth` で `--jwks-file` なしは終了コード 2。

### 5.7 文書

英語で書く。

- **`docs/security/rfc8705.md`（新規）**: `docs/security/README.md` の「How to write a checklist」の形に従う。
  - 前書き: RFC 8705 の一文の説明。komainu は §2 のクライアント認証を、TLS を終端するプロキシから RFC 9440 で証明書を受け取って行うこと。§3（証明書に結び付いたトークン）はまだないこと。
  - `Checked on`: 作業日と「against the code at the commit that adds this file」。`Keep it current`: 既存の準拠表と同じ文。`Design notes`: 本書（`../design/changes/mtls/README.md`）と信頼するプロキシの設計書 §6（`../design/changes/trusted-proxies/README.md`）。`See also`: FAPI 2.0 Security Profile、RFC 9700、RFC 7591、RFC 8414 の準拠表。
  - `Status` の定義: 使う値だけ。
  - 表: RFC 8705 の AS 側の要件を節ごとに並べる。少なくとも次の行を持つ。§2（`client_id` を必ず含める → `PublicId` で振り分け）、§2（失敗は `invalid_client`）、§2.1（PKI の方式。連鎖の検証と信頼アンカー。`Met when configured`）、§2.1.2（5 つのメタデータ、ちょうど 1 つ。DN の比較規則と SAN の比較規則を `Notes` に）、§2.2（自己署名の方式。連鎖を検証しない）、§2.2.2（`jwks` / `jwks_uri` の `x5c` の証明書との一致）、§2.3（AS メタデータに方式を出す）、§3 と §3.1〜§3.2（証明書に結び付いたトークン → `Gap (#40)`、次の PR）、§3.3（`tls_client_certificate_bound_access_tokens` → `Gap (#40)`）、§5（`mtls_endpoint_aliases` → `Not applicable`。同じエンドポイントで証明書を任意に受ける）、§6 と §7 の AS に関わるもの（§7.2 の CA の信頼範囲、§7.5 の証明書の失効 → 失効を確かめないことを `Notes` に）。各行の `Notes` にテスト名を 1〜3 個。
  - `## Notes` に `### Receiving the certificate`（RFC 9440、`[proxy] client_cert`、信頼しない接続元のヘッダーを捨てる、プロキシは検証しない、プロキシの責任）、`### Certificate checks`（`validate_chain` の検査、EKU、鍵の種類の制約、失効の確認なし）、`### Where komainu is stricter than the RFC`（ワイルドカードの SAN を照合しない、自己署名の証明書の有効期間を確かめる）。DN の比較規則（RFC 4514 の区切りの周りの空白を受けないことを含む）は `Notes` の `### Certificate checks` に書く。
- **`docs/security/README.md`**: 表に RFC 8705 の行を番号順の位置に足す（`| RFC 8705, OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens | [rfc8705.md](rfc8705.md) | Authorization server | #40 |`）。
- **`docs/security/fapi2-security-profile.md`**: 冒頭の「mutual TLS are out of it」を「mutual TLS for sender-constrained tokens is out of it (mutual TLS client authentication is covered)」の意味に直す。HAIP の段落（「the optional parts of FAPI 2.0 that need mutual TLS」）は、送信者制約の mTLS の意味になるよう語を足す。§5.3.2.1-6 の行を「`private_key_jwt`、`tls_client_auth`、`self_signed_tls_client_auth`」に直し、テスト名を 1 つ足す。FAPI の値の表（`| Client authentication | private_key_jwt |`）を `private_key_jwt (default), tls_client_auth or self_signed_tls_client_auth` にする。`### Mutual TLS` の節を、クライアント認証は対応し、証明書に結び付いたトークンはまだで §5.3.2.1-5 は DPoP で満たす、に書き直す。§5.3.2.1-5（送信者制約）の行は変えない。
- **`docs/security/rfc9700.md`**: §2.5 の行の「mutual TLS is tracked in #40」を、RFC 8705 の準拠表へのリンクに直す。§2.2.1・§4.10.1 の行（送信者制約の mTLS）は `Gap (#40)` のまま。
- **`docs/security/rfc8414.md`**: `token_endpoint_auth_methods_supported` などの行の `Notes` に 2 方式が条件付きで出ることを足す（行があれば）。
- **`docs/security/rfc7591.md`**: クライアントメタデータの行に 5 つの `tls_client_auth_*` を足す（RFC 7591 の準拠表にメタデータの行の並びがあれば、その形に合わせる）。
- **`docs/getting-started.md`**: `client create` の説明（`--auth-method` の値の一覧があればそこ）に 2 方式と 5 つのオプションを足す。`## Operations notes` の `[proxy]` の箇条に、`client_cert` の説明（RFC 9440 の 2 つのヘッダー、プロキシは証明書を求めるが検証しないこと、外から来た 2 つのヘッダーを必ず消すか上書きすること、Caddy の例 `header_up Client-Cert ":{http.request.tls.client.certificate_der_base64}:"` と `client_auth { mode request }`）と `oauth.tls_client_auth_trust_anchors` を足す。見出しは足さない。
- **ルートの `README.md`**: クライアント認証の箇条（`Client authentication with private_key_jwt` の付近）に mTLS の 2 方式を足し、準拠表へのリンクを付ける。FAPI の残りの機能として mTLS を挙げている箇所は「証明書に結び付いたトークン」に直す。
- **`CHANGELOG.md` の `[Unreleased]`**
  - `### Added`: mTLS のクライアント認証（#40）、`[proxy] client_cert`、`oauth.tls_client_auth_trust_anchors`、CLI の 5 つのオプション、DCR の 5 つのメンバー、FAPI のクライアントが 2 方式を使えること。PostgreSQL はマイグレーション 0033 が要る（`komainu migrate`）。
  - `### Changed`: 破壊的変更として `TokenEndpointAuthMethod` の 2 値、`NewClient`・`ClientRecord`・`ClientUpdate` の `tls_client_auth_subject`（`komainu_domain`）、`RequestContext::client_certificate`、`RegisterClient`・`ClientView` の `tls_client_auth_subject`（`komainu_application`）、`tls_client_auth`・`self_signed_tls_client_auth` という名前の拡張の認証方式が登録できなくなったこと、FAPI の不変条件の文言。振る舞いの変化として、管理の更新で方式だけを変えたときも鍵を検査すること。`#[non_exhaustive]` の型（`ApplicationConfig`、`CertificateProfile`）への追加は挙げない。
- **サイト**
  - `site/src/data/specs.ts`: `rfc7523` と同じグループに `rfc8705` の項目を足す（`id: 'rfc8705'`、`numbers: ['RFC 8705']`、`urls: [rfc(8705)]`、英日の `title`・`summary`・`plain`、`related: ['rfc7523', 'fapi2-security-profile', 'rfc9449']`、`guides: []`）。`plain` には §3 にまだ対応していないことを書く。`fapi2-security-profile` の `plain`（英日）の「mTLS にはまだ対応していません」を「mTLS はクライアント認証に対応し、証明書に結び付いたトークンはまだ」に直す。`rfc9449` の「mTLS に結び付けたトークン（RFC 8705）には対応していません」は残す。
  - `site/src/i18n/en.ts`・`ja.ts` の `notYetText` の「mutual TLS」「mTLS」を「certificate-bound tokens (mutual TLS)」「mTLS に結び付けたトークン」に直す。
  - 準拠表の新しい見出しのうち `site/src/i18n/doc-headings.ts` にないもの（`Receiving the certificate`、`Certificate checks`。`Where komainu is stricter than the RFC` は既にある）を、日本語の訳とともに足す（足りないとビルドが失敗する）。
- **`docs/design/changes/trusted-proxies/README.md`**: §6 の `self_signed_tls_client_auth` の検証と信頼アンカーのキー名の文に、本書で変えた旨と本書へのリンク（`../mtls/README.md`）を添える（§2.5）。

#### 受け入れ条件

F-10 と N-5 のとおり。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T3
  T2 --> T3
  T3 --> T4
  T4 --> T5
  T3 --> T6
  T5 --> T6
  T6 --> T7
```

### T1. komainu-jose: 証明書の照合と `x5c`

- 依存: なし
- 対象: `crates/jose/src/x509/identity.rs`（新規）、`crates/jose/src/x509/mod.rs`、`crates/jose/src/x509/validate.rs`、`crates/jose/src/x509/test_util.rs`、`crates/jose/src/jwk.rs`、`crates/jose/tests/x509.rs`
- 内容: §4.1、§5.1
- 完了条件: §5.1 の受け入れ条件のテストが通る。既存のテストが通る
- 検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run -p komainu-jose --features test-util`、`cargo test --doc -p komainu-jose`

### T2. ドメインと保存

- 依存: なし
- 対象: `crates/domain/src/client/client.rs`（と `mod.rs`・`lib.rs` の再輸出）、`crates/adapter-postgres/migrations/0033_client_tls_client_auth.sql`、`crates/adapter-postgres/src/lib.rs`（`migrate` への登録）、`crates/adapter-postgres/src/client.rs`、`crates/adapter-postgres/tests/postgres.rs`、`crates/testkit/src/store.rs`・`conformance/`、`NewClient`・`ClientRecord`・`ClientUpdate` を作っている本番コード（`crates/application/src/admin/mod.rs`、`registration/validate.rs`、`client_metadata/document.rs` などで、`tls_client_auth_subject: None` を入れる。入力からの受け渡しは T3）と各テスト・examples（`rg 'require_signed_request_object' crates` で見つかる箇所）
- 内容: §4.2、§5.2。F-8 のドメインの分
- 完了条件: §5.2 の受け入れ条件のテストが通る。FAPI の文言を期待する既存のテストが新しい文言で通る
- 検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run --workspace --features pg-tests`

### T3. 入口と設定（application）

- 依存: T1、T2
- 対象: `crates/application/src/client_certificate.rs`（新規）、`crates/application/src/lib.rs`、`context.rs`、`config.rs`、`token/auth.rs`（ハンドラーの登録と `is_available`。`authenticate` は T4 で中身を入れるまで `unreachable!` にしない: T3 では `TokenError::InvalidClient` を返す仮の実装にし、T4 で置き換える）、`admin/mod.rs`・`admin/checks.rs`、`registration/validate.rs`・`registration/metadata.rs`、`RequestContext` を作っているすべての箇所（`crates/http/src/middleware.rs` の `Ctx` を含め `client_certificate: None`）、`crates/application/tests/`（管理、DCR、capabilities）
- 内容: §4.3、§5.3。F-6、F-7（CLI を除く）
- 完了条件: §5.3 の受け入れ条件のテストが通る
- 検証: T2 と同じに加えて `cargo test --doc --workspace --features pg-tests`（`crates/komainu/src/lib.rs` の doctest が `RequestContext` を作るため）

### T4. 認証

- 依存: T3
- 対象: `crates/application/src/token/mtls.rs`（新規）、`token/mod.rs`、`token/auth.rs`、`crates/application/tests/mtls.rs`（新規）
- 内容: §5.4。F-1〜F-4、F-8 の認証の分、N-3
- 完了条件: §5.4 の受け入れ条件のテストが通る
- 検証: T2 と同じ

### T5. HTTP

- 依存: T4
- 対象: `crates/http/src/client_cert.rs`（新規）、`crates/http/src/proxy.rs`、`crates/http/src/middleware.rs`、`crates/http/src/lib.rs`（`strip_client_certificate_headers` の公開を含む）、`crates/http/tests/mtls.rs`（新規）、必要なら `crates/http/tests/common/`、`crates/komainu/src/builder.rs`、`crates/komainu/tests/builder.rs`
- 内容: §4.4、§5.5。F-1、F-5、F-6、N-1
- 完了条件: §5.5 の受け入れ条件のテストが通る
- 検証: T2 と同じ

### T6. サーバー

- 依存: T3、T5
- 対象: `crates/server/src/config/mod.rs`、`crates/server/src/config/oauth.rs`、`crates/server/src/config/tests/general.rs`・`oauth.rs`、`crates/server/src/wiring.rs`、`crates/server/src/serve.rs`、`crates/server/tests/common/`、`crates/server/src/cli/client.rs`・`output.rs`、`crates/server/tests/`（CLI）、`config/komainu.example.toml`
- 内容: §5.6。F-7 の CLI の分、F-9
- 完了条件: §5.6 の受け入れ条件のテストが通る
- 検証: T2 と同じに加えて `cargo test --doc --workspace --features pg-tests`

### T7. 文書

- 依存: T6
- 対象: `docs/design/changes/trusted-proxies/README.md`（§6 の注記）、`docs/security/rfc8705.md`（新規）、`docs/security/README.md`、`docs/security/fapi2-security-profile.md`、`docs/security/rfc9700.md`、`docs/security/rfc8414.md`、`docs/security/rfc7591.md`、`docs/getting-started.md`、`README.md`、`CHANGELOG.md`、`site/src/data/specs.ts`、`site/src/i18n/en.ts`・`ja.ts`、`site/src/i18n/doc-headings.ts`
- 内容: §5.7。F-10
- 完了条件: §5.7 の更新がされ、準拠表のテスト名が実在する（`rfc8705.md` の `Notes` のテスト名ごとに `rg 'fn <名前>' crates` で 1 件見つかる）
- 検証: `python3 -I scripts/check_md_links.py docs/security/*.md README.md CHANGELOG.md`、`cd site && npm ci && npm run build && npm run check:links`

## 7. 未決事項

なし。
