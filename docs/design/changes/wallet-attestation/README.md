# Wallet Attestation（Attestation-Based Client Authentication）設計書

- 状態: 実装済み
- 最終更新: 2026-12-06
- 関連: Issue #39（トラッキング #35）、[拡張ポイント（keys）](../../keys/README.md)、[JWT アサーション（clients §4.11）](../../clients/README.md#411-jwt-アサーション)、[DPoP](../rfc9449-dpop/README.md)、[Token Status List](../token-status-list/README.md)、draft-ietf-oauth-attestation-based-client-auth-12、OpenID4VC HAIP 1.0 §4.4.1、OpenID4VCI 1.0 付録 E、draft-ietf-oauth-status-list

## 1. 概要

ウォレット（OpenID4VCI の Wallet）が、Wallet Provider の署名した Client Attestation と、その鍵による
PoP でクライアント認証できるようにする（draft-ietf-oauth-attestation-based-client-auth-12、HAIP 1.0
§4.4.1）。既存の公開拡張点 `ExtensionClientAuth` に載せる公開型 `WalletAttestationAuth` として実装し、
拡張点には足りない口（PoP の jti の記録、AS メタデータ、DPoP の受け渡し、challenge 系のエラー、
複数の方式名）を足す。challenge エンドポイント、DPoP combined モード、Token Status List による失効の
確認まで含める。目的は、HAIP 準拠のウォレットが PAR とトークンエンドポイントで認証できる発行側を作ること。

## 2. 要件

### 2.1 利用者と目的

- komainu で OpenID4VCI の発行者（AS）を運用する人: ウォレット製品を `client_id` で登録し、信頼する
  Wallet Provider の CA を設定するだけで、そのウォレットのインスタンスを認証したい。
- ライブラリ利用者: `KomainuBuilder` に設定を渡すだけで同じことをしたい。拡張点の新しい口は、
  別の認証方式の実装にも使いたい。
- ウォレット開発者: draft-12 / HAIP どおりにヘッダーを送れば認証されることを期待する。

### 2.2 スコープ

- やること
  - 拡張点 `ExtensionClientAuth` の拡張: 追加の方式名、AS メタデータへの寄与、PoP の jti の再送防止
    （検証結果で返し、コアが `used_assertions` に記録）、検証済み DPoP の鍵の受け渡し、
    `use_attestation_challenge`・`use_fresh_attestation`・`temporarily_unavailable` の拒否、
    インスタンス鍵の受け渡しと Refresh Token の束縛（draft-12 の MUST）
  - verify の間 DB のトランザクションを握らないよう、`authenticate_extension` の UoW の扱いを変える
  - 公開型 `WalletAttestationAuth`: 方式 `attest_jwt_client_auth`（PoP JWT）と
    `attest_jwt_client_auth_dpop`（combined を許す）。モードは要求の PoP ヘッダーの有無で決め（draft-12 §7）、
    登録の方式は許すモードを表す。x5c とクライアントごとのトラストアンカーでの検証
  - challenge: HMAC の状態を持たない値、`POST /challenge`、`challenge_endpoint`、任意／必須の切り替え
  - `status` クレーム: Status List Token（JWT 形式）を取得・検証・キャッシュして失効を確かめる
  - AS メタデータ: 2 つの方式、`client_attestation_signing_alg_values_supported`、
    `client_attestation_pop_signing_alg_values_supported`、`client_attestation_pop_methods_supported`（設定で
    出す。既定は出さない）、`challenge_endpoint`
  - facade（`KomainuBuilder::wallet_attestation`）、サーバー設定 `[wallet_attestation]`、CLI の
    `client create --auth-method attest_jwt_client_auth[_dpop]`
  - 管理者による client_id を指定した登録（`RegisterClient::client_id`、CLI `--client-id`）。URL 形式の
    client_id も管理者の登録で使え、その場合 metadata document を取りに行かない
  - 文書: 準拠チェックリスト、CHANGELOG、サイトの仕様一覧、設計書のロードマップ
- やらないこと
  - Key Attestation（OpenID4VCI 付録 D）、HAIP 準拠表、適合テスト（#39 の残り。別 PR）
  - 未登録のウォレットの自動受け入れ（製品ごとに事前登録する）
  - `komainu-resource-server` 側の attestation
  - CWT 形式の Status List Token、x509 の失効確認（CRL / OCSP）
  - 成功応答への `OAuth-Client-Attestation-Challenge` ヘッダーの付与（draft の MAY）
  - PAR・revoke・introspect での `DPoP` ヘッダーの受け付け（したがって combined モードは
    トークンエンドポイントだけで使える。`_dpop` のクライアントもそこでは通常モードで認証する）
  - パスのない URL（`https://wallet.example` など）の client_id（`ClientId` の規則を変えない）
  - トラストアンカーの DB 保存と CLI での管理（設定ファイルで持つ）

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | `attest_jwt_client_auth` のクライアントが、attestation と PoP のヘッダーで token・PAR・revoke・introspect の各エンドポイントで認証できる | 正しい 2 つのヘッダーで 200（PAR は 201）になる |
| F-2 | attestation を x5c のチェーンとクライアントごとのトラストアンカーで検証する | 別のクライアントのアンカーで署名された attestation は `invalid_client` |
| F-3 | attestation の `sub` がクライアントで、フォームの `client_id` があれば一致する | 不一致は `invalid_client` |
| F-4 | PoP の `aud`（= issuer）、`iat`（±60 秒、設定可）、`jti` の再送を確かめる | 同じ PoP の 2 回目は `invalid_client` |
| F-5 | `attest_jwt_client_auth_dpop` のクライアントは、トークンエンドポイントで attestation と `DPoP` ヘッダーだけでも認証でき、PoP ヘッダーがあれば通常モードで認証する | DPoP の鍵が `cnf.jwk` と違えば `invalid_client`。PAR は通常モードで通る |
| F-6 | challenge エンドポイントが challenge を返し、PoP の `challenge` を検証する | 必須の設定で challenge がなければ 400 `use_attestation_challenge` と新しい challenge のヘッダー |
| F-7 | attestation の `iat` が設定の上限より古ければ新しい attestation を求める | 400 `use_fresh_attestation` |
| F-8 | attestation の `status` を Status List で確かめる | VALID 以外は `invalid_client`、取得失敗は 503 `temporarily_unavailable` |
| F-9 | AS メタデータに方式とアルゴリズムと `challenge_endpoint` を出す | メタデータの JSON に §4.5 のメンバーがある |
| F-10 | 運用者がサーバー設定と CLI でウォレットを使える | `[wallet_attestation]` と `client create --auth-method attest_jwt_client_auth` で F-1 が通る |
| F-11 | 拡張点の新しい口を他の拡張も使える | 例の拡張（テスト）で jti の記録とメタデータの寄与が働く |
| F-12 | attestation で認証して得た Refresh Token はインスタンス鍵（`cnf.jwk`）に束縛される | 別の鍵の attestation での refresh は `invalid_grant` |
| F-13 | 管理者が client_id（URL 形式を含む）を指定してクライアントを登録できる | `client create --client-id https://wallet.example/product` で登録でき、metadata document を取りに行かない |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 秘密を出さない | attestation、PoP、challenge の秘密を `Debug`・ログ・監査に出さない | `Debug` のテスト、監査の reason が固定の文字列であること |
| N-2 | SSRF 対策 | Status List の取得は既存の `SafeHttpClient`（グローバルアドレスのみ、https のみ、リダイレクトなし、上限サイズ） | adapter のテスト |
| N-3 | 取得の負荷 | Status List は URI ごとにキャッシュ（最長 300 秒、最大 1024 件）。取得のタイムアウトは 5 秒 | キャッシュのテスト |
| N-4 | 再送防止 | PoP の jti は DB（`used_assertions`）に記録し、複数台でも効く | pg のテスト |
| N-5 | 互換 | 既存の拡張の実装は、`verify` の戻り値の型の変更（§4.1）以外は直さずに動く | 既存のテストが通る |

### 2.5 前提と制約

- Rust 2024、ワークスペースの既存クレート。新しいクレートは作らない。`komainu-application` に
  `komainu-status-list`（features なし）への依存を足す。
- 準拠先は draft-12。PoP の余分なクレーム（`iss`、`nonce`、`exp`）は無視する。
- 署名アルゴリズムは ES256 と RS256（`komainu-jose` が対応するもの）。
- ウォレット製品ごとに、attestation の `sub` を `client_id` とする confidential クライアントを事前に登録する。
  クライアントの認証方式の値は `attest_jwt_client_auth` か `attest_jwt_client_auth_dpop`。
- 拡張点は 0.x の公開 API。`verify` の戻り値の変更は破壊的変更として CHANGELOG に書く。
- マイグレーションの次の番号は `0021`。

## 3. 全体構成

```mermaid
graph LR
  W[Wallet] -->|POST /challenge| H[komainu-http]
  W -->|OAuth-Client-Attestation / -PoP / DPoP| H
  H -->|ClientAuthentication::Extension| T[TokenService / PAR / revoke / introspect]
  T -->|ClientAuthRequest| WA[WalletAttestationAuth]
  WA --> J[komainu-jose x5c / x509 / jws]
  WA --> S[StatusListChecker]
  S -->|StatusListFetcher| R[adapter-reqwest]
  T -->|used_assertions| DB[(Postgres)]
  B[KomainuBuilder / server] --> WA
```

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| 拡張点の口 | `ExtensionClientAuth` と周辺の型、コアの記録・エラー・メタデータ | `crates/application/src/token/`、`crates/application/src/capabilities.rs`、`crates/http/src/` | [extension-hooks.md](extension-hooks.md) |
| challenge | challenge の発行と検証、`POST /challenge` | `crates/application/src/client_attestation/challenge.rs`、`crates/http/src/challenge.rs` | [challenge.md](challenge.md) |
| WalletAttestationAuth | attestation と PoP の検証（通常・combined） | `crates/application/src/client_attestation/` | [wallet-attestation-auth.md](wallet-attestation-auth.md) |
| Status List の確認 | 取得 port、reqwest の実装、検証とキャッシュ | `crates/application/src/port/status_list.rs`、`crates/application/src/client_attestation/status.rs`、`crates/adapter-reqwest/src/status_list.rs` | [status-check.md](status-check.md) |
| 組み立てと設定 | facade の builder、サーバー設定、CLI | `crates/komainu/src/builder.rs`、`crates/server/src/` | [wiring.md](wiring.md) |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| 組み込み方 | `ExtensionClientAuth` を実装する公開型＋拡張点に口を足す | Issue の方針。他の拡張も同じ口を使える | 内蔵の `ClientAuthMethod`（拡張点を育てない）、拡張点そのまま＋メモリの再送防止（複数台で効かない） |
| 発行者の信頼 | x5c＋クライアントごとのトラストアンカー（設定） | HAIP が x5c 必須。他社 Provider によるなりすましを防ぐ | サーバー全体のアンカー（なりすましを防げない）、DB 列（マイグレーションと CLI が増える） |
| 鮮度 | `iat` の窓＋jti＋challenge（任意／必須）＋combined モード | draft-12 の任意機能をすべて扱う | `iat` と jti だけ |
| challenge の値 | DPoP-Nonce と同じ HMAC の時刻付きの値 | 状態を持たず複数台で効く。既存実装を共用できる | DB 保存 |
| 失効 | Status List Token（JWT）を取得して確かめる | OpenID4VCI 付録 E の `status` に対応 | 確かめない、フックだけ |
| Status List の復号 | `komainu-status-list` の `StatusList::from_lst` | 既存の実装を使う | 自前の復号 |

### 3.2 主要な流れ

**通常モード（トークンエンドポイント）**

1. ウォレットは（challenge を使うなら）`POST /challenge` で `attestation_challenge` を得る。
2. `POST /token` に `OAuth-Client-Attestation` と `OAuth-Client-Attestation-PoP` を付ける。
3. http はクレデンシャル名からヘッダーを集め（各 1 回だけ）、`ClientAuthentication::Extension` を作る。
4. `TokenService::exchange` は DPoP の Proof を確かめ（あれば）、`authenticate_extension` を呼ぶ。
5. `identify` が attestation の `sub` を返し、コアがクライアントを探して有効性と方式を確かめる。
6. `verify` が attestation（x5c、アンカー、クレーム）、PoP（署名、`aud`、`iat`、challenge）、
   `client_id`、status を確かめ、PoP の jti とインスタンス鍵（`cnf.jwk` の Thumbprint）を `ClientAuthVerified` で返す。
   `verify` の間、コアは DB のトランザクションを開いていない。
7. コアが jti を別の UoW で `used_assertions`（kind `extension_client_authentication`）に記録して commit する。
   再送なら `invalid_client`。以降は要求の UoW を開き直して既存どおりグラントを処理する。発行する Refresh Token に
   インスタンス鍵を記録し、refresh では同じ鍵での認証を求める。

**combined モード**（`attest_jwt_client_auth_dpop` で登録したクライアントだけ）: 2 で PoP の代わりに `DPoP` を付ける。4 でコアが DPoP Proof を検証し（nonce、jti
を含む）、その JWK Thumbprint を `ClientAuthRequest::dpop_jkt` で渡す。6 で `cnf.jwk` の Thumbprint と
一致を確かめる。jti はコアの DPoP の記録で済むので返さない。

**challenge が必要なとき**: 6 で challenge がない、または古いと `ClientAuthRejection::UseChallenge` を
返す。http は 400 `use_attestation_challenge` と `OAuth-Client-Attestation-Challenge` ヘッダーを返す。

## 4. コンポーネント間の契約

### 4.1 拡張点（`komainu_application::token`）

詳細は [extension-hooks.md](extension-hooks.md)。要点:

```rust
pub trait ExtensionClientAuth: Send + Sync + 'static {
    fn method(&self) -> &str;
    /// 新規。同じ実装が検証する追加の方式名。既定は空。
    fn additional_methods(&self) -> Vec<String> { Vec::new() }
    /// 新規。メタデータに出す方式名。既定は method() と additional_methods()。
    fn advertised_methods(&self) -> Vec<String> { .. }
    fn credential_names(&self) -> CredentialNames;
    fn signing_alg_values(&self) -> Vec<String> { Vec::new() }
    /// 新規。AS メタデータに足すメンバー。既定は空。
    fn metadata(&self, issuer: &str) -> serde_json::Map<String, serde_json::Value> { Default::default() }
    fn identify(&self, presented: &PresentedClientCredentials) -> Option<String>;
    /// 変更: 戻り値が `ClientAuthVerified` になる。
    fn verify<'a>(&'a self, request: ClientAuthRequest<'a>)
        -> BoxFuture<'a, Result<ClientAuthVerified, ClientAuthRejection>>;
}

pub struct ClientAuthRequest<'a> {      // #[non_exhaustive]。既存のフィールドに加えて
    pub method: &'a str,                // 新規: クライアントの登録済みの方式名（許すモード）
    pub dpop_jkt: Option<&'a Jkt>,      // 新規: コアが検証した DPoP Proof の JWK Thumbprint（トークンのみ）
    /* client, presented, endpoint, issuer, endpoint_url, now は既存どおり */
}

pub struct ClientAuthVerified { /* #[non_exhaustive] */ }
impl ClientAuthVerified {
    pub fn new() -> Self;
    /// コアに jti の記録を頼む。`jti` は 1〜255 バイト。
    pub fn with_used_jti(self, jti: String, expires_at: OffsetDateTime) -> Self;
    /// 新規: インスタンス鍵の JWK Thumbprint。Refresh Token をこの鍵に束縛する。
    pub fn with_instance_key(self, jkt: Jkt) -> Self;
}

pub enum ClientAuthRejection {          // #[non_exhaustive]。既存の Invalid、Failed に加えて
    UseChallenge { challenge: String }, // 400 use_attestation_challenge
    UseFreshAttestation,                // 400 use_fresh_attestation
    Unavailable { reason: &'static str }, // 503 temporarily_unavailable
}
```

`AssertionKind::ExtensionClientAuthentication`（`as_str` は `"extension_client_authentication"`）を足す。

### 4.2 エラー（`TokenError` と HTTP）

| `ClientAuthRejection` | `TokenError` | HTTP（token・PAR・revoke・introspect 共通） |
|---|---|---|
| `Invalid { reason }` | `InvalidClient { basic_attempted: false }` | 401 `invalid_client`（既存どおり） |
| `UseChallenge { challenge }` | `UseAttestationChallenge { challenge }`（新規） | 400 `use_attestation_challenge`、ヘッダー `OAuth-Client-Attestation-Challenge: <challenge>`、`Cache-Control: no-store` |
| `UseFreshAttestation` | `UseFreshAttestation`（新規） | 400 `use_fresh_attestation` |
| `Unavailable { reason }` | `TemporarilyUnavailable` | 503 `temporarily_unavailable` |
| `Failed(e)` | `Server(..)` | 500 `server_error`（既存どおり） |
| jti の再送（コア） | `InvalidClient` | 401 `invalid_client`（監査の reason は `replayed`） |

PAR・revoke・introspect の固有のエラー型への写し方は [extension-hooks.md](extension-hooks.md) の表。
`TemporarilyUnavailable` の説明文（`crates/http/src/oauth_error.rs:53`）は、metadata document に限らない一般的な文言にする。

CORS は変えない（CORS の応答は public クライアントだけで、attestation の方式は confidential だけ）。

### 4.3 HTTP のヘッダーの集め方

拡張のクレデンシャル名のヘッダーが 2 回以上あれば `invalid_request`（400）。値は ASCII に限る（既存どおり）。

### 4.4 challenge エンドポイント

`POST /challenge`（challenge を有効にしたときだけルートを足す）。本文は読まない。

- 200 `application/json` `{"attestation_challenge":"<値>"}`、`Cache-Control: no-store`。
  DPoP-Nonce が有効なら `DPoP-Nonce` ヘッダーも付ける。
- `POST` 以外は 405（axum の既定）。

### 4.5 AS メタデータ

`WalletAttestationAuth::metadata(issuer)` が返し、http が組み込みのメンバーの後に足す（`signed_metadata` にも含める）。

| メンバー | 値 |
|---|---|
| `token_endpoint_auth_methods_supported` ほか 2 つ | 各拡張の `advertised_methods` を出す（`attest_jwt_client_auth`、combined が有効なら `attest_jwt_client_auth_dpop` も）。introspection も同じ |
| `client_attestation_signing_alg_values_supported` | `["ES256","RS256"]` |
| `client_attestation_pop_signing_alg_values_supported` | `["ES256","RS256"]` |
| `client_attestation_pop_methods_supported` | `advertise_pop_methods(true)` のときだけ。`["attestation_pop_jwt","dpop_combined"]`（combined を切ったら前者だけ）。draft-12 はこのメンバーの存在を「attestation が必須」の合図とするので、他の方式のクライアントも使う AS では既定で出さない |
| `challenge_endpoint` | `<issuer>/challenge`（challenge が有効なときだけ） |

拡張のメンバー名が組み込みのメンバー名（`RESERVED_METADATA_MEMBERS`）や他の拡張と重なれば、
`validate_extensions` が `InvalidExtension` で拒否する。

### 4.6 公開型と port

```rust
// komainu_application::client_attestation
pub struct WalletAttestationConfig { .. }       // wallet-attestation-auth.md
pub struct AttestationChallengeConfig { .. }     // challenge.md
pub struct AttestationChallenges { .. }          // challenge.md（Clone）
pub struct WalletAttestationAuth { .. }          // impl ExtensionClientAuth
pub const ATTEST_JWT_CLIENT_AUTH: &str = "attest_jwt_client_auth";
pub const ATTEST_JWT_CLIENT_AUTH_DPOP: &str = "attest_jwt_client_auth_dpop";

// komainu_application::port
pub trait StatusListFetcher: Send + Sync + 'static { .. }  // status-check.md
pub enum StatusListFetchError { .. }

// komainu_adapter_reqwest
pub struct ReqwestStatusListFetcher { .. }
pub struct StatusListFetcherConfig { .. }

// komainu（facade）
impl KomainuBuilder {
    pub fn wallet_attestation(self, config: WalletAttestationConfig) -> Self;
    pub fn status_list_fetcher(self, fetcher: Arc<dyn StatusListFetcher>) -> Self;
}

// komainu_http
impl AppState { pub fn with_attestation_challenges(self, challenges: AttestationChallenges) -> Self; }
```

### 4.7 DB

マイグレーション `0021_extension_client_authentication.sql`: `used_assertions_kind_check` に
`'extension_client_authentication'` を足し、`refresh_tokens` に `instance_jkt TEXT NULL` を足す。

## 5. コンポーネント詳細

- [extension-hooks.md](extension-hooks.md)
- [challenge.md](challenge.md)
- [wallet-attestation-auth.md](wallet-attestation-auth.md)
- [status-check.md](status-check.md)
- [wiring.md](wiring.md)

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
  T1 --> T3
  T2 --> T3
  T3 --> T4
  T4 --> T5
  T5 --> T6
```

### T1. 拡張点に口を足す

- 依存: なし
- 対象: `crates/application/src/token/extension.rs`、`crates/application/src/token/auth.rs`、
  `crates/application/src/token/error.rs`、`crates/application/src/token/mod.rs`（DPoP の jkt の受け渡し、
  UoW の扱い、jti の別 UoW での記録、Refresh Token のインスタンス鍵）、
  `crates/domain/src/token/refresh_token.rs`（`instance_jkt`）、`crates/adapter-postgres/src/refresh_token.rs`、
  `crates/testkit/src/conformance/cases.rs`（`RefreshTokenRecord` のリテラルと往復のケース）、
  `crates/application/src/capabilities.rs`、`crates/application/src/port/repository.rs`（`AssertionKind`）、
  `crates/application/src/authorization/pushed.rs` ほか `authenticate_client` の呼び出し元、
  `crates/application/src/admin/checks.rs`・`crates/application/src/registration/validate.rs`（追加の方式名を登録済みとして扱う）、
  `crates/adapter-postgres/migrations/0021_extension_client_authentication.sql`、
  `crates/adapter-postgres/src/`（kind の対応）、`crates/testkit/`（メモリの store があれば kind の対応）、
  `crates/http/src/client_auth.rs`・`token.rs`・`par.rs`・`revoke.rs`・`introspect.rs`・`metadata.rs`・
  `oauth_error.rs`（`TokenError` の網羅的な match と `TemporarilyUnavailable` の文言）、
  既存の拡張のテスト（`crates/application/tests/extension_client_auth.rs`、`crates/http/tests/extension.rs`、
  `crates/komainu/tests/builder.rs` の 864 行と 943 行の `impl ExtensionClientAuth`）
- 内容: [extension-hooks.md](extension-hooks.md) のすべて。F-11、F-12 のコア側、N-4、N-5
- 完了条件: extension-hooks.md の受け入れ条件のテストが通る。既存のテストが通る
- 検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、
  `cargo nextest run --workspace --features pg-tests`

### T2. challenge

- 依存: T1
- 対象: `crates/application/src/dpop.rs`（HMAC の共通化）、`crates/application/src/client_attestation/mod.rs`・
  `challenge.rs`、`crates/application/src/lib.rs`、`crates/http/src/challenge.rs`、`crates/http/src/lib.rs`、
  `crates/http/src/state.rs`
- 内容: [challenge.md](challenge.md)。F-6 の発行側
- 完了条件: challenge.md の受け入れ条件のテストが通る
- 検証: T1 と同じ

### T3. WalletAttestationAuth

- 依存: T1、T2
- 対象: `crates/application/src/client_attestation/`（`config.rs`、`auth.rs`、`jwt.rs` など）、
  `crates/application/tests/wallet_attestation.rs`
- 内容: [wallet-attestation-auth.md](wallet-attestation-auth.md)。status の確認は T4 で足す
  （T3 では `status` クレームがあれば `Unavailable { reason: "status_unchecked" }` で拒否する仮の実装にしておく）。
  F-1〜F-7、F-9 のメタデータ、F-12 の検証器側（インスタンス鍵を返す）
- 完了条件: wallet-attestation-auth.md の受け入れ条件（status を除く）のテストが通る
- 検証: T1 と同じ

### T4. Status List の確認

- 依存: T3
- 対象: `crates/application/Cargo.toml`、`crates/application/src/port/status_list.rs`・`port/mod.rs`、
  `crates/application/src/client_attestation/status.rs`、`crates/adapter-reqwest/src/status_list.rs`・`lib.rs`
- 内容: [status-check.md](status-check.md)。F-8、N-2、N-3
- 完了条件: status-check.md の受け入れ条件のテストが通る
- 検証: T1 と同じ

### T5. facade・サーバー設定・CLI

- 依存: T4
- 対象: `crates/komainu/src/builder.rs`・`lib.rs`、`crates/server/src/config.rs`・`wiring.rs`・`cli/client.rs`、
  `crates/application/src/admin/mod.rs`（`RegisterClient::client_id`）、`crates/domain/src/client/client.rs`（URL の
  client_id の不変条件）、`crates/application/src/client_metadata/mod.rs`（管理者が登録した URL のクライアントは解決しない）、
  `RegisterClient` の struct リテラルのある全ファイル（`crates/komainu/examples/*.rs`、`crates/application/tests/*`、
  `crates/http/tests/common/mod.rs` ほか `crates/http/tests/*`、`crates/komainu/tests/*`、
  `crates/adapter-postgres/tests/postgres.rs`、`crates/server/src/cli/client.rs`。約 50 か所。`Default` や builder は足さず
  `client_id: None` を書き足す）、`config/komainu.example.toml`、
  `crates/komainu/tests/wallet_attestation.rs`（エンドツーエンドのテスト。`komainu-http` は facade に依存できないため、http ではなく facade に置く）、
  `crates/http/tests/challenge.rs`（`POST /challenge`）
- 内容: [wiring.md](wiring.md)。F-10、F-13
- 完了条件: wiring.md の受け入れ条件のテストが通る
- 検証: T1 と同じ＋ `cargo test --doc --workspace --features pg-tests`

### T6. 文書

- 依存: T5
- 対象: `docs/security/wallet-attestation.md`（新規、英語の準拠チェックリスト）、`docs/security/README.md`、
  `CHANGELOG.md`（`[Unreleased]`: Added と、Changed に `ExtensionClientAuth::verify` の戻り値、`TokenError`・
  `AssertionKind` などへの変種の追加と `#[non_exhaustive]`、`RegisterClient::client_id`、`RefreshTokenRecord::instance_jkt` と
  `RefreshToken::issue` の引数、`ExtensionClientAuth::advertised_methods`。Added に、管理者が URL 形式の client_id を登録できること）、サーバー設定の説明がある文書、
  `crates/komainu` の crate 文書（feature や builder の一覧があれば）、`site/src/data/specs.ts`、
  `docs/design/README.md`（ロードマップに行を足す）、本設計書の状態を「実装済み」に
- 内容: 利用者に見える変更の文書化。チェックリストは draft-12 の各 MUST / SHOULD と HAIP §4.4.1 の項目を
  既存のチェックリスト（`docs/security/rfc9449.md`）の形で書く
- 完了条件: 文書があり、リンクが切れていない
- 検証: `cd site && npm ci && npm run build && npm run check:links`、`cargo test --doc --workspace --features pg-tests`

## 7. 未決事項

なし。
