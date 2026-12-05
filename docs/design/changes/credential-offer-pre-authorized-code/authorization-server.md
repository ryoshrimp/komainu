# 認可サーバー側の詳細

[README](README.md) の AS 側のコンポーネント。型の名前は実装で変えてよいが、公開 API（§2、§3、§4 の「公開」と書いたもの）は本書のとおりにする。

## 1. komainu-domain

### 1.1 `GrantType` と `TokenEndpointAuthMethod`

```rust
// crates/domain/src/client/client.rs
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)] // Copy を外す
pub enum GrantType {
    AuthorizationCode,
    ClientCredentials,
    RefreshToken,
    JwtBearer,
    /// OID4VCI 1.0 §3.5。`urn:ietf:params:oauth:grant-type:pre-authorized_code`。
    PreAuthorizedCode,
    /// `ExtensionGrant` で足したグラント。
    Extension(ExtensionName),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)] // Copy を外す
pub enum TokenEndpointAuthMethod {
    ClientSecretBasic,
    ClientSecretPost,
    None,
    PrivateKeyJwt,
    /// `ExtensionClientAuth` で足した方式。
    Extension(ExtensionName),
}

/// 拡張の名前。1〜255 バイトの印字可能な ASCII（U+0021..U+007E）。
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ExtensionName(Arc<str>);
impl ExtensionName {
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError>;
    pub fn as_str(&self) -> &str;
}
```

- `as_str` は両方とも `&str` を返す（`&'static str` から変える）。`GrantType::PreAuthorizedCode.as_str()` は URN。
- `FromStr` は、内蔵の名前ならその値、それ以外で `ExtensionName::new` が通る値なら `Extension`、通らなければ今までどおり `DomainError::invalid(..., "unknown value")`。登録済みの拡張かどうかはドメインでは見ない（§2.4 で application が見る）。
- `GrantType` の名前としての追加の条件（絶対 URI であること）は §2.4 の登録時に見る。
- `Copy` を外して壊れる箇所は `.clone()` か参照で直す。`match` の網羅は `Extension(_)` の腕を足す。DB の列（`TEXT`）はそのまま使えるが、`clients` の CHECK 制約は §5.2 で差し替える。
- `Copy` が外れるのは次の公開型にも及ぶ。すべて破壊的変更として CHANGELOG に書く。
  - `AuthorizationDetailStage`（`TokenRequest { grant_type: GrantType }` を持つ）と、それを持つ `AuthorizationDetailContext`（`crates/application/src/port/authorization_details.rs`）。`Clone` は残す。
  - `GrantOrigin`（`Extension { grant_type: ExtensionName }` を持つ。`crates/domain/src/token/grant.rs`）。

#### 拡張の認証方式のクライアント

`Client` の不変条件（`family`、`update`、認証方式ごとの検査。`crates/domain/src/client/client.rs`）に、`TokenEndpointAuthMethod::Extension(_)` の規則を足す。

| 項目 | 規則 |
|---|---|
| `client_type` | `confidential` だけ |
| `secret_hash`（クライアントシークレット） | 持たない。発行もしない |
| `jwks`・`jwks_uri` | どちらか 1 つを持ってよい（持たなくてもよい）。拡張が `verify` で使う |
| 他の方式への切り替え（`update`） | 拡張から別の拡張へは許す（`jwks`・`jwks_uri` はそのまま残る）。拡張と内蔵の方式（`client_secret_*`、`none`、`private_key_jwt`）の間はどちらの向きも禁止する（既存のシークレットの方式と `private_key_jwt` の間の禁止と同じ考え方。`DomainError` を返す） |
| 鍵の差し替え（`update.keys`） | 今の方式が拡張のときも受け付ける（今は `private_key_jwt` のときだけ。検査をこの 2 つに広げる） |

動的登録と管理 API の検証もこの表に従う。

### 1.2 `IssuerState`

```rust
// crates/domain/src/authorization/issuer_state.rs
/// OID4VCI 1.0 §4.1.1・§5.1.3 の `issuer_state`。1〜512 バイト、制御文字（U+0000..U+001F、U+007F）を含まない。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuerState(String);
impl IssuerState {
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError>;
    pub fn as_str(&self) -> &str;
}
```

`AuthorizationRequest`（と `AuthorizationRequestRecord`、PAR で保存する要求）、`AuthorizationCode`（と `AuthorizationCodeRecord`）、`Grant`（と `GrantRecord`）に `issuer_state: Option<IssuerState>` を足す。認可要求 → 認可コード（`AuthorizationCode::issue` の引数）→ グラント（`Grant::from_authorization_code`）の順にそのまま写す。取り出しは `issuer_state(&self) -> Option<&IssuerState>`。

### 1.3 `PreAuthorizedCode` 集約

```rust
// crates/domain/src/authorization/pre_authorized.rs
pub struct PreAuthorizedCode {
    id: TokenHash,                         // コードの SHA-256
    subject: Subject,
    client_id: Option<ClientId>,           // 発行時に束縛したクライアント
    credential_configuration_ids: Vec<String>, // 1〜10 個、重複なし、各 1〜255 バイト
    tx_code: Option<TxCodeHash>,
    tx_code_failures: u8,                  // 0..=5
    status: PreAuthorizedCodeStatus,       // Active | Redeemed { grant_id } | Locked
    issued_at: OffsetDateTime,
    expires_at: OffsetDateTime,
    events: Vec<PreAuthorizedCodeEvent>,
}

pub struct TxCodeHash { hash: [u8; 32], input_mode: TxCodeInputMode, length: u8 }
pub enum TxCodeInputMode { Numeric, Text }

pub enum PreAuthorizedCodeStatus { Active, Redeemed { grant_id: GrantId }, Locked }

pub enum RedeemOutcome {
    /// 引き換えてよい。状態は Redeemed（grant_id は呼び出し側が先に作る）。
    Redeemed,
    /// 使用済み。発行済みのグラントを失効させる（RevocationReason::CodeReplay）。
    Replayed { grant_id: GrantId },
    /// tx_code が違った。failures が 5 に達したら状態は Locked。
    TxCodeMismatch { locked: bool },
    /// tx_code の有無がコードの設定と食い違う（invalid_request）。
    TxCodePresence,
    /// 期限切れ、Locked、束縛したクライアントと違う、使用済みで tx_code が違う（invalid_grant）。
    Rejected,
}

impl PreAuthorizedCode {
    pub const MAX_TX_CODE_FAILURES: u8 = 5;
    pub fn issue(input: PreAuthorizedCodeIssue, now: OffsetDateTime) -> Result<Self, DomainError>;
    /// 判定の順（上から最初に当たったもの）:
    /// 1. 期限切れ → Rejected
    /// 2. Locked → Rejected
    /// 3. 束縛した client_id と違う → Rejected
    /// 4. tx_code の有無がコードの設定と食い違う → TxCodePresence
    /// 5. tx_code の値が違う → Active なら failures += 1（5 で Locked）して TxCodeMismatch、
    ///    Redeemed なら数えずに Rejected
    /// 6. Redeemed → Replayed
    /// 7. Active → Redeemed
    pub fn redeem(
        &mut self,
        client_id: &ClientId,
        tx_code: Option<&str>,
        grant_id: GrantId,
        now: OffsetDateTime,
    ) -> RedeemOutcome;
}
```

- 期限切れの判定は `now >= expires_at`。使用済みでも期限切れなら `Rejected` を返す（使い回しの失効は期限内だけ。認可コードと同じ）。
- 束縛と `tx_code` を使い回しの判定より先に見るのは、コードだけを知る第三者（束縛と違うクライアント、`tx_code` を知らない者）に正規のグラントを失効させないため。束縛のないコードで `tx_code` もないものは、コードを知る登録済みクライアントなら誰でも失効を起こせる（認可コードと同じ）。
- `tx_code` の比較は SHA-256 のハッシュどうしを `subtle` で定数時間で比べる（`TokenHash::ct_eq` と同じ）。
- イベント: `Issued`、`Redeemed { grant_id }`、`Replayed { grant_id }`、`TxCodeFailed { failures }`、`Locked`。監査は application がイベントから作る。
- `GrantOrigin::PreAuthorizedCode { code_hash: TokenHash }` と `GrantOrigin::Extension { grant_type: ExtensionName }`（§2.2）を足し、`Grant::from_pre_authorized_code(id, code_hash, client_id, subject, authorization_details, resources, now)`（`code_hash: TokenHash` は `GrantOrigin::PreAuthorizedCode` に入れる） を足す（`scope` は空、`resources` はトークン要求で解決した audience、`issuer_state` は `None`）。

## 2. 拡張ポイントの公開（#151）

### 2.1 方針

- 公開するのは判断だけを返す狭い trait。トークンの発行・保存・監査・DPoP・リフレッシュトークン・`authorization_details` の enrich は AS が行う。
- 内蔵のグラントと認証方式は今の `pub(crate)` の `GrantHandler`・`ClientAuthMethod` のまま実装する。公開 trait で登録したものは、内部のアダプター（`ExtensionGrantAdapter`、`ExtensionClientAuthAdapter`）が `GrantHandler`・`ClientAuthMethod` を実装して同じレジストリに並ぶ。
- 公開 trait は `#[non_exhaustive]` の入力構造体を受けるので、後から入力を足しても利用者を壊さない。

### 2.2 `ExtensionGrant`（公開）

```rust
// crates/application/src/token/extension.rs
pub trait ExtensionGrant: Send + Sync + 'static {
    /// `grant_type` の値。絶対 URI（RFC 6749 §4.5）。
    fn grant_type(&self) -> &str;

    /// 認証済みクライアントのトークン要求を判断する。クライアントがこのグラントを許していること、
    /// DPoP の検証、`grant_type` の重複がないことは AS が先に確かめる。
    fn handle<'a>(
        &'a self,
        request: ExtensionGrantRequest<'a>,
    ) -> BoxFuture<'a, Result<GrantDecision, GrantRejection>>;
}

#[non_exhaustive]
pub struct ExtensionGrantRequest<'a> {
    pub client: &'a Client,
    /// `TokenRequest::extension_parameters`（§6）。同じ名前は出現順に並ぶ。
    pub parameters: &'a [(String, String)],
    pub now: OffsetDateTime,
    pub request_id: &'a str,
}

/// 発行するトークンの中身。
#[non_exhaustive]
pub struct GrantDecision {
    /// `None` なら資源所有者なし（client_credentials と同じ扱い）。
    pub subject: Option<Subject>,
    pub scope: ScopeSet,
    /// 空なら AS は `resource` パラメーターとクライアントの既定から決める（既存の規則）。
    pub resources: Vec<ResourceUri>,
    pub authorization_details: AuthorizationDetails,
    /// クライアントが refresh_token を許していても、false ならリフレッシュトークンを出さない。
    pub refresh_token: bool,
}
impl GrantDecision {
    pub fn new(subject: Option<Subject>, scope: ScopeSet) -> Self; // 残りは空・false
    pub fn with_resources(self, resources: Vec<ResourceUri>) -> Self;
    pub fn with_authorization_details(self, details: AuthorizationDetails) -> Self;
    pub fn with_refresh_token(self, issue: bool) -> Self;
}

/// トークン要求のエラー（RFC 6749 §5.2）。
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum GrantRejection {
    #[error("invalid_request")]   InvalidRequest,
    #[error("invalid_grant")]     InvalidGrant,
    #[error("invalid_scope")]     InvalidScope,
    /// 500 server_error。`Display` はログに出る（個人情報を入れない）。
    #[error("extension grant failed: {0}")]
    Failed(#[source] Box<dyn std::error::Error + Send + Sync>),
}
```

AS の処理（アダプター）:

1. `handle` を呼ぶ。`Err` は `TokenError` に写す（`Failed` は `TokenError::Server`）。監査 `token.rejected` に `grant_type` と理由（`invalid_grant` など）を残す。
2. `GrantDecision` を検査する。`scope` がクライアントの許す範囲を超える → `invalid_scope`、`resources` がクライアントの `access_token_audiences` の外 → `invalid_target`、`authorization_details` は既存の `new_details` → `validate_new`（`crates/application/src/token/mod.rs`、`AuthorizationDetailStage::TokenRequest { grant_type: GrantType::Extension(name) }`）を通す → `invalid_authorization_details`。`CredentialDetailsPolicy` は `TokenRequest` 段階の `openid_credential` を拒否するので、拡張グラントは `openid_credential` を出せない（意図どおり。Credential を出すグラントは認可コードと pre-authorized_code に限る）。`subject` が `Some` なら、ユーザーとして存在し有効であることは**確かめない**（拡張の責任。client_credentials・jwt-bearer と同じ）。
3. `Grant` を `GrantOrigin::Extension { grant_type: ExtensionName }` で作り、既存の発行処理（enrich、アクセストークン、リフレッシュトークン、DPoP の束縛）でトークンを出す。refresh は既存の refresh_token グラントがそのまま扱う。

### 2.3 `ExtensionClientAuth`（公開）

```rust
pub trait ExtensionClientAuth: Send + Sync + 'static {
    /// `token_endpoint_auth_method` の値。
    fn method(&self) -> &str;

    /// この方式で使う HTTP ヘッダーとフォームのパラメーターの名前（小文字）。HTTP 層はこれらだけを
    /// `PresentedClientCredentials` に入れる。内蔵の認証の名前（`authorization`、`client_secret`、
    /// `client_assertion`、`client_assertion_type`）は含められない。
    fn credential_names(&self) -> CredentialNames;

    /// AS メタデータの `token_endpoint_auth_signing_alg_values_supported` に足す値。既定は空。
    fn signing_alg_values(&self) -> Vec<String> { Vec::new() }

    /// この方式の認証情報が出ているか。出ていれば Some(主張する client_id)。
    fn identify(&self, presented: &PresentedClientCredentials) -> Option<String>;

    /// 認証情報を確かめる。`client` は `identify` が返した client_id のクライアントで、
    /// 有効で、`token_endpoint_auth_method` がこの方式であることを AS が確かめ済み。
    fn verify<'a>(
        &'a self,
        request: ClientAuthRequest<'a>,
    ) -> BoxFuture<'a, Result<(), ClientAuthRejection>>;
}

#[non_exhaustive]
pub struct CredentialNames { pub headers: Vec<String>, pub parameters: Vec<String> }
impl CredentialNames { pub fn new(headers: Vec<String>, parameters: Vec<String>) -> Self; }

#[non_exhaustive]
pub struct PresentedClientCredentials {
    /// フォームの `client_id`（あれば）。
    pub client_id: Option<String>,
    /// 名前（小文字）と値。値が UTF-8 でないヘッダーは入れない。
    pub headers: Vec<(String, String)>,
    pub parameters: Vec<(String, String)>,
}

#[non_exhaustive]
pub struct ClientAuthRequest<'a> {
    pub client: &'a Client,
    pub presented: &'a PresentedClientCredentials,
    /// 監査や `aud` の判定に使う。token・revocation・introspection・pushed_authorization。
    pub endpoint: ClientAuthEndpoint,
    /// 認可サーバーの issuer と、そのエンドポイントの URL（`aud` の照合用）。URL は
    /// `private_key_jwt` と同じく issuer に固定のパス（`/token`、`/revoke`、`/introspect`、`/par`）を
    /// 足して作る（`crates/application/src/token/mod.rs` の既存の組み立てを関数に切り出して共有する）。
    pub issuer: &'a str,
    pub endpoint_url: &'a str,
    pub now: OffsetDateTime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClientAuthEndpoint { Token, Revocation, Introspection, PushedAuthorization }

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ClientAuthRejection {
    /// invalid_client（401）。`reason` は監査に残る短い ASCII（例 "bad_signature"）。
    #[error("invalid client: {reason}")]
    Invalid { reason: &'static str },
    /// 500 server_error。
    #[error("extension client authentication failed: {0}")]
    Failed(#[source] Box<dyn std::error::Error + Send + Sync>),
}
```

HTTP 層と AS の処理:

1. HTTP 層（`client_auth.rs`）は、登録されたすべての拡張の `credential_names` を 1 つにまとめ、そのヘッダーかパラメーターが 1 つでもあれば `ClientAuthentication::Extension(PresentedClientCredentials)` を作る。同時に内蔵の認証情報（Basic、`client_secret`、`client_assertion`）もあれば `invalid_request`。名前の一覧（`CredentialNames`、全拡張の和）は `TokenService::extension_credential_names()` が返す。HTTP 層は Router を作るときに一度だけ呼んで `AppState` に持ち、`/token`・`/revoke`・`/introspect`・`/par` のすべてで同じ `client_authentication` 関数に渡す（`/par` の認証も `TokenService` の認証を通るので、`AuthorizationService` 側からは参照しない）。
2. AS は登録順に `identify` を呼び、最初に `Some` を返した方式を使う。どれも `None` なら `invalid_client`（監査 `client_auth.failed`、理由 `missing`）。
3. クライアントを読み、無い・無効・`auth_method()` がその方式でない → `invalid_client`（理由は既存と同じ `unknown_client`・`disabled`・`method_mismatch`）。
4. `verify` の `Err` → `invalid_client`（`Invalid` の `reason` を監査へ）か 500。
5. 成功したら既存の認証済みの流れ（`Authenticated` の UoW とクライアント）に戻る。

`ClientAuthentication` に `Extension(PresentedClientCredentials)` を足す。`ClientAuthentication` は `#[non_exhaustive]` にする（破壊的変更。CHANGELOG に書く）。

### 2.4 登録とレジストリ

```rust
// crates/komainu/src/builder.rs（公開）
impl KomainuBuilder {
    pub fn grant_handler(self, handler: Arc<dyn ExtensionGrant>) -> Self;       // 複数回呼べる
    pub fn client_auth_method(self, method: Arc<dyn ExtensionClientAuth>) -> Self; // 複数回呼べる
}

// BuildError に足す
#[non_exhaustive]
pub enum BuildError {
    // 既存 …
    /// 名前が内蔵と同じ、2 回登録された、形式が不正（グラントは絶対 URI、方式は ExtensionName）。
    InvalidExtension { name: String, reason: &'static str },
}
```

- 絶対 URI の判定: `scheme:` で始まり（RFC 3986 の scheme）、空白と制御文字を含まない。
- `credential_names` の衝突（内蔵の名前を含む、2 つの拡張で同じ名前）も `InvalidExtension`。
- 拡張の名前は `ApplicationConfig` の `disabled_grant_types`・`disabled_auth_methods` の対象にならない（登録しないことで無効にする）。`FromStr` は任意の名前を `Extension` として通すので、`ApplicationConfig::validate` がこの 2 つに `Extension(_)` があれば `ApplicationConfigError::UnknownGrantType(String)`・`UnknownAuthMethod(String)`（新しい変種）を返す。サーバーの設定の読み込みはこのエラーを設定エラーとして出す（今までの「未知の値」と同じ見え方）。
- `TokenService::new` は `Dependencies` に入った拡張をレジストリに足す（`Dependencies` に `extension_grants: Vec<Arc<dyn ExtensionGrant>>`、`extension_client_auths: Vec<Arc<dyn ExtensionClientAuth>>` を足す）。`GrantRegistry::is_registered` と `AuthMethodRegistry::find` は拡張も見る。
- 動的登録（`registration/validate.rs`）と管理 API（`admin`）は、`grant_types`・`token_endpoint_auth_method` に登録済みの拡張の名前を受け付ける。未登録の名前は今までどおり `invalid_client_metadata`・`AdminError`。
- AS メタデータ（`capabilities.rs`、`http/metadata.rs`）の `grant_types_supported`・`token_endpoint_auth_methods_supported` に拡張の名前を足し、`*_signing_alg_values_supported` に `signing_alg_values` を足す（重複は除き、内蔵の後ろに登録順）。
- 実装で足したもの（#151 の周辺）:
  - 監査 `AuditKind::TokenRejected`（`token.rejected`）。`ExtensionGrant::handle` が `GrantRejection` の `Invalid*` を返したときに記録し、コミットする。
  - `TokenRequest::extension_parameters`（§6）。
  - `ServerCapabilities::extension_auth_signing_algs`。AS メタデータの `*_auth_signing_alg_values_supported` に内蔵の後ろに足す。メタデータの署名アルゴリズムとグラント・認証方式の一覧は `Vec<String>` になった。
  - `ApplicationConfigError::UnknownGrantType`・`UnknownAuthMethod`（上のとおり）。
  - `Grant::for_extension`（`crates/domain/src/token/grant.rs`）。拡張グラントが決めた内容から `GrantOrigin::Extension` の `Grant` を作る。
  - `ClientAuthRequest::endpoint_url`。呼ばれたエンドポイントの URL を内部の `Endpoint::url` で作って渡す。
  - `GrantDecision::resources` が空のときは、クライアントの `resource` パラメーターとクライアントの許す `access_token_audiences` から audience を決める（現在の動作）。空でなければ `resources` を `resource` として同じ検査を通す。
- `TokenEndpointAuthMethod::Extension` のクライアントは、Basic・`client_secret` を送っても内蔵の方式としては認証されない（既存の `method_mismatch`）。

## 3. Pre-Authorized Code グラント

### 3.1 発行 API（公開）

```rust
// crates/application/src/pre_authorization/mod.rs
pub struct PreAuthorizationService { /* deps */ }

impl PreAuthorizationService {
    pub async fn issue(
        &self,
        ctx: &RequestContext,
        request: PreAuthorizedCodeRequest,
    ) -> Result<PreAuthorizedCodeIssued, PreAuthorizationError>;
}

#[non_exhaustive]
pub struct PreAuthorizedCodeRequest {
    pub subject: Subject,
    /// 1〜10 個。`CredentialDatasets::credential_configuration_ids()` にあるもの。
    pub credential_configuration_ids: Vec<String>,
    pub tx_code: Option<TxCodeSpec>,
    /// 既定 300 秒。60〜86400 秒。
    pub ttl: Option<Duration>,
    /// Some なら、このクライアントだけが引き換えられる。
    pub client_id: Option<ClientId>,
}
impl PreAuthorizedCodeRequest {
    pub fn new(subject: Subject, credential_configuration_ids: Vec<String>) -> Self;
    pub fn with_tx_code(self, spec: TxCodeSpec) -> Self;
    pub fn with_ttl(self, ttl: Duration) -> Self;
    pub fn with_client(self, client_id: ClientId) -> Self;
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TxCodeSpec {
    pub input_mode: TxCodeInputMode, // Numeric（0-9）| Text（A-Z と 2-9、紛らわしい 0/1/I/O を除く 32 文字）
    pub length: u8,                  // 4〜8
    /// Offer の `tx_code.description`。300 文字（Unicode のスカラー値の数、`chars().count()`）以下。AS は保存しない。
    pub description: Option<String>,
}
impl TxCodeSpec {
    pub fn numeric(length: u8) -> Self;
    pub fn text(length: u8) -> Self;
    pub fn with_description(self, description: impl Into<String>) -> Self;
}

#[non_exhaustive]
pub struct PreAuthorizedCodeIssued {
    /// 平文のコード（256 ビットの乱数の base64url、パディングなし、43 文字）。
    pub code: Secret<String>,
    /// 平文の tx_code。`TxCodeSpec` を渡したときだけ。
    pub tx_code: Option<Secret<String>>,
    /// Offer に書く `tx_code` の内容（`input_mode`・`length`・`description`）。
    pub tx_code_spec: Option<TxCodeSpec>,
    pub expires_at: OffsetDateTime,
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PreAuthorizationError {
    /// `CredentialDatasets` が渡されていない、またはグラントが設定で無効。
    #[error("pre-authorized code grant is not enabled")]
    NotEnabled,
    #[error("invalid input: {0}")]
    InvalidInput(&'static str),
    /// client_id が未登録・無効・pre-authorized_code を許していない・
    /// authorization_details_types に openid_credential がない。
    #[error("unknown or unsuitable client")]
    UnknownClient,
    #[error(transparent)]
    Store(#[from] StoreError),
}
```

- 乱数は既存の `SecureRandom` port、ハッシュは `TokenHash`（SHA-256）。`tx_code` は `SecureRandom` から棄却法で一様に作る。
- `subject` のユーザーが存在し有効かは、発行時も引換え時も確かめない。本人確認は埋め込む側が済ませている前提で、AS は `subject` を不透明な値として扱う（拡張グラント・jwt-bearer と同じ）。引換えを止めたいときは、埋め込む側が `CredentialDatasets::credential_identifiers` で `NoDataset` を返す（トークン要求は `invalid_authorization_details`）。
- 監査 `pre_authorized_code.issued`（`subject`、`client_id`、`credential_configuration_ids`、`tx_code_required`、`expires_at`）。
- `Komainu::pre_authorization() -> &PreAuthorizationService` で取り出す。

### 3.2 グラントの有効化

- `GrantHandler::is_available` は設定しか受け取らないので、有効かどうかは `ApplicationConfig` の値で表す。`ApplicationConfig` に `pub(crate) credential_datasets_present: bool`（既定 `false`。利用者は設定できない）を足す。`TokenService::new`・`AuthorizationService::new`・`PreAuthorizationService::new` は、受け取った設定を複製して `Dependencies::credential_datasets.is_some()` の値を入れてから使う（`komainu` クレートからは書かない）。
- `GrantType::PreAuthorizedCode` は、`credential_datasets_present` が `true` で、`disabled_grant_types` に含まれないときだけ有効（`is_available`）。無効なのにクライアントの `grant_types` にあれば、トークン要求は `unsupported_grant_type`（既存の規則どおりクライアント認証の前）。
- `CredentialDatasets` 自体は `Dependencies` に `credential_datasets: Option<Arc<dyn CredentialDatasets>>` として足す（今は `CredentialDetailsPolicy` に包まれるだけ）。`PreAuthorizationService` は発行時の検査（`credential_configuration_ids()`）に、`AuthorizationService` は `accept_issuer_state` にこれを使う。`None` のとき `PreAuthorizationService::issue` は `NotEnabled`。
- 設定 `ApplicationConfig::pre_authorized_code_ttl`（既定 300 秒、`validate` で 60〜86400 秒の外を `ApplicationConfigError::PreAuthorizedCodeTtlOutOfRange`）。`PreAuthorizedCodeRequest::ttl` が `None` のときに使う。サーバーは `CredentialDatasets` を渡さないので、サーバーの設定には足さない（§7）。

### 3.3 トークン要求の処理（内蔵 `PreAuthorizedCodeGrant`）

`TokenRequest` に `pre_authorized_code: Option<String>` と `tx_code: Option<String>` を足す（`from_pairs` で読み、`Debug` は伏せる）。クライアント認証と `supports_grant` の確認は既存の `exchange` が先に行う。

1. `pre_authorized_code` がない → `invalid_request`。`code`・`redirect_uri`・`code_verifier`・`refresh_token`・`assertion` がある → `invalid_request`。`scope`・`authorization_details` がある → `invalid_request`（コードが許す内容は発行時に決まるため）。`resource` は既存の規則どおり受け付ける。
2. クライアントの `authorization_details_types` に `openid_credential` がない → `unauthorized_client`。
3. コードのハッシュでリポジトリを `find_for_update` し、無ければ `invalid_grant`。
4. `GrantId` を作り、`redeem(client_id, tx_code, grant_id, now)` を呼ぶ。結果ごとに:
   - `Redeemed`: 同じ UoW で、先に `Grant` を `grants().insert` で保存し、その後にコードを `pre_authorized_codes().update` で保存する（`pre_authorized_codes.grant_id` は `grants(id)` を FK で参照するため。インメモリの実装も存在しない `grant_id` の update を `StoreError` にし、適合テストでこの順序を確かめる）。構成 ID ごとに `{"type":"openid_credential","credential_configuration_id": id}` の要素を作り、audience を `client_credentials` と同じ規則（候補と許可はどちらもクライアントの `access_token_audiences`。`resource` がなく許す audience が 1 つならそれを使う）で解決し、それを `resources` に入れた `Grant::from_pre_authorized_code` を保存し、既存の発行処理で enrich（`credential_identifiers`）してトークンを出す。リフレッシュトークンはクライアントが `refresh_token` を許していれば出す。
   - `Replayed { grant_id }`: そのグラントを `RevocationReason::CodeReplay` で失効させ、監査 `pre_authorized_code.replayed`、`invalid_grant`（`Step::Replay`）。
   - `TxCodeMismatch { locked }`: `Step` に新しい変種 `Step::RejectedCommitted { audit: Vec<AuditEvent> }` を足して返す。`exchange` はこの変種では、リクエストの UoW のまま `update`（失敗回数・Locked）と監査（`pre_authorized_code.tx_code_failed`（`failures`、`locked`）と `token.rejected`）を書いてコミットし、`invalid_grant` を返す。既存の `Step::Rejected`（`finish_rejected`）は UoW を巻き戻して監査だけを別の UoW に書くので、失敗回数が残らない。コミットに失敗したら `TokenError::Server`。
   - `TxCodePresence` → `invalid_request`、`Rejected` → `invalid_grant`。
5. 監査 `token.issued` の `grant_type` は URN。

同時実行: `find_for_update` は Postgres で `SELECT … FOR UPDATE`、インメモリでは UoW の排他で守る（既存の認可コードと同じ）。これで N-3・N-4 を満たす。

### 3.4 `CredentialDatasets` との関係

- 発行時の構成 ID の検査は `credential_configuration_ids()` で行う。
- トークン発行時の `credential_identifiers` は既存の enrich（`CredentialDetailsPolicy`）が呼ぶ。`CredentialDatasetRequest` に `grant_type: &GrantType` を足し、pre-authorized か認可コードかを port が区別できるようにする。`NoDataset` は既存どおり `invalid_authorization_details`（400）。

## 4. `issuer_state`

### 4.1 port の追加（公開）

```rust
// crates/application/src/port/credential_datasets.rs
pub trait CredentialDatasets: Send + Sync + 'static {
    // 既存の 2 メソッド …

    /// 認可要求の `issuer_state`（OID4VCI 1.0 §5.1.3）を受け入れるか。既定は拒否。
    /// ログインの前に呼ぶので、資源所有者はまだ分からない。
    fn accept_issuer_state<'a>(
        &'a self,
        request: IssuerStateRequest<'a>,
    ) -> BoxFuture<'a, Result<bool, CredentialDatasetError>> {
        let _ = request;
        Box::pin(async { Ok(false) })
    }
}

#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct IssuerStateRequest<'a> {
    pub client_id: &'a ClientId,
    pub issuer_state: &'a str,
}
impl<'a> IssuerStateRequest<'a> { pub fn new(client_id: &'a ClientId, issuer_state: &'a str) -> Self; }

// CredentialDatasetRequest に足すフィールド（#[non_exhaustive] なので非破壊）
pub issuer_state: Option<&'a str>,
pub grant_type: &'a GrantType,
// とビルダー
pub fn with_issuer_state(self, issuer_state: Option<&'a str>) -> Self;
pub fn with_grant_type(self, grant_type: &'a GrantType) -> Self; // new の既定は AuthorizationCode
```

`AuthorizationDetailEnrichContext` に `issuer_state: Option<&'a str>` と `grant_type: Option<&'a GrantType>` を足し（`Option` なのは利用者が `new` で作る既存のテストを壊さないため）、AS は常に `Some` を入れる。トークン発行ではそのトークン要求の `grant_type`、refresh ではグラントの `GrantOrigin` から求めた元のグラント（`AuthorizationCode`・`PreAuthorizedCode`・`ClientCredentials`・`JwtBearer`・`Extension`）を入れる。`CredentialDetailsPolicy::enrich` は `None` を受け取ったら `GrantType::AuthorizationCode` として写す（AS からは起きない。単体テストで作った文脈の既定）。`with_issuer_state`・`with_grant_type` を足す（構造体は `#[non_exhaustive]` なので非破壊）。`CredentialDetailsPolicy::enrich` はこれを `CredentialDatasetRequest` に写す。

### 4.2 認可要求での処理

- `AuthorizeParams` に `issuer_state: Option<String>` を足す（重複は既存の `duplicated` の規則で `invalid_request`）。空の値は既存の `from_pairs` の規則どおり「なし」として扱う（例外は作らない）。Request Object（`request`）は komainu が扱わないので、そこからは読まない。
- `CredentialDatasets` がない AS では読まずに捨てる（未知のパラメーターと同じ。F-10）。
- ある AS では、クライアントと `redirect_uri` を確かめた後の検証段階で:
  1. `IssuerState::new` が失敗 → `invalid_request`（`error_description` は "invalid issuer_state"）。
  2. `accept_issuer_state` が `Ok(false)` → `invalid_request`（同じ説明）。`Err` → 新しい `AuthorizeErrorCode::ServerError`（`server_error`）で認可要求の `redirect_uri` にリダイレクトし、監査 `authorization.issuer_state_check_failed`（失敗、`error` に原因）を残す。`AuthorizeErrorCode` は `#[non_exhaustive]` ではないので、この変種の追加は破壊的変更。`/par` では 400 にせず、サーバーエラー（500）にする。
  3. 受け入れたら認可要求に `issuer_state` を残す。
- 検証（port の呼び出し）は要求ごとに 1 回だけ行う。
  - 直接の `/authorize`: 上の検証段階で行う。
  - PAR: `/par` の検証段階で行い、受け入れた値を `pushed_authorization_requests.issuer_state` 列に保存する。`request_uri` つきの `/authorize` は、`parameters`（jsonb）から読み直した `issuer_state` を使わず、この列の値をそのまま認可要求に写す（port は呼ばない）。
- 監査 `authorization.requested` という種別はない。`issuer_state` があるときだけ、`authorization.approved` に `issuer_state_present: true` を足す（値は残さない）。
- 同意画面には出さない。

### 4.3 トークン発行での処理

認可コードの引換えで `AuthorizationCode::issuer_state` を `Grant` に写す。トークン発行と refresh の enrich で、グラントの `issuer_state` と `grant_type` を `AuthorizationDetailEnrichContext` に入れる。Introspection とアクセストークンには `issuer_state` を出さない。

## 5. 永続化と掃除

### 5.1 port

```rust
// crates/application/src/port/store.rs
pub trait PreAuthorizedCodeRepository: Send {
    fn insert<'a>(&'a mut self, code: &'a PreAuthorizedCode) -> BoxFuture<'a, Result<(), StoreError>>;
    /// 行ロックを取って読む。
    fn find_for_update<'a>(&'a mut self, id: &'a TokenHash)
        -> BoxFuture<'a, Result<Option<PreAuthorizedCode>, StoreError>>;
    fn update<'a>(&'a mut self, code: &'a PreAuthorizedCode) -> BoxFuture<'a, Result<(), StoreError>>;
}
// UnitOfWork に足す
fn pre_authorized_codes(&mut self) -> &mut dyn PreAuthorizedCodeRepository;
// PurgeCounts に足す
pub pre_authorized_codes: u64,
```

`PurgeRepository` の期限切れの削除に `pre_authorized_codes` を足す（`expires_at` から既存の `ApplicationConfig::purge_grace` を過ぎた行）。あわせて Postgres の掃除（`crates/adapter-postgres/src/purge.rs`）とインメモリの掃除で次を行う。

- `pre_authorized_codes` は `grants` を FK で参照するので、grants の掃除の `NOT EXISTS` に `pre_authorized_codes c WHERE c.grant_id = g.id` を足す（`authorization_codes` と同じ）。コードが残っている間はグラントも残るので、使い回しの検出時に失効させるグラントが消えていることはない。
- 削除済みクライアントの連鎖削除（`delete_of_deleted_clients!`）に `pre_authorized_codes` を足す。順序は `authorization_codes` と同じく grants より前。

### 5.2 マイグレーション `0019_pre_authorized_codes.sql`

```sql
-- OID4VCI: pre-authorized codes, issuer_state, extension grants and client authentication methods.

CREATE TABLE pre_authorized_codes (
    id bytea PRIMARY KEY CHECK (octet_length(id) = 32),
    subject text NOT NULL,
    client_id text REFERENCES clients (id),
    credential_configuration_ids text[] NOT NULL
        CHECK (cardinality(credential_configuration_ids) BETWEEN 1 AND 10),
    tx_code_hash bytea CHECK (tx_code_hash IS NULL OR octet_length(tx_code_hash) = 32),
    tx_code_input_mode text CHECK (tx_code_input_mode IN ('numeric', 'text')),
    tx_code_length smallint CHECK (tx_code_length BETWEEN 4 AND 8),
    tx_code_failures smallint NOT NULL DEFAULT 0 CHECK (tx_code_failures BETWEEN 0 AND 5),
    status text NOT NULL CHECK (status IN ('active', 'redeemed', 'locked')),
    grant_id uuid REFERENCES grants (id),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    CHECK ((tx_code_hash IS NULL) = (tx_code_input_mode IS NULL)
       AND (tx_code_hash IS NULL) = (tx_code_length IS NULL)),
    CHECK ((status = 'redeemed') = (grant_id IS NOT NULL))
);
CREATE INDEX pre_authorized_codes_expires_at_idx ON pre_authorized_codes (expires_at);
CREATE INDEX pre_authorized_codes_grant_id_idx ON pre_authorized_codes (grant_id);
CREATE INDEX pre_authorized_codes_client_id_idx ON pre_authorized_codes (client_id);

ALTER TABLE authorization_requests ADD COLUMN issuer_state text
    CHECK (issuer_state IS NULL OR octet_length(issuer_state) BETWEEN 1 AND 512);
ALTER TABLE pushed_authorization_requests ADD COLUMN issuer_state text
    CHECK (issuer_state IS NULL OR octet_length(issuer_state) BETWEEN 1 AND 512);
ALTER TABLE authorization_codes ADD COLUMN issuer_state text
    CHECK (issuer_state IS NULL OR octet_length(issuer_state) BETWEEN 1 AND 512);
ALTER TABLE grants ADD COLUMN issuer_state text
    CHECK (issuer_state IS NULL OR octet_length(issuer_state) BETWEEN 1 AND 512);

-- Grants: pre-authorized codes and extension grants.
ALTER TABLE grants ADD COLUMN origin_grant_type text
    CHECK (origin_grant_type IS NULL OR octet_length(origin_grant_type) BETWEEN 1 AND 255);
ALTER TABLE grants DROP CONSTRAINT grants_origin_check;
ALTER TABLE grants ADD CONSTRAINT grants_origin_check
    CHECK (origin IN ('authorization_code', 'client_credentials', 'jwt_bearer',
                      'pre_authorized_code', 'extension'));
-- 0001 の表の名前なし CHECK（Postgres の名前は grants_check）を広げる。
-- 列の CHECK grants_origin_code_hash_check（長さ 32）は残す。
ALTER TABLE grants DROP CONSTRAINT grants_check;
ALTER TABLE grants ADD CONSTRAINT grants_origin_code_hash_required_check
    CHECK (origin NOT IN ('authorization_code', 'pre_authorized_code') OR origin_code_hash IS NOT NULL);
ALTER TABLE grants ADD CONSTRAINT grants_origin_grant_type_match_check
    CHECK ((origin = 'extension') = (origin_grant_type IS NOT NULL));

-- Clients: extension authentication methods (any registered name).
ALTER TABLE clients DROP CONSTRAINT clients_auth_method_check;
ALTER TABLE clients ADD CONSTRAINT clients_auth_method_check
    CHECK (octet_length(auth_method) BETWEEN 1 AND 255);
ALTER TABLE clients DROP CONSTRAINT clients_keys_check;
ALTER TABLE clients ADD CONSTRAINT clients_keys_check CHECK (
    NOT (jwks IS NOT NULL AND jwks_uri IS NOT NULL)
    AND (auth_method <> 'private_key_jwt' OR jwks IS NOT NULL OR jwks_uri IS NOT NULL)
    AND (auth_method NOT IN ('client_secret_basic', 'client_secret_post', 'none')
         OR (jwks IS NULL AND jwks_uri IS NULL))
);
```

- 実際の制約の名前は 0018 まで当てた DB で確かめたもの（列に付いた名前なしの CHECK は `<表>_<列>_check`、表に付いたものは `<表>_check`）。マイグレーションのファイルを正とする。
- 制約の名前と `clients` のその他の CHECK（`client_type`・`secret_hash` と `auth_method` の関係を縛るものがあれば）は、実装時に `0001`〜`0018` を確かめて同じ手順（DROP して ADD）で差し替え、§1.1 の「拡張の認証方式のクライアント」の表（confidential、`secret_hash` なし）を満たす形にする。登録済みの拡張の名前かどうかは DB では見ない（application が見る）。
- `GrantOrigin` の読み書き（`crates/adapter-postgres/src/grant.rs`）に `pre_authorized_code`（`origin_code_hash`）と `extension`（`origin_grant_type`）を足す。

テストキット（`crates/testkit/src/store.rs`）に同じインメモリ実装、`crates/testkit/src/conformance/` に適合テスト（挿入・ロック・更新・掃除）を足す。

## 6. komainu-http

- `/token`: フォームの `pre-authorized_code`（ハイフン）と `tx_code` を `TokenRequest` に入れる。拡張グラントのために、フォームのパラメーターから次を除いたすべてを `TokenRequest::extension_parameters: Vec<(String, String)>` に出現順で入れる（`Debug` は名前だけ出す）。§2.2 の `ExtensionGrantRequest::parameters` はこれをそのまま渡す。
  - `grant_type`
  - 内蔵の認証用の `client_id`・`client_secret`・`client_assertion`・`client_assertion_type`
  - 登録された拡張の認証方式の `CredentialNames::parameters`（§2.3）にある名前
- 拡張の認証情報: §2.3 の手順で `ClientAuthentication::Extension` を作る。`/revoke`・`/introspect`・`/par` も同じ関数を通る。
- `/authorize` と `/par`: `issuer_state` を `AuthorizeParams` に入れる。
- AS メタデータ: `pre-authorized_grant_anonymous_access_supported: false` を、`grant_types_supported` に URN があるときだけ出す。`MetadataDocument` に `Option<bool>` のフィールドを足し、`None` なら出さない。
- エラーの写像は既存の `TokenError` のまま（新しい OAuth エラーは足さない）。

## 7. ファサードとサーバー

- `komainu` は `ExtensionGrant`、`ExtensionGrantRequest`、`GrantDecision`、`GrantRejection`、`ExtensionClientAuth`、`CredentialNames`、`PresentedClientCredentials`、`ClientAuthRequest`、`ClientAuthEndpoint`、`ClientAuthRejection`、`PreAuthorizationService`、`PreAuthorizedCodeRequest`、`PreAuthorizedCodeIssued`、`PreAuthorizationError`、`TxCodeSpec`、`TxCodeInputMode`、`IssuerStateRequest`、`ExtensionName` を再エクスポートする（既存の再エクスポートの並びに合わせる）。AS の `komainu::TxCodeInputMode` と vci の `komainu::vci::TxCodeInputMode` は同じ名前で別の型になる。AS と vci は型でつながらない方針（#170）なので意図どおりとし、rustdoc でもう一方への変換は文字列で行うと書く。
- `KomainuBuilder::build` は、`grant_handler`・`client_auth_method` の検査（§2.4）を行い、`credential_datasets` を `Dependencies` に入れ（`credential_datasets_present` は各サービスが `Dependencies` から立てる。§3.2）。
- `komainu-server`: マイグレーションは既存の仕組みで自動で入る。掃除ジョブ（`cleanup.rs`）は `PurgeCounts::pre_authorized_codes` をログに出す。サーバーは `CredentialDatasets` を渡さないので、Pre-Authorized Code グラントも `issuer_state` も有効にならず、サーバーの設定にも項目を足さない。`disabled_grant_types` に URN を書くことは許す（効果はない）。
- `docs/design/keys/README.md`: §2 の「やらないこと」から #151 の行を消し、§4.11 に「拡張は公開 trait で登録する」節を足し、§5 の決定に「#151: 狭い公開 trait で開く」を足し、§6 の #151 の行を「解決」にする。
