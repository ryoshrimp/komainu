# 認可サーバー側: `openid_credential` と `CredentialDatasets`

[README](README.md) の F-1〜F-6 を実現する。対象は `komainu-application` と `komainu`（ファサード）。

## 1. 方針

- `openid_credential`（OID4VCI §5.1.1）は、埋め込む側が port `CredentialDatasets` を `KomainuBuilder::credential_datasets` で渡したときだけ使える。渡さなければ今までどおり（`[[authorization_details_types]]` に `openid_credential` を書けば普通の型として扱う）。
- 内部では、既存の `AuthorizationDetailsPolicy`（渡されたもの、なければ設定から作る `ConfiguredAuthorizationDetailsPolicy`）を包む `CredentialDetailsPolicy`（crate 内部の型）を作り、`Dependencies::authorization_details` に入れる。`Dependencies` にフィールドは足さない（構造体リテラルで作っている既存のコードを壊さないため）。
- トークンを発行するとき、発行する要素ごとに `AuthorizationDetailsPolicy` の新しい provided method `enrich` を呼ぶ。既定の実装は要素をそのまま返すので、既存の実装は影響を受けない。`CredentialDetailsPolicy` は `openid_credential` の要素に `credential_identifiers` を足し、それ以外は内側のポリシーに任せる。
- グラントと認可コードに保存する要素は認可要求のまま（`credential_identifiers` を含まない）。`credential_identifiers` はトークンを発行するたびに port から受け取る。

## 2. 公開インターフェース

### 2.1 port `CredentialDatasets`（`crates/application/src/port/credential_datasets.rs`）

```rust
/// Decides which datasets a wallet may get for an `openid_credential` element (OID4VCI 1.0
/// section 6.2, `credential_identifiers`).
pub trait CredentialDatasets: Send + Sync + 'static {
    /// The `credential_configuration_id` values the Credential Issuer offers. Called on every
    /// validation, so return a cached list.
    fn credential_configuration_ids(&self) -> Vec<String>;

    /// The `credential_identifiers` for one element of a token about to be issued.
    ///
    /// # Errors
    ///
    /// [`CredentialDatasetError::NoDataset`] when the resource owner has no dataset for the
    /// configuration, [`CredentialDatasetError::Unavailable`] when the lookup failed.
    fn credential_identifiers<'a>(
        &'a self,
        request: CredentialDatasetRequest<'a>,
    ) -> BoxFuture<'a, Result<Vec<String>, CredentialDatasetError>>;
}

#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct CredentialDatasetRequest<'a> {
    /// The resource owner of the grant.
    pub subject: &'a Subject,
    /// The client the token is issued to.
    pub client_id: &'a ClientId,
    /// `credential_configuration_id` of the element.
    pub credential_configuration_id: &'a str,
    /// The whole element as granted (for `claims`).
    pub detail: &'a AuthorizationDetail,
}

impl<'a> CredentialDatasetRequest<'a> {
    /// For unit tests of an implementation.
    pub fn new(subject: &'a Subject, client_id: &'a ClientId,
               credential_configuration_id: &'a str, detail: &'a AuthorizationDetail) -> Self;
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CredentialDatasetError {
    /// The resource owner has no dataset for the configuration.
    #[error("no dataset for the credential configuration")]
    NoDataset,
    /// The lookup failed. `Display` is logged; it must not contain personal data.
    #[error("credential dataset lookup failed: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}
```

- `port/mod.rs` に `mod credential_datasets;` と `pub use credential_datasets::{CredentialDatasets, CredentialDatasetRequest, CredentialDatasetError, CredentialDetailsPolicy};` を足す。`BoxFuture` は `crate::port::BoxFuture`。`Subject`、`ClientId`、`AuthorizationDetail` は `komainu_domain` のもの。
- ファサードの最上位には再エクスポートしない。利用者は既存の `AuthorizationDetailsPolicy` と同じく `komainu::application::port::CredentialDatasets` で使う（rustdoc の例のパスもこれにそろえる）。

### 2.2 `credential_identifiers` の要件

port が返した配列が次のすべてを満たさなければ、500（§3.3）にする。

- 1〜10 個（0 個は `NoDataset` と同じ扱いで 400、§3.3）。
- 各要素が空でなく、64 バイト以下で、制御文字（U+0000..U+001F、U+007F）を含まない。

上限を小さくするのは、識別子が JWT アクセストークンに入るため。`authorization_details` は最大 10 要素（`AuthorizationDetails::MAX_ELEMENTS`）なので、識別子だけで最大およそ 10 × 10 × 67 バイト（JSON で約 6.7 KB、JWT の base64url にすると約 9 KB）が加わる。`komainu-resource-server` の JWT・Introspection の検証器の既定のトークン長の上限は 8192 バイトなので、多くの要素と識別子を使う構成では RS 側の上限を上げる必要がある。このことを `KomainuBuilder::credential_datasets` の rustdoc に書く。
- 重複しない。

### 2.3 `AuthorizationDetailsPolicy::enrich`（`crates/application/src/port/authorization_details.rs`）

```rust
pub trait AuthorizationDetailsPolicy: Send + Sync + 'static {
    // 既存の 4 メソッドは変えない。

    /// Completes an element of a token about to be issued, for example by adding members that
    /// the authorization server decides (OID4VCI `credential_identifiers`). Called once per
    /// element, after narrowing, on every token issuance with `authorization_details`. The
    /// returned element goes to the token response and the access token, not to the grant.
    ///
    /// The default returns the element unchanged.
    ///
    /// # Errors
    ///
    /// [`AuthorizationDetailEnrichError::Rejected`] makes the token request fail with
    /// `invalid_authorization_details`, [`AuthorizationDetailEnrichError::Failed`] with
    /// `server_error`.
    fn enrich<'a>(
        &'a self,
        detail: &'a AuthorizationDetail,
        ctx: AuthorizationDetailEnrichContext<'a>,
    ) -> BoxFuture<'a, Result<AuthorizationDetail, AuthorizationDetailEnrichError>> {
        let _ = ctx;
        Box::pin(async move { Ok(detail.clone()) })
    }
}

#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct AuthorizationDetailEnrichContext<'a> {
    pub client_id: &'a ClientId,
    /// `None` for a grant without a resource owner.
    pub subject: Option<&'a Subject>,
}
impl<'a> AuthorizationDetailEnrichContext<'a> {
    pub fn new(client_id: &'a ClientId, subject: Option<&'a Subject>) -> Self;
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AuthorizationDetailEnrichError {
    /// The element cannot be issued (`invalid_authorization_details`).
    #[error("the authorization details element was rejected")]
    Rejected,
    /// The element could not be completed (`server_error`). `Display` is logged.
    #[error("completing an authorization details element failed: {0}")]
    Failed(#[source] Box<dyn std::error::Error + Send + Sync>),
}
```

- `AuthorizationDetailEnrichContext`、`AuthorizationDetailEnrichError` は `port` から既存の型と並べて再エクスポートする。
- `enrich` が返した要素の `type` が元と違えば、トークン発行は 500（`TokenError::Server`）にする（ポリシーの誤り）。

### 2.4 `KomainuBuilder`（`crates/komainu/src/builder.rs`）

```rust
impl KomainuBuilder {
    /// Enables the `openid_credential` authorization details type (OID4VCI 1.0 section 5.1.1)
    /// and puts `credential_identifiers` from `datasets` into token responses.
    pub fn credential_datasets(mut self, datasets: Arc<dyn CredentialDatasets>) -> Self;
}

pub enum BuildError {
    // 既存のバリアントは変えない。
    /// `credential_datasets` was given, and the authorization details policy (or
    /// `authorization_details_types` in the configuration) also supports the
    /// `openid_credential` type. Holds the type.
    #[error("authorization details type {0} is defined twice")]
    AuthorizationDetailsTypeConflict(String),
}
```

`BuildError` は `#[non_exhaustive]` なので、バリアントの追加は CHANGELOG の `Added` に書く。

## 3. 処理

### 3.1 `CredentialDetailsPolicy`（`crates/application/src/port/credential_datasets.rs`）

ファサードが組み立てるので `pub` にし、`port` から再エクスポートする（rustdoc を付ける）。

`CredentialDetailsPolicy::new(inner: Arc<dyn AuthorizationDetailsPolicy>, datasets: Arc<dyn CredentialDatasets>)`。`openid_credential` を `OPENID_CREDENTIAL` 定数（`"openid_credential"`）で判定する。

| メソッド | `type == openid_credential` | それ以外 |
|---|---|---|
| `supported_types` | 内側の結果の末尾に `openid_credential` を足す | — |
| `validate` | 下の検査 | 内側に任せる |
| `contains` | 下の判定 | 内側に任せる |
| `describe` | `Some(format!("Credential: {id}"))` | 内側に任せる |
| `enrich` | §3.2 | 内側に任せる |

`validate` の検査（どれかに当たれば `AuthorizationDetailRejection`）:

1. `ctx.stage` が `TokenRequest { .. }`（`client_credentials`、`jwt-bearer`）。これらは同意画面を経ずに要素を受け取る経路なので、Credential の発行を許さない。refresh の要求で `authorization_details` を絞り込むときは `validate` は呼ばれない（`narrow` だけ）。
2. `credential_configuration_id` がない、文字列でない、`datasets.credential_configuration_ids()` に含まれない。
3. `credential_identifiers` か `format` のメンバーがある（§5.1.1 ではトークン応答だけのメンバーと、`credential_configuration_id` を使うときの禁止）。
4. `claims` があり、空の配列か、配列でないか、オブジェクトでない要素を含む。

`type`、`locations` などの共通の検査、クライアントに許された型（`client.authorization_details_types()`）と `locations`（`access_token_audiences`）の検査は今までどおり共通の処理で行う。つまり、ウォレットのクライアントは、許された型に `openid_credential` を、`locations` を使うなら `access_token_audiences` に Credential Issuer の識別子を持つよう登録しておく必要がある。このことを `KomainuBuilder::credential_datasets` の rustdoc に書く。

`contains(granted, requested)`: `credential_configuration_id` が等しく、`requested` の `claims` がない（もしくは `granted` の `claims` と JSON として等しい）、`requested` の `locations` が `granted` の `locations` の部分集合のとき `true`。

`narrow` は、トークン要求に `authorization_details` があれば要求された要素を、なければグラントの要素を返す（既存の挙動）。したがって、要求で `claims` を省けば発行する要素にも `claims` がなく、port の `detail` にもその要素が渡る。

### 3.2 `enrich`（`openid_credential`）

1. `ctx.subject` が `None` なら `Rejected`（`validate` で弾くので通常は起きない）。
2. `datasets.credential_identifiers(CredentialDatasetRequest { subject, client_id, credential_configuration_id, detail })` を呼ぶ。
3. `Err(NoDataset)` か空の配列なら `Rejected`。`Err(Unavailable(e))` なら `Failed(e)`。§2.2 に合わない配列なら `Failed`（メッセージは固定の `"invalid credential_identifiers from CredentialDatasets"`、値は入れない）。
4. 要素のオブジェクトを複製し、`credential_identifiers` に文字列の配列を入れ、`AuthorizationDetail::from_object` で作り直して返す（失敗したら `Failed`）。

### 3.3 トークン発行（`crates/application/src/token/mod.rs`）

認可コードの引換え（`narrow` の呼び出し、1030 行付近）と refresh（1338 行付近）の両方で、`narrow` の直後、`resolve_audiences` の前に、共通の関数で発行する要素を作り直す。変数は分ける: `narrow` の結果（作り直す前）と、`enrich_details` の結果（発行用）。`resolve_audiences`（`locations` は変わらないのでどちらでもよいが、発行用を使う）、`issue_tokens` に渡すのは発行用。`Grant::from_authorization_code(.., &code, ..)` はコードの要素を保存し、refresh はグラントを更新しない（どちらも今のまま）。グラントにも認可コードにも `credential_identifiers` は入らない。

```rust
async fn enrich_details(
    details: AuthorizationDetails,
    policy: &dyn AuthorizationDetailsPolicy,
    ctx: AuthorizationDetailEnrichContext<'_>,
) -> Result<AuthorizationDetails, TokenError>;
```

- 要素の順は変えない。要素がなければ何も呼ばない。
- `Rejected` → `TokenError::InvalidAuthorizationDetails(InvalidDetailsReason::Rejected)`（400 `invalid_authorization_details`）。
- `Failed(e)` と `type` の変化 → `TokenError::Server(StoreError::Other(e.to_string()))`（500 `server_error`。既存の HTTP 層がログに出す）。
- コード引換えでは、ここで失敗するとトランザクションをコミットしないので、認可コードは使われていないまま残る（`narrow` の失敗と同じ）。
- 作り直した要素は `issue_tokens` に渡す。グラントは `Grant::from_authorization_code(.., &code, ..)` のままで、コードの要素を保存する。
- `client_credentials`・`jwt-bearer` の経路（`authorization_details` を直接受ける、`new_details` の後）でも同じ関数を呼ぶ。`subject` は、`client_credentials` では `None`、`jwt-bearer` では解決した subject。`openid_credential` は `validate` で弾かれているので、他の型の `enrich` だけが走る。

これにより、トークン応答の `authorization_details`、JWT アクセストークンの `authorization_details` クレーム、保存するアクセストークン（Introspection の応答と `AccessTokenInfo::authorization_details`）に `credential_identifiers` が入る。

### 3.4 同意画面

`describe` が `Credential: <credential_configuration_id>` を返すので、既存の同意画面の処理で出る。

### 3.5 同じプロセスの検証器（`crates/http/src/bearer.rs`）

`TokenServiceVerifier::verify` は `AccessTokenInfo::authorization_details` の各要素の `as_object().clone()` を順に `VerifiedToken::with_authorization_details` に渡す（空なら呼ばなくてよい）。

## 4. `KomainuBuilder::build` の変更

```
inner = self.authorization_details.unwrap_or(ConfiguredAuthorizationDetailsPolicy::new(config の types))
policy = match self.credential_datasets {
    None => inner,
    Some(datasets) => {
        if inner.supported_types() が openid_credential を含む {
            return Err(BuildError::AuthorizationDetailsTypeConflict("openid_credential".to_owned()))
        }
        Arc::new(CredentialDetailsPolicy::new(inner, datasets))
    }
}
```

この後の既存の検査（許された型が `supported_types` にあるか）は `policy` で行う。AS メタデータの `authorization_details_types_supported` は `policy.supported_types()` から作るので `openid_credential` が出る。

## 5. 検査とログ

- port の `Unavailable` と §2.2 の違反は `StoreError::Other` に入れ、既存のトークンエンドポイントの 500 のログに出る。値（識別子、subject）はメッセージに入れない。
- `CredentialDatasets` の結果はキャッシュしない。

## 6. 受け入れ条件

`crates/application` のユニットテスト（`CredentialDetailsPolicy`）:

- `validate`: 正しい要素が通る。§3.1 の 1〜4 のそれぞれで拒否される。
- `contains`: 同じ ID と `claims` なし／等しい `claims` は `true`。違う ID、違う `claims`、`locations` が広がる、は `false`。
- `describe` が `Credential: identity_sd_jwt`。`supported_types` が内側の型と `openid_credential`。
- `enrich`: 識別子が入る。`NoDataset`・空 → `Rejected`。`Unavailable` → `Failed`。101 個、空文字列、256 バイト、制御文字、重複 → `Failed`。`subject: None` → `Rejected`。
- 内側の型の要素は内側の `validate`、`contains`、`describe`、`enrich` に渡る。

`crates/komainu/tests/credential_datasets.rs`（新規。AS の組み立てと HTTP のやりとりは `crates/komainu/tests/resource_server.rs` に合わせ、同じ feature 条件（`crates/komainu/Cargo.toml` に `[[test]] name = "credential_datasets"`、`required-features = ["http", "std"]`）にする。テスト用の `CredentialDatasets` は固定の識別子を返し、呼び出し回数と結果を切り替えられるものにする）:

- F-1: `credential_datasets` を渡した AS で、`openid_credential` を要求し、同意してコードを得て、トークン応答の `authorization_details[0].credential_identifiers` が port の値になる。同意画面の HTML に `Credential: identity_sd_jwt` が出る。AS メタデータの `authorization_details_types_supported` に `openid_credential` がある。
- F-2: 未知の `credential_configuration_id` の認可要求が `invalid_authorization_details`。`client_credentials` で `openid_credential` が `invalid_authorization_details`。
- F-3: JWT アクセストークンのクレームと Introspection の応答に `credential_identifiers` が入る。`TokenServiceVerifier` が返す `VerifiedToken::authorization_details` にも入る。refresh で port がもう一度呼ばれ、2 回目に返した値が入る（グラントに保存した値ではない）。
- F-4: port が `NoDataset` を返すとトークン要求が 400 `invalid_authorization_details` で、同じコードでもう一度引き換えられる（port を直したテスト用の実装で）。`Unavailable` で 500 `server_error`。
- F-6: `credential_datasets` と、`openid_credential` を支える `authorization_details_policy` を両方渡すと `BuildError::AuthorizationDetailsTypeConflict`。
- `credential_datasets` を渡さない既存のテストが変更なしで通る。
