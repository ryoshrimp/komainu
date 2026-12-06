# 設定と配線

- 責務: `[credential_issuer]` を読み、検査し、ライブラリの Credential Issuer の部品（メタデータ、Nonce、Credential Endpoint、
  Deferred、Notification、暗号化、Key Attestation）を組み立てて、AS のルーターに足す。
- 配置: `crates/server/Cargo.toml`、`crates/server/src/config.rs`、`crates/server/src/config/credential_issuer.rs`（新規）、
  `crates/server/src/wiring.rs`、`crates/server/src/serve.rs`、`crates/server/src/lib.rs`、`config/komainu.example.toml`、
  `crates/server/tests/credential_issuer.rs`（新規）、`README.md`、`CHANGELOG.md`
- 関連要件: F-1〜F-3、F-9〜F-12、N-1〜N-5

## 公開インターフェース

### 依存

`crates/server/Cargo.toml` の `komainu` に features `vci`、`mso-mdoc`、`status-list` を足す。`komainu-vci` を直接の依存に足し、
feature `postgres` を有効にする（`PostgresIssuanceStore`、T3 の `PostgresCredentialOfferStore`）。新しい外部クレートは足さない。

### 設定の型（`crates/server/src/config/credential_issuer.rs`）

```rust
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CredentialIssuerSection {
    pub nonce_secret: Secret<String>,
    pub nonce_ttl_secs: u64,               // 既定 300、1..=3600
    pub issuer_state_secret: Secret<String>,
    pub issuer_state_ttl_secs: u64,        // 既定 86400、1..=2592000
    pub batch_size: u32,                   // 0 か 2..=100
    pub deferred: bool,
    pub notification: bool,
    pub offer_ttl_secs: u64,               // 既定 600、1..=86400
    pub key_attestation_trust_anchors: String,
    pub key_attestation_status_check: bool,
    pub display_name: String,
    pub display_locale: String,
    pub response_encryption: Option<EncryptionSection>,
    pub request_encryption: Option<EncryptionSection>,
    pub status_list: Option<StatusListSection>,   // T4
    pub configurations: Vec<ConfigurationSection>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptionSection { pub keys: String, #[serde(default)] pub enc_values: Vec<String>, #[serde(default)] pub required: bool }

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigurationSection {
    pub id: String,
    pub format: String,                    // "dc+sd-jwt" | "mso_mdoc"
    #[serde(default)] pub vct: String,
    #[serde(default)] pub doctype: String,
    #[serde(default)] pub scope: String,
    #[serde(default)] pub proof_signing_algs: Vec<String>,
    #[serde(default)] pub key_attestations: String,   // "" | "optional" | "required"
    #[serde(default)] pub key_storage: Vec<String>,
    #[serde(default)] pub user_authentication: Vec<String>,
    #[serde(default)] pub display_name: String,
    #[serde(default)] pub display_locale: String,
    #[serde(default)] pub claims: Vec<ClaimSection>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimSection { pub path: Vec<String>, #[serde(default)] pub display_name: String, #[serde(default)] pub mandatory: bool }
```

`Config` に `credential_issuer: Option<CredentialIssuerSection>` を足す。`Settings` に検査済みの
`credential_issuer: Option<CredentialIssuerSettings>` を足す（下の「検査」で作る）。

`ClaimSection::path` の要素は文字列だけ（配列の添字や `null` のワイルドカードは扱わない。必要になったら足す）。

### 配線（`crates/server/src/wiring.rs`）

```rust
pub struct Services {
    pub komainu: Komainu,
    pub credential_issuer: Option<CredentialIssuerServices>,   // 新規
}

pub struct CredentialIssuerServices {
    /// メタデータ、Nonce、Credential、Deferred、Notification、オファー（T3）、Status List（T4）の各ルーターをまとめたもの。
    pub router: axum::Router,
    pub issuance_store: Arc<PostgresIssuanceStore>,     // 掃除で使う
    // T3: offers: Arc<PostgresCredentialOfferStore>、T4: status_list: StatusListManager
}
```

`services(...)` の引数に `credential_issuer: Option<CredentialIssuerSettings>` と `pool: PgPool` を足す。
`connect_services`（`crates/server/src/lib.rs`）は `connect(&settings.pg)` で得たプールを `pool.clone()` で
`PgUnitOfWorkFactory::new` と `services` の両方に渡す。

`connect_services` は現在 `credential_keys` を `CredentialKey` コマンドのときだけ渡し、`serve` では `None` にしている。
`[credential_issuer]` があるときは、`serve` と `credential-*` の CLI でも `settings.credential_keys.load()` を渡すように変える
（これがないと `komainu.credential_keys()` が `None` になり、署名者を作れない。そのときは起動時の内部エラーにする）。

`serve.rs` は `services.komainu.router()` に `credential_issuer.router` を `merge` する。経路が重なれば起動時に panic するので
（axum の仕様）、重ならないことをテストで確かめる。

## 振る舞い

### 検査（`Settings::from_config`、すべて `ConfigError`、終了コード 2）

- `signing.encryption_key` がない（`key_sealer` がない）→ エラー（「[credential_issuer] requires signing.encryption_key」。
  発行鍵は DB に封印して保存するため。facade の `BuildError::MissingKeySealer` に先回りする）
- `configurations` が空 → エラー（`[credential_issuer]` を書くなら構成が要る）
- 構成 ID の重複、空の ID → エラー
- `format` が `dc+sd-jwt` なら `vct` が必須・`doctype` は空、`mso_mdoc` なら `doctype` が必須・`vct` は空。それ以外の形式 → エラー
- `dc+sd-jwt` の構成があるのに `[credential_keys] sd_jwt_vc_trust_anchors` が空、`mso_mdoc` で `mdoc_trust_anchors` が空 → エラー
  （発行鍵は CLI `credential-key` で作る。鍵がまだないことは起動時には検査しない。発行時に 503 になる）
- `scope` が空でなく `[[scopes]]` にない → エラー（同じ `scope` を複数の構成で使うのは許す）
- `key_attestations` が `"optional"`／`"required"` なのに `key_attestation_trust_anchors` が空 → エラー。
  `key_storage`／`user_authentication` は `"required"` のときだけ使え、それ以外で値があればエラー
- `key_attestations` が空でない構成で `proof_signing_algs` が空 → エラー
- `batch_size` が 1 または 100 超 → エラー
- `nonce_secret`、`issuer_state_secret` は空か、標準 base64 で 32 バイト以上 → それ以外はエラー。空のときは起動ごとに乱数を作り、
  警告ログを出す（複数台では共有されない）
- 暗号化の `keys` は JWK Set のファイル。`d` を持つ P-256 の EC 鍵で、`alg` が `ECDH-ES` の鍵が 1 つ以上要る。`kid` が必須で一意
- `enc_values` が空なら `["A128GCM", "A256GCM"]`
- PEM（`key_attestation_trust_anchors`）は既存の `[wallet_attestation]` と同じ読み込み（不正なら起動時エラー）
- 構成の `scope` に `openid` は使えない

### 組み立て（`services`）

1. メタデータ: `CredentialIssuerMetadata::builder(public_base_url)`。`authorization_server` は出さない。
   - 構成ごとに `CredentialConfiguration::sd_jwt_vc(vct)` か `::mso_mdoc(doctype)`。`scope`、`credential_signing_algs`
     （`dc+sd-jwt` は `[CredentialSigningAlg::jose("ES256")]`、`mso_mdoc` は `[CredentialSigningAlg::cose(-7)]`。mdoc の構成は
     -7 か -9 がないと `CredentialEndpoint` の build が拒否する）、
     `proof_signing_algs` が空でなければ `key_binding(...)`、`key_attestations(...)`、`display`、`claim(...)`
   - `batch_size`、`deferred` なら `deferred_credential_endpoint`、`notification` なら `notification_endpoint`、
     暗号化、`display_name` があれば `IssuerDisplay`
   - 署名アルゴリズムは ES256（COSE -7）固定（`[credential_keys]` の鍵は P-256）
2. Nonce: `NonceIssuer::new(NonceKey::from_bytes(secret))`、`ttl(nonce_ttl_secs)`
3. 署名: `komainu.credential_keys()` の `CredentialKeyService` から `StoreCredentialSigner::sd_jwt_vc` と `::mdoc`
4. データ源: [credential-data.md](credential-data.md) の `DbCredentialDataSource`（T2 で実装）
5. Credential Endpoint: `CredentialEndpoint::builder(&metadata, nonces, sd_jwt_signer, data_source)`
   - `mdoc_signer`（`mso_mdoc` の構成があるとき）
   - `key_attestation_trust`、`key_attestation_status_check` なら `key_attestation_status(StatusListChecker)`
     （fetcher は `[wallet_attestation]` と同じ `ReqwestStatusListFetcher`）
   - `deferred` か `notification` なら `issuance_store(PostgresIssuanceStore)`
   - `notification` なら `notification_handler(LoggingNotificationHandler)`
   - T4: `status_list(manager)`
6. Bearer: `BearerLayer::new(BearerConfig::new(format!("{base}/credential")).with_dpop(dpop)`、`TokenServiceVerifier`）。
   `dpop` は `DpopMode::Required`（DPoP 必須。HAIP に合わせ、設定では変えない）、`iat_leeway` は `[dpop] iat_leeway_secs`、
   `[dpop] nonce_secret` があれば下の「リソースサーバーの DPoP nonce」で `with_nonces(komainu.dpop_nonces())` を付ける

### リソースサーバーの DPoP nonce（ライブラリの追加）

`/credential` などでも、トークンエンドポイントと同じ秘密で作った DPoP nonce（RFC 9449 9 章）を求められるようにする。

- `komainu-resource-server`: `pub trait DpopNonces: Send + Sync { fn issue(&self, now: OffsetDateTime) -> String;
  fn verify(&self, value: &str, now: OffsetDateTime) -> bool; }` と `DpopConfig::with_nonces(Arc<dyn DpopNonces>) -> Self` を足す。
  nonce が設定されていると、DPoP proof に `nonce` がない、または `verify` が偽のとき 401 で
  `WWW-Authenticate: DPoP error="use_dpop_nonce", ...` と `DPoP-Nonce: <issue(now)>` を返す（検証器は呼ばない）。
  成功した応答にも `DPoP-Nonce` を付けない（必要になるまで足さない）。`DpopConfig` はフィールドが非公開の構造体なので、メソッドの追加は非破壊
- `komainu-application`: いまの `issue_nonce`／`verify_nonce`（`crates/application/src/dpop.rs`、`pub(crate)`）を
  `DpopNonceConfig::issue(&self, now) -> String`／`verify(&self, value, now) -> bool` として公開する（形式は変えない。
  トークンエンドポイントで得た nonce を `/credential` でも使える）
- facade `komainu`: `Komainu::dpop_nonces() -> Option<Arc<dyn komainu_resource_server::DpopNonces>>`（`[dpop]` の nonce が
  無効なら `None`）。`DpopNonceConfig` を包むアダプターを facade に置く（resource-server は application に依存しない）
7. `Komainu::builder().credential_datasets(Arc<ServerCredentialDatasets>)`（下）を足す。T3 で `issuer_state` の照合を足す
8. ルーター: `metadata.router()`、`nonces.router(&metadata)`、`endpoint.router(bearer)` を merge。本文の上限は既存の
   `MAX_BODY_BYTES` を超えるので、Credential Issuer のルーターには 256 KiB の上限を別に掛ける（暗号化された要求と batch の proof のため）

### `ServerCredentialDatasets`（`crates/server/src/credential_issuer.rs`）

AS の `CredentialDatasets`（`crates/application/src/port/credential_datasets.rs`）の実装。

- `credential_configuration_ids()`: 設定の構成 ID
- `credential_identifiers(request)`: `vec![request.credential_configuration_id.to_owned()]`（構成 ID をそのまま
  `credential_identifier` にする。ポートの契約は 1〜10 件で、空だと `authorization_details` の要求が拒否される）。
  これで `authorization_details`（type `openid_credential`）による要求も受け付け、トークン応答に `credential_identifiers` が載る。
  Credential Request が `credential_identifier` で来たとき、エンドポイントはトークンの `authorization_details` から構成 ID を引く
  （ライブラリの既存の振る舞い。実装時に確かめ、違えばこの文書を直す）。データ源は常に `credential_configuration_id` で行を引く
- `[[authorization_details_types]]` に `openid_credential` を書くと `BuildError::AuthorizationDetailsTypeConflict` になるので、
  検査で `ConfigError` にする（`[credential_issuer]` があるときは書かない）
- `accept_issuer_state`: T2 では既定（拒否）。T3 で照合する

`credential_datasets` を渡すと Pre-Authorized Code グラントも有効になるが、サーバーは Pre-Authorized Code を発行しないので
（`pre_authorization().issue` を呼ばない）、そのグラントの要求は常に `invalid_grant` になる。メタデータの
`grant_types_supported` に載るかは既存の振る舞いに従う。

### `LoggingNotificationHandler`

`notify` で `event` と `event_description` の有無を `info` で出し、`Ok` を返す（vci の `Notification` 型は `notification_id` を
持たないので出さない）。

### 掃除

`[cleanup]` が有効なら、`serve.rs` で既存の掃除のジョブと同じ間隔の別のループを回し、`PostgresIssuanceStore::delete_expired` を
呼ぶ（T3 で `PostgresCredentialOfferStore` も）。既存のジョブ（`cleanup.rs`）は application の掃除だけを扱うので、vci のストアは
混ぜずに分ける。

### 実装上の補足

- `wiring.rs` には `services` と、`ServerCredentialDatasets` を渡す `services_with_datasets` の 2 つの入口がある。
  `[credential_issuer]` があるときは全コマンドで後者を使う（`client create --authorization-details-types openid_credential` が
  通るように）。重複の解消は後回しにする
- Key Attestation の状態確認（`key_attestation_status_check`）の Status List のキャッシュ時間は 300 秒固定（定数）で、設定にはしない

### 起動時のマイグレーション

`komainu migrate` で、`[credential_issuer]` の有無にかかわらず `PostgresIssuanceStore::migrate` も流す
（テーブルが増えるだけで、N-1 の振る舞いは変わらない）。`serve` はマイグレーションを流さない（既存どおり）。

## エラー

- 起動時の設定の不備: `ConfigError`、終了コード 2
- 鍵がない状態での発行: ライブラリの既定どおり（署名の失敗は 500 か 503。ログに鍵の作り方を出す）

## 設定

`config/komainu.example.toml` に [README の 4.1](README.md#41-設定-credential_issuerコンポーネント-config-wiringmd) の内容を
コメントアウトで足す（英語のコメント）。README.md の機能表の「A library only」を、サーバーで使えるものは書き換える。

## 受け入れ条件

- [ ] `/credential` に Bearer（`Authorization: Bearer`）でアクセスすると 401（DPoP 必須）
- [ ] `[dpop] nonce_secret` があるとき、nonce なしの DPoP proof で `/credential` が 401 `use_dpop_nonce` と `DPoP-Nonce` を返し、
      その nonce（またはトークンエンドポイントが返した nonce）を付けた proof で発行できる
- [ ] `komainu-resource-server` の単体テスト: nonce なし・不正な nonce で 401 `use_dpop_nonce`、正しい nonce で通る、nonce 未設定なら従来どおり
- [ ] `[credential_issuer]` があり `signing.encryption_key` がない設定で、serve が終了コード 2 で止まる
      （`config/komainu.example.toml` のコメントにもこの前提を書く）
- [ ] `[credential_issuer]` がない設定で、`/.well-known/openid-credential-issuer`、`/credential`、`/nonce` が 404（N-1）
- [ ] `[credential_issuer]` があると、メタデータに構成、`nonce_endpoint`、`credential_endpoint` が載り、`credential_issuer` が
      `public_base_url` と同じ
- [ ] 検査の各項目で起動が `ConfigError` になる（構成の重複、形式と vct/doctype、trust anchors の欠落、scope の欠落・重複、
      key_attestations と trust anchors、batch_size、秘密の長さ、暗号化鍵）
- [ ] DPoP に束縛され、`aud` に `{public_base_url}/credential` を含むアクセストークンで、SD-JWT VC を発行できる（pg-tests、統合テスト）。mdoc も同様
- [ ] `deferred = true` で保留の行なら `transaction_id` が返り、`credential-data ready` 後に Deferred Credential Endpoint で取れる
- [ ] `notification = true` で `notification_id` が返り、Notification Endpoint が 204 を返す
- [ ] `response_encryption` で、暗号化を求める要求に JWE で応答する
- [ ] Key Attestation を `required` にした構成で、attestation のない proof が `invalid_proof`
- [ ] `batch_size = 2` で 2 つの proof に 2 つの Credential が返る
- [ ] `authorization_details`（type `openid_credential`）で認可したトークンで、トークン応答に `credential_identifiers` があり、
      その値の `credential_identifier` で発行できる
- [ ] `[[authorization_details_types]]` に `openid_credential` があると `ConfigError`
- [ ] `config/komainu.example.toml` をそのまま読み込めるテスト（既存）が通る

## 実装メモ

- 既存の `config.rs` は大きいので、新しい節は `config/credential_issuer.rs` に分ける（`config.rs` を `config/mod.rs` にせず、
  `#[path]` も使わず、`config.rs` から `mod credential_issuer;` で読む。Rust 2018 の `config.rs` と `config/` の併用）。
- 統合テストは既存の `crates/server/tests/common/mod.rs`（`start_db`、`ServeProcess::spawn`、`free_addr`）を使う。
  proof の JWT は `crates/vci/tests/credential.rs` の `proof_with` と同じ作り方（`SigningKey::generate_es256`、
  `jws::sign` に `SignOptions::new().typ("openid4vci-proof+jwt").embed_jwk()`）で作る。暗号化した応答の確かめ方は
  `crates/vci/tests/encryption.rs` に倣う。アクセストークンはテスト内で認可コードフローを回して得る（`e2e_scenario.rs` の手順を流用）。
- Credential Issuer を使うクライアントは、アクセストークンの `aud` に `{public_base_url}/credential` が要る
  （`BearerLayer` は aud の完全一致を求める）。`client create --access-token-audience {public_base_url}/credential` を必須の設定として
  example と手順書に書く。`authorization_details` を使うなら `--authorization-details-types openid_credential` も要る。
