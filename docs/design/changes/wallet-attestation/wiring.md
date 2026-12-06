# 組み立てと設定

- 責務: facade の `KomainuBuilder`、サーバー設定 `[wallet_attestation]`、CLI の `client create` から
  `WalletAttestationAuth` と challenge と Status List の確認を使えるようにする。
- 配置: `crates/komainu/src/builder.rs`・`lib.rs`、`crates/server/src/config.rs`・`wiring.rs`・`cli/client.rs`、
  `crates/application/src/admin/checks.rs`、`config/komainu.example.toml`、`crates/komainu/tests/wallet_attestation.rs`、`crates/http/tests/challenge.rs`
- 関連要件: F-10、N-2

## 公開インターフェース

### facade（`crates/komainu/src/builder.rs`）

```rust
impl KomainuBuilder {
    /// Turns on Attestation-Based Client Authentication (`attest_jwt_client_auth` and
    /// `attest_jwt_client_auth_dpop`). [`Self::build`] makes a
    /// `WalletAttestationAuth` with the builder's clock and registers it like
    /// [`Self::client_auth_method`]. With challenges in `config`, `POST /challenge` is served.
    /// With the `reqwest` feature and no [`Self::status_list_fetcher`], status checks use
    /// `ReqwestStatusListFetcher` with its defaults.
    pub fn wallet_attestation(self, config: WalletAttestationConfig) -> Self;
    /// The fetcher for Status List Tokens named by attestations.
    pub fn status_list_fetcher(self, fetcher: Arc<dyn StatusListFetcher>) -> Self;
}
```

`BuildError` に足すもの（`#[non_exhaustive]` の enum に変種を足す。`MissingMetadataDocumentFetcher` と同じ形）:

- `WalletAttestation(WalletAttestationConfigError)`
- `MissingStatusListFetcher`: status の確認が有効で、fetcher がなく `reqwest` feature もない
- `StatusListFetcher(komainu_adapter_reqwest::BuildError)`: 既定の `ReqwestStatusListFetcher::new` の失敗（`reqwest` feature）
- `AttestationChallengeWithoutDpopNonce`: challenge が必須で combined モードが有効なのに、DPoP の nonce が無効
  （combined の要求が鮮度を確かめずに通るため。draft-12 §7.4）

`build` の組み立て（API は [wallet-attestation-auth.md](wallet-attestation-auth.md)）:

- `WalletAttestationAuth::new(config, clock)`（clock は builder のもの）。
- `status_checking_enabled()` なら fetcher を渡す（`status_list_fetcher` か、`reqwest` feature の既定）。
  どちらもなければ `BuildError::MissingStatusListFetcher`。
- challenge が必須、combined モードが有効、DPoP の nonce が無効なら `BuildError::AttestationChallengeWithoutDpopNonce`。
- `challenges()` が `Some` なら `AppState::with_attestation_challenges` に渡す。

### サーバー設定（`crates/server/src/config.rs`）

```toml
# Attestation-Based Client Authentication (OpenID4VC HAIP). Off unless `clients` has entries.
[wallet_attestation]
pop_iat_window_secs = 60
max_attestation_age_secs = 0      # 0: only `exp` limits the attestation
combined_mode = true              # attest_jwt_client_auth_dpop may use DPoP as the PoP
advertise_pop_methods = false     # publish client_attestation_pop_methods_supported
status_check = true               # check the `status` claim; false: attestations with `status` fail (503)
status_max_cache_secs = 300
challenge_secret = ""             # standard base64, 32 bytes or more. Empty: no challenge endpoint
challenge_lifetime_secs = 300
challenge_required = false

[wallet_attestation.clients]
# client_id = path to a PEM file of trust anchors (one or more CERTIFICATE blocks)
"https://wallet.example/product" = "/etc/komainu/wallet-provider-ca.pem"
```

```rust
#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct WalletAttestationSection {
    pub pop_iat_window_secs: u64,
    pub max_attestation_age_secs: u64,
    pub combined_mode: bool,
    pub advertise_pop_methods: bool,
    pub status_check: bool,
    pub status_max_cache_secs: u64,
    pub challenge_secret: Secret<String>,
    pub challenge_lifetime_secs: u64,
    pub challenge_required: bool,
    pub clients: BTreeMap<String, PathBuf>,
}
```

- サーバーの設定からライブラリの設定（`WalletAttestationConfig`）への変換は wiring で行う。サーバーの既定値は
  ライブラリと違う（`status_check` はサーバーでは有効）ので、規則を次に固定する。
  - `pop_iat_window_secs` → `pop_iat_window`
  - `max_attestation_age_secs` が 0 なら `max_attestation_age` を呼ばない。正なら呼ぶ
  - `combined_mode`、`advertise_pop_methods` → 同名のメソッド
  - `status_check = true` なら `status_checking(status_max_cache_secs)`。false なら呼ばない
  - `challenge_secret` が空でなければ `challenges(AttestationChallengeConfig::new(secret, lifetime).required(challenge_required))`
  - `clients` の各項目 → `trust(client_id, anchors)`
- 環境変数は既存の規則（`KOMAINU_WALLET_ATTESTATION__CHALLENGE_SECRET` など）。
- `clients` が空なら機能を使わない（builder に渡さない）。`challenge_required = true` で `challenge_secret` が空なら
  起動を拒む。`challenge_secret` の形式は `dpop.nonce_secret` と同じ（標準 base64、復号して 32 バイト以上）。
- PEM のファイルを起動時に読み、`TrustAnchors::from_pem` にする。読めない・壊れていれば起動を拒む
  （メッセージにパスと client_id を出す）。

### クライアントの client_id を指定した登録

ウォレットは attestation の `sub` を client_id にして事前登録する。いまの `RegisterClient` は UUIDv7 を振るだけ
（`crates/application/src/admin/mod.rs:344`）なので、次を足す。

- `RegisterClient` に `pub client_id: Option<ClientId>` を足す（`None` なら従来どおり UUIDv7）。既にある id なら
  `AdminError::Conflict`（なければ既存の重複のエラーに合わせる）。公開の struct なので CHANGELOG の Changed に書く。
  struct リテラル（約 50 か所。README の T5 の対象）には `client_id: None` を書き足す。`Default` や builder は足さない
  （`name` などに既定値がなく、変更の範囲を広げないため）。
- URL 形式の client_id（`https://...`）も管理者の登録で使える。いまのドメインの不変条件
  `(origin == MetadataDocument) != id.is_metadata_document_url()`（`crates/domain/src/client/client.rs:1362`）を
  「URL の client_id は origin が `MetadataDocument` か `Admin` のときだけ」にゆるめる（`MetadataDocument` は今までどおり
  URL が必須。`Dynamic` は URL 不可のまま）。pg に同じ検査が
  ないことを確かめる。
- metadata document の解決（`crates/application/src/client_metadata/mod.rs:176` の `prepare`）は、URL の
  client_id でも、管理者が登録したクライアント（`metadata_document()` が `None`、origin が管理者）が既にあれば、
  許可リストなどのポリシーの検査より先に `Ok(())` を返す。取得も拒否もしない。
- `ClientId` の規則は変えない。URL 形式はパスが空や `/` でない https に限られるので、`https://wallet.example`
  のようなパスのない `sub` は登録できない（制限として文書に書く）。

### CLI（`crates/server/src/cli/client.rs`）

- `client create` に `--client-id <ID>` を足す（省略時は従来どおり）。
- `--auth-method` は clap の `value_parser = AUTH_METHODS`（20 行目、組み込みの 4 つ）に
  `attest_jwt_client_auth` と `attest_jwt_client_auth_dpop` を足す。値の変換は
  `TokenEndpointAuthMethod::parse_builtin` の代わりに `str::parse` を使う（登録されていない拡張の方式は既存の
  `admin::checks::check_enabled` が拒む）。`client update` の `--auth-method`（406 行目付近）も同じにする。
- この 2 つは `--type confidential` だけ（public なら使い方の誤り）。`--jwks-file`・`--jwks-uri` とは併用できない
  （既存の検査のまま）。登録すると既存どおりクライアントの秘密が作られるが使われない（出力はそのまま）。

`admin::checks::check_enabled` は、拡張の `method()` に加え `additional_methods()` の名前も登録済みとして扱う
（[extension-hooks.md](extension-hooks.md) の方式の照合と同じ）。

## データ

設定とファイルが中心。DB のスキーマは変えない（client_id の列は任意の文字列を既に持てる）。

## 振る舞い

1. `ServerSettings` の読み込みで `[wallet_attestation]` を検証し、`clients` があれば `WalletAttestationConfig` を作る。
2. `wiring` で `builder.wallet_attestation(config)` を呼ぶ。status の確認には facade の既定の
   `ReqwestStatusListFetcher` を使う。`[clients] allow_non_global_metadata_documents_for_testing` のような
   テスト用の設定があれば、同じ考え方で `allow_non_global_for_testing` を設定できるようにはしない（テストは facade で組む）。
3. builder は `build` で `WalletAttestationAuth::new` → status の fetcher を渡す → 拡張として登録 →
   challenge があれば `AppState::with_attestation_challenges`。
4. 他の拡張と同じく `validate_extensions` を通る。

## エラー

| 状況 | 返すもの | 扱い |
|---|---|---|
| 設定の値が範囲外 | 起動時の設定エラー | 起動しない |
| PEM が読めない | 起動時の設定エラー（パスと client_id） | 起動しない |
| `challenge_required` で秘密なし | 起動時の設定エラー | 起動しない |
| CLI で public に attestation の方式 | 終了コード 2 | 使い方の誤り |
| CLI で attestation が無効なサーバーに attestation の方式 | 既存の `AdminError::Invalid` | |

## 設定

上の `[wallet_attestation]` の表のとおり。既定値:

| キー | 既定値 | 範囲 |
|---|---|---|
| `pop_iat_window_secs` | 60 | 1〜600 |
| `max_attestation_age_secs` | 0（無効） | 0 以上 |
| `combined_mode` | true | |
| `advertise_pop_methods` | false | |
| `status_check` | true（ライブラリの既定は無効。変換の規則は上） | |
| `status_max_cache_secs` | 300 | 1〜3600 |
| `challenge_secret` | `""` | |
| `challenge_lifetime_secs` | 300 | 10〜3600 |
| `challenge_required` | false | |
| `clients` | 空 | |

`config/komainu.example.toml` に上の例（コメントアウトした形）を足す。

## 受け入れ条件

- `crates/komainu/tests/wallet_attestation.rs`（facade の builder、メモリの store、`TestCa`）で、`/token`
  （pre-authorized_code か client_credentials）と `/par` に attestation と PoP のヘッダーを付けて成功する。
  challenge を有効にすると `POST /challenge` が使え、`challenge_required` で challenge なしは 400 と
  `OAuth-Client-Attestation-Challenge` ヘッダー。メタデータに README §4.5 のメンバーが出る（F-10、F-9）。
- combined: `/token` に attestation と `DPoP` で成功し、DPoP バインドのトークンが出る。
- `crates/server` の設定のテスト: 既定値、範囲外の拒否、`challenge_required` で秘密なしの拒否、
  PEM が読めないときの拒否、`clients` が空なら無効。
- CLI のテスト: `client create --type confidential --auth-method attest_jwt_client_auth --client-id https://wallet.example/product`
  が通り、その client_id で登録される。public では終了コード 2。`client update --auth-method attest_jwt_client_auth_dpop` が通る。
- application のテスト: `RegisterClient { client_id: Some(..) }` で登録でき、重複は拒否。URL の client_id を管理者が
  登録したクライアントは、metadata document の機能が有効（許可リストに含まれない設定）でも取得・拒否されずに認証できる。
- facade のテスト: `MissingStatusListFetcher`（`reqwest` なしの構成で）、`AttestationChallengeWithoutDpopNonce`。

## 実装メモ

- 既存の `[dpop]` の読み込み（`dpop_policy`）と `[clients]` の metadata document の fetcher の組み立て
  （`crates/server/src/wiring.rs:115`）を手本にする。
- facade の `reqwest` feature がないときは、status の確認を有効にしたら `status_list_fetcher` が必須
  （なければ `MissingStatusListFetcher`）。
