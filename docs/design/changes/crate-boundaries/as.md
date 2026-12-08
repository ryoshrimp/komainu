# AS 側と組み立ての crate、テスト

[README](README.md) のうち、`komainu-application`、`komainu-adapter-reqwest`、facade `komainu`、`komainu-server`、テストを扱う。

## 1. komainu-application の失効確認の port

- 責務: Wallet Attestation の `status` クレームの形を読み、失効確認を port に任せ、結果をクライアント認証の拒否の理由に写す。Status List の取得・検証・キャッシュは持たない
- 配置: `crates/application/src/port/attestation_status.rs`（新規。`port/status_list.rs` は消す）、`crates/application/src/client_attestation/{auth.rs,status.rs}`
- 関連要件: F-6、F-7

### 1.1 公開インターフェース

```rust
// crates/application/src/port/attestation_status.rs
use komainu_jose::x509::TrustAnchors;
use time::OffsetDateTime;

/// Where an attestation's status is listed: `status.status_list.{idx, uri}`
/// (draft-ietf-oauth-status-list). `uri` always starts with `https://`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusListReference {
    idx: u32,
    uri: String,
}

impl StatusListReference {
    /// `None` unless `uri` starts with `https://`.
    pub fn new(idx: u32, uri: impl Into<String>) -> Option<Self>;
    /// Reads `status.status_list.{idx, uri}` of a `status` claim. `None` when malformed.
    pub fn from_claim(status: &serde_json::Value) -> Option<Self>;
    pub fn idx(&self) -> u32;
    pub fn uri(&self) -> &str;
}

/// What the list says about the attestation. (Not `AttestationStatus`: `komainu_vci::AttestationStatus`
/// is a status reference of a key attestation.)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestationStatusOutcome {
    /// Status `VALID` (0).
    Valid,
    /// Any other status.
    NotValid,
}

/// Why no status was found.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AttestationStatusError {
    /// The index is outside the list.
    #[error("status index out of range")]
    IndexOutOfRange,
    /// The list could not be fetched or was rejected. The implementation logs the cause.
    #[error("status list unavailable")]
    Unavailable,
}

/// Checks the status of a Client Attestation. Implemented by
/// `komainu_adapter_reqwest::StatusListAttestationCheck`.
pub trait AttestationStatusCheck: Send + Sync + 'static {
    /// Looks `reference` up in a list signed by a certificate chaining to `anchors`, as of `now`.
    /// `client_id` is the key of any cache (a list is trusted per client).
    fn check<'a>(
        &'a self,
        client_id: &'a str,
        reference: &'a StatusListReference,
        anchors: &'a TrustAnchors,
        now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<AttestationStatusOutcome, AttestationStatusError>>;
}
```

- `StatusListReference::from_claim` と `new` は、今の `komainu_status_list::StatusListRef::from_claim`・`new` と同じ判定にする（`idx` は `u32` に収まる非負の整数、`uri` は文字列で `https://` で始まる）。
- `BoxFuture` は `crate::port::BoxFuture`（application の自前の定義）。
- `port/mod.rs` から `StatusListFetchError`、`StatusListFetcher` の再エクスポートを消し、上の 5 つ（`StatusListReference`、`AttestationStatusOutcome`、`AttestationStatusError`、`AttestationStatusCheck` と `BoxFuture` は既存）を `pub use` する。`lib.rs` は `pub use port::*` なので直さなくてよい。

`WalletAttestationAuth` の変更:

```rust
impl WalletAttestationAuth {
    /// The status check. Without it while status checking is on, an attestation with `status`
    /// fails with `Unavailable { reason: "status_unchecked" }`. Has no effect when status
    /// checking is off.
    #[must_use]
    pub fn with_status_check(self, check: Arc<dyn AttestationStatusCheck>) -> Self;   // with_status_fetcher を置き換える
}

impl WalletAttestationConfig {
    /// How long a Status List may be cached; `None` when status checking is off.
    pub fn status_max_cache(&self) -> Option<std::time::Duration>;   // 新規の読み出し
}
```

`WalletAttestationConfig::status_checking(max_cache)` の doc に、`max_cache` は既定の check（`StatusListAttestationCheck`）を facade の builder が作るときに使われ、`with_status_check`・`KomainuBuilder::attestation_status_check` で自前の check を渡したときは有効・無効の切り替えにだけ使われる、と書き足す。

### 1.2 振る舞い

判定の順序と拒否の理由は今と同じにする（`auth.rs` の Step 8）。

| 状況 | 結果 |
|---|---|
| `status` クレームがない | 確認しない |
| `StatusListReference::from_claim` が `None` | `Invalid { reason: "attestation_status" }` |
| status checking が無効、check が未設定、またはそのクライアントの trust anchors がない | `Unavailable { reason: "status_unchecked" }` |
| `Ok(AttestationStatusOutcome::Valid)` | 通す |
| `Ok(AttestationStatusOutcome::NotValid)` | `Invalid { reason: "attestation_revoked" }` |
| `Err(IndexOutOfRange)` | `Invalid { reason: "attestation_status" }` |
| `Err(Unavailable)` | `Unavailable { reason: "status_list_unavailable" }` |

`now` には `WalletAttestationAuth` の `clock.now()` を渡す。`client_attestation/status.rs` は、`StatusListReference` の読み取りを除いて中身がなくなるので消してよい（`auth.rs` に寄せる）。

### 1.3 受け入れ条件

- F-6、F-7（README §2.3）。
- `crates/application/tests/wallet_attestation.rs` は、テスト用の `AttestationStatusCheck`（固定の結果を返す）で上の表の 7 行をそれぞれ確かめる。
- 今の application のテストが `StatusListFetcher` の偽物と本物の Status List Token で確かめているケース（取得の失敗、トークンの拒否、範囲外の index、有効・失効）は、`crates/adapter-reqwest/tests/attestation_status.rs`（新規）に移し、`StatusListAttestationCheck` に偽の `StatusListFetcher` を渡して確かめる。adapter-reqwest の dev-dependency に、移すテストが使うもの（`komainu-jose` の `test-util`、`tokio` の `macros`・`rt-multi-thread`、`p256` など）を足す。
- `crates/komainu/tests/wallet_attestation.rs` の `the_given_status_list_fetcher_is_used`（`CountingFetcher: StatusListFetcher` を渡して回数を数える）は、偽物を `AttestationStatusCheck` の実装（呼ばれた回数を数え、固定の結果を返す）に書き直し、`attestation_status_check` に渡す。テスト名は `the_given_attestation_status_check_is_used` に替える。CI のこのテストは `reqwest` なしで走るので `StatusListAttestationCheck` は使わない。required-features と CI の `--features http,std,test-util --test wallet_attestation` は今のまま。

## 2. komainu-adapter-reqwest

- 責務: 今の SSRF を防ぐ取得器に、Wallet Attestation の失効確認の実装を足す
- 配置: `crates/adapter-reqwest/src/status_list.rs`
- 関連要件: F-6、F-7

```rust
/// `AttestationStatusCheck` over `komainu_status_list::StatusListChecker`.
pub struct StatusListAttestationCheck { /* checker: komainu_status_list::StatusListChecker */ }

impl StatusListAttestationCheck {
    /// Keeps a list for at most `max_cache` (less if the token says so).
    pub fn new(fetcher: Arc<dyn komainu_status_list::StatusListFetcher>, max_cache: Duration) -> Self;
}

impl komainu_application::AttestationStatusCheck for StatusListAttestationCheck { /* ... */ }
impl std::fmt::Debug for StatusListAttestationCheck { /* 今の application の StatusListChecker と同じく cached の件数だけ */ }
```

- `Cargo.toml` に `komainu-status-list.workspace = true`、`komainu-jose.workspace = true`、`time.workspace = true` を足す（`AttestationStatusCheck::check` の引数の `TrustAnchors` と `OffsetDateTime` に要る。application はこの 2 つを再エクスポートしていない）。
- `ReqwestStatusListFetcher` は `komainu_status_list::StatusListFetcher` を直接実装する（今は application の再エクスポート経由で、trait は同じもの）。型と振る舞いは変えない。
- `StatusListAttestationCheck::check` は `StatusListRef::new(reference.idx(), reference.uri())` で `komainu_status_list::StatusListRef` を作る（`StatusListReference` は https を確かめ済みなので `None` にならない。`None` なら `Unavailable` を返す）。
- 写し方: `Ok(Status::VALID)` → `AttestationStatusOutcome::Valid`、`Ok(_)` → `NotValid`、`Err(CheckError::IndexOutOfRange)` → `IndexOutOfRange`、それ以外の `Err` → `Unavailable`。
- ログは今の application の `status.rs` と同じ（`CheckError::Token(why)` は `tracing::warn!(uri, why, "status list token rejected")`、`CheckError::Fetch(e)` は `tracing::warn!(uri, error = %e, "status list fetch failed")`、それ以外は `tracing::warn!(uri, %error, "status list check failed")`）。`IndexOutOfRange` はログを出さない。
- `lib.rs` で `StatusListAttestationCheck` を再エクスポートする。

## 3. facade komainu

- 責務: 各 crate の再エクスポートと、部品をつなぐ組み立て（`KomainuBuilder`、AS の鍵を VC の署名に使う `StoreCredentialSigner` など）
- 配置: `crates/komainu/`
- 関連要件: F-7、F-9、F-10

### 3.1 feature（T7 の後）

```toml
[features]
default = ["http", "postgres", "std", "reqwest"]
http = ["dep:komainu-http", "dep:axum", "dep:komainu-resource-server", "komainu-resource-server/dpop"]
postgres = ["dep:komainu-adapter-postgres", "dep:komainu-vc-postgres"]
std = ["dep:komainu-adapter-std"]
reqwest = ["dep:komainu-adapter-reqwest"]
vci = [
    "dep:komainu-vci",
    "komainu-vci/qr",
    "dep:komainu-vc-http",
    "dep:komainu-sd-jwt",
    "dep:komainu-resource-server",
    "komainu-vc-postgres?/vci",
]
mdoc = ["vci", "komainu-vci/mdoc", "dep:komainu-mdoc", "dep:komainu-cose"]
status-list = [
    "vci",
    "komainu-vci/status-list",
    "komainu-vc-http/status-list",
    "dep:komainu-status-list",
    "komainu-vc-postgres?/status-list",
]
# `komainu::jose::x509::test_util` (a throwaway CA) for tests and examples.
test-util = ["komainu-jose/test-util"]
```

- `postgres` は `vci` がなくても `komainu-vc-postgres`（feature なしでは型を持たない）を引く。cargo の feature は「両方が有効なとき」を書けないためで、`sqlx` は `komainu-adapter-postgres` がすでに引いているので依存は増えない。
- `[[example]]` と `[[test]]` の `required-features` の `mso-mdoc` を `mdoc` に替える（T6）。

### 3.2 再エクスポート（T7 の後）

```rust
pub use komainu_application as application;
pub use komainu_domain as domain;
pub use komainu_jose as jose;
#[cfg(feature = "std")]       pub use komainu_adapter_std as adapter_std;
#[cfg(feature = "postgres")]  pub use komainu_adapter_postgres as adapter_postgres;
#[cfg(feature = "reqwest")]   pub use komainu_adapter_reqwest as adapter_reqwest;
#[cfg(feature = "http")]      pub use komainu_http as http;
#[cfg(any(feature = "http", feature = "vci"))] pub use komainu_resource_server as resource_server;
#[cfg(feature = "vci")]       pub use komainu_vci as vci;
#[cfg(feature = "vci")]       pub use komainu_vc_http as vc_http;
#[cfg(feature = "vci")]       pub use komainu_sd_jwt as sd_jwt;
#[cfg(all(feature = "postgres", feature = "vci"))] pub use komainu_vc_postgres as vc_postgres;
#[cfg(feature = "mdoc")]      pub use komainu_mdoc as mdoc;
#[cfg(feature = "mdoc")]      pub use komainu_cose as cose;
#[cfg(feature = "status-list")] pub use komainu_status_list as status_list;
```

各行に `#[cfg_attr(docsrs, doc(cfg(...)))]` を付ける（`komainu-vci` と同じ書き方）。crate docs の feature の表（`src/lib.rs` の先頭）を §3.1 に合わせる。

### 3.3 builder の失効確認（T2）

```rust
impl KomainuBuilder {
    /// The status check of Wallet Attestations. Without it, and with the `reqwest` feature,
    /// `build` uses `StatusListAttestationCheck` over `ReqwestStatusListFetcher` with its
    /// default configuration and the `status_max_cache` of the configuration.
    pub fn attestation_status_check(self, check: Arc<dyn AttestationStatusCheck>) -> Self;   // status_list_fetcher を置き換える
}

#[non_exhaustive]
pub enum BuildError {
    // MissingStatusListFetcher を改名
    /// Status checking of Wallet Attestations is on, the `reqwest` feature is off and
    /// [`KomainuBuilder::attestation_status_check`] was not called.
    #[error("status checking of Wallet Attestations is on but there is no status check: \
             enable the `reqwest` feature or call KomainuBuilder::attestation_status_check")]
    MissingAttestationStatusCheck,
    // StatusListFetcher(#[source] komainu_adapter_reqwest::BuildError) を改名
    /// The default fetcher could not be built.
    #[error("the default status list fetcher could not be built")]
    AttestationStatusCheck(#[source] komainu_adapter_reqwest::BuildError),
    // ほかは今のまま
}
```

- `build` は、status checking が有効なとき（`WalletAttestationAuth::status_checking_enabled`）、渡された check か、`reqwest` が有効なら既定の check を `with_status_check` に渡す。どちらもなければ `MissingAttestationStatusCheck`。
- facade の直下の再エクスポートから `StatusListFetchError`、`StatusListFetcher` を消し、`AttestationStatusOutcome`、`AttestationStatusCheck`、`AttestationStatusError`、`StatusListReference` を足す。

### 3.4 受け入れ条件

- F-9（README §2.3）。`crates/komainu/tests/facade_paths.rs` が §3.2 のすべてのパスを `use` する。
- `cargo check -p komainu --no-default-features` と、`--no-default-features --features vci`、`--features vci,mdoc,status-list` が通る（CI の段は README §4.8 の T7 の行で足す）。
- `--no-default-features --features vci` で、`komainu::resource_server::BearerLayer` を組み立てて `komainu::vc_http::credential_router` に渡せる。`crates/komainu/tests/vci_minimal.rs`（新規、`required-features = ["vci"]`）に、それをコンパイルして router を作るだけのテストを置き、CI で `cargo test -p komainu --no-default-features --features vci --test vci_minimal` を走らせる（README §4.8 の T7）。

## 4. komainu-server

- 配置: `crates/server/`
- 関連要件: F-11、F-12、F-13

### 4.1 モジュールの分割

`config.rs`（2,303 行。後半の約 1,150 行がテスト）を、セクションごとのファイルに分ける。各ファイルは自分の型・検証・変換と、そのテストを持つ。

| ファイル | 持つもの（今の `config.rs` の項目） |
|---|---|
| `config/mod.rs` | `DEFAULTS`、`DEFAULT_FILE`、`ConfigError`、`invalid`、`Config`、`ServerConfig`、`OpsConfig`、`DatabaseConfig`、`SessionConfig`、`CleanupConfig`、`LogConfig`、`LogFormat`、`load`、`validate_log_filter`、`validate`、各モジュールの `pub use` |
| `config/oauth.rs` | `OauthConfig`、`SigningSection`、`CredentialKeysSection`、`DpopSection`、`WalletAttestationSection`、`access_token_parts`、`detail_types`、`validate_extension_points`、`dpop_policy`、`wallet_attestation_config`、`validate_signing`、期間の上限の定数 |
| `config/clients.rs` | `ClientsConfig`、`RegistrationConfig`、`ClientMetadataDocumentConfig`、`RegistrationParts`、`registration_parts`、`ClientMetadataDocumentParts`、`client_metadata_document_parts`、`parse_registration_mode`、`validate_registration`、関連の定数 |
| `config/metadata.rs` | `MetadataSection`、`ScopeConfig`、`AuthorizationDetailsTypeConfig`、`metadata_config` |
| `config/credential_issuer.rs` | 今のまま |

- `validate` の中でセクションごとの検査をしている部分は、各モジュールの `pub(super) fn validate_<section>(...)` に移し、`validate` から順に呼ぶ。検査の順序（どのエラーが先に出るか）は変えない。
- `komainu_server::config::*` の公開項目は `config/mod.rs` の `pub use` で今と同じパスに残す。
- テストは本体と別のファイルに置く。`config/tests/mod.rs`（`#[cfg(test)] mod tests;` で `config/mod.rs` から読む）に共通の補助（`Jail` で設定ファイルを書いて `load` と `validate` を通す関数など、今のテストの補助）を置き、テストは**検査の対象のセクション**ごとに `config/tests/{general,oauth,clients,metadata,credential_issuer}.rs` に分ける。`load` から始めるテストも、確かめているセクションのファイルに入れる。`general.rs` は `server`・`ops`・`database`・`session`・`cleanup`・`log` と、セクションをまたぐ検査（`server.listen` と `ops.listen` が同じなど）を受け持つ。
- テストが使う非公開の項目（`access_token_parts`、`MAX_DURATION_SECS`・`MAX_DURATION_DAYS`、`config/credential_issuer.rs` の `decryption_keys` など）は、移した先のファイルで `pub(in crate::config)` にする（`config::tests::*` から見えるように）。`pub(crate)` 以上には広げない。
- `config/credential_issuer.rs` の今の `#[cfg(test)]`（715 行目から）も `config/tests/credential_issuer.rs` に移す。こうすると本体のファイルも各テストのファイルも 1,000 行に収まる（目安: 最大は `config/credential_issuer.rs` の約 780 行）。

Credential Issuer の組み込みを 1 つのモジュールにまとめる。

| 今 | 変更後 |
|---|---|
| `src/credential_issuer.rs` | `src/credential_issuer/mod.rs` |
| `src/credential_data.rs` | `src/credential_issuer/data.rs` |
| `src/issuer_state.rs` | `src/credential_issuer/issuer_state.rs` |

いずれも `pub(crate)` のままで、公開 API は変わらない。`src/cli/credential_*.rs` は CLI のモジュールなので動かさない。

### 4.2 ソケットの引き継ぎ

- `Cargo.toml` に `listenfd = "1"` を足す（ワークスペースの依存に足して `workspace = true` で使う）。
- `serve.rs` の `bind(listen)`・`bind(ops_listen)` の前に、`ListenFd::from_env()` で引き継いだソケットを探す。

| 環境 | 振る舞い |
|---|---|
| `LISTEN_FDS` がない、または `LISTEN_PID` があって自分の PID でない | 今までどおり `server.listen`・`ops.listen` に bind する（systemd の取り決めどおり、他のプロセス宛てのソケットは使わない） |
| `LISTEN_FDS=2`（`LISTEN_PID` がないか自分の PID） | fd 3 を main、fd 4 を ops の listener にする。bind しない。`server.listen`・`ops.listen` の値は検査だけされて使われない |
| `LISTEN_FDS` が 2 以外、または fd が TCP の listener でない | 起動に失敗し、終了コード 1。ログに `inherited sockets: expected 2 TCP listeners (main, ops)` |
| Unix 以外 | `LISTEN_FDS` を見ない |

- 引き継いだ `std::net::TcpListener` は `set_nonblocking(true)` の後に `tokio::net::TcpListener::from_std` で包む。
- 既存の起動ログ `komainu started`（`listen`・`ops_listen` のフィールド）の値を、実際に待ち受けている `local_addr` にし、フィールド `inherited`（`true`・`false`）を足す。新しいログ行は足さない（README §2.2 の例外）。
- `listenfd` が `LISTEN_PID` を照合する条件（ないときに受け入れるか）は、実装の前に `listenfd` 1.x のソースで確かめ、上の表と違えば表に合わせて自前で `LISTEN_PID` を確かめる。
- `docs/getting-started.md` の `## 4. Run` に、systemd のソケット起動（`ListenStream` を main・ops の順に 2 つ）で使えることを一段落で書く。

### 4.3 受け入れ条件

- F-11、F-12（README §2.3）。
- `crates/server/tests/serve.rs` に、`LISTEN_FDS=1` で起動すると終了コード 1 で終わるテストを置く。

## 5. テスト

### 5.1 server のテストのポート

- `crates/server/tests/common/mod.rs` の `free_addr` を消し、次に置き換える。

```rust
/// Two listeners bound to free local ports, kept open until they are handed to the server.
pub struct Listeners {
    pub main: std::net::TcpListener,
    pub ops: std::net::TcpListener,
}

impl Listeners {
    pub fn bind() -> Self;                       // 127.0.0.1:0 に 2 つ bind する
    pub fn main_addr(&self) -> SocketAddr;
    pub fn ops_addr(&self) -> SocketAddr;
}
```

- `write_config(db_url, listen, ops)` は `Listeners` のアドレスで設定を書く（引数の型は今のまま `SocketAddr`）。
- `ServeProcess::spawn(config, listeners: Listeners)` は `command-fds` 0.3（dev-dependency）の `CommandFdExt::fd_mappings` で main を fd 3、ops を fd 4 に渡し、`LISTEN_FDS=2` を設定する（`env_clear` の後に設定する）。親の側のソケットは spawn の後に閉じる。
- `command`・`run`（`assert_cmd` で CLI を走らせるもの）は待ち受けないので変えない。
- `crates/server/tests/e2e_scenario.rs` の自前の `Server::start(config)`（ログを pipe で集めるもの）も、`Listeners` を受け取り、同じく `command-fds` で渡す形にする。共通の処理（fd の受け渡しと `LISTEN_FDS` の設定）は `common/mod.rs` の `pub fn hand_over(command: &mut std::process::Command, listeners: Listeners)` にまとめ、`ServeProcess::spawn` と `Server::start` の両方が呼ぶ。
- `crates/server/tests/e2e_cimd.rs` はプロセス内で `TcpListener::bind(listen)` している。`Listeners::bind()` の `main` を `set_nonblocking(true)` の後に `tokio::net::TcpListener::from_std` で包んで使い、設定には `main_addr()` を書く（bind し直さない）。
- 起動しないテスト（設定の検査で終わるもの）で `free_addr()` を設定の値のためだけに使っている箇所は、`Listeners::bind()` のアドレスを使う（衝突しないアドレスであればよい）。

### 5.2 補助関数の共通化

- `crates/application/tests/token.rs` の `public_setup(cfg)` と `crates/application/tests/token_dpop.rs` の `public_flow()` を、`crates/application/tests/common/mod.rs` の 1 つの関数にまとめる。名前は `public_client_flow(cfg: ApplicationConfig) -> (Fixture, String, String)`、`token_dpop.rs` 側は既定の設定を渡す。戻り値の 3 つの意味（Fixture、client_id、認可コード）は今の 2 つの関数と同じであることを確かめてから寄せる。違う場合は、違う部分を引数にする。
- `crates/application/tests/authorization.rs` の `public_setup(skip_consent)` は戻り値の形が違う（`(Fixture, ClientId)`）ので、名前の衝突だけを避ける（`public_client(skip_consent)` に改名する）。
- `crates/http/tests/par.rs` で、`push_and_authorize_with` の中のログインと同意の POST と同じ処理を書いているテストは、その処理を `login_and_consent(h, c, ...)`（`par.rs` の中の補助関数）に切り出して両方から呼ぶ。

### 5.3 受け入れ条件

- F-13、F-14（README §2.3）。
- 各タスクの前後で `cargo nextest list --workspace --features pg-tests | wc -l` が変わらない（テストを消していない）。
