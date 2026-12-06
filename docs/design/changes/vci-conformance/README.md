# komainu-server の Credential Issuer と OpenID4VCI 適合テスト 設計書

- 状態: レビュー済み
- 最終更新: 2026-12-06
- 関連: Issue #39（トラッキング #35）、[Credential Endpoint](../credential-endpoint/README.md)、[Credential Offer](../credential-offer/README.md)、
  [Credential Issuer Metadata](../credential-issuer-metadata/README.md)、[Wallet Attestation](../wallet-attestation/README.md)、
  [Key Attestation](../key-attestation/README.md)、[Token Status List](../token-status-list/README.md)、
  OpenID4VCI 1.0、OpenID4VC HAIP 1.0、OpenID Foundation conformance suite（`oid4vci-1_0-issuer-haip-test-plan`）

## 1. 概要

いまの komainu-server（バイナリ `komainu`）は認可サーバー（AS）だけを動かし、Credential Issuer の機能
（メタデータ、Nonce Endpoint、Credential Endpoint、Credential Offer など）はライブラリ（`komainu-vci`、
facade の feature `vci`）にしかない。そのため OpenID Foundation の OpenID4VCI 適合テスト（発行者側）を
komainu に向けて走らせられない。

この変更では、設定ファイルの `[credential_issuer]` があるときに komainu-server が Credential Issuer を兼ねるようにし、
HAIP の発行者テストプランを SD-JWT VC と mdoc の両方で走らせる環境（手順書、設定例、CI ジョブ）を用意する。
Issue #39 の残り「OpenID Foundation の OpenID4VCI 適合テストに通す」を進めるための土台である。

## 2. 要件

### 2.1 利用者と目的

- komainu-server の運用者: ライブラリを組み込むコードを書かずに、設定ファイルと CLI だけで SD-JWT VC と mdoc の
  Credential を発行する。
- komainu のメンテナー: OpenID Foundation の適合テスト（HAIP 発行者プラン）をローカルと CI で走らせ、回帰を見つける。

### 2.2 スコープ

**含む**

- komainu-server への Credential Issuer の組み込み（設定 `[credential_issuer]`、ルーター、配線）
- ユーザーごとの Credential のクレームの DB 保存と、それを管理する CLI（`credential-data`）。保留状態による Deferred
- Credential Offer を作る CLI（`credential-offer`）と、Postgres のオファー保存（by reference 用）。`issuer_state` の照合
- 任意機能の設定: Credential Response／Request の暗号化、Key Attestation のトラストアンカーと失効確認、Notification、
  `batch_size`、Deferred、Token Status List
- 適合テストの実行環境（`conformance/vci/`）、英語の手順書（`docs/conformance/oid4vci.md`）、GitHub Actions のジョブ

**含まない**

- Pre-Authorized Code のオファーをサーバーの CLI から作ること（HAIP は authorization_code 固定。ライブラリでは引き続き使える）
- 非 HAIP の発行者プラン（`oid4vci-1_0-issuer-test-plan`、alpha）の CI 実行
- 適合テストに実際に合格させるための既存ライブラリの不具合修正。CI で見つかった失敗は別 Issue で扱う
- OpenID Foundation への認定申請
- Credential 構成の DB 管理（構成は設定ファイルで定義する）
- HAIP 準拠表（#39 の別項目）

### 2.3 機能要件

| ID | 要件 | 優先度 |
|----|------|--------|
| F-1 | `[credential_issuer]` があるとき、AS と同じ origin で Credential Issuer Metadata、Nonce、Credential Endpoint を配信する。ないときは従来どおり AS だけ | 必須 |
| F-2 | Credential 構成を `[[credential_issuer.configurations]]` で定義する（id、format、vct／doctype、scope、署名アルゴリズム、鍵バインディング、Key Attestation、表示、クレーム） | 必須 |
| F-3 | Credential は `[credential_keys]` の DB 鍵で署名する（SD-JWT VC は `sd-jwt-vc` 用途、mdoc は `mdoc` 用途、Status List Token は新しい `status-list` 用途） | 必須 |
| F-4 | クレームは（ユーザー、構成 ID）ごとの JSON として DB に保存し、`komainu credential-data set/show/delete/list/ready` で管理する | 必須 |
| F-5 | データ行が保留状態なら Credential Endpoint は Deferred（`transaction_id`）を返し、`credential-data ready` の後の Deferred Credential Request で発行する | 必須 |
| F-6 | `komainu credential-offer create` が authorization_code グラントと `issuer_state` 付きのオファーを作り、by value か by reference の URI を出力する | 必須 |
| F-7 | by reference のオファーは Postgres に保存し、`GET /credential-offer/{id}` で配信する | 必須 |
| F-8 | `issuer_state` は AS が照合し、komainu が発行して期限内のものだけを受け付ける | 必須 |
| F-9 | Credential Response／Request の暗号化を設定で有効にできる | 必須 |
| F-10 | Key Attestation のトラストアンカーと Status List による失効確認を設定できる | 必須 |
| F-11 | Notification Endpoint を設定で有効にでき、受けたイベントをログに出す | 必須 |
| F-12 | `batch_size` を設定できる | 必須 |
| F-13 | Token Status List を設定で有効にでき、発行した Credential に `status` を付け、`/status-lists/{id}` で配信する。`credential-status` CLI で失効させられる | 必須 |
| F-14 | `conformance/vci/` で OIDF の適合テストスイートと komainu を docker compose で立て、HAIP 発行者プランを SD-JWT VC と mdoc、wallet_initiated と issuer_initiated で走らせる | 必須 |
| F-15 | GitHub Actions で F-14 を手動実行（`workflow_dispatch`）と週次の定期実行で走らせる。必須チェックには入れない | 必須 |
| F-16 | 手順書 `docs/conformance/oid4vci.md` に、公開スイート（certification.openid.net）とローカルでの走らせ方を書く | 必須 |

### 2.4 非機能要件

- N-1 互換性: `[credential_issuer]` がない設定では、ルーター、メタデータ、DB の振る舞いを変えない（マイグレーションでテーブルは増える）。
- N-2 秘密の扱い: クレームの JSON、`issuer_state`、オファーの id はログやデバッグ表示に出さない（`<redacted>`）。
  `nonce_secret`、`issuer_state_secret` は既存の `Secret<String>` で持つ。
- N-3 起動時の検査: 設定の不備（構成 id の重複、署名鍵の用途に対応するトラストアンカーの欠落、不正な PEM／JWK、
  `[credential_keys]` の用途がない形式の構成）は起動時に `ConfigError` で止める（終了コード 2）。
- N-4 複数台構成: Nonce と `issuer_state` は共有の秘密から導く（設定で渡す）ので、同じ設定の複数台で使える。
  Deferred、Notification、オファー、Status List は Postgres に置く。
- N-5 依存: 新しい外部クレートを足さない。`komainu` の feature `vci`、`mso-mdoc`、`status-list` と
  `komainu-vci` の feature `postgres` をサーバーで有効にする。
- N-6 CI の適合テストは外部イメージ（OIDF の prebuilt イメージ）のタグを固定し、失敗しても他の必須チェックに影響しない。

### 2.5 前提と制約

- Credential Issuer の識別子は AS の `issuer`（`[server] public_base_url`）と同じにする。`authorization_servers` は出さない
  （同じ識別子の AS が既定。OpenID4VCI 1.0 §12.2.4）。
- OIDF の HAIP 発行者プランは authorization_code グラント、Wallet Attestation によるクライアント認証、DPoP、PAR、
  scope による要求（`authorization_request_type=simple`）を使う。どれも komainu-server に既にある。
- スイートは設定の `credential_configuration_id` と、その構成のメタデータの `scope` でアクセストークンを取る。
  したがって適合テストで使う構成には `scope` が要る。構成の `scope` は `[[scopes]]` にも載せる（載っていなければ起動時のエラー）。
- ログインはスイートの browser 設定（HtmlUnit による自動操作）で、komainu のログイン画面に入力して送信する。
  同意画面はクライアントの `skip_consent` で出さない。
- ライブラリの API（`CredentialEndpoint`、`CredentialOfferEndpoint`、`StatusListManager` など）は既存のものを使う。
  ライブラリに足すのは `komainu-vci` の `PostgresCredentialOfferStore`、`komainu-status-list` の `StatusListSigner::for_token`
  （既定実装つき）、facade の `StoreStatusListSigner`、`CredentialKeyUsage::StatusList`（破壊的変更）、リソースサーバーの
  DPoP nonce（`komainu-resource-server` の `DpopNonces` と `DpopConfig::with_nonces`、application の `DpopNonceConfig::issue`／`verify`
  の公開、facade の `Komainu::dpop_nonces`）だけ。`/credential` は DPoP 必須（`DpopMode::Required`）。

## 3. 全体構成

### 3.1 技術選定

| 対象 | 選定 | 理由 |
|------|------|------|
| Credential Issuer の部品 | 既存の `komainu-vci`（facade 経由） | 実装済みでテストもある |
| 署名 | 既存の `StoreCredentialSigner`、新しい `StoreStatusListSigner` | 鍵の更新と失効を DB の鍵管理に任せる |
| クレームの保存 | `komainu-adapter-postgres` のマイグレーション `0026_credential_data.sql` | サーバーの `migrate` が既に流す |
| オファーの保存 | `komainu-vci` に `PostgresCredentialOfferStore`（feature `postgres`、マイグレーション `0002_credential_offers.sql`） | `PostgresIssuanceStore` と同じ形。ライブラリの利用者も使える |
| `issuer_state` | HMAC-SHA256 の自己完結した値（保存しない） | 複数台で共有でき、照合のための保存と掃除が要らない |
| 適合テスト環境 | OIDF の `docker-compose-prebuilt.yml` 相当（イメージのタグを固定）、Caddy（TLS 終端）、Postgres | 公式イメージが公開されており、ビルドが要らない |
| テストの実行 | OIDF の `scripts/run-test-plan.py`（スイートのリポジトリから固定コミットで取る） | 公式の CI と同じ実行方法 |

### 3.2 主要な流れ

**wallet_initiated（HAIP）**

```mermaid
sequenceDiagram
  participant S as スイート（ウォレット役）
  participant K as komainu-server
  S->>K: GET /.well-known/openid-credential-issuer
  S->>K: GET /.well-known/oauth-authorization-server
  S->>K: POST /par（Wallet Attestation、scope）
  S->>K: GET /authorize → ログイン画面（browser 設定で自動入力）
  K-->>S: callback（code）
  S->>K: POST /token（DPoP、Wallet Attestation）
  S->>K: POST /nonce
  S->>K: POST /credential（DPoP、proof）
  K->>K: credential_data（DB）→ 署名（DB 鍵）→ Status List の割り当て
  K-->>S: Credential
  S->>K: POST /notification
```

**issuer_initiated**

1. 実行スクリプトが `komainu credential-offer create --configuration <id> [--by-reference]` を実行し、オファーの URI を得る。
2. スクリプトがスイートの `credential_offer_endpoint` に、その URI のクエリ（`credential_offer` か `credential_offer_uri`）を渡す。
3. スイートはオファーの `issuer_state` を付けて PAR を送る。AS は `CredentialDatasets::accept_issuer_state` で照合する。
4. 以降は wallet_initiated と同じ。

## 4. コンポーネント間の契約

### 4.1 設定 `[credential_issuer]`（コンポーネント: [config-wiring.md](config-wiring.md)）

```toml
[credential_issuer]
nonce_secret = ""            # 標準 base64、32 バイト以上。空: 起動ごとに生成（1 台のときだけ）
nonce_ttl_secs = 300
issuer_state_secret = ""     # 標準 base64、32 バイト以上。空: 起動ごとに生成
issuer_state_ttl_secs = 86400
batch_size = 0               # 0: batch_credential_issuance を出さない。2 以上: その値
deferred = false             # true: Deferred Credential Endpoint を出す
notification = false         # true: Notification Endpoint を出す
offer_ttl_secs = 600         # by reference のオファーの保存期間
key_attestation_trust_anchors = ""   # PEM のパス。空: Key Attestation を受け付けない
key_attestation_status_check = false
display_name = ""            # IssuerDisplay の name。空: display を出さない
display_locale = ""

[credential_issuer.response_encryption]   # なければ暗号化しない
keys = "path/to/enc-keys.jwks.json"       # 秘密鍵を含む JWK Set（ECDH-ES の P-256）
enc_values = ["A128GCM", "A256GCM"]
required = false

[credential_issuer.request_encryption]    # なければ出さない。鍵は response_encryption と同じ形
keys = "path/to/enc-keys.jwks.json"
enc_values = ["A128GCM"]
required = false

[credential_issuer.status_list]           # なければ Status List を使わない
bits = 1
list_size = 1024
ttl_secs = 300
validity_secs = 86400

[[credential_issuer.configurations]]
id = "eu.europa.ec.eudi.pid.1"
format = "dc+sd-jwt"         # または "mso_mdoc"
vct = "urn:eudi:pid:1"       # dc+sd-jwt のとき必須
doctype = ""                 # mso_mdoc のとき必須
scope = "eu.europa.ec.eudi.pid.1"
proof_signing_algs = ["ES256"]   # 空: 鍵バインディングなし
key_attestations = ""        # "" | "optional" | "required"
key_storage = []             # key_attestations のとき使う ISO 18045 の値
user_authentication = []
display_name = ""
display_locale = ""

[[credential_issuer.configurations.claims]]
path = ["given_name"]        # mdoc は [namespace, element]
display_name = ""
mandatory = false
```

環境変数は既存と同じく `KOMAINU_CREDENTIAL_ISSUER__<KEY>`（配列のテーブルは設定ファイルだけ）。

### 4.2 DB テーブル `credential_data`（コンポーネント: [credential-data.md](credential-data.md)）

| 列 | 型 | 意味 |
|----|----|------|
| `subject` | `TEXT NOT NULL` | ユーザーの subject（`users.id` の文字列と同じ値） |
| `credential_configuration_id` | `TEXT NOT NULL` | 構成 ID |
| `claims` | `JSONB NOT NULL` | クレーム（SD-JWT VC はオブジェクト、mdoc は `{namespace: {element: value}}`） |
| `ready` | `BOOLEAN NOT NULL` | `false`: 保留（Deferred） |
| `updated_at` | `TIMESTAMPTZ NOT NULL` | 最終更新 |

主キーは（`subject`、`credential_configuration_id`）。

### 4.3 `issuer_state` の形式（コンポーネント: [offer.md](offer.md)）

```text
v1.<expires_unix>.<ids_b64url>.<nonce>.<mac>
ids_b64url = base64url(UTF-8 で構成 ID を "," で連結したもの)
nonce      = base64url(16 バイトの乱数)
mac        = base64url(HMAC-SHA256(issuer_state_secret, "v1." + expires_unix + "." + ids_b64url + "." + nonce))
```

- base64url はパディングなし。全体は 512 バイト以下（超えるオファーは CLI がエラーにする）。
- 受け付けるのは、`mac` が一致し、`expires_unix` が現在時刻より後の値だけ。クライアントは問わない
  （HAIP ではオファーを受けるウォレットは事前に分からない）。
- 使い回しは防がない（`issuer_state` は Credential の発行を許可するものではなく、ユーザーのログインが別に要る）。

### 4.4 `komainu-vci` の `PostgresCredentialOfferStore`（コンポーネント: [offer.md](offer.md)）

```rust
#[cfg(all(feature = "postgres", feature = "credential-offer"))]
pub struct PostgresCredentialOfferStore { /* PgPool */ }
impl PostgresCredentialOfferStore {
    pub fn new(pool: sqlx::PgPool) -> Self;
    /// `_komainu_vci_migrations` に 0002_credential_offers を足して流す。
    pub async fn migrate(&self) -> Result<(), sqlx::migrate::MigrateError>;
    pub async fn delete_expired(&self, now: OffsetDateTime) -> Result<u64, CredentialOfferStoreError>;
}
impl CredentialOfferStore for PostgresCredentialOfferStore { /* put / get */ }
```

マイグレーターは `crates/vci/src/migrations.rs` の共通の `pub(crate) fn migrator() -> sqlx::migrate::Migrator`
（表 `_komainu_vci_migrations`、version 1 = issuance、version 2 = credential_offers。version 2 は feature によらず常に含める）。
`PostgresIssuanceStore::migrate` もこれを使うように変え、どちらの `migrate` を呼んでも両方のテーブルができる。

### 4.5 CLI（コンポーネント: [credential-data.md](credential-data.md)、[offer.md](offer.md)、[status-list.md](status-list.md)）

```text
komainu credential-data set --user <username> --configuration <id> [--pending] < claims.json
komainu credential-data show --user <username> --configuration <id>
komainu credential-data list [--user <username>]
komainu credential-data ready --user <username> --configuration <id>
komainu credential-data delete --user <username> --configuration <id>
komainu credential-offer create --configuration <id>... [--by-reference] [--output uri|json]
komainu credential-status list --user <username> [--configuration <id>]
komainu credential-status set --list <list_id> --index <idx> --status valid|invalid|suspended
```

| CLI | 必要な設定（ないと終了コード 2） | 実行時の失敗（終了コード 1） |
|-----|----------------------------------|------------------------------|
| `credential-data *` | `[credential_issuer]`、`--configuration` が設定にある構成 ID | DB の失敗。`--user` のユーザーがいない、`show`／`ready`／`delete` で行がない |
| `credential-offer create` | `[credential_issuer]`、`issuer_state_secret`、構成 ID が設定にある | オファーの保存の失敗 |
| `credential-status *` | `[credential_issuer.status_list]` | DB の失敗、`--user` のユーザーがいない、`set_status` の失敗 |

`[credential_issuer]` の検査は T2 で足す（T1 の時点の `credential-data` は設定を見ない）。

### 4.6 適合テスト環境（コンポーネント: [conformance.md](conformance.md)）

`conformance/vci/run.sh <plan>` が、`<plan>` ごとの OIDF 設定 JSON（`conformance/vci/plans/*.json`）でテストを走らせ、
失敗したモジュールがあれば 0 以外で終わる。`<plan>` は `haip-sdjwt-wallet`、`haip-sdjwt-issuer`、`haip-mdoc-wallet`、
`haip-mdoc-issuer`。

## 5. コンポーネント詳細

| コンポーネント | 文書 | 主な要件 |
|----------------|------|----------|
| 設定と配線 | [config-wiring.md](config-wiring.md) | F-1〜F-3、F-9〜F-12、N-1〜N-5 |
| クレームの保存と Deferred | [credential-data.md](credential-data.md) | F-4、F-5 |
| Credential Offer と `issuer_state` | [offer.md](offer.md) | F-6〜F-8 |
| Token Status List | [status-list.md](status-list.md) | F-13 |
| 適合テストの環境、手順書、CI | [conformance.md](conformance.md) | F-14〜F-16、N-6 |

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
  T2 --> T3
  T2 --> T4
  T3 --> T5
  T4 --> T5
```

### T1. クレームの保存と `credential-data` CLI

- 依存: なし
- 対象: `crates/adapter-postgres/migrations/0026_credential_data.sql`（新規）、`crates/server/Cargo.toml`（`sqlx` を通常の依存へ）、
  `crates/server/src/credential_data.rs`（新規）、`crates/server/src/cli/credential_data.rs`（新規）、`crates/server/src/cli/mod.rs`、
  `crates/server/src/lib.rs`、`crates/server/tests/`（新規テスト）
- 内容: [credential-data.md](credential-data.md) の表、`CredentialDataRepository`、CLI。データ源（`DbCredentialDataSource`）は
  komainu-vci の型を使うので T2 で作る。CLI は `[credential_issuer]` の有無を見ず、T2 で検査を足す
- 完了条件: credential-data.md の受け入れ条件のうち、保存と CLI の項目のテストが通る
- 検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、
  `cargo nextest run --workspace --features pg-tests`

### T2. `[credential_issuer]` の設定と配線

- 依存: T1
- 対象: `crates/server/Cargo.toml`、`crates/server/src/config.rs`、`crates/server/src/config/credential_issuer.rs`（新規）、
  `crates/server/src/wiring.rs`、`crates/server/src/serve.rs`、`crates/server/src/lib.rs`、`crates/server/src/cli/credential_data.rs`、
  `config/komainu.example.toml`、`crates/server/tests/`、`CHANGELOG.md`、`README.md`、`crates/resource-server/src/`（DPoP nonce）、
  `crates/application/src/dpop.rs`、`crates/application/src/config.rs`、`crates/komainu/src/`（`dpop_nonces`）
- 内容: [config-wiring.md](config-wiring.md)（オファーと Status List の節を除く）、credential-data.md の `DbCredentialDataSource` と
  Deferred、`connect_services` で serve にも `CredentialKeyConfig` を渡す変更
- 完了条件: config-wiring.md と credential-data.md の受け入れ条件のテストが通る
- 検証: T1 と同じ

### T3. Credential Offer と `issuer_state`

- 依存: T2
- 対象: `crates/vci/migrations/0002_credential_offers.sql`（新規）、`crates/vci/src/offer/postgres.rs`（新規）、`crates/vci/src/offer/mod.rs`、
  `crates/vci/src/migrations.rs`（新規、共通のマイグレーター）、`crates/vci/src/credential/postgres.rs`、`crates/vci/src/lib.rs`、`crates/vci/Cargo.toml`、`crates/vci/tests/postgres.rs`、
  `crates/server/src/issuer_state.rs`（新規）、`crates/server/src/cli/credential_offer.rs`（新規）、`crates/server/src/wiring.rs`、
  `crates/server/src/serve.rs`（掃除）、`crates/server/tests/`、`CHANGELOG.md`
- 内容: [offer.md](offer.md)
- 完了条件: offer.md の受け入れ条件のテストが通る
- 検証: T1 と同じ

### T4. Token Status List

- 依存: T2
- 対象: `crates/domain/src/credential_key/key.rs`、`crates/adapter-postgres/migrations/0027_credential_key_status_list.sql`、
  `crates/application/src/credential_key/`、`crates/testkit/src/conformance/cases.rs`、`crates/server/src/config.rs`、
  `crates/server/src/cli/credential_key.rs`、`crates/status-list/src/signer.rs`、`crates/status-list/src/token.rs`、`crates/komainu/src/credential_signer.rs`（`StoreStatusListSigner`）、`crates/komainu/src/lib.rs`、`crates/server/src/config/credential_issuer.rs`、
  `crates/server/src/wiring.rs`、`crates/server/src/serve.rs`、`crates/server/src/cli/credential_status.rs`（新規）、`crates/server/src/cli/mod.rs`、
  `crates/server/tests/`、`config/komainu.example.toml`、`CHANGELOG.md`
- 内容: [status-list.md](status-list.md)。`CredentialKeyUsage` の変更は破壊的変更として次のアルファで出す
- 完了条件: status-list.md の受け入れ条件のテストが通る
- 検証: T1 と同じ

### T5. 適合テストの環境、手順書、CI

- 依存: T3、T4
- 対象: `conformance/vci/`（新規一式）、`.github/workflows/conformance-vci.yml`（新規）、`docs/conformance/oid4vci.md`（新規）、
  `docs/design/README.md`（ロードマップの行）、`README.md`、`CHANGELOG.md`、`.gitignore`
- 内容: [conformance.md](conformance.md)。最初の作業として、固定するスイートのコミットで外部の値（プラン名
  `oid4vci-1_0-issuer-haip-test-plan`、バリアントのキーと値、by reference を求めるモジュール、HtmlUnit のタスクの書式、
  `run-test-plan.py` の引数と requirements のファイル名）を確かめ、`versions.env` と conformance.md の表を確定する
- 完了条件: conformance.md の受け入れ条件を満たす。少なくとも `haip-sdjwt-wallet` を手元で走らせ、結果（合格または失敗の一覧）を
  PR に書く。失敗が komainu の不具合なら別 Issue にする
- 検証: T1 と同じに加え、`bash -n conformance/vci/*.sh`、`actionlint .github/workflows/conformance-vci.yml`（あれば）、
  `conformance/vci/run.sh haip-sdjwt-wallet`（Docker が要る）、`cd site && npm ci && npm run build && npm run check:links`

## 7. 未決事項

なし。
