# Key Attestation（OpenID4VCI 付録 D）設計書

- 状態: 実装済み
- 最終更新: 2026-12-06
- 関連: Issue #39（トラッキング #35）、[Credential Endpoint](../credential-endpoint/README.md)、[Nonce Endpoint と jwt proof](../nonce-endpoint-jwt-proof/README.md)、[Credential Issuer Metadata](../credential-issuer-metadata/README.md)、[Wallet Attestation](../wallet-attestation/README.md)（Status List の確認）、[Token Status List](../token-status-list/README.md)、OpenID4VCI 1.0 付録 D・付録 F.1・F.3・§12.2.4、OpenID4VC HAIP 1.0 §4.5.1

## 1. 概要

ウォレットの鍵ストレージ（Wallet Provider など）が署名した Key Attestation を、Credential Endpoint が
受け取って検証できるようにする（OpenID4VCI 1.0 付録 D、HAIP 1.0 §4.5.1）。受け取り方は 2 つある。
jwt proof のヘッダー `key_attestation`（付録 F.1）と、proof type `attestation`（付録 F.3）。
Credential の構成ごとに「必須」か「任意」を選べ、必須では `key_attestations_required` をメタデータに出す。
attestation の署名者は x5c と発行者全体のトラストアンカーで検証し、`status` があれば
Token Status List で失効を確かめる。attestation が証明する鍵（`attested_keys`）ごとに Credential を発行する。
目的は、HAIP 準拠のウォレットが求める Key Attestation を受け付ける発行側を作ること。

## 2. 要件

### 2.1 利用者と目的

- komainu-vci で Credential Issuer を作るライブラリ利用者: 構成ごとに Key Attestation を必須または任意にし、
  信頼する鍵ストレージの CA を渡すだけで、検証済みの attestation の中身（`key_storage` など）を
  `CredentialDataSource` で使いたい。
- ウォレット開発者: HAIP / OpenID4VCI 付録 D どおりに `key_attestation` ヘッダーまたは `attestation`
  proof type を送れば、attestation の鍵ごとに Credential を受け取れることを期待する。

### 2.2 スコープ

- やること
  - `CredentialConfiguration` に Key Attestation の要求（任意／必須、必須なら受け付ける `key_storage`・
    `user_authentication` の値）を足し、`proof_types_supported` に `attestation` と
    `key_attestations_required` を出す
  - `ProofVerifier` に Key Attestation（JWT 形式、付録 D.1）の検証と、トラストアンカーの設定を足す
  - jwt proof の `key_attestation` ヘッダー（署名鍵は `jwk` か `kid`）と、proof type `attestation`
  - `VerifiedProof` を「束縛する鍵の並び＋検証済みの Key Attestation」に広げ、`CredentialDataRequest` に渡す
  - `attested_keys` の鍵ごとの発行。全 proof の鍵の合計を `batch_size` で抑える。Deferred でも全部の鍵を保存する
  - Key Attestation の `status` を Status List で確かめる。Wallet Attestation の確認器（取得の port を含む）を
    `komainu-status-list` に移して共用する
  - 文書: 準拠チェックリスト（`docs/security/oid4vci.md` の Gap の行）、CHANGELOG、設計書のロードマップ
- やらないこと
  - JWT 以外の Key Attestation（付録 D.2 以外の形式）、proof type `di_vp`
  - attestation の署名鍵を `kid`（DID など）や `trust_chain` で示す形（HAIP は x5c 必須）
  - jwt proof の `x5c` ヘッダー（attestation の有無によらず）
  - クライアントごとのトラストアンカー（発行者全体で 1 組）
  - `key_storage`・`user_authentication` の値の強さの順序の解釈（完全一致だけ）
  - x509 の失効確認（CRL / OCSP）、CWT 形式の Status List Token
  - サーバー（`komainu-server`）の設定。サーバーには Credential Endpoint がないため
  - `komainu` facade の変更（vci の型は今も facade から再公開されているものをそのまま使う）

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 構成ごとに Key Attestation を任意または必須にできる | 必須の構成のメタデータで `proof_types_supported.jwt` と `.attestation` に `key_attestations_required` がある。任意では `attestation` だけが増え、`key_attestations_required` はない |
| F-2 | 必須の構成では Key Attestation のない proof を拒否する | `key_attestation` のない jwt proof は `invalid_proof` |
| F-3 | proof type `attestation` で Credential を受け取れる | 有効な attestation 1 つで、`attested_keys` の鍵ごとに束縛した Credential が返る |
| F-4 | jwt proof の `key_attestation` ヘッダーを検証し、proof の署名鍵が attestation の鍵であることを確かめる | attestation にない鍵で署名した proof は `invalid_proof`。`kid` ヘッダーの proof が通る |
| F-5 | attestation の署名者を x5c と発行者全体のトラストアンカーで検証する | アンカーに連ならない x5c、x5c のない attestation は `invalid_proof` |
| F-6 | attestation の `typ`・`alg`・`iat`・`exp`・`nonce`・`attested_keys` を確かめる | 各違反が `invalid_proof`（`nonce` の不正は `invalid_nonce`） |
| F-7 | 必須の構成で指定した `key_storage`・`user_authentication` の値を attestation が満たすことを確かめる | 一致する値がない、またはクレームがない attestation は `invalid_proof` |
| F-8 | 全 proof の鍵の合計が `batch_size`（宣言なしは 1）を超えたら拒否し、鍵の重複も拒否する | 2 鍵の attestation を batch なしで送ると `invalid_proof` |
| F-9 | attestation の `status` を Status List で確かめる | VALID 以外は `invalid_proof`、取得・検証の失敗は 503。確認器がないのに `status` があれば `invalid_proof` |
| F-10 | `CredentialDataSource` が検証済みの Key Attestation を読める | `CredentialDataRequest::proofs` から `key_storage` などが読める。Deferred の要求では空 |
| F-11 | Wallet Attestation の Status List の確認がこれまでどおり働く | 既存の Wallet Attestation のテストが通る |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 秘密を出さない | attestation と proof の JWT を `Debug`・ログに出さない。ログの理由は固定の文字列 | `Debug` のテスト |
| N-2 | 負荷の上限 | attestation の長さは 24 KiB（jwt proof へ埋め込み、さらに JWE で暗号化しても要求本文の上限 64 KiB に収まる）、`attested_keys` は 64 個まで、x5c は 10 枚まで | 境界のテスト |
| N-3 | 取得の負荷 | Status List は既存と同じ（URI ごとのキャッシュ、最長は設定、最大 1024 件、SSRF 対策は fetcher の実装） | 既存のテスト |
| N-4 | 互換 | Key Attestation を使わない構成の挙動とメタデータは変わらない。`komainu_application::port::StatusListFetcher` のパスは残る | 既存のテストが通る |

### 2.5 前提と制約

- Rust 2024、ワークスペースの既存クレート。新しいクレートと依存は足さない（`komainu-status-list` は
  既に `komainu-jose`・`serde_json`・`time`・`base64` に依存している）。
- 署名アルゴリズムは ES256 と RS256（`key_binding` が受け付けるもの）。
- Key Attestation の検証には Nonce Endpoint の c_nonce を使う（`ProofVerifier` は必ず `NonceIssuer` を持つ）。
- 0.x の公開 API。`VerifiedProof::key` の意味の変更などの破壊的変更は CHANGELOG に書く。
- DB のマイグレーションはない。

## 3. 全体構成

```mermaid
graph LR
  W[Wallet] -->|POST /credential proofs.jwt / proofs.attestation| E[CredentialEndpoint]
  E --> P[ProofVerifier]
  P --> KA[key_attestation: 検証]
  KA --> J[komainu-jose x5c / x509 / jws]
  E -->|status があれば| C[StatusListChecker]
  C -->|StatusListFetcher| R[adapter-reqwest]
  E -->|CredentialDataRequest.proofs| D[CredentialDataSource]
  WA[WalletAttestationAuth] --> C
```

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| 構成とメタデータ | 任意／必須と受け付ける値、`proof_types_supported` の出力、検査 | `crates/vci/src/configuration.rs`、`crates/vci/src/error.rs` | [configuration.md](configuration.md) |
| proof の検証 | Key Attestation の検証、jwt proof の `key_attestation`、`attestation` proof type、`VerifiedProof` | `crates/vci/src/proof.rs`、`crates/vci/src/key_attestation.rs`（新規） | [proof-verification.md](proof-verification.md) |
| Credential Endpoint | `proofs` の読み取り、鍵の数、status の確認、データソースへの受け渡し、Deferred | `crates/vci/src/credential/` | [endpoint.md](endpoint.md) |
| Status List の確認器 | 取得の port、Status List Token の検証とキャッシュ。Wallet Attestation と共用 | `crates/status-list/src/check.rs`（新規）、`crates/application/src/` | [status-checker.md](status-checker.md) |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| proof の形 | jwt の `key_attestation` と `attestation` proof type の両方 | HAIP §4.5.1 が両方を求める | どちらか一方（もう一方のウォレットとつながらない） |
| 要求の度合い | 構成ごとに任意／必須 | 必須は `key_attestations_required` で表す。任意は既存のウォレットを壊さずに受け付けられる | 必須だけ |
| 信頼の起点 | 発行者全体で 1 組の `TrustAnchors` | 鍵ストレージはウォレット製品とは別の提供者が多い。設定が簡単 | クライアントごと（Wallet Attestation と同じ形。設定が増える） |
| 署名者の示し方 | x5c だけ | HAIP が x5c 必須。既存の `validate_chain` を使える | `kid`・`trust_chain` |
| 発行本数 | 鍵ごとに 1 本。合計が `batch_size` を超えたら拒否 | 付録 F の SHOULD。黙って切るとウォレットはどの鍵に発行されたかを `cnf` から推し量るしかない。batch を宣言しない発行者に複数鍵の attestation が来ると必ず失敗するが、それはウォレット側で 1 鍵の attestation を作り直せる | 先頭の `batch_size` 本だけ束縛、署名鍵だけ |
| 失効 | 組み込みで Status List を取得・確認 | 付録 D の `status` に対応する。Wallet Attestation の確認器を共用できる | フックだけ、確かめない |
| status の信頼の起点 | Key Attestation と同じ `TrustAnchors` | Status List を発行するのは attestation の署名者と同じ提供者（同じ PKI）とみなす。別の CA で運用される場合は検証に失敗して 503 になる。別のアンカーは要望が出たら足す | 確認器に別のアンカーを渡す |
| 確認器の置き場 | `komainu-status-list` | vci も application も既に依存している。vci は application に依存しない | 新しいクレート、vci への複製 |

### 3.2 主要な流れ

**`attestation` proof type**

1. ウォレットは Nonce Endpoint で c_nonce を得て、鍵ストレージに `nonce` 付きの Key Attestation を作らせる。
2. `POST /credential` に `"proofs": {"attestation": ["<JWT>"]}` を付ける。
3. エンドポイントは構成が `attestation` を受け付けるか（任意か必須か）を確かめる。
4. `ProofVerifier::verify_attestation` が attestation を検証する（x5c、アンカー、`typ`、`alg`、時刻、`nonce`、
   `attested_keys`、必須なら `key_storage`・`user_authentication`）。
5. エンドポイントが鍵の合計と重複を確かめ、`status` があれば `StatusListChecker` で確かめる。
6. データソースに `proofs` を渡し、`attested_keys` の鍵ごとに Credential を発行する。

**jwt proof の `key_attestation`**: 2 で `"proofs": {"jwt": ["<proof>"]}` を送り、proof のヘッダーに
`key_attestation` を置く。4 で `ProofVerifier::verify` がまず attestation を検証し（`exp` は必須）、
proof の署名鍵が `attested_keys` のどれかであることを確かめてから、既存の jwt proof の検査をする。
束縛する鍵は `attested_keys` の全部。

## 4. コンポーネント間の契約

### 4.1 構成（`komainu_vci`）

詳細は [configuration.md](configuration.md)。

```rust
impl CredentialConfiguration {
    /// 新規。Key Attestation の要求を設定する（後の呼び出しで置き換え）。`key_binding` が要る。
    pub fn key_attestations(self, requirement: KeyAttestationRequirement) -> Self;
}

#[non_exhaustive]
pub enum KeyAttestationRequirement {
    /// 来たら検証する。メタデータには `attestation` proof type だけを足す。
    Optional,
    /// 必須。メタデータに `key_attestations_required` を出す。
    Required(KeyAttestationsRequired),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyAttestationsRequired { /* key_storage, user_authentication: Option<Vec<String>> */ }
impl KeyAttestationsRequired {
    pub fn new() -> Self;
    pub fn key_storage<I, S>(self, values: I) -> Self where I: IntoIterator<Item = S>, S: Into<String>;
    pub fn user_authentication<I, S>(self, values: I) -> Self where I: IntoIterator<Item = S>, S: Into<String>;
}

// ConfigurationError に足す変種
KeyAttestationWithoutKeyBinding,
InvalidKeyAttestationRequirement,
```

### 4.2 proof の検証（`komainu_vci`）

詳細は [proof-verification.md](proof-verification.md)。

```rust
impl ProofVerifier {
    /// 新規。Key Attestation の署名者のトラストアンカー（後の呼び出しで置き換え）。
    pub fn key_attestation_trust(self, anchors: TrustAnchors) -> Self;
    /// 変更なし（シグネチャ）。`key_attestation` ヘッダーを扱うようになる。
    pub fn verify(&self, credential_configuration_id: &str, proof_jwt: &str,
                  context: &ProofContext<'_>, now: OffsetDateTime) -> Result<VerifiedProof, ProofError>;
    /// 新規。`attestation` proof type の 1 つの JWT を検証する。
    pub fn verify_attestation(&self, credential_configuration_id: &str, attestation_jwt: &str,
                              now: OffsetDateTime) -> Result<VerifiedProof, ProofError>;
}

impl VerifiedProof {
    /// 変更: 署名鍵（jwt proof）、または attestation の最初の鍵（attestation proof type）。
    pub fn key(&self) -> &VerifyingKey;
    /// 新規: Credential を束縛する鍵。Key Attestation があれば `attested_keys` の全部、なければ `[key]`。
    pub fn keys(&self) -> &[VerifyingKey];
    /// 新規: 検証済みの Key Attestation。
    pub fn key_attestation(&self) -> Option<&KeyAttestation>;
    pub fn issued_at(&self) -> OffsetDateTime;   // attestation proof type では attestation の `iat`
    pub fn issuer(&self) -> Option<&str>;        // attestation proof type では常に None
}

/// 検証済みの Key Attestation（付録 D.1）。
#[derive(Clone)]
pub struct KeyAttestation { .. }
impl KeyAttestation {
    pub fn attested_keys(&self) -> &[VerifyingKey];
    pub fn key_storage(&self) -> &[String];          // なければ空
    pub fn user_authentication(&self) -> &[String];  // なければ空
    pub fn certification(&self) -> Option<&str>;
    pub fn issued_at(&self) -> OffsetDateTime;
    pub fn expires_at(&self) -> Option<OffsetDateTime>;
    pub fn status(&self) -> Option<&AttestationStatus>;
    pub fn certificate_chain(&self) -> &CertificateChain;
    pub fn claims(&self) -> &serde_json::Map<String, serde_json::Value>;
}
impl fmt::Debug for KeyAttestation { /* 鍵の数、key_storage、user_authentication、status の有無だけ */ }

/// `status.status_list` の参照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationStatus { .. }
impl AttestationStatus { pub fn idx(&self) -> u32; pub fn uri(&self) -> &str; }
```

`ProofError` の変種は増やさない。理由は `InvalidProof { reason }` の固定文字列で表す（表は proof-verification.md）。

### 4.3 Credential Endpoint（`komainu_vci`）

詳細は [endpoint.md](endpoint.md)。

```rust
impl CredentialEndpointBuilder {
    /// 新規。`ProofVerifier::key_attestation_trust` に渡す。
    pub fn key_attestation_trust(self, anchors: TrustAnchors) -> Self;
    /// 新規（feature `status-list`）。Key Attestation の `status` を確かめる確認器。
    pub fn key_attestation_status(self, checker: Arc<komainu_status_list::StatusListChecker>) -> Self;
}

// CredentialEndpointError に足す変種
KeyAttestationTrustMissing(String),   // Key Attestation を使う構成があるのにアンカーがない。構成の id

// CredentialDataRequest に足すフィールド
pub proofs: &'a [VerifiedProof],      // 検証済みの proof。key binding なしと Deferred では空
impl CredentialDataRequest<'_> { pub fn proofs(self, proofs: &'a [VerifiedProof]) -> Self; }
```

HTTP の応答:

| 条件 | 応答 |
|---|---|
| `proofs` の形の誤り（型が 2 つ以上、空の配列、`attestation` が 1 要素でない、既知でない型） | 400 `invalid_credential_request`（既存どおり） |
| 構成が受け付けない proof type（`attestation` を Key Attestation なしの構成に） | 400 `invalid_credential_request` |
| 必須の構成で Key Attestation のない proof、attestation の検証の失敗、鍵の合計超過、鍵の重複、status が VALID 以外、確認器なしの status | 400 `invalid_proof` |
| attestation の `nonce` が c_nonce として無効 | 400 `invalid_nonce` |
| Status List の取得・検証の失敗 | 503（本文なし、`Cache-Control: no-store`） |

### 4.4 Status List の確認器（`komainu_status_list`）

詳細は [status-checker.md](status-checker.md)。

```rust
pub trait StatusListFetcher: Send + Sync + 'static {   // komainu_application::port から移す
    fn fetch<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Result<String, StatusListFetchError>>;
}
#[non_exhaustive]
pub enum StatusListFetchError { Forbidden, Timeout, Status(u16), TooLarge, Transport(String) }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusListRef { .. }
impl StatusListRef {
    pub fn new(idx: u32, uri: impl Into<String>) -> Option<Self>; // https でなければ None
    pub fn from_claim(status: &serde_json::Value) -> Option<Self>; // `status.status_list.{idx,uri}`
    pub fn idx(&self) -> u32;
    pub fn uri(&self) -> &str;
}

pub struct StatusListChecker { .. }
impl StatusListChecker {
    pub fn new(fetcher: Arc<dyn StatusListFetcher>, max_cache: Duration) -> Self;
    /// `scope` はキャッシュの区切り（同じ URI でもアンカーが違えば別に検証する）。
    pub async fn check(&self, scope: &str, reference: &StatusListRef,
                       anchors: &TrustAnchors, now: OffsetDateTime) -> Result<Status, CheckError>;
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CheckError {
    Fetch(StatusListFetchError),   // 取得の失敗
    Token(&'static str),           // Status List Token の検証の失敗（固定の理由）
    IndexOutOfRange,               // idx がリストの外
}
```

`komainu_application::port` は `StatusListFetcher` と `StatusListFetchError` を `pub use` で再公開する。

## 5. コンポーネント詳細

- [configuration.md](configuration.md)
- [proof-verification.md](proof-verification.md)
- [endpoint.md](endpoint.md)
- [status-checker.md](status-checker.md)

## 6. タスク計画

```mermaid
graph LR
  T1 --> T4
  T2 --> T3
  T3 --> T4
  T4 --> T5
```

### T1. Status List の確認器を komainu-status-list に移す

- 依存: なし
- 対象: `crates/status-list/src/check.rs`（新規）、`crates/status-list/src/lib.rs`、`crates/status-list/tests/check.rs`（新規）、
  `crates/application/src/port/status_list.rs`・`port/mod.rs`、`crates/application/src/client_attestation/status.rs`・
  `auth.rs`・`config.rs`、`crates/adapter-reqwest/src/status_list.rs`（`use` の調整だけ）、`crates/status-list/Cargo.toml`（dev-dependencies）
- 内容: [status-checker.md](status-checker.md)。F-11、N-3、N-4 の後半
- 完了条件: status-checker.md の受け入れ条件のテストが通る。既存の Wallet Attestation のテスト
  （`crates/application/tests/wallet_attestation.rs`、`crates/komainu/tests/wallet_attestation.rs`）が変更なしで通る
- 検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、
  `cargo nextest run --workspace --features pg-tests`

### T2. 構成とメタデータ

- 依存: なし
- 対象: `crates/vci/src/configuration.rs`、`crates/vci/src/error.rs`、`crates/vci/src/lib.rs`
- 内容: [configuration.md](configuration.md)。F-1、N-4 の前半
- 完了条件: configuration.md の受け入れ条件のテストが通る
- 検証: T1 と同じ

### T3. Key Attestation と proof の検証

- 依存: T2
- 対象: `crates/vci/src/key_attestation.rs`（新規）、`crates/vci/src/proof.rs`、`crates/vci/src/lib.rs`、
  `crates/vci/src/credential/endpoint.rs`（`VerifiedProof::key` の使い方が変わる箇所と、`ProofVerifier::new` に渡す構成の写し方）、
  `crates/vci/tests/`（proof のテストがあればそこ）
- 内容: [proof-verification.md](proof-verification.md)。F-2、F-4〜F-7、N-1、N-2
- 完了条件: proof-verification.md の受け入れ条件のテストが通る
- 検証: T1 と同じ

### T4. Credential Endpoint への組み込み

- 依存: T1、T3
- 対象: `crates/vci/src/credential/request.rs`・`endpoint.rs`・`data.rs`・`deferred.rs`・`mdoc.rs`、
  `crates/vci/src/error.rs`、`crates/vci/tests/credential.rs`・`deferred.rs`・`status_list.rs`（必要なら
  `crates/vci/tests/key_attestation.rs` を新規に足し、`crates/vci/Cargo.toml` の `[[test]]` に登録する）。
  `data.rs` の手書きの `Debug` も更新する（`proofs` は件数だけ出す）
- 内容: [endpoint.md](endpoint.md)。F-3、F-8〜F-10
- 完了条件: endpoint.md の受け入れ条件のテストが通る
- 検証: T1 と同じ＋ `cargo test --doc --workspace --features pg-tests`

### T5. 文書

- 依存: T4
- 対象: `docs/security/oid4vci.md`（§12.2.4 の `key_attestations_required`、§8.2 の proof type、付録 F の
  Key Attestation の行を Met に。付録 D の行を足す）、HAIP の行がある文書があればその行、`CHANGELOG.md`（`[Unreleased]`:
  Added に Key Attestation。Changed に `VerifiedProof::key` の意味、`CredentialDataRequest::proofs`、
  `ConfigurationError`・`CredentialEndpointError` の変種、`StatusListFetcher` の移動と再公開）、`crates/vci` の crate 文書
  （feature や builder の説明があれば）、`site/src/data/specs.ts`（OpenID4VCI の状態の記述が変わるなら）、
  `docs/design/README.md`（ロードマップに行を足す）、`docs/design/changes/wallet-attestation/status-check.md`
  （確認器の置き場の変更を一行で注記）、本設計書の状態を「実装済み」に
- 内容: 利用者に見える変更の文書化
- 完了条件: 文書があり、リンクが切れていない
- 検証: `cd site && npm ci && npm run build && npm run check:links`、`cargo test --doc --workspace --features pg-tests`

## 7. 未決事項

なし。
