# Rich Authorization Requests（RFC 9396） 設計書

- 状態: 実装済み
- 最終更新: 2026-12-02
- 関連: [#31](https://github.com/ryoshrimp/komainu/issues/31)（PAR と RAR。本書は RAR だけ）、[#35](https://github.com/ryoshrimp/komainu/issues/35)（M2）、[#36](https://github.com/ryoshrimp/komainu/issues/36)（OpenID4VCI）、[RFC 9396](https://www.rfc-editor.org/rfc/rfc9396)、[tokens §4.2](../../tokens/README.md#42-audience-と-resource-indicators)、[core](../../core/README.md)、[clients](../../clients/README.md)

## 1. 概要

認可要求とトークン要求で `authorization_details`（RFC 9396）を受け付け、スコープでは表せない細かい許可（「この口座からこの金額を送金」など）を扱えるようにする。要素の `type` ごとの検証と包含の判定は application の port `AuthorizationDetailsPolicy` に任せ、サーバーは設定 `[[authorization_details_types]]` で型を定義する既定の実装を使う。付与した内容は同意画面に出し、トークン応答・JWT アクセストークン・Introspection に載せる。`locations` は Resource Indicators（RFC 8707）の対象に足し、audience に反映する。後続の OpenID4VCI（#36）は `type: openid_credential` をこの port の上に実装する。

## 2. 要件

### 2.1 利用者と目的

- 運用者: `komainu` サーバーの設定で使える `type` を定義し、クライアントごとに使える `type` を許可する。
- ライブラリ利用者: `KomainuBuilder` に独自の `AuthorizationDetailsPolicy` を渡し、`type` ごとの中身の検証と包含の判定を差し替える。
- クライアント: 認可要求・トークン要求に `authorization_details` を付け、付与された内容をトークン応答で受け取る。
- リソースサーバー: JWT アクセストークンのクレームか Introspection の応答で、付与された `authorization_details` を読む。

### 2.2 スコープ

- やること
  - 認可要求（`GET /authorize`）の `authorization_details` の受け付け、検証、同意、認可コードへの引き継ぎ
  - トークン要求（`authorization_code`、`refresh_token`、`client_credentials`、`urn:ietf:params:oauth:grant-type:jwt-bearer`）の `authorization_details` の受け付けと絞り込み
  - `locations` の Resource Indicators への反映と audience の決定
  - クライアントごとの許可 `type`（`authorization_details_types`）を、管理 CLI・動的クライアント登録（DCR）・Client ID Metadata Document（CIMD）で扱う
  - トークン応答、JWT アクセストークンのクレーム、Introspection（JSON と JWT 形式）、AS メタデータ `authorization_details_types_supported` への反映
  - 同意画面への表示（`ConsentScreen` と既定のテンプレート）
  - 監査への `type` の記録
  - Postgres への保存（マイグレーション 0016）
- やらないこと
  - PAR（RFC 9126）。#31 の残りとして別の設計書にする
  - OpenID4VCI 固有の処理（`openid_credential` の検証、トークン応答の `credential_identifiers`）。#36 で行う
  - 部分的な同意（要素ごとに承認・拒否を選ぶ画面）。今までどおり全体の承認か拒否だけ
  - `authorization_details` 付きの要求での同意の記憶による画面の省略
  - JSON Schema による `type` の中身の検証
  - トークン応答で、付与した内容を要求と違う形に書き換えること（既定の実装は要求どおりを返す）
  - `komainu-resource-server` の検証結果に `authorization_details` を載せること（別の Issue にする。リソースサーバーは JWT のクレームか Introspection の応答を自分で読む）
  - 数値の表記を保つこと（§2.5）

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 認可要求で `authorization_details` を受け付ける | JSON 配列として正しく、各要素が §4.4 の検査を通るとき、同意画面を経て発行した認可コードに、JSON の値として等しい要素が同じ順で残る |
| F-2 | 不正な `authorization_details` の認可要求を拒否する | JSON でない、配列でない、空の配列、要素が 10 を超える、パラメータ値が 2048 バイトを超える、共通フィールドの型が違う、`type` が未定義かクライアントに許可されていない、port が拒否した、`locations` が許可リストにない、のいずれかで `error=invalid_authorization_details` をリダイレクトで返す（DCR/CIMD のクライアントは保留の画面を経る）。重複したパラメータは `invalid_request` |
| F-3 | 同意画面に `authorization_details` を出す | `ConsentScreen` が要素ごとの `type`、説明、整形した JSON を持ち、既定のテンプレートがそれを表示する |
| F-4 | `authorization_details` 付きの要求では記憶した同意で画面を省略せず、`locations` を記憶もしない | 同じクライアント・同じスコープで同意を記憶していても、`authorization_details` があれば同意画面を出す。`skip_consent` のクライアントは出さない。最初の要求で `resource` を明示し、その中に `locations` の URI を含めずに承認した後、その URI を `resource` に指定した `authorization_details` なしの要求では、同意画面が出る |
| F-5 | 認可コードの引換えで付与済みの内容を返す | トークン要求に `authorization_details` がなければ、トークン応答・アクセストークンに認可コードの要素全体が入る |
| F-6 | トークン要求で付与済みの範囲に絞り込む | コード引換えと refresh で、要求の各要素が付与済みのどれかに port の判定で含まれれば要求どおりを発行し、含まれない要素が 1 つでもあれば `invalid_authorization_details`（400）。refresh で絞っても、グラントの付与内容は変わらない。付与の後でクライアントの許可 `type` から外れた要素は、要求の有無によらず発行せず `invalid_authorization_details` にする |
| F-7 | `client_credentials`・`jwt-bearer` で `authorization_details` を受け付ける | 認可要求と同じ検査を通れば発行し、グラントに記録する。省略時は `authorization_details` なし。その後の refresh（あれば）は F-6 に従う |
| F-8 | `locations` を audience に反映する | 認可要求の `locations` は `resource` と同じ許可リストで検査し、要求の対象リソースに足す。トークン要求の audience は §4.6 の表のとおりになる |
| F-9 | トークン応答に載せる | 発行した要素が 1 つ以上あれば、トークン応答に `authorization_details` を入れる。なければ入れない |
| F-10 | JWT アクセストークンと Introspection に載せる | JWT アクセストークンのクレーム `authorization_details`、Introspection の有効な応答（JSON と JWT 形式）の `authorization_details` に、そのトークンの要素が入る。なければ入れない |
| F-11 | クライアントごとに許可 `type` を持つ | 管理 CLI の `client create` / `client update`、DCR のメタデータ `authorization_details_types`、CIMD の `authorization_details_types` で設定できる。空（省略を含む）ならそのクライアントは `authorization_details` を使えない。対応していない `type` や登録ポリシーで許されない `type` は、管理 CLI と DCR では拒否し、CIMD では取り除く |
| F-12 | AS メタデータで対応 `type` を公開する | port の `supported_types()` が 1 つ以上あれば `authorization_details_types_supported` を出す。なければ出さない |
| F-13 | 設定で `type` を定義する | `[[authorization_details_types]]` の `type` と `description` を読み、既定の port がそれを使う。重複や長さの違反は起動時に失敗する |
| F-14 | 監査に `type` を残す | 監査イベント `AuthorizationApproved` と `TokenIssued` に、要素の `type` を重複なく並べた値を `authorization_details_types` として残す（要素がなければキーを足さない）。要素の中身は残さない |
| F-15 | 独自の port を差し込める | `KomainuBuilder::authorization_details_policy` で渡した実装が、検証・包含の判定・同意画面の説明・対応 `type` に使われる |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 入力の上限 | `authorization_details` の値は 2048 バイト、要素は 10 まで。バイト数は JSON を解析する前に見る | domain の単体テスト |
| N-2 | 個人情報 | 監査とログ（`tracing`）に要素の中身を出さない。`AuthorizationDetails` と `AuthorizationDetail` の `Debug` は `type` だけを出し、`AuthorizeParams` と `TokenRequest` の `Debug` は `authorization_details` を伏せる | `format!("{:?}")` に中身の値が現れないことの単体テスト、監査の単体テスト |
| N-3 | 互換性 | `authorization_details` を使わない要求の応答・監査は変わらない | 既存のテストの期待値を書き換えずに通す（引数やフィールドの追加に伴う呼び出しの修正は可）。特に `crates/application/src/token/request.rs` の Introspection の文字列比較と `crates/http/tests/metadata.rs` |
| N-4 | JWT の大きさ | audience 10 件（各 255 バイト）と 2048 バイトの `authorization_details` を持つ RS256 の JWT アクセストークンが 8192 バイトに収まる。超えたら今までどおり `server_error` | `crates/application/tests/jwt_access_token.rs` の大きさの目安のテストに、この場合を足す |
| N-5 | XSS | 同意画面の JSON はテンプレートのエスケープを通して出す | http のテスト（`<script>` を含む値） |

### 2.5 前提と制約

- Rust（ワークスペースの MSRV と edition に従う）、sqlx 0.9（`json` feature あり）、`serde_json`。新しいクレートは足さない（`komainu-domain` の通常の依存に `serde_json` を足すのは可）。
- ドメインの層の規則に従う: 型と不変条件は `komainu-domain`、ユースケースと port は `komainu-application`、HTTP は `komainu-http`、設定と CLI は `komainu-server`。
- エラーコード `invalid_authorization_details` は RFC 9396 §5 で定義されている。
- `ConsentScreen`、`RegistrationPolicy`、`ClientMetadataDocumentPolicy`、`ApplicationConfig` は `#[non_exhaustive]` なので、フィールドの追加は破壊的変更ではない。`Dependencies`、`TokenResponse`、`AccessTokenInfo`、`IntrospectedToken`、`ConsentPrompt`、`AuthorizeParams`、`TokenRequest`、`NewClient` などにフィールドを足し、`AccessToken::issue` などに引数を足し、`ServerCapabilities::from_config` を `new` に置き換えるのは破壊的変更になる（0.x のため可。CHANGELOG に書く）。
- 要素の JSON は `serde_json::Value` と Postgres の `jsonb` を通る。数値の表記（`1.10`、f64 に収まらない整数）とオブジェクトのキーの順は保たない。金額などは文字列で表すよう文書に書く。既定の `contains` は `1` と `1.0` を別の値として扱う。
- RFC 9396 より厳しくしている点（チェックリストに書く）: 空の配列を拒否する。`locations` は `ResourceUri` として正しく、クライアントの許可リストにある値に限る。DCR で `authorization_details_types` を省略したクライアントは `authorization_details` を使えない。
- 利用者に見える変更は `CHANGELOG.md` の `[Unreleased]` に英語で書く。

## 3. 全体構成

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| 値の型 | `AuthorizationDetails`・`AuthorizationDetail`・`AuthorizationDetailType` と共通フィールドの検査、上限 | `crates/domain/src/shared/authorization_details.rs` | §4.1、§4.2 |
| 集約への追加 | 認可要求・認可コード・グラント・アクセストークンが要素を持つ。クライアントが許可 `type` を持つ | `crates/domain/src/authorization/`、`crates/domain/src/token/`、`crates/domain/src/client/client.rs` | §5.1 |
| port と既定の実装 | `AuthorizationDetailsPolicy`、`ConfiguredAuthorizationDetailsPolicy` | `crates/application/src/port/authorization_details.rs` | §4.3 |
| 認可フロー | 解析、検証、`locations` の反映、同意 | `crates/application/src/authorization/` | §4.4、§5.2 |
| トークン | 受け付け、絞り込み、audience、応答、JWT、Introspection | `crates/application/src/token/` | §4.5〜§4.7、§5.3 |
| クライアント登録 | 管理 CLI、DCR、CIMD の `authorization_details_types` | `crates/application/src/admin/`、`registration/`、`client_metadata/`、`crates/server/src/cli/` | §4.8 |
| 保存 | マイグレーション 0016 と各 adapter | `crates/adapter-postgres/` | §4.9 |
| HTTP | パラメータの受け渡し、エラー、同意画面、メタデータ | `crates/http/src/` | §4.10 |
| 設定と組み立て | `[[authorization_details_types]]`、builder | `crates/server/src/config.rs`、`crates/server/src/wiring.rs`、`crates/komainu/src/builder.rs` | §4.11 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| `type` ごとの検証 | application の port＋設定を使う既定の実装 | ライブラリ利用者が型ごとに差し替えられ、OpenID4VCI も同じ口で載る | JSON Schema（依存が増え、差し替えられない）、`type` の許可だけ（不正な値が通る） |
| 絞り込みの比較 | port の `contains` で要素ごとに判定。既定は JSON の一致 | RFC 9396 §6.1 は型ごとの比較規則を求めている | 要素の JSON 一致に固定（型ごとの規則を書けない） |
| 保存 | Postgres の `jsonb` | 中身の形は `type` ごとに違う。既存の `registration_metadata` と同じ | 正規化したテーブル（形が定まらない） |
| ドメインの JSON 表現 | `serde_json::Map<String, Value>` を包む | 要素の未知のフィールドを失わずに運ぶ | 独自の値型（変換が増える） |

### 3.2 主要な流れ

認可コード:

```mermaid
sequenceDiagram
  participant C as クライアント
  participant H as http
  participant A as AuthorizationService
  participant P as AuthorizationDetailsPolicy
  participant T as TokenService
  C->>H: GET /authorize?...&authorization_details=[...]
  H->>A: start(AuthorizeParams{authorization_details})
  A->>A: 解析と共通の検査（§4.2）、許可 type、locations の許可リスト
  A->>P: validate(要素, 文脈)
  A->>A: 要求を保存
  A-->>H: ConsentRequired（記憶は使わない）
  H-->>C: 同意画面（type・説明・JSON）
  C->>H: 承認
  H->>A: decide → 認可コード（要素を引き継ぐ）
  C->>H: POST /token code=...（authorization_details は任意）
  H->>T: exchange
  T->>P: contains(付与済み, 要求)（要求があるとき）
  T-->>C: access_token, authorization_details, ...
```

- `client_credentials` / `jwt-bearer`: トークン要求の `authorization_details` を §4.4 の手順 1〜5 にかけ、グラントとアクセストークンに入れる。
- refresh: グラントの要素から §4.5 で絞り込んで発行する。グラントは変えない。

## 4. コンポーネント間の契約

### 4.1 値の型（`komainu-domain`）

`crates/domain/src/shared/authorization_details.rs` に置き、`komainu_domain` の直下から再公開する。

```rust
/// RFC 9396 §2 の `type`。1〜255 バイトの文字列。
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AuthorizationDetailType(String);
impl AuthorizationDetailType {
    pub fn try_new(value: impl Into<String>) -> Result<Self, InvalidAuthorizationDetails>;
    pub fn as_str(&self) -> &str;
}

/// 要素 1 つ。共通フィールドの検査を通った JSON オブジェクトをそのまま持つ。
/// Debug は手書きで、type だけを出す。
#[derive(Clone, PartialEq, Eq)]
pub struct AuthorizationDetail { /* object: serde_json::Map<String, Value>, type_, locations */ }
impl AuthorizationDetail {
    pub fn from_object(object: serde_json::Map<String, serde_json::Value>)
        -> Result<Self, InvalidAuthorizationDetails>;
    pub fn detail_type(&self) -> &AuthorizationDetailType;
    pub fn locations(&self) -> &[ResourceUri];
    pub fn as_object(&self) -> &serde_json::Map<String, serde_json::Value>;
}

/// 要素の並び。空も表せる（「なし」）。Debug は手書きで、要素の type だけを出す。
#[derive(Clone, PartialEq, Eq, Default)]
pub struct AuthorizationDetails(Vec<AuthorizationDetail>);
impl AuthorizationDetails {
    pub const MAX_ELEMENTS: usize = 10;
    pub const MAX_BYTES: usize = 2048;
    /// パラメータの生の値から作る。空の配列は拒否する。
    pub fn parse(raw: &str) -> Result<Self, InvalidAuthorizationDetails>;
    /// 保存した JSON から戻す（上限は見ない）。
    pub fn from_json(value: serde_json::Value) -> Result<Self, InvalidAuthorizationDetails>;
    pub fn to_json(&self) -> serde_json::Value; // 配列
    pub fn none() -> Self;
    pub fn is_empty(&self) -> bool;
    pub fn iter(&self) -> impl Iterator<Item = &AuthorizationDetail>;
    /// 検査済みの要素から作る（絞り込みの結果など）。
    pub fn from_details(details: Vec<AuthorizationDetail>) -> Self;
    /// 要素の locations を初出順に重複なく並べる。
    pub fn locations(&self) -> Vec<ResourceUri>;
    /// type を辞書順に重複なく並べる（監査用）。
    pub fn types(&self) -> Vec<&AuthorizationDetailType>;
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidAuthorizationDetails {
    TooLarge,          // MAX_BYTES 超
    NotJson,
    NotArray,
    Empty,
    TooManyElements,   // MAX_ELEMENTS 超
    NotObject,
    MissingType,
    InvalidField { name: &'static str }, // type / locations / actions / datatypes / identifier / privileges
}
```

`serde_json` を `komainu-domain` の通常の依存に移す。ほかの値の型は `DomainError` を返すが、ここは専用の enum にする（application が理由ごとに `error_description` を選ぶため）。

### 4.2 共通フィールドの検査

`AuthorizationDetail::from_object` が行う。RFC 9396 §2.2 の共通フィールドだけを見る。

| フィールド | 規則 | 違反 |
|---|---|---|
| `type` | 必須。1〜255 バイトの文字列 | `MissingType` / `InvalidField{name:"type"}` |
| `locations` | 任意。文字列の配列で、各値が `ResourceUri::try_new` を通る（絶対 URI、フラグメントなし） | `InvalidField{name:"locations"}` |
| `actions`、`datatypes`、`privileges` | 任意。文字列の配列 | `InvalidField{name}` |
| `identifier` | 任意。文字列 | `InvalidField{name:"identifier"}` |

ほかのフィールドは検査しない（port に任せる）。`parse` は、まず `raw.len() > MAX_BYTES` を見て、次に JSON を解析し、配列、空でないこと、要素数の順に見る。

### 4.3 port `AuthorizationDetailsPolicy`（`komainu-application`）

`crates/application/src/port/authorization_details.rs`。`komainu_application::port` から公開し、`komainu` facade でも再公開する（`AssertionSubjectResolver` と同じ並び）。

```rust
/// 検証の文脈。
#[non_exhaustive]
pub struct AuthorizationDetailContext<'a> {
    pub client_id: &'a ClientId,
    pub stage: AuthorizationDetailStage,
}
impl<'a> AuthorizationDetailContext<'a> {
    /// 独自の port の単体テストで文脈を作れるようにする。
    pub fn new(client_id: &'a ClientId, stage: AuthorizationDetailStage) -> Self;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthorizationDetailStage {
    AuthorizationRequest,
    /// `komainu_domain::GrantType`（client_credentials か jwt-bearer）。
    TokenRequest { grant_type: GrantType },
}

/// 拒否。理由は持たない。クライアントには固定の error_description を返す（§4.4）。
/// 理由を残したい実装は、自分でログに出す（application は tracing に依存しない）。
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct AuthorizationDetailRejection;

pub trait AuthorizationDetailsPolicy: Send + Sync + 'static {
    /// 対応する type。AS メタデータと、要求・登録の type の検査に使う。
    fn supported_types(&self) -> Vec<AuthorizationDetailType>;
    /// 共通の検査とクライアントの許可 type の確認を通った要素を、型ごとに検証する。
    fn validate(
        &self,
        detail: &AuthorizationDetail,
        ctx: &AuthorizationDetailContext<'_>,
    ) -> Result<(), AuthorizationDetailRejection>;
    /// requested が granted に含まれるか（RFC 9396 §6.1）。type が違う組では呼ばない。
    fn contains(&self, granted: &AuthorizationDetail, requested: &AuthorizationDetail) -> bool;
    /// 同意画面に出す一行の説明。None なら説明なし。
    fn describe(&self, detail: &AuthorizationDetail) -> Option<String>;
}
```

- port は同期とする（既定の実装は I/O を伴わない。I/O が要る検証が必要になれば、そのとき別の port を足す）。
- 既定の実装 `ConfiguredAuthorizationDetailsPolicy::new(Vec<AuthorizationDetailTypeDefinition>)`:
  - `supported_types`: 定義の `type`（定義順）
  - `validate`: 常に `Ok`
  - `contains`: `granted.as_object() == requested.as_object()`（`serde_json::Map` の比較。キーの順は問わない）
  - `describe`: 定義の `description`
- 対応 `type` の正は port の `supported_types()` とする。`ApplicationConfig` に `pub authorization_details_types: Vec<AuthorizationDetailTypeDefinition>` を足すが、これは既定の実装を作る材料にだけ使い、builder で port を渡したときは使わない。`ApplicationConfig::validate` は定義の `type` の重複だけを見る。

```rust
pub struct AuthorizationDetailTypeDefinition {
    pub detail_type: AuthorizationDetailType,
    pub description: String, // 1..=200 文字（サーバーの設定で検査）
}
```

- `Dependencies` に `pub authorization_details: Arc<dyn AuthorizationDetailsPolicy>` を足す。builder で渡さなければ、`ApplicationConfig::authorization_details_types` から既定の実装を作る。
- `ServerCapabilities` に `pub authorization_details_types: Vec<String>` を足し、`ServerCapabilities::from_config(config)` を `ServerCapabilities::new(config: &ApplicationConfig, authorization_details: &dyn AuthorizationDetailsPolicy)` に置き換える（呼び出し側は `Dependencies` から両方を渡す）。
- 登録ポリシーの許可リスト（§4.8 の `allowed_authorization_details_types`）が `supported_types()` に収まることは `KomainuBuilder::build` で確かめ、外れていれば `BuildError::UnsupportedAuthorizationDetailsType(String)` を返す。サーバーは `wiring.rs` で builder を通るので、起動時のエラーになる。

### 4.4 要素の検証手順（認可要求とトークン要求で共通）

`crates/application/src/authorization_details.rs`（新規）に置き、`authorization` と `token` の両方から使う。関数は `pub(crate)`、理由の型 `InvalidDetailsReason` と `description()` は `pub` にして `token::error` から再公開する（`InvalidTargetReason` と同じ形。http が `description()` を呼ぶ）。

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvalidDetailsReason {
    Malformed(InvalidAuthorizationDetails), // 手順 1
    UnsupportedType,                        // 手順 2
    TypeNotAllowedForClient,                // 手順 3
    LocationNotAllowed,                     // 手順 4
    Rejected,                               // 手順 5
    NotGranted,                             // §4.5 の包含
}
impl InvalidDetailsReason { pub fn description(&self) -> &'static str; }

/// 新しく付与する要素の検査（手順 1〜5）。
pub(crate) fn validate_new(
    raw: &str, client: &Client, policy: &dyn AuthorizationDetailsPolicy,
    stage: AuthorizationDetailStage,
) -> Result<AuthorizationDetails, InvalidDetailsReason>;

/// 付与済みの要素から発行する要素を決める（§4.5）。
pub(crate) fn narrow(
    requested: Option<&str>, granted: &AuthorizationDetails, client: &Client,
    policy: &dyn AuthorizationDetailsPolicy,
) -> Result<AuthorizationDetails, InvalidDetailsReason>;
```

1. `AuthorizationDetails::parse(raw)`（§4.1、§4.2）
2. 各要素の `type` が `policy.supported_types()` にある
3. 各要素の `type` がクライアントの `authorization_details_types` にある（空ならどの要素も不可）
4. 各要素の `locations` の各値が、クライアントの `access_token_audiences`（`resource` と同じ許可リスト）にある
5. 各要素について `policy.validate(要素, 文脈)`

どの手順で失敗しても結果は `invalid_authorization_details`。`error_description` は理由ごとの固定の英文で、http の `ErrorBody.error_description`（`&'static str`）にそのまま載せる。

| 理由 | `error_description` |
|---|---|
| `Malformed(TooLarge)` | `authorization_details is too large` |
| `Malformed(NotJson)`、`NotArray`、`NotObject` | `authorization_details must be a JSON array of objects` |
| `Malformed(Empty)` | `authorization_details must not be empty` |
| `Malformed(TooManyElements)` | `authorization_details has too many elements` |
| `Malformed(MissingType)` | `an authorization details object has no type` |
| `Malformed(InvalidField { .. })` | `an authorization details object has a malformed common field` |
| `UnsupportedType` | `an authorization details type is not supported` |
| `TypeNotAllowedForClient` | `an authorization details type is not allowed for this client` |
| `LocationNotAllowed` | `a location is not allowed for this client` |
| `Rejected` | `an authorization details object was rejected` |
| `NotGranted` | `the requested authorization details exceed what was granted` |

エラーの型は `AuthorizeErrorCode::InvalidAuthorizationDetails` と、`TokenError::InvalidAuthorizationDetails(InvalidDetailsReason)`（`InvalidTarget(InvalidTargetReason)` と同じ形）。

### 4.5 トークン要求での絞り込み（コード引換えと refresh）

`narrow` の手順。`granted` は、コード引換えでは認可コードの要素、refresh ではグラントの要素。

1. 要求に `authorization_details` がなければ、発行する要素は `granted` 全体。あれば手順 2 へ。
2. 要求を §4.4 の手順 1 で解析する。要求の各要素 `r` について、`granted` に `g.detail_type() == r.detail_type() && policy.contains(g, r)` となる `g` があることを確かめる。1 つでもなければ `NotGranted`（`granted` が空のときも）。あれば要求どおりを発行する要素とする。
3. 発行する要素すべてについて、要求の有無によらず §4.4 の手順 2・3・4 を今のクライアントの状態で確かめる（付与の後で許可が外れた要素を出さないため。`resource` の `NoLongerAllowed` と同じ考え方）。手順 5（`validate`）は付与時に済んでいるので行わない。

- 発行する要素が空になるのは `granted` が空で要求もないときだけ。
- グラントに保存する要素は、コード引換えでは認可コードの要素全体（絞った結果ではない）。refresh はグラントを変えない。
- `client_credentials` / `jwt-bearer` は `validate_new`（手順 1〜5）を行い、通った要素をグラントとアクセストークンの両方に入れる。省略時は「なし」。

### 4.6 audience の決定（tokens §4.2 への追加）

- 認可要求: `AuthorizationRequest` の `resources` には、今までどおり `resource` パラメータの値だけを入れる。別に `target_resources()`（`resources` の後ろに `authorization_details().locations()` を重複なく足したもの）を用意する。
  - 同意画面の `resources` と、認可コード（その先のグラント）の `resources` には `target_resources()` を使う。
  - 同意の記憶（`Consent::grant` / `extend`）と、記憶した同意が要求を覆うかの判定には `resources()` を使う。`locations` は記憶しない。ただし認可要求で `resource` を省いたときは、今までどおり `resources` がクライアントの許可リスト全体になるので、記憶にも許可リスト全体が入る（`locations` は許可リストの中の値なので、結果として覆われる）。
- トークン要求: `resolve_audiences` に引数 `implied: &[ResourceUri]`（発行する要素の `locations()`）を足す。`requested`（`resource` パラメータ）が空で `implied` が空でなければ、`implied` を要求された値として扱う（候補と許可リストの確認は同じ）。それ以外は今の規則のまま。
- `client_credentials` / `jwt-bearer`: 候補は今までどおりクライアントの許可リストで、`implied` を渡すだけ。グラントの `resources` には、今までどおり決まった audience が入る。

| トークン要求の `resource` | 発行する要素の `locations` | audience |
|---|---|---|
| あり | あり・なし | `resource` の値（今の規則）。`locations` は足さない |
| なし | あり | `locations` の和集合。認可要求で `resource` に指定しただけの値は入らない（欲しければ `resource` を指定する） |
| なし | なし | 今の規則（候補が 1 つならそれ、2 つ以上なら `invalid_target`、JWT で空なら `invalid_target`） |

`resource` を指定したとき、発行する要素の `locations` が audience に含まれなくても発行する（`locations` は要素の中身として運ぶ。チェックリストに書く）。

### 4.7 トークン応答・JWT・Introspection

- `TokenResponse` に `pub authorization_details: AuthorizationDetails` を足す。http は空でなければ `"authorization_details": [...]`（要素の JSON そのまま）を出す。
- `AccessToken::issue` に引数 `authorization_details: AuthorizationDetails` を足し（`audiences` の次）、`AccessToken` / `AccessTokenRecord` / `AccessTokenInfo` / `IntrospectedToken`（後ろの 2 つは `crates/application/src/token/request.rs`）にフィールドを足す。
- `issue_tokens` と `issue_access_jwt` には、`scope`・`audiences` と並べて発行する要素を渡す。
- JWT アクセストークン: `AccessTokenClaims`（`crates/application/src/token/access_jwt.rs`）に `authorization_details` を足し、空なら `skip_serializing_if` で出さない。値は `to_json()` の配列。
- Introspection: 有効な応答の JSON（`request.rs` の手書きの `SerializeMap`）の最後のメンバーの後ろに、空でなければ `authorization_details` を足す。JWT 形式の `token_introspection` も同じ。Introspection の audience による絞り込み（tokens §4.4）は変えない。
- 監査: `TokenIssued` と `AuthorizationApproved` の `details` に、空でなければ `authorization_details_types`（`types()` を空白区切り）を足す。`AuthorizationApproved` は `request_events`（`crates/application/src/support.rs`）で、認可要求の `authorization_details()` から足す（`decide` の承認と、`skip_consent` での承認の両方で残る）。`ConsentGranted`（`consent_events`）は変えない。

### 4.8 クライアントの許可 `type`

- `Client`・`NewClient`・`ClientRecord` に `authorization_details_types: Vec<AuthorizationDetailType>` を、更新用の構造体に `Option<Vec<AuthorizationDetailType>>` を足す（`access_token_audiences` と同じ形）。重複は除き、20 件まで。
- 管理 CLI（`crates/server/src/cli/client.rs`）: `client create` と `client update` に `--authorization-details-types <空白区切り>`（`--scope` と同じ書式。`""` で空にする）を足す。`supported_types()` にない `type` はエラー。`client show` の出力（JSON とテキスト）に `authorization_details_types` を出す。
- DCR（`crates/application/src/registration/`）: メタデータ `authorization_details_types`（文字列の配列）を受け付ける。`supported_types()` にない、または `RegistrationPolicy::allowed_authorization_details_types`（`Option<Vec<AuthorizationDetailType>>`、`None` なら対応 `type` すべて）にない値、20 件超は `invalid_client_metadata`（スコープの検査と同じ扱い）。応答のメタデータに含める。省略時は空。
- CIMD（`crates/application/src/client_metadata/document.rs`）: 文書の `authorization_details_types` を、`supported_types()` と `ClientMetadataDocumentPolicy::allowed_authorization_details_types`（同じ型）の両方にある値に絞る。文書は拒否しない（`scope` を絞る既存の手順と同じ）。文字列の配列でないときは、ほかのメンバーの型違いと同じ扱いにする。`interpret` には対応 `type` の一覧を引数で渡す。
- どちらのポリシーにも `with_allowed_authorization_details_types` を足す。サーバーの設定 `[registration]` と `[client_metadata_document]` に `allowed_authorization_details_types`（文字列の配列、省略可）を足す。対応 `type` にない値は起動時のエラー（§4.3 の `BuildError`）。
- 実装で決まったこと（事実）:
  - CIMD は、絞った後に 20 件（`Client::MAX_AUTHORIZATION_DETAILS_TYPES`）を超えたら先頭 20 件に打ち切る。文書は拒否しない。
  - 管理 API で対応外の `type` を渡すと `AdminError::UnsupportedAuthorizationDetailsType` になる。CLI では usage エラーとして報告する。

### 4.9 保存（マイグレーション 0016）

`crates/adapter-postgres/migrations/0016_rich_authorization_requests.sql`:

```sql
ALTER TABLE authorization_requests ADD COLUMN authorization_details jsonb NOT NULL DEFAULT '[]';
ALTER TABLE authorization_codes    ADD COLUMN authorization_details jsonb NOT NULL DEFAULT '[]';
ALTER TABLE grants                 ADD COLUMN authorization_details jsonb NOT NULL DEFAULT '[]';
ALTER TABLE access_tokens          ADD COLUMN authorization_details jsonb NOT NULL DEFAULT '[]';
ALTER TABLE clients                ADD COLUMN authorization_details_types text[] NOT NULL DEFAULT '{}';
```

同意の表（`consents`）には足さない（記憶に使わないため）。adapter は `to_json()` で書き、`from_json()` で読む。読めない値は既存のデータ破損と同じエラーにする。

### 4.10 HTTP（`komainu-http`）

- `/authorize`: `AuthorizeParams` に `pub authorization_details: Option<String>` を足し、`from_pairs` で読む。2 回以上現れたら `duplicated` に入れる。`AuthorizeParams` の `Debug` は手書きにして、この値を伏せる。
- `/token`: `TokenRequest` に `pub authorization_details: Option<String>` を足す。重複は `invalid_request`。手書きの `Debug` では `Redacted` で伏せる。
- エラー: `AuthorizeErrorCode::InvalidAuthorizationDetails`（`invalid_authorization_details`）、`TokenError::InvalidAuthorizationDetails(InvalidDetailsReason)`（400、`invalid_authorization_details`）。`error_description` は §4.4 の表。
- 同意画面: `ConsentScreen` に `pub authorization_details: &'a [AuthorizationDetailView]` を足す。

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationDetailView {
    pub detail_type: String,
    pub description: Option<String>,
    /// serde_json::to_string_pretty の結果。
    pub json: String,
}
```

  `ConsentPrompt` に `pub authorization_details: Vec<AuthorizationDetailView>` を足す（型は `ScopeView` と同じ場所に置き、同じように再公開する。`ScopeView` と同じく `non_exhaustive` にしない）。既定のテンプレート `consent.html` は、空でなければ要素ごとに説明（なければ `type`）と `<pre>` の JSON を出す。
- メタデータ: `AuthorizationServerMetadata` に `authorization_details_types_supported: Option<Vec<String>>`。`ServerCapabilities::authorization_details_types`（§4.3）が空なら `None` で出さない。

### 4.11 設定と組み立て

- `komainu.toml`:

```toml
[[authorization_details_types]]
type = "payment_initiation"
description = "Initiate a payment from your account"
```

  `type` は 1〜255 バイトで重複不可、`description` は 1〜200 文字（`[[scopes]]` と同じ検査）。
- `KomainuBuilder::authorization_details_policy(self, policy: Arc<dyn AuthorizationDetailsPolicy>) -> Self`。渡したときは設定の定義より優先する。

### 4.12 認可要求での検査の位置（core §4.2 への追加）

`resource` の検査（`invalid_target`）の直後、PKCE の検査の前に §4.4 を行う。DCR/CIMD のクライアントでのエラーの保留は `invalid_target` と同じ扱いにする（`NewDeferredAuthorizationError` の `error` に `invalid_authorization_details` を入れる。表の変更はない）。

## 5. コンポーネント詳細

### 5.1 ドメイン

- `NewAuthorizationRequest` / `AuthorizationRequestRecord` / `AuthorizationRequest`、`AuthorizationCode`（と Record）、`Grant`（と `GrantRecord`）、`AccessToken`（と `AccessTokenRecord`、`AccessToken::issue` の引数）に `authorization_details: AuthorizationDetails` を足す。`AuthorizationRequest::target_resources()` を足す（§4.6）。`Grant::from_authorization_code` はコードの要素を引き継ぐ。`client_credentials` と `jwt-bearer` でグラントを作る関数は引数で受け取る。
- 同意 `Consent` は変えない。

### 5.2 認可フロー

- `start`: §4.12 の位置で `validate_new` を行い、要素を認可要求に保存する（`resources` は `resource` パラメータの値のまま）。
- 同意の判定: `skip_consent` なら同意画面を出さない。そうでなく `authorization_details` があれば、記憶した同意があっても `ConsentRequired` にする。
- 同意で承認したとき: 機密クライアントの同意の記憶は、スコープと `resources()`（`locations` を含まない）で今までどおり更新する。要素も `locations` も記憶しない。
- `ConsentPrompt.authorization_details` は要素ごとに `policy.describe` と `to_string_pretty` で作る。
- 認可コードに要素と `target_resources()` を引き継ぐ。

### 5.3 トークン

- `exchange` の各グラントで §4.5、§4.6、§4.7 を行う。要素の検査は audience の決定（`resolve_audiences`）の前に行い、その結果の `locations()` を `implied` に渡す。
- refresh で発行するアクセストークンの要素は §4.5 の結果。refresh トークン自体は要素を持たない（グラントを見る）。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
  T1 --> T3
  T2 --> T4
  T3 --> T4
  T2 --> T5
  T3 --> T5
  T4 --> T6
  T2 --> T6
  T3 --> T6
  T5 --> T7
  T6 --> T7
```

### T1. ドメインの値の型と集約への追加

- 依存: なし
- 対象: `crates/domain/Cargo.toml`、`crates/domain/src/shared/authorization_details.rs`（新規）、`crates/domain/src/shared/mod.rs`、`crates/domain/src/lib.rs`、`crates/domain/src/authorization/request.rs`、`crates/domain/src/authorization/code.rs`、`crates/domain/src/token/grant.rs`、`crates/domain/src/token/access_token.rs`、`crates/domain/src/client/client.rs`、これらを使う既存のコード（他クレートの呼び出し側とテストは `AuthorizationDetails::none()` / 空の `Vec` を渡してコンパイルを通す。Postgres の adapter は T3 まで、書くときは無視し読むときは「なし」を返す）
- 内容: §4.1、§4.2、§4.8 の `Client` のフィールド、§5.1
- 完了条件: §4.2 の各規則、`parse` の上限・順序、`Debug` が中身を出さないこと（N-2）、`target_resources()` の単体テストがある。既存テストが通る
- 検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run -p komainu-domain`、`cargo build --workspace --all-targets --features pg-tests`

### T2. port、既定の実装、設定と組み立て

- 依存: T1
- 対象: `crates/application/src/port/authorization_details.rs`（新規）、`crates/application/src/port/mod.rs`、`crates/application/src/config.rs`、`crates/application/src/deps.rs`、`crates/application/src/lib.rs`、`crates/komainu/src/builder.rs`、`crates/komainu/src/lib.rs`、`crates/server/src/config.rs`、`crates/server/src/wiring.rs`、`crates/application/src/capabilities.rs` とその呼び出し側（`crates/application/src/token/mod.rs` と doc コメント、`crates/application/tests/capabilities.rs`、`crates/application/tests/disabling.rs`。`grep -rn "from_config" crates` で確かめる）、`Dependencies` を構造体リテラルで作っている箇所すべて（`crates/testkit/src/env.rs`、`crates/application/tests/common/mod.rs`、`crates/http/tests/revoke.rs`、`crates/adapter-postgres/tests/postgres.rs`、`crates/komainu/src/builder.rs`。`grep -rn "Dependencies {" crates` で確かめる）
- 内容: §4.3、§4.11、`RegistrationPolicy` / `ClientMetadataDocumentPolicy` の `allowed_authorization_details_types`（§4.8 の設定部分）
- 完了条件: 既定の実装の 4 メソッドの単体テスト、`ServerCapabilities` が port の対応 `type` を持つことのテスト、設定の読み込みと検査（重複、`type` と説明の長さ、対応していない `type` を許可リストに書いたときの `BuildError`）のテストがある
- 検証: T1 と同じ fmt・clippy、`cargo nextest run -p komainu-application -p komainu-server -p komainu -p komainu-http`

### T3. Postgres への保存

- 依存: T1
- 対象: `crates/adapter-postgres/migrations/0016_rich_authorization_requests.sql`（新規）、`crates/adapter-postgres/src/authorization_request.rs`、`authorization_code.rs`、`grant.rs`、`access_token.rs`、`client.rs`、必要なら `codec.rs`
- 内容: §4.9
- 完了条件: 要素を持つ認可要求・認可コード・グラント・アクセストークンと、許可 `type` を持つクライアントを保存して読み戻すと同じ値になる pg-tests がある
- 検証: fmt・clippy、`cargo nextest run -p komainu-adapter-postgres --features pg-tests`

### T4. 認可要求と同意

- 依存: T2、T3
- 対象: `crates/application/src/authorization/`（`params.rs`、`mod.rs`、`error.rs`）、検証の共通関数（`crates/application/src/authorization_details.rs` 新規）、`crates/application/src/support.rs`、`crates/application/tests/`、`crates/http/src/authorize.rs`、`crates/http/src/consent.rs`、`crates/http/src/screens.rs`、`crates/http/templates/consent.html`、`crates/komainu/examples/custom_screens.rs`
- 内容: §4.4、§4.6（認可要求の部分）、§4.10（`/authorize` とエラーと同意画面）、§4.12、§5.2、F-14 の同意の監査
- 完了条件: F-1〜F-4、F-8（認可要求の部分: `locations` の検査、同意画面と認可コードの `resources`）、F-14（`AuthorizationApproved`。`skip_consent` の経路を含む）、§4.4 の表の `error_description` を確かめる application のテストと、同意画面の http テスト（N-5 を含む）、`AuthorizeParams` の `Debug` のテスト（N-2）がある。N-3 を満たす
- 検証: fmt・clippy、`cargo nextest run -p komainu-application -p komainu-http -p komainu`、`cargo test --doc --workspace --features pg-tests`

### T5. クライアントの許可 `type`（管理 CLI・DCR・CIMD）

- 依存: T2、T3
- 対象: `crates/application/src/admin/`、`crates/application/src/registration/`、`crates/application/src/client_metadata/`、`crates/server/src/cli/client.rs`、`crates/server/src/cli/output.rs`
- 内容: §4.8
- 完了条件: F-11 の各経路（CLI の作成・更新・表示、DCR の登録・更新・未定義と不許可の拒否、CIMD で対応していない `type` と許されない `type` が取り除かれること、配列でないときの扱い）のテストがある
- 検証: fmt・clippy、`cargo nextest run -p komainu-application -p komainu-http -p komainu-server`

### T6. トークン要求・応答・Introspection

- 依存: T2、T3、T4
- 対象: `crates/application/src/token/`（`request.rs`、`mod.rs`、`grant.rs`、`target.rs`、`access_jwt.rs`、`error.rs`）、`crates/application/src/assertion/`（`jwt-bearer` で要素を受け取る箇所）、`crates/application/tests/`、`crates/http/src/token.rs`、`crates/http/src/introspect.rs`、`crates/http/src/oauth_error.rs`
- 内容: §4.5、§4.6（トークン要求の部分）、§4.7、§5.3、F-14 のトークン発行の監査
- 完了条件: F-5〜F-10 と F-14（`TokenIssued`）を確かめる application のテスト（コード引換えの省略・絞り込み・拒否、refresh の絞り込みでグラントが変わらないこと、付与の後で許可 `type` を外したクライアントのコード引換えと refresh の拒否、`client_credentials` と `jwt-bearer` の受け付け、§4.6 の表の 3 行、JWT のクレーム、Introspection の JSON と JWT）、N-4 のテスト、`TokenRequest` の `Debug` のテスト（N-2）、トークン応答の http テストがある。N-3 を満たす
- 検証: fmt・clippy、`cargo nextest run --workspace --features pg-tests`

### T7. メタデータ、文書、CHANGELOG

- 依存: T5、T6
- 対象: `crates/http/src/metadata.rs`、`crates/http/tests/metadata.rs`、`docs/security/rfc9396.md`（新規、既存のチェックリストの形式に合わせる）、`docs/design/README.md`（ロードマップに追記）、`docs/getting-started.md`（設定例があれば）、`CHANGELOG.md`、本書の状態欄
- 内容: §4.10 のメタデータ、F-12、利用者向けの文書
- 完了条件: `authorization_details_types_supported` の有無を確かめるテストがある。チェックリストが RFC 9396 の各要件と実装の対応を示し、§2.5 の「RFC より厳しくしている点」と数値の表記の制約、§4.6 の `locations` と audience の関係を書いている。CHANGELOG の `[Unreleased]` に英語で追記してある
- 検証: fmt・clippy、`cargo nextest run --workspace --features pg-tests`、`cargo test --doc --workspace --features pg-tests`、`cd site && npm ci && npm run build && npm run check:links`

## 7. 未決事項

なし。
