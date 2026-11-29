# Resource Indicators（RFC 8707）設計書

- 状態: レビュー済み
- 最終更新: 2026-11-29
- 関連: [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)（Resource Indicators for OAuth 2.0）、[Issue #28](https://github.com/ryoshrimp/komainu/issues/28)、[Issue #29](https://github.com/ryoshrimp/komainu/issues/29)（申し送り: Introspection の audience による絞り込み、RFC 9701 §5）、[RFC 9700 §2.3・§4.10.2・§4.14.2](https://www.rfc-editor.org/rfc/rfc9700)、[JWT アクセストークン設計書](../jwt-access-tokens/README.md)、[トークン Introspection 設計書](../token-introspection/README.md)、[JWT 形式の Introspection 応答設計書](../jwt-introspection-response/README.md)、[認可サーバー設計書 §8 ロードマップ](../authorization-server/README.md#8-ロードマップ)

## 1. 概要

認可要求とトークン要求で `resource` パラメータ（RFC 8707）を受け付け、アクセストークンの audience（`aud`）を、クライアントが指定したリソースサーバーに絞る。

- クライアントが指定できる resource の許可リストには、既存の `access_token_audiences` を使う。不透明トークンのクライアントにも登録できるようにする。
- 認可要求で対象にした resource を、同意・認可コード・グラントに記録する。トークン要求の `resource` は、その部分集合でなければならない。
- アクセストークンの audience を DB に保存する（不透明トークンも含む）。Introspection では、呼び出し元のリソースサーバーに登録した `introspection_resources` と audience が重ならないトークンを `active: false` にする（RFC 9701 §5、#29 の申し送り）。

## 2. 要件

### 2.1 利用者と目的

| 利用者 | 目的 |
|---|---|
| komainu の運用者 | クライアントごとに、使ってよいリソースサーバーを登録する。Introspection を呼ぶリソースサーバーごとに、自分の識別子を登録する |
| クライアントの開発者 | 必要なリソースサーバーだけに使えるアクセストークンを受け取る（漏れたときの被害を小さくする） |
| リソースサーバーの開発者 | 自分宛てでないトークンを、JWT の `aud` でも Introspection でも受け付けないようにする |
| 利用者（リソースオーナー） | 同意画面で、どのリソースサーバーにアクセスを許すかを確かめる |
| セキュリティの確認者 | RFC 8707 の要件ごとに、komainu が満たすかを一覧で確かめる |

### 2.2 スコープ

やること:

- 認可エンドポイント（`GET /authorize`・`POST /authorize`）とトークンエンドポイント（全グラント）での `resource` パラメータ。エラー `invalid_target`
- `access_token_audiences` の不変条件の緩和（`opaque` でも 0〜10 件）
- クライアントの新しい登録項目 `introspection_resources` と、その不変条件・管理 API・CLI・起動時の警告
- 認可要求・認可コード・グラント・同意・アクセストークンへの resource の記録（PostgreSQL のマイグレーション、テスト用ストア）
- 同意画面への resource の表示と、保存済み同意の判定への resource の追加
- Introspection の audience による絞り込みと、`aud` を保存値から返すこと
- チェックリスト `docs/security/rfc8707.md`（新規）、既存チェックリスト（RFC 9068・9700・9701・7662）、README・CHANGELOG・getting-started・ロードマップの更新

やらないこと:

- Introspection 応答の `scope` を呼び出し元に関係するものだけに絞ること、scope と resource の対応表、resource に応じた scope の縮小（downscoping）。PR を作るときに別 Issue を起票する
- リソースサーバーの登録簿（サーバー全体のリソース一覧）
- `resource` の値の正規化（大文字小文字、末尾の `/`、既定ポート）。入力のまま完全一致で比べる
- 認可サーバーメタデータの変更（RFC 8707 は項目を定義していない）
- ライブラリ API `verify_access_token` の戻り値（`AccessTokenInfo`）への audience の追加と、そこでの audience 検査
- リフレッシュトークンの Introspection（現在も対象外）
- リソースサーバー側の検証ヘルパー（#11）
- 既存の同意とアクセストークンへの resource の移し替え（§5.6。グラントだけは移し替える）

### 2.3 機能要件

用語:

- **Resource URI**: リソースサーバーの識別子。既存の `ResourceUri`（`crates/domain/src/shared/resource_uri.rs`）の規則に従う文字列。比較は入力のままのバイト列の完全一致。
- **許可リスト**: クライアントの `access_token_audiences`。そのクライアントが `resource` で指定できる Resource URI の一覧。
- **対象 resource**: 認可要求で決まり、認可要求 → 認可コード → グラントへ引き継ぐ Resource URI の集合（§5.2）。client_credentials と jwt-bearer では、トークン要求で決まった audience をそのまま対象 resource にする。
- **audience**: 発行する 1 つのアクセストークンが使える Resource URI の集合。JWT の `aud` と、DB の `access_tokens.audiences` に入る。
- **既定の audience**: `resource` を省いたときの audience。候補（§5.3）が 0 件なら空、1 件ならその 1 件、2 件以上なら `invalid_target`。
- **Introspection 用クライアント**: `introspection_allowed = true` のクライアント（リソースサーバー）。

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 不透明トークンのクライアントにも許可リストを登録できる | `opaque` で `access_token_audiences` 0〜10 件を `register`・`update` できる。11 件・重複はエラー。`jwt` は従来どおり 1〜10 件 |
| F-2 | Introspection 用クライアントに `introspection_resources` を登録できる | `introspection_allowed = true` なら 1〜10 件が必須（0 件・11 件・重複はエラー）。`introspection_allowed = false` で 1 件以上あるとエラー。値は `ResourceUri` の規則で検証する |
| F-3 | 認可要求で `resource` を受け付ける | `resource` を 1 回以上指定でき、すべてが許可リストにあればその集合（重複を除き、最初に現れた順）が対象 resource になる。省くと許可リストの全件が対象 resource になる（0 件なら空） |
| F-4 | 認可要求の不正な `resource` | `ResourceUri` として不正な値（空、query・fragment を含む、`http://` の非ループバックなど）か、許可リストにない値が 1 つでもあると、redirect_uri へ `error=invalid_target` でリダイレクトする（`state`・`iss` は他のリダイレクトエラーと同じく付ける）。認可要求は作らない |
| F-5 | 同意画面に resource を出す | 同意画面に対象 resource を登録順でなく対象 resource の順に並べる。対象 resource が空なら resource の欄を出さない |
| F-6 | 同意に resource を保存する | 許可すると、同意の scope と resource の両方に要求の値を足す（和集合）。保存済み同意で画面を省くのは、機密クライアントで、要求の scope と対象 resource がどちらも保存済み同意に含まれるときだけ（公開クライアントは従来どおり毎回画面を出す） |
| F-7 | 認可コードとグラントに対象 resource を引き継ぐ | 認可コードとそれから作ったグラントは、認可要求の対象 resource を持つ |
| F-8 | トークン要求で `resource` を受け付ける | 全グラントで `resource` を 1 回以上指定でき、指定した集合（重複を除き、最初に現れた順）が audience になる。省くと既定の audience になる（§5.3） |
| F-9 | トークン要求の不正な `resource` | `ResourceUri` として不正、候補（§5.3）にない、既定の audience が決まらない（候補が 2 件以上で省いた）、のいずれかなら `400` の `invalid_target`。グラント・トークンは作らず、認可コードも未使用のまま残る |
| F-10 | 許可リストからの削除が効く | 発行のたびに、audience の全件がいまの許可リストにあることを確かめる。許可リストから外した Resource URI を含むグラントでも、残っている Resource URI だけを指定すれば発行できる。外した値を指定するか、既定の audience に外した値が入るなら `invalid_target` |
| F-11 | リフレッシュで audience を変えられる | `refresh_token` で、グラントの対象 resource の部分集合を指定できる。グラントの対象 resource は変わらないので、次のリフレッシュでは別の部分集合を指定できる |
| F-12 | JWT の `aud` | JWT アクセストークンの `aud` は audience（1 件なら文字列、2 件以上なら配列、§5.3 の順）。audience が空の JWT は発行しない（`invalid_target`） |
| F-13 | audience を保存する | 発行したアクセストークン（不透明・JWT とも）の audience を `access_tokens.audiences` に保存する |
| F-14 | Introspection を audience で絞る | Introspection 用クライアントの `introspection_resources` とトークンの audience に共通の値がなければ `active: false`（audience が空のトークンと、`introspection_resources` が空の呼び出し元は、常にこれに当たる）。JSON 応答・JWT 応答（RFC 9701）の両方 |
| F-15 | Introspection の `aud` | `active: true` の応答の `aud` は、保存した audience の全件（従来のように JWT から読まない）。1 件なら文字列、2 件以上なら配列 |
| F-16 | 管理 API と CLI | `komainu client create`・`update` に `--introspection-resource <URI>...` と（update のみ）`--clear-introspection-resources`。`--access-token-audience` を `opaque` でも使える。`client show` などの出力に `introspection_resources` が出る |
| F-17 | 起動時の警告 | `komainu serve` の起動時、`introspection_allowed = true` で `introspection_resources` が空のクライアント（本機能より前に登録したもの）ごとに警告ログを 1 行出す。起動は止めない |
| F-18 | 既存のグラントを使い続けられる | マイグレーションで、既存のグラントの対象 resource をクライアントの `access_token_audiences` で埋める。audience が 1 件以下のクライアントのリフレッシュは従来と同じ audience で続く |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | セキュリティ | クライアントは許可リストにない Resource URI のトークンを得られない。リソースサーバーは自分の `introspection_resources` と重ならないトークンを `active: true` として見られない。`invalid_target` の `error_description` に許可リストの中身を出さない | application の統合テスト |
| N-2 | 互換性 | 次を CHANGELOG の `### Changed` に書き、該当コミットを `feat(...)!:` にする: (a) audience を 2 件以上登録したクライアントは、`resource` を省くと `invalid_target` になる（認可要求は通り、トークン要求で失敗する） (b) 既存の Introspection 用クライアントは `introspection_resources` を登録するまで全トークンが `active: false` (c) 本機能より前に発行したアクセストークンと、audience が空のトークン（許可リスト 0 件のクライアント）は Introspection で `active: false` (d) audience のあるクライアントの既存の同意は resource が空なので、同意画面がもう一度出る (e) `access_token_audiences` が `opaque` でも登録できる (f) `introspection_resources` が空の既存の Introspection 用クライアントは、`--introspection-resource` を同時に付けないと、どの項目の `client update` も不変条件違反で失敗する。`--introspection-allowed false` にするときは `--clear-introspection-resources` を同時に付ける必要がある（`access_token_format` と `access_token_audiences` の関係と同じ） (g) `NewClient`・`ClientRecord`・`ClientUpdate`・`RegisterClient`・`ClientView` のフィールド追加、`TokenError`・`AuthorizeErrorCode` のバリアント追加、`InvalidTargetReason` の追加、domain の各 `*Record` のフィールド追加、`ConsentPrompt`・`ConsentScreen`・`ConsentEvent::Granted`・`AuthorizeParams`・`TokenRequest`・`TokenResponse` のフィールド追加、`Consent::grant`・`extend`・`covers` と `AccessToken::issue`・`Grant::for_client_credentials`・`Grant::for_jwt_bearer` の引数追加 | CHANGELOG と `git log` のレビュー |
| N-3 | 品質ゲート | `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo test --workspace --features pg-tests` が通る | コマンド（pg-tests は Docker 必須） |
| N-4 | 運用の説明 | README と `docs/security/rfc8707.md` に N-2 (a)〜(d)・(f) と、§5.6 の移行手順（コマンド例 `komainu client update <id> --introspection-resource https://api.example` を含む）が書かれている | 目視 |

### 2.5 前提と制約

- Rust（ワークスペースの既存の版）。新しい外部クレートは足さない。
- Resource URI の検証は既存の `ResourceUri::try_new` を使う。値の規則は変えない。
- 既存の書き方に合わせる: 不変条件は `DomainError::ClientInvariant("...")`、配列の登録項目は `access_token_audiences`・`allowed_origins` と同じ（PostgreSQL は `text[] NOT NULL DEFAULT '{}'`、CLI は繰り返し指定のオプションと `--clear-...`）、起動時の警告は `clients_with_disabled_access_token_alg` と同じ形。
- マイグレーションの番号は `0010`。
- コミットには `Refs #28` を付ける。

## 3. 全体構成

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| `Client` | 許可リストの不変条件の緩和、`introspection_resources` | `crates/domain/src/client/client.rs` | §4.1 |
| 認可・トークンのエンティティ | 対象 resource・audience の保持 | `crates/domain/src/authorization/{request,code,consent}.rs`、`crates/domain/src/token/{grant,access_token}.rs` | §4.2 |
| 永続化 | 新しい列と移し替え | `crates/adapter-postgres/`、`crates/testkit/` | §4.3 |
| 管理ユースケース・CLI・起動 | `introspection_resources` の登録・表示、警告 | `crates/application/src/admin/`、`crates/server/src/cli/`、`crates/server/src/serve.rs` | §4.4 |
| 認可ユースケース | `resource` の解析・照合、同意、認可コード | `crates/application/src/authorization/`、`crates/http/src/authorize.rs`・`consent.rs`、`crates/http/templates/consent.html` | §4.5 |
| トークンユースケース | audience の決定、発行、`invalid_target` | `crates/application/src/token/`、`crates/http/src/token.rs` | §4.6 |
| Introspection | audience による絞り込み、`aud` | `crates/application/src/token/mod.rs`（`introspect_for`） | §4.7 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| 許可リストの置き場所 | 既存の `access_token_audiences` | 項目が増えず、JWT クライアントは登録し直さずに済む。RFC 9068 §3 の「既定の resource」と同じ値を許可リストにも使う | 新しい `allowed_resources`（2 つの一覧の関係を説明する必要がある）、サーバー全体の登録簿（変更が大きい） |
| 既定の audience | 候補 1 件ならそれ、2 件以上なら `invalid_target` | 2 件以上の audience を持つトークンを暗黙に出さない（RFC 9700 §4.10.2 の使い回し対策）。1 件のクライアントは何も変えずに済む | 全件（従来の JWT と同じだが使い回しを防げない）、常に必須（全クライアントの改修が要る） |
| 呼び出し元のリソースサーバーの識別 | 新しい `introspection_resources`（必須） | RFC 9701 §5 は「呼び出し元向けでないトークンは active: false」を MUST とする。「自分が使う RS」（`access_token_audiences`）と「自分がその RS」を分ける | 未登録は全件可（MUST を満たさない）、`access_token_audiences` の流用（意味が混ざる） |
| 複数 resource | 明示すれば許す | RFC 8707 §2.2・RFC 9700 §4.10.2 とも複数の RS への制限を認めている | 1 件に限る |
| audience の保存 | `access_tokens.audiences` 列 | 不透明トークンにも audience を持たせ、Introspection を JWT の解析に頼らずに済ませる | JWT を peek（不透明トークンでは絞れない） |
| 照合 | 入力のままの完全一致 | `ResourceUri` は正規化しない方針（JWT アクセストークン設計書 F-4）。リソースサーバーも `aud` を文字列で比べる | 正規化して比べる（登録値と `aud` がずれる） |
| 既存グラント | マイグレーションで許可リストの値を写す | 従来グラントは登録した全 audience 向けだったので、同じ意味になる。写さないと JWT クライアントのリフレッシュが失敗する | 空のまま（既存のリフレッシュが壊れる） |

### 3.2 主要な流れ

```mermaid
sequenceDiagram
  participant C as クライアント
  participant A as 認可ユースケース
  participant U as 利用者
  participant T as トークンユースケース
  participant R as リソースサーバー
  C->>A: GET /authorize?...&resource=A&resource=B
  A->>A: 許可リストと照合（外れたら invalid_target でリダイレクト）
  A->>U: 同意画面（scope と A, B）
  U->>A: 許可（同意に scope と A, B を保存）
  A->>C: code（対象 resource = A, B）
  C->>T: POST /token code&resource=A
  T->>T: A ⊆ 対象 resource かつ A ∈ 許可リスト
  T->>C: access_token（audience = A）、refresh_token（グラントの対象 resource = A, B）
  C->>T: POST /token refresh_token&resource=B
  T->>C: access_token（audience = B）
  R->>T: POST /introspect（R の introspection_resources = B）
  T->>R: B 向けのトークンだけ active: true
```

## 4. コンポーネント間の契約

### 4.1 `Client`（domain）

`NewClient`・`ClientRecord`・`Client`・domain の `ClientUpdate` に次を足す。

```rust
// NewClient / ClientRecord
pub introspection_resources: Vec<ResourceUri>,
// ClientUpdate（None は変更なし。既存の Option フィールドと同じ）
pub introspection_resources: Option<Vec<ResourceUri>>,
// Client
pub fn introspection_resources(&self) -> &[ResourceUri];
```

`check_invariants` の変更（`register`・`update` で検査する。`from_record` は従来どおり検査しない）。表の上から順に判定し、最初に当たった行のエラーを返す（`jwt` で 11 件なら 1 行目の `at most 10 entries`）。既存の検査（`introspection_allowed requires a confidential client` など）の順序は変えず、`access_token_audiences` の検査の位置に下表の 1〜3 行目を、`introspection_allowed` の検査の直後に 4〜6 行目を置く:

| 条件 | エラー（`DomainError::ClientInvariant`） |
|---|---|
| `access_token_audiences` が 11 件以上（形式によらない） | `"access_token_audiences must contain at most 10 entries"` |
| `jwt` で `access_token_audiences` が 0 件 | `"access_token_audiences must contain 1 to 10 entries"`（従来の文言） |
| `access_token_audiences` に重複 | 従来どおり |
| `introspection_allowed` で `introspection_resources` が 0 件または 11 件以上 | `"introspection_resources must contain 1 to 10 entries"` |
| `!introspection_allowed` で `introspection_resources` が 1 件以上 | `"introspection_resources require introspection_allowed"` |
| `introspection_resources` に重複 | `"introspection_resources must not contain duplicates"` |

従来の `"access_token_audiences require the jwt access token format"` は削除する。`introspection_allowed requires a confidential client` は従来どおり。`introspection_allowed = false` にしても `introspection_resources` は自動では空にしない（N-2 (f)）。この文言や件数を前提にした `crates/domain/src/client/client.rs` の既存テストは、新しい表に合わせて書き換える（T2）。

### 4.2 認可・トークンのエンティティ（domain）

対象 resource と audience は `Vec<ResourceUri>`（重複なし、順序を保つ）で持つ。重複の除去と順序は作る側（application）が保証し、domain は検査しない。

```rust
// crates/domain/src/authorization/request.rs
pub struct NewAuthorizationRequest { /* 既存 */ pub resources: Vec<ResourceUri> }
pub struct AuthorizationRequestRecord { /* 既存 */ pub resources: Vec<ResourceUri> }
impl AuthorizationRequest { pub fn resources(&self) -> &[ResourceUri]; }

// crates/domain/src/authorization/code.rs
pub struct AuthorizationCodeRecord { /* 既存 */ pub resources: Vec<ResourceUri> }
impl AuthorizationCode {
    // issue は request.resources() を写す（シグネチャは変えない）
    pub fn resources(&self) -> &[ResourceUri];
}

// crates/domain/src/authorization/consent.rs
pub struct ConsentRecord { /* 既存 */ pub resources: Vec<ResourceUri> }
impl Consent {
    pub fn grant(subject: Subject, client_id: ClientId, scope: ScopeSet,
                 resources: Vec<ResourceUri>, now: OffsetDateTime) -> Consent;
    // scope は従来どおり和集合、resources は既存の順を保って新しい値を末尾に足す
    pub fn extend(&mut self, scope: &ScopeSet, resources: &[ResourceUri], now: OffsetDateTime);
    // requested_scope ⊆ scope かつ requested_resources ⊆ resources
    pub fn covers(&self, requested_scope: &ScopeSet, requested_resources: &[ResourceUri]) -> bool;
    pub fn resources(&self) -> &[ResourceUri];
}
// ConsentEvent::Granted に resources: Vec<ResourceUri> を足す。scope と同じく、grant・extend 後の全体の値

// crates/domain/src/token/grant.rs
pub struct GrantRecord { /* 既存 */ pub resources: Vec<ResourceUri> }
impl Grant {
    // 非公開の create に resources: Vec<ResourceUri> を足し、Grant に保持する。to_record・from_record も対応させる
    // from_authorization_code は code.resources() を写す（シグネチャは変えない）
    pub fn for_client_credentials(id: GrantId, client_id: ClientId, scope: ScopeSet,
                                  resources: Vec<ResourceUri>, now: OffsetDateTime) -> Grant;
    pub fn for_jwt_bearer(id: GrantId, client_id: ClientId, subject: Subject, scope: ScopeSet,
                          resources: Vec<ResourceUri>, now: OffsetDateTime) -> Grant;
    pub fn resources(&self) -> &[ResourceUri];
}

// crates/domain/src/token/access_token.rs
pub struct AccessTokenRecord { /* 既存 */ pub audiences: Vec<ResourceUri> }
impl AccessToken {
    // 既存の検査（グラントが有効、scope ⊆ grant.scope）に加え、audiences ⊆ grant.resources() でなければ
    // DomainError::InvalidState("audiences exceed the grant") を返す。application では既存の domain_failure
    // 経由で TokenError::Server になる（resolve_audiences が先に防ぐので、通常は起きない）
    pub fn issue(token_hash: TokenHash, grant: &Grant, scope: ScopeSet, audiences: Vec<ResourceUri>,
                 now: OffsetDateTime, ttl: Duration) -> Result<AccessToken, DomainError>;
    pub fn audiences(&self) -> &[ResourceUri];
}
```

戻り値と既存の引数は現行のまま。上に書いた引数を、既存の引数の `now` の直前に足す。

### 4.3 永続化

マイグレーション `crates/adapter-postgres/migrations/0010_resource_indicators.sql`:

```sql
ALTER TABLE clients ADD COLUMN introspection_resources text[] NOT NULL DEFAULT '{}';
ALTER TABLE authorization_requests ADD COLUMN resources text[] NOT NULL DEFAULT '{}';
ALTER TABLE authorization_codes ADD COLUMN resources text[] NOT NULL DEFAULT '{}';
ALTER TABLE consents ADD COLUMN resources text[] NOT NULL DEFAULT '{}';
ALTER TABLE grants ADD COLUMN resources text[] NOT NULL DEFAULT '{}';
ALTER TABLE access_tokens ADD COLUMN audiences text[] NOT NULL DEFAULT '{}';
-- F-18: 既存のグラントは登録した全 audience 向けだった
UPDATE grants g SET resources = c.access_token_audiences FROM clients c WHERE g.client_id = c.id;
-- 未使用の認可コードと処理中の認可要求も、従来は全 audience 向けとして扱われた
UPDATE authorization_codes a SET resources = c.access_token_audiences FROM clients c WHERE a.client_id = c.id;
UPDATE authorization_requests r SET resources = c.access_token_audiences FROM clients c WHERE r.client_id = c.id;
```

- 同意・アクセストークンは移し替えない（N-2 (c)(d)）。
- マイグレーションは `crates/adapter-postgres/src/lib.rs` の `migrate()` に `Migration::new(10, "resource_indicators", include_str!("../migrations/0010_resource_indicators.sql"))` として登録する（既存の 1〜9 と同じ形）。T2 が clients の 1 行だけで作り、T1 が残りの行を同じファイルに足す（未リリースのマイグレーションなので、同じファイルを書き換えてよい）。
- adapter-postgres の各リポジトリは、新しい列を読み書きする。読むときの `ResourceUri` への変換は `access_token_audiences` と同じ（`codec.rs` の既存の変換を使う。不正な値は既存と同じエラー）。
- テスト用ストア（`crates/testkit/src/store.rs`）は record をそのまま保持する。
- ストアの適合テスト（`crates/testkit/src/conformance/cases.rs` の `CASES` と `crates/testkit/tests/in_memory_conformance.rs` の名前の一覧）に 2 ケース足す:
  - T2: `client_introspection_resources_roundtrip`（`client_introspection_signed_response_alg_roundtrip` の直後）。`CASES: [StoreCase; 23]`、テスト名 `twenty_three_cases_with_the_documented_names`
  - T1: `resource_indicator_records_roundtrip`（`authorization_flow_records_roundtrip` の直後。認可要求・認可コード・同意・グラント・アクセストークンの新しい列の往復）。`CASES: [StoreCase; 24]`、テスト名 `twenty_four_cases_with_the_documented_names`
- マイグレーションのテストは `crates/adapter-postgres/tests/postgres.rs` に、既存の `migrate_0009_defaults_introspection_signed_response_alg_to_rs256` と同じ形で `migrate_0010_backfills_grant_resources_from_client_audiences` を足す（0009 まで適用してクライアント・グラント・認可コード・認可要求・同意・アクセストークンを入れ、0010 を適用して、グラント・認可コード・認可要求の `resources` がクライアントの `access_token_audiences` と一致し、同意・アクセストークン・clients の新しい列が空であることを確かめる）。T1 で足す。

### 4.4 管理ユースケース・CLI・起動

- `RegisterClient`・`ClientView`（`crates/application/src/admin/mod.rs`）に `introspection_resources: Vec<ResourceUri>` を足す（`access_token_audiences` と同じ型）。更新は既存どおり domain の `ClientUpdate` を `AdminService::update_client` に渡す（application 側に新しい更新要求の型は作らない）。文字列から `ResourceUri` への変換は CLI の既存の `resource_uris` を使う。
- 新しいメソッド（`clients_with_disabled_access_token_alg` と同じ置き場所で、同じく `_ctx` を受け取り、1000 件ずつ `list` でページ送りして application 側で絞る。ストアのポートは変えない）:

```rust
/// introspection_allowed で introspection_resources が空のクライアント（F-17）。
pub async fn introspection_clients_without_resources(&self, ctx: &RequestContext)
    -> Result<Vec<ClientId>, AdminError>;
```

- `komainu`（facade）クレートは `komainu_application`・`komainu_domain` をモジュールごと再公開している（`crates/komainu/src/lib.rs`）ので、コードの変更は不要。互換性の影響は N-2 (g) と同じく facade の利用者にも及ぶ。

- CLI（`crates/server/src/cli/client.rs`）:
  - `client create`: `--introspection-resource <URI>`（繰り返し可）
  - `client update`: `--introspection-resource <URI>`（繰り返し可。指定すると一覧を置き換える）と `--clear-introspection-resources`（両方指定はエラー。`--access-token-audience` と `--clear-access-token-audiences` と同じ扱い）
  - `--introspection-allowed` と `--introspection-resource` の組み合わせは clap では縛らず、domain の不変条件のエラーに任せる（`access_token_format` と同じ）
  - `--access-token-audience` の help から「jwt format only」などの JWT 限定の言い回しを除き、「resource servers this client may request (RFC 8707); also the aud of JWT access tokens」の趣旨にする（create・update とも）
  - 出力（`crates/server/src/cli/output.rs`）に `introspection_resources` を `access_token_audiences` と同じ形で出す
- 起動（`crates/server/src/serve.rs`）: 既存のアルゴリズムの警告の直後に、F-17 の警告を 1 クライアント 1 行で出す。

```rust
tracing::warn!(
    client_id = %id.as_inner(),
    "introspection client has no introspection_resources; every introspection answer will be active: false"
);
// 問い合わせの失敗時（起動は続ける）
tracing::warn!(%error, "cannot check introspection clients");
```

### 4.5 認可ユースケース

`crates/application/src/support.rs` に、繰り返しのパラメータを集める関数を足す（`collect_params` は変えない）:

```rust
/// `name` の値をすべて、現れた順に返す。空の値も含める（`collect_params` と違い、空を「無い」とみなさない）。
pub(crate) fn collect_repeated(pairs: &[(String, String)], name: &str) -> Vec<String>;
```

`AuthorizeParams`（`crates/application/src/authorization/params.rs`）に `pub resources: Vec<String>` を足す。`from_pairs` は受け取った `impl IntoIterator` を先に `Vec<(String, String)>` に集め、`collect_repeated(&pairs, "resource")` と `collect_params(pairs, …)` の両方に渡す（`collect_params` の `names` には `resource` を入れないので、「パラメータの重複」（`invalid_request`）の検査の対象にならない）。`resource=` のように空の値だけを送った要求は「省いた」ではなく、§5.1 により `invalid_target`。

`AuthorizeErrorCode` に `InvalidTarget`（`as_str` は `"invalid_target"`）を足す。

`start` の手順: 既存の scope の解決（`invalid_scope`）の直後、PKCE の検査の前に、§5.2 の対象 resource の決定を行う。失敗は既存の `fail(AuthorizeErrorCode::InvalidTarget, "...")` でリダイレクトする（`error_description` は `"resource is not a valid resource uri"` または `"resource is not allowed for this client"`）。

`ConsentPrompt` に `pub resources: Vec<String>`（対象 resource の文字列、§5.2 の順）を足す。`crates/http/src/screens.rs` の `ConsentScreen` とテンプレート用の構造体に同じ `resources` を足して渡し、`crates/http/templates/consent.html` で、`resources` が空でないときだけ resource の一覧を出す（見出しは `"Resource servers"`、各行は URI をそのまま、エスケープは既存のテンプレートの規則どおり）。`screens.rs` のスナップショットテストは、既存（resource なし。出力は変わらない）に加えて resource 2 件の場合を足す（`crates/http/src/snapshots/` に新しいスナップショット）。

`proceed`: 保存済み同意の判定を `consent.covers(request.scope(), request.resources())` にする（機密クライアントだけ、は従来どおり）。`decide`: 許可したとき `Consent::grant(…, request.resources().to_vec(), now)` か `consent.extend(request.scope(), request.resources(), now)`。

監査: `consent.granted`（`crates/application/src/support.rs` の `consent_events`）に `detail("resources", …)` を足す（`ConsentEvent::Granted` の resources を空白区切りで。空なら空文字列）。認可要求の `invalid_target` は、既存の `invalid_scope` と同じく監査しない。

### 4.6 トークンユースケース

`TokenRequest`（`crates/application/src/token/request.rs`）に `pub resources: Vec<String>` を足す。集め方は §4.5 の `AuthorizeParams` と同じ（`collect_repeated`）。手書きの `Debug` にも `resources` を足す（値は秘密ではないので、そのまま出す）。

`TokenError` に `InvalidTarget(InvalidTargetReason)` を足す（`#[error("invalid_target")]`、`code()` は `"invalid_target"`、HTTP は `400`。`crates/http/src/token.rs`・`oauth_error.rs` の変換は `InvalidScope` と同じ扱い。`crates/http/src/introspect.rs`・`revoke.rs` のバリアントを列挙した match では、`InvalidScope` と同じく `invalid_request` に寄せる。これらのエンドポイントで実際に返ることはない）。メトリクス `komainu_token_requests_total` の `result` は既存どおり `code()` なので、`invalid_target` の値が増える。`invalid_target` は、既存の `invalid_scope` と同じく監査しない。

監査: `token.issued` の detail に `audience`（audience を空白区切りで。空なら空文字列）を、`scope` の直後に足す。

audience の決定（§5.3）は `crates/application/src/token/target.rs`（新規）の関数にする:

```rust
/// requested: トークン要求の resource（生の文字列、要求の順）
/// candidates: 候補（§5.3）
/// allowed: クライアントのいまの許可リスト
/// 戻り値: audience（重複なし、§5.3 の順）
pub(crate) fn resolve_audiences(
    requested: &[String],
    candidates: &[ResourceUri],
    allowed: &[ResourceUri],
    requires_audience: bool, // クライアントが jwt 形式なら true
) -> Result<Vec<ResourceUri>, TokenError>;

/// invalid_target の理由。§5.4 の error_description に 1 対 1 で対応する。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidTargetReason {
    InvalidUri,        // "resource is not a valid resource uri"
    NotAllowedForGrant, // "resource is not allowed for this grant"
    Required,          // "resource is required for this client"
    NoLongerAllowed,   // "resource is no longer allowed for this client"
    JwtRequiresResource, // "a jwt access token requires a resource"
}
```

`InvalidTargetReason` は `crates/application/src/token/error.rs` に置き、`TokenError::InvalidTarget(InvalidTargetReason)` とする。`crates/application/src/token/mod.rs` の `pub use error::{…}` に `InvalidTargetReason` を足して公開する。`crates/http/src/oauth_error.rs` の `description()` は理由ごとに上の文言を返す。

`issue_tokens` に `audiences: Vec<ResourceUri>` を足し、`AccessToken::issue` に渡す。`issue_access_jwt` の `aud` は、クライアントの `access_token_audiences()` ではなくこの `audiences` から作る（空の判定は `resolve_audiences` の `requires_audience` で先に行うので、ここで空なら従来どおり `Server` エラー `"jwt access token client has no audience"`。通常は起きない）。`issue_tokens` は `TokenResponse` に `audiences: Vec<ResourceUri>` を入れて返す（HTTP の JSON には出さない。`crates/http/src/token.rs` は既存どおりフィールドを選んで JSON を組み立てるので変更不要）。`exchange` はこの値から `token.issued` の `audience` を作る。

各グラントでの呼び出しの位置（エラーの優先順位を決める）:

- `authorization_code`: `code.redeem` が成功した後（使用済みコードのリプレイ検知と `invalid_grant` が先）、`grants().insert`・`authorization_codes().update` の前。
- `refresh_token`: リフレッシュトークンの検査・ローテーション（リプレイ検知、`invalid_grant`、scope の検査、最大寿命の検査）の後、新しいリフレッシュトークンとアクセストークンの保存の前。
- `client_credentials`・jwt-bearer: scope の解決（`invalid_scope`）の後、グラントを作る前。

`invalid_target` のときは作業単位を commit せずに返す（リプレイ検知で失効させた場合は、そもそもここまで来ない）。

各グラントの引数:

| グラント | candidates | グラントの対象 resource |
|---|---|---|
| `authorization_code` | `code.resources()` | `code.resources()`（`Grant::from_authorization_code`） |
| `refresh_token` | `grant.resources()` | 変えない |
| `client_credentials` | `client.access_token_audiences()` | 決まった audience（`Grant::for_client_credentials`） |
| `urn:ietf:params:oauth:grant-type:jwt-bearer` | `client.access_token_audiences()` | 決まった audience（`Grant::for_jwt_bearer`） |

`authorization_code` で `invalid_target` になったとき、認可コードは使用済みにしない（作業単位を commit しない）。

### 4.7 Introspection

`introspect_for` で、`find_active_access` で見つけたトークンについて:

1. `client.introspection_resources()` と `access.audiences()`（`introspect_for` で見つけたアクセストークン）に共通の値がなければ `Introspection::Inactive`。トークンが見つからない場合と同じく、監査は書かない。
2. `IntrospectedToken.audiences` は `access.audiences()` の文字列（保存順）。`jwt::peek_unverified` は `jti` を取り出すために残し、そこからの `aud` の取り出しだけをやめる。`IntrospectedToken.audiences` の doc コメント（「Empty for an opaque token」）を「保存した audience。空なら応答は inactive なので、active の応答では常に 1 件以上」の趣旨に直す。

JWT 応答（RFC 9701）でも同じ判定を使う。応答 JWT の `aud`（呼び出し元の client_id）は変えない。

## 5. コンポーネント詳細

### 5.1 `resource` の値の検査

- 各値を `ResourceUri::try_new` に通す。失敗（空文字列を含む）は `invalid_target`。
- 重複は除き、最初に現れた順を保つ。

### 5.2 対象 resource の決定（認可要求）

1. `resources` が空なら、対象 resource = 許可リストの全件（登録順）。許可リストが空なら空。
2. 空でなければ §5.1 を行い、各値が許可リストにあるかを確かめる。1 つでもなければ `invalid_target`。対象 resource = 指定した値（§5.1 の順）。

### 5.3 audience の決定（トークン要求、`resolve_audiences`）

1. `requested` が空でなければ §5.1 を行い、各値が `candidates` にあるかを確かめる。なければ `invalid_target`。audience = 指定した値（§5.1 の順）。
2. `requested` が空なら、`candidates` が 0 件 → 空、1 件 → その 1 件、2 件以上 → `invalid_target`（`error_description`: `"resource is required for this client"`）。
3. audience の全件が `allowed` にあるかを確かめる。なければ `invalid_target`（F-10）。
4. `requires_audience` で audience が空なら `invalid_target`（`JwtRequiresResource`）。

`client_credentials`・jwt-bearer では `candidates` と `allowed` が同じなので、3 は常に通る。

### 5.4 エラー

`error_description` は状況ごとに次の文言に固定する（許可リストの中身は出さない、N-1）。

| 状況 | 返すもの | 呼び出し側の扱い |
|---|---|---|
| 認可要求の `resource` が §5.1 で不正 | redirect_uri へ `error=invalid_target`、`"resource is not a valid resource uri"`（`state`・`iss` 付き） | クライアントは `resource` を直す |
| 認可要求の `resource` が許可リストにない | 同上、`"resource is not allowed for this client"` | 同上 |
| トークン要求の `resource` が §5.1 で不正 | `400`、`{"error":"invalid_target","error_description":"resource is not a valid resource uri"}` | クライアントは `resource` を直す。認可コードは未使用のまま |
| トークン要求の `resource` が候補にない（候補が空の場合を含む） | `400`、`invalid_target`、`"resource is not allowed for this grant"` | 同上 |
| `resource` を省いたが候補が 2 件以上 | `400`、`invalid_target`、`"resource is required for this client"` | クライアントは `resource` を指定する |
| audience にいまの許可リストから外れた値がある | `400`、`invalid_target`、`"resource is no longer allowed for this client"` | 外れていない値を指定するか、認可からやり直す |
| JWT クライアントで audience が空（`opaque` 時代のグラントを `jwt` に変えたあとのリフレッシュなど） | `400`、`invalid_target`、`"a jwt access token requires a resource"` | 認可からやり直す |
| Introspection 用クライアントの `introspection_resources` が空 | 全トークンで `active: false`（起動時に警告） | 運用者が `client update --introspection-resource` |
| 管理 API・CLI の不変条件違反 | 既存と同じ（`AdminError` 経由の `ClientInvariant`、CLI は既存の終了コード） | 値を直す |

### 5.5 設定

追加の設定値はない。

### 5.6 移行

- PostgreSQL は `0010` の適用で列が増え、グラント・未使用の認可コード・処理中の認可要求の対象 resource が許可リストで埋まる（F-18）。
- 運用者は、Introspection 用クライアントごとに `komainu client update <id> --introspection-resource <URI>...` を実行する。実行するまで、そのクライアントへの Introspection は全件 `active: false` で、ほかの項目の `client update` も失敗する（N-2 (f)）。
- 本機能より前に発行したアクセストークンは、Introspection で `active: false` になる（`access_token_ttl` の経過で入れ替わる）。

### 5.7 受け入れ条件の補足（境界値）

- 許可リスト `[A, B]`、認可要求 `resource=B&resource=A&resource=B` → 対象 resource `[B, A]`、同意画面も B, A の順。
- 許可リスト `[A]`、`resource=https://a.example/`（末尾 `/` 付きで登録は `https://a.example`）→ `invalid_target`。
- `resource=`（空の値だけ）→ 認可要求でもトークン要求でも `invalid_target`（省いたとはみなさない）。
- 許可リスト `[A, B]`、認可要求で省略 → 対象 resource `[A, B]`。トークン要求で省略 → `invalid_target`、`resource=A` → audience `[A]`、`resource=A&resource=B` → `[A, B]`。
- 許可リスト `[A]`、どこでも省略 → audience `[A]`（従来の JWT と同じ）。
- 許可リスト `[]`（不透明トークン）、どこでも省略 → audience `[]`。`resource=A` → `invalid_target`。Introspection は `active: false`。
- 対象 resource `[A, B]` のグラントで、許可リストを `[A]` に変えたあと、`refresh_token` で `resource=A` → 発行できる、`resource=B` → `invalid_target`、省略 → `invalid_target`（候補が 2 件）。
- 保存済み同意 `scope=read, resources=[A]`、機密クライアントが `scope=read&resource=A` → 画面なしでコード発行。`resource=B`（許可リストにある）→ 画面が出る。
- Introspection 用クライアント `introspection_resources=[A]`: audience `[A, B]` のトークン → `active: true`、`aud` は `["A","B"]`。audience `[B]` → `active: false`。

## 6. タスク計画

```mermaid
graph LR
  T2 --> T1
  T1 --> T3
  T3 --> T4
  T4 --> T5
  T5 --> T6
```

実装順は T2 → T1 → T3 → T4 → T5 → T6（T1 と T2 は同じマイグレーションと適合テストの一覧を直すので、T2 を先にする）。

各タスクのコミットは `feat(...)!:`（T6 は `docs:`）にし、本文に `Refs #28` を付ける。各タスクは自分が変えた公開 API の CHANGELOG（`### Changed`／`### Added`）の行を足す。

### T2. クライアントの許可リストと `introspection_resources`

- 依存: なし
- 対象: `crates/domain/src/client/client.rs`、`crates/adapter-postgres/migrations/0010_resource_indicators.sql`（新規。clients の 1 行だけ）、`crates/adapter-postgres/src/lib.rs`（`Migration::new(10, …)` の登録）、`crates/adapter-postgres/src/client.rs`、`crates/testkit/src/store.rs`、`crates/testkit/src/conformance/cases.rs`・`crates/testkit/tests/in_memory_conformance.rs`（§4.3 の T2 のケース）、`crates/application/src/admin/mod.rs`、`crates/server/src/cli/{client,output}.rs`、`crates/server/src/serve.rs`、既存の fixture（`crates/application/tests/introspection.rs`・`crates/application/tests/admin.rs`・`crates/server/tests/cli.rs`・`crates/testkit/src/conformance/cases.rs` の `client_introspection_allowed_roundtrip` など、`introspection_allowed` を真にしてクライアントを作る箇所すべて）、`CHANGELOG.md`
- 内容: §4.1・§4.4。既存の不変条件のテストと CLI の help 文の書き換え、既存の fixture に `introspection_resources` を 1 件足すことを含む。F-1・F-2・F-16・F-17、N-2 (e)(f)
- 完了条件: 不変条件の単体テスト（§4.1 の表の各行と判定の順序、`opaque` で 0 件・1 件・10 件・11 件、`jwt` で 0 件・11 件、`introspection_allowed` で 0 件・1 件・10 件・11 件、`introspection_allowed = false` で 1 件、重複、`introspection_resources` が空の既存クライアントの名前だけの `update` が失敗すること）、適合テスト `client_introspection_resources_roundtrip`（in-memory と PostgreSQL）、CLI のテスト（作成・更新・クリア・両方指定のエラー・出力）、`introspection_clients_without_resources` のテスト（空のクライアントだけを返す）が通る
- 検証: N-3 のコマンド

### T1. エンティティに対象 resource と audience を持たせる

- 依存: T2
- 対象: `crates/domain/src/authorization/{request,code,consent}.rs`、`crates/domain/src/token/{grant,access_token}.rs`、`crates/adapter-postgres/migrations/0010_resource_indicators.sql`（§4.3 の残りの行を足す）、`crates/adapter-postgres/src/{authorization_request,authorization_code,consent,grant,access_token}.rs`、`crates/adapter-postgres/tests/postgres.rs`（`migrate_0010_…`）、`crates/testkit/src/store.rs`、`crates/testkit/src/conformance/cases.rs`・`crates/testkit/tests/in_memory_conformance.rs`（§4.3 の T1 のケース）、`crates/application/src/support.rs`（`consent.granted` の detail）、呼び出し元（`crates/application/` のコンパイルを通すための最小の変更）、`CHANGELOG.md`
- 内容: §4.2 のフィールド・コンストラクタ・`covers`・`extend`・`AccessToken::issue` の検査と、§4.3 の永続化。application の呼び出し元は、この時点では従来の挙動を保つ値を渡す: 認可要求の `resources` はクライアントの `access_token_audiences()` の全件、`Consent::grant`・`extend` は `request.resources()`、`covers` は従来どおりの結果になるよう `request.resources()` ではなく空（`&[]`）、`client_credentials`・jwt-bearer のグラントの対象 resource は `access_token_audiences()` の全件、全グラントのアクセストークンの audience は「`access_token_audiences()` のうち `grant.resources()` にあるもの（`access_token_audiences()` の順）」（JWT の `aud` もこの値から作る。`issue_access_jwt` の `aud` の作り方はこの時点で §4.6 のとおり `audiences` 引数からにする。空なら従来どおり `Server` エラー）。F-7・F-13・F-18
- 完了条件: domain の単体テスト（`covers` の scope・resource の組み合わせ、`extend` の順序、`AccessToken::issue` が grant にない audience を `InvalidState("audiences exceed the grant")` で拒むこと）、適合テスト `resource_indicator_records_roundtrip`（in-memory と PostgreSQL）、`migrate_0010_backfills_grant_resources_from_client_audiences`（pg-tests）が通る。既存のテストが全部通る
- 検証: N-3 のコマンド

### T3. 認可エンドポイントの `resource` と同意

- 依存: T1
- 対象: `crates/application/src/support.rs`（`collect_repeated`）、`crates/application/src/authorization/{mod,params,error}.rs`、`crates/http/src/{authorize,consent,screens}.rs`、`crates/http/templates/consent.html`、`crates/http/src/snapshots/`（resource ありの新しいスナップショット）、`CHANGELOG.md`
- 内容: §4.5・§5.1・§5.2。T1 で置いた暫定の値（認可要求の `resources` を全件にする、`covers` に空を渡す）を、§5.2 の決定と `request.resources()` に置き換える。F-3〜F-7
- 完了条件: application の統合テスト（§5.7 の認可要求に関する例、不正な値・許可リストにない値でのリダイレクトと `state`・`iss`、`resource` の繰り返しが `invalid_request` にならないこと、保存済み同意が resource を覆うときだけ画面を省くこと、公開クライアントは毎回画面）、HTTP のテスト（`GET`・`POST /authorize` で `resource` を複数渡せる）、同意画面のスナップショットが通る
- 検証: N-3 のコマンド

### T4. トークンエンドポイントの `resource` と audience

- 依存: T3
- 対象: `crates/application/src/token/{mod,request,error,target}.rs`（`target.rs` は新規）、`crates/application/src/token/access_jwt.rs`（`aud` の作り方）、`crates/http/src/{token,oauth_error,introspect,revoke}.rs`（`invalid_target` の変換と網羅的な match）、`CHANGELOG.md`
- 内容: §4.6・§5.3・§5.4。T1 で置いた暫定の値（audience を許可リストとグラントの共通部分にする）を `resolve_audiences` に置き換える。`token.issued` の監査の `audience`。F-8〜F-12
- 完了条件: `resolve_audiences` の単体テスト（§5.3 の各分岐と §5.4 の文言）、application の統合テスト（§5.7 のトークン要求に関する例を全グラントで、`invalid_target` のときに認可コードが未使用のまま残り何も保存されないこと、使用済みコードに不正な `resource` を付けると `invalid_grant`（リプレイ検知が先）になること、JWT の `aud` の形、リフレッシュで別の部分集合を選べること、許可リストから外した値の扱い、`token.issued` の `audience`）、HTTP のテスト（`400` と `error=invalid_target`、§5.4 の理由ごとの `error_description`）が通る
- 検証: N-3 のコマンド

### T5. Introspection の audience による絞り込み

- 依存: T2、T4
- 対象: `crates/application/src/token/mod.rs`（`introspect_for`）、`crates/application/src/token/request.rs`（`IntrospectedToken.audiences` の doc コメント）、関連するテスト、`CHANGELOG.md`
- 内容: §4.7。F-14・F-15
- 完了条件: application の統合テスト（§5.7 の Introspection の例、audience が空のトークン、`introspection_resources` が空の呼び出し元、不透明トークンでも絞られること、JWT 応答でも同じ判定）、HTTP の既存テストの期待値の更新が通る
- 検証: N-3 のコマンド

### T6. ドキュメント

- 依存: T5
- 対象: `docs/security/rfc8707.md`（新規。既存のチェックリストと同じ形で RFC 8707 の各節の要件と対応状況）、`docs/security/rfc9068.md`（§3 の Gap(#28) を解消）、`docs/security/rfc9700.md`（§2.3・§4.10.2・§4.14.2 の行と「Audience restriction」の節、凡例の `Planned (#28, RFC 8707)`）、`docs/security/rfc9701.md`（§5 の Gap を解消）、`docs/security/rfc7662.md`（§4 の audience の Gap を解消）。`rfc9701.md` の §5 SHOULD（scope の絞り込み）と `rfc7662.md` の scope の行は Gap のまま残し、参照を `#28` から「別 Issue（未起票）」に付け替える、`README.md`（対応機能、「not narrowed by audience yet (#28)」と「Not supported」の `resource` の削除、N-4 の移行手順）、`docs/getting-started.md`（Introspection 用クライアントの作成例に `--introspection-resource`、`--introspection-allowed false` の更新例に `--clear-introspection-resources`）、`docs/design/authorization-server/README.md`（ロードマップに「済」の行）、`docs/design/authorization-server/http.md`（`/authorize` と `/token` のエラー表に `invalid_target`、メトリクス表の `result` に `invalid_target`）、`CHANGELOG.md`（`### Added` に RFC 8707 の項目。T1〜T5 の行との重複を整理）、本書の状態を「実装済み」に
- 内容: N-2・N-4。scope の絞り込みの別 Issue の番号は PR 作成時に起票して書き足す（それまでは「別 Issue（未起票）」と書く）
- 完了条件: N-4 の記述がある。次の `rg` が 0 件（新規の `rfc8707.md` は対象外）:

```sh
rg -n -i 'Gap \(?#28|Planned \(#28|planned in #28|not narrowed by audience|the `resource` parameter' docs/security README.md -g '!rfc8707.md'
```
- 検証: 目視と上の `rg`

## 7. 未決事項

なし。
