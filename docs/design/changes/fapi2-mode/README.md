# FAPI モード（クライアント単位の `security_profile = "fapi2"`）設計書

- 状態: レビュー済み
- 最終更新: 2026-12-10
- 関連: [#40](https://github.com/ryoshrimp/komainu/issues/40)（FAPI 2.0 Security Profile に対応する）、[#266](https://github.com/ryoshrimp/komainu/issues/266)（アサーションの `aud` を issuer の文字列に限る）、[#267](https://github.com/ryoshrimp/komainu/issues/267)（PAR で `redirect_uri` を必須にする）、[#268](https://github.com/ryoshrimp/komainu/issues/268)（RS256 を拒む）、[準拠表と FAPI モードの単位の設計書 §5](../fapi2-security-profile/README.md#5-fapi-モード決定実装は次の-pr)、[FAPI 2.0 Security Profile の準拠表](../../../security/fapi2-security-profile.md)、[HAIP の準拠表](../../../security/haip.md)

## 1. 概要

[前の設計書の §5](../fapi2-security-profile/README.md#5-fapi-モード決定実装は次の-pr) で決めた FAPI モードを実装する。クライアントに `security_profile = "fapi2"` を持たせ、管理 CLI、動的クライアント登録（DCR）、Client ID Metadata Document（CIMD）から付けられるようにし、そのクライアントに登録時と要求時の制約をかける。同じ PR で、準拠表のギャップ #266（アサーションの `aud`）、#267（PAR の `redirect_uri`。Wallet も）、#268（RS256）を閉じ、準拠表と HAIP の準拠表の該当行を直す。

本書は前の設計書の §5 を契約の出発点にし、実装で決める必要があった点（§2.5 の「前の設計書との違い」）と、コンポーネントごとの契約、タスク計画を書く。§5 と本書が食い違うときは本書を優先する。

## 2. 要件

### 2.1 利用者と目的

- FAPI 2.0 に沿った認可サーバーを komainu で立てる運用者。1 つのクライアントに `fapi2` を付けるだけで、FAPI 2.0 Security Profile の認可サーバーの要件がそのクライアントにかかり、外し忘れや設定のずれが起きない。
- 同じサーバーに同居する HAIP の Wallet と MCP の公開クライアント。`fapi2` を付けなければ今のまま動く（#267 の Wallet の分を除く）。

### 2.2 スコープ

- やること
  - ドメインの型 `SecurityProfile`、クライアントの属性、保存（マイグレーション）、管理 CLI、DCR、CIMD（§5.1〜§5.4）。
  - 登録時の制約と正規化（§5.1 の不変条件、§5.2〜§5.4 の入口ごとの既定値）。
  - 要求時の制約: 認可コードと `request_uri` の有効期間の上限、DPoP の Proof の `iat` の許容幅、アサーションの `aud`（#266）、PAR の `redirect_uri`（#267）、RS256 の拒否（#268）（§5.5〜§5.8）。
  - 文書: FAPI 2.0 の準拠表、HAIP の準拠表、`docs/security/README.md`、ルートの `README.md`、`CHANGELOG.md`、`docs/getting-started.md`、サイト（§5.9）。
- やらないこと
  - mTLS（RFC 8705）、PS256 と EdDSA、OpenID Connect、FAPI 2.0 Message Signing（#41）。
  - #269（303 のリダイレクト）。FAPI モードと独立に直す。
  - サーバー全体で `fapi2` を強制する設定、DCR のクライアントに `fapi2` を強制する登録ポリシー。
  - メタデータ（RFC 8414）の変更。`*_signing_alg_values_supported` などはサーバー全体の値のまま。
  - リソースサーバー（`komainu-resource-server`）の DPoP の検査。
  - FAPI 2.0 の適合テストの実行（#40 の別の項目）。
  - Wallet Attestation の PoP の署名アルゴリズム。HAIP §4 がクライアント認証を置き換えるので FAPI の対象外。
  - 領域の設計書（`docs/design/clients/` など）への転記。マイルストーンの区切りで行う。
  - #40 のチェックボックスの更新と、Issue のクローズ。

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | クライアントに `security_profile` を持たせ、保存できる | `fapi2` を付けて作ったクライアントを読み直すと `security_profile` が `fapi2`。既存の行は `NULL`（制約なし） |
| F-2 | 管理 CLI で付け外しできる | `client create --security-profile fapi2` で付き、`client update --security-profile none` で外れる。`client show --output json` と `client list --output json` に `security_profile`（`"fapi2"` か `null`）が出る |
| F-3 | DCR で付けられ、外せない | §5.3 の受け入れ条件 |
| F-4 | CIMD で付けられ、外せない | §5.4 の受け入れ条件 |
| F-5 | 登録時に FAPI の値を強制する | `fapi2` のクライアントは、機密クライアント、`private_key_jwt`、`dpop_bound_access_tokens = true`、`require_pushed_authorization_requests = true`、`access_token_signing_alg = ES256`、`introspection_signed_response_alg = ES256` である。違反する明示の値は登録・更新の失敗になる（§5.1） |
| F-6 | 認可コードと `request_uri` の有効期間に上限をかける | `oauth.authorization_code_ttl_secs = 300` で、FAPI クライアントのコードは 59 秒後に使え 60 秒後に `invalid_grant`、他は 299 秒後に使え 300 秒後に `invalid_grant`（期限は `now >= expires_at` で切れる）。`oauth.pushed_authorization_request_ttl_secs = 600` で、FAPI クライアントの `/par` の `expires_in` は 599 |
| F-7 | DPoP の Proof の `iat` の許容幅を 10〜60 秒に収める | `dpop.iat_leeway_secs = 120` で、FAPI クライアントの `/token` に `iat` が 90 秒先の Proof は `400 invalid_dpop_proof`。`dpop.iat_leeway_secs = 5` で、FAPI クライアントの 8 秒先の Proof は通り、FAPI でないクライアントの 8 秒先の Proof は `400 invalid_dpop_proof` |
| F-8 | アサーションの `aud` を issuer の文字列に限る（#266） | FAPI クライアントの `aud` が `{issuer}/token` なら `401 invalid_client`（監査の reason `audience`）、issuer の文字列なら通り、`[issuer]` の配列なら `401 invalid_client`（reason `audience`）。FAPI でないクライアントは今のまま |
| F-9 | PAR で `redirect_uri` を必須にする（#267） | FAPI クライアントと、認証方式が `attest_jwt_client_auth`・`attest_jwt_client_auth_dpop` のクライアントの `redirect_uri` のない `/par` は `400 invalid_request`（`redirect_uri is required for this client`）。属性のない `private_key_jwt` のクライアントは、登録が 1 つなら今のとおり通る |
| F-10 | RS256 を拒む（#268） | FAPI クライアントの RS256 のクライアントアサーションは `401 invalid_client`（reason `algorithm_not_allowed`）、RS256 の jwt-bearer のアサーションは `400 invalid_grant`（`assertion.rejected` の reason `algorithm_not_allowed`）、RS256 の DPoP の Proof は `400 invalid_dpop_proof`、`fapi2` を付ける DCR の RS256 のソフトウェアステートメントは `400 invalid_software_statement` |
| F-11 | 文書が実装に合う | §5.9 の更新がされ、リンクチェックとサイトのビルドが通る |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 互換性 | `security_profile` のないクライアントの振る舞いは、F-7 の「認証前の許容幅」（§5.6）と F-9 の Wallet の分を除いて変わらない | 既存のテストがそのまま通る（期待値を変えたテストは §5.6 と §5.7 の分だけ） |
| N-2 | 検査 | CLAUDE.md の確認がすべて通る | `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run --workspace --features pg-tests`、`cargo test --doc --workspace --features pg-tests` |
| N-3 | 文書 | リンクとサイト | `python3 -I scripts/check_md_links.py docs/security/*.md README.md docs/getting-started.md CHANGELOG.md`、`cd site && npm ci && npm run build && npm run check:links` |

### 2.5 前提と制約

- 規約は CLAUDE.md と `docs/security/README.md` に従う。準拠表、README、CHANGELOG、手引きは英語。
- 前の設計書の §5 との違い（実装の調査で決めた点）
  - CLI の入力の違反の終了コードは **2**（既存の `AdminError::Invalid` などと同じ `Exit::usage`）。§5.3 の「終了コード 1」は誤り。
  - CLI の `--introspection-signed-response-alg` の今の既定値は `ES256`（§5.3 の「既定値 `RS256`」は `--access-token-signing-alg` だけが正しい）。どちらも `Option` にする（§5.2）。
  - RS256 の拒否は、クライアントアサーションと DPoP の Proof に加え、FAPI クライアントの jwt-bearer のアサーションと、`fapi2` を付ける DCR のソフトウェアステートメントにもかける（ユーザーの決定）。
  - DPoP の Proof はクライアント認証の前に検証されるので、許容幅を 2 段で確かめる（§5.6。ユーザーの決定）。
  - RS256 のアサーションの監査の reason は新しい `algorithm_not_allowed`（ユーザーの決定）。

## 3. 全体構成

| コンポーネント | 責務 | 配置 | 詳細 |
|---|---|---|---|
| ドメイン | `SecurityProfile`、クライアントの属性、FAPI の不変条件、外せない規則 | `crates/domain/src/client/` | §5.1 |
| 保存 | `clients.security_profile` 列 | `crates/adapter-postgres/` | §5.1 |
| 管理 | `RegisterClient`・`ClientView`、CLI | `crates/application/src/admin/`、`crates/server/src/cli/` | §5.2 |
| DCR | メンバーの読み取り、既定値、ソフトウェアステートメントの `alg` | `crates/application/src/registration/` | §5.3 |
| CIMD | メンバーの読み取り、既定値 | `crates/application/src/client_metadata/` | §5.4 |
| 有効期間 | コードと `request_uri` の上限 | `crates/application/src/authorization/` | §5.5 |
| DPoP | 許容幅と `alg` | `crates/application/src/token/mod.rs`、`authorization/pushed.rs` | §5.6 |
| PAR | `redirect_uri` 必須 | `crates/application/src/authorization/pushed.rs` | §5.7 |
| アサーション | `aud` と `alg` | `crates/application/src/assertion/verify.rs`、`token/mod.rs` | §5.8 |
| 文書 | 準拠表など | `docs/`、`README.md`、`CHANGELOG.md`、`site/` | §5.9 |

### 3.1 技術選定

該当なし（既存のクレートだけを使う）。

### 3.2 主要な流れ

- 登録: 入口（CLI、DCR、CIMD）が `fapi2` を読み、省略された項目に FAPI の既定値を入れて `NewClient` を作る。ドメインの `check_invariants` が FAPI の不変条件を確かめ、明示の違反はここで失敗する。更新はドメインの `Client::update` が省略された項目に FAPI の値を書き込む。
- `/token`: DPoP の Proof を認証の前に広い許容幅で検証 → クライアント認証（FAPI ならアサーションの `alg` と `aud` を絞る）→ 認証したクライアントで Proof の `alg` と許容幅を確かめ直す → グラントの処理（jwt-bearer なら `alg` を絞る）。
- `/par`: `/token` と同じ順で Proof と認証 → `redirect_uri` 必須の確認 → `validate_request` → `expires_in` に上限。
- `/authorize` の完了: コードの有効期間に上限。

## 4. コンポーネント間の契約

### 4.1 ドメインの公開 API（`komainu_domain`）

```rust
/// The security profile of a client (FAPI mode). `None` on a client: no profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SecurityProfile {
    /// FAPI 2.0 Security Profile.
    Fapi2,
}

impl SecurityProfile {
    pub fn as_str(&self) -> &'static str; // "fapi2"
}

impl FromStr for SecurityProfile {
    type Err = DomainError;
    // "fapi2" だけを受ける（大文字小文字を区別する）。他は
    // DomainError::invalid("security_profile", "unknown value")。
}
```

- `crates/domain/src/client/client.rs` に置き、`client/mod.rs` と `lib.rs` から再輸出する（`AccessTokenFormat` と同じ）。
- `NewClient`、`ClientRecord` に `pub security_profile: Option<SecurityProfile>` を足す。`Client` には同名の非公開フィールドと `pub fn security_profile(&self) -> Option<SecurityProfile>` を足す。
- `ClientUpdate` に `pub security_profile: Option<Option<SecurityProfile>>` を足す（外側の `None` は変えない、`Some(None)` は外す、`Some(Some(Fapi2))` は付ける）。`ClientUpdate` の `Default` では `None`。

### 4.2 FAPI の値（共通の定数）

FAPI クライアントにかける値は次のとおり。実装はドメインに定数か関数で 1 か所に置き、アプリケーション層もそれを使う。

| 項目 | 値 |
|---|---|
| クライアントの種類 | `ClientType::Confidential` |
| 認証方式 | `TokenEndpointAuthMethod::PrivateKeyJwt` |
| `dpop_bound_access_tokens` | `true` |
| `require_pushed_authorization_requests` | `true` |
| `access_token_signing_alg` | `SigningAlgorithm::Es256`（アクセストークンの形式が opaque でも） |
| `introspection_signed_response_alg` | `SigningAlgorithm::Es256` |
| 認可コードの有効期間の上限 | 60 秒 |
| `request_uri` の `expires_in` の上限 | 599 秒 |
| DPoP の Proof の `iat` の許容幅 | `dpop.iat_leeway_secs` を 10〜60 秒に収めた値 |
| 受け付ける JWS の `alg` | `ES256` だけ |

### 4.3 エラーと応答の一覧

| 場面 | 違反 | 応答 |
|---|---|---|
| CLI の `create`・`update` | 不変条件、外せない規則以外のすべて | 終了コード 2、標準エラーに `invalid input: client invariant violated: ...` などの既存の形のメッセージ |
| DCR の登録・更新 | 不変条件、値の形、外せない規則 | `400 invalid_client_metadata`、`error_description` に最初の違反 |
| DCR | RS256 のソフトウェアステートメント（`fapi2` の結果のとき） | `400 invalid_software_statement`、監査 `registration.rejected` の reason `software_statement_invalid` |
| DCR・CIMD | JWT 形式で `signing.algorithms` に `ES256` がない | DCR は `400 invalid_client_metadata`（`access token signing algorithm is not enabled: ES256`）、CIMD は `TerminalReason::InvalidDocument` |
| CIMD の取り込み・更新 | 不変条件、値の形、外せない規則 | `TerminalReason::InvalidDocument`（既存の文書の検証の失敗と同じ扱い） |
| `/token`・`/par`・`/revoke`・`/introspect` | RS256 のクライアントアサーション | `401 invalid_client`、監査 `client_authentication.failed` の reason `algorithm_not_allowed` |
| 同上 | アサーションの `aud` が issuer の文字列でない | `401 invalid_client`、reason `audience` |
| `/token`・`/par` | Proof の `alg` が ES256 でない、`iat` が許容幅の外 | `400 invalid_dpop_proof` |
| `/token`（jwt-bearer） | RS256 のアサーション | `400 invalid_grant`、監査 `assertion.rejected` の reason `algorithm_not_allowed` |
| `/par` | `redirect_uri` がない（FAPI・Wallet） | `400 invalid_request`、`redirect_uri is required for this client` |

## 5. コンポーネント詳細

### 5.1 ドメインと保存

#### 不変条件

`Client::check_invariants` の最後に次を足す。`security_profile == Some(Fapi2)` のとき、§4.2 の「クライアントの種類」から「`introspection_signed_response_alg`」までの 6 項目のどれかが違えば `DomainError::ClientInvariant` で失敗する。メッセージは項目ごとに 1 つ（例: `fapi2 client must use private_key_jwt`、`fapi2 client must have dpop_bound_access_tokens`、`fapi2 client must require pushed authorization requests`、`fapi2 client must use ES256 for access_token_signing_alg`、`fapi2 client must use ES256 for introspection_signed_response_alg`）。公開クライアントは認証方式が `none` なので、種類の違反は認証方式の検査（`fapi2 client must use private_key_jwt`）で出る。種類の検査は別に足さない。検査の順は表の順とし、最初の違反だけを返す。

`register`、`register_dynamic`、`register_from_metadata_document`、`replace_registration`、`refresh_metadata_document`、`update` はすべて `check_invariants` を通るので、どの入口でも同じ規則になる。`from_record` は確かめない（今のまま）。

#### 更新の正規化（`Client::update`）

更新後の `security_profile`（`update.security_profile.unwrap_or(self.security_profile)`）が `Some(Fapi2)` のとき、次の 4 項目は `update` の値が `None`（省略）なら FAPI の値を書き込む（保存済みの値は見ない）。`Some(値)` ならその値を使う（違反なら不変条件で失敗）。

- `dpop_bound_access_tokens` → `true`
- `require_pushed_authorization_requests` → `true`
- `access_token_signing_alg` → `ES256`
- `introspection_signed_response_alg` → `ES256`

認証方式は書き換えない（省略なら保存済みの値で判定する）。`Some(None)` で外したときは何も書き換えない（書き込んだ値は残る）。

#### 外せない規則

- `replace_registration`（RFC 7592 の更新）: `self.security_profile == Some(Fapi2)` で `new.security_profile != Some(Fapi2)` なら `DomainError::invalid("security_profile", "cannot be removed")`（表示は `invalid security_profile: cannot be removed`。DCR の `error_description` もこの文）。検査は `id` の確認の直後、`client_type` と認証方式の系統（`family`）の確認より前に置く（`security_profile` を省いた PUT は FAPI でない既定値で `client_secret_basic` になりうるので、先に系統で失敗させない）。
- `refresh_metadata_document`（CIMD の再取得）: 同じ条件で同じエラー（`id` の確認の直後）。呼び出し側は既存のとおり `TerminalReason::InvalidDocument` にする。
- `update`（管理）: 外せる。ただし CIMD のクライアントは既存の `ensure_metadata_document_immutable` で管理の更新ができないので、運用者も CLI では外せない。このため CIMD のクライアントからは `fapi2` を外せない（ユーザーの決定）。文書から外すと再取得のたびに `InvalidDocument` になって使えなくなるだけで、属性は残る。使うのをやめるには削除する（論理削除なので、cleanup が `cleanup.grace_secs` の後に行ごと消すまで同じ URL は使えない。消えた後は文書から取り込み直し、文書が `security_profile` を持たなければ FAPI でないクライアントになる）。これを §5.9 の文書に書く。

#### 保存

- マイグレーション `crates/adapter-postgres/migrations/0029_client_security_profile.sql`:

  ```sql
  -- #40: FAPI mode. NULL: no profile.
  ALTER TABLE clients
      ADD COLUMN security_profile text
          CHECK (security_profile IS NULL OR security_profile IN ('fapi2'));
  ```

- `crates/adapter-postgres/src/lib.rs` の `Migrator` に 29 番 `client_security_profile` を足す。
- `crates/adapter-postgres/src/client.rs` の SELECT の列、INSERT、UPDATE、行の読み取りに `security_profile` を足す。読み取りは `Option<String>` を `SecurityProfile::from_str` で変換し、失敗はストアの既存の変換失敗と同じ扱い。

#### 受け入れ条件

- `fapi2` で認証方式が `client_secret_basic` の `NewClient` は `register` で失敗する。`dpop_bound_access_tokens = false`、`require_pushed_authorization_requests = false`、`access_token_signing_alg = RS256`、`introspection_signed_response_alg = RS256` のそれぞれでも失敗する。
- `fapi2` の `private_key_jwt` のクライアントに `ClientUpdate { dpop_bound_access_tokens: Some(false), .. }` は失敗し、`ClientUpdate::default()`（何も変えない）は成功する。
- 属性のない `private_key_jwt` のクライアント（DPoP `false`、署名 `RS256`）に `security_profile: Some(Some(Fapi2))` だけの更新をすると、DPoP、PAR が `true`、2 つの署名が `ES256` になる。同じ更新を `client_secret_basic` のクライアントにすると失敗する。
- `fapi2` のクライアントに `security_profile: Some(None)` の更新をすると外れ、DPoP などは `true` のまま。CIMD のクライアントへの同じ更新は既存の `InvalidState` で失敗する。
- `fapi2` の動的クライアントの `replace_registration` に `security_profile: None` の `NewClient` を渡すと `security_profile` のエラー。CIMD のクライアントの `refresh_metadata_document` でも同じ。
- Postgres に `fapi2` のクライアントを保存して読み直すと `fapi2`。`NULL` の行は `None`（`pg-tests`）。

### 5.2 管理（`AdminService` と CLI）

#### `AdminService`

- `RegisterClient` に `pub security_profile: Option<SecurityProfile>` を足し、`NewClient` に渡す。正規化はしない（既定値は CLI が決める。§5.2 の CLI）。
- `ClientView` に `pub security_profile: Option<SecurityProfile>` を足す。
- `register_client` と `update_client` の既存の検査（`check_enabled`、`check_keys`、`check_access_token_alg`、`check_introspection_alg`）はそのまま。`fapi2` で JWT 形式のクライアントは、`signing.algorithms` に `ES256` がなければ既存の `check_access_token_alg` で `AdminError::AccessTokenAlgorithmNotEnabled(Es256)` になる。

#### CLI（`crates/server/src/cli/client.rs`、`output.rs`）

- `create`
  - `--security-profile <fapi2>`（`value_parser = ["fapi2"]`）。
  - `fapi2` のときの既定値: `--auth-method` を省けば、`--type` によらず `private_key_jwt`（`--type public` と一緒なら、ドメインの不変条件の違反で終了コード 2）。`--dpop-bound-access-tokens` を省けば `true`。`--require-pushed-authorization-requests` は値を取らないフラグなので、`fapi2` なら常に `true`。
  - `--access-token-signing-alg` と `--introspection-signed-response-alg` から clap の既定値を外して `Option<String>` にする。省略時は、`fapi2` なら `ES256`、そうでなければ今の既定値（`--access-token-signing-alg` は `RS256`、`--introspection-signed-response-alg` は `ES256`）。
  - 鍵の要否の検査（`private_key_jwt` なら `--jwks-file` か `--jwks-uri` が要る）は、既定値を決めた後の認証方式で行う。`fapi2` で鍵がなければ今と同じ終了コード 2 のメッセージ。
  - 明示の違反（`--auth-method client_secret_basic`、`--type public`、`--dpop-bound-access-tokens false`、`RS256` の明示）は CLI では弾かず、ドメインの不変条件の違反として終了コード 2 になる。
- `update`
  - `--security-profile <fapi2|none>`。`none` は `Some(None)`、`fapi2` は `Some(Some(Fapi2))`、省略は `None`。`none` は `FromStr` に渡さない。
- 出力
  - `ClientJson`（`show` と `list` の `--output json`）に `security_profile: Option<&'static str>`（`null` か `"fapi2"`）。位置は `require_pushed_authorization_requests` の後。
  - `print_client_details`（`show --output text`）に `security_profile: <値>` の行。なければ値を空にする（`security_profile: `）。位置は `require_pushed_authorization_requests` の行の後。
  - `client list --output text` には足さない。

#### 受け入れ条件

- `client create --name x --security-profile fapi2 --jwks-file <ES256 の JWK Set> --redirect-uri https://c.example/cb` が成功し、`show --output json` が `auth_method = private_key_jwt`、`dpop_bound_access_tokens = true`、`require_pushed_authorization_requests = true`、`access_token_signing_alg = ES256`、`introspection_signed_response_alg = ES256`、`security_profile = "fapi2"` を示す。
- 同じ要求に `--auth-method client_secret_basic` を足すと終了コード 2。`--dpop-bound-access-tokens false` でも 2。`--access-token-signing-alg RS256` でも 2。
- `client update <id> --security-profile none` で `security_profile` が `null` になり、他の値はそのまま。
- `client create` を `--security-profile` なしで実行したときの値は今と同じ（`access_token_signing_alg = RS256`、`introspection_signed_response_alg = ES256`）。
- `show --output text` に `security_profile:` の行がある。

### 5.3 動的クライアント登録

#### メンバー

- `security_profile`（文字列、省略可）。`"fapi2"` 以外の文字列は `400 invalid_client_metadata`（`invalid security_profile: unknown value` など `DomainError` の文）。文字列でなければ `security_profile must be a string`（既存の `string` の読み取り）。
- ソフトウェアステートメントのクレームにも書ける（既存の `software_statement::apply` がメンバーを上書きするので、追加の処理は要らない）。

#### 既定値（`validate::validate`）

`security_profile` が `fapi2` のとき:

- `token_endpoint_auth_method` を省けば `private_key_jwt`（`fapi2` でなければ今のとおり `client_secret_basic`）。明示の値はそのまま使い、違反は不変条件で失敗する。`private_key_jwt` で `jwks`・`jwks_uri` がなければ既存の `private_key_jwt requires jwks or jwks_uri`。
- `dpop_bound_access_tokens`、`require_pushed_authorization_requests` を省けば `true`。明示の `false` はそのまま（不変条件で失敗）。
- `access_token_signing_alg` と `introspection_signed_response_alg` は、ポリシー（`registration.access_token_signing_alg`）によらず `ES256`。
- `NewClient.security_profile` に `Some(Fapi2)`。

#### 検査（`RegistrationService::register` と `update`）

- `validate` の後に、ソフトウェアステートメントの `alg` を確かめる: `fapi2` の結果で、ステートメントがあり、その JWS の `alg` が `ES256` でなければ、`reject_software_statement(ctx, ..., Rejection::Invalid)` と同じく監査して `400 invalid_software_statement` を返す。既存の拒否と同じく、`drop(uow)` してから `reject_software_statement(ctx, client_id, Rejection::Invalid)` を呼ぶ（登録では `client_id` は `None`、更新では `Some(&id)`。初期アクセストークンの消費と行ロックは戻る）。このため `software_statement::Verified` に `pub alg: Algorithm`（`jws::verify` の結果のヘッダーの `alg`）を足す。
- `fapi2` の結果で、ポリシーの `access_token_format` が `jwt` で、`deps.config.signing` が `None` か、その `algorithms()` に `ES256` がなければ、`AdminError::AccessTokenAlgorithmNotEnabled(SigningAlgorithm::Es256)` を `RegistrationError` に変換して返す（既存の `From<AdminError>` で `400 invalid_client_metadata`）。この検査は `admin/checks.rs` に `pub(crate) fn check_profile_signing(config: &ApplicationConfig, profile: Option<SecurityProfile>, format: AccessTokenFormat) -> Result<(), AdminError>` として置き、CIMD も使う。`Dependencies` ではなく `ApplicationConfig::signing` を見るのは、CIMD の `interpret` が `config` しか持たないため（本番の組み立てと testkit では `deps.signing_keys` の設定と同じ値）。
- 外せない規則はドメイン（§5.1）。`replace_registration` の `DomainError` は既存の `validate::domain_error` で `400 invalid_client_metadata` になる。

#### 応答

`metadata::client_information` に、`security_profile` が付いていれば `"security_profile": "fapi2"` を入れる。なければメンバーを出さない。登録・読み出し・更新の応答で共通。

#### 受け入れ条件

- `security_profile = "fapi2"`、`token_endpoint_auth_method = "client_secret_basic"` の登録は `400 invalid_client_metadata`。
- `security_profile = "fapi2"`、`token_endpoint_auth_method` なし、`jwks` ありの登録は成功し、応答と保存されたクライアントが `private_key_jwt`、`dpop_bound_access_tokens = true`、`require_pushed_authorization_requests = true`、2 つの署名アルゴリズム `ES256`、`security_profile = "fapi2"` になる。
- `security_profile = "fapi2"`、`dpop_bound_access_tokens = false` の登録は `400 invalid_client_metadata`。
- `security_profile = "fapi3"` と `security_profile = 1` の登録は `400 invalid_client_metadata`。
- `fapi2` のクライアントの RFC 7592 の更新で `security_profile`（と `token_endpoint_auth_method`）を省くと `400 invalid_client_metadata`、`error_description` は `invalid security_profile: cannot be removed`。`"fapi2"` を入れると成功する。
- RS256 で署名したソフトウェアステートメントに `"security_profile": "fapi2"` を入れた登録は `400 invalid_software_statement`。ES256 なら成功する。`security_profile` のない登録の RS256 のステートメントは今のとおり通る。
- `registration.access_token_format = "jwt"` で `signing.algorithms = ["RS256"]` のサーバーへの `fapi2` の登録は `400 invalid_client_metadata`。

### 5.4 Client ID Metadata Document

`document::interpret` を次のように変える。

- 最初（手順 4 の前）に `security_profile` を読む。文字列でない、または `"fapi2"` 以外なら `TerminalReason::InvalidDocument`。
- 手順 5（認証方式）: `fapi2` のとき、`token_endpoint_auth_method` と `token_endpoint_auth_methods_supported` の両方がなければ、既存どおり `none` とみなし（CIMD の MUST に従うため。`private_key_jwt` を補わない）、`fapi2` の規則に反するので `InvalidDocument`。どちらかがあるときは、候補に `private_key_jwt` があればそれを選び、なければ `InvalidDocument`（`none` は選ばない）。
- 手順 12（固定する値）: `fapi2` のとき、`dpop_bound_access_tokens` と `require_pushed_authorization_requests` は省略なら `true`（明示の `false` はそのまま。不変条件で失敗）、2 つの署名アルゴリズムはポリシー（`client_metadata_document.access_token_signing_alg`）によらず `ES256`、`security_profile` は `Some(Fapi2)`。
- `fapi2` のとき、§5.3 の `check_profile_signing(config, ...)` を `client_metadata_document.access_token_format` で呼び、失敗は `InvalidDocument`。
- 外せない規則はドメインの `refresh_metadata_document`（§5.1）。`fetch_and_store` の既存の `Err` の分岐で `InvalidDocument` になる。

#### 受け入れ条件

- `security_profile = "fapi2"`、`token_endpoint_auth_method = "private_key_jwt"`、`jwks` を持つ文書から作られたクライアントは、`private_key_jwt`、DPoP・PAR が `true`、2 つの署名が `ES256`、`security_profile = fapi2`。
- `security_profile = "fapi2"`、`token_endpoint_auth_method = "none"` の文書は InvalidDocument。認証方式のメンバーが両方ない文書（`none` とみなされる）も InvalidDocument。`dpop_bound_access_tokens = false` でも InvalidDocument。`security_profile = "other"` でも InvalidDocument。
- `fapi2` で取り込んだクライアントの文書から `security_profile` が消えて再取得されると InvalidDocument（既存の扱いで、グラントは取り消され、`/authorize`・`/par`・`/token` の応答は既存の文書の失敗と同じ）。

### 5.5 認可コードと `request_uri` の有効期間

- `AuthorizationService::issue_code` に `client: &Client` を足し、有効期間を `effective_code_ttl(config, client)` にする。`fapi2` なら `min(config.authorization_code_ttl, 60 秒)`、そうでなければ `config.authorization_code_ttl`。呼び出し元（`decide`、`proceed`）はクライアントを持っている（`decide` の `_client` を使う）。
- `PushedAuthorizationService::push` の `ttl` を、`fapi2` なら `min(config.pushed_authorization_request_ttl, 599 秒)` にする。`PushedAuthorizationRequest::create` と `expires_in` の両方に同じ値を使う。
- 上限の関数は `crates/application/src/authorization/` に置き、単体テストを付ける。

#### 受け入れ条件

- `authorization_code_ttl = 300 秒` で、FAPI クライアントのコードは発行から 59 秒後に使え、60 秒後に `invalid_grant`（`AuthorizationCode::redeem` は `now >= expires_at` で期限切れ）。FAPI でないクライアントのコードは 299 秒後に使え、300 秒後に `invalid_grant`。
- `pushed_authorization_request_ttl = 600 秒` で、FAPI クライアントの `/par` の `expires_in` は 599、FAPI でないクライアントは 600。`ttl = 60 秒` なら FAPI でも 60。

### 5.6 DPoP の Proof

#### 2 段の検査

1. 認証の前（`TokenService::check_dpop_proof`）: 許容幅 `pre_leeway = max(dpop.iat_leeway, 10 秒)` で `verify_proof` を呼ぶ。`jti` の記録の `expires_at` は `issued_at + pre_leeway`。nonce、`jti` の長さの検査は今のまま。
2. 認証の後（新しい `TokenService::check_dpop_for_client`）: 認証したクライアントについて次を確かめ、違反は `TokenError::InvalidDpopProof`。
   - 許容幅: `|iat - now| <= client_leeway`。`client_leeway` は、`fapi2` なら `dpop.iat_leeway` を 10〜60 秒に収めた値、そうでなければ `dpop.iat_leeway`。`now` は 1 段目と同じ時刻を使う。
   - `alg`: `fapi2` なら Proof の鍵の `alg` が `ES256` であること。

`check_dpop_proof` の戻り値を `Option<Jkt>` から次の型に変える。

```rust
/// A DPoP proof that passed the checks done before client authentication.
pub(crate) struct CheckedDpopProof {
    pub(crate) jkt: Jkt,
    pub(crate) alg: komainu_jose::Algorithm,
    pub(crate) issued_at: OffsetDateTime,
    /// The time the proof was checked at (the `now` of step 1).
    pub(crate) checked_at: OffsetDateTime,
}

impl TokenService {
    pub(crate) async fn check_dpop_proof(
        &self,
        proof: Option<&str>,
        endpoint: Endpoint,
    ) -> Result<Option<CheckedDpopProof>, TokenError>;

    /// Step 2. `Ok(())` when `proof` is `None`.
    pub(crate) fn check_dpop_for_client(
        &self,
        proof: Option<&CheckedDpopProof>,
        client: &Client,
    ) -> Result<(), TokenError>;
}
```

- 呼び出し: `exchange`（`/token`）と `PushedAuthorizationService::push`（`/par`）で、`authenticate_client` の直後に `check_dpop_for_client` を呼ぶ。`/par` では `PushedAuthorizationError::from_dpop` で `invalid_dpop_proof` にする。`authenticate_client` と以降の処理に渡す `Jkt` は `proof.as_ref().map(|p| &p.jkt)`。
- 振る舞いの変化（N-1 の例外）: `dpop.iat_leeway_secs` が 10 未満のサーバーで、FAPI でないクライアントの `iat` が許容幅の外・10 秒以内の Proof は、今は認証の前に `400 invalid_dpop_proof`。変更後は認証の後に `400 invalid_dpop_proof`（認証に失敗すれば `401 invalid_client`）。その `jti` は記録される。

#### 受け入れ条件

- `dpop.iat_leeway_secs = 120` で、FAPI クライアントの `/token` に `iat` が 90 秒先の Proof は `400 invalid_dpop_proof`、FAPI でないクライアントは通る。
- `dpop.iat_leeway_secs = 5` で、FAPI クライアントの 8 秒先の Proof は通り、FAPI でないクライアントは `400 invalid_dpop_proof`。
- `dpop.iat_leeway_secs = 60` で、FAPI クライアントの 60 秒先は通り、61 秒先は `400 invalid_dpop_proof`。
- FAPI クライアントの `/token` と `/par` に RS256 の Proof を送ると `400 invalid_dpop_proof`。FAPI でないクライアントは RS256 の Proof で通る。

### 5.7 PAR の `redirect_uri`（#267）

- `PushedAuthorizationService::push` で、`request` の検査（`request objects are not supported`）の直後、`dpop_jkt` の照合の前に、`params.redirect_uri.is_none()` かつ `requires_redirect_uri(&client)` なら `PushedAuthorizationError::invalid_request(non_redirectable_description(&NonRedirectableError::MissingRedirectUri))` を返す（`redirect_uri is required for this client`）。`uow` はコミットしない。
- `requires_redirect_uri(client)`: `client.security_profile() == Some(Fapi2)`、または `client.auth_method()` が `Extension` で名前が `ATTEST_JWT_CLIENT_AUTH` か `ATTEST_JWT_CLIENT_AUTH_DPOP`（`client_attestation/auth.rs` の定数）。
- `/authorize` を PAR なしで呼ぶ経路は変えない（FAPI クライアントは PAR 必須なので届かない。Wallet は HAIP の外の経路として今のまま）。

#### 受け入れ条件

F-9 のとおり。Wallet は `attest_jwt_client_auth` と `attest_jwt_client_auth_dpop` の両方で確かめる（`wallet_attestation.rs` の既存の仕組みを使う）。

### 5.8 アサーション（#266、#268）

#### クライアントアサーション（`verify_client_assertion`）

クライアントを読んだ後（`check_assertion_client` の後）、`fapi2` なら:

1. 鍵を取る前に `jws::peek_header(assertion, ASSERTION_MAX_LEN)` で `alg` を読み、`ES256` でなければ reason `algorithm_not_allowed`。読めなければ `malformed`。
2. `Expected::audiences` を `[self.own_issuer()]`（既存と同じ、末尾の `/` を取った値）だけにし、`Expected` に足す `single_audience: true` で `aud` が JSON の文字列であることを求める（配列なら reason `audience`）。

`Expected` に `pub single_audience: bool` を足す。`verify_assertion` は、`true` のとき `decode` の結果の `registered.aud` が `Audience::One` でなければ `AssertionError::Audience` を返す。既存の呼び出しは `false`。`alg` の検査は `verify_assertion` には入れない（`Expected` に許す `alg` を足さない）。`AssertionError` に `AlgorithmNotAllowed`（reason `algorithm_not_allowed`）を足し、`token/mod.rs` の手順 1 で `AssertionRejected::from(AssertionError::AlgorithmNotAllowed.reason())` を返す（T6 で足す）。

#### jwt-bearer のアサーション（`verify_external_assertion`）

`client`（グラントを使うクライアント）が `fapi2` なら、鍵を取る前に同じ方法で `alg` を確かめ、`ES256` でなければ `AssertionRejected::from(AssertionError::AlgorithmNotAllowed.reason())`（既存の流れで監査 `assertion.rejected` と `400 invalid_grant`）。`aud` の規則は変えない（FAPI の §5.3.2.1-8 はクライアント認証のアサーションの規定）。

#### ソフトウェアステートメント

§5.3 のとおり。

#### 監査の reason の一覧

`docs/design/clients/README.md` の reason の一覧は、マイルストーンの統合のときに `algorithm_not_allowed` を足す（本 PR では変えない）。

#### 受け入れ条件

F-8、F-10 のとおり。加えて、FAPI クライアントの `/par`、`/revoke`、`/introspect` の `aud = {issuer}/par` などのアサーションも `401 invalid_client`。FAPI でないクライアントは今のとおり issuer、`{issuer}/token`、各エンドポイントの URL、配列を受け付ける。

### 5.9 文書

英語で書く。`Status` は `docs/security/README.md` の規則（運用者が設定で満たせる要件は `Met when configured`）に従う。FAPI モードを付けるのは運用者（またはクライアントの登録）なので、FAPI モードで満たす行は `Met when configured` にする。

- `docs/security/fapi2-security-profile.md`
  - `Checked on` を作業日にする。
  - §5.3.2.1-8: `Gap (#266)` → `Met when configured`。`security_profile = "fapi2"` のクライアントは issuer の文字列だけ（配列、エンドポイントの URL は `audience`）。他のクライアントは今の振る舞いを書く。T4 のテスト名。
  - §5.3.2.2-6: `Gap (#267)` → `Met when configured`。FAPI クライアントは属性で、Wallet（`attest_jwt_client_auth`、`attest_jwt_client_auth_dpop`）は常に必須と書く。T5 のテスト名。
  - §5.4.1-1.2: `Gap (#268)` → `Met when configured`。FAPI クライアントにかかわる JWT（クライアントアサーション、jwt-bearer、DPoP の Proof、ソフトウェアステートメント、アクセストークン、Introspection の応答）は ES256 だけ。T6・T2 のテスト名。
  - FAPI モードで満たされる `Met when configured` の行（§5.3.2.1-3、-4、-6、-11、-13、§5.3.2.2-3、-4、-12）の `Notes` に、`security_profile = "fapi2"` で満たされることを書き、「will cap」などの未来の言い方を直す。テスト名に T1〜T3 のものを足してよい（1 行 3 つまで）。
  - `### Per-client profile` を、FAPI モードがあることと中身（§4.2 の表の要約、付け方、外せない規則、CIMD のクライアントからは外せず、やめるには削除するしかない（cleanup が行を消すまで同じ URL は使えず、消えた後は文書から取り込み直す）こと（§5.1））に書き直す。
  - `Gap` は §5.3.2.2-11（#269）で使い続けるので、`Status` の定義に残す。
- `docs/security/haip.md`
  - §4 の FAPI 2.0 の行: `Status` を `Gap (#267)` から `Gap (#269)`（HAIP が採る行の最も弱いもの。#269 の SHOULD の行）にする。`Notes` の「Two of those rows are gaps: §5.3.2.2-6 (..., #267) and §5.3.2.2-11 (...)」を、§5.3.2.2-11 の 1 行だけが gap で、§5.3.2.2-6 は Wallet に常にかかる、という文にする。
  - §3 の行の `#267` を外す。
  - `The FAPI 2.0 rows were re-checked on <日付>.` を作業日にする。
- 他の準拠表（Keep it current）
  - `docs/security/rfc9449.md`: §4.3（`iat` の窓）の行に 2 段の検査（認証の前は `max(dpop.iat_leeway_secs, 10)`、認証の後にクライアントごとの幅。FAPI は 10〜60）を書く。§11.1（`jti` を保存する期間）の行の「`iat` + leeway」を `iat + max(leeway, 10s)` に直す。
  - `docs/security/rfc7523.md`: `aud` の行に、FAPI クライアントは issuer の文字列だけを受けることを足す。`Status` は変えない。
  - `docs/security/rfc9126.md`: `redirect_uri` に触れる注記（§2.4 の行の後の、省略を許すことの説明）に、FAPI と Wallet のクライアントは `/par` で必須になることを書き足す。§2.4 の行の `Status` は変えない。
  - `docs/security/wallet-attestation.md`: 変えない（PAR の `redirect_uri` を扱う行がない。HAIP の準拠表が扱う）。
- `docs/security/README.md`: FAPI 2.0 の行の `Open gaps` を `#269, #137` に、HAIP の行を `#203, #269` にする（haip.md の行の番号と一致させる）。
- ルートの `README.md`: HAIP と FAPI 2.0 の項目から #266、#267、#268 と「FAPI モードはまだない（#40）」を外し、#269 は残す。FAPI モード（`security_profile = "fapi2"`）があることを一文で書く。
- `CHANGELOG.md` の `[Unreleased]`（`### Security` は使わない。今の `[Unreleased]` の節の分け方に合わせる）
  - `### Added`: FAPI モード（`security_profile = "fapi2"`。CLI、DCR、CIMD。かかる制約の要約）。#40、#266、#267、#268。
  - `### Changed`: Wallet（`attest_jwt_client_auth*`）の `/par` で `redirect_uri` が必須になったこと（#267）。`dpop.iat_leeway_secs < 10` のときの §5.6 の変化。CLI の `--access-token-signing-alg` と `--introspection-signed-response-alg` の既定値が `--security-profile` で変わること。
  - `### Changed` に破壊的変更として、既存の書き方（「Breaking (new fields): ...」）で `NewClient::security_profile`、`ClientRecord::security_profile`、`ClientUpdate::security_profile`（`komainu_domain`）、`RegisterClient::security_profile`、`ClientView::security_profile`（`komainu_application`）。
- `docs/getting-started.md`: `## DPoP (optional)` の後に `## FAPI 2.0 (optional)` を足す。`client create --security-profile fapi2` の例、かかる制約の箇条、`update --security-profile none`、CIMD のクライアントからは外せないこと（§5.1）、FAPI 2.0 の準拠表へのリンク。
- サイト
  - `site/src/lib/guide-sections.ts`: `dpop` の後に `{ slug: 'fapi2', title: { en: 'FAPI 2.0', ja: 'FAPI 2.0' }, group: 'guides', source: GS, headings: ['FAPI 2.0 (optional)'], continuesFrom: '' }` を足す。ビルドが見出しの対訳や日本語の本文を求めれば、既存のガイド（`dpop`）と同じ仕組みで足す。
  - `site/src/data/specs.ts`: `fapi2-security-profile` の `plain` の「クライアント単位の FAPI モードはまだない」を、FAPI モードがある文に直す（英日）。`haip` の `plain` の「HAIP が採る FAPI 2.0 Security Profile の規定のうち 2 つは未対応」（英日）を 1 つ（#269）に直す。`fapi2-security-profile` の `guides` を `['fapi2']` にする。
  - `site/src/i18n/en.ts`・`ja.ts` の `notYetText` から、クライアント単位の FAPI モードを外す。
  - 準拠表に新しい見出しを足したときだけ `site/src/i18n/doc-headings.ts` に足す。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
  T1 --> T3
  T1 --> T4
  T1 --> T5
  T1 --> T6
  T3 --> T6
  T2 --> T6
  T2 --> T7
  T3 --> T7
  T4 --> T7
  T5 --> T7
  T6 --> T7
```

実装の順は T1 → T2 → T3 → T4 → T5 → T6 → T7。各タスクを 1 コミットにする。各タスクの検証には、CLAUDE.md の確認（N-2）を含める。Postgres のテストは Docker が要る。

### T1. 属性、保存、管理 CLI

- 依存: なし
- 対象: `crates/komainu/{examples,tests}` の `RegisterClient` などの組み立て、`crates/domain/src/client/{client.rs,mod.rs}`、`crates/domain/src/lib.rs`、`crates/adapter-postgres/migrations/0029_client_security_profile.sql`、`crates/adapter-postgres/src/{lib.rs,client.rs}`、`crates/application/src/admin/mod.rs`、`crates/server/src/cli/{client.rs,output.rs}`、`NewClient`・`ClientRecord`・`RegisterClient`・`ClientUpdate` を組み立てるすべての箇所（テスト、testkit を含む。DCR と CIMD は `security_profile: None` だけを入れる）、関係するテスト
- 内容: §4.1、§5.1、§5.2。F-1、F-2、F-5（管理の入口）
- 完了条件: §5.1 と §5.2 の受け入れ条件のテストが通る。DCR・CIMD の振る舞いは変わらない。
- 検証: N-2（ワークスペース全体。`komainu-http`、`komainu` の例とテストも組み立て直しの影響を受ける）

### T2. DCR と CIMD

- 依存: T1
- 対象: `crates/application/src/registration/{validate.rs,metadata.rs,mod.rs,software_statement.rs}`、`crates/application/src/client_metadata/{document.rs,mod.rs}`、`crates/application/src/admin/checks.rs`、`crates/application/tests/{registration.rs,client_metadata.rs}` など
- 内容: §5.3、§5.4（ソフトウェアステートメントの `alg` の検査を含む）。F-3、F-4、F-5、F-10 のソフトウェアステートメントの分
- 完了条件: §5.3 と §5.4 の受け入れ条件のテストが通る。
- 検証: N-2（ワークスペース全体）

### T3. 有効期間の上限と DPoP の許容幅

- 依存: T1
- 対象: `crates/application/src/authorization/{mod.rs,pushed.rs}`、`crates/application/src/token/mod.rs`、`crates/application/tests/{token_dpop.rs,pushed_authorization.rs,authorization.rs}` など
- 内容: §5.5、§5.6 の 2 段の検査のうち許容幅（`alg` は T6）。`CheckedDpopProof` と `check_dpop_for_client` はこのタスクで入れるが、`CheckedDpopProof::alg` は T6 で足す（読まれないフィールドで clippy の `dead_code` が落ちるため）。F-6、F-7
- 完了条件: §5.5 と §5.6 の許容幅の受け入れ条件のテストが通る。
- 検証: N-2（ワークスペース全体）

### T4. アサーションの `aud`（#266）

- 依存: T1
- 対象: `crates/application/src/assertion/verify.rs`、`crates/application/src/token/mod.rs`、`crates/application/tests/token.rs` か `crates/http/tests/private_key_jwt.rs` など
- 内容: §5.8 の `aud`（`Expected::single_audience`）。F-8
- 完了条件: F-8 と §5.8 の `/par`・`/revoke`・`/introspect` の受け入れ条件のテストが通る。
- 検証: N-2（ワークスペース全体）

### T5. PAR の `redirect_uri`（#267）

- 依存: T1
- 対象: `crates/application/src/authorization/pushed.rs`、`crates/application/tests/{pushed_authorization.rs,wallet_attestation.rs}`、必要なら `crates/http/tests/par.rs`
- 内容: §5.7。F-9
- 完了条件: F-9 のテストが通る（FAPI、`attest_jwt_client_auth`、`attest_jwt_client_auth_dpop`、属性のない `private_key_jwt`）。
- 検証: N-2（ワークスペース全体）

### T6. RS256 の拒否（#268）

- 依存: T1、T2（ソフトウェアステートメントの分は T2 で済む）、T3（`check_dpop_for_client`）
- 対象: `crates/application/src/assertion/verify.rs`、`crates/application/src/token/mod.rs`、`crates/application/tests/{token.rs,token_dpop.rs,pushed_authorization.rs}` など
- 内容: §5.8 の `alg`（クライアントアサーション、jwt-bearer）、§5.6 の `alg`（DPoP）。F-10
- 完了条件: F-10 と §5.6 の `alg` の受け入れ条件のテストが通る。
- 検証: N-2（ワークスペース全体）

### T7. 文書

- 依存: T2〜T6
- 対象: §5.9 のファイル
- 内容: §5.9。F-11。準拠表に書くテスト名は T1〜T6 で足したもの
- 完了条件: §5.9 のとおりで、準拠表のテスト名がリンク先のファイルに `fn <名前>` として存在する。
- 検証: `python3 -I scripts/check_md_links.py docs/security/*.md README.md docs/getting-started.md CHANGELOG.md`、`cd site && npm ci && npm run build && npm run check:links`、テスト名の存在の確認（`grep -n "fn <名前>" <ファイル>`）

## 7. 未決事項

なし。
