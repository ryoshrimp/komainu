# 1 つの scope を 1 つの Credential Type に限る 設計書

- 状態: レビュー済み
- 最終更新: 2026-12-08
- 関連: [#204](https://github.com/ryoshrimp/komainu/issues/204)、[#39](https://github.com/ryoshrimp/komainu/issues/39)、チェックリスト [HAIP 1.0](../../../security/haip.md)・[OpenID4VCI](../../../security/oid4vci.md)、[HAIP issuer checklist の設計書](../haip-issuer-checklist/README.md)、[Credential Issuer メタデータの設計書](../credential-issuer-metadata/README.md)

## 1. 概要

HAIP 1.0 §4.3 は「`scope` の値は特定の Credential Type に対応しなければならない（MUST）」としている。今の komainu は、同じ `scope` を Credential Type の違う 2 つの Credential Configuration に付けても拒まないので、1 つの `scope` のアクセストークンで 2 種類の Credential を要求できてしまう。`komainu-vci` の `CredentialIssuerMetadataBuilder::build` と `komainu-server` の設定の検査で、この構成を常に拒む。Credential Type が同じ configuration どうしで `scope` を共有するのは、OpenID4VCI 1.0 §12.2.4 が許し HAIP にも反しないので、今のまま許す。

## 2. 要件

### 2.1 利用者と目的

- `komainu-vci` でメタデータを組み立てるアプリケーションの開発者と、`komainu-server` の `[credential_issuer]` を書く運用者。HAIP 1.0 §4.3 に反する構成を、起動の前（`build` や設定の読み込み）に誤りとして知らせる。

### 2.2 スコープ

- やること
  - `komainu-vci`: `CredentialIssuerMetadataBuilder::build` が、同じ `scope` を持ち Credential Type の違う 2 つの configuration を `MetadataError::ScopeForSeveralCredentialTypes` で拒む。
  - `komainu-server`: `[[credential_issuer.configurations]]` の検査で同じ構成を `ConfigError` で拒む。
  - 新しい規則に反する既存の結合テスト（`crates/server/tests/credential_issuer.rs` の 2 つ）を、configuration ごとに別の `scope` を使う形に直す。
  - テスト、`docs/security/haip.md`（§3 と §4.3 の行）、`docs/security/oid4vci.md`（§12.2.4 の `scope` の行）、`docs/security/README.md`（HAIP の行）、`README.md`（HAIP の項目）、`site/src/data/specs.ts`（`haip` の `plain`）、`CHANGELOG.md`、`config/komainu.example.toml` のコメント、`docs/design/README.md` のロードマップを直す。
- やらないこと
  - 同じ `scope` を、Credential Type が同じ configuration どうしで共有すること（例: `vct` が同じで `claims` や `key_binding` が違う 2 つの `dc+sd-jwt`）。今のまま許す。
  - 検査を有効・無効にする設定やビルダーのメソッド。検査は常に効く。
  - `scope` のない configuration。比べる対象にしない（`authorization_details` でしか要求できないので、§4.3 の対象外）。
  - `scope` を持つ configuration がない構成を拒むこと（HAIP 1.0 §4.1 の「すべての configuration に `scope`」）。今のまま運用者に任せる（haip.md §4.1 の行は `Met when configured` のまま）。
  - Credential Endpoint の振る舞い。`credential_configuration_id` と token の `scope` の照合（`insufficient_scope`）は変えない。
  - Credential Offer（`CredentialOffer`、`check_against`）。メタデータが組み立てられた時点で規則を満たしているので、変えない。
  - `vct` や `doctype` の正規化（大文字小文字、末尾の `/`、URL の正規化）。文字列の完全一致で比べる。
  - 認可サーバーの `[[scopes]]` の検査。`[[scopes]]` は Credential Issuer の外の scope にも使うので、変えない。

### 2.3 機能要件

「Credential Type」は configuration の format と型の値の組とする。`dc+sd-jwt` は `vct`、`mso_mdoc` は `doctype` が型の値である。2 つの configuration の Credential Type が同じとは、format が同じで、型の値が文字列として一致することをいう。format が違えば、型の値の文字列が同じでも別の Credential Type とする。

以下の受け入れ条件で、「型 x」は `CredentialConfiguration::sd_jwt_vc("https://a.example/x")`、「型 y」は `CredentialConfiguration::sd_jwt_vc("https://a.example/y")` をいう。

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | `komainu-vci` は、型の違う configuration の `scope` の共有を拒む | `dc+sd-jwt`・`vct="https://a.example/x"`・`scope("s")` の `"a"` と、`dc+sd-jwt`・`vct="https://a.example/y"`・`scope("s")` の `"b"` をこの順に追加して `build` すると、`Err(MetadataError::ScopeForSeveralCredentialTypes { scope: "s", first: "a", second: "b" })` になる |
| F-2 | format が違えば別の型 | `dc+sd-jwt`・`vct="t"`・`scope("s")` の `"a"` と、`mso_mdoc`・`doctype="t"`・`scope("s")` の `"b"` で `build` すると、F-1 と同じ形のエラー（`first: "a"`、`second: "b"`）になる |
| F-3 | 型が同じなら共有できる | `vct` が同じ `"https://a.example/x"` で `scope("s")` の 2 つの configuration（`"a"` は `key_binding(["ES256"])` あり、`"b"` はなし）は `build` が `Ok` になり、メタデータの両方の configuration に `"scope":"s"` が出る |
| F-4 | `scope` のない configuration は対象外 | `vct` の違う 2 つの configuration で、どちらにも `scope` を付けないとき、また片方だけに付けたときは `build` が `Ok` になる |
| F-5 | 検査の順序 | `build` は configuration を追加した順に、id の検査、id の重複、configuration 自身の検査（`InvalidConfiguration`）、それより前の configuration との `scope` の衝突の順で調べ、最初のエラーを返す。例: `"a"`（`scope("s")`、型 x）、`"b"`（`scope("s")`、型 y）、`"c"`（`vct` が空）の順なら `ScopeForSeveralCredentialTypes`（`first: "a"`、`second: "b"`）。`"a"`（`scope("s")`、型 x）、`"b"`（`scope("s")`、`vct` が空）なら `InvalidConfiguration { id: "b", source: InvalidVct }` |
| F-6 | 衝突の相手は最も先の configuration | `"a"`（`scope("s")`、型 x）、`"b"`（`scope("s")`、型 x）、`"c"`（`scope("s")`、型 y）なら `first: "a"`、`second: "c"` になる |
| F-7 | `komainu-server` は設定の読み込みで拒む | `[[credential_issuer.configurations]]` に `id="a"`・`format="dc+sd-jwt"`・`vct="v"`・`scope="read"` と `id="b"`・`format="dc+sd-jwt"`・`vct="w"`・`scope="read"` を書くと（`read` は土台の `config/komainu.example.toml` の `[[scopes]]` に定義済み）、設定の読み込みが `ConfigError` になり、メッセージに `credential_issuer.configurations "b": scope read is already used by "a", which has a different credential type` を含む |
| F-8 | `komainu-server` でも型が同じなら共有できる | F-7 で `b` の `vct` を `"v"` にすると、設定の読み込みが成功し、`configurations` が 2 件になる |
| F-9 | 文書 | §5.3 の表のとおりに直っている。特に、`docs/security/haip.md` の §4.3 の scope の行の Status が `Met` になり、`grep -rn '#204' README.md CHANGELOG.md docs/security site/src` が 0 件になり、`site/src/data/specs.ts` の `haip` に「同じ scope を 2 つの Credential Configuration に付けるのを拒むことは、まだ対応していません」とその英文がなく、`CHANGELOG.md` の `### Changed` に §5.3 の項目があり、本書の状態が「実装済み」になっている |

### 2.4 非機能要件

該当なし（configuration は多くて数十なので、`build` での総当たりの比較で足りる）。

### 2.5 前提と制約

- 規約は [CLAUDE.md](../../../../CLAUDE.md) に従う。README、`docs/`、CHANGELOG は英語。
- OpenID4VCI 1.0 §12.2.4 は `scope` について「The value can be the same across multiple `credential_configurations_supported` objects.」としている。HAIP 1.0 §4.3 は「The scope value MUST map to a specific Credential Type.」としている。本設計は型の違う configuration の共有だけを拒むので、OpenID4VCI が許す構成の一部（型の違う共有）を拒むことになる。komainu は HAIP を目標にしており（#39）、型の違う共有は 1 つのトークンで別の型の Credential を取れる構成なので、常に拒むことにした。
- `MetadataError` と `ConfigurationError` は `#[non_exhaustive]` なので、バリアントを足しても型の互換性は壊れない。ただし、今まで `build` が通っていた構成が `Err` になるので、CHANGELOG の `### Changed` に振る舞いの変更として書く。
- `komainu-server` は設定から `CredentialIssuerMetadata` を組み立てる（`crates/server/src/credential_issuer.rs`）。`komainu-vci` の検査だけでも起動は失敗するが、他の設定の誤りと同じく TOML の項目名つきのメッセージで、設定の読み込みの時点で知らせるため、サーバー側にも同じ検査を置く。
- `komainu-server` の設定では `vct` と `doctype` は前後の空白を除いてから `type_value` に入り、`scope` も `non_empty` で前後の空白を除いている。比較はその除いた後の値で行う。

## 3. 全体構成

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| メタデータのビルダー | `CredentialIssuerMetadataBuilder::build` で configuration の組み合わせを検査する | `crates/vci/src/metadata.rs`、`crates/vci/src/error.rs` | 本書 §5.1 |
| サーバーの設定の検査 | `[credential_issuer]` を読んで `CredentialIssuerSettings` にする | `crates/server/src/config/credential_issuer.rs` | 本書 §5.2 |
| 文書 | チェックリスト、CHANGELOG、設定例、設計書の索引 | `docs/`、`CHANGELOG.md`、`config/` | 本書 §5.3 |

### 3.1 技術選定

該当なし。

### 3.2 主要な流れ

1. `komainu-vci` を直接使う場合: アプリケーションが `CredentialIssuerMetadata::builder(...)...build()` を呼ぶ。衝突があれば `Err(MetadataError::ScopeForSeveralCredentialTypes { .. })` が返り、メタデータは作られない。
2. `komainu-server` の場合: 設定の読み込み（`credential_issuer_settings`）が衝突を見つけて `ConfigError` を返し、サーバーは起動しない。設定の読み込みを通った設定から組み立てるメタデータは、1 の検査も通る。

## 4. コンポーネント間の契約

コンポーネントの境界をまたぐ新しい契約はない。`komainu-server` は `komainu-vci` の新しいエラーに依存しない（自前で同じ規則を検査し、`build` のエラーはこれまでどおり起動の失敗として扱う）。両者の規則は §2.3 の「Credential Type」の定義で一致させる。

## 5. コンポーネント詳細

### 5.1 メタデータのビルダー（`komainu-vci`）

- 責務: 同じ `scope` を持ち Credential Type の違う configuration の組を、`build` で拒む。Credential Endpoint の検査は受け持たない。
- 配置: `crates/vci/src/metadata.rs`、`crates/vci/src/error.rs`
- 関連要件: F-1〜F-6

#### 公開インターフェース

`crates/vci/src/error.rs` の `MetadataError` に、`InvalidConfiguration` の直後にバリアントを足す。

```rust
/// Two credential configurations have the same `scope` but different Credential Types (format
/// and `vct` or `doctype`). HAIP 1.0 section 4.3: a scope value maps to one Credential Type.
#[error(
    "scope {scope:?} is used by credential configurations {first:?} and {second:?}, which have different credential types"
)]
ScopeForSeveralCredentialTypes {
    /// The shared scope value.
    scope: String,
    /// The id of the configuration that was added first.
    first: String,
    /// The id of the configuration that was added later.
    second: String,
},
```

`CredentialIssuerMetadataBuilder::build` のシグネチャは変えない。rustdoc の検査順の説明（「each configuration in order (its id, then its own checks)」）を「its id, then its own checks, then its `scope` against the earlier configurations: two configurations with the same `scope` must have the same format and `vct` or `doctype`」の趣旨に直す。`CredentialConfiguration::scope` の rustdoc に、型の違う configuration と同じ値を付けると `build` が `ScopeForSeveralCredentialTypes` を返すことを一文足す。

#### 振る舞い

`build` の configuration のループで、`i` 番目の configuration について、今ある「id の検査」「id の重複」「`configuration.check()`」の後に次を行う。

1. `i` 番目の configuration に `scope` がなければ何もしない。
2. `[..i]` の configuration を先頭から順に見て、`scope` が `i` 番目と文字列として等しく、Credential Type が違う最初のものを探す。
3. 見つかれば `Err(MetadataError::ScopeForSeveralCredentialTypes { scope, first: <見つけたものの id>, second: <i 番目の id> })` を返す。

Credential Type の比較は、`CredentialConfiguration` の非公開のフィールド `format`（`enum Format { SdJwtVc { vct }, MsoMdoc { doctype } }`、`PartialEq` を導出済み）の等値で行う。`scope` の取り出しと型の比較のために、`configuration.rs` に `cfg` の付かない `pub(crate)` のメソッドを足してよい（今の `scope_value` は `#[cfg(feature = "credential-endpoint")]` なので、そのままでは feature なしで使えない。`cfg` を外すか、別のメソッドを足す）。名前は実装者に任せる。

#### エラー

| 状況 | 返すもの | 呼び出し側の扱い |
|---|---|---|
| 同じ `scope` で Credential Type が違う configuration がある | `MetadataError::ScopeForSeveralCredentialTypes { scope, first, second }` | 片方の `scope` を変えるか、`scope` を外す |

#### 受け入れ条件

F-1〜F-6。`crates/vci/tests/metadata.rs` に、F-1〜F-6 の各例を確かめるテストを足す。既存のテスト名 `f1_...`〜は別の設計書の要件番号なので、新しいテストには `scope_` で始まる名前を付ける（例: `scope_shared_by_different_types_is_refused`）。`CredentialConfiguration::mso_mdoc` は feature なしで使えるので、F-2 のテストに `cfg` は要らない。F-1 のエラーの `to_string()` が `scope "s" is used by credential configurations "a" and "b", which have different credential types` になることも確かめる。

#### 新しい規則に反する既存のテスト

T1 の変更で、`komainu-server` は型の違う configuration に同じ `scope` を付けた設定で起動できなくなる（`crates/server/src/credential_issuer.rs` の `metadata.build()?`）。`crates/server/tests/credential_issuer.rs`（`#![cfg(feature = "pg-tests")]`）の次の 2 つのテストがこれに当たるので、T1 で直す。定数 `SD_JWT_CONFIGURATION`・`MDOC_CONFIGURATION`・`NODATA_CONFIGURATION`・`LATE_CONFIGURATION`（どれも `scope = "read"`）は変えず、同じファイルの `combined_issuance_issues_sd_jwt_vc_and_mdoc_from_one_authorization` と同じく、テストの中で `.replace("scope = \"read\"", ...)` で scope を分ける。

| テスト | 直し方 |
|---|---|
| `issues_sd_jwt_vc_and_mdoc_with_dpop_bound_tokens_batch_notification_and_deferred` | `pid` は `read` のまま、`mdl`・`late`・`nodata` をそれぞれ scope `mdl`・`late`・`nodata` にする。`Options.extra` で `[[scopes]]` の `mdl`・`late`・`nodata` を定義し、`client_scope` を `Some("read mdl late nodata")` にする。テスト内の最初のトークンの取得 `issuer.token(None)`（クライアント `wallet`）だけを `issuer.token_with_scope(None, "read mdl late nodata")` に替える。後の `issuer.token(Some(&details))` は、scope `read` に固定したクライアント `wallet-details` で `pid` を `authorization_details` で取るだけなので、変えない。検証する内容（発行される Credential、エラー）は変えない |
| `credential_offer_create_prints_by_value_and_by_reference_offers` | `mdl` を scope `mdl` にし、`Options.extra` で `[[scopes]]` の `mdl` を定義する。トークンは取らないので、ほかは変えない |

`[[scopes]]` の書き方は `combined_issuance_...` の `extra`（`"\n[[scopes]]\nname = \"mdl\"\ndescription = \"mDL\"\n"` の形）に合わせる。

### 5.2 サーバーの設定の検査（`komainu-server`）

- 責務: `[[credential_issuer.configurations]]` の `scope` の衝突を、設定の読み込みで拒む。
- 配置: `crates/server/src/config/credential_issuer.rs`（検査）、`crates/server/src/config.rs`（テスト）
- 関連要件: F-7、F-8

#### 公開インターフェース

変えない。`credential_issuer_settings` が返す `ConfigError` のメッセージが 1 種類増える。

#### 振る舞い

`credential_issuer_settings` の configuration のループ（`configuration_settings` で 1 件を検査し、`ids` で id の重複を調べた後、`configurations.push` の前）で、次を行う。

1. `settings.scope` が `None` なら何もしない。
2. それまでに `push` した `configurations` を先頭から順に見て、`scope` が等しく、`(format, type_value)` が違う最初のものを探す。
3. 見つかれば `invalid(format!("credential_issuer.configurations \"{id}\": scope {scope} is already used by \"{other}\", which has a different credential type"))` を返す。`{id}` は今の configuration の id、`{other}` は見つけたものの id。

`ConfigurationFormat`（`crates/server/src/credential_data.rs`）は `PartialEq` を導出済みなので、`c.format == settings.format && c.type_value == settings.type_value` で比べられる。

#### エラー

| 状況 | 返すもの | 呼び出し側の扱い |
|---|---|---|
| 同じ `scope` で format か `vct`・`doctype` が違う configuration がある | `ConfigError`（メッセージは上の形） | 起動しない。運用者が設定を直す |

#### 受け入れ条件

F-7、F-8。`crates/server/src/config.rs` のテストに足す。F-7 は `credential_issuer_rejections` の表に 1 件足す（配列の長さの型注釈 `[(&str, &str); 32]` を 33 に直す）。表の他の例と同じく `[credential_keys]` の `sd_jwt_vc_trust_anchors` を付け、scope には土台の設定例に定義済みの `read` を使う（`[[scopes]]` を足さない）。期待する部分文字列は `scope read is already used by "a"`。F-8 は `credential_issuer_minimal_is_accepted` と同じ形のテストを 1 つ足し、`settings.configurations.len()` が 2 であることを確かめる。

### 5.3 文書

- 関連要件: F-9

| ファイル | 変更 |
|---|---|
| `docs/security/haip.md` | Requirement が「MUST: the `scope` parameter carries the Credential Type, and a `scope` value maps to one Credential Type」の §4.3 の行（§4.3 にはもう 1 行、PAR の行があるので取り違えない）: Status を `Met` にし、Notes を「A configuration with a `scope` is requested with that scope, and the Credential Endpoint demands it (`insufficient_scope` otherwise). `CredentialIssuerMetadataBuilder::build` refuses two configurations with the same `scope` and different Credential Types (format and `vct` or `doctype`) with `MetadataError::ScopeForSeveralCredentialTypes` ([metadata.rs](../../crates/vci/src/metadata.rs)), and the settings of `komainu-server` refuse them too ([credential_issuer.rs](../../crates/server/src/config/credential_issuer.rs)). Configurations of the same Credential Type may share a `scope`, as OpenID4VCI 1.0 §12.2.4 allows. See also §8.2 (a configuration needs the token's `scope`) of the [OpenID4VCI checklist](oid4vci.md).」にする（`config/credential_issuer.rs` へのリンクは新しく足す）。Requirement が「MUST: comply with all the requirements of every flow ...」の §3 の行: Status は `Partially met` のまま、Notes を「The result of the rows below. Signed Credential Issuer Metadata (§4.1) is not supported, and the rest of FAPI 2.0 Security Profile is not checked (§4). The rest is tracked by #203 and #40.」にする。冒頭の「Checked on」は変えない |
| `docs/security/oid4vci.md` | §12.2.4 の `scope` の行の Notes の末尾（リンクの前）に、「komainu is stricter than OpenID4VCI here: two configurations with the same `scope` must have the same Credential Type (HAIP 1.0 §4.3), or `build` returns `MetadataError::ScopeForSeveralCredentialTypes`, and `komainu-server` refuses it in `[[credential_issuer.configurations]]`.」を足す。Status は `Met` のまま |
| `docs/security/README.md` | HAIP の行の issue 列を `#40, #203` にする |
| `README.md` | HAIP の項目の「the FAPI 2.0 Security Profile provisions and the one-scope-per-Credential-Type rule are partially met: the rest of FAPI 2.0 (#40) and refusing the same `scope` on two Credential Configurations (#204) are not done yet」を「the FAPI 2.0 Security Profile provisions are partially met: the rest of FAPI 2.0 (#40) is not done yet」の趣旨にする |
| `site/src/data/specs.ts` | `id: 'haip'` の `plain.en` と `plain.ja` の 2 段落目で、FAPI 2.0 だけが一部対応である内容にする（ja は「FAPI 2.0 Security Profile の規定は一部だけ満たしています。FAPI 2.0 の残りは、まだ対応していません。」の趣旨。en も同じ趣旨で、今の文の書き方に合わせる） |
| `CHANGELOG.md` | `[Unreleased]` の `### Added` の HAIP の項目を `README.md` と同じ趣旨に直す（#204 を消す）。`### Changed` の先頭に「`komainu-vci`: `CredentialIssuerMetadataBuilder::build` refuses two configurations with the same `scope` and different Credential Types (format and `vct` or `doctype`) with the new `MetadataError::ScopeForSeveralCredentialTypes` (HAIP 1.0 section 4.3). `komainu-server` refuses the same in `[[credential_issuer.configurations]]`. Configurations of the same Credential Type may still share a `scope`.」の趣旨の項目を足す |
| `config/komainu.example.toml` | `[credential_issuer]` の節の説明の「A scope used by a configuration must be listed in [[scopes]].」の直後に「Two configurations may share a scope only if they have the same format and vct or doctype.」を足す（行の長さは周りに合わせて折り返す）。`# scope = "read"` の行は変えない |
| `docs/design/README.md` | ロードマップの表で、最後の「済」の行（[#197] の conformance-browser-modules の行）の直後に、順番列「済」の行を 1 行足す。内容は「1 つの `scope` を 1 つの Credential Type に限る（HAIP 1.0 §4.3、[#204]、[#39] の一部）。`komainu-vci` の `MetadataError::ScopeForSeveralCredentialTypes` と `komainu-server` の設定の検査。設計は [changes/one-scope-per-credential-type](changes/one-scope-per-credential-type/README.md)」、状態列は「次のリリースで実装済み（Unreleased）」。issue のリンクは他の行と同じく `https://github.com/ryoshrimp/komainu/issues/<n>` の形 |
| 本書 | 状態を「実装済み」にする |

`site/` は `docs/` から作るので、リンクの確認を行う。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
  T2 --> T3
```

### T1. `komainu-vci` の検査と、規則に反する既存のテスト

- 依存: なし
- 対象: `crates/vci/src/error.rs`、`crates/vci/src/metadata.rs`、`crates/vci/src/configuration.rs`、`crates/vci/tests/metadata.rs`、`crates/server/tests/credential_issuer.rs`
- 内容: §5.1（「新しい規則に反する既存のテスト」を含む）。F-1〜F-6。
- 完了条件: §5.1 の受け入れ条件のテストが通り、ワークスペースの既存のテスト（`pg-tests` を含む）が通る。
- 検証（Docker が要る。使えなければ止まって報告する。`pg-tests` なしで通しても、`crates/server/tests/credential_issuer.rs` を確かめたことにはならない）:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`
  - `cargo nextest run --workspace --features pg-tests`（nextest がなければ `cargo test --workspace --features pg-tests`）
  - `cargo test --doc --workspace --features pg-tests`

### T2. `komainu-server` の設定の検査

- 依存: T1（`crates/server/tests/credential_issuer.rs` が T1 で直っている前提で、ワークスペースのテストを通す）
- 対象: `crates/server/src/config/credential_issuer.rs`、`crates/server/src/config.rs`
- 内容: §5.2。F-7、F-8。
- 完了条件: §5.2 の受け入れ条件のテストが通り、ワークスペースの既存のテスト（`pg-tests` を含む）が通る。
- 検証: T1 と同じ 4 つのコマンド。

### T3. 文書

- 依存: T1、T2
- 対象: `docs/security/haip.md`、`docs/security/oid4vci.md`、`docs/security/README.md`、`README.md`、`site/src/data/specs.ts`、`CHANGELOG.md`、`config/komainu.example.toml`、`docs/design/README.md`、本書
- 内容: §5.3。F-9。
- 完了条件: F-9 を満たし、サイトのビルドとリンクの確認が通る。`config/komainu.example.toml` はサーバーのテストの土台なので、サーバーのテストも通る。
- 検証:
  - `grep -rn '#204' README.md CHANGELOG.md docs/security site/src` が何も出さない
  - `cargo test --workspace --features pg-tests`（設定例は `crates/server/tests/credential_issuer.rs` の pg-tests も読むので、T1 と同じ範囲で確かめる）
  - `cd site && npm ci && npm run build && npm run check:links`

## 7. 未決事項

なし。
