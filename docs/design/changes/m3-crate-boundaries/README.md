# M3 で増えた境界と feature の整理 設計書

- 状態: レビュー済み
- 最終更新: 2026-12-20
- 関連: [#288](https://github.com/ryoshrimp/komainu/issues/288)、[#35](https://github.com/ryoshrimp/komainu/issues/35)（トラッキング）、[#213](https://github.com/ryoshrimp/komainu/issues/213)（M2 の同じ整理）、[#77](https://github.com/ryoshrimp/komainu/issues/77)、[library](../../library/README.md)、[resource-server](../../resource-server/README.md)、[信頼するプロキシ](../trusted-proxies/README.md)、[証明書に結び付いたトークン](../mtls-bound-tokens/README.md)

## 1. 概要

M3 では仕様ごとの PR で機能を足したので、crate の境界、feature の切り方、型の形に揃っていないところが残った。公開 API が動く整理なので、M3 をリリースする前に行う。

同じ処理が 2 か所以上にあるものを 1 つにし、`Client` を読める大きさに分け、平らに並んだ属性を 3 つの型にまとめる。あわせて、並列数を上げると落ちることがある DB テストを直す。OAuth の振る舞いは変えない（例外は §2.3 の F-2 と F-8 だけ）。

## 2. 要件

### 2.1 利用者と目的

- ライブラリの利用者: feature の選び方と型の形に規則があり、facade だけで HTTP メッセージ署名まで使える。
- komainu の開発者: 信頼境界の処理（プロキシの判定、証明書ヘッダーの読み取り）が 1 か所にあり、`Client` に属性を足すときに触る場所が分かる。DB テストが並列数によらず通る。

### 2.2 スコープ

- やること: Issue の「決めること」の 8 項目（§3.1 の表）。
- やらないこと
  - `TrustedProxies`、`TrustedProxiesError`、`MtlsConfig`、`MtlsConfigError`、`MtlsMode` の公開 API の変更
  - `Client` の属性の追加・削除、不変条件とその検査の順序・文言の変更
  - DB の列、CLI のオプションと出力、DCR（RFC 7591）のメンバー、メタデータの形の変更。マイグレーションは足さない
  - `SignatureNonceCache` と `DpopReplayCache`（公開の trait）の統合
  - `komainu-server` のテストの `wait_ready` など、Issue に挙がっていない重複の整理
  - 旧い名前やパスの別名（0.1.0-alpha のため設けない。[library §2](../../library/README.md#やらないこと)）

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | プロキシの範囲の解析と RFC 9440 の読み取りが 1 か所にある | `ipnet` を使うのは `komainu-resource-server` だけで、`crates/http/Cargo.toml` に `ipnet` がない。`client-cert` ヘッダーの値を読む関数は `komainu_resource_server::proxy` にだけある |
| F-2 | 既存の判定が変わらない | `komainu-http` と `komainu-resource-server` の既存のテストが、期待値の変更なしで通る。差は §5.1 の「今との差」の 2 点だけである |
| F-3 | RS の feature の規則が文書にある | [library §3](../../library/README.md#feature) に §5.2 の規則と 6 つの feature の表がある |
| F-4 | feature ごとに警告が出ない | feature なし、6 つの feature の単独、全部の 8 通りで、`RUSTDOCFLAGS="-D warnings" cargo doc --no-deps` と `cargo clippy --all-targets -- -D warnings` が通り、CI がそれを確かめる |
| F-5 | facade から HTTP メッセージ署名を選べる | `komainu` の feature `http-signatures` だけで `komainu::resource_server::http_signatures::HttpSignatureLayer` が使える |
| F-6 | `Client` が分かれている | `crates/domain/src/client/` のテスト以外の 1 ファイルが 900 行以下で、`komainu_domain` の公開パスは変わらない（T3 の時点） |
| F-7 | 属性が 3 つの型にまとまっている | `NewClient`、`ClientRecord`、`RegisterClient`、`ClientView` が `access_token`、`introspection`、`authorization` を持ち、`ClientUpdate` が同じ名前の更新用の型を持つ（§5.4） |
| F-8 | 予約メンバーの抜けがない | 拡張が `introspection_encryption_alg_values_supported` か `introspection_encryption_enc_values_supported` を返すと、ほかの予約メンバーと同じエラー（`metadata member collides`）で拒む。komainu が出すメンバーがすべて予約に入っていることをテストが確かめる |
| F-9 | 重複がない | §5.5 の表の各行が 1 つの実装になり、エラーの文言とログの文言は変わらない |
| F-10 | DB テストが並列数によらず通る | `cargo nextest run -p komainu-server --features pg-tests` が既定の並列数で続けて 3 回、失敗なしで終わる |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 依存の向き | `komainu-resource-server` は AS の crate（`komainu-domain`、`komainu-application`、`komainu-http`）に依存しない。`mtls` と `dpop` は `reqwest` に、`mtls` は `komainu-jose` に依存しない | CI の `cargo tree` の検査（§5.2 で足す 2 つを含む） |
| N-2 | 新しい外部 crate | `Cargo.lock` に外部の `[[package]]` を足さない。`testcontainers` は `testcontainers-modules` がすでに引いている版を直接の dev 依存にする | `git diff Cargo.lock` で、増えるのが `komainu-test-support` だけ |
| N-3 | 公開する crate | 18 のまま。`komainu-test-support` は公開しない | `python3 scripts/release.py`（`--publish` なし。dry run） |
| N-4 | DB テストの時間 | 12 並列で、整理前の 94 秒（下の計測）を超えない | 同じマシンで、ほかの処理がないときに測る |

計測（整理前、2026-12-20、24 コア、メモリ 5.8 GiB、`komainu-server` の 183 件）: 4 並列は 159 秒、12 並列は 94 秒で、どちらもすべて成功した。1 件の最長は、4 並列の 17.4 秒から 12 並列の 26.4 秒に延びた。

### 2.5 前提と制約

- Rust 1.100、edition 2024。新しい外部 crate は足さない。
- コード、rustdoc、`docs/`（設計書を除く）、CHANGELOG は英語で書く。
- `komainu-http` は今も `komainu-resource-server` に依存している（`TokenServiceVerifier` のため）。

## 3. 全体構成

| コンポーネント | 責務 | 配置 | 詳細 |
|---|---|---|---|
| プロキシと証明書ヘッダー | 信頼する範囲の解析と判定、RFC 9440 の読み取りと除去 | `crates/resource-server/src/proxy.rs`（新規） | §5.1 |
| RS の feature | 規則と CI の検査 | `crates/resource-server/Cargo.toml`、`.github/workflows/ci.yml` | §5.2 |
| facade の feature | `http-signatures` | `crates/komainu/` | §5.3 |
| `Client` | 集約、入力の型、不変条件 | `crates/domain/src/client/` | §5.4 |
| 重複の解消 | 走査、署名鍵の束、`cnf`、再送防止の記憶、CLI の出力の読み取り | `crates/application/`、`crates/resource-server/`、`crates/server/tests/` | §5.5 |
| 予約メンバー | 2 つの追加と検査 | `crates/application/src/capabilities.rs`、`crates/http/src/metadata.rs`（テスト） | §5.6 |
| テスト用の Postgres | 共有のコンテナと、テストごとの DB | `crates/test-support/`（新規、非公開） | §5.7 |

### 3.1 決めたこと

| Issue の項目 | 決めたこと | 理由 | 却下した案 |
|---|---|---|---|
| RFC 9440 と信頼するプロキシの置き場所 | `komainu-resource-server` の公開モジュール `proxy` に置き、`komainu-http` が使う | 信頼境界の処理が 1 つになる。`komainu-http` → `komainu-resource-server` の依存はすでにあり、RS の crate は AS に依存しないままである | 分けたままにする（片方だけ直す事故が起きる）。小さな crate を足す（公開する crate と公開順が増える） |
| RS の feature | 6 つの名前と「既定なし」を保つ。規則を文書にする | 名前から有効になるものが分かる。`sfv` と `sha2` が 2 つの feature に出ても、ビルドは 1 回である | `jwt` を既定にする（`introspection` だけの利用者に余分な依存が付く）。`introspection-jwt` の改名。`dpop` と `mtls` の統合 |
| facade に載せる範囲 | `http-signatures` だけを足す | 同じプロセスの API でも署名は使う。`introspection-jwt` は別プロセスの RS の検証器で、facade は検証器を載せない（[resource-server §5](../../resource-server/README.md#5-設計判断の記録)） | 何も足さない。検証器も含めて全部足す |
| `Client` の大きさ | ファイルを分け、属性も 3 つの型にまとめる。入力、更新、永続化、表示の型を同じ形にする | 属性が 1 つ増えるたびに、平らな 5 つの型と写し替えを直していた | ファイルだけを分ける。`ClientUpdate` だけ平らに残す |
| PR が残した重複 | §5.5 の表のとおり 1 つにする。公開の trait は統合しない | キャッシュの trait は、記録する値（`jkt` と `jti`、`client_id` と `nonce`）と失敗の意味が違う | 1 つの trait にまとめる |
| `RESERVED_METADATA_MEMBERS` の抜け | 2 つを足し、出すメンバーが予約に入っていることをテストで確かめる | 手で書く一覧なので、また抜ける | 一覧だけを直す |
| テストの不安定さ | 1 つの Postgres を共有し、テストごとに DB を作る | 今は DB のテストごとにコンテナが 1 つ起動し、並列数だけ `initdb` が重なる。#77 はポートの取り合いで、`e2e4b07` のソケットの引き継ぎで解けている別の問題である | nextest の test-groups で同時実行数を絞る（`cargo test` に効かず、遅いまま） |
| feature ごとの警告 | `with_dpop` へのリンクをやめ、CI で feature ごとに `cargo doc` を走らせる | 警告は `mtls` だけでなく、`dpop` を含まない 6 通りすべてで出ている | 何もしない（docs.rs は全 feature なので出ない） |

## 4. コンポーネント間の契約

- `komainu-http` → `komainu_resource_server::proxy`（§5.1 の公開インターフェース）。`crates/http/Cargo.toml` の通常の依存に feature `mtls` を付ける。
- adapter、testkit、`komainu-server` → `komainu-domain` の `Client` の型（§5.4）。永続化の列と JSON の形は変わらない。
- DB を使うテスト → `komainu_test_support::database()`（§5.7）。

## 5. コンポーネント詳細

### 5.1 `komainu_resource_server::proxy`（feature `mtls`）

`#[cfg(feature = "mtls")] pub mod proxy;` として公開する。

```rust
/// The address ranges of the reverse proxies that are trusted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedNetworks { /* Vec<IpNet>、非公開 */ }

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TrustedNetworksError {
    /// Neither a CIDR nor an IP address.
    #[error("not a CIDR or an IP address: {0}")]
    Invalid(String),
    /// Host bits are set: the entry, and the range it probably means.
    #[error("host bits are set in {0}; did you mean {1}?")]
    HostBitsSet(String, String),
}

impl TrustedNetworks {
    pub fn new<I, S>(entries: I) -> Result<Self, TrustedNetworksError>
    where I: IntoIterator<Item = S>, S: AsRef<str>;
    pub fn is_empty(&self) -> bool;
    /// プレフィックス長 0 の範囲があるか
    pub fn contains_every_address(&self) -> bool;
    /// `addr` は内部で `to_canonical` する
    pub fn contains(&self, addr: IpAddr) -> bool;
}

#[derive(Debug, Clone, Copy, thiserror::Error, PartialEq, Eq)]
pub enum ClientCertificateError {
    #[error("Client-Cert is repeated")]
    Repeated,
    #[error("Client-Cert is not a non-empty Byte Sequence")]
    Malformed,
    #[error("Client-Cert-Chain is not a List of at most 8 non-empty Byte Sequences")]
    MalformedChain,
}

/// `Client-Cert` の DER。ヘッダーがなければ `Ok(None)`。証明書としては解析しない
pub fn client_certificate(headers: &HeaderMap) -> Result<Option<Vec<u8>>, ClientCertificateError>;
/// `Client-Cert-Chain` の DER の列。ヘッダーがなければ空
pub fn client_certificate_chain(headers: &HeaderMap) -> Result<Vec<Vec<u8>>, ClientCertificateError>;
/// 2 つのヘッダーを、読まずに取り除く
pub fn remove_client_certificate(headers: &mut HeaderMap);
```

2 つのエラーは `#[non_exhaustive]` にしない。`komainu-http` と `mtls.rs` が、漏れなく自分のエラーに写すためである。

振る舞い:

- 読み取りは、値の前後の空白とタブを除いてから `sfv` で行う。`Client-Cert` は、ちょうど 1 行で、パラメータのない空でない Byte Sequence の Item。`Client-Cert-Chain` は、全部の行を `, ` でつないだ List で、どの要素もパラメータのない空でない Byte Sequence の Item（Inner List は不可）。
- `Client-Cert-Chain` の行があるのに要素が 0 個、または 9 個以上なら `MalformedChain`。ASCII でない値は、それぞれ `Malformed` と `MalformedChain`。
- `TrustedNetworks::new` は、IPv4 射影の範囲（`::ffff:0:0/96` 以下）を IPv4 の範囲に直して持つ。最初に誤った要素のエラーを返す。`HostBitsSet` の 2 つ目の文字列は、直した後の範囲である。

使う側:

- `komainu-http` の `TrustedProxies` は `TrustedNetworks` を持つ。`TrustedProxiesError` の 2 つのバリアントと文言は変えず、`TrustedNetworksError` から写す。`client_cert.rs` には、公開のミドルウェア `strip_client_certificate_headers` と、`pub(crate)` の `read` と `ClientCertError`（3 つの名前も今のまま。ログの Debug 表記が変わらない）を残す。`read` の順序も今のまま、次のとおりにする。
  1. `client_certificate` で葉を読む。なければ `Client-Cert-Chain` を読まずに `Ok(None)`。失敗は `Repeated` か `Malformed`。
  2. `client_certificate_chain` で列を読む。失敗は `MalformedChain`。
  3. 葉だけを `ClientCertificate::from_der` に渡す。失敗は `Malformed`。
  4. 葉と列を `ClientCertificate::from_der` に渡す。失敗は `MalformedChain`。
- `MtlsConfig` は `TrustedNetworks` を持つ。`MtlsConfigError` の文言と、**最初に誤った要素**のエラーを返す順序は変えない（`["0.0.0.0/0", "bad"]` は今までどおり `TrustsEveryAddress("0.0.0.0/0")`）。そのため、要素を 1 つずつ解析する `pub(crate)` の関数を `TrustedNetworks::new` と共用する。`MtlsConfigError::HostBitsSet` には候補を入れない。

今との差（どちらも、読める書き方が広がるだけである）:

- AS 側: `sfv` は、base64 の末尾の余ったビットが 0 でない値も読む（今の `komainu-http` は拒む）。読めた DER は今までどおり `ClientCertificate::from_der` が検査する。
- RS 側: 値の前後にタブが付いた `Client-Cert` も読む（今の `mtls.rs` は拒む）。読めた DER は今までどおりサムプリントで比べる。

### 5.2 `komainu-resource-server` の feature

feature の一覧と依存は変えない。次の規則を [library §3](../../library/README.md#feature) に書く。

1. 1 つの feature は 1 つの仕組みを有効にし、その仕組みの名前を付ける（crate を引き込む feature の命名の規則は、この crate には当たらない）。
2. 既定の feature は置かない。どの検証方法を使うかは利用者が選び、選んだ方法の依存だけが入る。
3. ある feature の API を広げる feature は、元の名前を頭に付け、元の feature を有効にする（`introspection-jwt` → `introspection`）。
4. `cfg` の付いていない項目の rustdoc から、`cfg` の付いた項目へのリンクを張らない（同じ `cfg` の中のリンクはよい）。コードの書体で書き、feature の名前を添える。

`layer.rs` の `[`BearerConfig::with_dpop`]` は、規則 4 のとおり `` `BearerConfig::with_dpop` `` にする。

CI（`ci.yml`）:

- `lint`: `dpop` と `http-signatures` の単独の clippy を足す。8 通りの `cargo doc --no-deps`（`RUSTDOCFLAGS: -D warnings`）を 1 つのステップで走らせる。`dpop` が `reqwest` に依存しないことと、`--all-features` で `komainu-jose` 以外の komainu の crate に依存しないことの検査を足す。
- `features`: `dpop` と `http-signatures` の単独の `cargo test` を足す。

### 5.3 facade の feature `http-signatures`

```toml
http-signatures = ["dep:komainu-resource-server", "komainu-resource-server/http-signatures"]
```

- 既定では無効。`reqwest` は、facade の feature `reqwest` が無効でも、この feature が引き込む（`JwksUriClientKeys` が使う）。
- `komainu::resource_server` の再エクスポートの条件は `any(feature = "http", feature = "vci", feature = "http-signatures")`。
- facade の feature 名は crate 名から取る規則（[library §5](../../library/README.md#任意の-crate-の-feature-名は-crate-名から取る)）の例外として、「再エクスポートする crate の feature を素通しする feature は、その feature と同じ名前にする」を足す（`status-list` と同じ形の名前だが、対応する crate はない）。
- crate の rustdoc の表と `required-features = ["http-signatures"]` だけの小さなテスト `tests/http_signatures_minimal.rs`（`vci_minimal` と同じ形。`HttpSignatureLayer` のパスを使う）を足す。CI の `features` で `cargo test -p komainu --no-default-features --features http-signatures --test http_signatures_minimal` を走らせる。`facade_paths` は変えない（`required-features` を増やすと、`test` ジョブで飛ばされる）。

### 5.4 `Client`

#### ファイルの分割（T3。振る舞いも公開 API も変えない）

| ファイル（`crates/domain/src/client/`） | 中身 |
|---|---|
| `client.rs` | `Client` の定義、登録（`register`、`register_dynamic`、`register_from_metadata_document`）、置き換え（`replace_registration`、`refresh_metadata_document`）、状態の変更、`to_record` と `from_record`、上限の定数、`dedup_types`（`pub(super)`） |
| `accessors.rs` | 読み取りのメソッドと判定（`allows_response_mode`、`resolve_redirect_uri` など）、`RedirectUriError`、`ScopeError` |
| `update.rs` | `ClientUpdate` と `Client::update` |
| `input.rs` | `NewClient`、`ClientRecord` |
| `invariants.rs` | `check_redirect_uris`、`check_invariants` |
| `kinds.rs` | `AccessTokenFormat`、`ResponseMode`、`ClientType`、`GrantType`、`ClientStatus`、`ClientOrigin`、`ExtensionName` |
| `auth_method.rs` | `TokenEndpointAuthMethod`、`TlsClientAuthSubject` |
| `security_profile.rs` | `SecurityProfile` |
| `registration_metadata.rs` | `LanguageTag`、`HttpsUrl`、`Localized`、`RegistrationMetadata`、`DynamicRegistration`、`MetadataDocumentState`、`MetadataRefresh` |
| `tests/`（`mod.rs` と、上のファイルに対応するファイル） | 今の `mod tests`。共通の補助関数は `mod.rs` |

- `Client` のフィールドは `pub(super)` にし、`client` モジュールの外からは今までどおり見えない。
- `check_invariants` は、今のコードを上から順に区切った関数に分け、**今の検査の順序のまま**呼ぶ。関心ごとに集め直さない（順序が変わり、複数の違反があるときのエラーが変わるため）。区切りは順に、出自（CIMD の `introspection_allowed` などの検査を含む）→ グラントの有無 → 鍵が要る設定（Introspection の暗号化、署名付きリクエスト）→ `response_modes` → mTLS のサブジェクト → 種別と認証方式 → グラントとスコープ → redirect URI → `allowed_origins` と `frame_ancestors` → アクセストークン → `authorization_details_types` → Introspection → FAPI。
- 分ける前に、隣り合う区切りの両方に違反する入力で、先の区切りのエラーが返ることを確かめるテストを足す。違反を同時に作れない組は除く。
- `Client { ... }` の全フィールドの組み立てが、`from_record` のほかに 4 か所（登録、置き換え、文書の更新、`update`）にある。`NewClient` から作る 3 か所は、1 つの非公開の関数に寄せる。

#### 属性の型（T4。Breaking）

新しいファイル `settings.rs` に置き、`komainu_domain` の直下に再エクスポートする。

```rust
/// How access tokens are issued to the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessTokenSettings {
    pub format: AccessTokenFormat,              // 旧 access_token_format
    pub audiences: Vec<ResourceUri>,            // 旧 access_token_audiences
    pub signing_alg: SigningAlgorithm,          // 旧 access_token_signing_alg
    pub dpop_bound: bool,                       // 旧 dpop_bound_access_tokens
    pub tls_client_certificate_bound: bool,     // 旧 tls_client_certificate_bound_access_tokens
}

/// What the client may introspect, and how the response is protected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntrospectionSettings {
    pub allowed: bool,                          // 旧 introspection_allowed
    pub signed_response_alg: SigningAlgorithm,  // 旧 introspection_signed_response_alg
    pub encryption: Option<JweSettings>,        // 旧 introspection_encryption
    pub resources: Vec<ResourceUri>,            // 旧 introspection_resources
}

/// How the client sends authorization requests and gets the responses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationSettings {
    pub require_pushed_requests: bool,          // 旧 require_pushed_authorization_requests
    pub require_signed_request_object: bool,    // 旧 require_signed_request_object
    pub response_modes: Option<Vec<ResponseMode>>, // 旧 response_modes
    pub signed_response_alg: SigningAlgorithm,  // 旧 authorization_signed_response_alg
}
```

更新用の型は同じ順序・名前のフィールドを `Option` で持ち、`Debug, Clone, Default, PartialEq, Eq` を導出する。`None` は「変えない」である。

```rust
pub struct AccessTokenUpdate { /* 全フィールドが Option<T> */ }
pub struct IntrospectionUpdate {
    pub encryption: Option<Option<JweSettings>>, // Some(None) は削除。ほかは Option<T>
    /* allowed, signed_response_alg, resources */
}
pub struct AuthorizationUpdate {
    pub response_modes: Option<Option<Vec<ResponseMode>>>, // Some(None) は一覧の削除。ほかは Option<T>
    /* require_pushed_requests, require_signed_request_object, signed_response_alg */
}
```

`Default`（3 つの設定の型に実装する。値は、マイグレーションの列の既定と同じ）:

| 型 | 既定 |
|---|---|
| `AccessTokenSettings` | `Opaque`、audience なし、`Rs256`、結び付けなし |
| `IntrospectionSettings` | 不可、`Rs256`、暗号化なし、リソースなし |
| `AuthorizationSettings` | `false`、`false`、`None`、`Es256` |

入口ごとの既定は `Default` と違うものがある。CLI の `client create` は `introspection_signed_response_alg` が `ES256`、DCR（`registration/validate.rs`）と CIMD（`client_metadata/document.rs`）は `authorization_signed_response_alg` が JARM §3 の `RS256` である。この 3 か所では `..Default::default()` を使わず、全フィールドを書いて今の値を保つ。

持つ側:

| 型 | 変更 |
|---|---|
| `NewClient`、`ClientRecord`、`RegisterClient`、`ClientView` | 上の 13 フィールドを、`access_token: AccessTokenSettings`、`introspection: IntrospectionSettings`、`authorization: AuthorizationSettings` に置き換える |
| `ClientUpdate` | 同じ 13 フィールドを、`access_token: AccessTokenUpdate`、`introspection: IntrospectionUpdate`、`authorization: AuthorizationUpdate` に置き換える（`Option` で包まない） |
| `Client`（非公開のフィールド） | `NewClient` と同じ 3 つを持つ |

- 平らなまま残す: `security_profile`（3 つの型にまたがる）、`auth_method`・`keys`・`tls_client_auth_subject`（クライアント認証）、`authorization_details_types`（認可とトークンの両方で使う）、`allowed_origins`、`frame_ancestors`、スコープとグラント。
- `Client` の読み取りのメソッドは、名前も型も変えない（`access_token_format()`、`dpop_bound_access_tokens()` など）。まとめて写すため、`access_token() -> &AccessTokenSettings`、`introspection() -> &IntrospectionSettings`、`authorization() -> &AuthorizationSettings` を足す。
- エラーのフィールド名と文言（`access_token_audiences must contain ...` など）は、登録のメンバーの名前なので変えない。
- FAPI の補完（`Client::update`）と `keys` の扱いは今のまま。
- rustdoc は、各フィールドの今の説明（仕様の節番号、`keys` が要ることなど）を移す。

### 5.5 重複の解消

| 対象 | まとめ方 | 変えないこと |
|---|---|---|
| 全クライアントの走査（`crates/application/src/admin/mod.rs` の 4 つ: `clients_with_disabled_access_token_alg`、`clients_with_disabled_authorization_response_alg`、`introspection_clients_with_disabled_alg`、`introspection_clients_without_resources`） | `AdminService` の非公開のメソッド 1 つが、`clients().list` を 1000 件ずつ `client_id` の順に読み、クロージャが `Some` を返したものを集める | 4 つの公開のシグネチャ、順序、署名が無効なときに `introspection_clients_with_disabled_alg` が DB を読まずに空を返すこと |
| `AccessTokenSigners` と `ResponseSigners` | `crates/application/src/signing/` に `pub(crate) struct PreparedSigners` を 1 つ置く。`prepare(Option<&SigningKeyService>)` と `get(SigningAlgorithm) -> Result<&SigningKey, SignerUnavailable>`。`SignerUnavailable` は `NotConfigured`、`NotEnabled(SigningAlgorithm)`、`Failed(String)` | 文言は使う側が作る。アクセストークンは `access token signing is not configured`、`access token signing algorithm is not enabled: <alg>`、`access token signing failed: <message>`。認可応答は `authorization response signing is not configured`、`signing algorithm is not enabled: <alg>`、`<message>` |
| `cnf` の JSON | Introspection の応答（`token/request.rs`）も `SenderBinding::confirmation` を使う。`dpop_jkt` があれば `Dpop`、なければ `x5t_s256` の `Certificate` | 応答の JSON |
| `InMemoryDpopReplayCache` と `InMemorySignatureNonceCache` | 非公開のモジュール `replay`（cfg は `dpop` か `http-signatures`）に、`(String, String)` を期限まで覚える型を 1 つ置き、2 つの公開の型が包む | 公開の型と trait、上限 100,000、満杯のときのエラーの文言（`DPoP replay cache is full` と `signature nonce cache is full`）、期限切れの扱い |
| CLI の出力の読み取り（`crates/server/tests/`） | `common::field(out: &str, name: &str) -> String`（`<name>: ` で始まる最初の行の残り。なければ出力を添えて panic）を、`cli.rs`、`credential_issuer.rs`、`e2e_scenario.rs`、`serve.rs` の同じ関数と、`signing.rs` の直書きの代わりに使う。`signing.rs` の `.trim()` は落としてよい | 1 行目であることも確かめている `kid: ` の読み取り（`credential_key.rs`、`credential_issuer.rs`）は対象にしない |

テストは、共通にした実装の側に寄せる。2 つのキャッシュの公開の型には、それぞれ trait を通した確認を 1 つ残す。

### 5.6 予約メンバー

- `RESERVED_METADATA_MEMBERS` の `introspection_signing_alg_values_supported` の後に、`introspection_encryption_alg_values_supported` と `introspection_encryption_enc_values_supported` を足す。
- 抜けの原因は、既存のテスト `reserved_members::every_serialized_member_is_reserved`（`crates/http/src/metadata.rs`）がこの 2 つを埋めていないことである。このテストの `AuthorizationServerMetadata` を、`..` を使わない構造体式で全フィールドを埋める形にし、フィールドを足すとコンパイルが通らなくなるようにする。`extensions` は空にし、出力されたキーの集合に `signed_metadata` を足したものが、`RESERVED_METADATA_MEMBERS` の集合と等しいことを確かめる（空の値が出力から落ちて、抜けを見逃すのを防ぐ）。
- この 2 つを返す `ExtensionClientAuth` は `build` で失敗するようになるので、CHANGELOG の Breaking に書く。

### 5.7 `komainu-test-support`

`crates/test-support`、`publish = false`。ワークスペースの `[workspace.dependencies]` には `version` を付けずに `path` だけで書く（公開する crate の dev 依存から、`cargo publish` が取り除けるようにするため）。

```rust
/// An empty database on the shared PostgreSQL. Dropping the value drops the database.
pub struct TestDatabase { /* 非公開 */ }

impl TestDatabase {
    /// `postgres://postgres:postgres@127.0.0.1:<port>/<name>`
    pub fn url(&self) -> &str;
}

/// 共有のコンテナがなければ起動し、空の DB を作る。失敗したら panic する
pub async fn database() -> TestDatabase;
```

- コンテナ: `postgres:16-alpine`、名前 `komainu-test-postgres-16-v1`、引数 `-c fsync=off -c max_connections=1000`。`testcontainers` の feature `reusable-containers` と `ReuseDirective::Always` で使い回す。**テストが終わっても止めない**（nextest はテストごとに別のプロセスで、全体の終わりに止める場所がない）。止まっていれば起動し直す。
- 設定を変えるとき: `testcontainers` は名前とラベルだけでコンテナを探し、イメージと引数を比べない。引数を変えたら名前の `v1` を上げる。名前の照合は部分一致なので、ラベル `id.komainu.test-postgres=16-v1` も付ける。
- 起動の競合: 一時ディレクトリの `komainu-test-postgres-16-v1.lock` を `std::fs::File::lock` で排他し、その中で、コンテナの取得と、接続できるまでの待ち（100 ms おき、最長 60 秒。イメージの取得と `start()` の待ちは含まない）を行う。使い回しの経路では `testcontainers` が準備完了を待たないので、この待ちは省けない。ポートは起動し直すと変わるので、毎回ロックの中で取り直す。一時ディレクトリが違うプロセスどうしでは排他が効かず、作成が名前の衝突で失敗しうるが、再試行はせず panic する。ロックの待ちは `spawn_blocking` で行い、テストのランタイムを止めない。`CREATE DATABASE` はロックの外で行う。
- DB の名前: `komainu_test_<UUIDv4 の simple 形式>`。
- `Drop`: 別のスレッドの `current_thread` のランタイムで `DROP DATABASE ... WITH (FORCE)` を実行し、終わりを待つ。失敗しても panic せず、標準エラーに書く。強制終了したテストの DB は残る。
- 片付け: `docker rm -f -v komainu-test-postgres-16-v1`。`CONTRIBUTING.md` に書く。
- 使う側: `adapter-postgres`、`vc-postgres`、`server` の `tests/common` の `TestDb` は、`ContainerAsync` の代わりに `TestDatabase` を持つ。`TestDb` のフィールドと関数（`start_raw`、`start`、`start_db`）の名前は変えない。フィールドは `pool` を先、`TestDatabase` を後に置く。`adapter-postgres` の `conformance.rs` は、ケースごとに `database()` を呼び、`TestDatabase` を `Arc<Mutex<Vec<_>>>` にためて、関数の最後に落とす。`komainu-testkit` の API は変えない（今の `conformance_<n>` は、共有すると名前がぶつかる）。`crates/server/src/credential_issuer/data.rs` の `pg_tests::repository_round_trip` もコンテナを直接起動しているので、`komainu_test_support::database()` に替える。3 つの crate の dev 依存の `testcontainers-modules` は外す。
- `komainu-testkit` には置かない。公開する crate なので、利用者に `testcontainers` と `sqlx` の依存が付く。

## 6. タスク計画

1 タスクを 1 コミットにし、全部を 1 つの PR にする。各タスクで、関係する文書と `CHANGELOG.md` の `[Unreleased]` も直す。`T1` 以降の共通の検証は次の 2 つで、各タスクの「検証」には足すものだけを書く。

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --features pg-tests -- -D warnings
```

```mermaid
graph LR
  T1[T1 proxy] --> T2[T2 feature]
  T3[T3 Client の分割] --> T4[T4 属性の型]
  T2 --> T5[T5 重複]
  T4 --> T5
  T6[T6 予約メンバー] --> T8
  T5 --> T7[T7 共有 Postgres]
  T7 --> T8[T8 文書の仕上げ]
```

### T1. プロキシと証明書ヘッダーを 1 つにする

- 依存: なし
- 対象: `crates/resource-server/src/{proxy.rs,mtls.rs,lib.rs}`、`crates/http/src/{proxy.rs,client_cert.rs}`、`crates/http/Cargo.toml`、`crates/resource-server/README.md`、`docs/security/{rfc8705.md,rfc7800.md}`（根拠のリンク）、`CHANGELOG.md`（Added）
- 内容: §5.1（F-1、F-2、N-1）
- 完了条件: §5.1 のモジュールに、境界（射影アドレス、`/0`、行の重複、パラメータ、空の List、8 個と 9 個、末尾のビット、前後のタブ）のテストがある。`MtlsConfig` のエラーの順序のテストがある
- 検証: `cargo nextest run -p komainu-http -p komainu-resource-server --all-features`、`cargo test --doc -p komainu-http -p komainu-resource-server --all-features`

### T2. feature の規則、CI、facade の `http-signatures`

- 依存: T1
- 対象: `crates/resource-server/src/layer.rs`、`crates/komainu/{Cargo.toml,src/lib.rs,tests/http_signatures_minimal.rs}`、`.github/workflows/ci.yml`、`docs/design/library/README.md`、`crates/resource-server/README.md`（`dpop` の行が表にないので足す）、`CHANGELOG.md`（Added）
- 内容: §5.2、§5.3（F-3〜F-5）
- 完了条件: `ci.yml` に足したコマンドが手元ですべて通る
- 検証: 足したコマンド、`cargo nextest run -p komainu --all-features`

### T3. `Client` のファイルを分ける

- 依存: なし
- 対象: `crates/domain/src/client/`、`docs/security/`（`client.rs` を根拠にしているリンクを、移した先のファイルに直す）
- 内容: §5.4 の「ファイルの分割」（F-6）。公開 API を変えないので CHANGELOG には書かない
- 完了条件: テストの数は、足した順序のテストの分だけ増えている。`mod tests` の既存のテストの中身を変えていない。`docs/` のほかは `komainu-domain` だけを変えている。`docs/security/` の `client.rs` へのリンクが、どれも今そこにある関数かテストを指している
- 検証: `cargo nextest run -p komainu-domain`、`cargo check --workspace --all-targets --features pg-tests`

### T4. `Client` の属性を 3 つの型にまとめる

- 依存: T3
- 対象: `crates/domain/src/client/`、`crates/application/`、`crates/adapter-postgres/`、`crates/testkit/`、`crates/http/tests/`、`crates/server/src/cli/`、`crates/komainu/{examples,tests}/`、型のフィールドを書いている `docs/`（`docs/design/changes/` を除く）、`CHANGELOG.md`（Breaking。旧い名前と新しい名前の対応を書く）
- 内容: §5.4 の「属性の型」（F-7）
- 完了条件: 既存のテストの期待値（CLI の出力、JSON、エラーの文言）を変えていない
- 検証: `cargo nextest run --workspace --features pg-tests`、`cargo test --doc --workspace --features pg-tests`

### T5. 重複を 1 つにする

- 依存: T2、T4
- 対象: `crates/application/src/{admin/mod.rs,signing/,token/,authorization/}`、`crates/resource-server/src/{replay.rs,dpop.rs,http_signatures/nonce.rs,lib.rs}`、`crates/server/tests/`、`docs/security/{rfc9068.md,rfc9449.md}`（根拠のリンク）
- 内容: §5.5（F-9）
- 完了条件: 走査の処理が 1 つになり、1001 件のクライアントで 2 ページ目まで読むテストがある（なければ足す）
- 検証: `cargo nextest run -p komainu-application -p komainu-resource-server --all-features`、`cargo nextest run -p komainu-server --features pg-tests`、`dpop` と `http-signatures` の単独の `cargo test -p komainu-resource-server`

### T6. 予約メンバーの抜けを直す

- 依存: なし（番号の順にコミットする）
- 対象: `crates/application/src/capabilities.rs`、`crates/http/src/metadata.rs`（テスト）、`CHANGELOG.md`（Breaking）
- 内容: §5.6（F-8）
- 完了条件: 2 つのメンバーを外すと、直したテストが落ちる
- 検証: `cargo nextest run -p komainu-application -p komainu-http`

### T7. DB テストで Postgres を共有する

- 依存: T5
- 対象: `Cargo.toml`、`Cargo.lock`、`crates/test-support/`、`crates/{adapter-postgres,vc-postgres,server}/{Cargo.toml,tests/}`、`crates/server/src/credential_issuer/data.rs`（テスト）、`CONTRIBUTING.md`、`README.md` と `docs/design/core/README.md` の DB テストの説明
- 内容: §5.7（F-10、N-2〜N-4）。利用者に見えないので CHANGELOG には書かない。公開する crate は 18 のままなので `docs/releasing.md` は変えない。`CLAUDE.md` の「18 クレートのワークスペース」は、メンテナーが直す
- 完了条件: F-10 と N-4 を満たす。実行の後に `komainu_test_` で始まる DB が残らない。コンテナを止めた状態、消した状態のどちらからでも通る
- 検証: `cargo nextest run --workspace --features pg-tests`、`cargo test -p komainu-adapter-postgres --features pg-tests`、`python3 scripts/release.py`（コミットの後。作業ツリーに変更があると `cargo publish` が止まる）

### T8. 文書を仕上げる

- 依存: T6、T7
- 対象: `docs/design/library/README.md`、`docs/design/resource-server/README.md`、`docs/design/README.md`、本書の状態
- 内容:
  - library: §3 の依存と feature の表（`http` の行の `mtls`、`http-signatures` の行、既定で無効な feature の一覧）、§2 の `resource_server` の再エクスポートの条件、§4.7 の表（`komainu-resource-server` の検査）、非公開の crate `komainu-test-support`、§5 に次の判断を足す: プロキシと証明書ヘッダーの置き場所、RS の feature の規則、facade に載せる RS の feature、`Client` の属性の型、共有の Postgres
  - resource-server: モジュールの表に `proxy`、facade が再エクスポートする範囲（§2 と §3）、§5 の「ファサードは検証器を再エクスポートしない」に `http-signatures` を載せたことを足す
- 完了条件: `docs/design/` の領域の文書に、整理前の構成の説明が残らない
- 検証: `cd site && npm ci && npm run build && npm run check:links`

## 7. 未決事項

なし。
