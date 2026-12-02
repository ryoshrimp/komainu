# Credential Issuer の役割と Credential Issuer メタデータ 設計書

- 状態: 実装済み
- 最終更新: 2026-12-02
- 関連: [#36](https://github.com/ryoshrimp/komainu/issues/36)（OpenID4VCI）、[#35](https://github.com/ryoshrimp/komainu/issues/35)（M2 の割り当て）、[#37](https://github.com/ryoshrimp/komainu/issues/37)（SD-JWT VC）、[#38](https://github.com/ryoshrimp/komainu/issues/38)（mdoc）、[OpenID for Verifiable Credential Issuance 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html)（以下 OID4VCI）§12.2 と Appendix A、設計書 [resource-server](../../resource-server/README.md)、[metadata](../../metadata/README.md)、[library](../../library/README.md)

## 1. 概要

OpenID4VCI（#36）に入る前に、komainu が受け持つ役割と crate の分け方を決め、その最初の部品として Credential Issuer メタデータ（OID4VCI §12.2）を実装する。

- komainu は認可サーバー（AS）に加えて Credential Issuer も持つ。Issuer は新しい crate `komainu-vci` に置き、AS の crate（domain、application、http）には依存させない。AS だけを使う利用者はこの crate を入れずに済み、Issuer は同じプロセスの komainu とも、別プロセスの komainu や他の AS とも組める。
- 今回は `komainu-vci` を作り、メタデータの型 `CredentialIssuerMetadata` と、それを `/.well-known/openid-credential-issuer` で配信する axum の `Router` を入れる。Credential エンドポイントなどの残りは、後の Issue で同じ crate に足す。

## 2. 要件

### 2.1 利用者と目的

- komainu を組み込んで VC を発行したい開発者。Issuer のメタデータを型で組み立て、仕様に合わない文書を出さないようにしたい。
- ウォレット。`GET /.well-known/openid-credential-issuer[/<path>]` で、どの形式の Credential をどのエンドポイントで受け取れるかを知る。
- メンテナー。後続の Issue（Credential エンドポイント、Pre-Authorized Code、#37、#38）がどの crate に何を足すかの指針を持つ。

### 2.2 スコープ

- やること
  - 役割と crate の分け方を決める（§3）。
  - crate `komainu-vci`（`crates/vci`）を作り、ワークスペース、公開順（`scripts/release.py`、`docs/releasing.md`）、CI の依存の検査に加える。
  - `CredentialIssuerMetadata` とその builder、表示（display）、claims、Credential の構成の型を作る。
  - 形式は `dc+sd-jwt`（SD-JWT VC）と `mso_mdoc`（mdoc）だけを型で持つ。
  - 配信用の `well_known_path`、`well_known_url`、`router`、`IntoResponse`。
  - crate の README、ルートの README の crate の表、CHANGELOG、`CLAUDE.md` の crate 数、`docs/releasing.md`、ロードマップの更新。
  - OID4VCI のチェックリスト `docs/security/oid4vci.md`（今回実装する §12.2 の範囲）と、サイトの仕様ページ。
- やらないこと
  - Credential エンドポイント、Nonce エンドポイント、Deferred・Notification エンドポイント、Credential Offer、Pre-Authorized Code grant、`authorization_details`、proof の検証、VC への署名。後の Issue で作る（§3.3）。
  - メタデータの `nonce_endpoint`、`deferred_credential_endpoint`、`notification_endpoint`、`credential_request_encryption`、`credential_response_encryption`、`batch_credential_issuance`、`signed_metadata`（`application/jwt` の応答）、`key_attestations_required`。対応する機能を作るときに足す。実装していない機能をメタデータに載せない（[metadata](../../metadata/README.md) と同じ方針）。例外は下の「方針からの例外と仕様からの逸脱」。
  - `jwt_vc_json`、`jwt_vc_json-ld`、`ldp_vc` の形式。`#[non_exhaustive]` にして後から足せるようにする。
  - proof の種類の `di_vp` と `attestation`、binding method の `did:*`。
  - `Accept-Language` による表示の絞り込みと `Content-Language`。常に全ロケールを返す（OID4VCI §12.2.2 で許される）。
  - ファサード crate `komainu` への feature の追加と再エクスポート。Credential エンドポイントができてから足す。
  - AS メタデータの `pre-authorized_grant_anonymous_access_supported`（OID4VCI §12.3）。Pre-Authorized Code grant と一緒に入れる。
  - CORS プリフライト（OPTIONS）への応答。AS メタデータと PRM と同じく扱わない。
  - 色（`background_color`、`text_color`）が CSS の色として正しいかの検査。
  - `CredentialConfiguration` や表示の型から値を読み出すメソッド。今回は組み立てて出すだけで、読む利用者がいない。
  - ロゴと背景画像の `http` の URI。ウォレットが平文で画像を取りに行くのを避ける。
- 方針からの例外と仕様からの逸脱
  - `credential_endpoint` は仕様で必須なので、エンドポイントがまだなくても載せる（叩くと 404）。`key_binding` による `cryptographic_binding_methods_supported` と `proof_types_supported` も、proof の検証がまだなくても宣言できるようにする。そのかわり、crate の README と rustdoc に「Credential エンドポイントができるまで、このメタデータを本番で公開しない」と書く。
  - OID4VCI §12.2.1 は識別子を `https` に限り、§12.2.4 は `credential_endpoint` を `https` に限る。komainu は開発用にループバック（`localhost`、`127.0.0.1`、`[::1]`）だけ `http` を許す。`ProtectedResourceMetadata` と AS の issuer と同じ扱い。
  - 識別子のパスが `/`（`https://issuer.example/`）のとき、well-known のパスは末尾の `/` を除いてから挿入した `/.well-known/openid-credential-issuer` だけにする（RFC 8414 §3.1 と同じ解釈、`ProtectedResourceMetadata` と同じ）。`/.well-known/openid-credential-issuer/` では答えない。
  - `docs/security/README.md` の規約（Issue 1 つに Gap 1 つ、komainu にない機能は `Not applicable`）に対し、OID4VCI のチェックリストでは、まだない機能を機能ごとに 1 行の `Gap (#36)` にする。#36 が OID4VCI 対応をまとめる Issue のため（§6 の T4）。

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | Issuer 識別子を検査して保持する | `https://issuer.example`、`https://issuer.example/`、`https://issuer.example/tenant`、`http://localhost:8080`、`http://127.0.0.1/x`、`http://[::1]` は受け入れ、`credential_issuer` に受け取ったままの文字列が出る。`http://issuer.example`、`https://issuer.example?x=1`、`https://issuer.example#f`、`https://u@issuer.example`、`https://issuer.example/a/../b`（正規形でない）、`https://issuer.example/:id`、`ftp://issuer.example`、`not a url` は `build()` が `MetadataError::InvalidCredentialIssuer` を返す |
| F-2 | `credential_endpoint` を識別子から導く | 識別子が `https://issuer.example` と `https://issuer.example/` のとき `https://issuer.example/credential`、`https://issuer.example/tenant` と `https://issuer.example/tenant/` のとき `https://issuer.example/tenant/credential` になる |
| F-3 | AS の識別子を並べられる | `authorization_server` を 2 回呼ぶと、その順で `authorization_servers` に出る。1 回も呼ばないとメンバーが出ない（仕様では「Issuer 自身が AS」を意味する。AS の issuer が Issuer の識別子と違うなら必ず呼ぶ、と rustdoc と README に書く）。F-1 と同じ規則に反すると `InvalidAuthorizationServer`、同じ文字列を 2 回渡すと `DuplicateAuthorizationServer` |
| F-4 | Credential の構成を ID つきで並べられる | `credential_configurations_supported` は ID をキーとする JSON オブジェクトで、追加した順に出る。構成が 1 つもないと `NoCredentialConfiguration`、ID が空か制御文字を含むと `InvalidConfigurationId`、同じ ID を 2 回追加すると `DuplicateConfigurationId` |
| F-5 | SD-JWT VC の構成を作れる | `CredentialConfiguration::sd_jwt_vc("https://credentials.example/identity")` は `"format": "dc+sd-jwt"` と `"vct": "https://credentials.example/identity"` を出す。`vct` が空か制御文字を含むと `ConfigurationError::InvalidVct` |
| F-6 | mdoc の構成を作れる | `CredentialConfiguration::mso_mdoc("org.iso.18013.5.1.mDL")` は `"format": "mso_mdoc"` と `"doctype": "org.iso.18013.5.1.mDL"` を出す。`doctype` が空か制御文字を含むと `ConfigurationError::InvalidDoctype` |
| F-7 | 構成に scope を付けられる | `scope("identity")` で `"scope": "identity"` が出る。付けないとメンバーが出ない。RFC 6749 の scope-token でない値（空、空白や `"`、`\` を含む）は `InvalidScope` |
| F-8 | Credential の署名アルゴリズムを宣言できる | SD-JWT VC に `[CredentialSigningAlg::jose("ES256"), CredentialSigningAlg::jose("EdDSA")]` を渡すと `["ES256","EdDSA"]`、mdoc に `[CredentialSigningAlg::cose(-7), CredentialSigningAlg::cose(-9)]` を渡すと `[-7,-9]` が出る。呼ばないとメンバーが出ない。空のリスト、形式と種類が合わない値（SD-JWT に COSE、mdoc に JOSE）、§5.1 の「JOSE のアルゴリズム名」に合わない名前（空、`none`、`HS256`・`HS384`・`HS512`、空白・制御文字・ASCII 以外を含む）は `InvalidSigningAlgorithm`、重複は `DuplicateSigningAlgorithm` |
| F-9 | 鍵の結び付けを宣言できる | `key_binding(["ES256"])` を呼ぶと、SD-JWT VC では `"cryptographic_binding_methods_supported": ["jwk"]`、mdoc では `["cose_key"]` と、`"proof_types_supported": {"jwt": {"proof_signing_alg_values_supported": ["ES256"]}}` が同時に出る。呼ばないとどちらも出ない。空のリスト、§5.1 の「JOSE のアルゴリズム名」に合わない名前（空、`none`、`HS256`・`HS384`・`HS512`、空白・制御文字・ASCII 以外を含む）は `InvalidProofSigningAlgorithm`、重複は `DuplicateProofSigningAlgorithm` |
| F-10 | 構成に表示を付けられる | `display(CredentialDisplay::new("Identity").locale("en-US").description(...).background_color("#12107c").text_color("#ffffff").logo(...).background_image(...))` で `credential_metadata.display` の要素が出る。表示も claims もないと `credential_metadata` が出ない |
| F-11 | 構成に claims を付けられる | `claim(ClaimDescription::new([ClaimPathElement::name("address"), ClaimPathElement::name("street")]).mandatory(true).display(ClaimDisplay::new("Street").locale("en")))` で `credential_metadata.claims` に `{"path":["address","street"],"mandatory":true,"display":[{"name":"Street","locale":"en"}]}` が出る。`ClaimPathElement::Index(0)` は `0`、`All` は `null` になる。`mandatory` を呼ばないとメンバーが出ない。空のパスと、mdoc で先頭 2 要素が名前でないパスは `InvalidClaimPath`、同じ構成で同じパスが 2 回出ると `DuplicateClaimPath`、先に追加したパスと矛盾する（§5.1 の「パスの矛盾」。例: `["a", null]` と `["a", 0]`、`["a", "b"]` と `["a", 0]`）と `ContradictoryClaimPath` |
| F-12 | Issuer に表示を付けられる | `display(IssuerDisplay::new("Example Issuer").locale("en-US").logo(Logo::new(url).alt_text("logo")))` で `display` に `{"name":"Example Issuer","locale":"en-US","logo":{"uri":"…","alt_text":"logo"}}` が出る。呼ばないとメンバーが出ない |
| F-13 | 表示の値を検査する | 名前・説明・代替テキストが空か制御文字を含むと `DisplayError::InvalidText`、locale が BCP 47 の形（英数字 1〜8 文字の subtag を `-` でつないだもの）でないと `InvalidLocale`、同じ表示リスト（Issuer、構成、claim のそれぞれ）で locale が重複する（ASCII の大文字小文字を区別せずに比べる。`en-US` と `en-us` は重複。locale なし同士も重複とみなす）と `DuplicateLocale`、ロゴと背景画像の URI の scheme が `https` と `data` 以外（`http` を含む）だと `InvalidImageUri`、色が空か制御文字を含むと `InvalidColor` |
| F-14 | well-known のパスと URL を求められる | 識別子が `https://issuer.example` と `https://issuer.example/` のとき `/.well-known/openid-credential-issuer`、`https://issuer.example/tenant` のとき `/.well-known/openid-credential-issuer/tenant`、`http://127.0.0.1:3000/a/` のとき `/.well-known/openid-credential-issuer/a/`。URL はそのパスを識別子の origin に付けたもの。`router()` は `https://issuer.example/` のとき `/.well-known/openid-credential-issuer/` に 404 を返す |
| F-15 | メタデータを配信できる | `router()` のパスへの `GET` は 200、`Content-Type: application/json;charset=UTF-8`、`Cache-Control: public, max-age=3600`、`Access-Control-Allow-Origin: *` で、本文は `serde_json::to_value(&metadata)` と等しい。`HEAD` は同じヘッダーで本文なし。`POST` は 405。別のパスは 404 |

エラーの名前は §4.3 の型のもの。構成の中のエラーは `MetadataError::InvalidConfiguration { id, source }` に包まれ、Issuer の表示のエラーは `MetadataError::InvalidDisplay(source)` に包まれる。

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 依存の独立 | `komainu-vci` の通常の依存に、komainu の他の crate と `reqwest` が入らない。単体でもビルドできる（ワークスペースの他の crate が有効にした feature に頼らない） | CI の `lint` ジョブに下のステップ、`features` ジョブに `cargo test -p komainu-vci` を足す |
| N-2 | 文書 | 公開項目すべてに rustdoc があり、例は doctest で動く | `#![deny(missing_docs)]`、`cargo test --doc -p komainu-vci` |
| N-3 | 公開の順 | `scripts/release.py` の検査が通る | `python3 -m unittest discover -s scripts -p 'test_*.py'` と `python3 scripts/release.py`（dry run。コミット済みのきれいな木で実行する）|
| N-4 | 既存の検査 | CLAUDE.md の「確認」のコマンドがすべて通る | 同左 |

N-1 の `lint` ジョブのステップ（1 行目は crate 自身なので除く）:

```yaml
      - name: komainu-vci depends on no other komainu crate and not on reqwest
        run: |
          set -o pipefail
          deps=$(cargo tree -p komainu-vci -e normal --prefix none | tail -n +2)
          if grep -E '^(komainu-[a-z-]+|reqwest) ' <<<"$deps"; then exit 1; fi
```

### 2.5 前提と制約

- Rust edition 2024、ツールチェーンは CI と同じ 1.100。依存はワークスペースの `axum` 0.8、`serde`、`serde_json`、`url`、`thiserror`。dev-dependencies は `tower = { workspace = true, features = ["util"] }`、`tokio = { workspace = true, features = ["macros", "rt-multi-thread"] }`、`http-body-util.workspace = true`。ワークスペースにない外部 crate は入れない。
- ワークスペースの `url` は `serde` feature を有効にしていない。`Url` の値は `Url::as_str()` で文字列として出す（`komainu-resource-server` の `serialize_url` と同じ）。`Url` に `Serialize` を求める derive は書かない。
- バージョンはワークスペース共通（`version.workspace = true`）。
- crate の作りは `komainu-resource-server` に揃える（`#![doc = include_str!("../README.md")]`、`#![deny(missing_docs)]`、`[lints] workspace = true`、エラーは `thiserror` の `#[non_exhaustive]` enum）。
- 文書は英語（README、CHANGELOG、`docs/releasing.md`）。この設計書は日本語。

## 3. 全体構成

### 3.1 役割の分担

OID4VCI では、ウォレットが AS からアクセストークンを受け取り、Credential Issuer の Credential エンドポイントに出して Credential を受け取る。Credential Issuer は OAuth の保護されたリソースにあたる。

- **AS**（既存の `komainu-http` ほか）: トークンの発行。OID4VCI 用には後で Pre-Authorized Code grant（#27 のグラントの拡張ポイントに載せる）と `authorization_details`（`openid_credential`、#31）を足す。
- **Credential Issuer**（新しい `komainu-vci`）: メタデータ、Credential Offer、Nonce と proof の検証、Credential エンドポイント、Credential への署名。どのクレームを載せるかは埋め込む側がポート（trait）で渡す。
- 組み合わせ: 同じプロセスなら `komainu-http::TokenServiceVerifier` で、別プロセスなら `komainu-resource-server` の `JwtVerifier` か `IntrospectionVerifier` でトークンを検証する。`komainu-vci` は AS の実装に依存しないので、どちらでも、また他社の AS とでも組める。

| crate | 依存 | 役割 |
|---|---|---|
| `komainu-vci`（新規） | 今回: `axum`、`serde`、`serde_json`、`url`、`thiserror`。後で: `komainu-resource-server`（Bearer の検証）、`komainu-jose`（proof の検証と署名） | Credential Issuer |
| `komainu-http`、`komainu-application`、`komainu-domain` | 変えない | AS |
| `komainu`（ファサード） | 今回は変えない | 後で既定で無効の feature `vci` を足し、`komainu_vci as vci` を再エクスポートする |

```mermaid
graph LR
  wallet[ウォレット] -->|トークンの要求| as[komainu-http AS]
  wallet -->|メタデータ・Credential の要求| vci[komainu-vci Issuer]
  vci -.後で.-> rs[komainu-resource-server]
  vci -.後で.-> jose[komainu-jose]
```

### 3.2 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| Issuer の置き場所 | 新しい crate `komainu-vci` 1 つ | AS だけの利用者に Issuer のコードを入れない。別プロセスや他の AS でも使える | 既存の application と http に足す（AS だけの利用者にも入る）、層ごとに 3 crate に分ける（crate が増えるわりに得がない） |
| AS との結び付き | AS の crate に依存しない | Credential Issuer は保護されたリソースで、`komainu-resource-server` の検証器でつなげる | `komainu-application` のストアを直接使う（別プロセスや他の AS で使えない） |
| 形式 | `dc+sd-jwt` と `mso_mdoc` を型で持つ | 予定している #37、#38 と HAIP の形式。必須の `vct` と `doctype` を型で強制できる | 任意の JSON（必須項目を検査できない）、型と任意 JSON の併用 |
| 組み立て | builder と最後の `build()` での検査 | 項目が多く、相互の検査（ID の重複など）を 1 か所にまとめられる | メソッドごとに `Result` を返す（`ProtectedResourceMetadata` の形。呼ぶ側の `?` が増える） |
| `credential_endpoint` | 識別子から導く（変えられない） | 後でこの crate 自身が `/credential` を配信する。AS メタデータがエンドポイントを導くのと同じ | 設定で受ける |
| 鍵の結び付け | `key_binding` 1 つで binding method と `proof_types_supported.jwt` を入れる | OID4VCI §12.2.4 の「片方があればもう片方も必須」を型で守る | 別々のメソッド |
| JSON の出力 | `serde` の `Serialize`（構成のマップは `serialize_map` で追加順に出す） | `serde_json` の `preserve_order` を足さずに順序を保てる | `serde_json::Map`（キーの順が変わる） |

### 3.3 後続の作業（今回は作らない）

後続の Issue が `komainu-vci` に足すものの目安。順番と範囲はそれぞれの Issue で決める。

- Credential エンドポイント（`POST {issuer}/credential`）: `komainu-resource-server` の `BearerLayer` で守り、クレームはポートで受ける。メタデータの `credential_endpoint` はこのとき実際に答えるようになる。
- Nonce エンドポイントと jwt proof の検証（`komainu-jose`）。メタデータに `nonce_endpoint` を足す。
- Credential Offer と Pre-Authorized Code grant（AS 側は #27 の拡張ポイント）。AS メタデータに `pre-authorized_grant_anonymous_access_supported` を足す。
- 応答の暗号化、batch、Deferred、Notification。
- ファサードの feature `vci`。

### 3.4 主要な流れ

1. 埋め込む側が `CredentialIssuerMetadata::builder(issuer)` に AS、表示、構成を足し、`build()` で検査済みの値を得る。失敗したら起動を止める。
2. `metadata.router()` を自分の axum の `Router` に `merge` する。
3. ウォレットが `GET {origin}/.well-known/openid-credential-issuer{path}` を送ると、JSON が返る。

## 4. コンポーネント間の契約

公開 API はすべて crate の直下から使える（`komainu_vci::CredentialIssuerMetadata` など）。モジュールの分け方は実装に任せる。

### 4.1 メタデータ

```rust
/// OID4VCI §12.2.4 Credential Issuer metadata. Built only through the builder, so every value
/// has passed the checks of `build()`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CredentialIssuerMetadata { /* private */ }

impl CredentialIssuerMetadata {
    /// Starts a builder. `credential_issuer` is checked in `build()`.
    pub fn builder(credential_issuer: impl Into<String>) -> CredentialIssuerMetadataBuilder;

    /// The identifier exactly as given.
    pub fn credential_issuer(&self) -> &str;
    /// The authorization server identifiers exactly as given, in order. Empty when none was added.
    pub fn authorization_servers(&self) -> &[String];
    /// `{credential_issuer}/credential` (F-2).
    pub fn credential_endpoint(&self) -> &Url;
    /// The ids of the configurations in the order they were added.
    pub fn credential_configuration_ids(&self) -> impl Iterator<Item = &str>;

    /// `/.well-known/openid-credential-issuer` followed by the identifier's path (F-14).
    pub fn well_known_path(&self) -> String;
    /// The identifier's origin with `well_known_path()`.
    pub fn well_known_url(&self) -> Url;
    /// A router that answers `GET` (and `HEAD`) at `well_known_path()` only (F-15).
    pub fn router<S>(&self) -> axum::Router<S>
    where
        S: Clone + Send + Sync + 'static;
}

impl axum::response::IntoResponse for CredentialIssuerMetadata { /* F-15 の応答 */ }

#[derive(Debug, Clone)]
#[must_use]
pub struct CredentialIssuerMetadataBuilder { /* private */ }

impl CredentialIssuerMetadataBuilder {
    /// Appends an authorization server identifier.
    pub fn authorization_server(self, issuer: impl Into<String>) -> Self;
    /// Appends a display object of the issuer.
    pub fn display(self, display: IssuerDisplay) -> Self;
    /// Appends a credential configuration under `id`.
    pub fn credential_configuration(self, id: impl Into<String>, configuration: CredentialConfiguration) -> Self;
    /// Checks everything and returns the metadata, or the first error found (§4.4 の順).
    pub fn build(self) -> Result<CredentialIssuerMetadata, MetadataError>;
}
```

`Url` は `url::Url`。crate は `pub use url::Url;` で再エクスポートする（`komainu-http` と同じ）。

`authorization_server` の rustdoc には、1 回も呼ばないと `authorization_servers` が出ず、ウォレットは Issuer の識別子を AS の issuer として扱うことを書く。

### 4.2 構成、claims、表示

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct CredentialConfiguration { /* private */ }

impl CredentialConfiguration {
    /// `format: "dc+sd-jwt"` with `vct`.
    pub fn sd_jwt_vc(vct: impl Into<String>) -> Self;
    /// `format: "mso_mdoc"` with `doctype`.
    pub fn mso_mdoc(doctype: impl Into<String>) -> Self;
    /// Sets `scope`, replacing an earlier value.
    pub fn scope(self, scope: impl Into<String>) -> Self;
    /// Sets `credential_signing_alg_values_supported`, replacing an earlier value.
    pub fn credential_signing_algs(self, algs: impl IntoIterator<Item = CredentialSigningAlg>) -> Self;
    /// Sets `cryptographic_binding_methods_supported` (`jwk` or `cose_key`) and
    /// `proof_types_supported.jwt.proof_signing_alg_values_supported`, replacing an earlier value.
    pub fn key_binding<I, S>(self, proof_signing_algs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>;
    /// Appends a display object to `credential_metadata.display`.
    pub fn display(self, display: CredentialDisplay) -> Self;
    /// Appends a claims description to `credential_metadata.claims`.
    pub fn claim(self, claim: ClaimDescription) -> Self;
}

/// One value of `credential_signing_alg_values_supported`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CredentialSigningAlg {
    /// A JOSE algorithm name (`dc+sd-jwt`), serialized as a string.
    Jose(String),
    /// A COSE algorithm identifier (`mso_mdoc`), serialized as an integer.
    Cose(i64),
}
impl CredentialSigningAlg {
    pub fn jose(name: impl Into<String>) -> Self;
    pub fn cose(id: i64) -> Self;
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct ClaimDescription { /* private */ }
impl ClaimDescription {
    pub fn new(path: impl IntoIterator<Item = ClaimPathElement>) -> Self;
    /// Sets `mandatory`.
    pub fn mandatory(self, mandatory: bool) -> Self;
    /// Appends a display object.
    pub fn display(self, display: ClaimDisplay) -> Self;
}

/// One element of a claims path pointer (OID4VCI Appendix C).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClaimPathElement {
    /// An object member, serialized as a string.
    Name(String),
    /// An array index, serialized as a non-negative integer.
    Index(u64),
    /// All elements of an array, serialized as `null`.
    All,
}
impl ClaimPathElement {
    pub fn name(name: impl Into<String>) -> Self;
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct ClaimDisplay { /* private */ }
impl ClaimDisplay {
    pub fn new(name: impl Into<String>) -> Self;
    pub fn locale(self, locale: impl Into<String>) -> Self;
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct CredentialDisplay { /* private */ }
impl CredentialDisplay {
    pub fn new(name: impl Into<String>) -> Self;
    pub fn locale(self, locale: impl Into<String>) -> Self;
    pub fn logo(self, logo: Logo) -> Self;
    pub fn description(self, description: impl Into<String>) -> Self;
    pub fn background_color(self, color: impl Into<String>) -> Self;
    /// `background_image.uri`.
    pub fn background_image(self, uri: Url) -> Self;
    pub fn text_color(self, color: impl Into<String>) -> Self;
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct IssuerDisplay { /* private */ }
impl IssuerDisplay {
    pub fn new(name: impl Into<String>) -> Self;
    pub fn locale(self, locale: impl Into<String>) -> Self;
    pub fn logo(self, logo: Logo) -> Self;
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct Logo { /* private */ }
impl Logo {
    pub fn new(uri: Url) -> Self;
    pub fn alt_text(self, alt_text: impl Into<String>) -> Self;
}
```

- 設定系のメソッド（`locale`、`logo`、`scope` など値を 1 つ持つもの）は、2 回呼ぶと後の値で置き換える。`display`、`claim`、`authorization_server`、`credential_configuration` は追加する。
- `CredentialConfiguration`、`CredentialSigningAlg`、`ClaimDescription`、`ClaimPathElement`、`ClaimDisplay`、`CredentialDisplay`、`IssuerDisplay`、`Logo` は `serde::Serialize` を公開で実装し、§4.5 の形で出る（検査前の値でも出せるが、検査は `build()` だけが行う）。値を読み出すメソッドは持たない。
- 仕様では Issuer と claim の表示の `name` は任意だが、名前のない表示は使い道がないので必須にする。

### 4.3 エラー

```rust
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MetadataError {
    #[error("credential_issuer must be an https URL (http only for loopback) in canonical form, without query, fragment, userinfo or path segments starting with ':' or '*'")]
    InvalidCredentialIssuer,
    #[error("authorization server must be an https URL (http only for loopback) in canonical form, without query, fragment, userinfo or path segments starting with ':' or '*'")]
    InvalidAuthorizationServer,
    #[error("authorization server is listed twice")]
    DuplicateAuthorizationServer,
    #[error("issuer display: {0}")]
    InvalidDisplay(#[source] DisplayError),
    #[error("at least one credential configuration is required")]
    NoCredentialConfiguration,
    #[error("credential configuration id must be non-empty and have no control characters")]
    InvalidConfigurationId,
    #[error("credential configuration id {0:?} is used twice")]
    DuplicateConfigurationId(String),
    #[error("credential configuration {id:?}: {source}")]
    InvalidConfiguration { id: String, #[source] source: ConfigurationError },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigurationError {
    InvalidVct,
    InvalidDoctype,
    InvalidScope,
    InvalidSigningAlgorithm,
    DuplicateSigningAlgorithm,
    InvalidProofSigningAlgorithm,
    DuplicateProofSigningAlgorithm,
    InvalidClaimPath,
    DuplicateClaimPath,
    ContradictoryClaimPath,
    /// A display of the configuration or of one of its claims.
    InvalidDisplay(#[source] DisplayError),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DisplayError {
    InvalidText,
    InvalidLocale,
    DuplicateLocale,
    InvalidImageUri,
    InvalidColor,
}
```

`ConfigurationError` と `DisplayError` の `#[error]` の文言は実装に任せる（英語、何がどう不正かが分かる一文）。

### 4.4 検査の順

`build()` は次の順に検査し、最初に見つけたエラーを返す。

1. `credential_issuer`（F-1）
2. `authorization_servers` を追加順に（F-3）
3. Issuer の `display`（下の「細かい順」の規則で。F-13）
4. 構成が 1 つ以上あること（F-4）
5. 構成を追加順に: ID（空・制御文字、重複）、`vct` または `doctype`、`scope`、`credential_signing_algs`、`key_binding`、構成の `display`（「細かい順」の規則で）、`claims` を追加順に（パスの形、それまでのパスとの重複、それまでのパスとの矛盾、claim の `display`（「細かい順」の規則で））

細かい順:

- 表示のリストは、要素を先頭から 1 つずつ、フィールドを §4.5 の出力順（`name`、`locale`、`logo` の `uri`、`logo` の `alt_text`、`description`、`background_color`、`background_image`、`text_color`）に検査し、その要素の locale がそれまでの要素と重複しないかを最後に見る。
- アルゴリズムのリストは、空なら不正。空でなければ要素を先頭から 1 つずつ、不正（種類の不一致を含む）、それまでの要素との重複の順に見る。

### 4.5 JSON の形

構成 2 つ、AS 1 つ、表示ありの例。`null` のメンバーは出さない。

```json
{
  "credential_issuer": "https://issuer.example",
  "authorization_servers": ["https://auth.example"],
  "credential_endpoint": "https://issuer.example/credential",
  "display": [{"name": "Example Issuer", "locale": "en-US", "logo": {"uri": "https://issuer.example/logo.png", "alt_text": "Example logo"}}],
  "credential_configurations_supported": {
    "identity_sd_jwt": {
      "format": "dc+sd-jwt",
      "vct": "https://credentials.example/identity",
      "scope": "identity",
      "credential_signing_alg_values_supported": ["ES256"],
      "cryptographic_binding_methods_supported": ["jwk"],
      "proof_types_supported": {"jwt": {"proof_signing_alg_values_supported": ["ES256"]}},
      "credential_metadata": {
        "display": [{"name": "Identity", "locale": "en-US", "background_color": "#12107c", "text_color": "#ffffff"}],
        "claims": [{"path": ["given_name"], "mandatory": true, "display": [{"name": "Given name", "locale": "en-US"}]}]
      }
    },
    "mdl": {
      "format": "mso_mdoc",
      "doctype": "org.iso.18013.5.1.mDL",
      "credential_signing_alg_values_supported": [-7, -9],
      "cryptographic_binding_methods_supported": ["cose_key"],
      "proof_types_supported": {"jwt": {"proof_signing_alg_values_supported": ["ES256"]}},
      "credential_metadata": {
        "claims": [{"path": ["org.iso.18013.5.1", "family_name"]}]
      }
    }
  }
}
```

この JSON を作る呼び出し:

```rust
let logo = Logo::new(Url::parse("https://issuer.example/logo.png")?).alt_text("Example logo");
let metadata = CredentialIssuerMetadata::builder("https://issuer.example")
    .authorization_server("https://auth.example")
    .display(IssuerDisplay::new("Example Issuer").locale("en-US").logo(logo))
    .credential_configuration(
        "identity_sd_jwt",
        CredentialConfiguration::sd_jwt_vc("https://credentials.example/identity")
            .scope("identity")
            .credential_signing_algs([CredentialSigningAlg::jose("ES256")])
            .key_binding(["ES256"])
            .display(CredentialDisplay::new("Identity").locale("en-US").background_color("#12107c").text_color("#ffffff"))
            .claim(
                ClaimDescription::new([ClaimPathElement::name("given_name")])
                    .mandatory(true)
                    .display(ClaimDisplay::new("Given name").locale("en-US")),
            ),
    )
    .credential_configuration(
        "mdl",
        CredentialConfiguration::mso_mdoc("org.iso.18013.5.1.mDL")
            .credential_signing_algs([CredentialSigningAlg::cose(-7), CredentialSigningAlg::cose(-9)])
            .key_binding(["ES256"])
            .claim(ClaimDescription::new([
                ClaimPathElement::name("org.iso.18013.5.1"),
                ClaimPathElement::name("family_name"),
            ])),
    )
    .build()?;
```

テストでの比べ方: 上の JSON を `serde_json::from_str::<serde_json::Value>` で読んだ値と `serde_json::to_value(&metadata)` が等しいこと。メンバーの順は、上の JSON から空白と改行を除いて 1 行に詰めた文字列を期待値とし、`serde_json::to_string(&metadata)` と文字列のまま等しいことで確かめる（`serde_json` の `preserve_order` には頼らない。`Value` を経由せず、型から直接 `to_string` する）。

- トップレベルのメンバーの順: `credential_issuer`、`authorization_servers`、`credential_endpoint`、`display`、`credential_configurations_supported`。
- 構成のメンバーの順: `format`、`vct` または `doctype`、`scope`、`credential_signing_alg_values_supported`、`cryptographic_binding_methods_supported`、`proof_types_supported`、`credential_metadata`。
- `credential_metadata` の中は `display`、`claims` の順。表示の中は `name`、`locale`、`logo`、`description`、`background_color`、`background_image`、`text_color`。
- 順は JSON の意味を変えないが、テストで文字列を比べられるよう固定する。

## 5. コンポーネント詳細

### 5.1 `komainu-vci`

- 責務: Credential Issuer の部品。今回はメタデータの組み立てと配信だけ。AS の処理はしない。
- 配置: `crates/vci`
- 関連要件: F-1〜F-15、N-1〜N-4

#### データ

- `CredentialIssuerMetadata` は検査済みの値だけを持つ。識別子と AS の識別子は受け取った文字列のまま、`credential_endpoint` は `Url`。
- 構成は `Vec<(String, CredentialConfiguration)>` のように追加順で持ち、`Serialize` では `serialize_map` で出す。

#### 振る舞い

- **識別子の検査**（F-1、F-3）: `komainu-resource-server` の `parse_identifier` と同じ規則。`Url::parse` でき、受け取った文字列が `Url::as_str()` と等しいか、パスが `/` で末尾の `/` を除けば等しい。scheme が `https`、または `http` でホストが `localhost`・`127.0.0.1`・`[::1]`。query、fragment、userinfo がなく、文字列に `?` と `#` を含まず、`:` か `*` で始まるパスのセグメントがない。`komainu-resource-server` の関数は crate の外に出ていないので、この crate に同じものを持つ（依存を増やさないため）。
- **scope-token**（F-7）: RFC 6749 §3.3。1 文字以上で、各文字が `%x21 / %x23-5B / %x5D-7E`。
- **JOSE のアルゴリズム名**（F-8、F-9）: 1 文字以上、`%x21-7E` の文字だけ。`none` と、MAC の `HS256`・`HS384`・`HS512` は受けない（OID4VCI Appendix F.1 が proof に禁じている。Credential の署名にも使えないので同じ規則にする）。比較は大文字小文字を区別する。
- **パスの検査**（F-11）: 空でない。mdoc では長さ 2 以上で、先頭 2 要素が `Name`。重複は要素の列が等しいこと。
- **パスの矛盾**（F-11、OID4VCI Appendix B.3）: 2 つのパス P と Q について、ある位置 i（どちらの長さよりも小さい）で、i より前の要素がすべて等しく、P[i] と Q[i] の種類が違う（`Name` と `Index`、`Name` と `All`、`Index` と `All`）とき矛盾とする。`Index(0)` と `Index(1)` は矛盾でない。
- **locale**（F-13）: `-` で区切った各部分が ASCII 英数字 1〜8 文字。出力は受け取った値のまま（正規化しない）。重複の判定だけ ASCII の大文字小文字を区別しない。
- **画像の URI**（F-13）: `Url::scheme()` が `https` か `data`。
- **テキスト**（F-13）: `name`、`description`、`alt_text` は空でなく、`char::is_control` の文字を含まない。色も同じ規則で `InvalidColor`。
- **credential_endpoint**（F-2）: 識別子を `Url` にし、パスが `/` で終わればそこに `credential` を、そうでなければ `/credential` を足す。
- **well-known**（F-14）: 識別子のパスが `/` なら `/.well-known/openid-credential-issuer`、それ以外は `/.well-known/openid-credential-issuer` にパスをそのまま続ける（`/a/` の末尾の `/` は残す）。URL は識別子の `Url` のパスを置き換え、query と fragment を消したもの。
- **応答**（F-15）: `IntoResponse` は 200、F-15 の 3 つのヘッダー、本文は `serde_json::to_vec` の結果。`router()` は `axum::routing::get` で `well_known_path()` に応答を返すハンドラーを付ける（メタデータは `Arc` で共有するか、本文を作って複製する）。

#### マニフェスト

`crates/vci/Cargo.toml` は `komainu-resource-server` に揃える。

```toml
[package]
name = "komainu-vci"
description = "Credential Issuer support for komainu: OpenID for Verifiable Credential Issuance 1.0 Credential Issuer metadata"
version.workspace = true
edition.workspace = true
license.workspace = true
repository.workspace = true
readme = "README.md"
keywords = ["openid4vci", "verifiable-credentials", "oauth2", "sd-jwt", "mdoc"]
categories = ["authentication", "web-programming::http-server"]

[package.metadata.docs.rs]
all-features = true
rustdoc-args = ["--cfg", "docsrs"]

[lints]
workspace = true
```

feature はない。`lib.rs` は `#![doc = include_str!("../README.md")]`、`#![deny(missing_docs)]`、`#![cfg_attr(docsrs, feature(doc_cfg))]`。

#### 実装メモ

- `crates/resource-server/src/metadata.rs` の `ProtectedResourceMetadata` が手本（識別子の検査、well-known のパスと URL、`router`、テスト）。
- `crates/http/src/metadata.rs` の応答ヘッダー（`Cache-Control` と CORS）。
- `serde_json` は依存に入れる（`IntoResponse` で使う）。テストでは `tower::ServiceExt::oneshot` で `router()` を叩く（dev-dependencies は §2.5）。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2 --> T3 --> T4
```

### T1. crate と構成の型

- 依存: なし
- 対象: `Cargo.toml`（members と `[workspace.dependencies]` に `komainu-vci`。位置は `komainu-resource-server` の次）、`Cargo.lock`、`crates/vci/Cargo.toml`（§5.1 のマニフェスト）、`crates/vci/README.md`（1 段落の仮のもの。T3 で書き足す）、`crates/vci/src/lib.rs` ほか構成・claims・表示・エラーのモジュール、`scripts/release.py`（`ORDER` の `komainu-resource-server` の後に `komainu-vci`）
- 内容: §4.2 と §4.3 の型と、構成単位の検査（`ConfigurationError` と `DisplayError` を返す crate 内の関数。T2 の `build()` が呼ぶ）と `Serialize`。F-5〜F-11、F-13。
- 完了条件: 各型の JSON の形が §4.5 と一致し、F-5〜F-11、F-13 の受け入れ条件と §4.4 の細かい順を crate 内の単体テストで確かめている。
- 検証: `cargo test -p komainu-vci`、`cargo clippy -p komainu-vci --all-targets -- -D warnings`、`cargo fmt --all -- --check`、`python3 -m unittest discover -s scripts -p 'test_*.py'`、`cd site && npm ci && npm run build && npm run check:links`（`Cargo.toml` を変えるため）

### T2. メタデータと配信

- 依存: T1
- 対象: `crates/vci/src/` のメタデータのモジュールと `lib.rs`、`crates/vci/tests/metadata.rs`
- 内容: §4.1 の `CredentialIssuerMetadata` と builder、§4.4 の検査の順、`well_known_path`、`well_known_url`、`router`、`IntoResponse`。F-1〜F-4、F-12、F-14、F-15。
- 完了条件: F-1〜F-4、F-12、F-14、F-15 の受け入れ条件と、§4.5 の JSON 全体（§4.5 の比べ方）をテストで確かめている。`CredentialIssuerMetadata` の rustdoc に builder から `router()` までの例があり、doctest が通る。`authorization_server` の rustdoc に、呼ばないときの意味がある。
- 検証: `cargo test -p komainu-vci`、`cargo test --doc -p komainu-vci`、`cargo clippy -p komainu-vci --all-targets -- -D warnings`、`cargo fmt --all -- --check`

### T3. 文書と CI

- 依存: T2
- 対象: `crates/vci/README.md`、`README.md`（「## Crates」の表）、`CHANGELOG.md`、`docs/releasing.md`、`CLAUDE.md`（crate 数を 12 に）、`.github/workflows/ci.yml`、`docs/design/README.md`（ロードマップ）
- 内容:
  - crate の README: 何をする crate か、使い方の短い例（doctest で動く）、AS とは別の crate で AS の crate に依存しないこと、`authorization_server` を呼ばないときの意味、まだ Credential エンドポイントがなく、できるまでこのメタデータを本番で公開しないこと。
  - ルートの README の表に `komainu-vci` の行（`komainu-resource-server` の次）。「## What is supported」に Credential Issuer メタデータの 1 項目を足す（既存の項目の並びと書き方に合わせる。Credential エンドポイントがまだなく、発行はできないという注記つき）。
  - CHANGELOG の `[Unreleased]` に `### Added`。
  - `docs/releasing.md`: 「eleven」2 か所（冒頭と Trusted Publishing の手順 2）を「twelve」に、順の一覧の `komainu-resource-server` の次に `komainu-vci` を入れて番号を振り直す。`komainu-vci` は新しい crate なので、次のリリースでは Trusted Publishing を設定する前にトークンで 1 回手動で公開する、という注記を Trusted Publishing の節に足す。
  - CI: `lint` ジョブに §2.4 のステップ、`features` ジョブに `cargo test -p komainu-vci`。
  - ロードマップ: 「次 | M2」の行の上に次の行を足す。
    `| 済 | Credential Issuer の crate `komainu-vci` と Credential Issuer メタデータ（OpenID4VCI 1.0 §12.2）。設計は [changes/credential-issuer-metadata](changes/credential-issuer-metadata/README.md)、[#36](https://github.com/ryoshrimp/komainu/issues/36) | 次のリリースで実装済み（Unreleased） |`
- 完了条件: N-1〜N-4 を満たし、README の例が doctest で通る。
- 検証: CLAUDE.md の「確認」のコマンドすべて、§2.4 の `cargo tree` の検査を手元で実行、`python3 -m unittest discover -s scripts -p 'test_*.py'`、`cd site && npm ci && npm run build && npm run check:links`。`python3 scripts/release.py` はコミットした後の木で実行する。

### T4. チェックリストとサイトの仕様ページ

- 依存: T3
- 対象: `docs/security/oid4vci.md`、`docs/security/README.md`（表の行）、`site/src/data/specs.ts`、`site/src/i18n/en.ts`、`site/src/i18n/ja.ts`、必要なら `site/src/i18n/doc-headings.ts`、本書の状態
- 内容:
  - `docs/security/oid4vci.md`（見出し `# OpenID4VCI checklist`）を `docs/security/README.md` の「How a checklist is written」に従って書く。対象は Credential Issuer の側で、今回実装した §12.2（§12.2.1 識別子、§12.2.2 取得と応答、§12.2.4 のメンバー、Appendix A の `dc+sd-jwt` と `mso_mdoc` のメタデータ、Appendix B.2 と B.3 の表示と claims）の要件を行にする。
  - Status の付け方: 実装したものは `Met`（Notes に型やメソッドと、その型があるファイルへのリンク（例: `[metadata.rs](../../crates/vci/src/metadata.rs)`。リンクの文字はファイル名、行番号なし、ディレクトリは指さない）、仕様より厳しい点・緩い点。ループバックの `http` は RFC 9728 のチェックリストの §1.2 の行と同じ書き方）。Credential エンドポイントがまだ答えないことと、`nonce_endpoint` など #36 の残りは `Gap (#36)`。任意で Issue のないもの（`signed_metadata`、`Accept-Language` での絞り込みなど）は `Not implemented`。まだない機能（Credential Offer、Credential エンドポイント、Nonce、Deferred、Notification、暗号化、batch）の要件は、機能ごとに 1 行にまとめて `Gap (#36)`。ウォレットの要件は末尾の 1 行。
  - 規約からの例外: #36 は OID4VCI 対応をまとめる Issue なので、まだない機能の行は `Not applicable` でなく機能ごとに 1 行の `Gap (#36)` にし、1 つの Issue に複数の Gap を持たせる。前書きの箇条書きの後に、この例外を 1 段落で書く（#36 の Todo が機能ごとの Issue に分かれたら、行の番号を付け替える）。
  - 側の書き方: 前書きは「the requirements that concern a **credential issuer**」。OID4VCI が AS に課す要件（§12.3 の AS メタデータ、Pre-Authorized Code grant、`authorization_details`）は 1 行にまとめる: Section `§3.5, §4.1.1, §5, §6, §12.3`、Requirement `Authorization server requirements (Pre-Authorized Code grant, authorization details, authorization server metadata)`、Status `Gap (#36)`。末尾の行は Section `—`、Requirement `Wallet requirements not listed above`、Status `Not applicable`。
  - `See also`: `the [RFC 9728 checklist](rfc9728.md)` と `the [RFC 8414 checklist](rfc8414.md)`。`Design notes` は本書（`../design/changes/credential-issuer-metadata/README.md`）。
  - `docs/security/README.md` の表の末尾に行を足す: Specification は `OpenID for Verifiable Credential Issuance 1.0`、Side は `Credential issuer`、Open gaps は `#36`。
  - `site/src/data/specs.ts` に id `oid4vci` の仕様を足す（`numbers: ['OpenID4VCI 1.0']`、仕様の URL、英日の `title`・`summary`・`plain` 2 段落、`related: ['rfc9728', 'rfc8414']`、`guides: []`）。新しいグループ `{ en: 'Verifiable credentials', ja: 'Verifiable Credentials' }` を末尾に作って入れる。`plain` には、komainu が今はメタデータだけを持ち、発行はまだできないことを書く。チェックリストの見出しでサイトの訳が要るものは `site/src/i18n/doc-headings.ts` に足す。仕様一覧の説明文（`site/src/i18n/en.ts` の `specs.description` の「The OAuth 2.0 specifications komainu implements」と、`site/src/i18n/ja.ts` の対応する文）を、OAuth 2.0 でない仕様も含む言い方（「The OAuth 2.0 and related specifications」「OAuth 2.0 とその関連仕様」）にする。
  - 本書の状態を「実装済み」にする。
- 完了条件: サイトのビルドとリンクの検査が通り、`/specs/oid4vci/` と `/ja/specs/oid4vci/` に当たるページができる。`python3 -I scripts/check_md_links.py docs/security/*.md` が通る（サイトはコードへのリンクを `blob/main/...` に変えるので、サイト上のそのリンクはリリースで `main` に入ってから開ける）。
- 検証: `cd site && npm ci && npm run build && npm run check:links`、`python3 -I scripts/check_md_links.py docs/security/*.md`、`cargo fmt --all -- --check`

## 7. 未決事項

なし。
