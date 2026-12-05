# Token Status List 設計書

- 状態: 実装済み
- 最終更新: 2026-12-05
- 関連: [#37](https://github.com/ryoshrimp/komainu/issues/37)、[draft-ietf-oauth-status-list-21](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21)、[changes/credential-endpoint](../credential-endpoint/README.md)、[changes/sd-jwt-vc](../sd-jwt-vc/README.md)、[changes/cbor-cose](../cbor-cose/README.md)

## 1. 概要

Credential Endpoint が発行した SD-JWT VC を、あとから失効・一時停止できるようにする。
Token Status List（draft-21 に固定）の Status Issuer と Status Provider を、新しいクレート
`komainu-status-list` として作る。Status List の符号化、JWT と CWT の Status List Token、
HTTP での配布と Aggregation、インデックスの割り当て、状態の更新、保存（メモリと Postgres）を持つ。
`komainu-vci` は feature `status-list` でこれを使い、発行する Credential ごとに自動でインデックスを割り当てて
`status` クレームを書き、あとで失効させられるよう発行の文脈を記録する。

## 2. 要件

### 2.1 利用者と目的

- komainu を Credential Issuer として組み込む開発者が、発行済みの Credential を失効・一時停止させる。
- Verifier（Relying Party）が、Credential の `status` から Status List Token を取りに来て状態を確かめる。

### 2.2 スコープ

- やること
  - Status List の符号化と復号（bits 1、2、4、8、ZLIB、base64url）。draft-21 の付録 C のテストベクタで確かめる。
  - Status List Token の生成: JWT（`statuslist+jwt`）と CWT（`application/statuslist+cwt`）。
  - 署名を外に出せる `StatusListSigner` トレイトと、メモリ上の鍵で署名する `KeySigner`。
  - HTTP での配布（`GET {base}/status-lists/{list_id}`、`Accept` による形式の選択、CORS）と、
    Aggregation（`GET {base}/status-lists`、draft-21 §9）。
  - インデックスの割り当て（複数の開いたリストからランダムに選ぶ、二重割り当てをしない、再利用しない）と、
    リストの自動クローズ・追加。
  - 状態の更新（VALID、INVALID、SUSPENDED、アプリケーション固有の値）と、記録した文脈による検索。
  - 保存の抽象（`StatusListStore`）と、メモリ実装、Postgres 実装（feature `postgres`）。
  - 生成したトークンの ttl までのキャッシュと、状態変更時の無効化（同じプロセス内）。
  - `komainu-vci` の feature `status-list` と、`komainu` の feature `status-list`。
- やらないこと
  - Verifier（Relying Party）側の取得と検証。復号関数は公開するが、トークンを取りに行く HTTP クライアントは作らない。
  - 過去時点の取得（`time` クエリ、draft-21 §8.4）。受けたら `501` を返す。
  - 状態を変える HTTP の管理 API、CLI、`komainu-server` への組み込み。更新は Rust の API だけ。
  - 認可サーバーのメタデータ `status_list_aggregation_endpoint`。Aggregation はリストの `aggregation_uri` からたどる。
  - レスポンスの gzip 圧縮。`tower-http` の `CompressionLayer` を重ねる方法を文書に書く。
  - mdoc（`mso_mdoc`）への `status` の付与。CWT の Status List Token は作れるが、mdoc の発行がまだないため。
  - プロセスをまたいだキャッシュの無効化。他のプロセスの変更は ttl のうちに反映される。

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | Status List を符号化・復号できる | 付録 C のテストベクタ（bits 1、2、4、8）を復号すると期待どおりの状態になり、同じ状態を符号化して復号すると元に戻る。bits の範囲を超える値の設定はエラーになる |
| F-2 | JWT の Status List Token を作れる | ヘッダーが `typ: statuslist+jwt` と `alg`（あれば `kid`、`x5c`）、ペイロードが `sub`、`iat`、`exp`、`ttl`、`status_list` を持ち、`komainu_jose::jws::verify` で検証できる |
| F-3 | CWT の Status List Token を作れる | タグ 18 付きの COSE_Sign1 で、保護ヘッダーに `1`（alg）と `16: "application/statuslist+cwt"`、ペイロードの CWT クレームが `2`、`6`、`4`、`65534`、`65533` を持ち、`CoseSign1::verify` で検証できる |
| F-4 | Status List Token を HTTP で配る | `GET {base}/status-lists/{list_id}` が `Accept` に応じて JWT か CWT を返す。不明なリストは 404、合わない `Accept` は 406、`time` クエリは 501 |
| F-5 | Aggregation を配る | `GET {base}/status-lists` が全リストの URI を `{"status_lists":[...]}` で返し、各リストの `aggregation_uri` がこの URL を指す |
| F-6 | インデックスを割り当てる | 割り当てたインデックスは開いたリストのどれかからランダムに選ばれ、同じ (リスト, インデックス) が二度返らない。使用率がしきい値を超えたリストは閉じられ、新しいリストが開く |
| F-7 | 状態を変え、文脈で探せる | `set_status` の後の GET（同じプロセス）が新しい状態を返す。INVALID からの変更はエラーになる。主体（`sub`）やクライアントで記録を探せる |
| F-8 | 保存先を選べる | メモリ実装と Postgres 実装が同じ振る舞いのテストに通る |
| F-9 | Credential に `status` が自動で付く | `komainu-vci` の Credential Endpoint に Status List を設定すると、発行した Credential（バッチの各要素）にそれぞれ別のインデックスの `status.status_list` が付き、発行の文脈が記録される |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | プライバシー | インデックスは発行順に並ばない（ランダム）。既定のリストは 2^20 要素で、4 本を並行して開く。リスト ID は推測できない | 割り当てのテスト（連続した割り当てが連番にならない、複数のリストに散る） |
| N-2 | 一意性 | 同時に割り当てても二重割り当てが起きない | 並行割り当てのテスト（メモリ、Postgres） |
| N-3 | 性能 | キャッシュが効いている間はストアを読まない。目安として、2^20 要素・1 bit のリストのトークン生成がリリースビルドで 100 ms 以内（受け入れ条件ではない） | キャッシュのテスト（ストアの呼び出し回数を数える）。生成時間は `#[ignore]` 付きのテスト `token_generation_time` を `cargo test --release -- --ignored` で手元で測り PR に書く |
| N-4 | ログ | 文脈（`sub` など）とトークン本体をログに出さない | コードレビュー |
| N-5 | 依存 | `komainu-status-list` は他の komainu クレートのうち `komainu-jose` と `komainu-cose` だけに依存する。`reqwest` に依存しない | CI の `cargo tree` チェック |

### 2.5 前提と制約

- draft-ietf-oauth-status-list-21 に固定する。準拠の表は `docs/security/status-list.md` に作る。
- Rust のワークスペースの規約に従う（`unsafe_code = "forbid"`、`#[non_exhaustive]` の付け方、英語の rustdoc）。
- 圧縮は `miniz_oxide`（純 Rust）を直接使い、最高の圧縮レベルにする。ワークスペースの依存に追加する。
- Postgres は既存と同じ sqlx 0.9。マイグレーションは `komainu-adapter-postgres` と別の履歴テーブル
  `_komainu_status_list_migrations` に記録する（`Migrator::dangerous_set_table_name`）。
- CWT の署名は `komainu-cose` が対応する ES256 だけ。JWT は RS256 と ES256。

## 3. 全体構成

```mermaid
graph LR
  subgraph vci[komainu-vci feature status-list]
    CE[CredentialEndpoint]
  end
  subgraph sl[komainu-status-list]
    M[StatusListManager]
    E[encoding]
    T[token]
    R[router]
    S[(StatusListStore)]
    MS[MemoryStore]
    PS[PostgresStore feature postgres]
  end
  CE -- allocate --> M
  App[アプリケーション] -- set_status / find --> M
  RP[Verifier] -- GET --> R
  R --> M
  M --> S
  M --> T
  T --> E
  S -.実装.- MS
  S -.実装.- PS
  T -- sign --> SG[StatusListSigner]
```

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| encoding | Status List のビット詰め、ZLIB、base64url | `crates/status-list/src/encoding.rs` | [status-list.md §encoding](status-list.md#encoding) |
| token | JWT と CWT の Status List Token の組み立てと署名 | `crates/status-list/src/token.rs`、`signer.rs` | [status-list.md §token](status-list.md#token) |
| store | 保存の抽象とメモリ実装、Postgres 実装 | `crates/status-list/src/store.rs`、`memory.rs`、`postgres.rs`、`migrations/` | [status-list.md §store](status-list.md#store) |
| manager | 割り当て、状態の更新、検索、トークンのキャッシュ | `crates/status-list/src/manager.rs` | [status-list.md §manager](status-list.md#manager) |
| router | HTTP での配布と Aggregation | `crates/status-list/src/router.rs` | [status-list.md §router](status-list.md#router) |
| vci の統合 | Credential ごとの割り当てと `status` の書き込み | `crates/vci/src/credential/` | [vci.md](vci.md) |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| 圧縮 | `miniz_oxide` | 純 Rust で依存が小さい。ZLIB の符号化と復号の両方がある | `flate2`（`miniz_oxide` を包むだけで、間接層が増える） |
| 置き場所 | 新クレート `komainu-status-list` | SD-JWT VC 以外（mdoc など）でも使え、vci を使わない Status Issuer も作れる | `komainu-vci` のモジュール（vci に依存しない利用ができない） |
| 署名 | 生のメッセージに署名する `StatusListSigner` | JWT と CWT で同じ鍵と同じ実装を使え、KMS にも出せる | `CredentialSigner` の流用（JWS 専用で `typ` が固定） |
| HTTP | axum の `Router` | 既存のエンドポイントと同じ | なし |
| Postgres | `komainu-status-list` の feature `postgres` | アダプタークレートに置くとクレート間の循環が起きる（adapter-postgres は domain に依存するが Status List は無関係） | `komainu-adapter-postgres` に追加 |

### 3.2 主要な流れ

発行:

```mermaid
sequenceDiagram
  participant W as Wallet
  participant CE as CredentialEndpoint
  participant M as StatusListManager
  participant S as StatusListStore
  W->>CE: POST /credential
  CE->>CE: 検証、CredentialDataSource
  loop Credential ごと
    CE->>M: allocate(EntryContext)
    M->>S: open_lists / try_allocate(list, idx, context)
    S-->>M: Allocated(used) | Taken
    M-->>CE: StatusReference { uri, idx }
    CE->>CE: status を書いて署名
  end
  CE-->>W: credentials
```

失効と確認:

1. アプリケーションが `manager.find(&EntryQuery)` で記録を探し、`manager.set_status(&list_id, idx, Status::Invalid)` を呼ぶ。
   同じプロセスのキャッシュからそのリストのトークンが消える。
2. Verifier が `GET {uri}` を送る。キャッシュになければ、ストアから非ゼロの状態を読み、符号化し、署名し、
   ttl までキャッシュする。

## 4. コンポーネント間の契約

### 4.1 Referenced Token の `status`（draft-21 §6.1）

SD-JWT VC に書く JSON（`CredentialData::status` と同じ位置、トップレベル）:

```json
{ "status_list": { "idx": 412345, "uri": "https://issuer.example/status-lists/3q2-7w" } }
```

- `idx` は 0 以上の整数、`uri` は §4.2 のリストの URI。`StatusReference::to_json()` が作る。

### 4.2 URI

- `base` は `StatusListConfig::base_url`（`url::Url`、スキームは `https`、ただし `http://localhost` と
  `http://127.0.0.1` はテスト用に許す）。末尾の `/` は取り除いて扱う。
- リスト: `{base}/status-lists/{list_id}`。`list_id` は 16 バイトの乱数の base64url（パディングなし、22 文字）。
- Aggregation: `{base}/status-lists`。
- Router のパスは `base` のパス部分を前に付けたもの（例: `base = https://issuer.example/vc` なら `/vc/status-lists/{list_id}`）。

### 4.3 HTTP（router）

| リクエスト | 応答 |
|---|---|
| `GET /status-lists/{list_id}`、`Accept` が無い・`*/*`・`application/*`・`application/statuslist+jwt` | 200、`Content-Type: application/statuslist+jwt`、本文は compact JWS |
| 同、`Accept: application/statuslist+cwt` | 200、`Content-Type: application/statuslist+cwt`、本文はタグ 18 付き COSE_Sign1 のバイト列 |
| 同、上のどれにも合わない `Accept` | 406、本文なし |
| 同、クエリに `time` がある | 501、本文なし（`Accept` より先に判定） |
| 不明な `list_id` | 404、本文なし |
| `GET /status-lists` | 200、`Content-Type: application/json`、`{"status_lists":["<uri>", ...]}`（作成順） |
| ストアか署名の失敗 | 500、本文なし。`Display` だけをログに出す |
| GET 以外のメソッド | 405 |

- `GET /status-lists/{list_id}` の 200 には `Access-Control-Allow-Origin: *`、`Cache-Control: max-age=<残りの ttl 秒>`、`Vary: Accept` を付ける。
  `GET /status-lists` の 200 には `Access-Control-Allow-Origin: *` だけを付ける。
  404、406、501 にも `Access-Control-Allow-Origin: *` を付ける。
- `Accept` の解釈は [status-list.md §router](status-list.md#router) に書く。

### 4.4 Status List Token のクレーム

JWT（ペイロード）:

```json
{
  "sub": "https://issuer.example/status-lists/3q2-7w",
  "iat": 1765000000,
  "exp": 1765086400,
  "ttl": 300,
  "status_list": { "bits": 1, "lst": "eNrt...", "aggregation_uri": "https://issuer.example/status-lists" }
}
```

CWT（ペイロードの CBOR マップ）: `2: sub`、`6: iat`、`4: exp`、`65534: ttl`、
`65533: {"bits": 1, "lst": h'78da...', "aggregation_uri": "..."}`（`lst` は bstr、ほかのキーはテキスト）。

### 4.5 `komainu-status-list` の公開 API

型とシグネチャは [status-list.md](status-list.md) に書く。vci が使うのは次だけ。

```rust
// crates/status-list/src/manager.rs
impl StatusListManager {
    pub async fn allocate(&self, context: EntryContext) -> Result<StatusReference, StatusListError>;
}
// crates/status-list/src/store.rs
pub struct EntryContext {
    pub subject: Option<String>,
    pub client_id: String,
    pub credential_configuration_id: String,
    pub credential_identifier: Option<String>,
    pub issued_at: OffsetDateTime,
}
// crates/status-list/src/manager.rs
pub struct StatusReference { pub list_id: ListId, pub idx: u32, pub uri: String }
impl StatusReference { pub fn to_json(&self) -> serde_json::Map<String, serde_json::Value>; }
```

## 5. コンポーネント詳細

- [status-list.md](status-list.md): `komainu-status-list`（encoding、token、store、manager、router、Postgres）
- [vci.md](vci.md): `komainu-vci` と `komainu` の feature `status-list`

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
  T2 --> T3
  T3 --> T4
  T3 --> T5
  T4 --> T6
  T5 --> T7
  T6 --> T7
```

共通の検証（各タスクの最後に通す）:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --features pg-tests -- -D warnings
cargo nextest run --workspace --features pg-tests
cargo test --doc --workspace --features pg-tests
```

### T1. クレートの土台と encoding

- 依存: なし
- 対象: `crates/status-list/`（`Cargo.toml`、`README.md`、`src/lib.rs`、`src/encoding.rs`、`src/status.rs`、`tests/encoding.rs`、`tests/fixtures/`）、
  ルートの `Cargo.toml`（members、`[workspace.dependencies]` に `komainu-status-list`、`miniz_oxide`、`bytes`）、
  `scripts/release.py`（`komainu-cose` の後、`komainu-sd-jwt` の前に追加）、`.github/workflows/ci.yml`（lint ジョブに `cargo clippy -p komainu-status-list --all-targets --all-features -- -D warnings` と下の `cargo tree` チェック、features ジョブに `cargo test -p komainu-status-list` と `cargo test -p komainu-status-list --features axum`）
- 内容: [status-list.md §encoding](status-list.md#encoding) の `Bits`、`Status`、`StatusList`。F-1。
- 完了条件: 付録 C のテストベクタ（bits 1、2、4、8 の `lst`）の復号と、往復のテスト、範囲外の値・不正な base64url・不正な ZLIB・
  長さの上限超えのエラーのテストが通る（status-list.md §encoding の受け入れ条件）。CI に次の形のチェックがあり通る（既存の vci のチェックと同じ形）:
  `deps=$(cargo tree -p komainu-status-list -e normal --prefix none --all-features | tail -n +2)` に対し、
  `echo "$deps" | grep '^komainu-' | grep -vE '^komainu-(jose|cose) '` と `echo "$deps" | grep '^reqwest '` がどちらも空。既定の feature でも同じチェックをする。
- 検証: 共通の検証と `cargo test -p komainu-status-list`

### T2. 署名と Status List Token

- 依存: T1
- 対象: `crates/status-list/src/signer.rs`、`src/token.rs`、`tests/token.rs`
- 内容: [status-list.md §token](status-list.md#token) の `StatusListSigner`、`KeySigner`、`SignerError`、`TokenClaims`、`build_jwt`、`build_cwt`。F-2、F-3。
- 完了条件: JWT を `komainu_jose::jws::verify`（`require_typ("statuslist+jwt")`）で、CWT を `CoseSign1::from_slice` と `verify` で検証でき、
  クレームが §4.4 と一致する。RS256 の鍵で `build_cwt` を呼ぶと `TokenError::UnsupportedAlgorithm` になる。`kid` と `x5c` がヘッダーに入る。
- 検証: 共通の検証と `cargo test -p komainu-status-list`

### T3. ストアの抽象、メモリ実装、manager

- 依存: T2（`StatusListManager::builder` が `StatusListSigner` を、`StatusListError` が `TokenError` を使う）
- 対象: `crates/status-list/src/store.rs`、`src/memory.rs`、`src/manager.rs`、`src/error.rs`、`tests/manager.rs`、`tests/memory.rs`、`tests/common/conformance.rs`（ストアの共通の適合テスト）
- 内容: [status-list.md §store](status-list.md#store) と [§manager](status-list.md#manager) のうち、トークンの生成とキャッシュ以外
  （`allocate`、`set_status`、`entry`、`find`、`list_uris`、リストの自動クローズ・追加、`StatusListConfig` の検査）。F-6、F-7、F-8（メモリ）、N-1、N-2。
- 完了条件: [status-list.md §manager の受け入れ条件](status-list.md#manager) のうち [T3] のものがメモリ実装で通る（`set_status` の結果は `entry().status` で確かめる）。
  適合テスト `store_conformance` がメモリ実装で通る。
- 検証: 共通の検証と `cargo test -p komainu-status-list`

### T4. トークンの生成、キャッシュ、router

- 依存: T3
- 対象: `crates/status-list/src/manager.rs`（`token`）、`src/router.rs`、`tests/router.rs`
- 内容: [§manager](status-list.md#manager) の `token` とキャッシュ、[§router](status-list.md#router)。F-4、F-5、N-3。
- 完了条件: §4.3 の表の各行のテストと、§manager の受け入れ条件のうち [T4] のものが通る。キャッシュが効いている間ストアの `snapshot` が呼ばれず、`set_status` の後と ttl の経過後に呼ばれる。
- 検証: 共通の検証と `cargo test -p komainu-status-list --features axum`

### T5. Postgres 実装

- 依存: T3
- 対象: `crates/status-list/src/postgres.rs`、`crates/status-list/migrations/0001_status_list.sql`、`tests/postgres.rs`、`tests/common/postgres.rs`（testcontainers での起動）
- 内容: [status-list.md §store の Postgres](status-list.md#postgresstore)。F-8、N-2。
- 完了条件: 適合テスト `store_conformance`（並行割り当てを含む）が Postgres で通る。`migrate` を二度呼んでも成功する。
  同じデータベースに `_sqlx_migrations` テーブル（adapter-postgres の履歴の代わりに、テストで `CREATE TABLE _sqlx_migrations (version BIGINT PRIMARY KEY)` と 1 行を入れる）が
  あっても `migrate` が成功し、そのテーブルに触れない（`komainu-adapter-postgres` を dev-dependency にしない）。
- 検証: 共通の検証（`pg-tests` で Postgres のテストが走る）と `cargo clippy -p komainu-status-list --all-targets --all-features -- -D warnings`

### T6. vci と komainu への統合

- 依存: T4
- 対象: `crates/vci/Cargo.toml`、`crates/vci/src/lib.rs`、`crates/vci/src/credential/endpoint.rs`、`crates/vci/tests/credential.rs`（または新しい `tests/status_list.rs`）、
  `crates/komainu/Cargo.toml`、`crates/komainu/src/lib.rs`、`.github/workflows/ci.yml`
- 内容: [vci.md](vci.md)。F-9。
- 完了条件: [vci.md の受け入れ条件](vci.md#受け入れ条件) が通る。`cargo check -p komainu --features status-list` が通る。
- 検証: 共通の検証と `cargo test -p komainu-vci --features status-list`

### T7. 文書とサイト

- 依存: T5、T6
- 対象: `docs/security/status-list.md`（新規）、`docs/security/sd-jwt-vc.md`（§2.2.2.3 の `status_list` の行）、`CHANGELOG.md`、ルートの `README.md`（クレートの表）、
  `crates/status-list/README.md`、`docs/design/README.md`（ロードマップ）、`site/src/data/specs.ts`、本設計書の状態
- 内容: draft-21 の MUST、SHOULD、RECOMMENDED ごとの準拠表（満たす、該当なし、理由、テスト名）。`CompressionLayer` で gzip をかける例。
  sd-jwt-vc.md の行は「Met」にし、`komainu-status-list` の JWT を指す。設計書の状態を「実装済み」にする。
- 完了条件: 準拠表に、draft-21 の §4〜§7、§9、§11〜§13 の BCP 14 キーワード（MUST、MUST NOT、REQUIRED、SHALL、SHALL NOT、SHOULD、SHOULD NOT、RECOMMENDED、NOT RECOMMENDED、MAY、OPTIONAL）を含む文が 1 文 1 行で並ぶ。
  §8 の文も 1 文 1 行で挙げる。Verifier（Relying Party）向けの文は「Not applicable」にし、Status Provider 向けの文（§8.1、§8.2、§8.4 の提供側）は実装を判定して Met などにする。§10（IANA）と §14 以降は対象外。表の行数と、本文からキーワードを含む文を数えた数が一致することを PR に書く。サイトのビルドとリンク検査が通る。
- 検証: 共通の検証と `cd site && npm ci && npm run build && npm run check:links`

## 7. 未決事項

なし
