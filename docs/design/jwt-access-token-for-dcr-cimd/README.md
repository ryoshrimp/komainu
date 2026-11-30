# DCR と CIMD のクライアントへの JWT アクセストークン 設計書

- 状態: 確定
- 最終更新: 2026-12-01
- 関連: Issue #101、#88、#109、[docs/design/mcp-authorization](../mcp-authorization/README.md)、[docs/design/jwt-access-tokens](../jwt-access-tokens/README.md)

## 1. 概要

動的に登録されたクライアント（DCR、RFC 7591）と Client ID Metadata Document（CIMD）のクライアントは、今は必ず opaque のアクセストークンを受け取る。そのため、RFC 9068 の JWT をローカルで検証するリソースサーバー（`komainu-bearer-jwt` を使う MCP サーバーなど）は、これらのクライアントのトークンを受け付けられない。

この設計では、運用者がサーバー設定で DCR と CIMD のそれぞれについて、アクセストークンの形式（`opaque` か `jwt`）と JWT の署名アルゴリズムを選べるようにする。あわせて、`komainu-bearer-jwt` で守る MCP サーバーの example を足し、`scripts/mcp-e2e` で JWT 構成も結合確認する。

## 2. 要件

### 2.1 利用者と目的

| 利用者 | 目的 |
| --- | --- |
| komainu の運用者 | DCR と CIMD のクライアントに JWT を出し、JWT を検証する RS（MCP サーバーなど）に introspection なしで使わせる |
| ライブラリとして組み込む開発者 | `RegistrationPolicy` と `ClientMetadataDocumentPolicy` で同じ選択をする |
| MCP サーバーの開発者 | `komainu-bearer-jwt` で MCP サーバーを守る手本を得る |

### 2.2 スコープ

対象:

- `RegistrationPolicy` と `ClientMetadataDocumentPolicy` への形式と署名アルゴリズムの追加と、その整合性検査
- DCR の登録・更新（PUT）と CIMD の取得・再取得で、ポリシーの形式と署名アルゴリズムを client 行に保存すること
- server 設定の `[registration]` と `[client_metadata_document]` へのキー追加と検査
- `komainu-bearer-jwt` の MCP サーバーの example
- `scripts/mcp-e2e` の JWT シナリオ（CI のジョブはそのまま両方を走らせる）
- ドキュメント（対応表、手引き、設定例、CHANGELOG）

対象外:

- クライアントが登録メタデータで形式を選ぶこと（標準のメンバーがなく、RS の検証方式とずれる恐れがあるため）
- 登録レスポンスや管理 API の外に形式を出すこと
- 設定を変えたときに既存クライアントを一括で切り替える移行処理
- SDK を使った CIMD の結合確認
- ポリシーの `access_token_audiences` の件数（11 件以上）と重複の起動時の検査（形式によらない既存の問題なので #109 で扱う）

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
| --- | --- | --- |
| F-1 | DCR のクライアントに JWT を出せる | `RegistrationPolicy` の形式が `Jwt` のとき、DCR で登録したクライアントが認可コードフローで得るアクセストークンは、`typ` が `at+jwt`、`alg` がポリシーの署名アルゴリズム、`aud` がポリシーの `access_token_audiences` の JWT になる |
| F-2 | CIMD のクライアントに JWT を出せる | `ClientMetadataDocumentPolicy` の形式が `Jwt` のとき、CIMD のクライアントが得るアクセストークンが F-1 と同じ条件を満たす |
| F-3 | 既定は今と同じ | 新しいキーを書かない設定と、`RegistrationPolicy::new` / `ClientMetadataDocumentPolicy::new` の既定では、作られる client 行の形式は `opaque`、署名アルゴリズムは `RS256` で、今と変わらない |
| F-4 | opaque のときは alg を固定する | 形式が `Opaque` のとき、ポリシーの署名アルゴリズムが何であっても client 行の署名アルゴリズムは `RS256` になる |
| F-5 | 更新・再取得で切り替わる | 形式を `opaque` から `jwt` に変えた後、既存の DCR クライアントの PUT と、既存の CIMD クライアントの再取得で、client 行が新しい形式と署名アルゴリズムに置き換わる。その client の grant（リフレッシュトークンなど）は失効しない |
| F-6 | 矛盾した設定で起動しない | §4.2 の 3 つの条件のどれかに当たると、`ApplicationConfig::validate` がエラーを返し、server は終了コード 2 で起動しない |
| F-7 | server 設定で選べる | `[registration]` と `[client_metadata_document]` の `access_token_format` と `access_token_signing_alg` が F-1〜F-6 のとおりに効く。知らない値は終了コード 2 になる |
| F-8 | JWT で守る MCP サーバーの example | `cargo run -p komainu-bearer-jwt --example jwt_mcp_server` が、§4.4 の契約どおりに動く |
| F-9 | JWT 構成の結合確認 | `scripts/mcp-e2e/run.sh jwt` が JWT シナリオを最後まで通し、終了コード 0 を返す。引数なし（`all`）は opaque と jwt の両方を順に通す |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確認方法 |
| --- | --- | --- | --- |
| N-1 | 互換性 | 既存の設定ファイルとライブラリ利用者のコードが、書き換えなしで今と同じ client 行を作る | F-3 のテスト、既存テストが通ること |
| N-2 | 監査のノイズ | 設定を変えない限り、CIMD の再取得で `client.updated` の監査イベントが新たに出ない | F-4 のテスト（opaque で再取得しても差分が出ない） |
| N-3 | CI の所要時間（目安、完了条件には含めない） | `mcp-e2e` ジョブは、ビルドのキャッシュがあるとき 10 分以内を目安にする | PR の CI の実行時間を、`main` の直近の実行時間と比べる |

### 2.5 前提と制約

- Rust のワークスペース（`rust-version` は既存のまま）。新しい依存クレートは足さない（`rmcp` と `url` は workspace にあり、`komainu-bearer-jwt` の dev-dependencies に足すだけ）
- `RegistrationPolicy` と `ClientMetadataDocumentPolicy` は `#[non_exhaustive]` なので、フィールドの追加は破壊的変更にならない。`ApplicationConfigError` は `#[non_exhaustive]` ではない（`crates/application/src/config.rs:505`）ので、変種の追加は破壊的変更として CHANGELOG の Changed に `Breaking (new values)` の形で書く（過去の書き方に合わせる）。`AccessTokenFormat` も `#[non_exhaustive]` ではない
- client の不変条件（`Jwt` なら `access_token_audiences` は 1〜10 件）は domain にあり、変えない
- 署名鍵の生成は server の起動時の `rotation::run_once` が行う
- コミットの本文に `Refs #101` を付ける

## 3. 全体構成

| コンポーネント | 責務 | 置き場所 | 契約 |
| --- | --- | --- | --- |
| ポリシー | DCR と CIMD の形式と署名アルゴリズムを持つ | `crates/application/src/config.rs` | §4.1 |
| 設定の検査 | 形式と署名設定の矛盾を見つける | `ApplicationConfig::validate`（同上） | §4.2 |
| client 行の組み立て | ポリシーから `NewClient` の形式と署名アルゴリズムを決める | `crates/application/src/registration/validate.rs`、`crates/application/src/client_metadata/document.rs` | §4.1 |
| server 設定 | TOML のキーを読み、ポリシーに渡し、矛盾を終了コード 2 にする | `crates/server/src/config.rs`、`crates/server/src/wiring.rs` | §4.3 |
| JWT の MCP サーバーの example | `JwtVerifier` でトークンを検証する MCP サーバー | `crates/bearer-jwt/examples/jwt_mcp_server.rs` | §4.4 |
| 結合確認 | opaque と jwt の両シナリオを走らせる | `scripts/mcp-e2e/run.sh`、`scripts/mcp-e2e/client.mjs` | §4.5 |

### 3.1 技術選定

| 対象 | 採用 | 理由 |
| --- | --- | --- |
| 形式の決め方 | サーバー設定（ポリシーごと） | RS が検証できる形式は運用者が知っている。クライアントに選ばせる標準メンバーはない |
| 署名アルゴリズムの既定 | `ES256` | server の `signing.algorithms` の既定（`["ES256"]`）と合い、形式を `jwt` にするだけで動く |
| JWT の example の鍵の取得 | `KeySource::Discover` | issuer の RFC 8414 メタデータから `jwks_uri` を引く。設定が issuer だけで済む |

### 3.2 主要な流れ

DCR（形式が `jwt` のとき）:

1. クライアントが `POST /register` する。`validate` が `NewClient` を `access_token_format = Jwt`、`access_token_signing_alg = <ポリシーの alg>`、`access_token_audiences = <ポリシーの audiences>` で作る
2. クライアントが認可コードフローを進める。トークンエンドポイントは client 行の形式に従って JWT を出す（既存の処理）
3. RS は `komainu-bearer-jwt` で JWT を検証する

設定の切り替え（opaque → jwt）:

1. 運用者が設定を変えて再起動する。`ApplicationConfig::validate` が §4.2 を検査する
2. 既存の DCR クライアントは次の PUT で、CIMD クライアントは次の再取得で、今の設定から `NewClient` を作り直して行を置き換える（`replace_registration` / `refresh_metadata_document`、既存の処理）。grant はそのまま

## 4. コンポーネント間の契約

### 4.1 ポリシー（`komainu-application`）

`RegistrationPolicy` と `ClientMetadataDocumentPolicy` に同じ形でフィールドと builder を足す。

```rust
pub struct RegistrationPolicy {
    // 既存のフィールドは省略
    /// Format of the access tokens of the clients this policy creates. Defaults to
    /// [`AccessTokenFormat::Opaque`].
    pub access_token_format: AccessTokenFormat,
    /// Signing algorithm of their JWT access tokens. Used only when `access_token_format` is
    /// [`AccessTokenFormat::Jwt`]. Defaults to [`SigningAlgorithm::Es256`].
    pub access_token_signing_alg: SigningAlgorithm,
}

impl RegistrationPolicy {
    pub fn with_access_token_format(self, format: AccessTokenFormat) -> Self;
    pub fn with_access_token_signing_alg(self, alg: SigningAlgorithm) -> Self;
}
// ClientMetadataDocumentPolicy も同じフィールドと builder を持つ
```

- `AccessTokenFormat` と `SigningAlgorithm` は domain の型のまま公開し、再エクスポートは足さない（既存のフィールドの `ResourceUri` や `ScopeToken` と同じ扱い。facade からは `komainu::domain::AccessTokenFormat` と `komainu::SigningAlgorithm` で辿れる）
- `NewClient` を作るとき（DCR の登録と PUT、CIMD の取得と再取得）は、次の値を使う

  ```rust
  access_token_format: policy.access_token_format,
  access_token_signing_alg: match policy.access_token_format {
      AccessTokenFormat::Jwt => policy.access_token_signing_alg,
      AccessTokenFormat::Opaque => SigningAlgorithm::Rs256,
  },
  ```

  `match` は網羅的に書き、`_` の腕は使わない

### 4.2 設定の検査（`ApplicationConfig::validate`）

検査するのは、使われるポリシーだけ（DCR は `mode` が `Disabled` 以外、CIMD は `enabled` が `true`）。そのポリシーの形式が `Jwt` のとき、次を順に調べ、最初に当たったものを返す。

| 条件 | 変種 | `Display` |
| --- | --- | --- |
| `access_token_audiences` が空 | `JwtAccessTokenWithoutAudience(&'static str)` | `{section}.access_token_format = "jwt" requires {section}.access_token_audiences` |
| `self.signing` が `None` | `JwtAccessTokenWithoutSigning(&'static str)` | `{section}.access_token_format = "jwt" requires signing to be enabled (set signing.encryption_key)` |
| `access_token_signing_alg` が `signing.algorithms()` に入っていない | `JwtAccessTokenAlgorithmDisabled { section: &'static str, alg: SigningAlgorithm }` | `{section}.access_token_signing_alg {alg} is not in signing.algorithms` |

- `section` は `"registration"` か `"client_metadata_document"`（server 設定のセクション名に合わせる）。`{alg}` は `SigningAlgorithm::as_str()`（`ES256` / `RS256`）。`SigningAlgorithm` は `Display` を実装していないので、`#[error("{section}.access_token_signing_alg {} is not in signing.algorithms", .alg.as_str())]` のように書く
- DCR を CIMD より先に調べる。既存の検査との順番は、既存の registration と CIMD の検査の後に置く
- `audiences` の件数の上限（10）と重複は、今は起動時にどこでも検査していない（domain の不変条件で登録のたびに失敗する）。今回は扱わず、#109 で扱う

### 4.3 server 設定

`[registration]` と `[client_metadata_document]` に、同じキーを足す。

```toml
[registration]
access_token_format = "opaque"      # "opaque" | "jwt"
access_token_signing_alg = "ES256"  # "ES256" | "RS256"。jwt のときだけ使う

[client_metadata_document]
access_token_format = "opaque"
access_token_signing_alg = "ES256"
```

- 既定値は `crates/server/src/config.rs` の既定の TOML に書く
- 値の解析は既存の `FromStr`（`AccessTokenFormat::from_str`、`SigningAlgorithm::from_str`）に任せる。どちらも大文字小文字を区別し、`"opaque"` / `"jwt"`、`"ES256"` / `"RS256"` だけを受け付ける（`signing.algorithms` と同じ扱い。`"JWT"` や `"es256"` は知らない値）。知らない値は、既存の書き方に合わせて次の `ConfigError` にする（終了コード 2）
  - `registration.access_token_format: unknown format: {value}`
  - `registration.access_token_signing_alg: unknown algorithm: {value}`
  - `client_metadata_document.` も同じ
- `registration_parts` と `client_metadata_document_parts` が解析した値を返し、`wiring.rs` がポリシーの builder に渡す
- §4.2 の 3 つの検査は server 側に足さない。`Settings::from_config` が `ApplicationConfig::validate` を呼び（`crates/server/src/wiring.rs:209`）、失敗は `Exit::usage`（終了コード 2、`crates/server/src/lib.rs:94`）になる既存の経路に任せる。テストは `wiring.rs` の `rejection` と同じ形と、`crates/server/tests/config_exit.rs` で書く。alg の検査のテストでは、署名を有効にするため正しい `encryption_key`（32 バイトの標準 base64）を設定に書く
- `config/komainu.example.toml` のコメント付きの `[registration]` と `[client_metadata_document]` に、2 つのキーを説明付きで足す

### 4.4 JWT の MCP サーバーの example（`komainu-bearer-jwt`）

`crates/bearer-jwt/examples/jwt_mcp_server.rs`。`crates/bearer-introspection/examples/mcp_server.rs` と同じ振る舞いで、トークンの検証だけを `JwtVerifier` にする。

- 名前を `mcp_server` にしないのは、ワークスペース内で同名の example が `target/debug/examples/` で衝突するため（cargo の output filename collision）
- 環境変数:

  | 変数 | 既定 | 意味 |
  | --- | --- | --- |
  | `MCP_AS_ISSUER` | `http://127.0.0.1:8080` | komainu の issuer |
  | `MCP_RESOURCE` | `http://127.0.0.1:8090/mcp` | この MCP サーバーのリソース識別子（JWT の `aud` と照合する） |
  | `MCP_LISTEN` | `127.0.0.1:8090` | 待ち受けアドレス |

  クライアントの資格情報は要らない（introspection をしないため）
- 検証: `JwtVerifier::builder(issuer, resource, KeySource::Discover).algorithms([Algorithm::Es256, Algorithm::Rs256]).build()`、起動時に `warm_up().await`
- 振る舞い（introspection 版と同じ）: `whoami` ツールが `client_id={} sub={} scope={}` を返す。`mcp` スコープがないトークンは 403 `insufficient_scope`。`Mcp-Session-Id` は最初のトークンの `(client_id, sub)` に結び付け、別のトークンには 404。保護リソースメタデータは `authorization_servers = [issuer]`、`scopes_supported = ["mcp"]`。Host の検査はループバックとリソースのホスト
- 終了コード（introspection 版は必須の環境変数が無いときだけ 2 だが、JWT 版には必須の変数が無いので次のように分ける）:
  - 2: `JwtVerifier` の `build()` の `BuildError`、`ProtectedResourceMetadata` / `BearerConfig` の構築失敗、`MCP_LISTEN` がアドレスとして読めない
  - 1: `warm_up` の `KeyFetchError`、bind の失敗、serve の失敗
- 共通部分をライブラリ化はしない（example を単体で読めることを優先し、重複を許す）
- `Cargo.toml` の dev-dependencies に `rmcp`（introspection 版と同じ features）と `url` を足す

### 4.5 結合確認（`scripts/mcp-e2e`）

`run.sh [opaque|jwt|all]`:

- 引数なしは `all`。`all` は `opaque`、`jwt` の順に走らせ、どちらかが失敗した時点で 0 以外で終わる。それ以外の引数は使い方を標準エラーに出して終了コード 2
- 共通の準備（node の依存のインストール、ビルド）は 1 回だけ行う。ビルドは `komainu`、`komainu-bearer-introspection` の `mcp_server`、`komainu-bearer-jwt` の `jwt_mcp_server`
- シナリオごとに komainu と example を起動し、シナリオの終わりに `kill` と `wait` で止めて `PIDS` を空にする（8080、8090、9090 を次のシナリオで使うため）。同じ DB を使う。利用者名は今と同じく乱数を含める
- 暗号化鍵を固定するのは、同じ DB で再実行したとき、前の実行で保存された署名鍵を開けるようにするため（実行ごとに鍵を作ると、既存の有効な鍵を開けずに失敗する）。この鍵は e2e 専用で、run.sh と README にそう書く。`scripts/mcp-e2e/README.md` の DB の条件は「空の DB か、この e2e で使った DB（ほかの暗号化鍵で作った署名鍵が入っていないもの）」に改める
- シナリオの違い:

  | 項目 | opaque | jwt |
  | --- | --- | --- |
  | `[signing]` | なし | `encryption_key` に run.sh に書いた e2e 専用の固定鍵 `l1OFe2xvoffaoLt1TMbbfHWVfReC8HY/iYMQKv4D2bQ=`、`algorithms = ["ES256"]` |
  | `[registration]` | 今と同じ | 今の内容に `access_token_format = "jwt"` を足す（alg は既定の ES256） |
  | RS のクライアント（mcp-rs） | 今と同じ | 作らない |
  | `other` と `second` | 今と同じ | 今の引数に `--access-token-format jwt --access-token-signing-alg ES256` を足す |
  | example | `mcp_server`（`MCP_CLIENT_ID` などを渡す） | `jwt_mcp_server`（`MCP_AS_ISSUER`、`MCP_RESOURCE` を渡す） |
  | `client.mjs` に渡す `MCP_E2E_TOKEN_FORMAT` | `opaque` | `jwt` |

- 各シナリオの開始時に `==> scenario: <name>` を出す。失敗時のログの出し方と `MCP_E2E_KEEP_LOGS` は今と同じ（ログは `$TMP/<scenario>-komainu.log` と `$TMP/<scenario>-example.log` に分け、`cleanup` が表示するログもこれに合わせる）

`client.mjs`:

- 新しい必須の環境変数 `MCP_E2E_TOKEN_FORMAT`（`opaque` か `jwt`）
- 確認項目 11 を足す: `11 access token format is <format>`。SDK が保存したアクセストークンについて、`jwt` なら `.` で区切った 3 つの部分からなり、ヘッダーの `typ` が `at+jwt`、ペイロードの `aud` が文字列なら `MCP_URL` と完全一致し、配列なら要素に `MCP_URL` を含む（宛先が 1 つのとき komainu は文字列で出す）。`opaque` なら JWT として読めない（3 つの部分でない、またはヘッダーが JSON でない）。トークンそのものは出力しない
- 既存の確認項目 1〜10 は両シナリオで変えない

CI（`.github/workflows/ci.yml` の `mcp-e2e` ジョブ）は `run.sh` を引数なしで走らせているので変えない。

## 5. コンポーネント詳細

### 5.1 テストの置き場所

| 対象 | テスト |
| --- | --- |
| ポリシーの既定値と builder、§4.2 の検査 | `crates/application/src/config.rs` の単体テスト |
| DCR の JWT 発行（F-1）、F-3、F-4、PUT での切り替え（F-5） | `crates/application/tests/registration.rs` |
| CIMD の JWT 発行（F-2）、F-3、F-4、再取得での切り替えと、opaque のままの再取得で `client.updated` が出ないこと（F-5、N-2） | `crates/application/tests/client_metadata.rs` または `client_metadata_flow.rs`（既存の再取得のテストがある方） |
| HTTP 越しに DCR で登録したクライアントのトークンを `JwtVerifier` が受け付ける | `crates/http/tests/bearer_jwt.rs` か `crates/http/tests/registration.rs`（既存の組み立てを流用できる方） |
| server 設定のキーの解析、既定値、`wiring.rs` の受け渡し | `crates/server/src/config.rs` と `crates/server/src/wiring.rs` の単体テスト |
| 矛盾した設定と知らない値での終了コード 2（F-6、F-7） | `crates/server/tests/config_exit.rs` |

F-5 と N-2 のテストの組み立て:

- 設定の変更は、同じストアを共有したまま、ポリシーだけが違う構成（`Dependencies`）をもう一度組み立てて表す
- CIMD の再取得は、キャッシュの `expires_at` を過ぎたときだけ起きる（`crates/application/src/client_metadata/mod.rs:205`）。テストの時計を `expires_at` より後に進めてから、次の認可リクエストで再取得させる

F-5 の grant が失効しないことは、PUT（または再取得）の前に得たリフレッシュトークンが、後でも使える（新しいアクセストークンが JWT で出る）ことで確かめる。

### 5.2 ドキュメント

- `docs/security/mcp-authorization.md`: 63 行目と 64 行目の行を Met にし、設定のキーとテストを根拠に書く。123 行目の `#101` の Gap を消す
- `docs/security/rfc7591.md`: 54 行目の固定値から opaque を外し、設定で選べることを書く。97〜110 行目の設定例と説明にキーを足す
- `docs/security/client-id-metadata-document.md`: 設定の説明にキーを足す
- `docs/mcp.md`: 検証方式の選び方（§4 付近、`(#101)` の記述）を、設定で JWT にできることに書き換え、`jwt_mcp_server` を紹介する。結合確認の節に `run.sh jwt` を足す。Known gaps（207 行目付近）の #101 を消す
- `docs/security/rfc7591.md`: 106〜107 行目付近の本文（動的クライアントは opaque のアクセストークンを受け取る）も書き換える
- `README.md`: 設定表の `[registration]` の行（213 行目付近）、DCR の設定例（279〜283 行目付近）、「A dynamic client gets … opaque access tokens only」（297〜298 行目付近）、CIMD の設定例（306 行目以降）
- `scripts/mcp-e2e/README.md`: シナリオの引数と、JWT 版の example を書く
- `CHANGELOG.md` の `[Unreleased]`: Added にポリシーのフィールドと builder、server 設定のキー、`jwt_mcp_server`、e2e の JWT シナリオ。Changed に `Breaking (new values)`: `ApplicationConfigError` に `JwtAccessTokenWithoutAudience`、`JwtAccessTokenWithoutSigning`、`JwtAccessTokenAlgorithmDisabled` を追加

## 6. タスク計画

```mermaid
graph LR
  T1[T1 ポリシーと発行] --> T2[T2 server 設定]
  T1 --> T3[T3 JWT の example と e2e]
  T2 --> T3
  T2 --> T4[T4 ドキュメント]
  T3 --> T4
```

### T1. ポリシーと JWT の発行

- 依存: なし
- 対象: `crates/application/src/config.rs`、`crates/application/src/registration/validate.rs`、`crates/application/src/client_metadata/document.rs`、§5.1 の application と http のテスト
- 内容: §4.1 のフィールドと builder、`NewClient` の組み立て、§4.2 の検査
- 完了条件: F-1〜F-6（F-6 は `ApplicationConfig::validate` まで）と N-1、N-2 のテストが通る
- 検証: `cargo test -p komainu-application -p komainu-http -p komainu`、`cargo clippy --workspace --all-targets -- -D warnings`

### T2. server 設定

- 依存: T1
- 対象: `crates/server/src/config.rs`、`crates/server/src/wiring.rs`、`crates/server/tests/config_exit.rs`、`config/komainu.example.toml`
- 内容: §4.3
- 完了条件: F-6（server の終了コード 2）と F-7 のテストが通る。既定の設定で作られるポリシーが今と同じ（F-3）
- 検証: `cargo test -p komainu-server`、`cargo clippy --workspace --all-targets -- -D warnings`

### T3. JWT の MCP サーバーの example と結合確認

- 依存: T1、T2
- 対象: `crates/bearer-jwt/examples/jwt_mcp_server.rs`、`crates/bearer-jwt/Cargo.toml`、`scripts/mcp-e2e/run.sh`、`scripts/mcp-e2e/client.mjs`、`scripts/mcp-e2e/README.md`
- 内容: §4.4、§4.5
- 完了条件: F-8、F-9。`run.sh`（引数なし）が `mcp-e2e: ok` を 2 回出して終了コード 0
- 検証: `cargo build -p komainu-bearer-jwt --examples`、`cargo clippy --workspace --all-targets -- -D warnings`、PostgreSQL を立てて `scripts/mcp-e2e/run.sh`（README の手順）

### T4. ドキュメント

- 依存: T2、T3
- 対象: §5.2 のファイル（`README.md` を含む）
- 内容: §5.2
- 完了条件: §5.2 の各項目が反映され、DCR と CIMD のトークンが opaque に固定されているとする記述と、`#101` を Gap とする記述が残っていない
- 検証: `grep -rn "#101\|opaque access tokens only\|always get opaque" docs README.md` が、この設計書と #109 への参照以外に何も出さないこと。リンク先のファイルが存在すること

## 7. 未決事項

なし
