# JWT 形式の Introspection 応答の署名アルゴリズムをそろえる 設計書

- 状態: 実装済み
- 最終更新: 2026-12-10
- 関連: [#118](https://github.com/ryoshrimp/komainu/issues/118)、[#41](https://github.com/ryoshrimp/komainu/issues/41)（FAPI 2.0 Message Signing）、[tokens §4.5](../../tokens/README.md#45-jwt-形式の-introspection-応答)、[RFC 9701 チェックリスト](../../../security/rfc9701.md)、[FAPI 2.0 Message Signing](https://openid.net/specs/fapi-message-signing-2_0-final.html) §5.5、[FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html) §5.4.1

## 1. 概要

既定の `[signing].algorithms` は `["ES256"]` なのに、`komainu client create` の `--introspection-signed-response-alg` の既定は `RS256` である。この組み合わせでは、`Accept: application/token-introspection+jwt` の要求（RFC 9701）がすべて `500 server_error` になる。

CLI の既定を `ES256` に変えて既定値どうしをそろえる。署名が有効なのにクライアントのアルゴリズムが有効でないときは、Introspection できるクライアントの登録と更新を拒否する。すでに保存されたずれは起動時に警告する。あわせて、`docs/security/rfc9701.md` を FAPI 2.0 Message Signing §5.5.1 の要件（JWT 形式の Introspection 応答に署名する）と、FAPI 2.0 Security Profile §5.4.1 のアルゴリズムの要件に照らして点検し、結果を節として足す。

## 2. 要件

### 2.1 利用者と目的

- 運用者: 既定の設定のままリソースサーバー用のクライアントを作り、JWT 形式の Introspection 応答を使える。設定を誤ったときは、要求のたびの 500 ではなく、登録・更新・起動の時点で気づける。
- FAPI 2.0 Message Signing に合わせたい運用者: チェックリストを読めば、どの設定で要件を満たすかが分かる。

### 2.2 スコープ

- やること:
  - CLI `client create` の `--introspection-signed-response-alg` の既定を `ES256` にする
  - 管理の操作（`AdminService::register_client`、`update_client`）で、署名が有効なのに `introspection_allowed` のクライアントのアルゴリズムが `[signing].algorithms` にないとき、新しいエラー `AdminError::IntrospectionAlgorithmNotEnabled` で拒否する
  - `komainu serve` の起動時に、上と同じ条件に当てはまる保存済みのクライアントごとに警告をログに出す
  - README、`docs/getting-started.md`、CHANGELOG、`docs/security/rfc9701.md`、tokens 設計書を新しい挙動に合わせる。`rfc9701.md` に FAPI 2.0 Message Signing の節を足す
- やらないこと:
  - 保存済みのクライアントの `introspection_signed_response_alg` の書き換え（マイグレーション）。`RS256` で検証しているリソースサーバーを、断りなく壊さないため
  - 署名が無効なとき（`[signing]` の `encryption_key` が空、ライブラリでは `Dependencies::signing_keys` が `None`）の検査。JSON の Introspection だけを使う運用を壊さないため
  - 残る 500 の扱いの変更。署名が無効、鍵がない、署名に失敗した、保存済みのずれ、のどれも、今と同じ `500 server_error`（JSON）のままにする（[tokens §4.5「署名できないとき」](../../tokens/README.md#署名できないとき)）
  - 動的クライアント登録と Client ID Metadata Document の固定値 `RS256` の変更。これらの経路では `introspection_allowed` が常に `false` なので検査に当たらない。ただし管理者が `update_client` で DCR のクライアントに `introspection_allowed = true` を立てた場合は、普通のクライアントと同じく F-4 の検査の対象になる（CIMD のクライアントは `load_client_for_edit` が更新を拒む）
  - ライブラリの `RegisterClient::introspection_signed_response_alg` の型の変更（必須のまま）と、`crates/komainu/examples/` の変更（どの例も Introspection を使わない）
  - CLI の `--access-token-signing-alg` の既定 `RS256` の変更。こちらは登録時に `AccessTokenAlgorithmNotEnabled` で拒否され、500 にはならない。既定は RFC 9068 §2.1 の MUST に基づく（[tokens §5「署名アルゴリズムの既定を RS256 にする」](../../tokens/README.md#署名アルゴリズムの既定を-rs256-にする)）
  - PS256 と EdDSA への対応（FAPI 2.0 Security Profile §5.4.1 が許すアルゴリズム）。`komainu-jose` の範囲であり、#41 の残りで扱う

### 2.3 機能要件

「検査の条件」は次の 3 つがすべて成り立つことをいう。

1. 署名が有効である（`Dependencies::signing_keys` が `Some`）
2. クライアントの `introspection_allowed` が `true` である
3. クライアントの `introspection_signed_response_alg` が `signing_keys` の `config().algorithms()` に含まれない

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | CLI の既定を `ES256` にする | `komainu client create`（`--introspection-signed-response-alg` なし）で作ったクライアントの `introspection_signed_response_alg` が `ES256` になる。`--output json` と `client show` の両方でそう表示される |
| F-2 | 既定の設定で JWT 形式の応答が返る | `[signing]` を有効にし `algorithms` を既定の `["ES256"]` のままにして、`--introspection-signed-response-alg` を付けずに作った Introspection クライアントが `Accept: application/token-introspection+jwt` で `/introspect` を呼ぶと、`200` で `alg: ES256` の JWT が返る |
| F-3 | 登録で拒否する | 検査の条件に当てはまるクライアントの `register_client` は `Err(AdminError::IntrospectionAlgorithmNotEnabled(alg))` になり、クライアントは保存されず、監査イベントも書かれない。CLI は終了コード 2 で、標準エラーに `introspection response signing algorithm is not enabled: RS256` を含む |
| F-4 | 更新で拒否する | 更新後のクライアントが検査の条件に当てはまる `update_client` は同じエラーになり、何も保存されない。次のどれでも起きる: アルゴリズムを有効でない値に変える、`introspection_allowed` を `true` にする、ずれたままの保存済みクライアントの名前などの無関係な項目を変える。同じ更新でアルゴリズムを有効な値に直すか、`introspection_allowed = false` と `introspection_resources = []` を同時に渡せば（CLI では `--introspection-allowed false --clear-introspection-resources`）通る。`introspection_allowed = false` だけでは、ドメインの不変条件（`introspection_resources` には `introspection_allowed` が要る）で `AdminError::Invalid` になる |
| F-5 | 署名が無効なら検査しない | `signing_keys` が `None` のとき、`introspection_allowed = true` で `RS256` のクライアントも `ES256` のクライアントも登録・更新できる |
| F-6 | Introspection しないクライアントは検査しない | `introspection_allowed = false` のクライアントは、署名が有効でアルゴリズムが有効でなくても登録・更新できる |
| F-7 | 起動時に警告する | `komainu serve` は、検査の条件に当てはまる保存済みのクライアントごとに、`warn` の行 `introspection client uses a signing algorithm that is not enabled; JWT introspection responses will fail` を、`client_id` と `alg` のフィールド付きで出す。起動は続ける。署名が無効なら何も出さない |
| F-8 | 文書を合わせる | README、`docs/getting-started.md` に「既定は `RS256` なので `[signing].algorithms` に `RS256` を足す」旨の記述が残らない。CHANGELOG の `[Unreleased]` に F-1・F-3・F-4・F-7 が書かれている。`docs/security/rfc9701.md` に `## FAPI 2.0 Message Signing` の節があり、§5.3 に挙げた 6 行を持つ |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 互換性 | 保存済みのクライアントの値と、`/introspect` の応答の形は変わらない。変わるのは CLI の既定値、管理の操作の拒否、起動時の警告だけである | 既存のテストが、次の 2 つを除いてそのまま通る: F-1 の既定値の期待（`crates/server/tests/cli.rs`）と、署名 `[ES256]` で `RS256` の Introspection クライアントを `register_client` で登録している `crates/application/tests/introspection.rs` の `jwt_response_with_a_disabled_algorithm_is_a_server_error`（T1 で書き換える。§5.1） |
| N-2 | 起動時の検査の負荷 | 既存の `clients_with_disabled_access_token_alg` と同じく、`clients().list` を 1000 件ずつページ送りする | コードレビュー |

### 2.5 前提と制約

- Rust のワークスペース。確認は [CLAUDE.md](../../../../CLAUDE.md) の「確認」の 4 コマンドと、`docs/` を変えるのでサイトのビルドとリンク検査。
- `AdminError` は `#[non_exhaustive]` ではない。変種を足すと、`match` で全変種を挙げている呼び出し側（`crates/server/src/cli/mod.rs` の `admin_exit`）はコンパイルできなくなるので、同じタスクで直す。0.1.0 のアルファ版なので、公開 API の変種の追加は CHANGELOG に書いて受け入れる。
- komainu が対応する署名アルゴリズムは `ES256` と `RS256` だけである（`komainu_domain::SigningAlgorithm`）。

## 3. 全体構成

| コンポーネント | 責務 | 配置 | 詳細 |
|---|---|---|---|
| 管理のユースケース | 登録・更新の検査、保存済みのずれの一覧 | `crates/application/src/admin/` | §5.1 |
| サーバーと CLI | CLI の既定値、エラーの終了コード、起動時の警告 | `crates/server/src/` | §5.2 |
| 文書 | 利用者向けの説明、チェックリスト、設計書 | `README.md`、`docs/` | §5.3 |

### 3.1 技術選定

該当なし（既存の仕組みを使う）。

### 3.2 主要な流れ

- 登録: CLI → `AdminService::register_client` → `Client::register` → `check_access_token_alg` → **`check_introspection_alg`** → 保存
- 更新: CLI → `AdminService::update_client` → `client.update` → （既存の検査）→ `check_access_token_alg` → **`check_introspection_alg`** → 保存
- 起動: `serve` → 鍵のローテーション → `clients_with_disabled_access_token_alg` の警告 → **`introspection_clients_with_disabled_alg` の警告** → `introspection_clients_without_resources` の警告 → リスナーを開く

## 4. コンポーネント間の契約

### 4.1 `AdminError` の新しい変種

`crates/application/src/admin/error.rs`:

```rust
/// An introspection client (`introspection_allowed`) names an
/// `introspection_signed_response_alg` that `Dependencies::signing_keys` does not enable.
/// Not raised when signing is not configured.
#[error("introspection response signing algorithm is not enabled: {}", .0.as_str())]
IntrospectionAlgorithmNotEnabled(SigningAlgorithm),
```

`AccessTokenAlgorithmNotEnabled` の直後に置く。

### 4.2 `AdminService` の新しいメソッド

`crates/application/src/admin/mod.rs`:

```rust
/// Introspection clients (`introspection_allowed`) whose
/// `introspection_signed_response_alg` is not enabled by `Dependencies::signing_keys`.
/// Empty when signing is not configured. Pages through `clients().list` 1000 at a time,
/// in client id order.
pub async fn introspection_clients_with_disabled_alg(
    &self,
    _ctx: &RequestContext,
) -> Result<Vec<(ClientId, SigningAlgorithm)>, AdminError>;
```

返す順は client id の昇順（`clients().list` の順）。削除済みのクライアントの扱いは `clients_with_disabled_access_token_alg` と同じにする（`clients().list` が返すものをそのまま調べる）。

### 4.3 CLI

- `komainu client create --introspection-signed-response-alg <ES256|RS256>`: 既定を `ES256` にする。値の検査（`ACCESS_TOKEN_ALGS`）は変えない。
- `admin_exit`（`crates/server/src/cli/mod.rs`）: `AdminError::IntrospectionAlgorithmNotEnabled(_)` を `AccessTokenAlgorithmNotEnabled(_)` と同じ腕に入れ、`Exit::usage(error)`（終了コード 2、メッセージは `Display`）にする。

### 4.4 起動時の警告

`crates/server/src/serve.rs` で、`clients_with_disabled_access_token_alg` の警告の直後に置く。形は既存の警告と同じにする。

```rust
tracing::warn!(
    client_id = %id.as_inner(),
    alg = alg.as_str(),
    "introspection client uses a signing algorithm that is not enabled; JWT introspection responses will fail"
);
```

メソッドが `Err` のときは `tracing::warn!(%error, "cannot check introspection client signing algorithms")` を出して起動を続ける（既存の `cannot check introspection clients` とは末尾の語で区別する。この文言で確定）。

## 5. コンポーネント詳細

### 5.1 管理のユースケース

- 判定は 1 か所にまとめる。`access_token_alg_enabled` にならい、次の 2 つを `AdminService` の非公開メソッドとして足す。

  ```rust
  /// Whether the client's JWT introspection responses can be signed: true when signing is
  /// not configured, when the client cannot introspect, or when its algorithm is enabled.
  fn introspection_alg_enabled(&self, client: &Client) -> bool;
  fn check_introspection_alg(&self, client: &Client) -> Result<(), AdminError>;
  ```

  `introspection_alg_enabled` は `!client.introspection_allowed() || self.deps.signing_keys.as_ref().is_none_or(|s| s.config().algorithms().contains(&client.introspection_signed_response_alg()))` と同値にする。`signing_keys` が `None` なら `true` を返す点が、`access_token_alg_enabled`（`None` なら JWT クライアントは `false`）と違う。この違いを doc コメントに書く。
- `register_client`: `self.check_access_token_alg(&client)?;` の直後に `self.check_introspection_alg(&client)?;` を置く。ストアを開く前なので、拒否したときは何も書かない。
- `update_client`: `self.check_access_token_alg(&client)?;` の直後に `self.check_introspection_alg(&client)?;` を置く。作業単位はコミットせずに捨てるので、何も保存されない。
- `introspection_clients_with_disabled_alg`: `clients_with_disabled_access_token_alg` と同じページ送りで、`!self.introspection_alg_enabled(c)` のクライアントを `(id, introspection_signed_response_alg)` で集める。`signing_keys` が `None` なら、ストアを開かずに空を返す。
- 動的クライアント登録（`registration`）と Client ID Metadata Document（`client_metadata`）の経路は変えない。どちらも `introspection_allowed` が `false` なので、検査を足しても結果は同じである。管理者が `update_client` で DCR のクライアントに Introspection を許可する場合は、上の `update_client` の検査が効く（特別なテストは足さない。普通のクライアントの更新と同じ経路である）。

#### エラー

| 状況 | 返すもの | 呼び出し側の扱い |
|---|---|---|
| 登録・更新で検査の条件に当てはまる | `AdminError::IntrospectionAlgorithmNotEnabled(alg)` | CLI は終了コード 2。ライブラリの利用者は、`[signing]` にアルゴリズムを足すか、クライアントのアルゴリズムを変える |
| 起動時の一覧でストアが失敗する | `AdminError::Store` | `serve` は警告して起動を続ける |

#### 受け入れ条件（`crates/application/tests/admin.rs`）

- 署名 `[ES256]` で、`introspection_allowed` かつ `RS256` の登録が `IntrospectionAlgorithmNotEnabled(Rs256)` になり、`list_clients` に現れず、`fx.env.store` の監査イベントの件数が登録の前と変わらない（F-3）
- 署名 `[ES256]` で、`introspection_allowed` かつ `ES256` の登録が通る（F-2 の前提）
- 署名 `[ES256]` で、`ES256` の Introspection クライアントを `RS256` に更新すると拒否され、`get_client` の値は `ES256` のまま（F-4）
- 署名 `[ES256]` で、`introspection_allowed = false` かつ `RS256` のクライアントを `introspection_allowed = true`（と `introspection_resources`）に更新すると拒否される。同じ更新で `introspection_signed_response_alg = ES256` も渡せば通る（F-4）
- 署名 `[ES256]` で、`Client::from_record` でストアに直接入れた「`introspection_allowed`・`RS256`」のクライアント（保存済みのずれ）の名前だけを変える更新が拒否される。同じ更新で `introspection_signed_response_alg = ES256` を渡すと通る。`introspection_allowed = Some(false)` と `introspection_resources = Some(vec![])` を渡しても通る（F-4）
- 署名なしで、`introspection_allowed` かつ `RS256` の登録と、`ES256` への更新、`RS256` に戻す更新が通る。`introspection_allowed` かつ `ES256` の登録も通る（F-5）
- 署名 `[ES256]` で、`introspection_allowed = false` かつ `RS256` の登録と、その名前を変える更新が通る（F-6）
- `crates/application/tests/introspection.rs` の `jwt_response_with_a_disabled_algorithm_is_a_server_error` を、次の形に変える: `register` で `ES256` の Introspection クライアントを登録し（秘密が手に入る）、`fx.env.store.state().clients[&id]` の記録を複製して `introspection_signed_response_alg = Rs256` にし、`uow.clients().update(&Client::from_record(r))` で上書きしてコミットする（秘密のハッシュはそのまま残る）。期待（3 種のトークンすべてで `IntrospectionError::Server` に `not enabled` と `RS256` を含む）は変えない。保存済みのずれが 500 のままであることの確認として残す
- `introspection_clients_with_disabled_alg` が、署名 `[ES256]` のとき、ストアに直接入れた「Introspection 可・`RS256`」だけを返し、「Introspection 可・`ES256`」と「Introspection 不可・`RS256`」を返さない。署名なしでは空を返す（F-7）

### 5.2 サーバーと CLI

- `crates/server/src/cli/client.rs`: `CreateArgs` の `introspection_signed_response_alg` の `default_value` を `"ES256"` にする。doc コメント（`--help` に出る）を「Algorithm for signing JWT introspection responses (RFC 9701). Must be in `[signing].algorithms` when signing is on.」にする。
- `crates/server/src/cli/mod.rs`: §4.3 のとおり。
- `crates/server/src/serve.rs`: §4.4 のとおり。

#### 受け入れ条件

- `crates/server/tests/cli.rs` の `cli_introspection_signed_response_alg_is_created_shown_and_updated`: 既定の期待を `ES256` にし、明示の値は `RS256` を作って `ES256` に更新する形に入れ替える。既定で作ったクライアントを `client show` でも見て `ES256` を確かめる（このテストのクライアントは `--introspection-allowed` を付けず、設定も署名なしなので、F-5・F-6 によりどちらの値も通る）（F-1）
- `crates/server/tests/signing.rs` に、`serve_warns_about_jwt_clients_with_a_disabled_algorithm_and_starts` と同じ設定の作り方（`with(alg)` で `[signing]` を足す）で、署名 `algorithms = ["ES256"]` のとき次を確かめるテストを置く（F-3、F-4 の CLI 経由）:
  - `client create --name rs --grant-type client_credentials --introspection-allowed --introspection-resource https://api.example --introspection-signed-response-alg RS256` が終了コード 2 で、標準エラーに `introspection response signing algorithm is not enabled: RS256` を含む
  - 同じ引数で `RS256` を付けずに作ったクライアント（`ES256`）への `client update CLIENT_ID --introspection-signed-response-alg RS256` が、終了コード 2 と同じ文言になる
- `crates/server/tests/signing.rs` の `serve_warns_about_jwt_clients_with_a_disabled_algorithm_and_starts` と同じ形で、`with("ES256")` の設定で `ES256` の Introspection クライアント（`--grant-type client_credentials --introspection-allowed --introspection-resource https://api.example`）を作り、設定を `with("RS256")` に書き換えて `serve` する。ログに、F-7 の文言と `client_id` と `ES256` を含む行が出る（F-7）
- `crates/server/tests/signing.rs` に、`[signing]` に `encryption_key` だけを書いて `algorithms` を省いた（既定の `["ES256"]` になる）設定で、`client create --name rs --grant-type client_credentials --introspection-allowed --introspection-resource https://api.example --output json`（アルゴリズムを付けない）でクライアントを作り、`serve` して、その `client_id` と `client_secret` の Basic 認証、`Accept: application/token-introspection+jwt`、本文 `token=x`（未知のトークンでよい）で `POST /introspect` を呼ぶテストを置く。`200`、`Content-Type: application/token-introspection+jwt`、JWT のヘッダーの `alg` が `ES256` であること（既存の dev-dependency `komainu-jose` の `komainu_jose::jws::peek_header` で読む）を確かめる。ペイロードは確かめない（中身は application と http のテストが確かめている）（F-2）

### 5.3 文書

- `README.md`（Introspection の段落、38〜42 行目あたり）: 「default `RS256`, so `[signing].algorithms` must contain `RS256` ...」を、「default `ES256`. Signing must be on and `[signing].algorithms` must contain it; `komainu client create` and `client update` refuse an introspection client whose algorithm is not enabled」の趣旨に書き換える。CLI の書式の一覧（`komainu client create` の書式、`[--access-token-signing-alg RS256|ES256]` の行のあたり）に `[--introspection-signed-response-alg ES256|RS256]` の行を足す（先に書いた値が既定）。
- `docs/getting-started.md` の「A signed JWT answer」: 手順 1 を次の趣旨の英文に書き換える（文言は周りの文体に合わせてよいが、内容は変えない）:

  > Make sure signing is on (`[signing]`, see [Enable signing keys](#7-enable-signing-keys-optional)). The client's `introspection_signed_response_alg` is `ES256` unless you say otherwise, which the default `[signing].algorithms = ["ES256"]` can sign. To sign with RS256, add `"RS256"` to `[signing].algorithms` first, then register the resource server with `--introspection-signed-response-alg RS256` (or change it later with `komainu client update CLIENT_ID --introspection-signed-response-alg RS256`). While signing is on, `client create` and `client update` refuse an introspection client whose algorithm is not in `[signing].algorithms` (exit code 2).

  コード例の `client create` からは `--introspection-signed-response-alg ES256` を外す（既定になったため）。手順 4 の「With the default `[signing].algorithms = ["ES256"]` and the default client algorithm `RS256` every request for a JWT gets this `500`, so do step 1 first.」を「A client registered before this check, or one whose algorithm was later removed from `[signing].algorithms`, still gets this `500`; `komainu serve` logs a warning for each such client at start-up.」に置き換える。暗号化の節のコード例（553 行目あたり）の `--introspection-signed-response-alg ES256` も外す。アクセストークンの節（266 行目あたりの「The client's default is RS256」）は `--access-token-signing-alg` の話なので変えない。
- `CHANGELOG.md` の `[Unreleased]`: 今は空なので、`### Added`、`### Changed`、`### Fixed` をこの順で作る（直近の版が使う見出しと順序）。`Changed` に、CLI の既定の変更（既存のクライアントは変わらない。`RS256` を続けるなら明示する）と、署名が有効なときの登録・更新の拒否、`AdminError::IntrospectionAlgorithmNotEnabled` の追加（`AdminError` を網羅的に `match` している利用者には破壊的変更である、と明記する）。`Added` に、起動時の警告と `AdminService::introspection_clients_with_disabled_alg`。`Fixed` に「既定の設定で JWT 形式の Introspection 応答が 500 になる（#118）」。
- `docs/security/rfc9701.md`:
  - 「Checked on」は最初の点検日 2026-11-30 と既存の re-checked 文を残し、後ろに「The `introspection_signed_response_alg` and Errors rows and the FAPI 2.0 Message Signing section were checked on 2026-12-10.」を足す。
  - `§5 JWT Response | Errors` の行から「The default `[signing].algorithms = ["ES256"]` with the default client algorithm `RS256` always gives this `500`」を削り、登録・更新で拒否すること、署名が無効なときと保存済みのずれは今も 500 になること、起動時に警告することを書く。
  - `§6 Client Metadata | introspection_signed_response_alg` の行: 既定を「`ES256` with `komainu client create`; RFC 9701's default `RS256` applies only when the metadata is omitted, and komainu always stores the value」の趣旨に、「It is not checked against `[signing]` when the client is registered」を F-3〜F-5 の内容に書き換える。DCR の `RS256` 固定の記述は残す。
  - 表の後、「Using it」の前に、節 `## FAPI 2.0 Message Signing` を足す。前置きに、FAPI 2.0 Message Signing（Final）§5.5 は Introspection 応答への署名を扱い、その §5 は Security Profile の規定をすべて適用すること、他の項目は、署名付き認可要求（JAR、§5.3）と署名付き認可応答（JARM、§5.4）が #41 で扱うこと、署名付き ID トークン（§5.6）は komainu が ID トークンを発行しないので対象外であることを書く。表の列と `Status` の語は上の表と同じにする。行は次のとおり。

    | Section | Requirement | Status | Notes |
    |---|---|---|---|
    | Message Signing §5.5.1 | shall sign introspection responses issued in JWT format according to RFC 9701 | Met | Every JWT answer is signed (the §5 rows above). komainu has no unsigned JWT answer: if it cannot sign, the answer is `500` |
    | Security Profile §5.4.1 | JWTs use `PS256`, `ES256` or `EdDSA` (Ed25519) | Met when configured | Use `ES256` (the default of `komainu client create`). `RS256` is not allowed by FAPI 2.0. komainu does not support `PS256` or `EdDSA` |
    | Security Profile §5.4.1 | `none` is not used | Met | komainu signs with `ES256` or `RS256` only |
    | Security Profile §5.4.1 | RSA keys are at least 2048 bits, elliptic curve keys at least 224 bits | Met | komainu generates RSA keys of 2048 bits and P-256 keys (`create_key` in [signing/mod.rs](../../crates/application/src/signing/mod.rs)) |
    | Message Signing §5.5.2 | The client requests signed introspection responses and verifies them | Not applicable | The resource server's job. See [A signed JWT answer](../getting-started.md#a-signed-jwt-answer) |
    | Message Signing §6.2 | The authorization server makes sure a resource server is not confused with a regular client, and that it may see the token's information | Met | Only a client with `introspection_allowed` may call `/introspect`, and a token is active only for a caller whose `introspection_resources` meet the token's audience (the §3 and §5 rows above) |
- `site/src/i18n/doc-headings.ts`: 新しい `##` 見出し `FAPI 2.0 Message Signing` の対訳（`'FAPI 2.0 Message Signing': 'FAPI 2.0 Message Signing'`）を足す。足りないとサイトのビルドが失敗する。
- `docs/design/tokens/README.md`:
  - §4.5「署名アルゴリズム」の「既定は RFC 9701 §6 の `RS256`」と「登録時に `[signing]` の有無やアルゴリズムの有効性は検査しない」を、CLI の既定 `ES256` と F-3〜F-6 の内容に書き換える。
  - §4.5「署名できないとき」の「既定の `[signing].algorithms`（`["ES256"]`）と、クライアントの既定（`RS256`）の組み合わせでは ... すべて 500 になる（→ §6）」を削る。
  - §4.8「起動時の警告」の箇条に F-7 の検査を足す。
  - §4.8「管理 CLI」の「不変条件に反する指定と `AccessTokenAlgorithmNotEnabled` は、終了コード 2」に `IntrospectionAlgorithmNotEnabled` を足す。
  - §5 に決定の記録を 1 件足す（決めたこと: CLI の既定を `ES256` にし、署名が有効なら Introspection クライアントの無効なアルゴリズムを登録・更新で拒否する。理由: 既定値どうしの不一致で 500 になり、FAPI 2.0 は `RS256` を許さない。却下した案: 既定を `[signing].algorithms` の先頭にする（設定を変えると新しいクライアントの値が変わる）、警告だけにする（誤設定が残る）、署名が無効でも拒否する（JSON だけの運用に `[signing]` を強いる）。出どころ: #118）。
  - §6 の #118 の行を、#145 の行と同じ形で取り消し線と「解決: 既定を `ES256` にし、登録・更新で拒否する（[設計書](../changes/introspection-signing-alg/README.md)）」にする。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2 --> T3
```

### T1. 管理のユースケースで Introspection のアルゴリズムを検査する

- 依存: なし
- 対象: `crates/application/src/admin/error.rs`、`crates/application/src/admin/mod.rs`、`crates/application/tests/admin.rs`、`crates/application/tests/introspection.rs`（`jwt_response_with_a_disabled_algorithm_is_a_server_error` の書き換え）、`crates/server/src/cli/mod.rs`（`admin_exit` の腕だけ。コンパイルを通すため）。ほかに `AdminError` を網羅的に `match` している箇所があれば同じタスクで直す（新しい検査で落ちる既存テストは N-1 の 2 つ以外にないことを確かめてある）
- 内容: §4.1、§4.2、§4.3 の `admin_exit`、§5.1。F-3〜F-7（F-7 は一覧のメソッドまで）
- 完了条件: §5.1 の受け入れ条件のテストがあり、通る。`komainu-application` の既存のテストが通り、clippy がワークスペース全体で通る
- 検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run -p komainu-application --features pg-tests`（なければ `cargo test`）

### T2. CLI の既定を ES256 にし、起動時に警告する

- 依存: T1
- 対象: `crates/server/src/cli/client.rs`、`crates/server/src/serve.rs`、`crates/server/tests/cli.rs`、`crates/server/tests/signing.rs`、必要なら `crates/http/tests/introspect.rs`
- 内容: §4.3 の既定値、§4.4、§5.2。F-1、F-2、F-3（CLI）、F-4（CLI）、F-7
- 完了条件: §5.2 の受け入れ条件のテストがあり、通る。ワークスペース全体のテストが通る
- 検証: CLAUDE.md の「確認」の 4 コマンド（`cargo nextest run --workspace --features pg-tests` は Docker が要る）

### T3. 文書を合わせ、FAPI 2.0 Message Signing の点検を載せる

- 依存: T2
- 対象: `README.md`、`docs/getting-started.md`、`CHANGELOG.md`、`docs/security/rfc9701.md`、`site/src/i18n/doc-headings.ts`、`docs/design/tokens/README.md`、本書（状態を「実装済み」にする）
- 内容: §5.3。F-8
- 完了条件: §5.3 の各項目が反映されている。`grep -nE 'introspection_signed_response_alg. is .RS256|default .RS256., so|default client algorithm .RS256|既定は RFC 9701 §6 の .RS256.|クライアントの既定（.RS256.）' README.md docs/getting-started.md docs/security/rfc9701.md docs/design/tokens/README.md` が何も出さない。表の行のリンク先（`signing/mod.rs` の関数名を含む）が実在する
- 検証: `cd site && npm ci && npm run build && npm run check:links`

## 7. 未決事項

なし。
