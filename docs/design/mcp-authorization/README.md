# MCP 認可仕様への対応の確認と手引き 設計書

- 状態: 確定
- 最終更新: 2026-12-01
- 関連: [Issue #88](https://github.com/ryoshrimp/komainu/issues/88)、[Issue #70](https://github.com/ryoshrimp/komainu/issues/70)（Introspection 検証器）、[Issue #80](https://github.com/ryoshrimp/komainu/issues/80)、[Issue #35](https://github.com/ryoshrimp/komainu/issues/35)（追跡）、[MCP Authorization 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)、[RFC 9728 のチェックリスト](../../security/rfc9728.md)、[Introspection 検証器設計書](../bearer-introspection/README.md)、[CIMD 設計書](../client-id-metadata-document/README.md)、[DCR 設計書](../dynamic-client-registration/README.md)

## 1. 概要

MCP（Model Context Protocol）の認可仕様 2026-07-28 版が、認可サーバー（AS）とリソースサーバー（RS = MCP サーバー）に求める要件を、komainu がどこまで満たすかを確かめる。

- 要件ごとの対応表を `docs/security/mcp-authorization.md` に書く。足りないものは Issue に切り出し、M1 で対応すべきものはマイルストーン「M1: MCP 向けの認可基盤」に入れる。
- 公式 TypeScript SDK のクライアントと、`rmcp` で作った MCP サーバーの example を komainu につなぎ、メタデータの発見、DCR、PKCE、`resource`、401 の `WWW-Authenticate` が実際に通ることを、スクリプトで自動的に確かめる。このスクリプトは CI でも走らせる。
- MCP サーバーを komainu で守る手引きを `docs/mcp.md` に書く。

## 2. 要件

### 2.1 利用者と目的

| 利用者 | 目的 |
|---|---|
| MCP サーバーの開発者 | komainu を AS にして、自分の MCP サーバーを OAuth で守る手順を知る。example をそのまま土台にする |
| komainu の運用者 | MCP クライアントを受け入れるための komainu の設定（DCR、CIMD、公開クライアント、scope、audience）を知る |
| セキュリティの確認者 | MCP の認可要件のどれを komainu が満たし、どれが足りないかを一つの表で確かめる |
| komainu の開発者 | MCP クライアントとの相互運用が壊れたことを CI で知る |

### 2.2 スコープ

やること:

- MCP Authorization 2026-07-28 版（関連する下位ページ: Authorization Server Discovery、Client Registration、Security Considerations を含む）の AS と RS の要件の対応表 `docs/security/mcp-authorization.md`
- 足りない点の Issue の作成と、マイルストーンの設定（§5.2）
- MCP サーバーの example `crates/bearer-introspection/examples/mcp_server.rs`（`rmcp` の Streamable HTTP サーバー + `BearerLayer` + `IntrospectionVerifier` + RFC 9728 のメタデータ）
- 結合確認のスクリプト `scripts/mcp-e2e/`（komainu、example、公式 TS SDK クライアントを起動し、ログインと同意まで自動で進める）と、それを走らせる CI のジョブ
- 手引き `docs/mcp.md` と、README・`docs/getting-started.md` からのリンク、CHANGELOG

やらないこと:

- 見つけた不足の修正（Issue に切り出すだけにする。この PR はドキュメント、example、結合確認に絞る）
- MCP クライアント側の要件の確認（komainu はクライアントではない。表には `Not applicable` として要点だけ残す）
- CIMD の結合確認（komainu は SSRF 対策のため、グローバルな https の文書しか取りに行かない。ローカルで CIMD の文書を配っても取得できないので、既存の `crates/http/tests/client_metadata.rs` などのテストを根拠にする）
- OIDC Discovery の追加（MCP は RFC 8414 と OIDC Discovery のどちらか一方で足りる。Issue も作らない）
- `komainu-bearer-jwt`（`JwtVerifier`）を使った example（DCR と CIMD のクライアントには不透明トークンしか出ないため。JWT を出せるようにする件は Issue にする）
- MCP 仕様の 2025-11-25 版との差分表

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | AS と RS の要件の対応表がある | `docs/security/mcp-authorization.md` に、§5.1 の要件の行がすべてあり、各行に Status と Notes がある。Status は既存のチェックリストの凡例のどれかである |
| F-2 | 足りない点が Issue になっている | §5.2 の候補と結合確認で見つかった不足のそれぞれに Issue があり、表の Status が `Gap (#n)` になっている。M1 と決めたものはマイルストーン「M1: MCP 向けの認可基盤」、そのほかは「M4: 網羅」に入っている |
| F-3 | MCP サーバーの example が動く | §4.1 の環境変数を与えて `cargo run -p komainu-bearer-introspection --example mcp_server` を起動すると、トークンなしの `POST /mcp` に 401 と `WWW-Authenticate: Bearer resource_metadata="..."` が返り、`GET /.well-known/oauth-protected-resource/mcp` に `authorization_servers` を含むメタデータが返る |
| F-4 | example がトークンを検証する | komainu が `resource` = example の Resource URI で発行し、scope `mcp` を持つトークンでは `tools/list` と `tools/call`（`whoami`）が成功する。scope `mcp` のないトークンには 403 `insufficient_scope` と `scope="mcp"` が返る |
| F-5 | 実クライアントでの結合確認が自動で通る | `scripts/mcp-e2e/run.sh` を実行すると、§3.2 の流れが最後まで進み、§4.3 の確認項目がすべて満たされたとき終了コード 0、一つでも満たされないとき 0 以外になる |
| F-6 | CI で結合確認が走る | ドキュメントだけでない変更の PR で、`ci.yml` の `mcp-e2e` ジョブが `run.sh` を走らせる |
| F-7 | 手引きがある | `docs/mcp.md` に §5.4 の章があり、README と `docs/getting-started.md` からリンクされている |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 依存の閉じ込め | `rmcp` は `komainu-bearer-introspection` の dev-dependency だけに入り、ライブラリの利用者の依存は増えない | `cargo tree -p komainu-bearer-introspection -e normal` に `rmcp` が出ない |
| N-2 | 再現性 | Node の依存は `package-lock.json` で固定し、CI は `npm ci` を使う。`@modelcontextprotocol/sdk` は 1.32.2 に固定 | `package.json` と lock の確認 |
| N-3 | 後片付け | `run.sh` が成功しても失敗しても、起動したプロセス（komainu、example）を止める | `client.mjs` の確認項目を一つ壊して `run.sh` を走らせたあと、`pgrep -f mcp_server` と `pgrep -f 'komainu.*serve'` が何も出さない |
| N-4 | 秘密 | スクリプトのログに、アクセストークン、client secret、パスワードを出さない | `run.sh` の出力を目で確かめる |
| N-5 | 所要時間 | CI の `mcp-e2e` ジョブは、ビルドのキャッシュがあるとき 10 分以内 | PR の CI の実行時間 |

### 2.5 前提と制約

- 対象の仕様: MCP Authorization 2026-07-28 版（最新）。この版で DCR は非推奨、RFC 9207 の `iss` と CIMD は SHOULD。公式 TS SDK（`@modelcontextprotocol/sdk` 1.32.2）が話すプロトコルは 2025-11-25 までだが、認可の流れ（PRM → AS メタデータ → 登録 → PKCE 付きの認可コード → トークン）は同じなので、結合確認はこの SDK で行う。
- komainu の実装済みの仕様: RFC 8414、7636（S256）、8707、9728、7591/7592、9207、CIMD draft-03、7662。OIDC Discovery はない。
- DCR と CIMD のクライアントは公開クライアント（`token_endpoint_auth_method = none`）で登録するので、`[clients] allow_public = true` が要る。DCR と CIMD のクライアントのアクセストークンは常に不透明トークン（`crates/application/src/registration/validate.rs:142`、`crates/application/src/client_metadata/document.rs:186`）。そのため RS は Introspection で検証する。
- Rust の版は既存の CI と同じ 1.100（`rmcp` 3.12.0 の MSRV は 1.88）。edition 2024。ワークスペースの lint（`unsafe` 禁止、clippy all）に従う。
- ドキュメントは英語（`docs/`、README、CHANGELOG）。設計書は日本語。
- Node は CI で 24 を使う（`actions/setup-node`）。手元は 22 以上。
- Postgres: CI はサービスコンテナ（`postgres:17`）、手元は `KOMAINU_DATABASE__URL` で既存の DB を指す（なければ README に `docker run` の一行を書く）。

## 3. 全体構成

```mermaid
graph LR
  C["client.mjs<br/>(@modelcontextprotocol/sdk)"] -- "MCP + Bearer" --> RS["mcp_server example<br/>(rmcp + BearerLayer)"]
  C -- "PRM 取得" --> RS
  C -- "AS メタデータ / register / authorize / login / consent / token" --> AS["komainu serve"]
  RS -- "POST /introspect" --> AS
  AS --> DB[(Postgres)]
  R["run.sh"] -. 起動・設定 .-> AS
  R -. 起動 .-> RS
  R -. 実行 .-> C
```

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| 対応表 | MCP の AS・RS の要件と komainu の対応状況 | `docs/security/mcp-authorization.md` | §5.1 |
| Gap の Issue | 足りない点の記録と、マイルストーンの割り当て | GitHub Issues | §5.2 |
| MCP サーバーの example | `rmcp` の MCP サーバーを komainu のトークンで守る見本 | `crates/bearer-introspection/examples/mcp_server.rs` | §4.1、§5.3 |
| 結合確認のクライアント | 公式 TS SDK で接続し、ログイン・同意を自動で進め、確認項目を検査する | `scripts/mcp-e2e/client.mjs` | §4.3 |
| 結合確認の起動役 | komainu の設定・起動、利用者と RS のクライアントの作成、example とクライアントの起動、後片付け | `scripts/mcp-e2e/run.sh` | §4.2 |
| CI のジョブ | `run.sh` を CI で走らせる | `.github/workflows/ci.yml` の `mcp-e2e` | §4.4 |
| 手引き | MCP サーバーを komainu で守る手順 | `docs/mcp.md` | §5.4 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| MCP サーバーの実装 | `rmcp` 3.12.0（dev-dependency、features: `server`、`macros`、`transport-streamable-http-server`） | 公式 Rust SDK で Streamable HTTP を正しく話せる。axum の `Router` に `nest_service` で載せられ、`BearerLayer` をそのまま使える | 手書きの最小 JSON-RPC（プロトコルの変化に自前で追従することになる） |
| RS のトークン検証 | `komainu-bearer-introspection::IntrospectionVerifier` | DCR・CIMD のクライアントには不透明トークンしか出ない。失効もすぐ届く | `komainu-bearer-jwt`（DCR のトークンを検証できない）、同一プロセスの `komainu::bearer`（実運用の形から遠い） |
| MCP クライアント | `@modelcontextprotocol/sdk` 1.32.2 | 実際の MCP クライアントが広く使う公式 SDK。`OAuthClientProvider` で DCR・PKCE・`resource` を自前で処理する | `@modelcontextprotocol/client` 2.4.0（v2 系。利用例が少なく API が動いている）、MCP Inspector（手動操作が要る） |
| クライアントの登録方法 | DCR（`[registration] mode = "open"`） | ローカルで実クライアントが自動で登録できる唯一の方法 | CIMD（ローカルの文書を取りに行けない）、事前登録（SDK の登録処理を確かめられない） |
| 起動役 | bash（`set -euo pipefail` と `trap`） | komainu の CLI と `cargo` を呼ぶだけなので、シェルが一番短い | Node での起動（プロセス管理とクライアントが混ざる） |

### 3.2 主要な流れ

```mermaid
sequenceDiagram
  participant R as run.sh
  participant AS as komainu
  participant RS as mcp_server
  participant C as client.mjs
  R->>AS: migrate, user create alice-<乱数>, client create mcp-rs (client_credentials, introspection)
  R->>AS: serve（バックグラウンド）
  R->>RS: cargo run --example mcp_server（バックグラウンド）
  R->>C: node client.mjs
  C->>RS: POST /mcp（トークンなし）
  RS-->>C: 401 WWW-Authenticate: Bearer resource_metadata=...
  C->>RS: GET /.well-known/oauth-protected-resource/mcp
  C->>AS: GET /.well-known/oauth-authorization-server
  C->>AS: POST /register（DCR、token_endpoint_auth_method=none）
  C->>AS: GET /authorize?...code_challenge_method=S256&resource=...
  C->>AS: GET /login?request_id=...、POST /login（303）
  C->>AS: GET /authorize/resume（同意画面）、POST /authorize/decision
  AS-->>C: 303 redirect_uri?code=...&iss=...
  C->>AS: POST /token（code_verifier、resource）
  C->>RS: POST /mcp initialize, tools/list, tools/call whoami（Bearer）
  RS->>AS: POST /introspect
  AS-->>RS: active: true, aud, scope
  RS-->>C: 結果
  C-->>R: 終了コード 0
  R->>R: trap でプロセスを止める
```

## 4. コンポーネント間の契約

### 4.1 MCP サーバーの example（`mcp_server`）

起動:

```sh
cargo run -p komainu-bearer-introspection --example mcp_server
```

環境変数:

| 名前 | 必須 | 既定値 | 意味 |
|---|---|---|---|
| `MCP_CLIENT_ID` | はい | なし | RS 自身のクライアント ID（introspection が許された機密クライアント） |
| `MCP_CLIENT_SECRET` | はい | なし | その secret（`client_secret_basic` で送る） |
| `MCP_AS_ISSUER` | いいえ | `http://127.0.0.1:8080` | komainu の issuer（`public_base_url`、末尾の `/` なし）。`IntrospectionEndpoint::Discover` に渡し、PRM の `authorization_servers` にも入れる |
| `MCP_RESOURCE` | いいえ | `http://127.0.0.1:8090/mcp` | この MCP サーバーの Resource URI（`BearerConfig::new` と PRM の `resource`） |
| `MCP_LISTEN` | いいえ | `127.0.0.1:8090` | 待ち受けるアドレス |

rmcp の `StreamableHttpServerConfig` の `allowed_hosts` には、`MCP_RESOURCE` のホスト（ポートなし）と `localhost`・`127.0.0.1`・`::1` を入れる（rmcp の既定はループバックだけで、ほかのホストの Host ヘッダーを拒否するため）。

必須の環境変数がないときは、名前を書いたメッセージを標準エラーに出して終了コード 2 で終わる。`warm_up` の失敗（komainu に届かない）は、エラーを出して終了コード 1。

HTTP の口:

| メソッドとパス | 認可 | 応答 |
|---|---|---|
| `GET /.well-known/oauth-protected-resource/mcp` | なし | RFC 9728 のメタデータ。`resource` = `MCP_RESOURCE`、`authorization_servers` = [`MCP_AS_ISSUER`]、`scopes_supported` = [`mcp`]、`bearer_methods_supported` = [`header`] |
| `POST /mcp`、`GET /mcp`、`DELETE /mcp` | Bearer、scope `mcp` | `rmcp` の Streamable HTTP（セッションあり）。セッションはそれを作った要求のトークンの `client_id` と `sub`（なければ `-`）に結び付け、`Mcp-Session-Id` 付きの要求のトークンがそれと違えば 404 を返す（MCP Security Considerations の SHOULD）。トークンなし・無効は 401 `WWW-Authenticate: Bearer ... resource_metadata="<PRM の URL>"`、scope 不足は 403 `error="insufficient_scope", scope="mcp"` |

MCP のツール:

| 名前 | 引数 | 結果 |
|---|---|---|
| `whoami` | なし | テキスト 1 個。`client_id=<id> sub=<sub または -> scope=<空白区切り>` |

ツールの中で検証済みトークンの情報を得るには、`rmcp` がツールの `RequestContext` に載せる HTTP 要求の `Parts`（`http::request::Parts`）の extensions から、`BearerLayer` が入れた値を取り出す。取り出し方は §5.3。

### 4.2 `scripts/mcp-e2e/run.sh`

- 実行場所: リポジトリのどこからでもよい（スクリプトの位置からリポジトリのルートを求める）。
- 入力の環境変数: `KOMAINU_DATABASE__URL`（必須。空の DB か、komainu の DB。`run.sh` が `migrate` する）。`MCP_E2E_KEEP_LOGS=1` なら一時ディレクトリを消さずにパスを出す。
- 前提: `cargo`、`node`、`npm` がある。`scripts/mcp-e2e/node_modules` がなければ `npm ci` を実行する。
- 手順:
  1. 一時ディレクトリを作り、§4.2.1 の設定ファイルを書く。
  2. `cargo build -p komainu-server --bin komainu` と `cargo build -p komainu-bearer-introspection --example mcp_server` を行う。
  3. komainu のコマンドはすべて `komainu --config "$TMP/komainu.toml"`（以下 `$K`）で実行する。`$K migrate`、`$K user create "alice-$RAND"`（パスワードは標準入力の 1 行目）、`$K client create --name mcp-rs --grant-type client_credentials --introspection-allowed --introspection-resource http://127.0.0.1:8090/mcp --output json`、`$K client create --name other --grant-type client_credentials --scope other --default-scope other --access-token-audience http://127.0.0.1:8090/mcp --output json`、`$K client create --name second --grant-type client_credentials --scope mcp --default-scope mcp --access-token-audience http://127.0.0.1:8090/mcp --output json` を実行し（`other` と `second` に `--default-scope` を付けるのは、トークン要求に `scope` を送らないため。既定の scope がないと `invalid_scope` になる）、各 JSON から `client_id` と `client_secret` を取る（`python3 -c` か `node -e` で読む）。同じ DB で 2 回目に走らせても失敗しないよう、利用者はユニークな名前（`alice-<乱数>`）にする。`$RAND` とパスワードは run.sh が `openssl rand -hex` で作る（パスワードは 24 文字。komainu の下限は 8 文字）。
  4. `komainu serve` をバックグラウンドで起動し、`GET http://127.0.0.1:8080/.well-known/oauth-authorization-server` が 200 になるまで最大 30 秒待つ。
  5. example を §4.1 の環境変数で起動し、PRM が 200 になるまで最大 30 秒待つ。
  6. `node scripts/mcp-e2e/client.mjs` を、§4.3 の入力の環境変数をすべて与えて実行する。
  7. `trap ... EXIT` で、成功・失敗にかかわらず起動したプロセスを止め、一時ディレクトリを消す。
- 出力: 各段階の見出しを 1 行ずつ。失敗したときは komainu と example のログの末尾 50 行を出す。
- 終了コード: `client.mjs` の終了コード。それより前で失敗したら 1。

#### 4.2.1 komainu の設定（一時ファイル）

```toml
[server]
listen = "127.0.0.1:8080"
public_base_url = "http://127.0.0.1:8080"
allow_insecure_http = true

[session]
cookie_secure = false

[clients]
allow_public = true

[registration]
mode = "open"
allowed_scopes = ["mcp"]
access_token_audiences = ["http://127.0.0.1:8090/mcp"]

[[scopes]]
name = "mcp"
description = "Use the MCP tools"

[[scopes]]
name = "other"
description = "Not accepted by the MCP server (used to check 403)"
```

DB の URL は環境変数 `KOMAINU_DATABASE__URL` から読ませる（ファイルには書かない）。ほかの項目は既定値でよい。

### 4.3 `scripts/mcp-e2e/client.mjs`

- 入力の環境変数: `MCP_URL`（`http://127.0.0.1:8090/mcp`）、`MCP_AS_ISSUER`（`http://127.0.0.1:8080`）、`MCP_E2E_USERNAME`、`MCP_E2E_PASSWORD`、`MCP_E2E_OTHER_CLIENT_ID`、`MCP_E2E_OTHER_CLIENT_SECRET`、`MCP_E2E_SECOND_CLIENT_ID`、`MCP_E2E_SECOND_CLIENT_SECRET`。client_credentials のトークンは、`MCP_AS_ISSUER` の `/.well-known/oauth-authorization-server` から得た `token_endpoint` に `client_secret_basic` で `grant_type=client_credentials&resource=<MCP_URL>` を送って取る。
- 使う API: `Client`（`@modelcontextprotocol/sdk/client/index.js`）、`StreamableHTTPClientTransport`（`.../client/streamableHttp.js`）、`UnauthorizedError`（`.../client/auth.js`）、`OAuthClientProvider` を実装したメモリ上のプロバイダー。
- プロバイダー: `redirectUrl` = `http://127.0.0.1:53682/callback`（このポートで待ち受けはしない。最後の 303 の `Location` から code を取る）。`clientMetadata` = `{ client_name: "komainu mcp-e2e", redirect_uris: [redirectUrl], grant_types: ["authorization_code", "refresh_token"], response_types: ["code"], token_endpoint_auth_method: "none", scope: "mcp" }`。`redirectToAuthorization(url)` は URL を記録するだけ。
- ログインと同意: 記録した認可 URL に `fetch`（`redirect: "manual"`）し、Cookie を自前で持ち回る（`Set-Cookie` の名前と値だけを覚え、属性は見ない）。遷移は GET /authorize → 302 `/login?request_id=...` → GET（ログイン画面）→ POST /login → 303 `/authorize/resume?...` → GET（同意画面）→ POST /authorize/decision → 303 `redirect_uri?code=...&iss=...`。リダイレクトは 302 と 303 のどちらも `Location` を相対 URL として解決して追う。ログイン画面のフォームから `request_id` と `csrf_token` を取り、`username`・`password` と一緒に送る。同意画面のフォームから同じく取り、`decision=approve` で送る。フォームの送り先は各フォームの `action` 属性に従う（`crates/http/templates/login.html`、`consent.html`）。最後の `Location` が `redirectUrl` で始まることを確かめ、`code` を取り出して `transport.finishAuth(code)` を呼ぶ。
- 確認項目（どれか一つでも満たされなければ、項目名を出して終了コード 1）。URL や本文のパラメーターは `URL.searchParams` や `URLSearchParams` でデコードしてから値の完全一致で比べる:
  1. トークンなしの最初の要求が 401 で、`WWW-Authenticate` に `resource_metadata=` がある（SDK に渡す `fetch` を包んで観察する）
  2. PRM の `authorization_servers` に komainu の issuer がある
  3. `POST /register` が呼ばれ、`client_id` が返った（`saveClientInformation` が呼ばれた）
  4. 認可 URL に `code_challenge_method=S256` と `resource=<MCP_URL>` がある
  5. 認可応答の `Location` に `iss=<issuer>` がある
  6. トークン要求の本文に `resource=<MCP_URL>` がある
  7. 再接続後の `tools/list` に `whoami` がある
  8. `tools/call whoami` の結果に、登録で得た `client_id` と `scope=mcp` がある
  9. scope `mcp` のないトークン（client `other`）での `initialize` が 403 で、`WWW-Authenticate` に `error="insufficient_scope"` と `scope="mcp"` がある
  10. scope `mcp` を持つ別のクライアント（client `second`）のトークンで、項目 7 のセッションの `Mcp-Session-Id` を付けて `tools/list` を送ると 404 になる（セッションの結び付け）
- 成功時の出力: `mcp-e2e: ok`（各項目の名前も 1 行ずつ）。トークンと secret は出さない。

項目 9 と 10 は SDK を使わず `fetch` で送る（`Accept: application/json, text/event-stream`、`Content-Type: application/json`）。

### 4.4 CI のジョブ（`.github/workflows/ci.yml`）

```yaml
  mcp-e2e:
    needs: changes
    if: ${{ !cancelled() && needs.changes.outputs.docs_only != 'true' }}
    runs-on: ubuntu-latest
    services:
      postgres:
        image: postgres:17
        env:
          POSTGRES_USER: komainu
          POSTGRES_PASSWORD: komainu
          POSTGRES_DB: komainu
        ports: ["5432:5432"]
        options: >-
          --health-cmd "pg_isready -U komainu" --health-interval 5s --health-timeout 5s --health-retries 10
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@master
        with:
          toolchain: "1.100"
      - uses: Swatinem/rust-cache@v2
      - uses: actions/setup-node@v4
        with:
          node-version: "24"
          cache: npm
          cache-dependency-path: scripts/mcp-e2e/package-lock.json
      - run: npm ci
        working-directory: scripts/mcp-e2e
      - run: scripts/mcp-e2e/run.sh
        env:
          KOMAINU_DATABASE__URL: postgres://komainu:komainu@localhost:5432/komainu
```

## 5. コンポーネント詳細

### 5.1 対応表（`docs/security/mcp-authorization.md`）

既存のチェックリスト（例: `docs/security/rfc9728.md`）と同じ書式にする: 冒頭（Checked on、Keep it current、Design notes、See also）、Status の凡例、`| Section | Requirement | Status | Notes |` の表、最後に `## Using it`（`docs/mcp.md` への誘導。T4 が書く。T1 では置かない）。Section は MCP の仕様のページと節（例: `Authorization §2.3`、`Client Registration`）。

載せる要件（最低限。仕様を読んで漏れがあれば足す）:

- AS: OAuth 2.1 の機密・公開クライアント、PKCE S256 と `code_challenge_methods_supported`、RFC 8414 または OIDC Discovery、RFC 9207 の `iss` と `authorization_response_iss_parameter_supported`、CIMD（SHOULD）とその各要件（`client_id` の一致、HTTP ヘッダーに従うキャッシュ、リダイレクト URI の検証、SSRF、localhost だけのリダイレクト URI への追加の警告、リダイレクト URI のホスト名の表示）、DCR（MAY、非推奨）、すべてのエンドポイントの HTTPS、リダイレクト URI は localhost か https、リダイレクト URI の完全一致、短命のアクセストークン、公開クライアントのリフレッシュトークンのローテーション、RFC 8707 の `resource`
- RS: RFC 9728 の実装と `authorization_servers`、401 の `resource_metadata` または well-known、401 の `scope`（SHOULD）、トークンの検証と audience、無効・期限切れの 401、403 `insufficient_scope` と `scope`・`resource_metadata`、scope の階層、トークンの素通し禁止、`offline_access` を `scopes_supported` に入れない、canonical URI（大文字の scheme/host の受け入れ、末尾の `/`）、ステータスコード（401/403/400）、セッション ID を認証に使わない（毎回の要求で Bearer を検証する）、セッションを利用者に結び付ける（SHOULD。komainu はライブラリとして関与しないので `Not applicable` とし、example が結び付けていることと手引きへのリンクを Notes に書く）
- Client: `resource` の送信、PKCE、`iss` の検証、発見の順序、登録の優先順位、AS への束縛 → まとめて `Not applicable`（komainu はクライアントではない。結合確認で SDK が守っていることは Notes に書く）

`Met` の行の Notes には、根拠になるコードかテスト、または既存のチェックリストの行へのリンクを書く。結合確認で確かめた行には「verified by `scripts/mcp-e2e`」と書く。

### 5.2 Gap の Issue

`gh issue create` で作る。本文には、MCP の仕様の該当箇所（URL と要件の文）、komainu の今の振る舞い（ファイルと行）、直し方の案、`Refs #88` を書く。ラベルは既存のラベル（`gh label list` で確かめる）から選ぶ。

| 不足 | MCP の要件 | マイルストーン |
|---|---|---|
| `komainu-bearer` の 401（トークンなし・`invalid_token`）に `scope` 属性を付けられない（`crates/bearer/src/challenge.rs`） | RS: 401 に `scope` を含める SHOULD | M1 |
| DCR と CIMD のクライアントに JWT のアクセストークンを出せない | （JWT 検証の RS を使えるようにするため） | M1 |
| CIMD で、リダイレクト URI が localhost だけのクライアントに追加の警告を出していない | AS: SHOULD | M1 |
| 公開クライアントの private-use スキームのリダイレクト URI を受け付ける | AS: リダイレクト URI は localhost か https の MUST | M1 |
| canonical URI の大文字の scheme/host を受け付けない（audience をバイト単位で比べる） | RS: SHOULD | M4 |

結合確認で新しい不足が見つかったら、同じ基準で振り分ける: MCP の MUST に反するもの、または MCP クライアントが動かないものは M1、それ以外は M4。

### 5.3 MCP サーバーの example の組み立て

```rust
// 骨組み（名前は実装で調整してよいが、§4.1 の外から見える振る舞いは変えない）
let verifier = IntrospectionVerifier::builder(
    IntrospectionEndpoint::Discover { issuer: issuer.clone() },
    ClientCredentials::new(client_id, client_secret),
).build()?;
verifier.warm_up().await?;

let prm = ProtectedResourceMetadata::new(&resource)?
    .with_authorization_server(&issuer)?
    .with_scopes_supported(["mcp"])?;
let config = BearerConfig::new(&resource)?.with_metadata(prm)?;
let layer = BearerLayer::new(config.clone(), Arc::new(verifier));

let mcp = StreamableHttpService::new(|| Ok(Whoami), Arc::new(LocalSessionManager::default()), Default::default());
let prm_router = config.metadata().expect("metadata was set").router(); // metadata() は Option
let app = Router::new()
    .nest_service("/mcp", mcp)
    .route_layer(axum::middleware::from_fn(require_mcp_scope)) // Authenticated を取り出し require_scopes(&["mcp"])
    .route_layer(layer)                                        // BearerLayer は scope 検査より外側。route_layer なので未知のパスは 404
    .merge(prm_router);                                        // PRM は BearerLayer の外
```

- `require_mcp_scope`: 要求の extensions から `BearerLayer` が入れた検証結果を取り出し、`require_scopes(&["mcp"])` が失敗したら、その `BearerRejection` を応答にする（403 `insufficient_scope`）。`Authenticated` の取り出し方は `crates/bearer/src/extract.rs` と `crates/bearer/src/authenticated.rs` に従う。
- セッションの結び付け: `require_mcp_scope` の内側にもう一つ axum のミドルウェア `bind_session` を置き、`Arc<Mutex<HashMap<String, (String, String)>>>`（セッション ID → (`client_id`, `sub` または `-`)）を持つ。要求に `Mcp-Session-Id` があり、表にあって値が違えば 404 を返す（rmcp に渡さない）。応答に `Mcp-Session-Id` があれば、その要求のトークンの値で表に入れる。`DELETE /mcp` が成功したら表から消す。
- `whoami` のツール: `rmcp` の `#[tool]` マクロで定義する。`RequestContext` の extensions にある `axum::http::request::Parts`（`http` crate は依存に足さない） から検証結果を取り出す。`rmcp` 3.12.0 でこの経路がなければ、`require_mcp_scope` で検証結果を要求ごとのタスクローカルに置く、などの別の方法でよい（外から見える `whoami` の結果が §4.1 と同じなら可）。
- example の先頭のドキュメントコメントに、起動に必要な komainu 側の準備（`client create ... --introspection-allowed --introspection-resource`、`[registration]` の設定）と、`scripts/mcp-e2e/run.sh` で全体を動かせることを書く。
- `Cargo.toml`（`crates/bearer-introspection`）の dev-dependencies に `rmcp`、`axum`（既存）、`tokio`（既存。必要なら `signal` を足す）を加える。`rmcp` はワークスペースの `[workspace.dependencies]` に `rmcp = { version = "3.12", default-features = false }` で置き、crate 側で features を指定する。

### 5.4 手引き（`docs/mcp.md`）

英語。章立て:

1. **Overview**: MCP の認可の流れの中で、komainu が AS、自分の MCP サーバーが RS であること。対象の仕様の版（2026-07-28）と、対応表 `docs/security/mcp-authorization.md` へのリンク。
2. **Configure komainu for MCP clients**: `[clients] allow_public = true`、`[[scopes]]`、クライアントの登録方法の選び方（CIMD を推奨、DCR は非推奨だが現行の多くのクライアントが使う、事前登録）と、それぞれの設定（`[client_metadata_document]`、`[registration]` の `mode`・`allowed_scopes`・`access_token_audiences`）。`access_token_audiences` に MCP サーバーの Resource URI を入れる必要があること。
3. **Protect your MCP server**: example（`crates/bearer-introspection/examples/mcp_server.rs`）を土台にした説明。RS のクライアントの作成（`--introspection-allowed --introspection-resource`）、PRM、`BearerLayer`、scope の検査、Resource URI の決め方（MCP のエンドポイントの URL そのもの、末尾の `/` なし、小文字）。rmcp の `allowed_hosts` に公開するホスト名を入れること。セッションをトークンの利用者に結び付けること（example の `bind_session`）。
4. **Choosing a verifier**: Introspection（DCR・CIMD のクライアントはこちら）と JWT（事前登録で `--access-token-format jwt` のクライアントだけ）の違い。
5. **Try it locally**: `scripts/mcp-e2e/run.sh` の動かし方（Postgres の用意を含む）。
6. **Known gaps**: §5.2 の Issue へのリンク（各行 1 文）。

README からは「Supported」の一覧か適切な章に `docs/mcp.md` への 1 行を足し、チェックリストへのリンクを並べた段落（`README.md` の 128〜146 行あたり）に `docs/security/mcp-authorization.md` を足す。`crates/bearer-introspection/README.md` の末尾に example（`examples/mcp_server.rs`）と `docs/mcp.md` への 1 段落を足す。`docs/getting-started.md` の末尾の次の一歩の箇所（なければ末尾）に 1 行足す。CHANGELOG の `[Unreleased]` に、`### Added` として example、対応表、手引き、結合確認を 1 項目で書く。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T3
  T2 --> T3
  T1 --> T4
  T3 --> T4
```

### T1. 対応表と Gap の Issue

- 依存: なし
- 対象: `docs/security/mcp-authorization.md`、GitHub Issues
- 内容: §5.1 の対応表を書く（結合確認の結果を待つ行は Notes を「verified by `scripts/mcp-e2e`（T3）」と仮に書かず、コードとテストの根拠で書く。T3 で追記する）。§5.2 の 5 件と、表を書く途中で見つけた不足（例: 同意画面がリダイレクト URI のホスト名を unverified のクライアントにしか出さない点）の Issue を作り、§5.2 の基準でマイルストーンを設定し、表の Status を `Gap (#n)` にする。`## Using it` は書かない。F-1、F-2
- 完了条件: §5.1 の要件の行がすべてあり、Status が凡例のどれかである。§5.2 の 5 件（M1 が 4 件、M4 が 1 件）と T1 で見つけた分の Issue があり、それぞれにマイルストーンが付いている
- 検証: `gh issue list --milestone "M1: MCP 向けの認可基盤" --search "Refs #88"`（または作った番号で `gh issue view`）、表の目視確認

### T2. MCP サーバーの example

- 依存: なし（example からは Issue を参照しない）
- 対象: `crates/bearer-introspection/examples/mcp_server.rs`、`crates/bearer-introspection/Cargo.toml`、ルートの `Cargo.toml`、`Cargo.lock`
- 内容: §4.1、§5.3。F-3、F-4、N-1
- 完了条件: `cargo clippy --workspace --all-targets --features pg-tests -- -D warnings` が通る。必須の環境変数なしで起動すると終了コード 2。komainu を起動した状態で起動し、`curl -i -X POST http://127.0.0.1:8090/mcp` が 401 と `resource_metadata` を返し、PRM が 200 を返す（F-4 は T3 で確かめる）
- 検証: 上のコマンドと `cargo tree -p komainu-bearer-introspection -e normal | grep rmcp`（何も出ない）

### T3. 結合確認のスクリプトと CI

- 依存: T1、T2
- 対象: `scripts/mcp-e2e/run.sh`、`scripts/mcp-e2e/client.mjs`、`scripts/mcp-e2e/package.json`、`scripts/mcp-e2e/package-lock.json`、`scripts/mcp-e2e/README.md`（短い使い方）、`.gitignore`（`scripts/mcp-e2e/node_modules`）、`.github/workflows/ci.yml`、`docs/security/mcp-authorization.md`（確かめた行の Notes）
- 内容: §4.2、§4.3、§4.4。新しい不足が見つかったら §5.2 の基準で Issue を作り、表に反映する。F-4（確認項目 7〜9）、F-5、F-6、N-2〜N-5、§4.1 のセッションの結び付け（確認項目 10）
- 完了条件: 手元で `docker run -d --rm --name komainu-mcp-e2e-pg -p 5432:5432 -e POSTGRES_USER=komainu -e POSTGRES_PASSWORD=komainu -e POSTGRES_DB=komainu postgres:17` を起動し、`until docker exec komainu-mcp-e2e-pg pg_isready -U komainu; do sleep 1; done` で待ってから、その DB に対して `KOMAINU_DATABASE__URL=postgres://komainu:komainu@localhost:5432/komainu scripts/mcp-e2e/run.sh` が終了コード 0 と `mcp-e2e: ok` を出す。2 回続けて走らせても通る。`client.mjs` の確認項目を一つ故意に壊すと 0 以外になり、そのあと `pgrep -f mcp_server` と `pgrep -f 'komainu.*serve'` が何も出さない（N-3。確かめたら戻す）
- 検証: 上のコマンド。CI のジョブと N-5 は PR 作成後の CI の実行で確かめる

### T4. 手引きとリンク

- 依存: T1、T3
- 対象: `docs/mcp.md`、`README.md`、`docs/getting-started.md`、`CHANGELOG.md`、`crates/bearer-introspection/README.md`、`docs/security/mcp-authorization.md`（`## Using it`）
- 内容: §5.4。F-7
- 完了条件: `docs/mcp.md` に §5.4 の 6 章がある。README（手引きとチェックリストの段落の両方）、getting-started、crate の README からリンクがある。手引きの設定例とコマンドが §4.2.1 と example に一致する
- 検証: 目視と、手引きに書いたコマンドのうち `run.sh` を実行して通ること

## 7. 未決事項

なし。
