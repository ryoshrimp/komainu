# FAPI 2.0 Security Profile の適合テスト 設計書

- 状態: 実装済み
- 最終更新: 2026-12-11
- 関連: [#40](https://github.com/ryoshrimp/komainu/issues/40)、[conformance の設計](../../conformance/README.md)、[FAPI モードの設計](../fapi2-mode/README.md)、チェックリスト [FAPI 2.0 Security Profile](../../../security/fapi2-security-profile.md)、[resource-server の設計](../../resource-server/README.md)、OpenID Foundation conformance suite `release-v5.3.5`（`fapi2-security-profile-final-test-plan`）

## 1. 概要

komainu-server を、OpenID Foundation の適合テストスイート（以下スイート）の FAPI 2.0 Security Profile の認可サーバー向けプラン `fapi2-security-profile-final-test-plan` に向けて走らせる環境を作る。スイートが FAPI クライアント役になり、komainu-server が認可サーバー、`komainu-resource-server` の新しい example がリソースサーバーになる。

既存の OpenID4VCI の環境（`conformance/vci/`）の枠（docker compose、`run.sh`、想定ファイル、ブラウザ操作）を流用し、共通の部品は `conformance/common/` に切り出す。`conformance/fapi2/` と、手動と週 1 回で走るワークフロー `Conformance (FAPI 2.0)` を作る。落ちたモジュールは komainu の不足として原因ごとに Issue にし、想定ファイルには入れない。

## 2. 要件

### 2.1 利用者と目的

komainu のメンテナー。FAPI 2.0 Security Profile への準拠（#40 の「OpenID Foundation の FAPI 2.0 適合テストに通す」）を、手元と GitHub Actions で確かめ、本体の不足を Issue として洗い出す。回帰を週 1 回の実行で拾う。

### 2.2 スコープ

- やること
  - `conformance/common/` への共通部品の切り出しと、`conformance/vci/` の参照の付け替え
  - `komainu-resource-server` の example `fapi_resource_server`（Introspection で検証し、DPoP を必須にするリソースサーバー）
  - `conformance/fapi2/`（compose、Caddy、komainu の設定、`run.sh`、テスト用 PKI、スイートの設定のひな形、想定ファイル、README）
  - `.github/workflows/conformance-fapi2.yml`（手動と週 1 回）
  - 実際に走らせ、落ちたモジュールを原因ごとに Issue にする
  - 文書: 英語の手順書 `docs/conformance/fapi2.md`、`docs/conformance/oid4vci.md` のパスの更新、`docs/design/conformance/` の更新、`docs/design/README.md` の領域の行、`CHANGELOG.md`
- やらないこと
  - 落ちたモジュールの原因になった komainu 本体（`crates/`）の修正。Issue にするだけ。ただし example `fapi_resource_server` は環境の一部なので、example の不備はこの PR で直す
  - 他のバリアント（`mtls`、`openid_connect`、`fapi_client_credentials_grant`、署名付きの要求・JARM の Message Signing プラン）。komainu は mTLS と OpenID Connect、JAR、JARM に対応していない
  - OpenID Foundation への認定の申請
  - 必須チェックへの追加、ブランチ保護の変更
  - vci の環境の振る舞いの変更（参照の付け替えだけ）

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 共通部品を 1 か所で持つ | `conformance/common/` に `versions.env`、`Dockerfile.runtime`、`lib/render.py`、`lib/jwk.py`、`lib/conditions.py` があり、`conformance/vci/` に同名のファイルがない。`conformance/vci/run.sh haip-sdjwt-wallet` が付け替えの前と同じ結果（終了コード 0）で終わる |
| F-2 | FAPI 2.0 のプランを 1 コマンドで走らせる | `conformance/fapi2/run.sh` が、スイート、Postgres、komainu、リソースサーバー、Caddy を立て、プラン `fapi2-security-profile-final-test-plan[openid=plain_oauth][client_auth_type=private_key_jwt][sender_constrain=dpop][fapi_profile=plain_fapi]` を走らせ、全モジュールの結果を `conformance/fapi2/.work/results/` に書き出す。終了コードは vci と同じ意味（0、1、2） |
| F-3 | リソースエンドポイント | `GET https://komainu.test/resource` が、有効な DPoP トークンと正しい DPoP Proof に 200 と JSON を返し、`Date` ヘッダーを付ける。取り消されたトークン、DPoP Proof のないもの、`Bearer` に格下げしたもの、`ath`・`htm`・`htu`・鍵の不一致、`jti` の再送に 401 を返す |
| F-4 | テスト用クライアント | `security_profile = "fapi2"`、`private_key_jwt`（ES256）のクライアントが 2 つあり、スイートの `client` と `client2` に対応する |
| F-5 | ブラウザ操作 | ログイン、同意、コールバックを自動で通す。共通の操作で通らないモジュールはモジュールごとの `override` で通す |
| F-6 | 想定ファイル | `conformance/fapi2/expected-failures.json` と `expected-skips.json` があり、komainu の意図どおりの振る舞いだけを載せる（komainu の不足が原因のものは載せない） |
| F-7 | ワークフロー | `Conformance (FAPI 2.0)` が `workflow_dispatch` と毎週の `schedule` で走り、komainu と example をビルドして `run.sh` を呼び、結果をアーティファクト `conformance-fapi2` として上げる（失敗しても上げる） |
| F-8 | 不足の Issue | 実行で `FAILED`・`WARNING`・想定外の `SKIPPED`・`INTERRUPTED` になったモジュールのうち、komainu（本体または `komainu-resource-server` のライブラリ）が原因のものが、原因ごとに 1 件の Issue になっている。各 Issue に該当モジュール、スイートの条件（`src`）、要件番号、`Refs #40` がある |
| F-9 | 文書 | `docs/conformance/fapi2.md` に走らせ方、結果の見方、既知の失敗（F-8 の Issue へのリンク）がある。`docs/design/conformance/` に FAPI 2.0 の環境の設計判断がある |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 走行時間 | CI のジョブが 90 分以内に終わる | ワークフローの実行時間 |
| N-2 | 秘密 | 鍵、クライアントシークレット、komainu の秘密は `conformance/fapi2/.work/` の外に出さず、git の管理外にする | `.gitignore`、`git status` |
| N-3 | 独立性 | ホストのポートを公開しない。`conformance/vci/` と `conformance/fapi2/` を同じホストで続けて走らせても干渉しない（compose のプロジェクト名、`.work` が別） | 両方を続けて走らせる |
| N-4 | CI の権限 | `contents: read` だけ | ワークフローの定義 |

### 2.5 前提と制約

- スイートは `conformance/common/versions.env` の `release-v5.3.5`（コミット `246b2c14b8562012b02d0ac462d667fe49e1a937`）。vci と同じ版を使う。
- バリアントは着手時に固定版のソースで確かめた。`fapi_profile=plain_fapi`、`client_auth_type=private_key_jwt`、`sender_constrain=dpop`、`openid=plain_oauth` を指定する。`fapi_request_method=unsigned` と `fapi_response_mode=plain_response` はプラン（`FAPI2SPFinalTestPlan`）が固定するので指定しない（指定すると、スイートが「プランが既に決めている」と断る）。`authorization_request_type` と `grant_management` も指定しない（スイートの既定値の `simple`・`disabled` になる。スイート自身の CI も指定していない）。指定なしで起動を断られたら、`[authorization_request_type=simple][grant_management=disabled]` を足し、F-2、§5.3、`docs/conformance/fapi2.md` のプラン文字列もそろえる（想定ファイルの `variant` は `*` にしておくので変えない）。
- komainu は mTLS、OpenID Connect、JAR、JARM に対応していない。そのためプランのうち署名や OIDC に関わるモジュールは、スイートがバリアントから除く。
- 必要なツールは vci と同じ（Docker と Compose、`python3`、`openssl`、`git`、`curl`、Rust のツールチェーン）。CI のランナーは `ubuntu-24.04`（glibc を `RUNTIME_IMAGE` の `ubuntu:24.04` に合わせる）。
- 英語で書く文書: README、`docs/`、CHANGELOG。設計書は日本語。

## 3. 全体構成

```mermaid
graph LR
  subgraph compose[docker compose: komainu-fapi2-conformance]
    suite[スイート<br/>server + nginx + mongo]
    runner[runner<br/>run-test-plan.py]
    caddy[caddy<br/>komainu.test]
    komainu[komainu serve]
    rs[resource<br/>fapi_resource_server]
    pg[(postgres)]
  end
  runner --> suite
  suite -->|HTTPS /resource| caddy
  suite -->|HTTPS それ以外| caddy
  caddy -->|/resource| rs
  caddy --> komainu
  rs -->|POST http://127.0.0.1:8080/introspect<br/>（komainu のネットワーク名前空間）| komainu
  komainu --> pg
```

| コンポーネント | 責務 | 配置 | 詳細 |
|---|---|---|---|
| 共通部品 | スイートの版の固定、実行用イメージ、スイートの設定の埋め込み、JWK の生成、ログの集計 | `conformance/common/` | §5.1 |
| リソースサーバーの example | スイートが叩く保護リソース。Introspection と DPoP で検証する | `crates/resource-server/examples/fapi_resource_server.rs` | §5.2 |
| FAPI 2.0 の環境 | compose、Caddy、komainu の設定、PKI、準備、プランの実行 | `conformance/fapi2/` | §5.3 |
| ワークフロー | 手動と週 1 回の実行、結果の保存 | `.github/workflows/conformance-fapi2.yml` | §5.4 |
| 文書 | 手順書と設計 | `docs/conformance/fapi2.md`、`docs/design/conformance/` | §5.5 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| リソースサーバー | `komainu-resource-server` の新しい example（`IntrospectionVerifier` と `DpopMode::Required`） | Introspection は毎回 komainu に問い合わせるので、認可コードの再利用による取り消しが次の要求で反映され、`attempt-reuse-authorization-code-after-one-second` を実際に試せる。DPoP の否定系はライブラリの DPoP 検証を試せる | `JwtVerifier`（取り消しが `exp` まで反映されず、そのモジュールが WARNING になる）。komainu 本体に検証用のエンドポイントを足す（本体の変更で範囲が広い）。別のホスト名（TLS の葉と名前が増える） |
| リソースサーバーの置き場所 | Caddy の `https://komainu.test` の `/resource*` を example に回す | TLS の葉、名前、スイートの trust store を vci と同じものにできる | 別ホスト名 `rs.komainu.test` |
| Introspection の宛先 | `resource` サービスを `network_mode: "service:komainu"` にし、`http://127.0.0.1:8080/introspect`（`IntrospectionEndpoint::Url`）に送る | `komainu-resource-server` は `https` かループバック宛ての `http` しか受けない（`check_server_url`）。ループバックなら example の HTTP クライアントにテスト用 CA を渡さずに済み、本体も変えない | `http://komainu:8080/introspect`（ループバックでないので `BuildError::InvalidUrl`）。`https://komainu.test/introspect` とテスト用 CA を実行用イメージの信頼ストアに入れる（reqwest の rustls のルートストアの扱いを確かめる手間が増える） |
| 共通部品 | `conformance/common/` に移し、vci と fapi2 の両方が参照する | スイートの版を 1 か所で固定できる。スクリプトの重複がない | fapi2 に複製する（版とスクリプトが二重になる）。fapi2 から `conformance/vci/` を直接参照する（fapi2 が vci に依存する） |
| ワークフローの起動 | 手動と週 1 回 | 回帰を定期的に拾う。komainu の不足が見つかれば赤くなる（実行の結果は不足なしで終了コード 0） | 手動だけ |

### 3.2 主要な流れ

`conformance/fapi2/run.sh` の流れ:

1. 前提のツールを確かめ、komainu（`cargo build --release -p komainu-server`）と example（§5.2 のビルドコマンド）が無ければビルドする
2. スイートのスクリプトを固定コミットで浅く取る（vci と同じ手順。取り先は `conformance/fapi2/.work/suite`）
3. テスト用 PKI を作る（TLS の CA と葉、スイートの trust store、クライアント鍵 2 つ。§5.3）
4. 秘密（データベースの URL、`KOMAINU_SIGNING__ENCRYPTION_KEY`、`KOMAINU_DPOP__NONCE_SECRET`）を `.work/komainu.env` に書き、空の `.work/resource.env` を作る（compose はプロジェクトを読むときに全サービスの `env_file` の存在を確かめるため。`--down` の分岐でも空の `komainu.env` と `resource.env` を作る）
5. Postgres とスイートを起動し、komainu の CLI で `migrate`、ユーザー `alice`・`bob`、FAPI クライアント 2 つ、リソースサーバー用の Introspection クライアントを作る。Introspection クライアントの `client_id` と `client_secret` を `.work/resource.env` に `RS_CLIENT_ID=...`、`RS_CLIENT_SECRET=...` の形で上書きする（パーミッション 600）
6. komainu、リソースサーバー、Caddy を起動し（段階名 `start komainu`）、`/.well-known/oauth-authorization-server` と、caddy コンテナから `http://komainu:8090/resource` が HTTP 401 を返すこと（判定は `run.sh` の `wait_resource`。`compose exec -T caddy wget -S -O /dev/null http://komainu:8090/resource 2>&1` の出力を先に変数に取り（`|| true`）、そのあと `grep -q ' 401 '` で見る。`pipefail` の下でパイプの `grep -q` が早く閉じて SIGPIPE でパイプラインが失敗するのを避けるため。busybox の wget は 401 で 0 以外を返すので、vci の `wait_http` は流用しない。リソースサーバーの待ち受け。120 回 × 2 秒で諦めて段階 `start komainu` の失敗として 2 で終わる）と、スイートの `/api/runner/available` を待つ
7. ひな形 `plans/fapi2.json` を埋め、runner コンテナで `run-test-plan.py` を呼ぶ
8. 結果を `.work/results/` に書き出し、終了コードを決め、compose のログを保存して片付ける

スイートの 1 モジュールの中の流れ（ハッピーフロー）:

```mermaid
sequenceDiagram
  participant S as スイート
  participant B as スイートのブラウザ
  participant K as komainu
  participant R as resource
  S->>K: POST /par（private_key_jwt、DPoP Proof、PKCE）
  K-->>S: request_uri
  S->>B: /authorize?request_uri=...
  B->>K: ログイン（alice）、同意
  K-->>B: コールバックへリダイレクト（code、iss）
  S->>K: POST /token（private_key_jwt、DPoP Proof）
  K-->>S: DPoP トークン（opaque）
  S->>R: GET /resource（Authorization: DPoP、DPoP Proof、ath）
  R->>K: POST /introspect（client_secret_basic）
  K-->>R: active、cnf.jkt、aud
  R-->>S: 200 JSON
```

## 4. コンポーネント間の契約

### 4.1 スイートの設定（`plans/fapi2.json` のひな形を埋めたもの）

`run-test-plan.py` に渡す JSON。キーはスイートの `@ConfigurationFields` と `@VariantConfigurationFields` が求めるもの。

```json
{
  "alias": "komainu-fapi2",
  "description": "komainu FAPI 2.0 Security Profile (private_key_jwt, DPoP, plain OAuth)",
  "server": { "discoveryUrl": "https://komainu.test/.well-known/oauth-authorization-server" },
  "client": {
    "client_id": "komainu-fapi2-1",
    "scope": "fapi",
    "jwks": { "keys": [ <client1 の秘密鍵の JWK（ES256、kid: komainu-fapi2-client-1）> ] },
    "dpop_signing_alg": "ES256"
  },
  "client2": {
    "client_id": "komainu-fapi2-2",
    "scope": "fapi",
    "jwks": { "keys": [ <client2 の秘密鍵の JWK（ES256、kid: komainu-fapi2-client-2）> ] },
    "dpop_signing_alg": "ES256"
  },
  "resource": {
    "resourceUrl": "https://komainu.test/resource",
    "resourceMethod": "GET"
  },
  "browser": [ <§5.3 のブラウザ操作> ],
  "options": { "browsercontrol_css_enable": false },
  "override": { <モジュール名: { "browser": [...] }> }
}
```

- `resourceMediaType` と `resourceRequestBody` は書かない（GET のため）。
- `server.discoveryUrl` は RFC 8414 のメタデータ。plain_oauth なので OpenID Provider のメタデータは使わない。スイートが `/.well-known/openid-configuration` を求めて落ちたら、本体の不足ではなく環境の問題として扱い、この値を見直す（§5.3「ディスカバリ」）。

### 4.2 komainu に登録するクライアント

| client_id | 用途 | CLI の指定 |
|---|---|---|
| `komainu-fapi2-1`、`komainu-fapi2-2` | スイートの `client`、`client2` | `--name "fapi2 conformance client N" --type confidential --client-id komainu-fapi2-N --security-profile fapi2 --auth-method private_key_jwt --jwks-file <公開鍵だけの JWK Set> --grant-type authorization_code --grant-type refresh_token --redirect-uri https://localhost.emobix.co.uk:8443/test/a/komainu-fapi2/callback --redirect-uri "https://localhost.emobix.co.uk:8443/test/a/komainu-fapi2/callback?dummy1=lorem&dummy2=ipsum" --access-token-audience https://komainu.test/resource --scope fapi` |
| 自動の UUID | リソースサーバーの Introspection | `--name "fapi2 conformance resource server" --type confidential --grant-type client_credentials --introspection-allowed --introspection-resource https://komainu.test/resource --output json` |

- `--security-profile fapi2` が DPoP 束縛、PAR の必須、ES256 を既定で付ける（→ [FAPI モードの設計](../fapi2-mode/README.md)）。明示はしない。
- `--skip-consent` は付けない（同意の拒否のモジュールのため。vci と同じ）。
- `--jwks-file` に渡す JWK Set は、`common/lib/jwk.py` の出力から `d` を除いた公開鍵だけのもの（§5.1）。`kcli` は komainu のコンテナで動くので、パスはコンテナ内の `/pki/suite/client{1,2}.public.jwks` を渡す。

### 4.3 リソースサーバーの HTTP 契約

| 要求 | 応答 |
|---|---|
| `GET /resource`、`Authorization: DPoP <token>`、正しい `DPoP` ヘッダー（`htm=GET`、`htu=https://komainu.test/resource`、`ath`）、トークンが active で `aud` に `https://komainu.test/resource` を含み、`cnf.jkt` が Proof の鍵と一致 | `200`、`Content-Type: application/json`、本文 `{"client_id": "<client_id>", "sub": "<sub または null>", "scope": "<空白区切り>"}`、`Date` ヘッダー、`x-fapi-interaction-id`（要求にあればその値、なければ新しい UUID v4） |
| トークンなし、`Bearer` スキーム、Proof なし・不正、トークンが inactive・取り消し済み・audience 違い | `komainu-resource-server` の `BearerLayer` が返すもの（`401`、`WWW-Authenticate: DPoP ...`、必要なら `use_dpop_nonce` と `DPoP-Nonce`。ただし example は RS の nonce を使わない） |
| `/resource` 以外のパス | `404` |
| Introspection が失敗（komainu に届かないなど） | `BearerLayer` の既定（`500` などのサーバーエラー）。スイートの結果に失敗として出る |

- `scope` の要求はしない（`fapi` を確かめない）。スイートはスコープ不足の否定系を試さないため。

### 4.4 Caddy

`https://komainu.test` で、`/resource*` を `komainu:8090`（`resource` サービスは komainu のネットワーク名前空間で待ち受けるので、宛先のホスト名は `komainu`）に、それ以外を `komainu:8080` に転送する。TLS の葉は `/pki/tls/komainu.test.crt`。HTTP のサイト（CRL の配布）は持たない。

## 5. コンポーネント詳細

### 5.1 共通部品（`conformance/common/`）

- 配置と中身
  - `conformance/common/versions.env`: vci の `versions.env` をそのまま移す（`SUITE_IMAGE_TAG`、`SUITE_COMMIT`、`MONGO_IMAGE`、`POSTGRES_IMAGE`、`CADDY_IMAGE`）
  - `conformance/common/Dockerfile.runtime`: vci のものを移す。コメントの `lib/deliver_offers.py` の言及は「環境ごとの補助スクリプト」に一般化する
  - `conformance/common/lib/render.py`、`jwk.py`、`conditions.py`: vci のものを移す。振る舞いは変えない
- `jwk.py` に、公開鍵だけを出す指定を足す: 環境変数 `JWK_PUBLIC=1` のとき `d` を出さない。それ以外の出力は今と同じ。
- vci 側の付け替え
  - `conformance/vci/run.sh`: `. "$HERE/../common/versions.env"`（直前の `# shellcheck source=` も `../common/versions.env` に）、`python3 -I "$HERE/../common/lib/render.py" ...`
  - `conformance/vci/lib/pki.sh`: `jwk.py` を `$LIB_DIR/../../common/lib/jwk.py` から呼ぶ（`COMMON_LIB` のような変数を定義してもよい）
  - `conformance/vci/compose.yml`: `komainu` の `build.context` を `../common`（`dockerfile: Dockerfile.runtime`）にし、2 行目のコメントの `versions.env` を `../common/versions.env` にする
  - `conformance/vci/README.md`、`docs/conformance/oid4vci.md`、`docs/design/conformance/README.md` のパスの言及を直す
  - `.github/workflows/conformance-vci.yml` は `run.sh` を呼ぶだけなので変えない
- `conditions.py` の使い方は手順書のパスを直すだけ。
- 受け入れ条件: F-1。`conformance/vci/` に `versions.env`、`Dockerfile.runtime`、`lib/render.py`、`lib/jwk.py`、`lib/conditions.py` がない。`JWK_PUBLIC=1 python3 -I conformance/common/lib/jwk.py KEY kid` の出力に `d` がなく、指定なしの出力は付け替え前と同じ。

### 5.2 リソースサーバーの example（`fapi_resource_server`）

- 責務: Introspection と DPoP（必須）で検証した保護リソース `GET /resource` を 1 つ出す。FAPI 2.0 のリソースサーバーの使い方の見本も兼ねる。認可の判断（scope）はしない。
- 配置: `crates/resource-server/examples/fapi_resource_server.rs`。`crates/resource-server/Cargo.toml` に次を足す。

  ```toml
  [[example]]
  name = "fapi_resource_server"
  required-features = ["introspection", "dpop"]
  ```

  依存は既存の dev-dependencies（`tokio`、`axum`、`url`）に、ワークスペースの `uuid`（features `v4`）を dev-dependency として足す。スイートの `CheckForFAPIInteractionIdInResourceResponse` は値を `UUID.fromString` で検査し、不正なら FAILURE にするので、作る値は UUID v4 にする。

- ビルド: `cargo build --release -p komainu-resource-server --features introspection,dpop --example fapi_resource_server`。成果物は `target/release/examples/fapi_resource_server`。

- 設定（環境変数）

  | 変数 | 必須 | 既定値 | 意味 |
  |---|---|---|---|
  | `RS_CLIENT_ID` | はい | | Introspection クライアントの `client_id` |
  | `RS_CLIENT_SECRET` | はい | | その `client_secret`（`client_secret_basic`） |
  | `RS_INTROSPECTION_URL` | いいえ | `http://127.0.0.1:8080/introspect` | `IntrospectionEndpoint::Url` に渡す |
  | `RS_RESOURCE` | いいえ | `http://127.0.0.1:8090/resource` | `BearerConfig::new` の Resource URI。Introspection クライアントの `--introspection-resource` と同じにする |
  | `RS_ORIGIN` | いいえ | `RS_RESOURCE` の origin | `DpopConfig::new` の origin（クライアントから見える origin） |
  | `RS_LISTEN` | いいえ | `127.0.0.1:8090` | 待ち受けのアドレス |

  compose では `RS_INTROSPECTION_URL=http://127.0.0.1:8080/introspect`（`network_mode: "service:komainu"` のため komainu と同じループバックを共有する）、`RS_RESOURCE=https://komainu.test/resource`、`RS_LISTEN=0.0.0.0:8090`。

- 振る舞い
  - `IntrospectionVerifier::builder(IntrospectionEndpoint::Url(..), ClientCredentials::new(id, secret)).build()`。起動時に `warm_up` は呼ばない（`Url` では取得するものがない）。
  - `BearerConfig::new(RS_RESOURCE)?.with_dpop(DpopConfig::new(DpopMode::Required, origin, Arc::new(InMemoryDpopReplayCache::default()))?)`。`iat` の許容幅は既定（60 秒）。RS の nonce は使わない（`with_nonces` を呼ばない）。
  - ルートは `GET /resource` だけで、`route_layer(BearerLayer::new(config, Arc::new(verifier)))`。ハンドラーは `Authenticated` から §4.3 の JSON を作り、`x-fapi-interaction-id` を付ける。
  - `Date` ヘッダーは axum（hyper）の既定で付く。付かなければ example で付ける。
  - 起動時に `eprintln!` で待ち受けアドレスと Resource URI を出す。秘密は出さない。
- エラー

  | 状況 | 返すもの | 呼び出し側の扱い |
  |---|---|---|
  | `RS_CLIENT_ID` か `RS_CLIENT_SECRET` がない、`RS_RESOURCE`・`RS_ORIGIN`・`RS_LISTEN` が不正、`BearerConfig`・`DpopConfig`・検証器の構築に失敗 | 標準エラーに `error: <理由>`、終了コード 2 | `run.sh` の「start komainu」段階で compose の起動が失敗し、`run.sh` が 2 で終わる |
  | ポートの使用中など、起動後の失敗 | 標準エラーに `error: <理由>`、終了コード 1 | 同上 |

- 受け入れ条件
  - 必須の環境変数が無いと終了コード 2 で終わる
  - モジュールの冒頭のドキュメントコメント（英語）に、komainu の準備（2 種類のクライアントの CLI）、実行コマンド、環境変数の表、終了コード、`conformance/fapi2/run.sh` から使われることが書いてある（既存の MCP の example と同じ形）
  - F-3 は §6 の T4 の実行（モジュール `fapi2-security-profile-final-happy-flow`、`fapi2-security-profile-final-dpop-negative-tests`、`fapi2-security-profile-final-attempt-reuse-authorization-code-after-one-second`）で確かめる。そこで example の不備が原因の失敗が出たら example を直す。`komainu-resource-server` のライブラリが原因なら Issue にする

### 5.3 FAPI 2.0 の環境（`conformance/fapi2/`）

- ファイル

  | ファイル | 中身 |
  |---|---|
  | `run.sh` | 入口。§3.2 の流れ |
  | `compose.yml` | vci の構成から `deliver` 関係を除き、サービス `resource` を足したもの。プロジェクト名 `komainu-fapi2-conformance`、実行用イメージ名 `komainu-fapi2-conformance-runtime` |
  | `Caddyfile` | §4.4 |
  | `komainu.toml` | 下の「komainu の設定」 |
  | `lib/pki.sh` | TLS の CA と葉、クライアント鍵（下の「PKI」） |
  | `plans/fapi2.json` | スイートの設定のひな形（§4.1）。`@client1_jwk@`、`@client2_jwk@` を埋める |
  | `expected-failures.json`、`expected-skips.json` | 想定ファイル。最初は `[]`。§5.3「想定ファイル」 |
  | `README.md` | 英語の短い説明（vci の README と同じ形） |
  
- `run.sh` の外から見える契約（vci と同じ形）

  ```
  conformance/fapi2/run.sh [--keep|--down]
    引数なし: プランを走らせる（プランは 1 つだけなので名前は取らない）
    --keep: コンテナを残す / --down: 前回の実行のコンテナとボリュームを消す
  環境変数:
    KOMAINU_BIN    komainu（既定 target/release/komainu。無ければビルド）
    RS_BIN         リソースサーバー（既定 target/release/examples/fapi_resource_server。無ければビルド）
    RUNTIME_IMAGE  既定 ubuntu:24.04
    EXPECTED_FAILURES / EXPECTED_SKIPS  既定は conformance/fapi2/ の想定ファイル。空文字を指定するとそのファイルを渡さない（vci と同じ）
  終了コード: 0 想定外なし、1 run-test-plan.py が想定外を報告、2 環境の失敗（段階名を標準エラーに出す）
  ```

  `run-test-plan.py` の呼び出しは `--no-parallel --verbose --export-dir /results/fapi2` と想定ファイルの指定で、プランの指定は `fapi2-security-profile-final-test-plan[openid=plain_oauth][client_auth_type=private_key_jwt][sender_constrain=dpop][fapi_profile=plain_fapi]`。ログは `.work/results/fapi2.log`、compose のログは `.work/results/compose.log`。

- compose の `resource` サービス: イメージは実行用イメージ、`command: ["fapi_resource_server"]`、`${RS_BIN}` を `/usr/local/bin/fapi_resource_server` に読み取り専用でマウント、`env_file: ${WORK_DIR}/resource.env`、`network_mode: "service:komainu"`（`networks` と別名は持てない）、環境変数は §5.2 の compose の値、`depends_on: [komainu]`。Caddy は `depends_on: [komainu, resource]`。`runner` の `CONFORMANCE_MAX_CONSECUTIVE_FAILURES` は vci と同じ 1000。`runner` のボリュームは `${KOMAINU_BIN}`（読み取り専用）、`./komainu.toml`（読み取り専用）、`${WORK_DIR}/suite:/suite:ro`、`${WORK_DIR}/pki:/pki:ro`、`${WORK_DIR}/plans:/plans:ro`、`${WORK_DIR}/results:/results` で、vci の `./lib:/lib-vci:ro` は持たない。

- komainu の設定（`komainu.toml`）
  - `[server]` `listen = "0.0.0.0:8080"`、`public_base_url = "https://komainu.test"`。`[ops]` `listen = "0.0.0.0:9090"`
  - `[session]` `ttl_secs = 3600`
  - `[oauth]` `require_state = false`（スイートの「state なしで成功」のモジュールのため。vci と同じ）。PAR の必須はクライアントの `security_profile` が付けるので、サーバー全体には付けない
  - `[signing]` `algorithms = ["ES256"]`
  - `[dpop]`（`nonce_secret` は環境変数から。AS の DPoP-Nonce を有効にする）
  - `[[scopes]]` `name = "fapi"`、`description = "FAPI 2.0 conformance resource"`（`description` は必須）
  - `[cleanup]` `enabled = false`、`[log]` `format = "json"`、`filter = "info"`
  - Credential Issuer と Wallet Attestation の節は持たない

- PKI（`lib/pki.sh`）: `pki_init` だけを持つ。版番号 `PKI_VERSION=1` と `.work/pki/.done` で作り直しを判断する（vci と同じ方式）。
  - TLS の CA と `komainu.test` の葉（vci の `_ca` と同じ拡張。CRL 配布点は vci と同じく `http://example.com/komainu-conformance.crl` のまま）
  - スイートの trust store（`tls/truststore.jks`。vci の `run.sh` と同じ方法）
  - クライアント鍵 2 つ（P-256）: `suite/client{1,2}.jwk`（秘密鍵込み。スイートに渡す）と `suite/client{1,2}.public.jwks`（`{"keys":[<JWK_PUBLIC=1 の出力>]}`。komainu に渡す）。`kid` は `komainu-fapi2-client-1`、`komainu-fapi2-client-2`
  - TLS の CA の作り方を vci と共有するかは実装者に任せる（`common/lib/` に移してもよいが、vci の `pki.sh` の版番号を変えないこと）

- ブラウザ操作（`plans/fapi2.json` の `browser` と `override`）
  - 共通: vci の `plans/haip.json` と同じ 3 タスク（`Sign in` を `alice`、`Allow`、`Verify Complete`）。コールバックの `match` は `https://*/test/a/komainu-fapi2/callback*`
  - `override`: vci の 5 モジュール（`fapi2-security-profile-final-user-rejects-authentication`、`fapi2-security-profile-final-par-attempt-reuse-request_uri`、`fapi2-security-profile-final-par-attempt-to-use-expired-request_uri`、`fapi2-security-profile-final-par-attempt-to-use-request_uri-for-different-client`、`fapi2-security-profile-final-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds`。キーは正式名）を同じ操作で持つ
  - 実行して、共通の操作で通らないモジュールが他にもあれば、原因がブラウザ操作の設定（エラーページの取り込みなど）である場合に限り `override` を足す。komainu の振る舞いが原因なら足さずに Issue にする

- ディスカバリ: plain_oauth のプランは RFC 8414 のメタデータを使う（スイートの `GetOauthDynamicServerConfiguration`）。結果は `fapi2-security-profile-final-discovery-end-point-verification` で確かめる。スイートが必須とするメンバーが komainu のメタデータに無くて落ちた場合は、本体の不足として Issue にする。

- 想定ファイル: vci と同じ基準（→ [conformance の設計 §4.4](../../conformance/README.md#44-想定する失敗とスキップ)）。入れてよいのは komainu の意図どおりの振る舞いで起きる失敗・警告・スキップだけで、各項目の `comment` に理由（仕様の任意事項、komainu の設計判断の文書へのリンク）を書く。komainu の不足が原因のものは入れずに Issue にする。そのため、Issue が片付くまで `run.sh` は 1 で終わり、ワークフローは赤い。実装の結果、想定ファイルには komainu の意図どおりのスキップ 2 件（`ensure-holder-of-key-required-at-non-alias-token-endpoint`、`ensure-signed-client-assertion-with-RS256-fails`）を入れた。失敗と警告はなく、`expected-failures.json` は `[]` のままで、Issue は作っていない（F-8 は該当なし）。

- 受け入れ条件
  - `conformance/fapi2/run.sh` が 0 か 1 で終わり、`.work/results/fapi2/` にプランの全モジュールのエクスポートがある（2 で終わらない）
  - `fapi2-security-profile-final-happy-flow` が `PASSED`、または komainu の不足として Issue に対応する `FAILED`・`WARNING`（T4 で確かめる）
  - 1 で終わる場合、`fapi2.log` の想定外の項目がすべて F-8 の Issue に対応している
  - `--down` で compose のコンテナとボリュームが消える
  - `conformance/vci/run.sh` と同時に `docker compose ls` に並んでも名前が衝突しない

### 5.4 ワークフロー（`.github/workflows/conformance-fapi2.yml`）

- `name: Conformance (FAPI 2.0)`
- `on`: `workflow_dispatch`（入力なし）と `schedule`（`cron: "0 4 * * 1"`。vci の 03:00 と 1 時間ずらす）。プルリクエストでは走らない
- `permissions: contents: read`、`env: CARGO_TERM_COLOR: always`
- ジョブ `conformance` 1 つ（matrix なし）: `runs-on: ubuntu-24.04`、`timeout-minutes: 90`
  1. `actions/checkout@v4`
  2. `dtolnay/rust-toolchain@master`（`toolchain: "1.100"`。vci と同じ）
  3. `Swatinem/rust-cache@v2`
  4. `cargo build --release -p komainu-server`
  5. `cargo build --release -p komainu-resource-server --features introspection,dpop --example fapi_resource_server`
  6. `conformance/fapi2/run.sh`
  7. `actions/upload-artifact@v4`（`if: always()`、`name: conformance-fapi2`、`path: conformance/fapi2/.work/results`、`if-no-files-found: ignore`）
- 必須チェックには入れない
- 受け入れ条件: F-7。`actionlint` があればそれで、なければ YAML として読めることを確かめ、上の各項目がワークフローにあることを目で確かめる。PR のマージ前に `workflow_dispatch` は使えない（既定ブランチにないワークフローは手動で起動できない）ので、実際の CI の実行はマージ後にメンテナーが行う

### 5.5 文書

- `docs/conformance/fapi2.md`（英語、新規）: `oid4vci.md` の章立てに合わせ、What can be tested、Run it locally、CI、Known failures とする（公開スイートは範囲外なので Run it against the public suite は持たず、その旨を What can be tested に一行書く）。バリアント、前提ツール、`run.sh` の使い方と環境変数、終了コード、リソースサーバー、テスト用クライアント、結果の見方（`conditions.py` のパスは `conformance/common/lib/`）、既知の失敗の表（F-8 の Issue 番号とモジュール）。
- `docs/conformance/oid4vci.md`: 共通部品のパスの更新（`versions.env`、`conditions.py` などの言及）。スイートの版を固定している場所の言及を `conformance/common/versions.env` に直し、「FAPI 2.0 の環境（`fapi2.md`）も同じ版を使う」と一文足す。新しい節は作らない
- `conformance/fapi2/README.md`（英語）: vci の README と同じ 4 行の形
- `docs/design/conformance/README.md`（日本語）: 冒頭の概要・やっていること・構成を 2 つの環境（vci、fapi2）と共通部品に広げる。FAPI 2.0 の環境の決定（バリアント、リソースサーバー、Introspection を選んだ理由、クライアント、想定ファイルの扱い、ワークフロー）は新しいファイル `docs/design/conformance/fapi2.md` に書き、README からリンクする。設計判断の記録（§5）に「共通部品を `conformance/common/` に切り出す」「リソースサーバーは Introspection の example」を足す。§6 の表に F-8 の Issue を足す
- `docs/design/README.md`: 領域の `conformance/` の行に FAPI 2.0 のプランを足す。`resource-server/` の行の example に `fapi_resource_server` を足す
- `docs/design/resource-server/README.md`: example の一覧（§4.9 の付近と、example を並べている箇所）に `fapi_resource_server`（FAPI 2.0 の適合テストのリソースサーバー、Introspection と DPoP 必須）を足し、詳細は `docs/design/conformance/fapi2.md` にリンクする
- `CHANGELOG.md` の `[Unreleased]`（英語）: `Added` に `conformance/fapi2/`、ワークフロー、example `fapi_resource_server`。`Changed` に `conformance/vci/` の共通部品の移動
- この設計書（`docs/design/changes/fapi2-conformance/`）は、マイルストーンの区切りで領域の文書に統合する（このリポジトリの運用。この PR では消さない）

## 6. タスク計画

```mermaid
graph LR
  T1 --> T3
  T2 --> T3
  T3 --> T4
  T4 --> T5
  T4 --> T6
```

### T1. 共通部品を `conformance/common/` に切り出す

- 依存: なし
- 対象: `conformance/common/{versions.env,Dockerfile.runtime,lib/render.py,lib/jwk.py,lib/conditions.py}`（`git mv`）、`conformance/vci/{run.sh,compose.yml,lib/pki.sh,README.md}`、`docs/conformance/oid4vci.md`、`docs/design/conformance/README.md`（パスの言及だけ）
- 内容: §5.1。`jwk.py` に `JWK_PUBLIC=1` を足す。F-1
- 完了条件: `conformance/vci/run.sh haip-sdjwt-wallet` が 0 で終わる。`conformance/vci/` に移したファイルが残っていない。`git grep -n -e vci/versions.env -e vci/lib/render.py -e vci/lib/jwk.py -e vci/lib/conditions.py -e vci/Dockerfile.runtime -- . ':!docs/design/changes' ':!docs/design/README.md' ':!CHANGELOG.md'` が何も返さない（`docs/design/README.md` のロードマップの「済」の行と CHANGELOG の過去の版は履歴なので書き換えない）
- 検証: `bash -n conformance/vci/run.sh conformance/vci/lib/pki.sh`、（あれば）`shellcheck`、`conformance/vci/run.sh haip-sdjwt-wallet`、`JWK_PUBLIC=1` と指定なしの `jwk.py` の出力の比較

### T2. リソースサーバーの example `fapi_resource_server`

- 依存: なし
- 対象: `crates/resource-server/examples/fapi_resource_server.rs`、`crates/resource-server/Cargo.toml`
- 内容: §5.2。F-3（の実装部分）
- 完了条件: ビルドでき、必須の環境変数なしで終了コード 2。clippy と fmt が通る
- 検証: `cargo build -p komainu-resource-server --features introspection,dpop --example fapi_resource_server`、`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo clippy -p komainu-resource-server --all-targets --all-features -- -D warnings`（example が飛ばされずに lint されることを確かめる）、`target/debug/examples/fapi_resource_server; echo $?`（2）

### T3. `conformance/fapi2/` の環境

- 依存: T1、T2
- 対象: `conformance/fapi2/` の §5.3 のファイル一式、ルートの `.gitignore`（`/conformance/fapi2/.work/` を足す。vci の行と同じ形）
- 内容: §4、§5.3。F-2、F-4、F-5、F-6
- 完了条件: `conformance/fapi2/run.sh` が 2 で終わらず、全モジュールのエクスポートが出る（個々のモジュールの結果は問わない。仕分けは T4）
- 検証: `bash -n`、（あれば）`shellcheck`、`conformance/fapi2/run.sh`、`.work/results/fapi2.log` の確認

### T4. 実行結果の仕分けと Issue

- 依存: T3
- 対象: GitHub の Issue。環境が原因の失敗を直すときは `conformance/fapi2/` と example
- 内容: `run.sh` の結果の `FAILED`、`WARNING`、想定外の `SKIPPED`、`INTERRUPTED`（F-8 と同じ対象）を `common/lib/conditions.py` とログで原因ごとに分ける。(a) テスト環境（設定、ブラウザ操作、example）が原因なら直して再実行する。(b) komainu の意図どおりの振る舞いなら、根拠を `comment` に書いて想定ファイルに入れる。(c) komainu 本体か `komainu-resource-server` のライブラリの不足なら、原因ごとに Issue を作る（タイトルは日本語、本文に該当モジュール、スイートの条件、要件番号、再現の手順 `conformance/fapi2/run.sh`、`Refs #40`。ラベルは #40 と同じ `enhancement`）。F-8
- 完了条件: 想定外の結果がすべて (a) で解消済み、(b) で想定ファイルに入った、(c) の Issue に対応した、のどれかになっている。`fapi2-security-profile-final-happy-flow` は `PASSED`、または (c) の Issue に対応する結果である。Issue 番号とモジュールの対応表がある（T6 で手順書に書く）
- 検証: 最後の `conformance/fapi2/run.sh` のログと Issue の一覧の突き合わせ

### T5. ワークフロー

- 依存: T4（run.sh の引数と成果物の場所が決まっていること）
- 対象: `.github/workflows/conformance-fapi2.yml`
- 内容: §5.4。F-7
- 完了条件: §5.4 の受け入れ条件
- 検証: （あれば）`actionlint .github/workflows/conformance-fapi2.yml`、`python3 -c 'import yaml,sys; yaml.safe_load(open(sys.argv[1]))'`（PyYAML があれば）

### T6. 文書

- 依存: T4
- 対象: §5.5 のファイル
- 内容: §5.5。F-9
- 完了条件: 手順書に既知の失敗の表（T4 の Issue）がある。設計の文書が 2 つの環境を扱っている。リンクが切れていない
- 検証: 文書の相対リンクの存在確認（`grep -o '](\.\.[^)]*)'` で拾ってファイルの有無を確かめる）。`site/` は `docs/conformance/` を取り込まないが、`docs/` を変えるので `cd site && npm ci && npm run build && npm run check:links`

## 7. 未決事項

なし。
