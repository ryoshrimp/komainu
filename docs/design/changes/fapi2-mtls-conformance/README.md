# FAPI 2.0 の適合テストの mTLS のバリアント 設計書

- 状態: レビュー済み
- 最終更新: 2026-12-20
- 関連: [#40](https://github.com/ryoshrimp/komainu/issues/40)、[FAPI 2.0 の適合テストの設計](../../conformance/fapi2.md)、[mTLS クライアント認証](../mtls/README.md)、[証明書に結び付いたアクセストークン](../mtls-bound-tokens/README.md)、[FAPI 2.0 Message Signing の適合テスト](../fapi2-message-signing/README.md)、[RFC 8705](https://www.rfc-editor.org/rfc/rfc8705)、[RFC 9440](https://www.rfc-editor.org/rfc/rfc9440)

## 1. 概要

komainu は mTLS クライアント認証と、証明書に結び付いたアクセストークン（RFC 8705）に対応したが、FAPI 2.0 の適合テストは `private_key_jwt` と DPoP の組み合わせでしか走らせていない。`conformance/fapi2/` の Caddy とテスト用 PKI がクライアント証明書を扱えるようにし、Security Profile のプランを mTLS を使う 3 つの組み合わせでも走らせる。komainu 本体（`crates/` のライブラリとサーバー）は変えない。変えるのは example `fapi_resource_server` だけである。

## 2. 要件

### 2.1 利用者と目的

- komainu のメンテナー: mTLS の回帰を、週 1 回の適合テストで拾う。
- FAPI 2.0 への準拠を調べる運用者: mTLS の構成も適合テストを通ることと、その構成（プロキシの設定を含む）を手順書で読む。

### 2.2 スコープ

- やること
  - Caddy、テスト用 PKI、`komainu.toml`、compose、`run.sh`、スイートの設定のひな形、想定スキップの変更
  - example `fapi_resource_server` の、証明書に結び付いたトークンへの対応
  - ワークフロー `Conformance (FAPI 2.0)` の matrix への 3 ジョブの追加
  - 手順書、設計、準拠表、CHANGELOG の更新
  - 落ちたモジュールのうち、komainu の不足が原因のものの Issue 化
- やらないこと
  - komainu 本体の修正。不足が見つかったら Issue にするだけ
  - Message Signing のプランの mTLS のバリアント。JAR と JARM の検査は送信者制約とクライアント認証の方式によらず、Security Profile の 3 つと重なる
  - 1 つの組み合わせを `tls_client_auth` と `self_signed_tls_client_auth` の両方で走らせること（§3.1）
  - 中間 CA と `Client-Cert-Chain`。Caddy が渡すのは葉だけで、葉は信頼アンカーが直接発行する
  - `openid_connect`、`authorization_request_type=rar`、`grant_management=enabled`、OpenID Foundation への認定の申請、必須チェックへの追加

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | プランの選択 | `run.sh` に §4.1 の 5 つの名前と `all` を渡せる。引数なしは `all` と同じで 5 つとも走る。書いた順によらず §4.1 の順に 1 回ずつ走る。知らない引数は使い方を標準エラーに出して 2 で終わる |
| F-2 | mTLS のプラン | 3 つの新しいプランが §4.1 のバリアントで走り、`FAILED` と `WARNING` が 0 になる（komainu の不足が見つかった場合を除く） |
| F-3 | 既存のプランを変えない | `security-profile` は 47 モジュール（`PASSED` 42、`REVIEW` 3、`SKIPPED` 2）、`message-signing` は 61 モジュール（`PASSED` 55、`REVIEW` 3、`SKIPPED` 3）のまま |
| F-4 | 別名ではない token エンドポイントの検査 | `fapi2-security-profile-final-ensure-holder-of-key-required-at-non-alias-token-endpoint` が、新しい 3 つのプランで `PASSED` になる。既存の 2 つでは想定スキップのまま |
| F-5 | 想定ファイル | `run.sh all` が終了コード 0 で終わる（F-2 の例外を除く） |
| F-6 | 外から来た `Client-Cert` を使わない | `https://komainu.test` と `https://mtls.komainu.test` のどちらでも、証明書を提示せずに、本物の証明書（`suite/tls1.crt` の DER）を `Client-Cert` に入れた §5.5 の要求が `401 invalid_client` になる。対照として、`mtls.komainu.test` に `tls1` を実際に提示した同じ要求は `invalid_client` 以外のエラーになる |
| F-7 | example の互換性 | `RS_TRUSTED_PROXIES` がなければ、example は今までどおり DPoP を必須にする。Introspection の宛先を閉じたポートにして起動し、`Authorization: Bearer x` で `/resource` を呼ぶと、未設定なら問い合わせずに `401`、設定ありなら問い合わせに失敗して `500` になる |
| F-8 | ワークフロー | `Conformance (FAPI 2.0)` が 5 つのプランを別々のジョブで走らせ、結果をプランごとのアーティファクトにする |
| F-9 | 不足の Issue | `FAILED`、`WARNING`、`INTERRUPTED`、想定外の `SKIPPED` のうち、komainu が原因のものが、原因ごとに 1 件の Issue（本文に `Refs #40`）になっている。該当がなければ作らない |
| F-10 | 文書 | 「mTLS のバリアントを走らせていない」という記述と、2 プランだけを前提にした記述（プランとクライアントの数、リソースサーバーが DPoP 必須、など）が `docs/conformance/`、`docs/design/conformance/`、`docs/security/` に残らない |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 走行時間 | CI の各ジョブが 90 分以内 | 予備実行では 1 プランが 150〜155 秒、5 つのプランの部分だけで約 13 分（準備を含む `run.sh all` の全体は約 14 分）。CI の既存の 1 ジョブはビルド込みで 6 分 49 秒 |
| N-2 | 秘密 | 鍵と秘密は `conformance/fapi2/.work/` の中だけに作り、CI がアーティファクトにするのは `.work/results` だけ（今と同じ） | `git check-ignore conformance/fapi2/.work/` |
| N-3 | CI の権限 | `contents: read` だけ | ワークフローの定義 |

### 2.5 前提と制約

- スイートは `conformance/common/versions.env` の `release-v5.3.5`（コミット `246b2c14b8562012b02d0ac462d667fe49e1a937`）。次のことをこのコミットのソースで確かめた。
  - バリアントは `client_auth_type`（`ClientAuthType`、値 `mtls`）と `sender_constrain`（`FAPI2SenderConstrainMethod`、値 `mtls`）。3 つの組み合わせはどれも `FAPI2SPFinalTestPlan` で使える。
  - クライアント証明書は、設定の `mtls.cert`・`mtls.key`（`client`）と `mtls2.cert`・`mtls2.key`（`client2`）の PEM。`mtls.ca` は省ける。EC の鍵を使える。
  - どちらかのバリアントが `mtls` なら、スイートは `mtls_endpoint_aliases` の URL を使う（`SupportMTLSEndpointAliases`）。リソースの URL は別名にならず、設定の `resource.resourceUrl` のまま使う。
  - クライアント証明書をリソースに提示するのは `sender_constrain=mtls` のときだけ。
  - `...-at-non-alias-token-endpoint` は、(a) `mtls_endpoint_aliases.token_endpoint` がないか `token_endpoint` と同じとき、または (b) `sender_constrain=dpop` かつ `client_auth_type` が `mtls` でないとき（`plain_fapi` の場合）にスキップする。
- 設計のための予備実行（2026-12-19、リポジトリの外の複製で §4・§5 の構成を試作し、5 つのプランを続けて実行）の結果は次のとおり。komainu の不足は見つかっていない。

  | プラン | モジュール | `PASSED` | `REVIEW` | `SKIPPED` | `FAILED`・`WARNING` | 秒 |
  |---|---|---|---|---|---|---|
  | `security-profile-mtls` | 32 | 29 | 3 | 0 | 0 | 150 |
  | `security-profile-private-key-jwt-mtls` | 38 | 34 | 3 | 1 | 0 | 約 150 |
  | `security-profile-mtls-dpop` | 41 | 38 | 3 | 0 | 0 | 153 |
  | `security-profile` | 47 | 42 | 3 | 2 | 0 | 150 |
  | `message-signing` | 61 | 55 | 3 | 3 | 0 | 155 |

- `docs/conformance/`、`docs/security/`、CHANGELOG、`conformance/` のコメント、rustdoc は英語、設計書は日本語で書く。

## 3. 全体構成

```mermaid
graph LR
  S[スイート] -->|"komainu.test（証明書を求めない）"| C[Caddy]
  S -->|"mtls.komainu.test（証明書を求める）"| C
  C -->|"/resource*"| R[fapi_resource_server]
  C -->|"それ以外"| K[komainu]
  R -->|Introspection| K
```

| コンポーネント | 責務 | 配置 | 詳細 |
|---|---|---|---|
| example | DPoP か証明書に結び付いたトークンを受けるリソースサーバー | `crates/resource-server/examples/fapi_resource_server.rs` | §5.1 |
| 適合テストの環境 | 5 つのプランの準備と実行 | `conformance/fapi2/` | §4、§5.2 |
| ワークフロー | 手動と週 1 回の実行 | `.github/workflows/conformance-fapi2.yml` | §5.3 |
| 文書 | 走らせ方、結果、決めた理由 | `docs/` | §5.4 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| 組み合わせ | mTLS を使う 3 つすべて | 1 つ約 2 分半で、CI では並行する。komainu が FAPI クライアントに許す認証方式と送信者制約の組み合わせをすべて確かめられる | `mtls` + `mtls` だけ、`sender_constrain=mtls` の 2 つだけ |
| mTLS クライアント認証の方式 | `security-profile-mtls` は `tls_client_auth`、`security-profile-mtls-dpop` は `self_signed_tls_client_auth` | スイートは方式を区別しないので、プランを増やさずに両方を確かめられる | 両方 `tls_client_auth`（自己署名を確かめない）、方式ごとにプランを増やす（2 プラン増える） |
| 証明書を求めるホスト | 別のホスト `mtls.komainu.test` | `mtls_endpoint_aliases` を出せるので、別名ではない token エンドポイントのモジュールが走る。`/authorize` のホストで証明書を求めない、手引きで勧める構成になる | `komainu.test` で証明書を求める（別名がなく、モジュールがスキップされる） |
| komainu の設定 | 全プランで 1 つの `komainu.toml` | 既存の 2 プランの結果は変わらない（予備実行で確認）。プランの間で komainu を起動し直さずに済む | プランごとの設定 |
| example の動き | 環境変数で「DPoP か証明書」に切り替える | 1 つのプロセスで全プランに応じられる。既定は今と同じ | プランごとに example を起動し直す、別の example を足す |
| 信頼するプロキシ | プライベートアドレスの 3 つの範囲 | compose のネットワークのサブネットは実行ごとに変わる。閉じたテスト用のネットワークなので広くてよい | 固定のサブネット（手元のネットワークと衝突しうる）、起動後に調べて埋める |

## 4. コンポーネント間の契約

### 4.1 プラン

走る順も、この表の順とする。スイートのプランは、`message-signing` だけが `fapi2-message-signing-final-test-plan`、ほかは `fapi2-security-profile-final-test-plan`。どれも `[openid=plain_oauth][fapi_profile=plain_fapi]` を付ける。

| `run.sh` の名前 | `client_auth_type` | `sender_constrain` | そのほかのバリアント |
|---|---|---|---|
| `security-profile` | `private_key_jwt` | `dpop` | なし（今と同じ） |
| `security-profile-mtls` | `mtls` | `mtls` | なし |
| `security-profile-private-key-jwt-mtls` | `private_key_jwt` | `mtls` | なし |
| `security-profile-mtls-dpop` | `mtls` | `dpop` | なし |
| `message-signing` | `private_key_jwt` | `dpop` | `fapi_request_method=signed_non_repudiation`、`fapi_response_mode=jarm`（今と同じ） |

### 4.2 クライアント

プランごとに 2 つ（`<接頭辞>-1` と `<接頭辞>-2`）、どのプランを選んでも 10 個すべてを作る。表にない指定（`--type confidential --security-profile fapi2`、グラント、2 つの redirect URI、`--access-token-audience https://komainu.test/resource`、`--scope fapi`）は全クライアントで同じ。`N` は 1 か 2。

| プラン | 接頭辞 | `--name` | 認証と結び付けの指定 |
|---|---|---|---|
| `security-profile` | `komainu-fapi2` | 今と同じ | 今と同じ |
| `security-profile-mtls` | `komainu-fapi2-mtls` | `fapi2 mtls conformance client N` | `--auth-method tls_client_auth --tls-client-auth-san-dns clientN.komainu.test` |
| `security-profile-private-key-jwt-mtls` | `komainu-fapi2-pkjwt-mtls` | `fapi2 private_key_jwt mtls conformance client N` | `--auth-method private_key_jwt --jwks-file /pki/suite/clientN.public.jwks --tls-client-certificate-bound-access-tokens true` |
| `security-profile-mtls-dpop` | `komainu-fapi2-mtls-dpop` | `fapi2 mtls dpop conformance client N` | `--auth-method self_signed_tls_client_auth --jwks-file /pki/suite/selfN.public.jwks --dpop-bound-access-tokens true` |
| `message-signing` | `komainu-fapi2-ms` | 今と同じ | 今と同じ |

`fapi2` の既定により、`security-profile-mtls` と `security-profile-private-key-jwt-mtls` のクライアントは `dpop_bound_access_tokens` が `false`、`security-profile-mtls-dpop` は `tls_client_certificate_bound_access_tokens` が `false` になる（[準拠表](../../../security/fapi2-security-profile.md#per-client-profile)）。

### 4.3 PKI（`.work/pki`）

| ファイル | 内容 |
|---|---|
| `tls/komainu.test.crt` | SAN に `DNS:mtls.komainu.test` を足す（1 枚を両方のホストで使う） |
| `client-ca/ca.{key,crt}` | クライアント証明書の CA。`CN=komainu conformance client CA`。今の `_ca` で作り、CRL の URL は TLS 用の CA と同じ `http://example.com/komainu-conformance.crl`（誰も取りに行かない） |
| `suite/tls{1,2}.{key,crt}` | `client-ca` が発行する葉。EC P-256、`CN=komainu FAPI client N`、SAN `DNS:clientN.komainu.test`、`keyUsage=critical,digitalSignature`、`extendedKeyUsage=clientAuth`、400 日 |
| `suite/self{1,2}.{key,crt}` | 自己署名。EC P-256、`CN=komainu FAPI self-signed client N`、`keyUsage=critical,digitalSignature`、400 日 |
| `suite/self{1,2}.public.jwks` | `self{N}.crt` を `x5c` に持つ公開鍵の JWK Set。`JWK_PUBLIC=1 jwk.py self{N}.key komainu-fapi2-self-N self{N}.crt` の出力から作る |

`PKI_VERSION` を 2 に上げ、古い `.work/pki` を作り直させる。

### 4.4 スイートの設定のひな形（`plans/fapi2.json`）

| 置き換える箇所 | 値 |
|---|---|
| `description` | `komainu FAPI 2.0 @profile_name@ (@variant_name@, plain OAuth)` |
| `resource.resourceUrl` | `@resource_url@`。`sender_constrain=mtls` の 2 つは `https://mtls.komainu.test/resource`、ほかは `https://komainu.test/resource` |
| `mtls.cert`、`mtls.key`、`mtls2.cert`、`mtls2.key`（新しく足す） | `@mtls1_cert@` など 4 つ。`security-profile-mtls-dpop` は `self{1,2}`、ほかは `tls{1,2}` の PEM（`render.py` の `@@FILE`）。`mtls` を使わない 2 つのプランにも入れる（スイートは読まない） |

- トークンの audience は、どのプランでも `https://komainu.test/resource`（リソースの識別子）のままにする。リソースの URL のホストだけが変わる。
- `@profile_name@` は `Security Profile`（4 つとも）か `Message Signing with JAR and JARM`。`@variant_name@` は上から順に `private_key_jwt, DPoP`、`tls_client_auth, mTLS`、`private_key_jwt, mTLS`、`self_signed_tls_client_auth, DPoP`、`private_key_jwt, DPoP`。

### 4.5 想定スキップ

`expected-skips.<プラン名>.json` をプランごとに置く。`expected-failures.json`（空）は共用のまま。

| ファイル | 項目 |
|---|---|
| `expected-skips.security-profile.json` | 今と同じ 2 つ |
| `expected-skips.security-profile-mtls.json` | なし（`[]`） |
| `expected-skips.security-profile-private-key-jwt-mtls.json` | `...ensure-signed-client-assertion-with-RS256-fails` だけ（`comment` は今と同じ） |
| `expected-skips.security-profile-mtls-dpop.json` | なし（`[]`） |
| `expected-skips.message-signing.json` | 今と同じ 3 つ |

`...ensure-signed-client-assertion-with-RS256-fails` は、`client_auth_type=mtls` ではモジュールそのものがプランに入らない。

既存の 2 ファイルの `...-at-non-alias-token-endpoint` は残し、`comment` を直す。スキップするのは、DPoP と `private_key_jwt` の組み合わせでは token エンドポイントに証明書を提示しないためだけになり（§2.5 の (b)）、別名を公開していないという理由と「The current run skips earlier ...」の文は消す。この検査は新しい 3 つのプランで走ることを書く。

## 5. コンポーネント詳細

### 5.1 example `fapi_resource_server`

| 環境変数 | 必須 | 既定値 | 意味 |
|---|---|---|---|
| `RS_TRUSTED_PROXIES` | いいえ | なし | カンマ区切りの CIDR かアドレス。各要素の前後の空白は除く。空の要素（末尾のカンマ、`a,,b`、空白だけの値）は捨てずに誤りにする。`Client-Cert` を信じるプロキシ |

- 指定がない（空文字列を含む）とき: 今と同じ `DpopMode::Required`。`with_mtls` は呼ばない。
- 指定があるとき: `DpopMode::Allowed` と `with_mtls(MtlsConfig::new(MtlsMode::Required, <一覧>))`。DPoP に結び付いたトークンか、証明書に結び付いたトークンだけを受ける。
- `MtlsConfig::new` のエラー（CIDR の誤り、`/0` など）は、ほかの設定の誤りと同じく `error: RS_TRUSTED_PROXIES: <エラー>` を標準エラーに出して 2 で終わる。
- 常に `into_make_service_with_connect_info::<SocketAddr>()` で動かす。
- `Cargo.toml` の `required-features` を `["introspection", "dpop", "mtls"]` にする。新しい依存は足さない。
- 先頭の rustdoc に、環境変数、証明書に結び付いたトークンを使うときの注意（プロキシが外から来た `Client-Cert` と `Client-Cert-Chain` を必ず消すか上書きすること）、`--features introspection,dpop,mtls` を書く。

### 5.2 適合テストの環境（`conformance/fapi2/`）

- `Caddyfile`: 2 つのサイトを置く。振り分け（`/resource*` は `komainu:8090`、ほかは `komainu:8080`）は両方で同じ。

  | サイト | TLS | `komainu` と `resource` に渡すヘッダー |
  |---|---|---|
  | `https://komainu.test` | クライアント証明書を求めない | `Client-Cert` と `Client-Cert-Chain` を消す |
  | `https://mtls.komainu.test` | `client_auth { mode request }`（求めるが検証しない。なくてもつながる） | `Client-Cert` を `":{http.request.tls.client.certificate_der_base64}:"` で上書きし、`Client-Cert-Chain` を消す |

  証明書がないとき `Client-Cert` は `::` になり、komainu と example は証明書なしとして扱う（komainu は警告をログに残す）。[手引き](../../../getting-started.md#operations-notes)に載せた書き方をそのまま確かめるため、分岐は足さない。
- `komainu.toml`: 既存の `[oauth]` に `tls_client_auth_trust_anchors` の 1 行を足し、`[proxy]` の表を新しく足す（`[oauth]` を 2 回書くと TOML の誤りになる）。

  ```toml
  # 既存の [oauth] の中
  tls_client_auth_trust_anchors = "/pki/client-ca/ca.crt"

  [proxy]
  trusted = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
  client_cert = true
  mtls_base_url = "https://mtls.komainu.test"
  ```
- `compose.yml`: Caddy のネットワークの別名に `mtls.komainu.test` を、`resource` の環境変数に `RS_TRUSTED_PROXIES: 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16` を足す。
- `run.sh`
  - 使い方は `run.sh [security-profile|security-profile-mtls|security-profile-private-key-jwt-mtls|security-profile-mtls-dpop|message-signing|all]... [--keep|--down]`。プランの順と重複の扱いは F-1。
  - スイートのプラン名、`client_auth_type`、`sender_constrain` をプランごとに持つ（今はスイートのプラン名を `run.sh` の名前から作り、2 つのバリアントを `BASE_VARIANTS` に固定している）。
  - example のビルドを `--features introspection,dpop,mtls` にする。
  - 結果の置き場所（`.work/results/<プラン名>.log` と `.work/results/<プラン名>/`）、終了コード、`EXPECTED_SKIPS` と `EXPECTED_FAILURES` の扱いは変えない。
  - クライアントの共通の指定は 1 か所にまとめる。
  - 先頭のコメントを合わせて直す。
- `conformance/fapi2/README.md`: 5 つのプランに合わせる。

### 5.3 ワークフロー

`.github/workflows/conformance-fapi2.yml` の `matrix.plan` を §4.1 の 5 つにし、example のビルドを `--features introspection,dpop,mtls` にする。先頭のコメントを合わせる。ほか（起動の条件、権限、タイムアウト、`fail-fast: false`、アーティファクト名の形）は変えない。

### 5.4 文書

| 文書 | 変更 |
|---|---|
| `docs/conformance/fapi2.md` | 5 つのプランとバリアント、走らせ方と所要時間、2 つのホストとプロキシの設定、クライアントの表、想定スキップ、CI の matrix、プランごとの最新の結果。走らせないバリアントから mTLS を消す。所要時間は T2 の実測値を書く。古い `target/release/komainu` と `target/release/examples/fapi_resource_server` は作り直しが要ることを書く（`run.sh` はあるものをそのまま使う） |
| `docs/design/conformance/fapi2.md` | バリアント、リソースサーバー、クライアント、想定ファイル、ワークフロー、結果を直し、§3.1 の理由を書く。`## 未対応` の mTLS の項目を消す（ほかに項目がなければ節も消す） |
| `docs/design/conformance/README.md` | §1 の本文の FAPI 2.0 のプランの記述と、§5 の決定の記録にあるリソースサーバーの「DPoP 必須」を直す |
| `docs/design/README.md` | `conformance/` の行のプランの記述を直す |
| `docs/design/resource-server/README.md` | example の「DPoP 必須」を、4 か所とも「DPoP 必須。`RS_TRUSTED_PROXIES` があれば DPoP か証明書」に直す |
| `docs/security/fapi2-security-profile.md` | `### Mutual TLS` の「has not been run with the `mtls` variant」を、3 つの組み合わせを走らせていることと手順書へのリンクに直す |
| `docs/security/rfc8705.md` | `See also` か `## Notes` から、適合テストの手順書へ 1 文でリンクする |
| `CHANGELOG.md` | `[Unreleased]` の `conformance/fapi2/` と example の項目に書き足す（どちらも未リリースなので、新しい項目は作らない）。参照に `#40` を足す |

サイトの `specs.ts` は適合テストに触れていないので変えない。

### 5.5 偽の `Client-Cert` の確認（F-6）

T2 で一度だけ手で確かめる。`run.sh` には組み込まない。`run.sh security-profile-mtls --keep` の後、compose のネットワークの中から送る（ホストにはポートも名前も公開していない）。

```sh
docker run --rm --network komainu-fapi2-conformance_default \
  -v "$PWD/conformance/fapi2/.work/pki:/pki:ro" -v "<スクリプト>:/check.py:ro" \
  komainu-fapi2-conformance-runtime python3 -I /check.py
```

スクリプト（リポジトリには入れない）は、Python の標準ライブラリで `/pki/tls/ca.crt` を信頼し、`POST /token` に form 形式の `grant_type=authorization_code&client_id=komainu-fapi2-mtls-1&code=x&redirect_uri=https://localhost.emobix.co.uk:8443/test/a/komainu-fapi2/callback&code_verifier=<43 文字>` を次の 3 通りで送り、ステータスと `error` を表示する。

| ホスト | 提示する証明書 | `Client-Cert` ヘッダー | 期待する結果 |
|---|---|---|---|
| `komainu.test` | なし | `:<tls1.crt の DER の base64>:` | `401 invalid_client` |
| `mtls.komainu.test` | なし | 同じ | `401 invalid_client` |
| `mtls.komainu.test` | `tls1` | なし | `invalid_client` 以外（`400 invalid_grant` の見込み） |

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2 --> T3
```

### T1. example を証明書に対応させる

- 依存: なし
- 対象: `crates/resource-server/examples/fapi_resource_server.rs`、`crates/resource-server/Cargo.toml`
- 内容: §5.1。F-7
- 完了条件: §5.1 のとおりに動き、`RS_TRUSTED_PROXIES=0.0.0.0/0` は 2 で終わる
- 検証: `cargo fmt --all -- --check`、`cargo clippy -p komainu-resource-server --all-targets --all-features -- -D warnings`、`cargo clippy -p komainu-resource-server --all-targets --features introspection -- -D warnings`、`cargo test -p komainu-resource-server --all-features`、example を `RS_CLIENT_ID=x RS_CLIENT_SECRET=x RS_INTROSPECTION_URL=http://127.0.0.1:1/introspect` と、`RS_TRUSTED_PROXIES` なし・`127.0.0.0/8`・`0.0.0.0/0`・`127.0.0.1,` で起動し、前の 2 つは F-7 の応答を、後の 2 つは終了コード 2 を確かめる

### T2. 適合テストのプランとワークフロー

- 依存: T1
- 対象: `conformance/fapi2/`（`Caddyfile`、`compose.yml`、`komainu.toml`、`lib/pki.sh`、`plans/fapi2.json`、`run.sh`、`expected-skips.*.json`、`README.md`）、`.github/workflows/conformance-fapi2.yml`
- 内容: §4、§5.2、§5.3。F-1〜F-6、F-8
- 完了条件: F-1〜F-6 を満たし、ワークフローが YAML として読める。F-8 の実際の実行は、マージ後に手動か週 1 回の起動で確かめる
- 検証: `bash -n conformance/fapi2/run.sh && bash -n conformance/fapi2/lib/pki.sh`、`conformance/fapi2/run.sh nosuch`（2 で終わる）、`cargo build --release -p komainu-server` と `cargo build --release -p komainu-resource-server --features introspection,dpop,mtls --example fapi_resource_server` の後に `conformance/fapi2/run.sh all`（Docker が要る。約 14 分）、`run.sh security-profile-mtls --keep` の後に §5.5 の確認をして `run.sh --down`、実行後の `git status --short`

### T3. 結果の記録と文書

- 依存: T2
- 対象: §5.4 の文書、本書の状態欄
- 内容: T2 の `run.sh all` の結果を記録し、文書を直す。komainu の不足があれば Issue を作り、手順書の既知の失敗からリンクする。F-9、F-10
- 完了条件: F-9、F-10 を満たす。本書の状態が「実装済み」になる
- 検証: `python3 -I scripts/check_md_links.py docs/conformance/*.md docs/security/*.md docs/design/README.md docs/design/conformance/*.md docs/design/resource-server/README.md docs/design/changes/fapi2-mtls-conformance/README.md CHANGELOG.md`、`grep -rnE "has not been run with|do not handle client certificates|クライアント証明書を扱わない|扱えるようにしたら" docs/security docs/conformance docs/design/conformance`（何も出ないのが成功。終了コードは 1）、`docs/conformance/fapi2.md` と `docs/design/conformance/fapi2.md` を通読して 2 プラン前提の記述が残っていないことの確認、`cd site && npm ci && npm run build && npm run check:links`

## 7. 未決事項

なし。
