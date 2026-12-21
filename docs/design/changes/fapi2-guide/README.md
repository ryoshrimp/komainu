# FAPI 2.0 の手引きとサイトの M3 対応 設計書

- 状態: レビュー済み
- 最終更新: 2026-12-21
- 関連: [#290](https://github.com/ryoshrimp/komainu/issues/290)、[#315](https://github.com/ryoshrimp/komainu/issues/315)、[site の設計](../../site/README.md)、[FAPI モード](../../clients/fapi2.md)、[mTLS クライアント認証](../../clients/mtls.md)、[HTTP メッセージ署名](../../resource-server/http-signatures.md)、[FAPI 2.0 の適合テストの環境](../../conformance/fapi2.md)、手本にする手引き [docs/credential-issuance.md](../../../credential-issuance.md)

## 1. 概要

M3 で揃った FAPI 2.0 の機能を、登録からリソースサーバーまで通して試せる英語の手引き `docs/fapi2.md` を作る。今の説明は `docs/getting-started.md` の 1 節と準拠表に散らばっている。手引きのコマンドを読者がそのまま動かせるように、クライアント側の署名を作る example `fapi_client` を新設し、example `fapi_resource_server` に HTTP 署名を足す。サイトは、手引きを 4 ページで載せ、トップと仕様の一覧に FAPI 2.0 の対応を出す。

## 2. 要件

### 2.1 利用者と目的

- komainu を FAPI 2.0 の認可サーバーとして試す開発者と運用者。`docs/getting-started.md` の 1〜4 章を終えた状態から、手元で全部の機能を動かしたい。
- FAPI のリソースサーバーを Rust で書く開発者。設定する層とその組み合わせを知りたい。
- サイトの読者。FAPI 2.0 にどこまで対応しているかと、手引きの場所を知りたい。

### 2.2 スコープ

- やること:
  - `docs/fapi2.md`（英語）と、そのコマンドと設定をすべて実際に動かす確認
  - example `fapi_client`（`crates/komainu/examples/`）の新設
  - example `fapi_resource_server` への、任意で有効にする HTTP 署名の追加と、それに伴うビルドの feature の更新
  - `docs/getting-started.md` の `## FAPI 2.0 (optional)` を入口に縮める。`README.md` に手引きと適合テストの手順書への入口を足す
  - サイトのガイド 4 ページ、トップの節、仕様の一覧の FAPI のバッジと絞り込み、古くなった説明文の更新、日本語の対訳
  - `docs/design/site/README.md` など、変えた振る舞いを書いている領域の文書の更新
- やらないこと:
  - komainu 本体（`crates/*/src`）の変更。手引きを書く途中で不具合を見つけたら、止まって報告する
  - 適合テストで HTTP 署名を使うこと（#315 は閉じない）
  - Caddy 以外のプロキシの設定例。必要な条件だけを文章で書く
  - 手引きの日本語訳（#246）。日本語ページでは見出しだけを訳す
  - 応答の HTTP 署名をクライアントとして検証する手段。ライブラリに検証器がないので、手引きはヘッダーを見せるところまでにする
  - Issue #290 のチェックボックスの更新

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 手引きだけで FAPI のトークンを取れる | `docs/fapi2.md` の 2〜4 章のコマンドを上から順に実行すると、`token_type` が `DPoP` の応答が返る |
| F-2 | mTLS を試せる | 5〜7 章のとおりに動かすと、`client_credentials` グラントで `tls_client_auth` と `self_signed_tls_client_auth` のどちらのクライアントも `https://localhost:9443/token` からトークンを取れ、Introspection の応答に `cnf` の `x5t#S256` が出る。証明書なしの要求は `401 invalid_client` になる |
| F-3 | Message Signing を試せる | 8〜10 章のとおりに動かすと、署名付きの Request Object だけの `/par` が `201`、署名のない `/par` が `400` になり、認可応答は `response` だけを持ち、`fapi_client verify` が JARM と Introspection の JWT のクレームを表示する |
| F-4 | リソースサーバーを試せる | 11 章のとおりに動かすと、DPoP のトークンと証明書に結び付いたトークンのどちらでも `GET /resource` が `200` になり、Proof も証明書もない要求は `401` になる |
| F-5 | HTTP 署名を試せる | 12 章のとおりに動かすと、署名付きの要求が `200` で応答に `Signature` と `Signature-Input` があり、署名のない要求は `401` になる |
| F-6 | getting-started が入口になる | `## FAPI 2.0 (optional)` の節が 15 行以内で、手引きへのリンクを持つ。消した説明は手引きの 3 章にある |
| F-7 | サイトで手引きを読める | `/get-started/fapi2/`、`/get-started/fapi2-mtls/`、`/get-started/fapi2-message-signing/`、`/get-started/fapi2-resource-server/` と、`/ja/` の下の同じパスがある。目次に「FAPI 2.0」のグループがある |
| F-8 | サイトで対応が分かる | トップに `#fapi` の節があり、仕様の一覧で「Needed for FAPI 2.0」を選ぶと 4.6 の表の仕様だけが残る |
| F-9 | README から入れる | `README.md` に `docs/fapi2.md` と `docs/conformance/fapi2.md` へのリンクがある |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 例の正しさ | 手引きの全部のコードブロックが、書いたとおりで動く | 手引きのコマンドを上から実行し、結果を書いた例と比べる |
| N-2 | 既存の適合テスト | 結果が変わらない | 新しい feature で example を `cargo build --release` した後（`run.sh` は既存のバイナリをビルドし直さない）、`conformance/fapi2/run.sh message-signing` が終了コード 0 |
| N-3 | 既存のリンク | サイト内のリンクが切れない | `npm run check:links` が終了コード 0 |

### 2.5 前提と制約

- 手引き、README、CHANGELOG、rustdoc は英語。設計書とサイトのコードのコメントは日本語。
- Rust 1.100。手引きの実行には PostgreSQL、`curl`、`jq`、`openssl` 3、Docker（Caddy を動かすため）が要る。
- 秘密鍵と秘密の値を、リポジトリにも手引きの出力の例にも入れない。

## 3. 全体構成

| コンポーネント | 責務 | 配置 | 詳細 |
|---|---|---|---|
| `fapi_client` | クライアント側の JWT と署名を作り、受け取った JWT を検証する | `crates/komainu/examples/fapi_client.rs` | 4.1 |
| `fapi_resource_server` | DPoP か証明書のトークンを確かめる API。HTTP 署名は任意 | `crates/resource-server/examples/fapi_resource_server.rs` | 4.2 |
| 手引き | 通して読む手順 | `docs/fapi2.md` | 4.3、4.4 |
| 入口 | 手引きへの案内 | `docs/getting-started.md`、`README.md` | 4.5 |
| サイト | 手引きと対応の表示 | `site/src/` | 4.6 |

手引きの構成（手元の 1 台で動かす）:

```mermaid
graph LR
  C["curl + fapi_client"] -->|"http://localhost:8080"| K[komainu]
  C -->|"https://localhost:9443（mTLS）"| P[Caddy]
  P -->|"/resource* 以外"| K
  P -->|"/resource*"| R["fapi_resource_server<br/>127.0.0.1:8090"]
  C -->|"http://localhost:8090"| R
  R -->|introspect| K
```

## 4. 契約

### 4.1 example `fapi_client`

`wallet_proofs` と同じ作り（引数の解析、`Error::Usage` は使い方を標準エラーに出して終了コード 2、失敗は `error: <理由>` で終了コード 1、成功は結果だけを標準出力に出して 0）。`crates/komainu/Cargo.toml` に次を足す。

```toml
[[example]]
name = "fapi_client"
required-features = ["std", "http-signatures"]
test = true
```

`RequestSigner::sign` が `axum::http` の型を取るので、`crates/komainu` の `[dev-dependencies]` に `axum.workspace = true` を足す（ワークスペースで使っている依存で、新規の依存ではない）。

鍵は P-256 の PKCS#8 PEM だけを受ける。`openssl genpkey` が作る PEM も読める。JWT は ES256 で署名し、`kid` は鍵の JWK サムプリント（`with_thumbprint_kid`）にする。DPoP Proof だけは `kid` を付けず、公開鍵を `jwk` ヘッダーに入れる。

```text
usage:
  fapi_client key
  fapi_client jwks --key FILE [--cert FILE]
  fapi_client assertion --key FILE --client-id ID --aud ISSUER
  fapi_client dpop --key FILE --method METHOD --url URL [--access-token TOKEN] [--nonce NONCE]
  fapi_client request-object --key FILE --client-id ID --aud ISSUER [--param NAME=VALUE]...
  fapi_client verify --jwks FILE --iss ISSUER --aud CLIENT_ID JWT
  fapi_client sign-request --key FILE --method METHOD --url URL [--header 'NAME: VALUE']... [--body FILE]
```

| サブコマンド | 出力 |
|---|---|
| `key` | 新しい P-256 の秘密鍵（PKCS#8 PEM） |
| `jwks` | 公開鍵 1 つの JWK Set（`{"keys":[...]}`）。`kty`、`crv`、`x`、`y`、`kid`、`alg`（`ES256`）、`use`（`sig`）。`--cert`（PEM の証明書。先頭の 1 枚だけを使う）があれば `x5c` に DER の標準 base64 を 1 つ入れる。証明書の公開鍵が `--key` と違えば失敗 |
| `assertion` | `private_key_jwt` のアサーション。`iss` と `sub` は `--client-id`、`aud` は文字列、`iat` は今、`exp` は 60 秒後、`jti` は乱数 |
| `dpop` | DPoP Proof。`wallet_proofs dpop` と同じクレーム |
| `request-object` | `typ` が `oauth-authz-req+jwt` の Request Object。`iss` と `client_id` は `--client-id`、`aud` は文字列、`iat` と `nbf` は今、`exp` は 300 秒後、`jti` は乱数。`--param` は最初の `=` で分け、文字列のクレームとして足す。同じ名前の繰り返しと、上の自動で付くクレーム名の指定は `Error::Usage` |
| `verify` | 署名（`ES256` だけ）、`iss`、`aud` を確かめたペイロードを整形した JSON で出す。`exp` があれば今と比べ、過ぎていれば失敗。`exp` がなければ `iat` が今から前後 60 秒以内であることを確かめる（RFC 9701 の応答に `exp` がないため）。`typ` は確かめない |
| `sign-request` | FAPI 2.0 Http Signatures の要求の署名（`RequestSigner::fapi2`）。`Content-Digest`（本文があるとき）、`Signature-Input`、`Signature` を `<名前>: <値>` の行で出す。`curl -H @FILE` に渡せる。`--header` は署名の対象にするヘッダーで、`Authorization`（必須）と `DPoP` だけを受ける（大文字小文字を区別しない）。ほかの名前、`Authorization` がないとき、同じ名前の繰り返しは `Error::Usage`。渡したヘッダーは出力しない。乱数の `nonce` を常に付ける |

単体テスト（同じファイルの `mod tests`）は、サブコマンドごとに、作ったものを `komainu::jose` か `RequestVerifier` で検証する。`verify` は、正しい JWT、`iss` 違い、`aud` 違い、期限切れ、別の鍵を試す。`sign-request` は、受けないヘッダーと `Authorization` なしも試す。CI の `features` ジョブに `cargo test -p komainu --no-default-features --features std,http-signatures --example fapi_client` を足す。

### 4.2 example `fapi_resource_server` の HTTP 署名

`required-features` に `http-signatures` を足す。環境変数を 2 つ足す。

| 変数 | 必須 | 意味 |
|---|---|---|
| `RS_SIGNATURE_CLIENTS` | いいえ | HTTP 署名を検証するクライアントと鍵。`<client_id>=<JWK Set のファイル>` をカンマで区切る。最後の `=` で分ける |
| `RS_SIGNATURE_KEY` | 上があれば必須 | 応答に署名する P-256 の秘密鍵（PKCS#8 PEM）のファイル |

- 片方だけなら、足りない変数の名前を示して設定の誤り（終了コード 2）にする。空の文字列は「ない」と同じ。空の要素、`=` のない要素、同じ `client_id` の繰り返し、読めないファイル、読めない鍵も設定の誤りである。
- 両方あれば、`HttpSignatureLayer` を `BearerLayer` の内側に置く。検証は `RequestVerifier::new(RequestPolicy::fapi2(), StaticClientKeys)` に `InMemorySignatureNonceCache` を付け、応答は `ResponseSigner::fapi2` で署名する。`HttpSignatureConfig` の origin は `RS_ORIGIN` を使う。署名鍵の `kid` はサムプリントにする。
- 両方あるときだけ、`GET /jwks.json` で応答の署名鍵を公開する（`jwks_router`。`BearerLayer` の外）。
- 起動の行の末尾を `introspection {json|jwt}, http signatures {on|off}` にする。
- 両方ないときの振る舞いは今と変わらない。

`http-signatures` を足すのは、`conformance/fapi2/run.sh`、`.github/workflows/conformance-fapi2.yml`、`docs/conformance/fapi2.md`、example の rustdoc のビルドのコマンドである。`docs/conformance/fapi2.md` には、適合テストが HTTP 署名を有効にしないことも書く。`docs/design/conformance/fapi2.md` の example の節と「やらないこと」の行、`docs/design/resource-server/` の example の説明を今の実装に合わせる。

### 4.3 手引き `docs/fapi2.md` の章

章の見出しは次のとおり（サイトの対応に使うので、一字一句このとおりにする）。文体と形は `docs/credential-issuance.md` に合わせ、各章を、することの説明、コマンド、出力の例、`Check:` の順に書く。

| 見出し | 内容 |
|---|---|
| `# FAPI 2.0 with komainu` | 何の手引きか。手元で試す構成で、本番の構成ではないこと |
| `## 1. Overview` | 2 つの仕様（Security Profile と Message Signing）と、komainu のどの設定が受け持つかの表。流れの箇条書き |
| `## 2. Before you start` | getting-started の 1〜4 章、署名の有効化（`KOMAINU_SIGNING__ENCRYPTION_KEY`）、`fapi_client` と `fapi_resource_server` のビルド、`ISSUER` |
| `## 3. Register a FAPI client` | 鍵、`jwks`、`--security-profile fapi2` の登録（audience は `http://localhost:8090/resource`）。getting-started から移す、既定値、拒む値、`update` での付け外し、DCR と CIMD の規則。`### Register the resource server`: Introspection を呼ぶリソースサーバーのクライアント（`--introspection-allowed --introspection-resource http://localhost:8090/resource`）。7、10、11 章で使い回す |
| `## 4. Get a token` | PAR、ブラウザでの認可、`/token`、リフレッシュ（ローテーションしない）。よくある失敗の表 |
| `## 5. Set up the proxy for mutual TLS` | 試験用の CA、サーバー証明書、クライアント証明書。Caddyfile と `docker run --network host`。4.4 の `komainu.toml` の追加分の全文と、komainu の起動し直し。`mtls_endpoint_aliases`。RFC 9440 の形式と、プロキシが満たす条件（外から来た `Client-Cert` と `Client-Cert-Chain` を消すか上書きする）。Caddy 以外を使うときの条件 |
| `## 6. Authenticate with a certificate` | `### With a certificate from a CA`（`tls_client_auth`）、`### With a self-signed certificate`（`self_signed_tls_client_auth`）。どちらのクライアントも `client_credentials` グラントで登録し、ブラウザの操作なしで `https://localhost:9443/token` を呼ぶ。認可コードのフローでは `/par` も 9443 を呼ぶことを書く |
| `## 7. Certificate-bound access tokens` | Introspection（JSON）で見る `cnf` の `x5t#S256`、`private_key_jwt` との組み合わせ（`--tls-client-certificate-bound-access-tokens true`）、DPoP との優先順 |
| `## 8. Sign the authorization request` | `--require-signed-request-object`、`request-object`、`/par`。サーバー全体で必須にする設定 |
| `## 9. Sign the authorization response` | `--response-mode jwt`、`response` の JWT、`verify` |
| `## 10. Sign the introspection response` | 3 章のリソースサーバーで `Accept` を付けて呼ぶ、`verify` |
| `## 11. Protect an API` | `### DPoP-bound tokens`、`### Certificate-bound tokens`、`### In your own service`（`BearerLayer` の組み立てと、手元で JWT を検証する選択肢） |
| `## 12. Sign HTTP messages` | RFC 9421。FAPI 2.0 Http Signatures がドラフトであること。`RS_SIGNATURE_CLIENTS` と `RS_SIGNATURE_KEY` を足してリソースサーバーを起動し直す。DPoP のトークンで `http://localhost:8090/resource` を `sign-request` を使って呼ぶ。有効な間は全部の要求に署名が要ること、試し終えたら変数を外して起動し直すこと、署名の有無の結果、応答のヘッダー、`/jwks.json` |
| `## 13. Conformance tests` | 走らせている 5 つのプラン、`docs/conformance/fapi2.md` と 2 つの準拠表へのリンク。結果の数は書かず、リンク先を正とする |

手引きで登録する FAPI のクライアントは、6〜9 章のものも含めてすべて `--access-token-audience http://localhost:8090/resource` を付ける。audience が空のトークンは、Introspection で常に `{"active":false}` になるため。

8 章と 9 章は、1 つのクライアントを `--require-signed-request-object --response-mode jwt` で登録して続けて使う。3 章のクライアントは変えない。

### 4.4 手引きの環境

| 項目 | 値 |
|---|---|
| issuer | `http://localhost:8080`（`allow_insecure_http = true`） |
| mTLS のホスト | `https://localhost:9443`（`proxy.mtls_base_url`） |
| Caddy | `caddy:2` を `--network host` で動かす。Linux の Docker を前提にし、Docker Desktop では host networking を有効にするか Caddy を直接動かすと書く |
| `komainu.toml` に足す設定（5 章） | 下の TOML |
| リソースサーバーの信頼するプロキシ | `RS_TRUSTED_PROXIES=127.0.0.1` |
| Resource URI | `http://localhost:8090/resource`。mTLS では `https://localhost:9443/resource` を呼ぶが、audience は変えない |
| 作業ファイル | リポジトリの根の下の `fapi2-demo/`。秘密鍵を含むので、コミットしないことと、終わったら消すことを書く |

`komainu.toml` に足す設定（パスは komainu を起動するリポジトリの根から）:

```toml
[proxy]
trusted = ["127.0.0.1"]
client_cert = true
mtls_base_url = "https://localhost:9443"

[oauth]
tls_client_auth_trust_anchors = "fapi2-demo/client-ca.crt"
```

Caddyfile:

```caddyfile
{
	auto_https off
	admin off
}
https://localhost:9443 {
	tls /demo/server.crt /demo/server.key {
		client_auth {
			mode request
		}
	}
	@resource path /resource*
	reverse_proxy @resource 127.0.0.1:8090 {
		header_up Client-Cert ":{http.request.tls.client.certificate_der_base64}:"
		header_up -Client-Cert-Chain
	}
	reverse_proxy 127.0.0.1:8080 {
		header_up Client-Cert ":{http.request.tls.client.certificate_der_base64}:"
		header_up -Client-Cert-Chain
	}
}
```

DPoP のトークンで `https://localhost:9443/resource` を呼ぶと、`htu` が `RS_ORIGIN` と合わず拒まれる。HTTP 署名の `@target-uri` も `RS_ORIGIN` から組み立てるので、同じく合わない。手引きでは、DPoP と HTTP 署名は `http://localhost:8090`、証明書は `https://localhost:9443` で試す。

### 4.5 入口

- `docs/getting-started.md` の `## FAPI 2.0 (optional)`: 見出しは変えない（CHANGELOG とサイトのアンカーのため）。何ができるかを 2〜3 文、`client create --security-profile fapi2` の最小の例を 1 つ、手引きと準拠表へのリンク。`## Operations notes` の mTLS の 3 項目は残し、手引きの 5 章へのリンクを足す。
- `README.md`: FAPI 2.0 の 2 つの項目に手引きへのリンクを足し、`To issue Credentials with ...` の次に、手引きと適合テストの手順書への入口を 1 文ずつ足す。
- `CHANGELOG.md` の `[Unreleased]` の `### Added` に、手引き、`fapi_client`、`fapi_resource_server` の HTTP 署名を書く。

### 4.6 サイト

ガイド（`guide-sections.ts`）。`GuideGroup` に `'fapi'` を足し、目次では「ガイド」と「Credential の発行」の間に置く。題名は英日とも「FAPI 2.0」。元文書は 4 ページとも `docs/fapi2.md` で、今の `fapi2` の項目（元文書は `docs/getting-started.md`）は置き換える。

| slug | 題名（英語／日本語） | 章 | `continuesFrom` |
|---|---|---|---|
| `fapi2` | Set up a FAPI 2.0 client／FAPI 2.0 クライアントを用意する | 1〜4 | `''` |
| `fapi2-mtls` | Mutual TLS／mTLS（相互 TLS） | 5〜7 | `fapi2` |
| `fapi2-message-signing` | Message Signing／Message Signing | 8〜10 | `fapi2` |
| `fapi2-resource-server` | FAPI 2.0 resource server／FAPI 2.0 のリソースサーバー | 11〜13 | `fapi2` |

- `rewriteLink` は、アンカーのない `docs/fapi2.md` を `/get-started/fapi2/` に向ける。
- `docs/getting-started.md` の FAPI の節はガイドに載せない。アンカーは Run the server のページに向く（`## Issuing Credentials` と同じ扱い）。
- `doc-headings.ts` に、手引きの `##` と `###` の対訳を足す。使わなくなった対訳は消す。

トップ（`Home.astro`、`en.ts`、`ja.ts`）。`#credentials` の次に、同じ描き方の `#fapi` の節を置く。英語の文言は次のとおりで、日本語は辞書の文体（です・ます、仕様名は訳さない）で訳す。

| 項目 | 英語 |
|---|---|
| eyebrow | `FOR HIGH-SECURITY APIS` |
| 見出し | `FAPI 2.0, on both sides` |
| 説明 | `The FAPI 2.0 Security Profile and Message Signing narrow OAuth for APIs that need strong security, such as banking. Give a client the fapi2 profile and komainu holds it to the rules; komainu-resource-server checks the same guarantees at your API.` |
| 阿: The authorization server | sub: `Holds FAPI clients to the profile, one client at a time.` |
| 　行（番号 → 仕様） | `Every authorization request is pushed`（RFC 9126 → `rfc9126`）、`Client authentication without shared secrets`（RFC 7523 · 8705 → `rfc8705`）、`Tokens bound to a DPoP key or a certificate`（RFC 9449 · 8705 → `rfc9449`）、`Signed requests and responses`（RFC 9101 · JARM → `fapi2-message-signing`） |
| 吽: The resource server | sub: `Checks every call to your API, with komainu-resource-server.` |
| 　行 | `DPoP proofs, checked against the token`（RFC 9449 → `rfc9449`）、`Client certificates, checked against the token`（RFC 8705 → `rfc8705`）、`Signed introspection responses`（RFC 9701 → `rfc9701`）、`Signed HTTP requests and responses`（RFC 9421 → `rfc9421`） |

仕様の一覧（`specs.ts`、`SpecList.astro`、`SpecDetail.astro`、`global.css`）。`Spec` に `fapi?: boolean` を足し、バッジ `FAPI` を MCP、VC の次に出す。絞り込みの文言は `Needed for FAPI 2.0`／`FAPI 2.0 に必要`。

- 付ける基準: FAPI 2.0 の 2 つの準拠表で、認可サーバーかリソースサーバーの MUST を満たすのに使う仕様。基礎の RFC 6749 と、指針の RFC 9700 には付けない（MCP、VC と同じ扱い）。ドラフトの FAPI 2.0 Http Signatures だけが使う `rfc9421` にも付けない。
- 付ける仕様: `fapi2-security-profile`、`fapi2-message-signing`、`rfc7636`、`rfc9207`、`rfc9126`、`rfc9101`、`jarm`、`rfc9449`、`rfc9701`、`rfc7523`、`rfc8705`、`rfc8414`

`guides` の変更（ほかは変えない。元の値に足す）:

| 仕様 | 足す slug |
|---|---|
| `fapi2-security-profile` | `fapi2-mtls` |
| `fapi2-message-signing` | `fapi2` を `fapi2-message-signing` に置き換え、`fapi2-resource-server` を足す |
| `rfc8705` | `fapi2-mtls` |
| `rfc9101`、`jarm`、`rfc9701` | `fapi2-message-signing` |
| `rfc9421` | `fapi2-resource-server` |

説明文（`plain`、`summary`、トップの機能のカード）は、準拠表と食い違うところを直す。少なくとも次の 2 つがある。

- `fapi2-security-profile`: 「適合テストの mTLS 版はまだ実行していない」。mTLS の 3 つの組み合わせも走らせ、想定外の失敗がないことに直す（根拠は `docs/conformance/fapi2.md`）
- `rfc9449`: 「mTLS に結び付けたトークンには対応していない」。別の方式として対応していることに直す（根拠は `docs/security/rfc8705.md`）

`docs/design/site/README.md` は、ガイドの元文書、目次のグループ、トップの節、絞り込みとバッジ、`fapi` を付ける基準、FAPI の節をガイドに載せないことを今の実装に合わせ、「6. 未対応と今後」の #290 の行を消す。

## 5. エラー処理

example のエラーは 4.1 と 4.2 のとおり。手引きには、4 章に次の失敗の表を置く。応答は実際に出して書き写す。

- `/par` を使わない `/authorize`、アサーションの `aud` がエンドポイントの URL、DPoP Proof なしの `/token`、RS256 のアサーションか、`client_secret_basic` での登録

## 6. タスク計画

| 番号 | タスク | 主なファイル | 依存 |
|---|---|---|---|
| T1 | example `fapi_client` | `crates/komainu/examples/fapi_client.rs`、`crates/komainu/Cargo.toml`、`.github/workflows/ci.yml`、`CHANGELOG.md` | なし |
| T2 | `fapi_resource_server` の HTTP 署名 | `crates/resource-server/examples/fapi_resource_server.rs`、`crates/resource-server/Cargo.toml`、`conformance/fapi2/run.sh`、`.github/workflows/conformance-fapi2.yml`、`docs/conformance/fapi2.md`、`docs/design/conformance/`、`docs/design/resource-server/`、`CHANGELOG.md` | T1（手での確認に使う） |
| T3 | 手引きの 1〜7 章と getting-started | `docs/fapi2.md`、`docs/getting-started.md` | T1、T2 |
| T4 | 手引きの 8〜13 章と README | `docs/fapi2.md`、`README.md`、`CHANGELOG.md` | T3 |
| T5 | サイト | `site/src/`、`docs/design/site/README.md` | T4 |

完了条件と検証:

- **T1**: 4.1 のサブコマンドとテストがある。`cargo fmt --all -- --check`、`cargo clippy -p komainu --all-targets --all-features -- -D warnings`、4.1 の `cargo test` が通る。
- **T2**: `cargo clippy -p komainu-resource-server --all-targets --all-features -- -D warnings` が通る。変数なし、両方、片方だけの 3 通りの起動が 4.2 のとおりになる。N-2 を満たす。
- **T3**: F-1、F-2、F-6。手引きの 2〜7 章のコマンドを上から実行し、書いた結果になる。
- **T4**: F-3、F-4、F-5、F-9。手引きの 8〜12 章のコマンドを、2 章からの続きで実行し、書いた結果になる。
- **T5**: F-7、F-8。`cd site && npm ci && npm run build && npm run check:links` が通り、`en.ts` と `ja.ts` のキーと配列の要素の数が同じ。英日のトップ、仕様の一覧、4 つのガイドのページを、広い幅と 390px の幅の画面で見て崩れがない。

手引きの確認では、ブラウザの操作（ログインと同意）を `curl` か使い捨てのスクリプトで代えてよい。スクリプトはコミットしない。DB は使い捨ての PostgreSQL のコンテナを使い、自分で起動したプロセスとコンテナだけを止める。

全部のタスクの後に、[CLAUDE.md](../../../../CLAUDE.md) の「確認」のコマンドを通しで実行する。

## 7. 決めたことと却下した案

| 決めたこと | 理由 | 却下した案 |
|---|---|---|
| クライアントの署名は新しい example で作る | 読者が手引きのコマンドをそのまま動かせる | `wallet_proofs` に足す（ウォレット用の名前と合わない）、`openssl` とシェル（ES256 の署名を DER から変換する長い関数が要る） |
| HTTP 署名は `fapi_resource_server` に足し、環境変数で有効にする | `curl` で通して試せて、適合テストの振る舞いは変わらない | Rust の抜粋だけ（試せない）、専用の example（似た example が 2 つになる） |
| サイトは 4 ページに分ける | 1 ページでは長すぎる。`/get-started/fapi2/` の URL は保てる | 1 ページに全部 |
| トップの節と、仕様の一覧の絞り込みの両方を足す | MCP、Credential と同じ見せ方になる | どちらか一方、説明文の更新だけ |
| プロキシの例は Caddy だけ | 適合テストと同じで、`Client-Cert` の形式（DER の base64）を設定だけで出せる | nginx も載せる（標準の変数は PEM で、設定だけでは形式を作れない） |
| 手引きの mTLS のポートは 9443 | 8443 は開発用のサービスがよく使い、手引きを確かめるマシンでも使用中だった | 8443（最初の案） |

## 8. 未決事項

なし
