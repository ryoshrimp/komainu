# Credential 発行の通しガイド 設計書

- 状態: レビュー済み
- 最終更新: 2026-12-09
- 関連: [#254](https://github.com/ryoshrimp/komainu/issues/254)、[#253](https://github.com/ryoshrimp/komainu/issues/253)（サイトを M2 に合わせる）、[credential-issuer サーバーへの組み込み](../../credential-issuer/server.md)、[credential-formats 発行者の鍵と証明書](../../credential-formats/issuer-keys.md)、[conformance](../../conformance/README.md)、手本にする文書 [docs/mcp.md](../../../mcp.md)

## 1. 概要

`komainu-server` で Credential を発行するまでを一続きで読める英語のガイド `docs/credential-issuance.md` を書く。今は説明が `docs/getting-started.md`、`config/komainu.example.toml`、README、`docs/conformance/oid4vci.md`、examples に散らばっており、`docs/getting-started.md` と README には「`komainu serve` は Credential を発行しない」という古い記述も残っている。ガイドの手順を読み手が手元で試せるよう、ウォレット側の DPoP proof と Credential の proof を作る小さな example `wallet_proofs` を足す。ガイドの手順は、書いた人が実際に動かして確かめる。

## 2. 要件

### 2.1 利用者と目的

- 主な読み手は、`komainu-server` を Credential Issuer として動かす運用者である。ローカルで SD-JWT VC と mDL を発行するところまで試し、そこから HAIP や任意の機能の設定へ進む。
- ライブラリーとして組み込む人には、入口の節（crate、examples、Pre-Authorized Code）だけを用意する。

### 2.2 スコープ

- やること
  - `docs/credential-issuance.md` を英語で書く（§5.1 の章立て）。
  - `crates/komainu/examples/wallet_proofs.rs` を足す（§5.2）。
  - `docs/getting-started.md` の「Issuer keys for mdoc and SD-JWT VC (optional)」と「Encrypted Credential Requests and Responses (optional)」をガイドへ移し、getting-started には短い案内だけを残す。DPoP、Wallet Attestation、Rich authorization requests の節は getting-started に残し（AS 一般の機能として正）、その節からガイドへリンクする。
  - README と `docs/getting-started.md` の古い記述を直し、README からガイドへリンクする。README の `Command line` に Credential 関係のコマンドを足す。
  - サイトのページ「Encrypted Credential Requests and Responses」の元を、ガイドの §10 に付け替える（`site/src/lib/guide-sections.ts` と `site/src/i18n/doc-headings.ts` の最小の変更）。
  - 移した節へのアンカーのリンク（README、`docs/security/oid4vci.md` など）を付け替える。
  - CHANGELOG の `[Unreleased]` に、ガイドと example を書く。
- やらないこと
  - ガイドをサイトのページとして載せること、見出しの対訳を足すこと（#253。§10 のページを壊さないための 2 語の訳だけは例外）。§10 の付け替えは、今あるページを壊さないための最小の変更に限る。
  - `komainu-server` に Pre-Authorized Code を足すこと。ガイドでは「サーバーにはない」と書き、ライブラリーの `pre_authorized_offer` example へ案内する。
  - HAIP の構成を手元で端から端まで通すこと（Wallet Attestation、PAR の必須化、https）。その流れは適合テスト（`conformance/vci/run.sh`）が確かめている。ガイドの HAIP の節は、設定がサーバーに読み込まれることまでを確かめる（§2.4 N-1）。
  - 本番用の PKI の作り方。ガイドの openssl の手順は、ローカルで試すためのテスト用 CA に限ると明記する。
  - サーバーやライブラリーの振る舞いの変更。

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 最小構成で SD-JWT VC を発行できる手順がある | getting-started の §1〜§4 を終えた環境で、ガイドの §2〜§7 のコマンドを順に実行すると、`POST /credential` が 200 を返し、`wallet_proofs show` の `payload.vct` が §4 の `vct` で、§5 で保存したトップレベルのクレーム名がすべて `disclosures` にある |
| F-2 | Credential Offer から始める手順がある | ガイドの §8 で `credential-offer create --output json` の `.offer.grants.authorization_code.issuer_state` を jq で取り、それを付けた認可要求からトークンを得て、§7 と同じ手順で発行できる。`--by-reference` の URI の `credential_offer_uri` を GET すると Offer の JSON が返る |
| F-3 | mDL を足す手順がある | ガイドの §9 の手順で、DS の証明書を `attach-cert` でき、`mso_mdoc` の構成で `POST /credential` が 200 を返す |
| F-4 | 暗号化の説明がガイドに移る | ガイドの §10 に、getting-started の暗号化の節の内容（サーバーの設定、ライブラリーでの設定、対応する値の表、鍵のローテーション、エラー）がある。getting-started から元の節はなくなり、案内の一文がある |
| F-5 | 任意の機能と HAIP への道しるべがある | §11 と §12 の、§5.1 の表で「確かめること」を書いた断片について、その「確かめること」が成り立つ |
| F-6 | ライブラリーの入口がある | §13 が `komainu-vci`、`komainu-vc-http`、`komainu-vc-postgres`、facade の feature、examples（`pre_authorized_offer`、`mdoc_issuance`）を挙げ、Pre-Authorized Code はライブラリーでだけ使えると書く |
| F-7 | ウォレット側の JWT と鍵を作れる | `wallet_proofs` の `key`、`jwk`、`dpop`、`proof`、`show` が §5.2 の契約どおりに動く |
| F-8 | 既存の文書から辿れて、古い記述がない | README からガイドへのリンクがある。`docs/getting-started.md`、README に「`komainu serve` does not issue Credentials」「`komainu-server` does not serve the endpoint」の類の記述がない。移した節を指すリンクが残っていない（T3 の完了条件の grep が 0 件で、`grep -n "getting-started.md" README.md docs/security/*.md` の各行を目視して、鍵や暗号化を指すものがない） |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 手順の正しさ | §2〜§9 のすべてのコマンドを、ガイドに書いたとおりに実行して期待どおりの結果になる。§10〜§13 は、§5.1 の表の「確かめること」が成り立つ（表に書いたものだけ。それ以外の断片は参照用で、適合テストや既存のテストが確かめる） | T2 の検証で実際に実行し、コマンドと出力を scratchpad に記録して、その要約を PR 本文に書く |
| N-2 | 文書の規約 | 英語。見出しの番号付けと語り口は `docs/mcp.md` に合わせる | レビューで読む |
| N-3 | 既存の確認が通る | CLAUDE.md の確認コマンドとサイトのビルド、リンク検査がすべて通る | §6 の各タスクの検証 |
| N-4 | 秘密を書かない | ガイドの例に本物の秘密を書かない。秘密は環境変数で渡す例にする（`KOMAINU_SIGNING__ENCRYPTION_KEY` など） | レビューで読む |

### 2.5 前提と制約

- 手順の環境は、ローカルの http（`allow_insecure_http = true`）、Docker の PostgreSQL 16、`cargo build --release` した `komainu`、`openssl` 3 系、`curl`、`jq`。getting-started と同じ前提を置き、ガイドの §2 で getting-started の §1〜§4 を参照する。
- ブラウザーでのログインと同意は getting-started の §6 と同じく、URL を開いて `code` をアドレスバーから写す形で書く。書く人が確かめるときは、curl のクッキーで同じ要求を送ってよい（`crates/server/tests/credential_issuer.rs` の `token_with_scope` と同じ流れ）。
- サーバーの振る舞いは [credential-issuer サーバーへの組み込み](../../credential-issuer/server.md) が正である。とくに、`/credential` は DPoP 必須、アクセストークンの audience に `{public_base_url}/credential` が要る、`[credential_issuer]` には `signing.encryption_key` と形式に応じた `[credential_keys]` の信頼アンカーが要る、scope は `[[scopes]]` にあるもの、サーバーは Pre-Authorized Code を発行しない。
- mdoc の DS 証明書は Annex B.1.4 のプロファイル（[発行者の鍵と証明書](../../credential-formats/issuer-keys.md#mdoc-の-document-signer-証明書のプロファイル)）を満たす必要がある。テスト用 CA の作り方は `conformance/vci/lib/pki.sh` を手本にする。
- `credential-key attach-cert` は葉の `notBefore` が未来でも取り付けられるが、署名に使うのは有効期間に入った鍵だけで、発行時刻の前倒し（既定は最大 24 時間、`issuance_time`）は署名証明書の `notBefore` より前に行かない（`docs/conformance/oid4vci.md`）。ガイドのテスト用 CA は openssl の `-days` だけを使い（`notBefore` は作った時点になる）、§3 にこの点を一文で書く（発行してすぐは `iat` の前倒しの幅が狭くなるが、ローカルで試す分には問題ない）。§11 の `### Issuance time` でも同じ関係を書く。

## 3. 全体構成

| コンポーネント | 責務 | 配置 | 詳細 |
|---|---|---|---|
| ガイド | Credential 発行の通しの手順と、任意の機能・HAIP・ライブラリーへの道しるべ | `docs/credential-issuance.md` | §5.1 |
| `wallet_proofs` | ウォレット側の鍵、DPoP proof、Credential の proof を作り、SD-JWT VC の中身を見せる | `crates/komainu/examples/wallet_proofs.rs` | §5.2 |
| 既存文書の整理 | 移した節の案内、古い記述の修正、リンク、CHANGELOG | `docs/getting-started.md`、`README.md`、`docs/security/*.md`、`CHANGELOG.md` | §5.3 |
| サイトの付け替え | 暗号化のページの元をガイドの §10 にする | `site/src/lib/guide-sections.ts`、`site/src/i18n/doc-headings.ts` | §5.3 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| ウォレット側の JWT の作成 | facade `komainu` の example（`komainu::jose`） | CI の `clippy --all-targets` でビルドされ、API が変わっても腐らない。HTTP はガイドの curl で見せられる | shell と openssl（DER の署名の変換が長く、環境差で壊れやすい）、Python（CI で検査されない）、ウォレット一式の example（HTTP の中身がガイドから見えない） |
| 最小構成のウォレットの認証 | public クライアント（`--type public`、PKCE、DPoP） | 実際のウォレットアプリに近く、curl で秘密を扱わずに済む | confidential（アプリに秘密を持たせる形は現実的でない）。Wallet Attestation は §12 で扱う |
| 主な例の Credential | PID 風の SD-JWT VC、次に mDL | SD-JWT VC は証明書のプロファイルが緩く、入口が軽い | 最初から両方を並べる、HAIP 構成を既定にする |

### 3.2 主要な流れ

ガイド §7 の発行の流れ（§8 は認可要求に `issuer_state` が付くだけ）:

```mermaid
sequenceDiagram
  participant U as 読み手（ブラウザーと shell）
  participant W as wallet_proofs
  participant K as komainu serve
  U->>K: GET /authorize（public client、PKCE、scope）
  K-->>U: ログインと同意のあと redirect_uri?code=...
  U->>W: dpop --method POST --url .../token
  U->>K: POST /token（DPoP ヘッダー）
  K-->>U: access_token（token_type DPoP）
  U->>K: POST /nonce
  K-->>U: c_nonce
  U->>W: proof --aud <public_base_url> --nonce <c_nonce>
  U->>W: dpop --method POST --url .../credential --access-token <token>
  U->>K: POST /credential（Authorization: DPoP、DPoP ヘッダー、proofs.jwt）
  K-->>U: credentials[0].credential
  U->>W: show <credential>
```

## 4. コンポーネント間の契約

- ガイドは `wallet_proofs` を §5.2 のコマンドラインで呼ぶ。ガイドでは一度ビルドして、そのバイナリーを使う。

  ```sh
  cargo build --release -p komainu --example wallet_proofs
  export PATH="$PWD/target/release/examples:$PATH"
  ```

- ガイドの見出しは §5.1 の表のとおりにする（アンカーは README、getting-started、サイトから参照される）。§10 の見出しは、サイトの `guide-sections.ts` の `encrypted-credentials` の `headings` と一致させる。

## 5. コンポーネント詳細

### 5.1 ガイド `docs/credential-issuance.md`

- 題名: `# Issuing Credentials with komainu`
- 冒頭の段落（題名の直後）: 何のガイドか（`komainu-server` を OpenID4VCI 1.0 の Credential Issuer として動かし、ウォレットに SD-JWT VC と mDL を発行する）と、ローカルの http で試すためのものであること。

各節の見出しと内容。見出しは一字一句このとおりにする。

| 見出し | 内容 | 確かめること（T2） |
|---|---|---|
| `## 1. Overview` | komainu が 1 つのプロセスで認可サーバーと Credential Issuer を兼ねること。サーバーが出すエンドポイント（`/.well-known/openid-credential-issuer`、`/nonce`、`/credential`、`/credential-offer/{id}`、任意で Deferred、Notification、`/status-lists/{id}`）。発行の流れ（§3.2 の図を文で）。サーバーは authorization code の流れだけで、Pre-Authorized Code は §13。HAIP への準拠表 [docs/security/haip.md](../../../security/haip.md) と [docs/security/oid4vci.md](../../../security/oid4vci.md) へのリンク | — |
| `## 2. Before you start` | getting-started の §1〜§4 を終えていること（PostgreSQL、ビルド、`komainu.toml`、`migrate`、ユーザー `alice`）。コマンドは getting-started と同じくリポジトリの根で実行し、`komainu.toml` もそこに置く。`signing.encryption_key` を `export KOMAINU_SIGNING__ENCRYPTION_KEY=$(komainu key generate-encryption-key)` で設定する（発行者の鍵がこれで封印される。getting-started の §7 へリンク）。この変数と §4 の秘密の変数は、`komainu serve` を動かすシェルと CLI を実行するシェルの両方に要ること。設定を変えたら `komainu serve` を起動し直すこと。`jq` と `openssl` が要ること。`wallet_proofs` のビルド（§4 のコマンド。PATH は `$PWD` から作るので、リポジトリの根で実行する） | コマンドが通る |
| `## 3. Issuer keys and certificates` | getting-started の「Issuer keys」の内容を移す（鍵はストアで作って CSR を出し、CA の証明書を取り付ける。`[credential_keys]`、`create`、`attach-cert`、`list`、`revoke`、状態、終了コード、失効は確かめないこと、ローテーションしないこと）。続けてローカル用のテスト CA を openssl で 1 つ作る。この CA は §9 の mdoc にもそのまま使えるよう、最初から IACA の形にする（主体者名に `C=JP`、`basicConstraints=critical,CA:TRUE,pathlen:0`、`keyUsage=critical,keyCertSign,cRLSign`、`subjectKeyIdentifier=hash`、`issuerAltName`、`crlDistributionPoints`）。`komainu.toml` に `[credential_keys] sd_jwt_vc_trust_anchors = "<CA の PEM>"` を足し（`attach-cert` は用途の信頼アンカーがないと終了コード 2 のため、この節で足す）、`credential-key create --usage sd-jwt-vc --subject "CN=...,O=...,C=JP"` の CSR に CA で署名する（`keyUsage=critical,digitalSignature`、`subjectKeyIdentifier=hash`、`authorityKeyIdentifier=keyid`、`-days 365`）。`notBefore` についての一文（§2.5）。本番では自分の CA を使うと明記する。mdoc の鍵は §9 | `credential-key list` で `sd-jwt-vc` の鍵が `active` |
| `## 4. Configure the Credential Issuer` | §3 の設定に足す設定の全体: `[clients] allow_public = true`、`[credential_issuer]`（`display_name`。`issuer_state_secret` と `nonce_secret` は `komainu key generate-encryption-key` で作り、環境変数 `KOMAINU_CREDENTIAL_ISSUER__ISSUER_STATE_SECRET`、`KOMAINU_CREDENTIAL_ISSUER__NONCE_SECRET` で渡す）、`[[credential_issuer.configurations]]`（`id = "pid"`、`format = "dc+sd-jwt"`、`vct = "urn:example:pid:1"`、`scope = "pid"`、`proof_signing_algs = ["ES256"]`、`display_name`、`claims` は `given_name`・`family_name`・`birthdate`）、`[[scopes]]` に `pid`。各項目の意味を一行ずつ。設定の誤りは終了コード 2 で起動しないこと。`komainu serve` を起動し、`curl -s http://localhost:8080/.well-known/openid-credential-issuer \| jq` で `credential_configurations_supported.pid` を確かめる | メタデータに `pid` が出る |
| `## 5. Store the claims` | `credential-data set --user alice --configuration pid` に標準入力で JSON（`given_name`・`family_name`・`birthdate`）を渡す。SD-JWT VC のクレームの規則（トップレベルに置けない名前、すべて選択的開示、`sub` を付けない）。`show`、`list`、`delete`（`show`・`ready`・`delete` は `--user` と `--configuration` が要る）。`--pending` と `ready` は §11 の Deferred で扱う | `credential-data list --user alice` に `pid` と `ready=true` の行が出る |
| `## 6. Register the wallet` | `client create --name wallet --type public --redirect-uri https://localhost:3000/callback --grant-type authorization_code --scope pid --dpop-bound-access-tokens true --access-token-audience http://localhost:8080/credential`。`--skip-consent` は付けない（§7 で同意画面が出る）。各オプションの理由（DPoP 必須、audience）。`authorization_details` で求めるなら `--authorization-details-types openid_credential` も要ること（`openid_credential` の型は `[credential_issuer]` で自動で定義され、`[[authorization_details_types]]` に書くと設定の誤りになること） | `client_id` が出る |
| `## 7. Issue a Credential` | ウォレットの鍵を 2 つ作る（`wallet_proofs key > dpop.pem`、`wallet_proofs key > holder.pem`）。PKCE と `/authorize` の URL、ブラウザーでのログインと同意、`code` の写し方。`/token` に DPoP proof を付けて送る（`token_type` が `DPoP`）。`POST /nonce` で `c_nonce`。`wallet_proofs proof --key holder.pem` で proof を作り、`POST /credential` に `{"credential_configuration_id":"pid","proofs":{"jwt":[...]}}` を `Authorization: DPoP <token>` と DPoP proof（`--access-token` 付き）で送る。応答の形（`credentials[].credential`）と `wallet_proofs show` の出力。よくある失敗（`invalid_dpop_proof`、`invalid_nonce`、`credential_request_denied` とその原因）の短い表。エラーの名前と原因は、実際に起こして確かめたものだけを載せる | 200 と、F-1 の `show` の条件 |
| `## 8. Start from a Credential Offer` | `credential-offer create --configuration pid` の出力（by value の `openid-credential-offer://` URI）と、`--output json` の形（`{"uri": ..., "offer": {"credential_issuer", "credential_configuration_ids", "grants": {"authorization_code": {"issuer_state"}}}}`）。`ISSUER_STATE=$(komainu credential-offer create --configuration pid --output json \| jq -r .offer.grants.authorization_code.issuer_state)` で取り出し、§7 の URL に `&issuer_state=...`（URL エンコード）を足す。`issuer_state_secret` がないと CLI が終了コード 2 になること。`--by-reference` と `offer_ttl_secs`、`GET /credential-offer/{id}`。by reference の URI はウォレットが https を求めること（ローカルの http では取得の確認だけ）。Pre-Authorized Code はサーバーにないこと（§13） | `issuer_state` 付きで発行できる。`GET /credential-offer/{id}` が Offer を返す |
| `## 9. Add an mDL (mdoc)` | `[credential_keys] mdoc_trust_anchors` に §3 の CA の PEM を足す。DS 証明書に要る拡張（Annex B.1.4: IACA が直接発行、457 日以下、主体者名の `countryName` が IACA と同じ（`--subject` に `C=JP`）、`authorityKeyIdentifier` が IACA の `subjectKeyIdentifier` と一致、`subjectKeyIdentifier`、`keyUsage` critical で `digitalSignature` だけ、`extKeyUsage` critical で `1.0.18013.5.1.2`、`cRLDistributionPoints`、`issuerAltName`）と、それを満たす openssl の手順。`mso_mdoc` の構成（`id = "mdl"`、`doctype = "org.iso.18013.5.1.mDL"`、`scope = "mdl"`、`proof_signing_algs = ["ES256"]`、claims の path は `[namespace, element]`）。`[[scopes]]` に `mdl` を足し、`komainu client update <client_id> --scope "pid mdl"` でウォレットに許す。クレームの JSON（`{"org.iso.18013.5.1": {...}}`、`$full_date`、`$bytes`）。§7 と同じ流れで `scope=mdl` を求め、`credential_configuration_id = "mdl"` で発行する。応答は base64url の IssuerSigned で、`show` は SD-JWT VC だけに対応すること。本番では Table 20 の必須要素をすべて入れること | `attach-cert` が通り、`mdl` で 200 |
| `## 10. Encrypt Credential Requests and Responses` | getting-started の暗号化の節の内容を移す。対応する値の表と、対応しない値、エラーは節の先頭に置く。`### On the server`（`wallet_proofs key` と `wallet_proofs jwk --private --alg ECDH-ES --use enc --kid ...` と jq で JWK Set のファイルを作り `[credential_issuer.request_encryption] keys` に指定、`response_encryption`、`zip_values` の注意、`required`。断片の `required` は `false` にする。暗号化した要求を作り、応答を復号するのはウォレットやライブラリーの役目で、ガイドでは実際には送らない）と `### In a library`（`credential-key create --usage request-encryption`、`RequestEncryption`・`ResponseEncryption` のコード、鍵のローテーション）に分ける。この節の中からは同じガイドの他の節へ Markdown のリンクを張らない（サイトではこの節だけが 1 ページになり、ページ内のアンカーが切れるため）。「section 3」のように文で示す。他の文書へのリンクはよい | `### On the server` の設定で起動し、メタデータに `credential_request_encryption`（`jwks` に作った `kid`）と `credential_response_encryption` が出る |
| `## 11. Other optional features` | `###` で 1 つずつ、設定の断片と使い方を短く。`### Batch issuance`（`batch_size`、proof を複数送る）、`### Deferred issuance`（`deferred = true`、`credential-data set --pending`、`ready`、`transaction_id` と Deferred エンドポイント）、`### Notification`（`notification = true`、ログに出るだけ）、`### Token Status List`（`[credential_issuer.status_list]`、`status_list_trust_anchors` に §3 の CA、`credential-key create --usage status-list` と `attach-cert`、`credential-status list` と `set`、`/status-lists/{id}`）、`### Key Attestation`（`key_attestation_trust_anchors`、構成の `key_attestations` が `optional` と `required`、`proof_signing_algs` が要ること、`key_storage`、`user_authentication`）、`### Issuance time`（`issuance_time`、`issuance_time_secs`、署名証明書の `notBefore` との関係）。詳しくは `config/komainu.example.toml` と準拠表へ | 断片で起動し、メタデータに `batch_credential_issuance`（`batch_size = 2`）、`deferred_credential_endpoint`、`notification_endpoint` が出る。断片は 1 つずつ足して確かめ、Batch、Deferred、Notification、Status List は残してよい。Key Attestation は `key_attestations = "required"` とアンカーに §3 の CA の PEM を入れて構成の `proof_types_supported.jwt.key_attestations_required` が出ることを見て、確かめたら設定を戻す。Status List は鍵を作って証明書を取り付け、§7 の手順で発行し直したあと、`credential-status list --user alice` が行を出す |
| `## 12. HAIP` | HAIP 1.0 に合わせるときに §4 から変えること: https の `public_base_url`、`[oauth] require_pushed_authorization_requests = true`、Wallet Attestation（`[wallet_attestation]` と `client create --type confidential --auth-method attest_jwt_client_auth --client-id ...`。getting-started の節へリンク）、`[dpop] nonce_secret`、Key Attestation、暗号化、Status List、mDL の必須要素と CRL。手本として `conformance/vci/komainu.toml` と [docs/conformance/oid4vci.md](../../../conformance/oid4vci.md)、準拠表 [docs/security/haip.md](../../../security/haip.md) へ。https、Wallet Attestation、CRL は参照用で、手元では確かめない（適合テストが確かめる） | `[oauth] require_pushed_authorization_requests = true` と `[dpop] nonce_secret`（環境変数）を足して起動し、AS メタデータに `require_pushed_authorization_requests: true` が出て、`POST /token` に `grant_type=authorization_code&code=x&client_id=<§6 の client_id>&redirect_uri=https://localhost:3000/callback&code_verifier=x` と nonce のない DPoP proof を送ると `use_dpop_nonce` と `DPoP-Nonce` が返る（実行して確かめた形をガイドに載せる）。確かめたらこの節の設定を戻す |
| `## 13. Embedding as a library` | crate の分担（`komainu-vci` は HTTP を持たない発行の中心、`komainu-vc-http` は axum の Router、`komainu-vc-postgres` は保存先）、facade の feature（`vci`、`mdoc`、`status-list`）、examples と実行コマンド（`cargo run -p komainu --example pre_authorized_offer --features vci` は Pre-Authorized Code と `tx_code` と QR、`cargo run -p komainu --example mdoc_issuance --features mdoc,test-util`）、各 crate の README へのリンク | 2 つの example のコマンドが動く（`pre_authorized_offer` は起動して Offer の URI を出す、`mdoc_issuance` は発行結果を出して終わる） |

書き方:

- コマンドは、読み手がそのまま貼れる形にする。前の手順の出力は shell の変数に入れて次で使う（例: `TOKEN=$(... \| jq -r .access_token)`）。ブラウザーの手順だけは、`CODE` を手で設定する。
- 応答の例は、実際に得た出力を短く切って載せる（秘密や長い値は `...` にする）。
- 各節の終わりに、確かめ方（どのコマンドで何が見えれば成功か）を一文で書く。

### 5.2 `wallet_proofs` example

- 配置: `crates/komainu/examples/wallet_proofs.rs`。`crates/komainu/Cargo.toml` に `[[example]] name = "wallet_proofs"`、`required-features = ["std"]`、`test = true` を足す。新しい依存は足さない。乱数は `komainu::adapter_std::OsSecureRandom` と `komainu::application::port::SecureRandom::fill_bytes`（そのため `std`）、base64url と JSON は dev-dependencies の `base64` と `serde_json`、鍵と JWS は `komainu::jose` を使う。
- 冒頭の doc コメント: ローカルで試すためのウォレット側の補助であり、ウォレットの実装ではないこと。`show` は署名を検証しないこと。ガイドへのリンクと実行例。
- 引数の解析は手で書く（clap を足さない）。`--help` は持たない。

コマンドライン:

```text
wallet_proofs key
wallet_proofs jwk --key FILE [--kid KID] [--alg ALG] [--use USE] [--private]
wallet_proofs dpop --key FILE --method METHOD --url URL [--access-token TOKEN] [--nonce NONCE]
wallet_proofs proof --key FILE --aud ISSUER --nonce C_NONCE [--iss CLIENT_ID]
wallet_proofs show CREDENTIAL
```

| サブコマンド | 出力（標準出力、末尾に改行） | 内容 |
|---|---|---|
| `key` | ES256（P-256）の秘密鍵の PKCS#8 PEM | `SigningKey::generate_es256` と `to_pkcs8_pem` |
| `jwk` | JWK の JSON（1 行） | `kty`、`crv`、`x`、`y`。`--private` で `d` を足す。`--kid`、`--alg`、`--use` を指定したときだけ、その値のメンバーを足す（値は検査しない。`VerifyingKey::to_jwk` が出す `use: "sig"` と `alg: "ES256"` は消す）。`d` は、鍵の PKCS#8 DER（`to_pkcs8_der`）の中の `04 20`（OCTET STRING、32 バイト）に続く 32 バイトとする（サーバーの `P256_PKCS8_PREFIX` と同じ前提。`04 20` が見つからないか 32 バイトが取れなければ `Failure`）。ガイドでは §10 のサーバーの JWK Set（`jq -n --argjson k "$(...)" '{keys:[$k]}'`）に使う |
| `dpop` | DPoP proof の compact JWS | ヘッダー `typ: "dpop+jwt"`、`alg: "ES256"`、`jwk`（公開鍵だけ）。クレーム `jti`（OS の乱数 16 バイトの base64url）、`htm`、`htu`、`iat`（今の UNIX 秒）、`--access-token` があれば `ath`（`komainu::jose::dpop::access_token_hash`）、`--nonce` があれば `nonce` |
| `proof` | Credential の proof の compact JWS | ヘッダー `typ: "openid4vci-proof+jwt"`、`alg: "ES256"`、`jwk`。クレーム `aud`、`iat`、`nonce`、`--iss` があれば `iss` |
| `show` | JSON（整形） | 引数を SD-JWT（`~` 区切り）として読み、`{"header": <発行者 JWT のヘッダー>, "payload": <ペイロード>, "disclosures": [<disclosure を base64url で解いた JSON 配列をそのまま>, ...]}` を出す。disclosure は 3 要素（オブジェクトのプロパティ）も 2 要素（配列の要素）もそのまま出す。末尾の空の要素と Key Binding JWT は無視する。署名は検証しない |

- `--key` のファイルは `key` が出した PEM（PKCS#8）である。読んだ鍵の `algorithm()` が ES256 でなければエラーにする。`htu` と `aud` は渡された文字列をそのまま入れる。
- 署名は `komainu::jose::jws::sign` と `SignOptions::new().typ(..).embed_jwk()` を使う。
- 形: `fn run(args: &[String]) -> Result<String, Error>`（`args` はプログラム名を除いた引数、`Ok` は標準出力に出す文字列）と `enum Error { Usage, Failure(String) }`。`main` は `Usage` を使い方の表示と終了コード 2 に、`Failure` を一行の表示と終了コード 1 に写す。

エラー:

| 状況 | 終了コード | 標準エラー |
|---|---|---|
| 引数がない、知らないサブコマンドやオプション（`--help` を含む）、必須のオプションがない、値のないオプション | 2 | 使い方（上のコマンドライン）と、`show` は署名を検証しないという一行 |
| 鍵のファイルが読めない、PEM が PKCS#8 でない、鍵が ES256 でない | 1 | 原因の一行 |
| `show` の引数が SD-JWT として読めない（`~` がない、base64url や JSON として不正） | 1 | 原因の一行 |

受け入れ条件（example の中の `#[cfg(test)]` のテストで `run` を直接呼んで確かめる）:

- `key` の PEM をファイルに書き、それを `--key` に渡して作った `dpop` の JWS は、`komainu::jose::jws::verify_embedded_jwk` で検証でき、`typ` が `dpop+jwt`、クレームに `htm`、`htu`、`iat`、`jti` がある。`--access-token T` を付けると `ath` が `access_token_hash(T)` に等しい。付けなければ `ath` がない。
- `proof` の JWS は `verify_embedded_jwk` で検証でき、`typ` が `openid4vci-proof+jwt`、`aud` と `nonce` が渡した値で、`--iss` がなければ `iss` がない。
- 2 回作った `dpop` の `jti` は異なる。
- `jwk --private --kid k1 --alg ECDH-ES --use enc` の出力は `kty: "EC"`、`crv: "P-256"`、`x`、`y`、`d`、`kid: "k1"`、`alg: "ECDH-ES"`、`use: "enc"` を持ち、`--private` なしでは `d` を持たない。`x`・`y` は `dpop` のヘッダーの `jwk` と同じ。オプションなしの出力のメンバーは `kty`、`crv`、`x`、`y` だけ。`d` を `from_p256_coordinates` などで確かめる必要はないが、`d` の base64url を解くと 32 バイトである。
- `show` は、テストで組み立てた SD-JWT（ヘッダー、ペイロード、3 要素と 2 要素の disclosure）から、同じ header、payload、disclosures を出す。`~` のない文字列は `Failure` になる。
- 必須のオプションがない、知らないサブコマンド、`--help` は `Usage` になる。RSA の鍵の PEM（テストの中で `SigningKey::generate_rsa` と `to_pkcs8_pem` で作る）を `--key` に渡すと `Failure` になる。

### 5.3 既存文書の整理とサイト

- `docs/getting-started.md`
  - 「Issuer keys for mdoc and SD-JWT VC (optional)」と「Encrypted Credential Requests and Responses (optional)」の節を消し、その位置に `## Issuing Credentials` の節を 1 つ置く。中身は 2〜3 文: `komainu serve` が `[credential_issuer]` で Credential Issuer になること、鍵、設定、暗号化はガイドにあること、リンク。
  - 「DPoP (optional)」と「Wallet Attestation (optional)」と「Rich authorization requests (optional)」の節の末尾に、Credential Issuer での使い方はガイドの該当節にあると一文で足す（RAR は `openid_credential` の型について）。
- README
  - `What is supported` の mdoc の項の「A library: `komainu-server` does not serve the endpoint」など、サーバーが発行しないと読める記述を直す。同じ項の鍵の手順を指す `(see [Getting started](docs/getting-started.md))` をガイドの §3 に付け替える。暗号化の項のリンクをガイドの §10 に付け替える。
  - 「To protect an MCP server ... see docs/mcp.md」の次に、「To issue Credentials with `komainu-server`, see [docs/credential-issuance.md](docs/credential-issuance.md).」を足す。
  - `Command line` を実物（`komainu <command> --help`）に合わせて直す。少なくとも次を載せる: `client create` の行の `[--dpop-bound-access-tokens true|false]`、`credential-key create --usage USAGE [--subject DN] [--format text|json]`、`credential-key attach-cert KID --chain FILE`、`credential-key list [--format text|json] | revoke KID`（今の `--usage request-encryption` の行を置き換える）、`credential-data set --user NAME --configuration ID [--pending]`（JSON は標準入力）、`credential-data show | ready | delete --user NAME --configuration ID`、`credential-data list [--user NAME]`、`credential-offer create --configuration ID... [--by-reference] [--output uri|json]`、`credential-status list --user NAME [--configuration ID]`、`credential-status set --list ID --index N --status valid|invalid|suspended`。
  - `Embedding as a library` の examples に `wallet_proofs` は足さない（ガイド用の補助のため）。
- 移した節を指すリンク（README、`docs/security/oid4vci.md` など）を、ガイドの節に付け替える。対象は T3 の完了条件の grep で拾う。`docs/design/` の中は、過去の記録として残す。
- `CHANGELOG.md` の `[Unreleased]`: `### Added` にガイド `docs/credential-issuance.md` と example `wallet_proofs` を 1 項目で、`### Changed` に getting-started の 2 つの節がガイドに移ったことを 1 項目で書く（`### Changed` がなければ作る）。
- サイト
  - `site/src/lib/guide-sections.ts` の `encrypted-credentials` を、`source: 'docs/credential-issuance.md'`、`headings: ['10. Encrypt Credential Requests and Responses']` にする。題名はそのまま。冒頭のコメントの元文書の列挙に `docs/credential-issuance.md` を足す。
  - `site/src/i18n/doc-headings.ts` から `'Encrypted Credential Requests and Responses (optional)'` を消し、§10 の中の見出しの訳 `'On the server': 'サーバーで'`、`'In a library': 'ライブラリーで'` を足す（`## 10.` の見出し自体はページに描画されないので、訳は要らない）。§10 の中の見出しはこの 2 つだけにする。
  - `site/src/lib/markdown.ts` は変えない。§10 からガイドの他の節へリンクを張らない（§5.1）ので、ページ内のアンカー切れは起きない。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2 --> T3
```

3 つのタスクは同じ PR に入れる。T2 を終えた時点では getting-started とガイドに同じ内容が重なるが、T3 で解消する。

### T1. `wallet_proofs` example

- 依存: なし
- 対象: `crates/komainu/examples/wallet_proofs.rs`（新規）、`crates/komainu/Cargo.toml`
- 内容: §5.2 を実装する。F-7
- 完了条件: §5.2 の受け入れ条件のテストが通る。`cargo run -p komainu --example wallet_proofs -- key` が PEM を出し、引数なしで終了コード 2
- 検証:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`
  - `cargo test -p komainu --example wallet_proofs`

### T2. ガイドを書き、手順を動かして確かめる

- 依存: T1
- 対象: `docs/credential-issuance.md`（新規）
- 内容: §5.1 の章立てで書く。getting-started の 2 つの節の内容をこのガイドに移して書き直す（getting-started からの削除は T3）。F-1〜F-6、N-1、N-2、N-4
- 完了条件: §5.1 の表の「確かめること」がすべて成り立つことを、ガイドのコマンドを実際に実行して確かめた。実行したコマンドと主な出力を scratchpad に記録し、その要約を報告に書く（PR 本文に載せる）。実行して分かった食い違い（出力の形、エラーの文言、必要な設定）はガイドに反映した
- 検証:
  - Docker で新しい PostgreSQL を起動し（getting-started の Requirements のコマンド。ポートやコンテナー名が既存と衝突するなら変えてよい）、リポジトリの根で `cargo build --release` のあと、getting-started の §2〜§4 とガイドの §2〜§9 のコマンドを順に実行する。`komainu.toml` と生成するファイルはリポジトリの根に置き、終わったら消す（コミットしない。T3 の完了条件の `git status` で確かめる）。ブラウザーの手順は curl のクッキーで代える（§2.5）
  - §10〜§13 の「確かめること」を確かめる
  - 終わったら、起動したコンテナーとサーバーを止める

### T3. 既存文書の整理、リンク、サイト、CHANGELOG

- 依存: T2
- 対象: `docs/getting-started.md`、`README.md`、`docs/security/*.md`（リンクのあるもの）、`CHANGELOG.md`、`site/src/lib/guide-sections.ts`、`site/src/i18n/doc-headings.ts`
- 内容: §5.3 を行う。F-4（getting-started 側）、F-8、N-3
- 完了条件: `grep -rn "issuer-keys-for-mdoc\|encrypted-credential-requests-and-responses-optional" --include=*.md --include=*.ts . | grep -v node_modules | grep -v docs/design` が 0 件。F-8 の目視の確認をした。README と getting-started に古い記述がない。`git status --short` に、§6 の各タスクの対象以外のファイル（T2 で作った `komainu.toml`、鍵、PEM など）がない。サイトのビルドとリンク検査が通り、`encrypted-credentials` のページがガイドの §10 の内容で出る
- 検証:
  - `cd site && npm ci && npm run build && npm run check:links`
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`
  - `cargo nextest run --workspace --features pg-tests`（なければ `cargo test`）
  - `cargo test --doc --workspace --features pg-tests`

## 7. 未決事項

なし。
