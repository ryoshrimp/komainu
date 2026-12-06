# 適合テストの環境、手順書、CI

- 責務: OpenID Foundation の適合テストスイート（以下スイート）と komainu-server を手元と CI で立て、HAIP 発行者プランを
  SD-JWT VC／mdoc × wallet_initiated／issuer_initiated で走らせる。公開スイートで走らせる手順を英語で書く。
- 配置: `conformance/vci/`（新規一式）、`.github/workflows/conformance-vci.yml`、`docs/conformance/oid4vci.md`、
  `docs/design/README.md`、`README.md`、`CHANGELOG.md`、`.gitignore`
- 関連要件: F-14〜F-16、N-6

## 公開インターフェース

### ファイル

```text
conformance/vci/
  README.md                 # 1 段落と docs/conformance/oid4vci.md へのリンク（英語）
  compose.yml               # mongo、suite、suite-nginx、postgres、komainu、caddy
  Caddyfile                 # komainu.test:443 → komainu:8080、証明書は run.sh が作る
  komainu.toml              # 適合テスト用の komainu の設定（秘密は環境変数で渡す）
  claims/pid.json           # SD-JWT VC のテストユーザーのクレーム
  claims/mdl.json           # mdoc のテストユーザーのクレーム（org.iso.18013.5.1）
  plans/haip-sdjwt.json     # スイートの設定 JSON のひな形（{{...}} を run.sh が埋める）
  plans/haip-mdoc.json
  run.sh                    # 入口
  lib/pki.sh                # テスト用 CA、証明書、JWK の生成（openssl）
  lib/render.py             # ひな形の埋め込み（python3 標準ライブラリだけ）
  lib/deliver_offers.py     # issuer_initiated のオファーの受け渡し（python3 標準ライブラリだけ）
  versions.env              # スイートのイメージのタグとリポジトリのコミット
```

`conformance/vci/.work/`（生成物）は `.gitignore` に入れる。

### `run.sh`

```text
conformance/vci/run.sh <plan> [--keep]
  <plan>: haip-sdjwt-wallet | haip-sdjwt-issuer | haip-mdoc-wallet | haip-mdoc-issuer | all
  --keep: 終わってもコンテナを止めない（調べるため）
環境変数:
  KOMAINU_BIN     komainu のバイナリ（既定: target/release/komainu。なければ cargo build --release -p komainu-server）
  RUNTIME_IMAGE   komainu を動かすイメージ（既定 ubuntu:24.04。バイナリの glibc に合わせる）
終了コード: 0 全モジュールが PASSED／WARNING／REVIEW／SKIPPED、1 失敗あり、2 環境の失敗
```

`<plan>` とスイートのバリアントの対応:

| plan | credential_format | vci_authorization_code_flow_variant | 設定 JSON |
|------|-------------------|-------------------------------------|-----------|
| haip-sdjwt-wallet | sd_jwt_vc | wallet_initiated | haip-sdjwt.json |
| haip-sdjwt-issuer | sd_jwt_vc | issuer_initiated | haip-sdjwt.json |
| haip-mdoc-wallet | mdoc | wallet_initiated | haip-mdoc.json |
| haip-mdoc-issuer | mdoc | issuer_initiated | haip-mdoc.json |

ほかのバリアントは固定: `fapi_profile=vci_haip`（プランの既定）、`client_auth_type=client_attestation`、
`sender_constrain=dpop`、`vci_grant_type=authorization_code`、`authorization_request_type=simple`、`credential_encryption=plain`。
`credential_encryption=encrypted` は `RUN_ENCRYPTED=1` で同じプランをもう 1 回走らせる（設定の `response_encryption` は常に有効、
`required = false`）。

## 振る舞い

### `run.sh` の手順

1. `versions.env` を読む。スイートのリポジトリを `SUITE_COMMIT` で `.work/suite/` に浅く取り（`scripts/` だけ使う）、
   `pip install -r .work/suite/scripts/requirements.txt` 相当を `.work/venv` に入れる（ファイル名は実装時にリポジトリで確かめる）。
2. `lib/pki.sh` で `.work/pki/` に作る（既にあれば使い回す）:
   - TLS: CA と `komainu.test` のサーバー証明書（Caddy 用）。CA を JKS にしてスイートの JVM に渡す（`JAVA_TOOL_OPTIONS=-Djavax.net.ssl.trustStore=...`）
   - Credential 発行: CA（komainu の `[credential_keys]` とスイートの `credential.trust_anchor_pem`、`status_list_trust_anchor_pem`）
   - Wallet Attestation: 発行者の鍵と自己署名証明書 → スイートの `client_attestation.attester_jwks`（`x5c` 付き）、komainu の `[wallet_attestation.clients]`
   - Key Attestation: 鍵と自己署名証明書 → スイートの `client_attestation.key_attestation_jwks`、komainu の `key_attestation_trust_anchors`
   - クライアント 2 つ分の DPoP 用でない鍵（スイートの `client.jwks`、`client2.jwks`。ウォレットインスタンスの鍵）
   - Credential Response 暗号化の鍵（JWK Set、komainu の `response_encryption.keys`）
3. `docker compose up -d`（`compose.yml`）。スイートの起動（`/api/runner/available` が 200）と komainu の `/health`（ops 側）を待つ。
4. komainu の準備（`docker compose exec komainu komainu ...`）:
   - `migrate`
   - `credential-key create --usage sd-jwt-vc --subject ...` → CSR を CA で署名 → `credential-key attach-cert`。`mdoc` も同じ
   - `user create conformance`（パスワードは run.sh の乱数）
   - `client create` を 2 つ（client_id は `https://wallet.conformance.test/1`、`/2`、`auth_method=attest_jwt_client_auth`、
     `dpop_bound_access_tokens`、`require_pushed_authorization_requests`、`skip_consent`、
     `--access-token-audience https://komainu.test/credential`（Credential Endpoint は aud の完全一致を求める）、redirect URI は
     `https://localhost.emobix.co.uk:8443/test/a/komainu-<plan>/callback`、scope は構成の scope）
   - `credential-data set --user conformance --configuration <id> < claims/<pid|mdl>.json`
5. `lib/render.py` で `plans/*.json` を埋めて `.work/<plan>.json` に出す（ブラウザ操作はログイン画面の `username`／`password` を
   入力して送信する。HtmlUnit のタスクの書式はスイートの `vci-issuer-test-config-*.json` に合わせる）
6. issuer_initiated なら `lib/deliver_offers.py` をバックグラウンドで動かす
7. スイートの `scripts/run-test-plan.py` に `oid4vci-1_0-issuer-haip-test-plan[<variant>]` と `.work/<plan>.json` を渡す
8. 結果を `.work/results/<plan>/` に出し（スイートのエクスポート）、終了コードを決める。`--keep` でなければ `docker compose down -v`

### `deliver_offers.py`

スイートの API をポーリングし（1 秒間隔、全体の上限は run.sh が決める）、状態が `WAITING` のテストモジュールを見つけたら:

1. `docker compose exec -T komainu komainu credential-offer create --configuration <id> --output json`
   （モジュール名が `...ByReference` を含むか、スイートが by reference を求める変種なら `--by-reference`。判定はスイートの
   モジュール一覧に合わせて実装時に決める表で持つ）
2. `GET https://localhost.emobix.co.uk:8443/test/a/<alias>/credential_offer?<uri のクエリ>` を送る
3. 同じモジュールには 1 回だけ送る

### `compose.yml`

- `mongo`、`suite`、`suite-nginx`: スイートの `docker-compose-prebuilt.yml` と同じ構成で、イメージのタグは `versions.env` の
  `SUITE_IMAGE_TAG`。`suite-nginx` にネットワーク別名 `localhost.emobix.co.uk` を付ける（komainu のリダイレクト先をコンテナ内から引けるように）
- `postgres`: `postgres:17`、データは名前付きボリューム
- `komainu`: `${RUNTIME_IMAGE}` にバイナリと `komainu.toml`、`.work/pki` を読み取り専用でマウントし、`komainu serve`
- `caddy`: `caddy:2`、ネットワーク別名 `komainu.test`、`.work/pki` の証明書で TLS 終端
- `public_base_url = "https://komainu.test"`。スイートからは `komainu.test` を caddy に解決する

### `komainu.toml`

`[credential_issuer]` は 2 構成（`eu.europa.ec.eudi.pid.1`（`dc+sd-jwt`、vct `urn:eudi:pid:1`）と
`org.iso.18013.5.1.mDL`（`mso_mdoc`））、`proof_signing_algs = ["ES256"]`、`key_attestations = "optional"`、
`batch_size = 2`、`notification = true`、`deferred = true`、`response_encryption`、`[credential_issuer.status_list]`。
`[dpop]` は有効、`[wallet_attestation]` は上の 2 クライアント。秘密（`signing.encryption_key`、`nonce_secret`、
`issuer_state_secret`）は run.sh が乱数で作って環境変数で渡す。

### GitHub Actions（`.github/workflows/conformance-vci.yml`）

- トリガー: `workflow_dispatch`（入力 `plan`、既定 `all`）と `schedule`（週 1 回、月曜 03:00 UTC）
- ジョブ 1 つ（ubuntu-latest、タイムアウト 90 分）: checkout、Rust ツールチェーン、`cargo build --release -p komainu-server`、
  `conformance/vci/run.sh <plan>`、`.work/results/` をアーティファクトに上げる（失敗時も）
- 必須チェックに入れない（`ci.yml` とは別ファイル。ブランチ保護の設定は変えない）
- 権限は `contents: read` だけ

### 手順書（`docs/conformance/oid4vci.md`、英語）

1. 何をテストできるか（プランとバリアント、上の表）
2. ローカルで走らせる: 必要なもの（Docker、python3、openssl、Rust）、`conformance/vci/run.sh`、結果の見方、`--keep` での調査
3. 公開スイート（https://www.certification.openid.net）で走らせる: komainu を公開 URL で動かし、`komainu.toml` と同等の設定、
   クライアント登録（リダイレクト URI `https://www.certification.openid.net/test/a/<alias>/callback`）、スイートの設定 JSON の書き方、
   issuer_initiated で `credential-offer create` の URI をスイートに渡す方法、スイートの外向き IP（`35.196.44.185`）の許可
4. CI のジョブ（手動実行の方法）
5. 既知の失敗（走らせた結果、komainu の不具合として起こした Issue へのリンク）

`docs/design/README.md` のロードマップにこの変更の行を足す。README.md に手順書へのリンクを足す。

## エラー

- スイートやコンテナが起動しない、準備の CLI が失敗する: 終了コード 2、どの段階かを出す
- 失敗したモジュール: 終了コード 1、モジュール名と結果を一覧で出す

## 設定

`versions.env`:

```sh
SUITE_IMAGE_TAG=<実装時の最新のリリースタグ>
SUITE_COMMIT=<同じリリースのコミット>
```

## 受け入れ条件

- [ ] `bash -n` と `shellcheck`（あれば）が `conformance/vci/*.sh`、`lib/*.sh` で通る
- [ ] `run.sh haip-sdjwt-wallet` が手元で最後まで走り、結果の一覧が出る（全合格は求めない。失敗は Issue にする）
- [ ] `run.sh haip-sdjwt-issuer` でオファーがスイートに渡り、少なくとも 1 つのモジュールが発行まで進む
- [ ] `run.sh haip-mdoc-wallet` が最後まで走る
- [ ] ワークフローが `workflow_dispatch` と `schedule` を持ち、`ci.yml` の必須チェックに影響しない。`actionlint`（あれば）が通る
- [ ] 手順書が `npm run check:links` を通る（サイトに載る場合）
- [ ] 生成物（鍵、証明書）がリポジトリに入らない

## 実装メモ

- スイートの設定 JSON のキーは `vci-issuer-test-config-client_attestation-client-auth-dpop.json`（スイートのリポジトリ）に合わせる。
  主なキー: `alias`、`description`、`vci.credential_issuer_url`、`vci.credential_configuration_id`、`client.client_id`、`client.scope`、
  `client.jwks`、`client2.*`、`client_attestation.issuer`、`client_attestation.attester_jwks`、`client_attestation.key_attestation_jwks`、
  `browser`、`credential.trust_anchor_pem`、`credential.status_list_trust_anchor_pem`
- スイートが komainu の TLS 証明書を検証しない設定で動くなら、JKS の受け渡しは省いてよい（実装時に確かめ、手順書に書く）
