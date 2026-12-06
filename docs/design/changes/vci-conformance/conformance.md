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
  Dockerfile.runtime        # komainu とスイートのスクリプトを動かすイメージ（RUNTIME_IMAGE に ca-certificates と python3 を足す）
  claims/sdjwt.json         # SD-JWT VC のテストユーザーのクレーム
  claims/mdoc.json          # mdoc のテストユーザーのクレーム（org.iso.18013.5.1）
  plans/haip.json           # スイートの設定 JSON のひな形 1 つ（@name@ を run.sh が埋める。SD-JWT VC と mdoc で共用）
  run.sh                    # 入口
  lib/pki.sh                # テスト用 CA、証明書の生成（openssl）
  lib/jwk.py                # PEM の鍵と証明書を JWK（x5c 付き）にする（python3 標準ライブラリと openssl）
  lib/render.py             # ひな形の埋め込み（python3 標準ライブラリだけ）
  lib/deliver_offers.py     # issuer_initiated のオファーの受け渡し（python3 標準ライブラリだけ）
  versions.env              # スイートのイメージのタグとリポジトリのコミット
```

`conformance/vci/.work/`（生成物）は `.gitignore` に入れる。

### `run.sh`

```text
conformance/vci/run.sh <plan> [--keep|--down]
  <plan>: haip-sdjwt-wallet | haip-sdjwt-issuer | haip-mdoc-wallet | haip-mdoc-issuer | all
  --keep: 終わってもコンテナを止めない（調べるため）
  --down: 前の実行のコンテナとボリュームを片付ける
環境変数:
  KOMAINU_BIN     komainu のバイナリ（既定: target/release/komainu。なければ cargo build --release -p komainu-server）
  RUNTIME_IMAGE   komainu を動かすイメージ（既定 ubuntu:24.04。バイナリの glibc に合わせる）
  OFFER_BY_REFERENCE=1   issuer_initiated で credential_offer_uri 形式（`--by-reference`）のオファーを渡す
  EXPECTED_FAILURES=FILE  run-test-plan.py の --expected-failures-file（.work/plans/ にコピーして runner に渡す）
  CONFORMANCE_MAX_CONSECUTIVE_FAILURES  compose.yml で 1000 にしている（既定 3 だと連続失敗でスイートが打ち切る。全モジュールの一覧を出すため）
終了コード: 0 `run-test-plan.py` が成功、1 `run-test-plan.py` が失敗を報告（想定外の失敗・警告・スキップを含む）、
2 環境の失敗（イメージ、PKI、komainu の準備、ひな形の埋め込みなど、プランの実行より前後の段階。`set -Eeuo pipefail` と ERR トラップで拾う）
```

`<plan>` とスイートのバリアントの対応:

| plan | credential_format | vci_authorization_code_flow_variant | 設定 JSON |
|------|-------------------|-------------------------------------|-----------|
| haip-sdjwt-wallet | sd_jwt_vc | wallet_initiated | haip.json |
| haip-sdjwt-issuer | sd_jwt_vc | issuer_initiated | haip.json |
| haip-mdoc-wallet | mdoc | wallet_initiated | haip.json |
| haip-mdoc-issuer | mdoc | issuer_initiated | haip.json |

ほかのバリアントは固定: `fapi_profile=vci_haip`（プランの既定）、`client_auth_type=client_attestation`、
`sender_constrain=dpop`、`vci_grant_type=authorization_code`、`authorization_request_type=simple`。
`vci_credential_encryption` は指定しない（プランが自分で決め、暗号化なしと暗号化ありの両方のモジュールを走らせる。指定すると
スイートが「プランが既に決めている」と断る）。

## 振る舞い

### `run.sh` の手順

1. `versions.env` を読む。スイートのリポジトリを `SUITE_COMMIT` で `.work/suite/` に浅く取り（`scripts/` だけ使う）、
   スクリプトは komainu と同じ compose ネットワークの `runner` コンテナ（`Dockerfile.runtime`）で動かす。スイートの
   `scripts/requirements.txt` は `httpx` と `pyparsing` だけで、`runner` は Ubuntu のパッケージで入れる（venv は使わない）。
   ホストの 8443 を他のプロセスが使っていても動くよう、ホストにポートを公開しない。
2. `lib/pki.sh` で `.work/pki/` に作る（既にあれば使い回す）:
   - TLS: CA と `komainu.test` のサーバー証明書（Caddy 用）。CA をスイートのイメージの `cacerts` に足して JKS にし、スイートの JVM に渡す（`JAVA_EXTRA_ARGS=-Djavax.net.ssl.trustStore=...`。
     スイートのブラウザ（HtmlUnit）が `https://komainu.test` を検証するため。API 呼び出しは検証しない）
   - Credential 発行: CA（komainu の `[credential_keys]` とスイートの `credential.trust_anchor_pem`、`status_list_trust_anchor_pem`）
   - Wallet Attestation／Key Attestation: wallet 用の CA を 1 つ作り、その CA が署名した鍵と証明書（葉）を 2 つ作る →
     スイートの `client_attestation.attester_jwks`、`key_attestation_jwks`（`x5c` は葉）、komainu の `[wallet_attestation.clients]`
     と `key_attestation_trust_anchors`（CA）。自己署名の葉をそのまま信頼の起点にすると komainu は `invalid_client` にする
     （信頼の起点は CA でなければならない）
   - クライアント 2 つ分の DPoP 用でない鍵（スイートの `client.jwks`、`client2.jwks`。ウォレットインスタンスの鍵）
   - Credential Request 暗号化の鍵（JWK Set、komainu の `request_encryption.keys`。`response_encryption` を有効にするには
     `request_encryption` も要る。Response の鍵はウォレットのもので、設定には置かない）
3. `docker compose up -d`（`compose.yml`）。スイートの起動（`/api/runner/available` が 200）と komainu の `/health`（ops 側）を待つ。
4. komainu の準備（`docker compose exec komainu komainu ...`）:
   - `migrate`
   - `credential-key create --usage sd-jwt-vc --subject ...` → CSR を CA で署名 → `credential-key attach-cert`。`mdoc` も同じ
   - `user create alice`（パスワードは固定の `alice-password`。テスト用）
   - `client create` を 2 つ（client_id は `komainu-conformance-1`、`-2`、`auth_method=attest_jwt_client_auth`、
     `dpop_bound_access_tokens`、`require_pushed_authorization_requests`、`skip_consent`、
     `--access-token-audience https://komainu.test/credential`（Credential Endpoint は aud の完全一致を求める）、redirect URI は
     `https://localhost.emobix.co.uk:8443/test/a/komainu-vci-sdjwt/callback` と `.../komainu-vci-mdoc/callback`（alias）に、
     それぞれ `?dummy1=lorem&dummy2=ipsum` 付きのものも登録する（スイートが redirect URI にクエリを足して PAR に送るため）、scope は構成の scope）
   - `credential-data set --user alice --configuration <id> < claims/<sdjwt|mdoc>.json`
5. `lib/render.py` で `plans/*.json` を埋めて `.work/plans/<plan>.json` に出す（ブラウザ操作は `https://komainu.test/login*` で `username`／`password`
   を入力して `button[type=submit]` を押す。HtmlUnit のタスクの書式はスイートの `vci-issuer-test-config-*.json` に合わせる）
6. issuer_initiated なら `lib/deliver_offers.py` を `runner` コンテナの中でバックグラウンドで動かす（komainu のバイナリが runner にもマウントされているので、
   `komainu --config /etc/komainu/komainu.toml credential-offer create ...` を直接呼ぶ。`docker compose exec` は使わない）
7. スイートの `scripts/run-test-plan.py` に `oid4vci-1_0-issuer-haip-test-plan[<variant>]` と `.work/<plan>.json` を渡す
8. 結果を `.work/results/<plan>/` に出し（ディレクトリは run.sh が先に作る）（スイートのエクスポート）、終了コードを決める。`--keep` でなければ `docker compose down -v`

### `deliver_offers.py`

スイートの API をポーリングし（1 秒間隔、全体の上限は run.sh が決める）、状態が `WAITING` のテストモジュールを見つけたら:

1. `komainu credential-offer create --configuration <id> --output json`（runner 内で直接）。HAIP の issuer プランに by reference を
   求めるモジュールは見つからなかったので、by reference は環境変数 `OFFER_BY_REFERENCE=1` で切り替える（`--by-reference`）
2. `GET https://localhost.emobix.co.uk:8443/test/a/<alias>/credential_offer?<uri のクエリ>` を送る
3. モジュールが `credential_offer` を待つたびに 1 回送る（待ちの回数はスイートのログの `VCIWaitForCredentialOffer` で数える）。
   `oid4vci-1_0-issuer-happy-flow-multiple-clients` は 2 つ目のクライアントのために 2 回目の待ちに入り、1 回だけでは止まるため。
   送れたあとに記録するので、オファーの作成に失敗しても次のポーリングで再試行する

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
`batch_size = 2`、`notification = true`、`deferred = true`、`request_encryption`、`response_encryption`、`[credential_issuer.status_list]`。
`[dpop]` は有効、`[wallet_attestation]` は上の 2 クライアント。秘密（`signing.encryption_key`、`nonce_secret`、
`issuer_state_secret`）は run.sh が乱数で作って環境変数で渡す。

### GitHub Actions（`.github/workflows/conformance-vci.yml`）

- トリガー: `workflow_dispatch`（入力 `plan`、既定 `all`）と `schedule`（週 1 回、月曜 03:00 UTC）
- `plans` ジョブが走らせるプランの一覧を作る（`schedule` と `all` は 4 プラン、単一プランを選んだらそのプランだけ）。
  `conformance` ジョブはその一覧の matrix（`fail-fast: false`、ジョブごとにタイムアウト 90 分）で、プランごとに別ジョブにする。
  理由: プランごとに結果が独立して見え、1 つが落ちても残りを走らせられ、走行時間も分かれる
- ジョブの手順: checkout、Rust ツールチェーン（`ci.yml` と同じ `dtolnay/rust-toolchain@master`、`1.100`）、
  `cargo build --release -p komainu-server`、`conformance/vci/run.sh <plan>`、`.work/results/` をアーティファクトに上げる（失敗時も）
- ランナーは `ubuntu-24.04`。ビルドしたバイナリを `RUNTIME_IMAGE`（`ubuntu:24.04`）で動かすので、glibc をそろえるため。
  `ubuntu-latest` は将来変わり、バイナリが新しい glibc を要求して動かなくなりうる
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
