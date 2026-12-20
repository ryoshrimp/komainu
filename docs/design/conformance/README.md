# conformance の設計

- 最終更新: 2026-12-20
- 関連仕様: [OpenID4VCI 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html)、[OpenID4VC HAIP 1.0](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html)、[FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html) 5.3.2.2 Note 3、[FAPI 2.0 Message Signing](https://openid.net/specs/fapi-message-signing-2_0-final.html)、ISO/IEC 18013-5（Table 20、Table B.10、Annex B）、[draft-ietf-oauth-status-list-21](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21) §5.2、OpenID Foundation conformance suite（`oid4vci-1_0-issuer-haip-test-plan`、`fapi2-security-profile-final-test-plan`、`fapi2-message-signing-final-test-plan`）
- 関連 crate: `komainu-server`（テストの対象）。`crates/` のコードは持たない。環境は `conformance/vci/` と `conformance/fapi2/`、共通の部品は `conformance/common/` にある
- 関連する設計書: [credential-issuer のサーバーへの組み込み](../credential-issuer/server.md)、[credential-issuer の発行時刻](../credential-issuer/issuance-time.md)、[credential-issuer の暗号化](../credential-issuer/encryption.md)、[clients の Wallet Attestation](../clients/wallet-attestation.md)、[core の PAR](../core/par.md)、[core §4.4 同意](../core/README.md#44-同意)、[credential-formats の Token Status List](../credential-formats/status-list.md)、[credential-formats の発行者の鍵と証明書](../credential-formats/issuer-keys.md)、チェックリスト [HAIP](../../security/haip.md)

## 1. 概要

`conformance` は、komainu-server を OpenID Foundation の適合テストスイート（以下スイート）に向けて走らせる環境の設計を扱う。スイートがウォレット役になり、komainu-server が Credential Issuer と認可サーバーを兼ねる。環境は 2 つある。OpenID4VCI の環境（`conformance/vci/`）は、HAIP の発行者プラン（`oid4vci-1_0-issuer-haip-test-plan`）を、SD-JWT VC と mdoc の 2 形式、wallet_initiated と issuer_initiated の 2 つの流れの 4 プランで走らせる。FAPI 2.0 の環境（`conformance/fapi2/`）は、スイートが FAPI クライアント役になり、`komainu-resource-server` の example をリソースサーバーにして、FAPI 2.0 Security Profile のプラン（`fapi2-security-profile-final-test-plan`）を認証方式と送信者制約の 4 つの組み合わせで、Message Signing のプラン（`fapi2-message-signing-final-test-plan`）を 1 つ、合わせて 5 つ走らせる（→ [FAPI 2.0 の環境](fapi2.md)）。どちらも手元と GitHub Actions で走らせる。

コードは `crates/` にはなく、`conformance/vci/`（docker compose、設定、テスト用 PKI、実行スクリプト）、`.github/workflows/conformance-vci.yml`、英語の手順書 `docs/conformance/oid4vci.md` にある。FAPI 2.0 の環境は `conformance/fapi2/`、`.github/workflows/conformance-fapi2.yml`、英語の手順書 `docs/conformance/fapi2.md` にあり、2 つの環境が使う共通の部品（スイートの版の固定、runtime イメージ、`render.py`、`jwk.py`、`conditions.py`）は `conformance/common/` にある。手順（走らせ方、結果の見方、公開スイートでの手作業、既知の失敗）は英語の手順書が正で、この設計書は写さない（→ [vci の手順書](../../conformance/oid4vci.md)、[conformance/vci/README.md](../../../conformance/vci/README.md)、[fapi2 の手順書](../../conformance/fapi2.md)、[conformance/fapi2/README.md](../../../conformance/fapi2/README.md)）。この設計書には、環境をそう作った理由と、結果をどう扱うかの判断を書く。

利用者は komainu のメンテナーである。回帰を見つけるために定期的に走らせ、テスト環境が原因の失敗と想定どおりのスキップを除いて、残る失敗が komainu の問題だけになるようにする。

## 2. 責務と範囲

### やっていること

- スイートと komainu-server、Postgres、TLS を終端するプロキシを docker compose で立て、4 プランを `run.sh` 1 つで走らせる。スイートは固定したリリースのイメージとスクリプトを使う
- テスト用 PKI（TLS 用、Credential の発行用、ウォレット用の 3 つの CA と葉の証明書）を作る。CA は版が変わるまで使い回し、発行用 CA の葉と CRL は実行ごとに作り直す。CRL は Caddy で配る
- テスト用のユーザー、クライアント、発行者の鍵、Credential のクレームを、komainu 自身の CLI で用意する
- 想定する失敗・警告とスキップを 2 つの JSON ファイルで `run-test-plan.py` に渡し、想定外の結果だけを失敗にする
- ブラウザ操作で通らない 5 モジュールのブラウザ設定を、モジュールごとに差し替える
- 手動と週 1 回の定期実行のワークフロー。必須チェックには入れない
- FAPI 2.0 の環境（`conformance/fapi2/`）と、その決定（→ [fapi2.md](fapi2.md)）。スイートの版などの共通部品は `conformance/common/` に置き、vci と共有する

### やらないこと

- 非 HAIP の発行者プラン（`oid4vci-1_0-issuer-test-plan`、alpha）の実行（#241）
- OpenID Foundation への認定の申請。HAIP の発行者プランは #242、FAPI 2.0 は未定である（起票予定: C-conformance-1）。手元の実行のブラウザ操作は認定には使えず、公開スイートで手作業の手順が要る（→ [4.5](#45-ブラウザ操作で通らない-5-モジュール)）
- komainu 自身が CRL を作ったり配ったりすること。CRL の署名者は発行用 CA（IACA 相当）で、komainu はその秘密鍵を持たない
- 失効した Document Signer 証明書を CRL に載せる否定系のテスト。発行用 CA の葉は失効を載せないので、CRL は常に空である
- TLS 用とウォレット用の CA の CRL 配布点の配信。スイートはこれらの CRL を取りに行かない。配布点は `http://example.com/komainu-conformance.crl` のままにしている
- 適合テストのための komainu 本体の設定や振る舞いの変更。発行時刻の決め方（→ [credential-issuer の発行時刻](../credential-issuer/issuance-time.md#サーバーの設定)）
- サーバーの CLI での Pre-Authorized Code の Offer の作成（HAIP が authorization_code に固定しているため。→ [credential-issuer のサーバーで対応しないもの](../credential-issuer/server.md#サーバーで対応しないもの)）。Credential 構成のデータベース管理（同じ節）
- HAIP の準拠表（→ チェックリスト [HAIP](../../security/haip.md)）
- FAPI 2.0 の環境で走らせないバリアントと、その理由（→ [fapi2.md](fapi2.md#やらないこと)）

## 3. 構成

この節と §4 の記述は、断りがなければ vci の環境のものである。FAPI 2.0 の環境は、スイートが FAPI クライアント役になり、compose に `resource` サービス（example `fapi_resource_server`）を足し、Caddy が `/resource*` をそのサービスに、それ以外を komainu に振り分ける（→ [fapi2.md](fapi2.md)）。

```mermaid
graph LR
  subgraph compose[docker compose]
    suite[スイート<br/>server + nginx + mongo]
    runner[runner<br/>run-test-plan.py]
    caddy[caddy<br/>komainu.test]
    komainu[komainu serve]
    pg[(postgres)]
  end
  run[run.sh] --> compose
  runner --> suite
  suite -->|HTTPS| caddy
  caddy --> komainu
  komainu --> pg
```

スイートは `localhost.emobix.co.uk`、komainu は `komainu.test`（`public_base_url`）の名前で、どちらも compose のネットワークの中だけで引ける。ホストにポートを公開しないのは、ホストの 8443 を他のプロセスが使っていても動くようにするため。

`conformance/vci/` に、入口の `run.sh`、compose と Caddy の構成、適合テスト用の komainu の設定、テストユーザーのクレーム、スイートの設定 JSON のひな形（共通のブラウザ設定とモジュールごとの `override`）、補助スクリプトとテスト用 PKI の `lib/`、想定する結果の 2 つの JSON がある。スイートのバージョンを固定する `versions.env`、runtime イメージの `Dockerfile.runtime`、`render.py`、`jwk.py`、`conditions.py` は `conformance/common/` にある。ファイルごとの役割と使い方は [conformance/vci/README.md](../../../conformance/vci/README.md) と[手順書](../../conformance/oid4vci.md)が正である。

実行の順は次のとおりである。

1. スイートのスクリプトだけを、固定したコミットで浅く取る
2. テスト用 PKI を（版が合わなければ）作り、CRL を作り直す
3. Postgres とスイートを起動し、komainu の CLI で `migrate`、ユーザー、クライアント、発行者の鍵と証明書、クレームを用意する
4. komainu と Caddy を起動する
5. プランごとに、ひな形を埋めて `run-test-plan.py` に渡す（issuer_initiated では Offer の受け渡しを並行して動かす）
6. 結果を `.work/results/` に書き出し、終了コードを決めて、コンテナを片付ける

`.work/`（鍵、証明書、結果）は git の管理外で、鍵は `.work` の外に出さない。

## 4. 振る舞いの決定

### 4.1 環境と実行

- **プランとバリアント**: プランは `credential_format`（`sd_jwt_vc`、`mdoc`）と `vci_authorization_code_flow_variant`（`wallet_initiated`、`issuer_initiated`）の組で 4 つある。ほかのバリアントは `fapi_profile=vci_haip`、`client_auth_type=client_attestation`、`sender_constrain=dpop`、`vci_grant_type=authorization_code`、`authorization_request_type=simple` に固定する。`vci_credential_encryption` は指定しない。プランが自分で決め、暗号化なしと暗号化ありの両方のモジュールを走らせる（指定するとスイートが「プランが既に決めている」と断る）。そのため komainu は暗号化なしと暗号化ありの両方を受けるように設定する（→ [credential-issuer の暗号化](../credential-issuer/encryption.md#サーバーの設定)）。
- **スイートの固定**: イメージのタグとスクリプトのコミットを `versions.env` で同じリリースに固定する。`run-test-plan.py` はホストではなく、komainu と同じ compose ネットワークの runner コンテナで動かす。
- **終了コード**: 0 は想定外の失敗・警告・スキップがない。1 は `run-test-plan.py` が想定外の結果、または想定した項目が起きなかったことを報告した。2 は環境の失敗（イメージ、PKI、komainu の準備、ひな形の埋め込みなど、プランの実行の前後の段階）で、どの段階かを標準エラーに出す。
- **全モジュールの一覧**: スイートは連続して失敗すると打ち切るので、連続失敗の上限（compose の `CONFORMANCE_MAX_CONSECUTIVE_FAILURES`）を十分大きく（1000）して、全モジュールの結果を出す。
- **バイナリと glibc**: komainu のバイナリはホスト（CI ではランナー）でビルドし、`RUNTIME_IMAGE`（既定 `ubuntu:24.04`）で動かす。バイナリの glibc がイメージの glibc 以下でなければ動かないので、CI のランナーを `ubuntu-24.04` に固定する。`ubuntu-latest` は将来変わり、バイナリが要求する glibc がイメージのものを上回って動かなくなりうる。
- **テスト用クライアント**: 2 つ（スイートの client と client2）。`attest_jwt_client_auth`（Wallet Attestation でクライアント認証。→ [clients の Wallet Attestation](../clients/wallet-attestation.md)）、DPoP 束縛、PAR の必須、`authorization_code` と `refresh_token` のグラントを持つ。`refresh_token` を与えるのは、スイートのリフレッシュトークンのモジュール（`fapi2-security-profile-final-refresh-token`）を実際に走らせるため。アクセストークンの audience は Credential エンドポイントの URL にする（Credential エンドポイントが audience の完全一致を求めるため）。redirect URI は、`alias` ごとのコールバックに、クエリ（`?dummy1=lorem&dummy2=ipsum`）を付けたものも登録する（スイートが redirect URI にクエリを足して PAR に送るため）。同意画面は出す（クライアントに `skip_consent` を付けない。→ [4.5](#45-ブラウザ操作で通らない-5-モジュール)）。
- **スイートが要る scope**: スイートは設定の `credential_configuration_id` と、その構成のメタデータの `scope` でアクセストークンを取る。適合テストで使う構成には `scope` が要り、その `scope` は `[[scopes]]` にも載せる（載っていなければ komainu が起動時に拒む。→ [credential-issuer のサーバーへの組み込み](../credential-issuer/server.md#検査)）。
- **Wallet Attestation と Key Attestation の鍵**: ウォレット用の CA を 1 つ作り、その CA が署名した葉を 2 つ作る。スイートの `client_attestation.attester_jwks` と `key_attestation_jwks`（`x5c` は葉）、komainu の `[wallet_attestation.clients]` と `key_attestation_trust_anchors`（CA）に渡す。自己署名の葉をそのまま信頼の起点にすると、komainu は `invalid_client` にする（信頼の起点は CA でなければならない）。
- **Request の暗号化の鍵**: Credential Request の暗号化の JWK Set を作り、komainu の `request_encryption.keys` に渡す。`response_encryption` を有効にするには `request_encryption` も要る。Response の鍵はウォレットのものなので、komainu の設定には置かない（→ [credential-issuer の暗号化](../credential-issuer/encryption.md#サーバーの設定)）。
- **ログインの自動操作**: スイートのブラウザ設定（HtmlUnit）が、komainu のログイン画面に `alice` の資格情報を入力して送信する。スイートの JVM には TLS 用 CA を trust store として渡す（ブラウザが `https://komainu.test` を検証するため。API 呼び出しは検証しない）。
- **issuer_initiated の Offer の受け渡し**: `deliver_offers.py` がスイートの API をポーリングし、`WAITING` のモジュールを見つけると `komainu credential-offer create` で Offer を作り、そのモジュールの `credential_offer` の URL に渡す。モジュールが `credential_offer` を待つたびに 1 回送る。`oid4vci-1_0-issuer-happy-flow-multiple-clients` は 2 つ目のクライアントのために 2 回目の待ちに入り、1 回だけでは止まるため。送れたあとに記録するので、Offer の作成に失敗しても次のポーリングで再試行する。HAIP の発行者プランに by reference の Offer を求めるモジュールは見つからなかったので、by reference は環境変数 `OFFER_BY_REFERENCE=1` で切り替える。
- **Credential Issuer の識別子**: AS の `issuer`（`server.public_base_url`）と同じにする（→ [credential-issuer のサーバーへの組み込み](../credential-issuer/server.md#有効化と配線)）。

### 4.2 テスト用 PKI

- **3 つの CA**: TLS 用（Caddy の `https://komainu.test`）、発行用（IACA 相当。komainu の `[credential_keys]` の信頼アンカーと、スイートの `credential.trust_anchor_pem`・`status_list_trust_anchor_pem`）、ウォレット用（Wallet Attestation と Key Attestation の信頼の起点）。発行用 CA の葉は、発行者の鍵（`mdoc`、`sd-jwt-vc`、`status-list` の用途）に komainu の CLI で取り付ける。
- **`notBefore` を 2 日前にする**: 発行用 CA と、その葉 3 つの `notBefore` を実行時刻の 2 日前にする。komainu は Credential の発行時刻を、署名証明書の `notBefore` より前にずらさない（→ [credential-issuer の発行時刻](../credential-issuer/issuance-time.md)）。発行用 CA の葉は実行のたびに作るので、`notBefore` が実行時刻だと既定の 24 時間の窓が数十秒に縮み、`VCIEnsureBatchTimeClaimsNotLinkable` が時刻によって落ちる。葉の `notBefore` が CA の `notBefore` より前にならないよう、CA も同じ方法で前倒しする。TLS 用とウォレット用の CA と葉は前倒ししない（`openssl req`・`openssl x509` で作った時刻のまま）。
- **期間と通し番号**: 葉は 400 日、発行用 CA は 3650 日。通し番号は乱数にする（ISO/IEC 18013-5 Annex B は 63 ビット以上の乱数を求める）。葉の主体者名は CSR の順序のままにする（CLI が `--subject` から作った順序を、`openssl ca` に並べ替えさせない）。
- **発行用 CA の葉の拡張を用途ごとに分ける**: 発行用 CA の葉は、すべて `keyUsage`（`digitalSignature`、critical）、`subjectKeyIdentifier`、`authorityKeyIdentifier`、SAN（`komainu.test`）、IAN、CRL 配布点を持つ。EKU の mdlDS（`1.0.18013.5.1.2`、critical）は `mdoc` の葉だけに付ける。komainu の Document Signer のプロファイルの検査が EKU の mdlDS（critical）、CRL 配布点、IAN を要求し、`sd-jwt-vc` と `status-list` の葉は基本の検査だけで EKU は要らない（→ [credential-formats の発行者の鍵と証明書](../credential-formats/issuer-keys.md)）。`basicConstraints` は葉に付けない（komainu の検査では任意）。`basicConstraints` を critical で付けることと、`status-list` の葉に（critical の）EKU を付けることは、スイートが証明書プロファイルの警告を出すため避ける。
- **CRL**: 発行用 CA の CRL を、`run.sh` の実行ごとに作り直す。形は ISO/IEC 18013-5 Table B.10 で、DER、Version 2、署名は `ecdsa-with-SHA256`、拡張は Authority Key Identifier と CRL Number だけ、失効の記録はなく、次回更新は 30 日後である。スイートは DS 証明書の CRL 配布点から DER の X.509 CRL（`application/pkix-crl`）を取りに行く。CWT ではない。Caddy が `http://komainu.test/crl/iaca.crl` に `application/pkix-crl` で返し、ほかのパスは 404 にする。配るのは `/pki` の読み取り専用のマウントのうち CRL のファイルだけで、CA の秘密鍵は配らない。発行用 CA とその葉の CRL 配布点がこの URL で、`lib/pki.sh` の定義と `Caddyfile` の 2 か所に書く（Caddyfile は変数を読めない）。葉は `openssl ca` で作るが、失効は載せないので CRL は常に空である。
- **PKI の版**: `.work/pki/.done` の中身が `lib/pki.sh` の版番号と違うとき、PKI 全体を消して作り直す。版が同じなら CA（と TLS 用・ウォレット用の葉）を使い回し、発行用 CA の葉の署名と CRL の作成は実行のたびに行う。作り方を変えたときに、手元に残った古い PKI を使い回さないため。

### 4.3 mDL の必須要素

- mdoc のテストデータと、`komainu.toml` の mDL の構成のメタデータの `claims` を、ISO/IEC 18013-5 §13.4.2 Table 20 の必須の 11 要素にそろえる。要素が欠けると、スイートの `EnsureMdocMdlMandatoryDataElementsPresent` が落ちる。メタデータの `claims` の 11 要素は、データと同じ順で、すべて `mandatory` にする。
- 値の書き方は `credential-data` の規則に従う（→ [credential-issuer のクレームの保存と credential-data](../credential-issuer/server.md#クレームの保存と-credential-data)）。日付は full-date（`$full_date`）、`portrait` は 1×1 画素のベースライン JPEG のバイト列（`$bytes`）、`driving_privileges` は 7.2.4 の構造（`vehicle_category_code` は必須、日付は full-date）にする。値は `claims/mdoc.json` が正である。
- SD-JWT VC の構成は、これとは独立して決まる。

### 4.4 想定する失敗とスキップ

- **2 つのファイル**: 失敗と警告は `expected-failures.json`、スキップは `expected-skips.json` に書き、`run.sh` が既定で `run-test-plan.py` に渡す。各項目は対象のモジュールを選び、`comment` に理由を書く。形式、環境変数での差し替え、渡したファイルの確認は[手順書](../../conformance/oid4vci.md#run-it-locally)が正である。
- **入れてよい項目**: komainu の意図どおりの振る舞いで、4 プランすべてで起きるものだけである。スイートは、どのモジュールにも使われなかった項目があると失敗で終わる。`run.sh` は 1 プランずつ `run-test-plan.py` を呼ぶので、`configuration-filename` を `*` にした項目は 4 プランすべてで起きなければならない。想定したスキップのモジュールが完了したときも失敗になる。
- **入れない項目**: komainu の振る舞いが原因の失敗は、想定ファイルに入れず、本体を直す。テスト環境が原因の失敗は、テスト環境側で解消する（→ [4.2](#42-テスト用-pki)、[4.3](#43-mdl-の必須要素)）。リフレッシュトークンのモジュールの警告とスキップも、想定ファイルに入れず、グラントを与えて実際に走らせる。入れると試されないまま残る。
- **想定するスキップ**: `oid4vci-1_0-issuer-metadata-test-signed` の 1 つである。komainu は署名なしの Credential Issuer メタデータを配信し、`signed_metadata`（OpenID4VCI 1.0 §12.2.3）は OpenID4VCI では任意で、HAIP §4.1 では条件付きの MUST だが、未対応のため（#203）。想定する失敗・警告の項目は現在ない。
- **本体が原因で落ちる条件は、本体を直す**。例: `ValidateMdocRevocationListCwtFormat` は CWT の型の位置が原因である（→ [credential-formats の CWT の型](../credential-formats/status-list.md#cwt-の型をラベル-16-に書く)）。
- **時刻の揺らぎ**: 窓 24 時間・バッチ 2 件では、2 つのずらし幅の差が 120 秒以内になる確率が、1 つのプランのバッチ発行のモジュールでおよそ 0.28%（`2 × 120 / 86400`）、4 プランをまとめて走らせると約 1% 残る。このときスイートは `validUntil` を近い値の集まりとみなし、`VCIEnsureBatchTimeClaimsNotLinkable` を失敗にしうる。この確率は窓の大きさで決まり、前倒しを長くしても同じなので許容し、既知の失敗には書かない。

### 4.5 ブラウザ操作で通らない 5 モジュール

スイートのスクリプトのブラウザ操作（`plans/haip.json` の `browser`）は、共通の設定で、ログイン（`Sign in`、`alice`）、同意（`Allow`）、コールバック（`Verify Complete`）を自動で通す。次の 5 モジュールは、この共通の操作では通らない。どれもブラウザ操作の設定が原因で、モジュールごとの `override`（ブラウザ設定の差し替え）で通す。

| モジュール | 操作 |
|---|---|
| `fapi2-security-profile-final-user-rejects-authentication` | `bob` でログインして同意を拒む。2 つ目のクライアントでは `bob` のセッションが残っているので、ログインを飛ばして同意画面だけを拒む |
| `fapi2-security-profile-final-par-attempt-reuse-request_uri` | 1 回目は通常の流れ。2 回目はエラーページを取り込む |
| `fapi2-security-profile-final-par-attempt-to-use-expired-request_uri` | エラーページを取り込む |
| `fapi2-security-profile-final-par-attempt-to-use-request_uri-for-different-client` | エラーページを取り込む |
| `fapi2-security-profile-final-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds` | 1 回目はログイン画面を開くだけで、ログインしない（セッションができない）。2 回目は通常の流れ |

- **同意の拒否**: テスト用クライアントは同意画面を出し、拒否用のユーザー `bob` を用意する。komainu の同意は `(ユーザー, クライアント)` ごとに、同意した scope の和集合として記憶され、拒否は記憶されない（→ [core §4.4 同意](../core/README.md#44-同意)）。そのため `alice` の同意画面は、まだ同意していない scope を初めて要求したときだけ出る。`run.sh` はプランの間でデータベースを作り直さないので、`all` で続けて走らせると、その形式の最初のプランでだけ出る。CI はプランごとに別のジョブなので、どのプランでも出る。拒否は記憶されないので、`bob` は 2 つのクライアントの両方で拒否の画面が出る。
- **同意の画面の URL**: ログインセッションがなければ、`/authorize` がログイン画面にリダイレクトし、ログインの後に `/authorize/resume` が同意画面を出す。ログインセッションがあれば、`/authorize` の応答がそのまま同意画面である。共通の `Allow` のタスクはこの 2 つに合う URL（`/authorize*`）に合わせる。同意が要らないときは、その時点の URL がコールバックなので、`Allow` は任意のタスクとして飛ばされる。
- **エラーページの取り込み**: `request_uri` が無効、期限切れ、使用済み、または別のクライアントのものなら、komainu はリダイレクトせずにエラーページ（HTTP 400、「The request_uri is invalid, expired or already used.」。→ [core の PAR](../core/par.md#authorize-の-request_uri)）を出す。取り込みのタスクは、`<main>` の文字列がエラーの文言に合うまで待ち、そのページをスイートのスクリーンショットの欄に入れる。欄が埋まるとモジュールは終わり、結果は `REVIEW` になる。`run-test-plan.py` は `REVIEW` を想定外として数えない。
- **`ensure-reused-request-uri-prior-to-auth-completion-succeeds`**: 1 回目の訪問でログインしないのは、ログインするとセッションができ、モジュールが「初回の訪問でユーザーが認証済み」として落ちるため。このモジュールは、`request_uri` を認可ページの読み込みではなく認可の完了のときに使い切る komainu の振る舞いを確かめる（→ [core の PAR](../core/par.md#一回限りを認可の完了時に強制する)）。
- **スイートの仕組み（`release-v5.3.5` のソースで確かめた）**: 最上位の `override` は、キーがモジュール名で、そのモジュールを作るときに `browser` の配列を丸ごと置き換える（共通の設定とは混ざらない）。ブラウザ操作は、URL が要素の `match` に合う最初の要素のタスクを順に実行する。タスクの `match` が今の URL に合わないとき、`optional` なら飛ばされ、そうでなければ失敗になる。クッキーは同じモジュールの訪問すべてで共有されるので、2 回目以降の訪問ではログインのセッションが残っている。`match-limit` を持つ要素は、合うたびに 1 減り、0 で飛ばされる。同じ URL の 1 回目と 2 回目を分けるには、`match-limit: 1` の要素を先に置く。
- **公開スイート**: 公開スイート（www.certification.openid.net）ではスクリプトのブラウザを使わないので、同意の拒否とエラーページのスクリーンショットは手作業になる（手順は[手順書](../../conformance/oid4vci.md#run-it-against-the-public-suite)が正）。認定は、結果が `FAILED` のモジュールか、状態が `INTERRUPTED` のモジュールがあると受けられない（`PASSED`、`REVIEW`、`WARNING`、`SKIPPED` は認められる）。手元の実行の `REVIEW` はスクリプトが取り込んだページなので、認定には、公開スイートで実際の画面を上げる。

### 4.6 CI

- ワークフロー（`.github/workflows/conformance-vci.yml`）は、手動（`workflow_dispatch`、プランを選ぶ。既定は `all`）と、週 1 回（月曜 03:00 UTC、4 プランすべて）で走る。プルリクエストでは走らない。
- 走らせるプランの一覧を作るジョブと、その一覧の matrix でプランごとに別のジョブにする。ジョブは Rust のツールチェーンで komainu をリリースビルドし、`run.sh` を呼び、結果をプランごとのアーティファクトとして上げる（失敗しても上げる）。ジョブごとのタイムアウトは 90 分で、権限は `contents: read` だけである。
- 必須チェックに入れない。`ci.yml` とは別のファイルで、ブランチ保護の設定は変えない。スイートの外部のイメージに依存するので、失敗しても他の必須チェックに影響させない。
- ジョブは、想定ファイルにない結果があるときだけ失敗する（→ [4.4](#44-想定する失敗とスキップ)）。

## 5. 設計判断の記録

### スイートを公式のイメージと固定したコミットのスクリプトで走らせる

- 決めたこと: スイートは公式の prebuilt イメージのタグを固定して使い、`run-test-plan.py` などのスクリプトは同じリリースのコミットで固定して取る。TLS の終端は Caddy、データベースは Postgres である。
- 理由: 公式イメージが公開されていてビルドが要らない。スクリプトは公式の CI と同じ実行方法である。
- 出どころ: #39、PR #190

### 必須チェックに入れず、プランごとに別のジョブにする

- 決めたこと: ワークフローは必須チェックに入れない。プランごとに別のジョブにする（`fail-fast: false`）。
- 理由: 必須チェックに入れない理由は、外部の OIDF のイメージに依存し、失敗しても他の必須チェックに影響させないため。プランごとに別のジョブにする理由は、プランごとに結果が独立して見え、1 つが落ちても残りを走らせられ、走行時間も分かれるため。
- 出どころ: #39、PR #190

### 想定する結果の入れ方を基準にする

- 決めたこと: 想定ファイルには、komainu の意図どおりの振る舞いで 4 プランすべてで起きるものだけを入れる（→ [4.4](#44-想定する失敗とスキップ)）。リフレッシュトークンのモジュールは、警告とスキップを想定ファイルに入れずに、テスト用クライアントに `refresh_token` のグラントを与えて走らせる。
- 理由: komainu のリフレッシュトークン（ローテーション、インスタンス鍵への結び付け。→ [core §4.7](../core/README.md#47-クライアントクレデンシャルとリフレッシュトークン)）を適合テストで試せる。想定ファイルに入れると試されないまま残る。
- 却下した案: リフレッシュトークンの警告とスキップを想定ファイルに入れる。`fapi2-security-profile-final-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds` を想定ファイルに入れる（komainu が意図した振る舞いではなく、#202 で本体を直すまで失敗として見えるようにするため）。
- 出どころ: #198、#197、PR #199、PR #207

### `notBefore` の前倒しに `openssl ca` を使う

- 決めたこと: 発行用 CA と葉の `notBefore` の前倒しは `openssl ca -startdate -enddate`（CA は `-selfsign`）で行う。日付の計算は `python3 -I` の `datetime` で、通し番号は `rand_serial = yes` にする。
- 理由: `openssl ca` は OpenSSL 1.1.1 以降で使え、CI の 3.0 でも動く。CA も同じ方法で前倒しでき、葉の `notBefore` が CA より前にならない。`python3` は `date -d`（GNU）と `date -v`（BSD）の違いを避けられ、すでに前提である。乱数の通し番号は `openssl x509 -CAcreateserial` と同じ形になる。
- 却下した案: `openssl x509 -not_before`（3.4 以降だけ）、葉だけ `openssl ca`（初回の実行で葉が CA より前になる）、最新の OpenSSL を載せた Docker イメージ（依存と仕掛けが増える）、libfaketime（CI に入れる必要がある）。`date` での日付の計算。連番の `serial` ファイル。
- 出どころ: #196、PR #199

### 発行用 CA の CRL を `openssl ca -gencrl` で作り、既存の Caddy で配る

- 決めたこと: CRL は `openssl ca -gencrl` で作り、既存の Caddy に `http://komainu.test` のサイトを足して配る。
- 理由: 既存の PKI がすでに openssl を使っている。Table B.10 の形になることを確かめた。Caddy は `auto_https off` で、`komainu.test` を別名として引けるので、サイトを足せばコンテナも名前も増やさずに済む。
- 却下した案: Python の `cryptography`（`run.sh` の前提に依存を増やす）。専用のホスト名（`crl.komainu.test`）、専用のコンテナ。
- 出どころ: #39、PR #194

### 同意の拒否を、同意画面と拒否用のユーザーで通す

- 決めたこと: テスト用クライアントは同意画面を出し、拒否用のユーザー `bob` で `Deny` を押す。
- 理由: komainu 本体を変えずに済む。拒否は記憶されないので、2 つのクライアントの両方で画面が出る。
- 却下した案: ログイン画面にキャンセルを足す（本体の変更で範囲が広い）。手作業だけにする（ジョブが赤いままになる）。
- 出どころ: #197、PR #207

### エラーページの取り込みをモジュールごとの `override` に限る

- 決めたこと: エラーページを取り込むタスクは、必要なモジュールの `override` にだけ書く。同じ URL の 1 回目と 2 回目は、`match-limit: 1` の要素を先に置いて分ける。
- 理由: 共通の設定に任意のタスクを足すと、予期しないエラーページで他のモジュールが `REVIEW` になり、見逃される。`match-limit` はスイートの仕組みだけで書ける。
- 却下した案: 共通の設定に「エラーページを取り込む」任意のタスクを足す。
- 出どころ: #197、PR #207

### 共通部品を `conformance/common/` に切り出す

- 決めたこと: スイートの版（`versions.env`）、runtime イメージ（`Dockerfile.runtime`）、`render.py`、`jwk.py`、`conditions.py` を `conformance/common/` に移し、vci と fapi2 の両方が参照する。
- 理由: スイートの版を 1 か所で固定できる。スクリプトが二重にならない。
- 却下した案: fapi2 に複製する（版とスクリプトが二重になる）。fapi2 から `conformance/vci/` を直接参照する（fapi2 が vci に依存する）。
- 出どころ: #40

### リソースサーバーは Introspection の example

- 決めたこと: FAPI 2.0 の環境のリソースサーバーは、`komainu-resource-server` の example `fapi_resource_server`（`IntrospectionVerifier`。DPoP 必須。`RS_TRUSTED_PROXIES` があれば DPoP か証明書）にする。
- 理由: 毎回 komainu に問い合わせるので、認可コードの再利用による取り消しが次の要求に反映される。本体を変えずに済む（→ [fapi2.md](fapi2.md)）。
- 却下した案: `JwtVerifier`（取り消しが `exp` まで反映されず、モジュールが `WARNING` になる）。komainu 本体に検証用のエンドポイントを足す（範囲が広い）。
- 出どころ: #40

### komainu 自身は CRL を作らない

- 決めたこと: テスト環境が CRL を作って配り、komainu は CRL を扱わない。
- 理由: CRL の署名者は IACA で、komainu は IACA の秘密鍵を持たない。
- 出どころ: #39、PR #194

## 6. 未対応と今後

| 内容 | Issue |
|---|---|
| 署名付き Credential Issuer Metadata（`signed_metadata`）に対応し、想定するスキップ（`oid4vci-1_0-issuer-metadata-test-signed`）をなくす | #203 |
| 非 HAIP の発行者プラン（`oid4vci-1_0-issuer-test-plan`、alpha）を走らせるかを決める | #241 |
| 公開スイートで HAIP 発行者プランの認定を受けるかを決める | #242 |
| 公開スイートで FAPI 2.0 の認定を受けるかを決める（[fapi2.md](fapi2.md#やらないこと)） | 起票予定: C-conformance-1 |
| 適合テストで `authorization_request_type=rar` のバリアントを走らせるかを決める（[fapi2.md](fapi2.md#やらないこと)） | 起票予定: C-conformance-2 |
| OAuth 2.0 Grant Management に対応するかを決め、`grant_management=enabled` を走らせるかを決める（[fapi2.md](fapi2.md#やらないこと)） | 起票予定: C-conformance-3 |
| 適合テストで `fapi_client_credentials_grant` のバリアントを走らせるかを決める（[fapi2.md](fapi2.md#やらないこと)） | 起票予定: C-conformance-4 |
| 適合テストで中間 CA と `Client-Cert-Chain` を使う構成を確かめるかを決める（[fapi2.md](fapi2.md#やらないこと)） | 起票予定: C-conformance-5 |
| FAPI 2.0 の PS256 と EdDSA の署名に対応するかを決める。対応すると、PS256 のときだけ走る 2 つのモジュールが走る（[fapi2.md](fapi2.md#やらないこと)） | 起票予定: C-clients-2 |
| 適合テスト用の example `fapi_resource_server` で HTTP メッセージ署名を使い、スイートで確かめるかを決める（[fapi2.md](fapi2.md#やらないこと)） | 起票予定: C-resource-server-9 |
