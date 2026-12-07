# 適合テストの mDL の要素・テスト用 PKI の notBefore・想定する警告とスキップ 設計書

- 状態: レビュー済み
- 最終更新: 2026-12-07
- 関連: [#195](https://github.com/ryoshrimp/komainu/issues/195)、[#196](https://github.com/ryoshrimp/komainu/issues/196)、[#198](https://github.com/ryoshrimp/komainu/issues/198)、[#197](https://github.com/ryoshrimp/komainu/issues/197)、トラッキング [#39](https://github.com/ryoshrimp/komainu/issues/39)・[#35](https://github.com/ryoshrimp/komainu/issues/35)、[changes/vci-conformance](../vci-conformance/README.md)、[changes/batch-issuance-time](../batch-issuance-time/README.md)、[changes/mdoc-revocation-conformance](../mdoc-revocation-conformance/README.md)、[docs/conformance/oid4vci.md](../../../conformance/oid4vci.md)、ISO/IEC 18013-5 13.4.2 Table 20・Annex B

## 1. 概要

OpenID4VCI の適合テスト（`conformance/vci/`、スイート `release-v5.3.5`）に残っている、テスト環境が原因の失敗を 3 つ片付ける。いずれも komainu 本体（`crates/`）は変えない。

1. **mDL の必須要素（#195）**: テスト用の mDL のデータが `family_name`・`given_name`・`birth_date` しかなく、`EnsureMdocMdlMandatoryDataElementsPresent` が 6 モジュールで落ちる。Table 20 の必須の 11 要素をそろえる。
2. **テスト用 PKI の notBefore（#196）**: 署名証明書を実行のたびに作るので、`notBefore` が実行時刻になる。komainu は発行時刻を証明書の `notBefore` より前にずらさないため、24 時間の窓が数十秒に縮み、`VCIEnsureBatchTimeClaimsNotLinkable` が時刻によって落ちる。発行用 CA と葉の `notBefore` を 2 日前にする。
3. **想定する警告とスキップ（#198）**: 想定どおりのスキップでもプランが終了コード 1 になり、ワークフローがいつも赤い。想定するスキップと警告をファイルに書いて `run-test-plan.py` に渡す。リフレッシュトークンの警告とスキップは、テスト用クライアントが `refresh_token` グラントを持たないためなので、グラントを与えてモジュールを実際に走らせる。

## 2. 要件

### 2.1 利用者と目的

komainu のメンテナー。`conformance/vci/run.sh` と毎週のワークフロー `Conformance (OID4VCI)` の結果から、テスト環境が原因の失敗と想定どおりのスキップをなくす。残る失敗を、見るべきもの（komainu のバグか、#197 のようにまだ扱いを決めていないもの）だけにする。

### 2.2 スコープ

- やること
  - `conformance/vci/claims/mdoc.json` に Table 20 の必須の 11 要素をそろえる。`conformance/vci/komainu.toml` の mDL の構成の `claims` を同じ 11 要素にする（#195）。
  - `conformance/vci/lib/pki.sh` で、発行用 CA（`$PKI/issuer/ca.crt`）と、その CA が署名する葉（`mdoc`・`sd-jwt-vc`・`status-list`）を `openssl ca` で作り、`notBefore` を実行時刻の 2 日前にする。`PKI_VERSION` を 3 に上げる（#196）。
  - 想定するスキップのファイル `conformance/vci/expected-skips.json` と、想定する失敗・警告のファイル `conformance/vci/expected-failures.json` を置く。`run.sh` は既定でこの 2 つを渡す（#198）。
  - `run.sh` が作る 2 つのテスト用クライアントに、`authorization_code` と `refresh_token` のグラントを与える（#198）。
  - 手元で `run.sh all` を 1 回走らせ、その結果で `docs/conformance/oid4vci.md` の Known failures、実行手順、CI の節を書き直す。CHANGELOG と設計書の索引を直す。
- やらないこと
  - komainu 本体（`crates/`）の変更。手元の実行で komainu のバグらしい新しい失敗が出たら、Known failures に書いて報告するだけにする（Issue の起票はメンテナーに頼まれたときだけ）。
  - #197 の 5 モジュール（ブラウザ操作の自動化で通らないもの）を想定する失敗のファイルに入れること。#197 で扱いを決めるまで、ワークフローは赤いままになる。
  - #195・#196 で直す失敗を想定する失敗のファイルに入れること。
  - TLS 用 CA とウォレット用 CA（`$PKI/tls`、`$PKI/wallet`）とその葉の作り方。今のまま `openssl req -x509` と `openssl x509 -req` で作る。
  - ワークフロー `.github/workflows/conformance-vci.yml` の変更。`run.sh` の既定で 2 つのファイルが渡るので、ワークフローは変えない。
  - 発行時刻の決め方（`[credential_issuer] issuance_time`）の変更。既定のランダム化（窓 24 時間）のまま試す。

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 発行した mDL が Table 20 の必須要素をすべて持つ | `haip-mdoc-wallet` と `haip-mdoc-issuer` の実行で、`EnsureMdocMdlMandatoryDataElementsPresent` の FAILURE が 0 件になる。`conditions.py` の出力で条件名（`src`）に `Mdoc` を含む FAILURE・WARNING を絞り込み、該当するモジュールの書き出したログ（zip の中の JSON）を開いて、今回の 11 要素の有無や値を理由とするもの（`missing_elements` や要素名）が 0 件であることを確かめる |
| F-2 | メタデータの mDL の `claims` がデータと一致する | `komainu.toml` の `org.iso.18013.5.1.mDL` の `claims` が §4.1 の 11 要素をこの順で並べ、すべて `mandatory = true` を持つ |
| F-3 | 発行用 CA と葉の `notBefore` が実行時刻の 2 日前になる | T2 の検証スクリプトが `pki_init`・`pki_sign_csr` を呼ぶ直前に記録した時刻 `T0` と直後の時刻 `T1` について、発行用 CA と 3 つの葉の `notBefore` が `[T0 − 172800 秒, T1 − 172800 秒]` に入る（秒の切り捨てのため下限は 1 秒緩める）。葉の `notBefore` は発行用 CA の `notBefore` 以上になる。`run.sh` の実行後（T4）は、葉の `notBefore` が「`run.sh` の開始時刻 − 172800 秒」以上かつ「終了時刻 − 172800 秒」以下になる |
| F-4 | 証明書の期間の長さと拡張は今と変わらない | 葉は `notAfter − notBefore` が 400 日、発行用 CA は 3650 日（どちらも ±60 秒）。`openssl x509 -noout -ext <名前>` で見た拡張の値が、変更前の同じ証明書と同じになる（§4.2 の表） |
| F-5 | バッチ発行の時刻のクレームが安定して通る | 4 つのプランの `oid4vci-1_0-issuer-batch-issuance` で、`VCIEnsureBatchTimeClaimsNotLinkable` の FAILURE と WARNING が 0 件になる |
| F-6 | 古い `.work/pki` は作り直される | `.work/pki/.done` が `2` の状態で `run.sh` を走らせると、PKI が作り直され、`.done` が `3` になる |
| F-7 | 想定するスキップではプランが失敗にならない | `oid4vci-1_0-issuer-metadata-test-signed` のスキップが `run-test-plan.py` の出力で expected skip として数えられ、`UNEXPECTED_SKIPS` に入らない |
| F-8 | 既定で想定ファイルを渡し、外せる | `EXPECTED_FAILURES`・`EXPECTED_SKIPS` が未設定なら §4.4 のリポジトリのファイルを渡す。空文字なら渡さない。パスを設定すればそのファイルを渡す |
| F-9 | リフレッシュトークンのモジュールが実際に走る | `fapi2-security-profile-final-refresh-token` がスキップされず、`FAPIEnsureServerConfigurationDoesNotSupportRefreshToken` の WARNING が出ない |
| F-10 | 文書が実行結果と一致する | `docs/conformance/oid4vci.md` の Known failures が T4 の実行日と、プランごとのモジュール数・合格・スキップ・失敗の数、残った失敗を書いている。#195・#196・#198 で直したものは載っていない |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 移植性 | `pki.sh` が OpenSSL 3.0（CI の ubuntu-24.04）でも 3.5 でも動く。`openssl x509 -not_before`（3.4 以降）と GNU `date -d` を使わない | §5.2 の確認手順。`grep -n 'not_before\|date -d' conformance/vci/lib/pki.sh` が何も出さない |
| N-2 | 秘密鍵 | CA と葉の鍵は今と同じく `.work/pki` の外に出さない | レビュー |
| N-3 | 揺らぎ | F-5 は「1 回の実行で通る」で判定する。窓 24 時間・バッチ 2 件では、1 つのプランのバッチ発行のモジュールで 2 つのずらし幅が 120 秒以内に並ぶ確率が約 0.3%、`run.sh all`（4 プラン）全体で約 1% 残る（§5.2 の注）。これは許容し、Known failures には書かない。T4 で F-5 だけが落ちたときは、ログの値の差が 120 秒以内であることを確かめ、そのプランだけ走らせ直す | — |

### 2.5 前提と制約

- 対象は `conformance/vci/` と `docs/`、`CHANGELOG.md`。シェルは bash、補助スクリプトは `python3 -I`（標準ライブラリだけ）。
- スイートの `run-test-plan.py`（`SUITE_COMMIT` のもの）の仕様:
  - `--expected-failures-file`（失敗と警告）と `--expected-skips-file`（スキップ）は別のファイル。どちらも JSON の配列。
  - 項目は `test-name`・`variant`・`configuration-filename` で対象のモジュールを選ぶ。`test-name` と `configuration-filename` はシェルのワイルドカード、`variant` は `"*"` で全部に合う。失敗・警告の項目はさらに `current-block`（`"*"` で全部）・`condition`（条件のクラス名）・`expected-result`（`"failure"` か `"warning"`）を持つ。
  - それ以外のキーは読まれない。スイート自身のテンプレートは `comment` に理由を書くので、ここでも `comment` を使う。
  - どのモジュールにも使われなかった項目があると、`run-test-plan.py` は失敗で終わる。`run.sh` は 1 プランごとに `run-test-plan.py` を呼ぶので、`configuration-filename` を `"*"` にする項目は 4 プランすべてで起きるものでなければならない。
  - 想定するスキップの項目に合うモジュールが完了したとき（`PASSED` など）も、`EXPECTED_SKIPS_NOT_HAPPEN` で失敗になる。
- `run.sh` の `runner` コンテナでは `$WORK/plans` が `/plans` に見える（今の `EXPECTED_FAILURES` もここにコピーしている）。
- komainu のリフレッシュトークン: クライアントが `refresh_token` グラントを持つときだけ出す。attestation で認証したクライアントのリフレッシュトークンはインスタンス鍵に束縛し、使うたびにローテーションする（`vci_haip` プロファイルはローテーションを許す）。
- 署名付きの Credential Issuer メタデータ（`signed_metadata`）は komainu の VCI では実装していない（任意の機能で、Issue もない。[changes/credential-issuer-metadata](../credential-issuer-metadata/README.md)）。
- 発行時刻は Credential ごとに最大 24 時間前にずれ、署名証明書の `notBefore` より前にはならない（[changes/batch-issuance-time](../batch-issuance-time/README.md) の F-6・F-11）。

## 3. 全体構成

| コンポーネント | 責務 | 配置 | 詳細 |
|---|---|---|---|
| mDL のテストデータ | alice の mDL のデータ要素 | `conformance/vci/claims/mdoc.json` | §5.1 |
| komainu の設定 | mDL の構成のメタデータの `claims` | `conformance/vci/komainu.toml` | §5.1 |
| テスト用 PKI | 発行用 CA と葉の証明書（`notBefore` の前倒し） | `conformance/vci/lib/pki.sh` | §5.2 |
| 想定ファイル | 想定するスキップと、失敗・警告 | `conformance/vci/expected-skips.json`、`conformance/vci/expected-failures.json` | §4.4 |
| 実行スクリプト | 想定ファイルの既定、クライアントのグラント | `conformance/vci/run.sh` | §5.3 |
| 文書 | 手順、Known failures、変更履歴、索引 | `docs/conformance/oid4vci.md`、`conformance/vci/README.md`、`CHANGELOG.md`、`docs/design/README.md` | §5.4 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| `notBefore` の前倒し | `openssl ca -startdate -enddate`（発行用 CA は `-selfsign`） | OpenSSL 1.1.1 以降で使え、CI の 3.0 でも動く。CA も同じ方法で前倒しでき、葉の `notBefore` が CA より前にならない | `openssl x509 -not_before`（3.4 以降だけ）、葉だけ `openssl ca`（初回の実行で葉が CA より前になる）、新しい OpenSSL の Docker イメージ（依存と仕掛けが増える）、libfaketime（CI に入れる必要がある） |
| 日時の計算 | `python3 -I` の `datetime` | `date -d`（GNU）と `date -v`（BSD）の違いを避ける。`python3` はすでに前提 | `date` |
| 証明書の通し番号 | `rand_serial = yes` | `openssl x509 -CAcreateserial` と同じく乱数の通し番号になる（ISO/IEC 18013-5 Annex B は 63 ビット以上の乱数を求める） | 連番の `serial` ファイル |
| リフレッシュトークン | クライアントに `refresh_token` グラントを与える | komainu のリフレッシュトークン（ローテーション、インスタンス鍵の束縛）を適合テストで試せる | 警告とスキップを想定ファイルに入れる（試されないまま残る） |

### 3.2 主要な流れ

`run.sh <plan>` の流れのうち、変わるところだけ。

1. `pki_init`: `.done` が `3` でなければ PKI を作り直す。発行用 CA は `openssl ca -selfsign` で、`notBefore` を 2 日前にして作る。
2. `pki_crl`: 今までどおり。
3. `make_key`（`mdoc`・`sd-jwt-vc`・`status-list`）: `pki_sign_csr` が `openssl ca` で葉を作り、`notBefore` を 2 日前にする。
4. クライアントを `--grant-type authorization_code --grant-type refresh_token` で作る。
5. `credential-data set` で 11 要素の mDL のデータを入れる。
6. `run_plan`: `EXPECTED_FAILURES`・`EXPECTED_SKIPS` の値に応じて、2 つのファイルを `$WORK/plans/` にコピーし、`--expected-failures-file`・`--expected-skips-file` で渡す。

## 4. コンポーネント間の契約

### 4.1 mDL のデータ要素（`claims/mdoc.json` と `komainu.toml`）

`claims/mdoc.json` は名前空間 `org.iso.18013.5.1` だけを持ち、次の 11 要素をこの順で持つ。値の書き方は [changes/vci-conformance の credential-data](../vci-conformance/credential-data.md) の規則（`$full_date` は tag 1004、`$bytes` は bstr）に従う。

| 要素 | JSON の値 | CBOR | 根拠（Table 20 の形式） |
|---|---|---|---|
| `family_name` | `"Mustermann"`（今のまま） | tstr | latin1 の tstr |
| `given_name` | `"Erika"`（今のまま） | tstr | latin1 の tstr |
| `birth_date` | `{"$full_date": "1984-01-26"}`（今のまま） | tag 1004 | full-date |
| `issue_date` | `{"$full_date": "2025-01-01"}` | tag 1004 | tdate か full-date |
| `expiry_date` | `{"$full_date": "2035-01-01"}` | tag 1004 | tdate か full-date |
| `issuing_country` | `"DE"` | tstr | ISO 3166-1 alpha-2 |
| `issuing_authority` | `"komainu conformance"` | tstr | latin1 の tstr |
| `document_number` | `"T22000129"` | tstr | latin1 の tstr |
| `portrait` | `{"$bytes": "<1×1 画素の JPEG の base64url（パディングなし）>"}` | bstr | bstr（JPEG か JPEG2000） |
| `driving_privileges` | `[{"vehicle_category_code": "B", "issue_date": {"$full_date": "2025-01-01"}, "expiry_date": {"$full_date": "2035-01-01"}}]` | map の配列 | 7.2.4 の構造。`vehicle_category_code` は必須、日付は full-date |
| `un_distinguishing_sign` | `"D"` | tstr | tstr（ドイツの国際識別記号） |

- `portrait` の JPEG は、ベースライン JPEG（SOI `FF D8` で始まり EOI `FF D9` で終わる）で 1×1 画素のもの。base64url をデコードしたバイト列を `file -` に渡すと `JPEG image data` を含み、`1x1` を含む行になる。作り方は実装者に任せる（この環境には PIL も ImageMagick もないので、手で組んだ最小の JPEG のバイト列でよい）。
- ファイルは今と同じく 1 行の JSON にする（`python3 -I -m json.tool` で読めること）。

`komainu.toml` の `[[credential_issuer.configurations]]`（`id = "org.iso.18013.5.1.mDL"`）の `[[credential_issuer.configurations.claims]]` を、上の表の順で 11 個にする。各項目は `path = ["org.iso.18013.5.1", "<要素>"]` と `mandatory = true` を持つ。表示名などのほかのキーは足さない。SD-JWT VC の構成（`eu.europa.ec.eudi.pid.1`）は変えない。

### 4.2 証明書の期間と拡張（`pki.sh`）

時刻 `T` は、その証明書を作る `openssl` を呼ぶ直前に `python3` で求めた UTC の現在時刻（秒単位）。`BACKDATE` は 172800 秒（2 日）。

| 証明書 | 作り方 | `notBefore` | `notAfter` | 拡張（今と同じ） |
|---|---|---|---|---|
| 発行用 CA `$PKI/issuer/ca.crt` | `openssl ca -selfsign` | `T − BACKDATE` | `T − BACKDATE + 3650 日` | `basicConstraints=critical,CA:TRUE,pathlen:0`、`keyUsage=critical,keyCertSign,cRLSign`、`subjectKeyIdentifier=hash`、`authorityKeyIdentifier=keyid:always`、`issuerAltName=email:certification@oidf.org`、`crlDistributionPoints=URI:$ISSUER_CRL_URL` |
| 葉 `mdoc`・`sd-jwt-vc`・`status-list`（`pki_sign_csr`） | `openssl ca` | `T − BACKDATE` | `T − BACKDATE + 400 日` | 今の `pki_sign_csr` の `ext` と同じ（`keyUsage=critical,digitalSignature`、`mdoc` だけ `extendedKeyUsage=critical,1.0.18013.5.1.2`、`subjectKeyIdentifier=hash`、`authorityKeyIdentifier=keyid`、`subjectAltName=DNS:komainu.test`、`issuerAltName=email:certification@oidf.org`、`crlDistributionPoints=URI:$ISSUER_CRL_URL`） |
| TLS 用 CA と葉、ウォレット用 CA と葉 | 今のまま | 今のまま（作った時刻） | 今のまま | 今のまま |

- `-startdate`・`-enddate` に渡す形式は `YYMMDDHHMMSSZ`（UTCTime。2049 年までの値なのでこれで足りる）。
- 発行用 CA の `-extfile` には、上の表の拡張に加えて `authorityKeyIdentifier=keyid:always` を入れる（今の `openssl req -x509` の出力には 3.0.13・3.5.5 とも AKID が付いており、`openssl ca -selfsign` は指定しないと付けないため）。拡張の値が今と同じであることを F-4 で確かめる。
- 葉の主体者名は CSR のまま（komainu が `--subject` から作った順序）にする。`openssl ca` に並べ替えさせないため、コマンドラインで `-preserveDN` を付ける（設定ファイルの `preserve = yes` は 3.0.13・3.5.5 とも効かず、policy の順に並べ替わることを確認済み）。policy は `countryName`・`organizationName`・`commonName` をすべて `optional` にした節にする。今の主体者名はこの 3 種類の属性だけなので、落ちる属性はない。
- 通し番号は乱数（`rand_serial = yes`）。

### 4.3 `pki.sh` の関数（`run.sh` から呼ぶ）

名前と引数と出力ファイルは今と同じ。変わるのは中で使う `openssl` のコマンドと、`$PKI/issuer` の下のファイルだけ。

| 関数 | 引数 | 出力 | 変わること |
|---|---|---|---|
| `pki_init` | なし | `$PKI` の下一式、`$PKI/.done`（`3`） | 発行用 CA を §4.2 のとおり作る。`PKI_VERSION=3` |
| `pki_crl` | なし | `$PKI/crl/iaca.crl` | 変えない（`ca.cnf` の追加の設定と共存する） |
| `pki_sign_csr <csr> <out> <usage>` | 今と同じ | `<out>`（葉、続けて CA） | `openssl ca` で §4.2 のとおり作る。未知の `usage` は今と同じく終了コード 2 |

`$PKI/issuer` の下のファイル（`.work` の中だけ、git には入らない）:

| ファイル | 用途 |
|---|---|
| `ca.key`、`ca.crt` | 今と同じ |
| `ca.cnf` | `openssl ca` の設定。今の `[iaca]` に、署名に要る設定（`new_certs_dir = $dir/newcerts`、`rand_serial = yes`、`unique_subject = no`、`email_in_dn = no`、`policy`（上の 3 属性がすべて optional の節））を足す。CRL の設定（`default_crl_days = 30`、`crl_extensions`）は今のまま |
| `index.txt`、`index.txt.attr` | `openssl ca` のデータベース。署名した証明書が `V`（有効）で載る。失効の行はないので CRL の中身は空のまま |
| `crlnumber` | 今と同じ |
| `newcerts/` | `openssl ca` が書く証明書の写し |

`unique_subject = no` が要るのは、`.work/pki` を使い回す手元の実行で、同じ主体者名の葉を何度も作るため。

関数の分け方と順番:

- 今の `_ca` は TLS 用とウォレット用で使い続け、変えない。発行用 CA は新しい関数（例: `_issuer_ca`）で作る。
- `pki_init` の中では、発行用 CA の鍵・`ca.cnf`・`index.txt`・`crlnumber`・`newcerts/` を先に用意し、その後で `openssl ca -selfsign` を呼ぶ（今は CA を作った後に `index.txt` などを作っている）。
- `ca.cnf` は `dir = .` なので、`openssl ca` は（`pki_crl` と同じく）`$PKI/issuer` で動かす。`pki_sign_csr` の CSR と出力は呼び出し側から相対パスで渡りうるので、サブシェルで `cd` する前に絶対パスにする。
- `pki.sh` の「it stays empty: leaves are signed with `openssl x509`」のコメントは、`openssl ca` で署名した葉が `V` で載る今の実態に合わせて直す。

### 4.4 想定ファイル

`conformance/vci/expected-skips.json`（`--expected-skips-file` に渡す）:

```json
[
    {
        "test-name": "oid4vci-1_0-issuer-metadata-test-signed",
        "variant": "*",
        "configuration-filename": "*",
        "comment": "komainu serves unsigned Credential Issuer metadata: signed_metadata is optional (OpenID4VCI 1.0 section 12.2.3) and not implemented."
    }
]
```

`conformance/vci/expected-failures.json`（`--expected-failures-file` に渡す）: 初めは空の配列 `[]`。T4 の実行で、上のスキップのモジュールなどに想定どおりの WARNING が出たときだけ、次の形の項目を足す。

```json
{
    "test-name": "<モジュール名>",
    "variant": "*",
    "configuration-filename": "*",
    "current-block": "*",
    "condition": "<条件のクラス名>",
    "expected-result": "warning",
    "comment": "<なぜ想定どおりか。直す予定なら Issue 番号>"
}
```

項目を足してよいのは、komainu の意図どおりの振る舞いで、4 プランすべてで起きるものだけ（`configuration-filename: "*"` のため。§2.5）。#195・#196・#197 の失敗は入れない。

`comment` は英語で書く（リポジトリの英語の文書と同じ扱い）。インデントは 4 空白、末尾に改行。

### 4.5 `run.sh` の環境変数

| 変数 | 未設定 | 空文字 | パス |
|---|---|---|---|
| `EXPECTED_FAILURES` | `$HERE/expected-failures.json` を渡す | 渡さない | そのファイルを渡す |
| `EXPECTED_SKIPS`（新規） | `$HERE/expected-skips.json` を渡す | 渡さない | そのファイルを渡す |

- 渡すときは、今の `EXPECTED_FAILURES` と同じく `$WORK/plans/expected-failures.json`・`$WORK/plans/expected-skips.json` にコピーし、`--expected-failures-file /plans/expected-failures.json`・`--expected-skips-file /plans/expected-skips.json` を付ける。
- 判定は `${EXPECTED_FAILURES-$HERE/expected-failures.json}`（`:-` ではなく `-`）で行う。
- 指定したパスのファイルがなければ、`cp` が失敗し、今と同じく環境の失敗（終了コード 2）になる。
- 先頭のコメントの `Environment:` に `EXPECTED_SKIPS=FILE` を足し、2 つの変数の既定と空文字の意味を書く。

## 5. コンポーネント詳細

### 5.1 mDL のテストデータと設定

§4.1 のとおり。`run.sh` の `credential-data set --configuration org.iso.18013.5.1.mDL` は今のままで、CLI が `$` キーを検査する。

受け入れ条件:

- `python3 -I -m json.tool conformance/vci/claims/mdoc.json` が成功する。
- 11 要素がそろっていて、値が §4.1 の表と一致する（T1 の検証のスクリプト）。
- `portrait` をデコードしたバイト列を `file -` に渡すと `JPEG image data` と `1x1` を含む。
- `komainu.toml` が TOML として読め（`python3 -I -c 'import tomllib,sys; tomllib.load(open(sys.argv[1],"rb"))' conformance/vci/komainu.toml`）、mDL の構成の `claims` が §4.1 の 11 個をこの順で、すべて `mandatory = true` で持つ。
- `komainu credential-data set` と `komainu serve` がこの設定とデータを受け付ける（T4 の実行で、`prepare komainu` と `start komainu` の段階が成功する）。

### 5.2 テスト用 PKI

§4.2・§4.3 のとおり。

振る舞い:

- `pki_init` は `.done` の値が `PKI_VERSION`（`3`）と一致しなければ `$PKI` を消して作り直す（今と同じ仕組み）。
- 日時は `python3 -I -c` で `datetime.datetime.now(datetime.timezone.utc)` から求め、`-startdate` と `-enddate` を `YYMMDDHHMMSSZ` で渡す。1 つの証明書の 2 つの値は同じ `T` から求める。
- `openssl ca` には `-batch`（確認なし）と `-notext`（PEM だけ）を付け、`-extfile`（拡張は今と同じ一時ファイル）で拡張を与える。CSR の拡張は写さない（`copy_extensions` は既定の none のまま）。
- 発行用 CA は、`openssl req -new` で CSR を作り、`openssl ca -selfsign -keyfile ca.key` で自己署名する。CSR は作ったあと消す。
- `pki_sign_csr` の出力は今と同じく「葉、続けて CA」の PEM（`<out>`）。

注（N-3）: 窓 24 時間・バッチ 2 件で、2 つのずらし幅の差が 120 秒以下になる確率はおよそ `2 × 120 / 86400 ≈ 0.28%`。このときスイートは `validUntil`（`exp`）を「近い値の集まり」とみなして FAILURE にしうる。前倒しを長くしても変わらない（窓の大きさで決まる）ので、許容する。

受け入れ条件: F-3、F-4、F-6、N-1。

### 5.3 `run.sh`

- クライアント作成（`for n in 1 2`）に `--grant-type authorization_code --grant-type refresh_token` を足す。ほかの引数は変えない。
- `run_plan` の想定ファイルの扱いを §4.5 のとおりにする。
- 終了コードの意味（0・1・2）は変えない。

- `run_plan` は `run-test-plan.py` を呼ぶ前に、`expected failures: <渡すパス | none>` と `expected skips: <渡すパス | none>` の 2 行を、`$WORK/results/$tag.log` に書き（上書き）、標準出力にも出す（`printf ... | tee "$WORK/results/$tag.log"`）。続く `run-test-plan.py ... | tee` は `tee -a` にして、2 行の後ろに追記する。パスは元のパス（`$HERE/...` や環境変数の値）を出す。

受け入れ条件: F-7、F-8、F-9。F-8 は上の 2 行で確かめる（`run-test-plan.py` はスキップのファイルを読んでも何も表示しないため）。`bash -n conformance/vci/run.sh` と `shellcheck conformance/vci/run.sh conformance/vci/lib/pki.sh`（入っていれば）が通る。

### 5.4 文書

`docs/conformance/oid4vci.md`（英語）:

- 「Run it locally」: 終了コード 1 の説明を「想定ファイルにない失敗・警告・スキップがあった、または想定した項目が起きなかった」にする。`EXPECTED_FAILURES`・`EXPECTED_SKIPS` の既定（§4.5）と、想定ファイルの置き場・形式・`comment` に理由を書くこと・項目を足してよい条件（§4.4）を書く。テスト用 PKI の発行用 CA と葉の `notBefore` を 2 日前にしている理由（発行時刻のずらしが証明書の `notBefore` で頭打ちになるため）を 1〜2 文で書く。
- 「Run it against the public suite」: 手順 2 のクライアント登録に `refresh_token` グラント（`--grant-type authorization_code --grant-type refresh_token`）を足す。署名証明書の `notBefore` を発行時刻のずらし幅（既定 24 時間）より前にすることを足す。mDL を出すなら Table 20 の必須要素をそろえることを足す。
- 「CI」: 想定ファイルにない結果だけでジョブが失敗することを足す。#197 の 5 モジュールが片付くまでは赤いことを書く。
- 「Known failures」: T4 の実行結果で書き直す（日付、スイート、プランごとの数、残った失敗とその Issue 番号）。今の「None of these are filed as issues yet」は、Issue 番号を書く形に改める。Issue のない失敗（T4 で新しく見つかったものなど）は、「no issue yet」と明記して載せる。

`conformance/vci/README.md`: 想定ファイル 2 つのことを 1 文足す。

`CHANGELOG.md` の `[Unreleased]` の `### Added` にある `conformance/vci/` の項目（まだリリースしていない）に、次を足す: 発行された mDL が Table 20 の必須要素をそろえる、テスト用 PKI の発行用 CA と葉の `notBefore` が 2 日前になる、想定するスキップと失敗のファイル（`expected-skips.json`・`expected-failures.json`）を既定で渡し `EXPECTED_SKIPS` で変えられる、テスト用クライアントがリフレッシュトークンを受け取る。

`docs/design/README.md` のロードマップの表に、ほかの適合テストの行（`mdoc-revocation-conformance`）と同じ形で 1 行足し、状態を「次のリリースで実装済み（Unreleased）」にする。本書の状態を「実装済み」にする。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T4
  T2 --> T4
  T3 --> T4
```

### T1. mDL の必須要素（#195）

- 依存: なし
- 対象: `conformance/vci/claims/mdoc.json`、`conformance/vci/komainu.toml`
- 内容: §4.1・§5.1。F-1（の準備）、F-2。
- 完了条件: §5.1 の受け入れ条件のうち、実行を要しないものがすべて成り立つ。
- 検証:
  - `python3 -I -m json.tool conformance/vci/claims/mdoc.json >/dev/null`
  - `python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1]))["org.iso.18013.5.1"]; print(list(d))' conformance/vci/claims/mdoc.json` が §4.1 の 11 要素をその順で出す
  - `python3 -I -c 'import base64,json,sys; v=json.load(open(sys.argv[1]))["org.iso.18013.5.1"]["portrait"]["$bytes"]; sys.stdout.buffer.write(base64.urlsafe_b64decode(v+"="*(-len(v)%4)))' conformance/vci/claims/mdoc.json | file -` が `JPEG image data` と `1x1` を含む
  - `python3 -I -c 'import tomllib,sys; c=tomllib.load(open(sys.argv[1],"rb")); m=[x for x in c["credential_issuer"]["configurations"] if x["id"]=="org.iso.18013.5.1.mDL"][0]; print([(x["path"][1], x.get("mandatory")) for x in m["claims"]])' conformance/vci/komainu.toml` が 11 要素をその順で、すべて `True` で出す
  - komainu がこの設定とデータを受け付けること（設定を検証するだけのサブコマンドはない）は、T4 の実行の `prepare komainu` と `start komainu` の段階で確かめる

### T2. テスト用 PKI の notBefore（#196）

- 依存: なし
- 対象: `conformance/vci/lib/pki.sh`
- 内容: §4.2・§4.3・§5.2。F-3、F-4、F-6、N-1、N-2。
- 完了条件: 次の検証がすべて通る。
- 検証（`$S` は scratch のディレクトリ。`WORK=$S` で `pki.sh` を読み込む）:
  - 変更前の `pki.sh`（`git show 531202fb8e83f5db9291f0ddfb308c97fac7580b:conformance/vci/lib/pki.sh`。この変更の起点の develop のコミット）で `pki_init` と、`openssl req -new` で作った CSR 3 つ（主体者名は `run.sh` の `make_key` と同じ）を `pki_sign_csr` で署名した結果を保存する。変更後でも同じことをして、`openssl x509 -noout -ext basicConstraints,keyUsage,extendedKeyUsage,subjectKeyIdentifier,authorityKeyIdentifier,subjectAltName,issuerAltName,crlDistributionPoints` の出力から鍵 ID の値を除いたものが、CA と 3 つの葉で変更前と一致する（F-4）
  - 変更後の CA と葉で、`openssl x509 -noout -startdate -enddate` が F-3 の範囲（呼ぶ前後に記録した `T0`・`T1` から求める）と、F-4 の期間の長さになる。葉の `notBefore` が CA の `notBefore` 以上（F-3、F-4）
  - `openssl verify -CAfile $S/pki/issuer/ca.crt <葉>` が 3 つとも `OK`
  - `openssl x509 -noout -serial` の値が 16 進で 16 桁（64 ビット）以上
  - 葉の主体者名が CSR と同じ順序（`openssl x509 -noout -subject -nameopt RFC2253` と `openssl req -noout -subject -nameopt RFC2253` が一致）
  - 同じ `$S` で `pki_sign_csr` を同じ主体者名で 2 回呼んでも失敗しない（`unique_subject = no`）
  - `pki_crl` が成功し、`openssl crl -inform DER -in $S/pki/crl/iaca.crl -noout -text` に失効の行がない
  - `.done` を `2` に書き換えてから `pki_init` を呼ぶと作り直され、`.done` が `3` になる（F-6）
  - `grep -n 'not_before\|date -d' conformance/vci/lib/pki.sh` が何も出さない（N-1）。可能なら `docker run --rm -v <repo>:/r -w /r ubuntu:24.04 bash -c 'apt-get update -qq && apt-get install -y -qq openssl python3 >/dev/null && ...'` で OpenSSL 3.0 でも上の確認の要所（`pki_init` と `pki_sign_csr` が成功し、日付が §4.2 のとおり）が通る
  - `bash -n conformance/vci/lib/pki.sh`、`shellcheck`（入っていれば）

### T3. 想定ファイルとリフレッシュトークンのグラント（#198）

- 依存: なし
- 対象: `conformance/vci/expected-skips.json`（新規）、`conformance/vci/expected-failures.json`（新規）、`conformance/vci/run.sh`
- 内容: §4.4・§4.5・§5.3。F-7、F-8、F-9 の準備。
- 完了条件: 次の検証が通る。F-7・F-9 は T4 の実行で確かめる。
- 検証:
  - `python3 -I -m json.tool conformance/vci/expected-skips.json` と `expected-failures.json` が成功し、内容が §4.4 のとおり
  - `bash -n conformance/vci/run.sh`、`shellcheck`（入っていれば）
  - `run.sh` の想定ファイルの部分を、`EXPECTED_FAILURES`・`EXPECTED_SKIPS` が未設定・空文字・パスの 3 通りで、付く引数と §5.3 の 2 行の表示が §4.5 のとおりになることを確かめる（その部分を取り出した小さなスクリプトでよい）。T4 の実行ログでも 2 行を確かめる

### T4. 手元で全プランを走らせ、文書を直す

- 依存: T1、T2、T3
- 対象: `docs/conformance/oid4vci.md`、`conformance/vci/README.md`、`CHANGELOG.md`、`docs/design/README.md`、本書（状態）。結果によっては `conformance/vci/expected-failures.json`
- 内容: §5.4。F-1、F-3（`run.sh` 側）、F-5、F-7、F-9、F-10 を実行結果で確かめる。
  1. `cargo build --release -p komainu-server` の後、`date -u +%s` で開始時刻を記録して `conformance/vci/run.sh all` を走らせ、終わったら終了時刻を記録する。`$PKI/issued/{mdoc,sd-jwt-vc,status-list}.pem` の先頭の証明書の `notBefore` を F-3 の T4 側の基準と比べる（プランごとに分けて走らせるときは、それぞれの前後で記録し、最後の実行の証明書を比べる）（1 プランで数十分かかる。プランごとに分けて走らせてもよい。`.work/pki` は T2 の変更で作り直される）。
  2. `conformance/vci/.work/results/<plan>.log` と、`python3 -I conformance/vci/lib/conditions.py <zip>...` の出力から、プランごとのモジュール数・合格・スキップ・失敗と、残った失敗の条件を集める。
  3. F-1・F-5・F-7・F-9 が成り立つか確かめる。成り立たないときは次のとおりにする。
     - F-5 だけが落ち、ログの 2 つの値の差が 120 秒以内: N-3 の揺らぎとみなし、そのプランだけ走らせ直す。
     - F-1・F-3・F-7 が成り立たない、または F-5 が上以外の理由で落ちた: T1〜T3 の作りの問題として直し、該当するプランを走らせ直す。直せなければ止まって報告する。
     - `oid4vci-1_0-issuer-metadata-test-signed` に想定どおりの WARNING が出た: §4.4 の条件を満たすなら `expected-failures.json` に足し、走らせ直さずに文書に書く（足した項目は次の実行で確かめる、と報告に書く）。
     - リフレッシュトークンのモジュールで FAILURE が出た（F-9 は満たすが komainu の振る舞いが原因のもの）: 想定ファイルには入れず、Known failures に「komainu の振る舞いを見直す候補」として書き、報告する。
  4. §5.4 のとおり文書を直す。
- 完了条件: F-10。文書の数字が `.work/results` の実行結果と一致する。
- 検証:
  - `conformance/vci/.work/results/<plan>.log` の要約と、Known failures の数字を突き合わせる
  - `cd site && npm ci && npm run build && npm run check:links`（`docs/` を変えるため）

## 7. 未決事項

なし。
