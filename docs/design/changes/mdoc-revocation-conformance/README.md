# mdoc の失効情報を適合テストで通す 設計書

- 状態: レビュー済み
- 最終更新: 2026-12-07
- 関連: [#39](https://github.com/ryoshrimp/komainu/issues/39)、[changes/vci-conformance](../vci-conformance/README.md)、[changes/token-status-list](../token-status-list/README.md)、[changes/mdoc-mso](../mdoc-mso/README.md)、[docs/conformance/oid4vci.md](../../../conformance/oid4vci.md)、[draft-ietf-oauth-status-list-21 §5.2](https://www.ietf.org/archive/id/draft-ietf-oauth-status-list-21.html#section-5.2)、ISO/IEC 18013-5 Table B.3・B.9・B.10・12.3.6

## 1. 概要

OpenID4VCI の適合テスト（`oid4vci-1_0-issuer-haip-test-plan`、スイート `release-v5.3.5`）の mdoc プランでは、Credential を発行するほぼすべてのモジュールが、失効情報に関する 2 つの条件で FAILURE になっている。

- `FetchMdocDsCertificateCrl`: DS 証明書の CRL 配布点 `http://example.com/komainu-conformance.crl` が 404 になる。スイートは配布点から **DER の X.509 CRL**（`application/pkix-crl`、Table B.10 のプロファイル）を取りに行く。CWT ではない。原因はテスト環境で、テスト PKI が CRL を作って配っていない。
- `ValidateMdocRevocationListCwtFormat`: MSO の `status` が指す komainu 自身の CWT Status List Token の protected header に、型（COSE ラベル 16、`type`）がない。`komainu-status-list` の `build_cwt` が型を content type（ラベル 3）に書いているためで、draft-ietf-oauth-status-list-21 §5.2 の REQUIRED に反している（komainu 本体のバグ）。

本書では、テスト PKI で Table B.10 どおりの CRL を作り、既存の Caddy から配る。あわせて `build_cwt` の型をラベル 16 に直す。また、同じ実行で出ている証明書プロファイルの警告（葉の `basicConstraints` が critical、Status List 署名証明書の EKU が critical）もテスト PKI 側で直す。

`docs/conformance/oid4vci.md` は「スイートは CWT の identifier list を求めている」と書いているが、これは誤りなので直す。

## 2. 要件

### 2.1 利用者と目的

- komainu のメンテナー。`conformance/vci/run.sh haip-mdoc-*` の結果から、テスト環境が原因の失敗と komainu 本体のバグをなくし、残った失敗が本当に見るべきものだけになるようにする。
- CWT の Status List Token を使う komainu の利用者。Verifier が draft-21 どおりの型ヘッダーを読めるようにする。

### 2.2 スコープ

- やること
  - `komainu-status-list` の `build_cwt` で、protected header の型をラベル 3（content type）からラベル 16（type）に置き換える。値は今と同じ `"application/statuslist+cwt"`（テキスト）。ラベル 3 は書かない。
  - `komainu-cose` の `header::label` に `TYP: i64 = 16` を足す。
  - テスト PKI（`conformance/vci/lib/pki.sh`）で、発行用 CA（IACA 相当）の CRL を DER で作る。`run.sh` を実行するたびに作り直す。
  - Caddy（`conformance/vci/Caddyfile`）で、その CRL を `http://komainu.test/crl/iaca.crl` から `application/pkix-crl` で返す。
  - 発行用 CA とその葉（`mdoc`、`sd-jwt-vc`、`status-list`）の CRL 配布点を上の URL にする。
  - 葉の証明書の拡張を用途ごとに分ける。`basicConstraints` はどの葉にも付けない。EKU の mdlDS（critical）は `mdoc` だけに付ける。
  - 古い `.work/pki`（配布点が example.com のもの）を自動で作り直すため、PKI に版番号を持たせる。
  - 書き出したログから条件ごとの FAILURE・WARNING を数えるスクリプト `conformance/vci/lib/conditions.py` を足す（受け入れ確認と Known failures の更新に使う）。
  - `docs/conformance/oid4vci.md` の Known failures を、修正後の実行結果で書き直す。公開スイートで走らせる手順に CRL の配布を足す。
  - チェックリスト `docs/security/status-list.md`、CHANGELOG、設計書の索引 `docs/design/README.md` を直す。
- やらないこと
  - komainu 自身が CRL を作ったり配ったりすること。CRL の署名者は IACA で、komainu は IACA の秘密鍵を持たない。
  - TLS 用 CA とウォレット用 CA の CRL 配布点（`http://example.com/komainu-conformance.crl` のまま）。スイートはこれらの CRL を取りに行かない。
  - 失効した DS 証明書を CRL に載せる否定系のテスト。
  - 別件として見つかった次の失敗の修正。Known failures に記録するだけにする。
    - `EnsureMdocMdlMandatoryDataElementsPresent`（`claims/mdoc.json` に mDL の必須要素が足りない）
    - mdoc のバッチの `VCIEnsureBatchTimeClaimsNotLinkable` の警告
    - `oid4vci-1_0-issuer-happy-flow` の `EnsureHttpStatusCodeIsAnyOf`
  - CWT の型に CoAP Content-Format ID（整数）を使うこと。draft-21 はテキストと整数のどちらも認めているので、テキストのままにする。
  - komainu 側の CWT Status List Token の検証（Verifier 側）。komainu は CWT の Status List Token を読まない（`StatusListChecker` は JWT だけ）。

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | CWT の型をラベル 16 に書く | `build_cwt` の出力の protected header で、`Label::Int(16)` が `Value::Text("application/statuslist+cwt")` になり、`Label::Int(3)` はない。tag 18、`alg`、`kid`、`x5chain`、ペイロードは今と変わらない（`crates/status-list/tests/token.rs` の `cwt_verifies_and_has_claims` で確かめる） |
| F-2 | `komainu-cose` に `TYP` がある | `komainu_cose::label::TYP == 16`。rustdoc は `` `type` (RFC 9596) `` |
| F-3 | CRL が Table B.10 の形 | `openssl crl -inform DER -in .work/pki/crl/iaca.crl -noout -text` で、Version 2、Issuer が発行用 CA の subject と同じ、Signature Algorithm が `ecdsa-with-SHA256`、CRL 拡張が Authority Key Identifier（keyid だけ、発行用 CA の SKI と同じ）と CRL Number の 2 つだけ（どちらも非 critical）、`No Revoked Certificates.`、Next Update が Last Update のちょうど 30 日後。`openssl crl -inform DER -in .work/pki/crl/iaca.crl -CAfile .work/pki/issuer/ca.crt -noout` が `verify OK` を出す。`openssl asn1parse -inform DER` の最初の行の `hl + l` がファイルの大きさ（`wc -c`）と同じ |
| F-4 | CRL を実行のたびに作り直す | `run.sh` を 2 回続けて走らせると、2 回目の CRL の Last Update が 1 回目より後で、CRL Number が 1 回目より 1 大きい。CA の鍵と証明書（`tls`・`issuer`・`wallet` の `ca.key`・`ca.crt`）は作り直さない（komainu の鍵と葉の証明書は今までどおり毎回作る） |
| F-5 | CRL を HTTP で配る | compose のネットワークの中から `GET http://komainu.test/crl/iaca.crl`（`Accept: application/pkix-crl`）が 200、`Content-Type: application/pkix-crl`、本文が `.work/pki/crl/iaca.crl` とバイト単位で同じ。`http://komainu.test/` の他のパス（`/`、`/crl/`、`/crl/other.crl`）は 404。`https://komainu.test` の今の振る舞い（komainu への転送）は変わらない |
| F-6 | 配布点が新しい URL | 発行用 CA の証明書と、`run.sh` が発行する `mdoc`・`sd-jwt-vc`・`status-list` の葉の証明書で、CRL Distribution Points が `URI:http://komainu.test/crl/iaca.crl` だけになる。TLS 用とウォレット用の CA とその葉は今のまま |
| F-7 | 葉の拡張が用途どおり | `mdoc` の葉: `keyUsage`（critical、digitalSignature のみ）、`extendedKeyUsage`（critical、`1.0.18013.5.1.2` のみ）、SKI、AKI（keyid）、SAN `DNS:komainu.test`、IAN `email:certification@oidf.org`、CRL DP（F-6）。`basicConstraints` はない。`sd-jwt-vc` と `status-list` の葉: 上から `extendedKeyUsage` を除いたもの。どれも `komainu credential-key attach-cert` に受け付けられる（`run.sh` の「prepare komainu」の段で失敗しない） |
| F-8 | 古い PKI を作り直す | `.work/pki/.done` がない、または中身が `PKI_VERSION`（`2`）と違うとき、`pki_init` は `.work/pki` を消して作り直す（今の `.done` は空ファイルなので作り直される）。中身が同じなら作り直さない |
| F-9 | 条件ごとの集計 | `python3 -I conformance/vci/lib/conditions.py <zip>...` が、書き出したログ（`run-test-plan.py --export-dir` の zip）の中の全モジュールについて、`result` が `FAILURE` か `WARNING` のエントリーを `(result, src)` ごとに数え、§5.6 の形式で出す。該当がなければ何も出さずに終了コード 0 |
| F-10 | 適合テストで失敗が消える | 修正後に `conformance/vci/run.sh haip-mdoc-wallet` と `haip-mdoc-issuer` を走らせ、F-9 で集計すると、次の条件が FAILURE にも WARNING にも出ない: `FetchMdocDsCertificateCrl`、`EnsureContentTypeMdocDsCertificateCrl`、`ValidateMdocDsCertificateCrl`、`EnsureMdocDsCertificateCrlNextUpdateWithin90Days`、`EnsureMdocDsCertificateNotRevokedByCrl`、`ValidateMdocRevocationListCwtFormat`、`ValidateMdocDsCertificateProfile`、`ValidateMdocRevocationListSignerCertificateProfile`。`haip-sdjwt-wallet` と `haip-sdjwt-issuer` では、T0 の基準にない `(result, src)` が増えない。4 プランとも、上の条件以外で基準にない `(result, src)` が出たら、今回の変更が原因かを調べ、原因なら直す（原因でなければ Known failures に書く）。ただし `src` が `WebRunner` のものと、Known failures の「Limits of the scripted browser」に挙がったモジュール（`fapi2-security-profile-final-user-rejects-authentication` と `fapi2-security-profile-final-par-*request_uri*`）の中の失敗は、実行ごとにぶれるので比較から外す |
| F-11 | 手順書が実態に合う | `docs/conformance/oid4vci.md` の Known failures に、F-10 の実行で残った失敗だけが、スイートの版と実行日とともに載る。CWT の identifier list を求めているという記述はなくなる。「Run it against the public suite」に、DS 証明書の CRL 配布点で IACA の DER CRL を配ることが書かれている |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 鍵を外に出さない | CA の秘密鍵と openssl ca のデータベースは `.work/pki` の外に書かない。Caddy に渡すのは今と同じ `.work/pki` の読み取り専用のマウントで、配るのは `/pki/crl/` の下だけ | コードレビュー（Caddyfile の `root` と `handle` の範囲） |
| N-2 | 実行時間 | `pki_crl` 1 回が 2 秒未満 | `WORK="$PWD/conformance/vci/.work" bash -c '. conformance/vci/lib/pki.sh; time pki_crl'`（`WORK` は絶対パスにする。`run.sh` も絶対パスで渡している） |

### 2.5 前提と制約

- スイートは `SUITE_IMAGE_TAG=release-v5.3.5`（`conformance/vci/versions.env`）。条件の中身はこの版の `ValidateMdocCredential`（`validateDsCertificateCrl`、`validateMsoRevocationList`）に合わせている。
- スイートのコンテナは `komainu.test` を Caddy の別名として名前解決する（`compose.yml` の `caddy` の `aliases`）。Caddy は `auto_https off` なので、`http://komainu.test` のサイトを足せば 80 番で受ける。
- openssl 3 の `openssl ca -gencrl` で Table B.10 の形の CRL が作れることを確かめてある（失効がないとき `revokedCertificates` は出ない。`crl_extensions` に `authorityKeyIdentifier = keyid:always` だけを書くと、拡張は AKI と CRL Number だけになる）。
- 葉は `openssl x509 -req` で発行していて、`openssl ca` のデータベース（`index.txt`）には載らない。CRL は常に空になる。これでよい（失効の否定系はやらない）。
- komainu の DS プロファイル検査（`crates/jose/src/x509/profile.rs`）は EKU mdlDS の critical、CRL DP、IAN を要求し、葉の `basicConstraints` は任意（`validate.rs` の `check_leaf`）。`status-list` と `sd-jwt-vc` は `CertificateProfile::Basic` で、EKU は要らない。
- `komainu-status-list`、`komainu-cose`、`conformance/vci/` はどれもまだリリースしていない（CHANGELOG の `[Unreleased]` の `### Added` で初めて出てくる）。そのため `build_cwt` の修正は Fixed には書かず、既存の Added の項目の文面を直す（§5.7）。

## 3. 全体構成

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| CWT の型ヘッダー | Status List Token（CWT）の protected header にラベル 16 を書く | `crates/cose/src/header.rs`、`crates/status-list/src/token.rs` | 本書 §5.1 |
| テスト PKI | 発行用 CA の CRL を作る。葉の拡張を用途ごとに分ける。PKI の版を見る | `conformance/vci/lib/pki.sh`、`conformance/vci/run.sh` | 本書 §5.2〜§5.4 |
| CRL の配信 | Caddy で `http://komainu.test/crl/iaca.crl` を返す | `conformance/vci/Caddyfile` | 本書 §5.5 |
| 条件の集計 | 書き出したログから FAILURE・WARNING を条件ごとに数える | `conformance/vci/lib/conditions.py`（新規） | 本書 §5.6 |
| 文書 | 手順書、チェックリスト、CHANGELOG、索引 | `docs/conformance/oid4vci.md`、`docs/security/status-list.md`、`CHANGELOG.md`、`docs/design/README.md` | 本書 §5.7 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| CRL の作成 | `openssl ca -gencrl` | 既存の PKI がすでに openssl を使っている。Table B.10 の形になることを確かめた | Python の `cryptography`（`run.sh` の前提に依存を増やす） |
| CRL の配信 | 既存の Caddy に `http://komainu.test` のサイトを足す | コンテナも名前も増やさない | 専用のホスト名（`crl.komainu.test`）、専用のコンテナ |
| 型ヘッダーの値 | テキスト `"application/statuslist+cwt"` | 今の値のままラベルだけを直せる。スイートはどちらも受け付ける | CoAP Content-Format ID（整数） |

### 3.2 主要な流れ

1. `run.sh` が `pki_init`（必要なら PKI を作り直す）、続けて `pki_crl`（毎回 CRL を作る）を呼ぶ。
2. `make_key <usage> <subject>` が CSR を `pki_sign_csr <csr> <out> <usage>` に渡し、用途ごとの拡張で葉を発行する。
3. Caddy が `/pki/crl/iaca.crl` を `http://komainu.test/crl/iaca.crl` で返す。
4. スイートが mdoc を受け取ると、DS 証明書の CRL DP から CRL を取り（`FetchMdocDsCertificateCrl`）、Table B.10 で検査する。MSO の `status` から komainu の CWT Status List Token を取り（`FetchMdocRevocationList`）、型や署名を検査する。
5. `run.sh` の後で `conditions.py` が書き出したログを集計する。

## 4. コンポーネント間の契約

### 4.1 `pki.sh` の関数（`run.sh` から呼ぶ）

```sh
PKI_VERSION=2                                    # pki.sh の先頭で定義する。PKI の作り方を変えたら上げる
ISSUER_CRL_URL=http://komainu.test/crl/iaca.crl  # 発行用 CA とその葉の CRL DP

pki_init                       # 変更: .done の中身が PKI_VERSION と違えば作り直す。発行用 CA の openssl ca の準備もする
pki_crl                        # 新規: $PKI/crl/iaca.crl（DER）を作り直す。失敗すれば非 0 で終わる
pki_sign_csr <csr> <out> <usage>  # 変更: usage は mdoc | sd-jwt-vc | status-list。それ以外は標準エラーに
                                  #       "pki_sign_csr: unknown usage <usage>" を出して return 2 する（exit はしない）
```

`pki_init`・`pki_crl`・`pki_sign_csr` の失敗は、`run.sh` の `trap env_fail ERR` で「environment failure」（終了コード 2）になる。今と同じ扱いである。

### 4.2 ファイルの配置（`.work/pki` の下）

| パス | 内容 | 作るもの |
|---|---|---|
| `.done` | `PKI_VERSION` の値（`2` と改行） | `pki_init` |
| `issuer/ca.key`、`issuer/ca.crt` | 発行用 CA（今と同じ。CRL DP だけ変わる） | `pki_init` |
| `issuer/ca.cnf` | `openssl ca` の設定（§5.3） | `pki_init` |
| `issuer/index.txt` | 空のデータベース | `pki_init` |
| `issuer/crlnumber` | 次の CRL Number（16 進。最初は `1000`） | `pki_init`。`openssl ca` が更新する |
| `issuer/crlnumber.old`（openssl の版によっては `index.txt.attr` も） | `openssl ca` が作る副産物 | `pki_crl`（openssl） |
| `issuer/ca.srl` | 既存。葉の通し番号 | `pki_sign_csr`（openssl x509 -req） |
| `crl/iaca.crl` | DER の CRL。`/pki` の下で Caddy が配るのはこのファイルだけ | `pki_crl` |
| `issued/<usage>.pem` | 確認用に残す、取り付けた葉と CA のチェーン（§5.4） | `run.sh` の `make_key` |

### 4.3 CRL の URL

`http://komainu.test/crl/iaca.crl`。`pki.sh` の `ISSUER_CRL_URL` と `Caddyfile` の両方に書く（Caddyfile は変数を読めないので 2 か所。`pki.sh` の定義の横に「Caddyfile と合わせる」とコメントを書く）。

## 5. コンポーネント詳細

### 5.1 CWT の型ヘッダー

- 配置: `crates/cose/src/header.rs`、`crates/status-list/src/token.rs`、`crates/status-list/tests/token.rs`
- 関連要件: F-1、F-2

`komainu-cose`:

```rust
pub mod label {
    // 既存: ALG, CRIT, CONTENT_TYPE, KID, X5CHAIN
    /// `type` (RFC 9596)
    pub const TYP: i64 = 16;
}
```

`label` モジュールの doc の「RFC 9052 §3.1 and RFC 9360」に RFC 9596 を足す（例: `Header labels defined by RFC 9052 §3.1, RFC 9360 and RFC 9596 that this crate uses.`）。足すのは定数だけで、`Sign1::check_crit` が `crit` で受け付けるラベルの一覧、`crates/cose/README.md` の型つきヘッダーの一覧、`docs/security/rfc9052.md` は変えない（`TYP` を読む機能は足さないので、`crit` に `16` があれば今までどおり拒む）。

`build_cwt`: `protected.insert(komainu_cose::label::CONTENT_TYPE, ...)` を `protected.insert(komainu_cose::label::TYP, text(TokenFormat::Cwt.media_type()))` に置き換える。doc comment の「with content type `application/statuslist+cwt`」を「with type (label 16) `application/statuslist+cwt`」に直す。

テスト: `cwt_verifies_and_has_claims` の型の確認を `Label::Int(label::TYP)` に変え、`protected.get(&Label::Int(label::CONTENT_TYPE))` が `None` であることも確かめる。CWT を作る他のテスト（`cwt_without_kid_and_aggregation_uri` など）が型を確かめていれば、同じように直す。

### 5.2 PKI の版

- 配置: `conformance/vci/lib/pki.sh`
- 関連要件: F-8

`pki_init` の先頭の `if [ -f "$PKI/.done" ]; then return 0; fi` を、`.done` の中身が `$PKI_VERSION` と同じときだけ戻るように変える。最後の `touch "$PKI/.done"` は `echo "$PKI_VERSION" > "$PKI/.done"` にする。`truststore.jks`（`run.sh` が `$PKI/tls` に作る）は PKI と一緒に消えて、`run.sh` が作り直す（今と同じ）。

### 5.3 CA と CRL

- 配置: `conformance/vci/lib/pki.sh`、`conformance/vci/run.sh`
- 関連要件: F-3、F-4、F-6

`_ca <dir> <subject> <crl_url>`: 3 つ目の引数を足し、`crlDistributionPoints=URI:<crl_url>` に使う。TLS 用とウォレット用の CA は今の `http://example.com/komainu-conformance.crl` を渡す。発行用 CA には `$ISSUER_CRL_URL` を渡す。

`pki_init` で、発行用 CA を作った後に次を用意する。

```ini
# $PKI/issuer/ca.cnf
[ca]
default_ca = iaca

[iaca]
dir = .
database = $dir/index.txt
crlnumber = $dir/crlnumber
certificate = $dir/ca.crt
private_key = $dir/ca.key
default_md = sha256
default_crl_days = 30
crl_extensions = crl_ext

[crl_ext]
authorityKeyIdentifier = keyid:always
```

`index.txt` は空で、`crlnumber` は `1000` と改行。

`pki_crl`:

1. `mkdir -p "$PKI/crl"`
2. `(cd "$PKI/issuer" && openssl ca -config ca.cnf -gencrl -out "$PKI/crl/iaca.crl.pem")`（`ca.cnf` の `dir = .` は作業ディレクトリを指すので、必ず `$PKI/issuer` で実行する。リポジトリの場所が変わっても使い回せる。標準エラーは捨てずに、失敗したときに見えるようにする）
3. `openssl crl -in "$PKI/crl/iaca.crl.pem" -outform DER -out "$PKI/crl/iaca.crl"`、続けて `.pem` を消す

`run.sh` の `stage=pki` で、`pki_init` の直後に `pki_crl` を呼ぶ。毎回呼ぶので、PKI を使い回しても nextUpdate は切れない。

### 5.4 葉の証明書

- 配置: `conformance/vci/lib/pki.sh`、`conformance/vci/run.sh`
- 関連要件: F-7

`pki_sign_csr <csr> <out> <usage>` の拡張ファイルを、次の共通部分と用途ごとの部分から作る。

```text
# 共通
keyUsage=critical,digitalSignature
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
subjectAltName=DNS:komainu.test
issuerAltName=email:certification@oidf.org
crlDistributionPoints=URI:<ISSUER_CRL_URL>
# usage=mdoc のときだけ
extendedKeyUsage=critical,1.0.18013.5.1.2
```

`basicConstraints` は書かない。`run.sh` の `make_key` は `pki_sign_csr "$csr" "$chain" "$1"` と用途を渡し、取り付けたチェーンを `$WORK/pki/issued/<usage>.pem`（葉、CA の順）に残す（`mkdir -p` する。確認用で、次の実行で上書きされる）。

### 5.5 CRL の配信

- 配置: `conformance/vci/Caddyfile`
- 関連要件: F-5、N-1

```caddyfile
# The issuer CA's CRL, named by the CRL distribution point of the issuer certificates (lib/pki.sh ISSUER_CRL_URL).
http://komainu.test {
	handle /crl/iaca.crl {
		root * /pki
		header Content-Type application/pkix-crl
		file_server
	}
	respond 404
}
```

`file_server` がファイルの拡張子から `Content-Type` を決めて上書きしないことを、F-5 の確認（curl などで見る）で確かめる。上書きされたら、`header` を `>Content-Type`（応答の直前に設定）にするなど、F-5 を満たす書き方にする。`compose.yml` は変えない（`/pki` はすでに読み取り専用でマウントしてある）。

F-5 の確かめ方の例（`run.sh ... --keep` で残したまま。`<out>` は作業用の場所）:

```sh
docker run --rm --network komainu-vci-conformance_default komainu-vci-conformance-runtime \
  python3 -I -c 'import sys,urllib.request as u; r=u.urlopen(u.Request("http://komainu.test/crl/iaca.crl", headers={"Accept":"application/pkix-crl"})); print(r.status, r.headers["Content-Type"], file=sys.stderr); sys.stdout.buffer.write(r.read())' > <out>
cmp <out> conformance/vci/.work/pki/crl/iaca.crl
```

404 の確認は、同じ形で `/`、`/crl/`、`/crl/other.crl` を取り、`urllib.error.HTTPError` の `code` が 404 であることを見る。

### 5.6 条件の集計

- 配置: `conformance/vci/lib/conditions.py`（新規）
- 関連要件: F-9

```text
usage: python3 -I conditions.py <export.zip>...
```

- 各 zip の中の `*.json`（`.sig` は読まない）を読み、トップレベルの `results`（ログエントリーの配列）を見る。`testInfo.testName` があればモジュール名に使い、なければファイル名の `test-log-<name>-<id>.json` の `<name>` を使う。
- `results` がない JSON は 0 件として読み飛ばす。`testInfo.testName` もないときのファイル名からの取り出しは、`test-log-` を除き、`.json` を除き、最後の `-` より前を名前とする（名前自体に `-` を含むため）。
- `result` が `FAILURE` か `WARNING` のエントリーを `(result, src)` で数える。`src` がないエントリーは `src` を `-` として数える。`src` にはスイートの条件名のほか、モジュール名や `WebRunner` なども入るが、区別せずそのまま数える。
- 出力（標準出力）: 件数の降順、同数なら `result` の昇順、`src` の昇順で 1 行ずつ。

  ```text
  <件数>\t<result>\t<src>\t<モジュール名をカンマ区切り、重複なし、名前順>
  ```

- 終了コード: 0（数え終えた）、2（引数がない、zip が読めない、JSON が読めない、`results` が配列でない、エントリーがオブジェクトでない）。2 のときは標準エラーに理由を 1 行出す。
- 標準ライブラリだけを使う（`zipfile`、`json`、`collections`）。

### 5.7 文書

- `docs/conformance/oid4vci.md`
  - 「Known failures」を、修正後の 4 プランの実行結果（T3 の `run.sh all`）で書き直す。冒頭の「First local runs against suite `release-v5.3.5`」に実行日を足す。
  - mdoc の節から、CRL と CWT の失敗、「CWT identifier list」の記述、「Whether komainu should publish such a list itself」の一文を消す。残った mdoc の失敗（`EnsureMdocMdlMandatoryDataElementsPresent`、バッチの時刻の警告など）を書く。
  - 「Run it locally」に、`run.sh` がテスト PKI の CRL を毎回作り、Caddy が `http://komainu.test/crl/iaca.crl` で配ることを 1〜2 文で足す。結果の集計に `lib/conditions.py` を使えることも書く。
  - 「Run it against the public suite」に、mdoc を発行するなら DS 証明書の CRL 配布点で IACA の DER CRL（`application/pkix-crl`、ISO/IEC 18013-5 Table B.10）を配る手順を 1 項足す。
- `docs/security/status-list.md`:
  - §5.2「16 (type): REQUIRED.」の行: 根拠を「`build_cwt` writes `application/statuslist+cwt` at label 16 (`komainu_cose::label::TYP`), not content type (3). Test: `cwt_verifies_and_has_claims`」に直す。
  - §11.2 の CWT の行: 「protected `alg` and content type」を「protected `alg` and type (16)」に直す。
- `CHANGELOG.md` の `[Unreleased]` の `### Added` にある既存の項目を直す（どれも未リリースなので Fixed・Changed は作らない）。
  - 「The `komainu-status-list` crate」の項目: `build_cwt` の説明に、CWT の型を protected header の type（label 16）に書くことを足す（例: `... make the Status List Token (JWT with typ statuslist+jwt, and CWT with type (label 16) application/statuslist+cwt, ...`）。
  - 「The `komainu-cose` crate」の項目: 末尾に `` `label::TYP` (16, RFC 9596) `` を足す。
  - 「`conformance/vci/`」の項目: テスト PKI の CRL を Caddy が `http://komainu.test/crl/iaca.crl` で配ることと、`lib/conditions.py`（書き出したログの集計）を 1 文で足す。
- `docs/design/README.md` の表に本書の行を足す（他の行と同じ形。`#39` の一部）。本書の状態は全タスクの後に「実装済み」にする。

## 6. タスク計画

```mermaid
graph LR
  T0 --> T1
  T0 --> T3
  T1 --> T2
  T2 --> T3
```

### T0. 修正前の基準を取る

- 依存: なし
- 対象: なし（リポジトリのファイルは変えない）
- 内容: T1 に着手する前に、この worktree で修正前のコード（`origin/develop`）を `cargo build --release -p komainu-server` でビルドし、修正前の `conformance/vci/` で `run.sh all` を走らせる（`.work` は worktree ごとに 1 つなので、T1 以降に同じ worktree で取ると修正後の状態になる）。各プランの zip を §5.6 と同じ規則（`result` が FAILURE・WARNING の `(result, src)` を数える）で集計し、作業用の場所（リポジトリの外。`.work` は作り直されるので使わない）に `baseline-<plan>.tsv` として残す。T2 より前は `conditions.py` がないので、同じ規則の一回限りのスクリプトで数える。F-10 の比較のもとになる。PR 本文にも要点を書く
- 完了条件: 4 プランの基準のファイルがある
- 検証: 各ファイルに、§1 の 2 つの FAILURE（mdoc の 2 プラン）が載っている

### T1. CWT Status List Token の型をラベル 16 にする

- 依存: なし
- 対象: `crates/cose/src/header.rs`、`crates/status-list/src/token.rs`、`crates/status-list/tests/token.rs`、`docs/security/status-list.md`、`CHANGELOG.md`（`komainu-status-list` と `komainu-cose` の項目）
- 内容: §5.1 と §5.7 のチェックリスト・CHANGELOG の該当分。F-1、F-2
- 完了条件: F-1 と F-2 を確かめるテストが通る。ワークスペースの既存のテストが通る
- 検証:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`
  - `cargo nextest run --workspace --features pg-tests`（`nextest` がなければ `cargo test`。Docker が要る）
  - `cargo test --doc --workspace --features pg-tests`

### T2. テスト PKI の CRL と葉の拡張、CRL の配信、集計スクリプト

- 依存: T1（`CHANGELOG.md` を同じく直すので、T1 の後に行う）
- 対象: `conformance/vci/lib/pki.sh`、`conformance/vci/run.sh`、`conformance/vci/Caddyfile`、`conformance/vci/lib/conditions.py`（新規）、`CHANGELOG.md`（`conformance/vci/` の項目）
- 内容: §4、§5.2〜§5.6。F-3〜F-9、N-1、N-2
- 完了条件: F-3〜F-9 を満たす。`shellcheck conformance/vci/run.sh conformance/vci/lib/pki.sh` に新しい指摘が出ない（`shellcheck` があれば）
- 検証:
  - `conformance/vci/run.sh haip-mdoc-wallet --keep` を走らせ、F-3（openssl のコマンド）、F-5（§5.5 の例）、F-6・F-7（`openssl x509 -noout -text -in .work/pki/issued/<usage>.pem` と `.work/pki/issuer/ca.crt`）を確かめ、`conformance/vci/run.sh --down`
  - F-4: もう一度 `run.sh haip-mdoc-wallet` を走らせ、CRL の Last Update と CRL Number を比べる
  - F-8: `.done` を空にして走らせると PKI が作り直され、`2` のままだと作り直されないことを、`issuer/ca.crt` の更新時刻で確かめる
  - F-9: `python3 -I conformance/vci/lib/conditions.py conformance/vci/.work/results/haip-mdoc-wallet/*.zip`
  - 検証の前に `cargo build --release -p komainu-server` で T1 を含むバイナリにする（`run.sh` は既存の `target/release/komainu` を使い回す）

### T3. 適合テストで確かめ、手順書と索引を直す

- 依存: T0、T2（T2 は T1 に依存する）
- 対象: `docs/conformance/oid4vci.md`、`docs/design/README.md`、`docs/design/changes/mdoc-revocation-conformance/README.md`（状態を「実装済み」に）
- 内容: §5.7 の手順書と索引。F-10、F-11
- 完了条件: F-10 と F-11 を満たす。`docs/` を変えるので、サイトのビルドとリンク検査が通る
- 検証:
  - `cargo build --release -p komainu-server`（T1 を含むバイナリにする。`run.sh` は既存の `target/release/komainu` を使い回すので、必ず作り直す）
  - `conformance/vci/run.sh all`、続けて各プランの zip を `conditions.py` で集計し、T0 の基準と `(result, src)` 単位で比べて F-10 を確かめる
  - `cd site && npm ci && npm run build && npm run check:links`

## 7. 未決事項

なし。
