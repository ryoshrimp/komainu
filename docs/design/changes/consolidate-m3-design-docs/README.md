# M3 の設計書の領域ごとの統合 設計書

- 状態: レビュー済み
- 最終更新: 2026-12-20
- 関連: Issue #289、トラッキング #35、M2 の統合（#214、PR #250。計画は `git show cdf0916:docs/design/changes/consolidate-m2-design-docs/README.md`）、crate と feature の整理（#288、PR #291）

## 1. 概要

`docs/design/changes/` に設計書が 17 ディレクトリある。M3（FAPI 2.0）の 14 本、M3 の crate と feature の整理（`m3-crate-boundaries`）、M2 から残る 2 本（`credential-issuance-guide`、`site-m2`）である。M2 の統合と同じ進め方で、これらを領域の「今の設計」を表す文書にまとめ、旧文書を消して `changes/` を空にする。新しい領域は作らない。大きい主題は既存の領域のトピックのファイルにする。旧文書はタグ `design-docs-m3` で開けるようにする。

## 2. 要件

### 2.1 利用者と目的

| 利用者 | 目的 |
|---|---|
| 開発者（メンテナー） | FAPI モード、mTLS、Message Signing の今の設計と理由を、領域の文書で読める |
| 過去の Issue / PR を読む人 | 本文が挙げる旧文書の内容を、タグか対応表からたどれる |
| 準拠表（`docs/security/`）を読む人 | `Design notes` と行のリンクから、今の設計の節に飛べる |

### 2.2 スコープ

- やること
  - 旧文書 17 本を §4.1 の領域の文書と `docs/security/README.md` にまとめる
  - 未対応の事項を洗い出し、開いた Issue に結び付ける。なければ起票する（§4.5）
  - `docs/design/README.md` の領域の索引、ロードマップの表、対応表を更新する（§4.4）
  - 旧文書を消し、旧文書へのリンクと旧パスを新しい節に付け替える
  - `docs/security/` の、閉じた Issue や対応済みの Issue を未対応として指している箇所を直す（§4.6）
  - サイトを確かめる（`docs/security/` などから作るため）
- やらないこと
  - 設計の変更とコードの変更。例外は `crates/resource-server/src/http_signatures/verify.rs` のコメントの旧パス 1 か所
  - Issue のチェックボックスの更新、Issue を閉じること、既存の Issue の本文の書き換え。旧文書のパスを挙げている開いた Issue は、#289 のほかにない
  - 準拠表の要件の判定のやり直し
  - M1・M2 の統合で作った節の書き直し。M3 の変更で今の実装と食い違った記述だけを直す
  - FAPI 2.0 の手引きと、サイトを M3 に合わせること（#290）
  - `CHANGELOG.md` の変更（利用者に見える変更がない）

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 旧文書 17 本がすべて新しい節に対応づいている | T11 の「対応表の検査」が何も出さない |
| F-2 | 新しいトピックのファイルが §4.2 の形に従う | 共通の検証の見出しの検査が通る |
| F-3 | コードから読み取れる記述が残っていない | §4.3 の「削る」に挙げたものがない。共通の検証の grep と各タスクのレビューで確かめる |
| F-4 | 旧文書の設計判断が失われていない | 旧文書の「却下した案」「見送った候補」「理由」が、新しい文書の設計判断の記録か振る舞いの決定にある。後の文書か実装が覆した判断は、§4.2 のとおり最後の判断の形にする。各タスクのレビューで旧文書と突き合わせる |
| F-5 | 未対応の事項に Issue がある | PR を作る時点で `git grep -nE '起票予定\|C-[a-z-]+-[0-9]' -- docs` が何も出さない |
| F-6 | リンク切れがない | T11 のリンク検査とサイトの確認が通る |
| F-7 | 旧パスへの参照が残っていない | T11 の「旧パスの検査」が何も出さない |
| F-8 | 旧文書をタグで開ける | `git show design-docs-m3:docs/design/changes/jar/README.md` が中身を出し、`git ls-remote --tags origin design-docs-m3` が行を出す |
| F-9 | crate と feature を #288 の後の形で書いている | 各タスクのレビューで、型・モジュール・feature の名前が今の `crates/` にあることを確かめる |
| F-10 | 準拠表が、未対応の事項として閉じた Issue や対応済みの Issue を指さない | §4.6 の検査が出すものが、すべて出どころの言及か `(#n, closed)` の形である |
| F-11 | ロードマップの表が M3 の完了を表す | §4.4 の行がある |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 文書の大きさ | 1 ファイル 800 行以下 | `wc -l docs/design/*/*.md` |
| N-2 | 言語 | `docs/design/` は日本語、`docs/security/` は英語 | 目視 |
| N-3 | 既存のアンカーを壊さない | 既存の見出しを消さず、変えない。既存の節を別ファイルに移さない | 共通の検証 |

### 2.5 前提と制約

- #288 は PR #291 で `develop` に入っている。crate は 18（公開するもの）と非公開の `komainu-test-support`、`komainu-resource-server` の feature は 6 つである。[library §3](../../library/README.md#feature) が今の構成を書いている。
- PR はマージコミットで取り込むので、ブランチ上のコミットに打ったタグは `develop` からたどれる。PR の向き先は `develop`。
- 今の行数は `core/README.md` が 693、`tokens/README.md` が 683 で、上限（N-1）に近い。

## 3. 全体構成

足すファイル（ほかは既存の文書に足す）:

```
docs/design/
├── core/proxy.md                       信頼するプロキシ、クライアント IP、クライアント証明書の受け取り
├── core/jar.md                         署名付きリクエスト（RFC 9101）
├── core/jarm.md                        署名した認可応答（JARM）
├── clients/fapi2.md                    FAPI モード（security_profile = "fapi2"）
├── clients/mtls.md                     mTLS クライアント認証（RFC 8705 §2）
├── tokens/mtls.md                      証明書に結び付いたトークン（RFC 8705 §3）
├── resource-server/http-signatures.md  HTTP メッセージ署名（RFC 9421、RFC 9530）
└── credential-issuer/guide.md          Credential 発行の手引きと example
```

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| FAPI モード | `clients/fapi2.md` | 制約がかかるかはクライアントの属性で決まる。制約の全体を 1 か所で読め、DPoP、PAR、アサーションの節からはリンクで足りる | 新しい領域 `fapi/`（`core`、`tokens` と主題が重なる）。既存の節への分散（まとめて読める場所がない） |
| 信頼するプロキシと mTLS | 主題ごとに `core`、`clients`、`tokens`、`keys`、`resource-server`、`metadata` に分ける | DPoP と Wallet Attestation の分け方と同じになる | `clients/mtls.md` か `core/mtls.md` の 1 本（DPoP と置き場所がずれる、またはクライアント認証が 2 つの領域に分かれる） |
| Message Signing | JAR と JARM は `core/` の別々のトピック、Introspection の署名は `tokens/` と `resource-server/`、HTTP 署名は `resource-server/` のトピック | それぞれ別の仕様で、単独でも使える。PAR、RAR と同じ形になる | JAR と JARM を 1 本にする。4 つを 1 本にする（AS と RS の設計が混ざる） |
| 適合テスト | 既存の `conformance/fapi2.md` に足す | M3 の PR が作った文書がある | 新しいファイル |
| `credential-issuance-guide` | `credential-issuer/guide.md` | 手引きは機能の領域に置く（`docs/mcp.md` の設計が `resource-server/` にあるのと同じ） | `site/`（手引きの本文は `docs/` にあり、サイトは写すだけ） |
| `site-m2`、`m3-crate-boundaries` | `site/`、`library/` に足す | 既存の領域の主題である。大半は実装の PR が書いている | `site-m2` を #290 まで残す（`changes/` が空にならない） |
| 準拠表の書き方の判断 | `docs/security/README.md` の `### Compliance tables for a profile` | M2 と同じ扱い | `clients/fapi2.md` |
| 旧文書の保存 | 注釈付きタグ `design-docs-m3` | M1、M2 と同じ | 旧文書を残す |

### 3.2 主要な流れ

同じブランチで T1 から T11 まで番号順に 1 つずつ実行し、1 タスク 1 コミットにする。`docs/design/README.md` と `candidates.md` を共有するので並行にしない。この設計書は T1 の前に単独でコミットする（`docs(design): M3 の設計書の領域ごとの統合の設計書を追加`）。T1〜T10 では旧文書を消さず、T11 でまとめて消す。PR を作るときに §4.7 の手順を行う。

コミットの件名は `docs(design): <内容>`（T10 は `docs(security): <内容>`）、本文に `Refs #289` を付ける。

## 4. コンポーネント間の契約

### 4.1 領域と旧文書の対応

旧ディレクトリ（17 個、以下「旧ディレクトリ一覧」）と出どころ。この順は対応表の行の順でもある:

| 旧ディレクトリ | 出どころ | 行を作るタスク | ほかのタスクが書く節 |
|---|---|---|---|
| `authorize-redirect-303` | #269, PR #275 | T2 | |
| `credential-issuance-guide` | #254, PR #255 | T8 | T9: §5.3 のサイトの部分 |
| `fapi2-conformance` | #40, PR #278 | T6 | |
| `fapi2-message-signing` | #41, PR #284 | T6 | T10: §3.1（準拠表の案）、§4.1、§5.1 |
| `fapi2-mode` | #40, #266, #267, #268, PR #276 | T3 | |
| `fapi2-mtls-conformance` | #40, PR #286 | T6 | |
| `fapi2-security-profile` | #40, PR #272 | T3 | T10: §4 と、§3.1 の準拠表の案 |
| `introspection-jwt-verifier` | #152, #41, PR #287 | T5 | T6: §5.4（example と適合テスト） |
| `introspection-signing-alg` | #118, #41, PR #271 | T4 | T10: §5.3 の FAPI の節 |
| `jar` | #41, PR #279 | T2 | |
| `jarm` | #41, PR #280 | T2 | |
| `m3-crate-boundaries` | #288, PR #291 | T7 | |
| `mtls` | #40, PR #283 | T3 | T2: §4.4、§5.5、§5.6 のうち証明書の受け取り（`core/proxy.md`） |
| `mtls-bound-tokens` | #40, PR #285 | T4 | |
| `rfc9421-http-signatures` | #41, PR #281 | T5 | |
| `site-m2` | #253, PR #256 | T9 | |
| `trusted-proxies` | #3, #40, PR #277 | T2 | |

主題と置き場所:

| 旧文書の主題 | 置き場所 |
|---|---|
| 信頼するプロキシの範囲、クライアント IP の決め方、`[proxy]` の設定、`Client-Cert` と `Client-Cert-Chain` を AS が受け取る規則（`trusted-proxies`、`mtls` の HTTP とサーバーの節） | `core/proxy.md` |
| JAR（`jar`）。検証、必須化、`/authorize` の拒否 | `core/jar.md` |
| JARM（`jarm`）。要求の検証、応答の組み立て、保留中の要求の扱い | `core/jarm.md` |
| リダイレクトの `303`（`authorize-redirect-303`） | `core/README.md` の既存の「リダイレクトの状態コード」と §5 の「認可の流れのリダイレクトは `303` を返す」。旧文書にしかない判断だけを足す |
| JAR・JARM・mTLS・FAPI のクライアントの属性と、登録の入口（CLI、DCR、CIMD）の扱い | 決まりはその主題のトピックに書き、`clients/README.md` §4.3 と `core/README.md` §4.9 からは 1〜2 文とリンクで指す |
| FAPI モードの単位、属性、不変条件、登録時と要求時の制約（`fapi2-security-profile` §5、`fapi2-mode`） | `clients/fapi2.md`。DPoP の許容幅（`tokens/`）、PAR の `redirect_uri` と有効期間（`core/par.md`）、アサーションの `aud` と `alg`（`clients/README.md` §4.11）の節からリンクする |
| mTLS の 2 つの認証方式、登録と鍵の変更、認証の順序、信頼アンカー（`mtls`） | `clients/mtls.md` |
| 証明書のサブジェクトと SAN の照合、`TlsClient` のプロファイル、JWK の `x5c`（`mtls` §4.1、§5.1） | `keys/README.md` の新しい `### 4.n` |
| 証明書に結び付いたトークンの発行、リフレッシュ、Introspection、DPoP との優先順（`mtls-bound-tokens`） | `tokens/mtls.md` |
| RS での証明書の照合（`mtls-bound-tokens` §4.4、§5.5） | `resource-server/README.md` の新しい `### 4.n` |
| AS メタデータのメンバー（`mtls_endpoint_aliases`、`response_modes_supported`、`request_object_signing_alg_values_supported` など） | `metadata/README.md` §4.2 の表と §5。詳しい理由は主題のトピックに書いてリンクする |
| Introspection の署名アルゴリズムの既定と検査（`introspection-signing-alg`） | `tokens/README.md` の既存の §4.5 と §5 |
| RS による署名付きの Introspection 応答の検証（`introspection-jwt-verifier`） | `resource-server/README.md` の既存の §4.6 と §5 |
| HTTP メッセージ署名（`rfc9421-http-signatures`） | `resource-server/http-signatures.md` |
| FAPI 2.0 の適合テスト（`fapi2-conformance`、`fapi2-message-signing` の §4.2〜§4.4・§5.2〜§5.4、`fapi2-mtls-conformance`） | `conformance/fapi2.md`。判断は、既存の `conformance/README.md` §5 にあるものは重ねず、FAPI に固有のものを `fapi2.md` の `## 設計判断の記録` に書く。`fapi2-message-signing` §3.1 の見送った案は、適合テストのものを T6、準拠表のものを T10 が扱う |
| RS の example `fapi_resource_server` の設計（`fapi2-conformance` §5.2、`fapi2-mtls-conformance` §5.1、`introspection-jwt-verifier` §5.4） | `conformance/fapi2.md`。`resource-server/` からはリンクする |
| crate と feature の整理（`m3-crate-boundaries`） | `library/README.md`。`Client` の属性の型と `proxy` は既存の節にある |
| Credential 発行の手引きと example `wallet_proofs`（`credential-issuance-guide`） | `credential-issuer/guide.md` |
| サイト（`site-m2`、`credential-issuance-guide` §5.3 のサイトの部分） | `site/README.md` |
| FAPI の準拠表の書き方（`fapi2-security-profile` §4、`fapi2-message-signing` §3.1・§4.1・§5.1、`introspection-signing-alg` §5.3 の FAPI の節） | `docs/security/README.md` |

- 記述の置き場所は主題で決める。タスクの「対象」に挙げていない領域の文書も、主題がそこにあれば変えてよい。変えた領域は共通の検証の `<領域>` に含める。
- **実装の PR がすでに領域の文書に書いた内容は、重ねて書かない。** 旧文書にしかない判断や理由があれば、その既存の節に足す。旧文書を「設計書」として指しているリンクは、担当のタスクが、その内容を領域の文書に書いたうえで新しい節へのリンクに直す（T11 を待たない）。
- 後のタスクが書く節を指すときは「（→ `clients/` の mTLS クライアント認証）」のように文字で書き、T11 でリンクにする。
- 1 つの旧文書の主題が複数の領域にまたがるときも、対応表の行を作るタスクが全部の主題を書く。例外は、上の 1 つ目の表の「ほかのタスクが書く節」だけである。その節を書くタスクが行を作るタスクより後なら、対応表の同じ行の「新しい節」に追記する。前なら（`mtls` の T2）、行を作るタスクが、先に書かれた節も「新しい節」に載せる。

### 4.2 文書の形

- 領域の `README.md` の 6 章（1. 概要、2. 責務と範囲（`### やっていること`、`### やらないこと`）、3. 構成、4. 振る舞いの決定、5. 設計判断の記録、6. 未対応と今後）は変えない。
- トピックのファイルは、`core/par.md` と `clients/wallet-attestation.md` と同じ形にする: `# <トピック>（<仕様>）`（例: `# mTLS クライアント認証（RFC 8705 §2）`、`# 証明書に結び付いたアクセストークン（RFC 8705 §3）`、`# FAPI モード（FAPI 2.0 Security Profile）`）、前書きの箇条書き（最終更新、関連仕様、関連 crate、関連する設計書）、`## 振る舞いの決定`、`## 設計判断の記録`。この 2 つの `##` はこの順でこの名前にする。「やらないこと」は `## 振る舞いの決定` の下の `###` に書く。
- トピックを足した領域の `README.md` には次を足す: §1 か §2 の「やっていること」の 1 行、§4 の末尾の新しい番号の `### 4.n <トピック>`、§5 の末尾の `### <トピック>の判断の記録`。§4 と §5 に足す節は、要約 1〜3 行とファイルへのリンクだけにする。
- 既存の文書に足す内容は、主題が合う既存の節の中か、§4 の末尾の新しい `### 4.n`、§5 の末尾の `### <判断名>` に書く。既存の見出しは変えない（N-3）。`conformance/fapi2.md` には `## 設計判断の記録` を足す。
- 設計判断は「決めたこと／理由／却下した案／出どころ（Issue・PR 番号）」で書く。
- 後の文書か実装が覆した判断は、最後の判断だけを「決めたこと」に書く。前の案は「却下した案」に書き、替えた理由と両方の出どころを添える。例: RFC 9440 の解析（`mtls` §3.1 は自前の実装、`m3-crate-boundaries` §5.1 と今の実装は `sfv`）、`mtls_endpoint_aliases`（`mtls` §2.2 は出さない、`mtls-bound-tokens` §5.4 が足した）、適合テストの mTLS のバリアント（`fapi2-conformance` は走らせない、`fapi2-mtls-conformance` が足した）。
- 実装と食い違う記述（例: `core/README.md` §4.13 の「`X-Forwarded-For` は読まない」、`core/par.md` の「JAR の `request` は拒否する」、`metadata/README.md` の `response_modes_supported` の値）は、担当のタスクが直す。
- 「最終更新」は変えた日にする。状態欄は置かない。文は現状形で書く（「今回」「この PR で」「足す」「次の PR」を使わない）。文体は既存の文書に合わせる。
- crate、feature、モジュール、型の名前は今の `crates/` で確かめて書く。旧文書には #288 より前の形（`komainu_http` の中のプロキシの判定、`Client` の平らな属性など）が残っている。今は `komainu_resource_server::proxy`（feature `mtls`）と、`access_token`・`introspection`・`authorization` の 3 つの型である。食い違えば今の実装を正とし、設計上の問題なら起票の候補にする。
- §6 では、M3 で解決した行（#3、#40、#41、#118、#152）を消す。今の振る舞いは §4 が書くためである。§2 の「やらないこと」の、M3 で対応した項目（取り消し線のあるものを含む。例: `tokens/README.md` と `resource-server/README.md` の相互 TLS の項目）も消す。M3 より前に解決した行は変えない。#3 は実装済みだが Issue は開いているので、PR の本文で報告する。

### 4.3 残すものと削るもの

| 残す | 削る |
|---|---|
| 仕様のどの選択肢を採ったかと、その理由 | Rust のシグネチャ、型定義、フィールド一覧、SQL のスキーマ、TOML の設定例のコードブロック |
| 却下した案と、却下の理由 | ファイル一覧、行番号 |
| 外から見える振る舞い（HTTP のステータスとエラーコード、CLI の挙動、終了コード、環境変数）のうち、仕様が選択を許していて komainu が選んだもの。検証の順序は、エラーの選ばれ方に効くので残す | テスト計画、受け入れ条件、タスク計画、実装メモ |
| 設定項目の意味と、既定値を選んだ理由 | 状態欄、差分の記述、完了した文書の更新作業の一覧 |
| crate と port の境界と、その理由 | 一般論や仕様の説明の写し |
| セキュリティ上の判断と、想定した攻撃 | 決着済みの議論の経過 |

本文で型名、関数名、設定キーを挙げるのはかまわない。Mermaid、ディレクトリ構成の図、JSON と HTTP ヘッダーの例は残してよい。

### 4.4 `docs/design/README.md`

- **領域**: 既存の領域の「内容」の列に、足した主題を担当のタスクが短く足す。行は増えない。
- **運用**: 変えない。
- **対応表**: T1 が末尾（`### M2` の表の後）に次を足す。

  ```markdown
  ### M3

  旧文書はタグ `design-docs-m3` で開ける（`git show design-docs-m3:docs/design/changes/<旧パス>`、または GitHub でタグを選ぶ）。
  | 旧文書 | 出どころ | 新しい節 | 参照している開いた Issue |
  |---|---|---|---|
  ```

  行の形は `` | `<旧ディレクトリ名>/` | #40, PR #283 | [clients mTLS 振る舞いの決定](clients/mtls.md#振る舞いの決定)、… | | ``。1 列目は旧パスへのリンクにしない。旧ディレクトリ 1 つに 1 行で、§4.1 の表の順に並べる。4 列目は空にする。M1 と M2 の表は変えない。例外は、M1 の表の Q-10（#3）の行の「新しい節」を `core/proxy.md` の節にすることだけ（T2）。
- **ロードマップ**（T11）: 表に M3 の行が 1 つもないので、「M2: VC 発行基盤」の行の後、「未定」の行の前に次の「済」の行をこの順で足す。状態は「次のリリースで実装済み（Unreleased）」とし、書き方は既存の行に合わせて、内容の要約、Issue、設計の節、チェックリストへのリンクを書く。

  1. Introspection の署名アルゴリズムの既定（#118）
  2. FAPI 2.0 Security Profile の準拠表と FAPI モード（#40、#266、#267、#268）
  3. 認可の流れのリダイレクトの `303`（#269）
  4. 信頼するプロキシとクライアント IP（#3、#40）
  5. 署名付きリクエスト JAR（#41）
  6. 署名した認可応答 JARM（#41）
  7. HTTP メッセージ署名 RFC 9421（#41）
  8. mTLS クライアント認証（RFC 8705 §2、#40）
  9. 証明書に結び付いたトークン（RFC 8705 §3、#40）
  10. RS による署名付きの Introspection 応答の検証（#152、#41）
  11. FAPI 2.0 Security Profile と Message Signing の適合テスト（#40、#41）
  12. crate の境界と feature の整理（#288）
  13. 「M3: FAPI 2.0（RFC 8705、JAR、JARM、RFC 9421 など）。割り当ては #35」。状態は「完了。設計は領域の文書（`clients/fapi2.md` など）」

### 4.5 起票の候補と目印

- 基準は M2 と同じで広く取る。候補にするのは、旧文書の「やらないこと」「対象外」「将来」「別に直す」のうち、未対応で、永続的にやらないと言い切れないもの（「〜かを決める」の形）と、統合中に見つけた設計上の問題。
- 候補にしないもの: 理由つきで永続的にやらないと決めたもの（「やらないこと」に理由とともに書く）、実装済みのもの、ほかの旧文書か PR が解決したもの、開いた Issue があるもの（その番号を §6 に書く）。M4 のトラッキング（#33、#34、#42）に含まれるもの（OpenID Connect など）はその番号を書く。
- 候補にする前に `gh issue list --state all --search "<キーワード>"` で同じ内容の Issue を探す。
- 目印: 該当箇所に `（起票予定: C-<領域>-<n>）` と書く。§6 の表の Issue の列にも書く。`<領域>` は `docs/design/` のディレクトリ名か `security`、`<n>` は領域ごとに 1 からの連番。
- 候補の一覧: `docs/design/changes/consolidate-m3-design-docs/candidates.md` に次の表で書く。

  | ID | タイトル案 | 本文の要点 | 出どころ（旧文書と節） | ラベル | 記載した新しい節 |
  |---|---|---|---|---|---|

  タイトルは日本語で、既存の Issue の形（「〜する」「〜かを決める（<仕様> §n）」）に合わせる。ラベルは 1 つで、「〜かを決める」は `question`、ほかは `enhancement`、`bug`、`documentation` から選ぶ。マイルストーンは付けない。
- 2 つの領域に同じ未対応の事項があるときは、候補を 1 つにして両方の §6 から同じ ID で指す。

### 4.6 `docs/security/` の直し（T10）

| 箇所 | 今 | 直した後 |
|---|---|---|
| `README.md` の索引の RFC 8705 の行の Open gaps | `#40` | `—`（`rfc8705.md` に Gap の行はない） |
| 同じく RFC 9700 の行 | `#2, #40` | `#2`（`rfc9700.md` に #40 を指す行はない） |
| `fapi2-message-signing.md` の末尾の「The HTTP Message Signatures of #41 (RFC 9421)」 | #41 | `of #41` を消す |
| `README.md` の `### Compliance tables for a profile` | FAPI の準拠表について 1 文だけ | FAPI の 2 つの準拠表に固有の書き方と判断を足す（下） |

足す内容（英語。既存の箇条書きと `**Decisions.**` の形に合わせる。すでに書いてあることは重ねない）: FAPI の「サーバーは〜だけをサポートする」をクライアント単位で読み、クライアントの属性で満たす行を `Met when configured` にすること。行の番号（`§5.3.2.1-4` など）の付け方。「shall」を `MUST` と書くこと。設定の上限が仕様より緩いときの扱い。HAIP の準拠表が参照する行の範囲。Message Signing の準拠表が JAR、JARM、RFC 9701 の準拠表の行を指すこと。旧文書の見送った候補。旧文書の判断のうち、今の準拠表と食い違うもの（mTLS がないことを前提にした判定、Gap と G-1〜G-5 の一覧）は移さない。

`Not followed on purpose: <reason> (#n, closed).` の行（`fapi2-security-profile.md` の #270、`rfc8705.md` の #282）は規約どおりの形なので変えない。`sd-jwt-vc.md` の `(HAIP, #39)` は出どころの言及なので変えない。

**閉じた Issue の検査**（T10 と §4.7 の手順 2 で行う）:

```sh
for n in $(git grep -ohE '(^|[^0-9.])#[0-9]+([^0-9.-]|\.([^0-9]|$)|$)' -- docs/security README.md docs/conformance | grep -oE '[0-9]+' | sort -un); do
  s=$(gh issue view "$n" --json state -q .state) || continue
  [ "$s" = CLOSED ] && echo "closed: #$n"
done
```

リンクのアンカー（`#410-...`）は、番号の直後が `-` なので抽出で除かれる。`gh` がエラーを出したら通信か認証の失敗なので、やり直す。#38、#151、#200、#202 は出どころの言及である。これらと #39、#270、#282 のほかに出たものは、その行を読んで直す。#40 と #41 は開いているが、どちらもやることが済んでいるので、`git grep -nE '#(40|41)([^0-9-]|$)' -- docs/security README.md docs/conformance` が何も出さないことも確かめる。

### 4.7 PR を作るときの手順

メインのエージェントが、`origin/develop` を取り込んだ後（push していなければ `git rebase origin/develop`）、push の前に行う。

1. `candidates.md` の候補の重複をもう一度確かめ、`gh issue create --label <ラベル>` で起票する。本文には背景、決めること（または、やること）、参考（記載した新しい節のパス）を日本語で書く。
2. 次を行い、`docs(design): 統合で見つけた未対応の事項を Issue に結びつける` としてコミットする。
   - 目印を `（#<番号>）`（§6 の表の Issue の列では `#<番号>`）に置き換える。
   - `docs/design/changes/consolidate-m3-design-docs/` を消し、M3 の対応表の末尾に `` | `consolidate-m3-design-docs/` | #289 | [運用](README.md#運用) | | `` を足す。
   - F-5 の grep、§4.6 の検査、T11 のリンク検査とサイトの確認が通ることを確かめる。
3. T11 のコミットの親に、注釈付きタグ `design-docs-m3`（メッセージ「M3 で統合する前の設計書（#289）」）を打ち、ブランチと一緒に push する。rebase はタグを打つ前に済ませ、打った後は履歴を書き換えない。

## 5. コンポーネント詳細

該当なし（成果物の形は §4、各タスクの内容は §6）。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2 --> T3 --> T4 --> T5 --> T6 --> T7 --> T8 --> T9 --> T10 --> T11
```

T2〜T9 に共通の手順:

1. §4.1 の表で、自分が「行を作るタスク」の旧文書と、「ほかのタスクが書く節」で自分に割り当てられた節をすべて読む。手本に `core/par.md`、`clients/wallet-attestation.md` を見る。`crates/` を読んで今の実装を確かめる。
2. §4.1〜§4.3 に従って領域の文書を書く。
3. 旧文書の「やらないこと」「対象外」「将来」「次の PR」などをすべて確かめ、§4.5 に従って扱う。
4. `docs/design/README.md` の領域の「内容」と、M3 の対応表に行を足す。割り当てられた節は、対応表の同じ行の「新しい節」に追記する
5. 旧文書、`docs/security/`、`crates/` は変えない。

T2〜T9 に共通の検証（`D` は変えた領域のディレクトリ名、`OLD` は担当の旧ディレクトリ名、`NEW` は足したトピックのファイル。どれも空白区切り）:

```sh
python3 -I scripts/check_md_links.py docs/design/README.md docs/design/*/*.md docs/security/*.md   # 0
wc -l docs/design/*/*.md | awk '$2!="total" && $1>800'                                             # 出力なし
for d in $D; do grep -nE '^\s*(```|~~~)\s*(rust|rs|sql|toml)' docs/design/$d/*.md; done           # 出力なし
git diff -U0 HEAD -- 'docs/design/*/*.md' | grep -E '^-#{2,4} '                                    # 出力なし
for f in $NEW; do grep -nE '^## ' $f; done     # どのファイルも「振る舞いの決定」「設計判断の記録」だけをこの順で出す
for o in $OLD; do grep -c "^| \`$o/\` |" docs/design/README.md; done                               # どれも 1
re=$(echo $OLD | tr ' ' '|'); git grep -nE "changes/($re)/" -- docs/design ':!docs/design/changes' # 出力なし
git status --short                             # docs/design/ の領域の文書、README.md、candidates.md だけ
```

### T1. 準備

- 依存: なし
- 対象: `docs/design/README.md`、`docs/design/changes/consolidate-m3-design-docs/candidates.md`（新規）
- 内容: 対応表の `### M3` の骨組み（§4.4）と、見出しだけの `candidates.md`（§4.5）を作る
- 完了条件: M1 と M2 の表が変わっていない
- 検証: `python3 -I scripts/check_md_links.py docs/design/README.md` が 0。`git diff HEAD -- docs/design/README.md | grep -c '^-|'` が 0

### T2. core（信頼するプロキシ、JAR、JARM、303）

- 依存: T1
- 対象: `core/proxy.md`・`core/jar.md`・`core/jarm.md`（新規）、`core/README.md`、`core/par.md`、`clients/README.md`、`metadata/README.md`、`keys/README.md`（§6 の #41 の行）、`docs/design/README.md`、`candidates.md`
- 内容: `trusted-proxies`、`jar`、`jarm`、`authorize-redirect-303` を統合する。`core/proxy.md` の証明書の受け取りは、`trusted-proxies` §6 の決定と、`mtls` §4.4・§5.5・§5.6 の実装の両方を読んで今の形で書く（認証は文字で `clients/` を指す）。`trusted-proxies` §6 の決定を `mtls` が変えた点は、§4.2 の覆った判断の規則に従って書く。プロキシの判定とヘッダーの読み取りの今の形は `m3-crate-boundaries` §5.1 も読む。`core/README.md` §2 のログイン試行の回数制限を持たない理由は、クライアント IP の信頼境界の部分を外し、「制限はリバースプロキシや WAF に任せる」を残す。`core/par.md` の「`/authorize` では `request` を無視する」と、`clients/README.md` §2 の「やらないこと」の JAR の項目も今の形に直す
- 完了条件: 共通の検証が通る。`core/README.md` §6 に #3 と #41 の行がない
- 検証: 共通の検証。`grep -nE '\| #(3|41) \|' docs/design/core/README.md docs/design/keys/README.md` が何も出さない

### T3. clients（FAPI モード、mTLS クライアント認証）

- 依存: T2
- 対象: `clients/fapi2.md`・`clients/mtls.md`（新規）、`clients/README.md`、`core/*.md`、`tokens/README.md`、`keys/README.md`、`metadata/README.md`、`conformance/fapi2.md`（前書きの `changes/fapi2-mode` と `changes/mtls` へのリンク）、`docs/design/README.md`、`candidates.md`
- 内容: `fapi2-mode` と `fapi2-security-profile` の §5、`mtls` を統合する。`clients/fapi2.md` には、制約の一覧（何に、どの値で、いつ、どのエラーで）を表で書く。mTLS が入った後の形（認証方式は 3 つ、送信者制約は DPoP か証明書）で書く。`fapi2-security-profile` の §4 は T10 が扱う
- 完了条件: 共通の検証が通る。DPoP、PAR、アサーションの節から `clients/fapi2.md` へのリンクがある
- 検証: 共通の検証。`grep -lF 'clients/fapi2.md' docs/design/tokens/README.md docs/design/core/par.md` が 2 行を出す

### T4. tokens（証明書に結び付いたトークン、Introspection の署名）

- 依存: T3
- 対象: `tokens/mtls.md`（新規）、`tokens/README.md`、`resource-server/README.md`、`clients/*.md`、`core/README.md`、`keys/README.md`、`metadata/README.md`、`docs/design/README.md`、`candidates.md`
- 内容: `mtls-bound-tokens` と `introspection-signing-alg` を統合する。領域の文書が `changes/mtls-bound-tokens` と `changes/introspection-signing-alg` を指しているリンク（`tokens`、`resource-server`、`metadata`、`keys`、`core`、`clients`、`conformance`）を新しい節に直す。`tokens/README.md` と `resource-server/README.md` の §2「やらないこと」の、取り消し線のある相互 TLS の項目を消す
- 完了条件: 共通の検証が通る。`tokens/README.md` §6 に #118 と #40 の行がなく、`resource-server/README.md` §6 に #40 の行がない
- 検証: 共通の検証。`grep -nE '\| #(40|118) \|' docs/design/tokens/README.md docs/design/resource-server/README.md` が何も出さない

### T5. resource-server（HTTP メッセージ署名、署名付きの Introspection 応答の検証）

- 依存: T4
- 対象: `resource-server/http-signatures.md`（新規）、`resource-server/README.md`、`docs/design/README.md`、`candidates.md`
- 内容: `rfc9421-http-signatures` と `introspection-jwt-verifier` を統合する。`http-signatures.md` には、`verify.rs` のコメントが指す `### 検証の順序とエラー` を、この見出しで置く
- 完了条件: 共通の検証が通る。`resource-server/README.md` §6 に #152 の行がない
- 検証: 共通の検証。`grep -nx '### 検証の順序とエラー' docs/design/resource-server/http-signatures.md` が 1 行を出す。`grep -nF '| #152 |' docs/design/resource-server/README.md` が何も出さない

### T6. conformance（FAPI 2.0 の適合テスト）

- 依存: T5
- 対象: `conformance/fapi2.md`、`conformance/README.md`、`resource-server/README.md`、`docs/design/README.md`、`candidates.md`
- 内容: `fapi2-conformance`、`fapi2-message-signing`（準拠表の節を除く）、`fapi2-mtls-conformance` と、`introspection-jwt-verifier` §5.4 を統合する。手順は英語の `docs/conformance/fapi2.md` と `conformance/fapi2/README.md` が正なので写さず、リンクする。前書きの「関連する設計書」に残る旧文書へのリンク（`fapi2-message-signing`、`fapi2-mtls-conformance`）を消すか、領域の文書へのリンクに直す
- 完了条件: 共通の検証が通る（`NEW` は `docs/design/conformance/fapi2.md`）
- 検証: 共通の検証

### T7. library（crate と feature の整理）

- 依存: T6
- 対象: `library/README.md`、主題が合うほかの領域の文書、`docs/design/README.md`、`candidates.md`
- 内容: `m3-crate-boundaries` を統合する。§3.1 の 8 つの判断のうち領域の文書にないもの（予約メンバーの検査、再防止の trait を統合しない理由、feature ごとの CI の検査など）を足す
- 完了条件: 共通の検証が通る。§3.1 の 8 行それぞれの「決めたこと」「理由」「却下した案」が領域の文書にある
- 検証: 共通の検証

### T8. credential-issuer（発行の手引き）

- 依存: T7
- 対象: `credential-issuer/guide.md`（新規）、`credential-issuer/README.md`、`docs/design/README.md`、`candidates.md`
- 内容: `credential-issuance-guide` を統合する。手引きの範囲、AS 一般の節を getting-started に残す分担、example `wallet_proofs` の判断を書く。章の中身は `docs/credential-issuance.md` が正なので写さない
- 完了条件: 共通の検証が通る
- 検証: 共通の検証

### T9. site

- 依存: T8
- 対象: `site/README.md`、`docs/design/README.md`、`candidates.md`
- 内容: `site-m2` と、`credential-issuance-guide` §5.3 のサイトの部分を統合する。`site-m2` の T4 が `site/README.md` を実装に合わせているので、旧文書にしかない判断（絞り込みを 1 つだけ選ぶ形、ガイドのページの分け方など）を足す
- 完了条件: 共通の検証が通る
- 検証: 共通の検証

### T10. 準拠表

- 依存: T9
- 対象: `docs/security/README.md`、`docs/security/fapi2-message-signing.md`、`docs/design/README.md`、`candidates.md`
- 内容: §4.6 の表の 4 行を直す。対応表の `fapi2-security-profile/`、`fapi2-message-signing/`、`introspection-signing-alg/` の行に `docs/security/README.md` の小節を追記する
- 完了条件: §4.6 の検査が通る。準拠表の Status を変えていない
- 検証: `python3 -I scripts/check_md_links.py docs/security/*.md docs/design/README.md` が 0、§4.6 の 2 つの検査、`cd site && npm ci && npm run build && npm run check:links` が 0

### T11. 旧文書の削除とリンクの付け替え

- 依存: T10
- 対象: 旧ディレクトリ 17 個（`git rm -r`）、`docs/security/*.md`、`docs/design/*/*.md`、`docs/design/README.md`、`crates/resource-server/src/http_signatures/verify.rs`（コメント）
- 内容:
  - 旧文書を消す（`changes/.gitkeep` と `changes/consolidate-m3-design-docs/` は残す）
  - `docs/security/` の旧文書へのリンク（`fapi2-security-profile.md`、`fapi2-message-signing.md`、`jarm.md`、`rfc8705.md`、`rfc9101.md`、`rfc9421.md`）を対応する新しい節に付け替える。リンク先に、その行が参照する内容があることを確かめる
  - `verify.rs` のコメントの旧パスを `docs/design/resource-server/http-signatures.md` に直す
  - 文字で書いたほかの領域への参照をリンクにする
  - ロードマップの表に §4.4 の 13 行を足す
  - コミットの件名は `docs(design): 旧文書を消し、リンクを領域の文書に付け替える`
- 完了条件: F-1、F-6、F-7、F-11 を満たす
- 検証（`OLD` は旧ディレクトリ一覧の 17 個）:
  - `python3 -I scripts/check_md_links.py README.md docs/*.md docs/design/*.md docs/design/*/*.md docs/security/*.md docs/conformance/*.md` が 0
  - 旧パスの検査: `` re=$(echo $OLD | tr ' ' '|'); git grep -nE "changes/($re)(/|\b)" -- docs scripts crates conformance site/src README.md CHANGELOG.md ':!docs/design/changes' `` が何も出さない
  - 対応表の検査: `for d in $OLD; do [ "$(sed -n '/^### M3/,$p' docs/design/README.md | grep -c "^| \`$d/\` |")" = 1 ] || echo "missing or duplicated: $d"; done` が何も出さない
  - `` git grep -n '（→ `' -- docs/design ':!docs/design/changes' `` が何も出さない
  - `ls -A docs/design/changes` が `.gitkeep` と `consolidate-m3-design-docs` だけを出す
  - `cargo fmt --all -- --check` が 0
  - `cd site && npm ci && npm run build && npm run check:links` が 0

## 7. 未決事項

なし。
