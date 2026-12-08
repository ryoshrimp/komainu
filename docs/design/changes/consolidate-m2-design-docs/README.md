# M2 の設計書の領域ごとの統合 設計書

- 状態: レビュー済み
- 最終更新: 2026-12-08
- 関連: Issue #214、トラッキング #35、M1 の統合（`7ea04a2` からの一連のコミット、計画は `git show 7ea04a2:docs/design/changes/consolidate-design-docs/README.md`）

## 1. 概要

M2（VC 発行基盤）の間に、`docs/design/changes/` に Issue ごとの設計書が 31 ディレクトリ（約 18,700 行）たまった。M1 の区切りで行った統合と同じ進め方で、これらを領域の「今の設計」を表す文書にまとめ直す。認可サーバー側の変更は既存の領域（`core`、`tokens`、`clients`、`keys`、`resource-server`、`library`）に足し、VC 側と適合テストとサイトのために 4 つの領域（`credential-issuer`、`credential-formats`、`conformance`、`site`）を新しく作る。旧文書はタグ `design-docs-m2` で開けるようにし、`docs/design/README.md` の対応表でたどれるようにする。あわせて、`docs/security/` の閉じた Issue を指す行と、#214 のコメントが挙げた実装との食い違いを直す。

## 2. 要件

### 2.1 利用者と目的

| 利用者 | 目的 |
|---|---|
| 開発者（メンテナー） | ある領域の今の設計と、その理由を 1 つの文書で読める。VC 側も AS 側と同じ形で読める |
| 過去の Issue / PR を読む人 | 本文が挙げる `docs/design/changes/<旧ディレクトリ>/...` の内容を、タグか対応表からたどれる |
| チェックリスト（`docs/security/`）を読む人 | 要件の行から、対応する設計の節に飛べる。Gap の行が開いた Issue を指している |

### 2.2 スコープ

- やること
  - 旧文書 31 本（§4.1 の旧ディレクトリ一覧）を、§4.1 の領域の文書と `docs/security/README.md` の節にまとめる
  - 未決事項と「対象外」「将来」「別に直す」などの記述を洗い出し、未対応のものに Issue を対応させる（なければ起票する）
  - #214 のコメントが挙げた、実装を正として直す箇所（§4.7）を、領域の文書では実装どおりに書く
  - `docs/design/README.md` の領域の索引、ロードマップ表（M2 の完了）、対応表を更新する
  - 旧文書を消し、`docs/security/`、`docs/design/` の領域の文書、`crates/` のコメント 3 か所、開いている Issue の本文（§4.6）の旧パスを直す
  - `docs/security/` とルートの `README.md` の、閉じた Issue を指す行と文を直す（§4.8）。ルートの `README.md` の `komainu-adapter-reqwest` の説明に `StatusListAttestationCheck` を足す
  - サイトを確かめる（`cd site && npm ci && npm run build && npm run check:links`）。サイトは `docs/security/*.md` とルートの `README.md` から作る
- やらないこと
  - 設計そのものの変更とコードの変更（`crates/` はコメントの旧パスだけを直す）。統合の途中で見つけた設計上の問題は、起票の候補（§4.5）にする。`config/oauth.rs` の `access_token_parts`（使うのは `config/clients.rs` だけ）は動かさない。`oauth.rs` は `[oauth]` 節の値の解釈をまとめる場所として筋が通っており、配置の表は領域の文書に移さない（§4.3）ため
  - 閉じた Issue と PR の本文の書き換え
  - `docs/security/` のチェックリスト本体の再編。リンクの付け替え、リンクに添えた旧ファイル名の文言の最小限の修正、§4.8 の行の修正だけを行う
  - M1 の統合で作った既存の節の書き直し。既存の節は、M2 の変更で今の実装と食い違った記述だけを直す
  - マイルストーン M2 を閉じること、#35 の見出しの変更、リリース（#214 の「その後」）
  - `CHANGELOG.md` の変更（利用者に見える変更がないため。M1 の統合も変えていない）

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 旧文書 31 本が、すべていずれかの新しい節に対応づいている | T13 の「対応表の検査」が何も出さない |
| F-2 | 領域の文書が §4.2 の章立てに従う | 各領域の `README.md` に §4.2 の 6 つの章見出しがこの順である |
| F-3 | 領域の文書に、コードから読み取れる記述が残っていない | §4.3 の「削る」に挙げたものがない。共通の検証の grep と、各タスクのレビューで確かめる |
| F-4 | 旧文書の設計判断が失われていない | 旧文書の「却下した案」「見送った候補」「理由」が、新しい文書の §4 か §5（分けたファイルではその「振る舞いの決定」「設計判断の記録」。`docs/security/README.md` では §4.9 で足す `### Compliance tables for a profile` の `**Decisions.**` 段落）にある。各タスクのレビューで旧文書と突き合わせて確かめる |
| F-5 | 未対応の事項に Issue がある | 新しい文書の §6 の各項目と、「やらないこと」のうち将来やりうるものに、Issue 番号か起票予定の目印（§4.5）がある。PR を作る時点では `git grep -n '起票予定' -- docs` が何も出さない |
| F-6 | リンク切れがない | T13 の後に `python3 -I scripts/check_md_links.py README.md docs/*.md docs/design/*.md docs/design/*/*.md docs/security/*.md docs/conformance/*.md` が終了コード 0。サイトの確認（`cd site && npm ci && npm run build && npm run check:links`）が通る |
| F-7 | 旧パスへの参照が残っていない | T13 の「旧パスの検査」が何も出さない |
| F-8 | 旧文書をタグで開ける | `git show design-docs-m2:docs/design/changes/rfc9126-par/README.md` が中身を出し、`git ls-remote --tags origin design-docs-m2` が 1 行を出す |
| F-9 | 開いている Issue の本文が新しい節を指す | §4.6 の表の Issue の本文に、旧パスの代わりに新しい節が書かれ、タグの案内が付いている |
| F-10 | 実装との食い違いが直っている | §4.7 の各項目が、移し先の節に実装どおりに書かれている。T2・T8・T10 のレビューで確かめる |
| F-11 | チェックリストとルートの README が、未対応の事項として閉じた Issue を指さない | §4.10 の手順 2 の後に、§4.8 の「閉じた Issue の検査」が出すものがすべて出どころとしての言及である |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 文書の大きさ | 1 ファイル 800 行以下。超えるならトピックごとのファイルに分ける（§4.2） | `wc -l docs/design/*/*.md` |
| N-2 | 言語 | `docs/design/` は日本語、`docs/security/` と ルートの `README.md` は英語（既存の書き方に合わせる） | 目視 |
| N-3 | 既存のアンカーを壊さない | M1 で作った節の見出しを変えない。§4.2 の分け方で、既存の節を別ファイルに移さない | 共通の検証のリンク検査（`docs/security/*.md` を含める） |

### 2.5 前提と制約

- #213（crate の整理）が閉じていて、`crates/` が最終的な 18 crate の形になっている。`docs/design/library/README.md` は #218 の T7 で 18 crate の構成に直っている。
- PR はマージコミットで取り込む運用なので、ブランチ上のコミットに打ったタグはマージ後も `develop` と `main` からたどれる。PR を作った後は、履歴を書き換えずに merge で追従する。
- PR の向き先は `develop`（CLAUDE.md）。
- 旧文書の文体（「である」調、記号の使い方）を新しい文書でも踏襲する。M1 の領域の文書の書き方（`docs/design/core/README.md` など）を手本にする。

## 3. 全体構成

統合後の `docs/design/`:

```
docs/design/
├── README.md               索引、運用の方針、ロードマップ表、対応表
├── core/                   認可サーバーのコア（PAR、RAR、リフレッシュトークンのローテーション、server の起動を足す）
├── clients/                クライアント登録と認証（Wallet Attestation を足す）
├── tokens/                 トークンの形式と検証（DPoP、cnf、JWE の暗号化を足す）
├── metadata/               認可サーバーのメタデータ
├── keys/                   署名鍵と JOSE（JWE、thumbprint を足す）
├── resource-server/        リソースサーバー向け crate と MCP（DPoP モード、cnf の読み取りを足す）
├── library/                ライブラリ facade と crate 構成（18 crate、VC 側の crate、CI の検査を足す）
├── credential-issuer/      新規: OpenID4VCI の Credential Issuer と、その AS 側・server への組み込み
├── credential-formats/     新規: SD-JWT、SD-JWT VC、CBOR と COSE、mdoc、Token Status List
├── conformance/            新規: 適合テストの環境と、想定する失敗・スキップの判断
├── site/                   新規: サイト（komainu.id）の構成、日本語ページ、ガイド、仕様ページ
└── changes/.gitkeep        今後の Issue 単位の設計書の置き場所（統合の直後は空）
```

`docs/security/README.md` には、HAIP 1.0 の準拠表の書き方を足す（§4.9）。

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| VC 側の領域 | `credential-issuer`（プロトコル）と `credential-formats`（形式） | プロトコルと形式で読み手が違い、形式の crate（`komainu-sd-jwt`、`komainu-mdoc` など）は Issuer に依存しない | 1 つの `vc/`（README が長くなる）、crate ごとの領域（領域が crate の数だけ増える） |
| AS 側 9 本 | 機能ごとに既存の領域へ（§4.1） | M1 の領域の切り方のままで主題が収まる | 送信者制約（DPoP、cnf）の新しい領域、PAR・RAR の新しい領域（`core` は分けたファイルで大きさを抑えられる） |
| 適合テスト | 新しい領域 `conformance` | 環境・テスト用 PKI・想定する失敗の判断は Issuer の設計と別の読み手を持つ。今後 OIDC などの適合テストも入る | `credential-issuer` の一トピック、英語の手順書 `docs/conformance/oid4vci.md` に寄せる（英訳の手間が大きい） |
| HAIP の準拠表の書き方 | `docs/security/README.md` | M1 の `spec-checklists` と同じ扱い | `conformance` に置く |
| サイト | 新しい領域 `site` | #162 の次の設計がここを土台に書ける | `site/` の中に置く（`docs/design` の運用から外れる） |
| 旧文書の保存 | 注釈付きタグ `design-docs-m2` | M1 と同じ | 旧文書を残す |

### 3.2 主要な流れ

タスクは同じブランチで T1 から T13 まで番号順に 1 つずつ実行し、タスクごとに 1 コミットする（並行には動かさない）。

1. T1 で `docs/design/README.md` に M2 の対応表の骨組みを作り、`candidates.md` を作る。
2. T2〜T11 で、領域ごとに文書を書き（既存の領域には足し、新しい領域は作り）、対応表に行を足し、起票の候補を `candidates.md` に書く。旧文書はまだ消さない。
3. T12 で `docs/security/` を直す（HAIP の準拠表の書き方、閉じた Issue を指す行）。ルートの `README.md` も直す。
4. T13 で旧文書をまとめて消し、リンクを付け替え、ロードマップ表を M2 の完了に合わせる。
5. PR を作るときに §4.10 の手順（起票、目印の置き換え、本計画書の削除、タグ、Issue 本文の書き換え）を行う。

コミットのメッセージは `docs(design): <内容>`（T12 は `docs(security): <内容>`）の形にし、本文に `Refs #214` を付ける。

## 4. コンポーネント間の契約

### 4.1 領域と旧文書の対応

旧ディレクトリ（31 個、以下「旧ディレクトリ一覧」。`changes/` の下にある）:

```
batch-issuance-time cbor-cose cnf-claim-jwk-thumbprint-uri conformance-browser-modules
conformance-vci-test-setup crate-boundaries credential-endpoint credential-issuer-metadata
credential-offer-pre-authorized-code deferred-credential-notification haip-issuer-checklist
jwe jwe-zip key-attestation mdoc-mso mdoc-revocation-conformance nonce-endpoint-jwt-proof
one-scope-per-credential-type par-dpop-proof par-request-uri-one-time-at-completion
pkce-missing-verifier-error refresh-token-rotation rfc9126-par rfc9396-rar rfc9449-dpop
sd-jwt sd-jwt-vc site-ja-and-guides token-status-list vci-conformance wallet-attestation
```

| タスク | 主な領域 | 担当の旧文書（ファイル・節） |
|---|---|---|
| T2 | `core/` | `rfc9126-par`、`par-request-uri-one-time-at-completion`、`rfc9396-rar`、`refresh-token-rotation`、`pkce-missing-verifier-error`、`crate-boundaries/as.md` §4（server のモジュール、ソケットの引き継ぎ）・§5（server のテスト） |
| T3 | `tokens/`、`resource-server/`、`keys/` | `rfc9449-dpop`、`par-dpop-proof`、`cnf-claim-jwk-thumbprint-uri` |
| T4 | `clients/` | `wallet-attestation`（6 ファイル）、`crate-boundaries/as.md` §1（application の失効確認の port） |
| T5 | `keys/`、`tokens/` | `jwe/README.md`・`jose-jwe.md`・`as-encryption.md`、`jwe-zip` §4.1（`komainu-jose::jwe` の圧縮。`CompressionAlgorithm`、`DecryptOptions`、展開の上限）と、T8 に挙げた節以外 |
| T6 | `credential-formats/`（新規） | `sd-jwt`、`sd-jwt-vc`、`cbor-cose`、`mdoc-mso`、`token-status-list/README.md`・`status-list.md`、`key-attestation/status-checker.md`、`crate-boundaries/vc.md` §2（`komainu-status-list`） |
| T7 | `credential-issuer/`（新規） | `credential-issuer-metadata`、`nonce-endpoint-jwt-proof`、`credential-endpoint`（3 ファイル）、`credential-offer-pre-authorized-code`（3 ファイル）、`deferred-credential-notification`（4 ファイル）、`token-status-list/vci.md` |
| T8 | `credential-issuer/` | `key-attestation/README.md`・`configuration.md`・`endpoint.md`・`proof-verification.md`、`batch-issuance-time`、`one-scope-per-credential-type`、`jwe/vci-encryption.md`、`jwe-zip` §4.2・§4.3（`komainu-vci`）と、サーバーの設定（§4.4・§5.3 のうち `komainu-server` の部分）、`haip-issuer-checklist` §5.1（Combined Issuance のテストの判断）、`vci-conformance/config-wiring.md`・`credential-data.md`・`offer.md`・`status-list.md`、`crate-boundaries/vc.md` §1（`komainu-vci`）・§3（`komainu-vc-postgres`）・§4（`komainu-vc-http`） |
| T9 | `conformance/`（新規） | `vci-conformance/README.md`・`conformance.md`、`conformance-vci-test-setup`、`conformance-browser-modules`、`mdoc-revocation-conformance` |
| T10 | `library/` | `crate-boundaries/README.md`（全体。ただし §4.3・§4.4 は T8、§4.5 は T4、N-3、F-12、F-13 は T2 が書いた節を対応表で指すだけにする）、`crate-boundaries/as.md` §2（`komainu-adapter-reqwest`）・§3（facade） |
| T11 | `site/`（新規） | `site-ja-and-guides` |
| T12 | `docs/security/README.md` | `haip-issuer-checklist`（§5.1 以外。準拠表の書き方） |

- 記述の置き場所は主題で決める。主題の領域の文書は、各タスクの「対象」に挙げていなくても変えてよい（「対象」は主なものの例示である）。変えた領域は、共通の検証の `<領域>` に含める。担当の旧文書に、ほかの領域が主題の記述がある（例: `rfc9396-rar` の JWT アクセストークンと Introspection の `authorization_details` は `tokens/`、AS メタデータのメンバーは `metadata/`、`credential-offer-pre-authorized-code/authorization-server.md` の拡張ポイントの公開（#151）は `keys/`、`rfc9449-dpop` の RS 側は `resource-server/`）ときは、その主題を担う領域の文書に書く。
- VC に固有の AS 側の機能（`openid_credential` の `authorization_details`、`CredentialDatasets`、`pre-authorized_code` グラント、`tx_code`、`issuer_state`、`PreAuthorizationService`）は、`credential-issuer/` の「認可サーバー側」のトピックに書き、`core/` からは 1〜2 文とリンクで指す。
- **M1 の文書にすでに書かれている M2 の内容**（例: `core/` §4.20 の `code_verifier` がないときの `invalid_grant`、§5 の #200 の判断、`tokens/`・`keys/`・`resource-server/` の JWE の記述）は、重ねて書かない。旧文書にしかない判断や理由があれば、その既存の節に足す。対応表の「新しい節」は、その既存の節を指す。
- 新しい領域の文書が担当のタスクより前に要るときは作ってよい（§4.2 の章立てで、書いた節以外の章は見出しと「（T<n> で書く）」だけにする）。後のタスクは、その文書に追記する。「領域」の索引の行は担当のタスク（上の表の「主な領域」で新規とあるもの）が足す。
- ほかの領域の文書を参照するときは、すでにある節ならリンクにする。まだない節は「（→ `credential-issuer/` の Key Attestation）」のように文字で書き、T13 でリンクにする。
- 表に節まで書いた旧文書で、表に挙げていない節（概要、要件、技術選定の却下した案など、文書全体に関わるもの）は、その旧文書の `README.md` を担当するタスクが扱う（`crate-boundaries` は T10、`jwe` は T5、`jwe-zip` は T5、`token-status-list` は T6、`key-attestation` は T8、`vci-conformance` は T9、`haip-issuer-checklist` は T12）。ただし、その節の主題がほかのタスクの領域に属するなら、主題で決める（次の項）。
- 1 つの旧ディレクトリを複数のタスクが扱う（`crate-boundaries`、`jwe`、`jwe-zip`、`token-status-list`、`key-attestation`、`vci-conformance`、`haip-issuer-checklist`）。対応表の行は最初に扱うタスク（番号の小さいもの）が作り、後のタスクは同じ行の「新しい節」に追記する（§4.4）。

### 4.2 領域の文書の章立て

M1 と同じ章立てに従う（既存の `docs/design/core/README.md` などが手本）。新しい領域の `README.md` は次の形で書く。`##` の番号と名前、§2 の 2 つの `###` はこのとおりにする（ほかの `###` 以下は自由）。

```markdown
# <領域名> の設計

- 最終更新: <YYYY-MM-DD>
- 関連仕様: <仕様へのリンク>
- 関連 crate: `<crate 名>`、...
- 関連する設計書: <ほかの領域へのリンク>

## 1. 概要
## 2. 責務と範囲
### やっていること
### やらないこと
## 3. 構成
## 4. 振る舞いの決定
## 5. 設計判断の記録
## 6. 未対応と今後

| 内容 | Issue |
|---|---|
```

- §5 は判断ごとに「決めたこと／理由／却下した案／出どころ（Issue・PR 番号）」で書く。§6 の各行は `#<n>` か `（起票予定: C-<領域>-<n>）` を持つ。
- **新しい領域の分け方**: `credential-issuer/` と `credential-formats/` は旧文書が合わせて数千行あるので、最初から 4・5 章をトピックごとのファイル（`<トピック>.md`、例: `credential-issuer/key-attestation.md`）に分ける。`README.md` には `## 4. 振る舞いの決定` と `## 5. 設計判断の記録` の見出しを残し、中身はトピックごとの要約（1〜3 行）とファイルへのリンクにする。分けたファイルは `# <トピック>` の下に、番号なしの `## 振る舞いの決定` と `## 設計判断の記録` を持つ。6 章は `README.md` にまとめる。トピックは旧文書の主題の単位にする（例: `credential-issuer/` は `metadata.md`、`nonce-and-proof.md`、`credential-endpoint.md`、`offer.md`、`deferred-and-notification.md`、`key-attestation.md`、`authorization-server.md`、`server.md`、`crates.md` など。名前は担当のタスクが決める）。`conformance/` と `site/` は、800 行を超えそうなら同じ形に分ける。
- **既存の領域に足すとき**: 既存の節（M1 で作った `### 4.n` など）は動かさず、見出しも変えない（N-3）。足す内容は、§4 では末尾に新しい番号の `### 4.n` として、§5 では末尾に番号なしの `### <判断名>` として足す（既存の §5 の書き方）。足した結果 `README.md` が 800 行を超えるなら、足すトピックを `<トピック>.md`（上と同じ形）に書き、`README.md` の §4 と §5 の末尾には、そのトピックの要約（1〜3 行）とリンクだけを足す。この判断は足すタスクごとに行い、前のタスクが `README.md` に書いた節を後から別ファイルへ移すことはしない（対応表のアンカーを変えないため）。既存の節の記述が M2 の変更で今の実装と食い違っていれば、その記述だけを直す（例: `tokens/` の `changes/jwe` を指す文）。
- 「最終更新」は、その文書を変えたタスクの日付にする。「関連 crate」「関連する設計書」に足すものがあれば足す。
- 状態欄は置かない。文は現状形で書く（「今回」「本 PR で」「足す」などの差分の言い回しを使わない）。
- crate 名、feature 名、モジュールのパスは今の `crates/` と `Cargo.toml` の名前で書く。旧文書には #213 より前の名前（`komainu-vci` の HTTP の入口、feature `http`・`postgres` など）が残っている。#213 の後の形（`komainu-vc-http`、`komainu-vc-postgres`、`komainu-vci` の feature `qr`・`mdoc`・`status-list`）で書く。
- 旧文書の記述が今の実装と食い違っていれば、今の実装を正として書く。食い違いが設計上の問題なら起票の候補にする。

### 4.3 残すものと削るもの

M1 と同じ線引きにする。

| 残す | 削る |
|---|---|
| 仕様のどの選択肢を採ったかと、その理由 | Rust のシグネチャ、型定義、フィールド一覧、SQL のスキーマ、TOML の設定例のコードブロック |
| 却下した案と、却下の理由 | ファイル一覧・配置の表（`crate-boundaries/as.md` §4.1 のモジュールの表を含む）、行番号 |
| 外から見える振る舞い（HTTP のステータスとエラーコード、画面、CLI の挙動、終了コード、環境変数）のうち、仕様が選択を許していて komainu が選んだもの | テスト計画、受け入れ条件、タスク計画、実装メモ、実装の手順 |
| 設定項目の意味と、既定値を選んだ理由（網羅は `config/` と rustdoc が正） | 状態欄、「今回の範囲」のような差分の記述 |
| crate と port の境界と、その理由 | 一般論や仕様の説明の写し |
| セキュリティ上の判断と、想定した攻撃 | 決着済みの未決事項の議論の経過（結論だけを本文に書く） |

本文で型名・関数名・設定キーを挙げるのはかまわない。Mermaid とディレクトリ構成の図のコードブロック、JSON の応答例は残してよい。CBOR の構造は、CDDL や診断記法の短い例として残してよい（外から見える形式であるため）。

### 4.4 `docs/design/README.md`

- **領域**: 新しい領域の行を、表の末尾に `credential-issuer`、`credential-formats`、`conformance`、`site` の順で足す（担当のタスクが足す。T1 は足さない）。既存の領域の「内容」の列は、足した主題が分かるように T2〜T5、T10 が短く足す。
- **運用**: 変えない。
- **ロードマップ**: T13 で、`changes/` を指すすべての行（M2 の間に足した「済」の行と「次」「M2」の行）の旧文書へのリンクと文字の言及を、領域の節へのリンクに付け替える。「次」の行（crate の境界と feature の整理、#213）を「済」にして状態を「次のリリースで実装済み（Unreleased）」にし、設計は `library` の節を指す。「M2: VC 発行基盤」の行を「済」にし、状態を「完了。設計は領域の文書（`credential-issuer` など）」とする。
- **旧文書との対応**: 今の `## 旧文書との対応` の下を 2 つに分ける。T1 で次の形にする（今の表と前置きの文は `### M1` の下にそのまま移す）。

```markdown
## 旧文書との対応

### M1

旧文書はタグ `design-docs-m1` で開ける（`git show design-docs-m1:docs/design/<旧パス>`、または GitHub でタグを選ぶ）。
| 旧文書 | 出どころ | 新しい節 | 参照している開いた Issue |
|---|---|---|---|
（今の行をそのまま）

### M2

旧文書はタグ `design-docs-m2` で開ける（`git show design-docs-m2:docs/design/changes/<旧パス>`、または GitHub でタグを選ぶ）。
| 旧文書 | 出どころ | 新しい節 | 参照している開いた Issue |
|---|---|---|---|
（T2〜T12 で行を足す）
```

骨組みの括弧書きの仮の文「（T2〜T12 で行を足す）」は、M2 の表に最初に行を足すタスク（T2）が消す。

M2 の対応表の行の形:

- 文書単位の行: `` | `rfc9126-par/` | #31, PR #<n> | [core §4.n PAR](core/README.md#...) | | ``。1 列目は `` `<旧ディレクトリ名>/` `` の形（`changes/` を付けない。M2 の表は全部が `changes/` の下なので、M1 の表の計画書の行と違って省く）にし、旧パスへのリンクにはしない。旧ディレクトリ 1 つにつき 1 行だけにする。
  - 出どころ: 旧文書の「関連」欄の Issue 番号（トラッキングの #35 と、関連として挙げただけのほかの設計書は除く）と、取り込んだ PR の番号。PR 番号は `c=$(git log --diff-filter=A --format=%H -- docs/design/changes/<名前>/README.md | tail -1); git log --reverse --merges --ancestry-path --format=%s "$c"..origin/develop | grep -m1 '^Merge pull request'` で探す（設計書を足した PR）。`crate-boundaries` のように実装が複数の PR に分かれたものは、`git log --merges --format=%s origin/develop | grep` などで確かめ、実装した PR をすべて挙げる（#215〜#218 など）。見つからなければ「関連」欄だけでよい。
  - 新しい節: 複数の節・領域に分かれた旧文書は、リンクを読点で並べる。複数のタスクが扱う旧ディレクトリでは、後のタスクが読点で追記する。
  - 参照している開いた Issue: 旧ディレクトリ全体または `README.md` 全体を挙げている開いた Issue。今はない。
- 識別子の行: §4.6 の表の箇所（ID）ごとに 1 行を設ける（#172 の §2.2 と §4.3 は 2 行）。1 列目は `` `<旧ディレクトリ名>/<ファイル名>` <ID> `` の形（例: `` `rfc9396-rar/README.md` §4.6 ``）にし、4 列目に挙げている Issue を並べる。
- 並べ方: 旧ディレクトリ一覧（§4.1）の順。同じ旧ディレクトリの中では、文書単位の行を先に、識別子の行を後に置く。識別子の行は ID の種類（§、F）ごとにまとめ、番号の数値の順に並べる。

### 4.5 起票の候補と目印

M1 と同じ扱いにする。

- 目印: 本文の該当箇所に `（起票予定: C-<領域>-<n>）` と書く。PR を作るときに、文中では `（#<番号>）`、§6 の表の Issue の列では `#<番号>` に置き換える。`<領域>` は §3 のディレクトリ名か `security`、`<n>` は領域ごとに 1 からの連番。目印は `docs/design/` と `docs/security/` に置いてよい。
- 候補の一覧: `docs/design/changes/consolidate-m2-design-docs/candidates.md` に次の表で書く。

  | ID | タイトル案 | 本文の要点 | 出どころ（旧文書と節） | ラベル | 記載した新しい節 |
  |---|---|---|---|---|---|

  - タイトル案は既存の Issue の書き方（「〜する」「〜を決める」「〜に対応する（<仕様> §n）」）に合わせる。
  - ラベルは 1 つ。「〜かを決める」型は `question`、それ以外は `enhancement`、`bug`、`documentation` から選ぶ。マイルストーンは付けない。
- 候補にする前に、`gh issue list --state all --search "<キーワード>"` で同じ内容の Issue がないかを確かめる。開いた Issue があればその番号を書き、候補にしない。閉じた Issue が同じ内容なら、それが解決済みか（本文に現状として書く）、別件として閉じたか（候補にする）を確かめる。
- 候補にするもの: 旧文書の未決事項のうち決着していないもの、「対象外」「将来」「別に直す」「後で」などのうち未対応で将来やりうるもの、統合中に見つけた設計上の問題。
- 候補にしないもの: 意図して永続的にやらないこと（「やらないこと」に理由とともに書く）、すでに実装済みのもの（本文に現状として書く）、閉じたトラッキングの Issue（#31、#32、#36〜#39）の Todo に残っていて、開いた Issue がすでにあるもの。
- すでにある開いた Issue のうち、M2 の旧文書が出どころのもの（#171、#172、#203、#205、#206 など）は、該当する領域の §6 に載せる。
- 未決事項の ID の形は文書によって `U-1`、`Q-1`、`Q1` などと違う。どの形でも同じに扱う。

### 4.6 開いている Issue が挙げる旧文書の箇所

対応表に必ず載せる箇所。PR を作るときに、これらの Issue の本文を書き換える。

| Issue | 旧文書の箇所 | 担当 | 移し先についての決まり |
|---|---|---|---|
| #162 | `site-ja-and-guides/README.md` F-11、§4.7（外したマンガの枠） | T11 | `site/` の §5 に、マンガの枠を作って外した経緯と、マンガは仕様の解説ページに置く方針（#162）を書き、そこを指す。#162 の Todo「`site-ja-and-guides` の『サイト専用の本文は書かない』を変えることになる」は、`site/` のその方針の節を指す |
| #171 | `rfc9396-rar/README.md` §4.6 | T2 | JWT アクセストークンの `authorization_details` は `tokens/` に書き（§4.1）、そこを指す |
| #172 | `rfc9396-rar/README.md` §2.2、§4.3 | T2 | `core/` の RAR の節 |
| #203 | `haip-issuer-checklist/README.md` §4.4 | T12（行は T8 が作った `haip-issuer-checklist/` の行の後に足す） | `docs/security/README.md` の HAIP の節（§4.9）の、Status の決め方 |

### 4.7 実装に合わせて書く箇所（#214 のコメント）

旧文書と実装が食い違っている。どれも実装を正として、移し先の節に実装どおりに書く。

| 旧文書の箇所 | 実装 | 担当 |
|---|---|---|
| `crate-boundaries/as.md` §4.2 の表（`LISTEN_FDS` が 2 以外なら終了コード 1） | `LISTEN_FDS` がない、`0`、数値として読めない値のときは「ソケットなし」として、`server.listen`・`ops.listen` に bind する（`listenfd` の振る舞い。systemd の取り決めでも 0 はソケットなし）。終了コード 1 になるのは、ソケットを引き継いだが 2 つの TCP listener でない場合。`listenfd` はソケットの種類とアドレスファミリーだけを確かめ、`listen()` 済みかは見ない。引き継いだソケットの検査は DB への接続とマイグレーションの後に行うので、`serve --migrate` では fd の並びが間違っていてもマイグレーションは済む | T2（`core/`） |
| `crate-boundaries/README.md` N-3、`as.md` §4.2 の「Unix 以外」の行 | `#[cfg(unix)]` で分けていない。server はもともと `tokio::signal::unix` を無条件に使っていて、Unix 以外ではビルドできないため | T2（`core/`） |
| `crate-boundaries/as.md` §4.1 のモジュールの表（`access_token_parts`） | 配置の表は移さない（§4.3）。関数は動かさない（§2.2） | T2 |
| `crate-boundaries/vc.md` §3.6（適合性テストが "naming the failed cases" で panic する） | ケースを順に実行し、最初に失敗したケースで panic する | T8（`credential-issuer/`） |
| `crate-boundaries/vc.md` §1.3 の `EndpointResponse` | `ServiceUnavailable`（503、本文なし）がある。Key Attestation の status list を取得・検証できないときの 503 を、振る舞いを変えずに表すため。落とさない | T8（`credential-issuer/`） |

ルートの `README.md` の `komainu-adapter-reqwest` の説明（`StatusListAttestationCheck` がない）は T12 で直す。

### 4.8 閉じた Issue を指す行と文

`docs/security/` とルートの `README.md` で、閉じた Issue（#31、#32、#36〜#39 など）を指している行と文を直す。

サイトの `site/src/lib/checklist.ts` は、Status が `Gap (#<数字>)` の形でないとビルドを止める。そこで、Status を Gap に変える行は、起票して番号が決まる PR 作成時（§4.10 の手順 2）にまとめて直す。T12 は候補を `candidates.md` に書くだけで、その行の Status は変えない。

| ファイルと箇所 | 今 | 直した後 | 直すとき | 候補 |
|---|---|---|---|---|
| `oid4vci.md` §8.2 の `di_vp` の行 | `Gap (#36)` | `Gap (#<C-security-1>)`。タイトル案「Credential Request の `di_vp` proof に対応するかを決める（OpenID4VCI 1.0 §8.2）」 | §4.10 | C-security-1 |
| `oid4vci.md` App. F の `x5c`、`kid`（DID）、`trust_chain` の行 | `Gap (#36)` | `Gap (#<C-security-2>)`。タイトル案「jwt proof の鍵を `x5c`・`kid`（DID）・`trust_chain` で示す方式に対応するかを決める（OpenID4VCI 1.0 付録 F）」 | §4.10 | C-security-2 |
| `oid4vci.md` §7 の行の「The `DPoP-Nonce` header is a Gap (#32)」 | `#32` | 「…is a Gap (#<C-security-3>)」。タイトル案「Nonce エンドポイントで `DPoP-Nonce` ヘッダーを返す（OpenID4VCI 1.0 §7.2）」 | §4.10 | C-security-3 |
| `rfc9449.md` §9 の行、§7.1 の行の「`use_dpop_nonce` is not sent: the resource server has no nonce (§9)」、`### Out of scope` の「A nonce at the resource server」 | `Not implemented`（古い。RS の DPoP-Nonce は PR #190 で実装済み: `komainu-resource-server` の `DpopNonces`、`DpopConfig::with_nonces`、Credential Endpoint が使う） | §9 の行を `Met` にし、Notes に今の振る舞いを書く。§7.1 の行の該当の文を今の振る舞い（nonce を設定したとき `use_dpop_nonce` と `DPoP-Nonce` を返す）に直す。`### Out of scope` の項目を消す。Notes の旧文書へのリンクは T13 で付け替える | T12 | — |
| `README.md`（`docs/security/`）の索引の OpenID4VCI の行の Open gaps | `#36` | 起票した Issue の番号 | §4.10 | — |
| `oid4vci.md` 冒頭の「Issue #36 tracks OpenID4VCI as a whole…」の段落（3 文） | #36 が全体を追う説明 | 段落を消す（行ごとに Issue を持つので不要） | T12 | — |
| `sd-jwt-vc.md` §2.2.1 の行の「`x5c` cannot be used with an external signer yet (#36)」 | 古い（鍵ストアの鍵で署名する `StoreCredentialSigner` は `x5c` を付ける。`UnsignedSdJwtVc::attach` はヘッダーに `x5c` を持つ JWS も受ける。付けられないのは `SigningKeyService::sign_jws` だけ） | 今の振る舞いに合わせて書き直し、`(#36)` を消す | T12 | — |
| `haip.md` 冒頭の「Issue #39 tracks HAIP.」 | 閉じた #39 | 文を消す | T12 | — |
| `wallet-attestation.md` 冒頭の「…, and the tracking issue is #39.」 | 閉じた #39 | 「, and the tracking issue is #39」を消す | T12 | — |
| ルートの `README.md` の cnf の項の「The authorization server does not issue such tokens yet (DPoP, #32)」 | 古い（DPoP は実装済み） | 今の振る舞い（AS は DPoP トークンを発行し、`BearerLayer` の DPoP モードで受ける）に合わせて直す。`#32` を消す | T12 | — |
| ルートの `README.md` のそのほかの閉じた Issue への言及（`#38` など） | 出どころとしての言及 | 機能の出どころとして挙げているだけなら残す。「未対応」「今後」の意味で挙げていれば直す | T12 | — |

ラベルは C-security-1・2 が `question`、3 が `enhancement`。（RS の nonce は実装済みとわかったので、C-security-4 は欠番とする。）`candidates.md` の「記載した新しい節」には、直す行（`docs/security/<ファイル>` の §）を書く。

**閉じた Issue の検査**（§4.10 の手順 2 の後に行う。PR は除き、閉じた Issue だけを出す）:

```sh
for n in $(git grep -ohE '(^|[^0-9.])#[0-9]+([^0-9.]|$)' -- docs/security README.md | grep -oE '[0-9]+' | sort -un); do
  s=$(gh issue view "$n" --json state -q .state) || continue
  [ "$s" = OPEN ] || [ "$s" = MERGED ] || echo "closed: #$n"   # MERGED は PR。CBOR タグの #6.24 などは抽出で除く
done
```

出てきたものは、`Met` の行の出どころの言及（例: `sd-jwt-vc.md` の「(HAIP, #39)」、ルートの `README.md` の機能の出どころとしての `#38`、`#151`）など、「未対応」の意味でないことを確かめる。未対応の意味で閉じた Issue を指すものが残っていなければよい（ゼロにならなくても、すべて出どころの言及なら満たす）。

### 4.9 `docs/security/README.md` に足す節

`## How a checklist is written` の後ろ（`## Reviewing the checklists` の前）に、英語で `### Compliance tables for a profile` の小節を足す。`haip-issuer-checklist` §4（ファイルと見出し、表の列、載せる要件の選び方、Status の決め方、`## Notes` の小節、ギャップの Issue）のうち、ふつうのチェックリストと違う点だけを書く。§4.4 の Status の決め方（条件付きの MUST を `Not applicable` にせず Gap にする判断。#203 が指す）は必ず含める。小節の末尾に `**Decisions.**` の段落を置き、`haip-issuer-checklist` §3.1 の見送った候補と §2.2 のやらないことを、理由とともに短く書く。§5.1 の Combined Issuance のテストの判断は T8 が `credential-issuer/` に書く。§5.2・§5.3（準拠表そのもの、一覧・README・CHANGELOG・サイトの更新）は完了した作業の記録なので移さない。

### 4.10 PR を作るときの手順

メインのエージェントが、`origin/develop` を取り込んだ後（まだ push していなければ `git rebase origin/develop`、push 済みなら `git merge origin/develop`）、push の前に次を行う。PR の向き先は `develop` である。本文の書き換えはマージの前に行うので、マージまでは Issue の本文が指す新しい節を `develop` で開けない（PR のブランチでは開ける）。

1. `candidates.md` の候補を、もう一度重複を確かめてから `gh issue create --label <ラベル>` で起票する（マイルストーンは付けない）。本文には要点と、記載した新しい節（`docs/design/<領域>/README.md` §n、または `docs/security/<ファイル>` の行）を書く。
2. 次を行い、`docs(design): 統合で見つけた未対応の事項を Issue に結びつける` としてコミットする。
   - `docs/` の目印 `（起票予定: C-...）` を `（#<番号>）`（§6 の表の Issue の列では `#<番号>`）に置き換える。
   - §4.8 の「直すとき」が §4.10 の行を直す。
   - `docs/design/changes/consolidate-m2-design-docs/` を消し、M2 の対応表に `` | `consolidate-m2-design-docs/` | #214 | [運用](README.md#運用) | | `` の行を末尾に足す。
   - `git grep -nE '起票予定|C-[a-z-]+-[0-9]' -- docs` が何も出さないこと、§4.8 の閉じた Issue の検査、F-6 のリンク検査とサイトの確認が通ることを確かめる。
3. T13 のコミット（件名 `docs(design): 旧文書を消し、リンクを領域の文書に付け替える`）の親に、注釈付きタグ `design-docs-m2`（メッセージ「M2 で統合する前の設計書（#214）」）を打ち、ブランチと一緒に `git push origin design-docs-m2` で push する。`git ls-remote --tags origin design-docs-m2` で確かめる。タグは打ち直さない（PR を作った後は履歴を書き換えないので、親は変わらない。rebase で親が変わる事態になったら、タグを打つ前にユーザーに相談する）。
4. §4.6 の Issue の本文の旧パスを、対応表の新しい節（`docs/design/<領域>/README.md` §n など）に書き換え、末尾に「旧文書はタグ `design-docs-m2` で開けます（#214）。」を足す（`gh issue edit <n> --body-file <ファイル>`）。

## 5. コンポーネント詳細

該当なし（各タスクの内容は §6、成果物の形は §4 に書いた）。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2 --> T3 --> T4 --> T5 --> T6 --> T7 --> T8 --> T9 --> T10 --> T11 --> T12 --> T13
```

番号順に 1 つずつ実行する（§3.2）。T3 は T2 が書いた PAR の節を、T5 は T3 が書いた `tokens/` の節を、T8 は T6・T7 が作った領域の文書を前提にする。そのほかも `docs/design/README.md` と `candidates.md` を共有するので並行にはしない。

各領域のタスク（T2〜T11）に共通の手順:

1. 担当の旧文書（§4.1 の表のファイル・節）をすべて読む。手本として、M1 の領域の文書（`docs/design/core/README.md` など）の書き方を見る。必要に応じて `crates/` のコードを読み、今の実装と食い違う記述は実装を正とする（§4.2）。
2. §4.2 の章立て、§4.3 の線引きで領域の文書を書く（すでにあれば追記する）。
3. 旧文書の未決事項と、「対象外」「範囲外」「将来」「別に直す」「後で」などの記述をすべて確かめ、§4.5 に従って扱う。
4. `docs/design/README.md` の「領域」に行を足し（新しい領域の初出のときだけ）、M2 の「旧文書との対応」に担当の旧文書の行（すでにあれば「新しい節」に追記）と、§4.6 の担当の行を §4.4 の並べ方で足す。
5. 旧文書、`docs/security/`、`crates/` は変更しない（T12・T13 で扱う）。

共通の検証（`<領域>` は書いた領域のディレクトリ名すべて、`<名前>` は担当の旧ディレクトリ名）:

- `python3 -I scripts/check_md_links.py docs/design/README.md docs/design/<領域>/*.md docs/security/*.md` が 0（`docs/security/` を含めるのは、既存のアンカーが壊れていないことを確かめるため。N-3）
- `grep -nE '^## ' docs/design/<領域>/README.md` が §4.2 の 6 章をこの順で出す。`grep -nE '^### (やっていること|やらないこと)$' docs/design/<領域>/README.md` が 2 行を出す
- `wc -l docs/design/<領域>/*.md` がすべて 800 以下
- `` grep -nE '^\s*(```|~~~)\s*(rust|rs|sql|toml)' docs/design/<領域>/*.md `` が何も出さない
- `git diff -U0 HEAD -- 'docs/design/*/README.md' | grep -E '^-#{2,4} '` が何も出さない（既存の見出しを消したり変えたりしていない。N-3）
- 担当の旧ディレクトリそれぞれについて ``grep -c "^| \`<名前>/\` |" docs/design/README.md`` が 1

### T1. 準備

- 依存: なし
- 対象: `docs/design/README.md`、`docs/design/changes/consolidate-m2-design-docs/candidates.md`（新規）
- 内容: `docs/design/README.md` の「旧文書との対応」を §4.4 の形（`### M1` と `### M2`）にする。M1 の表の行は変えない。`candidates.md` を §4.5 の表の見出しだけで作る
- 完了条件: M1 の表の行数が変わらず、M2 の表の骨組みがある
- 検証: `python3 -I scripts/check_md_links.py docs/design/README.md` が 0。`git diff HEAD -- docs/design/README.md | grep -c '^-| '` が 0（M1 の表の行を消していない）

### T2. core（PAR、RAR、リフレッシュトークン、PKCE、server の起動）

- 依存: T1
- 対象: `docs/design/core/*.md`、`docs/design/tokens/*.md`、`docs/design/metadata/*.md`（RAR のうちほかの領域が主題の記述）、`docs/design/README.md`、`candidates.md`
- 内容: §4.1 の T2 の旧文書を統合する。PAR（`POST /par`、`request_uri`、一回限りを認可の完了時に強制する判断）、RAR（`authorization_details` の受け取り・ポリシー・同意画面・トークン応答。JWT と Introspection への反映は `tokens/`、メタデータのメンバーは `metadata/`）、送信者制約のあるリフレッシュトークンをローテーションしない判断（#200）と `code_verifier` がないときのエラー（どちらも既存の §4.20・§5 に書かれているので、対応表でそこを指す。旧文書にしかない理由があれば既存の節に足す）、server のソケットの引き継ぎとテストのポート（§4.7 の 3 行を実装どおりに）。#171・#172 の扱いは §4.6 のとおり
- 完了条件: 共通の検証が通る（`<領域>` は書いた領域すべて）。§4.7 の担当の行が実装どおりにある
- 検証: 共通の検証。`cat docs/design/core/*.md | grep -c '数値として読めない'` が 1 以上。`cat docs/design/core/*.md | grep -c 'tokio::signal::unix'` が 1 以上

### T3. DPoP と cnf

- 依存: T2
- 対象: `docs/design/tokens/*.md`、`docs/design/resource-server/*.md`、`docs/design/keys/*.md`、`docs/design/core/*.md`（PAR の DPoP）、`docs/design/clients/*.md`（`dpop_bound_access_tokens`）、`docs/design/metadata/*.md`、`docs/design/README.md`、`candidates.md`
- 内容: `rfc9449-dpop`（トークンエンドポイントの Proof の検証と jti の再送防止、DPoP トークン、公開クライアントのリフレッシュトークンの結び付け、DPoP-Nonce、認可要求の `dpop_jkt`、RS の DPoP モード）、`par-dpop-proof`（PAR での Proof。T2 の PAR の節から指す）、`cnf-claim-jwk-thumbprint-uri`（`komainu-jose` の thumbprint の値型と `Confirmation` は `keys/`、RS の `cnf` の読み取りと拒否は `resource-server/`）を統合する
- 完了条件: 共通の検証が通る
- 検証: 共通の検証

### T4. Wallet Attestation

- 依存: T3
- 対象: `docs/design/clients/*.md`、`docs/design/keys/*.md`（拡張点の口のうち keys が主題のもの）、`docs/design/metadata/*.md`、`docs/design/README.md`、`candidates.md`
- 内容: `wallet-attestation`（`WalletAttestationAuth`、challenge、Status List の確認、拡張点の口、組み立てと設定）と、`crate-boundaries/as.md` §1（application の失効確認の port。Wallet Attestation の Status List の確認の節に書く）を `clients/` に統合する。#205・#206 を §6 に載せる
- 完了条件: 共通の検証が通る。`clients/README.md` §6 に #205、#206 がある
- 検証: 共通の検証

### T5. JWE

- 依存: T4
- 対象: `docs/design/keys/*.md`、`docs/design/tokens/*.md`、`docs/design/resource-server/*.md`、`docs/design/README.md`、`candidates.md`
- 内容: `jwe/README.md`（共通の判断）・`jose-jwe.md`（`komainu-jose::jwe`）と `jwe-zip` の圧縮を `keys/` に、`as-encryption.md`（RS の登録簿、アクセストークンと Introspection 応答の暗号化）を `tokens/` に統合する。`tokens/`・`keys/`・`resource-server/` で `changes/jwe` を指している文は、統合した節を指すように直す（今の文書の中のリンクなので T13 を待たない）。`jwe/README.md` のうち VCI の暗号化は文字で `credential-issuer/` を指す（T8 が書く）
- 完了条件: 共通の検証が通る。`git grep -n 'changes/jwe' -- docs/design/keys docs/design/tokens docs/design/resource-server` が何も出さない
- 検証: 共通の検証と上の grep

### T6. credential-formats

- 依存: T5
- 対象: `docs/design/credential-formats/*.md`（新規）、`docs/design/README.md`、`candidates.md`
- 内容: §4.1 の T6 の旧文書から `credential-formats/` を作る（`komainu-sd-jwt`、SD-JWT VC、`komainu-cose` の CBOR と COSE、`komainu-mdoc` の MSO と発行者証明書、`komainu-status-list` の Status Issuer と Status Provider と確認器）。`mdoc-revocation-conformance` のうち `build_cwt` の型の直しは T9 が書く（文字で参照されたら受ける）
- 完了条件: 共通の検証が通る。「領域」に `credential-formats` の行がある
- 検証: 共通の検証

### T7. credential-issuer（エンドポイント）

- 依存: T6
- 対象: `docs/design/credential-issuer/*.md`（新規）、`docs/design/core/*.md`・`docs/design/keys/*.md`（§4.1 の VC に固有の AS 側機能を指す 1〜2 文と、拡張ポイントの公開）、`docs/design/README.md`、`candidates.md`
- 内容: §4.1 の T7 の旧文書から `credential-issuer/` を作る（Credential Issuer の役割とメタデータ、Nonce エンドポイントと `jwt` proof、Credential エンドポイント、Credential Offer と Pre-Authorized Code グラント、Deferred と Notification、`IssuanceStore`、Token Status List の発行への組み込み、認可サーバー側の `openid_credential` と `pre-authorized_code`）。crate の境界は #213 の後の形で書く（§4.2）
- 完了条件: 共通の検証が通る。「領域」に `credential-issuer` の行がある
- 検証: 共通の検証

### T8. credential-issuer（Key Attestation、発行の細目、server への組み込み、crate の境界）

- 依存: T7
- 対象: `docs/design/credential-issuer/*.md`、`docs/design/README.md`、`candidates.md`
- 内容: §4.1 の T8 の旧文書を `credential-issuer/` に統合する（Key Attestation、バッチ発行の発行時刻、1 つの scope を 1 つの Credential Type に限る判断、Credential Request・Response の暗号化と圧縮、発行者鍵ストアの `request-encryption`、`komainu-server` の `[credential_issuer]` と CLI `credential-data`・`credential-offer`・`credential-status`、`komainu-vci` の HTTP を使わない入口・`komainu-vc-http`・`komainu-vc-postgres` の境界、Combined Issuance のテストの判断）。§4.7 の T8 の 2 行を実装どおりに書く
- 完了条件: 共通の検証が通る。`ServiceUnavailable` と、最初の失敗で panic する適合性テストの記述がある
- 検証: 共通の検証。`grep -n 'ServiceUnavailable' docs/design/credential-issuer/*.md` が 1 行以上を出す

### T9. conformance

- 依存: T8
- 対象: `docs/design/conformance/*.md`（新規）、`docs/design/credential-formats/*.md`（`build_cwt`）、`docs/design/README.md`、`candidates.md`
- 内容: §4.1 の T9 の旧文書から `conformance/` を作る（`conformance/vci/` の環境と CI、テスト用 PKI と notBefore、mDL の必須要素、想定する失敗とスキップの判断と `expected-failures.json`・`expected-skips.json` の役割、ブラウザ操作で通らない 5 モジュールの扱い、mdoc の失効情報を通すための直し）。手順は英語の `docs/conformance/oid4vci.md` と `conformance/vci/README.md` が正なので写さず、リンクする。`build_cwt` の直しの判断は `credential-formats/` にも 1〜2 文を書く
- 完了条件: 共通の検証が通る。「領域」に `conformance` の行がある
- 検証: 共通の検証

### T10. library

- 依存: T9
- 対象: `docs/design/library/*.md`、`docs/design/README.md`、`candidates.md`
- 内容: `crate-boundaries` の T10 の部分を `library/` に統合する。`library/README.md` は #218 の T7 で 18 crate の構成に直っているので、足りない判断（置き場所の原則、依存の形、公開順、CI の検査、型の写し替え、`komainu-adapter-reqwest` の Status List の取得、facade の失効確認）を足す。`crate-boundaries/README.md` の §7 と、§2.2 の「やらないこと」を §4.5 に従って扱う
- 完了条件: 共通の検証が通る
- 検証: 共通の検証

### T11. site

- 依存: T10
- 対象: `docs/design/site/*.md`（新規）、`docs/design/README.md`、`candidates.md`
- 内容: `site-ja-and-guides` から `site/` を作る（i18n、ページの構成、ガイド、仕様の一覧とチェックリストのページ、Markdown の変換、リンク検査、「サイト専用の本文は書かない」方針）。今の `site/` の実装を確かめ、外したマンガの枠は現状として書かずに経緯として §5 に書く（§4.6 の #162）
- 完了条件: 共通の検証が通る。「領域」に `site` の行がある
- 検証: 共通の検証

### T12. チェックリストとルートの README

- 依存: T11
- 対象: `docs/security/README.md`、`docs/security/oid4vci.md`、`docs/security/rfc9449.md`、`docs/security/haip.md`、`docs/security/sd-jwt-vc.md`、`docs/security/wallet-attestation.md`、`README.md`、`docs/design/README.md`、`candidates.md`
- 内容: §4.9 の小節を英語で足す。§4.8 の「直すとき」が T12 の行を直し、候補 C-security-1〜3 を `candidates.md` に書く（Status を変える行は §4.10 で直すので、ここでは変えない）。ルートの `README.md` の `komainu-adapter-reqwest` の行に `StatusListAttestationCheck` を足す（§4.7）。M2 の対応表で、T8 が作った `haip-issuer-checklist/` の行の「新しい節」に `docs/security/README.md` の小節（`../security/README.md#...`）を追記し、§4.6 の #203 の行を足す
- 完了条件: 既存の索引の表と、チェックリストの §4.8 で T12 が直す箇所以外が変わっていない
- 検証: `python3 -I scripts/check_md_links.py README.md docs/security/*.md docs/design/README.md` が 0。`git diff --stat HEAD -- docs/security` が `README.md`、`oid4vci.md`、`rfc9449.md`、`haip.md`、`sd-jwt-vc.md`、`wallet-attestation.md` だけを挙げる。`cd site && npm ci && npm run build && npm run check:links` が 0

### T13. 旧文書の削除とリンクの付け替え

- 依存: T12
- 対象: 旧ディレクトリ 31 個（`git rm -r`）、`docs/security/*.md`、`docs/design/<領域>/*.md`、`docs/design/README.md`、`crates/status-list/tests/check.rs`、`crates/vc-http/tests/key_attestation.rs`、`crates/vci/src/key_attestation.rs`
- 内容:
  - 旧文書を消す（`changes/.gitkeep` と `changes/consolidate-m2-design-docs/` は残す）。
  - `docs/security/` から旧文書へのリンクを、対応表に従って新しい節へのリンク（アンカーつき）に付け替える。リンクに添えた旧ファイル名や旧 ID の文言は、新しい節を指す言い方に最小限で直す。付け替えた先の節に、その行が参照している内容が書かれていることを確かめ、なければ領域の文書に 1〜2 文を足す。
  - `crates/` の 3 か所のコメントの旧パスを、新しい節のパス（`docs/design/<領域>/<ファイル>.md` と節の名前）に直す。旧文書の ID（`S-1 to S-4` など）は、新しい節に同じ ID がなければ外す。
  - ロードマップ表を §4.4 のとおりに直す。領域の文書で文字で書いたほかの領域への参照（§4.1）をリンクにし、旧文書へのリンクが残っていれば直す。
  - コミットのメッセージの件名は `docs(design): 旧文書を消し、リンクを領域の文書に付け替える` にする（§4.10 の 3 がこのコミットを探すため）。
- 完了条件: F-1、F-6、F-7 を満たす
- 検証（`OLD` は §4.1 の旧ディレクトリ一覧を空白区切りで並べたもの）:
  - `python3 -I scripts/check_md_links.py README.md docs/*.md docs/design/*.md docs/design/*/*.md docs/security/*.md docs/conformance/*.md` が 0
  - 旧パスの検査: `` re=$(echo $OLD | tr ' ' '|'); git grep -nE "changes/($re)(/|\b)" -- docs scripts crates conformance site/src README.md CHANGELOG.md ':!docs/design/changes' `` が何も出さない（M2 の対応表の 1 列目は `changes/` を含まないので当たらない）
  - `` git grep -n '（→ `' -- docs/design ':!docs/design/changes' `` が何も出さない（文字で書いたほかの領域への参照が残っていない）
  - 対応表の検査: `for d in $OLD; do [ "$(grep -c "^| \`$d/\` |" docs/design/README.md)" = 1 ] || echo "missing or duplicated: $d"; done` が何も出さない
  - `git grep -n 'で書く）' -- docs/design ':!docs/design/changes'` が何も出さない
  - `ls docs/design` が `README.md changes clients conformance core credential-formats credential-issuer keys library metadata resource-server site tokens` だけを出す。`ls -A docs/design/changes` が `.gitkeep consolidate-m2-design-docs` だけを出す
  - `cargo fmt --all -- --check` が 0（`crates/` のコメントを変えたため）
  - `cd site && npm ci && npm run build && npm run check:links` が 0

## 7. 未決事項

なし。
