# 設計書の領域ごとの統合 設計書

- 状態: レビュー済み
- 最終更新: 2026-12-01
- 関連: Issue #111、トラッキング #35

## 1. 概要

`docs/design/` の 36 ディレクトリ（約 19,700 行）は Issue ごとに書き足した文書である。差分だけを書いた文書や、実装が終わってコードが正になった記述（型、ファイル一覧、テスト計画、タスク計画）が多く、状態欄も揃っていない。M1 の区切りで、これらを 7 つの領域の「今の設計」を表す文書にまとめ直す。「なぜそうしたか」と却下した案は残し、コードから読み取れる記述は削る。旧文書はタグ `design-docs-m1` で開けるようにし、`docs/design/README.md` の対応表でたどれるようにする。

## 2. 要件

### 2.1 利用者と目的

| 利用者 | 目的 |
|---|---|
| 開発者（メンテナー） | ある領域の今の設計と、その理由を 1 つの文書で読める |
| 過去の Issue / PR を読む人 | 本文が挙げる `docs/design/<旧ディレクトリ>/...` の内容を、タグか対応表からたどれる |
| チェックリスト（`docs/security/`）を読む人 | 要件の行から、対応する設計の節に飛べる |

### 2.2 スコープ

- やること
  - 旧文書 36 本を、§4.1 の 7 領域の文書と `docs/security/README.md` の節にまとめる
  - 未決事項と「対象外」「将来」「別に直す」などの記述を洗い出し、未対応のものに Issue を対応させる（なければ起票する）
  - `docs/design/README.md` に、領域の索引、運用の方針、ロードマップ表、対応表、タグの名前を書く
  - 旧文書を消し、`docs/security/` のリンク、`scripts/mcp-e2e/run.sh` のコメント、開いている Issue の本文の旧パスを直す
  - リンク検査スクリプトを `scripts/check_md_links.py` に移す
  - 旧文書に残る古い crate 名（`komainu-bearer*`、`komainu-adapter-http` など）を、新しい文書では今の名前で書く（`resource-server-crate` の設計書が #111 に回した作業）
- やらないこと
  - 設計そのものの変更。統合の途中で見つけた設計上の問題は、起票の候補（§4.5）にする
  - 閉じた Issue と PR の本文の書き換え
  - `docs/security/` のチェックリスト本体の再編。リンクの付け替えと、リンクに添えた旧 ID・旧ファイル名の文言の最小限の修正だけを行う
  - `write-design` スキル（別リポジトリのプラグイン）の既定の保存先の変更。今後は保存先に `docs/design/changes/<名前>/` を指定して使う

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 旧文書 36 本が、すべていずれかの新しい節に対応づいている | §6 T11 の「対応表の検査」が何も出さない |
| F-2 | 領域の文書が §4.2 の章立てに従う | 各領域の `README.md` に §4.2 の 6 つの章見出しがこの順である |
| F-3 | 領域の文書に、コードから読み取れる記述が残っていない | §4.3 の「削る」に挙げたものがない。共通の検証の grep と、各タスクのレビューで確かめる |
| F-4 | 旧文書の設計判断が失われていない | 旧文書の「却下した案」「見送った候補」「理由」が、新しい文書の §4 か §5 にある。各タスクのレビューで旧文書と突き合わせて確かめる |
| F-5 | 未対応の事項に Issue がある | 新しい文書の §6 の各項目と、「やらないこと」のうち将来やりうるものに、Issue 番号か起票予定の目印（§4.5）がある。PR を作る時点では `git grep -n '起票予定' -- docs` が何も出さない |
| F-6 | リンク切れがない | T11 の後に `python3 -I scripts/check_md_links.py README.md docs/*.md docs/design/*.md docs/design/*/*.md docs/security/*.md` が終了コード 0（T2〜T10 の途中では旧文書のリンク切れがあるので、全体では流さない） |
| F-7 | 旧パスへの参照が残っていない | §6 T11 の「旧パスの検査」が何も出さない |
| F-8 | 旧文書をタグで開ける | `git show design-docs-m1:docs/design/pkce/README.md` が中身を出し、`git ls-remote --tags origin design-docs-m1` が 1 行を出す |
| F-9 | 開いている Issue の本文が新しい節を指す | §4.6 の表の Issue の本文に、旧パスの代わりに新しい節が書かれ、タグの案内が付いている |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 文書の大きさ | 1 ファイル 800 行以下。超えるならトピックごとのファイルに分ける（§4.2） | `wc -l docs/design/*/*.md` |
| N-2 | 言語 | `docs/design/` は日本語、`docs/security/` は英語（既存の書き方に合わせる） | 目視 |

### 2.5 前提と制約

- Issue #111 の開始条件（M1 のほかの Issue がすべて閉じていること）を満たしている。
- PR はマージコミットで取り込む運用なので、ブランチ上のコミットに打ったタグはマージ後も main からたどれる。PR を作った後は、履歴を書き換えずに merge で追従する。
- 旧文書の文体（「である」調、記号の使い方）を新しい文書でも踏襲する。

## 3. 全体構成

統合後の `docs/design/`:

```
docs/design/
├── README.md            索引、運用の方針、ロードマップ表、対応表、タグ
├── core/                認可サーバーのコア
├── clients/             クライアント登録と認証
├── tokens/              トークンの形式と検証
├── metadata/            認可サーバーのメタデータ
├── keys/                署名鍵と JOSE
├── resource-server/     リソースサーバー向け crate と MCP サーバーの組み立て
├── library/             ライブラリ facade と crate 構成
└── changes/.gitkeep     今後の Issue 単位の設計書の置き場所（統合の直後は空）
```

`docs/security/README.md` には、チェックリストの書き方と点検の手順を足す（§4.7）。

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| リンク検査 | 既存の `check_links.py` を `scripts/check_md_links.py` に移して使う | 依存なしで動き、アンカーまで確かめられる。旧文書と一緒に消えないようにする | 外部のリンクチェッカー（依存が増える） |
| 旧文書の保存 | 注釈付きタグ `design-docs-m1` | 過去の Issue / PR が挙げるパスや節番号を、そのまま開ける | 旧文書を `archive/` に残す（統合の目的に反する） |

### 3.2 主要な流れ

タスクは同じブランチで T1 から T11 まで番号順に 1 つずつ実行し、タスクごとに 1 コミットする（並行には動かさない）。

1. T1 でスクリプトを移し、`docs/design/README.md` の骨組みを作る。
2. T2〜T9 で、領域ごとに新しい文書を書き、対応表に行を足し、起票の候補を `candidates.md` に書く。旧文書はまだ消さない。旧文書どうしのリンクを途中で直す手間を省き、各コミットでリンク切れを出さないためである。
3. T10 で `docs/security/README.md` に書き方と点検の手順を足す。
4. T11 で旧文書をまとめて消し、リンクを付け替える。
5. PR を作るときに §4.8 の手順（起票、目印の置き換え、本計画書の削除、タグ、Issue 本文の書き換え）を行う。

コミットのメッセージは `docs(design): <内容>`（T10 は `docs(security): <内容>`）の形にし、本文に `Refs #111` を付ける。本計画書は、計画のコミット（`docs(design): 設計書の領域ごとの統合の設計書を追加`）に含める。

## 4. コンポーネント間の契約

### 4.1 領域と旧文書の対応

旧ディレクトリ（36 個、以下「旧ディレクトリ一覧」）:

```
assertion authorization-response-iss authorization-server authorization-server-metadata
authorization-server-metadata-members bearer-introspection bearer-jwt bearer-token
browser-based-apps challenge-scope cimd-fetcher-required cimd-localhost-warning
client-id-metadata-document duration-limits dynamic-client-registration framing-and-pkce-reuse
jose jwt-access-token-for-dcr-cimd jwt-access-tokens jwt-bearer-mark-used
jwt-introspection-response library-facade mcp-authorization native-apps pkce
policy-access-token-audiences-validation private-use-redirect-schemes protected-resource-metadata
rename-adapter-reqwest resource-indicators resource-server-crate security-bcp signing-keys
spec-checklists token-introspection token-revocation
```

| 領域（新しいディレクトリ） | 旧文書 | 担当タスク |
|---|---|---|
| `core/` 認可サーバーのコア | `authorization-server`（6 ファイル） | T2 |
| `core/` | `pkce`、`framing-and-pkce-reuse`、`authorization-response-iss`、`security-bcp`（§5.2〜§5.4 の直した不足とその文書・例）、`native-apps`、`private-use-redirect-schemes`、`browser-based-apps`、`duration-limits` | T3 |
| `clients/` クライアント登録と認証 | `dynamic-client-registration`、`client-id-metadata-document`、`cimd-fetcher-required`、`cimd-localhost-warning`、`policy-access-token-audiences-validation` | T4 |
| `clients/` | `assertion`（5 ファイル）、`jwt-bearer-mark-used` | T5 |
| `tokens/` トークンの形式と検証 | `jwt-access-tokens`、`jwt-access-token-for-dcr-cimd`、`resource-indicators`、`token-introspection`、`jwt-introspection-response`、`token-revocation` | T6 |
| `metadata/` 認可サーバーのメタデータ | `authorization-server-metadata`、`authorization-server-metadata-members` | T7 |
| `keys/` 署名鍵と JOSE | `signing-keys`（4 ファイル）、`jose` | T7 |
| `resource-server/` リソースサーバー | `bearer-token`、`bearer-jwt`、`bearer-introspection`、`challenge-scope`、`protected-resource-metadata`、`resource-server-crate`、`mcp-authorization`（§4、§5.3 の MCP サーバーの example と結合確認、§5.4 の手引き `docs/mcp.md`） | T8 |
| `library/` ライブラリ facade | `library-facade`（4 ファイル）、`rename-adapter-reqwest` | T9 |
| `docs/security/README.md` | `mcp-authorization`（§5.1、§5.2 の対応表と Gap の Issue の作り方）、`spec-checklists`（全体）、`security-bcp`（§5.1 のチェックリストの作り方） | T10 |

- 記述の置き場所は主題で決める。担当の旧文書に、ほかの領域が主題の記述がある（例: `library-facade/screens.md` の同意画面の振る舞い）ときは、上の表でその主題を担う領域の文書に書く。その領域の文書がまだなければ作ってよい（§4.2 の章立てで、書いた節以外の章は見出しと「（T<n> で書く）」だけにする）。後のタスクは、その文書に追記する。
- ほかの領域の文書を参照するときは、すでにある節ならリンクにする。まだない節は「（→ `tokens/` の Introspection）」のように文字で書き、T11 でリンクにする。

### 4.2 領域の文書の章立て

各領域のディレクトリには `README.md` を置き、次の章立てで書く。`##` の番号と名前、§2 の 2 つの `###` はこのとおりにする（ほかの `###` 以下は自由）。

```markdown
# <領域名> の設計

- 最終更新: <YYYY-MM-DD>
- 関連仕様: <RFC などへのリンク>
- 関連 crate: `<crate 名>`, ...
- 関連する設計書: <ほかの領域へのリンク>

## 1. 概要

<この領域が何を担うかを 3〜5 行で。>

## 2. 責務と範囲

### やっていること
### やらないこと

<やらないことには理由を添える。将来やりうるものは Issue 番号か起票予定の目印を付ける。>

## 3. 構成

<crate と port / adapter の役割分担、ほかの領域との境界。必要なら Mermaid。>

## 4. 振る舞いの決定

<仕様の選択肢のうちどれを採ったか、外から見える振る舞い（エンドポイント、エラーとステータス、画面）、設定の意味と既定値の考え方、セキュリティ上の判断。>

## 5. 設計判断の記録

<判断ごとに「決めたこと／理由／却下した案／出どころ（Issue・PR 番号）」。>

## 6. 未対応と今後

| 内容 | Issue |
|---|---|
| <未対応の事項> | #<n> または （起票予定: C-<領域>-<n>） |
```

- 1 ファイルが 800 行を超えるときは、4・5 章をトピックごとのファイル（`<トピック>.md`、例: `core/authorization-flow.md`）に分ける。`README.md` には `## 4. 振る舞いの決定` と `## 5. 設計判断の記録` の見出しを残し、中身はトピックごとの要約（1〜3 行）とファイルへのリンクにする。分けたファイルは `# <トピック>` の下に、番号なしの `## 振る舞いの決定` と `## 設計判断の記録` を持つ。6 章は `README.md` にまとめる。
- 状態欄は置かない。領域の文書は常に main の実装の現状を表す。
- 文は現状形で書く（「今回」「本 PR で」「足す」などの差分の言い回しを使わない）。
- crate 名、ディレクトリ名、feature 名は今の `crates/` と `Cargo.toml` の名前で書く（例: `komainu-resource-server`、`komainu-adapter-reqwest`、feature `reqwest`）。
- 旧文書の記述が今の実装と食い違っていれば、今の実装を正として書く。食い違いが設計上の問題なら起票の候補にする。

### 4.3 残すものと削るもの

| 残す | 削る |
|---|---|
| 仕様のどの選択肢を採ったかと、その理由 | Rust のシグネチャ、型定義、フィールド一覧、SQL のスキーマ、TOML の設定例のコードブロック |
| 却下した案と、却下の理由 | ファイル一覧・配置の表、行番号 |
| 外から見える振る舞い（HTTP のステータスとエラーコード、画面、CLI の挙動）のうち、仕様が選択を許していて komainu が選んだもの | テスト計画、受け入れ条件、タスク計画、実装メモ、実装の手順 |
| 設定項目の意味と、既定値を選んだ理由（網羅的な設定一覧は不要。網羅は `config/` と rustdoc が正） | 状態欄、「今回の範囲」のような差分の記述 |
| crate と port の境界と、その理由 | 一般論や仕様の説明の写し |
| セキュリティ上の判断と、想定した攻撃 | 決着済みの未決事項の議論の経過（結論だけを本文に書く） |

本文で型名・関数名・設定キーを挙げるのはかまわない（コードを探す手がかりになる）。Mermaid とディレクトリ構成の図のコードブロックは残してよい。

### 4.4 `docs/design/README.md`

T1 で次の骨組みを作り、T2〜T11 が埋める。

```markdown
# 設計書

## 領域
| 領域 | 内容 |
|---|---|
（T2〜T9 で、作った領域の行とリンクを足す）

## 運用
- 領域の文書は main の実装の現状を表し、状態欄を持たない
- 新しい機能や変更の設計は `docs/design/changes/<名前>/` に、状態欄（草案／レビュー済み／実装済み）つきで書く
- マイルストーンの区切りで、`changes/` の文書を領域の文書に統合して消す。統合の直前のコミットにタグ `design-docs-<マイルストーン>` を打つ

## ロードマップ
（T2 で authorization-server/README.md §8 の表を移す）

## 旧文書との対応
旧文書はタグ `design-docs-m1` で開ける（`git show design-docs-m1:docs/design/<旧パス>`、または GitHub でタグを選ぶ）。
| 旧文書 | 出どころ | 新しい節 | 参照している開いた Issue |
|---|---|---|---|
```

`changes/` はリンクにせず、コードの書式で書く（中身がないときにリンク切れになるため）。

骨組みの括弧書きの仮の文（「（T2〜T9 で…）」「（T2 で…）」）は、その表や節に最初に行を足すタスクが消す（表の見出しと行の間に残ると表が途切れるため）。「領域」の行は、その領域を担当するタスク（§4.1 の表）が足す。ほかのタスクが先に仮の文書を作っても、そのタスクは行を足さない。

対応表の行の形:

- 文書単位の行: `` | `pkce/` | #<Issue>, PR #<n> | [core §4 PKCE](core/README.md#4-振る舞いの決定) | #<n> | ``。1 列目は `` `<旧ディレクトリ名>/` `` の形にし、旧パスへのリンクにはしない（旧文書は消えるため）。旧ディレクトリ 1 つにつき 1 行だけにする。
  - 出どころ: 旧文書の「関連」欄の Issue・PR 番号。PR 番号が欄にないときは、`c=$(git log --diff-filter=A --format=%H -- docs/design/<名前>/README.md | tail -1); git log --merges --ancestry-path --format=%s "$c"..origin/main | tail -1` で取り込んだマージコミット（`Merge pull request #<n> ...`）を探す。見つからなければ「関連」欄だけでよい。
  - 新しい節: 複数の節に分かれた旧文書は、リンクを読点で並べる。
  - 参照している開いた Issue: §4.6 の表で、旧ディレクトリ全体または `README.md` 全体を挙げている Issue（#51、#67、#80、#84、#89、#90、#129、#135 など）。なければ空にする。
- 識別子の行: §4.6 の表で節や ID（Q-9、U-3、F-4、§3.3 など）を挙げているものは、その箇所ごとに 1 行を設ける。1 列目は `` `<旧ディレクトリ名>/<ファイル名>` <ID> `` の形（例: `` `authorization-server/README.md` Q-9 ``）にし、4 列目に挙げている Issue を並べる。#134 は `` `authorization-server/application.md` 発行する値の形式と長さ `` の 1 行にする（ID の行の後に置く）。
- 並べ方: 旧ディレクトリ一覧（§4.1）の順。同じ旧ディレクトリの中では、文書単位の行を先に、識別子の行を後に置く。識別子の行は ID の種類（§、F、Q、U）ごとにまとめ、番号の数値の順に並べる。

### 4.5 起票の候補と目印

- 目印: 本文の該当箇所に `（起票予定: C-<領域>-<n>）` と書く。`<領域>` は §3 のディレクトリ名（`core`、`clients`、`tokens`、`metadata`、`keys`、`resource-server`、`library`）か `security`、`<n>` は領域ごとに 1 からの連番。目印は `docs/design/` と `docs/security/README.md` に置いてよい。
- 候補の一覧: `docs/design/changes/consolidate-design-docs/candidates.md` に次の表で書く。

  | ID | タイトル案 | 本文の要点 | 出どころ（旧文書と節） | ラベル | 記載した新しい節 |
  |---|---|---|---|---|---|

  - タイトル案は既存の Issue の書き方（「〜する」「〜を決める」「〜を確かめるかを決める（RFC n §m SHOULD）」）に合わせる。
  - ラベルは 1 つ。「〜かを決める」型は `question`、それ以外は `enhancement`、`bug`、`documentation` から選ぶ。マイルストーンは付けない（起票後にメンテナーが整理する）。
- 候補にする前に、`gh issue list --state all --search "<キーワード>"` で同じ内容の Issue がないかを確かめる。あればその番号を書き、候補にしない。
- 候補にするもの: 旧文書の未決事項のうち決着していないもの、「対象外」「将来」「別に直す」「後で」などのうち未対応で将来やりうるもの、統合中に見つけた設計上の問題。
- 候補にしないもの: 意図して永続的にやらないこと（「やらないこと」に理由とともに書く）、すでに実装済みのもの（本文に現状として書く）。
- 未決事項の ID の形は文書によって `U-1`、`U1`、`Q-1` などと違う。どの形でも同じに扱う。

### 4.6 開いている Issue が挙げる旧文書の箇所

対応表に必ず載せる箇所。PR を作るときに、これらの Issue の本文を書き換える。

| Issue | 旧文書の箇所 | 担当 | 移し先についての決まり |
|---|---|---|---|
| #2 | `authorization-server/README.md` Q-8 | T2 | |
| #3 | `authorization-server/README.md` Q-10 | T2 | |
| #35 | `authorization-server/README.md` §8（ロードマップ表） | T2 | `docs/design/README.md` の「ロードマップ」 |
| #51 | `assertion/`（全体） | T5 | |
| #67 | `resource-indicators/README.md`（全体） | T6 | |
| #80、#90、#129 | `client-id-metadata-document/README.md`（全体） | T4 | |
| #84 | `authorization-server-metadata-members/README.md`（全体） | T7 | |
| #89 | `assertion/README.md`（全体） | T5 | |
| #91 | `signing-keys/README.md` §2.2、§3.3 | T7 | |
| #92 | `library-facade/README.md` Q-5、Q-6 | T9 | |
| #92 | `token-revocation/README.md` U-1 | T6 | |
| #93 | `authorization-server/README.md` Q-2 | T2 | |
| #94 | `authorization-server/README.md` Q-6 | T2 | |
| #95 | `authorization-server/README.md` Q-7 | T2 | |
| #96 | `authorization-server/README.md` Q-9 | T2 | |
| #97 | `pkce/README.md` U-3 | T3 | |
| #98 | `jose/README.md` U2、U3、U6 | T7 | |
| #134 | `authorization-server/application.md`（発行する値の形式と長さ） | T2 | `core/` §4 に、発行する値（`client_id`、認可コード、opaque のアクセストークン、リフレッシュトークン、クライアントシークレット）の形式と長さを 1〜2 文で書き、そこを指す |
| #135 | `assertion/`（全体） | T5 | |
| #136 | `assertion/README.md` F-4 | T5 | `400 invalid_request` を返す 3 つの場合を、現状の振る舞いとして `clients/` §4 に書く |

`library-facade/README.md` §7 と `token-revocation/README.md` §7（#92）、`jose/README.md` §7（#98）は、上の ID の行で代える。

### 4.7 `docs/security/README.md` に足す節

既存の索引の表の後ろに、英語で次の 2 節を足す。既存の索引の表とチェックリスト本体は変えない。

- `## How a checklist is written`: ファイル名と見出しの決まり、表の列、状態の語（`Met`、`Gap (#n)` など、既存のチェックリストで使っているもの）とその意味、`Notes` の書き方、Gap の Issue の形。出どころは `spec-checklists` §2.3・§4・§5.1、`security-bcp` §5.1、`mcp-authorization` §5.1・§5.2。
- `## Reviewing the checklists`: 機能を足したときと、マイルストーンの区切りでの点検の手順（リンクと名前の確かめ方、`python3 -I scripts/check_md_links.py docs/security/*.md` の実行）。その下に `### Decisions` を置き、旧文書が見送った案と理由（`spec-checklists` §2.2 のやらないこと、§3.1 の見送った候補。例: CI へのリンク検査の組み込み）を短く書く。出どころは `spec-checklists` §2.2・§3.1・§5.4・§5.5。

`spec-checklists` の §5.2（足した 6 本の範囲）、§5.3（確かめることの手がかり）、§5.6（索引とルートの README）は完了した作業の記録で、結果はチェックリストと索引そのものにあるので移さない。

### 4.8 PR を作るときの手順

PR を作る手順（`harness:design-to-pr` スキルの手順 4。既定ブランチへの追従の後、push の前）で、メインのエージェントが次を行う。手順 4 の書き換えはマージの前に行うので、マージまでは Issue の本文が指す新しい節を main で開けない（PR のブランチでは開ける）。

1. `candidates.md` の候補を、もう一度重複を確かめてから `gh issue create --label <ラベル>` で起票する（マイルストーンは付けない）。本文には要点と、記載した新しい節（`docs/design/<領域>/README.md` §n）を書く。
2. `docs/` の目印 `（起票予定: C-...）` を `#<番号>` に置き換え、`docs/design/changes/consolidate-design-docs/` を消す。対応表に `` | `changes/consolidate-design-docs/` | #111 | [運用](README.md#運用) | | `` の行を末尾に足す。`git grep -n '起票予定' -- docs` が何も出さないことを確かめ、`docs(design): 統合で見つけた未対応の事項を Issue に結びつける` としてコミットする。
3. T11 のコミット（件名 `docs(design): 旧文書を消し、リンクを領域の文書に付け替える`）の親に、注釈付きタグ `design-docs-m1`（メッセージ「M1 で統合する前の設計書（#111）」）を打ち、ブランチと一緒に `git push origin design-docs-m1` で push する。`git ls-remote --tags origin design-docs-m1` で確かめる。タグは打ち直さない（PR を作った後は履歴を書き換えないので、親は変わらない。変わる事態になったらユーザーに相談する）。
4. §4.6 の Issue の本文の旧パスを、対応表の新しい節（`docs/design/<領域>/README.md` §n）に書き換え、末尾に「旧文書はタグ `design-docs-m1` で開けます（#111）。」を足す（`gh issue edit <n> --body-file <ファイル>`）。#35 の該当行は「- [ ] 設計書 `docs/design/README.md` の「ロードマップ」の表をこの Issue に合わせて更新する（マイルストーンの終わりごとに行う）」に書き換える。

## 5. コンポーネント詳細

該当なし（各タスクの内容は §6、成果物の形は §4 に書いた）。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2 --> T3 --> T4 --> T5 --> T6 --> T7 --> T8 --> T9 --> T10 --> T11
```

番号順に 1 つずつ実行する（§3.2）。T3 と T2、T5 と T4 は同じ領域の文書に追記するので順序が要る。T10 は T3・T8 が作った対応表の行に追記する。そのほかは内容の上では独立だが、`docs/design/README.md` と `candidates.md` を共有するので並行にはしない。

各領域のタスク（T2〜T9）に共通の手順:

1. 担当の旧文書をすべて読む（分割ファイルも含む）。必要に応じて `crates/` のコードを読む。
2. §4.2 の章立て、§4.3 の線引きで領域の文書を書く（すでにあれば追記する）。
3. 旧文書の未決事項と、「対象外」「範囲外」「将来」「別に直す」「後で」などの記述をすべて確かめ、§4.5 に従って扱う。
4. `docs/design/README.md` の「領域」に行を足し（初出のときだけ）、「旧文書との対応」に担当の旧文書の行と、§4.6 の担当の行を §4.4 の並べ方で足す。
5. 旧文書と `docs/security/` は変更しない（T10・T11 で扱う）。

共通の検証（`<領域>` は担当の領域のディレクトリ名、`<名前>` は担当の旧ディレクトリ名）:

- `python3 -I scripts/check_md_links.py docs/design/README.md docs/design/<領域>/*.md` が 0
- `grep -nE '^## ' docs/design/<領域>/README.md` が §4.2 の 6 章をこの順で出す。`grep -nE '^### (やっていること|やらないこと)$' docs/design/<領域>/README.md` が 2 行を出す
- `wc -l docs/design/<領域>/*.md` がすべて 800 以下
- `grep -nE '^(\`\`\`|~~~)(rust|sql|toml)' docs/design/<領域>/*.md` が何も出さない（JSON の応答例・出力例は外から見える振る舞いなので、§4.3 に従って残してよい）
- `grep -nE 'adapter-http|komainu-bearer|crates/bearer|(^|[^-])jwks-uri' docs/design/<領域>/*.md` が何も出さない（CLI のオプション `--jwks-uri` は今の名前なので一致しない。旧い名前を説明として挙げる場合は除き、その行はレビューで確かめる）
- 担当の旧ディレクトリそれぞれについて ``grep -c "^| \`<名前>/\` |" docs/design/README.md`` が 1

### T1. 準備

- 依存: なし
- 対象: `scripts/check_md_links.py`（`docs/design/spec-checklists/check_links.py` から `git mv`）、`docs/design/README.md`（新規）、`docs/design/changes/.gitkeep`（新規、空）、`docs/design/changes/consolidate-design-docs/candidates.md`（新規）
- 内容: スクリプトを移し、docstring（今は `see README.md §5.5`）と usage の文字列を新しい名前と `docs/security/README.md` への言及に直す（判定の動作は変えない）。`docs/design/README.md` を §4.4 の骨組みで作る。`candidates.md` を §4.5 の表の見出しだけで作る。旧文書の中の `check_links.py` のパスは直さない（T11 で消える）
- 完了条件: 新しいパスでスクリプトが動き、README と candidates.md が骨組みのとおりある
- 検証: `python3 -I scripts/check_md_links.py docs/security/*.md README.md docs/design/README.md` が 0。`python3 -I scripts/check_md_links.py` が終了コード 1 で usage を出す

### T2. コア（authorization-server）

- 依存: T1
- 対象: `docs/design/core/*.md`、`docs/design/README.md`、`candidates.md`
- 内容: `authorization-server` の 6 ファイルから `core/` を作る（コアの土台: ドメインモデル、port / adapter、認可コード・クライアントクレデンシャル・リフレッシュトークン、ログイン・同意・セッション、監査、サーバーと CLI）。§8 のロードマップ表を `docs/design/README.md` の「ロードマップ」に移す。状態の列はそのまま写し、旧文書を指すリンクは外して文字にする（T11 で領域の節へのリンクにする）。旧文書の外（`docs/security/` など）へのリンクは、`docs/design/README.md` から見た相対パスに直す。§4.6 の T2 の行を対応表に足す（#134 の扱いは §4.6 の表のとおり）
- 完了条件: 共通の検証が通る。旧 Q-2、Q-6〜Q-10 が `core/README.md` §6 に Issue 番号つきである
- 検証: 共通の検証

### T3. コア（そのほか）

- 依存: T2
- 対象: `docs/design/core/*.md`、`docs/design/README.md`、`candidates.md`
- 内容: §4.1 の T3 の 8 文書を `core/` に統合する。`security-bcp` は §5.2〜§5.4（機密クライアントの http リダイレクト URI の拒否、POST の後の 303、その文書・例）の判断だけを取り込む。対応表の `security-bcp/` の行は core の節だけで作り、T10 が `docs/security/README.md` の節を足す
- 完了条件: 共通の検証が通る。旧 `pkce` U-3 が #97 として §6 にある
- 検証: 共通の検証

### T4. クライアント登録（DCR と CIMD）

- 依存: T3
- 対象: `docs/design/clients/*.md`、`docs/design/README.md`、`candidates.md`
- 内容: §4.1 の T4 の 5 文書から `clients/` を作る（動的登録と管理、CIMD、登録ポリシー、自己申告のクライアントの画面の警告）
- 完了条件: 共通の検証が通る
- 検証: 共通の検証

### T5. クライアント認証とアサーション

- 依存: T4
- 対象: `docs/design/clients/*.md`、`docs/design/README.md`、`candidates.md`
- 内容: `assertion`（5 ファイル）と `jwt-bearer-mark-used` を `clients/` に統合する（`private_key_jwt`、jwt-bearer グラント、信頼する発行者、リプレイ防止）。#136 の扱いは §4.6 の表のとおり
- 完了条件: 共通の検証が通る
- 検証: 共通の検証

### T6. トークン

- 依存: T5
- 対象: `docs/design/tokens/*.md`、`docs/design/README.md`、`candidates.md`
- 内容: §4.1 の T6 の 6 文書から `tokens/` を作る（opaque と JWT の形式、audience と Resource Indicators、Introspection と JWT 応答、Revocation）
- 完了条件: 共通の検証が通る。旧 `token-revocation` U-1 が #92 として §6 にある
- 検証: 共通の検証

### T7. メタデータと署名鍵

- 依存: T6
- 対象: `docs/design/metadata/*.md`、`docs/design/keys/*.md`、`docs/design/README.md`、`candidates.md`
- 内容: `authorization-server-metadata` と `-members` から `metadata/` を、`signing-keys`（4 ファイル）と `jose` から `keys/` を作る。旧 `jose` §7 の U1〜U6 は、U2・U3・U6 を #98 に結びつけ、U1・U4・U5 は §4.5 に従って扱う
- 完了条件: 共通の検証が 2 つの領域とも通る。旧 `jose` U2・U3・U6 が #98 として、旧 `signing-keys` §3.3 の見送りが #91 として `keys/README.md` §6 にある
- 検証: 共通の検証（`<領域>` を `metadata` と `keys` で 2 回）

### T8. リソースサーバー

- 依存: T7
- 対象: `docs/design/resource-server/*.md`、`docs/design/README.md`、`candidates.md`
- 内容: §4.1 の T8 の文書から `resource-server/` を作る（`komainu-resource-server` の構成と feature、Bearer の取り出しとチャレンジ、JWT とイントロスペクションの検証器、保護リソースメタデータ、MCP サーバーの example、手引き `docs/mcp.md`、`scripts/mcp-e2e` の結合確認）。`mcp-authorization` は §4.1 の表の T8 の節だけを取り込み、対応表の `mcp-authorization/` の行は resource-server の節だけで作る（T10 が `docs/security/README.md` の節を足す）
- 完了条件: 共通の検証が通る
- 検証: 共通の検証

### T9. ライブラリ facade

- 依存: T8
- 対象: `docs/design/library/*.md`、`docs/design/README.md`、`candidates.md`
- 内容: `library-facade`（4 ファイル）と `rename-adapter-reqwest` から `library/` を作る（facade crate `komainu` と builder、feature と crate の構成・命名、画面の差し替え、testkit、公開と `scripts/release.py` の順序の検証）。`facade.md` に残る古いリダイレクト URI（`http://127.0.0.1:9000/cb`）は写さず、今の examples の値を確かめて書く
- 完了条件: 共通の検証が通る。旧 `library-facade` Q-5、Q-6 が #92 として §6 にある
- 検証: 共通の検証

### T10. チェックリストの書き方

- 依存: T9
- 対象: `docs/security/README.md`、`docs/design/README.md`、`candidates.md`
- 内容: §4.7 の 2 節を英語で足す。対応表に `spec-checklists/` の行を作り、T3・T8 が作った `security-bcp/` と `mcp-authorization/` の行の「新しい節」に `docs/security/README.md` の節（`../security/README.md#...`）を足す
- 完了条件: 既存の索引の表とチェックリスト本体が変わっていない
- 検証: `python3 -I scripts/check_md_links.py docs/security/*.md docs/design/README.md` が 0。コミットの前に `git diff --stat HEAD -- docs/security` が `README.md` だけを挙げる。`grep -c '^| `spec-checklists/` |' docs/design/README.md` が 1

### T11. 旧文書の削除とリンクの付け替え

- 依存: T10
- 対象: 旧ディレクトリ 36 個（`git rm -r`）、`docs/security/*.md`、`scripts/mcp-e2e/run.sh`、`docs/design/<領域>/*.md`、`docs/design/README.md`
- 内容:
  - 旧文書を消す。
  - `docs/security/` から旧文書へのリンクを、対応表に従って新しい節へのリンク（アンカーつき）に付け替える。リンクに添えた旧 ID やファイル名の文言（例: `rfc7523.md` の「F-10 of the assertion design」、`rfc9700.md` の「F-1/F-2」、`rfc6749.md` の「described in server.md」）は、新しい節を指す言い方に最小限で直す。付け替えた先の節に、その行が参照している内容が書かれていることを確かめ、なければ領域の文書に 1〜2 文を足す。
  - `scripts/mcp-e2e/run.sh` の 4 行目のコメントを `docs/design/resource-server/README.md` に向ける。
  - 領域の文書と `docs/design/README.md` のロードマップ表で、文字で書いたほかの領域への参照（§4.1、T2）をリンクにし、旧文書へのリンクが残っていれば直す。
  - コミットのメッセージの件名は `docs(design): 旧文書を消し、リンクを領域の文書に付け替える` にする（§4.8 の 3 がこのコミットを探すため）。
- 完了条件: F-1、F-6、F-7 を満たす
- 検証（`OLD` は §4.1 の旧ディレクトリ一覧を空白区切りで並べたもの）:
  - `python3 -I scripts/check_md_links.py README.md docs/*.md docs/design/*.md docs/design/*/*.md docs/security/*.md` が 0
  - 旧パスの検査: `re=$(echo $OLD | tr ' ' '|'); git grep -nE "design/($re)/|\]\((\.\./)+($re)/" -- docs scripts README.md CHANGELOG.md ':!docs/design/README.md' ':!docs/design/changes'` が何も出さない
  - 対応表の検査: `for d in $OLD; do [ "$(grep -c "^| \`$d/\` |" docs/design/README.md)" = 1 ] || echo "missing or duplicated: $d"; done` が何も出さない
  - `git grep -n 'で書く）' -- docs/design ':!docs/design/changes'` が何も出さない（仮に作った文書の章が埋まっている）
  - `ls docs/design` が `README.md changes clients core keys library metadata resource-server tokens` だけを出す

## 7. 未決事項

なし。
