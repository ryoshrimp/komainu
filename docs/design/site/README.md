# site の設計

- 最終更新: 2026-12-21
- 関連仕様: なし（サイトは仕様を実装せず、リポジトリの文書を公開する）。使う道具は [Astro](https://astro.build/)、[marked](https://marked.js.org/)、[BudouX](https://github.com/google/budoux)
- 関連 crate: なし（`crates/` のコードは持たない。コードは `site/` にある）
- 関連する設計書: [ロードマップと領域の一覧](../README.md)、チェックリストの書き方は [docs/security/README.md](../../security/README.md)、`main` が本番ブランチであることは [docs/releasing.md](../../releasing.md)

## 1. 概要

`site/` は https://komainu.id の静的サイトで、Astro で作る。英語のページと、同じパスの日本語ページ（`/ja/`）がある。内容は、トップ、Get started（サーバーを動かす手順とガイド）、対応する仕様の一覧と、仕様ごとの要件のチェックリストのページである。

本文の元はリポジトリの英語の文書（`README.md`、`docs/getting-started.md`、`docs/credential-issuance.md`、`docs/fapi2.md`、`docs/mcp.md`、`docs/security/*.md`）で、サイト専用の本文は書かない（手書きの例外は → [5 設計判断の記録](#サイト専用の本文は書かない)）。サイトは、その文書の節を選び、Markdown を HTML にし、リンクをサイトの中か GitHub に向け直す。文書を直せばサイトも変わる。

利用者は、komainu を試す開発者（英語、日本語）と、文書を保守するメンテナーである。開発者は、サーバーを動かす手順と、どの仕様にどこまで対応しているかを知りたい。メンテナーは、文書だけを直せばサイトに反映される状態を保ちたい。

## 2. 責務と範囲

### やっていること

- 全ページを英語と日本語で出す。UI の文言と手書きの部分は日本語にし、`docs/` と `README.md` から作る本文は英語のまま出す（日本語ページでは英語の本文であることを注記する）
- Get started に、サーバーを動かす手順（手書き）と、文書の節から作るガイドのページを置く
- 対応する仕様の一覧と、仕様ごとに、やさしい説明、関連ガイド、チェックリストの表、関連仕様を載せたページを作る。表は `docs/security/<id>.md` から読む
- 文書の中のリンクを、サイトにページがあるものはサイトの中に、ないものは GitHub のファイルに向け直す
- 文書の形が想定と違うとき（見出しがない、知らない Status、表の列の数が違う）はビルドを止める。サイトの設定が、ないページや仕様を指しているとき（`continuesFrom`、`related`、`guides`）も止める
- ビルド結果の内部リンクと、英日のページの対応を確かめる（`npm run check:links`）。CI の `site` ジョブが `npm run build` に続けて動かす
- 日本語の 404 ページを出し、`ja/404.html` に置く

### やらないこと

- `docs/` や `README.md` の日本語訳と、`docs/ja/` の新設（理由の記録はない。#246）
- ブラウザの言語による自動リダイレクトと、言語の記憶。言語は URL とヘッダーのリンクだけで切り替える（理由の記録はない。#245）
- サイトマップと検索（理由の記録はない。#243、#244）
- 文書の本文をサイトのために変えること（理由の記録はない）。ガイドや仕様ページに合わない書き方は、文書を直さずサイト側のリンクの向け直しで合わせる
- マンガの絵と、コマごとの筋書き。マンガは仕様の解説ページに置く（#162。→ [5 設計判断の記録](#仕様ページのマンガの枠を作って外しマンガは解説ページに置く)）
- 仕様の一覧の絞り込みを複数選べる形にすること（理由の記録はない）
- サイトの変更を `CHANGELOG.md` に書くこと（理由の記録はない）
- `docs/getting-started.md` の `## Issuing Credentials` の節をガイドに載せること。中身は `docs/credential-issuance.md` への案内だけで、その手引きは別のページに載る。この節へのアンカーは Run the server のページに向く
- `docs/getting-started.md` の `## FAPI 2.0 (optional)` の節をガイドに載せること。中身は `docs/fapi2.md` への入口だけで、その手引きは別の 4 ページに載る。この節へのアンカーは Run the server のページに向く
- ガイドや仕様のページの URL を移す、消すときのリダイレクト（#327）
- サイトの型の検査（`tsc`、`astro check`）。理由と今の確かめ方は → [5 UI の文言を TypeScript の辞書にする](#ui-の文言を-typescript-の辞書にする)（#326）
- 手書きの説明（`plain`、`summary`、ホームの文言）が、チェックリストと食い違っていないかを確かめる仕組み（#328）
- Cloudflare のデプロイの設定の記述。配信の設定は `wrangler.jsonc`（`site/dist/` を静的アセットとして配信する）にあり、本番ブランチは `main`（→ [docs/releasing.md](../../releasing.md)）

## 3. 構成

ビルドは `site/` で動かす。リポジトリの根は `site/` の親で、文書と `Cargo.toml`（トップなどに出すワークスペースのバージョン）はそこから読む。出力は `site/dist/` で、Cloudflare Workers が静的アセットとして配信し、見つからないパスには `404.html` を返す。Astro の `i18n` 設定は使わない。

```mermaid
graph LR
  Docs["README.md<br/>docs/*.md<br/>docs/security/*.md"] --> Lib["lib/<br/>guide-sections・checklist・markdown"]
  Specs["data/specs.ts<br/>（一覧、やさしい説明、関連）"] --> Lib
  Dict["i18n/<br/>（UI の文言、docs の見出しの対訳）"] --> Views
  Lib --> Views["views/<br/>（lang を受けて描く）"]
  Pages["pages/・pages/ja/<br/>（URL を決めるだけ）"] --> Views
  Views --> Dist["dist/"]
  Dist --> Check["scripts/check-links.mjs"]
```

- `i18n/` が言語、UI の文言、パスの変換、docs の見出しの対訳を持つ。`lib/` と `data/` は import しない。
- `views/` がページの中身を描く。どれも `lang` を受けて両方の言語を描く。`pages/` と `pages/ja/` は、view を import して `lang` を渡すだけの薄いファイルで、URL を決める。404 だけは view を使わず、文言をページに直接書く。
- `lib/` が文書を読む。ガイドと元文書の節の対応、チェックリスト、Markdown の変換とリンクの向け直しを担う。`data/specs.ts` が仕様の一覧と、手書きの説明を持つ。
- `layouts/Base.astro` が `<html lang>`、ナビ、フッター、`hreflang` を担う。

## 4. 振る舞いの決定

### 4.1 言語と URL

- 英語が根（`/specs/`）、日本語が `/ja/` の下（`/ja/specs/`）。英語の各ページに、同じパスの日本語ページがある。末尾のスラッシュは常に付ける（`trailingSlash: 'always'`）。
- ヘッダーのナビの最後に、相手の言語の同じページへのリンクを出す。文言は相手の言語の名前（`日本語`、`English`）で、`lang` と `hreflang` も相手の言語にする。
- `<head>` には、英語、日本語、`x-default`（英語）の 3 つの `rel="alternate"` を出す。404 だけは出さず、切り替えのリンクは相手の言語のトップに向ける。
- UI の文言は TypeScript の辞書で、日本語は英語と同じ型。「です・ます」で書き、仕様名、crate 名、コマンドは訳さない。外部の URL と `#` だけのリンクは言語の接頭辞を付けない。404 は辞書を使わず、文言をページに直接書く。

### 4.2 ページ

- **トップ**: 手書き。3 つの節で、対応する仕様のページへ案内する。どれも阿吽の 2 面のカードを並べる。`#mcp` は認可サーバーとリソースサーバー、`#credentials` は認可サーバーと Credential Issuer、`#fapi` は認可サーバーとリソースサーバー。
- **Get started**: 最初のページ（Run the server）は、サーバーを動かす手順の手書きで、日本語版は手順を訳す（コードは訳さない）。以降が 4.3 のガイド。左の目次は「クイックスタート」「ガイド」「FAPI 2.0」「Credential の発行」「リファレンス」の 5 つで、リファレンスには仕様の一覧と docs.rs へのリンクも並べる。最初のページの最後の「Where to next」は、Authorization code flow、Protect an MCP server、Issue a Credential、Embed in an axum app の 4 枚で、仕様の一覧のカードは置かない（ヘッダーのナビと目次のリファレンスから行ける）。
- **仕様の一覧**: 仕様をグループ（Core、Tokens、Clients、Discovery and resources、Verifiable credentials）に分けて並べる。各行は番号、題名、1 行の説明と、チェックリストへのリンク。All、Needed for MCP、Needed for credential issuance、Needed for FAPI 2.0 の 4 つの絞り込みは JavaScript があるときだけ出る（なくても一覧は全部読める）。選べるのは 1 つだけで、絞り込みで行がなくなったグループは見出しごと消える。一覧の最後に、JOSE の RFC のカードと、未対応の機能のカード（#35 のロードマップへのリンクつき）を置く。未対応の機能のカードは、ロードマップに残る機能だけを書く。
- **仕様ページ**: 4.4。
- **404**: 英語と日本語の 1 枚ずつ。

言語の切り替え、目次、一覧は JavaScript なしで読める（絞り込みだけが JavaScript）。

### 4.3 ガイド

ガイドは、元文書（`README.md`、`docs/getting-started.md`、`docs/credential-issuance.md`、`docs/fapi2.md`、`docs/mcp.md`）の `## ` 見出しの節を、1 ページに割り当てて作る。ページごとに、元文書、取り込む見出し（順に並べる）、題名（英語、日本語）、目次のグループ（クイックスタート、ガイド、FAPI 2.0、Credential の発行、リファレンス。FAPI 2.0 はガイドと Credential の発行の間）と、続きであることの注記を出すときの前のページ（`continuesFrom`）を `guide-sections.ts` で決める。

- `docs/credential-issuance.md` は、§1〜§8（準備から Credential Offer まで）を Issue a Credential の 1 ページにし、§9 以降は 1 節ずつ別のページにする（分け方の理由の記録はない）。`docs/getting-started.md` の RAR、DPoP、Wallet Attestation の節も、それぞれ 1 ページにする。`docs/fapi2.md` は 4 ページ（1〜4 章の `fapi2`、5〜7 章の `fapi2-mtls`、8〜10 章の `fapi2-message-signing`、11〜13 章の `fapi2-resource-server`）に分け、目次の「FAPI 2.0」のグループに置く。目次のグループは元文書ではなく主題で決め、Wallet Attestation は Credential の発行のグループに置く。暗号化のページ（`encrypted-credentials`）は、元の節が手引きの §10 にあっても slug と題名を保つ（理由の記録はない）。
- 取り込む見出しが 1 つなら、その節の本文だけを出す（見出しそのものは出さず、ページの題名が代わりになる）。2 つ以上なら、各節を見出しつきで順に出す。`docs/mcp.md` は題名より後ろの全部を出す。
- 見出しが元文書にないときはビルドを止める。文書の見出しを書き換えたら、ガイドの対応も直す。
- ページの下に、元文書の「Edit this page on GitHub」へのリンクを出す。`continuesFrom` があるページには、ページの上に前のページからの続きであることを書く。`docs/getting-started.md` のページと Issue a Credential は Run the server の続き、`docs/fapi2.md` の後ろの 3 ページ（mTLS、Message Signing、リソースサーバー）は FAPI 2.0 クライアントを用意するページの続き、`docs/credential-issuance.md` の §9〜§13 のページ（mDL、暗号化、任意の機能、HAIP、組み込み）は Issue a Credential の続き。`continuesFrom` の slug がガイドにないときはビルドを止める。
- 元文書の見出しのアンカーから、それを載せているページを引ける。`docs/getting-started.md` のアンカーのうち、ガイドのページに見つからないものはすべて、アンカーなしの Run the server のページを返す。見出しを探すときはコードブロックの中を除く。同じ名前の見出しに GitHub が付ける `-1` などの連番は扱わない。

### 4.4 仕様の一覧と仕様ページ

仕様の一覧は `data/specs.ts` が持つ。1 つの仕様は、`docs/security/<id>.md`（チェックリスト）に対応する id、英日の説明、関連仕様（`related`）、「In komainu」に出すガイド（`guides`）、Credential の発行に要る仕様かどうか（`vc`。MCP に要るかを示す `mcp` と並ぶ）、FAPI 2.0 に要る仕様かどうか（`fapi`）などを持つ。`mcp`、`vc`、`fapi` は、一覧の行、仕様ページの 1 行の説明の下の行（`.meta`。バッジのあとに、仕様の本文へのリンクと `Checked on` の日付が並ぶ）、関連仕様のカードにバッジ（MCP、VC、FAPI の順）として出す。絞り込みの Needed for credential issuance は `vc` の仕様を、Needed for FAPI 2.0 は `fapi` の仕様を残す。`related` と `guides` の id や slug が実在しないとき、番号と仕様の本文の URL の数が合わないときは、読み込み時にビルドを止める。`continuesFrom` の slug が実在しないときも、`guide-sections.ts` を読み込むときにビルドを止める。

仕様ページは、上から次の順に並べる。

1. 番号、題名、1 行の説明、仕様の本文へのリンク（RFC なら「Read the RFC」、それ以外は「Read the specification」）、チェックリストの `Checked on` の日付
2. In plain words（やさしい説明）。予備知識のない開発者に、何のための仕様かと、komainu ではどうなるかを書く。komainu の振る舞いは、その仕様のチェックリストか、関連するチェックリストに根拠があることだけを書く
3. In komainu（関連ガイドへのリンク。`guides` が空なら節ごと出さない）
4. Requirement by requirement（Status ごとの件数のカードと、表。表の前に `## ` 見出しと前書きがあれば表ごとに出す）
5. 最後の表のあとの節（Using it、Notes など）
6. Works together with（関連仕様のカード）
7. 元のファイルへの「Edit this page on GitHub」

題名、チェックリストの本文、関連仕様の題名は、日本語ページでも英語のまま出す（4.7）。

### 4.5 チェックリストの読み方

サイトは、チェックリストの書き方を決めない（→ [docs/security/README.md](../../security/README.md) の How a checklist is written）。サイトが前提にする形は次のとおりで、合わなければビルドを止める。

- 要件の表は、見出し行が `| Section |` で始まる Markdown の表。ファイルにある表を全部読む。列は Section、Requirement、Status、Notes の 4 つで、行の列の数が違えば止める。`\|` とコードの中の `|` は区切りにしない。
- Status は `Met`、`Met when configured`、`Partially met`、`Gap (#<番号>)`、`Not implemented`、`Not applicable` のどれかと一字一句同じ。`Gap` は Issue 番号を持つ形だけを受け、番号はサイトで Issue へのリンクにする。ほかは止める。
- 最初の表より前の文に `Checked on: <YYYY-MM-DD>` があれば、その日付をページに出す。
- 表の直前の `## ` 見出しを、その表の題名にする。見出しの後ろから表までの文を、その表の前書きにする。表が 1 つで見出しがなければ題名なし。2 つ目以降の表のあいだに `## ` 見出しが 2 つ以上あるか、見出しの前に文があれば止める。
- 件数は全部の表の合計で、Status ごとに数える。最後の表より後ろの文は、そのまま本文として出す。
- 表示する Status の文言は UI の辞書にあり、日本語は「対応済み」「設定により対応」「一部対応」「未対応（#n）」「未実装（任意の要件）」「対象外」。

### 4.6 Markdown の変換とリンクの向け直し

Markdown は marked（GFM）で HTML にする。見出し（`##`〜`####`）には GitHub と同じ作り方の `id` を付け、元文書のアンカーがそのまま使えるようにする。表は横に流せる箱で包む。

文書の中のリンクは、次の順で向け直す。基準は、そのリンクを含む文書のパス。

1. `https:` などスキーム付きは、そのまま。
2. `docs/security/<id>.md` で、`<id>` が仕様の一覧にあるものは、仕様ページ（`/specs/<id>/`）に向ける。アンカーは残す。
3. ガイドの元文書（`docs/getting-started.md`、`docs/credential-issuance.md`、`docs/fapi2.md`、`docs/mcp.md`、`README.md`）へのリンクは、アンカーがあり、取り込んだ節に見出しがあれば、そのガイドのページに向ける。アンカーがなければ、`docs/getting-started.md` は Run the server（`/get-started/`）、`docs/credential-issuance.md` は Issue a Credential（`/get-started/issue-a-credential/`）、`docs/fapi2.md` は Set up a FAPI 2.0 client（`/get-started/fapi2/`）、`docs/mcp.md` は Protect an MCP server（`/get-started/protect-an-mcp-server/`）のページに向ける。同じ文書の中のリンクで、アンカーが取り込んだ節になければ、アンカーだけを残す。
4. それ以外は、`https://github.com/ryoshrimp/komainu/blob/main/<パス>`（アンカーつき）に向ける。ディレクトリへのリンクも同じ形にする。

日本語ページでは、向け先に `/ja` を付ける。`guide-sections.ts` と `specs.ts` は `markdown.ts` を import しない（循環を作らない）。

### 4.7 日本語ページの表示

- 日本語ページで、`docs/`・`README.md` 由来の HTML を出す箱（ガイドの本文、チェックリストの前書き・要件・メモ・表のあとの節、仕様の題名）には `lang="en"` を付ける。ガイドのページと、仕様ページの Requirement by requirement の見出しの下に、「このページの本文は英語です。」の注記を出す。
- 文書の見出し（`##`〜`####` と表の題名）だけは、`i18n/doc-headings.ts` の対訳表で日本語に置き換える。キーは英語の見出しで、`id` は英語の見出しから作るので、アンカーは英語の見出しのまま。文書の見出しを追加したり書き換えたりして対訳表になければ、ビルドを止める。
- 対訳は、番号を残し、仕様名と機能名は英語のまま、名詞止めか「〜する」の形にする。
- 日本語の見出しやカードの題名は、BudouX で文節に分け、文節のあいだにだけ `<wbr>` を入れて、文節の途中で折り返さない。長いカタカナ語や短い括弧書きには、区切りの追加と抑止がある。英語は変えない。

### 4.8 ビルドとリンク検査

- `npm run build` が `dist/` を作る。ビルドは `site/` で動かす。`npm run check:links` はそのあとに動かす。
- `check:links` は、`dist/` の HTML の `href` と `src` のうち `/` か `#` で始まるもの（`//` は除く）を調べる。向け先のファイルがあること、`#` があれば向け先の HTML にその `id` があることを確かめる。加えて、各ページに相手の言語のページがあることを確かめる。問題があれば `<ファイル>: <リンク>` を 1 行ずつ標準エラーに出して終了コード 1、なければ調べたページ数とリンク数を出して 0。Node の標準ライブラリだけで書く。
- 日本語の 404 は、Astro が `ja/404/index.html` に出すので、ビルドの最後に `ja/404.html` に置き直す。
- CI の `site` ジョブが、`docs/` と `Cargo.toml` を読んで作るサイトを、文書だけの変更でも確かめる（`.github/workflows/ci.yml`）。

## 5. 設計判断の記録

### 言語ごとのルーティングを、`pages/ja/` の薄いページと共有の view にする

- 決めたこと: `pages/ja/` に、URL を決めるだけの薄いページを置き、中身は `views/` で共有する。`getStaticPaths` は英語と日本語の両方のページに書く。
- 理由: 依存も設定も増えず、URL がファイルから読める。
- 却下した案: Astro の `i18n` 設定（リダイレクトやフォールバックは要らない）、`[lang]` の動的ルート（英語を根に置けない）。
- 出どころ: PR #74

### UI の文言を TypeScript の辞書にする

- 決めたこと: 英語の辞書の型を日本語の辞書にも課す。
- 理由: 訳し漏れが型エラーになる。
- 却下した案: JSON、i18n ライブラリ。
- 現状: 型を検査していないので、型エラーはビルドにも CI にも出ない（`astro build` は型を見ず、`tsc` も `astro check` も持たない）。検査の道具が新しい依存になるため入れていない。今は、`en.ts` と `ja.ts` の差分を並べ、キーと配列の要素の数が同じことを人が見比べて確かめる。
- 出どころ: PR #74、#253、PR #256

### リンク検査を Node の標準ライブラリだけで書く

- 決めたこと: `scripts/check-links.mjs` を、Node の標準ライブラリだけで書く。
- 理由: 設計の時点で、npm の依存を足さない条件があった。
- 却下した案: linkinator などの npm パッケージ。
- 現状: npm の依存には `budoux` がある（日本語の見出しの節）。
- 出どころ: PR #74

### サイト専用の本文は書かない

- 決めたこと: ガイドと仕様ページの本文は、リポジトリの英語の文書から作る。例外として、UI の文言、トップ、Run the server の手順、`specs.ts` の `summary` と `plain`（In plain words）はサイトに手書きしている。komainu の振る舞いを述べる手書きの文（`plain`、`summary`、ホームの機能のカードなど）は、その仕様のチェックリストか、関連するチェックリストに根拠があることだけを書き、食い違えばチェックリストを正とする。仕様の対応が変わったら、その仕様の `plain` と `summary` を直す（4.4）。日本語ページでも、文書の本文は訳さない。
- 理由: 文書を直せばサイトも変わる状態を保つため。文書の形が変わったときは、黙って欠けずにビルドが失敗するようにしてある（4.3、4.5、4.7）。
- 出どころ: PR #74、#253、PR #256
- #162 がこの方針を変える予定（#162 の Todo が、この節を指す）。

### 日本語の見出しを BudouX で文節ごとに折り返す

- 決めたこと: 日本語の見出し、目次、カードの題名、件数のラベルを、ビルド時に BudouX（npm パッケージ `budoux`）で文節に分け、文節のあいだに `<wbr>` を入れる。
- 理由: 日本語の見出しが「トークンイントロスペクショ / ン」のように語の途中で折れていた。
- 却下した案: CSS の `word-break: auto-phrase`（Chromium だけが対応する）。
- 出どころ: PR #74（コミット `7a9a674`）

### 日本語の 404 を `ja/404.html` に置き直す

- 決めたこと: 日本語の 404 ページを持ち、Astro が出す `ja/404/index.html` を、ビルドの最後に `ja/404.html` へ移す。
- 理由: `/ja/` の下の存在しない URL で英語の 404 が出ていた。Cloudflare は見つからないパスにいちばん近い `404.html` を返す。
- 出どころ: PR #74（コミット `431b39f`）

### 仕様ページのマンガの枠を作って外し、マンガは解説ページに置く

- 決めたこと: 仕様ページに、仕様ごとの 4 コマのマンガの枠を作った後で、外した。マンガは、仕様の解説ページ（`/learn/<id>/`）を新設してそこに置く（#162）。
- 外す前の枠: 4 コマ（壱、弐、参、肆）が、「In plain words」の次に出た。絵は `site/public/manga/` に置けば出て、言語のあいだの代用はしなかった。絵がないコマは破線の枠にした。
- 理由: 仕様ページに、概要、マンガの枠、関連ガイド、要件ごとの対応状況、関連仕様を載せて、盛り込みすぎになっていた。「この仕様は何か」を知りたい人と、「komainu がどこまで対応しているか」を確かめたい人では、読みたいものが違う。枠は 4 列で 1 コマが 230px 前後しかなく、絵の中に台詞を入れられず、コマごとの説明を添える場所もなかった（#162）。
- 出どころ: PR #74（コミット `bc8ad9c` で作り、`ea876da` で外した）、#162

### 続きの注記は、元文書ではなくページごとに決める

- 決めたこと: 「前のページの続き」の注記は、ガイドのページごとの `continuesFrom` で決める。
- 理由: 同じ元文書のページでも、続き元が違う。`docs/credential-issuance.md` の §1〜§8 は Run the server の続きで、§9 以降は Issue a Credential の続きである。元文書ごとに決めると、この 2 つを分けられない。
- 却下した案: 元文書で決める。
- 出どころ: #253、PR #256

### Credential の発行に必要な仕様に `vc` を付ける基準

- 決めたこと: `docs/security/haip.md` と `docs/security/oid4vci.md` の要件の行が参照する仕様と、発行する形式（SD-JWT VC、mdoc）が依存する仕様に `vc` を付ける。基礎の RFC 6749 には付けない。RFC 9728 と RFC 6750 にも付けない。RFC 6750 は `oid4vci.md` の要件の行（§8.2、§8.3.1）が参照しているが、例外として付けない。
- 理由: RFC 6749 は、MCP の絞り込みでも付けていないのと同じ扱いにする。RFC 9728 と RFC 6750 を付けないのは、`komainu-server` の Credential エンドポイントが DPoP を必須にしているためである（これ以上の理由の記録はない）。
- 却下した案: なし
- 出どころ: #253、PR #256

### FAPI 2.0 に必要な仕様に `fapi` を付ける基準

- 決めたこと: FAPI 2.0 の 2 つの準拠表（`docs/security/fapi2-security-profile.md`、`docs/security/fapi2-message-signing.md`）で、認可サーバーかリソースサーバーの MUST を満たすのに使う仕様に `fapi` を付ける（12 件。FAPI 2.0 の 2 仕様、RFC 7636、9207、9126、9101、JARM、9449、9701、7523、8705、8414）。基礎の RFC 6749 と、指針の RFC 9700 には付けない。ドラフトの FAPI 2.0 Http Signatures だけが使う RFC 9421 にも付けない。
- 理由: RFC 6749 は MCP、VC の絞り込みでも付けていないのと同じ扱いにする。RFC 9421 は準拠表の MUST に入らない。
- 却下した案: なし
- 出どころ: #290、PR #330

### FAPI 2.0 の手引きを 4 ページに分ける

- 決めたこと: `docs/fapi2.md` を、1〜4 章、5〜7 章、8〜10 章、11〜13 章の 4 ページに分け、目次の「FAPI 2.0」のグループに置く。
- 理由: 1 ページでは長すぎる。`/get-started/fapi2/` の URL は保てる。
- 却下した案: 1 ページに全部載せる。
- 出どころ: #290、PR #330

### FAPI 2.0 の対応は、トップの節と仕様の一覧の絞り込みの両方で見せる

- 決めたこと: トップに `#fapi` の節を置き、仕様の一覧に `fapi` のバッジと「Needed for FAPI 2.0」の絞り込みを足す。
- 理由: MCP、Credential の発行と同じ見せ方になる。
- 却下した案: どちらか一方だけにする。説明文の更新だけにする。
- 出どころ: #290、PR #330

## 6. 未対応と今後

| 内容 | Issue |
|---|---|
| 仕様の解説ページ（`/learn/<id>/`）を新設し、仕様ページの「In plain words」とマンガをそこへ移す。「サイト専用の本文は書かない」方針（5）を変える | #162 |
| `site/` だけの変更では Rust のジョブを省く | #166 |
| サイトマップを出すかを決める | #243 |
| サイトに検索を設けるかを決める | #244 |
| ブラウザの言語による自動リダイレクトと、言語の記憶を行うかを決める | #245 |
| `docs/` の日本語訳を持つかを決める | #246 |
| サイトの型（`tsc`、`astro check`）を CI で検査するかを決める | #326 |
| ガイドや仕様のページの URL を移す、消すときのリダイレクトを用意するかを決める | #327 |
| 手書きの説明（`plain`、`summary`、ホームの文言）がチェックリストと食い違っていないかを確かめる仕組みを持つかを決める | #328 |
