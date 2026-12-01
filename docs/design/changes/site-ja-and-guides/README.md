# サイトの日本語ページと残りのガイド 設計書

- 状態: 実装済み
- 最終更新: 2026-12-01
- 追記（2026-12-01）: 仕様ページのマンガの枠（F-11、§4.7、`site/src/lib/manga.ts`、`site/MANGA.md`）は実装のあとで外した。マンガは仕様の解説ページを別に作ってそちらに置く（#162）。以下の記述は実装した時点のまま残す。
- 関連: PR #74（サイトを Astro で作り直す）、デザイン「M1 版」（Top / Get started / Specs / Spec detail の 4 枚）

## 1. 概要

`site/`（Astro、komainu.id）に、PR #74 で残した作業を足す。日本語ページ（`/ja/`）、元文書がなかったガイド 5 本、0.1.0-alpha.4 で増えたチェックリストのページ、仕様ページの「やさしい説明」「マンガの枠」「関連する仕様」を作る。本文の元は今までどおりリポジトリの英語の文書（`docs/`、`README.md`）で、サイト専用の本文は書かない。

## 2. 要件

### 2.1 利用者と目的

- komainu を試す開発者（英語・日本語）。サーバーを動かす手順と、どの仕様にどこまで対応しているかを知る。
- メンテナー。文書を直せばサイトも変わる状態を保つ。マンガの絵は、あとからファイルを置くだけで出したい。

### 2.2 スコープ

- やること
  - 全ページの日本語版を `/ja/` の下に作る。UI の文言と手書きの部分は日本語、`docs/` と `README.md` から作る本文は英語のまま出す。
  - ガイド 5 本を足す: Embed in an axum app、Protect an MCP server、Dynamic client registration、Configuration、Command line。
  - `docs/security/` のチェックリスト全部（RFC 17 本、Client ID Metadata Document、MCP authorization）を仕様ページにする。
  - 仕様ページに「In plain words」（全仕様、英日）、「マンガの枠」、「In komainu」（関連ガイドへのリンク）、「Works together with」（関連仕様）を足す。
  - `komainu-bearer` という古い crate 名を `komainu-resource-server` に直す。
  - ビルド後に内部リンクを確かめるスクリプトを足す。
- やらないこと
  - `docs/` や `README.md` の翻訳、`docs/ja/` の新設。
  - マンガの絵と、コマごとの筋書き。
  - ブラウザーの言語による自動リダイレクト、言語の記憶。
  - `README.md` や `docs/` の本文の変更（リンクの向け直しはサイト側でする）。
  - Cloudflare の本番ビルドの設定、サイトマップ、検索。

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 英語の各ページに、同じパスの日本語ページがある | `dist/` の `404.html` 以外の `X/index.html` すべてについて、`ja/X/index.html` がある。逆も同じ |
| F-2 | 日本語ページは `<html lang="ja">`、UI の文言が日本語 | `dist/ja/index.html` に `lang="ja"` があり、ナビに「はじめる」「対応仕様」が出る |
| F-3 | ヘッダーから相手の言語の同じページへ移れる | `/specs/rfc9728/` のヘッダーに `/ja/specs/rfc9728/` へのリンク（文言「日本語」、`lang="ja"`）、`/ja/specs/rfc9728/` に `/specs/rfc9728/` へのリンク（文言「English」、`lang="en"`）がある |
| F-4 | `404` 以外の各ページに `hreflang` の alternate がある | `<head>` に `rel="alternate"` が `en`、`ja`、`x-default`（英語）の 3 つある |
| F-5 | 日本語ページの英語の本文には注記と `lang="en"` が付く | `/ja/get-started/authorization-code/` の本文の箱が `lang="en"` で、その前に「本文は英語です」の注記がある |
| F-6 | ガイド 5 本が §4.3 の URL で開ける | `dist/get-started/<slug>/index.html` が 5 本ともあり、目次に §4.3 の順で出る |
| F-7 | 文書の中のリンクが、サイトにページがあるものはサイトの中に向く | (1) `docs/mcp.md` の `security/mcp-authorization.md` が `/specs/mcp-authorization/` に、(2) `README.md` の Dynamic client registration の節の `docs/security/rfc7591.md` が `/specs/rfc7591/` に、(3) `docs/mcp.md` の `../README.md#client-id-metadata-documents` が `/get-started/dynamic-client-registration/#client-id-metadata-documents` に、(4) `docs/security/mcp-authorization.md` の「Using it」の `../mcp.md` が `/get-started/protect-an-mcp-server/` になる。日本語ページでは `/ja` が付く |
| F-8 | 仕様の一覧の全項目に仕様ページがある | `dist/specs/<id>/index.html` が §4.4 の 19 個ぶんある |
| F-9 | 表が複数あるチェックリストは、表ごとに見出しを付けて全部出す | `/specs/mcp-authorization/` に「Authorization server」「Resource server」「MCP client」の 3 つの表が出て、件数は 3 つの合計 |
| F-10 | 全仕様に「In plain words」が英日で 2 段落ずつある | 英語ページは英語、日本語ページは日本語の 2 段落が出る。チェックリストの前書きの流用はなくなる |
| F-11 | 仕様ページにマンガの枠 4 コマが出る。絵があれば絵が出る | 絵がない仕様では破線の枠 4 つ（壱〜肆）と注記（英語ページ「The manga is not drawn yet.」、日本語ページ「マンガは準備中です。」）。`site/public/manga/en/rfc9728/1.svg` を置いてビルドすると、英語ページの 1 コマめだけが `<img>` になる |
| F-12 | 仕様ページに「In komainu」と「Works together with」が出る | `/specs/rfc9728/` に `protect-an-mcp-server` へのリンクと、`rfc6750`、`rfc8707`、`rfc8414`、`mcp-authorization` のカードが出る。`guides` が空の仕様では「In komainu」の節ごと出ない |
| F-13 | サイトに `komainu-bearer` が出ない | `grep -r komainu-bearer site/src` が何も返さない |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | リンク切れ | `dist/` の HTML の内部リンク（`/` で始まる `href`、`src`）とそのアンカーが全部ある | `npm run check:links` が 0 で終わる |
| N-2 | 文書とのずれ | ガイドの見出しや Status の値が変わったら、黙って欠けずにビルドが失敗する | 見出し名を一時的に変えて `npm run build` が失敗するのを見る |
| N-3 | 依存 | npm の依存を足さない | `site/package.json` の `dependencies` が変わらない |
| N-4 | JavaScript なしで読める | 言語の切り替え、目次、マンガの枠はリンクと HTML だけで動く | ビルドした HTML を見る |

### 2.5 前提と制約

- Astro ^7.4.13、marked ^18.3.0、TypeScript。`astro.config.mjs` は `site: 'https://komainu.id'`、`trailingSlash: 'always'`。Astro の `i18n` 設定は使わず、ページのファイルで分ける。
- ビルドは `site/` で動かす（`src/lib/repo.ts` の `repoRoot` は `process.cwd()` の親）。
- 既存の書き方に合わせる: コメントは日本語、文書の形が想定と違えば `throw new Error` でビルドを止める。
- 見た目は `src/styles/global.css` の変数とクラス（`card`、`stack`、`eyebrow`、`sub-title`、`small`、`muted`、`badge-mcp`、`table-scroll`）を使う。色は足さない。
- 英語の文言は今のページとデザインの文言を保つ。日本語の文言は「です・ます」で、仕様名・crate 名・コマンドは訳さない。

## 3. 全体構成

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| i18n | 言語、UI の文言、パスの変換 | `site/src/i18n/` | §4.1 |
| views | ページの中身。`lang` を受けて両方の言語を描く | `site/src/views/` | §4.2 |
| pages | URL を決めるだけの薄いファイル | `site/src/pages/`、`site/src/pages/ja/` | §4.2 |
| guides | ガイドのページと、その元文書の節の対応 | `site/src/lib/guide-sections.ts` | §4.3 |
| specs | 仕様の一覧、やさしい説明、関連 | `site/src/data/specs.ts` | §4.4 |
| checklist | チェックリストの Markdown を読む | `site/src/lib/checklist.ts` | §4.5 |
| markdown | Markdown を HTML にし、リンクを向け直す | `site/src/lib/markdown.ts` | §4.6 |
| manga | マンガの絵があるかを調べる | `site/src/lib/manga.ts`、`site/public/manga/` | §4.7 |
| check-links | ビルド結果の内部リンクを確かめる | `site/scripts/check-links.mjs` | §4.8 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| 言語ごとのルーティング | `pages/ja/` に薄いページを置き、中身は `views/` で共有 | 依存も設定も増えず、URL がファイルから読める | Astro の `i18n` 設定（リダイレクトやフォールバックは要らない）、`[lang]` の動的ルート（英語を根に置けない） |
| 文言 | TypeScript の辞書。`ja` は `en` と同じ型 | 訳し漏れが型エラーになる | JSON、i18n ライブラリ |
| リンクの確認 | Node の標準ライブラリだけのスクリプト | N-3 | linkinator などの npm パッケージ |

### 3.2 主要な流れ

1. `pages/ja/specs/[id].astro` が `getStaticPaths` で仕様を列挙し、`<SpecDetail lang="ja" spec={spec} />` を描く。
2. `views/SpecDetail.astro` が `ui(lang)` で文言、`loadChecklist(id, lang)` で表、`mangaPanels(id, lang)` で絵の有無を取る。
3. `Base.astro` が `lang` と今のパスから、相手の言語のリンクと `hreflang` を作る。

## 4. コンポーネント間の契約

### 4.1 i18n（`site/src/i18n/index.ts`、`en.ts`、`ja.ts`）

```ts
export type Lang = 'en' | 'ja';
export const langs: readonly Lang[] = ['en', 'ja'];
export const otherLang = (lang: Lang): Lang => (lang === 'en' ? 'ja' : 'en');

/** サイト内のパス（言語の接頭辞なし、'/' で始まる）をその言語のパスにする。'#' や '?' はそのまま残す。 */
export function localePath(lang: Lang, path: string): string; // ('ja', '/specs/') → '/ja/specs/'、('en', '/specs/') → '/specs/'

/** Astro.url.pathname から言語の接頭辞を外す。 */
export function stripLang(pathname: string): string; // '/ja/specs/' → '/specs/'、'/ja/' → '/'、'/specs/' → '/specs/'

/** 両方の言語で書く文。 */
export type Localized<T = string> = Record<Lang, T>;

export function ui(lang: Lang): Ui; // en.ts と ja.ts の辞書を返す
```

- `Ui` は `en.ts` の辞書の型（`export const en = {...}; export type Ui = typeof en;`）。`ja.ts` は `export const ja: Ui = {...}`。辞書はページごとの入れ子にする（`nav`、`footer`、`home`、`guide`、`specs`、`spec`、`status`）。`404` は英語だけなので辞書に入れない。文の中に値を入れるものは関数にする（例: `checkedOn: (date: string) => string`）。
- 外部の URL、`#` だけのリンクには `localePath` を使わない。
- `StatusKind` の型は `site/src/i18n/index.ts` に移し（`checklist.ts` はそこから import して再 export する）、i18n は `lib/` と `data/` を import しない。
- `ui(lang).status` は `Record<StatusKind, string>` で、件数のカードと表の Status の列に使う。日本語は次のとおり。

| kind | en | ja |
|---|---|---|
| `met` | Met | 対応済み |
| `configured` | Met when configured | 設定すれば対応 |
| `partial` | Partially met | 一部対応 |
| `gap` | Gap, tracked in an issue | 未対応（Issue あり） |
| `not-implemented` | Not implemented (optional) | 未実装（任意の要件） |
| `not-applicable` | Not applicable | 対象外 |

主な日本語の文言（ほかは同じ調子で訳す）:

| 場所 | en | ja |
|---|---|---|
| ナビ | Get started / Specs / Changelog / GitHub | はじめる / 対応仕様 / 変更履歴 / GitHub |
| トップの見出し | Two guardians. One gate. | 阿吽で守る、認可の門。 |
| トップの節 | Both sides of the gate / Secure by default / Stand it alone, or embed it | 門の両側を守る / 守りの作法 / ふたつの置き方 |
| フッター | komainu is in early development… | komainu はまだ造営のさなかです。仕様は今後変わることがあります。 |
| ガイドの目次 | FIRST STEPS / GUIDES / REFERENCE | はじめの一歩 / ガイド / リファレンス |
| 英語の本文の注記 | （出さない） | このページの本文は英語です。 |
| 仕様ページ | In plain words / The story in four panels / In komainu / Requirement by requirement / Works together with | やさしく言うと / 4 コマで読む / komainu では / 要件ごとの対応 / いっしょに使う仕様 |
| マンガの注記 | The manga is not drawn yet. | マンガは準備中です。 |
| 表の見出し | SECTION / REQUIREMENT / STATUS / NOTES | 節 / 要件 / 状態 / メモ |

### 4.2 views と pages

`site/src/views/` に次を置く。どれも `lang: Lang` を props に取る。

| view | props | 英語の URL | 元のファイル |
|---|---|---|---|
| `Home.astro` | `lang` | `/` | `pages/index.astro` |
| `GuideStart.astro` | `lang` | `/get-started/` | `pages/get-started/index.astro` |
| `GuidePage.astro` | `lang`, `page: GuidePage` | `/get-started/<slug>/` | `pages/get-started/[slug].astro` |
| `SpecList.astro` | `lang` | `/specs/` | `pages/specs/index.astro` |
| `SpecDetail.astro` | `lang`, `spec: Spec` | `/specs/<id>/` | `pages/specs/[id].astro` |

- `pages/<path>.astro` と `pages/ja/<path>.astro` は view を import して `lang` を渡すだけにする（`getStaticPaths` は両方に書く）。
- `pages/404.astro` は英語の 1 枚だけのまま。本文に日本語のトップ（`/ja/`）へのリンクを 1 行足す。
- `layouts/Base.astro` の props: `lang: Lang`（必須）、`title`、`description`、`current?`、`plainHeader?`、`notFound?: boolean`（`404.astro` だけが `true` を渡す）。
  - `<html lang={lang}>`。
  - ロゴ、ナビ、フッターのサイト内リンクは `localePath(lang, ...)`。Changelog と GitHub は今のリンク先のまま。
  - ナビの最後に相手の言語へのリンク: `href={localePath(otherLang(lang), stripLang(Astro.url.pathname))}`、文言は相手の言語の名前（`日本語` / `English`）、`lang` と `hreflang` は相手の言語。`notFound` のときは相手の言語のトップに向ける。
  - `<head>` に `<link rel="alternate" hreflang="en|ja|x-default" href={絶対 URL}>` を 3 つ。絶対 URL は `new URL(path, Astro.site)`。`x-default` は英語。`notFound` のときは出さない。
- `components/GuideNav.astro` も `lang` を取る。`components/Code.astro` は変えない。
- 日本語ページで `docs/`・`README.md` 由来の HTML を出す箱（ガイドの本文、チェックリストの表の題名・前書き・節・要件・メモの各セル、表のあとの節）には `lang="en"` を付ける。ガイドのページでは箱の前に注記（§4.1）を出す。仕様ページでは「要件ごとの対応」の見出しの下に同じ注記を出す。
- `GuideStart.astro`（Run the server）の手書きの手順は日本語に訳す。コードは訳さない。
- `komainu-bearer` を `komainu-resource-server` に直すのは、`Home.astro` も `GuideStart.astro` も T1 でする。`GuideStart.astro` の「次に読む」カードのリンク先の変更（§4.3）は T3 でする。

### 4.3 guides（`site/src/lib/guide-sections.ts`）

```ts
export type GuideGroup = 'first' | 'guides' | 'reference';

export interface GuidePage {
  slug: string;
  title: Localized;
  group: GuideGroup;
  /** リポジトリの根からのパス。 */
  source: string;
  /** 取り込む `## ` 見出し（順に並べる）。'*' は題名（`# `）のあとの全部。 */
  headings: string[] | '*';
}

export const guidePages: GuidePage[];

/** ページの本文の Markdown。見出しが元文書にないときは throw する。 */
export function guideMarkdown(page: GuidePage): string;

/** 元文書の見出しのアンカーから、それを載せているページのパス（言語の接頭辞なし）を返す。なければ undefined。 */
export function guideHref(source: string, anchor: string): string | undefined;

export function slugify(text: string): string; // 今のまま
```

`guidePages` の中身と順（目次はこの順、グループごと）:

| slug | title（en / ja） | group | source | headings |
|---|---|---|---|---|
| `authorization-code` | Authorization code flow / 認可コードフロー | first | `docs/getting-started.md` | `6. Authorization code` |
| `embed-in-axum` | Embed in an axum app / axum アプリに組み込む | first | `README.md` | `Embedding as a library` |
| `protect-an-mcp-server` | Protect an MCP server / MCP サーバーを守る | guides | `docs/mcp.md` | `*` |
| `signing-keys` | Signing keys / 署名鍵 | guides | `docs/getting-started.md` | `7. Enable signing keys (optional)` |
| `jwt-access-tokens` | JWT access tokens / JWT アクセストークン | guides | `docs/getting-started.md` | `JWT access tokens` |
| `token-introspection` | Token introspection / トークンのイントロスペクション | guides | `docs/getting-started.md` | `Token introspection` |
| `dynamic-client-registration` | Dynamic client registration / 動的クライアント登録 | guides | `README.md` | `Dynamic client registration`, `Client ID metadata documents` |
| `native-apps` | Native apps / ネイティブアプリ | guides | `docs/getting-started.md` | `Native apps` |
| `browser-based-apps` | Browser-based apps / ブラウザベースのアプリ | guides | `docs/getting-started.md` | `Browser-based apps (SPA)` |
| `operations` | Operations / 運用 | guides | `docs/getting-started.md` | `Operations notes` |
| `configuration` | Configuration / 設定 | reference | `README.md` | `Configuration` |
| `command-line` | Command line / コマンドライン | reference | `README.md` | `Command line` |

- 既存の 7 本の英語の題名は今のものを保つ（上の表と違っていれば今のものが正）。
- `headings` が 1 つのページは、その節の本文だけを出す（見出しそのものは出さない。ページの題名が代わり）。2 つ以上のページは、各節を `## 見出し` つきで順に出す。`'*'` は元文書の `## ` 見出しをそのまま残す。
- `guideHref(source, anchor)`: `source` を元にするページのうち、取り込む範囲に `slugify` した見出し（`##`〜`####`）が `anchor` と一致するものを探す。取り込んだ `## ` 見出しそのもの（`headings` が 1 つのページ）ならページの先頭（`/get-started/<slug>/`）、それ以外は `/get-started/<slug>/#<anchor>`。`docs/getting-started.md` の、ページにしていない節（`Requirements`、`1.`〜`5.`）とその下の見出しは、今と同じくアンカーなしの `/get-started/`（Run the server のページ）を返す。ほかの `source` で見つからなければ `undefined`。見出しを探すときはコードブロック（``` で囲まれた行）の中を除く。同じ名前の見出しに GitHub が付ける `-1` などの連番は扱わない。今の `guideHref(anchor)` の呼び出しは新しい形に直す。
- 目次（`GuideNav.astro`）: はじめの一歩 = Run the server（`/get-started/`）+ `first`、ガイド = `guides`、リファレンス = `reference` + 「Supported specs」（`/specs/`）+「Rust API (docs.rs)」（`https://docs.rs/komainu`）。
- `GuidePage.astro` の「Edit this page on GitHub」は `${repoUrl}/blob/main/${page.source}` に、`headings` が配列ならその最初の見出しのアンカーを付ける。「This guide continues from Run the server」の一文は `source` が `docs/getting-started.md` のページだけに出す。
- `GuideStart.astro` の「次に読む」カード: 「Protect an MCP server」は `/get-started/protect-an-mcp-server/`、「Embed in an axum app」は `/get-started/embed-in-axum/` に向け、説明の `komainu-bearer` は `komainu-resource-server` にする。

### 4.4 specs（`site/src/data/specs.ts`）

```ts
export interface Spec {
  /** URL とチェックリストのファイル名（docs/security/<id>.md）。 */
  id: string;
  /** 一覧と題字に出す番号。RFC は 'RFC 9728'、それ以外は短い名前（'CIMD draft-03'、'MCP 2026-07-28'）。 */
  numbers: string[];
  /** numbers と同じ順の、仕様の本文の URL。 */
  urls: string[];
  title: Localized;
  summary: Localized;
  /** やさしい説明。各言語 2 段落。 */
  plain: Localized<[string, string]>;
  mcp?: boolean;
  /** いっしょに使う仕様の id（1〜4 個）。 */
  related: string[];
  /** 「In komainu」に出すガイドの slug（0〜3 個）。'' は Run the server。 */
  guides: string[];
}

export interface SpecGroup { title: Localized; specs: Spec[]; }
export const specGroups: SpecGroup[];
export const allSpecs: Spec[];
export function specById(id: string): Spec; // なければ throw
export const specHref = (id: string): string => `/specs/${id}/`; // 言語の接頭辞なし
```

- `checklist?: boolean` は消す（全部にチェックリストがある）。一覧の「Has a checklist」の絞り込みと `data-checklist` も消し、絞り込みは All / Needed for MCP の 2 つにする。各行の「Checklist →」は全行に出す。
- 仕様は 19 個。グループは Core（`rfc6749`、`rfc7636`、`rfc9207`、`rfc9700`）、Tokens（`rfc6750`、`rfc7009`、`rfc7662`、`rfc9068`、`rfc9701`）、Clients（`rfc7523`、`rfc7591`、`rfc7592`、`rfc8252`、`rfc10017`、`client-id-metadata-document`）、Discovery and resources（`rfc8414`、`rfc8707`、`rfc9728`、`mcp-authorization`）。日本語のグループ名は 基本 / トークン / クライアント / ディスカバリーとリソース。
- `urls`: RFC は `https://www.rfc-editor.org/rfc/rfc<番号>`。`client-id-metadata-document` は `https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03`、`mcp-authorization` は `https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization`。仕様ページの「Read the RFC」は、RFC なら今の文言、それ以外は「Read the specification」（日本語は「RFC を読む」「仕様を読む」）にして `urls[0]` に向ける。`SpecList.astro` の一覧は `urls` を使う。`rfcUrl` は「Underneath: komainu-jose」のカードのためだけに残す。
- `rfc7523` は `numbers: ['RFC 7523', 'RFC 7521']`（`urls` も同じ順）にして、題字と「Read the RFC」が RFC 7523 になるようにする。
- 全部にチェックリストがあるので、`SpecList.astro` の英語のリード文は「Each line is one specification, with a sentence on what it is for. Each has a checklist that goes through the spec requirement by requirement.」、`description` は「The OAuth 2.0 specifications komainu implements, each with a one-line explanation and a requirement-by-requirement checklist.」に直す。
- `mcp: true` は、今 `true` のものに加えて `client-id-metadata-document` と `mcp-authorization`。
- `title` の日本語は仕様の英語名のままでよい（`summary` と `plain` を訳す）。
- `plain` は、予備知識のない開発者に向けて「何のための仕様か」「komainu ではどうなるか」を 1 段落ずつ書く。komainu の振る舞いは、その仕様のチェックリスト（`docs/security/<id>.md`）に書いてあることだけを書く。`rfc9728` の英語は今の 2 段落を保つ。
- `related` と `guides` の id・slug が実在しないときは、モジュールの読み込み時に throw する。`rfc9728` は `related: ['rfc6750', 'rfc8707', 'rfc8414', 'mcp-authorization']`、`guides: ['protect-an-mcp-server']`。ほかは実装者がチェックリストの `See also` と本文を見て決める。

### 4.5 checklist（`site/src/lib/checklist.ts`）

```ts
export interface ChecklistTable {
  /** 表の直前の `## ` 見出し。表が 1 つだけで見出しがないときは undefined。 */
  title?: string;
  /** 見出しと表のあいだの文（HTML）。なければ ''。 */
  leadHtml: string;
  rows: Requirement[];
}

export interface Checklist {
  source: string;
  checkedOn?: string;
  tables: ChecklistTable[];
  /** 全部の表を合わせた件数。 */
  counts: Array<{ kind: StatusKind; count: number }>;
  /** 最後の表のあとの節。 */
  bodyHtml: string;
}

export interface Requirement {
  section: string;
  requirementHtml: string;
  notesHtml: string;
  kind: StatusKind;
  /** Gap の Issue 番号。 */
  issue?: number;
}

export function loadChecklist(id: string, lang: Lang): Checklist;
```

- `| Section |` で始まる表を全部読む。最初の表より前は今までどおり（`Checked on` を拾う）。`introHtml` は使わなくなるので消す。
- 2 つめ以降の表について、前の表の終わりからその表までの文を見る。`## ` 見出しがあれば `title`、その見出しより後ろの文を `leadHtml` にする（見出しより前に文があれば throw する。見出しがなければ `title` は `undefined` で、あいだの文の全部が `leadHtml`）。最初の表は、直前（最初の表より前の部分の最後）に `## ` 見出しがあればそれを `title` にし、その見出しより後ろの文を `leadHtml` にする。
- `statusLabels` は消し、表示は `ui(lang).status[kind]` から作る。`Requirement` は表示用の `statusHtml` も持ち、`checklist.ts` が組み立てる。Status の列は `<印> <文言>` で、`issue` があれば Issue へのリンクを続ける（英語は `Gap, tracked in an issue (#n)`、日本語は `未対応（#n）`）。
- `lang` は `renderInline`・`renderMarkdown` に渡してリンクの向け先に使う（§4.6）。
- 列が 4 つでない行、知らない Status は今までどおり throw する。
- `SpecDetail.astro` は、件数のカードのあと、表ごとに `title`（あれば `<h3 id={slugify(title)}>`。GitHub と同じアンカーを保つ）、`leadHtml`、表を出す。

### 4.6 markdown（`site/src/lib/markdown.ts`）

```ts
export function rewriteLink(href: string, source: string, lang: Lang): string;
export function renderMarkdown(markdown: string, source: string, lang: Lang): string;
export function renderInline(markdown: string, source: string, lang: Lang): string;
```

`rewriteLink` の規則（上から順）:

1. スキーム付き（`https:` など）はそのまま。
2. `source` を基準にリポジトリの根からのパス `target` を求める。ファイルの部分が空（`#anchor` だけ）なら `target = source`。
3. `target` が `docs/security/<id>.md` で `<id>` が `allSpecs` にあれば `localePath(lang, '/specs/<id>/')` + アンカー。
4. `target` が `guidePages` の `source` のどれか（`docs/getting-started.md`、`docs/mcp.md`、`README.md`）のとき:
   - アンカーがあり `guideHref(target, anchor)` が見つかれば、それに `localePath` を掛けたもの。
   - アンカーがなければ、`docs/getting-started.md` は `/get-started/`、`docs/mcp.md` は `/get-started/protect-an-mcp-server/`（`localePath` を掛ける）。`README.md` は 5 へ。
   - アンカーがあるが見つからず、`target === source`（同じページの中のリンク）なら `#anchor` のまま。
   - それ以外（アンカーがあるが見つからず、別の文書からのリンク）は 5 へ。
5. それ以外は `${repoUrl}/blob/main/${target}` + アンカー（ディレクトリへのリンクも同じ形でよい）。

`specs.ts` と `guide-sections.ts` を `markdown.ts` から import する。循環 import を作らない（`guide-sections.ts` と `specs.ts` は `markdown.ts` を import しない）。

### 4.7 manga（`site/src/lib/manga.ts`）

```ts
/** 4 コマぶん。絵があるコマはサイト内のパス（'/manga/en/rfc9728/1.svg'）、ないコマは undefined。 */
export function mangaPanels(id: string, lang: Lang): [string?, string?, string?, string?];
```

- 絵の置き場: `site/public/manga/<lang>/<id>/<n>.<ext>`。`<n>` は 1〜4、`<ext>` は `svg`、`webp`、`png` の順に探して最初にあったもの。言語のあいだの代用はしない（日本語の絵がなければ日本語ページは枠のまま）。
- `site/MANGA.md`（`public/` の外。サイトには出さない）に、置き場とファイル名、大きさの目安（絵は横 4 : 縦 3、240px は絵がない枠の最小の高さ）を日本語で書く。
- `SpecDetail.astro` の節「The story in four panels」は「In plain words」の次に置く。`<ol>` に 4 つの `<li>`。絵がないコマは破線の枠（`border: 2px dashed var(--line-strong)`、`min-height: 240px`）の左上に壱・弐・参・肆（`lang="ja"`、`font-family: var(--serif)`）。絵があるコマは `<img src alt loading="lazy">` で、`alt` は `ui(lang).spec.mangaAlt(n, spec.numbers[0])`（例: `Panel 1 of the RFC 9728 story`、`RFC 9728 の 4 コマ、1 コマめ`）。4 コマとも絵がないときだけ注記「The manga is not drawn yet.」を出す。
- 並びは幅 720px 以上で 4 列、未満で 2 列。

### 4.8 check-links（`site/scripts/check-links.mjs`）

- `site/package.json` の `scripts` に `"check:links": "node scripts/check-links.mjs"` を足す。`site/` で、`npm run build` のあとに動かす。
- `dist/**/*.html` の `href` と `src` のうち `/` で始まるもの（`//` は除く）を調べる。`/a/b/` は `dist/a/b/index.html`、拡張子つきは `dist` のそのファイルがあること。`#frag` があれば、向け先の HTML に `id="frag"` があること（`#frag` だけのリンクは同じファイルの中）。
- 加えて F-1 を確かめる: `404.html` 以外の各ページについて、相手の言語のページがあること。
- 問題があれば `<ファイル>: <リンク>` を 1 行ずつ標準エラーに出し、終了コード 1。なければ調べたページ数とリンク数を出して 0。
- `.github/workflows/ci.yml` のサイトのビルドのステップのあとに `npm run check:links` を足す。

## 5. コンポーネント詳細

§4 に書いたとおり。追加で決めること:

- **エラー**: 文書の形が合わないとき（見出しがない、列の数が違う、知らない Status、`related`・`guides` の id がない）は `throw new Error('<ファイル>: <何が>')` でビルドを止める。実行時のエラー処理はない（静的サイト）。
- **設定**: なし。
- **CSS**: 新しい見た目（マンガの枠、関連仕様のカード、言語のリンク）は、その view の `<style>` に書く。複数の view で使うものだけ `global.css` に足す。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
  T1 --> T3
  T2 --> T4
  T3 --> T4
```

### T1. i18n の土台と、今あるページの日本語版

- 依存: なし
- 対象: `site/src/i18n/{index,en,ja}.ts`（新規）、`site/src/views/*.astro`（新規、`pages` から移す）、`site/src/pages/**`、`site/src/pages/ja/**`（新規）、`site/src/layouts/Base.astro`、`site/src/components/GuideNav.astro`、`site/src/lib/{markdown,checklist}.ts`（`lang` の引数とリンクの接頭辞だけ）、`site/scripts/check-links.mjs`（新規）、`site/package.json`、`.github/workflows/ci.yml`
- 内容: §4.1、§4.2、§4.8。今ある 21 ページを view に移し、文言を辞書に出し、`/ja/` の下に同じページを作る。`komainu-bearer` を直す（F-13）。この時点では仕様とガイドの中身は今のまま（`statusLabels` は辞書に移す。`rewriteLink` は `lang` を受けて `localePath` を掛けるところまで）。F-1〜F-5、F-13、N-1、N-3、N-4。
- 完了条件: `dist/` に英語 21 ページ（`404` を含む）と日本語 20 ページができ、F-1〜F-5 と F-13 の受け入れ条件を満たす。
- 検証: `cd site && npm run build && npm run check:links`、`grep -r komainu-bearer site/src`（何も出ない）

### T2. 仕様の一覧とチェックリストを全部ページにする

- 依存: T1
- 対象: `site/src/data/specs.ts`、`site/src/lib/checklist.ts`、`site/src/lib/markdown.ts`、`site/src/views/{SpecList,SpecDetail,Home}.astro`、`site/src/pages/specs/[id].astro`、`site/src/pages/ja/specs/[id].astro`（`getStaticPaths` の `spec.checklist` の絞り込みを外す）、`site/src/i18n/{en,ja}.ts`
- 内容: §4.4、§4.5、§4.6 の規則 3。`Spec` を新しい形にし、19 個ぶんの `summary`・`plain`（英日）・`related`・`guides` を書く（`guides` の slug の検査は T3 のページがまだないので、この時点では `guidePages` にあるものと `''` だけを使い、T4 で足す）。複数の表を読む。仕様ページの冒頭を `plain` にする。F-8〜F-10。
- 完了条件: `dist/specs/<id>/index.html` と `dist/ja/specs/<id>/index.html` が 19 個ずつでき、F-8〜F-10 を満たす。
- 検証: `cd site && npm run build && npm run check:links`、`ls dist/specs | wc -l`（19 + `index.html`）

### T3. 残りのガイド 5 本

- 依存: T1
- 対象: `site/src/lib/guide-sections.ts`、`site/src/lib/markdown.ts`、`site/src/views/{GuidePage,GuideStart}.astro`、`site/src/components/GuideNav.astro`、`site/src/pages/get-started/[slug].astro`、`site/src/pages/ja/get-started/[slug].astro`、`site/src/i18n/{en,ja}.ts`
- 内容: §4.3、§4.6 の規則 4。F-6、F-7、N-2。
- 完了条件: ガイドが 12 本（+ Run the server）になり、目次が §4.3 の順。F-6、F-7 を満たす。`guidePages` の見出しを 1 つ書き換えるとビルドが失敗する。
- 検証: `cd site && npm run build && npm run check:links`、`grep -c 'href="/specs/mcp-authorization/"' dist/get-started/protect-an-mcp-server/index.html`（1 以上。T2 のあとなら）、`grep -c 'href="/ja/specs/rfc7591/"' dist/ja/get-started/dynamic-client-registration/index.html`（1 以上）、`grep -c 'href="/get-started/dynamic-client-registration/#client-id-metadata-documents"' dist/get-started/protect-an-mcp-server/index.html`（1 以上）。F-7 の (1)(4) は T2 と T3 の両方が入った T4 の検証でも確かめる

### T4. 仕様ページのマンガの枠、In komainu、Works together with

- 依存: T2、T3
- 対象: `site/src/lib/manga.ts`（新規）、`site/MANGA.md`（新規）、`site/src/views/SpecDetail.astro`、`site/src/data/specs.ts`（`guides` を仕上げる）、`site/src/i18n/{en,ja}.ts`、`docs/design/changes/site-ja-and-guides/README.md`（状態を「実装済み」に）
- 内容: §4.7 と、§4.4 の `related`・`guides` の表示。節の順は In plain words → The story in four panels → In komainu → Requirement by requirement → （表のあとの節）→ Works together with。「In komainu」はガイドの題名のリンクの一覧（`guides` が空なら節を出さない）。「Works together with」は関連仕様のカード（番号、題名、`summary`、MCP の印）で、仕様ページへのリンク。F-11、F-12。
- 完了条件: F-11、F-12 を満たす。絵を置いて確かめたファイルはコミットしない。
- 検証: `cd site && npm run build && npm run check:links`、`mkdir -p public/manga/en/rfc9728 && printf '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 4 3"/>' > public/manga/en/rfc9728/1.svg && npm run build && grep -c '/manga/en/rfc9728/1.svg' dist/specs/rfc9728/index.html dist/ja/specs/rfc9728/index.html; rm -r public/manga/en`（英語が 1、日本語が 0）

## 7. 未決事項

なし。
