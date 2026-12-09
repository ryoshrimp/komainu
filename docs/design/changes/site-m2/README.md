# サイトを M2 に合わせる 設計書

- 状態: 実装済み
- 最終更新: 2026-12-09
- 関連: [#253](https://github.com/ryoshrimp/komainu/issues/253)、[#254](https://github.com/ryoshrimp/komainu/issues/254)（通しのガイド `docs/credential-issuance.md`。実装済み）、[site の設計](../../site/README.md)、[Credential 発行の通しガイドの設計書](../credential-issuance-guide/README.md)、ロードマップ [#35](https://github.com/ryoshrimp/komainu/issues/35)

## 1. 概要

M2 で VC の発行（OpenID4VCI 1.0、HAIP 1.0）が入ったが、https://komainu.id は M1 の MCP 向けの構成のままである。M2 のリリースの前に、仕様の一覧（Credential の発行に必要な仕様の絞り込み、PAR・RAR・DPoP のページ、「Not yet」の文、古くなった「In plain words」）、ガイド（`docs/credential-issuance.md` の各節と、getting-started の RAR・DPoP・Wallet Attestation の節）、ホーム（Credential Issuer 向けの節、リード文、機能のカード）を M2 の内容に合わせる。最後に領域の設計書 `docs/design/site/README.md` を実装に合わせる。

## 2. 要件

### 2.1 利用者と目的

- komainu を試す開発者（英語、日本語）。MCP サーバーの認可だけでなく、Credential Issuer としても使えることをホームで知り、発行に必要な仕様と手順にたどり着きたい。
- 文書を保守するメンテナー。サイト専用の本文を増やさず、文書を直せばサイトが変わる状態を保ちたい（[site §5 サイト専用の本文は書かない](../../site/README.md#サイト専用の本文は書かない)）。

### 2.2 スコープ

- やること
  - 仕様の一覧に「Needed for credential issuance」（日本語「Credential の発行に必要」）の絞り込みとバッジ `VC` を足す（F-1〜F-3）。
  - 仕様のページ rfc9126（PAR）、rfc9396（RAR）、rfc9449（DPoP）を足す（F-4）。
  - 「Not yet」の文を、今の未対応に合わせる（F-5）。
  - M2 で古くなった `plain`（In plain words）と `summary` を直す（F-6）。
  - `docs/credential-issuance.md` を節ごとに 6 ページのガイドにし、getting-started の RAR、DPoP、Wallet Attestation の節をガイドにする（F-7〜F-10）。
  - 仕様のページの「In komainu」（`guides`）を、足したガイドに結び付ける（F-11）。
  - ホームに Credential Issuer 向けの節を足し、題名、リード文、meta の説明、機能のカードと、ガイドのページの説明（`guide.pageDescription`）を直す（F-12〜F-14）。
  - Get started の入口の「Where to next」のカードを直す（F-15）。
  - 見出しの対訳（`site/src/i18n/doc-headings.ts`）を足す。
  - `docs/design/site/README.md` を実装に合わせる（T4）。
- やらないこと
  - `docs/`、`README.md` の本文の変更。ガイドやチェックリストの書き方に合わないところは、サイト側で合わせる（site の方針）。
  - 絞り込みを複数選べる形にすること。All／MCP／VC のどれか 1 つを選ぶ形のままにする。
  - JOSE の RFC（「Under the hood」のカード）の変更。
  - CHANGELOG への記載。これまでサイトの変更は CHANGELOG に書いていない。
  - 公開済みの URL のリダイレクト。消すページはない（`encrypted-credentials` は残す）。
  - サイトマップ、検索、言語の自動切り替え（#243〜#246）。
  - getting-started の `## Issuing Credentials` 節をガイドに載せること。中身は `docs/credential-issuance.md` への案内だけで、そのガイドは別に載る。この節へのアンカーは今のとおり Run the server に向く。

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 仕様の一覧で、Credential の発行に必要な仕様だけを絞り込める | `/specs/` で「Needed for credential issuance」を押すと、§5.1.2 の 16 の仕様の行だけが残る（16 の仕様は全グループにまたがるので、消えるグループはない）。「Needed for MCP」では、今と同じく Verifiable credentials のグループが見出しごと消える。「All」で全部に戻る。押したボタンだけが `aria-pressed="true"` になる。JavaScript がないときは、ボタンの並びが出ず、一覧は全部読める |
| F-2 | Credential の発行に必要な仕様に `VC` のバッジが付く | 一覧の行、仕様のページの題名の下（`.meta`）、関連仕様のカードの 3 か所で、`vc: true` の仕様に `VC` のバッジが出る。MCP と VC の両方の印がある仕様（rfc7636、rfc8414）は `MCP` `VC` の順で 2 つ出る |
| F-3 | 絞り込みの文言が両方の言語にある | 英語ページのボタンが「Needed for credential issuance」、日本語ページのボタンが「Credential の発行に必要」 |
| F-4 | PAR、RAR、DPoP の仕様のページがある | `/specs/rfc9126/`、`/specs/rfc9396/`、`/specs/rfc9449/` と `/ja/` の同じパスが生成され、§5.1.3 の番号、題名、1 行の説明、2 段落の In plain words、関連仕様、In komainu が出る。チェックリストの表が出る。文書の中の `docs/security/rfc9126.md` などへのリンクが、GitHub ではなくこれらのページに向く |
| F-5 | 「Not yet」の文が今の未対応を表す | 英語と日本語の `notYetText` が §5.1.4 の文になり、DPoP、OpenID4VCI の暗号化、mso_mdoc に触れない |
| F-6 | In plain words と 1 行の説明が M2 の実装と食い違わない | §5.1.5 の表の仕様の `plain`・`summary` が直り、§5.1.5 の「古い記述の見つけ方」で見つかる文のうち、チェックリストと食い違うものが `site/src/data/specs.ts` に残らない |
| F-7 | `docs/credential-issuance.md` の全節がガイドのどこかに載る | §5.2.1 の 6 ページが生成され、`## 1.`〜`## 13.` の 13 の節がちょうど 1 回ずつ、どれかのページに出る |
| F-8 | getting-started の RAR、DPoP、Wallet Attestation の節がガイドになる | `/get-started/rich-authorization-requests/`、`/get-started/dpop/`、`/get-started/wallet-attestation/` と `/ja/` の同じパスが生成され、それぞれの節の本文が出る |
| F-9 | Get started の目次に「Credential の発行」のグループがある | 左の目次が、First steps、Guides、Issuing credentials（日本語「Credential の発行」）、Reference の順に 4 つのグループを持ち、各グループの並びが §5.2.1 の表の順になる |
| F-10 | ガイドのページに、どこからの続きかが出る | getting-started 由来のページと `issue-a-credential` には「This guide continues from Run the server.」が、`credential-issuance.md` の §9〜§13 のページには「This guide continues from Issue a Credential.」が、リンクつきで出る。ほかのページには出ない |
| F-11 | 仕様のページの「In komainu」が足したガイドに向く | §5.1.6 の対応どおりに、仕様のページの In komainu にガイドへのリンクが出る |
| F-12 | ホームに Credential Issuer 向けの節がある | トップの `#mcp` の次に `#credentials` の節があり、阿（認可サーバー）と吽（Credential Issuer）の 2 枚のカードに、§5.3.2 の 4 行ずつが仕様のページへのリンクとして出る |
| F-13 | ホームの題名、リード文、meta の説明と、ガイドのページの説明が、Credential Issuer としても使えることを書く | 英語と日本語の `home.title`、`home.lead`、`home.description`、`guide.pageDescription` が §5.3.1 の文になる（§5.3.3 の注のとおり、チェックリストに合わせて直した場合はそれを正とする） |
| F-14 | ホームの機能のカードが M2 に合う | `#features` のカードが 6 枚のままで、§5.3.3 の題名と本文になる（チェックリストに合わせて直した場合はそれを正とし、PR の本文に書く） |
| F-15 | Get started の入口から Credential の発行のガイドへたどれる | `/get-started/` の「Where to next」の 4 枚が、Authorization code flow、Protect an MCP server、Issue a Credential、Embed in an axum app の順になり、3 枚目が `/get-started/issue-a-credential/` に向く |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | ビルドとリンク | `npm run build` と `npm run check:links` が通る。ページ数は 94 から 116 に増える（仕様 3 × 2 言語、ガイド 8 × 2 言語） | `cd site && npm ci && npm run build && npm run check:links`。`check:links` の「<n> ページ」の出力 |
| N-2 | 型 | `ja.ts` が `Ui` を満たす（英語の辞書に足したキーが日本語の辞書にもあり、配列の要素の数が同じ）。`astro build` は型を検査せず、`site/` には `tsc` も `astro check` もない。依存は足さない | `en.ts` と `ja.ts` の差分を並べて、足したキーと配列の要素の数（`vcPair` は 2 要素で rows は 4 つずつ、`features` は 6、`start.next` は 4）が同じことを目で確かめる。レビューでも確かめる |
| N-3 | 文書の形が変わったら止まる | 既存の検査（見出しがない、対訳がない、`related`・`guides` の id がない）を弱めない。`continuesFrom` の slug が実在しないときもビルドを止める | §4.1 の検査を一時的に壊してビルドが失敗することを手で確かめる |
| N-4 | JavaScript なしで読める | 絞り込み以外は JavaScript なしで読める（既存の方針） | ブラウザーで JavaScript を切って `/specs/` と `/` を開く |

### 2.5 前提と制約

- `site/` は Astro。構成と規約は [site の設計](../../site/README.md) のとおり（views が `lang` を受けて両言語を描く、UI の文言は `i18n/` の辞書で日本語は英語と同じ型、日本語は「です・ます」、仕様名・crate 名・コマンドは訳さない）。
- `docs/credential-issuance.md` の見出しは #254 で決まっている（`## 1. Overview`〜`## 13. Embedding as a library`、§10 と §11 に `### `）。
- `plain` は、その仕様のチェックリスト（`docs/security/<id>.md`）に書いてあることだけを書く（site §4.4）。
- 仕様の `related` は 1〜4 個、`guides` は 0〜3 個（`specs.ts` の型の注記）。

## 3. 全体構成

変えるファイルと、その役割。新しいコンポーネントは作らない。

| ファイル | 責務 | 変更 |
|---|---|---|
| `site/src/lib/guide-sections.ts` | ガイドのページと元文書の節の対応 | ページを 8 つ足す。グループ `credentials` と、フィールド `continuesFrom` を足す |
| `site/src/components/GuideNav.astro` | Get started の左の目次 | グループ `credentials` を足す |
| `site/src/views/GuidePage.astro` | ガイドの 1 ページ | 「続き」の注記を `continuesFrom` から出す |
| `site/src/lib/markdown.ts` | リンクの向け直し | アンカーのない `docs/credential-issuance.md` を `issue-a-credential` に向ける |
| `site/src/views/GuideStart.astro` | Run the server | 「Where to next」の 3 枚目を Issue a Credential にする |
| `site/src/data/specs.ts` | 仕様の一覧 | `vc` フラグ、3 つの仕様、`plain` の直し、`guides` の結び付け |
| `site/src/views/SpecList.astro` | 仕様の一覧のページ | 絞り込みのボタンと `data-vc`、バッジ |
| `site/src/views/SpecDetail.astro` | 仕様のページ | バッジ |
| `site/src/styles/global.css` | 共通の CSS | `.badge-vc` |
| `site/src/views/Home.astro` | トップ | `#credentials` の節 |
| `site/src/i18n/en.ts`、`ja.ts` | UI の文言 | §4.3 のキー |
| `site/src/i18n/doc-headings.ts` | 見出しの対訳 | 新しく出る見出し |
| `docs/design/site/README.md` | 領域の設計書 | 実装に合わせる（T4） |

### 3.1 技術選定

該当なし（既存の Astro、marked、BudouX のまま）。

### 3.2 主要な流れ

- 開発者がホームの `#credentials` の行を押す → 仕様のページ（例 `/specs/oid4vci/`）→ In komainu の「Issue a Credential」→ `/get-started/issue-a-credential/` → 目次の「Credential の発行」から mDL、暗号化、HAIP などへ。
- 開発者が `/specs/` で「Needed for credential issuance」を押す → 16 の仕様だけが残る。

## 4. コンポーネント間の契約

### 4.1 `GuidePage`（`site/src/lib/guide-sections.ts`）

```ts
export type GuideGroup = 'first' | 'guides' | 'credentials' | 'reference';

export interface GuidePage {
  slug: string;
  title: Localized;
  group: GuideGroup;
  source: string;
  headings: string[] | '*';
  /**
   * ページの上に「This guide continues from <ページ>.」を出すときの、前のページの slug。
   * '' は Run the server（/get-started/）。undefined なら出さない。
   */
  continuesFrom?: string;
}
```

- `continuesFrom` は、`docs/getting-started.md` 由来の全ページと `issue-a-credential` に `''`、`credential-issuance.md` の §9〜§13 のページに `'issue-a-credential'` を書く。ほかのページ（README.md、docs/mcp.md 由来）は書かない。
- 今の `GuidePage.astro` の `page.source === 'docs/getting-started.md'` の条件は、`page.continuesFrom !== undefined` に置き換える。リンク先は `continuesFrom` が `''` なら `/get-started/` と `ui(lang).guide.runServer`、それ以外は `/get-started/<slug>/` とそのページの `title[lang]`。
- `continuesFrom` が `''` でも実在の slug でもないときは、`guide-sections.ts` の読み込み時に `Error` を投げる。`guidePages` の定義の直後に、`specs.ts` の末尾の検査と同じ形のブロック（`{ ... }`）で置く（メッセージは「src/lib/guide-sections.ts: <slug> の continuesFrom に知らないガイド <値> があります」）。

### 4.2 `Spec`（`site/src/data/specs.ts`）

```ts
export interface Spec {
  // 既存のフィールドはそのまま
  mcp?: boolean;
  /** OpenID4VCI と HAIP での Credential の発行に必要。一覧の絞り込みとバッジ VC に使う。 */
  vc?: boolean;
}
```

- 一覧の行は `data-mcp`（既存）に加えて `data-vc` を、`vc` が真のときだけ持つ（値は空文字）。絞り込みのボタンは `data-filter="vc"`。既存のスクリプト（`filter in row.dataset`）をそのまま使う。
- バッジは `<span class="badge-vc">VC</span>`。`.badge-vc` は `.badge-mcp` と同じ見た目にする（`global.css` でセレクターを並べる）。バッジを出す 3 か所（SpecList の `.marks`、SpecDetail の `.meta`、関連仕様のカード）で、`MCP` の後ろに `VC` を出す。関連仕様のカードでは、番号の後ろにスペースを挟んで並べる（既存の MCP と同じ）。

### 4.3 UI の辞書（`site/src/i18n/en.ts`、`ja.ts`）

足す・変えるキー。日本語は英語と同じ型（`Ui`）。

| キー | 英語 | 日本語 |
|---|---|---|
| `guide.credentials`（足す） | `ISSUING CREDENTIALS` | `Credential の発行` |
| `specs.vc`（足す） | `Needed for credential issuance` | `Credential の発行に必要` |
| `specs.notYetText`（変える） | §5.1.4 | §5.1.4 |
| `home.title`、`home.description`、`home.lead`（変える） | §5.3.1 | §5.3.1 |
| `home.vcEyebrow`、`home.vcHeading`、`home.vcText`（足す） | §5.3.2 | §5.3.2 |
| `home.vcPair`（足す） | §5.3.2。型は `pair` と同じ `{ title: string; sub: string; rows: string[] }[]`（2 要素、rows は 4 つずつ） | §5.3.2 |
| `home.features`（変える） | §5.3.3。6 要素のまま | §5.3.3 |
| `guide.start.next`（変える） | §5.2.4 | §5.2.4 |
| `guide.pageDescription`（変える） | §5.3.1 | §5.3.1 |

`guide.continuesBefore`、`guide.continuesAfter` は今の文言のまま使う（「This guide continues from 」＋リンク＋「.」）。

## 5. コンポーネント詳細

### 5.1 仕様の一覧（`specs.ts`、`SpecList.astro`、`SpecDetail.astro`）

#### 5.1.1 絞り込み

ボタンは「All」「Needed for MCP」「Needed for credential issuance」の順に 3 つ。動きは今のまま（1 つだけ選ぶ。JavaScript があるときだけボタンの並びを出す）。

#### 5.1.2 `vc: true` を付ける仕様

根拠は `docs/security/haip.md` と `docs/security/oid4vci.md` の要件の行が参照する仕様と、発行する形式が依存する仕様。基礎の RFC 6749 には付けない（MCP の絞り込みと同じ扱い）。RFC 9728 と RFC 6750 には付けない（`komainu-server` の Credential エンドポイントは DPoP を必須にしている）。

`oid4vci`、`haip`、`sd-jwt-vc`、`rfc9901`、`iso18013-5`、`rfc8949`、`rfc9052`、`status-list`、`wallet-attestation`、`rfc7636`、`rfc9207`、`rfc8414`、`rfc7800`、`rfc9126`、`rfc9396`、`rfc9449` の 16。

#### 5.1.3 足す仕様のページ

`guides` 列の値はすべてガイドの slug（§5.2.1）で、仕様の id ではない（`haip`、`wallet-attestation` は両方に同じ名前がある）。§5.1.6 も同じ。

| id | グループ（並び） | numbers / urls | title（英日とも英語） | vc | related | guides |
|---|---|---|---|---|---|---|
| `rfc9126` | Core の `rfc9207` の後 | `RFC 9126` / `rfc(9126)` | `OAuth 2.0 Pushed Authorization Requests (PAR)` | 真 | `rfc9449`、`haip`、`rfc6749`、`rfc8414` | `haip` |
| `rfc9396` | Core の `rfc9126` の後 | `RFC 9396` / `rfc(9396)` | `OAuth 2.0 Rich Authorization Requests (RAR)` | 真 | `oid4vci`、`rfc8707`、`rfc9068`、`rfc7662` | `rich-authorization-requests`、`issue-a-credential` |
| `rfc9449` | Tokens の `rfc7800` の前 | `RFC 9449` / `rfc(9449)` | `OAuth 2.0 Demonstrating Proof of Possession (DPoP)` | 真 | `rfc7800`、`rfc9278`、`haip`、`rfc9126` | `dpop`、`issue-a-credential` |

- `summary`（英日 1 行）と `plain`（英日 2 段落）は、既存の仕様と同じ書き方で書く。1 段落目は「何のための仕様か」を予備知識のない開発者に、2 段落目は「komainu ではどうなるか」を、それぞれのチェックリスト（`docs/security/rfc9126.md` など）と、その「Notes」「Using it」に書いてあることだけで書く。日本語は「です・ます」。
- 既存の仕様の `related` は変えない（F-6 の直しを除き、既存の仕様の中身は §5.1.5 と §5.1.6 だけを変える）。

#### 5.1.4 「Not yet」の文

- 英語: `OpenID Connect, the rest of FAPI 2.0 (mutual TLS, JAR, JARM and HTTP message signatures), the device authorization grant and token exchange are planned but not here yet.`
- 日本語: `OpenID Connect、FAPI 2.0 の残りの機能（mTLS、JAR、JARM、HTTP メッセージ署名）、デバイス認可グラント、トークン交換は対応予定で、まだ実装していません。`

出どころは #35 の M3、M4。リンク「Follow the roadmap on GitHub →」（#35）はそのまま。

#### 5.1.5 古い `plain`・`summary` の直し

次の表の仕様を、今のチェックリストに合わせて英日とも直す。直すのは食い違う文だけで、段落の数（2）は変えない。

| id | 古い記述 | 直す向き（チェックリストで確かめる） |
|---|---|---|
| `oid4vci` | 「It cannot do encryption yet, and komainu-server does not serve these parts: they are libraries.」と日本語の対応する文 | Credential Request と Response の暗号化ができること、`komainu-server` が `[credential_issuer]` の設定で Credential Issuer として配信すること（ライブラリーとしても使えること）。`docs/security/oid4vci.md` |
| `sd-jwt-vc` | 「These are libraries that you wire in yourself (komainu-server does not serve them)」と日本語の対応する文 | `komainu-server` でも発行できること。`docs/security/sd-jwt-vc.md` |
| `rfc7800` | 「BearerLayer … does not check the proof yet. The authorization server does not issue such tokens yet; that comes with …」と日本語の対応する文 | DPoP で `cnf.jkt` を持つトークンを発行し、`komainu-resource-server` の DPoP モードが Proof を確かめること。`docs/security/rfc7800.md` |
| `rfc9901` | 「The crate is not part of the authorization server yet.」と日本語の対応する文 | `komainu-server` が `[credential_issuer]` の設定で SD-JWT を発行すること。`docs/security/rfc9901.md` |
| `rfc9278` | 「a building block for DPoP support (issue #32)」と日本語の対応する文 | チェックリストに書いてあることだけにする（`docs/security/rfc9278.md` は DPoP に触れていない） |
| `sd-jwt-vc`、`iso18013-5` の `summary` | 「as a library and through the Credential endpoint of komainu-vci」と日本語の対応する文 | `komainu-server` でも発行できることを足す |

古い記述の見つけ方: `grep -n -i "yet\|まだ\|does not serve\|配信しません\|library\|ライブラリ\|DPoP\|komainu-server\|暗号化\|encrypt" site/src/data/specs.ts` で拾った文を、対応するチェックリストと突き合わせる。拾った文のうち食い違うものは、上の表にないものも全部直し、表にないものは PR の本文に挙げる。

#### 5.1.6 「In komainu」（`guides`）の結び付け

既存の仕様の `guides` を次にする（既存の値を置き換える。並びもこのとおり）。表にない仕様は変えない。

| id | guides |
|---|---|
| `oid4vci` | `issue-a-credential`、`encrypted-credentials`、`credential-issuer-library` |
| `haip` | `haip`、`wallet-attestation` |
| `sd-jwt-vc` | `issue-a-credential` |
| `rfc9901` | `issue-a-credential` |
| `iso18013-5` | `mdoc` |
| `rfc8949` | `mdoc` |
| `rfc9052` | `mdoc` |
| `status-list` | `credential-features` |
| `wallet-attestation` | `wallet-attestation`、`haip` |
| `rfc7800` | `dpop` |

足す 3 つの仕様の `guides` は §5.1.3。

### 5.2 ガイド（`guide-sections.ts`、`GuideNav.astro`、`GuidePage.astro`、`markdown.ts`、`GuideStart.astro`、`doc-headings.ts`）

#### 5.2.1 足すページ

`CI` は `'docs/credential-issuance.md'`、`GS` は `'docs/getting-started.md'`。

| slug | title（英） | title（日） | group | source | headings | continuesFrom |
|---|---|---|---|---|---|---|
| `rich-authorization-requests` | `Rich authorization requests`（元の見出しに合わせる） | `Rich Authorization Requests`（日本語では仕様名のまま書く） | `guides` | GS | `['Rich authorization requests (optional)']` | `''` |
| `dpop` | `DPoP` | `DPoP` | `guides` | GS | `['DPoP (optional)']` | `''` |
| `issue-a-credential` | `Issue a Credential` | `Credential を発行する` | `credentials` | CI | `['1. Overview', '2. Before you start', '3. Issuer keys and certificates', '4. Configure the Credential Issuer', '5. Store the claims', '6. Register the wallet', '7. Issue a Credential', '8. Start from a Credential Offer']` | `''` |
| `mdoc` | `Add an mDL (mdoc)` | `mDL（mdoc）を発行する` | `credentials` | CI | `['9. Add an mDL (mdoc)']` | `'issue-a-credential'` |
| `encrypted-credentials`（既存） | 既存のまま | 既存のまま | `credentials` に移す | CI | 既存のまま（`['10. Encrypt Credential Requests and Responses']`） | `'issue-a-credential'` |
| `wallet-attestation` | `Wallet Attestation` | `Wallet Attestation` | `credentials` | GS | `['Wallet Attestation (optional)']` | `''` |
| `credential-features` | `Optional Credential features` | `Credential の任意の機能` | `credentials` | CI | `['11. Other optional features']` | `'issue-a-credential'` |
| `haip` | `HAIP` | `HAIP` | `credentials` | CI | `['12. HAIP']` | `'issue-a-credential'` |
| `credential-issuer-library` | `Embed a Credential Issuer` | `Credential Issuer を組み込む` | `credentials` | CI | `['13. Embedding as a library']` | `'issue-a-credential'` |

- 目次の並びは `guidePages` の配列の順で決まる。`guides` グループは、今の並びの `browser-based-apps` の後ろ、`operations` の前に `rich-authorization-requests`、`dpop` を入れる。`credentials` グループは、上の表の `issue-a-credential` から `credential-issuer-library` までの順にする（配列の中では `operations` の後ろ、`configuration` の前に置く）。
- 既存の getting-started 由来のページ（`signing-keys`、`jwt-access-tokens`、`token-introspection`、`native-apps`、`browser-based-apps`、`operations`、`authorization-code`）には `continuesFrom: ''` を書く（今の振る舞いを保つ）。
- `## 1. Overview` の対訳は既存（docs/mcp.md と共有）の「1. 概要」を使う。

#### 5.2.2 目次と「続き」の注記

- `GuideNav.astro` のグループを、First steps、Guides、Issuing credentials（`t.credentials`）、Reference の順にする。Issuing credentials は Guides と同じ描き方（`guidePages.filter((p) => p.group === 'credentials')`）。
- `GuidePage.astro` は §4.1 のとおりに注記を出す。
- `GuidePage.astro` の冒頭のコメントの元文書の一覧に `docs/credential-issuance.md` を足す（`guide-sections.ts` の冒頭のコメントにはすでにある）。

#### 5.2.3 リンクの向け直し（`markdown.ts` の `rewriteLink`）

今の 3 番目の規則（ガイドの元文書へのリンク）で、アンカーがないときの向け先に `docs/credential-issuance.md` → `/get-started/issue-a-credential/` を足す。ほかの規則は変えない。アンカーつきのリンクは、今の `guideHref` が節を載せたページを返す（§9〜§13 の見出しと、§10・§11 の `### ` もそれぞれのページに向く）。

#### 5.2.4 「Where to next」のカード

`guide.start.next` と `GuideStart.astro` の `nextHrefs` を、次の 4 枚にする（順もこのとおり）。

| href | title（英） | text（英） | title（日） | text（日） |
|---|---|---|---|---|
| `/get-started/authorization-code/` | 既存のまま | 既存のまま | 既存のまま | 既存のまま |
| `/get-started/protect-an-mcp-server/` | 既存のまま | 既存のまま | 既存のまま | 既存のまま |
| `/get-started/issue-a-credential/` | `Issue a Credential` | `Turn on the Credential Issuer and issue an SD-JWT VC to a wallet.` | `Credential を発行する` | `Credential Issuer を有効にし、ウォレットに SD-JWT VC を発行します。` |
| `/get-started/embed-in-axum/` | 既存のまま | 既存のまま | 既存のまま | 既存のまま |

「Supported specs」のカードは外す（ヘッダーのナビと目次の Reference から行ける）。

#### 5.2.5 見出しの対訳

日本語ページで新しく出る見出しの対訳を `doc-headings.ts` に足す。足りなければビルドが止まるので、ビルドが通るまで足す。少なくとも次が要る。

- `docs/credential-issuance.md` の `## 2.`〜`## 8.`（§1 は既存）と、§11 の `### `（`Batch issuance`、`Deferred issuance`、`Notification`、`Token Status List`、`Key Attestation`、`Issuance time`）。§9、§12、§13 の本文は、ページの見出しを出さない（見出しが 1 つのページ）ので、その中の `### ` があれば足す。
- `docs/security/rfc9126.md`、`rfc9396.md`、`rfc9449.md` の、表のあとの `## `・`### `（`Where komainu is stricter than the RFC`、`Single use`、`Requiring PAR`、`Numbers and key order`、`Locations and the audience`、`Where DPoP applies`、`Out of scope`。`Notes`、`Using it` は既存）。3 つとも最初の表の前に `## ` がないので、表の題名はない。

訳し方は既存の対訳にならう（番号を残す、仕様名・機能名は英語のまま、名詞止めか「〜する」）。コメントで出どころのファイルをまとめる。

### 5.3 ホーム（`Home.astro`、`en.ts`、`ja.ts`）

#### 5.3.1 リード文と meta

- `guide.pageDescription`: 英語 `` (title) => `${title}: a guide for komainu, an OAuth 2.0 authorization server and Credential Issuer written in Rust.` ``、日本語 `` (title) => `${title}: Rust 製の OAuth 2.0 認可サーバーと Credential Issuer、komainu のガイドです。` ``

- `home.title`: `komainu: an OAuth 2.0 authorization server and Credential Issuer written in Rust` / `komainu: Rust 製の OAuth 2.0 認可サーバーと Credential Issuer`（日本語の今の `title` の形にならう）
- `home.description` と `home.lead`（同じ文）:
  - 英語: `komainu is an OAuth 2.0 authorization server written in Rust, and an OpenID4VCI Credential Issuer. Run it as a standalone binary, or embed its crates in your own axum application.`
  - 日本語: `komainu は Rust 製の OAuth 2.0 認可サーバーで、OpenID4VCI の Credential Issuer にもなります。単体のバイナリとして実行することも、クレートとして既存の axum アプリケーションに組み込むこともできます。`

#### 5.3.2 Credential Issuer 向けの節（`#credentials`）

`#mcp` の節の直後（`#features` の前）に、`#mcp` と同じ形（`.intro` と `.pair` の 2 枚のカード）の節を置く。`#mcp` と `#credentials` のあいだに区切り線（`.rule`）は置かない。カードの漢字は阿と吽。カードの行は仕様のページへのリンク。番号とリンク先は `Home.astro` に、文言は辞書に置く（既存の `pairMeta` と同じ分け方）。

| キー | 英語 | 日本語 |
|---|---|---|
| `vcEyebrow` | `FOR CREDENTIAL ISSUERS` | `Credential Issuer 向け` |
| `vcHeading` | `Issue credentials to wallets` | `ウォレットに Credential を発行` |
| `vcText` | `OpenID4VCI 1.0 and HAIP 1.0 ask something of both sides as well: the authorization server that a wallet authenticates to, and the Credential Issuer that signs the credential. komainu serve can be both, or you can embed them as crates.` | `OpenID4VCI 1.0 と HAIP 1.0 も、両側に要件があります。ウォレットが認証する認可サーバーと、Credential に署名する Credential Issuer です。komainu serve は両方を兼ねられ、クレートとして組み込むこともできます。` |

`vcPair`（行の並びは `Home.astro` の番号と同じ順）:

| 側 | title（英 / 日） | sub（英 / 日） | 行（英 / 日） | 番号の表示 | リンク先の id |
|---|---|---|---|---|---|
| 阿 | `The authorization server` / `認可サーバー` | `Authenticates the wallet and binds its tokens.` / `ウォレットを認証し、トークンを鍵に結び付けます。` | `Pushed authorization requests` / `Pushed Authorization Requests` | `RFC 9126` | `rfc9126` |
| | | | `DPoP: tokens bound to the wallet's key` / `DPoP: ウォレットの鍵に結び付いたトークン` | `RFC 9449` | `rfc9449` |
| | | | `Wallet Attestation as client authentication` / `Wallet Attestation によるクライアント認証` | `Attestation draft-12` | `wallet-attestation` |
| | | | `authorization_details for a credential type` / `Credential の種類を指定する authorization_details` | `RFC 9396` | `rfc9396` |
| 吽 | `The Credential Issuer` / `Credential Issuer` | `Issues the credential. komainu serve, or komainu-vci in your app.` / `Credential を発行します。komainu serve か、アプリに組み込んだ komainu-vci です。` | `Offer, nonce, credential and deferred endpoints` / `Offer、Nonce、Credential、Deferred のエンドポイント` | `OpenID4VCI 1.0` | `oid4vci` |
| | | | `SD-JWT VC with selective disclosure` / `選択的開示つきの SD-JWT VC` | `SD-JWT VC` | `sd-jwt-vc` |
| | | | `mdoc, such as a mobile driving licence` / `モバイル運転免許証などの mdoc` | `ISO/IEC 18013-5` | `iso18013-5` |
| | | | `Revocation with a Token Status List` / `Token Status List による失効` | `Status List` | `status-list` |

- 番号の表示は `Home.astro` の `pairMeta`（と、それにならう `#credentials` 用の配列）に書く。既存の `pairMeta` のフィールド `rfc` は、RFC でない値も入るので `number` に改名してよい（両方の節で同じ名前にする）。`Attestation draft-12` は、`specs.ts` の `numbers[0]` より短くした意図どおりの表示である。
- `#mcp` と `#credentials` で同じ描き方を使う。`Home.astro` の中で、カードの組（`pair`）を描く部分を、2 つの節で共有できる形（配列か、同じファイル内の小さな関数）にしてよい。新しいコンポーネントのファイルは作らない。
- 既存のクラス（`.block`、`.intro`、`.pair`、`.side` など）をそのまま使い、CSS は足さない。

#### 5.3.3 機能のカード（6 枚）

並びは次のとおり（漢数字は壱〜陸のまま）。

| # | title（英 / 日） | text（英） | text（日） |
|---|---|---|---|
| 壱 | `PKCE for every client` / 既存の日本語 | `RFC 7636, with the S256 method only. There is no switch to turn it off. Native apps get loopback redirects on any port (RFC 8252), browser-based apps CORS per client (RFC 10017).` | 既存の文に「ネイティブアプリには任意のポートのループバックリダイレクト（RFC 8252）を、ブラウザーベースのアプリにはクライアントごとの CORS（RFC 10017）を用意しています。」を足す |
| 弐 | `Sender-constrained tokens` / `送信者制約つきのトークン` | `DPoP (RFC 9449) binds access tokens, and the refresh tokens of public clients, to the client's key. Proofs are accepted at /token and /par, with an optional nonce. komainu-resource-server checks the proof.` | `DPoP（RFC 9449）で、アクセストークンと公開クライアントのリフレッシュトークンをクライアントの鍵に結び付けます。Proof は /token と /par で受け付け、nonce も使えます。komainu-resource-server が Proof を検証します。` |
| 参 | 既存の `Refresh token rotation` | 既存のまま | 既存のまま |
| 肆 | 既存の `Opaque or JWT access tokens` | 既存のまま | 既存のまま |
| 伍 | 既存の `Clients without shared secrets` | `private_key_jwt and the JWT bearer grant (RFC 7523), with RS256 and ES256, verified against a JWK Set or a jwks_uri. Wallets authenticate with a Wallet Attestation.` | 既存の文に「ウォレットは Wallet Attestation で認証します。」を足す |
| 陸 | 既存の `No plaintext secrets at rest` | 既存のまま | 既存のまま |

弐の文は、実装中にチェックリスト（`docs/security/rfc9449.md`）に合わせて直した最終の文言である。

`Native and browser-based apps` のカードは外す。各文の事実は、対応するチェックリスト（rfc7636、rfc8252、rfc10017、rfc9449、rfc7523、wallet-attestation）で確かめる。食い違えば、上の表よりチェックリストを優先して直し、直した文を PR の本文に書く（§5.3.1、§5.3.2 の文も同じ）。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2 --> T3 --> T4
```

各タスクの検証は共通して `cd site && npm ci && npm run build && npm run check:links`（`npm ci` は依存が変わっていなければ省いてよい）。

### T1. ガイドのページと目次

- 依存: なし
- 対象: `site/src/lib/guide-sections.ts`、`site/src/components/GuideNav.astro`、`site/src/views/GuidePage.astro`、`site/src/lib/markdown.ts`、`site/src/views/GuideStart.astro`、`site/src/i18n/en.ts`、`site/src/i18n/ja.ts`、`site/src/i18n/doc-headings.ts`
- 内容: §4.1、§5.2。F-7〜F-10、F-15。`guide.pageDescription` は T3 で直す。`doc-headings.ts` には、このタスクで出るガイドの見出しだけを足す
- 完了条件: ビルドとリンク検査が通る。`dist/get-started/` の下に §5.2.1 の 8 つの新しいページ（と `ja/` の同じパス）がある。`dist/get-started/mdoc/index.html` に「This guide continues from」と `/get-started/issue-a-credential/` へのリンクがあり、`dist/get-started/embed-in-axum/index.html` にはない。`continuesFrom: 'no-such-page'` に書き換えるとビルドが止まる（確かめたら戻す）。`for i in 1-overview 2-before-you-start 3-issuer-keys-and-certificates 4-configure-the-credential-issuer 5-store-the-claims 6-register-the-wallet 7-issue-a-credential 8-start-from-a-credential-offer; do grep -l "id=\"$i\"" dist/get-started/*/index.html; done` で、§1〜§8 の id が `issue-a-credential` だけに出る（`1-overview` は `protect-an-mcp-server` にも出る）。§9〜§13 は見出しを出さない 1 節のページなので、それぞれのページがあることで確かめる
- 検証: 共通のコマンドと N-2 の確かめ。`grep` で上の HTML を確かめる。ページ数は 94 + 16 = 110

### T2. 仕様の一覧

- 依存: T1（`guides` が T1 のページの slug を使う）
- 対象: `site/src/data/specs.ts`、`site/src/views/SpecList.astro`、`site/src/views/SpecDetail.astro`、`site/src/styles/global.css`、`site/src/i18n/en.ts`、`site/src/i18n/ja.ts`、`site/src/i18n/doc-headings.ts`
- 内容: §4.2、§5.1。F-1〜F-6、F-11。`specs.ts` の `Spec` の型コメントにある「T4 で表示する」（related、guides。以前の計画の名残）を消す
- 完了条件: ビルドとリンク検査が通り、ページ数が 116 になる。`dist/specs/index.html` に `data-filter="vc"` のボタンがあり、`data-vc` を持つ `li` がちょうど 16 個ある。`dist/specs/rfc7636/index.html` に `badge-mcp` と `badge-vc` がある。`dist/specs/rfc9126/index.html`、`rfc9396`、`rfc9449` と `ja/` の同じパスがある。`dist/get-started/dpop/index.html` の `docs/security/rfc9449.md` へのリンクが `/specs/rfc9449/` に向く。§5.1.5 の「古い記述の見つけ方」の `grep` で拾った文が、チェックリストと食い違わないものだけである。ブラウザー（`npm run preview` など）で `/specs/` の 3 つのボタンが F-1 のとおり動く
- 検証: 共通のコマンド、N-2 の確かめ、上の `grep`。ブラウザーでの確認

### T3. ホーム

- 依存: T2（`#credentials` の行が新しい仕様のページに向く）
- 対象: `site/src/views/Home.astro`、`site/src/i18n/en.ts`、`site/src/i18n/ja.ts`
- 内容: §5.3。F-12〜F-14（`guide.pageDescription` を含む）
- 完了条件: ビルドとリンク検査が通る。`dist/index.html` と `dist/ja/index.html` に `id="credentials"` の節があり、`/specs/rfc9126/` など §5.3.2 の 8 つのリンクがある。`#features` のカードが 6 枚で、「Native and browser-based apps」がない。ブラウザーで、幅 375px で `#mcp` と `#credentials` のカードが 1 列、1280px で 2 列になり、どちらの幅でもページに横スクロールが出ず、行の番号の表示（`ISO/IEC 18013-5` など）がカードの外にはみ出さない
- 検証: 共通のコマンドと N-2 の確かめ。ブラウザーでの確認

### T4. 領域の設計書を実装に合わせる

- 依存: T3
- 対象: `docs/design/site/README.md`、`docs/design/changes/site-m2/README.md`（状態を「実装済み」に）
- 内容: site の設計書の次を直す。最終更新の日付。§1 の元文書の一覧に `docs/credential-issuance.md`（§3 の図は `docs/*.md` なので直さない）。§2 と §4.4 の「ビルドを止める」の列挙に、`continuesFrom` の slug がないときを足す。§4.2 のトップ（MCP と Credential Issuer の 2 つの節）、Get started の目次（4 つのグループ）、仕様の一覧（Verifiable credentials のグループのまま、絞り込みが All・Needed for MCP・Needed for credential issuance の 3 つ）。§4.3 の冒頭の元文書の一覧と目次のグループ（4 つ）、「`docs/getting-started.md` のページには Run the server からの続きであることを書く」を `continuesFrom` による注記に置き換える。§4.4 の `vc` とバッジ。§4.6 の 3 番目の規則に `docs/credential-issuance.md` → Issue a Credential
- 完了条件: site の設計書に、F-1〜F-15 の振る舞いと食い違う記述が残らない
- 検証: `cd site && npm run build && npm run check:links`（設計書は `site/` のビルドに入らないが、`docs/` を変えたので CLAUDE.md の確認として走らせる）。設計書を読んで上の項目を確かめる

## 7. 未決事項

なし。
