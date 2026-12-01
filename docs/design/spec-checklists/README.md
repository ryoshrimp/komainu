# 未整備の仕様のチェックリスト 設計書

- 状態: レビュー済み
- 最終更新: 2026-12-01
- 関連: #121（本件）、#35（トラッキング）、#111（設計書の統合。チェックリストの再編は範囲外）、[RFC 9700 checklist](../../security/rfc9700.md)

## 1. 概要

`docs/security/` のチェックリストは、仕様の要件を行ごとに `Met` / `Gap (#n)` などで整理している。README が対応をうたう仕様のうち、RFC 6749、7009、7636、7521 / 7523、8252、9207 にはチェックリストがない。これらを既存の書式で足し、既存のチェックリストの `Gap` などの行とリンクを点検し、対応仕様とチェックリストの索引を置く。コードは変えない（文書だけの変更）。

## 2. 要件

### 2.1 利用者と目的

- komainu の利用者・運用者: 対応している仕様ごとに、何を満たし何が足りないかを一か所で確かめる。
- 開発者: 不足（`Gap`）に Issue があることを確かめ、機能を変えたときに直す行を見つける。

### 2.2 スコープ

- やること:
  - 6 仕様のチェックリスト 6 本（`rfc6749.md`、`rfc7009.md`、`rfc7636.md`、`rfc7523.md`、`rfc8252.md`、`rfc9207.md`。RFC 7521 は `rfc7523.md` に含める）を `docs/security/` に足す
  - 見つかった不足の Issue を起票し、行に番号を書く
  - 既存 13 本のチェックリストの点検（§5.4）
  - 索引 `docs/security/README.md` の追加と、ルートの `README.md` の案内の差し替え
  - JOSE（RFC 7515〜7519、RFC 8725）のチェックリストを扱う Issue の起票
- やらないこと:
  - 既存のチェックリストの再編（列、節、行の並びは変えない）。直してよいのは、行の内容、`Checked on` の箇条への一文、`Status` の定義への値の追加（§5.4 の 5）だけ
  - 既存のチェックリストの `Status` の定義の文言をそろえること
  - `Not implemented` の定義（「no issue tracks it. The requirement is optional.」）を、意図して従わない MUST 系・SHOULD 系の行に合わせて直すこと（ユーザーの判断。行の `Notes` の定型文で説明する）
  - 見つかった不足の修正（Issue に切り出すだけ）
  - JOSE の仕様のチェックリスト（別 Issue）
  - リンクチェックの CI への組み込み
  - 設計書（`docs/design/`）の修正
  - 翻訳（チェックリストは英語だけ）

### 2.3 用語

- **MUST 系**: MUST、MUST NOT、REQUIRED、SHALL、SHALL NOT。
- **SHOULD 系**: SHOULD、SHOULD NOT、RECOMMENDED、NOT RECOMMENDED。
- **MAY 系**: MAY、OPTIONAL。
- **不足**: MUST 系か SHOULD 系の要件を、komainu が全部または一部満たしていないこと。
- **作業日**: そのタスクを行った日（`YYYY-MM-DD`）。以下の例の `2026-12-01` は作業日に読み替える。

### 2.4 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 6 仕様のチェックリストがある | `docs/security/` に §5.2 の 6 ファイルがあり、§5.1 の書式に従う |
| F-2 | 認可サーバーに対する要件を漏れなく載せる | §5.1「載せる要件」に当たる BCP 14 キーワードを含む文の節が、すべてどれかの行の `Section` に出てくる（§6 T1 の検証の手順で確かめる） |
| F-3 | RFC 9700 と重なる要件は書き直さない | §5.1「RFC 9700 と重なる行」の定義に当たる行は、`Notes` が `See §x of the [RFC 9700 checklist](rfc9700.md)`（§x は RFC 9700 の節番号）で始まり、`Status` が rfc9700.md の該当行と同じ |
| F-4 | 不足には開いた Issue がある | 全ファイル（新規・既存）で、不足のある行は `Gap (#n)` か、`Notes` に `The rest is tracked by #n.` を含む `Partially met` で、#n は開いている Issue。例外は、実装しないと決めて閉じた Issue がある不足（§5.4 の 1、§4.2）で、`Not implemented` とし `Notes` を `Not followed on purpose: <理由> (#n, closed).` で始める |
| F-5 | 既存のチェックリストが今の実装と合う | §5.4 の点検を全 13 本に行い、食い違いを直している |
| F-6 | リンク切れがない | `python3 -I docs/design/spec-checklists/check_links.py docs/security/*.md README.md` が終了コード 0 |
| F-7 | 索引で一覧できる | `docs/security/README.md` の表に、`docs/security/` の全チェックリスト（索引自身を除く 19 本）が 1 行ずつ載る。表の下に JOSE が対象外であることと、その Issue 番号を書いた段落がある |
| F-8 | README から索引へ案内する | ルートの `README.md` の 13 本の列挙が、§5.6 の文に置き換わっている |

### 2.5 非機能要件

該当なし（文書だけの変更）。

### 2.6 前提と制約

- チェックリストは英語。設計書と Issue は日本語。
- 既存のチェックリストの書き方（§5.1）に合わせる。手本は [rfc7662.md](../../security/rfc7662.md) と [rfc9700.md](../../security/rfc9700.md)。
- `Notes` の根拠は、コードへの相対リンクと、その中の関数・型の名前で示す。行番号を新しく書かない（ずれるため）。
- 仕様の原文は `https://www.rfc-editor.org/rfc/rfcNNNN.txt` で読む。
- コミットはタスクごとに 1 つ、PR は全タスクで 1 本。

## 3. 全体構成

| 成果物 | 内容 | 配置 | 詳細 |
|---|---|---|---|
| 新規チェックリスト 6 本 | 仕様ごとの要件と komainu の状況 | `docs/security/rfcNNNN.md` | §5.1、§5.2、§5.3 |
| 既存チェックリストの点検 | 行の状態とリンクを今の実装に合わせる | `docs/security/*.md`（既存 13 本） | §5.4 |
| リンクチェッカー | 相対リンクとアンカーの存在を確かめる | `docs/design/spec-checklists/check_links.py` | §5.5 |
| 索引 | 仕様とチェックリストの対応表 | `docs/security/README.md` | §5.6 |
| README の案内 | 索引への案内 | `README.md`（ルート） | §5.6 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| リンクチェック | 標準ライブラリだけの Python スクリプト（本設計書と同じディレクトリ） | 依存を足さずに誰でも再実行できる | lychee / markdown-link-check（導入が要る。CI 化はしない） |

### 3.2 主要な流れ

1 本のチェックリストを書く流れ（T2〜T5 で共通）:

1. 仕様の原文を節ごとに読み、§5.1「載せる要件」に当たる文を拾う。
2. 各要件について、コード（`crates/`）と設計書（`docs/design/`）を読んで `Status` を決める。
3. RFC 9700 と重なる行（§5.1 の定義）は F-3 の形にする。
4. 不足があれば、§4.2 の「起票の前に」に従って既存の Issue を探し、なければ起票する。
5. `check_links.py` を通す。

## 4. コンポーネント間の契約

### 4.1 チェックリストのファイル名と見出し

- ファイル名: `rfc<番号>.md`（小文字、番号だけ）。
- 先頭の見出し: `# RFC <番号> checklist`。RFC 7521 / 7523 は `# RFC 7523 checklist`（導入文で RFC 7521 も扱うと書く）。
- 他のファイルからは、ファイル名だけで参照する（節のアンカーは使わない）。

### 4.2 起票する Issue の形

- 起票の前に: `gh issue list --state all --search "<キーワード>"` で、同じ不足の Issue を探す（このブランチの前のタスクで起票したものも含む）。開いた Issue があればそれを使い、新しく起票しない。実装しないと決めて閉じた Issue（`stateReason` が `NOT_PLANNED`、または本文・コメントにその結論があるもの）があれば、起票せずに `Not implemented` とし、`Notes` を `Not followed on purpose: <理由> (#n, closed).` で始める。`DUPLICATE` で閉じていれば重複先の Issue で判定し直す。
- タイトル: 日本語。何をするかを一文で、仕様の節を括弧で付ける（例: `認可エンドポイントで未知のパラメーターを無視する（RFC 6749 §3.1）`）。満たすかどうかを決めるのが先なら `〜かを決める（RFC 7009 §2.1 SHOULD）` の形。
- 本文:

  ```markdown
  ## 背景

  <どのチェックリストのどの行で見つかったか。今の振る舞い。仕様が求めること（キーワードつき）>

  ## やること

  - [ ] <直すこと、または決めること>
  - [ ] `docs/security/<file>.md` の該当行を直す

  ## 参考

  - `docs/security/<file>.md`
  - <関係するコードのパス>
  - <仕様の節への URL>
  - #121 で見つけた

  🤖 Generated with [Claude Code](https://claude.com/claude-code)
  ```

- ラベル: 仕様違反の振る舞い（MUST 系の不足）は `bug`、SHOULD 系の不足は `enhancement`、満たすかを決めるのが先なら `question`。例外として JOSE の Issue（§5.6）は `documentation`。マイルストーンは付けない。
- 1 Issue に 1 つの不足。同じ原因の行が複数あれば 1 つにまとめ、各行から同じ番号を参照する。
- 起票したら、番号を行に書く。コミット本文には、起票した Issue と使った既存の Issue を 1 行ずつ `Refs #n` の形で書く（例: `Refs #130`）。

## 5. コンポーネント詳細

### 5.1 チェックリストの書式（新規 6 本に共通）

順に次を置く。

1. `# RFC <番号> checklist`
2. 導入の段落: 仕様へのリンクと正式名（イタリック）、仕様が何を定めるかを一文、そして `This page lists the requirements that concern an **authorization server** and says whether komainu meets them.` に当たる文。
3. 箇条書き（この順）:
   - `Checked on: 2026-12-01, against the code at the commit that adds this file.`
   - `Keep it current: a pull request that adds or changes a security feature updates the matching row in the same pull request.`
   - `Design notes: ...`（§5.2 の設計書。チェックリストからのパス `../design/<dir>/README.md` で書く。複数なら並べる）
   - `See also: ...`（§5.2 の関連チェックリスト。`the [RFC 9700 checklist](rfc9700.md)` の形で並べる）
4. `` `Status` is one of: `` と、そのファイルで使う値だけの定義を、下の表の順と文言で箇条書きにする。
5. 表 `| Section | Requirement | Status | Notes |`。
6. 必要なら表の後に `## Notes` を置き、その下に `### §x: <話題>` の節を置く（表の 1 セルに収まらない説明だけ）。使い方の案内が要るなら `## <話題>`（例: `## Using it`）を `## Notes` の後に置いてよい。

Status の値と定義（新規ファイルではこの文言を正とする）:

| 値 | 定義 |
|---|---|
| `Met` | `` `Met`: komainu does it. `Notes` points to the code or to a design document. `` |
| `Met when configured` | `` `Met when configured`: komainu does it only when the operator sets the option named in `Notes`. `` |
| `Partially met` | `` `Partially met`: komainu does part of it. `Notes` says which part. `` |
| `Gap (#n)` | `` `Gap (#n)`: komainu does not do it. Issue #n tracks it. `` |
| `Not implemented` | `` `Not implemented`: komainu does not do it, and no issue tracks it. The requirement is optional. `` |
| `Not applicable` | `` `Not applicable`: the requirement is for a client, a resource server or an operator, or for a feature komainu does not have. `` |

列の書き方:

- `Section`: `§3.1.2` の形。複数なら `§3.1.2, §4.1.3`。他の仕様の節は `RFC 7521 §5.2` のように仕様名を付ける（rfc7523.md では RFC 7523 の節は `§n`、RFC 7521 の節は `RFC 7521 §n`）。節番号のない要件は `—`。
- `Requirement`: キーワードを先に、英語で要約する（`MUST: ...`、`SHOULD NOT: ...`）。パラメーターの要否は `` `token` (REQUIRED) `` のように書く。
- `Status`: 上の表の値。MUST 系・SHOULD 系で一部だけ満たすものは `Partially met` とし、`Notes` の末尾に `The rest is tracked by #n.` と書く。MAY 系で一部だけ満たすものは `Partially met` で Issue は要らない。
- `Notes`: 何で満たしているか（関数・型・設定キー・CLI オプション、応答のステータスとエラーコード）と、仕様より厳しい・緩い点。

載せる要件:

- 認可サーバーが主語の、BCP 14 キーワード（MUST 系・SHOULD 系・MAY 系）を含む要件は全部。
- クライアントやリソースサーバーが主語の要件は、komainu がそれを強制している、または komainu の振る舞いに関わるものだけ `Not applicable` で載せる（例: 「クライアントは `state` を使う SHOULD」は、PKCE 必須で代えていることを書く）。それ以外は表の最後に 1 行 `| — | Client and resource server requirements not listed above | Not applicable | ... |` とまとめる。
- komainu が対応していない機能の要件（暗黙グラント、パスワードグラントなど）は、機能ごとに 1 行の `Not applicable` にまとめる。

RFC 9700 と重なる行:

- 定義: rfc9700.md の表に、`Section` 列でその仕様の同じ節を挙げている行（例: `RFC 6749 §4.1.2`）があるか、同じ主語（認可サーバー）に同じ義務を課している行がある要件。rfc9700.md の行が認可サーバーの義務を含んでいれば（クライアントの義務とまとめた行、例えば §2.1, §4.7 の CSRF の行も）重なるとする。認可サーバーの義務を含まない行（§2.1, §4.4 の「Client MUST prevent mix-up」など）とは重ならない。rfc9700.md の行が要件の一部しか扱っていなければ（§4.16 は CSP を足しているが RFC 6749 §10.13 の範囲は同じ、など）、扱っている部分について重なるとし、残りは中身を書く。
- 重なる行は F-3 の形にする。rfc9700.md の 1 行が複数の要件をまとめていても、新規側は要件ごとに 1 行にし、どれも同じ rfc9700 の行を指す。
- `Status` は rfc9700.md の行に合わせる。rfc9700.md の値が実装と合わないと気づいたら、新規側に合わせず、報告（§5.4 の 6）に挙げる（rfc9700.md は T1 で点検済みのため、原則として起きない）。
- 重ならない行は、ほかの行と同じく中身を書き、必要なら `Notes` の末尾で `See also §x of the [RFC 9700 checklist](rfc9700.md).` と添える。

### 5.2 新規 6 本の範囲

範囲は、付録と IANA Considerations と参考文献を除く全節。

| ファイル | 仕様 | Design notes（`../design/` の下） | See also | RFC 9700 と重なる要件の例 |
|---|---|---|---|---|
| `rfc6749.md` | RFC 6749 | `authorization-server`、`security-bcp` | rfc9700、rfc7636、rfc8252、rfc7009、rfc6750 | §3.1.2（リダイレクト URI の一致）、§4.1.2（コードの一回限りと再利用時の失効）、§10.4（リフレッシュトークン）、§10.12（CSRF）、§10.13（クリックジャッキング）、§10.15（オープンリダイレクタ） |
| `rfc7009.md` | RFC 7009 | `token-revocation` | rfc6749、rfc7662、rfc8414、rfc10017 | なし |
| `rfc7636.md` | RFC 7636 | `pkce`、`framing-and-pkce-reuse` | rfc9700、rfc6749 | PKCE の必須化と検証（rfc9700.md の §2.1.1 / §4.5.3.1 / §4.8.2 / §4.7.1 の行） |
| `rfc7523.md` | RFC 7521、RFC 7523 | `assertion`、`jwt-bearer-mark-used` | rfc9700、rfc6749、rfc8414、rfc9068、client-id-metadata-document | 非対称のクライアント認証（rfc9700.md の §2.5 の行） |
| `rfc8252.md` | RFC 8252 | `native-apps`、`private-use-redirect-schemes` | rfc9700、rfc7636、rfc6749 | ループバックのポート（§2.1 / §4.1.3 の行）、`http` のリダイレクト URI（§2.6 の行） |
| `rfc9207.md` | RFC 9207 | `authorization-response-iss` | rfc9700、rfc8414 | なし（rfc9700.md の §4.4 の行はクライアントが主語。`Notes` の末尾で参照するだけ） |

例の列は手がかりで、全部ではない。§5.1 の定義に当たる行はすべて F-3 の形にする。

### 5.3 新規チェックリストで確かめること（手がかり）

README の「What is supported」にあることも、コードで根拠を確かめてから `Met` にする。次は見落としやすいので、必ず行を割く。

- RFC 6749: 認可エンドポイントの未知のパラメーターの扱い（§3.1）、パラメーターの重複（§3.1、§3.2）、`redirect_uri` を省いたときの扱い（§3.1.2.3、§4.1.3）、`scope` の既定値と、要求と違う `scope` を出したときの応答の `scope`（§3.3、§5.1）、トークン応答の `Cache-Control: no-store`（§5.1）、エラー応答の形（§4.1.2.1、§5.2）、`client_credentials` でリフレッシュトークンを出さないこと（§4.4.3）、TLS（§1.6、§3.1、§3.2。運用者の責任なら `Not applicable`）、トークンやコードの推測への対策（§10.10）。
- RFC 7009: 無効なトークンにも `200`（§2.2）、`unsupported_token_type`（§2.2.1）、`token_type_hint`（§2.1）、他のクライアントのトークンの扱い（§2.1）、CORS（§2.1、§5）。
- RFC 7636: `code_verifier` の長さと文字（§4.1）、`plain` を受け付けないこと（§4.2、§4.3）、`code_challenge` の形、比較（§4.6）、エラー（§4.4.1）。
- RFC 7523: `iss` / `sub` / `aud` / `exp` / `nbf` / `iat` / `jti` の検証（§3）、`aud` に入れてよい値、時計のずれ、`jti` の再利用防止、署名の検証、`client_assertion_type`（§2.2）、エラー（§3.1、`invalid_grant` と `invalid_client`）、RFC 7521 §4.2 の `client_id` との整合。
- RFC 8252: ループバック（§7.3）、プライベートユース（§7.1）、claimed `https`（§7.2）、埋め込みユーザーエージェント（§8.12）、公開クライアントの扱い（§8.4〜§8.6）。
- RFC 9207: 成功とエラーの両方の応答に `iss`（§2）、`iss` の値がメタデータの `issuer` と一致（§2）、メタデータの `authorization_response_iss_parameter_supported`（§3）。

### 5.4 既存 13 本の点検

対象: `client-id-metadata-document.md`、`mcp-authorization.md`、`rfc10017.md`、`rfc6750.md`、`rfc7591.md`、`rfc7592.md`、`rfc7662.md`、`rfc8414.md`、`rfc8707.md`、`rfc9068.md`、`rfc9700.md`、`rfc9701.md`、`rfc9728.md`（すべて `docs/security/` の下）。

各ファイルで次を行う。

1. `Gap (#n)` の行: `gh issue view n --json state,stateReason` で状態を見る。
   - 開いている: コードを見て、まだ満たしていないことを確かめる。すでに満たしていれば `Met` にし、Issue に「#121 の点検で満たしていることを確かめた」とコメントする（閉じるのはユーザーに任せる）。
   - 閉じていて、満たしている: `Met` にし、`Notes` を根拠に書き換える。
   - 閉じていて、満たしていない（実装しないと決めた）: `Not implemented` にし、`Notes` を `Not followed on purpose: <Issue の結論> (#n, closed).` で始める。MUST 系・SHOULD 系でもこの扱いにする（`Not implemented` の定義の文言は変えない）。
   - `stateReason` が `DUPLICATE`: 重複先の Issue に付け替えて、この 1 の判定をやり直す。
2. `Partially met`、`Not implemented`、`Met when configured` の行: `Notes` の記述（設定キー、CLI オプション、関数名、振る舞い）がコードと合うかを確かめ、違えば直す。
   - `Not implemented` で MUST 系・SHOULD 系のもの（1 の例外を除く）は、§4.2 で起票して `Gap (#n)` にする。
   - `Partially met` で MUST 系・SHOULD 系のもののうち、足りない部分に Issue がなければ起票し、`Notes` の末尾に `The rest is tracked by #n.` と書く。
3. 全行のリンク: `check_links.py` で切れを洗い出して直す。あわせて、`Notes` が名前で挙げている関数・型・定数が、リンク先のファイル（なければ `crates/` 全体）に今もあるかを `grep` で確かめ、移動・改名されていれば直す。`[client.rs:1154]` のように行番号をリンク文字列に書いている箇所は、行番号が指す項目を確かめ、ずれていれば今の行番号に直す。
4. `Checked on` の箇条の末尾に、次の形の一文を足す（日付そのものは変えない）。`<値>` には、そのファイルの表で使っている値のうち `Gap`、`Partially met`、`Not implemented`、`Met when configured` を、この順に挙げる。
   - 値が 2 つ以上: `The rows marked Gap, Not implemented and Met when configured, and all links, were re-checked on 2026-12-01.`（最後の 2 つを `and` でつなぎ、ほかはコンマ）
   - 値が 1 つ: `The rows marked Gap, and all links, were re-checked on 2026-12-01.`
   - 値がない: `All links were re-checked on 2026-12-01.`
5. 1〜2 で、そのファイルの `Status` の定義にない値を行に使ったら、定義の箇条書きの末尾（rfc7592.md のように 1 文で並べているファイルでは、その文の列挙の末尾）に、§5.1 の文言でその値を足す。既存の定義の文言や順は変えない。
6. 報告: 直した行、起票した Issue、`Not implemented` にした閉じた Issue、rfc9700.md と食い違う点は、コミット本文と PR 本文の「点検の結果」の節に列挙する。

### 5.5 リンクチェッカー `check_links.py`

- 置き場所: `docs/design/spec-checklists/check_links.py`（この設計書と一緒に追加済み）。
- 使い方: `python3 -I docs/design/spec-checklists/check_links.py <Markdown ファイル>...`。引数がなければ使い方を出して終了コード 1。
- 振る舞い: 各ファイルのコードブロックとインラインコードの外にある `](target)` を拾い、スキーム付き（`https:` など）を除いて、`target` のパスがファイルからの相対で存在するか、`#fragment` があればリンク先の Markdown の ATX 見出し（`#` で始まる行。コードブロックの中は除く）から作ったアンカーにあるかを確かめる。問題があれば `<file>:<line>: missing <target>` または `<file>:<line>: no anchor <target>` を出し、終了コード 1。なければ何も出さず 0。
- アンカーの作り方: 小文字にし、バッククォートを除き、英数字・`_`・`-`・空白以外を除き、空白を `-` にする。同じアンカーが続けば `-1`、`-2` を付ける。GitHub の規則の近似。
- コードブロック: 開いた記号（```` ``` ```` か `~~~`）と同じ文字で、同じ長さ以上の行でだけ閉じる。
- 限界: 外部 URL、`file.rs:NNN` の行番号、`Notes` の関数名、setext 見出し、HTML の `id`、参照形式のリンク（`[x]: path`）、`](<...>)` 形式、`%` エンコードは確かめない。既存のチェックリストはこれらを使っていない。

### 5.6 索引とルートの README

`docs/security/README.md`（英語）:

```markdown
# Security checklists

One checklist per specification that komainu supports. Each one lists the requirements of the
specification, says whether komainu meets them, and links every gap to an issue.

| Specification | Checklist | Side | Open gaps |
|---|---|---|---|
| RFC 6749, OAuth 2.0 | [rfc6749.md](rfc6749.md) | Authorization server | #n, #m |
| ... | ... | ... | — |

Not covered: the JOSE specifications (RFC 7515 to RFC 7519) and the JWT BCP (RFC 8725), which
`komainu-jose` builds on. Issue #n tracks a checklist for them.
```

- 行の順: RFC は番号順、その後にドラフト（Client ID Metadata Document）、最後に MCP の認可仕様。
- `Specification`: 仕様番号と短い名前（例: `RFC 7009, Token Revocation`、`RFC 7521 and RFC 7523, JWT assertions`）。ドラフトは `OAuth Client ID Metadata Document (draft-ietf-oauth-client-id-metadata-document-03)`、MCP は `MCP authorization (version 2026-07-28)`。
- `Side`: 次のとおり。
  - `Resource server`: rfc6750.md、rfc9728.md
  - `Authorization server and resource server`: mcp-authorization.md
  - `Authorization server`: 残りの 16 本
- `Open gaps`: そのファイルの表の `Gap (#n)` の #n と、`Partially met` の行の `The rest is tracked by #n.` の #n を、重複なく昇順に `#2, #59` の形で。なければ `—`。表の外の節（mcp-authorization.md の `## Known gaps` など）や、ほかの値の行の `Notes` が挙げる Issue は含めない。
- JOSE の Issue は T6 で §4.2 の形で起票する（タイトル: `JOSE の仕様（RFC 7515〜7519）と JWT BCP（RFC 8725）のチェックリストを足す`、ラベル `documentation`）。本文は §4.2 のひな形のうち、`## 背景` を「#121 で JOSE の仕様をチェックリストの対象から外し、別に扱うことにした。`komainu-jose` の土台で、README の対応一覧には出ていない」とし、`## やること` を「RFC 7515〜7519 と RFC 8725 のチェックリストを足す」「`docs/security/README.md` の Not covered の段落を表の行に置き換える」の 2 つにする。`## 参考` は `docs/security/README.md`、`crates/jose/`、#121 にする。

ルートの `README.md`: 「See [docs/security/rfc9700.md]...」で始まり「specification (version 2026-07-28).」で終わる段落を、次に置き換える。

```markdown
See [docs/security/](docs/security/README.md) for one checklist per supported specification:
which requirements komainu meets, and an issue for each one it does not. Start with
[docs/security/rfc9700.md](docs/security/rfc9700.md) for how komainu measures up against
RFC 9700 (OAuth 2.0 Security Best Current Practice).
```

README の他の箇所にある個別のチェックリストへのリンク（DCR、CIMD、JWT、RFC 8707 の節など）はそのまま残す。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
  T1 --> T3
  T1 --> T4
  T1 --> T5
  T2 --> T6
  T3 --> T6
  T4 --> T6
  T5 --> T6
```

T1 を先に行う（rfc9700.md の点検を済ませてから、F-3 で rfc9700.md の値に合わせるため）。T2〜T5 は順に 1 つずつ行い、起票の前に §4.2 のとおり既存の Issue を探して重複を避ける。

### T1. 既存 13 本の点検

- 依存: なし
- 対象: §5.4 の 13 ファイル
- 内容: §5.4 の 1〜6。F-4、F-5、F-6。
- 完了条件: 13 本すべての `Checked on` の箇条に §5.4 の 4 の一文がある。表の `Gap (#n)` の #n がすべて開いている。MUST 系・SHOULD 系の `Not implemented` は、§5.4 の 1 の例外（`Notes` に閉じた Issue の番号がある）だけ。
- 検証（リポジトリのルートで実行）:
  - `F="client-id-metadata-document mcp-authorization rfc10017 rfc6750 rfc7591 rfc7592 rfc7662 rfc8414 rfc8707 rfc9068 rfc9700 rfc9701 rfc9728"; P=$(for f in $F; do echo docs/security/$f.md; done)`
  - `python3 -I docs/design/spec-checklists/check_links.py $P` が 0。
  - `grep -L 're-checked on' $P` が何も出さない。
  - `grep -ho 'Gap (#[0-9]*)' $P | grep -o '[0-9]*' | sort -un | xargs -I{} gh issue view {} --json number,state -q '"\(.number) \(.state)"'` に `CLOSED` がない。
  - `grep -n '| Not implemented |' $P` の各行の `Requirement` に MUST 系・SHOULD 系のキーワードがあれば、その行の `Notes` に閉じた Issue の番号があることを目で確かめる。

### T2. RFC 6749 のチェックリスト

- 依存: T1
- 対象: `docs/security/rfc6749.md`（新規）
- 内容: §5.1、§5.2、§5.3 に従って書く。不足は §4.2 で起票する。F-1〜F-4、F-6。
- 完了条件: F-2〜F-4 を満たす。
- 検証:
  - `python3 -I docs/design/spec-checklists/check_links.py docs/security/rfc6749.md` が 0。
  - F-2: `curl -s https://www.rfc-editor.org/rfc/rfc6749.txt` から、BCP 14 キーワード（大文字）を含む行がある節の番号を拾い（節の見出しは行頭の `数字.数字... 見出し`）、その節の要件のうち §5.1「載せる要件」に当たるものが、チェックリストのどれかの行の `Section` に出てくるかを一つずつ突き合わせる。載せないと判断した節（主語がクライアントだけ、など）は、コミット本文に節番号と理由を一行ずつ書く。
  - F-3: 重なる行の `Status` を rfc9700.md の該当行と見比べる。
  - F-4: `grep -o '#[0-9]*' docs/security/rfc6749.md | sort -u` の番号がすべて開いていることを `gh issue view` で確かめる（`Not implemented` の行の閉じた Issue を除く）。

### T3. RFC 7636 と RFC 8252 のチェックリスト

- 依存: T1
- 対象: `docs/security/rfc7636.md`、`docs/security/rfc8252.md`（新規）
- 内容: T2 と同じ。F-1〜F-4、F-6。
- 完了条件・検証: T2 と同じ（2 ファイル、それぞれの RFC の原文で F-2 を突き合わせる）。

### T4. RFC 7009 と RFC 9207 のチェックリスト

- 依存: T1
- 対象: `docs/security/rfc7009.md`、`docs/security/rfc9207.md`（新規）
- 内容: T2 と同じ。F-1〜F-4、F-6（どちらも RFC 9700 と重なる行はない見込みだが、§5.1 の定義に当たる行があれば F-3 の形にする）。
- 完了条件・検証: T2 と同じ（2 ファイル）。

### T5. RFC 7521 / RFC 7523 のチェックリスト

- 依存: T1
- 対象: `docs/security/rfc7523.md`（新規）
- 内容: T2 と同じ。RFC 7521 の要件は `Section` に `RFC 7521 §n` と書く。F-1〜F-4、F-6。
- 完了条件・検証: T2 と同じ（F-2 は RFC 7521 と RFC 7523 の両方の原文で突き合わせる）。

### T6. 索引、README の案内、JOSE の Issue

- 依存: T2〜T5
- 対象: `docs/security/README.md`（新規）、`README.md`
- 内容: §5.6。JOSE の Issue を起票する。F-7、F-8。
- 完了条件: 索引の表に 19 行と、JOSE の段落がある。各行の `Open gaps` が §5.6 の定義どおり。ルートの README の段落が置き換わっている。
- 検証:
  - `python3 -I docs/design/spec-checklists/check_links.py docs/security/*.md README.md` が 0。
  - `ls docs/security/*.md | grep -vc README.md` と `grep -c '^| .*| \[[a-z0-9-]*\.md\](' docs/security/README.md` がともに 19。
  - 各ファイルについて `{ grep -o 'Gap (#[0-9]*)' F; grep '| Partially met |' F | grep -o 'tracked by #[0-9]*'; } | grep -o '[0-9]*' | sort -un` の結果が、索引のその行の `Open gaps` と一致する。
  - `grep -c 'docs/security/rfc' README.md` が 7（他の節の 6 行と、新しい段落の rfc9700 の 1 行。作業前は 17）。

## 7. 未決事項

なし。
