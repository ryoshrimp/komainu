# 適合テストのブラウザ操作で通らない 5 モジュールの扱い 設計書

- 状態: レビュー済み
- 最終更新: 2026-12-07
- 関連: [#197](https://github.com/ryoshrimp/komainu/issues/197)、[#202](https://github.com/ryoshrimp/komainu/issues/202)、トラッキング [#39](https://github.com/ryoshrimp/komainu/issues/39)・[#35](https://github.com/ryoshrimp/komainu/issues/35)、[changes/conformance-vci-test-setup](../conformance-vci-test-setup/README.md)、[docs/conformance/oid4vci.md](../../../conformance/oid4vci.md)、FAPI 2.0 Security Profile（Final）5.3.2.2 Note 3、OpenID Foundation の認定の手順（<https://openid.net/certification/connect_op_testing/>、<https://openid.net/certification/certification-fapi_op_testing/>）

## 1. 概要

OpenID4VCI の適合テスト（`conformance/vci/`、スイート `release-v5.3.5`）では、ログインと同意をスクリプトのブラウザ操作で自動にしている。実行 [47740920605](https://github.com/ryoshrimp/komainu/actions/runs/47740920605)（develop、`2d183a4`、2026-12-07）では、4 プランとも 63 モジュール中 57 が合格、1 が想定どおりのスキップ、5 が失敗だった。失敗の 5 つはどれもブラウザ操作の設定が原因である。このうち 4 つは、モジュールごとのブラウザ設定（スイートの `override`）とテスト用クライアントの同意画面で通す。残る 1 つは komainu の振る舞い（`request_uri` を認可ページの読み込み時に消す）が原因なので、ブラウザ設定だけ直して失敗を残し、[#202](https://github.com/ryoshrimp/komainu/issues/202) で扱う。komainu 本体（`crates/`）は変えない。

## 2. 要件

### 2.1 利用者と目的

komainu のメンテナー。`conformance/vci/run.sh` と毎週のワークフロー `Conformance (OID4VCI)` で、komainu の振る舞いに問題のないモジュールを通し、残る失敗を komainu の問題（#202）だけにする。認定を申請するときに、公開スイートでどのモジュールに手作業が要るかを文書で分かるようにする。

### 2.2 スコープ

- やること
  - `run.sh` が作る 2 つのテスト用クライアントから `--skip-consent` を外す。拒否用のユーザー `bob` を作る。
  - `conformance/vci/plans/haip.json` の共通のブラウザ設定の同意のタスク（`Allow`）の `match` を、実際の同意画面の URL（`/authorize` と `/authorize/resume`）に合うよう直す。
  - `haip.json` に `override` を足し、次の 5 モジュールのブラウザ設定を差し替える（§4.2）。
    - `fapi2-security-profile-final-user-rejects-authentication`: `bob` でログインして同意を拒む（2 つ目のクライアントではセッションが残るので同意画面だけ）。
    - `fapi2-security-profile-final-par-attempt-reuse-request_uri`: 1 回目は通常どおり、2 回目はエラーページを取り込む。
    - `fapi2-security-profile-final-par-attempt-to-use-expired-request_uri`: エラーページを取り込む。
    - `fapi2-security-profile-final-par-attempt-to-use-request_uri-for-different-client`: エラーページを取り込む。
    - `fapi2-security-profile-final-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds`: 1 回目はログイン画面を開くだけ、2 回目は通常どおり。
  - 手元で `run.sh all` を走らせ、その結果と実行 47740920605 の結果で `docs/conformance/oid4vci.md` の Known failures を書き直す。公開スイートでの手作業と認定の条件を書き足す。CHANGELOG と設計書の索引を直す。
- やらないこと
  - komainu 本体（`crates/`）の変更。`request_uri` を一度しか使わせない強制を認可の時点に移すのは [#202](https://github.com/ryoshrimp/komainu/issues/202) で行う。
  - `par-ensure-reused-request-uri-prior-to-auth-completion-succeeds` のエラーページの取り込みと、`expected-failures.json` への追加。komainu が意図した振る舞いではないので、#202 が片づくまで失敗として見えるようにしておく（ワークフローはこの 1 モジュールの分だけ赤いまま）。
  - ワークフロー `.github/workflows/conformance-vci.yml`、`expected-skips.json`、`expected-failures.json`、`lib/` 配下のスクリプトの変更。
  - 共通のブラウザ設定に「エラーページを取り込む」任意のタスクを足すこと。予期しないエラーページまで REVIEW で通ってしまうので、モジュールごとの `override` に限る。
  - 公開スイートでの認定の実行。

### 2.3 機能要件

各受け入れ条件は、T2 の手元の実行（`run.sh all`）の 4 プランすべてで確かめる。モジュールの結果は `<plan>.log` の `Test [1:n] <モジュール名> ... - result <結果>` の行で、条件の FAILURE・WARNING は同じログの「Unexpected failure / warning」と書き出した zip で見る。

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 同意を拒むモジュールが通る | `fapi2-security-profile-final-user-rejects-authentication` が `FINISHED`・`PASSED` になる。`EnsureErrorFromAuthorizationEndpointResponse`・`ExpectAccessDeniedErrorFromAuthorizationEndpointDueToUserRejectingRequest` の FAILURE と `CheckForUnexpectedParametersInErrorResponseFromAuthorizationEndpoint` の WARNING が 0 件になる。書き出したログで、`Deny` のタスクの `browser: complete` が 2 回（1 つ目と 2 つ目のクライアント）ある |
| F-2 | `request_uri` のエラーページを出す 3 モジュールが通る | `fapi2-security-profile-final-par-attempt-reuse-request_uri`、`fapi2-security-profile-final-par-attempt-to-use-expired-request_uri`、`fapi2-security-profile-final-par-attempt-to-use-request_uri-for-different-client` が `FINISHED`・`REVIEW` になり、FAILURE と WARNING が 0 件。書き出したログに msg が `Updated placeholder from scripted browser`（src `BROWSER`）のエントリがある |
| F-3 | 2 回目の訪問でログインする設定になる | `fapi2-security-profile-final-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds` の書き出したログで、1 件目の `Scripted browser HTTP request` の後、最初の `browser: complete` の task が `Show the login page without signing in` で、2 件目の `Scripted browser HTTP request`（2 回目の訪問）までに `browser: text` がない。komainu が 2 回目にエラーページを出すので、結果は status `INTERRUPTED`・result `FAILED`（エラーページに合った `Allow` のタスクで `button[value=approve]` が見つからない WebRunner の失敗）のままでよい。"The user was authenticated on the initial visit to login page" の例外が出ない |
| F-4 | ほかのモジュールの結果が変わらない | 上の 5 モジュール以外の 58 モジュールの結果が実行 47740920605 と同じ（57 が `PASSED`、`oid4vci-1_0-issuer-metadata-test-signed` が想定どおり `SKIPPED`）。`haip-sdjwt-wallet` と `haip-mdoc-wallet` の書き出したログ全体で、`Allow` のタスクの `browser: complete` が 1 件以上ある（同意画面が出て自動で許可された証拠）。`run.sh all` ではデータベースがプランの間で引き継がれるので、`haip-sdjwt-issuer` と `haip-mdoc-issuer` では 0 件でよい |
| F-5 | プラン全体の結果 | 各プランの `run-test-plan.py` の要約で、想定外の失敗が `par-ensure-reused-request-uri-prior-to-auth-completion-succeeds` のものだけ、想定外の警告とスキップが 0 件。`run.sh all` の終了コードは 1 |
| F-6 | 文書が実行結果と一致する | `docs/conformance/oid4vci.md` の Known failures に、実行 47740920605 の結果（変更前）、T2 の手元の実行の日付と結果（変更後）、残る 1 モジュールと #202 へのリンクがある。"not re-run yet" と #197 を理由に赤いという記述がない |
| F-7 | 公開スイートでの手作業が分かる | `docs/conformance/oid4vci.md` の "Run it against the public suite" に、クッキーを消してから拒否するユーザーで同意を拒むモジュールと、エラーページのスクリーンショットを上げる 4 モジュール（`ensure-reused` は #202 まで）が書いてあり、認定には result `FAILED` と status `INTERRUPTED` のないことが要ると書いてある |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 実行時間 | 各プランの所要時間が、実行 47740920605 の同じプランから 2 分以上延びない（環境の差を見込んだ緩い基準） | 比較元は CI の artifact `conformance-vci-<plan>` の `<plan>.log`、比較先は手元の `<plan>.log`。どちらも `Overall totals` の行の秒数 |
| N-2 | 秘密 | `bob` のパスワードはテスト用の固定値で、`alice` と同じく `run.sh` にだけ書く | レビュー |

### 2.5 前提と制約

- スイートは `release-v5.3.5`（`conformance/vci/versions.env`）。次の振る舞いはこの版のソースで確かめた。
  - プラン設定の最上位の `override` は、キーがモジュール名（`test-name`）のオブジェクトで、そのモジュールを作るときに中のキー（ここでは `browser`）が最上位を置き換える（`DBTestPlanService`）。`browser` の配列は丸ごと置き換わり、共通の設定とは混ざらない。
  - ブラウザ操作（`BrowserControl`）は、URL が `browser` の要素の `match`（`*` だけのグロブ）に合う最初の要素の `tasks` を実行する。driver は訪問（WebRunner）ごとに新しいが、クッキー（`CookieManager`）は同じモジュールの中の訪問すべてで共有される。そのため、同じモジュールの 2 回目以降の訪問では komainu のログインセッションが残っている。`match-limit` を持つ要素は、合うたびに 1 減り、0 になると飛ばされる。この値はモジュールごとの設定の中で減る。
  - タスクは順に実行される。各タスクの `match` が今の URL に合わないとき、`optional: true` なら飛ばされ、そうでなければ WebRunner の失敗になる。
  - `["wait", <要素の種類>, <セレクター>, <秒>, <正規表現>, "update-image-placeholder"]` は、要素の文字列が正規表現に合うまで待ち、そのページをモジュールのプレースホルダー（エラーページのスクリーンショットの欄）に入れる。プレースホルダーがすべて埋まると、モジュールは終わる。REVIEW の条件があれば結果は `REVIEW` になる。
  - `run-test-plan.py` は `REVIEW` を想定外の結果として数えない。
- komainu の画面（`crates/http`）。
  - `/authorize` は、ログインセッションがなければ `https://komainu.test/login?request_id=...` にリダイレクトする。ログインの送信の後は `https://komainu.test/authorize/resume?request_id=...` に移り、同意が要れば同意画面をこの URL で出す。ログインセッションがあれば、`/authorize` の応答として同意画面をその場で出す（URL は `https://komainu.test/authorize?...`）。`/consent` という URL はなく、今の共通設定の `Allow` のタスクの `match`（`https://komainu.test/consent*`）は一度も合っていない。
  - 同意画面のボタンは `button[name=decision][value=approve]`（Allow）と `button[name=decision][value=deny]`（Deny）。Deny は `error=access_denied`、`error_description`、`state`、`iss` をクライアントの `redirect_uri`（登録したクエリを含む）へ 303 で返す。
  - 機密クライアントへの同意は（ユーザー、クライアント）ごとに、同意した scope の和集合として記憶され、記憶された同意が要求の scope を覆えば画面を出さない。そのため alice の同意画面は、（ユーザー、クライアント）ごとに、まだ同意していない scope を初めて要求したときに出る。`run.sh` はプランの間でデータベースを作り直さないので、`run.sh all`（`haip-sdjwt-wallet`、`haip-sdjwt-issuer`、`haip-mdoc-wallet`、`haip-mdoc-issuer` の順）では、その形式（scope）の最初のプランでだけ出る。CI はプランごとに別のジョブなので、どのプランでも出る。拒否は記憶しない。
  - `request_uri` が無効、期限切れ、使用済み、別のクライアントのものなら、リダイレクトせずにエラーページ（HTTP 400、`<title>Error</title>`、`<main>` の中に "The request_uri is invalid, expired or already used."）を出す。
  - `request_uri` は `/authorize` が受け取った時点で消える（`take_pushed`）。#202 が直すまで、同じ `request_uri` の 2 回目の訪問はいつもエラーページになる。
- 認定（OpenID Foundation の手順）: result が `FAILED` のモジュール、または status が `INTERRUPTED` のモジュールがあると認定できない。PASSED、REVIEW、WARNING、SKIPPED は認められる。エラーページが想定どおりなら、そのスクリーンショットを公開スイート（www.certification.openid.net）のログの画面から上げる。認定の申請は公開スイートの "Publish for certification" で作るので、手元の実行の REVIEW（スクリプトが取り込んだページ）は認定には使わない。

## 3. 全体構成

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| `run.sh` | テスト用のユーザーとクライアントを komainu の CLI で作る | `conformance/vci/run.sh` | §4.1 |
| プラン設定 | スイートに渡す設定。共通と、モジュールごとのブラウザ操作 | `conformance/vci/plans/haip.json` | §4.2 |
| 手順書 | 実行結果と、公開スイートでの手作業 | `docs/conformance/oid4vci.md` | §4.3 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| 同意の拒否 | 同意画面を出し、拒否用のユーザーで Deny | komainu 本体を変えずに済む。拒否は記憶されないので、2 つのクライアントの両方で画面が出る | ログイン画面にキャンセルを足す（本体の変更で範囲が広い）、手作業だけにする（ジョブが赤いまま） |
| エラーページの取り込み | モジュールごとの `override` | 予期しないエラーページで他のモジュールが REVIEW になって見逃されるのを防ぐ | 共通の設定に任意のタスクを足す |
| 同じ URL の 1 回目と 2 回目 | `match-limit: 1` の要素を先に置く | スイートの仕組みだけで書ける | — |

### 3.2 主要な流れ

- 通常のモジュール: 最初の訪問は `/authorize` → `/login`（`Sign in`: alice）→ `/authorize/resume`。同じモジュールの 2 回目以降の訪問（2 つ目のクライアントなど）はセッションが残っているので `/login` を通らず、`/authorize` の応答がそのまま同意画面かコールバックになる。同意画面（まだ同意していない scope のときだけ）は `Allow` が押す。最後にコールバック（`Verify Complete`）。
- `user-rejects-authentication`: 1 つ目のクライアントでは `/authorize` → `/login`（bob）→ `/authorize/resume`（同意画面。Deny）→ コールバック（`error=access_denied`）。2 つ目のクライアントでは bob のセッションが残っているので `/authorize`（同意画面。Deny）→ コールバック。
- `par-attempt-reuse-request_uri`: 1 回目は通常の流れ。2 回目は同じ `request_uri` で `/authorize` → エラーページ → 取り込み → REVIEW で終了。
- `par-attempt-to-use-expired-request_uri`・`par-attempt-to-use-request_uri-for-different-client`: `/authorize` → エラーページ → 取り込み → REVIEW で終了。
- `par-ensure-reused-request-uri-prior-to-auth-completion-succeeds`: 1 回目は `/authorize` → `/login` を開いて止まる（ログインしないのでセッションはできない）。2 回目は同じ URL で通常の流れ。今の komainu では 2 回目の `/authorize` がエラーページになり、そこに合った `Allow` のタスクが承認ボタンを見つけられずに失敗する（#202）。

## 4. コンポーネント間の契約

### 4.1 テスト用のユーザーとクライアント（`run.sh`）

- ユーザー: 今の `alice` に加えて、`printf 'bob-password\n' | kcli user create bob` で `bob` を作る。`bob` には `credential-data` を設定しない。
- クライアント: `komainu-conformance-1`・`komainu-conformance-2` の `client create` から `--skip-consent` だけを外す。他の引数は変えない。
- 置き場所: `stage="prepare komainu"` の中、`alice` を作る行の直後に `bob` を作る行を置く。

### 4.2 プラン設定（`plans/haip.json`）

共通の `browser` の `Allow` のタスクの `match` を `https://komainu.test/authorize*` にする（`optional: true` とコマンドは変えない）。このグロブは `/authorize?...`（セッションがあるときの同意画面）と `/authorize/resume?...`（ログイン直後の同意画面）の両方に合う。同意が要らなければその時点で URL はコールバックなので、`optional` で飛ばされる。他の共通の設定は変えない。

最上位（`"options"` の後）に `override` を足す。中身は次のとおりで、`@alias@` は `render.py` が埋める。モジュール名とタスク名、コマンドはこのとおりに書く。

```json
"override": {
  "fapi2-security-profile-final-user-rejects-authentication": {
    "browser": [
      {
        "match": "https://komainu.test/authorize*",
        "tasks": [
          {
            "task": "Sign in as the user who denies",
            "match": "https://komainu.test/login*",
            "optional": true,
            "commands": [
              ["text", "name", "username", "bob"],
              ["text", "name", "password", "bob-password"],
              ["click", "css", "button[type=submit]"]
            ]
          },
          {
            "task": "Deny",
            "match": "https://komainu.test/authorize*",
            "commands": [
              ["click", "css", "button[value=deny]"]
            ]
          },
          {
            "task": "Verify Complete",
            "match": "https://*/test/a/@alias@/callback*",
            "commands": [
              ["wait", "id", "submission_complete", 10]
            ]
          }
        ]
      }
    ]
  },
  "fapi2-security-profile-final-par-attempt-reuse-request_uri": {
    "browser": [
      { "match": "https://komainu.test/authorize*", "match-limit": 1, "tasks": <共通の tasks と同じ 3 つ> },
      { "match": "https://komainu.test/authorize*", "tasks": [ <エラーページの取り込み> ] }
    ]
  },
  "fapi2-security-profile-final-par-attempt-to-use-expired-request_uri": {
    "browser": [
      { "match": "https://komainu.test/authorize*", "tasks": [ <エラーページの取り込み> ] }
    ]
  },
  "fapi2-security-profile-final-par-attempt-to-use-request_uri-for-different-client": {
    "browser": [
      { "match": "https://komainu.test/authorize*", "tasks": [ <エラーページの取り込み> ] }
    ]
  },
  "fapi2-security-profile-final-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds": {
    "browser": [
      {
        "match": "https://komainu.test/authorize*",
        "match-limit": 1,
        "tasks": [
          {
            "task": "Show the login page without signing in",
            "match": "https://komainu.test/login*",
            "commands": [
              ["wait", "name", "username", 10]
            ]
          }
        ]
      },
      { "match": "https://komainu.test/authorize*", "tasks": <共通の tasks と同じ 3 つ> }
    ]
  }
}
```

- `<共通の tasks と同じ 3 つ>`: 共通の `browser[0].tasks`（`Sign in`・`Allow`・`Verify Complete`、`Allow` の `match` は直した後のもの）をそのまま書き写す。JSON に参照の仕組みはないので重複は許す。
- `user-rejects-authentication` の `Sign in as the user who denies` は `optional: true`、`Deny` の `match` は `https://komainu.test/authorize*`。2 つ目のクライアントの訪問では bob のセッションが残っていて `/login` を通らないため。
- `<エラーページの取り込み>`: 次の 1 タスク。正規表現は komainu のエラーページの文言の一部で、`<main>` の文字列に部分一致する（`textMatches` は `find` で照合する）。

```json
{
  "task": "Capture the request_uri error page",
  "match": "https://komainu.test/authorize*",
  "commands": [
    ["wait", "xpath", "//main", 10, "request_uri is invalid", "update-image-placeholder"]
  ]
}
```

`override` は `browser` 以外のキーを持たない。`haip.json` は `render.py` で埋めた後に正しい JSON になる（`@client1_jwk@` などの埋め込みは今と同じ）。

### 4.3 手順書（`docs/conformance/oid4vci.md`）

英語で書く。変える節と中身は次のとおり。

- "Run it locally": `run.sh` が作るユーザーに `bob`（同意を拒むモジュール用）を足し、テスト用クライアントは同意画面を出し、komainu が同意を記憶するので alice の同意画面は（ユーザー、クライアント）ごとにまだ同意していない scope を初めて要求したときだけ出る（データベースはプランの間で引き継がれる）と書く。`plans/haip.json` の `override` がモジュールごとにブラウザ操作を差し替えることと、エラーページを取り込んだモジュールは `REVIEW` で終わること（`run-test-plan.py` は想定外にしない）を書く。
- "Run it against the public suite": 次の項目を足す。
  - 同意画面を出すクライアントを登録し（`--skip-consent` を付けない）、まだどのクライアントにも同意していないユーザーを 1 人用意する。`fapi2-security-profile-final-user-rejects-authentication` の前に komainu のクッキーを消し（ログインセッションを消す）、そのユーザーでログインして、両方のクライアントで同意を拒む（2 つ目のクライアントではログイン画面は出ず、同意画面だけが出る）。
  - `par-attempt-reuse-request_uri`（2 回目）、`par-attempt-to-use-expired-request_uri`、`par-attempt-to-use-request_uri-for-different-client` では komainu がエラーページを出すので、その画面のスクリーンショットをログの画面から上げる。
  - `par-ensure-reused-request-uri-prior-to-auth-completion-succeeds` の前に komainu のクッキーを消す。1 回目はログイン画面を開くだけでログインせず、2 回目にログインする。#202 が直るまでは 2 回目がエラーページになるので、その画面のスクリーンショットを上げる。
  - 認定には、result が `FAILED` のモジュールと status が `INTERRUPTED` のモジュールがないこと（PASSED、REVIEW、WARNING、SKIPPED）が要る。手元の実行の REVIEW はスクリプトが取り込んだページで、認定には公開スイートで実際の画面を上げる。
- "CI": "Until #197 is settled, ..." の文を、`par-ensure-reused-request-uri-prior-to-auth-completion-succeeds` が #202 まで失敗するのでジョブは赤い、という文に置き換える。
- "Known failures": 全体を書き直す。
  - 実行 47740920605（CI、develop、`2d183a4`、2026-12-07 UTC、4 プラン）: 63 モジュール中 57 合格、1 想定どおりのスキップ、5 失敗（モジュール名と原因を 1 行ずつ）。`fapi2-security-profile-final-refresh-token` が合格したこと（#200 の修正の確認）を書き、"not re-run yet" の項を消す。
  - 手元の実行（T2 の日付、このブランチ、4 プラン）: プランごとの PASSED・REVIEW・SKIPPED・FAILED の数と、REVIEW の 3 モジュール、残る失敗の 1 モジュール。
  - 残る失敗: `par-ensure-reused-request-uri-prior-to-auth-completion-succeeds`。komainu が `request_uri` を `/authorize` の読み込みで消すため 2 回目がエラーページになる。FAPI 2.0 SP 5.3.2.2 Note 3（推奨）からの逸脱で [#202](https://github.com/ryoshrimp/komainu/issues/202) で扱う。
  - 実行の結果が §2.3 の受け入れ条件と違えば、実際の結果を書く（推測で書かない）。

## 5. コンポーネント詳細

§4 で足りる。`run.sh` と `haip.json` の他の部分、`lib/` は変えない。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
```

### T1. テスト用のユーザー・クライアントとモジュールごとのブラウザ設定

- 依存: なし
- 対象: `conformance/vci/run.sh`、`conformance/vci/plans/haip.json`
- 内容: §4.1 と §4.2 のとおりに変える。F-1〜F-5 の前提を作る。
- 完了条件
  - `run.sh` に `--skip-consent` がなく、`bob` を作る行がある。
  - `haip.json` を `render.py` で埋めた結果が JSON として読め、`override` のキーが §4.2 の 5 モジュール名と一致し、各 `browser` が §4.2 の形（要素の数と順、`match`・`match-limit`、タスク名・`match`・`optional`・コマンド）になっている。
  - 共通の `Allow` のタスクの `match` が `https://komainu.test/authorize*`。
- 検証
  - `bash -n conformance/vci/run.sh`
  - `grep -n -- '--skip-consent' conformance/vci/run.sh` が何も出さない。
  - 次のコマンドが 5 つのモジュール名と各要素の `match-limit` を出し、エラーにならない（鍵の埋め込みはダミーで足りる）。

    ```sh
    d=$(mktemp -d) && echo '{}' > "$d/k" && echo x > "$d/c" &&
    python3 -I conformance/vci/lib/render.py conformance/vci/plans/haip.json "$d/out.json" \
      alias=a configuration=c format_name=f client1_jwk=@$d/k client2_jwk=@$d/k \
      attester_jwk=@$d/k key_attestation_jwk=@$d/k issuer_ca=@@$d/c &&
    python3 -I -c 'import json,sys; c=json.load(open(sys.argv[1])); print(c["browser"][0]["tasks"][1]["match"]); [print(k, [e.get("match-limit") for e in v["browser"]]) for k,v in c["override"].items()]' "$d/out.json"
    ```

  - 形の確認: `python3 -I -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1]))["override"], indent=2))' "$d/out.json"` の出力を §4.2 と突き合わせる（`@alias@` は `a` に埋まる）。

### T2. 手元での実行と文書

- 依存: T1
- 対象: `docs/conformance/oid4vci.md`、`CHANGELOG.md`、`docs/design/README.md`、本書の「状態」
- 内容
  - `cargo build --release -p komainu-server` の後、`conformance/vci/run.sh all` を走らせる（Docker が要る。所要は 15〜20 分）。結果（`conformance/vci/.work/results/<plan>.log`）で F-1〜F-5 と N-1 を確かめる。
  - §4.3 のとおりに `docs/conformance/oid4vci.md` を書き直す（F-6、F-7）。
  - `CHANGELOG.md` の `[Unreleased]` の `### Added` にある `conformance/vci/` の項の最後に（その項自体がまだリリースされていないので `Changed` にせず追記する）、次の趣旨の英文を 1 文足す: テスト用クライアントは同意画面を出し、同意を拒むユーザー `bob` がいて、`plans/haip.json` がモジュールごとのブラウザ操作で同意の拒否と `request_uri` のエラーページの取り込みを行う。
  - `docs/design/README.md` の「ロードマップ」の表で、`changes/refresh-token-rotation`（#200）の行の後（状態「済」の行の最後）に、この設計書の行（状態「済」、#197・#202 へのリンク、一行の要約、「次のリリースで実装済み（Unreleased）」）を足す。本書の「状態」を「実装済み」にする。
- 完了条件
  - F-1〜F-5 を満たす。満たさない項目があれば、ログで原因を確かめ、T1 の設定が原因なら T1 の対象ファイルを直して走らせ直す。komainu の振る舞いが原因なら直さずに Known failures に書き、報告する。
  - F-6・F-7 を満たす。
- 検証
  - `conformance/vci/run.sh all; echo "exit=$?"`（`exit=1` を期待する）
  - 各プランの結果: `for f in conformance/vci/.work/results/*.log; do case $f in *compose*|*offers*) continue;; esac; echo "== $f"; sed -E 's/\x1b\[[0-9;]*m//g' "$f" | grep -E '^.{20}Test \[1:' | grep -v 'result PASSED'; done`
  - 書き出したログの条件: `python3 -I conformance/vci/lib/conditions.py conformance/vci/.work/results/*/*.zip`
  - 書き出したログのブラウザ操作（F-1〜F-4）: 次のコマンドで、5 モジュールについてタスク名・`browser`・msg の並びと、全モジュールの `Allow` の complete の数を出す。

    ```sh
    python3 -I - conformance/vci/.work/results/*/*.zip <<'PY'
    import json, sys, zipfile
    names = ("user-rejects-authentication", "par-attempt-reuse-request_uri", "par-attempt-to-use-expired",
             "par-attempt-to-use-request_uri-for-different-client", "par-ensure-reused-request-uri")
    for path in sys.argv[1:]:
        allow = 0
        with zipfile.ZipFile(path) as z:
            for n in z.namelist():
                if not n.endswith(".json"):
                    continue
                d = json.loads(z.read(n))
                if not isinstance(d, dict) or "results" not in d:
                    continue
                logs = d["results"]
                allow += sum(1 for e in logs if e.get("task") == "Allow" and e.get("browser") == "complete")
                if any(k in n for k in names):
                    print("==", path.split("/")[-2], n)
                    for e in logs:
                        if e.get("src") in ("WebRunner", "BROWSER") or e.get("result") in ("FAILURE", "WARNING"):
                            print("  ", e.get("result", ""), e.get("task", ""), e.get("browser", ""), str(e.get("msg", ""))[:120])
        print("Allow complete:", path.split("/")[-2], allow)
    PY
    ```
  - `cd site && npm ci && npm run build && npm run check:links`（`docs/` を変えるため）

## 7. 未決事項

なし。
