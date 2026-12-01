# PKCE と認可コードの保護

認可コードグラントの PKCE（RFC 7636）と、`code_challenge` の再利用の検知を扱う。認可リクエストの検証全体の順序は [README §4.2](README.md#42-認可リクエストの検証)、認可コードの引換えの順序は [README §4.6](README.md#46-認可コードの引換え) にある。

## 振る舞いの決定

### PKCE の受け付け方

PKCE はすべてのクライアントで必須で、必須を外す設定はない。方式は `S256` だけを受け付ける。

認可エンドポイントは、`code_challenge` と `code_challenge_method` を次のとおり検査する。検査は `scope` の検査（`invalid_scope`）と `resource` の検査の後、認可リクエストを保存する前に行う。エラーは `invalid_request` で、`redirect_uri` が信頼できる段階なのでリダイレクトで返す。

| 条件 | `error_description` |
|---|---|
| `code_challenge` がない | `code_challenge is required` |
| `code_challenge_method` がない、`plain`、`s256` など `S256` 以外 | `code_challenge_method must be S256` |
| `code_challenge` が正規の base64url（パディングなし）で 32 バイトに戻らない（末尾の余りビットが 0 でないものを含む） | `code_challenge is malformed` |
| `code_challenge`、`code_challenge_method`、`code_verifier` が複数回現れる | `a parameter appears more than once` |

方式を省いた場合は、RFC 7636 §4.3 の既定値 `plain` とみなして拒否する（`S256` とはみなさない）。

認可リクエストと認可コードには `code_challenge`（43 文字）と方式だけを保存する。`code_verifier` は `Secret` で扱い、保存・ログ・監査に出さない。

トークンエンドポイント（`grant_type=authorization_code`）は、`code_verifier` を次のとおり扱う。

| 条件 | 結果 | コード |
|---|---|---|
| `code_verifier` がない | `400 invalid_request` | 未使用のまま |
| 43〜128 文字の `[A-Za-z0-9-._~]` でない | `invalid_grant` | 未使用のまま |
| `base64url(sha256(code_verifier))` が保存した challenge と一致しない | `invalid_grant` | 状態を変えない |

challenge の比較は時間定数で行う。`client_credentials` と `refresh_token` のグラントは `code_verifier` を読まない。ただし重複の検査はグラントの種類で分ける前に行うので、`code_verifier` が 2 回現れればどのグラントでも `invalid_request` になる。

引換えの検査の順序は、再利用の検知、クライアントの不一致、期限切れ、`redirect_uri` の不一致、PKCE の不一致である。PKCE の比較は再利用の検知より後なので、使用済みのコードに形式の正しい `code_verifier` を付けて送ると、検証が成功するかどうかによらず再利用として Grant を失効する（理由 `code_replay`、監査 `authorization_code.replay_detected` と `grant.revoked`）。

PKCE の検証に失敗しても、監査には残さない。ほかの `invalid_grant` と同じ扱いである（→ [README §6](README.md#6-未対応と今後) の #97）。

### challenge の再利用の検知

認可リクエストを受け付ける最後の段階（`response_type`、`state`、`scope`、`resource`、`code_challenge` の検査がすべて通った後）で、同じ `client_id` と `code_challenge` を持つ認可コードがすでにあれば、`invalid_request`（`code_challenge was already used`）で拒否し、監査イベント `authorization.pkce_challenge_reused` を残す（結果は失敗、主体はクライアント。`code_challenge` の値は記録しない）。固定値の challenge を使い回すクライアントを見つけ、PKCE が認可コードの差し込みを防ぐ前提を守るためである（RFC 9700 §2.1.1）。

- 見る対象は認可コードの行（発行済み、引換え済みのどちらも。期限切れでも、削除前なら数える）。クライアントごとに判定するので、別のクライアントが同じ challenge を使ってもよい。
- 認可リクエストが存在するだけでは数えない。認可 URL を再読み込みしても拒否されないようにするためである。認可コードを発行する時点では再検査しないので、同じ challenge の 2 つの要求が並行して来れば、どちらもコードを得られる。
- 検知できる期間は認可コードの保持期間（`expires_at` に `cleanup.grace_secs`（既定 24 時間）を足した時点まで）である。削除済みのコードは数えない。
- 拒否は通常の認可エラーと同じ経路を通る。ログイン済みで検証済みのクライアントなら即座にリダイレクトし（監査を残すためここで作業単位を commit する）、そうでなければログイン後、または動的登録・CIMD のクライアントではエラーリダイレクトの確認画面（RFC 9700 §4.11.2）の後に返す。監査は `/authorize` の時点で 1 回だけ残す。
- 認可コードの表に `(client_id, code_challenge)` の索引を持つ。

## 設計判断の記録

### PKCE をすべてのクライアントで必須にし、`S256` だけにする

- 決めたこと: 機密クライアントを含むすべてのクライアントで PKCE を必須にし、`plain` を受け付けない。必須を外す設定も、クライアントごとの設定も用意しない。`code_challenge_method` を省いたときは `plain` とみなして拒否する。
- 理由: OAuth 2.1 ドラフト §7.5.1 と RFC 9700 §2.1.1 が PKCE を省いてよいとするのは、OpenID Connect の `nonce` で認可コードの差し込みを防いでいる機密クライアントだけである。komainu は OIDC に対応していないので、この例外は当てはまらない。設定を変えなくても OAuth 2.1 と同じ水準の保護が最初から有効になる。
- 却下した案: `plain` 方式の許可、PKCE を任意にする設定、クライアントごとの設定。
- 出どころ: PR #21（PKCE の設計）

### `code_verifier` の欠落と形式の誤りを、コードを探す前に弾く

- 決めたこと: `code_verifier` がない、または形式が正しくないときは、認可コードを探す前に拒否する。コードの状態は変えない。
- 理由: 再利用の検知は Grant を失効させる。コードを盗んだだけで `code_verifier` を知らない者が、コードの再送で正規の Grant を失効させられるようでは、PKCE が防ぎたい攻撃者に DoS の手段を与える。形式の正しい検証子を持つ要求だけを再利用の検知に進ませる。
- 却下した案: コードの検索を先にして、再利用の検知を最初に行う。
- 出どころ: PR #21

### 既存の認可リクエストと認可コードを破棄する

- 決めたこと: PKCE の導入時に、保存済みの認可リクエストと認可コードを削除した（challenge の列を必須にするため）。
- 理由: PKCE の導入前の行には challenge がなく、PKCE が必須の流れでは使えない。
- 影響: 導入前に使用済みだったコードの再利用の検知は効かなくなる。トークンを持たない古い Grant はすでに掃除されている。
- 出どころ: PR #21

### challenge の再利用の検知に既存の認可コードの表を使う

- 決めたこと: 専用の表を作らず、認可コードの表に `(client_id, code_challenge)` の索引を足して検知する。判定は認可コードの発行の有無で行う。
- 理由: 専用の表は保持期間の設定と掃除を新たに持つことになる。認可コードの表なら、保持期間も掃除も既存のものを使える。
- 却下した案: 警告だけにして拒否しないモード、拒否の有無を切り替える設定、メトリクスでの検知（`komainu_authorization_requests_total` の `result` は応答の形のラベルで、理由を表さない）、認可リクエストの存在で判定する案（再読み込みを拒否してしまう）。
- 出どころ: #57、PR #86
