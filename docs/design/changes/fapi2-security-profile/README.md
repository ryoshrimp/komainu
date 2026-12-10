# FAPI 2.0 Security Profile の準拠表と FAPI モードの単位 設計書

- 状態: レビュー済み
- 最終更新: 2026-12-10
- 関連: [#40](https://github.com/ryoshrimp/komainu/issues/40)（FAPI 2.0 Security Profile に対応する）、[#35](https://github.com/ryoshrimp/komainu/issues/35)（ロードマップ）、[#137](https://github.com/ryoshrimp/komainu/issues/137)（JOSE と RFC 8725 のチェックリスト）、[FAPI 2.0 Security Profile（Final）](https://openid.net/specs/fapi-security-profile-2_0-final.html)、[チェックリストの書き方](../../../security/README.md)、[HAIP の準拠表](../../../security/haip.md)、[リフレッシュトークンのローテーション（#200）](../../core/README.md#リフレッシュトークンは送信者制約がなければローテーションし最大寿命を足す)

## 1. 概要

FAPI 2.0 Security Profile（Final、2025-02-22）の認可サーバーの要件（§5.3.2）と暗号の要件（§5.4）を、`docs/security/` の他のチェックリストと同じ形の準拠表 `docs/security/fapi2-security-profile.md` にまとめる。要件を 1 行ずつ載せ、対応状況と、それを示すテストを書く。出発点は [HAIP の準拠表の `### FAPI 2.0`](../../../security/haip.md#fapi-20) で、HAIP が FAPI 2.0 から採った部分（PKCE、PAR、`iss`、DPoP、リフレッシュトークン）は既存のチェックリストを指す。

あわせて、「FAPI モード」（FAPI 2.0 の制約をまとめてかける仕組み）を**クライアント単位**で有効にすることを決め、その契約を §5 に書く。この変更では FAPI モードを実装しない。満たしていない要件は Issue にし、この設計書の §4.6 に一覧にして、次の PR の入力にする。

## 2. 要件

### 2.1 利用者と目的

- komainu で FAPI 2.0 に沿った認可サーバーを立てたい運用者と、ライブラリの利用者。どの要件を komainu が満たし、どれが運用者の設定に任されていて、どれが未対応かを一覧で知る。
- メンテナー。#40 の「準拠表を作って点検する」を終え、「FAPI 2.0 の要件を有効にする設定（クライアント単位か、サーバー全体か）」を決め、次の PR で何を実装するかを知る。#40 のチェックボックスの更新とクローズは人が行う。

### 2.2 スコープ

- やること
  - 準拠表 `docs/security/fapi2-security-profile.md` を新しく作る（§4）。
  - 満たしていない MUST（shall）と SHOULD（should）に、`docs/security/README.md` の規約どおり Issue を作り、行に番号を書く（§4.6）。
  - FAPI モードの単位をクライアント単位に決め、属性、かける制約、違反時の応答を契約として書く（§5）。
  - HAIP の準拠表（`haip.md`）の FAPI 2.0 の節と行を、新しい準拠表を指すように直す（§4.7）。
  - `docs/security/README.md` の一覧、ルートの `README.md`、`CHANGELOG.md`、サイト（`site/src/data/specs.ts`、`site/src/i18n/doc-headings.ts`、`site/src/i18n/en.ts`、`site/src/i18n/ja.ts`）を更新する。
- やらないこと
  - FAPI モード（§5）の実装と、ギャップの修正。ギャップは Issue を作るだけにする（`docs/security/README.md` の Decisions のとおり）。
  - RFC 8705（mTLS）。#40 の別の項目で扱う。準拠表では、mTLS と DPoP のどちらかでよい行は DPoP で判定する。
  - PS256 と EdDSA の追加。準拠には ES256 だけで足りる（§5.1）。
  - OpenID Connect（§5.3.2.2-14 の `nonce`、§5.3.2.3）。komainu は ID Token を発行しない（#42）。
  - クライアントの要件（§5.3.3）とリソースサーバーの要件（§5.3.4）の 1 行ずつの点検。末尾の 1 行にまとめる。
  - FAPI 2.0 の適合テストの実行（#40 の別の項目）。
  - FAPI 2.0 Message Signing（#41）。
  - #40 のチェックボックスの更新、Issue へのコメント、Issue のクローズ。
  - 領域の設計書（`docs/design/clients/` など）の設計判断の記録への転記。`docs/design/README.md` の「運用」のとおり、マイルストーンの区切りで `changes/` の文書を領域の文書に統合するときに移す。

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 準拠表が §5.3.2 と §5.4 の要件を漏れなく持つ | §4.4 の「載せる要件」のすべてに対応する行がある。`Section` は §4.2 の書き方。末尾の 1 行だけ `—` |
| F-2 | 準拠表が `docs/security/README.md` の書き方に従う | 見出し、導入、箇条書き（Checked on、Keep it current、Design notes、See also）、`Status` の定義、表の列、`Status` の値が README の規約（「Compliance tables for a profile」を含む）どおり。使う `Status` の値だけを定義している |
| F-3 | 各行がテストに対応する | `Met`、`Met when configured`、`Partially met` の行の `Notes` が、§4.3 の書き方でテスト名を 1 つ以上挙げる。テストがない行は `No test.` と書き、§4.6.2 の一覧に載る |
| F-4 | 他のチェックリストと重なる行は参照で書く | 重なる行の `Notes` が `See <節> of the [<名前> checklist](<file>.md).` で始まる。`Status` は README の「Compliance tables for a profile」の規則で決める |
| F-5 | ギャップに Issue がある | `Gap (#n)` の行と、MUST・SHOULD の `Partially met` の行（`The rest is tracked by #n.` で終わる）のすべてに、開いた Issue がある。#40 は追跡用で、Gap の番号には使わない |
| F-6 | FAPI モードの単位と契約が決まっている | §5 に、単位（クライアント単位）、属性の名前と値、付け方（CLI、DCR、CIMD）、かける制約と違反時の応答、サーバー全体の値の扱いが書かれ、未決事項がない |
| F-7 | 一覧と相互リンクが新しい準拠表を指す | `docs/security/README.md` の表、`haip.md` の `See also` と `### FAPI 2.0`、ルート `README.md`、サイトの仕様一覧に FAPI 2.0 Security Profile がある。リンクチェックとサイトのビルドが通る |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | リンク | `docs/security/*.md` の相対リンクとアンカーがすべて解決する | `python3 -I scripts/check_md_links.py docs/security/*.md` が何も出さず 0 で終わる |
| N-2 | サイト | サイトがビルドでき、リンク切れがない | `cd site && npm ci && npm run build && npm run check:links` |
| N-3 | テスト名 | 準拠表に書いたテスト名が、リンク先のファイルに関数として存在する | §6 T2 の検証のスクリプト（`grep -n "fn <名前>"`） |
| N-4 | 既存の検査 | Rust のコードを変えない。CLAUDE.md の Rust の確認は CI の `check` ジョブに任せ、手元ではコードを変えていないことだけを確かめる | `git diff --stat origin/develop -- crates` が空 |

### 2.5 前提と制約

- 対象は FAPI 2.0 Security Profile の Final（`https://openid.net/specs/fapi-security-profile-2_0-final.html`、2025-02-22）。§5 の構成は次のとおり。§5.3.2.1 General requirements（14 項目と NOTE 1〜3）、§5.3.2.2 Authorization endpoint flows（14 項目と NOTE 1〜5）、§5.3.2.3 Returning authenticated user's identifier（1 文）、§5.4.1 General requirements（4 項目。1 項目めは 1.1〜1.3 に分かれる）、§5.4.2 JSON Web Key Sets（3 項目）、§5.4.3 Handling Duplicate Key Identifiers（1 文と、例の手順 3 つ）。
- 準拠表は英語で書く（CLAUDE.md の「文書の言語」）。Issue は日本語で書く（`docs/security/README.md`）。
- 規約は [CLAUDE.md](../../../../CLAUDE.md) と [docs/security/README.md](../../../security/README.md) に従う。この設計書と README が食い違う場合は README を優先する。
- コードへのリンクはファイル単位で、行番号を付けない。
- komainu は TLS を終端しない。`server.allow_insecure_http = false`（既定）のとき、issuer とエンドポイントの URL は `https` である。

## 3. 全体構成

| コンポーネント | 責務 | 配置 | 詳細 |
|---|---|---|---|
| 準拠表 | FAPI 2.0 Security Profile の認可サーバーと暗号の要件と、komainu の対応 | `docs/security/fapi2-security-profile.md` | 本書 §4 |
| ギャップの Issue | 満たしていない shall・should の追跡 | GitHub Issues | 本書 §4.6 |
| FAPI モード（決定のみ） | クライアント単位で FAPI 2.0 の制約をかける仕組みの契約 | 次の PR で `crates/domain`、`crates/application`、`crates/http`、`crates/server`、`crates/adapter-postgres` | 本書 §5 |
| 一覧・相互リンク・サイト | 新しい準拠表への入り口 | `docs/security/README.md`、`docs/security/haip.md`、`README.md`、`CHANGELOG.md`、`site/src/data/specs.ts`、`site/src/i18n/doc-headings.ts`、`site/src/i18n/en.ts`、`site/src/i18n/ja.ts` | 本書 §4.7 |

### 3.1 技術選定

該当なし（文書と Issue だけ）。

### 3.2 主要な流れ

1. T1 で §4.6.1 のギャップの Issue を作り、番号をこの設計書の §4.6.1 に書き込む。
2. T2 で FAPI 2.0 の本文を項目ごとに読み、§4.4 の要件ごとにコード、テスト、既存のチェックリストを確かめて行を書く。T1 にないギャップが見つかれば、既存の Issue を探し、なければ作って §4.6.1 に足す。テストのない行は §4.6.2 に足す。
3. T3 で一覧、相互リンク、HAIP の準拠表、CHANGELOG、サイトを更新する。

## 4. 準拠表の契約

### 4.1 ファイルと見出し

- ファイル: `docs/security/fapi2-security-profile.md`
- 見出し: `# FAPI 2.0 Security Profile checklist`
- 導入: 仕様へのリンクと斜体の正式名（*FAPI 2.0 Security Profile*）、何を定めるかの一文（OAuth 2.0 を、高い安全性が要る API 向けに絞り込むプロファイル）、「このページは **authorization server** にかかわる要件（§5.3.2）と、暗号と秘密の要件（§5.4）を挙げ、komainu が満たすかを書く」という一文。続けて、対象外（クライアントとリソースサーバーの要件、OpenID Connect、mTLS）と、FAPI モードがクライアント単位であること（§4.5、`### Per-client profile`）を一文で書く。
- 箇条書き:
  - `Checked on`: `2026-12-10, against the code at the commit that adds this file.`（作業日がずれたら、その日付）
  - `Keep it current`: README の決まり文句
  - `Design notes`: この設計書 `../design/changes/fapi2-security-profile/README.md`
  - `See also`: [HAIP](haip.md)、[RFC 9700](rfc9700.md)、[RFC 6749](rfc6749.md)、[RFC 7523](rfc7523.md)、[RFC 7636](rfc7636.md)、[RFC 8414](rfc8414.md)、[RFC 9126](rfc9126.md)、[RFC 9207](rfc9207.md)、[RFC 9449](rfc9449.md)、[RFC 8252](rfc8252.md) の各チェックリスト。README の書式（``the [RFC 9449 checklist](rfc9449.md)``）で書く。
- `Status` の定義: 表で使う値だけを、README の「Status」の表の意味で定義する。

### 4.2 表

`| Section | Requirement | Status | Notes |`。各列の書き方は README の「Columns」に従う。

- `Section`: FAPI 2.0 の節と項目の番号をハイフンでつなぐ。§5.3.2.1 の 8 項目めは `§5.3.2.1-8`、§5.4.1 の 1.2 は `§5.4.1-1.2`、NOTE は `§5.3.2.2 Note 3`、項目のない §5.3.2.3 は `§5.3.2.3`、§5.4.3 の文（should not と shall）は `§5.4.3`、例の手順 3 は `§5.4.3-3`。適合テストのモジュール名（`5.3.2.1-9`）と同じ形にそろえる。
- `Requirement`: キーワードを先頭に、FAPI の語を BCP 14 の大文字にして書く（`shall` は `MUST`、`shall not` は `MUST NOT`、`should` は `SHOULD`、`may` は `MAY`）。条件付きは `MUST (if DPoP is used): ...` の形。1 項目に 2 つの要件があるもの（§5.3.2.1-13 の「10 秒先までは受け入れ、60 秒より先は拒む」、§5.3.2.2-8、§5.3.2.2-14）は 1 行にまとめ、`Requirement` に両方を書く。
- 行の順序: 節と項目の順。NOTE はその節の項目の後に、番号順に置く。
- 末尾の 1 行: `| — | Client and resource server requirements not listed above | Not applicable | ... |`。`Notes` に、含めた節（§5.3.3 のクライアントの要件、§5.3.4 のリソースサーバーの要件、§5.2 のネットワーク層の要件、§5.3.2.1 Note 2 と §5.3.2.2 Note 4・Note 5 のように要件のない NOTE、§5.4.1 の Note（EdDSA の完全指定のアルゴリズムが登録されたら、それも認める）、§5.4.2 の冒頭の文（AS は `jwks_uri` で公開鍵を出すことを強く勧める。komainu は `GET /jwks` を出す））を一文で書く。リソースサーバーの要件は [RFC 9449 checklist](rfc9449.md) と [RFC 6750 checklist](rfc6750.md) が扱うことを添える。

### 4.3 テスト名の書き方

- `Notes` の最後に `Test: ` に続けてテスト関数の名前をバッククォートで書き、そのファイルへのリンクを付ける。複数なら `Tests: ` にし、ファイルごとにまとめる（`` Tests: `a`, `b` in [token.rs](../../crates/application/tests/token.rs); `c` in [par.rs](../../crates/http/tests/par.rs). ``）。
- 参照先のチェックリストの行がテスト名を持っているときも、この表に同じテスト名を写す（その行を開かなくても分かるようにする）。
- 1 行に挙げるテストは、要件を直接確かめるものを最大 3 つまでにする。
- `Met when configured` の行は、その設定を使ったテストを挙げる。設定の既定値を確かめるテスト（`crates/server/src/config/tests/`）でもよい。
- テストがない行は、`Notes` の最後に `No test.` と書く。この変更ではテストを足さず、§4.6.2 に載せる。
- `Not applicable` と `Gap (#n)` の行には書かない（`Gap` の行は、満たしていないことを示すテストがあれば書いてよい）。

### 4.4 載せる要件

次は 2026-12-10 に本文から拾った一覧で、行の最低限の集合とする。書くときに本文を読み直し、漏れていれば足す（この一覧を本文より優先しない）。「見込み」は調査の時点の判断で、T2 で確かめ直す。

| 節 | キーワード | 要件（要約） | 主に確かめる場所 | 見込み |
|---|---|---|---|---|
| §5.3.2.1-1 | shall | OIDD と RFC 8414 のメタデータを公開する | rfc8414.md。OIDD は komainu にない（OIDC がない）ことを Notes に | Met |
| §5.3.2.1-2 | shall | リソースオーナーのパスワードグラントの要求を拒む | `GrantType` にパスワードがない。`unsupported_grant_type` のテスト | Met |
| §5.3.2.1-3 | shall | 機密クライアントだけをサポートする | `clients.allow_public`（既定 `false`）、DCR の `none` の拒否。クライアント単位の解釈は `### Per-client profile` | Met when configured |
| §5.3.2.1-4 | shall | 送信者制約付きのアクセストークンだけを発行する | クライアントの `dpop_bound_access_tokens`。`a_dpop_bound_client_must_present_a_proof` | Met when configured |
| §5.3.2.1-5 | shall | 送信者制約に mTLS か DPoP を使う | rfc9449.md。mTLS はない | Met |
| §5.3.2.1-6 | shall | クライアント認証に mTLS か `private_key_jwt` を使う | クライアントの `token_endpoint_auth_method = private_key_jwt`、`oauth.disabled_auth_methods`。rfc7523.md | Met when configured |
| §5.3.2.1-7 | shall | オープンリダイレクターを持たない | rfc9700.md の §2.1, §4.11 の行 | Met |
| §5.3.2.1-8 | shall | クライアント認証のアサーションの `aud` に、issuer 識別子の文字列だけを受け付ける | `Expected::audiences`（`verify.rs`。テストは `audience_forms`）。トークンエンドポイントなどの URL と配列も受け付ける | Gap（§4.6.1 の G-1） |
| §5.3.2.1-9 | shall not | リフレッシュトークンをローテーションしない（例外的な場合を除く） | 認証方式が `none` でないクライアントのトークンと、`dpop_jkt` か `instance_jkt` のあるトークンはローテーションしない（#200、core/README.md §4.7）。ローテーションするのは DPoP なしの公開クライアントだけで、FAPI は公開クライアントを認めない（§5.3.2.1-3）。§4.5 の例外: 公開クライアントは FAPI の対象外で、FAPI の対象になる機密クライアントについては設定によらず満たすので `Met` にし、Notes にそう書く | Met |
| §5.3.2.1-10 | may | DPoP のサーバー提供の nonce を使う | `[dpop] nonce_secret`。rfc9449.md の §8 | Met when configured |
| §5.3.2.1-11 | shall | 認可コードの有効期間を 60 秒以下にする | `oauth.authorization_code_ttl_secs`（既定 60。上限は `*_secs` 共通の 100 年） | Met when configured |
| §5.3.2.1-12 | shall（DPoP を使うなら） | 認可コードの DPoP 鍵への結び付け（RFC 9449 §10.1、`dpop_jkt`）をサポートする | rfc9449.md の §10 | Met |
| §5.3.2.1-13 | shall | `iat`・`nbf` が 0〜10 秒先の JWT を受け入れ、60 秒より先のものを拒む | 対象は AS が受け取る JWT のすべて。クライアントアサーション、`jwt-bearer` グラントのアサーション、ソフトウェアステートメントは `ASSERTION_LEEWAY`（60 秒固定）。DPoP の Proof は `dpop.iat_leeway_secs`（既定 60、1〜600）。Wallet Attestation の PoP は `wallet_attestation.pop_iat_window_secs`（既定 60。HAIP がクライアント認証を置き換えるので FAPI の対象外だが、Notes に値を書く）。設定で変えられるのは DPoP と Wallet Attestation だけ | Met when configured |
| §5.3.2.1-14 | should | アクセストークンの権限を必要最小限にする | `scope`、`resource`（RFC 8707）、`authorization_details`（RFC 9396） | Met |
| §5.3.2.1 Note 1 | なし（説明） | ローテーションするなら、古いトークンでの再試行を期間を限って認める | 機密クライアントのトークンはローテーションしないので、再試行の仕組みは要らない。§5.3.2.1-9 の行と同じ根拠で書く | Met |
| §5.3.2.1 Note 3 | may | 60 秒までの未来の `iat`・`nbf` を受け入れてよい | §5.3.2.1-13 と同じ | Met |
| §5.3.2.2-1 | shall | `response_type` に `code` を求める | rfc6749.md | Met |
| §5.3.2.2-2 | shall | クライアント認証付きの PAR をサポートする | rfc9126.md の §2.1 | Met |
| §5.3.2.2-3 | shall | PAR を使わない認可要求を拒む | `oauth.require_pushed_authorization_requests`、クライアントの `require_pushed_authorization_requests` | Met when configured |
| §5.3.2.2-4 | shall | クライアント認証のない PAR を拒む | 公開クライアントを許さなければ `none` は通らない（`clients.allow_public`） | Met when configured |
| §5.3.2.2-5 | shall | PKCE を `S256` で必須にする | rfc7636.md の §4.3 | Met |
| §5.3.2.2-6 | shall | PAR で `redirect_uri` を必須にする | `Client::resolve_redirect_uri` は、登録が 1 つなら省略を許す（`NonRedirectableError::MissingRedirectUri` は登録が複数のときだけ） | Gap（G-2） |
| §5.3.2.2-7 | shall | 認可応答に `iss` を返す | rfc9207.md | Met |
| §5.3.2.2-8 | shall not | 暗号化されていない接続で認可応答を送らない。ネイティブアプリのループバック以外の `http` のリダイレクト URI を許さない | rfc9700.md の §2.6、rfc8252.md の §7.3。`server.allow_insecure_http` | Met when configured（`server.allow_insecure_http = false` と運用者の TLS の終端。T2 のレビューで変更） |
| §5.3.2.2-9 | shall | 使用済みの認可コードを拒む | rfc9700.md の `§4.2.4, §4.3.1, §4.5; RFC 6749 §4.1.2` の行 | Met |
| §5.3.2.2-10 | shall not | 資格情報を含む要求のリダイレクトに 307 を使わない | rfc9700.md の §4.12 | Met |
| §5.3.2.2-11 | should | 状態コードでリダイレクトするときは 303 を使う | GET の `/authorize`（`start`、`resume`）と GET の `/login`（`login_get`）は 302、POST は 303（`authorize.rs`、`login.rs`） | Gap（G-4） |
| §5.3.2.2-12 | shall | PAR の `request_uri` の `expires_in` を 600 秒未満にする | `oauth.pushed_authorization_request_ttl_secs`（既定 60、1〜600。600 は違反） | Met when configured |
| §5.3.2.2-13 | should | 同意の判断に要る情報（クライアントの身元と認可の範囲）をユーザーに示す | 同意画面の `client_name` と `scopes`（`screens.rs`） | Met when configured（`skip_consent` を付けない。保存済みの同意があれば画面を出さない。T2 のレビューで変更） |
| §5.3.2.2-14 | shall / may（OIDC なら） | 64 文字までの `nonce` を受け付ける。より長いものは拒んでよい | OIDC がない | Not applicable |
| §5.3.2.2 Note 1 | なし（説明） | 再利用を見分けられないなら、コードの有効期間を 1 分程度にする | §5.3.2.1-11 と同じ。再利用は見分けている | Met |
| §5.3.2.2 Note 2 | なし（説明） | `expires_in` は、利用者がリンクを開くまでの時間を見込む | 既定 60 秒。運用者の判断 | Not applicable |
| §5.3.2.2 Note 3 | should | `request_uri` の一回限りを、画面の読み込みではなく認可の完了時に強制する | #202（クローズ済み）の実装。core/par.md | Met |
| §5.3.2.3 | shall（利用者の識別子をトークン応答で返すなら） | OpenID Connect をサポートする | komainu は利用者の識別子をトークン応答で返さない。OIDC は #42 | Not applicable |
| §5.4.1-1.1 | shall | JWT を作るときと処理するときに RFC 8725 に従う | JOSE と RFC 8725 のチェックリストがない | Partially met（#137） |
| §5.4.1-1.2 | shall | JWT の署名に PS256、ES256、EdDSA（Ed25519）を使う | AS の署名は `signing.algorithms`（既定 ES256）。アサーションと DPoP の Proof は RS256 も常に受け付ける | Gap（G-3） |
| §5.4.1-1.3 | shall | `none` を使わず、受け付けない | `algorithm.rs`、`jws.rs` の拒否のテスト | Met |
| §5.4.1-2 | shall | RSA 鍵は 2048 ビット以上 | `check_rsa_modulus`（`key.rs`、2048〜4096） | Met |
| §5.4.1-3 | shall | 楕円曲線鍵は 224 ビット以上 | P-256 だけ | Met |
| §5.4.1-4 | shall | 利用者向けでない資格情報（アクセストークン、リフレッシュトークン、認可コードなど）を 128 ビット以上のエントロピーで作る | rfc6749.md の §10.10（`new_opaque_token`、256 ビット） | Met |
| §5.4.2-1 | shall | `jwks_uri` を TLS でだけ提供する | `server.allow_insecure_http = false`（既定）。TLS の終端は運用者 | Met when configured |
| §5.4.2-2 | should not | JOSE の `x5u` と `jku` を使わない | komainu が作る JWT に付けない。受け取ったものは信頼しない（keys/README.md） | Met |
| §5.4.2-3 | should not | 同じ `kid` の鍵を複数持つ JWK Set を提供しない | `kid` は JWK Thumbprint（keys/README.md） | Met |
| §5.4.3 | should not | JWK Set に同じ `kid` の鍵を複数入れない | §5.4.2-3 と同じ根拠（komainu が公開する JWK Set） | Met |
| §5.4.3 | shall | 同じ `kid` の鍵が複数あるとき、検証者は `kid` 以外の属性（`kty`、`use`、`alg` など）も見て鍵を選ぶ | `JwkSet::from_json`（`jwk.rs`）が `kty`・`crv`・`use`・`alg` を見て検証に使えない鍵を読み飛ばす（`set_member_rules`）。重複を拒むのは使える署名鍵どうしの場合だけ（`set_rejects_duplicate_kid_in_json`） | Met |
| §5.4.3-3 | should | （例の手順 3）同じ `kid` の鍵が複数残れば、合うものを順に試す | 使える署名鍵どうしの重複はセットごと拒むので、この場面は起きない。T2 で分かり、ユーザーの判断で意図的に従わない。#270 は not planned で閉じた | Not implemented（Not followed on purpose、#270, closed） |

### 4.5 Status の決め方

README の「Status」と「Compliance tables for a profile」に従う。この表に固有の点は次のとおり。

- **クライアント単位の解釈**: FAPI 2.0 は「認可サーバーは〜だけをサポートする」と書くが、komainu は FAPI モードをクライアント単位にする（§5）。同じサーバーに HAIP の Wallet（`attest_jwt_client_auth`）や MCP の公開クライアントがいてよい。このため、運用者がクライアントの登録で満たせる要件（DPoP の強制、PAR の強制、`private_key_jwt`、機密クライアント）は `Met when configured` とし、`Notes` にクライアントの属性（`dpop_bound_access_tokens` など）とサーバーの設定キーを書く。この解釈を `## Notes` の `### Per-client profile` に書き、FAPI モード（§5）は #40 で入ることを添える。
- **mTLS**: 「mTLS か DPoP」「mTLS か `private_key_jwt`」の行は、DPoP と `private_key_jwt` で判定する。mTLS がないことは `Notes` に書き、#40 で扱うと添える。
- **設定の上限が仕様より緩い**: 既定値は仕様を満たし、運用者が違反する値も設定できるもの（認可コードの有効期間、`request_uri` の `expires_in`、DPoP の `iat` の許容幅）は `Met when configured` とし、`Notes` に「何以下に設定する」と書く。§5 の FAPI モードで、FAPI クライアントには自動で上限がかかることを添える。
- **RFC 8725**: §5.4.1-1.1 は、JOSE と RFC 8725 のチェックリストの Issue #137 を使って `Partially met` にし、`The rest is tracked by #137.` で終える。満たしている部分（`none` の拒否、アルゴリズムの許可リスト、`typ` の検査など）は `Notes` に書く。
- **HAIP が採る行**: HAIP の準拠表から参照する「HAIP が採る行」は、§5.3.2 と §5.4 の行から次を除いたものとする。HAIP §4 がクライアント認証を Wallet Attestation に置き換える行（§5.3.2.1-3、-6、-8）、HAIP §7 が置き換える §5.4.1 の 1 項目め（§5.4.1-1.1〜1.3）、OpenID Connect の行（§5.3.2.2-14、§5.3.2.3）。HAIP は FAPI の mTLS と OIDC の任意の部分も外す。
- **参照先との関係**: 参照先の行が `Met` でも、FAPI が強い要件にしている（RFC 9126 では MAY の PAR の強制を FAPI は shall にする）行は、FAPI のキーワードで判定する。

### 4.6 ギャップと次の PR への入力

#### 4.6.1 ギャップの Issue

T1 で作る。番号は作ったときにこの表の「Issue」列に書き込む。本文は README の規約（背景、やること、参考。末尾に `- トラッキング: #40`）で、日本語で書く。ラベルは README の規約（MUST のギャップは `bug`、SHOULD のギャップは `enhancement`）に従う。G-1 と G-3 は FAPI クライアント（§5）だけに課すので、本文の「やること」に「前提: クライアント単位の FAPI モード（#40、設計書 §5）」と書く。G-2 は FAPI クライアントと Wallet のクライアントに課す（Wallet の分は FAPI モードを待たない）。G-4 はすべてのクライアントに効く変更で、FAPI モードを待たない。G-5 は T2 で従わないことに決めた。

| ID | 行 | タイトル | ラベル | 直し方の要点 | Issue |
|---|---|---|---|---|---|
| G-1 | §5.3.2.1-8 | FAPI クライアントのアサーションの `aud` を issuer の文字列に限る（FAPI 2.0 SP 5.3.2.1-8） | `bug` | FAPI クライアントのクライアントアサーションでは、`aud` が issuer 識別子と完全に一致する文字列のときだけ受け入れる（`Expected::audiences` を FAPI クライアントでは issuer だけにし、配列も拒む）。違反は `401 invalid_client`（監査の理由は `audience`）。他のクライアントは今のまま | #266 |
| G-2 | §5.3.2.2-6 | FAPI クライアントと Wallet の PAR で `redirect_uri` を必須にする（FAPI 2.0 SP 5.3.2.2-6、HAIP 1.0 §4） | `bug` | `security_profile = fapi2` のクライアントと、`token_endpoint_auth_method` が `attest_jwt_client_auth` か `attest_jwt_client_auth_dpop` のクライアントの `/par` で、`redirect_uri` がなければ `400 invalid_request`。文は既存の `NonRedirectableError::MissingRedirectUri` の `redirect_uri is required for this client` を使う。他のクライアントは今のまま（登録が 1 つなら省略可）。HAIP の準拠表の §4 の行もこの Issue で追う | #267 |
| G-3 | §5.4.1-1.2 | FAPI クライアントで RS256 の署名を拒む（FAPI 2.0 SP 5.4.1-1.2） | `bug` | §5.3 の「署名は ES256 だけ」の行のとおり。メタデータの `*_signing_alg_values_supported` はサーバー全体の値のまま | #268 |
| G-4 | §5.3.2.2-11 | 認可の流れのリダイレクトをすべて 303 にする（FAPI 2.0 SP 5.3.2.2-11 SHOULD） | `enhancement` | `StatusCode::FOUND` を渡している `start`（GET の `/authorize`）、`resume`（`authorize.rs`）、`login_get`（`login.rs`）を `StatusCode::SEE_OTHER` にする。`redirect`（`authorize.rs`）の `debug_assert!` は `SEE_OTHER` だけを許す形にする。302 を確かめているテストを 303 に直す。RFC 9700 §4.12 の行は `Met` のまま、`Notes` の「`302` or `303`」を直す | #269 |
| G-5 | §5.4.3-3 | 同じ kid の署名鍵が複数あるとき、順に試して検証の鍵を選ぶ（FAPI 2.0 SP 5.4.3 手順 3 SHOULD） | `enhancement` | **従わない（T2 で決定）**。`JwkSet::from_json` は `kty`・`crv`・`use`・`alg` で使えない鍵を読み飛ばしたうえで、使える署名鍵どうしの `kid` の重複をセットごと拒むので、手順 3 の場面がない。§5.4.3 の shall（属性も見て選ぶ）は満たす。#270 は T2 の後にタイトルを直し、理由をコメントして not planned で閉じた | #270（closed） |

既存の Issue を先に探し（`gh issue list --state all --search "<キーワード>"`）、同じ内容の開いた Issue があればそれを使う。

#### 4.6.2 テストのない行

T2 で、§4.3 のとおり `No test.` と書いた行をここに足す（節と、足すべきテストの要点）。この変更ではテストを足さない。次の PR（FAPI モード）か、該当するギャップの Issue の PR で足す。

| 行 | 足すべきテスト |
|---|---|
| なし | |

#### 4.6.3 次の PR

1. FAPI モード（§5）を実装する。G-1、G-2、G-3 を同じ PR で閉じる。PR 本文は `Refs #40` と各 Issue の番号。G-2 の Wallet の分だけを先に別の PR で直してもよい。
2. G-4 は FAPI モードと独立に直す。G-5（#270）は従わないことにし、not planned で閉じた。
3. §4.6.2 のテストを、該当する PR で足す。
4. 準拠表の行を、それぞれの PR で直す（README の `Keep it current`）。

### 4.7 他の文書の更新

- `docs/security/README.md`
  - 一覧表に行を足す。`| FAPI 2.0 Security Profile | [fapi2-security-profile.md](fapi2-security-profile.md) | Authorization server | <G-1〜G-4 の番号>, #137 |`。位置は HAIP の行の後。
  - HAIP の行の `Open gaps`（`#40, #203`）を `#203, <G-2>, <G-4>` にする（haip.md の §3 と §4 の行が挙げる番号と一致させる）。RFC 9700 の行の `#40` は mTLS（RFC 8705）の行のものなので変えない。
  - 「Compliance tables for a profile」の Decisions の「The table does not cover the whole of FAPI 2.0 Security Profile. The parts that HAIP takes from it are rows that point to the checklists for PKCE, PAR, `iss`, DPoP and the others.」を、「FAPI 2.0 Security Profile は別の準拠表（fapi2-security-profile.md）にあり、HAIP の表はその表の HAIP が採る行を参照する」という文に直す。
- `docs/security/haip.md`
  - 導入の「and the whole of FAPI 2.0 are out of it」を、FAPI 2.0 は別の準拠表にあるという文に直す（リンクを付ける）。
  - `See also` に FAPI 2.0 Security Profile のチェックリストを足す。
  - §4 の FAPI 2.0 の行: `Notes` を `See HAIP (the rows that HAIP takes) of the [FAPI 2.0 Security Profile checklist](fapi2-security-profile.md#haip).` で始め、既存の PKCE・`iss`・PAR の説明は残す。`Status` は README の規則どおり HAIP が採る行の最も弱いものとし、G-2 の行が `Gap` なので `Gap (#<G-2>)` にする。`Notes` の最後に `The SHOULD row that HAIP takes is tracked by #<G-4>.` を足す。
  - §3 の行: 「the rest of FAPI 2.0 Security Profile is not checked (§4)」を「FAPI 2.0 Security Profile has gaps (§4)」に直し、`The rest is tracked by #203 and #40.` を `The rest is tracked by #203, #<G-2> and #<G-4>.` にする。
  - `### FAPI 2.0` の最後の文「There is no checklist for the whole of FAPI 2.0 Security Profile: #40 tracks it.」を、新しい準拠表へのリンクと、HAIP が採る行の定義（§4.5）を述べる文に置き換える。その前の文は残す。
  - `Checked on` の日付はそのままにし、`The FAPI 2.0 rows were re-checked on 2026-12-10.` を足す。
- ルートの `README.md`
  - HAIP の項目の「the FAPI 2.0 Security Profile provisions are partially met: the rest of FAPI 2.0 (#40) is not done yet」を、「FAPI 2.0 の規定のうち PAR の `redirect_uri` が gap（#<G-2>）、303 のリダイレクトの SHOULD が gap（#<G-4>）。FAPI 2.0 Security Profile のチェックリストを参照」という形に直す（haip.md の §3 の行と番号をそろえる）。
  - その後に、HAIP の項目と同じ形で FAPI 2.0 Security Profile のチェックリストの項目を足す。FAPI モード（クライアント単位）はまだないこと（#40）を一文で書く。
- `CHANGELOG.md` の `[Unreleased]` に `### Added` で 1 項目: 準拠表を足したこと、FAPI モードはクライアント単位で入る予定であること（#40）、ギャップの Issue 番号。
- サイト
  - `site/src/data/specs.ts` の `Core` の群の `rfc9700` の項目の後に、次の項目を足す。`id: 'fapi2-security-profile'`、`numbers: ['FAPI 2.0 SP']`、`urls: ['https://openid.net/specs/fapi-security-profile-2_0-final.html']`、`title` は英日とも `FAPI 2.0 Security Profile`、`summary` は英日 1 文（高い安全性が要る API 向けに OAuth 2.0 を絞り込むプロファイル）、`plain` は英日 2 段落（1 段落目: 何を決めるか。PAR、PKCE、送信者制約、非対称のクライアント認証。2 段落目: komainu にはチェックリストがあり、多くはクライアントの登録で満たせる。クライアント単位の FAPI モード、mTLS はまだない）、`related: ['rfc9700', 'rfc9126', 'rfc9449', 'haip']`、`guides: []`。`mcp` と `vc` は付けない。
  - HAIP の項目の `plain` の 2 段落目の最後の文（英「The FAPI 2.0 Security Profile provisions are partially met: the rest of FAPI 2.0 is not done yet.」、日「FAPI 2.0 Security Profile の規定は一部だけ満たしています。FAPI 2.0 の残りは、まだ対応していません。」）を、FAPI 2.0 Security Profile のページに状態があるという文に直す。
  - `site/src/i18n/en.ts` と `ja.ts` の `notYetText` の「the rest of FAPI 2.0 (mutual TLS, JAR, JARM and HTTP message signatures)」（日本語も同じ箇所）に、クライアント単位の FAPI モードを足す。
  - 準拠表の新しい見出し（`Per-client profile`、`Mutual TLS`、`HAIP` など、既存の対訳にないもの）を `site/src/i18n/doc-headings.ts` に足す。足りないとサイトのビルドが失敗する。

## 5. FAPI モード（決定。実装は次の PR）

### 5.1 決定と理由

FAPI 2.0 の制約は**クライアント単位**で有効にする。クライアントに `security_profile = "fapi2"` を持たせ、そのクライアントの要求にだけ §5.3 の制約をかける。

- FAPI モードは一度付けたら、そのクライアント自身（DCR・CIMD）では外せない。外せるのは運用者（管理 CLI）だけ（§5.2）。
- 理由
  - 1 つの komainu に、FAPI のクライアント、HAIP の Wallet（`attest_jwt_client_auth`。HAIP §4.4.1 が FAPI のクライアント認証を置き換える）、MCP の公開クライアントが同居できる。サーバー全体の切り替えでは、後の 2 つが使えなくなる。
  - FAPI の制約の多くは、すでにクライアントの属性（`dpop_bound_access_tokens`、`require_pushed_authorization_requests`、`token_endpoint_auth_method`）で表せる。FAPI モードは、それらをまとめて、外せない形でかける。
- 見送った案
  - サーバー全体の 1 つのスイッチ: 上の同居ができない。
  - サーバー全体の既定値とクライアント単位の上書きの両方: 組み合わせが増え、検査と文書が重くなる。必要になったら、登録ポリシーで「DCR のクライアントに `fapi2` を強制する」設定を足せば足りる。
- 署名アルゴリズムは ES256 だけにする。FAPI は「PS256、ES256、EdDSA を使う」と定め、ES256 だけでも満たす。PS256 と EdDSA は、要望があれば別の Issue にする。

### 5.2 属性

| 項目 | 契約 |
|---|---|
| ドメインの型 | `komainu_domain::SecurityProfile`（`enum SecurityProfile { Fapi2 }`、`as_str()` は `"fapi2"`、`FromStr` は `"fapi2"` だけを受け、他は `DomainError::invalid("security_profile", "unknown value")`）。`Client`、`ClientRecord`、`NewClient` に `security_profile: Option<SecurityProfile>` を足す（`None` は制約なし）。`ClientUpdate` には `security_profile: Option<Option<SecurityProfile>>` を足す（外側の `None` は変えない、`Some(None)` は外す） |
| 保存 | `clients.security_profile TEXT NULL CHECK (security_profile IN ('fapi2'))`。マイグレーションは実装時の最後の番号の次（今は `0029_client_security_profile.sql`）。既存の行は `NULL` |
| 管理 CLI | `komainu client create --security-profile fapi2`（値は `fapi2` だけ）。`komainu client update --security-profile <fapi2\|none>`（`none` は外す。CLI の値の読み取りで `Some(None)` にし、`FromStr` には渡さない）。表示の元の `ClientView` に `security_profile: Option<SecurityProfile>` を足す。`client show` と `client list` の `--output json` に `security_profile`（なければ `null`）。`client show --output text`（`print_client_details`）は既存の項目と同じく、なければ値を空にして `security_profile:` の行を出す。`client list --output text`（1 行のタブ区切り）には足さない |
| 動的クライアント登録（RFC 7591 / 7592） | クライアントメタデータの独自メンバー `security_profile`（文字列）。値は `"fapi2"` だけ。他の文字列や文字列でない値は `400 invalid_client_metadata`。登録と読み出しの応答に、付いていれば返す。**一度付けたら DCR では外せない**: RFC 7592 の更新で、`fapi2` のクライアントの要求に `security_profile` がないか別の値なら `400 invalid_client_metadata`（`security_profile cannot be removed`）。外せるのは管理 CLI だけ |
| Client ID Metadata Document | 同じメンバー名と値。不正な値と、一度 `fapi2` で取り込んだクライアントの文書からメンバーが消えた場合は、既存の文書の検証の失敗（`TerminalReason::InvalidDocument`）と同じ扱い |
| メタデータ（RFC 8414） | 変えない。メンバーは足さない |

### 5.3 制約

`security_profile = fapi2` のクライアントに、登録時と要求時の両方で次をかける。

- **登録時**: 作成、更新、DCR の登録と更新、CIMD の取り込み。違反は、DCR では `400 invalid_client_metadata`（`error_description` に最初の違反を 1 つ）、CIMD では `TerminalReason::InvalidDocument`（既存の文書の検証の失敗と同じ。`/authorize`・`/par` の応答も既存のまま）、CLI では終了コード 1 とメッセージ。
- **正規化**: `fapi2` を付けた登録・更新では、保存の前に下の表の「登録時」の列のとおり値を書き込む。読み替えはしない。`fapi2` を外しても（CLI の `none`）、書き込んだ値はそのまま残る。
- **更新での「省略」**: CLI の `update`（と RFC 7592 の更新で既存の値を引き継ぐ項目）では、省略された項目は保存済みの値で判定する。認証方式は、保存済みの値が `private_key_jwt` でなければ違反にし、書き換えない（「省略したときは `private_key_jwt`」は作成と DCR の登録・CIMD の取り込みだけ）。DPoP、PAR、2 つの署名アルゴリズムは、保存済みの値によらず `true` と `ES256` を書き込む（明示の `false`・`RS256` だけが違反）。
- **要求時**: 登録時の検査を通った値でも、サーバーの設定の変更（`oauth.disabled_auth_methods`、`signing.algorithms` など）と、次の表の「要求時」の列の確認は要求ごとに行う。

| 制約 | FAPI の節 | 登録時 | 要求時 |
|---|---|---|---|
| 機密クライアントで、`token_endpoint_auth_method` は `private_key_jwt` | §5.3.2.1-3、-6 | 省略したときは `private_key_jwt` にする（CLI の `create` の `--auth-method`、DCR・CIMD の `token_endpoint_auth_method`。`jwks` か `jwks_uri` がなければ既存の検査で違反）。他の方式（`none`、`client_secret_*`、`attest_jwt_client_auth*`）の明示は違反 | `/token`、`/par`、`/revoke`、`/introspect` で、`private_key_jwt` 以外の認証は `401 invalid_client` |
| DPoP に結び付いたアクセストークンだけ | §5.3.2.1-4 | `dpop_bound_access_tokens` に `true` を書き込む。`false` の明示（CLI の `--dpop-bound-access-tokens false`、DCR・CIMD の `false`）は違反 | `/token` で Proof がなければ `400 invalid_dpop_proof`（既存の `dpop_bound_access_tokens` の処理） |
| PAR を必須にする | §5.3.2.2-3 | `require_pushed_authorization_requests` に `true` を書き込む。`false` の明示（CLI の `update --require-pushed-authorization-requests false`、DCR・CIMD の `false`）は違反。CLI の `create` のこのオプションは値を取らないフラグなので、明示の違反はない | `request_uri` のない `/authorize` は既存の PAR 必須の処理 |
| PAR で `redirect_uri` を必須にする（G-2） | §5.3.2.2-6 | — | `/par` で `redirect_uri` がなければ `400 invalid_request`、`error_description` は既存の `redirect_uri is required for this client` |
| アサーションの `aud` は issuer の文字列だけ（G-1） | §5.3.2.1-8 | — | 配列、エンドポイントの URL は `401 invalid_client`（監査の理由 `audience`） |
| 署名は ES256 だけ（G-3） | §5.4.1-1.2 | `access_token_signing_alg` と `introspection_signed_response_alg` に `ES256` を書き込む（アクセストークンの形式が opaque でも書き込む）。CLI はこの 2 つのオプションの clap の既定値（`RS256`）をやめて `Option` にし、省略時は `fapi2` なら `ES256`、そうでなければ今どおり `RS256` にする。`RS256` の明示は違反。DCR・CIMD では、クライアントが送れないこの 2 つの値を、サーバーのポリシー（`registration.access_token_signing_alg`、`client_metadata_document.access_token_signing_alg`）によらず `ES256` にする | `RS256` のアサーションは `401 invalid_client`、`RS256` の DPoP の Proof は `400 invalid_dpop_proof` |
| 認可コードの有効期間は 60 秒以下 | §5.3.2.1-11 | — | `min(oauth.authorization_code_ttl_secs, 60)` 秒 |
| `request_uri` の `expires_in` は 600 秒未満 | §5.3.2.2-12 | — | `min(oauth.pushed_authorization_request_ttl_secs, 599)` 秒 |
| DPoP の Proof の `iat` は 10 秒先まで受け入れ、60 秒より先は拒む | §5.3.2.1-13 | — | 許容幅に `dpop.iat_leeway_secs` を 10〜60 に収めた値を使う。アサーション（`ASSERTION_LEEWAY`、60 秒固定）はもともと満たすので変えない |
| リダイレクト URI | §5.3.2.2-8 | 既存の機密クライアントの規則（`https` だけ）のまま | — |

リフレッシュトークンは、FAPI クライアントが機密クライアントなので、既存の規則（認証方式が `none` でないクライアントのトークンはローテーションしない）で §5.3.2.1-9 を満たす。

### 5.4 サーバー全体の値の扱い

- 認可コードと `request_uri` の有効期間、DPoP の `iat` の許容幅は、サーバー全体の設定のままとし、FAPI クライアントにだけ §5.3 の上限をかける。設定の検査は変えない。
- サーバーの署名鍵の `signing.algorithms` は変えない。アクセストークンの形式が JWT の FAPI クライアントは ES256 の鍵が要るので、`signing.algorithms` に `ES256` がないサーバーでは、既存の検査（`AdminError::AccessTokenAlgorithmNotEnabled`。DCR・CIMD では、その検査が今返すのと同じ応答）で登録を違反にする。opaque 形式のクライアントには、この検査を足さない（JWT の Introspection 応答を求められたときの鍵の扱いは今のまま）。
- メタデータは、サーバー全体で受け付けるものを示す。FAPI クライアントにだけ狭くなることは、準拠表の `### Per-client profile` と手引きに書く。

### 5.5 受け入れ条件（次の PR）

- `security_profile = fapi2` で `client_secret_basic` を明示したクライアントを DCR で登録すると、`400 invalid_client_metadata` になる。`token_endpoint_auth_method` を省き `jwks` を付けると、`private_key_jwt` で登録され、`dpop_bound_access_tokens` と `require_pushed_authorization_requests` が `true`、2 つの署名アルゴリズムが `ES256` になる。
- `fapi2` の DCR のクライアントが RFC 7592 の更新で `security_profile` を省くと、`400 invalid_client_metadata` になる。管理 CLI の `update --security-profile none` では外れ、`dpop_bound_access_tokens` などは `true` のまま残る。
- `security_profile = fapi2` のクライアントが `redirect_uri` のない `/par` を送ると、`400 invalid_request` になる。`attest_jwt_client_auth` のクライアントでも同じ。同じ要求を属性のない `private_key_jwt` のクライアントが送ると、今のとおり通る（登録が 1 つのとき）。
- `security_profile = fapi2` のクライアントが `aud` に `{issuer}/token` を入れたアサーションを送ると、`401 invalid_client` になる。`aud` が issuer の文字列なら通り、issuer だけを入れた配列は `401 invalid_client` になる。
- `security_profile = fapi2` のクライアントの RS256 のアサーションは `401 invalid_client`、RS256 の DPoP の Proof は `400 invalid_dpop_proof` になる。
- `oauth.authorization_code_ttl_secs = 300` のサーバーで、FAPI クライアントの認可コードは 60 秒で期限が切れ、他のクライアントのものは 300 秒生きる。
- `oauth.pushed_authorization_request_ttl_secs = 600` のサーバーで、FAPI クライアントの `/par` の `expires_in` は 599 になる。
- `dpop.iat_leeway_secs = 120` のサーバーで、FAPI クライアントの `/token` に `iat` が 90 秒先の Proof を送ると `400 invalid_dpop_proof` になる。`dpop.iat_leeway_secs = 5` のサーバーで、8 秒先の Proof は通る。
- 準拠表の `Met when configured` の行のうち、FAPI モードで満たされるものの `Notes` に、`security_profile = "fapi2"` が書かれる。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2 --> T3
```

### T1. ギャップの Issue を作る

- 依存: なし
- 対象: GitHub Issues、`docs/design/changes/fapi2-security-profile/README.md`（§4.6.1 の「Issue」列）
- 内容: §4.6.1 の G-1〜G-5 について、既存の Issue を探し、なければ README の規約で作る（タイトルは表のとおり、ラベルは表のとおり、マイルストーンなし、本文の末尾に `- トラッキング: #40`）。番号を §4.6.1 の「Issue」列に書く。F-5
- 完了条件: G-1〜G-5 のそれぞれに開いた Issue があり、§4.6.1 に番号が書かれている（G-5 の #270 は、T2 で従わないと決めて not planned で閉じた）。同じタイトルの Issue が 2 つない。
- 検証: §4.6.1 の各番号について `gh issue view <n> --json state,title,labels` が `OPEN` で、タイトルとラベルが表のとおり。`gh issue list --state all --search "FAPI 2.0 SP in:title" --json number,title` で同じタイトルが 2 件ない。

### T2. 準拠表を書く

- 依存: T1
- 対象: `docs/security/fapi2-security-profile.md`（新規）、`docs/design/changes/fapi2-security-profile/README.md`（§4.6.1 に足したギャップ、§4.6.2 のテストのない行）
- 内容: §4.1〜§4.5 のとおりに書く。FAPI 2.0 の本文を読み直し、§4.4 にない要件があれば足す。新しいギャップは T1 と同じ手順で Issue にし、§4.6.1 に足す。`## Notes` に `### Per-client profile`（§4.5 と §5 の要約。FAPI モードは #40 で入る）、`### Mutual TLS`（mTLS がないこと、#40）、`### HAIP`（HAIP が FAPI の何を採り、何を置き換えるか。§4.5 の「HAIP が採る行」の定義を、除く行の節番号を挙げて英語で書く。haip.md の `### FAPI 2.0` へのリンク）を書く。F-1〜F-5
- 完了条件: §2.3 の F-1〜F-5 の受け入れ条件を満たす。
- 検証:
  - `python3 -I scripts/check_md_links.py docs/security/*.md` が何も出さず 0 で終わる。
  - テスト名の存在の確認: 準拠表の各 `Test:`・`Tests:` に書いた名前について、リンク先のファイルに `fn <名前>` がある（`grep -n "fn <名前>" <ファイル>` を全件に流すスクリプトで確かめ、結果を報告する）。
  - 行の数: 次の正規表現で `grep -cE` した件数が、期待する件数以上である（T2 で本文から行を足したら、その分だけ増える）。

    節ごとの式と期待する件数（`grep -cE '<式>' docs/security/fapi2-security-profile.md`）:

    ```text
    §5.3.2.1 の項目      ^\| §5\.3\.2\.1-[0-9]+ \|              14
    §5.3.2.1 の NOTE     ^\| §5\.3\.2\.1 Note [0-9] \|          2（Note 1、Note 3）
    §5.3.2.2 の項目      ^\| §5\.3\.2\.2-[0-9]+ \|              14
    §5.3.2.2 の NOTE     ^\| §5\.3\.2\.2 Note [0-9] \|          3（Note 1〜3）
    §5.3.2.3             ^\| §5\.3\.2\.3 \|                      1
    §5.4.1               ^\| §5\.4\.1-[0-9.]+ \|                 6（1.1、1.2、1.3、2、3、4）
    §5.4.2               ^\| §5\.4\.2-[0-9]+ \|                  3
    §5.4.3               ^\| §5\.4\.3( \||-3 \|)                 3
    末尾の行             ^\| — \| Client and resource server requirements not listed above   1
    ```

### T3. 一覧、相互リンク、HAIP の準拠表、CHANGELOG、サイトを更新する

- 依存: T2
- 対象: `docs/security/README.md`、`docs/security/haip.md`、`README.md`、`CHANGELOG.md`、`site/src/data/specs.ts`、`site/src/i18n/doc-headings.ts`、`site/src/i18n/en.ts`、`site/src/i18n/ja.ts`
- 内容: §4.7 のとおりに更新する。F-7
- 完了条件: §2.3 の F-7 を満たす。`grep -n "#40" docs/security/README.md docs/security/haip.md README.md` に出るのが、RFC 9700 の行（mTLS）と、FAPI モードが #40 で入ることを述べる文だけである。
- 検証:
  - `python3 -I scripts/check_md_links.py docs/security/*.md`
  - `cd site && npm ci && npm run build && npm run check:links`
  - `git diff --stat origin/develop -- crates` が空

## 7. 未決事項

なし。
