# FAPI 2.0 Message Signing の準拠表と適合テスト 設計書

- 状態: レビュー済み
- 最終更新: 2026-12-19
- 関連: [#41](https://github.com/ryoshrimp/komainu/issues/41)、[FAPI 2.0 Message Signing（Final）](https://openid.net/specs/fapi-message-signing-2_0-final.html)、[FAPI 2.0 の適合テストの設計](../../conformance/fapi2.md)、[JAR](../jar/README.md)、[JARM](../jarm/README.md)、[Introspection の署名アルゴリズム](../introspection-signing-alg/README.md)、[チェックリストの書き方](../../../security/README.md)

## 1. 概要

JAR（RFC 9101）、JARM、署名付きの Introspection 応答（RFC 9701）は実装済みだが、FAPI 2.0 Message Signing としての準拠表と適合テストがない。要件を 1 行ずつ対応状況とテストに結び付けた準拠表 `docs/security/fapi2-message-signing.md` を作る。あわせて、適合テストの環境 `conformance/fapi2/` に `fapi2-message-signing-final-test-plan` を足し、手動と週 1 回のワークフローで走らせる。`crates/` は変えない。

## 2. 要件

### 2.1 利用者と目的

- FAPI 2.0 Message Signing への準拠を調べる運用者: どの要件を、どの設定で満たすかを準拠表で読む。
- komainu のメンテナー: JAR と JARM の回帰を、週 1 回の適合テストで拾う。

### 2.2 スコープ

- やること
  - 準拠表の新設と、`rfc9101.md`、`jarm.md`、`rfc9701.md` の FAPI の節の縮小、索引・README・サイトの更新
  - `conformance/fapi2/` への Message Signing のプランの追加、`run.sh` のプランの選択、ワークフローの matrix 化
  - 手順書 `docs/conformance/fapi2.md` と設計 `docs/design/conformance/fapi2.md` の更新、CHANGELOG
  - 走らせて落ちたモジュール（komainu の不足が原因のもの）の Issue 化
- やらないこと
  - `crates/` の修正。不足が見つかったら Issue にするだけ
  - JAR だけ、JARM だけのプラン。両方を有効にした 1 プランで、両方の検査が走る
  - `sender_constrain=mtls`（証明書に結び付いたトークンは未対応、#40）、`client_auth_type=mtls`（komainu は対応しているが、この環境のプロキシと PKI がクライアント証明書を扱わない）、`openid_connect`、`authorization_request_type=rar`、`grant_management=enabled` のバリアント
  - `security_profile = "fapi2"` と `require_signed_request_object`・`response_modes` の連動（[JAR](../jar/README.md) と [JARM](../jarm/README.md) で決めたとおり）
  - 署名付きの Introspection 応答の適合テスト。スイートのこのプランに該当するモジュールがない
  - `docs/getting-started.md` への追記。署名を必須にするクライアントの作り方は準拠表の `## Notes` に書く
  - OpenID Foundation への認定の申請、必須チェックへの追加

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 準拠表 | `docs/security/fapi2-message-signing.md` に §4.1 の行がすべてあり、`Notes` に挙げたテスト名が、リンク先のファイルに実在する。[書き方](../../../security/README.md)に従い、`python3 -I scripts/check_md_links.py docs/security/*.md` が 0 で終わる |
| F-2 | 正本を 1 つにする | `rfc9101.md`、`jarm.md`、`rfc9701.md` の `FAPI 2.0 Message Signing` の節が、見出しと、どの節の要件かの説明と新しい表へのリンク（3 行以内）だけになる。「準拠表がまだない」「適合テストを走らせていない」という記述が `docs/security/` と `docs/conformance/` に残らない |
| F-3 | サイト | 仕様の一覧に `fapi2-message-signing` があり、`cd site && npm run build && npm run check:links` が通る |
| F-4 | プランの選択 | `run.sh security-profile`、`run.sh message-signing`、`run.sh all` がそれぞれのプランを走らせる。引数なしは `all` と同じ。知らない引数は使い方を標準エラーに出して 2 で終わる |
| F-5 | Message Signing のプラン | `run.sh message-signing` が §4.2 のプランを走らせ、全モジュールの結果を `.work/results/` に書き出す |
| F-6 | 既存のプランを変えない | `run.sh security-profile` の結果が今と同じ（47 モジュール、`PASSED` 42、`REVIEW` 3、`SKIPPED` 2、終了コード 0） |
| F-7 | 想定ファイル | 想定するスキップがプランごとのファイルにあり、`run.sh all` が終了コード 0 で終わる（komainu の不足が見つかった場合を除く） |
| F-8 | ワークフロー | `Conformance (FAPI 2.0)` が 2 つのプランを別々のジョブで走らせる。片方が落ちても、もう片方は最後まで走り、結果は両方ともアーティファクトになる |
| F-9 | 不足の Issue | `FAILED`、`WARNING`、`INTERRUPTED`、想定外の `SKIPPED` のうち、komainu が原因のものが、原因ごとに 1 件の Issue（本文に `Refs #41`）になっている。該当がなければ作らない。スイートや環境が原因のものは、環境で直せれば直し、直せなければ理由を `comment` に書いて想定ファイルに入れ、手順書の Known failures に書く |
| F-10 | 手順書 | `docs/conformance/fapi2.md` に 2 つのプランのバリアント、走らせ方、最新の結果と既知の失敗がある |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 走行時間 | CI の各ジョブが 90 分以内 | ワークフローの実行時間（予備実行ではプランの部分が 150 秒） |
| N-2 | 秘密 | 鍵と秘密は `conformance/fapi2/.work/` の中だけに作り、git の管理外にする。CI がアーティファクトにするのは `.work/results` だけ（今と同じ。鍵はテスト専用で、CI では実行ごとに作る。手元では `.work/pki` を再利用する） | `git check-ignore conformance/fapi2/.work/` |
| N-3 | CI の権限 | `contents: read` だけ | ワークフローの定義 |

### 2.5 前提と制約

- スイートは `conformance/common/versions.env` の `release-v5.3.5`（コミット `246b2c14b8562012b02d0ac462d667fe49e1a937`）。バリアントの名前と値は、このコミットのソース（`FAPI2MessageSigningFinalTestPlan` と `net.openid.conformance.variant`）で確かめた。
- 設計のための予備実行（2026-12-19、リポジトリの外の複製で §4.2 のプランを実行）の結果は 61 モジュールで、`PASSED` 55、`REVIEW` 3、`SKIPPED` 3、`FAILED` と `WARNING` は 0。想定ファイルにないスキップが 1 つ（§4.4 の 3 番目）あった。2 つのプランを続けて走らせる `all`（データベース、`alias`、ユーザーの共用）は、T2 で初めて確かめる。
- `docs/security/`、`docs/conformance/`、README、CHANGELOG、`conformance/` のコメントは英語、設計書は日本語で書く。

## 3. 全体構成

| コンポーネント | 責務 | 配置 | 詳細 |
|---|---|---|---|
| 準拠表 | Message Signing の認可サーバーの要件と対応状況 | `docs/security/fapi2-message-signing.md` と関係する文書、サイト | §4.1、§5.1 |
| 適合テストの環境 | 2 つのプランの準備と実行 | `conformance/fapi2/` | §4.2〜§4.4、§5.2 |
| ワークフロー | 手動と週 1 回の実行 | `.github/workflows/conformance-fapi2.yml` | §5.3 |
| 手順書と設計 | 走らせ方、結果、決めた理由 | `docs/conformance/fapi2.md`、`docs/design/conformance/fapi2.md` | §5.4 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| バリアント | JAR と JARM を両方有効にした 1 プラン | 1 回で両方の検査が走り、クライアントの設定が 1 種類で済む | 個別の 2 プラン、両方と個別の 3 プラン（重なるモジュールが多い） |
| プランの選び方 | `run.sh` の引数と CI の matrix | `conformance/vci/` と同じ形。片方の失敗がもう片方を止めない | 1 回の実行で必ず両方を続ける |
| クライアント | プランごとに別の `client_id` | `require_signed_request_object` と `response_modes = ["jwt"]` のクライアントは、Security Profile のプランの署名なしの要求と平文の応答を受けられない | プランの前に `client update` で切り替える（順序に依存する） |
| スイートの設定 | 1 つのひな形 `plans/fapi2.json` を、プランごとの値で埋める | ブラウザ操作と 5 モジュールの `override` は両方のプランで同じ。モジュール名も同じ（`fapi2-security-profile-final-...`） | ひな形をもう 1 つ作る（200 行あまりが重複する） |
| 想定スキップ | プランごとのファイル | スイートは、どのモジュールにも使われなかった項目があると失敗で終わる。RS256 の Request Object のモジュールは Message Signing のプランにしかない | 1 つのファイルを共用する |

## 4. コンポーネント間の契約

### 4.1 準拠表の行

列は `| Section | Requirement | Status | Notes |`。キーワードのある行の `Requirement` は `MUST: ...` の形で始める（仕様の `shall` は、既存の FAPI 2.0 Security Profile の表と同じく `MUST` と書く）。キーワードのない行は `(no keyword) ...` で始める。

「See の対象」がある行の `Notes` は、規約どおり `See <節> (<要約>) of the [RFC 9101 checklist](rfc9101.md).` の形の参照で始め、そのあとに設定とテスト名（ファイルへのリンク付き）を書く。参照は括弧の要約が指す行だけを対象にし、同じ節のほかの行（任意で未対応の Nested JWT、`fragment.jwt`、`form_post.jwt` など）の Status は写さない。

| Section | 要件（要旨） | See の対象 | Status | Notes に入れる根拠とテスト |
|---|---|---|---|---|
| §5 | MUST: FAPI 2.0 Security Profile のすべての規定に従う | [Security Profile の表](../../../security/fapi2-security-profile.md) の §5.4.1-1.1（follow RFC 8725） | Partially met | Security Profile の表で最も弱い行（§5.4.1-1.1）に合わせる。ほかの行は Security Profile の表を見る、と書く。`The rest is tracked by #137.` で終える |
| §5.3.1-1 | MUST: `/par` で署名付き Request Object に対応し、使用を必須にでき、検証する | RFC 9101 §6.2（validate the signature）、§10.5（require signed Request Objects） | Met when configured | `oauth.require_signed_request_object`、またはクライアントの `require_signed_request_object`。`security_profile = "fapi2"` だけでは有効にならない。FAPI クライアントは `ES256` だけ。`a_signed_request_object_alone_is_pushed_and_used_by_authorize`、`client_attribute_requires_a_signed_request_object`、`server_setting_requires_a_signed_request_object`、`fapi2_clients_take_es256_only_and_no_key_is_fetched`（`crates/application/tests/pushed_authorization.rs`）、`a_signed_request_object_can_be_required_for_a_client`（`crates/http/tests/par.rs`）、`rows_6_and_7_keys_and_signature`（`crates/application/src/authorization/request_object.rs`） |
| §5.3.1-2 | MUST: `aud` が issuer、または issuer を含む配列であることを求める | RFC 9101 §4（`iss` and `aud`） | Met | `row_9_aud`（`request_object.rs`）、`typ_and_audience_forms_are_accepted`（`pushed_authorization.rs`） |
| §5.3.1-3 | MUST: `nbf` を求め、60 分より前のものを拒む | — | Met | `request object nbf is too old`。60 分ちょうどは通る。`row_12_nbf_is_required`、`row_13_nbf_age_boundary`（`request_object.rs`）、`the_time_boundaries_are_inclusive`（`pushed_authorization.rs`） |
| §5.3.1-4 | MUST: `exp` を求め、`nbf` から 60 分を超えるものを拒む | — | Met | `request object lifetime is too long`。60 分ちょうどは通る。`row_10_exp_with_leeway`、`row_14_lifetime_boundary`（`request_object.rs`）、`the_time_boundaries_are_inclusive`（`pushed_authorization.rs`） |
| §5.3.1-5 | MUST: `typ` が `oauth-authz-req+jwt` の Request Object を受ける | RFC 9101 §10.8（the `typ` header） | Met | `typ` なしも受け、ほかの値は拒む。`row_4_typ`、`typ_may_be_absent_or_written_either_way`（`request_object.rs`）、`typ_and_audience_forms_are_accepted`（`pushed_authorization.rs`） |
| §5.3.3 | OPTIONAL: クライアントメタデータ `response_modes`。省略時は、対応するどの `response_mode` も使える | — | Met | CLI、DCR、CIMD で受ける。`cli_response_modes_and_authorization_signed_response_alg_are_created_updated_and_shown`（`crates/server/tests/cli.rs`）、`response_modes_and_authorization_signed_response_alg_are_registered_and_returned`（`crates/application/tests/registration.rs`）、`response_modes_and_authorization_signed_response_alg_are_read_from_the_document`（`crates/application/tests/client_metadata.rs`）、`query_jwt_is_the_same_as_jwt`（`crates/application/tests/jarm.rs`。省略したクライアントが `jwt` と `query.jwt` を使う） |
| §5.4.1 | MUST: JARM の署名付き認可応答に対応し、使用を必須にでき、発行する | JARM §2.1（`iss`, `aud` and `exp`）、§2.2（the JWT is signed）、§2.3.4（`jwt` is `query.jwt`） | Met when configured | `response_modes = ["jwt"]`（`--response-mode jwt`）と `[signing]`。必須にしたクライアントが `response_mode` を付けないと `invalid_request`（`response_mode is not allowed for this client`）になり、それも JWT で返る。FAPI クライアントは `ES256` だけ。`the_code_response_is_a_signed_jwt`、`a_client_that_requires_jwt_gets_every_error_as_a_jwt`、`consent_and_denial_give_jwts`（`crates/application/tests/jarm.rs`）、`the_decision_redirects_with_a_signed_response`（`crates/http/tests/jarm.rs`） |
| §5.4.1 NOTE | SHOULD: RFC 9207 の `iss` は JWT の中だけに入れる | JARM §2.3.1（`query.jwt`） | Met | `a_response_without_state_has_no_state_and_no_iss_in_the_query`（`crates/application/tests/jarm.rs`） |
| §5.5.1 | MUST: JWT 形式の Introspection 応答を RFC 9701 に従って署名する | RFC 9701 §5（the response is signed） | Met | 署名できなければ `500` で、署名なしの JWT は返さない。要件は「JWT 形式で返すなら署名する」なので、設定によらず `Met`。アルゴリズムは Security Profile §5.4.1-1.2 の要件で、§5 の行が扱う。`introspection_signed_response_alg` は `ES256`（`komainu client create` の既定）か `RS256` で、このうち FAPI 2.0 が許すのは `ES256` だけ（FAPI 2.0 が許すほかの `PS256` と `EdDSA` に komainu は対応していない）。`jwt_response_for_an_active_token`、`jwt_response_uses_the_clients_algorithm`、`jwt_response_without_signing_is_a_server_error`（`crates/application/tests/introspection.rs`）、`jwt_accept_header_gets_a_jwt`、`jwt_without_signing_is_a_500`（`crates/http/tests/introspect.rs`） |
| §5.6.1 | 追加の要件はない。ID トークンの署名は Security Profile §5.4.1 が求める | — | Not applicable | komainu は OpenID Connect に対応せず、ID トークンを発行しない |
| §6.1 | SHOULD NOT: 認可応答を暗号化する | JARM §5.4（encrypt the response） | Met | JARM の応答は署名だけで、暗号化しない |
| §6.2 | MUST: Introspection を呼ぶリソースサーバーを通常のクライアントと取り違えず、トークンの情報を見る権限があることを確かめる | RFC 9701 §3（authorizes the caller）、§5（a token not meant for the caller is `active: false`） | Met | `introspection_allowed` と `introspection_resources`。`only_a_token_for_the_callers_resources_is_active`、`jwt_response_for_a_client_not_allowed_to_introspect_is_invalid_client`（`introspection.rs`）、`caller_without_permission_gets_401`（`introspect.rs`） |
| §7 | MUST: 否認防止のために署名付きメッセージを保存するなら、アクセス制御などでデータを守る | — | Not applicable | 保存する運用者の要件。komainu は署名付きのメッセージ（Request Object、JARM の JWT、Introspection の JWT）を保存しない。`/par` が保存するのは検証後のパラメーターだけで、監査には署名付きだったこと（`request_object: signed`）だけを残す。署名を証拠として残したい運用者は、komainu の手前で記録する |
| — | `Client and resource server requirements not listed above`（規約の文言） | — | Not applicable | §5.3.2、§5.4.2、§5.5.2、§5.6.2。要件のない §5.1、§5.2、§6.3〜§6.6、§8 も省いたと書く |

§5.3.1 の枝番は、仕様の箇条書きの順番である（仕様には番号がない）。そのことを表の前の箇条書きに書く。

### 4.2 プラン

| `run.sh` の名前 | スイートのプラン |
|---|---|
| `security-profile` | `fapi2-security-profile-final-test-plan[openid=plain_oauth][client_auth_type=private_key_jwt][sender_constrain=dpop][fapi_profile=plain_fapi]`（今と同じ） |
| `message-signing` | `fapi2-message-signing-final-test-plan[openid=plain_oauth][client_auth_type=private_key_jwt][sender_constrain=dpop][fapi_profile=plain_fapi][fapi_request_method=signed_non_repudiation][fapi_response_mode=jarm]` |

`authorization_request_type` と `grant_management` は指定しない（スイートの既定値の `simple` と `disabled` になる）。

### 4.3 クライアントと、ひな形の値

| プラン | `client_id` | `client create` に足す指定 | ひな形の `@client_prefix@` | ひな形の `@profile_name@` |
|---|---|---|---|---|
| `security-profile` | `komainu-fapi2-1`、`komainu-fapi2-2` | なし（今と同じ） | `komainu-fapi2` | `Security Profile` |
| `message-signing` | `komainu-fapi2-ms-1`、`komainu-fapi2-ms-2` | `--require-signed-request-object --response-mode jwt` | `komainu-fapi2-ms` | `Message Signing with JAR and JARM` |

- ほかの指定（`--security-profile fapi2`、`private_key_jwt`、鍵、グラント、redirect URI、audience、scope）は両方で同じ。鍵（`.work/pki/suite/client{1,2}`）とスイートの `alias`（`komainu-fapi2`）も共用する。プランは続けて走り、同時には走らないので、`alias` は衝突しない。
- Message Signing のクライアントの `--name` は `fapi2 message signing conformance client N`。
- `authorization_signed_response_alg` は指定しない。`--security-profile fapi2` で `ES256` になる。
- どのプランを選んでも、4 つのクライアントをすべて作る。
- `plans/fapi2.json` の `client.client_id` は `@client_prefix@-1`、`client2.client_id` は `@client_prefix@-2`、`description` は `komainu FAPI 2.0 @profile_name@ (private_key_jwt, DPoP, plain OAuth)` にする。ほかは変えない。

### 4.4 想定するスキップ

`expected-skips.json` を次の 2 つに分け、元のファイルは消す。失敗と警告の `expected-failures.json`（空）は共用する。片方のプランだけの項目が必要になったら、同じ形でプランごとに分ける。

| ファイル | 項目 |
|---|---|
| `expected-skips.security-profile.json` | 今の `expected-skips.json` と同じ 2 つ |
| `expected-skips.message-signing.json` | 同じ 2 つと、`fapi2-security-profile-final-ensure-signed-request-object-with-RS256-fails` |

3 つ目の理由（`comment`、英語）: スイートは、クライアントの鍵の `alg` が PS256 のときだけこのモジュールを走らせる（`FAPI2SPFinalEnsureSignedRequestObjectWithRS256Fails`）。komainu の FAPI クライアントは ES256 だけなので飛ばされ、認定の妨げにならないとスイート自身が書いている。RS256 の Request Object の拒否は、`fapi2_clients_take_es256_only_and_no_key_is_fetched`（`crates/application/tests/pushed_authorization.rs`）と `row_3_alg_none_and_fapi2_rs256`（`crates/application/src/authorization/request_object.rs`）で確かめている。

## 5. コンポーネント詳細

### 5.1 準拠表と関係する文書

- `docs/security/fapi2-message-signing.md`: 構成は[書き方](../../../security/README.md)の順（題名 `# FAPI 2.0 Message Signing checklist`、前置き、`Checked on` などの箇条書き、`Status` の定義、表、`## Notes`）。`Status` の定義は、使う値（`Met`、`Met when configured`、`Partially met`、`Not applicable`）だけを書く。`## Notes` に次の 2 つを置く。
  - `### Requiring signed messages`: 署名付きの要求と応答を必須にするクライアントの作り方（`komainu client create --security-profile fapi2 --require-signed-request-object --response-mode jwt ...`）と、必須化が `security_profile = "fapi2"` に含まれない理由（別のプロファイルのため）。
  - `### Conformance suite`: [適合テストの手順書](../../../conformance/fapi2.md)へのリンクと、§5.3.1 を確かめるモジュール（`fapi2-security-profile-final-` に続く `ensure-unsigned-request-at-par-endpoint-fails`、`ensure-request-object-with-bad-aud-fails`、`ensure-request-object-with-multiple-aud-succeeds`、`ensure-request-object-without-nbf-fails`、`ensure-request-object-with-nbf-over-60-fails`、`ensure-request-object-without-exp-fails`、`ensure-request-object-with-exp-over-60-fails`）。§5.4.1 には専用のモジュールがなく、認可応答を受けるモジュール（`happy-flow`、`user-rejects-authentication` など）の中で検査されることも書く。Introspection の署名は、このプランでは確かめないことも書く。#41 の HTTP Message Signatures はこの仕様に含まれないことと [rfc9421.md](../../../security/rfc9421.md) へのリンクも 1 文書く。T1 の時点では手順書はまだ古いので、この節は T3 で足す。
- `rfc9101.md`、`jarm.md`、`rfc9701.md`: `FAPI 2.0 Message Signing` の見出しを残し、本文を、どの節の要件かと新しい表へのリンクだけ（3 行以内）にする。`rfc9701.md` では節の中の表も消す。根拠は §4.1 の `Notes` に移してある。`rfc9701.md` の鍵の長さと `none` の行は Security Profile の表にあるので移さない。`See also` に新しい表を足す。`rfc9701.md` の `Checked on` は、節の表に触れた部分を直す。
- `fapi2-security-profile.md`: `See also` に新しい表を足す。
- `docs/security/README.md`: 索引の `FAPI 2.0 Security Profile` の次に `| FAPI 2.0 Message Signing | [fapi2-message-signing.md](fapi2-message-signing.md) | Authorization server | #137 |` を足す。
- ルートの `README.md`: FAPI 2.0 Security Profile の項目の次に、準拠表の項目を足す。
- サイト: `site/src/data/specs.ts` の `fapi2-security-profile` の次に `fapi2-message-signing`（`numbers: ['FAPI 2.0 MS']`、`urls` は仕様の URL、`related: ['fapi2-security-profile', 'rfc9101', 'jarm', 'rfc9701']`、`guides: ['fapi2']`）を、英語と日本語の `summary` と `plain` つきで足す（型は既存の項目と同じ。`plain` は 1 段落目が仕様の説明、2 段落目が komainu の対応）。`rfc9101` と `jarm` の `related` に新しい id を足す。`rfc9701` と `fapi2-security-profile` は既に 4 個なので変えない。新しい見出しの訳を `site/src/i18n/doc-headings.ts` に足す（`Requiring signed messages`: 署名を必須にする、`Conformance suite`: 適合テスト）。
- `CHANGELOG.md` の `[Unreleased]` の `Added` に、準拠表の項目を足す。

### 5.2 適合テストの環境（`conformance/fapi2/`）

- `run.sh`
  - 使い方は `run.sh [security-profile|message-signing|all] [--keep|--down]`。プラン名は複数書ける。なければ `all`。重複は除き、書いた順によらず `security-profile`、`message-signing` の順に走らせる。`--down` のとき、プラン名は無視する。形は `conformance/vci/run.sh` の `PLANS` と `run_plan` にならう。
  - プランごとに、ひな形を `.work/plans/<名前>.json` に埋め、`.work/results/<名前>.log`（要約）と `.work/results/<名前>/`（スイートの zip）に書き出す。今の `fapi2.log` と `fapi2/` は `security-profile.log` と `security-profile/` になる。
  - 1 つのプランが失敗しても次のプランを走らせ、どれかが失敗なら 1 で終わる。終了コードの意味（0、1、2）は変えない。
  - `EXPECTED_SKIPS` の既定は `expected-skips.<プラン名>.json`。`EXPECTED_SKIPS` と `EXPECTED_FAILURES` を指定したときは、走らせる全プランに同じファイルを使う。空文字列なら渡さない。スイートは使われない項目を失敗にするので、プランによって項目が違うファイルは、プランを 1 つだけ選んで使う。この制約を先頭のコメントと手順書に書く。
  - 先頭のコメントを合わせて直す。
- `komainu.toml`: 変えない。`[signing].algorithms` は `["ES256"]` なので JARM の署名ができる。`require_signed_request_object` はサーバー全体では有効にしない（Security Profile のプランが通らなくなる）。
- `conformance/fapi2/README.md`: 2 つのプランと、分けた想定ファイルに合わせる。

### 5.3 ワークフロー

`.github/workflows/conformance-fapi2.yml` の `conformance` ジョブに、`strategy.fail-fast: false` と `matrix.plan: [security-profile, message-signing]` を足す。`run.sh` には matrix の値を環境変数経由で渡す（`env: PLAN: ${{ matrix.plan }}`、`run: conformance/fapi2/run.sh "$PLAN"`）。アーティファクトの名前は `conformance-fapi2-${{ matrix.plan }}`。手動の入力は足さない（2 つとも数分で終わる）。起動の条件、権限、タイムアウトは変えない。先頭のコメントを 2 つのプランに合わせる。

### 5.4 手順書と設計

- `docs/conformance/fapi2.md`: 題名を `# FAPI 2.0 conformance tests` にし、2 つのプランとバリアント、引数、プランごとのクライアント、想定スキップのファイル、結果の置き場所、CI の matrix とアーティファクト名、プランごとの最新の結果（日付、モジュール数、`PASSED`・`REVIEW`・`SKIPPED` の数）を書く。「Message Signing のプランは走らせていない」を消す。「komainu does not support mutual TLS」は、§2.2 の 2 つの `mtls` の理由に直す。スイートの集計行が「ran 62 test modules」と、実際の 61 より 1 多く出ることを、今の注記と同じように書く。
- `docs/design/conformance/fapi2.md`: 題名、バリアント、クライアント、想定ファイル、ワークフロー、結果を 2 プランに合わせ、§3.1 の理由を書く。
- `docs/design/conformance/README.md`: §1 の「FAPI 2.0 Security Profile のプランを 1 つ走らせる」という記述を 2 プランに直す。
- `docs/design/README.md`: `conformance/` の領域の行に Message Signing のプランを足す。
- `CHANGELOG.md`: `[Unreleased]` の `conformance/fapi2/` の項目に、Message Signing のプランと `run.sh` の引数を書き足す。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T3
  T2 --> T3
```

### T1. 準拠表

- 依存: なし
- 対象: `docs/security/fapi2-message-signing.md`（新規）、`docs/security/{rfc9101,jarm,rfc9701,fapi2-security-profile,README}.md`、`README.md`、`CHANGELOG.md`、`site/src/data/specs.ts`、`site/src/i18n/doc-headings.ts`
- 内容: §4.1、§5.1（`### Conformance suite` を除く）。F-1〜F-3
- 完了条件: F-1、F-2（`docs/security/` の分）、F-3 を満たす
- 検証: `python3 -I scripts/check_md_links.py docs/security/*.md README.md CHANGELOG.md`、`Notes` のテスト名ごとにリンク先のファイルで `fn <名前>` を grep、`grep -rnE "no checklist for|not run for its plans" docs/security` に Message Signing についての行がない、`cd site && npm ci && npm run build && npm run check:links`

### T2. 適合テストのプランとワークフロー

- 依存: なし
- 対象: `conformance/fapi2/run.sh`、`conformance/fapi2/plans/fapi2.json`、`conformance/fapi2/expected-skips*.json`、`conformance/fapi2/README.md`、`.github/workflows/conformance-fapi2.yml`
- 内容: §4.2〜§4.4、§5.2、§5.3。F-4〜F-8
- 完了条件: F-4〜F-7 を満たし、ワークフローが YAML として読める。F-8 の実際の実行は、マージ後に手動か週 1 回の起動で確かめ、#41 にコメントする
- 検証: `bash -n conformance/fapi2/run.sh`、`conformance/fapi2/run.sh nosuch`（2 で終わる）、`conformance/fapi2/run.sh all`（Docker が要る。約 10 分）、実行後の `git status --short`

### T3. 結果の記録と文書

- 依存: T1、T2
- 対象: `docs/conformance/fapi2.md`、`docs/design/conformance/{README,fapi2}.md`、`docs/design/README.md`、`docs/security/fapi2-message-signing.md`（`### Conformance suite`）、`site/src/i18n/doc-headings.ts`（その見出し）、`CHANGELOG.md`、本書の状態欄
- 内容: T2 の実行結果を記録する。§5.4。komainu の不足があれば Issue を作り、手順書の既知の失敗からリンクする。F-2、F-9、F-10
- 完了条件: F-2、F-9、F-10 を満たす。本書の状態が「実装済み」になる
- 検証: `python3 -I scripts/check_md_links.py docs/conformance/*.md docs/security/*.md docs/design/README.md docs/design/conformance/*.md docs/design/changes/fapi2-message-signing/README.md CHANGELOG.md`、`grep -rnE "not run yet|no checklist for|not run for its plans" docs/security docs/conformance` に Message Signing についての行がない、`cd site && npm run build && npm run check:links`

## 7. 未決事項

なし。
