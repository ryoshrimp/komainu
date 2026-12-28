# OIDC の着手前の決定 設計書

- 状態: レビュー済み
- 最終更新: 2026-12-28
- 関連: [#140](https://github.com/ryoshrimp/komainu/issues/140)、[#155](https://github.com/ryoshrimp/komainu/issues/155)、[#142](https://github.com/ryoshrimp/komainu/issues/142)、[#34](https://github.com/ryoshrimp/komainu/issues/34)、[core](../../core/README.md)、[library](../../library/README.md)、[clients の FAPI モード](../../clients/fapi2.md)、[OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)、[RFC 9470](https://www.rfc-editor.org/rfc/rfc9470)、[RFC 8176](https://www.rfc-editor.org/rfc/rfc8176)、[RFC 9700](https://www.rfc-editor.org/rfc/rfc9700)

## 1. 概要

OpenID Connect Core（#34）を設計する前に決めておかないと、後でセッション、port、DB の形をやり直すことになる 3 つを決める。(1) ログインと同意を komainu の外に任せる方法と、`acr`・`amr`・`auth_time` を誰が決めるか。(2) UserInfo で返すユーザーのクレームの供給元。(3) `nonce` を使う機密クライアントの PKCE の扱い。

この変更は設計だけで、コードは変えない。§4 とコンポーネント別ファイルの契約は、§6.2 の順で別の PR が実装する。

## 2. 要件

### 2.1 利用者と目的

- `komainu` バイナリの運用者。社内の IdP（Keycloak、Entra ID など）でのログインを設定だけで使う。または、自社のログイン・同意アプリを別プロセスでつなぐ。
- ライブラリの利用者。自分の axum アプリのログイン画面と、既存の会員 DB を使う。
- メンテナー。#34 の設計を、この文書の契約を前提に始める。

### 2.2 スコープ

決めること（契約まで書く）:

- 認証の文脈（`auth_time`、`acr`、`amr`）の型、記録する場所、判定の規則（[authentication.md](authentication.md)）
- 外部 IdP（OIDC）でのログインの同梱（[identity-provider.md](identity-provider.md)）
- ログインと同意を任せる HTTP API（[delegation.md](delegation.md)）
- ユーザーのクレームの port と同梱の保存（[user-claims.md](user-claims.md)）
- PKCE の要否のクライアントごとの設定（[pkce.md](pkce.md)）

やらないこと:

- コードの変更、Issue の起票と更新
- ID トークン、UserInfo エンドポイント、`claims` パラメーター、`prompt=consent`・`select_account`、`id_token_hint`、Discovery の設計（#34、#42）
- アクセストークンの JWT と Introspection の応答に `acr`・`amr`・`auth_time` を載せること、リソースサーバーの `insufficient_user_authentication`、メタデータの `acr_values_supported`（RFC 9470。#34 で設計する。値は Grant に記録してあるものを使う）
- SAML の IdP。XML 署名の検証が要るため、RFC 7522 と同じく保留にする
- `acr` の強弱の比較。文字列の一致だけで判定する
- 要求したスコープの一部だけの同意（core §2 の方針のまま）
- メールアドレスなどでの既存ユーザーとの自動の結び付け
- 内蔵ユーザーのログインと、ログインの委譲の併用

### 2.3 機能要件

受け入れ条件は、§6.2 の実装の単位で満たす。

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 認証した側が `acr`・`amr`・`auth_time` を申告し、komainu が記録する | 内蔵のログインの後、セッション、認可コード、Grant に同じ `auth_time` と `amr = ["pwd"]` が残る。リフレッシュしても `auth_time` は変わらない |
| F-2 | komainu が `max_age`、`prompt=login`、`acr_values` を判定する | `max_age=60` の要求に 61 秒前のログインのセッションで来ると、ログインを求める。再ログインの後は同意に時間がかかっても繰り返さない |
| F-3 | 設定した OIDC の IdP でログインできる | `[[identity_providers]]` を 1 つ書くとログイン画面にボタンが出て、IdP から戻ると認可が続く |
| F-4 | 未登録の外部ユーザーは既定で拒む | `provisioning = "deny"` で対応表にない `(iss, sub)` が来ると、セッションを作らずログイン画面に戻る。`"create"` ならユーザーと対応を作って続く |
| F-5 | ログインと同意を、別々に外のアプリへ任せられる | `login_url` だけを設定すると、ログインは外、同意は komainu の画面になる。逆も同じ |
| F-6 | 委譲 API は専用リスナーとクライアント認証の両方で守る | メインのリスナーでは 404、許可のないクライアントでは `401 invalid_client` になる |
| F-7 | 他人のブラウザで委譲を完了できない | 完了 URL を、認可を始めたのと違うブラウザで開くと 400 になり、セッションは作られない |
| F-8 | クレームの供給元を差し替えられる | `UserClaims` を実装して builder に渡すと、同梱の表を読まない |
| F-9 | 単体サーバーだけでクレームを返せる | `komainu user claims set` で入れた `name` が、`profile` に対応する名前で port を引くと返る（UserInfo で返すのは I-4） |
| F-10 | PKCE の要否を管理者がクライアントごとに選べる | 既定は必須。`nonce` では `openid` と `nonce` のある要求だけ、`optional` では `openid` のある要求が `code_challenge` なしで通る |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 秘密の保存 | `state`、challenge、verifier は SHA-256 のハッシュだけを保存する。IdP への `nonce` と `code_verifier` は保存しない | 保存する行の単体テスト |
| N-2 | 個人情報 | クレームの値を、ログ、監査、メトリクスに出さない | 監査の `details` のテスト |
| N-3 | DB の接続 | IdP への HTTP の間、トランザクションを開いたままにしない | IdP の port のテスト用実装で、呼び出しの前にコミット済みであることを確かめる |
| N-4 | 既定の動作 | 新しい設定を何も書かなければ、新しいパラメーター（`nonce`、`max_age`、`acr_values`、`prompt`、`login_hint`）のない要求への応答は変わらない | 既存のテストがそのまま通る |

### 2.5 前提と制約

- 規約は [CLAUDE.md](../../../../CLAUDE.md) に従う。crate の置き場所は [library §3 の原則](../../library/README.md#置き場所の原則) に従う。
- 0.1.0-alpha なので、公開 API の破壊的変更はしてよい。CHANGELOG の Breaking に書く。
- 2026-12-28 時点の適合テストスイート（`oidcc-basic-certification-test-plan`）で確かめたこと:
  - PKCE を送るモジュールは `oidcc-ensure-request-with-valid-pkce-succeeds` だけである。
  - `oidcc-ensure-request-without-nonce-succeeds-for-code-flow` は、`nonce` も PKCE も送らない要求の成功を求める。
  - `oidcc-ensure-request-with-acr-values-succeeds` は、値を満たせなくても認可の成功を求める。
  - `profile` などのスコープのクレームが UserInfo にないときは、失敗ではなく警告になる。

## 3. 全体構成

| コンポーネント | 責務 | 配置 | 詳細 |
|---|---|---|---|
| 認証の文脈とログインの完了 | 申告された値の検査、記録、判定。どのログインの方法も最後に通る処理 | `crates/domain/src/identity`、`crates/application/src/authorization` | [authentication.md](authentication.md) |
| IdP 連携 | OIDC の RP として IdP でログインさせ、外部ユーザーを komainu のユーザーに引く | `crates/application/src/identity_provider`、`crates/adapter-reqwest`、`crates/http` | [identity-provider.md](identity-provider.md) |
| 委譲 API | ログインと同意を外のアプリに任せる | `crates/application/src/delegation`、`crates/http`、`crates/server` | [delegation.md](delegation.md) |
| ユーザーのクレーム | クレームの port、既定の実装、CLI | `crates/application/src/port`、`crates/adapter-postgres`、`crates/server` | [user-claims.md](user-claims.md) |
| PKCE の要否 | クライアントの設定と、認可・トークン要求の検査 | `crates/domain/src/client`、`crates/application/src/authorization` | [pkce.md](pkce.md) |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| 外部 IdP（#140） | OIDC の RP を同梱する | 単体サーバーの運用者が、コードを書かずに使える | 認証 port をリダイレクト型に広げるだけ、ライブラリの API だけ |
| 委譲（#155） | Hydra 型の HTTP API と、プロセス内の API | 別プロセスや他言語のログインアプリも使える | プロセス内の API だけ、提供しない |
| 委譲 API の守り | 専用リスナーとクライアント認証の両方 | 呼べる者は誰としてでもログインを完了できるので、二重に守る | どちらか片方 |
| 認証の文脈 | 認証した側が申告し、komainu が判定する | 実際の強さを知るのは認証した側で、判定を 1 か所に置けば守り忘れがない | komainu が対応表で全部決める、判定も認証した側に任せる |
| クレーム | port と、同梱の表を読む既定の実装 | `CredentialDatasets` と同じ形。会員 DB を持つ利用者も、単体サーバーも使える | port だけ、同梱の保存だけ |
| PKCE（#142） | クライアントごとの 3 段階の設定。既定は必須 | 既定の保護を変えずに、OIDC の適合テストと認定に対応できる | 免除しない、`nonce` があれば常に免除 |

IdP の HTTP は `komainu-adapter-reqwest`、ID トークンの検証は `komainu-jose` を使い、新しい crate も外部の依存も足さない。

### 3.2 主要な流れ

```mermaid
flowchart TD
  A["GET /authorize"] --> J{"今のセッションで足りるか"}
  J -- 足りる --> C{"同意が要るか"}
  J -- 足りない --> L["GET /login"]
  L -- 画面 --> P["ID とパスワード"]
  L -- 画面 --> I["IdP へリダイレクト"]
  L -- 委譲 --> D["外のログインアプリ"]
  L -- ライブラリ --> X["利用者のルート"]
  P --> F["ログインの完了（共通）"]
  I --> F
  D --> F
  X --> F
  F --> J
  C -- 画面 --> S["同意画面"]
  C -- 委譲 --> E["外の同意アプリ"]
  C -- 不要 --> R["クライアントへ"]
  S --> R
  E --> R
```

## 4. コンポーネント間の契約

- **ログインの完了**: IdP 連携、委譲、内蔵のログインは、どれも `AuthenticatedUser` を作って共通の処理に渡す。セッションを作るのはこの処理だけである（[authentication.md](authentication.md#公開インターフェース)）。
- **ログインと同意の方法**: `ApplicationConfig::login`（`LoginMode`）と `ApplicationConfig::consent`（`ConsentMode`）が決める（[authentication.md](authentication.md#ログインと同意の方法)）。
- **ユーザーの識別子**: 層をまたぐ識別子は常に `Subject` である。クレームの表も `Subject` をキーにし、`users` への外部キーを張らない。
- **IdP からクレームへ**: IdP 連携がユーザーを自動で作るときだけ、ID トークンの標準クレームを `user_claims` に書く。委譲 API は、`claims` を渡されたときだけ書く。
- **#34 への引き渡し**: #34 は、Grant の `AuthenticationContext` から ID トークンの `auth_time`・`acr`・`amr` を、`UserClaims` から UserInfo の中身を作る。`openid` スコープと、認可要求の `nonce`・`max_age`・`acr_values`・`prompt`・`login_hint` の解析と、PAR・JAR での受け渡しは I-1 が足す（`nonce` の検査と保存だけは I-2）。

UnitOfWork に足すリポジトリは、`identity_provider_logins()`、`external_identities()`、`delegated_interactions()`、`user_claims()` の 4 つである。store を自前で実装する利用者には破壊的変更になるので、`komainu-testkit` のインメモリ実装と `run_store_conformance` のケースを同じ PR で足す。

## 5. コンポーネント詳細

[authentication.md](authentication.md)、[identity-provider.md](identity-provider.md)、[delegation.md](delegation.md)、[user-claims.md](user-claims.md)、[pkce.md](pkce.md)

## 6. タスク計画

### 6.1 この変更で行うタスク

```mermaid
graph LR
  T1 --> T2
```

### T1. core の設計書を決定に合わせる

- 依存: なし
- 対象: `docs/design/core/README.md`
- 内容: §2 の「やらないこと」の外部 IdP の項目と、§6 の #140 と #142 の行を、「方針は決まっていて、まだ実装していない」形に直し、この設計書へリンクする。§2 の OpenID Connect の項目に、着手前の決定が済んだことを書く。§5 の「PKCE をすべてのクライアントで必須にし、`S256` だけにする」「`code_verifier` の欠落と形式の誤りを、コードを探す前に弾く」「challenge を持たない認可リクエストと認可コードを持たない」の 3 つの記録に、この決定で置き換える予定（未実装）だと書く。領域の文書は実装の現状を表すので、§4 は変えない
- 完了条件: #140 と #142 の行に「決める」が残っていない。§5 の 3 つの記録から [pkce.md](pkce.md) へたどれる。リンクが解決する
- 検証: `python3 -I scripts/check_md_links.py docs/design/core/README.md docs/design/changes/oidc-groundwork/*.md` が 0 で終わる

### T2. library の設計書を決定に合わせる

- 依存: T1
- 対象: `docs/design/library/README.md`
- 内容: §2 の「やらないこと」の外部 IdP と委譲の項目と、§6 の #155 の行を、T1 と同じ形に直す。§5 で委譲を却下した案の「後で設計する」に、決定が済んだことを書く
- 完了条件: #155 が「決める」「未定」と書かれていない。§5 の却下した案から [delegation.md](delegation.md) へたどれる。リンクが解決し、サイトがビルドできる
- 検証: `python3 -I scripts/check_md_links.py docs/design/library/README.md` が 0 で終わる。`cd site && npm ci && npm run build && npm run check:links` が通る

### 6.2 後の PR で行う実装の単位

着手するときに Issue に分ける。大きいものは、着手時の設計で 1〜2 日のタスクに割る。検証はどれも CLAUDE.md の「確認」のコマンドと、対応するファイルの受け入れ条件である。

| 順 | 単位 | 依存 | 契約 | 要件 |
|---|---|---|---|---|
| I-1 | 認証の文脈の記録と判定、`openid` などのパラメーターの解析、ログインの完了の API。`LoginMode` は `Screen` と `External` だけを足す | なし | [authentication.md](authentication.md) | F-1、F-2 |
| I-2 | PKCE の要否の設定と、`nonce` の検査と保存 | I-1 | [pkce.md](pkce.md) | F-10 |
| I-3 | ユーザーのクレームの port、表、CLI（タスクは [user-claims.md](user-claims.md#タスク計画)） | なし | [user-claims.md](user-claims.md) | F-8、F-9 |
| I-4 | OIDC Core（ID トークン、UserInfo） | I-1、I-2、I-3 | #34 で設計する | — |
| I-5 | IdP 連携。`login.password`、`acr_values_supported` の組み立て、ログイン画面のボタンを含む | I-1、I-3 | [identity-provider.md](identity-provider.md) | F-3、F-4 |
| I-6 | 委譲 API。`LoginMode::Delegated` と `ConsentMode` を含む | I-1、I-3 | [delegation.md](delegation.md) | F-5〜F-7 |

I-2 は I-4 と同じリリースに入れる。ID トークンを返せないうちに免除だけが使えると、`nonce` が何も守らないためである。

## 7. 未決事項

なし。
