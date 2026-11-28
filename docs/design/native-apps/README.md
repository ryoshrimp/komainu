# ネイティブアプリ対応（RFC 8252 / BCP 212）設計書

- 状態: レビュー済み
- 最終更新: 2026-11-29
- 関連: [RFC 8252](https://www.rfc-editor.org/rfc/rfc8252)、[Issue #28](https://github.com/ryoshrimp/komainu/issues/28)（本書はその 3 項目目「RFC 8252」だけを扱う）、[RFC 9700 §2.1](https://www.rfc-editor.org/rfc/rfc9700#section-2.1)、[認可サーバー設計書 §8 ロードマップ](../authorization-server/README.md#8-ロードマップ)

## 1. 概要

ネイティブアプリ（CLI、デスクトップアプリ、MCP クライアントなど）が komainu を使えるように、RFC 8252 が認可サーバーに求める 3 点を入れる。

1. ループバックのリダイレクト URI（`http://127.0.0.1` / `http://[::1]` / `http://localhost`）では、ポート番号だけが違う要求を受け付ける（§7.3、§8.4）。アプリは OS から空きポートをもらって待ち受けるため、登録時にポートを決められない。
2. プライベート URI スキームは逆ドメイン形式（`.` を含む）に限る（§7.1、§8.4）。
3. 公開クライアントでは、記憶した同意で同意画面を飛ばさない（§8.6）。

あわせて、ループバックの判定を厳密にするため、`http` で登録できる URI を `url` の読み替えを受けない素直な表記に限る（F-12）。

PKCE の必須化（§8.1）と公開クライアントの区別（§8.4）は実装済みなので、本書では扱わない。

## 2. 要件

### 2.1 利用者と目的

| 利用者 | 目的 |
|---|---|
| ネイティブアプリ・MCP クライアントの開発者 | 起動ごとに変わるポートで待ち受け、登録したリダイレクト URI 1 つで認可を受ける |
| komainu の運用者 | ポートごとにリダイレクト URI を登録しなくて済む。危険なスキームを誤って登録しない |
| エンドユーザー | 別のアプリが公開クライアントになりすましても、黙って認可が通らない |

### 2.2 スコープ

やること:

- ループバックのリダイレクト URI で、ポートを除いて照合する（すべてのクライアント種別。登録側・要求側どちらのポートも無視する）
- ポートだけが違う登録値を重複として拒否する
- 公開クライアントのプライベート URI スキームに `.` を必須にする
- `http` の登録をループバック URI（§2.3）に限る。`url` が読み替える別表記と、`\` を含む URI を不可にする（F-12）
- 公開クライアントでは記憶した同意（`Consent`）で自動承認しない
- README・CHANGELOG・ロードマップ・getting-started の更新

やらないこと:

- `https` のループバック（`https://localhost:8443/cb` など）のポート無視。従来どおり完全一致
- ループバックのホスト間の読み替え（`127.0.0.1` で登録して `localhost` や `[::1]` で要求する、など）
- `127.0.0.2` など `127.0.0.0/8` の他のアドレス、`url` が読み替える別表記（`127.1`、`[0:0:0:0:0:0:0:1]`、パーセントエンコード、全角など）。これらはループバック URI に含めず、`http` での登録も不可になる（§2.5）
- Claimed HTTPS スキーム（§7.2）に特有の処理（通常の `https` と同じ完全一致で足りる）
- `skip_consent` の扱いの変更（管理者が明示したものとして、公開クライアントでも従来どおり効かせる）
- 同意の記録をやめること（公開クライアントでも承認時に `Consent` は保存する。使わないだけ）
- 既存の DB に保存されたクライアントの移行（読み込みは従来どおり。§2.5）
- 新しい設定項目
- Issue #28 の他の項目（RFC 8707 / 10017 / 9700）

### 2.3 機能要件

用語:

- **生のホスト**: 元の文字列から §4.1 の手順で切り出したホストの部分文字列（`url` の解析結果ではない）。
- **ループバック URI**: 次をすべて満たす `RedirectUri`。①`scheme()` が `http` ②元の文字列が大文字小文字を区別せず `http://` で始まる ③元の文字列に `\` を含まない ④`host()` が `localhost`・`127.0.0.1`・`[::1]` のいずれか ⑤生のホストを ASCII 小文字にしたものが `host()` と等しい。`HTTP://LocalHost/cb` は含む。`url` が別表記から読み替えたもの（`http://127.1/cb`、`http://2130706433/cb`、`http://[0:0:0:0:0:0:0:1]/cb`、`http://local%68ost/cb`、全角の `ｌｏｃａｌｈｏｓｔ`）や `http:/localhost/cb`・`http:localhost/cb` は含まない。
- **照合キー**: ループバック URI では、元の文字列からポート部分を取り除いた文字列（手順は §4.1）。ループバック URI 以外では元の文字列そのもの。

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | ループバックはポートを無視して照合する | `http://127.0.0.1/cb` を登録したクライアントで、要求の `redirect_uri=http://127.0.0.1:51234/cb` が受け付けられ、成功時の `Location` が `http://127.0.0.1:51234/cb?code=...` で始まる。`http://[::1]/cb` と `http://localhost/cb` でも同じ |
| F-2 | 登録側のポートも無視する | `http://localhost:3000/callback` を登録したクライアントで、`http://localhost:4000/callback`・`http://localhost/callback`・`http://localhost:3000/callback` のどれも受け付けられ、それぞれ要求した URI へリダイレクトする |
| F-3 | ポート以外は完全一致のまま | `http://127.0.0.1/cb` を登録したクライアントで、`http://127.0.0.1:5000/cb/`・`http://127.0.0.1:5000/CB`・`http://127.0.0.1:5000/cb?x=1`・`http://localhost:5000/cb`・`http://[::1]:5000/cb`・`https://127.0.0.1:5000/cb` はどれも `NonRedirectable(RedirectUriMismatch)`（400 のエラー画面） |
| F-4 | ループバック以外は従来どおり | `https://a.example/cb` を登録したクライアントで `https://a.example:443/cb`・`https://a.example:8443/cb` は `RedirectUriMismatch`。`https://localhost/cb` を登録して `https://localhost:8443/cb` も `RedirectUriMismatch` |
| F-5 | トークン交換は認可時の URI と完全一致 | F-1 で発行したコードを `redirect_uri=http://127.0.0.1:51234/cb` で交換すると成功する。`redirect_uri=http://127.0.0.1:51235/cb` や `http://127.0.0.1/cb` では `invalid_grant` |
| F-6 | `redirect_uri` を省いたとき | ループバック URI を 1 つだけ登録したクライアントが `redirect_uri` を省くと、登録値そのもの（例: `http://127.0.0.1/cb`）へリダイレクトし、`redirect_uri_provided=false` で保存される（従来どおり） |
| F-7 | ポート違いだけの登録は重複 | `redirect_uris = [http://127.0.0.1:3000/cb, http://127.0.0.1:4000/cb]` での登録・更新は `DomainError::ClientInvariant("redirect_uris must not contain duplicates")`。`[http://127.0.0.1/cb, http://localhost/cb]` は重複ではない |
| F-8 | プライベート URI スキームは `.` 必須 | 公開クライアントで `com.example.app:/cb` は登録できる。`myapp:/cb`・`javascript:alert(1)`・`data:text/html,x`・`file:///tmp/x` は `ClientInvariant("private-use redirect_uri scheme must contain a period")`。機密クライアントではスキームによらず従来どおり `ClientInvariant("redirect_uri scheme or host is not allowed")` |
| F-9 | 公開クライアントは記憶した同意で自動承認しない | 公開クライアントで同意済み（要求スコープを覆う `Consent` がある）でも、ログイン済みの `start` / ログイン後の `resume` は `ConsentRequired`（同意画面）を返す。機密クライアントでは従来どおり `Redirect` |
| F-10 | `skip_consent` は公開クライアントでも効く | `skip_consent=true` の公開クライアントでは、ログイン済みの `start` が `Redirect`（`code` 付き）を返す |
| F-11 | 公開クライアントでも同意は記録する | 公開クライアントで `decide(approve=true)` すると、従来どおり `consents` に保存（upsert）される |
| F-12 | 別表記はループバック扱いしない | `http://127.1/cb`・`http://[0:0:0:0:0:0:0:1]/cb`・`http://local%68ost/cb`・`http:/localhost/cb`、それに文字列のどこかに `\` を含む `http` の URI（`http://127.0.0.1/a\b`、`http://localhost/cb?x=\`）は、公開・機密どちらで登録しても `ClientInvariant("redirect_uri scheme or host is not allowed")`（従来は登録できた） |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | セキュリティ | ポートを無視して受け付けた URI の `host()` は、必ず登録値の `host()` と一致する（ループバック以外のホストへリダイレクトしない）。`http://localhost:1@evil.com/cb`・`http://evil.com\@localhost/cb` を要求しても、`http://localhost/cb` の登録とは一致しない | domain の単体テスト |
| N-2 | 互換性 | 挙動の変化（F-7・F-8・F-9・F-12）を CHANGELOG の `[Unreleased]` の `### Changed` に、既存クライアントの直し方付きで書く。破壊的変更なので、該当コミットは `feat!:` / `fix!:` のように `!` を付ける（既存の規約。例: `84caa62 feat!: ...`） | CHANGELOG と `git log` のレビュー |
| N-3 | 品質ゲート | `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo test --workspace --features pg-tests` が通る | コマンド（pg-tests は Docker 必須） |

### 2.5 前提と制約

- 照合の規則はドメイン（`komainu-domain`）に閉じる。application・http・adapter の契約（関数シグネチャ、DB のスキーマ）は変えない。マイグレーションは不要。
- `Client::from_record` は不変条件を再検査しないので、F-7・F-8・F-12 に反する既存のクライアントも読み込めて認可にも使える。ただし `Client::update` は全体を再検査するため、そのクライアントは `redirect_uris` を直すまで他の項目も更新できない（`disable` / `enable` / `rotate_secret` は再検査しないので使える）。
- 認可コードと認可リクエストには、要求で示された URI（実際のポート付き）を保存する。トークン交換の照合（`AuthorizationCode::redeem`）は変えず、保存した URI との完全一致のままにする。
- `localhost` は RFC 8252 §8.3 で NOT RECOMMENDED だが、MCP クライアントが広く使うため対象に含める。README で IP リテラルを勧める。
- F-6 のとおり、ループバック URI で `redirect_uri` を省くとポートなし（80 番）の登録値へリダイレクトするので、ネイティブアプリは実際には `redirect_uri` を必ず送る必要がある。ドキュメントでそう案内する（T4）。

## 3. 全体構成

| コンポーネント | crate / ファイル | 変更 |
|---|---|---|
| RedirectUri | komainu-domain `src/shared/redirect_uri.rs` | `is_loopback`・`accepts` を追加、照合キーを持つ |
| Client | komainu-domain `src/client/client.rs` | `resolve_redirect_uri` を `accepts` で照合し要求値を返す。`check_invariants` の重複判定を照合キーで、スキーム規則に `.` 必須を追加 |
| 認可ユースケース | komainu-application `src/authorization/mod.rs` | 公開クライアントでは `Consent` による自動承認をしない |
| ドキュメント | `README.md`、`CHANGELOG.md`、`docs/getting-started.md`、`docs/design/authorization-server/README.md`、`docs/design/authorization-server/domain.md`、`docs/design/authorization-server/application.md` | 対応内容の追記・既存記述の修正 |

### 3.1 技術選定

新しい依存は足さない。URI の解析は既存の `url` crate（`RedirectUri` が保持する `parsed`）を使う。

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| ポートを除いた比較 | 元の文字列からポート部分を取り除いた照合キーを比べる | 既存の「正規化しない完全一致」の方針を保てる | `url::Url::set_port(None)` 後のシリアライズ比較（`url` の正規化でパスの `.`・大文字・パーセントエンコードが変わり、完全一致でなくなる）。`parsed.port()` でポートの有無を見る方法（`url` は既定ポート `:80` を `None` にするので、`http://127.0.0.1:80/cb` のポートを見落とす） |

### 3.2 主要な流れ

```mermaid
sequenceDiagram
  participant App as ネイティブアプリ
  participant AS as komainu
  App->>App: 127.0.0.1 の空きポート 51234 で待ち受け
  App->>AS: GET /authorize?redirect_uri=http://127.0.0.1:51234/cb&...
  AS->>AS: Client::resolve_redirect_uri（登録 http://127.0.0.1/cb が accepts）→ 要求値を返す
  AS->>AS: AuthorizationRequest / AuthorizationCode に http://127.0.0.1:51234/cb を保存
  AS-->>App: 302 http://127.0.0.1:51234/cb?code=...&iss=...
  App->>AS: POST /token redirect_uri=http://127.0.0.1:51234/cb
  AS->>AS: AuthorizationCode::redeem（保存値と完全一致）
  AS-->>App: 200 アクセストークン
```

## 4. コンポーネント間の契約

公開関数のシグネチャで変わるのは `RedirectUri` へのメソッド追加だけ。`Client::resolve_redirect_uri` のシグネチャは変わらず、返す値の意味が「一致した登録値」から「受け付けた要求値」に変わる（ループバック以外では両者は同じ文字列）。

### 4.1 RedirectUri（komainu-domain）

```rust
impl RedirectUri {
    /// True for a loopback URI as defined in README §2.3 (RFC 8252 §7.3): `http://` written
    /// out, no backslash, `host()` is `localhost`, `127.0.0.1` or `[::1]` and the raw host
    /// spells it the same way (ASCII case aside). `https` URIs are never loopback URIs here.
    pub fn is_loopback(&self) -> bool;

    /// Whether `self`, a registered redirect URI, accepts `presented` from a request.
    /// Loopback URIs (both sides): same `host()` and equal strings once the port is removed
    /// (RFC 8252 §8.4). Otherwise: exact string match, the same as `==`.
    pub fn accepts(&self, presented: &RedirectUri) -> bool;
}
```

- `accepts` は、`self.is_loopback()` かつ `presented.is_loopback()` かつ `self.host() == presented.host()` かつ両者の照合キーが等しいとき `true`。どちらかがループバック URI でなければ `self == presented`。
- 生のホストと照合キーの取り方（これを正とする。§2.3 はここを参照する）: 元の文字列の先頭 7 文字（`http://`）の後ろから、最初の `/`・`?` または末尾までをオーソリティとする（ループバック URI は `\` を含まず `#` も `try_new` で拒否済みなので、`url` の解析と区切りが一致する）。オーソリティの最後の `@` より後ろをホスト部とし、ホスト部が `[` で始まれば `[` から `]` まで（`[` と `]` を含む）、そうでなければ最初の `:` の手前まで（`:` がなければ全体）を生のホストとする。生のホストの後ろに `:` が続けば、そこからオーソリティの終わりまで（`:` と数字。数字が空でもよい）を取り除いたものが照合キー。`is_loopback` の②③を満たさない文字列にはこの手順を適用しない（照合キーは元の文字列のまま）。
  - 例: `http://127.0.0.1:8080/cb` → `http://127.0.0.1/cb`、`http://[::1]:8080` → `http://[::1]`、`http://user@localhost:80/cb?x=1` → `http://user@localhost/cb?x=1`、`http://127.0.0.1:/cb` → `http://127.0.0.1/cb`、`HTTP://LocalHost:9/cb` → `HTTP://LocalHost/cb`
- 照合キーは `try_new` のときに計算して持ってよい（内部実装は任せる）。`PartialEq` / `Hash` / `as_str` は従来どおり元の文字列で、変えない。
- 照合キーは crate 内で `pub(crate) fn match_key(&self) -> &str` として `Client` の重複判定に使う（crate 外へは出さない）。T1 のテストは `redirect_uri.rs` 内の `#[cfg(test)] mod tests` から `match_key()` を直接呼んで確かめる。

### 4.2 Client（komainu-domain）

```rust
impl Client {
    /// Some: the first registered URI that `accepts` the requested one; returns the
    /// *requested* URI (with its port). None: the only registered URI, unchanged.
    pub fn resolve_redirect_uri(
        &self,
        requested: Option<&RedirectUri>,
    ) -> Result<RedirectUri, RedirectUriError>;
}
```

- `Some(uri)`: `redirect_uris` のどれかが `accepts(uri)` なら `Ok(uri.clone())`。なければ `Err(NotRegistered)`。
- `None`: 従来どおり。登録が 1 つならその登録値、それ以外は `Err(Missing)`。
- `RedirectUriError` は変えない。

`check_invariants` の変更（`register` と `update` で効く）:

| 規則 | 変更後 | エラー（`DomainError::ClientInvariant`） |
|---|---|---|
| 重複 | `match_key` の集合の大きさが `redirect_uris.len()` と違えば違反 | `"redirect_uris must not contain duplicates"`（文言は従来のまま） |
| `https` | 常に可（従来どおり） | — |
| `http` | `is_loopback()` なら可（従来の host 判定に §2.3 の①〜③⑤が加わる。F-12） | `"redirect_uri scheme or host is not allowed"`（従来のまま） |
| その他のスキーム・機密クライアント | 不可（従来どおり） | `"redirect_uri scheme or host is not allowed"`（従来のまま） |
| その他のスキーム・公開クライアント | `scheme()` に `.` を含めば可、含まなければ不可 | `"private-use redirect_uri scheme must contain a period"`（新規） |

検査の順は従来どおり（重複を先に、スキーム規則を後に）。

### 4.3 認可ユースケース（komainu-application）

`crates/application/src/authorization/mod.rs` の同意判定（現在の `if client.skip_consent() || covered`。ログイン済みの `start` と、ログイン後の `resume` の両方が通る共通の関数）を次に変える。

- `covered` は、クライアントが `ClientType::Confidential` で、かつ `Consent` が要求スコープを覆うときだけ `true`。公開クライアントでは `consents().find` を呼ばなくてよい。
- `skip_consent()` の判定は変えない。
- `decide(approve=true)` での `consents().upsert` は変えない（公開クライアントでも保存する）。

公開 API（`AuthorizationService` のメソッド、`AuthorizeOutcome`、`AuthorizeError`）は変えない。

### 4.4 http・adapter・CLI

変更なし。`/authorize` と `/token` は `Client::resolve_redirect_uri` と `AuthorizationCode::redeem` を通るので、F-1〜F-6 はそのまま効く。`komainu client create/update --redirect-uri` で F-7・F-8・F-12 に反すると、既存の不変条件違反と同じ経路でエラー（使い方の誤り）になる。

## 5. コンポーネント詳細

§4 の契約で足りるため、別ファイルは作らない。テストの置き場所と内容は §6 の各タスクに書く。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
  T2 --> T4
  T3 --> T4
```

### T1. RedirectUri の照合規則

- 依存: なし
- 対象: `crates/domain/src/shared/redirect_uri.rs`
- 内容: `is_loopback`・`accepts`・crate 内の照合キーを §4.1 どおりに足す（F-1〜F-4、N-1）
- 完了条件: 次の単体テストが通る
  - `is_loopback`: `http://127.0.0.1/cb`・`http://[::1]:1/cb`・`HTTP://LocalHost/cb`・`http://user@localhost:8/cb` は `true`。`https://localhost/cb`・`http://127.0.0.2/cb`・`http://localhost.evil.com/cb`・`http://evil.com\@localhost/cb`・`http://localhost\@127.0.0.1:80/cb`・`com.example.app:/cb`・F-12 の 4 例・`http:localhost:5/cb`・`http://ｌｏｃａｌｈｏｓｔ/cb`（全角）は `false`
  - 照合キー: §4.1 の 5 つの例
  - `accepts` が `true`: (`http://127.0.0.1/cb`, `http://127.0.0.1:51234/cb`)、(`http://localhost:3000/callback`, `http://localhost:4000/callback`)、(`http://localhost:3000/callback`, `http://localhost/callback`)、(`http://[::1]/cb`, `http://[::1]:8080/cb`)、(`HTTP://LocalHost/cb`, `HTTP://LocalHost:5/cb`)、(`https://a.example/cb`, `https://a.example/cb`)
  - `accepts` が `false`: F-3 の 6 例、F-4 の 3 例、(`http://localhost/cb`, `http://localhost:1@evil.com/cb`)、(`http://localhost/cb`, `http://evil.com\@localhost/cb`)、(`http://localhost\@127.0.0.1/cb`, `http://localhost\@127.0.0.1:80/cb`)、(`http://127.0.0.1/cb`, `http://127.1:5/cb`)、(`http://LocalHost/cb`, `http://localhost:5/cb`)
- 検証: `cargo test -p komainu-domain redirect_uri`

### T2. Client の照合と登録規則

- 依存: T1
- 対象: `crates/domain/src/client/client.rs`
- 内容: `resolve_redirect_uri` と `check_invariants` を §4.2 どおりに変える（F-1、F-2、F-6、F-7、F-8、F-12）
- 完了条件: 次の単体テストが通る。既存の `redirect_uri_scheme_rules`・`resolve_redirect_uri_rules` は変えずに通る（`.` なしの独自スキームは使っていない）
  - `http://127.0.0.1/cb` を登録したクライアントの `resolve_redirect_uri(Some(http://127.0.0.1:51234/cb))` が `Ok` で、`as_str()` が `http://127.0.0.1:51234/cb`
  - 同じクライアントで `Some(http://localhost:51234/cb)` は `Err(NotRegistered)`、`None` は `Ok(http://127.0.0.1/cb)`
  - F-7 の 2 例（`register` と `update` の両方。`update` 違反時に状態が変わらないこと）
  - F-8・F-12 の各例（公開・機密の両方。F-12 は `\` を含む例も 1 つ以上）。エラー文言は `DomainError` が `PartialEq` なので `assert_eq!(err, DomainError::ClientInvariant("private-use redirect_uri scheme must contain a period"))` の形で §4.2 の表と一致することを確かめる
- 検証: `cargo test -p komainu-domain client`

### T3. 公開クライアントで記憶した同意を使わない

- 依存: なし（T1・T2 と並行して進めてよい）
- 対象: `crates/application/src/authorization/mod.rs`、`crates/application/tests/authorization.rs`、`crates/application/tests/common/mod.rs`
- 内容: §4.3 どおりに同意判定を変える（F-9〜F-11）
- 完了条件: 次の統合テストが通る。公開クライアントのテストでは `Fixture::with_config(config().with_allow_public_clients(true))` を使い、`Fixture::new()` の既定は変えない（`admin.rs` の `public_client_is_rejected_when_disabled` が既定に依存する）。既存の `common::register` は秘密を `expect` するので公開クライアントには使えない。`crates/application/tests/common/mod.rs` に `confidential` と同じ形の `public(grant_types: &[GrantType]) -> RegisterClient`（`ClientType::Public`、`TokenEndpointAuthMethod::None`）と、`ClientId` を返す `register_public(fx: &Fixture, input: RegisterClient) -> ClientId` を足す（既存の `missing_code_challenge_is_rejected_for_public_clients` の登録手順を参考にする）
  - 公開クライアントで `decide(approve=true)` を済ませた後、同じユーザー・同じスコープでログイン済みの `start` が `ConsentRequired` を返す。`consents` にはその同意が保存されている
  - 同じ状態で、未ログインの `start`（`LoginRequired`）→ `login` → `resume` の経路でも `ConsentRequired` を返す
  - 機密クライアントでは同じ手順で `Redirect` を返す（既存テストのまま）
  - `skip_consent=true` の公開クライアントでは、ログイン済みの `start` が `Redirect` を返す
- 検証: `cargo test -p komainu-application --test authorization`

### T4. 通しのテストとドキュメント

- 依存: T2、T3
- 対象: `crates/http/tests/authorize.rs`、`crates/http/tests/common/mod.rs`、`README.md`、`CHANGELOG.md`、`docs/getting-started.md`、`docs/design/authorization-server/README.md`、`docs/design/authorization-server/domain.md`、`docs/design/authorization-server/application.md`、本書
- 内容:
  - http の統合テスト（`crates/http/tests/common/mod.rs` に公開クライアントを登録する手段がなければ、`allow_public_clients` を有効にした設定と登録の補助関数を足す）: `http://127.0.0.1/cb` を登録した公開クライアントで、`redirect_uri=http://127.0.0.1:51234/cb` の `/authorize` → ログイン → 同意 → `Location` が `http://127.0.0.1:51234/cb?code=` で始まる → 同じ URI で `/token` が 200、`http://127.0.0.1:51235/cb` では 400 `invalid_grant`（F-1、F-5）。`http://localhost:51234/cb` の `/authorize` は 400 のエラー画面（F-3）
  - README の「What is supported」（英語）: ループバックのポート無視（RFC 8252 §7.3。`localhost` も対象だが IP リテラル `127.0.0.1` / `[::1]` を勧める、ループバックでは `redirect_uri` を必ず送る）と、プライベート URI スキームの `.` 必須の 2 行を足す。既存の「Remembered consent, and a per-client `skip_consent` option」の行は「remembered consent is not used for public clients (RFC 8252 §8.6)」が分かるように書き直す
  - CHANGELOG の `[Unreleased]`: `### Added` にループバックのポート無視、`### Changed` に F-7・F-8・F-9・F-12（`\` を含む `http` の URI も不可になることを含む）と既存クライアントの直し方（`komainu client update <ID> --redirect-uri <新しい値>...` で全件を指定し直す。§2.5 のとおり直すまで `update` が失敗すること）
  - getting-started: 「Native apps」の節を足す。内容は ①`[clients] allow_public = true` の設定 ②`komainu client create --name cli --type public --grant-type authorization_code --redirect-uri http://127.0.0.1/callback --scope read` の例 ③認可要求ではアプリが待ち受けるポート付き（例 `http://127.0.0.1:51234/callback`）の `redirect_uri` を必ず送ること ④トークン要求は `client_id` と `code_verifier` を送り、クライアント認証はしないこと ⑤公開クライアントでは毎回同意画面が出ること
  - 認可サーバー設計書: README のロードマップに本書の行を「次のリリースで実装済み（Unreleased）」で足す。domain.md の `RedirectUri` の等しさ（「完全一致」）・`resolve_redirect_uri`・不変条件（「Public なら http/https 以外のスキーム可」）・関係する受け入れ条件を本書に合わせて直す。application.md の同意を飛ばす条件（「`skip_consent=true` か、Consent があって要求スコープを覆う」）と「`redirect_uri` が登録値と 1 文字でも違えば」の記述に、公開クライアントとループバックの例外を書き添える。本書の状態を「実装済み」にする
- 完了条件: http の統合テストが通り、N-3 の品質ゲートが通る。ドキュメントに上の項目がある
- 検証: `cargo test -p komainu-http`、N-3 のコマンド

## 7. 未決事項

なし。
