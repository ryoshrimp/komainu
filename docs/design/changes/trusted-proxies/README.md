# 信頼するプロキシ（`[proxy]`）設計書

- 状態: レビュー済み
- 最終更新: 2026-12-11
- 関連: [#3](https://github.com/ryoshrimp/komainu/issues/3)（リバースプロキシ配下でクライアント IP を正しく記録する）、[#40](https://github.com/ryoshrimp/komainu/issues/40)（FAPI 2.0 Security Profile。RFC 8705 の未決事項）、[core §4.13](../../core/README.md#413-request-id-とメトリクス)、[core §6](../../core/README.md#6-未対応と今後)、[RFC 9700 の準拠表 §4.13](../../../security/rfc9700.md#413-forwarded-headers)、[RFC 7239](https://www.rfc-editor.org/rfc/rfc7239)、[RFC 9440](https://www.rfc-editor.org/rfc/rfc9440)、[RFC 8705](https://www.rfc-editor.org/rfc/rfc8705)

## 1. 概要

komainu は TLS を終端せず、リバースプロキシの後ろに置く。今は接続元（TCP の相手）のアドレスを監査ログの `client_ip` に書くので、プロキシの後ろではすべてプロキシのアドレスになる。信頼するプロキシの CIDR を設定で指定し、直前の接続元がそのプロキシのときだけ、運用者が選んだ 1 つのヘッダー（`X-Forwarded-For` か `Forwarded`）からクライアント IP を取る。既定は信頼するプロキシなしで、今の動作と同じになる。

同じ `[proxy]` の設定で、RFC 8705（mTLS）のクライアント証明書をプロキシから RFC 9440 の `Client-Cert` / `Client-Cert-Chain` で受け取る方式も決める（§6）。証明書の受け取りの実装は次の PR で行い、この PR ではクライアント IP までを実装する。

## 2. 要件

### 2.1 利用者と目的

- komainu をリバースプロキシやロードバランサーの後ろで動かす運用者。監査ログで、プロキシではなく利用者のアドレスを見て調査する。
- komainu を組み込むプログラム（`komainu` crate の利用者）。`HttpConfig` で同じ設定ができる。自前のルートで同じ判定を使うときは、`HttpConfig` に渡す前の `TrustedProxies` を clone して持ち、`TrustedProxies::client_ip` を呼ぶ。
- 将来のログインのレート制限（#3 の「検討すること」）。判定の結果を同じ場所から読む。

### 2.2 スコープ

- やること
  - komainu-http: 公開型 `TrustedProxies`、`ClientIpHeader`、`TrustedProxiesError`、`HttpConfig::with_trusted_proxies`、クライアント IP を決めるミドルウェア、`Ctx` がその結果を読むようにする（§5.1、§5.2）。
  - komainu-server: 設定の表 `[proxy]`（`trusted`、`client_ip_header`）、検証、`HttpConfig` への受け渡し、`config/komainu.example.toml`（§5.3）。
  - 文書: `docs/security/rfc9700.md` の §4.13、`docs/getting-started.md` の Operations notes、`CHANGELOG.md`（§5.4）。
  - RFC 8705 のクライアント証明書を受け取る方式を決める（§6。決定だけ）。
- やらないこと
  - クライアント証明書のヘッダーの読み取り、`tls_client_auth` / `self_signed_tls_client_auth`、`cnf.x5t#S256`（次の PR。§6）。
  - ログの span（`http_request`）や `request finished` のログに `client_ip` を足すこと。
  - `X-Forwarded-Proto`、`X-Forwarded-Host`、`Forwarded` の `proto` / `host` / `by` の利用。URL は今までどおり `server.public_base_url` から作る。
  - ログインのレート制限。
  - VCI のルート（`[credential_issuer]` が足すルート）。これらは `client_ip` を使わない。
  - `Komainu` や `AppState` から `HttpConfig`、`TrustedProxies`、判定の結果（拡張の `ClientIp`）を取り出す公開 API。
  - `[proxy]` の未知のキーの拒否。他の表と同じく黙って無視するので、次の PR の `client_cert`（§6）を先に書いても効かない。手引きには今あるキーだけを書く。
  - 領域の設計書（`docs/design/core/README.md` §4.13 と §6）の書き換え。運用（[設計書の索引](../../README.md#運用)）どおり、マイルストーンの区切りで本書を統合するときに直す。

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 既定では今の動作のまま | `[proxy]` を書かないとき、`X-Forwarded-For: 203.0.113.9` を付けて接続元 `198.51.100.7` から `/token` に送ると、監査の `client_ip` は `198.51.100.7` になる |
| F-2 | 信頼するプロキシからの `X-Forwarded-For` を読む | `trusted = ["10.0.0.0/8"]`、`client_ip_header = "x-forwarded-for"` で、接続元 `10.0.0.5`、`X-Forwarded-For: 203.0.113.9` のとき、`client_ip` は `203.0.113.9` になる |
| F-3 | 信頼しない接続元からのヘッダーは無視する | F-2 の設定で、接続元 `198.51.100.7`、`X-Forwarded-For: 203.0.113.9` のとき、`client_ip` は `198.51.100.7` になる |
| F-4 | 多段のプロキシを右から辿る | F-2 の設定で、接続元 `10.0.0.5`、`X-Forwarded-For: 192.0.2.1, 203.0.113.9, 10.0.0.7` のとき、`client_ip` は `203.0.113.9` になる（左端の `192.0.2.1` は偽装でありうるので採らない） |
| F-5 | `Forwarded`（RFC 7239）を読む | `client_ip_header = "forwarded"` で、接続元 `10.0.0.5`、`Forwarded: for="[2001:db8::1]:4711";proto=https` のとき、`client_ip` は `2001:db8::1` になる |
| F-6 | 選ばなかったヘッダーは読まない | `client_ip_header = "x-forwarded-for"` で、接続元 `10.0.0.5`、`Forwarded: for=203.0.113.9` だけのとき、`client_ip` は `10.0.0.5` になる |
| F-7 | 不正な要素で止まる | F-2 の設定で、接続元 `10.0.0.5`、`X-Forwarded-For: 203.0.113.9, unknown, 10.0.0.7` のとき、`client_ip` は `10.0.0.7` になる |
| F-8 | 設定の誤りで起動しない | `trusted = ["10.0.0.0/33"]` や `["10.0.0.1/8"]`（ホスト部が 0 でない）や `client_ip_header = "x-real-ip"` のとき、`config::load` か `config::validate` が `ConfigError` を返し、文に `proxy.trusted` または `client_ip_header` を含む（`ConfigError` が終了コード 2 になるのは既存の経路） |
| F-9 | 全アドレスの信頼を警告する | `trusted` に接頭辞長 0 の CIDR（`0.0.0.0/0` か `::/0`。どちらか一方でも）があるとき、`config::validate` は warn ログを 1 行出し、エラーにしない。確かめ方: 検証が通ることはテストで、warn を出すことはコードレビューで確かめる |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 偽装への耐性 | 信頼しない接続元、または信頼しないアドレスより左の要素が、`client_ip` に入らない | §5.1 の受け入れ条件のテスト（F-3、F-4、F-6、F-7） |
| N-2 | 性能 | 判定は 1 リクエストに 1 回、メモリ上だけで行い、DB や外部への問い合わせをしない | コードレビュー |
| N-3 | 互換性 | `[proxy]` を書かない既存の設定ファイルがそのまま読め、`HttpConfig::new` の既定も信頼するプロキシなしになる | 既存のテストが通る、F-1 |

### 2.5 前提と制約

- Rust（edition と MSRV はワークスペースの `Cargo.toml` に従う）、axum 0.8、figment。
- CIDR の解釈に `ipnet` 2.x を使う（hyper-util 経由で依存木に既にある）。ワークスペースの依存に足し、komainu-http の通常の依存にする。公開 API には出さない。
- 接続元のアドレスは今までどおり `ConnectInfo<SocketAddr>`（`into_make_service_with_connect_info::<SocketAddr>()`）から取る。
- 信頼するプロキシは、自分の直前の接続元のアドレスを、選んだヘッダーの右端に足す（`X-Forwarded-For` なら追記、`Forwarded` なら `for=` の要素を追加）。外から来た値は残してよい（右から辿るので、信頼しないアドレスより左は採らない）。消すか上書きしてもよい。選ばなかった方のヘッダーは komainu が読まないので、プロキシの扱いは問わない。これは運用者の責任で、手引きに書く。`client_ip_header = "x-forwarded-for"` のとき、nginx の `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` と Caddy の `reverse_proxy` の既定は、この条件を満たす。どちらも既定では `Forwarded` を付けないので、`"forwarded"` を選ぶときはプロキシ側で `Forwarded: for=` を足す設定が要る（ないとプロキシのアドレスが記録される）。

## 3. 全体構成

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| `TrustedProxies` | 信頼するプロキシの CIDR と読むヘッダーを持ち、接続元とヘッダーからクライアント IP を決める | `crates/http/src/proxy.rs`（新規） | §5.1 |
| クライアント IP のミドルウェアと `Ctx` | 1 リクエストに 1 回判定し、拡張に入れ、`RequestContext.client_ip` に渡す | `crates/http/src/middleware.rs`、`crates/http/src/lib.rs`、`crates/http/src/state.rs` | §5.2 |
| `[proxy]` の設定 | TOML と環境変数から読み、検証し、`HttpConfig` に渡す | `crates/server/src/config/mod.rs`、`crates/server/src/wiring.rs`、`config/komainu.example.toml` | §5.3 |
| 文書 | 運用者向けの説明と準拠表 | `docs/security/rfc9700.md`、`docs/getting-started.md`、`CHANGELOG.md` | §5.4 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| CIDR | `ipnet` 2.x（内部だけで使う） | 依存木に既にある。`IpNet::contains` と接頭辞長の取り出しがある | 自前の実装（境界の誤りを抱える）、`ipnet::IpNet` の再公開（ipnet の版が komainu の semver に響く） |
| 読むヘッダー | 運用者が 1 つ選ぶ | 両方読むと、片方しか消さないプロキシ越しにもう片方で偽装される | 両方読む（`Forwarded` を優先） |
| 辿り方 | 右から辿り、信頼するアドレスを飛ばす | 右端ほど信頼するプロキシが付けた値で、左ほど偽装されうる | 左端を採る（偽装できる）、右から N 個目を採る（段数の設定が要り、構成の変更に弱い） |

### 3.2 主要な流れ

1. axum が `ConnectInfo<SocketAddr>` を拡張に入れる（サーバー、または組み込み側の `axum::serve`）。
2. `request_id` ミドルウェアの内側で、`client_ip` ミドルウェアが `HttpConfig::trusted_proxies()` の `TrustedProxies::client_ip(peer, headers)` を呼び、結果を拡張 `ClientIp` に入れる。
3. ハンドラーの `Ctx` 抽出子が `ClientIp` を読み、`RequestContext.client_ip` に入れる。
4. ユースケースが監査イベントを書く。`audit_events.client_ip` に入る（変更なし）。

## 4. コンポーネント間の契約

- `komainu_http::TrustedProxies`、`ClientIpHeader`、`TrustedProxiesError` は公開型（§5.1）。`komainu` facade は `komainu::http` として既に komainu-http を再公開しているので、facade 側の変更は要らない。
- `HttpConfig::with_trusted_proxies(TrustedProxies) -> HttpConfig` と `HttpConfig::trusted_proxies(&self) -> &TrustedProxies`（§5.2）。`HttpConfig::new` と `new_insecure` の既定は `TrustedProxies::default()`（信頼するプロキシなし）。
- `RequestContext.client_ip`（komainu-application）の型と意味は変えない。doc コメントの「接続元のアドレス」を「`HttpConfig` の信頼するプロキシの設定で決めたクライアントのアドレス」に直す。
- サーバーの設定 `[proxy]`（§5.3）。

## 5. コンポーネント詳細

### 5.1 `TrustedProxies`

- 責務: 信頼するプロキシの CIDR と読むヘッダーを持ち、クライアント IP を決める。HTTP の入出力やログの出力はしない。
- 配置: `crates/http/src/proxy.rs`。`lib.rs` で `pub use proxy::{ClientIpHeader, TrustedProxies, TrustedProxiesError};`。
- 関連要件: F-1〜F-9、N-1、N-2

#### 公開インターフェース

```rust
/// Which forwarding header carries the client address.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClientIpHeader {
    /// `X-Forwarded-For`.
    #[default]
    XForwardedFor,
    /// `Forwarded` (RFC 7239), its `for` parameter.
    Forwarded,
}

/// The reverse proxies whose forwarding header is believed, and the header they set.
#[derive(Debug, Clone, Default)]
pub struct TrustedProxies { /* private: Vec<ipnet::IpNet>, ClientIpHeader */ }

impl TrustedProxies {
    /// Parses each entry as a CIDR (`10.0.0.0/8`, `2001:db8::/32`) or a single address
    /// (`10.0.0.1`, meaning /32 or /128). An empty list trusts no proxy.
    ///
    /// # Errors
    ///
    /// Returns a [`TrustedProxiesError`] for the first entry that is not a CIDR or an address,
    /// or whose host bits are not zero.
    pub fn new<I, S>(entries: I, header: ClientIpHeader) -> Result<Self, TrustedProxiesError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>;

    /// Whether no proxy is trusted.
    pub fn is_empty(&self) -> bool;

    /// Whether an entry has prefix length 0 (`0.0.0.0/0` or `::/0`).
    pub fn trusts_every_address(&self) -> bool;

    /// The header that is read.
    pub fn header(&self) -> ClientIpHeader;

    /// The client address of a request from `peer` with `headers` (see the rules below).
    pub fn client_ip(&self, peer: IpAddr, headers: &axum::http::HeaderMap) -> IpAddr;
}

/// Why an entry of [`TrustedProxies::new`] was rejected.
#[non_exhaustive]
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TrustedProxiesError {
    /// Neither a CIDR nor an IP address.
    #[error("not a CIDR or an IP address: {0}")]
    Invalid(String),
    /// A CIDR with host bits set, such as `10.0.0.1/8`.
    #[error("host bits are set in {0}; did you mean {1}?")]
    HostBitsSet(String, String),
}
```

- `new` は空白の除去をしない（`" 10.0.0.0/8"` は `Invalid`）。重複はそのまま持つ。件数の上限は設けない。
- IPv4 射影 IPv6 の範囲（`::ffff:0:0/96` に含まれる CIDR とアドレス）は、IPv4 の CIDR に直して持つ（`::ffff:10.0.0.0/104` は `10.0.0.0/8`、`::ffff:10.0.0.1` は `10.0.0.1/32`）。接頭辞長が 96 未満で `::ffff:0:0/96` を含む CIDR（`::/0` など）は、そのまま IPv6 の CIDR として持つ。照合は正規化した IPv4 のアドレスで行うので、`::/0` は IPv4 の接続元を含まない。
- `trusts_every_address` は、接頭辞長 0 の CIDR が 1 つでもあれば `true`（`::/0` だけでも `true`）。
- `HostBitsSet` の 2 つ目は、ホスト部を 0 にした CIDR の文字列（`10.0.0.0/8`）。
- `rustdoc` は既存の公開型と同じく英語で書き、`client_ip` には下の規則と F-4 の例を doctest で載せる。

#### 振る舞い（`client_ip` の規則）

以下で「正規化」は `IpAddr::to_canonical()`（IPv4 射影 IPv6 の `::ffff:a.b.c.d` を IPv4 にする）を指す。照合（`contains`）も戻り値も正規化した値で行う。

1. `p` = 正規化した `peer`。信頼するプロキシが空か、`p` がどの CIDR にも入らなければ `p` を返す。
2. `header()` が選ぶヘッダーの値を `HeaderMap::get_all` で出現順にすべて取る。1 つもなければ `p` を返す。どれかの値が `to_str()` で文字列にできない（可視 ASCII と空白以外を含む）なら `p` を返す。
3. 各値を下の「要素の分け方」で要素に分け、出現順に 1 本の列にする（複数行は `,` でつないだものと同じに扱う）。
4. `current = p` とし、列を右端から左へ 1 つずつ見る。
   - 要素をアドレスとして解釈できない（下の「要素の解釈」）なら、`current` を返す。
   - 解釈できたら正規化し、信頼するプロキシに入らなければ、それを返す。入れば `current` をそれにして、左へ進む。
5. 列を見終えたら（すべて信頼するアドレスだった）、`current`（左端の要素）を返す。

要素の分け方:

- `X-Forwarded-For`: `,` で分け、各要素の前後の空白（SP と HTAB）を除く。空の要素（`a,,b` の真ん中、値全体が空白）は「解釈できない要素」とする。
- `Forwarded`: RFC 7239 §4 の `forwarded-element` ごとに分ける。`,` で分けるが、引用文字列（`"..."`。`\` でエスケープできる）の中の `,` では分けない。要素の前後の空白を除く。引用符が閉じていない値は、その位置以降を 1 つの「解釈できない要素」とする。

要素の解釈:

- `X-Forwarded-For` の要素は、次のどれかなら解釈できる。それ以外（`unknown`、ホスト名、`_hidden` など）は解釈できない。
  - IPv4（`203.0.113.9`）、IPv6（`2001:db8::1`）
  - ポート付きの IPv4（`203.0.113.9:4711`）、角括弧付きの IPv6（`[2001:db8::1]`、`[2001:db8::1]:4711`）。ポートは 1〜5 桁の数字で、値は見ない
- `Forwarded` の要素は、`;` で区切った `名前=値` の組の並び。`;` も引用文字列の外でだけ区切りとみなす。各組と、`=` の前後の空白（SP と HTAB）を除く。`=` のない組は `for` ではないとして読み飛ばす。名前は大文字小文字を区別しない。値が引用文字列なら引用符を外して `\` のエスケープを解く。引用していない値は、RFC 7239 の token に使えない文字（`:`、`[` など）を含んでもそのまま受け取る（`for=203.0.113.9:4711` も解釈できる。プロキシの実装の違いに寛容にするため。信頼の判定は変わらない）。`for` がちょうど 1 つあり、その値が次のどれかなら解釈できる。`for` がない、2 つ以上ある、値が `unknown` や `_` で始まる隠し識別子、角括弧のない IPv6 などは解釈できない。`for` 以外の組は見ない（構文の誤りがあっても、`for` が取り出せれば解釈できる）。
  - IPv4、ポート付きの IPv4、角括弧付きの IPv6（ポート付きも）。ポートは 1〜5 桁の数字か、`_` で始まる隠しポート

#### エラー

| 状況 | 返すもの | 呼び出し側の扱い |
|---|---|---|
| `new` の要素が CIDR でもアドレスでもない | `TrustedProxiesError::Invalid(要素)` | サーバーは設定エラー（終了コード 2） |
| ホスト部が 0 でない CIDR | `TrustedProxiesError::HostBitsSet(要素, 直した CIDR)` | 同上 |
| `client_ip` のヘッダーが不正 | エラーにしない。規則の 2 と 4 のとおり、それまでに決まったアドレスを返す | なし |

#### 受け入れ条件（単体テスト。`crates/http/src/proxy.rs` の `#[cfg(test)]`）

信頼するプロキシは特記なければ `["10.0.0.0/8", "2001:db8:ffff::/48"]`。

- 空の `TrustedProxies` では、どんなヘッダーでも `peer` を返す。
- `peer = 198.51.100.7`（信頼しない）、`X-Forwarded-For: 203.0.113.9` → `198.51.100.7`。
- `peer = 10.0.0.5`、ヘッダーなし → `10.0.0.5`。
- `peer = 10.0.0.5`、`X-Forwarded-For: 203.0.113.9` → `203.0.113.9`。
- `peer = 10.0.0.5`、`X-Forwarded-For: 192.0.2.1, 203.0.113.9, 10.0.0.7` → `203.0.113.9`。
- `peer = 10.0.0.5`、`X-Forwarded-For: 10.0.0.8, 10.0.0.7` → `10.0.0.8`（すべて信頼）。
- `peer = 10.0.0.5`、`X-Forwarded-For: 203.0.113.9, unknown, 10.0.0.7` → `10.0.0.7`。
- `peer = 10.0.0.5`、`X-Forwarded-For: unknown` → `10.0.0.5`。
- `peer = 10.0.0.5`、`X-Forwarded-For: 203.0.113.9,,10.0.0.7` → `10.0.0.7`。
- `peer = 10.0.0.5`、2 行 `X-Forwarded-For: 192.0.2.1` と `X-Forwarded-For: 10.0.0.7` → `192.0.2.1`。
- `peer = 10.0.0.5`、`X-Forwarded-For: 203.0.113.9:4711` → `203.0.113.9`。`[2001:db8::1]:4711` → `2001:db8::1`。
- `peer = ::ffff:10.0.0.5`（射影）、`X-Forwarded-For: ::ffff:203.0.113.9` → `203.0.113.9`（IPv4）。信頼しないときの `peer = ::ffff:198.51.100.7` → `198.51.100.7`。
- `peer = 2001:db8:ffff::1`、`X-Forwarded-For: 2001:db8::1` → `2001:db8::1`。
- ヘッダーの値に非 ASCII のバイト（`HeaderValue::from_bytes(b"\xff")`）がある → `peer`。
- `ClientIpHeader::XForwardedFor` で `Forwarded: for=203.0.113.9` だけ → `10.0.0.5`。`ClientIpHeader::Forwarded` で `X-Forwarded-For: 203.0.113.9` だけ → `10.0.0.5`。
- `Forwarded: for=203.0.113.9` → `203.0.113.9`。`Forwarded: For="[2001:db8::1]:4711";proto=https` → `2001:db8::1`。
- `Forwarded: for=192.0.2.1, for=203.0.113.9;by=10.0.0.5, for=10.0.0.7` → `203.0.113.9`。
- `Forwarded: for="_hidden", for=10.0.0.7` → `10.0.0.7`。`Forwarded: proto=https` → `10.0.0.5`。`Forwarded: for=203.0.113.9;for=192.0.2.1` → `10.0.0.5`。
- `Forwarded: for="203.0.113.9, 192.0.2.1"`（引用の中の `,`）は 1 要素で、解釈できない → `10.0.0.5`。
- `Forwarded: for=2001:db8::1`（角括弧なしの IPv6）→ `10.0.0.5`。
- `Forwarded: for=203.0.113.9:4711`（引用していないポート付き）→ `203.0.113.9`。`Forwarded: proto="a;b";for=203.0.113.9` → `203.0.113.9`。`Forwarded: for = 203.0.113.9` → `203.0.113.9`。
- `new`: `"10.0.0.1"` は /32、`"2001:db8::1"` は /128 として受け入れる。`"10.0.0.0/33"`、`"example.com"`、`""` は `Invalid`。`"10.0.0.1/8"` は `HostBitsSet("10.0.0.1/8", "10.0.0.0/8")`。
- `trusts_every_address`: `["0.0.0.0/0"]` と `["::/0"]` で `true`、`["10.0.0.0/8"]` と空で `false`。
- `new(["::ffff:10.0.0.0/104"])` で、`peer = 10.0.0.5`、`X-Forwarded-For: 203.0.113.9` → `203.0.113.9`。`new(["::ffff:10.0.0.0/100"])`（ホスト部が 0 でない）は `HostBitsSet("::ffff:10.0.0.0/100", "0.0.0.0/4")`（直した CIDR は IPv4 に直した形で出す）。
- `new(["::/0"])` で、`peer = 10.0.0.5`、`X-Forwarded-For: 203.0.113.9` → `10.0.0.5`。

### 5.2 クライアント IP のミドルウェアと `Ctx`

- 責務: 1 リクエストに 1 回クライアント IP を決め、ハンドラーに渡す。
- 配置: `crates/http/src/middleware.rs`、`crates/http/src/lib.rs`、`crates/http/src/state.rs`
- 関連要件: F-1〜F-7、N-2、N-3

#### 公開インターフェース

`HttpConfig`（`crates/http/src/state.rs`）にフィールド `trusted_proxies: TrustedProxies` を足し、次を足す。`build` の既定は `TrustedProxies::default()`。`HttpConfig::new` の doc の「Defaults」にも「信頼するプロキシなし」を足す。

```rust
impl HttpConfig {
    /// Sets the reverse proxies whose forwarding header gives the client address of the audit
    /// log. The default trusts no proxy and uses the peer address.
    #[must_use]
    pub fn with_trusted_proxies(mut self, value: TrustedProxies) -> Self;

    /// The trusted reverse proxies.
    pub fn trusted_proxies(&self) -> &TrustedProxies;
}
```

#### 振る舞い

- crate 内の型 `#[derive(Debug, Clone, Copy)] pub(crate) struct ClientIp(pub Option<IpAddr>);` を `middleware.rs` に置く。
- `pub(crate) async fn client_ip(State(config): State<Arc<HttpConfig>>, mut request: Request, next: Next) -> axum::response::Response` を `middleware.rs` に置く（`router()` の `config` は `state.config.clone()` で `Arc<HttpConfig>`。`security_headers::add_security_headers` と同じ）。拡張の `ConnectInfo<SocketAddr>` があれば `config.trusted_proxies().client_ip(addr.ip(), request.headers())` を、なければ `None` を `ClientIp` として拡張に入れ、`next.run(request)` する。`ConnectInfo` がないとき（接続元が分からないとき）はヘッダーを読まない。
- `router()`（`lib.rs`）で、`request_id` の 1 つ内側に `axum::middleware::from_fn_with_state(client_ip_config, middleware::client_ip)` を足す。`client_ip_config` は、`config` を `security_headers` のレイヤーに move する前に `let client_ip_config = config.clone();` で作る。つまり `.layer(TraceLayer ...)` の直後、`.layer(from_fn(middleware::request_id))` の直前に `.layer(...)` を書く。
- `Ctx::from_request_parts` は、拡張の `ClientIp` があればその値を、なければ（`router()` を通らない組み立て）`ConnectInfo` の IP を正規化した値を `client_ip` にする。`Ctx` の doc コメントの「never `X-Forwarded-For`」を、信頼するプロキシの設定に従う旨に直す。
- 信頼するプロキシがなくても、`client_ip` は正規化した値になる。IPv4 射影 IPv6 で待ち受けていたときに今まで `::ffff:198.51.100.7` と記録していたものが `198.51.100.7` になる（CHANGELOG の Changed に書く）。
- `RequestContext.client_ip` の doc コメント（`crates/application/src/context.rs`）を「Address of the client: the peer address, or the address from the forwarding header when the peer is a trusted proxy (`HttpConfig::with_trusted_proxies`). None for CLI and jobs.」に直す。

#### 受け入れ条件（`crates/http/tests/proxy.rs`、新規）

`Harness::from_config(TestEnv::new(app_config()), HttpConfig::new(BASE)?.with_trusted_proxies(..))`（`crates/http/tests/common/mod.rs` に既にある）で作る。`/token` のリクエストと機密クライアントの登録の補助（`tests/token.rs` の `basic`、`token_request`、`cc_client`）は `tests/proxy.rs` に必要な分だけ複製し、`token.rs` は変えない。リクエストには `request.extensions_mut().insert(ConnectInfo(SocketAddr))` で接続元を入れる。確かめるのは、クライアントクレデンシャルの `/token` が書く監査イベント（`h.env.store.audit_events()`）の `client_ip`。

- 既定の `HttpConfig` で、接続元 `198.51.100.7:50000`、`X-Forwarded-For: 203.0.113.9` → `Some(198.51.100.7)`（F-1）。
- `trusted = ["10.0.0.0/8"]`、`XForwardedFor` で、接続元 `10.0.0.5:50000`、`X-Forwarded-For: 203.0.113.9` → `Some(203.0.113.9)`（F-2）。
- 同じ設定で接続元 `198.51.100.7:50000` → `Some(198.51.100.7)`（F-3）。
- `trusted = ["10.0.0.0/8"]`、`Forwarded` を選び、接続元 `10.0.0.5:50000`、`Forwarded: for="[2001:db8::1]:4711"` → `Some(2001:db8::1)`（F-5）。
- `ConnectInfo` を入れないリクエスト → `None`。

### 5.3 `[proxy]` の設定（komainu-server）

- 責務: `[proxy]` を読み、検証し、`HttpConfig` に渡す。
- 配置: `crates/server/src/config/mod.rs`、`crates/server/src/wiring.rs`、`config/komainu.example.toml`、`crates/server/src/config/tests/general.rs`
- 関連要件: F-1、F-8、F-9、N-3

#### 設定

| キー | 型 | 既定値 | 意味 |
|---|---|---|---|
| `proxy.trusted` | 文字列の配列 | `[]` | 信頼するプロキシの CIDR か単一のアドレス。空なら接続元を記録する |
| `proxy.client_ip_header` | `"x-forwarded-for"` \| `"forwarded"` | `"x-forwarded-for"` | 信頼するプロキシからのリクエストで、クライアント IP を読むヘッダー |

- `DEFAULTS` に次を足す（`[ops]` の後）。

  ```toml
  [proxy]
  trusted = []
  client_ip_header = "x-forwarded-for"
  ```

- 環境変数は他の表と同じく `KOMAINU_PROXY__TRUSTED`、`KOMAINU_PROXY__CLIENT_IP_HEADER`。配列は `["10.0.0.0/8"]` の形で書く（シェルでは `KOMAINU_PROXY__TRUSTED='["10.0.0.0/8"]'`）。角括弧のない `10.0.0.0/8` は型エラーになる。
- `Config` に `pub proxy: ProxyConfig` を足す（`ops` の後）。

  ```rust
  #[derive(Debug, Deserialize)]
  pub struct ProxyConfig {
      pub trusted: Vec<String>,
      pub client_ip_header: ClientIpHeaderSetting,
  }

  #[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
  #[serde(rename_all = "kebab-case")]
  pub enum ClientIpHeaderSetting {
      XForwardedFor,
      Forwarded,
  }

  impl From<ClientIpHeaderSetting> for ClientIpHeader { /* 同名の値に写す */ }

  /// The `TrustedProxies` of `komainu-http`. Errors are prefixed with `proxy.trusted: `.
  pub fn trusted_proxies(proxy: &ProxyConfig) -> Result<TrustedProxies, ConfigError>;
  ```

  `trusted_proxies` は `dpop_policy` などと同じ自由関数で、`config/mod.rs` に `pub fn` で置く。

  `client_ip_header` の未知の値は figment の段階で `invalid configuration: ...`（終了コード 2）になる。エラーの文に `client_ip_header` が含まれることをテストで確かめる。

#### 振る舞い

- `trusted_proxies` は `TrustedProxiesError` を `invalid(format!("proxy.trusted: {error}"))` にする。前置きはここでだけ付ける。
- `validate` は `server.listen == ops.listen` の検査の直後で `let proxies = trusted_proxies(&config.proxy)?;` を呼ぶ（F-8）。
- 成功し、`trusts_every_address()` が `true` なら、`tracing::warn!("proxy.trusted contains a /0 range; any peer of that address family can set the client address")` を出す（F-9）。
- `wiring.rs` で `HttpConfig` を作るところ（`.with_max_body_bytes(MAX_BODY_BYTES)` の後）に `.with_trusted_proxies(trusted_proxies(&proxy)?)` を足す（wiring.rs の `use crate::config::{...}` に `trusted_proxies` を足す）（`ConfigError` は `std::error::Error` なので `anyhow` へ `?` で変わる）。`wiring.rs` が `Config` から必要な表を取り出している箇所に `proxy` を足す。
- `config/komainu.example.toml` の `[ops]` の後に、`[server]` や `[ops]` と同じく見出しもキーもコメントにしない次の節を足す（行末のコメントは 1 行の説明。文言は実装者に任せる）。説明には「信頼するプロキシは直前の接続元をヘッダーの右端に足すこと」を含める。

  ```toml
  [proxy]
  trusted = []                          # CIDRs or addresses of trusted reverse proxies; empty: log the peer address
  client_ip_header = "x-forwarded-for"  # or "forwarded" (RFC 7239)
  ```

  `[proxy]` の文字列は example の中でこの見出しにしか現れないので、既存の `with_section("[proxy]", ..)` は見出しの直後に行を足す。ただしキーが重複すると TOML のエラーになるので、§5.3 のテストは `with_section` を使わず、`load_text(&EXAMPLE.replace("trusted = []", "trusted = [\"10.0.0.0/8\"]"))` のように example の行を置き換えて作る（`client_ip_header` も同様）。`EXAMPLE` を読む既存のテスト（`crates/server/src/config/tests/mod.rs`、`crates/server/src/wiring.rs` のテスト）が通ること。

#### エラー

| 状況 | 返すもの | 呼び出し側の扱い |
|---|---|---|
| `proxy.trusted` の要素が不正 | `ConfigError("proxy.trusted: not a CIDR or an IP address: <要素>")` など | 終了コード 2 |
| `proxy.client_ip_header` が未知の値 | `ConfigError("invalid configuration: ...")` | 終了コード 2 |

#### 受け入れ条件（`crates/server/src/config/tests/general.rs`）

- `[proxy]` を書かない設定（`EXAMPLE` から `[proxy]` の 3 行を取り除いた文字列を `load_text` に渡す）で、`trusted` が空、`client_ip_header` が `XForwardedFor` になる。
- `trusted = ["10.0.0.0/8", "2001:db8::/32", "192.0.2.1"]`、`client_ip_header = "forwarded"` が通る。
- `trusted = ["10.0.0.0/33"]` は `proxy.trusted` を含むエラー。`["10.0.0.1/8"]` は `proxy.trusted` と `10.0.0.0/8` を含むエラー。
- `client_ip_header = "x-real-ip"` はエラーで、文に `client_ip_header` を含む。
- 環境変数 `KOMAINU_PROXY__TRUSTED` に値 `["10.0.0.0/8"]`（`jail.set_env` に渡す文字列。シェルの引用符は含めない）を入れると読める。既存の `figment::Jail` のテストに倣う。
- `trusted = ["0.0.0.0/0"]` は検証を通る（warn ログの文言はテストしない）。

### 5.4 文書

- `docs/security/rfc9700.md`: §4.13 の行の Status と注記（`### §4.13: forwarded headers`）を、「既定では接続元を使う。`[proxy] trusted` を設定したときだけ、直前の接続元が信頼するプロキシなら、選んだヘッダーを右から辿る。信頼するプロキシは直前の接続元を選んだヘッダーの右端に足す（運用者の責任。§2.5）」に直す。Status は `Not applicable` のままにし、Notes 列と `### §4.13: forwarded headers` の本文を直す。
- `docs/getting-started.md`: `## Operations notes` に箇条を 1 つ足す。`[proxy]` の 2 つのキー、環境変数では配列の形で書くこと、右から辿る規則を一文、プロキシの責任（§2.5）、nginx の例（`proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`）と Caddy の既定（`reverse_proxy` は `X-Forwarded-For` を付ける）。これらは `x-forwarded-for` の場合の例で、`forwarded` を選ぶならプロキシ側で `Forwarded: for=` を足す設定が要る、と一文添える。見出しは足さない（サイトの `doc-headings.ts` と `guide-sections.ts` の変更を要しないように）。
- `docs/design/library/README.md` は変えない（領域の文書。統合時に直す）。
- `CHANGELOG.md` の `[Unreleased]`:
  - Added: `[proxy]` の `trusted` と `client_ip_header`、`HttpConfig::with_trusted_proxies` と `TrustedProxies`（#3）。
  - Changed: 監査の `client_ip` が IPv4 射影 IPv6 を IPv4 で記録するようになった。

## 6. クライアント証明書の受け取り（決定。実装は次の PR）

RFC 8705 の `tls_client_auth`、`self_signed_tls_client_auth`、証明書に結び付いたトークン（`cnf.x5t#S256`）のために、TLS を終端するプロキシからクライアント証明書を受け取る方式を、次のとおり決める。次の PR は本節を契約の出発点にし、別の設計書（`docs/design/changes/mtls/`）で詳細とタスクを書く。

- **形式**: RFC 9440 だけを受け取る。`Client-Cert` は Structured Field の Byte Sequence（`:` と `:` で DER の base64 を囲む）で、葉の証明書。`Client-Cert-Chain` は Byte Sequence の List で、中間 CA の証明書を葉に近い順に並べたもの（省略可）。nginx の URL エンコードした PEM、Envoy の `x-forwarded-client-cert` などの独自形式は受け取らない。ヘッダー名は固定で、設定で変えられない。
- **オプトイン**: `[proxy] client_cert = false`（bool、既定 `false`）を足す。`true` のとき `proxy.trusted` が空なら設定エラー（終了コード 2）。クライアント IP のために信頼したプロキシが `Client-Cert` を消さない構成で、外から公開の証明書を差し込まれて `self_signed_tls_client_auth` のクライアントになりすまされるのを防ぐため、IP とは別に有効にする。
- **信頼の判定**: 直前の接続元（`ConnectInfo` の IP を正規化した値）が `proxy.trusted` に入るときだけ読む。`X-Forwarded-For` のように辿らない（証明書を見たのは TLS を終端した直前のプロキシだけであるため）。
- **捨てる**: `client_cert = false` のとき、または直前の接続元が信頼するプロキシでないとき、ミドルウェアがリクエストから `Client-Cert` と `Client-Cert-Chain` を取り除いてからハンドラーに渡す。どのコードもこれらの値を見ない。
- **不正な値**: `Client-Cert` が複数行ある、Byte Sequence でない、DER の X.509 証明書として読めないときは、証明書なしとして扱い、`request_id` とともに warn ログを出す。`Client-Cert-Chain` だけが不正なときも、証明書なしとして扱う。mTLS を求めるクライアントの認証は `invalid_client` で失敗する。
- **連鎖の検証は komainu が行う**: プロキシはクライアント証明書を求めるが検証しない（Caddy の `client_auth { mode request }`、nginx の `ssl_verify_client optional_no_ca` に相当）。これで同じリスナーで両方式と自己署名の証明書の結び付けが共存する。`tls_client_auth` では、komainu が `Client-Cert` と `Client-Cert-Chain` を、設定する信頼アンカー（PEM。キー名は次の PR で決める）まで検証し、登録したサブジェクト DN か SAN と照合する。`Client-Cert-Chain` がないときは `Client-Cert` の発行者が信頼アンカーに直接あることを求める。`self_signed_tls_client_auth` は登録した `jwks` の公開鍵との一致で検証し、連鎖は見ない（実装では変えた: 信頼アンカーのキー名は `oauth.tls_client_auth_trust_anchors` に決め、`self_signed_tls_client_auth` は `x5c` の先頭の証明書との DER の一致で検証する。詳細は [mTLS の設計書 §2.5](../mtls/README.md#25-前提と制約)）。秘密鍵の所持は、プロキシでの TLS ハンドシェイクで確かめられている前提に立つ。
- **プロキシの責任**（手引きに書く）: 外から来た `Client-Cert` と `Client-Cert-Chain` を必ず消すか上書きすること（RFC 9440 §4）。Caddy では `header_up Client-Cert ":{http.request.tls.client.certificate_der_base64}:"` のように付ける。
- 見送った案: `X-Forwarded-For` と同じ信頼で読む（なりすましの恐れ。上記）、プロキシに連鎖を検証させる（自己署名の証明書がプロキシで弾かれ、`self_signed_tls_client_auth` と共存しない）、独自形式も選べるようにする（解釈の誤りの面が増える）。

## 7. タスク計画

```mermaid
graph LR
  T1 --> T2 --> T3
```

### T1. komainu-http: `TrustedProxies` とクライアント IP のミドルウェア

- 依存: なし
- 対象: `Cargo.toml`（`[workspace.dependencies]` に `ipnet = "2"`）、`crates/http/Cargo.toml`、`crates/http/src/proxy.rs`（新規）、`crates/http/src/lib.rs`、`crates/http/src/state.rs`、`crates/http/src/middleware.rs`、`crates/application/src/context.rs`（doc コメントだけ）、`crates/http/tests/proxy.rs`（新規）、`Cargo.lock`
- 内容: §5.1 と §5.2。F-1〜F-7、N-1〜N-3
- 完了条件: §5.1 と §5.2 の受け入れ条件のテストが通る。既存のテストが通る
- 検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run -p komainu-http`（なければ `cargo test -p komainu-http`）、`cargo test --doc -p komainu-http`

### T2. komainu-server: `[proxy]` の設定

- 依存: T1
- 対象: `crates/server/src/config/mod.rs`、`crates/server/src/wiring.rs`、`crates/server/src/config/tests/general.rs`、`config/komainu.example.toml`
- 内容: §5.3。F-1、F-8、F-9、N-3
- 完了条件: §5.3 の受け入れ条件のテストが通る。`[proxy]` を書かない既存の設定とテストが通る
- 検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run --workspace --features pg-tests`（Docker が要る）、`cargo test --doc --workspace --features pg-tests`

### T3. 文書

- 依存: T2
- 対象: `docs/security/rfc9700.md`、`docs/getting-started.md`、`CHANGELOG.md`
- 内容: §5.4
- 完了条件: §5.4 の各項目が書かれている。サイトのビルドとリンク検査が通る
- 検証: `cd site && npm ci && npm run build && npm run check:links`

## 8. 未決事項

なし。
