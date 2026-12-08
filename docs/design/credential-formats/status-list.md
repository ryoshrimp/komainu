# Token Status List

- 最終更新: 2026-12-08
- 関連仕様: [draft-ietf-oauth-status-list-21](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21)（以下 draft-21。2026-12-05 の時点で RFC Editor 待ち）、[RFC 1950](https://www.rfc-editor.org/rfc/rfc1950)（ZLIB）、[RFC 9052](https://www.rfc-editor.org/rfc/rfc9052)（CWT の Status List Token の COSE_Sign1）
- 関連 crate: `komainu-status-list`、`komainu-vc-http`、`komainu-vc-postgres`、`komainu-vci`、`komainu-adapter-reqwest`、`komainu-jose`、`komainu-cose`
- 関連する設計書: [credential-formats](README.md)、[conformance §4.4](../conformance/README.md#44-想定する失敗とスキップ)、[mdoc（`mdoc.md`）](mdoc.md)、[SD-JWT VC（`sd-jwt-vc.md`）](sd-jwt-vc.md)、[発行者の鍵と証明書（`issuer-keys.md`）](issuer-keys.md)、[clients Wallet Attestation Status List の確認](../clients/wallet-attestation.md#status-list-の確認)、チェックリスト [Token Status List](../../security/status-list.md)

`komainu-status-list` は、Token Status List（draft-21 に固定）の Status Issuer と Status Provider を担う。Status List の符号化、JWT と CWT の Status List Token、インデックスの割り当て、状態の更新、保存の抽象（メモリ実装つき）、Aggregation のための一覧を持つ。あわせて、Verifier 側のうち「Status List Token を取得して検証し、ある `idx` の状態を読む」確認器（`StatusListChecker`）を持つ。Credential Endpoint が発行する Credential ごとのインデックスの割り当て（→ [credential-issuer の Token Status List の発行への組み込み](../credential-issuer/credential-endpoint.md#token-status-list-の発行への組み込み)）と、状態の更新の CLI（→ [credential-issuer の Token Status List の CLI](../credential-issuer/server.md#token-status-list)）は `credential-issuer/` が扱う。HTTP での配布は `komainu-vc-http`、PostgreSQL の保存は `komainu-vc-postgres`、確認器が使う取得の実装は `komainu-adapter-reqwest` にあり、`komainu-status-list` は axum・sqlx・reqwest・tracing に依存しない。ほかの komainu の crate では `komainu-jose` と `komainu-cose` だけに依存する。

## 振る舞いの決定

### Status List の符号化

- 1 つのリストは、`bits`（1、2、4、8）ビットの状態を並べたものである。インデックス `i` の状態は、バイト `i * bits / 8` の、下位ビットから数えて `(i * bits) % 8` ビット目から `bits` ビット（draft-21 §4.1）。状態の値は VALID（0）、INVALID（1）、SUSPENDED（2）と、アプリケーション固有の値で、`bits` に入らない値の設定は拒む。
- 圧縮は ZLIB（RFC 1950）を最高の圧縮レベルで行い、`lst` は圧縮結果を base64url（パディングなし）にしたものである。復号は、パディングや標準の base64 の文字を拒み、ZLIB の誤りと空の展開結果を拒む。
- リストの大きさは最大 2^24 要素（8 ビットのとき非圧縮で 16 MiB）で、要素数と `bits` の積は 8 の倍数でなければならない。復号のとき、展開後が上限を超えるものを拒む。

### 識別子と URI

- `base_url` は https の URL である（テスト用に `http://localhost` と `http://127.0.0.1` を許す）。クエリとフラグメントは持てず、末尾の `/` は除いて扱う。
- リストの URI は `{base}/status-lists/{list_id}` である。`list_id` は 16 バイトの乱数の base64url（パディングなし、22 文字）で、推測できない。Aggregation の URI は `{base}/status-lists` である。HTTP の経路には `base` のパス部分が前に付く（`base` が `https://issuer.example/vc` なら `/vc/status-lists/{list_id}`）。
- Referenced Token の `status` は `{"status_list": {"idx": 412345, "uri": "https://issuer.example/status-lists/3q2-7w"}}` の形である（draft-21 §6.1）。SD-JWT VC には JSON で、mdoc には CBOR で書く（→ [`mdoc.md`](mdoc.md)）。

### Status List Token

- JWT は、ヘッダーに `typ: statuslist+jwt` と `alg`（あれば `kid` と `x5c`）、ペイロードに `sub`（リストの URI）、`iat`、`exp`、`ttl`（秒）、`status_list`（`bits`、`lst`、`aggregation_uri`）を持つ。時刻は整数の秒である。

  ```json
  { "sub": "https://issuer.example/status-lists/3q2-7w", "iat": 1765000000, "exp": 1765086400, "ttl": 300,
    "status_list": { "bits": 1, "lst": "eNrt...", "aggregation_uri": "https://issuer.example/status-lists" } }
  ```

- CWT は、tag 18 つきの COSE_Sign1 で、保護ヘッダーに `1`（`alg`、-7）と `16`（`typ` の `application/statuslist+cwt`）、あれば `4`（`kid`）と `33`（`x5chain`）を持つ。ペイロードの CBOR マップは `2: sub`、`6: iat`、`4: exp`、`65534: ttl`、`65533: {"bits", "lst", "aggregation_uri"}` で、CWT の `lst` はバイト列、ほかのキーはテキストである。
- 署名は、メッセージをそのまま渡して署名するトレイト `StatusListSigner` に任せる。JWT と CWT で同じ鍵と同じ実装を使える。JWT は RS256 か ES256、CWT は ES256 だけで、RS256 の鍵で CWT を作ろうとすると拒む。`ttl` が 0 のもの、`exp` が `iat` 以前のものも拒み、署名の前に失敗する。メモリ上の鍵で署名する実装と、発行者の鍵のストアで署名する実装（トークンごとに現役の鍵を取り直す。→ [`issuer-keys.md`](issuer-keys.md)）がある。
- Status List Token の有効期間（`exp - iat`）の既定は 24 時間、`ttl` の既定は 5 分である。

### インデックスの割り当て

- 割り当てるインデックスは、開いているリストの中から一様乱数で選んだリストの、一様乱数の位置である。インデックスは発行順に並ばず、再利用しない。同じ（リスト、インデックス）を二度返さない。
- 開いたリストは、既定で 4 本を並行して保つ。足りなければ作る。新しいリストの大きさは既定で 2^20 要素、`bits` は 1 である。リストは使用率が既定の 50% を超えたら閉じ、新しいリストを開く。割り当て済みのリストの `bits` と大きさは、作った時点のものを使い、設定を変えても既存のリストは変わらない。
- 割り当ては最大 32 回試し、空きが見つからなければ失敗する。閉じられたリストは候補から外す。
- 設定の範囲は、リストの大きさが 8 から 2^24（`bits` との積が 8 の倍数）、並行して開くリストの本数が 1〜64、閉じるしきい値が 1〜90%、`ttl` が 1 秒以上、有効期間が `ttl` より長いこと、である。範囲外は構築のときに拒む。
- 割り当てるときに、文脈（`sub`、`client_id`、Credential Configuration の ID、Credential の識別子、発行時刻）を記録する。`sub` はアクセストークンの `sub`（利用者）で、Credential の `sub` ではない。利用者単位でまとめて失効させるためである。文脈とトークン本体は、ログに出さない。

### 状態の更新と検索

- 状態は VALID・INVALID・SUSPENDED・アプリケーション固有の値に変えられる。INVALID にした記録は変えられない（INVALID からの変更は拒む）。SUSPENDED から VALID には戻せる。未割り当てのインデックス、リストの大きさを超えるインデックス、不明なリストは拒む。
- 記録は、文脈のフィールド（`sub`、`client_id`、Credential Configuration の ID、Credential の識別子）が指定したものすべてに一致するもので探す。指定がなければ何も返さない。上限は 1000 件である。

### 配布の HTTP

- `GET {base}/status-lists/{list_id}` は、`Accept` に応じて JWT か CWT を返す。

  | 状況 | 応答 |
  |---|---|
  | `Accept` がない、`*/*`、`application/*`、`application/statuslist+jwt` | 200、`Content-Type: application/statuslist+jwt` |
  | `Accept: application/statuslist+cwt` | 200、`Content-Type: application/statuslist+cwt` |
  | どれにも合わない `Accept` | 406、本文なし |
  | クエリに `time` がある | 501、本文なし（`Accept` より先に判定） |
  | 不明か、形が不正な `list_id` | 404、本文なし |
  | ストアか署名の失敗 | 500、本文なし |
  | GET 以外 | 405 |

- `Accept` は、`,` で分けた各項目の `;` より前を小文字にして前後の空白を除き、`q=0` の項目は飛ばし、残りを書かれた順に見て最初に合うものを選ぶ（`q` の値による並べ替えはしない）。複数の `Accept` ヘッダーはカンマでつないだものとして扱う。
- 200 には `Access-Control-Allow-Origin: *`、`Cache-Control: max-age=<トークンのキャッシュの残りの秒>`、`Vary: Accept` を付ける。404、406、501 にも `Access-Control-Allow-Origin: *` を付ける。
- `GET {base}/status-lists` は、全リスト（閉じたものも）の URI を作成順に `{"status_lists":[...]}` で返す（draft-21 §9）。各リストの `aggregation_uri` がこの URL を指す。`Accept` も `time` も見ず、`Access-Control-Allow-Origin: *` だけを付ける。
- gzip は返さない。`tower_http::compression::CompressionLayer` を重ねる方法を `komainu-vc-http` の rustdoc に書く。
- トークンは、ttl の間、同じプロセスの中でキャッシュする。キャッシュが効いている間はストアを読まない。同じプロセスで状態を変えると、そのリストのキャッシュ（両形式）を捨てる。別のプロセスで変えた状態は、ttl のうちに反映される。

### ストア

- 保存の抽象 `StatusListStore` の割り当てと状態の更新はアトミックである。割り当ては、リストが開いていてインデックスが空いているときだけ記録し、同じインデックスへの同時の割り当てはちょうど 1 つだけ成功する。INVALID の記録の更新は拒む。
- メモリ実装（`MemoryStore`）は、プロセスが終わると失われる。テストと単一プロセスのデモ用である。
- PostgreSQL 実装は `komainu-vc-postgres` にある。マイグレーションは `komainu-adapter-postgres` とは別の履歴テーブルに記録する。割り当ては 1 つのトランザクションで、リストの行を更新して使用数を増やし（リストの行のロックで同じリストへの割り当てが直列になる）、記録を挿入する。
- すべてのストアの実装は、feature `test-util` の適合テストを通す。並行割り当てを含む。

### 確認器（Verifier 側）

- `StatusListChecker` は、Referenced Token の `status` クレーム（`idx` と https の `uri`）を読み、取得して検証し、その `idx` の状態を返す。取得は `StatusListFetcher`（port）に任せ、`Accept: application/statuslist+jwt` で取る JWT 形式だけを扱う（CWT 形式の確認は未対応。起票予定: C-clients-1）。実装は `komainu-adapter-reqwest`（SSRF を防ぐ取得）にある。`status` クレームの形を読む `StatusListRef` は、https でない URI と、壊れた値を拒む。
- Token の検証は次のとおり。`x5c`（1〜10 枚）のチェーンを、呼び出し側が渡すトラストアンカーに対して基本の検証で確かめる。葉の鍵は ES256 か RS256、ヘッダーの `typ` は `statuslist+jwt` で、署名を検証する。`sub` が取得した URI と一致し、`iat` があり、`exp` があれば過ぎておらず、`ttl` があれば正の整数で、`status_list` の `bits` と `lst` が読めること。失敗の理由は固定の語で返し、Token の中身は返さない。Token の大きさの上限は 16 MiB である。
- 結果は、状態の値、取得の失敗、Token の拒否、`idx` が範囲外、のどれかである。呼び出し側がこれを自分の拒否の理由に写す（Wallet Attestation は [clients Wallet Attestation Status List の確認](../clients/wallet-attestation.md#status-list-の確認)、Key Attestation は → [credential-issuer の Key Attestation の status の確認](../credential-issuer/key-attestation.md#status-の確認)）。
- キャッシュは `(scope, uri)` を鍵に持つ。同じ URI でも、呼び出し側が違う `scope`（たとえばクライアント）で呼べば、別のトラストアンカーで検証し直す。保持する期間は、呼び出し側が渡す上限と、Token の `exp`・`ttl` のうち最も短いものである。最大 1024 件で、溢れたら期限の最も早いものを捨てる。時刻は呼び出し側が渡す。ログは出さない。

## 設計判断の記録

### Status Issuer と Status Provider を専用の crate にする

- 決めたこと: `komainu-status-list` を専用の crate にし、`komainu-vci` のモジュールにしない。
- 理由: SD-JWT VC 以外（mdoc など）でも使え、`komainu-vci` を使わない Status Issuer も作れる。
- 却下した案: `komainu-vci` のモジュール（vci に依存しない利用ができない）。
- 出どころ: #37、PR #181

### 圧縮に `miniz_oxide` を使う

- 決めたこと: ZLIB の符号化と復号に、純 Rust の `miniz_oxide` を直接使う。
- 理由: 依存が小さく、ZLIB の符号化と復号の両方がある。
- 却下した案: `flate2`（`miniz_oxide` を包むだけで、間接層が増える）。
- 出どころ: #37、PR #181

### 署名を生のメッセージに署名するトレイトにする

- 決めたこと: 署名は、メッセージをそのまま署名する `StatusListSigner` に任せる。
- 理由: JWT と CWT で同じ鍵と同じ実装を使え、KMS にも出せる。
- 却下した案: `CredentialSigner` の流用（JWS 専用で `typ` が固定）。
- 出どころ: #37、PR #181

### インデックスをランダムに、複数のリストから割り当てる

- 決めたこと: インデックスは、並行して開いている複数のリストからランダムに選び、発行順に並べない。リスト ID は推測できない乱数にする。
- 理由: プライバシーのため。
- 出どころ: #37、PR #181

### 状態の変更を INVALID で最終にする

- 決めたこと: INVALID にした記録は変えられない。SUSPENDED は VALID に戻せる。
- 出どころ: #37、PR #181

### VC にもアダプター crate を作る

- 決めたこと: Postgres の実装、HTTP の配布の axum の `Router` は `komainu-status-list` に置かず、`komainu-vc-postgres` と `komainu-vc-http` に置く。マイグレーションの履歴テーブルは `komainu-adapter-postgres` と別にする。
- 理由と却下した案: [library §5 VC にもアダプター crate を作る](../library/README.md#vc-にもアダプター-crate-を作る)にある。Postgres の実装を `komainu-status-list` の feature `postgres` にする案と、`komainu-adapter-postgres` に追加する案は、旧 `token-status-list` で見送った（adapter-postgres は domain に依存するが Status List は無関係なので、crate 間の循環が起きるため）。
- 出どころ: #37、PR #181、#213、PR #215〜#218（→ [credential-issuer の VC の crate の役割分担](../credential-issuer/crates.md)）

### 確認器を `komainu-status-list` に置く

- 決めたこと: Status List Token の取得の port と、検証とキャッシュは `komainu-status-list` に置く。
- 理由: 確認器を使う `komainu-vci`（feature `status-list`）と `komainu-adapter-reqwest` が、どちらもすでに `komainu-status-list` に依存している。`komainu-application` は依存しない（→ [library §5 application は VC の crate に依存しない](../library/README.md#application-は-vc-の-crate-に依存しない)）。
- 旧文書との食い違い: 旧文書の置き場の判断は「vci も application も既に依存している」を理由にしていたが、application は今は `komainu-status-list` に依存せず、port（`AttestationStatusCheck`）を自分で持つ。
- 却下した案: 別の新規 crate、`komainu-vci` への複製。
- 出どころ: #39、PR #189（Wallet Attestation は #39、PR #185）

### 取得を port にし、HTTP クライアントを持たない

- 決めたこと: 取得は port（`StatusListFetcher`）にして、HTTP クライアントを `komainu-status-list` に持たない。実装は `komainu-adapter-reqwest` にある。`komainu-status-list` は `reqwest` に依存しない。
- 出どころ: #37、PR #181、#39、PR #185・PR #189

### 状態を変える HTTP の管理 API を持たない

- 決めたこと: 状態を変える HTTP の管理 API は持たない。更新は Rust の API と CLI（→ [credential-issuer の Token Status List の CLI](../credential-issuer/server.md#token-status-list)）で行う。
- 出どころ: #37、PR #181

### Status List で持たないもの

- 決めたこと: 過去時点の取得（`time` クエリ、draft-21 §8.4）は持たず、受けたら 501 を返す（起票予定: C-credential-formats-6）。認可サーバーのメタデータ `status_list_aggregation_endpoint` は出さず、Aggregation はリストの `aggregation_uri` からたどる。レスポンスの gzip 圧縮は持たず、`CompressionLayer` を重ねる方法を rustdoc に書く。プロセスをまたいだキャッシュの無効化は持たない（起票予定: C-credential-formats-7）。
- 出どころ: #37、PR #181

### CWT の型をラベル 16 に書く

- 決めたこと: CWT の Status List Token の型 `application/statuslist+cwt` は、protected header のラベル 16（`type`、RFC 9596）に書き、ラベル 3（content type）には書かない。値はテキストである。`komainu-cose` の `label::TYP` が 16 を持つ。`crit` にラベル 16 があれば拒み、`type` を読む機能は持たない。
- 理由: draft-21 §5.2 が、型（ラベル 16）を REQUIRED とする。適合テストの `ValidateMdocRevocationListCwtFormat` が、ラベル 3 に書いていた型を指摘した（→ [conformance §4.4](../conformance/README.md#44-想定する失敗とスキップ)）。値はテキストと整数のどちらも draft-21 が認めるので、テキストにする。
- 却下した案: CoAP Content-Format ID（整数）。
- 出どころ: #39、PR #194
