# クライアントが動く環境

クライアントが動く環境ごとの規則を扱う。リダイレクト URI の照合と登録の規則（RFC 8252、RFC 9700 §2.6、MCP の Communication Security）、リダイレクトの状態コード（RFC 9700 §4.12）、CORS とリフレッシュトークンの最大寿命（RFC 10017）、画面の埋め込み（RFC 9700 §4.16）、認可応答の `iss`（RFC 9207）、時間の設定の上限である。クライアントの登録内容の全体は [README §4.9](README.md#49-クライアントの登録内容) にある。

## 振る舞いの決定

### リダイレクト URI の照合と登録

**用語。** ループバック URI は、元の文字列が大文字小文字を区別せず `http://` で始まり（スキームが `http` で、`//` を書いてある）、`\` を含まず、`host()` が `localhost`・`127.0.0.1`・`[::1]` のいずれかで、元の文字列から切り出したホスト（`url` の解析結果ではない）を ASCII 小文字にしたものがそれと一致する URI である。`HTTP://LocalHost/cb` は含む。`url` が別表記から読み替えるもの（`127.1`、`2130706433`、`[0:0:0:0:0:0:0:1]`、`local%68ost`、全角）、`http:/localhost/cb`、`http:localhost/cb` は含まない。

- 照合は登録済みの文字列との完全一致である。ループバック URI だけは、元の文字列からポート部分を取り除いた文字列で照合する。登録側と要求側のどちらのポートも無視する。ポート以外（パス、クエリ、スキーム、ホスト）は完全一致のままで、`127.0.0.1`、`localhost`、`[::1]` の間の読み替えもしない。`https` のループバックは、ループバック URI に含めないので完全一致である。
- ポートを無視して受け付けても、リダイレクト先のホストが登録値のホストと変わることはない。`http://localhost:1@evil.com/cb` や `http://evil.com\@localhost/cb` を要求しても、`http://localhost/cb` の登録とは一致しない。
- 認可リクエストに `redirect_uri` を付けたときは、付けた URI（ポート付き）へリダイレクトする。トークンリクエストの `redirect_uri` は、認可リクエストで使った URI と完全一致でなければならない（`invalid_grant`）。ループバック URI を 1 つだけ登録したクライアントが `redirect_uri` を省いたときは、登録値そのもの（ポートなし）へリダイレクトする。
- ポートだけが違う URI を同じクライアントに複数登録すると、重複として拒否する。`http://127.0.0.1/cb` と `http://localhost/cb` は重複ではない。
- `http` で登録できるのは、ループバック URI で、かつ公開クライアントの場合だけである（RFC 9700 §2.6）。機密クライアントは、ループバックでも `http` を登録できず（`redirect_uri scheme or host is not allowed`）、`https` のループバック（`https://127.0.0.1:9000/cb`、`https://localhost:3000/callback`）を使う。
- 次の項目の設定が `true` のとき、公開クライアントのプライベート URI スキーム（RFC 8252 §7.1）は、`.` を含む逆ドメイン形式に限る（ネイティブアプリの規則。設定が `false` の間は、次の項目のとおりどのスキームも拒否する）。`myapp:/cb`、`javascript:`、`data:`、`file:` は拒否する。機密クライアントはスキームによらず `https` だけである。
- `[clients] allow_private_use_redirect_schemes`（既定 `false`、環境変数 `KOMAINU_CLIENTS__ALLOW_PRIVATE_USE_REDIRECT_SCHEMES`。ライブラリでは `ApplicationConfig::allow_private_use_redirect_schemes`）が `false` の間は、すべてのクライアントでプライベート URI スキームを拒否する。拒否する場所は、DCR の登録と更新（`POST /register`、`PUT /register/{client_id}`）、CIMD の文書の検証（初回の取得と取り直し）、管理者による登録と `redirect_uris` を変える更新、`/authorize`（登録済みのクライアントを含む）である。`/authorize` では、`redirect_uri` を信頼できないものとして `400` のエラー画面（`The redirect_uri scheme is not allowed by this server.`）にする。登録側のエラーは `private-use redirect_uri schemes are not allowed` である。`true` にすると RFC 8252 のネイティブアプリがプライベート URI スキームを使える。
- `/token` では独自にスキームを検証しない。認可コードは `/authorize` を通った要求にしか発行されないので、`/authorize` で拒否すれば足りる。クライアントごとの例外設定（クライアント単位の許可）は持たない。
- 設定を `false` に切り替えると、プライベート URI スキームを登録済みのクライアントに次の副作用がある（CHANGELOG の Breaking に書いた。意図した動作で、防ぐ仕組みは置かない）。
  - CIMD のクライアント: 文書は `/authorize` と `/token` でキャッシュが切れると取り直され、同じ検証を通る。プライベート URI スキームを持つ文書は不正な文書として扱われ、そのクライアントのグラント（リフレッシュトークンを含む）がすべて取り消される。
  - DCR のクライアント: `PUT /register/{client_id}` は RFC 7592 に従って全項目を置き換え、`redirect_uris` を必ず送り直して検証を通る。そのため、プライベート URI スキームを登録済みのクライアントは、名前だけの変更でも `invalid_redirect_uri` で拒否される。
  - 管理者の更新は、`redirect_uris` を変えなければ検証しないので、ほかの項目は従来どおり変えられる。
- ループバックとスキームの規則（上の項目）に合わなくなった保存済みのクライアントは移行しない。読み込めて認可も動く（プライベート URI スキームは上の設定に従う）。規則に合わなくなったクライアントは、`client update` で何かを変えるときに全体を検証し直すため、URI を直すまで失敗する（`rotate-secret`、無効化、有効化は影響を受けない）。直し方は `komainu client update <id> --redirect-uri <新しい値>...`（全件を指定し直す）か、公開クライアントとして登録し直すことである。

### 同意

公開クライアントでは、記憶した同意（`Consent`）で同意画面を飛ばさない（RFC 8252 §8.6）。`skip_consent` は管理者の明示した設定なので、公開クライアントでも効く。公開クライアントでも、承認時に同意は保存する（使わないだけ）。理由は [README §5 の「公開クライアントでは同意を記憶しない」](README.md#公開クライアントでは同意を記憶しない) にある。

### リダイレクトの状態コード

リダイレクトは、POST の後が `303 See Other`、GET の後が `302` である（RFC 9700 §4.12 は `307` を禁じ、`303` を勧める。資格情報を再送させないため）。`303` にするのは、`POST /authorize`（ログイン画面へ、クライアントへ、リダイレクト可能なエラー）、`POST /login` の成功（`/authorize/resume` へ）、`POST /authorize/decision` の承認・拒否・セッション切れ（ログインへ）である。`GET /authorize` と `GET /authorize/resume` は `302` である。`307` と `308` は使わない。`Location` と `Set-Cookie` は状態コードによらず同じである。ハンドラーが `ScreenCtx` に状態コードを持たせて渡す。

### 認可応答の `iss`

認可応答のリダイレクトには、成功（`code`、`state`、`iss`）とエラー（`error`、`error_description`、`state`、`iss`）のどちらにも、`iss`（`ApplicationConfig` の issuer）を最後に付ける（RFC 9207）。`redirect_uri` に元からあるクエリは保つ。リダイレクトしないエラー（HTML のエラー画面）には付けない。メタデータは常に `authorization_response_iss_parameter_supported: true` を返し、省く設定はない（対応すると宣言したら常に送るのが RFC 9207 の要求である）。応答モードは `query` だけである。

issuer は `ApplicationConfig::new(issuer)` で必須とし、空なら検証で拒否する。`AppState::new` は、認可の issuer と `HttpConfig` の `public_base_url`（末尾の `/` は除く）が文字列として違えば `IssuerMismatch` で失敗する。ファサードの `KomainuBuilder` は、`http` 機能があれば `public_base_url` を issuer にした `ApplicationConfig` を既定にし、なければ `MissingApplicationConfig` で失敗する。

### ブラウザベースのアプリ（CORS）

`POST /token` と `POST /revoke` に CORS を返す。返すのは、クライアントごとの `allowed_origins`（公開クライアントだけが最大 10 件持つ）に含まれる Origin からの要求に限る。

- Origin は `scheme://host[:port]` で、パス、クエリ、フラグメント、末尾の `/`、ユーザー情報を含まない。スキームとホストは小文字に正規化する。既定ポート（`https` の 443 など）の明示、ゼロ始まりやポート 0、`null`、`*`、空文字、ループバック以外の `http` は登録できない。件数は 0〜10、正規化後の重複は不可で、機密クライアントに 1 つでも登録するとエラーになる。
- 要求に `Origin` があり、`client_id` がその Origin を登録した有効な公開クライアントを指すときだけ、`Access-Control-Allow-Origin: <Origin>` を成功とエラーの両方の応答に付ける。そうでない要求（未登録の Origin、`client_id` のない要求、機密クライアント、存在しない・無効なクライアント、解析できない `Origin`）は処理を変えず、ヘッダーを付けない。
- `Origin` が有効なら、許可の有無によらず `Vary: Origin` を付ける。`*` は `/token` と `/revoke` で返さず、`Access-Control-Allow-Credentials` も返さない（Cookie を使わない）。
- `OPTIONS /token` と `OPTIONS /revoke` は、解析できる `Origin` があれば、DB を引かずに `204` と `Access-Control-Allow-Origin`、`Access-Control-Allow-Methods: POST`、`Access-Control-Allow-Headers: Content-Type`、`Access-Control-Max-Age: 600`、`Vary: Origin` を返す。`Origin` がない、または解析できなければ、CORS ヘッダーなしの `204` である。
- メタデータと JWKS の CORS は従来どおり `Access-Control-Allow-Origin: *` である。`/authorize`、ログイン、同意の画面には付けない（ブラウザの遷移で使い、`fetch` では呼ばない）。
- CLI は `--allowed-origin`（繰り返し可。`update` では全件を置き換える）と `--clear-allowed-origins` を持つ。

### リフレッシュトークンの最大寿命

`oauth.refresh_token_max_lifetime_secs`（既定は上限なし）を設定すると、リフレッシュトークンの `expires_at` は、発行時刻に `refresh_token_ttl` を足した時刻と、Grant の作成時刻に最大寿命を足した時刻の早いほうになる。ローテーションを続けても、Grant の作成時刻に最大寿命を足した時刻を超えない（RFC 10017 §6.3.2.3）。上限を過ぎた Grant に対する `refresh_token` グラントは `invalid_grant` で、DB は何も変えない（既存の期限切れと同じ扱い）。ブラウザにリフレッシュトークンを置く構成では、この設定を勧める。値は正でなければならず、`0` 以下は設定の検証で拒否する。最大寿命はすべてのクライアントに効く。

### 画面の埋め込み（`frame_ancestors`）

既定では、画面（HTML）の応答は埋め込みを禁じる（[README §4.12](README.md#412-画面とセキュリティヘッダー)）。クライアントに `frame_ancestors`（Origin の一覧、0〜10 件、重複なし）を登録すると、そのクライアントの**ログイン画面と同意画面**に限り、`X-Frame-Options` を付けず、CSP の `frame-ancestors` をその一覧（登録した順、空白区切り）にする（RFC 9700 §4.16）。カスタムの CSP を設定していても同じである。

- 管理者が登録したクライアントだけが持てる。DCR と CIMD のクライアントが指定すると `frame_ancestors are only allowed for clients registered by an administrator` で拒否する（RFC 9700 §4.16 は、埋め込みを許す Origin を管理者が設定すると書いている）。
- エラー画面、ログアウト完了、エラーリダイレクトの確認画面は、常に埋め込みを禁じる。
- CLI は `--frame-ancestor`（繰り返し可）と `--clear-frame-ancestors`（ほかの指定と同時に使えない）を持ち、`client show`（テキストと JSON）と `client list`（JSON）に出す。`--clear-frame-ancestors` は `client update` だけのオプションである。
- 残る危険がある。許可した Origin のページはクリックジャッキングを仕掛けられる。CSP2 に対応しないブラウザは、`X-Frame-Options` を外すと任意の Origin の埋め込みを許してしまう。Cookie が `SameSite=Lax` なので、動くのは同一サイトの親だけで、別サイトの親ではログインや CSRF の確認が壊れる。Origin が同一サイトかどうかの検査は、Public Suffix List が要るので行わない。`self` とワイルドカードは使えず、完全な Origin だけである。

### 時間の設定の上限

時間を表す設定（TTL、猶予、保持期間、鍵の期間など）は、すべて共通の上限 100 年（`ApplicationConfig::MAX_DURATION`、`*_secs` で 3153600000、`*_days` で 36500）を超えられない。極端な値が日時の足し算・引き算を溢れさせて panic するのを防ぐためである。

- サーバーの設定の読み込みと、`ApplicationConfig::validate`（ライブラリ）のどちらでも検査する。サーバーでは `<設定名> must be 3153600000 or less`（日の設定は `36500 or less`）、ライブラリでは `ApplicationConfigError` の上限超過のエラーになる。`signing.rotation_interval_secs` は既存の検査で上限が決まるので足さない。
- 上限をすり抜けた値（たとえばライブラリに `Duration::MAX` を渡したとき）でも panic しないよう、設定値から期限を求める計算は飽和させ、`MaintenanceService::purge_expired` の引き算は checked にして、溢れたらその削除を飛ばす。
- 未使用クライアントの TTL（`registration.unused_client_ttl_secs`、`client_metadata_document.unused_client_ttl_secs`）の `0` は従来どおり通る。
- 負の `Duration` は弾かない（ライブラリから渡した場合の振る舞いは変えない。意図して見送った）。上限は設定ごとに変えない。

## 設計判断の記録

### ループバックのポートを無視し、それ以外を厳密にする

- 決めたこと: ループバック URI のポートだけを無視して照合し、ループバック以外は完全一致のままにする。ループバック URI の判定は、`url` の読み替えを受けない素直な表記に限る。
- 理由: ネイティブアプリは OS から空きポートをもらって待ち受けるので、登録時にポートを決められない（RFC 8252 §7.3、§8.4）。一方で、ホスト部分の別表記（`127.1`、`local%68ost`、`\` を使った `@` の隠し方）を許すと、`url` の解釈と登録値の照合がずれて、ほかのホストへのリダイレクトを許しかねない。
- 却下した案: `https` のループバックのポート無視（従来どおり完全一致）。ループバックのホスト間の読み替え（`127.0.0.1` で登録して `localhost` で要求するなど）。`127.0.0.0/8` の他のアドレスと別表記のループバック扱い。Claimed HTTPS スキーム（§7.2）専用の処理（通常の `https` の完全一致で足りる）。
- 出どころ: #28（RFC 8252）、PR #54

### 機密クライアントの `http` を拒否する

- 決めたこと: 機密クライアントのリダイレクト URI は、ループバックでも `https` だけにする。
- 理由: RFC 9700 §2.6 が、リダイレクト URI に `http` を許すのを、公開クライアントのループバックに限っている。
- 却下した案: 既存の保存済みクライアントの DB 移行（管理者が CLI で直す）。
- 影響: 破壊的変更である。例と手引きは機密クライアントに `https` のリダイレクト URI（`https://127.0.0.1:9000/cb` など）を使い、ループバックの `http` は公開クライアントだけだと書く。
- 出どころ: #28（RFC 9700）、PR #58

### POST の後は `303` を返す

- 決めたこと: ハンドラーが状態コードを `ScreenCtx` に載せて渡し、POST の後は `303`、GET の後は `302` にする。
- 理由: RFC 9700 §4.12 が `307` を禁じ `303` を勧めており、POST の本文（資格情報）の再送を避けられる。
- 却下した案: ミドルウェアで `302` を `303` に書き換える（隠れた変更になり、意図しない応答まで変える）。POST 由来の専用の関数を分ける（GET と POST の分岐に共通の関数が散らばる）。
- 出どころ: #28（RFC 9700）、PR #58

### プライベート URI スキームを既定で拒否する

- 決めたこと: `allow_private_use_redirect_schemes` を既定 `false` にして、DCR・CIMD・管理者の登録・`/authorize` のすべてで拒否する。`true` にすれば従来どおりに戻る。
- 理由: MCP Authorization 仕様（2026-07-28）の Communication Security は、すべてのリダイレクト URI を `localhost` か HTTPS に限っている（MUST）。既定のままで MCP の MUST を満たし、MCP 以外のネイティブアプリを動かしたい運用者だけが設定で許す。登録の拒否だけでは、すでに登録済みのクライアントが残るので、`/authorize` でも拒否する。
- 却下した案: 公開クライアントの `.` 必須の検査だけにとどめる（MCP の MUST を満たさない）。
- 出どころ: #103、PR #122

### 公開クライアントのプライベート URI スキームに `.` を必須にする

- 決めたこと: 公開クライアントのプライベート URI スキームは逆ドメイン形式（`.` を含む）に限る。
- 理由: RFC 8252 §7.1 と §8.4。`javascript:` や `data:`、`file:` のような危険なスキームを誤って登録できないようにする。
- 出どころ: #28（RFC 8252）、PR #54

### CORS の許可 Origin をクライアントごとの登録にする

- 決めたこと: クライアントごとの `allowed_origins` で許可 Origin を決め、CORS は自前の小さな関数（`cors.rs`）で付ける。許可しない要求は、処理を変えずに CORS ヘッダーだけを付けない。プリフライトは、解析できる Origin なら何でも許す。
- 理由: 運用者が明示した Origin だけに絞れ、リダイレクト URI と Origin が違う構成（別ドメインのコールバック）にも対応できる。静的な設定の `tower-http` の `CorsLayer` は、要求本文の `client_id` を見て判定できないので使えない。プリフライトには本文がなく `client_id` が分からないので、実際の要求で判定する。許可しない Origin のページは応答を読めないので、それで足りる（RFC 10017 §6.3.3.4 の方式）。CORS はブラウザが応答を読めるかどうかを決めるだけで、非ブラウザの要求の拒否にはならない。拒否しないので、`Origin` を送る非ブラウザのクライアント（Electron など）を壊さない。
- 却下した案: リダイレクト URI の Origin から導く（暗黙で、`http://localhost` のネイティブアプリ用 URI まで許してしまう）。プリフライトで全クライアントの許可 Origin を引く（DB を毎回引き、粒度が粗い）。許可しない要求を 403 で拒否する。
- やらないこと: 機密クライアントの CORS（BFF はサーバーから呼ぶので要らない）。CORS を付けるのは `POST /token`、`POST /revoke` とそのプリフライトだけで（`crates/http/src/lib.rs` のルート）、動的クライアント登録（`/register`）と Introspection（`/introspect`）には付けない。
- 出どころ: #28（RFC 10017）、PR #60

### リフレッシュトークンは、ローテーションに最大寿命を足す

- 決めたこと: 全クライアント共通で、ローテーションと最大寿命（既定は無制限）を組み合わせる。DPoP などの送信者制約は使わない（#32）。
- 理由: RFC 10017 §6.3.2.3 の「ローテーションか送信者制約」と「最大寿命か無操作期限」を最小の変更で両方満たせる（無操作期限は既存の `refresh_token_ttl`）。
- 却下した案: 公開クライアントだけ別の TTL にする（§6.3.2.3 の MAY で、設定が増えるので後回し）。
- 出どころ: #28（RFC 10017）、PR #60

### 画面の埋め込みを許すクライアントを、管理者の登録に限る

- 決めたこと: `frame_ancestors` は管理者が登録したクライアントだけが持てる。ヘッダーは `X-Frame-Options` を付けず、CSP の `frame-ancestors` だけにする。ヘッダーの組み立ては、ハンドラーが応答の拡張に `FrameAncestors` を載せ、`security_headers` ミドルウェアが読む形にする。
- 理由: `X-Frame-Options` は複数の Origin を表せず、`ALLOW-FROM` は廃止されている。ヘッダーのロジックをミドルウェアに集めると、`ScreenRenderer` を差し替えても動く。RFC 9700 §4.16 は埋め込みを許す Origin を管理者が設定すると書くので、DCR と CIMD のクライアントは対象にしない。
- 却下した案: DCR と CIMD のクライアントの `frame_ancestors`。Origin が同一サイトかどうかの検査（Public Suffix List が要る）。`self` とワイルドカード。エラー画面・ログアウト完了・確認画面の埋め込み。
- 出どころ: #56、PR #86

### 認可応答の `iss` はアプリケーション層で付け、issuer を型で必須にする

- 決めたこと: `iss` はアプリケーション層でリダイレクト先の組み立てと同時に付ける。`ApplicationConfig` の issuer は必須の `String` で、`Default` を持たない。issuer と `public_base_url` の食い違いは `AppState::new` で検出する。メタデータの宣言は真偽値の項目にする。
- 理由: リダイレクト先の組み立てはアプリケーション層にあり、http で書き換えると 2 か所に分かれる。必須にしておけば、`Default` と検証の組み合わせで空の issuer を後から弾くより、渡し忘れを型で防げる。食い違いは、ファサード以外の組み立て方でも起こりうるので `AppState::new` で見る。RFC 9207 は、対応を宣言したら常に送ることを求めるので、省く設定は用意しない。
- 却下した案: http での書き換え。`Default` と検証による issuer の既定。issuer を `ApplicationConfig` から外す案。ファサードだけでの食い違いの検査。メタデータで `ApplicationConfig` の issuer を優先する案。
- 影響: `private_key_jwt` と jwt-bearer は、`disabled_auth_methods` と `disabled_grant_types` で無効にしない限り常に有効になる（issuer が常にあるため）。
- 出どころ: #28（RFC 9207）、PR #52

### 時間の設定に共通の上限を設ける

- 決めたこと: すべての時間の設定に共通の上限 100 年を設け、読み込みと検証の両方で弾き、そのうえで計算も飽和・checked にする。
- 理由: #76 の未使用クライアントの掃除（`now - unused_client_ttl`）と同じ形の panic が、トークンの発行、掃除の猶予、監査ログの保持期間、署名鍵のローテーションにもあった。`cleanup.audit_retention_days` は起動時の配線で `Duration::days(i64::MAX)` が panic する。入口で弾くだけでは、ライブラリに `time::Duration` を直接渡す利用者を守れない。
- 却下した案: 設定ごとに別々の上限。負の `Duration` を弾くこと。設定値を使わない日時の計算（クライアントメタデータの取得キャッシュの期限など、すでに 24 時間以内に丸めている）と、std の `Duration` を使う tokio のタイマーの変更（サーバー側の上限で足りる）。
- 出どころ: #76、PR #81
