# Pushed Authorization Requests（RFC 9126）

- 最終更新: 2026-12-20
- 関連仕様: [RFC 9126](https://www.rfc-editor.org/rfc/rfc9126)（PAR）、[FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html) 5.3.2.2 Note 3（`request_uri` の一回限りの強制）、[RFC 9449](https://www.rfc-editor.org/rfc/rfc9449) §10.1（PAR での DPoP の Proof）
- 関連 crate: `komainu-domain`、`komainu-application`、`komainu-http`、`komainu-adapter-postgres`、`komainu-testkit`、`komainu-server`
- 関連する設計書: [conformance §4.5](../conformance/README.md#45-ブラウザ操作で通らない-5-モジュール)、[core](README.md)（認可リクエストの検証は [§4.2](README.md#42-認可リクエストの検証)）、[JAR](jar.md)（`request`）、[JARM](jarm.md)（`response_mode`）、[FAPI モード](../clients/fapi2.md)（`redirect_uri` の必須、有効期間の上限）、[mTLS クライアント認証](../clients/mtls.md)、[clients §4.11 JWT アサーション](../clients/README.md#411-jwt-アサーション)（`private_key_jwt` の `aud`）、[metadata §4.2](../metadata/README.md#42-メンバーと出どころ)、[tokens §4.11](../tokens/README.md#411-dpoprfc-9449)（DPoP）

クライアントが認可要求のパラメータを先に `POST /par` へ送り（クライアント認証つき）、返された `request_uri` だけを付けて `/authorize` にブラウザを送る。`/par` は `/authorize` と同じ検証をして、通ったパラメータをそのまま保存する。`/authorize` は `request_uri` から保存したパラメータを読み、同じ検証をもう一度通してから、今までどおりの流れ（ログイン、同意、認可コード）に乗せる。DPoP の Proof は `/par` でも受け、`/token` と同じ規則で検証する（[PAR の DPoP Proof](#par-の-dpop-proof)。`/token` の側は [tokens §4.11](../tokens/README.md#411-dpoprfc-9449)）。

## 振る舞いの決定

### `POST /par`

- **クライアント認証**は `/token` と同じ方式（`client_secret_basic`、`client_secret_post`、`private_key_jwt`、mTLS の `tls_client_auth` と `self_signed_tls_client_auth`、公開クライアントの `none`）である。失敗は `/token` と同じ `401 invalid_client`（Basic を試したときは `WWW-Authenticate` 付き）。本文の `client_id` は省略でき、あって認証したクライアントと違えば `400 invalid_request` にする。`private_key_jwt` のアサーションの `aud` は、issuer、`{issuer}/token`、`{issuer}/par` のどれかを受け付ける（FAPI のクライアントは issuer の文字列だけ。[FAPI モード](../clients/fapi2.md#制約の一覧)。FAPI でないクライアントは、`mtls_base_url` を設定したときの別名の URL も受け付ける。[tokens の別名](../tokens/mtls.md#as-メタデータと別名)）。
- **未保存の CIMD クライアント**が最初に `/par` を呼んだときも、文書を取得して登録する。`/authorize` と同じ扱いで、`/token`・`/revoke`・`/introspect` は登録しない。文書が一時的に取れなければ `503`（`temporarily_unavailable`）である。
- **検証**は `/authorize` の、クライアントを見つけた後の検査（`redirect_uri` の解決から PKCE の challenge の再利用の検知まで）をそのまま通る。順序、エラーコード、`error_description` は `/authorize` と同じで、リダイレクトの代わりに `400` の JSON（`error`、`error_description`）で返す。リダイレクトできない誤りは `invalid_request` にして、`a parameter appears more than once`、`redirect_uri is malformed`、`redirect_uri is not registered for this client`、`redirect_uri is required for this client`、`redirect_uri scheme is not allowed` のいずれかを付ける。
- `redirect_uri` は、FAPI のクライアントと、`attest_jwt_client_auth`・`attest_jwt_client_auth_dpop` の Wallet のクライアントでは必須である。ないと `400 invalid_request`（`redirect_uri is required for this client`）で、`request` の検査の後、`dpop_jkt` の照合の前に確かめる。属性のない `private_key_jwt` のクライアントの扱いは [FAPI モード](../clients/fapi2.md#制約の一覧)が書く。
- 本文に `request_uri` があれば `invalid_request`（`request_uri must not be pushed`）である。`request` は署名付きのリクエストオブジェクトとして検証し、通ればそのクレームだけで認可要求を組み立てる（本文のほかのパラメータは使わない。[JAR](jar.md#振る舞いの決定)）。必須にしているクライアントやサーバーでは、`request` のない `/par` は `invalid_request`（`signed request object is required`）である。
- 確認待ち（unverified）の DCR・CIMD のクライアントも受け付ける。`/par` はブラウザを経ない直接の呼び出しなので、エラーは保留の流れに回さず、即時に `400` で返す。保留の扱いは `/authorize` の側だけで効く（[clients §4.8](../clients/README.md#48-自己申告のクライアントの画面と認可エラー)）。
- **保存するもの**は、検証を通った生のパラメータ（`response_type`、`redirect_uri`、`scope`、`state`、`code_challenge` と方式、`authorization_details`、`dpop_jkt`、`response_mode`、すべての `resource`）を順に並べたものである。`request` を使ったときは、検証を通ったクレームから組み立てたものである。`client_id`、`request_uri`、`request` は入れない。
- **`request_uri`** は `urn:ietf:params:oauth:request_uri:` に、32 バイトの乱数の base64url（43 文字）を続けた値である。DB にはその SHA-256 だけを保存し、ログと監査には出さない。保存したパラメータには `authorization_details` や `state` が入るので、`Debug` は値を出さず名前だけを出す。
- **成功**は `201`、本文 `{"request_uri":"urn:ietf:params:oauth:request_uri:…","expires_in":60}`、`Cache-Control: no-store`、`Pragma: no-cache` である。失敗の本文とヘッダーは `/token` と同じ形で、`400`（検証）、`401`（クライアント認証）、`503`、`500` を返す。
- 本文の大きさの上限（既定 16 KiB、超えると `413`）と CORS（公開クライアントの `allowed_origins`、`OPTIONS` の preflight）は `/token` と同じである。
- 成功は監査 `authorization_request.pushed`（主体はクライアント）に残す（`dpop_jkt` の扱いは [PAR の DPoP Proof](#par-の-dpop-proof)）。失敗は、クライアント認証の失敗と PKCE の challenge の再利用を除いて監査に残さない（#219）。メトリクスは `komainu_pushed_authorization_requests_total{result}` で、`success` かエラーコードを数える。
- AS メタデータには `pushed_authorization_request_endpoint` と `require_pushed_authorization_requests` を常に出す（[metadata §4.2](../metadata/README.md#42-メンバーと出どころ)）。

### `/authorize` の `request_uri`

- `client_id` と `request_uri` を付けた `/authorize`（`GET` と `POST`）は、保存したパラメータにクエリの `client_id` を足して、通常の要求として扱う。クエリのほかのパラメータは結果に影響しない。保存から使用までの間にクライアントの設定が変わっていれば、再検証がそれを反映する。
- `request_uri` の形式が違う、知らない、期限切れ、使用済み、`client_id` が保存した値と違う、のどれでも、リダイレクトせずに同じ `400` のエラー画面（`ErrorKind::InvalidRequestUri`、`The request_uri is invalid, expired or already used.`）にする。理由は区別しない。`client_id` か `request_uri` の重複も、リダイレクトしないエラー画面である。
- `request_uri` のない `/authorize` に `request`（JAR）があれば、`request_not_supported` でリダイレクトする（[JAR](jar.md#受け付ける場所)）。`request_uri` つきの `/authorize` では、クエリの `request` は見ない。ただし重複は `invalid_request` でリダイレクトする。
- `response_mode` は、`/par` で検証して保存し、`/authorize` でもう一度検証する（[JARM](jarm.md#response_mode-の検証)）。
- 有効期間の設定 `oauth.pushed_authorization_request_ttl_secs` は既定 60 秒で、1〜600 の範囲にする。範囲外は起動時に失敗する（サーバーの設定の検査と `ApplicationConfig::validate` の両方）。FAPI のクライアントは、設定が 599 秒より長くても 599 秒に切る（`expires_in` と行の期限の両方。FAPI §5.3.2.2-12 が 600 秒未満を求める）。

### 一回限りを認可の完了時に強制する

`request_uri` は、認可ページを開いた時点ではなく、認可が完了した時点で使い切る。

- `/authorize` は PAR の行を読むだけである。使い切るのは、認可コードを発行するとき（自動承認と、同意の承認）とユーザーが拒否するときで、同じトランザクションで行に使用済みの時刻（`used_at`）を付ける。認可ページの読み込み直しやブラウザの先読みで、2 回目の `/authorize` がエラーにならない。2 回読み込めば、別の認可要求（`request_id`）が 2 つできる。
- 完了は 1 つだけが通る。同じ行に対して 2 つのトランザクションが使用済みにしようとすると、行ロックで直列化され、後のほうは `InvalidRequestUri` のエラー画面になり、認可コード、同意、監査を何も書かない。先に完了した要求があれば、同じ `request_uri` から作ったほかの要求は、承認でも拒否でも完了できない（ログイン後の自動承認も同じ）。同意が要る要求は、同意画面を出してよく、決定のときに失敗する。
- 完了でない失敗では使い切らない。検証エラーのリダイレクト（即時のものと保留のもの）、クライアントの無効化、CIMD の文書が取れない場合、ほかのクライアントの `client_id` での使用では、行は変わらず、同じ `request_uri` をもう一度使える。
- PAR の期限（`expires_at`）は読み込み時にだけ見る。期限内に作った認可要求は、その要求自身の期限（`authorization_request_ttl`）の間は完了できる。
- 行は使用済みになっても、`retain_until`（`expires_at` に `authorization_request_ttl` を足した時刻）まで残し、定期削除が `retain_until` を過ぎ、猶予（`cleanup.grace_secs`）の後に消す。派生した認可要求が完了しうる間は行が必ずあるようにするためである。`authorization_request_ttl` を延ばしたときに行がなければ、完了はエラーになる（安全側）。
- 認可要求は元の PAR を `request_uri_hash` で指す。外部キーは張らない（PAR の行は定期削除やクライアントの削除で先に消えうるので、行がなければ使用済みにできず完了がエラーになる）。

### PAR の必須化

- クライアントの `require_pushed_authorization_requests` か、サーバー全体の `oauth.require_pushed_authorization_requests` が真のとき、`request_uri` のない `/authorize` は `invalid_request`（`pushed authorization request is required`）でリダイレクトする。DCR・CIMD のクライアントは今までどおり保留の流れを経る。検査は重複パラメータの検査の直後で、`request_uri` つきの `/authorize` と `/par` では行わない。
- クライアントごとの値は、管理 CLI（`client create --require-pushed-authorization-requests`、`client update --require-pushed-authorization-requests true|false`）、DCR のメタデータ、CIMD の文書で設定する。省略は偽である。真偽値でない値は、DCR では `invalid_client_metadata`、CIMD では文書の拒否になる。`client show` と DCR の応答に出る。
- 管理者が CLI で DCR・CIMD のクライアントの値を真にしても、クライアント自身の RFC 7592 の更新（省略すると偽）や CIMD の文書の再取得で書き戻される。強制するならサーバー全体の設定を使う（#220）。

### PAR の DPoP Proof

RFC 9449 §10.1 は、PAR を持つ AS に、PAR エンドポイントで `DPoP` ヘッダーの Proof と `dpop_jkt` の両方を受け付けることを求める。

- Proof は `/token` と同じ規則と設定（`[dpop]`）で、同じ関数で検証する。`iat` の許容幅と、FAPI のクライアントの `alg` は、クライアント認証の後に認証したクライアントについて確かめ直す（[FAPI モード](../clients/fapi2.md#設計判断の記録)の許容幅の判断）。`htm` は `POST`、`htu` は `{issuer}/par` である（`mtls_base_url` を設定したときは別名の `/par` も受け付ける。[tokens の別名](../tokens/mtls.md#as-メタデータと別名)）。`/par` 向けの Proof は `htu` が違うので `/token` では使えず、`/token` 向けも `/par` では使えない。
- 検証と `jti` の記録は、クライアント認証の前に独自の作業単位で確定する。クライアント認証が失敗しても、その Proof は再利用できない。失敗は 400 `invalid_dpop_proof`、nonce が要るのに足りなければ 400 `use_dpop_nonce` である。`DPoP` ヘッダーが 2 個以上か、ASCII でない値のときは、`jti` を記録せずに `invalid_dpop_proof` にする（HTTP 層で判定する）。
- Proof の鍵のサムプリントを、押し込む要求の `dpop_jkt` にする。本文（`request` を使ったときはそのクレーム）に `dpop_jkt` がなければ Proof の値を入れ、あって Proof の鍵と食い違えば 400 `invalid_dpop_proof` にする。この照合は `/authorize` と同じ検証（`redirect_uri`、scope、PKCE など）より前に行うので、ほかの誤りと重なれば `invalid_dpop_proof` が返る。食い違ったときは PAR の行も監査も残さず、記録済みの `jti` だけが残る。本文の `dpop_jkt` の形が不正なら、Proof の有無にかかわらず `invalid_request`（`dpop_jkt is malformed`）である。
- 保存した `dpop_jkt` が認可コードに入り、`/token` で同じ鍵の Proof と照合される（[tokens §4.11](../tokens/README.md#411-dpoprfc-9449)）。
- `/par` のすべての応答に、nonce の設定があれば `DPoP-Nonce` を付け、常に `Access-Control-Expose-Headers: DPoP-Nonce` を付ける。`OPTIONS /par` のプリフライトは `/token`・`/revoke` と共用で、`DPoP` ヘッダーを許可する。
- Proof の鍵はクライアント認証にも渡る。Wallet Attestation の結合モード（`attest_jwt_client_auth_dpop`）のクライアントは、PoP JWT の代わりに Proof で `/par` でも認証できる（[clients の Wallet Attestation](../clients/wallet-attestation.md#結合モード)）。
- 監査 `authorization_request.pushed` の detail に、押し込んだ要求の `dpop_jkt`（本文か Proof のどちらの由来でも）を入れる。押し込んだパラメータは監査に残さない方針の例外である。`dpop_jkt` は公開鍵のサムプリントで秘密ではなく、`token.issued` も同じ値を残している。

### RFC 9126 より厳しくしている点

- `request_uri` は完了で使い切る（RFC は一回限りを推奨するだけで、時点は決めていない）。
- 登録していない `redirect_uri`（RFC 9126 §2.4 の MAY）は許さない。登録との完全一致を求める。
- `request_uri` の有効期間は最大 600 秒である。

### 保存

テーブル `pushed_authorization_requests` は、`request_uri` のハッシュ（主キー）、クライアント、パラメータ（名前と値の組を順に並べた jsonb）、作成と期限、使用済みの時刻、`retain_until` を持つ。クライアントは必須化の真偽値の列を持つ。外部キーは `ON DELETE CASCADE` にしない（既存の表に合わせる）。そのため、削除済みクライアントの行の定期削除と、`/par` を呼んだだけの CIMD クライアントの削除は、この表の行を先に消す。消した件数は定期削除の件数に数える。

### やらないこと

- `/authorize` の `request`（値渡しの JAR）と、外部 URL の `request_uri`（[JAR のやらないこと](jar.md#やらないこと)）。
- PAR を無効にする設定。`/par` は常に提供する。
- `dpop_bound_access_tokens` のクライアントに、`/par` で Proof や `dpop_jkt` を求めること。DPoP の強制は `/token` で行う。
- `/par` 専用の DPoP の設定。nonce と `iat` の許容幅は `[dpop]` をそのまま使う。
- 同じ `request_uri` から作ったほかの保留中の認可要求を、完了のときに無効にすること。完了時の使用済みの印が失敗することで防ぐ（無効にすると、同時の完了が互いの行ロックを待ってデッドロックしうる）。
- 完了時に PAR の期限を見ること。
- 読み込み時に使い切る形へ戻す設定。切り替えは設けない。

## 設計判断の記録

### 検証を通った生のパラメータを保存して `/authorize` で再検証する

- 決めたこと: `/par` は検証を通った生のパラメータを保存し、`/authorize` は同じ検証をもう一度通す。検証は、入口（`/authorize` の直接の要求、`/par`、保存したパラメータでの `/authorize`）で共有する 1 つの関数に切り出す。
- 理由: `/authorize` の流れ（CSRF、保留のエラー、ログイン、同意）を変えずに済む。保存から使用までの間のクライアントの設定の変更も反映される。
- 却下した案: `/par` で認可要求の集約を作る（CSRF トークンと Cookie、保留の流れを作り直す必要がある）。
- 出どころ: #31、PR #176

### `/par` のユースケースを認可とトークンのサービスの上に置く

- 決めたこと: `PushedAuthorizationService` が `AuthorizationService`（検証）と `TokenService`（クライアント認証）を持ち、`AppState::new` の中で作る。
- 理由: クライアント認証の方式の登録と認可要求の検証の両方を使え、`AppState::new` の引数を変えずに済む。
- 却下した案: `TokenService` にメソッドを足す（認可要求の検証が token のモジュールに入る）。
- 出どころ: #31、PR #176

### 一回限りの強制を認可の完了時に行う

- 決めたこと: `request_uri` を `/authorize` で読んだ時点で消さず、認可の完了（認可コードの発行か拒否）のときに、PAR の行の `used_at` を同じトランザクションで付ける。行は `retain_until` まで残す。
- 理由: FAPI 2.0 Security Profile 5.3.2.2 Note 3 が、一回限りの強制を認可ページの読み込み時ではなく認可の時点で行うよう勧める。適合テスト `fapi2-security-profile-final-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds` もこれを確かめる（→ [conformance §4.5](../conformance/README.md#45-ブラウザ操作で通らない-5-モジュール)）。行ロックで同時の完了を直列化でき、テーブルが増えない。PAR の期限（既定 60 秒）より派生した認可要求の寿命（既定 600 秒）が長いので、`retain_until` で定期削除を遅らせる。後続の完了の失敗は、読み込み時の使用済みと同じ既存のエラー画面で足り、画面を増やさない。
- 却下した案: 読み込み時に `DELETE ... RETURNING` で消す（最初の実装。読み込み直しや先読みでエラーになり、読み込み後の CIMD の文書の取得失敗でも `request_uri` が戻らなかった）。使用済みのハッシュを別のテーブルに持つ（テーブルが増える）。完了時に同じ PAR 由来のほかの保留中の要求を無効にする（デッドロックの恐れ）。完了の失敗をクライアントへ `error` でリダイレクトする（読み込み時の扱いと揃わない）。
- 出どころ: #202、#197、PR #212

### `/par` の Proof を `/token` と同じ規則で検証し、鍵を要求の `dpop_jkt` にする

- 決めたこと: `/par` で `DPoP` ヘッダーを読み、`/token` と同じ関数・同じ設定で検証する。Proof の鍵のサムプリントを押し込んだ要求の `dpop_jkt` にし、本文の `dpop_jkt` と食い違えば `invalid_dpop_proof` にする。
- 理由: RFC 9449 §10.1 が、PAR で `DPoP` ヘッダーと `dpop_jkt` の両方を受け付けることを求める（MUST）。クライアントは `dpop_jkt` を自分で計算しなくてよい。検証を共通にするので、`/token` の振る舞い（エラーコード、ヘッダー、記録の順序）は変わらない。
- 却下した案: `/par` 専用の設定を足す（`[dpop]` で足りる）。
- 出どころ: #178、PR #188
