# conformance: FAPI 2.0 の環境（Security Profile と Message Signing）

- 最終更新: 2026-12-21
- 関連仕様: [FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html)、[FAPI 2.0 Message Signing](https://openid.net/specs/fapi-message-signing-2_0-final.html)、[RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)（DPoP）、[RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)（Introspection）、[RFC 9701](https://www.rfc-editor.org/rfc/rfc9701)（署名付きの Introspection 応答）、OpenID Foundation conformance suite `release-v5.3.5`（`fapi2-security-profile-final-test-plan`、`fapi2-message-signing-final-test-plan`）、[RFC 8705](https://www.rfc-editor.org/rfc/rfc8705)（mTLS）、[RFC 9440](https://www.rfc-editor.org/rfc/rfc9440)（`Client-Cert`）
- 関連 crate: `komainu-server`（テストの対象）、`komainu-resource-server`（example `fapi_resource_server`）
- 関連する設計書: [conformance の設計](README.md)、[FAPI モード](../clients/fapi2.md)、[resource-server の設計](../resource-server/README.md)、[core の JAR](../core/jar.md)、[core の JARM](../core/jarm.md)、[resource-server §4.6 Introspection での検証](../resource-server/README.md#46-introspection-での検証introspectionverifier)、[mTLS クライアント認証](../clients/mtls.md)、[証明書に結び付いたアクセストークン](../tokens/mtls.md)、チェックリスト [FAPI 2.0 Security Profile](../../security/fapi2-security-profile.md)、[FAPI 2.0 Message Signing](../../security/fapi2-message-signing.md)

komainu-server を、スイートの FAPI 2.0 Security Profile と Message Signing の認可サーバー向けの 5 つのプランに向けて走らせる（Security Profile を認証方式と送信者制約の 4 つの組み合わせで、Message Signing を 1 つ）。スイートが FAPI クライアント役になり、komainu-server が認可サーバー、`komainu-resource-server` の example `fapi_resource_server` がリソースサーバーになる。環境は `conformance/fapi2/`、ワークフローは `.github/workflows/conformance-fapi2.yml`、英語の手順書は [docs/conformance/fapi2.md](../../conformance/fapi2.md) にある。手順と結果はそちらが正で、ここには決めた理由を書く。枠（compose、`run.sh`、想定ファイル、ブラウザ操作）は [vci の環境](README.md#41-環境と実行)と同じで、共通の部品は `conformance/common/` にある。

## 振る舞いの決定

- **バリアント**: どのプランも `openid=plain_oauth`、`fapi_profile=plain_fapi`。`client_auth_type` と `sender_constrain` は、`security-profile` が `private_key_jwt` と `dpop`、`security-profile-mtls` が `mtls` と `mtls`、`security-profile-private-key-jwt-mtls` が `private_key_jwt` と `mtls`、`security-profile-mtls-dpop` が `mtls` と `dpop`、`message-signing` が `private_key_jwt` と `dpop`。Security Profile の 4 つは `fapi_request_method` と `fapi_response_mode` をプランが固定する（署名なしの要求、平文の応答）ので指定しない。指定すると、スイートが「プランが既に決めている」と断る。Message Signing のプラン（`message-signing`）は `fapi_request_method=signed_non_repudiation` と `fapi_response_mode=jarm` を指定し、JAR と JARM を両方有効にした 1 つのプランにする。1 回で両方の検査が走り、クライアントの設定も 1 種類で済む。`authorization_request_type` と `grant_management` は指定せず、スイートの既定（`simple`、`disabled`）にする。ディスカバリは RFC 8414 のメタデータを使う（`openid=plain_oauth` なので OpenID Provider のメタデータは使わない）。スイートが `/.well-known/openid-configuration` を求めて落ちたら環境の問題として設定を見直し、スイートが必須とするメンバーが komainu のメタデータにないために落ちたら、本体の不足として Issue にする。署名付きの Introspection 応答（RFC 9701）は、このプランに該当するモジュールがなく、スイートは確かめない。このプランでは RS が署名付きの応答を求めて検証する（下の「リソースサーバー」）。
- **mTLS の 3 つの組み合わせ**: komainu が FAPI クライアントに許す認証方式と送信者制約の組み合わせ（`mtls` と `mtls`、`private_key_jwt` と `mtls`、`mtls` と `dpop`）をすべて走らせる。`security-profile-mtls` は `tls_client_auth`（CA が発行した証明書）、`security-profile-mtls-dpop` は `self_signed_tls_client_auth`（登録した自己署名の証明書）に割り当てる。理由と見送った案は[設計判断の記録](#mtls-のバリアントも走らせる)にある。
- **証明書を求めるホスト**: Caddy に 2 つのホストを置く。`komainu.test` は証明書を求めず、`mtls.komainu.test` は求める（`client_auth { mode request }`。求めるが検証しない。検証は komainu がする）。komainu は `[proxy] mtls_base_url` で `mtls_endpoint_aliases` を出し、スイートは証明書が要る要求にその URL を使う。`/authorize` のホストで証明書を求めない、手引きで勧める構成を確かめられ、別名ではない token エンドポイントのモジュール（`...ensure-holder-of-key-required-at-non-alias-token-endpoint`）も走る。`komainu.test` で証明書を求めると別名がなく、このモジュールがスキップされる。`sender_constrain=mtls` のリソースの URL は `https://mtls.komainu.test/resource` にし、アクセストークンの audience は `https://komainu.test/resource` のままにする。外から来た `Client-Cert` と `Client-Cert-Chain` の扱いは[設計判断の記録](#caddy-の証明書の渡し方を手引きの書き方と同じにする)にある。偽の `Client-Cert` を付けた要求が両方のホストで `401 invalid_client` になることを、一度手で確かめた。`komainu.toml` は全プランで 1 つにし、プランの間で komainu を起動し直さない。信頼するプロキシは、プライベートアドレスの 3 つの範囲にする（[設計判断の記録](#信頼するプロキシをプライベートアドレスの-3-つの範囲にする)）。
- **リソースサーバー**: `komainu-resource-server` の example `fapi_resource_server`（`IntrospectionVerifier`）を Caddy の `/resource*` に置く。TLS の葉を vci と同じにできる。送信者制約（DPoP か証明書か）と Introspection の応答の形式（JSON か RFC 9701 の JWT か）は、環境変数で切り替える（→ [example](#example-fapi_resource_server)）。`message-signing` だけ JWT にする（FAPI 2.0 Message Signing §5.5.2 が要るプランで実際に走らせ、ほかの 4 プランでは JSON 形式を走らせ続けるため。全プランを JWT にすると JSON が走らなくなる）。プランの直前に形式が今と違えば、`run.sh` が `resource` だけを作り直す（`up -d --no-deps resource`）。作り直すと前のログが消えるので、先に `.work/results/resource-<形式>.log`（例：`resource-json.log`）へ残す。スイートは Introspection の応答の形式を検査しないが、JWT の検証に失敗すれば JSON へ戻らずリソースが 500 になるので、プランは通らない。JWT で動いたことは、`compose.log` の `resource` の起動の行が `introspection jwt` であることで確かめる。scope は確かめない。スイートが scope 不足の否定系を試さないため。
- **Introspection を選んだ理由**: 毎回 komainu に問い合わせるので、認可コードの再利用による取り消しが次の要求に反映され、`attempt-reuse-authorization-code-after-one-second` を実際に試せる。JWT の手元検証だと取り消しが `exp` まで見えず、そのモジュールが `WARNING` になる。
- **Introspection の宛先**: `resource` サービスを komainu と同じネットワーク名前空間に置き、Introspection と JWKS をループバックの `http://127.0.0.1:8080` から取る。理由と見送った案は[設計判断の記録](#introspection-と-jwks-の宛先をループバックにする)にある。
- **クライアント**: `security_profile = "fapi2"` のクライアントが、プランごとに 2 つ（スイートの `client` と `client2`）。`security-profile` は `komainu-fapi2-1`・`-2`（`private_key_jwt`、DPoP 束縛）、`security-profile-mtls` は `komainu-fapi2-mtls-1`・`-2`（`tls_client_auth`、SAN `client<N>.komainu.test`、証明書に結び付いたトークン）、`security-profile-private-key-jwt-mtls` は `komainu-fapi2-pkjwt-mtls-1`・`-2`（`private_key_jwt`、証明書に結び付いたトークン）、`security-profile-mtls-dpop` は `komainu-fapi2-mtls-dpop-1`・`-2`（`self_signed_tls_client_auth`、DPoP 束縛）、Message Signing は `komainu-fapi2-ms-1`・`-2` で、最後のものには `--require-signed-request-object --response-mode jwt` を付ける。`fapi2` の既定の束縛は認証方式で決まる（mTLS の 2 方式なら証明書、`private_key_jwt` なら DPoP）。既定と違う束縛を使う `security-profile-private-key-jwt-mtls` と `security-profile-mtls-dpop` のクライアントだけ、束縛を明示する。`require_signed_request_object` と `response_modes = ["jwt"]` のクライアントは、Security Profile のプランの署名なしの要求と平文の応答を受けられないので、クライアントを分けた。プランの前に `client update` で切り替える案は、順序に依存するので見送った。PAR の必須と ES256 はプロファイルが付ける。同意を拒否するモジュールのため `--skip-consent` は付けない。どのプランを選んでも 10 個のクライアントをすべて作り、鍵とスイートの `alias` は共用する（プランは続けて走り、同時には走らない）。サーバー全体の `require_signed_request_object` は有効にしない（Security Profile のプランが通らなくなる）。テスト用 PKI には、クライアント証明書の CA（`client-ca`）、それが発行する葉（`tls1`・`tls2`）、自己署名の証明書（`self1`・`self2`）を足した（EC P-256）。
- **想定ファイル**: [4.4](README.md#44-想定する失敗とスキップ)と同じ基準。ただし fapi2 のプランは 5 つで、vci の「4 プランすべてで起きるもの」という条件は当てはまらない。スキップはプランごとのファイル（`expected-skips.<プラン>.json`）に分け、失敗と警告の `expected-failures.json`（空）は共用する。スイートは、どのモジュールにも使われなかった項目があると失敗で終わる。RS256 の Request Object のモジュールは Message Signing のプランにしかなく、1 つのファイルを共用する案は見送った。スキップの項目は全部で 3 つある。1 つ目は `...ensure-holder-of-key-required-at-non-alias-token-endpoint` で、DPoP と `private_key_jwt` の組み合わせでは token エンドポイントに証明書を提示しないため、スイートが飛ばす（`security-profile` と `message-signing`）。mTLS の 3 つのプランでは走って `PASSED` になる。2 つ目は `...ensure-signed-client-assertion-with-RS256-fails` で、クライアントの鍵が PS256 のときだけ走る。komainu の FAPI クライアントは ES256 だけなので、`client_auth_type=private_key_jwt` のプラン（`security-profile`、`security-profile-private-key-jwt-mtls`、`message-signing`）で飛ばされる。`client_auth_type=mtls` のプランには、このモジュールが入らない。3 つ目は `...ensure-signed-request-object-with-RS256-fails` で、Message Signing のプランにだけあり、2 つ目と同じ理由で飛ばされる。この RS256 の Request Object の拒否は、`fapi2_clients_take_es256_only_and_no_key_is_fetched` と `row_3_alg_none_and_fapi2_rs256` で確かめている。失敗と警告はない。komainu の不足が原因の失敗は、想定ファイルに入れずに Issue にする。Issue が片付くまで `run.sh` は 1 で終わり、ワークフローは赤い。スイートや環境が原因の失敗は環境で直し、直せなければ理由を `comment` に書いて想定ファイルに入れる。
- **スイートの設定**: 1 つのひな形 `plans/fapi2.json` を埋める。プランごとに変えるのは `client_id` の接頭辞、説明、リソースの URL、クライアント証明書（`mtls` と `mtls2`）で、鍵は全プランで共通である。ブラウザ操作と 5 モジュールの `override` は全プランで同じで、モジュール名も同じ（`fapi2-security-profile-final-...`）なので、ひな形をもう 1 つ作る案（200 行あまりが重複する）は見送った。
- **ブラウザ操作**: vci の `plans/haip.json` と同じ 3 タスクと、同じ 5 モジュールの `override`。`REVIEW` になるのは、全プランで `par-attempt-reuse-request_uri`、`par-attempt-to-use-expired-request_uri`、`par-attempt-to-use-request_uri-for-different-client` の 3 つで、komainu のエラーページを取り込むためである。`run-test-plan.py` は `REVIEW` を想定外と数えない。
- **実行の選び方**: `run.sh` の引数（5 つのプランの名前と `all`）と、CI の matrix。`conformance/vci/` と同じ形で、1 つのプランの失敗がほかのプランを止めない。引数なしの扱いは vci と違い、vci は使い方を出して 2 で終わるが、ここでは `all` と同じ（5 つとも走らせる。約 14 分）。1 回の実行で必ず全部を続ける案は、1 つだけを走らせられず、1 つのプランの失敗や時間がほかのプランに影響するので見送った。
- **ワークフロー**: 手動と週 1 回（月曜 04:00 UTC。vci の 03:00 とずらす）。5 つのプランをプランごとに別のジョブ（matrix、`fail-fast: false`）で、アーティファクトは `conformance-fapi2-<プラン>`。必須チェックに入れず、権限は `contents: read` だけ。手動だけにする案は、回帰を定期的に拾えないので見送った。手動の入力（プランの選択）は足さない（どのプランも数分で終わる）。

### example fapi_resource_server

適合テストのリソースサーバーで、FAPI 2.0 の RS の使い方の見本も兼ねる。保護リソースは `GET /resource` だけで、ほかのパスは `404` を返す。認可の判断（scope）はしない。起動や設定の手順は example の rustdoc が正である。

- **検証**: `IntrospectionVerifier` を `client_secret_basic` で使い、要求ごとに komainu に問い合わせる。`warm_up` は呼ばない。`Url` の宛先には取得するものがなく、署名付きの応答の鍵は最初の要求で取る。DPoP の `iat` の許容幅は既定の 60 秒のままで、RS の DPoP nonce は使わない。
- **DPoP と証明書**: 環境変数 `RS_TRUSTED_PROXIES` がなければ DPoP 必須（`DpopMode::Required`）である。あれば `DpopMode::Allowed` と `MtlsMode::Required` で、DPoP に結び付いたトークンか、証明書に結び付いたトークンだけを受け、どちらにも結び付いていないトークンは受けない。証明書は信頼するプロキシが `Client-Cert` に入れたものを使う。リストの空の要素（`a,,b`、末尾のカンマ、空白だけの値）と `/0` の範囲は、黙って受けずに設定の誤りにする。接続元のアドレスを知るため、常に接続情報つきで動かす。`Client-Cert` は公開された証明書から誰でも作れるので、リストに入れるのは、外から来た `Client-Cert` と `Client-Cert-Chain` を必ず消すか上書きし、TLS のハンドシェイクで鍵の所持を確かめるプロキシだけにする。
- **署名付きの Introspection 応答**: 発行者（`RS_INTROSPECTION_JWT_ISSUER`）と JWKS の URL（`RS_JWKS_URL`）が両方あれば RFC 9701 の JWT を求める。両方なければ JSON で、片方だけなら足りない変数の名前を示して設定の誤りにする。空の文字列は「ない」と同じに扱う。許すのは `ES256` だけ（FAPI 2.0 が `RS256` を許さないため）。JSON が返ったときの JSON への戻りはなく、検証に失敗した応答と同じく `500` になる。
- **宛先と URI**: `RS_INTROSPECTION_URL` と `RS_LISTEN` の既定はループバックである。`komainu-resource-server` が受けるのは `https` か、ループバックの `http` だけなので、既定のままで komainu と同じマシンで動く。`RS_RESOURCE` はトークンの audience と、Introspection クライアントの `--introspection-resource` に一致させる Resource URI である。DPoP の `htu` は `RS_ORIGIN` とリクエストのパスを足したものと比べる。`RS_ORIGIN` はクライアントから見える origin（既定は `RS_RESOURCE` の origin）で、プロキシがパスを書き換えてはいけない。
- **HTTP メッセージ署名**: 環境変数 `RS_SIGNATURE_CLIENTS`（`<client_id>=<JWK Set のファイル>` をカンマで区切る）と `RS_SIGNATURE_KEY`（応答の署名鍵の PKCS#8 PEM）が両方あるときだけ、`HttpSignatureLayer` を `BearerLayer` の内側に置き（`RequestPolicy::fapi2`、`ResponseSigner::fapi2`、`InMemorySignatureNonceCache`）、`GET /jwks.json` で応答の鍵を公開する。片方だけなら足りない変数の名前を示して設定の誤りにする。両方なければ今までどおりである。`run.sh` は設定しないので、適合テストの結果は変わらない。example の手引きでの使い方は [FAPI 2.0 の手引き](../../fapi2.md)にある。
- **応答**: トークンの `client_id`、`sub`（なければ `null`）、空白区切りの scope を JSON で返す。`x-fapi-interaction-id` は、要求にあればその値、なければ新しい UUID v4 にする。スイートがこの値を UUID として検査するためである。`Date` は hyper が付ける。
- **失敗のしかた**: 必須の環境変数がない、値が不正、検証器や設定の構築に失敗したときは、標準エラーに `error: <理由>` を出して終了コード 2 で終わる。起動後の失敗（ポートの使用中など）は終了コード 1。要求の検証の失敗は `BearerLayer` の応答で、トークンなし、Bearer への格下げ、Proof なしや不正、inactive、取り消し済み、audience 違いは `401`、komainu に届かないなどの検証器の失敗は `500` になる。起動時の行に、待ち受けのアドレス、Resource URI、Introspection の形式（`json` か `jwt`）と HTTP 署名の `on` か `off` を出し、秘密は出さない。起動に失敗すると compose の起動の失敗になり、`run.sh` は 2 で終わる。

### やらないこと

- **JAR だけ、JARM だけのプランと、両方と個別の 3 プラン**: 重なるモジュールが多い。
- **Message Signing のプランの mTLS のバリアント**: 理由は設計判断の記録の「Message Signing のプランに mTLS のバリアントを足さない」にある。
- **`openid_connect`**: komainu は OpenID Connect に対応していない。OpenID Connect の対応は #34、#42 で扱う。
- **`authorization_request_type=rar`**: komainu は RAR に対応しているが、スイートのバリアントを走らせるかは決めていない（#319）。
- **`grant_management=enabled`**: komainu は OAuth 2.0 Grant Management に対応していない。対応するかとあわせて決める（#320）。
- **`fapi_client_credentials_grant`**: `client_credentials` グラントのバリアントは走らせていない。走らせるかは、スイートにこのバリアントがあるかを確かめたうえで決める（#321）。
- **中間 CA と `Client-Cert-Chain`**: Caddy が渡すのは葉だけで、葉は信頼アンカーが直接発行する。連鎖を使う構成を適合テストで確かめるかは決めていない（#322）。
- **FAPI 2.0 の認定の申請**: この環境は手元と CI で走らせるだけで、公開スイートでの認定は範囲外である。申請するかは決めていない（#318）。HAIP の発行者プランの認定は #242 で扱う。
- **PS256 と EdDSA の署名のモジュール**: komainu の FAPI クライアントは `ES256` だけで、PS256 のときだけ走るモジュールは飛ばされる。対応するかは別に決める（#302）。
- **適合テストでの HTTP メッセージ署名**: FAPI 2.0 Message Signing の Final には HTTP 署名の章がない。example は環境変数があれば `HttpSignatureLayer` を使うが、適合テストの環境は変数を設定せず、スイートで確かめない。確かめるかは決めていない（#315）。
- **必須チェックへの追加とブランチ保護の変更**: 理由は [README §5](README.md#必須チェックに入れずプランごとに別のジョブにする) にある。
- **komainu 本体の修正**: 適合テストの環境は本体を変えない。不足が見つかれば Issue にする。example は環境の一部なので、example の不備は直す。

## 設計判断の記録

### mTLS のバリアントも走らせる

- 決めたこと: Security Profile のプランを、mTLS を使う 3 つの組み合わせ（`mtls` と `mtls`、`private_key_jwt` と `mtls`、`mtls` と `dpop`）でも走らせる。komainu が FAPI クライアントに許す認証方式と送信者制約の組み合わせは、すべて確かめる。
- 理由: 1 つ約 2 分半で、CI では並行して走るので、絞る理由がなかった。スイートは `tls_client_auth` と `self_signed_tls_client_auth` を区別しないので、プランを増やさずに両方を確かめるため、2 つのプランに 1 つずつ割り当てた。
- 却下した案: mTLS のバリアントを走らせない。最初の適合テストが採った案で、komainu が mTLS に未対応だったためだが、mTLS に対応して覆した。`mtls` と `mtls` だけ、または `sender_constrain=mtls` の 2 つだけに絞る。両方を `tls_client_auth` にする（自己署名を確かめられない）。方式ごとにプランを増やす（2 プラン増える）。
- 出どころ: #40、PR #278、PR #286

### Message Signing のプランに mTLS のバリアントを足さない

- 決めたこと: `message-signing` は `private_key_jwt` と DPoP の 1 つだけにする。
- 理由: JAR と JARM の検査は、送信者制約とクライアント認証の方式によらず、Security Profile の mTLS の 3 つと重なる。
- 却下した案: mTLS のバリアントを足す。最初のプラン（PR #284）に足さなかった理由は、証明書に結び付いたトークンが未対応であること（`sender_constrain=mtls`）と、環境のプロキシとテスト用 PKI がクライアント証明書を扱わないこと（`client_auth_type=mtls`）だった。どちらも解消したが、上の重なりで足さない。
- 出どころ: #41、PR #284、PR #286

### 信頼するプロキシをプライベートアドレスの 3 つの範囲にする

- 決めたこと: komainu の `[proxy] trusted` と example の `RS_TRUSTED_PROXIES` に、`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16` を入れる。
- 理由: compose のネットワークのサブネットは実行ごとに変わる。閉じたテスト用のネットワークなので、広くてよい。
- 却下した案: 固定のサブネット（手元のネットワークと衝突しうる）。起動した後に調べて埋める。
- 出どころ: #40、PR #286

### example を環境変数で「DPoP か証明書」に切り替える

- 決めたこと: example は `RS_TRUSTED_PROXIES` の有無で、DPoP だけか、DPoP か証明書かを切り替える。環境変数がなければ DPoP 必須にする。1 つのプロセスが、送信者制約の違う 5 つのプランすべてに応じる。Introspection の応答の形式（JSON か JWT）が変わるときだけ、`run.sh` が `resource` を作り直す（上の「リソースサーバー」）。
- 理由: 送信者制約の切り替えでは、プランごとに起動し直さずに済む。
- 却下した案: 送信者制約のプランごとに example を起動し直す。別の example を足す。
- 出どころ: #40、#41、#152、PR #286、PR #287

### HTTP メッセージ署名は `fapi_resource_server` に足し、環境変数で有効にする

- 決めたこと: HTTP メッセージ署名（RFC 9421）を、新しい example ではなく `fapi_resource_server` に足し、`RS_SIGNATURE_CLIENTS` と `RS_SIGNATURE_KEY` が両方あるときだけ有効にする。適合テストの環境（`run.sh`）は変数を設定しないので、適合テストの振る舞いは変わらない。
- 理由: 手引き [docs/fapi2.md](../../fapi2.md) の 12 章で、`curl` を使って通して試せる。
- 却下した案: Rust の抜粋だけを載せる（試せない）。専用の example を作る（似た example が 2 つになる）。
- 出どころ: #290、PR #330

### Introspection と JWKS の宛先をループバックにする

- 決めたこと: `resource` サービスを komainu と同じネットワーク名前空間（`network_mode: "service:komainu"`）に置き、Introspection は `http://127.0.0.1:8080/introspect`、署名付きの応答の鍵は `http://127.0.0.1:8080/jwks` から取る。`KeySource::Discover` は使わない。
- 理由: `komainu-resource-server` は `https` かループバックの `http` しか受けない。ループバックなら、example の HTTP クライアントにテスト用の CA を渡さずに済み、本体も変えずに済む。issuer（`https://komainu.test`）はテスト用の CA の証明書を使い、RS のコンテナーからは信頼できないので、メタデータの取得による発見も使えない。
- 却下した案: `http://komainu:8080/introspect`（ループバックではないので `BuildError::InvalidUrl`）。`https://komainu.test/introspect` とテスト用の CA を実行用イメージの信頼ストアに入れる（reqwest の rustls のルートストアの扱いを確かめる手間が増える）。
- 出どころ: #40、#152、PR #278、PR #287

### リソースサーバーを `komainu.test` の `/resource*` に置く

- 決めたこと: Caddy が、`https://komainu.test` と `https://mtls.komainu.test` のどちらでも `/resource*` を example に回し、ほかを komainu に回す。
- 理由: TLS の葉、名前、スイートの trust store を vci と同じものにできる。
- 却下した案: 別のホスト名（`rs.komainu.test`）。TLS の葉と名前が増える。
- 出どころ: #40、PR #278

### Caddy の証明書の渡し方を手引きの書き方と同じにする

- 決めたこと: `mtls.komainu.test` は、`Client-Cert` を接続の証明書で上書きし（証明書がなければ `::`）、`Client-Cert-Chain` を消す。`komainu.test` は両方を消す。Caddy は証明書を求めるだけで検証せず（`client_auth { mode request }`）、検証は komainu が行う。
- 理由: [手引き](../../getting-started.md#operations-notes)に載せた書き方をそのまま確かめるため、証明書の有無で分岐しない。証明書がないときの `::` は、komainu と example が証明書なしとして扱う（komainu は警告をログに残す）。
- 却下した案: 証明書の有無で分岐を足す。
- 出どころ: #40、PR #286
