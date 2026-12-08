# Wallet Attestation（Attestation-Based Client Authentication）

- 最終更新: 2026-12-08
- 関連仕様: [draft-ietf-oauth-attestation-based-client-auth-12](https://datatracker.ietf.org/doc/draft-ietf-oauth-attestation-based-client-auth/12/)、[OpenID4VC HAIP 1.0](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html) §4.4.1、[OpenID4VCI 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html) 付録 E、[draft-ietf-oauth-status-list](https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/)、[RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)（DPoP）
- 関連 crate: `komainu-application`、`komainu-http`、`komainu-jose`、`komainu-adapter-reqwest`、`komainu-status-list`、`komainu-adapter-postgres`、`komainu-server`、`komainu`
- 関連する設計書: [clients](README.md)、[keys §4.20 クライアント認証の拡張の口](../keys/README.md#420-クライアント認証の拡張の口)、[metadata §4.6 拡張が足すメンバー](../metadata/README.md#46-拡張が足すメンバー)、[tokens §4.11 DPoP](../tokens/README.md#411-dpoprfc-9449)、[core PAR](../core/par.md)、[credential-formats Token Status List](../credential-formats/status-list.md)

ウォレット（OpenID4VCI の Wallet）が、Wallet Provider の署名した Client Attestation と、その鍵による PoP でクライアント認証する。公開拡張点 `ExtensionClientAuth` に載る公開型 `WalletAttestationAuth` が実装し、トークン・PAR・失効・Introspection の 4 つのエンドポイントで使える。HAIP 準拠のウォレットが PAR とトークンエンドポイントで認証できる発行側であることが目的である。Key Attestation（OpenID4VCI 付録 D）は別の機能である（→ [credential-issuer の Key Attestation](../credential-issuer/key-attestation.md)）。

## 振る舞いの決定

### 方式とモード

- 登録する方式は `attest_jwt_client_auth`（PoP JWT）と `attest_jwt_client_auth_dpop`（PoP JWT か DPoP の Proof）である。クライアントは `client_id` を attestation の `sub` にした機密クライアントとして、ウォレット製品ごとに事前に登録する。未登録のウォレットは受け付けない。
- 認証のモードは、要求に `OAuth-Client-Attestation-PoP` があれば通常モード、なくて検証済みの DPoP の Proof があれば結合モード（draft-12 §7）とする。どちらもなければ `invalid_client`（reason `missing_pop`）である。登録の方式は許すモードを表し、`attest_jwt_client_auth` のクライアントは通常モードだけ、`attest_jwt_client_auth_dpop` のクライアントは両方を使える。
- 結合モードを使えるのは、`DPoP` ヘッダーを読むトークンエンドポイントと PAR だけである。失効と Introspection は `DPoP` ヘッダーを読まないので、`_dpop` のクライアントもそこでは通常モードで認証する。サーバーが結合モードを切ると、`_dpop` のクライアントも PoP JWT で認証し、メタデータに `dpop_combined` を出さない。
- クライアントの検索は、署名を見ずに attestation の `sub` を読んで行う（`identify`）。読めなければ `invalid_client` である。署名は `verify` で必ず確かめる。フォームの `client_id` があれば `sub` と一致させ、不一致は `invalid_client`（reason `client_id_mismatch`）にする。コアはこの比較をしない。
- 受け付ける署名のアルゴリズムは ES256 と RS256 で、attestation も PoP も 16 KiB 以下である。同じ名前のヘッダーが 2 回以上あれば `invalid_request`（400）にする。

### Client Attestation の検証

- 信頼はクライアントごとのトラストアンカーで決める。attestation の `x5c`（1〜10 個。各要素は base64 標準アルファベットでパディングあり。パディングなしや base64url は拒否する）の証明書チェーンを、そのクライアントのアンカーに対して検証する。アンカーがないクライアントは `untrusted_client`、チェーンの失敗は `attestation_chain`、署名の失敗は `attestation_signature` である。末尾にアンカーそのものを含めてもよく、含めなくても通る（HAIP の形）。
- 署名の鍵は `x5c` の先頭の証明書の鍵で、ヘッダーの `typ` は `oauth-client-attestation+jwt`、`kid` や `jwk` は見ない。
- クレームは、`sub`（クライアントの `client_id` と一致）、`exp`（過ぎていれば拒否）、`iat`（現在より 60 秒を超えて未来なら拒否）、`nbf`（あれば 60 秒の許容幅で確かめる）、`cnf.jwk`（インスタンス鍵。ES256 か RS256 の公開鍵で、秘密のパラメーターがあれば拒否）を必須とする。`sub` の不一致は `attestation_sub`、そのほかは `attestation_claims` である。`iss`、`wallet_name` などは無視する。
- サーバーが `max_attestation_age` を設定していて、`iat` がそれより古ければ、拒否ではなく新しい attestation を求める（400 `use_fresh_attestation`）。設定がなければ `exp` だけが寿命を決める。

### PoP（通常モード）

- インスタンス鍵（`cnf.jwk`）で署名され、ヘッダーの `typ` は `oauth-client-attestation-pop+jwt` である。署名の失敗は `pop_signature` である。
- `aud` は issuer（文字列か、issuer を含む配列）、`jti` は 1〜255 バイト、`iat` は現在から `pop_iat_window`（既定 60 秒、1〜600 秒）以内を必須とし、違えば `pop_claims` である。`iss`、`exp`、`nonce` などの余分なクレームは無視する。
- `jti` は、PoP が `iat` の検査を通らなくなる時刻（`iat` に窓を足した時刻）まで `used_assertions` に記録する。同じ PoP の 2 回目は `invalid_client`（監査の reason `replayed`）になる。`jti` の一意性の単位は `client_id`（製品の全インスタンスで共有）だが、PoP の `jti` は乱数なので衝突は問題にしない。

### 結合モード

- DPoP の Proof はコアが検証し（nonce、`jti` を含む）、その JWK Thumbprint を拡張に渡す。`cnf.jwk` の Thumbprint と一致しなければ `invalid_client`（reason `dpop_key_mismatch`）にする。PoP JWT を使わないので、`jti` の記録は Proof の記録で済み、challenge も使わない（鮮度は DPoP の nonce が担う。draft-12 §7.4）。
- DPoP との関係（Proof の検証、`jti`、nonce、`dpop_jkt`）は [tokens §4.11](../tokens/README.md#411-dpoprfc-9449)、PAR での Proof は [core PAR](../core/par.md#par-の-dpop-proof) が扱う。

### challenge

- challenge は、サーバーが発行する値を PoP の `challenge` クレームに入れさせて、PoP の鮮度を保つ仕組みである（draft-12 §6）。サーバー設定で `challenge_secret` を与えたときだけ有効になり、AS メタデータの `challenge_endpoint` と `POST /challenge` が現れる。設定がなければ PoP の `challenge` は無視し、ルートも作らない（404）。
- `POST /challenge` は本文を読まず、`200` と `{"attestation_challenge":"…"}`、`Cache-Control: no-store` を返す。DPoP の nonce が有効なら `DPoP-Nonce` ヘッダーも付ける。`POST` 以外は 405 である。
- 値は状態を持たない HMAC である。発行時刻と、`HMAC-SHA256(秘密, 文脈の文字列 || 時刻)` の先頭 16 バイトを連結して base64url にする。DPoP の nonce と同じ作り（時刻付きの HMAC）で、文脈の文字列だけが違うので、nonce を challenge として（またはその逆に）使っても通らない。比較は定数時間で、有効な範囲は `[now - 寿命, now + 5 秒]` である。DB には持たず、複数台で効く。寿命の間に同じ値を何度使うかは制限しない（再送は PoP の `jti` で防ぐ）。
- 秘密は 32 バイト以上、寿命は 10〜3600 秒（既定 300 秒）で、範囲外は起動時に失敗する。`Debug` に秘密を出さない。
- 既定は任意で、PoP に `challenge` があれば検証し、無効なら新しい challenge を返して 400 `use_attestation_challenge` にする。`challenge_required` が真なら、`challenge` のない PoP も同じ応答にする。応答には `OAuth-Client-Attestation-Challenge` ヘッダーで新しい値を載せる。
- challenge が必須で結合モードが有効なのに DPoP の nonce が無効だと、結合モードの要求が鮮度の証明なしに通る。この組み合わせは `KomainuBuilder::build` が `AttestationChallengeWithoutDpopNonce` で拒否する。

### Status List の確認

- attestation に `status` があれば、`status.status_list` の `idx` と `uri`（`https://` の URL）が指す Status List Token（JWT）を取得して、その状態を確かめる（OpenID4VCI 付録 E）。`status` があるのに形が不正なら `invalid_client`（reason `attestation_status`）である。`status` がない attestation は確認しない。
- Token の検証は、attestation と同じクライアントのトラストアンカーを使う（`x5c` のチェーン、署名、`typ` が `statuslist+jwt`、`sub` が取得した URI と一致、`iat`、`exp`、`ttl`）。キャッシュはトラストアンカーを含めたキー（`client_id` と URI）で持ち、別のクライアントのアンカーで検証したリストを使い回さない。Token の形式と検証の詳細は別の文書にある（→ [credential-formats Token Status List の確認器](../credential-formats/status-list.md#確認器verifier-側)）。取得するのは JWT 形式の Status List Token だけである（起票予定: C-clients-1）。
- 証明書チェーンの失効（CRL、OCSP）は確かめない。チェーンはトラストアンカーに対する検証だけである（起票予定: C-clients-2）。
- 結果の写し方は次のとおり。状態が VALID なら通り、VALID 以外は `invalid_client`（`attestation_revoked`）、`idx` が範囲外なら `invalid_client`（`attestation_status`）である。取得の失敗と Token の検証の失敗は、区別せず 503 `temporarily_unavailable`（`status_list_unavailable`）にする（fail closed）。
- `status` があるのに確認が無効、または確認の実装がないときも 503（`status_unchecked`）にする。失効の確認をしないまま通さない。
- 確認は application の port（`AttestationStatusCheck`）の後ろに置く。application は `status` クレームの形を読み、結果をクライアント認証の拒否の理由に写すだけで、取得・検証・キャッシュは持たない。実装は `komainu-adapter-reqwest` の `StatusListAttestationCheck` で、`komainu-status-list` の確認器が検証とキャッシュを行い、取得は SSRF を防ぐ `ReqwestStatusListFetcher`（https のみ、グローバルアドレスのみ、リダイレクトなし、既定でタイムアウト 5 秒・本文 1 MiB、上限 16 MiB）が行う。この境界の理由は [library の「application は VC の crate に依存しない」](../library/README.md#application-は-vc-の-crate-に依存しない)にある。
- キャッシュは URI ごとに、`max_cache`（1〜3600 秒、サーバーの既定 300 秒）を上限として、Token の `ttl` と `exp` がそれより短ければ縮める。最大 1024 件で、溢れたら期限の最も早いものを捨てる。同じキーへの同時の取得はまとめない。単純さを優先したためで、最悪でも同時の要求の数だけ取得する。
- 取得の失敗の原因は `tracing::warn!` に出すが、Token の中身は出さない。

### 拒否の応答

| 状況 | 応答 |
|---|---|
| attestation・PoP・`sub`・DPoP の鍵の不正、再送、失効 | 401 `invalid_client`（reason は監査に残る固定の文字列） |
| challenge がない（必須のとき）、または無効 | 400 `use_attestation_challenge` と、新しい値を持つ `OAuth-Client-Attestation-Challenge` ヘッダー、`Cache-Control: no-store` |
| attestation が古い | 400 `use_fresh_attestation` |
| Status List を確かめられない | 503 `temporarily_unavailable` |
| ストアなどの内部の失敗 | 500 `server_error` |

トークン・PAR・失効・Introspection で同じ応答である。CORS の応答は公開クライアントにしか付かず、この方式は機密クライアントだけなので、CORS は変えない。成功の応答に `OAuth-Client-Attestation-Challenge` は付けない。監査の `method` はクライアントが登録した方式（`attest_jwt_client_auth` か `_dpop`）で、attestation と PoP と challenge の中身は `Debug`・ログ・監査に出さない。

### インスタンス鍵と Refresh Token

- `client_id` は製品の全インスタンスで共有なので、Refresh Token をクライアントだけに結び付けると、別のインスタンスが使える。draft-12 はこれを防ぐために、attestation で認証したクライアントの Refresh Token をインスタンス鍵に結び付けることを求める。
- 認証に成功すると、インスタンス鍵（`cnf.jwk` の JWK Thumbprint。結合モードでは `dpop_jkt` と同じ値）をコアに返す。コアは発行する Refresh Token の `instance_jkt` に記録し、refresh では新しい Refresh Token に引き継ぐ。
- refresh では、古い Refresh Token に `instance_jkt` があり、この認証のインスタンス鍵がそれと違う（なしを含む）なら `invalid_grant`（監査の reason `instance_key_mismatch`）にする。`dpop_jkt` の確認は別に行う。組み込みの方式のクライアントの Refresh Token は `instance_jkt` を持たない。
- 送信者制約があるときのリフレッシュトークンの扱いは [core §4.7](../core/README.md#47-クライアントクレデンシャルとリフレッシュトークン) にある。認可コードをインスタンス鍵に結び付けることは行わない（#206）。

### AS メタデータ

- `token_endpoint_auth_methods_supported`、`revocation_endpoint_auth_methods_supported`、`introspection_endpoint_auth_methods_supported` に `attest_jwt_client_auth` を出し、結合モードが有効なら `attest_jwt_client_auth_dpop` も出す。
- `client_attestation_signing_alg_values_supported` と `client_attestation_pop_signing_alg_values_supported` は `["ES256","RS256"]`、`challenge_endpoint` は `{issuer}/challenge`（challenge が有効なときだけ）である。`token_endpoint_auth_signing_alg_values_supported` は PoP JWT のアルゴリズムではないので、この方式では出さない。
- `client_attestation_pop_methods_supported`（`["attestation_pop_jwt","dpop_combined"]`、結合モードを切ると前者だけ）は、`advertise_pop_methods` を真にしたときだけ出す。draft-12 はこのメンバーがあることを「attestation が必須」の合図とみなすので、ほかの方式のクライアントも使う AS では既定で出さない。
- これらは拡張がメタデータに足すメンバーで、仕組みは [metadata §4.6](../metadata/README.md#46-拡張が足すメンバー) にある。

### 組み立てと設定

- facade は `KomainuBuilder::wallet_attestation` で設定を受け、`build` が builder の時計で `WalletAttestationAuth` を作って拡張として登録する。challenge があれば `POST /challenge` のルートを足す。`reqwest` feature があれば、失効の確認の既定の実装（`StatusListAttestationCheck` と `ReqwestStatusListFetcher` の既定値）を作る。`reqwest` がなければ `attestation_status_check` で実装を渡す必要があり、渡さないと `MissingAttestationStatusCheck` で失敗する。自前の実装を渡したときは、`status_checking` の `max_cache` は確認の有効・無効の切り替えにだけ使われる。
- 設定が範囲外、トラストアンカーのクライアントが 1 つもない、登録済みの方式名が衝突する、は `build` が失敗する（`WalletAttestation`、`InvalidExtension`）。
- サーバーの設定は `[wallet_attestation]` で、`clients`（`client_id` からトラストアンカーの PEM のパスへの対応）が空なら機能を使わない。PEM は起動時に読み、読めなければパスと `client_id` を示して起動を拒む。トラストアンカーは設定ファイルで持ち、DB や CLI では管理しない。
- 既定値は、検証の窓（`pop_iat_window_secs`）を 60 秒、`status_check` を真、`status_max_cache_secs` を 300 秒、`challenge_lifetime_secs` を 300 秒にする。失効の確認は fail closed なので既定を有効にする。キャッシュの上限は取得の負荷を抑えるためである。`max_attestation_age_secs` は 0（無効）、`combined_mode` は真、`advertise_pop_methods` は偽（理由は設計判断の記録）、`challenge_required` は偽である。`challenge_secret`（標準 base64 で 32 バイト以上）が空なら challenge を使わず、`challenge_required` が真で空なら起動を拒む。ライブラリの `WalletAttestationConfig` の既定は、失効の確認が無効（`status` つきの attestation は 503）な点だけがサーバーと違う。環境変数は既存の規則（`KOMAINU_WALLET_ATTESTATION__CHALLENGE_SECRET` など）に従う。テスト用の `allow_non_global_for_testing` に当たる設定はサーバーに設けない（失効確認の取得を非グローバルアドレスへ向けるテストは facade で組む）。
- CLI は `client create --auth-method attest_jwt_client_auth[_dpop]` と `client update --auth-method` で使う。この 2 つの方式は機密クライアントだけで、公開クライアントに付けると使い方の誤り（終了コード 2）である。この方式は `[wallet_attestation]` が有効なサーバーでだけ受け付けられ、無効なら管理が拒否する（終了コード 2）。登録しても秘密は使われない。拡張の方式名（追加の方式名を含む）を管理が受け付ける仕組みは [keys §4.20](../keys/README.md#420-クライアント認証の拡張の口) にある。

### client_id を指定した登録

- ウォレットは attestation の `sub` を `client_id` にして登録するので、管理者の登録（`RegisterClient`、CLI の `client create --client-id`）は `client_id` を指定できる。省略すると UUIDv7 を振る。すでにある `client_id` は `AdminError::Conflict`（CLI の終了コード 4）になる。
- `client_id` が URL（https）でもよい。ドメインの不変条件は、URL の `client_id` を持てるのを origin が `MetadataDocument` か `Admin` のときだけにする（`Dynamic` は持てない）。`MetadataDocument` は URL が必須である。
- 管理者が登録した URL の `client_id` では、Client ID Metadata Document を取得も拒否もしない。CIMD の準備（[clients §4.6](README.md#46-client-id-metadata-document)）は、許可リストなどのポリシーの検査より先に、管理者が登録したクライアントがあれば何もせずに返す。
- `ClientId` の規則は変えない。URL 形式はパスが空や `/` でない https に限られるので、`https://wallet.example` のようなパスのない `sub` は登録できない（起票予定: C-clients-3）。

## 設計判断の記録

### `ExtensionClientAuth` を実装する公開型にし、拡張点の口を広げる

- 決めたこと: Wallet Attestation を内蔵の認証方式にせず、公開拡張点 `ExtensionClientAuth` を実装する公開型 `WalletAttestationAuth` にする。足りない口（追加の方式名、メタデータへの寄与、`jti` の記録の依頼、検証済み DPoP の鍵、challenge 系の拒否、インスタンス鍵）は拡張点に持たせ、ほかの拡張も使えるようにする。
- 理由: 拡張点を育てる方針（#151）に沿う。口が公開されるので、別の認証方式の拡張も同じ口を使える。
- 却下した案: 内蔵の `ClientAuthMethod` にする（拡張点を育てない）。拡張点のまま、メモリの再送防止を使う（複数台で効かない）。
- 出どころ: #39、PR #185

### 信頼をクライアントごとの `x5c` とトラストアンカーで決める

- 決めたこと: attestation の発行者の信頼は、`x5c` のチェーンとクライアントごとのトラストアンカー（設定ファイルの PEM）で決める。
- 理由: HAIP が `x5c` を必須にしている。ウォレット製品ごとにアンカーを分けると、他社の Wallet Provider が別の製品のふりをするなりすましを防げる。
- 却下した案: サーバー全体で 1 組のアンカーを持つ（なりすましを防げない）。アンカーを DB の列に持つ（マイグレーションと CLI が増える）。
- 出どころ: #39、PR #185
- 補足: `kid` と `jku`、クライアントのメタデータによる鍵の解決は行わない（#205）。

### 鮮度を `iat` の窓、`jti`、challenge、結合モードで確かめる

- 決めたこと: PoP の `iat` の窓と `jti` の再送防止を基本にし、challenge（任意か必須）と結合モードも扱う。
- 理由: draft-12 の任意の機能をすべて扱えば、運用者が要件に合わせて選べる。
- 却下した案: `iat` と `jti` だけにする。
- 出どころ: #39、PR #185

### challenge は DPoP の nonce と同じ HMAC の値にする

- 決めたこと: challenge を、時刻付きの HMAC の値にし、DB に持たない。DPoP の nonce と実装を共有し、文脈の文字列で用途を分ける。
- 理由: 状態を持たず、複数台で効く。既存の実装を共用でき、nonce の値の形式を変えない。
- 却下した案: DB に保存する。
- 出どころ: #39、PR #185

### 失効は Status List Token を取得して確かめる

- 決めたこと: attestation の `status` を、Status List Token を取得して確かめる。確かめられなければ通さない（fail closed）。
- 理由: OpenID4VCI 付録 E の `status` に対応する。確認しないまま通すと、失効したウォレットが認証できる。
- 却下した案: 確かめない。確認のフックだけ提供する。復号を自前で書く（`komainu-status-list` の実装を使う）。
- 出どころ: #39、PR #185
- 補足: 確認の実装を port の後ろに置く判断（#213）は [library の「application は VC の crate に依存しない」](../library/README.md#application-は-vc-の-crate-に依存しない)にある。

### 検証の間はトランザクションを握らず、`jti` を先に確定する

- 決めたこと: 検証の間はトランザクションを握らず、`jti` は別のトランザクションで先に確定する。規則と理由は [keys §5](../keys/README.md#verify-の間はトランザクションを握らない) が本体である。
- 理由: Status List の取得（最大 5 秒）を待つ間コネクションを握らないため。`private_key_jwt` と同じ考え方である（[clients §5](README.md#クライアント認証の-jti-を先に確定する)）。
- 出どころ: #39、PR #185

### `client_attestation_pop_methods_supported` を既定で出さない

- 決めたこと: `advertise_pop_methods` を真にしたときだけ出す。
- 理由: draft-12 はこのメンバーがあることを「attestation が必須」の合図とみなす。ほかの方式のクライアントも使う AS が出すと、誤って読まれる。
- 出どころ: #39、PR #185

### Refresh Token をインスタンス鍵に結び付ける

- 決めたこと: attestation で認証して得た Refresh Token を、インスタンス鍵に結び付ける。
- 理由: `client_id` が製品の全インスタンスで共有なので、結び付けないと別のインスタンスが使える。draft-12 の MUST である。
- 出どころ: #39、PR #185

### 管理者の `client_id` の指定を許す

- 決めたこと: `RegisterClient` に任意の `client_id` を持たせ、URL の `client_id` も管理者の登録で使えるようにする。`Default` や builder は足さない。
- 理由: ウォレットは attestation の `sub` を `client_id` にして登録する。`Default` や builder は、`name` などに既定値がなく、変更の範囲を広げるので足さない。
- 出どころ: #39、PR #185
