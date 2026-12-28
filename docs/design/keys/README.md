# 署名鍵と JOSE の設計

- 最終更新: 2026-12-20
- 関連仕様: [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515)（JWS）、[RFC 7517](https://www.rfc-editor.org/rfc/rfc7517)（JWK）、[RFC 7516](https://www.rfc-editor.org/rfc/rfc7516)（JWE）、[RFC 7518](https://www.rfc-editor.org/rfc/rfc7518)（JWA）、[RFC 7519](https://www.rfc-editor.org/rfc/rfc7519)（JWT）、[RFC 7520](https://www.rfc-editor.org/rfc/rfc7520)（JOSE の例）、[RFC 7638](https://www.rfc-editor.org/rfc/rfc7638)（JWK Thumbprint）、[RFC 7800](https://www.rfc-editor.org/rfc/rfc7800)（`cnf` クレーム）、[RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)（DPoP の Proof）、[RFC 9278](https://www.rfc-editor.org/rfc/rfc9278)（JWK Thumbprint URI）、[RFC 8725](https://www.rfc-editor.org/rfc/rfc8725)（JWT BCP）、[RFC 9068](https://www.rfc-editor.org/rfc/rfc9068)（JWT アクセストークン）、[RFC 8414](https://www.rfc-editor.org/rfc/rfc8414)（`jwks_uri`）、[RFC 8705](https://www.rfc-editor.org/rfc/rfc8705) §2（mTLS のクライアント認証）、[RFC 5280](https://www.rfc-editor.org/rfc/rfc5280)（X.509）、[RFC 4514](https://www.rfc-editor.org/rfc/rfc4514)（DN の文字列）
- 関連 crate: `komainu-jose`、`komainu-domain`、`komainu-application`、`komainu-adapter-std`、`komainu-adapter-postgres`、`komainu-http`、`komainu-server`、`komainu`
- 関連する設計書: [ロードマップと領域の一覧](../README.md)、[credential-issuer](../credential-issuer/README.md)、[core](../core/README.md)、[clients](../clients/README.md)、[tokens](../tokens/README.md)、[metadata](../metadata/README.md)、[resource-server](../resource-server/README.md)

## 1. 概要

認可サーバー（AS）自身の署名鍵の管理と、その下にある JOSE の実装（`komainu-jose`）を扱う。

- 署名鍵。生成、暗号化しての保存、自動ローテーション、手動操作（CLI）、`GET /jwks` での公開を行う。application に「現役鍵で JWS / JWT に署名する口」があり、JWT アクセストークン、JWT 形式の Introspection 応答、`signed_metadata` が同じ口を使う。
- 拡張ポイント。トークンエンドポイントのグラント種別とクライアント認証方式は、クレート内部の登録式の仕組み（trait とレジストリ）に載る。ライブラリ利用者は、狭い公開 trait（`ExtensionGrant`、`ExtensionClientAuth`）で足せる（#151）。メタデータの `grant_types_supported` などの一覧はレジストリから自動で組み立て、設定で無効にした方式は一覧からもエンドポイントからも消える。
- JOSE。`komainu-jose` は小さな JOSE の実装で、署名は RS256 と ES256 だけである。JWS Compact、公開鍵の JWK、JWT の主張に加えて、JWE Compact の暗号化と復号（§4.21）を扱う。RustCrypto を土台にし、I/O と時計の読み取りを持たず、他の komainu の crate に依存しない。

## 2. 責務と範囲

### やっていること

- AS 署名鍵のドメインモデル、ローテーションの計画（純粋関数）、PostgreSQL とインメモリでの永続化
- 秘密鍵の暗号化（AES-256-GCM。鍵暗号化鍵は設定から渡す）
- 自動ローテーション（定期タスク）と手動操作（CLI: 一覧、即時ローテーション、失効、鍵暗号化鍵の生成）
- `GET /jwks` とメタデータの `jwks_uri`
- application 内の署名 API（`sign_jws`、`sign_jwt`）
- グラント種別とクライアント認証方式の内部レジストリと、supported 一覧の自動生成、設定による個別の無効化
- 公開拡張点 `ExtensionClientAuth` の口（追加の方式名、メタデータへの寄与、再送防止の記録、インスタンス鍵、検証済み DPoP の鍵、challenge 系の拒否。§4.20）
- `komainu-jose`: 鍵の生成（ES256、RSA 2048 / 3072 / 4096）、PKCS#8（PEM / DER）の秘密鍵、SPKI と公開 JWK の読み書き、JWK Set、RFC 7638 のサムプリントと JWK Thumbprint URI（RFC 9278）、`cnf` クレーム（RFC 7800）、DPoP の Proof の検証（RFC 9449。§4.19）、JWS Compact の署名と検証、JWT の符号化と復号
- `komainu-jose::jwe`: JWE Compact の暗号化と復号（`ECDH-ES`、`ECDH-ES+A128KW`、`ECDH-ES+A256KW`、`RSA-OAEP-256` と `A128GCM`、`A256GCM`）、受信者の公開鍵と自分の復号鍵の型、`zip=DEF` の圧縮と上限つきの伸長（§4.21）
- `komainu-jose::x509`: 証明書のサブジェクトと SAN の取り出しと照合、TLS クライアントのプロファイル、JWK Set の `x5c` の読み取り（mTLS のクライアント認証のため。§4.22）

### やらないこと

- 鍵暗号化鍵の交換（既存の暗号文の再暗号化）。交換したいときは鍵をすべて失効させて作り直す（§4.9、§6 の #91）
- 外部の KMS / HSM の実装（`KeySealer` port を差し替えれば対応できる形にはしてある）（#150）
- JWE の `A128CBC-HS256` などの CBC-HMAC 系の `enc`、`zip` の `DEF` 以外、JWE JSON Serialization と複数の受信者、`ECDH-ES` の P-256 以外の曲線、`RSA1_5`・`RSA-OAEP`・`dir`・`A*GCMKW`・`PBES2`。JWE の鍵の保管、取得、キャッシュ（利用箇所が持つ）（§4.21、§5、#145）
- EdDSA / RS384 / RS512 / PS* / ES384 / ES512 / HS*、`alg: none`、JWS JSON Serialization、RFC 7797、ネストした JWT
- 秘密鍵の JWK の読み書き、`jku` / `x5u` / `x5c` ヘッダーの信頼（無視する）。`jwk` ヘッダーは DPoP の Proof の鍵としてだけ読む（§4.19）
- 外部の JWT と JWKS を受け入れるときの `komainu-jose` の扱いの見直し（#98）
- クライアントの公開鍵の登録と assertion の検証は [clients](../clients/README.md)、JWT アクセストークンと Introspection 応答への署名の使い方は [tokens](../tokens/README.md)、`signed_metadata` は [metadata](../metadata/README.md) が扱う

## 3. 構成

| 層 | 型 | 役割 |
|----|----|------|
| domain | `SigningKey`、`SigningPolicy`、`KeyStatus` | 鍵の状態と、ローテーションの方針。jose に依存せず、公開 JWK は文字列、秘密鍵は暗号文のバイト列で持つ |
| application | `SigningKeyService` | `rotate_due`、`rotate_now`、`revoke`、`list`、`jwks_json`、`sign_jws`、`sign_jwt`。復号した署名器のキャッシュを持つ |
| application | `KeySealer` | 秘密鍵の封印と開封の port |
| application | `GrantHandler` と `GrantRegistry`、`ClientAuthMethod` と `AuthMethodRegistry` | 内部の拡張ポイント。すべて `pub(crate)`。公開は `ExtensionGrant` と `ExtensionClientAuth`（#151、アダプター経由で同じレジストリに載る） |
| adapter-std | `AesGcmKeySealer` | AES-256-GCM の `KeySealer` |
| adapter-postgres | `signing_keys` テーブル | 鍵の永続化と、サーバー間の排他 |
| http | `GET /jwks` | 公開鍵の JWKS |
| server | `[signing]` セクション、`komainu key ...`、定期ローテーション | 設定と運用 |
| komainu | `KomainuBuilder::key_sealer`、`Komainu::signing_keys()` | ライブラリ利用者向けの口 |
| jose | `komainu-jose` | JWS、JWK、JWT |

JOSE の公開面は `jws`、`jwt`、`jwe`、`dpop`、`x509` のモジュールと、クレート直下の `Algorithm`、`Confirmation`、`JoseError`、`JwkSet`、`RsaKeySize`、`SigningKey`、`VerifyingKey`、`Kid`、`Secret`、サムプリントの型、`CertificateChain` である。JWE の型（`KeyManagementAlgorithm`、`ContentEncryptionAlgorithm`、`CompressionAlgorithm`、`EncryptionKey`、`EncryptionKeySet`、`DecryptionKey`）もクレート直下から再公開する。

## 4. 振る舞いの決定

### 4.1 署名を有効にする条件

署名は、鍵暗号化鍵（`signing.encryption_key` が空でない）と `algorithms` の両方があるときだけ有効になる。鍵暗号化鍵を平文の保存に切り替える設定はない。署名が無効のときは `GET /jwks` が 404 を返し、メタデータに `jwks_uri` が載らず、`komainu key` の鍵のサブコマンドは DB に接続する前に `Exit::usage("signing is disabled: set signing.encryption_key")`（終了コード 2）で終わる。`key generate-encryption-key` だけは設定も DB も読まずに動く。

署名が有効なときは、起動時に `listen` より前に `rotate_due` を一度実行し（エラーなら `Exit::runtime`）、その後は `rotation_interval_secs` ごとに実行する。各アルゴリズムの現役鍵がないときは、このとき作られる。失敗は `tracing::error` で記録し、次の周期で再試行する。ライブラリでは、ビルドが非同期でないので `rotate_due` を組み込み側が起動時と定期的に呼ぶ。

### 4.2 鍵の状態と寿命

`SigningPolicy` の既定は、有効期間（`active_days`）90 日、事前公開（`prepublish_days`）7 日（1 時間以上、有効期間より短い）、退役後の重なり（`retire_overlap_days`）7 日（0 以上）である。`retire_overlap_days` はアクセストークンの有効期間以上でなければならない。短いと `ApplicationConfigError::RetireOverlapTooShort`（`signing retire overlap must be at least the access token lifetime`）になる。

| 状態 | 条件 | JWKS | 署名 |
|------|------|------|------|
| Pending | `now < activates_at` | 載る | 使わない |
| Active | `activates_at <= now < retires_at` | 載る | 使う |
| Retired | `retires_at <= now < deletes_at` | 載る | 使わない |
| Expired | `deletes_at <= now` | 載らない（削除の対象） | 使わない |

署名には、現役のうち `activates_at` が最新の鍵を使う（同点なら `kid` が大きい方）。

#### ローテーションの計画

`plan_rotation` は純粋関数で、次を決める。

- Expired の鍵を削除する。設定にないアルゴリズムの鍵も同じ扱いで、新しくは作らず、寿命で消える。
- 設定した各アルゴリズムについて、現役も保留中もないなら、今すぐ現役の鍵を作る。現役がなく保留中があるなら、新しく作らず最も早い保留中の鍵を有効にする（署名できない状態を早く解消するため）。
- 現役があり、後続の保留中がなく、`now >= retires_at - prepublish` なら、`activates_at = 現役の retires_at` の次の鍵を作る。
- それ以外は何もしない。

例: t0 に鍵 A（`retires_at = t0 + 90d`、`deletes_at = t0 + 97d`）ができる。t0 + 83d 以降のローテーションで鍵 B ができ、すぐ JWKS に載る。A は t0 + 90d で署名に使われなくなり、t0 + 97d 以降のローテーションで削除される。

### 4.3 鍵の生成と保存

- アルゴリズムは ES256（P-256）と RS256（RSA 2048）である。`kid` は RFC 7638 の JWK Thumbprint（SHA-256、base64url で 43 文字）で、番号の管理は要らない。
- 鍵の生成は `komainu-jose` の OS の乱数を使う（注入した `SecureRandom` ではない）。
- 秘密鍵は `signing_keys` テーブル（インメモリ実装は testkit）に、AES-256-GCM で封印して保存する。形式は `0x01 || nonce(12) || 暗号文 || タグ(16)`、nonce は `SecureRandom` から取り、AAD は `komainu:signing-key:` に `kid` を続けたものである。AAD により、行の入れ替えや改ざんを検出する。
- `SealedPrivateKey` の `Debug` は長さだけを出す。

### 4.4 複数のサーバーでの排他

`rotate_due`、`rotate_now`、`revoke` は、トランザクションの先頭で `pg_advisory_xact_lock(hashtextextended('komainu:signing_keys', 0))` を取る。ロックはトランザクションの終わりで解ける。アルゴリズムごとの作成がサーバー全体で一度だけになる。テーブルロックにしないのは、他の処理を止めないためである。

### 4.5 署名器のキャッシュ

`SigningKeyService` は、復号した署名器を `std::sync::Mutex` の中に `CACHE_TTL`（60 秒）だけ持つ。対象は Pending と Active の鍵だけである。キャッシュがある間は DB に触れない。JWKS は、期限切れになった鍵を最大 60 秒残しうる。自分の `rotate_due`・`rotate_now`・`revoke` の後はキャッシュを捨てる。署名のエラーは次のとおり。

| `SigningKeyError` | 文言 |
|-------------------|------|
| `AlgorithmNotEnabled` | `signing algorithm is not enabled: {alg}` |
| `NoActiveKey` | `no active signing key for {alg}` |
| `NotFound` | `signing key not found` |
| `Crypto` | `key operation failed: {0}` |
| `Store` | `store error: {0}` |

### 4.6 `GET /jwks`

- 常にルーティングされる。署名が無効なら 404（本文なし）。
- 成功は 200、`Content-Type: application/json;charset=UTF-8`、`Cache-Control: public, max-age=300`、`Access-Control-Allow-Origin: *`。本文は `{"keys":[...]}` で、各 JWK に `kid`、`use: sig`、`alg` がある。鍵がなくても `{"keys":[]}` で 200 を返す。
- ストアか暗号のエラーは 500 の `{"error":"server_error"}`（`no-store`）で、`tracing::error!` で `failed to build the JWKS` と記録する。
- パスは `/jwks` である。RFC 8414 の `jwks_uri` は任意の URL でよく、`/.well-known/jwks.json` は IANA に登録されていない。メタデータの `jwks_uri` は `{public_base_url}/jwks` で、署名鍵が有効なときだけ載る（[metadata §4.2](../metadata/README.md#42-メンバーと出どころ)）。

### 4.7 CLI

| コマンド | 動作 |
|----------|------|
| `komainu key list [--format text\|json]` | 鍵の一覧。text は `{kid}  {alg}  {status}  activates=…  retires=…  deletes=…`、json は `kid`、`algorithm`、`status`（`pending` / `active` / `retired` / `expired`）、`created_at`、`activates_at`、`retires_at`、`deletes_at` |
| `komainu key rotate --alg <ES256\|RS256>` | 新しい鍵を即座に現役にし、既存の Pending と Active を退役させる（`deletes_at = now + overlap`）。事前公開しないので、古い JWKS のキャッシュを持つ検証側が失敗しうる。漏えい時の対応として許し、`docs/getting-started.md` に書く。サーバーは 60 秒のキャッシュの期限内に拾う |
| `komainu key revoke <KID>` | 行を削除する。そのアルゴリズムの最後の現役鍵なら、保留中があればそれを有効にし、なければ今すぐ新しい鍵を作る |
| `komainu key generate-encryption-key` | 32 バイトの標準 base64（44 文字）を表示する |

終了コードは、`AlgorithmNotEnabled` が 2、`NotFound` が 3、`NoActiveKey`・`Crypto`・`Store` が 1 である。失効は行の削除なので、漏えいした鍵が JWKS に残らない。猶予をおきたいときは `rotate` で退役させる。

### 4.8 監査

`signing_key.created`、`signing_key.activated`、`signing_key.retired`、`signing_key.deleted`、`signing_key.revoked` を記録する。`rotate_due` の操作者は `system`、CLI は `admin` で、詳細に `kid` と `alg` を含め、秘密は含めない。定期ローテーションは `komainu_signing_keys_rotated_total{kind=created|activated|deleted}` のメトリクスを出し、作成・有効化・削除をログに `info` で残す。

### 4.9 サーバーの設定と鍵暗号化鍵

`[signing]` の項目は次のとおりである。

| キー | 既定 | 制約 |
|------|------|------|
| `encryption_key` | `""`（署名を無効にする） | 32 バイトの標準 base64。`Secret` で `Debug` に出ず、エラーにも値を含めない。環境変数は `KOMAINU_SIGNING__ENCRYPTION_KEY` |
| `algorithms` | `["ES256"]` | `ES256`、`RS256` |
| `active_days` | 90 | 1 以上 |
| `prepublish_days` | 7 | 1 以上、`active_days` より小さい |
| `retire_overlap_days` | 7 | 0 以上、アクセストークンの有効期間以上 |
| `rotation_interval_secs` | 3600 | 60 以上、`prepublish_days` の秒数より小さい |

検証のエラー文言は `signing.algorithms: unknown algorithm: {value}`、`signing.prepublish_days must be less than signing.active_days`、`signing.rotation_interval_secs must be 60 or greater and less than signing.prepublish_days in seconds`、`signing.encryption_key must be 32 bytes in standard base64 (see \`komainu key generate-encryption-key\`)` である。

鍵暗号化鍵は交換できない。失ったとき、あるいは交換したいときの手順は次のとおりである。

1. すべてのサーバーを止め、新しい鍵暗号化鍵を設定する。
2. `komainu key list` で鍵を確かめる。
3. 保留中、退役、期限切れの鍵を先に、現役の鍵を最後に `key revoke` する。現役の鍵を失効すると、新しい鍵暗号化鍵で封印した代わりの鍵が作られる。
4. 復号できない保留中や現役の鍵が残る間は、署名と `/jwks` が失敗する。
5. 古い鍵で発行したトークンは検証できなくなる。

### 4.10 ライブラリの組み込み

`KomainuBuilder::key_sealer(...)` で `KeySealer` を渡す。`build()` は `application_config.validate()` を呼び、失敗は `BuildError::InvalidConfig`（`invalid application configuration: {0}`）になる。署名が有効、または `credential_keys` を呼んだのに封印の実装がないと `BuildError::MissingKeySealer`（`a key sealer is required when signing or credential keys are enabled; call KomainuBuilder::key_sealer`）になる。`KeySealer`、`SigningKeyService` などは再エクスポートされ、`AesGcmKeySealer` は `std` の機能で使える。

### 4.11 グラント種別とクライアント認証方式のレジストリ

- `GrantHandler` の組み込みは `authorization_code`、`client_credentials`、`refresh_token`、`urn:ietf:params:oauth:grant-type:jwt-bearer`、`urn:ietf:params:oauth:grant-type:pre-authorized_code` の順、`ClientAuthMethod` は `client_secret_basic`、`client_secret_post`、`private_key_jwt`、`tls_client_auth`、`self_signed_tls_client_auth`、`none` の順で、その後ろに登録した拡張が続く。
- `is_available` は設定から使えるかを決める。`jwt-bearer` と `private_key_jwt` は `config.issuer` が要り、`self_signed_tls_client_auth` は `proxy.client_cert`（`ApplicationConfig` の `client_certificates`）が、`tls_client_auth` はさらに `oauth.tls_client_auth_trust_anchors` が要り、`none` は `allow_public_clients` が要り、`pre-authorized_code` は `CredentialDatasets`（`credential_datasets_present`）が要る。`private_key_jwt` の署名アルゴリズムは RS256 と ES256 である。
- `ServerCapabilities` は両レジストリから `grant_types`、トークンと失効の認証方式、`*_auth_signing_algs` を作る。
- ドメインの `GrantType` と `TokenEndpointAuthMethod` の enum は、クライアントの保存と管理が使うので残す。

#### 拡張は公開 trait で登録する

- `GrantHandler` と `ClientAuthMethod` は `pub(crate)` のままにする。ライブラリ利用者には、判断だけを返す狭い公開 trait の `ExtensionGrant` と `ExtensionClientAuth` を開く（#151）。トークンの発行と保存、DPoP、リフレッシュトークン、監査は今までどおりサーバーが行う。
- 登録は `KomainuBuilder::grant_handler` と `client_auth_method` で行う。登録したものは内部のアダプターが `GrantHandler` と `ClientAuthMethod` を実装して、組み込みと同じレジストリに並ぶ。メタデータの一覧、DCR と管理の受け付けは、組み込みか登録済みの拡張名かを見る。
- 名前が組み込みと衝突する、絶対 URI でない、重複する、資格情報の名前が衝突するときは、`build()` が `BuildError::InvalidExtension` で失敗する。
- 契約は次の「拡張の契約」にある。

#### 拡張の契約

- `ExtensionGrant` の `handle` は、認証済みのクライアントのトークン要求を判断し、`GrantDecision`（subject、scope、resources、`authorization_details`、リフレッシュトークンを出すか）か `GrantRejection` を返す。クライアントがそのグラントを許していること、DPoP の検証、`grant_type` の重複がないことは、AS が先に確かめる。入力と結果の型は `#[non_exhaustive]` で、後から足しても利用者を壊さない。
- AS は `GrantDecision` を検査してからトークンを出す。scope がクライアントの許す範囲を超えれば `invalid_scope`、`resources` がクライアントの `access_token_audiences` の外なら `invalid_target`、`authorization_details` が通常のトークン要求の検査に通らなければ `invalid_authorization_details` である。拡張のグラントは `openid_credential` の要素を発行できない（同意のない経路として拒む）。subject が実在するかは確かめない。
- `ExtensionClientAuth` は、方式の名前、使う HTTP ヘッダーとフォームのパラメーターの名前（内蔵の `authorization`、`client_secret`、`client_assertion`、`client_assertion_type` は含められない）、AS メタデータに足す署名アルゴリズム、`identify`、`verify` を持つ。内蔵の資格情報と拡張の資格情報が同時に出ていれば `invalid_request` である。
- AS は登録順に `identify` を呼び、最初に `Some`（主張する `client_id`）を返した方式を使う。どれも `None` なら `invalid_client` である。クライアントが無い、無効、または `token_endpoint_auth_method` がその方式でなければ `invalid_client` で、そうでなければ `verify` を呼ぶ。`verify` は `invalid_client`（短い理由が監査に残る）か 500 を返す。トークン、失効、Introspection、PAR のすべてで同じ方式が使える。
- 拡張で認証するクライアントは confidential で、クライアントシークレットを持たず、`jwks` と `jwks_uri` を持てる。動的登録と管理 API は登録済みの拡張の名前を受け付け、未登録の名前は今までどおり拒む。
- 拡張の名前は、登録をやめることでだけ無効にできる。設定の `disabled_grant_types` と `disabled_auth_methods` に書くと、検証が `UnknownGrantType` と `UnknownAuthMethod` で失敗する。組み込みと拡張の間で、クライアントのグラントや認証方式を切り替えることは禁じる。
- VC 固有の使い方は、Pre-Authorized Code が内蔵のグラント（[credential-issuer 認可サーバー側](../credential-issuer/authorization-server.md#拡張点の公開)）、Wallet Attestation が `ExtensionClientAuth` の公開型（[clients Wallet Attestation](../clients/wallet-attestation.md)）である。

#### 無効にした方式の振る舞い

- 設定は `[oauth]` の `disabled_grant_types`（`client_credentials`、`refresh_token`、`urn:ietf:params:oauth:grant-type:jwt-bearer`、`urn:ietf:params:oauth:grant-type:pre-authorized_code`）と `disabled_auth_methods`（`client_secret_basic`、`client_secret_post`、`private_key_jwt`、`tls_client_auth`、`self_signed_tls_client_auth`、`none`）で、既定は空である。
- 使えない、または無効なグラントは、クライアント認証より前に `unsupported_grant_type` を返す（RFC 6749 §5.2。AS が扱わないグラントの扱い）。クライアントの `grant_types` にないグラントは `unauthorized_client` を返す。`refresh_token` を無効にすると、リフレッシュトークンを発行しない。
- 無効な認証方式は `invalid_client` を返し、監査に `method=<方式>`、`reason=method_disabled` を残す。Basic を試みたときは 401 と `WWW-Authenticate` をつける。`/revoke` も同じである。
- 管理 CLI は、無効な方式のクライアントを新しく作れない。`AdminError::AuthMethodDisabled(method)`（`client authentication method is disabled: {}`）と `AdminError::GrantTypeDisabled(grant)`（`grant type is disabled: {}`）を既存の検査より先に返し、CLI は `Exit::usage` にする。既存のクライアントの登録内容には触れない。
- `authorization_code` は無効にできない（`/authorize` と `response_types` が結びつくため）。起動時の検証が `authorization_code cannot be disabled` で失敗する。認証方式は少なくとも一つ残す必要があり、検証が `at least one client authentication method must stay enabled` で失敗する。これらは `ApplicationConfig::validate() -> ApplicationConfigError { AuthorizationCodeDisabled, NoAuthMethod, RetireOverlapTooShort }` が返し、ビルダーとサーバー設定の両方が呼ぶ。

### 4.12 komainu-jose の対象

- 署名の対象は RS256 と ES256 である（JWE は §4.21）。`Algorithm` は `#[non_exhaustive]`。`alg` は鍵に結びつく（RSA は RS256、P-256 は ES256）。
- 主な依存は RustCrypto（`rsa`、`p256`、`aes`、`aes-gcm`、`sha2`、`base64`、`pkcs8`、`zeroize`、`rand` など）、`serde`、`serde_json`、`ddd-toolkit` の secret と derive、DEFLATE の `miniz_oxide`、X.509 の `x509-cert` である。dev では `jsonwebtoken` と `proptest` を使う。
- I/O を持たず、時計も読まない（`now` は復号の引数）。他の komainu の crate に依存しない。
- X.509 の証明書チェーン（`CertificateChain`、JWS の `x5c`）、CSR の作成、信頼アンカーまでのチェーンの検証（`x509`）の設計は [credential-formats の SD-JWT VC](../credential-formats/sd-jwt-vc.md#x5c-と証明書チェーン) と [発行者の鍵と証明書](../credential-formats/issuer-keys.md)にある。

### 4.13 識別子と型

- `Kid` は 1〜256 バイトの `0x21..=0x7E`（`InvalidValue { field: "kid" }`）で、比較は完全一致である。
- `typ` は 1〜64 文字の表示可能 ASCII である。比較は RFC 7515 §4.1.9 に従い、先頭の `application/` を外して大文字小文字を区別しない。
- 秘密鍵は `Secret` で渡す。`SigningKey` の `Debug` は鍵の中身を出さない。

### 4.14 JWS の検証

検証は次の順で進み、各段階で失敗すれば止まる。

1. 長さの上限（`DEFAULT_MAX_TOKEN_LEN` は 8192。`Malformed("token too long")`）
2. 3 つの部分に分かれ、ヘッダーと署名が空でない
3. base64url が厳密（パディングなし、正規形。`Malformed("base64url")`）
4. ヘッダーの JSON が厳密（重複キーを拒む）
5. `alg`（`none` や未知は `UnsupportedAlgorithm`）
6. `crit` があれば `UnsupportedHeader("crit")`
7. `kid`、`typ`、`cty` の型。`typ` の検査（`InvalidTyp`）
8. 鍵の選択。`kid` があれば最初の一致で、なければ `KeyNotFound`、`alg` が違えば `AlgorithmMismatch`。`kid` がなければ、同じ `alg` の鍵を順に試し、なければ `KeyNotFound`
9. 署名（`InvalidSignature`）

`jws::peek_header(token, max_token_len)` は、検証の前にヘッダーを読む口として公開されている（署名は確かめない）。

### 4.15 JWT の復号と符号化

- 復号は JWS の検証のあと、`cty` があれば `UnsupportedHeader("cty")`、主張を厳密に読み、型を確かめる（`InvalidClaim`）。`exp`、`nbf`、`iat` は整数だけで、小数は拒む。
- 検査の順は `iss`、`aud`、`exp`、`nbf`、`iat` である。`exp` は `now >= exp + leeway` で `Expired`、`nbf` は `now < nbf - leeway` で `NotYetValid`、`iat` は `iat > now + leeway` で `InvalidClaim("iat")` である。時刻は UNIX 秒の `i64` で、飽和演算である。
- `Validation::new(issuer, audience)` の `leeway` の既定は 60 秒、上限は 3600 秒（それ以上は切り詰め、サブ秒は捨てる）である。`accept_audience(..)` で受け付ける `aud` を足せる。`require_typ`、`max_token_len` も設定できる。`iss` は一つだけである。
- 符号化では、カスタムの主張はオブジェクトでなければならず、登録済みの名前を含めると `DuplicateClaim` になる。出力の順は `iss`、`sub`、`aud`、`exp`、`nbf`、`iat`、`jti`、カスタム（辞書順）で、時刻は整数秒である。`Claims<T = NoCustomClaims>` で型を指定する。
- ES256 の署名は 64 バイトの `r||s` で、high-S も受け付ける。署名は RFC 6979 の決定的な方式である。RS256 は PKCS1v15 である。

### 4.16 鍵の読み込みと JWK

- PKCS#8 と SPKI の PEM は、ラベルが `PRIVATE KEY` と `PUBLIC KEY` のものだけ受け付ける（ほかは `InvalidKey("expected pkcs8")`、`InvalidKey("expected spki")`）。OID は `rsaEncryption` か `id-ecPublicKey` と `prime256v1` で、ほかは `InvalidKey("unsupported key type")` である。
- RSA のモジュラスは 2048〜4096 ビット（`InvalidKey("rsa modulus size")`）、公開指数 `e` は 3 以上の奇数で 2^33 − 1 以下（`InvalidKey("rsa e")`）。
- JWK の読み込みは、秘密のパラメーターがあれば `InvalidKey("private key parameters")`、`use` が `sig` 以外なら `InvalidKey("use")`、`alg` が鍵と合わなければ `InvalidKey("alg")`、`kid` が不正なら `InvalidKey("kid")`、EC の点が不正なら `InvalidKey("ec point")` である。ほかのメンバーは無視する。
- JWK の出力は、メンバーの順が固定である。RSA は `kty`、`kid`、`use: sig`、`alg`、`n`、`e`、EC は `kty`、`kid`、`use`、`alg`、`crv: P-256`、`x`、`y` である。
- サムプリントは RFC 7638 の SHA-256 を base64url（43 文字）にしたものである（RFC 7638 §3.1 のテストベクターで確かめる）。
- `JwkThumbprint` と `CertificateThumbprint` は、43 文字の base64url（SHA-256 の 32 バイト。最後の文字の余りのビットは 0）だけを受ける値型である。`VerifyingKey::jwk_thumbprint` が `JwkThumbprint` を返す。`JwkThumbprintUri`（RFC 9278）は `urn:ietf:params:oauth:jwk-thumbprint:sha-256:<thumbprint>` を作り、`parse` で読む。ハッシュは `sha-256` だけで、他の名前は大文字小文字を含めて `InvalidValue { field: "jwk_thumbprint_uri" }` で拒む。
- `JwkSet::from_json` は、`kty` が RSA と EC 以外のもの、P-256 以外の EC、`use` が `sig` 以外のもの、未知の `alg` を読み飛ばす。`kty` がなければ `InvalidKey("kty")`、既知の `alg` が鍵と合わなければ `InvalidKey("alg")`、`kid` の重複は `InvalidKey("duplicate kid")` である。`kid` のない鍵は繰り返せる。API は `JwkSet::new`、`keys()`、`find(&Kid)`、`to_json` である。
- JSON は厳密に読み、重複キーをすべての深さで拒む。`serde_json::Value` は重複キーを黙って落とすので使わない。理由は `<kind>: utf-8`、`syntax`、`not an object`、`duplicate key`（`kind` は `header`、`claims`、`jwk`、`jwks`）と `jwks: keys` である。
- JWK を `serde_json::Value` から読む API はなく、`from_jwk` と `from_json` が文字列を受ける。クライアントメタデータの `jwks` は、保存した文字列から `JwkSet::from_json` で読む。

#### `cnf` クレーム（Confirmation）

- `Confirmation`（RFC 7800）は `#[non_exhaustive]` の enum で、`Jwk(VerifyingKey)`、`Jkt(JwkThumbprint)`（RFC 9449 §6.1）、`X5tS256(CertificateThumbprint)`（RFC 8705 §3.1）を持つ。`from_json` か serde で読み書きする。
- 鍵メンバー（`jwk`、`jkt`、`x5t#S256`、`jwe`、`jku`）はちょうど 1 つでなければならない。0 個や 2 個以上、`jwe` と `jku`（読めない）、値の形の誤り（秘密鍵を含む `jwk` を含む）は誤りである。`from_json` は `InvalidClaim("cnf")`、serde で直接読むと serde のエラー、`jwt::decode` のカスタムクレームの中では `InvalidClaim("custom claims")` になる。鍵メンバーの横の `kid` など未知のメンバーは無視する。
- `jwk_thumbprint` は `Jwk` と `Jkt` で値を返し、`matches_key` はその値が鍵のサムプリントと等しいかを返す（`X5tS256` は常に false）。署名の検証と Proof の確認は行わない（Proof は §4.19）。mTLS の照合は解決済みで、`komainu-resource-server`（feature `mtls`）が `Client-Cert` の DER の SHA-256 と `x5t#S256` の文字列を比べる（[resource-server §4.14](../resource-server/README.md#414-証明書に結び付いたアクセストークンmtls)）。

### 4.17 エラー

`JoseError` は `#[non_exhaustive]` で、トークン・鍵・主張の値を持たず、静的な文字列だけを持つ。

| 種類 | 文言 |
|------|------|
| `InvalidValue { field, reason }` | `invalid {field}: {reason}` |
| `Malformed` | `malformed input: {0}` |
| `UnsupportedAlgorithm` | `unsupported algorithm` |
| `UnsupportedHeader` | `unsupported header parameter: {0}` |
| `KeyNotFound` | `no matching key` |
| `AlgorithmMismatch` | `algorithm does not match the key` |
| `InvalidSignature` | `invalid signature` |
| `DecryptionFailed` | `decryption failed` |
| `InvalidTyp` | `invalid typ` |
| `InvalidKey` | `invalid key: {0}` |
| `KeyGeneration` | `key generation failed` |
| `Encoding` | `encoding failed: {0}` |
| `MissingClaim`、`InvalidClaim`、`DuplicateClaim` | `missing claim: {0}`、`invalid claim: {0}`、`duplicate claim: {0}` |
| `InvalidIssuer`、`InvalidAudience` | `invalid issuer`、`invalid audience` |
| `Expired`、`NotYetValid` | `token expired`、`token not yet valid` |

### 4.18 検証と運用上の注意

- RFC のテストベクター、`jsonwebtoken` との相互運用、プロパティテストと fuzz で確かめる。CI は `cargo-deny` で勧告を確かめる。
- RSA 4096 の鍵生成は数秒かかりうる。起動時とローテーションのときだけ行う。

### 4.19 DPoP の Proof の検証

`komainu-jose::dpop` が、`DPoP` ヘッダーの Proof（RFC 9449 §4.3）の構文、署名、クレームを検証する。AS のトークンエンドポイントと `/par`（→ [tokens §4.11](../tokens/README.md#411-dpoprfc-9449)）、RS の `BearerLayer`（→ [resource-server §4.12](../resource-server/README.md#412-dpop)）が共用する。`jti` の再送防止と nonce は呼び出し側が行う。

- 対応する `alg` は ES256 と RS256 だけで、AS メタデータの `dpop_signing_alg_values_supported` にこの順で出す。`none` と HMAC は `UnsupportedAlgorithm` である。
- 次の順に確かめ、最初の失敗を返す。(1) 8192 バイトまでの JWS Compact で、ヘッダーが JSON で、`crit` がない。違えば `Malformed`。(2) `typ` が `dpop+jwt`（大文字小文字を区別しない。`application/` の接頭辞は認めない）。違えば `InvalidType`。(3) `alg` が上の 2 つ。(4) `jwk` ヘッダーが公開鍵として読め（秘密のパラメーター、JWK の `use` が `sig` 以外、`alg` と合わない鍵は §4.16 と同じ規則で拒む）、鍵の種類が `alg` と合う。違えば `InvalidKey`。(5) その鍵で署名が通る。(6) `jti`（空でない文字列）、`htm`、`htu`、`iat` がある。なければ `MissingClaim`、型が違えば `Malformed`。(7) `htm` がメソッドと一致する（大文字小文字を区別する）。(8) `htu` を正規化した値が期待する URI と一致する。(9) `iat` が許容幅の内である。(10) アクセストークンを渡したときだけ、`ath` が SHA-256 の base64url と一致する（定数時間）。
- `htu` の正規化は、scheme と host を小文字にし、既定のポートとクエリ、フラグメントを除く。URL として読めなければ一致しない。
- `nonce` は取り出すだけで、検証は呼び出し側が行う。

### 4.20 クライアント認証の拡張の口

`ExtensionClientAuth`（§4.11）は、Wallet Attestation（[clients の Wallet Attestation](../clients/wallet-attestation.md)）を載せるために、判断以外の次の口を持つ。固有の処理は持たず、コア（application と http）が扱う。

- **追加の方式名と広告**: 1 つの実装が `method()` のほかに追加の方式名を検証できる。追加の方式名も `method()` と同じ規則（組み込みの名前、ほかの拡張の名前、同じ拡張の中での重複を拒む）で検査し、クライアントの登録（DCR と管理）で受け付ける名前に含める。AS メタデータの認証方式の一覧に出す名前は、広告する名前（既定は `method()` と追加の方式名）だけで、広告をやめた名前も認証はできる。広告する名前は、`method()` か追加の方式名のどれかでなければならない。
- **メタデータへの寄与**: 拡張は AS メタデータに足すメンバーを返せる。仕組みは [metadata §4.6](../metadata/README.md#46-拡張が足すメンバー) にある。
- **検証結果**: `verify` は、受け入れたことに加えて、再送防止のために記録してほしい `jti`（1〜255 バイト）と期限、インスタンス鍵の JWK Thumbprint を `ClientAuthVerified` で返せる。記録はコアが `used_assertions` に種別 `extension_client_authentication`（発行者は `client_id`）で行い、`jti` が空か長すぎれば `invalid_jti`、すでにあれば `replayed` で `invalid_client` にする。インスタンス鍵は、そのとき発行する Refresh Token に結び付き、refresh で同じ鍵での認証を求める（[clients の Wallet Attestation](../clients/wallet-attestation.md#インスタンス鍵と-refresh-token)）。
- **検証済み DPoP の鍵**: トークンエンドポイントと PAR では、コアが検証した DPoP の Proof の JWK Thumbprint を `verify` に渡す。Proof がないとき、失効と Introspection では渡さない。組み込みの方式は使わない。
- **拒否の種類**: `invalid_client` とサーバーのエラーのほか、新しい challenge を求める（400 `use_attestation_challenge`、`OAuth-Client-Attestation-Challenge` ヘッダー、`Cache-Control: no-store`）、新しい credential を求める（400 `use_fresh_attestation`）、今は確かめられない（503 `temporarily_unavailable`）を返せる。トークン・PAR・失効・Introspection で同じ応答になる。challenge の値は `Debug` に出さない。
- **トランザクション**: `verify` は HTTP の取得を含みうるので、DB のトランザクションを握ったまま待たない。クライアントを短いトランザクションで読んで閉じ、`verify` を待ち、`jti` を別のトランザクションで記録して確定してから、要求のトランザクションを開いてクライアントを読み直す。読み直しで消えた、無効、方式が違うなら拒否する。
- **監査の `method`**: クライアントが登録した方式名（`method()` ではなく、追加の方式名のこともある）を使う。クライアントが分からない段階の失敗だけ `method()` を使う。
- 公開の列挙型 `TokenError`、`AssertionKind` と、PAR・失効・Introspection の拒否の列挙型は `#[non_exhaustive]` である。拒否の種類や記録の種別が増える口なので、変種の追加で利用者のコードを壊さないためである。

### 4.21 JWE の暗号化と復号

`komainu-jose::jwe` は JWE の Compact Serialization（RFC 7516）の暗号化と復号、暗号化鍵（公開）と復号鍵（秘密）の型を持つ。鍵の保管、取得、キャッシュはしない。使う箇所は、JWT アクセストークンと JWT 形式の Introspection 応答の暗号化（[tokens](../tokens/encryption.md)）、リソースサーバーの `JwtVerifier` の復号（[resource-server §4.13](../resource-server/README.md#413-暗号化したアクセストークンの復号)）、OpenID4VCI の Credential Request と Credential Response の暗号化である（→ [credential-issuer の Credential Request・Response の暗号化](../credential-issuer/encryption.md)）。

#### アルゴリズムと形

- 鍵の管理は `ECDH-ES`、`ECDH-ES+A128KW`、`ECDH-ES+A256KW`（どれも P-256 だけ）、`RSA-OAEP-256`（2048 ビット以上）である。内容の暗号化は `A128GCM` と `A256GCM` である。`zip` は `DEF` だけである。`KeyManagementAlgorithm`、`ContentEncryptionAlgorithm`、`CompressionAlgorithm` は `#[non_exhaustive]` で、文字列は RFC の綴りである。
- 保護ヘッダーには `alg` と `enc` を必ず入れる。`kid` は受信者の JWK に `kid` があればその値を入れる。`ECDH-ES` 系は `epk`（`kty`、`crv`、`x`、`y` だけ）を入れる。`apu` と `apv` は入れず、受け取ったものは KDF に使う。AAD は保護ヘッダーの base64url の文字列で、IV は 96 ビットの乱数である。
- 入れ子の JWT（アクセストークン、Introspection 応答）は `cty: "JWT"` を入れ、平文は署名した JWT のバイト列である。VCI の要求と応答は `cty` を入れず、平文は JSON のバイト列である。
- ECDH-ES は RFC 7518 §4.6 に従う。Concat KDF は SHA-256 で 1 回の繰り返しである。`ECDH-ES` は導いた鍵をそのまま CEK にし、`+A*KW` は乱数の CEK を導いた鍵で AES Key Wrap（RFC 3394）する。受け取った `epk` は P-256 の曲線上の点であることを確かめ、そうでなければ `InvalidKey("epk")` にする（invalid curve 攻撃への備え）。
- `RSA-OAEP-256` は OAEP の SHA-256 と MGF1 の SHA-256 を使う。
- CEK、共有秘密、導いた鍵、秘密鍵は使い終えたら `zeroize` で消す。タグの不一致、鍵の展開の失敗、RSA の復号の失敗は区別せず、`DecryptionFailed` の 1 種類にする。

#### 鍵と選び方

- 暗号化鍵（`EncryptionKey`）は公開 JWK から作り、`alg` を 1 つに決めて持つ。`alg` は JWK の `alg`、なければ引数の値である。どちらもなければ `InvalidKey("alg")`、両方あって違えば `AlgorithmMismatch` である。`use` が `enc` 以外、秘密鍵のパラメーター、`kty` と `alg` の不一致、P-256 以外の曲線、2048 ビット未満の RSA は `InvalidKey` である。
- 受信者の JWK Set（`EncryptionKeySet`）は、使えない JWK を読み飛ばす。全体が JSON でない、`keys` が配列でないときだけ `Malformed` である。鍵は次の順で 1 本選ぶ。(1) `use` が `enc` か、`use` がない。`key_ops` があれば `encrypt`、`wrapKey`、`deriveKey` のどれかを含む。(2) `alg` があれば求める `alg` と一致する。なければ `kty` が合う（`ECDH-ES` 系は `EC` と P-256、`RSA-OAEP-256` は `RSA`）。(3) 複数あれば JWK Set で最初のもの。
- 復号鍵（`DecryptionKey`）は P-256 の鍵の生成（`ECDH-ES` 系のみ）と、PKCS#8（PEM と DER。P-256 か 2048 ビット以上の RSA）からの読み込みができる。`kid` は任意で、与えるか、公開鍵の JWK Thumbprint（RFC 7638）にできる。公開鍵の JWK（`use: enc`、`alg`、あれば `kid`）を出せる。`Debug` は秘密を出さない。
- 複数の復号鍵から復号するときは、ヘッダーに `kid` があればその `kid` の鍵だけ、なければ `alg` が合う鍵を順に試す。候補がなければ `KeyNotFound` である。次の鍵を試すのは `DecryptionFailed` と `AlgorithmMismatch` のときだけで、ほかの誤りはすぐ返す。

#### 復号の検査

次の順に検査し、どれかが失敗すれば止まる。復号に使う鍵の処理は、`zip` の検査より後である。

1. 入力が `MAX_JWE_LEN`（1 MiB）以下で、`.` で 5 つに分かれ、各部分がパディングなしの base64url である。ヘッダーは JSON のオブジェクトで、重複したメンバーを拒む（`Malformed`）。
2. `crit` があれば `UnsupportedHeader("crit")`。`zip` が文字列の `"DEF"` でなければ `UnsupportedHeader("zip")`。
3. `alg` と `enc` が文字列で、未対応なら `UnsupportedAlgorithm`。暗号化した CEK は `ECDH-ES` では空、ほかでは空でない。IV は 12 バイト、タグは 16 バイトである（`Malformed`）。
4. ヘッダーの `alg` が鍵の `alg` と違えば `AlgorithmMismatch`。`enc` が許す値になければ `UnsupportedAlgorithm`。`zip` が許す値になければ `UnsupportedHeader("zip")`。
5. 鍵の処理。`epk` が不正なら `InvalidKey`、鍵の種類が `alg` と合わなければ `AlgorithmMismatch`、鍵の展開（RSA の復号を含む）の失敗とタグの検証の失敗は `DecryptionFailed` である。
6. `zip` があれば伸長する（下の「圧縮」）。

`peek_header` は 1〜3 を行い、鍵を選ぶために検証前のヘッダーを返す。

#### 圧縮（`zip=DEF`）

- 暗号化の `EncryptOptions::zip` を設定すると、平文を生の DEFLATE（RFC 1951。zlib や gzip のヘッダーなし）で圧縮してから暗号化し、ヘッダーに `"zip":"DEF"` を入れる。圧縮のレベルは 6 である。
- `decrypt` と `decrypt_with_any` は `zip` を持つ JWE を `UnsupportedHeader("zip")` で拒否する。`DecryptOptions::allowed_zip` で許した値だけを、`decrypt_with_options` と `decrypt_with_any_options` で読める。
- 伸長は、タグの検証が通った後にだけ行う。伸長後の平文の上限は `DecryptOptions::max_plaintext_len`（既定は `MAX_JWE_LEN`）で、`zip` がない JWE の復号後の平文にも同じ上限をかける。超えると `Malformed("plaintext too large")` で、伸長は上限を超えた時点で止める。DEFLATE として読めなければ `Malformed("zip")` である。DEFLATE のストリームの終わりより後ろのバイトは、捨てる（後ろのバイトも AES-GCM で認証されている）。
- 圧縮の前後と伸長の前後の平文は `Zeroizing` に入れ、伸長に失敗したときの途中までの出力も消す。伸長器が内部で伸ばすバッファに残る複製は消せないので、rustdoc に書いてある。
- 圧縮は暗号化の前に行うので、攻撃者が平文の一部を操れると、圧縮後の長さから中身が漏れうる（RFC 8725 §3.6）。`zip` を使うかどうかは、利用箇所が設定で決める。VCI では `zip_values` を設定したときだけ使う（→ [credential-issuer の Credential Request・Response の暗号化](../credential-issuer/encryption.md)）。アクセストークンと Introspection 応答は圧縮せず、`JwtVerifier` は圧縮した JWE を拒否する。

#### エラー

`JoseError` の `DecryptionFailed`（`decryption failed`）は、復号の失敗を表す。ほかは既存の種類（§4.17）を使う。

| 状況 | 返すもの |
|---|---|
| 形式の不備、大きすぎる、伸長できない、伸長後が上限を超える | `Malformed` |
| `crit`、`zip` が `DEF` でない、`zip` を許していない | `UnsupportedHeader` |
| 未対応の `alg` と `enc`、許さない `enc` | `UnsupportedAlgorithm` |
| 鍵の `alg` とヘッダーの `alg` が違う | `AlgorithmMismatch` |
| 候補の鍵がない | `KeyNotFound` |
| `epk` や JWK が不正 | `InvalidKey` |
| タグの不一致、鍵の展開の失敗、RSA の失敗 | `DecryptionFailed` |

呼び出し側がこれをどの応答や結果にするかは、利用箇所の文書に書く。

### 4.22 X.509 証明書の照合と TLS クライアントのプロファイル

mTLS のクライアント認証（`tls_client_auth`、`self_signed_tls_client_auth`。[clients の mTLS クライアント認証](../clients/mtls.md)）が使う、証明書の照合の部品を `komainu-jose::x509` に置く。証明書は `CertificateChain::from_der` で読み、葉の鍵は RSA 2048〜4096 ビットか P-256 に限る（それ以外は読めない証明書として扱う。#306）。連鎖の検証は既存の `validate_chain` を使う（署名、名前、有効期間、CA の制約、未知の重要な拡張。葉は CA でなく、`keyUsage` に `digitalSignature` を持つ）。失効（CRL、OCSP）は確かめない。

#### サブジェクトと SAN の照合

- `DistinguishedName::parse` は RFC 4514 の文字列（`CN=client-1,O=Example`）を `x509-cert` の `Name` として読む。空の文字列と RDN が 0 個は `InvalidName` である。区切り（`,`、`+`）の後ろの空白と、属性の型と `=` の間の空白は受けない（RFC 4514 §3）。値の中の空白は受ける。
- `CertificateIdentity::of_leaf` は、葉の `subject` と、`subjectAltName` の dNSName、uniformResourceIdentifier、iPAddress（4 バイトか 16 バイト。ほかの長さは無視する）、rfc822Name を持つ。ほかの GeneralName（directoryName など）は見ない。`subjectAltName` が読めなければ `Malformed` である。
- サブジェクトの照合（`subject_matches`）は、RDN の個数と、DER の順に並べた同じ位置の RDN が一致することを求める。RDN どうしは、属性の個数が同じで、証明書側の各属性に OID と値が一致する登録側の属性が 1 対 1 に対応すれば一致する（多値 RDN の並びは問わない）。値は、両方が文字列として読めるとき（`UTF8String`、`PrintableString`、`IA5String`、`TeletexString`（Latin-1 として）、`BMPString`）、前後の空白を取り除き、内部の連続した空白を 1 つにし、小文字にして比べる。どちらかが文字列として読めなければ、値の DER のバイト列で比べる。
- SAN の照合は、dNSName が ASCII の大文字小文字を区別せず、ワイルドカードを展開しない。URI はバイト列の完全一致、IP は `IpAddr` の等しさ（IPv4 射影 IPv6 は IPv4 と同一視しない）、メールはローカル部をバイト列で、ドメインを ASCII の大文字小文字を区別せずに比べる。

#### TLS クライアントのプロファイル

`CertificateProfile::TlsClient` は、`Basic` の検査に加えて、葉に `extKeyUsage` があるとき `id-kp-clientAuth` か `anyExtendedKeyUsage` を含むことを求める。違反は `X509Error::Profile`（`extKeyUsage does not allow clientAuth`）である。`extKeyUsage` がなければ求めない。

#### JWK Set の `x5c`

`JwkSet::certificates` は、`JwkSet::from_json` が残した鍵のうち `x5c` を持つものについて、その先頭の証明書の DER をメンバーの順に返す。`x5c` は、1 個以上の文字列の配列で、先頭が標準の base64（RFC 7517 §4.7。パディングの `=` は必須）として読めるときだけ数える。型が違う、空、base64 でない `x5c` は無視し、エラーにしない。`x5c` の証明書の鍵と JWK の鍵の一致は確かめない。`to_json` は `x5c` を出さない。JWS のヘッダーの `x5c`（SD-JWT VC などの [credential-formats](../credential-formats/sd-jwt-vc.md#x5c-と証明書チェーン)）とは別で、クライアントの JWK Set のメンバーの `x5c` だけを扱う。

## 5. 設計判断の記録

### 署名鍵は鍵暗号化鍵があるときだけ有効にする

- 決めたこと: 鍵暗号化鍵がなければ署名全体を無効にし、平文で保存する選択肢を置かない。無効のときは jwks_uri を含む署名関連の API、メタデータ、CLI が現れない。
- 理由: 秘密鍵を平文で DB に置く設定を作らない。
- 出どころ: #27、PR #49

### #151: 狭い公開 trait で開く

- 決めたこと: 内部の `GrantHandler` / `ClientAuthMethod` は公開しない。判断だけを返す `ExtensionGrant` と `ExtensionClientAuth` を公開し、同じレジストリに載せる。
- 理由: 内部の trait を公開すると、トークンの発行と保存、DPoP、監査まで利用者に約束することになる。判断だけに絞れば、約束する範囲が小さく、発行の規則をサーバーに残せる。
- 出どころ: #151

### 鍵の失効は行の削除にする

- 決めたこと: `revoke` は行を削除する。猶予をおいて退役させたいときは `rotate_now` を使う。
- 理由: 漏えいした鍵が JWKS に残るべきでない。
- 出どころ: #27、PR #49

### 排他は advisory lock で取る

- 決めたこと: `pg_advisory_xact_lock` を、ローテーション、即時ローテーション、失効の最初に取る。
- 理由: アルゴリズムごとの作成がサーバー全体で一度だけになる。テーブルロックは他の処理を止める。
- 出どころ: #27、PR #49

### 暗号は AES-256-GCM（RustCrypto の `aes-gcm`）にする

- 決めたこと: `aes-gcm` を `komainu-adapter-std` だけで使う。nonce は `SecureRandom` から取り、`getrandom` を直に呼ばない。AAD に `kid` を含める。
- 理由: `sha2`、`p256` と同じ世代の RustCrypto にそろえる。AAD で行の入れ替えを検出する。
- 出どころ: #27、PR #49

### 鍵暗号化鍵の交換は見送る

- 決めたこと: 暗号文の再暗号化はしない。鍵をすべて失効させて作り直す手順で対応する。
- 理由: 発行済みの JWT を無効にしない交換の設計には、鍵の世代の管理が要る。署名鍵の管理とは別に設計する。
- 出どころ: #27、PR #49。後続は #91（§6）

### グラントと認証方式を内部レジストリに載せる

- 決めたこと: `GrantHandler` / `ClientAuthMethod` を `pub(crate)` で登録式にする。メタデータの一覧はレジストリから作る。
- 理由: 新しいグラントや認証方式の追加で、ハンドラーを一つ書いてレジストリに足せばメタデータまで反映される。公開 API の約束は、使い方が固まってから決める（その後 #151 で、判断だけを返す狭い trait を公開した。§5 の「#151」）。
- 出どころ: #27、PR #49

### 使えないグラントは `unsupported_grant_type`、`authorization_code` は無効にできない

- 決めたこと: 無効なグラントはクライアント認証の前に `unsupported_grant_type`、クライアントが許していないものは `unauthorized_client`。
- 理由: RFC 6749 §5.2 で AS が扱わない種別は `unsupported_grant_type` である。`authorization_code` は `/authorize` と結びつく。
- 出どころ: #27、PR #49

### komainu-jose は RustCrypto の上に自作する

- 決めたこと: RS256 と ES256 だけの小さな JOSE を、`rsa` 0.10、`p256`、`sha2` で作る。
- 理由: 必要な範囲が小さい。RUSTSEC-2023-0071 は `rsa` 0.10 で修正済みである。
- 却下した案: `aws-lc-rs`（C の依存がある）、`ring`（PKCS#8 の生成に制約がある）
- 出どころ: PR #16

### JSON は重複キーを拒む自前の読み込みにする

- 決めたこと: ヘッダー、主張、JWK を重複キーを拒む `Visitor` で読む。
- 理由: `serde_json::Value` は重複キーを黙って落とし、検証と使用で解釈が割れうる。
- 却下した案: `serde_json::Value` で読む
- 出どころ: PR #16

### JWK は文字列だけから読む

- 決めたこと: JWK と JWK Set は `from_jwk` と `from_json` で文字列から読み、`serde_json::Value` を受ける API を持たない。呼び出し側は `JwkSet::from_json` で読む。
- 理由: 重複キーを厳密に検査するため、値になる前の文字列から読む必要がある。
- 出どころ: PR #16

### `cnf` は鍵メンバーをちょうど 1 つだけ受け、読めない `cnf` を誤りにする

- 決めたこと: `Confirmation` は、鍵メンバー（`jwk`、`jkt`、`x5t#S256`、`jwe`、`jku`）がちょうど 1 つの `cnf` だけを読む。`jkt` と `x5t#S256` の併用も誤りにし、`jwe` と `jku` は読まずに誤りにする。読めない `cnf` を持つトークンも受け取りたい利用者は、`cnf` を `serde_json::Value` で受ける。JWK Thumbprint URI は URI を文字列として厳密に比べる（大文字小文字を区別する）。
- 理由: RFC 7800 §3.1 は `cnf` が 1 つの鍵だけを表すことを求める。`jkt` と `x5t#S256` の併用は RFC が禁じていないが、komainu は 1 つのトークンに 1 つの確認方法だけを扱う。RFC 9278 は比較の規則を定めておらず、例も小文字だけである。
- 却下した案: `jkt` と `x5t#S256` の併用（DPoP と mTLS の二重の拘束）を許す。
- 出どころ: #32、PR #169

### JWT の `exp`・`nbf`・`iat` は整数に限る

- 決めたこと: 小数の NumericDate を `InvalidClaim` で拒む。
- 理由: 解釈のぶれを避ける。外部との相互運用の見直しは #98 で扱う。
- 出どころ: PR #16、#98
- この判断は external-jwks で変えた（小数を切り捨てて受ける）: [設計書](../changes/external-jwks/README.md)

### 拡張の再送防止の記録はコアが行い、拡張は依頼だけをする

- 決めたこと: 拡張は `verify` の結果で `jti` の記録を頼み、記録はコアが `used_assertions` に別のトランザクションで行って確定する。
- 理由: 拡張にメモリ上の再送防止を持たせると、複数台で効かない。`private_key_jwt` と同じく、記録を先に確定すれば、後続の処理が失敗しても再送できない。
- 却下した案: 拡張が自前で再送を防ぐ。
- 出どころ: #39、PR #185

### `verify` の間はトランザクションを握らない

- 決めたこと: クライアントを読むトランザクションを閉じてから `verify` を待ち、`jti` の記録のあとで要求のトランザクションを開き直してクライアントを読み直す。
- 理由: 拡張の検証が HTTP の取得（最大 5 秒）を含みうる（Wallet Attestation の Status List の取得など）。待つ間コネクションを握ると、プールを使い切る。読み直せば、検証の間に管理者がクライアントを変えても、前提が崩れた認証を通さない。
- 出どころ: #39、PR #185

### JWE を komainu-jose に RustCrypto の部品で自作する

- 決めたこと: JWE の暗号化と復号を `komainu-jose` に書く。ECDH は `p256` の `ecdh`、AES Key Wrap は `aes` の `Aes128`・`Aes256` で RFC 3394 を実装し、RSA-OAEP は `rsa` と `sha2` を使う。追加の crate に依存しない。
- 理由: 鍵の型を `SigningKey` と同じ設計にそろえられ、依存が増えない。`rsa` 0.10 は定数時間の `crypto-bigint` を使う。
- 却下した案: `josekit`（OpenSSL に依存する）、`jose-jwe`（成熟していない）、ECDH に `ring` を使う、AES Key Wrap に `aes-kw` を使う（追加の依存になる）、`RSA1_5`（Bleichenbacher 攻撃）
- 出どころ: #145、#36、PR #186

### JWE の対応を ECDH-ES・RSA-OAEP-256 と AES-GCM に絞る

- 決めたこと: `alg` は `ECDH-ES`、`ECDH-ES+A128KW`、`ECDH-ES+A256KW`（P-256 だけ）、`RSA-OAEP-256`、`enc` は `A128GCM`、`A256GCM` だけを受け付ける。`A128CBC-HS256` などの CBC-HMAC 系の `enc` は実装しない（RFC 7518 では実装必須だが、見送った）。そのため、RFC 9701 で `enc` を省いた登録（既定値が `A128CBC-HS256`）は拒否する。`crit` は拒否する。JWE JSON Serialization と複数の受信者、P-384・P-521・X25519 の ECDH、`RSA1_5`、`RSA-OAEP`（SHA-1）、`dir`、`A*GCMKW`、`PBES2` は扱わない。
- 対応するかは、決めていない（#225）。
- 理由が記録されている却下した案は、`RSA1_5`（Bleichenbacher 攻撃）。ほかは [JWE を komainu-jose に RustCrypto の部品で自作する](#jwe-を-komainu-jose-に-rustcrypto-の部品で自作する)の却下した案にある。
- 出どころ: #145、PR #186

### JWE の復号の失敗を 1 種類のエラーにする

- 決めたこと: タグの不一致、鍵の展開の失敗、RSA の復号の失敗を区別せず、`DecryptionFailed` にする。
- 理由: 失敗の理由を外から区別できないようにするため。
- 出どころ: #145、PR #186

### zip=DEF は許した値だけを読み、認証の後に上限つきで伸長する

- 決めたこと: 圧縮は `DEF` だけで、既定の復号は `zip` を拒否する。読むのは `DecryptOptions::allowed_zip` で許したときだけである。伸長は AES-GCM のタグの検証が通った後にだけ行い、`max_plaintext_len` を超えた時点で止める。`zip` を許すかどうかの検査は鍵の処理より前に行う。圧縮の実装は、ワークスペースにある `miniz_oxide`（`komainu-status-list` も使う）の上限つきの伸長を使う。
- 理由: 暗号化の前に圧縮すると、攻撃者が平文の一部を操れるとき圧縮後の長さから中身が漏れうる（RFC 8725 §3.6）。そのため既定では受け付けない。
- 却下した案: `flate2`（追加の依存になる）、既定で `zip` を受け付ける。
- 対応しないもの: `DEF` 以外の圧縮（RFC 7518 で登録されているのは `DEF` だけ）。VCI 以外の JWE（アクセストークン、Introspection 応答、`JwtVerifier` の復号）の `zip`。
- 出どころ: #39、PR #193

### 証明書の解析は `x509-cert` だけで行う

- 決めたこと: 証明書のサブジェクトと SAN の取り出しと照合を、`komainu-jose` の中だけで `x509-cert` を使って行う。
- 理由: `x509-cert` は依存木にすでにあり、`validate_chain` が使っている。
- 却下した案: `webpki`・`rustls-webpki`（サーバー証明書の検証向けで、DN の照合を持たない）。
- 出どころ: #40、PR #283

### サブジェクトの DN は RDN ごとに正規化した値で比べる

- 決めたこと: RDN ごとに、属性の OID と正規化した値（前後の空白を除き、連続した空白を 1 つにし、小文字にする）を比べる。文字列として読めない値は DER のバイト列で比べる。
- 理由: 文字列の完全一致は、空白や大文字の違いで失敗しやすい。
- 却下した案: RFC 4518 の完全な文字列準備（Unicode の正規化まで要る）。RFC 4514 の文字列の完全一致。
- 出どころ: #40、PR #283

### JWK Set の読めない `x5c` はエラーにせず無視する

- 決めたこと: `x5c` が型違い、空、base64 でないときは、今までどおり無視し、`JwkSet::from_json` をエラーにしない。
- 理由: 未知のメンバーを無視する既存の振る舞いを変えないため（既存のテスト `ignores_unknown_members` が通る）。
- 却下した案: なし。
- 出どころ: #40、PR #283

## 6. 未対応と今後

| 内容 | Issue |
|------|-------|
| 鍵暗号化鍵を、発行済みの JWT を無効にせずに交換できるようにする | #91 |
| ~~外部の JWT と JWKS を受け入れるときの `komainu-jose` の扱いを見直す~~ 解決: 小数の NumericDate は切り捨てて受ける（U2）。`kid` のない JWS で試す鍵は 10 個までにする（U3）。JWKS の使えない鍵は読み飛ばす（U6）（[external-jwks](../changes/external-jwks/README.md)） | #98 |
| 外部の KMS / HSM の `KeySealer` を用意するかを決める | #150 |
| ~~`GrantHandler` と `ClientAuthMethod` をライブラリ利用者へ公開するかを決める~~ 解決: 狭い公開 trait で開いた（§4.11、§5） | #151 |
| ~~JWE（暗号化）への対応~~ 解決: `komainu-jose::jwe` で対応した（[§4.21](#421-jwe-の暗号化と復号)） | #145 |
| JWE の `A128CBC-HS256` などの CBC-HMAC 系の `enc` に対応するかを決める。RFC 7518 では実装必須だが実装しておらず、RFC 9701 で `enc` を省いた Introspection 応答の暗号化の登録は拒否している（§5） | #225 |
| mTLS の証明書の鍵に P-256 と RSA 2048〜4096 ビット以外（P-384、Ed25519 など）を使えるようにするかを決める。`CertificateChain` の制約で、それ以外の葉の証明書は読めない（§4.22） | #306 |
