# アクセストークンと Introspection 応答の暗号化

- 最終更新: 2026-12-08
- 関連仕様: [RFC 7516](https://www.rfc-editor.org/rfc/rfc7516)（JWE）、[RFC 9068](https://www.rfc-editor.org/rfc/rfc9068) §6（JWT アクセストークンの暗号化）、[RFC 9701](https://www.rfc-editor.org/rfc/rfc9701) §5・§7（JWT 形式の Introspection 応答の暗号化）
- 関連 crate: `komainu-domain`、`komainu-application`、`komainu-adapter-postgres`、`komainu-http`、`komainu-server`、`komainu-jose`
- 関連する設計書: [tokens](README.md)、[keys §4.21 JWE の暗号化と復号](../keys/README.md#421-jwe-の暗号化と復号)、[resource-server §4.13 暗号化したアクセストークンの復号](../resource-server/README.md#413-暗号化したアクセストークンの復号)、[clients](../clients/README.md)、[metadata](../metadata/README.md)

JWT アクセストークンを、リソースサーバー（RS）の鍵で暗号化して発行できる。JWT 形式の Introspection 応答は、クライアントの鍵で暗号化できる。JWE の形、アルゴリズム、鍵の選び方、復号の検査は [keys §4.21](../keys/README.md#421-jwe-の暗号化と復号) にある。ここでは、暗号化する相手の鍵を持つ RS の登録簿、トークンの発行と Introspection での暗号化、トークンの長さの上限、`jti` の保存を扱う。RS 側の復号は [resource-server §4.13](../resource-server/README.md#413-暗号化したアクセストークンの復号) が扱う。暗号化は、設定しない限り働かない。何も設定しない利用者には、署名だけのトークン、暗号化なしのメタデータと応答が返る。

## 振る舞いの決定

### RS の登録簿

- 登録簿は Resource URI ごとに 1 件を持つ。1 件の中身は、RS の鍵（`jwks` か `jwks_uri` のどちらか一方。クライアントの `keys` と同じ型）と、JWE の `alg` と `enc` の組である。`alg` は `ECDH-ES`、`ECDH-ES+A128KW`、`ECDH-ES+A256KW`、`RSA-OAEP-256`、`enc` は `A128GCM`、`A256GCM` で、どちらか一方だけは持てない。
- 登録簿はアクセストークンの暗号化の鍵を引くためだけにあり、RS ごとのほかの設定（トークンの寿命など）には使わない。許可する resource の判定にも使わない（許可はクライアントごとの一覧。[tokens §4.2](README.md#42-audience-と-resource-indicators)）。クライアントの許可リストとの外部キーは張らず、許可リストより先に RS を登録してよい。
- ドメインは `komainu-jose` に依存しないので、`alg` と `enc` の列挙型をドメインに持ち、application で jose の型に写す。
- 管理 API（`AdminService`）は、登録、更新、削除、取得、一覧を持つ。
  - 登録は、URI を `ResourceUri` として解析する（不正は `AdminError::Invalid`）。`jwks` は読み、`alg` に合う鍵が選べなければ `AdminError::InvalidJwks` にする。`jwks_uri` は登録時に取得せず、トークンの発行時に取得する。同じ URI の登録は `AdminError::Conflict` である。
  - 更新は行ロックをかけて読み、ない URI は `AdminError::NotFound` である。更新後の鍵と `alg` の組を、登録と同じに検査する。`keys` と `encryption` は、渡したものだけを差し替える。
  - 一覧は URI の昇順で、1 回の件数は 1〜1000 に丸める。
  - 登録、更新、削除はそれぞれ監査（`resource_server.registered`、`resource_server.updated`、`resource_server.removed`）に残す。詳細に URI、`alg`、`enc`、鍵の種類（`jwks` か `jwks_uri`）を入れ、鍵の中身は入れない（削除は URI だけ）。
- CLI は `komainu resource-server` の `register`、`update`、`remove`、`show`、`list` である。

  ```text
  komainu resource-server register --uri <URI> (--jwks-file <PATH> | --jwks-uri <URL>) --alg <ALG> --enc <ENC> [--format text|json]
  komainu resource-server update <URI> [--jwks-file <PATH> | --jwks-uri <URL>] [--alg <ALG> --enc <ENC>] [--format text|json]
  komainu resource-server remove <URI>
  komainu resource-server show <URI> [--format text|json]
  komainu resource-server list [--limit 100] [--after <URI>] [--format text|json]
  ```

  - `--jwks-file` と `--jwks-uri` は同時に使えない。`register` ではどちらか必須である。`--alg` と `--enc` は、`register` では両方必須、`update` では両方そろえるか両方省く。
  - URI の解析と `--jwks-file` の読み込みは CLI で行い、失敗は終了コード 2 である。`update` で何も指定しないときも 2（`nothing to update`）である。
  - 終了コードは管理 CLI の既存の表（`admin_exit`）に従う。`AdminError::Invalid` と `InvalidJwks` は 2、ない URI（`update`、`remove`、`show`）の `NotFound` は 3、同じ URI の `register` の `Conflict` は 4、ストアの失敗などは 1 である。
- 保存は `resource_servers` テーブルで、URI を主キーにし、`jwks` と `jwks_uri` はどちらか一方だけが入る。

### 鍵の解決

暗号化する相手の鍵は `EncryptionKeyResolver` が `alg` に合わせて選ぶ。アクセストークンの暗号化（RS の鍵）と Introspection 応答の暗号化（クライアントの鍵）が同じ口を使う。選び方は [keys §4.21](../keys/README.md#421-jwe-の暗号化と復号) の規則である。

- `jwks` の鍵は、その場で解析して選ぶ。`jwks_uri` の鍵は、`JwksFetcher` で取得する。取得のタイムアウトと SSRF 対策は `private_key_jwt` のクライアントの `jwks_uri` と同じ実装が担う。`JwksFetcher` を設定していなければ、`jwks_uri` の鍵は使えない。
- 取得した JWK Set は、URI ごとに文字列と取得時刻をキャッシュする。有効期間は 3600 秒、最短の再取得間隔は 60 秒で、`private_key_jwt` の鍵のキャッシュと同じ定数を使う。キャッシュの鍵に合うものがなければ、最短の再取得間隔を守って 1 回だけ取り直す。取得に失敗しても、有効なキャッシュは残す。
- 署名の検証用の `JwksResolver` のキャッシュとは共有しない。あちらは解析済みの JWK Set を持ち、`use` が `sig` 以外の鍵を読み飛ばすためである。
- `Dependencies` の `encryption_keys` が持ち、複製のすべてで 1 つのキャッシュを共有する。

### アクセストークンの暗号化

JWT 形式のアクセストークン（`access_token_format = jwt`）だけが対象である。opaque のアクセストークンは暗号化しない。

- 全グラント（認可コード、リフレッシュトークン、クライアントクレデンシャル、Pre-Authorized Code、`jwt-bearer`、拡張グラント）が同じ発行の処理を通るので、そこで 1 回判定すれば、すべてのグラントに同じ規則がかかる。
- トークンの audience を登録簿に引く。
  - 登録済みの RS がない: 署名した JWT をそのまま返す。
  - audience が 1 件で、その RS が登録済み: 署名した JWT を、その RS の鍵と `alg`・`enc` で暗号化して返す。JWE のヘッダーは `cty: "JWT"` で、JWK に `kid` があれば同じ `kid` が入る。復号すると、`typ: "at+jwt"` の通常の JWS になる。
  - 登録済みの RS を含み、audience が 2 件以上: 400 `invalid_target` にする。`error_description` は `a resource that requires encrypted access tokens must be the only resource` で、トークンは発行しない。既存の `invalid_target` と同じく、監査は残さない。
- 保存するアクセストークンのハッシュは、暗号化した後の JWE の文字列から取る。クライアントが提示する値と同じなので、JWE のトークンで Introspection と失効ができる。
- 鍵の解決か暗号化に失敗したときは、500 `server_error` にする。作業単位は commit せずに捨て（グラントの挿入、認可コードの使用済み化、リフレッシュトークンの回転がすべて取り消される）、別の作業単位で監査 `token.encryption_failed` だけを commit する。この形は既存の `finish_rejected` と同じである。監査の詳細は、`grant_type`、`resource_server`（RS の URI）、`alg`、`enc`、`reason`（`no_fetcher`、`fetch_failed`、`invalid_jwks`、`no_key`、`encryption_failed`、`too_long`）で、鍵の中身や取得した文書は入れない。RS の URI と理由は `tracing::error!` にも出す。
- `jwks_uri` の取得は、トークンを発行する作業単位の中で行う。
- 応答の `token_type` と `expires_in` などは、暗号化の有無によらず同じである。

### 長さの上限

- 受け取り側の上限は 16384 バイトである。`OpaqueToken`、`JwtVerifier`、`IntrospectionVerifier` の既定がこの値で、RS 側は `DEFAULT_MAX_ACCESS_TOKEN_LEN` として公開する。
- 発行側の上限は 15360 バイト（16384 − 1024）で、暗号化したものも、しないものも、できた文字列がこれを超えたら発行しない（500 `server_error`、何も保存しない）。差の 1024 バイトは、`token=<トークン>&token_type_hint=access_token` などのフォームの本文が、フォームの上限 16384 バイトに収まるための余裕である。発行したトークンは、必ず Revocation と Introspection に送れる。フォームの上限は 16384 バイトのままである。
- 暗号化したトークンが長すぎるときは、監査 `token.encryption_failed`（`reason: "too_long"`）を残す。暗号化しないトークンが長すぎるときは、監査を残さない。`token.encryption_failed` は暗号化の失敗だけに使う。
- DPoP の Proof と VCI の proof の上限（`jws::DEFAULT_MAX_TOKEN_LEN`）は 8192 バイトである。
- 15 KiB 近いトークンが `Authorization: Bearer` に入りうるので、HTTP/2 の `SETTINGS_MAX_HEADER_LIST_SIZE` や前段のプロキシ（nginx の `large_client_header_buffers` など）のヘッダーの上限に注意する。

### Introspection の `jti`

暗号化した JWT の `jti` は、復号しなければ読めない。そこで、JWT のアクセストークンの `jti` を `access_tokens` に保存し（1〜255 バイト。opaque のトークンは持たない）、Introspection の応答の `jti` を暗号化の有無によらず保存した値から返す。保存する前に発行した行は NULL のままで、埋め戻さない（平文のハッシュしか持たず、`jti` を復元できない）。NULL の行の Introspection は `jti` を出さない。アクセストークンは `access_token_ttl` で切れるので、この差は最長でその時間である。

### Introspection 応答の暗号化

- クライアントは `introspection_encrypted_response_alg` と `introspection_encrypted_response_enc`（上の RS と同じ値の組）を持てる。両方を設定するか、両方とも持たないかである。設定したクライアントが `Accept: application/token-introspection+jwt` で問い合わせると、署名した JWT（[tokens §4.5](README.md#45-jwt-形式の-introspection-応答)）を、クライアントの `jwks` か `jwks_uri` から選んだ鍵で JWE（`cty: "JWT"`）にして返す。`Content-Type` は `application/token-introspection+jwt` のままである。`Accept` が JSON の問い合わせは、平文の JSON のままである（RFC 9701 は JWT を求めたときだけ暗号化を扱う）。
- 暗号化を設定したクライアントは、`keys`（`jwks` か `jwks_uri`）を持たなければならない。`keys` を外す更新は拒否する。`keys` は `private_key_jwt` と拡張の認証方式のクライアントだけが持てるが、暗号化を設定した `client_secret_*` のクライアントも持てる。DB の制約も同じ規則である。
- 暗号化は管理者だけが設定する（`introspection_signed_response_alg` と同じ）。DCR と CIMD で作るクライアントは常に暗号化なしで、DCR の要求に `introspection_encrypted_response_alg` と `enc` があっても、未知のメンバーと同じに無視する。
- 管理 CLI は、`client create` と `client update` に `--introspection-encrypted-response-alg` と `--introspection-encrypted-response-enc` を持つ。両方そろえて使い、片方だけは終了コード 2 である。`client update --no-introspection-encryption` で外す（2 つのオプションとは同時に使えない）。鍵の登録は、既存の `--jwks-file` と `--jwks-uri` を使う。
- 鍵の解決か暗号化に失敗したときは、500 `server_error`（JSON）にし、クライアント ID と理由を `tracing::error!` に出す。監査は残さない。鍵の解決は、Introspection の作業単位を閉じた後に行う（読み取りだけなので、取り消すものはない）。
- AS メタデータには、`introspection_signing_alg_values_supported` と同じ条件（署名が有効なとき）で、`introspection_encryption_alg_values_supported`（4 つの `alg`）と `introspection_encryption_enc_values_supported`（2 つの `enc`）を出す（[metadata §4.2](../metadata/README.md#42-メンバーと出どころ)）。

### 暗号化の失敗の扱い

| 場面 | 結果 | 監査 |
|---|---|---|
| アクセストークンの暗号化（鍵が見つからない、取得できない、暗号化に失敗、JWE が上限を超える） | 500 `server_error`。作業単位は commit しない | `token.encryption_failed`（別の作業単位） |
| アクセストークンの署名だけの JWS が上限を超える | 500 `server_error`。何も保存しない | 残さない |
| 登録済みの RS を含む audience が 2 件以上 | 400 `invalid_target` | 残さない |
| Introspection 応答の暗号化 | 500 `server_error` | 残さない（ログに出す） |

## 設計判断の記録

### RS の鍵を DB の登録簿に持つ

- 決めたこと: RS の暗号化の鍵と `alg`・`enc` を、DB の登録簿（`resource_servers`）に持つ。
- 理由: 運用中に増減でき、監査に残る。
- 却下した案: サーバー設定のファイルに持つ。クライアントごとに持つ。
- 出どころ: #145、PR #186

### 暗号化する RS を含む audience は 1 件に限る

- 決めたこと: 登録済みの RS を含む audience が 2 件以上なら、暗号化せずに `invalid_target` で拒否する。
- 参照: JWE が複数の受信者を扱わないことは [keys の JWE の対応](../keys/README.md#jwe-の対応を-ecdh-esrsa-oaep-256-と-aes-gcm-に絞る)にある。
- 出どころ: #145、PR #186

### 暗号化の失敗はトークンを発行せず、監査だけを別の作業単位で残す

- 決めたこと: 鍵の解決か暗号化に失敗したら、グラントもトークンも残さず、監査だけを別の作業単位で commit して 500 を返す。
- 理由: 既存の `finish_rejected` と同じ形にそろえた。
- 出どころ: #145、PR #186

### 暗号化に使う鍵のキャッシュを署名の検証用と分ける

- 決めたこと: `EncryptionKeyResolver` が、取得した JWK Set の文字列を URI ごとに持ち、選ぶたびに解析する。`private_key_jwt` の鍵のキャッシュ（`JwksResolver`）とは共有しない。有効期間、最短の再取得間隔、取得失敗時に有効なキャッシュを残すことは、同じ定数と規則を使う。
- 理由: `JwksResolver` は解析済みの JWK Set を持ち、`use` が `sig` 以外の鍵を読み飛ばすので、暗号化の鍵を選べない。
- 出どころ: #145、PR #186

### 発行側の上限を受け取り側より 1024 バイト小さくする

- 決めたこと: 受け取り側の上限を 16384 バイト、発行側の上限を 15360 バイトにする。暗号化の有無によらず、発行するアクセストークンに同じ上限をかける。フォームの本文の上限 16384 バイトと、DPoP の Proof と VCI の proof の上限（8192 バイト）は変えない。
- 理由: 発行したトークンが、フォームの本文（`token=` など）を含めても 16384 バイトに収まり、Revocation と Introspection に必ず送れるようにするため。
- 出どころ: #145、PR #186

### JWT の `jti` を保存し、移行前の行は埋め戻さない

- 決めたこと: `access_tokens.jti` に JWT の `jti` を保存し、Introspection の `jti` を保存した値から返す。保存する前に発行した行は NULL のままにする。
- 理由: 暗号化したトークンは JWE から `jti` を読めない。移行前の行はハッシュしかなく、復元できない。
- 出どころ: #145、PR #186

### Introspection 応答の暗号化は管理者だけが設定し、`alg` と `enc` を両方そろえる

- 決めたこと: DCR と CIMD では暗号化を設定できない（`introspection_signed_response_alg` と同じく、管理者だけが設定する）。`alg` と `enc` は片方だけを設定できず、RFC 9701 で `enc` を省いたときの既定値 `A128CBC-HS256` は拒否する。
- 理由: `A128CBC-HS256` に対応しないため（[keys の JWE の対応](../keys/README.md#jwe-の対応を-ecdh-esrsa-oaep-256-と-aes-gcm-に絞る)）。
- 出どころ: #145、PR #186

### Introspection 応答の暗号化の失敗を監査に残さない

- 決めたこと: 鍵の解決か暗号化に失敗しても、監査には残さず、`tracing::error!` で記録する。
- 理由: Introspection の応答は監査しない既存の扱いに合わせる。既存の監査 `token_introspection.not_allowed` は呼び出し元の権限の問題で、こちらは運用者の設定の問題なので、ログで足りる。
- 出どころ: #145、PR #186
