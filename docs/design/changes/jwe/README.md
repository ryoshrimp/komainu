# JWE（暗号化）設計書

- 状態: 実装済み
- 最終更新: 2026-12-05
- 関連: [#36](https://github.com/ryoshrimp/komainu/issues/36)（OpenID4VCI のチェックリスト「Credential Response の暗号化」）、[#145](https://github.com/ryoshrimp/komainu/issues/145)（JWT アクセストークンと Introspection 応答の暗号化）、[keys](../../keys/README.md)、[tokens](../../tokens/README.md)、[credential-endpoint](../credential-endpoint/README.md)、[deferred-credential-notification](../deferred-credential-notification/README.md)、[mdoc-mso](../mdoc-mso/README.md)
- 参考: RFC 7516（JWE）、RFC 7518 §4.6・§4.4・§4.3・§5.3（ECDH-ES、AES-KW、RSA-OAEP、AES-GCM）、RFC 9068 §6、RFC 9701 §5・§7、OpenID4VCI 1.0 §8.2・§8.3・§9・§10・§12.2.4

## 1. 概要

`komainu-jose` に JWE（Compact Serialization）の暗号化と復号を足し、次の 3 か所で使う。

1. OpenID4VCI の Credential Request と Credential Response（Deferred を含む）の暗号化。発行者の復号鍵は既存の発行者鍵ストアに新しい用途として持つ。
2. JWT アクセストークンの暗号化（RFC 9068 §6）。リソースサーバー（RS）の暗号化鍵を持つため、DB に RS の登録簿を作る。
3. JWT 形式の Introspection 応答の暗号化（RFC 9701 §5）。鍵はクライアントの `jwks` / `jwks_uri` を使う。

`komainu-resource-server` の `JwtVerifier` は、暗号化したアクセストークンを復号できるようにする。

## 2. 要件

### 2.1 利用者と目的

- Wallet と発行者: Credential の要求と応答を、TLS の終端より内側でも読めないようにする（OpenID4VCI §13.11、HAIP の要求）。
- RS の運用者: アクセストークンの中身（`sub`、`authorization_details` など）をクライアントに読ませない。
- Introspection を使う RS: 応答を自分だけが読めるようにする。
- 組み込み利用者: `komainu-jose` を JWE のライブラリとして使う。

### 2.2 スコープ

- やること
  - `komainu-jose::jwe`: Compact Serialization の暗号化と復号。alg は `ECDH-ES`、`ECDH-ES+A128KW`、`ECDH-ES+A256KW`（P-256 だけ）、`RSA-OAEP-256`。enc は `A128GCM`、`A256GCM`
  - VCI: 要求の暗号化（`application/jwt`）、応答の暗号化（Credential と Deferred Credential）、メタデータの `credential_request_encryption` と `credential_response_encryption`
  - 発行者鍵ストアの新しい用途 `request-encryption`（証明書なし）と、サーバー CLI
  - RS の登録簿（DB、管理 API、CLI、監査）と、JWT アクセストークンの暗号化
  - クライアントのメタデータ `introspection_encrypted_response_alg` / `introspection_encrypted_response_enc` と、暗号化した Introspection 応答、AS メタデータの `introspection_encryption_alg_values_supported` / `introspection_encryption_enc_values_supported`
  - `JwtVerifier` の復号
- やらないこと
  - `A128CBC-HS256` などの CBC-HMAC 系の enc（RFC 7518 で実装必須だが今回は見送る）。そのため RFC 9701 で enc を省いた登録（既定値が `A128CBC-HS256`）は拒否する
  - `zip`（圧縮）。受け取ったら拒否し、メタデータに `zip_values_supported` を出さない
  - `crit` ヘッダー。受け取ったら拒否する
  - JWE JSON Serialization と、複数の受信者
  - P-384、P-521、X25519 の ECDH。`RSA1_5`、`RSA-OAEP`（SHA-1）、`dir`、`A*GCMKW`、`PBES2`
  - Notification エンドポイントの暗号化（仕様で対象外）
  - Introspection の `IntrospectionVerifier`（RS 側）が暗号化した応答を求めること
  - DCR と CIMD で Introspection の暗号化を登録すること（`introspection_signed_response_alg` と同じく管理者だけが設定する）
  - VCI の復号鍵の自動ローテーション（手で交換する。§5 の VCI 詳細を参照）
  - RS の登録簿を RS ごとのほかの設定（トークンの寿命など）に使うこと

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | JWE を作れる | 4 つの alg × 2 つの enc のすべてで、`encrypt` の結果を `decrypt` で元に戻せる。RFC 3394 §4.1（128 ビットの KEK で 128 ビットの鍵を包む）と §4.6（256 ビットの KEK で 256 ビットの鍵を包む）の AES Key Wrap のベクトル、RFC 7518 付録 C（ECDH-ES の KDF）のベクトルが通る（RFC 7516 付録 A.3 は A128CBC-HS256 を使い範囲外なので使わない） |
| F-2 | 不正な JWE を拒否する | `zip` / `crit` / 未対応の alg・enc / 改ざんしたタグ・暗号文・ヘッダー / 曲線外の `epk` / 5 区切りでない入力で `JoseError` を返し、panic しない |
| F-3 | 暗号化した Credential Request を受け付ける | `Content-Type: application/jwt` の JWE を、メタデータに載せた鍵の `kid` で選んで復号し、平文の JSON と同じに扱う |
| F-4 | Credential Response を暗号化する | 要求に `credential_response_encryption` があるとき、200 と 202 の本文を JWE にし、`Content-Type: application/jwt` で返す。エラー応答は暗号化しない |
| F-5 | 暗号化を必須にできる | メタデータで `encryption_required: true` にした側（要求・応答）を満たさない要求は 400 `invalid_encryption_parameters` になる |
| F-6 | Deferred Credential も暗号化できる | Deferred の要求が暗号化でき、その要求の `credential_response_encryption` で応答を暗号化する。なければ暗号化しない |
| F-7 | 発行者メタデータに暗号化の情報を出す | `credential_request_encryption.jwks` に、失効していない `request-encryption` 鍵の公開鍵が `kid`・`use: "enc"`・`alg: "ECDH-ES"` つきで並ぶ |
| F-8 | 要求の復号鍵を運用できる | `komainu credential-key create --usage request-encryption` で鍵ができ、すぐにメタデータに載り、`revoke` で消える |
| F-9 | RS を登録できる | `komainu resource-server register --uri <URI> (--jwks-file <PATH> \| --jwks-uri <URL>) --alg <ALG> --enc <ENC>` で登録でき、`list`、`show`、`update`、`remove` ができ、それぞれ監査に残る |
| F-10 | アクセストークンを暗号化する | JWT アクセストークンの audience が登録した RS 1 件だけのとき、署名した JWT をその RS の鍵で暗号化した JWE（`cty: "JWT"`）を返す |
| F-11 | 暗号化できない audience を拒否する | 暗号化する RS を含む audience が 2 件以上なら、トークンエンドポイントは 400 `invalid_target` を返し、トークンを発行しない |
| F-12 | Introspection 応答を暗号化する | `introspection_encrypted_response_alg` / `enc` を設定したクライアントが `Accept: application/token-introspection+jwt` で問い合わせたとき、署名した JWT を暗号化して返す |
| F-13 | RS が暗号化したトークンを検証できる | `JwtVerifier::builder(...).decryption_keys(...)` を設定すると、JWE のトークンを復号してから今までどおり検証する。設定しなければ JWE を拒否する |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 依存 | 新しい crate を足さない。`aes`（0.9、aes-gcm の依存としてロック済み）を直接の依存にすること、`p256` の `ecdh` feature と `aes-gcm` を `komainu-jose` で有効にすること、`aes` と `aes-gcm` の `zeroize` feature（鍵スケジュールを Drop で消す。`zeroize` はロック済み）を有効にすることは許す | `Cargo.lock` に新しい `name =` が増えないこと |
| N-2 | 秘密の扱い | CEK、共有秘密、秘密鍵は `zeroize` で消す。復号の失敗理由（タグ不一致、鍵の展開失敗、RSA の復号失敗）は外から区別できない 1 種類のエラーにする | 単体テストでエラーが同じ値であること |
| N-3 | 入力の上限 | `decrypt` は 1 MiB を超える入力を解析前に拒否する。VCI の要求は既存の `MAX_BODY_BYTES` に従う | 単体テスト |
| N-4 | 互換 | 暗号化を設定しない利用者の動作は変わらない（応答、メタデータの JSON、トークン） | 既存のテストが通る。例外は、置き換えるテストの一覧（[as-encryption.md](as-encryption.md) の「トークンの長さの上限」にある表。`crates/vci/tests/metadata.rs` の 1 つと、発行の上限を 15360 にするための `crates/application/tests/jwt_access_token.rs` の 3 つ、`crates/domain/src/shared/token.rs` の `validation` の、計 5 つ）に載せたものだけで、それぞれ表の置き換え先のテストで同じ内容を確かめる。ほかの既存テストは変えずに通る |
| N-5 | ECDH の安全 | 受け取った `epk` は曲線上の点であることを確かめ、無限遠点を拒否する（invalid curve 攻撃） | 単体テスト |
| N-6 | トークンの長さ | 受け取り側の上限（`OpaqueToken`、`JwtVerifier`、`IntrospectionVerifier` の既定）を 8192 バイトから 16384 バイトに上げる。発行するアクセストークンの上限は 15360 バイト（16384 − 1024）で、暗号化したものもしないものも、超えたら発行しない（500 `server_error`）。フォームの本文の上限 16384 は変えないので、発行したトークンは必ず Revocation と Introspection に送れる。DPoP の証明と VCI の proof の上限（`jws::DEFAULT_MAX_TOKEN_LEN`、8192）は変えない | 受け取り側は 16384 バイトが通り 16385 バイトが拒否され、発行側は 15360 バイトが通り 15361 バイトが 500 になるテスト。DPoP と proof の既存の長さのテストが変えずに通る |

### 2.5 前提と制約

- Rust 2024、MSRV と依存の版はワークスペースの `Cargo.toml` に従う。依存の足し方は [jose-jwe.md](jose-jwe.md) の「実装メモ」に書く。`rsa` 0.10（`oaep` を持つ）、`p256` 0.14、`aes-gcm` 0.11、`aes` 0.9、`sha2` 0.11。
- 0.x のアルファなので、公開 API とトレイトの破壊的変更は CHANGELOG に書けば許す（`UnitOfWork` への追加など）。
- DB のマイグレーションはスキーマを変えるタスクごとに 1 本にする（既存の最後は `0021_extension_client_authentication.sql`）。`0022_credential_key_request_encryption.sql`（T3）、`0023_resource_servers.sql`（T5）、`0024_access_token_jti.sql`（T6）、`0025_client_introspection_encryption.sql`（T7）。各タスクはファイルを作り、`crates/adapter-postgres/src/lib.rs` の `Migrator::with_migrations` の列に `Migration::new(<番号>, ..)` を番号順に足す。4 本は別のテーブル（`credential_signing_keys` は T3、`resource_servers` は T5、`access_tokens` は T6、`clients` は T7 だけ）を変えるので、マージの順が番号と違っても結果は同じ（sqlx はまだ適用していない版を適用する）。`lib.rs` の列の衝突は番号順に並べて解く。
- `jwks_uri` の取得は既存の `JwksFetcher` port（SSRF 対策ずみ）を使う。
- 利用者に見える変更は、その変更をしたタスク（T1〜T7）が自分の分を `CHANGELOG.md` の `[Unreleased]` に書く（§6 の各タスクの「CHANGELOG」）。`docs/` の文書の更新は T8 がまとめて行う。

## 3. 全体構成

```mermaid
graph TD
  jose["komainu-jose::jwe"]
  vci["komainu-vci（要求の復号・応答の暗号化・メタデータ）"]
  app["komainu-application（発行者鍵の新用途、RS 登録簿、トークンと Introspection の暗号化）"]
  pg["komainu-adapter-postgres（0022〜0025、RS 登録簿のリポジトリ）"]
  http["komainu-http（Introspection の応答、AS メタデータ）"]
  rs["komainu-resource-server（JwtVerifier の復号）"]
  facade["komainu（ファサード：StoreRequestDecryptionKeys）"]
  server["komainu-server（CLI、設定）"]
  vci --> jose
  app --> jose
  rs --> jose
  facade --> vci
  facade --> app
  http --> app
  server --> facade
  pg --> app
```

| コンポーネント | 責務 | 配置 | 詳細 |
|---|---|---|---|
| JWE | Compact Serialization の暗号化と復号、暗号化鍵と復号鍵の型 | `crates/jose/src/jwe/` | [jose-jwe.md](jose-jwe.md) |
| VCI の暗号化 | 要求の復号、応答の暗号化、メタデータ、復号鍵の port | `crates/vci/src/` | [vci-encryption.md](vci-encryption.md) |
| 発行者鍵の新用途 | `request-encryption` 鍵の作成・一覧・失効と、復号鍵の取り出し | `crates/application/src/credential_key/`、`crates/domain/src/credential_key/`、`crates/komainu/src/`、`crates/server/src/cli/credential_key.rs` | [vci-encryption.md](vci-encryption.md) §発行者鍵ストア |
| RS 登録簿とトークンの暗号化 | RS の登録と鍵の解決、アクセストークンと Introspection 応答の暗号化 | `crates/domain/src/resource_server/`、`crates/application/src/{admin,token,encryption}/`、`crates/adapter-postgres/`、`crates/http/`、`crates/server/` | [as-encryption.md](as-encryption.md) |
| RS の復号 | `JwtVerifier` が JWE を復号する | `crates/resource-server/src/jwt/` | [as-encryption.md](as-encryption.md) §JwtVerifier |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| JWE の実装 | `komainu-jose` に自作（RustCrypto の部品を組む） | 鍵の型（`SigningKey` と同じ設計）と揃えられ、依存を増やさない | `josekit`（OpenSSL 依存）、`jose-jwe`（未成熟） |
| ECDH | `p256::ecdh`（feature `ecdh`） | すでに依存している | `ring` |
| AES-KW | `aes` の `Aes128`/`Aes256` で RFC 3394 を実装 | `aes-kw` crate は新しい依存になる | `aes-kw` |
| RSA-OAEP | `rsa::Oaep` と `sha2::Sha256` | 既存の依存。0.10 は定数時間の `crypto-bigint` を使う | `RSA1_5`（Bleichenbacher） |
| RS の鍵 | DB の登録簿 | 運用中に増減でき、監査に残る（grill で決定） | サーバー設定のファイル、クライアントごとの鍵 |

### 3.2 主要な流れ

**暗号化した Credential Request と Response**

```mermaid
sequenceDiagram
  participant W as Wallet
  participant M as メタデータ
  participant E as CredentialEndpoint
  participant K as DecryptionKeySource
  W->>M: GET /.well-known/openid-credential-issuer
  M->>K: keys()
  M-->>W: credential_request_encryption.jwks ほか
  W->>E: POST credential（Content-Type: application/jwt、JWE）
  E->>K: keys()
  E->>E: kid で鍵を選び復号、JSON として解析
  E->>E: 証明の検証・発行（今までどおり）
  E-->>W: 200 application/jwt（credential_response_encryption.jwk で暗号化）
```

**暗号化したアクセストークン**

1. トークンエンドポイントがクライアントを認証して UoW を開き、グラントの処理が audience を決める（今までどおり）。
2. `issue_tokens` から呼ぶ `issue_access_jwt`（非同期に変える）が、同じ UoW で `resource_servers().find_many(&audiences)` を呼ぶ。1 件もなければ署名だけ、audience が 1 件でそれが登録ずみなら暗号化、登録ずみの RS を含み audience が 2 件以上なら `invalid_target`。
3. 署名した JWT を、`EncryptionKeyResolver::key_for` で得た RS の鍵で暗号化する。`jwks_uri` の取得は UoW の中で、既存の `JwksFetcher`（タイムアウトつき）とキャッシュで行う（`private_key_jwt` のクライアントの `jwks_uri` と同じ扱い）。暗号化はアクセストークンのハッシュを保存する前に行い、保存するハッシュは JWE の文字列から取る。
4. 鍵の取得や暗号化に失敗したら、その UoW は commit せずに捨て、別の UoW で監査（`token.encryption_failed`）だけを commit して 500 `server_error` を返す（既存の `finish_rejected` と同じ形）。

型と挿入箇所の定義は [as-encryption.md](as-encryption.md) の「鍵の解決」と「アクセストークンの暗号化」だけに書く。

**暗号化した Introspection 応答**

1. 今までどおり署名した JWT を作る。
2. クライアントに `introspection_encrypted_response_alg` があれば、クライアントの `jwks` / `jwks_uri` から鍵を選んで暗号化する。
3. HTTP 層は今までどおり `application/token-introspection+jwt` で返す。

## 4. コンポーネント間の契約

### 4.1 JWE の形

すべての利用箇所で共通する。

- Compact Serialization だけ。保護ヘッダーに `alg`、`enc` を必ず入れる。`kid` は受信者の JWK に `kid` があればその値を入れる。`ECDH-ES` 系は `epk`（`kty`、`crv`、`x`、`y` だけ）を入れる。`apu` / `apv` は入れない（受け取ったものは KDF に使う）。
- AAD は `ASCII(BASE64URL(UTF8(保護ヘッダー)))`。IV は 96 ビットの乱数。
- 入れ子の JWT（アクセストークン、Introspection 応答）は `cty: "JWT"` を入れ、平文は署名した JWT のバイト列。
- VCI の要求と応答は `cty` を入れず、平文は JSON のバイト列。

### 4.2 鍵の選び方（`EncryptionKeySet::select`）

受信者の JWK Set から、次の順で 1 本を選ぶ。

1. `use` が `"enc"` か、`use` がないもの。`key_ops` があれば `"encrypt"` か `"wrapKey"` か `"deriveKey"` を含むもの。
2. `alg` があればそれが求める alg と一致するもの。`alg` がなければ、`kty` が alg に合うもの（`ECDH-ES*` は `EC`/`P-256`、`RSA-OAEP-256` は `RSA` で 2048 ビット以上）。
3. 条件を満たすものが複数なら、JWK Set の中で最初のもの。

### 4.3 error の対応

| 発生箇所 | `komainu-jose` のエラー | 返すもの |
|---|---|---|
| VCI の要求の復号 | どれでも | 400 `invalid_encryption_parameters` |
| VCI の応答の暗号化（Wallet の鍵が不正） | どれでも | 400 `invalid_encryption_parameters` |
| アクセストークンの暗号化 | 鍵が見つからない、取得できない、暗号化に失敗、JWE が 15360 バイトを超える | 500 `server_error`。本体の UoW は commit せず、別の UoW で監査 `token.encryption_failed`（`reason` は `no_fetcher`、`fetch_failed`、`invalid_jwks`、`no_key`、`encryption_failed`、`too_long`）を残す。`tracing::error!` に RS の URI と理由 |
| アクセストークンの発行（暗号化しない） | JWS が 15360 バイトを超える | 500 `server_error`。今の 8192 超えと同じく監査は残さず、何も保存しない |
| Introspection 応答の暗号化 | 鍵が見つからない、取得できない、暗号化に失敗 | 500 `server_error`。`tracing::error!` にクライアント ID と理由。監査には残さない（Introspection の応答は監査しない既存の扱いに合わせる。既存の監査 `token_introspection.not_allowed` は呼び出し元の権限の問題で、こちらは運用者の設定の問題なのでログで足りる） |
| `JwtVerifier` | どれでも | `invalid_token`（既存と同じ） |

新しく足すエラーの変種（既存の変種は変えない）:

| 型 | 変種（新規） | `Display` / 文字列 | 定義 |
|---|---|---|---|
| `komainu_jose::JoseError` | `DecryptionFailed` | `decryption failed` | [jose-jwe.md](jose-jwe.md) |
| `komainu_application::CredentialKeyError` | `UnsupportedUsage(CredentialKeyUsage)` | `{usage} is not supported by this operation`（例 `request-encryption is not supported by this operation`） | [vci-encryption.md](vci-encryption.md) |
| `komainu_application::CredentialKeyError` | `CertificateNotUsed` | `this key does not use a certificate` | 同上 |
| `komainu_vci::MetadataError` | `ResponseEncryptionWithoutRequestEncryption`、`EmptyEncryptionValues(&'static str)` | vci-encryption.md のとおり | 同上 |
| `komainu_vci::DecryptionKeyError`（新しい型） | `Unavailable(String)` | `decryption keys are unavailable: {0}` | 同上 |
| `komainu_application::InvalidTargetReason` | `EncryptionRequiresSingleAudience` | `error_description`: `a resource that requires encrypted access tokens must be the only resource` | [as-encryption.md](as-encryption.md) |
| `komainu_application::AuditKind` | `TokenEncryptionFailed`、`ResourceServerRegistered`、`ResourceServerUpdated`、`ResourceServerRemoved` | `token.encryption_failed`、`resource_server.registered`、`resource_server.updated`、`resource_server.removed` | 同上 |

既存の `JoseError` の変種（`Malformed`、`UnsupportedAlgorithm`、`UnsupportedHeader`、`KeyNotFound`、`AlgorithmMismatch`、`InvalidKey`、`KeyGeneration`、`Encoding` など）はそのまま使う。`InvalidTargetReason` と `AuditKind` は `#[non_exhaustive]` でないので、変種の追加は破壊的変更として CHANGELOG に書く。

### 4.4 データベース

スキーマを変えるタスクごとに 1 本のマイグレーションを足す（§2.5）。詳細は各コンポーネントのファイル。

| ファイル | タスク | 変更 |
|---|---|---|
| `0022_credential_key_request_encryption.sql` | T3 | `credential_signing_keys.usage` の `CHECK` に `'request-encryption'` を足し、`request-encryption` の行は証明書を持たない `CHECK` を足す |
| `0023_resource_servers.sql` | T5 | `resource_servers` テーブルを作る |
| `0024_access_token_jti.sql` | T6 | `access_tokens` に `jti text NULL`（1〜255 バイト）を足す。既存の行は NULL のまま |
| `0025_client_introspection_encryption.sql` | T7 | `clients` に `introspection_encrypted_response_alg text NULL` と `introspection_encrypted_response_enc text NULL` を足し、両方 NULL か両方非 NULL の `CHECK` を付ける。`clients_keys_check`（0004 / 0019）は secret 認証のクライアントの keys を禁じているので、暗号化を設定したクライアントだけ keys を持てるように作り直す |

## 5. コンポーネント詳細

- [jose-jwe.md](jose-jwe.md): `komainu-jose::jwe`
- [vci-encryption.md](vci-encryption.md): VCI の暗号化と、発行者鍵ストアの `request-encryption`
- [as-encryption.md](as-encryption.md): RS 登録簿、アクセストークンと Introspection 応答の暗号化、`JwtVerifier`

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
  T1 --> T3
  T2 --> T4
  T3 --> T4
  T1 --> T5
  T5 --> T6
  T1 --> T7
  T5 --> T7
  T6 --> T7
  T4 --> T8
  T6 --> T8
  T7 --> T8
```

各タスクに共通の決まり:

- CHANGELOG: 利用者に見える変更をしたタスクが、自分の分を `CHANGELOG.md` の `[Unreleased]` に書く（各タスクの「CHANGELOG」）。T8 は `docs/` と `site/` だけを扱う。
- 検証の feature: `pg-tests` を持つのは `komainu-adapter-postgres`、`komainu-vci`、`komainu-server`、`komainu-status-list` だけ。持たないパッケージに `--features pg-tests` を付けるとエラーになるので、`-p` で選ぶときはパッケージごとにコマンドを分ける（`--workspace` のときは CLAUDE.md のとおり付けてよい）。`required-features` のあるテストは、その feature を付けないと黙って飛ばされるので、各タスクの検証は `--all-features` か必要な feature を明示する。
- どのタスクも最後に、CLAUDE.md の 4 つ（`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run --workspace --features pg-tests`、`cargo test --doc --workspace --features pg-tests`）を通す。下の「検証」はその前に回す、タスクに絞ったもの。

### T1. `komainu-jose` の JWE

- 依存: なし
- 対象: `Cargo.toml`（ワークスペースの依存には `aes = "0.9"` だけを足す）、`crates/jose/Cargo.toml`（`aes`、`aes-gcm` と、`p256 = { workspace = true, features = ["ecdh"] }`。`ecdh` は jose の中だけで有効にし、ワークスペースの `p256` の行は変えない）、`crates/jose/src/jwe/`（`mod.rs`、`algorithm.rs`、`key.rs`、`kdf.rs`、`keywrap.rs`、`content.rs`）、`crates/jose/src/lib.rs`、`crates/jose/src/error.rs`、`crates/jose/tests/jwe.rs`
- 内容: [jose-jwe.md](jose-jwe.md) のすべて。F-1、F-2、N-1〜N-3、N-5
- 完了条件: jose-jwe.md の受け入れ条件がテストで通る
- CHANGELOG: `Added` に `komainu_jose::jwe`、`Changed` に `JoseError` の変種の追加（README §4.3）
- 検証: `cargo nextest run -p komainu-jose --all-features`、`cargo clippy -p komainu-jose --all-targets --all-features -- -D warnings`、`cargo test --doc -p komainu-jose --all-features`

### T2. VCI の暗号化

- 依存: T1
- 対象: `crates/vci/src/future.rs`（新規、`BoxFuture`）、`crates/vci/src/offer/mod.rs`（`BoxFuture` の再公開を消す）、`crates/vci/src/offer/store.rs`（`BoxFuture` の定義を消す）、`crates/vci/src/encryption.rs`（新規）、`crates/vci/src/metadata.rs`、`crates/vci/src/credential/{endpoint.rs,request.rs,deferred.rs}`、`crates/vci/src/lib.rs`（`mod future;`、`BoxFuture` を cfg なしで再公開、`encryption` の再公開）、`crates/vci/Cargo.toml`（`[[test]] name = "encryption"`、`required-features = ["credential-endpoint"]`）、`crates/vci/tests/{metadata.rs,credential.rs,deferred.rs}`、`crates/vci/tests/encryption.rs`（新規）
- 内容: [vci-encryption.md](vci-encryption.md) の「VCI」の章。F-3〜F-7
- 完了条件: vci-encryption.md の VCI の受け入れ条件がテストで通る。既存の vci のテストが通る（N-4。置き換えるのは `into_response_has_the_same_headers_and_body` だけ）。`BoxFuture` の確かめ方（vci-encryption.md）の 4 つの `cargo check` が通る
- CHANGELOG: `Added` に Credential Request と Credential Response の暗号化、`Changed`（破壊的）に `CredentialIssuerMetadata` の `Eq` と `IntoResponse` の削除、`parse_deferred` のシグネチャ、`komainu_vci::BoxFuture` が `credential-offer` なしでも使えること
- 検証: `cargo nextest run -p komainu-vci --all-features`（`credential`、`deferred`、`encryption` は `credential-endpoint`、`postgres` は `pg-tests` が要るため。Docker が要る）、`cargo check -p komainu-vci --no-default-features`、`cargo check -p komainu-vci --no-default-features --features credential-offer`、`cargo check -p komainu-vci --no-default-features --features credential-endpoint`、`cargo clippy -p komainu-vci --all-targets --all-features -- -D warnings`、`cargo test --doc -p komainu-vci --all-features`

### T3. 発行者鍵ストアの `request-encryption`

- 依存: T1
- 対象: `crates/domain/src/credential_key/key.rs`、`crates/application/src/credential_key/{mod.rs,error.rs}`、`crates/adapter-postgres/migrations/0022_credential_key_request_encryption.sql`（新規）、`crates/adapter-postgres/src/lib.rs`（`Migrator` への登録）、`crates/adapter-postgres/src/credential_signing_key.rs`、`crates/testkit/src/conformance/{cases.rs,fixtures.rs}`（`request-encryption` の行の保存と読み戻し）、関係するテスト
- 内容: [vci-encryption.md](vci-encryption.md) の「発行者鍵ストア」の章のうち、ドメインとアプリケーションと DB。F-8 のうち鍵の作成・一覧・失効・取り出し
- 完了条件: 同章の受け入れ条件（ストア側）がテストで通る。適合テストがメモリと PostgreSQL の両方で通る
- CHANGELOG: `Added` に `CredentialKeyUsage::RequestEncryption` と、そのための管理 API
- 検証: `cargo nextest run -p komainu-domain -p komainu-application -p komainu-testkit`、`cargo nextest run -p komainu-adapter-postgres --features pg-tests`

### T4. ファサードとサーバーへの VCI の接続

- 依存: T2、T3
- 対象: `crates/komainu/src/request_decryption.rs`（新規）、`crates/komainu/src/lib.rs`、`crates/komainu/tests/credential_keys.rs`、`crates/komainu/examples/` のうち VCI のもの、`crates/server/src/cli/credential_key.rs`、`crates/server/tests/credential_key.rs`
- 内容: `StoreRequestDecryptionKeys` と CLI の `--usage request-encryption`（`--subject` の検査、出力、終了コードの表）。F-7、F-8
- 完了条件: 同章の受け入れ条件（ファサードと CLI）が通る
- CHANGELOG: `Added` に `StoreRequestDecryptionKeys` と `credential-key create --usage request-encryption`、`Changed` に `--subject` を省いたときのメッセージ
- 検証: `cargo nextest run -p komainu --all-features`（`credential_keys` は `required-features = ["http", "std", "mso-mdoc", "test-util"]`）、`cargo nextest run -p komainu-server --features pg-tests`、`cargo clippy -p komainu -p komainu-server --all-targets --all-features -- -D warnings`

### T5. RS 登録簿と鍵の解決

- 依存: T1
- 対象:
  - ドメイン: `crates/domain/src/resource_server/`（新規）、`crates/domain/src/shared/jwe.rs`（新規、共通の型）、`crates/domain/src/lib.rs`
  - ポート: `crates/application/src/port/repository.rs`（`ResourceServerRepository`）、`crates/application/src/port/store.rs`（`UnitOfWork::resource_servers`）
  - 管理と監査: `crates/application/src/admin/resource_server.rs`（新規）、`crates/application/src/admin/mod.rs`、`crates/application/src/audit.rs`（`ResourceServer*`）
  - 鍵の解決: `crates/application/src/encryption/`（新規。`EncryptionKeyResolver`、`jose_alg`、`jose_enc`）、`crates/application/src/lib.rs`（`EncryptionKeyResolver` の再公開）、`crates/application/src/deps.rs`（`Dependencies::encryption_keys`）と `Dependencies` を作る箇所すべて（`crates/komainu/src/builder.rs`、`crates/testkit/src/env.rs`、`crates/adapter-postgres/tests/postgres.rs`、`crates/http/tests/revoke.rs`、`crates/application/tests/common/mod.rs`）
  - 保存: `crates/adapter-postgres/migrations/0023_resource_servers.sql`（新規）、`crates/adapter-postgres/src/lib.rs`（`Migrator` への登録）、`crates/adapter-postgres/src/resource_server.rs`（新規）、`crates/adapter-postgres/src/uow.rs`、`crates/testkit/src/store.rs`（`InMemoryUnitOfWork`）、`crates/testkit/tests/in_memory_conformance.rs`（`BrokenUow`）、`crates/testkit/src/conformance/{cases.rs,fixtures.rs}`
  - CLI: `crates/server/src/cli/resource_server.rs`（新規）、`crates/server/src/cli/mod.rs`（`Command` と `AdminCommand`）、`crates/server/src/lib.rs`（振り分け）、`crates/server/src/cli/output.rs`、`crates/server/tests/`
- 内容: [as-encryption.md](as-encryption.md) の「共通の型」「RS 登録簿」「鍵の解決」の章。F-9
- 完了条件: 「RS 登録簿」の受け入れ条件と CLI の終了コードの表がテストで通る。`EncryptionKeyResolver` の単体テスト（`jwks` の選択、`jwks_uri` のキャッシュと最短再取得間隔、フェッチャーなしで `NoFetcher`）と `jose_alg` / `jose_enc` の全変種の対応のテストが通る。適合テストがメモリと PostgreSQL の両方で通る
- CHANGELOG: `Added` に RS 登録簿（管理 API、`resource-server` CLI、監査 `resource_server.*`）、`Changed`（破壊的）に `UnitOfWork::resource_servers`、`Dependencies::encryption_keys`、`AuditKind` の変種の追加
- 検証: `cargo nextest run -p komainu-domain -p komainu-application -p komainu-testkit -p komainu-http -p komainu`、`cargo nextest run -p komainu-adapter-postgres -p komainu-server --features pg-tests`

### T6. アクセストークンの暗号化と `JwtVerifier`

- 依存: T5
- 対象:
  - 発行: `crates/application/src/token/mod.rs`（`issue_tokens` と `issue_access_jwt` のシグネチャ、`IssueError`、`IssuedAccessJwt`、呼び出し 6 か所、`:631-636` の `peek_unverified` を消して保存した jti を使う）、`crates/application/src/token/access_jwt.rs`（`MAX_ISSUED_ACCESS_TOKEN_LEN = 15360`）、`crates/application/src/token/extension.rs`（`issue_tokens` の呼び出し）、`crates/application/src/token/error.rs`（`InvalidTargetReason::EncryptionRequiresSingleAudience`）、`crates/application/src/audit.rs`（`TokenEncryptionFailed`）
  - jti の保存: `crates/domain/src/token/access_token.rs`（`AccessToken::with_jti` / `jti`、`AccessTokenRecord::jti`）、`crates/adapter-postgres/migrations/0024_access_token_jti.sql`（新規）、`crates/adapter-postgres/src/lib.rs`（`Migrator` への登録）、`crates/adapter-postgres/src/access_token.rs`、`crates/testkit/src/conformance/cases.rs`
  - HTTP: `crates/http/src/oauth_error.rs`（`error_description` とそのテスト）
  - 長さの上限: `crates/domain/src/shared/token.rs`、`crates/resource-server/src/lib.rs`（`DEFAULT_MAX_ACCESS_TOKEN_LEN`）、`crates/resource-server/src/jwt/verifier.rs`（`:86` の既定値、`:201` の rustdoc「Default 8192」）、`crates/resource-server/src/introspection/{verifier.rs,mod.rs}`、`crates/komainu/src/builder.rs`（doc）、`crates/application/tests/jwt_access_token.rs`（置き換えるテストの表のとおり）。`crates/jose/src/jws.rs` は変えない
  - 検証器: `crates/resource-server/src/jwt/`、`crates/resource-server/src/lib.rs`（`#[cfg(feature = "jwt")]` の再公開）、`crates/resource-server/tests/jwt_verify.rs`
  - 結合テスト: `crates/application/tests/`（グラントごとの暗号化、監査、ロールバック、キャッシュ、長さの境界、jti）、`crates/komainu/Cargo.toml`（dev-dependencies の `komainu-resource-server` と `[[test]] encrypted_access_token`）、`crates/komainu/tests/encrypted_access_token.rs`（新規）
- 内容: [as-encryption.md](as-encryption.md) の「アクセストークンの暗号化」と「JwtVerifier」の章。F-10、F-11、F-13、N-6
- 完了条件: 同章の受け入れ条件（受け取り側 16384 / 16385、発行側 15360 / 15361 の境界値、DPoP と proof の上限が 8192 のまま、Introspection の `jti`）が通る。AS が出した暗号化トークンを `JwtVerifier` が受け入れる結合テストが通る。`cargo check -p komainu-resource-server --no-default-features --features introspection` が通る
- CHANGELOG: `Added` に アクセストークンの暗号化、`JwtVerifierBuilder::decryption_keys` / `decryption_enc`、`DEFAULT_MAX_ACCESS_TOKEN_LEN`、`Changed` に 長さの上限（受け取り側 16384、発行側 15360）、Introspection の `jti` を保存した値から返すこと（移行前のトークンは `jti` を出さない）、`Changed`（破壊的）に `InvalidTargetReason` と `AuditKind` の変種の追加、`AccessTokenRecord::jti`
- 検証: `cargo nextest run -p komainu-domain -p komainu-application -p komainu-testkit -p komainu-http`、`cargo nextest run -p komainu-resource-server --all-features`（`jwt_verify` は `jwt`、`introspection_*` は `introspection`、`dpop` は `dpop` が要る）、`cargo nextest run -p komainu --all-features`、`cargo nextest run -p komainu-adapter-postgres -p komainu-vci --features pg-tests`（vci は proof の上限が変わらないことの確認）

### T7. Introspection 応答の暗号化

- 依存: T1、T5（鍵の解決）、T6（どちらも `crates/application/src/token/mod.rs` と `crates/application/src/audit.rs` を変えるので、T6 の後に載せる）
- 対象: `crates/domain/src/client/client.rs`、`crates/application/src/token/mod.rs`（`introspect_jwt`。変換は `jose_alg` / `jose_enc`）、`crates/application/src/admin/mod.rs`、`crates/application/src/registration/validate.rs` と `crates/application/src/client_metadata/document.rs`（DCR と CIMD で `None`）、`crates/adapter-postgres/migrations/0025_client_introspection_encryption.sql`（新規）、`crates/adapter-postgres/src/lib.rs`（`Migrator` への登録）、`crates/adapter-postgres/src/client.rs`、`crates/testkit/src/store.rs`、`crates/testkit/src/conformance/{cases.rs,fixtures.rs}`、`crates/http/src/{metadata.rs,state.rs}`、`crates/server/src/cli/{client.rs,output.rs}`、関係するテスト
- 内容: [as-encryption.md](as-encryption.md) の「Introspection 応答の暗号化」の章。F-12
- 完了条件: 同章の受け入れ条件が通る。適合テストがメモリと PostgreSQL の両方で通る
- CHANGELOG: `Added` に Introspection 応答の暗号化（`client create` / `client update` の 2 つのオプション、AS メタデータの 2 項目）
- 検証: `cargo nextest run -p komainu-domain -p komainu-application -p komainu-testkit -p komainu-http`、`cargo nextest run -p komainu-adapter-postgres -p komainu-server --features pg-tests`

### T8. 文書とサイト

- 依存: T4、T6、T7
- 対象: `docs/` のうち VCI・発行者鍵・トークン・Introspection・RS・CLI を説明するもの、`docs/design/tokens/README.md` の §2（「JWE はしない」「サーバー全体のリソースの登録簿を持たない」を、本書への参照つきの記述に直す）と `:47` の 8192、`docs/design/core/README.md:227` の 8192、`docs/design/README.md` のロードマップ、#36 のチェックリストに対応する文書があればそれ、`site/` で生成元が変わるもの。`CHANGELOG.md` は扱わない（T1〜T7 が書いたものの表記をそろえるだけ）
- 内容: 利用者向けの説明（設定例、CLI、鍵の交換の手順、対応する alg と enc、`request-encryption` の鍵の alg は `ECDH-ES` であること、トークンの長さの上限（受け取り側 16384、発行側 15360）とフォームの上限 16384 の関係、`Authorization: Bearer` に 15 KiB 近い値が入りうるので HTTP/2 の `SETTINGS_MAX_HEADER_LIST_SIZE` や前段のプロキシ（nginx の `large_client_header_buffers` など）のヘッダーの上限に注意すること、移行前のアクセストークンは Introspection で `jti` を出さないこと、やらないこと）
- 完了条件: `cargo test --doc --workspace --features pg-tests` が通り、`cd site && npm ci && npm run build && npm run check:links` が通る
- 検証: 上のコマンド

## 7. 未決事項

なし。
