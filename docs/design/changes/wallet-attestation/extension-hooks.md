# 拡張点の口

- 責務: `ExtensionClientAuth` に、追加の方式名、AS メタデータへの寄与、jti の記録の依頼、検証済み DPoP の鍵、
  新しい拒否の種類を足し、コア（application と http）がそれを扱う。Wallet Attestation 固有の処理は持たない。
- 配置: `crates/application/src/token/`、`crates/application/src/capabilities.rs`、
  `crates/application/src/port/repository.rs`、`crates/adapter-postgres/`、`crates/http/src/`
- 関連要件: F-1、F-5、F-6、F-7、F-8、F-9、F-11、N-4、N-5

## 公開インターフェース

### `ExtensionClientAuth`（`crates/application/src/token/extension.rs`）

既存のメソッドは変えず、次を足す・変える。

```rust
/// Further `token_endpoint_auth_method` values this extension verifies, besides `method()`.
/// Each must follow the same rules as `method()` (not built-in, not registered twice).
fn additional_methods(&self) -> Vec<String> { Vec::new() }

/// The method names to list in the `*_auth_methods_supported` metadata. Default: `method()` then
/// `additional_methods()`. Each must be one of those (others fail `validate_extensions`).
/// Lets an extension keep accepting a method it no longer advertises.
fn advertised_methods(&self) -> Vec<String> {
    std::iter::once(self.method().to_owned()).chain(self.additional_methods()).collect()
}

/// Members added to the authorization server metadata. `issuer` has no trailing `/`.
/// A member name must not be in `RESERVED_METADATA_MEMBERS` nor be returned by another extension.
fn metadata(&self, issuer: &str) -> serde_json::Map<String, serde_json::Value> { Default::default() }

/// Changed: returns `ClientAuthVerified` instead of `()`.
fn verify<'a>(&'a self, request: ClientAuthRequest<'a>)
    -> BoxFuture<'a, Result<ClientAuthVerified, ClientAuthRejection>>;
```

`metadata` は `issuer` だけで決まる値を返す（呼ぶたびに同じ値）。build 時に検査のため一度呼ぶ。

### `ClientAuthRequest<'a>`（`#[non_exhaustive]`）

| フィールド | 型 | 意味 |
|---|---|---|
| `method` | `&'a str` | 新規。クライアントの登録済みの方式名（`method()` か `additional_methods()` のどれか） |
| `dpop_jkt` | `Option<&'a Jkt>` | 新規。トークンエンドポイントで、コアが検証した DPoP Proof の JWK Thumbprint（RFC 7638、base64url）。Proof がないとき、トークン以外のエンドポイントでは `None` |
| 既存 | | `client`、`presented`、`endpoint`、`issuer`、`endpoint_url`、`now` は変えない |

`Debug` は既存どおり derive してよい（`dpop_jkt` は秘密ではない）。

### `ClientAuthVerified`（新規、`#[non_exhaustive]`、`Debug`、`Default`）

```rust
impl ClientAuthVerified {
    pub fn new() -> Self;
    /// Asks the core to record `jti` as used until `expires_at` (replay protection).
    /// `jti` must be 1 to 255 bytes.
    pub fn with_used_jti(self, jti: String, expires_at: OffsetDateTime) -> Self;
    /// The JWK Thumbprint (RFC 7638) of the key that proved possession for this client
    /// instance. Refresh tokens issued on this authentication are bound to it, and a refresh
    /// must authenticate with the same key.
    pub fn with_instance_key(self, jkt: Jkt) -> Self;
}
```

### `ClientAuthRejection`（`#[non_exhaustive]`）に足す変種

```rust
/// The client must put a fresh challenge into its proof. `challenge` is sent back in the
/// `OAuth-Client-Attestation-Challenge` header. The response is 400 `use_attestation_challenge`.
#[error("use_attestation_challenge")]
UseChallenge { challenge: String },
/// The client must get a fresh attestation. 400 `use_fresh_attestation`.
#[error("use_fresh_attestation")]
UseFreshAttestation,
/// The credentials could not be checked now (a dependency failed). 503
/// `temporarily_unavailable`. `reason` is audited and logged.
#[error("client authentication unavailable: {reason}")]
Unavailable { reason: &'static str },
```

`UseChallenge` の `Debug` は challenge の値を出さない（手で実装するか、値を `Redacted` で包む）。

### `TokenError`（`crates/application/src/token/error.rs`）に足す変種

```rust
#[error("use_attestation_challenge")]
UseAttestationChallenge { challenge: String },
#[error("use_fresh_attestation")]
UseFreshAttestation,
```

`code()` はそれぞれ `"use_attestation_challenge"`、`"use_fresh_attestation"`。

### `AssertionKind`（`crates/application/src/port/repository.rs`）

`ExtensionClientAuthentication` を足す。`as_str()` は `"extension_client_authentication"`。

### `RESERVED_METADATA_MEMBERS`（`crates/application/src/capabilities.rs`、`pub const &[&str]`）

komainu の AS メタデータが出しうるメンバー名をすべて並べる（`AuthorizationServerMetadata` の全フィールドの
シリアライズ名、`signed_metadata`、`op_policy_uri`、`op_tos_uri` など）。

### `TokenService`

```rust
/// The metadata members of the registered extensions, in registration order.
pub fn extension_metadata(&self, issuer: &str) -> serde_json::Map<String, serde_json::Value>;
```

## データ

マイグレーション `crates/adapter-postgres/migrations/0021_extension_client_authentication.sql`:

```sql
ALTER TABLE used_assertions DROP CONSTRAINT used_assertions_kind_check;
ALTER TABLE used_assertions ADD CONSTRAINT used_assertions_kind_check
    CHECK (kind IN ('client_authentication', 'authorization_grant', 'dpop_proof',
                    'extension_client_authentication'));
ALTER TABLE refresh_tokens ADD COLUMN instance_jkt TEXT NULL;
```

postgres の adapter とメモリの実装（testkit など）が kind の文字列と Refresh Token の列を読み書きしていれば、
新しい kind と `instance_jkt` を足す（`dpop_jkt` の扱いを手本にする）。

## 振る舞い

### 登録時の検査（`validate_extensions`）

- `additional_methods()` の各名前は `method()` と同じ規則で検査する（組み込みの方式名、他の拡張の方式名、
  同じ拡張の中での重複は `InvalidExtension`）。
- `metadata("https://issuer.invalid")` の各メンバー名が `RESERVED_METADATA_MEMBERS` にあるか、
  他の拡張のメンバー名と重なれば `InvalidExtension { reason: "metadata member collides" }`。

### 方式の照合（`authenticate_extension`）

- クライアントの `auth_method()` が拡張の `method()` か `additional_methods()` のどれかなら通す。違えば
  既存どおり `method_mismatch`。
- 方式名のレジストリ（`AuthMethodRegistry`）は、追加の方式名も同じ拡張に対応づける。クライアント登録
  （動的登録の `registration/validate.rs`、管理 API の `admin/checks.rs::check_enabled`）で受け付ける方式名にも追加の方式名を含める。
  メタデータの `*_auth_methods_supported` には `advertised_methods()` を出す（順序は登録順、各拡張の中では
  `advertised_methods()` の順）。

### DPoP の受け渡し

- `TokenService::exchange` は `check_dpop_proof` の結果（`Option<Jkt>`）を `authenticate_client` に渡し、
  拡張の認証では `ClientAuthRequest::dpop_jkt` に入れる。PAR、revoke、introspect は `None`。
- 組み込みの方式の認証は `dpop_jkt` を使わない。

### 検証後の jti の記録

- `verify` が `Ok(verified)` を返し、`with_used_jti` があれば、`private_key_jwt`
  （`crates/application/src/token/mod.rs:970` 付近）と同じく**別の UoW を begin して**
  `UsedAssertion { kind: ExtensionClientAuthentication, issuer: <client_id>, jti, expires_at }` を記録し、
  **commit してから**要求の UoW を開く。要求が後で失敗しても記録は残る（再送できない）。
- jti が空か 256 バイト以上なら `reject("invalid_jti")`。`RecordOutcome::Replayed` なら `reject("replayed")`。
  `issuer` は `client_id`（製品の全インスタンスで共有）なので、jti の一意性は製品の単位になる。PoP の jti は
  ランダムな値なので衝突は問題にしない。

### UoW と verify

`verify` は HTTP の取得（Status List、最大 5 秒）を含みうるので、DB のトランザクションを握ったまま await しない。
`authenticate_extension` を次の順にする。

1. UoW を begin してクライアントを `find`、有効性と方式を確かめ、UoW を捨てる（読むだけ）。
2. `verify` を await する。
3. jti があれば記録の UoW を begin → 記録 → commit。
4. 要求の UoW を begin し、クライアントを `find` し直す。手順 1 と同じ検査を同じ reason で繰り返す
   （消えた → `unknown_client`、無効 → `disabled`、`auth_method()` が `request.method` と違う → `method_mismatch`）。
   verify の間に管理者が変えた場合も、検証した前提が崩れたので拒否する。`(uow, client)` を返す。

### Refresh Token のインスタンス鍵の束縛

draft-12 は、attestation で認証したクライアントの Refresh Token をインスタンス鍵に束縛することを求める
（`client_id` は製品の全インスタンスで共有なので、束縛しないと別のインスタンスが使える）。

- `authenticate_client` は、拡張の認証のとき `ClientAuthVerified` の `instance_key`（`Option<Jkt>`）を呼び出し元に返す
  （戻り値に `AuthenticatedClient { uow, client, instance_key }` のような内部の型を使う。組み込みの方式は `None`）。
- ドメインの `RefreshToken` に `instance_jkt: Option<Jkt>` を足す（`crates/domain/src/token/refresh_token.rs`、
  `dpop_jkt` と同じ作り。`RefreshToken::issue` の引数と、すべて pub の `RefreshTokenRecord` に `instance_jkt` が
  増える。store を実装する外部の利用者への破壊的変更なので CHANGELOG の Changed に書く）。マイグレーション 0021 で
  `refresh_tokens.instance_jkt TEXT NULL` を足し、pg（`crates/adapter-postgres/src/refresh_token.rs` の読み書き）と
  メモリの store が読み書きする。`crates/testkit/src/conformance/cases.rs` の `RefreshTokenRecord` のリテラルを直し、
  「`instance_jkt` が往復する」ケースを足す（外部の store も conformance で気づける）。
- 発行: Refresh Token を作るとき（authorization_code、pre-authorized_code、refresh、拡張のグラントなど
  `refresh_jkt` を決めている全箇所）、`instance_jkt` に認証の `instance_key` を入れる。refresh で新しい
  Refresh Token を作るときは古いものの `instance_jkt` を引き継ぐ。
- 更新（refresh_token グラント）: 古い Refresh Token に `instance_jkt` があり、今回の認証の `instance_key` が
  それと違う（`None` を含む）なら `invalid_grant`（監査の reason は `instance_key_mismatch`）。`dpop_jkt` の確認は
  これまでどおり別に行う。
- `TokenError` には足さない（既存の `InvalidGrant` を使う）。
- 成功の監査は既存どおり。

### 拒否の変換

| `ClientAuthRejection` | 監査（失敗） | 戻り値 |
|---|---|---|
| `Invalid { reason }` | 既存どおり | `TokenError::InvalidClient { basic_attempted: false }` |
| `UseChallenge { challenge }` | reason `use_attestation_challenge` | `TokenError::UseAttestationChallenge { challenge }` |
| `UseFreshAttestation` | reason `use_fresh_attestation` | `TokenError::UseFreshAttestation` |
| `Unavailable { reason }` | reason は `reason`。`tracing::warn!` も出す | `TokenError::TemporarilyUnavailable` |
| `Failed(e)` | 既存どおり | `TokenError::Server(..)` |

監査（成功・失敗とも）の `method` は、拡張の名前（`method()`）ではなく `request.method`（クライアントの登録の方式）を使う。
`identify` の段階の失敗など、クライアントが分からないときは `method()` を使う。

### HTTP（`crates/http/src/`）

- `client_authentication_with_extensions`: 拡張のクレデンシャル名のヘッダーが 2 回以上現れたら
  `TokenError::InvalidRequest`。
- token・PAR・revoke・introspect の失敗応答:
  - `UseAttestationChallenge { challenge }` → 400、本文 `{"error":"use_attestation_challenge"}`、
    ヘッダー `OAuth-Client-Attestation-Challenge: <challenge>`（`HeaderValue` にできなければヘッダーなし）、
    `Cache-Control: no-store`。
  - `UseFreshAttestation` → 400 `{"error":"use_fresh_attestation"}`。
  - `Unavailable` 由来の 503 は既存の `TemporarilyUnavailable` の応答を使う。`crates/http/src/oauth_error.rs:53`
    付近の説明文（今は client metadata に固定）を `"The server is temporarily unable to authenticate the client."`
    のような原因を問わない文言に変える。
  - メトリクスのラベルは既存の決め方に従い、エラーコードを使う。

PAR・revoke・introspect は今 `_ =>` で残りを 500 にしているので、次の 4 か所に変種を足して明示的に写す
（足し忘れはテストで見つける。受け入れ条件に 4 エンドポイントすべてを入れる）。

| 場所 | 型 | 足す変種 | HTTP の写し方 |
|---|---|---|---|
| `crates/application/src/authorization/pushed.rs:63` `from_authentication` | `PushedAuthorizationError` | `UseAttestationChallenge { challenge: String }`、`UseFreshAttestation` | `crates/http/src/par.rs:53` 付近の `authentication_failure` で、上の token と同じ応答 |
| `crates/application/src/token/mod.rs:427` 付近（revoke） | `RevocationError` | 同じ 2 つ | `crates/http/src/revoke.rs` で同じ応答 |
| `crates/application/src/token/mod.rs:574` 付近（introspect） | `IntrospectionError` | 同じ 2 つ | `crates/http/src/introspect.rs` で同じ応答 |
| token | `TokenError` | 上の「`TokenError` に足す変種」 | `crates/http/src/token.rs` と `oauth_error.rs` |

`TokenError` の `code()` と、`crates/http/src/oauth_error.rs` の `description` の網羅的な match に、2 つの変種を足す。

### 公開の enum の互換

`TokenError`、`AssertionKind`、`PushedAuthorizationError`、`RevocationError`、`IntrospectionError` のうち
`#[non_exhaustive]` でないものには、この変更で `#[non_exhaustive]` を付ける（どのみち変種の追加で破壊的変更になるため、
今後の追加を非破壊にする）。CHANGELOG の Changed に、`ExtensionClientAuth::verify` の戻り値と、これらの enum の変種の追加と
`#[non_exhaustive]` を並べる（T6）。ワークスペース内の網羅的な match は `_` の腕を足すか、変種を足して直す。
- CORS は変えない。CORS の応答ヘッダーは public クライアントにしか付かず（`cors::public_client_id`）、
  attestation の方式は confidential だけなので効果がない。
- `AuthorizationServerMetadata` に `#[serde(flatten)] pub extensions: serde_json::Map<String, Value>` を最後に
  足し、`TokenService::extension_metadata(issuer)` で埋める。署名付きメタデータにも同じ値が入る。
- `token_endpoint_auth_methods_supported` など 3 つのリストに追加の方式名が出る（`ServerCapabilities` から）。

## エラー

| 状況 | 返すもの | 呼び出し側の扱い |
|---|---|---|
| 拡張のメタデータ名が衝突 | `InvalidExtension`（build 時） | 起動しない |
| 追加の方式名が衝突 | `InvalidExtension`（build 時） | 起動しない |
| jti が不正 | 401 `invalid_client`、監査 `invalid_jti` | 拡張の不具合 |
| jti の再送 | 401 `invalid_client`、監査 `replayed` | クライアントは新しい PoP を作る |
| 拡張のヘッダーの重複 | 400 `invalid_request` | |

## 設定

なし。

## 受け入れ条件

- 例の拡張（`crates/application/tests/extension_client_auth.rs`）が `with_used_jti` を返すと、同じ jti の
  2 回目の要求は `invalid_client` になり、監査の reason が `replayed` になる（メモリの store と pg の両方）。
- `additional_methods` に名前を足した拡張で、その名前で登録したクライアントが認証でき、メタデータの 3 つの
  リストにその名前が出る。`advertised_methods` から外した名前は、認証はできるがメタデータに出ない。組み込みの名前や他の拡張の名前を返すと build が `InvalidExtension` で失敗する。
- `metadata` が返したメンバーが `/.well-known/oauth-authorization-server` に出る。`issuer` や他の拡張と同じ名前は
  build が失敗する。
- `RESERVED_METADATA_MEMBERS` が `AuthorizationServerMetadata` の全メンバーを含むことを、http の crate のテスト
  （crate 内の単体テストなので非公開の構築もできる）で確かめる。全 `Option` を `Some`、全 `Vec` を空でない値にした
  インスタンスをシリアライズし、`extensions` 以外のキーの集合が `RESERVED_METADATA_MEMBERS` に含まれることを確かめる。
- トークンエンドポイントで DPoP Proof を付けると `dpop_jkt` にその Thumbprint が入り、付けないと `None`。
  PAR では常に `None`。
- `UseChallenge`、`UseFreshAttestation`、`Unavailable` がそれぞれ README §4.2 の HTTP 応答になる
  （token、PAR、revoke、introspect の 4 つで確かめる）。
- 例の拡張が `with_instance_key(A)` を返して発行した Refresh Token は、`with_instance_key(A)` の認証では更新でき、
  `with_instance_key(B)` や `None` では `invalid_grant` になる。組み込みの方式のクライアントの Refresh Token は
  これまでどおり（`instance_jkt` は `None`）。
- 例の拡張の `verify` が await している間、UoW が開いていない（メモリの store で begin の数を数えるか、
  verify の中で別の UoW を begin して書けることで確かめる）。
- 例の拡張が jti を返し、その後のグラントの処理が `invalid_grant` で失敗しても、同じ jti の 2 回目は `replayed` になる。
- 監査の `method` が `request.method`（追加の方式名で登録したクライアントならその名前）になる。
- 拡張のヘッダーを 2 回送ると 400 `invalid_request`。
- 既存の拡張のテストは `Ok(())` を `Ok(ClientAuthVerified::new())` に直すだけで通る。直す対象は
  `crates/application/tests/extension_client_auth.rs`、`crates/http/tests/extension.rs`、
  `crates/komainu/tests/builder.rs`（864 行と 943 行付近の 2 つの `impl ExtensionClientAuth`）。

## 実装メモ

- jti の記録の手本は `crates/application/src/token/mod.rs:973` 付近の `private_key_jwt`。
- `authenticate_client` の呼び出し元は token（`mod.rs`）、PAR（`authorization/pushed.rs`）、revoke、introspect。
- `verify` の戻り値の変更は破壊的変更。CHANGELOG の Changed に書く（T6）。
