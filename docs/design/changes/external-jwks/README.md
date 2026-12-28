# 外部の JWKS の扱い 設計書

- 状態: 実装済み
- 最終更新: 2026-12-29
- 関連: [#98](https://github.com/ryoshrimp/komainu/issues/98)、[#51](https://github.com/ryoshrimp/komainu/issues/51)、[keys](../../keys/README.md)（§4.15 以降の JOSE、§6）、[clients §4.11](../../clients/README.md#411-jwt-アサーション)、[clients §4.7](../../clients/README.md#47-取得の安全性)

## 1. 概要

外部が作った JWT と JWKS を受けるときの `komainu-jose` の規則を見直し（#98）、信頼する発行者（trusted issuer）の鍵に `jwks_uri` を許す（#51）。

今は、小数の NumericDate を拒み、JWKS に壊れた鍵が 1 つあると全体が使えず、`kid` のない JWS では候補の鍵を無制限に試す。発行者の鍵は管理者が貼り付けた JWKS だけなので、発行者が鍵を替えるたびに `komainu issuer update` が要る。

## 2. 要件

### 2.1 利用者と目的

- 外部の IdP のアサーションや software statement を受ける運用者が、IdP の鍵の交換に手で追従しなくてよい。
- 外部の発行者やクライアントの JWT と JWKS を、RFC 7517 と RFC 7519 が認める範囲で受け付ける。

### 2.2 スコープ

- やること
  - 外部の JWT の NumericDate で小数を受ける（U2）
  - `kid` のない JWS で試す鍵を 10 個までにする（U3）
  - JWKS の使えない鍵を読み飛ばす（U6）
  - 信頼する発行者の鍵に `jwks_uri` を許す。jwt-bearer グラントと、動的クライアント登録の software statement の両方で使える
- やらないこと
  - 発行者のメタデータ（RFC 8414、OpenID Connect Discovery）からの `jwks_uri` の発見
  - 登録時の `jwks_uri` の取得と、発行者の ID と URL のホストの一致の検査
  - キャッシュの TTL と再取得の間隔の設定、バックグラウンドでの更新、エントリー数の上限
  - JWE の JWKS（`EncryptionKeySet`）と JWE の復号鍵の候補の扱い（変えない）
  - Introspection 応答（RFC 7662）の JSON の `exp` など、JWT ではない時刻。整数だけのままにする
  - 自分が書く時刻（整数秒のまま）
  - `kid` のない JWS の鍵の交換への追従。再取得の引き金は「鍵が見つからない」だけなので、`kid` を付けない発行者が同じ `alg` の鍵に替えると、キャッシュが切れるまで（最大 3600 秒）`signature` で拒否が続く。取り下げた鍵も同じ時間だけ有効なままになる。クライアントの `jwks_uri` と同じ制限で、README に書く

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 小数の NumericDate を受ける | `exp`・`nbf`・`iat` が `1300819380.5`、`1.0`、`1e3` のとき、小数点以下を切り捨てた（負の無限大の向きに丸めた）秒として扱う。文字列、真偽値、`null`、`OffsetDateTime` で表せない大きさは、今までどおり各所の誤りになる |
| F-2 | `kid` のない JWS の候補を 10 個までにする | `alg` の合う鍵が 10 個なら検証する。11 個なら署名を 1 回も試さず `JoseError::TooManyKeys` になる。`kid` のある JWS は、鍵が何個でも検証できる |
| F-3 | JWKS の使えない鍵を読み飛ばす | `kid` が規則に合わない鍵、必須メンバーのない鍵、値の壊れた鍵が混ざっていても、残りの鍵で検証できる。署名用の鍵に秘密のメンバーがあるとき、使える鍵どうしの `kid` が重複するときは、JWKS 全体が誤りになる |
| F-4 | 発行者を `jwks_uri` で登録・変更できる | `komainu issuer create --jwks-uri URL` と `issuer update ID --jwks-uri URL` が通り、`show` に URL が出る。`--jwks-file` と同時に渡すと終了コード 2。JWKS と URL は `update` で互いに切り替えられる |
| F-5 | `jwks_uri` の発行者のアサーションで jwt-bearer が使える | 取得した鍵で検証し、トークンを返す。2 回目は取得しない。知らない `kid` は、前回の取得から 60 秒以上たっていれば 1 回だけ再取得して検証し直す |
| F-6 | `jwks_uri` の発行者の software statement で登録・更新できる | `POST /register` と `PUT /register/{client_id}` で F-5 と同じように検証する |
| F-7 | 取得の失敗を拒否にする | jwt-bearer は `400 invalid_grant` と監査 `assertion.rejected`（reason `key_fetch_failed`）。software statement は `400 invalid_software_statement` と監査 `client_registration.rejected`（reason `software_statement_key_fetch_failed`） |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | DB のコネクション | `jwks_uri` の取得を待つ間、`UnitOfWork` を 1 つも開いていない | 取得中に開いている `UnitOfWork` の数を数えるテスト（jwt-bearer、register、update） |
| N-2 | 取得の安全性 | クライアントの `jwks_uri` と同じ `JwksResolver` と `JwksFetcher` だけを通る（SSRF 対策、5 秒、64 KiB） | コードの確認。新しい HTTP の経路を足さない |
| N-3 | 取得の引き金 | jwt-bearer では、クライアント認証、DPoP と束縛の検査、`supports_grant`、発行者の確認（登録済み・有効・このクライアントを許可）のどれかで落ちる要求では取得しない。スコープ、`authorization_details`、リソースの誤りがある要求では取得が起きうる（認証済みのクライアントに限られるため許容する）。動的登録では、トークンの検査で落ちる要求と、発行者が許されていない要求では取得しない。初期アクセストークンの要らない登録モードだけは、認証なしで取得が起きうる（§5.4） | `StaticJwksFetcher::calls` が 0 のままのテスト |

### 2.5 前提と制約

- 新しい依存は足さない。
- マイグレーションは 0037 を使う。0035 は、並行して進む 2 つのブランチ（認証の文脈、Device Authorization Grant）が使っている。
- 領域の文書（`docs/design/<領域>/`）の本文への統合は、マイルストーンの区切りで行う。今回は keys と clients の §6 の行を解決済みにし、keys §5「JWT の `exp`・`nbf`・`iat` は整数に限る」と clients §5「外部の発行者の鍵は JWKS を直接持つ」に「この判断は external-jwks で変えた」とこの設計書へのリンクを 1 行ずつ足すだけにする。`docs/security/` は現状に合わせて直す。

## 3. 全体構成

| コンポーネント | 責務 | 配置 | 詳細 |
|---|---|---|---|
| NumericDate・JWS・JWKS の規則 | F-1〜F-3 | `crates/jose/src/{jwt,jws,jwk,error,dpop}.rs` | §5.1 |
| 発行者の鍵の保存と管理 | F-4 | `crates/domain/src/issuer/issuer.rs`、`crates/adapter-postgres`、`crates/application/src/admin`、`crates/server/src/cli` | §5.2 |
| 鍵の解決と検証 | キャッシュ、再取得 | `crates/application/src/assertion/jwks.rs` | §5.3 |
| jwt-bearer と software statement | F-5〜F-7 | `crates/application/src/token`、`crates/application/src/registration` | §5.3、§5.4 |

### 3.1 技術選定

該当なし（既存の部品だけを使う）。

### 3.2 主要な流れ

jwt-bearer（発行者が `jwks_uri` のとき）:

```mermaid
sequenceDiagram
  participant C as クライアント
  participant T as TokenService
  participant DB
  participant I as 発行者の jwks_uri
  C->>T: POST /token
  T->>DB: クライアント認証、発行者を読む
  T->>DB: UnitOfWork を閉じる
  T->>I: 鍵を取得（キャッシュがなければ）
  T->>T: アサーションを検証（知らない kid は 1 回だけ再取得）
  T->>DB: 新しい UnitOfWork。クライアントと発行者を読み直す
  T->>DB: jti の記録、Grant とトークンの保存、確定
  T->>C: 200 か 400 invalid_grant
```

発行者が JWKS を直接持つときは、今までどおり 1 つの `UnitOfWork` で処理する。

## 4. コンポーネント間の契約

### 4.1 `komainu-jose`

```rust
// jwt.rs
/// A NumericDate (RFC 7519 §2) as a time, rounded down to a whole second.
/// None if value is not a JSON number or is out of the range of OffsetDateTime.
pub fn numeric_date(value: &serde_json::Value) -> Option<OffsetDateTime>;

// jws.rs
/// The most keys that verify tries for a token without a kid.
pub const MAX_CANDIDATE_KEYS: usize = 10;

// error.rs（JoseError は #[non_exhaustive]）
/// The token has no kid, and more than MAX_CANDIDATE_KEYS keys have its algorithm.
#[error("too many candidate keys")]
TooManyKeys,
```

`numeric_date` は、`as_i64` で読めればその値を、読めなければ `as_f64` の `floor` を使う。有限でないか絶対値が `1e12` を超えれば `None`。

### 4.2 ドメイン

鍵の型は `ClientKeys`（`Jwks(JwksDocument)` か `JwksUri(JwksUri)`）を使い回す。リソースサーバーの登録簿と同じ形である。rustdoc は「クライアント、リソースサーバー、信頼する発行者の鍵の持ち方」に直す。

次の公開の項目で、`jwks` を `keys` に置き換える（破壊的変更）。

| 型 | 前 | 後 |
|---|---|---|
| `NewTrustedIssuer`、`TrustedIssuerRecord`、`RegisterIssuer`、`IssuerView` | `jwks: JwksDocument` | `keys: ClientKeys` |
| `TrustedIssuerUpdate` | `jwks: Option<JwksDocument>` | `keys: Option<ClientKeys>` |
| `TrustedIssuer` | `fn jwks(&self) -> &JwksDocument` | `fn keys(&self) -> &ClientKeys` |

### 4.3 保存

`0037_trusted_issuer_jwks_uri.sql`:

```sql
ALTER TABLE trusted_issuers
    ALTER COLUMN jwks DROP NOT NULL,
    ADD COLUMN jwks_uri text CHECK (jwks_uri IS NULL OR octet_length(jwks_uri) BETWEEN 1 AND 2048),
    ADD CONSTRAINT trusted_issuers_keys_check CHECK ((jwks IS NULL) <> (jwks_uri IS NULL));
```

既存の行はそのまま有効である。`crates/adapter-postgres/src/lib.rs` のマイグレーションの一覧に版 37 を足す。行の読み書きは `resource_server.rs` と同じ形にし、両方あるか両方ない行は `corrupted("trusted_issuers.jwks")` にする。

## 5. コンポーネント詳細

### 5.1 `komainu-jose` と NumericDate を読む箇所

**NumericDate**。次の箇所を `numeric_date` に置き換える。誤りの種類は変えない。

| 箇所 | 今 | 置き換え後の注意 |
|---|---|---|
| `jose/src/jwt.rs` の `time_claim`（アサーション、JAR、JWT アクセストークン、JWT 形式の Introspection 応答が通る） | 整数だけ | `InvalidClaim` のまま |
| `jose/src/dpop.rs` の `iat` | 0 以上の整数だけ | 切り捨てた後の値が負なら `Malformed` のまま |
| `application/src/registration/software_statement.rs` の `exp`・`iat`・`nbf` | 整数だけ | `Rejection::Invalid` のまま |
| `vci/src/proof.rs` の `iat` | 整数だけ | `invalid("iat")` のまま |
| `vci/src/key_attestation.rs` の `iat`・`exp` | 整数だけ | `key_attestation_iat`・`key_attestation_exp` のまま |
| `application/src/client_attestation/auth.rs` の `time_claim` | 小数を切り捨てる独自の関数 | 共通の関数を呼ぶ。振る舞いは同じ |
| `status-list/src/check.rs` の `time_claim` | 同上 | 同上 |

比較は今までどおりの式で行う。`exp` を切り捨てるので、期限は最大 1 秒早まる。

**候補の数**。`jws::verify` で `kid` がないとき、`alg` の合う鍵を数え、0 個なら `KeyNotFound`、`MAX_CANDIDATE_KEYS` を超えれば `TooManyKeys`、それ以外は今までどおり順に試す。`TooManyKeys` では JWKS を再取得しない。呼び出し側の写し方は次のとおり。

- `AssertionError`: 変種 `TooManyKeys`、reason `too_many_keys`（クライアント認証と jwt-bearer の監査に出る）
- `RequestObjectError`: `Signature` に写す
- software statement: `Rejection::Invalid` のまま
- `komainu-resource-server` と `komainu-vci`: 既存の「その他」の扱いのまま

**JWKS の読み取り**。`JwkSet::from_json` は、`keys` の各要素を次の順で判定する。

1. JSON オブジェクトでない → 全体が `Malformed("jwks: keys")`（今と同じ）
2. `kty` が `RSA`・`EC` 以外の文字列、`kty` が `EC` で `crv` が `P-256` 以外の文字列、`use` が `sig` 以外の文字列、`alg` が未対応の文字列 → 読み飛ばす（今と同じ）
3. 秘密のメンバーがある（`kty` が `EC` なら `d`、それ以外は `d`・`p`・`q`・`dp`・`dq`・`qi`・`oth`）→ 全体が `InvalidKey("private key parameters")`
4. `VerifyingKey` として読めない（`kty` がない、メンバーの型違い、`kid` の規則違反、`alg` と `kty` の食い違い、壊れた座標や係数など）→ 読み飛ばす
5. 読めた → 残す。残した鍵どうしの `kid` の重複は、全体が `InvalidKey("duplicate kid")`（今と同じ）

文書の構文の誤りと JSON のキーの重複は、今までどおり全体の誤りである。`certificates()` は残した鍵だけを見る。`VerifyingKey::from_jwk`（鍵 1 つ）の規則は変えない。

この変更は `JwkSet::from_json` を使う全箇所に効く。使える鍵が 0 個のときの扱いは各呼び出し側の今の規則に従う（登録は「使える鍵が 1〜10 個」、`JwksResolver` は `InvalidJwks`）。

### 5.2 発行者の登録と CLI

- `AdminService::register_issuer` と `update_issuer`（`keys` が `Some` のとき）の検査: `JwksUri` なら `check_fetcher`（fetcher がなければ `AdminError::InvalidJwks`）、`Jwks` なら `check_jwks`。URL は取得しない。検査の順序は今と同じである。
- CLI の `issuer create`: `--jwks-file PATH` と `--jwks-uri URL` のどちらか一方が必須。両方、またはどちらもなしは終了コード 2。
- CLI の `issuer update`: `--jwks-uri URL` を足す。`--jwks-file` とは排他で、`--client`・`--software-statements` と合わせて 1 つ以上が必須。
- URL の形式の誤り（`JwksUri` の規則違反）は終了コード 2。
- `show`・`create`・`update` のテキスト出力の `keys: N` の行は、`client show` と同じ `keys: jwks (N keys)` か `keys: jwks_uri <URL>` に変える。
- JSON 出力は、直接持つなら今と同じ `jwks`、URL なら代わりに `jwks_uri` を出す。もう一方のキーは出さない。
- `list` のテキスト出力は変えない。

### 5.3 鍵の解決と jwt-bearer

`JwksResolver` に、今 3 か所にある「キャッシュで検証し、鍵がなければ 1 回だけ再取得して検証し直す」をまとめる。

```rust
pub(crate) enum KeyedVerifyError<E> {
    /// 鍵を用意できなかった。
    Keys(KeyResolveError),
    /// verify の誤り。
    Verify(E),
}

impl JwksResolver {
    /// keys の鍵で verify を呼ぶ。Jwks なら文書を読むだけで、取得しない（読めなければ
    /// Keys(InvalidJwks)）。JwksUri なら Freshness::Cached の鍵で呼び、key_not_found(&e) が
    /// true なら Freshness::Refresh で 1 回だけ呼び直す。再取得が RefetchTooSoon なら、
    /// 最初の Verify(e) を返す。
    pub(crate) async fn verify_with<T, E>(
        &self,
        keys: &ClientKeys,
        verify: impl Fn(&JwkSet) -> Result<T, E> + Send,
        key_not_found: impl Fn(&E) -> bool + Send,
    ) -> Result<T, KeyedVerifyError<E>>;
}
```

`verify_client_assertion`（`token/mod.rs`）と `verify_request_object`（`authorization/pushed.rs`）もこれを使うよう書き換える。外から見える振る舞いは変えない。`check_self_signed` は判定が真偽値なので、そのまま残す。検証の時刻は `verify` の中で `Clock` から取る（取得の後の時刻になる）。`verify_client_assertion` は今、再取得の前の時刻を 2 回目の検証にも使っているので、ここだけは意図して変える。再取得の間に期限が切れたアサーションは `expired` になる。

**先に行う検証**。`TokenService::exchange` は、今ある検査（クライアント認証、DPoP、`supports_grant`、束縛の決定）をすべて終え、`handler.handle` を呼ぶ直前に、grant type が jwt-bearer のときだけ次を行う。

1. 次のどれかなら何もせず、同じ `UnitOfWork` で今までどおり進む。理由の判定と監査はハンドラーが行う。
   - `assertion` がない、`iss` を読めない、`IssuerId` にできない
   - 発行者がない、無効、またはこのクライアントを許していない
   - FAPI のクライアントで `alg` が許されない
   - 発行者の鍵が `Jwks`
2. `UnitOfWork` を捨てる（この時点で書き込みはない。クライアント認証の `jti` は別の `UnitOfWork` で確定済み）。
3. `verify_with` でアサーションを検証し、結果を持つ。

   ```rust
   struct ExternalAssertion {
       issuer: IssuerId,
       /// 検証に使った鍵。
       keys: ClientKeys,
       /// Err は監査の reason。
       result: Result<VerifiedAssertion, &'static str>,
   }
   ```

4. 新しい `UnitOfWork` を開き、クライアントを読み直す。ない、無効、または `updated_at` が認証したときと違えば、`fail_authentication`（method は `client.auth_method()`、`client_id_presented` は `client.id()`、reason `client_changed`）で監査し、`TokenError::InvalidClient`（`basic_attempted` は `auth` が `ClientAuthentication::Basic` かどうか）を返す。同じなら登録内容は変わっていないので、済ませた検査をやり直さず、読み直したクライアントで続ける。`mark_used` は `updated_at` を変えないので、並行する要求は影響しない。

結果は `GrantHandler::handle`（crate の内部の trait）の新しい引数 `external: Option<&ExternalAssertion>` で渡す。jwt-bearer 以外のハンドラーは使わない。

**ハンドラー**。スコープ、`authorization_details`、リソースの解決を先に行う順序は変えない（これらの誤りはアサーションの誤りより優先し、監査しない）。`verify_external_assertion` は今までどおり発行者を読んで有効・許可・FAPI の `alg` を確かめた後、鍵の種類で分ける。

- `Jwks`: 今までどおりその場で検証する。
- `JwksUri`: `external` があり、`issuer` と `keys` が読み直した発行者と同じなら、その `result` を使う。違うか、`external` がなければ reason `issuer_changed` で拒否する。取得の間に直接の JWKS に切り替わった場合は `Jwks` の扱いになり、読み直した JWKS で検証する（`result` は使わない）。

その後の `sub` の対応づけ、ユーザーの確認、`jti` の記録は変えない。

### 5.4 software statement

`software_statement.rs` を、鍵を取りに行く前半と、適用する後半に分ける。

```rust
/// jwks_uri の鍵で検証した software statement。
pub(super) struct Fetched {
    issuer: IssuerId,
    keys: ClientKeys,
    result: Result<jws::Verified, Rejection>,
}

/// members の software statement の発行者が有効で software statement を許され、鍵が JwksUri の
/// ときだけ Some。ほかはすべて None（誤りの判定は apply が行う）。
pub(super) async fn remote_keys(uow: &mut dyn UnitOfWork, members: &Members)
    -> Result<Option<(IssuerId, ClientKeys)>, StoreError>;

/// UnitOfWork を開いていない状態で呼ぶ。
pub(super) async fn fetch_and_verify(deps: &Dependencies, members: &Members,
    issuer: IssuerId, keys: ClientKeys) -> Fetched;

pub(super) async fn apply(deps: &Dependencies, uow: &mut dyn UnitOfWork, members: &Members,
    now: OffsetDateTime, fetched: Option<&Fetched>)
    -> Result<(Members, Option<Verified>), Error>;
```

- `apply` は発行者を読み直す。鍵が `JwksUri` なら、`fetched` の `issuer` と `keys` が同じときだけその `result` を使い、違うかなければ `Rejection::Invalid` にする。`Jwks` なら今までどおりその場で検証する（取得の間に直接の JWKS に切り替わった場合も、読み直した JWKS で検証する）。クレームの検査は変えない。
- `Rejection` に `KeyFetchFailed` を足す。code と description は `Invalid` と同じで、監査の reason だけ `software_statement_key_fetch_failed` にする。`KeyResolveError` の 3 種類（`InvalidJwks` を含む）をすべてこれに写す。

**登録（`register`）**

1. 最初の `UnitOfWork` で初期アクセストークンを調べる（今と同じ検査。失敗は今と同じ `InvalidToken` と監査）。
2. `remote_keys` が `Some` なら、`UnitOfWork` を捨て（トークンの使用回数は保存していない）、`fetch_and_verify` を行い、時刻を取り直し、新しい `UnitOfWork` で 1 の検査をもう一度行う。
3. 以後は今と同じ。使用回数の保存は、今までどおり最後の確定で 1 回だけである。

**更新（`update`）**: `authenticate` と、`client_id`・`client_secret` の照合の後に `remote_keys` を呼ぶ。`Some` なら `UnitOfWork` を捨てて `fetch_and_verify` を行い、`authenticate` と 2 つの照合をもう一度行う（その間にトークンが使えなくなっていれば `InvalidToken`）。以後は 2 回目の `UnitOfWork` とクライアントで進める。

初期アクセストークンの要らない登録モードでは、認証なしの要求で取得が起きうる。`JwksResolver` の間隔の制限は終わった取得から数えるので、使える鍵がキャッシュにない間に同時に届いた要求は、要求の数だけ取得する。これを許容する。取得先は管理者が登録した URL だけで、要求 1 件につき取得は多くて 2 回であり、認証前の `private_key_jwt` で取得するクライアントの `jwks_uri` と同じ性質だからである。

### エラーのまとめ

| 状況 | 応答 | 監査の reason |
|---|---|---|
| jwt-bearer: 取得の失敗、再取得の間隔が短く使える鍵がない | `400 invalid_grant` | `key_fetch_failed` |
| jwt-bearer: 取得した本文が JWKS でない、使える鍵がない | `400 invalid_grant` | `invalid_jwks` |
| jwt-bearer: 再取得しても `kid` がない、または間隔が短く再取得できない | `400 invalid_grant` | `key_not_found` |
| jwt-bearer: `kid` がなく、候補が 11 個以上 | `400 invalid_grant` | `too_many_keys` |
| jwt-bearer: 取得の間に発行者が別の `jwks_uri` に変わった（直接の JWKS に切り替わったときは、読み直した JWKS で検証する） | `400 invalid_grant` | `issuer_changed` |
| jwt-bearer: 取得の間にクライアントが変わった | `401 invalid_client` | `client_changed`（`client_authentication.failed`） |
| software statement: 鍵を用意できない | `400 invalid_software_statement` | `software_statement_key_fetch_failed` |
| software statement: 検証の失敗、取得の間に発行者が別の `jwks_uri` に変わった（直接の JWKS に切り替わったときは、読み直した JWKS で検証する） | `400 invalid_software_statement` | `software_statement_invalid` |
| software statement: 取得の間に発行者が無効になった | `400 unapproved_software_statement` | `software_statement_unapproved` |

取得の失敗の原因（URL、状態コード）は応答にも監査にも出さない。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2 --> T3
```

全タスクに共通の検証:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --features pg-tests -- -D warnings
cargo nextest run --workspace --features pg-tests
cargo test --doc --workspace --features pg-tests
```

### T1. 外部の JWT と JWKS の規則（#98）

- 依存: なし
- 対象: `crates/jose/src/{jwt,jws,jwk,error,dpop}.rs`、§5.1 の表の各ファイル、`crates/application/src/assertion/verify.rs`、`crates/application/src/authorization/request_object.rs`、`docs/security/{rfc7523,rfc9449}.md`（小数の記述）、`docs/security/fapi2-security-profile.md`（`JwkSet::from_json` が読み飛ばす条件の記述）、`docs/design/keys/README.md`（§2.5 のとおり §5 の 1 行と §6 の #98 の行）、`CHANGELOG.md`
- 内容: F-1、F-2、F-3（§4.1、§5.1）。小数を拒む既存のテストは、受ける期待に直す。`jwk.rs` の `set_member_rules` の `failing` は、秘密のメンバーの行を除いて、読み飛ばす期待に直す
- 完了条件
  - F-1: `numeric_date` の単体テスト（整数、`1.5`、`1.0`、`1e3`、`-0.5` → -1、範囲外、文字列、`null`）と、表の各箇所で小数を受けるテストが通る
  - F-2: 候補が 10 個で成功、11 個で `TooManyKeys`、`kid` つきなら 11 個でも成功するテストが通る
  - F-3: §5.1 の 1〜5 の各行のテストが通る
- 検証: 共通の検証と `python3 -I scripts/check_md_links.py <変えた .md ファイル>`（サイトの確認は T3 で 1 回にまとめる）

### T2. 発行者の鍵の保存と管理（#51）

- 依存: T1（`software_statement.rs` と `CHANGELOG.md` を両方が変えるため）
- 対象: `crates/domain/src/issuer/issuer.rs`、`crates/domain/src/shared/jwks.rs`（rustdoc）、`crates/adapter-postgres/migrations/0037_trusted_issuer_jwks_uri.sql`、`crates/adapter-postgres/src/{lib,trusted_issuer}.rs`、`crates/testkit/src/conformance/{cases,fixtures}.rs`、`crates/application/src/admin/{issuer,checks}.rs`、`crates/server/src/cli/{issuer,output}.rs`、`crates/application/src/token/mod.rs` と `crates/application/src/registration/software_statement.rs`（暫定の動作だけ）、型の変更を受けるテスト、`README.md`（コマンドの一覧と発行者の説明）、`CHANGELOG.md`
- 内容: F-4（§4.2、§4.3、§5.2）。この時点では、jwt-bearer は `JwksUri` の発行者を reason `key_fetch_failed` で、software statement は `Rejection::Invalid` で拒む（T3 で置き換える）
- 完了条件
  - 適合ケース `trusted_issuer_roundtrip` が、`jwks_uri` の行の保存と、JWKS から URL、URL から JWKS への更新を確かめ、メモリと PostgreSQL の両方で通る
  - 管理のテスト: `jwks_uri` での登録と変更、fetcher がないときの `InvalidJwks`、登録時に取得しないこと
  - CLI のテスト: F-4 の受け入れ条件と §5.2 の出力
  - 暫定の動作で、ワークスペース全体がビルドできる（暫定の動作のテストは要らない）
- 検証: 共通の検証と `python3 -I scripts/check_md_links.py <変えた .md ファイル>`

### T3. jwt-bearer と software statement での取得（#51）

- 依存: T2
- 対象: `crates/application/src/assertion/jwks.rs`、`crates/application/src/token/{mod,grant,extension}.rs`、`crates/application/src/authorization/pushed.rs`、`crates/application/src/registration/{mod,software_statement}.rs`、`crates/application/tests/{token,registration}.rs`、`docs/security/{rfc7523,rfc7591}.md`、`docs/design/clients/README.md`（§2.5 のとおり §5 の 1 行と §6 の #51 の行）、`README.md`、`CHANGELOG.md`、この設計書の状態欄（実装済みにする）
- 内容: F-5〜F-7、N-1〜N-3（§5.3、§5.4）
- 完了条件
  - jwt-bearer: 取得して成功し、2 回目は取得しない。知らない `kid` で 60 秒後に 1 回だけ再取得して成功する。「エラーのまとめ」の jwt-bearer の各行のテストが通る
  - software statement: 登録と更新で成功する。「エラーのまとめ」の software statement の各行のテストが通る。使用回数に上限のある初期アクセストークンの使用回数が、取得をはさんでも 1 回だけ増える
  - N-1 と N-3 のテストが通る。N-1 は、テストの中に `UnitOfWorkFactory` と `UnitOfWork` を包む型を作り、`begin` で数を増やし、`Drop` と確定で 1 回だけ減らし、`JwksFetcher::fetch` の中で 0 であることを確かめる（委譲の書き方は `crates/testkit/tests/in_memory_conformance.rs` が参考になる。testkit は広げない）。並行の変更は、取得の途中で store を変え、時計も進める `JwksFetcher` で再現する（時計を進めないと `updated_at` が変わらない）
  - クライアントの `jwks_uri` とリクエストオブジェクトの既存のテストが、変更なしで通る
- 検証: 共通の検証、`python3 -I scripts/check_md_links.py <変えた .md ファイル>`、`cd site && npm ci && npm run build && npm run check:links`

## 7. 未決事項

なし。

## 8. 設計判断の記録

- **発行者の鍵の型は `ClientKeys` を使い回す**。リソースサーバーの登録簿がすでに使っている。名前を中立なものに変えると、公開 API の破壊が広がるだけで得るものがない。
- **使えない鍵は理由を問わず読み飛ばす**。RFC 7517 §5 は、必須メンバーがない鍵や値が範囲外の鍵を無視することを求める（SHOULD）。`kid` だけを例外にすると、同じ種類の問題が残る。秘密鍵の混入は漏えいの印なので、気づけるよう全体の誤りのままにする。
- **上限は JWKS の鍵の数ではなく、試す候補の数にかける**。`kid` つきの JWS は検証が 1 回で済むので、鍵の多い JWKS を拒む理由がない。10 は直接登録の JWKS の上限と同じである。
- **取得はクライアント認証の後に行う**。前に行えば読み直しは要らないが、認証を通らない要求で取得が起きる。
- **読み直したクライアントは `updated_at` で比べる**。`check_reloaded` のように項目を選んで比べると、シークレットの交換や束縛の設定の変更を見落とす。表示名だけの変更でも拒否になるが、取得中（最大 10 秒）に重なったときだけで、再試行で通る。
- **取得の失敗は `invalid_grant` にする**。クライアントの `jwks_uri` の失敗を `invalid_client` にしているのと同じ扱いで、期限切れの鍵では検証しない。
