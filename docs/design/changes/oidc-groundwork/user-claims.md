# ユーザーのクレーム

- 責務: `Subject` から名前やメールアドレスなどのクレームを引く。どのクレームを誰に返すかは決めない（呼び出し側の #34 が決める）
- 配置: `crates/application/src/port/user_claims.rs`、`crates/adapter-postgres/src/user_claims.rs`、`crates/server/src/cli`
- 関連要件: F-8、F-9、N-2

## 公開インターフェース

```rust
pub trait UserClaims: Send + Sync + 'static {
    /// request.names のうち持っているものを返す。利用者を知らなければ空の Map。
    fn claims<'a>(&'a self, uow: &'a mut dyn UnitOfWork, request: UserClaimsRequest<'a>)
        -> BoxFuture<'a, Result<serde_json::Map<String, serde_json::Value>, UserClaimsError>>;
}

#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct UserClaimsRequest<'a> {
    pub subject: &'a Subject,
    pub client_id: &'a ClientId,
    /// 返してよいクレームの名前。重複なし。
    pub names: &'a [&'a str],
}

/// Display はログに出る。クレームの値を入れない。
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum UserClaimsError {
    #[error("user claims lookup failed: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("store error: {0}")]
    Store(#[from] StoreError),
}
```

- builder は `user_claims(Arc<dyn UserClaims>)` を持つ。既定は同梱の表を読む `StoredUserClaims` である。`Dependencies::user_claims` に入る。
- `komainu-testkit` に、固定の値を返す `StaticUserClaims` を足す。

### CLI

| コマンド | 動作 | 終了コード |
|---|---|---|
| `komainu user claims set --user <ユーザー名>` | 標準入力の JSON で行をまるごと置き換える | 0。JSON の不備 2、ユーザーがない 3 |
| `komainu user claims show --user <ユーザー名>` | 保存した JSON を出す | 0。行がない 3 |
| `komainu user claims delete --user <ユーザー名>` | 行を消す | 0。行がない 3 |

`--user` の代わりに `--subject <値>` を使える（委譲で来る、komainu にいない利用者のため）。このときはユーザーの有無を確かめない。変更は監査 `user.claims_updated` と `user.claims_deleted` に残し、値も名前も入れない。

## データ

```sql
CREATE TABLE user_claims (
    subject text PRIMARY KEY CHECK (octet_length(subject) BETWEEN 1 AND 255),
    claims jsonb NOT NULL,
    updated_at timestamptz NOT NULL
);
```

`credential_data` とは分ける。そちらは Credential の構成ごとの値で、形も寿命も違うためである。

### 保存する値の検査

`user claims set`、委譲 API の `claims`、IdP 連携の自動作成は、同じ検査を通す。

- JSON のオブジェクトで、直列化して 16384 バイト以下。
- 置けない名前: `sub`、`iss`、`aud`、`exp`、`iat`、`nbf`、`jti`、`auth_time`、`nonce`、`acr`、`amr`、`azp`、`at_hash`、`c_hash`、`s_hash`、`sid`、`cnf`、`_claim_names`、`_claim_sources`。
- 標準クレーム（OIDC Core §5.1）の型: `email_verified` と `phone_number_verified` は真偽値、`updated_at` は 0 以上の整数、`address` は文字列だけを値に持つオブジェクト、ほかは空でない文字列。
- `null` の値は置けない。標準にない名前の型は問わない。

## 振る舞い

- **読む時点**: UserInfo が呼ばれるたびに引く。認可の時点の写しは持たない。名前を直せばすぐ反映され、写しを消し忘れることもない。
- **ID トークン**: 認可コードフローでは、スコープで求めたクレームを ID トークンに入れず、UserInfo だけで返す（OIDC Core §5.4）。
- **スコープから名前への対応**は komainu が固定で持つ。

| スコープ | クレーム |
|---|---|
| `profile` | `name`、`family_name`、`given_name`、`middle_name`、`nickname`、`preferred_username`、`profile`、`picture`、`website`、`gender`、`birthdate`、`zoneinfo`、`locale`、`updated_at` |
| `email` | `email`、`email_verified` |
| `address` | `address` |
| `phone` | `phone_number`、`phone_number_verified` |

- 呼び出し側は、port が返した値から `names` にないものと `null` を捨て、`sub` を自分で付ける。port の実装の誤りで、同意していない値が漏れないようにするためである。
- `preferred_username` を内蔵のユーザー名から補うことはしない。返したければ保存する。

## エラー

| 状況 | 返すもの | 呼び出し側の扱い |
|---|---|---|
| 利用者のクレームがない | `Ok` で空の Map | `sub` だけを返す |
| 会員 DB につながらない | `UserClaimsError::Unavailable` | UserInfo は `503`。値を欠いたまま `200` にしない |
| DB の障害 | `UserClaimsError::Store` | 同上 |
| 利用者が無効 | port は呼ばれない | `is_active` が偽なら、UserInfo は `401 invalid_token` |

## 設定

なし。

## 受け入れ条件

- `{"name": "Alice", "email": "a@example.com"}` を保存し、`names = ["name"]` で引くと、`name` だけが返る。
- 行のない `Subject` では空の Map が返る。
- `{"sub": "x"}`、`{"email_verified": "true"}`、`{"name": null}`、16385 バイトの JSON は、`set` が終了コード 2 で拒む。
- 差し替えた `UserClaims` が `names` にない `email` を返しても、呼び出し側が捨てる。
- `set` の後の監査に、クレームの名前も値も出ない。
