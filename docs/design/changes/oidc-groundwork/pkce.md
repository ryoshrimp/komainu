# PKCE の要否

- 責務: クライアントごとに、PKCE を省ける条件を決める。PKCE の検証の方法（`S256` だけ）は変えない
- 配置: `crates/domain/src/client`、`crates/domain/src/authorization`、`crates/application/src/authorization/validate.rs`、`crates/application/src/token`、`crates/server/src/cli/client.rs`
- 関連要件: F-10、N-4

## 公開インターフェース

```rust
/// AuthorizationSettings::pkce。既定は Required。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PkceRequirement {
    /// 常に求める。
    #[default]
    Required,
    /// openid スコープと nonce のある要求だけ省ける。
    Nonce,
    /// openid スコープのある要求なら、nonce がなくても省ける。
    Optional,
}
```

| 値 | 使う場面 | 差し込みへの守り |
|---|---|---|
| `required` | ほぼすべてのクライアント | komainu が確かめる |
| `nonce` | PKCE を送れず、`nonce` を正しく検証する既存の RP | クライアントが確かめる（RFC 9700 §4.5.3.2、OAuth 2.1 §7.5.1.1） |
| `optional` | OIDF の適合テストと認定 | `nonce` のない要求には守りがない。RFC 9700 §2.1.1 から外れる |

設定できるのは管理者の CLI だけである。`client create` と `client update` の `--pkce <required|nonce|optional>` で付ける。`optional` を付けると、標準エラー出力に `warning: this client can skip both PKCE and nonce. Use it only for conformance testing.` を出す。`client show` に `pkce` を出す。DCR と CIMD のクライアントは常に `required` で、メタデータのメンバーは作らない。

ドメインの不変条件: `required` 以外は、機密クライアントで、`authorization_code` を許され、`security_profile` がなく、認証方式が `attest_jwt_client_auth` でも `attest_jwt_client_auth_dpop` でもない、管理者が登録したクライアントだけが持てる。違反は `DomainError::ClientInvariant("pkce can be relaxed only for a confidential client without a security profile")` である。FAPI 2.0 §5.3.2.2-5 と HAIP は PKCE を必須にしている。

## データ

- `clients` に `pkce_requirement text NOT NULL DEFAULT 'required' CHECK (pkce_requirement IN ('required', 'nonce', 'optional'))` を足す。
- `authorization_requests` と `authorization_codes` の `code_challenge` と `code_challenge_method` を `NULL` 可にし、「両方あるか、両方ないか」の `CHECK` を足す。ドメインでは `Option<PkceChallenge>` にする。
- 同じ 2 つの表に `nonce text` を足す。`authorization_codes` に、`code_challenge IS NULL AND nonce IS NOT NULL` の行だけの部分索引 `(client_id, nonce)` を作る。

## 振る舞い

### 認可要求

`nonce` は 1〜1024 文字の VSCHAR で、誤りは `invalid_request`（`nonce is invalid`）である。`openid` のない要求の `nonce` は、検査せずに無視する。

PKCE の検査は、今と同じ位置（`scope` と `resource` の検査の後）で行う。

| `code_challenge` | 条件 | 結果 |
|---|---|---|
| あり | どの設定でも | 今の検査をすべて行い、トークン要求でも `code_verifier` を求める |
| なし、`code_challenge_method` あり | どの設定でも | `invalid_request`（`code_challenge is required`） |
| なし | `nonce` の設定で、`openid` と `nonce` あり | 通す |
| なし | `optional` の設定で、`openid` あり | 通す |
| なし | 上のどれでもない | `invalid_request`（`code_challenge is required`） |

PKCE なしで通す要求に `nonce` があり、同じクライアントの PKCE なしの認可コードに同じ `nonce` があれば、`invalid_request`（`nonce was already used`）で拒み、監査 `authorization.nonce_reused` を残す。範囲と期間は challenge の再利用の検知と同じである（core §4.20）。

### トークン要求

| 認可コード | `code_verifier` | 結果 |
|---|---|---|
| challenge あり | — | 今のまま |
| challenge なし | なし | 続ける |
| challenge なし | あり | `400 invalid_grant`。使用済みのコードでも、コードと Grant の状態は変えない（RFC 9700 §4.8.2 のダウングレード対策） |

`code_verifier` の欠落は、今はコードを探す前に拒む。これからは、クライアントの設定が `required` ならそのままで、それ以外ならコードを読んで challenge の有無を見てから決める。challenge のあるコードに `code_verifier` がなければ、再利用の検知より前に `invalid_grant` を返す。コードを盗んだだけの者に Grant を失効させないという、今の性質を保つためである。

`AuthorizationCode::redeem` は `verifier: Option<&CodeVerifier>` を受ける。検査の順は、challenge の有無で変える。

| 認可コード | 検査の順（最初に当てはまったもので終わる） |
|---|---|
| challenge あり | `code_verifier` の欠落、再利用、クライアントの不一致、期限切れ、`redirect_uri`、PKCE（欠落の後は今と同じ） |
| challenge なし | クライアントの不一致、`code_verifier` があれば拒否、再利用、期限切れ、`redirect_uri` |

challenge のないコードでクライアントの不一致を先に見るのは、別のクライアントが盗んだコードを送るだけで、再利用として正規の Grant を失効させられるのを防ぐためである。

### メタデータと適合テスト

- `code_challenge_methods_supported` は `["S256"]` のままにする。
- Basic OP の適合テストのクライアントは `optional` で登録する。`nonce` で登録すると、`oidcc-ensure-request-without-nonce-succeeds-for-code-flow` だけが失敗する。

## エラー

上の表のとおり。認可のエラーは、既存のリダイレクトの経路で返す。

## 受け入れ条件

- 設定を変えないクライアントで、`code_challenge` のない要求は、`openid` と `nonce` があっても `code_challenge is required` になる。
- `nonce` の設定で、`openid` と `nonce` のある要求は通り、どちらかがなければ拒まれる。
- `optional` の設定で、`openid` だけの要求は通り、`openid` がなければ拒まれる。
- どの設定でも、`code_challenge` を送った要求のコードは、`code_verifier` なしでは引き換えられない。
- challenge のないコードに `code_verifier` を付けると `invalid_grant` になり、続けて付けずに送ると成功する。
- challenge のない使用済みのコードを、別のクライアントが送っても、正規の Grant は失効しない。同じクライアントが `code_verifier` なしで送れば失効する。
- 同じ `nonce` の 2 回目の要求は、1 回目でコードを発行していれば拒まれる。
- `security_profile = fapi2` のクライアントに `--pkce nonce` を付けると、終了コード 2 になる。公開クライアントも同じである。

## 実装メモ

実装の PR で、[RFC 7636](../../../security/rfc7636.md) と [RFC 9700](../../../security/rfc9700.md) の準拠表の、PKCE が全クライアントで必須だという行を直す。
