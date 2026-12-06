# challenge

- 責務: attestation PoP の `challenge` を、状態を持たない HMAC の値として発行・検証し、`POST /challenge` で返す。
  PoP の検証そのもの（どこで challenge を求めるか）は [wallet-attestation-auth.md](wallet-attestation-auth.md) が持つ。
- 配置: `crates/application/src/client_attestation/challenge.rs`、`crates/application/src/dpop.rs`（共通化）、
  `crates/http/src/challenge.rs`、`crates/http/src/lib.rs`、`crates/http/src/state.rs`
- 関連要件: F-6

## 公開インターフェース

```rust
// komainu_application::client_attestation

/// Settings of the attestation challenge (draft-ietf-oauth-attestation-based-client-auth-12 §6).
#[derive(Debug, Clone)]
pub struct AttestationChallengeConfig { secret: ChallengeSecret, lifetime: Duration, required: bool }

impl AttestationChallengeConfig {
    /// Errors: `ChallengeConfigError::LifetimeOutOfRange` unless `lifetime` is 10 to 3600 seconds.
    pub fn new(secret: ChallengeSecret, lifetime: Duration) -> Result<Self, ChallengeConfigError>;
    /// `true`: every PoP must carry a valid challenge. Default `false`.
    pub fn required(self, required: bool) -> Self;
    pub fn lifetime(&self) -> Duration;
    pub fn is_required(&self) -> bool;
}

/// At least 32 bytes. `Debug` prints `ChallengeSecret(..)`.
pub struct ChallengeSecret(/* Secret<Vec<u8>> */);
impl ChallengeSecret {
    /// Errors: `InvalidChallengeSecret` when shorter than 32 bytes.
    pub fn new(bytes: Vec<u8>) -> Result<Self, InvalidChallengeSecret>;
}

/// Issues and checks challenges. Cheap to clone.
#[derive(Clone)]
pub struct AttestationChallenges { /* Arc<AttestationChallengeConfig>, Arc<dyn Clock> */ }

impl AttestationChallenges {
    pub fn new(config: AttestationChallengeConfig, clock: Arc<dyn Clock>) -> Self;
    /// A new challenge valid for `lifetime`.
    pub fn issue(&self) -> String;
    /// `true` when `value` was issued by this secret within `[now - lifetime, now + 5s]`.
    pub fn verify(&self, value: &str) -> bool;
    pub fn is_required(&self) -> bool;
}
// Debug は秘密を出さない手書きの実装にする。

#[derive(Debug, thiserror::Error)]
pub enum ChallengeConfigError { #[error("challenge lifetime must be 10 to 3600 seconds")] LifetimeOutOfRange }
#[derive(Debug, thiserror::Error)]
#[error("challenge secret must be at least 32 bytes")]
pub struct InvalidChallengeSecret;
```

```rust
// komainu_http
impl AppState {
    /// Serves `POST /challenge` with `challenges`. Without it the route does not exist.
    pub fn with_attestation_challenges(self, challenges: AttestationChallenges) -> Self;
}
```

### `POST /challenge`

| 項目 | 内容 |
|---|---|
| 要求 | 本文は読まない。`Accept` は見ない |
| 応答 | 200、`Content-Type: application/json`、本文 `{"attestation_challenge":"<値>"}`、`Cache-Control: no-store`。DPoP-Nonce が有効なら（`state.token.dpop_nonce()` が `Some`）`DPoP-Nonce` ヘッダー |
| 他のメソッド | 405 |
| ルート | `with_attestation_challenges` を呼んだときだけ足す |

## データ

challenge の値: `base64url(ts || tag)`。`ts` は Unix 秒の u64 ビッグエンディアン 8 バイト、`tag` は
`HMAC-SHA256(secret, "komainu-attestation-challenge\0" || ts)` の先頭 16 バイト。DB には持たない。

## 振る舞い

- `crates/application/src/dpop.rs` の `issue_nonce` / `verify_nonce` の中身を、文脈の文字列・秘密・寿命を
  引数に取る内部関数（例: `crate::hmac_token::{issue, verify}`）に移し、DPoP-Nonce と challenge の両方が使う。
  DPoP-Nonce の値の形式と文脈の文字列（`komainu-dpop-nonce\0`）は変えない（既存の値を壊さない）。
- 文脈の文字列が違うので、DPoP-Nonce を challenge として、またはその逆として使っても通らない。
- 検証は定数時間の比較（`verify_truncated_left`）。時刻は `[now - lifetime, now + 5 秒]`。
- 発行のたびに記録はしない。同じ challenge を寿命の間に何度使うかは制限しない（再送は PoP の jti で防ぐ）。

## エラー

| 状況 | 返すもの | 呼び出し側の扱い |
|---|---|---|
| 秘密が 32 バイト未満 | `InvalidChallengeSecret` | 設定の誤り |
| 寿命が範囲外 | `ChallengeConfigError::LifetimeOutOfRange` | 設定の誤り |
| 壊れた値、他の秘密、期限切れ、未来すぎる | `verify` が `false` | 検証器が `UseChallenge` を返す |

## 設定

| キー | 型 | 既定値 | 意味 |
|---|---|---|---|
| `secret` | 32 バイト以上 | なし | HMAC の鍵 |
| `lifetime` | 秒 | 300（サーバー設定の既定） | challenge の寿命。10〜3600 |
| `required` | bool | `false` | PoP に challenge を必須にする |

## 受け入れ条件

- 発行した値は寿命の間 `verify` が `true`。寿命を過ぎると `false`。5 秒より未来の時刻は `false`。
- 1 バイトでも変えた値、他の秘密の値、DPoP-Nonce の値は `false`。
- 既存の DPoP-Nonce のテストがそのまま通る。
- `POST /challenge` が 200 と JSON と `Cache-Control: no-store` を返す。DPoP-Nonce が有効なら `DPoP-Nonce` も付く。
- `with_attestation_challenges` を呼ばないと `/challenge` は 404。
- `AttestationChallengeConfig` と `ChallengeSecret` の `Debug` に秘密が出ない。

## 実装メモ

- 秘密の型は `DpopNonceSecret`（`crates/application/src/config.rs:859`）と同じ作りにする。
- ルートの足し方は登録エンドポイント（`with_registration`）の条件付きルートを手本にする。
