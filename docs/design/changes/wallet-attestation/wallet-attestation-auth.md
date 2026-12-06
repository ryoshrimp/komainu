# WalletAttestationAuth

- 責務: `ExtensionClientAuth` の実装として、Client Attestation と PoP（通常モード）または DPoP（combined モード）を
  検証する。クライアントごとのトラストアンカーで x5c を確かめ、challenge と鮮度と `status` を確かめる。
- 配置: `crates/application/src/client_attestation/`（`mod.rs`、`config.rs`、`auth.rs`、`jwt.rs`）、
  `crates/application/tests/wallet_attestation.rs`
- 関連要件: F-1〜F-9、N-1

## 公開インターフェース

```rust
// komainu_application::client_attestation

pub const ATTEST_JWT_CLIENT_AUTH: &str = "attest_jwt_client_auth";
pub const ATTEST_JWT_CLIENT_AUTH_DPOP: &str = "attest_jwt_client_auth_dpop";
pub const CLIENT_ATTESTATION_HEADER: &str = "OAuth-Client-Attestation";
pub const CLIENT_ATTESTATION_POP_HEADER: &str = "OAuth-Client-Attestation-PoP";
pub const CLIENT_ATTESTATION_CHALLENGE_HEADER: &str = "OAuth-Client-Attestation-Challenge";

/// Settings of Attestation-Based Client Authentication.
#[derive(Clone)]
pub struct WalletAttestationConfig { .. }

impl WalletAttestationConfig {
    /// No trusted clients, PoP iat window 60 s, no attestation age limit,
    /// combined mode on, `client_attestation_pop_methods_supported` not published,
    /// no challenge, no status checks.
    pub fn new() -> Self;
    /// Trusts attestations for `client_id` signed by a chain to one of `anchors`.
    /// Calling it again for the same `client_id` replaces the anchors.
    pub fn trust(self, client_id: impl Into<String>, anchors: TrustAnchors) -> Self;
    /// Accepted skew of the PoP `iat` (both directions). 1 to 600 seconds, else `build` fails.
    pub fn pop_iat_window(self, window: Duration) -> Self;
    /// Rejects an attestation whose `iat` is older than `max_age` with `use_fresh_attestation`.
    /// Without it, only `exp` limits the attestation.
    pub fn max_attestation_age(self, max_age: Duration) -> Self;
    /// `false` turns off combined mode: clients registered with `attest_jwt_client_auth_dpop`
    /// must then use the PoP JWT, and the metadata no longer lists `dpop_combined`. Default `true`.
    pub fn combined_mode(self, enabled: bool) -> Self;
    /// Whether to publish `client_attestation_pop_methods_supported`. draft-12 reads its
    /// presence as "an attestation is required", which is wrong for a server that also has
    /// other clients, so the default is `false`.
    pub fn advertise_pop_methods(self, advertise: bool) -> Self;
    /// Turns on attestation challenges (`challenge_endpoint`). `WalletAttestationAuth::new`
    /// makes the `AttestationChallenges` with its clock.
    pub fn challenges(self, config: AttestationChallengeConfig) -> Self;
    /// Checks the `status` claim, reusing a fetched list for at most `max_cache`
    /// (1 to 3600 s, else `new` fails). Without it, an attestation with `status` is rejected
    /// (fail closed). T4 で足す。
    pub fn status_checking(self, max_cache: Duration) -> Self;
}
// Debug は client_id の一覧と設定値だけを出す（アンカーの中身は出さない）。

pub struct WalletAttestationAuth { .. }

impl WalletAttestationAuth {
    /// Errors: `WalletAttestationConfigError` when a value is out of range or no client is trusted.
    pub fn new(config: WalletAttestationConfig, clock: Arc<dyn Clock>)
        -> Result<Self, WalletAttestationConfigError>;
    /// The fetcher for status checks (T4). Without it while status checking is on, an
    /// attestation with `status` fails with `Unavailable { reason: "status_unchecked" }`.
    pub fn with_status_fetcher(self, fetcher: Arc<dyn StatusListFetcher>) -> Self;
    /// The challenges to serve at `POST /challenge`, when turned on.
    pub fn challenges(&self) -> Option<AttestationChallenges>;
    /// Whether status checking is on (the builder then needs a fetcher).
    pub fn status_checking_enabled(&self) -> bool;
}

impl ExtensionClientAuth for WalletAttestationAuth { .. }

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WalletAttestationConfigError {
    #[error("no client is trusted")] NoTrustedClient,
    #[error("pop_iat_window must be 1 to 600 seconds")] PopIatWindow,
    #[error("max_attestation_age must be positive")] MaxAttestationAge,
    #[error("status max_cache must be 1 to 3600 seconds")] StatusMaxCache,
}
```

`TrustAnchors` は `komainu_jose::TrustAnchors`（既存）。

### `ExtensionClientAuth` の各メソッド

| メソッド | 返すもの |
|---|---|
| `method` | `"attest_jwt_client_auth"` |
| `additional_methods` | 常に `["attest_jwt_client_auth_dpop"]`（combined を切っても、その方式で登録したクライアントは PoP JWT で認証できる） |
| `advertised_methods` | combined モードが有効なら両方、無効なら `["attest_jwt_client_auth"]`（combined の方式名を広告しない） |
| `credential_names` | `CredentialNames::new(vec!["OAuth-Client-Attestation".into(), "OAuth-Client-Attestation-PoP".into()], vec![])`（`DPoP` は含めない。コアが読む） |
| `signing_alg_values` | 空（`token_endpoint_auth_signing_alg_values_supported` は PoP JWT のアルゴリズムではないので出さない） |
| `metadata(issuer)` | README §4.5 のとおり |
| `identify` | 下の「識別」 |
| `verify` | 下の「検証」 |

## データ

### Client Attestation（JWS Compact）

| 部分 | 項目 | 扱い |
|---|---|---|
| ヘッダー | `typ` | `oauth-client-attestation+jwt` でなければ拒否 |
| | `alg` | ES256 か RS256 |
| | `x5c` | 必須。1〜10 個の文字列で、各々 base64 標準アルファベットでパディングありの DER（RFC 7515 §4.1.6）。パディングなし・base64url は拒否（`attestation_chain`）。先頭が署名鍵の証明書。末尾にトラストアンカーそのものを含めてもよい（`validate_chain` が同じ DER のアンカーを落とす）。HAIP どおりアンカーを含めなくても通る |
| | `kid`、`jwk` など | 無視 |
| ペイロード | `sub` | 必須の文字列。クライアント ID |
| | `exp` | 必須の数値。`now >= exp` なら拒否 |
| | `iat` | 必須の数値。`iat > now + 60s` なら拒否。`max_attestation_age` を超えて古ければ `UseFreshAttestation` |
| | `nbf` | あれば `now + 60s < nbf` で拒否 |
| | `cnf.jwk` | 必須。公開鍵の JWK（秘密のパラメーターがあれば拒否）。ES256 か RS256 の鍵 |
| | `status` | あれば `status.status_list.{idx, uri}` を [status-check.md](status-check.md) で確かめる |
| | `iss`、`wallet_name`、`wallet_link` など | 無視 |

大きさの上限: attestation、PoP ともに 16 KiB（`VerifyOptions::max_token_len`）。

### PoP（通常モード）

| 部分 | 項目 | 扱い |
|---|---|---|
| ヘッダー | `typ` | `oauth-client-attestation-pop+jwt` |
| | `alg` | ES256 か RS256 で、`cnf.jwk` の鍵で検証できる |
| ペイロード | `aud` | 必須。文字列が `issuer` と一致するか、配列が `issuer` を含む |
| | `jti` | 必須の文字列。1〜255 文字 |
| | `iat` | 必須の数値。`|now - iat| <= pop_iat_window` |
| | `challenge` | あれば `AttestationChallenges::verify` で確かめる |
| | その他（`iss`、`exp`、`nonce`） | 無視 |

## 振る舞い

### 識別（`identify`）

1. `OAuth-Client-Attestation` の値（1 つ）を取り、`.` で 3 つに分けたペイロード部を base64url で復号し、
   JSON の `sub` を文字列で返す。署名は見ない（コアがクライアントを探すためだけに使う）。
2. ヘッダーがない、壊れている、`sub` がない・文字列でないなら `None`（コアが `invalid_client` にする）。

### 検証（`verify`）

モードは要求で決める（draft-12 §7）。`OAuth-Client-Attestation-PoP` があれば通常モード、なくて `request.dpop_jkt`
があれば combined モード、どちらもなければ `Invalid { reason: "missing_pop" }`。登録の方式は「許すモード」を表す。

| 登録の方式（`request.method`） | 通常モード | combined モード |
|---|---|---|
| `attest_jwt_client_auth` | 可 | 不可（`missing_pop`） |
| `attest_jwt_client_auth_dpop` | 可 | 可（`combined_mode(false)` なら `method_disabled`） |

どちらのモードも 1〜5 を行い、6 以降が分かれる。

1. `request.client.client_id()` のトラストアンカーを引く。なければ `Invalid { reason: "untrusted_client" }`。
2. attestation のヘッダー部を復号して `typ`、`alg`、`x5c` を読む（`komainu_jose::jws::Header` は `x5c` を
   出さないので、`client_attestation/jwt.rs` の共通関数 `read_x5c(token) -> Result<CertificateChain, _>` で読む。
   status-check.md の Status List Token も同じ関数を使う）。
   `validate_chain(&chain, anchors, CertificateProfile::Basic, now)`。失敗は `Invalid { reason: "attestation_chain" }`。
3. `jws::verify(attestation, &[chain.leaf_key().clone()], VerifyOptions::new().require_typ("oauth-client-attestation+jwt").max_token_len(16384))`。
   失敗は `Invalid { reason: "attestation_signature" }`。
4. ペイロードのクレームを上の表で確かめる。`sub != client_id` は `Invalid { reason: "attestation_sub" }`。
   期限切れなどは `Invalid { reason: "attestation_claims" }`。古すぎる `iat` は `UseFreshAttestation`。
5. `request.presented.client_id`（フォームの `client_id`）があり `sub` と違えば `Invalid { reason: "client_id_mismatch" }`。
   コアは比べない（`identify` の文書のとおり）ので、ここで必ず比べる。
6. 通常モード:
   1. `cnf.jwk` の鍵で PoP を `jws::verify`（`require_typ("oauth-client-attestation-pop+jwt")`）。失敗は
      `Invalid { reason: "pop_signature" }`。
   2. `aud`、`iat`、`jti` を確かめる。失敗は `Invalid { reason: "pop_claims" }`。
   3. challenge: PoP に `challenge` があれば検証し、無効なら `UseChallenge { challenge: challenges.issue() }`。
      `challenge` がなく、challenge が必須なら `UseChallenge { .. }`。challenge を設定していないのに PoP に
      `challenge` があれば無視する。
   4. 結果は `ClientAuthVerified::new().with_used_jti(jti, iat + pop_iat_window).with_instance_key(cnf の Thumbprint)`
      （`VerifyingKey::thumbprint()` の `String` を `Jkt` に変換する。失敗は内部の誤りなので `Failed`）
      （status の確認の後に返す）。
7. combined モード:
   1. `request.method` が `attest_jwt_client_auth` なら `Invalid { reason: "missing_pop" }`。
      `combined_mode(false)` なら `Invalid { reason: "method_disabled" }`。
   2. `cnf.jwk` の Thumbprint（`VerifyingKey::thumbprint()`）が `dpop_jkt` と違えば `Invalid { reason: "dpop_key_mismatch" }`。
   3. challenge は使わない（鮮度は DPoP の nonce による。draft-12 §7.4）。
   4. 結果は `ClientAuthVerified::new().with_instance_key(dpop_jkt.clone())`（jti はコアの DPoP の記録で済む）。
   PAR・revoke・introspect は DPoP ヘッダーを渡さない（`dpop_jkt` が `None`）ので、そこでは通常モードだけが使える。
8. status: attestation に `status` があれば確かめる（T4）。T3 では `status` があれば
   `Unavailable { reason: "status_unchecked" }`。

`reason` は監査に残る固定の文字列。トークンの中身は出さない。

### メタデータ

README §4.5。`client_attestation_pop_methods_supported` は `advertise_pop_methods(true)` のときだけ出し、
combined モードが有効なら `["attestation_pop_jwt", "dpop_combined"]`、無効なら `["attestation_pop_jwt"]`。`challenge_endpoint` は
`challenges` を設定したときだけ `format!("{issuer}/challenge")`。

## エラー

| 状況 | 返すもの | HTTP |
|---|---|---|
| アンカーがない、チェーン・署名・クレームの不正、`sub` の不一致、PoP の不正、DPoP の鍵の不一致 | `Invalid { reason }` | 401 `invalid_client` |
| challenge がない（必須）・無効 | `UseChallenge { challenge }` | 400 `use_attestation_challenge` |
| attestation が古い | `UseFreshAttestation` | 400 `use_fresh_attestation` |
| status を確かめられない | `Unavailable { reason }` | 503 |
| status が VALID でない | `Invalid { reason: "attestation_revoked" }` | 401 |

## 設定

ライブラリ（`WalletAttestationConfig::new`）の既定値。サーバーの設定ファイルの既定値は別で、変換の規則とともに
[wiring.md](wiring.md) に書く。

| 項目 | 既定値 |
|---|---|
| `pop_iat_window` | 60 秒（1〜600） |
| `max_attestation_age` | なし（指定するなら正の値。0 は `MaxAttestationAge` エラー） |
| `combined_mode` | 有効 |
| `advertise_pop_methods` | 無効 |
| challenge | なし |
| status の確認 | なし（`status` 付きの attestation は 503）。`status_checking(max_cache)` の `max_cache` は 1〜3600 秒 |

challenge を必須にして combined モードを有効にする場合、DPoP の nonce も有効でないと combined の要求は鮮度を
確かめないまま通る。この組み合わせはファサードの `build` で拒否する（wiring.md）。

## 受け入れ条件

`crates/application/tests/wallet_attestation.rs`（メモリの store、`TestCa` で証明書を作る）で、トークン
エンドポイント（client_credentials か pre-authorized_code のどちらか既存のテストで使いやすいもの）と PAR について:

- 正しい attestation と PoP で成功する（F-1）。
- 他のクライアントのアンカーで署名された attestation、x5c がない、`typ` が違う、`exp` 切れ、`cnf.jwk` に `d` がある、
  `sub` と `client_id` の不一致 → `invalid_client`（F-2、F-3）。
- PoP の `aud` が違う、`iat` が 61 秒ずれる、別の鍵で署名、`jti` がない → `invalid_client`。同じ PoP の 2 回目 → `invalid_client`（F-4）。
- combined（`attest_jwt_client_auth_dpop` で登録）: DPoP Proof の鍵が `cnf.jwk` と同じなら成功し、違えば `invalid_client`。
  同じクライアントが PoP ヘッダーを付ければ通常モードで成功し、PAR でも通常モードで成功する（F-5）。
  `attest_jwt_client_auth` で登録したクライアントが PoP なし・DPoP ありで来ると `invalid_client`（`missing_pop`）。
  `combined_mode(false)` では `_dpop` のクライアントの combined が `invalid_client`（`method_disabled`）、通常モードは成功する。
- 成功時の `ClientAuthVerified` が `cnf.jwk` の Thumbprint をインスタンス鍵として持つ（両モード）。
- x5c にトラストアンカーを含めても成功し、パディングなしの base64 の x5c は `invalid_client`。
- challenge 必須: challenge なし → `UseAttestationChallenge`（値が `verify` で通る）。発行した challenge 付きで成功。
  期限切れの challenge → `UseAttestationChallenge`（F-6）。
- `max_attestation_age` を超えた `iat` → `UseFreshAttestation`（F-7）。
- メタデータの値（README §4.5）が、combined の有無、challenge の有無、`advertise_pop_methods` で切り替わる（F-9）。
- `WalletAttestationConfig` の `Debug` にアンカーの中身が出ない（N-1）。

## 実装メモ

- x5c のヘッダーの読み方は `crates/vci/src/credential/signer.rs` の書き方と対になる（base64 標準）。
- 証明書と鍵は `komainu_jose::test_util::TestCa`（`test-util` feature）で作る。application の dev-dependencies に
  `komainu-jose` の `test-util` があるか確かめる。
- `identify` で署名なしにペイロードを読むのは、コアがクライアントを探すためだけ。`verify` で必ず署名を確かめる。
