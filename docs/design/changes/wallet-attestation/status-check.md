# Status List の確認

> 注: 確認器（取得の port、検証、キャッシュ）は後に `komainu-status-list` へ移した（`StatusListChecker`）。置き場は [key-attestation の status-checker.md](../key-attestation/status-checker.md) を参照。`komainu_application::port` は同じパスで再公開している。

- 責務: attestation の `status.status_list`（`idx`、`uri`）が指す Status List Token（JWT）を取得し、署名と
  クレームを確かめ、`idx` の状態が VALID かを返す。結果のリストをキャッシュする。
- 配置: `crates/application/src/port/status_list.rs`（port）、`crates/application/src/client_attestation/status.rs`
  （検証とキャッシュ）、`crates/adapter-reqwest/src/status_list.rs`（取得の実装）
- 関連要件: F-8、N-2、N-3

## 公開インターフェース

```rust
// komainu_application::port（`port/mod.rs` と crate ルートから再公開）

/// Fetches a Status List Token over HTTP.
pub trait StatusListFetcher: Send + Sync + 'static {
    /// GETs `uri` with `Accept: application/statuslist+jwt` and returns the body.
    fn fetch<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Result<String, StatusListFetchError>>;
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StatusListFetchError {
    #[error("destination not allowed")] Forbidden,
    #[error("timed out")] Timeout,
    #[error("unexpected status {0}")] Status(u16),
    #[error("response too large")] TooLarge,
    #[error("transport error: {0}")] Transport(String),
}
```

```rust
// komainu_application::client_attestation

// crate 内（公開しない）。WalletAttestationAuth が持つ。
pub(crate) struct StatusListChecker { fetcher, clock, max_cache, cache: Mutex<..> }
// Debug はキャッシュの件数だけ。
```

有効にするのは `WalletAttestationConfig::status_checking(max_cache)` と
`WalletAttestationAuth::with_status_fetcher(fetcher)`（[wallet-attestation-auth.md](wallet-attestation-auth.md)）。
確認の関数:

```rust
pub(crate) async fn check(
    &self, client_id: &str, uri: &str, idx: u32, anchors: &TrustAnchors,
) -> Result<CheckOutcome, ClientAuthRejection>;
pub(crate) enum CheckOutcome { Valid, NotValid }
```

```rust
// komainu_adapter_reqwest

#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct StatusListFetcherConfig {
    pub timeout: Duration,                    // 既定 5 秒
    pub max_body_bytes: usize,                // 既定 1 MiB、上限 16 MiB
    pub allow_non_global_for_testing: bool,   // 既定 false
}
impl Default for StatusListFetcherConfig { .. }

pub struct ReqwestStatusListFetcher { .. }
impl ReqwestStatusListFetcher {
    /// Errors: `BuildError::Client` when `max_body_bytes` is 0 or over 16 MiB.
    pub fn new(config: StatusListFetcherConfig) -> Result<Self, BuildError>;
}
impl StatusListFetcher for ReqwestStatusListFetcher { .. }
```

## データ

### attestation の `status`

```json
"status": { "status_list": { "idx": 412, "uri": "https://wallet-provider.example/statuslists/1" } }
```

`status` があるのに `status_list` がない、`idx` が u32 でない、`uri` が `https://` の URL でない →
`Invalid { reason: "attestation_status" }`。`status` に `status_list` 以外のメンバーがあっても無視する。

### Status List Token（JWT）

| 部分 | 項目 | 扱い |
|---|---|---|
| ヘッダー | `typ` | `statuslist+jwt`（`jws::verify` の `require_typ("statuslist+jwt")`。`application/` の前置きは `typ_matches` が外して比べる） |
| | `alg` | ES256 か RS256 |
| | `x5c` | 必須。attestation と同じクライアントのトラストアンカーで `validate_chain`（`CertificateProfile::Basic`） |
| ペイロード | `sub` | 取得した `uri` と完全一致 |
| | `iat` | 必須 |
| | `exp` | あれば `now < exp` |
| | `ttl` | あれば正の整数 |
| | `status_list.bits` | 1、2、4、8（`Bits::new`） |
| | `status_list.lst` | `StatusList::from_lst(bits, lst)` で復号 |

検証の手順: `client_attestation/jwt.rs` の `read_x5c`（wallet-attestation-auth.md と共通）で chain を読み、
`validate_chain` → `jws::verify(token, &[leaf_key], VerifyOptions::new().require_typ("statuslist+jwt").max_token_len(max_body_bytes 相当))`
→ ペイロードを `serde_json` で上の表に照らす。`komainu_status_list` には受け手側の解析関数がない（発行側の
`build_jwt` と `TokenClaims` だけ）ので、復号の `StatusList::from_lst` と `Bits::new` 以外は application の
`client_attestation/status.rs` に書く。

キャッシュ: 復号した `StatusList` と期限を持つ。期限は `now + max_cache` を上限に、`ttl` があれば `now + ttl`、
`exp` があれば `exp` でさらに縮める（`ttl` も `exp` もなければ `now + max_cache`）。最大 1024 件で、溢れたら期限の最も早いものを捨てる。キャッシュはトラスト
アンカーを含めたキーにする（`(client_id, uri)`）。別のクライアントのアンカーで検証したリストを使い回さない。

## 振る舞い

1. キャッシュに `(client_id, uri)` があり期限内なら、それで `idx` を引く。
2. なければ `fetcher.fetch(uri)` → 上の表で検証 → キャッシュに入れる。同じキーへの同時の取得はまとめない
   （単純さを優先。最悪でも同時の要求の数だけ取得する）。
3. `list.get(idx)`: `Some(Status::VALID)` → `Valid`、`Some(その他)` → `NotValid`、`None`（範囲外）→
   `Invalid { reason: "attestation_status" }`。
4. 検証器は `NotValid` を `Invalid { reason: "attestation_revoked" }` にする。
5. 取得の失敗（`StatusListFetchError` のどれでも）、トークンの検証の失敗 → `Unavailable { reason: "status_list_unavailable" }`
   （fail closed、503）。`tracing::warn!` に uri とエラーの種類を出す（トークンの中身は出さない）。

status の確認が無効、または fetcher がないのに `status` がある attestation は
`Unavailable { reason: "status_unchecked" }`（T3 の仮の実装をそのまま残す）。

## エラー

| 状況 | 返すもの | HTTP |
|---|---|---|
| `status` の形が不正、`idx` が範囲外 | `Invalid { reason: "attestation_status" }` | 401 |
| 状態が VALID でない | `Invalid { reason: "attestation_revoked" }` | 401 |
| 取得の失敗、トークンの不正 | `Unavailable { reason: "status_list_unavailable" }` | 503 |
| 確認が無効・fetcher なしで `status` あり | `Unavailable { reason: "status_unchecked" }` | 503 |

## 設定

| キー | 型 | 既定値 | 意味 |
|---|---|---|---|
| `max_cache` | 秒 | 300 | リストを使い回す最長時間（1〜3600） |
| `timeout` | 秒 | 5 | 取得のタイムアウト |
| `max_body_bytes` | バイト | 1048576 | 応答の上限（1〜16 MiB） |

## 受け入れ条件

- メモリの fetcher（テスト内で実装）で:
  - VALID の `idx` → 成功、INVALID・SUSPENDED → `invalid_client`（監査 `attestation_revoked`）、範囲外 → `invalid_client`。
  - 2 回目の要求は fetcher を呼ばない（キャッシュ）。`max_cache` を過ぎると呼ぶ。
  - fetcher が失敗 → 503 `temporarily_unavailable`。
  - 他のクライアントのアンカーで署名されたリスト、`sub` が違うリスト、`typ` が違うリスト → 503。
  - 確認が無効で `status` 付き → 503。
- Status List Token は `komainu_status_list` の発行側（`TokenClaims` と署名）で作るか、テストで JWT を組み立てる。
- `ReqwestStatusListFetcher` は `Accept: application/statuslist+jwt` を送り、非グローバルなアドレスを拒否する
  （既存の adapter のテストの形で）。

## 実装メモ

- adapter は `ReqwestMetadataDocumentFetcher`（`crates/adapter-reqwest/src/metadata_document.rs`）と
  `SafeHttpClient` を手本にする。`get_json` が `Accept` を固定しているなら、`Accept` と Content-Type の確認を
  引数に取る形に広げる（Content-Type は `application/statuslist+jwt` を期待するが、`text/plain` なども許す）。
- application から `komainu-status-list` へ依存を足す（`default-features = false`）。status-list は application に
  依存していないので循環しない。
- x5c の読み方は attestation と同じ関数を使う。
