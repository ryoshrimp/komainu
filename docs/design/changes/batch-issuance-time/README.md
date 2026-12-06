# バッチ発行した Credential の発行時刻 設計書

- 状態: 実装済み
- 最終更新: 2026-12-07
- 関連: [#39](https://github.com/ryoshrimp/komainu/issues/39)、[changes/credential-endpoint](../credential-endpoint/README.md)、[changes/mdoc-mso](../mdoc-mso/README.md)、[changes/vci-conformance](../vci-conformance/README.md)、[OpenID4VCI 1.0 §15.4.1](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#section-15.4.1)、チェックリスト [OpenID4VCI](../../../security/oid4vci.md)・[ISO/IEC 18013-5](../../../security/iso18013-5.md)

## 1. 概要

`komainu-vci` の `CredentialEndpoint` は、1 つの要求で発行するすべての Credential（バッチ）に同じ時刻 `now`（要求の時刻、秒単位）を使う。そのため、バッチ内の SD-JWT VC の `iat` と mdoc の MSO の `signed`・`validFrom`・`validUntil` がすべて同じ値になる。別々の Verifier に別々の Credential を提示しても、時刻を突き合わせれば同じバッチのものだと分かってしまう。OpenID4VCI 1.0 §15.4.1 は、発行日や有効期限などの時刻のクレームを「適切な窓（例: 直近 24 時間）の中で個別にランダム化するか、丸める（例: 日の始まり）」ことを求めている（SHOULD）。本書では発行時刻の決め方を `IssuanceTime`（`Exact`・`Randomized`・`Rounded`）で選べるようにし、既定を「窓 24 時間のランダム化」にする。

## 2. 要件

### 2.1 利用者と目的

- `komainu-vci` でバッチ発行する Credential Issuer の実装者と `komainu-server` の運用者。Wallet が 1 回ずつ使い捨てる Credential を、Verifier 同士が時刻で結び付けられないようにする。
- 既定のままで §15.4.1 を満たし、互換性や運用上の理由がある場合は `Exact`（今までの挙動）や `Rounded` を選べるようにする。

### 2.2 スコープ

- やること
  - 公開型 `IssuanceTime` と `CredentialEndpointBuilder::issuance_time` を足す。既定は `Randomized { window: 24 時間 }` にする。
  - Credential ごとにずらし幅 `d` を決め、要求の時刻 `now` から `d` だけ過去にずらした時刻を使う。対象は SD-JWT VC の `iat`・`nbf`・`exp` と、mdoc の `signed`・`validFrom`・`validUntil`。データソースが渡す `CredentialData::not_before`・`expires_at` も同じ `d` でずらす。
  - Deferred Credential エンドポイントも同じ規則に従う（どちらも `issue_all` を通る）。
  - SD-JWT VC でも、署名証明書の `notBefore` より前に `iat` をずらさない。そのため `CredentialSigner` に既定実装つきの `not_before` を足す（§4.1）。`KeySigner`（`with_x5c` のとき）と `komainu` の `StoreCredentialSigner` が証明書の `notBefore` を返す。
  - `komainu-server` の `[credential_issuer]` に `issuance_time` と `issuance_time_secs` を足す。
  - CHANGELOG、`crates/vci/README.md`、rustdoc、チェックリスト（OpenID4VCI、ISO/IEC 18013-5）、`config/komainu.example.toml`、設計書の索引を直す。
- やらないこと
  - 内部の記録の時刻を変えること。Status List の `EntryContext::issued_at` と、Notification・Deferred の `IssuedCredentials::issued_at` は、ずらす前の要求の時刻 `now` のままにする（運用で実際の発行時刻を知るために使う。Verifier には渡らない）。rustdoc の説明だけを直す。
  - `docs/getting-started.md` の変更。`CredentialEndpoint::builder` の例は既定（ランダム化）のままで正しいので変えない。
  - 適合テスト（`conformance/vci/`）の設定の変更。既定（ランダム化）のまま走らせ、本番と同じ設定で確かめる（§2.5）。
  - SD-JWT の `_sd_alg`、salt、Status List のインデックスなど、時刻以外の値（salt とインデックスはすでに Credential ごとに異なる）。
  - `komainu-sd-jwt` の `SdJwtVcBuilder` と `komainu-mdoc` の `IssuerSignedBuilder` の変更。時刻は呼び出し側（`CredentialEndpoint`）が決めて渡す。
  - 署名証明書の `notAfter` による `validUntil` の頭打ち（§5.4）で値がそろう場合への対処。同じ証明書で署名した全利用者の Credential で同じ値になるので、利用者を特定する手がかりにならない。
  - 時刻を未来へずらすこと。Verifier は未来の `iat` を拒むことがあるので、過去へだけずらす。

### 2.3 機能要件

| ID | 要件 | 受け入れ条件 |
|---|---|---|
| F-1 | 既定でバッチの時刻がそろわない | 何も設定しない `CredentialEndpoint` で proof 10 個のバッチを発行すると、各 SD-JWT VC の `iat` が `[NOW - 86400, NOW]` に入り、10 個すべてが同じ値ではない |
| F-2 | `Exact` で今までの挙動に戻せる | `issuance_time(IssuanceTime::Exact)` では、バッチのすべての `iat` が `NOW` になる。データソースが `not_before` を返さない mdoc では、`signed` と `validFrom` は `now`、`validUntil` は `now + mdoc_validity`（証明書の `notAfter` で頭打ち）になる |
| F-3 | `Rounded` で丸められる | `Rounded { unit: 1 日 }` では、バッチのすべての `iat` が `NOW - NOW.rem_euclid(86400)`（UTC のその日の 00:00:00）になる。ただし F-6・F-11 の頭打ちが優先され、丸めた値にならないことがある |
| F-4 | データソースの時刻も同じだけずらす | `expires_at = NOW + 1000`、`not_before = NOW + 10` を返すデータソースで、`Randomized` の各 Credential が `iat = NOW - d`、`exp = NOW + 1000 - d`、`nbf = NOW + 10 - d` を満たす（`d` は Credential ごと）。`Rounded` と `Exact` でも同じ式が成り立つ |
| F-5 | mdoc の時刻もずらす | `mso_mdoc` で、`signed = now - d`、`validFrom = max(not_before, now) - d`、`validUntil` は `expires_at - d` か `min(validFrom + mdoc_validity, notAfter)`。`signed <= validFrom < validUntil` は保たれる |
| F-6 | mdoc では証明書より前にずらさない | 署名証明書の `notBefore` が `now - 1 時間` のとき、`Randomized { window: 1 日 }` でも `signed >= notBefore` になる（`d` を `now - notBefore` で頭打ちにする） |
| F-7 | 範囲外の設定を拒む | `window`・`unit` の `whole_seconds()`（端数切り捨て）が 1 未満か 604800 を超えると、`build` が `CredentialEndpointError::InvalidIssuanceTime` を返す。0 秒・0.5 秒・7 日 + 1 秒は拒み、1 秒・7 日・7 日 + 0.5 秒は通る |
| F-8 | 内部の記録は要求の時刻のまま | `Randomized` で発行したとき、Status List の記録の `issued_at`（`EntryContext::issued_at`）と Notification の記録の `IssuedCredentials::issued_at` が `NOW` になる。既存の `crates/vci/tests/status_list.rs` と `crates/vci/tests/notification.rs` の `issued_at == at(NOW)` の確認を既定（`Randomized`）のまま通し、同じテストで Credential の `iat` が `[NOW - 86400, NOW]` に入ることも確かめる |
| F-9 | Deferred でも同じ | Deferred Credential エンドポイントで受け取る Credential の `iat` も、Deferred の要求の時刻を `now` として F-1〜F-5 の規則に従う |
| F-10 | サーバーで選べる | `[credential_issuer]` に何も書かなければ `Randomized { window: 86400 秒 }`。`issuance_time = "rounded"`・`issuance_time_secs = 3600` で `Rounded { unit: 1 時間 }`、`"exact"` で `Exact`。大文字と小文字は区別し、それ以外の文字列（`"Exact"` を含む）、`issuance_time_secs` が 0 か 604800 を超える値は設定エラーになる |
| F-11 | SD-JWT VC でも証明書より前にずらさない | `CredentialSigner::not_before` が `Some(nb)`（`nb` は `now - 1 時間`）を返すとき、`Randomized { window: 1 日 }` でも `iat >= nb` になる（`d` を `now - nb` で頭打ちにする。`nb > now` なら `d = 0`）。`None`（既定実装）なら頭打ちしない。`KeySigner::with_x5c` は先頭の証明書の `notBefore` を、`with_x5c` なしは `None` を返す |

### 2.4 非機能要件

| ID | 項目 | 基準 | 確かめ方 |
|---|---|---|---|
| N-1 | 予測できないこと | `Randomized` の `d` は OS の乱数（`rand::rngs::SysRng`）から引く。`d` を他の Credential や時刻から推測できない | コードレビュー |
| N-2 | 乱数の失敗 | `issue_all` は、最初の Credential を組み立てる前にバッチ全体の `d` をまとめて引く。`SysRng` が失敗したら、その要求は 500（本文なし）になり、何も署名せず、Status List のエントリも割り当てない | コードレビュー（失敗を起こすテストは書かない） |

### 2.5 前提と制約

- 時刻は秒単位（`CredentialEndpoint::now` は端数を切り捨てている）。`d` も整数秒にする。
- mdoc は `signed <= validFrom < validUntil` と、MSO の有効期間が署名証明書の有効期間に収まることを要る（ISO/IEC 18013-5 §9.1.2.4）。`IssuerSignedBuilder::prepare` が前者を確かめる。
- ISO/IEC 18013-5 §9.1.2.4 は `signed` を「MSO に署名した時刻」としている。`Exact` 以外では `signed` が実際の署名時刻より最大 `window`（`Rounded` では `unit`）前になる。これは OpenID4VCI §15.4.1 を優先した逸脱として、チェックリストに書く。
- データソースの `not_before`・`expires_at` も `iat` と同じ `d` でずらす。`iat` だけをずらすと、`exp - iat` と `nbf - iat` の差から同じバッチだと分かってしまうため。その代わり、データソースが指定した時刻より最大 `window` 早く使えるようになり、早く期限が切れる。これは rustdoc と CHANGELOG で利用者に伝える。
- 適合テスト（`conformance/vci/`）は既定のランダム化のまま走らせる。OpenID4VCI と HAIP は `iat` の鮮度を求めていないので、影響はないと見込む。落ちたらそのときに対処する。
- `rand` は `komainu-vci` の依存にすでにある（`SysRng` と `TryRng` を `nonce.rs` などで使っている）。新しい依存は足さない。

## 3. 全体構成

| コンポーネント | 責務 | 配置（ディレクトリ） | 詳細 |
|---|---|---|---|
| `IssuanceTime` | 発行時刻の決め方と、Credential ごとのずらし幅 `d` の計算 | `crates/vci/src/credential/issuance_time.rs`（新規） | 本書 §5.1 |
| `CredentialEndpoint` | `d` を Credential ごとに引き、SD-JWT VC と mdoc の時刻に適用する | `crates/vci/src/credential/endpoint.rs`、`crates/vci/src/credential/mdoc.rs` | 本書 §5.2〜§5.4 |
| `CredentialSigner::not_before` | 署名証明書の `notBefore` を返す（SD-JWT VC の頭打ち用） | `crates/vci/src/credential/signer.rs`、`crates/komainu/src/credential_signer.rs` | 本書 §4.1 |
| `komainu-server` の設定 | `[credential_issuer]` の 2 つのキーを `IssuanceTime` にする | `crates/server/src/config/credential_issuer.rs`、`crates/server/src/credential_issuer.rs` | 本書 §5.5 |

### 3.1 技術選定

| 対象 | 採用 | 理由 | 見送った候補 |
|---|---|---|---|
| 乱数 | `rand::rngs::SysRng`（`TryRng::try_next_u64`） | crate 内の nonce や識別子と同じ。新しい依存が要らない | `ThreadRng`（crate 内で使っていない） |
| 一様な整数 | `try_next_u64() % (n + 1)`（`n` は窓の秒数） | `n <= 604800` なので剰余の偏りは 2^-44 未満で無視できる | 棄却サンプリング（コードが増えるだけ） |

### 3.2 主要な流れ

1. `CredentialEndpoint::handle`（Deferred では `deferred` の処理）が `now` を決め、`issue_all(configuration, data, keys, now, context)` を呼ぶ（変更なし）。
2. `issue_all` は、最初の Credential を組み立てる前に、Credential の数だけ `self.issuance_time.offset(now)` で `d` を引く（Credential ごとに独立）。SD-JWT VC の構成では、続けて `self.signer.not_before()` を 1 回呼び、`Some(nb)` なら各 `d` を `(now - nb).max(0)` で頭打ちにする。どちらかが失敗すれば 500 で、何も署名せず、Status List も割り当てない。
3. `issue_all` は Credential ごとに `d` を渡して `issue` を呼ぶ。SD-JWT VC は `iat = now - d`、`nbf = not_before - d`、`exp = expires_at - d` で組み立てる。mdoc は `d` を `mdoc::issue` に渡し、`mdoc::issue` が証明書の `notBefore` で頭打ちにしてから時刻を決める（mdoc の鎖は `MdocSigner::begin` で Credential ごとに決まるため、頭打ちは `mdoc::issue` で行う）。
4. Status List の割り当て（`EntryContext`）と `IssuedCredentials` には、これまでどおり `now` を使う。

## 4. コンポーネント間の契約

### 4.1 公開 API（`komainu-vci`、feature `credential-endpoint`）

```rust
/// How the Credential Endpoint chooses the times written into a Credential
/// (OpenID4VCI 1.0 section 15.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IssuanceTime {
    /// Every time is the time of the request.
    Exact,
    /// Each Credential is moved back by its own random number of whole seconds in
    /// `0..=window`.
    Randomized { window: time::Duration },
    /// Every time is moved back by `now % unit` (from the Unix epoch, so one day is
    /// 00:00:00 UTC).
    Rounded { unit: time::Duration },
}

impl IssuanceTime {
    /// The largest `window` and `unit`: 7 days.
    pub const MAX: time::Duration = time::Duration::days(7);
}

impl Default for IssuanceTime {
    /// `Randomized { window: 1 day }`.
    fn default() -> Self;
}

impl CredentialEndpointBuilder {
    /// How the times of a Credential are chosen. Default: `IssuanceTime::default()`.
    pub fn issuance_time(mut self, time: IssuanceTime) -> Self;
}

// error.rs: CredentialEndpointError に足す（#[non_exhaustive] なので互換を壊さない）
/// The `window` or `unit` of `issuance_time` is not positive or is more than 7 days.
#[error("issuance_time must be more than 0 and at most 7 days")]
InvalidIssuanceTime,

// signer.rs: CredentialSigner に既定実装つきで足す（既存の実装は変えずにビルドできる）
/// The `notBefore` of the certificate the next signature will carry in `x5c`, if any. The
/// endpoint does not move `iat` before it. Default: `None`.
///
/// # Errors
///
/// [`SignerError`] when it cannot be read. The request is then a 500 and nothing is signed.
fn not_before<'a>(&'a self) -> BoxFuture<'a, Result<Option<OffsetDateTime>, SignerError>> {
    Box::pin(async { Ok(None) })
}
```

- `KeySigner` は `with_x5c` の鎖があれば `chain.not_before()`（`CertificateChain::not_before`、先頭の証明書）を、なければ `None` を返す。
- `komainu` の `StoreCredentialSigner`（`crates/komainu/src/credential_signer.rs`）は、`sd_jwt_vc` のとき今の鍵（`self.current()`、60 秒キャッシュ）の鎖の `not_before()` を返す。`mdoc` で作ったものは今の `sign` と同じく `credential signing key usage mismatch` のエラーにする。`not_before` と `sign` の間に鍵が替わると頭打ちがずれうるが、新しい証明書の `notBefore` は通常過去なので許容し、rustdoc に書く。

- `IssuanceTime` は `komainu_vci::credential::IssuanceTime` と `komainu_vci::IssuanceTime` で公開する。`crates/vci/src/lib.rs` の `credential-endpoint` で cfg した `pub use credential::{...}` のブロックに足す。型には crate の慣例どおり `#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]` を付ける。
- `build` は `InvalidIssuanceTime` を、`InvalidMdocValidity` の検査の直後（feature `mso-mdoc` がなければ最初）に確かめる。rustdoc の検査順の説明にも書く。
- 範囲の判定と計算はどちらも `whole_seconds()`（端数切り捨て）で行う（F-7）。

### 4.2 内部の契約

```rust
impl IssuanceTime {
    /// The number of seconds to move one Credential back: 0 for `Exact`, a fresh random
    /// value in `0..=window` for `Randomized`, `now.unix_timestamp().rem_euclid(unit)` for
    /// `Rounded`. `None` only when the OS random source fails.
    pub(crate) fn offset(&self, now: OffsetDateTime) -> Option<time::Duration>;
}
```

- `issue_all` が Credential の数（`keys` が空なら 1）だけ `offset` を先に引く。`None` は既存の文言にそろえて `internal(&"the OS random number generator failed")`（500）にする（N-2）。
- `issue` と `issue_mdoc` の引数 `now` の後に `offset: time::Duration` を足す。
- `mdoc::issue` の引数 `now` の後に `offset: time::Duration` を足す（§5.4）。

### 4.3 サーバーの設定（`[credential_issuer]`）

| キー | 型 | 既定値 | 意味 |
|---|---|---|---|
| `issuance_time` | 文字列 | `"randomized"` | `"randomized"`、`"rounded"`、`"exact"` のどれか |
| `issuance_time_secs` | 整数 | `86400` | `randomized` の窓、`rounded` の単位（1〜604800）。`exact` でも範囲は確かめる |

- エラーの文言: 文字列が違えば `credential_issuer.issuance_time must be "randomized", "rounded" or "exact"`。秒数は既存の `range("issuance_time_secs", value, 1, 604_800)` を使う（文言は `range` に従う）。
- 文字列は大文字と小文字を区別する。
- `CredentialIssuerSettings` に `pub issuance_time: IssuanceTime` を足す。型は server の既存の規約どおりファサード経由（`komainu::vci::IssuanceTime`）で参照する。

## 5. コンポーネント詳細

### 5.1 `IssuanceTime`

- `offset` の計算
  - `Exact`: `Duration::ZERO`。
  - `Randomized { window }`: `n = window.whole_seconds()`。`SysRng.try_next_u64().ok()? % (n as u64 + 1)` 秒。`issue_all` が Credential ごとに呼ぶので、バッチ内で独立に引く。
  - `Rounded { unit }`: `now.unix_timestamp().rem_euclid(unit.whole_seconds())` 秒。バッチ内では同じ値になる。
- 範囲の検査は `build` で行うので、`offset` は範囲内であることを前提にしてよい（`debug_assert!` を置く）。
- 単体テスト（同じファイルの `#[cfg(test)]`）: `Exact` が 0、`Rounded { 1 日 }` で `1_700_000_000`（`2023-11-14T22:13:20Z`）が `80000` 秒、`Randomized { 10 秒 }` を 1000 回引いてすべて `0..=10` に入り、0 と 10 の両方が少なくとも 1 回出る（出ない確率は約 2×(10/11)^1000 で無視できる）。

### 5.2 `CredentialEndpointBuilder` と `Inner`

- `CredentialEndpointBuilder` と `Inner` に `issuance_time: IssuanceTime` を持たせる。`builder()` の既定は `IssuanceTime::default()`。
- `build` の検査（§4.1）: `Randomized { window }` と `Rounded { unit }` で、`whole_seconds()` が 1 未満か `IssuanceTime::MAX.whole_seconds()` を超えれば `InvalidIssuanceTime`。

### 5.3 `issue_all` と SD-JWT VC（`Inner::issue`）

- `issue_all` は §3.2 の 2 のとおり、ループの前に `d` の列を作る（`signer.not_before()` は SD-JWT VC の構成でだけ呼ぶ。失敗は `internal(&e)`）。Deferred も `issue_all` を通るので同じになる。
- `issue` は渡された `d` で `issued_at(now - d)`。`data.expires_at` があれば `expires_at(at - d)`、`data.not_before` があれば `not_before(at - d)`。
- `status_context` と Status List の割り当て、`Issued` の中身は変えない。

### 5.4 mdoc（`credential/mdoc.rs` の `issue`）

引数を `(signer, doctype, data, holder, now, offset, default_validity, status)` にする。順序:

1. 今と同じく、証明書が `now` で有効でなければエラー。
2. `let d = offset.min(now - not_before);`（`now >= not_before` は 1 で確かめ済みなので負にならない）。
3. `data.expires_at` が `not_after` より後ならエラー（ずらす前の値で確かめる。今と同じ文言）。
4. `signed = now - d`、`valid_from = data.not_before.map_or(now, |at| at.max(now)) - d`。
5. `valid_until = match data.expires_at { Some(at) => at - d, None => (valid_from + default_validity).min(not_after) }`。
6. 今と同じく `valid_until <= valid_from` ならエラー。

### 5.5 サーバー

- `CredentialIssuerSection` に `issuance_time: String`（既定 `"randomized"`）と `issuance_time_secs: u64`（既定 `86400`）を足す。
- 検査は `batch_size` の検査の後に置く。`range` で秒数を `Duration` にし、文字列で `IssuanceTime` の変種を選ぶ（`time::Duration` への変換は `time::Duration::try_from(std::time::Duration)` か `seconds(i64)`）。
- `crates/server/src/credential_issuer.rs` の `CredentialEndpoint::builder(...)` の後に `.issuance_time(settings.issuance_time)` を足す。
- `config/komainu.example.toml` の `[credential_issuer]` の `batch_size` の下に 2 行足す:
  ```toml
  # issuance_time = "randomized"       # "randomized", "rounded" or "exact": how iat (and nbf, exp, mdoc validity) are moved back (OpenID4VCI 1.0 section 15.4.1)
  # issuance_time_secs = 86400         # 1 to 604800: the window of "randomized" or the unit of "rounded"
  ```

### 5.6 文書

- `crates/vci/src/credential/data.rs` の `CredentialData::expires_at`・`not_before` の rustdoc に「`IssuanceTime` のずらし幅だけ前になる（`iat` との差を保つため）」を足す。
- `crates/vci/src/credential/store.rs` の `IssuedCredentials::issued_at` と、`EntryContext` を作る `crates/vci/src/credential/endpoint.rs` の `status_context` の rustdoc を「要求の時刻。Credential の時刻は `IssuanceTime` でこれより前になることがある」にする。`komainu-status-list` の `EntryContext::issued_at`（`crates/status-list/src/store.rs`）の rustdoc も同じ趣旨に直す。
- `docs/security/oid4vci.md` に §15.4.1 の行を足す（Met: `IssuanceTime` の既定、対象の時刻、`Exact` を選べること、テスト名）。
- `docs/security/iso18013-5.md` の §9.1.2.4 の `signed` の行を、`Exact` 以外では `signed` が署名時刻より前になる逸脱と、その理由（OpenID4VCI §15.4.1）と、証明書の `notBefore` で頭打ちにすることに書き直す。状態は「Partially met」にする。
- `crates/vci/README.md` の 172 行目付近の段落（「Supported: issuance of `dc+sd-jwt` ...」）に `IssuanceTime` を一文足す。
- `CHANGELOG.md` の `[Unreleased]`（今は `### Added` だけ）に `### Changed` を新しく作る。
  - T1: Changed に「`komainu-vci`: Credential の時刻（`iat`、`nbf`、`exp`、mdoc の `validityInfo`）が既定で Credential ごとに最大 24 時間前にずれる。データソースの `expires_at`・`not_before` も同じだけ前になる。今までの挙動は `IssuanceTime::Exact`」。Added に `IssuanceTime`、`CredentialEndpointBuilder::issuance_time`、`CredentialEndpointError::InvalidIssuanceTime`、`CredentialSigner::not_before`。
  - T2: Added に `[credential_issuer]` の `issuance_time`・`issuance_time_secs`。Changed の行に「`komainu-server` も既定でずらす」を足す。
- `docs/design/README.md` のロードマップに本書の行を足し、本書の状態を「実装済み」にする。

## 6. タスク計画

```mermaid
graph LR
  T1 --> T2
```

### T1. `komainu-vci` の `IssuanceTime`

- 依存: なし
- 対象: `crates/vci/src/credential/issuance_time.rs`（新規）、`crates/vci/src/credential/mod.rs`、`crates/vci/src/lib.rs`、`crates/vci/src/credential/endpoint.rs`、`crates/vci/src/credential/mdoc.rs`、`crates/vci/src/error.rs`、`crates/vci/src/credential/store.rs`、`crates/vci/src/credential/data.rs`、`crates/vci/src/credential/signer.rs`、`crates/komainu/src/credential_signer.rs`、`crates/status-list/src/store.rs`（`EntryContext::issued_at` の rustdoc）、`crates/vci/tests/credential.rs`、`crates/vci/tests/mdoc.rs`、`crates/vci/tests/deferred.rs`、`crates/vci/tests/status_list.rs`、`crates/vci/tests/notification.rs`、`crates/vci/tests/signer.rs`（と、`iat` や MSO の時刻を `now` と比べて落ちるほかのテスト）、`crates/vci/README.md`、`docs/security/oid4vci.md`、`docs/security/iso18013-5.md`、`CHANGELOG.md`
- 内容: §4.1、§4.2、§5.1〜§5.4、§5.6 のうち `komainu-vci` と `komainu-status-list` とチェックリストの分。F-1〜F-9、F-11、N-1、N-2
- 完了条件:
  - §5.1 の単体テストが通る。
  - 結合テスト: F-1（proof 10 個。メタデータの `batch_size` を 10 以上にする）、F-2（今 `iat == NOW` や `signed == now` を確かめている既存テストは `Exact` を指定して残す）、F-3、F-4（`Randomized` では `NOW - iat` を `d` として `exp`・`nbf` を確かめる）、F-5、F-6（`notBefore` が `now - 1 時間` の証明書を作る）、F-7（0 秒、0.5 秒、1 秒、7 日、7 日 + 0.5 秒、7 日 + 1 秒）、F-8（既存の status_list.rs と notification.rs のテストを既定のまま通し、`iat` の範囲も確かめる）、F-9、F-11（`not_before` を返す試験用の signer と、`KeySigner::with_x5c` の有無）。
  - CLAUDE.md の確認コマンドがすべて通る。
- 検証: `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --features pg-tests -- -D warnings`、`cargo nextest run --workspace --features pg-tests`、`cargo test --doc --workspace --features pg-tests`、`cd site && npm ci && npm run build && npm run check:links`（`docs/` を変えるため）

### T2. `komainu-server` の設定と設計書の索引

- 依存: T1
- 対象: `crates/server/src/config/credential_issuer.rs`、`crates/server/src/credential_issuer.rs`、`crates/server/src/config.rs`（設定のテスト）、`config/komainu.example.toml`、`CHANGELOG.md`、`docs/design/README.md`、本書
- 内容: §4.3、§5.5、§5.6 の残り。F-10
- 完了条件:
  - 設定のテスト: 既定で `Randomized { 86400 秒 }`、`"rounded"`＋`3600` で `Rounded { 1 時間 }`、`"exact"` で `Exact`、`"random"`・`"Exact"`・`0`・`604801` が設定エラーになる（`credential_issuer_rejections` の固定長配列にケースを足し、要素数も直す）。
  - `docs/design/README.md` のロードマップに行があり、本書の状態が「実装済み」。
  - CLAUDE.md の確認コマンドとサイトの確認（`docs/` を変えるため）が通る。
- 検証: T1 と同じ 5 つのコマンド

## 7. 未決事項

なし
