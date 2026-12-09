# バッチ発行した Credential の発行時刻

- 最終更新: 2026-12-08
- 関連仕様: [OID4VCI 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html) §15.4.1（時刻のクレームの個別のランダム化）、ISO/IEC 18013-5 §9.1.2.4（MSO の `validityInfo`）
- 関連 crate: `komainu-vci`、`komainu`（`StoreCredentialSigner`）、`komainu-server`
- 関連する設計書: [credential-issuer](README.md)、[credential-endpoint.md](credential-endpoint.md)、[deferred-and-notification.md](deferred-and-notification.md)、[server.md](server.md)、[credential-formats §mdoc](../credential-formats/mdoc.md#credential-エンドポイントでの発行)、チェックリスト [OpenID4VCI](../../security/oid4vci.md)・[ISO/IEC 18013-5](../../security/iso18013-5.md)

1 つの要求で発行する Credential（バッチ）が、すべて同じ時刻を持つと、別々の Verifier に別々の Credential を提示しても、時刻を突き合わせれば同じバッチのものだと分かってしまう。OID4VCI §15.4.1 は、発行日や有効期限などの時刻のクレームを、適切な窓（例: 直近 24 時間）の中で個別にランダム化するか、丸める（例: 日の始まり）ことを求めている（SHOULD）。`CredentialEndpoint` は発行時刻の決め方を `IssuanceTime` で選べ、既定は窓 24 時間のランダム化である。

## 振る舞いの決定

### 決め方

| `IssuanceTime` | Credential ごとのずらし幅 `d` |
|---|---|
| `Exact` | 0（すべての時刻が要求の時刻） |
| `Randomized { window }` | 0〜`window` 秒の整数を Credential ごとに引く（既定は `window` が 1 日） |
| `Rounded { unit }` | 要求の時刻（Unix 時刻）を `unit` で割った余り（バッチの中で同じ値）。`unit` が 1 日なら、時刻は UTC のその日の 00:00:00 になる |

- 時刻は秒単位で、`d` も整数秒である。時刻は過去へだけずらす。Verifier が未来の `iat` を拒むことがあるためである。
- `window` と `unit` は、端数を切り捨てた秒数で 1 秒〜7 日でなければならない。外れていると、`CredentialEndpoint` の組み立てが失敗する。
- Deferred Credential エンドポイントも同じ規則に従い、Deferred の要求の時刻を要求の時刻として使う。

### ずらす時刻

- SD-JWT VC の `iat`、`nbf`、`exp`、mdoc の MSO の `signed`、`validFrom`、`validUntil` である。
- データソースが返す `CredentialData` の `not_before` と `expires_at` も、`iat` と同じ `d` だけ前にずれる。データソースが指定した時刻より、最大 `window`（`Rounded` では `unit`）早く使えるようになり、早く期限が切れる。
- 要求の時刻（ずらす前）のまま残すものがある。Status List の割り当ての記録の発行時刻と、Notification・Deferred の記録の発行時刻である。運用で実際の発行時刻を知るためで、Verifier には渡らない。
- 時刻以外の値は対象にしない。SD-JWT の `_sd_alg`、salt、Status List のインデックスは、Credential ごとに異なる。

### 署名証明書の有効期間

- 署名証明書の `notBefore` より前にはずらさない。`d` を「要求の時刻 - `notBefore`」で頭打ちにし、`notBefore` が要求の時刻より後なら `d` は 0 である。
- SD-JWT VC では、`CredentialSigner::not_before` が返す証明書の `notBefore` を使う。返さない署名器（既定）では頭打ちしない。`KeySigner` は `x5c` を付けたとき先頭の証明書の `notBefore` を返し、付けていなければ返さない。facade の `StoreCredentialSigner` は、現在の鍵の証明書の `notBefore` を返す。`not_before` と署名の間に鍵が替わると頭打ちがずれうるが、更新した証明書の `notBefore` は通常過去なので、許容する。
- mdoc は、発行の処理が Credential ごとに決まるチェーンの `notBefore` で頭打ちにする。次を保つ。
  - `signed = 要求の時刻 - d`、`validFrom = max(not_before, 要求の時刻) - d`
  - `validUntil` は、データソースが `expires_at` を返せば `expires_at - d`、返さなければ `min(validFrom + mdoc の有効期間, 証明書の notAfter)`
  - `signed <= validFrom < validUntil`
  - `expires_at` が証明書の `notAfter` より後なら、ずらす前の値で拒む。
- 証明書の `notAfter` で `validUntil` を頭打ちにした結果、値がそろうことには対処しない。同じ証明書で署名した全利用者の Credential で同じ値になるので、利用者を特定する手がかりにならない。

### 乱数

- `Randomized` の `d` は OS の乱数から引く。他の Credential や時刻から推測できない。
- バッチ全体の `d` を、最初の Credential を組み立てる前にまとめて引く。乱数の取得が失敗したら、要求は 500（本文なし）になり、何も署名せず、Status List の枠も割り当てない。

### サーバーの設定

`[credential_issuer]` の `issuance_time`（`"randomized"`、`"rounded"`、`"exact"`。大文字と小文字を区別する。既定は `"randomized"`）と `issuance_time_secs`（1〜604800、既定は 86400。`randomized` の窓、`rounded` の単位で、`exact` でも範囲を確かめる）で選ぶ（[server.md](server.md#検査)）。OpenID4VCI と HAIP は `iat` の鮮度を求めていないので、適合テストの設定は変えず、既定のランダム化のまま走らせて、本番と同じ設定で確かめる（テスト用 PKI の `notBefore` は → [conformance §4.2](../conformance/README.md#42-テスト用-pki)）。

## 設計判断の記録

### 既定を窓 24 時間のランダム化にする

- 決めたこと: 既定は `Randomized { window: 1 日 }` で、`Exact` と `Rounded` も選べる。
- 理由: 既定のままで §15.4.1 を満たす。互換性や運用上の理由があれば `Exact` に戻せる。
- 出どころ: #39、PR #191

### データソースの時刻も同じ幅でずらす

- 決めたこと: `not_before` と `expires_at` を、`iat` と同じ `d` でずらす。
- 理由: `iat` だけをずらすと、`exp - iat` や `nbf - iat` の差から同じバッチだと分かってしまう。その代償は、データソースが指定した時刻より最大 `window` 早く使え、早く期限が切れることで、rustdoc で利用者に伝える。
- 出どころ: #39、PR #191

### `Exact` 以外では ISO/IEC 18013-5 の `signed` から外れる

- 決めたこと: `Exact` 以外では、`signed` が実際の署名時刻より最大 `window`（`Rounded` では `unit`）前になる。OID4VCI §15.4.1 を優先した逸脱として、チェックリストの `signed` の行を「Partially met」にし、理由と証明書の `notBefore` による頭打ちを書く。
- 理由: ISO/IEC 18013-5 §9.1.2.4 は `signed` を MSO に署名した時刻としているが、バッチの Credential を結び付けられなくするために時刻をずらす必要がある。
- 出どころ: #39、PR #191

### 乱数に OS の乱数と剰余を使う

- 決めたこと: `d` は OS の乱数（`Nonce` などと同じ）から 64 ビットを取り、窓の秒数 + 1 の剰余にする。
- 理由: 窓は 7 日（604800 秒）以下なので、剰余の偏りは 2^-44 未満で無視できる。crate の中の Nonce や識別子と同じ乱数源で、依存が増えない。
- 却下した案: スレッドごとの乱数（crate の中で使っていない）、棄却サンプリング（コードが増えるだけ）。
- 出どころ: #39、PR #191

### ビルダーの型は変えず、呼び出し側が時刻を決める

- 決めたこと: `SdJwtVcBuilder` と `IssuerSignedBuilder` は変えず、`CredentialEndpoint` が時刻を決めて渡す。
- 理由: 理由の記録はない。
- 出どころ: #39、PR #191
