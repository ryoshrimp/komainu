# Token Status List

- 責務: `[credential_issuer.status_list]` があるとき、発行する Credential に `status` を付け、Status List Token を配信し、
  CLI で失効・停止させられるようにする。
- 配置: `crates/domain/src/credential_key/key.rs`、`crates/adapter-postgres/migrations/0027_credential_key_status_list.sql`、
  `crates/application/src/credential_key/`、`crates/server/src/config.rs`（`[credential_keys]`）、`crates/server/src/cli/credential_key.rs`、
  `crates/status-list/src/signer.rs`、`crates/status-list/src/token.rs`、`crates/komainu/src/credential_signer.rs`、
  `crates/komainu/src/lib.rs`、`crates/server/src/config/credential_issuer.rs`、`crates/server/src/wiring.rs`、
  `crates/server/src/lib.rs`（migrate）、`crates/server/src/cli/credential_status.rs`、`crates/server/src/cli/mod.rs`、
  `crates/server/tests/`、`config/komainu.example.toml`、`CHANGELOG.md`
- 関連要件: F-13、N-4

## 公開インターフェース

### `komainu-status-list`: 署名ごとの鍵の取り出し

`StatusListSigner` は `x5c()` を同期で返し、`sign` だけが非同期である。DB の鍵（更新される）で署名するには、
1 回の署名で使う鍵と証明書を先に取り出す必要がある。そこで既定実装つきのメソッドを足す（既存の実装は壊れない）。

```rust
pub trait StatusListSigner: Send + Sync + 'static {
    // 既存: algorithm, kid, x5c, sign

    /// A signer for one token, fetched just before the token is built: its algorithm, kid and
    /// x5c are written into the header and it signs the token. `None` (the default) uses `self`.
    fn for_token<'a>(&'a self) -> BoxFuture<'a, Result<Option<Box<dyn StatusListSigner>>, SignerError>> {
        Box::pin(async { Ok(None) })
    }
}
```

`build_jwt` と `build_cwt`（`crates/status-list/src/token.rs`）は最初に `for_token()` を呼び、`Some` ならそれでヘッダーを作って署名する。

### 鍵の用途 `status-list`

Status List Token は専用の発行鍵で署名する（Credential の署名鍵と役割を分ける。mdoc だけの構成でも使える）。

- `CredentialKeyUsage` に `StatusList`（`"status-list"`）を足す。`#[non_exhaustive]` ではないので、外部の網羅的な `match` を壊す
  `#[non_exhaustive]` も同時に付ける。CHANGELOG には「`CredentialKeyUsage::StatusList` の追加と `#[non_exhaustive]` の付与
  （どちらも破壊的変更。外部の網羅的な `match` には `_` の腕が要る）」とまとめて書く。いまは 0.1.0 のアルファなので、
  次のアルファ（次のリリース）でそのまま出す
- 証明書のプロファイルは `CertificateProfile::Basic`（`crates/application/src/credential_key/mod.rs` の用途ごとの `match` に足す）。
  `has_certificate()` は `true`（証明書を持つ用途）
- マイグレーション `0027_credential_key_status_list.sql`: `credential_signing_keys_usage_check` を
  `usage IN ('mdoc', 'sd-jwt-vc', 'request-encryption', 'status-list')` に張り替える（`0022` と同じ形。証明書は必須の側）
- `[credential_keys] status_list_trust_anchors`（PEM のパス）を足し、`CredentialKeysSection::load` で
  `CredentialKeyUsage::StatusList` の trust anchors にする。証明書の検査（チェーンが anchors に至る、P-256）は mdoc／sd-jwt-vc と同じ
- CLI `credential-key create --usage status-list --subject ...`（`Usage` に値を足す）
- 既存の `match` の網羅（application、testkit の conformance、adapter-postgres のテスト）を更新する

### facade: `StoreStatusListSigner`（`crates/komainu/src/credential_signer.rs`、feature `status-list`）

```rust
/// Signs Status List Tokens with the current `status-list` credential key and its x5c.
pub struct StoreStatusListSigner { service: CredentialKeyService }
impl StoreStatusListSigner { pub fn new(service: CredentialKeyService) -> Self; }
impl komainu_status_list::StatusListSigner for StoreStatusListSigner {
    // algorithm: ES256。kid／x5c: None。sign: 常に Err（for_token を経ずに呼ばれたとき）
    // for_token: service.current(StatusList) の鍵で KeySigner::new(key).with_x5c(chain) を作って返す
}
```

`lib.rs` から再公開する。

### サーバー設定

```toml
[credential_issuer.status_list]
bits = 1               # 1, 2, 4, 8
list_size = 1024       # 8..=16777216（list_size × bits が 8 の倍数）
ttl_secs = 300         # Status List Token の ttl
validity_secs = 86400  # Status List Token の exp までの長さ
```

```rust
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct StatusListSection { pub bits: u8, pub list_size: u32, pub ttl_secs: u64, pub validity_secs: u64 }
```

検査: `bits` が 1/2/4/8 以外、`list_size` が範囲外、`ttl_secs` が 0、`validity_secs` が `ttl_secs` 以下 → `ConfigError`。
範囲は `komainu_status_list::StatusListConfig::validate` と同じにする（起動時にライブラリより先に同じ理由で拒否する）。
`[credential_keys] status_list_trust_anchors` が空なら `ConfigError`（署名鍵を検証できない）。

### CLI

```text
komainu credential-status list --user <username> [--configuration <id>]
komainu credential-status set --list <list_id> --index <idx> --status valid|invalid|suspended
```

- `list`: `manager.find(EntryQuery::new().subject(sub)[.credential_configuration_id(id)])` を表で出す（list_id、idx、status、構成 ID、client_id）
- `set`: `manager.set_status(&ListId, idx, Status)`。`StatusListError` は理由を出して終了コード 1
- `[credential_issuer.status_list]` がなければ終了コード 2

## 振る舞い

- 配線: `StatusListConfig::new(public_base_url)` に設定の値、`StatusListManager::builder(config, Arc<PostgresStore>, Arc<StoreStatusListSigner>).build()`。
  `CredentialEndpoint::builder(...).status_list(manager.clone())`、`manager.router()` を Credential Issuer のルーターに merge
- 発行時の割り当てと `status` の付与はライブラリが行う（`credential-data` のクレームに `status` を置けないのは T1 の検査どおり）
- `komainu migrate`: `komainu_status_list::PostgresStore::migrate` も流す（`[credential_issuer]` の有無にかかわらず）
- 適合テストのスイートの `credential.status_list_trust_anchor_pem` には `[credential_keys] status_list_trust_anchors` の PEM を渡す
- mdoc の Credential にもライブラリの既定どおり `status` が付く（CWT の Status List）

## エラー

- 鍵がない: Status List Token の要求は 500 か 503（ライブラリの既定）。発行も失敗する
- `set_status` の失敗: CLI の終了コード 1

## 受け入れ条件

- [ ] `for_token` の既定実装で、既存の `KeySigner` の JWT／CWT が変わらない（既存テスト）
- [ ] `for_token` が `Some` を返す署名者で、ヘッダーの `x5c` とその署名者の鍵が使われる（単体テスト）
- [ ] `CredentialKeyUsage::StatusList` の鍵を CLI で作り、証明書を付け、`list` に出る。0027 の後に `status-list` の行が入る（pg-tests）
- [ ] `StoreStatusListSigner` で作った Status List Token の `x5c` が現在の `status-list` 鍵の証明書で、署名がその鍵で検証できる
- [ ] `[credential_issuer.status_list]` があると、発行した SD-JWT VC に `status.status_list.{idx, uri}` があり、`uri` を GET すると
      `statuslist+jwt` が返る（統合テスト）
- [ ] `credential-status list` に発行した Credential のエントリーが出て、`set --status invalid` の後の Status List Token でその idx が 1
- [ ] 検査の各項目で `ConfigError`

## 実装メモ

- `for_token` が返す `KeySigner` は `komainu_status_list::KeySigner`（`with_x5c` を持つ）。`komainu_vci::KeySigner` とは別の型。
