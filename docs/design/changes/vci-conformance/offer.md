# Credential Offer と `issuer_state`

- 責務: 運用者が CLI で authorization_code グラントのオファーを作れるようにし、by reference のオファーを Postgres に保存して配信し、
  ウォレットが持ち帰った `issuer_state` を AS で照合する。
- 配置: `crates/vci/migrations/0002_credential_offers.sql`、`crates/vci/src/migrations.rs`、`crates/vci/src/offer/postgres.rs`、
  `crates/vci/src/offer/mod.rs`、`crates/vci/src/credential/postgres.rs`、`crates/server/Cargo.toml`、`crates/vci/src/lib.rs`、`crates/vci/Cargo.toml`、`crates/vci/tests/postgres.rs`、
  `crates/server/src/issuer_state.rs`、`crates/server/src/credential_issuer.rs`、`crates/server/src/cli/credential_offer.rs`、
  `crates/server/src/cli/mod.rs`、`crates/server/src/wiring.rs`、`crates/server/src/serve.rs`、`crates/server/tests/`、`CHANGELOG.md`
- 関連要件: F-6〜F-8、N-2、N-4

## 公開インターフェース

### `komainu-vci`（feature `postgres`）

[README の 4.4](README.md#44-komainu-vci-の-postgrescredentialofferstoreコンポーネント-offermd)。`crates/vci/src/lib.rs` から
`PostgresCredentialOfferStore` を再公開する（`PostgresIssuanceStore` と同じ場所）。`CredentialOfferStore` は feature
`credential-offer` の中にあるので、型は `#[cfg(all(feature = "postgres", feature = "credential-offer"))]` で定義する。
`crates/vci/Cargo.toml` の `[[test]] name = "postgres"` の `required-features` に `credential-offer` を足すか、オファーのテストを
`#[cfg(feature = "credential-offer")]` で囲む（後者にする。既存の issuance のテストを feature で落とさないため）。

マイグレーション:

```sql
CREATE TABLE komainu_vci_credential_offers (
    id TEXT PRIMARY KEY,
    offer JSONB NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX komainu_vci_credential_offers_expires_at ON komainu_vci_credential_offers (expires_at);
```

表の名前は `0001_issuance.sql` の命名に合わせる（実装時に既存の表名の接頭辞を確かめ、同じ規則にする）。

- `put`: `INSERT`（id の衝突は `CredentialOfferStoreError`）。オファーは `CredentialOffer::to_json` の値
- `get(id, now)`: `expires_at > now` の行を `CredentialOffer::from_json` で戻す。壊れた JSON は `CredentialOfferStoreError`
- `delete_expired(now)`: `expires_at <= now` を消し、件数を返す
- マイグレーターを共通にする: `crates/vci/src/migrations.rs`（`#[cfg(feature = "postgres")]`）に
  `pub(crate) fn migrator() -> sqlx::migrate::Migrator` を置き、いま `credential/postgres.rs` が手で組んでいる
  `Migration::new(1, ...)` と `dangerous_set_table_name("_komainu_vci_migrations")` をここへ移し、`Migration::new(2, ...)`
  （`0002_credential_offers.sql` を `include_str!`）を足す。`PostgresIssuanceStore::migrate` と
  `PostgresCredentialOfferStore::migrate` はどちらもこの `migrator()` を流す。version 2 は `credential-offer` feature の有無に
  かかわらず常に含める（表が増えるだけで害はなく、feature ごとに列が変わると「解決できないマイグレーション」になるため）

`Debug` は id を出さない（`<redacted>`）。

### サーバー（`crates/server/src/issuer_state.rs`）

HMAC はワークスペースの `hmac`、`sha2`、`subtle`、`rand`、`base64` を server の依存に足して使う（新しい外部クレートではない。
`crates/application/src/hmac_token.rs` は `pub(crate)` なので使えない）。

```rust
pub(crate) struct IssuerStateKey { secret: Vec<u8> }   // Debug は <redacted>
impl IssuerStateKey {
    /// 32 バイト未満は Err（設定の検査で先に弾くので、ここに来るのはプログラムの誤り）。
    pub fn new(secret: Vec<u8>) -> Result<Self, IssuerStateError>;
    /// 形式は README の 4.3。`ids` は空でない。512 バイトを超えるなら Err。
    pub fn issue(&self, ids: &[String], expires_at: OffsetDateTime) -> Result<String, IssuerStateError>;
    /// 形式、MAC（定数時間で比較）、期限を確かめる。
    pub fn verify(&self, value: &str, now: OffsetDateTime) -> bool;
}
```

`ServerCredentialDatasets::accept_issuer_state` は `verify(request.issuer_state, now)` を返す。

### CLI

```text
komainu credential-offer create --configuration <id> [--configuration <id>...] [--by-reference] [--output uri|json]
```

- `--configuration` は 1 つ以上。設定にない ID は終了コード 2
- `issuer_state` を `issue(ids, now + issuer_state_ttl_secs)` で作り、
  `CredentialOffer::builder(public_base_url).credential_configuration_id(...).authorization_code(AuthorizationCodeGrant::new().issuer_state(...)).build()`
- 既定は by value: `offer.by_value_uri()` を出す
- `--by-reference`: Postgres に接続し、`CredentialOfferEndpoint::new(&metadata, store).publish(&offer, now + offer_ttl_secs)` の URI を出す。
  メタデータは配線と同じ関数で設定から作る（`[credential_keys]` の鍵は不要）
- `--output json`: `{"uri": "...", "offer": {...}}`（スクリプト用）。`uri` 以外の出力はしない
- `[credential_issuer]` がなければ終了コード 2

`issuer_state` を秘密として扱う必要はない（ログインが別に要る）が、ログには出さない（N-2）。

## 振る舞い

- 配線: `CredentialOfferEndpoint::new(&metadata, Arc<PostgresCredentialOfferStore>)` の `router()` を Credential Issuer のルーターに merge する
- 掃除: 既存の掃除のジョブで `delete_expired`
- `komainu migrate`: `PostgresIssuanceStore::migrate` が 0002 も流す（新しい呼び出しは要らない）
- AS: `issuer_state` 付きの PAR／認可要求で `accept_issuer_state` が `false` なら、既存の振る舞い（`invalid_request`）

## エラー

| 場面 | 結果 |
|------|------|
| 期限切れ・改ざん・形式違いの `issuer_state` | AS が拒否（既存のエラー応答） |
| オファーの保存の失敗 | CLI の終了コード 1 |
| 不明・期限切れの by reference の id | 404（ライブラリの既定） |

## 設定

`issuer_state_secret`、`issuer_state_ttl_secs`、`offer_ttl_secs`（[config-wiring.md](config-wiring.md)）。
`issuer_state_secret` が空だと CLI とサーバーで別の値になり、CLI で作ったオファーが通らない。そのため CLI の `credential-offer create` は
`issuer_state_secret` が空なら終了コード 2 にし、設定を促す。

## 受け入れ条件

- [ ] `PostgresCredentialOfferStore` の put／get／期限切れ／delete_expired（pg-tests、`crates/vci/tests/postgres.rs`）
- [ ] 同じ DB で `PostgresIssuanceStore::migrate` → `PostgresCredentialOfferStore::migrate` の順でも逆の順でも、2 回目が成功し
      両方の表が使える（既存の version 1 だけが適用済みの DB に対しても 2 回目が成功する）
- [ ] `IssuerStateKey`: 発行した値が通る、1 バイトの改ざん・期限切れ・別の秘密・形式違いが通らない、512 バイト超は Err
- [ ] CLI `credential-offer create` が by value の URI を出し、`credential_offer` の JSON に `authorization_code.issuer_state` と構成 ID がある
- [ ] CLI `--by-reference` の URI の `credential_offer_uri` を GET するとオファーの JSON が返る（統合テスト）
- [ ] CLI で作った `issuer_state` を付けた PAR が通り、改ざん・期限切れの値は PAR で `invalid_request` になる（統合テスト。
      PAR で受け付けた値は `/authorize` で再照合されないので、拒否は PAR で確かめる）
- [ ] `issuer_state_secret` が空なら CLI が終了コード 2
