# komainu-status-list

[Token Status List](https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/21/) (draft-ietf-oauth-status-list-21) for komainu: the Status Issuer and the Status Provider. The crate is pinned to draft 21. It does not fetch or validate Status List Tokens (the Verifier side).

- `StatusList`: 1, 2, 4 or 8 bits per status, compressed with ZLIB and encoded as base64url (the `lst` of a Status List Token)
- `build_jwt` and `build_cwt`: the Status List Token as a JWT (`statuslist+jwt`) or a CWT (`application/statuslist+cwt`), signed with a `StatusListSigner` (`KeySigner` for a key in memory, optionally with `x5c`; a CWT is ES256 only)
- `StatusListManager`: allocates a random index from several open lists without ever reusing one, closes a list that is filling up and opens a new one, changes a status (`set_status`; INVALID is final), finds entries by their context, and caches the signed tokens until `ttl`
- `MemoryStore`; the Postgres store, `PostgresStatusListStore`, is in `komainu-vc-postgres` (its own migration history, so it can share a database with `komainu-adapter-postgres`)
- With the feature `axum`, `StatusListManager::router` serves `GET {base}/status-lists/{list_id}` (a JWT or a CWT chosen by `Accept`, with CORS) and the Aggregation `GET {base}/status-lists`

```rust
use std::sync::Arc;

use komainu_jose::SigningKey;
use komainu_status_list::{
    EntryContext, KeySigner, MemoryStore, Status, StatusListConfig, StatusListManager, TokenFormat,
};
use time::OffsetDateTime;
use url::Url;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manager = StatusListManager::builder(
        StatusListConfig::new(Url::parse("https://issuer.example/vc")?),
        Arc::new(MemoryStore::new()),
        Arc::new(KeySigner::new(SigningKey::generate_es256()?)),
    )
    .build()?;

    // Give a Credential an entry, and put this in its `status` claim.
    let entry = manager
        .allocate(EntryContext {
            subject: Some("alice".to_owned()),
            client_id: "wallet".to_owned(),
            credential_configuration_id: "identity".to_owned(),
            credential_identifier: None,
            issued_at: OffsetDateTime::now_utc(),
        })
        .await?;
    let status = entry.to_json(); // {"status_list": {"idx": ..., "uri": ...}}
    assert_eq!(status["status_list"]["idx"], entry.idx);

    // Revoke it later. The next token shows the new status.
    manager.set_status(&entry.list_id, entry.idx, Status::INVALID).await?;
    let token = manager.token(&entry.list_id, TokenFormat::Jwt).await?;
    assert!(token.is_some());
    Ok(())
}
```

Serve the tokens with the feature `axum`. The router does not compress its answers: a Status List
can be large, so wrap it in `tower_http::compression::CompressionLayer` (your application adds
`tower-http` with the feature `compression-gzip`).

```rust,ignore
let app = manager.router().layer(tower_http::compression::CompressionLayer::new());
```

`komainu-vci` has the feature `status-list`, which gives every Credential of the Credential
Endpoint its own entry and writes the `status` claim. There is no HTTP API to change a status: call
`set_status` from your application. A request with a `time` query (a past Status List Token) answers
`501`. The requirements of the draft are in the
[checklist](https://github.com/ryoshrimp/komainu/blob/main/docs/security/status-list.md).
