# komainu-vc-postgres

PostgreSQL stores (sqlx) with embedded migrations for the Verifiable Credential crates of [komainu](https://github.com/ryoshrimp/komainu):

- With the feature `vci`: `PostgresIssuanceStore` (the `IssuanceStore` of `komainu-vci`: transactions of the Deferred Credential Endpoint and notification records) and `PostgresCredentialOfferStore` (the `CredentialOfferStore`). Both record their migrations in one history, `_komainu_vci_migrations`, so either store's `migrate` creates both tables.
- With the feature `status-list`: `PostgresStatusListStore` (the `StatusListStore` of `komainu-status-list`), with its own history, `_komainu_status_list_migrations`.

Neither history mixes with `komainu-adapter-postgres`, so the stores can share a database with it. Call `migrate()` once before use.

```rust,no_run
# #[cfg(feature = "status-list")]
# async fn example(pool: sqlx::PgPool) -> Result<(), sqlx::migrate::MigrateError> {
use komainu_vc_postgres::PostgresStatusListStore;

let store = PostgresStatusListStore::new(pool);
store.migrate().await?;
# Ok(())
# }
```

This crate is part of [komainu](https://github.com/ryoshrimp/komainu), an embeddable OAuth 2.0 authorization server. See the repository for documentation.
