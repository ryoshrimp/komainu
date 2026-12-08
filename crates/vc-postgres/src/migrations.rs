//! The migrations of the Postgres stores. The SQL files must not change: sqlx compares the
//! checksum of every applied migration.

use std::borrow::Cow;

use sqlx::SqlSafeStr;
use sqlx::migrate::{Migration, MigrationType, Migrator};

fn migration(version: i64, name: &'static str, sql: &'static str) -> Migration {
    Migration::new(
        version,
        Cow::Borrowed(name),
        MigrationType::Simple,
        sql.into_sql_str(),
        false,
    )
}

/// The migrations of the issuance and credential offer stores, in one history
/// (`_komainu_vci_migrations`) so that the order in which the stores migrate does not matter.
/// Version 1 is the issuance store, version 2 the credential offers. Version 2 does not depend
/// on a feature: the history must be the same for every build.
#[cfg(feature = "vci")]
pub(crate) fn vci() -> Migrator {
    let mut migrator = Migrator::with_migrations(vec![
        migration(
            1,
            "issuance",
            include_str!("../migrations/vci/0001_issuance.sql"),
        ),
        migration(
            2,
            "credential_offers",
            include_str!("../migrations/vci/0002_credential_offers.sql"),
        ),
    ]);
    migrator.dangerous_set_table_name("_komainu_vci_migrations");
    migrator
}

/// The migrations of the Status List store, recorded in `_komainu_status_list_migrations` so
/// that they do not mix with any other migration history in the database.
#[cfg(feature = "status-list")]
pub(crate) fn status_list() -> Migrator {
    let mut migrator = Migrator::with_migrations(vec![migration(
        1,
        "status_list",
        include_str!("../migrations/status-list/0001_status_list.sql"),
    )]);
    migrator.dangerous_set_table_name("_komainu_status_list_migrations");
    migrator
}
