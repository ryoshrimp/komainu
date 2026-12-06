//! The migrations of the Postgres stores, in one history (`_komainu_vci_migrations`) so that the
//! order in which the stores migrate does not matter.

use std::borrow::Cow;

use sqlx::SqlSafeStr;
use sqlx::migrate::{Migration, MigrationType, Migrator};

/// Version 1 is the issuance store, version 2 the credential offers. Version 2 does not depend
/// on a feature: the history must be the same for every build.
pub(crate) fn migrator() -> Migrator {
    let migration = |version, name, sql: &'static str| {
        Migration::new(
            version,
            Cow::Borrowed(name),
            MigrationType::Simple,
            sql.into_sql_str(),
            false,
        )
    };
    let mut migrator = Migrator::with_migrations(vec![
        migration(
            1,
            "issuance",
            include_str!("../migrations/0001_issuance.sql"),
        ),
        migration(
            2,
            "credential_offers",
            include_str!("../migrations/0002_credential_offers.sql"),
        ),
    ]);
    migrator.dangerous_set_table_name("_komainu_vci_migrations");
    migrator
}
