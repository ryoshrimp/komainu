//! Per-user, per-configuration Credential claims (`credential_data` table) and the
//! format-independent check that `komainu credential-data set` applies to them.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use sqlx::PgPool;
use time::format_description::well_known::Rfc3339;
use time::{Date, OffsetDateTime};

/// One row of `credential_data`.
pub(crate) struct CredentialDataRow {
    pub subject: String,
    pub credential_configuration_id: String,
    /// A JSON object.
    pub claims: Value,
    pub ready: bool,
    pub updated_at: OffsetDateTime,
}

impl fmt::Debug for CredentialDataRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialDataRow")
            .field("subject", &self.subject)
            .field(
                "credential_configuration_id",
                &self.credential_configuration_id,
            )
            .field("claims", &format_args!("<redacted>"))
            .field("ready", &self.ready)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

type RawRow = (String, String, Value, bool, OffsetDateTime);

impl From<RawRow> for CredentialDataRow {
    fn from((subject, credential_configuration_id, claims, ready, updated_at): RawRow) -> Self {
        Self {
            subject,
            credential_configuration_id,
            claims,
            ready,
            updated_at,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct CredentialDataRepository {
    pool: PgPool,
}

impl CredentialDataRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn upsert(
        &self,
        subject: &str,
        configuration_id: &str,
        claims: &Value,
        ready: bool,
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO credential_data (subject, credential_configuration_id, claims, ready) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (subject, credential_configuration_id) \
             DO UPDATE SET claims = $3, ready = $4, updated_at = now()",
        )
        .bind(subject)
        .bind(configuration_id)
        .bind(claims)
        .bind(ready)
        .execute(&self.pool)
        .await
        .map(drop)
    }

    pub async fn get(
        &self,
        subject: &str,
        configuration_id: &str,
    ) -> Result<Option<CredentialDataRow>, sqlx::Error> {
        sqlx::query_as::<_, RawRow>(
            "SELECT subject, credential_configuration_id, claims, ready, updated_at \
             FROM credential_data WHERE subject = $1 AND credential_configuration_id = $2",
        )
        .bind(subject)
        .bind(configuration_id)
        .fetch_optional(&self.pool)
        .await
        .map(|row| row.map(Into::into))
    }

    pub async fn list(&self, subject: Option<&str>) -> Result<Vec<CredentialDataRow>, sqlx::Error> {
        sqlx::query_as::<_, RawRow>(
            "SELECT subject, credential_configuration_id, claims, ready, updated_at \
             FROM credential_data WHERE ($1::text IS NULL OR subject = $1) \
             ORDER BY subject, credential_configuration_id",
        )
        .bind(subject)
        .fetch_all(&self.pool)
        .await
        .map(|rows| rows.into_iter().map(Into::into).collect())
    }

    /// Marks the row ready. `false` when there is no such row.
    pub async fn set_ready(
        &self,
        subject: &str,
        configuration_id: &str,
    ) -> Result<bool, sqlx::Error> {
        sqlx::query(
            "UPDATE credential_data SET ready = TRUE, updated_at = now() \
             WHERE subject = $1 AND credential_configuration_id = $2",
        )
        .bind(subject)
        .bind(configuration_id)
        .execute(&self.pool)
        .await
        .map(|r| r.rows_affected() > 0)
    }

    /// Deletes the row. `false` when there is no such row.
    pub async fn delete(&self, subject: &str, configuration_id: &str) -> Result<bool, sqlx::Error> {
        sqlx::query(
            "DELETE FROM credential_data WHERE subject = $1 AND credential_configuration_id = $2",
        )
        .bind(subject)
        .bind(configuration_id)
        .execute(&self.pool)
        .await
        .map(|r| r.rows_affected() > 0)
    }
}

/// Top-level claims that the issuer sets itself.
const RESERVED: [&str; 9] = [
    "vct",
    "vct#integrity",
    "iss",
    "sub",
    "iat",
    "nbf",
    "exp",
    "cnf",
    "status",
];

/// Checks what holds for every format: a JSON object, no reserved top-level claim, and every
/// object with a `$` key is exactly one of `$full_date`, `$tdate` or `$bytes` with a valid value.
/// The error never contains a claim value.
pub(crate) fn validate_claims(claims: &Value) -> Result<(), String> {
    let Value::Object(map) = claims else {
        return Err("claims must be a JSON object".to_owned());
    };
    if let Some(name) = RESERVED.iter().find(|name| map.contains_key(**name)) {
        return Err(format!(
            "claim `{name}` is set by the issuer and cannot be used"
        ));
    }
    validate_value(claims)
}

/// `YYYY-MM-DD` only (not the ISO 8601 week or ordinal forms).
fn is_full_date(text: &str) -> bool {
    let format = time::format_description::parse_borrowed::<2>("[year]-[month]-[day]")
        .expect("valid format");
    text.len() == 10 && Date::parse(text, &format).is_ok()
}

fn validate_value(value: &Value) -> Result<(), String> {
    match value {
        Value::Array(items) => items.iter().try_for_each(validate_value),
        Value::Object(map) => {
            if !map.keys().any(|key| key.starts_with('$')) {
                return map.values().try_for_each(validate_value);
            }
            let mut entries = map.iter();
            let (Some((key, value)), None) = (entries.next(), entries.next()) else {
                return Err(
                    "an object with a `$` key must be exactly one of `$full_date`, `$tdate` or `$bytes`"
                        .to_owned(),
                );
            };
            if !matches!(key.as_str(), "$full_date" | "$tdate" | "$bytes") {
                return Err(format!("unknown `{key}` key"));
            }
            let Value::String(text) = value else {
                return Err(format!("the value of `{key}` must be a string"));
            };
            let valid = match key.as_str() {
                "$full_date" => is_full_date(text),
                "$tdate" => OffsetDateTime::parse(text, &Rfc3339).is_ok(),
                "$bytes" => URL_SAFE_NO_PAD.decode(text).is_ok(),
                _ => unreachable!("key checked above"),
            };
            if valid {
                Ok(())
            } else {
                Err(format!("invalid value for `{key}`"))
            }
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn err(value: Value) -> String {
        validate_claims(&value).expect_err("rejected")
    }

    #[test]
    fn accepts_plain_and_special_values() {
        validate_claims(&json!({
            "family_name": "Doe",
            "nested": { "list": [1, null, true, { "x": "y" }] },
            "birth_date": { "$full_date": "1990-01-31" },
            "at": { "$tdate": "2030-01-01T00:00:00Z" },
            "photo": { "$bytes": "AQID" },
        }))
        .expect("valid");
    }

    #[test]
    fn rejects_non_objects_and_reserved_claims() {
        assert!(err(json!([1])).contains("JSON object"));
        for name in RESERVED {
            assert!(err(json!({ name: "x" })).contains(name));
        }
    }

    #[test]
    fn allows_reserved_names_below_the_top_level() {
        validate_claims(&json!({ "address": { "iss": "x" } })).expect("valid");
    }

    #[test]
    fn rejects_bad_dollar_objects() {
        assert!(err(json!({ "a": { "$foo": "x" } })).contains("$foo"));
        assert!(err(json!({ "a": { "$full_date": "x", "b": 1 } })).contains("exactly one"));
        assert!(err(json!({ "a": { "$bytes": 1 } })).contains("must be a string"));
        assert!(err(json!({ "a": { "$full_date": "1990-W05-3" } })).contains("$full_date"));
        assert!(err(json!({ "a": { "$full_date": "1990-032" } })).contains("$full_date"));
        assert!(err(json!({ "a": [{ "$full_date": "1990-1-1" }] })).contains("$full_date"));
        assert!(err(json!({ "a": { "$tdate": "yesterday" } })).contains("$tdate"));
        assert!(err(json!({ "a": { "$bytes": "AQID=" } })).contains("$bytes"));
    }

    #[test]
    fn debug_hides_claims() {
        let row = CredentialDataRow {
            subject: "s".into(),
            credential_configuration_id: "c".into(),
            claims: json!({ "secret": "value" }),
            ready: true,
            updated_at: OffsetDateTime::UNIX_EPOCH,
        };
        let text = format!("{row:?}");
        assert!(text.contains("<redacted>") && !text.contains("value"));
    }
}

#[cfg(all(test, feature = "pg-tests"))]
mod pg_tests {
    use serde_json::json;
    use testcontainers_modules::postgres::Postgres;
    use testcontainers_modules::testcontainers::ImageExt;
    use testcontainers_modules::testcontainers::runners::AsyncRunner;

    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    async fn repository_round_trip() {
        let container = Postgres::default()
            .with_tag("16-alpine")
            .start()
            .await
            .expect("start");
        let port = container.get_host_port_ipv4(5432).await.expect("port");
        let url = format!("postgres://postgres:postgres@127.0.0.1:{port}/postgres");
        let pool = komainu::adapter_postgres::connect(
            &komainu::adapter_postgres::PgStoreConfig::new(komainu::domain::Secret::new(url)),
        )
        .await
        .expect("connect");
        komainu::adapter_postgres::migrate(&pool)
            .await
            .expect("migrate");
        let repo = CredentialDataRepository::new(pool);

        assert!(repo.get("s", "c").await.expect("get").is_none());
        repo.upsert("s", "c", &json!({"a": 1}), false)
            .await
            .expect("upsert");
        let first = repo.get("s", "c").await.expect("get").expect("row");
        assert_eq!((first.claims, first.ready), (json!({"a": 1}), false));

        repo.upsert("s", "c", &json!({"a": 2}), false)
            .await
            .expect("upsert");
        repo.upsert("t", "c", &json!({}), true)
            .await
            .expect("upsert");
        let second = repo.get("s", "c").await.expect("get").expect("row");
        assert_eq!(second.claims, json!({"a": 2}));
        assert!(second.updated_at >= first.updated_at);
        assert_eq!(repo.list(None).await.expect("list").len(), 2);
        assert_eq!(repo.list(Some("s")).await.expect("list").len(), 1);

        assert!(repo.set_ready("s", "c").await.expect("ready"));
        assert!(repo.get("s", "c").await.expect("get").expect("row").ready);
        assert!(!repo.set_ready("s", "x").await.expect("ready"));
        assert!(repo.delete("s", "c").await.expect("delete"));
        assert!(!repo.delete("s", "c").await.expect("delete"));
    }
}
