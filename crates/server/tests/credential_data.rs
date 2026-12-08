#![cfg(feature = "pg-tests")]
//! Acceptance tests of `komainu credential-data ...` and the `credential_data` table.

mod common;

use std::path::PathBuf;

use serde_json::{Value, json};
use sqlx::Row;

struct Env {
    _db: common::TestDb,
    pool: sqlx::PgPool,
    config: PathBuf,
}

async fn env() -> Env {
    let db = common::start_db().await;
    let listeners = common::Listeners::bind();
    let config = common::write_config(&db.url, listeners.main_addr(), listeners.ops_addr());
    common::append_issuer(&config);
    let pool = db.pool.clone();
    let env = Env {
        _db: db,
        pool,
        config,
    };
    let out = env.run(&["user", "create", "alice"], Some("correct horse\n"));
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    env
}

impl Env {
    fn run(&self, args: &[&str], stdin: Option<&str>) -> std::process::Output {
        common::run(&self.config, args, stdin)
    }

    fn data(&self, verb: &str, stdin: Option<&str>, extra: &[&str]) -> std::process::Output {
        let mut args = vec![
            "credential-data",
            verb,
            "--user",
            "alice",
            "--configuration",
            "pid",
        ];
        args.extend_from_slice(extra);
        self.run(&args, stdin)
    }
}

fn stderr(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn set_show_list_ready_delete() {
    let env = env().await;
    let claims = json!({ "family_name": "Doe", "birth_date": { "$full_date": "1990-01-31" } });

    let out = env.data("set", Some(&claims.to_string()), &["--pending"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let ready: bool = sqlx::query("SELECT ready FROM credential_data")
        .fetch_one(&env.pool)
        .await
        .expect("row")
        .get(0);
    assert!(!ready);

    let out = env.data("show", None, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let shown: Value = serde_json::from_str(&common::stdout(&out)).expect("json");
    assert_eq!(shown, claims);

    let out = env.run(&["credential-data", "list", "--user", "alice"], None);
    let listed = common::stdout(&out);
    assert!(
        listed.contains("pid") && listed.contains("ready=false"),
        "{listed}"
    );
    assert!(
        !listed.contains("Doe") && !listed.contains("1990"),
        "{listed}"
    );

    assert_eq!(env.data("ready", None, &[]).status.code(), Some(0));
    let out = env.run(&["credential-data", "list"], None);
    assert!(common::stdout(&out).contains("ready=true"));

    assert_eq!(env.data("delete", None, &[]).status.code(), Some(0));
    assert_eq!(env.data("show", None, &[]).status.code(), Some(1));
    assert_eq!(env.data("delete", None, &[]).status.code(), Some(1));
    assert_eq!(env.data("ready", None, &[]).status.code(), Some(1));
}

#[tokio::test(flavor = "multi_thread")]
async fn set_rejects_bad_input() {
    let env = env().await;
    for input in [
        r#"{"iss":"https://evil.example"}"#,
        r#"{"a":{"$foo":"x"}}"#,
        r#"["not an object"]"#,
        "not json",
    ] {
        let out = env.data("set", Some(input), &[]);
        assert_eq!(out.status.code(), Some(2), "{input}: {}", stderr(&out));
    }
    let out = env.data("show", None, &[]);
    assert_eq!(out.status.code(), Some(1));
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_user_exits_1() {
    let env = env().await;
    let out = env.run(
        &[
            "credential-data",
            "show",
            "--user",
            "nobody",
            "--configuration",
            "pid",
        ],
        None,
    );
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
}

#[tokio::test(flavor = "multi_thread")]
async fn set_for_unknown_user_exits_1() {
    let env = env().await;
    let out = env.run(
        &[
            "credential-data",
            "set",
            "--user",
            "nobody",
            "--configuration",
            "pid",
        ],
        Some(r#"{"family_name":"Doe"}"#),
    );
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
}
