#![cfg(feature = "pg-tests")]
//! Acceptance tests of `komainu user claims ...`.

mod common;

use std::path::PathBuf;
use std::process::Output;

use komainu::adapter_postgres::PgUnitOfWorkFactory;
use komainu::application::port::{StoredUserClaims, UnitOfWorkFactory, UserClaimsRequest};
use komainu::application::{claim_names_for_scope, find_user_claims};
use komainu::domain::{ClientId, Subject};
use serde_json::{Value, json};

struct Env {
    db: common::TestDb,
    config: PathBuf,
}

/// A migrated database with the user `alice`.
async fn env() -> Env {
    let db = common::start_db().await;
    let listeners = common::Listeners::bind();
    let config = common::write_config(&db.url, listeners.main_addr(), listeners.ops_addr());
    let env = Env { db, config };
    ok(&env.run(&["user", "create", "alice"], Some("correct horse\n")));
    env
}

impl Env {
    fn run(&self, args: &[&str], stdin: Option<&str>) -> Output {
        common::run(&self.config, args, stdin)
    }

    /// `komainu user claims <verb> <flag> <value>`.
    fn claims(&self, verb: &str, flag: &str, value: &str, stdin: Option<&str>) -> Output {
        self.run(&["user", "claims", verb, flag, value], stdin)
    }

    fn set(&self, claims: &str) -> Output {
        self.claims("set", "--user", "alice", Some(claims))
    }

    fn shown(&self, flag: &str, value: &str) -> Value {
        let out = self.claims("show", flag, value, None);
        ok(&out);
        serde_json::from_str(&common::stdout(&out)).expect("json")
    }

    /// The `sub` of alice.
    fn alice(&self) -> String {
        let out = self.run(&["user", "show", "alice", "--output", "json"], None);
        ok(&out);
        let user: Value = serde_json::from_str(&common::stdout(&out)).expect("json");
        user["user_id"].as_str().expect("user_id").to_owned()
    }

    /// Kind, actor, outcome, subject and details of the audit events about claims, oldest first.
    async fn audit(&self) -> Vec<(String, String, String, Option<String>, String)> {
        sqlx::query_as(
            "SELECT kind, actor, outcome, subject, details::text FROM audit_events \
             WHERE kind LIKE 'user.claims%' ORDER BY occurred_at",
        )
        .fetch_all(&self.db.pool)
        .await
        .expect("audit events")
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[track_caller]
fn ok(output: &Output) {
    assert_eq!(output.status.code(), Some(0), "{}", stderr(output));
}

#[track_caller]
fn silent(output: &Output) {
    ok(output);
    assert_eq!(common::stdout(output), "");
}

#[track_caller]
fn exits(output: &Output, code: i32) {
    assert_eq!(output.status.code(), Some(code), "{}", stderr(output));
    assert_eq!(common::stdout(output), "");
}

#[tokio::test(flavor = "multi_thread")]
async fn set_show_delete_and_audit() {
    let env = env().await;
    let first = json!({"name": "Alice", "email": "a@example.com"});
    let second = json!({"nickname": "Al"});

    silent(&env.set(&first.to_string()));
    assert_eq!(env.shown("--user", "alice"), first);
    silent(&env.set(&second.to_string()));
    assert_eq!(env.shown("--user", "alice"), second);
    silent(&env.claims("delete", "--user", "alice", None));
    exits(&env.claims("show", "--user", "alice", None), 3);
    exits(&env.claims("delete", "--user", "alice", None), 3);

    let alice = env.alice();
    let event = |kind: &str| {
        (
            kind.to_owned(),
            "admin".to_owned(),
            "success".to_owned(),
            Some(alice.clone()),
            "{}".to_owned(),
        )
    };
    assert_eq!(
        env.audit().await,
        [
            event("user.claims_updated"),
            event("user.claims_updated"),
            event("user.claims_deleted"),
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn set_rejects_bad_input_and_keeps_the_row() {
    let env = env().await;
    let stored = json!({"name": "Alice"});
    silent(&env.set(&stored.to_string()));

    // `{"nickname":""}` is 15 bytes, so this is 16385 bytes as JSON.
    let too_large = json!({"nickname": "a".repeat(16_385 - 15)}).to_string();
    assert_eq!(too_large.len(), 16_385);
    for input in [
        r#"{"sub":"x"}"#,
        r#"{"email_verified":"true"}"#,
        r#"{"name":null}"#,
        too_large.as_str(),
        r#"{"name":"a\u0000b"}"#,
        r#"["a"]"#,
        "not json",
    ] {
        exits(&env.set(input), 2);
    }
    let out = env.set(r#""s3cret-value""#);
    exits(&out, 2);
    assert!(!stderr(&out).contains("s3cret"), "{}", stderr(&out));
    // The input is checked before the user is looked up.
    exits(
        &env.claims("set", "--user", "nobody", Some(r#"{"sub":"x"}"#)),
        2,
    );

    assert_eq!(env.shown("--user", "alice"), stored);
    assert_eq!(env.audit().await.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn owner_arguments() {
    let env = env().await;
    exits(&env.claims("set", "--user", "nobody", Some("{}")), 3);
    exits(&env.claims("show", "--user", "nobody", None), 3);
    exits(&env.claims("delete", "--user", "nobody", None), 3);
    exits(&env.claims("show", "--user", "alice", None), 3);

    for verb in ["set", "show", "delete"] {
        exits(&env.run(&["user", "claims", verb], Some("{}")), 2);
        exits(
            &env.run(
                &["user", "claims", verb, "--user", "alice", "--subject", "x"],
                Some("{}"),
            ),
            2,
        );
        exits(&env.claims(verb, "--user", "", Some("{}")), 2);
        exits(&env.claims(verb, "--subject", "", Some("{}")), 2);
    }

    let claims = json!({"name": "Delegated"});
    silent(&env.claims("set", "--subject", "external-1", Some(&claims.to_string())));
    assert_eq!(env.shown("--subject", "external-1"), claims);
    silent(&env.claims("delete", "--subject", "external-1", None));
    exits(&env.claims("show", "--subject", "external-1", None), 3);
    let subjects: Vec<_> = env.audit().await.into_iter().map(|e| e.3).collect();
    assert_eq!(subjects, vec![Some("external-1".to_owned()); 2]);
}

/// F-9: what the binary stored is read by a library user of the same database.
#[tokio::test(flavor = "multi_thread")]
async fn claims_set_by_the_binary_are_found_through_the_store() {
    let env = env().await;
    silent(&env.set(r#"{"name":"Alice","email":"a@example.com"}"#));

    let subject = Subject::try_new(env.alice()).expect("subject");
    let client_id = ClientId::try_new("c1".to_owned()).expect("client id");
    let store = PgUnitOfWorkFactory::new(env.db.pool.clone());
    let mut uow = store.begin().await.expect("begin");
    let found = find_user_claims(
        &StoredUserClaims,
        uow.as_mut(),
        UserClaimsRequest::new(&subject, &client_id, claim_names_for_scope("profile")),
    )
    .await
    .expect("claims");
    assert_eq!(Value::Object(found), json!({"name": "Alice"}));
}
