//! Acceptance tests of the user claims design: the check, the scope table, the caller's entry
//! point and the admin use cases.

mod common;

use std::sync::Arc;

use common::*;
use komainu_application::{
    AdminError, AuditActor, AuditKind, InvalidUserClaims, StoredUserClaims, UnitOfWorkFactory,
    UserClaims, UserClaimsOwner, UserClaimsRecord, UserClaimsRequest, claim_names_for_scope,
    find_user_claims, validate_user_claims,
};
use komainu_domain::{ClientId, NewPassword, Secret, Subject, Username};
use komainu_testkit::{StaticUserClaims, TestEnv};
use serde_json::{Map, Value, json};

fn map(value: Value) -> Map<String, Value> {
    value.as_object().cloned().unwrap()
}

fn username(name: &str) -> Username {
    Username::try_new(name.to_owned()).unwrap()
}

fn subject(value: &str) -> Subject {
    Subject::try_new(value.to_owned()).unwrap()
}

fn create_user(fx: &Fixture, name: &str) -> Subject {
    let password = NewPassword::try_new(Secret::new(PASSWORD.to_owned())).unwrap();
    let view = block_on(fx.admin.create_user(&ctx(), username(name), password)).unwrap();
    Subject::from(view.id)
}

/// The claims named in `names` that `find_user_claims` returns from `source`.
fn find(
    fx: &Fixture,
    source: &dyn UserClaims,
    who: &Subject,
    names: &[&str],
) -> Map<String, Value> {
    let client_id = ClientId::try_new("c1".to_owned()).unwrap();
    block_on(async {
        let mut uow = fx.env.store.begin().await.unwrap();
        let request = UserClaimsRequest::new(who, &client_id, names);
        find_user_claims(source, uow.as_mut(), request)
            .await
            .unwrap()
    })
}

fn record(fx: &Fixture, who: &Subject) -> Option<UserClaimsRecord> {
    fx.env.store.state().user_claims.get(who).cloned()
}

fn check(claims: Value) -> Result<(), InvalidUserClaims> {
    validate_user_claims(&map(claims))
}

/// `{"a":"xx..."}` of exactly `len` bytes.
fn sized(len: usize) -> Value {
    let claims = json!({"a": "x".repeat(len - r#"{"a":""}"#.len())});
    assert_eq!(serde_json::to_vec(&claims).unwrap().len(), len);
    claims
}

#[test]
fn accepts_standard_and_other_claims() {
    assert_eq!(check(json!({})), Ok(()));
    assert_eq!(
        check(json!({
            "name": "Alice",
            "email": "a@example.com",
            "email_verified": false,
            "phone_number_verified": true,
            "updated_at": 0,
            "address": {"country": "JP", "region": ""},
            "custom": {"nested": null, "list": [1, null]},
            "other": "",
            "flag": 1.5,
        })),
        Ok(())
    );
    assert_eq!(check(json!({"address": {}})), Ok(()));
}

#[test]
fn limits_the_serialized_size() {
    assert_eq!(check(sized(16384)), Ok(()));
    assert_eq!(check(sized(16385)), Err(InvalidUserClaims::TooLarge));
    // The size is checked before anything else.
    let claims = json!({"sub": "\u{0}", "a": "x".repeat(16384)});
    assert_eq!(check(claims), Err(InvalidUserClaims::TooLarge));
}

#[test]
fn rejects_u0000_at_any_depth() {
    for claims in [
        json!({"a\u{0}": 1}),
        json!({"a": "x\u{0}"}),
        json!({"a": [{"b": "\u{0}"}]}),
        json!({"a": {"b\u{0}": true}}),
        json!({"sub": "\u{0}"}),
    ] {
        assert_eq!(check(claims), Err(InvalidUserClaims::NulCharacter));
    }
}

#[test]
fn rejects_reserved_names_before_null_and_null_before_the_type() {
    for name in [
        "sub",
        "iss",
        "aud",
        "exp",
        "iat",
        "nbf",
        "jti",
        "auth_time",
        "nonce",
        "acr",
        "amr",
        "azp",
        "at_hash",
        "c_hash",
        "s_hash",
        "sid",
        "cnf",
        "_claim_names",
        "_claim_sources",
    ] {
        for value in [json!("x"), Value::Null] {
            assert_eq!(
                validate_user_claims(&Map::from_iter([(name.to_owned(), value)])),
                Err(InvalidUserClaims::Reserved(name.to_owned()))
            );
        }
    }
    for name in ["name", "email_verified", "custom"] {
        assert_eq!(
            validate_user_claims(&Map::from_iter([(name.to_owned(), Value::Null)])),
            Err(InvalidUserClaims::Null(name.to_owned()))
        );
    }
}

#[test]
fn checks_the_types_of_standard_claims_without_showing_the_value() {
    let strings = ["profile", "email", "phone"]
        .into_iter()
        .flat_map(claim_names_for_scope)
        .copied()
        .filter(|n| !n.ends_with("_verified") && *n != "updated_at");
    let text = "a non-empty string";
    let mut cases: Vec<(&str, Value, &str)> = strings
        .flat_map(|name| [(name, json!(""), text), (name, json!(31337), text)])
        .collect();
    cases.extend([
        ("email_verified", json!("true"), "a boolean"),
        ("phone_number_verified", json!(1), "a boolean"),
        ("updated_at", json!(-1), "a non-negative integer"),
        ("updated_at", json!(1.0), "a non-negative integer"),
        ("updated_at", json!("31337"), "a non-negative integer"),
        ("address", json!("31337"), "an object of strings"),
        ("address", json!({"country": 31337}), "an object of strings"),
        ("address", json!({"country": null}), "an object of strings"),
    ]);
    for (name, value, expected) in cases {
        let error = validate_user_claims(&Map::from_iter([(name.to_owned(), value)])).unwrap_err();
        assert!(
            matches!(
                &error,
                InvalidUserClaims::WrongType { name: n, expected: e } if n == name && *e == expected
            ),
            "{name}: {error:?}"
        );
        assert!(!error.to_string().contains("31337"), "{error}");
    }
}

#[test]
fn maps_scopes_to_claim_names() {
    assert_eq!(
        claim_names_for_scope("profile"),
        [
            "name",
            "family_name",
            "given_name",
            "middle_name",
            "nickname",
            "preferred_username",
            "profile",
            "picture",
            "website",
            "gender",
            "birthdate",
            "zoneinfo",
            "locale",
            "updated_at",
        ]
    );
    assert_eq!(claim_names_for_scope("email"), ["email", "email_verified"]);
    assert_eq!(claim_names_for_scope("address"), ["address"]);
    assert_eq!(
        claim_names_for_scope("phone"),
        ["phone_number", "phone_number_verified"]
    );
    for scope in ["openid", "offline_access", "Profile", ""] {
        assert!(claim_names_for_scope(scope).is_empty(), "{scope}");
    }
}

#[test]
fn drops_claims_that_were_not_asked_for_and_nulls() {
    let fx = Fixture::new();
    let source = StaticUserClaims::new(map(json!({
        "name": "Alice",
        "nickname": null,
        "email": "a@example.com",
        "sub": "someone",
    })));
    assert_eq!(
        find(&fx, &source, &subject("x"), &["name", "nickname"]),
        map(json!({"name": "Alice"}))
    );
}

#[test]
fn stored_claims_are_found_by_scope_unless_the_source_is_replaced() {
    let replaced = Arc::new(StaticUserClaims::new(map(json!({"nickname": "Al"}))));
    let fx = Fixture::with_env(TestEnv::new(config()).with_user_claims(replaced.clone()));
    let alice = create_user(&fx, "alice");
    let owner = UserClaimsOwner::User(username("alice"));
    let claims = map(json!({"name": "Alice", "email": "a@example.com"}));
    block_on(fx.admin.set_user_claims(&ctx(), &owner, claims)).unwrap();

    let names = claim_names_for_scope("profile");
    assert_eq!(
        find(&fx, &StoredUserClaims, &alice, names),
        map(json!({"name": "Alice"}))
    );
    assert_eq!(
        find(&fx, fx.env.deps.user_claims.as_ref(), &alice, names),
        map(json!({"nickname": "Al"}))
    );
    let openid = claim_names_for_scope("openid");
    assert_eq!(find(&fx, &StoredUserClaims, &alice, openid), Map::new());
}

#[test]
fn sets_replaces_gets_and_deletes_with_audit_that_holds_no_claims() {
    let fx = Fixture::new();
    let alice = create_user(&fx, "alice");
    // A disabled user's claims can still be administered.
    block_on(fx.admin.disable_user(&ctx(), &username("alice"))).unwrap();
    let before = fx.env.store.audit_events().len();
    let owner = UserClaimsOwner::User(username("alice"));

    let first = map(json!({"name": "Alice", "email": "a@example.com"}));
    block_on(fx.admin.set_user_claims(&ctx(), &owner, first)).unwrap();
    fx.env.clock.advance(time::Duration::seconds(5));
    let second = map(json!({"nickname": "Al"}));
    block_on(fx.admin.set_user_claims(&ctx(), &owner, second.clone())).unwrap();
    let stored = record(&fx, &alice).unwrap();
    assert_eq!(stored.claims, second);
    assert_eq!(stored.updated_at, fx.env.deps.clock.now());
    assert_eq!(
        block_on(fx.admin.get_user_claims(&ctx(), &owner)).unwrap(),
        second
    );
    block_on(fx.admin.delete_user_claims(&ctx(), &owner)).unwrap();
    assert!(record(&fx, &alice).is_none());

    let events = fx.env.store.audit_events().split_off(before);
    let kinds: Vec<_> = events.iter().map(|e| e.kind).collect();
    assert_eq!(
        kinds,
        [
            AuditKind::UserClaimsUpdated,
            AuditKind::UserClaimsUpdated,
            AuditKind::UserClaimsDeleted,
        ]
    );
    for event in &events {
        assert_eq!(event.actor, AuditActor::Admin);
        assert_eq!(event.subject.as_ref(), Some(&alice));
        assert!(event.details.is_empty());
    }
    assert_eq!(events[0].kind.as_str(), "user.claims_updated");
    assert_eq!(events[2].kind.as_str(), "user.claims_deleted");
}

#[test]
fn a_subject_owner_needs_no_user() {
    let fx = Fixture::new();
    let owner = UserClaimsOwner::Subject(subject("external-1"));
    let claims = map(json!({"name": "Bob"}));
    block_on(fx.admin.set_user_claims(&ctx(), &owner, claims.clone())).unwrap();
    assert_eq!(
        block_on(fx.admin.get_user_claims(&ctx(), &owner)).unwrap(),
        claims
    );
    block_on(fx.admin.delete_user_claims(&ctx(), &owner)).unwrap();
}

#[test]
fn missing_users_and_rows_are_not_found_and_not_audited() {
    let fx = Fixture::new();
    create_user(&fx, "alice");
    let before = fx.env.store.audit_events().len();
    let nobody = UserClaimsOwner::User(username("nobody"));
    let set = block_on(fx.admin.set_user_claims(&ctx(), &nobody, Map::new()));
    assert!(matches!(set, Err(AdminError::NotFound)));
    for owner in [
        nobody,
        UserClaimsOwner::User(username("alice")),
        UserClaimsOwner::Subject(subject("external-1")),
    ] {
        let get = block_on(fx.admin.get_user_claims(&ctx(), &owner));
        assert!(matches!(get, Err(AdminError::NotFound)), "{owner:?}");
        let delete = block_on(fx.admin.delete_user_claims(&ctx(), &owner));
        assert!(matches!(delete, Err(AdminError::NotFound)), "{owner:?}");
    }
    assert!(fx.env.store.state().user_claims.is_empty());
    assert_eq!(fx.env.store.audit_events().len(), before);
}

#[test]
fn a_rejected_set_changes_nothing() {
    let fx = Fixture::new();
    let who = subject("external-1");
    let owner = UserClaimsOwner::Subject(who.clone());
    let claims = map(json!({"name": "Bob"}));
    block_on(fx.admin.set_user_claims(&ctx(), &owner, claims)).unwrap();
    let stored = record(&fx, &who);
    let before = fx.env.store.audit_events().len();

    let bad = map(json!({"name": "Carol", "sub": "x"}));
    let error = block_on(fx.admin.set_user_claims(&ctx(), &owner, bad)).unwrap_err();
    assert!(matches!(
        &error,
        AdminError::InvalidUserClaims(InvalidUserClaims::Reserved(name)) if name == "sub"
    ));
    assert_eq!(
        error.to_string(),
        "invalid user claims: claim `sub` cannot be set"
    );
    // The check comes before the user lookup.
    let nobody = UserClaimsOwner::User(username("nobody"));
    let bad = map(json!({"name": null}));
    let error = block_on(fx.admin.set_user_claims(&ctx(), &nobody, bad)).unwrap_err();
    assert!(matches!(error, AdminError::InvalidUserClaims(_)));

    assert_eq!(record(&fx, &who), stored);
    assert_eq!(fx.env.store.audit_events().len(), before);
}
