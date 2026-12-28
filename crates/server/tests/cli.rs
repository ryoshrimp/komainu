#![cfg(feature = "pg-tests")]
//! Acceptance tests of the admin CLI (server.md, CLI).

mod common;

use common::field;

use komainu::adapter_postgres::PgUnitOfWorkFactory;
use komainu::application::{ClientAuthentication, TokenRequest};
use komainu::domain::Secret;
use komainu_server::{config, wiring};
use std::path::PathBuf;

struct Env {
    db: common::TestDb,
    config: PathBuf,
}

async fn env() -> Env {
    let db = common::start_db().await;
    let listeners = common::Listeners::bind();
    let config = common::write_config(&db.url, listeners.main_addr(), listeners.ops_addr());
    Env { db, config }
}

async fn env_with_mtls() -> Env {
    let env = env().await;
    common::append_mtls(&env.config);
    env
}

impl Env {
    fn run(&self, args: &[&str]) -> std::process::Output {
        common::run(&self.config, args, None)
    }

    async fn audit(&self, kind: &str) -> (i64, Option<String>) {
        let (count,): (i64,) = sqlx::query_as("SELECT count(*) FROM audit_events WHERE kind = $1")
            .bind(kind)
            .fetch_one(&self.db.pool)
            .await
            .unwrap();
        let actor: Option<(String,)> =
            sqlx::query_as("SELECT actor FROM audit_events WHERE kind = $1 LIMIT 1")
                .bind(kind)
                .fetch_optional(&self.db.pool)
                .await
                .unwrap();
        (count, actor.map(|a| a.0))
    }

    fn services(&self) -> wiring::Services {
        let mut cfg = config::load(Some(&self.config)).unwrap();
        config::validate(&mut cfg).unwrap();
        let settings = wiring::Settings::from_config(cfg).unwrap();
        wiring::services(
            PgUnitOfWorkFactory::new(self.db.pool.clone()),
            settings.application,
            settings.http,
            settings.key_sealer,
            settings.metadata_document_fetcher,
            settings.metadata,
            None,
            None,
        )
        .unwrap()
    }
}

const CREATE: [&str; 7] = [
    "client",
    "create",
    "--name",
    "demo",
    "--grant-type",
    "client_credentials",
    "--scope",
];

fn create_args(scope: &str) -> Vec<&str> {
    let mut args = CREATE.to_vec();
    args.push(scope);
    args
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_client_create_prints_credentials_that_work_and_audits() {
    let env = env().await;
    let output = env.run(&create_args("read"));
    assert_eq!(output.status.code(), Some(0));
    let out = common::stdout(&output);
    let id = field(&out, "client_id");
    let secret = field(&out, "client_secret");
    // Exactly the two lines `client_id:` and `client_secret:`.
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 2, "{out}");
    assert!(lines[0].starts_with("client_id: "), "{out}");
    assert!(lines[1].starts_with("client_secret: "), "{out}");
    let token = env
        .services()
        .komainu
        .token()
        .exchange(
            &wiring::background_context(),
            ClientAuthentication::Basic {
                client_id: id,
                secret: Secret::new(secret),
            },
            TokenRequest {
                grant_type: Some("client_credentials".into()),
                scope: Some("read".into()),
                ..TokenRequest::default()
            },
        )
        .await;
    assert!(token.is_ok());
    assert_eq!(
        env.audit("client.registered").await,
        (1, Some("admin".into()))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_client_show_hides_secret_and_unknown_id_exits_3() {
    let env = env().await;
    let out = common::stdout(&env.run(&create_args("read")));
    let id = field(&out, "client_id");
    let secret = field(&out, "client_secret");
    let shown = env.run(&["client", "show", &id]);
    assert_eq!(shown.status.code(), Some(0));
    // `auth_method` legitimately prints `client_secret_basic`; the secret itself has its own key.
    let text = common::stdout(&shown);
    assert!(!text.contains("client_secret:"), "{text}");
    let json = common::stdout(&env.run(&["client", "show", &id, "--output", "json"]));
    assert!(!json.contains("\"client_secret\""), "{json}");
    assert!(!text.contains(&secret) && !json.contains(&secret));
    let missing = env.run(&["client", "show", "00000000-0000-0000-0000-000000000000"]);
    assert_eq!(missing.status.code(), Some(3));
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_invalid_redirect_uri_and_unknown_scope_exit_2() {
    let env = env().await;
    let output = env.run(&[
        "client",
        "create",
        "--name",
        "x",
        "--redirect-uri",
        "https://app.example/cb#frag",
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(env.run(&create_args("admin")).status.code(), Some(2));
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_allowed_origins_are_created_cleared_and_exclusive() {
    let env = env().await;
    let mut config = std::fs::read_to_string(&env.config).unwrap();
    config.push_str("\n[clients]\nallow_public = true\n");
    std::fs::write(&env.config, config).unwrap();
    let out = common::stdout(&env.run(&[
        "client",
        "create",
        "--name",
        "spa",
        "--type",
        "public",
        "--redirect-uri",
        "https://app.example/cb",
        "--allowed-origin",
        "https://app.example",
        "--allowed-origin",
        "https://b.example:8443",
    ]));
    let id = field(&out, "client_id");
    let shown = common::stdout(&env.run(&["client", "show", &id]));
    assert_eq!(
        field(&shown, "allowed_origins"),
        "https://app.example https://b.example:8443"
    );
    let json = common::stdout(&env.run(&["client", "show", &id, "--output", "json"]));
    assert!(json.contains("\"allowed_origins\""), "{json}");
    let both = env.run(&[
        "client",
        "update",
        &id,
        "--allowed-origin",
        "https://c.example",
        "--clear-allowed-origins",
    ]);
    assert_eq!(both.status.code(), Some(2));
    let cleared = env.run(&["client", "update", &id, "--clear-allowed-origins"]);
    assert_eq!(cleared.status.code(), Some(0));
    assert_eq!(field(&common::stdout(&cleared), "allowed_origins"), "");
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_frame_ancestors_are_created_replaced_cleared_and_exclusive() {
    let env = env().await;
    let out = common::stdout(&env.run(&[
        "client",
        "create",
        "--name",
        "app",
        "--redirect-uri",
        "https://app.example/cb",
        "--frame-ancestor",
        "https://app.example",
        "--frame-ancestor",
        "https://b.example",
    ]));
    let id = field(&out, "client_id");
    let shown = common::stdout(&env.run(&["client", "show", &id]));
    assert_eq!(
        field(&shown, "frame_ancestors"),
        "https://app.example https://b.example"
    );
    let json = common::stdout(&env.run(&["client", "show", &id, "--output", "json"]));
    assert!(
        json.contains(r#""frame_ancestors":["https://app.example","https://b.example"]"#),
        "{json}"
    );
    let replaced = env.run(&[
        "client",
        "update",
        &id,
        "--frame-ancestor",
        "https://c.example",
    ]);
    assert_eq!(replaced.status.code(), Some(0));
    assert_eq!(
        field(&common::stdout(&replaced), "frame_ancestors"),
        "https://c.example"
    );
    let both = env.run(&[
        "client",
        "update",
        &id,
        "--frame-ancestor",
        "https://d.example",
        "--clear-frame-ancestors",
    ]);
    assert_eq!(both.status.code(), Some(2));
    let cleared = env.run(&["client", "update", &id, "--clear-frame-ancestors"]);
    assert_eq!(cleared.status.code(), Some(0));
    assert_eq!(field(&common::stdout(&cleared), "frame_ancestors"), "");
}

const SIGNING_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

#[tokio::test(flavor = "multi_thread")]
async fn cli_access_token_format_is_created_shown_and_reset() {
    let env = env().await;
    let mut config = std::fs::read_to_string(&env.config).unwrap();
    config.push_str(&format!(
        "\n[signing]\nencryption_key = \"{SIGNING_KEY}\"\nalgorithms = [\"RS256\"]\n"
    ));
    std::fs::write(&env.config, config).unwrap();
    let out = common::stdout(&env.run(&[
        "client",
        "create",
        "--name",
        "api",
        "--redirect-uri",
        "https://app.example/cb",
        "--access-token-format",
        "jwt",
        "--access-token-audience",
        "https://api.example",
        "--access-token-audience",
        "https://b.example",
    ]));
    let id = field(&out, "client_id");
    let created = common::stdout(&env.run(&[
        "client",
        "create",
        "--name",
        "api2",
        "--redirect-uri",
        "https://app.example/cb",
        "--access-token-format",
        "jwt",
        "--access-token-audience",
        "https://api.example",
        "--output",
        "json",
    ]));
    let created: serde_json::Value = serde_json::from_str(&created).unwrap();
    assert_eq!(created["access_token_format"], "jwt");
    assert_eq!(
        created["access_token_audiences"],
        serde_json::json!(["https://api.example"])
    );
    assert_eq!(created["access_token_signing_alg"], "RS256");
    let shown = common::stdout(&env.run(&["client", "show", &id]));
    assert_eq!(field(&shown, "access_token_format"), "jwt");
    assert_eq!(
        field(&shown, "access_token_audiences"),
        "https://api.example https://b.example"
    );
    assert_eq!(field(&shown, "access_token_signing_alg"), "RS256");
    let json = common::stdout(&env.run(&["client", "show", &id, "--output", "json"]));
    let json: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(json["access_token_format"], "jwt");
    assert_eq!(
        json["access_token_audiences"],
        serde_json::json!(["https://api.example", "https://b.example"])
    );
    assert_eq!(json["access_token_signing_alg"], "RS256");

    let both = env.run(&[
        "client",
        "update",
        &id,
        "--access-token-audience",
        "https://c.example",
        "--clear-access-token-audiences",
    ]);
    assert_eq!(both.status.code(), Some(2));

    let reset = env.run(&[
        "client",
        "update",
        &id,
        "--access-token-format",
        "opaque",
        "--clear-access-token-audiences",
    ]);
    assert_eq!(reset.status.code(), Some(0), "{reset:?}");
    let reset = common::stdout(&reset);
    assert_eq!(field(&reset, "access_token_format"), "opaque");
    assert_eq!(field(&reset, "access_token_audiences"), "");
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_introspection_allowed_is_created_updated_and_refused_for_public() {
    let env = env().await;
    let text = common::stdout(&env.run(&[
        "client",
        "create",
        "--name",
        "rs",
        "--redirect-uri",
        "https://app.example/cb",
        "--introspection-allowed",
        "--introspection-resource",
        "https://api.example",
    ]));
    // `create` prints only the id and secret in text; the flag shows in `show`.
    let shown = common::stdout(&env.run(&["client", "show", &field(&text, "client_id")]));
    assert_eq!(field(&shown, "introspection_allowed"), "true");
    let json = common::stdout(&env.run(&[
        "client",
        "create",
        "--name",
        "rs2",
        "--redirect-uri",
        "https://app.example/cb",
        "--introspection-allowed",
        "--introspection-resource",
        "https://api.example",
        "--output",
        "json",
    ]));
    let json: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(json["introspection_allowed"], true);
    assert_eq!(
        json["introspection_resources"],
        serde_json::json!(["https://api.example"])
    );
    let id = json["client_id"].as_str().unwrap().to_owned();
    let plain = common::stdout(&env.run(&[
        "client",
        "create",
        "--name",
        "plain",
        "--redirect-uri",
        "https://app.example/cb",
        "--output",
        "json",
    ]));
    let plain: serde_json::Value = serde_json::from_str(&plain).unwrap();
    assert_eq!(plain["introspection_allowed"], false);
    assert_eq!(plain["introspection_resources"], serde_json::json!([]));

    let updated = env.run(&[
        "client",
        "update",
        &id,
        "--introspection-allowed",
        "false",
        "--clear-introspection-resources",
    ]);
    assert_eq!(updated.status.code(), Some(0), "{updated:?}");
    assert_eq!(
        field(&common::stdout(&updated), "introspection_allowed"),
        "false"
    );

    let mut config = std::fs::read_to_string(&env.config).unwrap();
    config.push_str("\n[clients]\nallow_public = true\n");
    std::fs::write(&env.config, config).unwrap();
    let public = env.run(&[
        "client",
        "create",
        "--name",
        "spa",
        "--type",
        "public",
        "--redirect-uri",
        "https://app.example/cb",
        "--introspection-allowed",
    ]);
    assert_eq!(public.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&public.stderr);
    assert!(
        stderr.contains("introspection_allowed requires a confidential client"),
        "{stderr}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_introspection_resources_are_created_replaced_cleared_and_shown() {
    let env = env().await;
    // introspection_allowed without a resource is an invariant error.
    let missing = env.run(&[
        "client",
        "create",
        "--name",
        "rs",
        "--redirect-uri",
        "https://app.example/cb",
        "--introspection-allowed",
    ]);
    assert_eq!(missing.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert!(
        stderr.contains("introspection_resources must contain 1 to 10 entries"),
        "{stderr}"
    );

    let out = common::stdout(&env.run(&[
        "client",
        "create",
        "--name",
        "rs",
        "--redirect-uri",
        "https://app.example/cb",
        "--introspection-allowed",
        "--introspection-resource",
        "https://api.example",
        "--introspection-resource",
        "https://b.example",
    ]));
    let id = field(&out, "client_id");
    let shown = common::stdout(&env.run(&["client", "show", &id]));
    assert_eq!(
        field(&shown, "introspection_resources"),
        "https://api.example https://b.example"
    );

    let replaced = env.run(&[
        "client",
        "update",
        &id,
        "--introspection-resource",
        "https://c.example",
        "--output",
        "json",
    ]);
    assert_eq!(replaced.status.code(), Some(0), "{replaced:?}");
    let replaced: serde_json::Value = serde_json::from_str(&common::stdout(&replaced)).unwrap();
    assert_eq!(
        replaced["introspection_resources"],
        serde_json::json!(["https://c.example"])
    );

    let both = env.run(&[
        "client",
        "update",
        &id,
        "--introspection-resource",
        "https://d.example",
        "--clear-introspection-resources",
    ]);
    assert_eq!(both.status.code(), Some(2));

    // Clearing while introspection_allowed stays true is refused.
    let cleared = env.run(&["client", "update", &id, "--clear-introspection-resources"]);
    assert_eq!(cleared.status.code(), Some(2));
    // Turning the permission off without clearing is refused too.
    let off = env.run(&["client", "update", &id, "--introspection-allowed", "false"]);
    assert_eq!(off.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&off.stderr);
    assert!(
        stderr.contains("introspection_resources require introspection_allowed"),
        "{stderr}"
    );
    let off = env.run(&[
        "client",
        "update",
        &id,
        "--introspection-allowed",
        "false",
        "--clear-introspection-resources",
    ]);
    assert_eq!(off.status.code(), Some(0), "{off:?}");
    assert_eq!(field(&common::stdout(&off), "introspection_resources"), "");

    // An opaque client can hold an allow list.
    let opaque = common::stdout(&env.run(&[
        "client",
        "create",
        "--name",
        "opaque",
        "--redirect-uri",
        "https://app.example/cb",
        "--access-token-audience",
        "https://api.example",
        "--output",
        "json",
    ]));
    let opaque: serde_json::Value = serde_json::from_str(&opaque).unwrap();
    assert_eq!(opaque["access_token_format"], "opaque");
    assert_eq!(
        opaque["access_token_audiences"],
        serde_json::json!(["https://api.example"])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_introspection_signed_response_alg_is_created_shown_and_updated() {
    let env = env().await;
    let base = [
        "client",
        "create",
        "--name",
        "rs",
        "--redirect-uri",
        "https://app.example/cb",
    ];
    let json_of = |extra: &[&str]| {
        let mut args = base.to_vec();
        args.extend_from_slice(extra);
        args.extend_from_slice(&["--output", "json"]);
        let out = env.run(&args);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        serde_json::from_str::<serde_json::Value>(&common::stdout(&out)).unwrap()
    };
    let default = json_of(&[]);
    assert_eq!(default["introspection_signed_response_alg"], "ES256");
    let default_id = default["client_id"].as_str().unwrap();
    let shown = common::stdout(&env.run(&["client", "show", default_id]));
    assert_eq!(field(&shown, "introspection_signed_response_alg"), "ES256");
    let rs = json_of(&["--introspection-signed-response-alg", "RS256"]);
    assert_eq!(rs["introspection_signed_response_alg"], "RS256");
    let id = rs["client_id"].as_str().unwrap().to_owned();
    let shown = common::stdout(&env.run(&["client", "show", &id]));
    assert_eq!(field(&shown, "introspection_signed_response_alg"), "RS256");

    let updated = env.run(&[
        "client",
        "update",
        &id,
        "--introspection-signed-response-alg",
        "ES256",
    ]);
    assert_eq!(updated.status.code(), Some(0), "{updated:?}");
    assert_eq!(
        field(
            &common::stdout(&updated),
            "introspection_signed_response_alg"
        ),
        "ES256"
    );

    let mut args = base.to_vec();
    args.extend_from_slice(&["--introspection-signed-response-alg", "HS256"]);
    assert_eq!(env.run(&args).status.code(), Some(2));
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_dpop_bound_access_tokens_is_created_shown_and_updated() {
    let env = env().await;
    let base = [
        "client",
        "create",
        "--name",
        "app",
        "--redirect-uri",
        "https://app.example/cb",
    ];
    let json_of = |extra: &[&str]| {
        let mut args = base.to_vec();
        args.extend_from_slice(extra);
        args.extend_from_slice(&["--output", "json"]);
        let out = env.run(&args);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        serde_json::from_str::<serde_json::Value>(&common::stdout(&out)).unwrap()
    };
    assert_eq!(json_of(&[])["dpop_bound_access_tokens"], false);
    let bound = json_of(&["--dpop-bound-access-tokens", "true"]);
    assert_eq!(bound["dpop_bound_access_tokens"], true);
    let id = bound["client_id"].as_str().unwrap().to_owned();
    let shown = common::stdout(&env.run(&["client", "show", &id]));
    assert_eq!(field(&shown, "dpop_bound_access_tokens"), "true");

    let default_id = json_of(&[])["client_id"].as_str().unwrap().to_owned();
    let on = env.run(&[
        "client",
        "update",
        &default_id,
        "--dpop-bound-access-tokens",
        "true",
    ]);
    assert_eq!(on.status.code(), Some(0), "{on:?}");
    assert_eq!(
        field(&common::stdout(&on), "dpop_bound_access_tokens"),
        "true"
    );

    // Unrelated updates keep the value; an explicit one replaces it.
    let kept = env.run(&["client", "update", &id, "--name", "renamed"]);
    assert_eq!(
        field(&common::stdout(&kept), "dpop_bound_access_tokens"),
        "true"
    );
    let off = env.run(&[
        "client",
        "update",
        &id,
        "--dpop-bound-access-tokens",
        "false",
    ]);
    assert_eq!(off.status.code(), Some(0), "{off:?}");
    assert_eq!(
        field(&common::stdout(&off), "dpop_bound_access_tokens"),
        "false"
    );

    let mut args = base.to_vec();
    args.extend_from_slice(&["--dpop-bound-access-tokens", "maybe"]);
    assert_eq!(env.run(&args).status.code(), Some(2));
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_certificate_bound_access_tokens_need_client_certificates() {
    let flag = ["--tls-client-certificate-bound-access-tokens", "true"];
    // `proxy.client_cert` is off: creating or enabling it exits with 2.
    let env = env().await;
    let mut args = create_args("read");
    args.extend(flag);
    assert_eq!(env.run(&args).status.code(), Some(2));
    let created = env.run(&create_args("read"));
    let id = field(&common::stdout(&created), "client_id").to_owned();
    let shown = common::stdout(&env.run(&["client", "show", &id]));
    assert_eq!(
        field(&shown, "tls_client_certificate_bound_access_tokens"),
        "false"
    );
    let out = env.run(&["client", "update", &id, flag[0], flag[1]]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");

    // With it on, the value is created, shown and updated.
    let env = env_with_mtls().await;
    let mut args = create_args("read");
    args.extend(flag);
    args.extend(["--output", "json"]);
    let created = env.run(&args);
    assert_eq!(created.status.code(), Some(0), "{created:?}");
    let json: serde_json::Value = serde_json::from_str(&common::stdout(&created)).unwrap();
    assert_eq!(json["tls_client_certificate_bound_access_tokens"], true);
    let id = json["client_id"].as_str().unwrap().to_owned();
    let shown = common::stdout(&env.run(&["client", "show", &id]));
    assert_eq!(
        field(&shown, "tls_client_certificate_bound_access_tokens"),
        "true"
    );
    let kept = env.run(&["client", "update", &id, "--name", "renamed"]);
    assert_eq!(
        field(
            &common::stdout(&kept),
            "tls_client_certificate_bound_access_tokens"
        ),
        "true"
    );
    let off = env.run(&["client", "update", &id, flag[0], "false"]);
    assert_eq!(off.status.code(), Some(0), "{off:?}");
    assert_eq!(
        field(
            &common::stdout(&off),
            "tls_client_certificate_bound_access_tokens"
        ),
        "false"
    );

    // fapi2 with tls_client_auth binds the certificate by default; both false exits with 2.
    let fapi2 = |extra: &[&str]| {
        let mut args = vec![
            "client",
            "create",
            "--name",
            "x",
            "--security-profile",
            "fapi2",
            "--redirect-uri",
            "https://c.example/cb",
            "--auth-method",
            "tls_client_auth",
            "--tls-client-auth-san-dns",
            "client.example.com",
            "--output",
            "json",
        ];
        args.extend_from_slice(extra);
        env.run(&args)
    };
    let created = fapi2(&[]);
    assert_eq!(created.status.code(), Some(0), "{created:?}");
    let json: serde_json::Value = serde_json::from_str(&common::stdout(&created)).unwrap();
    assert_eq!(json["dpop_bound_access_tokens"], false);
    assert_eq!(json["tls_client_certificate_bound_access_tokens"], true);
    let out = fapi2(&[flag[0], "false"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_jwt_client_without_signing_exits_2() {
    let env = env().await;
    let output = env.run(&[
        "client",
        "create",
        "--name",
        "api",
        "--redirect-uri",
        "https://app.example/cb",
        "--access-token-format",
        "jwt",
        "--access-token-audience",
        "https://api.example",
    ]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("not enabled"), "{stderr}");
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_confidential_client_with_http_loopback_redirect_uri_exits_2() {
    // RFC 9700 §2.6: `--type` defaults to confidential, which cannot use `http`.
    let env = env().await;
    let output = env.run(&[
        "client",
        "create",
        "--name",
        "x",
        "--redirect-uri",
        "http://127.0.0.1/cb",
    ]);
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("redirect_uri scheme or host is not allowed"),
        "{stderr}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_user_create_twice_exits_4_and_audits() {
    let env = env().await;
    let create = || {
        common::run(
            &env.config,
            &["user", "create", "alice"],
            Some("password123"),
        )
    };
    assert_eq!(create().status.code(), Some(0));
    assert_eq!(create().status.code(), Some(4));
    assert_eq!(env.audit("user.created").await, (1, Some("admin".into())));
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_client_disable_invalidates_issued_access_tokens() {
    let env = env().await;
    let out = common::stdout(&env.run(&create_args("read")));
    let id = field(&out, "client_id");
    let secret = field(&out, "client_secret");
    let services = env.services();
    let token = services
        .komainu
        .token()
        .exchange(
            &wiring::background_context(),
            ClientAuthentication::Basic {
                client_id: id.clone(),
                secret: Secret::new(secret),
            },
            TokenRequest {
                grant_type: Some("client_credentials".into()),
                scope: Some("read".into()),
                ..TokenRequest::default()
            },
        )
        .await
        .expect("exchange");
    let access = token.access_token.expose().to_owned();
    assert!(
        services
            .komainu
            .token()
            .verify_access_token(&access)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(env.run(&["client", "disable", &id]).status.code(), Some(0));
    assert!(
        services
            .komainu
            .token()
            .verify_access_token(&access)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        env.audit("client.disabled").await,
        (1, Some("admin".into()))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_each_admin_command_adds_one_audit_row() {
    let env = env().await;
    let out = common::stdout(&env.run(&create_args("read")));
    let id = field(&out, "client_id");
    let cases: [(&[&str], &str); 4] = [
        (
            &["client", "update", &id, "--name", "renamed"],
            "client.updated",
        ),
        (&["client", "rotate-secret", &id], "client.secret_rotated"),
        (&["client", "disable", &id], "client.disabled"),
        (&["client", "enable", &id], "client.enabled"),
    ];
    for (args, kind) in cases {
        assert_eq!(env.run(args).status.code(), Some(0), "{args:?}");
        assert_eq!(env.audit(kind).await, (1, Some("admin".into())), "{kind}");
    }
    let user = |args: &[&str]| common::run(&env.config, args, Some("password123"));
    assert_eq!(user(&["user", "create", "bob"]).status.code(), Some(0));
    let cases: [(&[&str], &str); 4] = [
        (&["user", "set-password", "bob"], "user.password_changed"),
        (&["user", "disable", "bob"], "user.disabled"),
        (&["user", "enable", "bob"], "user.enabled"),
        (&["user", "create", "carol"], "user.created"),
    ];
    for (args, kind) in cases {
        assert_eq!(user(args).status.code(), Some(0), "{args:?}");
        let expected = if kind == "user.created" { 2 } else { 1 };
        let (count, actor) = env.audit(kind).await;
        assert_eq!(
            (count, actor.as_deref()),
            (expected, Some("admin")),
            "{kind}"
        );
    }
}

const JWKS: &str = r#"{"keys":[{"kty":"EC","crv":"P-256","kid":"k1","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}]}"#;

#[tokio::test(flavor = "multi_thread")]
async fn cli_private_key_jwt_client_create_show_and_misuse() {
    let env = env().await;
    let dir = std::env::temp_dir().join(format!("komainu-cli-jwks-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("jwks.json");
    std::fs::write(&file, JWKS).unwrap();
    let path = file.to_str().unwrap();
    let mut args = create_args("read");
    args.extend(["--auth-method", "private_key_jwt"]);

    let with_file = [args.clone(), vec!["--jwks-file", path]].concat();
    let created = env.run(&with_file);
    assert_eq!(created.status.code(), Some(0));
    let out = common::stdout(&created);
    assert!(!out.contains("client_secret"), "{out}");
    let id = field(&out, "client_id");
    let shown = common::stdout(&env.run(&["client", "show", &id]));
    assert_eq!(field(&shown, "auth_method"), "private_key_jwt");
    assert_eq!(field(&shown, "keys"), "jwks (1 keys)");
    let json = common::stdout(&env.run(&["client", "show", &id, "--output", "json"]));
    assert!(
        json.contains("\"type\": \"jwks\"") || json.contains("\"type\":\"jwks\""),
        "{json}"
    );

    let by_uri = [
        args.clone(),
        vec!["--jwks-uri", "https://client.example.com/jwks"],
    ]
    .concat();
    assert_eq!(env.run(&by_uri).status.code(), Some(0));

    // Neither, both, or keys with a secret method.
    assert_eq!(env.run(&args).status.code(), Some(2));
    let both = [
        args.clone(),
        vec![
            "--jwks-file",
            path,
            "--jwks-uri",
            "https://client.example.com/jwks",
        ],
    ]
    .concat();
    assert_eq!(env.run(&both).status.code(), Some(2));
    let secret_with_keys = [create_args("read"), vec!["--jwks-file", path]].concat();
    assert_eq!(env.run(&secret_with_keys).status.code(), Some(2));
    // Unreadable file, invalid JSON, no keys, a private key.
    let missing = [args.clone(), vec!["--jwks-file", "/nonexistent/jwks.json"]].concat();
    assert_eq!(env.run(&missing).status.code(), Some(2));
    for (name, text) in [
        ("bad.json", "not json".to_owned()),
        ("empty.json", r#"{"keys":[]}"#.to_owned()),
        (
            "private.json",
            JWKS.replace("\"kid\"", "\"d\":\"AQ\",\"kid\""),
        ),
    ] {
        let f = dir.join(name);
        std::fs::write(&f, text).unwrap();
        let bad = [args.clone(), vec!["--jwks-file", f.to_str().unwrap()]].concat();
        assert_eq!(env.run(&bad).status.code(), Some(2), "{name}");
    }
    // 11 keys.
    let keys: Vec<String> = (0..11)
        .map(|i| {
            JWKS.trim_start_matches(r#"{"keys":["#)
                .trim_end_matches("]}")
                .replace("k1", &format!("k{i}"))
        })
        .collect();
    let many = dir.join("many.json");
    std::fs::write(&many, format!(r#"{{"keys":[{}]}}"#, keys.join(","))).unwrap();
    let eleven = [args.clone(), vec!["--jwks-file", many.to_str().unwrap()]].concat();
    assert_eq!(env.run(&eleven).status.code(), Some(2));
    // A plain http jwks_uri.
    let http = [
        args.clone(),
        vec!["--jwks-uri", "http://client.example.com/jwks"],
    ]
    .concat();
    assert_eq!(env.run(&http).status.code(), Some(2));
    // rotate-secret does not apply.
    assert_eq!(
        env.run(&["client", "rotate-secret", &id]).status.code(),
        Some(2)
    );
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_issuer_lifecycle_and_exit_codes() {
    let env = env().await;
    let dir = std::env::temp_dir().join(format!("komainu-cli-issuer-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("jwks.json");
    std::fs::write(&file, JWKS).unwrap();
    let path = file.to_str().unwrap();
    let created = env.run(&[
        "client",
        "create",
        "--name",
        "demo",
        "--grant-type",
        "urn:ietf:params:oauth:grant-type:jwt-bearer",
        "--scope",
        "read",
    ]);
    assert_eq!(created.status.code(), Some(0));
    let client = field(&common::stdout(&created), "client_id").to_owned();
    let idp = "https://idp.example.org";

    // create: ok, duplicate (4), unknown client (2), no client (2), bad JWKS (2).
    let create = |id: &str, client: &str| {
        env.run(&[
            "issuer",
            "create",
            "--issuer",
            id,
            "--jwks-file",
            path,
            "--client",
            client,
        ])
    };
    let out = create(idp, &client);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(create(idp, &client).status.code(), Some(4));
    let unknown = "00000000-0000-7000-8000-000000000000";
    assert_eq!(
        create("https://idp2.example.org", unknown).status.code(),
        Some(2)
    );
    let no_client = env.run(&[
        "issuer",
        "create",
        "--issuer",
        "https://idp3.example.org",
        "--jwks-file",
        path,
    ]);
    assert_eq!(no_client.status.code(), Some(2));
    let bad = dir.join("bad.json");
    std::fs::write(&bad, "not json").unwrap();
    let bad_jwks = env.run(&[
        "issuer",
        "create",
        "--issuer",
        "https://idp4.example.org",
        "--jwks-file",
        bad.to_str().unwrap(),
        "--client",
        &client,
    ]);
    assert_eq!(bad_jwks.status.code(), Some(2));
    assert_eq!(env.audit("issuer.registered").await.0, 1);
    // 101 allowed clients exceed the limit of 100.
    let mut many = vec![
        "issuer",
        "create",
        "--issuer",
        "https://idp5.example.org",
        "--jwks-file",
        path,
    ];
    let ids: Vec<String> = (0..101)
        .map(|i| format!("00000000-0000-7000-8000-{i:012}"))
        .collect();
    for id in &ids {
        many.extend(["--client", id]);
    }
    assert_eq!(env.run(&many).status.code(), Some(2));

    // An issuer used for software statements alone needs no client; without them it does.
    let ssa_only = |id: &str, mode: &str| {
        env.run(&[
            "issuer",
            "create",
            "--issuer",
            id,
            "--jwks-file",
            path,
            "--software-statements",
            mode,
        ])
    };
    assert_eq!(
        ssa_only("https://ssa.example.org", "allow").status.code(),
        Some(0)
    );
    assert_eq!(
        ssa_only("https://ssa2.example.org", "deny").status.code(),
        Some(2)
    );

    // show / list.
    let shown = common::stdout(&env.run(&["issuer", "show", idp]));
    assert_eq!(field(&shown, "status"), "active");
    assert_eq!(field(&shown, "clients"), client);
    assert_eq!(field(&shown, "keys"), "jwks (1 keys)");
    let json = common::stdout(&env.run(&["issuer", "show", idp, "--output", "json"]));
    assert!(json.contains("\"allowed_clients\""), "{json}");
    assert!(common::stdout(&env.run(&["issuer", "list"])).contains(idp));
    assert_eq!(
        env.run(&["issuer", "show", "https://none.example.org"])
            .status
            .code(),
        Some(3)
    );

    // update / disable / enable.
    let update = env.run(&["issuer", "update", idp, "--client", &client]);
    assert_eq!(update.status.code(), Some(0));
    assert_eq!(env.run(&["issuer", "update", idp]).status.code(), Some(2));
    assert_eq!(env.run(&["issuer", "disable", idp]).status.code(), Some(0));
    let shown = common::stdout(&env.run(&["issuer", "show", idp]));
    assert_eq!(field(&shown, "status"), "disabled");
    assert_eq!(env.run(&["issuer", "enable", idp]).status.code(), Some(0));

    // map-subject / list-subjects / unmap-subject.
    let map = |user: &str| {
        env.run(&[
            "issuer",
            "map-subject",
            idp,
            "--subject",
            "ext-1",
            "--username",
            user,
        ])
    };
    assert_eq!(map("alice").status.code(), Some(3));
    let user = common::run(
        &env.config,
        &["user", "create", "alice"],
        Some("password123"),
    );
    assert_eq!(user.status.code(), Some(0));
    assert_eq!(map("alice").status.code(), Some(0));
    assert_eq!(map("alice").status.code(), Some(0));
    let subjects = common::stdout(&env.run(&["issuer", "list-subjects", idp]));
    assert_eq!(subjects.lines().count(), 1, "{subjects}");
    assert!(subjects.contains("ext-1") && subjects.contains("alice"));
    let unmap = ["issuer", "unmap-subject", idp, "--subject", "ext-1"];
    assert_eq!(env.run(&unmap).status.code(), Some(0));
    assert_eq!(env.run(&unmap).status.code(), Some(3));
    assert_eq!(env.audit("issuer.subject_mapped").await.0, 2);
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_access_token_create_list_revoke() {
    let env = env().await;
    let created = env.run(&["access-token", "create", "--label", "ci", "--max-uses", "3"]);
    assert_eq!(created.status.code(), Some(0));
    let out = common::stdout(&created);
    let id = field(&out, "id");
    let token = field(&out, "initial_access_token");
    assert!(!token.is_empty());
    assert_eq!(env.audit("initial_access_token.issued").await.0, 1);
    // The database holds the hash, not the token.
    let (stored,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM initial_access_tokens WHERE token_hash::text LIKE '%' || $1 || '%'",
    )
    .bind(&token)
    .fetch_one(&env.db.pool)
    .await
    .unwrap();
    assert_eq!(stored, 0);

    for format in [&[][..], &["--output", "json"][..]] {
        let mut args = vec!["access-token", "list"];
        args.extend(format);
        let list = common::stdout(&env.run(&args));
        assert!(list.contains(&id) && list.contains("ci"), "{list}");
        assert!(!list.contains(&token), "{list}");
    }
    let json =
        common::stdout(&env.run(&["access-token", "create", "--label", "j", "--output", "json"]));
    assert!(json.contains("\"initial_access_token\""), "{json}");

    assert_eq!(
        env.run(&["access-token", "revoke", &id]).status.code(),
        Some(0)
    );
    let list = common::stdout(&env.run(&["access-token", "list"]));
    assert!(list.contains("revoked"), "{list}");
    assert_eq!(
        env.run(&["access-token", "revoke", &id]).status.code(),
        Some(4)
    );
    let unknown = "00000000-0000-7000-8000-000000000000";
    assert_eq!(
        env.run(&["access-token", "revoke", unknown]).status.code(),
        Some(3)
    );
    assert_eq!(
        env.run(&["access-token", "revoke", "nonsense"])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(env.audit("initial_access_token.revoked").await.0, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_client_delete_revokes_grants_and_audits() {
    let env = env().await;
    let created = env.run(&create_args("read"));
    let out = common::stdout(&created);
    let id = field(&out, "client_id");
    let secret = field(&out, "client_secret");
    let issue = |secret: &str| {
        let services = env.services();
        let id = id.clone();
        let secret = secret.to_owned();
        async move {
            services
                .komainu
                .token()
                .exchange(
                    &wiring::background_context(),
                    ClientAuthentication::Basic {
                        client_id: id,
                        secret: Secret::new(secret),
                    },
                    TokenRequest {
                        grant_type: Some("client_credentials".into()),
                        scope: Some("read".into()),
                        ..TokenRequest::default()
                    },
                )
                .await
        }
    };
    assert!(issue(&secret).await.is_ok());
    // Issuing a token marks the client as used.
    let (used,): (bool,) =
        sqlx::query_as("SELECT first_used_at IS NOT NULL FROM clients WHERE id = $1")
            .bind(&id)
            .fetch_one(&env.db.pool)
            .await
            .unwrap();
    assert!(used);

    assert_eq!(env.run(&["client", "delete", &id]).status.code(), Some(0));
    let shown = common::stdout(&env.run(&["client", "show", &id]));
    assert_eq!(field(&shown, "origin"), "admin");
    assert!(shown.contains("deleted_at: "), "{shown}");
    let (status,): (String,) = sqlx::query_as("SELECT status FROM clients WHERE id = $1")
        .bind(&id)
        .fetch_one(&env.db.pool)
        .await
        .unwrap();
    assert_eq!(status, "deleted");
    let (revoked,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM audit_events WHERE kind = 'grant.revoked' AND details->>'reason' = 'client_deleted'",
    )
    .fetch_one(&env.db.pool)
    .await
    .unwrap();
    assert_eq!(revoked, 1);
    assert_eq!(env.audit("client.deleted").await, (1, Some("admin".into())));
    assert!(issue(&secret).await.is_err());
    // Deleting again, or changing a deleted client, is refused.
    assert_eq!(env.run(&["client", "delete", &id]).status.code(), Some(4));
    assert_eq!(env.run(&["client", "disable", &id]).status.code(), Some(4));
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_issuer_jwks_uri_is_created_shown_updated_and_misused() {
    let env = env().await;
    let dir = std::env::temp_dir().join(format!("komainu-cli-issuer-uri-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("jwks.json");
    std::fs::write(&file, JWKS).unwrap();
    let path = file.to_str().unwrap();
    let idp = "https://uri.example.org";
    let url = "https://uri.example.org/jwks";
    let create = |id: &str, keys: &[&str]| {
        let mut args = vec![
            "issuer",
            "create",
            "--issuer",
            id,
            "--software-statements",
            "allow",
        ];
        args.extend_from_slice(keys);
        env.run(&args)
    };
    let update = |keys: &[&str]| {
        let mut args = vec!["issuer", "update", idp];
        args.extend_from_slice(keys);
        env.run(&args)
    };
    let shown = || common::stdout(&env.run(&["issuer", "show", idp]));
    let json = || -> serde_json::Value {
        let out = env.run(&["issuer", "show", idp, "--output", "json"]);
        serde_json::from_str(&common::stdout(&out)).unwrap()
    };

    let created = create(idp, &["--jwks-uri", url]);
    assert_eq!(created.status.code(), Some(0));
    let keys_text = format!("jwks_uri {url}");
    assert_eq!(field(&common::stdout(&created), "keys"), keys_text);
    assert_eq!(field(&shown(), "keys"), keys_text);
    assert_eq!(json()["jwks_uri"], url);
    assert!(json().get("jwks").is_none());

    // A JWKS and a URL replace each other.
    assert_eq!(update(&["--jwks-file", path]).status.code(), Some(0));
    assert_eq!(field(&shown(), "keys"), "jwks (1 keys)");
    assert!(json()["jwks"]["keys"].is_array());
    assert!(json().get("jwks_uri").is_none());
    assert_eq!(update(&["--jwks-uri", url]).status.code(), Some(0));
    assert_eq!(field(&shown(), "keys"), keys_text);

    // Both, neither and a plain http URL are usage errors.
    let both = ["--jwks-file", path, "--jwks-uri", url];
    let http = ["--jwks-uri", "http://uri.example.org/jwks"];
    let other = "https://other.example.org";
    for keys in [&both[..], &[], &http] {
        assert_eq!(create(other, keys).status.code(), Some(2), "{keys:?}");
        assert_eq!(update(keys).status.code(), Some(2), "{keys:?}");
    }
    assert_eq!(field(&shown(), "keys"), keys_text);
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_issuer_software_statements_option() {
    let env = env().await;
    let dir = std::env::temp_dir().join(format!("komainu-ss-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let jwks = dir.join("jwks.json");
    std::fs::write(&jwks, JWKS).unwrap();
    let path = jwks.to_str().unwrap();
    let created = env.run(&[
        "client",
        "create",
        "--name",
        "bearer",
        "--grant-type",
        "urn:ietf:params:oauth:grant-type:jwt-bearer",
        "--scope",
        "read",
    ]);
    let client = field(&common::stdout(&created), "client_id").to_owned();
    let create = |idp: &str, extra: &[&str]| {
        let mut args = vec![
            "issuer",
            "create",
            "--issuer",
            idp,
            "--jwks-file",
            path,
            "--client",
            &client,
        ];
        args.extend(extra);
        env.run(&args)
    };
    let shown = |idp: &str| common::stdout(&env.run(&["issuer", "show", idp]));
    let default = "https://default.example.org";
    let allowed = "https://allow.example.org";
    assert_eq!(create(default, &[]).status.code(), Some(0));
    assert_eq!(field(&shown(default), "software_statements"), "deny");
    assert_eq!(
        create(allowed, &["--software-statements", "allow"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(field(&shown(allowed), "software_statements"), "allow");
    assert_eq!(
        env.run(&["issuer", "update", allowed, "--software-statements", "deny"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(field(&shown(allowed), "software_statements"), "deny");
    assert_eq!(
        env.run(&[
            "issuer",
            "update",
            allowed,
            "--software-statements",
            "maybe"
        ])
        .status
        .code(),
        Some(2)
    );
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_authorization_details_types_are_created_replaced_cleared_and_shown() {
    use std::io::Write;
    let env = env().await;
    std::fs::OpenOptions::new()
        .append(true)
        .open(&env.config)
        .unwrap()
        .write_all(
            b"\n[[authorization_details_types]]\ntype = \"payment\"\ndescription = \"Pay\"\n\n\
              [[authorization_details_types]]\ntype = \"account\"\ndescription = \"Accounts\"\n",
        )
        .unwrap();
    let create = |types: &str| {
        env.run(&[
            "client",
            "create",
            "--name",
            "rar",
            "--redirect-uri",
            "https://app.example/cb",
            "--authorization-details-types",
            types,
        ])
    };

    // A type the server does not support is a usage error.
    let unknown = create("payment other");
    assert_eq!(unknown.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&unknown.stderr);
    assert!(
        stderr.contains("authorization_details type is not supported: other"),
        "{stderr}"
    );

    let created = create("payment account");
    assert_eq!(created.status.code(), Some(0), "{created:?}");
    let id = field(&common::stdout(&created), "client_id").to_owned();
    let shown = common::stdout(&env.run(&["client", "show", &id]));
    assert_eq!(
        field(&shown, "authorization_details_types"),
        "payment account"
    );
    let json = env.run(&["client", "show", &id, "--output", "json"]);
    let json: serde_json::Value = serde_json::from_str(&common::stdout(&json)).unwrap();
    assert_eq!(
        json["authorization_details_types"],
        serde_json::json!(["payment", "account"])
    );

    // An omitted option keeps the list; an unsupported type changes nothing.
    let renamed = env.run(&["client", "update", &id, "--name", "rar2"]);
    assert_eq!(renamed.status.code(), Some(0), "{renamed:?}");
    let bad = env.run(&[
        "client",
        "update",
        &id,
        "--authorization-details-types",
        "nope",
    ]);
    assert_eq!(bad.status.code(), Some(2));
    let shown = common::stdout(&env.run(&["client", "show", &id]));
    assert_eq!(
        field(&shown, "authorization_details_types"),
        "payment account"
    );

    let replaced = env.run(&[
        "client",
        "update",
        &id,
        "--authorization-details-types",
        "account",
    ]);
    assert_eq!(replaced.status.code(), Some(0), "{replaced:?}");
    let shown = common::stdout(&env.run(&["client", "show", &id]));
    assert_eq!(field(&shown, "authorization_details_types"), "account");

    let cleared = env.run(&["client", "update", &id, "--authorization-details-types", ""]);
    assert_eq!(cleared.status.code(), Some(0), "{cleared:?}");
    let json = env.run(&["client", "show", &id, "--output", "json"]);
    let json: serde_json::Value = serde_json::from_str(&common::stdout(&json)).unwrap();
    assert_eq!(json["authorization_details_types"], serde_json::json!([]));

    // Without the option a new client has none.
    let plain = common::stdout(&env.run(&[
        "client",
        "create",
        "--name",
        "plain",
        "--redirect-uri",
        "https://app.example/cb",
    ]));
    let shown = common::stdout(&env.run(&["client", "show", &field(&plain, "client_id")]));
    assert_eq!(field(&shown, "authorization_details_types"), "");
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_unsupported_allowed_authorization_details_type_fails_at_startup() {
    use std::io::Write;
    let env = env().await;
    std::fs::OpenOptions::new()
        .append(true)
        .open(&env.config)
        .unwrap()
        .write_all(
            b"\n[[authorization_details_types]]\ntype = \"payment\"\n\
              description = \"Pay\"\n\n[registration]\n\
              allowed_authorization_details_types = [\"payment\", \"other\"]\n",
        )
        .unwrap();
    let out = env.run(&["client", "list"]);
    assert_ne!(out.status.code(), Some(0), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("other"), "{stderr}");
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_require_signed_request_object_is_created_updated_and_needs_keys() {
    let env = env().await;
    let dir = std::env::temp_dir().join(format!("komainu-cli-jar-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("jwks.json");
    std::fs::write(&file, JWKS).unwrap();
    let path = file.to_str().unwrap();
    let mut args = create_args("read");
    args.extend(["--auth-method", "private_key_jwt", "--jwks-file", path]);

    let created = env.run(&[args.clone(), vec!["--require-signed-request-object"]].concat());
    assert_eq!(created.status.code(), Some(0), "{created:?}");
    let id = field(&common::stdout(&created), "client_id").to_owned();
    let show_json = |id: &str| -> serde_json::Value {
        let out = common::stdout(&env.run(&["client", "show", id, "--output", "json"]));
        serde_json::from_str(&out).unwrap()
    };
    assert_eq!(show_json(&id)["require_signed_request_object"], true);
    let text = common::stdout(&env.run(&["client", "show", &id]));
    assert_eq!(field(&text, "require_signed_request_object"), "true");
    let list = common::stdout(&env.run(&["client", "list", "--output", "json"]));
    assert!(list.contains("\"require_signed_request_object\""), "{list}");

    let update = |value: &str| {
        let out = env.run(&[
            "client",
            "update",
            &id,
            "--require-signed-request-object",
            value,
        ]);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
    };
    update("false");
    assert_eq!(show_json(&id)["require_signed_request_object"], false);
    update("true");
    assert_eq!(show_json(&id)["require_signed_request_object"], true);

    // A client without keys cannot require it.
    let mut secret_args = create_args("read");
    secret_args.push("--require-signed-request-object");
    let out = env.run(&secret_args);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("require_signed_request_object requires keys"),
        "{stderr}"
    );

    // The same for an update of an existing client without keys.
    let created = env.run(&create_args("read"));
    let plain = field(&common::stdout(&created), "client_id").to_owned();
    let out = env.run(&[
        "client",
        "update",
        &plain,
        "--require-signed-request-object",
        "true",
    ]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("require_signed_request_object requires keys"),
        "{stderr}"
    );
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_response_modes_and_authorization_signed_response_alg_are_created_updated_and_shown() {
    let env = env().await;
    let mut body = std::fs::read_to_string(&env.config).unwrap();
    body.push_str(
        "\n[signing]\nencryption_key = \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"\nalgorithms = [\"ES256\"]\n",
    );
    std::fs::write(&env.config, body).unwrap();

    let plain = env.run(&create_args("read"));
    let plain = field(&common::stdout(&plain), "client_id").to_owned();
    let show_json = |id: &str| -> serde_json::Value {
        let out = common::stdout(&env.run(&["client", "show", id, "--output", "json"]));
        serde_json::from_str(&out).unwrap()
    };
    // The defaults: any mode, ES256.
    assert_eq!(show_json(&plain)["response_modes"], serde_json::Value::Null);
    assert_eq!(
        show_json(&plain)["authorization_signed_response_alg"],
        "ES256"
    );

    let created = env.run(
        &[
            create_args("read"),
            vec![
                "--response-mode",
                "jwt",
                "--authorization-signed-response-alg",
                "ES256",
            ],
        ]
        .concat(),
    );
    assert_eq!(created.status.code(), Some(0), "{created:?}");
    let id = field(&common::stdout(&created), "client_id").to_owned();
    assert_eq!(show_json(&id)["response_modes"], serde_json::json!(["jwt"]));
    assert_eq!(show_json(&id)["authorization_signed_response_alg"], "ES256");
    let text = common::stdout(&env.run(&["client", "show", &id]));
    assert_eq!(field(&text, "response_modes"), "jwt");
    assert_eq!(field(&text, "authorization_signed_response_alg"), "ES256");
    let list = common::stdout(&env.run(&["client", "list", "--output", "json"]));
    assert!(list.contains("\"response_modes\""), "{list}");

    let ok = |args: &[&str]| {
        let out = env.run(args);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
    };
    ok(&["client", "update", &id, "--clear-response-modes"]);
    assert_eq!(show_json(&id)["response_modes"], serde_json::Value::Null);
    ok(&[
        "client",
        "update",
        &id,
        "--response-mode",
        "query",
        "--response-mode",
        "jwt",
    ]);
    assert_eq!(
        show_json(&id)["response_modes"],
        serde_json::json!(["query", "jwt"])
    );

    // Bad values are refused: an unknown mode (clap) and both flags.
    for args in [
        vec!["client", "update", &id, "--response-mode", "fragment"],
        vec![
            "client",
            "update",
            &id,
            "--response-mode",
            "jwt",
            "--clear-response-modes",
        ],
    ] {
        let out = env.run(&args);
        assert_eq!(out.status.code(), Some(2), "{out:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_require_pushed_authorization_requests_is_created_updated_and_shown() {
    let env = env().await;
    let id_of = |args: &[&str]| {
        let mut full = vec![
            "client",
            "create",
            "--name",
            "c",
            "--redirect-uri",
            "https://app.example/cb",
        ];
        full.extend_from_slice(args);
        let text = common::stdout(&env.run(&full));
        field(&text, "client_id")
    };
    let show = |id: &str| common::stdout(&env.run(&["client", "show", id]));
    let update = |id: &str, value: &str| {
        let out = env.run(&[
            "client",
            "update",
            id,
            "--require-pushed-authorization-requests",
            value,
        ]);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
    };

    // Off unless asked for.
    let plain = id_of(&[]);
    assert_eq!(
        field(&show(&plain), "require_pushed_authorization_requests"),
        "false"
    );

    let id = id_of(&["--require-pushed-authorization-requests"]);
    assert_eq!(
        field(&show(&id), "require_pushed_authorization_requests"),
        "true"
    );
    let json = common::stdout(&env.run(&["client", "show", &id, "--output", "json"]));
    let json: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(json["require_pushed_authorization_requests"], true);

    // An update that does not mention it leaves it alone; true and false set it.
    let out = env.run(&["client", "update", &id, "--skip-consent", "true"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(
        field(&show(&id), "require_pushed_authorization_requests"),
        "true"
    );
    update(&id, "false");
    assert_eq!(
        field(&show(&id), "require_pushed_authorization_requests"),
        "false"
    );
    update(&id, "true");
    assert_eq!(
        field(&show(&id), "require_pushed_authorization_requests"),
        "true"
    );

    // Not a boolean: clap refuses.
    let out = env.run(&[
        "client",
        "update",
        &id,
        "--require-pushed-authorization-requests",
        "maybe",
    ]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
}

/// Adds `[wallet_attestation]` with one trusted client to the config of `env`.
fn enable_wallet_attestation(env: &Env, client_id: &str) {
    use komainu::jose::x509::test_util::{TestCa, TestCurve};
    let dir = env.config.parent().unwrap();
    let pem = dir.join("wallet-anchors.pem");
    let ca = TestCa::iaca(TestCurve::P256, time::OffsetDateTime::now_utc());
    std::fs::write(&pem, ca.certificate_pem()).unwrap();
    let mut body = std::fs::read_to_string(&env.config).unwrap();
    body.push_str(&format!(
        "\n[clients]\nallow_public = true\n\n[wallet_attestation]\nstatus_check = false\n\n[wallet_attestation.clients]\n\"{client_id}\" = \"{}\"\n",
        pem.display()
    ));
    std::fs::write(&env.config, body).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_client_create_registers_an_attestation_client_with_its_own_client_id() {
    let env = env().await;
    let url = "https://wallet.example/product";
    let args = |extra: &[&'static str]| {
        let mut args = vec![
            "client",
            "create",
            "--name",
            "wallet",
            "--grant-type",
            "client_credentials",
            "--scope",
            "read",
            "--auth-method",
            "attest_jwt_client_auth",
            "--client-id",
            url,
        ];
        args.extend_from_slice(extra);
        args
    };
    // The method is not served until `[wallet_attestation]` is set.
    assert_eq!(env.run(&args(&[])).status.code(), Some(2));
    enable_wallet_attestation(&env, url);
    let output = env.run(&args(&[]));
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let out = common::stdout(&output);
    assert_eq!(field(&out, "client_id"), url);
    // The same client_id again.
    assert_eq!(env.run(&args(&[])).status.code(), Some(4));
    // A public client cannot use it.
    let public = env.run(&[
        "client",
        "create",
        "--name",
        "wallet2",
        "--type",
        "public",
        "--grant-type",
        "authorization_code",
        "--redirect-uri",
        "https://app.example/cb",
        "--scope",
        "read",
        "--auth-method",
        "attest_jwt_client_auth",
        "--client-id",
        "https://wallet.example/other",
    ]);
    assert_eq!(public.status.code(), Some(2));
    // The method can be changed to the combined one.
    let update = env.run(&[
        "client",
        "update",
        url,
        "--auth-method",
        "attest_jwt_client_auth_dpop",
    ]);
    assert_eq!(update.status.code(), Some(0), "{update:?}");
    let shown = common::stdout(&env.run(&["client", "show", url]));
    assert!(shown.contains("attest_jwt_client_auth_dpop"), "{shown}");
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_resource_server_lifecycle_and_exit_codes() {
    let env = env().await;
    let dir = std::env::temp_dir().join(format!("komainu-cli-rs-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("jwks.json");
    std::fs::write(&file, JWKS).unwrap();
    let path = file.to_str().unwrap();
    let uri = "https://rs.example.org";
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).into_owned();
    let register = |uri: &str, extra: &[&str]| {
        let mut args = vec!["resource-server", "register", "--uri", uri];
        args.extend_from_slice(extra);
        env.run(&args)
    };
    let ok = ["--jwks-file", path, "--alg", "ECDH-ES", "--enc", "A128GCM"];

    let out = register(uri, &ok);
    assert_eq!(out.status.code(), Some(0));
    let text = common::stdout(&out);
    assert_eq!(field(&text, "alg"), "ECDH-ES");
    assert_eq!(field(&text, "enc"), "A128GCM");
    assert_eq!(field(&text, "keys"), "jwks (1 keys)");
    // Duplicate (4); bad URI (2); no keys (2); RSA alg for an EC key (2); bad file (2).
    let dup = register(uri, &ok);
    assert_eq!(dup.status.code(), Some(4));
    assert!(err(&dup).contains("error: already exists"), "{}", err(&dup));
    let both = register(
        "https://rs5.example.org",
        &[
            "--jwks-file",
            path,
            "--jwks-uri",
            "https://rs5.example.org/jwks",
            "--alg",
            "ECDH-ES",
            "--enc",
            "A128GCM",
        ],
    );
    assert_eq!(both.status.code(), Some(2));
    assert_eq!(register("not a uri", &ok).status.code(), Some(2));
    assert_eq!(
        register(
            "https://rs2.example.org",
            &["--alg", "ECDH-ES", "--enc", "A128GCM"]
        )
        .status
        .code(),
        Some(2)
    );
    let rsa = register(
        "https://rs3.example.org",
        &[
            "--jwks-file",
            path,
            "--alg",
            "RSA-OAEP-256",
            "--enc",
            "A128GCM",
        ],
    );
    assert_eq!(rsa.status.code(), Some(2));
    assert!(err(&rsa).contains("error: invalid jwks"), "{}", err(&rsa));
    assert_eq!(
        register(
            "https://rs4.example.org",
            &[
                "--jwks-file",
                "/nonexistent/jwks.json",
                "--alg",
                "ECDH-ES",
                "--enc",
                "A128GCM"
            ]
        )
        .status
        .code(),
        Some(2)
    );
    assert_eq!(env.audit("resource_server.registered").await.0, 1);

    let shown = common::stdout(&env.run(&["resource-server", "show", uri]));
    assert_eq!(field(&shown, "uri"), uri);
    let json = common::stdout(&env.run(&["resource-server", "show", uri, "--format", "json"]));
    assert!(json.contains(r#""jwks_uri":null"#), "{json}");
    assert!(common::stdout(&env.run(&["resource-server", "list"])).contains(uri));
    let missing = "https://none.example.org";
    for sub in ["show", "remove"] {
        let out = env.run(&["resource-server", sub, missing]);
        assert_eq!(out.status.code(), Some(3));
        assert!(err(&out).contains("error: not found"), "{}", err(&out));
    }
    let out = env.run(&[
        "resource-server",
        "update",
        missing,
        "--alg",
        "ECDH-ES",
        "--enc",
        "A256GCM",
    ]);
    assert_eq!(out.status.code(), Some(3));
    assert!(err(&out).contains("error: not found"), "{}", err(&out));

    // update: nothing (2), alg without enc (2), ok (0).
    let nothing = env.run(&["resource-server", "update", uri]);
    assert_eq!(nothing.status.code(), Some(2));
    assert!(
        err(&nothing).contains("nothing to update"),
        "{}",
        err(&nothing)
    );
    assert_eq!(
        env.run(&["resource-server", "update", uri, "--alg", "ECDH-ES"])
            .status
            .code(),
        Some(2)
    );
    let up = env.run(&[
        "resource-server",
        "update",
        uri,
        "--alg",
        "ECDH-ES+A256KW",
        "--enc",
        "A256GCM",
    ]);
    assert_eq!(up.status.code(), Some(0));
    assert_eq!(field(&common::stdout(&up), "enc"), "A256GCM");
    assert_eq!(env.audit("resource_server.updated").await.0, 1);

    let removed = env.run(&["resource-server", "remove", uri]);
    assert_eq!(removed.status.code(), Some(0));
    assert_eq!(common::stdout(&removed).trim(), format!("removed {uri}"));
    assert_eq!(env.audit("resource_server.removed").await.0, 1);
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_introspection_encryption_is_created_shown_updated_and_misused() {
    let env = env().await;
    let dir = std::env::temp_dir().join(format!("komainu-cli-ienc-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("rs.json");
    std::fs::write(&file, JWKS).unwrap();
    let path = file.to_str().unwrap();
    let pair = [
        "--introspection-encrypted-response-alg",
        "ECDH-ES",
        "--introspection-encrypted-response-enc",
        "A256GCM",
    ];
    let create = |extra: &[&str]| env.run(&[create_args("read"), extra.to_vec()].concat());

    let created = create(&[&pair[..], &["--jwks-file", path]].concat());
    assert_eq!(created.status.code(), Some(0), "{created:?}");
    let out = common::stdout(&created);
    let id = field(&out, "client_id");
    let shown = common::stdout(&env.run(&["client", "show", &id]));
    assert_eq!(
        field(&shown, "introspection_encrypted_response_alg"),
        "ECDH-ES"
    );

    // Only one of the pair, or no keys, or keys without encryption on a secret method.
    let half = create(&[
        "--introspection-encrypted-response-alg",
        "ECDH-ES",
        "--jwks-file",
        path,
    ]);
    assert_eq!(half.status.code(), Some(2));
    assert_eq!(create(&pair).status.code(), Some(2));
    assert_eq!(create(&["--jwks-file", path]).status.code(), Some(2));

    let off = env.run(&["client", "update", &id, "--no-introspection-encryption"]);
    assert_eq!(off.status.code(), Some(0), "{off:?}");
    let json = common::stdout(&env.run(&["client", "show", &id, "--output", "json"]));
    let json: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(
        json["introspection_encrypted_response_alg"].is_null(),
        "{json}"
    );
    let both = env.run(
        &[
            &["client", "update", &id, "--no-introspection-encryption"][..],
            &pair[..],
        ]
        .concat(),
    );
    assert_eq!(both.status.code(), Some(2));
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_security_profile_fapi2_is_created_shown_and_removed() {
    let env = env().await;
    let dir = std::env::temp_dir().join(format!("komainu-cli-fapi2-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("jwks.json");
    std::fs::write(&file, JWKS).unwrap();
    let path = file.to_str().unwrap();
    let create = |extra: &[&str]| {
        let mut args = vec![
            "client",
            "create",
            "--name",
            "x",
            "--security-profile",
            "fapi2",
            "--redirect-uri",
            "https://c.example/cb",
        ];
        args.extend_from_slice(extra);
        env.run(&args)
    };
    let json_of = |id: &str| -> serde_json::Value {
        let out = common::stdout(&env.run(&["client", "show", id, "--output", "json"]));
        serde_json::from_str(&out).unwrap()
    };

    let created = create(&["--jwks-file", path]);
    assert_eq!(created.status.code(), Some(0), "{created:?}");
    let id = field(&common::stdout(&created), "client_id").to_owned();
    let json = json_of(&id);
    assert_eq!(json["auth_method"], "private_key_jwt");
    assert_eq!(json["dpop_bound_access_tokens"], true);
    assert_eq!(json["require_pushed_authorization_requests"], true);
    assert_eq!(json["access_token_signing_alg"], "ES256");
    assert_eq!(json["introspection_signed_response_alg"], "ES256");
    assert_eq!(json["security_profile"], "fapi2");
    let shown = common::stdout(&env.run(&["client", "show", &id]));
    assert_eq!(field(&shown, "security_profile"), "fapi2");

    // Explicit violations exit with code 2 (the domain's profile check, or the CLI's key check
    // for client_secret_basic with a JWK Set).
    for extra in [
        vec!["--auth-method", "client_secret_basic"],
        vec!["--dpop-bound-access-tokens", "false"],
        vec!["--access-token-signing-alg", "RS256"],
        vec!["--introspection-signed-response-alg", "RS256"],
        vec!["--type", "public"],
    ] {
        let out = create(&[&["--jwks-file", path], &extra[..]].concat());
        assert_eq!(out.status.code(), Some(2), "{extra:?}: {out:?}");
    }
    // The default method needs keys.
    assert_eq!(create(&[]).status.code(), Some(2));

    // Removing the profile keeps the other values.
    let out = env.run(&["client", "update", &id, "--security-profile", "none"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let json = json_of(&id);
    assert!(json["security_profile"].is_null(), "{json}");
    assert_eq!(json["dpop_bound_access_tokens"], true);
    assert_eq!(json["access_token_signing_alg"], "ES256");
    let shown = common::stdout(&env.run(&["client", "show", &id]));
    assert_eq!(field(&shown, "security_profile"), "");

    // Setting it again; a secret client cannot take it.
    let out = env.run(&["client", "update", &id, "--security-profile", "fapi2"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(json_of(&id)["security_profile"], "fapi2");
    let secret = common::stdout(&env.run(&create_args("read")));
    let secret_id = field(&secret, "client_id");
    let out = env.run(&[
        "client",
        "update",
        &secret_id,
        "--security-profile",
        "fapi2",
    ]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");

    // Without the option the defaults are the old ones.
    let plain = json_of(&secret_id);
    assert_eq!(plain["access_token_signing_alg"], "RS256");
    assert_eq!(plain["introspection_signed_response_alg"], "ES256");
    assert!(plain["security_profile"].is_null());
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_tls_client_auth_is_created_shown_and_misuse_exits_2() {
    let env = env().await;
    common::append_mtls(&env.config);
    let mut args = create_args("read");
    args.extend(["--auth-method", "tls_client_auth"]);

    let created = env.run(
        &[
            args.clone(),
            vec!["--tls-client-auth-san-dns", "client.example.com"],
        ]
        .concat(),
    );
    assert_eq!(created.status.code(), Some(0), "{created:?}");
    let out = common::stdout(&created);
    let id = field(&out, "client_id");
    let shown = common::stdout(&env.run(&["client", "show", &id]));
    assert_eq!(
        field(&shown, "tls_client_auth_san_dns"),
        "client.example.com"
    );
    let json = common::stdout(&env.run(&["client", "show", &id, "--output", "json"]));
    assert!(
        json.contains("\"tls_client_auth_san_dns\":\"client.example.com\""),
        "{json}"
    );

    // Two attributes at once: a clap error.
    let both = env.run(
        &[
            args.clone(),
            vec![
                "--tls-client-auth-san-dns",
                "a.example.com",
                "--tls-client-auth-san-ip",
                "192.0.2.1",
            ],
        ]
        .concat(),
    );
    assert_eq!(both.status.code(), Some(2));
    // No attribute with tls_client_auth.
    assert_eq!(env.run(&args).status.code(), Some(2));

    // self_signed_tls_client_auth needs keys.
    let mut self_signed = create_args("read");
    self_signed.extend(["--auth-method", "self_signed_tls_client_auth"]);
    assert_eq!(env.run(&self_signed).status.code(), Some(2));
    std::fs::remove_dir_all(env.config.parent().unwrap()).ok();
}

/// stderr of a command that must exit with 2.
fn usage_error(env: &Env, args: &[&str]) -> String {
    let output = env.run(args);
    assert_eq!(output.status.code(), Some(2));
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_client_create_reports_the_first_invalid_argument_in_a_fixed_order() {
    let env = env().await;
    let long_type = "t".repeat(256);
    let base = [
        "client",
        "create",
        "--name",
        "rs",
        "--redirect-uri",
        "https://app.example/cb",
    ];
    let with = |extra: &[&str]| usage_error(&env, &[&base[..], extra].concat());
    let audience = ["--access-token-audience", "not a uri"];
    let detail = ["--authorization-details-types", long_type.as_str()];
    let resource = ["--introspection-resource", "not a uri"];
    let only_audience = with(&audience);
    let only_detail = with(&detail);
    let only_resource = with(&resource);
    assert_ne!(only_audience, only_detail);
    assert_ne!(only_detail, only_resource);
    // audience, then authorization_details_types, then introspection resources.
    assert_eq!(
        with(&[&resource[..], &detail[..], &audience[..]].concat()),
        only_audience
    );
    assert_eq!(with(&[&resource[..], &detail[..]].concat()), only_detail);
    // An invalid tls_client_auth subject comes after the introspection resources.
    let subject = ["--tls-client-auth-san-ip", "not an ip"];
    let only_subject = with(&subject);
    assert_ne!(only_subject, only_resource);
    assert_eq!(with(&[&subject[..], &resource[..]].concat()), only_resource);
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_client_update_reports_the_first_invalid_argument_in_a_fixed_order() {
    let env = env().await;
    let out = common::stdout(&env.run(&[
        "client",
        "create",
        "--name",
        "rs",
        "--redirect-uri",
        "https://app.example/cb",
    ]));
    let id = field(&out, "client_id");
    let long_type = "t".repeat(256);
    let with = |extra: &[&str]| {
        usage_error(
            &env,
            &[&["client", "update", id.as_str()][..], extra].concat(),
        )
    };
    let audience = ["--access-token-audience", "not a uri"];
    let detail = ["--authorization-details-types", long_type.as_str()];
    let resource = ["--introspection-resource", "not a uri"];
    let only_audience = with(&audience);
    let only_detail = with(&detail);
    let only_resource = with(&resource);
    assert_ne!(only_audience, only_detail);
    assert_ne!(only_detail, only_resource);
    assert_eq!(
        with(&[&resource[..], &detail[..], &audience[..]].concat()),
        only_audience
    );
    assert_eq!(with(&[&resource[..], &detail[..]].concat()), only_detail);
    // An invalid tls_client_auth subject comes after the introspection resources.
    let subject = ["--tls-client-auth-san-ip", "not an ip"];
    let only_subject = with(&subject);
    assert_ne!(only_subject, only_resource);
    assert_eq!(with(&[&subject[..], &resource[..]].concat()), only_resource);
}

const DEVICE_CODE: &str = "urn:ietf:params:oauth:grant-type:device_code";

fn enable_device_authorization(env: &Env, extra: &str) {
    let mut body = std::fs::read_to_string(&env.config).unwrap();
    body.push_str(&format!(
        "\n[device_authorization]\nenabled = true\n{extra}\n"
    ));
    std::fs::write(&env.config, body).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_device_code_is_refused_unless_the_flow_is_on() {
    let env = env().await;
    let create = [
        "client",
        "create",
        "--name",
        "tv",
        "--grant-type",
        DEVICE_CODE,
    ];
    let refused = format!("grant type is disabled: {DEVICE_CODE}");
    let error = usage_error(&env, &create);
    assert!(error.contains(&refused), "{error}");
    let output = env.run(&create_args("read"));
    let id = field(&common::stdout(&output), "client_id");
    let error = usage_error(
        &env,
        &["client", "update", &id, "--grant-type", DEVICE_CODE],
    );
    assert!(error.contains(&refused), "{error}");

    // `disabled_grant_types` wins over `enabled`.
    let original = std::fs::read_to_string(&env.config).unwrap();
    enable_device_authorization(
        &env,
        &format!("[oauth]\ndisabled_grant_types = [\"{DEVICE_CODE}\"]"),
    );
    let error = usage_error(&env, &create);
    assert!(error.contains(&refused), "{error}");

    std::fs::write(&env.config, original).unwrap();
    enable_device_authorization(&env, "");
    assert_eq!(env.run(&create).status.code(), Some(0));
    let output = env.run(&["client", "update", &id, "--grant-type", DEVICE_CODE]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn serve_cleanup_logs_the_device_authorization_counts() {
    let db = common::start_db().await;
    let listeners = common::Listeners::bind();
    let config = common::write_config(&db.url, listeners.main_addr(), listeners.ops_addr());
    let body = std::fs::read_to_string(&config).unwrap().replace(
        "[cleanup]\nenabled = false",
        "[cleanup]\nenabled = true\ninterval_secs = 1",
    );
    std::fs::write(&config, body).unwrap();
    let mut server = common::ServeProcess::spawn(&config, listeners);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let log = loop {
        let log = std::fs::read_to_string(config.with_file_name("serve.log")).unwrap();
        if log.contains("cleanup finished") {
            break log;
        }
        server.assert_running();
        assert!(std::time::Instant::now() < deadline, "no cleanup: {log}");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };
    for name in ["device_authorizations", "user_code_attempts"] {
        assert!(log.contains(name), "{log}");
    }
}
