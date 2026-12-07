//! Configuration errors end the process with exit code 2 (no database needed).

mod common;

use std::path::PathBuf;

fn write(name: &str, body: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("komainu-config-exit-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create dir");
    let path = dir.join("komainu.toml");
    std::fs::write(&path, body).expect("write");
    path
}

const BASE: &str = r#"
[server]
public_base_url = "https://auth.example.com"
[database]
url = "postgres://u:p@localhost/db"
"#;

fn exit_code(path: &std::path::Path) -> (Option<i32>, String) {
    let output = common::run(path, &["migrate"], None);
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn config_non_string_database_url_exits_2() {
    let path = write(
        "url",
        "[server]\npublic_base_url = \"https://a.example\"\n[database]\nurl = 123\n",
    );
    let (code, stderr) = exit_code(&path);
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains("database.url"), "{stderr}");
    assert!(stderr.contains("failed to deserialize secret"), "{stderr}");
}

#[test]
fn config_http_public_base_url_without_opt_in_exits_2() {
    let path = write("http", &BASE.replace("https://auth", "http://auth"));
    assert_eq!(exit_code(&path).0, Some(2));
}

#[test]
fn config_duplicate_scope_names_exit_2() {
    let body = format!(
        "{BASE}\n[[scopes]]\nname = \"read\"\ndescription = \"a\"\n[[scopes]]\nname = \"read\"\ndescription = \"b\"\n"
    );
    let path = write("dup", &body);
    assert_eq!(exit_code(&path).0, Some(2));
}

#[test]
fn config_invalid_log_filter_exits_2_for_every_command() {
    let path = write(
        "filter",
        &format!("{BASE}\n[log]\nformat = \"json\"\nfilter = \"info,[\"\n"),
    );
    for command in ["migrate", "serve"] {
        common::command(&path)
            .arg(command)
            .assert()
            .code(2)
            .stderr(predicates::str::contains("log.filter"));
    }
}

#[test]
fn generate_encryption_key_needs_no_configuration() {
    let missing = std::env::temp_dir().join("komainu-no-such-dir/komainu.toml");
    let output = common::run(&missing, &["key", "generate-encryption-key"], None);
    assert_eq!(output.status.code(), Some(0));
    let key = String::from_utf8_lossy(&output.stdout);
    assert_eq!(key.trim().len(), 44, "{key}");
    let secret = komainu::domain::Secret::new(key.trim().to_owned());
    komainu::AesGcmKeySealer::from_base64(
        &secret,
        std::sync::Arc::new(komainu::adapter_std::OsSecureRandom),
    )
    .expect("the printed key is readable");
}

#[test]
fn key_commands_without_signing_exit_2_before_the_database() {
    let path = write("key-disabled", BASE);
    for args in [
        &["key", "list"][..],
        &["key", "rotate", "--alg", "ES256"],
        &["key", "revoke", "kid"],
    ] {
        let output = common::run(&path, args, None);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(stderr.contains("signing is disabled"), "{stderr}");
    }
}

#[test]
fn invalid_encryption_key_exits_2_without_echoing_it() {
    let secret = "hunter2-not-base64";
    let body = format!("{BASE}\n[signing]\nencryption_key = \"{secret}\"\n");
    let path = write("key-bad", &body);
    let (code, stderr) = exit_code(&path);
    assert_eq!(code, Some(2), "{stderr}");
    assert!(!stderr.contains(secret), "{stderr}");
}

const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

#[test]
fn unknown_access_token_values_exit_2() {
    for (section, extra, message) in [
        (
            "registration",
            "access_token_format = \"JWT\"",
            "registration.access_token_format: unknown format: JWT",
        ),
        (
            "registration",
            "access_token_signing_alg = \"es256\"",
            "registration.access_token_signing_alg: unknown algorithm: es256",
        ),
        (
            "client_metadata_document",
            "access_token_format = \"x\"",
            "client_metadata_document.access_token_format: unknown format: x",
        ),
        (
            "client_metadata_document",
            "access_token_signing_alg = \"HS256\"",
            "client_metadata_document.access_token_signing_alg: unknown algorithm: HS256",
        ),
    ] {
        let path = write("unknown-at", &format!("{BASE}\n[{section}]\n{extra}\n"));
        let (code, stderr) = exit_code(&path);
        assert_eq!(code, Some(2), "{stderr}");
        assert!(stderr.contains(message), "{stderr}");
    }
}

#[test]
fn contradictory_jwt_access_token_settings_exit_2() {
    let signing = format!("\n[signing]\nencryption_key = \"{KEY}\"\n");
    let audience = "access_token_audiences = [\"https://api.example.com/\"]\n";
    for (name, body, message) in [
        (
            "jwt-aud",
            format!(
                "{BASE}{signing}[registration]\nmode = \"open\"\naccess_token_format = \"jwt\"\n"
            ),
            "registration.access_token_format = \"jwt\" requires registration.access_token_audiences",
        ),
        (
            "jwt-signing",
            format!(
                "{BASE}\n[client_metadata_document]\nenabled = true\n{audience}access_token_format = \"jwt\"\n"
            ),
            "client_metadata_document.access_token_format = \"jwt\" requires signing to be enabled",
        ),
        (
            "jwt-alg",
            format!(
                "{BASE}\n[signing]\nencryption_key = \"{KEY}\"\nalgorithms = [\"RS256\"]\n[registration]\nmode = \"open\"\n{audience}access_token_format = \"jwt\"\n"
            ),
            "registration.access_token_signing_alg ES256 is not in signing.algorithms",
        ),
    ] {
        let path = write(name, &body);
        let (code, stderr) = exit_code(&path);
        assert_eq!(code, Some(2), "{stderr}");
        assert!(stderr.contains(message), "{stderr}");
    }
}

#[test]
fn access_token_audiences_violations_exit_2() {
    let many = (0..=10)
        .map(|n| format!("\"https://api{n}.example.com/\""))
        .collect::<Vec<_>>()
        .join(", ");
    for (name, body, message) in [
        (
            "aud-too-many",
            format!("{BASE}\n[registration]\nmode = \"open\"\naccess_token_audiences = [{many}]\n"),
            "registration.access_token_audiences must contain at most 10 entries",
        ),
        (
            "aud-duplicated",
            format!(
                "{BASE}\n[client_metadata_document]\nenabled = true\naccess_token_audiences = [\"https://api.example.com/\", \"https://api.example.com/\"]\n"
            ),
            "client_metadata_document.access_token_audiences must not contain duplicates: https://api.example.com/",
        ),
    ] {
        let path = write(name, &body);
        let (code, stderr) = exit_code(&path);
        assert_eq!(code, Some(2), "{stderr}");
        assert!(stderr.contains(message), "{stderr}");
    }
}

#[test]
fn config_unknown_response_encryption_zip_value_exits_2() {
    let body = format!(
        "{BASE}\n[signing]\nencryption_key = \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"\n[credential_issuer]\n[credential_issuer.response_encryption]\nzip_values = [\"def\"]\n[[credential_issuer.configurations]]\nid = \"pid\"\nformat = \"dc+sd-jwt\"\nvct = \"v\"\n"
    );
    let path = write("zip", &body);
    let (code, stderr) = exit_code(&path);
    assert_eq!(code, Some(2), "{stderr}");
    assert!(
        stderr.contains("credential_issuer.response_encryption.zip_values: unknown value: def"),
        "{stderr}"
    );
}
