#![cfg(feature = "pg-tests")]
//! Acceptance tests of `komainu credential-key ...` (design mdoc-mso sections 4.8 and 5.6).

mod common;

use std::path::{Path, PathBuf};

use komainu_jose::x509::test_util::{DsOptions, TestCa, TestCurve};
use time::OffsetDateTime;

const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

fn append(config: &Path, extra: &str) {
    let mut body = std::fs::read_to_string(config).expect("read");
    body.push_str(extra);
    std::fs::write(config, body).expect("write");
}

struct Env {
    _db: common::TestDb,
    config: PathBuf,
    ca: TestCa,
}

/// A configuration with the key encryption key and an IACA for both usages.
async fn env(signing: bool) -> Env {
    let db = common::start_db().await;
    let listeners = common::Listeners::bind();
    let config = common::write_config(&db.url, listeners.main_addr(), listeners.ops_addr());
    let ca = TestCa::iaca(TestCurve::P256, OffsetDateTime::now_utc());
    let anchors = config.with_file_name("anchors.pem");
    std::fs::write(&anchors, ca.certificate_pem()).expect("write");
    let key = if signing {
        format!("[signing]\nencryption_key = \"{KEY}\"\n")
    } else {
        String::new()
    };
    append(
        &config,
        &format!(
            "\n{key}[credential_keys]\nmdoc_trust_anchors = \"{0}\"\nsd_jwt_vc_trust_anchors = \"{0}\"\nstatus_list_trust_anchors = \"{0}\"\n",
            anchors.display()
        ),
    );
    Env {
        _db: db,
        config,
        ca,
    }
}

impl Env {
    fn run(&self, args: &[&str]) -> std::process::Output {
        common::run(&self.config, args, None)
    }
}

fn stderr(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn create(env: &Env, usage: &str) -> (String, String) {
    let output = env.run(&[
        "credential-key",
        "create",
        "--usage",
        usage,
        "--subject",
        "CN=Test DS,O=Komainu,C=JP",
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let out = common::stdout(&output);
    let (first, csr) = out.split_once('\n').expect("two parts");
    let kid = first.strip_prefix("kid: ").expect("kid line").to_owned();
    assert!(
        csr.starts_with("-----BEGIN CERTIFICATE REQUEST-----"),
        "{out}"
    );
    (kid, csr.to_owned())
}

#[tokio::test(flavor = "multi_thread")]
async fn create_attach_list_and_revoke() {
    let env = env(true).await;
    let (kid, csr) = create(&env, "mdoc");

    let listed = common::stdout(&env.run(&["credential-key", "list"]));
    assert!(
        listed.starts_with(&format!("{kid}  mdoc  pending_certificate  created=")),
        "{listed}"
    );

    let chain = env
        .ca
        .issue_csr(&csr, &DsOptions::default(), OffsetDateTime::now_utc());
    let chain_file = env.config.with_file_name("chain.pem");
    std::fs::write(&chain_file, chain).expect("write");
    let output = env.run(&[
        "credential-key",
        "attach-cert",
        &kid,
        "--chain",
        chain_file.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let line = common::stdout(&output);
    assert!(
        line.starts_with(&format!("{kid}  mdoc  active  not_before=")),
        "{line}"
    );
    assert!(line.contains("  not_after="), "{line}");
    assert!(
        line.contains("  subject=") && line.contains("Test DS"),
        "{line}"
    );

    let json = common::stdout(&env.run(&["credential-key", "list", "--format", "json"]));
    let keys: Vec<serde_json::Value> = serde_json::from_str(&json).expect("json");
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0]["kid"], kid.as_str());
    assert_eq!(keys[0]["status"], "active");

    // The chain can also come from standard input.
    let again = common::run(
        &env.config,
        &["credential-key", "attach-cert", &kid, "--chain", "-"],
        Some(&std::fs::read_to_string(&chain_file).unwrap()),
    );
    assert_eq!(again.status.code(), Some(0), "{}", stderr(&again));

    let revoked = env.run(&["credential-key", "revoke", &kid]);
    assert_eq!(revoked.status.code(), Some(0));
    assert_eq!(common::stdout(&revoked), format!("revoked {kid}\n"));
    assert_eq!(common::stdout(&env.run(&["credential-key", "list"])), "");
    assert_eq!(
        env.run(&["credential-key", "revoke", &kid]).status.code(),
        Some(3)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_status_list_key_is_created_certified_and_listed() {
    let env = env(true).await;
    let (kid, csr) = create(&env, "status-list");
    let listed = common::stdout(&env.run(&["credential-key", "list"]));
    assert!(
        listed.starts_with(&format!(
            "{kid}  status-list  pending_certificate  created="
        )),
        "{listed}"
    );
    let chain = env.ca.issue_csr(
        &csr,
        &DsOptions {
            basic: true,
            ..Default::default()
        },
        OffsetDateTime::now_utc(),
    );
    let chain_file = env.config.with_file_name("chain.pem");
    std::fs::write(&chain_file, chain).expect("write");
    let output = env.run(&[
        "credential-key",
        "attach-cert",
        &kid,
        "--chain",
        chain_file.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(
        common::stdout(&output).starts_with(&format!("{kid}  status-list  active  not_before=")),
        "{}",
        common::stdout(&output)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn create_prints_json() {
    let env = env(true).await;
    let output = env.run(&[
        "credential-key",
        "create",
        "--usage",
        "sd-jwt-vc",
        "--subject",
        "CN=Issuer",
        "--format",
        "json",
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let value: serde_json::Value = serde_json::from_str(&common::stdout(&output)).expect("json");
    assert!(value["kid"].is_string());
    assert!(
        value["csr"]
            .as_str()
            .unwrap()
            .contains("CERTIFICATE REQUEST")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_input_exits_with_2() {
    let env = env(true).await;
    // The subject is not an RFC 4514 string.
    let output = env.run(&[
        "credential-key",
        "create",
        "--usage",
        "mdoc",
        "--subject",
        "not a dn",
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));

    // A certificate for another key does not fit.
    let (kid, _) = create(&env, "mdoc");
    let (_, other_csr) = create(&env, "mdoc");
    let chain = env
        .ca
        .issue_csr(&other_csr, &DsOptions::default(), OffsetDateTime::now_utc());
    let chain_file = env.config.with_file_name("other.pem");
    std::fs::write(&chain_file, chain).expect("write");
    let output = env.run(&[
        "credential-key",
        "attach-cert",
        &kid,
        "--chain",
        chain_file.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));

    // A chain from an unknown CA is rejected.
    let stranger = TestCa::iaca(TestCurve::P256, OffsetDateTime::now_utc());
    let (kid, csr) = create(&env, "mdoc");
    std::fs::write(
        &chain_file,
        stranger.issue_csr(&csr, &DsOptions::default(), OffsetDateTime::now_utc()),
    )
    .unwrap();
    let output = env.run(&[
        "credential-key",
        "attach-cert",
        &kid,
        "--chain",
        chain_file.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));

    // Not PEM, and not there.
    std::fs::write(&chain_file, "nope").unwrap();
    let output = env.run(&[
        "credential-key",
        "attach-cert",
        &kid,
        "--chain",
        chain_file.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    let output = env.run(&["credential-key", "attach-cert", &kid, "--chain", "/no/such"]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
}

#[tokio::test(flavor = "multi_thread")]
async fn missing_encryption_key_exits_with_2() {
    let env = env(false).await;
    let output = env.run(&["credential-key", "list"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("credential keys need signing.encryption_key"),
        "{}",
        stderr(&output)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn trust_anchor_problems_exit_with_2() {
    let env = env(true).await;
    let text = std::fs::read_to_string(&env.config).unwrap();

    // An unreadable file names the item.
    let bad = env.config.with_file_name("bad.toml");
    std::fs::write(
        &bad,
        text.replace(
            "mdoc_trust_anchors = \"",
            "mdoc_trust_anchors = \"/no/such/",
        ),
    )
    .unwrap();
    let output = common::run(&bad, &["credential-key", "list"], None);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("credential_keys.mdoc_trust_anchors: "),
        "{}",
        stderr(&output)
    );

    // A file that is not PEM.
    let junk = env.config.with_file_name("junk.pem");
    std::fs::write(&junk, "nope").unwrap();
    let anchors = env.config.with_file_name("anchors.pem");
    let not_pem = env.config.with_file_name("not_pem.toml");
    std::fs::write(
        &not_pem,
        text.replace(anchors.to_str().unwrap(), junk.to_str().unwrap()),
    )
    .unwrap();
    let output = common::run(&not_pem, &["credential-key", "list"], None);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("credential_keys.mdoc_trust_anchors: "));

    // A key whose usage has no trust anchors cannot get a certificate.
    let (kid, csr) = create(&env, "sd-jwt-vc");
    let chain_file = env.config.with_file_name("chain.pem");
    std::fs::write(
        &chain_file,
        env.ca.issue_csr(
            &csr,
            &DsOptions {
                basic: true,
                ..Default::default()
            },
            OffsetDateTime::now_utc(),
        ),
    )
    .unwrap();
    let none = env.config.with_file_name("none.toml");
    std::fs::write(
        &none,
        text.replace(
            "sd_jwt_vc_trust_anchors = \"",
            "sd_jwt_vc_trust_anchors = \"\"#",
        ),
    )
    .unwrap();
    let output = common::run(
        &none,
        &[
            "credential-key",
            "attach-cert",
            &kid,
            "--chain",
            chain_file.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("no trust anchors"),
        "{}",
        stderr(&output)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn attach_cert_to_an_unknown_kid_exits_with_3() {
    let env = env(true).await;
    let chain = env.config.with_file_name("unknown.pem");
    std::fs::write(&chain, env.ca.certificate_pem()).unwrap();
    let output = env.run(&[
        "credential-key",
        "attach-cert",
        "no-such-kid",
        "--chain",
        chain.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(3), "{}", stderr(&output));
}

#[tokio::test(flavor = "multi_thread")]
async fn request_encryption_keys_have_no_subject_and_no_certificate() {
    let env = env(true).await;

    let output = env.run(&["credential-key", "create", "--usage", "request-encryption"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let out = common::stdout(&output);
    let kid = out
        .strip_prefix("kid: ")
        .and_then(|rest| rest.strip_suffix('\n'))
        .expect("one kid line")
        .to_owned();
    assert!(!kid.contains('\n'), "{out}");

    let output = env.run(&[
        "credential-key",
        "create",
        "--usage",
        "request-encryption",
        "--format",
        "json",
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let value: serde_json::Value = serde_json::from_str(&common::stdout(&output)).expect("json");
    assert_eq!(value.as_object().unwrap().len(), 1);
    assert!(value["kid"].is_string());

    let listed = common::stdout(&env.run(&["credential-key", "list"]));
    assert!(
        listed
            .lines()
            .any(|l| l.starts_with(&format!("{kid}  request-encryption  active  created="))),
        "{listed}"
    );

    let output = env.run(&[
        "credential-key",
        "create",
        "--usage",
        "request-encryption",
        "--subject",
        "CN=x",
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        stderr(&output).contains("error: --subject is not used with request-encryption"),
        "{}",
        stderr(&output)
    );

    let chain = env.config.with_file_name("re-chain.pem");
    std::fs::write(&chain, env.ca.certificate_pem()).unwrap();
    let output = env.run(&[
        "credential-key",
        "attach-cert",
        &kid,
        "--chain",
        chain.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("error: this key does not use a certificate"),
        "{}",
        stderr(&output)
    );

    let revoked = env.run(&["credential-key", "revoke", &kid]);
    assert_eq!(common::stdout(&revoked), format!("revoked {kid}\n"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_usage_needs_a_subject() {
    let env = env(true).await;
    for usage in ["mdoc", "sd-jwt-vc"] {
        let output = env.run(&["credential-key", "create", "--usage", usage]);
        assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
        assert!(
            stderr(&output).contains(&format!("error: --subject is required for {usage}")),
            "{}",
            stderr(&output)
        );
    }
}
