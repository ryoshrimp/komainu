use super::*;
use komainu::http::Url;

#[test]
fn scopes_cannot_come_from_the_environment() {
    Jail::expect_with(|jail| {
        jail.create_file("komainu.toml", EXAMPLE)?;
        jail.set_env("KOMAINU_SCOPES", "[]");
        let config = load_validated(jail).expect("valid");
        assert_eq!(config.scopes.len(), 2);
        Ok(())
    });
}

#[test]
fn duplicate_scope_names_are_rejected() {
    Jail::expect_with(|jail| {
        let file = format!("{EXAMPLE}\n[[scopes]]\nname = \"read\"\ndescription = \"again\"\n");
        jail.create_file("komainu.toml", &file)?;
        let error = load_validated(jail).expect_err("duplicate").to_string();
        assert!(error.contains("duplicate"), "{error}");
        Ok(())
    });
}

fn types_file(entries: &str) -> String {
    format!("{EXAMPLE}\n{entries}")
}

#[test]
fn authorization_details_types_are_loaded() {
    Jail::expect_with(|jail| {
        let file = types_file(
            "[[authorization_details_types]]\ntype = \"payment\"\ndescription = \"Pay\"\n",
        );
        jail.create_file("komainu.toml", &file)?;
        let config = load_validated(jail).expect("valid");
        assert_eq!(config.authorization_details_types.len(), 1);
        assert_eq!(config.authorization_details_types[0].detail_type, "payment");
        Ok(())
    });
}

#[test]
fn invalid_authorization_details_types_are_rejected() {
    let entry = |detail_type: &str, description: &str| {
        format!(
            "[[authorization_details_types]]\ntype = \"{detail_type}\"\n\
             description = \"{description}\"\n"
        )
    };
    let long = "x".repeat(201);
    let duplicate = format!("{}{}", entry("payment", "a"), entry("payment", "b"));
    let cases = [
        (duplicate, "duplicate"),
        (entry("", "a"), "authorization_details_types"),
        (entry(&"t".repeat(256), "a"), "authorization_details_types"),
        (entry("payment", ""), "1 to 200"),
        (entry("payment", &long), "1 to 200"),
    ];
    for (entries, expected) in cases {
        Jail::expect_with(|jail| {
            jail.create_file("komainu.toml", &types_file(&entries))?;
            let error = load_validated(jail).expect_err("rejected").to_string();
            assert!(error.contains(expected), "{error}");
            Ok(())
        });
    }
}

#[test]
fn authorization_details_types_cannot_come_from_the_environment() {
    Jail::expect_with(|jail| {
        jail.create_file("komainu.toml", EXAMPLE)?;
        jail.set_env("KOMAINU_AUTHORIZATION_DETAILS_TYPES", "x");
        let config = load_validated(jail).expect("ignored");
        assert!(config.authorization_details_types.is_empty());
        Ok(())
    });
}

fn metadata_text(extra: &str) -> Result<Config, ConfigError> {
    let mut result = None;
    Jail::expect_with(|jail| {
        jail.create_file("komainu.toml", &format!("{EXAMPLE}\n[metadata]\n{extra}\n"))?;
        result = Some(load_validated(jail));
        Ok(())
    });
    result.expect("ran")
}

#[test]
fn metadata_defaults_publish_scopes_and_do_not_sign() {
    Jail::expect_with(|jail| {
        jail.create_file("komainu.toml", EXAMPLE)?;
        let config = load_validated(jail).expect("valid");
        let parts = metadata_config(&config.metadata).expect("parts");
        assert!(parts.publish_scopes());
        assert!(!parts.signed_metadata());
        assert!(parts.service_documentation().is_none());
        assert!(parts.op_policy_uri().is_none());
        assert!(parts.op_tos_uri().is_none());
        assert!(parts.ui_locales_supported().is_empty());
        Ok(())
    });
}

#[test]
fn metadata_keys_reach_the_config() {
    let config = metadata_text(
        "service_documentation = \"https://docs.example.com/\"\n\
         op_policy_uri = \"https://example.com/policy\"\n\
         op_tos_uri = \"http://example.com/tos\"\n\
         ui_locales_supported = [\"ja\", \"en-US\"]\n\
         publish_scopes = false",
    )
    .expect("valid");
    let parts = metadata_config(&config.metadata).expect("parts");
    assert_eq!(
        parts.service_documentation().map(Url::as_str),
        Some("https://docs.example.com/")
    );
    assert_eq!(
        parts.op_policy_uri().map(Url::as_str),
        Some("https://example.com/policy")
    );
    assert_eq!(
        parts.op_tos_uri().map(Url::as_str),
        Some("http://example.com/tos")
    );
    assert_eq!(parts.ui_locales_supported(), ["ja", "en-US"]);
    assert!(!parts.publish_scopes());
    assert!(!parts.signed_metadata());
    Jail::expect_with(|jail| {
        let file = with_section("[signing]", &format!("encryption_key = \"{KEY}\""))
            + "\n[metadata]\nsigned_metadata = true\n";
        jail.create_file("komainu.toml", &file).expect("write");
        let config = load_validated(jail).expect("valid");
        let parts = metadata_config(&config.metadata).expect("parts");
        assert!(parts.signed_metadata());
        Ok(())
    });
}

#[test]
fn metadata_values_are_checked() {
    for (extra, key) in [
        (
            "service_documentation = \"docs\"",
            "metadata.service_documentation",
        ),
        ("op_tos_uri = \"ftp://x\"", "metadata.op_tos_uri"),
        (
            "op_policy_uri = \"mailto:a@example.com\"",
            "metadata.op_policy_uri",
        ),
        (
            "ui_locales_supported = [\"ja_JP\"]",
            "metadata.ui_locales_supported",
        ),
        (
            "ui_locales_supported = [\"en\", \"EN\"]",
            "metadata.ui_locales_supported",
        ),
    ] {
        let text = metadata_text(extra).expect_err("rejected").to_string();
        assert!(text.starts_with(key), "{extra}: {text}");
    }
}

#[test]
fn signed_metadata_requires_signing() {
    let text = metadata_text("signed_metadata = true")
        .expect_err("rejected")
        .to_string();
    assert_eq!(
        text,
        "metadata.signed_metadata requires signing to be enabled (set signing.encryption_key)"
    );
    Jail::expect_with(|jail| {
        let file = with_section("[signing]", &format!("encryption_key = \"{KEY}\""))
            + "\n[metadata]\nsigned_metadata = true\n";
        jail.create_file("komainu.toml", &file).expect("write");
        let config = load_validated(jail).expect("valid");
        assert!(config.metadata.signed_metadata);
        Ok(())
    });
}
