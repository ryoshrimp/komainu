use super::*;

#[test]
fn invalid_allowed_authorization_details_types_are_rejected() {
    for section in ["[registration]", "[client_metadata_document]"] {
        Jail::expect_with(|jail| {
            jail.create_file(
                "komainu.toml",
                &appended(section, "allowed_authorization_details_types = [\"\"]"),
            )?;
            let error = load_validated(jail).expect_err("rejected").to_string();
            assert!(
                error.contains("allowed_authorization_details_types"),
                "{error}"
            );
            Ok(())
        });
    }
}

fn client_metadata_document_error(extra: &str) -> String {
    let mut text = None;
    Jail::expect_with(|jail| {
        jail.create_file(
            "komainu.toml",
            &format!("{EXAMPLE}\n[client_metadata_document]\n{extra}\n"),
        )?;
        text = Some(load_validated(jail).expect_err("rejected").to_string());
        Ok(())
    });
    text.expect("ran")
}

#[test]
fn client_metadata_document_is_off_by_default_and_its_example_is_valid() {
    Jail::expect_with(|jail| {
        jail.create_file("komainu.toml", EXAMPLE)?;
        let config = load_validated(jail).expect("valid");
        let section = &config.client_metadata_document;
        assert!(!section.enabled);
        assert_eq!(section.max_document_bytes, 5120);
        assert_eq!(section.unused_client_ttl_secs, 86400);
        Ok(())
    });
}

#[test]
fn client_metadata_document_host_patterns_are_checked() {
    for host in ["*.", "", "*.*.example.com"] {
        let text = client_metadata_document_error(&format!("allowed_hosts = [\"{host}\"]"));
        assert!(
            text.contains("client_metadata_document.allowed_hosts"),
            "{host}: {text}"
        );
    }
}

#[test]
fn client_metadata_document_limits_are_checked() {
    for value in ["0", "65537"] {
        let text = client_metadata_document_error(&format!("max_document_bytes = {value}"));
        assert!(text.contains("max_document_bytes"), "{value}: {text}");
    }
    let text = client_metadata_document_error("unused_client_ttl_secs = 60");
    assert!(text.contains("unused_client_ttl_secs"), "{text}");
}

#[test]
fn client_metadata_document_unused_client_ttl_has_an_upper_limit() {
    let message = "client_metadata_document.unused_client_ttl_secs must be 0 or 3600 to 3153600000";
    for value in ["60", "3153600001"] {
        let text = client_metadata_document_error(&format!("unused_client_ttl_secs = {value}"));
        assert!(text.contains(message), "{value}: {text}");
    }
    for value in [0, 3600, MAX_DURATION_SECS] {
        let ok = appended(
            "[client_metadata_document]",
            &format!("unused_client_ttl_secs = {value}"),
        );
        load_text(&ok).unwrap_or_else(|e| panic!("{value}: {e}"));
    }
}

#[test]
fn client_metadata_document_boundaries_are_accepted() {
    Jail::expect_with(|jail| {
        let file = format!(
            "{EXAMPLE}\n[client_metadata_document]\nmax_document_bytes = 65536\n\
             unused_client_ttl_secs = 3600\nallowed_hosts = [\"a.example.com\", \"*.example.com\"]\n"
        );
        jail.create_file("komainu.toml", &file)?;
        let config = load_validated(jail).expect("valid");
        let parts =
            client_metadata_document_parts(&config.client_metadata_document).expect("parts");
        assert_eq!(parts.hosts.len(), 2);
        assert_eq!(parts.unused_client_ttl_secs, Some(3600));
        assert!(parts.scopes.is_none());
        Ok(())
    });
}

#[test]
fn clients_allow_private_use_redirect_schemes_defaults_to_false() {
    Jail::expect_with(|jail| {
        let minimal = EXAMPLE.replace("allow_private_use_redirect_schemes = false", "");
        assert_ne!(minimal, EXAMPLE);
        jail.create_file("komainu.toml", &minimal)?;
        let config = load_validated(jail).expect("valid");
        assert!(!config.clients.allow_private_use_redirect_schemes);

        let enabled = EXAMPLE.replace(
            "allow_private_use_redirect_schemes = false",
            "allow_private_use_redirect_schemes = true",
        );
        assert_ne!(enabled, EXAMPLE);
        jail.create_file("komainu.toml", &enabled)?;
        let config = load_validated(jail).expect("valid");
        assert!(config.clients.allow_private_use_redirect_schemes);
        Ok(())
    });
}

#[test]
fn clients_allow_private_use_redirect_schemes_reads_the_env() {
    Jail::expect_with(|jail| {
        jail.create_file("komainu.toml", EXAMPLE)?;
        jail.set_env(
            "KOMAINU_CLIENTS__ALLOW_PRIVATE_USE_REDIRECT_SCHEMES",
            "true",
        );
        let config = load_validated(jail).expect("valid");
        assert!(config.clients.allow_private_use_redirect_schemes);
        Ok(())
    });
}
