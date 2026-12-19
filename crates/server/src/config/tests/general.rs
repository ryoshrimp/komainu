use super::*;

#[test]
fn example_file_is_valid() {
    Jail::expect_with(|jail| {
        jail.create_file("komainu.toml", EXAMPLE)?;
        let config = load_validated(jail).expect("example config is valid");
        assert_eq!(config.scopes.len(), 2);
        assert_eq!(config.server.listen.port(), 8080);
        Ok(())
    });
}

#[test]
fn non_string_database_url_is_reported() {
    Jail::expect_with(|jail| {
        jail.create_file(
            "komainu.toml",
            "[server]\npublic_base_url = \"https://a.example\"\n[database]\nurl = 123\n",
        )?;
        let error = load(None).expect_err("url = 123 is rejected").to_string();
        assert!(error.contains("database.url"), "{error}");
        assert!(error.contains("failed to deserialize secret"), "{error}");
        Ok(())
    });
}

#[test]
fn environment_overrides_the_file() {
    Jail::expect_with(|jail| {
        jail.create_file("komainu.toml", EXAMPLE)?;
        jail.set_env("KOMAINU_DATABASE__URL", "postgres://other/db");
        let config = load_validated(jail).expect("valid");
        assert_eq!(
            config.database.url.expose_secret_ref(),
            "postgres://other/db"
        );
        Ok(())
    });
}

#[test]
fn missing_required_items_are_rejected() {
    Jail::expect_with(|_| {
        let error = load(None)
            .expect_err("required items are missing")
            .to_string();
        assert!(error.contains("database"), "{error}");
        Ok(())
    });
}

#[test]
fn explicit_config_file_must_exist() {
    let error = load(Some(Path::new("/nonexistent/komainu.toml"))).expect_err("missing");
    assert!(error.to_string().contains("not found"));
}

#[test]
fn http_public_base_url_needs_the_opt_in() {
    Jail::expect_with(|jail| {
        let file = EXAMPLE.replace("https://auth.example.com", "http://auth.example.com");
        jail.create_file("komainu.toml", &file)?;
        let error = load_validated(jail)
            .expect_err("http is rejected")
            .to_string();
        assert!(error.contains("https"), "{error}");

        let file = file.replace("allow_insecure_http = false", "allow_insecure_http = true");
        jail.create_file("komainu.toml", &file)?;
        load_validated(jail).expect("http is allowed with the opt-in");
        Ok(())
    });
}

#[test]
fn content_security_policy_is_validated() {
    Jail::expect_with(|jail| {
        let file = EXAMPLE.replace(
            "allow_insecure_http = false",
            "allow_insecure_http = false\ncontent_security_policy = \"default-src 'none'; frame-ancestors *\"",
        );
        jail.create_file("komainu.toml", &file)?;
        let error = load_validated(jail).expect_err("rejected").to_string();
        assert!(error.contains("server.content_security_policy"), "{error}");

        let file = EXAMPLE.replace(
            "allow_insecure_http = false",
            "allow_insecure_http = false\ncontent_security_policy = \"default-src 'none'\"",
        );
        jail.create_file("komainu.toml", &file)?;
        load_validated(jail).expect("valid");
        Ok(())
    });
}

#[test]
fn trailing_slash_is_removed() {
    Jail::expect_with(|jail| {
        let file = EXAMPLE.replace("https://auth.example.com", "https://auth.example.com/");
        jail.create_file("komainu.toml", &file)?;
        let config = load_validated(jail).expect("valid");
        assert_eq!(config.server.public_base_url, "https://auth.example.com");
        Ok(())
    });
}

#[test]
fn zero_values_and_equal_listeners_are_rejected() {
    Jail::expect_with(|jail| {
        let file = EXAMPLE.replace("ttl_secs = 28800", "ttl_secs = 0");
        jail.create_file("komainu.toml", &file)?;
        assert!(load_validated(jail).is_err());

        let file = EXAMPLE.replace("127.0.0.1:9090", "0.0.0.0:8080");
        jail.create_file("komainu.toml", &file)?;
        assert!(load_validated(jail).is_err());
        Ok(())
    });
}

#[test]
fn debug_output_hides_the_database_url() {
    Jail::expect_with(|jail| {
        let file = EXAMPLE.replace("komainu:komainu@", "komainu:hunter2-password@");
        jail.create_file("komainu.toml", &file)?;
        let config = load_validated(jail).expect("valid");
        let debug = format!("{config:?}");
        assert!(!debug.contains("hunter2-password"), "{debug}");
        assert!(debug.contains("[REDACTED]"), "{debug}");
        Ok(())
    });
}

#[test]
fn duration_settings_are_limited_to_100_years() {
    let over_secs = MAX_DURATION_SECS + 1;
    let over_days = MAX_DURATION_DAYS + 1;
    let cases: [(&str, &str, u64, u64); 11] = [
        (
            "server",
            "shutdown_timeout_secs",
            over_secs,
            MAX_DURATION_SECS,
        ),
        (
            "database",
            "acquire_timeout_secs",
            over_secs,
            MAX_DURATION_SECS,
        ),
        ("session", "ttl_secs", over_secs, MAX_DURATION_SECS),
        (
            "oauth",
            "authorization_code_ttl_secs",
            over_secs,
            MAX_DURATION_SECS,
        ),
        (
            "oauth",
            "access_token_ttl_secs",
            over_secs,
            MAX_DURATION_SECS,
        ),
        (
            "oauth",
            "refresh_token_ttl_secs",
            over_secs,
            MAX_DURATION_SECS,
        ),
        (
            "oauth",
            "refresh_token_max_lifetime_secs",
            over_secs,
            MAX_DURATION_SECS,
        ),
        (
            "oauth",
            "authorization_request_ttl_secs",
            over_secs,
            MAX_DURATION_SECS,
        ),
        ("cleanup", "interval_secs", over_secs, MAX_DURATION_SECS),
        ("cleanup", "grace_secs", over_secs, MAX_DURATION_SECS),
        (
            "cleanup",
            "audit_retention_days",
            over_days,
            MAX_DURATION_DAYS,
        ),
    ];
    for (section, key, over, limit) in cases {
        let header = format!("[{section}]");
        let header = header.as_str();
        let name = format!("{section}.{key}");
        let bad = set_value(header, key, over);
        let text = load_text(&bad).expect_err(&name).to_string();
        assert!(
            text.contains(&format!("{name} must be {limit} or less")),
            "{text}"
        );
        let ok = set_value(header, key, limit);
        load_text(&ok).unwrap_or_else(|e| panic!("{name}: {e}"));
    }

    let name = "registration.unused_client_ttl_secs";
    let bad = appended(
        "[registration]",
        &format!("unused_client_ttl_secs = {over_secs}"),
    );
    let text = load_text(&bad).expect_err(name).to_string();
    assert!(
        text.contains(&format!("{name} must be {MAX_DURATION_SECS} or less")),
        "{text}"
    );
    for value in [0, MAX_DURATION_SECS] {
        let ok = appended(
            "[registration]",
            &format!("unused_client_ttl_secs = {value}"),
        );
        load_text(&ok).unwrap_or_else(|e| panic!("{name} = {value}: {e}"));
    }
}

fn with_proxy(trusted: &str, header: &str) -> String {
    EXAMPLE
        .replace("trusted = []", &format!("trusted = {trusted}"))
        .replace(
            "client_ip_header = \"x-forwarded-for\"",
            &format!("client_ip_header = \"{header}\""),
        )
}

#[test]
fn proxy_defaults_apply_without_the_section() {
    let file = EXAMPLE
        .lines()
        .filter(|l| {
            !l.starts_with("[proxy]")
                && !l.starts_with("trusted =")
                && !l.starts_with("client_ip_header =")
        })
        .collect::<Vec<_>>()
        .join("\n");
    let config = load_text(&file).expect("valid");
    assert!(config.proxy.trusted.is_empty());
    assert_eq!(
        config.proxy.client_ip_header,
        ClientIpHeaderSetting::XForwardedFor
    );
}

#[test]
fn proxy_settings_are_read() {
    let file = with_proxy(
        r#"["10.0.0.0/8", "2001:db8::/32", "192.0.2.1"]"#,
        "forwarded",
    );
    let config = load_text(&file).expect("valid");
    assert_eq!(config.proxy.trusted.len(), 3);
    assert_eq!(
        config.proxy.client_ip_header,
        ClientIpHeaderSetting::Forwarded
    );
}

#[test]
fn bad_proxy_entries_are_rejected() {
    let error = load_text(&with_proxy(r#"["10.0.0.0/33"]"#, "x-forwarded-for"))
        .expect_err("/33 is rejected")
        .to_string();
    assert!(error.contains("proxy.trusted"), "{error}");
    let error = load_text(&with_proxy(r#"["10.0.0.1/8"]"#, "x-forwarded-for"))
        .expect_err("host bits are rejected")
        .to_string();
    assert!(error.contains("proxy.trusted"), "{error}");
    assert!(error.contains("10.0.0.0/8"), "{error}");
}

#[test]
fn unknown_client_ip_header_is_rejected() {
    let error = load_text(&with_proxy("[]", "x-real-ip"))
        .expect_err("x-real-ip is rejected")
        .to_string();
    assert!(error.contains("client_ip_header"), "{error}");
}

#[test]
fn proxy_trusted_comes_from_the_environment() {
    Jail::expect_with(|jail| {
        jail.create_file("komainu.toml", EXAMPLE)?;
        jail.set_env("KOMAINU_PROXY__TRUSTED", r#"["10.0.0.0/8"]"#);
        let config = load_validated(jail).expect("valid");
        assert_eq!(config.proxy.trusted, ["10.0.0.0/8"]);
        Ok(())
    });
}

#[test]
fn trusting_every_address_is_allowed() {
    load_text(&with_proxy(r#"["0.0.0.0/0"]"#, "x-forwarded-for")).expect("only a warning");
}

#[test]
fn client_cert_is_off_by_default_and_needs_a_bounded_proxy_list() {
    let file = EXAMPLE
        .lines()
        .filter(|l| !l.starts_with("client_cert ="))
        .collect::<Vec<_>>()
        .join("\n");
    let config = load_text(&file).expect("valid");
    assert!(!config.proxy.client_cert);
    let with_cert = |trusted: &str| {
        with_proxy(trusted, "x-forwarded-for").replace("client_cert = false", "client_cert = true")
    };
    let config = load_text(&with_cert(r#"["10.0.0.0/8"]"#)).expect("valid");
    assert!(config.proxy.client_cert);
    for trusted in ["[]", r#"["0.0.0.0/0"]"#] {
        let error = load_text(&with_cert(trusted))
            .expect_err("rejected")
            .to_string();
        assert!(error.contains("proxy.client_cert"), "{trusted}: {error}");
    }
}

/// The example with `client_cert` set to `cert` and `mtls_base_url` set to `url`.
fn with_mtls_base_url(cert: bool, url: &str) -> String {
    with_proxy(r#"["10.0.0.0/8"]"#, "x-forwarded-for").replace(
        "client_cert = false",
        &format!("client_cert = {cert}\nmtls_base_url = \"{url}\""),
    )
}

#[test]
fn mtls_base_url_is_empty_by_default_and_normalized() {
    let config = load_text(EXAMPLE).expect("valid");
    assert_eq!(config.proxy.mtls_base_url, "");
    let config =
        load_text(&with_mtls_base_url(true, "https://mtls.auth.example.com/")).expect("valid");
    assert_eq!(config.proxy.mtls_base_url, "https://mtls.auth.example.com");
    // An empty value is "none", also with `client_cert` off.
    let config = load_text(&with_mtls_base_url(false, "")).expect("valid");
    assert_eq!(config.proxy.mtls_base_url, "");
}

#[test]
fn mtls_base_url_errors_name_the_key() {
    let error = load_text(&with_mtls_base_url(false, "https://mtls.auth.example.com"))
        .expect_err("needs client_cert")
        .to_string();
    assert!(
        error.contains("proxy.mtls_base_url requires proxy.client_cert"),
        "{error}"
    );
    for (url, reason) in [
        ("mtls", "proxy.mtls_base_url is not an absolute URL: "),
        (
            "http://mtls.example.com",
            "proxy.mtls_base_url must use https",
        ),
        (
            "ftp://mtls.example.com",
            "proxy.mtls_base_url has an unsupported scheme: ftp",
        ),
        (
            "https://mtls.example.com?a=1",
            "proxy.mtls_base_url must not have a query or a fragment",
        ),
        (
            "https://auth.example.com/",
            "proxy.mtls_base_url must differ from public_base_url",
        ),
    ] {
        let error = load_text(&with_mtls_base_url(true, url))
            .expect_err(url)
            .to_string();
        assert!(error.contains(reason), "{url}: {error}");
    }
}
