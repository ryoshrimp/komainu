use super::*;
use crate::config::oauth::{MAX_DURATION_SECS, access_token_parts};

#[test]
fn unknown_access_token_values_are_rejected() {
    for section in ["registration", "client_metadata_document"] {
        let message = |format: &str, alg: &str| {
            access_token_parts(section, format, alg)
                .expect_err("rejected")
                .to_string()
        };
        assert!(message("JWT", "ES256").contains(&format!(
            "{section}.access_token_format: unknown format: JWT"
        )));
        assert!(message("jwt", "es256").contains(&format!(
            "{section}.access_token_signing_alg: unknown algorithm: es256"
        )));
        assert!(access_token_parts(section, "jwt", "RS256").is_ok());
    }
}

#[test]
fn wallet_attestation_is_off_by_default() {
    Jail::expect_with(|jail| {
        jail.create_file("komainu.toml", EXAMPLE)?;
        let config = load_validated(jail).expect("valid");
        let section = &config.wallet_attestation;
        assert!(section.clients.is_empty());
        assert!(section.status_check);
        assert!(section.combined_mode);
        assert!(
            wallet_attestation_config(section, &config.dpop)
                .expect("config")
                .is_none()
        );
        Ok(())
    });
}

#[test]
fn wallet_attestation_settings_are_validated() {
    Jail::expect_with(|jail| {
        let pem = jail.directory().join("anchors.pem");
        let ca = komainu::jose::x509::test_util::TestCa::iaca(
            komainu::jose::x509::test_util::TestCurve::P256,
            time::OffsetDateTime::now_utc(),
        );
        std::fs::write(&pem, ca.certificate_pem()).expect("pem");
        let clients = format!(
            "[wallet_attestation.clients]\n\"https://wallet.example/product\" = \"{}\"",
            pem.display()
        );
        let secret = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU=";
        let ok = with_extra(
            jail,
            "[wallet_attestation]",
            &format!(
                "pop_iat_window_secs = 600\nchallenge_secret = \"{secret}\"\n\
                 challenge_lifetime_secs = 10\ncombined_mode = false\n\
                 challenge_required = true\n{clients}"
            ),
        )
        .expect("valid");
        let built = wallet_attestation_config(&ok.wallet_attestation, &ok.dpop)
            .expect("config")
            .expect("some");
        assert!(format!("{built:?}").contains("https://wallet.example/product"));
        assert!(!format!("{ok:?}").contains(secret));
        // The default (`status_check = true`) turns the status check on.
        let default = with_extra(jail, "[wallet_attestation]", &clients).expect("valid");
        let built = wallet_attestation_config(&default.wallet_attestation, &default.dpop)
            .expect("config")
            .expect("some");
        let ca_clock = std::sync::Arc::new(komainu_testkit::FixedClock::new(
            time::OffsetDateTime::now_utc(),
        ));
        let auth = komainu::application::WalletAttestationAuth::new(built, ca_clock).expect("auth");
        assert!(auth.status_checking_enabled());
        // A section without clients is off even with other settings.
        let off =
            with_extra(jail, "[wallet_attestation]", "pop_iat_window_secs = 30").expect("valid");
        assert!(
            wallet_attestation_config(&off.wallet_attestation, &off.dpop)
                .expect("config")
                .is_none()
        );
        let bad = [
            format!("pop_iat_window_secs = 0\n{clients}"),
            format!("pop_iat_window_secs = 601\n{clients}"),
            format!("status_max_cache_secs = 0\n{clients}"),
            format!("status_max_cache_secs = 3601\n{clients}"),
            format!("challenge_lifetime_secs = 9\n{clients}"),
            format!("challenge_secret = \"AAAA\"\n{clients}"),
            format!("challenge_secret = \"not base64!\"\n{clients}"),
            // required without a secret
            format!("challenge_required = true\n{clients}"),
            // required with combined mode needs DPoP nonces
            format!("challenge_secret = \"{secret}\"\nchallenge_required = true\n{clients}"),
            // an invalid client_id
            format!("[wallet_attestation.clients]\n\"\" = \"{}\"", pem.display()),
            // unreadable and malformed PEM files
            "[wallet_attestation.clients]\n\"a\" = \"/nonexistent/anchors.pem\"".to_owned(),
            format!(
                "[wallet_attestation.clients]\n\"a\" = \"{}\"",
                jail.directory().join("komainu.toml").display()
            ),
        ];
        for extra in bad {
            assert!(
                with_extra(jail, "[wallet_attestation]", &extra).is_err(),
                "{extra}"
            );
        }
        Ok(())
    });
}

#[test]
fn signing_is_disabled_by_default() {
    Jail::expect_with(|jail| {
        jail.create_file("komainu.toml", EXAMPLE)?;
        let config = load_validated(jail).expect("valid");
        assert!(!config.signing.enabled());
        assert!(config.oauth.disabled_grant_types.is_empty());
        Ok(())
    });
}

#[test]
fn signing_settings_are_validated() {
    Jail::expect_with(|jail| {
        let ok =
            with_extra(jail, "[signing]", &format!("encryption_key = \"{KEY}\"")).expect("valid");
        assert!(ok.signing.enabled());
        let bad = [
            "encryption_key = \"hunter2-not-base64\"",
            "encryption_key = \"AAAA\"",
            "algorithms = [\"HS256\"]",
            "active_days = 0",
            "prepublish_days = 0",
            "prepublish_days = 90",
            "rotation_interval_secs = 59",
            "rotation_interval_secs = 604800",
            "active_days = 36501",
            "retire_overlap_days = 100000000000000000",
        ];
        for line in bad {
            let error = with_extra(jail, "[signing]", line)
                .expect_err(line)
                .to_string();
            assert!(error.contains("signing."), "{line}: {error}");
            assert!(!error.contains("hunter2"), "{error}");
        }
        Ok(())
    });
}

#[test]
fn dpop_defaults() {
    Jail::expect_with(|jail| {
        jail.create_file("komainu.toml", EXAMPLE)?;
        let config = load_validated(jail).expect("valid");
        assert_eq!(config.dpop.iat_leeway_secs, 60);
        assert_eq!(config.dpop.nonce_lifetime_secs, 300);
        assert!(!config.dpop.nonce_enabled());
        let policy = dpop_policy(&config.dpop).expect("policy");
        assert_eq!(policy.iat_leeway(), std::time::Duration::from_secs(60));
        assert!(policy.nonce().is_none());
        Ok(())
    });
}

#[test]
fn dpop_settings_are_validated() {
    Jail::expect_with(|jail| {
        let long = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU=";
        let ok = with_extra(
            jail,
            "[dpop]",
            &format!("nonce_secret = \"{long}\"\niat_leeway_secs = 600\nnonce_lifetime_secs = 10"),
        )
        .expect("valid");
        assert!(ok.dpop.nonce_enabled());
        let policy = dpop_policy(&ok.dpop).expect("policy");
        assert_eq!(policy.iat_leeway(), std::time::Duration::from_secs(600));
        assert_eq!(
            policy.nonce().expect("nonce").lifetime(),
            std::time::Duration::from_secs(10)
        );
        assert!(!format!("{ok:?}").contains(long));
        // 31 bytes are rejected and 32 bytes accepted.
        let b31 = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNA==";
        let b32 = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU=";
        with_extra(jail, "[dpop]", &format!("nonce_secret = \"{b32}\"")).expect("32 bytes");
        let bad: [(String, &str); 9] = [
            (
                "iat_leeway_secs = 0".into(),
                "iat_leeway_secs must be between 1 and 600",
            ),
            (
                "iat_leeway_secs = 601".into(),
                "iat_leeway_secs must be between 1 and 600",
            ),
            (
                "nonce_lifetime_secs = 9".into(),
                "nonce_lifetime_secs must be between 10 and 3600",
            ),
            (
                "nonce_lifetime_secs = 3601".into(),
                "nonce_lifetime_secs must be between 10 and 3600",
            ),
            (
                format!("nonce_secret = \"{long}\"\nnonce_lifetime_secs = 3601"),
                "nonce_lifetime_secs must be between 10 and 3600",
            ),
            (
                "nonce_secret = \"hunter2-not-base64\"".into(),
                "standard base64",
            ),
            ("nonce_secret = \"AAAA\"".into(), "at least 32 bytes"),
            (format!("nonce_secret = \"{b31}\""), "at least 32 bytes"),
            (
                "nonce_secret = \"AAAA\"\nnonce_lifetime_secs = 0".into(),
                "nonce_lifetime_secs must be",
            ),
        ];
        for (line, expected) in bad {
            let error = with_extra(jail, "[dpop]", &line)
                .expect_err(&line)
                .to_string();
            assert!(error.contains(expected), "{line}: {error}");
            assert!(!error.contains("hunter2"), "{error}");
        }
        Ok(())
    });
}

#[test]
fn refresh_token_max_lifetime_is_optional_and_positive() {
    Jail::expect_with(|jail| {
        jail.create_file("komainu.toml", EXAMPLE)?;
        let config = load_validated(jail).expect("valid");
        assert_eq!(config.oauth.refresh_token_max_lifetime_secs, None);
        let set = with_extra(jail, "[oauth]", "refresh_token_max_lifetime_secs = 3888000")
            .expect("valid");
        assert_eq!(set.oauth.refresh_token_max_lifetime_secs, Some(3_888_000));
        let error = with_extra(jail, "[oauth]", "refresh_token_max_lifetime_secs = 0")
            .expect_err("zero")
            .to_string();
        assert!(
            error.contains("oauth.refresh_token_max_lifetime_secs must be 1 or greater"),
            "{error}"
        );
        Ok(())
    });
}

#[test]
fn require_signed_request_object_defaults_to_false_and_is_read() {
    Jail::expect_with(|jail| {
        jail.create_file("komainu.toml", EXAMPLE)?;
        let config = load_validated(jail).expect("valid");
        assert!(!config.oauth.require_signed_request_object);
        let on =
            with_extra(jail, "[oauth]", "require_signed_request_object = true").expect("valid");
        assert!(on.oauth.require_signed_request_object);
        Ok(())
    });
}

#[test]
fn pushed_authorization_request_settings_default_and_are_limited() {
    Jail::expect_with(|jail| {
        jail.create_file("komainu.toml", EXAMPLE)?;
        let config = load_validated(jail).expect("valid");
        assert_eq!(config.oauth.pushed_authorization_request_ttl_secs, 60);
        assert!(!config.oauth.require_pushed_authorization_requests);
        let max = with_extra(
            jail,
            "[oauth]",
            "pushed_authorization_request_ttl_secs = 600",
        )
        .expect("600 is the maximum");
        assert_eq!(max.oauth.pushed_authorization_request_ttl_secs, 600);
        for (value, message) in [
            (
                0,
                "oauth.pushed_authorization_request_ttl_secs must be 1 or greater",
            ),
            (
                601,
                "oauth.pushed_authorization_request_ttl_secs must be 600 or less",
            ),
        ] {
            let error = with_extra(
                jail,
                "[oauth]",
                &format!("pushed_authorization_request_ttl_secs = {value}"),
            )
            .expect_err("out of range")
            .to_string();
            assert!(error.contains(message), "{value}: {error}");
        }
        Ok(())
    });
}

#[test]
fn device_authorization_settings_default_and_are_limited() {
    Jail::expect_with(|jail| {
        jail.create_file("komainu.toml", EXAMPLE)?;
        let config = load_validated(jail).expect("valid");
        assert!(!config.device_authorization.enabled);
        assert_eq!(config.device_authorization.ttl_secs, 600);
        assert!(!config.device_authorization.verification_uri_complete);
        for value in [60, 1800] {
            let file = EXAMPLE.replace("ttl_secs = 600 ", &format!("ttl_secs = {value} "));
            jail.create_file("komainu.toml", &file)?;
            let config = load_validated(jail).expect("in range");
            assert_eq!(config.device_authorization.ttl_secs, value);
        }
        // The example has the flow off: the range is checked all the same.
        for value in [59, 1801] {
            let file = EXAMPLE.replace("ttl_secs = 600 ", &format!("ttl_secs = {value} "));
            jail.create_file("komainu.toml", &file)?;
            let error = load_validated(jail).expect_err("out of range").to_string();
            assert!(
                error.contains("device_authorization.ttl_secs must be between 60 and 1800"),
                "{value}: {error}"
            );
        }
        jail.create_file("komainu.toml", EXAMPLE)?;
        jail.set_env("KOMAINU_DEVICE_AUTHORIZATION__ENABLED", "true");
        let config = load_validated(jail).expect("valid");
        assert!(config.device_authorization.enabled);
        Ok(())
    });
}

#[test]
fn disabled_lists_are_validated() {
    Jail::expect_with(|jail| {
        with_extra(
            jail,
            "[oauth]",
            "disabled_grant_types = [\"client_credentials\"]\ndisabled_auth_methods = [\"none\"]",
        )
        .expect("valid");
        with_extra(
            jail,
            "[oauth]",
            "disabled_grant_types = [\"urn:ietf:params:oauth:grant-type:device_code\"]",
        )
        .expect("valid");
        for line in [
            "disabled_grant_types = [\"authorization_code\"]",
            "disabled_grant_types = [\"bogus\"]",
            "disabled_auth_methods = [\"bogus\"]",
        ] {
            with_extra(jail, "[oauth]", line).expect_err(line);
        }
        Ok(())
    });
}

#[test]
fn max_duration_matches_the_application_limit() {
    assert_eq!(
        MAX_DURATION_SECS,
        komainu::application::ApplicationConfig::MAX_DURATION.whole_seconds() as u64
    );
}

fn load_in(jail: &Jail, file: &str) -> Result<Config, ConfigError> {
    jail.create_file("komainu.toml", file).expect("write");
    load_validated(jail)
}

#[test]
fn tls_client_auth_trust_anchors_are_read() {
    Jail::expect_with(|jail| {
        let value = |path: &std::path::Path| {
            EXAMPLE.replace(
                "# tls_client_auth_trust_anchors = \"\"",
                &format!("tls_client_auth_trust_anchors = \"{}\"", path.display()),
            )
        };
        let missing = jail.directory().join("missing.pem");
        let error = load_in(jail, &value(&missing))
            .expect_err("rejected")
            .to_string();
        assert!(
            error.contains("oauth.tls_client_auth_trust_anchors"),
            "{error}"
        );
        let text = jail.directory().join("text.pem");
        std::fs::write(&text, "not pem").expect("write");
        let error = load_in(jail, &value(&text))
            .expect_err("rejected")
            .to_string();
        assert!(
            error.contains("oauth.tls_client_auth_trust_anchors"),
            "{error}"
        );
        let pem = jail.directory().join("ca.pem");
        let ca = komainu::jose::x509::test_util::TestCa::iaca(
            komainu::jose::x509::test_util::TestCurve::P256,
            time::OffsetDateTime::now_utc(),
        );
        std::fs::write(&pem, ca.certificate_pem()).expect("pem");
        let config = load_in(jail, &value(&pem)).expect("valid");
        assert!(
            tls_client_auth_trust_anchors(&config.oauth)
                .expect("read")
                .is_some()
        );
        let none = load_in(jail, EXAMPLE).expect("valid");
        assert!(
            tls_client_auth_trust_anchors(&none.oauth)
                .expect("read")
                .is_none()
        );
        Ok(())
    });
}
