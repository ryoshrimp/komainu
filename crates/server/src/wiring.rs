//! Maps the configuration onto the settings of each crate and builds the services.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use komainu::adapter_postgres::{PgStoreConfig, PgUnitOfWorkFactory};
use komainu::adapter_reqwest::{MetadataDocumentFetcherConfig, ReqwestMetadataDocumentFetcher};
use komainu::adapter_std::{OsSecureRandom, SystemClock};
use komainu::application::{
    ApplicationConfig, AuthorizationDetailTypeDefinition, ClientMetadataDocumentPolicy,
    DeviceAuthorizationConfig, MetadataDocumentFetcher, RegistrationPolicy, RequestContext,
    ScopeDefinition, new_uuid_v7,
};
use komainu::domain::{AuthorizationDetailType, GrantType, ScopeToken, TokenEndpointAuthMethod};
use komainu::http::{ContentSecurityPolicy, HttpConfig, MetadataConfig};
use komainu::{
    AesGcmKeySealer, CredentialKeyConfig, KeySealer, Komainu, SigningAlgorithm, SigningConfig,
    SigningPolicy,
};

use crate::config::{
    CleanupConfig, ClientMetadataDocumentConfig, ClientMetadataDocumentParts, Config, LogConfig,
    RegistrationConfig, RegistrationParts, client_metadata_document_parts, metadata_config,
    registration_parts, trusted_proxies,
};

/// Request body limit of the form endpoints (server.md: fixed, not configurable).
const MAX_BODY_BYTES: usize = 16 * 1024;

/// A validated [`Config`] split into the settings each part needs.
pub struct Settings {
    pub pg: PgStoreConfig,
    pub application: ApplicationConfig,
    pub http: HttpConfig,
    pub listen: SocketAddr,
    pub ops_listen: SocketAddr,
    pub shutdown_timeout: Duration,
    pub cleanup: CleanupConfig,
    pub log: LogConfig,
    /// Seals the signing keys; `Some` exactly when `signing.encryption_key` is set.
    pub key_sealer: Option<Arc<dyn KeySealer>>,
    /// How often the signing keys are rotated (`signing.rotation_interval_secs`).
    pub rotation_interval: Duration,
    /// The `[credential_keys]` section; its files are read by `CredentialKeysSection::load` only
    /// by the `credential-key` commands.
    pub credential_keys: crate::config::CredentialKeysSection,
    /// Fetches client ID metadata documents; `Some` exactly when
    /// `client_metadata_document.enabled`. Its body limit is `max_document_bytes`. Replace it
    /// before [`services`] to inject another fetcher (tests do).
    pub metadata_document_fetcher: Option<Arc<dyn MetadataDocumentFetcher>>,
    /// Optional authorization server metadata members (`[metadata]`).
    pub metadata: MetadataConfig,
    /// `Some` when `[wallet_attestation].clients` has entries.
    pub wallet_attestation: Option<komainu::application::WalletAttestationConfig>,
    /// `Some` when `[credential_issuer]` is present.
    pub credential_issuer: Option<crate::config::CredentialIssuerSettings>,
}

/// Maps `[registration]` to the policy. `unused_client_ttl_secs = 0` means no automatic deletion.
fn registration_policy(config: RegistrationConfig) -> anyhow::Result<RegistrationPolicy> {
    let RegistrationParts {
        mode,
        audiences,
        scopes,
        authorization_details_types,
        access_token_format,
        access_token_signing_alg,
    } = registration_parts(&config)?;
    let mut policy = RegistrationPolicy::new(mode)
        .with_access_token_audiences(audiences)
        .with_access_token_format(access_token_format)
        .with_access_token_signing_alg(access_token_signing_alg)
        .with_unused_client_ttl(match config.unused_client_ttl_secs {
            0 => None,
            value => Some(secs(value)),
        })
        .with_require_software_statement(config.require_software_statement);
    if let Some(scopes) = scopes {
        policy = policy.with_allowed_scopes(scopes);
    }
    if let Some(types) = authorization_details_types {
        policy = policy.with_allowed_authorization_details_types(types);
    }
    Ok(policy)
}

/// Maps `[client_metadata_document]` to the policy and, when enabled, the fetcher whose body
/// limit is `max_document_bytes`.
#[allow(clippy::type_complexity)]
fn client_metadata_document_policy(
    config: &ClientMetadataDocumentConfig,
) -> anyhow::Result<(
    ClientMetadataDocumentPolicy,
    Option<Arc<dyn MetadataDocumentFetcher>>,
)> {
    let ClientMetadataDocumentParts {
        hosts,
        audiences,
        scopes,
        authorization_details_types,
        unused_client_ttl_secs,
        access_token_format,
        access_token_signing_alg,
    } = client_metadata_document_parts(config)?;
    let mut policy = ClientMetadataDocumentPolicy::new(config.enabled)
        .with_allowed_hosts(hosts)
        .with_access_token_audiences(audiences)
        .with_access_token_format(access_token_format)
        .with_access_token_signing_alg(access_token_signing_alg)
        .with_unused_client_ttl(unused_client_ttl_secs.map(secs));
    if let Some(scopes) = scopes {
        policy = policy.with_allowed_scopes(scopes);
    }
    if let Some(types) = authorization_details_types {
        policy = policy.with_allowed_authorization_details_types(types);
    }
    let fetcher = if config.enabled {
        let mut fetcher_config = MetadataDocumentFetcherConfig::default();
        fetcher_config.max_body_bytes = config.max_document_bytes;
        let fetcher = ReqwestMetadataDocumentFetcher::new(fetcher_config)?;
        Some(Arc::new(fetcher) as Arc<dyn MetadataDocumentFetcher>)
    } else {
        None
    };
    Ok((policy, fetcher))
}

fn secs(value: u64) -> time::Duration {
    time::Duration::seconds(i64::try_from(value).unwrap_or(i64::MAX))
}

impl Settings {
    /// Takes the configuration by value so that `database.url` is moved, not copied.
    ///
    /// The scope names and descriptions must have passed `config::validate`.
    pub fn from_config(config: Config) -> anyhow::Result<Self> {
        let credential_issuer = crate::config::credential_issuer_settings(&config)?;
        let Config {
            server,
            ops,
            proxy,
            database,
            session,
            oauth,
            device_authorization,
            signing,
            credential_keys,
            dpop,
            wallet_attestation,
            clients,
            registration,
            client_metadata_document,
            metadata,
            scopes,
            authorization_details_types,
            credential_issuer: _,
            cleanup,
            log,
        } = config;
        let scopes = scopes
            .into_iter()
            .map(|scope| {
                Ok(ScopeDefinition {
                    name: ScopeToken::try_new(scope.name)?,
                    description: scope.description,
                })
            })
            .collect::<Result<Vec<_>, komainu::domain::DomainError>>()?;
        let authorization_details_types = authorization_details_types
            .into_iter()
            .map(|definition| {
                Ok(AuthorizationDetailTypeDefinition {
                    detail_type: AuthorizationDetailType::try_new(definition.detail_type)?,
                    description: definition.description,
                })
            })
            .collect::<Result<Vec<_>, komainu::domain::InvalidAuthorizationDetails>>()?;
        let http = if server.allow_insecure_http {
            HttpConfig::new_insecure(&server.public_base_url)
        } else {
            HttpConfig::new(&server.public_base_url)
        }
        .map_err(|e| anyhow::anyhow!("server.public_base_url: {e}"))?
        .with_cookie_secure(session.cookie_secure)
        .with_max_body_bytes(MAX_BODY_BYTES)
        .with_trusted_proxies(trusted_proxies(&proxy)?);
        let http = if proxy.mtls_base_url.is_empty() {
            http
        } else {
            http.with_mtls_base_url(&proxy.mtls_base_url)
                .map_err(|e| anyhow::anyhow!("proxy.{e}"))?
        };
        let http = match &server.content_security_policy {
            Some(policy) => http.with_content_security_policy(
                ContentSecurityPolicy::custom(policy)
                    .map_err(|e| anyhow::anyhow!("server.content_security_policy: {e}"))?,
            ),
            None => http,
        };
        // The issuer is the normalized public base URL.
        let application = ApplicationConfig::new(http.public_base_url())
            .with_authorization_code_ttl(secs(oauth.authorization_code_ttl_secs))
            .with_access_token_ttl(secs(oauth.access_token_ttl_secs))
            .with_refresh_token_ttl(secs(oauth.refresh_token_ttl_secs))
            .with_authorization_request_ttl(secs(oauth.authorization_request_ttl_secs))
            .with_pushed_authorization_request_ttl(secs(
                oauth.pushed_authorization_request_ttl_secs,
            ))
            .with_require_pushed_authorization_requests(oauth.require_pushed_authorization_requests)
            .with_require_signed_request_object(oauth.require_signed_request_object)
            .with_login_session_ttl(secs(session.ttl_secs))
            .with_require_state(oauth.require_state)
            .with_client_certificates(proxy.client_cert)
            .with_mtls_base_url(http.mtls_base_url().map(str::to_owned))
            .with_tls_client_auth_trust_anchors(crate::config::tls_client_auth_trust_anchors(
                &oauth,
            )?)
            .with_allow_public_clients(clients.allow_public)
            .with_allow_private_use_redirect_schemes(clients.allow_private_use_redirect_schemes)
            .with_scopes(scopes)
            .with_authorization_details_types(authorization_details_types)
            .with_purge_grace(secs(cleanup.grace_secs))
            .with_audit_retention(time::Duration::days(
                i64::try_from(cleanup.audit_retention_days).unwrap_or(i64::MAX),
            ));
        let (metadata_document_policy, metadata_document_fetcher) =
            client_metadata_document_policy(&client_metadata_document)?;
        let application = application
            .with_registration(registration_policy(registration)?)
            .with_client_metadata_document(metadata_document_policy)
            .with_dpop(crate::config::dpop_policy(&dpop)?);
        let mut application = match oauth.refresh_token_max_lifetime_secs {
            Some(value) => application.with_refresh_token_max_lifetime(secs(value)),
            None => application,
        }
        .with_disabled_grant_types(parse_set::<GrantType>(
            "oauth.disabled_grant_types",
            &oauth.disabled_grant_types,
        )?)
        .with_disabled_auth_methods(parse_set::<TokenEndpointAuthMethod>(
            "oauth.disabled_auth_methods",
            &oauth.disabled_auth_methods,
        )?);
        if device_authorization.enabled {
            application = application.with_device_authorization(
                DeviceAuthorizationConfig::new()
                    .with_ttl(secs(device_authorization.ttl_secs))
                    .with_verification_uri_complete(device_authorization.verification_uri_complete),
            );
        }
        let mut key_sealer: Option<Arc<dyn KeySealer>> = None;
        if signing.enabled() {
            let days = |value: u64| time::Duration::days(i64::try_from(value).unwrap_or(i64::MAX));
            let policy = SigningPolicy::new(
                days(signing.active_days),
                days(signing.prepublish_days),
                days(signing.retire_overlap_days),
            )
            .map_err(|e| anyhow::anyhow!("signing: {e}"))?;
            let algorithms = signing
                .algorithms
                .iter()
                .map(|a| a.parse::<SigningAlgorithm>())
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| anyhow::anyhow!("signing.algorithms: {e}"))?;
            let signing_config = SigningConfig::new(algorithms, policy)
                .map_err(|e| anyhow::anyhow!("signing.algorithms: {e}"))?;
            application = application.with_signing(signing_config);
            // The error does not carry the key.
            let sealer =
                AesGcmKeySealer::from_base64(&signing.encryption_key, Arc::new(OsSecureRandom))
                    .map_err(|e| anyhow::anyhow!("signing.encryption_key: {e}"))?;
            key_sealer = Some(Arc::new(sealer));
        }
        application
            .validate()
            .map_err(|e| anyhow::anyhow!("invalid configuration: {e}"))?;
        let http = http.with_csrf_cookie_ttl(application.authorization_request_ttl);
        let pg = PgStoreConfig {
            url: database.url,
            max_connections: database.max_connections,
            acquire_timeout: Duration::from_secs(database.acquire_timeout_secs),
        };
        Ok(Self {
            pg,
            application,
            http,
            listen: server.listen,
            ops_listen: ops.listen,
            shutdown_timeout: Duration::from_secs(server.shutdown_timeout_secs),
            cleanup,
            log,
            key_sealer,
            rotation_interval: Duration::from_secs(signing.rotation_interval_secs),
            credential_keys,
            metadata_document_fetcher,
            metadata: metadata_config(&metadata)?,
            wallet_attestation: crate::config::wallet_attestation_config(
                &wallet_attestation,
                &dpop,
            )?,
            credential_issuer,
        })
    }
}

fn parse_set<T: std::str::FromStr + Ord>(
    key: &str,
    values: &[String],
) -> anyhow::Result<BTreeSet<T>> {
    values
        .iter()
        .map(|v| {
            v.parse::<T>()
                .map_err(|_| anyhow::anyhow!("{key}: unknown value: {v}"))
        })
        .collect()
}

/// The authorization server built on one store.
pub struct Services {
    pub komainu: Komainu,
}

/// Wires the production adapters (`SystemClock`, `OsSecureRandom`, Argon2id and the built-in
/// authenticator) around `store`.
#[allow(clippy::too_many_arguments)]
pub fn services(
    store: PgUnitOfWorkFactory,
    application: ApplicationConfig,
    http: HttpConfig,
    key_sealer: Option<Arc<dyn KeySealer>>,
    metadata_document_fetcher: Option<Arc<dyn MetadataDocumentFetcher>>,
    metadata: MetadataConfig,
    credential_keys: Option<CredentialKeyConfig>,
    wallet_attestation: Option<komainu::application::WalletAttestationConfig>,
) -> anyhow::Result<Services> {
    services_with_datasets(
        store,
        application,
        http,
        key_sealer,
        metadata_document_fetcher,
        metadata,
        credential_keys,
        wallet_attestation,
        None,
    )
}

/// [`services`] with the `CredentialDatasets` of the Credential Issuer (`[credential_issuer]`).
#[allow(clippy::too_many_arguments)]
pub fn services_with_datasets(
    store: PgUnitOfWorkFactory,
    application: ApplicationConfig,
    http: HttpConfig,
    key_sealer: Option<Arc<dyn KeySealer>>,
    metadata_document_fetcher: Option<Arc<dyn MetadataDocumentFetcher>>,
    metadata: MetadataConfig,
    credential_keys: Option<CredentialKeyConfig>,
    wallet_attestation: Option<komainu::application::WalletAttestationConfig>,
    credential_datasets: Option<Arc<dyn komainu::application::port::CredentialDatasets>>,
) -> anyhow::Result<Services> {
    let mut builder = Komainu::builder()
        .store(store)
        .application_config(application)
        .http_config(http)
        .with_metadata_config(metadata);
    if let Some(sealer) = key_sealer {
        builder = builder.key_sealer(sealer);
    }
    if let Some(fetcher) = metadata_document_fetcher {
        builder = builder.with_metadata_document_fetcher(fetcher);
    }
    if let Some(config) = credential_keys {
        builder = builder.credential_keys(config);
    }
    if let Some(config) = wallet_attestation {
        builder = builder.wallet_attestation(config);
    }
    if let Some(datasets) = credential_datasets {
        builder = builder.credential_datasets(datasets);
    }
    let komainu = builder.build()?;
    Ok(Services { komainu })
}

/// A context for work that is not an HTTP request (CLI and jobs): fresh UUIDv7 request id,
/// no client address.
pub fn background_context() -> RequestContext {
    RequestContext {
        request_id: new_uuid_v7(&SystemClock, &OsSecureRandom).to_string(),
        client_ip: None,
        client_certificate: None,
    }
}

#[cfg(test)]
#[allow(clippy::result_large_err)]
mod tests {
    use figment::Jail;

    use komainu::application::ApplicationConfigError;
    use komainu::domain::AccessTokenFormat;

    use super::*;
    use crate::config;

    const EXAMPLE: &str = include_str!("../../../config/komainu.example.toml");
    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    fn settings(extra_oauth: &str, extra_signing: &str) -> anyhow::Result<Settings> {
        settings_with(extra_oauth, extra_signing, "")
    }

    /// `settings` with `sections` (whole TOML sections) appended after `[signing]`.
    fn settings_with(
        extra_oauth: &str,
        extra_signing: &str,
        sections: &str,
    ) -> anyhow::Result<Settings> {
        let mut result = None;
        Jail::expect_with(|jail| {
            let mut file = EXAMPLE
                .replace("[signing]\n", "")
                .replace("[oauth]", &format!("[oauth]\n{extra_oauth}"));
            if !extra_signing.is_empty() {
                file.push_str(&format!("\n[signing]\n{extra_signing}\n"));
            }
            file.push_str(&format!("\n{sections}\n"));
            jail.create_file("komainu.toml", &file)?;
            let mut config = config::load(None).expect("load");
            config::validate(&mut config).expect("validate");
            result = Some(Settings::from_config(config));
            Ok(())
        });
        result.expect("ran")
    }

    fn signing(extra: &str) -> String {
        format!("encryption_key = \"{KEY}\"\n{extra}")
    }

    fn rejection(extra_oauth: &str, extra_signing: &str) -> String {
        rejection_with(extra_oauth, extra_signing, "")
    }

    fn rejection_with(extra_oauth: &str, extra_signing: &str, sections: &str) -> String {
        let error = settings_with(extra_oauth, extra_signing, sections)
            .err()
            .expect("rejected");
        let text = format!("{error:#}");
        assert!(!text.contains(KEY), "{text}");
        text
    }

    #[test]
    fn refresh_token_max_lifetime_is_passed_to_the_application() {
        let none = settings("", "").expect("ok");
        assert_eq!(none.application.refresh_token_max_lifetime, None);
        let some = settings("refresh_token_max_lifetime_secs = 3888000", "").expect("ok");
        assert_eq!(
            some.application.refresh_token_max_lifetime,
            Some(time::Duration::seconds(3_888_000))
        );
    }

    #[test]
    fn client_certificate_settings_reach_the_application() {
        Jail::expect_with(|jail| {
            let pem = jail.directory().join("ca.pem");
            let ca = komainu::jose::x509::test_util::TestCa::iaca(
                komainu::jose::x509::test_util::TestCurve::P256,
                time::OffsetDateTime::now_utc(),
            );
            std::fs::write(&pem, ca.certificate_pem()).expect("pem");
            let file = EXAMPLE
                .replace("trusted = []", "trusted = [\"10.0.0.0/8\"]")
                .replace("client_cert = false", "client_cert = true")
                .replace(
                    "# tls_client_auth_trust_anchors = \"\"",
                    &format!("tls_client_auth_trust_anchors = \"{}\"", pem.display()),
                );
            jail.create_file("komainu.toml", &file)?;
            let mut config = config::load(None).expect("load");
            config::validate(&mut config).expect("validate");
            let set = Settings::from_config(config).expect("settings");
            assert!(set.application.client_certificates);
            assert!(set.application.tls_client_auth_trust_anchors.is_some());
            assert!(set.http.trusted_proxies().client_certificates());
            Ok(())
        });
        let default = settings("", "").expect("ok");
        assert!(!default.application.client_certificates);
        assert!(default.application.tls_client_auth_trust_anchors.is_none());
    }

    #[test]
    fn mtls_base_url_reaches_the_application_and_the_http_config() {
        Jail::expect_with(|jail| {
            let file = EXAMPLE
                .replace("trusted = []", "trusted = [\"10.0.0.0/8\"]")
                .replace(
                    "client_cert = false",
                    "client_cert = true\nmtls_base_url = \"https://mtls.auth.example.com/\"",
                );
            jail.create_file("komainu.toml", &file)?;
            let mut config = config::load(None).expect("load");
            config::validate(&mut config).expect("validate");
            let set = Settings::from_config(config).expect("settings");
            let expected = Some("https://mtls.auth.example.com");
            assert_eq!(set.http.mtls_base_url(), expected);
            assert_eq!(set.application.mtls_base_url.as_deref(), expected);
            Ok(())
        });
        let default = settings("", "").expect("ok");
        assert_eq!(default.http.mtls_base_url(), None);
        assert_eq!(default.application.mtls_base_url, None);
    }

    #[test]
    fn pushed_authorization_request_settings_reach_the_application() {
        let default = settings("", "").expect("ok");
        assert_eq!(
            default.application.pushed_authorization_request_ttl,
            time::Duration::seconds(60)
        );
        assert!(!default.application.require_pushed_authorization_requests);
        let set = settings(
            "pushed_authorization_request_ttl_secs = 120\nrequire_pushed_authorization_requests = true",
            "",
        )
        .expect("ok");
        assert_eq!(
            set.application.pushed_authorization_request_ttl,
            time::Duration::seconds(120)
        );
        assert!(set.application.require_pushed_authorization_requests);
    }

    #[test]
    fn device_authorization_settings_reach_the_application() {
        let default = settings("", "").expect("ok");
        assert_eq!(default.application.device_authorization, None);
        Jail::expect_with(|jail| {
            let file = EXAMPLE.replace(
                "enabled = false\nttl_secs = 600",
                "enabled = true\nttl_secs = 120",
            );
            let file = file.replace(
                "verification_uri_complete = false",
                "verification_uri_complete = true",
            );
            jail.create_file("komainu.toml", &file)?;
            let mut config = config::load(None).expect("load");
            config::validate(&mut config).expect("validate");
            let set = Settings::from_config(config).expect("settings");
            let device = set.application.device_authorization.expect("on");
            assert_eq!(device.ttl, time::Duration::seconds(120));
            assert!(device.verification_uri_complete);
            Ok(())
        });
    }

    #[test]
    fn require_signed_request_object_reaches_the_application() {
        let default = settings("", "").expect("ok");
        assert!(!default.application.require_signed_request_object);
        let set = settings("require_signed_request_object = true", "").expect("ok");
        assert!(set.application.require_signed_request_object);
    }

    #[test]
    fn unused_client_ttl_secs_zero_turns_the_automatic_deletion_off() {
        let build = |extra: &str| {
            let mut result = None;
            Jail::expect_with(|jail| {
                let file = format!("{}\n[registration]\n{extra}\n", EXAMPLE);
                jail.create_file("komainu.toml", &file)?;
                let mut config = config::load(None).expect("load");
                config::validate(&mut config).expect("validate");
                result = Some(Settings::from_config(config).expect("settings"));
                Ok(())
            });
            result.expect("ran")
        };
        assert_eq!(
            build("unused_client_ttl_secs = 0")
                .application
                .registration
                .unused_client_ttl,
            None
        );
        assert_eq!(
            build("").application.registration.unused_client_ttl,
            Some(time::Duration::hours(24))
        );
    }

    #[test]
    fn retire_overlap_shorter_than_access_token_ttl_is_rejected() {
        let text = rejection("", &signing("retire_overlap_days = 0"));
        let expected = ApplicationConfigError::RetireOverlapTooShort.to_string();
        assert!(text.contains(&expected), "{text}");
    }

    #[test]
    fn disabling_every_auth_method_is_rejected() {
        let all = "disabled_auth_methods = [\"client_secret_basic\", \"client_secret_post\", \
                   \"private_key_jwt\", \"none\"]";
        let text = rejection(all, "");
        let expected = ApplicationConfigError::NoAuthMethod.to_string();
        assert!(text.contains(&expected), "{text}");
    }

    #[test]
    fn empty_and_duplicate_algorithms_are_rejected() {
        for line in ["algorithms = []", "algorithms = [\"ES256\", \"ES256\"]"] {
            let text = rejection("", &signing(line));
            assert!(text.contains("signing.algorithms"), "{line}: {text}");
        }
    }

    #[test]
    fn signing_builds_a_sealer_only_when_enabled() {
        assert!(settings("", "").expect("ok").key_sealer.is_none());
        let on = settings("", &format!("encryption_key = \"{KEY}\"")).expect("ok");
        assert!(on.key_sealer.is_some());
    }

    fn metadata_document_settings(extra: &str) -> Settings {
        let mut result = None;
        Jail::expect_with(|jail| {
            let file = format!("{EXAMPLE}\n[client_metadata_document]\n{extra}\n");
            jail.create_file("komainu.toml", &file)?;
            let mut config = config::load(None).expect("load");
            config::validate(&mut config).expect("validate");
            result = Some(Settings::from_config(config).expect("settings"));
            Ok(())
        });
        result.expect("ran")
    }

    #[test]
    fn authorization_details_settings_reach_the_application_config() {
        let sections = "[[authorization_details_types]]\ntype = \"payment\"\n\
                        description = \"Pay\"\n\
                        [registration]\nallowed_authorization_details_types = [\"payment\"]\n\
                        [client_metadata_document]\nallowed_authorization_details_types = []";
        let settings = settings_with("", "", sections).expect("ok");
        let application = &settings.application;
        assert_eq!(application.authorization_details_types.len(), 1);
        assert_eq!(
            application.authorization_details_types[0].description,
            "Pay"
        );
        let registration = application
            .registration
            .allowed_authorization_details_types
            .as_ref()
            .expect("registration types");
        assert_eq!(registration[0].as_str(), "payment");
        assert_eq!(
            application
                .client_metadata_document
                .allowed_authorization_details_types,
            Some(Vec::new())
        );
        let defaults = settings_with("", "", "").expect("ok").application;
        assert!(defaults.authorization_details_types.is_empty());
        assert!(
            defaults
                .registration
                .allowed_authorization_details_types
                .is_none()
        );
    }

    #[test]
    fn dpop_settings_reach_the_application_config() {
        let sections = "[dpop]\nnonce_secret = \"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU=\"\n\
                        iat_leeway_secs = 120\nnonce_lifetime_secs = 60";
        let settings = settings_with("", "", sections).expect("ok");
        let dpop = &settings.application.dpop;
        assert_eq!(dpop.iat_leeway(), std::time::Duration::from_secs(120));
        assert_eq!(
            dpop.nonce().expect("nonce").lifetime(),
            std::time::Duration::from_secs(60)
        );
        let defaults = settings_with("", "", "").expect("ok").application;
        assert_eq!(
            defaults.dpop.iat_leeway(),
            std::time::Duration::from_secs(60)
        );
        assert!(defaults.dpop.nonce().is_none());
    }

    #[test]
    fn access_token_format_defaults_to_opaque_es256() {
        let settings = settings("", "").expect("ok");
        let registration = &settings.application.registration;
        assert_eq!(registration.access_token_format, AccessTokenFormat::Opaque);
        assert_eq!(
            registration.access_token_signing_alg,
            SigningAlgorithm::Es256
        );
        let cimd = &settings.application.client_metadata_document;
        assert_eq!(cimd.access_token_format, AccessTokenFormat::Opaque);
        assert_eq!(cimd.access_token_signing_alg, SigningAlgorithm::Es256);
    }

    #[test]
    fn access_token_format_and_alg_are_passed_to_both_policies() {
        let jwt = "access_token_format = \"jwt\"\naccess_token_signing_alg = \"ES256\"\n\
                   access_token_audiences = [\"https://api.example.com/\"]\n";
        let settings = settings_with(
            "",
            &signing(""),
            &format!("[registration]\nmode = \"open\"\n{jwt}"),
        )
        .expect("ok");
        let policy = &settings.application.registration;
        assert_eq!(policy.access_token_format, AccessTokenFormat::Jwt);
        assert_eq!(policy.access_token_signing_alg, SigningAlgorithm::Es256);
        settings.application.validate().expect("valid");

        let settings = settings_with(
            "",
            &signing(""),
            &format!("[client_metadata_document]\nenabled = true\n{jwt}"),
        )
        .expect("ok");
        let policy = &settings.application.client_metadata_document;
        assert_eq!(policy.access_token_format, AccessTokenFormat::Jwt);
        assert_eq!(policy.access_token_signing_alg, SigningAlgorithm::Es256);
        settings.application.validate().expect("valid");
    }

    #[test]
    fn jwt_access_token_misconfiguration_is_rejected_by_the_application_validation() {
        let text = rejection_with(
            "",
            &signing(""),
            "[registration]\nmode = \"open\"\naccess_token_format = \"jwt\"\n",
        );
        assert!(
            text.contains(
                "registration.access_token_format = \"jwt\" requires registration.access_token_audiences"
            ),
            "{text}"
        );
        let text = rejection_with(
            "",
            &signing(""),
            "[client_metadata_document]\nenabled = true\naccess_token_format = \"jwt\"\n\
             access_token_signing_alg = \"RS256\"\naccess_token_audiences = [\"https://api.example.com/\"]\n",
        );
        assert!(
            text.contains(
                "client_metadata_document.access_token_signing_alg RS256 is not in signing.algorithms"
            ),
            "{text}"
        );
    }

    #[test]
    fn client_metadata_document_is_disabled_without_a_fetcher_by_default() {
        let settings = settings("", "").expect("ok");
        let policy = &settings.application.client_metadata_document;
        assert!(!policy.enabled);
        assert!(settings.metadata_document_fetcher.is_none());
        assert_eq!(policy.unused_client_ttl, Some(time::Duration::hours(24)));
    }

    #[test]
    fn client_metadata_document_section_maps_to_the_policy_and_a_fetcher() {
        let settings = metadata_document_settings(
            "enabled = true\nallowed_hosts = [\"*.example.com\"]\nallowed_scopes = [\"read\"]\n\
             access_token_audiences = [\"https://api.example.com/\"]\n\
             max_document_bytes = 1024\nunused_client_ttl_secs = 7200",
        );
        let policy = &settings.application.client_metadata_document;
        assert!(policy.enabled);
        assert!(policy.allowed_hosts[0].matches("app.example.com"));
        assert_eq!(policy.allowed_hosts.len(), 1);
        assert!(!policy.allowed_hosts[0].matches("other.test"));
        let scopes = policy.allowed_scopes.as_ref().expect("scopes");
        assert_eq!(scopes.len(), 1);
        assert_eq!(scopes[0].as_str(), "read");
        assert_eq!(policy.access_token_audiences.len(), 1);
        assert_eq!(
            policy.access_token_audiences[0].as_str(),
            "https://api.example.com/"
        );
        assert_eq!(policy.unused_client_ttl, Some(time::Duration::hours(2)));
        assert!(settings.metadata_document_fetcher.is_some());
        settings.application.validate().expect("valid");
    }

    #[test]
    fn client_metadata_document_ttl_zero_means_never_delete() {
        let settings = metadata_document_settings("unused_client_ttl_secs = 0");
        assert_eq!(
            settings
                .application
                .client_metadata_document
                .unused_client_ttl,
            None
        );
    }
}
