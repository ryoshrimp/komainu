//! The komainu authorization server binary: configuration, wiring, listeners, admin CLI and
//! the periodic purge job. `main` only calls [`run`].

pub mod cleanup;
pub mod cli;
pub mod config;
pub(crate) mod credential_issuer;
pub mod ops;
pub mod rotation;
pub mod serve;
pub mod telemetry;
pub mod wiring;

use std::fmt::Display;

use clap::Parser;
use komainu::AesGcmKeySealer;
use komainu::adapter_postgres::{PgUnitOfWorkFactory, connect};
use komainu::adapter_std::OsSecureRandom;

use crate::cli::key::KeyCommand;
use crate::cli::{AdminCommand, Cli, Command};
use crate::wiring::Settings;

/// A failure that ends the process: exit code and a one-line message.
#[derive(Debug)]
pub(crate) struct Exit {
    code: i32,
    message: String,
}

impl Exit {
    pub(crate) fn new(code: i32, message: impl Display) -> Self {
        Self {
            code,
            message: message.to_string(),
        }
    }

    /// Exit code 1: a runtime error.
    pub(crate) fn runtime(message: impl Display) -> Self {
        Self::new(1, message)
    }

    /// Exit code 2: wrong usage, configuration or input.
    pub(crate) fn usage(message: impl Display) -> Self {
        Self::new(2, message)
    }
}

/// Runs the command line and returns the process exit code.
pub fn run() -> i32 {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            let code = if error.use_stderr() { 2 } else { 0 };
            let _ = error.print();
            return code;
        }
    };
    // `from_env` removes the `LISTEN_*` variables, which is only sound while no other thread
    // reads the environment, so it runs before the runtime starts its threads.
    let inherited = match cli.command {
        Command::Serve { .. } => Some(listenfd::ListenFd::from_env()),
        _ => None,
    };
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("error: cannot start the async runtime: {error}");
            return 1;
        }
    };
    match runtime.block_on(execute(cli, inherited)) {
        Ok(()) => 0,
        Err(exit) => {
            eprintln!("error: {}", exit.message);
            exit.code
        }
    }
}

async fn execute(cli: Cli, inherited: Option<listenfd::ListenFd>) -> Result<(), Exit> {
    let Cli { config, command } = cli;
    if matches!(command, Command::Key(KeyCommand::GenerateEncryptionKey)) {
        let key = AesGcmKeySealer::generate_key_base64(&OsSecureRandom);
        println!("{}", key.expose_secret_ref());
        return Ok(());
    }
    let mut config = config::load(config.as_deref()).map_err(Exit::usage)?;
    // `validate` may log a warning, so `serve` sets up logging first. The filter is checked
    // beforehand so that a bad `log.filter` is a configuration error (exit code 2).
    let metrics = match command {
        Command::Serve { .. } => {
            config::validate_log_filter(&config.log).map_err(Exit::usage)?;
            Some(telemetry::init(&config.log).map_err(Exit::runtime)?)
        }
        _ => None,
    };
    config::validate(&mut config).map_err(Exit::usage)?;
    let settings = Settings::from_config(config).map_err(Exit::usage)?;
    match command {
        Command::Serve { migrate } => {
            let metrics = metrics.expect("serve initializes telemetry");
            let inherited = inherited.expect("serve takes the inherited sockets");
            serve::run_serve(settings, migrate, metrics, inherited).await
        }
        Command::Migrate => serve::run_migrate(settings).await,
        Command::Client(command) => admin(settings, AdminCommand::Client(command)).await,
        Command::User(command) => admin(settings, AdminCommand::User(command)).await,
        Command::Issuer(command) => admin(settings, AdminCommand::Issuer(command)).await,
        Command::ResourceServer(command) => {
            admin(settings, AdminCommand::ResourceServer(command)).await
        }
        Command::AccessToken(command) => admin(settings, AdminCommand::AccessToken(command)).await,
        Command::Key(command) => {
            if settings.key_sealer.is_none() {
                return Err(Exit::usage(
                    "signing is disabled: set signing.encryption_key",
                ));
            }
            let services = connect_services(settings, None).await?;
            let service = services
                .komainu
                .signing_keys()
                .expect("signing is enabled when a key sealer is set");
            cli::key::run(service, command).await
        }
        Command::CredentialKey(command) => {
            if settings.key_sealer.is_none() {
                return Err(Exit::usage("credential keys need signing.encryption_key"));
            }
            let config = settings.credential_keys.load().map_err(Exit::usage)?;
            let services = connect_services(settings, Some(config)).await?;
            let service = services
                .komainu
                .credential_keys()
                .expect("credential keys are enabled");
            cli::credential_key::run(service, command).await
        }
        Command::CredentialData(command) => {
            let pool = connect(&settings.pg).await.map_err(Exit::runtime)?;
            let repository = credential_issuer::data::CredentialDataRepository::new(pool.clone());
            let formats = credential_issuer::data::formats(settings.credential_issuer.as_ref());
            let credential_keys = if settings.credential_issuer.is_some() {
                Some(settings.credential_keys.load().map_err(Exit::usage)?)
            } else {
                None
            };
            let services = services_on(settings, pool, credential_keys)?;
            cli::credential_data::run(services.komainu.admin(), &repository, formats, command).await
        }
        Command::CredentialStatus(command) => {
            let Some((issuer, status)) = settings.credential_issuer.as_ref().and_then(|issuer| {
                issuer
                    .status_list
                    .clone()
                    .map(|status| (issuer.issuer.clone(), status))
            }) else {
                return Err(Exit::usage(
                    "credential-status needs [credential_issuer.status_list] in the configuration",
                ));
            };
            let config = settings.credential_keys.load().map_err(Exit::usage)?;
            let pool = connect(&settings.pg).await.map_err(Exit::runtime)?;
            let services = services_on(settings, pool.clone(), Some(config))?;
            let keys = services
                .komainu
                .credential_keys()
                .expect("credential keys are enabled");
            let manager = credential_issuer::status_list_manager(&issuer, &status, &pool, keys)
                .map_err(Exit::runtime)?;
            cli::credential_status::run(services.komainu.admin(), &manager, command).await
        }
        Command::CredentialOffer(command) => {
            let pg = settings.pg;
            cli::credential_offer::run(
                settings.credential_issuer.as_ref(),
                async || connect(&pg).await.map_err(Exit::runtime),
                command,
            )
            .await
        }
    }
}

async fn connect_services(
    settings: Settings,
    credential_keys: Option<komainu::CredentialKeyConfig>,
) -> Result<wiring::Services, Exit> {
    let pool = connect(&settings.pg).await.map_err(Exit::runtime)?;
    services_on(settings, pool, credential_keys)
}

fn services_on(
    settings: Settings,
    pool: sqlx::PgPool,
    credential_keys: Option<komainu::CredentialKeyConfig>,
) -> Result<wiring::Services, Exit> {
    // The CLI knows the `openid_credential` authorization details type like `serve` does.
    let datasets = settings
        .credential_issuer
        .as_ref()
        .map(|issuer| {
            credential_issuer::ServerCredentialDatasets::new(issuer).map(|datasets| {
                std::sync::Arc::new(datasets)
                    as std::sync::Arc<dyn komainu::application::port::CredentialDatasets>
            })
        })
        .transpose()
        .map_err(Exit::runtime)?;
    wiring::services_with_datasets(
        PgUnitOfWorkFactory::new(pool),
        settings.application,
        settings.http,
        settings.key_sealer,
        settings.metadata_document_fetcher,
        settings.metadata,
        credential_keys,
        settings.wallet_attestation,
        datasets,
    )
    .map_err(Exit::runtime)
}

async fn admin(settings: Settings, command: AdminCommand) -> Result<(), Exit> {
    let services = connect_services(settings, None).await?;
    cli::run_admin(services.komainu.admin(), command).await
}
