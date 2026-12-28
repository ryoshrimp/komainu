//! Command line: argument definitions and the dispatch of the admin commands.

mod access_token;
mod client;
pub(crate) mod credential_data;
pub(crate) mod credential_key;
pub(crate) mod credential_offer;
pub(crate) mod credential_status;
mod issuer;
pub(crate) mod key;
mod output;
mod resource_server;
mod user;
mod user_claims;

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use komainu::application::{AdminError, AdminService};

use crate::Exit;

/// komainu OAuth 2.0 authorization server.
#[derive(Debug, Parser)]
#[command(name = "komainu", version)]
pub struct Cli {
    /// Path of the TOML configuration file (default: ./komainu.toml when present).
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the authorization server.
    Serve {
        /// Apply the database migrations before starting.
        #[arg(long)]
        migrate: bool,
    },
    /// Apply the database migrations.
    Migrate,
    /// Manage clients.
    #[command(subcommand)]
    Client(client::ClientCommand),
    /// Manage users of the built-in user store.
    #[command(subcommand)]
    User(user::UserCommand),
    /// Manage trusted external assertion issuers.
    #[command(subcommand)]
    Issuer(issuer::IssuerCommand),
    /// Manage the resource servers that tokens are encrypted for.
    #[command(subcommand)]
    ResourceServer(resource_server::ResourceServerCommand),
    /// Manage the authorization server's signing keys.
    #[command(subcommand)]
    Key(key::KeyCommand),
    /// Manage the keys and certificates that sign Credentials (mdoc and SD-JWT VC).
    #[command(subcommand)]
    CredentialKey(credential_key::CredentialKeyCommand),
    /// Manage the claims stored for Credentials.
    #[command(subcommand)]
    CredentialData(credential_data::CredentialDataCommand),
    /// Make Credential Offers.
    #[command(subcommand)]
    CredentialOffer(credential_offer::CredentialOfferCommand),
    /// List the Status List entries of a user's Credentials and change their status.
    #[command(subcommand)]
    CredentialStatus(credential_status::CredentialStatusCommand),
    /// Manage initial access tokens for dynamic client registration.
    #[command(subcommand)]
    AccessToken(access_token::AccessTokenCommand),
}

/// An administration command, i.e. everything except `serve` and `migrate`.
#[derive(Debug)]
pub enum AdminCommand {
    Client(client::ClientCommand),
    User(user::UserCommand),
    Issuer(issuer::IssuerCommand),
    ResourceServer(resource_server::ResourceServerCommand),
    AccessToken(access_token::AccessTokenCommand),
}

/// Runs an administration command against `admin`.
pub(crate) async fn run_admin(admin: &AdminService, command: AdminCommand) -> Result<(), Exit> {
    match command {
        AdminCommand::Client(command) => client::run(admin, command).await,
        AdminCommand::User(command) => user::run(admin, command).await,
        AdminCommand::Issuer(command) => issuer::run(admin, command).await,
        AdminCommand::ResourceServer(command) => resource_server::run(admin, command).await,
        AdminCommand::AccessToken(command) => access_token::run(admin, command).await,
    }
}

/// Maps a use-case error onto the exit code table of server.md.
fn admin_exit(error: AdminError) -> Exit {
    match error {
        AdminError::Invalid(error) => Exit::usage(error),
        error @ (AdminError::UnknownScope(_)
        | AdminError::UnsupportedAuthorizationDetailsType(_)
        | AdminError::PublicClientsDisabled
        | AdminError::AuthMethodDisabled(_)
        | AdminError::ClientCertificatesDisabled
        | AdminError::GrantTypeDisabled(_)
        | AdminError::InvalidJwks(_)
        | AdminError::AccessTokenAlgorithmNotEnabled(_)
        | AdminError::IntrospectionAlgorithmNotEnabled(_)
        | AdminError::AuthorizationResponseAlgorithmNotEnabled(_)
        | AdminError::UnknownClient(_)
        | AdminError::InvalidUserClaims(_)) => Exit::usage(error),
        AdminError::NotFound => Exit::new(3, "not found"),
        AdminError::ClientDeleted => Exit::new(4, "client is deleted"),
        AdminError::Conflict => Exit::new(4, "already exists"),
        error @ (AdminError::PasswordHash(_) | AdminError::Store(_)) => Exit::runtime(error),
    }
}
