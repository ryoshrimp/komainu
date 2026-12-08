//! `komainu credential-data ...`

use std::collections::HashMap;
use std::io::Read;

use clap::Subcommand;
use komainu::application::AdminService;
use komainu::domain::{Subject, Username};

use super::admin_exit;
use super::output::rfc3339;
use crate::Exit;
use crate::credential_issuer::data::{
    ConfigurationFormat, CredentialDataRepository, validate_claims_for,
};
use crate::wiring::background_context;

#[derive(Debug, Subcommand)]
pub enum CredentialDataCommand {
    /// Store the claims of a user for a Credential configuration. The claims are a JSON object
    /// on standard input.
    Set {
        #[arg(long, value_name = "USERNAME")]
        user: String,
        /// Credential configuration ID.
        #[arg(long)]
        configuration: String,
        /// Store the claims as not yet ready (the Credential is deferred).
        #[arg(long)]
        pending: bool,
    },
    /// Print the stored claims as JSON.
    Show {
        #[arg(long, value_name = "USERNAME")]
        user: String,
        #[arg(long)]
        configuration: String,
    },
    /// List the rows without their claims.
    List {
        #[arg(long, value_name = "USERNAME")]
        user: Option<String>,
    },
    /// Mark a row ready.
    Ready {
        #[arg(long, value_name = "USERNAME")]
        user: String,
        #[arg(long)]
        configuration: String,
    },
    /// Delete a row.
    Delete {
        #[arg(long, value_name = "USERNAME")]
        user: String,
        #[arg(long)]
        configuration: String,
    },
}

/// The `sub` of the user's tokens: the user ID. Exit code 1 when there is no such user.
pub(crate) async fn subject(admin: &AdminService, user: &str) -> Result<String, Exit> {
    let name = Username::try_new(user.to_owned()).map_err(Exit::usage)?;
    let view = admin
        .get_user(&background_context(), &name)
        .await
        .map_err(|e| match e {
            komainu::application::AdminError::NotFound => {
                Exit::runtime(format!("no such user: {user}"))
            }
            e => admin_exit(e),
        })?;
    Ok(Subject::from(view.id).as_inner().to_string())
}

fn db(error: sqlx::Error) -> Exit {
    Exit::runtime(format!("database error: {error}"))
}

fn no_row() -> Exit {
    Exit::runtime("no credential data for this user and configuration")
}

pub(crate) async fn run(
    admin: &AdminService,
    repository: &CredentialDataRepository,
    formats: Option<HashMap<String, ConfigurationFormat>>,
    command: CredentialDataCommand,
) -> Result<(), Exit> {
    let formats = formats.ok_or_else(|| {
        Exit::usage("credential-data needs [credential_issuer] in the configuration")
    })?;
    let configuration_of = |id: &str| {
        formats.get(id).copied().ok_or_else(|| {
            Exit::usage(format!(
                "configuration \"{id}\" is not in [credential_issuer].configurations"
            ))
        })
    };
    match &command {
        CredentialDataCommand::Set { configuration, .. }
        | CredentialDataCommand::Show { configuration, .. }
        | CredentialDataCommand::Ready { configuration, .. }
        | CredentialDataCommand::Delete { configuration, .. } => {
            configuration_of(configuration)?;
        }
        CredentialDataCommand::List { .. } => {}
    }
    match command {
        CredentialDataCommand::Set {
            user,
            configuration,
            pending,
        } => {
            let mut input = String::new();
            std::io::stdin()
                .read_to_string(&mut input)
                .map_err(|e| Exit::usage(format!("cannot read standard input: {e}")))?;
            let claims = serde_json::from_str(&input)
                .map_err(|e| Exit::usage(format!("standard input is not JSON: {e}")))?;
            validate_claims_for(configuration_of(&configuration)?, &claims).map_err(Exit::usage)?;
            let subject = subject(admin, &user).await?;
            repository
                .upsert(&subject, &configuration, &claims, !pending)
                .await
                .map_err(db)
        }
        CredentialDataCommand::Show {
            user,
            configuration,
        } => {
            let subject = subject(admin, &user).await?;
            let row = repository
                .get(&subject, &configuration)
                .await
                .map_err(db)?
                .ok_or_else(no_row)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&row.claims).map_err(Exit::runtime)?
            );
            Ok(())
        }
        CredentialDataCommand::List { user } => {
            let subject = match &user {
                Some(user) => Some(subject(admin, user).await?),
                None => None,
            };
            for row in repository.list(subject.as_deref()).await.map_err(db)? {
                println!(
                    "{}  {}  ready={}  updated_at={}",
                    row.subject,
                    row.credential_configuration_id,
                    row.ready,
                    rfc3339(row.updated_at),
                );
            }
            Ok(())
        }
        CredentialDataCommand::Ready {
            user,
            configuration,
        } => {
            let subject = subject(admin, &user).await?;
            match repository
                .set_ready(&subject, &configuration)
                .await
                .map_err(db)?
            {
                true => Ok(()),
                false => Err(no_row()),
            }
        }
        CredentialDataCommand::Delete {
            user,
            configuration,
        } => {
            let subject = subject(admin, &user).await?;
            match repository
                .delete(&subject, &configuration)
                .await
                .map_err(db)?
            {
                true => Ok(()),
                false => Err(no_row()),
            }
        }
    }
}
