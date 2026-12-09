//! `komainu credential-status ...`

use clap::{Subcommand, ValueEnum};
use komainu::application::AdminService;
use komainu::status_list::{EntryQuery, ListId, Status, StatusListManager};

use super::credential_data::subject;
use super::output::rfc3339;
use crate::Exit;

/// The `--status` of `set`.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum StatusArg {
    Valid,
    Invalid,
    Suspended,
}

impl From<StatusArg> for Status {
    fn from(status: StatusArg) -> Self {
        match status {
            StatusArg::Valid => Status::VALID,
            StatusArg::Invalid => Status::INVALID,
            StatusArg::Suspended => Status::SUSPENDED,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum CredentialStatusCommand {
    /// List the Status List entries of the Credentials issued to a user.
    List {
        #[arg(long, value_name = "USERNAME")]
        user: String,
        /// Only this Credential configuration ID.
        #[arg(long)]
        configuration: Option<String>,
    },
    /// Change the status of an entry. An `invalid` entry cannot change any more.
    Set {
        /// ID of the list.
        // A list ID is base64url, so it can start with `-`.
        #[arg(long, value_name = "LIST_ID", allow_hyphen_values = true)]
        list: String,
        /// Index in the list.
        #[arg(long, value_name = "IDX")]
        index: u32,
        #[arg(long, value_enum)]
        status: StatusArg,
    },
}

fn status_name(status: Status) -> String {
    match status {
        Status::VALID => "valid".to_owned(),
        Status::INVALID => "invalid".to_owned(),
        Status::SUSPENDED => "suspended".to_owned(),
        other => format!("{:#04x}", other.value()),
    }
}

pub(crate) async fn run(
    admin: &AdminService,
    manager: &StatusListManager,
    command: CredentialStatusCommand,
) -> Result<(), Exit> {
    match command {
        CredentialStatusCommand::List {
            user,
            configuration,
        } => {
            let mut query = EntryQuery::new().subject(subject(admin, &user).await?);
            if let Some(configuration) = configuration {
                query = query.credential_configuration_id(configuration);
            }
            let entries = manager
                .find(&query)
                .await
                .map_err(|e| Exit::runtime(format!("cannot read the status lists: {e}")))?;
            for entry in entries {
                println!(
                    "{}  {}  {}  {}  client_id={}  issued_at={}",
                    entry.list_id.as_str(),
                    entry.idx,
                    status_name(entry.status),
                    entry.context.credential_configuration_id,
                    entry.context.client_id,
                    rfc3339(entry.context.issued_at),
                );
            }
            Ok(())
        }
        CredentialStatusCommand::Set {
            list,
            index,
            status,
        } => {
            let id = ListId::parse(&list)
                .ok_or_else(|| Exit::usage(format!("--list {list} is not a list ID")))?;
            manager
                .set_status(&id, index, status.into())
                .await
                .map_err(Exit::runtime)
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::CredentialStatusCommand;
    use crate::cli::{Cli, Command};

    fn set(args: &[&str]) -> (String, u32) {
        let argv = ["komainu", "credential-status", "set"]
            .into_iter()
            .chain(args.iter().copied());
        match Cli::try_parse_from(argv).unwrap().command {
            Command::CredentialStatus(CredentialStatusCommand::Set { list, index, .. }) => {
                (list, index)
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn set_accepts_a_list_id_starting_with_a_hyphen() {
        let id = "-SsWy-Hkoc4TAZjS5EZ47A";
        for args in [
            ["--list", id, "--index", "3", "--status", "invalid"],
            ["--index", "3", "--status", "invalid", "--list", id],
        ] {
            assert_eq!(set(&args), (id.to_owned(), 3));
        }
    }
}
