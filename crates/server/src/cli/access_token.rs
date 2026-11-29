//! `komainu access-token ...`

use clap::Subcommand;
use komainu::application::{AdminService, IssueInitialAccessToken, ListPage};
use komainu::domain::InitialAccessTokenId;
use time::{Duration, OffsetDateTime};

use super::admin_exit;
use super::output::{self, OutputFormat};
use crate::Exit;
use crate::wiring::background_context;

#[derive(Debug, Subcommand)]
pub enum AccessTokenCommand {
    /// Issue an initial access token. The token is shown once.
    Create {
        /// A name to tell the token apart (1 to 100 characters).
        #[arg(long)]
        label: String,
        /// Seconds until the token expires. Default: never.
        #[arg(long, value_name = "SECONDS", value_parser = clap::value_parser!(u32).range(1..))]
        expires_in_secs: Option<u32>,
        /// How many registrations the token allows. Default: unlimited.
        #[arg(long, value_name = "N")]
        max_uses: Option<u32>,
        #[arg(long, value_enum, default_value = "text")]
        output: OutputFormat,
    },
    /// List initial access tokens ordered by id. The tokens themselves are never shown.
    List {
        #[arg(long, default_value_t = 100)]
        limit: u32,
        #[arg(long, value_name = "ID")]
        after: Option<String>,
        #[arg(long, value_enum, default_value = "text")]
        output: OutputFormat,
    },
    /// Revoke an initial access token.
    Revoke { id: String },
}

fn token_id(value: &str) -> Result<InitialAccessTokenId, Exit> {
    value.parse().map_err(Exit::usage)
}

pub async fn run(admin: &AdminService, command: AccessTokenCommand) -> Result<(), Exit> {
    let ctx = background_context();
    match command {
        AccessTokenCommand::Create {
            label,
            expires_in_secs,
            max_uses,
            output: format,
        } => {
            let input = IssueInitialAccessToken {
                label,
                expires_at: expires_in_secs
                    .map(|secs| OffsetDateTime::now_utc() + Duration::seconds(secs.into())),
                max_uses,
            };
            let issued = admin
                .issue_initial_access_token(&ctx, input)
                .await
                .map_err(admin_exit)?;
            output::print_issued_access_token(format, &issued)
        }
        AccessTokenCommand::List {
            limit,
            after,
            output: format,
        } => {
            let after = after.as_deref().map(token_id).transpose()?;
            let views = admin
                .list_initial_access_tokens(&ctx, ListPage { after, limit })
                .await
                .map_err(admin_exit)?;
            output::print_access_token_list(format, &views)
        }
        AccessTokenCommand::Revoke { id } => admin
            .revoke_initial_access_token(&ctx, token_id(&id)?)
            .await
            .map_err(admin_exit),
    }
}
