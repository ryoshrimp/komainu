//! `komainu user claims ...`

use std::io::Read;

use clap::{Args, Subcommand};
use komainu::application::{AdminService, UserClaimsOwner};
use komainu::domain::{Subject, Username};
use serde_json::{Map, Value};

use super::admin_exit;
use crate::Exit;
use crate::wiring::background_context;

#[derive(Debug, Subcommand)]
pub enum UserClaimsCommand {
    /// Replace the claims as a whole. The claims are a JSON object on standard input.
    Set(Owner),
    /// Print the stored claims as JSON.
    Show(Owner),
    /// Delete the stored claims.
    Delete(Owner),
}

/// Exactly one of `--user` and `--subject`.
#[derive(Debug, Args)]
#[group(required = true, multiple = false)]
pub struct Owner {
    /// A user of the built-in user store.
    #[arg(long, value_name = "USERNAME")]
    user: Option<String>,
    /// A subject that need not belong to a user.
    #[arg(long, value_name = "SUBJECT")]
    subject: Option<String>,
}

impl Owner {
    fn parse(self) -> Result<UserClaimsOwner, Exit> {
        match (self.user, self.subject) {
            (Some(user), None) => Username::try_new(user)
                .map(UserClaimsOwner::User)
                .map_err(Exit::usage),
            (None, Some(subject)) => Subject::try_new(subject)
                .map(UserClaimsOwner::Subject)
                .map_err(Exit::usage),
            // The argument group above rejects these first.
            _ => Err(Exit::usage("give one of --user and --subject")),
        }
    }
}

/// Standard input as a JSON object. The messages never contain the input.
fn read_claims() -> Result<Map<String, Value>, Exit> {
    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .map_err(|e| Exit::usage(format!("cannot read standard input: {e}")))?;
    // Deserializing straight into a map would quote a non-object input in the error.
    let value = serde_json::from_str(&input)
        .map_err(|e| Exit::usage(format!("standard input is not JSON: {e}")))?;
    match value {
        Value::Object(claims) => Ok(claims),
        _ => Err(Exit::usage("standard input is not a JSON object")),
    }
}

pub async fn run(admin: &AdminService, command: UserClaimsCommand) -> Result<(), Exit> {
    let ctx = background_context();
    match command {
        UserClaimsCommand::Set(owner) => {
            let owner = owner.parse()?;
            let claims = read_claims()?;
            admin
                .set_user_claims(&ctx, &owner, claims)
                .await
                .map_err(admin_exit)
        }
        UserClaimsCommand::Show(owner) => {
            let claims = admin
                .get_user_claims(&ctx, &owner.parse()?)
                .await
                .map_err(admin_exit)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&claims).map_err(Exit::runtime)?
            );
            Ok(())
        }
        UserClaimsCommand::Delete(owner) => admin
            .delete_user_claims(&ctx, &owner.parse()?)
            .await
            .map_err(admin_exit),
    }
}
