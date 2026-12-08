//! `komainu credential-offer ...`

use clap::{Subcommand, ValueEnum};
use komainu::vci::{AuthorizationCodeGrant, CredentialOffer, CredentialOfferEndpoint};
use komainu_vc_postgres::PostgresCredentialOfferStore;
use serde_json::json;
use sqlx::PgPool;
use std::sync::Arc;
use time::OffsetDateTime;

use crate::Exit;
use crate::config::CredentialIssuerSettings;
use crate::credential_issuer::build_metadata;
use crate::credential_issuer::issuer_state::IssuerStateKey;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum OfferOutput {
    /// Only the Credential Offer URI.
    Uri,
    /// A JSON object with `uri` and `offer`.
    Json,
}

#[derive(Debug, Subcommand)]
pub enum CredentialOfferCommand {
    /// Make a Credential Offer for the authorization code grant, with an `issuer_state` the
    /// server accepts, and print its URI.
    Create {
        /// Credential configuration ID (repeat for more than one).
        #[arg(long, required = true)]
        configuration: Vec<String>,
        /// Keep the offer in the database and print a `credential_offer_uri`
        /// (`[credential_issuer].offer_ttl_secs`) instead of the offer itself.
        #[arg(long)]
        by_reference: bool,
        #[arg(long, value_enum, default_value = "uri")]
        output: OfferOutput,
    },
}

/// What `run` needs besides the command. The pool is connected only for `--by-reference`.
pub(crate) async fn run(
    settings: Option<&CredentialIssuerSettings>,
    connect: impl AsyncFnOnce() -> Result<PgPool, Exit>,
    command: CredentialOfferCommand,
) -> Result<(), Exit> {
    let CredentialOfferCommand::Create {
        configuration,
        by_reference,
        output,
    } = command;
    let settings = settings.ok_or_else(|| {
        Exit::usage("credential-offer needs [credential_issuer] in the configuration")
    })?;
    let Some(secret) = &settings.issuer_state_key else {
        return Err(Exit::usage(
            "credential-offer needs credential_issuer.issuer_state_secret: without it the server \
             would not accept the issuer_state of this offer",
        ));
    };
    for id in &configuration {
        if !settings.configurations.iter().any(|c| &c.id == id) {
            return Err(Exit::usage(format!(
                "configuration \"{id}\" is not in [credential_issuer].configurations"
            )));
        }
    }
    let key = IssuerStateKey::new(secret.expose_secret_ref().clone()).map_err(Exit::usage)?;
    let now = OffsetDateTime::now_utc();
    let state = key
        .issue(&configuration, now + settings.issuer_state_ttl)
        .map_err(Exit::usage)?;
    let mut builder = CredentialOffer::builder(settings.issuer.clone());
    for id in &configuration {
        builder = builder.credential_configuration_id(id.clone());
    }
    let offer = builder
        .authorization_code(AuthorizationCodeGrant::new().issuer_state(state))
        .build()
        .map_err(Exit::usage)?;

    let uri = if by_reference {
        let metadata = build_metadata(settings).map_err(Exit::usage)?;
        let pool = connect().await?;
        let endpoint = CredentialOfferEndpoint::new(
            &metadata,
            Arc::new(PostgresCredentialOfferStore::new(pool)),
        );
        endpoint
            .publish(&offer, now + settings.offer_ttl)
            .await
            .map_err(|e| Exit::runtime(format!("cannot keep the offer: {e}")))?
    } else {
        offer.by_value_uri()
    };
    match output {
        OfferOutput::Uri => println!("{}", uri.as_str()),
        OfferOutput::Json => {
            let offer: serde_json::Value =
                serde_json::from_str(&offer.to_json()).map_err(Exit::runtime)?;
            println!("{}", json!({ "uri": uri.as_str(), "offer": offer }));
        }
    }
    Ok(())
}
