//! `komainu resource-server ...`

use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};
use komainu::application::{AdminService, ListPage, RegisterResourceServer, UpdateResourceServer};
use komainu::domain::{
    ClientKeys, JweAlgorithm, JweEncryption, JweSettings, JwksDocument, JwksUri, ResourceUri,
};

use super::admin_exit;
use super::output::{self, OutputFormat};
use crate::Exit;
use crate::wiring::background_context;

#[derive(Debug, Subcommand)]
pub enum ResourceServerCommand {
    /// Register a resource server and the key its tokens are encrypted to.
    Register(RegisterArgs),
    /// Change the keys or the encryption algorithms of a resource server.
    Update(UpdateArgs),
    /// Remove a resource server.
    Remove { uri: String },
    /// Show a resource server.
    Show {
        uri: String,
        #[arg(long, value_enum, default_value = "text")]
        format: OutputFormat,
    },
    /// List resource servers ordered by URI.
    List {
        #[arg(long, default_value_t = 100)]
        limit: u32,
        #[arg(long, value_name = "URI")]
        after: Option<String>,
        #[arg(long, value_enum, default_value = "text")]
        format: OutputFormat,
    },
}

/// `--alg` choices (the JWE `alg`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Alg {
    #[value(name = "ECDH-ES")]
    EcdhEs,
    #[value(name = "ECDH-ES+A128KW")]
    EcdhEsA128Kw,
    #[value(name = "ECDH-ES+A256KW")]
    EcdhEsA256Kw,
    #[value(name = "RSA-OAEP-256")]
    RsaOaep256,
}

impl From<Alg> for JweAlgorithm {
    fn from(alg: Alg) -> Self {
        match alg {
            Alg::EcdhEs => Self::EcdhEs,
            Alg::EcdhEsA128Kw => Self::EcdhEsA128Kw,
            Alg::EcdhEsA256Kw => Self::EcdhEsA256Kw,
            Alg::RsaOaep256 => Self::RsaOaep256,
        }
    }
}

/// `--enc` choices (the JWE `enc`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Enc {
    #[value(name = "A128GCM")]
    A128Gcm,
    #[value(name = "A256GCM")]
    A256Gcm,
}

impl From<Enc> for JweEncryption {
    fn from(enc: Enc) -> Self {
        match enc {
            Enc::A128Gcm => Self::A128Gcm,
            Enc::A256Gcm => Self::A256Gcm,
        }
    }
}

#[derive(Debug, Args)]
pub struct RegisterArgs {
    /// The resource URI, e.g. https://rs.example (the value of a token's `aud`).
    #[arg(long, value_name = "URI")]
    uri: String,
    #[command(flatten)]
    keys: RegisterKeys,
    #[arg(long, value_enum)]
    alg: Alg,
    #[arg(long, value_enum)]
    enc: Enc,
    #[arg(long, value_enum, default_value = "text")]
    format: OutputFormat,
}

#[derive(Debug, Args)]
#[group(required = true, multiple = false)]
pub struct RegisterKeys {
    /// JWK Set file with the resource server's public keys.
    #[arg(long, value_name = "PATH")]
    jwks_file: Option<PathBuf>,
    /// URL of the resource server's JWK Set (fetched when a token is issued).
    #[arg(long, value_name = "URL")]
    jwks_uri: Option<String>,
}

#[derive(Debug, Args)]
pub struct UpdateArgs {
    uri: String,
    #[command(flatten)]
    keys: UpdateKeys,
    #[arg(long, value_enum, requires = "enc")]
    alg: Option<Alg>,
    #[arg(long, value_enum, requires = "alg")]
    enc: Option<Enc>,
    #[arg(long, value_enum, default_value = "text")]
    format: OutputFormat,
}

#[derive(Debug, Args)]
#[group(multiple = false)]
pub struct UpdateKeys {
    /// JWK Set file with the resource server's public keys.
    #[arg(long, value_name = "PATH")]
    jwks_file: Option<PathBuf>,
    /// URL of the resource server's JWK Set (fetched when a token is issued).
    #[arg(long, value_name = "URL")]
    jwks_uri: Option<String>,
}

fn resource_uri(value: &str) -> Result<ResourceUri, Exit> {
    ResourceUri::try_new(value).map_err(Exit::usage)
}

/// A file is read here; whether it is a usable JWK Set is checked by the use case.
fn keys(file: Option<&PathBuf>, uri: Option<&String>) -> Result<Option<ClientKeys>, Exit> {
    if let Some(path) = file {
        let text = std::fs::read_to_string(path)
            .map_err(|e| Exit::new(2, format!("cannot read {}: {e}", path.display())))?;
        let doc = JwksDocument::try_new(text).map_err(Exit::usage)?;
        return Ok(Some(ClientKeys::Jwks(doc)));
    }
    uri.map(|u| {
        JwksUri::try_new(u.clone())
            .map(ClientKeys::JwksUri)
            .map_err(Exit::usage)
    })
    .transpose()
}

pub async fn run(admin: &AdminService, command: ResourceServerCommand) -> Result<(), Exit> {
    let ctx = background_context();
    match command {
        ResourceServerCommand::Register(args) => {
            let keys = keys(args.keys.jwks_file.as_ref(), args.keys.jwks_uri.as_ref())?
                .ok_or_else(|| Exit::usage("a key source is required"))?;
            let input = RegisterResourceServer {
                uri: resource_uri(&args.uri)?.as_str().to_owned(),
                keys,
                alg: args.alg.into(),
                enc: args.enc.into(),
            };
            let view = admin
                .register_resource_server(&ctx, input)
                .await
                .map_err(admin_exit)?;
            output::print_resource_server(args.format, &view)
        }
        ResourceServerCommand::Update(args) => {
            let keys = keys(args.keys.jwks_file.as_ref(), args.keys.jwks_uri.as_ref())?;
            let encryption = args.alg.zip(args.enc).map(|(alg, enc)| JweSettings {
                alg: alg.into(),
                enc: enc.into(),
            });
            if keys.is_none() && encryption.is_none() {
                return Err(Exit::usage("nothing to update"));
            }
            let view = admin
                .update_resource_server(
                    &ctx,
                    &resource_uri(&args.uri)?,
                    UpdateResourceServer { keys, encryption },
                )
                .await
                .map_err(admin_exit)?;
            output::print_resource_server(args.format, &view)
        }
        ResourceServerCommand::Remove { uri } => {
            let uri = resource_uri(&uri)?;
            admin
                .remove_resource_server(&ctx, &uri)
                .await
                .map_err(admin_exit)?;
            println!("removed {}", uri.as_str());
            Ok(())
        }
        ResourceServerCommand::Show { uri, format } => {
            let view = admin
                .get_resource_server(&ctx, &resource_uri(&uri)?)
                .await
                .map_err(admin_exit)?;
            output::print_resource_server(format, &view)
        }
        ResourceServerCommand::List {
            limit,
            after,
            format,
        } => {
            let after = after.as_deref().map(resource_uri).transpose()?;
            let views = admin
                .list_resource_servers(&ctx, ListPage { after, limit })
                .await
                .map_err(admin_exit)?;
            output::print_resource_server_list(format, &views)
        }
    }
}
