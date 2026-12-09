//! `komainu credential-key ...`

use clap::{Subcommand, ValueEnum};
use komainu::application::AuditActor;
use komainu::{CredentialKeyError, CredentialKeyService, CredentialKeySummary, CredentialKeyUsage};
use serde_json::json;

use super::output::{OutputFormat, rfc3339, to_json};
use crate::Exit;

/// The `--usage` of `create`.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Usage {
    /// The Document Signer key of an mdoc.
    Mdoc,
    /// The issuer key of an SD-JWT VC.
    #[value(name = "sd-jwt-vc")]
    SdJwtVc,
    /// The key that signs Status List Tokens.
    #[value(name = "status-list")]
    StatusList,
    /// The key that decrypts Credential Requests (no certificate).
    #[value(name = "request-encryption")]
    RequestEncryption,
}

impl From<Usage> for CredentialKeyUsage {
    fn from(usage: Usage) -> Self {
        match usage {
            Usage::Mdoc => Self::Mdoc,
            Usage::SdJwtVc => Self::SdJwtVc,
            Usage::StatusList => Self::StatusList,
            Usage::RequestEncryption => Self::RequestEncryption,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum CredentialKeyCommand {
    /// Make a key. For `mdoc`, `sd-jwt-vc` and `status-list`, print its certificate signing request.
    Create {
        #[arg(long, value_enum)]
        usage: Usage,
        /// Subject of the certificate, an RFC 4514 string (for example `CN=DS,O=Example,C=JP`).
        /// Required for `mdoc`, `sd-jwt-vc` and `status-list`, and not used with `request-encryption`.
        #[arg(long)]
        subject: Option<String>,
        #[arg(long, value_enum, default_value = "text")]
        format: OutputFormat,
    },
    /// Attach the certificate chain issued for a key.
    AttachCert {
        /// ID of the key.
        #[arg(allow_hyphen_values = true)]
        kid: String,
        /// PEM file of the chain, the leaf first (`-` reads standard input).
        #[arg(long, value_name = "FILE")]
        chain: String,
    },
    /// List the keys.
    List {
        #[arg(long, value_enum, default_value = "text")]
        format: OutputFormat,
    },
    /// Delete a key.
    Revoke {
        /// ID of the key.
        #[arg(allow_hyphen_values = true)]
        kid: String,
    },
}

fn exit(error: CredentialKeyError) -> Exit {
    match error {
        CredentialKeyError::TrustAnchorsNotConfigured(_)
        | CredentialKeyError::InvalidSubject(_)
        | CredentialKeyError::CertificateKeyMismatch
        | CredentialKeyError::CertificateRejected(_)
        | CredentialKeyError::UnsupportedUsage(_)
        | CredentialKeyError::CertificateNotUsed => Exit::usage(error),
        CredentialKeyError::NotFound => Exit::new(3, error),
        error => Exit::runtime(error),
    }
}

fn line(key: &CredentialKeySummary) -> String {
    match (key.not_before, key.not_after) {
        (Some(not_before), Some(not_after)) => format!(
            "{}  {}  {}  not_before={}  not_after={}  subject={}",
            key.kid,
            key.usage,
            key.status.as_str(),
            rfc3339(not_before),
            rfc3339(not_after),
            key.subject.as_deref().unwrap_or_default(),
        ),
        _ => format!(
            "{}  {}  {}  created={}",
            key.kid,
            key.usage,
            key.status.as_str(),
            rfc3339(key.created_at),
        ),
    }
}

fn read_chain(chain: &str) -> Result<String, Exit> {
    let read = if chain == "-" {
        std::io::read_to_string(std::io::stdin())
    } else {
        std::fs::read_to_string(chain)
    };
    read.map_err(|e| Exit::usage(format!("--chain {chain}: {e}")))
}

pub(crate) async fn run(
    service: &CredentialKeyService,
    command: CredentialKeyCommand,
) -> Result<(), Exit> {
    match command {
        CredentialKeyCommand::Create {
            usage,
            subject,
            format,
        } => {
            if matches!(usage, Usage::RequestEncryption) {
                if subject.is_some() {
                    return Err(Exit::usage("--subject is not used with request-encryption"));
                }
                let kid = service
                    .create_request_encryption_key(AuditActor::Admin)
                    .await
                    .map_err(exit)?;
                match format {
                    OutputFormat::Text => println!("kid: {kid}"),
                    OutputFormat::Json => println!("{}", to_json(&json!({ "kid": kid }))?),
                }
                return Ok(());
            }
            let Some(subject) = subject else {
                return Err(Exit::usage(format!(
                    "--subject is required for {}",
                    CredentialKeyUsage::from(usage)
                )));
            };
            let created = service
                .create(usage.into(), &subject, AuditActor::Admin)
                .await
                .map_err(exit)?;
            match format {
                OutputFormat::Text => {
                    println!("kid: {}", created.kid);
                    print!("{}", created.csr_pem);
                }
                OutputFormat::Json => {
                    println!(
                        "{}",
                        to_json(&json!({ "kid": created.kid, "csr": created.csr_pem }))?
                    );
                }
            }
        }
        CredentialKeyCommand::AttachCert { kid, chain } => {
            let pem = read_chain(&chain)?;
            let key = service
                .attach_certificate(&kid, &pem, AuditActor::Admin)
                .await
                .map_err(exit)?;
            println!("{}", line(&key));
        }
        CredentialKeyCommand::List { format } => {
            let keys = service.list().await.map_err(exit)?;
            match format {
                OutputFormat::Text => keys.iter().for_each(|k| println!("{}", line(k))),
                OutputFormat::Json => {
                    let value = serde_json::to_value(&keys).map_err(Exit::runtime)?;
                    println!("{}", to_json(&value)?);
                }
            }
        }
        CredentialKeyCommand::Revoke { kid } => {
            service
                .revoke(&kid, AuditActor::Admin)
                .await
                .map_err(exit)?;
            println!("revoked {kid}");
        }
    }
    Ok(())
}
