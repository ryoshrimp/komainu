use figment::Jail;

use super::*;

mod clients;
mod credential_issuer;
mod general;
mod metadata;
mod oauth;

const EXAMPLE: &str = include_str!("../../../../../config/komainu.example.toml");

fn load_validated(jail: &Jail) -> Result<Config, ConfigError> {
    let _ = jail;
    let mut config = load(None)?;
    validate(&mut config)?;
    Ok(config)
}

const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

/// The example file with `extra` added to `section`. `[signing]` is added by the test itself.
fn with_section(section: &str, extra: &str) -> String {
    if section == "[signing]" {
        let base = EXAMPLE
            .replace("[signing]\n", "")
            .replace("[credential_keys]\n", "");
        format!("{base}\n[signing]\n{extra}\n")
    } else if section == "[dpop]" || section == "[wallet_attestation]" {
        format!("{EXAMPLE}\n{section}\n{extra}\n")
    } else {
        EXAMPLE.replace(section, &format!("{section}\n{extra}"))
    }
}

fn with_extra(jail: &Jail, section: &str, extra: &str) -> Result<Config, ConfigError> {
    let file = with_section(section, extra);
    jail.create_file("komainu.toml", &file).expect("write");
    load_validated(jail)
}

/// The example file with `line` in a section appended at the end.
fn appended(section: &str, line: &str) -> String {
    format!("{EXAMPLE}\n{section}\n{line}\n")
}

/// The example file with `key` set to `value` (replacing the line the example has, if any).
fn set_value(header: &str, key: &str, value: u64) -> String {
    let line = EXAMPLE
        .lines()
        .find(|line| line.starts_with(&format!("{key} = ")));
    match line {
        Some(line) => EXAMPLE.replace(&format!("\n{line}\n"), &format!("\n{key} = {value}\n")),
        None => with_section(header, &format!("{key} = {value}")),
    }
}

fn load_text(file: &str) -> Result<Config, ConfigError> {
    let mut result = None;
    Jail::expect_with(|jail| {
        jail.create_file("komainu.toml", file)?;
        result = Some(load_validated(jail));
        Ok(())
    });
    result.expect("ran")
}
