use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde_json::{Value as V, json};
use std::{io, process::ExitCode};
mod config;
mod inject;
mod items;
mod service;
mod vault;
use config::Profile;
use vault::Vault;

#[derive(Parser)]
#[command(
    name = "bw-agent",
    version,
    about = "Use Bitwarden and Vaultwarden accounts with trusted tools"
)]
struct Cli {
    /// Select a vault connection
    #[arg(short = 'p', long, global = true, env = "BW_AGENT_PROFILE")]
    profile: Option<String>,
    #[command(subcommand)]
    command: Action,
}
#[derive(Subcommand)]
enum Action {
    /// Register or update a vault connection
    Init(config::Init),
    /// List configured vault connections
    Profiles,
    /// Store credentials in macOS Keychain
    KeychainSet {
        #[arg(long)]
        tty: bool,
        #[arg(long)]
        password_only: bool,
    },
    /// Manage a macOS LaunchAgent
    Daemon { action: service::Operation },
    /// Run a managed local server in the foreground
    Serve,
    /// Show the selected account and last sync
    Status,
    /// Refresh the local vault
    Sync,
    /// Show organizations
    Orgs,
    /// Show collections, optionally scoped to one organization
    Collections {
        #[arg(long)]
        org: Option<String>,
    },
    /// Find items without printing passwords or field values
    List(items::Filter),
    /// Render stdin placeholders for a trusted command
    #[command(
        after_help = "Placeholders: {{username}}, {{password}}, {{totp}}, {{notes}}, {{item_id}}, {{field:Name}}. Use _json or _jsstr for encoded values."
    )]
    Pipe(inject::Target),
    /// Pass credentials to a trusted command through its environment
    Run(inject::Target),
    /// Create an item from JSON on stdin
    Create,
    /// Apply a JSON patch to one item
    Update {
        #[arg(long)]
        item: String,
    },
    /// Read or edit a structured identity note
    Profile {
        #[command(subcommand)]
        action: items::Identity,
    },
}
fn stdin_json() -> Result<V> {
    let v: V = serde_json::from_reader(io::stdin().lock())
        .map_err(|_| anyhow::anyhow!("Invalid JSON on stdin"))?;
    ensure!(v.is_object(), "Expected a JSON object");
    Ok(v)
}
fn execute(cli: Cli) -> Result<u8> {
    use Action::*;
    let cfg = config::Config::load()?;
    let output = match cli.command {
        Init(opts) => cfg.init(cli.profile, opts)?,
        Profiles => cfg.list()?,
        action => {
            let p = cfg.resolve(cli.profile)?;
            match action {
                KeychainSet { tty, password_only } => service::store(&p, tty, password_only)?,
                Daemon { action } => service::manage(&p, action)?,
                Serve => return service::serve(&p),
                _ => {
                    let vault = Vault::connect(&p)?;
                    match action {
                        Status => vault.status,
                        Sync => {
                            vault.sync()?;
                            json!({"ok":true,"profile":p.name,"synced":true})
                        }
                        Orgs => items::orgs(&vault)?,
                        Collections { org } => items::collections(&vault, org)?,
                        List(filter) => items::list(&vault, filter)?,
                        Create => items::save(&vault, None, stdin_json()?)?,
                        Update { item } => items::save(&vault, Some(item), stdin_json()?)?,
                        Profile { action } => items::identity(&vault, &p, action)?,
                        Run(t) => return inject::run(&vault, t, false),
                        Pipe(t) => return inject::run(&vault, t, true),
                        _ => unreachable!(),
                    }
                }
            }
        }
    };
    println!("{}", serde_json::to_string_pretty(&output)?);
    Ok(0)
}
fn main() -> ExitCode {
    match execute(Cli::parse()) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("bw-agent: {e}");
            ExitCode::FAILURE
        }
    }
}
