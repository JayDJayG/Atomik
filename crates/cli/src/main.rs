mod agent;
mod dashboard;
mod gateway;
mod mcp;
mod outbox;
mod worker;

use std::{env, fs::File, io::Read, path::PathBuf};

use anyhow::{Context, Result, bail};
use atomik_core::{MasterKey, Registry};
use clap::{Parser, Subcommand};
use url::Url;

#[derive(Parser)]
#[command(name = "inbox", version, about = "Atomik local event inbox")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the webhook gateway on loopback.
    Start,
    /// Serve listener management tools over MCP stdio.
    Mcp {
        /// Trusted launcher metadata, never set in shared/global MCP configuration.
        #[arg(long)]
        session_id: Option<String>,
    },
    /// Open a private, read-only dashboard for an existing registry.
    Dashboard {
        /// Loopback port (0 selects an available port).
        #[arg(long, default_value_t = 0)]
        port: u16,
    },
    /// Generate a new master key. Save it securely before creating listeners.
    Keygen,
    /// List active listeners (or include inactive listeners).
    Ls {
        #[arg(long)]
        all: bool,
    },
    /// Inspect a listener and its last ten verified, matched events.
    Show { listener_id: String },
    /// Inspect the last 100 audit records for a listener.
    Logs { listener_id: String },
    /// Stop accepting new events for a listener.
    Cancel { listener_id: String },
    /// Operator-only provisioning and local application delivery.
    Worker {
        #[command(subcommand)]
        command: WorkerCommand,
    },
    /// Install or inspect declarative trusted source blueprints.
    Blueprint {
        #[command(subcommand)]
        command: BlueprintCommand,
    },
    /// Manage publish permissions, delivery and receipts for outbound webhooks.
    Outbox {
        #[command(subcommand)]
        command: outbox::Command,
    },
    /// Operator: install, inspect or withdraw a tool-free agent-run policy.
    Wake {
        #[command(subcommand)]
        command: WakeCommand,
    },
    /// Agent host: run or inspect its private journal (no registry master key).
    Agent {
        #[command(subcommand)]
        command: agent::Command,
    },
}

#[derive(Subcommand)]
enum WakeCommand {
    /// Install an immutable profile and issue its host token once.
    Install {
        file: PathBuf,
    },
    Ls,
    /// Permanently stop new bindings, matches and launch permits.
    Disable {
        profile: String,
    },
}

#[derive(Subcommand)]
enum BlueprintCommand {
    /// Install an immutable version from a local JSON file.
    Install { file: PathBuf },
    /// List built-ins and installed versions.
    Ls,
    /// Show the allowed events and output field types (no credentials).
    Show { reference: String },
    /// Withdraw this version: stop new bindings, matches, and leases.
    Disable { reference: String },
}

#[derive(Subcommand)]
enum WorkerCommand {
    /// Register a named consumer and print its credential once.
    Add { name: String },
    /// Replace the bearer for an existing consumer (including wake:<profile@version>).
    Rotate { name: String },
    /// Immediately invalidate this consumer's bearer without removing queued work.
    Revoke { name: String },
    /// Bind a NEW listener; read its source specification as JSON from stdin.
    Listen { name: String },
    /// Serve only the private claim/ack API, on a separate loopback port.
    Serve {
        #[arg(long, default_value_t = 8788)]
        port: u16,
    },
}

fn read_policy(file: PathBuf) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(file)
        .context("opening policy file")?
        .take(atomik_core::MAX_MANIFEST_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn public_origin() -> Result<String> {
    let configured = env::var("PUBLIC_BASE_URL")
        .context("set PUBLIC_BASE_URL for the advertised webhook address")?;
    parse_public_origin(&configured)
}

fn parse_public_origin(configured: &str) -> Result<String> {
    let url = Url::parse(configured)?;
    let local = matches!(url.host(), Some(url::Host::Domain("localhost")))
        || matches!(url.host(), Some(url::Host::Ipv4(ip)) if ip.is_loopback())
        || matches!(url.host(), Some(url::Host::Ipv6(ip)) if ip.is_loopback());
    if !(url.scheme() == "https" || url.scheme() == "http" && local)
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        bail!("PUBLIC_BASE_URL must be an HTTPS origin (HTTP allowed only on loopback)");
    }
    Ok(url.origin().ascii_serialization())
}

#[tokio::main]
async fn main() -> Result<()> {
    let command = Cli::parse().command;
    if let Command::Agent { command } = command {
        return agent::run(command).await;
    }
    if matches!(command, Command::Keygen) {
        println!("{}", atomik_core::generate_key()?);
        return Ok(());
    }
    let key = MasterKey::from_hex(
        &env::var("INBOX_MASTER_KEY")
            .context("set INBOX_MASTER_KEY; use `inbox keygen` for a new registry")?,
    )?;
    let db = env::var_os("INBOX_DB_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("inbox.db"));
    if let Command::Dashboard { port } = command {
        let dashboard = atomik_core::Dashboard::open(&db, key)
            .with_context(|| format!("opening registry {} read-only", db.display()))?;
        return dashboard::serve(dashboard, port).await;
    }
    let registry =
        Registry::open(&db, key).with_context(|| format!("opening registry {}", db.display()))?;
    let result = match command {
        Command::Start => {
            let port = env::var_os("PORT")
                .map(|p| p.to_string_lossy().parse::<u16>())
                .transpose()
                .context("PORT must be a TCP port number")?
                .unwrap_or(8787);
            return gateway::serve(registry, port).await;
        }
        Command::Mcp { session_id } => {
            return mcp::serve(registry, public_origin()?, session_id).await;
        }
        Command::Ls { all } => registry.list(all)?,
        Command::Show { listener_id } => registry.get(&listener_id)?,
        Command::Logs { listener_id } => registry.logs(&listener_id)?,
        Command::Cancel { listener_id } => registry.cancel(&listener_id)?,
        Command::Outbox { command } => outbox::run(registry, command).await?,
        Command::Wake { command } => match command {
            WakeCommand::Install { file } => registry.install_wake_profile(&read_policy(file)?)?,
            WakeCommand::Ls => registry.list_wake_profiles()?,
            WakeCommand::Disable { profile } => {
                registry.disable_wake_profile(&profile)?;
                serde_json::json!({"disabled":profile})
            }
        },
        Command::Blueprint { command } => match command {
            BlueprintCommand::Install { file } => {
                let bytes = read_policy(file)?;
                serde_json::json!({"installed":registry.install_blueprint(&bytes)?})
            }
            BlueprintCommand::Ls => registry.list_blueprints()?,
            BlueprintCommand::Show { reference } => registry.describe_blueprint(reference)?,
            BlueprintCommand::Disable { reference } => {
                registry.disable_blueprint(&reference)?;
                serde_json::json!({"disabled":reference})
            }
        },
        Command::Worker { command } => match command {
            WorkerCommand::Add { name } => {
                serde_json::json!({"consumer":name, "token":registry.add_consumer(&name)?})
            }
            WorkerCommand::Rotate { name } => {
                serde_json::json!({"consumer":name,"token":registry.rotate_consumer(&name)?})
            }
            WorkerCommand::Revoke { name } => {
                registry.revoke_consumer(&name)?;
                serde_json::json!({"revoked":name})
            }
            WorkerCommand::Listen { name } => {
                let spec = serde_json::from_reader(std::io::stdin().lock())
                    .context("reading worker subscription JSON")?;
                serde_json::to_value(registry.listen_for(&name, spec, &public_origin()?)?)?
            }
            WorkerCommand::Serve { port } => return worker::serve(registry, port).await,
        },
        Command::Keygen | Command::Agent { .. } | Command::Dashboard { .. } => unreachable!(),
    };
    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advertised_urls_use_a_canonical_https_or_loopback_origin() {
        for (configured, expected) in [
            ("https://EXAMPLE.org:443/", "https://example.org"),
            ("http://localhost:8787/", "http://localhost:8787"),
            ("http://127.0.0.2/", "http://127.0.0.2"),
            ("http://[::1]:8787", "http://[::1]:8787"),
        ] {
            assert_eq!(parse_public_origin(configured).unwrap(), expected);
        }
        for invalid in [
            "http://example.org",
            "http://localhost.example.org",
            "file:///tmp",
            "https://user@example.org",
            "https://example.org/events",
            "https://example.org/?mode=test",
            "https://example.org/#part",
        ] {
            assert!(parse_public_origin(invalid).is_err(), "{invalid}");
        }
    }
}
