mod agent;
mod dashboard;
mod demo;
pub mod doctor;
mod gateway;
mod mcp;
mod outbox;
mod worker;

use std::{
    env,
    fs::File,
    io::{IsTerminal, Read},
    path::PathBuf,
};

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
    /// Catch a real signed local fixture in an isolated temporary registry. No credentials needed.
    Demo {
        /// Print the receipt and exit without starting the private inspection dashboard.
        #[arg(long)]
        once: bool,
    },
    /// Run the webhook gateway on loopback.
    Start {
        /// In the gateway service environment, check installed source signing keys and exit.
        #[arg(long)]
        check_sources: bool,
    },
    /// Serve listener management tools over MCP stdio.
    Mcp,
    /// Record matches for later inspection. Read a manual listener's JSON from stdin.
    Listen,
    /// Check the selected registry, local gateway and signed delivery evidence without changing them.
    Doctor { listener_id: Option<String> },
    /// Open a private, read-only dashboard for an existing registry.
    Dashboard {
        /// Loopback port (0 selects an available port).
        #[arg(long, default_value_t = 0)]
        port: u16,
    },
    /// Generate a new master key. Save it securely before creating listeners.
    Keygen,
    /// List recent listeners including successful completions; use --active for open listeners.
    Ls {
        /// Compatibility alias for the default all-status listing.
        #[arg(long)]
        all: bool,
        #[arg(long, conflicts_with = "all")]
        active: bool,
    },
    /// Inspect a listener and its last ten verified, matched events.
    Show { listener_id: String },
    /// Operator only: reveal an active built-in listener's signing key in a private terminal.
    Setup {
        listener_id: String,
        /// Explicitly allow a private local provisioning process to capture the credential.
        #[arg(long)]
        allow_redirect: bool,
    },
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
    /// Operator: install, inspect or withdraw a tool-free fresh-run policy.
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
    /// Replace an application worker's bearer token without changing its queue or grants.
    Rotate { name: String },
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
    if let Command::Demo { once } = command {
        return demo::run(once).await;
    }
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
        .filter(|path| path.is_absolute())
        .context("set INBOX_DB_PATH to the absolute path of your registry; if you used the old ./inbox.db default, point to that existing file")?;
    let gateway_port = || -> Result<u16> {
        Ok(env::var_os("PORT")
            .map(|p| p.to_string_lossy().parse::<u16>())
            .transpose()
            .context("PORT must be a TCP port number")?
            .unwrap_or(8787))
    };
    if let Command::Doctor { listener_id } = command {
        let report = doctor::check(&db, key, gateway_port()?, listener_id.as_deref()).await;
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    if let Command::Dashboard { port } = command {
        let dashboard = atomik_core::Dashboard::open(&db, key)
            .with_context(|| format!("opening registry {} read-only", db.display()))?;
        return dashboard::serve(dashboard, port).await;
    }
    let origin = if matches!(command, Command::Mcp) {
        Some(public_origin()?)
    } else {
        None
    };
    let registry = Registry::open(&db, key.clone())
        .with_context(|| format!("opening registry {}", db.display()))?;
    let result = match command {
        Command::Start { check_sources } => {
            if check_sources {
                let missing = registry.unconfigured_sources()?;
                if !missing.is_empty() {
                    bail!(
                        "missing or invalid signing keys for: {}",
                        missing.join(", ")
                    );
                }
                println!(
                    "All enabled source blueprints have usable signing keys in this gateway environment."
                );
                return Ok(());
            }
            return gateway::serve(registry, gateway_port()?).await;
        }
        Command::Mcp => {
            return mcp::serve(
                registry,
                origin.context("missing listener origin")?,
                db,
                key,
                gateway_port()?,
            )
            .await;
        }
        Command::Listen => {
            let spec = serde_json::from_reader(std::io::stdin().lock())
                .context("reading manual listener JSON from stdin")?;
            serde_json::to_value(registry.listen_manual(spec, &public_origin()?)?)?
        }
        Command::Ls { active, .. } => registry.list(!active)?,
        Command::Show { listener_id } => registry.get(&listener_id)?,
        Command::Setup {
            listener_id,
            allow_redirect,
        } => {
            if !std::io::stdout().is_terminal() && !allow_redirect {
                bail!(
                    "use `inbox setup <listener_id>` in a private operator terminal; refusing redirected credential output"
                );
            }
            serde_json::json!({"listener_id":listener_id,"secret":registry.setup_secret(&listener_id)?})
        }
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
                serde_json::json!({"consumer":name, "token":registry.rotate_consumer(&name)?})
            }
            WorkerCommand::Listen { name } => {
                let spec = serde_json::from_reader(std::io::stdin().lock())
                    .context("reading worker subscription JSON")?;
                serde_json::to_value(registry.listen_for(&name, spec, &public_origin()?)?)?
            }
            WorkerCommand::Serve { port } => return worker::serve(registry, port).await,
        },
        Command::Keygen
        | Command::Demo { .. }
        | Command::Doctor { .. }
        | Command::Agent { .. }
        | Command::Dashboard { .. } => unreachable!(),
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
