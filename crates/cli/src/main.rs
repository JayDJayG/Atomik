mod gateway;
mod mcp;
mod worker;

use std::{env, path::PathBuf};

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
    Mcp,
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
}

#[derive(Subcommand)]
enum WorkerCommand {
    /// Register a named consumer and print its credential once.
    Add { name: String },
    /// Bind a NEW listener; read its source specification as JSON from stdin.
    Listen { name: String },
    /// Serve only the private claim/ack API, on a separate loopback port.
    Serve {
        #[arg(long, default_value_t = 8788)]
        port: u16,
    },
}

fn public_origin() -> Result<String> {
    let url = Url::parse(
        &env::var("PUBLIC_BASE_URL")
            .context("set PUBLIC_BASE_URL for the advertised webhook address")?,
    )?;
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
        Command::Mcp => return mcp::serve(registry, public_origin()?).await,
        Command::Ls { all } => registry.list(all)?,
        Command::Show { listener_id } => registry.get(&listener_id)?,
        Command::Logs { listener_id } => registry.logs(&listener_id)?,
        Command::Cancel { listener_id } => registry.cancel(&listener_id)?,
        Command::Worker { command } => match command {
            WorkerCommand::Add { name } => {
                serde_json::json!({"consumer":name, "token":registry.add_consumer(&name)?})
            }
            WorkerCommand::Listen { name } => {
                let spec = serde_json::from_reader(std::io::stdin().lock())
                    .context("reading worker subscription JSON")?;
                serde_json::to_value(registry.listen_for(&name, spec, &public_origin()?)?)?
            }
            WorkerCommand::Serve { port } => return worker::serve(registry, port).await,
        },
        Command::Keygen => unreachable!(),
    };
    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(())
}
