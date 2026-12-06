mod copilot;
mod journal;

use anyhow::{Context, Result};
use atomik_worker::{ClientError, WakePermit, WorkerClient};
use clap::Subcommand;
use std::{net::SocketAddr, path::PathBuf, time::Duration};

#[derive(Subcommand)]
pub enum Command {
    /// Consume tool-free wakes. Run under a dedicated identity with its own private journal.
    Serve {
        #[arg(long)]
        journal: PathBuf,
        #[arg(long)]
        copilot: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8788")]
        broker: SocketAddr,
        /// Attempt one cycle without long polling, then exit.
        #[arg(long)]
        once: bool,
    },
    /// Read a run receipt from the host journal (no credentials needed).
    Show {
        #[arg(long)]
        journal: PathBuf,
        event_id: String,
    },
}

async fn dispatch(
    db: &journal::Journal,
    client: &WorkerClient,
    adapter: &copilot::Copilot,
) -> Result<bool> {
    let Some((id, data)) = db.next()? else {
        return Ok(false);
    };
    match client.begin_wake(&id).await? {
        WakePermit::AwaitingAck => return Ok(false),
        WakePermit::AlreadyIssued => db.set(
            &id,
            "unknown",
            Some("launch permission already issued; reconcile before retrying"),
        )?,
        WakePermit::Skipped => db.set(&id, "skipped", Some("wake expired or trust withdrawn"))?,
        WakePermit::Fresh { instruction, .. } => {
            db.set(&id, "running", None)?;
            match adapter.run(&instruction, &data).await {
                Ok(summary) => db.set(&id, "succeeded", Some(&summary))?,
                Err(e) => db.set(&id, "failed", Some(&e.to_string()))?,
            }
        }
    }
    Ok(true)
}

async fn cycle(
    db: &journal::Journal,
    client: &WorkerClient,
    adapter: &copilot::Copilot,
    wait: u32,
) -> Result<()> {
    if dispatch(db, client, adapter).await? {
        return Ok(());
    }
    if let Some(claim) = client.claim_wake(30, wait).await? {
        db.record(&claim.record)?;
        client.acknowledge(&claim).await?;
        dispatch(db, client, adapter).await?;
    }
    Ok(())
}

fn transient(e: &anyhow::Error) -> bool {
    match e.downcast_ref::<ClientError>() {
        Some(ClientError::Transport(_) | ClientError::Timeout | ClientError::LeaseLost) => true,
        Some(ClientError::Status(s)) => s.is_server_error(),
        _ => false,
    }
}

async fn stop_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate())?;
        tokio::select! { result=tokio::signal::ctrl_c()=>result, _=term.recv()=>Ok(()) }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await
}

pub async fn run(command: Command) -> Result<()> {
    match command {
        Command::Show { journal, event_id } => println!(
            "{}",
            serde_json::to_string_pretty(&journal::show(&journal, &event_id)?)?
        ),
        Command::Serve {
            journal,
            copilot,
            broker,
            once,
        } => {
            let token = std::env::var("ATOMIK_WAKE_TOKEN")
                .context("set ATOMIK_WAKE_TOKEN to the profile's host credential")?;
            let ca = std::env::var_os("ATOMIK_BROKER_CA")
                .context("set ATOMIK_BROKER_CA to the trusted broker certificate PEM path")?;
            let client = WorkerClient::new(
                broker,
                &token,
                &std::fs::read(ca).context("reading broker trust anchor")?,
            )?;
            let adapter = copilot::Copilot::new(&copilot)?;
            let mut delay = 1;
            let identity = loop {
                match client.wake_identity().await.map_err(anyhow::Error::from) {
                    Ok(id) => break id,
                    Err(e) if !once && transient(&e) => {
                        eprintln!("wake broker unavailable; retrying identity check in {delay}s");
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_secs(delay)) => {},
                            result = stop_signal() => return Ok(result?),
                        }
                        delay = (delay * 2).min(30);
                    }
                    Err(e) => return Err(e),
                }
            };
            let db = journal::Journal::open(&journal, &identity)?;
            let service = async {
                if once {
                    return cycle(&db, &client, &adapter, 0).await;
                }
                let mut delay = 1;
                loop {
                    match cycle(&db, &client, &adapter, 30_000).await {
                        Ok(()) => delay = 1,
                        Err(e) if transient(&e) => {
                            eprintln!(
                                "wake broker unavailable or lease lost; retrying in {delay}s"
                            );
                            tokio::time::sleep(Duration::from_secs(delay)).await;
                            delay = (delay * 2).min(30);
                        }
                        Err(e) => return Err(e),
                    }
                }
            };
            tokio::select! {
                result=service => result?,
                result=stop_signal() => { result?; db.mark_interrupted()?; }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    #[test]
    fn host_retries_broker_interruptions_but_not_credential_or_input_errors() {
        for (error, retry) in [
            (ClientError::LeaseLost, true),
            (ClientError::Timeout, true),
            (ClientError::Status(StatusCode::SERVICE_UNAVAILABLE), true),
            (ClientError::Status(StatusCode::NOT_FOUND), false),
            (ClientError::Unauthorized, false),
            (ClientError::Invalid("invalid fixture"), false),
        ] {
            let error = anyhow::Error::new(error).context("polling broker");
            assert_eq!(transient(&error), retry, "{error:#}");
        }
        assert!(!transient(&anyhow::anyhow!("local journal failure")));
    }
}
