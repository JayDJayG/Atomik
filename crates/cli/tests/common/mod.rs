use std::{net::SocketAddrV4, path::Path, process::Stdio, time::Duration};

use anyhow::{Context, Result, ensure};
use rmcp::{
    Peer, RoleClient,
    model::{CallToolRequestParams, JsonObject},
};
use serde_json::Value;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::{Child, Command},
    time::timeout,
};

pub fn inbox(dir: &Path, key: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_inbox"));
    cmd.current_dir(dir)
        .env("INBOX_DB_PATH", dir.join("inbox.db"))
        .env("INBOX_MASTER_KEY", key)
        .kill_on_drop(true);
    cmd
}

pub async fn start_local(cmd: &mut Command, ready_prefix: &str) -> Result<(Child, SocketAddrV4)> {
    let mut child = cmd.stdin(Stdio::null()).stderr(Stdio::piped()).spawn()?;
    let mut lines = BufReader::new(child.stderr.take().context("missing service stderr")?).lines();
    let line = timeout(Duration::from_secs(10), lines.next_line())
        .await??
        .context("service exited before binding")?;
    let addr: SocketAddrV4 = line
        .strip_prefix(ready_prefix)
        .with_context(|| format!("service did not start: {line}"))?
        .parse()?;
    ensure!(addr.ip().is_loopback(), "service must be local");
    Ok((child, addr))
}

pub async fn start_broker(dir: &Path, key: &str) -> Result<(Child, SocketAddrV4)> {
    let identity = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()])?;
    let cert = dir.join("broker.pem");
    let private = dir.join("broker-key.pem");
    std::fs::write(&cert, identity.cert.pem())?;
    std::fs::write(&private, identity.signing_key.serialize_pem())?;
    start_local(
        inbox(dir, key)
            .args(["worker", "serve", "--port", "0"])
            .env("ATOMIK_BROKER_CERT", cert)
            .env("ATOMIK_BROKER_KEY", private),
        "Atomik worker service listening on https://",
    )
    .await
}

pub fn worker_client(
    dir: &Path,
    addr: SocketAddrV4,
    token: &str,
) -> Result<atomik_worker::WorkerClient> {
    Ok(atomik_worker::WorkerClient::new(
        addr.into(),
        token,
        &std::fs::read(dir.join("broker.pem"))?,
    )?)
}

pub async fn tool(peer: &Peer<RoleClient>, name: &'static str, args: JsonObject) -> Result<Value> {
    let reply = peer
        .call_tool(CallToolRequestParams::new(name).with_arguments(args))
        .await?;
    ensure!(reply.is_error != Some(true), "{name} returned a tool error");
    let text = reply
        .content
        .first()
        .and_then(|c| c.as_text())
        .context("missing MCP text result")?;
    Ok(serde_json::from_str(&text.text)?)
}

pub async fn operator(cmd: &mut Command, input: Option<Value>) -> Result<Value> {
    let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
    let mut stdin = child.stdin.take().context("missing stdin")?;
    if let Some(value) = input {
        stdin.write_all(&serde_json::to_vec(&value)?).await?;
    }
    drop(stdin);
    let output = child.wait_with_output().await?;
    ensure!(output.status.success(), "operator command failed");
    Ok(serde_json::from_slice(&output.stdout)?)
}
