use std::{net::IpAddr, path::PathBuf, time::Duration};

use anyhow::Result;
use atomik_core::{AttemptResult, Registry, SendAttempt};
use clap::Subcommand;
use reqwest::{Client, redirect::Policy};
use serde_json::{Value, json};
use tokio::time::{sleep, timeout};
use url::Host;

#[derive(Subcommand)]
pub enum Command {
    /// Install an immutable destination policy from a local JSON file.
    Install { file: PathBuf },
    /// Permit one named worker to publish to one destination version.
    Grant { worker: String, destination: String },
    /// Withdraw this grant, also cancelling its unsent messages.
    Revoke { worker: String, destination: String },
    /// Permanently disable all sends to this destination version.
    Disable { destination: String },
    /// Inspect a receipt and any signing-key recovery action, without payload or credentials.
    Show { message_id: String },
    /// Attempt one message stopped before its first POST by a missing or invalid signing key.
    ///
    /// Use `inbox outbox show <MESSAGE_ID>` to identify the variable to fix. Correcting it does
    /// not requeue anything. This command signs and sends the original message now;
    /// it is not a way to repeat a delivery or change the publication.
    RetryConfig {
        message_id: String,
        /// Also allow operator-configured literal loopback endpoints for local development.
        #[arg(long)]
        allow_loopback: bool,
    },
    /// Dispatch committed messages using signing keys from this sender's environment.
    Send {
        /// Attempt at most one due message, then exit (e.g. for a scheduler).
        #[arg(long)]
        once: bool,
        /// Also allow operator-configured literal loopback endpoints for local development.
        #[arg(long)]
        allow_loopback: bool,
    },
}

pub async fn run(db: Registry, cmd: Command) -> Result<Value> {
    match cmd {
        Command::Install { file } => {
            Ok(json!({"installed":db.install_destination(&super::read_policy(file)?)?}))
        }
        Command::Grant {
            worker,
            destination,
        } => {
            db.grant_publish(&worker, &destination)?;
            Ok(json!({"granted":destination,"worker":worker}))
        }
        Command::Revoke {
            worker,
            destination,
        } => {
            db.revoke_publish(&worker, &destination)?;
            Ok(json!({"revoked":destination,"worker":worker}))
        }
        Command::Disable { destination } => {
            db.disable_destination(&destination)?;
            Ok(json!({"disabled":destination}))
        }
        Command::Show { message_id } => Ok(db.operator_outbox_receipt(&message_id)?),
        Command::RetryConfig {
            message_id,
            allow_loopback,
        } => {
            let registry = db.clone();
            let (attempt, signature) =
                tokio::task::spawn_blocking(move || registry.retry_config(&message_id)).await??;
            let id = dispatch(&db, attempt, Some(signature), allow_loopback).await?;
            Ok(db.operator_outbox_receipt(&id)?)
        }
        Command::Send {
            once,
            allow_loopback,
        } => loop {
            let registry = db.clone();
            let next = tokio::task::spawn_blocking(move || registry.next_send()).await??;
            if let Some(attempt) = next {
                let signature = attempt.signature();
                let id = dispatch(&db, attempt, signature, allow_loopback).await?;
                if once {
                    return Ok(db.operator_outbox_receipt(&id)?);
                }
            } else if once {
                return Ok(json!({"idle":true}));
            } else {
                sleep(Duration::from_millis(250)).await;
            }
        },
    }
}

async fn dispatch(
    db: &Registry,
    attempt: SendAttempt,
    signature: Option<String>,
    allow_loopback: bool,
) -> Result<String> {
    let result = match signature {
        Some(signature) => timeout(
            Duration::from_secs(8),
            deliver(&attempt, signature, allow_loopback),
        )
        .await
        .unwrap_or(AttemptResult::Transport),
        None => AttemptResult::NotConfigured,
    };
    let registry = db.clone();
    let (id, current) = tokio::task::spawn_blocking(move || -> atomik_core::Result<_> {
        let current = registry.finish_send(&attempt, result)?;
        Ok((attempt.message_id, current))
    })
    .await??;
    if !current {
        eprintln!("Outbox attempt {id} no longer owns its lease");
    } else if matches!(result, AttemptResult::NotConfigured) {
        eprintln!("Outbox signing key unavailable; inspect `inbox outbox show {id}`");
    }
    Ok(id)
}

// Only globally routable unicast destinations. DNS answers are checked and
// pinned to the connection; the URL hostname is retained for TLS verification.
fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            !(a == 0
                || a == 10
                || a == 127
                || a >= 224
                || a == 100 && (64..128).contains(&b)
                || a == 169 && b == 254
                || a == 172 && (16..32).contains(&b)
                || a == 192 && (b == 168 || b == 0 && matches!(c, 0 | 2) || b == 88 && c == 99)
                || a == 198 && (matches!(b, 18 | 19) || b == 51 && c == 100)
                || a == 203 && b == 0 && c == 113)
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            s[0] & 0xe000 == 0x2000
                && !(s[0] == 0x2001 && (s[1] < 0x200 || s[1] == 0xdb8)
                    || s[0] == 0x2002
                    || s[0] == 0x3fff && s[1] < 0x1000)
        }
    }
}

async fn client(
    a: &SendAttempt,
    allow_loopback: bool,
) -> std::result::Result<Client, AttemptResult> {
    let mut builder = Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(6));
    let port = a
        .url
        .port_or_known_default()
        .ok_or(AttemptResult::AddressDenied)?;
    let literal = match a.url.host().ok_or(AttemptResult::AddressDenied)? {
        Host::Ipv4(v) => Some(IpAddr::V4(v)),
        Host::Ipv6(v) => Some(IpAddr::V6(v)),
        Host::Domain(host) => {
            if a.url.scheme() != "https" || !host.contains('.') {
                return Err(AttemptResult::AddressDenied);
            }
            let addrs: Vec<_> = tokio::net::lookup_host((host, port))
                .await
                .map_err(|_| AttemptResult::Transport)?
                .collect();
            if addrs.is_empty() || addrs.iter().any(|a| !public_ip(a.ip())) {
                return Err(AttemptResult::AddressDenied);
            }
            builder = builder.resolve_to_addrs(host, &addrs);
            None
        }
    };
    if let Some(ip) = literal
        && !(allow_loopback && ip.is_loopback() || public_ip(ip) && a.url.scheme() == "https")
    {
        return Err(AttemptResult::AddressDenied);
    }
    builder.build().map_err(|_| AttemptResult::Transport)
}

async fn deliver(a: &SendAttempt, signature: String, allow_loopback: bool) -> AttemptResult {
    let client = match client(a, allow_loopback).await {
        Ok(c) => c,
        Err(result) => return result,
    };
    match client
        .post(a.url.clone())
        .header("Content-Type", "application/json")
        .header("Idempotency-Key", &a.message_id)
        .header("X-Atomik-Signature-256", signature)
        .body(a.body.clone())
        .send()
        .await
    {
        Ok(response) => AttemptResult::Http(response.status().as_u16()),
        Err(_) => AttemptResult::Transport, // Never log a destination, response body or signature.
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_targets_must_be_public_unicast() {
        for s in [
            "127.0.0.1",
            "169.254.169.254",
            "10.0.0.1",
            "100.64.0.1",
            "192.168.1.1",
            "198.18.0.1",
            "::",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "64:ff9b::1",
            "2002::1",
            "ff02::1",
        ] {
            assert!(!public_ip(s.parse().unwrap()), "{s}");
        }
        for s in ["8.8.8.8", "2606:4700:4700::1111"] {
            assert!(public_ip(s.parse().unwrap()));
        }
    }
}
