#[allow(dead_code)] // Broker tests don't start an MCP peer.
mod common;

use anyhow::{Context, Result};
use atomik_core::{DeliveryHeaders, MasterKey, Registry};
use atomik_worker::{ClientError, OutboxState, PublishRequest, WorkerClient};
use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Redirect,
    routing::post,
};
use common::{inbox, operator, start_local};
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::Sha256;
use std::{path::Path, sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    sync::mpsc,
    time::{sleep, timeout},
};

type Capture = (String, Bytes);
#[derive(Clone)]
struct Mock {
    secret: String,
    posts: mpsc::UnboundedSender<Capture>,
    first: Arc<std::sync::atomic::AtomicBool>,
}

async fn receive(State(s): State<Mock>, h: HeaderMap, b: Bytes) -> StatusCode {
    let Some(sig) = h
        .get("X-Atomik-Signature-256")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("sha256="))
        .and_then(|v| hex::decode(v).ok())
    else {
        return StatusCode::UNAUTHORIZED;
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(s.secret.as_bytes()).unwrap();
    mac.update(&b);
    if mac.verify_slice(&sig).is_err() {
        return StatusCode::UNAUTHORIZED;
    }
    let id = h["Idempotency-Key"].to_str().unwrap().to_owned();
    s.posts.send((id, b)).unwrap();
    if s.first.swap(false, std::sync::atomic::Ordering::SeqCst) {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::NO_CONTENT
    }
}

async fn attempt(dir: &Path, master: &str, key: &str, local: bool) -> Result<Value> {
    let mut cmd = inbox(dir, master);
    cmd.args(["outbox", "send", "--once"])
        .env("INBOX_OUTBOX_SECRET_STATUS", key);
    if local {
        cmd.arg("--allow-loopback");
    }
    operator(&mut cmd, None).await
}

#[tokio::test]
async fn dispatch_signed_replies_and_do_not_follow_redirects() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    let master = atomik_core::generate_key()?;
    let secret = atomik_core::generate_key()?;
    let cmd = || inbox(path, &master);
    let db = Registry::open(path.join("inbox.db"), MasterKey::from_hex(&master)?)?;
    let (posts, mut rx) = mpsc::unbounded_channel();
    let socket = TcpListener::bind(("127.0.0.1", 0)).await?;
    let addr = socket.local_addr()?;
    let mock = Router::new()
        .route("/events", post(receive))
        .route(
            "/redirect",
            post(|| async { Redirect::temporary("/events") }),
        )
        .with_state(Mock {
            secret: secret.clone(),
            posts,
            first: Arc::new(true.into()),
        });
    let receiver = tokio::spawn(async move { axum::serve(socket, mock).await });
    let (mut broker, private) = start_local(
        cmd().args(["worker", "serve", "--port", "0"]),
        "Atomik worker service listening on http://",
    )
    .await?;
    let scenario = async {
        let worker = operator(cmd().args(["worker", "add", "app"]), None).await?;
        let client = WorkerClient::new(
            private.into(),
            worker["token"].as_str().context("missing worker token")?,
        )?;
        let mut policy: Value = serde_json::from_slice(include_bytes!(
            "../../../examples/destinations/build-status.json"
        ))?;
        let mut msg: PublishRequest = serde_json::from_value(json!({
            "destination":"build-status@1","idempotency_key":"local-1","fields":{"commit":"abc123","passed":true}
        }))?;
        for (version, route) in [(1, "events"), (2, "redirect")] {
            msg.destination = format!("build-status@{version}");
            policy["version"] = json!(version);
            policy["url"] = json!(format!("http://{addr}/{route}"));
            std::fs::write(path.join("destination.json"), serde_json::to_vec(&policy)?)?;
            operator(cmd().args(["outbox", "install", "destination.json"]), None).await?;
            assert!(matches!(
                client.publish(&msg).await,
                Err(ClientError::PublishForbidden)
            ));
            operator(
                cmd().args(["outbox", "grant", "app", &format!("build-status@{version}")]),
                None,
            )
            .await?;
        }
        msg.destination = "build-status@1".into();
        let l = db.listen_for(
            "app",
            serde_json::from_value(json!({"blueprint":"webhook"}))?,
            "http://localhost",
        )?;
        let mut mac = Hmac::<Sha256>::new_from_slice(l.secret.as_deref().unwrap().as_bytes())?;
        mac.update(b"{}");
        let signature = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
        db.deliver(
            &l.listener_id,
            DeliveryHeaders {
                signature: Some(&signature),
                ..Default::default()
            },
            b"{}",
        )?;
        let claim = client
            .wait_and_claim(60, 0)
            .await?
            .context("no incoming event")?;
        let r = client.acknowledge_and_publish(&claim, &msg).await?;
        assert_eq!(
            client
                .acknowledge_and_publish(&claim, &msg)
                .await?
                .message_id,
            r.message_id
        );
        assert_eq!(r.state, OutboxState::Queued);
        assert!(client.wait_and_claim(5, 0).await?.is_none());
        assert_eq!(
            attempt(path, &master, &secret, true).await?["http_status"],
            503
        );
        let (id, original) = rx.recv().await.context("no message")?;
        assert_eq!(id, r.message_id);
        let wire: Value = serde_json::from_slice(&original)?;
        assert_eq!(wire["message_id"], id);
        assert_eq!(wire["event"], "build.summary");
        assert_eq!(wire["fields"], json!({"commit":"abc123","passed":true}));
        sleep(Duration::from_secs(1)).await;
        assert_eq!(
            attempt(path, &master, &secret, true).await?["state"],
            "delivered"
        );
        assert_eq!(rx.recv().await.context("no retry")?, (id, original));
        let delivered = client.outbox_receipt(&r.message_id).await?;
        assert_eq!(delivered.attempts, 2);
        assert_eq!(delivered.http_status, Some(204));
        msg.destination = "build-status@2".into();
        client.publish(&msg).await?;
        assert_eq!(
            attempt(path, &master, &secret, true).await?["http_status"],
            307
        );
        msg.idempotency_key = "local-2".into();
        client.publish(&msg).await?;
        assert_eq!(
            attempt(path, &master, &secret, false).await?["last_result"],
            "destination_denied"
        );
        assert!(rx.try_recv().is_err());
        Ok::<(), anyhow::Error>(())
    };
    let result = timeout(Duration::from_secs(30), scenario).await;
    broker.kill().await?;
    receiver.abort();
    let _ = receiver.await;
    result.context("outbox loopback timed out")?
}
