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
use rusqlite::Connection;
use serde_json::{Value, json};
use sha2::Sha256;
use std::{path::Path, sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    process::Command,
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

const SIGNING_ENV: &str = "INBOX_OUTBOX_SECRET_STATUS";

fn sender(dir: &Path, master: &str, args: &[&str], key: Option<&str>, local: bool) -> Command {
    let mut cmd = inbox(dir, master);
    cmd.arg("outbox").args(args).env_remove(SIGNING_ENV);
    if let Some(key) = key {
        cmd.env(SIGNING_ENV, key);
    }
    if local {
        cmd.arg("--allow-loopback");
    }
    cmd
}

async fn attempt(dir: &Path, master: &str, key: &str, local: bool) -> Result<Value> {
    operator(
        &mut sender(dir, master, &["send", "--once"], Some(key), local),
        None,
    )
    .await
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

#[tokio::test]
async fn correcting_the_key_does_not_send_until_targeted_retry_config() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    let master = atomik_core::generate_key()?;
    let key = atomik_core::generate_key()?;
    let db = Registry::open(path.join("inbox.db"), MasterKey::from_hex(&master)?)?;
    let raw = Connection::open(path.join("inbox.db"))?;
    let socket = TcpListener::bind(("127.0.0.1", 0)).await?;
    let mut policy: Value = serde_json::from_slice(include_bytes!(
        "../../../examples/destinations/build-status.json"
    ))?;
    policy["url"] = json!(format!("http://{}/events", socket.local_addr()?));
    let dest = db.install_destination(&serde_json::to_vec(&policy)?)?;
    let producer = db.authorize_worker(&db.add_consumer("app")?)?;
    db.grant_publish("app", &dest)?;
    let mut msg: PublishRequest = serde_json::from_value(json!({
        "destination": dest, "idempotency_key":"original","fields":{"commit":"private-projection","passed":true}
    }))?;
    let id = producer.publish(&msg)?.message_id;
    let saved_bytes = |id: &str| {
        raw.query_row(
            "SELECT CAST(body AS BLOB) FROM outbox_messages WHERE id=?1",
            [id],
            |r| r.get::<_, Vec<u8>>(0),
        )
    };
    let original = saved_bytes(&id)?;
    let retry = |id: &str, key: Option<&str>, local| {
        sender(path, &master, &["retry-config", id], key, local)
    };
    let (posts, mut rx) = mpsc::unbounded_channel();
    let mock = Router::new()
        .route("/events", post(receive))
        .with_state(Mock {
            secret: key.clone(),
            posts,
            first: Arc::new(false.into()),
        });
    let receiver = tokio::spawn(async move { axum::serve(socket, mock).await });
    let scenario = async {
        let failed = operator(
            &mut sender(path, &master, &["send", "--once"], None, true),
            None,
        )
        .await?;
        assert_eq!(failed["message_id"], id);
        assert_eq!(failed["state"], "failed");
        assert_eq!(failed["last_result"], "signing_key_unavailable");
        assert_eq!(failed["attempts"], 1);
        assert!(failed["http_status"].is_null());
        assert_eq!(
            failed["configuration_blocked"],
            json!({"recovery":"retry-config", "signing_key_env":SIGNING_ENV})
        );
        assert!(!failed.to_string().contains("private-projection"));
        let show = operator(inbox(path, &master).args(["outbox", "show", &id]), None).await?;
        assert_eq!(show, failed);
        assert!(!serde_json::to_string(&producer.publish(&msg)?)?.contains(SIGNING_ENV));
        for invalid in [
            None,
            Some("short"),
            Some("not-a-valid-configured-signing-key\n"),
        ] {
            let result = retry(&id, invalid, true).output().await?;
            assert!(!result.status.success());
            assert!(
                String::from_utf8_lossy(&result.stderr).contains("signing key missing or invalid")
            );
            assert_eq!(db.operator_outbox_receipt(&id)?, failed);
        }
        assert_eq!(
            attempt(path, &master, &key, true).await?,
            json!({"idle":true})
        );
        assert!(rx.try_recv().is_err());

        msg.idempotency_key = "unrelated".into();
        let other = producer.publish(&msg)?.message_id;
        // Two corrected senders racing for the same ID cannot both acquire a lease.
        let (mut a, mut b) = (retry(&id, Some(&key), true), retry(&id, Some(&key), true));
        let (a, b) = tokio::try_join!(a.output(), b.output())?;
        assert_ne!(a.status.success(), b.status.success());
        let success = if a.status.success() { a } else { b };
        let delivered: Value = serde_json::from_slice(&success.stdout)?;
        assert_eq!(delivered["state"], "delivered");
        assert_eq!(delivered["http_status"], 204);
        assert_eq!(delivered["attempts"], 2); // Original preflight lease + one signed POST.
        assert_eq!(
            rx.recv().await.context("no signed message")?,
            (id.clone(), Bytes::from(original))
        );
        assert!(
            !retry(&id, Some(&key), true)
                .output()
                .await?
                .status
                .success()
        );
        assert_eq!(producer.publish(&msg)?.attempts, 0);

        // Exact pre-upgrade failure shape. Whitespace detects accidental wire reserialization.
        raw.execute("UPDATE outbox_messages SET state='failed',attempts=1,last_result='signing_key_unavailable',
            body=' ' || body || char(10) WHERE id=?1", [&other])?;
        let legacy_bytes = saved_bytes(&other)?;
        assert_eq!(
            operator(&mut retry(&other, Some(&key), true), None).await?["state"],
            "delivered"
        );
        assert_eq!(
            rx.recv().await.context("no signed legacy message")?,
            (other.clone(), Bytes::from(legacy_bytes))
        );
        let same = producer.publish(&msg)?;
        assert_eq!(same.message_id, other);
        assert_eq!(same.attempts, 2);

        // A denied address or a syntactically valid key rejected by the receiver
        // is not a missing-key receipt. Fixing the flag/key cannot authorize a resend.
        let wrong_key = atomik_core::generate_key()?;
        for (result, code, supplied_key, local) in [
            ("destination_denied", Value::Null, &key, false),
            ("http_response", json!(401), &wrong_key, true),
        ] {
            msg.idempotency_key = result.into();
            let denied = producer.publish(&msg)?.message_id;
            operator(
                &mut sender(path, &master, &["send", "--once"], None, true),
                None,
            )
            .await?;
            let outcome = operator(&mut retry(&denied, Some(supplied_key), local), None).await?;
            assert_eq!(outcome["state"], "failed");
            assert_eq!(outcome["last_result"], result);
            assert_eq!(outcome["http_status"], code);
            assert!(
                !retry(&denied, Some(&key), true)
                    .output()
                    .await?
                    .status
                    .success()
            );
        }
        assert!(rx.try_recv().is_err());
        Ok::<(), anyhow::Error>(())
    };
    let result = timeout(Duration::from_secs(30), scenario).await;
    receiver.abort();
    let _ = receiver.await;
    result.context("configuration recovery timed out")?
}
