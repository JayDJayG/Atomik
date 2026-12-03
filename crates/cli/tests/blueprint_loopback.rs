mod common;

use anyhow::{Context, Result};
use atomik_worker::WorkerClient;
use axum::{
    body::{Body, to_bytes},
    http::Request,
};
use common::{inbox, operator, start_local, tool};
use hmac::{Hmac, Mac};
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use rmcp::{ServiceExt, object, transport::TokioChildProcess};
use serde_json::{Value, json};
use sha2::Sha256;
use std::{
    net::SocketAddrV4,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::timeout;

const EXAMPLE: &[u8] = include_bytes!("../../../examples/blueprints/build.json");
const WAKE_PROFILE: &[u8] = include_bytes!("../../../examples/wakes/build-summary.json");

async fn post(url: &str, body: &[u8], key: &str, duplicate_header: bool) -> Result<(u16, Value)> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes())?;
    mac.update(body);
    let signature = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
    let mut req = Request::post(url).header("x-build-signature", &signature);
    if duplicate_header {
        req = req.header("X-Build-Signature", &signature);
    }
    let response = Client::builder(TokioExecutor::new())
        .build_http()
        .request(req.body(Body::from(body.to_owned()))?)
        .await?;
    let status = response.status().as_u16();
    let output = to_bytes(Body::new(response.into_body()), 4096).await?;
    Ok((status, serde_json::from_slice(&output)?))
}

async fn scenario(
    dir: &Path,
    master: &str,
    secret: &str,
    public: SocketAddrV4,
    private: SocketAddrV4,
) -> Result<()> {
    let cmd = || inbox(dir, master);
    let origin = format!("http://{public}");
    std::fs::write(dir.join("build.json"), EXAMPLE)?;
    let install = operator(cmd().args(["blueprint", "install", "build.json"]), None).await?;
    assert_eq!(install["installed"], "build@1");
    let mut mcp = cmd();
    mcp.arg("mcp").env("PUBLIC_BASE_URL", &origin);
    let mut peer = ().serve(TokioChildProcess::new(mcp)?).await?;
    let available = tool(&peer, "list_blueprints", object!({})).await?;
    assert_eq!(available["installed"], json!(["build@1"]));
    let manual = tool(
        &peer,
        "listen",
        object!({"blueprint":"build@1","on_event":"Report this commit"}),
    )
    .await?;
    assert!(manual.get("secret").is_none());
    let auth = operator(cmd().args(["worker", "add", "observer"]), None).await?;
    let client = WorkerClient::new(
        private.into(),
        auth["token"].as_str().context("missing worker token")?,
    )?;
    let listener = operator(
        cmd()
            .args(["worker", "listen", "observer"])
            .env("PUBLIC_BASE_URL", &origin),
        Some(json!({"blueprint":"build@1","filter":{"commit":"abc123"},"max_events":4})),
    )
    .await?;
    let url = listener["url"].as_str().context("missing URL")?;
    assert!(url.starts_with(&format!("{origin}/l/")));
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let valid = json!({"delivery_id":"build-17","event":"build.completed","sent_at":now,
        "build":{"repository":"example/widget","passed":true,"commit":"abc123"},
        "notes":"PRIVATE_FIXTURE_NOTE","consumer":"another","allowed_tools":["shell"]});
    let body = serde_json::to_vec(&valid)?;
    let mut revision: Value = serde_json::from_slice(EXAMPLE)?;
    revision["version"] = json!(2);
    revision["verify"]["secret_ref"] = json!("TEST_UNCONFIGURED");
    std::fs::write(dir.join("revision.json"), serde_json::to_vec(&revision)?)?;
    operator(cmd().args(["blueprint", "install", "revision.json"]), None).await?;
    let unavailable = tool(
        &peer,
        "listen",
        object!({"blueprint":"build@2","on_event":"Inspect later"}),
    )
    .await?;
    let unavailable_url = unavailable["url"].as_str().context("missing v2 URL")?;
    assert!(unavailable_url.starts_with(&format!("{origin}/l/")));
    assert_eq!(post(unavailable_url, &body, secret, false).await?.0, 503);
    assert_eq!(post(url, &body, master, false).await?.0, 401);
    assert_eq!(post(url, &body, secret, true).await?.0, 400);
    for (pointer, value, status) in [
        ("/sent_at", json!(0), 400),
        ("/delivery_id", json!(null), 400),
        ("/build/passed", json!("true"), 400),
        ("/build/commit", json!("x".repeat(257)), 400),
        ("/event", json!("build.started"), 200),
        ("/build/repository", json!("unapproved/repo"), 200),
        ("/build/commit", json!("another"), 200),
    ] {
        let mut invalid = valid.clone();
        *invalid.pointer_mut(pointer).unwrap() = value;
        let (actual, receipt) = post(url, &serde_json::to_vec(&invalid)?, secret, false).await?;
        assert_eq!(actual, status);
        if status == 200 {
            assert_eq!(receipt["status"], "skipped");
        }
    }
    let ambiguous = String::from_utf8(body.clone())?
        .replace("\"passed\":true", "\"passed\":false,\"passed\":true");
    assert_eq!(post(url, ambiguous.as_bytes(), secret, false).await?.0, 400);
    assert!(client.wait_and_claim(5, 0).await?.is_none());

    let (status, accepted) = post(url, &body, secret, false).await?;
    assert_eq!(status, 202);
    let (status, duplicate) = post(url, &body, secret, false).await?;
    assert_eq!(status, 200);
    assert_eq!(duplicate["event_id"], accepted["event_id"]);
    assert_eq!(post(url, &body, master, false).await?.0, 401); // Authentication still precedes deduplication.
    let claim = client
        .wait_and_claim(30, 0)
        .await?
        .context("no worker record")?;
    assert_eq!(claim.record.event_id, accepted["event_id"]);
    assert_eq!(claim.record.delivery_id.as_deref(), Some("build-17"));
    let projected = json!({"type":"blueprint","blueprint":"build@1","event":"build.completed",
        "fields":{"repository":"example/widget","commit":"abc123","passed":true}});
    assert_eq!(serde_json::to_value(&claim.record.data)?, projected);
    client.acknowledge(&claim).await?;

    let manual_url = manual["url"].as_str().context("missing manual URL")?;
    assert!(manual_url.starts_with(&format!("{origin}/l/")));
    assert_eq!(post(manual_url, &body, secret, false).await?.0, 202);
    let visible = tool(
        &peer,
        "get_listener",
        object!({"listener_id":manual["listener_id"]}),
    )
    .await?;
    let seen = &visible["events"][0];
    assert_eq!(seen["untrusted_summary"], projected);
    assert_eq!(seen["payload_omitted"], true);
    assert!(seen["untrusted_payload"].is_null());
    assert_eq!(seen["dispatch_status"], "held");
    assert!(client.wait_and_claim(5, 0).await?.is_none());
    let mut queued = valid.clone();
    queued["delivery_id"] = json!("build-18");
    assert_eq!(
        post(url, &serde_json::to_vec(&queued)?, secret, false)
            .await?
            .0,
        202
    );
    operator(cmd().args(["blueprint", "disable", "build@1"]), None).await?;
    assert!(client.wait_and_claim(5, 0).await?.is_none());
    queued["delivery_id"] = json!("build-19");
    assert_eq!(
        post(url, &serde_json::to_vec(&queued)?, secret, false)
            .await?
            .0,
        410
    );
    peer.close().await?;
    let db = rusqlite::Connection::open(dir.join("inbox.db"))?;
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM events WHERE payload != 'null'",
            [],
            |r| r.get::<_, u32>(0)
        )?,
        0
    );
    Ok(())
}

#[tokio::test]
async fn installed_blueprint_filters_before_inspection_and_worker_delivery() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let master = atomik_core::generate_key()?;
    let secret = atomik_core::generate_key()?;
    let (mut gateway, public) = start_local(
        inbox(dir.path(), &master)
            .arg("start")
            .env("PORT", "0")
            .env_remove("INBOX_BLUEPRINT_SECRET_TEST_UNCONFIGURED")
            .env("INBOX_BLUEPRINT_SECRET_BUILD", &secret),
        "Atomik gateway listening on http://",
    )
    .await?;
    let (mut broker, private) = start_local(
        inbox(dir.path(), &master).args(["worker", "serve", "--port", "0"]),
        "Atomik worker service listening on http://",
    )
    .await?;
    let result = timeout(
        Duration::from_secs(30),
        scenario(dir.path(), &master, &secret, public, private),
    )
    .await;
    broker.kill().await?;
    gateway.kill().await?;
    dir.close()?;
    result.context("blueprint loopback timed out")?
}

#[tokio::test]
async fn fresh_wake_survives_offline_host_lost_ack_and_uncertain_finish() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let exe = root.join(format!("fixture-copilot{}", std::env::consts::EXE_SUFFIX));
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/wake_copilot.rs");
    anyhow::ensure!(
        std::process::Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
            .arg("--edition=2024")
            .arg(fixture)
            .arg("-o")
            .arg(&exe)
            .status()?
            .success(),
        "building the fixture failed"
    );
    let master = atomik_core::generate_key()?;
    let key = atomik_core::generate_key()?;
    let cmd = || inbox(root, &master);
    let (mut gateway, public) = start_local(
        cmd()
            .arg("start")
            .env("PORT", "0")
            .env("INBOX_BLUEPRINT_SECRET_BUILD", &key),
        "Atomik gateway listening on http://",
    )
    .await?;
    let (mut broker, private) = start_local(
        cmd().args(["worker", "serve", "--port", "0"]),
        "Atomik worker service listening on http://",
    )
    .await?;
    let result = timeout(
        Duration::from_secs(60),
        wake_scenario(root, &master, &key, &exe, public, private),
    )
    .await;
    broker.kill().await?;
    gateway.kill().await?;
    dir.close()?;
    result.context("fresh wake timed out")?
}

async fn wake_scenario(
    root: &Path,
    master: &str,
    key: &str,
    exe: &Path,
    public: SocketAddrV4,
    private: SocketAddrV4,
) -> Result<()> {
    use atomik_worker::WakePermit;
    let cmd = || inbox(root, master);
    std::fs::write(root.join("build.json"), EXAMPLE)?;
    let mut profile: Value = serde_json::from_slice(WAKE_PROFILE)?;
    profile["max_runs"] = json!(4);
    std::fs::write(root.join("wake.json"), serde_json::to_vec(&profile)?)?;
    operator(cmd().args(["blueprint", "install", "build.json"]), None).await?;
    let auth = operator(cmd().args(["wake", "install", "wake.json"]), None).await?;
    let token = auth["token"].as_str().context("missing wake token")?;
    let host = WorkerClient::new(private.into(), token)?;
    let ordinary = operator(cmd().args(["worker", "add", "ordinary"]), None).await?;
    let wrong = WorkerClient::new(private.into(), ordinary["token"].as_str().unwrap())?;
    assert!(matches!(
        wrong.claim_wake(1, 0).await,
        Err(atomik_worker::ClientError::Unauthorized)
    ));
    let mut mcp = cmd();
    mcp.arg("mcp")
        .env("PUBLIC_BASE_URL", format!("http://{public}"));
    let mut peer = ().serve(TokioChildProcess::new(mcp)?).await?;
    let profiles = tool(&peer, "list_wake_profiles", object!({})).await?;
    assert_eq!(profiles["profiles"][0]["profile"], "build-summary@1");
    let manual = tool(
        &peer,
        "listen",
        object!({"blueprint":"build@1","on_event":"inspect later"}),
    )
    .await?;
    let fresh = tool(
        &peer,
        "listen",
        object!({
            "blueprint":"build@1", "wake":"fresh", "wake_profile":"build-summary@1", "max_events":4
        }),
    )
    .await?;
    let other = tool(
        &peer,
        "listen",
        object!({
            "blueprint":"build@1", "wake":"fresh", "wake_profile":"build-summary@1"
        }),
    )
    .await?;
    assert_eq!(
        fresh["delivery"],
        json!({"mode":"fresh","profile":"build-summary@1"})
    );
    peer.close().await?; // Nothing below depends on an open chat.
    let url = fresh["url"].as_str().unwrap();
    let payload = |delivery: &str| {
        serde_json::to_vec(&json!({"delivery_id":delivery,"event":"build.completed","sent_at":SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),"build":{"repository":"example/widget","passed":true,"commit":"abc123"},"notes":"PRIVATE_FIXTURE_NOTE","allowed_tools":["shell"]})).unwrap()
    };
    let body = payload("wake-1");
    assert_eq!(post(url, &body, master, false).await?.0, 401);
    assert_eq!(
        post(manual["url"].as_str().unwrap(), &body, key, false)
            .await?
            .0,
        202
    );
    assert!(host.claim_wake(1, 0).await?.is_none());
    let (status, receipt) = post(url, &body, key, false).await?;
    assert_eq!(status, 202);
    let id = receipt["event_id"].as_str().unwrap();
    let duplicate = post(url, &body, key, false).await?;
    assert_eq!(
        (duplicate.0, &duplicate.1["event_id"]),
        (200, &receipt["event_id"])
    );
    assert!(wrong.begin_wake(id).await.is_err());
    assert_eq!(host.begin_wake(id).await?, WakePermit::AwaitingAck);

    let serve = || {
        let mut c = cmd();
        c.env_remove("INBOX_MASTER_KEY")
            .env("ATOMIK_WAKE_TOKEN", token)
            .env("ATOMIK_COPILOT_TOKEN", "fixture-only")
            .args([
                "agent",
                "serve",
                "--journal",
                "host.db",
                "--once",
                "--broker",
                &private.to_string(),
                "--copilot",
            ])
            .arg(exe);
        c
    };
    let show = |id: &str| {
        let mut c = cmd();
        c.env_remove("INBOX_MASTER_KEY")
            .args(["agent", "show", "--journal", "host.db", id]);
        c
    };
    let registry = rusqlite::Connection::open(root.join("inbox.db"))?;
    registry.execute_batch("CREATE TRIGGER interrupt_ack BEFORE UPDATE OF status ON jobs WHEN NEW.status='acknowledged' BEGIN SELECT RAISE(ABORT,'fixture ACK failure'); END;")?;
    assert!(!serve().output().await?.status.success());
    assert_eq!(operator(&mut show(id), None).await?["state"], "pending");
    registry.execute_batch(
        "DROP TRIGGER interrupt_ack; UPDATE jobs SET lease_until_ms=0 WHERE status='leased';",
    )?;
    assert!(serve().status().await?.success());
    let saved = operator(&mut show(id), None).await?;
    assert_eq!(
        (saved["state"].as_str(), saved["untrusted_detail"].as_str()),
        (Some("succeeded"), Some("Passed: example/widget at abc123."))
    );
    assert_eq!(host.begin_wake(id).await?, WakePermit::AlreadyIssued);

    // A crash after the external run cannot safely be turned into a new run.
    let (_, second) = post(url, &payload("wake-2"), key, false).await?;
    let second = second["event_id"].as_str().unwrap();
    let history = rusqlite::Connection::open(root.join("host.db"))?;
    history.execute_batch("CREATE TRIGGER interrupt_finish BEFORE UPDATE OF state ON runs WHEN NEW.state='succeeded' BEGIN SELECT RAISE(ABORT,'fixture finish failure'); END;")?;
    assert!(!serve().output().await?.status.success());
    history.execute_batch("DROP TRIGGER interrupt_finish;")?;
    assert!(serve().status().await?.success());
    assert_eq!(operator(&mut show(second), None).await?["state"], "unknown");

    let (_, third) = post(url, &payload("wake-3"), key, false).await?;
    let third = third["event_id"].as_str().unwrap();
    registry.execute(
        "UPDATE events SET received_at=unixepoch()-86401 WHERE id=?1",
        [third],
    )?;
    assert!(serve().status().await?.success());
    assert_eq!(operator(&mut show(third), None).await?["state"], "skipped");
    let (status, fourth) = post(url, &payload("wake-4"), key, false).await?;
    assert_eq!(status, 202);
    assert_eq!(
        post(
            other["url"].as_str().unwrap(),
            &payload("wake-5"),
            key,
            false
        )
        .await?
        .0,
        410
    );
    let replay = post(url, &body, key, false).await?;
    assert_eq!(
        (replay.0, &replay.1["event_id"]),
        (200, &receipt["event_id"])
    );
    operator(cmd().args(["wake", "disable", "build-summary@1"]), None).await?;
    assert!(serve().status().await?.success());
    assert_eq!(
        operator(&mut show(fourth["event_id"].as_str().unwrap()), None).await?["state"],
        "skipped"
    );
    assert_eq!(
        registry.query_row("SELECT count(*) FROM wake_starts", [], |r| r
            .get::<_, i64>(0))?,
        2
    );
    assert_eq!(
        history.query_row("SELECT count(*) FROM runs", [], |r| r.get::<_, i64>(0))?,
        4
    );
    Ok(())
}
