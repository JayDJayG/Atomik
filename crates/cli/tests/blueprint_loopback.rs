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
