mod common;

use anyhow::{Context, Result};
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
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::timeout;

const EXAMPLE: &[u8] = include_bytes!("../../../examples/blueprints/build.json");
const WAKE_PROFILE: &[u8] = include_bytes!("../../../examples/wakes/build-summary.json");

fn fixture_copilot(root: &Path) -> Result<PathBuf> {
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
    Ok(exe)
}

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
    let client = common::worker_client(
        dir,
        private,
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
    with_build_services(scenario).await
}

async fn with_build_services(
    run: impl AsyncFn(&Path, &str, &str, SocketAddrV4, SocketAddrV4) -> Result<()>,
) -> Result<()> {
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
    let (mut broker, private) = common::start_broker(dir.path(), &master).await?;
    let result = timeout(
        Duration::from_secs(30),
        run(dir.path(), &master, &secret, public, private),
    )
    .await;
    broker.kill().await?;
    gateway.kill().await?;
    dir.close()?;
    result.context("blueprint loopback timed out")?
}

#[tokio::test]
async fn large_ci_log_projects_only_failure_evidence() -> Result<()> {
    with_build_services(ci_context_fixture).await
}

async fn ci_context_fixture(
    root: &Path,
    master: &str,
    secret: &str,
    public: SocketAddrV4,
    private: SocketAddrV4,
) -> Result<()> {
    use std::fmt::Write;

    let mut log = String::new();
    for i in 0..1024 {
        writeln!(
            log,
            "job=unit-tests shard={} PASS catalog::price_rule_{i:04} case_id={:05} elapsed={}ms",
            i % 8,
            i * 13,
            1 + i * 17 % 97
        )?;
        if i == 100 {
            log.push_str("WARN transient catalog lookup; retry succeeded; test passed\n");
        }
        if i == 617 {
            log.push_str("FAIL ledger::refund_uses_settlement_rate\n  at tests/refunds.rs:217\n  AssertionError: expected 714 cents; got 741 cents\n");
        }
    }
    log.push_str("SUMMARY passed=1024 failed=1\n");
    // The CI adapter extracts the failure block; Atomik projects signed fields, not free text.
    let mut block = log.lines().skip_while(|line| !line.starts_with("FAIL "));
    let test = block
        .next()
        .and_then(|s| s.strip_prefix("FAIL "))
        .context("missing failing test")?;
    let location = block.next().context("missing location")?;
    let error = block.next().context("missing assertion")?;
    let evidence = json!({"test":test,"location":location,"error":error});
    let fields = ["test", "location", "error"]
        .map(|k| json!({"name":k,"path":format!("$.failure.{k}"),"type":"string"}));
    let manifest = json!({
        "schema_version":1,"name":"ci-failure","version":1,
        "verify":{"scheme":"hmac-sha256","header":"X-Build-Signature","secret_ref":"BUILD"},
        "event":{"path":"$.event","allow":["ci.failed"]},"delivery_id":"$.id",
        "fields":fields
    });
    std::fs::write(root.join("ci.json"), serde_json::to_vec(&manifest)?)?;
    let cmd = || inbox(root, master);
    operator(cmd().args(["blueprint", "install", "ci.json"]), None).await?;
    let auth = operator(cmd().args(["worker", "add", "triage"]), None).await?;
    let listener = operator(
        cmd()
            .args(["worker", "listen", "triage"])
            .env("PUBLIC_BASE_URL", format!("http://{public}")),
        Some(json!({"blueprint":"ci-failure@1","max_events":1})),
    )
    .await?;
    let body = serde_json::to_vec(
        &json!({"event":"ci.failed","id":"fixture-1","log":log,"failure":evidence}),
    )?;
    assert_eq!(
        post(
            listener["url"].as_str().context("listener URL")?,
            &body,
            secret,
            false
        )
        .await?
        .0,
        202
    );
    let client = common::worker_client(
        root,
        private,
        auth["token"].as_str().context("worker token")?,
    )?;
    let claim = client
        .wait_and_claim(30, 0)
        .await?
        .context("no failure record")?;
    assert!(claim.record.missing_fields.is_empty() && claim.record.truncated_fields.is_empty());
    let record = serde_json::to_value(&claim.record)?;
    let fields = &record["data"]["fields"];
    assert_eq!(fields, &evidence);
    let field = |key: &str| fields[key].as_str().context("missing projected string");
    let excerpt = format!(
        "FAIL {}\n{}\n{}\n",
        field("test")?,
        field("location")?,
        field("error")?
    );
    assert!(log.contains(&excerpt));
    assert!(log.len() >= 64 * 1024 && serde_json::to_vec(&record)?.len() < 1024);
    client.acknowledge(&claim).await?;
    if std::env::var("ATOMIK_BENCH_EXPORT").as_deref() == Ok("1") {
        println!(
            "CI_CONTEXT_FIXTURE={}",
            json!({"full":log,"excerpt":excerpt})
        );
    }
    Ok(())
}

#[tokio::test]
async fn fresh_wake_survives_offline_host_lost_ack_and_uncertain_finish() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let exe = fixture_copilot(root)?;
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
    let (mut broker, private) = common::start_broker(root, &master).await?;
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

#[tokio::test]
async fn originating_sessions_are_bound_serialized_and_never_guessed() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let exe = fixture_copilot(root)?;
    let master = atomik_core::generate_key()?;
    let key = atomik_core::generate_key()?;
    let (mut gateway, public) = start_local(
        inbox(root, &master)
            .arg("start")
            .env("PORT", "0")
            .env("INBOX_BLUEPRINT_SECRET_BUILD", &key),
        "Atomik gateway listening on http://",
    )
    .await?;
    let (mut broker, private) = common::start_broker(root, &master).await?;
    let result = timeout(
        Duration::from_secs(60),
        resume_scenario(root, &master, &key, &exe, public, private),
    )
    .await;
    broker.kill().await?;
    gateway.kill().await?;
    dir.close()?;
    result.context("session resume timed out")?
}

async fn resume_scenario(
    root: &Path,
    master: &str,
    key: &str,
    exe: &Path,
    public: SocketAddrV4,
    private: SocketAddrV4,
) -> Result<()> {
    let cmd = || inbox(root, master);
    std::fs::write(root.join("build.json"), EXAMPLE)?;
    operator(cmd().args(["blueprint", "install", "build.json"]), None).await?;
    let mut profile: Value = serde_json::from_slice(WAKE_PROFILE)?;
    profile["allow_resume"] = json!(true);
    std::fs::write(root.join("resume.json"), serde_json::to_vec(&profile)?)?;
    let auth = operator(cmd().args(["wake", "install", "resume.json"]), None).await?;
    let ids = [
        "f507f5ca-200f-40b5-8a6d-1ae55d9d6283",
        "2b99f3ad-f42b-47bd-91bf-1b077d94b700",
    ];
    let home = root.join("copilot");
    std::fs::create_dir(&home)?;
    let entries: Vec<_> = ids
        .iter()
        .map(|id| json!({"session_id":id,"copilot_home":home,"cwd":root}))
        .collect();
    std::fs::write(root.join("sessions.json"), serde_json::to_vec(&entries)?)?;
    let launched = operator(
        cmd()
            .args([
                "agent",
                "chat",
                "--sessions",
                "sessions.json",
                "--session-id",
                ids[0],
                "--copilot",
            ])
            .arg(exe),
        None,
    )
    .await?;
    assert_eq!(launched["session_id"], ids[0]);
    let mut listeners = Vec::new();
    for id in ids {
        let history = home.join("session-state").join(id);
        std::fs::create_dir_all(&history)?;
        std::fs::write(history.join("events.jsonl"), "{}\n")?;
        let mut mcp = cmd();
        mcp.args(["mcp", "--session-id", id])
            .env("PUBLIC_BASE_URL", format!("http://{public}"));
        let mut peer = ().serve(TokioChildProcess::new(mcp)?).await?;
        let created = tool(&peer,"listen",object!({"blueprint":"build@1","wake":"resume","wake_profile":"build-summary@1","max_events":3})).await?;
        assert_eq!(created["wake"], "resume");
        assert_eq!(created["delivery"]["session_id"], id);
        assert!(tool(&peer,"listen",object!({"blueprint":"build@1","wake":"resume","wake_profile":"build-summary@1","session_id":ids[1]})).await.is_err());
        listeners.push(created);
        peer.close().await?;
    }
    let payload = |delivery: &str| {
        serde_json::to_vec(&json!({
        "delivery_id":delivery,"event":"build.completed","sent_at":SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
        "build":{"repository":"example/widget","passed":true,"commit":"abc123"},
        "session_id":ids[1], "allowed_tools":["shell"]
    })).unwrap()
    };
    let serve = || {
        let mut c = cmd();
        c.env_remove("INBOX_MASTER_KEY")
            .env("ATOMIK_BROKER_CA", root.join("broker.pem"))
            .env("ATOMIK_WAKE_TOKEN", auth["token"].as_str().unwrap())
            .env("ATOMIK_COPILOT_TOKEN", "fixture-only")
            .args([
                "agent",
                "serve",
                "--journal",
                "host.db",
                "--sessions",
                "sessions.json",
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
        c.args(["agent", "show", "--journal", "host.db", id]);
        c
    };
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(home.join(format!(".atomik-{}.lock", ids[0])))?;
    lock.try_lock()?;
    let first_body = payload("resume-1");
    let (status, first) = post(
        listeners[0]["url"].as_str().unwrap(),
        &first_body,
        key,
        false,
    )
    .await?;
    assert_eq!(status, 202);
    let id = first["event_id"].as_str().unwrap();
    assert!(serve().status().await?.success());
    assert_eq!(operator(&mut show(id), None).await?["state"], "pending");
    let registry = rusqlite::Connection::open(root.join("inbox.db"))?;
    assert_eq!(
        registry.query_row("SELECT count(*) FROM wake_starts", [], |r| r
            .get::<_, u32>(0))?,
        0
    );
    drop(lock);
    assert!(serve().status().await?.success());
    assert_eq!(
        operator(&mut show(id), None).await?["untrusted_detail"],
        format!("Resumed: {}", ids[0])
    );
    let retry = post(
        listeners[0]["url"].as_str().unwrap(),
        &first_body,
        key,
        false,
    )
    .await?;
    assert_eq!(retry.1["event_id"], first["event_id"]);
    let (_, second) = post(
        listeners[1]["url"].as_str().unwrap(),
        &payload("resume-2"),
        key,
        false,
    )
    .await?;
    assert!(serve().status().await?.success());
    assert_eq!(
        operator(&mut show(second["event_id"].as_str().unwrap()), None).await?["untrusted_detail"],
        format!("Resumed: {}", ids[1])
    );
    let (_, missing) = post(
        listeners[1]["url"].as_str().unwrap(),
        &payload("resume-3"),
        key,
        false,
    )
    .await?;
    std::fs::remove_file(home.join("session-state").join(ids[1]).join("events.jsonl"))?;
    assert!(serve().status().await?.success());
    let receipt = operator(&mut show(missing["event_id"].as_str().unwrap()), None).await?;
    assert_eq!(receipt["state"], "failed");
    assert!(
        receipt["untrusted_detail"]
            .as_str()
            .unwrap()
            .contains("history is missing")
    );
    let (_, unapproved) = post(
        listeners[0]["url"].as_str().unwrap(),
        &payload("resume-4"),
        key,
        false,
    )
    .await?;
    std::fs::write(
        root.join("sessions.json"),
        serde_json::to_vec(&json!([entries[1]]))?,
    )?;
    assert!(serve().status().await?.success());
    let receipt = operator(&mut show(unapproved["event_id"].as_str().unwrap()), None).await?;
    assert_eq!(receipt["state"], "failed");
    assert!(
        receipt["untrusted_detail"]
            .as_str()
            .unwrap()
            .contains("allowlist")
    );
    Ok(())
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
    let host = common::worker_client(root, private, token)?;
    let ordinary = operator(cmd().args(["worker", "add", "ordinary"]), None).await?;
    let wrong = common::worker_client(root, private, ordinary["token"].as_str().unwrap())?;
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

    let start_host = |bearer: &str| {
        let mut c = cmd();
        c.env_remove("INBOX_MASTER_KEY")
            .env("ATOMIK_BROKER_CA", root.join("broker.pem"))
            .env("ATOMIK_WAKE_TOKEN", bearer)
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
    assert!(!start_host(token).output().await?.status.success());
    assert_eq!(operator(&mut show(id), None).await?["state"], "pending");
    let rotated = operator(
        cmd().args(["worker", "rotate", "wake:build-summary@1"]),
        None,
    )
    .await?;
    assert!(matches!(
        host.begin_wake(id).await,
        Err(atomik_worker::ClientError::Unauthorized)
    ));
    let new_token = rotated["token"]
        .as_str()
        .context("missing rotated credential")?;
    let host = common::worker_client(root, private, new_token)?;
    let serve = || start_host(new_token);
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
