mod common;
use common::{inbox, operator, start_local, tool};
use std::{net::SocketAddrV4, path::Path, time::Duration};

use anyhow::{Context, Result, ensure};
use atomik_worker::{ClientError, EventData, EventRecord, WorkerClient};
use axum::{
    body::{Body, to_bytes},
    http::Request,
};
use hmac::{Hmac, Mac};
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use rmcp::{Peer, RoleClient, ServiceExt, object, transport::TokioChildProcess};
use serde_json::{Value, json};
use sha2::Sha256;
use tokio::time::timeout;

struct MockGitHub<'a> {
    url: &'a str,
    secret: &'a str,
}

impl MockGitHub<'_> {
    async fn send(
        &self,
        event: &str,
        delivery: u32,
        payload: &Value,
        expected: u16,
    ) -> Result<Value> {
        let body = serde_json::to_vec_pretty(payload)?;
        let mut mac = Hmac::<Sha256>::new_from_slice(self.secret.as_bytes())?;
        mac.update(&body);
        let request = Request::post(self.url)
            .header("Content-Type", "application/json")
            .header("X-GitHub-Event", event)
            .header(
                "X-GitHub-Delivery",
                format!("00000000-0000-4000-8000-{delivery:012x}"),
            )
            .header(
                "X-Hub-Signature-256",
                format!("sha256={}", hex::encode(mac.finalize().into_bytes())),
            )
            .body(Body::from(body))?;
        let response = Client::builder(TokioExecutor::new())
            .build_http()
            .request(request)
            .await?;
        let status = response.status().as_u16();
        let bytes = to_bytes(Body::new(response.into_body()), 4096).await?;
        let receipt: Value = serde_json::from_slice(&bytes)?;
        ensure!(
            status == expected,
            "{event} delivery {delivery}: expected {expected}, got {status}: {receipt}"
        );
        println!(
            "{event} delivery {delivery}: {status} ({})",
            receipt["status"]
                .as_str()
                .or(receipt["error"].as_str())
                .unwrap_or("no status")
        );
        Ok(receipt)
    }
}

async fn exercise(peer: &Peer<RoleClient>, origin: &str, dir: &Path, key: &str) -> Result<()> {
    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
    let listener = tool(peer, "listen", object!({
        "blueprint": "github", "params": {"events": ["check_suite"]},
        "filter": {"repository": "example/widget", "branch": "main", "action": "completed", "conclusion": "success"},
        "on_event": "Report the commit that passed CI.", "wake": "manual", "max_events": 1
    })).await?;
    let id = listener["listener_id"]
        .as_str()
        .context("missing listener ID")?;
    let url = listener["url"].as_str().context("missing listener URL")?;
    ensure!(
        url == format!("{origin}/l/{id}"),
        "listener did not advertise its local gateway"
    );
    ensure!(
        listener.get("secret").is_none(),
        "credential in MCP receipt"
    );
    let refused = inbox(dir, key).args(["setup", id]).output().await?;
    ensure!(
        !refused.status.success() && refused.stdout.is_empty(),
        "unexpected piped credential"
    );
    let handoff = operator(
        inbox(dir, key).args(["setup", id, "--allow-redirect"]),
        None,
    )
    .await?;
    let github = MockGitHub {
        url,
        secret: handoff["secret"]
            .as_str()
            .context("missing signing secret")?,
    };
    let success = json!({
        "action": "completed", "repository": {"full_name":"example/widget"},
        "check_suite": {"id": 42, "status": "completed", "conclusion": "success", "head_branch": "main", "head_sha": SHA}
    });
    let mut failure = success.clone();
    failure["check_suite"]["conclusion"] = json!("failure");

    let ping = github
        .send("ping", 1, &json!({"zen":"Local test ping"}), 200)
        .await?;
    ensure!(
        ping["status"] == "skipped",
        "setup ping consumed the listener"
    );
    MockGitHub {
        secret: "wrong test key",
        ..github
    }
    .send("check_suite", 2, &success, 401)
    .await?;
    let skipped = github.send("check_suite", 3, &failure, 200).await?;
    ensure!(
        skipped["status"] == "skipped",
        "failed CI matched the success filter"
    );

    let accepted = github.send("check_suite", 4, &success, 202).await?;
    let event_id = accepted["event_id"]
        .as_str()
        .context("missing accepted event ID")?;
    let retry = github.send("check_suite", 4, &success, 200).await?;
    ensure!(
        retry["status"] == "duplicate" && retry["event_id"] == event_id,
        "redelivery did not return the original event"
    );
    github.send("check_suite", 5, &success, 410).await?;

    let stored = tool(peer, "get_listener", object!({"listener_id": id})).await?;
    let events = stored["events"]
        .as_array()
        .context("missing stored events")?;
    ensure!(
        stored["status"] == "fulfilled" && stored["event_count"] == 1 && events.len() == 1,
        "expected exactly one event on the fulfilled listener"
    );
    let event = &events[0];
    ensure!(
        event["event_id"] == event_id
            && event["dispatch_status"] == "held"
            && event["untrusted_summary"]["commit"] == SHA,
        "MCP did not return the held event for the expected commit"
    );
    println!("get_listener: one held event for commit {SHA}");
    Ok(())
}

#[tokio::test]
async fn github_check_suite_over_loopback() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let key = atomik_core::generate_key()?;
    let (mut gateway, addr) = start_local(
        inbox(dir.path(), &key).arg("start").env("PORT", "0"),
        "Atomik gateway listening on http://",
    )
    .await?;
    let result = timeout(Duration::from_secs(30), async {
        let origin = format!("http://{addr}");
        let mut cmd = inbox(dir.path(), &key);
        cmd.arg("mcp").env("PUBLIC_BASE_URL", &origin);
        let mut client = ().serve(TokioChildProcess::new(cmd)?).await?;
        let result = exercise(&client, &origin, dir.path(), &key).await;
        client.close().await?;
        result
    })
    .await;
    gateway.kill().await?;
    dir.close()?;
    result.context("local GitHub test timed out")?
}

#[tokio::test]
async fn github_hook_survives_public_base_url_change() -> Result<()> {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let key = atomik_core::generate_key()?;
    let cmd = || inbox(dir.path(), &key);
    let mut start = cmd();
    start.arg("start").env("PORT", "0");
    let ready = "Atomik gateway listening on http://";
    let (mut gateway, old_addr) = start_local(&mut start, ready).await?;
    let result = timeout(Duration::from_secs(30), async {
        let old_origin = format!("http://{old_addr}");
        operator(cmd().args(["worker", "add", "triage"]), None).await?;
        let mut listen = cmd();
        listen
            .args(["worker", "listen", "triage"])
            .env("PUBLIC_BASE_URL", &old_origin);
        let spec = json!({"blueprint":"github","params":{"events":["issues"]},"max_events":3});
        let created = operator(&mut listen, Some(spec.clone())).await?;
        let id = created["listener_id"]
            .as_str()
            .context("missing listener ID")?;
        let url = created["url"].as_str().context("missing hook URL")?;
        let path = url
            .strip_prefix(&old_origin)
            .context("wrong original hook origin")?;
        ensure!(path == format!("/l/{id}"), "wrong original hook path");
        let hook = MockGitHub {
            url,
            secret: created["secret"]
                .as_str()
                .context("missing operator signing secret")?,
        };
        let issue: Value = serde_json::from_slice(include_bytes!("fixtures/issues.opened.json"))?;
        let before = hook.send("issues", 1, &issue, 202).await?;
        let before_id = before["event_id"]
            .as_str()
            .context("missing original event ID")?;

        // Bind while the old port is occupied, then retire it before sending any retries.
        let (replacement, new_addr) = start_local(&mut start, ready).await?;
        std::mem::replace(&mut gateway, replacement).kill().await?;
        ensure!(new_addr != old_addr, "gateway port did not change");
        let new_origin = format!("http://{new_addr}");
        listen.env("PUBLIC_BASE_URL", &new_origin);
        let new_url = format!("{new_origin}{path}");
        let moved = MockGitHub {
            url: &new_url,
            ..hook
        };
        let mut next_issue = issue.clone();
        next_issue["issue"]["number"] = json!(18);
        let accepted = moved.send("issues", 2, &next_issue, 202).await?;
        let event_id = accepted["event_id"]
            .as_str()
            .context("missing replacement-origin event ID")?;
        ensure!(
            accepted["status"] == "accepted" && event_id != before_id,
            "expected a new event receipt"
        );
        for (delivery, payload, expected_id) in [(1, &issue, before_id), (2, &next_issue, event_id)]
        {
            let retry = moved.send("issues", delivery, payload, 200).await?;
            ensure!(
                retry["status"] == "duplicate" && retry["event_id"] == expected_id,
                "redelivery {delivery} lost its original receipt"
            );
        }

        let shown = operator(cmd().args(["show", id]), None).await?;
        let events = shown["events"]
            .as_array()
            .context("missing stored events")?;
        ensure!(
            shown["listener_id"] == id && shown["event_count"] == 2 && events.len() == 2,
            "expected exactly two events on the original listener"
        );
        ensure!(
            events
                .iter()
                .any(|e| e["event_id"] == event_id && e["untrusted_payload"] == next_issue),
            "replacement-origin receipt does not identify the posted issue"
        );
        let list = operator(cmd().args(["ls", "--all"]), None).await?;
        let listeners = list["listeners"]
            .as_array()
            .context("missing listener list")?;
        ensure!(
            listeners.len() == 1 && listeners[0]["listener_id"] == id,
            "origin change created a listener"
        );

        let future = operator(&mut listen, Some(spec)).await?;
        let future_id = future["listener_id"]
            .as_str()
            .context("missing new listener ID")?;
        ensure!(
            future_id != id && future["url"] == format!("{new_origin}/l/{future_id}"),
            "new registration did not advertise the replacement origin"
        );
        Ok::<(), anyhow::Error>(())
    })
    .await;
    gateway.kill().await?;
    dir.close()?;
    result.context("gateway origin change timed out")?
}

// This database belongs to the recording application, not Atomik.
fn record_outcome(path: &Path, record: &EventRecord) -> Result<()> {
    let mut db = rusqlite::Connection::open(path)?;
    let tx = db.transaction()?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS decisions(event_id TEXT PRIMARY KEY,reason TEXT);
        CREATE TABLE IF NOT EXISTS work(event_id TEXT PRIMARY KEY,issue INTEGER NOT NULL);",
    )?;
    let issue = match &record.data {
        EventData::GithubIssues {
            action,
            repository_id: Some(8123),
            issue_number,
            label_names,
            ..
        } if record.missing_fields.is_empty()
            && record.truncated_fields.is_empty()
            && action.as_deref() == Some("opened")
            && label_names.iter().any(|n| n == "needs-review") =>
        {
            *issue_number
        }
        _ => None,
    };
    let reason = if issue.is_some() {
        "accepted"
    } else {
        "outside application policy"
    };
    let inserted = tx.execute(
        "INSERT INTO decisions VALUES (?1,?2) ON CONFLICT(event_id) DO NOTHING",
        [&record.event_id, reason],
    )?;
    if let (1, Some(number)) = (inserted, issue) {
        tx.execute(
            "INSERT INTO work VALUES (?1,?2)",
            (&record.event_id, i64::try_from(number)?),
        )?;
    }
    tx.commit()?;
    Ok(())
}

async fn worker_scenario(
    dir: &Path,
    key: &str,
    public: SocketAddrV4,
    private: SocketAddrV4,
) -> Result<()> {
    let cmd = || inbox(dir, key);
    let origin = format!("http://{public}");
    let a = operator(cmd().args(["worker", "add", "app-a"]), None).await?;
    let b = operator(cmd().args(["worker", "add", "app-b"]), None).await?;
    let token = a["token"].as_str().context("missing operator token")?;
    let client = || WorkerClient::new(private.into(), token);
    let other = WorkerClient::new(
        private.into(),
        b["token"].as_str().context("missing second token")?,
    )?;
    let invalid = format!("wrk_{}", atomik_core::generate_key()?);
    assert!(
        matches!(WorkerClient::new(public.into(), &invalid)?.wait_and_claim(5, 0).await,
        Err(ClientError::Status(s)) if s.as_u16() == 404)
    );
    assert!(matches!(
        WorkerClient::new(private.into(), &invalid)?
            .wait_and_claim(5, 0)
            .await,
        Err(ClientError::Unauthorized)
    ));

    let listener = operator(
        cmd()
            .args(["worker", "listen", "app-a"])
            .env("PUBLIC_BASE_URL", &origin),
        Some(json!({"blueprint":"github","params":{"events":["issues"]},"max_events":2})),
    )
    .await?;
    assert_eq!(
        listener["delivery"],
        json!({"mode":"worker","consumer":"app-a"})
    );
    let id = listener["listener_id"]
        .as_str()
        .context("missing listener ID")?;
    let hook = MockGitHub {
        url: listener["url"].as_str().context("missing URL")?,
        secret: listener["secret"].as_str().context("missing secret")?,
    };
    assert_eq!(hook.url, format!("{origin}/l/{id}"));
    let mut fixture: Value = serde_json::from_slice(include_bytes!("fixtures/issues.opened.json"))?;
    fixture["consumer"] = json!("app-b"); // Untrusted data cannot change operator routing.
    fixture["issue"]["body"] = json!("PRIVATE_TEST_BODY".repeat(512));
    let accepted = hook.send("issues", 10, &fixture, 202).await?;
    let event_id = accepted["event_id"].as_str().context("missing event ID")?;
    let duplicate = hook.send("issues", 10, &fixture, 200).await?;
    assert_eq!(duplicate["status"], "duplicate");
    assert_eq!(duplicate["event_id"], event_id);
    assert!(other.wait_and_claim(5, 0).await?.is_none());

    let first = {
        let (one, two) = (client()?, client()?);
        let (left, right) = tokio::join!(one.wait_and_claim(2, 0), two.wait_and_claim(2, 0));
        match (left?, right?) {
            (Some(c), None) | (None, Some(c)) => c,
            _ => anyhow::bail!("expected exactly one winning lease"),
        }
    };
    let record = &first.record;
    assert_eq!(record.schema_version, 1);
    assert_eq!(record.event_id, event_id);
    assert_eq!(record.listener_id, id);
    assert_eq!(
        record.delivery_id.as_deref(),
        Some("00000000-0000-4000-8000-00000000000a")
    );
    assert!(record.received_at.ends_with('Z'));
    assert!(record.missing_fields.is_empty() && record.truncated_fields.is_empty());
    assert_eq!(
        serde_json::to_value(&record.data)?,
        json!({
            "type":"github_issues", "action":"opened", "repository_id":8123, "installation_id":921,
            "issue_number":17, "issue_updated_at":"2026-11-30T12:15:00Z", "label_names":["needs-review","bug"]
        })
    );
    let wire = serde_json::to_string(record)?;
    assert!(
        !wire.contains("PRIVATE_TEST_BODY")
            && !wire.contains(hook.secret)
            && !wire.contains("X-Hub")
    );
    assert!(matches!(
        other.acknowledge(&first).await,
        Err(ClientError::LeaseLost)
    ));

    let app_db = dir.join("application.db");
    record_outcome(&app_db, record)?; // Simulate exit after the application's commit, before ACK.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let restarted = client()?;
    assert!(matches!(
        restarted.acknowledge(&first).await,
        Err(ClientError::LeaseLost)
    ));
    let retry = restarted
        .wait_and_claim(30, 0)
        .await?
        .context("expired lease not redelivered")?;
    assert_eq!(retry.record.event_id, event_id);
    assert!(retry.claim_token != first.claim_token);
    assert!(matches!(
        restarted.acknowledge(&first).await,
        Err(ClientError::LeaseLost)
    ));
    record_outcome(&app_db, &retry.record)?;
    restarted.acknowledge(&retry).await?;
    assert!(restarted.wait_and_claim(5, 0).await?.is_none());

    fixture["issue"]["labels"] = json!([]);
    let (next, posted) = tokio::join!(restarted.wait_and_claim(30, 4_000), async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        hook.send("issues", 11, &fixture, 202).await
    });
    let next = next?.context("wait did not receive new event")?;
    assert_eq!(posted?["event_id"], next.record.event_id);
    record_outcome(&app_db, &next.record)?;
    restarted.acknowledge(&next).await?;
    let app = rusqlite::Connection::open(app_db)?;
    assert_eq!(
        app.query_row("SELECT count(*) FROM work", [], |r| r.get::<_, u32>(0))?,
        1
    );
    assert_eq!(
        app.query_row(
            "SELECT reason FROM decisions WHERE event_id=?1",
            [next.record.event_id],
            |r| r.get::<_, String>(0)
        )?,
        "outside application policy"
    );
    Ok(())
}

#[tokio::test]
async fn application_handoff_over_loopback() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let key = atomik_core::generate_key()?;
    let cmd = || inbox(dir.path(), &key);
    let (mut gateway, public) = start_local(
        cmd().arg("start").env("PORT", "0"),
        "Atomik gateway listening on http://",
    )
    .await?;
    let (mut broker, private) = start_local(
        cmd().args(["worker", "serve", "--port", "0"]),
        "Atomik worker service listening on http://",
    )
    .await?;
    let result = timeout(
        Duration::from_secs(30),
        worker_scenario(dir.path(), &key, public, private),
    )
    .await;
    broker.kill().await?;
    gateway.kill().await?;
    dir.close()?;
    result.context("local worker test timed out")?
}
