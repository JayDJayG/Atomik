#[allow(dead_code)] // This gateway fixture does not start an MCP peer.
mod common;

use anyhow::Result;
use atomik_core::{Dashboard, MasterKey, Registry, generate_key};
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::Sha256;
use std::time::{SystemTime, UNIX_EPOCH};

#[tokio::test]
async fn gateway_credentials_and_shared_wake_limits_are_visible_to_the_correct_role() -> Result<()>
{
    let tmp = tempfile::tempdir()?;
    let key = generate_key()?;
    let source_key = generate_key()?;
    let db = Registry::open(tmp.path().join("inbox.db"), MasterKey::from_hex(&key)?)?;
    db.install_blueprint(include_bytes!("../../../examples/blueprints/build.json"))?;
    let preflight = |value: &str| {
        let mut cmd = common::inbox(tmp.path(), &key);
        cmd.args(["start", "--check-sources"])
            .env("INBOX_BLUEPRINT_SECRET_BUILD", value);
        cmd
    };
    let absent = preflight("").output().await?;
    assert!(!absent.status.success());
    assert!(String::from_utf8_lossy(&absent.stderr).contains("build@1"));
    let ready = preflight(&source_key).output().await?;
    assert!(ready.status.success());
    assert!(!String::from_utf8_lossy(&ready.stdout).contains(&source_key));
    db.install_wake_profile(&serde_json::to_vec(&json!({"profile":"single@1","blueprint":"build@1","max_runs":1,"max_delay_seconds":3600,"instruction":"Report the commit."}))?)?;
    let (mut child, addr) = common::start_local(
        common::inbox(tmp.path(), &key)
            .arg("start")
            .env("PORT", "0")
            .env("INBOX_BLUEPRINT_SECRET_BUILD", &source_key),
        "Atomik gateway listening on http://",
    )
    .await?;
    let l = db.listen(
        serde_json::from_value(
            json!({"blueprint":"build@1","wake":"fresh","wake_profile":"single@1","max_events":2}),
        )?,
        &format!("http://{addr}"),
    )?;
    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(3))
        .build()?;
    for (id, status) in [("one", 202), ("two", 410)] {
        let body = serde_json::to_vec(
            &json!({"delivery_id":id,"event":"build.completed","sent_at":SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),"build":{"repository":"example/widget","commit":"abc123","passed":true}}),
        )?;
        let mut mac = Hmac::<Sha256>::new_from_slice(source_key.as_bytes())?;
        mac.update(&body);
        let res = http
            .post(&l.url)
            .header(
                "x-build-signature",
                format!("sha256={}", hex::encode(mac.finalize().into_bytes())),
            )
            .body(body)
            .send()
            .await?;
        assert_eq!(res.status().as_u16(), status);
        if status == 410 {
            assert_eq!(
                serde_json::from_slice::<Value>(&res.bytes().await?)?["code"],
                "wake_budget_exhausted"
            );
        }
    }
    let dash = Dashboard::open(tmp.path().join("inbox.db"), MasterKey::from_hex(&key)?)?;
    assert_eq!(dash.overview()?["active_listeners"], 0);
    assert_eq!(db.list(false)?["listeners"], json!([]));
    assert_eq!(db.get(&l.listener_id)?["status"], "blocked");
    assert_eq!(
        db.last_delivery(&l.listener_id)?["reason"],
        "wake_budget_exhausted"
    );
    assert_eq!(
        dash.connections(serde_json::from_value(json!({"kind":"listeners"}))?)?["items"][0]["blocked_reason"],
        "wake_budget_exhausted"
    );
    db.disable_wake_profile("single@1")?;
    assert_eq!(
        db.get(&l.listener_id)?["blocked_reason"],
        "wake_profile_disabled"
    );
    child.kill().await?;
    Ok(())
}
