use atomik_core::{
    ActivityQuery, AttemptResult, ConnectionQuery, Dashboard, Delivery, DeliveryHeaders, Error,
    MasterKey, Registry, generate_key,
};
use atomik_worker::{AckRequest, PublishRequest};
use hmac::{Hmac, Mac};
use rusqlite::Connection;
use serde_json::{Value, json};
use sha2::Sha256;

const DESTINATION: &[u8] = include_bytes!("../../../examples/destinations/build-status.json");
const SOURCE: &[u8] = include_bytes!("../../../examples/blueprints/build.json");

fn sign(key: &str, body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).unwrap();
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

fn activity(query: Value) -> ActivityQuery {
    serde_json::from_value(query).unwrap()
}

fn connections(query: Value) -> ConnectionQuery {
    serde_json::from_value(query).unwrap()
}

#[test]
fn listener_filters_distinguish_a_final_match_from_a_timeout() -> atomik_core::Result<()> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("inbox.db");
    let key = MasterKey::from_hex(&generate_key()?)?;
    let db = Registry::open(&path, key.clone())?;
    let matched_once = |max| -> atomik_core::Result<String> {
        let listener = db.listen(
            serde_json::from_value(
                json!({"blueprint":"webhook","on_event":"Inspect","max_events":max}),
            )
            .unwrap(),
            "http://localhost",
        )?;
        let signature = sign(&db.setup_secret(&listener.listener_id)?, b"{}");
        assert!(matches!(
            db.deliver(
                &listener.listener_id,
                DeliveryHeaders {
                    signature: Some(&signature),
                    ..Default::default()
                },
                b"{}"
            )?,
            Delivery::Accepted { .. }
        ));
        Ok(listener.listener_id)
    };
    let full = matched_once(1)?;
    let partial = matched_once(2)?;
    Connection::open(&path)?.execute("UPDATE listeners SET expires_at=unixepoch()-1", [])?;

    let dashboard = Dashboard::open(&path, key)?;
    assert_eq!(dashboard.overview()?["active_listeners"], 0);
    let sources = dashboard.connections(connections(json!({"kind":"sources","q":"webhook"})))?;
    assert_eq!(sources["items"][0]["listeners"], 2);
    assert_eq!(sources["items"][0]["active_listeners"], 0);
    // The dashboard observes the elapsed TTL without writing its audit entry.
    assert_eq!(db.cancel(&partial)?["status"], "expired");
    for (id, status, action) in [
        (&full, "fulfilled", "listener.fulfilled"),
        (&partial, "expired", "listener.expired"),
    ] {
        assert_eq!(db.get(id)?["status"], status);
        assert_eq!(db.logs(id)?[0]["action"], action);
        let routes = dashboard.connections(connections(json!({"q":id})))?;
        assert_eq!(routes["items"][0]["status"], status);
        let filtered = dashboard.activity(activity(json!({"status":action})))?;
        let items = filtered["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["listener_id"], id.as_str());
        assert_eq!(items[0]["status"], action);
    }
    Ok(())
}

#[test]
fn observes_real_handoffs_replies_and_failures_without_exposing_payloads() -> atomik_core::Result<()>
{
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("inbox.db");
    let key = generate_key()?;
    let db = Registry::open(&path, MasterKey::from_hex(&key)?)?;
    let worker_token = db.add_consumer("reporter")?;
    let worker = db.authorize_worker(&worker_token)?;
    db.install_destination(DESTINATION)?;
    db.grant_publish("reporter", "build-status@1")?;
    let listener = db.listen_for(
        "reporter",
        serde_json::from_value(
            json!({"blueprint":"github","params":{"events":["check_suite"]},
            "filter":{"action":"completed"}}),
        )
        .unwrap(),
        "http://localhost",
    )?;
    let body = br#"{"action":"completed","repository":{"full_name":"<img src=x onerror=alert(1)>"},"raw_marker":"PRIVATE_RAW_BODY","check_suite":{"head_sha":"abc123"}}"#;
    let signature = sign(listener.secret.as_deref().unwrap(), body);
    let headers = |signature| DeliveryHeaders {
        github_signature: Some(signature),
        github_delivery: Some("delivery-1"),
        github_event: Some("check_suite"),
        ..Default::default()
    };
    assert!(matches!(
        db.deliver(&listener.listener_id, headers("sha256=bad"), body),
        Err(Error::Unauthorized)
    ));
    let Delivery::Accepted { event_id } =
        db.deliver(&listener.listener_id, headers(&signature), body)?
    else {
        panic!("expected an accepted event");
    };
    let claim = worker.try_claim(60)?.unwrap();
    let publish = |key: &str| -> PublishRequest {
        serde_json::from_value(json!({"destination":"build-status@1","idempotency_key":key,
            "fields":{"commit":"PRIVATE_OUTBOUND_BODY","passed":true}}))
        .unwrap()
    };
    let reply = worker.acknowledge_and_publish(
        &AckRequest {
            event_id: event_id.clone(),
            claim_token: claim.claim_token,
        },
        &publish("reply"),
    )?;
    let sent = db.next_send()?.unwrap();
    assert_eq!(sent.message_id, reply.message_id);
    assert!(db.finish_send(&sent, AttemptResult::Http(204))?);
    let failed = worker.publish(&publish("fail"))?;
    let send = db.next_send()?.unwrap();
    assert!(db.finish_send(&send, AttemptResult::NotConfigured)?);
    let retry = worker.publish(&publish("retry"))?;
    let send = db.next_send()?.unwrap();
    assert!(db.finish_send(&send, AttemptResult::Transport)?);

    let dashboard = Dashboard::open(&path, MasterKey::from_hex(&key)?)?;
    let overview = dashboard.overview()?;
    assert_eq!(overview["events"], 1);
    assert_eq!(overview["rejected_24h"], 1);
    assert_eq!(overview["outbound_accepted"], 1);
    assert_eq!(overview["outbound_failed"], 1);
    assert_eq!(overview["outbound_retrying"], 1);

    let event = dashboard.event(&event_id)?;
    assert_eq!(event["dispatch_status"], "acknowledged");
    assert_eq!(event["delivery"]["consumer"], "reporter");
    assert_eq!(
        event["untrusted_summary"]["repository"],
        "<img src=x onerror=alert(1)>"
    );
    assert_eq!(event["related_message"]["message_id"], reply.message_id);
    let actions: Vec<_> = event["timeline"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["action"].as_str().unwrap())
        .collect();
    assert_eq!(
        actions,
        ["event.matched", "worker.claimed", "worker.acknowledged"]
    );
    assert_eq!(dashboard.message(&reply.message_id)?["state"], "delivered");
    assert_eq!(dashboard.message(&reply.message_id)?["http_status"], 204);
    assert_eq!(
        dashboard.message(&failed.message_id)?["last_result"],
        "signing_key_unavailable"
    );
    assert_eq!(dashboard.message(&retry.message_id)?["state"], "queued");

    let destination = dashboard.connections(connections(json!({"kind":"destinations"})))?;
    assert_eq!(destination["items"][0]["producers"], json!(["reporter"]));
    assert_eq!(destination["items"][0]["failed"], 1);
    assert_eq!(destination["items"][0]["fields"]["passed"], "boolean");
    let listener_view = dashboard.connections(connections(
        json!({"kind":"listeners","q":listener.listener_id}),
    ))?;
    assert_eq!(listener_view["items"][0]["events"], json!(["check_suite"]));
    assert_eq!(listener_view["items"][0]["filter"]["action"], "completed");
    let rejected = dashboard.activity(activity(
        json!({"direction":"incoming","status":"event.rejected","period":"24h"}),
    ))?;
    assert_eq!(rejected["items"].as_array().unwrap().len(), 1);
    assert!(rejected["items"][0]["event_id"].is_null());
    let outgoing = dashboard.activity(activity(
        json!({"direction":"outgoing","q":"build-status@1"}),
    ))?;
    assert_eq!(outgoing["items"].as_array().unwrap().len(), 3);

    let output = format!("{event}{destination}{listener_view}{rejected}{outgoing}");
    for private in [
        "PRIVATE_RAW_BODY",
        "PRIVATE_OUTBOUND_BODY",
        listener.secret.as_deref().unwrap(),
        worker_token.as_str(),
        "secret_ref",
    ] {
        assert!(!output.contains(private), "dashboard exposed {private}");
    }
    assert!(matches!(dashboard.event("missing"), Err(Error::NotFound)));
    assert!(matches!(
        dashboard.message("missing"),
        Err(Error::MessageNotFound)
    ));
    let raw = Connection::open(&path)?;
    for _ in 0..101 {
        raw.execute(
            "INSERT INTO audit(listener_id,action,event_id) VALUES (?1,'worker.claimed',?2)",
            (&listener.listener_id, &event_id),
        )?;
    }
    let long_history = dashboard.event(&event_id)?;
    assert_eq!(long_history["timeline_truncated"], true);
    assert_eq!(long_history["timeline"].as_array().unwrap().len(), 100);
    assert_eq!(
        dashboard.activity(activity(json!({"q":event_id})))?["has_more"],
        true
    );
    Ok(())
}

#[test]
fn reads_effective_expiry_and_blocked_work_without_modifying_registry() -> atomik_core::Result<()> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("inbox.db");
    let key = generate_key()?;
    let db = Registry::open(&path, MasterKey::from_hex(&key)?)?;
    db.install_blueprint(SOURCE)?;
    db.add_consumer("worker")?;
    let blocked = db.listen_for(
        "worker",
        serde_json::from_value(json!({"blueprint":"build@1","max_events":2})).unwrap(),
        "http://localhost",
    )?;
    let expired = db.listen(
        serde_json::from_value(json!({"blueprint":"webhook","on_event":"Inspect"})).unwrap(),
        "http://localhost",
    )?;
    let raw = Connection::open(&path)?;
    raw.execute(
        "INSERT INTO events(id,listener_id,payload) VALUES ('evt_blocked',?1,'null')",
        [&blocked.listener_id],
    )?;
    raw.execute(
        "INSERT INTO jobs(event_id,consumer,status,record) VALUES ('evt_blocked','worker','pending','{}')",
        [],
    )?;
    db.disable_blueprint("build@1")?;
    raw.execute(
        "UPDATE jobs SET status='leased',lease_until_ms=0,claim_digest=zeroblob(32) WHERE event_id='evt_blocked'",
        [],
    )?;
    raw.execute(
        "UPDATE listeners SET expires_at=unixepoch()-1 WHERE id=?1",
        [&expired.listener_id],
    )?;
    let before: i64 = raw.query_row("SELECT count(*) FROM audit", [], |r| r.get(0))?;
    let dashboard = Dashboard::open(&path, MasterKey::from_hex(&key)?)?;
    let overview = dashboard.overview()?;
    assert_eq!(overview["active_listeners"], 0);
    assert_eq!(overview["blocked_jobs"], 1);
    assert_eq!(overview["waiting_jobs"], 0);
    let blocked_event = dashboard.event("evt_blocked")?;
    assert_eq!(blocked_event["lease_expired"], true);
    assert_eq!(blocked_event["source_enabled"], false);
    let list = dashboard.connections(connections(
        json!({"kind":"listeners","q":expired.listener_id}),
    ))?;
    assert_eq!(list["items"][0]["status"], "expired");
    let sources = dashboard.connections(connections(json!({"kind":"sources","q":"build@1"})))?;
    assert_eq!(sources["items"][0]["enabled"], false);
    assert_eq!(
        sources["items"][0]["contract"]["events"],
        json!(["build.completed"])
    );
    assert_eq!(sources["items"][0]["contract"]["max_age_seconds"], 300);
    assert_eq!(
        sources["items"][0]["contract"]["verification"],
        "hmac-sha256"
    );
    assert_eq!(
        sources["items"][0]["contract"]["fields"][0]["equals"],
        "example/widget"
    );
    assert!(!sources.to_string().contains("secret_ref"));
    assert_eq!(
        raw.query_row(
            "SELECT status FROM listeners WHERE id=?1",
            [&expired.listener_id],
            |r| r.get::<_, String>(0)
        )?,
        "active"
    );
    assert_eq!(
        raw.query_row("SELECT count(*) FROM audit", [], |r| r.get::<_, i64>(0))?,
        before
    );
    Ok(())
}

#[test]
fn paginates_filters_and_refuses_uninitialized_or_wrong_key_registries() -> atomik_core::Result<()>
{
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("inbox.db");
    let key = generate_key()?;
    assert!(Dashboard::open(&path, MasterKey::from_hex(&key)?).is_err());
    assert!(!path.exists());
    let db = Registry::open(&path, MasterKey::from_hex(&key)?)?;
    for _ in 0..35 {
        db.listen(
            serde_json::from_value(json!({"blueprint":"webhook","on_event":"Inspect"})).unwrap(),
            "http://localhost",
        )?;
    }
    assert!(Dashboard::open(&path, MasterKey::from_hex(&generate_key()?)?).is_err());
    let dashboard = Dashboard::open(&path, MasterKey::from_hex(&key)?)?;
    let first = dashboard.activity(activity(json!({"status":"listener.created"})))?;
    let second = dashboard.activity(activity(json!({"status":"listener.created","offset":30})))?;
    assert_eq!(first["items"].as_array().unwrap().len(), 30);
    assert_eq!(first["has_more"], true);
    assert_eq!(second["items"].as_array().unwrap().len(), 5);
    assert_eq!(second["has_more"], false);
    let raw = Connection::open(&path)?;
    raw.execute(
        "UPDATE audit SET at=unixepoch()-604801 WHERE rowid=(SELECT min(rowid) FROM audit)",
        [],
    )?;
    let week = dashboard.activity(activity(json!({"period":"7d","offset":30})))?;
    assert_eq!(week["items"].as_array().unwrap().len(), 4);
    assert_eq!(
        dashboard.activity(activity(json!({"q":"%"})))?["items"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    let first_connections = dashboard.connections(connections(json!({"kind":"listeners"})))?;
    let next_connections =
        dashboard.connections(connections(json!({"kind":"listeners","offset":30})))?;
    assert_eq!(first_connections["has_more"], true);
    assert_eq!(next_connections["items"].as_array().unwrap().len(), 5);
    assert!(matches!(
        dashboard.activity(activity(json!({"q":"x".repeat(129)}))),
        Err(Error::Invalid(_))
    ));
    raw.execute("UPDATE registry_key SET tag=zeroblob(32)", [])?;
    assert!(matches!(
        dashboard.overview(),
        Err(Error::Invalid(
            "INBOX_MASTER_KEY does not match this registry"
        ))
    ));
    raw.pragma_update(None, "user_version", 4)?;
    assert!(Dashboard::open(&path, MasterKey::from_hex(&key)?).is_err());
    assert!(matches!(dashboard.overview(), Err(Error::Invalid(_))));
    assert_eq!(
        raw.query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))?,
        4
    );
    Ok(())
}
