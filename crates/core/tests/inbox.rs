use std::{
    path::Path,
    sync::{Arc, Barrier},
    thread,
};

use atomik_core::{
    Delivery, DeliveryHeaders, Error, ListenRequest, MasterKey, Registry, generate_key,
};
use hmac::{Hmac, Mac};
use rusqlite::Connection;
use serde_json::{Value, json};
use sha2::Sha256;
use tempfile::tempdir;

fn open(path: &Path, key: &str) -> Registry {
    Registry::open(path, MasterKey::from_hex(key).unwrap()).unwrap()
}

fn request(args: Value) -> ListenRequest {
    serde_json::from_value(args).unwrap()
}

fn sign(key: &str, body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).unwrap();
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

#[test]
fn github_verifies_exact_bytes_and_deduplicates_after_restart_and_expiry() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("inbox.db");
    let key = generate_key().unwrap();
    let db = open(&path, &key);
    let listener = db.listen(request(json!({
        "blueprint":"github", "params":{"events":["check_suite"]}, "on_event":"Report CI result.",
        "filter":{"repository":"acme/widget","branch":"main","conclusion":"success","action":"completed"}
    })), "http://localhost:8787").unwrap();
    let id = &listener.listener_id;
    let body = br#"{ "repository":{"full_name":"acme/widget"}, "action":"completed", "check_suite":{"head_branch":"main","conclusion":"success"} }"#;
    let secret = listener.secret.as_deref().unwrap();
    let signature = sign(secret, body);
    let headers = |name| DeliveryHeaders {
        github_signature: Some(&signature),
        github_event: Some(name),
        github_delivery: Some("gh-1"),
        ..Default::default()
    };
    assert!(matches!(
        db.deliver(id, headers("check_suite"), b"{}"),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        db.deliver(id, headers("push"), body),
        Ok(Delivery::Skipped)
    ));
    assert_eq!(db.get(id).unwrap()["event_count"], 0);
    let Delivery::Accepted { event_id } = db.deliver(id, headers("check_suite"), body).unwrap()
    else {
        panic!("not accepted")
    };
    drop(db);

    let db = open(&path, &key);
    assert!(
        matches!(db.deliver(id, headers("check_suite"), body), Ok(Delivery::Duplicate { event_id: duplicate }) if duplicate==event_id)
    );
    let new = DeliveryHeaders {
        github_delivery: Some("gh-2"),
        ..headers("check_suite")
    };
    assert!(matches!(db.deliver(id, new, body), Err(Error::Gone)));
    let result = db.get(id).unwrap();
    assert_eq!(result["status"], "expired");
    assert_eq!(result["event_count"], 1);
    assert_eq!(result["events"][0]["dispatch_status"], "held");
    assert_eq!(result["events"][0]["untrusted_summary"]["branch"], "main");
    assert_eq!(
        result["events"][0]["untrusted_payload"]["action"],
        "completed"
    );
    assert!(!result.to_string().contains(secret));
    assert!(!db.logs(id).unwrap().to_string().contains(secret));
    assert!(
        Registry::open(
            &path,
            MasterKey::from_hex(&generate_key().unwrap()).unwrap()
        )
        .is_err()
    );
}

#[test]
fn competing_matches_cannot_consume_the_same_last_slot() {
    let dir = tempdir().unwrap();
    let db = open(&dir.path().join("inbox.db"), &generate_key().unwrap());
    let listener = db
        .listen(
            request(json!({"blueprint":"webhook","on_event":"Record it."})),
            "http://localhost",
        )
        .unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let accepted: usize = thread::scope(|s| {
        let workers: Vec<_> = ["one", "two"]
            .into_iter()
            .map(|delivery_key| {
                let barrier = barrier.clone();
                let db = &db;
                let id = &listener.listener_id;
                let sig = sign(listener.secret.as_deref().unwrap(), b"{}");
                s.spawn(move || {
                    barrier.wait();
                    match db.deliver(
                        id,
                        DeliveryHeaders {
                            signature: Some(&sig),
                            idempotency_key: Some(delivery_key),
                            ..Default::default()
                        },
                        b"{}",
                    ) {
                        Ok(Delivery::Accepted { .. }) => 1,
                        Err(Error::Gone) => 0,
                        other => panic!("unexpected receipt: {other:?}"),
                    }
                })
            })
            .collect();
        workers.into_iter().map(|w| w.join().unwrap()).sum()
    });
    assert_eq!(accepted, 1);
    assert_eq!(
        db.get(&listener.listener_id).unwrap()["events"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn a_failed_job_insert_never_leaves_an_accepted_event() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("inbox.db");
    let db = open(&path, &generate_key().unwrap());
    let l = db.listen(request(json!({"blueprint":"webhook","on_event":"Record","filter":{"$.data.status":"paid"}})), "http://localhost").unwrap();
    let post = |body: &[u8]| {
        db.deliver(
            &l.listener_id,
            DeliveryHeaders {
                signature: Some(&sign(l.secret.as_deref().unwrap(), body)),
                ..Default::default()
            },
            body,
        )
    };
    assert!(matches!(post(b"{}"), Ok(Delivery::Skipped)));
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER fail_job BEFORE INSERT ON jobs BEGIN SELECT RAISE(ABORT,'no job'); END;",
    )
    .unwrap();
    let body = br#"{"data":{"status":"paid"}}"#;
    assert!(matches!(post(body), Err(Error::Database(_))));
    let snapshot = db.get(&l.listener_id).unwrap();
    assert_eq!(snapshot["events"], json!([]));
    assert_eq!(snapshot["event_count"], 0);
    conn.execute_batch("DROP TRIGGER fail_job").unwrap();
    assert!(matches!(post(body), Ok(Delivery::Accepted { .. })));
}

#[test]
fn unsupported_grants_and_wakes_are_not_silently_downgraded() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("inbox.db");
    let db = open(&path, &generate_key().unwrap());
    let args = json!({"blueprint":"webhook","on_event":"Record it."});
    for (field, value) in [
        ("ttl", json!("8d")),
        ("max_events", json!(0)),
        ("allowed_tools", json!(["shell"])),
        ("filter", json!({"*":true})),
    ] {
        let mut bad = args.clone();
        bad[field] = value;
        assert!(matches!(
            db.listen(request(bad), "http://localhost"),
            Err(Error::Invalid(_))
        ));
    }
    let mut bad = args.clone();
    bad["wake"] = json!("resume");
    assert!(serde_json::from_value::<ListenRequest>(bad).is_err());
    let expired = db
        .listen(request(args.clone()), "http://localhost")
        .unwrap();
    let cancelled = db.listen(request(args), "http://localhost").unwrap();
    let conn = Connection::open(path).unwrap();
    conn.execute(
        "UPDATE listeners SET expires_at=unixepoch()-1 WHERE id=?1",
        [&expired.listener_id],
    )
    .unwrap();
    assert_eq!(
        db.cancel(&cancelled.listener_id).unwrap()["status"],
        "cancelled"
    );
    for l in [expired, cancelled] {
        assert!(matches!(
            db.deliver(
                &l.listener_id,
                DeliveryHeaders {
                    signature: Some(&sign(l.secret.as_deref().unwrap(), b"{}")),
                    ..Default::default()
                },
                b"{}"
            ),
            Err(Error::Gone)
        ));
    }
    assert_eq!(db.list(false).unwrap()["listeners"], json!([]));
    assert_eq!(
        db.list(true).unwrap()["listeners"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn only_operator_bound_webhooks_produce_worker_records() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("inbox.db");
    let db = open(&path, &generate_key().unwrap());
    let origin = "http://localhost";
    let source = || serde_json::from_value(json!({"blueprint":"webhook"})).unwrap();
    assert!(matches!(
        db.listen_for("recorder", source(), origin),
        Err(Error::Invalid(_))
    ));
    let token = db.add_consumer("recorder").unwrap();
    assert!(
        serde_json::from_value::<ListenRequest>(json!({
            "blueprint":"webhook", "on_event":"Inspect", "consumer":"recorder"
        }))
        .is_err()
    );
    let listener = db.listen_for("recorder", source(), origin).unwrap();

    // An already-running v1 gateway would try to create a held job here.
    let mut legacy = Connection::open(path).unwrap();
    let tx = legacy.transaction().unwrap();
    tx.execute(
        "INSERT INTO events(id,listener_id,payload) VALUES ('old-write',?1,'{}')",
        [&listener.listener_id],
    )
    .unwrap();
    assert!(
        tx.execute(
            "INSERT INTO jobs(event_id,status) VALUES ('old-write','held')",
            []
        )
        .is_err()
    );
    tx.rollback().unwrap();

    let body = br#"{"private":"not for the worker"}"#;
    let delivery = db
        .deliver(
            &listener.listener_id,
            DeliveryHeaders {
                signature: Some(&sign(listener.secret.as_deref().unwrap(), body)),
                ..Default::default()
            },
            body,
        )
        .unwrap();
    let Delivery::Accepted { event_id } = delivery else {
        panic!("expected verified match")
    };
    let claim = db
        .authorize_worker(&token)
        .unwrap()
        .try_claim(30)
        .unwrap()
        .unwrap();
    assert_eq!(claim.record.event_id, event_id);
    assert_eq!(
        serde_json::to_value(claim.record.data).unwrap(),
        json!({"type":"webhook"})
    );
    assert!(claim.record.delivery_id.is_none());
}
