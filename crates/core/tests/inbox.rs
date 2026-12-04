use std::{
    path::Path,
    sync::{Arc, Barrier},
    thread,
};

use atomik_core::{
    Delivery, DeliveryHeaders, Error, ListenRequest, ManualSubscription, MasterKey, Registry,
    generate_key,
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
fn builtin_agent_receipts_and_discovery_do_not_disclose_credentials() {
    let dir = tempdir().unwrap();
    let key = generate_key().unwrap();
    let db = open(&dir.path().join("inbox.db"), &key);
    let other = open(&dir.path().join("other.db"), &key);
    for (blueprint, events) in [("github", json!(["push"])), ("webhook", json!([]))] {
        let listener = db
            .listen(
                request(
                    json!({"blueprint":blueprint,"params":{"events":events},"on_event":"Inspect"}),
                ),
                "http://localhost",
            )
            .unwrap();
        let id = &listener.listener_id;
        // Even a well-formed ID and the same master key aren't enough without the row.
        assert!(matches!(other.setup_secret(id), Err(Error::NotFound)));
        let secret = db.setup_secret(id).unwrap();
        let receipt = serde_json::to_value(&listener).unwrap();
        assert!(receipt.get("secret").is_none());
        let hint = receipt["setup_hint"].as_str().unwrap();
        assert!(hint.contains(&format!("inbox setup {id}")));
        assert!(hint.contains("human") && hint.contains("private"));
        for output in [
            receipt,
            db.list(false).unwrap(),
            db.get(id).unwrap(),
            db.describe_blueprint(blueprint.into()).unwrap(),
        ] {
            let text = output.to_string();
            assert!(!text.contains(&secret) && !text.contains("whsec_") && !text.contains(&key));
        }
    }
}

#[test]
fn manual_subscription_holds_a_signed_github_issue_without_a_consumer() {
    let dir = tempdir().unwrap();
    let db = open(&dir.path().join("inbox.db"), &generate_key().unwrap());
    let source = serde_json::from_value(json!({
        "blueprint":"github", "params":{"events":["issues"]}, "ttl":"2h", "max_events":2,
        "filter":{"action":"opened","repository":"example/widget"}
    }))
    .unwrap();
    let listener = db.listen_manual(source, "http://localhost").unwrap();
    assert_eq!(listener.wake, "manual");
    let id = &listener.listener_id;
    let body = include_bytes!("../../cli/tests/fixtures/issues.opened.json");
    let signature = sign(&db.setup_secret(id).unwrap(), body);
    let headers = |event| DeliveryHeaders {
        github_signature: Some(&signature),
        github_delivery: Some("gh-manual-1"),
        github_event: Some(event),
        ..Default::default()
    };
    assert!(matches!(
        db.deliver(id, headers("issues"), b"{}"),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        db.deliver(id, headers("push"), body),
        Ok(Delivery::Skipped)
    ));
    let Delivery::Accepted { event_id } = db.deliver(id, headers("issues"), body).unwrap() else {
        panic!("expected matching issue")
    };
    let details = db.get(id).unwrap();
    assert_eq!(details["delivery"], json!({"mode":"manual"}));
    assert_eq!(
        details["configuration"]["on_event"],
        "Review matching events in the inbox."
    );
    assert_eq!(details["event_count"], 1);
    assert_eq!(details["max_events"], 2);
    let event = &details["events"][0];
    assert_eq!(event["event_id"], event_id);
    assert_eq!(event["dispatch_status"], "held");
    assert_eq!(event["untrusted_payload"]["issue"]["number"], 17);
}

#[test]
fn manual_subscription_rejects_queue_wake_and_unknown_fields() {
    for (field, value) in [
        ("consumer", json!("recorder")),
        ("delivery", json!({"mode":"worker","consumer":"recorder"})),
        ("wake", json!("fresh")),
        ("wake", json!("Manual")),
        ("wake", Value::Null),
        ("wake", json!({"manual":null})),
        ("wake_profile", json!("build-summary@1")),
        ("wake_profile", Value::Null),
        ("allowed_tools", json!(["shell"])),
        ("allowed_tools", json!([])),
        ("max_event", json!(2)),
        ("params", json!({"consumer":"recorder"})),
        ("on_event", Value::Null),
    ] {
        let mut input = json!({"blueprint":"webhook"});
        input[field] = value;
        assert!(
            serde_json::from_value::<ManualSubscription>(input).is_err(),
            "{field}"
        );
    }
    assert!(
        serde_json::from_str::<ManualSubscription>(
            r#"{"blueprint":"webhook","wake":"fresh","wake":"manual"}"#
        )
        .is_err()
    );
}

#[test]
fn manual_subscription_preserves_the_note_and_enforces_listener_limits() {
    let dir = tempdir().unwrap();
    let db = open(&dir.path().join("inbox.db"), &generate_key().unwrap());
    let base =
        json!({"blueprint":"webhook","on_event":"Review the release receipt.","wake":"manual"});
    let listen =
        |input| db.listen_manual(serde_json::from_value(input).unwrap(), "http://localhost");
    for (field, value) in [
        ("on_event", json!("  ")),
        ("on_event", json!("x".repeat(4097))),
        ("ttl", json!("8d")),
        ("max_events", json!(101)),
        ("filter", json!({"unknown":true})),
        ("params", json!({"events":["issues"]})),
    ] {
        let mut input = base.clone();
        input[field] = value;
        assert!(matches!(listen(input), Err(Error::Invalid(_))), "{field}");
    }
    let created = listen(base).unwrap();
    assert_eq!(
        db.get(&created.listener_id).unwrap()["configuration"]["on_event"],
        "Review the release receipt."
    );
}

#[test]
fn last_delivery_selects_the_latest_attempt_without_exposing_its_inputs() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("inbox.db");
    let key = generate_key().unwrap();
    let db = open(&path, &key);
    let raw = Connection::open(&path).unwrap();
    // Force every audit timestamp to tie, including cancellation after a match.
    raw.execute_batch("CREATE TRIGGER tie_at AFTER INSERT ON audit BEGIN UPDATE audit SET at=0 WHERE rowid=NEW.rowid; END").unwrap();
    let l = db
        .listen(
            request(json!({
                "blueprint":"github", "params":{"events":["issues"]}, "filter":{"action":"opened"},
                "max_events":2, "on_event":"PRIVATE_INSTRUCTION"
            })),
            "http://localhost",
        )
        .unwrap();
    let id = &l.listener_id;
    let operator_key = db.setup_secret(id).unwrap();
    let secret = operator_key.as_str();
    let body = br#"{"action":"opened","repository":{"full_name":"PRIVATE_REPO"},"PRIVATE_FIELD":"PRIVATE_BODY"}"#;
    let signature = sign(secret, body);
    let headers = |event, key| DeliveryHeaders {
        github_signature: Some(&signature),
        github_event: Some(event),
        github_delivery: Some(key),
        ..Default::default()
    };
    let check = |status: &str, outcome: &str, reason: &str, event_id: Option<&str>| {
        let last = db.last_delivery(id).unwrap();
        assert_eq!(last["listener_id"], *id);
        assert_eq!(last["status"], status);
        assert_eq!(last["outcome"], outcome);
        assert_eq!(last["reason"], reason);
        assert_eq!(last["event_id"], json!(event_id));
        assert_eq!(
            last["at"],
            json!((outcome != "no_delivery").then_some("1970-01-01T00:00:00Z"))
        );
        assert!(!last["remediation"].as_str().unwrap().is_empty());
        let output = last.to_string();
        for private in ["PRIVATE_", secret, &signature, &key] {
            assert!(!output.contains(private));
        }
    };
    assert!(matches!(
        db.last_delivery("PRIVATE_UNKNOWN"),
        Err(Error::NotFound)
    ));
    check("active", "no_delivery", "no_recorded_attempt", None);

    let Delivery::Accepted { event_id } = db
        .deliver(id, headers("issues", "PRIVATE_KEY"), body)
        .unwrap()
    else {
        panic!("expected match")
    };
    check("active", "accepted", "matched", Some(&event_id));
    assert!(matches!(
        db.deliver(id, headers("PRIVATE_EVENT", "PRIVATE_OTHER_KEY"), body),
        Ok(Delivery::Skipped)
    ));
    check("active", "skipped", "policy_mismatch", None);
    let invalid = DeliveryHeaders {
        github_signature: Some("PRIVATE_SIGNATURE"),
        ..headers("issues", "PRIVATE_KEY")
    };
    assert!(matches!(
        db.deliver(id, invalid, body),
        Err(Error::Unauthorized)
    ));
    check("active", "rejected", "invalid_signature", None);
    assert!(matches!(
        db.deliver_with_headers(id, |_| Err(Error::Invalid("PRIVATE_HEADER_ERROR")), body),
        Err(Error::Invalid(_))
    ));
    check("active", "rejected", "invalid_headers", None);
    let invalid_json = b"PRIVATE_NOT_JSON";
    let signed = sign(secret, invalid_json);
    let invalid = DeliveryHeaders {
        github_signature: Some(&signed),
        ..headers("issues", "PRIVATE_OTHER_KEY")
    };
    assert!(matches!(
        db.deliver(id, invalid, invalid_json),
        Err(Error::Invalid(_))
    ));
    check("active", "rejected", "invalid_json", None);

    db.cancel(id).unwrap();
    check("cancelled", "rejected", "invalid_json", None);
    assert!(matches!(
        db.deliver(id, headers("issues", "PRIVATE_KEY"), body),
        Ok(Delivery::Duplicate { .. })
    ));
    check(
        "cancelled",
        "duplicate",
        "already_accepted",
        Some(&event_id),
    );
    raw.execute("UPDATE listeners SET expires_at=0 WHERE id=?1", [id])
        .unwrap();
    assert!(matches!(
        db.deliver(id, headers("issues", "PRIVATE_OTHER_KEY"), body),
        Err(Error::Gone)
    ));
    check("cancelled", "inactive", "listener_cancelled", None);
}

#[test]
fn last_delivery_does_not_guess_at_missing_history() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("inbox.db");
    let key = generate_key().unwrap();
    let db = open(&path, &key);
    let listen = || {
        db.listen(
            request(json!({"blueprint":"webhook","on_event":"Inspect"})),
            "http://localhost",
        )
        .unwrap()
    };
    let l = listen();
    let untouched = listen();
    let id = &l.listener_id;
    assert!(matches!(
        db.deliver(id, DeliveryHeaders::default(), b"{}"),
        Err(Error::Unauthorized)
    ));
    let raw = Connection::open(&path).unwrap();
    // Reopen a registry with just the generic audit actions old gateways wrote.
    raw.execute_batch("ALTER TABLE audit DROP COLUMN delivery_reason")
        .unwrap();
    let db = open(&path, &key);
    let last = db.last_delivery(id).unwrap();
    assert_eq!(last["outcome"], "rejected");
    assert_eq!(last["reason"], "unknown");
    raw.execute("UPDATE audit SET delivery_reason='PRIVATE_UNRECOGNIZED_CAUSE' WHERE action='event.rejected'", []).unwrap();
    let last = db.last_delivery(id).unwrap();
    assert_eq!(last["reason"], "unknown");
    assert!(!last.to_string().contains("PRIVATE_"));
    // An old duplicate or inactive delivery committed only event.received.
    raw.execute(
        "INSERT INTO audit(listener_id,action) VALUES (?1,'event.received')",
        [id],
    )
    .unwrap();
    db.cancel(id).unwrap();
    let last = db.last_delivery(id).unwrap();
    assert_eq!(last["status"], "cancelled");
    assert_eq!(last["outcome"], "unknown");
    assert_eq!(last["reason"], "unknown");
    db.cancel(&untouched.listener_id).unwrap();
    let none = db.last_delivery(&untouched.listener_id).unwrap();
    assert_eq!(none["status"], "cancelled");
    assert_eq!(none["outcome"], "no_delivery");
    assert!(none["at"].is_null());
}

#[test]
fn last_delivery_coalesces_rate_limited_spam_until_another_attempt_gets_through() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("inbox.db");
    let db = open(&path, &generate_key().unwrap());
    let l = db
        .listen(
            request(json!({"blueprint":"webhook","on_event":"Inspect"})),
            "http://localhost",
        )
        .unwrap();
    let id = &l.listener_id;
    let raw = Connection::open(&path).unwrap();
    let rows = || {
        raw.query_row(
            "SELECT count(*) FROM audit WHERE listener_id=?1",
            [id],
            |r| r.get::<_, i64>(0),
        )
        .unwrap()
    };
    let post = || db.deliver(id, DeliveryHeaders::default(), b"{}");
    let (mut consecutive, mut first_size) = (0, 0);
    // If the wall clock crosses a minute boundary, fill the new window instead.
    for _ in 0..100 {
        match post() {
            Err(Error::Unauthorized) => consecutive = 0,
            Err(Error::RateLimited) => {
                if consecutive == 0 {
                    first_size = rows();
                }
                consecutive += 1;
                if consecutive == 10 {
                    break;
                }
            }
            other => panic!("unexpected receipt: {other:?}"),
        }
    }
    assert_eq!(consecutive, 10);
    assert_eq!(rows(), first_size);
    assert_eq!(db.last_delivery(id).unwrap()["outcome"], "rate_limited");
    raw.execute("UPDATE listeners SET rate_window=0 WHERE id=?1", [id])
        .unwrap();
    assert!(matches!(post(), Err(Error::Unauthorized)));
    assert_eq!(db.last_delivery(id).unwrap()["outcome"], "rejected");
}

#[test]
fn github_verifies_exact_bytes_and_deduplicates_after_restart_and_fulfillment() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("inbox.db");
    let key = generate_key().unwrap();
    let db = open(&path, &key);
    db.listen(request(json!({
        "blueprint":"github", "params":{"events":["check_suite"]}, "on_event":"Report CI result.",
        "filter":{"repository":"acme/widget","branch":"main","conclusion":"success","action":"completed"}
    })), "http://localhost:8787").unwrap();
    // Lost receipt: rediscover the ID without it and configure the sender after restart.
    drop(db);
    let db = open(&path, &key);
    let active = db.list(false).unwrap();
    let id = active["listeners"][0]["listener_id"].as_str().unwrap();
    let body = br#"{ "repository":{"full_name":"acme/widget"}, "action":"completed", "check_suite":{"head_branch":"main","conclusion":"success"} }"#;
    let secret = db.setup_secret(id).unwrap();
    let signature = sign(&secret, body);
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
    assert!(matches!(db.setup_secret(id), Err(Error::Gone)));
    let last = db.last_delivery(id).unwrap();
    assert_eq!(last["status"], "fulfilled");
    assert_eq!(last["outcome"], "accepted");
    // A known delivery key must not reveal the original receipt without a valid signature.
    assert!(matches!(
        db.deliver(id, headers("check_suite"), b"{}"),
        Err(Error::Unauthorized)
    ));
    assert!(
        matches!(db.deliver(id, headers("check_suite"), body), Ok(Delivery::Duplicate { event_id: duplicate }) if duplicate==event_id)
    );
    let new = DeliveryHeaders {
        github_delivery: Some("gh-2"),
        ..headers("check_suite")
    };
    assert!(matches!(db.deliver(id, new, body), Err(Error::Gone)));
    assert_eq!(db.last_delivery(id).unwrap()["reason"], "listener_expired");
    let result = db.get(id).unwrap();
    assert_eq!(result["status"], "fulfilled");
    assert_eq!(result["event_count"], 1);
    assert_eq!(result["events"][0]["dispatch_status"], "held");
    assert_eq!(result["events"][0]["untrusted_summary"]["branch"], "main");
    assert_eq!(
        result["events"][0]["untrusted_payload"]["action"],
        "completed"
    );
    assert!(!result.to_string().contains(&secret));
    assert!(!db.logs(id).unwrap().to_string().contains(&secret));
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
    let secret = db.setup_secret(&listener.listener_id).unwrap();
    let accepted: usize = thread::scope(|s| {
        let workers: Vec<_> = ["one", "two"]
            .into_iter()
            .map(|delivery_key| {
                let barrier = barrier.clone();
                let db = &db;
                let id = &listener.listener_id;
                let sig = sign(&secret, b"{}");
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
    let secret = db.setup_secret(&l.listener_id).unwrap();
    let post = |body: &[u8]| {
        db.deliver(
            &l.listener_id,
            DeliveryHeaders {
                signature: Some(&sign(&secret, body)),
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
    let signed = [&expired, &cancelled].map(|l| {
        (
            &l.listener_id,
            sign(&db.setup_secret(&l.listener_id).unwrap(), b"{}"),
        )
    });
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
    for (id, signature) in signed {
        assert!(matches!(db.setup_secret(id), Err(Error::Gone)));
        assert!(matches!(
            db.deliver(
                id,
                DeliveryHeaders {
                    signature: Some(&signature),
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
    let worker_receipt = serde_json::to_value(&listener).unwrap();
    assert!(
        worker_receipt["secret"].as_str()
            == Some(db.setup_secret(&listener.listener_id).unwrap().as_str())
    );
    assert_eq!(
        worker_receipt["delivery"],
        json!({"mode":"worker","consumer":"recorder"})
    );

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

#[test]
fn inspection_and_ingress_enforce_separate_byte_limits() {
    let dir = tempdir().unwrap();
    let db = open(&dir.path().join("inbox.db"), &generate_key().unwrap());
    let l = db
        .listen(
            request(json!({"blueprint":"webhook","on_event":"Inspect","max_events":4})),
            "http://localhost",
        )
        .unwrap();
    let body = |bytes| {
        let n = bytes - br#"{"note":""}"#.len();
        let note = "\u{00e9}".repeat(n / 2) + &"x".repeat(n % 2);
        serde_json::to_vec(&json!({"note":note})).unwrap()
    };
    let secret = db.setup_secret(&l.listener_id).unwrap();
    let post = |body: &[u8]| {
        db.deliver(
            &l.listener_id,
            DeliveryHeaders {
                signature: Some(&sign(&secret, body)),
                ..Default::default()
            },
            body,
        )
    };

    for (size, omitted) in [(4096, false), (4097, true), (256 * 1024, true)] {
        let raw = body(size);
        assert_eq!(raw.len(), size);
        assert!(matches!(post(&raw), Ok(Delivery::Accepted { .. })));
        let inspected = db.get(&l.listener_id).unwrap();
        let event = &inspected["events"][0];
        assert_eq!(event["payload_omitted"], omitted);
        assert_eq!(
            event["untrusted_payload"],
            if omitted {
                Value::Null
            } else {
                serde_json::from_slice(&raw).unwrap()
            }
        );
    }
    assert!(matches!(post(&body(256 * 1024 + 1)), Err(Error::TooLarge)));
    assert_eq!(db.get(&l.listener_id).unwrap()["event_count"], 3);
}

#[test]
fn rotating_a_lost_bearer_preserves_the_queue_binding_and_live_lease() -> atomik_core::Result<()> {
    let dir = tempdir().unwrap();
    let path = dir.path().join("inbox.db");
    let key = generate_key()?;
    let db = open(&path, &key);
    let token = db.add_consumer("recorder")?;
    let old = db.authorize_worker(&token)?;
    let listener = db.listen_for(
        "recorder",
        serde_json::from_value(json!({"blueprint":"webhook","max_events":3})).unwrap(),
        "http://localhost",
    )?;
    let signature = sign(listener.secret.as_deref().unwrap(), b"{}");
    let post = |key| -> atomik_core::Result<String> {
        match db.deliver(
            &listener.listener_id,
            DeliveryHeaders {
                signature: Some(&signature),
                idempotency_key: Some(key),
                ..Default::default()
            },
            b"{}",
        )? {
            Delivery::Accepted { event_id } => Ok(event_id),
            other => panic!("expected a new event, got {other:?}"),
        }
    };
    let leased = post("first")?;
    let claim = old.try_claim(60)?.unwrap();
    assert_eq!(claim.record.event_id, leased);
    assert!(old.try_claim(60)?.is_none()); // A long poll retains this handle between attempts.
    let pending = post("second")?;

    // The operator has only the worker's name, not the lost bearer.
    let replacement = open(&path, &key).rotate_consumer("recorder")?;
    assert!(matches!(
        db.authorize_worker(&token),
        Err(Error::WorkerUnauthorized)
    ));
    assert!(matches!(old.try_claim(60), Err(Error::WorkerUnauthorized)));
    assert!(matches!(
        old.acknowledge(&leased, &claim.claim_token),
        Err(Error::WorkerUnauthorized)
    ));

    let fresh = db.authorize_worker(&replacement)?;
    let next = fresh.try_claim(60)?.unwrap();
    assert_eq!(next.record.event_id, pending);
    fresh.acknowledge(&leased, &claim.claim_token)?;
    fresh.acknowledge(&pending, &next.claim_token)?;
    assert!(fresh.try_claim(60)?.is_none());
    assert!(matches!(old.try_claim(60), Err(Error::WorkerUnauthorized)));
    let after = post("third")?;
    assert_eq!(fresh.try_claim(60)?.unwrap().record.event_id, after);
    Ok(())
}

#[test]
fn cancelling_a_listener_preserves_accepted_work_but_not_an_expired_lease() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("inbox.db");
    let db = open(&path, &generate_key().unwrap());
    let worker = db
        .authorize_worker(&db.add_consumer("reader").unwrap())
        .unwrap();
    let listener = db
        .listen_for(
            "reader",
            serde_json::from_value(json!({
                "blueprint":"webhook","max_events":2
            }))
            .unwrap(),
            "http://localhost",
        )
        .unwrap();
    let signature = sign(listener.secret.as_deref().unwrap(), b"{}");
    let post = |key| {
        db.deliver(
            &listener.listener_id,
            DeliveryHeaders {
                signature: Some(&signature),
                idempotency_key: Some(key),
                ..Default::default()
            },
            b"{}",
        )
    };
    let Delivery::Accepted { event_id } = post("first").unwrap() else {
        panic!("expected match")
    };
    db.cancel(&listener.listener_id).unwrap();
    assert!(matches!(post("first"), Ok(Delivery::Duplicate { event_id: id }) if id == event_id));
    assert!(matches!(post("second"), Err(Error::Gone)));

    let first = worker.try_claim(60).unwrap().unwrap();
    assert_eq!(first.record.event_id, event_id);
    assert!(worker.try_claim(60).unwrap().is_none());
    // Move just this lease into the past; the test doesn't depend on a timer.
    Connection::open(path)
        .unwrap()
        .execute(
            "UPDATE jobs SET lease_until_ms=0 WHERE event_id=?1",
            [&event_id],
        )
        .unwrap();
    let renewed = worker.try_claim(60).unwrap().unwrap();
    assert_eq!(renewed.record.event_id, first.record.event_id);
    assert_ne!(renewed.claim_token, first.claim_token);
    assert!(matches!(
        worker.acknowledge(&event_id, &first.claim_token),
        Err(Error::InvalidClaim)
    ));
    worker.acknowledge(&event_id, &renewed.claim_token).unwrap();
    assert!(worker.try_claim(60).unwrap().is_none());
    assert_eq!(db.get(&listener.listener_id).unwrap()["event_count"], 1);
}

#[test]
fn opening_a_foreign_or_future_registry_leaves_it_untouched() {
    for version in [0, 999] {
        let dir = tempdir().unwrap();
        let path = dir.path().join("other.db");
        let raw = Connection::open(&path).unwrap();
        raw.execute_batch("CREATE TABLE notes(value TEXT); INSERT INTO notes VALUES ('keep');")
            .unwrap();
        raw.pragma_update(None, "user_version", version).unwrap();
        let key = MasterKey::from_hex(&generate_key().unwrap()).unwrap();
        assert!(matches!(Registry::open(&path, key), Err(Error::Invalid(_))));
        assert_eq!(
            raw.query_row("SELECT value FROM notes", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "keep"
        );
        assert_eq!(
            raw.query_row("PRAGMA user_version", [], |r| r.get::<_, i32>(0))
                .unwrap(),
            version
        );
        assert_eq!(
            raw.query_row(
                "SELECT count(*) FROM sqlite_schema WHERE type='table'",
                [],
                |r| r.get::<_, i32>(0)
            )
            .unwrap(),
            1
        );
    }
}
