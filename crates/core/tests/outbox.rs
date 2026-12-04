use std::path::Path;

use atomik_core::{
    AttemptResult, DeliveryHeaders, Error, MasterKey, Registry, WorkerQueue, generate_key,
};
use atomik_worker::{AckRequest, FieldValue, OutboxState, PublishRequest};
use hmac::{Hmac, Mac};
use rusqlite::Connection;
use serde_json::json;
use sha2::Sha256;

const POLICY: &[u8] = include_bytes!("../../../examples/destinations/build-status.json");
const DEST: &str = "build-status@1";

fn message(key: &str) -> PublishRequest {
    serde_json::from_value(json!({"destination":DEST,"idempotency_key":key,"fields":{"commit":"abc123","passed":true}})).unwrap()
}

fn granted(path: &Path) -> atomik_core::Result<(Registry, WorkerQueue)> {
    let db = Registry::open(path, MasterKey::from_hex(&generate_key()?)?)?;
    db.install_destination(POLICY)?;
    let producer = db.authorize_worker(&db.add_consumer("reporter")?)?;
    db.grant_publish("reporter", DEST)?;
    Ok((db, producer))
}

#[test]
fn first_http_attempt_distinguishes_acceptance_retry_and_permanent_failure()
-> atomik_core::Result<()> {
    use OutboxState::{Delivered, Failed, Queued};
    for (status, state) in [
        (200, Delivered),
        (299, Delivered),
        (300, Failed),
        (400, Failed),
        (408, Queued),
        (409, Failed),
        (425, Queued),
        (429, Queued),
        (500, Queued),
        (599, Queued),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (db, producer) = granted(&dir.path().join("outbox.db"))?;
        let m = message("build-1");
        let id = producer.publish(&m)?.message_id;
        let attempt = db.next_send()?.unwrap();
        assert!(db.finish_send(&attempt, AttemptResult::Http(status))?);
        let receipt = producer.publish(&m)?; // Retrying publication reads the outcome; it doesn't send again.
        assert_eq!(receipt.message_id, id);
        assert_eq!(receipt.state, state, "HTTP {status}");
        assert_eq!(receipt.http_status, Some(status));
        assert_eq!(receipt.attempts, 1);
        assert!(
            db.operator_outbox_receipt(&id)?
                .get("configuration_blocked")
                .is_none()
        );
        assert!(
            matches!(db.retry_config(&id), Err(Error::Invalid(reason)) if reason.contains("requires a failed signing_key_unavailable"))
        );
    }
    Ok(())
}

#[test]
fn retry_config_refuses_history_before_the_missing_key() -> atomik_core::Result<()> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("inbox.db");
    let (db, producer) = granted(&path)?;
    let raw = Connection::open(path)?;
    // Both an unanswered lease and a recorded transport failure can hide an accepted POST.
    for (key, expired) in [("lost-lease", true), ("lost-response", false)] {
        let id = producer.publish(&message(key))?.message_id;
        let first = db.next_send()?.unwrap();
        if expired {
            raw.execute(
                "UPDATE outbox_messages SET lease_until=0 WHERE id=?1",
                [&id],
            )?;
        } else {
            assert!(db.finish_send(&first, AttemptResult::Transport)?);
            raw.execute("UPDATE outbox_messages SET due=0 WHERE id=?1", [&id])?;
        }
        let second = db.next_send()?.unwrap();
        assert!(db.finish_send(&second, AttemptResult::NotConfigured)?);
        let before = db.operator_outbox_receipt(&id)?;
        assert_eq!(before["attempts"], 2);
        assert_eq!(
            before["configuration_blocked"]["recovery"],
            "reconcile-prior-attempts"
        );
        assert!(
            matches!(db.retry_config(&id), Err(Error::Invalid(reason)) if reason.contains("prior sends"))
        );
        assert_eq!(db.operator_outbox_receipt(&id)?, before);
        assert!(db.next_send()?.is_none());
    }
    Ok(())
}

#[test]
fn withdrawn_grants_cannot_revive_config_blocked_receipts() -> atomik_core::Result<()> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("inbox.db");
    let (db, producer) = granted(&path)?;
    let other = db.authorize_worker(&db.add_consumer("other")?)?;
    db.grant_publish("other", DEST)?;
    let blocked = |worker: &WorkerQueue, key| -> atomik_core::Result<String> {
        let id = worker.publish(&message(key))?.message_id;
        assert!(db.finish_send(&db.next_send()?.unwrap(), AttemptResult::NotConfigured)?);
        Ok(id)
    };
    let id = blocked(&producer, "one")?;
    let other_id = blocked(&other, "one")?;
    db.revoke_publish("reporter", DEST)?;
    db.grant_publish("reporter", DEST)?;
    assert_eq!(db.outbox_receipt(&id)?.state, OutboxState::Cancelled);
    assert!(db.retry_config(&id).is_err());
    db.grant_publish("other", DEST)?; // No-op, not a new grant.
    assert_eq!(
        db.operator_outbox_receipt(&other_id)?["configuration_blocked"]["recovery"],
        "retry-config"
    );

    // Pre-upgrade revocation removed the grant but did not cancel failed receipts.
    let legacy = blocked(&producer, "legacy")?;
    Connection::open(path)?.execute(
        "DELETE FROM publish_grants WHERE producer='reporter' AND destination=?1",
        [DEST],
    )?;
    assert!(matches!(
        db.retry_config(&legacy),
        Err(Error::PublishForbidden)
    ));
    assert_eq!(
        db.operator_outbox_receipt(&legacy)?["configuration_blocked"]["recovery"],
        "permission-withdrawn"
    );
    db.grant_publish("reporter", DEST)?;
    assert_eq!(db.outbox_receipt(&legacy)?.state, OutboxState::Cancelled);

    db.disable_destination(DEST)?;
    assert_eq!(db.outbox_receipt(&other_id)?.state, OutboxState::Cancelled);
    assert!(db.retry_config(&other_id).is_err());
    assert!(db.next_send()?.is_none());
    Ok(())
}

#[test]
fn retry_config_checks_registry_and_stored_message_identity() -> atomik_core::Result<()> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("inbox.db");
    let (db, producer) = granted(&path)?;
    let id = producer.publish(&message("one"))?.message_id;
    assert!(db.finish_send(&db.next_send()?.unwrap(), AttemptResult::NotConfigured)?);
    let raw = Connection::open(path)?;
    for field in ["message_id", "destination", "event"] {
        raw.execute(
            "UPDATE outbox_messages SET body=json_set(body, ?1, 'other') WHERE id=?2",
            (format!("$.{field}"), &id),
        )?;
        assert!(matches!(db.retry_config(&id), Err(Error::Corrupt)));
        let original = match field {
            "message_id" => &id,
            "destination" => DEST,
            _ => "build.summary",
        };
        raw.execute(
            "UPDATE outbox_messages SET body=json_set(body, ?1, ?2) WHERE id=?3",
            (format!("$.{field}"), original, &id),
        )?;
    }
    raw.execute("UPDATE registry_key SET tag=zeroblob(32)", [])?;
    assert!(
        matches!(db.retry_config(&id), Err(Error::Invalid(reason)) if reason.contains("INBOX_MASTER_KEY"))
    );
    assert_eq!(db.outbox_receipt(&id)?.attempts, 1);
    Ok(())
}

#[test]
fn operator_policies_cannot_configure_unprotected_or_credential_bearing_urls() {
    let dir = tempfile::tempdir().unwrap();
    let db = Registry::open(
        dir.path().join("inbox.db"),
        MasterKey::from_hex(&generate_key().unwrap()).unwrap(),
    )
    .unwrap();
    let mut policy: serde_json::Value = serde_json::from_slice(POLICY).unwrap();
    for bad in [
        "http://status.example.com/events",
        "https://user:pass@status.example.com/",
        "https://status.example.com/?key=private",
        "file:///events",
    ] {
        policy["url"] = json!(bad);
        assert!(matches!(
            db.install_destination(&serde_json::to_vec(&policy).unwrap()),
            Err(Error::Invalid(_))
        ));
    }
    assert!(serde_json::from_str::<PublishRequest>(
        r#"{"destination":"a@1","idempotency_key":"k","fields":{"accepted":false,"accepted":true}}"#
    ).is_err());
}

fn deliver_webhook(db: &Registry, consumer: &str) -> atomik_core::Result<String> {
    let listener = db.listen_for(
        consumer,
        serde_json::from_value(json!({"blueprint":"webhook"})).unwrap(),
        "http://localhost",
    )?;
    let mut mac =
        Hmac::<Sha256>::new_from_slice(listener.secret.as_deref().unwrap().as_bytes()).unwrap();
    mac.update(b"{}");
    let signature = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
    db.deliver(
        &listener.listener_id,
        DeliveryHeaders {
            signature: Some(&signature),
            ..Default::default()
        },
        b"{}",
    )?;
    Ok(listener.listener_id)
}

#[test]
fn publish_grants_and_reply_are_atomic_and_idempotent() -> atomik_core::Result<()> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("inbox.db");
    let db = Registry::open(&path, MasterKey::from_hex(&generate_key()?)?)?;
    let a = db.authorize_worker(&db.add_consumer("a")?)?;
    let b = db.authorize_worker(&db.add_consumer("b")?)?;
    db.install_destination(POLICY)?;
    let mut m = message("reply-17");
    assert!(matches!(a.publish(&m), Err(Error::PublishForbidden)));
    db.grant_publish("a", DEST)?;
    db.grant_publish("b", DEST)?;
    let listener_id = deliver_webhook(&db, "a")?;
    let c = a.try_claim(60)?.unwrap();
    let claim = AckRequest {
        event_id: c.record.event_id,
        claim_token: c.claim_token,
    };
    assert!(matches!(
        b.acknowledge_and_publish(&claim, &m),
        Err(Error::InvalidClaim)
    ));
    let raw = Connection::open(path)?;
    raw.execute_batch("CREATE TRIGGER reject_outgoing BEFORE INSERT ON outbox_messages BEGIN SELECT RAISE(ABORT,'storage failure'); END;")?;
    assert!(matches!(
        a.acknowledge_and_publish(&claim, &m),
        Err(Error::Database(_))
    ));
    assert_eq!(
        db.get(&listener_id)?["events"][0]["dispatch_status"],
        "leased"
    );
    raw.execute_batch(
        "DROP TRIGGER reject_outgoing; UPDATE jobs SET lease_until_ms=0 WHERE status='leased';",
    )?;
    let renewed = a.try_claim(60)?.unwrap();
    assert!(matches!(
        a.acknowledge_and_publish(&claim, &m),
        Err(Error::InvalidClaim)
    ));
    let claim = AckRequest {
        event_id: renewed.record.event_id,
        claim_token: renewed.claim_token,
    };
    let receipt = a.acknowledge_and_publish(&claim, &m)?;
    assert_eq!(receipt.state, OutboxState::Queued);
    assert_eq!(
        db.get(&listener_id)?["events"][0]["dispatch_status"],
        "acknowledged"
    );
    assert_eq!(
        a.acknowledge_and_publish(&claim, &m)?.message_id,
        receipt.message_id
    );
    assert!(matches!(
        b.outbox_receipt(&receipt.message_id),
        Err(Error::MessageNotFound)
    ));
    assert!(matches!(a.publish(&m), Err(Error::PublishConflict)));
    m.fields
        .insert("commit".into(), FieldValue::String("different".into()));
    assert!(matches!(
        a.acknowledge_and_publish(&claim, &m),
        Err(Error::PublishConflict)
    ));
    m.fields.remove("passed");
    assert!(matches!(a.publish(&m), Err(Error::Invalid(_))));
    assert_eq!(
        raw.query_row("SELECT count(*) FROM outbox_messages", [], |r| r
            .get::<_, u32>(0))?,
        1
    );
    Ok(())
}

#[test]
fn rotation_preserves_the_publish_grant_and_idempotent_receipts() -> atomik_core::Result<()> {
    let dir = tempfile::tempdir().unwrap();
    let db = Registry::open(
        dir.path().join("outbox.db"),
        MasterKey::from_hex(&generate_key()?)?,
    )?;
    db.install_destination(POLICY)?;
    let old = db.authorize_worker(&db.add_consumer("reporter")?)?;
    db.grant_publish("reporter", DEST)?;
    let m = message("standalone");
    let id = old.publish(&m)?.message_id;
    deliver_webhook(&db, "reporter")?;
    let c = old.try_claim(60)?.unwrap();
    let ack = AckRequest {
        event_id: c.record.event_id,
        claim_token: c.claim_token,
    };
    let reply = message("reply");
    let reply_id = old.acknowledge_and_publish(&ack, &reply)?.message_id;

    let fresh = db.authorize_worker(&db.rotate_consumer("reporter")?)?;
    assert!(matches!(
        old.publish(&message("new")),
        Err(Error::WorkerUnauthorized)
    ));
    assert!(matches!(old.publish(&m), Err(Error::WorkerUnauthorized)));
    assert!(matches!(
        old.acknowledge_and_publish(&ack, &reply),
        Err(Error::WorkerUnauthorized)
    ));
    assert!(matches!(
        old.outbox_receipt(&id),
        Err(Error::WorkerUnauthorized)
    ));
    assert_eq!(fresh.outbox_receipt(&id)?.state, OutboxState::Queued);
    assert_eq!(fresh.publish(&m)?.message_id, id);
    assert_eq!(
        fresh.acknowledge_and_publish(&ack, &reply)?.message_id,
        reply_id
    );
    assert_eq!(fresh.publish(&message("new"))?.state, OutboxState::Queued);
    Ok(())
}

#[test]
fn recover_and_fence_senders_bound_retries_and_withdraw_queued_work() -> atomik_core::Result<()> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("inbox.db");
    let key = generate_key()?;
    let open = || Registry::open(&path, MasterKey::from_hex(&key)?);
    let db = open()?;
    db.install_destination(POLICY)?;
    let token = db.add_consumer("reporter")?;
    db.grant_publish("reporter", DEST)?;
    let id = db
        .authorize_worker(&token)?
        .publish(&message("one"))?
        .message_id;
    let lost = db.next_send()?.unwrap();
    drop(db);
    let db = open()?;
    assert!(db.next_send()?.is_none());
    let raw = Connection::open(&path)?;
    raw.execute(
        "UPDATE outbox_messages SET lease_until=0 WHERE id=?1",
        [&id],
    )?;
    for i in 2..=5 {
        let next = db.next_send()?.unwrap();
        assert_eq!(next.message_id, id);
        assert_eq!(next.body, lost.body);
        assert!(!db.finish_send(&lost, AttemptResult::Http(204))?);
        assert!(db.finish_send(&next, AttemptResult::Transport)?);
        assert_eq!(db.outbox_receipt(&id)?.attempts, i);
        raw.execute("UPDATE outbox_messages SET due=0 WHERE id=?1", [&id])?;
    }
    assert_eq!(db.outbox_receipt(&id)?.state, OutboxState::Failed);
    assert!(db.next_send()?.is_none());
    let producer = db.authorize_worker(&token)?;
    let second = producer.publish(&message("two"))?.message_id;
    db.revoke_publish("reporter", DEST)?;
    db.grant_publish("reporter", DEST)?;
    assert!(db.next_send()?.is_none());
    assert_eq!(
        producer.outbox_receipt(&second)?.state,
        OutboxState::Cancelled
    );
    let third = producer.publish(&message("three"))?.message_id;
    let active = db.next_send()?.unwrap();
    db.disable_destination(DEST)?;
    assert!(!db.finish_send(&active, AttemptResult::Http(200))?);
    assert_eq!(
        producer.outbox_receipt(&third)?.last_result.as_deref(),
        Some("withdrawn_inflight_outcome_unknown")
    );
    assert!(matches!(
        producer.publish(&message("four")),
        Err(Error::PublishForbidden)
    ));
    assert!(db.install_destination(POLICY).is_err());
    Ok(())
}
