mod delivery_audit;

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Serialize;
use serde_json::{Value, json};

use crate::{
    Blueprint, Error, ListenRequest, MAX_BODY, ManualSubscription, MasterKey, Result,
    WorkerSubscription, crypto, diagnostic, manifest, record,
};

#[derive(Clone)]
pub struct Registry {
    path: PathBuf,
    key: MasterKey,
}

#[derive(Serialize)]
pub struct Created {
    pub listener_id: String,
    pub url: String,
    pub expires_at: String,
    pub wake: &'static str,
    pub delivery: DeliveryTarget,
    pub setup_hint: String,
}

/// Operator-only worker subscription receipt; built-ins include the sender credential.
#[derive(Serialize)]
pub struct OperatorCreated {
    pub listener_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    pub url: String,
    pub expires_at: String,
    pub wake: &'static str,
    pub delivery: DeliveryTarget,
    pub setup_hint: &'static str,
}

#[derive(Serialize)]
#[serde(tag = "mode", rename_all = "lowercase")]
pub enum DeliveryTarget {
    Manual,
    Worker { consumer: String },
    Fresh { profile: String },
}

impl From<Option<String>> for DeliveryTarget {
    fn from(consumer: Option<String>) -> Self {
        match consumer {
            Some(consumer) if consumer.starts_with(crate::wake::PREFIX) => Self::Fresh {
                profile: consumer[crate::wake::PREFIX.len()..].to_owned(),
            },
            Some(consumer) => Self::Worker { consumer },
            None => Self::Manual,
        }
    }
}

#[derive(Default)]
pub struct DeliveryHeaders<'a> {
    pub signature: Option<&'a str>,
    pub github_signature: Option<&'a str>,
    pub idempotency_key: Option<&'a str>,
    pub github_delivery: Option<&'a str>,
    pub github_event: Option<&'a str>,
}

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum Delivery {
    Accepted { event_id: String },
    Duplicate { event_id: String },
    Skipped,
}

fn stored_json<T: serde::de::DeserializeOwned>(s: &str) -> Result<T> {
    serde_json::from_str(s).map_err(|_| Error::Corrupt)
}

// The v1 schema stores both close reasons as 'expired'. The final match closes
// intake atomically, so its frozen count also disambiguates historical audit rows.
pub(crate) const LISTENER_STATUS_SQL: &str = "CASE
    WHEN status='expired' AND event_count>=max_events THEN 'fulfilled'
    WHEN status='active' AND expires_at<=unixepoch() THEN 'expired'
    WHEN status='active' AND EXISTS (SELECT 1 FROM wake_profiles wp
        WHERE wp.reference=json_extract(spec,'$.wake_profile') AND (wp.disabled OR wp.remaining=0)) THEN 'blocked'
    ELSE status END";
pub(crate) const AUDIT_ACTION_SQL: &str = "CASE
    WHEN a.action='listener.expired' AND l.event_count>=l.max_events THEN 'listener.fulfilled'
    ELSE a.action END";

pub(crate) fn audit(
    db: &Connection,
    listener: &str,
    action: &str,
    event: Option<&str>,
) -> Result<()> {
    db.execute(
        "INSERT INTO audit(listener_id,action,event_id) VALUES (?1,?2,?3)",
        params![listener, action, event],
    )?;
    Ok(())
}

impl Registry {
    pub fn open(path: impl AsRef<Path>, key: MasterKey) -> Result<Self> {
        let registry = Self {
            path: path.as_ref().to_owned(),
            key,
        };
        let mut db = registry.connect()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: u32 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        match version {
            0 => {
                let occupied: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%')",
                    [],
                    |r| r.get(0),
                )?;
                if occupied {
                    return Err(Error::Invalid(
                        "INBOX_DB_PATH is not an empty or Atomik database",
                    ));
                }
                tx.execute_batch(include_str!("schema.sql"))?;
                tx.execute(
                    "INSERT INTO registry_key VALUES (?1)",
                    [registry.key.registry_tag().as_slice()],
                )?;
            }
            1..=crate::SCHEMA_VERSION => registry.verify_key(&tx)?,
            _ => return Err(Error::Invalid("unsupported registry schema version")),
        }
        if version < 2 {
            tx.execute_batch(include_str!("worker_v2.sql"))?;
        }
        if version < 3 {
            tx.execute_batch(include_str!("blueprints_v3.sql"))?;
        }
        if version < 4 {
            tx.execute_batch(include_str!("outbox_v4.sql"))?;
        }
        if version < 5 {
            tx.execute_batch(include_str!("wake_v5.sql"))?;
        }
        delivery_audit::initialize(&tx)?;
        tx.commit()?;
        db.query_row("PRAGMA journal_mode=WAL", [], |_| Ok(()))?;
        Ok(registry)
    }

    pub(crate) fn connect(&self) -> Result<Connection> {
        let db = Connection::open(&self.path)?;
        db.busy_timeout(Duration::from_secs(2))?;
        db.pragma_update(None, "foreign_keys", true)?;
        Ok(db)
    }

    pub fn answer_probe(
        &self,
        port: u16,
        request: &[u8; diagnostic::FRAME_LEN],
    ) -> Option<[u8; diagnostic::FRAME_LEN]> {
        diagnostic::answer(&self.path, &self.key, port, request)
    }

    pub(crate) fn verify_key(&self, db: &Connection) -> Result<()> {
        let tag: Vec<u8> = db.query_row("SELECT tag FROM registry_key", [], |r| r.get(0))?;
        if tag.as_slice() != self.key.registry_tag() {
            return Err(Error::Invalid(
                "INBOX_MASTER_KEY does not match this registry",
            ));
        }
        Ok(())
    }

    pub fn listen(&self, request: ListenRequest, origin: &str) -> Result<Created> {
        request.validate_wake()?;
        let (id, expires_at, delivery) = self.register(&request, None)?;
        Ok(Created {
            setup_hint: request.blueprint.agent_setup_hint(&id),
            url: format!("{origin}/l/{id}"),
            listener_id: id,
            expires_at,
            wake: if matches!(delivery, DeliveryTarget::Fresh { .. }) {
                "fresh"
            } else {
                "manual"
            },
            delivery,
        })
    }

    pub fn listen_manual(&self, source: ManualSubscription, origin: &str) -> Result<Created> {
        self.listen(source.0, origin)
    }

    /// Operator only: binds a consumer and returns private sender setup material.
    pub fn listen_for(
        &self,
        consumer: &str,
        source: WorkerSubscription,
        origin: &str,
    ) -> Result<OperatorCreated> {
        if consumer.starts_with(crate::wake::PREFIX) {
            return Err(Error::Invalid(
                "use a fresh listener to bind a wake profile",
            ));
        }
        let request = source.into();
        let (id, expires_at, delivery) = self.register(&request, Some(consumer))?;
        Ok(OperatorCreated {
            secret: request
                .blueprint
                .is_builtin()
                .then(|| self.key.signing_secret(&id)),
            url: format!("{origin}/l/{id}"),
            listener_id: id,
            expires_at,
            wake: "manual",
            delivery,
            setup_hint: request.blueprint.setup_hint(),
        })
    }

    fn register(
        &self,
        request: &ListenRequest,
        consumer: Option<&str>,
    ) -> Result<(String, String, DeliveryTarget)> {
        let id = crypto::new_id("lsn")?;
        let spec = serde_json::to_string(request).map_err(|_| Error::Corrupt)?;
        let mut db = self.connect()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let installed = manifest::resolve(&tx, &request.blueprint)?;
        if let Blueprint::Installed(reference) = &request.blueprint
            && manifest::disabled(&tx, reference)?
        {
            return Err(Error::Invalid("blueprint version has been disabled"));
        }
        let ttl = request.validate_source(installed.as_ref())?;
        let fresh = if let (Some(profile), Blueprint::Installed(reference)) =
            (&request.wake_profile, &request.blueprint)
        {
            Some(crate::wake::binding(&tx, profile, reference)?)
        } else {
            None
        };
        let consumer = fresh.as_deref().or(consumer);
        if let Some(name) = consumer
            && !tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM consumers WHERE name=?1)",
                [name],
                |r| r.get::<_, bool>(0),
            )?
        {
            return Err(Error::Invalid(
                "register the named consumer before binding a listener",
            ));
        }
        let expires_at = tx.query_row(
            "INSERT INTO listeners(id,spec,expires_at,max_events,consumer) VALUES (?1,?2,unixepoch()+?3,?4,?5)
             RETURNING strftime('%Y-%m-%dT%H:%M:%SZ',expires_at,'unixepoch')",
            params![id, spec, ttl, request.max_events.unwrap_or(1), consumer],
            |r| r.get(0),
        )?;
        audit(&tx, &id, "listener.created", None)?;
        tx.commit()?;
        Ok((id, expires_at, consumer.map(str::to_owned).into()))
    }

    /// Operator only: recover the signing secret for a live built-in listener in this registry.
    pub fn setup_secret(&self, id: &str) -> Result<String> {
        let (spec, active): (String, bool) = self
            .connect()?
            .query_row(
                "SELECT spec, status='active' AND expires_at>unixepoch() AND event_count<max_events
             FROM listeners WHERE id=?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or(Error::NotFound)?;
        if !active {
            return Err(Error::Gone);
        }
        if !stored_json::<ListenRequest>(&spec)?.blueprint.is_builtin() {
            return Err(Error::Invalid(
                "installed sources use an operator-provisioned signing key",
            ));
        }
        Ok(self.key.signing_secret(id))
    }

    pub fn expire(&self) -> Result<usize> {
        Ok(self.connect()?.execute("UPDATE listeners SET status='expired' WHERE status='active' AND expires_at<=unixepoch()", [])?)
    }

    pub fn list(&self, all: bool) -> Result<Value> {
        self.expire()?;
        let db = self.connect()?;
        let mut stmt = db.prepare(&format!(
            "SELECT id,json_extract(spec,'$.blueprint'),{LISTENER_STATUS_SQL} AS effective_status,event_count,max_events,
             strftime('%Y-%m-%dT%H:%M:%SZ',expires_at,'unixepoch'),consumer FROM listeners
             WHERE ?1 OR effective_status='active' ORDER BY rowid DESC LIMIT 101",
        ))?;
        let mut items = stmt
            .query_map([all], |r| {
                let status: String = r.get(2)?;
                let consumer: Option<String> = r.get(6)?;
                let blocked = if status == "blocked" {
                    crate::wake::blocked_reason(&db, consumer.as_deref())?
                } else {
                    None
                };
                Ok(json!({
                    "listener_id": r.get::<_,String>(0)?, "blueprint": r.get::<_,String>(1)?,
                    "status": status, "blocked_reason":blocked, "event_count": r.get::<_,u16>(3)?,
                    "max_events": r.get::<_,u16>(4)?, "expires_at": r.get::<_,String>(5)?,
                    "delivery": DeliveryTarget::from(consumer),
                }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let truncated = items.len() > 100;
        items.truncate(100);
        Ok(json!({"listeners": items, "truncated": truncated}))
    }

    pub fn get(&self, id: &str) -> Result<Value> {
        self.expire()?;
        let mut db = self.connect()?;
        let tx = db.transaction()?;
        let (spec, status, count, max, expires, consumer): (String, String, u16, u16, String, Option<String>) = tx.query_row(
            &format!("SELECT spec,{LISTENER_STATUS_SQL},event_count,max_events,strftime('%Y-%m-%dT%H:%M:%SZ',expires_at,'unixepoch'),consumer FROM listeners WHERE id=?1"),
            [id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?,r.get(5)?)),
        ).optional()?.ok_or(Error::NotFound)?;
        let configuration: Value = stored_json(&spec)?;
        let blocked = if status == "blocked" {
            crate::wake::blocked_reason(&tx, consumer.as_deref())?
        } else {
            None
        };
        let raw_allowed = matches!(
            configuration["blueprint"].as_str(),
            Some("github" | "webhook")
        );
        let mut stmt = tx.prepare(
            "SELECT e.id,strftime('%Y-%m-%dT%H:%M:%SZ',e.received_at,'unixepoch'),j.status,
             CASE WHEN ?2 AND length(CAST(e.payload AS BLOB))<=4096 THEN e.payload END, e.summary FROM events e
             JOIN jobs j ON j.event_id=e.id WHERE e.listener_id=?1 ORDER BY e.rowid DESC LIMIT 10",
        )?;
        let rows = stmt.query_map((id, raw_allowed), |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<String>>(4)?,
            ))
        })?;
        let mut events = Vec::new();
        for row in rows {
            let (event_id, received_at, dispatch_status, payload, summary) = row?;
            events.push(json!({"event_id":event_id, "received_at":received_at, "dispatch_status":dispatch_status,
                "untrusted_summary":summary.as_deref().map(stored_json::<Value>).transpose()?,
                "payload_omitted":payload.is_none(), "untrusted_payload":payload.as_deref().map(stored_json::<Value>).transpose()?}));
        }
        Ok(
            json!({"listener_id":id, "configuration":configuration, "status":status, "blocked_reason":blocked,
            "event_count":count, "max_events":max, "expires_at":expires, "events":events,"delivery":DeliveryTarget::from(consumer)}),
        )
    }

    pub fn cancel(&self, id: &str) -> Result<Value> {
        let db = self.connect()?;
        let status: String = db.query_row(
            &format!("UPDATE listeners SET status=CASE WHEN status!='active' THEN status
             WHEN expires_at<=unixepoch() THEN 'expired' ELSE 'cancelled' END WHERE id=?1 RETURNING {LISTENER_STATUS_SQL}"),
            [id], |r| r.get(0),
        ).optional()?.ok_or(Error::NotFound)?;
        Ok(json!({"listener_id":id, "status":status}))
    }

    pub fn logs(&self, id: &str) -> Result<Value> {
        let db = self.connect()?;
        let mut stmt = db.prepare(&format!(
            "SELECT strftime('%Y-%m-%dT%H:%M:%SZ',a.at,'unixepoch'),{AUDIT_ACTION_SQL},a.event_id
             FROM audit a JOIN listeners l ON l.id=a.listener_id WHERE a.listener_id=?1 ORDER BY a.rowid DESC LIMIT 100"
        ))?;
        let items = stmt.query_map([id], |r| Ok(json!({
            "at": r.get::<_,String>(0)?, "action": r.get::<_,String>(1)?, "event_id": r.get::<_,Option<String>>(2)?
        })))?.collect::<rusqlite::Result<Vec<_>>>()?;
        if items.is_empty() {
            return Err(Error::NotFound);
        }
        Ok(json!(items))
    }

    pub fn deliver(&self, id: &str, h: DeliveryHeaders<'_>, body: &[u8]) -> Result<Delivery> {
        self.deliver_with_headers(
            id,
            |name| {
                Ok(match name {
                    "x-hub-signature-256" => h.github_signature,
                    "x-github-event" => h.github_event,
                    "x-github-delivery" => h.github_delivery,
                    "x-signature-256" => h.signature,
                    "x-idempotency-key" => h.idempotency_key,
                    _ => None,
                })
            },
            body,
        )
    }

    pub fn deliver_with_headers<'a>(
        &self,
        id: &str,
        header: impl Fn(&str) -> Result<Option<&'a str>>,
        body: &[u8],
    ) -> Result<Delivery> {
        if body.len() > MAX_BODY {
            return Err(Error::TooLarge);
        }
        let mut db = self.connect()?;
        // The writer lock covers deduplication, available capacity, the job, and its audit trail.
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (spec, status, expired, consumer): (String, String, bool, Option<String>) = tx
            .query_row(
                "SELECT spec,status,expires_at<=unixepoch(),consumer FROM listeners WHERE id=?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?
            .ok_or(Error::NotFound)?;
        let request: ListenRequest = stored_json(&spec)?;
        if expired && status == "active" {
            tx.execute("UPDATE listeners SET status='expired' WHERE id=?1", [id])?;
        }
        let counted = tx.execute(
            "UPDATE listeners SET rate_count=CASE WHEN rate_window=unixepoch()/60 THEN rate_count+1 ELSE 1 END,
             rate_window=unixepoch()/60 WHERE id=?1 AND (rate_window!=unixepoch()/60 OR rate_count<30)", [id],
        )?;
        if counted == 0 {
            delivery_audit::rate_limited(&tx, id)?;
            tx.commit()?;
            return Err(Error::RateLimited);
        }
        audit(&tx, id, "event.received", None)?;
        let installed = manifest::resolve(&tx, &request.blueprint)?;
        let header = |name: &str| header(name).map_err(|e| (e, delivery_audit::HEADERS));
        let verified = (|| {
            if let Some(m) = &installed {
                m.verify(header(m.signature_header())?, body).map_err(|e| {
                    let reason = match e {
                        Error::Unauthorized => delivery_audit::SIGNATURE,
                        Error::CredentialUnavailable => delivery_audit::CREDENTIAL,
                        _ => delivery_audit::UNKNOWN,
                    };
                    (e, reason)
                })?;
                let payload =
                    crate::signed_json::object(body).map_err(|e| (e, delivery_audit::JSON))?;
                let (key, event) = m
                    .identify(&payload)
                    .map_err(|e| (e, delivery_audit::IDENTITY))?;
                return Ok((Some(key.to_owned()), Some(event.to_owned()), Some(payload)));
            }
            let github = request.blueprint == Blueprint::Github;
            let signature = header(if github {
                "x-hub-signature-256"
            } else {
                "x-signature-256"
            })?;
            if !crypto::verify(&self.key.signing_secret(id), signature, body) {
                return Err((Error::Unauthorized, delivery_audit::SIGNATURE));
            }
            let key = header(if github {
                "x-github-delivery"
            } else {
                "x-idempotency-key"
            })?;
            let event = if github {
                header("x-github-event")?
            } else {
                None
            };
            if key.is_some_and(|k| k.trim().is_empty() || k.len() > 200)
                || github && (key.is_none() || event.is_none_or(|s| s.is_empty() || s.len() > 64))
            {
                return Err((
                    Error::Invalid("invalid or missing delivery headers"),
                    delivery_audit::HEADERS,
                ));
            }
            Ok((key.map(str::to_owned), event.map(str::to_owned), None))
        })();
        let (key, event, parsed) = match verified {
            Ok(v) => v,
            Err((e, reason)) => return delivery_audit::deny(tx, id, "event.rejected", reason, e),
        };
        if let Some(key) = &key
            && let Some(event_id) = tx
                .query_row(
                    "SELECT id FROM events WHERE listener_id=?1 AND delivery_key=?2",
                    params![id, key],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
        {
            audit(&tx, id, "event.duplicate", Some(&event_id))?;
            tx.commit()?;
            return Ok(Delivery::Duplicate { event_id });
        }
        if status != "active" || expired {
            let reason = if status == "cancelled" {
                delivery_audit::CANCELLED
            } else {
                delivery_audit::EXPIRED
            };
            return delivery_audit::deny(tx, id, "event.inactive", reason, Error::Gone);
        }
        let Some(payload) = parsed.or_else(|| serde_json::from_slice::<Value>(body).ok()) else {
            return delivery_audit::deny(
                tx,
                id,
                "event.rejected",
                delivery_audit::JSON,
                Error::Invalid("expected a signed JSON payload"),
            );
        };
        let (summary, projection, stored_payload) = if let Some(m) = &installed {
            let now = tx.query_row("SELECT unixepoch()", [], |r| r.get(0))?;
            match m.project(
                &request,
                event.as_deref().ok_or(Error::Corrupt)?,
                &payload,
                now,
            ) {
                Ok(Some(data)) => (
                    Some(serde_json::to_string(&data).map_err(|_| Error::Corrupt)?),
                    Some(record::Projection::from(data)),
                    "null".to_owned(), // Installed sources never persist their raw body.
                ),
                Ok(None) => {
                    audit(&tx, id, "event.skipped", None)?;
                    tx.commit()?;
                    return Ok(Delivery::Skipped);
                }
                Err(e) => {
                    return delivery_audit::deny(
                        tx,
                        id,
                        "event.rejected",
                        delivery_audit::PROJECTION,
                        e,
                    );
                }
            }
        } else {
            if !request.matches(event.as_deref(), &payload) {
                audit(&tx, id, "event.skipped", None)?;
                tx.commit()?;
                return Ok(Delivery::Skipped);
            }
            let summary = request
                .blueprint
                .summary(event.as_deref(), &payload)
                .map(|s| s.to_string());
            let projection = consumer
                .as_ref()
                .map(|_| record::builtin(&request.blueprint, event.as_deref(), &payload))
                .transpose()?;
            (summary, projection, payload.to_string())
        };
        if let Some(profile) = &request.wake_profile
            && tx.execute("UPDATE wake_profiles SET remaining=remaining-1 WHERE reference=?1 AND disabled=0 AND remaining>0", [profile])? == 0 {
            let disabled: bool = tx.query_row("SELECT disabled FROM wake_profiles WHERE reference=?1",[profile],|row| row.get(0))?;
            let (reason, error) = if disabled {
                (delivery_audit::WAKE_DISABLED, Error::WakeDisabled)
            } else {
                (delivery_audit::WAKE_EXHAUSTED, Error::WakeBudgetExhausted)
            };
            return delivery_audit::deny(tx, id, "event.inactive", reason, error);
        }
        let event_id = crypto::new_id("evt")?;
        let received_at = tx.query_row("INSERT INTO events(id,listener_id,delivery_key,payload,summary)
            VALUES (?1,?2,?3,?4,?5) RETURNING strftime('%Y-%m-%dT%H:%M:%SZ',received_at,'unixepoch')",
            params![event_id,id,key,stored_payload,summary], |r| r.get::<_,String>(0))?;
        if let Some(owner) = consumer {
            let record = projection.ok_or(Error::Corrupt)?.into_record(
                event_id.clone(),
                id,
                key,
                received_at,
            );
            tx.execute(
                "INSERT INTO jobs(event_id,consumer,status,record) VALUES (?1,?2,'pending',?3)",
                params![
                    event_id,
                    owner,
                    serde_json::to_string(&record).map_err(|_| Error::Corrupt)?
                ],
            )?;
        } else {
            tx.execute(
                "INSERT INTO jobs(event_id,status) VALUES (?1,'held')",
                [&event_id],
            )?;
        }
        audit(&tx, id, "event.matched", Some(&event_id))?;
        tx.execute("UPDATE listeners SET event_count=event_count+1,
            status=CASE WHEN event_count+1>=max_events THEN 'expired' ELSE 'active' END WHERE id=?1", [id])?;
        tx.commit()?;
        Ok(Delivery::Accepted { event_id })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    fn open_v1(path: &Path, key: &MasterKey) -> Result<Connection> {
        let db = Connection::open(path)?;
        db.execute_batch(include_str!("schema.sql"))?;
        db.execute(
            "INSERT INTO registry_key VALUES (?1)",
            [key.registry_tag().as_slice()],
        )?;
        Ok(db)
    }

    #[test]
    fn legacy_full_listener_stays_fulfilled_after_its_deadline() -> Result<()> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v1.db");
        let key = MasterKey::from_hex(&crate::generate_key()?)?;
        let v1 = open_v1(&path, &key)?;
        v1.execute_batch(
            r#"
            INSERT INTO listeners(id,spec,expires_at,max_events)
                VALUES ('full','{"blueprint":"webhook","on_event":"Inspect"}',unixepoch()+60,1);
            INSERT INTO events(id,listener_id,payload) VALUES ('old-match','full','{}');
            INSERT INTO jobs(event_id,status) VALUES ('old-match','held');
            UPDATE listeners SET event_count=1,status='expired' WHERE id='full';
            UPDATE listeners SET expires_at=unixepoch()-1 WHERE id='full';
        "#,
        )?;
        drop(v1);

        let db = Registry::open(&path, key)?;
        assert_eq!(db.get("full")?["status"], "fulfilled");
        assert_eq!(db.list(true)?["listeners"][0]["status"], "fulfilled");
        assert_eq!(db.list(false)?["listeners"], json!([]));
        assert_eq!(db.cancel("full")?["status"], "fulfilled");
        let logs = db.logs("full")?;
        assert_eq!(logs.as_array().unwrap().len(), 1);
        assert_eq!(logs[0]["action"], "listener.fulfilled");
        Ok(())
    }

    #[test]
    fn migration_keeps_past_and_future_matches_on_v1_listeners_manual() -> Result<()> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v1.db");
        let key = MasterKey::from_hex(&crate::generate_key()?)?;
        let old_id = "lsn_before_upgrade";
        let v1 = open_v1(&path, &key)?;
        v1.execute(
            "INSERT INTO listeners(id,spec,expires_at,max_events,event_count)
             VALUES (?1,?2,unixepoch()+3600,2,1)",
            (
                old_id,
                r#"{"blueprint":"webhook","on_event":"Inspect later","max_events":2}"#,
            ),
        )?;
        v1.execute(
            "INSERT INTO events(id,listener_id,payload) VALUES ('old-event',?1,'{}')",
            [old_id],
        )?;
        v1.execute(
            "INSERT INTO jobs(event_id,status) VALUES ('old-event','held')",
            [],
        )?;
        drop(v1);

        let mut mac =
            Hmac::<Sha256>::new_from_slice(key.signing_secret(old_id).as_bytes()).unwrap();
        mac.update(b"{}");
        let signature = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
        let registry = Registry::open(&path, key)?;
        let token = registry.add_consumer("application")?;
        assert!(matches!(
            registry.deliver(
                old_id,
                DeliveryHeaders {
                    signature: Some(&signature),
                    ..Default::default()
                },
                b"{}"
            )?,
            Delivery::Accepted { .. }
        ));
        let old = registry.get(old_id)?;
        assert_eq!(old["delivery"]["mode"], "manual");
        let events = old["events"].as_array().unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[1]["event_id"], "old-event");
        assert!(events.iter().all(|e| e["dispatch_status"] == "held"));
        let worker = registry.authorize_worker(&token)?;
        assert!(worker.try_claim(60)?.is_none());
        assert!(matches!(
            worker.acknowledge("old-event", "anything"),
            Err(Error::InvalidClaim)
        ));
        Ok(())
    }
}
