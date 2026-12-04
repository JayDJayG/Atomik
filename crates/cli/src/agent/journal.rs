use std::{
    fs::{File, OpenOptions},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use atomik_worker::EventRecord;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const APP_ID: i32 = 0x41544d57; // ATMW; never adopt a registry or another application's DB.

pub(super) struct Journal {
    db: Connection,
    _lock: File,
}

impl Journal {
    pub fn open(path: &Path, token: &str) -> Result<Self> {
        let mut name = path.as_os_str().to_owned();
        name.push(".host.lock");
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(name)?;
        lock.try_lock()
            .context("another agent host is using this journal")?;
        let mut db = Connection::open(path)?;
        let tx = db.transaction()?;
        let app: i32 = tx.query_row("PRAGMA application_id", [], |r| r.get(0))?;
        let identity = Sha256::digest(token.as_bytes());
        if app == 0 {
            ensure!(
                !tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%')",
                    [],
                    |r| r.get::<_, bool>(0)
                )?,
                "not an empty agent journal"
            );
            tx.pragma_update(None, "application_id", APP_ID)?;
            tx.execute_batch("CREATE TABLE host(token_digest BLOB NOT NULL);
                CREATE TABLE runs(event_id TEXT PRIMARY KEY NOT NULL,listener_id TEXT NOT NULL,data TEXT NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('pending','running','succeeded','failed','skipped','unknown')),
                detail TEXT,updated_at INTEGER NOT NULL DEFAULT (unixepoch()));
                CREATE INDEX pending_runs ON runs(state) WHERE state='pending';")?;
            tx.execute("INSERT INTO host VALUES (?1)", [identity.as_slice()])?;
        } else {
            ensure!(
                app == APP_ID
                    && tx.query_row("SELECT token_digest FROM host", [], |r| r
                        .get::<_, Vec<u8>>(0))?
                        == identity.as_slice(),
                "not the journal for this wake credential"
            );
        }
        tx.commit()?;
        let journal = Self { db, _lock: lock };
        journal.mark_interrupted()?;
        Ok(journal)
    }

    pub fn mark_interrupted(&self) -> Result<()> {
        self.db.execute("UPDATE runs SET state='unknown',detail='host stopped before recording outcome',updated_at=unixepoch() WHERE state='running'", [])?;
        Ok(())
    }

    pub fn record(&self, record: &EventRecord) -> Result<()> {
        self.db.execute("INSERT INTO runs(event_id,listener_id,data,state) VALUES (?1,?2,?3,'pending') ON CONFLICT(event_id) DO NOTHING",
            params![record.event_id,record.listener_id,serde_json::to_string(&record.data)?])?;
        Ok(())
    }

    pub fn next(&self) -> Result<Option<(String, String)>> {
        Ok(self
            .db
            .query_row(
                "SELECT event_id,data FROM runs WHERE state='pending' ORDER BY rowid LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }

    pub fn set(&self, id: &str, state: &str, detail: Option<&str>) -> Result<()> {
        ensure!(
            self.db.execute(
                "UPDATE runs SET state=?2,detail=?3,updated_at=unixepoch() WHERE event_id=?1",
                params![id, state, detail]
            )? == 1,
            "missing local run"
        );
        Ok(())
    }
}

pub(super) fn show(path: &Path, id: &str) -> Result<Value> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    ensure!(
        db.query_row("PRAGMA application_id", [], |r| r.get::<_, i32>(0))? == APP_ID,
        "not an agent journal"
    );
    db.query_row(
        "SELECT listener_id,state,detail,updated_at FROM runs WHERE event_id=?1",
        [id],
        |r| {
            Ok(json!({
                "event_id":id,"listener_id":r.get::<_,String>(0)?,"state":r.get::<_,String>(1)?,
                "untrusted_detail":r.get::<_,Option<String>>(2)?,"updated_at":r.get::<_,i64>(3)?
            }))
        },
    )
    .optional()?
    .context("no run for this event")
}

#[cfg(test)]
mod tests {
    use super::*;
    use atomik_worker::{EventData, RECORD_VERSION};

    fn event(id: &str, kind: &str) -> EventRecord {
        EventRecord {
            schema_version: RECORD_VERSION,
            event_id: id.into(),
            listener_id: "lsn_source".into(),
            delivery_id: None,
            received_at: "2026-01-01T00:00:00Z".into(),
            data: EventData::Github { event: kind.into() },
            missing_fields: vec![],
            truncated_fields: vec![],
        }
    }

    #[test]
    fn redelivery_preserves_the_original_decision_and_pending_order() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("host.db");
        let journal = Journal::open(&path, "fixture-host")?;
        journal.record(&event("evt_first", "push"))?;
        journal.record(&event("evt_next", "issues"))?;
        journal.record(&event("evt_first", "later-copy"))?;
        let (id, raw) = journal.next()?.unwrap();
        assert_eq!(id, "evt_first");
        assert_eq!(
            serde_json::from_str::<Value>(&raw)?,
            json!({"type":"github","event":"push"})
        );
        journal.set(&id, "succeeded", Some("done"))?;
        drop(journal);

        let reopened = Journal::open(&path, "fixture-host")?;
        reopened.record(&event("evt_first", "push"))?;
        assert_eq!(reopened.next()?.unwrap().0, "evt_next");
        let receipt = show(&path, &id)?;
        assert_eq!(receipt["state"], "succeeded");
        assert_eq!(receipt["untrusted_detail"], "done");
        Ok(())
    }

    #[test]
    fn only_the_owning_host_can_recover_an_interrupted_run() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("host.db");
        let journal = Journal::open(&path, "first-host")?;
        journal.record(&event("evt_running", "push"))?;
        journal.set("evt_running", "running", None)?;
        journal.record(&event("evt_pending", "issues"))?;
        assert!(Journal::open(&path, "first-host").is_err());
        drop(journal);
        assert!(Journal::open(&path, "other-host").is_err());
        assert_eq!(show(&path, "evt_running")?["state"], "running");

        let recovered = Journal::open(&path, "first-host")?;
        assert_eq!(show(&path, "evt_running")?["state"], "unknown");
        assert_eq!(recovered.next()?.unwrap().0, "evt_pending");
        Ok(())
    }
}
