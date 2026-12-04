use atomik_worker::WakePermit;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    Error, Registry, Result, WorkerQueue, manifest,
    registry::audit,
    worker::{digest, new_worker_token},
};

// ':' cannot occur in an operator-created worker name.
pub(crate) const PREFIX: &str = "wake:";

pub(crate) fn blocked_reason(
    db: &Connection,
    consumer: Option<&str>,
) -> rusqlite::Result<Option<&'static str>> {
    let Some(profile) = consumer.and_then(|s| s.strip_prefix(PREFIX)) else {
        return Ok(None);
    };
    db.query_row(
        "SELECT disabled,remaining FROM wake_profiles WHERE reference=?1",
        [profile],
        |r| {
            if r.get::<_, bool>(0)? {
                Ok(Some("wake_profile_disabled"))
            } else if r.get::<_, u32>(1)? == 0 {
                Ok(Some("wake_budget_exhausted"))
            } else {
                Ok(None)
            }
        },
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    profile: String,
    blueprint: String,
    instruction: String,
    max_delay_seconds: u32,
    max_runs: u32,
}

impl Registry {
    pub fn install_wake_profile(&self, bytes: &[u8]) -> Result<Value> {
        if bytes.len() > crate::MAX_MANIFEST_BYTES {
            return Err(Error::TooLarge);
        }
        let p: Profile =
            serde_json::from_slice(bytes).map_err(|_| Error::Invalid("invalid wake profile"))?;
        if !manifest::valid_reference(&p.profile)
            || !manifest::valid_reference(&p.blueprint)
            || p.instruction.trim().is_empty()
            || p.instruction.len() > 1024
            || p.instruction.chars().any(char::is_control)
            || !(1..=86400).contains(&p.max_delay_seconds)
            || !(1..=100).contains(&p.max_runs)
        {
            return Err(Error::Invalid(
                "expected versioned profile and blueprint, a short instruction, delay 1..86400s and 1..100 runs",
            ));
        }
        let mut db = self.connect()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !tx.query_row("SELECT EXISTS(SELECT 1 FROM blueprints WHERE reference=?1 AND reference NOT IN (SELECT reference FROM disabled_blueprints))", [&p.blueprint], |r| r.get::<_,bool>(0))? {
            return Err(Error::Invalid("install and enable the exact source blueprint first"));
        }
        let consumer = format!("{PREFIX}{}", p.profile);
        let token = new_worker_token()?;
        if tx.execute(
            "INSERT INTO consumers(name,token_digest) VALUES (?1,?2) ON CONFLICT(name) DO NOTHING",
            params![consumer, digest(&token).as_slice()],
        )? == 0
        {
            return Err(Error::Invalid("wake profile version already installed"));
        }
        tx.execute("INSERT INTO wake_profiles(reference,consumer,blueprint,instruction,max_delay_seconds,remaining) VALUES (?1,?2,?3,?4,?5,?6)",
            params![p.profile,consumer,p.blueprint,p.instruction,p.max_delay_seconds,p.max_runs])?;
        tx.commit()?;
        Ok(json!({"profile":p.profile,"token":token}))
    }

    pub fn list_wake_profiles(&self) -> Result<Value> {
        let db = self.connect()?;
        let mut stmt = db.prepare("SELECT reference,blueprint,instruction,remaining FROM wake_profiles WHERE disabled=0 AND remaining>0 AND blueprint NOT IN (SELECT reference FROM disabled_blueprints) ORDER BY reference LIMIT 100")?;
        let profiles = stmt.query_map([], |r| Ok(json!({"profile":r.get::<_,String>(0)?,"blueprint":r.get::<_,String>(1)?,"instruction":r.get::<_,String>(2)?,"remaining":r.get::<_,u32>(3)?})))?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(json!({"profiles":profiles}))
    }

    pub fn disable_wake_profile(&self, reference: &str) -> Result<()> {
        if self.connect()?.execute(
            "UPDATE wake_profiles SET disabled=1 WHERE reference=?1",
            [reference],
        )? == 0
        {
            return Err(Error::NotFound);
        }
        Ok(())
    }
}

pub(crate) fn binding(db: &Connection, profile: &str, blueprint: &str) -> Result<String> {
    db.query_row("SELECT consumer FROM wake_profiles WHERE reference=?1 AND blueprint=?2 AND disabled=0 AND remaining>0", (profile, blueprint), |r| r.get(0)).optional()?
        .ok_or(Error::Invalid("no enabled wake profile with remaining runs for this blueprint"))
}

impl WorkerQueue {
    pub fn is_wake_host(&self) -> bool {
        self.consumer.starts_with(PREFIX)
    }

    /// One dispatch decision for an acknowledged event, independent of how many
    /// hosts claimed it. Natural listener expiry does not invalidate accepted work.
    pub fn begin_wake(&self, event_id: &str) -> Result<WakePermit> {
        let mut db = self.registry.connect()?;
        let tx = self.authorized_transaction(&mut db, TransactionBehavior::Immediate)?;
        let (listener, profile, instruction, acked, valid, issued): (String,String,String,bool,bool,bool) = tx.query_row(
            "SELECT l.id,p.reference,p.instruction,j.status='acknowledged',
                    p.disabled=0 AND p.blueprint NOT IN (SELECT reference FROM disabled_blueprints)
                    AND e.received_at+p.max_delay_seconds >= unixepoch(),
                    EXISTS(SELECT 1 FROM wake_starts WHERE event_id=e.id)
             FROM jobs j JOIN events e ON e.id=j.event_id JOIN listeners l ON l.id=e.listener_id
             JOIN wake_profiles p ON p.consumer=j.consumer AND p.reference=json_extract(l.spec,'$.wake_profile')
             WHERE j.event_id=?1 AND j.consumer=?2",
            (event_id,&self.consumer), |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))
        ).optional()?.ok_or(Error::NotFound)?;
        let permit = if issued {
            WakePermit::AlreadyIssued
        } else if !valid {
            WakePermit::Skipped
        } else if !acked {
            WakePermit::AwaitingAck
        } else {
            tx.execute("INSERT INTO wake_starts(event_id) VALUES (?1)", [event_id])?;
            audit(&tx, &listener, "wake.permit_issued", Some(event_id))?;
            WakePermit::Fresh {
                profile,
                instruction,
            }
        };
        tx.commit()?;
        Ok(permit)
    }
}
