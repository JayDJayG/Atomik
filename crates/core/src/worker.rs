use atomik_worker::{Claim, EventRecord, MAX_LEASE_SECONDS};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use sha2::{Digest, Sha256};

use crate::{Error, Registry, Result, generate_key, registry::audit};

pub(crate) fn digest(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

pub(crate) fn new_worker_token() -> Result<String> {
    Ok(format!("wrk_{}", generate_key()?))
}

fn validate_application_name(name: &str) -> Result<()> {
    // The application namespace excludes the reserved `wake:` prefix.
    if !(1..=64).contains(&name.len())
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
    {
        return Err(Error::Invalid(
            "consumer name must be 1..=64 ASCII letters, digits, underscores or hyphens",
        ));
    }
    Ok(())
}

/// Bound to the credential presented, not just the consumer name.
pub struct WorkerQueue {
    pub(crate) registry: Registry,
    pub(crate) consumer: String,
    token_digest: [u8; 32],
}

impl Registry {
    pub fn add_consumer(&self, name: &str) -> Result<String> {
        validate_application_name(name)?;
        let token = new_worker_token()?;
        let inserted = self.connect()?.execute(
            "INSERT INTO consumers(name,token_digest) VALUES (?1,?2)
            ON CONFLICT(name) DO NOTHING",
            params![name, digest(&token).as_slice()],
        )?;
        if inserted == 0 {
            return Err(Error::Invalid("consumer already registered"));
        }
        Ok(token)
    }

    /// Replace an existing application worker's bearer without changing its queue or grants.
    /// Only the digest is stored; the new token is returned once, after the update commits.
    pub fn rotate_consumer(&self, name: &str) -> Result<String> {
        validate_application_name(name)?;
        let token = new_worker_token()?;
        if self.connect()?.execute(
            "UPDATE consumers SET token_digest=?2 WHERE name=?1
             AND NOT EXISTS (SELECT 1 FROM wake_profiles WHERE consumer=?1)",
            params![name, digest(&token).as_slice()],
        )? == 0
        {
            return Err(Error::Invalid(
                "no registered application worker with that name",
            ));
        }
        Ok(token)
    }

    pub fn authorize_worker(&self, token: &str) -> Result<WorkerQueue> {
        if token.len() != 68 || !token.starts_with("wrk_") {
            return Err(Error::WorkerUnauthorized);
        }
        let token_digest = digest(token);
        let consumer = self
            .connect()?
            .query_row(
                "SELECT name FROM consumers WHERE token_digest=?1",
                [token_digest.as_slice()],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(Error::WorkerUnauthorized)?;
        Ok(WorkerQueue {
            registry: self.clone(),
            consumer,
            token_digest,
        })
    }
}

impl WorkerQueue {
    // Each operation (including each claim poll) checks the credential in its own transaction.
    // Writes already holding the writer lock and reads with a pre-rotation snapshot may finish.
    pub(crate) fn authorized_transaction<'a>(
        &self,
        db: &'a mut Connection,
        behavior: TransactionBehavior,
    ) -> Result<Transaction<'a>> {
        let tx = db.transaction_with_behavior(behavior)?;
        let current: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM consumers WHERE name=?1 AND token_digest=?2)",
            params![self.consumer, self.token_digest.as_slice()],
            |r| r.get(0),
        )?;
        if !current {
            return Err(Error::WorkerUnauthorized);
        }
        Ok(tx)
    }

    pub fn try_claim(&self, lease_seconds: u32) -> Result<Option<Claim>> {
        let mut db = self.registry.connect()?;
        let tx = self.authorized_transaction(&mut db, TransactionBehavior::Immediate)?;
        if !(1..=MAX_LEASE_SECONDS).contains(&lease_seconds) {
            return Err(Error::Invalid("lease must be between 1 and 300 seconds"));
        }

        let row: Option<(String, String)> = tx.query_row(
            "SELECT event_id,record FROM jobs WHERE consumer=?1 AND
                (status='pending' OR (status='leased' AND lease_until_ms<=CAST(unixepoch('subsec')*1000 AS INTEGER)))
             AND NOT EXISTS (
                 SELECT 1 FROM events e JOIN listeners l ON l.id=e.listener_id
                 JOIN disabled_blueprints d ON d.reference=json_extract(l.spec,'$.blueprint')
                 WHERE e.id=jobs.event_id)
             ORDER BY rowid LIMIT 1",
            [&self.consumer],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).optional()?;
        let Some((id, raw)) = row else {
            return Ok(None);
        };
        let record: EventRecord = serde_json::from_str(&raw).map_err(|_| Error::Corrupt)?;
        let claim_token = format!("clm_{}", generate_key()?);
        let lease_expires_at_ms = tx.query_row(
            "UPDATE jobs SET status='leased',claim_digest=?2,
             lease_until_ms=CAST(unixepoch('subsec')*1000 AS INTEGER)+?3*1000
             WHERE event_id=?1 RETURNING lease_until_ms",
            params![id, digest(&claim_token).as_slice(), lease_seconds],
            |r| r.get(0),
        )?;
        audit(&tx, &record.listener_id, "worker.claimed", Some(&id))?;
        tx.commit()?;
        Ok(Some(Claim {
            record,
            claim_token,
            lease_expires_at_ms,
        }))
    }

    pub fn acknowledge(&self, event_id: &str, claim_token: &str) -> Result<()> {
        let mut db = self.registry.connect()?;
        let tx = self.authorized_transaction(&mut db, TransactionBehavior::Immediate)?;
        self.acknowledge_tx(&tx, event_id, claim_token)?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn acknowledge_tx(
        &self,
        tx: &Transaction<'_>,
        event_id: &str,
        claim_token: &str,
    ) -> Result<()> {
        let updated = tx.execute(
            "UPDATE jobs SET status='acknowledged',claim_digest=NULL,lease_until_ms=NULL
            WHERE event_id=?1 AND consumer=?2 AND status='leased' AND claim_digest=?3
            AND lease_until_ms>CAST(unixepoch('subsec')*1000 AS INTEGER)",
            params![event_id, self.consumer, digest(claim_token).as_slice()],
        )?;
        if updated == 0 {
            return Err(Error::InvalidClaim);
        }
        let listener: String = tx.query_row(
            "SELECT listener_id FROM events WHERE id=?1",
            [event_id],
            |r| r.get(0),
        )?;
        audit(tx, &listener, "worker.acknowledged", Some(event_id))
    }
}
