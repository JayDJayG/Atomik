use std::{collections::BTreeMap, env};

use atomik_worker::{AckRequest, OutboxState, PublishReceipt, PublishRequest};
use hmac::{Hmac, Mac};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;
use url::{Host, Url};

use crate::{
    Error, Registry, Result, WorkerQueue, crypto,
    manifest::{self, Kind},
    worker::digest,
};

const MAX_ATTEMPTS: u32 = 5;
const MAX_PENDING: i64 = 256;
const NO_SIGNING_KEY: &str = "signing_key_unavailable";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Destination {
    schema_version: u32,
    name: String,
    version: u32,
    url: String,
    event: String,
    secret_ref: String,
    fields: BTreeMap<String, Kind>,
}

impl Destination {
    fn reference(&self) -> String {
        format!("{}@{}", self.name, self.version)
    }

    fn validate(&self) -> Result<Url> {
        if self.schema_version != 1
            || !manifest::name(&self.name)
            || self.version == 0
            || !manifest::symbol(&self.event)
            || !manifest::valid_secret_ref(&self.secret_ref)
            || self.fields.len() > 16
            || !self.fields.keys().all(|k| manifest::name(k))
        {
            return Err(Error::Invalid(
                "invalid destination version, event, secret alias or fields",
            ));
        }
        let bad = || {
            Error::Invalid(
                "expected a fixed HTTPS endpoint (HTTP only for a literal loopback address), without userinfo, query or fragment",
            )
        };
        if self.url.len() > 2048 || self.url.contains(['\\', '\r', '\n', '\t', ' ']) {
            return Err(bad());
        }
        let url = Url::parse(&self.url).map_err(|_| bad())?;
        let local = matches!(url.host(), Some(Host::Ipv4(ip)) if ip.is_loopback())
            || matches!(url.host(), Some(Host::Ipv6(ip)) if ip.is_loopback());
        if url.host().is_none()
            || !(url.scheme() == "https" || url.scheme() == "http" && local)
            || url.port() == Some(0)
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(bad());
        }
        Ok(url)
    }

    fn load(raw: &str, reference: &str) -> Result<Self> {
        let value: Self = serde_json::from_str(raw).map_err(|_| Error::Corrupt)?;
        value.validate().map_err(|_| Error::Corrupt)?;
        if value.reference() != reference {
            return Err(Error::Corrupt);
        }
        Ok(value)
    }

    fn check(&self, m: &PublishRequest) -> Result<()> {
        if !manifest::symbol(&m.idempotency_key)
            || m.fields.len() != self.fields.len()
            || self.fields.iter().any(|(k, kind)| {
                !m.fields
                    .get(k)
                    .is_some_and(|v| kind.extract(&json!(v)).is_some())
            })
        {
            return Err(Error::Invalid(
                "expected a stable publish key and exactly the destination's bounded typed fields",
            ));
        }
        Ok(())
    }
}

fn receipt(db: &Connection, id: &str, producer: Option<&str>) -> Result<PublishReceipt> {
    let (destination, state, attempts, http_status, last_result): (
        String,
        String,
        u32,
        Option<u16>,
        Option<String>,
    ) = db
        .query_row(
            "SELECT destination,state,attempts,http_status,last_result FROM outbox_messages
            WHERE id=?1 AND (?2 IS NULL OR producer=?2)",
            params![id, producer],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?
        .ok_or(Error::MessageNotFound)?;
    let state: OutboxState = serde_json::from_value(state.into()).map_err(|_| Error::Corrupt)?;
    Ok(PublishReceipt {
        message_id: id.into(),
        destination,
        state,
        attempts,
        http_status,
        last_result,
    })
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
enum Recovery {
    RetryConfig,
    ReconcilePriorAttempts,
    PermissionWithdrawn,
}

struct ConfigBlock {
    producer: String,
    policy: Destination,
    recovery: Recovery,
}

fn config_block(db: &Connection, r: &PublishReceipt) -> Result<Option<ConfigBlock>> {
    if r.state != OutboxState::Failed || r.last_result.as_deref() != Some(NO_SIGNING_KEY) {
        return Ok(None);
    }
    let (producer, raw, authorized): (String, String, bool) = db.query_row(
        "SELECT m.producer,d.policy,d.enabled AND EXISTS (
            SELECT 1 FROM publish_grants g JOIN consumers c ON c.name=g.producer
            WHERE g.producer=m.producer AND g.destination=m.destination)
         FROM outbox_messages m JOIN outbox_destinations d ON d.reference=m.destination
         WHERE m.id=?1 AND m.destination=?2",
        (&r.message_id, &r.destination),
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    // The last result describes only the last lease. Older leases may have sent
    // the body (including a lease that expired without recording its result).
    let recovery = if !authorized {
        Recovery::PermissionWithdrawn
    } else if r.attempts == 1 && r.http_status.is_none() {
        Recovery::RetryConfig
    } else {
        Recovery::ReconcilePriorAttempts
    };
    Ok(Some(ConfigBlock {
        producer,
        policy: Destination::load(&raw, &r.destination)?,
        recovery,
    }))
}

fn check_capacity(db: &Connection, producer: &str) -> Result<()> {
    let pending: i64 = db.query_row(
        "SELECT count(*) FROM outbox_messages WHERE producer=?1 AND state IN ('queued','sending')",
        [producer],
        |r| r.get(0),
    )?;
    if pending >= MAX_PENDING {
        return Err(Error::OutboxFull);
    }
    Ok(())
}

fn cancel_unsent(db: &Connection, producer: Option<&str>, destination: &str) -> Result<()> {
    db.execute(
        "UPDATE outbox_messages SET state='cancelled',lease=NULL,lease_until=NULL,http_status=NULL,
         last_result=CASE WHEN state='sending' THEN 'withdrawn_inflight_outcome_unknown' ELSE 'permission_withdrawn' END
         WHERE destination=?1 AND (?2 IS NULL OR producer=?2) AND (state IN ('queued','sending')
            OR (state='failed' AND last_result=?3 AND attempts=1 AND http_status IS NULL))",
        params![destination, producer, NO_SIGNING_KEY],
    )?;
    Ok(())
}

impl Registry {
    pub fn install_destination(&self, bytes: &[u8]) -> Result<String> {
        if bytes.len() > crate::MAX_MANIFEST_BYTES {
            return Err(Error::Invalid("destination exceeds 16 KiB"));
        }
        let policy: Destination = serde_json::from_value(crate::signed_json::object(bytes)?)
            .map_err(|_| {
                Error::Invalid("invalid destination policy; check types and unknown fields")
            })?;
        policy.validate()?;
        let reference = policy.reference();
        if self.connect()?.execute(
            "INSERT INTO outbox_destinations(reference,policy) VALUES (?1,?2)
            ON CONFLICT(reference) DO NOTHING",
            (
                &reference,
                serde_json::to_string(&policy).map_err(|_| Error::Corrupt)?,
            ),
        )? == 0
        {
            return Err(Error::Invalid("destination version already installed"));
        }
        Ok(reference)
    }

    pub fn grant_publish(&self, producer: &str, destination: &str) -> Result<()> {
        let mut db = self.connect()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM consumers,outbox_destinations
            WHERE name=?1 AND reference=?2 AND enabled=1)",
            (producer, destination),
            |r| r.get::<_, bool>(0),
        )? {
            return Err(Error::Invalid(
                "expected a registered worker and enabled destination",
            ));
        }
        if tx.execute(
            "INSERT INTO publish_grants VALUES (?1,?2) ON CONFLICT DO NOTHING",
            (producer, destination),
        )? == 1
        {
            // Pre-upgrade revocation left failed configuration receipts behind.
            // A new grant must not bring work from a withdrawn grant back to life.
            cancel_unsent(&tx, Some(producer), destination)?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn revoke_publish(&self, producer: &str, destination: &str) -> Result<()> {
        self.stop_publications(Some(producer), destination)
    }

    pub fn disable_destination(&self, destination: &str) -> Result<()> {
        self.stop_publications(None, destination)
    }

    fn stop_publications(&self, producer: Option<&str>, destination: &str) -> Result<()> {
        let mut db = self.connect()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(owner) = producer {
            if tx.execute(
                "DELETE FROM publish_grants WHERE producer=?1 AND destination=?2",
                (owner, destination),
            )? == 0
            {
                return Err(Error::Invalid("publish grant does not exist"));
            }
        } else if tx.execute(
            "UPDATE outbox_destinations SET enabled=0 WHERE reference=?1",
            [destination],
        )? == 0
        {
            return Err(Error::Invalid("destination does not exist"));
        }
        cancel_unsent(&tx, producer, destination)?;
        tx.commit()?;
        Ok(())
    }

    pub fn outbox_receipt(&self, id: &str) -> Result<PublishReceipt> {
        receipt(&self.connect()?, id, None)
    }

    /// Diagnose the recorded configuration failure without reading the sender's environment.
    pub fn operator_outbox_receipt(&self, id: &str) -> Result<Value> {
        let mut db = self.connect()?;
        let tx = db.transaction()?;
        let r = receipt(&tx, id, None)?;
        let mut value = json!(r);
        if let Some(block) = config_block(&tx, &r)? {
            value["configuration_blocked"] = json!({
                "signing_key_env": signing_key_env(&block.policy.secret_ref),
                "recovery": block.recovery,
            });
        }
        Ok(value)
    }
}

impl WorkerQueue {
    pub fn publish(&self, m: &PublishRequest) -> Result<PublishReceipt> {
        self.enqueue(m, None)
    }

    pub fn acknowledge_and_publish(
        &self,
        claim: &AckRequest,
        m: &PublishRequest,
    ) -> Result<PublishReceipt> {
        self.enqueue(m, Some(claim))
    }

    pub fn outbox_receipt(&self, id: &str) -> Result<PublishReceipt> {
        let mut db = self.registry.connect()?;
        let tx = self.authorized_transaction(&mut db, TransactionBehavior::Deferred)?;
        receipt(&tx, id, Some(&self.consumer))
    }

    fn enqueue(&self, m: &PublishRequest, claim: Option<&AckRequest>) -> Result<PublishReceipt> {
        let mut db = self.registry.connect()?;
        let tx = self.authorized_transaction(&mut db, TransactionBehavior::Immediate)?;
        let raw: String = tx
            .query_row(
                "SELECT d.policy FROM publish_grants g JOIN outbox_destinations d
            ON g.destination=d.reference WHERE g.producer=?1 AND d.reference=?2 AND d.enabled=1",
                (&self.consumer, &m.destination),
                |r| r.get(0),
            )
            .optional()?
            .ok_or(Error::PublishForbidden)?;
        let policy = Destination::load(&raw, &m.destination)?;
        policy.check(m)?;
        let event = claim.map(|c| c.event_id.as_str());
        let token = claim.map(|c| digest(&c.claim_token));
        let prior = tx
            .query_row(
                "SELECT id,json_extract(body,'$.fields'),source_event,source_claim_digest FROM outbox_messages
            WHERE producer=?1 AND destination=?2 AND publish_key=?3",
                (&self.consumer, &m.destination, &m.idempotency_key),
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, Option<Vec<u8>>>(3)?,
                    ))
                },
            )
            .optional()?;
        if let Some((id, old, source, ack)) = prior {
            let old: serde_json::Value = serde_json::from_str(&old).map_err(|_| Error::Corrupt)?;
            if old != json!(m.fields) || source.as_deref() != event {
                return Err(Error::PublishConflict);
            }
            if ack.as_deref() != token.as_ref().map(|t| t.as_slice()) {
                return Err(Error::InvalidClaim);
            }
            return receipt(&tx, &id, Some(&self.consumer));
        }
        if let Some(c) = claim {
            self.acknowledge_tx(&tx, &c.event_id, &c.claim_token)?;
        }
        check_capacity(&tx, &self.consumer)?;
        let id = crypto::new_id("msg")?;
        let created: i64 = tx.query_row("SELECT unixepoch()", [], |r| r.get(0))?;
        let body = json!({"schema_version":1,"message_id":id,"destination":m.destination,
            "event":policy.event,"created_at":created,"fields":m.fields})
        .to_string();
        tx.execute(
            "INSERT INTO outbox_messages(id,producer,destination,publish_key,body,source_event,source_claim_digest,created_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![id,self.consumer,m.destination,m.idempotency_key,body,event,token.as_ref().map(|t|t.as_slice()),created],
        )?;
        let response = receipt(&tx, &id, None)?;
        tx.commit()?;
        Ok(response)
    }
}

/// Sender-only lease; neither the endpoint nor credentials are part of a producer receipt.
pub struct SendAttempt {
    pub message_id: String,
    pub url: Url,
    pub secret_ref: String,
    pub body: Vec<u8>,
    lease: String,
    number: u32,
}

fn signing_key_env(alias: &str) -> String {
    format!("INBOX_OUTBOX_SECRET_{alias}")
}

impl SendAttempt {
    /// Sign the saved wire bytes in the sender process, before any network I/O.
    pub fn signature(&self) -> Option<String> {
        let key = env::var(signing_key_env(&self.secret_ref))
            .ok()
            .filter(|s| (32..=512).contains(&s.len()) && !s.chars().any(char::is_control))?;
        let mut mac =
            Hmac::<Sha256>::new_from_slice(key.as_bytes()).expect("HMAC accepts any key length");
        mac.update(&self.body);
        Some(format!(
            "sha256={}",
            hex::encode(mac.finalize().into_bytes())
        ))
    }
}

#[derive(Clone, Copy)]
pub enum AttemptResult {
    Http(u16),
    Transport,
    NotConfigured,
    AddressDenied,
}

// Both callers hold an immediate transaction from selection through lease acquisition.
fn lease_send(
    tx: &Transaction<'_>,
    id: String,
    body: String,
    policy: Destination,
) -> Result<SendAttempt> {
    let lease = crypto::new_id("send")?;
    let number = tx.query_row(
        "UPDATE outbox_messages SET state='sending',lease=?2,lease_until=unixepoch()+30,attempts=attempts+1
         WHERE id=?1 AND attempts<?3 RETURNING attempts",
        params![id, lease, MAX_ATTEMPTS],
        |r| r.get(0),
    )?;
    Ok(SendAttempt {
        message_id: id,
        url: Url::parse(&policy.url).map_err(|_| Error::Corrupt)?,
        secret_ref: policy.secret_ref,
        body: body.into_bytes(),
        lease,
        number,
    })
}

impl Registry {
    pub fn next_send(&self) -> Result<Option<SendAttempt>> {
        let mut db = self.connect()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("UPDATE outbox_messages SET state='failed',lease=NULL,lease_until=NULL,last_result='final_lease_expired'
            WHERE state='sending' AND lease_until<=unixepoch() AND attempts>=?1",[MAX_ATTEMPTS])?;
        let row = tx
            .query_row(
                "SELECT m.id,m.destination,m.body,d.policy
            FROM outbox_messages m JOIN outbox_destinations d ON d.reference=m.destination
            JOIN publish_grants g ON g.destination=m.destination AND g.producer=m.producer
            WHERE d.enabled=1 AND m.attempts<?1 AND ((m.state='queued' AND m.due<=unixepoch())
            OR (m.state='sending' AND m.lease_until<=unixepoch())) ORDER BY m.due,m.rowid LIMIT 1",
                [MAX_ATTEMPTS],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()?;
        let Some((id, dest, body, raw)) = row else {
            tx.commit()?;
            return Ok(None);
        };
        let policy = Destination::load(&raw, &dest)?;
        let attempt = lease_send(&tx, id, body, policy)?;
        tx.commit()?;
        Ok(Some(attempt))
    }

    /// Operator only. Claim exactly one provably unsent config failure and sign it
    /// in this process. No queued interval, attempt refund, or lease on a bad key.
    pub fn retry_config(&self, id: &str) -> Result<(SendAttempt, String)> {
        let mut db = self.connect()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        self.verify_key(&tx)?;
        let r = receipt(&tx, id, None)?;
        let block = config_block(&tx, &r)?.ok_or(Error::Invalid(
            "retry-config requires a failed signing_key_unavailable receipt",
        ))?;
        match block.recovery {
            Recovery::PermissionWithdrawn => return Err(Error::PublishForbidden),
            Recovery::ReconcilePriorAttempts => {
                return Err(Error::Invalid(
                    "prior sends cannot be ruled out; reconcile this message ID with the receiver",
                ));
            }
            Recovery::RetryConfig => {}
        }
        check_capacity(&tx, &block.producer)?;
        let body: String =
            tx.query_row("SELECT body FROM outbox_messages WHERE id=?1", [id], |r| {
                r.get(0)
            })?;
        let envelope = crate::signed_json::object(body.as_bytes()).map_err(|_| Error::Corrupt)?;
        if envelope["message_id"] != id
            || envelope["destination"] != r.destination
            || envelope["event"] != block.policy.event
            || envelope["schema_version"] != 1
        {
            return Err(Error::Corrupt);
        }
        let attempt = lease_send(&tx, r.message_id, body, block.policy)?;
        let signature = attempt.signature().ok_or(Error::Invalid(
            "destination signing key missing or invalid in this sender; see `inbox outbox show <message_id>` for the variable (32–512 UTF-8 bytes, no control characters)",
        ))?;
        tx.commit()?;
        Ok((attempt, signature))
    }

    /// False if the attempt was withdrawn or another sender recovered its lease.
    pub fn finish_send(&self, a: &SendAttempt, result: AttemptResult) -> Result<bool> {
        let (delivered, retry, code, reason) = match result {
            AttemptResult::Http(code) => (
                (200..300).contains(&code),
                matches!(code, 408 | 425 | 429 | 500..=599),
                Some(code),
                "http_response",
            ),
            AttemptResult::Transport => (false, true, None, "transport_error"),
            AttemptResult::NotConfigured => (false, false, None, NO_SIGNING_KEY),
            AttemptResult::AddressDenied => (false, false, None, "destination_denied"),
        };
        let state = if delivered {
            "delivered"
        } else if retry && a.number < MAX_ATTEMPTS {
            "queued"
        } else {
            "failed"
        };
        Ok(self.connect()?.execute("UPDATE outbox_messages SET state=?3,lease=NULL,lease_until=NULL,
            due=unixepoch()+?4,http_status=?5,last_result=?6 WHERE id=?1 AND state='sending' AND lease=?2 AND lease_until>unixepoch()",
            params![a.message_id,a.lease,state,1u32 << (a.number-1),code,reason])? == 1)
    }
}
