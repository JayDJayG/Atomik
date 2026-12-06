use std::collections::BTreeMap;

use atomik_worker::{AckRequest, OutboxState, PublishReceipt, PublishRequest};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::json;
use url::{Host, Url};

use crate::{
    Error, Registry, Result, WorkerQueue, crypto,
    manifest::{self, Kind},
    worker::digest,
};

const MAX_ATTEMPTS: u32 = 5;
const MAX_PENDING: i64 = 256;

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
        tx.execute(
            "INSERT INTO publish_grants VALUES (?1,?2) ON CONFLICT DO NOTHING",
            (producer, destination),
        )?;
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
        tx.execute("UPDATE outbox_messages SET state='cancelled',lease=NULL,lease_until=NULL,http_status=NULL,
            last_result=CASE WHEN state='sending' THEN 'withdrawn_inflight_outcome_unknown' ELSE 'permission_withdrawn' END
            WHERE destination=?1 AND (?2 IS NULL OR producer=?2) AND state IN ('queued','sending')",params![destination,producer])?;
        tx.commit()?;
        Ok(())
    }

    pub fn outbox_receipt(&self, id: &str) -> Result<PublishReceipt> {
        receipt(&self.connect()?, id, None)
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
        let tx = db.transaction()?;
        self.require_current(&tx)?;
        receipt(&tx, id, Some(&self.consumer))
    }

    fn enqueue(&self, m: &PublishRequest, claim: Option<&AckRequest>) -> Result<PublishReceipt> {
        let mut db = self.registry.connect()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        self.require_current(&tx)?;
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
        let pending: i64 = tx.query_row(
            "SELECT count(*) FROM outbox_messages WHERE producer=?1
            AND state IN ('queued','sending')",
            [&self.consumer],
            |r| r.get(0),
        )?;
        if pending >= MAX_PENDING {
            return Err(Error::OutboxFull);
        }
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

#[derive(Clone, Copy)]
pub enum AttemptResult {
    Http(u16),
    Transport,
    NotConfigured,
    AddressDenied,
}

impl Registry {
    pub fn next_send(&self) -> Result<Option<SendAttempt>> {
        let mut db = self.connect()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("UPDATE outbox_messages SET state='failed',lease=NULL,lease_until=NULL,last_result='final_lease_expired'
            WHERE state='sending' AND lease_until<=unixepoch() AND attempts>=?1",[MAX_ATTEMPTS])?;
        let row = tx
            .query_row(
                "SELECT m.id,m.destination,m.body,m.attempts,d.policy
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
                        r.get::<_, u32>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((id, dest, body, attempts, raw)) = row else {
            tx.commit()?;
            return Ok(None);
        };
        let policy = Destination::load(&raw, &dest)?;
        let lease = crypto::new_id("send")?;
        tx.execute("UPDATE outbox_messages SET state='sending',lease=?2,lease_until=unixepoch()+30,attempts=attempts+1 WHERE id=?1",
            (&id,&lease))?;
        let url = Url::parse(&policy.url).map_err(|_| Error::Corrupt)?;
        tx.commit()?;
        Ok(Some(SendAttempt {
            message_id: id,
            url,
            secret_ref: policy.secret_ref,
            body: body.into_bytes(),
            lease,
            number: attempts + 1,
        }))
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
            AttemptResult::NotConfigured => (false, false, None, "signing_key_unavailable"),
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
