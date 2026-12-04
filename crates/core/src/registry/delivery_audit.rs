use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::{Value, json};

use super::{Delivery, LISTENER_STATUS_SQL, Registry};
use crate::{Error, Result};

const ATTEMPT: &str =
    "action IN ('event.received','event.matched','event.skipped','event.rejected',
    'event.duplicate','event.inactive','event.rate_limited')";

pub(super) fn initialize(db: &Connection) -> Result<()> {
    // Additive for existing registries and older writers: a missing reason means unknown.
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('audit') WHERE name='delivery_reason')",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        db.execute("ALTER TABLE audit ADD COLUMN delivery_reason TEXT", [])?;
    }
    db.execute(
        &format!(
            "CREATE INDEX IF NOT EXISTS listener_attempt ON audit(listener_id) WHERE {ATTEMPT}"
        ),
        [],
    )?;
    Ok(())
}

fn latest(column: &'static str) -> String {
    format!(
        "SELECT {column} FROM audit INDEXED BY listener_attempt
         WHERE listener_id=?1 AND {ATTEMPT} ORDER BY rowid DESC LIMIT 1"
    )
}

pub(super) fn rate_limited(db: &Connection, id: &str) -> Result<()> {
    // Reuse the last marker only if no other attempt intervened. A NULL rowid
    // appends; repeated hits within the same second don't even update the row.
    let marker = latest("CASE WHEN action='event.rate_limited' THEN rowid END");
    db.execute(
        &format!(
            "INSERT INTO audit(rowid,listener_id,action) VALUES (({marker}),?1,'event.rate_limited')
             ON CONFLICT(rowid) DO UPDATE SET at=excluded.at WHERE audit.at!=excluded.at"
        ),
        [id],
    )?;
    Ok(())
}

type Advice = (&'static str, &'static str);

pub(super) const SIGNATURE: Advice = (
    "invalid_signature",
    "Check the sender's signing configuration and sign the exact request bytes.",
);
pub(super) const CREDENTIAL: Advice = (
    "credential_unavailable",
    "Ask the operator to provision the configured signing credential.",
);
pub(super) const HEADERS: Advice = (
    "invalid_headers",
    "Check that required delivery headers are present once and have valid values.",
);
pub(super) const JSON: Advice = (
    "invalid_json",
    "Send JSON in the format required by the source and sign those exact bytes.",
);
pub(super) const IDENTITY: Advice = (
    "invalid_identity",
    "Check the signed delivery ID and event type required by the source.",
);
pub(super) const PROJECTION: Advice = (
    "invalid_event",
    "Check the source's timestamp and declared field requirements.",
);
pub(super) const EXPIRED: Advice = (
    "listener_expired",
    "Create a new listener and update the sender's URL.",
);
pub(super) const CANCELLED: Advice = (
    "listener_cancelled",
    "Create a new listener and update the sender's URL.",
);
pub(super) const WAKE_PROFILE: Advice = (
    "wake_profile_unavailable",
    "Ask the operator to check the wake profile and its remaining runs.",
);
pub(super) const WAKE_DISABLED: Advice = (
    "wake_profile_disabled",
    "Ask the operator about the disabled wake profile.",
);
pub(super) const WAKE_EXHAUSTED: Advice = (
    "wake_budget_exhausted",
    "The shared run budget is exhausted. An operator must approve a new profile version.",
);
pub(super) const UNKNOWN: Advice = (
    "unknown",
    "Check the sender's delivery record; the audit does not specify a cause.",
);

pub(super) fn deny(
    tx: Transaction<'_>,
    id: &str,
    action: &'static str,
    (reason, _): Advice,
    error: Error,
) -> Result<Delivery> {
    tx.execute(
        "INSERT INTO audit(listener_id,action,delivery_reason) VALUES (?1,?2,?3)",
        params![id, action, reason],
    )?;
    tx.commit()?;
    Err(error)
}

fn describe(action: Option<&str>, reason: Option<&str>, active: bool) -> (&'static str, Advice) {
    let known = |choices: &[Advice]| {
        choices
            .iter()
            .copied()
            .find(|(code, _)| Some(*code) == reason)
            .unwrap_or(UNKNOWN)
    };
    match action {
        None => (
            "no_delivery",
            (
                "no_recorded_attempt",
                if active {
                    "Check the listener URL and the sender's delivery history."
                } else {
                    "Create a new listener before sending a test delivery."
                },
            ),
        ),
        Some("event.matched") => (
            "accepted",
            ("matched", "No retry is needed; inspect the recorded event."),
        ),
        Some("event.skipped") => (
            "skipped",
            (
                "policy_mismatch",
                "Check the selected events and filter criteria against the intended delivery.",
            ),
        ),
        Some("event.duplicate") => (
            "duplicate",
            (
                "already_accepted",
                "Use the original event; no new event was created.",
            ),
        ),
        Some("event.rejected") => (
            "rejected",
            known(&[SIGNATURE, CREDENTIAL, HEADERS, JSON, IDENTITY, PROJECTION]),
        ),
        Some("event.inactive") => (
            "inactive",
            known(&[
                EXPIRED,
                CANCELLED,
                WAKE_PROFILE,
                WAKE_DISABLED,
                WAKE_EXHAUSTED,
            ]),
        ),
        Some("event.rate_limited") => (
            "rate_limited",
            (
                "rate_limit",
                "Back off until the next minute before retrying an active listener.",
            ),
        ),
        // Older writers could commit event.received without a terminal action.
        _ => (
            "unknown",
            (
                "unknown",
                "Check the sender's delivery record; only receipt was recorded.",
            ),
        ),
    }
}

impl Registry {
    pub fn last_delivery(&self, listener_id: &str) -> Result<Value> {
        // One snapshot; neither current listener state nor an older match implies
        // an outcome for the latest attempt.
        self.connect()?.query_row(
            &format!("SELECT {LISTENER_STATUS_SQL},
                a.action,a.delivery_reason,strftime('%Y-%m-%dT%H:%M:%SZ',a.at,'unixepoch'),
                CASE WHEN a.action IN ('event.matched','event.duplicate') THEN a.event_id END
                FROM listeners l LEFT JOIN audit a ON a.rowid=({}) WHERE l.id=?1", latest("rowid")),
            [listener_id],
            |r| {
                let status: String = r.get(0)?;
                let (outcome, (reason, remediation)) = describe(
                    r.get::<_, Option<String>>(1)?.as_deref(),
                    r.get::<_, Option<String>>(2)?.as_deref(),
                    status == "active",
                );
                Ok(json!({
                    "listener_id": listener_id, "status": status, "outcome": outcome, "reason": reason,
                    "at": r.get::<_, Option<String>>(3)?, "event_id": r.get::<_, Option<String>>(4)?,
                    "remediation": remediation,
                }))
            },
        ).optional()?.ok_or(Error::NotFound)
    }
}
