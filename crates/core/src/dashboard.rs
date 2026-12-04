use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::Duration,
};

use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    Blueprint, DeliveryTarget, Error, MasterKey, Result, manifest,
    registry::{AUDIT_ACTION_SQL, LISTENER_STATUS_SQL},
};

const PAGE_SIZE: u16 = 30;

#[derive(Clone)]
pub struct Dashboard {
    path: PathBuf,
    registry_tag: [u8; 32],
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ActivityQuery {
    direction: Direction,
    status: String,
    period: Period,
    q: String,
    offset: u32,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Direction {
    #[default]
    All,
    Incoming,
    Outgoing,
}

#[derive(Default, Deserialize)]
enum Period {
    #[default]
    #[serde(rename = "all")]
    All,
    #[serde(rename = "24h")]
    Day,
    #[serde(rename = "7d")]
    Week,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConnectionQuery {
    kind: ConnectionKind,
    q: String,
    offset: u32,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ConnectionKind {
    #[default]
    Listeners,
    Sources,
    Destinations,
}

fn validate_search(q: &str) -> Result<()> {
    if q.chars().count() > 128 || q.chars().any(char::is_control) {
        return Err(Error::Invalid(
            "search must be at most 128 printable characters",
        ));
    }
    Ok(())
}

fn page(mut items: Vec<Value>, offset: u32) -> Value {
    let has_more = items.len() > usize::from(PAGE_SIZE);
    items.truncate(usize::from(PAGE_SIZE));
    json!({"items":items, "offset":offset, "page_size":PAGE_SIZE, "has_more":has_more})
}

fn optional_json<T: serde::de::DeserializeOwned>(raw: Option<String>) -> Result<Option<T>> {
    raw.as_deref()
        .map(serde_json::from_str)
        .transpose()
        .map_err(|_| Error::Corrupt)
}

impl Dashboard {
    /// Open an existing, current registry without creating, migrating, or writing to it.
    pub fn open(path: impl AsRef<Path>, key: MasterKey) -> Result<Self> {
        let dashboard = Self {
            path: path.as_ref().to_owned(),
            registry_tag: key.registry_tag(),
        };
        dashboard.connect()?;
        Ok(dashboard)
    }

    fn connect(&self) -> Result<Connection> {
        let db = Connection::open_with_flags(
            &self.path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        db.busy_timeout(Duration::from_secs(2))?;
        let version: u32 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version != crate::SCHEMA_VERSION {
            return Err(Error::Invalid(
                "dashboard requires an initialized, current registry; open it with an operator command first",
            ));
        }
        let tag: Vec<u8> = db.query_row("SELECT tag FROM registry_key", [], |r| r.get(0))?;
        if tag.as_slice() != self.registry_tag {
            return Err(Error::Invalid(
                "INBOX_MASTER_KEY does not match this registry",
            ));
        }
        Ok(db)
    }

    pub fn overview(&self) -> Result<Value> {
        let db = self.connect()?;
        db.query_row(
            "SELECT
                strftime('%Y-%m-%dT%H:%M:%SZ','now'),
                (SELECT count(*) FROM listeners l WHERE status='active' AND expires_at>unixepoch()
                    AND NOT EXISTS (SELECT 1 FROM wake_profiles w WHERE w.consumer=l.consumer AND (w.disabled OR w.remaining=0))),
                (SELECT count(*) FROM listeners),
                (SELECT count(*) FROM events),
                (SELECT count(*) FROM jobs j JOIN events e ON e.id=j.event_id
                    JOIN listeners l ON l.id=e.listener_id
                    WHERE (j.status='pending' OR (j.status='leased' AND j.lease_until_ms<=CAST(unixepoch('subsec')*1000 AS INTEGER)))
                    AND NOT EXISTS (SELECT 1 FROM disabled_blueprints d WHERE d.reference=json_extract(l.spec,'$.blueprint'))),
                (SELECT count(*) FROM jobs WHERE status='held'),
                (SELECT count(*) FROM jobs WHERE status='leased' AND lease_until_ms>CAST(unixepoch('subsec')*1000 AS INTEGER)),
                (SELECT count(*) FROM jobs j JOIN events e ON e.id=j.event_id
                    JOIN listeners l ON l.id=e.listener_id
                    JOIN disabled_blueprints d ON d.reference=json_extract(l.spec,'$.blueprint')
                    WHERE j.status='pending' OR (j.status='leased' AND j.lease_until_ms<=CAST(unixepoch('subsec')*1000 AS INTEGER))),
                (SELECT count(*) FROM outbox_destinations WHERE enabled=1),
                (SELECT count(*) FROM outbox_messages WHERE state IN ('queued','sending')),
                (SELECT count(*) FROM outbox_messages WHERE state='delivered'),
                (SELECT count(*) FROM outbox_messages WHERE state='failed'),
                (SELECT count(*) FROM outbox_messages WHERE state='queued' AND attempts>0 AND last_result IS NOT NULL),
                (SELECT count(*) FROM audit WHERE action='event.rejected' AND at>=unixepoch()-86400)",
            [],
            |r| {
                Ok(json!({
                    "observed_at":r.get::<_,String>(0)?,
                    "active_listeners":r.get::<_,i64>(1)?,
                    "listeners":r.get::<_,i64>(2)?,
                    "events":r.get::<_,i64>(3)?,
                    "waiting_jobs":r.get::<_,i64>(4)?,
                    "held_jobs":r.get::<_,i64>(5)?,
                    "leased_jobs":r.get::<_,i64>(6)?,
                    "blocked_jobs":r.get::<_,i64>(7)?,
                    "enabled_destinations":r.get::<_,i64>(8)?,
                    "outbound_pending":r.get::<_,i64>(9)?,
                    "outbound_accepted":r.get::<_,i64>(10)?,
                    "outbound_failed":r.get::<_,i64>(11)?,
                    "outbound_retrying":r.get::<_,i64>(12)?,
                    "rejected_24h":r.get::<_,i64>(13)?
                }))
            },
        )
        .map_err(Into::into)
    }

    pub fn activity(&self, query: ActivityQuery) -> Result<Value> {
        validate_search(&query.q)?;
        if query.status.len() > 40
            || !query
                .status
                .bytes()
                .all(|c| c.is_ascii_lowercase() || matches!(c, b'.' | b'_'))
        {
            return Err(Error::Invalid("invalid activity status"));
        }
        let direction = match query.direction {
            Direction::All => "all",
            Direction::Incoming => "incoming",
            Direction::Outgoing => "outgoing",
        };
        let seconds = match query.period {
            Period::All => 0,
            Period::Day => 86_400,
            Period::Week => 604_800,
        };
        let db = self.connect()?;
        let mut stmt = db.prepare(&format!(
            "WITH activity AS (
                SELECT 'audit' AS kind,a.rowid AS sort_id,a.at AS at,'incoming' AS direction,
                    {AUDIT_ACTION_SQL} AS status,json_extract(l.spec,'$.blueprint') AS connection,
                    a.listener_id,a.event_id,NULL AS message_id,l.consumer AS actor,
                    NULL AS attempts,NULL AS http_status,NULL AS last_result
                FROM audit a JOIN listeners l ON l.id=a.listener_id
                UNION ALL
                SELECT 'message',m.rowid,m.created_at,'outgoing',m.state,m.destination,
                    NULL,m.source_event,m.id,m.producer,m.attempts,m.http_status,m.last_result
                FROM outbox_messages m
            )
            SELECT kind,sort_id,strftime('%Y-%m-%dT%H:%M:%SZ',at,'unixepoch'),
                direction,status,connection,listener_id,event_id,message_id,actor,attempts,http_status,last_result
            FROM activity
            WHERE (?1='all' OR direction=?1)
                AND (?2='' OR ?2='all' OR status=?2)
                AND (?3=0 OR at>=unixepoch()-?3)
                AND (?4='' OR instr(lower(status || ' ' || connection || ' ' ||
                    coalesce(listener_id,'') || ' ' || coalesce(event_id,'') || ' ' ||
                    coalesce(message_id,'') || ' ' || coalesce(actor,'')),lower(?4))>0)
            ORDER BY at DESC,kind DESC,sort_id DESC LIMIT ?5 OFFSET ?6",
        ))?;
        let items = stmt
            .query_map(
                params![
                    direction,
                    query.status,
                    seconds,
                    query.q,
                    PAGE_SIZE + 1,
                    query.offset
                ],
                |r| {
                    let kind: String = r.get(0)?;
                    Ok(json!({
                        "audit_id":if kind=="audit" { Some(r.get::<_,i64>(1)?) } else { None },
                        "kind":kind,
                        "at":r.get::<_,String>(2)?,
                        "direction":r.get::<_,String>(3)?,
                        "status":r.get::<_,String>(4)?,
                        "connection":r.get::<_,String>(5)?,
                        "listener_id":r.get::<_,Option<String>>(6)?,
                        "event_id":r.get::<_,Option<String>>(7)?,
                        "message_id":r.get::<_,Option<String>>(8)?,
                        "actor":r.get::<_,Option<String>>(9)?,
                        "attempts":r.get::<_,Option<u32>>(10)?,
                        "http_status":r.get::<_,Option<u16>>(11)?,
                        "last_result":r.get::<_,Option<String>>(12)?
                    }))
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(page(items, query.offset))
    }

    pub fn connections(&self, query: ConnectionQuery) -> Result<Value> {
        validate_search(&query.q)?;
        let db = self.connect()?;
        let limit = PAGE_SIZE + 1;
        let args = params![query.q, limit, query.offset];
        let items = match query.kind {
            ConnectionKind::Sources => {
                let mut stmt = db.prepare(
                    "WITH sources(reference,origin,position) AS (
                        SELECT 'github','built-in',0 UNION ALL SELECT 'webhook','built-in',1
                        UNION ALL SELECT reference,'installed',2 FROM blueprints
                    )
                    SELECT s.reference,s.origin,
                        NOT EXISTS(SELECT 1 FROM disabled_blueprints d WHERE d.reference=s.reference),
                        (SELECT count(*) FROM listeners l WHERE json_extract(l.spec,'$.blueprint')=s.reference
                            AND l.status='active' AND l.expires_at>unixepoch()
                            AND NOT EXISTS (SELECT 1 FROM wake_profiles w WHERE w.consumer=l.consumer AND (w.disabled OR w.remaining=0))),
                        (SELECT count(*) FROM listeners l WHERE json_extract(l.spec,'$.blueprint')=s.reference)
                    FROM sources s WHERE instr(lower(s.reference),lower(?1))>0
                    ORDER BY s.position,s.reference LIMIT ?2 OFFSET ?3",
                )?;
                let rows = stmt
                    .query_map(args, |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, bool>(2)?,
                            r.get::<_, i64>(3)?,
                            r.get::<_, i64>(4)?,
                        ))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                rows.into_iter()
                    .map(|(reference, origin, enabled, active, listeners)| {
                        let contract = if origin == "installed" {
                            let blueprint =
                                Blueprint::try_from(reference.clone()).map_err(|_| Error::Corrupt)?;
                            let source =
                                manifest::resolve(&db, &blueprint)?.ok_or(Error::Corrupt)?;
                            Some(json!({"events":source.allowed_events(),"fields":source.public_fields(),
                                "verification":source.verification_scheme(),
                                "max_age_seconds":source.max_age_seconds()}))
                        } else {
                            None
                        };
                        Ok(json!({"kind":"source","reference":reference,"origin":origin,"enabled":enabled,
                            "active_listeners":active,"listeners":listeners,"contract":contract}))
                    })
                    .collect::<Result<Vec<_>>>()?
            }
            ConnectionKind::Listeners => {
                let mut stmt = db.prepare(&format!(
                    "SELECT l.id,json_extract(l.spec,'$.blueprint'),{LISTENER_STATUS_SQL},
                        NOT EXISTS(SELECT 1 FROM disabled_blueprints d WHERE d.reference=json_extract(l.spec,'$.blueprint')),
                        strftime('%Y-%m-%dT%H:%M:%SZ',l.created_at,'unixepoch'),
                        strftime('%Y-%m-%dT%H:%M:%SZ',l.expires_at,'unixepoch'),
                        l.event_count,l.max_events,l.consumer,
                        json_extract(l.spec,'$.params.events'),json_extract(l.spec,'$.filter')
                    FROM listeners l
                    WHERE instr(lower(l.id || ' ' || json_extract(l.spec,'$.blueprint') || ' ' || coalesce(l.consumer,'')),lower(?1))>0
                    ORDER BY l.rowid DESC LIMIT ?2 OFFSET ?3",
                ))?;
                let rows = stmt
                    .query_map(args, |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, bool>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, String>(5)?,
                            r.get::<_, u32>(6)?,
                            r.get::<_, u32>(7)?,
                            r.get::<_, Option<String>>(8)?,
                            r.get::<_, Option<String>>(9)?,
                            r.get::<_, Option<String>>(10)?,
                        ))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                rows.into_iter()
                    .map(|(id, source, status, enabled, created, expires, count, max, consumer, events, filter)| {
                        let blocked = if status == "blocked" { crate::wake::blocked_reason(&db,consumer.as_deref())? } else { None };
                        let events: Option<Vec<String>> = optional_json(events)?;
                        let filter: Option<BTreeMap<String, Value>> = optional_json(filter)?;
                        Ok(json!({"kind":"listener","listener_id":id,"source":source,"status":status,"blocked_reason":blocked,
                            "source_enabled":enabled,"created_at":created,"expires_at":expires,
                            "event_count":count,"max_events":max,"delivery":DeliveryTarget::from(consumer),
                            "events":events,"filter":filter}))
                    })
                    .collect::<Result<Vec<_>>>()?
            }
            ConnectionKind::Destinations => {
                let mut stmt = db.prepare(
                    "SELECT d.reference,d.enabled,json_extract(d.policy,'$.event'),
                        (SELECT json_group_array(producer) FROM
                            (SELECT producer FROM publish_grants WHERE destination=d.reference ORDER BY producer)),
                        (SELECT count(*) FROM outbox_messages m WHERE m.destination=d.reference AND m.state IN ('queued','sending')),
                        (SELECT count(*) FROM outbox_messages m WHERE m.destination=d.reference AND m.state='failed'),
                        json_extract(d.policy,'$.fields')
                    FROM outbox_destinations d
                    WHERE instr(lower(d.reference),lower(?1))>0
                        OR EXISTS(SELECT 1 FROM publish_grants g WHERE g.destination=d.reference AND instr(lower(g.producer),lower(?1))>0)
                    ORDER BY d.rowid DESC LIMIT ?2 OFFSET ?3",
                )?;
                let rows = stmt
                    .query_map(args, |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, bool>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, i64>(4)?,
                            r.get::<_, i64>(5)?,
                            r.get::<_, String>(6)?,
                        ))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                rows.into_iter()
                    .map(
                        |(reference, enabled, event, grants, pending, failed, raw_fields)| {
                            let producers: Vec<String> =
                                serde_json::from_str(&grants).map_err(|_| Error::Corrupt)?;
                            let fields: BTreeMap<String, manifest::Kind> =
                                serde_json::from_str(&raw_fields).map_err(|_| Error::Corrupt)?;
                            Ok(
                                json!({"kind":"destination","reference":reference,"enabled":enabled,
                            "event":event,"producers":producers,"pending":pending,"failed":failed,
                            "fields":fields}),
                            )
                        },
                    )
                    .collect::<Result<Vec<_>>>()?
            }
        };
        Ok(page(items, query.offset))
    }

    pub fn event(&self, id: &str) -> Result<Value> {
        let mut db = self.connect()?;
        let tx = db.transaction()?;
        let event = tx
            .query_row(
                "SELECT e.listener_id,json_extract(l.spec,'$.blueprint'),
                strftime('%Y-%m-%dT%H:%M:%SZ',e.received_at,'unixepoch'),
                j.status,j.consumer,
                j.status='leased' AND j.lease_until_ms<=CAST(unixepoch('subsec')*1000 AS INTEGER),
                CASE WHEN length(CAST(e.summary AS BLOB))<=16384 THEN e.summary END,
                coalesce(length(CAST(e.summary AS BLOB))>16384,0),
                NOT EXISTS(SELECT 1 FROM disabled_blueprints d WHERE d.reference=json_extract(l.spec,'$.blueprint'))
            FROM events e JOIN jobs j ON j.event_id=e.id JOIN listeners l ON l.id=e.listener_id
            WHERE e.id=?1",
                [id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, bool>(5)?,
                        r.get::<_, Option<String>>(6)?,
                        r.get::<_, bool>(7)?,
                        r.get::<_, bool>(8)?,
                    ))
                },
            )
            .optional()?
            .ok_or(Error::NotFound)?;
        let summary: Option<Value> = event
            .6
            .as_deref()
            .map(serde_json::from_str)
            .transpose()
            .map_err(|_| Error::Corrupt)?;
        let mut stmt = tx.prepare(&format!(
            "SELECT {AUDIT_ACTION_SQL},strftime('%Y-%m-%dT%H:%M:%SZ',a.at,'unixepoch')
            FROM audit a JOIN listeners l ON l.id=a.listener_id WHERE a.event_id=?1 ORDER BY a.rowid DESC LIMIT 101",
        ))?;
        let mut timeline = stmt
            .query_map([id], |r| {
                Ok(json!({"action":r.get::<_,String>(0)?,"at":r.get::<_,String>(1)?}))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let timeline_truncated = timeline.len() > 100;
        timeline.truncate(100);
        timeline.reverse();
        drop(stmt);
        let related = tx
            .query_row(
                "SELECT id,destination,state,strftime('%Y-%m-%dT%H:%M:%SZ',created_at,'unixepoch')
                FROM outbox_messages WHERE source_event=?1",
                [id],
                |r| {
                    Ok(json!({"message_id":r.get::<_,String>(0)?,"destination":r.get::<_,String>(1)?,
                        "state":r.get::<_,String>(2)?,"created_at":r.get::<_,String>(3)?}))
                },
            )
            .optional()?;
        Ok(
            json!({"event_id":id,"listener_id":event.0,"source":event.1,"received_at":event.2,
            "dispatch_status":event.3,"delivery":DeliveryTarget::from(event.4),"lease_expired":event.5,
            "untrusted_summary":summary,"summary_omitted":event.7,"source_enabled":event.8,"timeline":timeline,
            "timeline_truncated":timeline_truncated,"related_message":related}),
        )
    }

    pub fn message(&self, id: &str) -> Result<Value> {
        let db = self.connect()?;
        db.query_row(
            "SELECT destination,producer,state,attempts,http_status,last_result,source_event,
                strftime('%Y-%m-%dT%H:%M:%SZ',created_at,'unixepoch'),
                state='sending' AND lease_until<=unixepoch()
            FROM outbox_messages WHERE id=?1",
            [id],
            |r| Ok(json!({"message_id":id,"destination":r.get::<_,String>(0)?,
                "producer":r.get::<_,String>(1)?,"state":r.get::<_,String>(2)?,
                "attempts":r.get::<_,u32>(3)?,"http_status":r.get::<_,Option<u16>>(4)?,
                "last_result":r.get::<_,Option<String>>(5)?,"source_event":r.get::<_,Option<String>>(6)?,
                "created_at":r.get::<_,String>(7)?,"lease_expired":r.get::<_,bool>(8)?})),
        ).optional()?.ok_or(Error::MessageNotFound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_final_page_does_not_advertise_an_empty_next_page() {
        let rows: Vec<Value> = (30..60).map(Value::from).collect();
        let last = page(rows.clone(), 30);
        assert_eq!(last["has_more"], false);
        let mut with_next = rows.clone();
        with_next.push(60.into());
        let more = page(with_next, 30);
        assert_eq!(more["has_more"], true);
        assert_eq!(more["items"], json!(rows));
        assert_eq!(last["items"], more["items"]);
        assert_eq!(more["offset"], 30);
    }

    #[test]
    fn search_limit_counts_printable_characters_not_utf8_bytes() {
        let full = "\u{00e9}".repeat(128);
        assert!(validate_search(&full).is_ok());
        for bad in [format!("{full}x"), "line\nbreak".into()] {
            assert!(matches!(validate_search(&bad), Err(Error::Invalid(_))));
        }
    }
}
