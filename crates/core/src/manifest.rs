use std::{
    collections::{BTreeMap, BTreeSet},
    env,
};

use atomik_worker::{EventData, FieldValue};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};

use crate::{Blueprint, Error, ListenRequest, Registry, Result, crypto};

pub const MAX_MANIFEST_BYTES: usize = 16 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Manifest {
    schema_version: u32,
    name: String,
    version: u32,
    verify: Verification,
    event: EventSelector,
    delivery_id: String,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    freshness: Option<Freshness>,
    fields: Vec<Field>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Verification {
    scheme: Scheme,
    header: String,
    secret_ref: String,
    #[serde(default)]
    format: SignatureFormat,
}

#[derive(Serialize, Deserialize)]
enum Scheme {
    #[serde(rename = "hmac-sha256")]
    HmacSha256,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum SignatureFormat {
    #[default]
    PrefixedHex,
    Hex,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EventSelector {
    path: String,
    allow: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Freshness {
    unix_seconds: String,
    max_age_seconds: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Field {
    name: String,
    path: String,
    #[serde(rename = "type")]
    kind: Kind,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    equals: Option<FieldValue>,
}

// Omission is intentional; an explicitly null guard is a configuration error.
fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Kind {
    String,
    Integer,
    Boolean,
}

pub(crate) fn name(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

pub(crate) fn valid_reference(reference: &str) -> bool {
    reference.split_once('@').is_some_and(|(n, v)| {
        name(n)
            && !matches!(n, "github" | "webhook")
            && v.parse::<u32>().is_ok_and(|i| i > 0 && i.to_string() == v)
    })
}

pub(crate) fn symbol(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
}

fn valid_path(path: &str) -> bool {
    path.len() <= 128
        && path.strip_prefix("$.").is_some_and(|p| {
            p.split('.').count() <= 8
                && p.split('.').all(|s| {
                    !s.is_empty()
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                })
        })
}

fn at<'a>(payload: &'a Value, path: &str) -> Option<&'a Value> {
    path.strip_prefix("$.")?
        .split('.')
        .try_fold(payload, |v, k| v.get(k))
}

impl Kind {
    pub(crate) fn extract(&self, v: &Value) -> Option<FieldValue> {
        match self {
            Self::String => v
                .as_str()
                .filter(|s| s.len() <= 256 && !s.chars().any(char::is_control))
                .map(|s| FieldValue::String(s.to_owned())),
            Self::Integer => v.as_i64().map(FieldValue::Integer),
            Self::Boolean => v.as_bool().map(FieldValue::Boolean),
        }
    }
}

impl Manifest {
    pub(crate) fn allowed_events(&self) -> &[String] {
        &self.event.allow
    }

    pub(crate) fn verification_scheme(&self) -> &'static str {
        match self.verify.scheme {
            Scheme::HmacSha256 => "hmac-sha256",
        }
    }

    pub(crate) fn max_age_seconds(&self) -> Option<u32> {
        self.freshness
            .as_ref()
            .map(|freshness| freshness.max_age_seconds)
    }

    pub(crate) fn public_fields(&self) -> Vec<Value> {
        self.fields
            .iter()
            .map(|field| json!({"name":field.name,"type":field.kind,"equals":field.equals}))
            .collect()
    }

    fn reference(&self) -> String {
        format!("{}@{}", self.name, self.version)
    }

    fn validate(&self) -> Result<()> {
        if self.schema_version != 1 || !valid_reference(&self.reference()) {
            return Err(Error::Invalid(
                "unsupported schema or invalid blueprint name/version",
            ));
        }
        let h = self.verify.header.to_ascii_lowercase();
        if !(1..=64).contains(&h.len())
            || !h.as_bytes()[0].is_ascii_alphabetic()
            || !h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || matches!(
                h.as_str(),
                "authorization"
                    | "proxy-authorization"
                    | "cookie"
                    | "set-cookie"
                    | "host"
                    | "connection"
                    | "content-length"
                    | "transfer-encoding"
            )
        {
            return Err(Error::Invalid("invalid blueprint signature header"));
        }
        if !valid_secret_ref(&self.verify.secret_ref) {
            return Err(Error::Invalid(
                "expected a scoped uppercase signing-key alias",
            ));
        }

        if !valid_path(&self.event.path)
            || !valid_path(&self.delivery_id)
            || self.event.path == self.delivery_id
            || !(1..=16).contains(&self.event.allow.len())
            || !self.event.allow.iter().all(|e| symbol(e))
            || self.event.allow.iter().collect::<BTreeSet<_>>().len() != self.event.allow.len()
        {
            return Err(Error::Invalid(
                "expected signed event and delivery ID paths and 1..=16 unique event names",
            ));
        }
        if self.freshness.as_ref().is_some_and(|f| {
            !valid_path(&f.unix_seconds) || !(1..=3600).contains(&f.max_age_seconds)
        }) {
            return Err(Error::Invalid(
                "invalid freshness path or age (1..=3600 seconds)",
            ));
        }
        let mut names = BTreeSet::new();
        if self.fields.len() > 16
            || self.fields.iter().any(|f| {
                !name(&f.name)
                    || !names.insert(&f.name)
                    || !valid_path(&f.path)
                    || f.equals
                        .as_ref()
                        .is_some_and(|v| f.kind.extract(&json!(v)).is_none())
            })
        {
            return Err(Error::Invalid(
                "expected at most 16 unique typed fields with valid paths and equality constraints",
            ));
        }
        Ok(())
    }

    pub(crate) fn validate_listener(&self, r: &ListenRequest) -> Result<()> {
        if r.params.events.len() > 16
            || r.params
                .events
                .iter()
                .any(|e| !self.event.allow.contains(e))
            || r.filter.iter().flatten().any(|(k, v)| {
                !self.fields.iter().any(|f| {
                    &f.name == k
                        && f.kind.extract(v).is_some_and(|value| {
                            f.equals.as_ref().is_none_or(|fixed| fixed == &value)
                        })
                })
            })
        {
            return Err(Error::Invalid(
                "listener events and filters must be within the installed blueprint",
            ));
        }
        Ok(())
    }

    pub(crate) fn signature_header(&self) -> &str {
        &self.verify.header
    }

    fn signing_key(&self) -> Result<String> {
        env::var(format!("INBOX_BLUEPRINT_SECRET_{}", self.verify.secret_ref))
            .ok()
            .filter(|s| (32..=512).contains(&s.len()) && !s.chars().any(char::is_control))
            .ok_or(Error::CredentialUnavailable)
    }

    pub(crate) fn verify(&self, signature: Option<&str>, body: &[u8]) -> Result<()> {
        let secret = self.signing_key()?;
        let valid = match (&self.verify.scheme, &self.verify.format) {
            (Scheme::HmacSha256, SignatureFormat::PrefixedHex) => {
                crypto::verify(&secret, signature, body)
            }
            (Scheme::HmacSha256, SignatureFormat::Hex) => {
                crypto::verify_hex(&secret, signature, body)
            }
        };
        if valid {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    }

    pub(crate) fn identify<'a>(&self, payload: &'a Value) -> Result<(&'a str, &'a str)> {
        let id = at(payload, &self.delivery_id)
            .and_then(Value::as_str)
            .filter(|s| symbol(s))
            .ok_or(Error::Invalid("missing or invalid signed delivery ID"))?;
        let event = at(payload, &self.event.path)
            .and_then(Value::as_str)
            .filter(|s| symbol(s))
            .ok_or(Error::Invalid("missing or invalid signed event type"))?;
        Ok((id, event))
    }

    pub(crate) fn project(
        &self,
        listener: &ListenRequest,
        event: &str,
        payload: &Value,
        now: i64,
    ) -> Result<Option<EventData>> {
        if !self.event.allow.iter().any(|e| e == event)
            || !listener.params.events.is_empty()
                && !listener.params.events.iter().any(|e| e == event)
        {
            return Ok(None);
        }
        if let Some(f) = &self.freshness {
            let ts = at(payload, &f.unix_seconds).and_then(Value::as_i64);
            if !ts.is_some_and(|t| (now - i64::from(f.max_age_seconds)..=now + 30).contains(&t)) {
                return Err(Error::Invalid(
                    "signed event timestamp is missing or outside its allowed window",
                ));
            }
        }
        let mut fields = BTreeMap::new();
        for field in &self.fields {
            let value = at(payload, &field.path)
                .and_then(|v| field.kind.extract(v))
                .ok_or(Error::Invalid(
                    "missing, oversized or mistyped blueprint field",
                ))?;
            if field.equals.as_ref().is_some_and(|v| v != &value)
                || listener
                    .filter
                    .as_ref()
                    .and_then(|f| f.get(&field.name))
                    .is_some_and(|v| field.kind.extract(v).as_ref() != Some(&value))
            {
                return Ok(None);
            }
            fields.insert(field.name.clone(), value);
        }
        Ok(Some(EventData::Blueprint {
            blueprint: self.reference(),
            event: event.into(),
            fields,
        }))
    }
}

pub(crate) fn valid_secret_ref(alias: &str) -> bool {
    (1..=32).contains(&alias.len())
        && alias.as_bytes()[0].is_ascii_uppercase()
        && alias
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

pub(crate) fn resolve(db: &Connection, blueprint: &Blueprint) -> Result<Option<Manifest>> {
    let Blueprint::Installed(reference) = blueprint else {
        return Ok(None);
    };
    let raw: String = db
        .query_row(
            "SELECT manifest FROM blueprints WHERE reference=?1",
            [reference],
            |r| r.get(0),
        )
        .optional()?
        .ok_or(Error::Invalid("blueprint version is not installed"))?;
    let manifest: Manifest = serde_json::from_str(&raw).map_err(|_| Error::Corrupt)?;
    if manifest.reference() != *reference {
        return Err(Error::Corrupt);
    }
    manifest.validate().map_err(|_| Error::Corrupt)?;
    Ok(Some(manifest))
}

impl Registry {
    /// Run in the gateway's environment. Return policy references, never aliases or key material.
    pub fn unconfigured_sources(&self) -> Result<Vec<String>> {
        let db = self.connect()?;
        let mut stmt = db.prepare("SELECT reference,manifest FROM blueprints WHERE reference NOT IN (SELECT reference FROM disabled_blueprints) ORDER BY reference")?;
        let mut missing = Vec::new();
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let raw: String = row.get(1)?;
            let manifest: Manifest = serde_json::from_str(&raw).map_err(|_| Error::Corrupt)?;
            if manifest.signing_key().is_err() {
                missing.push(row.get(0)?);
            }
        }
        Ok(missing)
    }

    pub fn install_blueprint(&self, bytes: &[u8]) -> Result<String> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(Error::Invalid("manifest exceeds 16 KiB"));
        }
        let mut manifest: Manifest = serde_json::from_slice(bytes).map_err(|_| {
            Error::Invalid("invalid blueprint manifest; check schema, types and unknown fields")
        })?;
        manifest.validate()?;
        manifest.verify.header.make_ascii_lowercase();
        let reference = manifest.reference();
        let inserted = self.connect()?.execute("INSERT INTO blueprints(reference,manifest) VALUES (?1,?2) ON CONFLICT(reference) DO NOTHING",
            (&reference, serde_json::to_string(&manifest).map_err(|_| Error::Corrupt)?))?;
        if inserted == 0 {
            return Err(Error::Invalid(
                "blueprint version already installed; specify a new version",
            ));
        }
        Ok(reference)
    }

    pub fn list_blueprints(&self) -> Result<Value> {
        let db = self.connect()?;
        let mut stmt = db.prepare(
            "SELECT reference FROM blueprints WHERE reference NOT IN
            (SELECT reference FROM disabled_blueprints) ORDER BY rowid DESC LIMIT 101",
        )?;
        let mut installed = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let truncated = installed.len() > 100;
        installed.truncate(100);
        Ok(json!({"builtins":["github","webhook"], "installed":installed,"truncated":truncated}))
    }

    pub fn describe_blueprint(&self, reference: String) -> Result<Value> {
        let b = Blueprint::try_from(reference)?;
        let db = self.connect()?;
        let Some(m) = resolve(&db, &b)? else {
            let mut description = json!({"blueprint": b, "builtin":true, "setup_hint":b.agent_setup_hint("<listener-id>")});
            match b {
                Blueprint::Github => {
                    description["events"] = json!({"required":true,"max":16,"examples":["issues","check_suite","push","pull_request"],"rule":"Use the exact GitHub webhook event name; examples are not an exhaustive allowlist."});
                    description["filters"] = json!({"event":"selected event name","repository":"owner/repo","action":"payload action","branch":"check_suite head_branch only","conclusion":"check_suite conclusion only"});
                    description["example"] = json!({"blueprint":"github","params":{"events":["issues"]},"filter":{"repository":"OWNER/REPO","action":"opened"},"on_event":"Report the opened issue number."});
                }
                Blueprint::Webhook => {
                    description["events"] = json!({"required":false,"max":0});
                    description["filters"] = json!({"rule":"Use exact $.object.key paths and scalar JSON equality; no wildcards or arrays."});
                    description["example"] = json!({"blueprint":"webhook","filter":{"$.data.status":"paid"},"on_event":"Record the payment status."});
                }
                Blueprint::Installed(_) => return Err(Error::Corrupt),
            }
            return Ok(description);
        };
        Ok(
            json!({"blueprint":m.reference(), "enabled":!disabled(&db, &m.reference())?, "events":m.allowed_events(),"fields":m.public_fields()}),
        )
    }

    pub fn disable_blueprint(&self, reference: &str) -> Result<()> {
        if !valid_reference(reference) {
            return Err(Error::Invalid("expected an installed name@version"));
        }
        let mut db = self.connect()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        resolve(&tx, &Blueprint::Installed(reference.to_owned()))?;
        tx.execute("INSERT INTO disabled_blueprints(reference) VALUES (?1) ON CONFLICT(reference) DO NOTHING", [reference])?;
        tx.execute("UPDATE listeners SET status='cancelled' WHERE status='active' AND json_extract(spec,'$.blueprint')=?1", [reference])?;
        tx.commit()?;
        Ok(())
    }
}

pub(crate) fn disabled(db: &Connection, reference: &str) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM disabled_blueprints WHERE reference=?1)",
        [reference],
        |r| r.get(0),
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (Manifest, ListenRequest, Value) {
        let manifest = serde_json::from_value(json!({
            "schema_version":1,"name":"weather","version":1,
            "verify":{"scheme":"hmac-sha256","header":"X-Weather-Signature","secret_ref":"WEATHER"},
            "event":{"path":"$.event","allow":["report"]},"delivery_id":"$.id",
            "freshness":{"unix_seconds":"$.timestamp","max_age_seconds":60},
            "fields":[{"name":"station","path":"$.station","type":"string","equals":"south"},
                      {"name":"temperature","path":"$.degrees","type":"integer"}]
        }))
        .unwrap();
        let listener = serde_json::from_value(json!({
            "blueprint":"weather@1","filter":{"temperature":-3}
        }))
        .unwrap();
        (
            manifest,
            listener,
            json!({"timestamp":1000,"station":"south","degrees":-3,"notes":"not projected"}),
        )
    }

    #[test]
    fn freshness_includes_both_endpoints_but_rejects_stale_future_or_mistyped_times() {
        let (m, r, mut payload) = fixture();
        for timestamp in [940, 1000, 1030] {
            payload["timestamp"] = json!(timestamp);
            assert!(
                m.project(&r, "report", &payload, 1000).unwrap().is_some(),
                "{timestamp}"
            );
        }
        for timestamp in [json!(939), json!(1031), json!("1000"), Value::Null] {
            payload["timestamp"] = timestamp;
            assert!(matches!(
                m.project(&r, "report", &payload, 1000),
                Err(Error::Invalid(_))
            ));
        }
    }

    #[test]
    fn projection_distinguishes_policy_mismatches_from_invalid_measurements() {
        let (m, r, payload) = fixture();
        let projected = m.project(&r, "report", &payload, 1000).unwrap().unwrap();
        assert_eq!(
            json!(projected),
            json!({"type":"blueprint","blueprint":"weather@1","event":"report",
            "fields":{"station":"south","temperature":-3}})
        );
        for (field, different) in [("station", json!("north")), ("degrees", json!(5))] {
            let mut other = payload.clone();
            other[field] = different;
            assert!(
                m.project(&r, "report", &other, 1000).unwrap().is_none(),
                "{field}"
            );
        }
        for invalid in [json!("-3"), json!(-3.5), json!(u64::MAX), Value::Null] {
            let mut other = payload.clone();
            other["degrees"] = invalid;
            assert!(matches!(
                m.project(&r, "report", &other, 1000),
                Err(Error::Invalid(_))
            ));
        }
    }

    #[test]
    fn projected_text_is_bounded_in_bytes_not_characters() {
        let limit = "\u{00e9}".repeat(128);
        assert_eq!(
            Kind::String.extract(&json!(limit)),
            Some(FieldValue::String(limit.clone()))
        );
        assert_eq!(Kind::String.extract(&json!(format!("{limit}x"))), None);
        assert_eq!(Kind::String.extract(&json!("first\nsecond")), None);
    }
}
