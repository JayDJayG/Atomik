//! Application-facing, at-least-once delivery of verified events. All source data is untrusted.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[cfg(feature = "client")]
mod client;
#[cfg(feature = "client")]
pub use client::{ClientError, WorkerClient};

pub const RECORD_VERSION: u16 = 1;
pub const MAX_LEASE_SECONDS: u32 = 300;
pub const MAX_WAIT_MS: u32 = 30_000;

/// Only a complete canonical UUID can identify a trusted local session.
pub fn valid_session_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
}

#[derive(Debug, Deserialize, Serialize)]
pub struct EventRecord {
    pub schema_version: u16,
    pub event_id: String,
    pub listener_id: String,
    /// Signed for installed blueprints; only an unsigned receipt hint for built-ins.
    /// Deduplicate handoffs by `event_id`, not this value.
    pub delivery_id: Option<String>,
    pub received_at: String,
    pub data: EventData,
    pub missing_fields: Vec<String>,
    pub truncated_fields: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum EventData {
    Webhook,
    Github {
        event: String,
    },
    GithubIssues {
        action: Option<String>,
        repository_id: Option<u64>,
        installation_id: Option<u64>,
        issue_number: Option<u64>,
        issue_updated_at: Option<String>,
        label_names: Vec<String>,
    },
    Blueprint {
        blueprint: String,
        event: String,
        fields: BTreeMap<String, FieldValue>,
    },
}

/// Operator-allowlisted values only; no nested payloads, headers or instructions.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum FieldValue {
    String(String),
    Integer(i64),
    Boolean(bool),
}

// Credentials must not appear in debug output.
#[derive(Deserialize, Serialize)]
pub struct Claim {
    pub record: EventRecord,
    /// Trusted listener binding, never a field projected from the external payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub claim_token: String,
    pub lease_expires_at_ms: i64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimRequest {
    pub lease_seconds: u32,
    pub wait_ms: u32,
}

/// Returned only by the private broker to the event's wake host after its durable ACK.
/// A lost Fresh response must not be interpreted as permission to launch again.
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum WakePermit {
    AwaitingAck,
    AlreadyIssued,
    Skipped,
    Fresh {
        profile: String,
        instruction: String,
    },
    Resume {
        profile: String,
        instruction: String,
        session_id: String,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AckRequest {
    pub event_id: String,
    pub claim_token: String,
}

/// Publish only to a version explicitly granted to this identity. Reuse the
/// same key and values after a lost response; changing either is a conflict.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PublishRequest {
    pub destination: String,
    pub idempotency_key: String,
    #[serde(deserialize_with = "publish_fields")]
    pub fields: BTreeMap<String, FieldValue>,
}

fn publish_fields<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<BTreeMap<String, FieldValue>, D::Error> {
    use serde::de::{Error as _, MapAccess, Visitor};
    struct Fields;
    impl<'de> Visitor<'de> for Fields {
        type Value = BTreeMap<String, FieldValue>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("at most 16 distinct fields")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
            let mut fields = BTreeMap::new();
            while let Some((key, value)) = a.next_entry()? {
                if fields.len() >= 16 || fields.insert(key, value).is_some() {
                    return Err(A::Error::custom("too many or duplicate fields"));
                }
            }
            Ok(fields)
        }
    }
    d.deserialize_map(Fields)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReplyRequest {
    pub claim: AckRequest,
    pub message: PublishRequest,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct PublishReceipt {
    pub message_id: String,
    pub destination: String,
    pub state: OutboxState,
    pub attempts: u32,
    pub http_status: Option<u16>,
    pub last_result: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum OutboxState {
    Queued,
    Sending,
    Delivered,
    Failed,
    Cancelled,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn publication(fields: Value) -> serde_json::Result<PublishRequest> {
        serde_json::from_value(
            json!({"destination":"build@1","idempotency_key":"run-5","fields":fields}),
        )
    }

    #[test]
    fn publish_fields_preserve_scalar_types_without_coercion() {
        let m = publication(json!({"text":"001","delta":-1,"ready":false})).unwrap();
        assert_eq!(m.fields["text"], FieldValue::String("001".into()));
        assert_eq!(m.fields["delta"], FieldValue::Integer(-1));
        assert_eq!(m.fields["ready"], FieldValue::Boolean(false));
        for invalid in [
            Value::Null,
            json!([]),
            json!({"nested":1}),
            json!(1.5),
            json!(u64::MAX),
        ] {
            assert!(publication(json!({"value":invalid})).is_err(), "{invalid}");
        }
    }

    #[test]
    fn publish_fields_accept_sixteen_unique_names_but_no_duplicate_or_seventeenth() {
        let mut fields = json!({});
        for n in 0..16 {
            fields[format!("field_{n}")] = json!(n);
        }
        assert_eq!(publication(fields.clone()).unwrap().fields.len(), 16);
        fields["extra"] = json!(true);
        assert!(publication(fields).is_err());
        // Use the wire bytes; a Value would already have collapsed the repeated key.
        let repeated =
            r#"{"destination":"a@1","idempotency_key":"k","fields":{"ok":false,"ok":true}}"#;
        assert!(serde_json::from_str::<PublishRequest>(repeated).is_err());
    }
}
