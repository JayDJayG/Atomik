//! Application-facing, at-least-once delivery of verified events. All source data is untrusted.
use serde::{Deserialize, Serialize};

#[cfg(feature = "client")]
mod client;
#[cfg(feature = "client")]
pub use client::{ClientError, WorkerClient};

pub const RECORD_VERSION: u16 = 1;
pub const MAX_LEASE_SECONDS: u32 = 300;
pub const MAX_WAIT_MS: u32 = 30_000;

#[derive(Debug, Deserialize, Serialize)]
pub struct EventRecord {
    pub schema_version: u16,
    pub event_id: String,
    pub listener_id: String,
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
}

// Credentials must not appear in debug output.
#[derive(Deserialize, Serialize)]
pub struct Claim {
    pub record: EventRecord,
    pub claim_token: String,
    pub lease_expires_at_ms: i64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimRequest {
    pub lease_seconds: u32,
    pub wait_ms: u32,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AckRequest {
    pub event_id: String,
    pub claim_token: String,
}
