use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{Error, Result, manifest};

#[derive(Clone, Deserialize, Serialize, JsonSchema, PartialEq, Eq)]
#[serde(try_from = "String", into = "String")]
pub enum Blueprint {
    Webhook,
    Github,
    Installed(String),
}

impl TryFrom<String> for Blueprint {
    type Error = Error;

    fn try_from(s: String) -> Result<Self> {
        match s.as_str() {
            "github" => Ok(Self::Github),
            "webhook" => Ok(Self::Webhook),
            _ if manifest::valid_reference(&s) => Ok(Self::Installed(s)),
            _ => Err(Error::Invalid(
                "expected github, webhook or an installed name@version",
            )),
        }
    }
}

impl From<Blueprint> for String {
    fn from(b: Blueprint) -> Self {
        match b {
            Blueprint::Webhook => "webhook".into(),
            Blueprint::Github => "github".into(),
            Blueprint::Installed(reference) => reference,
        }
    }
}

impl Blueprint {
    pub fn setup_hint(&self) -> &'static str {
        match self {
            Self::Webhook => {
                "POST JSON with X-Signature-256: sha256=<hex HMAC-SHA256 of the exact body bytes using the returned secret>. Optionally supply X-Idempotency-Key."
            }
            Self::Github => {
                "Register the URL in GitHub Settings > Webhooks with content type application/json, the returned secret and the selected event types."
            }
            Self::Installed(_) => {
                "Configure the sender with this URL and the signing key provisioned by the operator. Atomik does not issue or disclose this source's key."
            }
        }
    }

    pub(crate) fn summary(&self, event: Option<&str>, payload: &Value) -> Option<Value> {
        if self != &Self::Github {
            return None;
        }
        let field = |path| {
            payload
                .pointer(path)
                .and_then(Value::as_str)
                .filter(|v| v.len() <= 256)
        };
        Some(json!({
            "event":event, "repository":field("/repository/full_name"), "action":field("/action"),
            "branch":field("/check_suite/head_branch"), "commit":field("/check_suite/head_sha"),
            "conclusion":field("/check_suite/conclusion")
        }))
    }
}

#[derive(Default, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Params {
    /// GitHub body contracts (issues, check_suite, push), or a subset of an installed blueprint's allowed events. Leave empty for webhook.
    #[serde(default)]
    pub events: Vec<String>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Wake {
    #[default]
    Manual,
    Fresh,
    Resume,
}

#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListenRequest {
    /// Built-in github/webhook, or an exact operator-installed name@version.
    pub blueprint: Blueprint,
    #[serde(default)]
    pub params: Params,
    /// GitHub named fields or simple $.field.path equality for generic webhooks.
    pub filter: Option<BTreeMap<String, Value>>,
    /// Manual inspection note. For agent runs omit this: the profile fixes the instruction.
    #[serde(default)]
    pub on_event: String,
    /// Manual (default), fresh, or resume the trusted caller session if the profile allows it.
    #[serde(default)]
    pub wake: Wake,
    /// Exact operator-installed wake profile, required for agent runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wake_profile: Option<String>,
    /// Must be empty. Event-triggered runs have no tools.
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    /// Duration such as 15m, 2h, or 7d. Default 1h; range 1m through 7d.
    pub ttl: Option<String>,
    /// Number of matching deliveries to accept. Default 1, maximum 100.
    pub max_events: Option<u16>,
}

/// Operator-bound listeners describe a source, never an executable or a tool grant.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerSubscription {
    pub blueprint: Blueprint,
    #[serde(default)]
    pub params: Params,
    pub filter: Option<BTreeMap<String, Value>>,
    pub ttl: Option<String>,
    pub max_events: Option<u16>,
}

impl From<WorkerSubscription> for ListenRequest {
    fn from(s: WorkerSubscription) -> Self {
        Self {
            blueprint: s.blueprint,
            params: s.params,
            filter: s.filter,
            ttl: s.ttl,
            max_events: s.max_events,
            on_event: String::new(),
            wake: Wake::Manual,
            wake_profile: None,
            allowed_tools: vec![],
        }
    }
}

impl ListenRequest {
    pub(crate) fn validate_wake(&self) -> Result<()> {
        if !self.allowed_tools.is_empty() {
            return Err(Error::Invalid("listeners cannot grant tools"));
        }
        match self.wake {
            Wake::Manual
                if self.wake_profile.is_some()
                    || self.on_event.trim().is_empty()
                    || self.on_event.len() > 4096 =>
            {
                return Err(Error::Invalid(
                    "manual listeners need on_event (1..4096 bytes) and no wake_profile",
                ));
            }
            Wake::Fresh | Wake::Resume
                if !self.on_event.is_empty()
                    || !self
                        .wake_profile
                        .as_deref()
                        .is_some_and(manifest::valid_reference)
                    || !matches!(self.blueprint, Blueprint::Installed(_)) =>
            {
                return Err(Error::Invalid(
                    "agent wakes require an installed blueprint, a pinned wake_profile and no caller instruction",
                ));
            }
            _ => {}
        }
        Ok(())
    }

    pub(crate) fn validate_source(&self, installed: Option<&manifest::Manifest>) -> Result<u32> {
        if !(1..=100).contains(&self.max_events.unwrap_or(1)) {
            return Err(Error::Invalid("max_events must be between 1 and 100"));
        }
        let events = &self.params.events;
        let valid_events = match &self.blueprint {
            Blueprint::Webhook => events.is_empty(),
            Blueprint::Github => {
                (1..=16).contains(&events.len())
                    && events
                        .iter()
                        .all(|e| matches!(e.as_str(), "issues" | "check_suite" | "push"))
            }
            Blueprint::Installed(_) => {
                installed.ok_or(Error::Corrupt)?.validate_listener(self)?;
                true
            }
        };
        if !valid_events {
            return Err(Error::Invalid(
                "github supports issues, check_suite and push; webhook takes no events",
            ));
        }
        if let Some(filter) = &self.filter
            && (filter.len() > 16
                || filter.iter().any(|(k, v)| {
                    k.len() > 128
                        || v.to_string().len() > 1024
                        || match &self.blueprint {
                            Blueprint::Webhook => {
                                !k.strip_prefix("$.")
                                    .is_some_and(|p| p.split('.').all(valid_name))
                                    || v.is_array()
                                    || v.is_object()
                            }
                            Blueprint::Github => {
                                !matches!(
                                    k.as_str(),
                                    "event" | "action" | "repository" | "branch" | "conclusion"
                                ) || !v.is_string()
                            }
                            Blueprint::Installed(_) => false, // Checked against the pinned field schema above.
                        }
                }))
        {
            return Err(Error::Invalid(
                "unsupported filter field, path, size, or value type",
            ));
        }
        if self.blueprint == Blueprint::Github
            && let Some(filter) = &self.filter
        {
            let event = filter.get("event").and_then(Value::as_str);
            if event.is_some_and(|e| !events.iter().any(|name| name == e)) {
                return Err(Error::Invalid(
                    "event filter must match a requested GitHub event",
                ));
            }
            if (filter.contains_key("branch") || filter.contains_key("conclusion"))
                && (!events.iter().any(|e| e == "check_suite")
                    || event.is_some_and(|e| e != "check_suite"))
            {
                return Err(Error::Invalid(
                    "branch and conclusion filters currently require check_suite",
                ));
            }
        }
        let ttl = self.ttl.as_deref().unwrap_or("1h");
        let (digits, scale) = [("m", 60), ("h", 3600), ("d", 86400)]
            .into_iter()
            .find_map(|(unit, scale)| ttl.strip_suffix(unit).map(|d| (d, scale)))
            .ok_or(Error::Invalid("ttl needs a duration ending in m, h, or d"))?;
        digits
            .parse::<u32>()
            .ok()
            .and_then(|n| n.checked_mul(scale))
            .filter(|s| (60..=604800).contains(s))
            .ok_or(Error::Invalid("ttl must be between 1m and 7d"))
    }

    pub(crate) fn matches(&self, event: Option<&str>, payload: &Value) -> bool {
        if matches!(self.blueprint, Blueprint::Installed(_)) {
            return false; // Installed policies match only via their typed projections.
        }
        if self.blueprint == Blueprint::Github
            && (github_body_kind(payload) != event
                || !self.params.events.iter().any(|e| Some(e.as_str()) == event))
        {
            return false;
        }
        self.filter
            .iter()
            .flatten()
            .all(|(k, expected)| match &self.blueprint {
                Blueprint::Webhook => {
                    k.strip_prefix("$.")
                        .and_then(|p| p.split('.').try_fold(payload, |v, field| v.get(field)))
                        == Some(expected)
                }
                Blueprint::Github => {
                    let path = match k.as_str() {
                        "event" => return event == expected.as_str(),
                        "action" => "/action",
                        "repository" => "/repository/full_name",
                        "branch" if event == Some("check_suite") => "/check_suite/head_branch",
                        "conclusion" if event == Some("check_suite") => "/check_suite/conclusion",
                        _ => return false,
                    };
                    payload.pointer(path) == Some(expected)
                }
                Blueprint::Installed(_) => false,
            })
    }
}

// GitHub signs the body, not X-GitHub-Event. A header can confirm one
// supported body contract, never select another interpretation of the body.
fn github_body_kind(p: &Value) -> Option<&'static str> {
    if [
        "comment",
        "pull_request",
        "review",
        "check_run",
        "sub_issue",
        "parent_issue",
        "blocking_issue",
        "blocked_issue",
    ]
    .iter()
    .any(|key| p.get(key).is_some())
    {
        return None;
    }
    let action = p["action"].as_str();
    let push = ["ref", "before", "after"].iter().all(|&k| p[k].is_string());
    match (p["issue"].is_object(), p["check_suite"].is_object(), push) {
        (true, false, false)
            if matches!(
                action,
                Some(
                    "assigned"
                        | "closed"
                        | "deleted"
                        | "demilestoned"
                        | "edited"
                        | "labeled"
                        | "locked"
                        | "milestoned"
                        | "opened"
                        | "pinned"
                        | "reopened"
                        | "transferred"
                        | "unassigned"
                        | "unlabeled"
                        | "unlocked"
                        | "unpinned"
                )
            ) && p["issue"]["number"].as_u64().is_some_and(|n| n > 0) =>
        {
            Some("issues")
        }
        (false, true, false)
            if matches!(action, Some("completed" | "requested" | "rerequested")) =>
        {
            Some("check_suite")
        }
        (false, false, true) => Some("push"),
        _ => None,
    }
}

fn valid_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(value: Value) -> ListenRequest {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn ttl_is_scaled_in_seconds_without_wrapping_or_exceeding_seven_days() {
        let mut r = request(json!({"blueprint":"webhook"}));
        assert_eq!(r.validate_source(None).unwrap(), 3600);
        for (ttl, seconds) in [("1m", 60), ("2h", 7200), ("10080m", 604800), ("7d", 604800)] {
            r.ttl = Some(ttl.into());
            assert_eq!(r.validate_source(None).unwrap(), seconds, "{ttl}");
        }
        for ttl in ["0m", "10081m", "169h", "4294967295d", "1.5h", "60s", "1"] {
            r.ttl = Some(ttl.into());
            assert!(
                matches!(r.validate_source(None), Err(Error::Invalid(_))),
                "{ttl}"
            );
        }
    }

    #[test]
    fn github_classification_uses_one_signed_body_contract() {
        let r = request(
            json!({"blueprint":"github","params":{"events":["issues","check_suite","push"]}}),
        );
        let issue = json!({"issue":{"number":4},"action":"opened"});
        assert!(r.matches(Some("issues"), &issue));
        assert!(!r.matches(Some("check_suite"), &issue));
        assert!(!r.matches(Some("push"), &issue));
        assert!(!r.matches(
            Some("issues"),
            &json!({"issue":{"number":4},"action":"sub_issue_added"})
        ));
        for field in ["comment", "check_suite", "sub_issue"] {
            let mut other = issue.clone();
            other[field] = json!({});
            assert!(!r.matches(Some("issues"), &other));
        }
        assert!(r.matches(
            Some("push"),
            &json!({"ref":"refs/heads/main","before":"a","after":"b"})
        ));
        assert!(
            request(json!({"blueprint":"github","params":{"events":["unclassified"]}}))
                .validate_source(None)
                .is_err()
        );
    }

    #[test]
    fn webhook_filters_distinguish_missing_null_and_different_scalar_types() {
        let r = request(json!({"blueprint":"webhook","filter":{"$.build.code":0,"$.error":null}}));
        r.validate_source(None).unwrap();
        assert!(r.matches(None, &json!({"build":{"code":0},"error":null})));
        for mismatch in [
            json!({"build":{"code":0}}),
            json!({"build":{"code":"0"},"error":null}),
            json!({"build":{"code":false},"error":null}),
            json!({"build.code":0,"error":null}),
        ] {
            assert!(!r.matches(None, &mismatch), "{mismatch}");
        }
    }

    #[test]
    fn check_suite_filters_never_match_another_requested_event() {
        let mut r = request(
            json!({"blueprint":"github","params":{"events":["check_suite","push"]},
            "filter":{"branch":"main","conclusion":"success"}}),
        );
        let payload = json!({"action":"completed","check_suite":{"head_branch":"main","conclusion":"success"}});
        r.validate_source(None).unwrap();
        assert!(r.matches(Some("check_suite"), &payload));
        assert!(!r.matches(Some("push"), &payload));
        r.filter
            .as_mut()
            .unwrap()
            .insert("event".into(), json!("push"));
        assert!(matches!(r.validate_source(None), Err(Error::Invalid(_))));
    }

    #[test]
    fn installed_references_require_a_canonical_positive_version() {
        assert!(matches!(
            Blueprint::try_from("my-ci@2".to_owned()),
            Ok(Blueprint::Installed(_))
        ));
        for reference in [
            "my-ci",
            "my-ci@0",
            "my-ci@02",
            "my-ci@+2",
            "my-ci@latest",
            "github@1",
            "webhook@1",
        ] {
            assert!(
                matches!(
                    Blueprint::try_from(reference.to_owned()),
                    Err(Error::Invalid(_))
                ),
                "{reference}"
            );
        }
    }
}
