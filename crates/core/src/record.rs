use crate::Blueprint;
use atomik_worker::{EventData, EventRecord, RECORD_VERSION};
use serde_json::Value;

#[derive(Default)]
struct Fields {
    missing: Vec<String>,
    truncated: Vec<String>,
}

impl Fields {
    fn text(&mut self, field: &str, value: &Value) -> Option<String> {
        match value.as_str() {
            Some(s) if s.len() > 128 => {
                self.truncated.push(field.into());
                None
            }
            Some(s) if !s.is_empty() => Some(s.into()),
            _ => {
                self.missing.push(field.into());
                None
            }
        }
    }

    fn number(&mut self, field: &str, value: &Value) -> Option<u64> {
        let n = value.as_u64().filter(|n| *n > 0);
        if n.is_none() {
            self.missing.push(field.into());
        }
        n
    }

    fn labels(&mut self, value: &Value) -> Vec<String> {
        let Some(labels) = value.as_array() else {
            self.missing.push("label_names".into());
            return vec![];
        };
        let mut missing = false;
        let mut truncated = labels.len() > 32;
        let names = labels
            .iter()
            .take(32)
            .filter_map(|l| match l["name"].as_str() {
                Some(s) if s.len() > 128 => {
                    truncated = true;
                    None
                }
                Some(s) if !s.is_empty() => Some(s.to_owned()),
                _ => {
                    missing = true;
                    None
                }
            })
            .collect();
        if missing {
            self.missing.push("label_names".into());
        }
        if truncated {
            self.truncated.push("label_names".into());
        }
        names
    }
}

pub(crate) fn project(
    blueprint: Blueprint,
    event: Option<&str>,
    payload: &Value,
    event_id: &str,
    listener_id: &str,
    delivery_id: Option<&str>,
    received_at: String,
) -> EventRecord {
    let mut fields = Fields::default();
    let data = match (blueprint, event) {
        (Blueprint::Github, Some("issues")) => {
            let issue = &payload["issue"];
            EventData::GithubIssues {
                action: fields.text("action", &payload["action"]),
                repository_id: fields.number("repository_id", &payload["repository"]["id"]),
                installation_id: payload
                    .get("installation")
                    .and_then(|i| fields.number("installation_id", &i["id"])),
                issue_number: fields.number("issue_number", &issue["number"]),
                issue_updated_at: fields.text("issue_updated_at", &issue["updated_at"]),
                label_names: fields.labels(&issue["labels"]),
            }
        }
        (Blueprint::Github, Some(event)) => EventData::Github {
            event: event.into(),
        },
        _ => EventData::Webhook,
    };
    EventRecord {
        schema_version: RECORD_VERSION,
        event_id: event_id.into(),
        listener_id: listener_id.into(),
        delivery_id: delivery_id.map(str::to_owned),
        received_at,
        data,
        missing_fields: fields.missing,
        truncated_fields: fields.truncated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn incomplete_issue_flags_missing_and_discarded_fields() {
        let mut labels = vec![json!({"name":"x".repeat(129)}), json!({})];
        labels.extend((0..32).map(|_| json!({"name":"normal"})));
        let payload = json!({
            "issue": {"labels": labels, "updated_at": "y".repeat(129)},
            "repository": {"id": "not numeric"}
        });
        let r = project(
            Blueprint::Github,
            Some("issues"),
            &payload,
            "evt",
            "lsn",
            Some("d"),
            "now".into(),
        );
        assert_eq!(
            r.missing_fields,
            ["action", "repository_id", "issue_number", "label_names"]
        );
        assert_eq!(r.truncated_fields, ["issue_updated_at", "label_names"]);
        let EventData::GithubIssues {
            label_names,
            installation_id,
            issue_updated_at,
            ..
        } = r.data
        else {
            panic!("expected issue record");
        };
        assert_eq!(label_names.len(), 30);
        assert!(installation_id.is_none() && issue_updated_at.is_none());
    }
}
