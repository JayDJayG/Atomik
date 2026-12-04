use std::{path::Path, time::Duration};

use atomik_core::{
    MasterKey,
    diagnostic::{Challenge, FRAME_LEN, Inspection, RegistryIssue},
};
use reqwest::{Client, StatusCode, redirect::Policy};
use serde_json::{Value, json};

#[cfg(test)]
mod tests;

pub(super) const PROBE_PATH: &str = "/_atomik/registry-probe";
pub(super) const PROOF_HEADER: &str = "x-atomik-registry-proof";

/// Inspect only the configured file. Receipt is historical evidence from that file, not
/// evidence about the running gateway, the public webhook URL, or any particular sender.
pub async fn check(db: &Path, key: MasterKey, port: u16, listener_id: Option<&str>) -> Value {
    let path = db.to_owned();
    let listener = listener_id.map(str::to_owned);
    let inspection =
        tokio::task::spawn_blocking(move || Inspection::read(&path, key, listener.as_deref()))
            .await
            .unwrap_or(Err(RegistryIssue::Unreadable));
    let inspection = match inspection {
        Ok(inspection) => inspection,
        Err(issue) => {
            return json!({"registry":issue, "gateway":"not_checked", "accepted_signed_event":null});
        }
    };
    let gateway = match inspection.challenge(port) {
        Ok(challenge) => probe(port, challenge).await,
        Err(_) => "not_checked",
    };
    json!({"registry":"current", "gateway":gateway, "accepted_signed_event":inspection.accepted_signed_event})
}

async fn probe(port: u16, challenge: Challenge) -> &'static str {
    let Ok(client) = Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .http1_only()
        .connect_timeout(Duration::from_secs(1))
        .timeout(Duration::from_secs(2))
        .build()
    else {
        return "not_checked";
    };
    let Ok(response) = client
        .post(format!("http://127.0.0.1:{port}{PROBE_PATH}"))
        .body(challenge.request.to_vec())
        .send()
        .await
    else {
        return "unavailable";
    };
    // Never collect a response body from an unknown process on the local port.
    let mut headers = response.headers().get_all(PROOF_HEADER).iter();
    let mut frame = [0; FRAME_LEN];
    if response.status() != StatusCode::NO_CONTENT
        || !headers
            .next()
            .is_some_and(|h| hex::decode_to_slice(h.as_bytes(), &mut frame).is_ok())
        || headers.next().is_some()
    {
        return "unverified";
    }

    match challenge.verify(&frame) {
        Some(true) => "same_registry",
        Some(false) => "different_registry",
        None => "unverified",
    }
}
