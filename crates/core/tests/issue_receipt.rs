use atomik_core::{DeliveryHeaders, MasterKey, Registry, generate_key};
use hmac::{Hmac, Mac};
use serde_json::json;
use sha2::Sha256;

#[test]
fn large_issue_still_has_an_identity_in_the_read_model() -> atomik_core::Result<()> {
    let tmp = tempfile::tempdir().unwrap();
    let db = Registry::open(
        tmp.path().join("db"),
        MasterKey::from_hex(&generate_key()?)?,
    )?;
    db.add_consumer("fixture")?;
    let listener = serde_json::to_value(
        db.listen_for(
            "fixture",
            serde_json::from_value(json!({"blueprint":"github","params":{"events":["issues"]}}))
                .unwrap(),
            "http://localhost",
        )?,
    )
    .unwrap();
    let id = listener["listener_id"].as_str().unwrap();
    let body = serde_json::to_vec(
        &json!({"action":"opened","issue":{"number":42,"body":"x".repeat(5000)}}),
    )
    .unwrap();
    let mut mac =
        Hmac::<Sha256>::new_from_slice(listener["secret"].as_str().unwrap().as_bytes()).unwrap();
    mac.update(&body);
    let sig = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
    db.deliver(
        id,
        DeliveryHeaders {
            github_signature: Some(&sig),
            github_event: Some("issues"),
            github_delivery: Some("issue-42"),
            ..Default::default()
        },
        &body,
    )?;
    let event = &db.get(id)?["events"][0];
    assert_eq!(event["payload_omitted"], true);
    assert_eq!(event["untrusted_summary"]["issue_number"], 42);
    Ok(())
}
