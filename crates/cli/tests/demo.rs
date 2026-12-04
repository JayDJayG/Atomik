use serde_json::Value;
use std::process::Command;

#[test]
fn installed_demo_ignores_operator_configuration_and_records_a_signed_event() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("operator.db");
    let result = Command::new(env!("CARGO_BIN_EXE_inbox"))
        .args(["demo", "--once"])
        .current_dir(dir.path())
        .env("INBOX_DB_PATH", &db)
        .env("INBOX_MASTER_KEY", "not-a-key")
        .env("PUBLIC_BASE_URL", "not-an-origin")
        .env("PORT", "not-a-port")
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "demo failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let receipt: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(receipt["event_count"], 1);
    assert_eq!(
        receipt["events"][0]["untrusted_summary"]["issue_number"],
        42
    );
    assert_eq!(receipt["events"][0]["dispatch_status"], "held");
    assert!(!db.exists());
}
