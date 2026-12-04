use atomik_core::{MasterKey, Registry, generate_key};
use serde_json::json;

#[test]
fn builtin_contracts_provide_usable_examples_and_reject_known_typo() -> atomik_core::Result<()> {
    let tmp = tempfile::tempdir().unwrap();
    let db = Registry::open(
        tmp.path().join("inbox.db"),
        MasterKey::from_hex(&generate_key()?)?,
    )?;
    for name in ["github", "webhook"] {
        let doc = db.describe_blueprint(name.into())?;
        assert!(doc["filters"].is_object());
        db.listen(
            serde_json::from_value(doc["example"].clone()).unwrap(),
            "http://localhost",
        )?;
    }
    let req = |name| {
        serde_json::from_value(
            json!({"blueprint":"github","params":{"events":[name]},"on_event":"Inspect later."}),
        )
        .unwrap()
    };
    assert!(
        db.listen(req("issue"), "http://localhost")
            .err()
            .unwrap()
            .to_string()
            .contains("`issues`")
    );
    db.listen(req("future_valid_event"), "http://localhost")?;
    Ok(())
}
