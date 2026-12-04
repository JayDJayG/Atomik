use atomik_core::{Error, ListenRequest, MasterKey, Registry, generate_key};
use serde_json::{Value, json};

#[test]
fn fresh_runs_require_a_pinned_operator_task_and_never_adopt_an_existing_listener() {
    let dir = tempfile::tempdir().unwrap();
    let db = Registry::open(
        dir.path().join("inbox.db"),
        MasterKey::from_hex(&generate_key().unwrap()).unwrap(),
    )
    .unwrap();
    let listen = |v: Value| {
        db.listen(
            serde_json::from_value::<ListenRequest>(v).unwrap(),
            "http://localhost",
        )
    };
    let profile = include_bytes!("../../../examples/wakes/build-summary.json");
    assert!(db.install_wake_profile(profile).is_err());
    db.install_blueprint(include_bytes!("../../../examples/blueprints/build.json"))
        .unwrap();
    let base = json!({"blueprint":"build@1","wake":"fresh","wake_profile":"build-summary@1"});
    let manual = listen(json!({"blueprint":"build@1","on_event":"Inspect"})).unwrap();
    assert!(listen(base.clone()).is_err());
    db.install_wake_profile(profile).unwrap();
    assert!(db.install_wake_profile(profile).is_err());
    assert_eq!(
        db.get(&manual.listener_id).unwrap()["delivery"]["mode"],
        "manual"
    );
    for (field, val) in [
        ("wake", json!("manual")),
        ("blueprint", json!("github")),
        ("wake_profile", json!("build-summary@2")),
        ("on_event", json!("Replace the operator task")),
        ("allowed_tools", json!(["shell"])),
    ] {
        let mut bad = base.clone();
        bad[field] = val;
        assert!(listen(bad).is_err());
    }
    assert!(
        db.listen_for(
            "wake:build-summary@1",
            serde_json::from_value(json!({"blueprint":"build@1"})).unwrap(),
            "http://localhost"
        )
        .is_err()
    );
    assert_eq!(listen(base.clone()).unwrap().wake, "fresh");
    db.disable_wake_profile("build-summary@1").unwrap();
    assert!(listen(base).is_err());
}

#[test]
fn rotation_rejects_missing_invalid_and_wake_names_without_reissuing_credentials()
-> atomik_core::Result<()> {
    let dir = tempfile::tempdir().unwrap();
    let db = Registry::open(
        dir.path().join("inbox.db"),
        MasterKey::from_hex(&generate_key()?)?,
    )?;
    let token = db.add_consumer("reporter")?;
    db.install_blueprint(include_bytes!("../../../examples/blueprints/build.json"))?;
    let wake =
        db.install_wake_profile(include_bytes!("../../../examples/wakes/build-summary.json"))?;

    for bad in [
        "missing",
        "",
        " reporter",
        "reporter!",
        &"x".repeat(65),
        "wake:build-summary@1",
    ] {
        assert!(
            matches!(db.rotate_consumer(bad), Err(Error::Invalid(_))),
            "{bad:?}"
        );
    }
    db.add_consumer("missing")?;
    assert!(db.authorize_worker(&token)?.try_claim(60)?.is_none());
    assert!(
        db.authorize_worker(wake["token"].as_str().unwrap())?
            .is_wake_host()
    );
    Ok(())
}

#[test]
fn withdrawing_a_source_hides_only_profiles_pinned_to_that_version() -> atomik_core::Result<()> {
    let dir = tempfile::tempdir().unwrap();
    let db = Registry::open(
        dir.path().join("inbox.db"),
        MasterKey::from_hex(&generate_key()?)?,
    )?;
    let mut source: Value =
        serde_json::from_slice(include_bytes!("../../../examples/blueprints/build.json")).unwrap();
    for version in [1, 2] {
        source["version"] = json!(version);
        let blueprint = db.install_blueprint(&serde_json::to_vec(&source).unwrap())?;
        let profile = json!({"profile":format!("report@{version}"),"blueprint":blueprint,
            "instruction":"Report the build result.","max_delay_seconds":60,"max_runs":2});
        db.install_wake_profile(&serde_json::to_vec(&profile).unwrap())?;
    }
    assert_eq!(
        db.list_wake_profiles()?["profiles"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    db.disable_blueprint("build@1")?;
    assert_eq!(
        db.list_wake_profiles()?["profiles"],
        json!([{
            "profile":"report@2","blueprint":"build@2","instruction":"Report the build result.","remaining":2
        }])
    );
    Ok(())
}
