use atomik_core::{ListenRequest, MasterKey, Registry, generate_key};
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
            "profile":"report@2","blueprint":"build@2","instruction":"Report the build result.","remaining":2,"allow_resume":false
        }])
    );
    Ok(())
}

#[test]
fn resume_requires_operator_opt_in_and_trusted_context_not_tool_fields() -> atomik_core::Result<()>
{
    let dir = tempfile::tempdir().unwrap();
    let db = Registry::open(
        dir.path().join("inbox.db"),
        MasterKey::from_hex(&generate_key()?)?,
    )?;
    db.install_blueprint(include_bytes!("../../../examples/blueprints/build.json"))?;
    let mut profile: Value =
        serde_json::from_slice(include_bytes!("../../../examples/wakes/build-summary.json"))
            .unwrap();
    db.install_wake_profile(&serde_json::to_vec(&profile).unwrap())?;
    let request = json!({"blueprint":"build@1","wake":"resume","wake_profile":"build-summary@1"});
    let id = "f507f5ca-200f-40b5-8a6d-1ae55d9d6283";
    let listen = |value, session| {
        db.listen_in_session(
            serde_json::from_value(value).unwrap(),
            "http://localhost",
            session,
        )
    };
    assert!(listen(request.clone(), Some(id)).is_err());
    profile["profile"] = json!("build-summary@2");
    profile["allow_resume"] = json!(true);
    db.install_wake_profile(&serde_json::to_vec(&profile).unwrap())?;
    let mut request = request;
    request["wake_profile"] = json!("build-summary@2");
    for target in [
        "f507f5ca",
        "a friendly name",
        "../other",
        "F507F5CA-200F-40B5-8A6D-1AE55D9D6283",
    ] {
        assert!(listen(request.clone(), Some(target)).is_err());
    }
    let created = listen(request.clone(), Some(id))?;
    assert_eq!(created.wake, "resume");
    assert!(created.wake_fallback.is_none());
    assert_eq!(db.get(&created.listener_id)?["delivery"]["session_id"], id);
    let fallback = listen(request.clone(), None)?;
    assert_eq!(fallback.wake, "fresh");
    assert!(fallback.wake_fallback.is_some());
    assert_eq!(
        db.get(&fallback.listener_id)?["configuration"]["wake"],
        "fresh"
    );
    assert!(
        db.logs(&fallback.listener_id)?
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["action"] == "wake.fallback_fresh")
    );
    request["session_id"] = json!(id);
    assert!(serde_json::from_value::<ListenRequest>(request).is_err());
    Ok(())
}
