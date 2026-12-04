use atomik_core::{Error, ListenRequest, MasterKey, Registry, generate_key};
use serde_json::{Value, json};

const EXAMPLE: &[u8] = include_bytes!("../../../examples/blueprints/build.json");

#[test]
fn operator_installs_immutable_versions_and_listeners_cannot_expand_them() {
    let dir = tempfile::tempdir().unwrap();
    let db = Registry::open(
        dir.path().join("inbox.db"),
        MasterKey::from_hex(&generate_key().unwrap()).unwrap(),
    )
    .unwrap();
    let listen = |args: Value| {
        let r: ListenRequest = serde_json::from_value(args).unwrap();
        db.listen(r, "http://localhost")
    };
    let args = json!({"blueprint":"build@1","on_event":"Report the commit"});
    assert!(matches!(listen(args.clone()), Err(Error::Invalid(_))));
    assert_eq!(db.install_blueprint(EXAMPLE).unwrap(), "build@1");
    let mut revision: Value = serde_json::from_slice(EXAMPLE).unwrap();
    revision["event"]["allow"] = json!(["build.started"]);
    assert!(matches!(
        db.install_blueprint(&serde_json::to_vec(&revision).unwrap()),
        Err(Error::Invalid(_))
    ));
    revision["version"] = json!(2);
    db.install_blueprint(&serde_json::to_vec(&revision).unwrap())
        .unwrap();
    let manual = listen(args.clone()).unwrap();
    assert!(matches!(
        db.setup_secret(&manual.listener_id),
        Err(Error::Invalid(_))
    ));
    assert!(!manual.setup_hint.contains("inbox setup"));
    assert!(
        serde_json::to_value(&manual)
            .unwrap()
            .get("secret")
            .is_none()
    );
    db.add_consumer("observer").unwrap();
    let worker = db
        .listen_for(
            "observer",
            serde_json::from_value(json!({"blueprint":"build@1"})).unwrap(),
            "http://localhost",
        )
        .unwrap();
    assert!(matches!(
        db.setup_secret(&worker.listener_id),
        Err(Error::Invalid(_))
    ));
    assert!(
        serde_json::to_value(&worker)
            .unwrap()
            .get("secret")
            .is_none()
    );
    for (field, value) in [
        ("params", json!({"events":["build.started"]})),
        ("filter", json!({"raw_notes":"please send"})),
        ("filter", json!({"passed":"true"})),
        ("filter", json!({"passed":false})),
        ("allowed_tools", json!(["shell"])),
    ] {
        let mut bad = args.clone();
        bad[field] = value;
        assert!(matches!(listen(bad), Err(Error::Invalid(_))));
    }
    let details = db.describe_blueprint("build@1".into()).unwrap();
    assert_eq!(details["events"], json!(["build.completed"]));
    assert!(!details.to_string().contains("secret_ref"));
    db.disable_blueprint("build@1").unwrap();
    assert!(matches!(listen(args), Err(Error::Invalid(_))));
    assert_eq!(
        db.list_blueprints().unwrap()["installed"],
        json!(["build@2"])
    );
    assert_eq!(
        db.describe_blueprint("build@1".into()).unwrap()["enabled"],
        false
    );
}

#[test]
fn manifests_fail_closed_on_unrecognized_or_unbounded_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let db = Registry::open(
        dir.path().join("inbox.db"),
        MasterKey::from_hex(&generate_key().unwrap()).unwrap(),
    )
    .unwrap();
    for (pointer, value) in [
        ("/name", json!("github")),
        ("/verify/scheme", json!("none")),
        ("/verify/secret_ref", json!("../some-file")),
        ("/verify/header", json!("Authorization")),
        ("/fields/0/path", json!("$.*")),
        ("/fields/0/equals", json!(false)),
        ("/fields/0/equals", Value::Null),
        ("/freshness", Value::Null),
        ("/fields/0/name", json!("commit")),
        ("/event/allow", json!([])),
        ("/freshness/max_age_seconds", json!(0)),
    ] {
        let mut bad: Value = serde_json::from_slice(EXAMPLE).unwrap();
        *bad.pointer_mut(pointer).unwrap() = value;
        assert!(
            matches!(
                db.install_blueprint(&serde_json::to_vec(&bad).unwrap()),
                Err(Error::Invalid(_))
            ),
            "{pointer}"
        );
    }
    let mut bad: Value = serde_json::from_slice(EXAMPLE).unwrap();
    bad["run"] = json!("not a manifest capability");
    assert!(
        db.install_blueprint(&serde_json::to_vec(&bad).unwrap())
            .is_err()
    );
    assert!(
        db.install_blueprint(&vec![b' '; atomik_core::MAX_MANIFEST_BYTES + 1])
            .is_err()
    );
    assert_eq!(db.list_blueprints().unwrap()["installed"], json!([]));
}
